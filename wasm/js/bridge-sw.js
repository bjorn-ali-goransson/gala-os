// The service worker's side of the bridge to gala's own servers (ROADMAP
// WA "Networking"; docs/GALA_WEB.md "The bridge"): a request for
// `<scope>localhost/<port>/<path>` is answered by what a server inside
// gala (Nginx on the page) serves there. The worker cannot reach gala's
// memory, so it asks the page that runs gala (a window of its scope that
// is not itself a bridged page) with a MessagePort; the page asks the
// kernel (bridge.mjs, kernel/src/web/bridge.rs), which makes the request
// over gala's loopback TCP, and the answer comes back on the port as a
// head and pieces, which become the Response's body as they arrive.
//
// Only GET and HEAD of a path on a port are carried, nothing leaves the
// visitor's browser: the kernel connects to its own 127.0.0.1 alone.
//
// A classic script, for `importScripts`: the website's service worker
// (web/public/try/coi-sw.js) imports it and calls `galaBridgeFetch(event)`
// first; wasm-serve registers this file itself as the page's service
// worker (then it answers its own fetch events).

const GALA_BRIDGE_PATH = 'localhost/';
// How long the page may take to answer (the kernel's own limit is 30 s).
const GALA_BRIDGE_WAIT_MS = 35000;

function galaBridgeText(status, text) {
  return new Response(text + '\n', {
    status,
    headers: { 'Content-Type': 'text/plain; charset=utf-8', 'Cross-Origin-Resource-Policy': 'same-origin' },
  });
}

// The window running gala: a client of this scope that is not a bridged
// page, the focused one first.
async function galaBridgePage(prefix) {
  const all = await self.clients.matchAll({ type: 'window' });
  const pages = all.filter((c) => !c.url.startsWith(prefix));
  return pages.find((c) => c.focused) ?? pages[0] ?? null;
}

async function galaBridgeAnswer(request, prefix) {
  const url = new URL(request.url);
  const rest = url.href.slice(prefix.length);
  const m = /^([0-9]{1,5})(\/[^#]*)?$/.exec(rest.split('#')[0]);
  if (!m) return galaBridgeText(404, `gala's bridge: ${url.pathname} names no port (${prefix}<port>/<path>)`);
  if (!m[2]) return Response.redirect(`${prefix}${m[1]}/`, 301);
  if (request.method !== 'GET' && request.method !== 'HEAD') {
    return galaBridgeText(405, `gala's bridge carries GET and HEAD, not ${request.method}`);
  }
  const page = await galaBridgePage(prefix);
  if (!page) {
    return galaBridgeText(503, `gala is not running in a tab of this site: start it at ${self.registration.scope}, then open this page again`);
  }
  const channel = new MessageChannel();
  const headers = [...request.headers];
  page.postMessage({ t: 'gala-bridge', method: request.method, port: Number(m[1]), path: m[2], headers }, [channel.port2]);
  return new Promise((resolve) => {
    let controller = null;
    const timer = setTimeout(() => {
      resolve(galaBridgeText(504, 'gala did not answer within 35 s'));
      channel.port1.close();
    }, GALA_BRIDGE_WAIT_MS);
    channel.port1.onmessage = ({ data }) => {
      if (data.t === 'head') {
        const h = new Headers();
        for (const [name, value] of data.headers) {
          try {
            h.append(name, value);
          } catch {
            /* a header a Response cannot carry */
          }
        }
        h.set('Cross-Origin-Resource-Policy', 'same-origin');
        h.set('Cross-Origin-Embedder-Policy', 'require-corp');
        h.set('Cross-Origin-Opener-Policy', 'same-origin');
        h.delete('Content-Length');
        h.delete('Content-Encoding');
        const nobody = request.method === 'HEAD' || data.status === 204 || data.status === 304;
        const body = nobody ? null : new ReadableStream({ start(c) { controller = c; } });
        clearTimeout(timer);
        resolve(new Response(body, { status: data.status, statusText: data.statusText, headers: h }));
      } else if (data.t === 'data') {
        controller?.enqueue(new Uint8Array(data.bytes));
      } else if (data.t === 'end') {
        controller?.close();
        channel.port1.close();
      } else if (data.t === 'error') {
        clearTimeout(timer);
        if (controller) controller.error(new Error(data.why));
        else resolve(galaBridgeText(502, `gala's bridge: ${data.why}`));
        channel.port1.close();
      }
    };
  });
}

// Answers `event` if it is a bridged URL; whether it did.
function galaBridgeFetch(event) {
  const prefix = self.registration.scope + GALA_BRIDGE_PATH;
  if (!event.request.url.startsWith(prefix)) return false;
  event.respondWith(galaBridgeAnswer(event.request, prefix));
  return true;
}
self.galaBridgeFetch = galaBridgeFetch;

// Registered as the service worker itself (wasm-serve's page).
if (self.location.pathname.endsWith('/bridge-sw.js')) {
  self.addEventListener('install', () => self.skipWaiting());
  self.addEventListener('activate', (event) => event.waitUntil(self.clients.claim()));
  self.addEventListener('fetch', (event) => {
    galaBridgeFetch(event);
  });
}
