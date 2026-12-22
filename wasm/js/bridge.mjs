// The page's side of the bridge to gala's own servers (ROADMAP WA
// "Networking"; docs/GALA_WEB.md "The bridge"; kernel/src/web/bridge.rs):
// the page's service worker (bridge-sw.js) answers a URL under its scope,
// `<scope>localhost/<port>/<path>`, by posting the request here with a
// MessagePort; this asks the kernel (`Gala.bridge`), which makes it over
// gala's loopback TCP to that port, and posts the answer back on the port
// a piece at a time: { t: 'head', status, statusText, headers }, then
// { t: 'data', bytes } per piece, then { t: 'end', bytes } or { t:
// 'error', failure, why }. node-run.mjs's `bridge` command calls
// `serveBridge` the same way (wasm-test's check of it).

// The part of the scope's URL space the bridge answers.
export const BRIDGE_PATH = 'localhost/';

// The port and the path (with its query) a bridged URL names, from what
// follows `<scope>localhost/`: `80/a/b?c` is { port: 80, path: '/a/b?c' };
// null if it names no port (1 to 65535).
export function bridgedTarget(rest) {
  const m = /^([0-9]{1,5})(\/[^#]*)?$/.exec(rest);
  if (!m) return null;
  const port = Number(m[1]);
  if (port < 1 || port > 65535) return null;
  return { port, path: m[2] || '/' };
}

// The browser's request headers the bridge carries (the kernel keeps the
// same list: kernel/src/net/http1.rs FORWARDED).
const CARRIED = ['accept', 'accept-language', 'if-none-match', 'if-modified-since', 'range', 'cache-control'];

export function carriedHeaders(headers) {
  const out = [];
  for (const [name, value] of headers) {
    if (CARRIED.includes(name.toLowerCase())) out.push([name, value]);
  }
  return out;
}

// Carries one bridged request: { method, port, path, headers } (as the
// service worker posts it), its answer to `reply(message, transfer)`.
export async function serveBridge(gala, { method, port, path, headers }, reply, log) {
  const started = performance.now();
  let status = 0;
  const r = await gala.bridge({ method, port, path, headers: carriedHeaders(headers ?? []) }, {
    head(h) {
      status = h.status;
      reply({ t: 'head', ...h });
    },
    data(bytes) {
      reply({ t: 'data', bytes }, [bytes.buffer]);
      return true;
    },
  });
  const ms = (performance.now() - started).toFixed(0);
  if (r.ok) {
    reply({ t: 'end', bytes: r.bytes });
    log?.(`web: page: bridge: ${method} :${port}${path}: ${status}, ${r.bytes} bytes in ${ms} ms\n`);
  } else {
    reply({ t: 'error', failure: r.failure, why: r.why });
    log?.(`web: page: bridge: ${method} :${port}${path}: not carried (${r.why}; failure ${r.failure}) after ${ms} ms\n`);
  }
  return { ...r, status };
}
