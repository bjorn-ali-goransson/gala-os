// HTTP requests the kernel's programs make, carried by this page's fetch
// (ROADMAP WA "Networking"; kernel/src/nt/hosthttp.rs, kernel/src/web/
// http.rs; docs/GALA_WEB.md "HTTP"). Runs on the page's main thread
// (Node: node-run's), which a kernel thread asks through its Worker
// (`gala_http`, worker.mjs) and then waits for: one operation at a time
// per exchange, each answered once in the exchange's two words in the
// shared memory (`answer`), the kernel freeing it only after the answer
// (or after `close`, which has none).
//
// A browser does not tell a page why a request failed: a server that does
// not allow this page to read its answers (CORS) and one that never
// answered look the same (REFUSED). Asking again without CORS (`no-cors`)
// would tell them apart, but a cross-origin isolated page (require-corp,
// which the kernel's shared memory needs) is refused that answer too.
// What can be told is a plain http request from a secure page, which is
// never made (INSECURE). `onFailure` is told each, with the request, for
// the page to show the person who can act on it.

// The exchange's words (kernel/src/web/http.rs `Exchange`).
const STATE = 0; // 0: asked, 1: answered
const RESULT = 1; // the answer: a length, or a failure below

// Failures (kernel/src/web/http.rs `failure`).
export const REFUSED = -1;
export const INSECURE = -3;
export const ABORTED = -4;

// Operations (kernel/src/web/http.rs `Op`).
export const START = 1;
export const HEAD = 2;
export const READ = 3;
export const CLOSE = 4;

const decoder = new TextDecoder();
const encoder = new TextEncoder();

/** Parses what the kernel sends (hosthttp.rs `for_host`): `METHOD URL`, a
 * line per header, an empty line, the body. */
export function parseRequest(bytes) {
  let at = 0;
  const line = () => {
    const end = bytes.indexOf(10, at);
    const text = decoder.decode(bytes.subarray(at, end < 0 ? bytes.length : end));
    at = end < 0 ? bytes.length : end + 1;
    return text;
  };
  const first = line();
  const space = first.indexOf(' ');
  const method = first.slice(0, space);
  const url = first.slice(space + 1);
  const headers = [];
  for (let h = line(); h !== ''; h = line()) {
    const colon = h.indexOf(':');
    if (colon > 0) headers.push([h.slice(0, colon).trim(), h.slice(colon + 1).trim()]);
  }
  return { method, url, headers, body: bytes.slice(at) };
}

export class HttpHost {
  /**
   * memory: the kernel's shared WebAssembly.Memory; log(text): the
   * kernel's log; onFailure({ method, url, failure }): a request the
   * browser would not carry; proxy: a URL prefix every request goes
   * through (a CORS proxy the person chose), or ''; hosts: names fetch
   * reaches at another address instead of looking them up (`{ name:
   * 'host' }`: node-run's test server, `hosthttp.test`), or none.
   */
  constructor({ memory, log, onFailure, proxy = '', hosts = {} }) {
    this.memory = memory;
    this.log = log;
    this.onFailure = onFailure;
    this.proxy = proxy;
    this.hosts = new Map(Object.entries(hosts ?? {}));
    this.exchanges = new Map();
  }

  words() {
    if (!this.i32 || this.i32.buffer.byteLength !== this.memory.buffer.byteLength) {
      this.i32 = new Int32Array(this.memory.buffer);
      this.u8 = new Uint8Array(this.memory.buffer);
    }
    return this.i32;
  }

  answer(x, result) {
    const w = this.words();
    w[(x >>> 2) + RESULT] = result;
    Atomics.store(w, (x >>> 2) + STATE, 1);
    Atomics.notify(w, (x >>> 2) + STATE);
  }

  /** A Worker's message `{ t: 'http', op, x, bytes, p, n }`. */
  handle({ op, x, bytes, p, n }) {
    switch (op) {
      case START:
        return void this.start(x, bytes);
      case HEAD: {
        const e = this.exchanges.get(x);
        const head = e?.head ?? new Uint8Array(0);
        const k = Math.min(head.length, n);
        this.words();
        this.u8.set(head.subarray(0, k), p);
        return this.answer(x, k);
      }
      case READ:
        return void this.read(x, p, n);
      case CLOSE: {
        const e = this.exchanges.get(x);
        this.exchanges.delete(x);
        e?.controller.abort();
        e?.reader?.cancel().catch(() => {});
        return undefined;
      }
      default:
        return this.answer(x, REFUSED);
    }
  }

  async start(x, bytes) {
    const r = parseRequest(bytes);
    const controller = new AbortController();
    const e = { controller, head: null, reader: null, rest: null, method: r.method, url: r.url };
    this.exchanges.set(x, e);
    const headers = new Headers();
    for (const [name, value] of r.headers) {
      // A header the browser does not let a page set (User-Agent in some
      // browsers) is left out rather than failing the request.
      try {
        headers.append(name, value);
      } catch {
        /* not settable here */
      }
    }
    const hasBody = r.body.length > 0 && r.method !== 'GET' && r.method !== 'HEAD';
    const target = this.proxy ? this.proxy + this.resolve(r.url) : this.resolve(r.url);
    let response;
    try {
      response = await fetch(target, {
        method: r.method,
        headers,
        body: hasBody ? r.body : undefined,
        redirect: 'follow',
        credentials: 'omit',
        cache: 'no-store',
        signal: controller.signal,
      });
    } catch (error) {
      if (controller.signal.aborted) return this.answer(x, ABORTED);
      const failure = this.why(target);
      this.log(`web: http: ${r.method} ${target}: fetch failed (${error?.message ?? error}); ` +
        `${failure === INSECURE ? 'plain http from a secure page' : 'no answer this page may read'}\n`);
      this.exchanges.delete(x);
      this.onFailure?.({ method: r.method, url: r.url, failure });
      return this.answer(x, failure);
    }
    if (!this.exchanges.has(x)) {
      // Closed while it was under way (the kernel's time-out).
      response.body?.cancel().catch(() => {});
      return this.answer(x, ABORTED);
    }
    let text = `${response.status} ${response.statusText}\n`;
    for (const [name, value] of response.headers) text += `${name}: ${value}\n`;
    e.head = encoder.encode(text);
    e.reader = response.body ? response.body.getReader() : null;
    if (response.redirected) {
      this.log(`web: http: ${r.method} ${r.url}: redirected to ${response.url}\n`);
    }
    this.answer(x, e.head.length);
  }

  // `url` with its host given an address of `hosts`, logged.
  resolve(url) {
    if (this.hosts.size === 0) return url;
    const u = new URL(url);
    const address = this.hosts.get(u.hostname);
    if (address === undefined) return url;
    u.hostname = address;
    this.log(`web: page: http: ${u.protocol}//${new URL(url).host} is reached at ${u.host} (the page's own name for it)\n`);
    return u.href;
  }

  // What can be told of why the request failed.
  why(url) {
    const secure = globalThis.location?.protocol === 'https:';
    return secure && url.startsWith('http:') ? INSECURE : REFUSED;
  }

  async read(x, p, n) {
    const e = this.exchanges.get(x);
    if (!e?.reader) return this.answer(x, 0);
    try {
      if (!e.rest || e.rest.length === 0) {
        const { done, value } = await e.reader.read();
        if (done) return this.answer(x, 0);
        e.rest = value;
      }
      const k = Math.min(e.rest.length, n);
      this.words();
      this.u8.set(e.rest.subarray(0, k), p);
      e.rest = e.rest.subarray(k);
      return this.answer(x, k);
    } catch (error) {
      if (e.controller.signal.aborted) return this.answer(x, ABORTED);
      this.log(`web: http: ${e.method} ${e.url}: the body stopped: ${error?.message ?? error}\n`);
      return this.answer(x, REFUSED);
    }
  }
}
