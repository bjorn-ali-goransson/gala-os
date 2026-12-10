// gala in a browser page: what every page that shows the desktop does
// (ROADMAP WA; docs/GALA_WEB.md "The page"). wasm-serve's index.html and
// the published page on gala-os.com (web/try/, which takes this file from
// the published page bundle, `cargo xtask wasm-page`) both call `mount`;
// each brings its own surroundings (status line, log pane, buttons).
//
// `mount` starts the kernel on the module's bytes, copies the console
// session's frame to the canvas when the kernel flushed it, brings the
// canvas's pointer, keys and wheel to SESSION_INPUT's path, and publishes
// `window.gala = { gala, stats }` for the console and the checks
// (browser-check.mjs reads it).

import { Gala, CONTROL, hostArch, toRGBA } from './gala.mjs';

export { CONTROL };

// What the page needs before `mount` can work, as the reasons it cannot
// (an empty list: it can). Each names the missing piece the way a visitor
// can look it up.
export function missingFeatures() {
  const missing = [];
  if (typeof WebAssembly !== 'object') missing.push('WebAssembly');
  if (typeof SharedArrayBuffer !== 'function') missing.push('SharedArrayBuffer');
  if (typeof Atomics !== 'object' || typeof Atomics.wait !== 'function') missing.push('Atomics.wait');
  if (typeof Worker !== 'function') missing.push('Web Workers');
  if (!globalThis.crossOriginIsolated) missing.push('cross-origin isolation');
  if (!missing.length) {
    try {
      new WebAssembly.Memory({ initial: 1, maximum: 1, shared: true });
    } catch (e) {
      missing.push(`a shared WebAssembly memory (${e.message})`);
    }
  }
  return missing;
}

// `url`'s bytes, reporting each chunk's arrival as onProgress(bytes so
// far, the length the server announced or `expected`).
export async function fetchBytes(url, onProgress, expected) {
  const response = await fetch(url);
  if (!response.ok) throw new Error(`${url}: ${response.status} ${response.statusText}`);
  const announced = Number(response.headers.get('Content-Length')) || expected || 0;
  if (!response.body || !onProgress) return new Uint8Array(await response.arrayBuffer());
  const chunks = [];
  let got = 0;
  const reader = response.body.getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    got += value.length;
    onProgress(got, announced);
  }
  const out = new Uint8Array(got);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.length;
  }
  return out;
}

// Starts gala on `canvas`. bytes: the module's; bundle: the programs'
// files (the start menu's, kernel/src/web/bundle.rs) or null; cmdline:
// the boot's command line. log(text): the kernel's log and the page's
// own lines; onFrame(stats, galaStats, frame): each frame copied;
// onLive(ms): the first frame the desktop flushed is on the canvas;
// onTrap(message): the kernel stopped; onDone(status): run= ended;
// onHttpFailure({ method, url, failure }): a program's HTTP request the
// page's fetch could not carry (http.mjs: its failure says why, for the
// person to act on); httpProxy: a URL prefix the requests go through.
// Returns { gala, stats, press(code), dump(), setHttpProxy(prefix) }.
export function mount({ canvas, bytes, bundle, cmdline, log, onFrame, onLive, onTrap, onDone, onHttpFailure, httpProxy }) {
  const ctx = canvas.getContext('2d');
  // The page's measurements; runStatus: run='s exit status, once it ended.
  const stats = { frames: 0, blitMs: 0, lastBlitMs: 0, liveMs: 0, bootStarted: performance.now(), runStatus: null };
  const gala = new Gala({
    bytes,
    cmdline: cmdline ?? 'presenter=test',
    bundle,
    onDone: (s) => {
      stats.runStatus = s;
      log(`web: page: run= ended with status 0x${s.toString(16).padStart(8, '0')}\n`);
      onDone?.(s);
    },
    makeWorker: (onMessage) => {
      const w = new Worker(new URL('./worker.mjs', import.meta.url), { type: 'module' });
      w.onmessage = (e) => onMessage(e.data);
      w.onerror = (e) => log(`web: page: a Worker failed: ${e.message}\n`);
      return w;
    },
    log,
    out: (b) => log(new TextDecoder().decode(b)),
    onTrap: (m) => onTrap?.(`thread ${m.id} (${m.name}) trapped: the kernel stopped (see the log)`),
    onHttpFailure,
    httpProxy,
  });
  globalThis.gala = { gala, stats };
  hostArch().then((host) => gala.start(host));

  // The frame: copied when the kernel flushed (its flush count moved).
  let shown = { generation: -1, flushes: -1 };
  let image = null;
  function draw() {
    const f = gala.frame();
    if (f && (f.generation !== shown.generation || f.flushes !== shown.flushes)) {
      const t0 = performance.now();
      if (canvas.width !== f.w || canvas.height !== f.h) {
        canvas.width = f.w;
        canvas.height = f.h;
        image = null;
      }
      image ??= ctx.createImageData(f.w, f.h);
      toRGBA(f.pixels, image.data);
      ctx.putImageData(image, 0, 0);
      stats.lastBlitMs = performance.now() - t0;
      stats.blitMs += stats.lastBlitMs;
      stats.frames++;
      // Live: the first frame the desktop drew (flushed) is on the canvas.
      if (!stats.liveMs && f.flushes > 0) {
        stats.liveMs = performance.now() - stats.bootStarted;
        log(`web: page: the desktop is live ${stats.liveMs.toFixed(0)} ms after the start\n`);
        onLive?.(stats.liveMs);
      }
      shown = f;
      onFrame?.(stats, gala.stats(), f);
    }
    requestAnimationFrame(draw);
  }
  requestAnimationFrame(draw);

  // The canvas's input, in frame coordinates.
  function at(e) {
    const r = canvas.getBoundingClientRect();
    return [
      Math.max(0, Math.min(canvas.width - 1, Math.round((e.clientX - r.left) * canvas.width / r.width))),
      Math.max(0, Math.min(canvas.height - 1, Math.round((e.clientY - r.top) * canvas.height / r.height))),
    ];
  }
  const pointer = (e) => {
    const [x, y] = at(e);
    gala.pointer(x, y, e.buttons & 7);
  };
  canvas.addEventListener('pointermove', pointer);
  canvas.addEventListener('pointerdown', (e) => {
    canvas.focus();
    canvas.setPointerCapture(e.pointerId);
    pointer(e);
    e.preventDefault();
  });
  canvas.addEventListener('pointerup', pointer);
  canvas.addEventListener('contextmenu', (e) => e.preventDefault());
  let wheel = 0;
  canvas.addEventListener('wheel', (e) => {
    e.preventDefault();
    // A notch: 100 pixels or 3 lines (positive away from the user).
    wheel += e.deltaMode === 0 ? -e.deltaY / 100 : e.deltaMode === 1 ? -e.deltaY / 3 : -e.deltaY;
    const notches = Math.trunc(wheel);
    if (notches) {
      wheel -= notches;
      gala.wheel(notches);
    }
  }, { passive: false });
  // Keys reach gala only while the canvas has the focus (a click on it,
  // or Tab to it); a key gala has no scan code for stays the browser's.
  const key = (down) => (e) => {
    if (gala.key(e.code, down) !== undefined) e.preventDefault();
  };
  canvas.addEventListener('keydown', key(true));
  canvas.addEventListener('keyup', key(false));

  return {
    gala,
    stats,
    // A key pressed and released (a page's button for a key the browser
    // or the system keeps, such as the Windows key).
    async press(code) {
      await gala.key(code, true);
      await gala.key(code, false);
    },
    dump: () => gala.control(CONTROL.dump, 10000),
    // The CORS proxy the person chose ('' for none), for the requests
    // made from now on.
    setHttpProxy(prefix) {
      gala.http.proxy = prefix;
      log(`web: page: HTTP requests go ${prefix ? `through ${prefix}` : 'straight to their servers'}\n`);
    },
  };
}

// The statistics line both pages show.
export function statusLine(stats, s, f) {
  return `live in ${stats.liveMs ? stats.liveMs.toFixed(0) : '-'} ms · ${f.w}x${f.h} · ${stats.frames} frames shown (last copy ${stats.lastBlitMs.toFixed(1)} ms) · ${s.workers} threads' Workers (+${s.poolIdle} started, idle) · memory ${(s.memoryBytes / 1048576).toFixed(0)} MiB`;
}
