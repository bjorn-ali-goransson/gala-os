// gala in a browser page: what every page that shows the desktop does
// (ROADMAP WA; docs/GALA_WEB.md "The page"). wasm-serve's index.html and
// the published page on gala-os.com (web/try/, which takes this file from
// the published page bundle, `cargo xtask wasm-page`) both call `mount`;
// each brings its own surroundings (status line, log pane, buttons).
//
// `mount` starts the kernel on the module's bytes, copies the console
// session's frame to the canvas when the kernel flushed it, brings the
// canvas's pointer, keys and wheel to SESSION_INPUT's path, shows a touch
// screen's keyboard while something on the desktop takes typed text (the
// web block's text-input word: the start menu's search, an edit control,
// a console window) and types what it sends, and publishes
// `window.gala = { gala, stats }` for the console and the checks
// (browser-check.mjs reads it).

import { Gala, CONTROL, hostArch, toRGBA } from './gala.mjs';
import { BRIDGE_PATH, serveBridge } from './bridge.mjs';
import { fetchBytes, packagesOf, packagesWord, servePackages } from './package.mjs';

export { CONTROL, fetchBytes, packagesOf };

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

// Starts gala on `canvas`. bytes: the module's; bundle: the programs'
// files (the start menu's, kernel/src/web/bundle.rs) or null; cmdline:
// the boot's command line. log(text): the kernel's log and the page's
// own lines; onFrame(stats, galaStats, frame): each frame copied;
// onLive(ms): the first frame the desktop flushed is on the canvas;
// onTrap(message): the kernel stopped; onDone(status): run= ended;
// onHttpFailure({ method, url, failure }): a program's HTTP request the
// page's fetch could not carry (http.mjs: its failure says why, for the
// person to act on); httpProxy: a URL prefix the requests go through;
// onServing(url): a server inside gala serves its loopback's web port
// (80), which `url` (`<this page's directory>localhost/80/`) opens in the
// visitor's browser through the page's service worker (bridge-sw.js), or
// null once nothing does (the bridge: bridge.mjs); manifest: the page
// bundle's manifest.json, whose `packages` gala's start menu offers as
// tiles and the page fetches when one is chosen (package.mjs), from
// beside this file.
// Returns { gala, stats, press(code), dump(), setHttpProxy(prefix),
// packages() }.
export function mount({ canvas, bytes, bundle, cmdline, log, onFrame, onLive, onTrap, onDone, onHttpFailure, httpProxy, onServing, manifest }) {
  const ctx = canvas.getContext('2d');
  // The page's measurements; runStatus: run='s exit status, once it ended.
  const stats = { frames: 0, blitMs: 0, lastBlitMs: 0, liveMs: 0, bootStarted: performance.now(), runStatus: null };
  const gala = new Gala({
    bytes,
    // The packages the manifest offers, for the start menu's tiles.
    cmdline: [cmdline ?? 'presenter=test', packagesWord(manifest)].filter(Boolean).join(' '),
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
  // A package a tile asks for: fetched from beside the loader's files,
  // checked against the manifest's SHA-256 and installed (package.mjs;
  // once a visit); the tile then starts its program.
  if (packagesOf(manifest).length) {
    servePackages(gala, { manifest, base: new URL('./', import.meta.url).href, log });
  }

  // The bridge: the service worker's requests for `localhost/<port>/...`
  // under this page's directory, carried to gala's servers.
  const bridgeUrl = new URL(`./${BRIDGE_PATH}80/`, location.href).href;
  if (navigator.serviceWorker) {
    navigator.serviceWorker.addEventListener('message', (e) => {
      if (e.data?.t !== 'gala-bridge' || !e.ports[0]) return;
      const port = e.ports[0];
      serveBridge(gala, e.data, (m, transfer) => port.postMessage(m, transfer ?? []), log)
        .catch((error) => port.postMessage({ t: 'error', failure: 0, why: String(error?.message ?? error) }));
    });
    navigator.serviceWorker.startMessages();
  }
  let serving = false;
  setInterval(() => {
    const now = gala.serving();
    if (now === serving) return;
    serving = now;
    log(`web: page: ${now ? `gala's web server is up: ${bridgeUrl}` : 'gala\'s web server is down'}\n`);
    onServing?.(now ? bridgeUrl : null);
  }, 1000);

  // The frame: copied when the kernel flushed (its flush count moved).
  let shown = { generation: -1, flushes: -1 };
  let image = null;
  function draw() {
    followTyping();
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
    touch = e.pointerType !== 'mouse';
    // A tap while the device's keyboard shows keeps it: the focus stays
    // in the text field that holds it.
    if (document.activeElement !== keys) canvas.focus({ preventScroll: true });
    canvas.setPointerCapture(e.pointerId);
    pointer(e);
    e.preventDefault();
  });
  canvas.addEventListener('pointerup', (e) => {
    pointer(e);
    // Inside the tap (a browser shows its keyboard for a focus a gesture
    // made, Safari only then): the text field, if something already
    // takes text; else the frame loop does it once the desktop says so.
    followTyping();
  });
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

  // A touch screen's keyboard (docs/GALA_WEB.md "The device's keyboard"):
  // a browser shows it only for a text field with the focus, so an
  // invisible one takes the focus while the desktop says something takes
  // typed text and the last pointer was a finger or a pen; the canvas
  // takes it back (and the keyboard goes) when nothing does. What the
  // keyboard types arrives as the field's text changing (soft keyboards
  // send no key codes, and compose words as they go): the change is
  // typed as the keys of a US keyboard, Backspace for what it took back.
  const keys = document.createElement('textarea');
  for (const [k, v] of Object.entries({
    'aria-label': 'Keyboard input for gala',
    autocapitalize: 'off',
    autocomplete: 'off',
    autocorrect: 'off',
    spellcheck: 'false',
    inputmode: 'text',
    enterkeyhint: 'enter',
    tabindex: '-1',
  })) keys.setAttribute(k, v);
  // In view (a browser scrolls to a field out of it), seen by no one; 16
  // pixels, or Safari zooms the page to it.
  keys.style.cssText = 'position:fixed;left:0;bottom:0;width:1px;height:1px;padding:0;border:0;'
    + 'opacity:0;font-size:16px;resize:none;overflow:hidden;pointer-events:none;caret-color:transparent';
  (canvas.ownerDocument ?? document).body.append(keys);
  let touch = false;
  // What the field holds between changes: a space for Backspace to take
  // (a field with nothing in it sends no change for Backspace).
  const REST = ' ';
  let held = REST;
  const rest = () => {
    keys.value = REST;
    keys.setSelectionRange(REST.length, REST.length);
    held = REST;
  };
  rest();
  function followTyping() {
    const want = touch && gala.textInput();
    const at = document.activeElement;
    // Only from gala's own focus: a field of the page's (a proxy's
    // address) keeps the one the person gave it.
    if (want && (at === canvas || at === document.body || at === null)) {
      rest();
      keys.focus({ preventScroll: true });
      log('web: page: the device\'s keyboard is up (something on the desktop takes typed text)\n');
    } else if (!want && document.activeElement === keys) {
      canvas.focus({ preventScroll: true });
      log('web: page: the device\'s keyboard is down\n');
    }
  }
  // Key presses in order, each after the one before is in the ring.
  let typing = Promise.resolve();
  const send = (codes) => {
    typing = typing.then(async () => {
      for (const [code, shift] of codes) {
        if (shift) await gala.key('ShiftLeft', true);
        await gala.key(code, true);
        await gala.key(code, false);
        if (shift) await gala.key('ShiftLeft', false);
      }
    });
  };
  const unknown = new Set();
  function typeText(text) {
    const codes = [];
    for (const ch of text) {
      const k = keyOf(ch);
      if (k) codes.push(k);
      else if (!unknown.has(ch)) {
        unknown.add(ch);
        log(`web: page: the device's keyboard typed ${JSON.stringify(ch)}, which no key of gala's (US) keyboard makes: dropped\n`);
      }
    }
    send(codes);
  }
  let composing = false;
  keys.addEventListener('compositionstart', () => { composing = true; });
  keys.addEventListener('compositionend', () => {
    composing = false;
    rest();
  });
  keys.addEventListener('input', () => {
    // The change since the last: what it took back, then what it added.
    const now = keys.value;
    let same = 0;
    while (same < held.length && same < now.length && held[same] === now[same]) same++;
    const back = held.length - same;
    if (back > 0) send(Array.from({ length: back }, () => ['Backspace', false]));
    typeText(now.slice(same));
    held = now;
    if (!composing) rest();
  });
  // A key a keyboard does send as a key (a hardware one, a soft
  // keyboard's Enter or arrows): as on the canvas, and not text too.
  const fieldKey = (down) => (e) => {
    if (e.isComposing) return;
    const code = e.code || NAMED[e.key];
    if (code && gala.key(code, down) !== undefined) e.preventDefault();
  };
  keys.addEventListener('keydown', fieldKey(true));
  keys.addEventListener('keyup', fieldKey(false));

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
    // The packages the page offers (the manifest's): the start menu's
    // tiles of them.
    packages: () => packagesOf(manifest),
    // The CORS proxy the person chose ('' for none), for the requests
    // made from now on.
    setHttpProxy(prefix) {
      gala.http.proxy = prefix;
      log(`web: page: HTTP requests go ${prefix ? `through ${prefix}` : 'straight to their servers'}\n`);
    },
  };
}

// The keys a soft keyboard's Enter, Backspace and the like name in `key`
// when it leaves `code` empty.
const NAMED = {
  Enter: 'Enter', Backspace: 'Backspace', Tab: 'Tab', Escape: 'Escape', Delete: 'Delete',
  ArrowLeft: 'ArrowLeft', ArrowRight: 'ArrowRight', ArrowUp: 'ArrowUp', ArrowDown: 'ArrowDown',
  Home: 'Home', End: 'End',
};

// A character as the key of a US keyboard that types it: [code, shift],
// or null for one no key makes.
const SHIFTED = '~!@#$%^&*()_+{}|:"<>?';
const PLAIN = '`1234567890-=[]\\;\',./';
const SYMBOL_CODES = [
  'Backquote', 'Digit1', 'Digit2', 'Digit3', 'Digit4', 'Digit5', 'Digit6', 'Digit7', 'Digit8',
  'Digit9', 'Digit0', 'Minus', 'Equal', 'BracketLeft', 'BracketRight', 'Backslash', 'Semicolon',
  'Quote', 'Comma', 'Period', 'Slash',
];
export function keyOf(ch) {
  if (ch >= 'a' && ch <= 'z') return [`Key${ch.toUpperCase()}`, false];
  if (ch >= 'A' && ch <= 'Z') return [`Key${ch}`, true];
  if (ch === ' ') return ['Space', false];
  if (ch === '\n') return ['Enter', false];
  if (ch === '\t') return ['Tab', false];
  let i = PLAIN.indexOf(ch);
  if (i >= 0) return [SYMBOL_CODES[i], false];
  i = SHIFTED.indexOf(ch);
  if (i >= 0) return [SYMBOL_CODES[i], true];
  return null;
}

// The statistics line both pages show.
export function statusLine(stats, s, f) {
  return `live in ${stats.liveMs ? stats.liveMs.toFixed(0) : '-'} ms · ${f.w}x${f.h} · ${stats.frames} frames shown (last copy ${stats.lastBlitMs.toFixed(1)} ms) · ${s.workers} threads' Workers (+${s.poolIdle} started, idle) · memory ${(s.memoryBytes / 1048576).toFixed(0)} MiB`;
}
