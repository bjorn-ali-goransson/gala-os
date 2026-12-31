// gala micro in a page (docs/GALA_MICRO.md "In the browser"): the page's
// side of `wasm/micro`. `mount` starts the Worker that runs the module
// (micro-worker.mjs), puts its frames on a canvas and gives it what the
// visitor types and points at, as a terminal sends it.
//
// The Worker never returns to its event loop: it sleeps on a shared word.
// So what goes to it goes through a SharedArrayBuffer (`Wire`), which needs
// a cross-origin isolated page; what comes from it are messages.
// Without isolation (a page opened as a file) the module's sleep suspends
// it instead, where the browser can (JSPI), and the wire's calls are
// messages (`Post`); it then hears of a wish only when a program sleeps.

export const WIDTH = 640;
export const HEIGHT = 480;

/** The programs by the module's numbers, and their files in the bundle. */
export const PROGRAMS = ["edit.exe", "busybox", "mines.exe"];
/** What `ask` takes, but for the programs' numbers + 2. */
export const DEMONSTRATION = 1;

// Words of the shared memory.
const WAKE = 0;
const WANTED = 1;
const HIDDEN = 2;
const KEYS = 3; // written, read
const POINTER = 5; // written, read
const HEAD = 8;
const POINTS = 64; // events of four words
const TYPED = 4096; // bytes
export const WIRE_BYTES = 4 * (HEAD + 4 * POINTS) + TYPED;

/** The shared memory, from both sides. One writes each ring, one reads it. */
export class Wire {
  constructor(buffer) {
    this.words = new Int32Array(buffer, 0, HEAD + 4 * POINTS);
    this.bytes = new Uint8Array(buffer, 4 * (HEAD + 4 * POINTS), TYPED);
    this.seen = 0;
    this.lost = 0;
  }

  // The page's.

  wake() {
    Atomics.add(this.words, WAKE, 1);
    Atomics.notify(this.words, WAKE);
  }
  /** False: there is no room for all of it, and none of it is sent. */
  type(bytes) {
    const written = Atomics.load(this.words, KEYS);
    const waiting = (written - Atomics.load(this.words, KEYS + 1)) | 0;
    if (waiting + bytes.length > TYPED) return false;
    bytes.forEach((b, n) => (this.bytes[(written + n) & (TYPED - 1)] = b));
    Atomics.store(this.words, KEYS, (written + bytes.length) | 0);
    this.wake();
    return true;
  }
  point(button, x, y, pressed) {
    const written = Atomics.load(this.words, POINTER);
    const waiting = (written - Atomics.load(this.words, POINTER + 1)) | 0;
    // Movements leave half of it to the buttons.
    if (waiting >= (button & 32 ? POINTS / 2 : POINTS)) return false;
    this.words.set([button, x, y, pressed ? 1 : 0], HEAD + 4 * (written & (POINTS - 1)));
    Atomics.store(this.words, POINTER, (written + 1) | 0);
    this.wake();
    return true;
  }
  ask(what) {
    Atomics.store(this.words, WANTED, what);
    this.wake();
  }
  hide(hidden) {
    Atomics.store(this.words, HIDDEN, hidden ? 1 : 0);
    Atomics.notify(this.words, HIDDEN);
    this.wake();
  }

  // The Worker's.

  /** While the tab is hidden nothing runs, and the kernel's clock stands. */
  pause() {
    if (Atomics.load(this.words, HIDDEN) === 0) return;
    const since = performance.now();
    while (Atomics.load(this.words, HIDDEN) !== 0) Atomics.wait(this.words, HIDDEN, 1);
    this.lost += performance.now() - since;
  }
  now() {
    return performance.now() - this.lost;
  }
  /** Back at once if anything came since the last time it was back. */
  wait(ms) {
    Atomics.wait(this.words, WAKE, this.seen, ms);
    this.seen = Atomics.load(this.words, WAKE);
    this.pause();
  }
  wanted() {
    this.pause();
    return Atomics.load(this.words, WANTED);
  }
  takeWanted() {
    return Atomics.exchange(this.words, WANTED, 0);
  }
  read(to) {
    const read = Atomics.load(this.words, KEYS + 1);
    const n = Math.min((Atomics.load(this.words, KEYS) - read) | 0, to.length);
    for (let i = 0; i < n; i++) to[i] = this.bytes[(read + i) & (TYPED - 1)];
    Atomics.store(this.words, KEYS + 1, (read + n) | 0);
    return n;
  }
  pointer(to) {
    const read = Atomics.load(this.words, POINTER + 1);
    if (Atomics.load(this.words, POINTER) === read) return 0;
    const at = HEAD + 4 * (read & (POINTS - 1));
    to.set(this.words.subarray(at, at + 4));
    Atomics.store(this.words, POINTER + 1, (read + 1) | 0);
    return 1;
  }
}

/** The page's side of a wire that the Worker has for itself. */
class Post {
  constructor(thread) {
    for (const call of ["type", "point", "ask", "hide"]) {
      this[call] = (...args) => thread.postMessage({ call, args });
    }
  }
}

/** What the browser lacks, in words; none: `mount` works. */
export function missingFeatures() {
  const missing = [];
  if (typeof WebAssembly !== "object") missing.push("WebAssembly");
  if (typeof Worker !== "function") missing.push("Workers");
  if (typeof SharedArrayBuffer !== "function" && !WebAssembly.Suspending) missing.push("SharedArrayBuffer");
  return missing;
}

/** Downloads these files `{ name, bytes }`; `progress(got, total)`. */
export async function download(base, files, progress = () => {}) {
  const total = files.reduce((sum, f) => sum + f.bytes, 0);
  const got = files.map(() => 0);
  const one = async (f, n) => {
    const response = await fetch(base + f.name);
    if (!response.ok) throw new Error(`${f.name}: ${response.status} ${response.statusText}`);
    const parts = [];
    const reader = response.body.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      parts.push(value);
      got[n] += value.length;
      progress(got.reduce((a, b) => a + b, 0), total);
    }
    if (got[n] !== f.bytes) throw new Error(`${f.name}: ${got[n]} of ${f.bytes} bytes came`);
    const all = new Uint8Array(got[n]);
    let at = 0;
    for (const part of parts) {
      all.set(part, at);
      at += part.length;
    }
    return all;
  };
  return Promise.all(files.map(one));
}

// Keys as xterm sends them.
const LETTERS = { ArrowUp: "A", ArrowDown: "B", ArrowRight: "C", ArrowLeft: "D", Home: "H", End: "F" };
const FUNCTIONS = { F1: "P", F2: "Q", F3: "R", F4: "S" };
const NUMBERS = {
  Insert: 2, Delete: 3, PageUp: 5, PageDown: 6,
  F5: 15, F6: 17, F7: 18, F8: 19, F9: 20, F10: 21, F11: 23, F12: 24,
};
const PLAIN = { Enter: "\r", Backspace: "\x7f", Tab: "\t", Escape: "\x1b" };

/** What a key sends, "" for none. `key`: a KeyboardEvent's, or like one. */
export function keySends({ key, code = "", shiftKey = false, altKey = false, ctrlKey = false, altGraph = false }) {
  const mods = 1 + (shiftKey ? 1 : 0) + (altKey ? 2 : 0) + (ctrlKey ? 4 : 0);
  if (key === "Tab" && shiftKey) return "\x1b[Z";
  if (LETTERS[key] || FUNCTIONS[key]) {
    const end = LETTERS[key] ?? FUNCTIONS[key];
    if (mods > 1) return `\x1b[1;${mods}${end}`;
    return (LETTERS[key] ? "\x1b[" : "\x1bO") + end;
  }
  if (NUMBERS[key]) return `\x1b[${NUMBERS[key]}${mods > 1 ? `;${mods}` : ""}~`;
  if (PLAIN[key]) return (altKey ? "\x1b" : "") + PLAIN[key];
  if ([...key].length !== 1) return "";
  if (altGraph) return key;
  // With Alt (Option), some systems have other characters on the letters.
  const letter = /^Key[A-Z]$/.test(code) && key.charCodeAt(0) > 126 ? code[3].toLowerCase() : key;
  if (ctrlKey) {
    const c = letter.toUpperCase().charCodeAt(0);
    if (c === 32) return "\0";
    if (c < 0x40 || c > 0x5f) return "";
    return (altKey ? "\x1b" : "") + String.fromCharCode(c & 0x1f);
  }
  return (altKey ? "\x1b" : "") + (altKey ? letter : key);
}

const LONG_PRESS = 500; // ms
const FAR = 10; // the page's pixels a finger may move in a tap

/**
 * Starts it. `files`: the module's bytes and the programs' by their names.
 * `field`: a text field for a phone's keyboard, if there is one. What comes
 * back sends and asks; `on` hears `log(text)`, `running(what)`, `died(why)`
 * and `text(screen)`.
 */
export function mount({ canvas, field, module, programs, worker, still = false, first = DEMONSTRATION, on = {} }) {
  const buffer = typeof SharedArrayBuffer === "function" ? new SharedArrayBuffer(WIRE_BYTES) : null;
  const context = canvas.getContext("2d", { alpha: false });
  canvas.width = WIDTH;
  canvas.height = HEIGHT;
  const thread = new Worker(worker ?? new URL("./micro-worker.mjs", import.meta.url), { type: "module" });
  const wire = buffer ? new Wire(buffer) : new Post(thread);
  const state = { frames: 0, text: "", running: 0, died: null };
  const died = (why) => {
    if (state.died) return;
    state.died = why;
    console.error(`gala micro: ${why}`);
    on.died?.(why);
  };
  thread.onmessage = ({ data }) => {
    if (data.frame) {
      const { first, rows, pixels, windows, text } = data.frame;
      context.putImageData(new ImageData(new Uint8ClampedArray(pixels), WIDTH, rows), 0, first);
      canvas.style.cursor = windows ? "none" : "";
      state.frames++;
      if (text !== state.text) on.text?.((state.text = text));
    } else if (data.log !== undefined) {
      console.log(data.log.trimEnd());
      on.log?.(data.log);
    } else if (data.running !== undefined) {
      on.running?.((state.running = data.running));
    } else if (data.died !== undefined) {
      died(data.died);
    }
  };
  thread.onerror = (e) => died(e.message || "its Worker did not start");
  thread.postMessage({ module, programs, buffer, still, first });

  const over = new AbortController();
  const listen = (target, name, what, options) =>
    target.addEventListener(name, what, { ...options, signal: over.signal });

  const encoder = new TextEncoder();
  const send = (text) => wire.type(encoder.encode(text));

  // The keyboard. One-shot modifiers are the buttons' for phones.
  const held = { ctrlKey: false, altKey: false };
  const press = (event) => {
    const sends = keySends({
      key: event.key,
      code: event.code,
      shiftKey: event.shiftKey,
      altKey: event.altKey || held.altKey,
      ctrlKey: event.ctrlKey || held.ctrlKey,
      altGraph: event.getModifierState?.("AltGraph") ?? false,
    });
    if (sends) {
      held.ctrlKey = held.altKey = false;
      on.held?.(held);
      send(sends);
    }
    return sends !== "";
  };
  const keydown = (e) => {
    if (e.isComposing || e.metaKey) return;
    // The browser's own: reload, full screen, tools, and pasting.
    if (["F5", "F11", "F12"].includes(e.key) || (e.ctrlKey && e.shiftKey && e.key.toLowerCase() === "v")) return;
    if (e.key === "Escape" && e.shiftKey) {
      on.leave?.();
      e.preventDefault();
      return;
    }
    if (press(e)) e.preventDefault();
  };
  const paste = (e) => {
    const text = e.clipboardData?.getData("text/plain");
    if (text) send(text.replace(/\r\n?|\n/g, "\r"));
    e.preventDefault();
  };
  listen(canvas, "keydown", keydown);
  listen(canvas, "paste", paste);
  if (field) {
    // A phone's keyboard says little in its key events: what it did to the
    // field says it, while it composes a word too. The field always has
    // something to delete.
    const START = "\u00a0\u00a0";
    let had = START;
    const empty = () => {
      field.value = had = START;
      field.setSelectionRange(START.length, START.length);
    };
    const typed = (e) => {
      const has = field.value;
      let same = 0;
      while (same < had.length && has[same] === had[same]) same++;
      for (let n = same; n < had.length; n++) press({ key: "Backspace" });
      for (const key of has.slice(same)) press({ key: key === "\n" ? "Enter" : key === "\u00a0" ? " " : key });
      had = has;
      if (!e.isComposing) empty();
    };
    empty();
    listen(field, "keydown", keydown);
    listen(field, "paste", paste);
    listen(field, "focus", empty);
    listen(field, "input", typed);
    listen(field, "compositionend", empty);
  }

  // The pointer. A finger's tap is a click, held longer the right button's.
  const place = (e) => {
    const r = canvas.getBoundingClientRect();
    const within = (v, size) => Math.min(size - 1, Math.max(0, Math.floor(v)));
    return [
      within(((e.clientX - r.left) * WIDTH) / r.width, WIDTH),
      within(((e.clientY - r.top) * HEIGHT) / r.height, HEIGHT),
    ];
  };
  const click = (button, at) => {
    wire.point(35, ...at, true);
    wire.point(button, ...at, true);
    wire.point(button, ...at, false);
  };
  let button = null;
  let finger = null;
  listen(canvas, "pointerdown", (e) => {
    const at = place(e);
    if (e.pointerType === "touch") {
      if (!e.isPrimary) return;
      finger = { x: e.clientX, y: e.clientY, at };
      finger.timer = setTimeout(() => {
        finger = null;
        navigator.vibrate?.(20);
        click(2, at);
      }, LONG_PRESS);
      return;
    }
    if (button !== null || e.button > 2) return;
    button = e.button;
    canvas.setPointerCapture(e.pointerId);
    wire.point(button, ...at, true);
  });
  listen(canvas, "pointermove", (e) => {
    if (e.pointerType !== "touch") {
      wire.point(button === null ? 35 : 32 + button, ...place(e), true);
    } else if (finger && Math.hypot(e.clientX - finger.x, e.clientY - finger.y) > FAR) {
      clearTimeout(finger.timer);
      finger = null;
    }
  });
  const up = (e) => {
    if (e.pointerType === "touch") {
      if (!finger) return;
      clearTimeout(finger.timer);
      if (e.type === "pointerup") click(0, finger.at);
      finger = null;
    } else if (button !== null) {
      wire.point(button, ...place(e), false);
      button = null;
    }
  };
  listen(canvas, "pointerup", up);
  listen(canvas, "pointercancel", up);
  listen(canvas, "contextmenu", (e) => e.preventDefault());
  let turned = 0;
  listen(
    canvas,
    "wheel",
    (e) => {
      // The page scrolls until the screen was asked for.
      if (document.activeElement !== canvas) return;
      e.preventDefault();
      turned += e.deltaMode === 0 ? e.deltaY / 40 : e.deltaY;
      for (; Math.abs(turned) >= 1; turned -= Math.sign(turned)) {
        wire.point(turned < 0 ? 64 : 65, ...place(e), true);
      }
    },
    { passive: false },
  );

  const visibility = () => wire.hide(document.hidden);
  listen(document, "visibilitychange", visibility);
  visibility();

  return {
    state,
    send,
    press,
    held,
    /** The demonstration, or program `n` + 2. */
    ask: (what) => wire.ask(what),
    /** Ends it, and what it listens to: `mount` starts another. */
    stop() {
      over.abort();
      thread.terminate();
    },
  };
}
