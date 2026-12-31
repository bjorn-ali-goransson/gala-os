// The Worker that gala micro runs in (micro.mjs starts it): the module's
// imports, and its one call, which never returns.
import { Wire, WIRE_BYTES } from "./micro.mjs";

/** Instantiates the module: its exports, and `run(still, first)`'s imports
 * hooked to `wire` and `post`. Node's check (micro-check.mjs) uses it, too. */
export async function load({ module, programs, wire, post }) {
  let memory;
  const text = new TextDecoder();
  const bytes = (at, len) => new Uint8Array(memory.buffer, at, len);
  const say = (at, len) => text.decode(bytes(at, len));
  let line = "";
  const imports = {
    now: () => wire.now(),
    wait: wire.wait instanceof (WebAssembly.Suspending ?? Array) ? wire.wait : (ms) => wire.wait(ms),
    wanted: () => wire.wanted(),
    take_wanted: () => wire.takeWanted(),
    running: (what) => post({ running: what }),
    read: (to, room) => wire.read(bytes(to, room)),
    pointer: (to) => wire.pointer(new Uint32Array(memory.buffer, to, 4)),
    present(at, first, rows, windows, textAt, len) {
      const pixels = bytes(at + first * 640 * 4, rows * 640 * 4).slice().buffer;
      post({ frame: { first, rows, pixels, windows: windows !== 0, text: say(textAt, len) } }, [pixels]);
    },
    log(at, len) {
      line += say(at, len);
      const end = line.lastIndexOf("\n") + 1;
      if (end) post({ log: line.slice(0, end).replaceAll("\r", "") });
      line = line.slice(end);
    },
    died: (at, len) => post({ died: say(at, len) }),
  };
  const { instance } = await WebAssembly.instantiate(module, { page: imports });
  const { exports } = instance;
  memory = exports.memory;
  programs.forEach((file, n) => {
    if (!file) return;
    const at = exports.program_room(n, file.length);
    bytes(at, file.length).set(file);
  });
  return exports;
}

/** A wire whose `wait` is a promise, for a module that can be suspended:
 * `call` does what the page asks for between two waits. */
class Suspended extends Wire {
  constructor() {
    super(new ArrayBuffer(WIRE_BYTES));
    this.woken = () => {};
    this.wait = new WebAssembly.Suspending((ms) => this.sleep(ms));
  }
  call(name, args) {
    this[name](...args);
    this.woken();
  }
  async sleep(ms) {
    const until = this.now() + ms;
    const next = (ms) =>
      new Promise((ok) => {
        this.woken = ok;
        if (ms < 2 ** 31) setTimeout(ok, ms);
      });
    while (this.seen === this.words[0] && this.now() < until) await next(until - this.now());
    this.seen = this.words[0];
    const since = performance.now();
    while (this.words[2]) await next(Infinity);
    this.lost += performance.now() - since;
  }
  // It is hidden only while it sleeps.
  pause() {}
}

let suspended = null;
globalThis.addEventListener?.("message", async ({ data }) => {
  if (data.call) return suspended?.call(data.call, data.args);
  const post = (message, moved) => postMessage(message, moved);
  try {
    if (!data.buffer) suspended = new Suspended();
    const wire = suspended ?? new Wire(data.buffer);
    const exports = await load({ ...data, wire, post });
    const run = suspended ? WebAssembly.promising(exports.run) : exports.run;
    await run(data.still ? 1 : 0, data.first);
  } catch (e) {
    // A trap, or a module that does not fit: its stack names functions.
    console.error(e);
    post({ log: `web: the module stopped: ${e.stack ?? e}\n` });
    post({ died: String(e.message ?? e) });
  }
});
