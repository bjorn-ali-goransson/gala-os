// The Worker's side of kernel/x64wasm (kernel/src/web/jit.rs): the
// modules the translator makes from a program's x86-64 code, compiled
// and instantiated on the kernel's own shared memory and placed in this
// Worker's function table, which the kernel calls them through.
//
// One kernel instance per Worker, so one table per Worker: a module is
// compiled once per Worker that runs it (module ids are global, so a
// Worker the pool hands to another thread keeps what it compiled).
//
// Compiling: V8 compiles a module's functions at their first call, not
// in `new WebAssembly.Module` or `WebAssembly.compile` (which only
// validate), so a module is warmed before it is installed: an instance
// of it on a scratch memory of its own calls each function once in a way
// that returns at once (`warm`). Where that happens is the point:
// - on the thread (the fallback: one Worker per thread, a page without
//   JSPI, `x64wasm_compile=thread`): `gala_jit_bind` compiles, warms and
//   installs synchronously while the thread waits (0.2-2 ms a module).
// - off it (Workers as CPUs): this Worker's compile Worker
//   (x64wasm-compile.mjs) compiles and warms the module and posts it
//   back, the thread running the region in the interpreter meanwhile.
//   Compiled code belongs to the module, so the instance made here from
//   the posted module runs without compiling anything.
//
// worker.mjs adds `jitImports(...)` to its `gala` imports; the kernel is
// linked with `--export-table --growable-table` (xtask's
// `wasm_rustflags`), so the table is `exports.__indirect_function_table`
// and can grow. The page bundle carries this file and the compile
// Worker's (xtask's PAGE_LOADER).
//
// Imports given to the kernel:
//   gala_jit_bind(id, ptr, len, words) -> slot   module `id`'s `run` in
//     the table: its slot. From the `len` bytes at `ptr` (read only when
//     this Worker has not got the module; len 0 when the kernel asked
//     for it before). `words` 0: compiled here, now (0 if it does not
//     compile or instantiate: the reason in the log, a translator bug).
//     Else the address of the processor's two arrival words (jit.rs
//     `ARRIVALS`): the module goes to the compile Worker and PENDING_NEW
//     comes back (PENDING while it is still in flight); once it arrived,
//     the next bind installs it. A module is put in the table only at
//     the request of a lookup that found it live.
//   gala_jit_drop(id) -> 1 if it was in flight, or arrived and not yet
//     installed (then it never is: a region dropped while compiling),
//     else 0; its slot freed for the next.
//   gala_jit_receive(words)   (a `WebAssembly.Suspending` on a
//     processor's Worker, `receive` below) the thread's stack suspends
//     until this Worker took a module that had arrived: its event loop,
//     where a posted module is received, runs meanwhile.

// What gala_jit_bind returns while a module is compiled off the thread
// (as u32: u32::MAX asked now, u32::MAX - 1 asked before).
export const PENDING_NEW = -1;
export const PENDING = -2;

// A processor's arrival words (32-bit, from `words`): modules the compile
// Worker posted and this Worker has not taken yet (the compile Worker
// adds one after posting, this Worker takes one away: it may go below 0
// for a moment); modules taken (arrived and made ready, refused, or found
// dropped), which tells a thread to ask again for those it waits on.
const ARRIVING = 0;
const TAKEN = 1;

// Calls each of a module's functions once, which makes V8 compile them:
// `run` with a block index out of its range (-1) leaves at once by its
// BAD exit, reading and writing only the context block at 0 of `scratch`
// (a memory of its own: warming touches nothing of the kernel's);
// `status` and `mulhu` are pure.
export function warm(module, scratch) {
  const e = new WebAssembly.Instance(module, { env: { memory: scratch } }).exports;
  if (typeof e.run === 'function') e.run(0, -1);
  if (typeof e.status === 'function') e.status(0, 0, 0n, 0n, 0n, 0n, 0n);
  if (typeof e.mulhu === 'function') e.mulhu(0n, 0n);
}

export function scratchMemory() {
  return new WebAssembly.Memory({ initial: 1, maximum: 1, shared: true });
}

// `compiler`: null (every module compiled on the thread), or a function
// that makes this Worker's compile Worker, as `compilerOf` does.
export function jitImports({ memory, table, log, compiler = null }) {
  // Module id -> its slot in the table.
  const slots = new Map();
  // Slots freed, reused before the table grows.
  const free = [];
  // Compiling off the thread: id -> the arrival words' address while in
  // flight; id -> its instance once arrived (not in the table yet).
  const inflight = new Map();
  const ready = new Map();
  // Ids refused off the thread (their bind answers 0).
  const refused = new Set();
  // The thread's waits for an arrival (`receive`).
  const waiters = [];
  let scratch = null;
  let worker = null;
  let broken = false;
  // On the thread: compiled, their bytes and time (compile, warm,
  // instance, table). Off it: handed to the compile Worker, posted back,
  // dropped while in flight or before installed (stale), the compile
  // Worker's time and this Worker's for taking them.
  const stats = {
    compiled: 0, bytes: 0, refused: 0, dropped: 0, ms: 0,
    off: 0, offBytes: 0, arrived: 0, stale: 0, workerMs: 0, takeMs: 0,
  };

  const tableOf = () => {
    const t = table();
    if (!t) throw new Error('x64wasm: the kernel exports no function table (--export-table)');
    return t;
  };
  const i32 = () => new Int32Array(memory.buffer);
  const wake = () => {
    for (const w of waiters.splice(0)) w(1);
  };

  const install = (id, instance) => {
    const t = tableOf();
    const slot = free.length ? free.pop() : t.grow(1);
    t.set(slot, instance.exports.run);
    slots.set(id, slot);
    return slot;
  };

  // A module posted back: ready for its next bind, refused, or dropped
  // while in flight (left to the collector, never installed).
  const arrive = ({ id, module, error, ms, words }) => {
    const started = performance.now();
    stats.arrived++;
    stats.workerMs += ms ?? 0;
    if (inflight.delete(id)) {
      try {
        if (error !== undefined) throw new Error(`its compile Worker: ${error}`);
        ready.set(id, new WebAssembly.Instance(module, { env: { memory } }));
      } catch (e) {
        refused.add(id);
        stats.refused++;
        log(`x64wasm: module ${id} refused by this Worker: ${e instanceof Error ? e.message : e}\n`);
      }
    }
    stats.takeMs += performance.now() - started;
    const at = words >>> 2;
    Atomics.sub(i32(), at + ARRIVING, 1);
    Atomics.add(i32(), at + TAKEN, 1);
    wake();
  };

  // The compile Worker, made by `start` (a processor's Worker, at its
  // start: a Worker takes tens of milliseconds to come up, which a
  // program's first hot regions would wait through interpreted) or at
  // the first module compiled off the thread; null when there is none
  // (then every module compiles here).
  const compileWorker = () => {
    if (worker || broken || !compiler) return worker;
    try {
      worker = compiler();
      worker.listen(arrive);
      worker.failed((e) => {
        broken = true;
        worker = null;
        log(`x64wasm: the compile Worker failed (${e instanceof Error ? e.message : e}); modules` +
          ` compile on the thread from now on, the ${inflight.size} in flight when asked again\n`);
        // Their threads ask again (TAKEN moved) and get 0 once, then
        // compile them here with their bytes.
        for (const [, words] of inflight) Atomics.add(i32(), (words >>> 2) + TAKEN, 1);
        inflight.clear();
        wake();
      });
      worker.post({ t: 'init', memory });
    } catch (e) {
      broken = true;
      worker = null;
      log(`x64wasm: no compile Worker (${e instanceof Error ? e.message : e}); modules compile` +
        ' on the thread\n');
    }
    return worker;
  };

  // Compiles, warms and installs module `id` here, now.
  const bindHere = (id, ptr, len) => {
    const started = performance.now();
    try {
      // A copy: compilation takes no view of shared memory, and the
      // kernel may reuse the bytes' memory once this returns.
      const bytes = new Uint8Array(memory.buffer, ptr >>> 0, len >>> 0).slice();
      const module = new WebAssembly.Module(bytes);
      scratch ??= scratchMemory();
      warm(module, scratch);
      const slot = install(id, new WebAssembly.Instance(module, { env: { memory } }));
      stats.compiled++;
      stats.bytes += bytes.length;
      stats.ms += performance.now() - started;
      return slot;
    } catch (e) {
      stats.refused++;
      log(`x64wasm: module ${id} (${len} bytes) refused by this Worker: ${e instanceof Error ? e.message : e}\n`);
      return 0;
    }
  };

  return {
    stats,
    start: () => {
      compileWorker();
    },
    // gala_jit_receive's function (worker.mjs wraps it in a
    // WebAssembly.Suspending on a processor's Worker): a promise that
    // settles at this Worker's next arrival when one is on its way, at
    // once when none is.
    receive: (words) => {
      if (Atomics.load(i32(), (words >>> 2) + ARRIVING) <= 0) return Promise.resolve(0);
      return new Promise((r) => waiters.push(r));
    },
    imports: {
      gala_jit_bind: (id, ptr, len, words) => {
        const known = slots.get(id);
        if (known !== undefined) return known;
        const made = ready.get(id);
        if (made !== undefined) {
          ready.delete(id);
          return install(id, made);
        }
        if (inflight.has(id)) return PENDING;
        if (refused.has(id) || len >>> 0 === 0) return 0;
        if (words >>> 0 !== 0 && compileWorker()) {
          // A copy, its buffer handed to the compile Worker.
          const bytes = new Uint8Array(memory.buffer, ptr >>> 0, len >>> 0).slice();
          inflight.set(id, words >>> 0);
          stats.off++;
          stats.offBytes += bytes.length;
          worker.post({ t: 'compile', id, bytes, words: words >>> 0 }, [bytes.buffer]);
          return PENDING_NEW;
        }
        return bindHere(id, ptr, len);
      },
      gala_jit_drop: (id) => {
        if (inflight.delete(id) || ready.delete(id)) {
          stats.stale++;
          return 1;
        }
        refused.delete(id);
        const slot = slots.get(id);
        if (slot === undefined) return 0;
        slots.delete(id);
        tableOf().set(slot, null);
        free.push(slot);
        stats.dropped++;
        return 0;
      },
    },
  };
}

// The `compiler` of jitImports for this host: `make(url)` makes a Worker
// (Node's worker_threads, a browser's module Worker).
export function compilerOf(make, isNode) {
  return () => {
    const w = make(new URL('./x64wasm-compile.mjs', import.meta.url));
    // Node: the compile Worker does not keep the process alive.
    if (isNode) w.unref?.();
    return {
      post: (m, transfer) => w.postMessage(m, transfer ?? []),
      listen: (fn) => (isNode ? w.on('message', fn) : w.addEventListener('message', (e) => fn(e.data))),
      failed: (fn) => (isNode ? w.on('error', fn) : w.addEventListener('error', (e) => fn(e.message ?? e))),
    };
  };
}
