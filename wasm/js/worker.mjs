// One kernel thread (ROADMAP WA; docs/GALA_WEB.md "Threads"): this Worker
// instantiates the module on the page's shared memory with the imports
// of module `gala` (kernel/src/web/js.rs), becomes its thread (its stack
// pointer and thread-local storage) and runs it: gala_boot on the boot
// Worker, gala_thread_start(id) on the others. A thread that ends
// (gala_thread_exit) or traps tells the page, which closes the Worker.
//
// A pool Worker (`poolNumber` in its first message: gala.mjs "POOL")
// instantiates the module at once and waits for a thread to be offered,
// then runs it as any other.
//
// A processor's Worker (`processor` in its first message: Workers as
// CPUs, kernel/src/web/cpus.rs) runs program threads one at a time,
// whichever holds its processor (`cpuLoop`), each on a stack of its own
// through JSPI: a thread that gives the processor up suspends its stack
// in the import `gala_cpu_switch` (a `WebAssembly.Suspending`), and the
// loop runs the next.
//
// Runs in Node's worker_threads and in a browser's module Worker alike.

import { POOL, joinMemory, poolOffer, poolTake } from './gala.mjs';
import { compilerOf, jitImports } from './x64wasm.mjs';

const isNode = typeof process !== 'undefined' && !!process.versions?.node;
let post;
let writeLog;
// Node: programs' console output, written as the log is (in order with
// it, never behind a run's end); a page: posted to its main thread.
let writeOut = null;
// Makes a Worker from a module's URL (a processor's Worker makes its
// compile Worker: x64wasm.mjs `compilerOf`).
let makeWorker;
if (isNode) {
  const { parentPort, Worker: NodeWorker } = await import('node:worker_threads');
  makeWorker = (url) => new NodeWorker(url);
  const fs = await import('node:fs');
  post = (m) => parentPort.postMessage(m);
  parentPort.once('message', (m) => run(m));
  // Straight to standard error, synchronously: a line is never lost when
  // a thread traps or the process ends, and lines of threads never mix.
  // Standard error may be a non-blocking pipe (xtask reads it): a write
  // it cannot take yet (EAGAIN) waits a millisecond and goes on with the
  // rest, rather than throwing out of the kernel.
  const pause = new Int32Array(new SharedArrayBuffer(4));
  writeOut = (data) => {
    const bytes = typeof data === 'string' ? new TextEncoder().encode(data) : data;
    for (let at = 0; at < bytes.length;) {
      try {
        at += fs.writeSync(2, bytes, at, bytes.length - at);
      } catch (e) {
        if (e?.code !== 'EAGAIN') throw e;
        Atomics.wait(pause, 0, 0, 1);
      }
    }
  };
  writeLog = writeOut;
} else {
  makeWorker = (url) => new Worker(url, { type: 'module' });
  post = (m) => self.postMessage(m);
  self.addEventListener('message', (e) => run(e.data), { once: true });
  writeLog = (text) => post({ t: 'log', text });
}

// What gala_thread_exit throws to leave the module, and what
// gala_thread_move throws to end a thread's stack for it to move to
// another processor's Worker.
const EXIT = Symbol('gala thread exit');
const MOVE = Symbol('gala thread move');

// A program thread's launch block (kernel/src/web/threads.rs `Launch`),
// in 32-bit words: the thread, its stack's top, its storage, how it
// starts (0: fresh, 1: restart from its kept state), whether a stack of
// it lives.
const LAUNCH = { tid: 0, top: 1, tls: 2, state: 3, live: 4 };

// An idle processor's Worker waits for a parked thread's deadline with
// Atomics.waitAsync until this many milliseconds before it, then blocks
// for the rest (`idleWait`).
const EXACT_MS = 1.5;

function run(init) {
  const { module, memory, pool, poolSize, cmdline, origin, cpus, boot, poolNumber, bundle, worker, processor, runAt, jspi } = init;
  let { id, stackTop, tls, name } = init;
  if (poolNumber !== undefined) name = `pool Worker ${poolNumber}`;
  if (processor !== undefined) name = `processor ${processor}'s Worker`;
  // A processor's Worker: the thread running on it now (its id), the
  // stacks suspended on it (thread id -> { sp, tls, resume }), and the
  // end of the current turn (`cpuLoop`).
  let current = null;
  const suspended = new Map();
  let endTurn = null;
  // Program threads that blocked this processor's Worker in Atomics.wait
  // (each said once).
  const blockedWarned = new Set();
  let exports;
  let words;
  let bytesView;
  const u8 = () => {
    if (!bytesView || bytesView.buffer.byteLength !== memory.buffer.byteLength) {
      bytesView = new Uint8Array(memory.buffer);
    }
    return bytesView;
  };
  const i32 = () => {
    if (!words || words.buffer.byteLength !== memory.buffer.byteLength) {
      words = new Int32Array(memory.buffer);
    }
    return words;
  };
  const decoder = new TextDecoder();
  // A copy first: TextDecoder and getRandomValues take no shared memory.
  const text = (p, n) => decoder.decode(u8().slice(p >>> 0, (p >>> 0) + (n >>> 0)));
  const encoded = new TextEncoder().encode(cmdline);

  // Translated x86-64 code: modules in this Worker's function table. A
  // processor's Worker compiles them off its threads, in a compile Worker
  // of its own (x64wasm.mjs); every other Worker on its thread.
  const cpuWorker = processor !== undefined && jspi;
  const jit = jitImports({
    memory,
    table: () => exports?.__indirect_function_table,
    log: writeLog,
    compiler: cpuWorker ? compilerOf(makeWorker, isNode) : null,
  });
  const gala = {
    ...jit.imports,
    gala_log: (p, n) => writeLog(text(p, n)),
    gala_out: (p, n) => {
      const bytes = u8().slice(p >>> 0, (p >>> 0) + (n >>> 0));
      if (writeOut) writeOut(bytes);
      else post({ t: 'out', bytes });
    },
    gala_now_ns: () => (performance.timeOrigin + performance.now() - origin) * 1e6,
    gala_unix_ms: () => Date.now(),
    gala_random: (p, n) => {
      const c = globalThis.crypto;
      if (!c?.getRandomValues) return 0;
      const buf = new Uint8Array(n >>> 0);
      for (let at = 0; at < buf.length; at += 65536) {
        c.getRandomValues(buf.subarray(at, Math.min(buf.length, at + 65536)));
      }
      u8().set(buf, p >>> 0);
      return 1;
    },
    gala_cpus: () => cpus,
    gala_cmdline: (p, cap) => {
      u8().set(encoded.subarray(0, cap >>> 0), p >>> 0);
      return encoded.length;
    },
    gala_tls_size: () => exports.__tls_size.value,
    gala_tls_align: () => exports.__tls_align.value,
    // An idle started Worker of the pool if there is one (1), else a
    // new Worker from the page's main thread (2).
    gala_spawn: (tid, top, block, np, nl) => {
      const nameBytes = u8().slice(np >>> 0, (np >>> 0) + (nl >>> 0));
      if (poolOffer(pool, tid >>> 0, top >>> 0, block >>> 0, nameBytes)) return 1;
      post({ t: 'spawn', id: tid >>> 0, stackTop: top >>> 0, tls: block >>> 0, name: text(np, nl) });
      return 2;
    },
    gala_thread_exit: () => {
      throw EXIT;
    },
    gala_wait: (addr, expected, ms) => {
      if (current !== null && !blockedWarned.has(current)) {
        // A wait that does not give the processor up: every thread of
        // this Worker waits with it.
        blockedWarned.add(current);
        writeLog(`web: thread ${current} blocks ${name} in Atomics.wait (a wait that does not` +
          ` park: the Worker's other threads wait with it)\n`);
      }
      const r = Atomics.wait(i32(), (addr >>> 0) >>> 2, expected | 0, ms < 0 ? Infinity : ms);
      return r === 'ok' ? 0 : r === 'not-equal' ? 1 : 2;
    },
    gala_notify: (addr) => {
      Atomics.notify(i32(), (addr >>> 0) >>> 2);
    },
    gala_web_block: (addr) => post({ t: 'block', addr: addr >>> 0 }),
    // The page's file bundle (kernel/src/web/bundle.rs): the boot
    // Worker's alone.
    gala_bundle_size: () => (bundle ? bundle.byteLength : 0),
    gala_bundle_read: (p, offset, n) => {
      if (!bundle || offset < 0 || offset + (n >>> 0) > bundle.byteLength) return 0;
      u8().set(bundle.subarray(offset, offset + (n >>> 0)), p >>> 0);
      return 1;
    },
    gala_run_done: (status) => post({ t: 'done', status: status >>> 0 }),
    // Workers as CPUs (kernel/src/web/cpus.rs).
    gala_jspi: () => (jspi ? 1 : 0),
    gala_cpu_workers: (n, run) => post({ t: 'cpus', n: n >>> 0, runAt: run >>> 0 }),
    gala_cpu_switch: processor !== undefined && jspi
      ? new WebAssembly.Suspending((due, word, expected) => cpuSwitch(due, word, expected))
      : () => {
        throw new Error(`gala_cpu_switch on ${name}, which is no processor's Worker`);
      },
    gala_thread_move: () => {
      throw MOVE;
    },
    // A thread waiting for a module compiled off it lets this Worker take
    // what arrived (x64wasm.mjs): its stack suspends, the event loop
    // runs.
    gala_jit_receive: cpuWorker
      ? new WebAssembly.Suspending((words) => jit.receive(words))
      : () => {
        throw new Error(`gala_jit_receive on ${name}, which compiles on its threads`);
      },
    // HTTP the page's fetch carries (http.mjs, on the main thread): the
    // request's bytes copied now; the answer comes in the exchange's
    // words, which the kernel thread waits on.
    gala_http: (op, x, data, len, p, n) => {
      const bytes = len >>> 0 ? u8().slice(data >>> 0, (data >>> 0) + (len >>> 0)) : null;
      post({ t: 'http', op: op >>> 0, x: x >>> 0, bytes, p: p >>> 0, n: n >>> 0 });
    },
  };

  let instance;
  try {
    instance = new WebAssembly.Instance(module, { env: { memory }, gala });
  } catch (e) {
    const message = e instanceof Error ? `${e.message}\n${e.stack ?? ''}` : String(e);
    writeLog(`web: Worker ${worker} (${name}) could not instantiate the module: ${message}\n`);
    post({ t: 'trap', id, name, message });
    return;
  }
  exports = instance.exports;
  // The shared memory's size as this Worker sees it and as the kernel's
  // heap grew it (kernel/src/web/memory.rs `grown_to`). Logged from here,
  // not by the kernel: a Worker behind the heap traps in the kernel's own
  // formatting (a memcpy onto its stack).
  const heapEnd = () => exports.gala_memory_end() >>> 0;
  const memoryLine = () => `this Worker sees the shared memory at ${memory.buffer.byteLength}` +
    ` bytes, the kernel's heap grew it to ${heapEnd()}`;
  // Before any thread runs here: from now on this Worker sees every grow
  // (gala.mjs `joinMemory`). One that instantiated behind the heap says
  // so (the engine's gap the join closes), and what the join made of it.
  const behind = memory.buffer.byteLength < heapEnd() ? memoryLine() : null;
  joinMemory(memory);
  if (behind) {
    writeLog(`web: Worker ${worker} (${name}) instantiated the module behind the heap: ${behind};` +
      ` joined, ${memoryLine()}\n`);
  }
  if (processor !== undefined) {
    // Its compile Worker comes up while the boot goes on.
    if (cpuWorker) jit.start();
    cpuLoop().catch((e) => {
      writeLog(`web: ${name} stopped: ${e instanceof Error ? `${e.message}\n${e.stack ?? ''}` : e}\n`);
      post({ t: 'trap', id: current ?? 0, name, message: String(e) });
    });
    return;
  }

  // A pool Worker waits for its first thread; every Worker whose thread
  // ended goes back to the pool while it has fewer than `poolSize` idle
  // (the instance serves the next thread as a new one would: a thread is
  // its stack pointer and storage, set below, and the module has no other
  // per-thread state), else it ends.
  let waiting = poolNumber !== undefined;
  for (;;) {
    if (waiting) {
      ({ id, stackTop, tls, name } = poolTake(pool, () => post({ t: 'idle', worker })));
      post({ t: 'took', worker, id, name });
    }
    // Where the thread's start stands, for a trap before it ran (its
    // storage's address and size against the memory this Worker sees).
    let started = false;
    let live = 0;
    try {
      if (boot) {
        // The module's own stack (the stack pointer's initial value) and a
        // static block for its thread-local storage.
        const size = exports.__tls_size.value;
        const block = exports.gala_boot_tls(size);
        if (!block) throw new Error(`the boot thread's storage does not fit its ${size} bytes`);
        exports.__wasm_init_tls(block);
        exports.gala_boot();
      } else {
        // Its stack, its storage and what the heap handed out must be in
        // this Worker's view (joinMemory); none is expected short of it.
        const needs = Math.max(stackTop >>> 0, (tls >>> 0) + exports.__tls_size.value);
        if (memory.buffer.byteLength < Math.max(needs, heapEnd())) {
          writeLog(`web: thread ${id} (${name}) starts on Worker ${worker} behind the memory` +
            ` (its stack and storage up to ${needs} bytes): ${memoryLine()}\n`);
        }
        exports.__stack_pointer.value = stackTop;
        exports.__wasm_init_tls(tls);
        // The word to clear once this Worker left the thread's stack
        // (the kernel frees the stack then: threads.rs `reclaim`).
        live = exports.gala_thread_live(id) >>> 0;
        started = true;
        exports.gala_thread_start(id);
      }
    } catch (e) {
      if (e === EXIT && live) {
        // Unwound out of the module: its stack and storage are the
        // kernel's to free.
        Atomics.store(i32(), live >>> 2, 0);
      }
      if (e !== EXIT) {
        const message = e instanceof Error ? `${e.message}\n${e.stack ?? ''}` : String(e);
        writeLog(`web: thread ${id} (${name}) trapped: ${message}\n`);
        // Where the thread stood: its stack pointer and storage now (the
        // boot thread's are the module's own), against the memory.
        const top = boot ? "the module's own stack" : `its stack's top at ${stackTop >>> 0}`;
        writeLog(`web: thread ${id} trapped ${started || boot ? 'on' : 'before it started on'}` +
          ` Worker ${worker}: its stack pointer at ${exports.__stack_pointer.value >>> 0} (${top}),` +
          ` its storage at ${exports.__tls_base.value >>> 0} (${exports.__tls_size.value} bytes);` +
          ` ${memoryLine()}\n`);
        post({ t: 'trap', id, name, message });
        return;
      }
    }
    const rejoin = !boot && Atomics.load(pool, POOL.idle) < poolSize;
    post({ t: 'exit', worker, id, rejoin });
    if (!rejoin) return;
    waiting = true;
  }

  // The running thread gives its processor up in the middle of the
  // kernel (`gala_cpu_switch`): its stack suspends here, with its stack
  // pointer and storage kept for its resumption, and this turn ends. A
  // parked thread's watch comes with it: when it is due (`due`, the
  // page's clock in ns as gala_now_ns gives it; 0: never) and the word it
  // waits on (`word`'s address, 0: none, while it holds `expected`). The
  // stack resumes with 0 when its processor's word names it (it holds the
  // processor), with 1 when this Worker, its processor free, saw its
  // watch due (it holds none: kernel/src/web/cpus.rs `park`).
  function cpuSwitch(due, word, expected) {
    const rec = {
      sp: exports.__stack_pointer.value,
      tls: exports.__tls_base.value,
      resume: null,
      due: due > 0 ? due : Infinity,
      word: (word >>> 0) >>> 2,
      expected: expected | 0,
      wordWait: null,
    };
    const resumed = new Promise((r) => { rec.resume = r; });
    suspended.set(current, rec);
    endTurn({ suspended: true });
    return resumed;
  }

  // The page's clock as gala_now_ns gives it (a function: the loop below
  // starts before this point of `run` is reached).
  function nowNs() {
    return (performance.timeOrigin + performance.now() - origin) * 1e6;
  }

  // A suspended stack whose watch is due now (its time came, or its word
  // no longer holds what it did), the earliest first; null if none.
  function dueWatch() {
    const now = nowNs();
    let found = null;
    for (const [tid, rec] of suspended) {
      const ready = rec.due <= now || (rec.word !== 0 && Atomics.load(i32(), rec.word) !== rec.expected);
      if (ready && (found === null || rec.due < found[1].due)) found = [tid, rec];
    }
    return found;
  }

  // Waits (without blocking this Worker's event loop, which resumes its
  // stacks) while the processor's word `index` holds 0 (free), at most
  // until the earliest watch's time or a watched word's change.
  async function idleWait(index) {
    let next = Infinity;
    const words = [];
    for (const rec of suspended.values()) {
      next = Math.min(next, rec.due);
      if (rec.word === 0) continue;
      if (rec.wordWait === null) {
        // Settled by any notify of the word: made again while it waits.
        const r = Atomics.waitAsync(i32(), rec.word, rec.expected);
        rec.wordWait = r.async ? r.value.then(() => { rec.wordWait = null; }) : Promise.resolve();
      }
      words.push(rec.wordWait);
    }
    const ms = next === Infinity ? Infinity : Math.max(0, (next - nowNs()) / 1e6);
    if (words.length === 0 && ms <= EXACT_MS) {
      // The last stretch blocks: an engine's waitAsync timeout comes late
      // by up to a millisecond (Node's event loop timers), Atomics.wait's
      // by tens of microseconds. Nothing else needs this Worker's event
      // loop meanwhile: no thread runs on it, and a grant ends the wait
      // (the processor's word changes).
      Atomics.wait(i32(), index, 0, ms);
      return;
    }
    const r = Atomics.waitAsync(i32(), index, 0, words.length ? ms : ms - EXACT_MS);
    if (!r.async) return;
    await (words.length ? Promise.race([r.value, ...words]) : r.value);
  }

  // Waits (as idleWait) while word `index` holds `value`.
  async function waitWhile(index, value) {
    const r = Atomics.waitAsync(i32(), index, value);
    if (r.async) await r.value;
  }

  // A processor's Worker: runs the thread its processor's word names
  // (`runAt`, kernel/src/web/cpus.rs `RUN`: the holder's launch block),
  // one turn at a time: a suspended stack of it resumed (its stack
  // pointer and storage set back first), or a fresh thread started (its
  // storage initialized), or a moved one restarted (its storage kept)
  // once no other stack of it lives. While the processor is free, a
  // parked thread's stack whose watch is due is resumed (for it to claim
  // itself and take its processor). A turn ends when the thread suspends
  // (it gave the processor up) or its stack ends (its end, or a move:
  // then its launch block's `live` is cleared for the Worker that
  // restarts it).
  async function cpuLoop() {
    const start = WebAssembly.promising(exports.gala_thread_start);
    const restart = WebAssembly.promising(exports.gala_thread_resume);
    const word = (runAt >>> 2) + processor;
    if (isNode) setInterval(() => {}, 1 << 30); // keeps the Worker alive between turns
    for (;;) {
      const at = Atomics.load(i32(), word) >>> 0;
      let turn;
      if (at === 0) {
        const due = dueWatch();
        if (due === null) {
          await idleWait(word);
          continue;
        }
        const [tid, rec] = due;
        turn = new Promise((r) => { endTurn = r; });
        suspended.delete(tid);
        current = tid;
        exports.__stack_pointer.value = rec.sp;
        exports.__tls_base.value = rec.tls;
        rec.resume(1);
      } else {
        const w = at >>> 2;
        const tid = Atomics.load(i32(), w + LAUNCH.tid) >>> 0;
        turn = new Promise((r) => { endTurn = r; });
        const rec = suspended.get(tid);
        if (rec) {
          suspended.delete(tid);
          current = tid;
          exports.__stack_pointer.value = rec.sp;
          exports.__tls_base.value = rec.tls;
          rec.resume(0);
        } else {
          // A moved thread: its stack on another Worker ends first.
          while (Atomics.load(i32(), w + LAUNCH.live) !== 0) await waitWhile(w + LAUNCH.live, 1);
          // Its processor is still its own: only it gives it up.
          const fresh = Atomics.load(i32(), w + LAUNCH.state) === 0;
          Atomics.store(i32(), w + LAUNCH.live, 1);
          current = tid;
          exports.__stack_pointer.value = Atomics.load(i32(), w + LAUNCH.top) >>> 0;
          const block = Atomics.load(i32(), w + LAUNCH.tls) >>> 0;
          if (fresh) exports.__wasm_init_tls(block);
          else exports.__tls_base.value = block;
          // Settles when this stack ends, whichever turn that is in.
          (fresh ? start : restart)(tid).then(
            () => endTurn({ tid, w, error: new Error('its entry returned') }),
            (error) => endTurn({ tid, w, error }),
          );
        }
      }
      const r = await turn;
      current = null;
      if (r.suspended) continue;
      Atomics.store(i32(), r.w + LAUNCH.live, 0);
      Atomics.notify(i32(), r.w + LAUNCH.live);
      if (r.error === MOVE) continue;
      if (r.error === EXIT) {
        post({ t: 'exit', worker, id: r.tid, rejoin: false, processor });
        continue;
      }
      const e = r.error;
      const message = e instanceof Error ? `${e.message}\n${e.stack ?? ''}` : String(e);
      if (typeof WebAssembly.SuspendError === 'function' && e instanceof WebAssembly.SuspendError) {
        writeLog(`web: thread ${r.tid} could not suspend its stack on ${name} (a host call between` +
          ` its start and its suspension, or an import that is not Suspending): ${message}\n`);
      } else {
        writeLog(`web: thread ${r.tid} trapped on ${name}: ${message}\n`);
      }
      writeLog(`web: thread ${r.tid} trapped on ${name}: its stack pointer at` +
        ` ${exports.__stack_pointer.value >>> 0}, its storage at ${exports.__tls_base.value >>> 0}` +
        ` (${exports.__tls_size.value} bytes); ${memoryLine()}\n`);
      post({ t: 'trap', id: r.tid, name, message });
      return;
    }
  }
}
