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
// Runs in Node's worker_threads and in a browser's module Worker alike.

import { POOL, joinMemory, poolOffer, poolTake } from './gala.mjs';
import { jitImports } from './x64wasm.mjs';

const isNode = typeof process !== 'undefined' && !!process.versions?.node;
let post;
let writeLog;
// Node: programs' console output, written as the log is (in order with
// it, never behind a run's end); a page: posted to its main thread.
let writeOut = null;
if (isNode) {
  const { parentPort } = await import('node:worker_threads');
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
  post = (m) => self.postMessage(m);
  self.addEventListener('message', (e) => run(e.data), { once: true });
  writeLog = (text) => post({ t: 'log', text });
}

// What gala_thread_exit throws to leave the module.
const EXIT = Symbol('gala thread exit');

function run(init) {
  const { module, memory, pool, poolSize, cmdline, origin, cpus, boot, poolNumber, bundle, worker } = init;
  let { id, stackTop, tls, name } = init;
  if (poolNumber !== undefined) name = `pool Worker ${poolNumber}`;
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

  // Translated x86-64 code: modules in this Worker's function table.
  const jit = jitImports({ memory, table: () => exports?.__indirect_function_table, log: writeLog });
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
        started = true;
        exports.gala_thread_start(id);
      }
    } catch (e) {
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
}
