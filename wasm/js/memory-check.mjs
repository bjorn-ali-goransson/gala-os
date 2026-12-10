// The shared memory as a newly made Worker sees it (docs/GALA_WEB.md
// "Threads", "Pitfalls"): what `cargo xtask wasm-test` checks before its
// scenarios. Usage: node wasm/js/memory-check.mjs [workers]
//
// Workers are made while another Worker grows the shared memory a page
// at a time (as the kernel's heap does during the boot, while the page
// makes its pool). Each instantiates a small module on the memory, half
// of them then join it as worker.mjs does (`joinMemory`, gala.mjs), and
// each samples, over its first 200 ms, the last byte of the size the
// grower last published with `memory.fill`: bulk memory operations are
// bounds-checked against the size this Worker's instance has seen, so a
// Worker that missed grows traps there although the memory is that big.
// A Worker that joined must never trap (exit status 1 if one did); those
// that did not show whether the engine still has the gap (Node 22's V8
// leaves a Worker deaf to other agents' grows for up to about 100 ms
// after it instantiated: typically a few of each 32).

import { Worker, isMainThread, parentPort, workerData } from 'node:worker_threads';
import { joinMemory } from './gala.mjs';

// (import "env" "memory" shared 1..16384) fill(addr, n): memory.fill with
// zero; size(): memory.size; grow(n): memory.grow.
function moduleBytes() {
  const leb = (n) => {
    const o = [];
    do {
      let b = n & 0x7f;
      n >>>= 7;
      if (n) b |= 0x80;
      o.push(b);
    } while (n);
    return o;
  };
  const str = (s) => [...leb(s.length), ...new TextEncoder().encode(s)];
  const section = (id, body) => [id, ...leb(body.length), ...body];
  const body = (code) => {
    const b = [0, ...code, 0x0b];
    return [...leb(b.length), ...b];
  };
  const types = [3, 0x60, 2, 0x7f, 0x7f, 0, 0x60, 0, 1, 0x7f, 0x60, 1, 0x7f, 1, 0x7f];
  const imports = [1, ...str('env'), ...str('memory'), 2, 3, ...leb(1), ...leb(16384)];
  const exports = [3, ...str('fill'), 0, 0, ...str('size'), 0, 1, ...str('grow'), 0, 2];
  const code = [3,
    ...body([0x20, 0, 0x41, 0, 0x20, 1, 0xfc, 0x0b, 0]),
    ...body([0x3f, 0]),
    ...body([0x20, 0, 0x40, 0]),
  ];
  return new Uint8Array([0, 0x61, 0x73, 0x6d, 1, 0, 0, 0,
    ...section(1, types), ...section(2, imports), ...section(3, [3, 0, 1, 2]),
    ...section(7, exports), ...section(10, code)]);
}

// Control words: the size the grower last published (pages), Workers done.
const PUBLISHED = 0;
const DONE = 1;
// When each Worker samples, in ms after it instantiated the module.
const SAMPLES = [0, 1, 2, 5, 10, 20, 50, 100, 200];
// The grower stops here (pages: 1000 MiB of address space, untouched).
const GROW_LIMIT = 16000;

if (isMainThread) {
  const workers = Math.max(2, Number(process.argv[2]) || 64);
  const memory = new WebAssembly.Memory({ initial: 1, maximum: 16384, shared: true });
  const module = new WebAssembly.Module(moduleBytes());
  const ctl = new Int32Array(new SharedArrayBuffer(8));
  const url = new URL(import.meta.url);
  const grower = new Worker(url, { workerData: { grow: true, workers } });
  grower.postMessage({ memory, module, ctl });
  const results = [];
  for (let i = 0; i < workers; i++) {
    const join = i % 2 === 0;
    const w = new Worker(url, { workerData: { join } });
    w.postMessage({ memory, module, ctl });
    w.on('message', (r) => {
      results.push({ join, ...r });
      if (results.length < workers) return;
      const report = (joined) => {
        const rs = results.filter((x) => x.join === joined);
        const trapped = rs.filter((x) => x.trapAt !== null);
        const last = Math.max(0, ...trapped.map((x) => x.lastTrap));
        return { line: `${trapped.length} of ${rs.length} missed grows` +
          (trapped.length ? ` (still ${last} ms after instantiating)` : ''), trapped };
      };
      const plain = report(false);
      const joined = report(true);
      const pages = Atomics.load(ctl, PUBLISHED);
      console.log(`memory-check: Workers made while the memory grew to ${pages} pages: ` +
        `not joined: ${plain.line}; joined (joinMemory): ${joined.line}`);
      for (const x of joined.trapped) {
        console.log(`memory-check: a joined Worker trapped ${x.trapAt} ms after instantiating: ` +
          `${x.message}; it saw ${x.size} pages, ${x.published} published`);
      }
      process.exit(joined.trapped.length ? 1 : 0);
    });
  }
} else {
  parentPort.once('message', ({ memory, module, ctl }) => {
    const e = new WebAssembly.Instance(module, { env: { memory } }).exports;
    if (workerData.grow) {
      // Grows until every Worker sampled (or the limit), publishing each
      // size after its grow returned.
      while (Atomics.load(ctl, DONE) < workerData.workers && e.size() < GROW_LIMIT) {
        e.grow(1);
        Atomics.store(ctl, PUBLISHED, e.size());
      }
      return;
    }
    if (workerData.join) joinMemory(memory);
    const start = performance.now();
    const pause = new Int32Array(new SharedArrayBuffer(4));
    let trapAt = null;
    let lastTrap = null;
    let message = '';
    let size = 0;
    let published = 0;
    for (const at of SAMPLES) {
      for (let left; (left = start + at - performance.now()) > 0;) Atomics.wait(pause, 0, 0, left);
      published = Atomics.load(ctl, PUBLISHED);
      if (!published) continue;
      try {
        e.fill(published * 65536 - 1, 1);
      } catch (x) {
        if (trapAt === null) {
          trapAt = at;
          message = x.message;
          size = e.size();
        }
        lastTrap = at;
      }
    }
    Atomics.add(ctl, DONE, 1);
    parentPort.postMessage({ trapAt, lastTrap, message, size, published });
  });
}
