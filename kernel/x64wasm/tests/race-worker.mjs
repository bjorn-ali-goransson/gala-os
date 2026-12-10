// One thread of run.mjs's R case: the module run on its own context
// block, from a barrier that starts every thread at once, as run.mjs's
// C case runs it (a NEXT exit to a block of the module enters it
// again), until any other exit; posts the exit and the number of calls.

import { workerData, parentPort } from 'node:worker_threads';

const NEXT = 1;
const CTX_RIP = 128;
const { module, memory, ctx, blocks, threads, start } = workerData;
const run = new WebAssembly.Instance(module, { env: { memory } }).exports.run;
const i32 = new Int32Array(memory.buffer);
const dv = new DataView(memory.buffer);

Atomics.add(i32, start >> 2, 1);
while (Atomics.load(i32, start >> 2) < threads);

let idx = workerData.idx;
let exit = 0;
let calls = 0;
for (;;) {
  exit = run(ctx, idx);
  calls++;
  if (exit !== NEXT) break;
  const k = blocks.indexOf(dv.getBigUint64(ctx + CTX_RIP, true));
  if (k < 0) break;
  idx = k;
}
parentPort.postMessage({ exit, calls });
