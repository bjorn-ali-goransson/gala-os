// Compiling off the thread (x64wasm.mjs, x64wasm-compile.mjs;
// ARCHITECTURE "The translator to WebAssembly"): what `cargo xtask
// wasm-test` checks before its scenarios. Usage: node
// wasm/js/x64wasm-check.mjs
//
// A Worker's side of the translator, driven as the kernel drives it, with
// a real compile Worker: a module handed to it is not in the table until
// it arrived and was asked for again, and then runs; a module dropped
// while its compile is in flight, or after it arrived but before it was
// asked for, is never installed; a module the compile Worker refuses is
// refused; on the thread (no arrival words) a module compiles at once.
// Each check prints a line; any failure exits with status 1.

import { Worker } from 'node:worker_threads';
import { PENDING, PENDING_NEW, compilerOf, jitImports } from './x64wasm.mjs';

// (import "env" "memory" shared 0..65536) run(ctx, block) -> 40 + block,
// as x64wasm's modules' shape (a distinct constant per module).
function moduleBytes(k) {
  const body = [0x00, 0x20, 0x01, 0x41, 40 + k, 0x6a, 0x0b];
  return new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
    0x02, 0x12, 0x01, 0x03, 0x65, 0x6e, 0x76, 0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79,
    0x02, 0x03, 0x00, 0x80, 0x80, 0x04,
    0x03, 0x02, 0x01, 0x00,
    0x07, 0x07, 0x01, 0x03, 0x72, 0x75, 0x6e, 0x00, 0x00,
    0x0a, body.length + 2, 0x01, body.length, ...body,
  ]);
}

const memory = new WebAssembly.Memory({ initial: 2, maximum: 256, shared: true });
const table = new WebAssembly.Table({ element: 'anyfunc', initial: 1 });
const lines = [];
const jit = jitImports({
  memory,
  table: () => table,
  log: (text) => lines.push(text),
  compiler: compilerOf((url) => new Worker(url), true),
});
const { gala_jit_bind: bind, gala_jit_drop: drop } = jit.imports;
const WORDS = 1024;
const words = new Int32Array(memory.buffer, WORDS, 2);
const u8 = new Uint8Array(memory.buffer);
let failed = 0;

function check(what, ok, detail = '') {
  console.log(`x64wasm-check: ${ok ? 'ok' : 'FAILED'}: ${what}${detail ? ` (${detail})` : ''}`);
  if (!ok) failed++;
}

// Module `id`'s bytes at 4096 (as the kernel's are, in its memory).
function place(bytes) {
  u8.set(bytes, 4096);
  return [4096, bytes.length];
}

// Until the Worker took `n` arrivals in all (this thread's event loop
// receives them, as a processor's Worker's does while its thread is
// suspended in gala_jit_receive).
async function taken(n) {
  const until = performance.now() + 10000;
  while (Atomics.load(words, 1) < n) {
    if (performance.now() > until) throw new Error(`no arrival ${n} in 10 s`);
    await jit.receive(WORDS);
    await new Promise((r) => setTimeout(r, 1));
  }
}

// 1. Off the thread: pending, then arrived, then installed at the next
// ask, and it runs.
{
  const [p, n] = place(moduleBytes(1));
  check('a module goes to the compile Worker', bind(1, p, n, WORDS) === PENDING_NEW);
  check('asked again while in flight: pending', bind(1, 0, 0, WORDS) === PENDING);
  const before = table.length;
  await taken(1);
  check('arrived, not installed until asked', table.length === before);
  const slot = bind(1, 0, 0, WORDS) >>> 0;
  check('installed when asked again', slot > 0 && slot < table.length, `slot ${slot}`);
  check('it runs', table.get(slot)(0, 2) === 43);
  check('nothing compiled on the thread', jit.stats.compiled === 0 && jit.stats.off === 1);
}

// 2. Dropped while in flight: never installed.
{
  const [p, n] = place(moduleBytes(2));
  check('second module to the compile Worker', bind(2, p, n, WORDS) === PENDING_NEW);
  check('dropped in flight: said so', drop(2) === 1);
  const before = table.length;
  await taken(2);
  check('dropped in flight: never installed', bind(2, 0, 0, WORDS) === 0 && table.length === before);
}

// 3. Dropped after it arrived, before a lookup asked for it: never
// installed.
{
  const [p, n] = place(moduleBytes(3));
  check('third module to the compile Worker', bind(3, p, n, WORDS) === PENDING_NEW);
  await taken(3);
  check('dropped after arriving: said so', drop(3) === 1);
  const before = table.length;
  check('dropped after arriving: never installed', bind(3, 0, 0, WORDS) === 0 && table.length === before);
  check('both counted stale', jit.stats.stale === 2, `stale ${jit.stats.stale}`);
}

// 4. Refused by the compile Worker: refused, said in the log.
{
  const bytes = moduleBytes(4);
  bytes[bytes.length - 1] = 0x00; // not `end`: invalid
  const [p, n] = place(bytes);
  check('an invalid module to the compile Worker', bind(4, p, n, WORDS) === PENDING_NEW);
  await taken(4);
  check('refused', bind(4, 0, 0, WORDS) === 0 && bind(4, p, n, WORDS) === 0);
  check('refused: said', lines.some((l) => l.includes('module 4 refused')), lines.join(''));
}

// 5. On the thread (no arrival words): compiled at once.
{
  const [p, n] = place(moduleBytes(5));
  const slot = bind(5, p, n, 0) >>> 0;
  check('on the thread: installed at once', slot > 0 && table.get(slot)(0, 0) === 45);
  check('on the thread: counted', jit.stats.compiled === 1);
  check('a dropped slot is freed', drop(5) === 0 && table.get(slot) === null);
}

// The compile Worker adds to ARRIVING after its post, and this thread
// may take the post first (x64wasm.mjs: the word goes below 0 for a
// moment): the last add can still be on its way, so wait for it.
{
  const until = performance.now() + 10000;
  while (Atomics.load(words, 0) < 0 && performance.now() < until) {
    await new Promise((r) => setTimeout(r, 1));
  }
}
check('every arrival taken', Atomics.load(words, 0) === 0 && Atomics.load(words, 1) === 4,
  `arriving ${Atomics.load(words, 0)}, taken ${Atomics.load(words, 1)}`);
process.exit(failed ? 1 : 0);
