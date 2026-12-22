// A compile Worker (x64wasm.mjs; ARCHITECTURE "The translator to
// WebAssembly", compiling off the thread): one per processor's Worker,
// made by it when it starts. It compiles each module the
// Worker hands it, warms it (calls its functions once on a scratch
// memory of its own, which is when V8 compiles them: x64wasm.mjs `warm`)
// and posts the module back; the compiled code goes with it. Then it adds
// one to the processor's arrival word in the kernel's memory (jit.rs
// `ARRIVALS`), which tells the thread waiting for it, running the region
// in the interpreter meanwhile, to let its Worker take it.
//
// Messages: { t: 'init', memory } first (the kernel's shared memory, for
// the arrival words only), then { t: 'compile', id, bytes, words }; it
// answers { id, module, ms, words } or { id, error, ms, words }.
//
// Runs in Node's worker_threads and in a browser's module Worker alike.

import { scratchMemory, warm } from './x64wasm.mjs';

const isNode = typeof process !== 'undefined' && !!process.versions?.node;
let post;
if (isNode) {
  const { parentPort } = await import('node:worker_threads');
  post = (m) => parentPort.postMessage(m);
  parentPort.on('message', (m) => take(m));
} else {
  post = (m) => self.postMessage(m);
  self.addEventListener('message', (e) => take(e.data));
}

let memory = null;
const scratch = scratchMemory();

function take(m) {
  if (m.t === 'init') {
    memory = m.memory;
    return;
  }
  const started = performance.now();
  let answer;
  try {
    const module = new WebAssembly.Module(m.bytes);
    warm(module, scratch);
    answer = { id: m.id, module, ms: performance.now() - started, words: m.words };
  } catch (e) {
    answer = {
      id: m.id,
      error: e instanceof Error ? e.message : String(e),
      ms: performance.now() - started,
      words: m.words,
    };
  }
  post(answer);
  // After the post: the Worker takes one away when it took the module,
  // so the word is above 0 only while a posted module waits for it.
  Atomics.add(new Int32Array(memory.buffer), m.words >>> 2, 1);
}
