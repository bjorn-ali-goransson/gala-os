// The Node side of kernel/x64wasm's differential tests (tests/diff.rs):
// it instantiates translated modules on a shared WebAssembly.Memory that
// holds a context block, a software TLB and the guest's pages, runs
// each case as the web platform's dispatcher would (a NEXT exit to a
// block of the same module enters it again; any other exit ends the
// case), and writes what came out for the Rust side to compare with
// x64emu.
//
// Usage: node run.mjs <cases> <results>
//
// Input, one record per line:
//   M <module hex>
//   P <id> s <seed>                     a page's contents: xorshift32 bytes
//   P <id> h <hex>                      a page's contents, given
//   C <module> <entry> <ctx hex> <block rips, hex, comma-separated>
//     <pages: va:r:w:id;...> [<stop word> [<generation moved: 0/1>]]
//   R <threads> C <the fields of C>     the case run by <threads> Workers
//     at once (tests/race-worker.mjs), each with its own context block
//     (a copy of the given one), the pages and the TLB shared: the
//     atomicity of LOCKed instructions
// Output, one line per case (an R case: thread 0's exit and context, the
// pages as all the threads left them):
//   <exit> <calls> <ctx hex> <changed bytes: va:byte,...>
// and a first line `validated <n>` (every module through
// WebAssembly.validate, else the run stops with a message).

import fs from 'node:fs';
import { Worker } from 'node:worker_threads';

const [inPath, outPath] = process.argv.slice(2);
const lines = fs.readFileSync(inPath, 'utf8').split('\n');

const CTX = 0x1000;
const CTX_SIZE = 512;
const TLB = 0x2000;
const TLB_ENTRIES = 256;
const PAGES = 0x10000;
const PAGE = 4096;
const NEXT = 1;
const CTX_TLB = 208;
const CTX_STOP_AT = 212;
const STOP_WORD = 0x1f00;
const CTX_GEN_AT = 228;
const CTX_GEN = 232;
const GEN_WORD = 0x1f04;
const CTX_RIP = 128;
const CTX_F_BITS = 176;

const memory = new WebAssembly.Memory({ initial: 64, maximum: 16384, shared: true });
const u8 = new Uint8Array(memory.buffer);
const dv = new DataView(memory.buffer);

const hex = (s) => {
  const b = new Uint8Array(s.length / 2);
  for (let i = 0; i < b.length; i++) b[i] = parseInt(s.substr(2 * i, 2), 16);
  return b;
};
const toHex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

const pageBytes = new Map();
function pageOf(seed) {
  const b = new Uint8Array(PAGE);
  let x = seed >>> 0 || 1;
  for (let i = 0; i < PAGE; i++) {
    x ^= x << 13; x >>>= 0;
    x ^= x >>> 17;
    x ^= x << 5; x >>>= 0;
    b[i] = x & 0xff;
  }
  return b;
}

const instances = [];
const modules = [];
/// The word the race's threads count themselves in at (a barrier).
const START_WORD = 0x1f08;
const out = [];
let validated = 0;

for (const line of lines) {
  if (!line) continue;
  const f = line.split(' ');
  if (f[0] === 'M') {
    const bytes = hex(f[1]);
    if (!WebAssembly.validate(bytes)) {
      let why = '';
      try { new WebAssembly.Module(bytes); } catch (e) { why = e.message; }
      process.stderr.write(`module ${instances.length} does not validate: ${why}\n${f[1]}\n`);
      process.exit(3);
    }
    validated++;
    const module = new WebAssembly.Module(bytes);
    modules.push(module);
    instances.push(new WebAssembly.Instance(module, { env: { memory } }).exports);
  } else if (f[0] === 'P') {
    pageBytes.set(f[1], f[2] === 's' ? pageOf(Number(f[3])) : hex(f[3]));
  } else if (f[0] === 'C' || f[0] === 'R') {
    const threads = f[0] === 'R' ? Number(f[1]) : 1;
    // R <threads> C <module> ...: the fields of C from f[1] on.
    if (f[0] === 'R') f.splice(0, 3, 'C');
    const run = instances[Number(f[1])].run;
    let idx = Number(f[2]);
    const ctx = hex(f[3]);
    const blocks = f[4] ? f[4].split(',').map((r) => BigInt('0x' + r)) : [];
    const pages = f[5].split(';').map((p) => {
      const [va, r, w, id] = p.split(':');
      return { va: BigInt('0x' + va), r: r === '1', w: w === '1', bytes: pageBytes.get(id) };
    });
    // The TLB: every entry invalid, then one per page.
    for (let e = 0; e < TLB_ENTRIES; e++) {
      dv.setBigUint64(TLB + e * 32, 1n, true);
      dv.setBigUint64(TLB + e * 32 + 8, 1n, true);
      dv.setUint32(TLB + e * 32 + 16, 0, true);
    }
    // The pages in reverse order: guest neighbours are not the host's,
    // so an access running past its page's end reads or writes the
    // wrong page (and shows).
    const hostSlot = (k) => pages.length - 1 - k;
    pages.forEach((p, k) => {
      const host = PAGES + hostSlot(k) * PAGE;
      u8.set(p.bytes, host);
      const slot = TLB + Number((p.va >> 12n) & 255n) * 32;
      dv.setBigUint64(slot, p.r ? p.va : 1n, true);
      dv.setBigUint64(slot + 8, p.r && p.w ? p.va : 1n, true);
      dv.setUint32(slot + 16, (host - Number(p.va & 0xffffffffn)) >>> 0, true);
    });
    const before = u8.slice(PAGES, PAGES + pages.length * PAGE);
    for (let t = 0; t < threads; t++) {
      const at = CTX + t * CTX_SIZE;
      u8.set(ctx, at);
      dv.setUint32(at + CTX_TLB, TLB, true);
      dv.setUint32(at + CTX_STOP_AT, STOP_WORD, true);
      dv.setUint32(at + CTX_GEN_AT, GEN_WORD, true);
    }
    dv.setUint32(STOP_WORD, Number(f[6] ?? 0), true);
    // The generation word: as the TLB's unless the case moves it.
    dv.setUint32(GEN_WORD, (dv.getUint32(CTX + CTX_GEN, true) + Number(f[7] ?? 0)) >>> 0, true);
    let exit = 0;
    let calls = 0;
    if (threads > 1) {
      dv.setUint32(START_WORD, 0, true);
      const url = new URL('./race-worker.mjs', import.meta.url);
      const done = [];
      for (let t = 0; t < threads; t++) {
        const w = new Worker(url, {
          workerData: {
            module: modules[Number(f[1])], memory, ctx: CTX + t * CTX_SIZE, idx, blocks,
            threads, start: START_WORD,
          },
        });
        done.push(new Promise((ok, fail) => {
          w.once('message', ok);
          w.once('error', fail);
        }));
      }
      const results = await Promise.all(done);
      ({ exit, calls } = results[0]);
    } else {
      for (;;) {
        exit = run(CTX, idx);
        calls++;
        if (exit !== NEXT || calls >= 1000) break;
        // The trap flag (POPF may set it): the dispatcher interprets.
        if (dv.getBigUint64(CTX + CTX_F_BITS, true) & 0x100n) break;
        const rip = dv.getBigUint64(CTX + CTX_RIP, true);
        const k = blocks.indexOf(rip);
        if (k < 0) break;
        idx = k;
      }
    }
    const changed = [];
    const now32 = new Int32Array(memory.buffer, PAGES, (pages.length * PAGE) / 4);
    const was32 = new Int32Array(before.buffer, 0, (pages.length * PAGE) / 4);
    for (let w = 0; w < now32.length; w++) {
      if (now32[w] === was32[w]) continue;
      for (let i = 4 * w; i < 4 * w + 4; i++) {
        if (u8[PAGES + i] !== before[i]) {
          const k = hostSlot(Math.floor(i / PAGE));
          changed.push(`${(pages[k].va + BigInt(i % PAGE)).toString(16)}:${u8[PAGES + i]}`);
        }
      }
    }
    out.push(`${exit} ${calls} ${toHex(u8.subarray(CTX, CTX + CTX_SIZE))} ${changed.join(',')}`);
  }
}

fs.writeFileSync(outPath, `validated ${validated}\n${out.join('\n')}\n`);
