// kernel/x64wasm's `helpers` test: a translated module's exported
// `status` (the flags record's evaluation) and `mulhu` (the high half of
// a 64-bit product), called with the cases tests/diff.rs wrote, their
// results written back one hex value per line.
//
// Usage: node helpers.mjs <cases> <results>
//   first line: the module's bytes (hex)
//   S <op> <size> <a> <b> <res> <carry> <bits>    (hex values)
//   U <a> <b>

import fs from 'node:fs';

const [inPath, outPath] = process.argv.slice(2);
const lines = fs.readFileSync(inPath, 'utf8').split('\n').filter((l) => l);
const bytes = Uint8Array.from(lines[0].match(/../g).map((h) => parseInt(h, 16)));
const memory = new WebAssembly.Memory({ initial: 1, maximum: 16384, shared: true });
const { status, mulhu } = new WebAssembly.Instance(new WebAssembly.Module(bytes), { env: { memory } }).exports;
const u64 = (v) => BigInt.asUintN(64, v);
const big = (h) => BigInt.asIntN(64, BigInt('0x' + h));
const out = [];
for (const l of lines.slice(1)) {
  const f = l.split(' ');
  if (f[0] === 'S') {
    out.push(u64(status(Number(f[1]), Number(f[2]), big(f[3]), big(f[4]), big(f[5]), big(f[6]), big(f[7]))).toString(16));
  } else {
    out.push(u64(mulhu(big(f[1]), big(f[2]))).toString(16));
  }
}
fs.writeFileSync(outPath, out.join('\n') + '\n');
