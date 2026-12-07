// gala in WebAssembly under Node (ROADMAP WA; docs/GALA_WEB.md): what
// `cargo xtask wasm-test` runs. Usage:
//
//   node wasm/js/node-run.mjs <module.wasm> [<command line>]
//
// The kernel's log goes to standard error. Each line on standard input is
// a command, answered by one line on standard output (the protocol is in
// xtask/src/wasm.rs): pointer <x> <y> <buttons>, key <DOM code> <down|up>,
// wheel <notches>, frame <file>, dump, end. Exits 2 when a kernel thread
// trapped (after its line in the log), 0 when standard input ends.

import { Worker } from 'node:worker_threads';
import { readFileSync, writeFileSync, writeSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { Gala, CONTROL, toPPM } from './gala.mjs';

const [modulePath, cmdline = ''] = process.argv.slice(2);
if (!modulePath) {
  process.stderr.write('usage: node node-run.mjs <module.wasm> [<command line>]\n');
  process.exit(64);
}

// How long a command may wait for the kernel (xtask waits a little longer).
const WAIT_MS = 8000;

const log = (text) => writeSync(2, text);
const gala = new Gala({
  bytes: readFileSync(modulePath),
  cmdline,
  makeWorker: (onMessage) => {
    const w = new Worker(new URL('./worker.mjs', import.meta.url));
    w.on('message', onMessage);
    w.on('error', (e) => log(`web: page: a Worker failed: ${e?.stack ?? e}\n`));
    return w;
  },
  log,
  out: (bytes) => process.stdout.write(bytes),
  onTrap: () => {
    log('web: page: a kernel thread trapped; the run ends (exit status 2)\n');
    process.exit(2);
  },
});
log(`web: page: Node ${process.version}, memory ${gala.memory.buffer.byteLength >> 20} MiB at start, ${gala.cpus} CPUs\n`);
gala.start();

const reply = (line) => writeSync(1, `${line}\n`);

async function command(line) {
  const [name, ...args] = line.trim().split(/\s+/);
  if (!name) return;
  await gala.whenBlock();
  if (!gala.block) return reply('error the web block is not valid (see the log)');
  switch (name) {
    case 'pointer': {
      const [x, y, b] = args.map(Number);
      const n = await gala.pointer(x, y, b);
      return reply((await gala.taken(n, WAIT_MS)) ? 'taken' : 'error the input thread did not take it');
    }
    case 'key': {
      const n = gala.key(args[0], args[1] !== 'up');
      if (n === undefined) return reply(`error ${args[0]} is not a key the page knows`);
      return reply((await gala.taken(await n, WAIT_MS)) ? 'taken' : 'error the input thread did not take it');
    }
    case 'wheel': {
      const n = await gala.wheel(Number(args[0]));
      return reply((await gala.taken(n, WAIT_MS)) ? 'taken' : 'error the input thread did not take it');
    }
    case 'frame': {
      const f = gala.frame();
      if (!f) return reply('error no frame yet');
      writeFileSync(args[0], toPPM(f.w, f.h, f.pixels));
      return reply(`frame ${f.w}x${f.h} flushes ${f.flushes}`);
    }
    case 'dump':
      return reply((await gala.control(CONTROL.dump, WAIT_MS)) ? 'dumped' : 'error no answer to dump');
    case 'end': {
      const ok = await gala.control(CONTROL.end, WAIT_MS);
      const s = gala.stats();
      log(`web: page: ${s.workersMade} Workers made, ${s.workers} running; memory ${(s.memoryBytes / 1048576).toFixed(1)} MiB\n`);
      return reply(ok ? 'ended' : 'error no answer to end');
    }
    default:
      return reply(`error ${name} is not a command`);
  }
}

// One command at a time, in order.
let queue = Promise.resolve();
const input = createInterface({ input: process.stdin });
input.on('line', (line) => {
  queue = queue.then(() => command(line)).catch((e) => reply(`error ${e?.message ?? e}`));
});
input.on('close', () => queue.then(() => process.exit(0)));
