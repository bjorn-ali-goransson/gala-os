// gala in WebAssembly under Node (ROADMAP WA; docs/GALA_WEB.md): what
// `cargo xtask wasm-test` runs. Usage:
//
//   node wasm/js/node-run.mjs [--bundle=<file>] [--packages=<dir>] <module.wasm> [<command line>]
//
// --packages=<dir>: the page's packages (`cargo xtask wasm-page`'s, or
// wasm-test's: the files and the manifest.json that lists them), served
// over HTTP on 127.0.0.1 as the page's own directory serves them; the
// command `package <name>` asks for one as the page does (package.mjs's
// requestPackage: fetched, its SHA-256 checked against the manifest,
// installed into gala, its program started) and replies `installed
// <name> <bytes>` or `not installed <name>: <why>`.
// --bundle=<file>: the files `run=` (or `lxrun=`, a Linux program) runs and
// loads (xtask's wasm::bundle; kernel/src/web/bundle.rs). `{http_port}` in the command line starts the
// test HTTP server below on 127.0.0.1 and stands for its port; programs
// name it `hosthttp.test` (TEST_HOST), which Node's fetch reaches at
// 127.0.0.1 (http.mjs's `hosts`): a loopback name would be gala's own
// machine, whose requests go to gala's sockets, not the page's fetch. When `run=` or
// `lxrun=` ends, node-run exits with the last program's exit status (its
// low byte; 1 for a status whose low byte is 0; a Linux program's is its
// exit code).
//
// The kernel's log goes to standard error. Each line on standard input is
// a command, answered by one line on standard output (the protocol is in
// xtask/src/wasm.rs): pointer <x> <y> <buttons>, key <DOM code> <down|up>,
// wheel <notches>, frame <file>, dump, end, bridge <METHOD> <port> <path>
// (a request to a server inside gala, carried as the page's service
// worker's are: bridge.mjs's `serveBridge` on a MessageChannel; the reply
// `bridged <status> <bytes> <title>`, or with a file after the path whether
// the body is that file's bytes, or `not bridged <failure> <why>`).
// Exits 2 when a kernel thread
// trapped (after its line in the log), 0 when standard input ends.
// Programs' console output goes to standard error with the log, written
// by their Workers (worker.mjs); standard output carries the replies.
// The two are separate pipes, so a reader can see a reply before lines
// written ahead of it: `dump` and `end`, whose replies promise lines in
// the log, first write `web: page: command <n> answered; ...` to it (n
// counting the command lines from 1), after every line the kernel wrote
// for them, and xtask reads the log up to it (xtask/src/wasm.rs).

import { Worker } from 'node:worker_threads';
import { testServer } from './test-server.mjs';
import { readFileSync, writeFileSync, writeSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { Gala, CONTROL, hostArch, toPPM } from './gala.mjs';
import { serveBridge } from './bridge.mjs';
import { requestPackage } from './package.mjs';
import { createServer } from 'node:http';
import { resolve as resolvePath } from 'node:path';

const argv = process.argv.slice(2);
const bundleArg = argv.find((a) => a.startsWith('--bundle='));
const packagesArg = argv.find((a) => a.startsWith('--packages='));
const [modulePath, givenCmdline = ''] = argv.filter((a) => !a.startsWith('--bundle=') && !a.startsWith('--packages='));
if (!modulePath) {
  process.stderr.write('usage: node node-run.mjs [--bundle=<file>] [--packages=<dir>] <module.wasm> [<command line>]\n');
  process.exit(64);
}

// The packages' directory served as the page's is: its manifest.json and
// the files it lists, nothing else. Resolves to the directory's URL.
async function servePackages(dir) {
  const manifest = JSON.parse(readFileSync(resolvePath(dir, 'manifest.json'), 'utf8'));
  const names = new Set(['manifest.json', ...(manifest.files ?? []).map((f) => f.name)]);
  const server = createServer((req, res) => {
    const name = decodeURIComponent(new URL(req.url, 'http://x/').pathname.slice(1));
    if (req.method !== 'GET' || !names.has(name)) {
      res.writeHead(404).end();
      return;
    }
    const body = readFileSync(resolvePath(dir, name));
    res.writeHead(200, { 'Content-Length': body.length }).end(body);
  });
  await new Promise((done) => server.listen(0, '127.0.0.1', done));
  server.unref();
  return `http://127.0.0.1:${server.address().port}/`;
}
const packagesBase = packagesArg ? await servePackages(packagesArg.slice('--packages='.length)) : null;
// The test HTTP server (test-server.mjs), when the command line asks for
// its port.
async function httpServer() {
  const server = await testServer({ log: (text) => writeSync(2, text) });
  server.unref();
  return server.address().port;
}

// The test server's name (no loopback name: ARCHITECTURE "HTTP carried by
// the host"), as hosthttp_test has it.
const TEST_HOST = 'hosthttp.test';

const cmdline = givenCmdline.includes('{http_port}')
  ? givenCmdline.replaceAll('{http_port}', String(await httpServer()))
  : givenCmdline;

const bundle = bundleArg ? new Uint8Array(readFileSync(bundleArg.slice('--bundle='.length))) : null;

// How long a command may wait for the kernel (xtask waits a little longer).
const WAIT_MS = 8000;

const log = (text) => writeSync(2, text);
const gala = new Gala({
  bytes: readFileSync(modulePath),
  cmdline,
  bundle,
  makeWorker: (onMessage) => {
    const w = new Worker(new URL('./worker.mjs', import.meta.url));
    w.on('message', onMessage);
    w.on('error', (e) => log(`web: page: a Worker failed: ${e?.stack ?? e}\n`));
    return w;
  },
  log,
  out: (bytes) => writeSync(2, bytes),
  onDone: (status) => {
    const code = status === 0 ? 0 : (status & 0xff) || 1;
    log(`web: page: run= ended with status 0x${status.toString(16).padStart(8, '0')}; ${((performance.now() - gala.started) / 1000).toFixed(2)} s since the start; exit status ${code}\n`);
    log(`web: page: ${workersLine()}\n`);
    process.exit(code);
  },
  onTrap: () => {
    log('web: page: a kernel thread trapped; the run ends (exit status 2)\n');
    process.exit(2);
  },
  onHttpFailure: ({ method, url, failure }) => log(`web: page: http: ${method} ${url} not carried (failure ${failure})\n`),
  httpHosts: { [TEST_HOST]: '127.0.0.1' },
});
log(`web: page: Node ${process.version} (JSPI ${gala.jspi ? 'present' : 'missing'}), memory ${gala.memory.buffer.byteLength >> 20} MiB at start, ${gala.cpus} CPUs${bundle ? `, a bundle of ${bundle.byteLength} bytes` : ''}\n`);
gala.start(await hostArch());

// The Workers the page made and the process's memory (Workers as CPUs'
// measure: each Worker has its own instance of the module).
function workersLine() {
  const s = gala.stats();
  const m = process.memoryUsage();
  return `${s.workersMade} Workers made (${s.processorWorkers} for processors, ${s.poolTaken} threads started on the pool's, ${s.poolIdle} idle, ${s.rejoined} back to it after their thread), ${s.workers} running; memory ${(s.memoryBytes / 1048576).toFixed(1)} MiB shared, the process's ${(m.rss / 1048576).toFixed(1)} MiB resident`;
}

const reply = (line) => writeSync(1, `${line}\n`);

// A bridged request as the page carries the service worker's: the
// answer's messages on a MessageChannel's other port, gathered; the
// reply names the status, the body's length and its <title>.
async function bridged(request, file) {
  const { port1, port2 } = new MessageChannel();
  const chunks = [];
  let head = null;
  const done = new Promise((resolve) => {
    port1.on('message', (m) => {
      if (m.t === 'head') head = m;
      else if (m.t === 'data') chunks.push(Buffer.from(m.bytes));
      else resolve(m);
    });
  });
  serveBridge(gala, request, (m, transfer) => port2.postMessage(m, transfer ?? []), log);
  const last = await done;
  port1.close();
  if (last.t === 'error') return `not bridged ${last.failure} ${last.why}`;
  const bytes = Buffer.concat(chunks);
  if (file) {
    const same = bytes.equals(readFileSync(file));
    return `bridged ${head?.status} ${bytes.length} ${same ? 'the same as' : 'not the same as'} ${file}`;
  }
  const title = /<title>([^<]*)<\/title>/.exec(bytes.toString('latin1'))?.[1] ?? '-';
  return `bridged ${head?.status} ${bytes.length} ${title}`;
}
// The reply to command `n`, after the log's line that the log is whole up
// to the answer (the kernel's lines for it were written, synchronously,
// before it answered).
const replyLogged = (n, line) => {
  log(`web: page: command ${n} answered; the log is whole up to here (${line})\n`);
  reply(line);
};

async function command(n, line) {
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
      return replyLogged(n, (await gala.control(CONTROL.dump, WAIT_MS)) ? 'dumped' : 'error no answer to dump');
    case 'end': {
      const ok = await gala.control(CONTROL.end, WAIT_MS);
      log(`web: page: ${workersLine()}\n`);
      return replyLogged(n, ok ? 'ended' : 'error no answer to end');
    }
    case 'bridge': {
      const [method, port, path, file] = args;
      const r = await bridged({ method, port: Number(port), path, headers: [['Accept', 'text/html']] }, file);
      return reply(r);
    }
    case 'package': {
      // As the page asks for one: its manifest fetched from where the
      // page's is, then requestPackage (package.mjs).
      if (!packagesBase) return reply('error no --packages=');
      const asked = args[0];
      try {
        const manifest = await (await fetch(new URL('manifest.json', packagesBase))).json();
        const r = await requestPackage(gala, { manifest, base: packagesBase, name: asked, log });
        return reply(`installed ${asked} ${r.bytes}`);
      } catch (e) {
        return reply(`not installed ${asked}: ${e?.message ?? e}`);
      }
    }
    default:
      return reply(`error ${name} is not a command`);
  }
}

// One command at a time, in order; numbered from 1 as they come.
let queue = Promise.resolve();
let commands = 0;
const input = createInterface({ input: process.stdin });
input.on('line', (line) => {
  const n = ++commands;
  queue = queue.then(() => command(n, line)).catch((e) => reply(`error ${e?.message ?? e}`));
});
// With run= or lxrun=, the run ends at its end (onDone), not here.
input.on('close', () => queue.then(() => /(^|\s)(lx)?run=/.test(cmdline) || process.exit(0)));
