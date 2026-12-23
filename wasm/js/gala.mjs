// gala in WebAssembly: the page's side (ROADMAP WA; docs/GALA_WEB.md).
// Runs on the page's main thread (a browser page, or Node's main thread in
// node-run.mjs): it makes the shared memory and the Workers (worker.mjs
// instantiates the module on each): one per kernel thread, or, with
// Workers as CPUs (the kernel's choice where the page has JSPI: `jspi`),
// one per gala processor for program threads and one per helper thread
// (kernel/src/web/cpus.rs), and talks to the kernel
// through the web block (kernel/src/web/block.rs): it reads the console
// session's frame there and writes the page's input and requests.
//
// The host gives `Gala` its means: `makeWorker(onMessage)` (a Worker
// running worker.mjs, Node's or the browser's), `log(text)` for the kernel's
// log and what the page itself reports, `out(bytes)` for programs' console
// output.

import { HttpHost } from './http.mjs';

// The web block's words (kernel/src/web/block.rs `Block`; its VERSION).
export const BLOCK = {
  magic: 0,
  version: 1,
  frame: 2,
  width: 3,
  height: 4,
  flushes: 5,
  session: 6,
  generation: 7,
  control: 8,
  answered: 9,
  written: 10,
  read: 11,
  ringSize: 12,
  refused: 13,
  textInput: 14,
  bridge: 15,
  // A package the page hands over (`install`; version 4): its state
  // (PACKAGE_STATE), its length, its name's, where the kernel made room
  // for both, and the kernel's answer (0, or PACKAGE_FAILURES').
  package: 16,
  packageLen: 17,
  packageNameLen: 18,
  packageAt: 19,
  packageResult: 20,
  // A package the kernel asks for (`watchWants`; version 5: the start
  // menu's tile of one): the request's number, the last one the page
  // took, the name's length and its bytes (WANT_NAME_MAX), then the
  // page's word on it (`answerWant`: its number, WANT_STATE, the value).
  want: 21,
  wantTaken: 22,
  wantNameLen: 23,
  wantName: 24,
  answerSerial: 40,
  answerState: 41,
  answerValue: 42,
  ring: 43,
};
export const BLOCK_MAGIC = 0x414c4147;
export const BLOCK_VERSION = 5;
export const WANT_NAME_MAX = 64;
// The page's word on a package the kernel asked for (kernel/src/web/
// packages.rs ANSWER_*): fetching (the value its percent), checked and
// being handed over, failed (the value package.mjs's WANT_FAILURE).
export const WANT_STATE = { fetching: 1, handingOver: 2, failed: 3 };

// The package handover's states (kernel/src/web/block.rs): the page asked
// (ASKED, then the control request), the kernel made room (ROOM), the page
// is writing (WRITING: the kernel no longer gives up on it) and wrote
// (WRITTEN), the kernel answered (DONE); the page frees it (FREE).
export const PACKAGE_STATE = { free: 0, asked: 1, room: 2, writing: 3, written: 4, done: 5 };
// The kernel's answers that are failures (kernel/src/web/bundle.rs).
export const PACKAGE_FAILURES = {
  '-1': 'not a package (its bytes are no bundle)',
  '-2': 'gala had no memory for it',
  '-3': 'it is installed already',
  '-4': 'not every one of its files could be added (C: has one of those names)',
  '-6': 'the page did not write it in time',
  '-7': 'its name or size is not one a package may have',
};

// The bridge's area (kernel/src/web/bridge.rs `Area`, `Slot`): the page's
// requests to gala's own servers over its loopback stack. Words of the
// area, then of each slot (its request bytes at `request`, its window
// after them), and the slot's states and END's failures.
export const BRIDGE = {
  magic: 0, version: 1, slots: 2, slotSize: 3, requestMax: 4, window: 5, doorbell: 6, serving: 7,
  slot: 32, // bytes: the first slot
  state: 0, len: 1, result: 2, serial: 3, request: 16, // a slot's words; request in bytes
};
export const BRIDGE_MAGIC = 0x47445242;
export const BRIDGE_STATE = {
  free: 0, claimed: 1, asked: 2, taken: 3, head: 4, piece: 5, want: 6, end: 7, cancel: 8,
};
export const BRIDGE_FAILURES = {
  '-1': 'nothing listens on that port of gala\'s loopback',
  '-2': 'not a request the bridge carries (GET or HEAD of a path)',
  '-3': 'no answer within 30 s',
  '-4': 'an answer over 64 MiB',
  '-5': 'the server\'s answer is not HTTP/1.x',
  '-6': 'gala had no memory, thread or socket for it',
};
// Input kinds (`block::POINTER` ...) and control requests.
export const INPUT = { pointer: 1, key: 2, wheel: 3 };
export const CONTROL = { dump: 1, end: 2, package: 3, wantAnswer: 4 };

// The pool of started Workers (docs/GALA_WEB.md "Threads"): Workers that
// instantiated the module and wait for a thread, so the kernel's
// gala_spawn (on any Worker) starts one at once instead of asking the
// page's main thread for a new Worker. Its words, in a SharedArrayBuffer
// of its own (not the module's memory: it exists before the kernel):
// idle Workers, offers made and taken, a signal word idle Workers wait
// on, then a ring of offers (state 0 empty / 1 ready, thread id, stack
// top, storage, name length, name bytes). An offer is made only after
// reserving an idle Worker (idle - 1), so offers in the ring never
// outnumber the Workers waiting for them, and the ring (64) never fills
// (the pool is at most POOL_MAX).
export const POOL = {
  idle: 0, offered: 1, taken: 2, signal: 3, size: 4, entries: 8,
  entryWords: 24, nameBytes: 64, ring: 64,
};
export const POOL_MAX = 16;

export function makePool() {
  return new Int32Array(new SharedArrayBuffer((POOL.entries + POOL.ring * POOL.entryWords) * 4));
}

// Hands thread `id` to an idle Worker of `pool`; false if none is idle.
export function poolOffer(pool, id, stackTop, tls, nameBytes) {
  for (;;) {
    const idle = Atomics.load(pool, POOL.idle);
    if (idle <= 0) return false;
    if (Atomics.compareExchange(pool, POOL.idle, idle, idle - 1) === idle) break;
  }
  const n = Atomics.add(pool, POOL.offered, 1);
  const e = POOL.entries + (n % POOL.ring) * POOL.entryWords;
  const name = nameBytes.subarray(0, POOL.nameBytes);
  pool[e + 1] = id;
  pool[e + 2] = stackTop;
  pool[e + 3] = tls;
  pool[e + 4] = name.length;
  new Uint8Array(pool.buffer, (e + 8) * 4, POOL.nameBytes).set(name);
  Atomics.store(pool, e, 1);
  Atomics.add(pool, POOL.signal, 1);
  Atomics.notify(pool, POOL.signal);
  return true;
}

// On a pool Worker: counts itself idle (then calls `idle()`) and waits
// for an offer; returns { id, stackTop, tls, name }.
export function poolTake(pool, idle) {
  Atomics.add(pool, POOL.idle, 1);
  idle?.();
  for (;;) {
    const signal = Atomics.load(pool, POOL.signal);
    const n = Atomics.load(pool, POOL.taken);
    const e = POOL.entries + (n % POOL.ring) * POOL.entryWords;
    if (Atomics.load(pool, e) === 1 && Atomics.compareExchange(pool, POOL.taken, n, n + 1) === n) {
      const len = pool[e + 4];
      const name = new TextDecoder().decode(
        new Uint8Array(pool.buffer, (e + 8) * 4, len).slice());
      const offer = { id: pool[e + 1] >>> 0, stackTop: pool[e + 2] >>> 0, tls: pool[e + 3] >>> 0, name };
      Atomics.store(pool, e, 0);
      return offer;
    }
    Atomics.wait(pool, POOL.signal, signal);
  }
}

// Makes this agent's view of the shared memory whole (docs/GALA_WEB.md
// "Threads"): every Worker calls it once, right after instantiating the
// module. An instance bounds-checks bulk memory operations (memory.copy,
// memory.fill, memory.init: memcpy, __wasm_init_tls) against the size
// its agent has seen, which follows other agents' grows through the
// engine. Node 22's V8 leaves a newly made Worker deaf to them for up to
// about 100 ms after it instantiated: a Worker made while the kernel's
// heap grows (the boot, a thread started while another allocates) then
// traps with "memory access out of bounds" on memory the heap handed out
// meanwhile (a thread's storage, its stack). A grow of its own, of
// nothing, brings its view to the memory's size and ends the deafness
// (memory-check.mjs: none of the Workers that joined missed a grow, a
// few of each 32 of those that did not).
export function joinMemory(memory) {
  memory.grow(0);
}

// The DOM's KeyboardEvent.code to the PC keyboard's set 1 scan code (and
// whether it is E0-extended), as the UI Events "code" specification
// relates them; the kernel turns a scan code into the virtual key
// (kernel/src/scancode.rs), as for a PC keyboard.
const SCAN = (() => {
  const t = {
    Escape: 0x01, Minus: 0x0c, Equal: 0x0d, Backspace: 0x0e, Tab: 0x0f,
    BracketLeft: 0x1a, BracketRight: 0x1b, Enter: 0x1c, ControlLeft: 0x1d,
    Semicolon: 0x27, Quote: 0x28, Backquote: 0x29, ShiftLeft: 0x2a,
    Backslash: 0x2b, Comma: 0x33, Period: 0x34, Slash: 0x35, ShiftRight: 0x36,
    NumpadMultiply: 0x37, AltLeft: 0x38, Space: 0x39, CapsLock: 0x3a,
    NumLock: 0x45, ScrollLock: 0x46, Numpad7: 0x47, Numpad8: 0x48,
    Numpad9: 0x49, NumpadSubtract: 0x4a, Numpad4: 0x4b, Numpad5: 0x4c,
    Numpad6: 0x4d, NumpadAdd: 0x4e, Numpad1: 0x4f, Numpad2: 0x50,
    Numpad3: 0x51, Numpad0: 0x52, NumpadDecimal: 0x53, F11: 0x57, F12: 0x58,
  };
  const map = new Map(Object.entries(t).map(([k, v]) => [k, [v, false]]));
  'QWERTYUIOP'.split('').forEach((c, i) => map.set(`Key${c}`, [0x10 + i, false]));
  'ASDFGHJKL'.split('').forEach((c, i) => map.set(`Key${c}`, [0x1e + i, false]));
  'ZXCVBNM'.split('').forEach((c, i) => map.set(`Key${c}`, [0x2c + i, false]));
  '1234567890'.split('').forEach((c, i) => map.set(`Digit${c}`, [0x02 + i, false]));
  for (let n = 1; n <= 10; n++) map.set(`F${n}`, [0x3a + n, false]);
  const extended = {
    NumpadEnter: 0x1c, ControlRight: 0x1d, NumpadDivide: 0x35, AltRight: 0x38,
    Home: 0x47, ArrowUp: 0x48, PageUp: 0x49, ArrowLeft: 0x4b, ArrowRight: 0x4d,
    End: 0x4f, ArrowDown: 0x50, PageDown: 0x51, Insert: 0x52, Delete: 0x53,
    MetaLeft: 0x5b, MetaRight: 0x5c, OSLeft: 0x5b, OSRight: 0x5c,
    ContextMenu: 0x5d,
  };
  for (const [k, v] of Object.entries(extended)) map.set(k, [v, true]);
  return map;
})();

// The scan code of a DOM key code: [scan, extended], or undefined.
export function scanOf(code) {
  return SCAN.get(code);
}

// The memory limits (pages) of the module's imported memory, from its
// import section: a shared memory must be made with exactly the module's
// maximum.
export function memoryLimits(bytes) {
  const b = new Uint8Array(bytes);
  let at = 8;
  const u32 = () => {
    let v = 0;
    let shift = 0;
    for (;;) {
      const byte = b[at++];
      v += (byte & 0x7f) * 2 ** shift;
      shift += 7;
      if (!(byte & 0x80)) return v;
    }
  };
  const name = () => {
    const n = u32();
    const s = new TextDecoder().decode(b.subarray(at, at + n));
    at += n;
    return s;
  };
  while (at < b.length) {
    const id = b[at++];
    const size = u32();
    const end = at + size;
    if (id === 2) {
      for (let count = u32(); count > 0; count--) {
        const module = name();
        const field = name();
        const kind = b[at++];
        if (kind === 2) {
          const flags = b[at++];
          const initial = u32();
          const maximum = flags & 1 ? u32() : undefined;
          return { module, field, initial, maximum, shared: (flags & 2) !== 0 };
        }
        if (kind === 0) u32();
        else if (kind === 1) { at++; const f = b[at++]; u32(); if (f & 1) u32(); }
        else if (kind === 3) at += 2;
        else throw new Error(`import kind ${kind} unknown`);
      }
    }
    at = end;
  }
  throw new Error('the module imports no memory');
}

// The host's CPU as far as the page can tell, for the order of
// translated code's memory accesses (`x64wasm_order=`, ARCHITECTURE "The
// translator to WebAssembly", memory ordering): 'x86-64' or 'arm' where
// it is known, else 'unknown'. Node: process.arch. Chromium:
// navigator.userAgentData's architecture (its user agent string says
// x64 on an ARM Windows too). Firefox on Linux: the user agent's. Else
// unknown (Safari's says Intel on Apple's ARM Macs).
export async function hostArch() {
  const arch = globalThis.process?.arch;
  if (arch) return arch === 'x64' ? 'x86-64' : arch.startsWith('arm') ? 'arm' : 'unknown';
  const uad = globalThis.navigator?.userAgentData;
  if (uad?.getHighEntropyValues) {
    try {
      const v = await uad.getHighEntropyValues(['architecture', 'bitness']);
      if (v.architecture === 'x86' && v.bitness === '64') return 'x86-64';
      if (v.architecture === 'arm') return 'arm';
    } catch {
      // Not given: unknown.
    }
    return 'unknown';
  }
  const ua = globalThis.navigator?.userAgent ?? '';
  const linux = /\bLinux (x86_64|aarch64)\b/.exec(ua);
  if (linux && /\bFirefox\//.test(ua)) return linux[1] === 'x86_64' ? 'x86-64' : 'arm';
  return 'unknown';
}

export class Gala {
  // bytes: the module's; cmdline: the boot's command line; bundle: the
  // files `run=` runs and loads (a Uint8Array, kernel/src/web/bundle.rs),
  // or none; onDone(status): `run=` ended with that exit status.
  // poolSize: started Workers kept waiting for a thread (0: none, every
  // thread waits for its Worker to start).
  // onHttpFailure({ method, url, failure }): a request a program made that
  // the page's fetch could not carry (http.mjs's failures); httpProxy: a
  // URL prefix every such request goes through (a CORS proxy the person
  // chose), or ''; httpHosts: names the page's fetch reaches at another
  // address (`{ name: 'host:port' }`: node-run's test server).
  constructor({ bytes, cmdline, bundle, makeWorker, log, out, onTrap, onExit, onDone, poolSize, onHttpFailure, httpProxy, httpHosts }) {
    this.module = new WebAssembly.Module(bytes);
    const limits = memoryLimits(bytes);
    if (!limits.shared) throw new Error('the module\'s memory is not shared (built without atomics?)');
    this.memory = new WebAssembly.Memory({
      initial: limits.initial,
      maximum: limits.maximum,
      shared: true,
    });
    this.cmdline = cmdline;
    this.makeWorker = makeWorker;
    this.log = log;
    this.out = out;
    this.onTrap = onTrap ?? (() => {});
    this.onExit = onExit ?? (() => {});
    this.onDone = onDone ?? (() => {});
    this.bundle = bundle ?? null;
    this.block = 0;
    this.blockWaiters = [];
    // Threads' Workers, by thread id.
    this.workers = new Map();
    this.workersMade = 0;
    this.origin = performance.timeOrigin + performance.now();
    this.cpus = Math.max(1, Math.min(64,
      (globalThis.navigator && navigator.hardwareConcurrency) || 1));
    // JSPI's standard API (Workers as CPUs: the kernel multiplexes program
    // threads on one Worker per processor where the page has it).
    this.jspi = typeof WebAssembly.Suspending === 'function' &&
      typeof WebAssembly.promising === 'function';
    this.processorWorkers = 0;
    this.trapped = null;
    this.started = 0;
    this.pool = makePool();
    this.poolSize = Math.max(0, Math.min(POOL_MAX, poolSize ?? 4));
    // Every Worker by its number; pool Workers made that are not idle yet.
    this.byNumber = new Map();
    this.poolMade = 0;
    this.poolStarting = 0;
    this.poolTaken = 0;
    this.rejoined = 0;
    this.http = new HttpHost({
      memory: this.memory, log, onFailure: onHttpFailure, proxy: httpProxy ?? '', hosts: httpHosts,
    });
  }

  // The memory's words (made again when it grew).
  words() {
    if (!this._words || this._words.buffer.byteLength !== this.memory.buffer.byteLength) {
      this._words = new Int32Array(this.memory.buffer);
    }
    return this._words;
  }

  word(i) {
    return Atomics.load(this.words(), (this.block >>> 2) + i) >>> 0;
  }

  // Starts the kernel: the boot Worker runs gala_boot. host: hostArch()'s
  // answer. Translated code's accesses are plain (the host's ordering)
  // only on an x86-64 host, whose ordering is x86's; atomic elsewhere,
  // the unknown included, unless the command line says.
  start(host = 'unknown') {
    if (!/(^|\s)x64wasm_order=/.test(this.cmdline)) {
      const order = host === 'x86-64' ? 'plain' : 'atomic';
      this.cmdline = `${this.cmdline} x64wasm_order=${order}`.trim();
      this.log(`web: page: the host is ${host}: x64wasm_order=${order}\n`);
    }
    this.started = performance.now();
    this.spawn({ id: 0, boot: true, name: 'boot' });
    this.refill();
  }

  // A new Worker, numbered; what it is given first.
  newWorker(extra) {
    const number = this.workersMade++;
    const worker = this.makeWorker((m) => this.message(m));
    this.byNumber.set(number, worker);
    worker.postMessage(this.init({ worker: number, ...extra }));
    return worker;
  }

  init(extra) {
    return {
      module: this.module,
      memory: this.memory,
      pool: this.pool,
      poolSize: this.poolSize,
      cmdline: this.cmdline,
      origin: this.origin,
      cpus: this.cpus,
      jspi: this.jspi,
      ...extra,
    };
  }

  // A thread on a new Worker (the boot thread; a thread no pool Worker
  // was idle for).
  spawn({ id, boot, stackTop, tls, name }) {
    const worker = this.newWorker({
      id,
      boot: !!boot,
      stackTop: stackTop ?? 0,
      tls: tls ?? 0,
      name,
      bundle: boot ? this.bundle : null,
    });
    this.workers.set(id, { worker, name });
  }

  // A Worker for the pool: it instantiates the module and waits for a
  // thread (worker.mjs, `poolTake`).
  poolWorker() {
    this.poolStarting++;
    this.newWorker({ poolNumber: this.poolMade++ });
  }

  // Keeps `poolSize` Workers idle or on their way.
  refill() {
    while (!this.trapped && Atomics.load(this.pool, POOL.idle) + this.poolStarting < this.poolSize) {
      this.poolWorker();
    }
  }

  message(m) {
    switch (m.t) {
      case 'spawn':
        this.spawn(m);
        break;
      case 'cpus':
        // Workers as CPUs: one Worker per processor, each running the
        // thread its processor's word names.
        for (let k = 0; k < m.n; k++) this.newWorker({ processor: k, runAt: m.runAt, name: `processor ${k}` });
        this.processorWorkers += m.n;
        // Only helper threads start on the pool's Workers now (program
        // threads run on the processors'), and few start after the
        // boot: one kept ready is enough.
        this.poolSize = Math.min(this.poolSize, 1);
        this.log(`web: page: ${m.n} Workers for gala's processors (JSPI); the pool keeps ${this.poolSize} ready for helper threads\n`);
        break;
      case 'idle':
        // A new pool Worker is ready.
        this.poolStarting--;
        break;
      case 'took':
        // A pool Worker runs thread m.id now; another takes its place.
        this.workers.set(m.id, { worker: this.byNumber.get(m.worker), name: m.name });
        this.poolTaken++;
        this.refill();
        break;
      case 'block': {
        this.block = m.addr;
        const magic = this.word(BLOCK.magic);
        const version = this.word(BLOCK.version);
        if (magic !== BLOCK_MAGIC || version !== BLOCK_VERSION) {
          this.log(`web: page: the web block at ${hex(m.addr)} has magic ${hex(magic)} version ${version}, not ${hex(BLOCK_MAGIC)} version ${BLOCK_VERSION}\n`);
          this.block = 0;
        }
        for (const w of this.blockWaiters.splice(0)) w();
        break;
      }
      case 'log':
        this.log(m.text);
        break;
      case 'out':
        this.out(m.bytes);
        break;
      case 'exit': {
        // The thread ended; its Worker went back to the pool or ends (a
        // processor's Worker runs the next thread).
        this.workers.delete(m.id);
        if (m.processor !== undefined) {
          // Stays.
        } else if (m.rejoin) {
          this.rejoined++;
        } else {
          this.byNumber.get(m.worker)?.terminate();
          this.byNumber.delete(m.worker);
        }
        this.onExit(m.id);
        break;
      }
      case 'done':
        this.onDone(m.status);
        break;
      case 'http':
        this.http.handle(m);
        break;
      case 'trap':
        // The Worker logged it; the whole kernel is now suspect.
        this.trapped ??= m;
        this.onTrap(m);
        break;
      default:
        this.log(`web: page: a Worker sent ${JSON.stringify(m.t)}, which is not a message\n`);
    }
  }

  // Resolves once the kernel published its block.
  whenBlock() {
    return this.block ? Promise.resolve() : new Promise((r) => this.blockWaiters.push(r));
  }

  // Waits (without blocking the page) until word `i` of the block is no
  // longer `value`, or `ms` passed; returns whether it changed.
  async waitWord(i, value, ms) {
    const deadline = performance.now() + ms;
    const at = (this.block >>> 2) + i;
    while (Atomics.load(this.words(), at) >>> 0 === value) {
      const left = deadline - performance.now();
      if (left <= 0) return false;
      if (Atomics.waitAsync) {
        const r = Atomics.waitAsync(this.words(), at, value | 0, Math.min(left, 100));
        if (r.async) await r.value;
      } else {
        await new Promise((res) => setTimeout(res, Math.min(left, 5)));
      }
    }
    return true;
  }

  // Whether something inside gala serves the loopback's web port (80):
  // the page offers to open it then (the bridge's `serving` word).
  serving() {
    const area = this.block ? this.word(BLOCK.bridge) : 0;
    return !!area && Atomics.load(this.words(), (area >>> 2) + BRIDGE.serving) === 1;
  }

  // A request to a server inside gala, carried by the bridge over gala's
  // loopback TCP (kernel/src/web/bridge.rs): GET or HEAD `path` on 127.0.0.1
  // `port`, with `headers` ([name, value]; the kernel carries a few). The
  // answer comes to `sink`: `head({ status, statusText, headers })`, then
  // `data(bytes)` per piece (awaited; returning false stops it). Resolves
  // to { ok: true, bytes } or { ok: false, failure, why } (BRIDGE_FAILURES;
  // `failure` 0 for one the page found itself). At most `ms` in all.
  async bridge({ method, port, path, headers = [] }, sink, ms = 35000) {
    const deadline = performance.now() + ms;
    const fail = (failure, why) => ({ ok: false, failure, why });
    await this.whenBlock();
    const area = this.block ? this.word(BLOCK.bridge) : 0;
    if (!area) return fail(0, 'this kernel has no bridge');
    const a = area >>> 2;
    const w = this.words();
    if (Atomics.load(w, a + BRIDGE.magic) >>> 0 !== BRIDGE_MAGIC) return fail(0, 'the bridge\'s area is not one');
    const count = Atomics.load(w, a + BRIDGE.slots);
    const size = Atomics.load(w, a + BRIDGE.slotSize);
    const max = Atomics.load(w, a + BRIDGE.requestMax);
    let text = `${method} ${port} ${path}\n`;
    for (const [name, value] of headers) text += `${name}: ${value}\n`;
    const request = new TextEncoder().encode(text);
    if (request.length > max) return fail(0, `a request over ${max} bytes`);
    // A free slot, waiting for one while all are busy. One the kernel
    // ended that no request of this page's holds (a request that gave
    // up before the kernel's END) is free too.
    this.bridgeHeld ??= new Set();
    let at = -1;
    for (;;) {
      for (let i = 0; i < count && at < 0; i++) {
        const base = area + BRIDGE.slot + i * size;
        const claim = (from) => Atomics.compareExchange(this.words(), base >>> 2, from, BRIDGE_STATE.claimed) === from;
        if (claim(BRIDGE_STATE.free) || (!this.bridgeHeld.has(base) && claim(BRIDGE_STATE.end))) at = base;
      }
      if (at >= 0) break;
      if (performance.now() > deadline) return fail(0, 'every slot of the bridge stayed busy');
      await new Promise((r) => setTimeout(r, 5));
    }
    this.bridgeHeld.add(at);
    try {
      return await this.bridgeAsk(a, at, request, max, sink, deadline);
    } finally {
      this.bridgeHeld.delete(at);
    }
  }

  // `bridge`'s exchange in the slot at `at` (claimed).
  async bridgeAsk(a, at, request, max, sink, deadline) {
    const fail = (failure, why) => ({ ok: false, failure, why });
    const s = at >>> 2;
    new Uint8Array(this.memory.buffer).set(request, at + BRIDGE.request);
    Atomics.store(this.words(), s + BRIDGE.len, request.length);
    Atomics.store(this.words(), s + BRIDGE.state, BRIDGE_STATE.asked);
    Atomics.add(this.words(), a + BRIDGE.doorbell, 1);
    Atomics.notify(this.words(), a + BRIDGE.doorbell);
    const windowAt = at + BRIDGE.request + max;
    const decoder = new TextDecoder();
    let bytes = 0;
    for (;;) {
      const state = await this.bridgeTurn(s, deadline);
      const words = this.words();
      const len = Atomics.load(words, s + BRIDGE.len);
      if (state === BRIDGE_STATE.head) {
        // `STATUS REASON`, then a line per header (bridge.rs, http1.rs).
        const lines = decoder.decode(new Uint8Array(this.memory.buffer).slice(windowAt, windowAt + len)).split('\n');
        const first = lines.shift();
        const head = { status: Number(first.slice(0, 3)), statusText: first.slice(4), headers: [] };
        for (const line of lines) {
          const colon = line.indexOf(':');
          if (colon > 0) head.headers.push([line.slice(0, colon).trim(), line.slice(colon + 1).trim()]);
        }
        sink.head(head);
      } else if (state === BRIDGE_STATE.piece) {
        const piece = new Uint8Array(this.memory.buffer).slice(windowAt, windowAt + len);
        bytes += len;
        if ((await sink.data(piece)) === false) {
          Atomics.store(this.words(), s + BRIDGE.state, BRIDGE_STATE.cancel);
          Atomics.notify(this.words(), s + BRIDGE.state);
          return fail(0, 'stopped by the page');
        }
      } else if (state === BRIDGE_STATE.end) {
        const result = Atomics.load(words, s + BRIDGE.result);
        Atomics.store(words, s + BRIDGE.state, BRIDGE_STATE.free);
        return result === 0 ? { ok: true, bytes } : fail(result, BRIDGE_FAILURES[result] ?? `failure ${result}`);
      } else {
        // The kernel did not answer in time (`ms`): its own deadline (30
        // s) ends the exchange and frees the slot.
        return fail(0, 'the kernel did not answer');
      }
      if (state !== BRIDGE_STATE.end) {
        Atomics.store(this.words(), s + BRIDGE.state, BRIDGE_STATE.want);
        Atomics.notify(this.words(), s + BRIDGE.state);
      }
    }
  }

  // The slot's state once it is the page's turn (HEAD, PIECE, END), or -1
  // past the deadline.
  async bridgeTurn(s, deadline) {
    for (;;) {
      const state = Atomics.load(this.words(), s + BRIDGE.state);
      if (state === BRIDGE_STATE.head || state === BRIDGE_STATE.piece || state === BRIDGE_STATE.end) return state;
      const left = deadline - performance.now();
      if (left <= 0) return -1;
      if (Atomics.waitAsync) {
        const r = Atomics.waitAsync(this.words(), s + BRIDGE.state, state, Math.min(left, 100));
        if (r.async) await r.value;
      } else {
        await new Promise((res) => setTimeout(res, 2));
      }
    }
  }

  // Puts an event in the input ring (waiting while it is full); returns
  // its number: the kernel has taken it once `read` passed it.
  async input(kind, a, b, c) {
    const words = this.words();
    const base = this.block >>> 2;
    for (;;) {
      const written = Atomics.load(words, base + BLOCK.written) >>> 0;
      const read = Atomics.load(words, base + BLOCK.read) >>> 0;
      const size = Atomics.load(words, base + BLOCK.ringSize) >>> 0;
      if (((written - read) >>> 0) < size) {
        const e = base + BLOCK.ring + (written % size) * 4;
        Atomics.store(words, e, kind);
        Atomics.store(words, e + 1, a | 0);
        Atomics.store(words, e + 2, b | 0);
        Atomics.store(words, e + 3, c | 0);
        Atomics.store(words, base + BLOCK.written, (written + 1) | 0);
        Atomics.notify(words, base + BLOCK.written);
        return (written + 1) >>> 0;
      }
      await this.waitWord(BLOCK.read, read, 50);
    }
  }

  pointer(x, y, buttons) {
    return this.input(INPUT.pointer, x, y, buttons);
  }

  // A DOM key code pressed or released; undefined if it has no scan code.
  key(code, down) {
    const s = scanOf(code);
    if (!s) return undefined;
    return this.input(INPUT.key, s[0], 0, (s[1] ? 1 : 0) | (down ? 0 : 2));
  }

  wheel(notches) {
    return this.input(INPUT.wheel, notches, 0, 0);
  }

  // Waits until the kernel took input number `n`; false after `ms`.
  async taken(n, ms) {
    const deadline = performance.now() + ms;
    for (;;) {
      const read = this.word(BLOCK.read);
      if (((read - n) | 0) >= 0) return true;
      const left = deadline - performance.now();
      if (left <= 0) return false;
      await this.waitWord(BLOCK.read, read, left);
    }
  }

  // Whether something on the console session's desktop takes typed text
  // (the start menu's search, an edit control, a console window): the
  // page shows a touch screen's keyboard while it does.
  textInput() {
    return !!this.block && this.word(BLOCK.textInput) === 1;
  }

  // The console session's frame: { w, h, flushes, generation, pixels }
  // (pixels a copy, 0x00RRGGBB), or null while there is none.
  frame() {
    if (!this.block) return null;
    for (let tries = 0; tries < 4; tries++) {
      const generation = this.word(BLOCK.generation);
      const at = this.word(BLOCK.frame);
      if (!at) return null;
      const w = this.word(BLOCK.width);
      const h = this.word(BLOCK.height);
      const f = this.word(BLOCK.flushes) >>> 2;
      const words = this.words();
      const flushes = (Atomics.load(words, f) >>> 0) + (Atomics.load(words, f + 1) >>> 0) * 2 ** 32;
      const pixels = new Uint32Array(this.memory.buffer, at, w * h).slice();
      if (this.word(BLOCK.generation) === generation) return { w, h, flushes, generation, pixels };
    }
    return null;
  }

  // Runs `job` once the control requests before it are answered: the
  // block has one control word, so the page's requests (a dump, a
  // package handed over, its word on a package the kernel asked for)
  // take turns.
  exclusive(job) {
    const next = (this.controlling ?? Promise.resolve()).then(job);
    this.controlling = next.catch(() => {});
    return next;
  }

  // Asks the kernel's control thread for `request` (CONTROL.dump, .end);
  // false if it did not answer within `ms`.
  control(request, ms) {
    return this.exclusive(() => this.controlNow(request, ms));
  }

  async controlNow(request, ms) {
    const words = this.words();
    const base = this.block >>> 2;
    const answered = Atomics.load(words, base + BLOCK.answered) >>> 0;
    Atomics.store(words, base + BLOCK.control, request);
    Atomics.notify(words, base + BLOCK.control);
    return this.waitWord(BLOCK.answered, answered, ms);
  }

  // Calls onWant(name, serial) for each package the kernel asks for (the
  // start menu's tile of one: kernel/src/web/packages.rs), once the page
  // took it (the block's wantTaken), for as long as the page runs.
  async watchWants(onWant) {
    await this.whenBlock();
    if (!this.block) return;
    for (;;) {
      const want = this.word(BLOCK.want);
      if (want !== this.word(BLOCK.wantTaken)) {
        const len = Math.min(this.word(BLOCK.wantNameLen), WANT_NAME_MAX);
        const at = this.block + BLOCK.wantName * 4;
        const name = new TextDecoder().decode(new Uint8Array(this.memory.buffer, at, len).slice());
        Atomics.store(this.words(), (this.block >>> 2) + BLOCK.wantTaken, want);
        onWant(name, want);
        continue;
      }
      await this.waitWord(BLOCK.want, want, 60000);
    }
  }

  // The page's word on request `serial` (WANT_STATE `state`, `value`):
  // the control request WANT_ANSWER, which the start menu's tile draws.
  // False if the kernel did not take it within `ms`.
  answerWant(serial, state, value, ms = 10000) {
    return this.exclusive(async () => {
      const w = this.words();
      const base = this.block >>> 2;
      Atomics.store(w, base + BLOCK.answerSerial, serial);
      Atomics.store(w, base + BLOCK.answerState, state);
      Atomics.store(w, base + BLOCK.answerValue, value | 0);
      return this.controlNow(CONTROL.wantAnswer, ms);
    });
  }

  // Hands package `name` (its `bytes`, a bundle: kernel/src/web/bundle.rs,
  // checked by the caller: package.mjs) to the kernel, which adds its
  // files to C: and starts its program: the control request PACKAGE and
  // the block's package words. The kernel makes room for the name and the
  // bytes in its own memory and the page copies them there; the tile that
  // asked for it then starts its program. Resolves to
  // { ok: true } or { ok: false, failure, why } (PACKAGE_FAILURES;
  // `failure` 0 for one the page found itself). One at a time.
  install(name, bytes, ms = 60000) {
    return this.exclusive(() => this.installNow(name, bytes, ms));
  }

  async installNow(name, bytes, ms) {
    const fail = (failure, why) => ({ ok: false, failure, why });
    await this.whenBlock();
    if (!this.block) return fail(0, 'the web block is not valid (see the log)');
    const base = this.block >>> 2;
    const at = (i) => base + i;
    const nameBytes = new TextEncoder().encode(name);
    let w = this.words();
    if (Atomics.load(w, at(BLOCK.package)) !== PACKAGE_STATE.free) return fail(0, 'the kernel has another package in hand');
    Atomics.store(w, at(BLOCK.packageLen), bytes.length);
    Atomics.store(w, at(BLOCK.packageNameLen), nameBytes.length);
    Atomics.store(w, at(BLOCK.packageResult), 0);
    Atomics.store(w, at(BLOCK.package), PACKAGE_STATE.asked);
    const answered = Atomics.load(w, at(BLOCK.answered)) >>> 0;
    Atomics.store(w, at(BLOCK.control), CONTROL.package);
    Atomics.notify(w, at(BLOCK.control));
    // Room, or an answer at once (no memory, a bad size).
    await this.waitWord(BLOCK.package, PACKAGE_STATE.asked, ms);
    w = this.words();
    if (Atomics.compareExchange(w, at(BLOCK.package), PACKAGE_STATE.room, PACKAGE_STATE.writing) === PACKAGE_STATE.room) {
      // The memory may have grown since: a view of it as it is now.
      const where = Atomics.load(w, at(BLOCK.packageAt)) >>> 0;
      const memory = new Uint8Array(this.memory.buffer);
      memory.set(nameBytes, where);
      memory.set(bytes, where + nameBytes.length);
      Atomics.store(w, at(BLOCK.package), PACKAGE_STATE.written);
      Atomics.notify(w, at(BLOCK.package));
    }
    const ok = await this.waitWord(BLOCK.answered, answered, ms);
    w = this.words();
    const state = Atomics.load(w, at(BLOCK.package));
    if (!ok || state !== PACKAGE_STATE.done) return fail(0, `the kernel did not answer within ${ms / 1000} s (its package state is ${state})`);
    const result = Atomics.load(w, at(BLOCK.packageResult)) | 0;
    Atomics.store(w, at(BLOCK.package), PACKAGE_STATE.free);
    if (result === 0) return { ok: true };
    return fail(result, PACKAGE_FAILURES[result] ?? `failure ${result}`);
  }

  // What the page knows of the run (its statistics line).
  stats() {
    return {
      workers: this.workers.size,
      workersMade: this.workersMade,
      processorWorkers: this.processorWorkers,
      jspi: this.jspi,
      poolTaken: this.poolTaken,
      poolIdle: Atomics.load(this.pool, POOL.idle),
      rejoined: this.rejoined,
      memoryBytes: this.memory.buffer.byteLength,
    };
  }
}

// 0x00RRGGBB pixels as RGBA bytes (a canvas's ImageData).
export function toRGBA(pixels, out) {
  const n = pixels.length;
  const rgba = out ?? new Uint8ClampedArray(n * 4);
  for (let i = 0, o = 0; i < n; i++, o += 4) {
    const p = pixels[i];
    rgba[o] = (p >>> 16) & 0xff;
    rgba[o + 1] = (p >>> 8) & 0xff;
    rgba[o + 2] = p & 0xff;
    rgba[o + 3] = 0xff;
  }
  return rgba;
}

// 0x00RRGGBB pixels as a binary PPM (P6).
export function toPPM(w, h, pixels) {
  const header = new TextEncoder().encode(`P6\n${w} ${h}\n255\n`);
  const out = new Uint8Array(header.length + w * h * 3);
  out.set(header);
  for (let i = 0, o = header.length; i < w * h; i++, o += 3) {
    const p = pixels[i];
    out[o] = (p >>> 16) & 0xff;
    out[o + 1] = (p >>> 8) & 0xff;
    out[o + 2] = p & 0xff;
  }
  return out;
}

export function hex(n) {
  return `0x${(n >>> 0).toString(16)}`;
}
