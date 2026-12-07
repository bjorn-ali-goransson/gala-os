# gala in WebAssembly

The kernel's NT layer and its desktop, built for WebAssembly and run in
Node or a browser tab (ROADMAP WA). The design is ARCHITECTURE "The web
platform"; this document is the working reference: the commands, the
files, the JavaScript side and what a failure leaves behind.

Status: milestone 2. The desktop boots, is drawn on a canvas and takes
the page's pointer, keys and wheel; programs run, their x86-64 code in
the interpreter (ARCHITECTURE "The x86-64 interpreter"), their files
from the page's bundle: hello.exe and 93 of gala-um's test programs pass
as wasm scenarios (`wasm_<program>`).

## Commands

| Command | What it does |
|---|---|
| `cargo xtask wasm` | builds the module: `target/wasm/wasm32-unknown-unknown/wasm/gala_wasm.wasm` |
| `cargo xtask wasm-test [filter]` | builds it and runs `wasm::WASM_SCENARIOS` in Node (`cargo xtask test` runs it too, `--no-wasm` leaves it out) |
| `cargo xtask wasm-serve [--port N]` | builds it and serves the page on `http://127.0.0.1:8080/` (cross-origin isolated) |
| `cargo xtask wasm-serve --run=<program>.exe[,...]` | the same with those programs' bundle (`/bundle.bin`); the URL it prints runs them (`run=` in `?cmdline=`) |
| `cargo xtask wasm-serve --check` | the same in Playwright's Chromium: the desktop drawn, the start menu from the Windows key, closed by a click, and `run=hello.exe` (or `--run=`) ending with status 0; prints the live time, the copy cost, Workers and memory |
| `node wasm/js/node-run.mjs --bundle=<file> <module> "run=<program>.exe"` | one program in Node (wasm-test's bundles are `target/wasm/<scenario>.bundle.bin`); exits with the program's status (its low byte, 1 when that is 0 and the status is not) |

Needs Node 22 or later (`XTASK_NODE` names another binary) and, for
`--check`, Playwright where Node's `require` finds it (a global install,
`NODE_PATH`). The page's command line is `?cmdline=` (default
`presenter=test`); `wallpaper=`, `presenter=` and the kernel's other
options apply as at a kernel's boot where the platform has them.

The build is xtask's alone (`wasm::build`): `cargo build -p gala_wasm
--target wasm32-unknown-unknown --profile wasm
-Zbuild-std=std,panic_abort`, in `target/wasm`, with the code
generation and link flags of `wasm::wasm_rustflags` (atomics, an
imported shared memory of at most 1 GiB, the stack pointer and the
thread-local storage's symbols exported). `-Zbuild-std` takes
`RUSTC_BOOTSTRAP=1` on the pinned stable toolchain, set there and
nowhere else: a named stopgap (ROADMAP "Known issues and stopgaps").
The toolchain file lists the `wasm32-unknown-unknown` target and the
`rust-src` component it needs. A clean build takes about a minute and
`target/wasm` about 470 MB.

## Files

- `kernel/src/web/`: the platform (`--features web`, wasm32 only):
  `mod.rs` (`Web`, `nt::platform`'s traits, the boot), `threads.rs`,
  `memory.rs`, `block.rs` (the web block), `js.rs` (the imports),
  `entry.rs` (user mode through the interpreter), `bundle.rs` (the
  page's files, `run=`), `line.rs` (the console's line discipline).
- `kernel/src/arch/wasm/`: the architecture without a processor: what
  needs one panics naming it (`wasm: <what> has no WebAssembly
  counterpart`).
- `wasm/src/lib.rs`: the module's exports (`gala_boot`,
  `gala_thread_start`, `gala_boot_tls`) and its global allocator.
- `wasm/js/gala.mjs`: the page's side, for Node and the browser: the
  shared memory, a Worker per kernel thread, the web block (frame,
  input ring, control requests), DOM key codes to scan codes.
- `wasm/js/worker.mjs`: one kernel thread: the instance, its stack and
  storage, the imports.
- `wasm/js/node-run.mjs`: wasm-test's driver (Node).
- `wasm/js/index.html`: the browser page; `browser-check.mjs` its check.

## Threads

Every kernel thread is a Worker running the module on the one shared
memory. The kernel makes a thread (`web::threads::spawn`: its id, a 1
MiB stack, its thread-local storage) and calls `gala_spawn`; the
Worker that asks posts to the page's main thread, which makes the new
Worker (a Worker's own Workers would end with it). The new Worker sets
`__stack_pointer` to the stack's top, calls `__wasm_init_tls` with the
storage, then `gala_thread_start(id)`. The boot Worker runs on the
module's stack and the static block `gala_boot_tls` gives; after the
boot it answers the page's control requests.

A thread that ends calls `gala_thread_exit`, which throws out of the
module; its Worker tells the page, which closes it. A thread that traps
(a panic aborts: `unreachable`) is logged as `web: thread N (name)
trapped: <message>`, after the panic hook's `web: thread N (name)
panicked at ...`; node-run.mjs then exits with status 2, the page
shows it in its status line.

The page's main thread never waits (`Atomics.wait` is not allowed
there): it polls or uses `Atomics.waitAsync`. Every wait of the kernel
is on a Worker.

## The imports

Module `gala` (kernel/src/web/js.rs has each one's contract):
`gala_log`, `gala_out`, `gala_now_ns`, `gala_unix_ms`, `gala_random`,
`gala_cpus`, `gala_cmdline`, `gala_tls_size`, `gala_tls_align`,
`gala_spawn`, `gala_thread_exit`, `gala_wait`, `gala_notify`,
`gala_web_block`, `gala_bundle_size`, `gala_bundle_read` (the boot
Worker's bundle), `gala_run_done` (the page's `onDone`); and
`env.memory`, the shared memory. Bytes read from
the shared memory are copied before `TextDecoder` or
`crypto.getRandomValues` see them (neither takes a shared buffer).

## The bundle

The files programs need, which a kernel gets as boot modules: a `u32`
count, then per file three fields of a `u32` length and its bytes: the
directory on C: (`Windows/System32`; empty for C:\), the name, the
contents (little-endian). xtask's `wasm::bundle` makes it for a
scenario's `run=` from `um_modules`, the resolution gala-um's runs use
(a program's DLLs, its data files). The page gives it to the boot
Worker (`new Gala({ bundle })`); the kernel copies it out with
`gala_bundle_read` in 16 MiB pieces, adds its files to C: and logs `web:
bundle: N of M files added (K KiB)`. `run=` then runs the programs from
C:\ on a "run" thread, logging `run: <program> finished with status
...` and the interpreter's `x64emu: ...` line for each, and calls
`gala_run_done` with the last status.

## The web block

`kernel/src/web/block.rs` `Block`, whose word offsets are gala.mjs's
`BLOCK` and must match (its `VERSION` too; the page refuses another):

| Word | Field |
|---|---|
| 0, 1 | magic `GALA` (0x414c4147), version |
| 2-4 | the console session's Test frame: pixels' address (0: none), width, height |
| 5 | the address of the frame's flush count (a u64; it moves when pixels changed) |
| 6, 7 | the session it shows; a generation bumped when the frame is placed or goes |
| 8, 9 | a control request (1 state dump, 2 end-of-run report), requests answered |
| 10, 11 | input written, input read |
| 12, 13 | the ring's size (256), input the desktop refused |
| 16... | the ring: 4 words an entry (kind, a, b, c) |

Input kinds: 1 pointer (x, y, buttons: 1 left, 2 right, 4 middle), 2
key (set 1 scan code, unused, bit 0 extended, bit 1 released), 3 wheel
(notches, positive away from the user). The page writes entry
`written % 256`, then bumps `written` and notifies; the "web input"
thread reads up to it, brings each event to the console session's
desktop through `desktop::inject` and bumps `read`.

## Observability

- The kernel's log: Node's standard error (wasm-test keeps it as
  `target/wasm/<scenario>.log`), the page's console and its log pane.
  Programs' console output goes with it (in Node each Worker writes both
  synchronously, waiting out a full pipe), a program's line kept whole
  by the line discipline (`web/line.rs`).
  The platform's lines start with `web:`; the page's own with `web:
  page:` (Node's version, the memory at start, Workers made at the end).
- `web: booted in N ms; T threads` and `gala: boot ok` end the boot;
  `web: end of run: ...` (threads made, frames free, input read and
  refused) ends a run, after the ledger and the clock's statistics.
- A failed wasm-test asks the kernel for its state dump (into the log),
  and keeps the log and the frames it compared in `target/failed/`.
- The page's state-dump button asks for the same.
- A program's run ends with `process <name> (pid N) exited with status
  ...`, `run: <name> finished with status ...` and `x64emu: <name>: N
  instructions in T ms ...` (an unimplemented instruction: a warn line
  with its bytes, `module+offset` and the branches it came by, and a
  ledger row), then `web: page: run= ended with status ...; S s since
  the start; exit status C` (node-run.mjs).

## Pitfalls

- **A field of a moving value is not an address**: the page reads the
  kernel's memory by address, so whatever it reads must stay where it
  was published (the Test frame's flush count is boxed for that).
  wasm-test fails a run whose flush count did not move with the
  pixels.
- **32-bit `usize`**: code that packs into a `usize` or shifts it by 32
  breaks on wasm32 (`ThreadId` keeps 24 bits of slot there); a constant
  wider than 32 bits fails to build, which is how the rest shows.
- **Standard error is a non-blocking pipe** under wasm-test:
  `fs.writeSync` can fail with EAGAIN when the pipe is full, which in a
  Worker would trap the kernel thread; worker.mjs waits a millisecond
  and writes the rest.
- **A Worker's messages and another's race**: program output posted to
  the main thread can arrive after the run's end; in Node it is written
  by the Worker itself.
- **The kernel's own tests take the HHDM as the identity**: a host test
  that needs frames maps them at a fixed address
  (`mm::init_identity_for_tests`) rather than moving the HHDM under
  the other tests.
