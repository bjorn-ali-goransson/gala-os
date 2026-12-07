# gala in WebAssembly

The kernel's NT layer and its desktop, built for WebAssembly and run in
Node or a browser tab (ROADMAP WA). The design is ARCHITECTURE "The web
platform"; this document is the working reference: the commands, the
files, the JavaScript side and what a failure leaves behind.

Status: milestone 1. The desktop boots, is drawn on a canvas and takes
the page's pointer, keys and wheel; programs do not run yet (they need
the x86-64 user-mode interpreter, milestone 2).

## Commands

| Command | What it does |
|---|---|
| `cargo xtask wasm` | builds the module: `target/wasm/wasm32-unknown-unknown/wasm/gala_wasm.wasm` |
| `cargo xtask wasm-test [filter]` | builds it and runs `wasm::WASM_SCENARIOS` in Node (`cargo xtask test` runs it too, `--no-wasm` leaves it out) |
| `cargo xtask wasm-serve [--port N]` | builds it and serves the page on `http://127.0.0.1:8080/` (cross-origin isolated) |
| `cargo xtask wasm-serve --check` | the same in Playwright's Chromium: the desktop drawn, the start menu from the Windows key, closed by a click; prints the live time, the copy cost, Workers and memory |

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
  `memory.rs`, `block.rs` (the web block), `js.rs` (the imports).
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
`gala_web_block`; and `env.memory`, the shared memory. Bytes read from
the shared memory are copied before `TextDecoder` or
`crypto.getRandomValues` see them (neither takes a shared buffer).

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
  The platform's lines start with `web:`; the page's own with `web:
  page:` (Node's version, the memory at start, Workers made at the end).
- `web: booted in N ms; T threads` and `gala: boot ok` end the boot;
  `web: end of run: ...` (threads made, frames free, input read and
  refused) ends a run, after the ledger and the clock's statistics.
- A failed wasm-test asks the kernel for its state dump (into the log),
  and keeps the log and the frames it compared in `target/failed/`.
- The page's state-dump button asks for the same.
- What the platform cannot do yet says so: entering user mode panics
  with `web: user mode needs the x86-64 user-mode interpreter`, a start
  menu program is refused with a warning and a ledger record.

## Pitfalls

- **A field of a moving value is not an address**: the page reads the
  kernel's memory by address, so whatever it reads must stay where it
  was published (the Test frame's flush count is boxed for that).
  wasm-test fails a run whose flush count did not move with the
  pixels.
- **32-bit `usize`**: code that packs into a `usize` or shifts it by 32
  breaks on wasm32 (`ThreadId` keeps 24 bits of slot there); a constant
  wider than 32 bits fails to build, which is how the rest shows.
- **The kernel's own tests take the HHDM as the identity**: a host test
  that needs frames maps them at a fixed address
  (`mm::init_identity_for_tests`) rather than moving the HHDM under
  the other tests.
