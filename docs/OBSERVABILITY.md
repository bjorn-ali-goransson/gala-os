# Observability: logs, events, telemetry, post-mortem

gala-os is developed mostly by agents, which can only act on what they can
read. Every boot should give machine-readable answers to: what did the
program ask for, what did we not implement, where did the time go, and
what was the state when it broke. This document is the reference for the
facilities that answer those questions, the gaps still open and the
facilities planned.

**Rule: observability carries great weight.** Every new subsystem,
driver, boot stage, format or test ships with the means to explain its
own failures: what it logs, which events it emits, what a failure leaves
behind (panic line, flight records, crash record, the failed log's extra
sections), and how an agent reads it. A failure whose cause has to be
guessed is a gap to fill before (or together with) the fix. Reviews ask:
"if this broke silently at 3 a.m., what would we have?"

**Target model: OpenTelemetry** (ROADMAP OT). New telemetry is designed
to map onto OTel's traces, spans, logs and metrics with W3C trace
context, so that a span opened in a program can be followed through
ntdll into the kernel and back. The kernel keeps compact per-CPU binary
records; an exporter produces OTLP. New events carry the fields that
mapping needs (thread, process, a span or parent when there is one)
rather than free text.

## What exists

(gala micro has a log of its own: docs/GALA_MICRO.md "What a failure
leaves behind".)

| Facility | Where | How to read it |
|---|---|---|
| Serial log | `log` macros, `kernel/src/console.rs` | `target/<profile>/test-<scenario>.serial.log`; `target/failed/<scenario>.log` |
| Counters at the end of a run | `kernel/src/nt/stats.rs`, `contention` in `kernel/src/sync.rs`, `kernel/src/callcosts.rs` | `nt:` and `stats:` lines of the serial log ("Serial log") |
| Event stream (JSON lines) | `kernel/src/events.rs` | `events=` / `XTASK_EVENTS`; `<iso>.events.jsonl`; `cargo xtask events` |
| OpenTelemetry export | `xtask/src/otel.rs` | `cargo xtask otel`, `XTASK_OTEL=1` |
| Missing-features ledger | `kernel/src/nt/ledger.rs` | `ledger:` lines; `cargo xtask report`; `ledger_except=<text>[,<text>...]` for the gaps to leave out of the table, each dump saying how many records every text kept out (`?except` lines) |
| `gala mcp`'s log | `user/gala/src/mcp.rs`, `user/gala/src/main.rs` | its standard error: a line per message (`request tools/call`), per command run (`ran gala ps: exit 0, N bytes out, N bytes err, N ms`), per refusal, and `input ended after N messages`; a test client prints it on a failure (`mcp_test`) |
| Where typed text goes | `kernel/src/nt/desktop/mod.rs` (`note_typing`), `wasm/js/page.mjs` | the kernel's log: `desktop: typing goes to the start menu's search`, `... to window N '<title>'`, `... nowhere` (with the session) each time it moves (ARCHITECTURE "Where typed text goes"; scenarios `text_focus_test`, `cmd_prompt`, `wasm_cmd`); a record that could not tell the desktop: a `window: ... its text focus is not the desktop's` warning; the browser page's log: `web: page: the device's keyboard is up` / `is down`, and a character the device's keyboard typed that no key makes (dropped, once per character) |
| Hardware report (a real machine's findings, on its boot stick) | `kernel/src/hwreport/`, `kernel/src/fs/fatwrite.rs`, `kernel/src/usb/storage.rs` | `GALA-REPORT/report-<n>.txt` in the report image's stick's `GALA REPORT` partition (`cargo xtask iso --report`; README "First boot on hardware"); `hwreport:` lines say where it went or why not |
| Gap reports (one program's ledger, kept) | `kernel/src/nt/gapreport.rs`, `kernel/src/nt/redact.rs` | `gap report:` lines; `C:\gala\reports\<id>.json`; `gala gaps`; `no_gap_reports` turns it off |
| Triage of a failed log | `xtask/src/triage.rs` | end of every failed log; `cargo xtask triage` |
| Run history, health | `xtask/src/main.rs` (`record_history`) | `target/report/history.jsonl`, `xtask: health:` lines |
| Backtraces, panic output | `arch::backtrace`, `cargo xtask symbolize` | `backtrace:` lines, symbolized in failed logs |
| Flight recorder | `kernel/src/flight.rs` | `flight:` lines after a panic, watchdog report, state dump; a crashing thread's last calls in its crash report |
| Hang watchdog | `kernel/src/flight.rs` | `watchdog:` lines |
| State dump on NMI / SIGQUIT | `kernel/src/statedump.rs` | `statedump:` lines on a timeout |
| Crash reports (programs) | `kernel/src/nt/crashreport.rs` | `crash report:` lines |
| Watchpoints the kernel arms | `kernel/src/nt/watch.rs` | `watch:` lines |
| Handled exceptions (what a program's own handlers took) | `user/testntdll/src/handled.rs`, `kernel/src/nt/crashreport.rs` | `handled exception:` lines; `handled` ledger rows |
| Suspensions (who stopped a thread) | `kernel/src/nt/thread.rs` | `suspend:` lines; `thread:   suspended by ...` and `parked at rip ...` in every thread dump; `thread suspend`, `thread resume` and `thread suspend refused` events (`events=thread`) |
| Real Windows: where a test program crashed or hung (CI's windows job) | `user/windows/fault.py`, `user/bin/run-all.ps1`, `user/windows/ci_summary.py` | a crash: the report's `fault` field and `faults.md` (code, module+offset, address, every thread's stack at the fault, re-run under the debugger with `_NO_DEBUG_HEAP=1`); a program killed at the 60 s timeout: the `stacks` field, `stacks/<program>.txt` (every thread's stack just before the kill, `fault.py --stacks <pid>`) and the summary's "Where the programs that timed out were"; both after the program's own output in `windows-output.txt` (WORKFLOW "Before committing", the `windows` job) |
| Stack captures (who called) | `kernel/src/nt/stack_at.rs` | `stack_at=<service>[:<n>]`, `stack_from=<module>`, `stack_match=<text>`, `stack_words=<n>`; `stack:` lines |
| Call tracing (into gala's DLLs) | `kernel/src/nt/tracecall.rs`, `user/trace_common.rs` | `trace_from=<dll>!<Interface>::<Method>[:<n>]` with `events=call`; `call` events, `trace:` lines |
| Import tracing (into any DLL) | `kernel/src/nt/traceimports.rs`, `arm_imports` in `user/testntdll/src/lib.rs` | `imports=<program>[!<dll>][:<n>]` (with `imports_repeat=<n>` for every call through a slot, not only the first, `imports_answers=<n>` for what each call answered, `imports_strings=<n>` for what reads as text at a call and at a trapped return, `imports_bytes=<n>` for the bytes at the places that read as none, `imports_except=<text>[,<text>...]` for the imports to leave unarmed, `imports_in=<image>` for the one image whose slots are armed) with `events=call`; `import` and `ret` events, each with `from`, the image whose import slot the call went through; `imports:` lines |
| A program's own telemetry (ETW) | `kernel/src/nt/etw/mod.rs`, `user/advapi32/src/trace.rs` | `etw=<provider or name>[:<level>[:<keyword>[:<n>]]]`; `etw:` lines |
| Crash record across reboots | `kernel/src/crash.rs` | `crash:` lines on the next boot; a sleep's record in the same area: `sleep: record:` lines (a wake that did not finish) |
| Kernel handover | `kernel/src/handover` | `handover:` lines: what is carried (`carrying N process(es)`, `carrying session N's desktop: W window(s) on the screen, R in the registry, P posted and S sent message(s), I input message(s) waiting, K key(s) released`), `refused: <why>` (the programs and desktop go on), what the next kernel converted or skipped, `resumed`, `session N's desktop resumed: ...`, `carrying console N: host pid H, P process(es), B byte(s) of output not shown yet, K key(s) queued, C character(s) being typed, R byte(s) of lines waiting` and `console N resumed: ...` (a console window's session), `requests are taken from the updater only` and `<program> (pid N) asked for a handover: refused: only the updater asks for one` (who may ask, ARCHITECTURE "The updater"), `the desktop's wallpaper is <name>, as before` (this boot had chosen another); `console: the screen keeps the desktop's last frame ...` (a handover from a desktop on the screen); `carrying session N's composition layers: L layer(s) over W window(s) (B bytes of pictures)` and `session N's composition layers resumed: ...` (LAYERS); `carrying wlanapi session N of process P: sources S, Q queued, D dropped`, `carrying session N's network icon: agent pid P, <icon>`, `carrying the wireless interface: connected with profile X (BSS B) ...` and `session N's network icon resumed: ...` (WIFI), `carrying Linux process P (name): T thread(s), F fd(s), ...` per process and `carrying N Linux process(es): ... open file description(s), pipes and memfds with their bytes, unix sockets, connections with the messages queued and fds in flight, epoll sets with their entries` (or `refused: process P has <what>`), the next kernel's `Linux process P goes on: ...`, `rebuilt N Linux process(es): ...`, `N frame(s) shared copy-on-write again` (a fork's pages) and `run: <path> goes on from the previous kernel (pid P)` (LX_*, ARCHITECTURE "Linux programs across a handover"), with the next kernel's `wlan: session N (pid P) carried by the handover: ...` (an `adopt` wlan event), `wlan: connected to "X" (carried by the handover)` or `the connection ... could not be made again: disconnected`, and `desktop: the network icon's agent (pid P) came across the handover: not started again`; on virtio-gpu `leaving the virtio-gpu at B:D.F running, showing its last picture (WxH, scanout S; K KiB of memory kept ...)` or why it is reset with the others, then the next kernel's `display: virtio-gpu at ..., taken over from the previous kernel: the screen was dark N us ...` (the reset to the picture shown again, measured) or why not and `... reset; its memory freed`; WORKFLOW "Debugging a kernel handover (R9)" |
| Hot swap marks (not a real run) | `kernel/src/hotswap.rs`, `xtask/src/hotswap.rs` | `hotswap:` lines (a kernel swap's `hotswap: kernel: ...`: its identity, the window, each patched function, the stack check and how long the CPUs were stopped), `"ev":"hotswap"`, the `hotswap` ledger entry, crash reports, state dumps, triage; `XTASK_HOTSWAP_WHY=1` for why xtask counts a function as changed |
| Clock checks | `kernel/src/time.rs`, `kernel/src/clockcal.rs`, `xtask/src/clockcheck.rs` | `tsc:`, `clock:`, `xtask: clock:` lines |
| Early boot (QEMU side, phases) | `xtask/src/telemetry.rs`, `arch::bootphase` | `.qemu.log`, `.bios.log`, `.phases.log` (galavm's `--phases <file>`), `xtask:` lines |
| galavm (gala's own virtual machine program) | `galavm/src/output.rs` | `galavm:` lines among the kernel's log on its standard output ("galavm's lines"); `target/galavm/<scenario>.log`, `.events.jsonl` and `.phases.log` of `cargo xtask galavm-test` |
| Screen | kernel screen console; Test presenter frames (`presenter=test`, GalaSession) | `cargo xtask screenshot`; `test-<scenario>.screen<n>.png`; ARCHITECTURE "Presenters (B3a)" |
| Benchmarks | `user/bench`, `user/iobench` | `bench:` lines; `cargo xtask bench` (docs/PERF.md, WORKFLOW "Benchmarks") |
| gala in WebAssembly | `kernel/src/web`, `wasm/js` | `web:` lines (the platform), `web: page:` lines (the page), `web: thread stacks:` (threads' stacks made, freed after their threads ended, held, at most at once, waiting for their Worker; `kept for good` with a warn line when one could not be listed), `web: thread N (name) trapped:` and `web: thread N trapped on Worker W:` (its stack, storage and the memory as its Worker sees it against the heap's); `web: processors:` (how gala's processors were shared, holders `moved to a free processor for a thread that could take no other`, and `T timed wakes, past their deadline by mean M us, longest L us (under 0.1 ms ...)`: how late program threads' timed waits and sleeps woke), `statedump: web: processor K:`, `web: processor K: thread N ... has passed no scheduling point` and `web: thread N ... waits holding K spin locks` (ARCHITECTURE "Processors"); `web: network: the loopback stack is up ...` (the loopback-only TCP stack at boot; `net:` counters in the end-of-run report, `statedump: net:` in the dump; GALA_WEB "Sockets"); `http: <origin> is this machine (a loopback host): its requests go to gala's own sockets` (a WinHTTP/WinINet connection to a loopback host, once per connection) and `web: page: http: <origin> is reached at <addr> (the page's own name for it)` (node-run's `httpHosts`); `web: bridge:` (the bridge to the visitor's browser: `up (...)` at boot, `127.0.0.1:80 is served` / `nothing listens on 127.0.0.1:80 any more`, a line per request with status, body bytes and time or a warn line with why, `request N refused (<why>): "<request>"`) and `web: page: bridge:` (the page's line per request, `not carried (<why>; failure N)`), `web: page: gala's web server is up: <url>`; `start: <name> (pid N, as the boot user)` (`start=`); GALA_WEB "The bridge"; `web: the page offers packages: <names>` (boot) and the kernel's `web: package <name>: asked for by the start menu (session S, its tile "<tile>"): request N to the page` (or `not asked for: <why>`, warn, ledger `web` / `page package not asked for`), `the page is fetching it`, `the page checked it against its manifest and hands it over`, `the page did not install it: <why> (request N, failure F; ...)` (error, ledger `web` / `page package not installed`; also `the page did not take it`, `the page did not answer`), `installed for the start menu's "<tile>" (request N); it starts now`; `web: page: package <name>:` (a package the start menu asked for: `asked for by gala (request N)`, `fetching N bytes from <url>`, `N bytes in T ms, SHA-256 ok`, `refused: its SHA-256 is <hex>, the manifest says <hex>` or a size that is not the manifest's, `failed: <why>`, `installed T ms after the request`, `installed already, this visit`) and the kernel's `web: package <name>:` (`N bytes from the page: F files, L hard links`, `K of F files added`, each one not added with its status, `installed (...)` or `not installed: <why>` with a ledger row `web` / `a package not installed`) and `web: package:` (a handover refused: its size, no memory, a page that never wrote it); GALA_WEB "Packages"; `web: workers:` (the Worker mode and why, at boot; what each processor's Worker ran, its resumes `for a parked thread's watch` and the parked threads `claimed for their watch by their processor's holder`, at `run=`'s end and in the state dump), `statedump: web: thread N (name):` (its processor and its stack's Worker), `web: thread N blocks processor K's Worker in Atomics.wait` and `web: thread N could not suspend its stack` (ARCHITECTURE "Workers as CPUs"); `x64wasm: <process> (pid N): ...` (the translator: what ran translated, modules compiled on the thread and their time, compiled off it in a compile Worker with the thread's waits for their arrival, those dropped while compiling (never installed) and the instructions interpreted meanwhile, exits, drops), `x64wasm: ... x64wasm_blocks=on: N of the M blocks translated ran`, `x64wasm: module N refused by this Worker: ...` and `x64wasm: the compile Worker failed ...` (ARCHITECTURE "The translator to WebAssembly"); wasm-test's `target/wasm/<scenario>.log` and `target/failed/`; the page's state-dump button; a Linux program's run (`lxrun=`) as the kernel's and gala-um's (`run: begin`, `run: <path> is pid N`, `lx: pid N stdout:`, `run: end`), `run: cannot start <path>: <why>` when it cannot start, `trace:` lines with the `trace` flag, and `web: end of run: the page's (Linux) program <name> ended with status ...` (or `did not start`, `still runs`) in the end-of-run report; docs/GALA_WEB.md "Observability" |

Fault injection, deterministic simulation and record/replay are test
tools that also explain failures: ARCHITECTURE "Fault injection",
"Deterministic simulation", "Record/replay"; WORKFLOW "Fault injection",
"Deterministic simulation"; gala-um's side in docs/GALA_UM.md.

### Serial log

The human log, shared by the kernel and program output on the serial
port.

It opens with gala's fort, the qal'a of `docs/images/gala-banner.png`
drawn in the characters a serial line is sure to carry
(`kernel/assets/fort.txt`, `console::banner`, printed before the kernel's first word and on the
page console of the WebAssembly build too). It is not decoration:
logs are read concatenated, pasted into reports and cut at both ends,
and the fort is what says that a boot began here and that nothing
before it was lost. A log that does not open on its parapet is a
piece of one, and what is missing above it is unknown.

Lines that tools and agents rely on:

- `boot memory:` (once, after the processors start): how much of the
  bootloader's reclaimable memory the kernel took back and what it kept,
  by kind (boot modules, kernel file, boot stack, the bootloader's
  descriptions), or a warning saying why it kept all of it (a processor
  not running the kernel's code); ARCHITECTURE "The bootloader's
  memory".
- `boot volume:` (once, after the manifest is verified): the partition
  the boot files came from (disk, first LBA, size, cluster size), how
  many of the manifest's files are on it at their sizes, whether their
  page lists (`/boot/gala.pages`) are the manifest's, and the file read
  back page by page against them and against its SHA-256; a warning for
  each file missing or of another size, each page list that is not the
  manifest's (where it starts in the file), and when a page or the
  whole read back differs; or what the boot
  medium is when it is not read (a CD, the network, an MBR disk, a
  handover from an older kernel); ARCHITECTURE "The boot volume". Its
  cost is the boot phase `boot_volume` (after `manifest`).
- `boot table:` (once, on an installed disk, where its module comes
  among the modules): how many boot files (and KiB) are on C: to be
  read from the boot volume when used, and whether every page is
  checked; a warning `boot table: <path> NOT served: <why>` for each
  file refused (not on the volume, another size, not in the manifest,
  its page list refused) and the count on the summary; an error when
  none can be (no boot volume, no verified manifest and page lists). A
  page refused later is a warning `file: page <n> of <path> (node <id>)
  NOT read from the boot volume: <why>` (the disk failed, or its bytes
  are not its list's), and the read fails with STATUS_IO_DEVICE_ERROR.
  At the end of a run, `boot volume: <n> files served, <p> pages read
  (<k> KiB), <r> refused`. The `persist: free memory stays low` warning
  counts the volume's pages in memory apart (`the boot volume's`): they
  may leave as written ones do.
- `mitigation:` (ARCHITECTURE "Mitigation policies"): `mitigation: pid N
  (x.exe) starts with system calls 0x4, child processes 0x1` for a
  program that is started without some of its abilities, and
  `mitigation: pid N (x.exe) tid T: its policy about new code keeps it
  from <what> (refusal K)` when one bites: the first eight times and then
  at every power of two, for a program may try again and again (the event
  stream has them all). A program that fails in a way it does not on
  Windows, with 5, 367 or 1655, is looked for here first. The state
  dump's `process: pid N gave up: ...` says what it lives without and how
  often that kept it from something, and a ledger row `mitigation policy`
  names what a program counts on that gala does not do.
- `gpu:` (the kernel's amdgpu interface, ARCHITECTURE "The kernel
  interface (A4)"): `gpu: renderD128 sim (<what>), pci <slot>
  <vendor>:<device>` once at boot when the command line makes a device
  (`amdgpu=sim`); `gpu: open NODE by pid P (name)` and `gpu: close
  pid P (name) NODE: N ioctls, R refused, S submissions; B buffers K
  KiB, M mappings left` per open, NODE `renderD128` for a Linux open
  and `\Device\Gpu0` for a Windows one (what an open left behind is in
  its close line); `gpu: open refused: pid P (name) NODE: <why>`, a
  warning, for every open the device descriptor refuses (the token's
  integrity below Medium, the DACL, or the check's status: SECURITY
  "GPU objects"); `gpu: cs pid P ctx C ip I ring R seq S: N IBs B
  bytes on K ring(s) (ip I ring R: n, ...), O BOs, W waits, G signals
  (sim: signalled, not executed)` per submission, the first eight of
  an open (ip and ring the leader's; a gang names each ring and its IB
  count); `gpu: pid P GEM_VA: point N not above its timeline's last,
  not added (errno E)` when a mapping's out point would not rise (the
  mapping is made); `gpu: pid P SYNCOBJ_EVENTFD refused: N
  registrations waiting (M of its own; ...)` at the device's or a
  process's limit, and `gpu: pid P SYNCOBJ_EVENTFD at point N dropped
  unsignalled: its sync object has no handle or fd left` (the first
  eight) for one that can no longer fire; `gpu: pid P NAME (0xNR) -> errno E` for each refused
  ioctl (NR the DRM number, so an unnamed `?` one is still known; a
  Windows caller got that errno's NTSTATUS, ARCHITECTURE "The NT
  side"), the first eight of an open (`gpu: pid P: further refusals are
  counted only` after, the close line has the count); a refused
  GEM_CREATE also logs what was asked (`gpu: pid P GEM_CREATE refused
  (errno E): size S alignment A domains D flags F`, every one: a size
  of 0 or a flag gala does not take is in it). An ioctl or INFO
  query gala does not implement is also a ledger row (`drm ioctl`,
  `amdgpu INFO`, `drm GET_CAP`, ...: "linux option missing";
  for Windows callers `GalaGpu ioctl` with the number,
  `NtDeviceIoControlFile` `gpu` with a code that is no GalaGpu one). `gala gpu` (GalaTasks op 5,
  `gpu::report`) prints the device (backend, PCI identity), the bytes
  in each heap, the submissions (and, once there are any, `gangs N;
  eventfd registrations: W waiting, F fired, D dropped`), and each
  open with its process, node,
  buffers, mappings, contexts, sync objects, submissions and refusals;
  `no gpu` without one (scenarios `gala_gpu`, `gpu_test`). The state
  dump has a `statedump: gpu: pid P handle H: ...` line for every
  Windows handle to a GPU object: an open (its `gala gpu` line), a
  buffer as a section (its handle in the open and size), a sync object
  (its timeline points) or a sync file (signalled or not) (scenario
  `gpu_statedump`); Linux descriptors are the `lx: pid P fd N:` lines.
- `stats:` (heap in use and its peak, free and total frames and the
  fewest free since boot; then `stats: frames in use by heap N, page
  tables N, kernel stacks N, user pages N, section pages N, ...`, every
  frame in use by what it is for, ARCHITECTURE "Physical memory"; a
  state dump has the same as `statedump: frames in use by ...`; `stats:
  threads: N made since boot, M in the scheduler's table (D dead not
  reaped yet), S slots`, whose table must stay at what runs, not grow
  with N: ARCHITECTURE "Threads and scheduling"; `stats: heap by owner:
  registry N KiB (K keys, V values, D KiB of value data), file tree N KiB
  (M nodes), files' pages N KiB, image layouts N KiB (I images), other N
  KiB, of T KiB in use` (`nt::stats::HeapOwners`: the registry's, the
  file system's and the image cache's structures by their capacities,
  the rest of the heap as "other"; the
  state dump prints it as `statedump: heap by owner:`, and `persist`'s
  low-memory warning as `persist: heap by owner:`; image layouts count
  the pages in memory), `stats: image pages: R of T in memory; built B
  (again after a drop A), dropped D; held by threads' last faults H; at
  alternative bases R relocated, S faults given the preferred base's
  page` (`section::PageStats`: the cache's layouts' pages and, since boot,
  pages built at a first touch or again, and dropped under memory
  pressure; H the pages the trimmer must pass by, those of threads' last
  faults, at most eight a thread, and none until it has taken its first
  page, as none can go before (`section::FaultHolds`); A close to B while
  D grows is the trimmer dropping what faults build; R the frames a
  second base of an image cost, S what it did not, ARCHITECTURE
  "Sections"; also `statedump: image pages:` and `persist: image pages:`)
  at the end of a run.
- `nt:` at the end of a run (`nt::stats`; always on, two clock reads an
  event): where the NT layer's time went, in two lines. First the sums:
  `nt: N system calls in T ms (and N waits, T ms), N user faults in T ms,
  N processes created in T ms`. A wait is a call of a service that mostly
  sleeps (`is_wait`: NtWait..., NtDelayExecution, NtRemoveIoCompletion
  and NtRemoveIoCompletionEx). Then where to look first: `nt: services by
  time: <service> N in T ms, ...; faults: N <kind> in T ms, ...; N pages
  mapped with a section's before a fault of their own`:
  - the 14 services that took longest, waits left out (`unknown
    services`: numbers no service has);
  - the faults by what they came to: `zeroed` (private memory's first
    touch), `of sections` (a page of an image, a file or shared memory
    mapped), `copied at a write`, `there already` (another processor's
    fault mapped the page first, or its access was brought up to date),
    `read back` (from the page file), `guards` (a stack grew, or the
    program was told) and `refused` (the program got an access
    violation);
  - the pages mapped around a fault. A fault on a section's page also
    maps those of the same 64 KiB unit (`UserSpace::FAULT_AROUND`; in
    WebAssembly its own page alone) that are in memory already and in the
    same state in the process's VAD (`section::resident`). They count
    whether the program touches them later or not: the faults they saved
    are at most as many.
- `stats: call path: N calls; mean ns by part: caller T lookup T before T
  service T (N) wait T (N) after T count T return T; here, in ns: ...`,
  with `callcosts` on the kernel command line only
  (`kernel/src/callcosts.rs`): what a system call costs outside its
  service. The parts in the order a call passes them: finding the calling
  thread and its process; finding the service; what is recorded before it
  runs (the clock, the flight recorder, the registers a dump or a
  handover reads); the service, or `wait` for one that mostly sleeps,
  each with its calls; what is recorded after it and what the call left
  to do (special APCs, writing back); the counters, the ledger's and the
  event stream's checks; the way back to user mode. After `here` stands
  what the kernel's own primitives cost on this machine (`reading the
  counter`, `reading the clock`, `a free lock`, `the current thread's
  id`), so that a part can be read as so many locks or clock reads. The
  marks' own cost is in no part. Without `callcosts` a call pays one load
  for it.
- `stats: locks waited for: N waits, T us: <lock> N in T us (longest T
  us); ...` (`sync::contention`, always on): every wait for a lock another
  processor held, and the eight locks waited for longest. Locks count by
  class: the name `IrqMutex::named` gave them, else the type they guard
  (`Option<Scheduler>`). A processor waits with interrupts off. In
  WebAssembly waits are counted and not timed.
- `stats: ticks: N in T us; passes of an idle processor: N in T us`
  (`time::tick_costs`, `sched::idle_costs`; not in WebAssembly): the timer
  interrupts of all processors and their time, up to the look at whether
  another thread's turn has come; and how often a processor went idle and
  what it did first (dead threads reaped, a thread to run looked for),
  which a thread that becomes ready meanwhile waits for.
- `pagefile:` lines (ARCHITECTURE "The page file"): `pagefile: created
  \pagefile.sys of N MiB (up to M MiB) ...; commit limit L MiB` at
  mount (or `pagefile: none ...` with too little room), `pagefile: grown
  to N MiB` when a commit passed the limit, `pagefile: at its maximum
  ...` and `pagefile: full ...` (once each until room comes back),
  `pagefile: the disk failed a write of N pages at slot S (pid ...)`
  (the pages stay in memory) and `... failed a read of slot S ...:
  STATUS_IN_PAGE_ERROR`; at the end of a run `stats: pagefile: ...`
  (size, most, in use and most used, pages out in writes and kept
  because written meanwhile, pages in, failures, growths, stray tokens:
  a nonzero count is a bug), also `statedump: pagefile:` and `persist:
  pagefile:` in the low-memory warning; events `page out` (`pid`,
  `pages`, `kept`, `slot`), `page in` (`pid`, `address`, `slot`), `page
  out failed`, `page in failed` (`events=fault`).
- `section: dropped N image frames (F of T frames free; image pages
  ...): <image> P pages, ...` when memory is short and image pages went
  (at most a line a second, N since the last line; ARCHITECTURE
  "Sections"), with an `image trim` event (`events=image`: `name`,
  `pages`) per image; `section: building page I of <image> failed:
  <status>` when a dropped page cannot be built again (its file changed
  or is unreadable: the fault then waits out memory and fails as one
  out of memory); `section: <image> changes: its unused layout leaves
  the cache` / `changes while in use: its layout built whole (N KiB)`
  when a file an image layout holds is written, truncated or mapped
  writable.
- `vm: pid N: protection P refused in the view|image at B (mapped M):
  S` and `vm: pid N: MEM_COMMIT P refused in the view|image at B: ...`
  when NtProtectVirtualMemory or MEM_COMMIT asks a section's view for
  more than it was mapped with (STATUS_SECTION_PROTECTION,
  STATUS_ALREADY_COMMITTED, or a caching modifier's
  STATUS_INVALID_PAGE_PROTECTION; ARCHITECTURE "Sections"), and
  `section: pid N: view protection P refused: ...` for a caching
  modifier at map time: the answer is the program's, the line says why
  it got it.
- `loader: x.exe (pid 4): kernel32.dll loaded for the process by its
  startup, not by an import (...)`: ntdll's startup loaded kernel32 into
  a process whose executable does not import it, as Windows does into
  every process but a native one (`GalaStartupModule`; ARCHITECTURE "The
  module graph"; scenario `noimport_test`), which is why a program that
  imports nothing finds kernel32 and kernelbase in PEB.Ldr; a warning
  `loader: x.exe (pid N): kernel32.dll, which the startup loads for the
  process (...), did not load (status S): the process ends` when that
  load fails (an image without kernel32, a kernel32 whose own imports do
  not bind), beside the loader's `missing dll` or `load failed` row that
  names the DLL. A process whose executable imports kernel32 itself
  gets no line.
- `process x.exe (pid 4, session 1): starting at ..., personality nt`
  (with `, 32-bit x86 (WOW64)` for a 32-bit program; `wow64:` lines say
  which wow64.dll is used, or why a 32-bit program cannot start, e.g.
  `wow64: x.exe imports DLLs, and there is no \Windows\SysWOW64\ntdll.dll
  to bind them`; `ntdll: using \Windows\SysWOW64\ntdll.dll` names the
  32-bit ntdll) and the exit line; a service or information class gala's
  wow64.dll cannot convert yet is in the ledger as `wow64.dll!service
  0x....` (with the case: `wow64.dll!service 0x0007 (AFD IOCTL)`) or
  `wow64.dll!<service>(class)`, an exception or APC it cannot hand to
  32-bit code as `wow64.dll!exception (32-bit stack full)` or
  `wow64.dll!APC (no 32-bit ntdll|32-bit stack full|64-bit routine)`,
  and the 32-bit msvcrt's longjmp over a `__try` level it cannot unwind
  as `msvcrt.dll!longjmp(try level)` (a missing msvcrt export stops the
  load as `missing export`); gala's UCRT records what it does not do as
  `ucrtbase.dll!<function>(<case>)` (a printf option, wildcard argv,
  a locale other than "C", a character beyond the BMP for `mbrtowc`),
  and a C runtime call with an invalid argument in a program without an
  invalid-parameter handler ends the process with 0xc0000409 after
  `ucrtbase: invalid parameter passed to a C runtime function, ending the
  process (0xc0000409)` on its stderr; a Rust panic in a test program
  built on ntrt prints `<program>: panic at <file>:<line>:<col>:
  <message>` before the process ends with 0xc0000409 (gala and real
  Windows alike);
  `wow64: ... cannot free an exited
  thread's 64-bit stack|TEB32` if a WOW64 thread's exit leaks them; the unknown-service line names its dispatcher
  (`unimplemented system service 0x.. (dispatcher nt::syscalls,
  personality nt)`); a thread whose personality has no dispatcher logs
  `syscall: no dispatcher for personality ..`.
- Processor state a program handed the kernel and the kernel refused
  (ARCHITECTURE "Processor state from user mode"), a warning each:
  `debug registers: <name> (pid P) thread T: refused DR7 bits .., DR6
  bits .., and disarmed address registers 0b.... (outside user space,
  or an I/O watch); DR7 is now ..` when a CONTEXT's debug registers
  held what the processor does not take from a program (a watchpoint
  that never fires because it was disarmed says so here);
  `syscall32: thread T executed SYSCALL in 32-bit code at ..; the
  processor entered through IA32_CSTAR, and the thread gets an invalid
  opcode as on Intel` (AMD and TCG only: on Intel the processor raises
  #UD itself and there is no line; the exception is the `exception`
  event as any other); `user return refused: thread T would return to
  rip .. rsp .. (aarch64: pc, sp), outside user space; it takes a page
  fault (an abort) at .. instead` when a path handed the arch layer
  registers outside user space. The last two stop after 16 lines, the
  16th saying so. A Linux signal whose handler is outside user space
  is `lx: pid P (thread T): cannot deliver signal N (NAME) to its
  handler ..: the handler is outside user space`, then the SIGSEGV.
- gala's File Explorer (`explorer.exe`, ARCHITECTURE "The file
  explorer"): `explorer: navigate <parsing name> (<n> items)`, `explorer:
  open <path>: started|no association (<code>)`, `explorer: copy|paste|
  move|delete|rename|new folder|terminal in ...`, `explorer: changed
  <dir>: <n> items (+added) (-removed)` (a change its folder watch saw), `explorer: properties ...` (a
  Linux file's permissions, uid and gid), `explorer: cannot watch ...`,
  `explorer: closed`; with `desktop: Win+E: File Explorer` when Win+E
  started it. What the namespace or the program cannot do is in the
  ledger (`shell32.dll!IShellFolder::<method>`,
  `shell32.dll!IShellItem::BindToHandler`,
  `shell32.dll!IShellItem2::<method>`,
  `shell32.dll!IPropertyStore::<method>`,
  `shell32.dll!IContextMenu::<method>(<what>)`,
  `shell32.dll!IDataObject::<method>`,
  `shell32.dll!recycle(<step>)` (the Recycle Bin's store: the user's
  SID, the store directory, a record gala cannot read, a move that
  failed),
  `shell32.dll!ShellExecute(no association)`, `explorer.exe!<what>`);
  `UNC path` is a UNC path to a server other than WSL's.
- `session` lines for a session made after boot; `window: pid P
  (session S) ... not visible across sessions` (the first 32 times).
- `winsta: pid P (x.exe, session S) is on WinSta0\Default (why)` when a
  process loads user32; a warning, `has no window station: "x\y" (why)
  gives 0xc0000034 (user32 does not start in it)`, when the name it was
  given does not exist or is closed to it (the process then ends with
  0xc0000142); `winsta: ... asked for window station "x": 0xc0000034` for
  an open of an unknown name and `winsta: ... is refused access 0x... to
  desktop "x": 0xc0000022` for one its token does not get (the first 32
  each); `winsta: made window station Service-0x...$` (ARCHITECTURE
  "Window stations and desktops (B3a)").
- `desktop: session S is live (WxH), shown by none|console|test`, `desktop:
  session S is now shown by test (WxH; was none)`, `presenter: test frame
  for session S: WxH at 0x... (...)` (where xtask's headless screen checks
  read it), a bare desktop (nothing can show it) going live: `desktop:
  session S keeps its windows (WxH), shown by none (no screen and no
  presenter=)` or `(server profile)`, a presenter refused there
  `desktop: session S cannot be shown by test: server profile`; `desktop: the
  console now shows session S (WxH; was session T, which keeps its N
  windows shown by none)` (a console switch; a warning `the console
  could not move ...; it stays` when it fails), `desktop: pid P's input
  for session S refused: 0x... (...)` (GalaSession input to a desktop no
  Test or Remote frame shows; the first 8), `presenter: remote frame
  for session S: WxH (... bytes, read through GalaSession)` (the RDP
  server's), `desktop: session S's start menu
  asked for ...: not started` (ARCHITECTURE "Presenters (B3a)"). The
  state dump's sessions line says which session the console shows, and
  each session's line what shows its desktop (a bare one `presenter none;
  never shown: <why>`).
- The RDP server (rdpsrv.exe, ARCHITECTURE "The RDP server"; its
  standard output and `C:\ProgramData\gala\rdp\rdpsrv.log`): `rdpsrv:
  certificate made|kept: ...`, `rdpsrv: listening on port P (network
  level authentication required; sessions start <program>)` or why it
  does not (`fDenyTSConnections is 1`, a bind failure with its WSA
  error); per connection `rdp: connection N from <peer>: X.224
  request, cookie <user>, protocols SSL|HYBRID|HYBRID_EX`, `selected
  HYBRID_EX`, `TLS 1.3 up (+ms)`, the package the client's first
  negoToken chose and what it offered (`CredSSP with NTLM (its own
  tokens): NTLM NEGOTIATE`, `CredSSP with Negotiate (SPNEGO):
  NegTokenInit: mechTypes MS-KRB5, KRB5, NEGOEX, NTLM; mechToken N
  bytes`), `NLA ok: <identity> (CredSSP version V, NTLM | Negotiate
  (SPNEGO), NTLM chosen)`, the client's name, build, size, depth, keyboard layout and
  static channels, `capabilities: ...`, `session S made for <user>:
  <program> started` or `reconnected to <user>'s session S`, `session S
  shown by a remote presenter at WxH (+ms)`, `first frame sent: (x, y)
  WxH, B bytes of bitmap updates (S of bitmap data, R uncompressed:
  P%) (+ms)` and `the first frame was on the
  wire T ms after it was queued`, `first input to session S: <what>`,
  once each the input the desktop does not take (`the Middle button is
  not taken yet (ignored)`, Unicode keys, the horizontal wheel), `the
  client suspends|wants updates`, `the client disconnected (reason R)`,
  `session S disconnected (kept: its programs run on)`, and last
  `connection N closed: <why> (seconds; frames, bytes of updates, input
  events; bitmap data S bytes for R uncompressed: P%, s bytes a frame
  for r)` with `the server woke N times meanwhile: D for a session's
  damage, S for the network, T on time` (a session that changes little
  shows few wakes, none of them a timer's beyond the housekeeping
  second). `capabilities: WxH at B bpp, <form>` names the bitmaps'
  form: `RDP 6.0 planar bitmaps` (32 bits) or `interleaved RLE
  bitmaps` (24, 16) with or without TS_CD_HEADER, or `uncompressed
  bitmaps (the client takes no compressed ones)`. Refusals say why and what the client was told:
  `refused: the client offers SSL without network level authentication;
  answered HYBRID_REQUIRED_BY_SERVER`, `refused: no negotiation request
  (Standard RDP Security only); dropped`, `refused: NLA: <why> (0x<status>);
  nothing was shown` (a wrong password: `[Negotiate (SPNEGO): ]NTLM
  refused the logon (user or password)`; a mechListMIC that does not
  match or a token not taken, with what the token carried, such as
  `NegTokenResp: responseToken NTLM AUTHENTICATE, no mechListMIC`; a
  blank password, a delegated user other than NTLM's, a public key proof
  that does not match), `refused: this machine shows no desktops`.
  secur32's Negotiate records in the ledger what it does not have: a
  client's first choice it passed over for NTLM
  (`secur32.dll!Negotiate(MS-KRB5)`, `(NEGOEX)`), a mechanism list
  without NTLM.
  Keys are counted, never logged; passwords never.
- Remote sessions from a browser (galaremote.exe, `gala remote allow`;
  ARCHITECTURE "Remote sessions from a browser"), on its console and the
  serial log: `remote: allowing a remote session to <name>: UDP port P,
  open for S s, ...`; `remote: address: this machine is A toward its
  router R`; `remote: mapping: asking the router R:P for UDP port P
  (PCP)`, what PCP said (`no answer to PCP; asking with NAT-PMP`, `it
  speaks NAT-PMP, not PCP`), `remote: mapping: made with PCP|NAT-PMP:
  E:P -> A:P for N s` and its renewals; when no session is possible,
  `remote: your network does not accept incoming connections: <why>`
  (no default gateway, no route to the router with the Winsock call that
  failed, no answer to PCP nor NAT-PMP, the router's own address in
  carrier-grade NAT's or a private range); `remote: certificate made|kept`;
  `remote: offer: E:P certificate <fingerprint>`; `remote: link: <url>`
  (the QR code's); then per browser `remote: ice: a browser's check from
  X (its ufrag U) verified` or refused and why, `remote: dtls: ClientHello
  from X (N suites, DTLS 1.3 offered too), answered with ...`, `remote:
  dtls: connected with X (the browser's certificate F; extended master
  secret yes; use_srtp ...)` or `remote: dtls: with X ended: the
  browser's alert A (fatal): it refused gala's certificate (its link
  names another one)`, `remote: sctp: association established`,
  `remote: channel: 'gala' opened|closed`, `remote: pairing: a remote
  user at X wants to connect; code NNN NNN shown (N attempts left)`, `a
  wrong code (N attempts left)`, `the code was right; asking the owner
  (for 60 s)`, `the browser left before it was let in (...); the offer
  stands`, `remote: owner: allowed them to see and control this
  screen|refused`, `remote: assistance: a one-use ticket for session S
  (this console's) written for the RDP server`, `remote: session: started`,
  the RDP connection's end, the SCTP statistics (bytes, retransmissions),
  `remote: offer over: <why>` (expired, withdrawn, attempts used, the
  browser or the RDP server ended the session), `remote: mapping:
  removed (...)` and `remote: UDP port P closed`. xtask adds, for the
  remote_* scenarios, its router's requests (`xtask: router: PCP MAP UDP
  port P ...: mapped|removed`), the QR code read off the screen and the
  page's states and console lines (`xtask: remote: connect-check: state
  <state>: <text>`, `... page: connect: ...`, a panic in the page's
  WebAssembly as `connect: gala_connect panicked: <message>; <stack>`;
  the page's desktop compared with the screen, `xtask: remote: the
  page's desktop is the console's screen, pixel for pixel`, or `... is
  not the screen yet: N pixels differ, within (x0, y0)-(x1, y1); it
  catches up` for each comparison before, the two pictures kept beside
  the QEMU monitor's socket as `<monitor>.page.ppm` and `.after.ppm`
  when the last one fails).
- Remote assistance (`kernel/src/nt/desktop/assist.rs`, rdpsrv's
  `assist`): rdpsrv logs `rdp: connection N: remote assistance of
  session S (galaremote's ticket ...; used up)` or why the line was
  refused (malformed, from a peer that is not the loopback, no ticket
  written, another secret), `... <user> will see and control session S,
  the console's (WxH), as its owner allowed`, `... remote assistance:
  <user> sees and controls session S`, `... the remote assistance of
  session S ended on this machine (the owner's End, or the console left
  the session: <status>)`; the kernel `desktop: session S: remote
  assistance: <name> sees and controls this desktop (WxH); the banner's
  End ends it`, a refusal while someone else helps, and `desktop:
  session S: remote assistance of <name> ended: <why> (N frames
  shown)`, with `assist` window events (`op` start, resume or end, the
  session, the helper, the size or why). Across a kernel handover:
  `handover: carrying session S's remote assistance: <name> sees and
  controls it (WxH, N frame(s) shown; ...)` before it, `handover:
  session S's remote assistance resumed: ...` after it, or, when the
  next kernel cannot go on with it, `desktop: session S: remote
  assistance of <name> ended: <why> (at the kernel handover)`.
- Kiosk mode (`kernel/src/nt/kiosk.rs`, ARCHITECTURE "Kiosk mode"):
  `kiosk: kiosk mode at boot: <program> <args> (watchdog N s)`, `kiosk:
  entered by pid P (gala.exe, user U): ...; kept for every boot`,
  `kiosk: started <program> <args> (pid P, run R)`, `kiosk: <program>
  (pid P) ended with status 0x... (<exception name>) after N ms[, ended
  by the watchdog]` followed by the `ledger:` dump and gap report a
  `run=` program's end gets (a crash's `crash report:` lines come from
  the process's end), `kiosk: restarting <program> in N ms (restart
  K)`, the warning `kiosk: watchdog: <program> (pid P) has left its
  input untaken for N s (limit L s): ending it`, `kiosk: cannot start
  <program>: <status>`, `kiosk: held back Alt+F4 (vk 0x73)` for each
  system key combination the desktop kept from the program, the warning
  `kiosk: pid P (gala.exe, user U) asked to leave kiosk mode and is not
  an administrator: refused`, and `kiosk: left by pid P (gala.exe, user
  U): <program> (pid Q) keeps running; the shell is back`. The state
  dump's `statedump: kiosk:` line (and `gala kiosk`) has the program,
  the watchdog, the running pid and run, the restarts (and how many by
  the watchdog), the last exit, when the next start is due and the keys
  held back.
- Sound (`kernel/src/sound`, ARCHITECTURE "Sound"): at boot `sound:
  virtio-sound at B:D.F: J jack(s), S stream(s), C channel map(s)`, one
  `sound: stream N: playback|capture, A-B channel(s), formats 0x...,
  rates L-H Hz, features 0x...` per stream and a `sound: jack ...` line
  per jack (or the warnings `sound: virtio-sound not usable (...)`, `...
  did not start (...)`); `sound: stream N (playback|capture) set up: R
  Hz, C channel(s), B bits, P periods of F frames` at each open; the
  warnings `sound: <request> failed: <error>`, `sound: stream N: capture
  overrun (the program left the buffer full); frames dropped` (the
  first of a stream's), `sound: the device was reset or gave up;
  setting it up again` and its errors, `sound: the sound thread could
  not start (...); the stream does not move`; and at the end of a boot `sound:
  virtio-sound: N commands, N errors, N resets, N periods played, N
  captured, N underruns, N overruns`. The state dump's `statedump:
  sound:` lines: the device's counts (device xruns and I/O errors
  among them) and its last error, then each open stream `stream N
  (playback|capture) of pid P: <state>, R Hz C ch B bits, P x F frames;
  program N frames, device N frames, N queued, N at the device; N
  underrun(s) (first at ...), N frames overrun, N lost, latency N
  bytes`: a program whose sound stopped shows as a stream with nothing
  queued and nothing at the device (it stopped writing) or with frames
  queued and none at the device (the driver stopped feeding).
  The mixer (WASAPI's shared mode, ARCHITECTURE "Sound"): `sound: mix
  on stream N (playback|capture): R Hz, C channel(s), B bits, P periods
  of F frames` when an endpoint's first client opens it, `sound: client
  N (pid P) on stream N (...): the program's format ...; F frames of
  buffer at the mix's R Hz, C channel(s); N client(s)` per client (event
  driven, converted), `sound: client N (pid P): underrun at frame F
  (the program was late, or done)` once per starvation, `sound: client
  N (pid P): capture overrun ...`, `sound: mix on stream N closed after
  F frames` (`(drained)` when it played its buffer out first), and at
  the end of a boot `sound: mixer: N client stream(s), N periods mixed,
  N captured, N client underruns, N client overruns`. The dump adds
  `statedump: sound: mixer: ...`, a line per mix (format, periods,
  frames, clients, running, draining) and a line per client: `client N
  of pid P on stream N (...): <state>; the program's format ...;
  buffer F frames, gain G/65536; program F frames, mixer F frames, F
  queued; N underrun(s) (first at ...), F frames overrun` (a program
  that hears nothing: a client never started, a gain of 0, or a ring
  empty while running). mmdevapi.dll and audioses.dll write ledger
  rows for what they do not serve (`audioses.dll!IAudioClient::Initialize(exclusive mode)`,
  `GetService? IAudioClient {iid}`, `mmdevapi.dll!RegisterEndpointNotificationCallback(...)`).
- `console N: Ctrl+C k` and `console N: pid P tid T (name) takes Ctrl+C
  k after m ms`, with a warning `took Ctrl+C k late` from 250 ms: when
  each process's control handler took the event.
- Touch screens and tablets (ARCHITECTURE "Touch"): a USB touch screen
  at set-up `usb: port N: touch screen: up to K contacts (A asked, D
  declared), F per report, X a..b Y c..d (physical ..., unit U exponent
  E), Device Mode set to multiple input|not set|no Device Mode to set`
  (with `Contact Count Maximum not read (<error>); its descriptor's D
  taken` or `Device Mode not set (<error>); its own mode stays` when the
  device refuses a request), a tablet `usb: port N: read as a tablet`;
  virtio-input ones `input: virtio-input Touch '<name>' at <bdf>: a
  touch screen of S slots (the first 10 followed), X .., Y ..` and
  `input: virtio-input Tablet '<name>' at <bdf>: an absolute pointer,
  X .., Y ..` (or that an axis' extent is empty and it is not driven);
  `desktop: first touch: contact C down at (x, y) as pointer P
  (primary), to Window(id)|Shell|Nowhere` for the first contact of the
  boot; at the end of a run `input: D touch contacts down, M moves, U
  lifted; A absolute pointer reports` (when there were any). Each
  contact's down and lift is a `touch` event in `events=window`; a
  program that never saw a touch is read against them (where it went)
  and its pointer messages' `input taken` rows. user32's ledger rows:
  `user32.dll!EnableMouseInPointer(TRUE)` (the mouse does not come as
  WM_POINTER), `user32.dll!WM_TOUCH (every touch input handle open:
  CloseTouchInputHandle)`, `user32.dll!RegisterTouchWindow(more than 32
  windows)`.
- A USB Ethernet adapter (ARCHITECTURE "USB"): `usb: CDC-ECM|CDC-NCM
  on port N, mac ..., bulk in A/MPS out A/MPS, notifications A/MPS` (or
  `no notification endpoint (the link taken as up)`) at set-up; `usb:
  cdc: link up|down (port N, NETWORK_CONNECTION v of n)` for its first
  NETWORK_CONNECTION notification and each that changes the link (n
  counts them all: a device may repeat one on every poll, as QEMU's
  usb-net does), which the stack follows with `net: link down|up
  (interface N)` and its `link down`/`link up` event (`index`); `usb: cdc: port N: speed ...` and
  `notification 0x.. (value ..) not read` when one differs from the one
  before; `usb: cdc: port N: a L-byte packet on the notification
  endpoint begins no notification` (counted in `usb::stats` errors); a
  failed transfer on any of its endpoints: `usb: port N: CDC-ECM
  transfer on endpoint D failed (completion code C); the device is no
  longer used`, its link then down. At the end of a run, after the
  `net:` counters: `usb: cdc: port N: n NETWORK_CONNECTION notifications
  read, the last said up|down` (or that none came, or that it has no
  notification endpoint), so a link that never went down shows whether
  the device ever said so.
- A USB device plugged in or unplugged while gala runs (ARCHITECTURE
  "USB", "Plugged in and unplugged"): `usb: port N: device plugged in`
  when a connection is first seen (the debounce starts), `usb: port N:
  device connected, speed S` once the port is reset and enabled, then
  the set-up lines as at boot; `usb: port N: device unplugged` (or
  `... before it was set up`); for an adapter `usb: cdc: port N: <kind>
  adapter <mac> gone (n NETWORK_CONNECTION notifications read)`; and
  `usb: port N: <kind> V:P on slot S gone; the slot disabled` (or that
  it was not, and its memory is kept). A device that cannot be set up
  leaves `usb: port N: device not used: <why>` or `reset did not
  complete; the device is not used`, and its port waits until it is
  unplugged. The stack follows a network adapter with `net: the card is
  gone (usb adapter I, mac M, interface N)` and `net: dhcp: lease lost
  (A/P): the card is gone (interface N)`, and each adapter plugged in,
  beside other cards or not, with `net: usb <kind> adapter adopted (usb
  device I on port P), mac M, interface N, link up|down, metric X, <dhcp
  or the static address>` (`no address (the static one is another
  card's)` with its warning when another card holds 10.0.2.15), or `net:
  the usb adapter on port P (device I) is not adopted: 8 cards are in
  use`, once. A card's DHCP lines name its interface.
- A USB stick (ARCHITECTURE "USB", "Mass storage"): `usb: mass storage
  on port N (V:P), interface I setting A, bulk in E/M out E/M, n LUN(s)`
  at set-up; `usb: mass storage on port N (V:P): "<vendor> <product>"
  revision R, B blocks of 512 bytes (M MiB)` once readied, or `... not
  readied: <why>` (the SCSI sense key, ASC and ASCQ of a failed
  command; `blocks of N bytes` for a size gala does not read); a
  transfer that never completes: `usb: mass storage: a transfer of the
  stick (id I) did not complete in 10000 ms; the stick is no longer
  used`; a halt or reset the stick does not take: `usb: mass storage:
  halt not cleared (...)`, `Bulk-Only reset not taken (...)`.
- The xHCI controllers' interrupts (ARCHITECTURE "USB", "Interrupts"):
  `usb: xhci at B:D.F: its events are serviced from its MSI-X|MSI
  interrupt (interrupter 0, at most one every 1000 us)`, or `usb: xhci
  at B:D.F: no interrupt (<why>); its events are polled every 10 ms`
  (with `MSI-X entry 0 not routed (...)`, `MSI-X not set up (...)` or
  `no vector for its MSI (...)` warnings before it when one was tried
  and failed); with an IOMMU, `iommu: B:D.F (xhci): interrupt remapped:
  IRTE ...`. `usb: N xHCI controllers in use` when there is more than
  one; each one's lines after the first say `(controller C)`. A
  program that waits on USB data that never comes is read against the
  state dump's interrupt line: interrupts taken but the thread not
  woken, or timed looks that keep finding events, point at the
  interrupt path, not the device.
- USB hubs (ARCHITECTURE "USB", "Hubs"): a device's path in every
  `usb:` line (`5.2.3`: hub port 3 of the hub on port 2 of the hub on
  root port 5; `1-5.2` on the second controller) and its route string
  at set-up (`usb: port P: device V:P on slot S, route 0x00032, root
  port 5`, with `, TT of slot S port P` below a high-speed hub); `usb:
  port P: a <kind> hub (V:P) on slot S, route R: n ports (m followed),
  <TT>, <power switching>, power good T ms after it is switched on;
  status changes on endpoint E/M`; `usb: hub P: its ports are powered;
  their status read`; each port change read `usb: hub P: port n:
  <status>; changed: <changes>` and each reset `usb: hub P: port n:
  reset`; `usb: hub P: hub status ...` for the hub's own power and
  over-current; a hub too deep (`below five hubs; the devices behind it
  are not seen`), a request it refuses (`request R feature F refused
  (...); the hub is no longer used`), a port whose reset never ends
  (`the hub's reset of its port did not complete`); a hub unplugged
  `usb: port P: <kind> ... gone with its hub` for each device behind it,
  the deepest first; at boot `usb: the devices behind hubs settled in T
  ms (L looks)` or that they did not in 5000 ms. The hardware report's
  `[usb]` lists them by path.
- PCI (ARCHITECTURE "Devices", "Device interrupts: MSI-X"): the
  mechanism, `pci: configuration space through the MCFG's ECAM at
  0xb0000000 (segment 0, buses 0-255; extended configuration space
  reachable)` or `pci: configuration space through I/O ports
  0xcf8/0xcfc (no MCFG: no extended configuration space)` (x86-64; a
  window that could not be mapped, or that answers the host bridge's
  ids otherwise than the ports, `pci: the MCFG's ECAM at ... answers
  00:00.0's ids as ..., the ports as ...: not used`, is a warning that
  says the ports serve); then a line per function, `pci: 01:00.0 1af4:1044 class
  00.ff: BAR1 mem32 0xfe800000, BAR4 mem64 pref 0xf800000000; caps
  MSI-X@0xdc ... PCIe@0x40; extended AER@0x100` (BARs as the firmware
  set them, unsized; an unnamed extended capability by its id), `pci:
  <addr> MSI-X: N vectors, table in BAR1 at 0x0, pending bits in BAR1
  at 0x800`, `pci: <addr> resizable BAR0 256 MiB now, sizes 256 MiB-32
  GiB`, and `pci: N functions, M with extended capabilities` (`...
  (extended configuration space not reachable)` through the ports).
  On x86-64 the IOMMUs (ARCHITECTURE "DMA remapping (AMD-Vi)"):
  `iommu: AMD-Vi at 0xfed80000 (IVRS block type 0x11, flags ...): PCI
  function 00:02.0 of segment 0, ..., <n> device entries (read)` per
  block (`(another block of the unit's is read)` for the lower types of
  the same unit), a line per device entry of the blocks read, `iommu:
  0xfed80000 serves 00:1f.2 (select; DTE setting 0x00)`, `... serves
  01:00.0-01:1f.7 (range; ...)`, `... serves 02:00.0-02:1f.7 (alias
  range): their requests carry 02:00.0's id (behind a bridge)`, `...
  serves 00:14.0 (special: I/O APIC 0; ...)`, a line per IVMD block
  (`iommu: IVMD (type 0x21, flags 0x7: mapped one to one, read and
  write) for 01:00.0: 0x..., 0x... bytes`), and `iommu: IVRS: ...`
  (warnings for blocks, device entries or IVMD blocks not kept or that
  make no sense), or `iommu: no IVRS: no AMD-Vi IOMMU the firmware
  tells of`; per unit brought up `iommu: 0xfed80000: enabled: EFR
  0x29d3: PreF PPR GT IA GA HE; host page tables up to 6 levels; device
  table at ... (65536 entries, all passthrough), command buffer at ...,
  event log at ... (256 entries each); COMPLETION_WAIT answered in N us;
  command buffer running, event log running`, its interrupt (`msi:
  00:02.0 1022:1419: MSI (capability at 0x60, control 0x0080) -> vector
  0x50 ...` and `iommu: 0xfed80000: event log on its interrupt: MSI
  vector 0x50 on APIC id 0 (PCI function 00:02.0, MSI capability at
  0x60)`, or a warning `iommu: 0x...: event log polled every 100 ms: its
  interrupt has no MSI capability` and the like), then `iommu:
  translation on (N unit(s)): every device in passthrough (domain 1)
  until its driver gives it a domain` (`; none will: <why>` with
  `iommu=pt` or more IVMD blocks than gala keeps) and `iommu: interrupt
  remapping on: each translated device's MSIs through its domain's
  table (64 entries; ...), every other device's unmapped (IV clear);
  unmapped too: I/O APIC 0 at 00:14.0` (or `iommu: interrupt remapping
  off (<why>): ...`, why being `iommu=nointremap` or `the IVRS names no
  I/O APIC (special entry)`), `iommu: not enabled
  (iommu=off)...`, or a warning `iommu: not enabled: <why>; devices' DMA
  is not remapped`. Each device a driver attaches: `iommu: 00:03.0
  1af4:1041 (virtio-net): domain 3: translated (4-level tables at ...),
  served by 0xfed80000 (IVRS select entry): its DMA reaches only what
  its driver maps; its interrupts remapped through the table at ... (64
  entries, none in use yet): it raises only the vectors routed for it`
  (`; its interrupts not remapped (<why>)` when remapping is off;
  `, its requests carrying 02:00.0's id` behind a
  bridge; `; N IVMD range(s) mapped one to one (P pages)`), `...: domain
  2, shared with 02:03.0: served by ...: its DMA reaches what their
  drivers map too` for a second device behind the same bridge, or `...:
  passthrough (domain 1): <why>` (`iommu=pt`, no IVRS entry names it,
  ...); when it lets go `iommu: 00:03.0 (virtio-net): back to
  passthrough, domain 3 freed (0 page(s) still mapped), its interrupt
  table with it` (`(N entry(ies) still routed)` when its driver reset
  the device before letting its MSI-X go), `iommu:
  02:03.0: left domain 2, which 02:05.0 keep`, or, its driver's memory
  still mapped, `iommu: 00:1f.2 (ahci): let go with 17 page(s) still
  mapped: in domain 4 until they are unmapped` and then `...: its last
  page unmapped: back to passthrough, domain 4 freed`. A fault, from the
  event log (read when the unit interrupts, or every 100 ms where it
  cannot): `iommu: fault: IO_PAGE_FAULT from 01:00.0 in domain 2
  (pcitest) at 0x4ef000: flags 0x20 (write, page not present) (entry
  <the two raw quadwords>; N more the same after it)` (other events by
  their name and raw entry; `iommu: the event log overflowed: events
  were lost; restarted`), and an `iommu_fault` event (category
  `fault`: device, domain, address, flags, `interrupt`). An interrupt a
  device's table refused (an index past its table, an entry not routed,
  an NMI or other message with no pass bit): `iommu: fault:
  IO_PAGE_FAULT from 01:00.0 in domain 2 (pcitest): an interrupt its
  interrupt remapping table refused (address 0xfee00000): flags 0x8
  (read, page not present, interrupt) (entry ...)` and the event with
  `"interrupt":true` (an IO_PAGE_FAULT is taken as one only with the
  interrupt flag and an address in the interrupt range: QEMU's DMA
  faults set that flag's bit too; QEMU logs no such entry and says `failed to remap
  interrupt from devid 0x100` on its standard error instead: WORKFLOW).
  Each interrupt remapped: `iommu: 01:00.0 (pcitest): interrupt
  remapped: IRTE 0 of domain 2's table (at ...) -> vector 0x51 on APIC
  id 0; the device sends address 0xfee00000 data 0x0`, and `iommu:
  01:00.0: IRTE 0 of domain 2 given back (vector 0x51)` when its `Msix`
  or `Msi` goes; a table full is a warning (`... vector 0x51 not routed:
  all 64 entries of domain 2's interrupt table in use`). A unit that stops answering:
  `iommu: 0x...: stopped answering commands: Stalled { head, tail,
  status }`, and `dma: N page(s) at 0x... kept: the IOMMU did not
  confirm they were unmapped` for memory that is then never freed. MSI
  (the plain capability, one message: an IOMMU's own): `msi: <addr>
  <ids>: MSI (capability at C, control W) -> vector V on APIC id A
  (address ..., data ...)`, and `msi: <addr>: MSI disabled, vector V
  given back`. MSI-X, for a
  driver that takes it: `msix: <addr> <ids>: MSI-X enabled, N vectors
  (table in BAR1 at 0x0), all masked`, each entry routed `msix:
  <addr>: entry 0 -> vector 0x50 on APIC id 0 (address 0xfee00000,
  data 0x50)` (`data 0x0: remapped, the data an IRTE's index)` for a
  device whose interrupts are remapped), `msix: <addr>: entry 0
  rewritten: address ..., data ... (a message not routed)` for a fault
  test's, and `msix: <addr>: MSI-X disabled, its vectors given
  back` when it lets go; a failure is the driver's line with
  `MsixError` (`NoCapability`, `OutsideBar { .. }`, `Vector(..)`,
  `Remap(..)`).
  `pcitest=`'s checks end in `pcitest: <check>: ok` or `pcitest:
  <check>: FAILED: <why>` after their own lines (each BAR sized, `...
  32 GiB, above 4 GiB`; the mapping, `pcitest: BAR2 mapped
  write-combining at ...: 32 1 GiB, 0 2 MiB, 0 4 KiB pages`; the
  interrupts counted, `... 0 stray`).
- The hardware report (ARCHITECTURE "The hardware report"): `hwreport:
  looking for the USB stick with the report's volume <id>`; per stick
  `hwreport: the report's volume is on the stick on port N ..., partition
  at sector S (K sectors); <whether the bootloader booted from it>` or
  `... has no report volume <id>; not written to`; `hwreport: the
  report's volume: C clusters of B bytes, F free; n report(s) there,
  this one is number m`; each write `hwreport: GALA-REPORT/report-<n>.txt
  written (K KiB; stage: S) in T ms` or `... not written (<why>); tried
  again at the next stage`; at the end `hwreport: the report is on the
  USB stick (port N): ...` or `the report could not be written to the
  stick (...); it is only on this screen`. No stick after 30 s: `hwreport:
  no USB stick with the report's volume <id> after 30 s (...)`. The
  report itself is the record a real machine's boot leaves: its log
  through its last write, with serial numbers and MAC addresses left
  out.
- ACPI's AML (`kernel/src/acpi`, ARCHITECTURE "ACPI: the AML
  interpreter", "ACPI in the kernel"): at boot `acpi: FADT revision R:
  DSDT at A, SCI N, PM1a_EVT port P, ..., reset register port 0xcf9
  value 0xf` (or `no reset register`, or `hardware-reduced`), one line
  per definition block loaded (`acpi: DSDT "BXPC" (revision 1, 8528
  bytes): 256 objects, 0 errors`), `acpi: \_PIC(1) evaluated` (or `no
  \_PIC`), the summary `acpi: AML: 1 definition block (the DSDT and 0
  SSDTs), 266 objects (35 devices, 74 methods); 37 devices and
  processors looked at, 37 present, _INI run on 0 (...); 0 errors; 2775
  steps at most in one evaluation`, `acpi: _OSI asked (answered as
  Windows 11): "Windows 2015" yes, "Linux" no` (or `the firmware asked
  no _OSI`), one `acpi: link \_SB_.LNKA set to GSI 10 (level, active
  high)` per link device (`given (its _PRS's first, by _SRS)` when gala
  chose it), `acpi: \_SB_.PCI0's _PRT (bus 0): 128 entries, 128
  routed`. Every interpreter error is a warning `acpi: AML error: <what>
  at DSDT+0x1a2 in \_SB_.PCI0._INI` (the table, the byte offset from
  its header and the method), and an access the platform refused one
  warning per address space and reason (`acpi: AML read of 32 bits at
  SystemMemory 0x... refused (usable); later ones of the kind are
  counted, not logged`). The boot phase `acpi` follows `pci`: a boot
  that stops inside the interpreter ends its phase log there. `acpi=off`
  boots without the AML. Before the AML, ACPI mode: `acpi: ACPI mode
  on: SMI_CMD 0xb2 <- 0x2, SCI_EN set after 101 us` (or `already on`, or
  a warning that it could not be had). Turning off and restarting: each
  step before it is taken (`acpi: entering S5 (soft off): \_S5
  SLP_TYPa 0, SLP_TYPb 0`, `acpi: \_PTS(5) evaluated` or `acpi: no
  \_PTS`, `acpi: S5: PM1a_CNT port 0x604 <- 0x2001 (SLP_TYP 0,
  SLP_EN)`; `power: the FADT's reset register: port 0xcf9 <- 0xf`), so
  a machine that stayed on says where it stopped, and the next line
  says why (`acpi: ... the machine is still on 1 s after SLP_EN`,
  `power: PSCI SYSTEM_OFF returned ...`). Events: at boot `acpi: power
  devices: 1 batteries (\_SB_.BAT0), 1 AC adapters (\_SB_.ADP1), 1
  lids (\_SB_.LID0), 0 power button devices, 0 sleep button devices`,
  each lid's state (`acpi: lid \_SB_.LID0: closed`), the FACS (`acpi:
  FACS at 0x...: version V, 64 bytes, hardware signature 0x...`), each
  sleep asked, by whom, and each of its steps with its time since the
  request (`acpi: sleep (S3) asked by the lid's close ...`, `sleep: S3
  asked by ...: a handover to this kernel through the firmware`,
  `acpi: S3: \_S3 SLP_TYPa 1, SLP_TYPb 1 (N us)`, each driver in use
  and whether it comes back, `acpi: S3: 00:1f.2 (8086:2922) ahci: comes
  back (set up again after the wake)` or a warning `...: cannot come
  back from sleep`, `sleep: PBT_APMSUSPEND to N window(s), taken (N ms
  after the request)`, the handover's own lines, `sleep: \_PTS(3)
  called; the devices stop now (N ms ...)`, each wake device armed or
  not and why (`acpi: S3: wake: \_SB_.LID0 armed (the lid): GPE 0x17,
  from S3; \_SB_.WKPR on (_ON) (_DSW(1, 3, 3) evaluated)`, `...: wakes
  from S1 at most: not armed`), `acpi: S3: waking stub at
  0x9b000 ...; bus mastering off on N PCI function(s)`, `acpi: S3: FACS
  waking vector <- 0x9b000; SLP_TYP 1/1, then SLP_EN`, what may wake
  the machine (`acpi: S3: wake sources: the power button (PM1
  PWRBTN_EN), GPEs 0x17, 0x18, the RTC alarm at 12:00:05 (in 5 s, the
  earliest of 1 wake timer(s); PM1 RTC_EN)`, or `; no wake timer`, or
  `the power button alone (wake events disabled: ...)`), `acpi: S3:
  SLP_EN`); a program's wake timer says whether the machine can wake
  for it (`timer: pid N (name) sets a wake timer (fResume) due in N ms`
  or `... asks for a wake timer (fResume): this machine wakes by no
  timer (<why>): STATUS_TIMER_RESUME_IGNORED`); a refusal says why (`acpi: S3 refused: ...; the machine
  stays on`, with a `sleep refused` event), and a machine that did not
  sleep says so (`acpi: S3: the machine did not sleep: ...; the new
  kernel is entered directly`, then `wake: the machine did not sleep`).
  The disk's sleep record: `sleep: record: on the disk (sector N): a
  wake that does not finish is told by the next boot` (or `not written
  (<why>)`), the woken kernel's `wake: record: the disk's (sector N)
  says the wake reached the disk's mount`, `sleep: record: cleared
  (<why>)`; a boot after a wake that did not finish warns `sleep:
  record: the last sleep's wake did not finish (...)` with the record's
  two lines (when the sleep was entered and why; how far the wake got),
  and the hardware report's [sleep] section repeats them. On aarch64,
  `psci: PSCI_FEATURES(0xc400000e) (SYSTEM_SUSPEND): NOT_SUPPORTED
  (version 1.1)` at the first sleep or wake timer asked.
  The wake: the waking entry's own lines on COM1 (`gala: wake: real
  mode`, `protected mode`, `long mode, into the kernel`: a wake that
  fails leaves on the serial port how far it got), then the woken
  kernel's `wake: woke from S3: the waking stub at ... reached the
  handover's trampoline`, what woke it with the registers that say so
  (`wake: the wake source: the RTC alarm (PM1a status 0x8400: WAK_STS,
  RTC_STS; GPE0 status: none)`, `the power button`, a GPE, then `wake:
  GPE 0x17 woke the machine: \_SB_.LID0's (_PRW): the lid (GPE 0x17)`
  once the AML is read; `a source not known` when no status bit is
  left), each PCI header set again with what the wake
  left (`wake: PCI 00:01.0 (1234:1111): header restored (the wake left
  command 0x0000, BAR0 0x8; now 0x0103, 0xfd000008)`), the display's
  mode and the chipset's registers, how the clock went on (`wake: the
  TSC counted on through the sleep: N ms (the RTC: N s)` or `... the
  clock goes on by the RTC's N s`), `wake: \_WAK(3) and \_TTS(0)
  called` (after `acpi: wake: <device> disarmed (_DSW(0, 0, 0)
  evaluated)`), `wake: PBT_APMRESUMEAUTOMATIC to N window(s)` and
  PBT_APMRESUMESUSPEND's line (`wake: PBT_APMRESUMESUSPEND to N
  window(s): woken by the power button, a person's`, or `wake: nobody
  at the machine yet (woken by the RTC alarm): PBT_APMRESUMESUSPEND
  waits for the first input`, then `wake: the first input since the
  wake (a key): PBT_APMRESUMESUSPEND to N window(s)`); a `sleep`
  event per program's request, a `woke` event (`"slept":true`, `"by"`:
  the wake source) and a `resume_suspend` event (`"at_wake"`: at the
  wake or at the first input), and
  the dump's count of sleeps asked, refused and entered), each
  adapter's and battery's (`acpi: AC adapter \_SB_.ADP1: off line`,
  `acpi: battery \_SB_.BAT0: 40000 of 50000 mWh designed at its last
  full charge (_BIX); discharging at 10000 mW, 30000 mWh left (75%)`;
  again on each of their Notify), `acpi: GPEs enabled: 0x02
  (\_GPE._E02, edge), ...` (or `no GPE has a method`), `acpi: the
  fixed power button's event enabled (PM1 PWRBTN_EN)` and `acpi: the
  SCI (SCI_INT 9) on GSI 9 (...)` (or a warning that it cannot be
  routed: no ACPI events). Each SCI: a line per PM1 block with what
  fired (`acpi: SCI: PM1a status 0x0100: the power button`) and per GPE
  with its method (`acpi: SCI: GPE 0x02: \_GPE._E02`; one enabled with
  no method is a warning); a hardware-reduced machine's Generic Event
  Devices at boot (`acpi: Generic Event Device \_SB_.GED_: interrupt
  [41] (edge, active high)`, `... interrupt 41 routed (GIC SPI, edge)`
  or a warning that it is not), and each of their interrupts (`...
  interrupt 41: _EVT(41) evaluated in N us`, or the failure with its
  place); the embedded controller (`acpi: EC: the ECDT names \_SB.EC0
  (UID 1): data port 0x62, command/status port 0x66, GPE 0x17`, `acpi:
  EC \_SB_.EC0_: _REG(3, 1) evaluated`, or `acpi: no embedded
  controller ...`; with `ec=sim` the words saying it is gala's model,
  and each host event, `acpi: EC: ec=sim: the AC adapter plugged in
  (charging at 20000 mW): query 0x50 raised`), each of its GPEs (`acpi:
  SCI: GPE 0x17: the embedded controller's`) and queries (`acpi: EC:
  query 0x50: \_SB_.EC0_._Q50 evaluated in N us`, a failed query with
  the command, what it waited for and the status), its region's failed
  accesses (the first 8), and in the dump its reads, writes, queries,
  timeouts, stale bytes and longest wait (`statedump: acpi: EC: ...`)
  with the last timeout; the panel (`acpi: panel \_SB_.GFX0.DD1F:
  brightness levels [...] (on full power 80, on battery 40); now 50
  (_BQC)`, each change with why, the `_BCM`'s time and what `_BQC`
  says after: `acpi: panel ...: the brightness-up key: 60 -> 70 percent
  (_BCM in N us; _BQC says 70)`), the programs' requests on `\\.\LCD`
  (`lcd: pid P sets the brightness: ...`, the first 8 queries, each
  refusal with its request and status) and the dump's `statedump: lcd:`
  and `statedump: acpi: panel:` lines; each Notify, `acpi: Notify(\_SB_.LID0,
  0x80): the lid's status changed`. The power button: `power: the power
  button: shutting down (Windows' default action)`, then the `shutdown`
  event (`"by":"power button"`) and `power: the power button asks to
  turn off the machine (C: written back)` before S5's lines. A program
  asking an NtPowerInformation level gala does not answer: `power: pid P
  (x.exe) asks NtPowerInformation level L, which gala does not answer`,
  once per level.
- The serial ports (`kernel/src/nt/serial/`, ARCHITECTURE "Serial
  ports"): at boot `serial: \Device\Serial1 (COM2): a 16550 at I/O
  0x2f8, IRQ 3 (GSI 3, vector 0x43, edge; on while open); /dev/ttyS1
  under Linux` after the
  `ioapic:` lines that routed it (the I/O APICs found, the MADT's
  overrides, the 8259s masked, `ioapic: ISA IRQ 3 -> GSI 3 (I/O APIC 0
  pin 3), vector 0x43, ...`; ARCHITECTURE "Device interrupts: the I/O
  APIC"), or `serial: no UART at I/O 0x2f8 (COM2)`, or why a port found
  was not named (`uart: COM2 ... IRQ 3 not routed: <why>`); for each USB serial adapter, at boot or when it is plugged
  in, `serial: \Device\USBSER000 (COM3): FTDI on USB port 5 (0403:6001,
  device 1); /dev/ttyUSB0 under Linux` (or `serial: the FTDI on USB port P (V:P) not named (...):
  no program can open it`), and when it goes `serial: COM3: the device
  is gone (\Device\USBSER000 and COM3 removed; pid P has it open: its
  requests fail from now on)`; `serial: COM2 (16550) opened by pid P
  (synchronous|overlapped): 115200 baud 8N1, DTR on, RTS on, flow
  none, lines CTS DSR DCD` (the transport named: `16550`, `FTDI`,
  `CDC-ACM`), `serial: COM2: open by pid P
  refused: pid Q has it open`, `serial: COM2: <settings> (set by pid
  P)` when they changed, warnings for the first line error of each kind
  in an open and for a full input queue, `serial: COM2: lines now ...`,
  a Linux program's open `serial: COM2 (16550) opened by pid P as
  /dev/ttyS1 (linux): ...` and each of its requests that changed
  something `serial: COM2 (/dev/ttyS1): TCSETSF by pid P: 115200 8N1,
  raw (VMIN 1, VTIME 0) (iflag ..., oflag ..., cflag ..., lflag ...)`
  (TCSETS*, TIOCMSET/TIOCMBIS/TIOCMBIC with the lines after, TCFLSH,
  TIOCSBRK/TIOCCBRK, TCSBRK's break; what it asked that is not done is
  a ledger row, `serial ioctl` or `serial termios`, and the state dump's
  `lx: pid P fd N: /dev/ttyS1 (COM2): <termios>; B bytes readable, Q in
  the port's queue, W waiting`),
  `serial: COM2: a pending read|write|WaitCommEvent of pid P cancelled
  (...)` for each overlapped request ended early, and `serial: COM2
  closed by pid P: R bytes received in N reads (U unread), S sent in W
  writes (K requests pended, C cancelled); errors: ...; I interrupts (a
  receive, b transmit, c line status, d modem status, e with nothing
  pending, f raised again)` (the interrupts on the UART only; many
  "nothing pending" or any "raised again" says the IRQ and IIR
  disagree; the close adds `; XON/XOFF: N XOFF and N XON received, N
  XOFF and N XON sent` when there were any). XON/XOFF is a line whenever
  it changes: `serial: COM2: XON/XOFF: 1 XOFF and 0 XON received, 0
  XOFF and 0 XON sent[, N SETXOFF and N SETXON]; sending paused|on[ (a
  write waits)][ (it was paused for N ms)]; the far end held off (XOFF
  sent)|the far end free, Q bytes queued`. Each port's device in the
  Plug and Play tree, which SetupAPI lists: `serial: COM3: in the Plug
  and Play tree as USB\VID_0403&PID_6001\1&gala&0&5, "USB Serial Port
  (COM3)" (Ports class, COMPORT interface)` when it is named, `serial:
  COM3: ... removed from the Plug and Play tree` when it goes, a warning
  when either fails (`SetupAPI does not list it`, `may still list it`);
  a SetupAPI call that found nothing is a ledger row
  (`setupapi.dll!SetupDiGetClassDevsW: no device of that class` with the
  class's first dword, `SetupDiClassGuidsFromNameW: no class of that
  name`). RTS toggling and an IOCTL gala lacks are ledger rows (`serial`,
  `NtDeviceIoControlFile`). A read that waited for bytes that never
  came shows as `0 bytes received`; bytes the program never read as
  `unread`. The adapter's own side: `usb: serial: FTDI|CDC-ACM on port
  N (V:P), bulk in A/MPS out A/MPS, <status bytes on every packet in,
  latency timer 16 ms | SERIAL_STATE on A/MPS, ACM capabilities C | no
  notification endpoint ...>` when it is set up, `usb: serial: port N:
  SERIAL_STATE 0x.... (DCD x, DSR y)` for the first and each change,
  `usb: serial: port N: request R (value V) refused: <error>` for a
  setting the adapter stalled (the program gets
  STATUS_IO_DEVICE_ERROR), `usb: serial: port N: SET_CONTROL_LINE_STATE
  refused ...; the function has no DTR and RTS`, and `usb: serial: port
  N: FTDI gone (X bytes in, Y out, Z SERIAL_STATE notifications)`.
- The wireless interfaces and wlanapi's sessions (`kernel/src/nt/wlan/`,
  ARCHITECTURE "Wireless interfaces and wlanapi"): `wlan: sim (1
  interface)` when `wlan=` is given (`wlan: "x": not a mode` for one
  there is not); per session `wlan: session N opened by pid P (I
  interfaces)` and `wlan: session N (pid P) closed, Q notifications
  undelivered, D dropped`; each request: `wlan: session N: I interfaces`,
  `wlan: session N query {GUID} opcode 0xX: B bytes, value type V` (or
  `status 0xc0000225 (STATUS_NOT_FOUND: no such interface)`, `...
  (STATUS_NOT_SUPPORTED: no answer to that opcode)`, `...
  (STATUS_INVALID_DEVICE_STATE: not connected)`), `wlan: session N scan
  {GUID}: B BSSes heard, scan_complete in 250 ms to K sessions` (`(some queues
  full: dropped)` when a session's queue was full), `wlan: session N
  available networks|bss list|profiles {GUID}: E entries`, `wlan: session
  N notifications 0xA -> 0xB` (`(its waiter woken)` when its
  notification thread was waiting) and `wlan: session N notified:
  source 0x8 code 7 {GUID}` as the notification thread takes one. A
  scan whose notification never reaches the program shows here as a
  `scan ... to 0 sessions` (nobody registered yet) or a `notified` line
  with no callback after it (the DLL's thread). A known opcode gala does
  not answer is a `wlanapi.dll!WlanQueryInterface` ledger record with
  the opcode, and each wlanapi function not written yet a stub record
  (`wlanapi.dll!WlanSetInterface`, ...). Connecting and the profiles:
  once per boot `wlan: a fresh machine: stored the adapter's N
  profiles` or `wlan: loaded N profiles` (`(some unreadable, dropped)`),
  with `, autoconfig connected` and `wlan: connected to "SSID"
  (autoconfig)` or `, autoconfig found nothing to connect` (`wlan: no
  profile store (status S): profiles kept in memory only` when the
  registry refused); `wlan: session N connect {GUID}: profile P (saved,
  temporary or auto) to "SSID"[, ending the connection there was]:
  connects or fails in M ms, reason 0xR (what it means); K sessions
  told` (M the join's time on the simulated air's virtual clock) and
  `wlan: session N connect: bss 02:67:61:6c:61:01`, or `temporary
  profile refused, error E, reason 0xR`; `wlan: session N disconnect {GUID}: disconnected` (or `was not
  connected`), and whatever ends a connection (a disconnect, a connect
  over it, its profile deleted) `wlan: disconnected from "SSID"
  (profile "P"): reason 0xR (what it means)`; `wlan: session N get profile P: C characters, key
  sealed` (or `in plaintext (elevated caller asked)`, `sealed
  (plaintext asked by a caller not elevated, or no key)`, `not found`);
  `wlan: session N set profile "P" at I: added at the top` (`replaced in
  place`, `ERROR_ALREADY_EXISTS ...`) or `set profile: refused, error
  E, reason 0xR`; `wlan: session N delete profile P: deleted, L left[,
  its connection ended]`; `wlan: session N set profile list (C names):
  ...`. Each is also an event (`load`, `connect`, `disconnect`,
  `get_profile`, `set_profile`, `delete_profile`, `set_profile_list`)
  with the session, the pid and the outcome. No key, pass-phrase or
  sealed blob is ever in a line or an event; a profile's name and SSID
  are.
- The simulated air and the MLME (`wlan/air.rs`, `kernel/wpa`;
  ARCHITECTURE "The simulated air"). A join: `wlan: mlme: joining
  "SSID" (BSSID, channel C, Psk|Sae|Open)`, then the station's steps
  `wlan: mlme: "SSID": authenticated`, `associated, AID A`, `4-way
  handshake done, PTK and GTK installed[, IGTK too (MFP in use)]`, and
  `wlan: mlme: joined "SSID" (BSSID): AID A, [MFP in use, ]F frames, M
  ms on the air`; what goes wrong on the way: `wlan: mlme: "SSID":
  message 1 again (N answered)` (the AP resending message 1: it could
  not verify message 2), `EAPOL-Key frame refused: <reason>`, `frame
  dropped: <Dropped>` (an unprotected robust frame under MFP, a bad
  MMIE, a replayed or forged CCMP frame), `SA Query sent` / `SA Query
  answered: the association stands`, `group rekey (GTK g, IGTK i)`; the
  AP's side `wlan: ap "SSID": refused: <why>`, `dropped: <why>`,
  `station gone (deauthenticated, reason 15: <text>)` or `(it left,
  reason 3: ...)`, `echo to <ip> not answered (no route: an isolated
  network | inside the network, no such host)`; `wlan: mlme: left
  "SSID" with a Deauthentication, reason 3 (the sender is leaving)[,
  CCMP-protected (MFP)]` whenever a connection ends; `wlan: mlme: N
  frames lost on the air (no memory)`. A join that fails is `wifi:
  association with "SSID" (BSSID) failed: <the MLME's reason> (reason
  0xR: <what the WLAN_REASON_CODE means>)` (and `wifi: the access point
  deauthenticated the station: reason 15 (...)` when it did), with an
  `assoc_failed` event carrying `why` and `reason`. The state dump's
  `wlan:` line adds `B BSSes heard`, the connection's MLME (`(mlme
  Connected, AID 1, mfp true, F frames, P probes)`) and the last trial.
  A connect that fails for no visible reason: the `wlan: mlme:` lines
  say how far the join got, the `wlan: ap` lines why the AP stopped.
- Trial connections (ARCHITECTURE "Wireless interfaces and wlanapi",
  "Trial connections"): `wifi: trial N: joining "P" for S s (session
  K, pid D): kept if <endpoint> answers, else back to "Q"` (or `else
  disconnected (no saved connection to go back to)`), `wifi: trial N:
  connected to "P", probing <endpoint>` or `"P" did not connect: reason
  0xR (...)`, each probe `wifi: trial N: probe I: <endpoint> did not
  answer (M ms of S s)` or `answered after M ms`, then `wifi: trial N:
  kept "P"` or `rolling back to "Q"` and `wifi: trial N: rolled back`
  (`rolled back, the previous network did not connect`, with `wifi:
  trial N: "Q" did not connect again: reason 0xR (...)`); `wifi: trial:
  refused, a trial is under way`. Each step is a `net` event `wlan`
  with `"what":"trial"`, the trial's id, `step` (`start`, `joined`,
  `kept`, `rolled_back`), state, probes and reason. `gala wifi connect
  --trial` prints `trial: probe I: no answer from <endpoint>` and the
  outcome, and notes its start and outcome as `wifi:` lines of its own.
- `gala wifi` and the taskbar's network icon (ARCHITECTURE "The
  taskbar's network icon"): each `gala wifi` action's outcome, as the
  command tells the kernel (GalaDesktopAction's WifiNote): `wifi:
  <action>: <outcome> (pid N[, error E][, reason 0xR])` (`wifi: scan: 3
  networks`, `wifi: connect gala-wpa3: couldn't connect to gala-wpa3:
  wrong password (pid 9, reason 0x48014)`, `wifi: forget X: forgotten`,
  `... failed: error 127 (ERROR_PROC_NOT_FOUND): wlanapi.dll has no
  WlanConnect`) and a `net` event `wifi`. The shell: `desktop: the
  network icon's agent: C:\gala\gala.exe wifi agent (pid N)` at boot (or
  why not), `desktop: wifi icon: connected to <SSID> (N bars)` (`not
  connected`, `none (no wireless adapter)`) and `desktop: wifi status:
  <text>` as they change, `desktop: wifi flyout open: N networks (a scan
  asked for)`, `desktop: wifi flyout closed`, `desktop: wifi flyout:
  <op> <SSID>` and `desktop: wifi flyout runs <gala> <args> (pid N)`,
  `desktop: wifi flyout: the password box has the focus again (the
  attempt failed)` (typing goes into it from then on), `desktop: wifi:
  the flyout's password went to pid N` (or `pid N asked
  for a password the flyout holds not for it`, `pid N ended without
  taking the flyout's password: wiped`), `the wifi agent (pid N) ended:
  the network icon goes`; `window` events `wifi icon`, `wifi status`,
  `wifi flyout`. A flyout that shows nothing new after an action: its
  `runs` line says whether the command started, the command's `wifi:`
  line what it got, the `wlan:` lines what the device did, and `desktop:
  wifi status:` what the agent made of the notifications. No password
  is in any of them; an SSID is.
- `display:` at the end of a boot (virtio-gpu commands, flushes, mode
  changes, errors, resets, the last error).
- The screen's DPI (ARCHITECTURE "Display scaling (DPI)"): `display:
  DPI 192 (200%), recommended for the panel RHT 286x179 mm: 200% (227.3
  pixels an inch)` once at boot -- the chosen DPI, whose it is (the
  recommendation, or `the user's (HKCU\Control Panel\Desktop\LogPixels
  N, Win8DpiScaling 1)`) and what the panel's size and density made the
  recommendation (`... pixels an inch ask for 175%, which would leave
  fewer than 720 lines`, `no EDID`, `the screen gives no size`); a LogPixels out of range is a warning and left; a
  `display` event `dpi` with the same numbers. A change: `display: DPI
  96 (100%, was 192), the user's, set by pid N: X window(s) stretched
  anew, Y per-monitor-aware window(s) told`. A program drawn at the wrong
  size: the first line says what the screen is at, `gala display` what
  the program's awareness is told, and dpi_test what Windows would
  answer.
- Pool and handle quotas (`nt::quota`; ARCHITECTURE "Pool and handle
  quotas"): `quota: pid P (x.exe) over its nonpaged pool: U in use + N >
  limit L` (or `paged pool`, `handle limit`) when a process is refused,
  its first four times (the rest counted); `quota: <spec>` for a
  `quota=` boot option; and at the end of a run (gala-um too) `quota:
  most per process: paged pool K KiB (x.exe pid P), nonpaged pool ...,
  handles N (...); limits ...`, the largest peaks any process reached
  against the limits new processes get (how much headroom the defaults
  leave); during the run `quota: new most per process: nonpaged pool N
  KiB (x.exe pid P)` each time that largest peak reaches a new power of
  two (from 256 KiB, or 1024 handles), so a server xtask stops before
  the end still shows how far it went; `quota: pid P (x.exe) NonPaged
  pool limit set to N (in use U)` when NtSetInformationProcess
  (ProcessQuotaLimits) changes one. A socket refused for its buffers
  shows as the owner's `over its nonpaged pool` line (a listener refused
  a listening socket logs it once per stretch); one refused by the
  network stack's own budget or for memory as `net: a loopback socket is
  refused: its N KiB of buffers are over the budget (... their buffers
  .. KiB of the stack's .. KiB ...)`, once until a socket goes.
  A TCP connection attempt nobody answered logs `net: tcp connect from
  A:P to B:Q gave up: no answer in 21 s` when the stack gives it up
  (the program's connect then fails with WSAETIMEDOUT or ETIMEDOUT),
  and the boot's network summary adds `net: tcp gave up on N connects,
  N handshakes, N connections with data unacknowledged, N closing
  connections` when it gave up on any peer (the `events=net` give-up
  events name each one).
- Kernel command-line options that add lines: `trace` (every system
  call, NT's as `trace: pid P tid T NtName(...) -> 0xSTATUS` and a
  Linux program's as `trace: pid P tid T linux write(0x1, ...) -> 0x17`
  or `-> -2 (ENOENT)`; `um --trace` in gala-um), `gputrace` (every virtio-gpu command
  and its result), `logtee=C:/dir` (what programs write below a
  directory, as `logtee: <file>: <line>`; sshd's and sshd-session's logs
  in the sshd scenarios), `conpty=trace` (a pseudo console's VT traffic
  in both directions), `wayland=trace` (every Wayland request and event
  as `WAYLAND_DEBUG=1` prints them: `wayland: pid P
  wl_display#1.get_registry(new id wl_registry#2)`, events after `->`,
  and each window message the server takes from the desktop for a
  client's windows: `wayland: pid P input: window W message M wparam X
  lparam Y`; scenarios `lx_wl_pie`, `lx_wl_input_pie`, `lx_wl_popup_pie`).

Emergency output (panic, watchdog, state dump) takes the port's lock
when it comes free within 10 ms, so whole lines do not mix with a
program's; if the interrupted code holds the lock it writes anyway.
Diagnostics that may run from an interrupt or NMI use
`IrqMutex::try_lock_untracked`, so lockdep does not record an order no
real path has.

### Event stream

A second output channel for tools: QEMU's `isa-debugcon` on port 0xe9
(`arch::debugcon`; a line held and written in one `rep outsb`, no
UART handshake), which xtask
always writes to `<iso>.events.jsonl` next to the serial log. On aarch64
(QEMU `virt`, no ISA bus) the kernel writes the same file itself through
Arm semihosting, its path named by the host for each run (the kernel
asks for it when the command line has `events_host`, which xtask adds
to every aarch64 test image, and says it: `events: file <path>`; a
stream the host finds short in another file than that one fails saying
so). One JSON
object per line, starting with `"t"` (ns since boot), `"cpu"`, `"by"`
(the client id of the thread whose work emitted it: an NT thread id, a
Linux tid, 0 for a kernel thread; the scheduler keeps it per CPU, so
`emit` reads it with one load) and `"ev"`; `pid`/`tid` in the rest name
the event's subject, which may be another thread:

    {"t":ns,"cpu":0,"by":8,"ev":"syscall","pid":4,"tid":8,"name":"NtCreateFile",
     "args":[...],"status":"0xc0000034","ns":1200}

Off by default and cheap when off (one relaxed atomic load of the
category mask). `events=<categories>` or `events=all` on the kernel
command line; `XTASK_EVENTS=all cargo xtask boot-test` for every
scenario; `EVENT_EXPECT` in xtask checks a scenario's stream (scenario
`events`). `events_from=<seconds>` starts the stream that long after
boot (a kernel thread sets the mask then and logs `events: the stream
starts now`): a failure late in a long run without the run's whole
stream (office_install's staging, half an hour in:
`XTASK_CMDLINE=events_from=2100`). A run that ends before that second
never opens the stream at all, and an instrument that found nothing to
write says that (`the stream does not start until 170 s after boot
(events_from=) and the run ended first`) rather than blaming the mask
it was given.

`events_from=call:<service>` opens the stream at the first such system
call instead of at a second of the clock, and logs `events: the stream
starts at the first <service> (events_from=)` when it is armed and
`events: the stream starts now (the first <service>, uptime_ms=)` when
it opens. This is the form for a window over what a program does after
some point of its own: how long a run takes to reach that point is the
machine's business, so a clock placed window is a guess about the
machine's speed, and a loaded one turns the margin into none
(`import_window` pins exact call counts and opened its window inside
the wrong batch on a CI runner that had to build QEMU from source). The
name must match whole and the case is ignored; only the processes
`events_pid=` and `events_match=` choose can open it. A run that never
makes the call never opens the stream, and the same instruments say so
(`the stream waits for a system call the run never made
(events_from=call:)`).

Writing an import slot is three steps -- the page is made writable, the
slot written, the protection put back -- and a warning about one names
which of the three failed, because they do not leave the same thing
behind. A slot whose page could not be relaxed, or whose write faulted,
still holds what it held: being armed it keeps trapping, so `every call
through it faults`, and being unarmed it is not counted among the armed
(`is not armed`). A slot whose protection could not be put back holds
the value that was written: the trace is exactly as meant and costs
nothing per call, and what is left behind is a page the program can
write to (`its page stays writable`). A log that read as the first case
when it was the third sent a reader looking for a cost that was not
there.

#### What the stream costs

Through port 0xe9 it is its bytes, and nothing else: about 12 us for
each one that leaves the guest. So on x86-64 the stream leaves by DMA
through a virtio console when the machine has one, which every boot
scenario's machine does (ARCHITECTURE "The event stream's transport"):
a line is copied into a buffer the device reads, and costs one notify.
On galavm a line is one 32-bit write to the port, its address.
The measurements below are the port's, which is what a machine without
the device still pays. (galavm's machines have none; on Windows a line
is one exit there, and the samples galavm takes itself, `--samples`,
cost the guest no writing.) `user/import_cost_test` makes calls through
one traced import (5 000; the table was measured with 20 000 on a laptop
under KVM), and four runs of it differ only in what is written, so the
difference between their in-kernel seconds is the stream itself
(scenarios `import_cost_test`, the program with nothing armed, and
`import_cost`, the calls recorded and their arguments quoted; the two in
between are the same program with `XTASK_CMDLINE=`):

| what the run writes | in the kernel | an event |
|---|---|---|
| nothing armed | 0.9 s | -- |
| every call faults and the slot is rewritten twice, nothing written | 1.0 s | below noise |
| and `events=call`, 162 bytes an event | 41.6 s | 2.1 ms |
| and `imports_strings=` too, 214 bytes an event | 59.9 s | 3.0 ms |

What an event costs is the host's figure, not gala's: a CI runner's KVM
pays about twice the laptop's (the 20 000 calls took 96-121 s there,
against `import_cost`'s 120 s limit, which is why the program now makes
a quarter of them), and under TCG, where a port write is no exit at
all, the same 5 000 calls cost 3.4 s. So the trap machinery is free and
the bytes are everything. It is the
crossing itself and not the device, QEMU's work or the formatting: the
same stream written to port 0x80, which has no device behind it at all,
costs 37.4 s of the 41.6; and holding each line and handing it to the
port in one `rep outsb`, 162 bytes in one instruction where there were
162 instructions, changed nothing, because KVM leaves the guest once a
byte for string I/O as it does for single writes. Word's own traced log
shows the same figure from the other side: its events stand 2 ms apart,
one after another, so the give-up box that a traced run reaches at
863 s and an untraced one at 33 s is 848 s of transport.

The `arm_import_cost` twin of the same scenario costs 18.3 s, writing a
piece of a line per semihosting trap rather than a byte per exit, which
is not a like-for-like figure (aarch64 runs under TCG here, x86-64
under KVM) but is the only other transport there is to compare with.

A traced run's length is therefore the instrument's and not the
system's, and the kernel's share of its profile is the instrument too:
of the 3123 kernel samples taken inside one Direct3D device creation in
such a run, 90% sit under `DebugCon::write_fmt`, reached from
`nt::syscalls::syscall_event` and `nt::process::on_user_exception` (the
fault event). `office_word`'s 31 s of run time becomes 74 s with
`events=syscall` and 441 s with `events=all`. So only the user-mode
samples say where a program's time goes, and what keeps the cost near
the question is writing less: `events=syscall` rather than `all`,
`events_pid=`, `events_match=`, a narrowed `imports=`, and
`events_from=` for a failure late in a long run. What a run paid is in
its own log, the summary saying which way the lines went -- `events: N
written: V through the virtio console, P writes of the debug console's
port` -- and the stream crossing a line at a time instead of a byte at
a time is the virtio console. A run where V is not N wrote the rest to
the port: the lines before the device started (none in a boot
scenario: it starts right after PCI configuration space, before any
program), or after a warning that the device was given up on. xtask
counts the lines of the host's file against N for every run that
started from boot (`stream_complete`), so a transport that loses lines
fails the scenario that lost them and names how many.

| Category | Events |
|---|---|
| `syscall` | each call (pid, tid, nr, name, args, status, ns); a Linux process's are `lx syscall` events (pid, tid, nr, name, the six arguments as entered, `ret`: the result or a negative errno, ns), what strace shows, under the same `events_pid` and `events_match`; `wait` on entry to a wait, so a thread blocked for good shows. A wait names the object it waits on and a call that signals one (`NtSetEvent` and the rest of that list, `acts_on`) the object it signals: `obj` its type, `oid` its identity (its address, the same in every process), `on` its name in the namespace where it has one, `h` the handle the call was given; the first object, for a wait on several. A wait that never ends is answerable from the stream alone this way -- the call that should have signalled that `oid` is in it beside the wait, or no call is, which is the answer (scenario `events_object`). `events_pid=a,b,..` limits system calls and waits to those processes (scenario `events_pid`; `XTASK_CMDLINE=events_pid=4` for a boot test), and `events_match=<text>` adds every process whose command line contains the text when it starts (a program's processes chosen by what they are: `events_match=network.mojom.NetworkService` for Chromium's network service; scenario `events_match`); 64 processes at most |
| `image` | the exe and every image view (pid, NT path, base, size) |
| `thread` | create (start address: the Win32 start routine, TEB, `teb32`: a WOW64 thread's 32-bit TEB, else 0), name (`thread name`: SetThreadDescription's, as NtSetInformationThread ThreadNameInformation sets it), exit (status) |
| `process` | start (command line, `"session"`, `"personality":"nt"`, `"machine"`: `"x86"` for a 32-bit process running through WOW64, `"x64"` otherwise, `"ppid"` and `"ptid"`: the parent process and the thread that created it, 0 for processes the kernel starts; `"elevated"`: its primary token is elevated (TokenElevation; the log line ends in `, elevated token`), `"package"`: the package SID of the app container it runs in, else empty; scenario `events_process`), exit (with the process's pool and handle peaks: `paged_peak`, `nonpaged_peak` in bytes, `handles_peak`); `session` (a session made after boot: id, its BaseNamedObjects); `quota exceeded` (pid, `kind`: `paged pool`, `nonpaged pool` or `handle limit`, `usage`, `want`, `limit`, `count`: the process's refusals so far; every refusal, unlike the log line); `process terminate` (TerminateProcess of another process: `by`, pid, status; with the log line `process: pid B (x.exe) terminates pid P (y.exe) with status S`, so who ended a process is in the log); `job` (what happens in a job object, one event per message a completion port would get, whether one listens or not: `job` its number, `message` (`new process`, `exit process`, `active process limit`, ...), `pid`; and `interface limit` with `limit`, each time a job's limits keep a program from another's window or from the clipboard, which the log says once per job; ARCHITECTURE "Job objects"); `mitigation` (what a program gave up: `pid`, `policy` its number, `name`, and either `flags` with `by`, `start` for one it starts with and `itself` for one it set; or `refused`, what the policy kept it from, with `tid`, every time; ARCHITECTURE "Mitigation policies"); `signal denied` (a Linux kill, tgkill, tkill or pidfd_send_signal refused by kill(2)'s permission rule: `by`, `pid`, `signal`, `service`; with the warning `security: pid B (x) may not signal linux process P (kill, signal S): another user's (EPERM; N refusals so far)`); `access denied` (an open of a process, thread or token refused by its descriptor, or by an identification-level token: `by`, `type` process, thread or token, `id`, `desired`, `status`; the first 64 refusals of a boot and every hundredth after are also warnings, `security: pid B (x.exe) denied process access 0x... to process P (y.exe): 0xc0000022 (N refusals so far)`, so a task manager polling what it may not open does not fill the log; ARCHITECTURE "Access checks"); the task manager's (`nt::tasks`, ARCHITECTURE "The task manager"): `tasks query` (each GalaTasks list: `by`, `nt`, `linux` and `hung` counts; the first query of each caller also a `tasks: pid P (x.exe) lists the processes: ...` line, every 10th a `tasks: pid P (x.exe) listed the processes C times: the last G every X ms on average (longest L ms); its threads ran Y ms per listing meanwhile (CPU time), a listing itself took Z ms` line (a refresh that overruns its timer against a slow query; scenario `wasm_taskmgr`), and each process's first "Not responding" a `tasks: pid P (x.exe) is not responding: ...` line), `tasks threads` (each GalaTasks op 4 list of the threads with their scheduling statistics, which the Statistics view and `gala stats` read: `by`, `threads`, `waiting` (blocked right now), `late` (threads made while the list was being read, left out of it and logged: `tasks: pid P (x.exe) lists the threads: left out N made while listing`); the first query of each caller also a `tasks: pid P (x.exe) lists the threads: N threads, K waiting, 47 buckets` line, and with it the ledger rows for the statistics the kernel does not count yet (`tasks`/`system call latency percentiles`, `page faults per second`, `growing working set, commit and handles (leak suspects)`, `kernel lock contention and wait`, `the objects a wait names`); scenario `taskstats`), `tasks end` (End task of a Linux process or distribution: `by`, `what`, pid, `detail` (the signal, or the distribution and how many processes ended), status; always a `tasks: pid P (x.exe) ends ...` line), and `lx signal` for the signal itself; scenario `taskmgr`), `restart` (a process restarts the machine through GalaDesktopAction's ACTION_RESTART: its `pid`; an unattended install's `reboot = yes`, ARCHITECTURE "Installing gala onto a disk"; always a `power: pid P restarts the machine (C: written back)` line after C: is written back, and a `power:` warning for a caller that is not elevated or a platform that cannot restart; scenario `install_unattended`; also NtShutdownSystem's ShutdownReboot, with `"action":1`), `shutdown` (NtShutdownSystem turns the machine off, ExitWindowsEx's: `pid`, `action` 0 or 2; the power button's: `"by":"power button"`, scenario `acpi_power_button`; always a `power: pid P (x.exe) asks to turn off the machine (C: written back)` line, then ACPI's steps, `acpi: entering S5 ...`, `acpi: S5: PM1a_CNT port 0x604 <- 0x2001 (SLP_TYP 0, SLP_EN)`, the last line a machine that turned off leaves; a caller without SeShutdownPrivilege enabled is a `power: ... without SeShutdownPrivilege enabled: refused` warning and no event; scenarios `shutdown_test`, `shutdown_poweroff`, `shutdown_reboot`) |
| `fault` | every user-mode CPU exception, before it is resolved or delivered (`fault`: pid, vector, rip, cr2, error), and the ones handed to the program's own dispatcher once the frame is on its stack (`exception`: pid, tid, `status`, `name` as the crash report names it, `ip`, `address` for an access violation). The second is the only record of an exception a program catches itself, which is what a program that gives up over one of its own leaves behind (scenario `seh_test`). Every demand-paged page fault is one of these, so from boot the category spends a run's budget before the program in question starts: arm it at the second the question is about (`events=fault events_match=WINWORD events_from=46`, which showed that Word takes no exception at all before its box, the budget untouched); and each IO_PAGE_FAULT an IOMMU logs (`iommu_fault`: device, domain, address, flags) |
| `sample` | the sampling profiler: every `sample_hz=` (default 100) each busy CPU is sampled: in the kernel by an NMI that the next CPU's timer tick sends it (round robin), so samples land inside code that runs with interrupts off (every `IrqMutex` section) too, and in user mode by its own tick (exact there, as user mode runs with interrupts on; an NMI landing in user mode records nothing, so user samples never depend on the neighbor's vCPU getting host time, and both kinds come at the same rate); the NMI records the interrupted thread (`by`), `mode` (`user`/`kernel`) and `rip` (in an x64 process's translated code the x64 rip of the block, not the code cache's address, so the sample finds its module) into a per-CPU ring of 8 that the CPU's own tick writes out (the `events:` line at exit counts the samples asked of another CPU, those not asked because that CPU had not yet taken the last NMI sent to it (at most one is in flight per CPU: ARCHITECTURE "Profiler NMIs"), written in user mode and in the kernel, lost to a full ring, interrupts off for over 8 sample periods, and those that landed while the tick was writing samples, which are not kept, and the last sample before a loss carries `lost` with their number: `cargo xtask profile` lists those stretches by call path; scenario `events_sample` with `sampleprobe` checks that samples land inside a half second with interrupts off); a kernel sample also its `stack` (the return addresses of the interrupted code's frames, innermost first, at most 24: frame pointers, the chain ending at the first user-mode frame pointer). `cargo xtask profile <events.jsonl \| scenario> [--pid N] [--tid N] [--from S --to S] [--top N] [--symbols DIR] [--release]` attributes them to processes (Chromium's `--type` and utility sub-type shown), threads (each with where it starts, `starts at module+offset`, from its `thread create` event's Win32 start address), modules (the `image` events; record `image,thread,process` with it) and functions: kernel addresses from the kernel ELF of the architecture the scenario ran on (the aarch64 kernel's for an `arm_` twin or an aarch64 scenario, named from the stream's file; the report's first line says which ELF), a module's from `DIR/<module>` and its symbols (llvm-symbolizer at its preferred base; `target/prebuilt/chromium-syms` for Chromium), else 256-byte blocks; from the kernel stacks, each kernel function's share including what it calls and the heaviest call paths (`leaf <- caller <- ...`), which name who calls a hot function. With one CPU the tick samples itself, and a tick held back while interrupts are off is taken where they come back on: there a lock guard's drop (`IrqGuard`, `SpaceGuard`) as a leaf stands for the whole section the lock was held. Scenario `events_sample`. galavm takes samples from outside the machine (`--samples <n>`, `galavm/src/samples.rs`): n times a second it stops every processor wherever it is, with interrupts off, alone in its machine or idle too, and writes a `sample` event for each into its `--events` file, between the guest's lines and on the guest's clock: `cpu` the processor, `by` the thread on it (0: one of the kernel's own, an idle processor's among them), `mode`, `rip`, and for a sample in the kernel a `stack` of at most 16 return addresses. `cargo xtask profile` reads both kinds and counts them alike, so take one of them in a run; an idle processor's time is in the kernel's share, under `sched::idle_loop` (WORKFLOW "galavm") |
| `ipc` | pipes: `pipe create` (pipe number, name, message type, instance), `pipe connect`, `pipe write` (`end`, `to`, `off`: the offset of its first byte in the stream to that end, `bytes`, `queued`), `pipe read` (`end`, `off`, `bytes`, `left`; `by` may be the writer completing a waiting read), `pipe disconnect` (`unread`: bytes discarded), `pipe close`; I/O completion ports: `iocp post` (port number, key, ctx, status, bytes, depth) and `iocp dequeue` (the same with `queued_t` and `queued_by`: when and by which thread the packet was queued); Linux memfds: `lx memfd` (pid, fd, name, flags, node) and `lx memfd seal` (pid, fd, seals asked for, errno or 0). Linux AF_UNIX sockets: `lx unix` (pid, fd, op: socketpair, bind, listen, connect, accept with `new_fd` and `peer_pid`, close of a named socket; the name, a path or `@` and an abstract name; errno or 0: a refused bind, listen or connect is here) and `lx unix rights` (pid, fd, what: sent, received, dropped; count). The window station's clipboard: `clipboard` (pid, tid, session, station; op `open`, `open denied` with the holder, `empty` with the previous owner, `set` and `get` with format, kind and size, `get`'s `source` for a synthesized format and `from_pid`, `close` with `changed` and the listeners told, `listener`; ARCHITECTURE "The clipboard"; scenario `clipboard_test`). Scenario `events_ipc` |
| `mock` | live mocking's changes (clock control, record/replay) |
| `net` | TCP accept, connect, close, reset, with local and remote addresses; shutdown (`tcp shutdown`), close and reset with the connection's byte counts (`sent`, `received` by its owner, `unsent`, `unread` then); a listener's backlog filling (`tcp backlog full`: further connections refused, or ignored on Linux sockets) and each SYN ignored over it (`tcp syn ignored`, the client's address); peers TCP gave up on (ARCHITECTURE "TCP: `net::tcp`", give-up times): `tcp connect timed out` (a connection attempt nobody answered in 21 s), `tcp handshake given up` (a listener's half-open connection, 21 s), `tcp connection timed out` (sent data unacknowledged by a silent peer for 100 s), `tcp orphan reset` (a closed connection still finishing after 120 s; no `socket`: its owner closed it); AFD's `afd shutdown after sends`, `afd send failed`, `afd shutdown failed`; the card's DHCP lease (`dhcp lease`: address, prefix, server, gateway, seconds), its renewal (`dhcp renewed`: address, prefix, server, seconds; no address change) and its loss (`dhcp lost`, with `why` `card gone` when its adapter was unplugged); a USB adapter unplugged (`card gone`: its usb `id`, `mac`, the interface `index`), one adopted (`card adopted`: `id`, `port`, `mac`, `index`) and one left without a card, every slot taken (`card refused`: `id`, `port`, `why`); the DHCP and link events carry the card's interface `index`; a lease carried across a kernel handover taken over (`dhcp carried`: address, prefix, server, seconds, `left` and `renewal` in seconds) or not (`dhcp not kept`: address, prefix, `why`); the card's link going down and coming back (`link down`, `link up`); wlanapi's sessions (`wlan`, its `what` `open` with the `interfaces`, `query` with the `opcode` and the `size` or failing `status`, `scan` with the `bsses`, the sessions `told` and those whose queue was `full`, `register` with the `sources` and `previous` ones, `notify` with the `source` and `code`, `close`; each with its `session` and `pid`) |
| `usb` | USB devices plugged in and unplugged while gala runs (usb::service_thread; ARCHITECTURE "USB"): `usb attached` and `usb detached` (`port`: the root port, `path`: the place behind hubs as the log writes it, `controller`, `route`: the route string, `id`: the device's number since boot with its controller in bits 16 up, `kind`, `vendor` and `product` in hex, `slot`) and `usb failed` (`port`, `path`, `controller`, `route`) for one that could not be set up. Devices present at boot are not events. Scenarios `nic_hotplug_test`, `usb_hub_hotplug`, `usb_serial` |
| `logon` | LogonUser and LSA logons: pid, user, domain, type, how, status (never the password); NTLM network logons (secur32's server side, GalaLogonNetwork) with `how` `ntlm`; `impersonation` (a thread given a token at identification level because its process may not impersonate it: pid, token id, `how` SetThreadToken or ImpersonateNamedPipeClient, level; with the log line `security: pid P (x.exe) impersonates token T at identification level (...)`; ARCHITECTURE "Access tokens"); UAC's elevations (`elevation`: op asked, allowed, declined, withdrawn or no prompt; the request id, the target, the asker's pid, the milliseconds to the answer, the status; SECURITY "Elevation") |
| `console` | console sessions and pseudo consoles created, resized, closed (with how many programs it ended); `console denied` (a process refused hosting a console or starting a program in it by its id: id, pid, what; with the warning `security: pid P (x) may not host console N: ...`); `console ctrl`, `console ctrl taken`; `program start` (a console program started from the desktop, once its console host is input idle: id, host, target, pid, waited_ms, status; STATUS_PROCESS_IS_TERMINATING when the host ended first, with a `desktop: ... not started: its console host ... ended` warning; scenario `wasm_launch`); a process moved between consoles (ROADMAP CA, nt::conattach): `console attach` (id, pid, name, host, by: `gala` for `gala console attach` or `AttachConsole`, for: the process named, handles: standard handles swapped), `console detach` (id, pid, name, why: `gala console detach` or `its window closed`, handles put back), `console free` (FreeConsole: the session it left, 0 for the serial line), `console alloc` (AllocConsole: the new session, 0 without a screen). Without the category: `console:` lines for each (`... attached to console M ... K standard handle(s) swapped`, `... detached from console M ...`, `... frees its console`, `... allocates console M`, `console: session M closes: no process is in it any more`) and the state dump's `statedump: consoles:` (each session: origin, host, pending output, member processes) and `statedump: console attachments:` (each attached process's swapped handles and what each was) |
| `display` | `dpi`: the screen's DPI chosen at boot (`dpi`, `recommended`, `source` 0 no size / 1 recommended / 2 the user's, `ppi_x10`); virtio-gpu modes set, device resets, failed commands with their names; `keyed mutex` (ARCHITECTURE "Keyed mutexes"): every operation on a Direct3D keyed mutex -- `what` created, opened, acquired, waiting, woke, released, destroyed, abandoned -- with the `pid`, the `handle` it was made on, the `key` it was taken or given back at, the `fence` that travelled with it and the `shared` handle a create or an open names, so a surface stuck between two devices shows which side holds it and at which key the other waits (scenario `keyedmutex_test`) |
| `clock` | `clock_cal` (how the TSC was calibrated; `confirmed`: one short sample agreed with the rates CPUID states: "Clock checks"), the RTC check, `clock_recalibrated`; a wrong clock (`clock_wrong`) is written whatever the mask |
| `file` | `access denied` (an open or creation of a file, directory or registry key refused by its descriptor, or by its parent's for a creation: `by`, `type` file, directory or key, `what` open or create, `name` (the full path: `C:\...`, `\REGISTRY\...`), `desired` (for a creation, the right needed on the parent: FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY or KEY_CREATE_SUB_KEY), the token's `user`, `integrity`, `package` (an app container's SID, else empty) and `elevation_type` (1 default, 2 full, 3 filtered), `status`; the first 64 refusals of a boot and every hundredth after are also warnings, `security: pid B (x.exe) may not create file C:\Windows\System32\x.tmp: access 0x00000002 of its directory denied to token S-1-5-21-...-1001 at Medium, filtered (not elevated): 0xc0000022 (N file and key refusals so far)`, so a program that writes the machine's state unelevated says what it was refused and as whom; scenarios `acl_test`, ARCHITECTURE "Access checks"), `writeback` (a sync of C:'s pending changes: `cause` lazy, flush buffers, write-through, throttle, flush key, program end, shutdown, handover, old layout; `pages` written, `records` appended, `dirty` pages queued at its start, `ms`; ARCHITECTURE "A disk-backed C:"), `writeback throttle` (a call that found more than the dirty limit queued and wrote back itself: `dirty`, `limit`; scenarios `writeback_crash`, `writeback_lazy`); `open`: each NtCreateFile/NtOpenFile with the name as given, its root directory handle, the handle made and the status (the opens no ledger line names); `package`: each path served from a
Click-to-Run package's VFS tree instead of the machine's own (nt::pkgview,
ARCHITECTURE "A package's VFS view"): the `pid`, the path `asked` for and
the path `served`, so a run shows every file a program found only in its
package (scenario `pkgview_test`); `x64 view`: each open by an x64
process on the aarch64 kernel that the x64 view of System32 served from
`\Windows\SysX8664` (nt::sysview, ARCHITECTURE "Where its DLLs are"):
the `pid`, the path `asked` for and the path `served` (scenario
`arm_x64_sysdir_test`); `key`: each NtOpenKey(Ex) and NtCreateKey with the key it is relative to (`base`, full name), the name and the status (the ledger keeps only an absent key's first time; which open came last before a failure needs this); `value`, `value set`, `value deleted`: each value read (NtQueryValueKey, NtEnumerateValueKey), written or deleted, with the key it is in (full name), the `name` asked for, the `index` an enumerate asked for, the `kind`, `bytes` and `data` of what it held where the call had any -- an empty value is a different answer from an absent one -- and the status. `data` is the first 64 bytes -- or as many as `events_data=<n>` asked for, 512 at the most -- read as the type says to read them: a number for the integer types that are the width they claim, a string's text with the NULs at its end trimmed and the ones between a multi-string's parts kept, and hex for anything else -- a type gala does not know, and an integer narrower than its type, which is shown as the bytes it is rather than guessed at. `bytes` is how much there was, so data cut at the bound needs no field of its own to be seen, and the bound is what keeps a program walking a hive of long values from turning the stream into a second copy of the hive -- which is why the default is small and `events_data=` is what a long value is read with: a record a program writes about itself says nothing in its first 64 bytes (Word's session record is 401 bytes of JSON; scenario `events_registry_data`), and a peek past the bound or that is no number leaves the default standing and says so rather than reading as the one that was asked for; the ledger has none of this, so the value a program read last before it gave up is here or nowhere, and a call refused before its key is resolved (a handle that is not a key, one without the access right) leaves only its system call's status under `events=syscall`. Scenario `events_registry`; `key notify` (registry change notification, nt::regnotify: `op` `arm` (pid, key, filter, tree, `requests` waiting, status: STATUS_PENDING or the completion of a kept change, tid, `agnostic`), `fire` (the requests completed, the change bits, `lost`: a change not noted for want of memory), `cleanup` (the key object's end: STATUS_NOTIFY_CLEANUP), `thread end` (its thread-bound requests: STATUS_CANCELLED)); `key rename` (pid, the old full name, the new name, status). Scenario `regnotify_test` |
| `wayland` | the Wayland server (`wayland=on`): `wayland connect` (pid, client number), `wayland disconnect` (`why`: closed, protocol error, output full, no memory; `requests` handled), `wayland role` (surface, role, its object), `wayland map` (surface, window or -1), `wayland commit` (surface, `buffer`: whether one came, its width and height, `rows` copied into the window, window, `placed` with `x`/`y`: the outer position the window was put at for the configure this commit answers), `wayland configure` (surface, the `width` and `height` asked for, 0x0 the client's choice, `states` as bits 1 << state: maximized 2, activated 16, tiled 32-256, the xdg_surface's `serial`), `wayland error` (object, interface, code, message), `wayland popup` (surface, `what`: configure with `x`/`y` relative to the parent's window geometry, `width`, `height` and the xdg_surface's `serial`; repositioned with the token as `serial`; grab with the press's `serial`; grab denied, dismissed and orphaned with `why`: not the last press's serial, a parent dismissed already, a press outside the client's windows, its window no longer the active one, the parent unmapped, its parent popup destroyed first) and `wayland input` (`what`: enter, leave, button, axis, key, focus, unfocus, close, maximize, restore, place, or dropped for a window the client shows no surface in; surface, window, `code` the button or evdev key, `state` pressed or released, an axis's delta in WHEEL_DELTA units; motion is not evented): each with the client's pid and number. `wayland input late`: input that waited half the key repeat delay or more between the desktop queueing it and the server taking it for the client (a key's press and release read together can then reach the client far enough apart that it repeats the key): `waited_ms`, `asleep` (the server was waiting for work: its wake, or a CPU, came late) with `woke_after_ms`, else busy in a round that began before the input came: `round_ms` and `round_cpu_ms` (much less than `round_ms`: it waited for a CPU), and what the round composed on the desktop (`round_composes` areas, `round_composed_pixels`, of them `round_copied_pixels` copied straight from windows rather than composed point by point); also logged without the category (`wayland: pid P's input waited N ms for the server (...)`). A denied grab and an orphaned popup are also log lines (`wayland: pid P: wl_surface@S's popup: grab denied (...)`). Scenarios `lx_wl`, `lx_wl_popup`, `lx_wl_input` (with `window`: the desktop's `button` and `key` say where input went before the server took it), `lx_simple_shm`, `lx_gtk`. Without the category, each connection's end is a log line with its requests, commits shown and frame callbacks done (`wayland: pid P's connection N ended (closed): ...`) |
| `call` | calls a program makes into a DLL gala wrote, once `trace_from=` has armed one (nt::tracecall, "Call tracing"): `call` events with the `pid` and `process` that called, `call` (the method's full name, as the ledger spells it: `d2d1.dll!ID2D1RenderTarget::FillRectangle`) and `args` (the words it was handed, a pointer as its address and a float as its bits); the thread that made the call is the line's own `by`, so a trace of a program with more than one thread is read per thread (scenario `import_threads`). A vtable call is an indirect call inside the program, so the DLL reports it rather than the kernel seeing it, and nothing at all is reported without `trace_from=`. What this shows that the ledger cannot is a repeat: the ledger keeps one row a call site. A method that returns something records a second event, `ret`, with the same `call` and the `answer` as one word. Scenarios `trace_from_test`, `trace_from_budget_test`, `trace_from_answer_test`. `imports=` writes to this same category under the event name `import` ("Import tracing"): the first call a program makes through each of its import slots, with `call` the import's name as the ledger spells it (`testdll.dll!gala_add`) and `args` the four integer argument registers; with `imports_repeat=<n>` every call through an armed slot is such an event and not only the first, which is the same trade `trace_from=` makes and makes the stream a sequence. With `imports_answers=<n>` a recorded call is followed by a `ret` event of its own -- the same shape `trace_from=` writes, with `answer` the word the call gave back -- so that a call and its answer read as a pair. Each of those events also carries `from`, the image whose import slot the call went through, which is who made it where `call` names the DLL that supplies the export: one import is a slot in every image that imports it, so without this field a trace of a whole program reads the program's own call and a DLL's as the same line twice (scenario `iat_from`). Whoever wrote the DLL: an import of Microsoft's own code is reported the same way, which is what no other instrument here can do. Scenarios `iat_trace_test`, `iat_from` |
| `wsl` | the WSL facade (`lx::distro`, `nt::wsl_calls`): `wsl import` (`distro`, `by`: wsl.exe's pid, `count`: the nodes made), `wsl start` (`distro`, `by`, `path`, and the Linux `pid` or the `errno`), `wsl terminate` and `wsl shutdown` (`count`: processes ended), `wsl remove` (`count`: names removed). The same as `wsl:` log lines (`wsl: bb: pid 108 /bin/sh started by pid 92`); a process that does not end within 10 s of `--terminate` is a warning; wsl.exe's missing options and gala's gaps are in the ledger (`wsl.exe!<option>`, `wsl.exe!/mnt cwd`, `wsl special file`, `ntio`, `ntio ioctl`). Scenarios `wsl`, `wsl_terminal` |
| `service` | the service control manager (nt::scm): `service` events with `op` (connected to, opened, created, marked for deletion, asked to start, sent a control to, changed configuration level of, deleted), the caller's `pid`, the service's `name`, the `access` granted or the failing `status` (0xC007xxxx: the SCM's Win32 error xxxx). The same as `scm:` log lines, the first 64 per boot (`scm: pid P (program) opened "OfficeSvc": 0xc0070424 (a Win32 error)`); a service whose key goes with its last handle is logged with the outcome; a running service's side (nt::scm_run) adds `service` events with `op` starting, status, stopped, process ended, exited (before its dispatcher connected), start timed out, cannot start (its executable), start refused, and its `state`, `exit`, `specific` and `service_pid`, and `scm:` lines (the first 96) for its start (pid, command line), its dispatcher's connection, ServiceMain's start, each state it reports and a handler's non-zero answer; a start that times out and a service process that ends while its service runs are warnings; what the SCM cannot start is in the ledger (`GalaServiceControl: start a driver`, `start as an account`, `share process: run alone`). A service's own output does not reach the serial log: its standard handles are NULL, as on Windows; what it did is read from these events, its `syscall` events (`events_pid`) and its exit codes (svcrun_test's service side reports its first failed check as its service-specific exit code). Scenarios `svc_test`, `svcrun_test` and their `wow64_` twins |
| `window` | `create` (hwnd, parent, pid, session), `describe` (tid, class, text once user32 knows them), `destroy`, `button` and `key` (the desktop's delivery: message, window, owner; the screen point or virtual key), `pointer` (each change of the mouse buttons the desktop takes, wherever it goes: pressed and released bits, x, y and `to`, what got it: the shell's own targets such as `Start` or `LinuxEntry(0)`, `Client(<window>)`, `capture <window>`, `the end of a popup grab`; a screen check that finds the screen behind tells from these whether, and where, its click arrived), `touch` (a touch contact's down and lift, not its moves: `what` down or up, the device's `contact`, its `pointer` ID, `primary`, `x`, `y` and `to`: `Window(<window>)`, `Shell` (the primary contact is the left button there) or `Nowhere`; scenario `touch`), `input taken` (a button or key its program took from the queue: message, window, owner; `by` the taking thread), `popup grab ended` (a press outside the windows of a popup grab's owner ended it: the grab's window, owner, the screen point; the press went nowhere else), `other session` (a process asks about, sends or posts to another session's HWND), `start menu` (a tile clicked: op `start`, `install` (`gala install <id>`), `fetch` (a page's package asked for: status 0 or the tile's failure code) or `missing`; session, name, target (the path or the package id), pid, status; scenarios `start_menu`, `start_menu_args`, `wasm_nginx_package`; with the log's `desktop: start menu starts <name>: <path>; command line "<path>" <arguments>; in <directory>` (its "Start in"); the Linux distributions section's: op `linux install`, `linux desktop`, `linux terminal`, `linux app` with name, target, pid, status; `linux progress` with name, state, percent; `linux prefs` with hidden, collapsed, dismissed, status; scenario `linux_menu`), `tray` (a Shell_NotifyIcon message on the notification area: op, the NIM_ number, session, pid, hwnd, id, flags, status; with `desktop: notification-area icon added/deleted` log lines for adds and deletes; scenario `tray_test`); `winsta`: `connect` (a process's window station and desktop at its first window station call: pid, session, station, desktop, `from`: `logon`, `startupinfo`, `parent`, `handle`), `connect failed` (the name it asked for, the status), `made` (a logon session's station). Scenario `winsta_test`; `presenter`: `live` (a session's desktop laid out: session, presenter, w, h; a bare one, which nothing can show, `bare`: why), `attach` (GalaSession attached a presenter: session, presenter, was, w, h), `console` (a console switch: session, from (-1: none), was, kept windows, w, h). Scenarios `presenter_test`, `server_windows` (the server kernel's `live`, presenter none, `bare`), `noscreen_windows` and `server_profile_windows` (the desktop kernel's bare `live` without a screen and in the server profile) |
| `setup` | installing gala onto a disk (ARCHITECTURE "Installing gala onto a disk"), from `gala setup` or `installer.exe` alike: one `setup` event a report of the `setup` library's (GalaDesktopAction's ACTION_SETUP_STEP), with `pid`, `step` (`disks`: a disk listed for a choice, `confirm`: its erasure asked, or the choice between its free space and erasing it (or, unattended, confirmed by the answer file), `release`, `partition`, `esp`, `flush`, `done`, `cancelled`, `answer`: an unattended install's answer file read, or its rule refused with the reason (`answer failed: refused: disk = 0 picks disk 0, which holds gala's C: ...`), `reboot`: the restart its `reboot = yes` asks for, `boot entry`: the firmware's boot entry made for gala's loader when the removable-media path is another system's, its `done` words naming the `Boot####` and BootOrder, its `failed` ones why none was made, which `gala setup` prints and the install goes on from, `bios boot`: on a BIOS machine, Limine's BIOS boot code written, its `done` words naming sector 0 and the BIOS boot partition), `state` (`noted`, `started`, `done`, `failed`), `disk` (-1 for none), `error` (the Windows error of a failed step, else 0) and `text` (the words the front end shows). Each is also a `setup: pid P: <step> <state>[ (disk D)][ (error E)]: <text>` line whatever the mask, so a failed install says in the serial log at which step and with which error it stopped. The kernel's own `unattended` event (`path`: the answer file it found on the boot medium) comes before an unattended install's steps, with an `unattended: <path> is on the boot medium: gala.exe setup --answer ... runs as SYSTEM` line and, once it ends, `unattended: gala setup --answer ended: Exit(N)`. A free-space install's `partition` words name the partitions kept and gala's by number and place (`partition done (disk 0): disk partitioned: 2 partitions kept; EFI system partition 256 MiB (partition 3) and gala's C: 191 MiB (partition 4) in the free space at 33 MiB`), its refusals the reason and what gala needs (`partition failed (disk 0): the free space (210 MiB at 301 MiB) is too small: gala needs 320 MiB ...; nothing written`, an MBR disk, a disk with no table, an EFI system partition that is not FAT32, holds one of gala's paths or lacks the room), its `esp` words where gala's loader went, and its `done` words how the disk boots gala: at the removable-media path, through the boot entry made (`boot entry done (disk 0): boot entry Boot0004 "gala" (a new entry) names \EFI\gala\BOOTX64.EFI on partition 1, first of the 5 in BootOrder`), or not by itself when none could be made. On a BIOS machine the `partition` words name the BIOS boot partition too (`..., BIOS boot partition 1007 KiB (partition 3)`), the `done` words say the disk boots by BIOS and by UEFI, and a free-space install, or a release without Limine's BIOS boot code, is refused at `partition` with the reason and nothing written. The firmware's variables written for it are `efi:` lines and `efivar` events (`firmware`), and the next boot's `efi: booted through Boot0004 "gala"` says it came through that entry. Scenarios `install_gui`, `install_from_menu`, `install_bios`, `install_unattended`, `install_unattended_refused`, `install_free_space`, `install_free_space_esp` |
| `firmware` | the firmware's variables (ARCHITECTURE "UEFI runtime services"): an `efivar` event for every NtQuerySystemEnvironmentValueEx and NtSetSystemEnvironmentValueEx that reaches the firmware or is refused (`pid`, `op`: get or set, `name`, `guid` in registry form, `attributes`, `bytes`, `efi`: the EFI_STATUS's name, `status`: the NT status answered). Without the category, a write or delete is an `efi: pid P sets "Boot0004" {8BE4DF61-...} (110 bytes, attributes 0x7)` line and a call that fails other than by an answer (not found, buffer too small) a warning. At boot, `efi: runtime services at ...` (or `efi: no runtime services (<why>)`, or `... not callable: <why>`) and `efi: booted through Boot#### "<description>"` say whether the variables are there and which boot option booted the machine; between them one `efi: region <start>..<end> type <n> attributes <a>: <how mapped>` line per runtime region the identity map holds and `efi: GetVariable at ..., SetVariable at ...; bounce buffer at ...`, what a fault inside the firmware is read against. Scenarios `fwenv_test`, `arm_fwenv_test`, `fwenv_bios`, `install_free_space_esp`, `arm_install_free_space_esp` |
| `serial` | the serial ports (nt::serial, ARCHITECTURE "Serial ports"): `serial` events with `what` and the `port` (`COM2`) and `pid`: `attached` (a USB adapter named after boot: `device`, `kind`, `usb_port`, `id`; those at boot are in the log only), `gone` (its adapter unplugged: `device`, and the `pid` that has it open, 0 for none), `open` (`lines`: the modem status bits, `kind`: the transport, `mode`: synchronous or overlapped), `refused` (`owner`: who has it open), `close` (`received`, `sent`, `unread`, the `overrun`, `parity`, `framing`, `breaks` and `queue_overrun` counts, the requests `pended` and `cancelled`, and the UART's `interrupts` with `irq_received`, `irq_transmit`, `irq_line`, `irq_modem`, `irq_none`), `pending` (`op`: read, write, WaitCommEvent: an overlapped request that did not finish in its call), `completed` (`op`, `status` in hex, `bytes`: every request that went through the notification, at once or later), `cancel` (`count`: requests ended by CancelIo/CancelIoEx), `linux` (a Linux descriptor's request that changed something: `request` such as TCSETSF, TIOCMSET, TCFLSH, TIOCSBRK, and the `device`, `/dev/ttyS1`); `attached` and `open` carry the port's Linux name (`linux`), `settings` (`baud`, `line` as `8N1`, the handflow's `control` and `replace`), `timeouts` (the five COMMTIMEOUTS values), `purge` (`flags`), `error` (`kind`: overrun, parity, framing, break with the `count` of that kind, or queue full with `lost`), `lines` (the modem status bits after a change), `flow` (XON/XOFF since the last: `xoff_received`, `xon_received`, `xoff_sent`, `xon_sent`, `set_xoff`, `set_xon`, and `paused`, `held_off`, `paused_ms` when a pause ended, `queued`; the `close` event carries the four counts too). Without the category: `serial:` lines for the port found, a port let go step by step (`its adapter is gone: its names go first, then its requests fail`, `removed from SERIALCOMM`, `removed from the Plug and Play tree`, `unlinked`, `the device is gone`: a program that saw it gone before the last line is a broken order, ARCHITECTURE "Serial ports", unplugged), each open with its settings and lines, a refused open, the settings when they change, the first line error of each kind per open and a full queue (warnings), line changes, cancelled pending requests and each close with its counts; the state dump's `statedump: serial:` line has each port's state and transport. In `serial_test`'s and `usb_serial`'s scenarios xtask's peer adds `xtask: serial peer:` lines after the run (WORKFLOW `SERIAL_SCENARIOS`, `USB_SERIAL_SCENARIOS`) |
| `kiosk` | kiosk mode (nt::kiosk, ARCHITECTURE "Kiosk mode"): `kiosk enter` (`program`, `by`: `boot` or the user, `pid`, `watchdog`), `kiosk start` (`program`, `pid`, `run`), `kiosk exit` (`program`, `pid`, `status`, `ran_ms`, `watchdog`: whether the watchdog ended it), `kiosk restart` (`program`, `delay_ms`, `restart`), `kiosk watchdog` (`program`, `pid`, `waited_ms`, `limit_s`), `kiosk not started` (`program`, `status`), `kiosk key held back` (`keys`, `vk`), `kiosk refused` (`what`, `by`, `pid`, `image`: a standard user's `gala kiosk off` or `gala kiosk <program>`), `kiosk leave` (`program`, `by`, `pid`, `image`, `running`: the program's pid, which keeps running). The same as `kiosk:` log lines, which come whatever the mask. Scenarios `kiosk`, `kiosk_watchdog` |
| `update` | gala's updater (ARCHITECTURE "The updater"): `update` events with `pid`, `step`, `outcome` and `release`: the updater's own steps (`step` `check`, `outcome` the line: `checking <feed> (store ...) for x86_64's files`, `timestamp 3 taken`, `x86_64: 80 of the release's 240 files (... bytes) are this machine's, under x86_64/`, `x86_64/boot/kernel: 3 MiB fetched and checked (not held here)`, or `(... holds another file there)` when the machine's copy is not the release's, `x86_64/boot/kernel32.dll: N bytes taken from the image's release tree (C:\gala\release.tar), checked: not fetched` or `from the running release's directory on the boot volume`, `kept already`, then `release 2: F of this machine's N files fetched (B bytes), L taken from the copies this machine holds (B bytes), K in the store already`: why each file was or was not fetched, and the bytes fetched) and refusals (`step` `refused`, `outcome` the reason: an expired timestamp, keys root does not list, a changed blob, a rollback, `release 3 has no files for aarch64: it carries x86_64's`), the kernel's `stage` (`staged`, or its refusal: `refused`), `install` (`installed` when the release's last file is written, `not written`, `refused`: a file not its lists'), `apply` (`handover asked`, `no handover here`, `waits for a live handover`, `not installed`, `nothing staged`), `commit` (`committed`, `switched`, `not switched`, `release directory refused`, `no disk`, `no release`, `disk error`), and a non-administrator's `not elevated`. The same as `update:` log lines, which come whatever the mask: `update: pid N: <step>`, `update: pid N: refused: <why>` (warnings), `update: release 4 staged by pid N (manifest verified with key ..., rollback floor 3; its kernel ... bytes, <build>); release 3 runs`, `update: the release pid N gave is refused: <why>; nothing is staged`, `update: release 4 stays staged (its kernel): it waits for a live handover: this boot takes no handover requests`; on an installed disk `update: release 4: /boot/kernel written in /gala/4 (3 of 26 files)`, `update: release 4 is staged on the boot volume (/gala/4, its 26 files written and checked) and waits for a live handover: <why>; nothing is switched: a cold boot runs release 3, the installed one`, `update: release 4's /boot/kernel32.dll is refused: <why>; the release is dropped ...; nothing is switched`, `update: release 4's directory /gala/4 read back: ...`, `update: the loader is switched to release 4 (...)`, `update: removed N release directories and M old loader directories; ...`, and the boot volume's `releases:` lines (at boot, after a handover, after a commit: which release each loader directory boots, the release directories, what runs; a half switch finished, older releases removed: ARCHITECTURE "The boot volume"); `update: pid N asked for the handover to release 4`, `update: release 4 checked by pid N: the disk's floor is release 3 (was 3), highest release seen 4 (was 3); ...`; after the handover, `manifest: release 4 verified (handed over to by an update; ...)`. `gala system update status` prints what runs, what is staged, what is installed, what is staged on the disk and what it waits for, what boots next, the disk's floor, the machine whose files it takes and the store's release; the hardware report's `release:` line the same; `cargo xtask feed check` prints each machine's files of the feed's release. `failpoint=power_cut:nth:<step>` logs `power cut: step N (<what>): ...` before it stops the machine. Scenarios `update_refused_*`, `update_staged`, `update_handover`, `update_installed`, `update_waits`, `update_waits_desktop`, `update_badfile`, `update_cut_*`, `update_release_image*`, and the `arm_` twins of `update_installed` and `update_release_image*` |
| `sound` | the sound device's streams (kernel/src/sound, ARCHITECTURE "Sound"), a stream's with its `stream` (the device's id) and, but for `sound xrun`, the owner's `pid`: `sound open` (`input`, `rate`, `channels`, `bits`, `float`, `period_frames`, `periods`), `sound start` (`position`), `sound stop` (`position`, `program_frames`, `latency_bytes`: the device's last answer), `sound close` (the same counts), `sound underrun` (the device starved: `position`, `queued`; one per episode), `sound overrun` (a capture ring left full: `position`, `dropped` frames), `sound xrun` (the device's own report), `sound jack` (`jack`, `connected`), `sound error` (`request`, `error`: a request that failed, the device's status among the errors), `sound reset` (`resets`: the device was set up again, the streams with it); the mixer's (WASAPI's shared mode): `sound mix open` (`stream`, `input`, the device format, `period_frames`, `periods`), `sound mix close` (`frames`; `drained`, `ok` when a playback mix played its buffer out first), `sound client open` (`client`, `stream`, `input`, `pid`, the program's `rate`, `channels`, `bits`, `float`, `event_driven`, `converted`, `buffer_frames`, `period_frames`, `clients`, `running`), `sound client start` (`position`, `clients`, `running`), `sound client stop` (`position`, `program_frames`, `clients`, `running`), `sound client close` (`program_frames`, `position`, `underruns`, `overrun_frames`, `clients`, `running`), `sound client underrun` (`client`, `pid`, `position`: a running client with nothing for a period, once per episode), `sound client overrun` (`client`, `pid`, `position`, `dropped`) |

A `record` boot's recording also goes to this port (`"ev":"rec"`,
whatever the mask; extracted to `<iso>.rec`).

A text field is written with `events::Str`, which writes its own
quotes: the format has `"name":{}`, not `"name":"{}"` (which makes the
line invalid JSON).

`cargo xtask events <events.jsonl>` summarizes a stream: events by kind,
system calls by total time, failing statuses by service, each thread's
last calls, faults, processes, images. When the stream was on, it is
copied next to a failed log as `<scenario>.events.jsonl`.

### OpenTelemetry export

`xtask/src/otel.rs` turns one boot's event stream and serial log into
OpenTelemetry (stage OT1 of ROADMAP OT): `cargo xtask otel <serial log |
events.jsonl | scenario> [<events.jsonl>] [--out <prefix>] [--endpoint
http://host:4318]` (or `OTEL_EXPORTER_OTLP_ENDPOINT`), and `XTASK_OTEL=1`
makes boot-test write it for every boot. How to view it: WORKFLOW
"OpenTelemetry". The kernel is unchanged: this maps what the stream has
today. The conversion builds one model of the export (`otel/wire.rs`
`Data`: spans, log records, data points, in absolute times) that two
hand-written encoders (no protoc, no OTel crate) write from
opentelemetry-proto's definitions:

- **Files are OTLP/JSON** (for reading and diffing): ids in hex, 64-bit
  integers as decimal strings, enums as numbers; one request a line, at
  most 5000 spans or records a request.
- **What is sent is OTLP/HTTP binary protobuf** (`application/x-protobuf`)
  by the field numbers of common/v1, resource/v1, trace/v1, logs/v1,
  metrics/v1 and the collector's `Export*ServiceRequest`: ids as raw
  bytes (16 and 8), times fixed64, enums varints, `as_int` sfixed64,
  proto3 defaults left out except inside a oneof (an `AnyValue` of 0,
  false or "" is written). `OTEL_EXPORTER_OTLP_PROTOCOL=http/json` sends
  the same batches as OTLP/JSON instead; any other value (`grpc`) is
  refused. The unit tests decode the protobuf back, by the field
  numbers, and compare it with the JSON form.
- **Profiles stay OTLP/JSON** on the wire too (POSTed as
  `application/json`, which OTLP/HTTP receivers take beside protobuf):
  their dictionary is built as JSON tables, and profiles/v1development's
  field numbers still change between releases.
- **Compression**: gzip (`Content-Encoding: gzip`, flate2 over
  miniz_oxide) unless `OTEL_EXPORTER_OTLP_COMPRESSION=none`.
- **Batching** (`otel/send.rs`, built for the in-guest exporter of OT5
  as much as for the export after a boot): each signal has a `Batcher`,
  a bounded queue (4096 items) that gives a batch of at most 512 items
  (spans, log records or data points; a request groups consecutive
  points of one metric) when one is full or a second after the last
  batch was done. A push to a full queue is refused and counted. The
  export after a boot queues items as a live exporter would and sends
  what is due (`tick`), so a full batch leaves before the next item is
  queued, then flushes the rest.
- **Retries**: a request that fails to connect, or gets 429, 502, 503 or
  504, is retried up to 5 attempts in all, waiting 1 s and doubling up
  to 16 s; a `Retry-After` of seconds on 429 or 503 replaces the wait
  (at most 60 s; an HTTP-date is not read, the backoff applies). Other
  statuses are not retried. A batch that fails for good stops the
  export: its items count as FAILED and those never sent as NOT SENT. An
  accepted request's partial success (`rejected_*`, `error_message`) is
  read in either encoding and counted as REJECTED.
- **Its report**: `otel: sent to <endpoint>: http/protobuf, gzip; traces
  N requests, N spans, N KiB (N KiB before gzip); logs ...; metrics ...;
  profiles ... (JSON); N retries (last: why, which path, how long); N
  dropped`, with DROPPED, FAILED, NOT SENT and REJECTED per signal when
  not zero; a failure prints the error followed by the same line.

| Source | OTel | Names (semantic conventions first, else `gala.`) |
|---|---|---|
| the boot | one resource; one trace whose root span is `boot <scenario>` (0 to the last event) | `service.name` gala-os, `service.version` (the banner), `service.instance.id` (= the trace id), `gala.scenario`, `gala.kernel.build` (profile and commit), `gala.cmdline`, `gala.cpus` |
| `process start` / `process exit` | span `process <name>`, child of its parent process (`ppid`; the boot for processes the kernel starts), with a link `created by` to the creating thread's span (`ptid`) | `process.pid`, `process.parent_pid`, `gala.creator.tid`, `process.executable.name`, `process.command_line`, `process.exit.code`, `gala.exit_status`, `gala.session`, `gala.image_base`, `gala.entry`; status ERROR for an NTSTATUS error |
| `thread create` / `thread exit` | span `thread <tid>`, child of its process | `thread.id`, `process.pid`, `gala.start_address`, `gala.teb`, `gala.exit_status` |
| `syscall` (end time `t`, duration `ns`) | span named by the service, child of its thread | `code.function.name`, `gala.syscall.nr`, `gala.syscall.status`, `gala.syscall.args` (hex), `gala.cpu`, `thread.id`, `process.pid`; status ERROR for 0xC... |
| `wait` (a wait's entry) | merged into its `syscall` span; one that never returns: span event `<service> (entered, no return)` on its thread | as the stream has them |
| `fault` | span event `fault #PF page fault` (by vector) on the thread, else the process |
| `pipe write` / `pipe read` | a zero-length span on the thread that did it; a read links each write whose bytes it took (`data from`) | `gala.pipe.id`, `.name`, `.offset`, `.end`/`.to_end`, `.waited_ns` (from the first such write), `messaging.message.body.size` |
| `button` / `key` / `input taken` | a zero-length span on the thread that did it (a delivery: the boot, the desktop being the kernel's); a taking links its delivery (`input from`, FIFO per window and message: a window gets its input in order) and `otel: slow input` names the five longest waits | `gala.input.window`, `.message`, `.owner`, `.x`/`.y` or `.vk`, `.queued_ns` |
| `iocp post` / `iocp dequeue` | a zero-length span on the thread that did it; a dequeue links its post (`completion of`, FIFO per port and context) | `gala.iocp.port`, `.key`, `.context`, `.bytes`, `.status`, `.queued_ns`, `.queued_by` | `gala.fault.vector`, `.rip`, `.address` (cr2), `.error` |
| `image` | span event `image load <file>` on the process | `gala.image.name`, `.base`, `.size` |
| every other kind (`console *`, `clock_*`, `tcp *`, `logon`, `session`, `display *`, ...) | span event of that name on its thread (`tid`, else the emitting thread `by`), process, or the boot | `gala.<field>`; `pid`/`tid` as `process.pid`/`thread.id` |
| `sample` (the sampling profiler) | **profiles** (`<prefix>.profiles.json`, an ExportProfilesServiceRequest of opentelemetry-proto profiles/v1development; POSTed to `/v1development/profiles`): one Profile (sample type `samples`/`count`, period `cpu`/`nanoseconds`, 10 ms); a sample per (location, attributes, link) with its timestamps; a location per address in the mapping of the module there (the `image` events; `kernel` for kernel addresses), with its function where known (the kernel's from its ELF, a program's from `XTASK_SYMBOLS=<dir>`: the heaviest 400 blocks' addresses); a link to the sample's thread span, so a profile view and the trace meet | `thread.id`, `process.pid`, `process.executable.name`, `gala.cpu.mode` |
| `rec` (record/replay bytes) | not mapped (counted) | |
| serial log lines | one log record each, severity from `[info ]`/`[warn ]`/`[error]` (none: program output, severity 0), linked to the process span when the line names a pid, else to the boot | `gala.log.line`, `gala.time.estimated`, `process.pid`, `gala.log.source` |
| `crash report:` block | one log record (ERROR) and an `exception` span event on the crashing thread (status ERROR) | `exception.type` (code and name), `exception.message`, `exception.stacktrace` (registers, stack words), `gala.crash.address`, `gala.crash.location` (module+offset) |
| `statedump: begin` .. `end` | one log record (WARN) and a `state dump` span event on the boot | `gala.statedump` |
| `KERNEL PANIC:` | log record (FATAL) and an `exception` event on the boot (status ERROR) | `exception.*` |
| `stats:` lines | gauges, one point per line | `gala.stats.<words>` (`heap_in_use` KiBy, `frames_free` and `.total`, ...) |
| system calls | sums per service over the boot | `gala.syscall.calls`, `gala.syscall.duration` (ns), by `code.function.name` |
| the converter itself | a log record `otel: ...` on the boot; `gala.otel.gaps`, `gala.otel.not_mapped` on the root span | |

- **Times**: the stream's `t` is ns since boot; wall time is the log's
  modification time (the boot's end) minus the last event's `t`. Serial
  lines carry no time: each takes the time of the latest line before it
  that can be placed (a process start or exit line matched to the
  stream's event, an `uptime_ms=` mark, a state dump's `now N ms since
  boot`) and says so (`gala.time.estimated`).
- **Ids** are derived from the boot's content, so converting the same
  boot twice gives the same ids.
- **The slowest hand-offs**: `otel: slow pipe data:` (the five longest
  times from a write to the read that took it: pipe, name, end, bytes,
  writer and reader threads) and `otel: slow completion:` (the five
  longest times a packet waited in its port: port, context, the thread
  that queued it and the one that took it).
- **Its own observability**: every conversion prints `otel:` lines: what
  each event kind became, what was **not mapped** (per kind, e.g. `rec`,
  unparsed lines) and the **gaps in the stream** (per kind: a fault
  without a thread, a wait without return, a thread or process without
  an exit or seen before its create event, a system call without a
  thread); the same text is a log record in the export.
- Scale: sshd_shell with `XTASK_EVENTS=all` gives about 9500 spans and
  2000 span events from 13000 events. The stream's own gaps (OT2's list)
  are under "Open gaps".

### Missing-features ledger

Every STATUS_NOT_IMPLEMENTED, STATUS_INVALID_SYSTEM_SERVICE, unknown
information class, unsupported flag or TODO path increments a counter
keyed by (service, what, detail) in a table of 512 entries, and then
on the heap, which the table grows into fallibly by at most 3584 more.
A record there is no room for is still counted under its kind, so a
dump says what it lost: one line per kind, `?full` for both tables full
and `?bulk` for the bulk cap below, with `?` / `ledger full` for the
kinds past the 32 the drop table itself names; a dump that had no
memory to copy the table's rows out prints them as one `?` / `no
memory to print` line with their count. The 3584 is a guard
against a caller that reports a new name per call, in the spirit of
`stack_at=`'s cap, and not a budget: a Word startup fills the fixed 512
and loses 44 rows of four kinds after them, which is what the heap
part is for. The number these tables are sized by is the longest run gala has: Word's window takes 85 seconds to stand up and leaves 2241 rows, and at the old 2048 it lost 512 more of five kinds -- one of them a `missing export`, the kind that names a program's next wall -- so the 4096 is a table for the program that runs, not for the one that starts. When running a real program, this list is the work queue,
ranked by how often it was hit (scenario `ledger_test`).

Names from user mode (`GalaRecordMissing`, the registry's absent keys)
live in a second table of 512 names that grows the same way; a name
that finds no room is `?user`, and a name that is not plain text is
`?text` -- a caller's bug and no cap of the ledger's, told apart
because a row that said `?user` of a name read for more bytes than the
caller meant sent the reader after a cap of the ledger's instead
(`ledger_test` reports one of each). A `?text` row cannot carry the
name, so the log says it instead, as the caller passed it with the
bytes that are not text escaped (`a name that is not text, counted
under ?text: "dwrite.dll!Foo\x00\x00" (18 bytes, unsupported, detail
0x1)`): the row alone is a gap whose identity the one facility for
naming gaps threw away, while the escaped name says which DLL asked
after what, the name it meant reading in front of whatever followed
it. Eight such names a boot, because a caller whose length is wrong
once is wrong on every call; a closing line says the rest were counted
and not said.

Invariants (`nt::ledger`): each dump gives back the names no
entry uses any more, so the table holds the names of the gaps since the
last dump, not every name of the boot; and bulk reports (the registry's
`absent key`s, thousands in an Office install) hold at most three
quarters of either table (3072 of 4096), which is the share the fixed
table alone gave them, so a rarer gap such as a missing DLL still
finds room for its name between two dumps. Whether those caps are
right is in the dump: `?bulk` lines are the caps working as meant, while a `?full` line
of a rarer kind says a gap was lost and the caps need revisiting. A name
is 160 bytes -- a row that answers "which one did it ask about" carries
the thing it names, and the product and component msi.dll's rows name
are 126 of them (`user/msi`), with every character of them a name may
not hold written as `?` there, so the row still says what was asked
about instead of being refused whole and counted under `?text` --
Office's component qualifiers really are shaped like `x64\1033`, and a
row that cannot carry one says nothing at all. A registry key's name is
built to
fit a row (`nt::registry_calls::absent_name`): a key under a user hive is named by
the hive and not by the SID of the user whose it is, and a name too long
even then keeps the hive it is in and the end that says which key it was
(`registry:USER/.../Store/Tenants/Default`) -- the end alone said
neither which hive nor, with a SID in front of it, which key. The `key`
events carry every open's full name for whoever wants the hive itself.
What no `absent key` row carries is the value the program was after:
the open failed before a value was ever named, so 60 opens of Office's
`Common/Graphics` say that key is missing and not which switch was
being read out of it. The `value` events say that much for a key that
exists; for one that does not, only the program's own log does.

`ledger_except=<text>[,<text>...]` keeps the gaps whose names hold one
of the texts out of the table altogether -- no name, no record and no
hit -- so that the 4096 records go to the rest. The texts are parts of a
name and are compared without regard to case, so one text covers a
family a program reports once in every module it loads:
`register_frame` holds both the registering and the deregistering name
and is 86 of the 409 records a Word startup leaves, a fifth of them
and as many of the 4096 names. What the filter is not for is a gap that is
merely known, because a record it keeps out is one the next reader does
not see: every dump says how many records each text kept out, as
`?except` lines, the texts that kept out none included -- a name a dump
does not carry must read as the filter's doing and not as a gap the
program never hit, and a text that named nothing (a typo) says so here
and nowhere else. Sixteen texts at most, of 160 bytes of plain text
each; a value that is not one is refused outright with the reason and
every gap is recorded, as without it, a filter that quietly excluded
nothing reading afterwards as a table the gaps it was meant to keep out
were entitled to fill. A dump of a program that recorded nothing says
nothing at all, filter or no filter. Scenario `ledger_except`, whose
program reports one gap after the 2100 that fill both tables without
it: that row is in the dump only when the filter freed the slot it
took.

- The dispatcher records unknown services and, generically, any
  STATUS_INVALID_INFO_CLASS (with the class argument, per
  `ledger::class_argument`) and STATUS_NOT_IMPLEMENTED. Other code calls
  `nt::ledger::record(service, what, detail)`.
- Lines `ledger:
  {"service":..,"what":..,"detail":..,"hits":..,"first":..,"last":..}`
  are dumped after each program, before `boot ok` and in a state dump.
  `first` and `last` are the uptime in ms when the entry was first and
  last hit: a count says how often a gap was hit, never when, and what
  explains a program's end is what it hit just before it, which a
  ranking by hits buries under the thousands hit at startup. The lines
  that stand for records the table had no room for carry zeros.
- gala's user-mode DLLs record through ntdll's `GalaRecordMissing`
  (`dll!function` names and what the call asked about, 160 characters
  kept, the ledger's own length). Its kinds: `missing
  export` (one a program asked for at run time and lives with,
  GetProcAddress), `missing import` (one the loader could not bind,
  which ends the load: named `<dll>!<export>(imported by <module>)`, so
  the module that cannot run for it is in the record and a program's
  probes are not mistaken for it; `missing_import_test`, `loader_test`),
  `unsupported`, `not implemented` (a gap the caller is told
  about and lives with), `missing dll`, `load failed` (a DLL the loader
  found and could not load, its detail the status: what names the DLL
  behind a process that dies STATUS_DLL_INIT_FAILED), `stub` (an export
  that only reports itself and ends the process, `gala_stubs`), `stub
  refused` (that same unwritten body seen from the other side:
  GetProcAddress refusing to hand out a `.gstub` address, so the asker
  is told the name is absent and carries on -- or ends on 0xc06d007f if
  it bound the name by delay load. It is told from `missing export`
  because the export table does carry the name and only its body is
  unwritten, which is the readiest of the three kinds of missing
  function to answer, and from `stub` because no process ended;
  `loader_test`),
  `reached` (not a gap at all: the first call that reached a method gala
  answers, so that a program stopping in the middle of a path leaves the
  path it took; it is told from a call answered S_OK, which `answered`
  records with the HRESULT as its detail), `waited` (not a gap either:
  a lock inside one of gala's own DLLs that a thread has been waiting
  a second for, named `<dll>!<what the lock protects>` with a suffix
  saying whether the thread waited for it, found another thread
  holding it, or re-entered it -- `user/gala_lock`, what a DLL writes
  down instead of spinning silently, and the row that would have
  named the holder of the trace lock Word's main thread hung in; ntdll's
  loader lock, which programs can hold through LdrLockLoaderLock,
  writes `ntdll.dll!loader lock(held by another thread)` with the
  holder's thread id after a second's wait and `ntdll.dll!loader
  lock(waited for it)` with the milliseconds once it is taken),
  `handled` (not a gap either: an exception the program's own handlers
  took and carried on past, named by the place it was raised at --
  `<module>+<offset>: handled throw of <type>`, or `handled exception
  <code>` for one whose type nothing decodes -- with the exception's
  code as its detail; "Handled exceptions" below. Its `hits` is the
  number of reports and not of exceptions, because a row is written per
  report and the reports are the first of a (code, place) pair and then
  each tenfold of its count),
  `answered` (a call gala answered, the HRESULT as its detail: what a
  DLL records where a working call would otherwise leave nothing behind.
  It is the one kind whose own detail says whether it is a gap -- zero
  is a call served, a failing status a program turned away -- and it is
  told from `reached`, which is the first arrival at a method and says
  nothing of what came back. A triage's lines rank by hits, and a path
  outweighs a want by its nature: a run of Word left 364 text layouts
  answered S_OK, which headed `missing (ledger)` while the gaps that
  stopped it sat below the cut. Where the call answers no HRESULT, the
  detail says which question was asked instead: FindNLSStringEx records
  a search that found nothing with the flags naming which of its four
  searches ran, because its -1 is also what a locale gala does not serve
  comes back with, and a caller cannot tell those apart),
  `looked up` (not a gap either: one export a program asked
  GetProcAddress for, found or not, named `<dll>!<export>(looked up by
  <module>)`, with `: not found` and the loader's status as the detail
  when nothing was handed back, and `?` for a module or a caller that
  could not be named. An import table names none of them, so without
  these rows every export a program finds at run time is invisible to
  the gap list and to the coverage figures, both of which are read off
  import tables; `tools/lookup_survey.py` is the report and WORKFLOW
  "API coverage" how to run it, `getprocaddress_test` the test. They are
  recorded in bulk, like the registry's absent keys -- a DLL probes for
  a dozen optional exports as it initializes and every DLL of a program
  does -- so they take at most three quarters of the tables and a rarer
  gap still finds room for its name between two dumps. The gap behind a
  lookup that found nothing has a `missing export` or `stub refused` row
  of its own, which is not bulk and is not lost with them) and
  `other`. `stub`,
  `stub refused` and `not implemented` are also logged as they happen,
  because a run cut short by a snapshot never dumps the ledger; only
  `stub`'s line says the process ended, since the other two leave their
  programs running. The Windows Runtime's:
  `ole32.dll!RoGetActivationFactory(<class>)` for a class it cannot
  activate, with a reason in the name when the registration was found
  (`(server DLL not found)`, `(no DllGetActivationFactory)`, `(the DLL
  refused)`, `(out-of-process server)`) and the HRESULT returned as the
  detail (0x80040154 REGDB_E_CLASSNOTREG: not registered);
  `appxdeploymentclient.dll!<method>(<name asked>)`, "other", for each
  PackageManager query answered with no packages (what a program looked
  for: `FindPackagesByNamePublisher(Microsoft.O...` in office_install).
  Activation filters (ole32): every answer CoRegisterActivationFilter
  gives leaves a row -- `ole32.dll!CoRegisterActivationFilter
  (registered)`, `(the same filter again)`, `(another filter is
  registered)` and `(no filter)` -- all "reached", so a run says whether
  the process has a filter at all, before any activation is read, and
  the rows are bounded: one per answer, counted. Office's shared code
  registers one early (Word's MSO.DLL delay-loads the export), and what
  a filter then does to an activation is two rows more:
  `ole32.dll!CoGetClassObject(the activation filter refused the class)`,
  "reached", with the HRESULT the filter returned as the detail -- the
  activation itself is E_ACCESSDENIED whatever the filter said, so the
  filter's own answer is recorded nowhere else -- and `(the activation
  filter replaced the class)`, with the replacement CLSID's first four
  bytes as the detail. A filter that keeps naming new classes is stopped
  after eight replacements, gala's limit and not Windows's, which leaves
  `ole32.dll!CoGetClassObject(the activation filter kept replacing the
  class)`, "unsupported", with that limit as its detail. Scenario
  `ole32_test`.
  Compound files (ole32): the open of one leaves
  `ole32.dll!StgOpenStorage(opened)`, "reached", with the STGM mode as
  the detail, so a run says which modes a program asked a compound file
  for before anything inside it is read, and a file gala cannot read
  says why in its own row (`(corrupt allocation table)`, `(corrupt mini
  allocation table)`, `(no root entry)`, `(flags gala has not built)`,
  the mode again as the detail). The read-only storage's refusals are
  rows of their own, named after the method they refuse and bounded by
  one row per kind: a write (`IStream::Write(read-only storage)`,
  `IStream::SetSize(read-only storage)` and the IStorage calls beside
  them), a CopyTo or MoveElementTo, an interface Windows' storage
  answers and gala's does not
  (`IStorage::QueryInterface(IPropertySetStorage)`, `(IRootStorage)`,
  `(IMarshal)`), an exclusion list, a priority storage, and the limit on
  how many elements may be held open at once
  (`IStorage::OpenStream(too many elements open)`, the limit as the
  detail). Scenario `stg_test`; ARCHITECTURE "Compound files".
  A message box: `user32.dll!MessageBoxW(<the text>)`, "unsupported",
  with the kind (MB_*) as the detail, because **a program that gives up
  says so in a box and leaves nothing else behind**: Word's startup ends
  in one, and the caption and the text MessageBoxW writes on the
  program's own standard error (there being no dialog to show) carry no
  time, no process and no caller, so a run that ended that way said
  nowhere that it had. The dump and the triage's "gaps hit last" carry
  the sentence itself, cut to the 160 characters a name keeps and with
  anything the ledger would refuse as a dot. Which of the program's own
  frames asked for the box is a different question, and `stack_at=`'s
  ("The stack at a system call": `stack_at=NtWriteFile stack_from=user32
  stack_words=400` names the caller and passes over every other write
  the program makes). Scenario `win32_misc_test`.
  Window classes (user32): a registration with no room left is
  `user32.dll!RegisterClassExW(<class>)`, "unsupported", with the slots
  the table held as the detail -- 16384 means the atom space is spent,
  fewer means the heap refused to grow the table. A class refused is
  every window of that class the program will not make, and nothing
  else in a run records it. Each doubling of the table records
  `user32.dll!RegisterClassExW(the class table grew to <n>)`,
  "reached", with the size in the name so a run keeps one row per size:
  that is the only measure of how many classes a program needed, and
  a program that never outgrew the first 32 slots leaves none. Word's
  startup grows the table to 64, and while it was a fixed 32 that
  refusal was silent and cost Word its startup -- `BootRun
  {"SH_ErrorId": 13, "BootTask": "IfrRegisterWndClasses"}` and a box
  with a number in it (ROADMAP OF). A name already registered is not
  this row: that is ERROR_CLASS_ALREADY_EXISTS and the program's own
  business. Scenario `wndclass_test`.
  Atoms (kernel32): an add with no room left is
  `kernel32.dll!AddAtomW(table full)` (or `GlobalAddAtomW`),
  "unsupported", with the slots the table holds as the detail -- 16384
  means the atom space is spent, and `(out of memory)` with the name's
  size is the other refusal, the heap's. Each doubling records
  `kernel32.dll!AddAtomW(the atom table grew to <n>)`, "other", with
  the size in the name so a run keeps one row per size: that is the
  only measure of how many atoms a program needed, and a program that
  never outgrew the first sixteen leaves none. A refused atom is a
  name the program cannot find again, and the program is free to carry
  on without noticing, which is why the wall is recorded rather than
  only its error: Word's startup threw away 221 adds in one 12 ms
  burst against a fixed 128 slots and said nothing (ROADMAP OF).
  Scenario `atom_test`, whose fill records every size from 16 to
  16384.
  Input idleness (user32): every answer WaitForInputIdle gives leaves a
  row naming it -- `user32.dll!WaitForInputIdle(idle)`, `(timed out)`,
  `(the process has ended)`, `(not a GUI process)`, `(not a process
  handle)`, `(a bad handle)` and `(refused)` -- all "reached", with the
  kernel's status as the detail. A program that stops waiting for a
  process it started (Office's shared runtime waits for one) is then one
  row away from being explained, and the rows are bounded: one per
  answer, counted. The reporting side is one row per process ever,
  `user32.dll!GetMessage(the process is input idle)`, from the first
  message wait the process makes, because the kernel's latch is set once
  and never cleared (ARCHITECTURE "Windows across processes: input
  idleness"). Scenarios `waitidle_test`, `wow64_waitidle_test`. The
  kernel logs that first report as `window: <image> is input idle T ms
  after its start (pid N)`: a GUI program's time to its first paint,
  which a screen check waits for instead of a time (`wasm_launch`).
  Printing a window (user32): the frame rows a gala window has no pixels
  for are `user32.dll!PrintWindow(frame not covered)`, "unsupported",
  with the border in the detail's high word and the caption and menu
  rows in its low one, so the row says how much of the destination kept
  what it had; the desktop and another process's window are
  `user32.dll!PrintWindow(not this process's window)` with the handle as
  the detail, for the one print gala refuses outright; and a print with
  no gdi32 loaded to copy with is `user32.dll!PrintWindow(no gdi32)`.
  Each is a picture the caller asked for and did not get while the call
  said TRUE and the window painted, which nothing else in a run records
  -- the caller has no way to tell a window that painted nothing from
  one whose pixels never arrived. Scenario `user32_test` `print_window`;
  ARCHITECTURE "user32".
  DPI hosting behaviour (user32): a thread past the 32 the table holds
  is `user32.dll: thread DPI hosting behaviours full`, "unsupported",
  with the thread's id as the detail, because that thread and every
  window it makes stay at DPI_HOSTING_BEHAVIOR_DEFAULT while the program
  believes it asked for MIXED and reads the stamp back to check.
  Scenario `user32_test` `dpi_hosting`; ARCHITECTURE "user32".
  GDI objects (gdi32): a creation past the quota of objects a process
  may hold is `gdi32.dll!an object past the process's quota`,
  "unsupported", with the quota as the detail. Windows answers NULL and
  leaves the last error as it found it, so the program is told nothing
  it can act on, and one that does not check draws with a null handle
  from there on; the row is the only place the wall shows, and its
  count is how many objects the program went on to ask for after it.
  A process at the quota has usually leaked, so the row stands for a
  leak as much as for a program that needs more. What it holds at any
  moment is its own to read -- GetGuiResources(GR_GDIOBJECTS), which
  user32 answers out of gdi32's table; the two answers gala has not
  got are rows of their own, `user32.dll!GetGuiResources(flags)` with
  the flag as the detail for the USER objects and the two peak counts,
  and `user32.dll!GetGuiResources(another process)` for a count gala
  can only take from the table of the process that asks. Each answers
  0, which a caller reads as a process holding nothing rather than as
  a refusal, which is why the row is there. Scenario `gdi32_test`
  `object_quota`; ARCHITECTURE "gdi32".
  Credentials (advapi32): `advapi32.dll!CredEnumerateW(no credential
  store)`, "unsupported", for a search gala has no store to answer.
  The detail carries the flags in its high word and the filter's length
  in its low one (a NULL filter is `u32::MAX`), so the row says what was
  asked for without naming a credential -- nothing of a credential's
  name or contents is ever recorded. The argument errors are "reached"
  rows of their own, named by the case: `(an unknown flag)`, `(all
  credentials, with a filter)`, `(a null out parameter)`. A free of a
  buffer no CredEnumerateW handed out is
  `advapi32.dll!CredFree(a buffer gala did not hand out)`, with the
  pointer as the detail. Scenarios `credman_test`,
  `wow64_credman_test`.
  Direct2D (d2d1): `d2d1.dll!<interface>::<method>`, "not
  implemented", for each method not built (CreateLayer,
  CreateCompatibleRenderTarget, ...); "unsupported" with the case in the
  name for a drawing call it skips or simplifies (`ID2D1RenderTarget::
  DrawText(no text layout)` with the text's length, `PushLayer(content
  not masked)`, `ID2D1StrokeStyle(dashes, drawn solid)`, `render
  target(hardware asked, drawn in software)`, `CreateBitmapFromWicBitmap(
  pixel format)` with the format GUID's first dword, `draw(a brush not
  made by gala's d2d1)`), and `<interface> QueryInterface` with the IID's
  first dword for an interface it does not answer (ID2D1Factory1's
  0xbb12d362, the GDI interop interface's 0xe0db51c3).
  **A call that works is recorded too**, "answered" with the HRESULT as
  the detail (0 for success), because a call that works leaves nothing
  else behind: the ledger would otherwise go quiet exactly where a
  program stops in the middle of a path this DLL answers, which is what
  a program that gives up over graphics (Word) leaves behind. Every
  method a vtable of the DLL points at records the first time a program
  reaches it. The recording is not written by hand: `cargo xtask
  gen-trace` reads the slot lists and generates a wrapper for each slot,
  the slot list points at the wrapper, and a method added to a vtable is
  recorded by having been added (WORKFLOW "Generated code"; a slot whose
  name no `// gen-trace` directive explains fails the generator, so a new
  interface cannot be left unnamed). A wrapper is one `AtomicBool` a call
  site -- a relaxed load once it has fired -- so a drawing loop pays
  nothing to speak of and the rows are the path a program took through
  the DLL, not a count: a row's `first` is when the program got there.
  IUnknown's three methods are the exception, never wrapped: every
  program calls them on every object and they say nothing about what it
  is trying to do. The calls whose answer is worth keeping record
  it every time instead, with their HRESULT as the detail:
  `ID2D1Factory1::CreateDevice` and `ID2D1Factory2::CreateDevice`,
  `ID2D1Device::CreateDeviceContext` and
  `ID2D1Device1::CreateDeviceContext`,
  `ID2D1DeviceContext::CreateBitmapFromDxgiSurface`,
  `ID2D1DeviceContext::SetTarget`,
  `ID2D1Factory::CreateDrawingStateBlock`,
  `ID2D1Factory::CreateDxgiSurfaceRenderTarget` (Direct2D 1.0's way onto
  a surface, which a program with its own Direct3D 10 device takes) and
  `ID2D1RenderTarget::EndDraw`.
  **A refused call is recorded whatever the method**, "answered" with
  the HRESULT as the detail, by the wrapper itself and whether or not a
  trace is armed. A `reached` row says a program got to a method and
  nothing in it says the method turned the program away, so a slot that
  answers E_INVALIDARG every time reads exactly like one that answers
  S_OK -- and the ledger's whole purpose is to say where a program was
  refused. The status is the row's detail, so refusals of one method for
  different reasons are different rows, each collapsed and counted, and
  a call that works costs one compare against zero. A method that
  answers no HRESULT has no failing value to tell from a working one and
  keeps its `reached` row alone, and a method that records its own
  answer (the list above) is left to do it, or one refusal would be
  counted twice. A wrapper is written into a vtable slot, so a DLL's
  own **exports** are outside this: an export that refuses records only
  if it says so itself, and four in the graphics stack do not (ROADMAP
  OT3b). Scenario `d2d1_test` holds it to the refusals the test
  makes on purpose: a geometry group asked for a fill mode past winding
  (E_INVALIDARG, `detail` 2147942487) and for a source another factory
  made (D2DERR_WRONG_FACTORY, 2291728402), and a device context bound to
  no DC and then to an invalid one.
  A surface render target builds itself out of three of those calls (a
  device, a context, a bitmap over the surface: ARCHITECTURE), and they
  are gala's own, so the ledger shows the program's
  CreateDxgiSurfaceRenderTarget alone and a CreateDevice line always
  means the program asked for one. What it refuses is named instead:
  `CreateDxgiSurfaceRenderTarget(multisampled)` with the sample count,
  `(surface format)` with the DXGI format (only B8G8R8A8 is drawn) and
  `(no IDXGIDevice behind the surface)`. A failed WIC
  bitmap lock at BeginDraw or EndDraw is `BeginDraw(WIC bitmap lock)` or
  `EndDraw(...)` with the HRESULT, and EndDraw returns it.
  DirectWrite (dwrite) keeps the same two halves:
  `dwrite.dll!IDWriteFactory<n>::<method>`, "unsupported", for the
  methods of the factory's later revisions that are not built (every
  slot of IDWriteFactory1 through IDWriteFactory7 exists and records the
  name its header gives it, because a program that takes the factory for
  a later revision on the Windows version alone would otherwise call a
  word past the end of the vtable), and for the cases a built method
  turns away (`CreateGlyphRunAnalysis(sideways)`, `CreateFontFace(file
  or options)`, `CreateTextLayout: a text format of another
  implementation`, the three `CreateGdiCompatibleTextLayout` cases, and
  `font of the system not read` with the
  font's index when gala's own font cannot be read, so a text run with
  no font behind it says so, and `no font of the system has a
  character` with how much text was asked about: a script gala ships no
  font for), and
  `<object>::QueryInterface(<interface> {IID}):
  refused` for an interface it does not answer -- the name from the
  public SDK headers when dwrite knows the IID, so a row says
  IDWriteFactory3 and not a GUID to match by hand; while the
  factory, the font collection, a family, a font, a face, a font file,
  its loader and its stream record the first time a program reaches
  each of their methods, so a program's way from
  GetSystemFontCollection to a glyph run's alpha texture is in the
  ledger whether or not it ends in a gap. The factory's own methods that
  are built record what they answered besides, "answered" with the
  HRESULT as the detail: the text formats, layouts, GDI-compatible
  layouts, analyzers, typographies, number substitutions, rendering
  parameters, ellipsis signs and LOGFONT conversions a program was
  given. Word's startup leaves 364 GDI-compatible layouts and 151 text
  formats, all S_OK, which is how a run says the text it laid out was
  laid out by gala's DirectWrite and not refused by it.
  A font file a program references by path (ARCHITECTURE "DirectWrite")
  answers for itself the same way, and each row's detail is the piece
  that says which file it was about:
  `CreateFontFileReference(no such file)` and `(file not opened)` carry
  the Win32 error of the open, `(file not read)` is a handle that opened
  and gave no bytes, `(font file table full)` carries the cap,
  `(out of memory)` says the slot could not be made and
  `(path length)` carries the length; `IDWriteFontFile::Analyze(no font in the
  file)` and `CreateFontFace(no font in the file)` carry the tag the
  file begins with (`0x4d5a9000` is a program, `0x4f54544f` a CFF font
  gala does not read yet), `(the font did not parse)` the same tag for a
  file whose sfnt tag promised a font the parser then refused,
  `(a face past the file's first)` the face index, and
  `CreateFontFace(no bold or oblique simulation)` the simulations asked
  for, which the face does not apply. One row per reason and not per
  file: a Word startup references 484 of them, whose paths are in the
  run's `file` events instead, since the call opens each one.
  Direct3D 10.1 (d3d10_1): `d3d10_1.dll!ID3D10Device1::<method>`, "not
  implemented", for each of the eighty-seven methods not built (the
  pipeline, the views, the states, the queries), so a run names the ones
  a program asks for and nothing else is guessed; the device and the
  calls that work, "answered" with the HRESULT as the detail (0 for
  success): `D3D10CreateDevice1`, `ID3D10Device::CreateTexture2D` and
  `ID3D10Device::CopyResource`. A device this DLL turns away is
  "unsupported" with what was asked for as the detail (`level << 32 |
  flags << 8 | driver type`): `D3D10CreateDevice1 driver type` (one
  Direct3D 11 has no name for), `D3D10CreateDevice1 feature level` (none
  asked for) and `D3D10CreateDevice1 flags` (the flags dropped, as the
  detail); one Direct3D 11 itself refused, or whose d3d11.dll is not
  there, is "answered" with the reason in the name and the status as the
  detail (`D3D10CreateDevice1 (Direct3D 11 refused)`, `(no d3d11.dll)`,
  `(no D3D11CreateDevice)`). `ID3D10Device1 QueryInterface` and
  `ID3D10Texture2D QueryInterface` carry the IID's first dword for an
  interface neither this DLL nor the Direct3D 11 object under it
  answers.
  NtSetInformationKey's flags classes, "NtSetInformationKey" with
  `control flags: no registry virtualization` (or `wow64 flags`), the
  flags as detail: what a program asked of the virtualization gala has
  not.
  WinVerifyTrust's failed verifications, "other", one per step that
  failed, the error as detail: `wintrust.dll!WinVerifyTrust: <step>`
  (`subject or certificate table`, `image hash differs`, `cabinet not
  signed`, `cabinet hash differs`, `signer's signature`, `timestamp`,
  `Authenticode policy`, ...), with crypt32's
  `crypt32.dll!AUTHENTICODE: <error>` naming the chain's error bits.
  The revocation decision (crypt32, ARCHITECTURE "CRLs and
  revocation"): every answer, "other", so a certificate refused -- or
  accepted -- says what decided it: `crypt32.dll!revocation: revoked by
  a CRL` (the entry's reason code as detail), `: good (a current CRL
  does not list it)`, `: offline (every CRL of the issuer is out of
  date)`, `: offline (no CRL from the distribution points)`, `: no CRL
  to check it by`, and `: a CRL whose signature does not verify (not
  used)`. The fetch names the URL it is about:
  `crypt32.dll!revocation: CRL fetched from <url>` (the length of the
  answer as detail), `: refused by <url>` (the HTTP status), `: no
  answer from <url>` (winhttp's last error), `: no CRL in the answer
  from <url>`, `: asked already, not asked again: <url>` (a URL is asked
  once per process, answer or no answer, as Windows remembers both). A
  distribution point gala does not fetch is unsupported: `: an https
  distribution point (not fetched)`, `: an ldap distribution point (not
  fetched)`, `: a distribution point of an unknown scheme`, `: OCSP not
  asked (no CRL distribution point)`. With the chain engine's and
  CertVerifyRevocation's own rows (`crypt32.dll!BASE: CRYPT_E_REVOKED`,
  `crypt32.dll!CertVerifyRevocation: CRYPT_E_REVOCATION_OFFLINE`, ...)
  the ledger of a run holds every revocation decision it made and where
  the information behind it came from.
  The Software Protection Platform's client (sppc, ARCHITECTURE "Other
  DLLs"): every call, "other", as `sppc.dll!<function>(<case>)` (the
  SLIDTYPEs of a SLGetSLIDList, `sku to file`; the value name asked of
  SLGetLicenseInformation or SLGetPolicyInformationDWORD; `not a
  license`, `no SKU`, `product keys not decoded`, ...) with the HRESULT
  returned as detail, a successful one included: what a program asked of
  licensing and was answered.
  Subject interface package registration (crypt32, ARCHITECTURE "SIP
  registration"): every CryptSIPAddProvider and CryptSIPRemoveProvider,
  "other", as `crypt32.dll!CryptSIPAddProvider({XXXXXXXX...})` (the
  subject GUID's first group) with the error as detail, 0 on success; a GetCaps function given is
  `crypt32.dll!CryptSIPAddProvider(pwszGetCapFuncName)`, unsupported.
  Trust provider registration (wintrust, ARCHITECTURE "wintrust:
  Authenticode"): every WintrustAddActionID and WintrustRemoveActionID,
  "other", as `wintrust.dll!WintrustAddActionID({XXXXXXXX...})` (the
  action GUID's first group) with the error as detail, 0 on success.
  MSXML (msxml6): `msxml6.dll!parse error: <reason>` and
  `msxml6.dll!parse error at: <text>` (40 characters of the line around
  the error), "other", the line << 32 | the column as detail, for each
  load or loadXML that fails (the program sees only S_FALSE). Schemas
  and validation ("other" unless named): `XMLSchemaCache60::add <ns>`
  (the variant type as detail), `add(from URL) <url>`, each refusal
  with its cause (`add(XSD not supported: <construct>`, unsupported;
  `add(schema invalid: ...`, `add(unresolved: <what>`, `add(declared
  twice: <name>`, `add(namespace is not the targetNamespace)`, `add(an
  XDR schema ...)`), `validateOnLoad`, the collection's `validate`;
  `IXMLDOMDocument2::putref_schemas`, `validate` and
  `IXMLDOMDocument3::validateNode` (the error code as detail, 0 when
  valid), `load: validated against the schema cache`; for each invalid
  document `validation failed: <reason>` and `validation failed at:
  <the node's path>` (the code as detail); `validation: not supported:
  <what>` (unsupported: xsi:type, xsi:nil, a name no schema declares)
  and `validation: schema default attribute values not added to the
  tree` (unsupported; detail: how many); `load(res: URL)` for each
  resource loaded. Selections ("other", or "unsupported" for XPath gala
  has not): `selectNodes: <reason>: <expression>` for every expression
  that does not compile or answers no node-set, with `selectNodes at:
  <the expression's end>` beside it when the expression did not fit, and
  `XPath: an extension function <name>` (or `an MSXML function gala has
  not`) for a prefixed function MSXML answers and gala does not; the
  properties name their own refusals
  (`IXMLDOMDocument2::setProperty(SelectionLanguage other than XPath):
  <text>`, `setProperty(SelectionNamespaces does not parse): <text>`,
  `set/getProperty(unknown property): <name>`, `setProperty: <name>: not
  a number`). A value too long for the row msxml6 builds (96 bytes of
  the ledger's 160) keeps
  whichever end names the gap: its start, ending in `..` (an
  expression), or its end, after `..` (a namespace, a path). XSLT ("other" unless
  named): `XSLT transform (output: a string|a document|a stream)` for
  each transform (detail: how many parameters it was given); a
  stylesheet or transform that fails, `XSLT: <reason>` (`XSLT not
  supported: <what>`, unsupported, for what gala's XSLT lacks: an
  instruction, a function, a pattern's form) and `XSLT at: <the
  expression or instruction>`; `XSLTemplate60::putref_stylesheet(a
  rental document: E_FAIL)`, `IXSLProcessor::transform(no input)`,
  `XSLTemplate60::createProcessor(no stylesheet)`, `XSLT output(...)`
  and the processor's refusals of a parameter's, input's or start
  mode's kind (unsupported), `XSLT: an attribute not on a new element
  (dropped)`, `XSLT message: <text>` for xsl:message (terminate as
  detail). Each QueryInterface
  msxml6 does not answer: `msxml6.dll!QI? <node|list|map|error|cache|
  XSLTemplate|XSLProcessor> {<the whole IID>}`, "other", its first dword as detail.
  Multi Language Support (mlang, ARCHITECTURE "mlang"): what a program
  asked for and did not get -- `mlang.dll!<interface>::<method>`, "not
  implemented", for the conversion and enumeration methods, and
  `mlang.dll!QI? CMultiLanguage {<the whole IID>}` (and `QI?
  CMultiLanguage class object`), "other", with the IID's first dword as
  detail, for an interface it does not answer. What it did answer is
  there too, one row for the first call that reached each method and
  none after it: `mlang.dll!CMultiLanguage(created)`,
  `CodePageToCodePages`, `CodePagesToCodePage`, `CodePageToScriptID`,
  `GetFontCodePages`, `MapFont`, `ReleaseFont` and
  `ResetFontMapping`, all "reached" with a zero detail -- a bit per
  method in the DLL, because a row per call would be a row per argument
  value (the ledger's key is the detail as well as the name) and would
  crowd the table out. So a run says which half of mlang a program used
  before it stopped, and the rows stay bounded however hard it leans on
  them. A code page with no bit or no script is Windows' own E_FAIL and
  leaves no row; a font that does not cover the code pages asked for
  does: `mlang.dll!MapFont(no face covers the code pages)`,
  "unsupported", with the uncovered FONTSIGNATURE bits as detail, which
  is the row that names a script gala ships no font for. Scenario
  `mlang_test`.
  XmlLite's reader (xmllite, ARCHITECTURE "xmllite"): every document
  refused, `xmllite.dll!IXmlReader::Read <what the reader was looking
  for>`, "other", with the line as detail -- and
  `xmllite.dll!IXmlReader::SetInput <reason>` for bytes that are not
  the encoding they are taken for, which is refused before any node.
  The program sees only an HRESULT, so this is where a document Word or
  LocalDB could not read names its own gap. What such a program asks
  for and gala has not: `CreateXmlReader(iid)` and
  `IXmlReader::QueryInterface(iid)` (unsupported, the IID's first dword
  as detail), `CreateXmlReader(IMalloc)` (unsupported: the allocator is
  ignored), `IXmlReader::SetInput(not a stream)` (unsupported: the
  input answers neither IStream nor ISequentialStream),
  `IXmlReader::SetInput(stream read)` ("other", the stream's HRESULT as
  detail), `IXmlReader::SetProperty(property)` (unsupported, the
  property << 32 | the value) and `GetProperty(property)` (not
  implemented, the property), and
  `IXmlReader::SetProperty(DtdProcessing Parse)` (unsupported): a
  program that asks for a parsed document type declaration is told so
  under the name it asked by, since gala's scanner reads none of one.
  How far a reader got at all: `xmllite.dll!CreateXmlReader`
  and `xmllite.dll!IXmlReader::SetInput`, both "reached", the second with
  the document's byte count as detail -- the writer's rows have their
  match here, so a run says a document was read and how big it was, and a
  program that parsed one and then called it corrupt is told from one
  that never got the bytes.
  Every method of `IXmlReader` also leaves a `reached` row the first
  time a program calls it, and reports every call after that to an
  armed trace, because the whole vtable is wrapped (`cargo xtask
  gen-trace`, "Call tracing"): a `trace_from=` value is read straight
  off one of those rows. A panic in the reader is
  `xmllite.dll!panic <file>` with the line as detail, and ends the
  process with 0xc0000409.
  The RPC runtime (rpcrt4): `rpcrt4.dll!NdrClientCall2 raised`, "other",
  for every status a client call raises (detail: the procedure number
  << 32 | the status: a program that fails over RPC names the call);
  `rpcrt4.dll!server: call answered with a fault` (detail: the opnum <<
  32 | the status) for each fault a server sends; `rpcrt4.dll!bind:
  interface not registered` when a client binds an interface no server
  registered; `rpcrt4.dll!NDR(<what>)` with the format character or the
  correlation descriptor as detail for a format the interpreter does not
  handle, for a conformance read through a NULL pointer (the call fails
  with RPC_X_BAD_STUB_DATA instead of faulting on the program's data)
  and for a conformant array whose count no longer exists when the
  server frees it (its elements keep what they point to); `rpcrt4.dll!protocol sequence(<name>)` and
  `rpcrt4.dll!endpoint mapper (binding without endpoint)` for what local
  RPC does not reach.
  Modules (kernel32's `mapping.rs`), "other":
  `kernel32.dll!GetModuleHandle(<name>)` with the NTSTATUS as detail for
  a handle asked by name for a module that is not loaded (the name is
  kept printable: backslashes become `/`, so a module asked for by path
  keeps its shape), and
  `kernel32.dll!GetModuleHandleEx(address in no module)` with the
  address as detail for the FROM_ADDRESS form, which has no name to
  record. Neither is a gap of gala's: the answer is Windows' own
  (NULL, ERROR_MOD_NOT_FOUND), and the line is there because nothing
  else says which module a program wanted.
  Code pages (kernel32's `codepages.rs`), "other":
  `kernel32.dll!code page not served` with the code page as detail, for a
  conversion, GetCPInfo, GetCPInfoExW or IsDBCSLeadByteEx asked about a
  page gala has no table for (ARCHITECTURE "Code pages"); and
  `kernel32.dll!WideCharToMultiByte(no best-fit table)` with the character
  as detail, for a narrowing that wrote the default character where
  Windows' per-page best-fit table would have found a substitute. Both are
  capped: the ledger folds rows by name *and* detail, so a program
  narrowing a whole alphabet the page does not hold would otherwise spend
  the ledger's entries on one row a character -- the first sixteen reports
  of each carry their detail and the rest fold into one row with detail 0,
  which still counts them. IsValidCodePage records nothing: FALSE is
  Windows' answer too for what is not a page number, and the row belongs
  to the call that wanted the page.
  Activation contexts (kernel32's `actctx.rs`), "other": every manifest
  CreateActCtxW refuses, `kernel32.dll!CreateActCtxW: <reason>` (`root is
  not asm.v1 <assembly>`, `unknown element in <file>`, `<file> hash is
  not 40 hex digits`, `dependency's version differs`, ...) with the
  character offset as detail; `kernel32.dll!CreateActCtxW: no assembly
  <name>` for a dependency found nowhere; `kernel32.dll!process default
  activation context refused` and `a DLL's activation context refused`
  (the error as detail). `kernel32.dll!CreateProcessW: manifest refused
  <file>` is a program that was not started for one of those reasons
  (error 14001), whose row is beside it. A DLL a context names that does
  not load is recorded with where the context led: `b.dll(a context says
  C:\app\1.2.3.4\b.dll)`, "missing dll" or "load failed".
  "unsupported": `CreateActCtxW(manifest sections
  not built)` (detail: which: 1 typelib, 2 proxy/stub, 4 CLR, 8
  WinRT) and `FindActCtxSection(section not built)` (the section) when
  a lookup could have found such content;
  `CreateActCtxW(loadFrom paths the loader does not follow)` (how many
  files have one) when a manifest's files name a path to load them
  from, which the DLL redirection section hands out but the loader
  does not use.
  ETW providers (advapi32's `etw.rs`), "reached": every provider a
  program registers, `advapi32.dll!EventRegister(<guid>)`, and the name
  its own traits give it, `advapi32.dll!EventSetInformation(<name>)` --
  TraceLogging sets those traits right after registering, and the name
  in them is what a session would be told to enable. Neither is a gap
  of gala's; the rows are there because **a provider no session enabled
  writes nothing at all**, so without them a program's own account of
  its work leaves nothing behind, and a reader cannot tell a program
  that never traces from one whose trace has no listener. That is
  measured and not assumed: a Word startup registers 20 providers and
  writes not one event, no write of any form leaving a row. The forms
  are recorded when they do happen, once each --
  `advapi32.dll!EventWrite(no session)` and the same for
  `EventWriteTransfer`, `EventWriteEx` and `EventWriteString` -- as are
  the answers a provider is given, `EventEnabled(no session)` and
  `EventProviderEnabled(no session)`, an enablement answered no being a
  payload the program then does not build.
  A program's own trace session (advapi32's `trace.rs`) changes which
  of those rows appear, and that is the point of them: a session it
  started is `advapi32.dll!StartTraceW(<name>)` (the name is what the
  program calls what it is about to watch) and
  `advapi32.dll!ControlTraceW(query)` or `(stopped)`; a provider it
  asked for is `advapi32.dll!EnableTraceEx2(<guid>)`, in the same
  spelling the registration's row uses, so the two can be read
  together; a registration made while a session is already asking is
  `advapi32.dll!EventRegister(a session is asking)`, the one case where
  a program is told in its callback before it has written anything.
  With a session running, `EventEnabled(enabled)` and
  `EventEnabled(out of reach)` take the place of `(no session)` -- the
  first is a payload the program goes on to build, the last a level or
  keyword no running session asked for -- and a write the session keeps
  is `advapi32.dll!EventWrite(session)` (and so for the other three
  forms). What gala cannot be is a row too: a system-wide session
  (`StartTraceW(system-wide)`), one that wants an ETL file
  (`StartTraceW(log file)`), a scope filter that is not kept
  (`EnableTraceEx2(filter)`) and a control code gala does not have
  (`ControlTraceW(code)`, with the code as the detail) are
  "unsupported" (ARCHITECTURE "advapi32", ROADMAP OT4).
  A session gala started on the program's behalf (`etw=`, "A session
  gala starts") shows in these rows as any session does, with the two
  exceptions that it is not the program's: there is no `StartTraceW`
  row and no `EnableTraceEx2` row, because the program asked for
  neither.
- `cargo xtask report` merges them over all scenarios and real programs
  into `target/report/ledger.md`, ranked by programs and hits.
- The Linux personality records with the same call: `linux syscall
  missing` (a call it lacks, by number), `linux syscall stub` (accepted
  without its effect: ioctl, wait4's rusage), `linux
  option missing` (a flag, family, option or case not supported: open
  flags, socket families and options, CPU-time clocks, an unlink or
  rename an NT program's open refuses, process groups...), `linux clone flags missing` (clone flags;
  vfork's CLONE_VM, its memory being a copy). ARCHITECTURE "The lx
  module", "Observability", lists them with the `lx:` log lines (`lx:
  pid <p> execve <path>`, `lx: pid <p> vfork: child pid <c> ...`).

### Gap reports

What the ledger says about one program, kept on the machine that ran
it. After a `run=` program that hit a gap or did not end well, the
kernel writes `C:\gala\reports\<id>.json` from the same dump that
printed that program's `ledger:` lines, redacted as it is written
(ARCHITECTURE "Gap reports" and "What a gap report must not carry").
Nothing is sent anywhere: `gala gaps` lists the reports, `gala gaps
show <id>` renders one (`--json` prints the file as it is) and `gala
gaps rm <id>|--all` removes one.

- One line per report written, which is the line to read when a run
  should have left one: `gap report: \gala\reports\1.json:
  gaps_test.exe exited with a status, 9 gaps of 9 rows (0 left out),
  2016 bytes; 16 values redacted (2 user name, 1 machine id, ...), 0
  values the machine knew of found no room, 0 reports dropped to make
  room since boot`. It says what the report covers, what redaction
  did, and -- through "found no room" -- when redaction could not do
  all of it.
- A report that could not be written says so (`warn`) with the reason:
  which step of the file write failed, the byte budget, or out of
  memory. A silent absence would read as a clean run.
- Each report dropped to make room is logged with its id and size, so
  a boot busy enough to lose reports says which it lost.
- At the end of a boot, when there were any: `gap report: 1 written
  this boot, 0 dropped to make room, in C:\gala\reports (`gala
  gaps`)`.
- One event per report (`gap report`, `Category::Process`) with the
  program, how it ended, the gaps and the bytes.
- `no_gap_reports` on the kernel command line turns reports off and
  leaves the ledger untouched -- for a scenario whose point is the
  file system, or a machine whose owner wants none.

### Failed logs: triage and history

Every failed boot test leaves `target/failed/<scenario>.log` (repeats
keep one each: `target/failed/<name>.r<i>.log`), which ends with:

- **QEMU and host lines** (see "Early boot"): how QEMU ended, its vCPUs,
  host load and memory; for network scenarios `xtask: net: host
  127.0.0.1:<port> forwarded to the guest's port <n>`, and QEMU's
  standard error (`<iso>.qemu.stderr`, e.g. a forward it could not set
  up).
- **Symbolized backtraces** (panic, state dump, watchdog), each block
  saying whose backtrace it is. The addresses are resolved against the
  kernel of the architecture the log itself names (`firmware: UEFI
  aarch64`), not the one the host builds by default: an aarch64 run read
  against the x86-64 kernel names unrelated functions instead of none,
  which is worse than no symbols at all -- an `arm_lx_gimp` state dump
  read as `net::udp::open` and `arch::x86_64::timer`, and was taken for
  a corrupt stack walk (`xtask::kernel_elf`, unit test
  `health::a_logs_addresses_are_symbolized_against_the_kernel_it_ran_on`).
- **A failed screen check's screendumps**:
  `target/failed/<name>.screen<n>.png`, one per step the check reached,
  the screens as it saw them (the same pictures as `<iso>.screen<n>.png`
  beside the ISO, which CI does not upload). A wrong screen is read from
  the picture; the verdict line says how many were kept.
- **A triage block** (`xtask/src/triage.rs`, also printed on the
  console): scenario, verdict, duration, host CPUs/load/free disk, guest
  CPUs, heap (peak) and frames (fewest free), warning/error counts and
  the first error, panic/exception/watchdog/leak/out-of-memory/
  missing-function lines, programs begun and not ended, processes that
  failed, the gaps hit last, the ledger's top five and every missing
  export or import it holds (a function gala lacks is never the
  program's own doing and one hit is enough to end a program -- Word
  died on a delay load with a single hit -- so those are named in full,
  up to thirty of them), the state
  dump's CPUs, locks and threads, each thread's last system calls (event stream, else flight
  recorder), user faults, a TSC under 500 MHz as a suspicious clock,
  `triage: clock WRONG`, the last lines. `cargo xtask triage <log>
  [events.jsonl]` prints it for any log.

**History**: every `cargo xtask test`/`boot-test` appends one line per
scenario to `target/report/history.jsonl` (time, commit, whether the
tree had uncommitted changes, host load, pass/fail, VM seconds, whether
the VM was shared, reason; the last 20000 runs are kept) and ends with
`xtask: health:` lines: scenarios that both passed and failed in their
last 30 runs (with the last failure's reason) and scenarios whose latest
pass, alone in a VM, took over 1.5 times, and 10 s more than, the median
of their last ten.

Only runs whose tree matched their commit count towards flakiness. A run
built from uncommitted edits says nothing about the commit it is
recorded against -- a scenario being written test-first fails until it
passes, and counting those made whatever was under the hand look flaky.
Such failures are still named, as `<name> failed n of its last m runs,
every one of them on a tree with uncommitted changes`, so a real break
cannot hide behind the rule. The slower finding keeps every run: a dirty
tree's time is still time the host spent. `dirty` is recorded as true
when git cannot answer, and a line from before the field counts as
matching, which is what it was.

**Disk space**: an image is not started with less than 300 MiB free,
nor packed into an ISO without its tree's size free; the error names the
free space, the need and what to delete (WORKFLOW "Disk space").
Out-of-space errors on the way get the same hint.

**The log's line order is not the machine's order.** Every CPU writes
the same serial port and the lines carry no sequence number, so a line
from one CPU can land before a line whose event came first. Anything
reading a log has to take identity and order from what a line says and
not from where it falls. xtask's Linux transcript check took the
program to be the first process whose start line named the Linux
personality; a forked child is logged by the CPU it was started on and
beat its parent often enough to fail CI's lx_exec, ending the
transcript with the child's `exit status 1` where the program's 0
belonged. The kernel names the run's process outright instead (`run:
<path> is pid <p>`, WORKFLOW "Linux test programs").

### Backtraces and panic output

- A kernel panic prints the message, a backtrace (`backtrace: 0x...`,
  return addresses from a frame-pointer walk, `arch::backtrace`; the
  kernel is built with `-C force-frame-pointers=yes`), the flight
  recorder's last 48 records across CPUs, the memory line (heap and its
  peak, frames and the fewest free) and each CPU's thread (when the
  scheduler's lock is free), then writes the crash record.
- xtask symbolizes backtraces with `llvm-addr2line`/`addr2line`
  whenever it shows a failed boot's log; `cargo xtask symbolize <log>
  [--release]` does it for any log. The sampling profiler and a
  user-mode module's frames go through `llvm-symbolizer` instead, which
  is a different tool and a different package: it is **not** part of
  rustup's `llvm-tools` component (that ships llvm-ar, llvm-nm and
  llvm-objdump), and a host without it has to install LLVM (`apt
  install llvm`). Without it every frame is an address and no name,
  which on the page cannot be told from a capture that walked no stack,
  so the first frame that wants it says so in one line
  (`xtask: profile: no llvm-symbolizer could be run`) rather than
  letting the run look empty.
- Fault injection's `failtrace` prints a backtrace at each injected
  failure, so the code that mishandled it is named even when the
  symptom comes much later (WORKFLOW "Fault injection").

### Flight recorder

`kernel/src/flight.rs` (ROADMAP R4): an always-on ring per CPU of the
last 256 records, kept whether the event stream is on or not. A record
is three words (time << 8 | kind, two values): one atomic increment and
three stores. Kinds: `syscall` (number | pid << 32, thread id),
`syscall-done` (number | thread id << 32, status), `process-exit` (pid, status),
`watchdog` (the CPU found stuck), `preempted-wait` (the scheduler's
thread id as `sched: thread` lines print it, the line of its wait site:
the timer preempted it between `prepare_wait` and `wait`, and it is
queued to run on to its wait) and `wait-resumed` (that thread id, then
`waiting again`, `woken meanwhile` or `its deadline passed`: it ran
again; ARCHITECTURE "Threads and scheduling"). A Linux call's number carries bit 31
(`flight::LINUX`) and is named from the machine's Linux table (x86-64's
or aarch64's), an NT call's from NT's. Printed merged by time as
`flight:` lines (service names, pid and tid on system calls) after a
panic, in a watchdog report and in the state dump. A crash report shows
the same records for the crashing thread alone, as the calls it made
last (below), taken when the exception is taken and not read when the
report is written: what runs in between is the program's own handler, and
how many calls it makes is not gala's to bound (`flight::CALLS`,
`crashreport::Note`). Invariant: a call's end is matched to it by thread id
(and number), never by where it lies in a ring. A call that blocks or is
preempted resumes on whichever CPU picks its thread, so its
`syscall-done` can be on another CPU's ring, and other threads' records
come between the two even on one CPU; pairing by position would show
such a call `(no return yet)` although it returned, now and then (as
the timing of a run decides). Each end, oldest first, closes the
latest open call of its number that started before it, so the calls a
callback makes end before the call it was made from (host unit tests in
`flight.rs`).

### Hang watchdog

- **Stuck CPUs**: every timer interrupt counts its CPU's heartbeat; each
  CPU looks at the next online one's every second of its own run time
  (its own ticks, not the clock). One whose heartbeat has not moved for
  5 s of the watcher's ticks (interrupts off: a lock never released, a
  loop in a handler) is reported once with its last flight records, and
  gets an NMI that prints `watchdog: CPU N kernel rip ...` and
  `watchdog: CPU N backtrace: ...` (symbolized in the failed log).
  Scenario `watchdog` (`hangtest` stalls CPU 1 until its watcher has
  reported it, and says after how many of the watcher's ticks and how
  much clock). This one report does
  **not** fail a run: a vCPU the host starves while its sibling keeps
  running takes no timer interrupt either, and the guest cannot tell
  that from interrupts off (ROADMAP "Defects known, not yet fixed").
  Counting the watcher's ticks does settle the other half of it -- a
  pause of the whole machine, where the clock ran on and every heartbeat
  stood still, which is what `virtio_gpu_reset` reported over a pause of
  QEMU's own. What it cannot see: a CPU stuck with interrupts off that
  does not serve TLB flush requests (a loop in a handler; a CPU spinning
  for an `IrqMutex` serves them, and so does `hangtest`) stops the next
  CPU that shoots down its TLB, with interrupts off too, and that CPU's
  ticks with it. When that CPU is the watcher, nothing is reported and
  the run ends in its timeout, whose state dump shows both
  (`flush_cpus` on one, the loop on the other).
- **Threads stuck in the kernel**: each thread's ticks without progress
  are counted; a thread that 20 s of ticks have found in kernel code
  with no progress is reported with its name, rip and the CPU's last
  records, again every 20 s while it stays. **Ticks that found that
  thread there**, so the 20 s is time the thread itself ran in the
  kernel: a machine the host stopped or starved takes no ticks, and a
  thread that is ready but not running is waiting for a CPU, which the
  clock counted as time in the kernel and this does not. Progress is a
  system call that ends -- on either personality: the NT side when it
  leaves the call (`nt::thread::set_in_syscall`), the Linux side where
  it writes its `syscall-done` record -- a tick in user mode, a
  voluntary yield (a polling wait), or a line of a file that `dump=`
  prints; blocking
  restarts the count when the thread runs again (a long wait is not time
  in the kernel); preemption is not progress. **Bounded work that
  reports no progress is a false report, and a false report is worse
  than none**: the two found so far were the `dump=` of megabytes of
  logs that ends every `office_word` run (the boot thread, rip
  `console::print`) and gimp loading its libraries on aarch64 (a Linux
  thread whose work is nearly all kernel time, before a finished call
  counted), and both had been read as real hangs -- one of them written
  down here as expected. This report now fails its boot test whatever
  else the log holds, unless the scenario asks for the line in `expect`
  (`judge_log`), which is what counting the thread's own ticks buys:
  nothing the host does to the machine can produce one. Ticks are guest
  time, though, which is only as good as the calibration: a report from
  before the kernel found its rate wrong and recalibrated (`clock:
  recalibrated:`, after `clock: WRONG`) does not fail the run either,
  because those 20 s were 1 -- `calwrong` calibrates 20x low on purpose
  (`arm_clock`, `clockcal_recal`), and a host busy during calibration
  does it for real. What that leaves blind is a real hang in the seconds
  before a recalibration, in a run that had one. Scenario
  `kernel_watchdog` (`spintest` spins the boot thread for 25 s of the
  ticks that found it in the kernel -- the watchdog's measure, not the
  clock's (ARCHITECTURE "What a guest's clock follows") -- and its
  `spintest: done:` line gives those ticks, the clock they took and how
  many reports the watchdog made). A kernel thread with nothing
  more to do ends (`sched::exit`) rather than halting in a loop, which
  the watchdog would rightly count as time in the kernel: the boot
  thread ends after `gala: boot ok` when there is no `qemu_exit`, so an
  idle machine reports nothing.

### State dump

A read-only "what are you doing" with no channel of its own
(`kernel/src/statedump.rs`; cheap: nothing runs until asked). When a
boot test times out, xtask injects an NMI (`nmi`, to QEMU's monitor or
galavm's, every CPU) before killing the VM and waits for as long as the dump keeps
printing -- 20 s of run time with nothing printed, or 180 s in all, ends
the wait, since what says a dump is working is that the log still grows,
and part 2's last step prints whole files (aarch64:
QEMU's `virt` has no NMI to inject, so xtask sends a break on the
console, whose interrupt the kernel takes at its pseudo-NMI's priority).
Every timeout's failed log also has QEMU's view of each CPU (`xtask:
QEMU's CPU#n: PC=... PSTATE=...`, read from the monitor before the
NMI). When the monitor gives nothing, QEMU is stuck in itself, not the
guest: xtask then attaches gdb to it and adds QEMU's own record of each
vCPU and every QEMU thread's stack (`xtask: gdb: ...`; what gdb said
when it could not attach); `XTASK_QEMU_GDB=1` takes that at every
timeout (WORKFLOW "Hunting a rare hang"). CI (the `linux` job and the boot shards) installs gdb and lets it
attach (`kernel.yama.ptrace_scope=0`). The run's end says
itself: `qemu: ending the run (Success|Failure)` before the exit, and
on aarch64 `qemu: the run did not end: ...` if the semihosting exit
returned (x86-64's exit device asks QEMU for the end and the CPU runs on
until it comes, so nothing follows there; xtask starts its own lines on
a new line, since QEMU's end can cut the guest's last one off):

1. From the NMI (only atomics and `try_lock`): each CPU's rip and kernel
   backtrace (`statedump: cpu N ...`, symbolized in the failed log;
   `user 32-bit` for a CPU interrupted in a WOW64 thread's 32-bit code), the
   thread each CPU runs, whether the scheduler, heap, frame and console
   locks are free and, where one is not, which CPU holds it: `held by
   cpu N, which this NMI interrupted` means the NMI landed inside that
   CPU's own critical section, so nothing can release the lock before
   the dump returns and that structure cannot be read this time (an
   idle CPU in the scheduler's lock, scanning for work, is the common
   way in); `HELD` means another CPU held it for the whole dump, which
   is the deadlock. Only the second is a fault, and the dump does not
   wait out its budget on the first, which cannot come free. Heap
   and frame figures, the flight recorder.
2. From the boot thread (may take locks): first whether every CPU took
   timer interrupts since part 1 (20 ms at least; `statedump: every CPU
   took timer interrupts since the NMI part`, else `statedump: CPU N took
   no timer interrupt ...`: an NMI that left its CPU's interrupt mask
   off, ARCHITECTURE "Interrupt masking and the pseudo-NMI"), then every NT thread's start
   routine (`start 0x...`, its Win32 start address: which thread it is,
   a pool worker or the program's own; also in triage's thread lines)
   and its name if the program gave it one (` name "CrBrowserMain"`,
   SetThreadDescription; kernel32's thread pool names its own:
   `threadpool worker (pool N)`, `threadpool timers`, `threadpool
   waits`; also in triage and, from the `thread name`
   event, in `cargo xtask profile`'s threads),
   system call and the objects it waits for (with `session N personality nt (name)`; for a WOW64
   thread also the 32-bit code that made the call, from its CPU area:
   `called from 32-bit code: eip=... esp=...`; for a 64-bit one the
   caller of the system call stub, the return address on top of its user
   stack: `called from 0x... (kernel32.dll+0x...)`, which names the lock
   or wait a hang sits in; for a wait on several objects
   (`NtWaitForMultipleObjects`), whether it waits for all of them or any
   one of them, whether it is alertable, and then every object by kind
   and signal state, as a wait on one is -- the handles are in an array
   the call points at and its first argument is their count and not a
   handle, and a thread parked for ever in such a wait is told from one
   making progress by what it waits for and nothing else
   (`statedump_test`'s sixth thread; a count
   past the 64 objects a wait may name says so and the first 64 follow,
   a greater number not being the call's);
   where an object a wait names is the process's own message queue wake
   (`GalaWindowListen`, which user32 waits on for messages), the line
   says so: `on handle 0x...: Event signal 0 (its process's queue wake:
   a message posted to this process sets it)` -- a thread waiting for
   messages with an empty queue and a thread stopped on an event of its
   own are both a pair of unnamed auto-reset events nobody has set,
   reached through the same function of kernel32, and nothing else in
   the dump tells them apart (`winshot_test`, whose main thread is in
   `GetMessageW`; Word's is in a message loop with an empty queue, which
   these three lines are what established -- ROADMAP OF); how
   long the wait means to stand, read from the timeout the call points
   at, the kernel having turned it into a tick when the call began and
   kept no copy of what it was given: `its wait has no deadline`, `its
   wait gives up after 1000000 ms (from when the call began)`, an
   absolute system time, a poll, or that the timeout itself is
   unreadable (`statedump_test`'s main thread and its seventh); the path
   above the system call stub, which is the words on the thread's user
   stack that point into one of its images, in the shape a stack capture
   prints them: `[rsp+0x010] 0x... (user32.dll+0x...), in
   user32.dll+0x...`, where the word points and the function it is in
   ("A scanned stack value names the function it is in" above), and then
   `(10 of the 128 words above its stack pointer are in an image, 6
   named)` --
   the `called from` line names the one function that made the call,
   which for a wait is whichever wait function of kernel32 or ntdll the
   program went through and says nothing of what it was doing, so this
   is the dump's answer to "who called this" (a scan and not an unwind,
   as every capture here is: "Stack captures" above); for a keyed-event wait, what critical sections,
   SRW locks, condition variables and WaitOnAddress sleep on, the key, the
   value there and who is queued for it: `key 0x... (value there 0x...);
   queued for it: (waiters, releasers, all entries) Some((1, 0, 1))`, so a
   release waiting with no waiter, or a waiter whose value changed, shows;
   for a thread in `GalaKeyedMutex`, which mutex and key it is waiting
   for and how many others wait for that key: `keyed mutex 0x40000001
   op 3, key 0x2: 1 waiting for that key, 2 handles open`
   (nt::keyed_mutex, ARCHITECTURE "Keyed mutexes");
   for a thread that is suspended or parked, who stopped it and the rip it
   is parked at, "Suspensions" above; for one that has been handed
   exceptions, how many and the last of them worded as a crash report
   words it: `4 exceptions handed to it, the last 0xc0000005 (access
   violation: writing address 0x...) at 0x... (x.exe+0x...), 3 of them in
   a row the same exception there` -- an exception a handler takes ends
   nothing and leaves no crash report, so a thread faulting in a loop its
   handler continues past would otherwise look like one quietly at work,
   and the run would say only that it is in user mode (`statedump_test`'s
   fourth thread); for a thread NtContinue has resumed, how many contexts
   and how many of them in a row went to one address: `17 contexts
   resumed (NtContinue), the last 17 of them to 0x... (x.exe+0x...)` --
   the exception account above sees only the exceptions the kernel
   delivered, and one a program raises itself (RtlRaiseException) is
   dispatched entirely in user mode, so nothing faults, no note is made,
   no crash report is written, and a thread going round a
   raise-and-continue loop for ever gets the line a thread quietly at
   work gets; NtContinue is the one place in the kernel that loop passes
   through, so this account is the whole trace of it (`statedump_test`'s
   fifth thread). A process's first thread is resumed into its entry
   point, so its account starts at one (ARCHITECTURE "ntdll"), and a
   thread whose handler continues past faults has both accounts, which
   name the one address from either side; for a Linux thread the Linux call it
   is in, `lx::dispatch` recording it in the thread's `lx_call`: `linux
   read(0x0, 0x7ffffe7d0000, 0x10000, 0x0) from rip 0x4d3682 for 19863
   ms`, the name from the architecture's own table, its first four
   arguments, its return address and how long it has been in it, the
   test `lx_statedump` and its twin),
   every
   running process's commit charge and pool and handle quotas
   (`process: pid P (x.exe) commit N KiB, R reservations, G regions; paged U/L (peak P) nonpaged
   U/L (peak P) handles N/L (peak P) refused R`, bytes), every
   scheduler thread (after `sched: M threads (dead ones not reaped yet
   among them) in S slots; preempted between prepare_wait and wait P
   times`; a waiting one with where its wait began and how far it is
   in it: `sched: thread N (x) Waiting { until_tick: None } at
   kernel/src/lx/futex.rs:304, in its wait`, the caller of
   `prepare_wait` through `#[track_caller]` wrappers: for a Linux
   thread, the wait object the NT lines do not name; `, running to its
   wait` while on its CPU between `prepare_wait` and `wait`; `, off its
   CPU before its wait (nothing runs it on to it)` is a lost wakeup the
   scheduler made, ARCHITECTURE "Threads and scheduling"; a ready
   thread the timer preempted there: `(preempted in its wait at
   <site>: queued to run on to it)`; then what its statistics say about
   that wait, `waiting on Pipe for 4100 ms, p50/p99 1/8 ms over 212
   waits`, so a dump tells a thread stuck in its first wait from one
   that has waited there two hundred times), the ledger, every registry change
   notification armed (`statedump: registry watch pid P key K
   subordinate S filter F tree T waiting N (B thread-bound) change kept
   C`: who waits on which key), every socket request still pending
   (`statedump: afd: socket S: N pending, P poll(s)`, then a line for
   each: `statedump: afd:   request 1 connect queued for 133367 ms`,
   with `being served` in place of `queued` while a thread is in it, and
   `, a sweep came by while it was served` where that happened, ARCHITECTURE "Sockets"; `statedump: afd:
   no socket request pending` when there is none. A request that pends
   and never completes leaves a thread waiting on an event and nothing
   else, and the flight recorder's last lines name the system call, not
   the queue: these name the endpoint, the kind and the age, and a
   request whose socket simply has nothing to say looks exactly like one
   nothing is ever coming back to until the age says which it is),
   the network stack (a line for each card's slot, `statedump: net:
   interface N: <kind> mac M, link up|down, address A/P, gateway G,
   metric X, <dhcp or static>`, or `interface N: absent (its usb adapter
   unplugged; mac M)`, then `statedump: net: C address changes`;
   `loopback only; no card` before any card came), USB, for each
   controller (`(controller C)` from the second on: `statedump: usb: MSI-X|MSI
   interrupt: N taken (M counted at its vector); the thread woken W
   times by it, T times by a time (E of them found events no interrupt
   had brought yet)` or `statedump: usb: no interrupt (<why>): polled
   every 10 ms`; `statedump: usb: R reports, E errors, A attached and D
   detached since boot, F not set up; port events, events of disabled
   slots dropped, set aside, strays`, a line for each root port's state,
   `Empty`, `Debounce`, `Resetting`, `Device(i)` or `Failed`, for each
   hub `statedump: usb: hub P: n ports, R status change reports, C port
   changes` (`, its power not yet good`) and its ports' states, and one
   for each device: `statedump: usb: device I on port P (route R), slot
   S: <kind> V:P` (`(no longer used: a transfer failed)`); for each touch screen `statedump: usb: touch screen on port P:
   up to K contacts, D down now; B frames cut short, S reports outside a
   frame, I contacts past the maximum ignored`), the firmware's AML
   (`statedump: acpi: T tables, N objects (D devices, M methods); R
   methods run, S steps at most; E errors; A accesses refused; P PCI
   routes` and `statedump: acpi: error <what> at <table>+<offset> in
   <method>` for each of the last 8 errors; `statedump: acpi: N SCIs (P
   pending), E fixed events and GPEs serviced, K Notify operations`;
   `no AML loaded` without it), the IOMMUs once one is
   up (the event logs read first: `statedump: iommu: 0xfed80000: control
   C, status S (command buffer running, event log running, on its
   interrupt); N COMPLETION_WAIT(s), the slowest U us` (`polled` where
   its interrupt is not set up), a line per domain, `statedump: iommu:
   domain D: 00:03.0 (virtio-net; requests as 00:03.0): P page(s) mapped
   (I of IVMD ranges; M mapped, U unmapped in all), T table(s);
   interrupt table at A: R of 64 entries in use (X remapped in all), 0:
   01:00.0 -> vector 0x51 on APIC id 0, ...` (each entry in use as the
   table holds it; `interrupts not remapped` without one) (every
   device of a shared domain listed), and `statedump: iommu: E event(s),
   F fault(s) (Q of them interrupts refused), O overflow(s), N event-log
   interrupt(s) (V on the units' vectors)`: a device whose driver waits
   for it while its domain maps none of what it was given, a device
   whose interrupts never come while its entry names another vector, a
   unit that stopped answering, and a unit whose faults never interrupt
   (events counted, no interrupts), show here), wlanapi's sessions while one is open (`statedump: wlan: I
   interfaces, S sessions; session N pid P sources 0x8 queued Q dropped
   D waiting`: a program stuck in WlanRegisterNotification(NONE) or
   WlanCloseHandle has a session whose notification thread is still
   `waiting`), the serial ports when the machine has one (`statedump:
   serial: COM2 (\Device\Serial1, I/O 0x2f8, IRQ 3 polled) open by pid
   P: <settings>, or `COM3 (\Device\USBSER000, FTDI on USB port 5
   (0403:6001, device 1)) gone|closed|open by pid P: ...`, lines CTS DSR DCD, Q of C bytes queued, ... mask M
   history H, W waiting (one in WaitCommEvent), timeouts ...`: a program
   stuck in a read or WaitCommEvent shows as a waiter on an empty queue
   or an empty history),
   C:'s write-back (`statedump: persist:
   write-back every N ms: syncs <cause> K, ...; D pages dirty now, at
   most M (limit L); T calls throttled`), each Linux thread (`lx: pid P thread
   T (core C): mask .. pending .. process pending .. blocked|running`),
   each epoll set's entries (`lx: pid P epoll fd N: fd F events E
   data D seen S disabled B; now ready R count C`: an entry ready now
   with a count other than `seen`, in a set a thread waits on, is a
   wakeup that was lost; then `lx: pid P epoll fd N: W waiting on the
   set`), each unix fd (`lx: pid P fd N: unix ...` as below: an X or
   Wayland client's connection, not only named sockets), each
   eventfd (`lx: pid P fd N: eventfd (count C[, semaphore]), W
   waiting`), each GPU descriptor (`lx: pid P fd N: renderD128 pid P
   (name): ...` with the open's counts as `gala gpu` prints them, a
   dma-buf with its object's id and size, a sync object with its
   timeline points, a sync file with its sequence number and whether it
   has signalled; ARCHITECTURE "The kernel interface (A4)") and every
   futex waiter (`lx: futex waiter: pid P address A bitset B thread
   T`), every named AF_UNIX socket (`dump: unix: stream by pid P,
   node N|abstract NAME, listening (K of B waiting)|connected (side S:
   Q queued (B bytes), A arrivals, shutdown F; peer open|gone: Q
   queued (B bytes), A arrivals), W waiting`: bytes queued to a side
   whose reader waits is a wakeup it missed), the Wayland
   server's clients and their objects (`statedump: wayland on PATH: N
   clients; a round would find work: true|false`: true while its thread
   waits is a wakeup it missed, false with a client blocked reading is a
   request it answered with nothing; `statedump: wayland client N (pid
   P): K objects, R requests, B bytes of events waiting`, its socket as
   the unix lines show one, then a line per object: a surface's window, size and pending frame callbacks, a
   buffer's size and stride, an xdg_surface's configure state, a
   toplevel's title and decoration, a decoration's mode asked for, a
   positioner's rules, a popup's parent, rules, configured and applied
   place, its parent's screen position, where its window is, grab and
   dismissed; then its seat: the pointer's surface and place, buttons
   held, the keyboard's surface, keys down, modifiers, the active
   surface, the last press's serial, the popup grabs bottom first; the
   session's line `input queue` says which window holds the desktop's
   popup grab), the statistics,
   each session's
   windows -- every one it holds, children and all, up to 128 and then a
   line for how many more (`statedump: session N window 0x... pid ...
   tid ... class ... text ... rect ... style 0x... ex-style 0x...
   flags ... parent 0x... owner 0x... id 0x...`), with what each hangs
   from and a child's control id:
   a dialog's own store is often blank and its words are in its
   children, so the top-level windows alone say nothing about what a
   program is showing; the extended style is worth reading on a window
   that shows nothing, because WS_EX_LAYERED (0x80000) means its picture
   is the program's own and gala paints it of its own accord never
   (ARCHITECTURE, user32 `window::system_paints`) -- and what each one
   looks like ("Window pictures") and window stations
   (`statedump: session N window stations: WinSta0 ...`; a used
   clipboard: `statedump: session N WinSta0 clipboard: sequence S, open
   by ..., owner ..., F formats [...] (B bytes), L listeners`), its input
   queue (`statedump: session N input queue: K waiting, D dropped
   (full)`), the touch contacts down on its desktop (`statedump:
   session N touch contact C (pointer P, primary) down at (x, y), to
   Window(id)`, and `touch: I contacts ignored past the 10 followed at
   once`) and the last 16 mouse buttons and keys its desktop
   delivered, each with what became of it (`statedump: session N button
   0x201 at (x, y) to window W ... ms ago, taken after M ms`, `key
   0x100 vk 0x47 ...`, `not taken by its program`, `dropped (queue
   full)`: kept whether or not `events=window` is on, so input a
   program ignored shows where it went and whether the program took it,
   in a run whose timing a trace would change), the shared textures a
   Direct3D runtime registered when there are any (`statedump: shared
   gpu resources: 3 registered, 1 with metadata`, ARCHITECTURE
   "Sharing a texture"), then what the run armed
   and what it saw -- the stack captures', the call trace's, the ETW
   session's and the import trace's own summaries, each a line only when
   its option was given (`nt::log_armed_stats`): an arming that produced
   nothing cannot otherwise say whether its filter passed every call
   over or the service was never reached, and those lines were an
   end-of-run step alone, which a run cut short is exactly the kind of
   run never to reach -- then every file `dump=`
   names ("Guest files"), last because it is the longest part, then
   `statedump: end`. A machine too stuck for this still has part 1.

xtask's line says how far the dump got (`did not answer the NMI`: the
machine is wedged or the handler is not installed yet), and for one that
ended, how long it took and how much it printed (`took 1.2s and printed
15 KiB`). A dump xtask gave up on names the rule that ran out: `printed
nothing for 20s of run time` (stuck) or `was still printing after 180s
of run time, the cap on a dump` (longer than a run will wait for).
A dump whose threads part never came blames the boot thread (`the
scheduler or a lock stuck?`) only when it printed nothing: one still
printing when the cap ran out had that thread plainly alive, and the
triage names the file it was in the middle of instead (`no "statedump:
end": the dump was still printing <path> when it ran out of time`),
which is also the reader's sign that the paths named after that one in
`dump=` never printed. It did blame the scheduler on a dump that was
printing, in a run whose own dump reported every lock free -- an
instrument that contradicts itself in the same breath costs a reader
more than silence.
`XTASK_TIMEOUT=<s>` shortens any scenario's timeout to get a hang's dump
quickly. In gala-um, SIGQUIT (xtask sends it at a run's deadline)
prints part 2. Scenario
`statedump_test` (a program that hangs on purpose) holds the kernel's
dump; it does not run in gala-um, which applies no `dump=` (xtask's
`UM_FLAGS`), so what SIGQUIT prints there is held to by no
scenario of its own.

### Window pictures

What a program's window looked like, taken from inside the system with
nothing showing it (`kernel/src/nt/winshot.rs`). The pixels of a
top-level window are its own, in a section it registered
(`GalaWindowSurface`) and keeps whether or not a presenter composes
them, so a picture needs no screen, no compositor and no host shutter
timed to the second. It needs only to be put where the host can read
it, which is what the state dump does:

```text
statedump: session 1 window 0x20000 pixels: 64x32 at 0xffffe8000027a000 (8192 bytes)
xtask: the state dump's 1 window picture(s):
xtask:   session 1's window 0x20000, 64x32 (top left 0x101010, 5 colours): target/debug/test-winshot_test.window1.png
```

The kernel copies each window's client area onto its heap, which is
mapped in every address space, and logs where; xtask reads it out with
the monitor's `memsave` (as it already reads a Test frame, ARCHITECTURE
"Presenters (B3a)") and writes a PNG beside the log, named in the
verdict and kept in `target/failed/` with it. The line says the
picture's top left pixel and how many colours it has, so a log alone
tells a reader the bytes came out the way the program painted them and
that the window drew at all -- one that never did is one colour.

A window with no picture says so in the same place and for which of the
reasons there are: it keeps no pixels of its own (most children paint
into their parent's surface and registered none, and the dump asks after
every window a session holds), its process has gone,
nothing in that process maps the section any more, a size no window
has, no memory, the read stopped at an address (pages freed under the
window), or past what one dump copies (16 MiB over all windows, oldest
first; the budget starts again at each dump).

The trigger is the state dump because that is the one moment the host
can ask for at will -- an NMI on the monitor, which xtask already sends
at a timeout -- so this needs no channel of its own into a guest that
may be wedged, and every run that fails on its limit leaves its
pictures unasked. Nothing is copied until a dump happens.

Scenario `winshot_test`: a program paints a known pattern in a 64x32
window and hangs; the picture must come back with that pattern. The same
program makes a child window that is never shown, carrying text and a
control id of its own, and the dump must have both windows with one of
them top-level: the list is the window registry's, not the screen's. It runs
in gala-um too, where the dump comes on SIGQUIT and there is no screen
at all -- the case a server boot from a USB has.

### Crash reports (programs)

`nt::crashreport`: every user exception keeps a fixed-size note in its
process. When the process ends with that exception's code (unhandled),
`crash report:` lines give the code and its name, the thread, the
personality and session, the address as module+offset (the executable or
an image view) and the function it is in, what was
read/written/executed, the registers and the top eight stack words, each
named by module and function when it points into an image; then the eight words at each general register that points to
readable memory (`[ebx] ...`: the fields of the object a bad pointer was
read from), what any register points at as text or as an image
(`r14 -> "gala table entry"`, `rcx is 0x14000356a (crash.exe+0x356a)`:
four characters at least, ASCII or UTF-16, and a value below the first
64 KiB left alone -- a register holding a pointer to a name is what says
which name a call was about, where its value says nothing), and of the
next 128 stack words those that point into an image (`[esp+0x0dc]
0x77fdf7 (setup.exe+0x37fdf7), in setup.exe+0x37fd00`: the return
addresses of the calls that led there and the function each is in, with
how many of the readable words did and how many named a function --
below).
The note reads the deeper stack a page's part at a time, as every
delivered exception takes one. The report then says what the thread was
doing: `thread 16's last calls, oldest first: NtWriteFile=0x00000000,
NtQueryVirtualMemory=0x00000000 x17, NtClose=0xc0000008,
GalaUnhandledException (no return yet)`, the last 24 system calls the flight
recorder kept for that thread (above), each with the status it ended
with, `(no return yet)` for one that had not, and a run of the same call
and status as one entry with its count. An exception a program raises
itself can carry nothing else at all -- Office's 0xE0000002 names no
parameters -- and then what the thread called last is the only account
of what it gave up on. Scenario `crash_raise` pins it.

**A scanned stack value names the function it is in, not only where it
points.** A return address is a place a program does not come back to:
an instrument cannot be pointed at it, and two calls from the same
function land at different offsets, so a chain read twice is two
different lists of numbers. The function's own entry is neither -- it is
the address `watch=<module>+<offset> watch_kind=exec` takes, and it is
the same number in every run of the same build, which makes a chain
something to compare and to search for. So every scan prints both:
`[rsp+0x0a8] 0x... (Mso20win32client.dll+0x142d2f), in
Mso20win32client.dll+0x142974`.

The function comes from the image's **exception directory** (`.pdata`,
`nt::pe::exception_directory`), the table a 64-bit PE carries so that
unwinding can find the function an address belongs to; a lookup is a
binary search of it (`nt::pe::function_at`) bounded by each entry's own
extent, so a value no entry covers names nothing rather than the
function below it. Reading a data directory is reading the image's
table of contents and not its code: no instruction is decoded
(CLEAN_ROOM). Three things print a scan and all three name the function:
the crash report's `[rsp+...]` lines, the state dump's path above a
system call, and a stack capture's. A line with no `in` is a value the
table does not cover -- a saved pointer, a number that happens to land in
an image, or a module's base -- and a 32-bit image keeps no such table
at all, so a WOW64 report names nothing and says so
(`wow64_crash`, which asserts that it says so).

**A `GalaRecordMissing` among the calls is named, not counted.** It is
gala's user mode recording a row of the ledger, and the name and the
kind are its arguments -- which no flight record carries, a record being
a call's number and its thread. So the account said `GalaRecordMissing`
and a reader learned that something had been recorded and not what: the
five rows in the 126 ms before Word's raise (ROADMAP OF). The call
records the row in the recorder as well now, by a handle for the name
with the kind riding in it, and the account reads
`GalaRecordMissing(xmllite.dll!IXmlReader::SetInput, reached)=0x00000000`.
A run collapses by name as well as by call and status, so rows under
different names are entries of their own and two under one name are one
entry with a count (scenario `crash_gaps`).

**The kind is in the line because the name does not say whether anything
is missing.** Three of `GalaRecordMissing`'s kinds record something that
worked: `looked up` is the census of every run-time lookup, not a failed
one (a failure appends `: not found` to the name and carries the status
as the detail), `reached` is the first arrival at a method, and
`answered` is a call gala answered. An account that printed only the
name read as five gaps where two were lookups that found what they
asked for, and a reading of Word's window taken from it had to be
corrected. The scenario records a `looked up` beside its two gaps for
that reason. Where the ledger has a row
for the gap the name comes from it and costs nothing: the row holds
every gap name already. The handle carries the generation the name
table had when it was taken, because a dump renumbers the table
(`ledger::compact`) -- after one, a handle names nothing rather than
whatever row took its index, a wrong name in a crash report being worse
than none. The ledger's caps are the other half: a bulk report past
them is counted under `?bulk` and loses its name, and 161 absent
registry values and 841 run-time lookups came that way in one Word run.
Those caps bound what a boot's rows cost, which is no answer to whether
a crash report can name the gaps in its own window, so a gap the ledger
would not name keeps its name in a ring of the recorder's own, as long
as an account is (`flight::OWN_NAME`). It reads back by a ticket the
slot carries, so a handle the ring has moved past names nothing either.
A name longer than 72 bytes is printed cut with `..`, the ledger's own
row carrying it whole.

**The account stops at the exception, and what came after it is
counted.** The note takes the calls when the exception is taken
(`crashreport::Note::new`); the report prints what the note took and
adds `and N calls after it, which are the program's own handling of the
exception and not its cause` when the thread made any. Reading the
recorder when the report is written instead gave the handler's calls and
not the crash's: a program's handler runs in between, and a real one is
not quiet -- Office's walks the stack and writes a crash record of its
own under `Software\Microsoft\Office\Common\CrashPersistence`, dozens
of calls, which pushed every call before the fault out of the ring and
left Word's report naming a registry value absent and then written. That
reads as the fault's cause and is the crash's own record (ROADMAP OF).
What mends it is when the calls are read and not how many are kept: more
slots would be a count chosen against one handler -- eleven in a
`crash_raise` run, which is what 24 was sized against -- and no count at
all for another program's. The same bound by time is passed when the
report names a second thread's calls, because that thread runs on while
the dying one is being reported: the thread that queued an APC
(`crash_apc`) is shown the calls it had made by the exception and not the
ones it went on to make. The bound holds for the calls' ends as well,
which are kept in a buffer of their own that holds the latest of them: an
end after the cut belongs to a call after the cut, and keeping it would
crowd out the end of a call before it -- the status the account is for. A
call whose end is not in the records when they are read has none to show,
and the call that reports an exception never does, being the one the note
is taken inside: `GalaUnhandledException (no return yet)` closes a raised
exception's account. Scenario
`crash_chatty`: a fault past a handler that makes forty calls, whose
report must still name the close of a value that is not a handle and the
write before it. A note ntdll makes of an exception no handler took is
taken when ntdll reports it, after the dispatch, so for a raised
exception the dispatch's own calls are in the account either way, and
the call the exception is reported by is
itself the one the note is taken inside: `GalaUnhandledException (no
return yet)` is the last entry of such an account, not a call that hung.
`crash_apc`'s victim shows what the cut buys even there -- the alertable
wait it was in is back in its account, as the last thing that fits past
the dispatch's 21 lookups.

An access violation's next question is what was at the address, and
neither the registers nor the program can answer it. The report reads
the process's own map for it (`nt::vad::Vad::query`, taken with
`try_lock` so that writing a crash report can never wait on a lock) and
says which of four the address is:

```
crash report:   at 0x14000204c (crash.exe+0x204c), writing address 0x11000
crash report:   0x11000 is committed in private memory, and allows reading (0x1000 bytes of it from this page); reserved at 0x10000 for reading and writing
crash report:   nothing is mapped at 0x0: free for 0x100000 bytes from this page onwards, with nothing mapped below it
```

A write to a page committed for writing is a bug in whatever computed
the address; one to a page committed for reading is memory whose
protection someone else changed; one to a reserved page is memory the
program believes it committed; and a free address is a pointer that was
never memory. They want different questions asked next, and the
registers look the same in all four. The line names the kind of memory
(private, a mapped section, an image -- with the image's name), says
when the page is a guard page, gives the extent of the run the address
is in and the base the allocation was reserved at with the protection
it was reserved for.

For an address nothing is mapped at there is one question more, and the
map answers that too (`vad::nearest_below`): the free run is reported
from the faulting page onwards, because that is where `query` starts it
-- Windows' VirtualQuery answers a free address the same way -- so the
line names the nearest mapping *below* the address and how far below it
ends. A gap that starts 0x40 past the end of a live mapping is an
overrun; one far from anything is an address that was never a pointer.
Scenarios `crash` (nothing mapped, and nothing below it) and
`crash_region` (committed for reading only, inside a larger
reservation).

An address far from anything is where the register dump used to be the
only thing left, and the report now reads the arithmetic for itself
(`Readings`). A wild read is most often a table at an index that came
back wrong -- a failed lookup's -1, a count read as unsigned, an index
past the end -- and such an address is a mapped base plus a register
times the size of an entry. So every general register is tried against
every scale x86-64 can encode (1, 2, 4 and 8), and each base that turns
out to be committed is printed with the register that held the index:

```
crash report:   nothing is mapped at 0x40000fffc: free for 0x... bytes from this page onwards, ...
crash report:   0x40000fffc read as an index: 0x10000 + rax * 4 (0xffffffff) -- the base is mapped and the address is not
crash report:   0x10000 (rax * 4) holds 0x11111111, 0x22222222, 0x33333333, 0x00010800
crash report:     entry 3 (0x10800) -> "gala table entry"
```

That names the table the read reached past, which the address alone
never does, and it is the one thing a fault of this shape has to say:
what is left to find is then the answer that produced the index, not the
instruction that used it. Several readings of one address are usual and
the line calls none of them the answer -- an index of 0xffffffff by 4
and one of 0x7fffffff by 8 reach addresses four bytes apart -- so up to
four are printed, registers in their own order and scales smallest
first, which makes the line the same run to run. Each base is then printed with
what it holds -- four entries wide in that reading's own entry size, and
the entry before the first, where a table often keeps its length. The
address of a base names nothing, it being a heap block at a different
address every run, so the contents are what identify the table:
pointers into an image are a dispatch table, small numbers a table of
counts or ids, zeroes a table nothing has filled in yet, and `??` an
entry whose page is not there (a crash report may not wait for a page,
so it does not ask for one). An entry that could be a pointer is then
followed: text behind it is printed as the report prints text anywhere
(ASCII or UTF-16, four characters at least) and an entry inside an image
is named by its module and offset, which is what turns "a table of
pointers" into a table of something in particular. A value below the
first 64 KiB is left alone, being a count or a small index with nothing
mapped there to read. A register has to reach
at least 0x10000 to count: below that its value is a field's offset or a
short run, and reading every one of those as an index would bury the one
that means something. Scenario `crash_lookup`, whose program makes the
read in assembly on purpose, so the base and the index are in registers
of their own as they are in a compiled scaled-index read; left to the
compiler the whole address folds into one register and the fault has
nothing to say. Word's own death is this shape (ROADMAP OF), and was
read this way by hand before the report could do it.

A gap has a history too, and the map keeps the part of it that answers
the question (`vad::Gone`, ARCHITECTURE "Virtual memory of processes"):
the last 32 ranges the process unmapped. A fault at an address nothing
is mapped at -- or at a page the program believes it committed -- reads
it, and the line it adds is the difference between memory that went away
and an address that was never memory:

```
crash report:   0x10000..0x20000 was released 9 ms before this report, by 0x140003758 (crash.exe+0x3758)
crash report:   nothing this process unmapped covers 0x0, and every unmapping it made is on record
```

The address is where the system call returned to, so for a program that
frees through kernel32 it names KERNELBASE and not the DLL that asked:
the range, the time and that the call was the program's own are what the
record is for, and the DLL behind such a call takes a stack capture on
the free ("Stack captures" below). The kernel's own unmappings say so
instead ("by the kernel itself"), a view of an image says that a module
left, and when the ring has rolled over the line says so rather than let
silence read as "never mapped". Scenario `crash_freed`.

ntdll reports an exception no handler took before it calls the
top-level filter (GalaUnhandledException, its record and context), so a
filter that ends the process with its own status (Chromium's Crashpad:
0xffff7002 when its handler fails) still leaves the report, headed
"ended with status S after an unhandled exception C"; a filter that
continues execution withdraws it, and the withdrawal is said out loud as
it happens:

```
exception continued: crash.exe (pid 4) thread 8: its top-level filter continued past an unhandled 0xc0000005 (access violation: writing address 0x20000) at 0x140001c5c (crash.exe+0x1c5c)
```

That line, and a ledger row beside it (`GalaUnhandledException`, "an
exception the top-level filter continued past", so a long run's gaps
carry it too), are the whole record of such an exception. Nothing else
in the run would hold it: no crash report is ever written, and the
ledger row ntdll writes is on its death path, so a program that carries
on past an exception nobody handled used to leave nothing at all behind
-- which is what Office's shared code does.

A report the kernel could not read is said out loud as well, because
ntdll's dispatcher does not look at the status it gets back and would
carry on as if the note had been kept:

```
exception report unread: crash.exe (pid 4) thread 12: the record of ntdll's report (record 0x3ff98, context 0x3fbe0) could not be read, so no note is kept and no crash report will describe this exception
```

with a ledger row beside it. **An EXCEPTION_RECORD is only as long as the
parameters it carries**, so it is read a word at a time and never as a
block of its full size: a record that lands at the top of a thread's
stack has fewer bytes above it than that, and ARM64 read the whole of it,
failed and kept no note -- so an exception that went on to end the
process was described by nothing at all. The CONTEXT beside it is one
size and is read whole.

**A thread keeps its own notes**, made the first time it takes an
exception (a note is large and most threads never take one), so two
threads' exceptions do not write over one another. The crash report is
written from the notes of the thread whose exception ends the process --
the thread that set its exit status -- which `process::terminate` moves
into the process there and then (`nt::crashreport::promote`): the last
moment a note can be had from its thread, because the report itself is
written once the process's last thread has exited and no thread is left
to ask. A withdrawal reaches only the withdrawing thread's own note.

Another thread's unhandled exception, still on its way to ending the
process, stays where it is and gets a line of its own, with what its
parameters describe and where it happened:

```
exception note: crash.exe (pid 4) thread 12 took an unhandled 0xc06d007e (delay-loaded DLL not found: gala_missing.dll ordinal 4660) at 0x1400015a4 (crash.exe+0x15a4) too, and the crash report is not written from it: the process ends with 0xc06d007f (delay-loaded function not found), which thread 8 took
exception note:   thread 12 came through 2 frames, the walk stopping at no return address: the stack's end
exception note:     frame 0: 0x1400015a4 (crash.exe+0x15a4), in crash.exe+0x1500
exception note:     frame 1: 0x140001626 (crash.exe+0x1626), in crash.exe+0x15d0
```

so an exception that happened and ended nothing is still named
somewhere, by the name it would carry in a crash report. **The frames
come with it**: ntdll walked them when it looked for a handler, and the
note has held them all along, so printing them costs nothing and the
line alone would be worth little -- an address inside a third party's
DLL names nothing by itself, and the call path into it is what says
whose call reached it. Each frame names the function it is in as well,
as a crash report's do and for the same reason: a path through a third
party's DLL is then also a list of addresses an instruction breakpoint
can be put on. Word's start-up is the case that asks for it: the
fault that ends it is inside the Vulkan driver, in a thread whose note
no report is written from (ROADMAP OF). The clause
after the code is one piece of text (`About`) shared by the three lines
that describe an exception outside a report -- this one, the withdrawal
above and the warning that a thread had no room for notes of its own:
the verb and address of an access violation, the type a C++ throw
carried, the DLL and the function or ordinal a delay load wanted. What
the parameters mean is decoded in one place for both ABIs
(`nt::crashreport::decode_params`), so a note made on ARM64 says as
much as one made on x64. A line that gives the code and its name and
nothing else is not enough: two of Word's threads die of 0xc06d007f on
the way to its window (ROADMAP OF) and one report is written, so the
other thread's line would otherwise leave a reader looking for nothing
in particular. The kernel's fault notes are not named that way: one is kept
for every fault, including the faults a handler goes on to take, so a
fault note left behind says nothing by itself.

The process's own slots remain, for a note no thread can keep: the
kernel's own context, and a thread whose notes could not be allocated --
which says so (`there was no room for the thread's notes`), because one
slot serves every thread of the process and the next exception there
does write over this one. That is also the only case left where a
withdrawal can meet a note which is not its own, and it leaves it, for
the crash report. Scenarios `crash`, `crash_dispatched`,
`crash_filtered`, `crash_continued`, `crash_continued_other`,
`crash_unhandled_both`, `crash_delay` (two threads, a delay-loaded
function and a delay-loaded DLL), `crash_region` (what is at the
faulting address) and `crash_freed` (memory the program released), the
first seven each with an ARM64 twin. An exception in 32-bit code (a
WOW64 process, CS 0x23) says `32-bit x86 (WOW64)` after the
personality and shows eax..esp, eip and the stack's 4-byte words
(`[esp+0x..]`); scenario `wow64_crash`
(no 32-bit ntdll: the kernel ends the process) and `wow64_seh_crash`
(the 32-bit ntdll's dispatcher found no handler: wow64.dll passes its
record and the 32-bit registers on through GalaUnhandledException, and
the ledger has `ntdll.dll!unhandled exception` as for 64-bit code).
An exception in wow64.dll's own 64-bit code other than a fault on a
caller's invalid 32-bit pointer (which fails that call with
STATUS_ACCESS_VIOLATION) is a bug there: its dispatcher reports it
through GalaUnhandledException, so the report shows the 64-bit registers
at `wow64.dll+0x...`.

What GalaUnhandledException's record says beyond the code, read while
the process still runs (scenario `cxx_throw`, and ODT's setup.exe in
`office_install`):

- `record flags` when not 0 (noncontinuable; EXCEPTION_STACK_INVALID:
  the search met a registration off the stack).
- `no handler took it: N frames unwound, K handlers asked`, ntdll's own
  account of the search (`Walk` in `user/testntdll`): the frames it
  unwound and those whose unwind data named a language handler, which
  was asked and passed the exception on. 0 asked over many frames is not
  "the code had no handler": it is also what failing to find the unwind
  data looks like, so frames no function entry was found for (unwound by
  the return address on the stack, as Windows does) are named too --
  `N frames unwound (M of them with no unwind data found), K handlers
  asked`. In 32-bit code every registration names a handler, so the two
  counts are equal. Scenario `crash_raise`.
- Then the chain itself, for 64-bit code: `the walk stopped at <why>`
  (the stack's end -- no return address or the stack's base -- or where
  it could go no further: a frame off the stack, no unwind data) and
  `frame <i>: <address> (<module>+<offset>), in <module>+<offset>` for
  the first 12, innermost first, each saying whether no unwind data was
  found for it and whether its handler was asked and passed the
  exception on. This is ntdll's own unwind, not the report's guess from
  stack values, so it tells a derailed walk (a frame whose "return
  address" is a stack address) from a sound one, and names the image
  whose unwind data was missed.

  The clause after the comma is the function the frame is **in**, which
  is not the same address as the frame itself and is the more useful of
  the two: the frame's own address is where the call would have returned
  to, and a walk that is on its way to ending the process never returns
  there, so no breakpoint on it would ever be reached. The function's
  entry is reached -- once per call -- which makes every frame of a
  report an address `watch=<module>+<offset> watch_kind=exec` can be
  pointed at to read the registers an ancestor frame passed down. It is
  the lower bound of the `.pdata` entry the frame's pc fell in, which is
  the function's entry wherever its code is in one piece; for a function
  split across code ranges it is the entry of the range, and for a frame
  whose unwind data was not found there is no clause at all. Word's 0xe0000002 reads
  as 12 frames to the stack's end with four of WWLIB's own handlers
  asked and declining, which is what moved ROADMAP OF's blocker from
  "our unwinder" to "what MSO decided to raise".
- `vectored handlers: none registered; a top-level filter is set (asked
  after this report)`, or `vectored handlers: 2 asked before the frames, 1 after, none taking
  it; a top-level filter is set (asked after this report)`: the handlers
  outside the frames. A program that registered none leaves the same
  frames behind as one whose handlers all declined, and which of the two
  it is decides where to look -- whether to read the frames' own code or
  to look for a handler somewhere else entirely. The filter is asked
  only after this report is written, so the line says there is one, not
  what it did. Every process but a native one has one, kernel32's
  UnhandledExceptionFilter (ntdll's startup loads kernel32, as Windows'
  does: ARCHITECTURE "The module graph"), whether or not the program set
  a filter of its own behind it with SetUnhandledExceptionFilter, which
  the line does not tell apart; `no top-level filter is set` is a native
  process's. Scenarios `crash_raise` (nothing registered by the program)
  and `crash_vectored` (two vectored handlers, a continue handler, each
  passing it on).
- The exception's parameters, when nothing below explains them (an
  access violation, a delay load and a C++ throw have lines of their
  own saying what theirs mean): `3 parameters: 0x8007000e, 0x140001060
  (crash.exe+0x1060), 0xfeedface`, each with the image it points into,
  the count the record claimed and at most 15 shown. A raise of a code
  no runtime knows -- what Office's shared code does with 0xe0000002
  (ROADMAP OF) -- carries nothing else at all. Scenario `crash_raise`.
- In 32-bit code, `32-bit SEH registrations, newest first`: the frame
  and handler (module+offset) of each registration on the TEB32's
  ExceptionList as the dispatcher offered it to them, up to 12, and
  whether the list's end was reached. A head that is not a readable frame
  (NULL) is shown as `32-bit SEH list head`. A frame listed again and again is
  a list that loops (a registration linked above itself).
- An MSVC C++ throw (0xe06d7363 with the C++ runtime's magic): `C++
  throw of <type> (<decorated name>), N catchable types`, `catchable
  as` each base a catch could take it as (from the throw's ThrowInfo,
  CatchableTypeArray and TypeDescriptors: pointers on x86, offsets from
  the image base in the fourth parameter on x64; the layouts Wine's
  msvcrt cppexcept.h describes), `what(): "..."` when a base is
  std::exception holding its text (else "the type keeps its own"), and
  the thrown object's address, size and first words, with the text any
  word points to (ASCII or UTF-16): an exception type with its own
  message field shows it there (`word 3 (0x...) -> "Cannot open
  Registry Key"`).
- A GCC C++ throw (0x20474343, the code mingw-w64's libgcc raises in
  `_Unwind_RaiseException`, carrying the `_Unwind_Exception` as its one
  parameter; what DXVK's DLLs throw): `C++ throw of dxvk::DxvkError
  (N4dxvk9DxvkErrorE), by GCC's runtime`, then the thrown object's first
  words and the text any of them points at. The Itanium ABI's exception
  says neither the types a catch could take it as nor how big the object
  is, so neither is shown and a fixed few words of the object are read.
  The type's name is the `__type_name` of the `std::type_info` that the
  `__cxa_exception`'s `exceptionType` points at, and which word in front
  of the header that is depends on the GCC the throwing module was built
  with, so the nearest word in front of it that points at a type_info
  whose name is a well-formed Itanium mangled name is taken as it:
  evidence read out of the process, as a stack capture's frames are, and
  not a layout this claims to know. The mangled name is shown
  undecorated beside itself (`N4dxvk9DxvkErrorE` ->
  `dxvk::DxvkError`), nested and `St`-prefixed names included, and a
  name that is not one is left as it is.
- A delay-load failure (0xc06d007e, 0xc06d007f: the delay-load
  helper's DLL or function not found): `delay load of DLL!function` (or
  `ordinal N`), from the DelayLoadInfo its first parameter points to.
- The user APC the thread was last given, when it was given one: its
  routine, who queued it, where from, and that thread's last calls as
  well. An exception raised in an APC is the queueing thread's decision
  and not the dying thread's, which the lines above cannot show ("Who
  queued a user APC" below). Scenario `crash_apc`.

### Handled exceptions

An exception a program's own handler takes ends nothing: the dispatcher
resumes the thread, so there is no fault in the kernel's exception path,
no note, no crash report and no gap -- and a program that throws and
catches in a loop looks exactly like a thread quietly at work. That is
how DXVK's `d3d11.dll` spends a Word startup, throwing for the shared
Direct3D 11 resource it cannot give, catching at its landing pad and
throwing again (ROADMAP OF): hundreds of millions of exceptions, with
nothing anywhere naming one of them.

The account is ntdll's, because every exception a handler takes passes
one of ntdll's two resumes (`user/testntdll/src/handled.rs`): a handler
either continues the thread where the exception happened
(`dispatch_exception`'s NtContinue) or unwinds it to itself
(RtlUnwindEx's). The second is the one a C++ catch arrives by -- the
personality routine calls RtlUnwindEx from inside the handler and never
returns to the dispatcher -- so an account of the first alone saw
nothing of DXVK's loop at all. It keeps 64 distinct (exception code,
raise address) pairs with a count each, and calls
`GalaHandledException` for the first exception of a pair and then each
time that pair's count reaches the next power of ten -- a loop of
millions costs a handful of system calls, and is named by the order of
magnitude it reached. The kernel decodes what was thrown and writes the
lines (`nt::crashreport::handled`): there a read of the thrown object
that goes wrong is a refused read, where in ntdll it would risk a nested
fault inside the dispatcher, and the module an address belongs to is the
kernel's to resolve. What a run says:

- The first of a pair: `handled exception: <program> raised 0x20474343
  (GCC C++ exception) at 0x... (d3d11.dll+0x5f545e), handled and resumed
  at 0x... (d3d11.dll+0x4e41e)` -- the resume address is the landing pad
  or `__except` block that took it, which says which handler did.
- Then what was thrown, in the crash report's own words ("Crash reports"
  above): a GCC throw's type and object, an MSVC throw's catchable types
  and `what()`.
- A later report of the same pair, which is its count and nothing else:
  `handled exception: <program> has raised 0xe0a1a000 at 0x... 10
  times`.
- An exception a catch of MSVC's runtime takes is named by the
  consolidation its unwind carries, `0x80000029 (unwind consolidation)`,
  raised at no address of the program's: the record RtlUnwindEx is given
  there is one the handler makes to run the catch block with, and what
  was thrown is in the record it keeps as its second parameter, which
  nothing here reads yet (ROADMAP OF). A GCC catch unwinds with the
  throw's own record, so DXVK's exceptions are named as themselves.
- A ledger row per report, `handled` (above), named by the place the
  exception is raised at: what a program handles in a loop is then
  ranked with every other gap of the run. Its `hits` counts reports and
  not exceptions, so the exact count is in the log line.

Scenarios: `exception_test`, whose vectored handler continues past a
breakpoint, two access violations, a division by zero and an illegal
instruction, and which then builds a GCC C++ throw in a page of its own
and raises it, so that the type read out of the Itanium-mangled name is
a type the test names (`gala::ThrownOne`); `seh_test`, which reaches the
thread again by both resumes -- one exception continued where it was
raised, two unwound to the handler that took them, and one of those a
consolidation; `wow64_seh_test` for the same through the 32-bit
RtlUnwind; `statedump_test`, whose fifth thread raises 17 of one
exception from one place, reported at its first and at its tenth.

### Suspensions (who stopped a thread)

A suspended thread is in no wait, holds no handle and is queued for
nothing: it simply does not run. Its suspend count was all a dump
showed, and a count says nothing about the cause -- which is what Word's
parked main thread showed for a whole 900 s run (ROADMAP OF). Every
raise and every drop of the count now keeps a mark on the thread and
logs a line (`kernel/src/nt/thread.rs`):

```
suspend: pid 4 tid 12 (suspend_test.exe) suspended by pid 4 tid 8, called from 0x1400010e1 (suspend_test.exe+0x10e1): count 1
suspend: pid 4 tid 12 (suspend_test.exe) resumed by pid 4 tid 8, called from 0x140001281 (suspend_test.exe+0x1281): count 0
suspend: no suspension on handle 0x14 for pid 4 tid 8: 0xc0000024
```

- Who asked is the calling thread, with the return address above its
  system-call stub and the image that address is in -- the same address a
  thread dump names a wait's caller by -- so the line names the DLL that
  stopped the thread, not only the program. `the kernel` is gala's own
  code (a service's first thread, a Linux fork's child).
- `created suspended by` is CREATE_SUSPENDED, a thread that has never
  run. `resumed while not suspended by` is a resume that found a count of
  0 and changed nothing: a program that has lost count of its own
  suspensions, or whose suspension gala refused.
- **A thread's own creation is counted, not printed.** Every
  CreateThread starts its thread suspended and resumes it once the
  handle is the caller's, so that pair is all a log of suspensions would
  hold: OfficeClickToRun spent the whole budget below on 25 threads of
  its own before Word had started. The pair is still counted (the dump's
  tally says how many) and still kept as the thread's mark, so a thread
  created suspended and **never** resumed has its cause in every dump;
  `thread create` is where a thread being made is said.
- A refusal is recorded with the status the caller is answered with:
  `suspend: pid P tid T (x.exe): no suspension for pid Q tid U:
  0xc000004b`, or `suspend: no suspension on handle 0x1234 for pid Q tid
  U: 0xc0000008` when the handle named no thread of this process.
  kernel32's SuspendThread turns every failure into `(DWORD)-1` and a
  program may take that as fatal with nothing of its own left behind, so
  the record is the only place the reason is kept.
- The first 64 lines of a boot are printed and the rest counted: a
  debugger stepping or a profiler sampling suspends in a loop and must
  not bury the log. The line that says the budget is spent is printed
  once, and each thread's own mark is kept whatever the budget.

Every thread dump -- the one-minute hang report, the state dump,
`statedump: threads` -- counts the boot's suspensions, resumes and
refusals, and prints that mark beside a thread that is suspended or
parked, with the rip it is parked at:

```
thread: 12 suspensions, resumes and refusals so far, 4 of them a thread's own creation (not printed)
thread: pid 4 tid 12 (sched Some(ThreadId(6))) start 0x1400015a0 suspend 1 exited false in a system call false session 1 personality nt (suspend_test.exe)
thread:   suspended by pid 4 tid 8, called from 0x14000153c (suspend_test.exe+0x153c) at 2136 ms; count 1 (3 suspensions so far)
thread:   parked at rip 0x1400015aa (suspend_test.exe+0x15aa) rsp 0x2ffd8
```

A thread parked with a suspend count of 0 is a resume that was lost. A
thread suspended across a kernel handover carries its count but not its
mark and says so (`stopped with no record of who asked`). Only the
caller's own process can place the address a mark kept, so a suspension
from another process shows the address alone.

The events `thread suspend` and `thread resume` (`events=thread`) carry
`pid`, `tid`, `by_pid`, `by_tid`, `from`, `count` and `why`; a refusal is
`thread suspend refused` with `handle`, `what` and `status`.

Scenario `suspend_test`.

### Who queued a user APC (an exception another thread decided)

An APC is how one thread makes another run code, so an exception raised
in one is the queueing thread's decision and not the dying thread's:
**Office's shared code ends a thread this way.** It suspends the victim
from `Mso30win32client.dll+0x8e4a70`, queues a user APC whose routine is
`Mso30win32client.dll+0x8e4ac0` and raises 0xe0000002 in the victim's
context, and resumes it (ROADMAP OF). The routine's address comes from
the record below and not from the unwind, which is the point: the
unwind's frame above the raise is `+0x8e4aac`, *before* the routine's
own entry, so the two are different functions and reading the routine
off the stack would have named the wrong one. The victim's own stack and
last calls describe the wait it was in instead, which is what 24 frames
of Word's crash report were.

So every queued APC carries who queued it, and the thread keeps the last
one it was given after that APC has left the queue. A crash report is
written when the process's **last** thread has exited, so no thread is
there to ask by then: the exception's note takes that mark as the
exception is recorded, while the thread is still the current one, and
carries it to the report with everything else. The report names both
(`kernel/src/nt/crashreport.rs`):

```
crash report:   it was last given a user APC: routine 0x140001000 (crash.exe+0x1000), queued by pid 4 tid 8, called from 0x140001424 (crash.exe+0x1424) at 1218 ms
crash report:   thread 8's last calls, oldest first: ..., NtWriteFile=0x00000000, NtClose=0xc0000008, NtQueueApcThread=0x00000000, NtWaitForSingleObject=0xc000004b
```

- Who queued it is the thread that made the call, with the return
  address above its system-call stub and the image that address is in --
  the same address a suspension's mark names its caller by -- and the
  uptime of the call.
- The routine is to be read against the frames of the unwind above it:
  when the exception was raised inside that APC, one of those frames is
  the routine. A thread that ran an APC earlier and died of something
  else has the line too, which is why it says `last given`.
- `the kernel` is gala's own code: an I/O completion routine, a timer's
  APC. `queued before a handover` is an APC carried across a kernel
  upgrade, whose queuer is not carried.
- An APC to a thread of another process is refused, so the queuer's
  address is always placed by this process's own images.
- The address is the one the system call returns to, so a program that
  queues through a wrapper is named by the wrapper. Word's report reads
  `called from 0x3ff7fff8b67b (kernel32.dll+0x4b67b)` -- gala's own
  `QueueUserAPC` -- and the code that decided is a frame further up.
  Where the wrapper is the answer the record gives, the whole stack of
  that call is the next question, and `stack_at=NtQueueApcThreadEx2`
  with `stack_from=` on the deciding module ("Stack captures" below) is
  what asks it.
- The queueing thread's last calls come from the flight recorder, by
  tid, exactly as the dying thread's do; a thread whose calls have
  fallen out of the ring has no line.
- The dying thread's own last calls barely reach past the dispatch:
  raising the exception the APC carried looks up unwind data frame by
  frame, 21 calls of `crash_apc`'s 24, and the alertable wait the thread
  was in is the last thing that fits (it fits at all only because the
  account stops at the exception). They say what it was doing and not who
  raised it. The queueing thread's ring holds no dispatch, so its calls
  are the ones that explain the death.

Scenario `crash_apc`: a worker waits alertably, the main thread closes a
handle that is not one and queues an APC that raises a code nothing
handles, and the report must name the main thread, where it queued from,
and that failing close among its last calls.

Word's own death reads (`office_word`, ROADMAP OF):

```
crash report:   it was last given a user APC: routine 0x3ff7f8734ac0 (Mso30win32client.dll+0x8e4ac0), queued by pid 12 tid 272, called from 0x3ff7fff8b67b (kernel32.dll+0x4b67b) at 40599 ms
crash report:   thread 272's last calls, oldest first: NtProtectVirtualMemory=0x00000000, NtQueueApcThreadEx2=0x00000000, NtResumeThread=0x00000000, NtSetInformationThread=0xc0000022, NtWaitForSingleObject=0x00000000, NtQueryInformationProcess=0x00000000, NtDelayExecution=0x00000000
```

-- the queue and the resume of the fail-fast, in that order, and a
refused `NtSetInformationThread` after them that nothing else in the run
records.

### Stack captures (`stack_at=`, `stack_from=`, `stack_match=`, `stack_words=`)

`stack_at=<service>[:<n>]` logs the calling thread's user stack the first
`n` times a process reaches that system call (`n` default 4, at most
512). Two filters choose which of its calls those are:
`stack_from=<module>` keeps the calls a module of that name is on the
stack of (who made the call), and `stack_match=<text>` the calls one of
whose arguments points at text containing it (what the call is about).
`stack_words=<n>` says how far up the stack to read (default 128 words,
a kilobyte, 512 at `stack_at=etw`, at most 512;
`kernel/src/nt/stack_at.rs`, scenarios
`stack_at_test`, `stack_at_from_test`, `stack_at_match_test`,
`stack_at_match_line_test`, `stack_at_words_test` and
`stack_at_event_test`). The service named may also be `etw`, which is
no system call but a line the program logged (below). It answers what the other
facilities leave open: the event stream says which calls a program made
and the ledger what gala did not have, and neither says who made the
call. A program that stops inside a DLL gala has no source for
leaves nothing else to go on -- Word's `wwlib.dll` deciding to print
"Word was unable to start" is the case it was built for.

A capture is a header line, the arguments the call was made with, the
text any of them points at, and a line per stack word that points into a
loaded image:

```
stack: NtWriteFile from stack_at_test.exe (pid 4, tid 8), capture 1 of 2, at 0x180001d4a (ntdll.dll+0x1d4a)
stack:   arguments 0-7: 0x8, 0x0, 0x0, 0x0, 0x1ffa60, 0x14000204a, 0x18, 0x0
stack:   argument 5 reads as "stack_at_test: k32 one"
stack:   [rsp+0x000] 0x3ff7fff6746a (kernel32.dll+0x746a), in kernel32.dll+0x7390
stack:   [rsp+0x020] 0x1400014e2 (stack_at_test.exe+0x14e2), in stack_at_test.exe+0x14b0
stack:   [rsp+0x030] 0x14000204a (stack_at_test.exe+0x204a)
stack:   (8 of the 128 stack words read from 0x1ffa08 point into an image)
```

- **The arguments say what the call was about.** A stack names who
  called, and on a service that is called about different things that is
  only half the answer: twenty-four captures at `GalaRecordMissing` from
  Word's `Mso20win32client.dll` named the caller every time and never
  which gap each was recording. So a capture prints the first eight
  arguments -- four in registers and four off the user stack, far enough
  to reach the one that carries the subject: `NtWriteFile`'s buffer is
  its sixth -- and then any of them that points at four or more
  printable characters a second time, as text (`crashreport::read_text`,
  ASCII or UTF-16, at most 256 characters). That is a service's own name
  for what it was asked about: the name a gap was recorded under, the
  bytes a write was about to write, the path an open failed on. A run of
  text reaches to the first byte that is not one, and a tab is one: the
  records a program logs separate their fields with a tab and the field
  in question is behind them -- Word's own log puts the message it gives
  up with 91 characters in, behind four -- so a run that ended at the
  first tab would be a record's timestamp and never what it says. A line
  break is not text, so a run is one line; 256 characters is the length
  of such a record rather than of a name; and the quote renders each tab
  it holds as `\t`, which keeps a capture on one line of the log and
  still shows where the record's fields end. Past a
  service's own arguments the values are whatever its caller left in
  those registers and stack slots, which is why a short run of
  characters is not quoted at all and a line here is evidence rather
  than proof, like the scanned stack words below it. It costs no option:
  arming a capture arms this.
- **`stack_from=<text>` chooses the stack, not the number.** "The first
  `n`" is the wrong shape of trigger on its own: a service another
  thread reaches in a loop spends the count before the call in question.
  Word's own write of "Word was unable to start" is behind DXVK's log
  writes through the same `NtWriteFile`, and no count gets to it --
  raising the number only moves the flood. With `stack_from=wwlib` a
  call is captured only when a module whose name contains `wwlib` is on
  its stack (or is where it was made), and the others are passed over
  without spending a capture. The text is part of a module's name, in
  either case; without `stack_at=` there is nothing to filter and the
  option says so.
- **`stack_match=<text>` chooses what the call is about.** A module
  filter cannot separate the calls one module makes about everything.
  Every gap a Word startup records reaches `GalaRecordMissing` through
  the same two modules, so `stack_from=` keeps all of them and the one
  gap in question -- one call of the hundreds, 38 seconds into the boot
  -- sits behind a count no number reaches. What tells those calls
  apart is the argument the capture already quotes: the service's own
  name for the thing it was asked about. `stack_at=GalaRecordMissing
  stack_match=empty%20path` captures the call that recorded that gap and
  passes the rest over, which makes every row of the ledger a trigger.
  The text is matched against the same runs a capture quotes (at most
  256 characters of any of the first eight arguments, ASCII or UTF-16,
  either case), so what the filter chose by is what the capture then
  shows. A name the caller passes is a literal in its binary, and one
  module's literals sit next to each other, so a run that starts at a
  shorter name reads on into the names behind it and the filter takes a
  call that is not about the text asked for: a capture armed on one of
  the layer's descriptor rows spent four of its five slots on a
  neighbouring row's call. What tells those apart is the length the
  caller passed beside the pointer, which the capture quotes as argument
  1; read it before believing a capture is the call wanted, and ask for
  enough captures that the call in question still gets a slot. Which also bounds what it can reach: a run is one line and at
  most 256 characters of it, so a program that writes its log a block of
  lines at a time can be matched on the first line of each block and on
  nothing behind it. An `office_word` capture armed on the six lines
  Word's name service fails on took none of them, and what tells a
  filter that matched nothing from a service never reached is the line
  below that says what the trigger did. Because a run holds a record's tabs, the field a program logs
  its message in is a trigger as it stands, which is what the facility
  is for: `stack_at=NtWriteFile stack_match=FGimmeFileFull` reaches the
  write of that line of Word's own log and no other write
  (`stack_at_match_line_test` arms the same thing on a line of this
  shape that `stack_at_test` writes). `%XX` escapes are decoded, because a command-line value cannot
  carry a space and the names wanted have them: `stack_match=empty%20path`,
  `%22` for a quote, `%25` for a `%`. The two filters compose -- both
  must want a call -- and either without `stack_at=` has nothing to
  filter and says so.
- **`stack_at=etw` triggers on a line the program logged.** A wall a
  program decides on inside its own code may reach no system call that
  is about it: Click-to-Run's resource loader fails Word from a
  precondition already false in the process, and the write of the line
  it says so on hands the kernel a buffer whose text is not that line,
  so `stack_match=` passed all 838 of that startup's log writes over.
  What the program does say in words is the line itself, and a line
  reaches the kernel as a trace event on the very thread that logged it
  -- gala's advapi32 hands each record over inline, before `EventWrite`
  returns -- so the stack is the path of whatever wrote the line.
  `stack_at=etw:4 stack_match=FGimmeFileFull` is "whose call path wrote
  that", with the phrase read out of the program's own log rather than
  guessed -- and that is the path to the thing narrated only where a
  program logs where it works. A library that collects its lines breaks
  it: MSO's telemetry liblets batch records and flush them, sometimes
  from another thread, so the capture armed on Word's `FGimmeFileFull`
  named the flusher and not the resolver that failed
  (`Mso20win32client.dll` reaching `KERNEL32!IsValidCodePage` and
  `MultiByteToWideChar`, the message in the event's `text["2"]`). Where
  a stack names a flusher rather than a caller, `imports=` on the module
  in question is what names who called it. Three things differ from a
  capture at a call: `stack_match=` searches the event's bytes rather
  than its arguments, at either width (a byte a character or UTF-16,
  from any offset, because where a manifest provider's values keep their
  text is written in a manifest outside the program); the scan starts at
  512 words rather than 128, because advapi32 copies the whole record
  onto the frame in between, and `stack_words=` still overrides it; and
  the lines in reach are the ones a trace session carries, so `etw=` is
  wanted as well -- armed without one the trigger can see nothing, and
  the end of the run says so rather than leaving a silent run to be read
  as "nobody logged it". The stream's own line budget does not bound the
  trigger: a program is told its session is over once the budget is
  spent, so while a capture is armed the kernel keeps answering the
  writes, and the budget bounds the log rather than what it is read for.
- **`stack_words=<n>` reaches past the service's own frame.** The
  default 128 words are several frames of a Windows DLL, but a service
  that keeps a large frame of its own buries the caller below them:
  user32's `MessageBoxW` holds about a kilobyte of locals, which puts
  the program's frames at about 148 words, past the default, so the
  capture stops in the DLL that called it. `stack_words=400` reads
  further up, to at most 512 words (4 KiB of a 64 KiB kernel stack).
  A number out of that range is refused rather than cut to it, and
  without `stack_at=` there is nothing to read and the option says so.
- **Scanned, not unwound.** Every word of the stack that falls inside a
  loaded image is named `<module>+<offset>`, dead values from earlier
  frames with it, so a line is evidence rather than proof. `stack_from=`
  matches that same scan, so a module left in a dead word passes the
  filter as readily as one in a live frame: `stack_from=wwlib` on Word's
  writes captured calls `wwlib.dll` was not in, and the caller chain had
  to be read from the frames themselves. The module must be *in* the
  call, and whether it is is what the capture shows, not what the filter
  promises. The real
  unwinder needs the unwind data and runs in user mode (gala's ntdll
  fills `crashreport::Walk` while it dispatches an exception; the kernel
  only reads it). At a system call the kernel has the stack and the
  loaded images, and the scan is what those two give -- without the
  program's cooperation, and for Microsoft's DLLs as well as gala's.
- **Which processes**: `events_pid=` and `events_match=`, the same
  choice the system-call events are filtered by, so
  `events_match=WINWORD stack_at=NtWriteFile:8` is one program's
  writes. With neither given, every process.
- **The count is the flood guard.** When it is spent one line says so
  (`stack: <service>: the N captures asked for are spent`, with how many
  calls each filter in force passed over, named by its option) and the
  capture goes quiet, so a service
  called in a loop cannot bury the log. A count that is not a number, or
  is zero, refuses the whole option rather than quietly arming the
  default.
- **The run says what the trigger did**: `stack: <service>: 2
  captures of the 2 asked for, 3 calls passed over by stack_from=...`,
  one clause per filter in force. Captures alone cannot tell a filter
  that matched nothing from a service nobody called, and that difference
  is the next thing to type; with both filters given, the two counts say
  which of them is the one that is wrong. It is printed at the end of a
  run and in a state dump both ("State dump"), because the run that most
  needs it is the one cut short -- a timeout, a failed screen check --
  and such a run reaches no end-of-run step at all. A capture spent on
  an `office_word` startup said nothing whatever until it did.
- **Cost**: off unless the option is given, and then one relaxed load on
  the system-call path. A capture reads 128 words (1 KiB) of the
  caller's stack, 512 at `stack_at=etw`, or what `stack_words=` asks
  for up to 512 words (4 KiB), a page's part at a time, and allocates
  nothing. The filters are tried in the order of what they need:
  `stack_match=` reads the arguments only, so a call it turns away
  costs those reads
  and not the scan, while a call `stack_from=` turns away has had its
  stack read, the count not yet claimed -- it is already a call to the
  named service, and the read is what buys the trigger its aim. At `etw`
  the text is looked for in the record already on the kernel's frame (at
  most 2 KiB), twice over -- once a byte a character, once UTF-16 --
  each pass skipping every offset whose first byte cannot start it.
- **Limits**: the capture is at the system-call boundary, which in a
  WOW64 process is the 64-bit thunk, so a 32-bit program's own frames
  are above what is scanned and are not placed by this yet; and the
  scan is bounded (512 words at the most, `stack_words=`) because it
  runs on a kernel stack, so an arbitrarily deep stack is not reached.

### Watchpoints the kernel arms (`watch=`, `watch_len=`, `watch_kind=`)

Every other instrument here answers a question about **calls**: which
were made, what they were answered, which path led to one. This answers
one about **data** -- what wrote this address, and from where -- which no
count of calls can reach, because the write that matters is an ordinary
instruction in a program's own code and makes no call at all. The same
four registers break on an instruction instead of on an access, which
answers the other half of it: what a function was handed, before it had
done anything with it.

`watch=<address>[:<n>]` puts a hardware watchpoint on an address in every
user thread (`kernel/src/nt/watch.rs`). `watch_len=<1|2|4|8>` says how
many bytes of it (8 by default; the processor requires the address to be
a multiple of the length, and the arming line says so when it is not),
and `watch_kind=write|rw|exec` what is watched: writes (the default -- a
read says nothing about how the value got there), reads as well, or the
**instruction** at the address, which `watch_len=` has no part in because
a breakpoint on one is a single byte. `n` is how many hits are reported,
4 by default.

```
watch: 8 bytes at 0x30000000, reported the first 4 times they are written
watch: 8 bytes at 0x30000000 written by rip 0x140001008 (just past the write), in watch_test.exe (pid 4), the 1 write so far
watch:   stack: [rsp+0x000] 0x140001029 (watch_test.exe+0x1029), in watch_test.exe+0x1020
watch:   stack: [rsp+0x030] 0x1400016ec (watch_test.exe+0x16ec), in watch_test.exe+0x1040
watch:   stack: (2 of the 128 words above its stack pointer are in an image, 2 named)
watch: 3 writes to 0x30000000 in all, 3 of them reported
```

The address is the instruction **after** the write: a data watchpoint's
trap is a trap and not a fault, so the write has happened by the time
anything hears of it, which is what makes the value at the address
readable and the instruction one past. The stack lines are the same scan
a capture takes ("Stack captures" above), so a word may be a return
address, a saved pointer, or a number that happens to land in an image --
and the path they name is what answers "who". Each word that an image's
exception table covers also names the function it is in, which is the
address this instrument itself takes.

`watch_kind=exec` is the other way round. The breakpoint is a fault taken
**before** the instruction runs, so the address reported is the
instruction itself and the registers are what it is about to work with:

```
watch: the instruction at 0x30000000, reported the first 4 times it is reached
watch: rip reached 0x30000000 in watch_test.exe (pid 4), the 1 time so far
watch:   rax=0x00000000001ff5d0 rbx=0x0000000000000000 rcx=0x00000000deadbeef rdx=0x0000000000001000
watch:   rsi=0x0000000030000000 rdi=0x00000000deadbeef rbp=0x0000000000000000 rsp=0x00000000001ff598
watch:   r8 =0x0000000000000000 r9 =0x00000000001ff588 r10=0xffffffffffffffff r11=0x0000000000000246
watch:   r12=0x0000000000000000 r13=0x0000000000000000 r14=0x0000000000000000 r15=0x0000000000000000
watch:   stack: [rsp+0x000] 0x140001769 (watch_test.exe+0x1769), in watch_test.exe+0x1040
watch: 0x30000000 was reached 3 times in all, 3 of them reported
```

The register lines are a crash report's, printed by the same code
(`abi::x64::register_lines`), so a dump reads the same wherever it came
from, and so are the lines under them for what a register points at
(`crashreport::report_register_targets`) -- which is what a stop at a
function's entry is usually for, an argument being a pointer to a string
as often as it is a number. That a program reaches such a breakpoint more than once is the
whole measurement of the resume flag: a fault answered by returning to
the same instruction would be taken again at once and the thread would
never move, so the kernel sets RFLAGS.RF on the way back (ARCHITECTURE
"Watchpoints"). Scenario `kernel_watch_exec` watches four bytes of code
a test program writes and calls three times with a known argument, and
checks that argument in the dump's rcx -- the breakpoint is only worth
anything if the registers at it are the caller's.

**The program is never told.** The trap is answered in the kernel and the
thread resumes, so a program that never asked to be watched behaves as it
would have; scenarios `kernel_watch`, `kernel_watch_exec` and
`kernel_watch_module` measure that by watching a program that reaches the
address three times and then exits 0, which it could not do if the trap
were delivered. The kernel takes the last debug register
(DR3) and leaves DR0-DR2 to the program, but a program that arms its own
watchpoints replaces the whole set (NtSetContextThread takes all six) and
takes the kernel's with it -- the two are not meant to be used at once.

**An address has to hold still, and a heap address does not.** It is a
different one every run, so pointing `watch=` at one means fixing the
layout first: take a snapshot before the write and run from it (WORKFLOW
"Machine snapshots"), and the address a run reports is the address the
next run from that snapshot has.

That route is closed for the scenarios that show a window. `office_word`,
`office_excel` and `office_install_gui` boot through UEFI for the
framebuffer those windows need, and a UEFI boot cannot be snapshotted at
all (WORKFLOW "Machine snapshots"), so there is no way to hand `watch=`
a heap address of Word's: the table the crash report's `read as an index`
line names is at a different address in the run that watches it.

What does hold still is a **code** address, and `watch=<module>+<offset>`
is how to say one. An image's base is not the same in two runs (an
alternative base is assigned by load order), so the offset in the module
is the part worth writing down -- `Mso30win32client.dll+0xbeae0` is the
same in every run. The module is matched as `stack_from=` matches one:
any module whose name has that text in it, case ignored. The first
process to map it fixes the address, and the run says which:

```
watch: the instruction at testdll.dll+0x0, reported the first 4 times it is reached, from the moment a process maps that module
watch: testdll.dll+0x0 is 0x3ff7ffff0000 in loader_test.exe (pid 4), which is what this run watches
watch: armed in 1 of the 1 live threads of loader_test.exe (pid 4). A thread already running takes it at its next switch, so an address it reaches before then is missed; threads made after this are armed as they start
watch: nothing reached the instruction at 0x3ff7ffff0000 in this run
```

Three limits of that form, each said in the log rather than left to be
noticed. A thread already running takes the watch at its next switch, so
an address it reaches in between is missed. Only a mapped view of an
image is seen this way (`section::map_view`), which is every DLL but not
a program's own executable, mapped as the process is built. And a module
no process mapped leaves the run with nothing watched at all, which the
end of the run says outright (`no process mapped a module whose name
has ... in it`) -- without that line a run that watched nothing and a run
where nothing was reached read the same. Scenario `kernel_watch_module`
measures all of it on a DLL at an offset that is never executed (the
image's first byte, a header), so the resolution and the arming are what
it checks and `nothing reached` is the expected end.

Where no debug registers can be armed -- gala-um and the browser have
none of their own to lend a guest thread, and an x64 process on the
aarch64 kernel is interpreted -- the run says so once at the first thread
and again in the tally, rather than report an arming, watch nothing, and
end by saying nothing wrote the address, which reads as an answer and is
not one.
### Hooks (`hook=`)

`hook=<event>[/<text>][:<n>]=<action>[+<secs>]` says what the kernel does
when something happens on the screen. There is one event, `window` (a
top-level window became visible), and one action, `shot` (a screendump of
the whole desktop), so the short form of it is `hook=window=shot`
(`kernel/src/nt/hooks.rs`, scenarios `hook_test` and `hook_match_test`).

It answers what a picture of a run leaves open: what the screen looked
like when the program put its window up. The host can take a picture at a
second of the run (`XTASK_SHOTS`, "Screen" and WORKFLOW "Screenshots"),
but a second guessed from the outside is missed as often as it is caught,
and it can wait for a line of the serial log -- which only works when the
line is known in advance. The first window of a run is; the ones after it
are not, and Word's splash goes up with an empty title. The kernel is the
one that knows, so the kernel is the one that asks.

The two halves meet through a line. The kernel writes the request as the
window goes up:

```
hook: armed: window shown -> screendump, 4 shots, 0.000 s after each (hook=)
hook: shot +0.000 hook-test-exe-w4: window 'hook_test three again' shown by hook_test.exe (pid 4)
```

and xtask, which polls the log every 50 ms for the screendumps it was
asked for itself, reads the new lines, waits the `+<secs>` and takes the
picture through the same monitor socket as screen checks, into
`target/screenshots/<scenario>-hook-<name>.png` -- `<name>` being the
program's name in lower case with every run of anything but a letter or a
digit as one `-`, then `-w` and the window's id, so two windows of one
program are two files and a window shown twice does not write over its
own earlier picture (`-2`, `-3`). The file written is named in the run's
own log (`xtask: wrote ...`), which is what a scenario's expectations are
checked against. The kernel cannot encode a PNG and the host cannot know
when to take one: this is the whole of why it is split.

A delay is what the picture is usually worth taking after, so a delayed
request leaves two pictures and not one. `+0` is the instant the window
became visible, which is before the program has painted it --
`hook_test`'s fourth window is white in its own picture and the three
before it are not -- and `hook=window=shot+1` catches a window the
program has drawn. But the wait is time the window may not live through:
WINWORD puts its splash up a few seconds in and gives up ~34 s in, and a
picture taken after that is of the desktop that outlived it, which looks
exactly like a hook that never fired. So the host takes
both, at the request and when the wait is up:

```
target/screenshots/<scenario>-hook-<name>.png        the instant it went up
target/screenshots/<scenario>-hook-<name>-<secs>s.png   the second asked for
```

The first is certain and may be unpainted; the second is what the window
settled into, if it lasted that long. `office_word`'s pair is the two
halves of that: at the instant, a window-shaped band of nothing; two
seconds later, Office's splash with "Word" and "Starting..." in it. `+0` is already the first and
stays single. Both are named in the log as they are written, and both of
a window's names are kept free of an earlier window's pair (`-2`, `-3`),
so a comparison between two runs' pictures is a comparison of the same
moment.

Which windows, and how many:

- **The match** (`hook=window/<text>=shot`) takes only the windows whose
  program or title holds the text, either case. A desktop with a taskbar
  and a start menu on it shows windows nobody asked about.
- **The count** (`:<n>`, 4 by default, 64 at most) is how many pictures
  the hook has to give. When it runs out with windows still matching, one
  line says so and carries the number of windows the match passed over:

```
hook: window: no shots left of the 1 asked for (2 windows passed over by the match)
```

  which is what tells a count that was too small from a match that was
  too narrow. (A scenario's expectation is a line that must appear, never
  one that must not, so this count is also the only thing that can prove
  the match excluded anything: `hook_match_test`.)

- **Cost and bounds**: an unarmed hook is one relaxed atomic load on the
  path of every window that goes up. Four hooks at most are armed in a
  boot (`hook=` may be written more than once), each at most 64 pictures,
  each picture about 3 MB of `target/screenshots`; the host takes 64 of
  them in a run whatever the guest asks for, a delayed window being two
  of the 64. The kernel writes a request
  and never a file, and the name in it is reduced to letters, digits and
  dashes twice, once by the kernel and once by the host, because the text
  came from a guest.
- **Limits**: the event is a window becoming visible (`winstate::show`),
  so a window that is moved, retitled or redrawn is not one, and neither
  is a window shown again that was already shown. The action is a picture
  of the whole screen, not of the window. gala-um has no screen to take a
  picture of, so the scenarios are x86 UEFI boots.

### Call tracing (`trace_from=`)

`trace_from=<dll>!<Interface>::<Method>[:<n>]` records every call a
program makes into a DLL gala wrote, from the moment it first reaches
the method named, `n` calls at most (default 4096; the kernel's half in
`kernel/src/nt/tracecall.rs`, the DLLs' in `user/trace_common.rs`, one
file each traced DLL declares as its own `trace` module; scenarios
`trace_from_test`, `trace_from_budget_test`, `trace_from_answer_test`
and `trace_from_d3d10_test`). The calls are
`call` events, so `events=call` turns the stream on and
`events_pid=`/`events_match=` choose the process, as for every other
category.

What it answers that the ledger cannot is a **repeat**. A `reached!`
record is one-shot per call site, so a method a program calls a thousand
times leaves one row, and the sequence between the last thing that
worked and the failure is invisible by construction. Word's startup is
the case it was built for: 9.2 ms of Direct2D calls between
`CreateSolidColorBrush` and the message box, every one of them a repeat
of a method already recorded.

```
trace: every call into a DLL gala wrote from the first d2d1.dll!ID2D1Factory::GetDesktopDpi, 4096 at most (trace_from=)
{"t":..,"cpu":0,"by":8,"ev":"call","pid":4,"process":"trace_from_test.exe","call":"d2d1.dll!ID2D1Factory::GetDesktopDpi","args":[5368713216,829424,829428]}
trace: 25 calls recorded from d2d1.dll!ID2D1Factory::GetDesktopDpi (trace_from=)
trace: 0 of those calls recorded what they answered (trace_from=)
```

GetDesktopDpi returns nothing, which is why that last count is zero. A
method that answers records a second line a call:

```
{"t":..,"cpu":0,"by":8,"ev":"call","pid":4,"process":"trace_from_test.exe","call":"d2d1.dll!ID2D1Factory::ReloadSystemMetrics","args":[5368713216]}
{"t":..,"cpu":0,"by":8,"ev":"ret","pid":4,"process":"trace_from_test.exe","call":"d2d1.dll!ID2D1Factory::ReloadSystemMetrics","answer":0}
```

- **A vtable call is not a system call.** A COM call from a program into
  one of gala's DLLs is an indirect call through a vtable in the
  program's own address space: the kernel never sees one. The generated
  wrapper around each slot (`cargo xtask gen-trace`) does, and it is what
  reports. That is also why the trigger is a method's name and not an
  address -- the wrapper is the only place that knows which slot was
  entered, and the name it reports is the one the ledger's rows spell,
  so a `trace_from=` value is read straight off a ledger row.
- **A refused read names the document, not only the rule.** The row a
  refusal leaves -- `xmllite.dll!IXmlReader::Read <why> in <n> bytes at
  "<markup>"` -- gives the length of the input as the program handed it
  over before anything it says about the markup, because that is what
  survives the cut to the ledger's 96 characters and what identifies the
  document: two package parts of the same shape open with the same
  declaration, and the length is directly comparable with the count a
  writer records in `IXmlWriter hands its bytes over`, so a round trip
  that gained or lost bytes shows up as two numbers that disagree (Word
  reads back a document of its own making three times in its startup,
  482 bytes where the writer handed 480 over). The markup the row quotes
  goes into a log that writes no control characters, so a NUL or a
  byte-order mark among them reads as `?`: a row ending `at '?'` names a
  document that ends in a character the log cannot write, not one that
  ends in a question mark, and only the byte count tells two such
  documents apart.
- **The window is a process's FIRST `n` such calls, which is no window
  at all on a service it calls in a loop.** `stack_at=` counts from the
  process's first call, so a moment late in a long start-up is out of
  reach at any cap the option allows: armed on
  `NtProtectVirtualMemory` with `stack_from=mso30win32client.dll` to
  catch a call 67 s into a Word start-up, the 512 captures were spent
  and the moment never reached (ROADMAP OF). `stack_from=` chooses
  which calls count, so it buys reach where one module makes few of
  them, and nothing where the asker is the module in the loop. For a
  late window the forms that place one are `trace_from=` and
  `events_from=call:<service>`, which open at a call rather than at a
  count -- and not `events_from=<seconds>`, which is a guess about the
  machine's speed: the same scenario reached this fault 35 s into one
  run and 59 s into the next, so a window placed by the clock missed
  the process entirely.
- **A trigger, rather than recording everything.** The one-shot record a
  slot leaves is free. A record of every call is a system call a call,
  which a drawing loop cannot pay. Arming on a method the program
  reaches just before the window of interest buys the window without
  buying the loop ("Volume": decide before the cost).
- **Cost when nothing is traced**: one relaxed load a call, on top of
  the one the one-shot record already pays. The compare against the
  `trace_from=` value happens once per slot, folded into that one-shot,
  so a program that calls `FillRectangle` a thousand times compares no
  names at all.
- **The budget stops the trace, not the program.** As `n` runs out the
  kernel says so in its answer and the DLL stops making the call, so the
  run goes back to those two relaxed loads. The closing line says which
  ended (`the budget is spent, so the trace stops here, not the
  program`), because a stream that simply stopped would otherwise read
  as a program that stopped calling.
- **A trace that recorded nothing says so**: `trace: <method> was never
  reached: no call recorded`. The value was understood and the method
  was not reached, which is as much of an answer as a thousand calls
  would have been, and the opposite of a stream that is quiet for
  reasons unknown. It says the method was not reached **in that run**,
  which is not the same as the program not calling it: a stream armed
  from boot changes the path a long start-up takes, not only its speed
  (ROADMAP item OF), so a program that gives up earlier than it
  otherwise would never reaches the method, and the line is then true
  and misleading at once. Arm the trace with `events_from=` past the
  start-up, or read the order off the ledger of an untraced run, before
  concluding that a call is not made.
- **Arguments** are the words the method was handed: a pointer is its
  address, a number is itself, a float is its bits (the event is JSON,
  which has room for the bits and not for the value), and a pair small
  enough to pass by value -- a `Point`, a `SizeU` -- is its two halves,
  low first. Eight words at most; no method gala wraps has more. A type
  the `Arg` trait does not cover fails the build rather than recording a
  zero (`user/trace_common.rs`).
- **What it answered** is a line of its own, a `ret` event naming the
  same method, right after the call's. A method that returns nothing has
  none, so a trace of such methods records no answers at all and says so
  rather than look as though answers were lost. An answer is one word,
  as an argument is: an HRESULT is its bits, so `2147500037` is
  E_FAIL. A reader pairs a call with its answer by name and by order.
  Answers come out of the same budget as calls, so a trace can end
  between a call and its answer -- never the other way about, which
  would read as an answer to a call the program never made.
- **Limits**: the DLLs whose slots `cargo xtask gen-trace` wraps (d2d1,
  d3d10_1 and xmllite today: `DLLS` in `xtask/src/gentrace.rs`), and one
  armed method a run.
  QueryInterface, AddRef and Release are not among the wrapped slots:
  every object shares one implementation of each, so they are written by
  hand and the generator does not reach them. A slot that already
  records a row of its own on every call -- d3d10_1's eighty-seven
  E_NOTIMPL stubs, which answer under their own name -- reports to an
  armed trace as well, and leaves no second `reached` row for it
  (`// gen-trace records <module>`, so the generator leaves such a
  module alone): what the trace adds there is the order, which a row
  counted `x12` cannot give. An interface a DLL refuses
  is still in the ledger (`<object> QueryInterface`, with the IID's first
  dword), so what the trace misses there is the order: which object was
  asked, between which other calls.
  Arming is the process's, not one DLL's. Once armed, *every* traced
  call that program makes into a DLL gala wrote is recorded -- not only
  the method named, and not only its DLL: the method is where recording
  starts, not what is recorded. The flag is still each DLL's own static,
  so a traced call costs one relaxed load; what the DLLs share is ntdll,
  the one image a process has exactly one of, where each offers its flag
  on its first wrapped call and the DLL that arms sets them all
  (`GalaTraceJoin`, `user/testntdll/src/trace.rs`). The budget is the
  run's, shared by every DLL and process that traces.
  The summary at the end of a run names the DLLs the recorded calls were
  made into (`16 calls recorded from
  d3d10_1.dll!ID3D10Device::CreateTexture2D, into d2d1.dll and
  d3d10_1.dll`), because a reader cannot otherwise tell a program that
  used one DLL from a trace that reached one of two. Scenario
  `trace_from_across_test` is that: armed at the Direct3D 10.1 texture
  `d3d10_1_test` makes, one run records the Direct2D render target the
  program builds over it, which is the shape of ROADMAP item OF's
  question about Word.

### Import tracing (`imports=`)

`imports=<program>[!<dll>][:<n>]` records the first call a program makes
through each of its import slots, `n` slots at most (default 4096; the
kernel's half in `kernel/src/nt/traceimports.rs`, the loader's in
`arm_imports`, `user/testntdll/src/lib.rs`; scenario `iat_trace_test`,
with an ARM64 twin). The calls are `import` events, so `events=call`
turns the stream on and `events_pid=`/`events_match=` choose the
process, as for every other category. `imports_repeat=<n>` keeps the
slots armed, so that what comes out is the sequence of calls the program
made and not the set of names it reached (`iat_repeat`, below), and
`imports_answers=<n>` adds what each of those calls answered, by
trapping the return as well as the call (`iat_answers`, below).
`imports_strings=<n>` quotes the arguments that read as text, beside
the registers they were read from, and the answer and the filled
buffers of a call whose return was trapped (`import_strings` and
`import_answer_text`, below), and `imports_bytes=<n>` writes the places
that read as no text as hex instead, which is the whole of what a
structure answered by value says (`import_answer_bytes`, below).
`imports_except=<text>[,<text>...]` leaves the imports whose
`<dll>!<name>` holds one of the texts unarmed, so that the budget goes
to the rest (`iat_except`, below), and `imports_in=<image>` arms the
slots in one image and leaves every other image's alone, which is what
makes a trace of what one DLL calls rather than of what the program does
(`iat_from_in`, below).

**A slot that could not be put back ends the answers.** Arming a slot is
undone by writing the export's address back, and where that write fails
the warning says which step failed and what the address space says about
the page: `the write faulted at 0x... and its page is committed there (an
image), protection 0x2, in an allocation of ...`. The protection step has
just made that page writable, so a write that faults anyway is not about
protection, and the state and the kind of memory are what tell an image
page the trimmer dropped from a region that went away under the trace.
It matters beyond the one slot: every call through that slot faults from
then on, and a trace that says only `0xc0000005` leaves nothing to tell
a dropped page from a region that went away (host tests
`a_write_that_faulted_says_what_the_page_is`,
`a_step_that_touched_no_page_adds_no_clause`). A trace whose *answers*
stop partway is usually the other thing: the budget spent, which the
stats at the end of the run say and a window (`events_from=`) is the cure
for.

What those budgets bound is the records and not the faults, which is
what makes `imports=` with `events_from=<seconds>` a trace of **a
window and not of a run**: a call whose record is not written takes none
of the repeat budget and leaves its slot armed, so however many calls
went through a slot before the stream started, the whole budget is there
for the ones after it, and the first call the stream carries is recorded
as a first call. What the calls before the window cost is their faults
alone, which is below noise beside a record ("What the stream costs").
Scenario `import_window`, with an ARM64 twin: two batches of a thousand
calls through one armed import with the stream starting between them,
and the second batch recorded whole on a budget the first would
otherwise have spent.

**A window is a clock, and a program's own timing is not one.** Word
faults 35.7 s into its life in one run and 41.7 s in the next, six
seconds apart on the same build, so a window set by the clock to catch
that fault catches it in one run and opens after the process is dead in
another -- which looks exactly like a mask that was wrong (no records at
all) and is not. Where the calls of a whole run fit the budget, ask for
the budget and no window: `imports_repeat=` and `imports_answers=` go to
1048576, and Word's startup makes some tens of thousands of calls
through one image's slots. Keep the window for the runs that are too
long for that, and read the uptime the stream reports starting at
against the process's own start, not against its lifetime.

A window a run never reaches is the other end of that, and the stats
say so rather than blaming the mask they were given: scenario
`import_window_late` is the same program with the stream set 600 s
after boot, which its ten seconds never see, and what it pins is the
sentence (`the stream does not start until 600 s after boot
(events_from=) and the run ended first`). The one it printed before
said "`events=call` was not given" of a run whose command line gave it,
which is how a Word trace aimed at the 170th second read as a mask
that was wrong (ROADMAP OT).

**A trace of several threads is read per thread.** Every record names
the thread that made the call in the line's own `by` -- the client id
every event carries -- and nothing else in the record does. A program
with a message pump beside its startup thread writes one stream of calls
that is really several, and a timeline read off it unsplit says things
that never happened: in Word's startup the pump polling one handle sits
between the startup thread's calls and reads as the startup thread
giving up. Split by `by` first, then read each thread. Scenario
`import_threads`: lock_test holds a range of a file from its main thread
(client 8) while a second thread (client 12) blocks on the same range,
and the waiter's `LockFileEx` is in the stream under its own `by`.

What it answers that nothing else here can is a call into a DLL **gala
did not write**. `trace_from=` lives in the wrappers
`cargo xtask gen-trace` puts inside gala's own DLLs, so it ends where
gala's code ends, and the kernel sees only what crosses it. A call from
Word's own code into Microsoft's own DLL crosses neither -- and the
150 ms in which Word decides to give up, after the last Direct2D call
it makes, is exactly that (ROADMAP OT3b).

```
imports: the first call through each import of iat_trace_test.exe from testdll.dll, 4096 at most (imports=)
{"t":..,"cpu":1,"by":8,"ev":"import","pid":4,"process":"iat_trace_test.exe","from":"iat_trace_test.exe","call":"testdll.dll!gala_add","args":[2,3,131072,161]}
imports: first calls recorded: 1 of 2 slots armed, 1 read as data (imports=)
imports: those 2 slots are in 1 image: iat_trace_test.exe 2 (imports=)
```

The program there imports three names from testdll.dll and two slots are
armed: the third is a variable, which cannot be trapped (below). One of
the two it calls, which is the `import` event; the other it reads as
data first, which disarms the slot (below), so that one leaves a
`ledger:` row and the count at the end of the summary line instead.

- **A trap page, not a thunk.** The loader reserves a region it never
  commits, and the kernel writes `base + index * 16` into each armed
  slot. The first call through the slot fetches its first instruction
  from an absent page, so it arrives in the kernel's own page-fault
  path -- with the call's arguments in registers and its return address
  on the stack, because the call itself succeeded and only the fetch at
  the far end did not. The kernel records it, puts the export's address
  back in the slot (a protect, a write and a protect back, as
  NtWriteVirtualMemory does, since an import address table sits in a
  read-only part of its image) and sets the instruction pointer to that
  address; the call then runs as though nothing had happened. No code is
  generated at run time, no architecture needs assembly of its own, and
  no `unsafe` is added on either side.
- **Recorded once, answered always.** The slot is repaired on the first
  call, so the second is a call and not a fault: what this trades away
  is the repeat, which is the opposite trade from `trace_from=`
  (every call to one method). The entry stays in the kernel's table
  afterwards, which is what keeps a pointer the program copied out of
  its IAT before the repair working -- such a call faults again and is
  answered again, and only the recording is once.
- **Who called, for nothing (`from`).** One import is a slot in every
  image that imports it, so a trace armed over a program reaches the
  same name from the program's own code and from its DLLs': `from` is
  the image whose slot the call went through, which is who made it,
  where `call` names the DLL that supplies the export. The slot's own
  address is the whole answer -- an import address table is part of its
  own image -- so the kernel resolves it as it arms the slot, and a
  record then costs nothing to attribute: no stack to walk, nothing
  asked of the program, and the same answer for a DLL Microsoft wrote
  as for gala's. `stack_at=` answers the wider question and pays a
  stack scan at a system call for it; this answers it for every call a
  trace records. The summary line says the other half -- which images
  a run's slots were in before any call was made, the five biggest
  named and the rest counted, which is where a budget went:

  ```
  imports: those 3 slots are in 2 images: testdll2.dll 2, iat_from_test.exe 1 (imports=)
  ```

  Scenario `iat_from`, with an ARM64 twin: the program imports
  `gala_add` from testdll.dll and two exports of testdll2.dll, which
  imports `gala_add` from testdll.dll in turn, so naming testdll.dll as
  the supplier arms three slots in two images and two of them are one
  name -- records that differ in this field and in nothing else.
- **Or every call, with `imports_repeat=<n>`.** Repairing the slot is
  what makes the next call free, and nothing else needs it: the call is
  sent on by the instruction pointer and not by the slot. So the repeat
  is simply not writing it -- every call through the slot faults, is
  recorded and goes on as the first did, for `n` calls past each slot's
  first (1 to 1048576, `trace_from=`'s own ceiling; a value that is not
  a number in that range is refused and the slots are repaired as
  without the option). A later call is the same `import` event as a
  first one and is not marked as one, the first appearance of a name in
  such a stream being the first call through its slot. What a recorded call
  costs is its record, and the budget is what bounds that: a fault
  whose record is not written -- the stream not started yet
  (`events_from=`), the process not among those wanted -- takes none of
  the budget and leaves the slot armed, the fault itself being below
  noise beside a record ("What the stream costs"). Which is what makes
  the budget spendable on a window late in a run, rather than on
  whatever came first. The summary line says how many later calls were
  recorded and, when the budget is spent, that the slots are repaired
  from there on. A slot read as data is still disarmed (below), so a
  program that reads an import rather than calling it ends the repeat
  for that slot.
- **And the answer, with `imports_answers=<n>`.** A slot's trap space
  is 16 bytes and the call's trap takes the first eight, so the next
  eight are a second trap address of that slot's own. For a call the
  stream carries, the kernel takes the return address the call left --
  the word at the stack pointer on x86-64, the link register on
  ARM64 -- keeps it under the thread that made the call, and puts that
  second address there instead. The callee's return therefore faults,
  with the answer still in the register the ABI returns it in: the
  kernel writes a `ret` event with that word and sends the return on to
  where the call really came from. Calls nest, so the pending returns
  are a stack per thread; which call a return belongs to is the stack
  pointer it arrives with, which is also what notices a call that never
  returned (an exception unwound past it, a longjmp, a thread that
  ended inside it). An answer is only recorded for a call the stream
  carries, an answer to a call nobody saw being an answer to nothing,
  and `n` is a number from 1 to 1048576 as the budgets beside it are.
  The summary lines say how many answers were recorded, how many calls
  were recorded without one (a return that could not be trapped, 1024
  calls being all that may wait for their returns at once) and how many
  calls never returned.
- **Put back for an exception to unwind.** A pending return is also
  where the program's own unwinder would stop: a trap address is in no
  image and in no function table, so a frame still holding one ends the
  walk, the handlers above it are never asked, and a program that would
  have caught its own exception dies of it instead. So they are put
  back, and it is the program that says when: gala's own ntdll tells
  the kernel that a walk of this thread's frames begins at this stack
  pointer (exception dispatch and RtlUnwindEx; `GalaImports` op 2),
  because an exception raised in user mode -- RtlRaiseException, and
  with it every C++ throw -- is dispatched without a single system
  call, so no kernel path sees it coming. Every return that thread is
  waiting for in a frame above the walk's own stack pointer is then
  written back where its call left it: the word the call pushed on
  x86-64, wherever the callee saved the link register on ARM64, looked
  for in the 512 words below the stack pointer that return would have
  arrived with. Those calls are then recorded without an answer, which
  the summary says -- the program's own unwinding is worth more than
  one answer, and an exception caught deeper than the call pays the
  same price, there being no telling the two apart before the program
  has walked. A return not found to put back is counted and said as
  well, because the walk of that frame ends at the trap.
- **The frame the walk begins in is its own.** An exception raised in
  user mode is reported at the frame of the call that raised, by the
  address that call would have returned to: where the raise itself went
  through an armed slot, the pc the walk starts from *is* the slot's
  return trap, and the walk ends on its first frame with not one
  handler asked. That one return is answered and not only put back: a
  walk begins from a pc and not from the stack, so ntdll writes the
  address into the CONTEXT it walks from, and over the record's
  ExceptionAddress where that named the trap as well. It goes back in
  memory too -- the word the call pushed on x86-64, wherever the callee
  saved the link register on ARM64 -- because the unwind pass that
  follows the handler search crosses the frame of the callee that
  raised and reads it there. Word's C++ throw has exactly that shape,
  every one of `_CxxThrowException`, `RaiseException` and
  `RtlRaiseException` being an import of its own. Scenarios
  `iat_unwind_test` (the unwinds with nothing armed) and `iat_unwind`
  (the same program with the slots armed, raising both through a
  resolved pointer and through a slot of its own), both with ARM64
  twins.
- **And what the arguments point at, with `imports_strings=<n>`.**
  A register is a number, and what a call means is mostly in what its
  numbers point at: a name, a path, a message. For each of the four
  argument registers of a recorded call, the kernel reads up to 256
  bytes at the address it holds and asks whether they read as text: a
  run of printable characters ending in a NUL inside the window, four
  characters at least, two bytes a character where the second byte is
  zero and one where it is not. What it reads goes into the same
  `import` event under `"text"`, keyed by the index of the argument it
  was read at, and the first eight calls carrying any are said in the
  log as well. A number too small to be an address (below 0x10000) is
  not read at all, a read is stopped at the end of the page the address
  points into, and a read that fails leaves the argument as it was
  found -- a trace must not be able to fault the program it is
  watching. `n` is a number from 1 to 1048576 as the budgets beside it
  are, and it counts quotes and not calls: an argument that is a plain
  number costs none. Scenarios `import_strings_test` (the program with
  nothing armed) and `import_strings` (the same program with the
  arguments quoted), both with ARM64 twins.

  **A buffer a call filled is read at its return.** A call that fills
  one is handed an empty buffer, so what it is about is in the buffer
  only once the call is over, and a quote of its arguments reads as a
  call that was handed no text at all -- which most of the Windows
  API is made of, and what Word's startup spends its last stretch
  before it gives up on: one mso ordinal called 134 times, each call
  answering the buffer it was handed. Where `imports_answers=`
  trapped the return, the same reading therefore
  runs again there: at the register the answer came back in, and at the
  arguments that were no text at the call (the kernel kept those from
  the call, the callee being free to clobber the registers; an argument
  that was text already is not read a second time, its bytes not having
  changed). Those quotes go into the `ret` event under `"text"` as
  well, keyed by `answer` and by the argument's own index, and the
  first eight returns carrying any are said in the log (`imports: the
  return of <name> carries text: answer "..." arg 0 "..."`). The
  summary counts them apart from the calls' -- `5 quotes of 64, carried
  by 2 calls and 1 return` -- because a quote at a return is a quote of
  what the call wrote. Scenario `import_answer_text` with an ARM64
  twin, where the answer comes back in the register the first argument
  was handed in.

  Nothing here knows a call's signature, so this is evidence and not
  proof. A number that happens to point at a printable NUL-terminated
  run is quoted like a string the call was really handed, which is why
  the quotes sit beside the registers rather than in place of them. The
  narrow range is ASCII and no wider, because the low bytes of a
  pointer are themselves a run of high bytes and a zero; what that
  gives up is a `*A` string in Latin-1, whose accented characters end
  the run. A run longer than 120 characters is cut and ends in `...`,
  and a run that crosses the end of its page is cut at the page with
  nothing to say so.
- **And what the places that are no text hold, with
  `imports_bytes=<n>`.** Most of a call says nothing in text. A method
  that answers a structure by value is handed the caller's own buffer
  in an argument register and answers that same pointer (WORKFLOW,
  "COM methods that return a structure take a hidden pointer"), an
  array of handles is an array of numbers, and a quote of either reads
  nothing -- which is where a trace of Word's startup ends up: the mso
  ordinal it calls 134 times before it gives up answers the buffer it
  was handed, and all 134 of those answers quoted hold no text at all.
  With this option every place that was read and reads as no text is
  written as the first 32 bytes there in lowercase hex, in an object of
  its own: `"bytes":{"answer":"0123456789abcdef...","0":"..."}` beside
  `"text"` in the same `import` or `ret` event, keyed by the same
  places, and the first eight calls and the first eight returns
  carrying one are said in the log (`imports: the return of <name>
  carries bytes: answer "..." arg 0 "..."`). It takes the same read a
  quote takes -- one window per place, stopped at the end of that
  place's page -- and the same arithmetic: `n` from 1 to 1048576,
  counted in dumps and not in calls, a place that is a plain number
  costing none. Text wins where the window is text and a quote is
  left, so the two objects never say the same window twice; a run of
  text with no quote left falls to the dump rather than disappearing,
  so a spent string budget cannot read afterwards as a place that held
  nothing; and given without `imports_strings=` it dumps every
  readable place, the strings among them, as hex. A place that was
  only dumped at the call is read again at the return, where a quoted
  one is not: the bytes of a buffer are what the call changed, which
  is the whole reason to read one there. Scenario
  `import_answer_bytes` with an ARM64 twin, where the one armed import
  answers the buffer it was handed -- 32 zeroes where the call is
  recorded, a structure's bytes where its answer is.
- **Minus the names that are noise, with
  `imports_except=<text>[,<text>...]`.** A program's heap, string and
  locale imports are called in the thousands while the ones a question
  is about are called once, so a wide trace spends its budget on them
  first. An import whose `<dll>!<name>` holds one of the texts, without
  regard to case, is never armed at all: the slot keeps the export's
  address, so it costs no slot of the budget, no fault and no record,
  and the program calls it as it would with nothing armed. The texts
  are substrings and not patterns, which is what lets one of them name
  a family -- `api-ms-win-crt-` is every CRT shim, `ntdll.dll!Rtl`
  every Rtl export -- and sixteen at most of 96 bytes each; a value
  that is not that is refused outright, as the budgets' own are.
  Sixteen is what one measured question needs with room to spare:
  eleven families cover 96% of the records of Word's startup (the CRT
  shims, ntdll's Rtl exports, VCRUNTIME's memory functions, the core
  heap, KERNEL32's heap, MSVCP's mutex, the SRW locks, the last-error
  pair, Fls, the critical sections and `GetCurrentThreadId`). How many
  slots they left alone is a summary line, because a name missing from
  a trace must read as the filter's doing and not as a call the program
  never made. Scenario `iat_except`, with an ARM64 twin: four imports
  of one program, two of them excluded (one spelled as it is, one in
  the wrong case) and two armed.

  What it is for, measured on Word: armed whole at `events_from=38`,
  Word recorded 1264 first calls of 23363 slots and spent the entire
  65536-call repeat budget on its own noise -- 2339 `RtlAllocateHeap`,
  1933 `RtlFreeHeap`, 1701 `memcpy`, 1353 `tolower` -- leaving 437
  calls into the MSO shims among 66800 events, in a 259.7 s run. The
  same window with one shim armed by name instead
  (`imports=WINWORD.EXE!Mso20Win32Client.dll`) armed 4130 slots and
  recorded 76 first calls, 2135 later ones and 2210 answers with the
  budgets untouched, in 95.6 s against 86.6 s untraced. Narrowing by
  DLL is what made that affordable, and this is the same narrowing
  from the other side: keep the program whole and name what to leave
  out, for the question that spans several DLLs.
- **Or one image's slots, with `imports_in=<image>`.** The filter above
  answers "which imports"; this answers "whose". One import is a slot in
  every image that imports it, so a program's heap, string and locale
  imports are armed once per module, and the modules a question is not
  about spend the budget under the very same names as the one it is --
  which no list of names separates, the noise being the same call from
  another image. `imports_in=<image>` arms the slots in that image alone
  and leaves every other image's as they were. That is the field a
  record already carries -- its `from`, the image whose import table the
  call went through -- asked of the arming instead of of the records
  afterwards, so it costs no more than the comparison the loader already
  makes once per module. "What does WWLIB.DLL call" is then a question
  one budget can hold, where `imports=<program>!<dll>` asks only what
  the program calls into one DLL, from wherever in it. What it is for,
  measured on Word: a whole-program window armed 21136 slots in 46
  images, of which 8118 are MSO.DLL's and 3280 WWLIB.DLL's, so the
  budget went where the calls are and not where the question was.
  A name no loaded image has is not refused but says so in the summary
  (no slot was armed, and which name was asked for), and a run that gave
  it without `imports=` says that nothing was armed at all. Scenario
  `iat_from_in` with an ARM64 twin: the slots of `iat_from` narrowed to
  testdll2's image, where this program's own slot for
  `testdll.dll!gala_add` is left alone though testdll2's slot for that
  same name is armed.
- **Functions only.** An imported variable cannot be trapped: the value
  a read of its slot gives *is* what the program then uses, and no fault
  announces that read. So the loader arms a slot only when the address
  the import resolved to is in an executable section of the module
  holding it (`in_code`), which leaves imported variables alone.
- **A function's slot read as data disarms it.** Reading the slot of a
  function announces nothing either -- the value it gives is the trap
  address -- but *using* that value as a pointer faults at the trap
  address with no instruction fetch in sight, which is what a hook
  installer does when it reads the bytes it is about to patch. The bytes
  it wants are the export's, which no page here can hold, so the fault is
  answered as the state the program would have been in with nothing
  armed: the export's address goes back in the slot and into every
  register holding the stale trap address, and the instruction is taken
  again. The slot is recorded as read and not called -- a `ledger:` row
  (`read as data, not called`) and `, <n> read as data` at the end of the
  summary line -- and left disarmed, a program that read it once being
  certain to read it again. Where no register holds the trap address
  itself, because the program computed an address from it, there is
  nothing to repair: a warn line says which import it was and the access
  violation is delivered as it would be without `imports=`. Word's own
  `AppvIsvSubsystems64.dll` reads an import this way, so without this the
  option could not trace Word at all.
- **Cost of a repeat**: a fault a call, the same path as the first
  call's (a lock, a scan of the armed slots, an event) without the two
  protection changes a repair pays. So `imports_repeat=` is read
  narrowed: `imports=WINWORD.EXE!Mso20Win32Client.dll` arms 226 slots
  of Word's some 1900 imports and records 5175 calls through them for a
  whole run, about 20 s on top of a 51 s one, where the same budget
  spread over every import would be spent in the first seconds of
  startup and say nothing about the window that matters.
  `events_from=` narrows the same way in time rather than in names: the
  budget is taken by the records, so the calls before the window cost
  their faults and nothing of it.
- **Cost of an answer**: a second fault for each call answered, on the
  same path as the call's, plus one entry of kernel memory from the
  call until its return. So `imports_answers=` is read narrowed as the
  repeat is, and for one reason more: a callee whose own return address
  is read while that return is trapped sees the trap (below).
- **Cost of a quote**: up to four reads of 256 bytes of the traced
  process's own memory per recorded call, on the fault path and with no
  lock held, and 1 KiB of the fault path's stack. Nothing at all
  without the option, which is one relaxed load.
- **Cost of writing the records**: each recorded call is an event, and
  an event costs its bytes' crossing to the host, about 12 us a byte
  ("What the stream costs"): 2.1 ms for a 162-byte `import` event,
  3.0 ms with its arguments quoted. The trap itself is below noise
  beside that, measured, so what a traced run costs is how much of it
  is written and not how much of it is armed.
- **Cost when nothing is traced**: one relaxed load per page fault. The
  kernel keeps the lowest and highest trap address it has armed, and an
  ordinary fault -- demand paging, a guard page, a real access
  violation -- is outside that range, so it never takes the trap
  table's lock. A process the option does not name pays one system call
  for its whole life: the loader asks once and remembers the answer.
- **Cost in the kernel's memory**: 136 bytes a slot, so the ceiling of
  65536 is about 9 MiB of kernel heap where `trace_from=`'s million
  records are cheaper each. The ceiling is that high because the set
  only means something whole: a budget spent part way through arms the
  modules that loaded first and leaves the rest, so what comes out is a
  reading of load order rather than of the program (Word binds some
  30 000 imports across its 90 images, and `imports=WINWORD.EXE:8192`
  reached none of wwlib's). The summary line says when the budget was
  spent, which is when to ask for more. Entries are not reclaimed when
  a process ends, so a run that starts the program twice arms twice;
  the budget is what bounds that.
- **A trace that armed nothing says so**, with the three reasons it can
  happen (the program never ran, it imports nothing from that DLL, every
  slot was a variable). So does a trace that armed slots and recorded no
  call, which is the program saying it never used those imports -- and
  so does `events=call` left out, which would otherwise look the same.
- **Arguments** are the first four integer argument registers, read at
  the callee's entry before any of its own code has run (x86-64: rcx,
  rdx, r8, r9; ARM64: x0-x3). They are read whether the function takes
  that many or not, so a function of none records four words of
  whatever the caller happened to leave there. An argument past the
  fourth is on the stack and a floating-point one is in an SSE
  register, and neither is read. The answer is a `ret` event, which
  `imports_answers=` asks for (above), and what an argument points at
  is a quote beside it, which `imports_strings=` asks for (above).
- **Static imports only**, the ones the loader binds. A delay-load
  import is bound by the program's own helper on its first call, and a
  `GetProcAddress` result never goes through an IAT slot at all;
  neither is seen.
- **64-bit processes only.** The arming is a system call gala's ntdll
  makes in every process it starts (`GalaImports`, 0x7f2c), and that
  service has no WOW64 descriptor: both of its operations pass
  64-bit-shaped buffers, so a thunk for it needs a conversion of its
  own rather than a row in `generic`'s table of argument kinds. A
  32-bit process is answered STATUS_NOT_IMPLEMENTED and leaves
  `wow64.dll!service 0x7f2c` in the ledger, which its ntdll lives with
  -- nothing else of the process is affected -- so `imports=` reports
  nothing for a program under WOW64, and that row is the reason rather
  than a fault. Tracked in ROADMAP WOW.
- **A stream is read per thread, and a window from the right
  record.** The records of every thread are one stream in time order,
  so the calls a pump makes on its own thread sit between the calls
  another thread makes, and what reads as one loop interleaved with
  waits is two threads: `by` is what separates them (scenario
  `import_threads`). The same care goes to the record a window is
  measured from, because a service reached more than once in a run
  has a record each time -- Word's give-up box is raised twice in
  some runs -- and anchoring on the first of them puts everything
  after the second on the wrong side of it. What a call was doing is
  read from what its own thread did between its records:
  `events=syscall,call` puts each call among that thread's waits and
  window calls, and `events=file` beside it names the keys and files
  it opened.
- **Limits**: one record a slot without `imports_repeat=`, so the
  stream is then a set of names and not a sequence; an answer is the
  one register the ABI returns in, so a structure returned by hidden
  pointer is the pointer, and what `imports_bytes=` reads at it is the
  first 32 bytes and no more -- a buffer larger than that belongs in a
  dump of memory and not in a line per call; a quote at a
  return is read only where `imports_answers=` trapped one, so a call
  whose answer the budget did not reach carries what its arguments
  held at the call and nothing of what it wrote; and a callee that
  reads its own return address while that return is trapped
  (`_ReturnAddress`, a stack walk of its own) sees the slot's trap
  address rather than the caller's code, which is what the answers
  budget keeps narrow. An exception unwound through such a frame is the
  one case repaired rather than kept narrow, because it changed what
  the program did and not only what was recorded of it (above).
  64-bit programs are what the scenarios cover, and a 32-bit one goes
  through the same code untested. The name is the one the ledger spells
  (`<dll>!<export>`, from `import_name`, which the ledger's own rows
  use), so a reading and a ledger row name the same import the same
  way.

### A session gala starts (`etw=`)

`etw=<provider or name>[:<level>[:<keyword>[:<n>]]]` starts a trace
session on a program's behalf, so that a run reads what a program says
about its own work without the program asking for it (the kernel's half
in `kernel/src/nt/etw/mod.rs`, advapi32's in `trace.rs`, ARCHITECTURE
"advapi32"; scenarios `etwarm_test`, `etw_armed`, `etw_armed_all`,
`etw_from` and `etw_from_elsewhere`).
Without it a program's telemetry leaves nothing behind but its
registrations, because **a provider no session enabled writes nothing at
all** -- TraceLogging does not even build the payload. That is measured
and not assumed: a Word startup registers 20 providers and writes not
one event.

The provider is named by its id
(`etw=2542af41-3d78-596e-ff31-017dbbeacc32`, braces optional), or by its
name (`etw=Microsoft.Office.Word`), which is hashed to an id the way
Windows hashes a TraceLogging provider's name, or by `*` for every
provider the program registers. The level is 1 (critical) to 5 (verbose,
the default), or 255 for every level; the keyword is `0x<hex>` or
decimal, and 0 (the default) means every keyword; `<n>` is how many
events to write at most (default 256, at most 1048576). A value that
does not read leaves a `warn:` line saying what it should have been and
starts no session, because an option misspelt must not look like a
program that never traces.

`etw_from=<text>` spends the session on the program the run is about:
only a process whose name has the text in it is given the session,
upper and lower case being the same letter (a process is `WINWORD.EXE`
to the kernel and `winword` to the run that asked for it).

```
etw: a session for Gala.Test.Arm (2542af41-3d78-596e-ff31-017dbbeacc32), level 5 and every keyword, 256 events at most, and only for a process whose name has etwarm in it (etw=)
```

The filter is in the ask and not only in the line a kept event leaves:
a process the run is not about is told nobody is listening, so its
TraceLogging builds no payload at all and its events never reach the
budget. That is what the option is for, and it is measured rather than
supposed -- an `office_word` run armed for every provider gave 1834 of
its 2048 lines to OfficeClickToRun.exe, the service Word starts and
nobody was reading, while Word's own providers registered (at 59.1 s)
after the budget was gone, ten seconds before the startup failure the
run was about. `etw_from=` given without `etw=` starts no session and
says so, because a filter with nothing to filter must not read as a
program that wrote nothing.

```
etw: a session for Gala.Test.Arm (2542af41-3d78-596e-ff31-017dbbeacc32), level 5 and every keyword, 256 events at most (etw=)
etw: provider Gala.Test.Arm is 2542af41-3d78-596e-ff31-017dbbeacc32
etw: at 412 ms etwarm_test.exe Gala.Test.Arm/Started level 4 keyword 0x0, count=7, why="armed"
etw: 1 event written to the session, from 1 provider (etw=)
```

- The first line says what was asked for, with the id a name hashed to:
  a run whose provider never appears can then be told from one whose
  name hashed to something the program does not register.
- A line per provider, at its first event, giving the name it calls
  itself by for the id in the lines after it: a run that asked for `*`
  has nothing else to read those ids by.
- A line per event: the uptime the event was written at, in the ms
  the ledger and the event stream count in, so a line of the
  program's own log lines up with what the kernel was asked for
  around it; then the process that wrote it, the provider and the
  event by the names the program gave them, the level and keyword of
  the event's own descriptor, and every field with its own name and
  value (`kernel/src/nt/etw/tracelogging.rs`, the metadata
  TraceLogging ships beside each event). What a field looks like is
  what the program asked for: a string quoted, a FILETIME as a date, a
  GUID as a GUID, an out-type of hex as hex, an array in brackets and
  a struct in braces.
- A line that cannot go on stops where it stopped and says why in
  brackets -- the values ended, a type the decoder does not know, a
  custom type whose length only its own description gives, metadata
  ending mid-field -- and `(the rest was cut to fit)` where it was
  gala's own record size that ended it rather than anything wrong with
  the event. Bytes no field claimed are said too
  (`(+N byte(s) no field claims)`): a length read wrongly must not
  pass as a line that read.
- An event with no TraceLogging metadata is a manifest provider's,
  whose field names live in a manifest outside the program and are in
  no part of the event. Its line is the provider's id, the level and
  keyword, the payload's size, which of the two it was
  (`no field metadata: a manifest provider's event`, or `its field
  metadata does not read`) -- so a reader knows whether to look -- and
  the text those bytes carried (`kernel/src/nt/etw/strings.rs`):
  `strings: "a manifest event's message"`, six of them at most, each
  160 characters at most with `...` inside its quotes where it was
  longer, and `and N more` for the ones the line left out. A string is
  a run of four or more printable characters with a letter or a digit
  in it, UTF-16LE tried before 8-bit so that a program's message is
  not read as its first letter; a quote or a backslash inside one is
  escaped. `no string in its bytes` is a finding and not a failure to
  read: the payload was numbers, so no message was in it. Where the
  record was cut to fit, the line says `strings in the bytes that
  fit`, because the rest of the event never arrived. This is the whole
  reading of such an event -- which field a number belonged to is what
  the manifest would be for, and nothing here guesses at it -- and it
  is what every event a Word startup writes comes down to.
- The closing line counts what the session got, and says so when the
  budget ended the session before the program ended: a run must not read
  as a program that stopped writing when it was the session that stopped
  listening. A session that got nothing says that too, with the reasons
  it can have -- no process under the name `etw_from=` named, no
  provider the session asked for, or no write in reach of the level and
  keyword -- rather than leaving a reader with silence to interpret. The
  filter is named first among them and by the text that was typed,
  because a process that never ran under that name looks exactly like a
  program that wrote nothing.

The program is told of this session the way it would be told of one it
started itself, in the enable callback of each registration, and of
nothing else: the session has no name and its handle is never handed
out, so the program can neither query nor stop it, and a session of its
own is unaffected (a provider's demands are the union of every running
session's, which is what the ledger's rows and `user/etw_test` check).

### Guest files (`dump=`)

The boot option `dump=C:/path,...` (percent-encoded, `/`-separated)
prints files the programs left once the `run=` ones have ended, as
`dump: begin <path> (N bytes)`, one `dump:` line per line, `dump: end
<path>`: a crashing JVM's hs_err file, ChromeDriver's log, ODT's log
directory (`office_install`: `dump=C:/gala/odtlog,C:/Users/Public`). A directory gives
each file below it (4 levels deep), for logs whose names carry a date
or machine name; UTF-16LE text (a byte-order mark, or ASCII's zero high
bytes) is shown as text; a binary file (a NUL in the first 4 KiB of what
the program wrote) is one line with its size and the CRC-32 of its
bytes (`binary, crc32 0x...`), which is what tells a guest's copy of a
package from the copy it was installed from; a missing path is one line
with its status.
A file's padding -- the run of NUL from the last byte the program wrote
to the end of a file it preallocated -- is counted and not printed
(`(4192 bytes, the last 4096 of them NUL padding and not printed)`),
because padding is not an account of anything, and reading it as content
cost two dumps two different ways: Word's diagnostics log is 20 MiB from
its first line on, and its 10 MiB of NUL took a state dump past the cap
xtask gives a dump, so the dump never ended and the four paths named
after it in `dump=` were never printed; a shorter file padded the same
way has its first NUL inside the first 4 KiB, so the binary rule called
the whole file binary and printed none of it. The padding is measured on
the written bytes before either rule runs (`lib.rs::nul_padding`, with
UTF-16 text's run kept to whole code units so a last line's own zero
high byte stays with its line; `statedump_test` leaves 4 KiB of it after
its note).
A run cut short never reaches this step -- it prints after the `run=`
programs have ended, and a timeout kills a VM whose programs have not --
so the state dump prints the same files as its own last step ("State
dump"). That is where a timed-out `office_word`'s Word logs come from: a
run that hangs is exactly the run that needs the program's own account
of what it stopped on, which is the one thing the kernel cannot see from
outside (`statedump_test` leaves a note on C: and its scenario names it
in `dump=`).
When the scenario fails, xtask writes each dumped file back out under
`target/failed/<scenario>.dump/<path without the drive>` (the verdict
names the directory; it holds that boot's files only, an earlier
failure's are removed first), so a program's own log is read as the
file it wrote. A line is one of these only when `dump: ` is the whole of
what follows the log level: `statedump:` ends in it too, and matching it
anywhere in the line turned a state dump into a guest file named `(NMI`
with every CPU inside it, taking the program's own log of the failure
with it (`dumps_become_files`).
A long dump holds the boot thread in the kernel far longer than the
hang watchdog's 20 s -- `office_word`'s Click-to-Run logs are some 5800
lines -- so each line printed reports progress (`lib.rs::dump_line`)
and a run that dumps megabytes reports no hang. It did report one until
the line said so, which is how a watchdog stops being read.

A program's own logging is an instrument of its own, and the cheapest
one when the program is Microsoft's: Office writes nothing by default
but turns its logs on from the registry, so a `.regseed` beside the
scenario (`user/office_install/uls_logging.regseed`, loaded after
`registry.seed`) sets `EnableLogging` under the user's
`Office\16.0\Common\Logging` and `LogLevel` and `PipelineLogging` under
`ClickToRun\OverRide`, and `dump=` lists the Temp directories the logs
land in. What comes back is the program's own account of its startup.
What does not come with it is authorship: `office_word`'s two ULS logs
are OfficeClickToRun's own, and Word itself writes only its Click-to-Run
client's log, so read the Process column before attributing a line to
the program you asked about. A third-party DLL gala ships beside a
program keeps its own log the same way and it is read the same way:
DXVK's `winword_d3d11.log` and `winword_dxgi.log` are in that
scenario's `dump=`, and the driver features it was given and every
resource it refused are in them, so a graphics failure is read there
-- the one account of it outside the kernel's sight -- before anything
is inferred from gala's own rows.

### Machine snapshots

xtask's whole-machine snapshots (`xtask/src/snapshot.rs`; WORKFLOW
"Machine snapshots") leave:

- in the saving run's log `xtask: snapshot: saved <name> at <line> in
  <s> (<n> MiB of memory and devices, gzip; disk <n> MiB on the host)
  into <dir>`, or `not saved: <why>` (the QMP command and QEMU's error)
  or `not taken: <line> never came in the serial log`; the run fails
  without its snapshot;
- in the snapshot: `manifest` (scenario, time, the line, QEMU, machine,
  sizes, each boot file's SHA-256) and `serial.log`, the run's log up to
  the save (what led there);
- in a resumed run's log `xtask: snapshot: resumed <name> (scenario,
  taken at <line>, <age> ago) in <s>, on its own disk layer <path>`; a
  resume that fails says why with QEMU's standard error, a refused one
  names every difference from the build it needs;
- a failed resumed run keeps its disk layer and says where.

### Hot swaps (not a real run)

A run resumed with `--hot-swap-unsafe` (WORKFLOW "Hot swapping DLLs into
a snapshot (at your own risk)") says so everywhere a result is read:

- xtask: a banner on standard error before and after the run; per DLL
  `xtask: hot swap <dll>: N patched function(s), ...` with a line per
  patched function (sizes, and why when it changed only through data it
  reads), new function and copied data, and notes (a static's initial
  value that differs, new exports); per other changed or new module
  `xtask: hot swap <name>: ... replaced whole` or `new in this build:
  added as <path>` with why it is not patched; a refusal before the
  boot names the symbol; the resume's line names the plan; the verdict is `hot-swapped
  (not a real run): ...` and the exit status 3, never a pass.
- the guest's log: `hotswap: NOT A REAL RUN: ...`, how many threads were
  stopped, per DLL the processes, blob and fixups, the file replaced,
  per process where the image and the blob are, per function its RVA,
  size and blob offset, then `hotswap: applied: <dll> ...`; per file
  record `hotswap: <path>: replaced whole (<n> bytes, was <m>; no
  process maps it): <reason>` or `hotswap: <path>: added (<n> bytes
  ...)`, then `hotswap: applied: <name> (replaced|added whole as
  <path>; ...)`; or
  `hotswap: refused: <why>` (a changed function on a stack names the
  thread, the process, the stack slot and the value; a whole file a
  process maps names the process and xtask's reason; a mapping that is
  not the snapshot's build names its headers; a failed step names the
  process and what failed, then everything done is undone) and `the
  programs go on unpatched`.
- the event `{"ev":"hotswap","result":"applied","dll":..,"processes":..,
  "patched":..,"blob":..}`, per file `{"ev":"hotswap","result":
  "applied","dll":..,"file":"replaced"|"added","bytes":..}`, or
  `"result":"refused"`, whatever the mask;
- the ledger entries `hotswap` ("DLL hot-swapped into running programs
  (not a real run)", detail: functions patched; "file replaced or added
  whole in a resumed machine (not a real run)", detail: bytes), so
  `target/report/` shows them;
- `this run was hot-swapped (<dlls>): not a real run` in every crash
  report and state dump after the swap;
- triage's second line: `HOT-SWAPPED, NOT A REAL RUN ...` (or `hot swap
  asked for and refused`).

### Crash record across reboots

`kernel/src/crash.rs` (ROADMAP R4): a panic writes its message, the
backtrace and the flight recorder's last 48 records to the crash area
(the last 16 sectors of a version 2 volume, `fs::volume::CRASH_SECTORS`:
`GCRASH\0\x01`, length, CRC-32, the text) with `disk::write_in_panic`,
which never waits (a busy device means no record). The next boot that
mounts the volume prints it (`crash: ...` lines) and clears it. It stays
on the machine (privacy by design). Scenario `crash_record` (two boots:
`crashtest` panics on purpose, then the record is printed).

### Clock checks

A TSC calibrated wrong (under host load: the vCPU descheduled during
the calibration window) makes guest time run fast: sleeps end early and
the watchdog reports CPUs "stuck". Design: ARCHITECTURE "Interrupts and
time". What it leaves behind:

- `tsc: <rate> from <source> (<reference's rate>; measured <rate>),
  <how>; <what CPUID says>; APIC timer N kHz`, the phase `tsc_mhz` and a
  `clock_cal` event: how the TSC was calibrated. The source is `CPUID`
  where the rate it states is used, else the reference (`HPET`, `ACPI PM
  timer`, `PIT`). How: `N samples of M (n paused, n outliers), spread x%`
  (bracketed samples against the reference, their median); `one short
  sample, which agrees with CPUID`, where CPUID states the TSC's and the
  APIC timer's rates (leaf 0x15, or the hypervisor's 0x40000010 of KVM,
  VMware and galavm) and a sample of 2 ms agrees with both: then they are
  used as stated (`"confirmed":true` in the event, with `samples` 1 and
  `used` 0); or `carried over by the kernel handover, not measured`. A
  warning that says `UNRELIABLE: too few good samples of M, the best one
  used` is a calibration to doubt (`"reliable":false`). `calstall` and the
  recalibration of a wrong clock always measure in full.
- A kernel thread checks the cycle counter (the TSC; aarch64's generic
  counter) against the RTC (the CMOS RTC; the PL031) after boot and
  recalibrates when they disagree: `clock: RTC check: agrees` or `clock:
  WRONG`, and `clock_wrong` / `clock_recalibrated` events.
- xtask (`xtask/src/clockcheck.rs`) times every `uptime_ms=` mark against
  the host, in a thread of its own that reads the serial log every 20 ms:
  `xtask: clock: <source>: guest N ms over host A..B ms` (the mark's poll
  window) or `xtask: clock: WRONG: ...`; a `clock: recalibrated:` line
  starts the marks again (the guest's time until then was known wrong).
  The triage reports both, and a failure in a boot whose clock was wrong
  says so in its verdict.
- Every boot ends with `xtask: vm time: <run> run of <wall> wall (<w>
  waiting for a host CPU)`: what its time limit counted
  (`xtask/src/vmtime.rs`); a timeout says which limit it hit.
- Scenarios `clockcal_test` (host CPUs kept busy, `calstall`),
  `clockcal_recal` and `arm_clock` (`calwrong`).

### Early boot

A boot that dies before or without a panic (an AP that triple-faults
resets the machine: ARCHITECTURE "Processors") would leave a serial log
that just stops and a QEMU exit status of 0. Every boot test records,
always on and cheap:

- **QEMU's side** (`xtask/src/telemetry.rs`), next to the image
  (`target/<profile>/<image>.*`): `.qemu.log` (QEMU `-d
  cpu_reset,guest_errors -D`: each CPU reset with its registers, "Triple
  fault", bad guest accesses), `.bios.log` (SeaBIOS's debug port 0x402:
  the CPUs it counted, the boot device), `.phases.log` (the phase
  markers below). After the run, `xtask:` lines end the serial log (and
  so the failed log): how QEMU ended (status 33 / 35 = the kernel's exit
  codes; 0 = a reset or power-off without them, which with `-no-reboot`
  is what a triple fault looks like; a signal; a timeout), the vCPUs QEMU
  created (QMP `query-cpus-fast` on a socket in the temp directory), the
  host's load average and available memory at start and end. After an
  abnormal end (not 33/35, not stopped by xtask) also the last 12 phase
  markers and the last 30 lines of QEMU's log.
- **What the mount replayed, and in how long**: `persist: replayed
  59257 changes (0 skipped) in T ms, N of M KiB of log` for C:'s change
  log and `persist: replayed 163819 registry changes (0 skipped) in T
  ms` for the registry's. The boot holds each subsystem's lock and
  takes no preemption across these, so a replay that grew slow is
  indistinguishable from a hang without the time: the registry's was
  2.1 s for an installed Office before its arena stopped scanning for
  free slots (ARCHITECTURE "Registry"), and the only thing that had
  reported it was a hang watchdog line under a busy host.
- **Where a log stopped being replayed, and why**: `persist: the change
  log ends at byte N of its area at a record that does not check out
  ...` when C:'s log ends at a record of its own generation that fails
  its checks (a torn last write, damage, a newer format's record, a
  length past the area), rather than at zeros or an older log's bytes.
  A replay count smaller than expected with this line names the offset
  to read with `cargo xtask disk-files`. The registry's: `persist: the
  registry's log ends at byte N of M at a record that does not check
  out; the rest is cut off`.
- **Why C: is not kept although the disk holds something**: `persist:
  C: is not kept this boot: <why>; the disk is left as it is ...` (an
  error line; why: the volume's superblock and its copy do not check
  out, a newer layout version, a disk smaller than the volume, or a
  whole disk that holds no gala volume and is not blank), with a
  `volume refused` event whatever the mask (`"why":"damaged"`,
  `"newer"`, `"shrunk"`, `"not blank"`) and the desktop's notice
  (`desktop: session N told: C: is not kept on the disk: ...`). What
  the mount repaired or kept: `persist: C:'s superblock did not check
  out (...): mounted from its copy, which was written back to sector
  0`, `persist: C:'s superblock copied to its second place`, `persist:
  the disk has N sectors, more than the M C:'s volume was made on ...`,
  `persist: the superblock's repair was not written` / `the
  superblock's copy was not written` (a disk that failed the write).
  Why a disk was formatted: `persist: formatted the disk (a blank
  disk)` or `(gala's C: partition, which the installer made, held
  none)`.
- **CPU count**: xtask compares the kernel's `smp: N CPUs online` with
  the vCPUs it asked for (2, or 1 for `onecpu_*`); a boot short of CPUs
  is booted once more (not with a disk), and a failure on one says first
  `VM got 1 of 2 CPUs (host overloaded?)`.
- **A firmware crash**: EDK2 crashing before the kernel (aarch64's
  `Synchronous Exception at ...` dump on the serial log, x64's `!!!! X64
  Exception ...` on the firmware's debug log `.bios.log`) hangs in its
  assert loop until the run's limit, with no boot phases. xtask
  (`telemetry::firmware_crash`) finds it and the failure says first
  `the firmware crashed (<exception> in <module> (<ESR line>); <ASSERT
  line>)`, with an `xtask: the firmware crashed before the kernel:` line
  in the serial log's telemetry.
- **Boot phase markers** (`arch::bootphase`): one line per step on
  debug-console port 0x403 (the event stream has 0xe9), lock-free and
  allocation-free, written only where something takes them: under QEMU
  (TCG or KVM) and in galavm on Linux and on Windows, whose `--phases
  <file>` keeps them. The kernel knows by the hypervisor's name in CPUID
  (`bootphase::WITH_PORT`; on a PC that port may be the chipset's).
  `phase <name> cpu <APIC id> tsc <TSC>` for entry, boot_info, xsave,
  gdt_idt, memory_map, frames, paging, apic, tsc_mhz, sched, smp_start,
  `ap_online <index>` (from each AP), smp_done, pci, acpi, drivers, manifest,
  boot_volume, program (each `run=` program), boot_ok. The last line is
  how far the boot got, even when the machine reset before the serial log
  said anything. The difference of two lines' `tsc`, divided by the
  number of the `tsc_mhz` line, is the time between them in microseconds.
- **Faults**: every CPU exception in kernel mode first writes `fault
  <vector> rip <addr> error <code> cpu <id> tsc <n>` to the phase port,
  then panics as usual; a double fault runs on its own IST stack
  (`gdt::IST_DOUBLE_FAULT`) and goes the same way. A panic writes `panic
  cpu <id>`. Before the IDT is loaded (the first few hundred
  instructions) a fault still triple-faults: the last phase is then
  `entry` or `boot_info`.
- **The disks** (ARCHITECTURE "Disk"): each disk the drivers found,
  with the number it got (`disk: NVMe at 00:04.0 ...: disk 2`), each
  device found and not used with why (`not usable: ...`, `no ATA
  disk`), then the list (`disk: 4 disks: 0 virtio-blk (16 MiB), ...`,
  or `disk: no disk`); each disk's NT names, size and model and its
  partition table (`disk 1: GPT read: 2 partitions`, `disk 1: no
  partition table (RAW)`), and with more than one disk the one C: is
  kept on (`persist: C:'s disk is disk 1 of 2, ...`). A program that
  finds no `\\.\PhysicalDriveN` it expected reads here whether the
  device was there, was refused, or was numbered otherwise.
- **Disk completions and queues**: each NVMe and AHCI controller's
  line says how its completions are noticed (`completions by MSI-X`,
  `by MSI`, `by INTx` with the route and the I/O APIC entry: `no MSI
  capability: completions by INTx, 00:03 INTA -> GSI 10 (level, active
  high, link LNKC): GSI 10 (I/O APIC 0 pin 10), vector 0x4a, ...`, or
  `polled` with why: `no MSI capability, and the firmware's _PRT routes
  no INTA for it`, `no MSI-X`, `(diskpoll)`; `diskintx` takes the line
  even where MSI is there), each disk's line its queue depth (`queue depth 8
  (NCQ)`, `queue depth 8, MSI-X entry 2`). A completion only the
  1-second watchdog found warns `disk N: a completion found after 1000
  ms without its interrupt (K so far; the controller took I
  interrupts)` (a lost or unrouted interrupt). A reset or timeout names
  the registers and each command outstanding (`disk: NVMe: <why> (CSTS
  ..., CC ...; 2 outstanding: slot 0 read LBA ..., ...)`, the same for
  AHCI with PxCMD/PxIS/PxTFD/PxSERR/PxSACT/PxCI), a failed command its
  status (`... in slot 3 failed (queued): status 0x51, error 0x04 ...`).
  The end of a run has a line per disk (`disk 0: completions MSI-X,
  queue depth 8 (at most 8 at once), R requests (X us each on the
  device on average), W waits for the disk, I interrupts on its
  controller (V counted on its vectors), B completions found by the
  watchdog; N device resets, M requests posted again (all disks)`), the
  state dump one per disk (`statedump: disk 0: NVMe (completions MSI-X),
  5 of 8 slots free, 3 on the device; waiting: slot 0: thread 41 ...`):
  a program stuck on a disk read says there whether its request is on
  the device and whose it is. `diskpoll` polls every controller, to tell
  an interrupt's fault from the driver's.
- **SMP detail** in the boot log: Limine's MP response (count, BSP, each
  APIC id), the MADT's enabled CPUs and which of them the bootloader did
  not start, how long start-up took, CPUs the kernel started itself.

### galavm's lines

galavm (ARCHITECTURE "galavm", WORKFLOW "galavm") says what it did in
lines of its own, each beginning with `galavm:`, on its standard output
among those of the kernel's log and in the order things happened
(`galavm/src/output.rs`). Why it failed (`galavm: error: ...`, exit
status 2) stands on standard error too.

- **The start**: `galavm: <tree>: kernel at 0x... (physical 0x...), N
  modules; loaded in N ms; answered <requests>` when the tree has been
  read, its digests checked and all of it put into the machine's memory;
  `galavm: a request galavm does not answer: 0x... 0x...` for each other
  request the kernel makes of its bootloader (their magic numbers); and
  `galavm: WHP: N processors, N MiB, entering the kernel at 0x...`
  (`KVM:` on Linux) right before the kernel's first line.
- **The processors** (on Windows), a line each when the machine ends:
  `galavm: WHP: processor N: ran T ms, T ms of it the hypervisor's: N
  <kind> in T us, ...; N exits served here in T ms, N of them halts`. The
  hypervisor's part is by what the guest did to need it, costliest first
  (`page invalidations`, `control registers`, `port I/O`, `halts`,
  `CPUID`, `MSRs`, `pending interrupts`, `emulated instructions`, `nested
  page faults`, ...: `WHvGetVirtualProcessorCounters`); the exits served
  here are the times the guest left for galavm, with the time that took.
  The guest's clock runs on through both, so the kernel's `nt:` and
  `stats:` lines count them as the kernel's own time, and only these
  lines tell the two apart.
- **Memory** (on Windows), when the machine ends: `galavm: WHP: gave the
  guest N MiB in T`. The machine gets all of its memory in the background
  from its start (`whp::Filler`), as a page the guest touches first makes
  it leave for Windows. `(the rest comes page by page, when the guest
  first touches it: <error>)` after it: Windows gave no more, and the run
  was slower for it. No such line: the machine ended first.
- **Disks**: at the start `galavm: disk: <file>: N MiB`, with `, new` for
  a file galavm made and `, read-only: this program may not write the
  file`. When the driver resets the device or the machine ends: `galavm:
  disk: <file>: reads N (N MiB) in T ms, writes N (N MiB) in T ms,
  flushes N in T ms, N failed; woken N times`, the times being the host
  file's and `woken` how often the disk's thread had gone to sleep before
  a request came. A request the file failed is `galavm: disk: <file>: at
  byte N: <error>` (the first eight; the guest gets an I/O error).
- **The network**: `galavm: net: <address> is the machine's port N` for
  each `--net-forward` (with the port that was free, where 0 was asked
  for) or `cannot listen at <address>: <error>`; `this computer's DNS
  servers: ...` when the guest first asks one and when they change; `no
  connection to <address>: <error>`; `the guest may not connect to
  <address>` and `the guest may not send to <address>` for what `--net`
  keeps from it (twenty of either sort at most). When the card stops:
  `galavm: net: N frames from the machine, N to it; N connections out (N
  failed), N in, datagrams from N ports; N KiB sent, N KiB received; N
  not let through, N datagrams dropped; slept N times`. The kernel's side
  of it at the end of a run (`net::log_stats`): `net: N frames received,
  N sent, ... N polls`, `net: the card interrupted N times` (or `no card
  interrupts: any is polled every millisecond`) and `virtio: devices told
  of new buffers N times, spared N times`, of which the second should be
  by far the larger while there is traffic.
- **What the guest wanted and galavm does not have**: `galavm: port
  0x...: a read of N byte(s) to a port galavm does not model (all ones)`
  or `a write ... (ignored)`, once for each port and direction; on KVM
  `galavm: MMIO read of N byte(s) at 0x...: nothing there (all ones)` (on
  Windows such an access ends the machine, with the address and the
  processor's registers in the error); `galavm: input: ...` for a command
  of the keyboard controller, the keyboard or the mouse (the first
  sixteen); `galavm: virtio N: refused the driver's features ...`;
  `galavm: pci: the guest moves a BAR ...`; `galavm: pointer: the guest
  leaves it to whoever shows the screen, WxH ...`, or that it draws it
  itself from now on (without the first line, and the kernel's `display:
  the host draws the pointer`, it is in the picture and trails the hand).
- **The end**: `galavm: the guest restarts the machine: it ends here`, or
  `galavm: window closed, the machine ends: N s, N looks at the screen, N
  with changes, N pixels painted; input: N key events, N mouse events, N
  dropped, read by the guest after A/B/C ms` (the middle one, what 95 of
  100 took at most, the worst; so are all the times here). Before it,
  `galavm: window: N moves of the pointer, one every ...; N inputs
  answered: the change noticed after ..., its picture gone after ...; a
  picture was read from the screen in ..., painted in ...`. Closing the window ends the program at once: the processors',
  the memory's, the disks' and the network's last lines are then missing,
  and only a machine that ends by itself has them.
- **Remote Desktop clients**: `galavm: rdp:` lines (ARCHITECTURE
  "galavm"). For "it is slow", a client's last three: moves one every 100
  ms and more are the client's own doing (mstsc's); a change noticed late
  is the guest's, or, with many inputs, the 60 pictures a second; a long
  time to code is a big change; a long time taken by the line is the
  line.

### Screen

The firmware's framebuffer is described at boot (`lib.rs`,
`log_screen`; ARCHITECTURE "The firmware's framebuffer"):

- `framebuffer: 1280x800 XRGB8888 (32 bpp: red 8 at 16, green 8 at 8,
  blue 8 at 0), pitch 5120 (5120 for the pixels)`: the mode in use, the
  format it is drawn as with its masks, and the pitch against what the
  pixels need (a larger pitch is padding); `..., given, unused
  (noscreen)` under `noscreen`.
- A mode gala cannot draw: a warning with its raw fields and the
  reason, `framebuffer: 1024x768 8 bpp, masks [...], model 1, pitch
  1024: not drawn: 8 bits a pixel (gala draws 15/16, 24 and 32); the
  console stays on the serial port`; no framebuffer at all:
  `framebuffer: none provided (...)`.
- `framebuffer: 30 modes offered: 1280x800, 640x480, ...` (a mode not
  of 32 bits a pixel carries its bpp, `1024x768x16`; one gala would
  refuse is marked `!`), or that the bootloader lists none.
- `framebuffer: EDID BOE product 0x0a1c "NE160QDM-NY1" (2023, EDID 1.4,
  DisplayPort, 8 bits a colour, 34x22 cm), preferred 2560x1600 at 120
  Hz` (no serial number), `no EDID from the firmware`, or a warning when
  the bytes are not an EDID.
- `framebuffer: 1280x800 in use: ...`: the mode against the screen's
  own (native; not native, and which `resolution:` would choose it; the
  largest offered when no EDID says).

The hardware report's `[display]` section holds the same, in full.

The kernel's screen console mirrors the serial log on the framebuffer
with `bootlog`, and in the server profile below the fort, which stays;
`cargo xtask screenshot [--uefi] [--at 1,3,5] [--name N] [kernel
cmdline...]` saves PNGs at chosen times in `target/screenshots/`
(WORKFLOW "Screenshots"). A picture of a moment nobody can name in
advance is the kernel's to ask for instead ("Hooks").

A visitor from a browser (`galavm --share`, ARCHITECTURE "Sharing with a
browser") leaves `galavm: share:` lines in the same log. What they answer:

- it never connects: `<address> is <address> outside, says <server>`, one
  a server that answered (none: no way out, or STUN is blocked), whether
  this side's network `shows everybody another address`, `the reply is
  in: the visitor may be at ...`, and after 45 s the reason, naming the
  side whose network is in the way or whether anything arrived at all;
- it connects but does not open: which code was typed, and wrong ones;
- it is slow or ends: the last line has the reason, the pictures and
  their KiB, and `the line: <Mbit/s>, <ms>` as measured from what the page
  said it had drawn.

`share?` on the monitor says where a visit is now.

### Benchmarks

`user/bench` (one program, unchanged on Windows) prints `bench: <name>
ns_per_op <n>`; `cargo xtask bench [bench-windows.txt]` writes
`target/report/bench.json` and a table next to Windows' numbers
(ROADMAP P1). `user/iobench` prints the same lines for files and the
network, ending in `iobench: done` (or `iobench: <what> failed: <error>`,
exit status 1; WORKFLOW "Benchmarks"). Method and numbers: docs/PERF.md.

## Open gaps

What failures still leave unexplained, ranked by the time they cost.

| Gap | What is missing | Would explain |
|---|---|---|
| Program output shares the serial port | an `out` event per write with the pid, or a second serial port | tests matching a program's lines alone |
| Crash reports show stack words only | a real stack walk (unwind data or frame pointers) and export names (nearest exported symbol) | where in a program or DLL it died |
| "address space still referenced" | who took each reference (a per-reference tag or backtrace in debug builds) | which object leaks the space; the holders are printed, the triage names the leak |
| History covers only test/boot-test | `XTASK_REPEAT` boots and um-test in `history.jsonl` | flakiness found by repeats and in gala-um |
| Flight recorder kinds | context switches, page faults, interrupts | what a CPU did just before a hang |
| Crash record | symbols (addresses only now), the screen (a blue screen with the record) | a panic on a machine without serial |
| Event stream (OT2's list) | an entry event for every system call (only waits have one); trace context propagated across processes and IPC (OT3); a time on serial lines; the boot's wall-clock start (guessed from the log's modification time) | cross-process traces, calls that never return |
| Event stream, tools | process-relative times; user-address symbolization from the image events | user addresses without manual lookup |

## Planned facilities

### Visualization: a live view of hot paths and transactions

The goal: watch a running gala (a QEMU boot, later real hardware) the
way state-of-the-art observability dashboards show a distributed
system: where the time goes (hot paths, impact = time x occurrences),
over time, and which "transactions" (causal chains across threads and
processes) are slow, with each step's owner and caller. Three layers,
standard tools first, gala's own views only where gala knows more,
and under them one way to query a run.

**Querying a run: one path for people and agents** (ROADMAP OT6,
next). Every session working on gala, a person's or an agent's, reads
a run's data the same way, so a finding is a query anyone can rerun
against the same run instead of a one-off script over the serial log:

- **The tool**: otel-desktop-viewer (Apache-2.0, one Go binary with
  DuckDB inside), pinned. It takes OTLP traces, logs and metrics on
  :4318/:4317, keeps them in one DuckDB file (`--db`), shows them on
  :8000, and answers from the command line: `services`, `traces`,
  `trace`, `span`, `logs`, `metrics`, `attributes`, and `query <sql>`
  (read-only SQL over its `spans`, `logs`, `metrics`, `events` and
  `links` tables); `skills` prints its own guide for agents. It does
  not take profiles (HTTP 404 on `/v1development/profiles`): profiles
  stay with Perfetto and, later, Pyroscope.
- **Every run leaves a database**: a boot-test, locally and in CI,
  writes its run's DuckDB file next to its log
  (`target/events/<scenario>.duckdb`), kept with a failed run like its
  log, so querying needs no setup and a CI failure is queried on the
  developer's machine.
- **Two commands**: `cargo xtask observe <scenario | file.duckdb>`
  opens the viewer's UI on a run; `cargo xtask query <scenario |
  file.duckdb> '<sql>' | --std <name>` answers without a UI (what an
  agent uses). Standard queries are named and documented: errors by
  NTSTATUS, system calls by total time with p95, one span's subtree,
  the slowest hand-offs, a thread's timeline.
- **The rule**: a conclusion drawn from a run's data quotes the query
  that gave it (in the PR, the ROADMAP item or the ledger entry).
  Reading the serial log stays the fallback for when the export itself
  is what failed (the triage block, `target/failed/`).
- **OTLP is the contract, not the tool**: xtask sends standard OTLP
  and the viewer is one reader of it; replacing it (it is young, one
  maintainer) changes the two commands, not the kernel or the
  exporter.

1. **Live, on the standard stack** (ROADMAP OT6, after the query
   path): a streaming export
   (xtask follows the debug console, or the kernel's per-CPU rings,
   and posts OTLP batches every second) into an OpenTelemetry
   Collector feeding Grafana's stack: Tempo (traces), Pyroscope
   (profiles), Loki (logs), Prometheus (metrics), for what the viewer
   does not do: long runs, trends across runs, profiles, dashboards.
   `cargo xtask observe --stack <scenario>` starts the stack (a compose
   file in `tools/observe/`, pinned images) and the boot, with
   provisioned dashboards:
   - **Overview**: processes and threads alive, CPU by process (the
     samples), system calls and waits per second, the ledger's new
     entries, crash reports, IPC throughput.
   - **System** (Task Manager's Performance tab, Process Explorer):
     per CPU its busy share split into user, kernel and interrupt
     time and what ran there (process and thread per CPU over time);
     per process CPU, commit charge and working set, threads, handles,
     I/O bytes, context switches; per thread its start address, state,
     times and a sampled stack. Exact numbers from the kernel's own
     accounting (metrics), not from samples: the kernel and user time of
     every thread and the idle, kernel and user time of every CPU
     (ARCHITECTURE "Processor time"), which NtQuerySystemInformation
     (SystemProcessorPerformanceInformation, SystemProcessInformation)
     and ThreadTimes report too, so real Task Manager and Process
     Explorer show it inside gala. Still needed: the time of interrupts.
   - **Hot paths**: flame graphs of the samples (Pyroscope; kernel
     samples carry whole stacks, user-mode ones their leaf until they
     are unwound), filterable by process, thread and mode, and a "from
     the trace" jump (each sample links its thread's span).
   - **Impact table**: per system call, wait object, function and IPC
     channel: count, total time (impact), p50/p95/max, and a sparkline
     of when it happened, sorted by impact (derived metrics).
   - **Service map**: processes as nodes, IPC as edges (pipes, sockets,
     completion ports) weighted by messages, bytes and hand-off
     latency (Tempo's service graph from the link spans).
2. **Deep timeline, Perfetto** (ROADMAP OT6): `cargo xtask perfetto
   <events.jsonl | scenario> [--out FILE]` writes a boot as a Perfetto
   trace (Chrome's JSON trace-event format; default
   `target/events/<scenario>.perfetto.json`): a track per process and thread
   with system calls and waits as slices (the wait's object named),
   CPU samples as on-CPU marks, and **flows** (arrows) for causality:
   process creation, pipe data (write to the read that took it),
   completion packets (post to dequeue). ui.perfetto.dev opens it
   offline; it answers "what exactly happened in these three seconds"
   with every thread side by side.
3. **gala's own analyses** (in xtask, shown in both): what only the
   kernel's view gives:
   - **Transactions**: a chain of work linked across threads and
     processes ("data from", "completion of", "created by", later trace
     context carried in the TEB): a child's Mojo ping, the browser IO
     thread's read, the UI thread's answer. Each step has its **owner**
     (process, thread, module/function from the samples) and its
     **caller** (the step before it). Each chain gets a
     **critical-path** breakdown: on CPU in X, queued in port Y, blocked
     in write Z, waiting for object W (OT1's "slow pipe data" and "slow
     completion" lines are its first form).
   - **Impact ranking** with a time axis: "time x occurrences" per key,
     and its histogram over the boot, so a burst and a steady cost are
     told apart.
   - **Gaps and failures in context**: the ledger's entries, crash
     reports and state dumps placed on the timeline and on the spans
     they happened in.

**Volume: what is sent, and how it is sampled.** Each signal keeps its
cost bounded in its own way, and every reduction is visible (the
observability rule: a dropped or sampled-out item is counted, never
silent):

- **Metrics are never sampled; they are aggregated.** Counters and
  histograms (per CPU, process, thread, system call, wait object, IPC
  channel) are kept in the kernel and exported once per interval: the
  cost is fixed whatever the load. A Task Manager view, call rates and
  latency percentiles need nothing else. High-frequency events
  (system calls, waits, pipe writes) become metrics first, and spans
  only when sampled.
- **Exemplars join the two**: each histogram bucket keeps a few
  sampled spans' ids (OTel exemplars), so a p99 bar jumps to a trace
  that was actually that slow.
- **Traces: one decision per transaction, made at its root and carried
  with it.** The decision travels in the trace context (W3C
  traceparent's sampled flag, the TEB slot, across process creation,
  pipes, ALPC and completion ports), so a chain is kept whole or not at
  all. Head sampling is a ratio per root kind (a system call from a
  given process, a network accept), with the adjusted count recorded
  (OTel's probability sampling in tracestate) so the backend can still
  scale counts.
- **Decide before the cost**: recording everything and choosing at the
  end (a collector's tail sampling) spends the most on what is thrown
  away: at millions of transactions a second most of the work would
  be discarded. A rule decides where the item is made, before it is
  formatted or buffered, one of three:
  - **drop**: counted only (a per-CPU counter and a latency histogram
    bucket: the metrics), nothing formatted, buffered or sent;
  - **keep**: recorded and exported;
  - **watch**: recorded provisionally and kept only if it turns out
    failed or slow.
  A single-span item (a system call, a wait, a fault) costs nothing to
  watch: the kernel already notes its start (accounting), and at its
  end status and duration are known where it ends, so "keep if failed
  or slower than X" is a comparison there, with nothing buffered; it
  can apply to every call. Only a multi-span transaction (a chain across
  threads and processes) has to be held until its root ends, so
  "watch" for a chain is itself a head decision with its own ratio,
  carried in the trace context, and only watched chains take ring
  space (a full ring drops and counts, as the profiler's does).
- **Failures are never sampled out.** Unhandled exceptions and crashes
  (with their crash report), a process ending with an error, the
  ledger's unsupported and missing calls, kernel errors and watchdog
  reports, and whatever gala itself finds wrong (`emit_always`, the
  clock check) bypass the rules and the byte budget: rare, and the
  thing one debugs. Error statuses are another matter: many are a
  program's normal control flow (NtOpenKey's OBJECT_NAME_NOT_FOUND for
  keys probed, thousands at Chromium's start; BUFFER_OVERFLOW from a
  size query; WSAEWOULDBLOCK; first-chance exceptions: guard pages, the
  CLR's and V8's own use of SEH). Every error status is counted (per
  call, status and process: a metric, never lost) and kept by default,
  except where a rule calls a (call, status) expected (count only), and
  repeats are limited: the first N of each (call, status, process) or
  (exception code, address) kept whole, the rest counted, as the ledger
  dedupes its entries. Every failure is thus visible: the real ones in
  full, the expected-looking ones as counts with their first examples.
- **Sampling rules**: what is sampled how is a list of rules, the first
  match deciding (a default rule last). A rule matches on the
  transaction's or span's **name** (a glob: `NtWriteFile`,
  `chrome.exe/net*`), its **type** (system call, wait, fault, file,
  IPC, network accept or connect, process start, profiler sample, log),
  the **process** (image name, command-line text, pid) and thread, and
  on what is only known at the end (status: failed; duration over a
  threshold). Its action, per signal: drop, keep or watch (above) with
  a ratio for traces (0 to 1), the watch condition (if failed, if
  slower than X), a profiler
  rate (samples per second for those threads, 0: none), and
  metrics-only (counted and timed, never a span). Examples: every
  failed system call kept; `NtWriteFile` of the console metrics-only;
  1% of `NtWaitFor*` unless slower than 100 ms; Chromium's network
  service at 1000 samples per second, everything else at 100. Each
  kept item carries the rule that kept it (`gala.sampling.rule`, with
  its ratio for the adjusted count) and each rule's matched, kept and
  dropped counts are metrics, so a view knows what it is not seeing.
  The rules are kernel state: set at boot (a rules file the command
  line names) and changed at run time (the `gala` CLI, OT5), evaluated
  where the event is made (the kernel for its spans and samples).
  `events_pid=`/`events_match=` (the system-call stream of chosen
  processes) and `sample_hz=` are the first, fixed forms of such rules.
- **Tail sampling at the source.** The kernel records every span into
  its per-CPU rings anyway (cheap, fixed size, like the flight
  recorder); what decides is the end of the root: a transaction that
  was slow (over a per-kind threshold), failed (an error status, a
  crash, a ledger entry) or was asked for is exported whole, the rest
  only counted. Always record, rarely send; a collector's tail
  sampler is the fallback for streams that leave the machine unsampled.
- **Profiles are aggregated**: per interval, each distinct stack and its
  count (OTLP profiles allow values without per-sample timestamps), so
  the volume follows the number of hot stacks, not `sample_hz`. The
  rate itself stays adjustable (`sample_hz=`, and at run time).
- **Logs**: by severity; a repeated line goes once with a count (as the
  ledger does).
- **A budget**: the exporter has bytes per second to spend. Over
  budget, it lowers head ratios and the profile rate (never the
  metrics), and says so: dropped and sampled-out counts per signal are
  themselves metrics, and the export says what ratio was in force.
- **Defaults: always on, cheap; deep on demand.** A running gala keeps,
  always: the metrics (aggregated, fixed cost: they say something is
  wrong and where), failures (above), the ledger, crash reports, the
  flight recorder (an in-memory ring written out only when something
  goes wrong), and the free watch of single calls (failed or slow).
  Traces (head ratios), watched chains and the profiler are off by
  default and raised at run time, narrowly (one process, one call type,
  for a while), through the rules (the `gala` CLI), when a metric or a
  failure points somewhere: no reboot, no permanent cost. Windows'
  ETW works the same way (a few always-on loggers, providers enabled
  for an investigation).
- Debugging a test boot stays unsampled (`events=`, everything to the
  file); sampling is for long-running systems and the live view.
- **Prometheus: pushed.** Prometheus' own model is pull (it scrapes,
  and a target that stops answering shows as down), but a test boot
  lives seconds (a scrape interval misses most of it) and a gala server
  may sit behind NAT or a firewall. gala pushes: OTLP metrics straight
  to Prometheus' OTLP receiver (Prometheus 3, `/api/v1/otlp/v1/metrics`;
  remote-write as the alternative), no collector or Pushgateway (that
  is for batch jobs) in between. Prometheus runs on the same host as
  the gala it watches, and this is for diagnosing symptoms, not for
  checking availability (a fleet's uptime is another tool's job): no
  heartbeat. A `/metrics` endpoint in the text format stays as an
  option for those who scrape.
- **Anomalies suggest an investigation** (later): the always-on
  histograms give each key (a call per process, a wait object, an IPC
  channel) a baseline (its p50 and p99 over a recent window). A duration
  far outside its own baseline (say 10 times its p99, or the whole
  distribution shifting) flags the key, and the live view or the `gala`
  CLI suggests tracing it ("NtReadFile in pid 1352 takes 40 times its
  usual time: trace it for 5 minutes?"); accepting raises that key's
  rule (keep, the profiler) for a limited time. Once trusted, it can
  switch itself on within a budget (rate, time, bytes), saying so in the
  stream: nothing changes silently.

Order: the Perfetto export first (done), then the live stack, then
transactions as their own view. The kernel side the live view needs
(per-CPU rings instead of the debug console, which costs about 12 us
for every byte that leaves the guest, measured under KVM: "What the
stream costs"; user-mode stacks on samples) is OT2's.

- **Trace context in the kernel** (ROADMAP OT2..OT5): system calls,
  waits, faults, I/O and network as spans in per-CPU rings; propagation
  through ntdll/kernel32, process creation, pipes, ALPC/RPC, IOCP; an
  ETW bridge; an in-guest OTLP exporter controlled from the `gala` CLI.
  Design rules:
  - The kernel writes compact binary records to per-CPU ring buffers:
    fixed size, no allocation, never blocking, with a drop counter. An
    exporter turns them into OTLP outside the hot path (xtask over
    debugcon/virtio-serial; in a running system a user-mode service
    sending OTLP/HTTP). Telemetry must not perturb record/replay (R7).
  - Context propagation is the core: each thread carries a trace
    context (W3C traceparent semantics) in a gala-private TEB slot that
    the kernel reads at system-call entry; kernel work becomes child
    spans; the context follows work across process creation, pipes,
    ALPC/RPC, I/O completion ports and work queues.
  - Windows programs speak ETW: the ETW-to-OTel bridge (EventRegister/
    EventWrite, TraceLogging in advapi32) turns what software already
    emits into logs and spans; later the same for the Linux
    personality.
  - What exists maps onto it: events to span events and logs, `stats:`
    to metrics, crash reports and dumps to logs carrying the trace
    context they happened in; `cargo xtask triage` reads spans.
  - One clock (R1): timestamps from the kernel's monotonic clock, mapped
    to wall time once per export; ring state survives a kernel handover.
  - Sources: the OpenTelemetry specification and opentelemetry-proto
    (Apache-2.0), W3C Trace Context.
- **Trace diffing against Windows**: `cargo xtask diff-trace gala.jsonl
  windows.jsonl` aligns two system-call traces of the same program and
  shows the first divergence (service, arguments, status). The Windows
  side comes from a user-mode tracer (an NtTrace-like tool, or ETW
  system-call events) run by `user/bin/run-all.ps1`; those results are
  black-box behaviour, so this stays clean-room.
- **Sampling profiler, next steps**: a stack for a sample in user mode
  too (unwind data or frame pointers) and folded stacks for a flame
  graph; samples kept in a per-CPU ring for the whole run instead of
  written as they come (each costs its bytes' crossing: "What the stream
  costs").
- **Counters**: context switches and IPIs per CPU, and every counter of
  the closing `nt:` and `stats:` lines queryable while the system runs.
- **Without kernel changes**: QEMU TCG plugins (`-plugin`) count
  executed instructions or basic blocks per address range (coverage and
  a timing-independent profile; needs a QEMU built with plugins,
  Ubuntu's has none); under KVM, `perf kvm` on the host samples the
  guest.
- **Debugger**: a xtask command that boots a scenario with QEMU's
  gdbstub (`-s -S`) and a gdb script, for backtraces and memory in batch
  mode (not built; gala-um processes take `gdb -p`, WORKFLOW "gala-um").
  QEMU record/replay (`-icount shift=auto,rr=record`) to make a failing
  SMP run reproducible.
- **Live introspection channel**: a command channel (second serial port
  or virtio-vsock) with read-only queries (threads and their states and
  CPUs, a process's handle table and VADs, the object namespace,
  counters); later read-write for tests (ROADMAP R7, live mocking:
  inject a fault, jump the clock, swap a device for a wrapper), off
  unless booted with an explicit flag, every change an event.
- **Screen status area**: CPU load, threads, memory drawn by the kernel.
- **Fuzzing**: a user-mode fuzzer program calling services with random
  or mutated arguments in CI (the kernel must never panic on user
  input), and `cargo fuzz` on the host for pure parsers (PE, paths, PE
  resources, registry hives).
