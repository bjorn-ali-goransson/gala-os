# gala-um: the NT layer as a Linux process

gala-um runs unmodified Windows test programs inside one ordinary Linux
process, with gala's real NT layer as their "kernel", and Linux programs
(static and dynamic ELF) with its Linux personality (`kernel/src/lx`),
as the kernel's `lxrun=` runs them ("Linux programs" below). The NT layer is the
same code as in the kernel (`kernel/src/nt`), built with the kernel
crate's `hosted` feature; `kernel/src/hosted` is the host platform and
`um/` the binary. ROADMAP items U1 (the seam), U2 (the host mechanism,
the NT layer in a process) and U3 (gala-um next to QEMU in the suite)
are done.

## Why

A boot test costs tens of seconds, almost all of it building an ISO and
booting firmware under emulation; the program itself runs for
milliseconds. gala-um gives:

- tests in milliseconds, so the whole suite runs on every edit (`cargo
  xtask test` runs um-test before the QEMU boots: a broken NT layer
  fails in seconds);
- host tools on the NT layer: `perf`, `gdb`, sanitizers, tracing,
  coverage (`-C instrument-coverage` works on a std host build);
- runs in any Linux container without KVM or QEMU;
- a second, independent execution of every test: a difference between
  gala-um and the QEMU boot is a bug in one of them;
- a deterministic place for fault injection, simulation and
  record/replay (below).

It does not replace the kernel. Paging, the scheduler, interrupts and SMP
stay tested by the QEMU scenarios; gala-um tests the NT semantics:
objects, handles, waits, files, sections, the loader, exceptions as user
mode sees them.

## Running it

    target/debug/um [options] <program.exe or Linux ELF program> [arguments]

`um` (a thin std binary) calls `kernel::hosted::run`, which does what the
kernel's `run=` does: `nt::init`, the image as `C:\gala\<name>`,
`spawn_from_pe`, wait for the process, the ledger dump; it exits with 0
if the program did. An ELF image goes to `kernel::hosted::run_linux`
instead, the kernel's `lxrun=` ("Linux programs"). Options:

| Option | Meaning |
|---|---|
| `--module=<directory on C:>/<name>=<host file>` | add a file as the kernel's boot modules do (gala's ntdll.dll, kernel32.dll, ... under their `test*` names; a `registry` module seeds accounts) |
| `--dir=<directory on C:>` | the program's directory (default `C:\gala`); a Linux program's path is `/<directory>/<name>` |
| `--lxargs=<words>`, `--lxenv=<words>` | a Linux program's whole argv (argv[0] first) and its environment, as the kernel's `lxargs=` and `lxenv=` (percent-encoded shell words); without `--lxargs=` its argv is its path and um's arguments |
| `--as=system` | the Linux program runs as uid 0 (the kernel's `as=system`; not for Windows programs) |
| `--serial=<host serial line>` | once per line: a terminal device of the host's (`/dev/ttyUSB0`, a pseudo-terminal) as a USB serial adapter plugged in from the start: COM3 and `/dev/ttyACM0` for the first, and so on (`hosted/serial.rs`). Raw mode; the host's ordinary rates; no breaks or line errors. What comes wakes its reader at once (`hosted/arrival.rs`; so for `--card=`). A line whose far end closes is an adapter unplugged. Not with `--record`, `--replay` |
| `--card=<host TAP interface>` | a network card, `eth0` with gala's static address 10.0.2.15/24 and gateway 10.0.2.2; its cable ends at the host's interface of that name (`hosted/wire.rs`), which is made if it is not there. For a way on, the host gives it 10.0.2.2/24 and sets it up. um needs the right to use it: root, or `ip tuntap add <name> mode tap user <user>` before. Not with `--record`, `--replay` |
| `--share=<interface>` | the kernel's `share=`: with `--card=`, `--share=eth0` lets what is behind a program's own interface (`/dev/net/tun`) reach the card's network under gala's address (ARCHITECTURE "Forwarding") |
| `--cpus=<n>` | cap the processor count |
| `--trace` | every system call on stderr (the kernel's `trace`): NT's `trace: pid P tid T NtName(...) -> 0xSTATUS`, Linux's `trace: pid P tid T linux <name>(<six argument registers>) -> <result or -errno (ENAME)>` |
| `--failpoint=<rules>`, `--failseed=<n>`, `--failtrace` | fault injection |
| `--sim=<seed>` | deterministic simulation |
| `--clock=<items>` | clock control (the kernel's `clock=`) |
| `--quota=<limits>` | every process's pool and handle limits (the kernel's `quota=`) |
| `--record=<file>`, `--replay=<file>` | record/replay |
| `--interp` | program code runs in the x86-64 interpreter (ARCHITECTURE "The x86-64 interpreter"), not on the processor: no syscall user dispatch, no SIGSEGV for its faults; ends with `x64emu: <image>: N instructions in T ms (M/s); ...` (and a state dump prints `x64emu: <image> (at a state dump): ...`). Not with `--sim` |
| `--interp-cpuid` | program code runs on the processor, but its CPUID (CPUID faulting, Intel hosts with `cpuid_fault`) and the NT layer's processor features answer with the interpreter's profile: tells an interpreter bug from a path the program takes on the profile's processor (WORKFLOW "The x86-64 interpreter") |
| `--interp-check` | `--interp-cpuid`, single-stepped, each instruction compared with the interpreter's run of it (`interp-check: ... differs ...` lines, a total at the end; `hosted/check.rs`). Slow: a signal per instruction. `--interp-check=<n>`: the steps start after the program's nth system call (all threads counted) |
| `--interp-check-thread=<tid>` | `--interp-check`, stepping only the NT thread `tid` (as `--trace` numbers it); the others run at the processor's speed |

`cargo xtask um-test` builds `um/` and runs every scenario that
`runs_in_um` (below), Linux programs' (`lxrun=`) too, under a deadline of xtask's own (30 s,
`UM_TIMEOUT_SECS`; `run_with_deadline`, not `timeout -s QUIT -k 5`:
WORKFLOW "gala-um") with `--cpus=2` (as the QEMU tests' `-smp 2`), the scenario's
`extra_modules` from `user/bin`, its `args=` (percent-decoded) and its
`clock=` as `--clock=` (`quota=` as `--quota=`), and checks the scenario's expected lines except
those only a QEMU boot has (`kernel_only`: the boot marker, the NMI part
of a state dump and the check that every CPU still ticks after it,
`flight:`, clock calibration lines). `cargo xtask um-test --interp
[filter]` runs them with `--interp` (60 s each, `INTERP_TIMEOUT_SECS`;
a scenario its state dump ends is asked for the dump after 10 s,
`INTERP_DUMP_SECS`), the ratchet `INTERP_PROGRAMS` without a filter,
and also wants the `x64emu:` line (`... (at a state dump):` for those). Debugging recipes
(gdb, signals to ignore): WORKFLOW "gala-um".

## How a Windows program runs inside a Linux process

| Need | Mechanism |
|---|---|
| Images at their preferred bases (exe 0x1_4000_0000, DLLs 0x1_8000_0000) | the frames mapped at the user address; relocated (as in the kernel) when the base is taken |
| PEB, TEB, process parameters, KUSER_SHARED_DATA (0x7ffe0000) | fixed mappings at gala's layout addresses (`nt::layout`) |
| `gs:` = TEB | `arch_prctl(ARCH_SET_GS)` per thread (Linux user code leaves GS alone; FSGSBASE keeps it per thread) |
| NT system calls (`syscall` with NT numbers) | Linux syscall user dispatch (`prctl(PR_SET_SYSCALL_USER_DISPATCH)`, Linux 5.11+; Wine uses the same mechanism): a `syscall` from program code raises SIGSYS; the handler (on `sigaltstack`) fills a `SyscallFrame` from the `ucontext`, nt's own dispatcher runs, and the return registers follow the kernel's SYSRET (rcx = rip, r11 = rflags) or NtContinue's, after the user-return hook (APCs, suspension) |
| CPU exceptions (access violation, int3, divide, illegal instruction) | SIGSEGV/SIGTRAP/SIGFPE/SIGILL fill a `TrapFrame` from Linux's `trapno`/`err` (a page fault has its error code and cr2 = `si_addr`) and go to nt's exception handler: guard pages, demand commit, COW, SEH dispatch through `KiUserExceptionDispatcher` |
| Entering user mode | the thread is sent SIGUSR2, whose handler writes the registers into the `ucontext`, and the x87/SSE/AVX state into its FPU area; returning from the handler loads them all |
| FPU state | `xsave`/`xrstor` act on the signal context's FPU area (the handler runs with fresh FPU state). Before a thread's first entry there is no frame: `xrstor`/`set_mxcsr` then set the state `enter_user` puts in the SIGUSR2 frame, which is otherwise the initial one (MXCSR 0x1f80, registers 0), never the host thread's own registers (inherited at clone, left by host code's SSE memcpy/memset) |
| Threads | one host thread per NT thread and per NT helper thread (timers) |
| Waits | the NT dispatcher unchanged; `prepare_wait`/`wait`/`wake` with a mutex and condition variable per thread. `prepare_wait_until`'s alarms (ARCHITECTURE "Alarms between ticks") end on the host's clock, or the simulation's, not at a tick |
| Suspending a running thread | `Threads::interrupt(id)` ("pass through the user-return hook soon"); gala-um sends SIGURG, whose handler runs the hook only if the thread was in program code (host code reaches it at the end of its system call) |
| Memory, sections | frames of one memfd (below); sections share frames as in the kernel |
| Files | gala's ramfs unchanged; boot modules come from host files (`--module=`) |
| Time | ticks = milliseconds of the host's monotonic clock; the tick callback (KUSER times) on a host thread |
| Networking | `net::tcp` on its loopback interface and, with `--card=`, a TAP interface of the host's as its card, started by `hosted::run`: Winsock over loopback (winsock_async_test) |
| Disk | none (`Storage` reports 0 sectors) |

Host and program code are told apart by address: host code (this
binary, libc, the vDSO) lives at and above `hosted::HOST_START`
(0x5000_0000_0000), which is the prctl's always-allowed range, and
program code is always below it. So the dispatch selector stays at BLOCK
for good: no ALLOW/BLOCK switching, and host system calls (rt_sigreturn
too) just work. NT services run inside the SIGSYS handler; a wait
blocks there on its condition variable.

Each thread clears its signal mask first: a thread created inside a
SIGSYS handler inherits SIGSYS blocked, and a blocked SIGSYS from
syscall user dispatch kills the process. An exiting thread parks for
ever (it may be inside a signal handler).

### Linux programs

A Linux program runs as the kernel's `lxrun=` runs one, through the
same code: `lx::exec::spawn` loads the ELF (a static or static-pie
program; a dynamic one with its interpreter, glibc's ld.so, from C:,
`--module=lib64/ld-linux-x86-64.so.2=...`), builds its stack and auxv
(`lx::stack`) and starts its first thread with personality linux, so
its system calls reach `lx::dispatch` through the same syscall user
dispatch as NT's (`entry::dispatch_syscall` picks the thread's
personality's dispatcher). um-test runs a `lxrun=` scenario with
`--dir=` its directory, `--lxargs=` and `--lxenv=` its `lxargs=` and
`lxenv=`, its other boot modules (glibc's libraries) as `--module=`,
and checks its transcript against the program's expected.txt
(`lx_expect::check_boot`, as its boot test). Its log is the kernel's:
`run: begin <path>`, `run: <path> is pid <n>`, `lx: pid <n> stdout:
...`, `run: end <path>`. A program it cannot start says why:
`lx: exec <path> failed: <why>` (the ELF error with its values, or
`its interpreter <path>: cannot read it (ENOENT)`), then `run: cannot
start <path>: <why>`, and um exits with 2.

What differs from the kernel:

| Need | gala-um |
|---|---|
| The address-space layout | Linux places its stack, mmap area and PIE base below TASK_SIZE, where gala-um's host has its binary (0x5555_5555_4000 without ASLR), libraries and stack. gala-um's Linux layout is Linux's moved down to below `HOST_START` (`lx::mm::LAYOUT_TOP`): stack top 0x4fff_fffe_0000, the mmap area under it, PIEs at 0x3555_5555_5000 (two thirds of the way up, as Linux's); a mapping, hint or image past `HOST_START` fails (`lx::mm::MAP_END`; `lx: exec ... an image ends at ...` for an ET_EXEC linked there). Programs find themselves through auxv, not their addresses |
| FS (TLS) | Linux leaves FS alone when it delivers a signal, so a handler starts with the program's TLS as FS, and Rust's and glibc's thread-locals (errno too) would read program memory. A Linux thread's alternate signal stack starts with a header holding the host's FS (`entry::AltHeader`); each handler first puts it back (RDFSBASE/WRFSBASE, or arch_prctl where the host has no FSGSBASE) and gives the program its own (`PROGRAM_FS`, what arch_prctl and CLONE_SETTLS set) when it returns to program code (`entry::HostFs`). GS is the program's alone and set at once |
| Threads | clone with CLONE_THREAD: a host thread, as an NT thread is |
| Signals | Linux signals are the personality's own (`lx::sigcalls`), delivered on the way back from a system call; another thread's `kill` reaches a running thread through `Threads::interrupt` (SIGURG), as NT's suspension does |
| vDSO | none, as on the kernel (auxv has no AT_SYSINFO_EHDR): libc's clock_gettime and friends make the system call |
| /etc/passwd, /tmp | published as the kernel's boot does (`lx::identity::publish`, `lx::file::tmp_dir`) |
| fork | one process per gala-um: a fork fails with EAGAIN, `lx: pid <p> fork failed: this platform runs one process ...` and the ledger's `"linux fork on a one-process platform"` (`platform::single_process`), never a child mapped over its parent (ROADMAP U4) |

`um --interp` runs a Linux program's code in the interpreter as it runs
a Windows program's (a thread's SYSCALL goes to its personality's
dispatcher; its FS and GS bases come from `set_user_bases` after each
call, `Host::user_bases`); the report line names the binary
(`x64emu: hello_test: ...`). `--sim` and `--interp-check` refuse Linux
programs (their scheduling points and single steps know NT threads
only); `--interp-cpuid` and `--record`/`--replay` (which keep
`--lxargs=` and `--lxenv=`) work.

### Memory

`kernel/src/hosted/memory.rs`: "physical memory" is one 1 GiB memfd
(sparse; `MEMORY_SIZE`). Frames are its pages, handed out by the
kernel's own frame allocator (`mm::init_hosted`); the HHDM is one
`MAP_SHARED` view of it; a user page is its frame mapped with
`MAP_SHARED | MAP_FIXED` at the user address. So owned and borrowed
frames, sections sharing frames, KUSER_SHARED_DATA (one frame mapped
read-only) and copy-on-write (copy a frame, map the copy) work as in
the kernel. `read`/`write` go through the HHDM after checking the page
table (a BTreeMap), like the kernel's. The page table itself is
`arch::soft_space::SoftSpace`, shared with the web platform; gala-um's
`Mmap` mirror places each page in the host process (the web platform's
mirrors nothing: no program code runs on the machine there).

- A page gala-um has not placed yet is mapped with
  `MAP_FIXED_NOREPLACE`: the PEB area (0x7ff0_0000_0000) shares the
  0x7f... band with the host's libraries, which must never be replaced.
- **Fixed layout**: `hosted::fix_address_space` (first thing in um's
  main) turns ASLR off with `personality(ADDR_NO_RANDOMIZE)` and
  re-executes itself (as `setarch -R` does), so the host's libraries sit
  just below 0x7fff_f7.., far from gala's structures, and runs are
  reproducible. The re-executed process is named `exe`.
- **File-backed sections**: ramfs file pages are page-sized,
  page-aligned heap allocations that sections map by address;
  `hosted::memory::Allocator` (um's `#[global_allocator]`) serves
  exactly those from memfd frames, as the kernel heap serves them from
  HHDM frames, and the rest from the system allocator.

### Fidelity details

- **Processors**: gala-um shows the host's CPUs (NT processor n = host
  CPU n, for the contiguous start of the process's affinity), so
  RDTSCP's TSC_AUX and NtGetCurrentProcessorNumber agree; affinity is
  `pthread_setaffinity_np`. A thread without an affinity of its own is
  pinned to the process's processors too.
- **Tick count**: KUSER_SHARED_DATA's tick count (GetTickCount) is
  written by the timer thread, which a loaded host can hold back; a wait
  that ends brings it up to date (`kuser::catch_up`), so a program never
  reads an older tick than the one its timer fired at. Not while
  recording or replaying: whether the page is behind depends on timing,
  and the clock readings it would add would put a replay out of step.
- **Locks**: the kernel's `IrqMutex` spins with interrupts off, where
  the holder cannot be preempted. In gala-um the host may deschedule a
  holder, and spinners pinned to the same CPUs starve it, so
  `lock_contended()` (called in the spin loop) yields.
- **Threads blocked in a system call**: Windows reports such a thread's
  user state at the `syscall`; nt records it while a service runs
  (`thread::set_in_syscall`, by the dispatcher) and NtGetContextThread
  returns it (Go preempts goroutines with SuspendThread +
  GetThreadContext; `context_test`).

## The Platform seam

The NT layer reaches the machine only through `kernel/src/nt/platform.rs`:
traits that encode what NT needs, not what x86 offers ("a user range
became inaccessible" is the trait call; TLB shootdown is the kernel's
business), and `P`, the type that implements them.

| Trait | Covers |
|---|---|
| `Clock` | ticks, monotonic and system time, the tick callback, clock control's requests (R7) |
| `Threads` | spawn (with the thread's `Personality`), current, exit, yield, sleep, `prepare_wait`/`wait`/`wake`, affinity, processor counts, `interrupt` |
| `UserEntry` | system-call handlers (a named dispatcher per personality), the user-return hook, entering user mode, `continue_with`, user exception delivery, FPU state |
| `UserMemory` | frames for sections (the per-space operations are methods of the `UserSpace` type) |
| `Entropy` | random numbers for GalaRandom (RDRAND, or the simulation's seed) |
| `Storage` | the disk (gala-um: 0 sectors) |
| `Display` | the screen |

- `P` is `crate::platform::Kernel` (`kernel/src/platform.rs`, each method
  forwarding to the subsystem) or, with `feature = "hosted"`,
  `crate::hosted::Um`; the address-space types come from
  `kernel::hosted::memory`. The NT layer calls thin inlined functions
  (`platform::ticks()`, `platform::wake(id)`, ...) and gets the data
  types from the same module.
- No other nt file names `crate::arch`, `crate::sched`, `crate::time`,
  `crate::disk` or the frame allocator (`crate::mm::frame`,
  `mm::paging`, `free_frame`, `allocate_frame`, `hhdm_offset`, ...);
  xtask's unit test `nt_uses_the_machine_only_through_platform` enforces
  it. `crate::calendar` is not among them and needs no seam: it reads no
  clock and names nothing of the kernel, which xtask's
  `the_calendar_is_not_a_clock` enforces in turn.
- Both platforms keep a `personality::Dispatchers` table (gala-um:
  `entry::SYSCALL_HANDLER`, the thread's personality in a thread-local;
  ROADMAP LX).
- Core code outside nt that must also run in gala-um (`net`) uses
  `crate::runtime`, which forwards to the same host functions as `Um`'s
  `Clock`/`Threads` (`hosted::sleep_ms` is shared).
- The platform is named by two cfg aliases from `kernel/build.rs`, not by
  a feature: `metal` (the kernel on a machine) and `host_std` (a host
  platform with the standard library: gala-um's `hosted`, or the
  browser's `web`). Code that needs the host's services reaches them as
  `crate::host` (gala-um: `crate::hosted`): `spawn_helper`, `sleep_ms`,
  `threads::{current, ticks, ...}`, `console_print`/`console_write_bytes`/
  `console_emergency`, `report_failure`. Only what is gala-um's own (its
  simulation, `crate::hosted::sim`) names `feature = "hosted"`.
- Under `any(test, host_std)` the kernel's interrupt-disabling
  locks, global allocator, debug console and serial console have host
  stand-ins; `mm::heap`, `sync`, `events`, `console`, `fs::ramfs` and
  `net::tcp` are used as they are.

## What runs in gala-um

`runs_in_um` in xtask: every program's own scenario (`run=<name>.exe`,
or a Linux program's `lxrun=/<dir>/<binary>`) runs in gala-um by
default, so there is no list of passing programs to maintain.
**Invariant: a scenario runs in gala-um with all of its kernel flags or
not at all.** `UM_FLAGS` lists the flags um applies (`qemu_exit`,
`run=`, `args=`, `clock=`, `quota=`, `wlan=`, `lxrun=`, `lxargs=`,
`lxenv=`, a Linux program's `as=`, and `calstall`, which only touches the kernel's clock
calibration); a scenario with any other flag
is left out, and `um_command` refuses to run it, since the program would
run without part of its setup. `um_gap` gives the reason a scenario is
left out; um-test ends with every program scenario it did not run and
why, and the report records it (host tests: xtask's `um_scenarios`).
Excluded:

| Excluded | Why |
|---|---|
| network scenarios (`NET_SCENARIOS`: net_echo, winsock_test, go_http, nginx, nginx_master, nginx_tls, sshd_*, java_http, ...) | they need a network card and xtask's client (a TAP device or host sockets behind AFD would be needed) |
| disk scenarios | no virtio-blk in a Linux process |
| `NOT_IN_UM`: process_test, smprace_test, conpty_test, busybox, cmd_test, go_exec, logon_test, windows_across_test, uipi_test, shell32_test, winevent_test, uia_test, waitidle_test, closewin_test | child processes: one NT process per Linux process |
| `NOT_IN_UM`: system_test, session_test | run as SYSTEM (a boot option), and child processes |
| kernel flags um does not apply: a Windows program's `as=system` (lsa_test, restricted_test, profile_test), `start=` (schannel_test's Nginx), `events=`, `wallpaper=`, ... | the `UM_FLAGS` rule above |
| `NOT_IN_UM`: lx_urgent, lx_urgent_pie | urgent threads are the scheduler's, and gala-um's threads are the host's |
| `NOT_IN_UM`: gui_test, gala_cli, console_window | need a screen (ROADMAP U5) |
| `NOT_IN_UM`: bench | measures the platform: gala-um's numbers are the host's |
| `NOT_IN_UM`: memstatus_test | the booted machine's memory: the firmware's SMBIOS memory devices (GetPhysicallyInstalledSystemMemory) and what the bootloader leaves; gala-um has neither |
| `NOT_IN_UM`: watch_test | hardware watchpoints: the debug registers are a processor's, and gala-um's threads are the host's, which lends them none (ARCHITECTURE "Watchpoints"). A program that arms one is answered with a ledger row rather than a silence |
| kernel scenarios (selftest, fault-*, trace, events) | not program scenarios: they test the kernel itself with kernel flags |
| `LX_FORKS`: the Linux programs that fork (lx_pipe, lx_exec, lx_forkmem, lx_thread, lx_busybox, ...) | one process per gala-um: their fork fails with EAGAIN ("Linux programs") |
| `arm_lx_*` | the aarch64 kernel's runs of the Linux programs: gala-um runs their x86-64 builds (`lx_*`) |
| NT programs that start Linux processes (wsl, wsl_terminal, taskmgr, explorer, linux_menu) | a second process (and a screen for some) |

`NOT_IN_UM` in `xtask/src/main.rs` is the authoritative list, with the
reason for each.

**Comparison with QEMU**: `cargo xtask report` also runs gala-um and
writes `target/report/gala-um.{json,md}`; `gala.md` ends with every
program whose exit status differs between QEMU and gala-um. `cargo xtask
compare gala.json gala-um.json` works too.

## Test tools under gala-um

### Fault injection (R2)

`um --failpoint=<rules> --failseed=<n> --failtrace` takes the kernel's
`failpoint=`, `failseed=` and `failtrace` (ARCHITECTURE "Fault
injection"); they are armed while the program runs. `cargo xtask
fault-test [filter] [--sweep[=frame|net_tx]]` drives it.

- The `heap` point is in `hosted::memory::Allocator` and applies only to
  NT-layer code: a thread-local flag set by `hosted::nt_code` (the signal
  handlers, NT helper threads, `run`) and cleared by `hosted::HostCode`
  around host code that allocates infallibly (thread creation, the
  page-table maps, console output).
- A page-sized NT allocation that finds no frame fails; it never falls
  back to a host page, which `frame_of_heap_page` could not map.

### Deterministic simulation (R5)

`um --sim=<seed>`: one NT thread runs at a time; the seed decides which
at every system call entry and exit, wait, yield and lock release; time
is virtual (it advances only at those points, and jumps to the next
deadline when every thread waits). The run ends with

    sim: seed 7 trace 3145af8e34765682 (214 scheduling points, 110 ms virtual)

and the same seed gives the same trace hash (the system calls, their
threads and results, in order). A deadlock (every thread waits for ever)
ends the run with exit status 4, the seed, each thread's state and the
NT layer's thread dump. Code: `kernel/src/hosted/sim.rs`; design and
limits: ARCHITECTURE "Deterministic simulation"; use: WORKFLOW
"Deterministic simulation".

What program code does without system calls is simulated too:

- RDTSC/RDTSCP and reads of KUSER_SHARED_DATA read the virtual clock
  (the page is inaccessible in the simulation: a read faults, takes a
  step of virtual time and runs single-stepped);
- CPUID traps (CPUID faulting) and hides RDRAND/RDSEED; gala's
  ProcessPrng takes the seed's numbers from GalaRandom (R7);
- a thread spinning in program code for another is preempted at its
  spin loop's canonical point (found by single-stepping it), not where
  the host watchdog happened to interrupt it.

So Go programs repeat from their seed too.

`cargo xtask sim-test [filter] [--seeds N] [--seed S] [--all]` runs
`SIM_PROGRAMS` (the multi-threaded tests: lock_test, kernel32_sync_test,
pipe_test, thread_test, sync_test, keyed_event_test,
kernel32_thread_test, smpsched_test, smpmem_test, iocp_test, apc_test,
..., and go_hello, go_goroutines, go_time, go_gc, go_os, go_exit) under
seeds 1..N (default 4), each twice, and checks the scenario's expected
lines, equal traces for a seed's two runs and, for multi-threaded
programs, different traces across seeds. `--all` runs every gala-um
program; a timing-dependent watchdog preemption (fpu_test's long PAUSE
loops come close) is tolerated outside `SIM_PROGRAMS`. A failure prints
the um command line that repeats it.

### Clock control (R7)

`um --clock=<items>` is the kernel's `clock=` (ARCHITECTURE "Clock
control"): `control` allows the test-only GalaClockControl call;
`freeze`, `rate:<n>[/<d>]`, `advance:<s>`, `system:<UNIX s>` set the
clock as the program starts. The transform sits on the host's monotonic
clock (`threads::raw_ns`); waits look again every 2 ms of real time
while it is armed. Under `--sim` the operations act on the simulation's
virtual clock.

### Record/replay (R7)

`um --record=<file>` writes what the run reads from outside (the boot
time, every reading of the host's clock with the reading thread, the
random numbers GalaRandom hands out) and its settings (program,
arguments, `--sim`, processors, `--clock`, `--failpoint`, `--failseed`,
`--quota`)
to `file`, record by record with write(2). `um --replay=<file>` runs with
the recorded settings (options given override them) and inputs
(ARCHITECTURE "Record/replay"; recordings move between gala-um and the
kernel). The end of the log says what was used:

    replay: replayed 165 of 169 clock, 2 of 2 random, 1 of 1 boot time records; 0 inputs live

Without `--sim` a thread gets its own recorded clock readings whatever
the interleaving, but the interleaving itself is the host's (helper
threads may read the clock more often than recorded: those readings are
live). With `--sim` a recording is a whole repro: seed, processors,
flags and random numbers. `cargo xtask replay-test` (part of `cargo
xtask test`) records `REPLAY_PROGRAMS` twice and replays them, live and
under `--sim`.

### State dump

SIGQUIT prints the threads part of the kernel's state dump (every NT
thread's system call and wait, the ledger; docs/OBSERVABILITY.md "State
dump"); um-test sends it itself (`run_with_deadline`) to a program still
running at its deadline, and SIGKILL `UM_DUMP_SECS` later.

## Limits and open questions

- **One process per Linux process**: no child processes (a Linux
  program's fork fails with EAGAIN), and no
  `start=` (a server next to the test, as schannel_test's Nginx).
  Running them needs a host process per NT process sharing one NT layer
  (objects, the loopback TCP stack), or several address spaces in one;
  until then those scenarios run in QEMU only (ROADMAP U4).
- **No network card in um-test (`--card=` is one), no disk, no screen**: see "What runs in gala-um";
  a window on the host is planned (ROADMAP U5), host directories as
  drives and host networking with U6. Without a screen or `presenter=`
  (um takes none) its sessions' desktops are bare, as in a BIOS boot:
  GUI programs' windows are kept, shown by none, exactly as the server
  kernel keeps them (ARCHITECTURE "Server and desktop workloads";
  user32_test's scenario checks the line here too).
- **No 32-bit code (WOW64)**: a 32-bit program's threads need the TEB32
  as FS and a 32-bit code segment, which are the host kernel's to give
  (`UserEntry::set_teb32` answers false: the thread ends with
  STATUS_NOT_SUPPORTED and a `wow64:` line); `wow64_test` is in
  NOT_IN_UM. Possible later through the host's modify_ldt (ROADMAP WOW).
- **Fidelity drift**: anything emulated differently (memory placement,
  timer resolution, tick updates, lock spinning) must be listed here, so
  that a gala-um pass is not mistaken for kernel correctness. Tests that
  depend on exact addresses that gala-um cannot give run in QEMU only.
- **A separate `nt` crate** is not needed for gala-um (the `hosted`
  feature does it), but stays the plan if `nt/` ever leaves `kernel/`:
  move `mm::heap`, `sync` and `events` (the parts nt uses) into a
  `no_std` support crate; move plain data (`UserRegs`, `FxState`,
  `PageFlags`, `ThreadId`, `WakeReason`, `Frame`) into nt and make the
  address space and trap/syscall frames associated types of the traits
  (`type Space: AddressSpace`, ...); name `P` with `pub type P = <the
  platform>` through a cargo feature per platform (`kernel`, `um`)
  rather than generics everywhere; `ramfs` and the net stack follow nt.
