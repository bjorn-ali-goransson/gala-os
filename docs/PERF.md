# Where the time goes

Measurements of gala and how to take them. Each section says on what
and how its numbers were taken. Under QEMU TCG every instruction is
translated, so only ratios between gala runs mean something. Under KVM
and on Windows Hypervisor Platform (galavm) the processor runs the guest
itself, so times can be set beside Windows' own; those of the benchmarks
come from `user/bin/run-all.ps1` on a real machine.

## How to measure

- **The `nt:` lines** at the end of every run (`kernel/src/nt/stats.rs`,
  always on): system calls (count, time; waits counted apart, as their
  time is mostly sleeping), user faults the kernel resolves, processes
  created; then the services that took longest, the faults by what they
  came to and the pages mapped around them. Two clock reads per event,
  so it does not change what it measures. A call's time is the clock's
  from its start to its return: one that blocks without being counted as
  a wait (`NtFsControlFile` on a pipe) has its waiting in it. They are in
  the scenario's serial log, `target/<profile>/test-<scenario>.serial.log`
  (`cargo xtask galavm-test`: `target/galavm/<scenario>.log`), and on
  galavm's standard output (examples under H8).
- **The `stats:` lines** after them: `locks waited for` (how often and
  how long threads stood at a lock of the kernel's that was held, by the
  type it protects; `sync::contention`, always on, and a lock that is
  free costs nothing more), TLB shootdowns, what the timer's ticks cost.
  With `callcosts` on the kernel command line also `call path`: the mean
  time of each part of a system call around its service
  (`kernel/src/callcosts.rs`).
- **galavm's own lines** (ARCHITECTURE "galavm", "What a run says"): on
  WHP how long each processor ran, and how much of that was the
  hypervisor's, by kind of exit; what each disk and the network card
  did. `--phases <file>` keeps the kernel's boot phases, each with the
  processor's time stamp counter.
- **The event stream** (`XTASK_EVENTS=syscall,... cargo xtask boot-test
  <scenario>`; `kernel/src/events.rs`, docs/OBSERVABILITY.md "Event
  stream"): one JSON line per event with arguments and per-call time
  (`ns`). `cargo xtask events <events.jsonl>` sums system calls by
  service; for sizes or other arguments, group the lines yourself by
  `name` and the argument. Each line is a debug-port write, slow under
  emulation (with `all` the lua scenario takes 3x as long, faults
  dominating), so use it for shares and arguments, not totals.
- **Micro-benchmarks**: `user/bench` runs unchanged on Windows and gala
  and prints `bench: <name> ns_per_op <n>` (wall time from the
  performance counter): `cpu_loop` (a xorshift step in user mode, no
  system call: the CPU's own speed; also the user time `events_sample`'s
  profiler check counts on), `null_syscall`, `null_syscall_200_threads`
  (the same with 200 other threads alive: a system call's cost must not
  grow with the threads, as a browser has hundreds; compare the two in
  one run, absolute numbers move ±30% between runs under TCG),
  `handle_create_close`,
  `virtual_alloc_free_64k`, `commit_decommit_page` and
  `commit_decommit_page_4096_runs` (one page of a fresh reservation and
  of one split into 4096 runs: the cost must not grow with the runs;
  about 23 and 76 us under TCG, the latter 2.6 ms when each change
  rebuilt the run list), `demand_zero_fault`, `section_map_unmap_64k`,
  `image_load` (a 580 KiB DLL bench makes itself),
  `image_load_32m_untouched` (both after one untimed load
  that lays the file out; the second must cost what the first does),
  `thread_create_exit`, `event_pingpong_same_cpu`,
  `event_pingpong_cross_cpu` (with two CPUs). `cargo xtask bench
  --release [bench-windows.txt]` boots it (`run=bench.exe`, BIOS, no
  screen), writes `target/report/bench.json` (platform `gala qemu-tcg`
  or `qemu-kvm`) and prints a table next to Windows' numbers
  (`run-all.ps1` saves `bench-windows.txt`, unless antivirus quarantined
  `bench.exe`: WORKFLOW, "To compare with Windows"). The kernel is a
  release build only with `--release`.
- **Files and the network**: `user/iobench` prints the same lines on
  Windows and gala. Files, below `C:\Users\Public`: 500 of 4 KiB made,
  written and deleted; one of 64 MiB written, read, flushed, mapped and
  opened; a directory of 1000 listed. TCP, when it is given a peer's
  address: a connection made and closed, one byte there and back, 64 MiB
  each way in pieces of 64 KiB, over one connection and over eight. The
  scenario `iobench` runs it with `cargo xtask serve-page` as the peer
  and C: in memory (`cargo xtask galavm-test --release iobench` for
  numbers); with C: on a disk, `iobench keep` leaves the large file for
  `iobench cold` to read as the first thing after the next boot.
  `run-all.ps1` saves Windows' numbers as `iobench-windows.txt`.
- **Two kernels against each other**: two image trees that share every
  file but the kernel and `limine.conf`, run in turns, the order turned
  round every time. A run counts only if the program did its work (its
  output, the exit status). Compare the least and the median: what else
  the host does only ever adds.
- **Without kernel changes**: QEMU TCG plugins (`-plugin`) count
  instructions per address range (needs a QEMU built with plugins;
  Ubuntu's has none); under KVM, `perf kvm` on the host.
- **The sampling profiler**: `events=sample,image,thread,process` (or
  `XTASK_EVENTS=...`) and `cargo xtask profile` (docs/OBSERVABILITY.md
  "Event stream"): where the CPU time goes, per process, thread, module
  and function. With `galavm --events <file> --samples <per second>` the
  samples come from outside the guest (about 35 us each): code that runs
  with interrupts off is seen on a machine of one processor too, and the
  guest does none of the writing.

Rules of thumb:

- Never benchmark a debug kernel: a system call takes many times as long
  there (boot tests use debug builds on purpose).
- Under TCG, code in shared physical frames is translated once (QEMU's
  translation cache is per physical page): sharing pages between
  processes helps the emulator as much as it saves copying.
- Pipe reads and writes that take hundreds of microseconds are usually
  blocking (a parent waiting on its children), not work.

## P1: first benchmark numbers

The first `cargo xtask bench` run (without `image_load`): QEMU TCG on a
4-CPU container, release kernel; only relative.

| Benchmark | Time per op |
|---|---|
| null system call | 2.2 us |
| event create + close | 6 us |
| 64 KiB alloc + free | 17 us |
| demand-zero fault | 7 us (6.8-11 us across runs) |
| section map + unmap (64 KiB) | 13 us |
| event round trip, one CPU | 20 us |
| event round trip, across CPUs | 124 us |
| thread create + exit | 369 us |

Thread creation and cross-CPU wakes cost the most here. Beside Windows
they do not stand out (section 12).

## T1: boot-test speed

Before and after item T1 (BIOS boots, shared VMs, parallel ISO
creation; WORKFLOW "Test speed and environments"): software emulation
on a 4-CPU container, 40 scenarios.

| | before | after |
|---|---|---|
| VMs | 40 | 13 |
| firmware + bootloader (summed over VMs) | 193 s (OVMF) | 24 s (SeaBIOS) |
| kernel + tests (summed) | 38 s | 18 s |
| ISO creation | 5.7 s (sequential) | 0.5 s (parallel) |
| boot-test wall time | 66 s | 14 s |

Single-threaded TCG costs about 1.8x: java_hello ran 84 s instead of
47 s in the kernel with `-accel tcg,thread=single` (about 35 s
locally).

## H8: building Lua

The `lua` scenario: busybox sh unpacks TinyCC and Lua, tcc builds its
runtime (15 runs), make builds Lua (37 tcc runs), lua.exe runs a script;
119 processes in all. Release kernel under TCG, no events.

**Before: 12.7 s** in the kernel.

    nt: 50145 system calls in 3095 ms (and 4614 waits, 26580 ms),
        34034 user faults in 753 ms, 119 processes created in 641 ms

The NT layer's own work was about 3.9 s; the rest was user code (tcc
compiling, under TCG) and idle time. The largest kernel items, from the
event stream (system calls only):

| Service | Calls | Median | Total |
|---|---|---|---|
| GalaCreateProcess | 118 | 5.8 ms | 0.90 s |
| NtCreateFile | 6321 | 46 us | 0.45 s (mostly tcc's include path probes) |
| NtMapViewOfSection | 1496 | 28 us (p90 392 us) | 0.34 s |
| NtCreateSection | 617 | 168 us | 0.21 s |

Faults: 561 per tcc run, about 5 ms a run. Loading images was the
largest avoidable cost: each process re-read and re-laid-out every DLL
(NtCreateSection SEC_IMAGE read the whole file), copied the layout again
per view, and copied the whole executable into fresh frames
(GalaCreateProcess).

**Changes**:

- Image layouts are cached per file and content version
  (`section::image_layout`, 16 entries); a cached layout keeps its
  shared read-only frames, so later loads map them directly.
- A view at the preferred base maps the shared frames without copying
  and "relocating" the layout.
- Executables are mapped from the same cached layout: every page borrows
  the shared frame (copy-on-write for writable sections), as image views
  do.

**After: 7.9 s** in the kernel (-38 %).

    nt: 50143 system calls in 2095 ms (and 2846 waits, 15364 ms),
        34034 user faults in 614 ms, 119 processes created in 266 ms

| | Before | After |
|---|---|---|
| bench `image_load` (open, SEC_IMAGE section, map, unmap, close of an 87 KiB DLL) | 2.09 ms | 0.32 ms |

Image views are also demand-paged: a page is mapped when it is first
touched (with those of its 64 KiB that are in memory already: "The
kernel's paths" below), not with the view. Warmed up (the layout made
once, untimed), release kernel, TCG:

| | Eager | Demand-paged |
|---|---|---|
| bench `image_load` (87 KiB DLL) | 0.50 ms | 0.30 ms |
| bench `image_load_32m_untouched` (the same, 32 MiB larger, not touched) | 22.4 ms | 0.29 ms |
| process creation (119) | 641 ms | 266 ms |
| lua scenario, kernel time | 12.7 s | 7.9 s |
| tcc / tcc_make / tcc_self (full suite run) | 6.3 / 9.0 / 8.5 s | 4.3 / 6.7 / 6.8 s |
| whole suite, summed kernel time | 64.3 s | 53.0 s |

The scenario gained more than the kernel counters lost (4.8 s against
about 1.3 s): with each tcc run's code in the same physical frames,
QEMU reuses the translated code instead of translating tcc again in
every process.

What is left is mostly the user time itself (tcc under TCG), which only
a faster emulator or KVM changes.

## H9: SQLite

The `sqlite` scenario (tcc runtime, unzip, one tcc run compiling the
9.5 MB sqlite3.c with the driver, three SQLite runs): 6.9 s in the
kernel. No breakdown taken.

    nt: 30254 system calls in 1970 ms (and 2928 waits, 10126 ms),
        24443 user faults in 746 ms, 46 processes created in 95 ms

## 12: gala under KVM against Windows, operation by operation

`cargo xtask bench --release bench-windows.txt` on the Windows machine
(12 host CPUs, WSL2, KVM, QEMU 11.1.3, host load 1.2 throughout)
against `user/windows/bench-windows.txt` (as `user/bin/run-all.ps1`
wrote it) from the same machine (Windows 11, build 26200, elevated
run). Three runs; the first
after a kernel build is cold and 1.5-2x slower than the two after it
(`null_syscall` 1228 ns against 787 and 718), so it is discarded and
the range below is the two quiet runs. A run taken while the host was
busy with other work was 2-8x worse than any of these
(`demand_zero_fault` 41 us, `thread_create_exit` 346 us): a number from
a loaded host is not a measurement.

The kernel measured found the thread, the service and the time of a call
behind locks and divisions, and took a fault's locks several times over.
Neither is so any more ("The kernel's paths" below), so the rows that a
system call or a fault makes up are upper bounds until `bench` is taken
again.

| benchmark | gala (qemu-kvm) ns/op | Windows ns/op | gala / Windows |
|---|---|---|---|
| `cpu_loop` | 2 | 3 | 0.7 |
| `null_syscall` | 718-787 | 107 | **6.7-7.4** |
| `null_syscall_200_threads` | 730-737 | 107 | **6.8-6.9** |
| `handle_create_close` | 1684-1859 | 788 | 2.1-2.4 |
| `virtual_alloc_free_64k` | 2470-2518 | 2104 | 1.2 |
| `commit_decommit_page` | 2071-2325 | 3892 | 0.55 |
| `commit_decommit_page_4096_runs` | 5886-5988 | 1001 | **5.9-6.0** |
| `demand_zero_fault` | 1950-5589 | 673 | 2.9-8.3 |
| `section_map_unmap_64k` | 2323-2352 | 2511 | 0.93 |
| `image_load` | 15390-17432 | 136482 | **0.12** |
| `image_load_32m_untouched` | 19215-19830 | 606635 | **0.03** |
| `thread_create_exit` | 82041-94807 | 109170 | 0.8 |
| `event_pingpong_same_cpu` | 4754-4877 | 2539 | 1.9 |
| `event_pingpong_cross_cpu` | 33110-38601 | 24902 | 1.3-1.6 |

The hot spots, in order of the gap:

1. **The system call path, 7x.** `null_syscall_200_threads` costs what
   `null_syscall` costs (730 against 718-787 ns), so the invariant holds
   and nothing scales with the thread count -- the whole 7x is the entry,
   dispatch and return of one call, and every other number carries it.
2. **A reservation split into 4096 runs, 6x**, where one run is
   *faster* than Windows (0.55). So the per-page cost grows 2.7x with
   the runs here (2.2 to 5.9 us) while Windows' falls (3.9 to 1.0 us):
   the run list, not the commit itself.
3. **`demand_zero_fault`, 3-8x**, and the only benchmark whose two quiet
   runs disagree by 2.9x (1950 and 5589 ns). Its own variance has to be
   understood before the gap is.
4. `handle_create_close`, 2.2x, and `event_pingpong_same_cpu`, 1.9x.

gala is faster at loading images (8x, and 31x for a 32 MiB image whose
pages are never touched) and at a single commit. The image numbers are
not a like-for-like path, though: gala loads from its ramfs, Windows
through NTFS and its loader's own work (signatures, bookkeeping), so
read them as "the image path is not a problem here" rather than as a
win.

A gala figure also includes virtualization: gala runs in a VM on a
loaded host, Windows on the metal. System calls do not leave the guest,
so the 7x is gala's own, but interrupt-driven numbers
(`event_pingpong_cross_cpu`, the timer) carry VM exits. The control that
would separate the two is Windows in a VM on the same host, which is
not set up.

## HV: galavm on a PC

One PC: an i9-8950HK (6 cores, 12 threads) with Windows 11. "WHP" is a
release build of `galavm.exe` on Windows Hypervisor Platform; "KVM" is
`cargo xtask galavm-test --release` in WSL2 on the same PC (galavm
itself a release build only for the network's numbers; for the others a
debug one, whose own code is optimized but not its libraries'), where KVM runs inside Hyper-V, so that an exit
costs 10-20 us. The kernel is a release build, and C: is in memory where
no disk is named. A time is the least of several runs unless it says
median.

### Chromium's start

The program is the snapshot of Chromium that the scenario
`chromium_version` runs (159.0.8140.0), without its logging: `chrome.exe
--headless --no-sandbox --disable-gpu --no-first-run
--user-data-dir=C:\tmp\chr --dump-dom about:blank`, on WHP with
`--memory 3072`. It is 13 processes, some 200 threads, 68,000-77,000
system calls and 94,000-97,000 page faults. The time is the browser
process's, from its creation to its exit (`process chrome.exe (pid 4)
exited with status 0x00000000 after <n> ms`); a run counts if the page's
document is in the log and galavm's exit status is 33.

| | One processor | More |
|---|---|---|
| gala on WHP | 1034 ms | 448 ms on 6 |
| the same program in Windows itself | 1817-2267 ms | 783-814 ms on all 12 |

Windows' row is the same PC's, with the same switches and
`--disable-features=MediaRouter`, a fresh profile folder for every run,
timed from the start of the process to its end, one processor by its
affinity; the first run took 1343 ms. The rows are not like for like:
gala's files are in memory and nothing else runs in it. They say that
nothing in gala holds this program up.

What some parts of galavm and the kernel are worth in it, each measured
on one processor and by itself, so the rows do not add up:

| | Without | With |
|---|---|---|
| the guest's memory given ahead of it (`Filler`, `galavm/src/whp.rs`) | 3.0 s | 1.4 s |
| an image's relocated addresses changed in place in their page | 197 ms of faults on images' pages | 106 ms |
| a system call that finds its thread, service and time without a lock | 1182 ms (median 1256) | 1128 ms (median 1158) |
| a fault that takes its locks once and maps the pages around (`FAULT_AROUND`) | 1181 ms | 1088 ms |

### Processors

The same start by `--cpus`: five runs of each, the counts in turns, the
order turned round every time.

| `--cpus` | Browser, least / median | All of galavm's run, least / median |
|---|---|---|
| 1 | 1034 / 1143 ms | 2477 / 2589 ms |
| 2 | 617 / 634 ms | 2056 / 2094 ms |
| 3 | 538 / 560 ms | 1999 / 2031 ms |
| 4 | 486 / 501 ms | 1940 / 1988 ms |
| 6 | 448 / 458 ms | 1878 / 1926 ms |
| 8 | 467 / 494 ms | 1955 / 1964 ms |
| 12 | 490 / 524 ms | 1984 / 2029 ms |

All of galavm's run has the reading of the 433 MB image tree in it,
about 0.9 s.

The gain ends because the browser has no more to run and the kernel's
locks are waited for longer. On six processors 3.6 are busy (the profile
in "The kernel's paths"), and past six:

| `--cpus` | 1 | 6 | 12 |
|---|---|---|---|
| Waits for a lock of the kernel's | 0 | 80,834 in 63 ms | 127,817 in 256 ms |
| of these the scheduler's (`Option<Scheduler>`) | 0 | 8,363 in 21 ms | 29,455 in 114 ms |
| and the dispatcher's (`wait.dispatcher`) | 0 | 4,537 in 16 ms | 12,888 in 87 ms |
| TLB shootdowns (their IPIs) | 0 | 1,317 (2,700) | 1,737 (4,843) |
| Timer ticks, all processors | 1,205 in 4 ms | 3,375 in 14 ms | 7,570 in 37 ms |
| One `NtWriteFile` | 2.8 us | 8.5 us | 17 us |

All threads are in one run queue behind one lock (ROADMAP S4).

So galavm takes half of the host's processors, 8 at most, when `--cpus`
does not say (`galavm/src/processors.rs`). Half, which is the fastest
count here, leaves the host usable, and keeps the host from putting a
processor of the guest's aside while it holds one of the kernel's locks,
at which the others would stand. 8 at most, because more only add
waiting: 8 are 4-8% slower than 6 here and 12 are 9-14% slower. A PC
with more than 12 threads has not been measured.

### Boot, loading and exits

From the kernel's entry to its first program it is 27 ms on WHP (one
processor, `--phases`). The longest steps are the scheduler's start (8
ms), the clocks (3 ms) and the first program itself (3 ms). Two things
would each take longer than all of that:

- finding the PCI devices anew for every driver: 16,384 port exits for a
  walk of the 256 buses, 0.82 s for all drivers. The buses are walked
  once (`arch::pci`), in 1.4 ms;
- measuring the clocks' rates in full, five samples of 10 ms: 48 ms
  more. Where CPUID states the rates, as galavm's does on WHP, one
  sample of 2 ms confirms them.

galavm reads and checks (BLAKE2B) the image tree on as many threads as
the host has processors: Chromium's (361 files, 433 MB) in 880 ms, all
of it the digest of its one file of 392 MB, which one thread makes; a
desktop's (319 files, 55 MB) in 58 ms.

What it costs the guest on WHP to leave the processor:

| | |
|---|---|
| a port access | 2.6-4 us in the hypervisor and about 2 us in galavm; a `rep outsb` is one |
| CPUID | 2 us, and the same in galavm for the leaves it answers |
| an MSR | 1-2 us |
| a halt | 8-15 us |
| a page the guest is the first to touch | about 10 us |
| a page given ahead (`Filler`) | 0.4 us on a thread of its own: 3 GiB in 300-440 ms |

A page fault costs the kernel 0.5 us for a page of zeroes, so where the
guest touches the page first, nearly all the time is the host's. The
kernel's log goes out 64 bytes an exit (the UART's FIFO): with the log
of Chromium's start in it, a run has 3,800-14,500 port exits; with one
exit for a byte and a walk of the buses for each driver, it has over
300,000.

### The kernel's paths

A system call's path around its service, over Chromium's start, on WHP
with `callcosts` (mean, in ns):

| Part (`callcosts::Part`) | 1 processor | 6 | 12 |
|---|---|---|---|
| `Caller`: the thread's object and its process | 30 | 52 | 60 |
| `Lookup`: the service | 6 | 8 | 9 |
| `Before`: the clock, the flight recorder, the registers | 28 | 51 | 59 |
| `After`: what the call left to do | 27 | 40 | 46 |
| `Count`: the counters, the ledger's check | 26 | 38 | 46 |
| `Return`: the way back to user mode | 7 | 50 | 39 |
| Together | 124 | 239 | 259 |

With the thread, its NT object and the time found behind locks and by
divisions, the parts add up to 1085 ns on one processor. A free lock
costs 18 ns, a read of the clock 8 ns.

Page faults in the same run, on one processor: 43,043 pages of zeroes in
23 ms, 50,306 pages of sections in 89 ms, 3,759 copies at a write in 9
ms. With a section's page, those of the same 64 KiB that are in memory
already are mapped (`FAULT_AROUND`, 16 pages): 94,000 in all, of which
45% save a fault of their own. One page a fault makes 92,604 faults on
sections in 112 ms, where this makes 50,330 in 83 ms.

Where the processors' time goes, by galavm's samples:

| Share of the samples | 1 processor (2000 a second, without the boot) | 6 processors (1000 a second) |
|---|---|---|
| user mode | 67% | 35.7% |
| system calls | 19% | 15.1% |
| page faults | 9.5% | 4.7% |
| idle | | 39.8% |
| the boot | left out | 3.3% |
| standing at a lock, within the above | | 6.5% |
| sending IPIs, within the above | | 1.5% |
| TLB flushes, within the above | | 0.5% |

The services that take most, on one processor:
`NtAllocateVirtualMemory` (18,699 calls in 32.6 ms), `NtWriteFile`
(7,415 in 20.5 ms), `NtCreateFile` (949 in 17.6 ms), `NtCreateThread`
(184 in 16.3 ms), `NtOpenFile` (572 in 10.2 ms) and `NtReadFile` (2,784
in 9.3 ms). No one of them is 3% of the start.

### Files, disk and network

`user/iobench`, in microseconds an operation. KVM is the scenario
`iobench` with its two processors; WHP is the same image with `--cpus 4
--memory 1024 --net lan`, the peer a program on the PC itself. No run of
Windows' own has been taken.

| | KVM | WHP |
|---|---|---|
| `file_create_write_4k_delete` | 38.9 | 41.6 |
| `file_open_close` | 15.5 | 17.7 |
| `file_write_64k` | 176 | 21.9 |
| `file_read_64k` | 17.0 | 18.0 |
| `file_read_4k` | 1.5 | 1.7 |
| `file_write_4k_flush` | 1.8 | 2.3 |
| `file_mapped_page` | 0.29 | 0.32 |
| `directory_list_1000` | 520 | not taken |
| `tcp_connect_close` | 1,559 | 1,641 |
| `tcp_round_trip` | 267 | 474 |
| `tcp_receive_64k` | 653 (100 MB/s) | 807 (81 MB/s) |
| `tcp_send_64k` | 316 (207 MB/s) | 365 (180 MB/s) |
| `tcp_receive_64k_of_8` | 1,022 (64 MB/s) | 204 (321 MB/s) |
| `tcp_send_64k_of_8` | 356 (184 MB/s) | 348 (188 MB/s) |

- **Files**: C: is in memory, so a flush has nothing to write to. A
  64 KiB write costs KVM eight times as much because each of its 16
  pages is one the guest touches first, 10 us each; on WHP they are
  given ahead. A listing of 1000 files goes on in the directory's order
  from where it was; sorted again for every name, it takes 260 ms.
- **The network.** The peer is a program that stays (the KVM column's
  too), so opening a connection is what is measured, not a process.
  What it costs is being told: an exit for each notification, a wake for
  each look. Three rules keep that down, and WHP shows what each run
  without them costs (receive 2,039, send 4,341, eight connections 1,796
  and 4,329 us; the processors ran 18 s for what now takes 2.5 s): the
  card interrupts and is not polled each millisecond; a device that says
  it is looking is not told of new buffers (1,500 notifications and
  229,000 spared in a run); a socket call that changed nothing does not
  wake the `net` thread (`conn_told`, `kernel/src/net/tcp.rs`), which
  otherwise reports the socket, has the waiting receive tried again and
  is woken by that, for as long as a program waits. A round trip pays
  for the last one on KVM, 30 us or so: the processor is asleep when the
  byte comes, no longer looking for it.
- **Not explained**: on KVM eight connections receive less than one, and
  a quarter less than with the 1 ms poll (836 us); on WHP they receive
  nine times as much as with it. KVM here is a hypervisor inside another,
  where the 40,000 interrupts of a run cost most.
- A connection has 64 KiB of buffer each way (`BUFFER`; ROADMAP N4).

The disk on WHP (`--disk`, a sparse file on the PC's own; counted by
galavm, "galavm: disk:"):

| Scenario | What it did | Time |
|---|---|---|
| `volume_test` | 21,875 writes, 1366 MiB | 722 ms |
| | 29 flushes | 3,479 ms |
| `persist_test`, second boot | 830 reads, 3 MiB | 6 ms |
| `partition_test` | 2 flushes | 354 ms |

So a read or a write costs what the host's file cache does, 7 us and
33 us here, and a flush 120-180 ms, because it returns only once the
data is on the PC's disk.

### Installing Chromium

The scenario `pk_install_chromium` on KVM, 22.0 s from the start of
galavm to its end: `gala install` runs 14.1 s, in it Chromium's own
`mini_installer.exe` 12.6 s, in that `setup.exe` 12.5 s, which unpacks
the archive and copies the browser to its place. The kernel's heap has
1.2 GB at its peak, 599 MB of it the files' pages.

### The desktop and Remote Desktop

How long a person waits, on WHP with one processor, 2 GiB and a desktop
of 1280x800 with nothing else open. The first two rows are the window's:
messages posted to it, and `--monitor`'s `changes` asked until the
picture settles. The others are a Remote Desktop client's on the same
PC, `a_person` (`galavm/src/rdp/tests.rs`; WORKFLOW "Building
galavm.exe"): medians of 20 moves and 5 keys, and sweeps of 2 seconds.

| | |
|---|---|
| the start menu, from the click until it is drawn | 40-50 ms |
| the pointer over the open start menu | 80 pictures a second |
| a move of the mouse, in the window or at a client | at once: their own computer draws the pointer, and no picture is made of it |
| the same for who has the pointer in the picture (a browser's visitor; everybody, before the host drew it) | window: gone to the screen after 14 ms, 95 of 100 within 21; a client: 6 ms, 57 pictures a second |
| the same with mstsc's control, which sends moves every 100-114 ms | 9 pictures a second |
| a key, until the last of what it changes is there | 20-30 ms |
| the Command Prompt, from the click until it is drawn | 215-294 ms |
| the whole screen for a client that connects, a photograph on it (2.9 MB) | its first tiles after 4-5 ms, all after 22-38 |
| its window dragged | 27 pictures a second, never 22 ms without a change; with four processors 45-50 |

Of that an input waits 3.6 ms for the guest to read it (95 of 100: 6.7;
it polls every 5 ms), and what it changed is found in 0.2 ms, the
whole screen in 2.7. Coding what a dragged window changes takes 1.4 ms
(95 of 100: 2-3), on several threads; on one it took 9-11. A browser's PNGs (`p2p/picture.rs`)
cost 0.1-0.2 ms for a pointer's place, 4-6 ms for a window of 930x600
and 12.5 ms for the whole screen with a photograph on it. galavm's log
has the times of every session (OBSERVABILITY "Remote Desktop clients").

A dragged window is what costs most: about 9.6 MB a second, since
nothing is said to have moved and the tiles are lossless.
