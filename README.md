# gala-os

![Gala - the Saudi operating system](docs/images/gala-banner.png)

gala is a from-scratch x86_64 kernel in Rust (an aarch64 port is in
progress) that runs unmodified 64-bit and 32-bit Windows programs. It
implements the Windows NT system call interface and ships its own
clean-room `ntdll.dll`, `kernel32.dll`, `msvcrt.dll`, `ws2_32.dll` and
about ninety other system DLLs, so `.exe` files built for
Windows (by MSVC, mingw-w64, Go or Rust, or downloaded as their makers
ship them) run on it as they are. A Linux personality on the same core
runs static Linux programs: busybox's shell and tools, its httpd and
wget.

- **Clean room.** Written from public documentation, headers, open-source
  reimplementations and the black-box behaviour of Windows only; never
  from disassembly, decompiled code or leaked source
  ([`docs/CLEAN_ROOM.md`](docs/CLEAN_ROOM.md)).
- **Test first, against real Windows.** Every feature starts from a test
  program whose expected results are those of Windows 11 24H2 (build
  26100); the same binaries run on Windows and on gala and the results
  are compared.
- **Our own internals.** Compatibility lives at the user-mode ABI only;
  the memory manager, scheduler, I/O and drivers are gala's own design,
  built so a running system can later be updated without a reboot,
  kernel included.
- **Source available, not open source.** The code is public so it can be
  read; no license is granted (see [License](#license)).

The project's website is [gala-os.com](https://gala-os.com): what gala
is, what runs on it, and the design decisions behind it. It is built from
`web/` in this repository and published by its own pipeline, separate
from the system's CI. [gala-os.com/try/](https://gala-os.com/try/) runs
gala itself in a browser tab: the kernel compiled to WebAssembly, its
desktop on a canvas, Windows programs interpreted (docs/GALA_WEB.md "The
published page").

## Documentation

| Document | What it is for |
|---|---|
| [`docs/PROJECT_BRIEF.md`](docs/PROJECT_BRIEF.md) | Vision, goals, values, scope |
| [`docs/CLEAN_ROOM.md`](docs/CLEAN_ROOM.md) | The provenance rules (mandatory for every contribution) |
| [`docs/ROADMAP.md`](docs/ROADMAP.md) | Status and plan: priorities, open items, known issues |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Design reference, subsystem by subsystem |
| [`docs/SECURITY.md`](docs/SECURITY.md) | The security model: tokens, descriptors, access checks, logons |
| [`docs/OBSERVABILITY.md`](docs/OBSERVABILITY.md) | Logs, events, the ledger, what a failure leaves behind |
| [`docs/GALA_UM.md`](docs/GALA_UM.md) | gala-um: the NT layer as a Linux process |
| [`docs/GALA_WEB.md`](docs/GALA_WEB.md) | gala in WebAssembly: the NT layer and desktop in Node and a browser |
| [`docs/GALA_MICRO.md`](docs/GALA_MICRO.md) | gala micro: Windows and Linux programs on a Raspberry Pi Pico 2 W |
| [`docs/WORKFLOW.md`](docs/WORKFLOW.md) | How work is done: commands, tools, recipes, pitfalls, debugging |
| [`docs/PERF.md`](docs/PERF.md) | Performance measurements |
| [`THIRD_PARTY.md`](THIRD_PARTY.md) | Third-party code and binaries, with provenance and licenses |
| [`CLAUDE.md`](CLAUDE.md) | Rules for AI agents working in this repository |

## What runs on gala

Each program below is checked by a boot scenario (its name is in the last
column): xtask boots gala in QEMU, runs the program and compares the
output with what Windows gives. `cargo xtask test` (and CI) runs every
scenario except the *pending* ones, which are run on request with
`cargo xtask boot-test <name>`, and the *manual* ones, too long or too
large for CI, which run only by name: among them `office_install` and
`office_install_gui`, the Office Deployment Tool installing Microsoft 365
on a disk-backed C: (in progress, ROADMAP OF; `XTASK_SHOTS=60,120 cargo
xtask boot-test office_install_gui` takes screenshots as it runs).

### Programs built from source

Built from source by the scripts in `user/<name>/`:

| Program | What it does on gala | Scenarios |
|---|---|---|
| **Go** (1.24) | hello world, 1000 goroutines with channels and mutexes, timers and tickers, garbage collection over 200 MB, files and directories, exit codes, `os/exec` running child processes through pipes | `go_hello`, `go_goroutines`, `go_time`, `go_gc`, `go_os`, `go_exit`, `go_exec` |
| **Go net/http** | an HTTP server answering the host's requests over a virtio network card | `go_http` |
| **Nginx** 1.30.6 | serves its start page; master and worker processes; HTTPS with OpenSSL 3.5 | `nginx`, `nginx_master`, `nginx_tls` |
| **busybox-w32** (sh and its tools) | pipelines and `$(...)`, shell scripts from files (functions, loops, here-documents), file tools (`ls`, `find`, `grep -r`, `tar`, `md5sum`, `cp -r`, ...), background jobs, `unzip`, `make` | `busybox`, `busybox_script`, `busybox_files`, `tcc_make` |
| **TinyCC** (a C compiler) | compiles C programs on gala, builds its own runtime library, compiles **itself** into a second compiler that works the same | `tcc`, `tcc_self` |
| **make** | busybox's make builds a multi-file C project with tcc, rebuilds only what a changed file needs, stops at a failing rule | `tcc_make` |
| **Lua** 5.4.7 | the unmodified source release is built on gala by its own makefile (37 compiler runs), then runs a test script | `lua` |
| **SQLite** 3.54.1 | the 9.5 MB amalgamation compiled on gala by tcc; creates, queries and reopens a database file; two processes write it **at once**, using file locks | `sqlite` |
| A C runtime test | gala's msvcrt.dll checked by a C program built with mingw-w64 - and also built by tcc on gala | `msvcrt_test`, `tcc_self` |

### Unmodified official releases

Downloaded by xtask and checked against their SHA-256 (never committed).
Scenarios marked *pending* are still being brought up.

| Program | What it does on gala | Scenarios |
|---|---|---|
| **Caddy** 2.8.4 | prints its version, lists its 121 modules, serves a site to the host (`caddy file-server`) | `caddy`, `caddy_http` |
| **Java** (Temurin JDK 21.0.5) | `java -version` starts the HotSpot server VM; `java Hello.java` compiles a program in memory with the JDK's own compiler and runs it; `com.sun.net.httpserver` serves the host. | `java_version`, `java_hello`, `java_http` |
| **.NET 8** (runtime 8.0.33) | `dotnet --list-runtimes`; a C# program on the JIT and GC (exceptions, threads, formatting) | `dotnet_info`, `dotnet_hello` |
| **PowerShell** 7.4.22 | `pwsh -NoProfile -Command ...` runs a command and prints `$PSVersionTable` | `pwsh_hello` |
| **PostgreSQL** 17.2 | `initdb` makes a cluster, `postgres` serves it (a backend per connection, a restricted token as pg_ctl uses), the host's `psql` queries it | `postgres` |
| **Win32-OpenSSH** 9.8 | the host logs in with a key or a password; sshd as a server started at boot (sequential and concurrent logins, restarted if it dies); an interactive shell over a pseudo console (ConPTY: line editing, Ctrl+C); sftp upload, listing and download | `sshd_login`, `sshd_password`, `sshd_server`, `sshd_shell`, `sshd_sftp`, `service_restart` |
| **FileZilla Server** 1.12.6 | generates its TLS certificates, serves FTP; the host logs on | `filezilla_server` |
| **FileZilla** 3.71.0 | the GUI client on gala's desktop connecting to FileZilla Server over TLS 1.3 (pending), also driven by FlaUI on .NET through UI Automation (pending), and over SFTP to Win32-OpenSSH's sshd (pending) | `filezilla`, `filezilla_flaui`, `filezilla_sftp` |
| **FlaUI** 5.0 on .NET 8 | drives another program's window through gala's UI Automation (element tree, Invoke, Value, Toggle, Window patterns) | `flaui_test` |
| **SQL Server 2022 LocalDB** | the database engine starts, answers a TDS login and `SELECT @@VERSION`, shuts down; a database kept across a reboot on the disk (both pending) | `sqllocaldb`, `sqllocaldb_persist` |
| **MinGit** 2.47.1 | `git init`, `add`, `commit`, `log` in the user's profile (pending) | `mingit` |
| **Elasticsearch** 8.15.3 | starts on the JDK and listens, but does not answer the host's request yet (pending) | `elasticsearch` |
| **Git Bash** (PortableGit 2.47.1) | bash gets past its startup, then stops (pending, timeboxed) | `gitbash` |

### The Windows layers underneath

What those programs stand on, each area checked call by call by the
test programs in `user/*_test`:

- **Processes and threads**: process creation with inherited handles,
  redirected standard handles and the C runtime's inherited descriptors;
  threads, suspension and thread context; TLS (static and dynamic); job
  objects; process and thread information; OpenProcess; Toolhelp; exit
  codes.
- **Memory**: virtual memory (reserve, commit, protect, query, guard
  pages and stack growth), sections and memory-mapped files, copy-on-write,
  image sections and a loader for DLLs (relocations, imports, ordinals,
  forwarders, API sets, DllMain), the NT heap.
- **Synchronization**: events, mutexes, semaphores, keyed events, waitable
  timers, waits on many objects, APCs, I/O completion ports, critical
  sections, SRW locks, condition variables, the thread pool.
- **Exceptions**: structured exception dispatch to user mode, vectored
  handlers, frame-based unwinding (RtlVirtualUnwind, C++ exceptions),
  guard page and stack overflow exceptions; x87, SSE and AVX state
  (XSAVE) in contexts.
- **Files and disk**: a case-insensitive in-memory file system with
  Windows share modes, delete-on-close, directory listing with wildcards,
  rename, file times and attributes, byte-range locks, directory change
  notifications, the NUL device, anonymous and named pipes; a virtio-blk
  driver, and with `persist` the changes to C: and the registry kept on
  the disk as a log replayed at the next boot.
- **Registry**: an in-memory registry (keys, values, the information
  classes, access checks), seeded at boot, kept on the disk with
  `persist`.
- **Security**: access tokens, security descriptors and access checks on
  files, keys and named objects; accounts, LSA logons (as sshd makes
  them), user profiles, SYSTEM, restricted tokens, integrity levels and
  UIPI between windows ([`docs/SECURITY.md`](docs/SECURITY.md)).
- **Sessions**: session 0 for services and SYSTEM, session 1 for the
  console, each with its own named objects (`Local\`, `Global\`) as on
  Windows.
- **Consoles**: console modes, Ctrl+C, console windows on the desktop
  (gala's conhost.exe), and pseudo consoles (ConPTY) for remote shells.
- **Networking**: Winsock (ws2_32.dll and mswsock.dll) over gala's AFD
  driver on a TCP/IP stack (smoltcp): TCP and UDP, blocking, non-blocking
  and overlapped sockets, select and AFD polls, AcceptEx and ConnectEx,
  I/O completion ports; a loopback device and a virtio-net network card.
- **Windows on the screen**: user32 and gdi32 windows, controls, rich
  edit and common dialogs, painted by gala's compositor (*shasha*) with a
  taskbar, start menu, PS/2 mouse and keyboard, UI Automation
  (UIAutomationCore) and WinEvents. Everything the desktop does can also
  be done with the `gala` command (CLI parity); `profile=server` keeps the
  desktop off. Screens: the bootloader's framebuffer or a virtio-gpu (2D).
- **Multiprocessor**: all CPUs schedule threads; thread affinity; TLB
  shootdowns; CPUs the bootloader missed are started by the kernel.
- **Time**: the TSC calibrated against the HPET or the ACPI PM timer,
  checked against the RTC; KUSER_SHARED_DATA.
- **System information**: PEB/TEB, KUSER_SHARED_DATA, environment,
  command lines, current directory, system and process information
  classes, random numbers (RDRAND).
- **Installing software**: `gala install|search|list|upgrade|uninstall`
  over winget's manifests (zip, portable and NSIS packages from a local
  snapshot; installers downloaded over HTTPS, redirects followed).
- **Robustness**: fault injection (`failpoint=`), lock-order checking, a
  hang watchdog, a flight recorder and a crash record kept across
  reboots, record/replay of a run's inputs, and **kernel handover**: the
  running kernel hands the machine to a new kernel image without a
  reboot, carrying running programs and their sockets (the path to live
  update).
- **DLLs gala provides** (written from documentation), among them:
  ntdll, kernel32, kernelbase, msvcrt, advapi32, user32, gdi32, comctl32,
  comdlg32, shell32, shlwapi, ole32, oleaut32, ws2_32, mswsock,
  iphlpapi, winhttp, wininet, crypt32, bcrypt, bcryptprimitives, ncrypt,
  secur32, rpcrt4, userenv, version, winmm, dbghelp, psapi,
  uiautomationcore, riched20 and msftedit (`user/<name>/`); also
  conhost.exe, cmd.exe and gala.exe.

### Linux programs

Static and static-pie Linux ELF programs (musl) run as Linux-personality
processes on the same kernel core (`lxrun=/lx/<binary>`): memory, pipes,
signals, fork, vfork and execve (with `#!` scripts), files and
directories on the shared file system, clocks and timers, TCP sockets
and poll/select, each test's transcript equal to real Linux's (`lx_*`
scenarios). The static busybox from busybox.net runs a shell script of
pipelines and applets (`lx_busybox`) and serves files with its httpd to
its wget over loopback (`lx_httpd`). Dynamically linked glibc programs
run through Ubuntu's ld.so (`lx_dyn`), and graphical ones through an
in-kernel Wayland server whose windows are shasha's: weston-simple-shm
(`lx_simple_shm`) and a GTK 3 program on Ubuntu's GTK libraries, its
window drawn and clicked (`lx_gtk`; ROADMAP items LX and LD).

### Not there yet

- **Tested in virtual machines, not yet on a physical PC** (ROADMAP HW).
  The drivers are for what QEMU offers: storage on virtio-blk, AHCI or
  NVMe; the network on virtio-net or a USB Ethernet adapter (CDC-ECM or
  NCM); a PS/2 or USB keyboard and mouse (xHCI, on the root ports or
  behind USB hubs); the screen on the firmware's framebuffer (any RGB
  layout of 15 to 32 bits a pixel, at the size the firmware set; tested
  from 800x600 to 3840x2160) or a virtio-gpu. Most devices are polled (xHCI is interrupt-driven; the
  virtio devices are next, ROADMAP USB). A PC's built-in network card, Wi-Fi card and sound chip
  have no driver yet; gala's Wi-Fi and sound are tested in virtual
  machines only. What a stick or an installed disk needs is under
  [Booting a PC from a USB stick](#booting-a-pc-from-a-usb-stick).
- **No hardware graphics acceleration.** OpenGL and Vulkan render in
  software; Direct3D 11's shared textures are in progress and the
  virtio-gpu 3D path is parked (ROADMAP GPU). No real GPU has a driver
  yet: gala's own compute driver for AMD's RDNA 4 cards (Radeon AI PRO
  R9700), for LLM inference through Mesa's RADV, is planned (ROADMAP
  AMD).
- IPv6 only on loopback and in dual-stack sockets: the network card has
  no IPv6 address yet (ROADMAP N3, parked); no registry hives in
  Windows' file format; `gala install` installs zip, portable, NSIS and
  Inno Setup packages, not yet MSI or MSIX ones (ROADMAP PK); the
  aarch64 kernel runs in QEMU only (ROADMAP AR).
- Some system call numbers are gala's own guesses for the pinned Windows
  build (marked `UNVERIFIED` in `kernel/src/nt/syscalls.rs`); programs
  that go through ntdll are not affected.
- Functions that are missing or only partly done are reported at the end
  of each run (the ledger lines), so gaps are never silent.

What is being worked on, and in what order, is in
[`docs/ROADMAP.md`](docs/ROADMAP.md).

## Quick start

### Requirements

- Linux (on other systems use the Docker image, below).
- Rust via rustup. The pinned toolchain in `rust-toolchain.toml`, with
  the `x86_64-unknown-none` and `x86_64-pc-windows-msvc` targets, is
  installed automatically on first use.
- `git`, `xorriso`, OVMF (for UEFI boots) and QEMU. The tests use a
  pinned QEMU that `cargo xtask qemu` builds into `~/.cache/gala-qemu/`
  (about ten minutes, once; its build dependencies are in
  [`docs/WORKFLOW.md`](docs/WORKFLOW.md), "QEMU"). Without it xtask falls
  back to `qemu-system-x86_64` from `PATH` and says so; some
  distribution versions have a TCG bug that breaks the JVM scenarios.
- Linux 5.11 or later for gala-um.

Debian/Ubuntu:

```sh
sudo apt install git xorriso qemu-system-x86 ovmf
curl --proto '=https' -sSf https://sh.rustup.rs | sh
```

If OVMF is somewhere unusual, set `OVMF_CODE` (and optionally
`OVMF_VARS`).

Optional, only to rebuild the checked-in third-party binaries in
`user/bin`: Go (fetched by version automatically) and mingw-w64
(`gcc-mingw-w64-x86-64`). Their build scripts are `user/<name>/build.sh`;
each pins its source and checks its checksum.

### Build, run, test

```sh
git clone <this repository> gala-os && cd gala-os
cargo xtask qemu         # once: build the pinned QEMU
cargo xtask build        # kernel, DLLs, test programs, target/debug/gala-os.iso
cargo xtask run          # boot it in QEMU (UEFI), serial log on the terminal
cargo xtask test         # unit tests, gala-um, and every boot scenario
```

The first build fetches the pinned Limine bootloader into `target/`. Add
`--release` to any command for an optimized kernel. QEMU uses KVM when
`/dev/kvm` is available. With Docker, `cargo xtask docker-test` builds
`docker/test.Dockerfile` and runs the tests inside it.

Common commands while developing (the full list, and what each tool is
for, is in [`docs/WORKFLOW.md`](docs/WORKFLOW.md)):

```sh
cargo xtask boot-test sqlite        # scenarios whose name contains "sqlite"
cargo xtask um-test                 # the test programs in gala-um (seconds)
cargo xtask triage target/failed/lua.log   # summary of a failed scenario's log
cargo xtask screenshot --scenario tcc --at 16   # PNG of the screen
cargo xtask serve nginx 8080        # Nginx on gala, browse http://localhost:8080
cargo xtask serve sshd              # sshd on gala, ssh to host port 2222
cargo xtask serve rdp               # gala's RDP server, FreeRDP to host port 3389
cargo xtask export-tests            # refresh the checked-in test binaries in user/bin
```

gala in its own virtual machine, on Linux's KVM or the Windows Hypervisor
Platform (`galavm/`; building `galavm.exe`: WORKFLOW "Building
galavm.exe"; `<tree>` is an unpacked image, WORKFLOW's command table):

```sh
galavm --tree <tree> --window               # the desktop in a window (Windows)
galavm --tree <tree> --rdp 0.0.0.0:3389     # for Remote Desktop clients
galavm --tree <tree> --share                # one person, in their browser
```

`--share` needs no server: it prints a link to send to the other person
(any way you trust), their page answers with a text to send back and paste,
and each of you types the six digits the other reads out. The two computers
then talk directly; where their networks do not allow that, both are told.

A failed scenario's serial log is kept in `target/failed/<scenario>.log`
with a triage block at its end; every run ends with the ledger (missing
functions), an `nt:` line (time in system calls) and a `stats:` line
(memory) ([`docs/OBSERVABILITY.md`](docs/OBSERVABILITY.md)).

To compare with Windows, copy `user/bin` to a Windows 11 machine, run
`powershell -ExecutionPolicy Bypass -File run-all.ps1 -Out windows.json`
there, then `cargo xtask compare windows.json` here.

### Long runs: snapshots and hot swap

> **A hot-swapped run is not a real run.** It splices code of another
> build into a machine running on the state the old build made. Its
> results are at your own risk and never count as a pass: xtask marks it
> `hot-swapped (not a real run)` and exits with status 3, CI refuses it,
> and **every fix still gets a full run from boot before its pull
> request.**

Some scenarios reach their interesting part late: the Office install
(`office_install_local`) needs about 30 minutes before App-V's manifest
merge. Instead of a run from boot for every try at a fix, the machine is
saved once just before the failure and each try starts from there in
seconds:

```sh
# once: save the machine when the line comes (--snapshot-stop ends the run there)
cargo xtask boot-test 'office_install_local$' \
    --snapshot-at 'process integrator.exe (pid' --snapshot-name office-merge --snapshot-stop
cargo xtask snapshots                                # list them (rm <name> deletes one)
cargo xtask boot-test --from-snapshot office-merge   # resume, as often as wanted
```

A snapshot resumes only on the build it was taken from. To try a fix,
edit gala's DLLs, programs or the kernel (boot-test builds them) and swap
the changes into the resumed machine:

```sh
# every module that changed or is new since the snapshot:
cargo xtask boot-test --from-snapshot office-merge --hot-swap-unsafe
# or only these patched (fixed msxml6.dll's replaceChild, a kernel function):
cargo xtask boot-test --from-snapshot office-merge --hot-swap-unsafe msxml6.dll
cargo xtask boot-test --from-snapshot office-merge --hot-swap-unsafe kernel
cargo xtask boot-test --from-snapshot office-merge --hot-swap-unsafe kernel,msxml6.dll
# what would be patched, without a run:
cargo xtask hotswap-diff old.dll old.map new.dll new.map
```

On the Office install, a kernel fix tried this way reaches the
install's end in about 20 seconds of run time after the resume, where
the run from boot needs half an hour.

A module no process has mapped at the resume (a DLL loaded only later,
a program started later) is replaced as a whole file, and a module new
in the build is added, so one snapshot serves a whole fix loop. Code a
running process has mapped, and the kernel, are patched instead: xtask
compares the snapshot's build with the new one function by function and
patches only what changed: the old code stays where it is (running
programs and the kernel's own data hold addresses into it), the new
functions go beside it, and each changed function's entry jumps to its
new version. It is refused, with the reason and the symbol named, when
it cannot be done safely: a changed function that some thread is in
(its stack), a static that changed size or a new import in a DLL a
process maps, assembly (the kernel's entry stubs), a function too short
for the jump, a change to the command line or to where a module goes. A
refusal of one part refuses all of it. Take a fresh snapshot when a change is refused. What
the checks cannot see (state the old code built that the new code reads
differently) is why the run is never a real one.

A run can also take Microsoft's own copy of a DLL in place of gala's,
which places a gap that could be above the kernel or below it:

```sh
cargo xtask boot-test 'office_word$' --from-windows xmllite.dll
```

The program gets further, and what was missing was the DLL's; it stops in
the same place, and what was missing is under both. That is no more a
pass than a hot swap is -- `ran on Windows' own DLLs (not a real run)`,
exit status 4, refused in CI -- and the DLL still has to find what it
imports in the image.

The details, pitfalls and limits are in
[`docs/WORKFLOW.md`](docs/WORKFLOW.md) ("Machine snapshots", "Hot
swapping DLLs and the kernel into a snapshot (at your own risk)",
"Windows' own DLL in place of gala's (at your own risk)").

## Running your own programs

### A bootable image

Ready-made images of main's latest green build (the desktop demo; only
the latest is kept), with their SHA-256 and the commit they came from.
All of them are the update feed's latest release, made with each release
from the trees the feed publishes (one release carries both machines'
trees under one number): gala installed from them updates from
`https://updates.gala-os.com` (`gala system update`), each machine taking
its own architecture's files.

- x86_64 (BIOS and UEFI; also for a USB stick):
  https://updates.gala-os.com/images/latest/gala-x86_64.iso
- aarch64 (UEFI, QEMU `virt`):
  https://updates.gala-os.com/images/latest/gala-aarch64.iso
- the hardware report (x86_64, for a USB stick; it writes a text file
  about the machine onto the stick it boots from, see
  [First boot on hardware](#first-boot-on-hardware-how-to-report)):
  https://updates.gala-os.com/images/latest/gala-report.iso

Each has `.sha256` and `.commit` beside it (`.../gala-x86_64.iso.sha256`).

`cargo xtask iso` builds an image with every program and DLL and a kernel
command line saying what to run (`--arch aarch64` for aarch64's):

```sh
cargo xtask iso                                  # demo: hello, Go hello, 1000 goroutines
cargo xtask iso --scenario lua                   # any scenario: its files and command line
cargo xtask iso --scenario sqlite --name db      # -> target/debug/gala-db.iso
cargo xtask iso --file ~/hello.exe run=hello.exe # your own Windows program
cargo xtask iso --file ~/data.txt=data run=busybox.exe "args=sh%20-c%20%22cat%20C:/data/data.txt%22"
```

It prints the image's path (`target/debug/gala-<name>.iso`) and how to
boot it, e.g.:

```sh
qemu-system-x86_64 -cpu max -m 1G -smp 2 -cdrom target/debug/gala-demo.iso
```

`--file PATH[=DIR]` puts a file on the image as `C:\DIR\<name>`
(`C:\gala` by default, which is also the programs' current directory).
A program may import any of gala's DLLs; what it needs that gala lacks
shows up in the ledger lines at the end of the log.

### Booting a PC from a USB stick

The image is a hybrid ISO: written byte for byte to a USB stick it boots
on BIOS and UEFI machines. (Checked in QEMU as a raw disk under SeaBIOS
and OVMF and as a USB mass-storage device behind xHCI; not yet on
physical PCs.)

1. Build an image: `cargo xtask iso` (with `--scenario` or `--file` as
   above).
2. Write it to the stick. **This erases the stick**; check the device
   name twice.
   - Linux: find the stick with `lsblk` (say `/dev/sdb`, not a partition
     such as `/dev/sdb1`), then
     `sudo dd if=target/debug/gala-demo.iso of=/dev/sdb bs=4M conv=fsync status=progress`
   - macOS: find it with `diskutil list` (say `/dev/disk4`), then
     `diskutil unmountDisk /dev/disk4` and
     `sudo dd if=gala-demo.iso of=/dev/rdisk4 bs=4m`
   - Windows: Rufus (choose "DD image mode") or balenaEtcher.
3. Boot the PC from the stick (the boot menu key is often F12, F11, F10
   or Esc). On UEFI machines turn **Secure Boot off**: the Limine
   bootloader on the image is not signed.

The screen shows gala's boot log, then what the image was built to do:
the downloadable images (gala-os.com) end on gala's desktop, an image
built with `--scenario` runs that scenario's programs and prints
`gala: boot ok`. Needed: an x86_64 CPU with an APIC, RDRAND for programs
that ask for random numbers (Intel since 2012, AMD since 2015), and 256
MB of memory: the stick is not read after boot (the bootloader loads the
whole image into memory; only the report image below writes to it).
Installed on a disk (the start menu's "Install gala"), gala reads its files from the disk as they are used, and the
desktop and its programs run in 160 MB. Input is a PS/2 or USB keyboard
and mouse; the network a virtio-net card or a USB Ethernet adapter (see
[Not there yet](#not-there-yet)). The website's section on USB sticks
says the same for people who only want to try it.

### First boot on hardware: how to report

gala has not yet run on a physical PC. The report image boots like the
one above and writes what gala found on the machine back onto the stick,
so the result can be read on any other computer and sent back.

1. Download it, a separate image from the ones above (the same release
   as the x86_64 one, with its `.sha256` and `.commit` beside it):
   https://updates.gala-os.com/images/latest/gala-report.iso
   Or build it: `cargo xtask iso --report` (it prints where the image is,
   `target/debug/gala-report.iso`). Each build has its own volume id,
   and the kernel writes only to a USB stick whose report partition has
   it: never to the machine's disks, nor to a stick made from another
   build.
2. Write it to a USB stick of at least 256 MB, as in step 2 above (`dd`,
   or Rufus in "DD image mode", or balenaEtcher). **This erases the
   stick.** Put it in a USB port of the machine itself if you can (gala
   drives hubs, but so far only in virtual machines); a blue USB 3 port
   is fine.
3. In the firmware's setup turn **Secure Boot off**, then boot from the
   stick (the boot menu key is often F12, F11, F10 or Esc). UEFI or the
   legacy BIOS mode both work.
4. The screen shows the boot's log. When it says `hwreport: the report
   is on the USB stick (port N): GALA-REPORT/report-<n>.txt`, the
   report is written (wait for it; it can take a minute). The desktop
   starts 20 seconds later; the report is written again every 30 seconds
   while the log grows, and the machine can be switched off at any
   time. If the boot stops before that line, wait a minute anyway: what
   was gathered up to the last write is on the stick. If the screen says
   the report could not be written, take a photo of the screen instead.
5. On another computer, open the stick's `GALA REPORT` drive (a FAT32
   partition) and its `GALA-REPORT` folder: `report-1.txt` is the first
   boot's, `report-2.txt` the next one's, and so on. Windows may also
   show the stick's other partitions (the image's own) and offer to
   format them: say **Cancel**, formatting erases the image.
6. Send it as a hardware report on GitHub (the "Hardware report" issue
   form: https://github.com/bjorn-ali-goransson/gala-os/issues/new?template=hardware-report.yml),
   with the PC's maker and model and what the screen showed, and the
   file attached; also when gala did not start at all.

The report is plain text: the processor and its features, the firmware
(UEFI or BIOS, SMBIOS: the maker, model and BIOS version), the memory
map's totals, the ACPI tables, every PCI device with the driver gala
has for it (or none), the USB devices seen, the disks, the screen's
mode, the input devices, the sleeps and wakes (a wake that did not
finish, what woke the machine), the ledger's rows and the boot's whole
log.
Serial numbers (of the machine, its boards and disks) and network (MAC)
addresses are left out; nothing else in it is about the person, and
gala writes to no disk of the machine, only to the stick's report
partition.

### The kernel command line

Words separated by spaces, given after `cargo xtask iso ...`. The most
used (the full list is in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md),
"Kernel command line"):

| Word | Effect |
|---|---|
| `run=a.exe,b.exe` | run boot modules `C:\gala\a.exe`, then `b.exe` |
| `args=x,y` | their command lines, percent-encoded (`%20` space, `%22` quote, `%25` percent) |
| `start=srv.exe` | start servers first, without waiting for them |
| `restart=srv.exe` | make a `run=` program a service, started again when it ends |
| `as=system`, `as=admin`, `cwd=C:/dir` | run the programs as SYSTEM, or as the boot user elevated; set their current directory |
| `lxrun=/lx/prog` (`lxargs=`, `lxenv=`) | run a Linux program |
| `persist` | keep changes to C: and the registry on the virtio-blk disk |
| `profile=server` | never bring up the desktop |
| `console=prog.exe` | give a program a console window on the desktop |
| `display=virtio` | use a virtio-gpu screen |
| `noscreen` | keep the screen console off (faster under emulation) |
| `trace` | log every system call and user-mode fault |
| `events=syscall,image,thread,process,fault` or `all` | a JSON event stream on the debug console |
| `hook=window=shot+1` | a screendump as each top-level window becomes visible, 1 s after it does |
| `failpoint=heap:every:97 failseed=7` | inject failures (debug builds) |
| `record`, `replay=<file>` | record or replay a run's outside inputs |
| `handover=<n>` | hand the machine to a fresh kernel n times at the end, and let any program ask for one (GalaRequestHandover; tests) until then; without it only the updater may ask; `handover=0`: no handover requests at all |
| `qemu_exit`, `selftest`, `fault=<name>` | end QEMU with the result; run the kernel's own tests; provoke a CPU exception |

## How it fits together

### The layers

A Windows program on gala talks to the same DLLs it would on Windows;
only those DLLs, and the kernel under them, are gala's.

```mermaid
flowchart TB
    subgraph user["User mode (per process, in a session)"]
        app["Windows program (.exe)<br/>Go · Rust · mingw-w64 · MSVC · JDK · .NET · official releases"]
        crt["msvcrt.dll · ucrtbase.dll<br/>(gala's C runtimes)"]
        dlls["kernel32 · kernelbase · advapi32 · user32 · gdi32 · ws2_32<br/>shell32 · ole32 · bcrypt · ncrypt · secur32 · winhttp · ... (~50)"]
        ntdll["ntdll.dll<br/>loader · heaps · exception and APC dispatch · system call stubs"]
        tools["gala's programs<br/>conhost.exe · cmd.exe · gala.exe"]
        app --> crt --> dlls --> ntdll
        app --> dlls
        tools --> dlls
    end
    subgraph kernel["gala kernel (Rust)"]
        nt["NT layer (kernel/src/nt)<br/>system calls · objects and handles · processes, threads, jobs<br/>virtual memory and sections · files and pipes · waits and timers<br/>registry · AFD sockets · consoles and ConPTY"]
        sec["security<br/>tokens · descriptors · access checks<br/>LSA logons · sessions · UIPI"]
        shasha["shasha compositor (feature)<br/>windows · taskbar · start menu<br/>GalaDesktopAction (= the gala CLI)"]
        seam["platform seam (nt::platform)"]
        core["kernel core<br/>x86_64 and SMP · paging and TLB · XSAVE<br/>frames and heap · scheduler · one clock"]
        fs["ramfs (C:)<br/>+ disk log (persist)"]
        net["TCP/IP (smoltcp)"]
        drv["drivers<br/>virtio-net · virtio-blk · virtio-gpu<br/>framebuffer · PS/2 · serial"]
        rob["robustness<br/>failpoints · lockdep · watchdogs<br/>flight recorder · handover"]
        nt --> sec
        nt --> shasha
        nt --> fs
        nt --> net
        nt --> seam --> core
        fs --> drv
        net --> drv
        shasha --> drv
        rob -.- core
    end
    um["gala-um: the same NT layer<br/>as a Linux process (tests, debugging)"]
    ntdll -- "syscall" --> nt
    seam -. "hosted feature" .-> um
```

### Booting

```mermaid
flowchart LR
    fw["BIOS or UEFI<br/>(CD, disk or USB stick)"] --> limine["Limine<br/>kernel + boot modules<br/>+ command line"]
    limine --> init["kernel init<br/>GDT/IDT · memory map · paging · heap<br/>clock calibration · all CPUs (MADT)"]
    init --> drv["drivers<br/>virtio-net · virtio-blk · display"]
    drv --> fsinit["C: in memory<br/>boot modules under C:\gala,<br/>DLLs under C:\Windows\System32,<br/>registry seeded, user profiles"]
    fsinit --> persist{"persist?"}
    persist -- yes --> replay["replay the disk log<br/>(files and registry)"]
    persist -- no --> run
    replay --> run["start= servers, then<br/>run=a.exe,b.exe<br/>(as=system, restart=)"]
    run --> log["serial port + screen:<br/>output, ledger, nt: and stats: lines,<br/>gala: boot ok"]
    log -. "handover=n" .-> handover["hand over to a new kernel"]
```

### Starting a process

```mermaid
sequenceDiagram
    participant P as Parent (kernel32 CreateProcessW)
    participant K as gala kernel
    participant L as ntdll (child)
    participant C as Child program
    P->>K: GalaCreateProcess(image, command line, handles, environment, token)
    K->>K: image layout from the cache (shared code pages)<br/>address space, PEB, parameters, inherited handles,<br/>session from the token
    K->>L: initial thread at LdrInitializeThunk
    L->>L: process heap, load and bind DLLs (API sets), TLS, DllMain
    L->>C: NtContinue to the entry point
    C-->>K: system calls ... NtTerminateProcess
    K-->>P: process object signaled, exit code
```

### A system call

```mermaid
flowchart LR
    stub["ntdll stub<br/>mov eax, n · syscall"] --> entry["syscall entry<br/>(arch)"]
    entry --> dispatch["dispatch<br/>table of services"]
    dispatch --> handler["service<br/>e.g. NtReadFile"]
    handler --> objects["objects and handles<br/>granted access"]
    objects --> acc["access check<br/>token vs descriptor"]
    handler --> back["status in rax<br/>back to user mode"]
    dispatch -.-> obs["ledger (gaps) · trace<br/>events · nt: counters · flight recorder"]
```

### Security and logons

How a login over SSH becomes a process with its own token (SECURITY.md):

```mermaid
sequenceDiagram
    participant H as Host ssh
    participant S as sshd (SYSTEM, session 0)
    participant A as advapi32 / secur32 (LSA)
    participant K as gala kernel
    participant U as User's shell
    H->>S: TCP connection (port 22 via QEMU)
    S->>S: key or password checked<br/>(authorized_keys owned and protected: ACLs)
    S->>A: LsaLogonUser (S4U or interactive)
    A->>K: token: user SID, groups, privileges,<br/>integrity level, session
    S->>K: CreateProcessAsUserW(token)<br/>sshd-session, then the shell
    K->>K: every open checks the token<br/>against the object's descriptor
    K-->>U: process in the user's session<br/>(Local\ names under \Sessions\n)
    U-->>H: output over the channel
```

### Consoles and remote shells

```mermaid
flowchart LR
    ssh["host: ssh -tt"] -- TCP --> sess["sshd-session.exe"]
    sess -- "CreatePseudoConsole<br/>(pipes)" --> con["conhost.exe --headless<br/>console ↔ VT sequences"]
    con --> sh["busybox sh / cmd.exe"]
    sh -- "console API<br/>(WriteConsole, ReadConsoleInput)" --> con
    con -- "VT out, keys in<br/>Ctrl+C, resize" --> sess
    desk["console= on the desktop"] --> win["conhost.exe console window<br/>on shasha"]
```

### Networking

```mermaid
flowchart TB
    prog["program: Winsock calls<br/>(socket, connect, WSARecv, select, AcceptEx ...)"] --> ws2["ws2_32.dll · mswsock.dll"]
    ws2 -- "NtDeviceIoControlFile on \Device\Afd" --> afd["AFD in the kernel<br/>TCP and UDP endpoints · pending requests<br/>polls · completion ports"]
    afd --> nett["net thread: smoltcp TCP/IP"]
    nett --> lo["loopback (127.0.0.1)"]
    nett --> vio["virtio-net card<br/>(QEMU user network, host port forwards)"]
```

### The desktop and the command line

Every desktop action goes through one kernel entry point, so the `gala`
command can do anything the mouse can (ROADMAP SD):

```mermaid
flowchart LR
    mouse["mouse and keyboard<br/>(PS/2)"] --> shasha["shasha<br/>taskbar · start menu · caption buttons · Win+arrows"]
    cli["gala start / windows / activate<br/>minimize / snap / close / wallpaper / ps / kill"] --> act
    shasha --> act["GalaDesktopAction<br/>(UIPI checked against the caller's token)"]
    act --> reg["window registry<br/>(per session: planned)"]
    reg --> comp["compositor"]
    comp --> scr["framebuffer or virtio-gpu"]
    prog["GUI program<br/>user32 · gdi32"] --> reg
    uia["UI Automation clients<br/>(FlaUI)"] --> reg
```

### C: kept on the disk

```mermaid
flowchart LR
    prog["programs write files<br/>and registry keys"] --> ram["ramfs and registry<br/>(the working copy, in memory)"]
    ram -- "records: Create, Write,<br/>SetSize, Rename, Delete ..." --> logv["disk log<br/>(two areas, CRC per record,<br/>compacted into a snapshot)"]
    logv --> blk["virtio-blk"]
    blk -. "next boot" .-> replay["replay over the boot's files"]
    replay --> ram
```

### Kernel handover (toward live update)

```mermaid
sequenceDiagram
    participant O as Running kernel
    participant N as New kernel image
    participant P as Programs
    O->>O: check the new ELF (signed, version allowed)<br/>sync the disk log
    O->>O: park the other CPUs
    O->>O: write the handover record: memory map, clock, CPUs,<br/>modules, volume, processes, address spaces, sockets
    O->>N: jump (no firmware, no bootloader)
    N->>N: frames from the record's map, clock carried,<br/>CPUs brought back
    N->>P: processes, threads, handles and sockets rebuilt
    P-->>N: programs carry on (a sleep or a connection<br/>spans the handover)
```

### Building on gala

The self-hosting scenarios chain real tools, each running as Windows
programs on gala:

```mermaid
flowchart LR
    sh["busybox sh<br/>(script)"] --> tar["tar / unzip<br/>unpack sources"]
    tar --> tcc["tcc.exe"]
    tcc --> rt["libtcc1.a<br/>(tcc's runtime, built on gala)"]
    tcc --> tcc2["tcc2.exe<br/>(tcc compiled by itself)"]
    sh --> make["busybox make"]
    make --> tcc
    tcc --> lua["lua.exe (Lua's makefile)"]
    tcc --> sqlite["sqlrun.exe + SQLite"]
    lua --> out["programs run on gala<br/>output compared with Windows"]
    sqlite --> out
```

### Testing and troubleshooting

```mermaid
flowchart LR
    tp["test program<br/>user/&lt;name&gt;_test<br/>expected = Windows' results"] --> sc["scenario in xtask<br/>command line + expected lines"]
    sc --> unit["host unit tests"]
    sc --> um["gala-um<br/>(Linux process, ms)<br/>fault-test · sim-test"]
    sc --> qemu["QEMU boots<br/>(BIOS/UEFI, 2 CPUs)"]
    tp --> win["Windows 11<br/>run-all.ps1"]
    qemu --> rep["cargo xtask report"]
    qemu -- "failure" --> fail["target/failed/&lt;scenario&gt;.log<br/>triage block · state dump<br/>crash report · events"]
    qemu --> hist["history.jsonl<br/>flaky and slower scenarios"]
    win --> cmp["cargo xtask compare"]
    rep --> cmp
```

## Repository layout

| Path | What it holds |
|---|---|
| `kernel/` | the kernel: `arch` (x86_64, SMP, paging, virtio), `boot`, `mm`, `sched`, `fs` (ramfs, disk log), `disk` (virtio-blk), `net` (virtio-net, smoltcp), `display` (framebuffer, virtio-gpu), `nt` (the NT system call layer, security, registry, desktop), `lx` (the Linux personality), `handover` (kernel handover), `trust` (signed updates), `hosted` (gala-um's platform) |
| `kernel/lx_abi/` | Linux ABI data (signal numbers, struct layouts), host-tested |
| `user/<dll>/` | gala's DLLs: `testntdll` (ntdll), `kernel32`, `kernelbase`, `msvcrt`, `advapi32`, `user32`, `gdi32`, `ws2_32`, `shell32`, `ole32`, ... |
| `user/conhost`, `user/cmd`, `user/gala`, `user/galapkg` | gala's own programs: the console host, cmd.exe, the `gala` command, `gala install` |
| `user/<name>_test/` | Windows test programs (Rust on `user/ntrt` or kernel32; some C and C#) |
| `user/lx/` | Linux test programs and their expected (real Linux) transcripts |
| `user/go_*`, `user/nginx`, `user/busybox`, `user/tcc`, `user/lua`, `user/sqlite`, `user/java`, `user/postgres`, `user/sshd`, ... | real programs: build scripts, test scripts, configuration, data |
| `user/bin/` | the checked-in binaries (and `run-all.ps1` for Windows) |
| `galavm/` | gala's own virtual machine program (KVM, Windows Hypervisor Platform): the screen in a window, over RDP, or shared with a browser |
| `tools/share_test/` | the shared screen tried with real browsers |
| `um/` | gala-um, the NT layer as a Linux process |
| `galavm/` | galavm, gala's own virtual machine program (KVM on Linux, Windows Hypervisor Platform on Windows) |
| `xtask/` | the build and test driver (`cargo xtask ...`) and the scenarios |
| `docker/` | the Docker image for running the tests anywhere |
| `fonts/`, `vendor/` | the fonts the screen uses; vendored, patched crates (`smoltcp`, `getrandom`) |
| `web/` | the gala-os.com website: React components prerendered to static HTML, built by Vite and published to GitHub Pages |
| `docs/` | the documentation (see [Documentation](#documentation)) |

## Contributing

Issues, questions and discussion are welcome. Pull requests are not
accepted for now: without a license, contributed code would have no clear
terms.

## License

Copyright (c) 2026 Björn Ali Göransson. No license is granted (see
[`LICENSE`](LICENSE)). The source code is published so that people can
read it and follow the project, but all rights are reserved: publishing it
does not give permission to use, copy, modify or redistribute it (GitHub's
terms of service still allow viewing and forking on GitHub itself). The
`license = "LicenseRef-Proprietary"` in `Cargo.toml` means the same thing.

Third-party components in this repository (the programs under `user/bin`
built from third-party source, and the crates gala links) keep their own
licenses; [`THIRD_PARTY.md`](THIRD_PARTY.md) lists each one with its source.
