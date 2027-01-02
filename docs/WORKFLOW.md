# Working on gala-os (handbook for agents and humans)

How work is done: the test-first loop, the commands, the tools, program
recipes, debugging recipes and the pitfalls met so far. Read `CLAUDE.md`
first, then this, then the parts of `ARCHITECTURE.md` you touch.
`ROADMAP.md` says what is done and what comes next (its "Current focus" is
the order to work in). README.md is the short quick start; this is the
full reference.

Contents: [The loop](#the-loop) ·
[Building, running and testing](#building-running-and-testing) ·
[Writing tests and adding functions](#writing-tests-and-adding-functions) ·
[Program recipes](#program-recipes) · [Tools](#tools) ·
[Debugging and troubleshooting](#debugging-and-troubleshooting) ·
[Things that are easy to get wrong](#things-that-are-easy-to-get-wrong) ·
[Hygiene sweeps](#hygiene-sweeps) · [Where things are](#where-things-are)

## The loop

Every piece of work starts from a test program whose expected results
are those of real Windows (pinned build: Windows 11 24H2, build 26100),
or of real Linux for the Linux personality.

### One chunk of work

1. **Test first.** Create `user/<feature>_test/` (copy `Cargo.toml` from
   another test with `sed 's/file_test/<feature>_test/g'`). Its `main`
   returns 0 or the number of the failing check and prints
   `<feature>_test: ok`, or on a failure one line with the check's
   number, the value it got and its source line (`check N got X (line
   L)`: `#[track_caller]` on every method of its `Checks`, the line from
   `core::panic::Location::caller()`), so a report from any machine
   names the line without counting checks. Expected values are what real Windows returns;
   say in the doc comment what is assumed.
2. **Wire it up:**
   - `xtask/src/main.rs`: add to `USER_PROGRAMS`, add a `Scenario`
     (`cmdline: "qemu_exit run=<feature>_test.exe [args=...]"`), and, if
     it needs the test ntdll or DLLs, `EXTRA_MODULES` entries
     (`("x_test", "ntdll.dll", "Windows/System32")`).
   - Root `Cargo.toml` workspace members.
   - `.github/workflows/ci.yml`: append `-p <feature>_test` to the
     Windows-target clippy line; test DLLs go on the DLL build/clippy
     lines.
   - `user/bin/run-all.ps1` only if the program needs arguments on
     Windows.
   - A multi-threaded program also goes in `SIM_PROGRAMS`, and in
     `FAULT_PROGRAMS` once its fault sweep passes. A program that cannot
     run in gala-um goes in `NOT_IN_UM` with the reason.
3. `cargo xtask boot-test <feature>_test`: see it fail for the right
   reason.
4. Implement. Host unit tests for pure logic (`#[cfg(test)]` in the
   module).
5. Run the checks below; update the docs; commit with a message saying
   what the test checks and what changed; push.

### Before committing

All must pass:

```sh
cargo fmt --all
# every clippy/build line CI runs (selected by content, not line number)
grep -E '^ +cargo (clippy|build --release)' .github/workflows/ci.yml | sed 's/^ *//' | bash -e
cargo xtask test            # lint, binaries, stub-audit, host tests, alloc-audit, gala-um, fault-test, replay, every boot scenario
cargo xtask export-tests    # refresh user/bin (CI compares)
cargo xtask gen-trace       # refresh gala's DLLs' traced slots (CI compares)
```

- CI (`.github/workflows/ci.yml`, GitHub's hosted runners; the
  repository is public) runs on every pull request and on main after a
  merge (a branch without a pull request gets no run; a newer push to a
  pull request cancels the older run). Work reaches main through a pull
  request once its checks are green: main's ruleset (`main-run-ci`, no
  one exempt) requires `windows`, `linux` and `ci-ok`, the last of which
  passes only when every job did, the boot groups included. Auto-merge
  waits for the required checks and no others, so a job is binding on it
  only through `ci-ok`.
  The workflow's token can read the repository and nothing more
  (`permissions: contents: read`), every checkout is made with
  `persist-credentials: false` (no token is left in `.git/config` for a
  build script or test program to read; nothing in CI pushes), and every
  action is pinned by its commit with the tag beside it
  (`actions/checkout@<sha> # v4.4.0`): a tag can be moved, a commit
  cannot. Moving to a newer release means writing its commit
  (`git ls-remote --tags https://github.com/actions/<name>` names the
  commit each tag is at) and its tag, in every workflow that uses it.
  Its jobs, and `ci-ok` after them ("The two pipelines stay apart"):
  - `linux` (Ubuntu 26.04): the format and clippy lines, `cargo xtask
    lx-expect && git diff --exit-code user/lx`, `cargo xtask test
    --no-boot` (everything but the boots), `cargo xtask export-tests`
    with an unchanged `user/bin` and `user/pk_install_test` after it
    (checked-in binaries and transcripts must match their sources) and
    `cargo xtask gen-trace && git diff --exit-code user/d2d1
    user/d3d10_1 user/xmllite` ("Generated code").
  - `mesa` (Ubuntu 26.04): `cargo xtask mesa`, cached by its key
    ("RADV built from source"); `boot` waits for it.
  - `llama` (Ubuntu 26.04): `cargo xtask llama`, llama.cpp built for
    Windows, cached by its key ("llama.cpp for Windows"); `boot` waits
    for it.
  - `binaries` (Ubuntu 26.04): every build script `user/binaries.txt`
    names, run with Ubuntu's mingw-w64, clang, lld, Mono and glslang
    packages (`cargo xtask binaries --build`), then an unchanged tree
    ("Checked-in binaries").

### Generated code

Some of what is checked in is generated from the rest of it, so that a
property holds by construction rather than by everyone remembering: the
test binaries in `user/bin` (`export-tests`), the Linux transcripts in
`user/lx` (`lx-expect`), the traced vtable slots of gala's DLLs
(`gen-trace`), and kernel32's code page and character-class tables
(`tools/nls_codepages.py`). Each has the same shape. The generator
writes into the working tree, the result is committed with the change
that caused it, and CI runs the generator again and fails on a diff --
so a generated file that does not match its source is a failed build,
not a silence.

`gen-trace` (`xtask/src/gentrace.rs`) is the newest: it reads each DLL's
vtable slot lists, writes a wrapper per slot that records the first call
reaching that method (OBSERVABILITY "Missing-features ledger"), and
rewrites the slot list to point at the wrapper. The block it writes is at
the end of each module, after a `// ==== generated by ...` marker, and
everything from the marker to the end of the file is the generator's.
Method names come from `// gen-trace` directives beside the slot lists
(`prefix <p> <Interface>`, `fn <name> <Interface>::<Method>`, `skip
<name>`, `records <module>` for a module whose stubs record themselves);
a slot no directive explains is an error, which is the point. A DLL
whose slots are named in snake_case cannot derive its method names from
a prefix and names each slot itself with `fn`, as xmllite's twenty-three
do.
Pitfall: do not edit below the marker -- the next `gen-trace` throws it
away. Change the function it wraps, or the directives, instead.

`tools/nls_codepages.py` writes `user/kernel32/src/codepages/tables.rs`:
the single-byte code pages kernel32 converts through and
GetStringTypeW's CT_CTYPE2/CT_CTYPE3 classes, from
`tools/nls_codepages.json`. Both are checked in, and the JSON is the
measurement: `python -I tools/nls_codepages.py --measure` on a Windows
machine calls MultiByteToWideChar for all 256 bytes of every page the
script's `PAGES` names, GetCPInfoExW for each page's name and
GetStringTypeW over the whole Basic Multilingual Plane, and rewrites it.
That mode is the only part that needs Windows, so writing the Rust runs
anywhere and CI re-runs it and diffs (`python3 -I
tools/nls_codepages.py > user/kernel32/src/codepages/tables.rs`). Adding
a page is a line in `PAGES` and a `--measure` run. Nothing in the JSON is
the measuring machine's own configuration: every page is named there and
none is read from GetACP or GetOEMCP, so a machine with another ANSI code
page measures the same bytes.

  - `boot (i/6)`: every boot scenario, dealt out over six runners with
    `XTASK_SHARD=i/n` (`cargo xtask boot-test` boots the i-th of n
    round-robin shares of the planned VMs; a batch stays in one share,
    and the shard prints what it took). A failed shard keeps
    `target/failed/` (each failed boot's log and triage) as an artifact.
    Each shard (and the `linux` job, for what its host tests and
    gala-um use) keeps its pinned downloads (`target/prebuilt`, without
    Chromium's symbols) in the Actions cache between runs, keyed by
    `xtask/src/main.rs` with the shard's older caches restored: every
    download is checked against its pinned checksum at each use, so only
    what is missing is fetched (a release host's outage fails only a run
    that needs a new download). The boot shards save that cache even
    when a boot failed, so a package fetched once is not fetched again on
    every run until a whole shard passes.
    The runners have hardware virtualization: a step opens /dev/kvm to
    the runner's user, so the boots run under KVM (the boot log's
    `xtask: vm time` line, and a QEMU standard error without "falling
    back to tcg", show it). A step deletes the runner's preinstalled
    Android, .NET and GHC toolchains for disk space.
  - `windows` (Windows Server 2025, build 26100: the pinned build): the
    checked-in `user/bin` through `run-all.ps1`, elevated, with the
    `galatest` account and Defender excluded from the checkout, as the
    sweep brief asks. The report (`windows.json`,
    `windows-output.txt`) is the job's `windows-report` artifact, in
    `cargo xtask compare`'s schema; `user/windows/ci_summary.py` writes
    the job summary (passes, and each failing program's exit and line).
    With `user/windows/ci-passing.txt` (program names) the job fails
    when a listed program does not pass on Windows: a test's expectation
    stopped being Windows' answer. A program that passes there belongs on
    that list, or its regression fails nothing; add it once it has exited
    0 in several consecutive runs of the job (one green run cannot tell a
    reliable pass from a lucky one), and leave off a program that skips,
    whose skip exits 0 anyway. Each program that ended with an
    exception status is run again under `user/windows/fault.py --report`
    (a debugger: exception code, module+offset, address, the first-chance
    exceptions before it, and every thread's stack at the fault, the
    faulting thread first; a deep stack shows its innermost 32 and
    outermost 24 frames, since a fault inside the exception dispatcher
    recurses and leaves the fault that started it at the outer end), into the summary and `faults.md` in the
    artifact. The re-run gets `_NO_DEBUG_HEAP=1`: a process started
    under a debugger otherwise gets the debug heap, whose different
    layout hid msvcrt_test's crash in most re-runs. A fault that does
    not happen on the first re-run is
    sampled a few more times, at most eight runs or 30 seconds, so that
    an intermittent one still leaves an address; the line says which
    attempt it took, and a program that never faults in those runs says
    so with how many there were and the exit statuses it gave instead.
    A program still running at run-all's 60 s timeout has its threads'
    stacks read before it is killed (`fault.py --stacks <pid>`: every
    thread suspended, then each walked by dbghelp's StackWalk64, with
    the suspend count of one the program had suspended): the report's
    `stacks` field is the first thread's top frames, the whole capture
    is `stacks/<program>.txt` in the artifact and follows what the
    program printed in `windows-output.txt`, and the summary's "Where
    the programs that timed out were" lists each with its last line.
    A hang seen one run in many is only explained by that capture:
    re-running would most likely not hang. Frames read
    `module+offset (symbol+displacement)`, the symbol being the nearest
    export when no PDB is found (no symbol server is used), so it can
    name a neighbour of an unexported function; the offset is the fact.
    It reads the program's own threads, not a child's. A test that can
    hang prints a line per step as it goes, each written at once (an
    unbuffered `WriteFile`; a C test sets `setvbuf(stdout, NULL,
    _IONBF, 0)`, since msvcrt buffers a stdout that is a pipe and a
    crash loses the buffer), so the last line says where it was
    (`etwlock_test`, `msvcrt_test`). An intermittent fault is a race in
    the test or the system, not the runner's weather: compare the two
    reports program by program (`windows.json` in each artifact), then
    look for what the program reads that another thread may change.
    `loader_test` ended 0xc0000005 on one run in ten while it walked
    PEB.Ldr's lists without the loader lock, which Windows' loader
    threads change them under; a test that reads the loader's lists
    takes the lock (LdrLockLoaderLock) for the walk.
    When that failure line is all you have, do not wait out another
    run: the programs in `user/bin` are ordinary Windows .exe files, so
    the one that failed runs on the development machine's own Windows
    and prints the same check number in a second
    (`user/bin/<program>.exe`, exit status the check number). The
    verdict the job reached is reproduced locally with
    `python user/windows/ci_summary.py <the artifact's windows.json>
    --baseline user/windows/ci-passing.txt`, which names the programs
    the baseline expects to pass and which of them did not. Two
    cautions: the development machine is usually not the pinned build,
    so an answer that differs between builds is only settled by the
    job; and a COM or locale answer can depend on what the process did
    before the call, so reproduce the program, not a probe of the one
    call.
- Commit messages pass through the shell: do not put backticks in a
  double-quoted `-m`; use a heredoc with `-F -`.
- Borrowed code or a new dependency gets a `THIRD_PARTY.md` entry in the
  same commit.

### Documents to update (same commit)

- `docs/ROADMAP.md`: move the item to done, with the test name.
- `docs/ARCHITECTURE.md`: how it works, invariants, TODOs.
- `docs/WORKFLOW.md`: a new convention, tool or pitfall.
- `docs/OBSERVABILITY.md`: new logs, events or failure reports.

### Rules for every change

- `cargo xtask lint` passes (the pre-commit hook in `hooks/` runs it;
  any xtask run enables the hook with `core.hooksPath`): the analyzers
  of `xtask/src/lint.rs` and `cargo fmt --check`. A finding names its
  file, line and analyzer; fix the code, or for `event-reset` justify
  the site with `// lint(event-reset): <reason>`, or for `wait-site`
  add the reviewed site to `WAIT_SITES` with the review's reason.
- The pre-push hook runs the same `cargo xtask lint`, and nothing
  heavier. A hook is a convenience, not a gate anything may depend on:
  it runs on one machine, it is off in a fresh checkout until an xtask
  run enables it, and `--no-verify` turns it off; so what must hold for
  a change to land belongs in CI, and a hook stays cheap enough that
  skipping it is never worth it.
- `cargo xtask lint --full` is that plus every command of CI's Clippy
  step, read from `.github/workflows/ci.yml` (add a crate's line there
  and this runs it too). It names the commands that failed. Run it by
  hand before opening a pull request, and when a change touches a
  crate's lints or adds a crate -- it is minutes, which is why no hook
  runs it, and it is still cheaper than finding the same thing in CI.
- **A long message goes on one source line.** rustfmt here rewrites a
  `\`-newline continuation inside a string literal by joining the
  lines and keeping the indentation, so a sentence written over three
  source lines prints with eighteen spaces in the middle of it. Three
  messages carried one for some time, because each is on a path no
  test takes. Write the literal on one line, however long: one
  rustfmt cannot rewrap is one it cannot mangle. `cargo test -p
  xtask`'s `no_message_carries_spaces_rustfmt_left_behind` fails on a
  run of nine spaces inside a string anywhere in `kernel/src`.

- **Observability is part of every change** (OBSERVABILITY.md): a new
  subsystem, driver, boot stage, format or test comes with its
  logs/events and what a failure leaves behind; when a failure's cause
  had to be guessed, add the missing telemetry with the fix.
- **Fallible allocation only** (`try_box`, `try_push`, `try_reserve`,
  `mm::heap::try_to_vec`); clippy bans the rest (`collect` and `to_vec`
  included) and `cargo xtask alloc-audit` finds what clippy cannot see
  ("Fault injection"); it still flags growth after a reservation the
  compiler moved into another function (`VecDeque::push_back`,
  `TryVec::try_insert` inlined: `extend(once(..))`, or `try_push` and
  `rotate_right(1)` for a front insert, pass). Code that frees memory
  (writeback, eviction) must need none: reserve its buffers up front.
  `unsafe` only where `CLAUDE.md` allows it, each block with a
  `SAFETY:` comment.
- **Unsupported paths are recorded**: when you leave a flag, class or
  case unimplemented, call `nt::ledger::record(service, what, detail)`
  there (in DLLs: `unsupported(b"dll!Name(case)", detail)`), so real
  programs that need it show up in `target/report/ledger.md`.
- **What gala has, it reports**: a program asks what the system can do
  before it uses it, and takes the answer. A feature that works but is
  not in the answer is a feature no program reaches: gala's volume kept
  per-file security descriptors, hard links, reparse points and POSIX
  unlink and rename while FILE_FS_ATTRIBUTE_INFORMATION left all four
  out, so a program that asks -- Office's installer asks before it
  stages a file -- could not use any of them (`file::VOLUME_ATTRIBUTES`,
  `user/volume_test`). When you add a feature, add it to what reports
  the system's features (the volume's flags, a device's
  characteristics, GetVersionEx, IsProcessorFeaturePresent, an
  interface's capability bits), and nowhere claim one that is not
  there.
- **Constants come from headers**: values typed in by hand go wrong
  silently (a wrong STATUS_OBJECT_NAME_EXISTS once matched a test that
  agreed with it). With mingw-w64 installed (`apt install
  mingw-w64-common`, or the cross compiler), `cargo test -p xtask`
  compares every NTSTATUS in `kernel/src/nt/status.rs` with
  `ntstatus.h`; check other constants the same way when you add them:
  error codes against `winerror.h`, IIDs and CLSIDs against the SDK
  header that declares them (`DEFINE_GUID`/`__CRT_UUID_DECL` in
  `/usr/share/mingw-w64/include`). A DLL and its test typed from the
  same wrong source agree with each other and pass on gala: d2d1's
  IID_ID2D1Factory and kernel32's ERROR_SXS_SECTION_NOT_FOUND were
  wrong in both until Windows refused them. Likewise read a probe
  report's raw value, not the name it gives (`0x88982f0b` is
  WINCODEC_ERR_UNSUPPORTEDVERSION, which one report called
  NOTINITIALIZED).
- **System call numbers** live in `kernel/src/nt/syscalls.rs` and
  `user/ntrt/src/lib.rs` and must match ("Test programs").
- **Architecture-specific code only under `kernel/src/arch`**
  (ARCHITECTURE "The architecture seam"): elsewhere use its neutral
  accessors (`UserRegs::ip`, `SyscallFrame::number`, `TrapFrame::kind`,
  `cpu::cycles`, `arch::timer`, ...); what is Windows' or Linux's ABI on
  x86-64 goes in `nt/abi/x64/` or `lx/machine/x86_64.rs`, with a stub in
  their aarch64 counterpart. The aarch64 check enforces it: `cargo clippy
  -p kernel --target aarch64-unknown-none-softfloat -- -D warnings` (CI; `rustup
  target add aarch64-unknown-none-softfloat` if the toolchain lacks it). A new
  arch function used outside `arch` needs its aarch64 stub (it may end
  in `unported`).
- **gala's DLLs build for ARM64** (`aarch64-pc-windows-msvc`, CI's
  Clippy step: a clippy run and a build, since Clippy does not assemble
  inline assembly; wow64 excepted). Each DLL's architecture-specific
  code is in its per-architecture module (`x64.rs`, `x86.rs`,
  `aarch64.rs`: kernel32, msvcrt, ntdll) or behind a `cfg` with an ARM64
  branch: the TEB through x18 (`[x18 + 0x68]` is LastErrorValue, as
  `gs:[0x68]` on x64), 64-bit layouts under `target_pointer_width =
  "64"` rather than `target_arch = "x86_64"`, `_fltused` and ntdll's
  C helpers under `not(target_arch = "x86")`. Where ARM64 needs the
  port (its CONTEXT services, unwinding, FPCR), the stub records the gap
  in the ledger and ends the process (`unported`).
- **shasha features: the `gala` command first.** Everything the
  graphical shell does can be done from a terminal. Make a new feature a
  named action (`nt::desktop::Action`, or a new GalaDesktopAction
  request in `nt/action.rs` and `user/gala`); its command is an entry in
  `COMMANDS` (`user/gala/src/commands.rs`: words, summary, category,
  effect, arguments), from which its parsing, `gala help` and its MCP
  tool (`gala mcp`) come, and a case in `run_args`'s match (which does
  not compile without it); `cargo test -p gala` checks the table's
  shape. Test it through `gala` as
  `gala_cli_test` does (start the program with `gala start`, wait on
  `gala windows`, check what the program saw), and only then bind the
  mouse or a key to the same action. A `gala` command is also the easy
  way to put a screen test's window where its pixel checks expect it.

## Building, running and testing

### Commands

`cargo xtask <command> [--release]`; `--release` builds an optimized
kernel (user programs are always release builds). Running `cargo xtask`
alone prints the usage.

| Command | What it does |
|---|---|
| `build` | kernel, DLLs, programs, `target/<profile>/gala-os.iso` |
| `run [--headless]` | build, then boot in QEMU (UEFI) with the serial log on stdio |
| `test` | `stub-audit`, host unit tests, `x64emu-decode-check`, `alloc-audit`, `um-test`, `um-test --interp`, `replay-test`, `wasm-test` (not with `--no-wasm`), then every boot scenario not in `PENDING` or `MANUAL` |
| `boot-test [filter]` | boot scenarios only; a filter matches names containing it, `name$` exactly that one, `a,b,c` exactly those (bare names: `a$,b$` matches nothing) |
| `export-tests` | copy the built test programs and DLLs to `user/bin/`, then remake derived test data |
| `binaries [--build]` | check `user/binaries.txt` (what makes each checked-in binary export-tests does not) against the tree; `--build` runs every build script it names ("Checked-in binaries") |
| `gen-trace` | generate the wrapper of every vtable slot of gala's DLLs ("Generated code") |
| `hotswap-diff <old> <old.map> <new> <new.map>` | what `--hot-swap-unsafe` would patch in a DLL or the kernel, or why it refuses ("Hot swapping DLLs and the kernel into a snapshot") |
| `iso [--name N] [--scenario S] [--file PATH[=DIR]]... [cmdline...]` | a bootable image ("Bootable images and USB sticks") |
| `screenshot [--uefi] [--at 1,3,5] [--name N] [--scenario S] [cmdline...]` | PNGs of the screen ("Screenshots") |
| `serve <scenario> [port]` | boot a network scenario and keep it running ("Serving to a browser", "SSH into a running gala", "Remote desktop into a running gala") |
| `um-test [filter]` | the program scenarios that `runs_in_um`, in gala-um; the filter reads as `boot-test`'s and matching nothing is an error |
| `galavm-test [--release] <a,b,c>` | the named scenarios on galavm, gala's own virtual machine program, instead of QEMU (KVM only; `--list` names those it takes, and why not the others: ARCHITECTURE "galavm"; a screen check's steps run, input included; disks and the network as the scenario has them under QEMU); a failure prints the serial log, its addresses named and the triage, and leaves `target/galavm/<name>.log`, `.events.jsonl` and `.phases.log` (the last phases are shown when the machine ended other than by the kernel's exit) |
| (Windows, PowerShell) `$env:CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER='link.exe'; $env:RUSTFLAGS='-D warnings'; cargo build --release -p galavm` | `galavm.exe` (the two variables: "Building galavm.exe" under "Things that are easy to get wrong"), the Windows Hypervisor Platform backend; `galavm.exe --probe` says whether WHP can run it here (or what to turn on), `galavm.exe --tree <tree>` boots a tree as on Linux, with `--window` its desktop in a window (a tree with a desktop and programs to start: `target/galavm/cmd_prompt-tree`, which `galavm-test --release cmd_prompt` leaves; `desktop_at_boot-tree` has the desktop alone, its tiles start nothing; without `--release` the kernel is a test build, whose drawing is slow); `--rdp 127.0.0.1:3390` serves it to Remote Desktop clients (on Linux too; user `gala`, the password printed, or GALAVM_RDP_PASSWORD's, or `--rdp-password-file`'s first line; `0.0.0.0:3390` for other computers) (CI keeps `galavm-hello-tree` and `galavm-windows` as artifacts) |
| `um-test --interp [filter]` | the same programs with their code interpreted (`um --interp`): the ratchet `INTERP_PROGRAMS`, or what the filter names |
| `x64emu-decode-check [file...]` | the x86-64 interpreter's decoder against objdump on every instruction of gala's own x64 and x86 binaries in user/bin ("The x86-64 interpreter") |
| `wasm`, `wasm-test [filter]`, `wasm-serve [--port N] [--run=<program>.exe] [--check]`, `wasm-page <dir>` | gala in WebAssembly: build the module, run its scenarios in Node, serve the page to a browser with its packages (`--run=`: with those programs' bundle; `--check`: in Playwright's Chromium, the Nginx package asked for and its page opened in a tab through the bridge), write the page bundle the website publishes, its packages beside it ("gala in WebAssembly", "The website") |
| `fault-test [filter] [--sweep[=frame\|net_tx]]` | gala-um under injected failures ("Fault injection") |
| `sim-test [filter] [--seeds N] [--seed S] [--all]` | gala-um's deterministic simulation ("Deterministic simulation") |
| `replay-test` | record programs' inputs in gala-um and replay them, live and simulated |
| `lx-expect [--record] [--no-build] [--runs N] [<test>...]` | the Linux test programs (or the ones named) on this host against their transcripts |
| `alloc-audit [kernel ELF] [--all]` | infallible allocations in the kernel's machine code |
| `stub-audit` | the 32-bit ntdll's stubs agree with every DLL's declaration of them and with wow64.dll's table (argument sizes, words) |
| `symbolize <log> [--release]` | resolve kernel backtraces in a serial log |
| `triage <serial log> [events.jsonl]` | the triage block of a log ("When a test fails") |
| `events <events.jsonl>` | summarize an event stream |
| `office-source [--pin]` | fetch the pinned Office build's files from Microsoft's CDN into the host's cache, for `office_install_local` ("Office's fast path"); `--pin` prints their checksums |
| `boot-test <scenario> --from-windows <dll>[,<dll>...]` | the same run with Microsoft's own copy of those DLLs in place of gala's, to place a gap above the kernel or below it ("Windows' own DLL in place of gala's"); never a pass (status 4) |
| `snapshots [rm <name>]` | the machine snapshots in `target/snapshots` ("Machine snapshots"); `boot-test <scenario> --snapshot-at <line> --snapshot-name <name> [--snapshot-stop]` takes one, `boot-test --from-snapshot <name>` resumes one |
| `disk-files <image> [C:/path] [--out DIR]` | what a disk image holds on C: (the files programs wrote, read with the kernel's own volume, log and file-system code); `--out` copies them ("Disk tests") |
| `otel <log\|events.jsonl\|scenario> [events.jsonl] [--out P] [--endpoint URL]` | OTLP/JSON ("OpenTelemetry") |
| `profile <events.jsonl\|scenario> [--pid N] [--tid N] [--from S --to S] [--top N] [--symbols DIR] [--release]` | the sampling profiler's report (OBSERVABILITY `sample`) |
| `perfetto <events.jsonl\|scenario> [--out FILE]` | a Perfetto trace for ui.perfetto.dev (OBSERVABILITY "Visualization") |
| `bench [bench-windows.txt]` | `user/bench` on gala ("Benchmarks") |
| `report` | every test program on gala -> `target/report/gala.{json,md}` |
| `compare <windows.json> [gala.json]` | against `run-all.ps1`'s report from Windows |
| `docker-test [xtask args]` | run `cargo xtask test` (or the args) in `docker/test.Dockerfile` |
| `qemu` | build the pinned QEMU ("QEMU") |
| `bake-fonts`, `bake-icons` | rasterize the desktop's fonts and icons ("Screenshots") |

To compare with Windows: copy `user/bin` to a Windows 11 machine, run
`powershell -ExecutionPolicy Bypass -File run-all.ps1 -Out windows.json`
there, then `cargo xtask compare windows.json` here. Before the run
there: a local account `galatest` with password `Gala-Test-1` (access,
disk, logon, lsa, profile, session and system tests log on as it) and
an administrator prompt for `schannel_test` (its test CA goes into
LocalMachine\Root; it is skipped otherwise, and so are `winhttp_test`
and `wininet_test` and their WOW64 twins, which fetch from the Nginx
that setup starts).

Elevation decides results in both directions, so no one run answers for
every program and the report's `platform` says which run it was
(`windows 10.0.26200 elevated` or `... standard user`, the first line of
`windows-output.txt` too). An elevated run skips the four programs whose
checks are what a *standard* user gets, since a program on gala has a
standard user's token: `token_test` (an administrator's token holds
SeDebugPrivilege, which its checks assert is absent), `kernel32_file_test`
(an administrator may open `\\.\C:` for reading, its checks expect
ERROR_ACCESS_DENIED), `kernel32_pool_test` (an administrator holds
SeCreateSymbolicLinkPrivilege, which its checks assert is not held) and
`disk_test` (an administrator opens PhysicalDrive0, which is not
xtask's 16 MiB scratch disk). CI's windows job is elevated, so its
report lists them as skipped.

A program that crashes gets a `fault` field
(`<code> <name> at module+offset`; its threads' stacks follow its
output in windows-output.txt) from `user/windows/fault.py`, which
the runner looks for at `..\windows\fault.py`: it re-runs the program as
its debugger -- repeating, within a bounded number of runs, while the
program does not fault, because the exit status already says it did
once -- because Windows Error Reporting's event 1000 is never
written for these -- the runner sets `SEM_NOGPFAULTERRORBOX`, and a
process with that error mode does not report its fault to WER at all.
Map the offset to a function with the build's PDB of that module. A
program that runs past the timeout gets a `stacks` field instead (its
threads at that moment, `fault.py --stacks`; "Before committing", the `windows` job).
A
test program's exit 0xc0000409 with no `fault` is usually a Rust panic
in the program itself (an index out of range, an `unwrap` on `None`):
ntrt's handler prints `<program>: panic at <file>:<line>:<col>:
<message>` just before, so the line is in that program's output
(windows-output.txt in CI's windows-report artifact; scenario
`crash_panic` keeps it). A
program whose non-zero exit is the result rather than a failure (`crash`,
`go_exit`, `busybox`, and gala's own `cmd`, `conhost`, `gala` and `wsl`, which
real Windows cannot load) carries an `expected` field beside `exit`. `cargo xtask
report` also lists programs that pass in QEMU but not in gala-um, or the
other way round (one of the two platforms is then wrong).

`user/bin` alone is not the whole sweep. The seven script scenarios
(`busybox_files`, `busybox_script`, `tcc`, `tcc_make`, `tcc_self`, `lua`,
`sqlite`) run `busybox.exe sh ..\<dir>\<script>.sh`, so they also need
`user/busybox`, `user/tcc`, `user/lua`, `user/sqlite` and
`user/msvcrt_test` beside it. run-all.ps1 reports a scenario whose
script or `busybox.exe` is missing as skipped with that reason (a round
that copied only `user/bin` has seven such skips). Copy `user/` (or
those five directories) and check the count.

A program still running at the timeout is killed and reported as timed
out. When the kill itself is refused (TerminateProcess answers access
denied for a process already on its way out), the report says so in
that program's `skipped` text and the sweep goes on: no one program's
end may stop the report of the others.

Run it from an ordinary directory, never one under `%TEMP%`: Windows
treats a temporary path differently, so a test that works from its
current directory reads that instead of Windows. shell32_test's check
174 is what caught it: `SHAddToRecentDocs(SHARD_PATHW, <a file in the
current directory>)` creates the Recent `.lnk` within about 200 ms for
an ordinary path and never for one under `%TEMP%`, so the check also
spent its full ten-second wait.

Antivirus is what goes wrong there: the test binaries are unsigned and
freshly built, which Microsoft Defender's machine-learning heuristic
takes for malware (`bench.exe` as `Trojan:Win32/Bearfoos.A!ml`). A
program Windows refuses to start, and one already quarantined out of the
directory, are both reported as `skipped` with the reason (for a
quarantined one the threat name, read from Defender's own detection
history) and the run goes on, so one such program costs its own result
and no other; `cargo xtask compare` shows them as missing on the Windows
side, never as a check that passed or failed. An administrator's
`Add-MpPreference -ExclusionPath <user/bin>` brings them back, for as
long as that exclusion stands.

Windows' firewall prompts for two programs, `ipv6_test` and
`handover_net_test`, the first time each one listens: the dialog creates
a `TCP Query User{<guid>}<path>` and a `UDP Query User{...}` rule **keyed
on the absolute path**, so a sweep from a new directory asks again (an
old clone's rules do not carry over). Answer Allow. Answering No writes
a *Block* rule instead, which is permanent and would fail those two
silently in every later round -- check with `Get-NetFirewallRule -Action
Block | Get-NetFirewallApplicationFilter` if either starts failing. The
permission is not actually needed: both are in CI's passing baseline
(`user/windows/ci-passing.txt`), and CI's runner is headless with nobody
to answer the prompt, so they talk over loopback, which the firewall
does not filter. The prompt only costs the time it sits unanswered.

**Probing a divergence from a script, rather than from the test
program, has two traps that silently answer a different question.** A
probe host brings its own environment:

- **comctl32's version.** A process with a v6 manifest (python.exe has
  one) loads 6.10 from WinSxS; the test programs have no manifest and
  get 5.82, which behaves differently -- it rejects `TOOLINFOW` with
  `cbSize` 72 where 6.10 accepts it. Print the module's path before
  trusting a comctl32 result: `GetModuleFileNameW(GetModuleHandleW(
  L"comctl32.dll"))` names the WinSxS directory, version and all.
- **UI Automation in-process or out.** A client in another process sees
  these controls as `ControlType.Pane` and does not see the non-client
  title bar at all (three children where the test sees four); the same
  query from inside the process that owns the window gives Button, Edit,
  Text and a TitleBar. uia_test queries in-process, so only an
  in-process client answers its checks (Python can, with `comtypes`).

Where the environment is the question, instrument the test program
instead: build it from the same sources, add prints, run it, revert.
That is how the MXCSR, static-TLS and comctl32 answers were measured.

Every program's whole output goes to `windows-output.txt` beside the
report, with a header per program. The report keeps one line, the
failing check; triaging often needs what the program printed before it
(which call it had reached, the values it had found), and this saves
asking for one program at a time.

Each result carries `ms`, how long the program ran, on both sides: on
Windows the runner's stopwatch around the process (printed per
program), on gala the process's lifetime from creation to exit (the
kernel's `process ... exited with status 0x... after N ms` line, which
`cargo xtask report` reads). Both leave out what is not the program: a
gala boot's firmware, bootloader and kernel start are xtask's summary's
own lines. `cargo xtask compare` prints both times per program, gala's
as a multiple of Windows', and the totals over the programs timed on
both: how much slower the same tests run under QEMU (TCG without KVM)
than on the Windows machine. `cargo xtask bench` against
`bench-windows.txt` stays the operation-by-operation comparison
("Benchmarks", docs/PERF.md).

A program that leaves a child of its own running holds the pipe its
standard output goes through, and the end of that output never comes:
quota_test creates its children suspended and leaks them when a check
fails before it resumes them, which costs nothing under gala (the
machine goes away with the scenario) and strands them on a real one.
The per-program timeout does not cover this, since the program itself
exited; the runner bounds the wait for the output too, kills what the
program left running and goes on, so that program still reaches the
report with its exit status. A program whose output is lost that way
says so in place of its report line.

Requirements (README "Requirements"): Linux, rustup (the pinned
toolchain in `rust-toolchain.toml` installs itself), `git`, `xorriso`,
QEMU, OVMF for UEFI boots (`OVMF_CODE`, `OVMF_VARS` if it is somewhere
unusual), Linux 5.11+ for gala-um. The first build fetches the pinned
Limine into `target/`. The `handover_next` kernel is built into
`target/next`.

The memory the website states for an installed disk
(`web/src/content.ts`, `ar.ts`) is `MEMORY_FLOOR_MIB` in xtask, which
`memory_floor` boots under OVMF: change them together. To measure it
again, `XTASK_MEMORY_FLOOR_MIB=<MiB> cargo xtask boot-test
'memory_floor$'` boots the scenario at that size (the debug image stops
in Limine at 136 MiB and passes at 144).

A new handover record kind (`handover::version::KINDS`) changes the
count the `hands over to` lines name: `handover_upgrade` expects the
new count, `handover_downgrade_refused` (and its ARM twin) the older
build's, one fewer (it does not know WRITER; 64 and 63 now). `grep -n "section kinds"
xtask/src/main.rs docs/ARCHITECTURE.md` lists every place to update.

A Linux process's own state crosses a handover only through
`lx::carry` (the LX_* sections, ARCHITECTURE "Linux programs across a
handover"): a new field in `lx::state::LxProcess` or `LxThread`, a new
`Object` variant or a new place a Linux call blocks needs its collect
and restore there (and `handover::linux`'s format, host-tested), or a
refusal that names it; otherwise a handover drops it without a word.
`handover_lx` (user/lx/carry_test) is the scenario to extend with it. A
Linux call that blocks does so through `lx::wait::block`, which a
handover's stop interrupts; one that waits any other way refuses the
handover.

Both `handover_next` builds -- that kernel and the host unit tests
`cargo xtask test` runs with the feature -- are made without the
incremental cache (xtask sets `CARGO_INCREMENTAL=0` for them). They are
built seldom, so their caches are always many commits behind the
sources, and an incremental rebuild of the kernel's 1024 codegen units
has produced objects referring to LLVM anonymous constants no unit
defines: the link fails with `undefined hidden symbol:
anon.<hash>.<n>.llvm.<id>` while the same sources build clean. Codegen
is cached and the link is not, so a build that lands in that state fails
the same way on every rerun; `rm -rf` of that unit's directory under
`target/debug/incremental` is the way out.

### Environment variables

| Variable | Effect |
|---|---|
| `XTASK_VERBOSE=1` | print the serial log while booting |
| `XTASK_EVENTS=all` or `syscall,image,thread,process,fault,window,display,...` | write the event stream to `target/<profile>/<iso>.events.jsonl` |
| `XTASK_CMDLINE="words"` | add kernel command-line words to every boot (the kernel takes the last `args=`, so this can replace a scenario's arguments) |
| `XTASK_QEMU_ARGS="..."` | extra QEMU arguments; an `-accel` here replaces xtask's own |
| `XTASK_QEMU_LOG=int,cpu_reset` | QEMU's `-d` log into `<image>.qemu.log` |
| `XTASK_QEMU_GDB=1` | at every boot timeout, attach gdb to its QEMU and add QEMU's own record of each vCPU and every QEMU thread's stack to the failed log ("Hunting a rare hang"); a timeout whose monitor gives nothing gets it without this |
| `XTASK_QEMU=<path>` | the QEMU binary to use |
| `XTASK_FIRMWARE=uefi\|bios` | force one firmware for every boot |
| `XTASK_NO_BATCH=1` | every scenario in its own VM |
| `XTASK_REPEAT=n` | boot one scenario's image n times ("Flaky tests and repeats") |
| `XTASK_REPEAT_JOBS=n` | VMs at once for repeats (default one per two host CPUs) |
| `XTASK_TIMEOUT=<s>` | every scenario's time limit (a hang's state dump without the wait) |
| `XTASK_SHOTS=<s>\|<line>[+<s>],...` | screendumps of a boot test's screen at those seconds of wall time, or when its serial log holds that line (`target/screenshots/<scenario>-<when>.png`; "Screenshots") |
| `XTASK_LOW_DISK=1` | start a disk scenario although the host has less free space than its image may take (`DiskScenario::host_mib`); its guest logs failed disk writes once the host's disk is full |
| `XTASK_SNAPSHOTS=<dir>` | where machine snapshots are saved, listed and resumed from instead of `target/snapshots` (a directory on the file system of the scenario's disk image: `/dev/shm/snapshots` for Office; "Machine snapshots") |
| `XTASK_REUSE_DISK=1` | boot a disk scenario on the image a failed run kept (`<iso>.disk.img`) instead of a fresh one, and keep it after a pass: a later stage of a long run without its earlier ones ("Disk tests") |
| `XTASK_RECORD=1` | record every boot's outside inputs ("Clock control, record/replay") |
| `XTASK_OTEL=1` | write OTLP files for every boot |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | where `otel` and `XTASK_OTEL=1` post |
| `OTEL_EXPORTER_OTLP_PROTOCOL` | `http/protobuf` (default) or `http/json` for what is posted |
| `OTEL_EXPORTER_OTLP_COMPRESSION` | `gzip` (default) or `none` for what is posted |
| `XTASK_UNSIGNED=1` | unsigned kernels and images ("Signed images") |
| `XTASK_DOCKER_CA` (or `SSL_CERT_FILE`) | a CA for `docker-test` to trust (behind a proxy) |
| `GALAPKG_BLESS=1` | regenerate galapkg's winget golden file ("Installing software") |

Examples: `XTASK_QEMU_ARGS="-smp 1"` runs on one processor,
`XTASK_QEMU_ARGS="-cpu Nehalem"` without AVX/BMI/XSAVE;
`XTASK_CMDLINE="checkuser tlbparanoid"` adds diagnostic flags
(`checkuser`, `tlbparanoid`, `nomigrate`, `framecheck`, `eagercommit`;
ARCHITECTURE "Kernel command line").

### Scenarios

A boot scenario (`SCENARIOS` in xtask) is a kernel command line, the
boot modules, the expected exit status and the lines its serial log must
contain. Expected lines are only searched for, so a program that prints
several similar steps labels each line with its step. They are searched
for in the log without the kernel's own `cmdline:` line, which repeats
the command line: an `args=` of `echo hello` does not answer for the
program's `hello`. An expected line
never pins a measured number (a duration's leading digit): the program
checks its own bounds (handover_test bounds a sleep by the measured
pause) and the scenario expects only its label. The lists in
xtask that change how a scenario boots:

| List | Effect |
|---|---|
| `USER_PROGRAMS`, `USER_DLLS`, `GO_PROGRAMS` | what is built and exported |
| `EXTRA_MODULES` | extra files for a scenario: `(scenario, file, directory on C:)`; repository paths and `target/prebuilt/...` paths work too |
| `MODULE_SETS` | a named set of modules shared by scenarios (and so a VM); a scenario listed twice gets the union |
| `FULL_SYSTEM_SCENARIOS` | scenarios that also ship the whole 64-bit system a full image has (`system_modules`): installers whose product's programs import what they will (`office_install`, `office_install_gui`, `office_install_local`) |
| `WRITABLE_TREES` | directory modules programs may write to (`sql/data`, `fzs`, `ftp`) |
| `PENDING` | still being brought up: `boot-test <name>` runs it, `test` and CI do not |
| `MANUAL` | run by hand only, by design (too long or too large for every change's gate: `office_install`, `office_install_gui`, `office_install_local`): `boot-test <name>` runs it, `test` and CI never do |
| `SLOW_SCENARIOS` | 300 s instead of `BOOT_TEST_TIMEOUT` (120 s) |
| `UEFI_SCENARIOS` | boot by UEFI (the rest by BIOS) |
| `NET_SCENARIOS` | a network card and a host-side client ("Network tests") |
| `HOST_PAGE_SCENARIOS` | a network card whose 10.0.2.100:80 is a page served from the host (`xtask serve-page`; "Network tests") |
| `USB_NET_SCENARIOS` | the scenario's user network (a net scenario's, or `DHCP_SCENARIOS`' at 10.0.3.0/24) behind QEMU's `usb-net` (a CDC-ECM function, device `nic0` with the MAC address 52:54:00:12:34:56) on a `qemu-xhci`, no virtio-net card (`usb_net`, `usb_dhcp_link`, `nic_hotplug_test`); `usb_net_device` gives the layouts that differ: `usb_msi` (`msi=on,msix=off`), `usb_poll` (`msi=off,msix=off`), `usb_hub_net` (behind two `usb-hub`s, `port=1.2.3`), `usb_hub_hotplug` (behind one, `port=1.3`, and `USB_HUB_HOTPLUG_STEPS` plug it in there again) |
| `USB_HUB_LAYOUTS` | USB devices behind QEMU's `usb-hub`: `usb_hub_input` (usb-kbd at `port=1.1`, usb-mouse at `port=1.2.1` behind a second hub) and, for the report scenarios, `HWREPORT_HUBS` (the same on a second `qemu-xhci`, `xhcih`, beside the stick's) |
| `CARD_SCENARIOS` | a virtio-net card (netdev `n0`) on QEMU's user network at 10.0.2.0/24, the kernel's static address's, and nothing connecting to it (the driver's set-up alone: `arm_boot`; its link taken down by `LINK_STEPS`: `static_link_test`) |
| `DHCP_SCENARIOS` | a network card on QEMU's user network at 10.0.3.0/24, whose address the guest asks for by DHCP (`net=dhcp`; `dhcp_test`, `wow64_dhcp_test`, `handover_dhcp`, `dhcp_renew`, `handover_dhcp_renew`; on QEMU's `usb-net` for those also in `USB_NET_SCENARIOS`) |
| `TWO_NIC_SCENARIOS` | two user networks: `n0` at 10.0.3.0/24 behind a virtio-net card, and `n1` at 10.0.4.0/24 with no device until the scenario's `LINK_STEPS` plug a `usb-net` into its `qemu-xhci` (`device_add usb-net,id=nic1,netdev=n1,bus=xhci.0,...`); each has `xtask serve-page` at .100:80, and `n1` forwards 10.0.4.100:7 through `xtask relay` to a host port that comes back in to the guest's port 7 on `n1`, so the guest can connect to its own second card from outside (`multi_nic_test`) |
| `LINK_STEPS` | monitor commands sent when the serial log first has a line, in order: something outside the guest at a moment the guest chooses, such as its link going down (`set_link n0 off`; `dhcp_link_test`, `static_link_test`) or its USB adapter unplugged and plugged in again (`device_del nic0`, `device_add usb-net,...`; `nic_hotplug_test`); each is noted in the run's output (`xtask: link: "<command>" at <t> s`, or what QEMU said, or that its line never came). A scenario in any of these lists (or `DHCP_SCENARIOS`, `USB_NET_SCENARIOS`) boots alone, never in a shared VM, which is set up as its group's and has no card of the scenario's own (`own_devices`) |
| `DISK_SCENARIOS` | a disk, sparse, with the most it may take on the host; on virtio-blk unless `DISK_CONTROLLERS` names AHCI or NVMe ("Disk tests") |
| `EXTRA_DISKS` | more disks after a `DISK_SCENARIOS` one, each on its controller with its own setup and check (`multi_disk_test`, `install_second_disk`, `persist_second_disk`; "Disk tests") |
| `GPU_SCENARIOS` | a virtio-gpu screen ("GPU tests") |
| `PCI_SCENARIOS` | QEMU's PCI test devices for the kernel's `pcitest=` checks (ARCHITECTURE "Devices"): a `pcie-root-port` with a `virtio-rng-pci,aer=on` behind it (extended capabilities, MSI-X) and an `ivshmem-plain` on a 32 GiB `memory-backend-ram` with `reserve=off` (a 64-bit prefetchable BAR above 4 GiB; the host's pages are only those the guest touches). `PC_MACHINE_SCENARIOS` (`pci_ports`) boot QEMU's i440fx (`-machine pc`, no MCFG) instead of q35. Pitfall: pci-testdev's `membar` would be the natural BAR, but QEMU 11.1 asserts (`is_power_of_2(size)`) on one above 8 GiB and dies before the firmware runs |
| `IOMMU_SCENARIOS` | QEMU's AMD-Vi IOMMU, `-device amd-iommu,dma-remap=on,intremap=on` with `-machine kernel-irqchip=split`, before every other device, and xtask's virtio devices made modern-only and sent through it (`-global <device>.iommu_platform=on`, `-global <device>.disable-legacy=on` for each of `IOMMU_VIRTIO_DEVICES`; a warning that a global was not used is QEMU's for a device the machine lacks): `amd_iommu`, `amd_iommu_fault` (also `PCI_SCENARIOS`), `amd_iommu_net`, `amd_iommu_disk`, `amd_iommu_gpu`, `amd_iommu_ahci`, `amd_iommu_nvme` (also `DISK_CONTROLLERS`), `amd_iommu_usb` (also `USB_NET_SCENARIOS`), `amd_iommu_alias` (`IOMMU_BRIDGE_SCENARIOS`: virtio-rngs behind a pcie-pci-bridge and a pci-bridge, `add_bridged_rngs`), `amd_iommu_intremap` (also `PCI_SCENARIOS`, `NET_SCENARIOS` and `USB_INPUT_SCENARIOS`), `amd_iommu_intremap_fault` and `amd_iommu_nointremap` (also `PCI_SCENARIOS`), `amd_iommu_intremap_absent` (also `PCI_SCENARIOS`; `IOMMU_WITHOUT_INTREMAP`: `intremap=off`), `amd_iommu_serial` (also `SERIAL_SCENARIOS`) (ARCHITECTURE "DMA remapping (AMD-Vi)"). Boots alone (`own_devices`). QEMU's limits, measured on 11.1.3: see "QEMU's AMD-Vi IOMMU" under "Things that are easy to get wrong" |
| `SERIAL_SCENARIOS` | QEMU's second serial port (COM2, the guest's `\Device\Serial1`) on a socket to xtask's serial peer, which answers each line it receives (up to `\n`) with the same line in upper case, except three that test XON/XOFF (`peer_answer`): `@xoff` is answered with an XOFF (0x13) before `@XOFF`, `@xon` with `@X`, an XON (0x11) and `ON` after an XOFF, and `@flow` with `@FLOW` and the XOFF and XON it was sent since the last `@flow` (`NONE` for none), those bytes never part of a line and each an `xtask: serial peer: XOFF|XON received` line; after the run its `xtask: serial peer:` lines (each line received and its answer, an unfinished line, and the totals with how the connection ended) are appended to the serial log, so a scenario can expect them (`serial_test`; `lx_serial`, the Linux side's `/dev/ttyS1`). Such a scenario boots alone (`own_devices`) |
| `USB_SERIAL_SCENARIOS` | the same peer on QEMU's `usb-serial` (an FTDI FT232, `USB_SERIAL_DEVICE`, id `ser0`) on a `qemu-xhci`, instead of COM2: the guest's `\Device\USBSER000`, COM3 (`usb_serial`), and Linux's `/dev/ttyUSB0` (`lx_usb_serial`). The scenario's `LINK_STEPS` (`USB_SERIAL_STEPS`) unplug it (`device_del ser0`) and plug it back (`device_add`) through the monitor when the test says so; the chardev stays, so the peer's connection lives on. The peer must never drop that connection on a transient error (a signal's EINTR is retried): QEMU's usb-serial is attached only while its chardev is connected, so a peer that gives up leaves the guest with no adapter at all (`usb: 0 device(s) in use`). QEMU has no CDC-ACM device: that path is host-tested only. Boots alone (`own_devices`) |
| `SOUND_SCENARIOS` | a virtio sound card (`virtio-sound-pci`) on QEMU's `wav` audiodev writing `<image>.wav`, which xtask reads after the run and compares with `sound_test`'s tone sample for sample (`xtask/src/sound.rs`), its verdict an `xtask: sound: wav ok|bad: ...` line the scenario expects. QEMU writes the file on its audio timer (10 ms), after the device completed the period, so a test that ends the moment its last period completes finds the file short of it: play silence after the sound (`sound_test`'s TAIL_FRAMES). The wav audiodev has no input, so capture is `SOUND_CAPTURE_SCENARIOS`'. Through WASAPI the clock reaches the last frame once the kernel's mixer took it, while the device still holds a buffer (80 ms) of what it took: `audio_test` plays two buffers of silence after its tone |
| `SOUND_MIX_SCENARIOS` | among `SOUND_SCENARIOS`, those whose file is two programs' tones mixed (`audio_mix`): `sound::check_mix` instead of `check_wav`, an `xtask: sound: mix ok|bad: ...` line |
| `SOUND_CAPTURE_SCENARIOS` | the same card on QEMU's `none` audiodev, whose input is silence: a capture whose every sample is known |
| `NO_I8042_SCENARIOS` | `-machine q35,i8042=off`: no PS/2 controller at all, as on a machine whose keyboard and mouse are USB alone (`no_i8042`) |
| `SCREEN_SCENARIOS` | pixel checks through the QEMU monitor ("Screenshots") |
| `SINGLE_THREAD_TCG` | `-accel tcg,thread=single` without KVM ("Known intermittent") |
| `HOST_LOAD_SCENARIOS` | run with a busy thread on every host CPU |
| `NOT_IN_UM` | not run by `um-test`, with the reason |
| `SIM_PROGRAMS`, `SIM_RACE_PROGRAMS`, `FAULT_PROGRAMS`, `FAULT_RULES` | sim-test (and the races `cargo xtask test` explores) and fault-test |
| `trust::SCENARIO_SIGNING`, `EARLIER_SIGNING` | images signed differently ("Signed images") |

- **Time limits**: 120 s by default; `SLOW_SCENARIOS` (JVMs, .NET,
  PowerShell, FlaUI, PostgreSQL, FileZilla) 300 s; elasticsearch,
  java_stress and sqllocaldb* 900 s; office_install and office_install_gui (MANUAL) 3600 s,
  from what it needs: the 4.44 GB its Click-to-Run client downloads at
  the 3.0 MB/s a gala guest fetched that CDN with under TCG (curl, 512
  MiB in 179 s onto a disk-backed C:), plus the ~6 min before the
  download, doubled for a slower host (`OFFICE_INSTALL_TIMEOUT`). The
  client itself fetches at about 0.6 MB/s per connection under TCG
  (several connections, 256 KiB ranges, ROADMAP OF) and finishes its
  download in about 1650 s of TCG run time. Dump scenarios 25 s. A
  `SINGLE_THREAD_TCG` scenario's limit doubles on an x86-64 VM without
  KVM (an aarch64 VM is always multi-threaded TCG, so never there). An
  ARM64 twin (`arm_<name>`: `twin_base`; and the x64 ones, `arm_x64_*`,
  `arm_wow64_*`: `x64_twin_base`) gets twice its scenario's limit: it
  does that scenario's work on an emulated aarch64 guest (an x64 twin
  translating or interpreting the x64 code as well), while CI runs the
  scenario itself under KVM, and CI's runners take 1.25-2.3 times a
  workstation's run time for the same twin, with the load beside it
  (`scenario_timeout`: arm_lx_gimp 138-149 s alone here, 172-316 s on
  CI). A twin whose interpreter-only run is past even
  that goes in `ARM64_X64_JIT_ONLY`; measure a twin's time alone
  (`boot-test '<twin>$'`) and allow for CI's factor. Every limit
  counts the VM's *run time*, not wall time (`xtask/src/vmtime.rs`): the
  wall time less the run-queue wait of its most-starved vCPU thread
  (`/proc/<pid>/task/<tid>/schedstat`). A VM starved by a loaded host is
  not killed, and a hung one is caught as before (halted vCPUs sleep, so
  its run time is the wall time); a wall ceiling of 4x the limit
  remains. The guest's own clock cannot do this: under TCG it follows
  the host's even when starved (ARCHITECTURE "What a guest's clock
  follows"). Every log has `xtask: vm time: <run> run of <wall> wall
  (<w> waiting for a host CPU)`, the triage repeats it, and the state
  dump's wait after a timeout counts run time too, as does every wait
  of a screen check -- its step's `after` line, the guest reading the
  input sent, the pixels drawn -- each counted from where that wait
  began, not from the boot. A run says what its steps waited
  (`xtask: screen ok (step 5 waited 6.4s of run time for "...", of
  120 s)`), which is where the one limit for every step comes from: the
  longest measured is 8.9 s. What run time does
  not discount is waiting for host storage: a vCPU blocked in a disk
  read is running, not starved, so on slow storage a run-time limit
  behaves like a wall limit and the I/O-heavy scenarios are the ones
  that feel it. Nor does it discount what the host does while the guest
  waits: an idle guest's halted vCPUs count as running, so anything the
  host builds or prepares for a scenario is done before QEMU starts, not
  in the client's thread (`build_client_program`: xtask/rdp_client's
  first build on CI took 3 minutes and used up `rdp_server`'s 120 s
  before its client connected). Measured on a laptop whose guest disk is ext4 inside
  WSL's VHDX behind a Docker bind mount, where three of them need
  several times the 120 s and pass when given it: volume_test 445 s in
  the kernel, pagefile_fail 298 s, pagefile_test 282 s. Raising
  `XTASK_TIMEOUT` is how to tell a slow scenario from a stuck one
  before believing either -- a timeout alone does not say which, and a
  scenario that is only slow says nothing about the code. A scenario
  whose length is a count times what the host charges for each unit
  (`import_cost` was one: its events times what a KVM exit costs,
  until the stream left by DMA) is sized for
  the slowest host that runs it, CI's runners, not the laptop it was
  measured on: a passing run's `in kernel` seconds in CI's log within
  a factor of two of the limit is a timeout waiting to happen.
- **A scenario that runs many processes** (a database, a runtime) can
  pass alone and time out under the full suite (2-3x slower); its client
  then reports a dropped connection, not a timeout. Look for "timed out
  after" first; such scenarios go in `SLOW_SCENARIOS`.
- **Memory**: QEMU gets 512 MiB, plus twice the image size when the
  image is over 64 MiB (boot modules stay in memory); elasticsearch,
  sqllocaldb and postgres get 3 GiB (`qemu()` in xtask).
- **Servers**: a server never exits; scenarios with exit status
  `XTASK_STOPS` are stopped by xtask once their net client has finished,
  and pass if it succeeded. One with a screen check and no client (a
  machine left running, `desktop_at_boot`) is stopped once the check
  has passed.
- **A server and a client at once**: `run=` starts programs one after
  another, so the client starts the server itself (CreateProcessW) and
  waits for it, as `tds_test` does with sqlservr; or the scenario starts
  it with `start=` (`schannel_test`).
- **A program that ends while its children work on** needs the boot
  option `wait=all`.
- Code that derives a scenario from an image's name must go through
  `iso_scenario`, which knows the `.r<i>` of a repeat's copy.

Logs: `target/<profile>/test-<name>.serial.log` (shared VMs:
`target/debug/batch-<first program>.serial.log`), the event stream next
to it, a failed boot's copy with its triage in
`target/failed/<scenario>.log` (overwritten by the next failure of the
same scenario: after a pass it is stale); a disk scenario's earlier boot
that fails is kept there too, as `<scenario>.boot<n>.log`, since CI
uploads `target/failed/` and not the logs beside the images. Timing per scenario (or VM) and
a summary go to `target/report/timing.txt`; outcomes to
`target/report/history.jsonl`.

### When a program stops inside a DLL

Tracing says which calls a program made; it does not say who made them.
When a program gives up and no `ledger:` line names a gap -- the
decision was taken inside a DLL whose source we do not have -- arm the
user-mode stack capture on the call it makes at that moment (the write
of its error message, the first failing open, the free of its window):

```sh
XTASK_CMDLINE='stack_at=NtWriteFile:8 stack_from=wwlib events_match=WINWORD' \
  cargo xtask boot-test 'office_word$'
```

Each capture is a `stack:` block naming the instruction and every stack
word that points into a loaded image, so the call path is there as
`<module>+<offset>` (OBSERVABILITY "Stack captures"). `events_match=`
(or `events_pid=`) keeps it to the program in question, and
`stack_from=` names the module whose call is wanted: on a service
someone else reaches in a loop (DXVK's logging is ahead of Word's own
write) no count gets to the call in question, and raising it only moves
the flood. The count is the flood guard behind that, and the end of the
run says how many captures were taken and how many calls the filter
passed over -- 0 and the rest means the module was not on any of those
stacks, so try the next one.

When the call at that moment is one a service is reached about hundreds
of times -- `GalaRecordMissing`, which every ledger row goes through --
no module filter separates them, because they all arrive through the
same modules. `stack_match=` picks by what the call is about instead:
the text an argument points at, which for that service is the name the
gap was recorded under, so a `ledger:` row is itself the trigger
(`%20` for the space, since a value cannot carry one):

```sh
XTASK_CMDLINE='stack_at=GalaRecordMissing stack_match=empty%20path \
  stack_from=wwlib events_match=WINWORD' cargo xtask boot-test 'office_word$'
```

Reach for this before
adding records by hand to a DLL -- it costs a run, needs nothing of the
program, and works for Microsoft's DLLs too.

A thread that is *stopped* rather than waiting needs no run of its own:
it has no wait, no handle and no queue, and a suspension is the only way
it got there, so the dump's own lines name who suspended it and where
that thread called from (OBSERVABILITY "Suspensions"). Read those first
and arm a capture only for the frames above the caller.

### When the call that matters is a repeat

A `reached` record is one-shot per call site, so a method the program
already called leaves nothing the second time: the window between the
last thing that worked and the failure can be a hundred calls that are
all repeats, and the ledger shows none of them. `trace_from=` records
them, from the moment the program reaches a method named:

```sh
XTASK_CMDLINE='events=call events_match=WINWORD \
  trace_from=d2d1.dll!ID2D1RenderTarget::CreateSolidColorBrush' \
  cargo xtask boot-test 'office_word$'
```

Every call into one of gala's DLLs after the first
`CreateSolidColorBrush` is a `call` event with its arguments, 4096 at
most (`:<n>` asks for another budget). Any of them: the arming is the
process's, so the Direct2D calls a program makes after a Direct3D 10.1
method is armed are recorded too, and the summary at the end of the run
names the DLLs the calls were made into. The name is the one a
`ledger:` row spells, so pick the last method the ledger shows the
program reaching and arm there. `events=call` is what carries them and
`events_match=`/`events_pid=` choose the process, as for every other
category.

The run's last `trace:` line says what happened: how many calls were
recorded, that the method was never reached (the value was understood,
so look at a method earlier in the sequence), or that the budget was
spent (the trace stopped, not the program). Only the DLLs whose slots
`cargo xtask gen-trace` wraps can report, d2d1 and d3d10_1 today
(OBSERVABILITY "Call tracing").

### When the call is into a DLL gala did not write

`trace_from=` ends where gala's own code ends, and the kernel sees only
what crosses it. A call from a program's own code into one of
Microsoft's DLLs is neither. `imports=` records the first call through
each of the program's import slots, whoever wrote the DLL:

```sh
XTASK_CMDLINE='events=call events_match=WINWORD imports=WINWORD.EXE:8192' \
  cargo xtask boot-test 'office_word$'
```

`!<dll>` after the program keeps it to the imports from one DLL
(`imports=WINWORD.EXE!kernelbase.dll`), which is how a reading is
narrowed once the first one says where to look. The last `imports:` line
says how many slots were armed and how many of them were reached: armed
and never reached is the program saying it never used that import.

What it gives on its own is a **set of names, not a sequence**: one
record a slot, so an import the program had already called leaves
nothing the second time. For a window late in a long run, read it as
which entry points are reached there *for the first time*; everything
the program touched during startup is already spent.

`imports_repeat=<n>` trades that back: the slot stays armed, so every
call through it is recorded, for `n` calls past each slot's first. The
cost is a fault a call, so narrow the arming first and let the set say
where to look:

```sh
XTASK_CMDLINE='events=call events_match=WINWORD imports=WINWORD.EXE!Mso20Win32Client.dll imports_repeat=65536' \
  cargo xtask boot-test 'office_word$'
```

Measured, that is 226 slots armed and 5175 later calls for a whole run
(the summary lines say both), so one MSO client DLL's sequence fits a
budget many times under the ceiling, at about 20 s on top of a 51 s
run. Narrowing is what makes that true: Word binds some 1900 imports
across the DLLs it loads, and the busiest of these 226 slots is called
1720 times on its own.

For a window late in a run, narrow in time as well, with
`events_from=<seconds>`: what the budget bounds is the records, so the
calls before the stream starts cost their faults alone (below noise
beside a record) and the whole budget is there for the window, the
first call it carries recorded as a first call.

Take the second from a run of the same shape as the one being traced.
Tracing moves the timeline it is aimed at: the same Word startup is
86 s with slots armed, 202 s with every call recorded and 213 s with the
answers trapped too, so a second read off the slow run misses the window
in the fast one entirely -- and the stream never opens, which the stats
then say.

```sh
XTASK_CMDLINE='events=call events_match=WINWORD events_from=32 imports=WINWORD.EXE!MSO.DLL imports_repeat=65536 imports_strings=65536' \
  cargo xtask boot-test 'office_word$'
```

`imports_answers=<n>` adds what each of those calls answered: the
kernel traps the return as well as the call, so a reading is pairs of
`import` and `ret` rather than calls alone. It costs a second fault for
each call answered, and a callee that reads its own return address
while that return is trapped sees the trap instead of its caller, so it
is read narrower still -- the sequence the repeat gives is what says
which calls are worth an answer.

Imports of variables are not armed at all, and nor are delay-load
imports or anything resolved with GetProcAddress; a function's slot read
as data is disarmed where it is read, which ends its repeat
(OBSERVABILITY "Import tracing").

### Comparing a run with Windows

A test program in `user/` is a freestanding Windows .exe, so the same
binary runs on the machine you are working on. When a failure is inside
the third-party stack -- DXVK, the Vulkan loader, Mesa's lavapipe -- that
is the cheapest way to tell a gap of gala's from one of theirs, because
everything except gala is the same. `d3d11_inline_copy_test` is the
worked example, and its expected colours are what the host gives.

Three runs answer three different questions. Put the exe in an empty
directory and run it: that is real Windows, real Direct3D, and whatever
it prints is the expected result. Copy
`target/prebuilt/dxvk/dxvk-3.2.1/x64/d3d11.dll` and `dxgi.dll` beside it,
together with the Vulkan loader's `vulkan-1.dll`, Mesa's
`vulkan_lvp.dll` and `lvp_icd.x86_64.json`, and point the loader at the
ICD with `VK_DRIVER_FILES=<full path to the json>`: that is the same
third-party stack gala ships, without gala, and it says whether the
stack alone does it. Then the boot scenario says what gala adds. DXVK
writes `<program>_d3d11.log` and `<program>_dxgi.log` beside the
program in each case, which is what the two are compared through.

gala's Vulkan layer can be added to the host run as well --
`vk_layer_gala.dll` and its `.json` beside the program, with
`VK_LAYER_PATH=<that directory>` and
`VK_INSTANCE_LAYERS=VK_LAYER_GALA_shared_memory` -- because the layer
and `gala_lock` look gala's ledger up with `GetProcAddress` instead of
importing it, so the one binary loads in both places. Where there is no
ledger the rows are dropped, and what records such a run is the
program's own output.

Two limits are worth knowing before reaching for this:

- Without gala's layer, DXVK refuses to make a shared texture at all,
  because lavapipe has no `VK_KHR_external_memory_win32`
  (`Failed to create shared resource` in its log, and `GetSharedHandle`
  answers `E_INVALIDARG`). Every shared-texture path of DXVK over
  lavapipe is therefore reachable only where gala's layer provides that
  extension -- which is also why a fault on one of those paths is not a
  fault anyone else can have met.
- With the layer but off gala, the export has no memory type to come
  from, because the layer's handles come from
  `\Device\SharedGpuResource` and the host has no such device: DXVK's
  allocator fails (`Mem types: 0`) and the run dies there. A shared
  timeline semaphore has nowhere to live there either, and says so once
  per run (`vk_layer_gala.dll!no shared gpu device`). A host run can
  therefore compare everything up to the first shared allocation, and
  no further.

### Network tests

VMs have no network card unless the scenario is in `NET_SCENARIOS`,
`HOST_PAGE_SCENARIOS`, `CARD_SCENARIOS`, `DHCP_SCENARIOS` or
`TWO_NIC_SCENARIOS` (`-nic none` otherwise).

- A DHCP scenario's card is on a user network of its own subnet,
  10.0.3.0/24, so nothing in it can pass by the static 10.0.2.15: its
  command line carries `net=dhcp`, the kernel logs `net: dhcp: lease
  10.0.3.15/24 from 10.0.3.2, ...` when QEMU's server answers, and the
  program checks what iphlpapi reports against those values. Across a
  handover (`handover_dhcp`) the next kernel logs `net: dhcp: lease
  10.0.3.15/24 from 10.0.3.2 carried from the previous kernel, ...`
  instead; a fresh `net: dhcp: lease ... from` line after the handover
  means the lease was not taken over (the line before it says why).
  A renewal logs `net: dhcp: lease ... renewed from ...`; a second
  `net: dhcp: lease ... from` line with the same address instead means
  the ACK changed something (gateway, server, DNS servers) and was
  taken as a new lease. QEMU's leases last a day: a scenario that
  needs a renewal caps them with `dhcp_max_lease=<s>` and passes the
  same `s` to `dhcp_test renew <s>` (`dhcp_renew`).

- Memory need not be short to test the image-page trimmer:
  `image_trim=always` on a scenario's command line trims image pages at
  every user fault (logged `section: image_trim=always`; `short`, the
  default, trims only below the low mark), which is how `imagetrim_always`
  and `wasm_imagetrim_always` check that an instruction needing several
  image pages completes (ARCHITECTURE "Sections", the forward-progress
  invariant). A scenario that slows down sharply under it, with
  `stats: image pages:`'s "again after a drop" close to "built", is
  rebuilding what it touches; one that stops is a page the holds miss.

- Wi-Fi needs no card: `wlan=sim` on a scenario's command line gives
  the kernel's simulated wireless adapter (one interface connected to
  "gala-wpa2", three networks in range, one profile; ARCHITECTURE
  "Wireless interfaces and wlanapi"), which gala's wlanapi.dll lists and
  scans (`wlan_test`) and connects with (`wlan_connect_test`; the
  networks' pass-phrases are `gala-wpa2-passphrase` and
  `gala-wpa3-passphrase`); without it (`wlan=off`, the default) wlanapi
  finds no interface. It is a plain kernel flag, so the scenario also
  runs in gala-um (`um --wlan=sim`, which `um_command` passes from the
  scenario; `UM_FLAGS`). The kernel logs each wlanapi session's open,
  requests, scan, notifications and close as `wlan:` lines
  (OBSERVABILITY "Serial log").
  Pitfall: without the flag `wlan_test` passes too, with no interface
  and none of the per-interface checks; its scenario therefore also
  expects `info: interfaces 1` and `info: scan outcome: scan_complete`.
  `wlan_connect_test` changes nothing without an argument: `profiles`
  saves and deletes its own `gala-test-` profiles, `connect <profile>`
  connects with the one named, `keep` is `wlan_persist`'s two boots.
  The boot user `gala` is not elevated, so WlanGetProfile's plaintext
  key is refused to it; a scenario that reads one runs `as=system`.
  Saved profiles live in the registry (`HKLM\SOFTWARE\gala\Wlan`):
  without `persist` every boot is a fresh machine with the scripted
  profile again.
  `gala wifi` (status, scan, connect, disconnect, forget; ARCHITECTURE
  "The taskbar's network icon") drives the same adapter from a command
  line: `gala wifi connect gala-wpa3 --password-stdin` reads the
  pass-phrase from standard input (`--password` works too, with a
  warning), and `gala wifi connect gala-open --trial 2 --endpoint
  10.0.2.2` is a trial that rolls back to the network before (gala-open
  is isolated; `wifi_trial`). The networks are joined over a simulated
  air (ARCHITECTURE "The simulated air"): the `wlan: mlme:` and `wlan:
  ap` lines show each join's frames, and a connect's outcome reaches
  the notifications as far ahead as the join took on the air's virtual
  clock (milliseconds; a wrong WPA2 pass-phrase about 400 ms, the AP's
  resends of message 1). On a scenario with a screen and `wlan=sim` the kernel
  starts `gala wifi agent` and the taskbar shows the network icon
  (`wifi_ui` clicks it and types into its flyout); a BIOS boot has no
  shell and so neither (`wifi_cli`). Pitfall: the agent is one more
  wlanapi session, so a UEFI scenario with `wlan=sim` sees its `wlan:
  session` lines and its sessions told of every notification. Another:
  the icon is on the taskbar, which shows only once the desktop is live;
  a boot of console programs under `qemu_exit` keeps the splash, so
  `wifi_test ui` asks the screen's size through user32 first (as a
  window would) before the screen check looks for the icon.

- A host-page scenario's guest fetches `http://10.0.2.100/`: QEMU runs
  `xtask serve-page` (the running xtask's own binary) per connection,
  which answers with `HOST_PAGE`. Nothing is leased; its requests show
  as `xtask: serve-page: "GET / ..."` in the log. To serve something
  else, change `HOST_PAGE` (user/hostnet_test checks it byte for byte).
  The updater's scenarios (`UPDATE_SCENARIOS`) are served a directory
  instead (`XTASK_SERVE_FEED`, a file by its path, 404 for one not
  there, each answer's status logged): their update feeds, which xtask
  makes with the image (`feed::update_feeds` into
  `target/update/<scenario>/feeds`, with the image's kernel as release
  4 and the other machine's build as its tree beside it; an aarch64
  twin's are `target/update/arm_<scenario>/feeds`;
  `target/update/update-root.json` is the root the image ships). A
  feed for a new case goes in `update_feeds`, whose host test checks
  that each refuses as it says. They take room (about 200 MB a
  scenario, 400 MB each release image one); `rm -rf target/update`
  between runs is safe, each image makes its own again. The
  installed-disk scenarios (`INSTALLED_UPDATE_SCENARIOS`:
  `update_installed`, `update_waits`, `update_waits_desktop`,
  `update_desktop`, `update_badfile`, `update_cut_<n>`) boot an installed disk (the image `as_installed`,
  release 3 in `/gala/3/`) and share one feed directory,
  `target/update/installed` (`feed::installed_feeds`: `full/`, a whole
  release 4 made once a run as x86_64's release tree alone, in
  `target/update/release4/x86_64`, with gala.exe and update_test.exe,
  and `badfile/`, the same with a byte of `boot/kernel32.dll` changed).
  Those with a cold boot after the update boot the same disk again
  (`EARLIER_FROM_DISK`): the second boot is the one whose expectations
  the scenario lists, the first's are its `DiskScenario`'s. Pitfall: a
  cargo command that rebuilds xtask while those scenarios boot (`cargo
  xtask lint`, `cargo clippy -p xtask`) replaces the binary QEMU runs
  as `serve-page`: the run fails with `xtask's path ".../xtask
  (deleted)" cannot go in a -netdev option`.

- A net scenario gets a virtio-net card on QEMU's user network with a
  host port forwarded to guest port 7 (TCP and UDP, the same port number
  on both; sshd's 22 for `SSH_PORT_22`). User networking needs no
  privileges, so this works in containers and CI. A scenario also in `USB_NET_SCENARIOS`
  gets the same network behind a USB Ethernet adapter (`usb-net` on its
  own `qemu-xhci`) instead of the virtio-net card.
- A USB device unplugged and plugged in again is the monitor's
  `device_del <id>` and `device_add <driver>,id=<id>,...` (a scenario's
  `LINK_STEPS`). Pitfalls: `device_add` puts it on the first free root
  port, not the one it left (`nic_hotplug_test`'s comes back on port 6
  after 5), so nothing may assume the port; QEMU gives each card it makes
  the next default MAC address, so a NIC added again needs `mac=` to be
  the same adapter (and to get the same DHCP address from the user
  network's server); the netdev stays and the new device takes it.
  Behind a hub, `device_add ...,port=1.3` puts it back on that hub port
  (`usb_hub_hotplug`).
- QEMU's USB, measured on 11.1.3 (black box: `-device <dev>,help` and
  what the guest reads): `qemu-xhci` has 4 USB 3 ports then 4 USB 2
  ones, so QEMU's `port=1` is the controller's port 5 and a path in the
  log reads `5.2.3` for QEMU's `port=1.2.3`; `usb-hub` is a full-speed
  hub of 8 ports without power switching (power good after 2 ms), so
  QEMU boots no high-speed or SuperSpeed hub and no transaction
  translator (those are host-tested); `qemu-xhci,msix=off` alone offers
  no MSI either (`msi=on` must be said), so `usb_msi` sets both.
- Each VM leases its own host port (`PortLease`: free for both
  protocols, below the host's ephemeral range so no outgoing connection
  takes it before QEMU binds it, never given to another VM of the same
  xtask while held); a QEMU that still cannot bind it is booted again
  with another. The failed log says which port the VM had (`xtask: net:
  host 127.0.0.1:<port> forwarded to ...`) and has QEMU's standard
  error. Net scenarios therefore run in parallel (the suite,
  `XTASK_REPEAT_JOBS`).
- xtask plays the remote side (`NetClient`: echo, HTTP, Nginx, TLS with
  the host's `curl -k`, ssh with key or password, sshd server, an
  interactive shell with `ssh -tt`, sftp, psql, ...) once the guest logs
  that it listens; the verdict is appended to the serial log as an
  `xtask: net client: ...` line for `expect` to check. The client's own
  files (ssh's key copy and `-v` trace, sftp's transfer, the askpass
  script) are per port in `target/net-client/<port>/`, removed after the
  boot. On failure the end of curl's or ssh's `-v` trace is in the log.
- A guest that only connects out (`office_install` fetching from
  Microsoft's CDN) is a net scenario with `NetClient::Outbound`: the card
  and QEMU's NAT to the host's network, no client run.
- A UDP client resends until it gets its answer (the guest's first reply
  may wait for ARP) and must skip late duplicates of earlier answers.
- QEMU's DNS (10.0.2.3) forwards to the host's resolver: a check that
  needs it accepts "no DNS" when the host has none (`udp_echo` resolves
  example.com only if the host can).
- Servers start late: a program may log that it started before it
  listens (Nginx's master logs, then its worker opens the socket). The
  HTTP client retries for 10 s while it gets no response at all.

### Disk tests

VMs have no disk unless the scenario is in `DISK_SCENARIOS` (name, size,
what it may take on the host, what xtask writes into the fresh raw
image, what the image must hold afterwards).

- The image is `target/.../<scenario>.disk.img` next to the ISO,
  attached as a virtio-blk device, or on the controller
  `DISK_CONTROLLERS` names for the scenario (AHCI: a second `ahci`
  controller with an `ide-hd`, since q35's own has the CD; NVMe:
  `nvme,serial=gala0`); such scenarios boot alone and not in gala-um.
  A driver change runs the scenarios of each controller
  (`disk_test,disk_test_ahci,disk_test_nvme`, their `disk_reset*`,
  `persist_test,persist_nvme`, `disk_stress*` (eight threads at once,
  by interrupt and with `diskpoll`), and `multi_disk_test` and
  `multi_disk_controllers`, which have every controller and several
  disks per controller at once). The `disk_stress*` scenarios print
  their reads' microseconds and KiB/s, and the end-of-run `disk 0:`
  line the most requests the disk had at once: read them, nothing
  asserts them.
- More than one disk: `EXTRA_DISKS` gives a disk scenario disks after
  its own (controller, size, setup, check; `<iso>.disk<n>.img`, sparse,
  deleted after a pass and kept after a failure as the first is). QEMU
  gets them in that order, each with drive `d<n>` (an AHCI one on a
  controller `ahci<n>` of its own, an NVMe one on `nvme<n>` with serial
  `gala<n>`; `Controller::AhciPort(m, p)` puts one on port p of disk
  m's AHCI controller, `Controller::NvmeNamespace(m, id)` makes it
  namespace id of disk m's NVMe controller, `nvme-ns`), and the kernel
  numbers virtio-blk first, then NVMe (each controller's namespaces by
  id), then AHCI (each HBA's ports by number), controllers in PCI
  order, so the scenario's expected lines can name each disk's number. A machine snapshot keeps one disk: xtask refuses to take one
  of such a scenario.
- `setup` and `check` see an image of up to 64 MiB whole, of a larger
  one only its first MiB. A larger disk with a layout of its own (a GPT
  with its backup at the end, partitions holding known bytes) is laid out
  and checked as a file by `FILE_DISKS` (scenario, lay out, check):
  `install_free_space` and `install_free_space_esp`, whose checks read
  the table back, compare the partitions' bytes, and run `fsck.fat -n`
  and `mtype` (dosfstools, mtools) on an EFI system partition; and the
  hardware report's `hwreport_uefi` and `hwreport_bios`, whose disk is
  a 2 GiB USB stick (`Controller::UsbStorage`: `usb-storage` on a
  `qemu-xhci` of its own, beside `HWREPORT_HUBS`' second one with a
  keyboard and a mouse behind two hubs, which the report must list) with the
  scenario's report image written to its start (`hwreport_lay_out`,
  as `dd` writes one), booted with no CD, and whose check reads the
  report partition back (`fsck.fat -n`, `mtype`) and looks for the
  report's sections (`hwreport_check_text`).
- A disk scenario boots by BIOS unless it is in `UEFI_SCENARIOS`, its
  disk boots included: `install_bios` installs under SeaBIOS and boots
  its disk by SeaBIOS (Limine's first stage in sector 0), where the
  other install scenarios are UEFI ones. Its last boot's command line
  is the release's (the disk's own limine.conf), not the scenario's, so
  it has a screen; the earlier boot, from the test image, gets
  `noscreen` as every BIOS boot of a test image does.
- Raw disk access needs an administrator, so their programs run
  `as=system`. A program meant for Windows too finds its disks by what
  xtask wrote on them, not by number (`multi_disk_test`'s marks at 12
  MiB), or takes the number as an argument (`partition_test`): a real
  machine's disk 0 is its system disk.
- `earlier_boots` boots the same image first (each with the lines its
  log must have; logs kept as `<iso>.boot<n>.serial.log`): that is how a
  test checks what survives a reboot (`persist_test`, which tells the
  boots apart by what it finds on C:). An earlier boot's screen check
  is in `EARLIER_SCREEN` (by scenario; the last boot's stays in
  `SCREEN_SCENARIOS`): `install_gui` drives the installer's window in
  its first boot and checks the desktop the disk boots to in its last.
  An earlier boot that ends by restarting the machine (an unattended
  install's `reboot = yes`) is in `EARLIER_RESTART`: QEMU's `-no-reboot`
  turns the reset into its exit with status 0, so its lines must name
  the kernel's `power:` line (a triple fault resets the machine too).
- A machine with a disk keeps its UEFI firmware's variables across its
  boots, as a machine keeps its NVRAM: the store is
  `<iso>.disk.ovmf-vars.fd` (`machine_vars`), copied from OVMF's (on
  aarch64 AAVMF's, 64 MiB) at the first boot of a new disk and reused by
  the later ones, so a boot entry an earlier boot writes is there for the
  next (`install_free_space_esp` and `arm_install_free_space_esp` boot
  their last time through gala's entry). Every other boot, and a
  snapshot's, gets a fresh copy of its own. Never expect a boot entry's
  number or BootOrder's length: they follow the firmware's own options,
  and OVMF builds can differ in how many they make (Boot0004 with
  Ubuntu 24.04's OVMF 2024.02).
- `persist` keeps C: on the disk, files' contents in its data area (a
  disk-backed C:, ARCHITECTURE "A disk-backed C:"): a scenario that
  writes more than the VM's memory (`volume_test`, `memload_test`,
  `office_install`)
  needs it; without it a disk is left alone (the raw disk tests). A
  whole disk is formatted only when blank (its first 34 sectors zeros,
  as a fresh image is): a setup that writes there makes the boot keep no
  C: (`persist_not_blank`). A disk holding a gala volume is never
  formatted: a test that needs a fresh one starts from a fresh image.
- With `persist` on a disk whose data area has room (a quarter of its
  free space at least 16 MiB) the kernel makes `C:\pagefile.sys`
  (ARCHITECTURE "The page file"): free space drops by its size, and
  directory listings of `C:\` show it. `pagefile_test` (a 256 MiB VM,
  `PAGEFILE_MEMORY_MIB`, on a 1 GiB disk) commits 1.25 times memory;
  `pagefile_fail` runs it with the first page-out write failing.
  `events=fault` adds a `page out` event per batch and a `page in`
  event per page read back (many: bound the run, or read the end-of-run
  `stats: pagefile:` line instead).
- The image is sparse (`set_len`): only what the guest writes takes room
  on the host. xtask refuses to start the scenario with less free than
  `host_mib` (the image's size when None) plus 300 MiB, naming the
  amount (`XTASK_LOW_DISK=1` starts it anyway), and deletes the image
  after a pass; a failed run's is kept and xtask prints what it takes on
  the host (`xtask: kept ... (N MiB on the host; delete it when done)`).
- A kept image is readable on the host: `cargo xtask disk-files
  target/debug/test-<scenario>.disk.img C:/Users/Public --out <dir>`
  lists what programs wrote under that path and copies it out (xtask
  compiles the kernel's `fs::volume`, `fs::log`, `fs::ramfs`,
  `fs::pagetable` and `fs::clusters` for the host,
  `xtask/src/diskimage.rs`: a new module they use goes there too). A run that hung
  or was stopped leaves its programs' logs there (`dump=` prints only
  after the programs end): that is how a stalled `office_install`'s
  Click-to-Run log is read. Logs in UTF-16 (`iconv -f utf-16le`).
- The drive has `werror=report,rerror=report`: a host disk that fills
  under the image fails the guest's request (`persist: the disk failed a
  write ...` in the serial log), where QEMU's default would pause the VM
  until the scenario timed out.
- A slow disk: `failpoint=disk_io:delay:<ms>` (with `persist`).
- Data is written back lazily (ARCHITECTURE "A disk-backed C:"): what a
  program wrote reaches the disk about a second later, or at its flush,
  write-through handle or end. A test of what survives a crash stops the
  machine with `powercut` (at the end of a `run=` program, nothing
  pending written) and, to make what is lost deterministic, slows the
  lazy writer (`writeback_ms=600000`; `writeback_crash`). A hung run's
  image may lack the last second of data; the `writeback` events
  (`events=file`) say what each sync wrote and why.
- Memory that does not come back: the `persist: free memory stays low
  ...` line (and `stats: frames in use by ...` at the end, `statedump:
  frames in use by ...` in a dump) says which use holds the frames:
  `user pages` growing with a process's commit and reservations is a
  process's memory (threads that ended keep nothing: a growing count of
  reservations is a leak to find), `heap` is the file cache and kernel
  objects (the files' pages in memory are on the same line), `untagged`
  is the kernel and the boot modules. `memload_test` reproduces a long
  download in four minutes; it runs in a 256 MiB VM (`MEMLOAD_MEMORY_MIB`)
  so that its file cache holds less than it downloads.

### Machine snapshots (ROADMAP SN)

A long run is reached once and later runs start from there
(`xtask/src/snapshot.rs`):

```sh
# save when the line comes (the run goes on; --snapshot-stop ends it there)
cargo xtask boot-test 'office_install_local$' \
    --snapshot-at 'process integrator.exe (pid' --snapshot-name office-merge
cargo xtask snapshots                  # name, scenario, when, size, kernel, machine
cargo xtask boot-test --from-snapshot office-merge   # as often as wanted
cargo xtask snapshots rm office-merge
```

- **What is saved**: QEMU's own state over QMP. xtask stops the
  machine (`stop` drains the disk's requests), freezes its disk with
  `blockdev-snapshot-sync` (the image moves into the snapshot as
  `disk.img`; the run that saved writes to a new qcow2 layer, deleted
  when it ends), migrates the stopped machine's memory and devices
  through `gzip -1` into `state.gz`, writes `manifest` and the serial
  log so far (`serial.log`), then continues the machine. A resumed run
  is QEMU with the same machine, `-S -incoming exec:gzip -dc ...`, and a
  qcow2 layer of its own over `disk.img` (`runs/<pid>-<n>.qcow2`,
  deleted after a pass, kept after a failure), so two resumed runs never
  see each other's writes and the snapshot's disk never changes.
- **Its log is what comes after the resume**: the scenario's expected
  lines are checked there (a line printed before the save is not in
  it), followed by `xtask: snapshot: resumed <name> (scenario, taken at
  <line>, <age> ago) in <s>`. The saving run's log has `xtask: snapshot:
  saved <name> ...` (or `not saved: <why>`, `not taken: <line> never
  came`), and the run fails without its snapshot.
- **It resumes only on the build it was taken from**: the manifest
  names the SHA-256 of the kernel, every boot module and Limine's
  config (the command line), QEMU's version, the accelerator, memory and
  processors; anything else is refused before the boot with every
  difference named (`boot image files differ: boot/msxml6.dll`, `the
  kernel differs`, `the machine differs`). gala's DLLs are boot modules
  held in the guest's memory (ARCHITECTURE "Contents from boot
  modules"), not files on its disk, so a changed DLL changes the saved
  state as a changed kernel does; so do `XTASK_CMDLINE`, `XTASK_EVENTS`
  (the command line) and `XTASK_QEMU_ARGS` that change memory or
  processors. Every image carries all the test programs, so changing any
  of them (`user/bin` included) refuses every snapshot too. A module
  that a process mapped before the save cannot change (the Office
  service maps msxml6.dll in its first minute) but through a hot swap
  ("Hot swapping DLLs and the kernel into a snapshot", at your own
  risk), so a snapshot
  helps with what happens after the save on one build: re-running a late
  stage, watching it with the monitor, resuming twice to compare. Resume
  with the same `XTASK_EVENTS` the snapshot was taken with.
- **Office**: `office_install_local` saved at `process integrator.exe
  (pid` (1675 s in, just before App-V's manifest merge) takes 5 s, 117
  MiB of state plus its 7.6 GB disk; a resume reaches the install's end
  in about 21 s of run time (40 s with the build check), against 1706 s
  from boot. With "Office's fast path"'s link in /dev/shm and
  `XTASK_SNAPSHOTS=/dev/shm/snapshots`, nothing large touches `/`.
  The scenarios that show a window cannot be snapshotted at all:
  `office_word`, `office_excel` and `office_install_gui` boot through
  UEFI for the framebuffer those windows need (`UEFI_SCENARIOS`), and a
  UEFI boot has no snapshot ("Limits" below), which a save answers with
  `machine snapshots of UEFI boots are not supported yet`. Forcing
  `XTASK_FIRMWARE=bios` is not a way round it, since the framebuffer is
  what those scenarios are for. So Word and Excel are iterated on from
  boot, and what stands in for a snapshot there is arming one run to
  answer several questions at once.
- **Where**: `target/snapshots/<name>/`, or `$XTASK_SNAPSHOTS/<name>/`
  when that is set. The frozen image is moved into the snapshot, not
  copied, so the snapshots must be on the file system of the scenario's
  disk image (a save fails otherwise and says so). Office's are several
  GB, its image in `/dev/shm` ("Office's fast path"): give every Office
  command (the save, each resume, `snapshots`, `snapshots rm`)
  `XTASK_SNAPSHOTS=/dev/shm/snapshots`. Keep `target/snapshots` a real
  directory: `snapshot_machine`'s image is on `target`, and a symbolic
  link to `/dev/shm` fails its save.
- **The guest's clock**: the TSC, HPET, PM timer and LAPIC timer stop
  while the machine is stopped and go on from the saved values after a
  resume, so the kernel sees no jump (measured under TCG; snapshot_test's longest 100 ms wait
  around the save is about 105 ms). Only the CMOS RTC follows the host;
  the kernel reads it only during the RTC check after boot. The guest's
  wall clock therefore runs behind the host's by the time from the save
  to the resume (`snapshot_machine` prints it: `the guest's clock Ns
  behind the host's`); every resumed run of one snapshot starts at the
  same guest time. The host-side clock check (`clockcheck.rs`) leaves
  the save's pause out.
- **Limits**: one scenario booted alone, BIOS boots only (UEFI's variable
  store would be a second disk to save), not of a resumed run (a
  snapshot of a snapshot), not with `XTASK_REUSE_DISK`. Connections to
  the host (a network client, a forwarded port) do not survive; a net
  client waiting for a line printed before the save never starts. A
  resumed run is not a replay: threads may interleave differently.
  The kept layer of a failed resumed run (`runs/<pid>-<n>.qcow2`) is
  read by `disk-files` as it is, over the snapshot's `disk.img`
  (uncompressed qcow2 over a raw backing file: nothing is copied):
  `cargo xtask disk-files target/snapshots/<name>/runs/<pid>-0.qcow2
  C:/Windows/Temp --out DIR` gives a resumed Office run's Click-to-Run
  service log (the saving run's own layer is deleted when it ends: read
  a failure from a resume).
- **Hot swaps**: a snapshot also keeps its image's DLL modules with
  their linker maps, and its kernel (without debug sections) with lld's
  map of its build (`modules/`: 37 MB of DLLs for the Office image and
  about 20 MB for the kernel; the image keeps them as
  `<image>.modules/`), which `--hot-swap-unsafe` diffs a new build against
  ("Hot swapping DLLs and the kernel into a snapshot").
- **Test**: `snapshot_machine` (in `cargo xtask test`, about 20 s under
  TCG): snapshot_test saved at `phase 1 done`, the run goes on, then
  two resumed runs must print `snapshot_test: ok` and none of phase 1's
  lines, the kernel's banner or `run: begin`, and the frozen disk's
  digest must not change; host tests `snapshot::tests` (manifest, the
  build check's reasons, arguments).

### Windows' own DLL in place of gala's (at your own risk)

> **A run with `--from-windows` is not a real run.** Microsoft's own copy
> of the named DLL goes into the image where gala's would be, so what the
> program meets above the kernel is Windows' code and not this tree's. It
> never counts as a pass: xtask marks it `ran on Windows' own DLLs (not a
> real run)` and exits with status 4, CI refuses the flag, and what gala's
> own DLL does is what a pull request needs.

It places a gap. When a program stops somewhere that could be one of
gala's DLLs or could be the kernel under it, one run says which:

```
cargo xtask boot-test 'office_word$' --from-windows xmllite.dll
```

The program gets further, and what was missing was the DLL's; it stops in
the same place, and what was missing is under both. Word's package round
trip is what asked for it (ROADMAP OF), where gala's XmlLite reader and
writer stand between Word and documents of its own making.

- **Where the files come from**: the system's own System32 --
  `C:/Windows/System32` on a Windows host, `/mnt/c/Windows/System32` from
  WSL beside one. `XTASK_WINDOWS_SYSTEM32` names another directory. The
  flag checks each file is there before anything is built.
- **It replaces, it does not add**: the file takes the place of the
  module the scenario already ships under that name, and a name no module
  has changes nothing. Each replacement prints
  `xtask: from windows: <path> (<n> bytes) in place of gala's <name>`, so
  a run that replaced nothing is silent about it.
- **The DLL still has to find what it imports.** gala's DLLs carry
  Windows' own dependencies where a program can see them (ARCHITECTURE
  "The module graph"), so a real DLL's imports resolve the same way --
  xmllite.dll imports nothing but api sets and resolves entirely to
  gala's kernelbase, ntdll and ucrtbase. One that wants combase or an RPC
  endpoint wants everything behind it too, and a DLL whose imports gala
  has not got records `missing dll` in the guest's loader and dies there,
  which is itself an answer.
- **The build it came from is the host's, not the pinned one.** A
  divergence it shows is between gala and whatever Windows this machine
  runs (README "Pinned Windows build"), which is close enough to place a
  gap and not close enough to settle a behaviour: that still takes a
  measurement from a test program.

### Hot swapping DLLs and the kernel into a snapshot (at your own risk)

> **A hot-swapped run is not a real run, and its results are at your own
> risk.** It splices code of another build into programs (and a kernel)
> running with the state the old build made. It never counts as a pass:
> xtask marks it `hot-swapped (not a real run)` and exits with status 3,
> CI refuses the flag, and **every fix still gets a full run from boot
> before its pull request.**

It is for trying a fix to one of gala's DLLs, programs or the kernel in
seconds from a snapshot taken just before the failure (msxml6.dll during
the Office install) instead of a 30-minute run from boot, so that one
snapshot serves a whole fix loop (ROADMAP SN steps 1d to 1f;
ARCHITECTURE "Hot swapping DLLs into a resumed machine" and "Hot
swapping the kernel into a resumed machine"). Each changed module gets
one of three treatments:

- **patched** (functions spliced in): a DLL named in the list, or every
  changed DLL with the flag alone, when a patch can take its change, and
  the kernel; this is the only way to change code a running process has
  mapped;
- **replaced whole** (the file swapped, no layout checks: new data, new
  imports and new exports are fine): a changed program, a changed DLL
  not named in the list, or one whose change a patch cannot take, as
  long as no process maps the file at the resume;
- **added** (the file created with its directories): a module new in
  the build (a DLL a fix adds, a new test program).

```sh
cargo xtask boot-test 'office_install_local$' \
    --snapshot-at 'process integrator.exe (pid' --snapshot-name office-merge --snapshot-stop
# edit gala's DLLs, programs or the kernel, then, as often as wanted:
cargo xtask boot-test --from-snapshot office-merge --hot-swap-unsafe   # every changed module
cargo xtask boot-test --from-snapshot office-merge --hot-swap-unsafe msxml6.dll
cargo xtask boot-test --from-snapshot office-merge --hot-swap-unsafe kernel
cargo xtask boot-test --from-snapshot office-merge --hot-swap-unsafe kernel,msxml6.dll

# what it would patch, without a run (a DLL's maps: target/<target>/release/deps;
# the kernel's: target/x86_64-unknown-none/<profile>/kernel.map, or a snapshot's modules/boot):
cargo xtask hotswap-diff old/msxml6.dll old/msxml6.map new/msxml6.dll new/msxml6.map
cargo xtask hotswap-diff old/kernel old/kernel.map new/kernel new/kernel.map
XTASK_HOTSWAP_WHY=1 cargo xtask hotswap-diff ...   # why each function counts as changed
```

- **Measured**: on `office_install_local` saved at `process
  integrator.exe (pid` (1755 s in), a one-line change to a kernel
  function is diffed, swapped (the other CPU stopped for 14 ms) and
  reaches the install's end in 19 s of run time (about a minute with
  the build and the resume).
- **What happens**: xtask prints the banner, then per DLL (and its
  32-bit twin, if that changed too) and for the kernel the functions it
  patches, the new functions and the data it copies, and per other
  changed or new module `xtask: hot swap <name>: ... replaced whole` or
  `... added as <path>` with the reason; the guest, at the resumed
  machine's first instruction, stops every program thread; it checks
  that no process maps a file to be replaced whole (else `hotswap:
  refused: <path> is mapped in process <id> (<name>): <reason>`), writes
  those files and adds the new ones (`hotswap: <path>: replaced whole
  (...)`, `hotswap: <path>: added (...)`, then `hotswap: applied:
  <name> (replaced|added whole as <path>; ...)`); it checks the kernel's
  record against itself and maps the kernel's new code beside its image
  (nothing jumps there yet), then per DLL checks,
  maps the new code beside the image in every process that has it, makes
  each changed function's old entry jump to its new version and replaces
  the DLL's file for later loads; last it stops every other CPU, scans
  every kernel stack and interrupt stack, and makes the changed kernel
  functions' entries jumps; then it lets the programs go on. Its log has
  `hotswap: NOT A REAL RUN ...`, a line per process and per patched
  function, then `hotswap: applied: <dll> ...` and `hotswap: applied:
  kernel: ...` (with `hotswap: kernel: stack check: ...`: the stacks
  scanned and how long the CPUs were stopped), or `hotswap: refused:
  <why>` (everything is undone, the programs go on unpatched; xtask
  fails the run with that reason).
- **What the checks cover** (each refusal names the symbol): the rest of
  the build is the snapshot's (the command line, each module's directory
  and place in Limine's config, the machine; changed and new modules are
  the plan's; with a list, the kernel too unless it is named); a file a
  process maps is not replaced whole; a changed DLL function on
  any thread's stack (its instruction pointer in one, or a return
  address into one: a conservative scan of every word of the stack, so a
  stale value also refuses); a changed kernel function on any kernel
  stack in use (every thread's, the boot thread's and the idle loops',
  from its stack pointer up) or anywhere on any CPU's double-fault, NMI
  or machine-check stack (scanned whole), or the patch's own code; a
  writable static whose size changed; anonymous writable data the new
  code needs; a new import; a changed thread-local template; code that
  does not decode or relocate; assembly (the kernel's `global_asm!`:
  entry stubs, the context switch); a function too short for the jump;
  identical code folding that changed. A function reading read-only data
  that changed is patched with it; a jump table goes with its function.
  One refusal undoes everything (the DLLs swapped before the kernel's
  refusal are put back).
- **What they cannot cover**: logic that depends on state the old code
  built and the new code reads differently (a cache filled the old way,
  a flag that now means something else); changed invariants of data
  whose layout did not change (same size, other meaning or field
  order): a kernel structure on the heap whose fields changed is not
  seen (only statics' sizes are compared), so a change to a type's
  layout is a fresh run from boot; stored pointers to the old copy of a
  constant that changed (an old vtable, a function pointer compared with
  a new one); a function the CPU ran between the snapshot and the resume
  but whose effects the old code already left. New DLL code has no
  unwind data registered (an exception through it is not unwound), new
  exports are not visible to GetProcAddress, and new kernel code has no
  symbols (a backtrace through it shows addresses in the window,
  0xffffffffe0000000 up).
- **Marks**: the banner (before and after), the verdict and exit status
  3, the guest's `hotswap:` lines, the `hotswap` ledger entries and
  events (`"dll":"<name>"`, with `"file":"replaced"` or `"file":"added"`
  for a whole file, or `"image":"kernel"`), `this run was hot-swapped
  (...)` in every crash report and state dump, triage's `HOT-SWAPPED,
  NOT A REAL RUN` line. A snapshot whose manifest says `hot_swapped:` is
  refused for a normal resume.
- **Needs**: a snapshot taken by this version of xtask (it keeps its DLLs
  and kernel with their linker maps in `modules/`; an older one is
  refused with that reason; for the kernel, one whose kernel has the hot
  swap's support, `kernel::hotswap::PATCHING`; for a whole or added
  file, `kernel::hotswap::FILE_RECORDS`), DLLs gala's build made
  (the map: every user build writes `deps/<name>.map`) and the kernel
  gala's build made (`--emit-relocs` and `kernel.map`: kernel/build.rs),
  a `run=` scenario (the swap runs from the boot thread's wait), x64 or
  x86 DLLs.
- **Pitfalls**: a module some process mapped before the snapshot can
  only be patched: take the snapshot before the program that loads the
  DLL starts (an Office fix in a DLL integrator.exe loads: before
  `process integrator.exe (pid`), or keep the change one a patch takes.
  Some DLLs no Office snapshot can take: setup.exe maps msi.dll as it
  starts, so every later snapshot has it mapped, and an export the
  change adds would not be visible to a resolver even if the patch took
  it ("What they cannot cover"), which is what a delay load by ordinal
  resolves through -- an msi.dll export goes from boot.
  With a list, a changed DLL not in it is replaced whole (not patched):
  the flag alone patches every changed DLL. A 4-byte function cannot take the jump
  (refused: make the old build's function longer, or swap its callers).
  A kernel change inlined into a function that every blocked thread is
  in (the system call dispatcher, `nt::wait`) is refused for the stack:
  while iterating, keep the changed function out of line
  (`#[inline(never)]`) or take the snapshot where no thread waits in its
  callers. The kernel's dev profile has a codegen unit per module
  (`codegen-units = 1024`, Cargo.toml): with fewer, rustc merges modules
  by size, and an edit to one moves others' code between units (and
  their inlining), which the diff sees as hundreds of changed functions;
  `XTASK_HOTSWAP_WHY=1` shows why a function counts as changed. A
  release kernel (16 units) has the same problem: iterate on the dev
  build. A COM
  class a fix registers in `kernel/src/nt/registry.seed` is in the
  kernel's image and in the registry the snapshot's machine already
  built at boot: neither a DLL swap nor a kernel swap adds it, so take
  the snapshot with the seed entry in place (and the DLL's first version
  of the class) and swap only the DLL after. The same holds for a test
  program: settle its source (fmt, clippy, `export-tests`) before the
  snapshot, since any change to it refuses the snapshot. xtask
  removes the Office disk image's link after a pass, so make it again
  before the next Office run, or the 8 GB image lands on `/`.
- **Tests**: `hotswap_machine` (in `cargo xtask test`): hotswap_test on
  hotswap_dll's first build is saved at `hotswap_test: marker`; a resume
  with the `v2` build swapped in must print `version 2, calls 2, object
  107, global 1042, callback 12` (new code, a new static, an old
  object's vtable reaching new code, an old static kept), with
  `hotswap: applied` and the event; one with the `layout` build must be
  refused by the guest (the DLL cannot be patched, `static
  hotswap_dll::TABLE changed size`, and hotswap_test maps it).
  `hotswap_files` (the flag alone): hotswap_test's `files` mode loads
  `hotswap_late.dll` and `hotswap_added.dll` only after the marker; the
  resume replaces the first whole by the `layout` build (not patchable,
  mapped by no process) and adds the second (`v2`, new in the build),
  and the program must print `late version 2` and `added version 2`.
  `hotswap_stack`: the snapshot is taken inside a callback of the
  changed `hs_call_back`, and the guest must refuse (`is on the stack`).
  `hotswap_wow64`: `hotswap_machine`'s `v2` case in a WOW64 process
  (wow64_hotswap_test on hotswap_dll32, hotswap_dll's source built for
  x86 under its own name: the 32-bit stack,
  a blob below 2 GiB, absolute fixups).
  The kernel's: `khotswap_machine` (hotswap_test's `kernel` mode reads
  the kernel's probe, `nt::hotswap_probe`, through GalaHotswapProbe):
  resumed with the kernel's `hotswap_v2` build swapped in it must print
  `kernel after: version 2, calls 2, object 107, global 1042` (the same
  four kinds of change, in the kernel, the object a `Box<dyn>` on the
  kernel heap) with `hotswap: applied: kernel: 4 function(s) patched`;
  its `hotswap_layout` build is refused by xtask (`static
  kernel::nt::hotswap_probe::PROBE_TABLE changed size`).
  `khotswap_stack` (`kstack`): saved while the program's thread waits
  inside the changed `wait_in_kernel`; the kernel and the DLL in one
  plan, the guest refuses (`is on the kernel stack of thread`), undoes
  the DLL's swap and the program goes on with both first builds.
  `khotswap_both` (`both`): the kernel and hotswap_dll swapped in one
  plan (`--hot-swap-unsafe kernel,hotswap_dll.dll`), both applied.
  The DLL variants are built in profiles of their own (`hotswap-v2`,
  `hotswap-layout`: `target/<triple>/hotswap-*/`); a variant image takes
  its 32-bit DLL as `x86=<path>`. The kernel's variants are chosen by
  `GALA_KERNEL_VARIANT` (a cfg from kernel/build.rs, not a cargo
  feature: a feature changes the crate's metadata, and so every TypeId
  in the code), built in the `khotswap` profile (the dev profile's
  settings: `target/x86_64-unknown-none/khotswap/kernel-<variant>`, its
  incremental state removed after each, about 380 MB kept), and an
  image takes one as `kernel=<path>`. Host tests: `hotswap::tests` in
  xtask (diff, normalization, jump tables (relative and absolute),
  imports, refusals, the kernel's map, sign-extended addresses,
  relocations' symbols, functions known by contents, the plan) and the
  kernel (the plan, binding (sign-extended too), the stack check's
  ranges).

### GPU tests

A scenario in `GPU_SCENARIOS` boots with `-vga none -device
virtio-gpu-pci,xres=1280,yres=800,edid=on` (UEFI) and its command line
says `display=virtio`; QEMU's `screendump` then shows the virtio-gpu
scanout, so the usual `SCREEN_SCENARIOS` checks work. Its driver uses
`arch::virtio::ModernDevice`, as the disk's and the network's do. With such a display the boot splash
is not visible (the firmware's framebuffer is no longer shown): read the
serial log. The kernel flag `gputrace` logs every command; `events=display`
the modes, resets and errors.

The AMD compute driver's stage A0 needs no device either: `lx_radv`
(`cargo xtask boot-test 'lx_radv$'`, about 25 s under TCG) runs
`user/lx/radv_test` on Ubuntu's RADV with Mesa's amdgpu drm-shim
(LINUX_ROOTS "radv", assembled into `target/prebuilt/radv/` on first
use from `target/prebuilt/debs/`, which `cargo xtask fetch-debs` fills);
`cargo xtask lx-expect` runs the same program on the host against the
same files ("Linux test programs" below). `lx_radv_src` runs the same
program on gala's own build of RADV ("RADV built from source" below)
on the kernel's sim device; its transcript is `lx_radv_src.txt` beside
expected.txt, which lx-expect records and checks with the same build.
`radv_win` runs it built for Windows (`user/radv_win_test`) on the
same build of RADV for Windows, through the Khronos loader and gala's
winsys, and expects the same lines. `radv_wsi` runs
`user/radv_wsi_test` on that RADV with a window (presenting through the
Win32 WSI's GDI path) and checks the window from the program and the
screen; `radv_wsi_lvp` is the same program on lavapipe, the control
whose frames arrive in colour.

llama.cpp's Vulkan backend generating tokens needs no device either:
`lx_llama_vulkan` (`cargo xtask boot-test 'lx_llama_vulkan$'`, about
9 minutes under TCG, most of it lavapipe compiling ggml's pipelines
before the first token; with KVM about its native 20 s) runs
`user/lx/llama_test` on Ubuntu's llama.cpp and Mesa's lavapipe
(LINUX_ROOTS "llama" on top of "radv") with the model PREBUILT
"stories260k" (fetched from huggingface.co, whose download redirects
to its CDN, `us.aws.cdn.hf.co`); `cargo xtask lx-expect llama_test`
runs it on the host (about 20 s). Its tokens per second are the
`xtask: lx_llama_vulkan: measured: ...` line (`lx-expect: llama_test:
measured: ...` on the host). Its Windows twin, `llama_win_vulkan`
(about 8 minutes under TCG), runs the same program built for Windows
(`user/llama_win_test`) on llama.cpp built for Windows ("llama.cpp for
Windows" below) through the Khronos loader on lavapipe for Windows,
started by gala's cmd, which `set`s the Linux scenario's environment;
xtask checks its lines from `prompt:` to `text:` against
`user/lx/llama_test/expected.txt` and prints a diff against that file
when they differ (`llama_win_vulkan: its lines differ from Linux's`).

The kernel's own amdgpu interface needs no device either: `amdgpu=sim`
on the command line makes the sim GPU (`/dev/dri/renderD128`, its
sysfs). `lx_radv_kernel` is `lx_radv` with no shim, on that device (the
same expected.txt: a line that differs is the kernel's answer, not
RADV's); `lx_drm` runs `user/lx/drm_test` (C, musl, raw ioctls; built
by `user/lx/build.sh` like the other musl tests), whose expected.txt is
written from amdgpu's semantics, not recorded (lx_expect.rs
NOT_RECORDED: no Linux machine without the card has the device);
`gala_gpu` is `gala gpu`. Windows programs reach the same device
through `\Device\Gpu0` (ARCHITECTURE "The NT side"): `gpu_test`
(user/gpu_test, Rust on ntrt) is drm_test's coverage through
DeviceIoControl, a refused Low-integrity open and a second process
included, its expected answers drm_test's (amdgpu's errno through the
status table), and `gpu_statedump` (`args=hang`) the state dump's lines
for its handles. The real backend's host tests
(`gpu::amd::firmware`) read the pinned gfx1201 firmware: `cargo xtask
test` fetches it into `target/prebuilt/amdgpu-firmware/` (pins::prebuilt
AMDGPU_FIRMWARE, from git.kernel.org) and passes it as
`GALA_AMDGPU_FIRMWARE`; a bare `cargo test -p kernel --lib` without the
variable checks the synthetic headers only and prints `firmware: ...
GALA_AMDGPU_FIRMWARE unset`. When one of these fails:

- `gpu: pid N NAME (0xNR) -> errno E` lines say which ioctl was
  refused (the first eight of an open; a Windows caller saw that
  errno's NTSTATUS); the ledger's `drm ioctl` / `amdgpu INFO` (Windows:
  `GalaGpu ioctl`) rows name what gala does not implement. An open that
  fails with EACCES or ACCESS_DENIED has a `gpu: open refused` warning
  saying why (the token's integrity, the DACL). Under the shim
  (`lx_radv`) RADV's probe of INFO 0x22 (MAX_IBS) is refused by the
  shim itself and RADV falls back; on the kernel's device it is
  answered.
- An eventfd (Windows: an event) SYNCOBJ_EVENTFD should have
  signalled and did not: `gala gpu`'s `eventfd registrations` line
  counts the waiting, fired and dropped ones; a `dropped unsignalled`
  line means the sync object was closed first.
- A wait that never returns: the state dump's `lx: pid P fd N:` line of
  each sync object or sync file (Windows: `statedump: gpu: pid P handle
  H:`) says whether it has signalled; every
  submission's fence signals at once on the sim, so a pending one is a
  wait for a sync object no submission signals.

Software 3D (GPU G2) needs no device: its scenarios run Mesa (PREBUILT
`mesa`) on the CPU and check a headless desktop's frame
(`presenter=test`, BIOS). `gl_test` (user/gl_test, C, `build.sh`) is
OpenGL on llvmpipe, `vk_test` (user/vk_test, C; its `build.sh` needs
`glslangValidator`, apt `glslang-tools`, and clones the pinned
Vulkan-Headers) Vulkan on lavapipe through the Khronos loader (PREBUILT
`vulkan-runtime`), about 10 s each under TCG. `d3d11_test`
(user/d3d11_test, C, `build.sh`: mingw-w64's own Direct3D headers,
nothing fetched) is Direct3D 11 on the same stack through DXVK
(PREBUILT `dxvk`), whose `d3d11.dll` and `dxgi.dll` the scenario puts
beside the program, never in System32. `vk_share_test`
(user/vk_share_test, C, `build.sh`, the same headers as `vk_test`) is
the win32 sharing a shared Direct3D texture needs, driven from Vulkan
alone: gala's layer and `\\.\SharedGpuResource` (ARCHITECTURE
"Sharing a texture"), about 2 s, and `skipped` on a Windows machine.
When one fails:

- Read the ledger first: `missing export` stops a load; `missing dll`
  for d3d12/vulkan-1 is Mesa looking for drivers, D3DKMT* and
  IDXGIFactory6 the Vulkan loader probing (not failures).
- A crash report inside `vulkan-1.dll`: `llvm-symbolizer
  --obj=target/prebuilt/vulkan-runtime/VulkanRT-X64-1.4.341.0-Components/x64/vulkan-1.dll
  0x180000000+<offset>` names the loader's source line (its PDB is
  unpacked beside it; the loader's source is
  github.com/KhronosGroup/Vulkan-Loader at the same version).
- A captured frame inside the shipped `d3d11.dll` is an offset into a
  stripped binary, so the name comes from building DXVK from source and
  resolving the RVA against its symbol table: clone the tag with its
  submodules (`git clone --branch v3.2.1 --recurse-submodules`, since the
  release snapshot under `target/prebuilt` carries none), build it with
  meson and the mingw-w64 cross file, and `objcopy --strip-debug` the
  result, which takes it from about 380 MB to something a scenario can
  ship. Swap in only `d3d11.dll`: DXVK's own release is built against
  the UCRT apisets while Ubuntu's mingw targets `msvcrt.dll`, so a
  self-built `dxgi.dll` asks gala's `msvcrt` for `ceil`/`ceilf` and
  `_wfopen_s`, none of which it exports, though the real `msvcrt.dll`
  exports all three (`ceil`/`ceilf` are unwritten; `_wfopen_s` is
  written, but in `user/msvcrt/src/ucrt/`, which is `cfg(ucrt)` and so
  builds gala's `ucrtbase.dll` rather than its `msvcrt.dll`) -- the DLL
  fails to load and the program dies with
  `0xc06d007e` before it ever has a device. A self-built `d3d11.dll`
  imports neither and runs beside the release `dxgi.dll`. Such a run
  measures DXVK and is never a pass; put the release DLL back after it.
- `d3d11_test: skipped (no device, hr ...)` means DXVK found no Vulkan
  device: read the Vulkan points below first, since DXVK is above the
  same loader. DXVK's own messages are in the serial log, and its
  `d3d11.dll`/`dxgi.dll` must be beside the program, with System32's
  `dxgi.dll` still gala's (the loader calls that one).
- vk_test printing `skipped (no Vulkan driver)` means the loader found
  no driver: the Drivers key (the scenario's `registry` module), the
  manifest and `vulkan_lvp.dll` in System32, and `dxgi.dll` (the loader
  takes no driver from the key without a DXGI factory).
- Sharing that refuses (a texture made unshared, E_INVALIDARG where a
  shared handle belonged) is read out of the ledger's
  `vk_layer_gala.dll!...` rows, in the order the layer goes through:
  no `layer negotiated` means the loader never loaded the layer (the
  `ImplicitLayers` value, the manifest and the DLL in System32 -- the
  scenario's `registry` module and its two files); `shared image
  format refused` means the driver refused the query below the layer;
  `no shared gpu device` means `\\.\SharedGpuResource` did not open
  (the kernel's device, `nt::sharedgpu`); `host pointer refused` means
  lavapipe would not import the section; and `allocation chain
  structure` carries the sType the layer did not expect, which is what
  a newer DXVK sending something else looks like. `vk_share_test`
  fails on its own before `office_word` does.
- A frame read back as zeros (a staging texture's Map answering S_OK
  over memory nothing wrote) with `vk_layer_gala.dll!vkWaitSemaphores
  not done at a zero timeout` or `... timed out` in the ledger is a
  GPU wait that gave up: DXVK takes its watchdog's VK_TIMEOUT as a lost
  device and frees what the GPU still uses, and says so only in its own
  `<program>_d3d11.log`, which no scenario prints. A zero timeout where
  DXVK means 5 s is the race of DXVK 3.2's queue threads, the reason
  3.2.1 is pinned (`xtask/src/pins/prebuilt.rs`). Holding the creating thread back after `CreateThread`
  (a `Sleep` there in a local build of kernel32) is what made 3.2's
  race show in 12 runs of 20 instead of 1 in about 1000.
- Mesa's own `MESA:` lines are in the serial log.
- A frame that renders (the read-back pixels are right) but is not on
  the screen is user32's presentation of a kept DC (ARCHITECTURE
  "Software 3D (G2)").

### Test speed and environments

- **BIOS boot by default.** ISOs are hybrid (BIOS and UEFI). SeaBIOS
  reaches the kernel in about 0.9 s against about 4.5 s for OVMF; the
  `UEFI_SCENARIOS` (hello, selftest, fault-pagefault, the handover
  `_uefi` ones, the screen ones, ...) keep the UEFI path tested.
- **Shared VMs.** Scenarios that just run one program with no other
  flags, expect success, boot by BIOS and expect no process ids and no
  `desktop: session ...` line (logged once per session and boot, so it
  lands in whichever program's section came first) are grouped by identical boot modules and run in shared VMs
  (`run=a.exe,b.exe`). Each program is judged on its own section of the
  log (between `run: begin` and `run: end`, plus the boot preamble);
  scenarios running the same program (two `dotnet.exe` runs) are judged
  on that program's n-th section, in group order. `XTASK_NO_BATCH=1`
  gives every scenario its own VM; `boot-test` with one match always
  boots it alone.
- **Boot tests pass `noscreen`** (serial only) except in the UEFI
  scenarios: drawing text roughly doubles kernel time under emulation.
- **KVM**: QEMU uses KVM when `/dev/kvm` is available (near-native
  speed); otherwise TCG with one host thread per processor (multi-threaded
  TCG), except `SINGLE_THREAD_TCG` scenarios. TCG executes the
  instructions the Intel way whatever vendor the guest's CPUID names, so
  behaviour that differs between Intel and AMD only shows under KVM on
  that vendor's host (CI's runners are AMD: an AMD-only bug is CI-only
  here). The boot log's `cpu:` line names the vendor, and its
  `xtask: accelerator:` line says which accelerator ran it (QMP's
  `query-kvm`, not what the host has): QEMU is given `-accel kvm -accel
  tcg` and falls back to the second without failing, so a run that
  should have been near-native and took ten times as long looks like
  any other. A fallback on a host that has `/dev/kvm` is called out
  with it, and QEMU's standard error says what it could not open.
- **Docker**: `cargo xtask docker-test [xtask args]` builds
  `docker/test.Dockerfile` (Ubuntu 26.04, OVMF, xorriso, the pinned
  toolchain, QEMU's build dependencies, and the host-side programs the
  tests run next to the VM: the ssh and sftp clients, psql, 7z, unzip,
  msitools, musl-gcc, weston and Xvfb) and runs `cargo xtask test` (or
  the given arguments) inside it with the repository at /work and build
  output in `target/docker`. It passes `/dev/kvm` through when the host
  has it, runs the container with `seccomp=unconfined` (the default
  profile blocks clone3, which the Linux test programs call: thread_test
  then waits for a thread that was never made and `docker-test
  lx-expect` reads as a hung test), mounts `~/.cache/gala-qemu-docker` at
  `/root/.cache/gala-qemu` (the container's `HOME` is /root) and builds
  the pinned QEMU there first when it is missing, and forwards every
  `XTASK_*` variable and the proxy settings. That cache is the
  container's own and not the host's `~/.cache/gala-qemu`: QEMU links
  against the glibc and libslirp of whatever built it, so sharing one
  cache between a host newer than the image and the image gives the
  container a QEMU it cannot load (`version GLIBC_2.42 not found`, 0.1s
  into the run, which reads as a QEMU that crashed). The image carries
  no QEMU package on purpose: the distribution's is 8.2.2, whose TCG
  loses writes to a rewritten page ("QEMU" below), and a container that
  has one runs the tests on it silently. The container is root over a tree
  owned by the host's user, so the image lets git read it
  (`safe.directory '*'`); without that every revision git is asked for
  comes back empty, which read as a stale Limine checkout. In a cloud
  container without a running daemon, start one with `dockerd &`.
- **A missing host tool is named with its package.** Several scenarios
  run a program on the host beside the VM: a client for the server ones
  (psql, ssh, sftp, scp), 7z or unzip to unpack a prebuilt archive,
  msitools, musl-gcc, weston and Xvfb for the Linux-binary ones.
  `std::io`'s message for a program that is not on PATH is "No such file
  or directory", which reads as a missing input file, and the clients run
  under `timeout`, which reports one as its own exit 127 -- so a host
  without the package read as a failing test. Every program xtask spawns
  now says which package has it (`host_package` in xtask is the one
  table, and the list of what a host outside Docker needs): `the host has
  no psql (apt install postgresql-client); `cargo xtask docker-test` runs
  the tests in an image that carries it`. A client says it before the
  boot instead of after it.
- **A tree extracted from an ISO cannot be removed as it is.** `xorriso
  -extract` restores the permissions the ISO records, and an ISO carries
  no write bit on anything, so the entries of such a tree cannot be
  unlinked -- not by `fs::remove_dir_all`, not by `rm -rf` as its owner.
  xtask makes a freshly extracted tree writable and clears an old one
  the same way (`make_writable`, `remove_extracted`). Swallowing that
  removal's failure is what made `boot_from_disk` fail on every run
  after its first on one host: the leftover `EFI/BOOT` was a directory
  the next extract could not overwrite, reported as xorriso's exit 5
  with no hint of the tree behind it.
- **A guest's clock runs on while a loaded host does not run its
  processors.** A test program that sleeps a fixed time and then expects
  so much CPU time (or so much progress) of another process measures the
  host's load, not gala: under TCG on a busy runner a second of the
  guest's wall time can hold far less than a second of any vCPU's
  execution. Wait for the condition instead, bounded as the test's other
  waits are, and say how long it took (`taskmgr_test`'s CPU time check,
  `cpu_grows`).
- **The whole suite needs a machine as wide as its parallelism.**
  `cargo xtask test` boots as many VMs at once as the host has logical
  CPUs, each with 2 vCPUs, and the run-time limit is what keeps the host's
  load off a test's result (`vmtime.rs`): run time is the wall time less
  the run-queue wait of the most-starved *vCPU* thread. Two costs the
  guest pays are outside that: the wait of the QEMU thread that serves its
  disk (a vCPU blocked on an I/O completion is asleep, not on a run
  queue), and the exit cost of nested virtualization. On a 6-core
  (12-thread) i9-8950HK under WSL 2 the suite took 42m44s of wall time and
  277m of CPU at a load average of 17 to 25, and three I/O-bound
  scenarios timed out at 120s of run time with 35-43s of it already
  subtracted while each of them passes alone on that machine:
  `volume_test` (96.8s in the kernel alone), `pagefile_test` (67.3s) and
  `pagefile_fail` (65.3s). There is no knob for fewer VMs at once
  (`XTASK_SHARD` splits the set but each shard still fills the host), so
  on a machine that size check such a scenario with `boot-test '<name>$'`,
  which always boots it alone, and read a suite run's timeouts against
  that. The `arm_*` scenarios are the same thing for a different reason:
  they have no KVM and every guest instruction is translated, so they
  cost far more host CPU than the time they are given. On the i9 above
  `arm_start_menu` reached its 120s limit in a suite run at load 18.21
  and passed alone in 19.4s in the kernel; `boot-test` prints a health
  line for the scenario it ran (how many of its last 30 runs failed)
  which says whether to believe a suite verdict at all.
- **An `arm_*` failure on an idle host is not that.** `arm_gui_test`
  reached its 120s limit twice at load 0.15 and passed alone at 24.6s in
  the kernel on the next run, so the translation cost above does not
  cover it: the guest wedges about 2.8 seconds in, right after the
  clock's RTC check, with CPU 0 stopped below the kernel's image, CPU 1
  at `PC=0` and no answer to the NMI, which is why no state dump reaches
  it. The serial log holds the very line the scenario waits for
  (`gui_test: painted`) because the check is a screen check and the
  machine died before the console reached the framebuffer, so read the
  log before calling such a failure the screen's. Whose it is comes from
  `target/report/history.jsonl`, which carries every run's verdict with
  its commit: the same failure sits at an older commit there, so it is
  not the branch in hand. ROADMAP AR tracks it.
- **A scenario can want more CPU than a small host has.**
  `winsock_async_test` runs 1000 non-blocking connects while four threads
  keep every CPU busy, and on the i9 above it wants more than its 120s
  even alone on an idle host: 120.9s of run time with 0.0s of it spent
  waiting for a host CPU, the same from boot at any commit. That is the
  scenario's work against two cores of a nested guest, not a regression
  and not host load, and the limit stays as it is -- CI's runners finish
  it well inside it, and raising it here would hide the real timeouts
  above. Run it alone to see where it got and compare the run time, not
  the verdict.
- **Never run two xtask boot runs at once** (a full `cargo xtask test`
  and a single `boot-test`): they share ISO and serial-log files under
  `target/` and fail each other.
- **Fresh checkouts**: CI starts without `target/`; anything fetched or
  built on first use (Limine, prebuilt programs) must also work when
  several threads need it at once.

### The aarch64 kernel's scenarios

ROADMAP AR's scenarios (`AARCH64_SCENARIOS` in xtask: `arm_boot`,
`arm_fault_ud`, `arm_fault_pagefault`) run in `cargo xtask boot-test`
like the others (`boot-test arm_`). xtask builds the kernel for
`aarch64-unknown-none-softfloat` (`kernel/linker-aarch64.ld`) when one is
selected, puts it in the scenario's ISO instead of x86-64's, and boots
it with `qemu-system-aarch64 -machine virt` (`qemu_aarch64`): the pinned
QEMU's own `edk2-aarch64-code.fd` (or Ubuntu's AAVMF, `qemu-efi-aarch64`,
or `AAVMF_CODE`/`AAVMF_VARS`), the image on a virtio-scsi CD, semihosting
on for the kernel's exit. Software emulation only (KVM would need an
ARM64 host); about 4 s to the kernel, most of it the firmware.

- The serial log and verdicts are as x86-64's. There is no event stream
  and no firmware or phase log (no ISA debug consoles on `virt`).
- A kernel address in a panic or exception line: `llvm-addr2line -f -C
  -e target/aarch64-unknown-none-softfloat/debug/kernel <address>`.
- Every kernel ELF (both architectures) is stripped for the image and
  rid of its debug relocations by LLVM's objcopy: the toolchain's
  `llvm-tools` component (rust-toolchain.toml), else `llvm-objcopy` on
  PATH. Binutils' x86-64 build cannot read an aarch64 ELF.
- While a phase is unported, its scenario ends the boot just before it
  (`stop_after=<phase>`); porting the next phase moves that on.
- The firmware connects only the CD: the `scsi-cd` device carries
  `bootindex=0` (`add_aarch64_cd`), and with a boot order in fw_cfg
  ArmVirtQemu's boot manager connects just the devices it names. Without
  one it connects every device, and its own network stack drives a
  scenario's virtio-net card before the kernel (DHCP, IPv6 duplicate
  address checks, router solicitations), where a send once crashed the
  firmware's VirtioNetDxe (data abort at address 8, no boot phases; the
  verdict begins `the firmware crashed (... in VirtioNetDxe.dll
  ...)`, OBSERVABILITY "A firmware crash"). To see what the
  firmware sends on the card, boot the firmware alone with
  `-netdev user,id=n0 -device virtio-net-pci,netdev=n0 -object
  filter-dump,id=f0,netdev=n0,file=fw.pcap`: with the boot order the
  capture holds no packet (24 bytes, the header).
- A scenario that boots from its disk (`arm_install_to_disk`,
  DISK_BOOT_SCENARIOS through its x64 scenario) has no CD: the disk's
  `virtio-blk-pci` carries `bootindex=0` instead (`add_disk`), or the
  firmware would connect nothing to boot. Its earlier boots (the
  installer's, from the CD) are an image of their own,
  `earlier-<scenario>`, which `aarch64_image` takes for aarch64's as it
  does `test-<scenario>`.

### QEMU

xtask runs a pinned QEMU (`QEMU_VERSION` in xtask, 11.1.3) with gala's
patches (`QEMU_PATCHES`, the files in `xtask/qemu/`), built by `cargo
xtask qemu` into `~/.cache/gala-qemu/<QEMU_BUILD>` (`11.1.3-gala3`:
downloaded from download.qemu.org, SHA-256 checked, patched,
`x86_64-softmmu` and `aarch64-softmmu` with user networking; a prefix
with only the first is built again, and CI's cache key names both).

- A change to `QEMU_PATCHES` bumps `QEMU_BUILD`'s patch level and CI's
  cache key with it: the prefix is looked up by name alone, so an old
  build under the same name would be run as if it were patched. The
  patches: `aio-main-loop-wakeup` fixes the lost main-loop wakeup
  below (ROADMAP AR); `usb-net-link-state` makes `usb-net`'s CDC-ECM
  NETWORK_CONNECTION notification carry the link `set_link` gives its
  NIC (it otherwise says "connected" on every poll; `usb_dhcp_link`);
  `virtio-gpu-panel-size` gives virtio-gpu the properties `width_mm`
  and `height_mm`, the panel size its EDID carries (QEMU otherwise
  derives one at 100 DPI from the mode, so no guest could see a
  high-density panel: `dpi_hidpi`). The first two go when a QEMU
  release with a fix is pinned, the third when QEMU has such a property.

- `XTASK_QEMU=<path>` overrides it; without either, xtask uses
  `qemu-system-x86_64` from PATH and says so once. Every run prints which
  QEMU it uses.
- Build dependencies (Ubuntu): `libglib2.0-dev libpixman-1-dev
  libslirp-dev flex bison ninja-build python3-venv libfdt-dev zlib1g-dev
  pkg-config bzip2 patch`. CI builds it once and caches it. `python3-venv` is
  what provides `ensurepip`, which configure's own venv needs, and
  `bzip2` is needed although nothing unpacks a `.bz2` here. Configure
  does report "Compiler for language cpp ... not found" and "Program
  iasl found: NO" on a machine without `g++` or `acpica-tools` and
  carries on regardless, so those two are not required; it fails on a
  missing dependency rather than warning, one at a time, so read the
  last line of its output rather than the first.
- Why not the distribution's: QEMU 8.1.0-8.2.5 (Ubuntu 24.04's
  8.2.2) keeps running stale translations of code rewritten on a
  translated block's second page, which corrupted JIT-compiled code
  ("Known intermittent"). `straddle_test` (single-threaded TCG) rewrites
  code across a page boundary and runs it: it passes on the pinned QEMU
  and fails on 8.2.2 (check 2, round 1 gets the pre-rewrite value), so
  it is the quick way to tell whether a QEMU build has the bug. On the
  pinned QEMU `java_stress` passed 15 of 15 boots; on 8.2.2, 2 of 6
  failed. A newer distribution QEMU is no safer: on 10.2.1 (Ubuntu
  26.04's, so what CI's runners and the test image carry) the `hello`
  scenario wedges **under KVM** before the kernel
  logs a phase, three runs of three timing out at 120 s with CPU 1 at
  the reset vector (`EIP=0000fff0 CS=f000`, `HLT=1`) and no state dump,
  while `lx_hello`, `lx_hello_pie` and `go_hello` passed in the same
  runs; on the pinned 11.1.3 `hello` boots under KVM in 9-16 s. So a
  distribution QEMU can produce what looks exactly like a kernel that
  never starts, and the first question about any such failure is which
  QEMU ran.
- A guest halted in WFI whose timer expired long ago, with QEMU's main
  thread asleep in `ppoll` with a timeout of about INT32_MAX seconds
  (`/proc/<pid>/syscall`: 271, its third argument points at the
  timespec), is a main-loop wakeup QEMU lost (ROADMAP AR "Next" 3), not
  a guest that stopped ticking. The pinned build carries the fix for
  the one path known (a vCPU's block write polling the main loop's
  AioContext), so on it such a state is a new path, or a QEMU that is
  not the pinned build. Anything that runs the main loop (a
  monitor command, gdb's attach) ends the hang and hides it, so read the
  state first without touching QEMU: the threads' `syscall` and `wchan`
  under `/proc/<pid>/task`, the eventfd counts in `/proc/<pid>/fdinfo`,
  and QEMU's own timer list (`main_loop_tlg`) and bottom halves
  (`qemu_aio_context`) read from `/proc/<pid>/mem` at the pinned
  binary's symbols (`nm`; it has debug info, so `gdb -batch -ex 'ptype
  /o struct QEMUTimerList' <binary>` gives each layout without a
  process).
- QEMU TCG (8.x) has no x2APIC: boot tests exercise only the xAPIC path;
  the x2APIC path runs only under KVM.
- A cloud container is ephemeral: run `cargo xtask qemu` in the
  environment's setup script, or once per new container (about 10
  minutes).
- In manual QEMU runs use `-cpu max`: QEMU's default CPU model has no
  RDRAND, and Go programs then fail fast (0xc0000409, ledger:
  `ProcessPrng(no RDRAND)`).

### RADV built from source (ROADMAP AMD)

`cargo xtask mesa [linux|windows]` builds Mesa's RADV from the pinned
source release (pins::prebuilt `MESA_VERSION`, 26.0.3, the version
Ubuntu 26.04's RADV is; `MESA_SOURCE_SHA256`) into
`~/.cache/gala-mesa/<key>` (ARCHITECTURE "RADV built from source"):
fetched into `target/prebuilt/mesa-source/`, unpacked and patched in
`target/mesa-build/<build>`, configured with xtask/src/mesa.rs's options,
built and stripped; the tree is removed after a good build and kept
after a failed one (its `build/meson-logs/meson-log.txt` is where a
configure failure is explained). Scenarios that ship it (`lx_radv_src`)
and `lx-expect` stage it into `target/prebuilt/radv-src`, building it
first when the cache has none (about 2 minutes on 4 CPUs).

- Tools (Ubuntu): `meson ninja-build glslang-tools python3-mako
  python3-yaml python3-packaging` (meson 1.4 or newer: 24.04's 1.3 is
  too old, so on 24.04 `python3 -m venv <dir> && <dir>/bin/pip install
  meson mako pyyaml packaging` and that directory's `bin` first on
  PATH), and dpkg-deb. The libraries it links come from
  pins::debs `MESA_BUILD_DEBS` (Ubuntu 26.04's libdrm, zlib, libelf
  and zstd development packages, fetched into `target/prebuilt/debs`
  and unpacked into the build's sysroot), not from the host.
- The key (`cargo xtask mesa --key`) hashes the source's checksum, the
  options, `PATCHES` (the files in `xtask/mesa/`), gala's sources and
  the build packages: any change is a new build under a new name, and
  `cargo xtask mesa` removes the builds of other keys. There is no
  version to bump by hand. CI's `mesa` job builds and caches
  `~/.cache/gala-mesa` under `gala-mesa-<key>-ubuntu-26.04`; `boot` and
  `linux` restore it and build what it lacks. `docker-test` mounts
  `~/.cache/gala-mesa-docker` there.
- Changing Mesa's source: unpack the tarball somewhere outside the
  repository, `git init` it and commit it as it is, edit, and `git
  diff` into `xtask/mesa/<name>.patch` under a header saying why;
  `PATCHES` names it and the builds it applies to, and THIRD_PARTY.md's
  Mesa row lists it.
- A newer Mesa is a deliberate change of the pins: the transcripts
  (`lx_radv_src.txt`, and `lx_radv`'s if Ubuntu's moves too) are
  recorded again with `lx-expect --record`.
- The Windows build (`cargo xtask mesa windows`, ARCHITECTURE "RADV for
  Windows (gala's winsys)") also needs mingw-w64's win32 compilers
  (`gcc-mingw-w64-x86-64-win32 g++-mingw-w64-x86-64-win32`) and git:
  it clones Mesa's DirectX-Headers (pins::prebuilt
  `MESA_DIRECTX_HEADERS_*`, checked by commit) into the tree's
  `subprojects/`, since the build fetches no wrap. Its output is
  `bin/vulkan_radeon.dll`, `bin/radeon_icd.x86_64.json` and libdrm's
  `bin/amdgpu.ids`, staged into `target/prebuilt/radv-win` for
  `radv_win`. gala's winsys sources are `user/radv_gala` (copied into
  `src/amd/gala`, part of the key); `gala-winsys.patch` is the diff
  that builds them, made as above from a tree with the
  `addrlib-gnuc-ctz` patch committed first.
- Iterating on the winsys without the whole build: keep a configured
  tree of your own (the tarball with both patches, `src/amd/gala` and
  DirectX-Headers, `meson setup --cross-file` with mesa.rs's options),
  copy `user/radv_gala` in, `ninja`, strip
  `src/amd/vulkan/vulkan_radeon.dll` over
  `target/prebuilt/radv-win/bin/vulkan_radeon.dll` and boot `radv_win`
  (staging keeps it until the key changes). Run `cargo xtask mesa
  windows` and the scenario again before committing. A failing GalaGpu
  call is a `radv_gala:` line in the serial log beside the kernel's
  `gpu:` line; a `VK_ERROR_INITIALIZATION_FAILED` with no such line is
  RADV's own refusal (`vk_errorf` prints nothing in a release build:
  a `fprintf` in `vk_log.c`'s `__vk_log_impl` of your tree names the
  file and line).
- `user/radv_win_test` is `user/lx/radv_test/main.c` built with
  mingw-w64 (its `dlfcn.h` maps `dlopen` to `vulkan-1.dll`); like the
  other checked-in test binaries it must be built with Ubuntu 26.04's
  mingw-w64 (CI checks the bytes): on another host, build it in an
  `ubuntu:26.04` container. So is `user/radv_wsi_test`. Without a
  container, a chroot made with `debootstrap --variant=minbase
  --components=main,universe --include=gcc-mingw-w64-x86-64-win32,binutils-mingw-w64-x86-64,mingw-w64-x86-64-dev,git,ca-certificates
  resolute <dir>` gives the same bytes (it remakes the checked-in
  radv_win_test.exe exactly): bind-mount the repository into it and
  run the `build.sh` there, with the proxy's CA as `GIT_SSL_CAINFO`.
- A Vulkan program that sees no VK_KHR_win32_surface from RADV
  (vkCreateInstance's -7, radv_wsi_test's "skipped" line) is a RADV
  whose `RADV_USE_WSI_PLATFORM` leaves Win32 out: Mesa's does, and
  `gala-winsys.patch` puts it in. A `gpu: pid P GEM_CREATE refused
  (errno 22): size 0x0` while a swapchain is made is a command stream
  for a ring the device lacks (RADV's private SDMA blit queue, which
  the patch makes only where the device has an SDMA ring).
- CI's mingw-w64 headers are Ubuntu 26.04's (13), and a 24.04 host's
  are 11: in 13, `time.h` defines winpthreads' clock functions inline
  (`clock_gettime` calls `clock_gettime64`), so a C file that defines
  one of them builds on the older headers and fails on CI's
  ("redefinition of 'clock_gettime'"). Before pushing a change to
  `user/radv_gala`, compile it with 26.04's mingw-w64 too: in an
  `ubuntu:26.04` container, run the build tree's `compile_commands.json`
  lines for `src/amd/gala/*.c` with `-fsyntax-only`.

### llama.cpp for Windows (ROADMAP AMD)

`cargo xtask llama` builds llama.cpp's pinned release (pins::prebuilt
`LLAMA_VERSION`, b8681, the version of Ubuntu's libllama0; PREBUILT
"llama-source") for Windows with ggml's Vulkan backend into
`~/.cache/gala-llama/<key>` (ARCHITECTURE "llama.cpp for Windows"):
unpacked in `target/llama-build`, configured with CMake for mingw-w64
(xtask/src/llama.rs's `TOOLCHAIN` and `OPTIONS`), built with Ninja,
the DLLs it keeps stripped with mingw-w64's C++ runtime beside them;
the tree is removed after a good build and kept after a failed one.
`llama_win_vulkan` stages it into `target/prebuilt/llama-win`, building
first when the cache has none (about 8 minutes on 4 CPUs).

- Tools (Ubuntu 26.04): `cmake ninja-build glslc g++
  gcc-mingw-w64-x86-64-win32 g++-mingw-w64-x86-64-win32 git`. glslc
  (shaderc) compiles ggml's shaders; the host's gcc builds ggml's
  `vulkan-shaders-gen`, which runs it. Which shader extensions the
  build turns on depends on glslc's version (CMake's
  `GL_..._supported by glslc` lines), and the DLLs on mingw-w64's
  headers and runtime, so build with CI's: on another host, in an
  `ubuntu:26.04` container: build xtask on the host, then run
  `target/debug/xtask llama` in the container with the repository and
  the target directory mounted at their own paths and
  `~/.cache/gala-llama` mounted as the container's `/root/.cache/gala-llama`
  (and `--network host` with the proxy's variables behind a proxy).
- The key (`cargo xtask llama --key`) hashes the source's and the
  loader's checksums, the options, the targets, the files kept, the
  toolchain file and the Vulkan headers' commit; any change is a new
  build, and `cargo xtask llama` removes the builds of other keys
  (in `~/.cache/gala-llama` only: Mesa's cache is its own). CI's
  `llama` job builds and caches `~/.cache/gala-llama` under
  `gala-llama-<key>-ubuntu-26.04`; `boot` restores it and builds what
  it lacks.
- `user/llama_win_test` (`build.sh`, listed in `user/binaries.txt` with
  the source tarball it takes the headers from) is
  `user/lx/llama_test/main.c` built with mingw-w64; a change to that
  source is a change to both binaries (`user/lx/build.sh` and this
  script, both rebuilt in CI). The Windows program's `dlfcn.h` names the
  DLL each function is looked up in: a function added to main.c's
  FUNCTIONS list that ggml.dll exports (rather than ggml-base.dll or
  libllama.dll) goes into its `in_ggml` table, or step 1 fails with
  `GetProcAddress(ggml-base.dll, <name>): Win32 error 127`.
- A newer llama.cpp is a deliberate change of the pins, made with
  Ubuntu's: LINUX_ROOTS "llama" and the headers in `user/lx/build.sh`
  move to the same version, `lx-expect --record` records the Linux
  transcript, and `llama_win_vulkan` must give its tokens.

### gala micro

The kernel for microcontrollers (`micro/`) has its own tests: on the host
(`cargo test -p gala_micro -p x64emu`, and once more with `--features
gala_micro/graphics` for programs with windows), in QEMU (`cargo xtask micro-test`)
and in an emulator of the Raspberry Pi Pico 2 W's chip (`cargo xtask
micro-test --rp2350`, `cargo xtask micro-demo`). `cargo xtask test` does
not run them; CI's job `micro` does. docs/GALA_MICRO.md has the commands
and what they need. A change of `kernel/x64emu` reaches it too. To compare
speeds, compare the `worked` lines of `micro-test --rp2350 edit`: the
emulator gives the same times in every run.

### gala-um

gala-um runs the real NT layer (the kernel crate with `--features
hosted`) as a Linux process (docs/GALA_UM.md). `cargo xtask test` runs
`um-test` right after the unit tests: every program scenario that
`runs_in_um` (xtask), checked against the scenario's `expect` lines;
about 50 programs in about 3 s. Run it alone with `cargo xtask um-test`
while changing `kernel/src/nt`: it is the fastest check there is, and
`cargo xtask um-test <filter>` runs one program or a few -- a substring
of a scenario's name, `<name>$` for that name alone, or a
comma-separated list, as `boot-test` reads it. A filter that matches no
scenario is an error, so a word that selects nothing cannot pass for a
run of the program you meant. A new
test program runs in gala-um by default; if it cannot (child processes,
a network card, a disk), add it to `NOT_IN_UM` with the reason. A
scenario with a kernel flag gala-um does not apply (anything not in
`UM_FLAGS`: `start=`, `as=`, `events=`, ...) is left out by rule, and
`um_command` refuses it. So is one that ships a LINUX_ROOTS tree (a
module whose host path is a directory, `target/prebuilt/radv/usr/`):
gala-um's `--module=` places single files. um-test's last lines list every program
scenario it did not run and why (`um_gap`).

- **gala-um's modules are the checked-in ones**: it ships
  `user/bin`'s copies of the DLLs, and the module set is read from them
  too (ARCHITECTURE "The module graph"), so a change to a DLL reaches
  um-test only after `cargo xtask export-tests`.
- **A "hang" in gala-um is first a question of setup**: read the
  SIGQUIT state dump and `um --trace` before naming a cause. A program
  run without the server its scenario starts retries its connect
  (STATUS_CONNECTION_REFUSED from AFD's connect IOCTL 0x12007, in a
  loop in the trace) until um's 30 s timeout, which looks like a hang
  in the sockets.

Run a program directly:

    target/debug/um [--trace] [--cpus=2] \
        --module=Windows/System32/ntdll.dll=user/bin/testntdll.dll \
        user/bin/<name>.exe [arguments]

- `--module=<path on C:>=<host file>` adds a file to C: as a boot module
  would (DLLs under their `test*` names in user/bin); `--dir=<dir>` sets
  the program's directory on C:; `--trace` logs every system call;
  `--cpus` caps the processors (um-test uses 2, as QEMU);
  `--failpoint=`, `--failseed=` and `--failtrace` inject failures;
  `--quota=` sets the pool and handle limits (the kernel's `quota=`);
  `--sim=<seed>` runs deterministically; `--record=<f>` and
  `--replay=<f>` record and replay outside inputs.
- The kernel's log goes to stderr, the program's output to stdout.
- Program code must stay below 0x5000_0000_0000 (above is the host's,
  where `syscall` is not caught; a Linux program's layout is moved down
  below it, GALA_UM "Linux programs"). Needs Linux 5.11+ (syscall user
  dispatch).
- A Linux program (an ELF) runs as `lxrun=` runs it: `um --dir=lx
  [--lxargs=<words>] [--lxenv=<words>] user/lx/bin/<binary>` (WORKFLOW
  "Linux test programs").
- gala-um re-executes itself without ASLR under the name `exe`: `gdb -p`
  that process (`handle SIGSYS nostop noprint`, `handle SIGURG nostop
  noprint`), and `thread apply all bt` shows where NT threads are inside
  the NT layer.
- A run that hangs gets SIGQUIT at its deadline (SIGKILL 5 s later)
  and prints the threads part of the state dump to stderr; for a live
  one, `kill -QUIT <pid of exe>`. xtask times the run itself
  (`run_with_deadline`) rather than through `timeout -s QUIT -k 5`:
  Ubuntu 26.04's coreutils is uutils (`timeout --version` says which a
  host has), whose timeout(1) kills the program at the deadline instead
  of sending the chosen signal first and waiting, which left every hung
  run without the dump it is read from. A host tool's flavour must not
  decide whether a hang explains itself -- nor how the gate was
  launched: a shell that starts a job in the background ignores SIGQUIT
  (`grep SigIgn /proc/self/status` says so), a program cannot trap a
  signal that was ignored when it started, and so every run under
  `cargo xtask test &` inherited an unanswerable dump request until
  `plain_dump_signal` gave each run the plain disposition.
- A failure that reproduces in gala-um is in the NT layer or the
  user-mode DLLs; one that does not points at the kernel's machine code
  (paging, switches, interrupts) or at the emulator.
- A gala-um-only failure that comes and goes with unrelated NT-layer
  code (a bigger struct, a new loop) is host state reaching the program:
  host code's SSE registers (glibc's memcpy/memset), inherited by a new
  host thread at clone. What the program gets must always be set
  explicitly (GALA_UM "FPU state"). The `(line N)` a check prints names
  the failing line itself: read it before the check's neighbours.
- A builtin or in-process program step can be tried in milliseconds
  (`um ... user/bin/busybox.exe 'sh -c "..."'`: pass the command line
  pre-quoted, as one argument); anything that starts a child needs QEMU.

#### Running the JDK in gala-um

`um --dir=jdk/bin` puts the program in C:\jdk\bin (the JDK finds its
home from its own path). Pass every file of
`target/prebuilt/jdk/jdk-21.0.5+11/` as `--module=jdk/<path>=<host
file>`, the scenario's DLLs from user/bin as
`--module=Windows/System32/<name>=user/bin/<exported_as>` and
`--module=gala/Hello.java=user/java/Hello.java`, then
`um --cpus=2 --dir=jdk/bin <modules> .../bin/java.exe C:/gala/Hello.java`:
javac and the program in about 3.5 s, so hundreds of runs take minutes.

### gala in WebAssembly

The kernel's NT layer and desktop built for WebAssembly (`--features
web`) and run in Node or a browser page (docs/GALA_WEB.md, ROADMAP WA).
`cargo xtask wasm-test` builds the module (about a minute clean) and
runs `wasm::WASM_SCENARIOS` in Node: `wasm_desktop` is
`desktop_at_boot`'s screen check (`SCREEN_SCENARIOS`, the same steps
as QEMU's), its QEMU monitor input translated to page input by
`wasm::web_input`; `wasm_hello` and `wasm_<program>` for each of
`WASM_PROGRAMS` run programs (translated: "The translator to
WebAssembly" below) from a bundle xtask makes
(`target/wasm/<scenario>.bundle.bin`), node-run.mjs exiting with the
program's status, which the scenario compares; `wasm_gui_test` and
`wasm_launch` are GUI programs' screen checks (a program's window,
programs started from the desktop; a whole check also requires the
Test frame's flush count, read once before its first step's input, to
have moved by its last frame, as a browser page redraws only then),
`wasm_cmd` `cmd_prompt`'s (keys
typed at the Command Prompt) and `wasm_busybox_cmd` busybox-w32's
commands typed there, with the page's bundle; `wasm_nginx_package` and
`wasm_package_refused` click the start menu's "Web server (Nginx)",
which asks for the page's Nginx package (node-run's `--packages=`, the
files and manifest xtask writes in `target/wasm/<scenario>.packages`;
the steps, waits, bridge requests and the tile's screen checks, are
`PACKAGE_CHECKS`; GALA_WEB "Packages"); `wasm_start_menu_args` is
`start_menu_args` on the page (`WASM_FILES_OF`: a bundle of a QEMU
scenario's boot modules and their DLLs); `wasm_lx_*`
run the Linux programs of `WASM_LX_PROGRAMS` (`lxrun=`, the ELF and its
libraries in the bundle by `lx_files`, the resolution gala-um's
`um_linux_command` uses), each transcript checked against its
expected.txt as on QEMU and gala-um (`lx_expect::check_boot`) and
node-run's exit status its exit code (about 100 s for the Windows ones
on 4 processors, 40 s for the Linux ones). A failed program scenario's command
is printed: rerun it as is. The bundle takes each program from
`user/bin`, not from a fresh build: after changing a test program, run
`cargo xtask export-tests` before `wasm-test`, or the web runs the
checked-in binary.
CI runs it in its own `wasm` job (the linux job's
`cargo xtask test --no-wasm`). `cargo xtask wasm-serve` serves the page
on 127.0.0.1:8080; `--check` loads it in Playwright's Chromium.

- **Node 24 or later** (CI pins 24.24.0; xtask's `NODE_MAJOR` refuses
  an older one; `XTASK_NODE=<node>` names the binary): its V8 has JSPI's
  standard API unflagged (`WebAssembly.Suspending`,
  `WebAssembly.promising`), which Workers as CPUs needs (ARCHITECTURE
  "Workers as CPUs"). Node 22 has only an older experimental API. The
  scenarios run with one Worker per processor (the log's `web: workers:
  one per processor (the page has JSPI)`); the `wasm_thread_` twins
  with one per thread (the fallback a page without JSPI gets);
  `wasm-test --workers=thread|cpu` runs every scenario in one mode
  (a scenario that chooses its own, as `wasm_cpus_test`'s,
  `wasm_chain_test`'s and `wasm_fpu_test`'s `workers=cpu`, keeps it).
- **A program thread must not block a processor's Worker**: a new wait
  in the web platform goes through `cpus::park` (or `cpus::off` where it
  cannot park), never `js::wait` on a program thread alone, or every
  thread of that Worker waits with it (`web: thread N blocks processor
  K's Worker in Atomics.wait`). An import the kernel calls must return
  before the thread suspends: a JavaScript frame between a thread's
  start and its suspension makes the engine refuse it (`could not
  suspend its stack`).

- **A change to the NT layer or the desktop reaches WebAssembly too**:
  `cargo clippy -p kernel --lib --features web --target
  wasm32-unknown-unknown -- -D warnings` (CI's Clippy step) is the
  quick check; `wasm-test` the real one. Every new `nt::platform`
  method needs a web implementation (or a default), as a hosted one.
- **Only xtask builds the module** (`wasm::build`: `-Zbuild-std`, its
  flags, `RUSTC_BOOTSTRAP=1`, `target/wasm`); a plain `cargo build -p
  gala_wasm` makes a module without shared memory, which the page
  refuses (`the module's memory is not shared`).
- **A Linux program's wasm scenario takes its files from its QEMU
  scenario** (`extra_modules` of the `lx_` scenario it names, found by
  `wasm::lx_base`): a library the program needs goes there, not into
  the wasm list, and gala-um, QEMU and the web all get it.
- **A program that passes in gala-um `--interp` but not as a wasm
  scenario** is the web platform's to explain (its threads, clock,
  Workers), not the interpreter's: they share it. Add a program to
  `WASM_PROGRAMS` as it passes, or name why it is left out.
- **The web's sockets are loopback only, and a loopback host is
  gala's**: the platform starts gala-um's loopback-only TCP stack, so a
  socket program that passes in gala-um passes here too; WinHTTP and
  WinINet go to the page's `fetch`, except for a loopback host
  (127.0.0.0/8, `::1`, `localhost`), which is gala's own sockets. A
  test server on the host must therefore be named by something else:
  `wasm_hosthttp`'s is `hosthttp.test`, which node-run maps to
  127.0.0.1 (`httpHosts`); a new host-side test server needs its own
  name there (GALA_WEB "HTTP").
- **A server on the web is started with `start=`, a test of it is a
  client program or the bridge**: `start=nginx.exe start_args=...`
  starts it from the bundle (its files where its scenario's
  `EXTRA_MODULES` put them: the scenario named after the `start=`
  program, or the `run=` one) and does not wait for it; a `run=`
  client (nginx_client_test) retries its connect until the server
  listens, or a scenario of `BRIDGE_CHECKS` (wasm.rs) waits for `web:
  bridge: 127.0.0.1:80 is served` and makes node-run's `bridge`
  requests (GALA_WEB "The bridge").
- **A screen step waits for an event, not a time**: interpreted, a
  window takes seconds to paint (Explorer about 12 s), and how many
  depends on the machine. A step's `after` names the line that says the
  program got there, a GUI program's `window: <image> is input idle`
  for its first paint, and its pixels are then checked within
  PIXELS_WAIT. The log notes when each step's line came and its pixels
  matched (`xtask: step N: ...`).
- **Wasm scenarios run on two of gala's processors** (`cpus=2`, as
  QEMU's `-smp 2` and gala-um's `--cpus=2`): a program whose threads
  spin for each other without system calls runs only through the 10 ms
  quantum, as on a two-processor machine. To see a failure that
  depends on how many run at once, run its node-run command line again
  with `cpus=1` (every thread then waits for the one processor) and
  read `web: processors:` at its end; a thread that keeps a processor
  through a long block says so (`has passed no scheduling point`).
- **A program that gives a new thread a moment** (to block, to start)
  depends on the pool of started Workers: a thread started on a new
  Worker shows in the log (`web: thread N (...) started T ms after it
  was made, on a new Worker`) and in `web: thread starts: ...` at
  `run=`'s end; a burst of more threads than the pool's 4 is one.
- **A Clippy check for wasm32 leaves `target/wasm32-unknown-unknown`**
  (about 250 MB) beside `target/wasm`; delete it when short of disk.
- **A wasm-test check reads the log only where it is known whole**: a
  reply on node-run's standard output says nothing of how much of its
  standard error xtask has read (two pipes, two reader threads). After
  `end` or `dump`, `ask_logged` waits for node-run's `web: page:
  command N answered` line; after a `run=` program, `finished` waits for
  the end of standard error. A check added after any other reply, or a
  sleep in place of those, misses lines now and then under load (an
  expected line "missing" that the kept log holds).
- **A file the page's Workers import is in `PAGE_LOADER`** (and in
  `served()` for `wasm-serve`): a module a Worker imports that the page
  bundle lacks fails every thread (`a Worker failed`) in the browser
  only, Node reading it from the tree. xtask's
  `the_loaders_imports_are_published_and_served` checks it.

### The translator to WebAssembly

`kernel/x64wasm` and `kernel/src/web/jit.rs` (ARCHITECTURE "The
translator to WebAssembly", ROADMAP WA milestone 6). Its checks:

- `cargo test -p x64wasm --release` (Node on the PATH, or
  `X64WASM_NODE=<node>`; run by `wasm-test` without a filter and so by
  `cargo xtask test`): each translated form against x64emu from 40
  states, random programs, loops, code on missing pages, the helpers;
  every module through `WebAssembly.validate`. Debug builds take
  minutes. A new translated instruction gets its forms in
  `tests/diff.rs`'s lists; one left to the interpreter, its refusal.
- `cargo xtask wasm-test --x64wasm=<off|on|diff> [filter]`: the
  scenarios in that mode (appended to each command line that names
  none). `diff` compares every block with the interpreter (about 5
  min for the whole list; `on` about 4, `off` 3); `wasm_diff_<program>`
  (`WASM_DIFF_TWINS`) runs in diff mode always, `wasm_interp_<program>`
  (`WASM_INTERP_TWINS`) with the interpreter alone. A divergence is
  `x64wasm: diverged at <rip> ...` with both register sets and the
  block's bytes; every scenario fails on it (`FAILURE_LINES`).
- Each process's `x64wasm:` line says how much ran translated, what
  left translated code and what was dropped; the opcodes it ran most in
  the interpreter (`x64emu:` top line) are what to translate next.
- Compiling is off the thread with Workers as CPUs (a compile Worker per
  processor's Worker; ARCHITECTURE "The translator to WebAssembly",
  Compiling): the `x64wasm:` line's `N compiled on the thread` is 0
  there and the time the thread lost is `W waits for arrivals`;
  `x64wasm_compile=thread` compiles on the thread for a comparison (it
  measures V8's compile at the first call too: modules are warmed), as
  `x64wasm=diff` always does (what it compares must not depend on when
  a compile Worker answers).
  `wasm/js/x64wasm-check.mjs` (run by `wasm-test` without a filter, or
  alone with Node) checks the Worker side with a real compile Worker.
  `x64wasm_blocks=on` counts the blocks of each region that ever run.
- **A module in a Worker's table only at a lookup's request**: an
  arrival from the compile Worker is made ready, never installed by
  itself, so a module dropped meanwhile cannot run (`gala_jit_drop`
  forgets it). A change to x64wasm.mjs keeps that: installing at
  arrival would put dropped modules in the table until the next sweep.

Pitfalls:

- **The crate's tests write their modules under `target/tmp`**
  (`CARGO_TARGET_TMPDIR`, about 190 MB after a run): deleting it is
  safe, the tests make it again.
- **A compile pauses the thread** (0.2-2 ms, more on a loaded
  machine): a test program that assumes two reads of the clock are at
  most one tick apart fails now and then; it checks what Windows
  promises instead (kernel32_sys_test's GetSystemTimeAsFileTime is
  between two reads, not one of them).
- **A program slower translated** compiles more than it runs (code
  that changes, as smc_test's, or runs once): the `x64wasm:` line's
  compile time and modules dropped show it.

### The x86-64 interpreter

`kernel/x64emu` (ARCHITECTURE "The x86-64 interpreter", ROADMAP WA
milestone 2). Its checks, all in `cargo xtask test`:

- `cargo test -p x64emu`: the unit tests and `tests/native.rs`, the
  oracle that runs each integer instruction natively and interpreted
  (x86-64 hosts). A new instruction with flags gets its cases there
  (its native `asm!` text and its bytes), with the flags the SDM leaves
  undefined for it masked in `defined`; a floating-point one gets an
  `fp!` case (`fp_cases`), run under random MXCSR settings; an x87 one
  an `x87!` case (`x87_cases`), run from random FXSAVE images (operands,
  RC, PC, masks, stack) and compared through the whole image.
  `X87_RUNS=<n>` sets the runs per x87 case (3000 by default; before a
  commit that touches `fp80.rs`, `fp80t.rs` or `x87.rs`, run it with
  100000 or more in a release build: `cargo test --release -p x64emu
  --test native x87`), `X87_ONLY=<text>` keeps the cases whose
  instruction text has it. A mismatch prints the input, native and
  interpreted images: the SDM leaves many corners open (ARCHITECTURE
  "x86 programs on ARM64", x87), and the processor's answer is the one
  to take.
- `user/x87_test` (scenario `x87_test`, twin `arm_x87_test`): x87 cases
  with the processor's results in `want.rs`. A case added to
  `cases.rs` needs its row there, recorded by running `harness.rs` and
  the cases natively on an x86-64 host (a small host program that
  includes both and prints each case's `Want`). The x86-64 scenario
  passes under KVM only: TCG's x87 is not the processor's (no
  precision control, no C1, no stack faults, FSIN through binary64;
  ROADMAP "Defects known").
- `user/xm_test` (scenario `xm_test`, twins `arm_x64_xm_test`,
  `arm_x64_interp_xm_test`, `arm_x64_diff_xm_test`, `wasm_xm_test`):
  #XM as 64-bit code sees it; x87_test checks what 32-bit code sees.
  TCG raises no #XM at all (the instruction completes as if masked), so
  the x86-64 scenario passes under KVM only; on a TCG host,
  `cargo xtask um-test` runs it on the host's own processor (gala-um),
  and `um-test --interp xm_test` in the interpreter.
- `user/isa_test` (the `isa_test` scenario, also in the ratchet and run
  natively by gala-um): what the oracle cannot reach, with the
  processor's results written in; a case added there passes natively
  before it is expected of the interpreter.
- `cargo xtask x64emu-decode-check [file...]`: every instruction GNU
  objdump finds in gala's own x64 binaries in user/bin, and its x86
  ones (decoded in 32-bit mode), must decode to objdump's length. Never point it at a Microsoft binary
  (CLEAN_ROOM). A mismatch prints the bytes and both readings;
  objdump's own quirks (a prefix it shows as an instruction of its own,
  FWAIT merged with the next x87 instruction, VIA's PadLock) are
  handled in `x64emu_check.rs`.
- `cargo xtask um-test --interp [filter]`: gala-um scenarios with
  `um --interp` (the filter as `boot-test`'s: a substring, `name$`, or
  a comma list; `_` tries nearly all). Without a filter it runs the
  ratchet `INTERP_PROGRAMS` (about a minute in a debug build): a program
  that passes is added there in the same commit as what made it pass;
  one that takes seconds interpreted is left out, named in the list's
  comment. A scenario its state dump ends (suspend_test, winshot_test,
  layered_test) is asked for the dump after 10 s and wants the
  interpreter's report from it (`x64emu: <exe> (at a state dump):`).
  A failure prints the repeat command line.

When an interpreted program fails, look first for `x64emu:
unimplemented instruction <bytes> (...) at <rip> (<module+offset>)` in
its output (and the `ledger:` row `x64emu ...`): the instruction to
implement, the branches it came by, then the #UD's crash report. The
bytes are enough to find the instruction in the SDM; for gala's own
binaries `objdump -d` around the offset is allowed, for Microsoft's
never (CLEAN_ROOM).

When it fails with no gap reported (a wrong value somewhere, a crash or
a hang the native run does not have), tell the interpreter apart from
the processor it models first, then find the instruction:

- `um --interp-cpuid <program>` runs the program natively but with the
  interpreter's CPUID profile (CPUID faulting; the host must support
  it, `cpuid_fault` in /proc/cpuinfo). If it fails the same way, the
  cause is a code path the program takes on the profile's processor
  (SSE2 only, one logical processor), not the interpreter.
- `um --interp-cpuid --clock=rate:<n> <program>`, with `n` about the
  interpreter's slowdown (50 to 100), runs it natively with its clock
  that much faster, so its timeouts expire as they do interpreted. If
  it fails the same way, a timeout is the cause and not an
  instruction: a program, or a library in it, gave up on work that
  takes longer at the interpreter's speed (DXVK's 5 s GPU-hang
  watchdog over lavapipe is the example: ROADMAP WA milestone 2 step
  4). Rule this out before stepping, which takes hours.
- `um --interp-check <program>` runs it natively, single-stepped, with
  the interpreter's profile, and compares every instruction with the
  interpreter's run of it from the same state: the first
  `[warn ] interp-check: <bytes> at <rip> (<module+offset>) differs
  ...` line names the instruction and each register, flag or stored
  byte that differs. The run's last line counts what was compared.
  Slow: a single-step trap per instruction, which costs what the host
  makes it cost (26 us under a hypervisor that intercepts single steps,
  as this project's cloud machines do: about 30,000 instructions a
  second, so a program the interpreter runs in 40 s takes hours). Run
  it in the background under `timeout`; a state dump (SIGQUIT) prints
  the totals so far. To check only the stretch before a late failure,
  start the steps late and on one thread: `--interp-check=<n>` steps
  only after the program's nth system call (all threads counted; the
  log line `interp-check: stepping from here` marks it), and
  `--interp-check-thread=<tid>` steps only that NT thread (the `tid` of
  `--trace`'s lines), the others at the processor's speed. Find `n` in
  a `--interp-cpuid --trace` run's lines: the failing thread's last
  system call before the point where the interpreted run's `--trace`
  lines part from it. Flags the SDM leaves
  undefined, segment selectors and TZCNT/LZCNT (which the host has and
  the profile does not) are not compared; another thread changing
  shared memory between the two runs of an instruction can show as a
  difference in that memory.

Pitfalls:

- **An instruction that faults must leave no trace**: read and check
  everything that can fault (loads, then the one store) before writing
  a register or a flag; the tests of a new instruction include its
  faulting form.
- **Clean room**: the SDM, the APM and the processor's observed
  behaviour only; no other emulator's source.
- **A frame user code may have mapped is freed through
  `mm::reach::free_user_frame`**, never `mm::free_frame` directly,
  after the unmap moved the space's generation: an interpreted thread
  may still be inside an access to it (ARCHITECTURE "Deferred frame
  frees"). A new interpreter entry (a call of `x64emu::run` or a read
  of guest memory through `SpaceBus` outside `x64_interp::run`) is
  bracketed by `mm::reach::enter` and `leave`. A run whose `x64emu:`
  report shows frames still waiting at its end has a thread counted
  inside that never left.
- **Guest memory another thread may write is read in the accesses x86
  makes atomic**: a naturally aligned 1-8 byte value in one atomic
  load, an instruction by its aligned 8-byte words
  (`arch::code_fetch`), never a byte loop or a `copy_nonoverlapping`
  whose result is used without being read again. A byte-wise fetch ran
  instructions mixed from two stores (`xmodify_test` check 11 on the
  web about 1 run in 40, and its CI failure); such a tear is rare
  enough to pass dozens of runs, so a change here is tried with a delay
  between the reads in a local build (it then fails every run).

### The x64 JIT

`kernel/x64jit` (ARCHITECTURE "The x64 JIT on ARM64", ROADMAP XT step
2). Its checks, all in `cargo xtask test`:

- `cargo test -p x64jit`: the encoder's golden words (`golden.rs`: each
  form's word as the Arm ARM encodes it, written out by hand) and the
  logical-immediate encoder against the manual's DecodeBitMasks.
- `cargo xtask x64jit-check`: the same golden words disassembled by
  llvm-objdump (the toolchain's `llvm-tools`, else PATH's) must read as
  the table's text. A new encoder form gets a golden row: its text as
  the pinned toolchain's llvm-objdump spells it (it differs between
  LLVM versions: `#0xc`, not `#12`) and its word from the manual.

- `cargo test -p x64jit --test diff`: the translator on the AArch64
  simulator (`tests/sim`) against the interpreter and the processor:
  `native` (each translated form, as x64emu's oracle) and
  `random_programs` (6000 random programs; `X64JIT_FUZZ_ROUNDS=<n>` and
  `X64JIT_FUZZ_SEED=<n>` for a longer or another run, `--release` for
  speed: 200,000 rounds take about 30 s). A failure prints the round
  and the program's bytes; rerun with its seed.
- A new translated instruction gets its native case (`CASES`, its
  bytes from an assembler, e.g. `clang --target=x86_64-linux-gnu -c`,
  then `objdump -d --insn-width=16`: without the width objdump splits a
  long instruction over two lines) and its opcode in the random
  programs' lists. The simulator learns any A64 form it does not know
  from the Arm ARM's pseudocode, never from the encoder.
- In the kernel the JIT is on by default (`x64jit=on`); `x64jit=off`
  forces the interpreter alone. The x64 twins (`arm_x64_<name>`,
  `ARM64_X64_TWINS`) run translated, and each again as
  `arm_x64_interp_<name>` with `x64jit=off`. What a run did is
  the per-process `x64jit:` line (instructions in translated code and in
  the interpreter, blocks, faults, unaligned accesses, blocks dropped by
  cause, pages left to the interpreter, cache reused), its second line
  `run most in the interpreter` (the opcodes left to the interpreter,
  counted each time one runs: what to translate next) and the ledger's
  `x64jit <opcode> interpreted` rows (where: one row per block that
  stops there, counted at translation, not per run).
  To tell a JIT bug from a program's, run the same twin with
  `x64jit=off` (`arm_x64_interp_<name>`): the interpreter is the
  reference.
- `x64jit=diff` tells a translator bug from a program's without a
  second run: the `arm_x64_diff_*` twins, or any boot with it. Read
  the `x64jit: diverged at` lines: what differed first, then both
  sides' registers (`r0`..`r15` are rax..r15), the block's guest bytes
  (disassemble them with `objdump -D -b binary -mi386:x86-64`) and its
  host words (llvm-objdump of the words as AArch64). A store the shadow
  makes is looked up by the frame's byte, not the guest address: keyed
  by address, a load through a second mapping of the frame missed it
  and reported a divergence that was the shadow's.
- Chaining: `chain_test` runs on x86-64, natively and interpreted in
  gala-um, and in both twin lists; it prints `chain_test: work took N
  ms`, the number to compare between runs of one machine (interpreted,
  translated). The `x64jit:` line's instructions per entry say how
  long chains run, its links, undone links, table fills, budget and IRQ
  ends what chaining did. `cargo test -p x64jit --test diff
  chained_loops` is the host check of the chained harness.
- Self-modifying code: `smc_test` runs on x86-64, in gala-um
  (`um-test 'smc_test$'`, `--interp`) and in both twin lists. A stale
  translation shows as a wrong return value (`check N got X want Y`);
  the `x64jit:` line's drop counters say whether the write was seen.
  The `xmodify_test` twins take about 150 s each under TCG (one vCPU
  thread); filter with a substring (`boot-test x64_jit_xmodify`), the
  filter is not a regex.
- Memory ordering: `tso_test` runs on x86-64 and in the translated and
  interpreted twins (two threads pinned to processors 0 and 1). Its
  `sb:` line counts the store-to-load reorderings the machine showed
  (allowed; 0 means the run could not have caught a missing fence),
  the others the forbidden outcomes. `cargo test -p x64jit --test diff
  locked_forms` checks each LOCKed form against the interpreter on the
  host. The probe's line says what the processor gave the JIT (`LSE`,
  `loads LDAPR` or `LDAR`). `cas16_test` (x86-64, gala-um, `--interp`,
  both twins) checks CMPXCHG16B against LOCKed accesses of other widths
  and plain stores to its bytes; each `FAILED` line names the sum or the
  count that lost updates. It is not a `wasm_` scenario: the web
  platform's CMPXCHG16B holds a striped lock (ARCHITECTURE "The x86-64
  interpreter", limits).

Pitfalls:

- ADDS with a negated immediate is not SUBS (C and V differ); an x86
  ADD of a negative immediate is an ADDS of the value in a register.
- An instruction's memory accesses come before any change to the guest
  state, a C polarity flip (CFINV) included: a fault maps back to the
  state at the instruction's start. ADC and SBB with a memory
  destination need C before their store, so they are the
  interpreter's.
- A branch patched after a flag fix-up: take its index after the
  fix-up is emitted, not before.
- An instruction that keeps some flags (a rotation, BT, a shift by a
  CL that may be 0) makes C x86's (`normal`) after its store, and
  nothing it still needs may sit in x17 then: without FEAT_FlagM the
  flip is MRS/EOR/MSR through x17 (the random programs run both).
- A failed CAS does not write; x86's failed CMPXCHG does (and faults
  on a read-only page). The translated CMPXCHG adds 0 atomically when
  the values differ, before the flags change, so the fault comes where
  x86's would and the interpreter redoes the instruction.
- Translated code owns V0-V15 only between `xmm_in` and `xmm_out`
  around the call: anything the kernel reads of a thread's XMM state
  (the interpreter, a context, a diff) reads `Cpu::xmm`, never V
  registers. A plain LDR/STR Q needs its DMB for x86's order.
- A data abort's ESR is not x86's error code: an atomic's says nothing
  x86 would of read or write, an unaligned access crossing a page may
  name its first byte. Every fault in translated code is the
  interpreter's to raise; never build a #PF from the ESR.
- `jit::is_call_frame` tells a JIT exit by where its frame is (below
  the caller's registers, not at the kernel stack's top): anything that
  returns to EL0 must keep SP_EL1 at the stack's top except
  `gala_aarch64_jit_call`, and nothing may run the user-return hook on
  such a frame (its registers are mid-block).
- The cache's scratch buffers are shared by the translator and the
  probe: allocate them whole (`scratch_ready`) before either writes.
- Guard a page (`guard_code_4k`) before the translator reads its
  bytes, never after: a write between the read and the guard would
  leave a stale block nobody drops.
- A kernel path that writes user memory other than through
  `UserSpace::copy_in` must unguard first (`UserSpace::unguard_code`):
  a guarded page is read-only for the processor, and the blocks of
  that page must go before the bytes change.
- An `svc` exit's frame holds the address after the `svc`
  (`frame.ip() - 4` is the exit): `Cache::chain` and `Cache::left`
  find the block and the link from it.
- The budget in x28 is the chain's accounting: a block takes its count
  at its entry, so a fault in it gives back the instructions of the
  block from the faulting one on, and an IRQ's mark (2^62) is added
  back before anything reads it. A translated sequence that touched
  x28 (or x27) would break both; the translator never allocates them.
- Undo a block's links and empty its table slot when it is retired,
  not when it is freed: once retired nothing may reach it anew, and a
  freed block's words are another block's.
- A dropped block's memory is reused only two epochs later
  (`Cache::reclaim`): a thread may still be inside it. Every return
  from `jit::call` must reach `Cache::left` (through `jit_left`), or
  the epoch never advances and no memory comes back (the `x64jit:`
  line's `KiB of the cache reused` stays 0).


### gala micro's translator

`kernel/x64thumb` (ARCHITECTURE "gala micro's translator"):

- `cargo test -p x64thumb --features sim` (in `cargo xtask test` and CI's
  job `micro`): the encoder against llvm-mc's words (`golden.rs`: a new
  form gets its row), and `diff.rs`, random programs as generated code on
  a simulated Cortex-M33 (`sim`) against `x64emu::run`: registers, flags,
  memory, faults, counts. `FAST_RUNS=<n>` and `FAST_SEED=<n>`: more and
  other programs (`--release`: 5000 take 5 s); `DIFF_TRACE=1` prints a
  diverging run's instructions. These translate at first sight
  (`Jit::cold`) and let exits lead "far" soon (`Jit::near`): with the
  chip's settings random programs hardly run as generated code at all, and
  two mistakes stayed unseen until the tests did so.
- `cargo test -p gala_micro`: the checked-in programs, Edit and BusyBox on
  the same simulator inside gala micro's kernel. `--test edit a_session --
  --nocapture` prints what a session of Edit cost.
- `cargo xtask micro-test` runs it on QEMU's processor, `micro-test
  --rp2350 edit busybox` on the chip's emulator, which counts time: the
  `worked` lines (GALA_MICRO "What a failure leaves behind") are what to compare.
- What runs from RAM is a list of mangled names, `micro/rp2350/hot.ld`; the
  build checks some of them. The emulator's `-profile` says what a name is
  worth for its size.

### Disk space

ISOs of the runtime scenarios are 120-470 MB each, about 50 MB for the
rest.

- `cargo xtask test` makes each VM's ISO just before it boots and
  deletes it after a pass (a failed one stays to boot by hand), so only
  the running VMs' images use disk. xtask deletes each `*-iso-root` once
  its ISO is made. `XTASK_REPEAT` still makes its images first.
- xtask refuses to start an image with less than 300 MiB free
  (`MIN_FREE_MIB`), or to pack an ISO without its tree's size free, and
  says what to delete: images (`target/*/*.iso`, kept for failed boots),
  `target/debug/incremental`, and other worktrees' `target/*/test-*` and
  `*.iso`. The session's disk allowance is shared with any agents'
  worktrees (`.claude/worktrees/*/target`); `du -sh target/*
  .claude/worktrees/*/target` shows who uses it.
- An agent's worktree whose `target` is a symlink to the main
  checkout's (to save disk) shares `target/debug/xtask` with it: whichever
  checkout built last owns it, and `cargo xtask` may run the other's
  sources (paths under `.claude/worktrees/...` in its output, or
  `export-tests` changing nothing after a test changed). Build and copy
  the binary (`touch xtask/src/main.rs && cargo build -p xtask && cp
  target/debug/xtask <scratch>/`) and run that copy while an agent works.
- Low on disk, a few user programs can be built alone into a scratch
  target directory with xtask's flags (`cargo build --release --target
  x86_64-pc-windows-msvc --config 'target.x86_64-pc-windows-msvc.rustflags=
  ["--remap-path-prefix=<cargo home>=/cargo",
  "--remap-path-prefix=<sysroot>/lib/rustlib/src/rust=/rustc/<commit>"]'
  -p gala -p ...`); the
  output is byte-identical to `export-tests`'s when no other program of
  the batch shares a dependency with different features (`cargo tree
  --workspace -i <crate>` tells).

### Bootable images and USB sticks

`cargo xtask iso [--name N] [--scenario S] [--file PATH[=DIR]]... [cmdline...]`
writes `target/<profile>/gala-<N>.iso` (N defaults to `demo`) with every
program and DLL, a scenario's files and command line (without
`qemu_exit`), host files as `C:\DIR\<name>` (DIR defaults to `gala`,
also the programs' current directory), and the given command line, or
the demo (`run=hello.exe,go_hello.exe,go_goroutines.exe`). It prints the
QEMU and `dd` commands. The ISO is hybrid, so `dd` to a USB stick boots
on BIOS and UEFI (README.md has the steps); checked in QEMU as `-drive
file=...,format=raw` under SeaBIOS and OVMF and as `usb-storage` behind
`qemu-xhci`, not yet on physical PCs.

To try a new program: `cargo xtask iso --file path/to/app.exe
run=app.exe "args=..."` and boot it with QEMU (`-cpu max`), then follow
the ledger and the program's own error messages.

The hardware report image: `cargo xtask iso --report` writes
`target/<profile>/gala-report.iso`, the hybrid ISO with a FAT32
partition labelled `GALA REPORT` added after it and the command line
`hwreport=<volume id> bootlog run=hello.exe` (ARCHITECTURE "The
hardware report"). Booted from a stick it was written to, the kernel
writes `GALA-REPORT/report-<n>.txt` into that partition; README "First
boot on hardware" has the steps, and the website's USB section the same
for people who download it (`report` in `web/src/content.ts`). CI
publishes it with each release as `gala-report.iso` ("Downloadable
images"). Each
build gets a new volume id, so a stick written with an older report
image is not written to by a newer kernel looking for its own; every
stick written from one download shares that build's id. `--report` takes no command line,
`--scenario` or `--arch aarch64`. Its scenarios are `hwreport_uefi` and
`hwreport_bios` ("Disk tests"); to read a scenario's report yourself,
run it with `XTASK_REUSE_DISK=1` (the stick is kept, and a second run
writes `report-2.txt` beside the first, which the scenario's expected
lines then refuse: delete the disk image after) and `mtype -i
target/<profile>/test-hwreport_uefi.disk.img@@<start*512>
::/GALA-REPORT/report-1.txt`, the start being the MBR's fourth entry's.
Pitfall: the report partition cannot be xorriso's `-append_partition`:
Limine's `bios-install` turns the hybrid's GPT into an MBR only when it
has at most four entries, and refuses a larger one (`Installing to a
GPT device, but no BIOS boot partition specified or detected`); xtask
adds the partition to the MBR Limine leaves (`append_report_partition`).

An image that installs itself with no questions (ROADMAP IN step 4,
ARCHITECTURE "Installing gala onto a disk"): `cargo xtask iso --file
path/to/gala-unattend.txt` (the file must have that name: the kernel
finds it among the boot modules and runs `gala setup --answer` at
boot). With `erase = yes` it erases the disk its `disk =` rule picks
once booted, so keep such an image away from machines whose disks
matter; the rule refuses any disk with partitions on it. With
`free-space = yes` it goes into the picked disk's free space and keeps
its partitions (`user/setup/unattend/free-space`). Writing the file onto a stick made
from another image does nothing: the sealed limine.conf names the
modules.

### Signed images

Every image xtask makes is sealed (R8; ARCHITECTURE "Chain of trust";
code `xtask/src/trust.rs`).

- **The test key** is made on first use in `target/trust/`
  (`test-signing.seed`, the private Ed25519 seed, mode 0600, never
  committed; `test-signing.pub`). Every kernel xtask builds trusts it
  (`GALA_TRUST_KEY` = its public key in hex, read at compile time).
  Several threads or processes may want it first at once: the seed
  appears whole, and the first one made is everyone's.
  Deleting `target/trust/` makes a new key: the next build recompiles
  the kernels with it. A kernel from another checkout refuses this
  checkout's manifests: `manifest: ... refused: signed by key X, this
  kernel trusts Y`.
- **The manifest** `/boot/gala.manifest` lists every file in `/boot`
  (size, SHA-256), signed as release 1 with floor 1; an image made
  from a release tree (`iso --release-tree`, the downloadable images)
  is signed as that release ("The update feed"). A scenario that
  needs another release or a file left out goes in
  `trust::SCENARIO_SIGNING` (or `EARLIER_SIGNING` for the earlier boots
  of a disk scenario).
- **The release key**: with `GALA_RELEASE_KEY` set (64 hex digits, or
  `release <seed>` as `cargo xtask feed release-keygen` prints it), every
  kernel xtask builds trusts it and every manifest is signed with it in
  place of the test key (the Release workflow sets it from the key
  bucket; locally, `export GALA_RELEASE_KEY="$(cargo xtask feed
  release-keygen)"` tries a release build). Unset, the test key: what
  local and test builds use. Set but empty or malformed is an error,
  whose message never shows the value.
- **limine.conf** has `#<BLAKE2B>` after every path and its own hash
  enrolled in the Limine executables: editing it on a USB stick (the
  command line) makes Limine refuse to boot (`CHECKSUM MISMATCH FOR
  CONFIG FILE`); make a new image with `cargo xtask iso ... <cmdline>`
  instead. A module changed after sealing: `PANIC: Blake2b hash for URI
  ... does not match!` (on the serial port only with `serial: yes`,
  which the boot-chain scenarios set). Under UEFI Limine writes each
  character with a cursor sequence: for `boot_config_edited` xtask
  strips them and stops the VM at Limine's "Press a key to return to
  menu" / "System halted.".
- **Two configs**: `boot/limine/limine.conf` is the CD's (every boot
  file a module); `boot/limine/disk/limine.conf` is an installed
  disk's (the plain boot files left to the kernel through
  `/boot/gala.boot`, the boot table; ARCHITECTURE "The boot volume"),
  enrolled in `EFI/BOOT/BOOT*.EFI` and `boot/limine/disk/
  limine-bios.sys`. `gala setup` and xtask's `boot_disk` put the disk's
  files in place of the CD's. So the image's `EFI/BOOT` loader refuses
  the CD's config: a tree copied onto a disk by hand boots only once
  `boot/limine/disk/*` is moved up into `boot/limine/`. A scenario that
  must see a file served from the volume boots a made disk
  (`MADE_BOOT_DISKS`); a CD scenario never does.
- **An unsigned build** (a developer's own kernel, a quick experiment):
  `XTASK_UNSIGNED=1 cargo xtask ...` builds the kernels without a key and
  makes images without manifest, hashes or enrolment; the kernel logs
  `manifest: unsigned build (no release key built in): nothing is
  checked`, hands over to any image and never raises a disk's rollback
  floor. The handover and rollback scenarios expect a signed build.
  Switching between the two rebuilds the kernel crate (the key is a
  compile-time input).
- **The kernel on an image is stripped** of debug information (xtask's
  `copy_kernel`); `cargo xtask symbolize` uses the build's ELF in
  `target/` (symbols and the GALA note are kept). Limine hashes every
  file it loads (about 4 s more per BIOS boot under TCG with a 30 MB
  debug kernel) and the kernel SHA-256s the next image before a
  handover. A handover that comes seconds late (its program finished
  before) is the SHA-256 of a large image: check the image's kernel
  size.
- **A disk that refuses the build** (`rollback: refused: release 1 is
  below the rollback floor 2`) was used by a newer release; make a fresh
  one (the floor lives in sector 0 at byte 64).

### CI build caches

The boot shards (`ci.yml`) restore the Rust build (the cargo registry; `target/`'s per-triple directories,
`target/next` and the host's deps, build scripts and fingerprints;
`target/cache-stamp`) before any cargo command, and save it from main's
pushes only (one boot shard; pull requests read it), keyed
`gala-target-boot-<hash>-<sha>`, the newest restored by prefix. The key's prefix holds the hash of
`rust-toolchain.toml` (`gala-target-boot-<hash>-<sha>`): what a crate
compiles to depends on the toolchain's components as well as its version,
and cargo's fingerprints do not see components, so a cache from another
toolchain file is never restored (with `rust-src` installed, rustc writes
the library's local paths into the panic locations of the generics it
instantiates, without it `/rustc/<commit>/...`; dependencies cached from
before `rust-src` and rebuilt ones then differ in those references, and
the kernel hot swap scenarios find code changed that was not).
`CARGO_INCREMENTAL=0` there: no incremental data in the caches. Cargo's freshness is by file time, which a checkout sets to
now: `.github/restore-mtimes.sh` dates every tracked file 2000-01-01 and
the files changed since the cache's commit (its stamp, `git diff`) now,
so only those crates rebuild; without a stamp, or when that commit
cannot be fetched, it dates everything now (a full build, never a stale
one), and the stamp then names HEAD for the next save. The `linux` and
`windows` jobs have no build cache.

The Linux roots' Ubuntu packages (`target/prebuilt/debs`) are fetched once
per run by the `debs` job (`cargo xtask fetch-debs`: every root's pinned
packages, amd64 and arm64, and the prebuilts that are Ubuntu packages
(glibc, libwayland-client, libffi, weston: `fetch_prebuilt` takes them
from this cache), checked, the ones no longer pinned removed) into one
cache, `gala-debs-<hash of xtask/src/pins/debs.rs>` (the newest restored
first, so only new pins are downloaded); the boot shards restore it by
that key or its prefix, keep it out of their own prebuilt caches, and
fetch for themselves what the entry they got does not hold. Six shards
each fetching them had Ubuntu's archive reset their connections whenever
the scenarios moved between shards, which is what the one shared fetch
is for -- but a cache is an optimisation and never a dependency, and
demanding this one (`fail-on-cache-miss`) failed every shard of a rerun.
A download cache's key hashes what decides its contents and nothing
else: the pins, in `xtask/src/pins/` (`debs.rs`: LINUX_ROOTS and
DEBS_ARM64; `prebuilt.rs`: PREBUILT and the Office source), the
prebuilt caches (`gala-prebuilt-<shard>-` and the `linux` job's
`gala-prebuilt-linux-`) hashing both, since the assembled Linux roots
are kept in them. Keyed on `xtask/src/main.rs`, which a new boot
scenario must change, every branch wrote its own set (six prebuilt
caches of about 900 MiB and the packages' 320 MiB, over 5 GiB of the
repository's 10 GiB), so eviction always ran and runs met cold caches:
a run then downloads every program from its publisher, and one reset
connection (python.org's) failed a shard. A pin therefore never goes
back into main.rs, and `lint`'s test
`the_download_caches_are_keyed_on_the_pins` fails a key that hashes
anything else. Whatever a cache holds is still checked at use (each
release's marker names its checksum and selection), so a restore by
prefix is never stale. The linux job's and the boot shards' prebuilt
caches also hold Limine's checkout (`target/limine-<tag>`, its commit
checked at use), so a runner that cannot reach github.com after the
checkout (a shard's 199 scenarios failed on Limine's clone) boots from
the cache. Every prebuilt cache is restored at the start
and saved after the steps that download (`actions/cache/restore` and
`save`), even when one of them failed: a cache saved only by a job that
passed is never refilled after a miss, so each later run fetched
everything again and one refused download (git.kernel.org answering a
runner 403 for AMD's firmware) failed them all. CI fetches amd64
packages (and the prebuilts from Ubuntu's pool) through the mirror the
runners' apt uses,
`XTASK_UBUNTU_MIRROR=http://azure.archive.ubuntu.com/ubuntu`:
archive.ubuntu.com resets or hangs the runners' connections even one
download at a time. Every download is checked against its pinned SHA-256,
whatever serves it.

### Downloadable images

The images are the update feed's latest release (ROADMAP R8): release.yml's
`publish` job, once it has published a release (both machines' trees,
"The update feed") and checked the public feed, makes them from the very
trees it published: `cargo xtask iso --release --release-tree
target/release-tree/x86_64` (the desktop demo, `gala-x86_64.iso`), `cargo
xtask iso --release --report --release-tree target/release-tree/x86_64`
(the hardware report's, `gala-report.iso`; "Bootable images and USB
sticks") and `cargo xtask iso --release --arch aarch64 --release-tree
target/release-tree/aarch64` (`gala-aarch64.iso`, UEFI, QEMU `virt`), and
uploads each to the R2 bucket's `images/latest/` (public at
`https://updates.gala-os.com/images/latest/`), then its `.sha256` and
`.commit`, overwriting the previous build (only the latest is kept),
`Cache-Control: no-cache` so the domain's cache revalidates, and
downloads each back to check it. Such an image's kernel and system files
are its machine's tree byte for byte, its manifest says the release's
number (signed with the release key), it ships the feed's root and URL,
and its `C:\gala\release.tar` (what `gala setup` installs; ROADMAP IN
step 4, so its start menu has "Install gala") is the tree itself: a
machine installed from the stick runs that release and finds itself
current on the feed (ARCHITECTURE "The update feed", "The downloadable
images are a release"). xtask refuses an image whose sealed config does
not carry the release's kernel and modules with their hashes (`<name>:
not release N's image: ...`). An image that failed to build leaves the
release published and the previous image in place; the job summary lists
each image's size and SHA-256. The report image is a separate download,
never a system image: nothing chooses images by listing the bucket (the
installer takes the release from `C:\gala\release.tar` on the image it
runs on, the updater from the feed, which lists no images), and the
website links it under its own name (`reportImage`). The job installs
xorriso, mtools (the report's FAT32 partition) and Go (the demo's Go
programs), and its timeout covers building every program from cold for
both machines. `.github/workflows/images.yml` builds no image: its one
job is the page bundle (below).

A change to the image names changes release.yml's lists of them (its
build, upload and check loops), README's download list and
`content.ts` together. The x86_64 image booted in QEMU by UEFI with an
empty virtio disk beside the CD (`-drive if=virtio,format=raw,file=disk.img`;
gala has no IDE driver, and the installed disk boots by UEFI only,
ROADMAP IN step 3), the image installs itself onto that disk from the
desktop (UAC's prompt, then the installer's window; `install_from_menu`).
The aarch64 demo is `DEMO_CMDLINE_AARCH64` (the desktop on virtio-gpu,
hello.exe); a downloadable image's command line names no file of the
machine that built it (no `events_host`: no semihosting host need
answer). The website's "Try it" section links them, with the QEMU
commands that boot them (`images` in `web/src/content.ts`; a change to
the image names or the demo changes it too).
images.yml's `page` job publishes the page bundle of "gala in
your browser" (`cargo xtask wasm-page`) to `web/latest/` the same way:
main's latest green commit, skipped when `web/latest/manifest.json`
names it already, the files then manifest.json, read back as the
website's build reads it ("The website").

### The update feed

`cargo xtask feed` writes and checks the update feed (R8; ARCHITECTURE
"The update feed"; `xtask/src/feed.rs` over `user/tuf`):

- `cargo xtask feed publish <release dir> <feed dir> [--release N]
  [--floor F]`: one release of every machine's tree, `<release
  dir>/x86_64` and `<release dir>/aarch64` (each a `release-tree`
  output; nothing else in `<release dir>`): each file listed as
  `<arch>/<path in the tree>`, x86_64's again at `<path>` for the
  updaters from before, the machines in targets'
  `custom.architectures` (ARCHITECTURE "The update feed", Machines).
  The first publish writes `1.root.json`. The release is the one its
  trees' manifests (`boot/gala.manifest`) say: each must verify with
  the release key (`GALA_RELEASE_KEY`, else the test key), be signed by
  the same key as the previous release (targets' `custom.release_key`),
  and say the same release and floor as the other's (`x86_64's tree is
  release 8 ... but aarch64's is release 9`: build both against the
  same pulled feed); `--release`/`--floor` must agree with them. A
  release or floor below the last is refused, as are a missing
  machine's tree and one tree given alone (`one tree, but a release is
  one tree per machine`). Blobs already in the feed are kept (and must
  hash to their name); a file both trees have is one blob. The feed's
  test feeds (`feed::update_feeds` and this module's tests) also publish
  a tree laid out as before or a release lacking a machine; `feed
  publish` never does.
- `cargo xtask feed release-keygen`: a new release key (the seed on
  standard output, its id on standard error); `cargo xtask feed
  release-key <feed dir>`: the release key id the feed's latest release
  records, or `none`.
- `cargo xtask feed refresh <feed dir>`: new snapshot and timestamp
  over the same targets (what a scheduled CI job runs, more often than
  the timestamp's 1-day expiry), and targets signed again (same
  release, new version) when it expires within 15 days.
- `cargo xtask feed renew-root <feed dir>`: root N+1, the same keys, a
  fresh 90-day expiry (CI runs it monthly).
- `cargo xtask feed check <feed> [--over <source>] [--root <trusted
  root.json>]`: the feed as gala's client sees it now, every blob
  hashed; prints the versions and release, or the first refusal
  (`timestamp.json: refused: timestamp: expired at ...`), then each
  machine's files as its updater takes them (`aarch64: 82 files, ...
  bytes, under aarch64/: what its updater takes`, or `aarch64: none:
  release N has no files for aarch64: ...`), after checking the layout
  (`tuf::arch::check`: x86_64's files at their own paths are its tree,
  each listed machine has `boot/gala.manifest` and `boot/kernel`). `<feed>` is a
  directory or an http(s) URL (read with curl); `--over` reads what the
  directory lacks from a second source (a work directory over the
  bucket: the feed as it will be once pushed).
- `cargo xtask feed pull <source> <empty dir>`: the metadata a client
  follows, verified, into a new directory (no blobs), with `.pulled`
  listing what came; `cargo xtask feed push <dir> <s3://bucket | dir>`:
  what changed since, blobs first and `timestamp.json` last, refusing to
  overwrite a published version. `s3://` runs the `aws` CLI with its
  usual environment (`AWS_ENDPOINT_URL`, credentials).
- `cargo xtask release-tree <dir> [--arch x86_64|aarch64] [--release]
  [--feed <feed dir> --feed-url <URL>]`:
  one machine's files of a release (kernel, system DLLs, Limine, sealed
  config, manifest; no test programs); CI publishes both machines'
  (`target/release-tree/x86_64`, `target/release-tree/aarch64`).
  aarch64's holds the aarch64 kernel, the DLLs' ARM64 builds and
  `EFI/BOOT/BOOTAA64.EFI`; it is what an aarch64 image's
  `C:\gala\release.tar` holds. With `--feed` (a pulled feed) it is the
  feed's next release with that number as its floor, and ships the
  feed's latest root and the URL for the updater
  (`Windows/System32/gala/update-root.json`, `update-feed.txt`, written
  first in `target/release-updater/<the tree's path>/`, not beside the
  tree: a release directory holds the trees alone). Both trees made
  against the same pulled feed are the same release.
- `cargo xtask iso [--report] --release-tree <dir>`: an image that is
  the release in `<dir>` (a `release-tree` output): its kernel and system
  files copied from the tree, its manifest the tree's release number and
  floor, the tree as `C:\gala\release.tar`; what release.yml publishes
  as the downloadable images ("Downloadable images"; `--arch aarch64`
  with aarch64's tree). The tree's
  manifest must verify with the release key xtask signs with
  (`GALA_RELEASE_KEY`, else the test key): locally, `release-tree
  --feed` and `iso --release-tree` in one shell. The scenarios
  `update_release_image` and `update_release_image_handover` (and their
  aarch64 twins, `arm_`) make such an image from a local feed
  (`target/update/<scenario>/feeds/live`, releases 1 and 2 of both
  machines' trees, the image's in `trees/image/<arch>`; `feeds/next`,
  the same feed with release 3; `feeds/no-x86_64` and
  `feeds/no-aarch64`, release 3 lacking that machine) and serve them at
  `http://10.0.2.100/<feed>/`; every update scenario's boot test builds
  aarch64's kernel and DLLs as well, whatever its own machine. Pitfall: those trees are staged from
  the boot test's build (`stage_release_tree`), never by `release_tree`,
  whose build strips the kernel file in place (`drop_debug_relocations`)
  while other scenarios' images are copying it (`llvm-objcopy` then
  fails on a half-written kernel).
- Keys: `GALA_FEED_KEYS` (one `<role> <64 hex>` line each for `root-1`,
  `root-2`, `root-3`, `targets`, `snapshot`, `timestamp`) when set;
  otherwise test keys made on first use in `target/trust/feed-root-{1,2,3}`,
  `feed-targets`, `feed-snapshot`, `feed-timestamp` (`.seed`, mode 0600;
  `.pub`). A new `target/trust/` means a new root: start a new feed
  directory. Signing a feed whose root lists other keys is refused.
- **CI** (`.github/workflows/release.yml`, environment `release`):
  `publish` after CI passes on main (main's head only): both machines'
  release trees from that commit against the pulled feed, one `feed
  publish`, then the downloadable images from those trees
  ("Downloadable images"); `refresh` every
  6 hours, `renew-root` on the 3rd of each month; each pulls from the
  public URL (`FEED_URL`, the one place it is written), signs, checks,
  pushes to `s3://$R2_BUCKET` through R2's S3 endpoint, and checks the
  public URL. The job summary lists the release, files, new blobs and
  each role's expiry. A manual run: Actions, "Release", "Run workflow",
  choose publish (from main), refresh or renew-root.
- **The release key in CI**: `feed-keys.sh publish` (after the pull)
  also reads the object `release-key` from the key bucket into
  `GALA_RELEASE_KEY` (masked); the first publish whose feed records no
  release key makes it (`feed release-keygen`, the same conditional
  put); a feed that records one and a missing object fails the job (the
  key is lost: put back the copy). Keep a copy of `release-key` offline
  with `feed-keys`. Whoever controls the Release workflow controls this
  key too.
- **Keys in CI** (`.github/feed-keys.sh`, a step before each job signs):
  they live in a second, private R2 bucket (`gala-os-signing-keys`, `KEYS_BUCKET` in release.yml) as the
  object `feed-keys`, a `GALA_FEED_KEYS` value; the step reads it, masks
  every seed in the log and hands it to the later steps as
  `GALA_FEED_KEYS`. When it is missing, a publish against an empty feed
  (no `1.root.json` at `FEED_URL`) makes the keys (`feed keygen`, key ids
  in the log) and stores them with a conditional put that never
  overwrites; any other run fails naming what is missing. A feed with a
  root but no keys is refused: the keys are lost, and only putting back
  a copy or a new root 1 in a new, empty feed bucket recovers (clients
  trust root 1 or a later root they took).
- **One-time setup** (the owner): the private R2 bucket for the keys
  (`gala-os-signing-keys`), and an R2 API token with read and write on both buckets. In the
  environment `release` (or the repository): the secrets
  `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY` and the variables
  `R2_ACCOUNT_ID`, `R2_BUCKET` (the public feed). A missing one fails the job naming it. The first publish
  makes the keys and root 1; keep a copy of `feed-keys`
  offline. GitHub disables the schedules of a public repository without
  activity for 60 days (the feed then freezes within a day): re-enable
  the workflow on the Actions page.
- Locally, against a directory standing in for the bucket:
  `GALA_FEED_KEYS="$(cargo xtask feed keygen)"` exported, then `feed
  pull bucket w1`, `feed publish <release tree> w1`, `feed check w1
  --over bucket`, `feed push w1 bucket`, `feed check bucket`; the host
  test `feed::tests::workflows_against_a_local_bucket` runs that
  sequence (publish, refresh, renew-root, publish).
- Cross-check with python-tuf (optional, host only): `python3 -m venv
  <dir> && <dir>/bin/pip install tuf==6.0.0`, then load each role with
  `Metadata.from_bytes`, `root.verify_delegate(role, md)` and
  `meta.verify_length_and_hashes(bytes)`.

## The website

gala-os.com is a static site in `web/`: React components prerendered to
HTML at build time, so the published page is real markup that reads
without JavaScript. Its content (what gala is, its components and their status, what is
in progress, what runs on it, the tooling, the principles) is data in
`web/src/content.ts`; when a subsystem's status changes, that file is
where the site learns it.

- `cd web && npm install` once, then `npm run dev` for the dev server,
  `npm run build` to build (client bundle, then `build-connect.mjs`
  compiles the remote session page's WebAssembly (`web/connect-wasm`,
  with the repository's Rust toolchain and its wasm32 target) and binds
  it with wasm-bindgen's CLI at the version the crate pins (`WASM_BINDGEN`
  names the binary, else `wasm-bindgen` on the PATH; `CONNECT_TARGET_DIR`
  its target directory) into `dist/connect/pkg/`, then the server bundle, then
  `fetch-page.mjs` takes the published page bundle into `dist/try/`, then
  `prerender.mjs` renders the pages into `dist/index.html`,
  `dist/ar/index.html`, `dist/try/index.html`, `dist/ar/try/index.html`,
  `dist/connect/index.html` and `dist/ar/connect/index.html` (the remote
  session page: not indexed, no analytics, no referrer, not in the
  sitemap) and deletes the server bundle), `npm run preview` to serve `dist/`, `npm run typecheck`
  for `tsc --noEmit`, `npm run check-try` for the browser page's check
  (below).
- **"gala in your browser" (`/try/`, `/ar/try/`; docs/GALA_WEB.md "The
  published page") runs a page bundle the website does not build.** The
  kernel compiled to WebAssembly is the system's to build, so the hand-off
  goes one way, through a published file, and neither pipeline starts the
  other: images.yml's `page` job (the system's pipeline, main's latest
  green commit, nightly) runs `cargo xtask wasm-page` and uploads the
  bundle to `https://updates.gala-os.com/web/latest/` (manifest.json
  last); `npm run build` (`web/fetch-page.mjs`) takes it from there,
  checks every file against the manifest's size and SHA-256 and fails
  naming what is missing or different. Why this and not an artifact of
  CI's run or a GitHub release: it is the scheme the downloadable images
  already use (same bucket, same "latest of main's green commits", same
  credentials), it needs no token to read (artifacts expire and need
  one; a release would add a second kind of release beside the update
  feed's), and it never makes a website change wait for a kernel build.
  A newer bundle reaches the site through website.yml's nightly schedule
  (04:41 UTC, after images.yml), which rebuilds and publishes only when
  the published bundle's commit is not the live page's
  (`gala-os.com/try/manifest.json`); a manual run of the Website workflow
  does it at once.
- **gala micro's page (`/micro/`, `/ar/micro/`; docs/GALA_MICRO.md "In the
  browser")** has a bundle of its own, `cargo xtask micro-web <dir>`:
  images.yml's `page` job builds it with BusyBox (`micro/busybox.sh`) and
  publishes it to `web/latest/micro/`, before the other one, and the
  site's build takes it as it takes that. While none is published
  the site is built without the page, its links and its sitemap entries,
  and says so. website.yml refuses such a build once the page is live, and
  a page with BusyBox without its notice, licences or source (the branch
  `busybox-source`). To work on it:

      sh micro/busybox.sh                    # for vi; MUSL_LICENCE=<file> if musl's
                                             # notice is not in /usr/share/doc/musl
      cargo xtask micro-web target/micro/web
      cd web && GALA_PAGE_DIR=none GALA_MICRO_DIR=../target/micro/web npm run build
      NODE_PATH="$(npm root -g)" npm run check-micro -- shot.png --keep=<dir>
      node micro-single.mjs gala-micro.html  # the page as one file, to try it

  `GALA_PAGE_DIR=none` leaves `/try/` without its bundle; such a build is
  not published. `check-micro` plays the page in Chromium as a visitor: keys,
  mouse, a phone's fingers and keyboard, full screen, Arabic, and that it uses no
  processor time while a program waits. ci.yml's `micro` job runs it on a
  change to the system, website.yml on the published bundle. The page's
  scripts are copied beside each language's page: a Worker is under the
  service worker of its script's directory, not of its page's.
- **What ships GPL code ships its source.** The page bundle carries
  busybox-w32 (GPL-2.0), so `wasm-page` puts its corresponding source
  beside it: `busybox-w32-<commit>.tar.gz` (PREBUILT
  `busybox-w32-source`, the archive of user/busybox/build.sh's
  `COMMIT=`, fetched into `target/prebuilt/` once, 3.6 MiB),
  `busybox-w32-LICENSE.txt` out of it, and `licenses.txt`, the notice the
  try page links to; the manifest lists them, so the upload and
  fetch-page carry them to `updates.gala-os.com/web/latest/` and
  `gala-os.com/try/` beside `bundle.bin`. Rebuilding busybox.exe at
  another commit means re-pinning that archive (its URL and SHA-256) and
  writing user/busybox/applets.txt from the new `busybox --list` in the
  same change: `wasm-page` refuses an archive of another commit, and
  `wasm_busybox_cmd` and `busybox_cmd` check the applets' count. The
  Nginx package's notice is its BSD-2 license, `nginx-LICENSE.txt`, out
  of the release archive (PREBUILT `nginx-source`, which xtask checks
  against user/nginx/build.sh's `VERSION=` and `SHA256=`: rebuilding
  Nginx at another release means re-pinning it in the same change).
  The same goes for the libraries built into it: the PREBUILT pins
  `nginx-zlib-license`, `nginx-pcre2-license` and
  `nginx-openssl-license` are their license files at the release's tag,
  and xtask refuses one whose URL is not of build.sh's `ZLIB=`, `PCRE2=`
  or `OPENSSL=`. Re-pinning one means checking that its file is byte
  for byte the one in the release archive build.sh checks.
- **The page's packages** (`PAGE_PACKAGES` in xtask/src/wasm.rs; GALA_WEB
  "Packages"): a package is its files, the DLLs its program needs that
  `bundle.bin` lacks (xtask leaves out the ones it has: two files of
  one name would make the kernel refuse the install) and the program it
  starts with its arguments. `wasm-page` writes each beside the page's
  files and lists it twice in the manifest, among `files` (so the
  upload and fetch-page carry and check it with no list of their own)
  and in `packages` (what the page offers). A package that grows the
  page bundle's own download is a mistake: the page fetches packages
  only when asked.
- **Building the site locally**: without network access to the bucket,
  or to try a loader not published yet, `cargo xtask wasm-page
  ../target/wasm/page` from the repository root and then
  `GALA_PAGE_DIR=../target/wasm/page npm run build` in `web/`
  (`GALA_PAGE_URL=<url>` names another published copy). A bundle built
  from a tree with changes says so (`"dirty": true`), and website.yml
  refuses one.
- **The page's check**: `npm run check-try [-- <screenshot.png>]` after a
  build serves `dist/` without COOP/COEP headers (as Pages does) and, in
  Playwright's Chromium, presses Start, sees the service worker take the
  page and the page come back cross-origin isolated, the desktop live and
  File Explorer started from its tile (wasm/js/desktop-check.mjs, the
  checks `wasm-serve --check` runs), the analytics tag loaded on the
  isolated page, the start menu's "Web server (Nginx)" tile fetching the
  package and Nginx's page opening in a second tab (skipped, saying so,
  for a page bundle that offers no package), the home page outside the
  worker's scope, and the Arabic page isolated by its own copy. About a
  minute. Playwright is taken from
  where Node finds it (`NODE_PATH="$(npm root -g)"` after `npm i -g
  playwright@1.63.0`, as website.yml does).
- **The service worker** (`web/public/try/coi-sw.js`, copied to
  `dist/ar/try/` by prerender.mjs: a worker's scope is at most its own
  directory) rewrites only the page's own same-origin responses. A
  cross-origin resource on the page must pass COEP itself: CORS (the
  analytics tag carries `crossorigin="anonymous"`; its host answers
  `Access-Control-Allow-Origin: *`) or a `Cross-Origin-Resource-Policy`
  header. A new third-party resource on the try page that has neither is
  blocked there, which the check's console errors show.
- `web/public/` is copied verbatim into `dist/`. Two files there matter to
  Pages: `CNAME` (the custom domain; without it Pages serves the site at
  the project path and the apex domain 404s) and `.nojekyll` (Pages
  otherwise runs the output through Jekyll, which drops files beginning
  with an underscore). The Website workflow asserts both survive a build.
- Screenshots live in `web/public/shots/` and are listed in `content.ts`
  (`shots`; gala micro's are frames of `cargo xtask micro-demo`'s
  monitor).
- **The roadmap section is read from `docs/ROADMAP.md`** at build time:
  `vite.config.ts`'s `roadmap` plugin reads the file, parses it with
  `web/src/roadmap-parse.ts` and gives the page the result as the module
  `virtual:roadmap` (`web/src/roadmap.ts` imports it): every row of the
  "Status at a glance" tables that have a State column, with its ID,
  title and state, and nothing else of the file, so the page's script
  does not grow with the roadmap's notes (website.yml checks that no
  asset carries the roadmap's text). A
  State cell must start with done, in progress, planned, later or
  parked (or name a step done, which counts as in progress); any other
  fails the build naming the row. A new or retitled row needs its title
  in `ar.ts` like any English text, so keep titles short and put the
  detail in the Note column. `website.yml` runs on changes to
  `docs/ROADMAP.md` for this reason, and ci.yml's `changes` job already
  counts the roadmap as website-only. **The data module `roadmap.ts` and
  the component `Roadmap.tsx` differ only in case**, so a Windows
  checkout cannot hold both files and neither `npm run typecheck` nor
  `npm run build` can run there (tsc reports the two paths as one file
  in two casings): on a Windows machine, run the website's checks from a
  Linux checkout with a Linux Node, and expect `git status` in the
  Windows checkout to disagree about one of the two.
- **The API coverage section draws `web/src/coverage.json`**
  (`src/Coverage.tsx`), which is measured, not built: see "API coverage"
  below.
- **Two languages.** The page is English at `/` and Arabic at `/ar/`
  (`dir="rtl"`), each linking to the other and carrying `hreflang`
  alternates. English is the source: every text is written in English in
  `content.ts`, `App.tsx`, `Diagrams.tsx` and `head.ts`, and the Arabic
  page looks each one up in `web/src/ar.ts`, a dictionary keyed by the
  English text (`src/i18n.tsx`: `t()` for a text, `localize()` for the
  prose fields of `content.ts`, `<Both en ar>` for rich JSX). **Changing
  an English text fails the build** until `ar.ts` has the new text:
  `prerender.mjs` lists every English text the Arabic page looked up and
  did not find. Names of programs, APIs and code stay in Latin script
  inside the Arabic. Layout is right to left through logical CSS
  properties (`margin-inline`, `inset-inline-start`); a new rule that
  uses `left`/`right` breaks the Arabic page, and code (`pre`, `code`)
  stays left to right in both.
- `prerender.mjs` writes four files, not one: `index.html` and
  `ar/index.html` (the markup), `sitemap.xml` (one URL per language, each
  naming the other, `lastmod` taken from the build date rather than
  written by hand, where it would be wrong the moment the page changed)
  and `llms.txt` (a plain-text brief of the whole site, generated from
  `content.ts` by `src/llms.ts`, in English). None of them is a second copy of
  the facts: all come from `content.ts`, `roadmap.ts` and
  `coverage.json`.
- Page counts come from Ali Web Services: a `defer` script in
  `web/index.html` carrying the site's public id (THIRD_PARTY "The
  website"). It is the only third-party request the page makes (the
  page uses the visitor's system fonts), it records nothing until it runs, and the page is
  prerendered, so a visitor who blocks it still reads everything. Query
  strings are dropped at the service's end, apart from the `utm_*`
  parameters; no identifiers of gala's own are sent.
- **CI** (`.github/workflows/website.yml`): a pull request touching
  `web/` builds and typechecks the site; a merge to main builds it and
  publishes it to GitHub Pages (`actions/deploy-pages`; the repository's
  Pages source is "GitHub Actions"); the nightly schedule does the same
  when a newer page bundle was published. The build asserts what a silent
  regression would cost: the domain files, real markup rather than an
  empty shell, the Arabic page present and right to left, the page's
  script carrying the roadmap's rows and not its text, the crawler files agreeing with each other, the
  analytics script still carrying its site id, and the browser page
  published whole (both languages' pages, the service worker in both
  scopes, the home pages' links, the sitemap entry, every file of the
  bundle its manifest's and from a commit's tree), then runs
  `check-try` on the result. Every job after `newer` (which runs only on
  the schedule) needs `always()` in its condition: GitHub skips a job
  when any job before it in the chain was skipped unless its condition
  names a status function, so without it a merge builds the site and
  never deploys it.

### API coverage

The website's coverage figures (`web/src/coverage.json`) come from
`tools/api_coverage.py`, which counts by `tools/import_survey.py`'s rules
(API set names mapped, forwards followed, a `.gstub` export is a stub
and does not count):

- **The whole of Windows**: the named exports of System32's 64-bit DLLs
  on build 26100, API set contract DLLs left out. The
  `windows-exports` workflow (`tools/windows_exports.py`, on CI's
  windows-2025 runner) writes them as an artifact: `version.txt`,
  `exports.tsv`, `dlls.tsv` (every DLL read and its count) and
  `errors.txt`. A DLL whose export table names nothing is listed there
  with llvm-readobj's "RVA 0x0 for export ordinal table" and is not a
  failure; the workflow fails when kernel32, user32 or ntdll give no
  exports. It runs on a push that changes it, or by hand
  (workflow_dispatch). The files are written with Unix line ends.
- **Each program**: the static and delay imports of its executables
  and of its own DLLs they lead to, from `target/prebuilt/<dir>`
  (`PROGRAMS`), and Office's from the Office survey's `imports/` dumps
  (an artifact of the `office-survey` workflow, kept 30 days: run it
  again when it has expired). A program that loads its engine with
  LoadLibrary names that DLL as a root (chrome.dll, .NET's host and
  runtime, jvm.dll, Office's WWLIB.DLL and PPCORE.DLL): no import table
  leads to it. The Visual C++ redistributable is the program's own and
  not counted.
- To refresh: build gala's x64 DLLs at the commit to record (`cargo
  build --release --target x86_64-pc-windows-msvc -p <every USER_DLLS
  package>`), download the two artifacts, then

  ```sh
  python3 -I tools/api_coverage.py target/x86_64-pc-windows-msvc/release \
      <windows-exports dir> target/prebuilt [<office-survey dir>] > web/src/coverage.json
  ```

  The JSON records the date and gala's commit, which the page shows.
- **What a program looks up at run time**: an import table names
  nothing a program finds with GetProcAddress, so the two figures above
  would miss every export it finds that way. kernel32's GetProcAddress
  records each lookup, found or not, as a ledger row
  (`<dll>!<export>(looked up by <module>)`, OBSERVABILITY
  "Missing-features ledger"), and `tools/lookup_survey.py` turns a run's
  rows into the answer `import_survey.py` gives for a PE file: which
  modules the program asked for exports in, which names it asked for,
  which were found, grouped by the module that asked. The input is a
  boot scenario's serial log:

  ```sh
  XTASK_TIMEOUT=300 cargo xtask boot-test '<scenario>$'
  python3 -I tools/lookup_survey.py target/debug/test-<scenario>.serial.log
  python3 -I tools/lookup_survey.py --names <log>   # the found names too
  ```

  Pass `ledger_except=register_frame` in the scenario's command line
  when the run is only for this: libgcc's
  `__register_frame`/`__deregister_frame` probe is a pair of rows per
  module loaded (90 of the 132 a Word startup leaves) and is no gap.
  Two things the report says about the log and not about gala: a name
  that was not found is `absent` or a `stub` by the gap row the loader
  left beside the lookup (`missing export`, `stub refused`), which is
  the difference between adding an export and writing its body; and gap
  rows with no lookup row of their own are listed apart -- a lookup made
  through ntdll's LdrGetProcedureAddress instead of GetProcAddress, or a
  log older than the lookup rows, neither of which records a caller.
- **A program whose first run is not this run.** A scenario that
  starts a program the guest has never run interactively gets that
  program's first-run experience, not its ordinary one: Office puts
  its privacy wizard up and then will not close while that dialog is
  open. Put the machine in the state the measurement wants with
  `regset.exe` in `run=` before the program (`<key> <name>
  dword:N|sz:text`, repeated), the way `office_word` marks Office's
  first run done, and read the values to set off a real Windows
  machine where that first run has happened rather than guessing
  them. Each value it sets leaves a line in the log.

- **When a dump's rows are named `?full` or `?user`**, the run had more
  distinct gaps than the ledger keeps: those two count, per kind, the
  records that found no room and the names it could not keep
  (OBSERVABILITY "Missing-features ledger"). In such a run the kinds
  that say why a program stopped -- `missing import`, `load failed`,
  `missing dll` -- are the rarest of all, so they are the ones lost.
  Keep the flood out for the run that asks the question rather than
  widening the table (`XTASK_CMDLINE` adds command-line words to a
  scenario without editing it):

  ```sh
  XTASK_CMDLINE="ledger_except=registry:,looked" cargo xtask boot-test 'office_word$'
  ```

  Each text is matched inside a row's name, and every dump says how
  many records each kept out (`?except`), the texts that kept out none
  included. A Word run that reported 40 nameless missing imports named
  the one that mattered this way:
  `OLEAUT32.dll!#419(imported by osfshared.dll)`.
- A run's lookups go into a program's measure with `--lookups
  <key>=<log>`, the key its `target/prebuilt` directory (`chromium`,
  `python`, ...) or `office`:

  ```sh
  python3 -I tools/api_coverage.py target/x86_64-pc-windows-msvc/release \
      <windows-exports dir> target/prebuilt <office-survey dir> \
      --lookups office=target/failed/office_word.log > web/src/coverage.json
  ```

  Every (dll, export) pair the import tables did not already hold counts
  as a `dynamic` import of that program, scored by the same rules, and
  the program's entry gains a `dynamic` block with how many there were
  and how many the run itself found nothing for. The program's own DLLs,
  lookups by ordinal and a module handle the loader could not name are
  left out; a key whose log holds no `looked up` row is an error, so a
  log from the wrong scenario cannot pass for a program with no dynamic
  imports. A program with no `--lookups` keeps the import-table measure
  alone and has no `dynamic` block, which is how the JSON says the run
  was not measured rather than measured as zero. One caveat: a DLL of
  the program's own that the import dumps do not hold -- Office's
  c2r64.dll, which is installed outside the Office tree and holds 28 of
  the names a Word startup looks up -- cannot be told from a system DLL
  here and counts as one gala lacks. `lookup_survey.py` names it, which
  is where to look before reading a `dynamic` block.
- COM methods are seen by none of these, and an export that exists may
  do only part of its job; the page says so.

### Being found

The site is one page, so discovery is a small, fixed set of files rather
than a sitemap tree:

- `web/public/robots.txt` allows everything, and names the search engines
  and the AI crawlers (GPTBot, OAI-SearchBot, ClaudeBot, PerplexityBot and
  the rest) one by one rather than leaving them to the wildcard. That is
  deliberate: the intent is recorded in the file, so a later default that
  blocks AI crawlers does not quietly apply here. It also carries the
  `Sitemap:` line, which is how Google finds `sitemap.xml` at all - the
  old "ping Google with your sitemap" endpoint was withdrawn in 2023.
- `web/public/<key>.txt`, a 32-hex-character file whose contents are its
  own name, is the IndexNow key. After a successful deploy the Website
  workflow submits the page to IndexNow, which reaches Bing, Yandex,
  Seznam and Naver at once. Google does not take part. A failed
  submission warns but does not fail the deploy, since the deploy itself
  already succeeded and the sitemap still gets the page indexed.
- `index.html` carries the canonical URL, the Open Graph and Twitter
  cards (pointing at a screenshot, so a shared link is not a blank box)
  and a JSON-LD `SoftwareSourceCode` block, which is what assistants and
  search engines read instead of inferring the project from prose.
- The apex record is **DNS-only** in Cloudflare ("The domain"), so
  Cloudflare's AI Crawl Control never sees this traffic and cannot block
  a crawler the site has just invited.
- Nothing above gets the site into Google or Bing's *console*: verifying
  ownership in Google Search Console and Bing Webmaster Tools is a
  sign-in, done by hand. Google Search Console's DNS method wants a TXT
  record on the apex, which goes in the same Cloudflare zone as the rest.

### The domain

`gala-os.com` is registered at GoDaddy and its DNS is served by
Cloudflare. What the zone holds, and why:

- The apex carries GitHub Pages' four `A` records
  (`185.199.108-111.153`) and four `AAAA` records
  (`2606:50c0:8000-8003::153`), and `www` is a `CNAME` to
  `bjorn-ali-goransson.github.io`. All of them are **DNS-only**, not
  proxied. Pages issues its own Let's Encrypt certificate for the domain
  and has to answer the request itself to do it; with Cloudflare proxying
  in front, Pages never sees the request. The zone's first state was the
  other way round - proxied records pointing at GoDaddy's parking
  addresses, which refuse TLS - and the domain answered with Cloudflare
  error 525.
- **Proxying is per record, not per zone.** `updates.gala-os.com`, the
  custom domain in front of the R2 release bucket, is created by
  Cloudflare and is proxied, as R2 custom domains must be. That has no
  bearing on the apex, which stays DNS-only. It is where the update feed
  is read from: `FEED_URL` in `release.yml` is the only place that URL is
  written. A custom domain takes a few minutes to leave *Initializing*;
  while it does, requests answer `403` rather than the `404` an empty
  bucket gives, which is the state settling and not a misconfiguration.
- `_domainconnect` and `_dmarc` are the registrar's and the mail setup's,
  and are left alone.

The repository's Pages custom domain is set to `gala-os.com`
(`gh api repos/OWNER/REPO/pages`). It is also what `web/public/CNAME`
says; the deploy applies that file, and the two must not disagree.
Enforce HTTPS is on, so the site answers only over TLS and `www` and
plain HTTP both redirect to `https://gala-os.com/`. It can only be turned
on once the certificate exists, which takes a few minutes after the
domain first resolves; asking earlier returns *The certificate does not
exist yet*.

### The two pipelines stay apart

The website and the system never start each other's runs, and the way that
is arranged is easy to break:

- `website.yml` is filtered to `paths: [web/**, ...]`, so a kernel change
  never republishes the site.
- `ci.yml`'s **push** trigger has `paths: ["**", "!web/**", ...]`, so a
  website-only merge starts no QEMU or Windows runner - and publishes no
  release either, since `release.yml` runs off CI's completion.
- `ci.yml`'s **pull_request** trigger is deliberately *not* path-filtered.
  The check the `main-run-ci` ruleset requires comes from ci.yml, and a
  workflow that a path filter skips never reports its checks: the pull
  request then waits forever for a status that cannot arrive. Instead
  ci.yml's first job, `changes`, compares the merge base against the
  head, and the heavy jobs carry
  `if: needs.changes.outputs.code == 'true'`, so on a website-only pull
  request they are skipped and nothing expensive runs. The last job,
  `ci-ok`, gathers every job's conclusion (`if: always()`) and accepts a
  skipped job only when `changes` succeeded and said `code=false`: GitHub
  counts a skipped required check as passed, so a required check that
  can be skipped (a failed `changes` skips everything after it) would
  let a pull request through with nothing run. `ci-ok` is the check to
  require, and a new ci.yml job goes in its `needs`.

- The website takes two things from the system. The published page
  bundles of "gala in your browser" and gala micro (above) it takes as
  files from the bucket, never by starting or waiting on a system run: images.yml
  publishes them and does nothing to the site; website.yml's schedule
  notices newer ones and rebuilds. A system change to the loader
  (`wasm/js/`) therefore reaches the site a night later, or at a manual
  run of the Website workflow. The page's check (`web/check-try.mjs`)
  imports `wasm/js/desktop-check.mjs`, the desktop checks `wasm-serve
  --check` runs, from the same checkout: website.yml's path filters
  name that file, so a change to it runs both pipelines (it is system
  code to ci.yml's `changes` job): the pull request that changes the
  checker also runs the website's build and check with it.

- The remote session page (`/connect/`) is the one part of `web/` the
  system tests: the remote_* scenarios build and drive it. Its files
  (`web/connect/**`, `web/connect-wasm/**`, `web/src/connect.ts`,
  `web/src/Connect.tsx`, `web/build-connect.mjs`) are named in ci.yml's
  push `paths` (as exclusions taken back: paths-ignore cannot) and in
  the `changes` job's pattern, so a change to them runs both pipelines;
  `user/remote_link/**`, which its WebAssembly is built from, is in
  website.yml's filter for the same reason.

Adding a required check, or moving the website out of `web/`, means
revisiting all three.

## Writing tests and adding functions

A change to `docs/ROADMAP.md` alone runs no pipeline either (the
owner): `ci.yml`'s push filter ignores it and its `changes` job counts it
with the website, so a roadmap-only pull request reports its checks as
skipped and a roadmap-only merge starts no runner and no release.

### Test programs

Test programs are freestanding Windows executables on `user/ntrt` (or
kernel32 through `raw-dylib`), run under gala and under Windows
(`user/bin/run-all.ps1`).

- **A completion port's test takes every packet it caused.** Each
  request on a handle tied to a port queues a packet, even one done at
  once, in an order the test doesn't choose; a loop that stops at the
  packet it wanted leaves the other for the next
  GetQueuedCompletionStatus, which then answers the wrong question only
  when the order changes (`serial_test`'s read and write).
- **System call numbers.** Long-stable x64 numbers are used directly
  (list in `kernel/src/nt/syscalls.rs`). Numbers that change between
  builds are gala's own choices, unverified: tests must call those
  services through ntdll exports (`find_ntdll()` + `find_export()` in
  ntrt), and `user/testntdll` provides stubs with gala's numbers
  (`syscall_stubs!`). On Windows the same test then uses the real ntdll.
  ntrt does so itself where it wraps such a service (`create_timer`,
  `set_timer`, `create_semaphore`, `query_semaphore` on x64, through
  `ntdll_export`; on x86 `nt_call` takes the 32-bit ntdll's export for
  the numbers that are gala's own), falling back to gala's number only
  when no ntdll is mapped (gala scenarios that ship none). A raw
  `mov eax, N` in a test is for long-stable numbers only.
- **A system call made by hand returns with the volatile registers
  changed.** gala's kernel, like Windows', leaves every volatile
  register the caller's to reload, which is what ntdll's stubs are
  called under: an `asm!` block that puts arguments in rdx, r8 and r9
  (x1-x3 on ARM64) must say so with `=> _` and `clobber_abi` ("win64",
  or "C" on ARM64), as ntrt's own inline call does
  (`user/ntrt/src/x64.rs`). Without it the compiler holds a value in
  one of those registers across the call and the next call is made with
  whatever the kernel left there. `ledger_test` reported 600 gaps under
  one name in a loop and the ledger named one of them: every later
  report passed a name as long as whatever rdx held by then, and 509 of
  them reached the ledger as `?user`, the name it has no room for --
  which is why its scenario expects the name of the *second* report and
  not only of the first.
- **A test's real waits fit run-all.ps1's 60 s a program**: what
  gala passes with clock control (`clock=control`, CLOCK_ADVANCE) is
  waited for on Windows, so independent waits are made at once, not
  one after another (`tcptimeout_test`'s three 21 s connect give-ups),
  and the test prints what it measured, since a program killed at the
  timeout leaves no line in the report. An address meant to go
  unanswered must be silent on each machine: on Windows TEST-NET-1
  (192.0.2.0/24, RFC 5737), not an address of QEMU's subnet, which a
  runner may route or hold; on QEMU's user network an address of its
  own subnet nobody holds, since QEMU answers every address off the
  subnet itself with a reset, `restrict=on` included.
- **A call that Windows does not survive is not made there.** Build 26100
  goes down, the whole machine, when `NtCreateLowBoxToken` is told of a
  capability and given no list; `appcontainer_test` asks that of gala
  alone. CI shows it as "The hosted runner lost communication with the
  server", and there is no log. To find such a call: a workflow on a
  scratch branch with each program a step of its own (the step that stays
  `in_progress` is the one), then the program cut short at several points,
  each on a runner of its own.
- **A test must hold on an ordinary user's machine too** (run-all.ps1
  runs as a non-admin user in session 1, with many CPUs, a battery, its
  own UI language): files and directories go in `%TEMP%` (GetTempPathW),
  not C:\ (a user may not create files there) or C:\gala, and an
  earlier run's leftovers are removed first; a path a test only *names*
  comes from a directory it knows is there too (its own image's, from
  GetModuleFileNameW, or `%TEMP%`) whenever the answer turns on that
  directory existing -- MsiInstallProductW answers ERROR_FILE_NOT_FOUND
  for a missing package in a directory that is there and
  ERROR_PATH_NOT_FOUND for one in a directory that is not, so
  `C:\gala\no-such.msi` passed on gala and on a machine this project
  had run on and failed on CI's stock runner (`msi_test`); values that depend on the
  machine (the processor count, devices, the system locale, the build,
  the volume's number) are read from another API, not typed in; per-user
  state another process may hold (the clipboard) is skipped, naming the
  holder, when it is held (a test that changes the clipboard also
  retries, for a moment, an OpenClipboard meant to succeed: clipboard
  history and remote-desktop agents open it after each change,
  `clipboard_test`); named sections and symbolic links go in the session's
  `\Sessions\<n>\BaseNamedObjects` (`\BaseNamedObjects` in session 0):
  creating them in the global one needs SeCreateGlobalPrivilege outside
  session 0, and DIRECTORY_ALL_ACCESS on it is not granted (ask
  TRAVERSE | CREATE_OBJECT); information buffers are aligned for their
  class (NtSetInformationThread checks alignment before length:
  STATUS_DATATYPE_MISALIGNMENT for a `[u8; 4]` at an odd address); and
  `cmd /c` with more than two quotes strips the first and the last, so
  such a line is wrapped in one more pair.
- **A test that needs what an ordinary user lacks** (the `galatest`
  account, an administrator, SYSTEM) checks for it with a real query
  (LookupAccountNameW's ERROR_NONE_MAPPED, TokenElevation, TokenUser,
  CheckTokenMembership) and without it prints one line `<test>: skipped
  (<reason>)` and exits 0; never a guess from an error alone. gala's
  scenario provides it (`as=system`, the account), so there the test runs
  whole. What only gala has (its Gala* services, gala.exe, `C:\gala`)
  runs only when `ntrt::on_gala()` (kernel32 tests ask GetProcAddress for
  ntdll's GalaConsoleCreate): on Windows gala's private service numbers
  have bit 12 set, reach win32k's table, and the first call faults
  (STATUS_FATAL_USER_CALLBACK_EXCEPTION), so a status check comes too late.
- **A test that writes the machine's state runs elevated.** The boot
  user's token is filtered (not elevated), and the system's files and
  keys have Windows' DACLs (SECURITY "Security descriptors on objects"):
  a file in `C:\Windows`, `C:\Program Files` or the root, a key under
  HKLM\SOFTWARE or HKLM\SYSTEM, any of HKLM\SAM, is refused to it
  (ERROR_ACCESS_DENIED, and a `security: pid P (x.exe) may not create
  ...` line naming the path and the token). Do as Windows has it: write
  per-user state (HKCU, the profile, `%TEMP%`, a folder at the root such
  as `C:\gala`), or run the program elevated: its manifest's
  `requireAdministrator`, a scenario's `as=admin` (the boot user's full
  token) or `as=system`; a test that stands in for a machine-wide
  installer runs `as=admin`, as the installer does on Windows
  (`pkgview_test` registers a package under HKLM and writes Program
  Files). A test that checks both halves reads
  TokenElevation and has a second scenario `as=admin`
  (`kernel32_misc_test` and `kernel32_misc_admin`, `acl_test` and
  `acl_admin`). Never widen a default DACL to make a test pass.
- **testntdll is gala's stand-in ntdll**, shipped only in scenarios that
  list it in `EXTRA_MODULES`: a small loader (LdrLoadDll and friends),
  the exception/APC dispatchers and the stubs. Adding an export there
  changes `user/bin/testntdll.dll`. Its startup loads kernel32 (and so
  kernelbase) into every process, as Windows' does, so a scenario that
  ships it ships kernel32 too without saying so (`extra_modules`), and
  every program there, ntrt's included, has both loaded and kernel32's
  DllMain run before its entry point: its unhandled exceptions reach
  kernel32's UnhandledExceptionFilter (ARCHITECTURE "The module
  graph").
- **Write each expected output line with one WriteFile call**: the
  program's output and the kernel's log share the serial port, and a
  kernel log line ("process ... exited") can land between the pieces of
  a line written in parts, so the expected substring is missing. In
  shell scripts, `echo` a captured value in one piece.
- **Bad-argument checks are those Windows survives**: a test calls an
  API with a NULL handle or NULL out-pointer only as Wine's conformance
  tests do (they run on Windows and note the calls that crash there);
  others may fault inside the system DLLs (Windows' service functions
  faulted in ntdll on NULL handles Wine never passes them, `svc_test`).
  A test of many sections prints `<name>: <section>` before each, so a
  crash on Windows names the section: run-all.ps1 keeps the last
  `<name>: ` line of a crashed program as well.
- **Ask for exactly the access Windows would grant**: kernel32's
  CreateFileW adds SYNCHRONIZE for synchronous handles (open overlapped
  to avoid it); an object's owner only gets READ_CONTROL and WRITE_DAC
  implicitly; deleting a key needs DELETE on it; FILE_GENERIC_WRITE
  includes SYNCHRONIZE and READ_CONTROL (a deny ACE with FW denies
  reading too). To find a denial: gala-um's `--trace` (or
  `events=syscall`) shows the call that returned 0xc0000022.
- **A process at Low integrity** (uipi_test, gala_cli_test) cannot
  signal or open the parent's named events (no write up to a Medium
  object's default label): pass inherited handles instead.
- **Asynchronous Windows APIs**: SuspendThread returns before a thread
  running on another CPU has stopped, on Windows as on gala; a test that
  needs it stopped calls GetThreadContext first.
- **Handle reuse**: a handle value freed by NtClose is handed out again
  at once (the lowest free slot), so "use after close" tests may hit a
  new object of another type (ws2_32 maps "not a socket" device requests
  to WSAENOTSOCK).
- **Terminating a thread**: let it reach its own code first; ended
  during its start-up it holds ntdll's loader lock, and the next
  LoadLibrary (or DLL notification) spins in NtYieldExecution for ever.
- **Timing checks measure the host as much as the guest**: under TCG a
  loaded host stops the VM's processors for milliseconds at a time while
  the guest's clocks go on, so "this took under 2 s" fails. Check what the
  guest did instead (smpsched_test counts its threads' ContextSwitches);
  keep elapsed-time bounds as generous give-ups only. A sleep that spans a
  kernel handover is bounded by the pause the kernel measured
  (GalaHandoverPause: 200-350 ms under TCG, seconds on a loaded host;
  ARCHITECTURE "Programs across a handover"), never by a guessed constant.
  To reproduce a timing failure, run QEMU on one host CPU:
  `XTASK_QEMU=<script>` with a script that runs `taskset -c 3
  ~/.cache/gala-qemu/<version>/bin/qemu-system-x86_64 "$@"`, plus busy
  loops pinned to that CPU (`taskset -c 3 sh -c 'while :; do :; done'`).
  The same holds for KUSER_SHARED_DATA's clocks (a snapshot written at
  clock interrupts, which come late under load: compare them with a
  counter read on each side of a fresh snapshot, as clockcal_test does)
  and for screen checks: a program must not end or move on after a
  guessed time while xtask looks; it waits for xtask's input
  (console_window's "q"), and a step whose input acts on output the
  program is still printing waits for that output (`ScreenStep::after`).
  A program that ends on xtask's input ends on the last thing xtask
  sends: a click counts on WM_LBUTTONUP, not on the press, or under KVM
  the program and QEMU are gone before xtask writes the release
  ("screen: Broken pipe"; presenter_test, gl_test and vk_test count the
  release). On the host side, timing xtask's own observations in a loop that does
  other work is the same mistake: xtask times `uptime_ms=` marks in a
  thread of its own.
- **Single-CPU tests that measure ticks** pin themselves
  (`sched::set_affinity`).
- **Cross-processor races**: a test program that makes the two sides
  meet often (threads pinned to processors 0 and 1, kept in step:
  `smpcow_test`, `smpsem_test`, `smprace_test`), repeated with
  `XTASK_REPEAT`. Cross-CPU memory tests need the victim thread pinned
  to another CPU and nothing else flushing meanwhile (let reaping settle
  first, as `smpmem_test` does), or the bug is masked.
- **Vector registers**: a test that looks at YMM registers must declare
  the xmm registers clobbered (Rust has no ymm operands without the avx
  target feature) and check only what Windows keeps across a system call
  (the upper halves, and ymm6-15 whole: xmm0-5 are volatile).
- **Hover without a screen**: under gala the cursor is at (0, 0) and
  GetCursorPos follows moves over the program's own windows only; tests
  that hover put their window under GetCursorPos's point, so the same
  check holds on Windows (comctl32_test).
- **Windows in another session**: a GUI test run with `as=system` is in
  session 0: on a machine with a screen its windows are kept with their
  pixels but nothing shows them and they get no input (`desktop: session
  0 is live (1280x800), shown by none (the console shows session 1)`), so
  screen checks need the boot user (session 1), or the program attaches a
  Test presenter to its session, reads the frame back and brings it input
  (GalaSession's SESSION_FRAME and SESSION_INPUT, `presenter_test`), or
  moves the console there (`gala attach <session>` as SYSTEM), or starts
  it through `consolerun.exe <program> [arguments]` (as `psexec -s -i`:
  SYSTEM's token moved to the console's session, `winsta0\default`;
  `office_install_gui`). On a BIOS boot without `presenter=` every
  session's desktop is bare (`desktop: session 0 keeps its windows
  (1280x800), shown by none (no screen and no presenter=)`): windows
  work, nothing can show them, no Test frame can be attached. On real Windows a child
  started in another session needs STARTUPINFO.lpDesktop
  `winsta0\default` and a token that may open it (SYSTEM's, moved with
  SetTokenInformation(TokenSessionId), as session_test does), or user32
  fails to initialize.
- **Window stations depend on the account**: a program run with
  `as=system` is on `Service-0x0-3e7$\Default` (not visible: OpenSSL
  calls that a service), the boot user's on `WinSta0\Default`; a child
  inherits its parent's unless STARTUPINFO.lpDesktop names one, and a
  name its session lacks ends it with 0xc0000142 (`winsta:` warning).
  Windows on any desktop but the session's `WinSta0\Default` are never
  on the screen, a service's among them. On Windows such a test runs as SYSTEM
  through `psexec -s` (winsta_test's `service` argument).
- **Window station and desktop handles block a kernel handover**: once a
  program asked user32 for its window station or thread desktop it
  holds handles a handover refuses ("a window station or desktop
  handle"); handover tests keep away from those calls.
- **A resource** (a manifest: `manifest_test`): the test's build.rs
  writes a .res file (the documented compiled resource format) and
  passes it to the linker; lld-link converts it itself (its
  /MANIFEST:EMBED would need Microsoft's mt.exe). A WOW64 twin built
  from the same source names the same script (`build =
  "../<feature>_test/build.rs"` in its Cargo.toml: `wow64_msxml_test`'s
  RT_HTML schema, read through a `res:` URL).

### Adding a function to gala's ntdll or kernel32

1. A test program that imports it (`raw-dylib` against `kernel32` or
   `ntdll`, as `kernel32_test` does), with the results real Windows
   gives, last-error codes included. Its scenario lists the DLLs in
   `EXTRA_MODULES` (`ntdll.dll` and `kernel32.dll` to
   `Windows/System32`).
2. In `user/kernel32/src/lib.rs`: `#[unsafe(no_mangle)] pub extern
   "system" fn Name(...)` with the documented signature. Call ntdll's
   exports (add them to the `raw-dylib` block); set the last error
   through `fail(status, value)` / `fail_with(error, value)`; report
   unsupported cases with `unsupported(b"kernel32.dll!Name(case)",
   detail)`.
3. A new system call goes into testntdll's `syscall_stubs!` and the
   kernel's table, with a stable x64 number or gala's own.
4. A new NTSTATUS the kernel returns needs a row in testntdll's
   `STATUS_TO_ERROR` (unmapped ones give 317 and are reported).
5. Run the program you are bringing up and read the `ledger:` lines:
   they list every missing import by name.
6. Which DLL: what Windows' kernel32 exports goes in kernel32; what only
   kernelbase has (its documentation says "DLL: Kernelbase.dll", Wine's
   kernel32.spec lacks it, or GetProcAddress on Windows says so: add it
   to `export_split.rs`) goes in `user/kernelbase/src/` (`lib.rs`,
   `path.rs`), named in its build.rs's `OWN`. A name
   Windows' kernelbase has that Wine's spec lacks goes in
   `tools/kernelbase_exports.py`'s MEASURED. Programs reach either through the core
   API sets: kernelbase forwards every name of Windows' list
   (`user/kernelbase/exports.txt`) to the DLL that has it, so a new
   kernel32 function is reachable through its set with nothing more.
   kernelbase ships wherever kernel32 does (kernel32 imports it, and
   xtask's `extra_modules` follows the import tables): scenarios need not
   list it. `exports.txt` is regenerated with
   `python3 -I tools/kernelbase_exports.py <dir of Wine's .spec files>
   <commit>` (record the commit in THIRD_PARTY.md).
7. A function written in assembly (`global_asm!`, not a `#[no_mangle]`
   Rust item) is exported only by being listed in
   `user/testntdll/build.rs` -- one `/EXPORT:<name>` per architecture.
   Moving an existing function into assembly and forgetting the list
   leaves it in the DLL with no export: the kernel resolves these by
   name, finds nothing and stops using it with no error anywhere
   (KiUserApcDispatcher: APC delivery would have stopped altogether).
   Check with `llvm-readobj --coff-exports target/.../testntdll.dll`.
   The same goes the other way: a function the kernel resumes a thread
   at needs unwind data, which a `naked` Rust function never gets, so it
   belongs in assembly in `seh.rs` / `seh_arm64.rs` with its directives
   (`llvm-readobj --unwind` shows whether it has a `.pdata` entry).
8. kernel32's Unicode normalization tables (FoldStringW) are generated,
   not edited: `python3 -I tools/nls_tables.py >
   user/kernel32/src/nls/tables.rs`. The Unicode version is that of the
   host's Python (written into the file's header); a new one goes into
   THIRD_PARTY.md's row.

### Programs that import functions gala lacks

- A missing export stops the load (as on Windows), so add it to the
  DLL's `src/unimplemented.rs` (`gala_stubs::unimplemented_exports!`)
  to get the program running. The stub logs at once (`[warn ]
  <program>: <dll>!<function> not implemented, ending the process
  (detail <the number the record carried>)`; a gap that is reported and
  lived with logs the same line without the "ending the process"),
  records `dll!function` in the ledger ("stub") and ends the process with
  STATUS_NOT_IMPLEMENTED when called. Implementing one means removing it
  from that list.
- GetProcAddress returns NULL for stubs, so a test that checks a
  function is *exported* imports it statically (a call in a branch never
  taken). The refusal leaves a `stub refused` row, which is the one to
  look for when a program asked for a name gala does export: a `missing
  export` row would mean the DLL has not got it at all.
- A static import Windows lacks keeps the whole test from loading
  there (exit 0xc0000139, STATUS_ENTRYPOINT_NOT_FOUND, in the windows
  job): import statically only what a real program imports (the Office
  survey's import lists) or a test already passing on Windows
  (`user/windows/ci-passing.txt`) imports; look up the rest with
  GetProcAddress and print an `info` line until a run on Windows
  answers, then check that answer (`office_api_test`'s
  RtlFindNextForwardRunSet: Wine has it, Windows' ntdll does not, so
  gala's does not export it either and the test checks it is absent).
  Wine's export lists are no evidence of Windows'. Comparing a test's import table
  (`x86_64-w64-mingw32-objdump -p`) with those of the passing tests
  names the candidates.
- An export forwarder (`/EXPORT:f=kernel32.f`) to a stub fails to bind
  as a "missing export": implement the function where it is forwarded
  from instead (normaliz's IdnToUnicode).
- List a program's missing imports by comparing its import tables
  (`llvm-readobj --coff-imports`, or `x86_64-w64-mingw32-objdump -p
  app.exe | grep "DLL Name"` for a first survey) with the
  `--coff-exports` of `user/bin/test*.dll`, ordinals included (an
  export with RVA 0 is an empty ordinal slot, not an export). For a
  program with many DLLs, walk the whole import closure (imports and
  delay imports of every DLL it loads, following export forwarders such
  as the api-ms-win-* sets) before booting, and fix the gaps in batches.
  DLLs loaded at run time (LoadLibrary: the JDK's launcher loads msvcp140
  and jvm.dll) are not in the closure: boot and read the ledger
  (`"what":"missing dll"`, `missing export`).
- A DLL whose exports carry standard ordinals (ws2_32's Winsock 1.1
  numbering in `user/ws2_32/build.rs`) leaves an empty slot for every
  ordinal between two it assigns; a program importing one fails to load
  (`dll!#N missing export`, LoadLibrary error 182). Give every ordinal
  in the assigned range its function (ws2_32 #53, #54:
  getprotobyname/getprotobynumber, which Python's _socket.pyd needs).
- A DLL Windows names other than `.dll` (`winspool.drv`): its
  USER_DLLS entry's `file` is that name; cargo builds `<package>.dll`
  and xtask's `built_dll` ships it under the right name.
- Exports by ordinal (ws2_32's) come from a build.rs printing
  `/EXPORT:name,@n`; lld warns that rustc's .def names them too and
  keeps the ordinal one (the warning cannot be silenced).
- A program importing advapi32 needs `bcryptprimitives.dll` in its
  scenario's modules too (advapi32 imports it), or it ends with
  0xc0000135 (the ledger names the missing DLL).
- Registry keys a program needs: boot it and read the ledger's
  `"what":"absent key"` lines (`registry:MACHINE/...`, or
  `registry:USER/...` for a user key, whose SID is not in the row; a
  name too long for a row keeps its hive and its end,
  `registry:USER/.../Store/Tenants/Default`). Keys a clean Windows has
  go in `kernel/src/nt/registry.seed` with Windows' values; keys a clean
  Windows lacks too (policies, other products) stay absent.

### Gap reports (ROADMAP GR)

A gap a run hits is kept on the machine as a report
(`C:\gala\reports\<id>.json`), redacted when it is written;
OBSERVABILITY "Gap reports" has the log lines, ARCHITECTURE "What a gap
report must not carry" the rules. In a boot scenario:

- `gala gaps`, `gala gaps show <id> [--json]` and `gala gaps rm
  <id>|--all` read them from a guest program; the scenario needs
  `ntdll.dll` and `kernel32.dll` in EXTRA_MODULES to start `gala.exe`.
- `gap report:` lines in the serial log say which reports a boot wrote
  and what redaction took out of each; `no_gap_reports` turns the
  whole thing off when a scenario's point is the file system.
- `cargo xtask boot-test gaps_test` is the test: the program runs
  twice in one boot (`args=make,check`), planting one gap for each
  kind of machine-local datum the redaction list names and then
  reading the report back to assert every planted value is gone and
  the row that carried it is still useful. **Every value in it is
  invented** -- a fixture must never carry a real datum of the machine
  it was written on.

Two rules when you touch either side:

- A value this machine learns about itself (a machine GUID, a volume
  GUID, an adapter name, a real computer name) must be added to
  `redact::Machine::here()` in the same commit that makes gala able to
  read it. By-shape redaction will not catch it: a GUID gala keeps is
  shaped exactly like a CLSID that must survive.
- A new ledger row whose `detail` is a user-mode address must be named
  in `gapreport::ADDRESS_DETAILS`, until `ledger::record` carries the
  detail's kind (the stopgap tracked in ROADMAP GR).

### Tests in C, C++ and C#

- **DLL tests in C** (`user/<dll>_test/main.c`, mingw; oleaut32_test,
  shlwapi_test, ole32_test, shell32_test, comdlg32_test, dbghelp_test,
  msvcrt_test; the 32-bit wow64_crt_test, "32-bit test programs"):
  `build.sh` rebuilds the checked-in `user/bin/<name>.exe` (not
  export-tests: run it after editing main.c and commit the binary; CI's
  `binaries` job reruns it, "Checked-in binaries").
  `user/msvcrt_test` builds against msvcrt's own stdio, and its main.c
  must also build with TinyCC's headers (the `tcc_self` scenario).
  Pitfall (mingw-w64 x64, GCC 13 and its master alike): a function that
  calls `setjmp` must not save an XMM register, that is keep a
  floating-point value across a call. mingw's `setjmp` is `_setjmp(buf,
  __builtin_frame_address(0))`, which makes GCC set the frame pointer
  right after `push rbp`, and GCC then gives `.seh_savexmm` offsets
  from the final rsp, where Microsoft defines them from the frame
  register less its offset ("x64 exception handling", "Unwind operation
  code"). Windows' longjmp unwinds to that frame with RtlUnwindEx, so the
  unwinder reads the register from above the frame (for main, past the
  stack's top unless something else is mapped there: the read faults,
  and the dispatcher faults again on every walk through main until the
  stack runs out, msvcrt_test's crash in most windows jobs); gala's longjmp does not
  unwind, so only real Windows shows it. Check a new one with
  `llvm-readobj --unwind` (no `SAVE_XMM128` in a function whose
  `FrameRegister` is set by `SET_FPREG` before its pushes) or keep the
  setjmp in a small function of its own, as msvcrt_test's `jump_checks`.
- **C++ exception tests**: `user/cxx_eh_test` is C++ built with clang
  for x86_64-pc-windows-msvc and lld-link (`build.sh`, import libraries
  from .def files with llvm-dlltool), no CRT, against Microsoft's
  vcruntime140 (the JDK's, app-local); the binary is checked in and the
  build is reproducible. `throw.cpp` is `cxx_throw.exe` (a throw nothing
  catches: scenario `cxx_throw` checks the crash report's decoding of it;
  run-all.ps1 expects its 0xe06d7363). The checked-in binaries are
  Ubuntu 26.04's clang 21 build. Pitfall: Ubuntu 24.04's clang 18.1.3
  does not finish main.cpp at -O1 with -fasync-exceptions (it loops);
  `build.sh throw` builds cxx_throw.exe alone.
- **Managed (.NET) tests** are C# in `user/<name>/` built by its
  `build.sh` with Mono's `mcs` (apt package `mono-mcs`) into `user/bin`
  (reproducible: the script pins the MVID and timestamp); CI's
  `binaries` job rebuilds them as it does every `build.sh` output
  ("Checked-in binaries"). FlaUI tests: "FlaUI".

### ARM64 test programs (the aarch64 kernel)

The aarch64 kernel's scenarios (`AARCH64_SCENARIOS`) run ARM64 builds:
the same program sources, built for `aarch64-pc-windows-msvc` on ntrt.
ntrt's 64-bit runtime (`user/ntrt/src/nt64.rs`: the services' wrappers,
the 64-bit PEB) is x64's and ARM64's alike; what differs is each one's
own file (`x64.rs`, `arm64.rs`): the stub's shape (ARM64's is Windows
ARM64's ntdll's, `svc #N; ret`, the pinned build's numbers as x64's),
the TEB's register (x18), CONTEXT, the memory intrinsics. A new service
goes in nt64.rs's `stubs!` list once, for both. gala's ntdll
(`testntdll`) is built for ARM64 too: a scenario that ships it starts
its program through LdrInitializeThunk (`arm_startup_test`).

- An x64 scenario runs on the aarch64 kernel too by naming it in
  `ARM64_TWINS`: `scenarios()` adds its twin `arm_<name>` with the same
  command line, expected lines and files (`extra_modules` maps the twin
  to its x64 scenario), the program's ARM64 build in place of the x64
  one (`arm64_programs`: the twins' `run=` programs and the test programs
  they ship as files, `user/bin/<program>.exe`, plus
  `USER_PROGRAMS_ARM64`). An image refuses another x64 executable from
  user/bin (xtask's error says so): an ARM64 machine cannot run it. A
  fact of the machine in an expected line, its earlier boots' included,
  is translated for the twin (`TWIN_MACHINE_FACTS`, `twin_line`: the
  extended state, `BOOTX64.EFI` as `BOOTAA64.EFI`), and a disk xtask lays
  out as a file is told the machine's architecture (`file_disk`).
- An x64 scenario runs as x64 code on the aarch64 kernel (the JIT and
  the interpreter, ARCHITECTURE "x64 programs on ARM64") by naming it in
  `ARM64_X64_TWINS`: its twin `arm_x64_<name>` has the same command
  line, expected lines and files, the aarch64 kernel, the program's x64
  build as it is (`x64_twin_programs`: its `run=` programs, and the
  children it starts by name, `X64_TWIN_CHILDREN`, which an x86-64
  image carries anyway), and gala's x64 DLLs bound for
  `Windows/System32` moved to `Windows/SysX8664`
  (`X64_ON_ARM64_SYSTEM_DIR`, `extra_modules`), which the x64 process
  sees as System32 (the kernel's x64 view of System32, `nt::sysview`):
  a test expects System32's paths, as on Windows on ARM, and
  `events=file`'s `x64 view` events show each open the view served.
  Only DLLs go to SysX8664; whatever else a scenario ships for System32
  stays there, and the x64 process finds it through the view's
  fall-through. It also expects the
  process's `x64emu: <program> (pid ` and `x64jit: <program> (pid `
  lines (the instruction rate in M/s, and what ran translated). A
  second twin, `arm_x64_interp_<name>`, runs it with `x64jit=off`
  (the interpreter alone, expecting only the `x64emu:` line), except
  for one in `ARM64_X64_JIT_ONLY` (the interpreter alone is past its
  time: fpu_test, win32_misc_test), and one named in `ARM64_X64_DIFF_TWINS` a third, `arm_x64_diff_<name>`. `plan_vms` never batches such an image
  with another kind (`machine_of`). A ratchet: a scenario is added as it
  passes, and one left out for a reason says so beside the list.
- A WOW64 scenario runs its 32-bit program on the aarch64 kernel (the
  JIT's 32-bit front end and the interpreter's 32-bit mode, ARCHITECTURE
  "x86 programs on ARM64") by naming it in `ARM64_WOW64_TWINS`: its
  twin `arm_<name>` (the scenario names already start with `wow64_`) is
  an x64 twin's image (`x64_twin_base`): the x86 program as it is,
  wow64.dll moved to `Windows/SysX8664` as every System32 DLL, the
  32-bit DLLs in `Windows/SysWOW64` where the scenario puts them, and
  the `x64emu:` and `x64jit:` lines expected besides the scenario's
  own. One also named in `ARM64_WOW64_DIFF_TWINS` runs again as
  `arm_wow64_diff_<name>` with `x64jit=diff`, expecting no divergence;
  a diff run is several times slower, so a scenario near the budget
  translated is past it there (the reasons beside the list). The start
  line of each x64 or WOW64 process says what runs its code, which the
  twins expect (`JIT_RUNS`: `translated by the JIT`, `in the
  interpreter` for `arm_x64_interp_*`, `translated by the JIT, compared
  with the interpreter` for the diff twins). A WOW64 twin of a MANUAL
  scenario goes in `ARM64_WOW64_MANUAL_TWINS` (`arm_office_install`):
  run by exact name only, as its scenario is.
- The per-name lists (NET_SCENARIOS, HOST_PAGE_SCENARIOS, SSH_PORT_22,
  SLOW_SCENARIOS' run-time budget, `onecpu_*`'s single CPU) look a twin
  up by its x64 scenario (`twin_base`); MANUAL, NET_SCENARIOS,
  DISK_SCENARIOS and the Office time limit look up an x64 or WOW64 twin
  too (`scenario_base`); a new list keyed by scenario name does the
  same. A twin left out of one gets the default on the
  slower machine, where its x64 scenario needed the exception.
- A test's expectations stay real Windows': where ARM64 Windows answers
  differently (the native machine 0xaa64, PROCESSOR_ARCHITECTURE_ARM64,
  CONTEXT's offsets), the test picks by `cfg!(target_arch)`. What gala
  cannot do on ARM64 natively (x86 code: WOW64, straddle_test's x86 instructions)
  is x64's part of the test, or the scenario is left out of ARM64_TWINS
  with the reason beside the list.
- `build_arm64_programs` builds USER_DLLS (but NOT_ARM64_DLLS) and
  then `arm64_programs()`, so every caller gets the DLLs before the
  programs that embed them -- `export-tests` builds the ARM64 programs
  without the aarch64 kernel, and on a tree that had no ARM64 DLLs yet
  it failed outright. The aarch64 kernel's images carry those builds in
  place of the x64 ones. A program that embeds a DLL embeds its own
  machine's (`image_test`: `target/<target>/release/testdll.dll`, which
  the rule below forbids and ROADMAP's stopgaps carry).
- `export-tests` copies them to `user/bin/arm64/` (CI checks they match
  their sources, as user/bin's); `run-all.ps1` runs only the x64
  programs beside it, an ARM64 Windows runs these.
- A scenario of the aarch64 kernel's own (no x64 scenario: `arm_boot`,
  `arm_watchdog`, ...) is an entry in AARCH64_SCENARIOS.

### 32-bit test programs (WOW64)

32-bit (x86) programs test WOW64 (ARCHITECTURE "Plan: WOW64"): no_std
Rust built for `i686-pc-windows-msvc` (in `rust-toolchain.toml`; linked
as the x64 ones, `.cargo/config.toml`) on ntrt's x86 runtime
(`user/ntrt/src/x86.rs`: the 32-bit stubs, TEB32/PEB32 access, print,
exit, memory, a few NT services; any service through its generic stub
`ntrt::syscall(nr::NT_..., &[args])` with the x64 numbers in `nr`). On
Windows they run from user/bin through Windows' own WOW64 (gala's own
numbers, 0x7f.., fail there).

- List the program in `USER_PROGRAMS_X86` (not USER_PROGRAMS: xtask
  builds that list for the i686 target) and add `-p <name>` to CI's
  i686 clippy line (`cargo clippy --release --target
  i686-pc-windows-msvc -p ntrt -p ...`); it cannot build for x64.
- Its scenario ships gala's wow64.dll: `("<scenario>", "wow64.dll",
  "Windows/System32")` in EXTRA_MODULES (any scenario whose program
  starts a 32-bit child too). Without it the process is refused (`wow64:
  ... there is no ...wow64.dll`).
- gala-um cannot run 32-bit code: such scenarios go in NOT_IN_UM.
- A 32-bit program may import from gala's 32-bit ntdll and from 32-bit
  DLLs of its own (`wow64_import_test`): its scenario then ships
  `("<scenario>", "x86/ntdll.dll", "Windows/SysWOW64")` too (the `x86/`
  prefix names a USER_DLLS_X86 DLL: built for i686, under `boot/x86`
  on the ISO). Without it the kernel refuses a program with imports
  (`wow64: <name> imports DLLs, and there is no ...`); with it, every
  32-bit program starts through it (its exceptions and APCs need it).
  The 32-bit kernel32 comes with it (`extra_modules`: its startup
  loads kernel32 into every process, as the 64-bit one does), and
  kernelbase with that. Check imports with
  `llvm-readobj --coff-imports`.
- Imports on x86 are `#[link(name = "...", kind = "raw-dylib",
  import_name_type = "undecorated")]` (without it a stdcall import is
  named `_Name@N`, which no DLL exports; that holds for a dependency's
  imports too, e.g. `vendor/getrandom`'s ProcessPrng: check a new
  32-bit DLL with `llvm-readobj --coff-imports` for `@`). Keep data imports (`static`)
  in an `extern "C"` block: one in an `extern "system"` raw-dylib block
  crashes rustc 1.97 ("Ty::fn_sig() called on non-fn type"). The
  memory routines the compiler calls (`memcpy`) do not come from a
  raw-dylib import: take ntrt's x86 runtime as a dependency (`use ntrt as
  _;`) even when the program calls only kernel32 (a 32-bit DLL too: the
  32-bit kernel32 takes `memcpy`, MSVC's 64-bit division helpers,
  `__chkstk` and `strlen` from it; its no_mangle ones become extra
  exports).
- wow64.dll's query conversions: a class whose result has a variable
  size (a name, a list) takes any buffer that holds the converted
  result (and STATUS_BUFFER_TOO_SMALL with the length otherwise), not
  `reply`'s exact length, which fits only fixed-size structures
  (ThreadNameInformation's exact-length check made every 32-bit
  GetThreadDescription fail).
- A cdecl (`extern "C"`) import on x86 with `import_name_type =
  "undecorated"` loses one leading underscore (rustc takes it for the C
  decoration: `__acrt_iob_func` is imported as `_acrt_iob_func`): give
  such names one more with `link_name` (`ucrt_test`'s `ucrt_imports!`
  macro adds `_` to every name; `malloc` stays `malloc`). stdcall
  imports are not affected.
- A 32-bit program whose name contains "setup" (or "install", "update")
  and that has no manifest is taken for an installer by Windows' UAC
  installer detection: CreateProcess refuses it without elevation
  (ERROR_ELEVATION_REQUIRED; 64-bit images are exempt). Give it an
  embedded `asInvoker` manifest from a `build.rs`
  (`cargo:rustc-link-arg-bins=/MANIFEST:EMBED` and
  `/MANIFESTUAC:level='asInvoker' uiAccess='false'`, as
  `user/wow64_setupcab_test` does), or another name.
- One source for an x64 and an x86 test program: the x86 package's
  `[[bin]] path` points at the other's `main.rs` (`wow64_ucrt_test`
  builds `user/ucrt_test/src/main.rs`); one source for two DLLs: the
  second package's `[lib] path` and `build` point at the first's
  (`user/ucrtbase` is msvcrt's source with `cfg(ucrt)`).
- `raw-dylib` blocks of a crate built for both: `import_name_type` is
  an error on x64, so they carry `#[cfg_attr(target_arch = "x86",
  link(name = "...", kind = "raw-dylib", import_name_type =
  "undecorated"))]` and `#[cfg_attr(not(target_arch = "x86"), link(name
  = "...", kind = "raw-dylib"))]` (kernel32, gala_stubs).
- A structure with pointer-sized fields (handles, SIZE_Ts, pointers)
  is a `repr(C)` struct with `usize` fields, its offsets `offset_of!`,
  never byte offsets of the x64 layout; a query of an information class
  with such fields passes the struct's size (wow64.dll answers only the
  x86 length). TEB and PEB fields: the arch module's named offsets
  (`teb_read(TEB_LAST_ERROR)`), never `gs:[0x68]`. The same holds for
  a caller's argument slots and tables of pointers: a `va_list` or a
  table entry is `usize`, never `u64` or a `/ 8`. kernel32's
  SleepConditionVariableCS read RecursionCount at x64's offset 12, which
  is OwningThread on x86 (the thread id taken for a depth broke the
  section's mutual exclusion), user32's wvsprintfW read 8-byte slots and
  msvcrt's __dllonexit counted entries of 8 bytes, until
  `wow64_layout_test`; such code needs a WOW64 test, since its x64 one
  cannot see it.
- A 32-bit C program: `user/wow64_c_test` (main.c, `build.sh`: clang
  for i686-pc-windows-msvc, an import library from a .def file with the
  stdcall names `Name@N` and `llvm-dlltool -m i386 --kill-at`, lld-link
  without a CRT); the binary is checked in (`user/bin/wow64_c_test.exe`,
  shipped from there by its scenario); rerun `build.sh` after editing
  main.c.
- A 32-bit C program on msvcrt: `user/wow64_crt_test` (main.c,
  `build.sh`: mingw-w64's i686 GCC, apt package
  `gcc-mingw-w64-i686-win32`, with mingw's own startup code and
  `-D__USE_MINGW_ANSI_STDIO=0` for msvcrt's stdio); its scenario ships
  `x86/msvcrt.dll` to SysWOW64 too. mingw's i686 headers define
  `_USE_32BIT_TIME_T` (time_t is 32 bits and `time()` imports msvcrt's
  `time`), make `setjmp` `_setjmp3(buf, NULL)`, reach stdin/stdout,
  MB_CUR_MAX and the environment through msvcrt's accessor functions
  (`__p__iob`, `__p___mb_cur_max`, `__p___initenv`, beside `__p__fmode`
  and `__p__commode`) where its x64 headers take the data exports
  (`_iob` is still exported for a program built against an older
  runtime), and link mingw's own `_fpreset`
  (fninit: the x87 at 64-bit precision, `_controlfp(0, 0)` 0x8001f, not
  msvcrt's 0x9001f): a test of msvcrt's `_fpreset` calls it through
  GetProcAddress.
- One C source for an x64 test and its x86 twin: `build.sh` compiles
  main.c with both mingw compilers, the twin with
  `-DNAME='"wow64_<name>"'` for its output lines (`user/wininet_test`:
  `wininet_test.exe` and `wow64_wininet_test.exe`); both binaries are
  checked in, and the twin's scenario ships the 32-bit DLLs it loads
  (for one on the network, Schannel's chain: ws2_32, secur32, schannel,
  crypt32, ncrypt, bcrypt, advapi32, bcryptprimitives).
- A 32-bit DLL (USER_DLLS_X86, exported as `test<name>32.dll` or its
  own `<name>32.dll`): its exports keep their undecorated names
  (`#[unsafe(no_mangle)] extern "system"`, naked functions too); symbols
  of `global_asm!` need `/EXPORT:` in its build.rs. testntdll is one
  crate for both ntdlls: what differs by architecture goes in its
  `x64.rs` and `x86.rs` (offsets, stubs, assembly), x86 SEH in
  `seh_x86.rs`; add `-p <name>` to CI's i686 clippy line.
- crypt32's caller structures with pointers live in
  `user/crypt32/src/layout.rs`: read a cbSize-versioned one's field with
  `get!` after `has!(size, Type, field)`, never against a byte count of
  one width (CERT_CHAIN_PARA's "32" is 16 on x86). Its `check!` lines
  hold each type to wincrypt.h's size and offsets for both targets: take
  the values from the header, not by hand (a C file of `int size_X =
  sizeof(X);` compiled with `clang -target i686-w64-mingw32 -S` and
  `x86_64-w64-mingw32` prints them in the assembly; COFF objects carry no
  symbol sizes for `llvm-nm -S`). A 32-bit DLL's exports' argument sizes
  can be checked against mingw's i686 import library: its `_Name@N`
  decorations (`llvm-nm /usr/i686-w64-mingw32/lib/lib<dll>.a`) give
  each stdcall function's bytes, which the Rust declaration must pop.
- advapi32's structures with pointer-sized fields live in
  `user/advapi32/src/layout.rs` (SID_AND_ATTRIBUTES, TOKEN_GROUPS'
  array offset `GROUPS_AT`, the absolute SECURITY_DESCRIPTOR and
  `layout::part`, SECURITY_ATTRIBUTES, TRUSTEE_W, EXPLICIT_ACCESS_W),
  with compile-time size checks for both targets: read and build them
  through it, never at x64 byte offsets.
- A 32-bit program reads HKLM\SOFTWARE through the registry's 32-bit
  view (`nt/regview.rs`): a key the seed puts under `SOFTWARE` that
  32-bit programs need (and that is not a shared key) needs its copy
  under `SOFTWARE\WOW6432Node` in `registry.seed` too, with the 32-bit
  values Windows has there.
- A service a 32-bit program calls needs its conversion in wow64.dll
  (`user/wow64`: a row of argument kinds in `generic::TABLE`, or an
  information-class case in `info.rs`); one without fails with
  STATUS_NOT_IMPLEMENTED and names itself in the ledger
  (`wow64.dll!service 0x...`). A class whose x86 layout differs must be
  converted, never passed through: check it against the x86 headers
  (pointer-sized fields, handles, SIZE_Ts, alignment).
- A DLL's declaration of a system call has the argument types of the
  stub in `user/testntdll/src/lib.rs` (a handle is `usize` there, a u64
  only a u64): the 32-bit stub pops what its declaration names, so a
  different size corrupts the caller's stack (locals read wrong values
  after the call, nowhere near it), and wow64.dll's row has one entry per
  4-byte word of it. `cargo xtask stub-audit` names any mismatch.
- Making a gala DLL 32-bit too: its raw-dylib blocks get the paired
  `cfg_attr`s (above); its runtime block (memcpy, `__chkstk`,
  `__CxxFrameHandler3` from ntdll) and `_fltused` become
  `#[cfg(target_arch = "x86_64")]`, with `#[cfg(target_arch = "x86")] use
  ntrt as _;` and ntrt as an x86-only dependency in its Cargo.toml (the
  runtime functions it calls itself declared in an x86 `extern "C"`
  block); a structure it reads at byte offsets becomes a `repr(C)` type
  with pointer-sized fields (comctl32's `layout.rs`), TEB reads and
  writes go through `fs:` and the x86 offsets (grep the crate for `gs:[`:
  ws2_32's `gs:[0x68]` LastErrorValue wrote outside the 32-bit TEB); add it to `USER_DLLS_X86` and
  to CI's i686 clippy line. Find byte-offset code with a grep for
  `.add(8).cast` / `.add(16).cast` / `[u8; N]` buffers: a structure with
  a pointer has other offsets and another size on x86 (WNDCLASSW 40 bytes,
  not 72; WSADATA's fields in another order). A COM class a 32-bit DLL
  serves needs its registration under `SOFTWARE\Classes\WOW6432Node` in
  `registry.seed`.
- An AFD request structure (ws2_32 to the kernel) is laid out by
  `kernel/afd_abi`'s `Layout` on both sides, never at byte offsets of
  one width: a new field or IOCTL goes there, with its x64 and x86
  offsets in its host tests (`cargo test -p afd_abi`).
- A 32-bit C GUI program: `user/wow64_gui_test` (mingw's i686 GCC with
  `-municode`, `-luser32 -lgdi32`); its scenario ships `x86/user32.dll`,
  `x86/gdi32.dll` (and kernel32, msvcrt, ntdll) to SysWOW64. gala's own
  window messages carry 32-bit WPARAM/LPARAM values (pack with 16-bit
  halves, never `<< 32`).
- wow64.dll touches a caller's memory only through `mem` (fault-safe):
  a plain dereference of a 32-bit pointer would crash the process
  instead of failing the call with STATUS_ACCESS_VIOLATION.
- A FUTEX_WAIT loop in a test reads the word once and passes that value
  (`for (int v; (v = word) != 0;) futex(&word, FUTEX_WAIT, v)`): reading
  it again for the argument can pass the value a wake already set, and
  the wait then sleeps with no wake to come (lx_epoll's join hung so).
- A recursive test function meant to use stack must keep its frame live
  across the call (`core::hint::black_box(&mut frame)` after it), or
  LLVM turns the recursion into a loop.

### Derived test data

Test data built from exported binaries is remade with them: `cargo xtask
export-tests` runs `user/pk_install_test/make_source.py` after exporting,
because that package source zips `user/bin/hello.exe` (a change to ntrt
changes every ntrt-based exe). New derived data goes in the same place.

### ACPI test tables (kernel/aml)

The AML interpreter's host tests (`cargo test -p aml`) load tables
compiled from gala's own ASL in `kernel/aml/fixtures/`; the `.aml`
files are checked in beside their sources. After changing a `.asl`,
recompile it there with ACPICA's compiler (Ubuntu's `acpica-tools`):
`iasl -p <name> <name>.asl`, and commit both. Pitfalls: iasl refuses a
package element that is not a constant or a name (fill a `Package (N)
{}` with `Local7 [i] = ...` instead), a field that runs past a region's
constant length (give the region a length from a Name to test an
out-of-bounds field at run time), a Device with neither `_HID` nor
`_ADR`, and a name it cannot resolve (declare it with `External`). Never
store a table QEMU or OVMF generated (THIRD_PARTY.md); to read one,
disassemble it in the scratch directory (`iasl -d`), and the boot
scenarios are where the interpreter meets them. `AML_STACK_KB=<n>`
runs `the_limits_fit_a_kernel_stack` on another stack size, to measure
what the deepest evaluation takes after a change to the interpreter's
recursion.

A scenario that ends with the machine turned off or restarted
(`shutdown_poweroff`, `shutdown_reboot`) has no `qemu_exit` and expects
`QEMU_POWERED_OFF` (status 0: QEMU's own end at ACPI S5, PSCI
SYSTEM_OFF, or a reset under `-no-reboot`), and its last expected line
is the last one the kernel writes before the register (`acpi: S5:
PM1a_CNT ...`): a line expected after it is never there. Status 0 also
ends a run whose guest triple-faulted, so the expected lines are what
tells the two apart. Its aarch64 twin's machine facts (the PC's PM1
register and reset register against PSCI) are TWIN_MACHINE_FACTS
entries.

QEMU's machines have no battery, AC adapter or lid: the scenarios that
need them (`ACPI_TABLE_SCENARIOS`: `acpi_battery`, `acpi_power_button`)
give QEMU gala's own SSDT, `kernel/aml/fixtures/power.aml`, with
`-acpitable file=` (the host tests load the same table, `power_devices`).
Change its numbers and power_test's `battery` checks and the
scenarios' expected lines change with them. The power button is QEMU's
`system_powerdown` sent through the monitor when the program says it
waits (`LINK_STEPS`); before ACPI mode and PWRBTN_EN it does nothing,
so a step sent too early is lost, not queued.

A laptop's embedded controller (`EC_SCENARIOS`: `acpi_ec`,
`battery_ui_ec`, `acpi_backlight`) is gala's EC SSDT and its ECDT
(`kernel/aml/fixtures/ec.aml`, `ecdt.aml`; the ECDT is a data table,
`iasl ecdt.asl`) with `-acpitable`, the kernel's `ec=sim` (gala's model
of an EC's firmware behind the ports) and QEMU's `-device pc-testdev`,
whose port 0xe0 carries the host's events: `o /b 0xe0 0x01` in the
monitor plugs the AC adapter in (the codes are `acpi::ec::event`). The
monitor's `o` and `i` take `/b` or `/w`, not `/l`; without pc-testdev
the port reads 0xff, which the model ignores. The battery's numbers
live in `acpi::ec`'s `sim_world_init`, in ec.asl's units (10 mWh):
change them, power_test's `ec` checks and the expected lines together.

Sleep (S3; `S3_SCENARIOS`: `acpi_sleep`, `shutdown_sleep`,
`handover_net_sleep`, `desktop_sleep`, `desktop_sleep_virtio`, the
`sleep_wake_*` ones) runs on q35 with `-global
ICH9-LPC.disable_s3=0` (QEMU 11's default as well: `NO_S3_SCENARIOS`,
`shutdown_sleep_refused`, `sleep_refused_timer`, set it to 1 for a
machine without `\_S3`). The wake is a `LINK_STEPS` step of its own
on the line `acpi: S3: SLP_EN` (`wake_from_s3`, by the step's
command, `Wake::of`): xtask polls the monitor's `info status` until
QEMU says `suspended` (QEMU refuses `system_wakeup` before), then
`SYSTEM_WAKEUP` keeps the machine asleep `SLEEP_HOLD` (2 s) and wakes
it, `SYSTEM_WAKEUP_LATE` after `LATE_HOLD` (8 s: past a wake timer the
sleep must not wake for), `WAKE_BY_KEY` with a PS/2 key (`sendkey a`:
QEMU wakes for it as for its power button), and `WAKE_BY_ITSELF` sends
nothing and waits up to `SELF_WAKE_WAIT` for QEMU to say `running` (a
wake timer's RTC alarm; past the wait it wakes the machine and says
so, and the scenario's lines then fail), noting each time (`xtask:
link: the guest suspended at N s; "system_wakeup" at N s; running at
N s`). `resume_test` (`args=timer|person|disabled|refused`) is the
Windows side: a wake timer with fResume, SetSuspendState,
CallNtPowerInformation's LastSleepTime/LastWakeTime and the
WM_POWERBROADCAST events it gets. A wake that does not finish is
`sleep_wake_unfinished` (a DISK_SCENARIOS entry on a `persist` disk):
`waketest` stops the earlier boot's woken kernel once it has marked the
disk's sleep record, and the judged boot reports it and then sleeps and
wakes to the end (its record says it follows an unfinished wake, which
`waketest` lets by).
Pitfalls: a screen check holds the run's loop while it waits for its
lines, so a scenario with both starts its screen check at the wake
(`DESKTOP_SLEEP_SCREEN`'s marker), or the wakeup step is never sent;
QEMU resets the whole machine at `system_wakeup` (every PCI BAR and
command register, the standard VGA back to text mode, q35's PCIEXBAR),
SeaBIOS's resume sets up none of it again (nor the LPC bridge's PMBASE, ACPI_CNTL and PIRQ routes: PM1 reads 0xffff until the woken kernel sets them, `CHIPSET_REGISTERS`) and OVMF's only the chipset,
so what the woken kernel needs is in the SLEEP record section
(ARCHITECTURE "ACPI in the kernel", Sleep); a wake that goes wrong
early shows in the `gala: wake:` lines on the serial port and in the
firmware's own log (`test-<scenario>.bios.log`: `In resume`, `Jump to
resume vector`).

### Reproducible user binaries

`cargo xtask export-tests` output must be the same on every machine (CI
compares it). Workspace crates get relative source paths, but crates.io
dependencies (libm in msvcrt) get absolute paths under the cargo home,
which end up in panic locations: xtask's `user_build` remaps the cargo
home to `/cargo` (`--remap-path-prefix`, merged into the target's
rustflags with `--config`). A new dependency needs nothing more. The
toolchain's `rust-src` component (the web build needs it) is the same
kind of path: with it installed, rustc writes the library's local paths
(under the rustup home) into the panic locations of the generics a
crate instantiates, so `user_build` also remaps
`<sysroot>/lib/rustlib/src/rust` to `/rustc/<commit>` (`rust_src_remap`),
the paths the precompiled library has: a binary is the same with the
component or without it.
A `build.sh` that runs cargo itself passes the same two remaps
(`user/micro_kernel32/build.sh`) and refuses a file that names a
directory of this machine; what still differs on CI's runner is the
`binaries` job's artifact, and its log says which bytes.
Those locations carry line numbers, so **`export-tests` runs after
`cargo fmt`, never before**: reformatting a source changes the bytes of
every binary built from it while changing nothing it does. A `fmt` that
took two lines out of `user/kernel32/src/actctx/manifest.rs` after the
export left the checked-in `testkernel32.dll` ten bytes from a rebuild's
-- two panic line numbers and the two `/Brepro` content hashes that
follow them -- and CI's `git diff` of `user/bin` was the only thing that
saw it. `cmp -l user/bin/<name>.dll
target/<triple>/release/<name>.dll` says which bytes those are; four
bytes at 0x80 (the PE timestamp `/Brepro` fills with a hash) and four in
`.rdata`'s debug directory are the hash, and whatever else differs is
the answer.
Third-party builds (`user/<name>/build.sh`) pin their source and
checksum and strip build ids and timestamps so two builds give the same
hash. Inputs' file times count too: export-tests rewrites `user/bin`, so
a packer that stores them (NSIS's `File` without `SetDateSave off`)
gives a new binary on every run. Check a generated binary by building it
twice with a `touch` of its inputs in between.
A program must not embed another build output (`include_bytes!` of
something under `target/`): its bytes then change with that output, on
every branch that changes it, and with whatever an earlier build left
there (bench.exe embedded kernel32.dll; it now makes its test DLL
itself).

### Checked-in binaries

Every executable in the tree is either remade by CI or pinned to the
sources it came from, so an edit to a source without its binary fails a
check:

- `cargo xtask export-tests` writes gala's Rust test programs and DLLs
  and their derived data (`exported_files()` in xtask lists them); the
  `linux` job reruns it and requires `user/bin` and
  `user/pk_install_test` unchanged.
- `user/binaries.txt` names how every other one is made (its header
  says the forms): `build <script>` for what a `build.sh` writes (the C,
  C++ and C# tests, busybox, nginx, tcc, lua, sqlite and the rest),
  `source` for files written by hand, `vendored` for bytes taken as they
  are (THIRD_PARTY.md), and `pinned <sha256> <input>...` for the few CI
  cannot remake byte for byte: the hash covers the file and the inputs
  it is made from, so changing either without renewing the line fails.
  The one pinned file is `user/wintrust_test/data/selfsigned.cab`,
  whose `make_cab.py` signs with a key it makes on every run.
- `cargo xtask binaries` (in `lint`, so in `cargo xtask test`) checks
  the list against the tree: every file under `user/bin` is
  export-tests' or listed, every other tracked file that starts with
  `MZ` or `\x7fELF` is listed (but `user/lx/bin`'s, which `lx-expect`
  rebuilds and checks), every listed path and script is tracked, and
  every pinned hash holds.
- CI's `binaries` job runs every listed script with the toolchains of
  Ubuntu 26.04's archive (`cargo xtask binaries --build`; the plain
  amd64 builds, as for `user/lx`) and requires an unchanged tree. So a
  `build.sh` output is committed as that release's packages build it:
  rebuild in an Ubuntu 26.04 machine or container (with the packages
  the job installs) and commit what it writes. Another release's
  mingw-w64 links other CRT imports (24.04's imports `_onexit` and
  `_stat64` where 26.04's does not) and so other bytes.
- What the job calls changed though it has "0 bytes differ" has lost its
  executable bit: a commit from Windows makes a new file 100644. Give it
  back with `git update-index --chmod=+x <file>`.
- A `build.sh` must write the same bytes in any folder and at any time.
  ld makes a DLL's base address of the name after `-o`, so a DLL linked
  in a folder of `mktemp`'s goes by its name alone, from inside the folder
  (`dllpath_test`, `sxs_test`); `--no-insert-timestamp` is for the rest.
- A program rebuilt with a newer toolchain can import a function gala
  does not export yet (26.04's nginx.exe imports msvcrt's `_stat`;
  wow64_gui_test the 32-bit msvcrt's `__p___winitenv`): run the
  program's scenarios after a rebuild, not only the comparison.
- A checked-in binary can be older than its source: the binary is
  what Windows ran, so checks added to the source after it was built
  have never run there, however their comments read. The rebuilt
  ole32_test.exe was the first to carry its clipboard checks on a
  thread with no apartment, and Windows faulted in ole32 on the first
  of them. Before calling a rebuilt test's Windows failure a toolchain
  difference, compare what the two binaries call (the CHECK line
  numbers in their `mov $<line>,%r8d` immediates say which source each
  was built from). A C test prints `<name>: info step <what>` before
  each step (ole32_test's `STEP`), so a fault inside a system DLL,
  which leaves nothing of the program's own, shows the step it reached
  as the report's line.
- A new checked-in binary gets its line in the same commit; a new
  `build.sh` that needs a package the job does not install adds it to
  the job's install line.

### The Office survey (ROADMAP OF)

The `office-survey` workflow (`.github/workflows/office-survey.yml`; runs
on a push that changes it or `tools/office_survey.py`, or by hand)
installs Microsoft 365 Apps unactivated on a Windows runner with the
Office Deployment Tool (the owner accepted the licence terms for this)
and uploads only metadata (`tools/office_survey.py`: imports, the
export lists of Office's DLLs, COM classes, services, scheduled tasks;
never a binary). Download the `office-survey` artifact, then rank it
against gala's DLLs: `python3 -I tools/import_survey.py
target/x86_64-pc-windows-msvc/release --dumps <artifact>/imports
<artifact>/exports`; `--roots WINWORD.EXE,EXCEL.EXE,POWERPNT.EXE` keeps only
what those programs load (static imports through Office's own DLLs,
then delay imports), `--static` after it only what loading needs.

**The survey's build is not the installed build.** The workflow installs
whatever the Current channel serves the day it runs; `office_install_local`
installs the pinned cache (`OFFICE_SOURCE_VERSION`). They drift apart --
16.0.20625.20142 against the pinned 16.0.20527.20196 -- and a module's
imports change between builds, so a static gap can be one no run will
ever reach. The one measured this way: six kernel32 functions
(CreateBoundaryDescriptorW, CreatePrivateNamespaceW,
AddSIDToBoundaryDescriptor and their three companions) that the surveyed
Click-to-Run AppV shim imports statically and the pinned one does not --
the run loads `AppvIsvSubsystems64.dll` and leaves no missing-import row
for them. So read `version.txt` out of the artifact, compare it with
`OFFICE_SOURCE_VERSION`, and take a static gap the run contradicts as
drift rather than work.

### Ranking a run's gaps (ROADMAP OF)

A run's missing-features ledger (OBSERVABILITY) is the measured list of
what a program asked for and did not get; `tools/gap_rank.py` puts it in
the order the work wants it in and says how broad each gap is:

```
python3 -I tools/gap_rank.py target/release/test-office_word.serial.log \
    --dumps <artifact>/imports --roots WINWORD.EXE,WWLIB.DLL
```

It takes a boot-test serial log (or its `ledger: {...}` lines on their
own), prints every gap that names a module with its hits and the time it
was last hit, latest first, then the same by module. A gap whose name an
import table carries also gets `[Ns/Md]`: how many of the program's
start-up modules import it statically (a module does not load without
it) and how many by delay load (only a call wants it). One module
importing a function is one program's path; twelve is the platform's,
and the ledger cannot tell them apart.

**A row is read by its kind, not by its count.** The ranking takes only
the kinds that name work (`missing export`, `missing dll`, `unsupported`,
`stub`, `not implemented`, `load failed`). "other" is not one of them: it
is the kind a DLL records an answer or a note under -- dwrite's
`answered` puts every method's HRESULT there, S_OK included, and
kernel32 notes each doubling of the atom table there -- so a triage's
"top 5", which folds all the kinds together by hits, can show 361 text
layouts that every one of them succeeded above the gap that actually
stopped the program. `--other` lists those rows on their own, for when
the question is what a DLL answered rather than what it refused.

**So the stages are: survey, one run, rank, implement a batch, verify.**
The survey (above) says what loading needs before a run is spent on it.
One run then leaves the ledger. The ranking turns it into the order to
work in -- an `office_word` run leaves some 260 gaps naming a module
across some 50 modules, which is tens of chunks of work from one run, not
one. A run from boot after each is the expensive way round: it belongs at
the end, as the verification that the window is further along than it
was (and remember a hot-swapped run is never a pass).

**What no survey ranks, and what therefore needs the run**: a COM class
or an interface method. A class is sixteen bytes of data; no import table
names it, and reading those bytes out of a program is not something the
clean room allows. The ledger is the only source -- and it is enough,
because the row's `detail` is the first dword of the CLSID or IID, which
a public header names (`ole32.dll!CoGetClassObject(class not
registered)` with detail `0x275c23e2` is mlang.h's CLSID_CMultiLanguage,
`0xdcb00c01` netlistmgr.h's CLSID_NetworkListManager). Those rows come
out of the ranking with no breadth beside them, which is the sign to go
to the headers rather than the survey.

### Office's fast path (ROADMAP OF)

`office_install` downloads Office from the CDN inside gala: half an
hour under TCG before the install's later stages. For iterating on
those, `office_install_local` (MANUAL) installs the same products from
a cache on the host:

- `cargo xtask office-source` fills the cache once:
  `target/prebuilt/office-source/<OFFICE_SOURCE_VERSION>/OfficeSource`,
  the files the Click-to-Run client fetches for these products (64-bit,
  English, Current channel; the client's log names them), in the layout
  of ODT's `setup.exe /download` (`Office\Data\v64*.cab`,
  `Office\Data\<version>\...`), about 3.2 GB, each checked against
  its pinned SHA-256 (`OFFICE_SOURCE` in xtask). A new build: change
  OFFICE_SOURCE_VERSION, run `cargo xtask office-source --pin` and paste
  the table it prints. Only version-named files are fetched and pinned.
  The CDN serves the plain files over HTTP; ODT's
  own `/download` inside gala fails in the agent sandbox (its HTTPS
  configuration requests meet the sandbox's TLS interception, whose CA
  the guest does not trust: `crypt32.dll!SSL: CERT_E_UNTRUSTEDROOT`).
- **The channel's `v64.cab` is a pointer, not content**: the CDN
  composes it per request. Three fetches minutes apart gave three
  different files (12,403 and twice 12,409 bytes, every sum different),
  all naming the same version, so no checksum pins it: a pin on it fails
  on its own, with nothing changed here and no new build. Its
  `<Available Build>` is also the build the rollout offers
  (16.0.12527.22286 while the cache holds 16.0.20527.20196) rather than
  the one under `Office\Data`, so an offline source carrying it would
  send the client after a build the cache does not have. The cache's
  `v64.cab` is therefore written from the version's own
  `v64_<version>.cab` (`write_version_pointer`; unit tests
  `every_pinned_file_names_its_version` and
  `the_offline_source_points_at_the_build_it_holds`), which is what a
  real `setup.exe /download` leaves behind.
- `XTASK_LOW_DISK=1 cargo xtask boot-test office_install_local$` makes a
  fresh disk and puts the cache on it as `C:\OfficeSource` before the
  boot (`diskimage::inject`: the volume formatted by the kernel's own
  code, each file's data streamed into consecutive clusters of the data
  area, then the Create and Clusters records a guest would have written;
  seconds, and nothing but the image itself on the host; unit test
  `injected_files_read_back`). `config_local.xml` names it as
  `SourcePath`, so nothing is downloaded. The image grows to the cache
  plus the install (about 8 GB): with less free on the host's disk, a
  symbolic link from `target/debug/test-office_install_local.disk.img`
  to a file in `/dev/shm` holds it in memory (then XTASK_LOW_DISK=1,
  since xtask checks the target disk's room). Delete that file when done
  (xtask removes only the link after a pass).
- Its VM has the default 512 MiB; with the image in `/dev/shm` the
  host needs the image (about 8 GB) and the VM in RAM. Bound the run to
  the stage under study with `XTASK_TIMEOUT` (its timeout's state dump
  has `heap by owner` and `image pages`), and read Click-to-Run's own
  logs from the kept image (`cargo xtask disk-files <image>
  C:/Windows/Temp --out DIR`: `<MACHINE>-<date>.log`, UTF-16).
- Limits: the cache is one build of one product set; the download itself
  (`office_install`'s first half hour: the transport, ranges, the
  service's staging of what it fetched) is not exercised, so run
  `office_install` now and then for the whole path.

### Word and Excel on gala's own install (ROADMAP OF)

`office_word` and `office_excel` (MANUAL) start the apps from the
install `office_install_local` made, with no file from anywhere else:
Word makes a document from a template of that install
(`WINWORD.EXE /t...\QuickStyles\Default.dotx`), Excel opens the blank
workbook it put in its shell-new folder (`EXCEL12.XLSX`, what
Explorer's "New > Microsoft Excel Worksheet" copies). Both run through
`consolerun.exe`, so their windows are on the console's desktop
(`XTASK_SHOTS=60,120,...` for screendumps), and both boot through UEFI
for the framebuffer.

- **Their disk is a copy of the install's.** `new_disk` copies
  `target/debug/test-office_install_local.disk.img` (`INSTALL_DISK`), so
  an app's run cannot spoil an install that takes an hour; without that
  image the run says so and stops. `XTASK_REUSE_DISK=1` boots the copy
  the last run kept instead of making another (what to iterate with).
- **Word's own crash state outlives a run** (`XTASK_REUSE_DISK=1`).
  Word records that it did not finish, so the run after one that
  crashed is not the run before it: Word opens with "Word couldn't
  start last time ... Do you want to start in safe mode?" (the ledger
  names the box, `user32.dll!MessageBoxW(Word couldn't start last
  time...)`, detail 36 = MB_YESNO | MB_ICONQUESTION), and gala gives
  it no answer. A reused disk is for iterating; a measurement to
  compare with an earlier one is taken on a fresh copy (no
  `XTASK_REUSE_DISK`), or its safe-mode box is read as the previous
  run's leftover and not as the change under test.
- The copy is about 8 GB on the host, on top of the install's own. With
  the install's image in `/dev/shm` ("Office's fast path"), link the
  copy there too.
- The apps' processes start on the whole 64-bit system
  (`FULL_SYSTEM_SCENARIOS`) and the install's own files; what they still
  lack is in the ledger (ROADMAP OF's load list ranks it).
- **A screen check waits for the title Windows gives the window.** The
  marker of `OFFICE_WORD_SCREEN` and `OFFICE_EXCEL_SCREEN` is the
  kernel's `desktop: shown window '<title>'` line, with the title
  measured on Windows (`Document1 - Word`, `EXCEL12.XLSX`); it stops at
  the name, because Windows appends to it (an unactivated install says
  so in the caption).
- **Check the window, not where it is.** A program puts its own window
  where it likes, so both checks ask only for what a drawn document
  shows wherever it sits: at least a tenth of the screen exactly white
  (`PixelCheck::Most`: Word's page, Excel's cells) and the active
  window's pill on the taskbar. The bare desktop has 0.008% white and
  nothing near the pill, so this tells a window from an empty desktop.
  Each check ends with Alt+F4, which closes the app and with it
  `consolerun`, whose status is the app's.
- **A key that confirms waits for what it confirms.** A step's input is
  sent as soon as its `after` line is there, and its pixels are checked
  after it; a step that types a query and presses Enter in one burst
  lets Enter overtake a program that fills its results after the keys
  arrive (GIMP's action search: `GIMP_SCREEN` once ran nothing, the
  list still empty). Type in one step whose pixels ask for the result
  the Enter acts on, the whole query's and not a shorter one's (the
  first row's text, and the list ending where the full query's does),
  and press Enter in the next. `PixelCheck::Varied` over the screen
  is no such wait: any frame passes it, the one before the program
  drew the typed text included.

### Linux test programs (user/lx, ROADMAP LX)

Test first against real Linux (CLEAN_ROOM.md "Linux": man-pages, the
ABI/ELF specs, observed behaviour, gVisor; never the Linux kernel
source).

- **A shell's report of a killed background job depends on timing**:
  `kill $pid; wait $pid` prints "Terminated" through `wait` only when
  the job had not been reaped before; otherwise nothing (on Linux too).
  Discard `wait`'s stderr in transcripts (`wait $pid 2>/dev/null`),
  as `user/lx/busybox/httpd.sh` does.
- **The program**: `user/lx/<name>_test/main.c`, built with musl
  (`apt install musl-tools`), makes the system calls it checks itself
  (`user/lx/common/lx.h`: `sys6` and friends with the `syscall`
  instruction; failures are `-errno`), so it tests the kernel, not libc.
  `common/more.h` (on top of lx.h) adds musl's `SYS_*` numbers and
  struct definitions, `say_ret` (the errno's name appended), `lx_init`
  (closes every fd above 2 so fd numbers are deterministic and printed;
  clears the signal mask, SIGPIPE/SIGCHLD to default, umask 022),
  `set_action` (rt_sigaction with SA_RESTORER and an rt_sigreturn
  restorer, as musl does) and wait-status printing (without the core
  flag, which depends on core limits).
- **Output**: `name = value` lines, one write per line, ending with
  `<name>_test: ok`. Never an address or anything that varies between
  runs, kernel versions (auxv entries come and go: print only the ones
  you check), users (print "AT_UID is getuid() = yes", not the number)
  or build modes. Print relations, not pids/addresses/times/inodes; sort
  directory listings; directory sizes and nlinks are file-system
  specific and not printed; nothing depends on root (EACCES checks
  would). A test that lists or names its directory's entries works in
  a directory it makes (fs_test's `w`): gala runs it in `/lx`, beside
  every other binary, and only a directory a Linux program makes is
  case-sensitive there.
- **A test of a mount the host may not have** (run_test needs `/run`
  a tmpfs of mode 0755, as on systemd systems and CI; a container's
  `/run` is often a plain directory): record it in a mount namespace
  that has it, `unshare -m sh -c 'mount -t tmpfs -o mode=755 none /run
  && cargo xtask lx-expect --record'` (as root). Check what it prints
  only before permissions, so the runner's user does not matter.
- **Determinism**: children report through exit status or a pipe and
  the parent waits before printing on; never rely on timing for an
  ordering: a FUTEX_WAKE is retried until it wakes the thread known to be
  about to wait, a signal that must arrive while a child waits is
  blocked and taken with rt_sigtimedwait (a handler plus a blocking read
  raced and hung under load), echoes are read until the expected byte
  count. Accessibility without signals: write(2) from an address fails
  with EFAULT if it is unreadable, read(2) into it if it is unwritable
  (brk_test, mmap_test).
- **Threads**: a raw clone'd thread (thread_test's and epoll_test's
  `clone_thread`) has its own stack and TLS block and runs only raw
  system calls (no musl: its TLS is not musl's), leaving results in
  globals for the main thread to print after joining it (CLEARTID's
  futex wake); only the main thread prints. musl's pthreads may be used
  as such (thread_test's last part). A signal for a thread that must
  arrive while it waits is sent until its wait returns, or blocked and
  taken with rt_sigtimedwait.
- **Waiting in the kernel** (`lx::wait`): prepare before the last look
  at what is waited for (under its lock, or after joining its queue),
  then `block`; a wake can be spurious, so loop on the condition. A
  check made before `prepare` and not repeated after loses the wake
  that comes between (the thread then sleeps until its deadline or for
  ever).
- **aarch64 builds** (ROADMAP AR): `user/lx/build-aarch64.sh` builds the
  tests in its `AARCH64_TESTS` into `user/lx/bin/aarch64/` (static
  ET_EXEC) with clang `--target=aarch64-linux-musl` and ld.lld against
  musl 1.2.5, which it fetches (checksum checked) and builds for aarch64
  into `target/lx-aarch64-musl` once (`user/lx/aarch64-musl.sh`, which
  `user/lx/busybox/build-aarch64.sh` shares to build
  `user/lx/bin/aarch64/busybox`: busybox 1.35.0 with busybox.net's
  x86-64 build's configuration as far as its `busybox --list` shows it,
  defconfig and the same applets but `tc`; the aarch64 images' WSL
  distribution and `/lx/busybox`); and its `AARCH64_GLIBC_TESTS`
  (dyn_test, as build.sh's GLIBC_TESTS: the program and PIE, its
  libraries) with clang `--target=aarch64-linux-gnu` against a sysroot
  of Ubuntu's arm64 libc6, libc6-dev, libgcc and kernel headers
  (fetched from ports.ubuntu.com, checksums checked, unpacked into
  `target/lx-aarch64-glibc` once; `/lib` linked to `/usr/lib` as on
  Ubuntu). A twin ships arm64 glibc where x64's ships amd64's
  (xtask `GLIBC_ARM64`); a transcript line that names the machine's
  loader is the twin's own (`user/lx/dyn_test/arm_lx_dyn.txt`). The same sources: `lx.h`'s
  aarch64 branch makes `svc #0` calls and turns the calls aarch64 has
  no number for (open, stat, poll, pipe, dup2, select, ...) into the
  ones musl makes there (openat(AT_FDCWD, ...), ppoll, pipe2, dup3,
  pselect6, ...), so the x86_64 preprocessed source stays the same
  (check it with `musl-gcc -E -P` against the committed one when you
  touch `lx.h` or `more.h`). Structures whose layout is the
  architecture's are declared per architecture (a test's own `struct
  stat`; `LX_EPOLL_PACKED`). The binaries depend on clang's version
  (built with Ubuntu clang 18.1.3), so CI does not rebuild them: rerun
  the script and commit its output when a source changes. An ARM64 image
  ships `user/lx/bin/aarch64/<name>` for a twin's `user/lx/bin/<name>`
  (xtask refuses one with no aarch64 build). A twin's transcript is the
  test's `expected.txt`; where aarch64 Linux answers otherwise by its ABI
  (structure sizes and offsets, O_LARGEFILE's value), the test has
  `arm_<scenario>.txt` beside it, `expected.txt` with only those lines
  changed.
- **Build**: `user/lx/build.sh` builds each as `user/lx/bin/<name>_test`
  (static, ET_EXEC) and `<name>_test-pie` (static-pie, ET_DYN),
  reproducibly (stripped, no build id, `-fno-stack-protector`: the
  canary is read from %fs:0x28, so a test that moves FS would crash).
  The tests in its `GLIBC_TESTS` (dyn_test) are built with the host's
  gcc against glibc instead, dynamically: `<name>_test` (ET_EXEC with an
  interpreter) and `<name>_test-pie` (a PIE), each `lib*.c` beside the
  test a `user/lx/bin/lib*.so` linked with `--as-needed` (one only
  dlopen()ed is not DT_NEEDED), found through DT_RUNPATH `$ORIGIN`.
  They use libc as a program does (printf, malloc, dlopen), not raw
  system calls: what they check is that glibc's programs run. CI's
  rebuild (ubuntu-26.04: gcc 15.2, glibc 2.43) must give the same bytes:
  their start-up files (`crt1.o`, `crti.o`) come from the host's
  libc6-dev, so the binaries are rebuilt on that Ubuntu release. The
  release alone does not pin them: 26.04 publishes two builds of each
  package under one version, the plain amd64 one and an amd64v3 one
  optimised for x86-64-v3, and a machine opts into the variant with
  `APT::Architecture-Variants` (GitHub's runner image does; `apt-cache
  policy cpp-15-x86-64-linux-gnu` then names `resolute/main amd64v3
  Packages`). Every package installed on such a machine is that build,
  and two of them reach the bytes: gcc defaults to `-march=x86-64-v3`
  and emits AVX2 where the plain one emits none, and `musl-dev`'s static
  libc is compiled that way too (3961 VEX-encoded instructions against
  the plain build's none), so the binaries differ whichever of the two
  it is. `build.sh` refuses in either case -- the compilers by their
  default `-march`, musl's libc by what comes out of the first program
  it builds -- and CI's `linux` job clears the variant for its whole
  job, before it installs anything, by writing `#clear
  APT::Architecture-Variants;` into `/etc/apt/apt.conf.d/zz-plain-amd64`
  and dropping any line setting it from `/etc/apt/apt.conf`. apt reads
  its configuration in order (`apt.conf.d` by name, then `apt.conf`),
  and a `#clear` clears only what was read before it: a later file
  selects the variant again (one runner image's dump still said amd64v3
  right after a clear written to `99-plain-amd64`). A file of one's own
  read last, rather than the deletion of the image's file that sets it:
  one runner image keeps that file in `/etc/apt/apt.conf.d/90arch-variant`
  and another elsewhere. The step lists the files that set the option
  and fails if `apt-config dump` still selects a variant (`-o
  APT::Architecture-Variants=` on a single command also outranks every
  file).
- **An install that cannot find the archive.** Every workflow installs
  through `.github/apt-install.sh`, not `apt-get update && apt-get
  install` of its own, because a plain `apt-get update` exits 0 when a
  source yields nothing at all: on a runner whose Ubuntu sources come
  through a mirror list that comes out empty, the index ends up holding
  only the other sources and the failure surfaces one command later, as
  `Unable to locate package gdb` -- which reads like the package left
  the archive rather than like the archive left the index. Measured on
  two attempts of one job, minutes apart and on the same commit: image
  20261129.15.1 fetched 82 source lines, the first of them
  `file:/etc/apt/apt-mirrors.txt Mirrorlist`, and installed; image
  20261207.23.1 fetched 4, all from `packages.microsoft.com`, with no
  Ubuntu line and no error, and then could locate none of gdb, ovmf,
  xorriso, mtools, msitools or musl-tools. The script asks apt to fail
  on a source it could not fetch (`--error-on=any`, which a plain
  update does not) and to retry a transient fetch, then checks the
  index holds the archive at all (origin `o=Ubuntu`, whatever mirror
  serves it) and fails naming it, with the image version and the
  runner's mirror configuration printed. So the step that caused it is
  the step that fails, and a re-run is a judgement about the runner
  rather than a guess. Microsoft's package server, which the runner's
  image lists too, is taken off first: nothing installed comes from it,
  and its "429 Too Many Requests" failed the step. Check what came of it in the code, not
  in `-march=` alone, which says nothing about musl-dev: no `__AVX2__`
  from `gcc -dM -E -`, and no VEX-encoded instruction in
  `/usr/lib/x86_64-linux-musl/libc.a` or in a binary the build produced.
  The toolchain is what the rebuild rests on, and a job that states it
  names the cause where a byte diff cannot.
  The binaries are checked in under `user/lx/bin`, not `user/bin`
  (`export-tests` copies only the Windows build's outputs); the kernel's
  host tests `include_bytes!` them.
  A machine on another Ubuntu release builds other bytes: change a
  test's source, push, and commit what CI's `linux` job uploads when its
  rebuild differs (the `lx-bin-built-on-the-runner` artifact, all of
  `user/lx/bin`); a local build is only for trying the change.
- **Transcripts**: `cargo xtask lx-expect` rebuilds them (when musl-gcc
  is there; else it runs the checked-in ones), runs each binary on this
  host as `./<name>_test first '' 'third arg'` from
  `target/lx-expect/<binary>/` (with `user/lx/bin/lib*.so` copied
  beside it) with only `A=1 EMPTY= LONGER_NAME=some value` in its
  environment, and compares stdout + `-- exit status N`
  with `user/lx/<name>_test/expected.txt` (both binaries against the
  same file). A mismatch prints a line diff and leaves `actual.txt`
  there. The Wayland clients (lx_expect.rs `WAYLAND_TESTS`: wl_test,
  wl_popup_test) get a
  weston of their own (`weston --backend=headless`, apt package `weston`)
  on a socket in a runtime directory of its own in the system's
  temporary directory (`gala-wl-<pid>`, removed after; a socket's path
  must fit sun_path's 108 bytes, which the run directory of a deep
  checkout does not), named by `XDG_RUNTIME_DIR` and `WAYLAND_DISPLAY`
  added to their environment; its log is `weston.log` in their run
  directory. A headless weston 13 differs from the protocol in places: it
  has no wl_seat, adjusts no constrained popup, accepts set_gravity and
  set_anchor out of their enums and an xdg_surface destroyed before its
  popup, and answers an incomplete positioner and get_popup on a
  toplevel's xdg_surface with codes on other objects than the protocol
  names. A recorded test leaves those cases out (wl_popup_test's header
  lists them); gala follows the specification there, checked by host
  tests, and wl_input_test (written from the specification) covers what
  needs a seat or a known window place. A client that needs a seat to
  behave as on a desktop (GTK 3 warns without one: lx_expect.rs
  `SEATED_TESTS`, gtk_test) gets weston's X11 backend instead
  (`--backend=x11 --use-pixman`) in an Xvfb of its own (apt package
  `xvfb`; Xvfb picks a free display and names it with `-displayfd`;
  its log is `xvfb.log` in the run directory, and under WSL that log
  reads "Mode of /tmp/.X11-unix should be set to 1777" because WSLg
  mounts that directory read-only, so no Xvfb there can make its
  socket and the seated tests run in the test image instead):
  Xvfb's keyboard and
  pointer make weston's seat, and nothing types or clicks there, so
  such a program drives itself when run by lx-expect (gtk_test clicks
  its own button: its header). In gala their scenarios (`lx_wl`) start the kernel's server
  with `wayland=on` and pass `XDG_RUNTIME_DIR=/run/user/1000
  WAYLAND_DISPLAY=wayland-0` with `lxenv=`; `wayland=trace` logs both
  directions as `WAYLAND_DEBUG=1` prints them, to compare with the same
  client run against weston under `WAYLAND_DEBUG=1`. A test real Linux
  cannot record (`NOT_RECORDED` in lx_expect.rs, with the reason:
  wl_input_test, as weston's headless backend has no input devices;
  serial_test, which needs a serial port with xtask's peer at its far
  end)
  is built and checked in like the others but not run by lx-expect; its
  expected.txt is written from the specification and its header says
  so, and its gala scenarios drive it: `lx_wl_input` runs on a headless
  desktop (`presenter=test`) with a screen check (`WL_INPUT_SCREEN`)
  whose steps each wait for the line the program printed for the step
  before (`after:`), then send PS/2 input with QEMU's monitor and check
  pixels; a step's moves avoid crossing a window's client area on the
  way (an enter or leave on the path would add lines), and only where a
  button lands is printed (how many motion events come depends on how
  the host's packets arrive). The server's keymap,
  `kernel/src/wayland/keymap.xkb`, is checked after a change with the
  host's `xkbcomp -w 10 -xkb keymap.xkb out.xkb` (x11-xkb-utils) and by
  compiling it with libxkbcommon (`xkb_keymap_new_from_string` from a
  scratch C program linked against `libxkbcommon.so.0`; no headers
  needed); the host test `every_key_the_scan_codes_give_is_in_the_keymap`
  checks that each key the scan codes give has a keycode there.
  `--runs 5` runs each binary 5 times and fails if a transcript
  varies (do it before recording); `--record` writes expected.txt (on
  real Linux only, and check the diff: it is the spec); `--no-build`
  skips the rebuild. Transcripts avoid version-dependent values because
  CI's runner kernel differs from the recording machine's, and so does its
  CPU: GitHub's runners are a mix of AMD and Intel, some with 5-level
  paging (user space up to 2^56), so a test finds such a boundary on its
  host (arch_prctl_test probes a mapping above 2^47) instead of assuming
  it. Nor may a transcript assert what Linux leaves to timing: a chain of
  exactly 40 symbolic links reads or fails with ELOOP, depending on
  whether the lookup's lockless walk fell back (fs_test asserts 20 and
  41, and "opens or ELOOP" for 40); nor that an expiry is readable on
  the instruction after the timer is armed, even for an absolute time
  already past, because the expiry is posted by the timer subsystem and
  a non-blocking read races it (timerfd_test polls before each read of
  such a timer). lx-expect
  closes the descriptors it inherited first (it says how many): fork
  sizes a program's descriptor table by the parent's highest open
  descriptor, and answers such as select's on a descriptor beyond the
  table depend on that size.
- **Skips**: pty_test and proc_test print a single `SKIP:
  open(/dev/ptmx) = -errno` (or readlink /proc/self) line when that is
  unavailable, so a machine without them shows a mismatch whose diff
  names the reason.
- **Kernel side**: `kernel/src/lx/` (ARCHITECTURE "The lx module"),
  `cargo test -p kernel --lib lx`; the ABI data crate `kernel/lx_abi`
  (ARCHITECTURE "The lx_abi crate"), `cargo test -p lx_abi`, whose tests
  read the transcripts: changing a test program's output can break them
  (rerun both).
- **Boot scenarios** `lx_<name>` and `lx_<name>_pie` (one per binary)
  run it in gala: `qemu_exit lxrun=/lx/<binary> lxargs=<argv>
  lxenv=<env>` (both percent-encoded shell words; argv[0] first,
  `./<name>_test` as lx-expect gives it). The binary is shipped as
  `C:\lx\<binary>` by an EXTRA_MODULES entry with its repository path.
  xtask rebuilds the transcript from the kernel's `lx: pid N stdout: ..`
  / `-- exit status` lines and requires it to equal expected.txt (a diff
  on mismatch; `lx_expect::check_boot`). The transcript joins the
  stdout lines of every pid (a forked child's too) and ends with the
  program's own `--` line, the pid of which the kernel names: `run:
  <path> is pid <p>`, logged once the `lxrun=` loop has its process.
  The log's order does not answer which pid that is, and asking it was
  a bug: a child runs at once, on another CPU, so its `starting at ..,
  personality linux` line can be logged before its parent's, and the
  first such line was read as the program. CI's lx_exec failed that way
  on one shard, its transcript ending with a forked child's `exit
  status 1` where the program's 0 belonged and nothing else in 92 lines
  differing. A test's children still print nothing and end before it
  (pipe_test waits for each). A new user/lx test that should
  boot needs its two entries in EXTRA_MODULES and SCENARIOS (copy an
  `lx_` pair).
- **The same scenarios in gala-um** (GALA_UM "Linux programs"): `cargo
  xtask um-test lx_` runs every `lx_` scenario that does not fork
  (`LX_FORKS`: gala-um runs one process, a fork fails with EAGAIN)
  with the same transcript check, in milliseconds; `cargo xtask um-test
  --interp lx_` interprets them (all but lx_dyn and lx_dyn_pie are in
  `INTERP_PROGRAMS`). A new test that forks goes into `LX_FORKS`. By
  hand:

      target/debug/um --dir=lx --lxargs=./hello_test%20first \
          user/lx/bin/hello_test
      target/debug/um --trace --interp --dir=lx user/lx/bin/hello_test a b

  (`--lxargs=`/`--lxenv=` take the scenario's `lxargs=`/`lxenv=` as
  they are; without `--lxargs=` argv is the path and the arguments; a
  failing run's um-test line prints its command.)
- **Bring-up of a new Linux program**: run it with `lxrun=`, then read
  the `unimplemented system call <name>` lines and the `ledger:` lines
  (`"what":"linux syscall missing"`, by hits) after `run: end`: that is
  the next work list.
- **Dynamic programs in gala** (`lx_dyn`, `lx_dyn_pie`): the image holds
  the test and its libraries in `/lx` and glibc where Ubuntu's ld.so
  finds it: `ld-linux-x86-64.so.2`, `libc.so.6` and `libm.so.6` from
  the pinned `libc6` .deb (`PREBUILT` "glibc", unpacked with dpkg-deb)
  in `/lib/x86_64-linux-gnu`, ld.so also in `/lib64` (PT_INTERP's path;
  a copy, boot modules make no links). The scenarios ship them as the
  module set "glibc" (MODULE_SETS); a new glibc test adds its program
  and libraries to its own scenario and that set. ld.so needs
  `/proc/self/exe` for `$ORIGIN` (served by exact path) and reads
  `/etc/ld.so.cache` if there is one (there is none: it searches its
  system directories). Bring-up: `lx: exec interpreter ...` shows where
  ld.so went; the ledger's `linux syscall missing` lines (rseq is the
  one glibc 2.39 reaches and does without) are the next calls.
- **GTK programs** (`user/lx/gtk_test`, build.sh's `GLIBC_TESTS` with
  `GTK_LIBS`): no GTK development package is needed; the program
  declares the functions it calls (from docs.gtk.org) and links against
  the runtime libraries by soname (`-l:libgtk-3.so.0`), so the host
  needs only `libgtk-3-0t64` (CI installs it, with `xvfb`); the bytes
  depend only on the sonames and symbol names, so any 3.24 build links
  the same binary. In gala it runs on the Linux root "gtk3" (below).
  Bring-up of such a program: run it on Linux under `strace -f -e
  trace=%file` (its own files are the root's list: what it opens and
  finds) and `WAYLAND_DEBUG=1` (what it binds, compared with
  `wayland=trace`); then in gala read stderr (GLib's warnings,
  fontconfig's errors), the crash report and the ledger.
- **Linux roots** (`LINUX_ROOTS` in xtask, ARCHITECTURE "GTK programs
  and Linux roots"): a distribution's packages assembled into
  `target/prebuilt/<name>/` on first use, shipped as trees (`usr/`,
  `etc/`, `home/`; a module set such as "gtk3"). To add a library or
  data file, find its package on Ubuntu 24.04 (`dpkg -S <file>`), take
  the release pocket's version, path and SHA-256 from the signed index
  (`dists/noble/InRelease`, checked with `gpgv --keyring
  /usr/share/keyrings/ubuntu-archive-keyring.gpg`, then
  `dists/noble/main/binary-amd64/Packages.xz`, whose hash InRelease
  lists) and add a `Deb` row with the files used; a THIRD_PARTY row too.
  A file a maintainer script installs under another name
  (update-alternatives: libblas3's `libblas.so.3` is a link through
  /etc/alternatives to `blas/libblas.so.3`) is written
  `"<installed path>=<path in the package>"`.
  The packages are kept in `target/prebuilt/debs/` (shared, checked at
  each use), so a re-assembly or an interrupted fetch downloads only
  what is missing. Assembly runs the host's `update-mime-database`
  (shared-mime-info) for a root with the MIME XML. A root carries no
  user database: the kernel makes `/etc/passwd` and `/etc/group` from
  gala's accounts (ARCHITECTURE "The lx module", Linux identity).
- **Linux programs that are not tests** (busybox): fetched as a
  `PREBUILT` (never run on the host; aarch64's busybox is built and
  checked in instead, "aarch64 builds" above), shipped to `C:\lx` by an
  EXTRA_MODULES entry, driven by a script of ours in
  `user/lx/<program>/` (`lx_busybox` runs `busybox sh /lx/shell.sh` with
  `lxenv=PATH=/lx`). Their transcript is per scenario,
  `user/lx/<program>/<scenario>.txt` (`lx_expect::check_boot`; a
  Wayland client's, such as `weston-simple-shm/lx_simple_shm.txt`, is
  its run against the host's weston headless backend, the same build),
  written from POSIX's and the program's documented output, one labelled line per
  check; cross-check it with the host's dash and coreutils (shell.sh's
  part after its setup, or httpd.sh behind a `busybox() { "$@"; }`
  shim; busybox is a test subject: it runs inside gala, where its
  behaviour is what is tested; see "Third-party code on the host"). On
  Ubuntu 26.04 that cross-check is against uutils coreutils rather than
  GNU's: where the two differ, POSIX decides. busybox.net's build has no standalone shell, so `shell.sh`
  first makes `/lx/bb.bin/<applet>` symbolic links to busybox and puts
  that directory first in PATH (an applet it needs goes in that list);
  httpd.sh still calls `busybox <applet>`. To try a command line quickly, change `lx_busybox`'s
  `lxargs=` (percent-encoded) and read the `lx: pid N stdout:` lines.
- **Pitfalls met**: a C argument evaluated twice in one call
  (`say(name, poll(&rev), rev)`) reads in an unspecified order: compute
  first, print after (socket_test's `say_poll`); a test that must give one
  transcript for both binaries cannot print argv[0] (the `_pie` scenarios
  run `./<name>_test-pie`): print relations (exec_test); Linux answers a
  non-blocking TCP connect with EINPROGRESS even on loopback (the next
  connect returns 0 once). Rust's `Command` passes the environment sorted by
  name (auxv_test's envp order); a static-pie's initial break is not
  above its bss (brk_test prints only what holds for both); a pipe write
  whose buffer runs into an unmapped page fails with EFAULT, not a
  partial count (write_exit_test); a store to a never-touched bss page
  after mprotect(PROT_READ) faults with error code 6 (not present), so
  signal_test touches it first (7). A MAP_PRIVATE page never written
  shows later writes to its file (the page cache; mmap_test asserts it),
  one written keeps its copy. A relation over a path from getcwd must
  count its NUL: the system call's length includes it (exec_test's
  `/proc/self/exe` checks). Kernel code a host test calls must not log
  (`crate::info!` is the serial port: SIGSEGV on the host): exec's
  `prepare` returns its plan and the caller logs it. An address length
  passed to accept, getsockname or recvfrom is value-result: reusing
  the variable for a later bind or connect passes what the kernel
  wrote (2 for an unnamed peer: an autobind, or EINVAL), so unix_test
  keeps separate ones. A Linux process's memory goes when it ends,
  before its parent's wait4 returns, so whatever the parent does next
  (sealing a memfd against writing: EBUSY while a writable mapping is
  left) must not see the child's mappings (`lx::process_ended`).
- **A test against a Linux root** (`radv_test`, `llama_test`,
  lx_expect.rs `ROOTED_TESTS`): a program whose libraries are roots'
  pinned Ubuntu packages rather than the host's runs in `lx-expect`
  with the roots assembled and its other prebuilt files fetched first
  (`target/prebuilt/<root>/`, fetched like a boot's) and an environment
  pointing at them (`LD_LIBRARY_PATH`, `VK_DRIVER_FILES` and no
  implicit layers, and for RADV `LD_PRELOAD` of Mesa's drm-shim), so
  the transcript is those packages' whatever the host has installed.
  It needs glibc 2.43 (Ubuntu 26.04; on an older host run `lx-expect`
  in a 26.04 container, with a `CARGO_TARGET_DIR` of the container's
  own: an xtask linked there needs glibc 2.43 and no longer starts on
  the host). `lx-expect <test>...` runs only the tests named.
  `radv_test`'s build clones Vulkan-Headers at the pinned commit
  (`VULKAN_HEADERS=<checkout>` uses one already there); `llama_test`'s
  fetches Ubuntu's libllama-dev and libggml-dev and checks their
  SHA-256 (`LLAMA_HEADERS=<dir>` names a directory with their
  `usr/include`). A transcript line that begins with `measured: ` (a
  time, a rate) is printed and left out of the comparison, on the host
  and in the scenario alike; expected.txt holds none. ggml's Vulkan
  backend does not list a CPU device such as lavapipe unless
  `GGML_VK_VISIBLE_DEVICES` names it: without it `llama_test` stops at
  step 2 with `ggml_vulkan: No devices found.` in its log. libdrm reads
  `/usr/share/libdrm/amdgpu.ids` at that absolute path, the host's and
  not the root's: on a host without libdrm-common `radv_test`'s
  stderr gains `/usr/share/libdrm/amdgpu.ids: No such file or
  directory` (a bare 26.04 container; `apt install libdrm-common`). Reading its failure: each step prints a
  line, a failed check prints `check N (line L) failed: <call>
  (VkResult R)`; `DRM_SHIM_DEBUG=true` in `lxenv` makes the shim log
  what it fakes, and a `DRM_SHIM: unhandled ... ioctl` line on stderr
  is RADV asking the shim something Mesa's shim does not answer, not a
  gala gap. A gala gap is a `ledger:` row in the serial log.

### Linux roots from Ubuntu 26.04 (ROADMAP LD)

The Linux roots (`LINUX_ROOTS`, the "glibc", "wayland_client" and
"weston" prebuilts) are Ubuntu 26.04 LTS's (resolute) release pocket. An aarch64 twin
ships a root's arm64 build (`<root>-arm64`, assembled from the same
packages' `_arm64.deb` on ports.ubuntu.com): each new amd64 package of a
root a twin uses needs its arm64 SHA-256 in `DEBS_ARM64`, from the
release's signed arm64 `Packages` index (`dists/resolute/<component>/
binary-arm64/Packages.xz`).
A root is what its workload opened on real 26.04, traced:

- `tools/linux-roots/mkchroot.sh <base.tar.gz> <dir> <packages>` makes a
  fresh chroot from Ubuntu's base image (`ubuntu-base-26.04-base-amd64`,
  its SHA256SUMS checked with gpgv against the archive keyring), apt on
  the release pocket only, the workload's packages without recommends:
  one chroot per root, so nothing another root's packages bring is
  traced. Run the workload (`tools/linux-roots/workloads/`) in it under
  `strace -f -y` **as uid 1000** (`chroot --userspec=1000:1000`): gala's
  programs are unprivileged, and some decide by it (glycin's sandbox
  reads capget).
- `plan.py <chroot> plan.json <traces>` gives the files by package;
  `rows.py <index dir> plan.json rows.rs --exclude <earlier roots' files>`
  the `Deb` rows from resolute's verified `Packages` indexes (InRelease
  checked with gpgv, the `Packages.xz` hashes it lists); `replace_root.py
  <root> rows.rs` puts them in xtask. The glibc prebuilt's files (ld.so,
  libc, libm), libffi's and libwayland-client's are excluded from the
  roots, the rest of libc6 (libresolv) is not.
- A scenario's input is checked against 26.04 in the chroot first when
  it misbehaves: weston on Xvfb as the compositor, `xdotool` typing into
  weston's window (rootful Xwayland there needs `-ac` in the chroot). So
  it was found that twm gives the keys to the xterm only with the
  pointer on it (`lx_xdesktop`, `linux_menu` point first), and the rest
  was gala's (termios2).
- Pitfalls met: Xwayland caches compiled keymaps in `/var/lib/xkb`
  (clear `*.xkm` before tracing, or the keymap's files are never
  opened); Xwayland loads Mesa's `swrast_dri.so` (gallium and LLVM:
  185 MB) for GLX, which gala's Xwayland runs without: move
  `/usr/lib/x86_64-linux-gnu/dri` aside for the trace; `/usr/share/X11/xkb`
  is a link to `xkeyboard-config-2`, and xkbcomp opens files relative to
  the target after a chdir (the plan adds them under the link too);
  strace's `<unfinished ...>` lines carry paths that were used;
  `/usr/bin/sleep` (uutils) is a link into another package and
  `icons/default/index.theme` an update-alternatives link (both
  `<installed>=<packaged>`); a root's links to one file (an icon theme's
  cursors) are copies at assembly; a file the menu or a desktop reads
  but the program never opens (xterm's `debian-xterm.desktop`) is not
  in a trace: add it to the row by hand, with a comment.
- Transcripts recorded on 24.04 that 26.04 answers otherwise get their
  own `<scenario>.txt`, recorded in the chroot (lx-expect's
  expected.txt stays the CI host's).

### GIMP (ROADMAP LD step 9)

- Scenario `lx_gimp_batch` (`cargo xtask boot-test 'lx_gimp_batch$'`,
  about 135 s of run time under TCG: one of `SLOW_SCENARIOS`):
  `/bin/sh /lx/gimp/batch.sh` runs `gimp-console-3.2` in batch mode on
  `user/lx/gimp/in.png` (made by `mkpng.py`) with `batch.scm` and a
  writable copy of `gimprc` in `$HOME` (GIMP writes it back at the end;
  cp keeps the source's mode, and gala's `/lx` files are 0555), then
  busybox's sha256sum of the PNG it saved; its transcript is
  `user/lx/sh/lx_gimp_batch.txt`. Record it in a fresh Ubuntu 26.04
  chroot (`mkchroot.sh ... gimp`, GIMP 3.2.2-1) holding only the root's
  plug-ins (move the others in `/usr/lib/x86_64-linux-gnu/gimp/3.0/
  plug-ins` aside, and `extensions/org.gimp.extension.goat-exercises`),
  as uid 1000 with a new empty home: `chroot --userspec=1000:1000 <dir>
  env -i HOME=<home> PATH=/usr/bin:/bin BB= DIR=<a copy of user/lx/gimp>
  sh <that copy>/batch.sh`, stdout, then `-- stderr:` and stderr, then
  `-- exit status 0`. Run it twice: the transcripts must be the same.
- **GIMP's own race**: GIMP 3.2 closes a plug-in's pipes as soon as the
  plug-in's procedure returns (`gimp_plug_in_handle_proc_return`), while
  the plug-in still detaches its shared memory and then writes GP_QUIT.
  When the close comes first, the write fails with EPIPE and the plug-in
  warns `(file-png:<pid>): LibGimp-WARNING **: <time>: file-png:
  gimp_flush(): error: Broken pipe`, after a blank line of its own. It
  exits 0 all the same. Ubuntu's GIMP 3.2.2 printed it in 1 of 11 runs.
  The transcript is recorded without it, and `lx_expect::check_boot`
  accepts it: `RACY_LINES` lists such lines with their evidence, takes
  each out of the log together with its process's blank line before it,
  and prints `xtask: <scenario>: accepted a line real Linux prints in
  some runs only`. A line goes in `RACY_LINES` only when the race has
  been read in the program's source and seen on Linux. A gala bug that
  ended a pipe early shows as some other difference.
- **The saved file is compared byte for byte**, so it carries nothing
  that changes between runs: the gimprc turns off exporting the colour
  profile, Exif, XMP and IPTC (their dates and document ids), and
  `file-png-export`'s arguments every optional chunk. GEGL's and babl's
  modules come in x86_64 variants picked by the CPU's features; the
  guest's (QEMU's `-cpu max`) gives the host's bytes.
- **GIMP loads its data** (no `-d`): Script-Fu's scripts name a brush, a
  gradient and a pattern as defaults and warn, with a pid and a time,
  when they are missing; and Script-Fu crashes without its scripts'
  directory (a `script-fu-path` without GIMP's own). The first start
  measures babl's conversions (`~/.cache/babl`): most of the run time.
- **The root "gimp"** is what `strace -f -y` of that run opened on
  26.04 (`plan.py`), less what the "gtk3", "x11" and "glibc" roots ship,
  coreutils (busybox's applets in gala) and GEGL's probe of graphviz's
  `dot`; directories looked for with nothing used beneath them
  (`usr/share/locale/`, which each plug-in checks for its catalogs) are
  `<dir>/` entries. A start queries every plug-in in the plug-ins and
  extensions directories (each a process): the root has only those the
  scenario uses (script-fu and file-png).
- Scenario `lx_gimp` (about 370 s under TCG, most of it in the screen
  check): `sh /lx/gimp/gui.sh` starts `gimp-3.2` on a copy of in.png in
  `$HOME` over the session's Wayland display, its output in
  `$HOME/gimp.log`. GIMP_SCREEN closes the welcome dialog, waits for the
  image on the canvas, runs Colors > Invert through `/` (GIMP's action
  search: keys, not menu positions), exports `out.ppm` (Ctrl+Shift+E, the
  name, Enter twice: raw PPM, as PNG's interactive export writes the time
  into the file), then Ctrl+Q and Ctrl+D (Discard Changes). Each step
  waits for its window's `desktop: shown window` or GIMP's new title
  (`desktop: window titled`): keys sent before GIMP's popup or after the
  plug-in has not finished are lost. The transcript is GIMP's exit status
  and out.ppm's SHA-256, recorded on Ubuntu 26.04 with the same keys:
  `tools/linux-roots/workloads/gimp-gui.sh` in the "gimp" chroot (with
  weston, xvfb, xdotool, x11-apps and netpbm; the plug-ins script-fu,
  file-png and file-pnm). Its screendumps: `test-lx_gimp.screen<n>.png`. A screen step dumps only
  when it has pixels to check (a `Varied` over the screen will do);
  `XTASK_SHOTS` is QEMU's screen, black for a `presenter=test` desktop.
- Reading a run: `XTASK_EVENTS=ipc` shows GIMP's segment (`lx shm`:
  gimp-console gets, attaches and removes it; each plug-in attaches and
  detaches; it is destroyed at the last detach), `XTASK_EVENTS=syscall`
  every Linux call (a failing open's errno is what GLib's message turns
  into words); GLib's criticals and GIMP's own messages are on its
  stderr in the transcript.

### Inkscape (ROADMAP LD)

- Scenario `lx_inkscape_batch` (`cargo xtask boot-test
  'lx_inkscape_batch$'`): `/bin/sh /lx/inkscape/batch.sh` runs `inkscape
  --export-type=png` on `user/lx/inkscape/in.svg`, its stderr (GTK's
  warnings, with a pid and a time) in `$HOME/inkscape.log`, then
  busybox's sha256sum of the PNG; its transcript is
  `user/lx/sh/lx_inkscape_batch.txt`, recorded in a fresh Ubuntu 26.04
  chroot (`mkchroot.sh ... inkscape`, Inkscape 1.4.3-0ubuntu2) as uid
  1000: `chroot --userspec=1000:1000 <dir> env -i HOME=<an empty home>
  PATH=/usr/bin:/bin BB= DIR=<a copy of user/lx/inkscape> sh <that
  copy>/batch.sh`, then `-- exit status 0`.
- Scenario `lx_inkscape`: `sh /lx/inkscape/gui.sh` opens a copy of
  in.svg over the session's Wayland display (its output in
  `$HOME/inkscape.log`); INKSCAPE_SCREEN checks the drawing's yellow on
  the canvas (`test-lx_inkscape.screen0.png`) and quits with Ctrl+Q. Its
  transcript (the exit status) is recorded on Ubuntu 26.04 with the same
  key, as GIMP's (weston on Xvfb, xdotool).
- The root "inkscape" is those runs' `strace -f -y` (`plan.py`, `rows.py`
  excluding the "gtk3", "x11" and "glibc" roots' files), with GTK's
  schemas and Inkscape's whole hicolor icon theme. Inkscape finds
  its own libraries through `$ORIGIN/..`: plan.py normalizes such paths.

### The WSL facade's tests (user/wsl_test, ROADMAP CT)

- `user/wsl_test` drives `%SystemRoot%\System32\wsl.exe` from outside
  (pipes, exit codes, UTF-16 output, the registry), so it runs
  unchanged on Windows; scenario `wsl` (`cargo xtask boot-test
  'wsl$'`), and `wsl_terminal`, a screen scenario: `wsl_test import`
  imports bb, then `wsl -d bb` runs in a console window where xtask
  types `uname -sr`, `ls /` and `exit` once the window is shown (keys
  before that are lost); its `screen3.png` is the terminal's picture.
  Host tests of wsl.exe's parts: `cargo test -p wsl` (`--lib` for
  clippy on the host: the program itself links Windows DLLs).
- The distribution is `target/wsl/bb-rootfs.tar` and `.tar.gz`
  (`xtask/src/wsl_rootfs.rs`, made from the busybox PREBUILT, an aarch64
  image's from `user/lx/bin/aarch64/busybox`, whenever a
  scenario ships them, deterministic). On Windows: copy both beside
  `wsl_test.exe`; without them, or with a `bb` or `bb2` distribution
  already there, it prints a SKIP line and touches nothing. Its `info`
  lines are what Windows answers where gala's answer is a guess
  (ROADMAP CT step 2).
- Pitfalls: `wsl --import` makes only the install directory itself (its
  parent must exist: WSL's one CreateDirectoryW); a command line after
  `--` reaches the shell as written (`;`, `>` and `$VAR` are the
  shell's), `--exec`'s arguments are split as CommandLineToArgvW does;
  ash's `\w` shows `/root`, not `~`, under this profile (the prompt
  marker the screen check waits for).

### The start menu's Linux distributions (ROADMAP LD step 7)

- Scenario `linux_menu` (`cargo xtask boot-test 'linux_menu$'`, about
  two minutes of run time under TCG): UEFI (the screen: on a headless
  desktop the test frame exists only once something brings the desktop
  up) with `wayland=on xwayland=on`, `linux_mirror=http://10.0.2.100`
  and `user/linux_menu_test`, which asks for the start menu's programs
  (bringing the desktop up), prints `linux_menu_test: ready` and follows
  the registry (the choices in HKCU\Software\gala\StartMenu, Ubuntu's
  Lxss registration, the tarball gone); LINUX_MENU_SCREEN clicks:
  collapse, expand, dismiss Alpine, install Ubuntu, its desktop, `exit`,
  its context menu's terminal and XTerm, Hide, and the menu's own context
  menu's "Show Linux distributions" (the test ends only after that, so
  the hidden section's screendump is taken before the guest ends). The screendumps are the
  states' pictures (`target/debug/test-linux_menu.screen<n>.png`,
  numbered from 0: 0 shown, 1 collapsed, 2 expanded, 3 Alpine dismissed,
  5 installing, 6 installed, 8 desktop started, 10 context menu, 13
  terminal, 17 application, 19 hidden). Its steps wait up to 300 s for
  their line (SCREEN_STEP_WAITS: the install).
- **The host serves the rootfs**: `linux_menu` is a HOST_PAGE_SCENARIO:
  10.0.2.100:80 is `cargo xtask serve-page` (QEMU's guestfwd runs it per
  connection), which answers a request whose last path component names
  a file of `XTASK_SERVE_DIR` with that file (the page otherwise).
  `linux_menu_rootfs` sets it to `target/linux-menu/` and makes there,
  each run, the suggestions' files by their URLs' names:
  `ubuntu-noble-wsl-amd64-wsl.rootfs.tar.gz`, a stand-in of
  LINUX_MENU_ROOT_SETS (the Linux roots "x11", "gtk3", glibc,
  libwayland-client and `user/lx/xdesktop` at /lx/xdesktop, with
  /etc/passwd, /root, /tmp: `wsl_rootfs::make_tree`), and
  `alpine-minirootfs-3.20.3-x86_64.tar.gz`, the busybox root. Each
  request is in `<iso>.serve.log` (added to the serial log). No real
  download: the kernel turns the suggestions' URLs into
  `<linux_mirror>/<file name>`.
- Reading a run: `desktop: start menu: linux <op> <name>: <command>`,
  `desktop: start menu: Linux distribution Ubuntu: downloading (n%)`,
  gala.exe's `gala: linux: Ubuntu: ...`, `wsl: Ubuntu: imported`,
  `wayland: listening in a distribution's tree too`, the session's
  `session: display :1 ready`; `events=window` has the `start menu`
  events (`linux install`, `linux progress`, `linux prefs`, ...).
- Pitfalls: the menu stays open during an install (a click elsewhere
  would close it); the progress step's check races nothing: serve-page
  sends 60% of the Ubuntu stand-in, then holds the rest until that
  step's pixels have passed (xtask writes `<iso>.serve.release`:
  HELD_DOWNLOADS), so the bar is seen mid-download under KVM as under
  TCG;
  the start button moves left by 24 pixels per window on the taskbar
  (the console window of the terminal stays after `exit`; the xterm's
  goes, which the Hide step waits for: `desktop: window 'xterm' left the
  screen`); the xterm's window shows before its shell runs, so `exit`
  is typed only once its pixels show dash's prompt (keys sent earlier
  reached Xwayland before the xterm had the X focus and were lost, and
  the xterm never ended); each move is relative to where the step
  before left the pointer. A distribution's processes run as the
  Windows user's Linux ids (uid 1000), so its `/etc/passwd` must name
  uid 1000: Xwayland refuses its own local clients ("Authorization
  required") when the user of the peer is unknown; the stand-in has the
  user `gala` as WSL's setup would add one. When the session fails,
  session.sh prints Xwayland's and twm's output (`session: ... failed`,
  then the log) on the serial log.

### The task manager (ROADMAP TM)

- Scenario `taskmgr` (`cargo xtask boot-test 'taskmgr$'`): UEFI with
  `user/taskmgr_test`, which imports the busybox distribution `bb`,
  runs `sh -c "sleep 600 & trap '' TERM; cat; echo cat ended"` in it and its own `busy`
  mode (a window and a spinning thread), checks GalaTasks' list and
  load, NtQuerySystemInformation's Windows-only list and `gala ps`,
  then prints `taskmgr_test: ready`; TASKMGR_SCREEN clicks its
  `frozen` window (whose thread never takes its input: 5 s later the
  test sees it "Not responding" and says so), opens Task Manager
  with Ctrl+Shift+Esc, clicks Performance and Details, then searches
  and ends `busy` (an app), `sleep` (SIGTERM), `sh` (ignores SIGTERM:
  SIGKILL after 3 s) and the `bb` heading (its tree), each step waiting
  for the program's line that the one before ended, and closes Task
  Manager with Alt+F4 (the test waits for that, so the last screendump
  comes before the guest ends). Screendumps:
  `target/debug/test-taskmgr.screen<n>.png` (1 Processes with the
  frozen window "Not responding", 2 Performance, 3 Details, then each
  victim's list filtered (4, 7, 10, 13) and its row selected (5 the
  app, 8 `sleep`, 11 `sh`, 14 the distribution's heading), 16 what is
  left).
- Host tests: `cargo test -p kernel --lib nt::tasks` (the layout),
  `nt::desktop` (Ctrl+Shift+Esc, the taskbar's menu, the tile), `cargo
  test -p taskmgr` (parsing, groups, sorting, search, CPU shares,
  formats, End task's targets). `cargo clippy -p taskmgr --lib --tests`
  checks the library on the host (the program links Windows DLLs).
- Reading a run: `desktop: Ctrl+Shift+Esc: Task Manager`, `desktop:
  start menu starts Task Manager: ...`, `tasks: pid N (Taskmgr.exe)
  lists the processes: ...`, `process: pid N (Taskmgr.exe) terminates
  pid M (...)`, `tasks: pid N (Taskmgr.exe) ends linux process M with
  signal 15: 0x00000000`, `... ends linux distribution (bb: 1
  process(es)): 0x00000000` (the process's name is its path's: System32's
  `Taskmgr.exe`); `events=process` has `tasks query`, `tasks end`,
  `process terminate` and `lx signal`.
- Pitfalls: Task Manager's window is at a fixed place (120, 40) so the
  clicks land; each End task step's search leaves the victim at row 1
  under its group's heading at row 0, so a new process whose name
  holds the searched text moves it (choose a search only the victim
  matches). With the target directory shared between worktrees, a
  concurrent build elsewhere can replace the uplifted DLLs that
  `export-tests` copies (`target/<triple>/release/<name>.dll`): check
  `git diff --stat user/bin` names only what the change touched, and
  build the changed programs into a scratch target (Disk space) to
  export them.

### The file explorer (ROADMAP EX)

- Scenario `explorer` (`cargo xtask boot-test 'explorer$'`): UEFI with
  `user/explorer_test`, which imports the busybox distribution `bb`,
  checks `\\wsl.localhost` paths (part A), shell32's namespace (part B)
  and the namespace's rest (part D: the desktop's own files, the
  Recycle Bin and a delete into it, property stores, context menus and
  data objects), registers `.galatxt` (HKCU\Software\Classes) to its
  own `open` mode, writes `C:\explorer.d\files\notes.galatxt` and prints
  `explorer_test: ready`; EXPLORER_SCREEN presses Win+E, types
  `C:\explorer.d\files` in the address bar, copies the file (Ctrl+C),
  clicks the navigation pane's Linux node, opens `bb` and its `tmp`
  (row clicks, Enter), pastes (Ctrl+V), finds the copy with the search
  and opens it (Enter: the association runs `explorer_test open
  <path>`, which writes `C:\explorer.d\opened.txt`); the test then
  writes `/tmp/live.txt` from Linux (`wsl -d bb -- ...`) and Explorer's
  `explorer: changed ...` line shows it noticed; the screen check opens
  the copy's Properties (Linux permissions), renames it (F2), shows the
  icon view, goes through "Change this program..." (Alt+Space, Up, Up,
  Enter; a request typed, Inspect over the address bar, Enter, the
  steps to the last card, Enter), and closes
  Explorer with Alt+F4 (the test waits for the window class
  `CabinetWClass` to go). Screendumps: `target/debug/test-explorer.screen<n>.png`
  (1 This PC, 3 the C: folder with the file selected, 5 Linux with `bb`,
  7 the distribution's root, 9 the copy found in `tmp`, 11 the Linux
  file listed live, 13 Properties, 15 the icon view, 18 the change
  request card, 20 Inspect's outline, 23 the "nothing was changed"
  card).
- Host tests: `cargo test -p shellns` (lists, parsing and display
  names, order), `cargo test -p explorer --lib` (rows, sorting, search,
  formats, the change flow's states), `cargo test -p kernel --lib nt::wslfs` and
  `nt::desktop` (Win+E). `cargo clippy -p explorer --lib --tests` and
  `-p shellns --tests` check them on the host.
- Reading a run: `desktop: Win+E: File Explorer`, explorer.exe's
  `explorer: navigate <parsing name> (<n> items)`, `explorer: copy
  ...`, `explorer: paste ...: ok`, `explorer: open <path>: started`,
  `explorer: changed <dir>: <n> items (+added) (-removed)`, `explorer:
  rename ...`, `explorer: properties ...`, `explorer: window menu`,
  `explorer: change: ...` (the card opened, inspecting, the part picked,
  the request on its part, each step, nothing changed, closed),
  `explorer: closed`; the ledger's `shell32.dll!IShellFolder::...` and
  `explorer.exe!...` lines are what the namespace or the program could
  not do; `UNC path` is a UNC path to a server other than WSL's.
- Part D runs on this host's real Windows too (build
  `explorer_test.exe` and run it), which is the oracle for every answer
  it checks; it uses the user's own Desktop and Recycle Bin, so it
  takes away the file it put on the Desktop and both files (`$R` and
  `$I`) of the item it deleted. Two of its answers are gala's own and
  say so (`info: ... differs from gala`): Windows has a Rename item
  whose canonical verb GetCommandString does not give, and an icon
  handler from GetUIObjectOf, which gala has not. Part D needs no WSL
  distribution; parts A and B do, so a differential run on a host
  without a `bb` distribution reaches part D only with parts A and B
  skipped.
- Pitfalls: QEMU's monitor cannot double-click (each press comes 0.75 s
  after the command before it): steps select with a click and open
  with Enter. The steps' positions assume C: is the only drive (the
  navigation pane's Linux node is row 4 with the C: folder's two
  levels expanded) and the distribution's root holds bin, etc, mnt,
  root, tmp (`mnt` exists once a Linux program has run: WSLg's runtime
  directory). Explorer's window is at a fixed place (100, 40) so the
  clicks land; each step waits for explorer's log line of the step
  before. The change flow's steps run on a timer: no screen check may
  wait for one of its middle steps (a screendump under TCG can take
  longer than a step), only for its last card. A path through `\\wsl.localhost` is case-sensitive below the
  share (Linux names), as on Windows.

### X11 programs (Xwayland, ROADMAP LD step 5)

- `xwayland=on` on the kernel command line gives display `:0`
  (ARCHITECTURE "X11 programs through Xwayland"); a scenario ships the
  Linux roots "x11" and "gtk3" with "wayland_client" and "glibc"
  (MODULE_SETS) and passes `DISPLAY=:0` in `lxenv=` (xterm also
  `SHELL=/bin/sh` and `PATH=/usr/bin:/bin`). Scenario `lx_xterm`.
- Xwayland's output and its children's (xkbcomp's warnings) are logged
  as `lx: pid N service: ...`, outside the test program's transcript;
  the program's transcript is `user/lx/<program>/<scenario>.txt`
  (xterm prints nothing and exits 0 when its shell does: checked with
  the host's Xvfb and `xterm -e sh -c 'exit 3'`).
- Bring-up: on the host, `weston --backend=headless --socket=wl-x`
  and `WAYLAND_DEBUG=1 Xwayland :5 -rootless -shm` show what Xwayland
  binds; `strace -f` of it the files and calls (xkbcomp through
  `/bin/sh -c`, `/tmp/.X5-lock` by link(2), the keymap in
  `$XDG_RUNTIME_DIR/server-N.xkm`). In gala read the `xwm:` and
  `xwayland:` lines, `events=wayland`, and the state dump's `xwm:
  window` lines (a window mapped with a surface but not shown waits for
  that surface on Xwayland's Wayland connection).
- Exploratory boots without xtask's screen checks:
  `cargo xtask iso --name N --scenario S qemu_exit <cmdline...>` builds
  the image outside the QEMU lock, then boot it under the lock with QEMU's
  monitor for `sendkey` (the lock is held only while it runs). A
  headless desktop (`presenter=test`) is not on QEMU's screen (a
  screendump shows the boot splash): read its frame with the monitor's
  `memsave <address> 4096000 "<file>"` at the address of the log's
  `presenter: test frame for session 1:` line (0x00RRGGBB rows, 1280 x
  800; the file name quoted, or the monitor refuses it).

## Program recipes

Third-party programs are either built reproducibly by a checked-in
script (the binary is checked in under `user/bin`; CI uses it and never
runs the script) or fetched as pinned releases (`PREBUILT`). Keep
downloaded files in their own directory and run them only inside QEMU.
Read the source of the exact version of an open-source program before
deciding what it does (tags: `git ls-remote --tags`; a sparse,
blob-less clone of one directory is quick).

### Go programs

`user/<name>/` with a `main.go` and `go.mod`, listed in `GO_PROGRAMS` in
xtask: built for windows/amd64 with the pinned toolchain (`GO_TOOLCHAIN`,
fetched by version; `-trimpath`, empty build id, so the binary is
reproducible and checked in under `user/bin`). Without `go` installed,
xtask uses the checked-in binary. Bring-up loop: run it
(`XTASK_EVENTS=all cargo xtask boot-test <name>` once it has a scenario,
or `cargo xtask screenshot run=<name>.exe`) and read the `ledger:` lines;
Go programs also print which DLL or procedure they could not find.

### Nginx

`user/nginx/build.sh` cross-compiles Nginx (pinned version and SHA-256)
with mingw-w64 (`apt install gcc-mingw-w64-x86-64`) into
`user/bin/nginx.exe`, reproducibly (fixed build directory, no debug
info, no link timestamp). Its configuration, page and placeholder files
(boot modules only create the directories they are in) are in
`user/nginx/` and shipped by EXTRA_MODULES entries with repository
paths. It runs with `-p C:/nginx/ -c conf/nginx.conf`; the image path is
then `C:\nginx\nginx.exe` and the loader looks for DLLs next to it, then
in System32. `cargo xtask screenshot run=nginx.exe
"args=-p%20C:/nginx/%20-c%20conf/nginx.conf"` shows it; `cargo xtask
serve nginx` serves it to a browser. Nginx relies on an accepted socket
inheriting the listener's non-blocking mode.

### TLS tests (Schannel)

`schannel_test` is a TLS client of Nginx (OpenSSL) inside the guest: the
scenario starts `nginx.exe` with `start=` and
`user/schannel_test/nginx.conf` (ports 8443-8449 on 127.0.0.1, so no
xtask network client is involved: 8443 the issued certificate, 8444
self-signed, 8445 expired, 8446 resumption from Nginx's own session
cache, 8447 client certificates, 8448 a revoked certificate, 8449 one
that is not), and the test retries its connect while Nginx starts. `/session` on 8443 and 8446 answers Nginx's
`$ssl_session_reused` ("r" resumed, "." not), `/client` on 8447
`$ssl_client_verify $ssl_client_s_dn`: what Nginx saw, the peer's
view of a check. On Windows, run-all.ps1 starts the same Nginx from a
prefix in TEMP and, as an administrator, imports the test CA into
LocalMachine\Root for the run (skipped otherwise). `nginx_tls` instead
uses the host's `curl -k` as the client. `winhttp_test` and
`wininet_test` (C, built with their `build.sh`; `wow64_wininet_test` is
wininet_test's source for x86) use the same Nginx, also
on plain HTTP (8080); a failed request names its step in the ledger
(`winhttp.dll!connect`, `wininet.dll!TLS handshake`, ...). Both DLLs run
on `user/http_client`: a change to the engine boots both scenarios.

- Host-test the engine first: `cargo test -p schannel_tls` runs both
  sides in memory (seconds, no QEMU); boot the scenario once those pass.
- Test certificates: `user/schannel_test/certs/make.sh` (host openssl
  3.0+; run it in place and commit the results; test data, not secret):
  a CA, an issued `localhost` certificate (ECDSA), an expired one
  (`openssl ca` sets a past validity, `x509 -req` cannot), a self-signed
  one, an RSA pair for the test's own server (`server-rsa.cer`/`.p8`,
  also used by the host tests), an ECDSA P-384 one for it
  (`server-ec384.cer`/`.p8`), a client certificate (`client.*`,
  ECDSA P-256, clientAuth), and the revocation set: `revoked.*` and
  `notrevoked.*` naming the CA's CRL at http://127.0.0.1:8080/ca.crl,
  and `ca.crl` listing the first (`sh make.sh crl` makes only these
  with the CA that is there). They are valid from the moment they are
  made: host tests use a fixed clock after that (`TODAY` in
  `user/schannel_tls/src/tests.rs`: move it when the certificates are
  made again). Regenerating changes every file and nothing in the tests'
  expectations.
- gala's machine root store is `C:\Windows\System32\gala\roots`: a
  scenario that needs a trusted root ships the CA there (an
  EXTRA_MODULES line). Without one, automatic validation gives
  SEC_E_UNTRUSTED_ROOT and the ledger says `crypt32.dll!ROOT store (no
  gala/roots directory)` (crypt32's ROOT store is what Schannel trusts).
  Full images (`cargo xtask iso`) also ship
  the public CA bundle there (`user/roots/public-roots.pem`); a scenario
  that wants it lists it (`pk_install_https`). To move to a newer
  bundle: `sh user/roots/update.sh <date>` (a release from
  curl.se/docs/caextract.html, its published SHA-256 checked), then the
  date and checksum in THIRD_PARTY.md and `cargo test -p schannel_tls`.
- The Nginx configuration also serves redirects for `winhttp_test` and
  `wininet_test` (`/redirect-rel`, `/to-https`, `/to-http`, `/loop`,
  `/post-307`) and `pk_install_https`'s release URL; Nginx's
  `absolute_redirect off` keeps a relative Location relative. A failed
  redirect names its reason in the ledger (`winhttp.dll!redirect:
  ...`).
- A failing handshake leaves `schannel.dll!ISC: <rustls error>` (ASC for
  a server) in the ledger with the SSPI status: read that first. A
  refused certificate also leaves crypt32's verdict,
  `crypt32.dll!SSL: CERT_E_UNTRUSTEDROOT` (or BASE, BASIC_CONSTRAINTS;
  CERT_E_EXPIRED, CERT_E_CN_NO_MATCH, ...) with the chain's
  CERT_TRUST_* error bits as detail (0x20 an untrusted root, 0x10000 a
  partial chain, 0x1 time, 0x8 a signature): Schannel and programs that
  check chains themselves (curl's `--cacert`, Go) leave the same line.
  A file of `gala\roots` or `gala\ca` crypt32 cannot decode is
  recorded as `crypt32.dll!machine store (a certificate or CRL that
  does not decode)`.
- Revocation: crypt32 looks for the issuer's CRLs in gala's CA store,
  `C:\Windows\System32\gala\ca` (a scenario ships its CRLs there with
  an EXTRA_MODULES line, as schannel_test does `ca.crl`), the caller's
  stores and hAdditionalStore, then among those already fetched in the
  process, and then fetches from the distribution points the certificate
  names (http only, over winhttp; nothing is fetched with a cache-only
  flag). A CRL at hand decides for a certificate that names no
  distribution point too, in either direction (measured): a point says
  where a CRL is published, not whether one that is there counts. A
  refused certificate leaves `crypt32.dll!SSL: CRYPT_E_REVOKED` (or
  CRYPT_E_REVOCATION_OFFLINE: 0x1000040 in the bits; or
  CRYPT_E_NO_REVOCATION_CHECK: 0x40, nothing said where to look and no
  CRL at hand covered it); the `crypt32.dll!revocation: ...` rows say
  what decided it and, where there was a fetch, which URL answered what
  (OBSERVABILITY "Missing-features ledger"). Schannel returns the
  CRYPT_E_* status itself (curl prints `CRYPT_E_REVOKED (0x80092010)`,
  exit 35).
- `revocation_test` is the fetching test, and needs nothing of the
  scenario: it runs its own HTTP server on 127.0.0.1:8460 over ws2_32
  and answers the distribution points of its own certificates
  (`user/revocation_test/certs/make.sh`, host openssl 3.x: four CAs,
  because a CRL once fetched decides for every certificate of its issuer
  afterwards, so a case that must see the fetch itself needs an issuer
  the cache has not seen; fixed validity 2025-2125, keys not kept). Its
  expectations were measured against this host's crypt32 one case at a
  time (`certutil -urlcache * delete` between runs, since Windows'
  retrieval cache is on disk and per user), and its cases run in a fixed
  order: moving one changes what the cache holds for the next.
- The chain engine's own tests are `cert_test`'s chain part
  (`user/cert_test/src/chain.rs`) with certificates made once by
  `user/cert_test/chain/make.sh` (RSA root, ECDSA P-384 intermediate,
  P-256 leaves; fixed validity 2025-2045, so the times in the test are
  fixed); its trust comes from an engine with hExclusiveRoot, so the
  test needs no change to Windows' root store; the same `make.sh` makes
  the CRLs of the revocation checks (`inter.crl` listing `revoked.cer`,
  an out-of-date `inter-old.crl`, `root.crl`), which `cert_test`'s CRL
  part (`user/cert_test/src/crl.rs`) uses too. Its keys are not kept: a
  new CRL means making them all again (the tests' expectations stay).
  Each part prints `cert_test: chain: <part>` (`cert_test: crl:
  <part>`) before its checks.
- SEC_E_INCOMPLETE_MESSAGE means the caller passes the same bytes again
  with more (schannel_tls keeps a count, `retained`); a rustls slice that
  still holds a partial handshake message must be the same buffer on the
  next call (the engine hands it the context's own copy). After a rustls
  error, do not call it with an empty buffer: it may still point into
  the last one (it panics).
- schannel.dll is 1.4 MB (rustls and RustCrypto): only processes that
  use Schannel load it, through secur32.
- **curl and Git** (`curl`, `curl_schannel`, `git_https`): unmodified
  PREBUILT programs run by busybox sh scripts (`user/curl/curl.sh`,
  `user/git_https/git.sh`) against the same Nginx, one labelled line
  with the exit code per step. curl.se's Windows build is LibreSSL
  only (CURL_SSL_BACKEND does nothing there: `curl -V` lists one
  backend), so the Schannel curl is Git for Windows' (PREBUILT
  `gitcurl`: curl.exe, its Schannel-only libcurl-4.dll and that DLL's
  imports, from PortableGit). curl prints Schannel's failures as
  `schannel: SEC_E_... (0x8009....) - <FormatMessage text>`: the SSPI
  status is the place to start (then the `schannel.dll!ISC:` ledger
  line). With `--cacert` Schannel's curl validates itself
  (SCH_CRED_MANUAL_CRED_VALIDATION, then crypt32's chain engine with the
  CA file as hExclusiveRoot and the remote certificate's hCertStore as
  additional store) and prints `schannel: CertGetCertificateChain trust
  error CERT_TRUST_...` (exit 60), then matches the host against
  CertGetNameString(CERT_NAME_DNS_TYPE, all names); curl.sh's `cacert`
  steps cover it (CA files in C:\gala). Git's dumb HTTP protocol needs only static files:
  `user/git_https/repo.git` is a bare repository after `git
  update-server-info`, cut to HEAD, info/refs, objects/info/packs and
  the loose objects (made with fixed author and committer dates, so the
  commit id in the scenario stays). To serve more, make it the same way
  on the host and check the files in.
- Resumption and client certificates are per credential handle: a test
  (or a program) that wants a resumed handshake keeps its handle, and a
  check that wants a full one takes a new handle (or
  SCH_CRED_DISABLE_RECONNECTS). A session made after a client
  certificate came with a new credential belongs to that credential.
  SECPKG_ATTR_SESSION_INFO says SSL_SESSION_RECONNECT; Nginx's
  `/session` must agree.
- SEC_I_INCOMPLETE_CREDENTIALS then a new credential runs the client's
  handshake again from its recording (schannel_tls `replay.rs`). If it
  fails, the ledger has `schannel.dll!ISC: General("the handshake run
  again differs")` (something rustls draws escaped the tape: a new
  source of randomness or time must go through it) or `General("a
  client certificate after a refused session offer: no replay")`. The
  host tests `incomplete_credentials_*` run it in memory, also with the
  server's flight a few bytes at a time.
- Schannel checks revocation when the credential asks
  (SCH_CRED_REVOCATION_CHECK_*: curl without `--ssl-no-revoke`). The
  scenarios' steps against certificates that name no CRL distribution
  point pass curl's `--ssl-no-revoke` and Git's
  `http.schannelCheckRevoke=false`: Windows has nothing to check those
  by. curl.sh's `revocation`/`revoked` steps (ports 8449/8448) check
  without it.

### busybox

`user/busybox/build.sh` rebuilds `user/bin/busybox.exe` (pinned
busybox-w32 commit, reproducible; the build directory
`/tmp/gala-busybox-build` keeps `busybox_unstripped.exe.map`, which maps
a faulting rip to a function). The `busybox` scenario runs a sh command
line; to try others, change its `args=` (percent-encoded). The script
scenarios (`busybox_files`, `busybox_script`) run checked-in scripts
from `user/busybox/` (boot modules in C:\gala); each prints one labelled
line per result. busybox is also the tool for looking at files on gala:
`run=a.exe,busybox.exe args=...,cat%20C:/dir/file` (gala's cmd has no
`type` or `&` lists).

### TinyCC

`user/tcc/build.sh` rebuilds `user/bin/tcc.tar` (pinned TinyCC commit,
reproducible): it compiles `tcc.c` as one unit with mingw-w64 and writes
`config.h` itself instead of running TinyCC's `configure` and `make`
(which would run third-party build scripts on the host);
`CONFIG_TCC_PREDEFS=0` makes tcc read `include/tccdefs.h` at run time
instead of a header generated by a host-built tool.

- `tcc` (`user/tcc/tcc.sh`, run by busybox sh): unpacks the archive with
  busybox's tar, builds the runtime library (`libtcc1.a`, the startup
  code) with that `tcc.exe` as win32/build-tcc.bat does, compiles
  `user/tcc/hello.c` and runs it (about 4 s in the kernel, 16 tcc runs).
  A program tcc builds imports msvcrt's startup functions
  (`__getmainargs`, `__argc`, `_controlfp`, `_XcptFilter`); tcc itself
  uses `_spawnvp`/`_cwait`/`SearchPathA` only for tools the scenario
  does not run.
- `tcc_self` (`user/tcc/self.sh`): tcc.sh, then TinyCC's sources
  (`tcc/src/tcc/` in the archive) compiled by tcc on gala into
  tcc2.exe, which builds hello.c and `user/msvcrt_test/main.c` (about
  7 s). main.c must build with both mingw's and TinyCC's headers
  (TinyCC's float.h lacks `_controlfp`; mingw's headers send `strtod` to
  libmingwex, so the test looks msvcrt's up).
- `tcc_make` (`user/tcc/make.sh`): builds `user/tcc/make/` (boot modules
  in `C:\gala\make`) with busybox's make, passing `CC=../tcc/tcc.exe
  CFLAGS=-B../tcc` so make's echoed commands are the same on gala and
  Windows; each step's lines carry the step's name (`build:`, `after
  touch:`, `again:`, `broken:`).

### Lua

`user/lua/build.sh` repacks the Lua 5.4.7 release into
`user/bin/lua.tar` (checked against lua.org's published SHA-256; nothing
is compiled on the host). The `lua` scenario (`user/lua/lua.sh`) builds
it on gala with Lua's own `src/Makefile`, overriding only its documented
settings (`CC`, `CFLAGS`, `AR=tcc -ar rcs`, `RANLIB=:`, `LIBS=` since
msvcrt has the math functions, `LUA_T`/`LUAC_T` with `.exe`), and runs
`user/lua/test.lua`. Expected lines come from Lua's and msvcrt.dll's
documented behaviour (compiling Lua on the host would be a third-party
build; Windows is the reference through `run-all.ps1`). test.lua avoids
output that depends on the script's path (`error(msg, 0)`) and exact
decimal ties (C runtimes round them differently).

### SQLite

`user/sqlite/build.sh` fetches the SQLite amalgamation zip (checked
against sqlite.org's SHA3-256) into `user/bin`; the `sqlite` scenario
unzips it on gala, compiles it with tcc and `user/sqlite/sqlrun.c`, then
runs `test.sql` and `reopen.sql` (expected lines computed with Python's
sqlite3 module on the host: same SQL, another SQLite version). TinyCC's
Windows headers and `.def` files are older than SQLite needs: `tcc
-impdef` makes kernel32.def from the system's kernel32.dll, and
`tcc_win.h` (force-included) declares GetTickCount64. The last step runs
two writers at once (busybox `&` and `wait`); to see whether they really
contended, run with `XTASK_EVENTS=syscall,process` and count NtLockFile
results per process (STATUS_LOCK_NOT_GRANTED 0xc0000055 is a retry).

### Prebuilt programs

Unmodified releases (Caddy, the JDK, .NET, PowerShell, FileZilla, FlaUI,
...) are not kept in the repository: the `PREBUILT` table in xtask pins
each one (URL, SHA-256, the files used), and a scenario module path
`target/prebuilt/<name>/<file>` makes xtask download, check and unpack
it on first use.

- A release that is a single file (busybox.net's static Linux
  `busybox`) names only that file as its one member, the URL's last
  component: the download is kept as it is.
- Unpackers: unzip for zips (`apt install unzip`; a fresh Ubuntu, WSL's
  included, has none, and the prebuilt fails to spawn it), msitools'
  `msiextract` for an MSI (`apt install msitools`), 7-Zip (`7z` from
  7zip) for a `.7z` archive (mesa-dist-win's; members are file
  paths such as `x64/opengl32.dll`), an NSIS installer or a 7-Zip
  self-extractor, and for a Chocolatey `.nupkg` the installer in
  its `tools/` unpacked with 7-Zip; a nuget.org `.nupkg` (a library
  package: FlaUI) is a plain zip, its members paths such as
  `lib/net8.0-windows7.0/FlaUI.Core.dll`; a Debian package (`.deb`:
  Ubuntu's glibc, weston, libwayland-client, libffi) is unpacked with
  `dpkg-deb -x`, its member files (`usr/lib/x86_64-linux-gnu/libc.so.6`)
  moved up by their names; a member that is a symbolic link (a
  library's soname, `libffi.so.8`) is its target under the link's name.
  Take a .deb's SHA-256 from the release's signed `Packages` index
  (`dists/noble/<component>/binary-amd64/Packages.gz`). One fetch runs at a time
  (ISOs are built in parallel), and a `.unpacked-<sha256>` marker makes
  an interrupted unpack run again. An unpack (no marker for the pinned
  checksum and selection: a new version, changed members, an interrupted
  run) starts by clearing `target/prebuilt/<name>`, so an older
  release's files never stay beside the new ones.
- `members` are unzip patterns (`*` crosses `/`), `excludes` unzip `-x`
  patterns; the marker includes a hash of both, so changing them unpacks
  again. For an MSI, members are directories of the installed layout,
  each moved to `target/prebuilt/<name>/<last component>`, and excludes
  are paths removed after that; for 7-Zip archives members are
  directories.
- A pinned release can vanish upstream (SourceForge dropped FileZilla
  3.69.3's installer): pin a release through a source that keeps old
  versions, such as Chocolatey's package of the official installer
  (FileZilla Client and Server), and change the pinned version when it
  goes; a package carrying a 32-bit and a 64-bit installer is unpacked
  from the 64-bit one (by name: `win64`/`x64`). Copy a fetched
  `target/prebuilt/<name>` aside first to compare against the new
  version (the re-pin clears it).
- **Large programs**: a module path ending in `/`
  (`target/prebuilt/jdk/jdk-21.0.5+11/`) ships the whole tree as
  `C:\<dir>` with its subdirectories, packed into one USTAR archive
  (`boot/<dir>.tree.tar`, module string `tar:<dir>`) that the kernel
  unpacks into its ramfs in place (`kernel/src/fs/tar.rs`): Limine panics
  with "Memory map exhausted" with a few hundred modules. `run=` finds a
  program inside an archive by file name, or by its path when the name
  has a `/`, in the archive or below C: (`run=cmd/git.exe`: MinGit has
  two git.exe; `run=git/usr/bin/bash.exe` when each directory is its own
  archive). Scenarios that ship the same large set share it through
  `MODULE_SETS`.
- **A program's own configuration** lives under `user/<program>/` (e.g.
  `user/filezilla_server/fzs`): a directory module (`dir/` path) becomes
  a tree on C:, read-only unless its directory is in `WRITABLE_TREES`
  (programs that rewrite their settings need that). To see the
  configuration a program writes by default, run it and then `cat` the
  files with busybox.
- **Java**: a crashing JVM writes `C:\hs_err_pid<N>.log` (registers, the
  faulting address, the thread's stack, the memory map); the boot option
  `dump=C:/hs_err_pid4.log` (comma-separated, percent-encoded paths;
  a directory gives every file below it) prints such files to the
  serial log as `dump:` lines once the `run=` programs have ended -- a
  run cut short by a timeout gets the same files from its state dump
  instead, that dump's last step -- and a
  failed scenario's dumped files are written back out under
  `target/failed/<name>.dump/` (OBSERVABILITY "Guest files"). The Java
  scenarios have it, so a crash's report is in `target/failed/<name>.log`;
  any program that writes its own log (ODT's setup.exe: `office_install`)
  should get one. ODT writes `C:\Users\Public\<MACHINE>-<date>.log`
  (UTF-16, tab-separated) until it has read the configuration's Logging
  path, so the scenario dumps `C:/Users/Public` too; its `Unexpected`
  and `Non Task Error` lines say why it stopped (`MRO::LoadFromVCab ...
  InvalidSignature (HR:0x800B0003)` was the cabinet's trust).
- **The last ledger lines are not the cause.** What a program does on
  its way out shows up last: ODT's slc.dll, SetSystemFileCacheSize and
  NtSetSystemInformation came after its log's "Bootstrapper Finished"
  (telemetry at exit), the cabinet's rejection before it. Read the
  program's own log, or the events up to the first error path, before
  filling the last gap.
- **office_install's run time.** Under TCG (no KVM, the agent sandbox)
  the run takes about 90 s before the Click-to-Run client starts and
  its download about 1650 s more; with KVM (CI's boot runners) it is a
  fraction. Its service (the second OfficeClickToRun.exe) logs to
  `C:\Windows\Temp\GALA-*.log`, the client and setup.exe to
  `C:\Users\Public`; read both with `cargo xtask disk-files` from the
  kept image. Pass `XTASK_EVENTS=net` for each connection's bytes
  (`tcp close` lines). For what happens after the download, start the
  event stream late (`XTASK_EVENTS=syscall,file,process,image,thread
  XTASK_CMDLINE=events_from=1950 XTASK_TIMEOUT=2700`): the whole run's
  system calls would be gigabytes; the service's `file` and `key` events
  (opens with their names and statuses) and its calls up to a logged
  error say which call failed (a `GalaRecordMissing` of FormatMessage
  right after names the Win32 error the program is formatting). The
  image takes about 4.5 GB on the host: with less free, a symbolic link
  from `target/debug/test-office_install.disk.img` to a file in
  `/dev/shm` holds it in memory (xtask writes through the link).
  `XTASK_REUSE_DISK=1` boots the kept image again, but setup.exe's second
  run takes another path (the client finds its earlier install and its
  service fails to initialize its orchestration), so it is not a quicker
  reproduction of the first run's later stages.
- **A run that slows down as it goes** (the same work taking longer
  each minute, every process at once): look for kernel work that grows
  with what was ever made rather than what exists. The NMI state dump's
  backtraces show where the CPUs are; `stats: threads` and the dump's
  `sched: M threads ... in S slots` show the scheduler's table (it was
  the cause in office_install: 9000 dead threads' records walked at
  every tick).
- **.NET**: the ledger first, then `XTASK_EVENTS=syscall,image,fault`.
  CoreCLR's own source (dotnet/runtime, MIT) says what it expects of the
  OS (read only, as any application's documentation).
- An unhandled exception's code and address are in the ledger;
  `XTASK_EVENTS=image` gives each image's base and size to map them.

### Win32-OpenSSH (sshd)

The sshd scenarios (`sshd_server`, `sshd_shell`, `sshd_sftp`,
`sshd_scp`, `sshd_forward`, `sshd_client`, ...) run Win32-OpenSSH; "SSH
into a running gala" says how to log in.

- As SYSTEM (and with `-d`) sshd and ssh-keygen log to the system log
  (ETW), not the console: pass `-e` to sshd for stderr. The scenarios tee
  `sshd.log` / `sshd-session.log` to the serial log (`logtee:` lines).
- Its source (github.com/PowerShell/openssh-portable, BSD-licensed; not
  Windows source) says what it expects of an API, for example
  `contrib/win32/win32compat/pwd.c` (accounts must be SidTypeUser; home
  from ProfileList). Read the shipped tag (`v9.8.3.0`), not
  `latestw_all`: the branch waits for sshd-session in `sshd -d`, 9.8.3
  exits with 255 right after spawning it.
- Win32-OpenSSH does not create %ProgramData%\ssh\logs (an installer
  does: the scenarios ship a placeholder file there); it runs subsystems
  and commands through DefaultShell with the command quoted, so
  sftp-server.exe must be on the shell's PATH (a copy in System32), and
  so must scp.exe for legacy scp (`scp -O` runs `scp -t`/`scp -f` there;
  it imports shlwapi); an ssh client without a tty asks for a 0 x 0 pty
  (conhost then uses 80 x 25).
- With DefaultShellEscapeArguments 0 sshd runs `busybox.exe sh -c
  "<command>"`: a command xtask sends must not contain double quotes
  (quote a path with spaces in single quotes, as `sshd_client` does).
- Host-side checks of times: the host's own file moves under the test
  (relatime updates the access time of a file read whose access time is
  older than its modification time), so `scp_client` sets the times
  again before each upload.
- Forwarding tests need no host port: `ssh -L` forwards from a Unix
  socket in the client's directory, `ssh -R` to an echo server xtask
  binds on port 0; the far end inside gala is `sshfwd_test`.
- Its sockets (`contrib/win32/win32compat/socketio.c`) keep one
  overlapped WSASend with a completion routine pending, of up to 70 KiB
  (more than a gala socket's send buffer), report it as written, and a
  channel calls shutdown(SD_SEND) as soon as its own buffer is empty:
  the FIN must follow that send (ARCHITECTURE "AFD"). A short
  `sshd_forward` stream: the verdict says which leg lost bytes
  (sshfwd_test checks the pattern as it arrives and says how much it
  served), and the `tcp shutdown`/`tcp close` events (`events=net`, on in
  the scenario) count each loopback connection's bytes at both ends;
  `afd send failed` names a send that never finished.
- Each process's console-control handler thread logs how late it took a
  Ctrl+C (`took Ctrl+C N late`, from 250 ms on).

### FlaUI (UI Automation tests in .NET)

`user/flaui_test/` holds a C# test (`FlaUITest.cs`) and the program it
drives (`target.c`, a Win32 window with a button, an edit and a check
box). `build.sh` builds both into `user/bin` (`flaui_test.dll`,
`flaui_target.exe`; reproducible): mcs compiles against .NET 8's
reference assemblies (Microsoft.NETCore.App.Ref, which the script
fetches with its checksum into `target/prebuilt/dotnet-ref`) and the
FlaUI assemblies xtask fetches (PREBUILT `flaui-core`, `flaui-uia3`,
`uiautomation-interop`; run `cargo xtask boot-test flaui_test` once
first, which fetches them and then fails if the test is not built).

Building and running:

- mcs cannot compile against the runtime's own assemblies
  (`shared/Microsoft.NETCore.App/8.0.33`): System.Private.CoreLib's Span
  has ref fields, which mcs's metadata reader rejects. The reference
  pack declares them with dummy fields. Mono's own mscorlib does not
  work with FlaUI either (FlaUI's types come from System.Runtime, and
  mcs would see two System.Objects).
- mcs (C# 7-ish) rejects nullable reference annotations (`Window?`);
  a type forwarded to an assembly not in build.sh's reference list
  (System.Threading.Thread) needs that assembly added there.
- A new test is a new `.cs` (or a new program in the directory) next to
  FlaUITest.cs; its scenario runs `dotnet.exe C:/gala/<name>.dll` with a
  `<name>.runtimeconfig.json` and the FlaUI assemblies in the `dotnet`
  module set (EXTRA_MODULES), as `flaui_test` does.
- On Windows: `dotnet flaui_test.dll` in a directory holding the test,
  its runtimeconfig, `flaui_target.exe` and the three FlaUI assemblies.
  run-all.ps1 skips `flaui_target.exe`, which would wait for its window
  to be closed.
- When FlaUI throws, the test prints the exception with its stack
  (`flaui_test: exception:`), which names the
  Interop.UIAutomationClient method; `UIAutomationCore.dll!...` ledger
  lines name gala's missing methods (E_NOTIMPL becomes
  NotImplementedException in .NET).

**Screen tests on FlaUI** (`filezilla_flaui`, FileZillaFlaUI.cs, is the
example): a C# program next to FlaUITest.cs, built by the same build.sh
(add a `build` line), shipped through the `dotnet` module set plus the
program's own: list the scenario twice in MODULE_SETS
(`("filezilla_flaui", "dotnet")`, `("filezilla_flaui", "filezilla")`).
The scenario starts servers with `start=` and runs `dotnet.exe
C:/gala/<test>.dll`; the test launches the program itself
(Application.Launch) so it can wait for it to end. No screen is needed
(BIOS boot, `noscreen`): windows exist and are driven without being
shown, several times faster than the pixel version.

Writing one:

- Find controls by what a tester sees: ControlType and Name (a field's
  Name is its label's text, `ByName("Host", MatchSubstring)`), not
  AutomationId when the program numbers its controls itself (wx's ids
  are negative pool ids, many 5999).
- Dialogs are owned windows: children of the window that owns them
  (`main.FindFirstChild(cf => cf.ByControlType(Window))`), not of the
  desktop. Answer them in a loop with a deadline, as they come.
- Invoke, Expand and SetValue return before the program has acted: wait
  for the effect with `Retry.WhileNull`/`WhileTrue` (a dialog gone, a
  list item there, a menu open), never with fixed sleeps.
- An element can go between two reads (a dialog closing after OK, a
  pane the program rebuilds): FlaUI then throws ElementNotAvailable
  (COMException 0x80040201) from the second read, on Windows too. Wait
  for a dialog to go with a check that treats the exception as "gone"
  (the test's `Showing`), and catch it in polling loops.
- On failure print the tree (the test's `Dump`: control type, name,
  automation id, class for a few levels).
- Close a window with `window.Close()`: FlaUI invokes the title bar's
  Close button (AutomationId "Close", WM_SYSCOMMAND SC_CLOSE posted), so
  it returns before the program has acted; wait for `app.HasExited` or
  the window gone. Window/Transform calls need a top-level window with a
  caption: SetWindowVisualState(Maximized) on a window without
  WS_MAXIMIZEBOX is UIA_E_INVALIDOPERATION (InvalidOperationException),
  Move on a maximized one too.
- A window's first UIA child is its TitleBar (no HWND): count a window's
  controls with a NativeWindowHandle condition, or by ControlType, not
  by position among all children.
- Grids: FlaUI's AsGrid works on a report-view list view (cells are the
  items' children, so FindAllDescendants on a big list visits a cell per
  column too; search children of the list where you can).
- Events (FlaUI's Register*Event): the handlers run on
  UIAutomationCore's event thread, not the test's: collect what they see
  in a ConcurrentQueue and wait for it with Retry (flaui_test's
  `Event`); register before the action that raises the event (an Add
  returns once the event thread's hook is in place). They come from
  WinEvents that user32 and comctl32 raise: an event a control does not
  raise never comes (ARCHITECTURE "Windows across processes: WinEvents"
  lists them).
- A native thread that calls into .NET COM objects (a handler) must be
  in an apartment (CoInitializeEx), or the call fails with
  CO_E_NOTINITIALIZED (0x800401F0) and the handler never runs.
- A UIA call on another process's element is a sent message to it
  (SendMessageTimeout with SMTO_ABORTIFHUNG and the TransactionTimeout,
  as on Windows): if the program's thread is not pumping, the call waits
  up to the TransactionTimeout (20 s by default) or 5 s once the program
  counts as hung, then reads empty (ledger line
  `UIAutomationCore.dll!SendMessageTimeout(timed out)`).

Implementing what FlaUI needs (gala's UIAutomationCore, user32):

- FlaUI reads every property with GetCurrentPropertyValueEx(id, TRUE)
  and compares the result with ReservedNotSupportedValue by reference: a
  property UIAutomationCore cannot answer must be the not-supported
  value, not VT_EMPTY, or FlaUI converts null and throws.
- A property whose value is an element or element array
  (SelectionContainer, Selection) is VT_UNKNOWN holding our element /
  IUIAutomationElementArray object: FlaUI casts the RCW to the interface
  (QueryInterface), so those objects must answer it.
- Driving another process's list view: LVM_* messages are not marshaled
  across processes (they are above WM_USER, on Windows too); pointers in
  them must be in the list's process (`items.rs`'s `Buffer`). LB_/CB_
  messages are marshaled by user32 (`foreign::send_remote`): pass local
  pointers.
- user32 calls on another process's window that change it
  (SetWindowPos, menus) go there as a message user32 answers itself
  (GALA_SETWINDOWPOS, GALA_MENU, in the system range below WM_USER); a
  new one needs its buffer marshaled in `foreign::send_remote` and an
  entry in `carries_pointer` (it cannot be posted), and its answer in
  `SendMessageW` before the window procedure.

### Third-party code on the host

Two kinds of downloaded code, two places:
- **Test subjects** (the Windows and Linux programs gala is tested with:
  Chromium, busybox, installers, servers in the guest) run inside gala:
  their behaviour on gala is the point, and most cannot run on the host
  anyway.
- **Host-side tools** that drive or serve a test (WPT's `./wpt serve`,
  the host's curl, ssh, psql) may run on the host when they come from a
  well-known source, are pinned (a commit or a checksum, fetched by
  xtask) and are recorded in THIRD_PARTY.md, as wptserve is.

### Chromium (BR)

`chromium_wpt` (PENDING; web-platform-tests through ChromeDriver,
`xtask/src/wpt.rs`) runs WPT's own server on the host (`./wpt serve`
in `target/prebuilt/wpt`, HTTP/2 off, ports 8000, 8001, 8443, 8444, 8666
and 8889; its first start makes a Python virtualenv with its pip
packages; its log is `target/wpt/wptserve.log`). WPT's host names must
resolve to the loopback first: `cd target/prebuilt/wpt && ./wpt
make-hosts-file >> /etc/hosts` (the run says so when they do not). The
guest reaches it as 10.0.2.100 on those ports (QEMU runs `xtask relay
<port> <log>` per connection; each logs two lines in `target/wpt/relay.log`,
keyed by the relay's pid: `open` with its start, then its start and end
(host epoch seconds with ms, as ChromeDriver stamps its log, and UTC),
bytes each way and how each side ended in order, or why it could not
connect; an `open` without its second line never ended) and Chromium maps web-platform.test and its subdomains
there (`--host-resolver-rules`); our testharnessreport.js replaces the
tree's (the file WPT leaves to vendors). The session also passes
`--enable-experimental-web-platform-features` and
`--enable-blink-test-features`, which wptrunner passes whenever it is
not told otherwise (`browsers/chrome.py`), so every run on wpt.fyi has
them: without them Chromium 159 splits a qualified name at every colon
and 20 `dom/nodes` subtests fail that pass there, a difference in the
flags and not in gala. A flag wptrunner passes and we do not is the
first thing to suspect when a test fails only here. Each test waits for its
results as long as testharness's own timeout allows, times 4, plus
20 s; a test without results is a TIMEOUT whose message says what the
page was doing (its URL, an error page's being chrome-error://,
readyState, title, whether testharness.js ran, each fetched resource
with its status). Before the VM boots, the run checks the path: it
refuses to start when something already listens on a WPT port (a
stale server would answer for this tree), and runs the relay as QEMU
will, failing at once unless our testharnessreport.js comes back. The
server runs in a process group of its own, ended as a whole (its
servers are child processes that outlived the parent). A test whose
load gets no answer first asks the guest for a state dump (`nmi`
through QEMU's monitor; read-only: the `statedump:` lines in the
serial log show each thread's system call and wait at the hang), then
ends its session and the run goes on in a new
one, its Chrome on a profile directory of its own (`C:\tmp\chrw-<n>`,
as wptrunner starts each browser: the old Chrome may still be exiting,
and a new one on its profile would hand over to it and exit); if none can be made, the rest are SKIP ("not run: ...") in
the report, which is written either way. `XTASK_WPT_FILTER=<substring>` and
`XTASK_WPT_LIMIT=<n>` narrow the run (`XTASK_WPT_LIMIT=5 cargo xtask
boot-test 'chromium_wpt$'`, about 3 minutes); xtask fetches WPT_COMMIT
into `target/prebuilt/wpt` with the host's git. Each test's line
(`xtask: wpt: /dom/nodes/X.html: OK 9/9`) and the summary are in the
run's serve log (`target/debug/test-chromium_wpt.serve.log`, appended to
the scenario's log), the run as `target/wpt/wptreport.json` (wptrunner's format, what wpt.fyi
takes: `run_info`, each test's status, duration and subtests).
`cargo xtask wpt-compare` compares that report with wpt.fyi's pinned
reference runs (Edge 159 on Windows first, Chrome 159 on Linux; the
search API through the host's curl): per-test passes, the totals, and
every test that passes fewer subtests on gala than on Edge with gala's
first failing subtest (`target/wpt/compare.txt`).

`chromium_uia` (a UIA client over Chromium's accessibility tree:
user/uia_chromium_test, built by its build.sh) prints each step with
its time (`uia_chromium_test: link found (147659 ms)`); when the link
is not found it prints the window's element tree four levels deep
(`uia_chromium_test: tree <control type> "<name>"`) before failing.

`cargo xtask galavm-test --release chromium_site` opens a real site in
Chromium's window, `https://example.com/` or the one `XTASK_SITE` names,
over the host's internet. It is there to be looked at and for its ledger
rows: nothing ends it but `XTASK_TIMEOUT`, so its verdict says nothing.

`cargo xtask boot-test chromium_version` (PENDING; PREBUILT `chromium`:
370 MB download, ~430 MB unpacked, a 430 MB ISO per run: delete
`target/debug/test-chromium_*.iso` after a failed run). A run takes
about a minute under TCG. Read, in order:

- Chromium's own log lines in the serial log: `[pid:tid:date:LEVEL:file:line]`
  (`--enable-logging=stderr`; the scenario's `dump=` adds
  `debug.log` beside `chrome.exe` and the profile's `chrome_debug.log` when they
  exist). Exit status 0xffff7001/7002 follows a FATAL; 21 is
  CHROME_RESULT_CODE_PROFILE_IN_USE (the process singleton: its mutex and
  lock file).
- `delay_load_failure_support.cc ... NOTREACHED`: a delay-loaded
  function or DLL is missing; the ledger's `missing export`, `stub
  refused` or `missing dll` line names it. chrome.dll delay-loads most
  of what it uses, and `gala_stubs` stubs are invisible to
  GetProcAddress, so a stubbed delay import fails the same way -- under
  `stub refused`, which says the export is there and the body is not. Rather than one function per run, list them
  all: `python3 -I tools/import_survey.py target/x86_64-pc-windows-msvc/release
  target/prebuilt/chromium/chrome-win/chrome.dll` prints every import
  (static and delay-loaded) gala's built DLLs lack or have only as stubs,
  API set names resolved as the loader resolves them.
- Imports by ordinal (`#N`) need the ordinal pinned in the DLL's
  build.rs (`/EXPORT:name,@N`, the number checked in Wine's .spec, not
  recalled): an unpinned DLL numbers its exports arbitrarily, so `#N`
  binds to an unrelated function and the survey cannot tell. An
  ordinal below the highest pinned one that names nothing is an RVA-0
  slot in the export table: the loader treats it as missing (ledger
  `dll!#N`), so a crash at `<dll>+0x0` is not that symptom any more.
- A `Check failed` with an unresolved backtrace (`Symbols not available.
  Dumping unresolved backtrace`): symbolize it (below). chrome.dll is
  mapped at its system-wide alternative base, the same every run
  (`XTASK_EVENTS=image` gives it: 0x3ff7eb500000 so far); a frame's
  address in it is `address - base + 0x180000000` for llvm-symbolizer.
- `XTASK_EVENTS=syscall,image,fault,file,process,thread`: the `file`
  category (`"ev":"open"`, path, handle, status) shows each open, which
  `syscall` events cannot (their arguments are pointers).
- A crash report's `module+offset`: symbolize it with the snapshot's own
  PDBs (symbols are not disassembly: CLEAN_ROOM allows reading
  Chromium's source, and the PDB names the source line). The revision is
  pinned partly because its `chrome-win32-syms.zip` exists (922 MB): fetch
  only the member you need, `python3 -I tools/zipmember.py <the zip's URL>
  chrome-win32-syms/<module>.pdb target/prebuilt/chromium-syms/<module>.pdb`
  (HTTP range requests): chrome_elf.dll.pdb is 30 MB, chrome.exe.pdb 40 MB,
  chrome.dll.pdb 2.6 GB (about 900 MB downloaded; mind the 2 GB disk
  floor, and delete it when done). Put the PDB next to a link to the
  module and run `llvm-symbolizer --obj=chrome.dll 0x<ImageBase + offset>`
  (ImageBase 0x180000000 for the DLLs, 0x140000000 for chrome.exe); the
  first query loads the PDB (seconds).
- Crashpad's termination codes: 0xffff7001 the client found no handler
  and ended itself, 0xffff7002 the handler could not snapshot the
  crashed process (its reads of the process failed), 0xffff7003 a dump
  was asked of a client never registered.
- Chromium's source (github.com/chromium/chromium; crashpad on
  chromium.googlesource.com) says what a function expects: read it as
  documentation, as for any program.
- A `CHECK` in Crashpad's handler kills only the handler (the browser
  logs "crash server did not respond" and goes on until it needs it).
  The handler re-runs chrome.exe as a child with an inherited handle
  list, so child-process and handle-inheritance bugs show there first.

### Installing software (`gala install`, ROADMAP PK)

- **The logic** is `user/galapkg`, tested on the host: `cargo test -p
  galapkg` (seconds; `cargo xtask test` runs it with the unit tests).
  Its install tests run against `user/pk_install_test/source` through an
  in-memory machine and make every mutating call fail in turn: a new
  step in the transaction gets that coverage for free, so add steps
  through `install::Tx`, never with a bare `Host` call.
- **The test packages** are made by `python3 -I
  user/pk_install_test/make_source.py` (zips of `user/bin/hello.exe`,
  SHA-256s written into the manifests; `export-tests` reruns it).
  `manifests/b`, `manifests/h` and `manifests/j` are real winget-pkgs
  manifests (leave them; THIRD_PARTY.md).
- **Installer packages (Inno, NSIS, exe; `install::exe`)**: the NSIS
  test installers are built from `user/pk_install_test/nsis/pknsis.nsi`
  by make_source.py with `makensis` (`apt install nsis`; Debian's package
  has the `amd64-unicode` stubs, so `Target amd64-unicode` gives an x64
  installer, which gala can run: there is no WOW64 for 32-bit ones; it
  has no amd64 plug-ins, so the script uses none). The build is
  reproducible for one makensis and not across versions, so a host whose
  nsis is not CI's image's (Ubuntu 26.04's 3.10-2 against 24.04's) makes
  other bytes and `export-tests` rewrites the installers and the SHA-256s
  in their manifests: that belongs to no change, so restore
  `user/pk_install_test/source` (or export in the image: `cargo xtask
  docker-test`) rather than committing it. Restore only the installers
  nsis built and the SHA-256s in their manifests, never the whole tree:
  a change to ntrt rewrites every zip around `user/bin/hello.exe`, and
  restoring those leaves the manifests' hashes describing the zips that
  are gone, which `cargo test -p galapkg` reports as a `HashMismatch`
  and a PkHello that installs other bytes than `user/bin/hello.exe`. Without makensis the checked-in installers are written
  back from the working tree unchanged, so `export-tests` leaves the same
  bytes either way (make_source.py removes and remakes `source/installers`
  on every run, so keeping them means writing them back, not skipping
  them; it stops with a message if one is missing and it cannot build it).
  Third-party installers are test subjects: they run inside QEMU (see
  "Third-party code on the host"). The
  boot test is `cargo xtask boot-test pk_install_nsis`; a missing import
  of the installer stops its load before anything runs (exit 3/4 with
  the ledger naming it). The Fake host in `install/tests.rs` plays the
  installers (`run`), the NSIS uninstaller's late removal (`sleep`) and
  an Inno Setup installer (`inno_registers`).
- **Machine scope** is `cargo xtask boot-test pk_install_machine`
  (`pk_install_test machine`, booted `as=system`: SYSTEM is an
  administrator, the boot user is not, and the zip run checks the boot
  user's refusal, exit 6). Host tests: `cargo test -p galapkg
  machine_scope`. The install log says which layout and whether the
  caller was an administrator (`layout scope=`, `elevation`, `error
  requires-admin`).
- **A real Inno Setup installer** is `cargo xtask boot-test
  pk_install_inno` (about 30 s): Inno Setup 7.1.1's x64 installer (PREBUILT
  `innosetup`, put in the snapshot's `installers\` mirror by
  EXTRA_MODULES) with winget-pkgs' manifest
  (`manifests/j/JRSoftware/InnoSetup/7/7.1.1`, real: leave it). Inno's
  own log (`/LOG`, under `%LOCALAPPDATA%\gala\logs`) is teed into the
  serial log, and on a failure its last lines are in the install log
  (`setup-log:`). Before booting, list what Setup imports that gala
  lacks: `python3 -I tools/inno_setup_exe.py
  target/prebuilt/innosetup/innosetup-7.1.1-x64.exe <dir>/setup.tmp`
  (the program the loader unpacks to `%TEMP%\is-*.tmp`; never run it),
  then `tools/import_survey.py` on it. A delay import that is missing
  or only a stub ends Setup with 0xc06d007f (the ledger's `missing
  export` names it); Inno's source (github.com/jrsoftware/issrc) says
  what Setup expects of Windows, read as documentation (as CoreCLR's).
  Setup reports most failures in its log and goes on ("Defaulting to OK
  for suppressed message box" after an "Exception message:"), so a
  passing run can still skip steps: read the serial log's teed setup
  log for those, and the ledger. Setup's second stage
  (`<installer>.tmp`, run again by the first) is the one that installs;
  a Delphi exception naming a Windows error code (Setup's "System
  Error. Code: 1410") is the last error of the call that failed, and
  `XTASK_EVENTS=window` shows the windows the VCL made up to it (the
  next one is the control whose creation failed). A program Setup runs
  (`[Run]`: `ISIDE.exe /assoc`) that fails says why in a message box,
  which gala's user32 writes to the program's standard error: nowhere,
  for Setup's child. Setup logs only the exit code; run the program
  again from the test, with its output captured, as `inno_test` does
  when the `.iss` association is missing.
- **A vendor installer exits with an odd code and no ledger line**:
  boot with `XTASK_EVENTS=syscall,image` and list the installer's system
  calls (its pid from the `image` event; skip the memory calls and the
  reads): the failing one is usually near the end. NSIS exit codes: 1
  cancelled, 2 aborted (an error, silently in /S mode). The events file
  is large (18 MB for pk_install_nsis): delete it afterwards.
- **The boot test** is `cargo xtask boot-test pk_install_zip`; a failed
  run shows the install log twice (`logtee: install.log:` lines, and
  pk_install_test prints it after the failing check). Its checks of the
  log (`log_has`) scan the whole file, so a later check can find a line
  of an earlier command: give each check text only its own step writes
  (a URL, an id).
- **Which installer, and why**: the install log's `selected`,
  `runner-up`, `rejected` (with the resolver's reason) and `fallback`
  lines; `plan ...` for dependencies; `installed scope= type=` and
  `matched key= by=` for upgrades. A new test package's expected
  selection is winget's documented rule (ARCHITECTURE "The winget
  resolver"), not what gala happens to do.
- **Downloads** are `pk_install_https` (`pk_install_test https`, with
  schannel_test's Nginx): the served zip is
  `user/pk_install_test/served` (make_source.py writes it with the
  manifests). A failed download's install log has `fetch error
  step=<WinHTTP call> code=<error>` (12029 cannot connect, 12007 name
  not resolved, 12175 certificate, 12156 redirect refused) and the
  ledger the engine's reason (`winhttp.dll!TLS handshake`,
  `schannel.dll!ISC: ...`, `winhttp.dll!redirect: ...`). The test VMs
  have no internet: a download test points at the in-guest Nginx.
  Manifests over HTTPS come from the same Nginx
  (`--source https://localhost:8443/winget-pkgs`, the tree
  make_source.py writes to `user/pk_install_test/served/winget-pkgs`,
  listed as JSON by `schannel_test/nginx.conf`); a source's reads are
  the log's `source list|read url=` lines. GitHub's API (the default
  source) is host-tested only, through the Fake's `fetch`.
- **gala.exe is `no_std` with `alloc`** (gala_heap): code that brings in
  more of `alloc` may need another ntdll C function in main.rs's import
  list (`memmove`, `strlen`; the link error names it). advapi32 is
  loaded at run time (`pkg::Reg`): do not import it statically, or
  `gala`'s window commands break on images without it. Every installed
  command is a copy of gala.exe: a gala.exe change does not reach
  commands installed before it until they are reinstalled.

**The winget resolver** (`galapkg::winget`) is tested on the host with
`cargo test -p galapkg winget` (`-- --nocapture` prints the corpus
summary and every warning) and on the install path by `cargo test -p
galapkg install` and the pk_install scenarios.

- The corpus is `user/galapkg/testdata/winget-corpus/manifests` (real
  manifests: never edit them; `.gitattributes` keeps their CRLFs).
  `selected.txt` there is the golden answer of installer selection for 8
  machine profiles; after a deliberate rule change regenerate it with
  `GALAPKG_BLESS=1 cargo test -p galapkg winget::corpus`, read the diff
  (each changed line is a package whose installer moved) and say why in
  the commit. The test fails with the first differing golden lines; a
  manifest that does not read is listed with `file:line:col`.
- Refreshing the corpus (rarely; keep it under about 3 MB): outside the
  repository, `git clone --depth 1 --filter=blob:none --sparse
  https://github.com/microsoft/winget-pkgs <dir>`, `git -C <dir> ls-tree
  -r HEAD --name-only manifests > paths.txt`, `python3 -I
  user/galapkg/testdata/winget-corpus/pick.py paths.txt 400 > pick.txt`,
  `git -C <dir> sparse-checkout set --no-cone --stdin < pick.txt`, copy
  `<dir>/manifests` over the corpus's, bless the golden, and record the
  new commit in THIRD_PARTY.md. A manifest that fails to read is a
  parser bug to fix (winget-pkgs is validated), not a file to drop.

**MSI and cabinet fixtures** (`user/galapkg/testdata/msi`):

- `sh user/galapkg/testdata/msi/make_fixtures.sh` rebuilds `basic.msi`
  (from `basic.wxs` with wixl), `long.msi.zlib` (a generated package with
  a 70 KB string, zlib-compressed because it is mostly one letter),
  `mszip.cab` and `stored.cab` (gcab), the install-plan packages
  `plan.msi` (`wixl -a x64`), `dual.msi` and `badcond.msi`, and rewrites
  `expected/` from msiinfo, msiextract, gcab and 7z. Commit all of it
  together; the MSI's package code and dates change on every run (the
  tests read them from `expected/`), so restore `basic.msi`,
  `long.msi.zlib` and `expected/basic.suminfo` with `git checkout`
  unless they were what you changed.
- wixl's limits: it lacks some WiX attributes (VBScriptCall, ShortName;
  Product/@Codepage is ignored: its pools have code page 0 with UTF-8
  strings); it miswrites a string longer than 128 KiB (its own reader
  rejects it, "string table load failed"), so keep long-string fixtures
  between 64 and 128 KiB; it writes no `Condition` under Feature or
  Component, no `Directory` on a CustomAction, no `MultiStringValue`
  (write the `[~]` value as a string), no `Package/@Platform` (use
  `wixl -a x64`); it writes HKMU as Root 4 instead of -1, drops the
  `#x`/`#%` prefixes of binary and expandable values and eats `$` in
  formatted text (`[$Comp]` becomes `[Comp]`). make_fixtures.sh fixes
  all of these afterwards with `msibuild <msi> -q "<SQL>"` (UPDATE,
  INSERT, CREATE TABLE work; quote names with backquotes); the test
  `plan_packages_read_as_msiinfo_exports_them` checks the reader against
  msiinfo after that rewrite.
- `msiinfo export` writes a `Binary/` directory into the current
  directory (the script runs it in its temporary directory). gcab writes
  only uncompressed and MSZIP cabinets.
- The install plan (`msi::plan`) has no msiexec to compare with: its
  tests' expected values are the SDK's documented rules, each test
  naming its page. When a Windows run becomes possible, record `msiexec
  /i x.msi /qn /l*v log` of the same fixtures and compare.
- The readers' own tests build edge cases with small writers
  (`cfb::tests::build`, `cab::tests::build_with`); 7-Zip reads what they
  make (`7z t`), keep it so.

**LZX** (`user/galapkg/testdata/lzx`): no tool on Linux writes LZX, so
`sh user/galapkg/testdata/lzx/make_fixtures.sh` makes the cabinets with
the test encoder (`src/lzx/encode.rs`, through the ignored test
`lzx::tests::write_fixtures`) and records cabextract's and 7-Zip's
decoding (`apt-get install -y cabextract`); the test
`fixtures_match_cabextract_and_7z` also checks the encoder still makes
the checked-in files byte for byte (change the encoder: rerun the
script). `sh user/galapkg/testdata/lzx/fetch_real.sh` fetches a cabinet
Microsoft made (inside the DirectX web installer, not committed) into
`target/galapkg-fixtures`; `microsoft_cabinet_matches_cabextract`
decodes it when present (it skips otherwise, so run the fetch before
changing `lzx.rs`). Do not read cabextract's, libmspack's, 7-Zip's or
Wine's source: black-box outputs only.

**MSIX fixtures** (`user/galapkg/testdata/msix/`): regenerate with
`python3 -I user/galapkg/testdata/msix/make_fixtures.py`, then run `sh
user/galapkg/testdata/msix/check_fixtures.sh` (unzip, 7z, xmllint,
sha256sum: the independent cross-check) and update the hashes, line
numbers and sizes the `msix::tests` expect. Another zlib version may
deflate differently (the fixtures are checked in; only a regeneration
changes them); the generator refuses a fixture over 100 KB; the
corrupted fixtures must stay valid zips where the test says so
(bad_hash keeps the changed data's CRC-32 and block sizes, only the hash
disagrees), or the reader reports a different error first; shell
functions in check_fixtures.sh share variables with their callers. The
test publisher's id and the block-run rules come from our reading of
the documentation, not from makeappx (ARCHITECTURE "MSIX/AppX reading"
says which values are independently verified).

## Tools

### Screenshots

`cargo xtask screenshot [--uefi] [--at 1,3,5] [--name N] [--scenario S] [kernel cmdline...]`
boots an ISO (all test programs and DLLs as boot modules, ntdll in
System32; BIOS unless `--uefi`) and writes
`target/screenshots/<name>-<t>s.png` at each time (default 3 s) through
QEMU's monitor (`screendump`; a headless desktop, `presenter=test`, has
nothing on the screen: its frame is what screen checks read). `--scenario S` adds S's files from the
repository (scripts, archives). The kernel's screen console shows the
same log as the serial port (green header bar; warnings yellow, errors
and panics red). The boot splash replaces the text console: add
`bootlog` to see the log (`profile=server` shows it anyway, below the
fort).

    cargo xtask screenshot --name demo --at 6 run=hello.exe,smp_test.exe args=,cpus=2
    cargo xtask screenshot --name tcc --scenario tcc --at 16 run=busybox.exe "args=sh%20C:/gala/tcc.sh%20C:/gala/tcc.tar"

`cargo xtask screenshot` boots a bare ISO: no serial log, no disk, no
network to the outside. To watch a scenario as its boot test runs it
(its disk, NAT, modules, time limit and serial log), give the boot test
the times instead: `XTASK_SHOTS=120,300,600 cargo xtask boot-test
<scenario>` writes `target/screenshots/<scenario>-<t>s.png` at those
seconds of wall time since QEMU started (through the same monitor
socket as screen checks; a screendump that fails is reported on stderr
and the run goes on). The scenario must boot by UEFI to have a
framebuffer (`UEFI_SCENARIOS`), or be one of `FB_SHAPES`' BIOS boots
(those keep the screen: no `noscreen`). Under TCG the desktop shows about 15 s
in and a program's first window 30-60 s in.

    XTASK_SHOTS=60,120,300,600,1200,1800 cargo xtask boot-test office_install_gui

An entry that is not a number is a piece of a serial log line to wait
for, with an optional `+<secs>` for a wait after it, and its file is
named after the line (`office_word-desktop-shown-window-1s.png`). A wait
leaves two pictures, not one: the wait is time the thing waited for may
not live through, so one is taken the moment the line came
(`office_word-desktop-shown-window.png`) and one when the wait is up,
and a window whose program dies inside the delay is in the first and in
nothing else:

    XTASK_SHOTS='desktop: shown window+1' cargo xtask boot-test office_word

Every picture is named in the run's own log as it is written
(`xtask: wrote ...`), and so is every one the run did not reach: a line
that never came, a second the run ended before, and a line that did come
whose wait the run ended inside, which are three different gaps and not
one missing file.

The moments nobody can name in advance are the kernel's to ask for:
`hook=window=shot` on the kernel command line takes a screendump as each
top-level window becomes visible -- two of them when a `+<secs>` is
asked for, the instant and the second -- and
`hook=window/<text>:<n>=shot` only of the windows whose program or title
holds the text, `n` at most. The files are named after the program and
the window (`hook_test-hook-hook-test-exe-w4.png`), so a run with no idea
when its windows go up still comes back with a picture of each
(OBSERVABILITY "Hooks"; scenarios `hook_test`, `hook_match_test`):

    cargo xtask boot-test office_word   # hook=window/winword:12=shot+2 is in its cmdline

A second guessed from the outside is missed as often as it is caught --
Word's splash lives about 2 s of a 90 s run, and the run is as fast as
the host is free that minute -- while the log knows when the window is
there. What no file came of is said in the run's own log
(`xtask: screenshot: ... never came in the serial log`), so a misspelt
line does not read as a run that was asked for nothing.

#### A window's own pixels (no screen needed)

Both ways above photograph the screen, so both need one: a UEFI boot, a
framebuffer, a desktop composing the window and the host pressing the
shutter at the right moment. A window's pixels are not the screen's,
though -- they are its own, in a section it keeps whether anything shows
it -- and a state dump copies them where the host can read them
(OBSERVABILITY "Window pictures"). Any run that ends in a dump leaves a
PNG per top-level window beside its log:

    XTASK_TIMEOUT=20 cargo xtask boot-test <scenario>   # the timeout's dump
    target/failed/<scenario>.window1.png                # what each window looked like

Nothing has to be armed, the scenario needs no screen or presenter, and
a run in gala-um (`cargo xtask um-test`, SIGQUIT at the deadline) says
the same of its windows. The run's own log names each file and what is
in it (`xtask:   session 1's window 0x20000, 64x32 (top left 0x101010,
5 colours): ...`), so a window that never drew reads as one colour
without opening anything. Scenario: `winshot_test`.

#### Watching the screen live

The pinned QEMU is built `--disable-gtk --disable-sdl`, so its only
display backends are `none` and `dbus` and it opens no window of its
own. VNC is compiled in, though, and `XTASK_QEMU_ARGS` is appended
after everything else, so a `-vnc` there wins over the `-display none`
that `run --headless` adds:

    XTASK_QEMU_ARGS="-vnc 127.0.0.1:1" cargo xtask run --headless

keeps the machine up (serial log on stdio, Ctrl-C to stop) with a VNC
server on port 5901. Unlike a screendump this takes mouse and keyboard,
so the desktop can be driven by hand.

From Windows over WSL2, `localhost:5901` reaches it: localhost
forwarding covers a port bound to the loopback address, so there is no
need to listen on every interface. Windows has no VNC client of its own
(`winget install TigerVNC.TigerVNC`, then `"C:\Program
Files\TigerVNC\vncviewer.exe" localhost:5901`). Prefer the loopback
form to `-vnc :1`, which listens on every interface with no password:
under WSL's default NAT only the host can reach that, but mirrored
networking would put it on the network.

#### Screen checks

A scenario in `SCREEN_SCENARIOS` gets a QEMU monitor socket; when its
serial log shows the trigger line (a program's can be the desktop's
`desktop: shown window '<title>'`), xtask runs the check's steps and
logs `xtask: screen ok` or the mismatch; a mismatch (or a step's
`after` line not coming within 120 s) ends the run at once, after the
guest's state dump, and is the scenario's verdict. Such scenarios must boot by
UEFI (xtask puts `noscreen` on a test image's BIOS boot, which then
leaves Limine's VBE framebuffer unused), unless their desktop is
headless (`presenter=test`, below), or what boots is a disk's own
limine.conf (`install_bios`'s last boot, by BIOS, on the release's
command line).

- A step first sends QEMU monitor commands: `mouse_move dx dy`,
  `mouse_button 1` (bit 0 the left button, bit 1 the right:
  `mouse_button 2` is a right press), `sendkey`, each once the guest
  has read everything the ones before it queued (below). A `sendkey`
  goes over QMP as one `input-send-event` batch (the presses, then the
  releases in reverse), not through the monitor: the monitor's `sendkey`
  holds the keys 100 ms on QEMU's clock before releasing them, and a
  host stall inside that hold stretches it past a client's own key
  repeat (a Wayland client repeats from 500 ms; arm_lx_gimp typed
  "invvert" with no fault of the guest's). Then it takes a
  screendump (none when the step checks no pixels, e.g. the click that
  ends the program), kept as `target/debug/test-<scenario>.screen<step>.png`,
  and checks pixels (exact colours, or "some pixel near this colour in
  this rectangle" for anti-aliased text).
- A pixel check is retried (a new screendump every 0.5 s, for about
  30 s) before it fails: a redraw under load can outlast the first
  dump, and a step may wait for the program.
- **Input is paced on what the guest has read, never on time**
  (`InputPace` in xtask). QEMU's PS/2 keyboard and mouse each queue at
  most 16 bytes: a key that does not fit is dropped, and a mouse packet
  that does not fit waits for the next input event, which carries only
  the buttons as they are then, so a press followed by its release
  before the guest made room is never seen. Input paced by time is lost
  that way whenever the guest is busy for a second (the full suite's
  load). So the kernel counts the bytes its input thread reads from each device
  and logs where (`input: bytes read at <address> (physical <address>;
  ...)`); xtask reads them with the monitor's `pmemsave` at the
  physical address (the serial log's last such line: a handover or a
  wake starts another kernel, whose counters are elsewhere and start
  at 0, and what was still to be read is counted there, `xtask:
  screen: the guest's input counters are at ... now`) and sends each command only when the guest has
  read every byte QEMU queued before it (`ps2_bytes` knows what each
  command queues: packets of at most 127 per axis, one per change of
  the buttons, a byte per key press and release, two with E0). A guest
  that does not read within 120 s fails the step with the counts ("the
  guest read N of the M mouse bytes sent"); a command `ps2_bytes` does
  not know, or one that would not fit an empty queue, is refused by the
  host test `every_screen_step_input_is_paced`. Never read guest memory
  with `x` or `xp` while a VM runs: both synchronize CPU 0's state
  (`run_on_cpu` from the main loop), and a vCPU inside a virtio-gpu
  reset waits on that main loop, so QEMU deadlocks (virtio_gpu_reset
  hung at step 5 under KVM that way); `pmemsave` needs no vCPU. An aarch64 twin's input
  goes to virtio-input (no PS/2 on `virt`): the guest counts the events
  it reads (`input: virtio events read at <address>`) and
  `virtio_events` knows what QEMU queues for each command (measured
  black-box: a move is REL_X, REL_Y and SYN whatever its size, a wheel
  notch three more, a button change one event per button changed and a
  SYN, a key four: down, SYN, up, SYN); the same host test refuses a
  twin's command it does not know. USB keyboards and mice (`usb_input`)
  are counted in HID reports (`input: usb reports read at <address>`;
  `usb_reports`, measured black-box: a key is a report per keycode QEMU
  queues, as `ps2_bytes`' bytes, a move a report per 127 on the longer
  axis, a wheel notch two more, a change of the buttons one). Touches
  and absolute positions, which the human monitor cannot send, go
  through a QMP socket of the scenario's own (`QMP_INPUT_SCENARIOS`;
  `qmp_input` turns each into `input-send-event`'s events, positions in
  screen pixels scaled to QEMU's 0..=0x7fff): `touch_down <slot> <x>
  <y>`, `touch_move <slot> <x> <y>`, `touch_up <slot>` for
  `virtio-multitouch-pci` (`touch`; counted as virtio events: a begin,
  update or end is ABS_MT_SLOT and ABS_MT_TRACKING_ID, each position
  one more, and a SYN), `abs <x> <y>` and `abs_button 0|1` for
  `usb-tablet` (`usb_tablet`; a report each, a button left as it was
  none). QEMU has no USB touch screen, so a USB digitizer cannot be
  driven this way. A twin is screen-checked as its x64
  scenario (`screen_check` looks through `twin_base`). Under the
  `events=window` mask, each button change the desktop takes is an
  event `pointer` (where, and what got it: `Start`, `LinuxEntry(0)`,
  `capture <window>`), and the exit's `input:` line counts the presses.
- **The last step's input may end the run.** A key that ends the
  program (Esc, Ctrl+Q) under `qemu_exit` can close QEMU, and its
  monitor, before xtask has read the guest's counters. On the last step
  with no pixels to check, a monitor that closed then is not a failure:
  the verdict says so (`xtask: screen ok (step N: QEMU's monitor closed
  after the last input ...)`) and the run's exit status and expected
  lines decide. Anywhere else a closed monitor fails the step.
- The guest's pointer starts in the middle of the screen and is clamped
  to it: `mouse_move -255 -255` three times puts it at (0, 0) whatever
  the earlier steps did. Keep each `mouse_move` within 255 per axis (3
  packets: 4 do not fit QEMU's queue with the wheel's 4-byte packets).
- **Input that aims at something the step before changes waits for
  that change** (`after:`): the start button moves left by 24 pixels per
  window on the taskbar, so a click on it after `exit` in a window waits
  for `desktop: window '<title>' left the screen` (the counterpart of
  `desktop: shown window`); typed input waits for the prompt of what
  reads it (a pixel check of the prompt: a window shows before its
  program reads keys). `after` matches anywhere in the serial log, so
  it names a line that comes only from that change.
- **A click that aims at what an earlier key in the same step changed
  goes in a step of its own.** Pacing says the guest has read the
  bytes, not that the program has acted on them: taskmgr applies a
  typed search on a thread of its own, so typing the search and
  clicking the row it leaves are two steps, the first ending on a pixel
  check that the list has been filtered (`TASKMGR_FILTERED`, the list's
  background where unfiltered there are rows). Otherwise a loaded host
  clicks where the row is about to be, the row arrives unselected, and
  only the step's screendump says so. The check must also tell this
  search's list from the previous step's: two searches that each leave
  one group with one row look alike, and a check both pass is met by
  the screen still showing the last one (the `sh` step checks that the
  name cell is blank right of "sh", where `sleep`'s name goes on).
- Windows-key chords are one `sendkey` (`sendkey meta_l-right`: Snap).
  The wheel: `mouse_move 0 0 1` is one notch up (away from the user; a
  negative dz is down).
- When a click seems to do nothing, give that step a pixel check that
  always passes to get its screendump; if the click landed, look at how
  the program waits (wx's modal loops wait in MsgWaitForMultipleObjects,
  which must wake for the input): the hang dump shows each thread's
  system call.
- A dump is taken as soon as its pixels match, which may be while the
  program is still repainting. Check the final state with pixels that
  only it has (text in the new place); to tell a wrong layout from a
  late repaint, probe SetWindowPos (the sizes the program set) and
  present a window's whole buffer again a few seconds later: if the dump
  is right then, the layout was. The desktop redraws a damage
  rectangle row by row from the top, slowly under TCG: a dump during a
  window move shows the moved window cut off below some row. Check a
  pixel the redraw reaches last (the window's bottom-right corner).
- A screen check pins a wallpaper with `wallpaper=<name>` (the default
  is a random one).
- **Headless screen checks**: a scenario whose command line has
  `presenter=test` shows the console session's desktop in a frame in
  the guest's memory (1280 x 800, no screen needed: it may boot by BIOS,
  `gui_test_headless`); each step reads the frame with the monitor's
  `memsave` at the address of the serial log's `presenter: test frame
  for session 1:` line instead of a screendump (kept the same way as
  `screen<n>.png`), under QEMU and galavm alike. Input is the same
  (PS/2 through the monitor). A
  failed read quotes the monitor's reply (`memsave`'s file name must be
  quoted: unquoted, its slashes are read as part of the size).
- **Each desktop keeps its own pointer** (a session's, across console
  switches and injected input): a step after a switch first puts the
  pointer at (0, 0) with four `mouse_move -255 -255` (presenter_test).
  A step whose input makes the program change the screen (a click that
  starts a console switch) checks no pixels: its dump would race the
  change; check them in a step before it, and let a later input (a
  second click) tell the program a check is done.
- **An X program that closes itself may never show**: under X11 a
  client's drawing (GTK's "draw") is in the X server, not yet on the
  desktop; rootless Xwayland commits the window's buffer to its
  wl_surface later, and a program that closes its window right after
  drawing can be gone before that (its surface's only commit is the
  null buffer of the unmap). A scenario that expects `desktop: shown
  window` of an X program keeps the program open until the screen
  check's input closes it (`lx_gtk_x11` runs gtk_test `--input`).

#### Fonts, icons and wallpapers

The desktop's text and pictures are baked at build time, so the kernel
has no font engine or SVG renderer (both are xtask host dependencies).
Rerun the command and commit its output after changing a source.

- `cargo xtask bake-fonts` rasterizes Selawik (`fonts/selawik/`) with
  fontdue into `kernel/assets/ui-<px>-<weight>.glyphs` (12 regular and
  semibold, 14 and 20 semibold, 28 semilight; chars 0x20-0xFF). The
  format is in `bake_fonts`; `paint.rs` reads it. Add a size there and
  in `paint::Font` together.
- `cargo xtask bake-icons` renders `kernel/assets/fortress.svg` (24 and
  96 px, square) and `wordmark.svg` (112 px wide, cropped) with resvg
  into `.alpha` coverage masks; the compositor tints them.
- Wallpapers are QOI files in `kernel/assets/wallpapers/` (provenance
  and conversion in its README.md); scenarios that use the screen list
  them in `EXTRA_MODULES` (`Windows/Web/Wallpaper`).

### Framebuffer shapes

The screen's tests in another size or pixel format than OVMF's 1280x800
XRGB8888 are entries of `FB_SHAPES` in xtask (ARCHITECTURE "The
firmware's framebuffer"): a scenario name, QEMU arguments for the
display device, and a `resolution:` for the scenario's `limine.conf`
(Limine's mode request; empty: the firmware's mode). A BIOS shape keeps
its screen (no `noscreen`). What QEMU's firmware gives, measured:

- OVMF boots in the display device's own size (`-device
  VGA,xres=1920,yres=1080` or `bochs-display,...`) and passes Limine no
  EDID; its GOP lists 30 modes on std VGA (up to 2560x1600; with
  `vgamem_mb=64` up to 4096x2160), all XRGB8888. Cirrus (`-vga cirrus`)
  offers 800x600 and 1024x768 in 32 bits and 1024x768 in 24: the one
  24-bit GOP. `-device ramfb` stops OVMF itself on x86-64.
- SeaBIOS's VBE lists 66 modes in 15, 16, 24 and 32 bits and passes the
  EDID; Limine sets its preferred mode unless `resolution:` says
  otherwise. Limine sets no 15-bit mode (`x15` gives 24).
- `bochs-display,xres=1366`: the device's stride is not the 5464 bytes
  the GOP reports; the firmware's own logo is sheared, and so is all
  gala draws. Use widths the device does not pad (1600x900 does).
- Nothing in QEMU gives a padded pitch, an RGB-ordered (XBGR) or a
  10-bit framebuffer: those layouts are `display::pixel`'s host tests.

To see what a device gives without a scenario: `XTASK_QEMU_ARGS="-vga
none -device bochs-display,xres=1600,yres=900" cargo xtask boot-test
hello` (UEFI: `XTASK_FIRMWARE=uefi`) and read the `framebuffer:` lines.

### Serving to a browser

`cargo xtask serve <scenario> [port]` boots a network scenario (nginx,
nginx_master, nginx_tls, go_http, ...) as its boot test does, but
forwards a fixed host port (default 8080) to the guest's port 7 and
keeps the VM running, with the serial log on stdout. Then open
`http://127.0.0.1:8080/` (or `https://` for nginx_tls; the certificate
is self-signed). For a picture, Playwright's Chromium is preinstalled in
the cloud container: `chromium.launch({args: ['--no-proxy-server']})`,
because the agent proxy would otherwise intercept 127.0.0.1.

### SSH into a running gala

`cargo xtask serve sshd [port]` boots the `sshd_server` scenario (sshd
as SYSTEM on its port 22, host keys made at boot, logs teed to the
serial log) and forwards host port 2222 (or the one given) to the
guest's 22. Then, from another terminal:

```sh
cp user/sshd/client_ed25519 /tmp/gala_key && chmod 600 /tmp/gala_key
ssh -i /tmp/gala_key -p 2222 -o StrictHostKeyChecking=no \
    -o UserKnownHostsFile=/dev/null galatest@127.0.0.1
```

(or galatest's password `Gala-Test-1`). The shell is busybox sh
(`user/sshd/sshd.regseed`: DefaultShell, DefaultShellArguments) in a
pseudo console; `sftp -P 2222 ...` works the same way. The serial log
shows `logtee: sshd.log:` / `sshd-session.log:` lines for each
connection; add `conpty=trace` to the scenario's command line to see
every byte between the terminal and the console.

### Remote desktop into a running gala

`cargo xtask serve rdp [port]` boots the `rdp_desktop` scenario
(rdpsrv.exe as SYSTEM in session 0, the night wallpaper, Explorer as
each session's program) and forwards host port 3389 (or the one given)
to the guest's 3389, on 127.0.0.1 only. Log on as `galatest`, password
`Gala-Test-1` (`user/access_test/access_test.regseed`); the boot user
`gala` has no password and is refused, as Windows refuses blank
passwords over the network. Clients:

```sh
cargo build --release --manifest-path xtask/rdp_client/Cargo.toml --target-dir target
target/release/rdp_client desktop 3389          # xtask's client (IronRDP)
xfreerdp3 /v:127.0.0.1:3389 /u:galatest /cert:ignore   # FreeRDP, a window
```

- **mstsc and the Windows App** send NTLM inside SPNEGO (Negotiate),
  which secur32 answers; IronRDP's Negotiate client proves it in
  `rdp_server`, and mstsc on real Windows, the reference client,
  connects and works (ROADMAP RS). On a Windows machine, through
  an SSH tunnel to the host serving gala (`ssh -L
  3390:127.0.0.1:3389 you@host`), run `mstsc /v:127.0.0.1:3390`, log on
  as `galatest` / `Gala-Test-1` (domain blank or `GALA`) and accept the
  certificate (CN GALA). The serial log's `rdp: connection N: CredSSP
  with Negotiate (SPNEGO): NegTokenInit: mechTypes ...` line says what
  mstsc offered (NEGOEX or Kerberos first is expected: NTLM is chosen,
  and the ledger records `secur32.dll!Negotiate(<mechanism>)`), then
  `NLA ok: ... (CredSSP version V, Negotiate (SPNEGO), NTLM chosen)`; a
  refusal names what the failing token carried. FreeRDP, Remmina and
  IronRDP's client connect too. They will ask once to accept the
  self-signed certificate (CN GALA).
- **From another machine or country**: do not open 3389 to the
  internet. Remote Desktop's port is scanned and guessed at constantly;
  Microsoft's own advice is a VPN or a gateway in front of it. Here the
  forward is on the host's 127.0.0.1, so reach it through an SSH tunnel
  to the host (`ssh -L 3389:127.0.0.1:3389 you@host`, then connect the
  client to 127.0.0.1:3389 on the far machine) or a VPN to the host's
  network. Network level authentication stays on (rdpsrv offers nothing
  else); give the account a strong password; one user's session per
  account, so give each person their own account.
- **What the log says** (OBSERVABILITY "The RDP server"): each
  connection's `rdp: connection N` lines, from the X.224 request to its
  close with totals; `logon` events for the NTLM check; `presenter`
  events for the session shown and let go. A program that misbehaves in
  the remote session is debugged as any: its window's picture comes
  with the state dump (`test-<scenario>.window<n>.png`).
- **Settings**: the registry's Terminal Server keys, as on Windows
  (`user/rdpsrv/rdp.regseed`): `fDenyTSConnections` (1: rdpsrv does
  not listen), `WinStations\RDP-Tcp` `PortNumber` and
  `InitialProgram` (rdp_server's `user/rdp_test/rdp_test.regseed`
  makes it rdp_test.exe). A machine whose desktops are bare (no screen
  and no `presenter=`, the server profile) cannot show a session yet:
  boot it with `presenter=none` (both scenarios do), else rdpsrv refuses
  the connection after the logon with a log line saying so.

### Remote sessions from a browser

`gala remote allow` (galaremote.exe; ARCHITECTURE "Remote sessions from
a browser") is tested at three depths:

- **`cargo xtask webrtc-echo`**: the WebRTC Direct endpoint
  (user/webrtc) on a host UDP socket, reached by headless Chromium with
  the answer the connect page synthesises (`xtask/webrtc/echo-check.mjs`):
  ICE, DTLS, SCTP and a data channel echoing messages up to 64 KiB. The
  quickest check of an endpoint change against a real browser.
- **`cargo xtask remote-page`**: the connect page as the website builds
  it, in headless Chromium (`xtask/webrtc/connect-check.mjs`), against
  galaremote's offer on the host: a wrong code refused, the right one,
  the owner's yes (automatic), the page's first RDP bytes on the bridge.
- **`cargo xtask wasm-bindgen`**: fetches the pinned wasm-bindgen CLI
  (`xtask/src/pins/prebuilt.rs`) and prints its path. A job that runs
  `npm run build` in `web/` itself (ci.yml's micro job) sets
  `WASM_BINDGEN` from it: the build makes the connect page's
  WebAssembly, and `build-connect.mjs` refuses to run without the CLI.
- **The remote_* scenarios**: `remote_session` (gala in QEMU, xtask's
  PCP router on the host at 10.0.2.2:53510, the QR code read off the
  screen with `rqrr`, the page driven through pairing, `sendkey y`, the
  logon as galatest, the page's canvas (once its updates stop for 1.5 s)
  compared pixel for pixel with QEMU's screendump right after it, again
  until they match (the channel carries a whole uncompressed frame in
  tens of seconds, and the clock's minute may change meanwhile), a click from the page on rdp_test's window found in
  the screendump, and the owner's End clicked with the PS/2 mouse,
  `mouse_move` from where the helper's click left the pointer),
  `remote_bad_fingerprint`,
  `remote_expired`, `remote_cgnat` and `remote_no_mapping`. Each
  scenario's router has a fixed host port (`webrtc::REMOTE_ROUTERS`), so
  two runs of one scenario cannot run at once. The browser reaches the
  guest through QEMU's forward of UDP 3390 (the link's address is
  rewritten to it); the router's and the page's lines are appended to
  the log after the run (`test-<scenario>.serial.remote.log` while it
  runs).

What they need on the host: Node (`XTASK_NODE`, else `node` on the
PATH) and Playwright with its Chromium where Node finds it (`npm i -g
playwright` and `NODE_PATH="$(npm root -g)"`; CI's boot jobs install
`playwright@1.63.0`); the page is built once per xtask run into
`web/dist` (`npm ci` where `web/node_modules` is missing, the page's
WebAssembly into `target/connect-wasm`, wasm-bindgen's CLI from PREBUILT
`wasm-bindgen`), before the boot.

- **Pitfall: `Desktop::compose` runs once a pixel.** What it asks of a
  layer (where it is, whether a point is on it) must be a field read,
  not a computation: the banner's rectangle measured its text on every
  call, and the first whole frame of an assistance took minutes.
- **Pitfall: the keyboard goes to the desktop's active window, not
  user32's foreground.** A window shown with SW_SHOWNOACTIVATE or
  SW_SHOWNA reaches the kernel as GalaWindowShow 3, which leaves the
  active window alone; any other show activates it. remote_session's
  rdp_test is such a bystander (`start_args=,860%20100`): started beside
  the console window, it would otherwise take the owner's Y whenever it
  happened to be shown last.
- **Pitfall: host tests cannot log.** `crate::info!` writes to the
  serial port, which a host test process does not have (SIGSEGV in
  `port::read_from`): the assistance's host test drives `Desktop`'s
  methods (`begin_assist`, `end_assist`, `take_assist_ended`), and the
  free functions that log are the scenario's.
- **Pitfall: the page's files are the system's too.** `web/connect/`,
  `web/connect-wasm/`, `web/src/connect.ts`, `web/src/Connect.tsx` and
  `web/build-connect.mjs` start ci.yml (its push `paths` and the
  `changes` job name them), because the remote_* scenarios drive them;
  and `user/remote_link/` starts website.yml, because the page's
  WebAssembly is built from it ("The two pipelines stay apart").
- **Pitfall: a panic in the page's WebAssembly** shows to JavaScript
  only as `unreachable`; the module's panic hook writes the message and
  the stack to the console first (`connect: gala_connect panicked:`),
  which the scenario's log carries. For function names in that stack,
  build with `strip = false` in `web/connect-wasm/Cargo.toml` while
  investigating.

### Benchmarks

- The `nt:` line at the end of a scenario's serial log gives the NT
  layer's system call, fault and process creation time without
  disturbing the run; the event stream gives per-call detail but slows
  the run down (docs/PERF.md has the method and the numbers).
- `cargo xtask bench --release` runs `user/bench` (without `--release`
  it benchmarks a debug kernel, about 30x slower per system call) and
  writes `target/report/bench.json`; on Windows, `user/bin/run-all.ps1`
  writes `bench-windows.txt`, which `cargo xtask bench bench-windows.txt`
  puts next to gala's numbers.
- Inside the kernel: `XTASK_EVENTS=syscall cargo xtask boot-test bench`,
  then group the `events.jsonl` lines by `name` and look at `ns`.
- Under QEMU TCG, user code in shared physical frames is translated
  once: copying code pages per process costs far more than the copy.

### OpenTelemetry

`cargo xtask otel` converts a boot's event stream and serial log to
OpenTelemetry (OTLP/JSON files; ROADMAP OT1; the mapping table is in OBSERVABILITY
"OpenTelemetry export"): the boot is one trace, processes and threads are
spans, system calls spans under their thread, faults, image loads and
other events span events, the serial log log records (a crash report or
state dump one record each), `stats:` lines metrics.

```sh
XTASK_EVENTS=all cargo xtask boot-test 'crash$'   # spans need the stream
cargo xtask otel crash                            # newest log of the scenario
cargo xtask otel target/failed/java_http.log      # a kept failure
cargo xtask otel target/debug/batch-x.serial.log  # a shared VM
XTASK_EVENTS=all XTASK_OTEL=1 cargo xtask boot-test 'hello$'  # every boot
```

- It writes `<log stem>.otlp.traces.json`, `.logs.json` and
  `.metrics.json` next to the log (`--out <prefix>` elsewhere; for
  boot-test `target/<profile>/<image>.otlp.*`). Each line is one
  OTLP/JSON request (`ExportTraceServiceRequest` etc., at most 5000
  spans or records), so a line is a valid body for `POST /v1/traces`.
- It prints `otel:` lines: what each event kind became, what was NOT
  mapped and the gaps in the stream; read them before trusting an empty
  view. Without `XTASK_EVENTS` a boot has only the boot span, log records
  and metrics.
- **Sending**: `--endpoint http://host:4318` or
  `OTEL_EXPORTER_OTLP_ENDPOINT=http://host:4318` (also honoured by
  `XTASK_OTEL=1` boot tests) POSTs it over OTLP/HTTP (plain http only):
  binary protobuf, gzipped, at most 512 spans, records or points a
  request (OBSERVABILITY "OpenTelemetry export");
  `OTEL_EXPORTER_OTLP_PROTOCOL=http/json` sends OTLP/JSON instead and
  `OTEL_EXPORTER_OTLP_COMPRESSION=none` leaves gzip out (to read the
  requests in a capture). The `otel: sent to` line says per signal the
  requests, items and bytes, the retries (and why the last one
  happened), drops, and anything FAILED, NOT SENT or REJECTED.
- **Large boots**: a system-call-heavy boot (a JVM) is hundreds of
  thousands of spans; Jaeger's UI gets slow past about 50k spans in one
  trace. Convert a shorter run, or filter the stream first (`grep -v
  '"ev":"syscall"'` keeps lifetimes and events only).

**Querying in otel-desktop-viewer** (traces, logs and metrics; run
with v0.7.0 on `events_ipc`). The standard way to read a run until
ROADMAP OT6's `cargo xtask observe` and `cargo xtask query` exist
(OBSERVABILITY "Querying a run"):

```sh
GOBIN=$PWD/bin go install github.com/CtrlSpice/otel-desktop-viewer@v0.7.0
./bin/otel-desktop-viewer --open-browser=false --db run.duckdb &   # UI :8000, OTLP :4318
cargo xtask otel events_ipc --endpoint http://localhost:4318
./bin/otel-desktop-viewer traces --since 24h
./bin/otel-desktop-viewer query "SELECT name, status_message, count(*) AS n
  FROM spans WHERE status_code = 2 GROUP BY ALL ORDER BY n DESC"
./bin/otel-desktop-viewer query "SELECT name, count(*) AS calls,
  round(sum(end_time - start_time) / 1e6, 1) AS total_ms,
  round(quantile_cont(end_time - start_time, 0.95) / 1e3) AS p95_us
  FROM spans WHERE name LIKE 'Nt%' GROUP BY name ORDER BY total_ms DESC"
```

- The viewer has no profiles endpoint: `otel` reports `POST
  /v1development/profiles ... HTTP 404`, `1 FAILED`, and exits with an
  error after traces, logs and metrics were accepted (the `otel: sent
  to` line counts them). Profiles go to Perfetto.
- A system call's span has status 2 (error) when its NTSTATUS is an
  error; `status_message` and the `gala.syscall.status` attribute
  (`attributes."gala.syscall.status"`) hold the NTSTATUS. Times are
  nanoseconds (`start_time`, `end_time`).
- `query` returns 25 rows unless `--limit`; `--json` gives exact types.
  `query 'SHOW TABLES'` and `query 'DESCRIBE spans'` show the layout;
  `otel-desktop-viewer skills` prints the tool's own guide for agents.
- Without `--db` it keeps the data in memory (512 MB, pruned). The
  client commands talk to a running viewer (`--endpoint`, default
  :8000); start one only if none answers, and stop only the one you
  started.

**Viewing in Jaeger** (traces only; Jaeger 1.35+ takes OTLP by default).
This recipe has not yet been run against a real Jaeger (the output was
checked against the OTLP protobuf messages with python's strict
`json_format`, and xtask's unit tests check the shape, decode the
protobuf back against the JSON, and check the batched, gzipped, retried
posts): fix it if a step differs.

```sh
docker run --rm -p 16686:16686 -p 4318:4318 jaegertracing/all-in-one:1.62.0
# or the binary from github.com/jaegertracing/jaeger/releases:
#   ./jaeger-all-in-one          (UI :16686, OTLP/HTTP :4318)
cargo xtask otel crash --endpoint http://localhost:4318
# or post the file by hand, one request per line:
while read -r l; do curl -sS -H 'Content-Type: application/json' \
  --data "$l" http://localhost:4318/v1/traces; done < target/debug/test-crash.otlp.traces.json
```

Open http://localhost:16686, service `gala-os`, operation `boot crash`
(or search by tag `gala.scenario=crash`, `process.pid=4`,
`gala.syscall.status=0xc0000034`). The trace view shows processes,
threads and system calls nested in time; span events (faults, image
loads, the crash's `exception`) are under each span's "Logs". Logs and
metrics need a collector.

**With the OpenTelemetry collector** (otelcol-contrib), reading the files
directly (the `otlpjsonfile` receiver reads this one-request-per-line
format):

```yaml
receivers:
  otlpjsonfile:
    include: [target/debug/*.otlp.*.json]
    start_at: beginning
exporters:
  debug: {verbosity: detailed}
  otlphttp/jaeger: {endpoint: http://localhost:4318}
service:
  pipelines:
    traces: {receivers: [otlpjsonfile], exporters: [debug, otlphttp/jaeger]}
    logs: {receivers: [otlpjsonfile], exporters: [debug]}
    metrics: {receivers: [otlpjsonfile], exporters: [debug]}
```

`otelcol-contrib --config otel.yaml`; or an `otlp`/`otlphttp` receiver
on :4318 and `--endpoint` pointed at it, which fans out to Tempo, Loki,
Prometheus or Grafana.

## Debugging and troubleshooting

### When a test fails (read this first)

- **Start at the end of the failed log**: `target/failed/<scenario>.log`
  (also printed to the console) ends with a `===== triage` block: the
  verdict, how long it ran, the host's CPUs, load and free disk, the
  guest's CPUs and memory (heap peak, fewest free frames), warning and
  error counts and the first error, panics, CPU exceptions, watchdog,
  leak, out-of-memory and missing-function lines, programs that began
  and did not end, processes that failed, the ledger's top five, the
  state dump's CPUs, locks and threads, each thread's last system calls
  and the last lines. `cargo xtask triage <log> [events.jsonl]` prints it
  for any log (a kept serial log, a CI artifact); the event stream next
  to the log is found by name.
- **A timeout comes with a state dump**, and so does a failed screen check
  (it ends the run at once: it cannot pass any more): before killing the VM,
  xtask injects an NMI and the kernel prints `statedump:` lines: per CPU
  the rip (user or kernel) and a kernel backtrace (symbolized below the
  log as `statedump: cpu N backtrace (symbolized)`), the thread each CPU
  runs, `statedump: locks: ...` (a lock still HELD after 100 ms of
  trying is what everything waits for), heap and frames, the flight
  recorder (system calls by name with pid and tid); then from the boot
  thread every NT thread's system call and wait object (with its signal
  state and timeout), every scheduler thread, the ledger,
  `statedump: end`. xtask's last line says how far it got: "did not
  answer the NMI" means the guest was wedged or not yet past early boot;
  "NMI part came, its threads part did not" means the boot thread could
  not run (the scheduler or a lock is stuck: look at the locks line and
  the CPUs' backtraces). To get the dump of a hang now rather than at
  the timeout: `XTASK_TIMEOUT=30 cargo xtask boot-test <name>`.
- **A program that crashed** has `crash report:` lines before its exit
  line: the exception (code and name), the thread, the address as
  `module+offset`, what it read, wrote or executed, the registers and the
  top of the stack with module offsets; look the offset up in that
  module's disassembly (`llvm-objdump -d --start-address=...`).
- **A kernel panic** prints `backtrace:` return addresses (complete:
  frame pointers); failed boot tests show them symbolized (function and
  source line) and the failed log keeps the symbolized copy at its end
  (addresses move with the next build; `cargo xtask symbolize <log>`
  only fits the build that ran).
- **Is it flaky?** `cargo xtask test`/`boot-test` keep every scenario's
  outcome in `target/report/history.jsonl` and end with `xtask: health:`
  lines for this run's scenarios that both passed and failed in their
  last 30 runs, or got much slower. A known-flaky scenario's failure is
  still a bug; its history line has the reason of each failure (`jq
  'select(.scenario=="java_http")' target/report/history.jsonl`).
  Flakiness counts only the runs whose tree matched their commit
  (`"dirty":false`), because the red runs of writing a test are not
  flakiness; they are reported as `every one of them on a tree with
  uncommitted changes` instead. Two scenarios failing in the same second
  on both architectures and passing a minute later at the same commit is
  that, not a race.
- **The event stream**: `XTASK_EVENTS=all cargo xtask boot-test <name>`,
  then `cargo xtask events target/debug/test-<name>.events.jsonl` (or
  the copy in `target/failed/`) for system calls by time, failing
  statuses, each thread's last calls, faults and images. In a trace
  viewer: `cargo xtask otel <scenario or log>` ("OpenTelemetry").
- **"the disk is (nearly) full"** from xtask: the message says how much
  is free and what to delete ("Disk space").
- **A watchdog line** (`watchdog: CPU N has taken no timer interrupt`)
  is followed by that CPU's own backtrace (`watchdog: CPU N backtrace:`,
  symbolized at the end of the failed log). Watchdogs right after boot
  on a loaded host: check the clock first. The other report, a thread
  that stayed in the kernel for 20 s, fails the run by itself now,
  whatever else the log holds, because it counts that thread's own timer
  ticks: no amount of host load can produce one, so a line that is the
  instrument's own fault is a defect in the instrument and not something
  to note and pass over (both false reports found so far were bounded
  kernel work that reported no progress; OBSERVABILITY "Hang
  watchdog"). A CPU report does not fail a run, for the reason that
  section gives, and neither does a thread report that comes before a
  `clock: recalibrated:` line: its 20 s is guest time, which the kernel
  has just said ran at the wrong rate until then. A thread named in one is named by its scheduler slot, not
  its process: `thread 4294967304` is `0x1_0000_0008`, slot 8
  generation 1, and the thread dump gives the pid and the name -- which
  an `execve` leaves stale, so the name in the watchdog line can be the
  program's predecessor.
- **Is the guest's clock right?** Look for `xtask: clock:` lines (xtask
  timed the guest's `uptime_ms=` marks against the host, in a thread of
  their own, each within its poll window: `guest 5118 ms over host
  5096..5136 ms (+0.0% of the middle)` is fine, `xtask: clock: WRONG` is
  not; under TCG the right guest clock is the host's, starved or not),
  the kernel's `tsc:` line (which
  reference, how many samples were rejected, the spread) and `clock: RTC
  check: agrees` / `clock: WRONG` (the kernel's own check against the
  CMOS RTC a few seconds into the boot, which recalibrates). A wrong
  clock makes sleeps end early, timeouts and watchdogs fire, and timing
  checks fail; the verdict then ends with "the guest's clock was wrong".
  A program that wants its own timing checked prints `<name>: ...
  uptime_ms=<n>` at two points (clockcal_test does).
  `HOST_LOAD_SCENARIOS` run with a busy thread on every host CPU; the
  kernel flags `calstall` (stalls the boot CPU inside the calibration)
  and `calwrong` (makes the first calibration 20x low; the RTC check
  must catch it) test this.
- **A host loaded far past its CPUs** (load 25-35 on 4 CPUs, several
  agents' suites at once): the clock is right but the handover
  scenarios' sleep checks (handover_test 0x16/0x32, handover_k32_test
  14/58) can still fail when the handover itself takes longer than the
  sleep's slack (`resumed, N ms after the record` in the log): that is
  load, not the clock; rerun alone.
- **A corruption only the kernel shows: eliminate layers, then suspect
  the emulator** (the method that found the JVM heap corruption):
  1. Run the same program in gala-um (same `nt` code and DLLs, real
     processors): hundreds of clean runs there put the fault below the
     NT layer (paging, TLB shootdowns, fault and exception entry,
     context switches, interrupts) or in the emulator.
  2. Make a reproducer that fails often (`java_stress`: one boot in
     three) and repeat it (`XTASK_REPEAT=n XTASK_REPEAT_JOBS=k`).
  3. Turn features off one at a time and record each batch: `-smp 1`
     (not a cross-processor race), `tlbparanoid` (not a missed flush),
     `-cpu Nehalem` (not XSAVE or a CPU extension), `eagercommit` (not
     demand-zero faults), `checkuser` (return-to-user invariants), the
     program's own verification (HotSpot's `-XX:+VerifyBeforeGC
     -XX:+VerifyAfterGC`). A failure that survives all of them, with the
     state consistent at one point and stale just after, points at
     stale translated code.
  4. Write a focused test of the suspected emulator behaviour
     (`xmodify_test`, `straddle_test`) and try other QEMU versions.
  5. Fix the cause (here: pin a fixed QEMU), not with a kernel
     workaround.

### Known intermittent

Scenarios that fail now and then, and what is known.

- **Java heap corruption on QEMU 8.1.0-8.2.5**: java_http/java_hello
  failing about 1 run in 30-40 with a stale String reference
  (`String.equals` reading a bogus klass, a NullPointerException inside
  String.equals from javac's MemberName.<init>, a crash in
  MethodHandleNatives.resolve; the hs_err report in the failed log's
  `dump:` lines) is QEMU's TCG bug: `tb_record` registered a block that
  spans two pages under its first page only, so a write to the second
  page did not invalidate it, and HotSpot's patched `mov r64, imm64`
  constants straddling a page end kept their pre-GC values. Fixed in
  QEMU 8.2.6. If it shows, check which QEMU the run used ("QEMU").
- **Multi-threaded TCG and code rewritten by another processor** (still
  open in QEMU 10.2, QEMU issue 4669): it can keep a translation of
  guest code made while another processor was writing it and run the
  old instructions after the write, on every processor, until something
  else invalidates the page. `xmodify_test` shows it (with `-accel
  tcg,thread=multi` its writer called a function it had just rewritten
  and got a version thousands of rewrites old, about 1 boot in 10). A
  JIT patches code that other threads run (inline caches, a GC
  rewriting embedded object addresses), so the `SINGLE_THREAD_TCG`
  scenarios (java_*, elasticsearch, dotnet_*, pwsh_*, flaui*,
  xmodify_test, straddle_test) boot with `-accel tcg,thread=single`
  when there is no KVM: both processors emulated by one host thread,
  about half as fast, so their time limits are doubled. A new program
  that generates or patches code (V8, LuaJIT, ...) belongs in that
  list.
- **java_http timing out with a lost wake-up's signature**: once, a
  state dump showed three JVM threads in NtYieldExecution and two
  waiting on semaphores with count 0, the others in delays or waits on
  events: the signature of a lost semaphore release at HotSpot's wait
  barrier, seen after the NtReleaseSemaphore fix (the waits on events
  may have been the lost wake-up in `nt::wait` fixed since: a
  notification event reset by one woken waiter before another looked).
  Open; whether it recurs on the pinned QEMU is not recorded.
  `target/failed/java_http.log` is the starting point if it does.
- **Watchdogs firing during boot**: look first at the `apic:` / `tsc:`
  lines (the triage shows their figures near the guest line). A TSC
  calibrated at tens of MHz instead of about 2.8 GHz makes guest time
  run 20-200x fast: sleeps end early and the watchdog reports CPUs
  "stuck" for "5 s" every quarter second. The triage flags a TSC under
  500 MHz and `clock: WRONG`.
- **Scenarios cut short by host load**: limits count run time
  ("Scenarios"), so a starved VM gets its time; a timeout's `xtask: vm
  time:` line says how much it had. On a shared host, `XTASK_VMS=1 nice
  -n 19 cargo xtask test` boots one VM at a time (the default is one per
  host CPU).
- **timer_test** failed once in three full runs under the load of the
  full suite and passes alone; if it recurs, its log says which bound
  was missed.
- **clock_test's rate check under host load**: with the clock set to
  1000:1 the test asks that the performance counter advance 500 to 1000
  times faster than real time, and real time is the guest's own clock,
  which runs on while the VM waits for a host CPU. In a full run beside
  another VM it measured 465 (30 s of program time in 64.5 ms of real
  time; the log's `vm time` line: 7.4 s of its 14.5 s wall spent
  off-CPU) and failed check 0x5b; it passes alone. The bound is not the
  thing to widen -- the ratio has to be measured against time the guest
  ran, which the guest cannot see today; until it can, run it with the
  host quiet (`XTASK_VMS=1`).
- **arm_taskmgr taking three times its usual time**: it spends 143 s in
  the kernel run alone on an idle host and 146 s on CI, against its
  300 s limit (`SLOW_SCENARIOS`), and one run took 413.6 s of run time
  with nothing waiting for a host CPU and was killed. What is big enough
  to vary that much is the step that waits for 400 execves in the
  busybox distribution: it samples `tasks.processes()` in a loop as fast
  as the queries come, against the churn it is waiting on, over two
  emulated processors (the failing run: the churn shell alone 87124 ms,
  23934 samples). Why that run cost three times the others is not
  explained -- the serial log has no timestamps, so what there is to go
  on is the `after <n> ms` on the process lines -- and `XTASK_REPEAT` is
  the way to hunt it. The limit is not the thing to widen ("Test speed
  and environments"): CI finishes it in half of it. The step's own bound
  is, though -- `END_WAIT_MS` in `user/taskmgr_test` is 300 s, the whole
  scenario's limit, so a step that ever really waits it out is killed
  before it can say which bound it missed. Owner: TM.
- **A line in a failed run's log may have printed after its deadline**:
  the marker the screen check waits for is looked for in the log while
  the machine runs ("Screen checks"), and a timeout ends that looking,
  not the machine -- xtask then asks the guest for a state dump over an
  NMI, and the guest runs on while it waits. Lines printed in that
  window still reach the serial log, where they sit in the guest's own
  order, above xtask's lines, with nothing to say they came late. The
  arm_taskmgr run above ends `taskmgr_test: ready` at log line 3465 of
  3550 and `xtask: screen: nothing printed "taskmgr_test: ready"` at
  3472, and both are right: the marker printed in the 113 s the machine
  ran past the kill. The `xtask: vm time:` line is what says there was
  such a window (413.6 s against the 300 s it timed out at); a marker
  below a timeout is evidence of nothing until that line is read.

#### Reproducing the Java corruption: `java_stress`

`java_stress` (in `PENDING`) runs `user/java/Stress.java`: javac
in-process 48 times, three at a time. On an affected QEMU about one boot
in three fails (javac's NullPointerException in `BaseFileManager.getKind`
or `ClassSymbol.setAnnotationTypeMetadata`, a crash in String.equals or
in the GC, the hs_err in the log). `XTASK_REPEAT=6 XTASK_REPEAT_JOBS=2
cargo xtask boot-test java_stress` (each boot 5-15 min under load; its
limit is 900 s, doubled without KVM). Other JVM options replace the
scenario's through the last `args=`:
`XTASK_CMDLINE="args=-Xmx64m%20C:/gala/Stress.java%2048"` (a second
argument, ms, forces a full collection that often). The same program in
gala-um (`um --dir=jdk/bin ... java.exe "C:/gala/Stress.java 48"`, about
25 s) has never failed.

### Flaky tests and repeats

Flaky boot tests usually mean a race; rerun the one scenario a few times
before blaming CI:

- `XTASK_REPEAT=12 cargo xtask boot-test name` boots one scenario's
  image 12 times, one VM per two host CPUs at once (`XTASK_REPEAT_JOBS`
  for more: the load brings races out, but a JVM then runs into its
  time limit), keeps each failed boot's log
  (`target/debug/test-<name>.r<i>.serial.log`, its triage in
  `target/failed/<name>.r<i>.log`) and ends with "n of 12 boots failed".
  With `XTASK_REPEAT` a scenario's exact name selects it alone
  (`handover_upgrade`, not also `handover_upgrade_uefi`), and the
  filter must select one scenario of its own VM. The copies are hard
  links of one image, so a file a boot writes is named by the run (QEMU's
  arguments), never by the image, or every copy writes the first one's
  (aarch64's event stream: `events: file <path>` on the serial log names
  the one the kernel wrote).
- `XTASK_QEMU_ARGS="-accel tcg,thread=single"` boots any scenario
  without host-level parallelism (to tell a guest race from an emulator
  one); `-accel tcg,thread=multi` boots a JIT scenario multi-threaded.
- A nondeterministic failure in one component can be another thread
  damaging shared state, not a race in that component: rule out the
  file system before the code. A "missing dll" ledger line for a DLL the
  image has, or opens failing with STATUS_OBJECT_PATH_NOT_FOUND below
  `C:\Windows`, means something deleted it (a program's cleanup given a
  path gala answered wrongly: an empty path once named the current
  directory, and ODT's setup.exe then deleted `\*`). `events=file,syscall`
  shows NtSetInformationFile class 13 (delete) per handle; the event
  stream slows opens enough to hide such a race, so the ledger (which
  costs nothing) is the first look.

### Hunting a rare hang

- Loop `cargo xtask boot-test <name>` (or `XTASK_REPEAT`) until it
  fails and keep that serial log. After a minute without the program
  finishing the kernel dumps every thread (ARCHITECTURE "Diagnostics of
  stuck and crashed programs"):
  which system call each NT thread is in, on which object, with which
  timeout; at the boot test's timeout xtask asks for a state dump too.
  Tracing (`trace`) changes the timing enough to hide races, so prefer
  the dumps.
- After the first minute the kernel also prints what the ledger newly
  recorded every 30 seconds, so gaps that a screen check's input reaches
  late still show.
- In gala-um, catch a hung instance live and `gdb -p` the `exe` process
  (`thread apply all bt`).
- **A guest that stops with no state dump** (a wedged guest, or a
  wedged QEMU, answers none): the failed log has QEMU's
  view of each CPU at the timeout (`xtask: QEMU's CPU#n: PC=...
  PSTATE=...`, from the monitor). `XTASK_QEMU_GDB=1` (or a monitor
  that gave nothing: `QEMU's CPU registers: none read`) adds QEMU's own
  record (`xtask: gdb: vcpu <n> <field> <value>` lines: halted, PC,
  x0/x1/x29/x30/SP, ELR, ESR, VBAR, TTBR0, the power state, the
  interrupts QEMU holds for it (`interrupt_request`), each generic
  timer's control, compare value and QEMU expiry against `clock
  virtual`; RIP/RFLAGS on x86-64) and every QEMU thread's stack: a
  halted vCPU says the guest stopped (where, and what last called), a
  thread inside `exit()` or a lock says QEMU did; a halted vCPU with an
  interrupt held is a wakeup QEMU lost, one whose timer keeps being
  re-armed is a guest still ticking while it waits. The monitor's PC
  under TCG can be a stale value; gdb's halted flag is not.
  Pitfall: xtask's timeout handling (the NMI request, the monitor, gdb's
  attach) can wake a stalled guest, which then runs on until QEMU is
  killed, so the serial log of a timed-out boot can hold lines printed
  after the timeout, above xtask's lines: a log that reaches the
  kernel's end with a pre-kernel CPU state in gdb's record is such a
  guest. Read where the guest was from gdb's record, not the log's last
  line.
  With `XTASK_REPEAT`, catching a 1-in-100 hang takes a few hundred
  boots; `XTASK_QEMU_LOG=int` adds every exception taken (the last ones
  before the stop). The kernel says each step of its exit (`qemu: ending
  the run (...)`, and on aarch64 `qemu: the run did not end: ...` if
  the semihosting exit returned), and `bootstack` on the command line adds how deep the
  boot stack was ever used.
- **A program hangs without a ledger** (it never exits, so the ledger is
  not printed): add `events=syscall,thread` to its scenario's command
  line and read `target/debug/test-<name>.events.jsonl` while QEMU still
  runs (`grep -v` the calls it repeats; a loop of time queries means it
  waits for a clock to move). Waiting services log a `"ev":"wait"` event
  when they start, so a wait that never returns shows as the thread's
  last line. Do not delete the events file of a running VM (it is still
  open: `/proc/<qemu pid>/fd/` reaches it).
- **A server hangs mid-conversation**: `XTASK_EVENTS=syscall` shows
  which call pended.
- **A wait that ends only at its timeout** although the object was set:
  look for someone resetting it before the waiter looked (ARCHITECTURE
  "Waits").
- **Where a thread was when it was terminated**: log `regs.rip` in
  `on_user_return` (kernel/src/nt/thread.rs) and look the address up in
  the DLL (`llvm-objdump -d` on our own build in
  `target/x86_64-pc-windows-msvc/release/`).
- **"run: address space still referenced N times after exit"** is
  preceded by the holders: the threads not reaped (state, CPU), the
  references reaps in progress hold, the process's own references
  (thread objects, handles in other processes), and the handles that
  name it or its threads (`handles naming it: pid P (name) handle H
  access A Process;`). A live process holding a handle to the exited
  one is usually a wait it never saw end (Crashpad's handler holds the
  browser's process handle until its pool wait on it fires). Count
  them against N: what is left over is held by something else (a clone
  of `Process::space`, a thread object kept by a kernel queue).

### Programs that spin or fail silently (probes)

- **A thread spinning in user mode** (no system calls): the one-minute
  hang dump prints `in user mode at rip ...` (the last timer tick that
  caught it) and the ledger so far; map the rip to a module with
  `events=image`, then `llvm-objdump -d` the DLL around it (gala's DLLs
  name their exports). In gala-um: `gdb -p` the `exe` process; `thread
  apply all x/3i $pc` shows the loop, and the image's export directory
  (read from memory at the 64 KiB-aligned base below the address) names
  the DLL. A GUI program that hangs or spins often waits for something
  gala lacks: the same dump prints the missing-features ledger, and an
  unregistered window class shows there as
  `user32.dll!CreateWindowExW(<class>)`.
- **Probes in gala's DLLs**: a temporary `unsupported(b"PROBE", detail)`
  shows up in `events=syscall` as GalaRecordMissing with its detail.
  Probes are told apart by their name's length (args[1] in the event:
  the event has the name's pointer and length, not its text) and their
  detail (args[3]). When `events=syscall` slows a screen scenario too
  much, write the probe's sequence number and detail into its name
  instead (a stack buffer, e.g. `0012 PROBE_SWP <hex>`): each call is
  then its own ledger line, in order once sorted, without the event
  stream. Put `GetTickCount` differences in the detail to see how long
  things take.
- **A program fails without a ledger entry or a failing system call** (a
  function returned data it did not like): add temporary probes,
  `missing_detail(b"TRACE dll!Function", detail)` at the top of the
  suspect DLL functions (name, class or argument as the detail, or the
  argument text in the name), run, read the `TRACE` ledger lines.
- **Tracing exception dispatch in a third-party program**: a temporary
  `GalaRecordMissing` call in gala's ntdll dispatcher (`seh.rs`: code and
  address in the detail; one per walked frame with its pc and handler)
  shows up in the `events=syscall` stream, in order and per thread; map
  addresses to modules with `events=image` (base and size per process).
- **User faults**: the `trace` flag also logs every user fault (vector,
  rip, cr2), which a system call trace cannot show; an unhandled one ends
  the process with its status through ntdll's dispatcher.
- Remove every probe before committing.

### Fault injection

`cargo xtask fault-test` runs `FAULT_PROGRAMS` in gala-um under
`FAULT_RULES` (`heap:every:2`..`heap:every:499`, `heap:random:20`,
`frame:every:3`, `frame:every:61`, `frame:random:20`, `net_tx:every:3`, a
mixed rule; seeds 1-3; ARCHITECTURE "Fault injection") and sweeps
`FAULT_SWEEPS`: about 13,600 runs in under two minutes; `cargo xtask test`
runs it after gala-um's scenarios (so CI's `linux` job does too), and a
host test (`every_fault_program_runs_in_gala_um`) refuses a
`FAULT_PROGRAMS` entry gala-um does not run (a kernel flag added to its
command line takes it out: give the flagged run a scenario of its own,
as `winsock_async_sampled` is). Each run must end without a
panic, an abort, a hang (10 s) or a valid image reported as a bad one.
`--sweep` fails each heap allocation of each program in turn
(`heap:nth:k`), `--sweep=frame` each frame allocation, `--sweep=net_tx`
each packet; a filter picks programs (`cargo xtask fault-test pipe_test
--sweep`; a full heap sweep is about 14,800 runs in four minutes, a frame
sweep about 3,500). A failed run's whole log is in
`target/failed/fault-<program>-<rule>-<seed>.log`. In QEMU: the
`failpoint_*` boot scenarios, `pagefile_fail` (`pageout:nth:1`: the
page file's first write fails) and `onecpu_lx_unix_wait` (and its twin:
`unix_wait:spin:30` widens every AF_UNIX wait on one CPU),
`usb_serial_slow_gone` (`serial_gone:delay:300` holds a serial port's
letting go, so a program that sees its adapter gone too early finds it
still in SERIALCOMM every time), `update_cut_<n>` (`power_cut:nth:<n>`
stops the machine at step n of an update's install and switch, then a
cold boot of the same disk must run one release whole), or `failpoint=heap:every:97 failseed=7` on
any command line (debug builds). Add a program to `FAULT_PROGRAMS` once
its sweep passes.

To find the code behind a failure, rerun the one rule by hand with
`--failtrace` (kernel: `failtrace`): each injected failure prints a
backtrace, and the program's own symptom (a status, a hang) follows:

    target/debug/um --failtrace --trace --failpoint=heap:nth:976 \
        --module=Windows/System32/ntdll.dll=user/bin/testntdll.dll ... \
        user/bin/pipe_test.exe

- **"KERNEL PANIC: memory allocation of N bytes failed"** is an
  infallible allocation: alloc's `handle_alloc_error` panics. Skip the
  panic and liballoc frames of the backtrace (`handle_error`,
  `with_capacity_in`, `to_vec`, `Clone::clone`): the first kernel frame
  is the culprit. Then run `cargo xtask alloc-audit` (also part of
  `cargo xtask test`): it disassembles the debug kernel and lists every
  kernel function that calls library code which can abort on
  out-of-memory, which clippy cannot see by name (`Clone::clone` of a
  Vec/String/Box, `Extend`, generic code); growth after `try_reserve`
  (`extend`, `resize`, an inlined `try_push`) is excused (`--all` lists
  it too). Fix with the fallible APIs (`mm::heap::try_to_vec` for a
  copy) and check the audit is clean. It needs `objdump` (skipped with a
  warning otherwise).
- **failpoint_heap fails every n-th allocation by count**: a change that
  adds allocations moves the failure onto other paths and can expose old
  gaps.
- **A hang under fault injection may be the test's**: a test thread that
  gives up after a failed call without closing its pipe end, or a loop
  waiting for a thread that CreateThread never made, waits for ever on
  Windows too. Check every result before waiting on what it should have
  produced, and release what the other side waits for on the error path.
  Tell it from a kernel bug with the trace: the kernel's bug is a call
  that returned success (or nothing) while dropping work.
- **What must not fail must not allocate on its way**: ending one's own
  process, reporting a finished I/O request, waking a waiter. Allocate
  beforehand (when the request is made) or keep the state in what
  already exists (the pending entry). `let _ = v.try_push(x)` on such a
  path is the bug pattern to look for.
- **gala-um's host code allocates infallibly** (std, the platform's
  bookkeeping): it runs under `hosted::HostCode`, so injected heap
  failures only reach the NT layer. New host code reached from NT code
  that allocates (a std collection, a thread, printing) needs the guard,
  or a sweep aborts with "memory allocation of N bytes failed" in host
  code.
- **Out of frames looks like a bad image**: when NtMapViewOfSection
  cannot get a frame, the loader reports STATUS_INVALID_IMAGE_FORMAT
  (0xC000007B). Check the free frames (`mm::frame_stats`, the `stats:`
  line) before suspecting the image.
- **A JVM crashing with access violations at odd addresses** after a
  long run may be the machine out of memory: a user page fault that
  finds no free frame becomes an access violation (the commit charge
  covers private memory only; mapped and image pages and the kernel heap
  are not charged). Look for "vm: out of memory" in the log (it names
  the frames by use and the heap) and the free frames on the `stats:`
  line; `persist: free memory stays low` (again each time free memory
  halves) names the files' pages and the scans letting them go; give
  the scenario more memory (`qemu()` in xtask) once what holds it is
  known.

### Deterministic simulation (reproducing a race from its seed)

`cargo xtask sim-test` runs the multi-threaded test programs
(`SIM_PROGRAMS`) in gala-um's simulation (`um --sim=<seed>`,
ARCHITECTURE "Deterministic simulation") under seeds 1..4, each twice:
expected output, the same trace for the same seed, different traces
across seeds. `--seeds 40` explores more, `--seed S` runs only S,
`--all` takes every gala-um program, a filter picks programs.
`cargo xtask test` (CI's `linux` job) runs `SIM_RACE_PROGRAMS` under more
seeds: programs whose race was once lost and is rare, explored across
many seeds rather than pinned to the seeds that found it, which stop
finding it once a change moves the interleavings (`afd_poll_test`, 64:
a notify lost while a socket request was served). A failing
run is reported with its seed, its log
(`target/failed/sim-<program>-<seed>-<run>.log`) and the um command line
that repeats it exactly:

    target/debug/um --cpus=2 --sim=17 --module=... user/bin/pipe_test.exe ''

- Add `--trace` to that line to see every system call with its thread:
  the same seed gives the same sequence each time, so print-debugging
  and `gdb` see the same interleaving (adding log lines does not change
  it). In gdb: `handle SIGSYS nostop noprint`, `handle SIGURG nostop
  noprint`, `handle SIGSEGV nostop noprint` (RDTSC faults on purpose),
  `handle SIGTRAP nostop noprint`.
- In the simulation program code faults on purpose: CPUID (CPUID
  faulting), RDTSC, and any read of KUSER_SHARED_DATA (its page is
  `PROT_NONE`; the read is then single-stepped, SIGTRAP); the spin
  capture single-steps spinning threads. Do not read 0x7ffe0000 from gdb
  expecting data (use the NT layer's copy). A program's own
  single-stepping (the trap flag) still works, except on an instruction
  that reads KUSER_SHARED_DATA.
- Changing the NT layer changes the interleavings a seed makes (a new
  lock or system call is a new decision): keep the seed in the bug
  report, and after a fix check the seed passes and a sweep (`--seeds
  40`) still does.
- `DEADLOCK` (um exits with 4): the dump lists every simulated thread
  (state, deadline) and the NT layer's view (each thread's system call
  and the objects it waits on). Make the smallest test program that
  waits that way and add it to `SIM_PROGRAMS`.
- "not reproducible (watchdog preemptions)": a thread computed in
  program code for about 100 ms without a system call while another
  could run, and the watchdog preempted it where it was (a spin loop that
  repeats exactly is preempted reproducibly instead: "N spin loops
  preempted"). Reported, not failed, for programs outside
  `SIM_PROGRAMS`; a SIM_PROGRAM must repeat. A hang or a wrong result is
  a failure.
- A new multi-threaded test program: add it to `SIM_PROGRAMS` (`true`
  if its system calls can interleave, so traces must differ across
  seeds).

### Clock control, record/replay, slow devices (R7)

ARCHITECTURE "Clock control" and "Record/replay" have the design and
formats.

- **Timeouts, timers, expiry without waiting**: boot (or run in gala-um)
  with `clock=control` and call GalaClockControl from the test
  (`ntrt::clock_control`: `CLOCK_SET_RATE` 0 freezes, `CLOCK_ADVANCE`
  jumps every view of the clock, `CLOCK_SET_SYSTEM` moves only the
  system time). Freeze first, then advance: the views then move by
  exactly the amount, and waits in progress whose deadline passed end
  (`clock_test` is the example). Without the call: `clock=rate:1000`
  runs a whole program 1000 times faster, `clock=system:2147483648`
  starts it in 2038, `clock=freeze` stops the programs' clock (the
  kernel keeps its own).
- **A failure that depends on outside input** (timing, random numbers):
  run it in gala-um with `--record=f.rec` until it fails (with `--sim`,
  vary the seed), then `target/debug/um --replay=f.rec --module=...
  program.exe` repeats it with the same settings and inputs; add
  `--trace` or attach gdb to the replay. In QEMU, `XTASK_RECORD=1 cargo
  xtask boot-test <name>` records every boot (`xtask: recording
  target/debug/test-<name>.rec` in the log; random numbers and the boot
  time); replay one with `cargo xtask iso --scenario <name> --file
  target/debug/test-<name>.rec=gala replay=test-<name>.rec run=...` or
  in gala-um (`--replay`: a kernel recording replays there too).
  `replay: diverged at ...` names the first input the recording did not
  have (the run took another path, or a helper thread ran longer).
- **A slow disk**: `failpoint=disk_io:delay:<ms>` (with `persist`).
- **A wakeup lost inside a wait**: `failpoint=unix_wait:spin:<ms>` spins
  in each AF_UNIX wait that would block, before `prepare` and after it,
  so a peer's change lands while the waiter runs and the timer preempts
  it between the halves; on one CPU (`onecpu_` scenarios) the peer is
  what runs. `sched: preempted between prepare_wait and wait: N times`
  after the summary says the window was hit. A hang then shows its
  waiter in the state dump as `Waiting ... at <site>, off its CPU
  before its wait` (ARCHITECTURE "Threads and scheduling").
- Keep checked-in recordings (`user/replay_test/replay_test.rec`)
  readable: a format change bumps `replay::VERSION` and the reader keeps
  the previous version.

### Lock-order checking (lockdep)

Debug kernels, host tests and gala-um panic with `lockdep: X taken by
thread N while holding Y (taken by thread M), but Y was taken while
holding X before` on the first lock-order inversion (ARCHITECTURE "Built
in early"), and with `lockdep: releasing X turns interrupts on while Y
is still held (locks released out of order); Y was taken by thread M,
and X is released by thread N` when IrqMutex guards drop out of order.

- **Read the two threads first** in the out-of-order message. The held
  locks belong to the CPU, not to the thread, so when M and N differ the
  bug is not where the panic is: thread M left Y held across a wait, a
  yield or its end, and thread N is merely the next thread to run on
  that CPU and release a lock. Look for Y's guard living across a
  `sched::wait`, `yield_now`, `sleep_ms` or a blocking call in M, not in
  the code the panic points at. Thread numbers are the log's own
  (`14`, or `14.2` once a thread record has been reused).
- A class name longer than 96 bytes is shown cut, with `..`.
- A class is the protected type, so give a lock over a plain type
  (`u32`, `Option<id>`, `()`) a name with `IrqMutex::named("module.field",
  value)`, or unrelated locks of that type share a class and report
  false inversions.
- A guard taken inside a format macro's arguments (`info!("{}",
  *a.lock())`) lives to the end of the statement: read such values into
  locals first. A guard bound to a name lives to the end of its block,
  and binding that name again only shadows it (`let name = t.name.lock();
  ... let name = service_name(n);` holds the lock to the end of the
  loop's body): give such a guard a block of its own.
- `lockdep: thread N copies user memory while holding X` comes from
  `nt::process::with_faults`, which every copy of a program's memory
  goes through: the copy makes a page that is not there and waits for
  the file or the disk. Hold no lock over `Process::read`, `read_u64`,
  `write`, `write_iosb` or anything that calls them (`crashreport::At`,
  `abi::stub_return_address`, `wow64::saved_registers`); take what the
  copy needs out of the lock first (the handle table's `get` clones the
  entry for that).
- The guard of a temporary in an `if let` scrutinee (`if let Some(e) =
  p.handles.lock().get(h)`) lives to the end of the `if let` body: bind
  the value first (`let e = p.handles.lock().get(h);`).
- An event's or a log line's arguments are formatted with the debug
  console's lock held (`events::emit`, `info!`), so a `Display` of a
  value that reads the program's memory or takes another lock is that
  mistake once removed: read what the line names into locals before the
  macro (`nt::syscalls::syscall_event` reads a call's stack arguments
  and looks the waited-on object up first).
- A path whose lock is what keeps the work in order, and so cannot let
  it go yet, makes a `sync::lockdep::UserMemoryUnchecked` guard with the
  lock already held, says in a comment why, and gets an entry in
  ROADMAP's "Stopgaps (to replace)". No path has one: AFD was the last
  and now takes the request out of its queue, leaving a marker in its
  place, so the order its lock kept survives the lock being let go
  (ARCHITECTURE "AFD"). It is not a way around a new mistake: a copy
  that waits still panics in `none_held_at_switch`, and a new guard
  needs the owner's word.
- Diagnostic code that peeks at a lock from an interrupt, an NMI or a
  panic uses `IrqMutex::try_lock_untracked`: a tracked `try_lock` there
  teaches lockdep an order no real path has, and a later correct path
  panics as an "inversion".

### Debugging tools

- `XTASK_VERBOSE=1 cargo xtask boot-test name` prints the serial log
  while it runs.
- Kernel command-line flag `trace` logs every system call with arguments
  and status (`trace: pid 4 tid 8 NtWriteFile(...) -> 0x0`) and every
  user fault; add it to a scenario's `cmdline` temporarily (it changes
  timing).
- `XTASK_QEMU_ARGS="-d int -D qemu.log" cargo xtask boot-test name`: the
  interrupt log shows every exception with the full register state
  (EFER, CR4, TR...), which is how per-CPU setup bugs show up (#UD on
  `syscall` = EFER.SCE missing on that CPU).
- `cargo xtask symbolize <serial log>` resolves the kernel addresses in
  any log.
- The event stream (`XTASK_EVENTS=all`) writes JSON lines (system calls
  with timing, image maps, threads, processes, faults) to
  `target/debug/<iso>.events.jsonl`; filter with `jq` or grep. Handle
  values are reused at once (the lowest free slot), so follow NtClose and
  creation order rather than guessing which handle is which from the
  value.
- Reading MSVC C++ EH data (as data, from .pdata/.xdata):
  check the format before decoding. A FuncInfo starting with the magic
  number 0x19930520-0x19930522 (bytes `22 05 93 19`) is the older format
  (__CxxFrameHandler3: try blocks, unwind map, an ip-to-state map with
  absolute RVAs); FH4's FuncInfo4 starts with a one-byte header. Reading
  FH3 data as FH4 gives plausible-looking nonsense. The handler data of
  a GS-checking handler is the FuncInfo RVA, then the GS data.
  `llvm-readobj --unwind` shows unwind data.
- **One CPU**: `XTASK_QEMU_ARGS="-smp 1" cargo xtask test` runs the whole
  suite on one processor; only the checks that expect two processors
  fail. The `onecpu_*` scenarios do it for a few.
- **TLB or migration suspects**: boot with `tlbparanoid` (a bug that
  goes away with it is a TLB bug), `nomigrate`, `checkuser`, `framecheck`
  (ARCHITECTURE "Kernel command line"); the shootdown counters before
  `boot ok` include threads moved to another CPU mid-shootdown.

### A boot that ends without a word

The serial log just stops and QEMU "exited with Some(0)": the machine was
reset (a triple fault, with `-no-reboot`) before the kernel could say
anything. Read, in this order (OBSERVABILITY "Early boot"):

1. the `xtask:` lines at the end of `target/failed/<scenario>.log`: how
   QEMU ended, the vCPUs it made, the host's load (a load average far
   above the host's CPUs makes vCPUs late);
2. `target/<profile>/<image>.phases.log`: the last `phase` line is how
   far the boot got (`fault`/`panic` lines are exceptions on the way);
   the CPU in it says which CPU wrote it;
3. `<image>.qemu.log`: "Triple fault" and the register dumps of CPU
   resets (an INIT is a reset too); a dump of CPU 1 with RIP in low
   memory or at HHDM + a low address is an AP in a bootloader
   trampoline;
4. `<image>.bios.log`: SeaBIOS (how many CPUs it found, the boot
   device).

For the exception's own state use `XTASK_QEMU_LOG=int,cpu_reset` (every
exception with its registers in `.qemu.log`: large; with
`XTASK_REPEAT=n` each failed boot keeps its own `.rN.*` files).
`smp: ... CPUs online` lower than asked: the bootloader missed an AP and
the kernel could not start it either; xtask boots such a VM once more and
says `VM got 1 of 2 CPUs (host overloaded?)`, keeping the short boot's
logs (serial, phases, qemu, bios) as `*.short-cpus.*` next to the image. A
reset with no word is typically an AP that Limine timed out on (its vCPU
thread did not run in time on a loaded host, seen at load averages of
12-20) and that later ran Limine's trampoline without its identity map and
triple-faulted; the kernel shelters such APs (ARCHITECTURE "APs the
bootloader missed"; `smptest=late`, `smptest=hide` reproduce a late or
hidden AP). To make Limine miss an AP for real, hold the AP's vCPU thread:
QEMU with `-name x,debug-threads=on`, then ptrace-stop the thread named
`CPU 1/TCG` (PTRACE_SEIZE + PTRACE_INTERRUPT) once SeaBIOS has printed
"Booting from" (SeaBIOS waits for every CPU) and release it after the
kernel banner; `smptest=late` is the in-guest, deterministic version.

### Debugging a kernel handover (R9)

The handover's design: ARCHITECTURE "Kernel handover", "Programs across
a handover", "Sockets across a handover", "Desktops across a handover",
"Versions and negotiation".

**The jump** (`cargo xtask boot-test handover_same`):

- With `XTASK_VERBOSE=1` every kernel prints its banner again;
  `handover: generation A -> B: record ...` (written by the old kernel:
  where the record, the new image and the scaffold are) is the last line
  before the jump, and `handover: generation B (from generation A)` the
  new kernel's first word about it.
- Nothing after the jump line: the new kernel died before its console
  came up (a triple fault resets the VM, `-no-reboot` ends QEMU).
  `XTASK_QEMU_ARGS="-d int,cpu_reset -D qemu.log"` shows the faulting
  RIP and CR3: a CR3 equal to the scaffold's table pool and a RIP in the
  kernel window means the new image or its mapping is wrong (check
  `prepare`); a RIP at the trampoline's identity address means the jump
  code or its GDT. `XTASK_FIRMWARE=uefi` runs the same under OVMF.
- `NotParked(n, m)` in the panic: a CPU did not take the park IPI
  (interrupts off for 2 s: a lock held, or a CPU spinning with
  interrupts off).
- A refused record panics with `bootloader handoff rejected: handover
  record: ...` (CRC, version, a REQUIRED section this kernel does not
  know). The record's format and tests are in
  `kernel/src/handover/record.rs`. A new kind of state goes into a new
  section (or new fields at the end of one, its version raised), never a
  changed meaning of an old field; add a round-trip test and an "older
  writer" test.

**Programs** (`handover_idle`, busy ones `handover_k32`):

- `handover: refused: <reason>` says what stopped it (the programs go
  on). A thread that "runs user code" or "is not blocked yet" for 3 s
  never reached a wait or the user-return hook (a busy loop, a CPU with
  interrupts off, or in `thread_entry` without having entered user
  mode); "is in a system call that cannot be made again (NtXxx)" names a
  call blocked for 3 s that is not in `syscalls::restartable` /
  `restart_as` (make it restartable only if it has done nothing while
  blocked: the reissue does it all again).
- `handover: carrying N process(es), ...` (with `(3 stopped in user
  mode)` for busy ones) is the last line before the record; in the new
  kernel `handover: resumed process ...` and `... resumed, N ms after the
  record`. `cannot resume the programs: Failed { section, index, status
  }` names the record section and entry that could not be rebuilt (the
  programs are then lost: the record is past the point of no return;
  check what the old kernel wrote in `carry::Programs::write`).
- A carried thread that faults or returns garbage right after the
  handover: its registers come from `in_syscall` (the `syscall`'s) and
  its x87/SSE state from the scheduler's saved context; the call is made
  again through `arch::syscall::reissue`. USER threads come back through
  `thread_entry`'s parked path (IRETQ with every register, `fxrstor` of
  the held FXSAVE). A DLL page with wrong contents means the layout
  differs (`INVALID_IMAGE_HASH` in `cannot resume the programs`) or a
  page was taken as shared that was private (only borrowed frames equal
  to `ImageLayout::view_frame` are IMAGE_VIEW).
- A sleep that ends early or late across a handover is the clock: the
  tick count must go on from the record's (`time::resume`), at the first
  boot's timer rate (CLOCK v2).
- Something new a program can hold must be carried or refused in
  `carry::check_object` (the match is exhaustive over `ObjectBody`: a new
  object kind does not compile until it is decided).
- A new system call that blocks: decide whether a thread blocked in it
  can be carried (`syscalls::restartable` and `restart_as`); a call with
  a side effect before its wait (signal-and-wait, alert-by-id) carries
  its blocked half as the plain wait.

**Desktops** (`handover_desk`, ARCHITECTURE "Desktops across a
handover"):

- `handover: carrying session N's desktop: ...` (before the record) and
  `handover: session N's desktop resumed: ...` (after it) give the
  windows on the screen and in the registry, the messages and the input
  carried; a count that differs between them is the place to look
  (`collect_desktops`, `restore_desktops`). A refusal names the
  desktop's state (`a mouse button held down on the desktop`, `the
  network flyout open on the taskbar`, ...): `desktop::carry_refusal`.
  The network icon and the wlanapi sessions have lines of their own
  (`carrying wlanapi session N of process P`, `carrying session N's
  network icon`, `carrying the wireless interface`, and after it `wlan:
  session N (pid P) carried by the handover`, `wlan: connected to "X"
  (carried by the handover)`); a program whose wlanapi thread does not
  wake after it is a restart refused (`restart_as` takes only
  IOCTL_WAIT), one whose interface is disconnected after it is a join
  that failed (`the connection ... could not be made again`, with the
  `wifi: association ... failed` line before it). `wlan=` must be on
  the next kernel's command line too.
  Composition layers have lines of their own (`carrying session N's
  composition layers: ...`, `... composition layers resumed: ...`); a
  rebuild that fails at LAYERS is a picture that does not fit its
  window (`State::adopt_layers`).
- A program's window station or desktop that OpenWindowStation or
  OpenDesktop does not find after the handover: `handover: 1 window
  station(s) and 2 desktop(s) a program made, made again` counts what
  `restore_stations` made; each is pinned (`NamePin`) until the handles
  and connections hold it, and loses its name if the pin goes first
  (its last "handle" closed). One made with the wrong descriptor: its
  SECURITY entry (the made object starts without one).
- A window that comes back blank or at the wrong place: its pixels are
  winstate's `client` in DESKTOPS (checked against its client size on
  reading: `INVALID_PARAMETER` in `cannot resume the programs` with
  section 48); the frame is drawn whole by `desktop::adopt`. A program
  that draws nothing after it: its surface section's frames must be in
  USER_FRAMES (the registry's surfaces are collected before the object
  walk).
- A message posted before the handover that never arrives, or arrives
  twice: the registry's `posted` is carried as it is and the window's
  queue event is the listener's (EVENTS); a SendMessage that never
  returns: its sender is blocked in GalaWindowSendWait (restartable),
  the sent message's `done` event is carried with it.
- A key that stays down, or comes up twice: `State::held` (what went
  down) and `swallowed` (what the handover released) in winstate; host
  test `a_held_key_is_released_once`.
- A test that compares the frame before and after (handover_desk_test)
  reads it where the pointer is not: the pointer is drawn into a Test
  frame, down and right of its hot spot.

**Console windows** (`handover_desk_console`, ARCHITECTURE "Console
windows across a handover"):

- `handover: carrying console N: ...` and `handover: console N resumed:
  ...` give each session's host, processes and pending output; a
  Command Prompt that stops answering after it: its thread is in a
  console read made again (restartable), whose line is the session's
  `editing` and `ready` (CONSOLE_SESSIONS); a window that stops drawing:
  conhost waits on the session's carried host event.
- `refused: a program waiting for its console window`: a start menu
  launch of a console program waits for conhost to be input idle; it
  passes in a second or two, so a test opens the prompt and waits for
  its window before it asks for the handover.
- The scenario types with injected keys (Test presenter): with `as=system`
  the start menu starts its programs as SYSTEM in the menu's session
  (`action::menu_token`), so the prompt is on the desktop the test
  reads; a console window's output is also in the serial log, which is
  where the scenario finds `C:\users>` and `C:\windows>`.

**Registry keys** (`handover_desk_registry`, ARCHITECTURE "Registry
keys across a handover"):

- `handover: carrying N open registry key(s) ...` and `handover: N open
  registry key(s) resumed, M change notification(s)` must agree; a key
  the next kernel does not find is named (`the open registry key
  \REGISTRY\... is not in this kernel's registry`): its REGISTRY change
  was skipped (`... applied: ... K skipped`) or never carried -- a key
  made before `registry::mark_boot_done` is a boot key, which the next
  kernel's boot must make again itself.
- A notification that never fires after the handover: the watch's
  owner is the new key object (`regnotify::adopt`); one that fires at
  once: its `changed` was carried set (a change with no request
  waiting), as on Windows.

**Changing the record's format** (R9 (d)): change the section's writer
and reader (fields at the end only), raise its version in
`handover::version::KINDS` (and its comment), decide `must_read` (raise
it to the new version only if a reader ignoring the new fields would lose
what a program sees), make the reader give the new fields their defaults
for older versions, and add host tests (the previous version read with
defaults, the new one round-tripped). Run `cargo test -p kernel --lib`
and `cargo test -p kernel --lib --features handover_next handover::`
(both builds), then `cargo xtask boot-test handover_upgrade` and
`handover_downgrade_refused` (the default build to the next and back: if
the default build now writes what `handover_next` writes, move
`handover_next` ahead so the scenarios still cross a format change).
`handover: refused: the next kernel (...) reads X up to version N` is
negotiation working; `bootloader handoff rejected: handover record:
section X version V needs a reader of version M` in the new kernel means
a record got past negotiation (a must_read the note did not match):
check `KINDS` against the writers (`readelf -n` on the kernel shows the
note).

**Sockets** (`handover_net`): `handover: carrying N socket(s): C TCP
connection(s), L listener(s), U UDP socket(s); the network is stopped`
in the old kernel, `handover: N socket(s) resumed; the network was
stopped for X ms` in the new one.

- `refused: the network did not stop`: the net thread did not park
  within 1 s (it is stuck in a poll or a notify hook).
- A connection that hangs after the handover: compare the carried
  `ConnState` with what the peer expects (sequence numbers:
  `send_unacked`/`send_last`, `recv_first` plus the unread bytes is
  RCV.NXT); a reset right after it means the new kernel's socket was not
  found for the peer's segment (smoltcp answers unknown segments with
  RST: an entry not rebuilt, a wrong tuple or listen address).
- `Failed { section: 34/35, .. }` in `cannot resume the programs` names
  NET or SOCKETS (`afd::adopt`, `tcp::adopt_entry`: NO_MEMORY also when
  a carried buffer is larger than this kernel's `BUFFER`).
- The host test `net::tcp::tests::connections_go_on_in_a_new_stack`
  carries a loopback stack into a new one without booting.

**Upgrading smoltcp**: it is vendored (`vendor/smoltcp`, a
`[patch.crates-io]`, not a workspace member) with gala's patch between
`gala: begin`/`gala: end` markers in `src/socket/tcp.rs` (and
`#![allow(warnings)]` in `src/lib.rs`: a path dependency's warnings are
not capped). Copy the new release from the registry (drop examples,
benches, dev-dependencies from its `Cargo.toml`), apply the marked
blocks again, run `cargo test -p kernel --lib net::tcp handover::` and
the handover_net scenarios; the record (`ConnState`) changes only if the
new release's behaviour needs more state. Record the version in
THIRD_PARTY.md.

## Things that are easy to get wrong

Pitfalls met so far, by area. Test-writing pitfalls are under "Test
programs", harness ones under "Scenarios", FlaUI's under "FlaUI".

### Kernel code

- **The boot information stays small**: `boot::BootInfo` is built on
  the bootloader's 64 KiB stack and moved by value on the way to
  `kmain`, which a debug build does by copying it several times. A
  parsed IVRS in it (3 KiB more) made a debug boot fault inside
  `mm::take_back_boot_memory`, its own locals overwritten by the 0xb0
  the reclaim poisons freed boot memory with; what a table says at
  length is parsed later into the heap (the IVRS's bytes are carried,
  `iommu::init` parses them), or copied into a static (the
  framebuffer's mode list and EDID, 4 KiB: `display::BOOT_SCREEN`).
- **A pixel loop calls nothing a pixel**: the kernel's test builds are
  `opt-level = 1` with a codegen unit per module, which inlines little,
  so a method call a pixel (an `encode`, a 4-byte `copy_from_slice`)
  made `Surface::write_row` 25 times slower than a plain store (52 ms
  against 2 ms a 1280x800 frame, measured on the host), and the
  desktop's presenting time showed up in Task Manager's numbers
  (`taskstats`, `taskmgr`). Choose the layout once a row and store
  whole arrays (`as_chunks_mut::<4>()`, `*out = c.to_le_bytes()`).
- **A kernel build takes no incremental cache**: with a codegen unit per
  module (the root Cargo.toml says why), an incremental rebuild has
  produced an rlib whose unit for one module refers to another module's
  private statics and anonymous constants under names no unit defines,
  and the link fails with `undefined hidden symbol:
  kernel::nt::<module>::<STATIC> (.llvm.<id>)` (or
  `anon.<hash>.<n>.llvm.<id>`) while the same sources link clean --
  `cargo check` sees none of it, the failure being the linker's. Every
  kernel build `cargo xtask` makes sets `CARGO_INCREMENTAL=0`
  (`trust::kernel_env`); a `cargo build -p kernel --bin kernel --target
  x86_64-unknown-none` run by hand needs it in front, and a tree that has
  already hit this links again once it is there (no clean needed).
- **A file's data may be on the disk only** (a disk-backed C:, ARCHITECTURE
  "A disk-backed C:"): `RamFs::read`, `write`, `set_size` and
  `page_address` can fail with `FsError::NotResident`, and only a caller
  outside the file system's lock can read the page. Go through
  `nt::file::read`/`write`/`set_size`/`page_address` or
  `nt::file::with_pages` (lx: `with_pages_errno`), never `with_fs(|fs|
  fs.read(...))`; a closure given to `with_pages` runs again after each
  page is read, so it must be safe to repeat.
- **Single-frame allocations are the common case**: every file page and
  every heap page is one frame. `FrameAllocator::allocate_contiguous`
  scans frame by frame from frame 0, so with memory full of file pages
  each allocation cost a scan of the used frames (writing 640 MiB took
  minutes, 92% of samples there); one frame goes through `allocate`'s
  word search from a hint. Profile (`XTASK_EVENTS=sample`, `cargo xtask
  profile`) before guessing at a slow file workload.
- **xtask feeding a child through pipes writes from a thread**: a tool
  that answers as it reads (`llvm-symbolizer` in `cargo xtask profile`)
  fills its stdout pipe while xtask is still writing its stdin, and both
  block for good if xtask writes everything before it reads (a long
  run's kernel addresses did). Write stdin on a thread of its own and
  read the output meanwhile (`wait_with_output`).
- **The seams**: core code (`net/`, and anything a second personality
  shares) reaches threads, waits and time through `crate::runtime`, not
  `crate::nt::platform` (the NT layer's seam) and not
  `crate::sched`/`crate::time` directly (those do nothing in gala-um). A
  new process constructor must set `personality` (ARCHITECTURE "The
  seams") and attach a quota block to its handle table (`quota`,
  `HandleTable::attach_quota`: a table without one charges and limits
  nothing).
- **Handles go in through `HandleTable::insert`, and its error is the
  caller's status**: it fails with STATUS_QUOTA_EXCEEDED or
  STATUS_INSUFFICIENT_RESOURCES at a process's quotas, not only
  STATUS_NO_MEMORY; mapping every failure to NO_MEMORY hides which
  limit a program hit (ARCHITECTURE "Pool and handle quotas").
- **Kernel memory a process makes grow is charged when it grows**: a
  new buffer, queue or list that a program can fill (a socket's
  buffers, a port's packets, a token's default DACL) takes its charge
  from the owner's quota block before it allocates (`crate::quota`:
  `Held`, `Block::try_charge`; `nt::quota::grow` for an object's), and
  gives it back when it goes; a refusal is the program's status
  (STATUS_QUOTA_EXCEEDED, WSAENOBUFS, ENOBUFS), not NO_MEMORY. Core code
  (`net/`) charges `crate::quota::Block`, never `nt` types. Something
  retried on every poll (a listener's listening socket) asks
  `Block::fits` first once refused, or each poll logs and counts a
  refusal.
- **A new `ObjectBody` variant over a few hundred bytes is boxed**:
  every object is the size of the largest variant (an unboxed 10 KiB
  thread once made every event cost 10 KiB, all of it charged to pool
  quotas); `nt::quota::tests::objects_stay_small` checks it.
- **No lock in a log line's formatting**: a `Display` that takes a lock
  runs while `print` holds the serial port's, so the port is then
  "taken before" that lock, and the first log line written under it
  makes lockdep panic (debug kernels). The console's lock must stay the
  last one taken: take what the line needs first (`quota::peaks()`),
  and do not log while holding a lock that a line's formatting takes.
  A description that needs locks is rendered into a buffer first and
  the buffer is logged (`unix::described`, used by the state dump:
  a `Display` that read a socket's state under the port made the
  dump of a Wayland client's connection panic).
- **Host unit tests have no console**: code that logs (`info!`, `warn!`)
  writes to the serial port and crashes a host test (SIGSEGV); keep the
  logging out of the tested path or under `cfg!(not(test))`.
- **Arch code** (declared before `console` in lib.rs) writes
  `crate::info!`/`crate::warn!`, not the bare macros.
- **Multiprocessor**: all CPUs schedule threads, and any thread, the
  boot thread included, can move between CPUs at any reschedule. Never
  rely on "interrupts off" as a lock; use `sync::IrqMutex`. Per-CPU data
  lives behind GS (`arch::percpu`); per-CPU hardware setup belongs in
  each CPU's own init path (`ap_main` / early `kernel_main`), never in
  code run later by a thread. Per-thread state goes in `sched::Thread`
  or `NtThread`, not in a global "current request" slot.
- **Per-CPU state read while interrupts may be on** (system calls run
  with `sti`) must be one GS-relative load (`percpu::cpu_index`,
  `percpu::personality`): reading `gs:[0]` and then a field can land on
  another CPU's block after a migration. A per-CPU index read with
  interrupts on is stale after the next instruction: use it only with
  interrupts off or for diagnostics.
- **IrqMutex guards go in reverse order**: each guard restores the
  interrupt flag it found, so dropping an outer guard before an inner
  one turns interrupts back on while the inner lock is still held (the
  thread can then be preempted holding it). Let guards drop at scope
  end, or drop them innermost first; debug kernels panic otherwise. No
  `schedule()` with a lock held.
- **Read-modify-write of shared kernel state in one lock hold**: reading
  a value under a lock, dropping it and storing a value computed from it
  under a second hold loses whatever happened in between (two
  NtReleaseSemaphore calls at once once added one, and a wait satisfied
  in between was undone). Use one hold, or the dispatcher's
  `update_signal`/`change_mutant`. A heap corruption in a program with
  its own garbage collector is worth checking against the
  synchronization services its stop-the-world uses (for HotSpot on
  Windows: semaphores, events, critical sections), not only the memory
  manager; `smpsem_test` is the pattern for such a test.
- **Waits**: every `prepare_wait`/`wait` sits in a loop that re-checks
  its own condition and deadline (`sched::wake` wakes a waiting thread
  whatever it waits for). Kernel code that shares one event between
  several waiters must not count on each waiter seeing it set: a count
  or generation next to it (GalaConsoleCtrl's) says what happened.
- **Signals**: never read-modify-write a signal with `signal_state()` +
  `set_signal`, and never reset a signal after testing other state
  outside `wait::update_signal`: both lose wake-ups under SMP
  (`smpsem_test`, `smprace_test`; ARCHITECTURE "Waits").
- **A request that ends a stream waits for the pending ones that write
  it**: an asynchronous driver (AFD, pipes) may hold requests whose
  bytes are not in the stream yet (an overlapped send waiting for room);
  a shutdown, disconnect or end-of-file marker taken at once overtakes
  them, and the peer sees a clean end of stream short of the data. Order
  it behind them (AFD's `send_side`, ARCHITECTURE "AFD"); a call that
  must not block, like shutdown, records it and the last pending
  request's completion carries it out.
- **Termination-aware waits** call `thread::wake_if_terminating()` right
  after `platform::prepare_wait`; checking `is_terminating()` before
  marking the thread waiting loses a termination request made in
  between.
- **Memory manager locks**: a VAD change and the matching page-table
  change happen under one hold of the VAD lock (views, VAD, space;
  ARCHITECTURE "Virtual memory"); reading the VAD, dropping its lock and
  then mapping lets a fault or service on the other processor act on the
  state in between. Nothing that may write user memory (with_fs, which
  delivers directory change notifications) may run under those locks:
  lockdep panics.
- **Changing user mappings** goes through `process.space.lock()` (a
  `SpaceGuard`): the guard's drop does the TLB shootdown and frees the
  unmapped frames. Do not free user frames any other way while the space
  may be live.
- **32-bit system call arguments**: a ULONG (lengths, classes, codes,
  flags) passed on the stack, and sometimes in a register, has garbage in
  its upper half. Read it with `arg!(call, n) as u32` (NtCreateFile once
  read EaLength as 64 bits, `0xc0_0000_003a`; `XTASK_EVENTS=syscall`
  showed it).
- **Vector state**: the kernel is soft-float; never add code that uses
  x87/SSE/AVX registers in the kernel (the user's state is live in them
  during system calls and traps). Read a thread's saved state only
  through `Context::saved_xstate` or `xstate::save` (both `normalize`:
  XSAVEOPT leaves components in their initial state unwritten), never
  write a thread's switch area, and load user-supplied state only
  through `xstate::restore` (it sanitizes: a bad XSTATE_BV or MXCSR bit
  makes XRSTOR fault in the kernel). `XState` is 2.7 KiB: keep copies
  off deep kernel stacks.
- **Kernel stacks are 64 KiB** (kernel threads' and the boot thread's),
  and a debug build makes a by-value copy of a large table twice (the
  value and its temporary): never copy a fixed table onto the stack to
  print it or snapshot it: move what is printed to the heap, as the
  ledger's dump does (`Ledger::take_rows`; its 512 rows copied by value
  made a 72 KiB frame). A record made by value (`KArc::try_new(Process
  { .. })`) goes over the stack too: keep its large parts in boxes, as a
  process's crash notes are (`crashreport::NoteSlot`). The deepest path
  is a program started by one the ARM64 kernel emulates. A double fault whose rsp sits at the
  bottom of a kernel stack is this: find the function's frame with
  `objdump -d` (the `sub ...,%rsp` or the stack-probe loop's
  `sub $0x...,%r11`).
- **Kernel code that host unit tests reach must not log**: `info!`/
  `warn!` write to the serial port, and in a `cargo test -p kernel
  --lib` build the test binary dies with SIGSEGV and no test name
  ("process didn't exit successfully ... signal: 11"). Gate the log
  lines with `#[cfg(not(test))]` or a wrapper compiled out under
  `cfg(test)` (`nt::session`'s and `display::virtio_gpu`'s `log!`), or
  keep what is to be told in the state and let the module's free
  functions write it, which the tests do not reach (`nt::desktop`'s
  `Quieted` and `tell_quiet`); events are fine (`events::emit` is a
  no-op in tests). Find the test
  with `--test-threads=1` or by filtering module names.
- **Window behaviour belongs in `nt::winstate`**: what a window is
  (rectangles, Z order, focus, capture, client pixels, input for
  programs, the named actions) lives there, which every desktop has, a
  bare one too; `nt::desktop` only draws it (frames, taskbar, start
  menu, pointer). A change to window behaviour made in the compositor
  instead is missing where nothing shows the desktop
  (`noscreen_windows`, `server_profile_windows`).
- **Windows live in a session**: kernel code reaches the window
  registry, WinEvent hooks and shasha's desktop through the process
  (`process.desk.windows` / `.hooks` / `.shell`), never a global;
  `desktop::screen(shell)` is None for a session the console does not
  show. An HWND of another session is no window
  (ERROR_INVALID_WINDOW_HANDLE; `events=window` and the log say where it
  is).
- **32-bit code (WOW64) and the segments**: DS, ES and FS are per CPU,
  not per thread: a WOW64 thread gets them (and this CPU's TEB32 entry)
  at every switch to it (`sched::set_teb32`, `percpu::load_teb32`);
  32-bit code with DS 0 faults at its first memory access. Never load
  GS for a WOW64 thread: its base is the 64-bit TEB, through which
  wow64.dll finds the thread's CPU area. `syscall::enter_user_regs`
  always returns with CS 0x33: anything that redirects a thread
  interrupted in 32-bit code (an exception, an APC) must enter 64-bit
  code (wow64.dll's dispatchers), never resume at a 64-bit address with
  the frame's CS 0x23: a trap frame redirected there gets CS 0x33 and
  SS 0x2b too (`process::deliver_to_user`), on the thread's 64-bit stack,
  not the 32-bit one.
- **Registers, flags and debug registers from a program are checked
  where they come in** (ARCHITECTURE "Processor state from user mode"):
  a new path that takes a rip, rsp or flags from user memory checks
  `is_valid()` and answers as its ABI says, before it calls
  `continue_with` or sets a frame; a debug register goes through
  `DebugRegs::sanitized`. The arch layer's `refuse_return` is a last
  guard, not the check. A test of such a case expects the kernel to
  survive, so before the fix it is a kernel panic: `cpu_entry_test
  <case>` runs one of its cases alone, to see each fail on its own.
- **QEMU's TCG (xtask's `-cpu max`) takes a 32-bit SYSCALL through
  IA32_CSTAR** (as AMD's processors do), and KVM on an Intel host raises
  #UD in the processor: `wow64_syscall_test` passes both ways, but only
  the first reaches `gala_syscall32_entry` and logs `syscall32:`. A
  local TCG run is the way to exercise that entry on an Intel machine.

#### QEMU's AMD-Vi IOMMU

What QEMU 11.1.3's `amd-iommu` does, measured black-box (ARCHITECTURE
"DMA remapping (AMD-Vi)"); a run on real AMD hardware is still owed
(ROADMAP AMD A6):

- Without `dma-remap=on` (its default is off) a device's DMA is not
  checked against its domain: a virtio-rng in a domain whose tables no
  longer map its buffers wrote them, and nothing was logged. With it,
  the same write faults.
- A virtio device's DMA reaches guest memory directly, whatever the
  IOMMU's tables say, unless the device has `iommu_platform=on` (it then
  offers VIRTIO_F_ACCESS_PLATFORM, which gala accepts); QEMU refuses
  that property on a legacy or transitional device ("VIRTIO_F_IOMMU_PLATFORM
  was supported by neither legacy nor transitional device"), so the
  device must be modern-only too (`disable-legacy=on`).
- Its IO_PAGE_FAULT entries carry the event code and little the
  specification puts beside it: the domain and the address are zero, of
  the device id only the device and function are there (the bus reads
  zero: 01:00.0's fault names 00:00.0, 00:04.0's names 00:04.0), and the
  flags do not follow the specification's layout (a device's write to
  an unmapped page is entry `0x200a000000000000 0`, a read
  `0x2009000000000000 0`; bit 3 of the flags is always set). So on QEMU
  the fault line reads `IO_PAGE_FAULT from 00:00.0 in domain 0 (no
  domain) at 0x0`, and `pcitest=iommu_fault` accepts that entry (domain
  and address zero, the requester's device and function) as the fault
  (any other mismatch fails).
  One access the device retries is many identical entries (17 for one
  virtio-rng request): logged as one line with the count.
- A driver whose device is in a domain gives it only memory from
  `DmaRegion::for_device(bytes, dev.dma_domain())`: a `DmaRegion::new`
  handed to it is outside the domain, and the device's access faults
  (on QEMU only with `dma-remap=on`, which is why the scenarios set it).
- Its EFR reads `0x29d3` (PreF, PPR, GT, IA, GA, HE, 6 host levels);
  a COMPLETION_WAIT is answered within about 100 us under TCG.
- Emulated PCI devices go through it with nothing of their own to set:
  QEMU's AHCI, NVMe and xHCI, given memory outside their domain
  (`DmaRegion::new` while attached), fault and fail (AHCI's IDENTIFY
  never finishes, NVMe reports a fatal status, xHCI's commands go
  unanswered); `iommu_platform` is a virtio property only.
- Its IVRS: a type 0x10 and a type 0x11 block for the one unit (the
  same entries in both), a select entry per function on
  the root bus, a range per root port's bus, and an alias range per
  bus behind a PCI bridge: behind a pcie-pci-bridge the secondary bus's
  device 0 (02:00.0 for bus 2), behind a conventional pci-bridge the
  bridge's own id. Its DMA uses that alias: with only the alias's entry
  translated, devices behind either bridge fault through it. A special
  entry names the I/O APIC (00:14.0) under TCG only: with KVM (CI's
  runners) QEMU's IVRS has no I/O APIC entry, 11 entries where TCG has
  12, so a scenario never expects the count or that entry. No IVMD blocks, so IVMD handling
  is host-tested only. Its IVinfo states no virtual address size.
- Interrupt remapping (`intremap=on`; its default, auto, read back on
  under TCG): a translated device's MSI-X with address 0xfee0_0000 and
  an IRTE's index as data arrives on the vector the IRTE names. A
  message its table refuses (another vector's own message, so an index
  past the 64-entry table; an index whose entry has RemapEn clear; an
  NMI, its entry's NMIPass clear) is dropped, no vector and no NMI
  raised, but **no event is logged**: QEMU says `failed to remap
  interrupt from devid 0x100` on its standard error, once per run
  however many it refuses, with the device id whole (its DMA faults'
  lack the bus). So on QEMU `pcitest=intremap_fault` sees the refusal as
  the interrupt not arriving, and `amd_iommu_intremap_fault` expects
  QEMU's line (which xtask copies into the serial log); the
  `iommu: fault:` line for an interrupt is host-tested only.
  An entry past the table's end reads, on QEMU, whatever memory
  follows it: gala's tables are a zeroed page each (RemapEn clear past
  the 64 entries), so the refusal does not depend on QEMU checking
  IntTabLen. The I/O APIC's interrupts (serial_test's UART) reach the
  unit with the special entry's id, 00:14.0, and pass with IV clear
  (`amd_iommu_serial`); with IV set on that id and an empty table they
  are refused (`failed to remap interrupt from devid 0xa0`, the UART
  silent).
  With `intremap=off` (measured under TCG) its IVRS has 11 device
  entries, not 12: the special entry naming the I/O APIC is the one
  gone (the EFR is the same); CI's boots under KVM with the in-kernel
  irqchip and `intremap` left at auto found the same 11 (so no scenario
  expects the entry or the count), and a remapped device's message is not delivered (an index sent
  as data reached no vector; QEMU's `failed to remap interrupt` line
  again). Nothing in the registers says whether a unit remaps, so the
  kernel takes an IVRS that names no I/O APIC as one that does not (the
  specification has the IVRS name every I/O APIC) and leaves remapping
  off: `amd_iommu_intremap_absent` (`IOMMU_WITHOUT_INTREMAP`).
  Under KVM the I/O APIC is emulated in the host's kernel unless
  `kernel-irqchip=split` puts it in QEMU, where its messages can reach
  QEMU's IOMMU; xtask sets split, with `intremap=on`, for these
  scenarios. TCG has no kernel irqchip and takes the option as it is.
  Measured both ways: under TCG here and under KVM on CI's runners, with
  split the IVRS names the I/O APIC and remapped MSI-X is delivered
  (`amd_iommu_intremap`, `amd_iommu_serial` pass on both). Without
  split, KVM's IVRS has no I/O APIC entry, and the kernel says
  `interrupt remapping off (the IVRS names no I/O APIC (special
  entry))`.
- The fault records do not follow the specification's flags: QEMU's DMA
  faults have bit 3 set, which is the I (interrupt) flag, so the kernel
  takes an IO_PAGE_FAULT for a refused interrupt only with the I flag
  and an address in the interrupt range (`format::interrupt_fault`);
  QEMU's DMA faults carry address zero.
- Its unit is PCI function 00:02.0 with two MSI capabilities listed
  (0x60, the first in the list and the one that works, and 0x58) and
  an HT one: routed through 0x60 and EventIntEn set, a burst of 17
  identical faults came as one interrupt (the thread clears EventLogInt
  before it reads the log, so a later entry interrupts again).

### gala's DLLs

- **Every event a wait needs exists before the look it guards**: a
  waiter that looks (at a queue, a flag) and only then makes or
  registers the event its waker sets loses a wake that comes in
  between. user32 registered its process's queue event with the kernel
  (GalaWindowListen) on the first wait, after GetMessage's first look:
  a message another process sent in that window had no listener to set,
  and flaui_test's target never answered (about one boot in ten).
- **A message's digest is not its content parameter**: a PKCS #7
  SignedData whose content is not `data` (Authenticode's
  SpcIndirectDataContent) is digested over the inner TLV's contents
  octets, without its tag and length, while CMSG_CONTENT_PARAM gives the
  whole TLV; a CMS one (an RFC 3161 token's TSTInfo) wraps its content in
  an OCTET STRING, digested and returned as the octets
  (crypt32's `msg::Signed::digested` and `content_param`). Hashing the
  whole TLV makes every Authenticode signer CRYPT_E_HASH_VALUE.
- **A signed binary's signer may have expired**: Authenticode checks
  the chain at the RFC 3161 timestamp's time (python.exe's signer was
  valid for three days in 2024), so a verification that fails with
  CERT_E_EXPIRED on a real binary means the timestamp was not found or
  not used, not that the binary is bad. wintrust_test's real images
  (ODT's setup.exe, CPython's python.exe) come from their PREBUILT
  downloads, shipped to C:\gala by the scenario (`args=require` makes
  their absence a failure; on Windows they are skipped when absent).
- **A DLL's own bookkeeping keeps the thread's last error**: TlsGetValue
  clears it on success (as Windows' does), so code that reads its
  per-thread data between a program's failing call and the program's
  GetLastError must save and restore it. CPython sets and restores the
  CRT's thread-local invalid-parameter handler around every os call
  (`_Py_BEGIN/END_SUPPRESS_IPH`) and reads the error afterwards: gala's
  `_set_thread_local_invalid_parameter_handler` over TlsGetValue turned
  os.unlink's ERROR_ACCESS_DENIED into `[WinError 0]` (`ucrt_test`
  checks it).
- **COM methods that return a structure take a hidden pointer**: in the
  C++ ABI a method returning D2D1_SIZE_F, D2D1_PIXEL_FORMAT or
  D2D1_COLOR_F (even one that fits a register) gets the caller's result
  buffer as its second argument, after `this`, and returns that pointer
  (d2d1's GetSize, GetPixelFormat, GetColor: `extern "system" fn(Obj,
  *mut T) -> *mut T`, on both sides). Arguments are positional: a float
  is passed in the slot its position gives, and a call through a
  transmuted vtable slot must pass every argument (a missing trailing
  stroke style or opacity brush is garbage to the callee), and never a
  `()` argument (it shifts the rest). mingw-w64's **C** declarations of
  those three say by value, which is wrong: a C test program calls them
  through a pointer of its own (`d2d1_device_test`'s `pixel_size`), and
  mingw's `d2d1_1.h` C convenience macros for inherited methods leave
  out the `Base.` chain, so a C test reaches QueryInterface and Release
  through `lpVtbl` itself.
- **A vtable slot is counted from IUnknown, not from the interface**:
  the index of a method is its position after QueryInterface, AddRef,
  Release and everything the base interfaces declare
  (ID2D1Bitmap::GetPixelSize is slot 5: IUnknown's three, GetFactory,
  GetSize). One slot off calls the next method, which on x64 returns
  without a crash and hands back a plausible answer -- GetPixelFormat's
  {87, 1} read as a size is an 87 x 1 bitmap.
- **Small integer LPCSTRs**: a store provider or structure type passed
  as `1 as *const u8` trips clippy's `manual_dangling_ptr`; write
  `core::ptr::without_provenance(1)`.
- **A stub is invisible to GetProcAddress**: gala_stubs' exports live in
  `.gstub`, which ntdll's GetProcAddress skips (a probing program takes
  its fallback), while they are in the export directory. A test of which
  names a DLL exports reads the export directory for presence
  (`kernel32_test`'s `export_split.rs`) and GetProcAddress only for
  absence and addresses.
- **Every wait on a word goes through ntdll's RtlWaitOnAddress**: one
  waiter list per process, so a word may be changed and woken through
  any DLL (kernel32's SRW exports forward to ntdll's and a program may
  mix them). A second waiter list in another DLL would lose wakes.
- **Which DLL exports a name is measured, not guessed**: Wine's specs
  are the list's starting point, but Windows' kernel32 and kernelbase
  split differently in places (`tools/kernelbase_exports.py`'s
  MEASURED); a name moved between them goes in `export_split.rs` with
  the measurement.
- **Objects told apart by a leading magic must be `#[repr(C)]`**:
  Rust reorders a plain struct's fields, so "every key object starts
  with its magic" is false without it. bcrypt's RSA and ECDSA key
  structs lacked it: an ECDSA handle read as an RSA key matched, and
  BCryptExportKey of it answered for RSA (seen once ECDSA export was
  added).
- **`cond.then_some(f(x))` evaluates `f(x)` even when `cond` is
  false**: with `f` dereferencing a pointer `cond` checks for null,
  the compiler takes the dereference as proof the pointer is never
  null and drops the checks that lead there (ntdll's function table
  search lost its loop exit and spun on a miss). Use
  `cond.then(|| f(x))`.

- **Table rows keyed by numbers typed from memory drift**: kernel32's
  LCTYPE table once had LOCALE_IFIRSTDAYOFWEEK at 0x1009 (it is
  LOCALE_ICALENDARTYPE) and three more rows one or more places off;
  nothing failed until Delphi asked for the real ones. Check each new
  row's number against the mingw-w64 header
  (`/usr/share/mingw-w64/include/winnls.h`) and test it by number.

- **An HGLOBAL is not a pointer**: GMEM_MOVEABLE memory (what
  CreateStreamOnHGlobal, the clipboard, STGMEDIUM and DDE hand around)
  is a handle to a table entry (kernel32's `global.rs`); read and write
  it between GlobalLock and GlobalUnlock, never through the handle.
- **The standard handles are not consoles without a console session**:
  making GetConsoleMode succeed on the serial-line handles changes
  programs' output (Caddy's logging; `kernel32_sys_test` and
  `winsock_test` expect redirected handles). Keep them non-consoles.
- **Static tables** go in a DLL's data section (copied into every
  process that loads it) unless their initial value is all zero bytes:
  give "empty" slots zero fields (`disabled` rather than `enabled:
  true`, offsets rather than a base like 0xC000) and data-carrying enums
  `#[repr(u8)]` with the empty variant 0. `llvm-objdump -h` shows the
  .data size.
- **A DLL that exports a function under the name of one it calls in
  another DLL** (ncrypt's BCryptGenRandom, which Windows forwards to
  bcrypt; advapi32's CreateProcessAsUserW to kernel32's) cannot import
  that name with `raw-dylib`: the linker binds the import to the DLL's
  own export and the call jumps to itself for ever (`jmp $`, a silent
  hang with no stack growth). Look the other DLL's function up at run
  time (LoadLibraryW + GetProcAddress), as `user/ncrypt` does.
- **Functions that must start from their caller's registers** (anything
  that captures a context or walks frames: RtlCaptureContext,
  RtlRaiseException, RtlUnwindEx, the dispatchers) are `global_asm!`
  with `.seh_*` directives in ntdll's `seh.rs`, not naked functions:
  naked functions get no unwind data, and a walk cannot pass through
  them. Assembly symbols are exported through `/EXPORT` in testntdll's
  build.rs. `llvm-readobj --unwind` shows what the assembler emitted.
- **The exception dispatcher runs on what is left of the stack** (a
  stack overflow is delivered with only the guard region below rsp):
  keep the vectored-handler path's frames small and put CONTEXT copies
  in `#[inline(never)]` helpers (`guard_test` catches this).
- **CONTEXT_XSTATE**: gala's ntdll drops it from its own CONTEXT copies
  (they have no CONTEXT_EX); a copy that keeps the flag makes NtContinue
  read whatever follows it as a CONTEXT_EX (validated, then ignored if
  wrong).
- **Predefined registry keys are sign-extended on x64**: winreg.h
  defines HKEY_LOCAL_MACHINE as `(HKEY)(ULONG_PTR)((LONG)0x80000002)`,
  0xFFFFFFFF80000002; C programs and .NET pass that form, Rust test
  programs usually the zero-extended one. Accept both (advapi32's
  `predefined`).
- **x64 structures have padding**: WNDCLASSW is WNDCLASSEXW without
  cbSize, but its lpfnWndProc is still at offset 8 (4 bytes of padding
  after the style), so converting between them is not one copy from
  offset 4 (GetClassInfoW once gave Delphi's VCL a wrong window
  procedure and every second control of a class failed to register).
  Lay a converted structure out field by field from the header.
- **SDK structure packing**: richedit.h packs its structures to 4 bytes
  (`pshpack4.h`): a pointer or WPARAM after a 4-byte field is not
  8-aligned (ENLINK's wParam at 28, lParam at 36, chrg at 44;
  GETTEXTEX's lpDefaultChar at 12; EDITSTREAM's callback at 12). Write
  such structures byte by byte, and check other SDK headers for
  `pshpack` before laying out a structure.
- **Nothing that may send a message under a control's lock**:
  BeginPaint sends WM_ERASEBKGND, SetWindowLong(GWL_STYLE) may send
  WM_STYLECHANGING, and wx subclasses every control (its procedure may
  send the control anything). Take the DC (or change the style) outside
  the lock, as `user/richedit` does; its `Store` returns None to a thread
  that asks again while holding it rather than spinning.
- **Two DLLs with one implementation** (riched20 and msftedit): an rlib
  crate (`user/richedit`, its own panic handler and imports) and a small
  cdylib crate per DLL whose DllMain registers its classes; list each
  cdylib in `USER_DLLS` and the rlib on the CI clippy line.
- **COM interfaces written in Rust** (gala's UIAutomationCore): take the
  method order from the C `...Vtbl` structs in the mingw-w64 header
  (inherited methods included). On x64 a by-value argument over 8 bytes
  (VARIANT, RECT) arrives as a pointer to the caller's copy, an 8-byte
  POINT in one register. Tell objects apart by a field, not only by
  vtable address: identical read-only tables may be folded by the
  linker. mingw-w64's headers spell some names differently from the SDK
  (`TreeScope_SubTree` for `TreeScope_Subtree`): a C test meant to build
  with both uses the value.
- **Datagram sockets in ws2_32**: whether a socket is a datagram one is
  ws2_32's own per-socket record (SO_TYPE in the options table, set by
  socket/WSASocketW and WSADuplicateSocket's receiver); sendto/recvfrom
  pick the AFD request from it. A socket handle ws2_32 did not make (an
  accepted one, one from another process without WSADuplicateSocket)
  counts as a stream.
- **Non-blocking state is inherited**: Windows gives an accepted socket
  the listener's non-blocking mode (Nginx relies on it; without it recv
  blocked on the TLS handshake's second flight while plain HTTP, arriving
  in one piece, hid the bug).
- **Rust for x86 (i686-pc-windows-msvc)**: `extern "C"` symbols are
  decorated with a leading underscore, so `global_asm!` defines
  `_name` for Rust's `name` (C runtime ones too: `_memcpy`); `extern
  "system"` is stdcall (the callee pops) where x64 has one convention;
  `core` calls MSVC's 64-bit division helpers (`__aulldiv`,
  `__aullrem`), which ntrt's x86 runtime provides; Rust's target marks
  images large-address-aware (a 4 GiB 32-bit address space under
  WOW64). 32-bit code inside a 64-bit image (`.code32` in wow64.dll's
  `global_asm!`) cannot use label differences in memory operands with
  Intel syntax: keep such sequences fixed-length and check the bytes
  with `llvm-objdump -d --triple=i386`.

### Building galavm.exe

- **A host program built on Windows is linked freestanding unless told
  otherwise**: `.cargo/config.toml`'s `[target.x86_64-pc-windows-msvc]`
  section (rust-lld, `/NODEFAULTLIB`, `/ENTRY:mainCRTStartup`) is for
  the freestanding test programs, but on a Windows host that triple is
  also the host's, so it reaches `galavm` and every build script it
  compiles, and the link fails with `undefined symbol: mainCRTStartup`,
  `__CxxFrameHandler3`, `memcpy`. Cargo gives a host build no section
  of its own (that is nightly's `-Zhost-config`), so the build replaces
  both: `CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_LINKER=link.exe` (MSVC's
  linker, which rustc finds itself) and `RUSTFLAGS` set to anything
  (the variable, when set, replaces the target's `rustflags`; `-D
  warnings` is what CI's Windows job sets).
- **How fast the desktop feels is measured, not guessed**: start a
  machine with `--rdp 127.0.0.2:3391` and `GALAVM_RDP_PASSWORD` set, then
  with `GALAVM_BENCH=127.0.0.2:3391` and the same password run `cargo
  test --release -p galavm --lib a_person -- --ignored --nocapture`: a
  scripted person's moves, clicks, typing, opened window and drag, each
  with the time until the client had it, and the pictures it saw kept as
  files. Look at them: a tile that started nothing gives numbers too.
  `GALAVM_CAPTION=300,76` is where to take cmd.exe's window. galavm's
  tests run on Windows but for those that read with the kernel's parsers.
- **mstsc drags windows at ten pictures a second** because it sends the
  mouse's moves every 100 ms. The DWORD `Min Send Interval` (10, in
  milliseconds) in `HKCU\Software\Microsoft\Terminal Server Client` is
  said to change it (xrdp's issue 933); the client control's
  `MinInputSendInterval` does, measured. galavm's log says what a client
  does: `moves of the pointer, one every`.
- **Sharing with a browser is tested with real ones**:
  `tools/share_test/share_test.py` (its first lines say how to run it; in
  WSL too) plays both people on a private internet of its own, with a
  Chrome or Firefox it is given. After a change to `web/public/share` or
  `galavm/src/p2p` run it with both browsers, once with 200 seconds before
  the reply is pasted: that is what routers and browsers forget in.
  `visit.mjs` beside it runs on Windows too, over the public STUN servers,
  and takes a speed and a delay for the line: use it to see what a change
  does to a slow one.
  `zoom.mjs` needs no galavm: it puts fingers and a mouse on the page's
  screen, types on a phone's keyboard, opens links that are over, and checks
  the view and what the machine would be sent, in 25
  seconds; website.yml runs it. The running page is the published one:
  a change shows at a local copy, or once it is on gala-os.com.
- **A running `galavm.exe` cannot be rebuilt over**: Windows keeps its
  file, and cargo's "Access is denied" leaves the old program there; build
  with another `--target-dir`.
- **With no network, `cargo` on Windows hangs without a word** when the
  toolchain lacks a component `rust-toolchain.toml` lists: rustup's proxy
  is downloading it. The toolchain's own `cargo`
  (`~/.rustup/toolchains/<toolchain>/bin` first on PATH) does not ask.

### Windows behaviour gala must copy

- **A write is not on the disk when it returns** (lazy write-back, as
  Windows): kernel code that needs C:'s state on the disk (a handover,
  a check after a program) calls `persist::flush(cause)`, never relies
  on a system call having synced; a test that checks durability flushes
  (FlushFileBuffers, a write-through handle) or stops the machine with
  `powercut` and expects only what was flushed.
- **A thread's windows go when it ends**: a test or gala DLL that
  creates a window on a worker thread which then returns loses the
  window (IsWindow FALSE, sends fail with ERROR_INVALID_WINDOW_HANDLE).
  Keep such a thread alive and pumping. A thread gets a message queue
  (PostThreadMessage reaches it) only once it creates a window or calls
  a message function; post to a new thread after it has called
  PeekMessage, as PostThreadMessage's documentation says.
- **user32's queue event is one per process** (auto-reset): with several
  threads waiting in GetMessage at once, a wake can go to the wrong one,
  which then waits again. Tests with several pumping threads keep only
  one waiting at a time (windows_across_test waits on thread handles
  without pumping while a worker pumps).
- **Hover logic that waits for "the pointer left"** (tooltips): a window
  only gets WM_MOUSEMOVE while the pointer is over it, so code fed by one
  window's moves (a subclass, TTM_RELAYEVENT) never sees it leave across
  other windows; poll GetCursorPos against the rectangle on a timer while
  the pointer is on it.
- **A window moved without a new size** (snapped from the left half to
  the right) gets WM_MOVE but no WM_SIZE, as on Windows: a test program
  that watches its rectangle checks both.
- **A program's window state reaches it after it handled the request**
  (user32 mirrors it): poll IsZoomed/IsIconic from another process
  rather than reading them once right after `gala windows` (which is
  shasha's own state) changed.
- **WinINet's status callback is silent for a handle whose context is
  0** (InternetConnect's, HttpOpenRequest's dwContext): a test that
  expects notifications gives its handles a nonzero context; the
  address notifications (NAME_RESOLVED, CONNECTING/CONNECTED_TO_SERVER)
  are ANSI text even for InternetSetStatusCallbackW.

## Hygiene sweeps

A sweep reads existing code for one class of fault at a time instead of
waiting for a flaky scenario to point at it. The kernel's primitives
were written for one CPU at a time and SMP came after. Periodic sweeps
are parked until gala runs live (ROADMAP HS); until then use the
checklist when a flaky scenario has no explanation yet.

**What to check** (each item: what the bug looks like, where to look):

1. *Check, then act, in separate lock holds*: a condition read under a
   lock and acted on after letting go (or under another lock). Look for
   `let x = a.lock().thing;` followed by a change elsewhere; for
   `set_signal(.., 0)` after a test of some queue; for "decided under
   lock A, signaled under lock B". Fix: one hold, or the dispatcher's
   `update_signal`/`change_mutant`; or a pin (`NamePin`).
2. *Wake-ups whose condition changes before the woken thread runs*: a
   waiter that wakes and looks again can find the condition gone (a
   notification event reset: `Waiter::released`); a waiter that does
   not look again takes any wake-up for its own (NtDelayExecution and
   NtResumeThread were). Every `prepare_wait`/`wait` must sit in a loop
   that re-checks its own condition and deadline.
3. *Order of teardown*: what a waiter on the dying thing finds when it
   wakes (a process signaled before its handles were closed); queues of
   work for something that is going away (APCs to an exiting thread,
   packets to a closed port); a name or count dropping to zero while
   another CPU is about to take a reference (handle count vs. lookups).
4. *"This CPU"*: a per-CPU index read with interrupts on is stale after
   the next instruction (`cpu_index()`, `current_cpu()`); only use it
   with interrupts off or for diagnostics (shootdown's `changed_on`).
5. *Interrupt state*: IrqMutex guards must drop innermost first (debug
   kernels panic otherwise); no `schedule()` with a lock held.
6. *Duplicate or aliased arguments*: the same object twice in one call
   (WaitAll with one semaphore twice consumed it twice).
7. *Non-race hygiene on the way*: failure paths that leave nothing
   behind (OBSERVABILITY.md), infallible allocation (`cargo xtask
   alloc-audit`), `unsafe` without `SAFETY:`, stale TODOs.

**How**: one SMP stress test per sweep (`smprace_test` for the first),
one round per finding, two threads pinned to processors 0 and 1 doing
the two sides in a loop, each round shown to fail before its fix (keep
the iteration count at a few times what the failure needed: boots under
a loaded host are slow, and the scenario's timeout is 120 s). A finding
that cannot be made to fail is fixed when the fix is small and clearly
right, and the reasoning is written down. Record each finding in ROADMAP
and the invariant it breaks in ARCHITECTURE.

**Sweeps done**: the first covered the dispatcher and waits (events,
semaphores, mutants, timers), APCs, thread and process teardown, handle
tables and names, IOCP, the scheduler's waits, the heap and frame
allocator's locks and the console's input signal. `smprace_test`'s
rounds are its findings: WaitAll with an object twice (round 1), a
timer's stale expiry signaled after a re-arm (2), a name removed while
an open was taking its handle (3), a process signaled before its handles
were closed (4), NtDelayExecution ended by any wake-up (5). What was
fixed without a test, what was left open and what was checked and found
sound are in ROADMAP "HS. Hygiene sweeps"; the invariants in
ARCHITECTURE "Waits".

## Where things are

| Area | Path |
|---|---|
| Boot, Limine protocol | `kernel/src/boot/` |
| CPU, paging, interrupts, SYSCALL, SMP, virtio transport | `kernel/src/arch/x86_64/` |
| Frames, heap | `kernel/src/mm/` |
| Scheduler | `kernel/src/sched/` |
| Core seam to threads, waits, time | `kernel/src/runtime.rs` |
| NT personality (objects, processes, files, sections, syscalls, registry seed) | `kernel/src/nt/` |
| Linux personality (exec, system calls, mmap/brk, ELF loader, initial stack, syscall/errno tables) | `kernel/src/lx/` |
| Linux ABI data (signal frames, sigsets, termios, struct layouts) | `kernel/lx_abi/` |
| SHA-256 (the signed manifest, the boot files' page lists; optimized in test builds) | `kernel/sha256/` (`gala_sha256`) |
| Wi-Fi: the WPA2-PSK supplicant's core (PSK, PTK, EAPOL-Key, the 4-way and group key handshakes, CCMP and its replay counters), WPA3's SAE (`src/sae.rs`) and protected management frames (`src/mfp.rs`, `src/bip.rs`); host-tested against 802.11's and the RFCs' vectors, `cargo test -p wpa` | `kernel/wpa/` |
| Ramfs, boot-module tar trees | `kernel/src/fs/` |
| Disk (virtio-blk, NVMe, AHCI; `hw.rs` the drivers' platform and host fakes) | `kernel/src/disk/` |
| Display (virtio-gpu; the protocol and driver host-tested) | `kernel/src/display/` |
| Kernel handover record | `kernel/src/handover/` |
| gala-um's platform | `kernel/src/hosted/`, `um/` |
| Baked fonts, icons, wallpapers | `kernel/assets/`, `fonts/selawik/` |
| Test runtime for user programs (x64, and x86 for 32-bit ones) | `user/ntrt/` (`x64.rs`, `x86.rs`) |
| WOW64: the kernel's part, gala's wow64.dll, the 32-bit ntdll and kernel32, the 32-bit tests | `kernel/src/nt/wow64.rs`, `user/wow64/`, `user/testntdll/` (`x86.rs`, `seh_x86.rs`), `user/kernel32/` (`x86.rs`), `user/wow64_*_test/` (`wow64_c_test`: C), `user/testdll32/` |
| Test programs, test DLLs, stand-in ntdll | `user/*_test/`, `user/testdll*`, `user/testntdll/` |
| Linux test programs, their binaries and transcripts | `user/lx/`, `user/lx/bin/` |
| `gala install` (winget packages): library, commands, downloads, test source | `user/galapkg/`, `user/gala/src/pkg.rs`, `user/gala/src/fetch.rs`, `user/pk_install_test/` |
| The public CA bundle of the machine root store | `user/roots/` (`public-roots.pem`, `update.sh`) |
| winget manifest resolver and its corpus | `user/galapkg/src/winget/`, `user/galapkg/testdata/winget-corpus/` |
| Third-party program builds, scripts and configuration | `user/<program>/` (`build.sh`) |
| Checked-in binaries, Windows runner (`run-all.ps1`) | `user/bin/` |
| Triage of the test programs on real Windows: run-all's data and probe scripts | `user/windows/` (`docs/windows-triage-brief.md`; requests and findings are GitHub issues labelled `windows` / `from-windows`) |
| gala under KVM on the Windows machine: Chromium's memory, the WPT run, the performance profile | `docs/windows-kvm-brief.md` (GitHub issue #1, branch `windows-kvm`) |
| Build, boot tests, scenarios, reports | `xtask/src/main.rs`; signing `xtask/src/trust.rs`; triage `triage.rs`; OTLP `otel.rs` (encoders `otel/wire.rs`, batching and sending `otel/send.rs`); lx transcripts `lx_expect.rs`; audit `alloc_audit.rs`; clock check `clockcheck.rs`; machine snapshots `snapshot.rs` |
| Docker test image | `docker/test.Dockerfile` |
| Vendored dependencies (smoltcp with gala's handover patch) | `vendor/` |

Output under `target/`:

| Path | What |
|---|---|
| `target/<profile>/test-<name>.serial.log`, `.events.jsonl`, `.phases.log`, `.qemu.log`, `.bios.log` | a boot's logs |
| `target/failed/<scenario>.log` | the last failed boot's log with its triage |
| `target/report/` | `history.jsonl`, `timing.txt`, `ledger.md`, `gala.{json,md}`, `bench.json` |
| `target/prebuilt/<name>/` | fetched releases |
| `target/screenshots/` | screenshots |
| `target/trust/` | the test signing key |
| `target/net-client/<port>/` | a net client's files during a boot |
| `target/lx-expect/<binary>/` | lx-expect's runs and `actual.txt` |
| `target/next/` | the `handover_next` kernel |
| `~/.cache/gala-qemu/<version>` | the pinned QEMU |
| `~/.cache/gala-mesa/<key>` | Mesa's RADV built from source (`cargo xtask mesa`) |
| `target/mesa-build/<build>` | a failed Mesa build's tree and meson logs |
