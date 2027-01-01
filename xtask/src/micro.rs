//! `cargo xtask micro-test`: gala micro (micro/) as a microcontroller runs
//! it. The kernel is built for the RP2350's processor and linked within its
//! RAM and flash (micro/sections.ld), booted on QEMU's `mps2-an505` (a
//! Cortex-M33 too), and every program in its flash must print its ok line
//! and exit 0: those of micro/programs.txt alone, those of
//! micro/ntdll_programs.txt next to an ntdll, in a boot of its own at the
//! same time. Then builds that fail on purpose show that a failure is one,
//! and that it leaves a report behind.
//!
//! QEMU counts instructions instead of time (`-icount`): one takes 8 ns, as
//! on a processor of 125 MHz that never waits for its flash. The times in
//! the report are such times, the same in every run on any host.

use crate::{Result, cargo, micro_rp2350, objcopy, root, target_dir};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use std::{fs, io, thread};

pub const TARGET: &str = "thumbv8m.main-none-eabi";
const QEMU: &str = "qemu-system-arm";
/// The ntdll of the programs that need one.
const NTDLL: &str = "user/bin/testntdll.dll";
/// A boot that hangs ends here. All the programs take 2 s on a free host.
const LIMIT: Duration = Duration::from_secs(300);
/// Not a Windows program but BusyBox, run as micro/src/demo.rs says: each
/// run, and a line it must have shown.
const BUSYBOX: &str = "busybox";
const BUSYBOX_RUNS: [(&str, &str); 4] = [
    ("uname", "Linux gala"),
    ("ls", "-rw-r--r--    1        33 hello.txt"),
    // Its screen is micro/tests/linux.rs's to check: this is its last
    // message, and what `cat` finds in the file its work.
    ("vi", ""),
    ("cat", "Hello from vi on a microcontroller!"),
];

/// Microsoft Edit, run twice as micro/src/demo.rs says, and what must have
/// been on its screen, one after the other: the file, the line typed, the
/// menu; then the line again, which was saved. (Its screen as a person sees
/// it is micro/tests/edit.rs's to check.)
const EDIT: &str = "edit";
const EDIT_SHOWS: [&[&str]; 2] = [
    &["This file was in flash.", "Hello from Microsoft Edit!", "Save", "Ctrl+S"],
    &["Hello from Microsoft Edit!", "This file was in flash."],
];

/// Mines, the program with a window: in the demonstration's images with
/// graphics (`micro-demo`), the only ones that have a user32.dll.
pub const MINES: &str = "mines";

/// The runs `programs` make: each one's name in the log, and its line.
pub fn runs(programs: &[String]) -> Vec<(String, String)> {
    let mut runs = Vec::new();
    for name in programs {
        if name == BUSYBOX {
            runs.extend(BUSYBOX_RUNS.map(|(n, line)| (n.to_string(), line.to_string())));
            // Both have one disk: the file is longer by the line Edit saved.
            if runs.iter().any(|(name, _)| name == "edit.exe") {
                let ls = runs.iter_mut().find(|(name, _)| name == "ls");
                ls.unwrap().1 = BUSYBOX_RUNS[1].1.replace("33", "60");
            }
        } else if name == EDIT {
            runs.extend(EDIT_SHOWS.map(|_| ("edit.exe".to_string(), String::new())));
        } else if name == "hello" {
            runs.push(("hello.exe".into(), "Hello from user mode!".into()));
        } else {
            runs.push((format!("{name}.exe"), format!("{name}: ok")));
        }
    }
    runs
}

/// What must be left of the kernel's stack after every run, the tests' and
/// the demonstration's: room for the paths no run takes, and for a change
/// to be seen here before it is one too many.
const STACK_SPARE: u64 = 5 * 1024;

/// What `GALA_MICRO_FAULT` (micro/src/board/mod.rs) breaks, and what the
/// kernel must say of it.
const FAULTS: [(&str, &str); 3] = [
    ("panic", "kernel panic at micro/src/board/mod.rs:"),
    ("stack", "STACK OVERFLOW"),
    ("fault", "bfar=0xf0000000"),
];

pub fn cli(args: &[String]) -> Result {
    if args.iter().any(|a| a == "--rp2350") {
        return micro_rp2350::cli(args);
    }
    let mut level = None;
    let mut programs = Vec::new();
    for arg in args {
        if let Some(l) = arg.strip_prefix("--opt-level=") {
            level = Some(l);
        } else if arg.starts_with('-') {
            return Err(format!(
                "micro-test: {arg}? usage: micro-test [program...] [--opt-level=<s|z|1|2|3>]"
            ));
        } else {
            programs.push(arg.trim_end_matches(".exe").to_string());
        }
    }
    let all = programs.is_empty();
    let mut programs = self::programs(programs)?;
    if all {
        programs.extend(listed("ntdll_programs.txt")?);
    }
    needs()?;

    let with_ntdll = listed("ntdll_programs.txt")?;
    let (second, first): (Vec<_>, Vec<_>) =
        programs.iter().cloned().partition(|p| with_ntdll.contains(p));
    let (first_run, second_run) = thread::scope(|s| {
        let second = s.spawn(|| {
            let run =
                || Run::new("micro-test-ntdll", &build("micro-test-ntdll", &second, level)?, None);
            (!second.is_empty()).then(run).transpose()
        });
        let run = || Run::new("micro-test", &build("micro-test", &first, level)?, None);
        let first_run = (!first.is_empty()).then(run).transpose();
        (first_run, second.join().unwrap_or_else(|_| Err("the second boot panicked".into())))
    });
    // Both, before the first's failure ends this.
    let first = first_run.and_then(|r| r.map_or(Ok(()), |r| passed(&r, &first)));
    let second = second_run.and_then(|r| r.map_or(Ok(()), |r| passed(&r, &second)));
    first.and(second)?;

    if all {
        fail_on_purpose(level)?;
        println!("micro-test: ok: {} programs passed", programs.len());
    } else {
        println!("micro-test: ok: {} passed", programs.join(", "));
    }
    Ok(())
}

/// The programs a list in micro/ names.
fn listed(list: &str) -> Result<Vec<String>> {
    let list = root().join("micro").join(list);
    let list = fs::read_to_string(&list).map_err(|e| format!("reading {list:?}: {e}"))?;
    Ok(list.lines().map(|l| l.trim().to_string()).filter(|l| !l.is_empty()).collect())
}

/// Whether the boot is a pass; what it said, if not, else its report.
fn passed(run: &Run, programs: &[String]) -> Result {
    let sizes = Sizes::read(&run.elf)?;
    if let Err(why) = check(&run.log, run.status, programs) {
        eprint!("{}", run.log);
        for line in symbolize(&run.log, &sizes.symbols) {
            eprintln!("{line}");
        }
        return Err(format!("{why}; the boot's log: {}", run.path.display()));
    }
    report(&run.log, &sizes, programs);
    Ok(())
}

/// The programs asked for, which must exist, or else all of
/// programs.txt.
pub fn programs(mut programs: Vec<String>) -> Result<Vec<String>> {
    if programs.is_empty() {
        programs = listed("programs.txt")?;
    }
    for name in &programs {
        let (file, how) = if name == BUSYBOX {
            let file = std::env::var_os("GALA_MICRO_BUSYBOX").map(PathBuf::from);
            let built = || root().join("target/micro/busybox");
            (file.unwrap_or_else(built), ": micro/busybox.sh builds it")
        } else if name == EDIT {
            let how = " (GALA_EDIT_EXE names it)";
            (edit_file(), how)
        } else if name == MINES {
            (root().join("micro/programs/mines/mines.exe"), "")
        } else {
            (root().join(format!("user/bin/{name}.exe")), "")
        };
        if !file.is_file() {
            return Err(format!("micro-test: there is no {file:?}{how}"));
        }
    }
    Ok(programs)
}

fn edit_file() -> PathBuf {
    let there = || root().join("micro/programs/edit/edit.exe");
    std::env::var_os("GALA_EDIT_EXE").map_or_else(there, PathBuf::from)
}

/// The `edit.exe` of Microsoft's signed release 2.1.0 for x64.
const EDIT_SHA256: &str = "4b168d48bbf3b3691e0c858c56b1d3eb974c13fe4cbbeeffa55ddc98673e8f87";

/// The demonstration tells people that Edit is Microsoft's own file: it is
/// made with no other. (`micro-test` takes any build of Edit.)
pub fn check_edit() -> Result {
    let file = edit_file();
    let bytes = std::fs::read(&file).map_err(|e| format!("reading {file:?}: {e}"))?;
    let found = tuf::hex(&crate::sha256::digest(&bytes));
    if found != EDIT_SHA256 {
        return Err(format!(
            "micro-demo: {file:?} is not the edit.exe of Microsoft's release 2.1.0 for x64: \
             SHA-256 {found}, not {EDIT_SHA256}"
        ));
    }
    Ok(())
}

/// Failures the command must notice, and the kernel explain: one build,
/// told at each boot what to break, and the boots beside each other.
fn fail_on_purpose(level: Option<&str>) -> Result {
    let programs = ["hello".to_string(), "crash".to_string()];
    let elf = build("micro-test-broken", &programs, level)?;
    let boot = |what: Option<&'static str>| {
        let elf = &elf;
        move || Run::new(&format!("micro-test-{}", what.unwrap_or("crash")), elf, what)
    };
    let (crash, faults) = thread::scope(|s| {
        let crash = s.spawn(boot(None));
        let faults = FAULTS.map(|(what, _)| s.spawn(boot(Some(what))));
        let end = |t: thread::ScopedJoinHandle<'_, Result<Run>>| {
            t.join().unwrap_or_else(|_| Err("micro-test: a boot's thread panicked".into()))
        };
        (end(crash), faults.map(end))
    });
    let run = crash?;
    match check(&run.log, run.status, &programs) {
        Err(why) if why.starts_with("crash.exe: exit 0xc0000005") => {}
        other => {
            return Err(format!(
                "a program that crashes must fail the run, which gave {other:?}; the boot's log: {}",
                run.path.display()
            ));
        }
    }
    for ((what, says), run) in FAULTS.into_iter().zip(faults) {
        let run = run?;
        if run.status != Some(1) || !run.log.contains(says) {
            return Err(format!(
                "a kernel broken on purpose ({what}) must end with status 1 and say `{says}`; its status: {:?}, the boot's log: {}",
                run.status,
                run.path.display()
            ));
        }
    }
    println!(
        "micro-test: failures on purpose were caught and explained: a program's crash, the kernel's panic, stack overflow and bus fault"
    );
    Ok(())
}

/// The tools, or what to install.
fn needs() -> Result {
    if Command::new(QEMU).arg("--version").stdout(Stdio::null()).status().is_err() {
        return Err(format!(
            "micro-test boots gala micro in {QEMU}, which does not run here: install it (Debian and Ubuntu: apt install qemu-system-arm)"
        ));
    }
    let libs = Command::new("rustc")
        .current_dir(root())
        .args(["--print", "target-libdir", "--target", TARGET])
        .output()
        .map_err(|e| format!("rustc: {e}"))?;
    if !Path::new(String::from_utf8_lossy(&libs.stdout).trim()).is_dir() {
        return Err(format!(
            "micro-test builds for {TARGET}, which this Rust toolchain lacks: rustup target add {TARGET}"
        ));
    }
    Ok(())
}

/// The kernel for the board with these programs in its flash: next to an
/// ntdll (`micro-test-ntdll`), or failing as its boot asks
/// (`micro-test-broken`).
fn build(name: &str, programs: &[String], level: Option<&str>) -> Result<PathBuf> {
    let dir = target_dir().join("micro");
    fs::create_dir_all(&dir).map_err(|e| format!("making {dir:?}: {e}"))?;
    let mut build = cargo();
    build
        .args(["build", "--quiet", "--package", "gala_micro", "--profile", "micro"])
        .args(["--target", TARGET])
        .env("GALA_MICRO_PROGRAMS", programs.join(","))
        .env_remove("GALA_MICRO_FAULT")
        .env_remove("GALA_MICRO_NTDLL");
    // The boot with an ntdll is built beside the other: in a directory
    // of its own, or each would wait for the other's build.
    let mut target = target_dir();
    if name == "micro-test-ntdll" {
        target = dir.join("ntdll");
        build.env("GALA_MICRO_NTDLL", NTDLL).env("CARGO_TARGET_DIR", &target);
    }
    if name == "micro-test-broken" {
        build.env("GALA_MICRO_FAULT", "asked");
    }
    if let Some(level) = level {
        build.env("CARGO_PROFILE_MICRO_OPT_LEVEL", level);
    }
    if !build.status().map_err(|e| format!("cargo: {e}"))?.success() {
        return Err("gala micro did not build for the board (above; a region that \"overflowed\" is the chip's real RAM or flash, micro/an505.ld)".into());
    }
    let elf = dir.join(format!("{name}.elf"));
    let built = target.join(TARGET).join("micro/gala-micro");
    fs::copy(&built, &elf).map_err(|e| format!("copying {built:?} to {elf:?}: {e}"))?;
    Ok(elf)
}

/// A boot.
struct Run {
    elf: PathBuf,
    path: PathBuf,
    log: String,
    /// QEMU's exit status, which is the kernel's; None: it hung.
    status: Option<i32>,
}

impl Run {
    /// `argument`: what a kernel `build` made to break is to break.
    fn new(name: &str, elf: &Path, argument: Option<&str>) -> Result<Run> {
        let path = target_dir().join("micro").join(format!("{name}.log"));
        let file = || fs::File::create(&path).map_err(|e| format!("writing {path:?}: {e}"));
        let log = file()?;
        let errors = log.try_clone().map_err(|e| format!("{path:?}: {e}"))?;
        let mut qemu = Command::new(QEMU)
            .args(["-M", "mps2-an505", "-display", "none", "-monitor", "none", "-serial", "stdio"])
            .arg("-semihosting-config")
            .arg(match argument {
                Some(a) => format!("enable=on,target=native,arg={a}"),
                None => "enable=on,target=native".to_string(),
            })
            .args(["-icount", "shift=3,sleep=off"])
            .arg("-kernel")
            .arg(elf)
            .stdin(Stdio::null())
            .stdout(log)
            .stderr(errors)
            .spawn()
            .map_err(|e| format!("{QEMU}: {e}"))?;
        let start = Instant::now();
        let waited = |e: io::Error| format!("waiting for {QEMU}: {e}");
        let status = loop {
            if let Some(status) = qemu.try_wait().map_err(waited)? {
                // -1: a signal ended it.
                break Some(status.code().unwrap_or(-1));
            }
            if start.elapsed() > LIMIT {
                let _ = qemu.kill();
                qemu.wait().map_err(waited)?;
                break None;
            }
            thread::sleep(Duration::from_millis(20));
        };
        let log = fs::read(&path).map_err(|e| format!("reading {path:?}: {e}"))?;
        Ok(Run { elf: elf.to_path_buf(), path, log: plain(&String::from_utf8_lossy(&log)), status })
    }
}

/// The kernel's last line on a program.
pub struct End<'a> {
    pub status: &'a str,
    /// Instructions, system calls, milliseconds, pages.
    pub numbers: [u64; 4],
}

/// The log without the status bar (`gala_micro::bar`: from DECSC to DECRC)
/// and the terminal's control sequences: what the programs and the kernel
/// said. The file keeps them.
pub fn plain(log: &str) -> String {
    let mut out = String::with_capacity(log.len());
    let mut parts = log.split('\x1b');
    out.push_str(parts.next().unwrap_or(""));
    let mut bar = false;
    for part in parts {
        let text = match part.as_bytes().first() {
            Some(b'7') => {
                bar = true;
                ""
            }
            Some(b'8') => {
                bar = false;
                &part[1..]
            }
            Some(b'[') => part[1..]
                .find(|c| matches!(c, '@'..='~'))
                .and_then(|at| part.get(at + 2..))
                .unwrap_or(""),
            _ => part,
        };
        if !bar {
            out.push_str(text);
        }
    }
    out
}

pub fn end<'a>(log: &'a str, name: &str) -> Option<End<'a>> {
    let start = format!("micro: {name}: exit ");
    // Not always a line of its own: vi leaves the cursor where it was.
    let line = log.get(log.find(&start)? + start.len()..)?.lines().next()?;
    let (status, rest) = line.split_once("; ")?;
    let mut parts = rest.split(", ").map(|p| p.split(' ').next().and_then(|n| n.parse().ok()));
    let mut next = || parts.next().flatten();
    Some(End { status, numbers: [next()?, next()?, next()?, next()?] })
}

/// The last line of each run that has one.
pub fn ends<'a>(log: &'a str, programs: &[String]) -> Vec<(String, End<'a>)> {
    let (mut rest, mut ends) = (log, Vec::new());
    for (name, _) in runs(programs) {
        let start = format!("micro: {name}: exit ");
        if let Some(at) = rest.find(&start) {
            ends.extend(end(&rest[at..], &name).map(|end| (name, end)));
            rest = &rest[at + start.len()..];
        }
    }
    ends
}

/// What programs with a script took for each step's keys.
pub fn print_steps(log: &str) {
    for line in log.lines().filter_map(|l| l.strip_prefix("micro: ")) {
        if line.contains(": worked ") {
            println!("  {line}");
        }
    }
}

/// The most the kernel's stack held, and its size.
pub fn stack(log: &str) -> Option<(u64, u64)> {
    let line = log.lines().rfind(|l| l.contains(": stack: "))?;
    let mut words = line.split(": stack: ").nth(1)?.split(' ');
    Some((words.next()?.parse().ok()?, words.nth(1)?.parse().ok()?))
}

/// Whether the kernel's stack had room left at its fullest. (One that has
/// none is the board's own report, STACK OVERFLOW: this is long before.)
pub fn stack_room(log: &str) -> Result {
    let (used, size) = stack(log).ok_or("the kernel did not say what its stack took")?;
    if used + STACK_SPARE > size {
        return Err(format!(
            "the kernel's stack held {used} of {size} bytes: less than {STACK_SPARE} are left \
             (micro/sections.ld, BOARD_PAGES in micro/src/lib.rs)"
        ));
    }
    Ok(())
}

/// Whether every program printed its ok line and exited 0, or what did not.
pub fn check(log: &str, status: Option<i32>, programs: &[String]) -> Result {
    let mut rest = log;
    let mut edits = EDIT_SHOWS.iter();
    for (name, line) in &runs(programs) {
        // What the log says of this program: up to the kernel's last line
        // on it.
        let Some(at) = rest.find(&format!("micro: {name}: exit ")) else {
            return Err(match status {
                None => format!("{name} did not end: stopped after {} s", LIMIT.as_secs()),
                Some(s) => format!("the kernel ended in {name} (the emulator's status {s})"),
            });
        };
        let end = end(&rest[at..], name).ok_or(format!("{name}: its last line is cut short"))?;
        if end.status != "0x0" {
            return Err(format!("{name}: exit {}", end.status));
        }
        // Some go on after it: shootdown_test's with a number,
        // threadchurn_test's with a comma and one.
        let shown = |l: &str| {
            l.strip_prefix(line).is_some_and(|l| matches!(l.get(..1), None | Some(" " | ",")))
        };
        if !line.is_empty() && !rest[..at].lines().any(shown) {
            return Err(format!("{name} exited 0 but did not print `{line}`"));
        }
        if name == "edit.exe" {
            let mut screen = &rest[..at];
            for text in edits.next().copied().unwrap_or(&[]) {
                let Some((_, after)) = screen.split_once(text) else {
                    return Err(format!("{name} exited 0 but did not show `{text}`"));
                };
                screen = after;
            }
        }
        rest = &rest[at + 1..];
    }
    stack_room(log)?;
    match status {
        Some(0) => Ok(()),
        None => Err(format!("the emulator did not end: stopped after {} s", LIMIT.as_secs())),
        Some(s) => Err(format!("every program passed, but the emulator ended with status {s}")),
    }
}

/// What the image takes, by its symbols.
#[derive(Default)]
pub struct Sizes {
    /// (address, size, name).
    pub symbols: Vec<(u64, u64, String)>,
    kernel: u64,
    interpreter: u64,
    library: u64,
    constants: u64,
    programs: u64,
    ram: u64,
}

impl Sizes {
    pub fn read(elf: &Path) -> Result<Sizes> {
        let tool = |name: &str, args: &[&str]| {
            let path = objcopy().with_file_name(name);
            let out = Command::new(&path).args(args).arg(elf).output();
            let out = out.map_err(|e| format!("{path:?} (the llvm-tools component): {e}"))?;
            Ok::<_, String>(String::from_utf8_lossy(&out.stdout).into_owned())
        };
        let mut s = Sizes::default();
        for line in tool("llvm-nm", &["--print-size", "--numeric-sort", "--demangle"])?.lines() {
            // <address> <size> <type> <name>; without a size: a label.
            let mut parts = line.splitn(4, ' ');
            let number = |p: Option<&str>| p.and_then(|p| u64::from_str_radix(p, 16).ok());
            let (Some(at), Some(size), Some(kind), Some(name)) =
                (number(parts.next()), number(parts.next()), parts.next(), parts.next())
            else {
                continue;
            };
            if kind.eq_ignore_ascii_case("t") {
                let owner = name.trim_start_matches(['<', '&', '[']);
                *(if owner.starts_with("x64emu::") {
                    &mut s.interpreter
                } else if owner.starts_with("gala_micro::") {
                    &mut s.kernel
                } else {
                    &mut s.library
                }) += size;
                s.symbols.push((at & !1, size, name.to_string()));
            }
        }
        for line in tool("llvm-size", &["-A"])?.lines() {
            let mut words = line.split_whitespace();
            let (Some(name), Some(Ok(size))) = (words.next(), words.next().map(str::parse::<u64>))
            else {
                continue;
            };
            match name {
                ".programs" => s.programs = size,
                ".rodata" | ".vectors" => s.constants += size,
                ".handler_stack" | ".data" | ".bss" => s.ram += size,
                _ => {}
            }
        }
        Ok(s)
    }
}

/// The function of each code address in a fault's report.
pub fn symbolize(log: &str, symbols: &[(u64, u64, String)]) -> Vec<String> {
    let mut out = Vec::new();
    for word in
        log.lines().filter(|l| l.starts_with("micro:   pc=")).flat_map(str::split_whitespace)
    {
        let Some((register, value)) = word.split_once("=0x") else { continue };
        let Ok(at) = u64::from_str_radix(value, 16) else { continue };
        let at = at & !1;
        if let Some((start, _, name)) = symbols.iter().find(|s| (s.0..s.0 + s.1).contains(&at)) {
            out.push(format!("  {register} is in {name}+{:#x}", at - start));
        }
    }
    out
}

fn report(log: &str, s: &Sizes, programs: &[String]) {
    println!("{:<16}{:>13}{:>9}{:>10}{:>7}", "program", "instructions", "calls", "ms", "pages");
    for (name, End { numbers: [instructions, calls, ms, pages], .. }) in ends(log, programs) {
        println!("{name:<16}{instructions:>13}{calls:>9}{ms:>10}{pages:>7}");
    }
    print_steps(log);
    println!("(times at 8 ns an instruction of the chip's: not a measurement of a chip)");
    let code = s.kernel + s.interpreter + s.library;
    println!(
        "flash: {} bytes of 4 MB: code {code} (kernel {}, with what is inlined into it; interpreter {}; Rust's libraries {}), constants {}, programs {}",
        code + s.constants + s.programs,
        s.kernel,
        s.interpreter,
        s.library,
        s.constants,
        s.programs
    );
    if let Some((used, size)) = stack(log) {
        println!(
            "RAM: {} bytes of 520 KB: static {} (the page pool in it), stack {size}, of which {used} were used",
            s.ram + size,
            s.ram
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASS: &str = "\
micro: gala micro: 2 programs\r
Hello from user mode!\r
micro: hello.exe: exit 0x0; 36 instructions, 2 system calls, 0 ms, 3 of 123 pages, 0 gaps\r
micro: hello.exe: stack: 100 of 9000 bytes used at most so far\r
vm_test: ok\r
micro: vm_test.exe: exit 0x0; 43475 instructions, 33 system calls, 333 ms, 19 of 123 pages, 0 gaps\r
micro: vm_test.exe: stack: 200 of 9000 bytes used at most so far\r
micro: 2 programs ran, 0 failed\r
";

    fn fails(log: &str, status: Option<i32>, why: &str) {
        let programs = ["hello".to_string(), "vm_test".to_string()];
        let got = check(log, status, &programs).unwrap_err();
        assert!(got.contains(why), "{got}");
    }

    #[test]
    fn a_pass_needs_every_line_and_status() {
        let programs = ["hello".to_string(), "vm_test".to_string()];
        assert_eq!(check(PASS, Some(0), &programs), Ok(()));
        assert_eq!(end(PASS, "vm_test.exe").unwrap().numbers, [43475, 33, 333, 19]);
        assert_eq!(stack(PASS), Some((200, 9000)));
        assert!(stack_room(PASS).is_ok());
        assert!(stack_room(&PASS.replace("200 of 9000", "4000 of 9000")).is_err());
        assert!(stack_room("").is_err());

        fails(PASS, Some(1), "status 1");
        fails(PASS, None, "did not end");
        assert_eq!(check(&PASS.replace("_test: ok", "_test: ok, 7"), Some(0), &programs), Ok(()));
        fails(&PASS.replace("_test: ok", "_test: okay"), Some(0), "did not print");
        fails(&PASS.replace("vm_test: ok", "vm_test: FAILED"), Some(0), "did not print");
        fails(&PASS.replace("Hello from", ""), Some(0), "hello.exe exited 0 but");
        fails(&PASS.replace("vm_test.exe: exit 0x0", "vm_test.exe: exit 0x7"), Some(1), "exit 0x7");
        fails(&PASS[..PASS.find("vm_test: ok").unwrap()], Some(1), "ended in vm_test.exe");
        fails(&PASS[..PASS.find("vm_test: ok").unwrap()], None, "vm_test.exe did not end");
        fails(&PASS.replace(" 200 of 9000", " 200 of 2000"), Some(0), "less than 5120 are left");
        fails("", Some(-1), "ended in hello.exe");
    }

    #[test]
    fn the_status_bar_is_not_the_programs_output() {
        let bar = "\x1b7\x1b[25;1H\x1b[0;7m FREE RAM 8 KB of 520 KB \x1b[0m\x1b8";
        let log =
            format!("\x1b[0m\x1b[2J\x1b[1;24r{}", PASS.replace("Hello", &format!("{bar}Hello")));
        assert_eq!(plain(&log), PASS);
        assert_eq!(plain("a\x1b[2"), "a");
    }

    #[test]
    fn a_fault_names_its_functions() {
        let symbols = [(0x1000_0200, 0x40, "gala_micro::board::main".to_string())];
        let log = "micro:   pc=0x10000210 lr=0x10000235 xpsr=0x61000000 sp=0x3807ce38\r\n";
        assert_eq!(
            symbolize(log, &symbols),
            ["  pc is in gala_micro::board::main+0x10", "  lr is in gala_micro::board::main+0x34"]
        );
    }
}
