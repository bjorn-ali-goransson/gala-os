//! Unmodified static Linux programs on gala micro with the board's memory:
//! the repository's own (user/lx), whose transcripts were recorded on
//! Linux, and BusyBox, which is not in the repository (GPL):
//! `micro/busybox.sh` builds the small one the board carries.
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

#[path = "common/processor.rs"]
mod processor;
mod screen;

use gala_micro::BOARD_PAGES;
use gala_micro::demo;
use gala_micro::jit::{Code, Jit, Translator};
use gala_micro::kernel::{Kernel, Outcome, Platform};
use gala_micro::linux::{self, Program};
use gala_micro::mem::{CodeCache, PAGE};
use gala_micro::script::{Script, Step};
use gala_micro::store::{Files, Store};
use screen::Board;
use std::io::Write;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::path::PathBuf;

const HERE: &str = env!("CARGO_MANIFEST_DIR");
type Drive = Store<'static, 4096>;

/// As the board runs it: what is worth it as generated code.
fn run<P: Platform>(
    board: &mut P,
    drive: &mut Drive,
    name: &str,
    file: &[u8],
    args: &[&str],
) -> Outcome {
    let mut pool = vec![[0u8; PAGE]; BOARD_PAGES];
    let program = Program { args, limit: 20_000_000, ..Program::new(name, file) };
    let (mut cache, mut jit) = (CodeCache::new(), Box::new(Jit::new()));
    let translator =
        Some(Translator { jit: &mut jit, processor: &mut processor::Simulated::default() });
    linux::run(&mut pool, Code { cache: Some(&mut cache), translator }, board, drive, &program)
}

/// The program's output, without the kernel's own lines.
fn said(board: &Board) -> String {
    let out = String::from_utf8_lossy(&board.out).replace("\r\n", "\n");
    out.split_inclusive('\n').filter(|l| !l.starts_with("micro: ")).collect()
}

// --- The repository's programs --------------------------------------------

/// What the program printed on Linux: all of it and its exit status, or
/// what comes before `end`, a line of its own: gala micro does not have
/// what follows.
fn as_on_linux(name: &str, end: Option<&str>) {
    let recorded = std::fs::read_to_string(format!("{HERE}/../user/lx/{name}/expected.txt"));
    let (expected, status) = recorded.as_deref().unwrap().split_once("-- exit status ").unwrap();
    let status: u32 = status.trim().parse().unwrap();
    let expected = end.map_or(expected, |end| expected.split_once(end).unwrap().0);
    let own = format!("./{name}");
    let args: &[&str] =
        if name == "auxv_test" { &[&own, "first", "", "third arg"] } else { &[&own] };
    // Each with decoded instructions kept and without, and as generated code.
    let ways = [(false, false), (true, false), (false, true), (true, true)];
    for (suffix, (kept, translated)) in ["", "-pie"].iter().flat_map(|s| ways.map(|w| (s, w))) {
        let mut cache = kept.then(CodeCache::new);
        let mut jit = translated.then(|| Box::new(Jit::new()));
        let mut processor = processor::Simulated::default();
        let translator = jit.as_mut().map(|jit| {
            jit.cold = 0; // all of it, not what is worth it
            Translator { jit: &mut *jit, processor: &mut processor }
        });
        let file = std::fs::read(format!("{HERE}/../user/lx/bin/{name}{suffix}")).unwrap();
        let mut board = Board::new();
        let mut pool = vec![[0u8; PAGE]; BOARD_PAGES];
        let mut drive = Drive::new();
        let env = ["A=1", "EMPTY=", "LONGER_NAME=some value"];
        let program = Program { args, env: &env, limit: 1_500_000, ..Program::new(name, &file) };
        let outcome = linux::run(
            &mut pool,
            Code { cache: cache.as_mut(), translator },
            &mut board,
            &mut drive,
            &program,
        );
        let got = said(&board);
        for (n, (got, expected)) in got.lines().zip(expected.lines()).enumerate() {
            assert_eq!(got, expected, "line {} of {name}{suffix}", n + 1);
        }
        assert!(got.starts_with(expected), "{}", String::from_utf8_lossy(&board.out));
        if end.is_none() {
            assert_eq!((got.as_str(), outcome.status), (expected, status), "{name}{suffix}");
        }
    }
}

macro_rules! as_on_linux {
    ($($name:ident $end:expr;)*) => {
        $(#[test] fn $name() { as_on_linux(stringify!($name), $end); })*
    };
}
as_on_linux! {
    hello_test None;
    auxv_test None;
    arch_prctl_test None;
    sysinfo_test Some("-- sched_getaffinity");
    // Then FUTEX_REQUEUE and handlers of signals.
    thread_test Some("REQUEUE with no waiter");
}

/// Damaged programs are refused or end; the kernel goes on.
#[test]
fn damaged_programs_do_not_panic() {
    let file = std::fs::read(format!("{HERE}/../user/lx/bin/hello_test-pie")).unwrap();
    let mut pool = vec![[0u8; PAGE]; 24];
    let mut end = |bad: &[u8]| {
        let mut board = Board::new();
        Kernel::new(&mut pool, &mut board).limit(20_000).run("bad", bad);
    };
    // The header and the program headers, byte by byte.
    for at in 0..64 + 56 * 10 {
        for value in [0x00, 0x01, 0x7f, 0xff] {
            let mut bad = file.clone();
            bad[at] = value;
            end(&bad);
        }
    }
    (0..file.len()).step_by(37).for_each(|len| end(&file[..len]));
}

/// System calls with numbers and arguments nobody would choose.
#[test]
fn hostile_calls_do_not_panic() {
    // One page: xorshift arguments into every register, forever.
    let mut code = vec![0x48, 0xbb]; // mov rbx, seed
    let seed_at = code.len();
    code.extend([0; 8]);
    let top = code.len();
    // Each register gets a value from the table at 0x401800 + (rbx & 0x78),
    // after rbx = rbx * 5 + 0x3b1d, rotated.
    for load in [
        [0x48u8, 0x8b, 0xb9], // rdi
        [0x48, 0x8b, 0xb1],   // rsi
        [0x48, 0x8b, 0x91],   // rdx
        [0x4c, 0x8b, 0x91],   // r10
        [0x4c, 0x8b, 0x81],   // r8
        [0x4c, 0x8b, 0x89],   // r9
    ] {
        code.extend([0x48, 0x8d, 0x5c, 0x9b, 0x1d]); // lea rbx, [rbx+rbx*4+0x1d]
        code.extend([0x48, 0xc1, 0xc3, 0x0b]); // rol rbx, 11
        code.extend([0x89, 0xd9, 0x81, 0xe1, 0x78, 0, 0, 0]); // ecx = ebx & 0x78
        code.extend(load);
        code.extend(0x40_1800u32.to_le_bytes());
    }
    code.extend([0x48, 0x8d, 0x5c, 0x9b, 0x1d, 0x48, 0xc1, 0xc3, 0x0b]);
    code.extend([0x89, 0xd8, 0x25, 0xff, 0x01, 0, 0]); // eax = ebx & 0x1ff
    // Not exit, exit_group, the kills.
    for quiet in [60u32, 231, 62, 200, 234] {
        code.push(0x3d);
        code.extend(quiet.to_le_bytes());
        let back = top as i32 - (code.len() as i32 + 6);
        code.extend([0x0f, 0x84]); // je top
        code.extend(back.to_le_bytes());
    }
    code.extend([0x0f, 0x05]);
    let back = top as i32 - (code.len() as i32 + 5);
    code.push(0xe9);
    code.extend(back.to_le_bytes());

    let mut file = vec![0; 0x2000];
    file[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    let mut put = |at: usize, b: &[u8]| file[at..at + b.len()].copy_from_slice(b);
    put(16, &[2, 0, 62, 0]);
    put(24, &0x40_1000u64.to_le_bytes());
    put(32, &64u64.to_le_bytes());
    put(54, &[56, 0, 1, 0]);
    put(64, &[1, 0, 0, 0, 7, 0, 0, 0]);
    for (at, v) in [(8, 0u64), (16, 0x40_0000), (32, 0x2000), (40, 0x4000)] {
        put(64 + at, &v.to_le_bytes());
    }
    let table = [
        0u64,
        1,
        2,
        3,
        8,
        0x40_2000,
        0x40_1900, // "/a"
        0x40_2ffc,
        0x1000,
        u64::MAX,
        1 << 63,
        0x7fff_ffff_f000,
        0xffff_ffe0_0000,
        0x32,
        0o102,
        0x5413,
    ];
    for (n, v) in table.iter().enumerate() {
        put(0x1800 + 8 * n, &v.to_le_bytes());
    }
    put(0x1900, b"/a\0");
    put(0x1000, &code);
    for seed in 0..60u64 {
        let seed = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        file[0x1000 + seed_at..][..8].copy_from_slice(&seed.to_le_bytes());
        struct Waits;
        struct Typist(u64);
        impl Platform for Typist {
            fn now(&mut self) -> u64 {
                self.0 = self.0.saturating_add(1000);
                self.0
            }
            fn write(&mut self, _: &[u8]) {}
            fn idle(&mut self, until: Option<u64>) {
                // Keys come all the time: a program that waits all the same
                // (its terminal wants a line and gets none) has our leave.
                let until = until.unwrap_or_else(|| resume_unwind(Box::new(Waits)));
                self.0 = self.0.max(until);
            }
            fn read(&mut self, buf: &mut [u8]) -> usize {
                buf.fill(b'\n');
                buf.len()
            }
        }
        let mut board = Typist(0);
        let mut drive = Drive::new();
        let mut pool = vec![[0u8; PAGE]; 24];
        let program = Program { limit: 100_000, ..Program::new("hostile", &file) };
        let mut cache = (seed % 4 != 0).then(CodeCache::new);
        match catch_unwind(AssertUnwindSafe(|| {
            linux::run(
                &mut pool,
                Code { cache: cache.as_mut(), translator: None },
                &mut board,
                &mut drive,
                &program,
            )
        })) {
            Ok(outcome) => assert!(outcome.syscalls > 0),
            Err(why) => assert!(why.is::<Waits>(), "seed {seed:#x}"),
        }
    }
}

// --- BusyBox ----------------------------------------------------------------

/// The BusyBox binaries there are: GALA_MICRO_BUSYBOX's (separated by
/// colons), or `micro/busybox.sh`'s and xtask's download.
fn busybox(test: &str) -> Vec<(String, Vec<u8>)> {
    let list = std::env::var("GALA_MICRO_BUSYBOX").unwrap_or_else(|_| {
        format!("{HERE}/../target/micro/busybox:{HERE}/../target/prebuilt/busybox-linux/busybox")
    });
    let paths = list.split(':').map(PathBuf::from).filter(|p| p.is_file());
    let found: Vec<_> =
        paths.map(|p| (p.display().to_string(), std::fs::read(p).unwrap())).collect();
    if found.is_empty() {
        // Past the test harness, which hides what a passing test prints.
        let _ = writeln!(
            std::io::stderr(),
            "\n*** SKIPPED: {test}: no BusyBox in {list}: run micro/busybox.sh ***\n"
        );
    }
    found
}

fn drive() -> Drive {
    let mut drive = Drive::new();
    drive.add("/etc/motd", b"Welcome to gala micro.\n").unwrap();
    drive.add("/hello.txt", b"one\ntwo\n").unwrap();
    drive
}

fn contents(drive: &Drive, path: &str) -> String {
    let node = path.split('/').filter(|p| !p.is_empty());
    let node = node.fold(0, |at, name| drive.child(at, name.as_bytes(), false).expect(path));
    let mut buf = [0; 4096];
    let n = drive.read(node, 0, &mut buf);
    String::from_utf8(buf[..n].to_vec()).unwrap()
}

#[test]
fn busybox_applets() {
    for (path, file) in busybox("busybox_applets") {
        let mut drive = drive();
        let mut applet = |args: &[&str]| {
            let mut board = Board::new();
            let outcome = run(&mut board, &mut drive, "busybox", &file, args);
            println!("{path} {args:?}: {outcome:?}");
            assert_eq!(board.screen.unknown, [""; 0]);
            let shown = board.screen.text() + "\n";
            let own = |l: &&str| !l.starts_with("micro: ");
            (outcome.status, shown.split_inclusive('\n').filter(own).collect::<String>())
        };
        let ok = |s: &str| (0, s.to_string());
        assert_eq!(applet(&["echo", "hello", "from", "Linux"]), ok("hello from Linux\n"));
        assert_eq!(applet(&["busybox", "echo", "hi"]), ok("hi\n"));
        let (status, uname) = applet(&["uname", "-a"]);
        assert!(status == 0 && uname.starts_with("Linux gala 6.18.0-gala-micro #1"), "{uname}");
        assert!(uname.contains(" x86_64"), "{uname}");
        let (status, list) = applet(&["ls", "-F", "/"]);
        assert_eq!((status, list.split_whitespace().collect()), (0, vec!["etc/", "hello.txt"]));
        assert_eq!(applet(&["cat", "/etc/motd", "hello.txt"]), {
            ok("Welcome to gala micro.\none\ntwo\n")
        });
        assert_eq!(applet(&["cat", "nothing"]).0, 1);
    }
}

/// `cat` reads the terminal line by line, edited and echoed, to ^D.
#[test]
fn typed_lines_reach_cat() {
    for (_, file) in busybox("typed_lines_reach_cat") {
        let mut board = Board::new();
        let mut script =
            Script::new(&mut board, &[(500, b"helo\x7flo\r"), (500, b"\x04")]).pace(50);
        assert_eq!(run(&mut script, &mut drive(), "busybox", &file, &["cat"]).status, 0);
        assert!(script.is_over());
        assert!(board.screen.text().contains("hello\nhello\nmicro: "), "{}", board.screen.text());
    }
}

/// The board's demonstration: vi opens a file, is typed into and saves it.
#[test]
fn vi_edits_a_file() {
    for (path, file) in busybox("vi_edits_a_file") {
        let mut drive = Drive::new();
        for (path, contents) in demo::FILES {
            drive.add(path, contents).unwrap();
        }
        let vi = demo::LINUX.iter().find(|r| r.args[0] == "vi").unwrap();
        let mut board = Board::new();
        let mut script = Script::new(&mut board, vi.keys).pace(demo::PACE);
        let outcome = run(&mut script, &mut drive, "vi", &file, vi.args);
        let log = String::from_utf8_lossy(&board.out).into_owned();
        assert_eq!(outcome.status, 0, "{log}");
        println!("{path}: {} bytes, {outcome:?}", file.len());
        for l in log.lines().filter(|l| l.starts_with("micro: ")) {
            println!("{l}");
        }
        assert_eq!(board.screen.unknown, [""; 0]);

        // The screens a person sees, in this order.
        let old = "This file was in flash.\nEdit me.\n";
        let new = format!("Hello from vi on a microcontroller!\n{old}");
        let row = |text: &str, status: &str| {
            format!("{text}{}{status}", "~\n".repeat(23 - text.lines().count()))
        };
        let mut seen = board.seen.iter();
        for expected in [
            row(old, "- hello.txt 1/2 50%"),
            row(&format!("\n{old}"), "I hello.txt [Modified] 1/3 33%"),
            row(&format!("Hello from\n{old}"), "I hello.txt [Modified] 1/3 33%"),
            row(&new, "I hello.txt [Modified] 1/3 33%"),
            row(&new, "- hello.txt [Modified] 1/3 33%"),
            row(&new, ":wq"),
        ] {
            let found = seen.find(|s| s.ends_with(expected.trim_start()));
            let found = found.unwrap_or_else(|| {
                panic!("never seen:\n{expected}\nbut:\n{}", board.seen.join("\n=====\n"))
            });
            println!("--- seen:\n{found}");
        }
        assert_eq!(contents(&drive, "hello.txt"), new);
    }
}

/// Instructions to the first screen and for each key.
#[test]
fn vi_costs() {
    for (path, file) in busybox("vi_costs") {
        let keys: &[Step] = &[
            (100, b"i"),
            (100, b"H"),
            (100, b"e"),
            (100, b"\r"),
            (100, b"x"),
            (100, b"\x1b"),
            (100, b":"),
            (100, b"w"),
            (100, b"\r"),
        ];
        let mut before = 0;
        let mut costs = Vec::new();
        // One more wait than keys: ESC waits for the rest of a sequence.
        for waits in 1..=keys.len() + 2 {
            let mut board = Board::new();
            board.quit_after = waits;
            let mut script = Script::new(&mut board, keys);
            let outcome = run(&mut script, &mut drive(), "busybox", &file, &["vi", "hello.txt"]);
            assert_eq!(outcome.status, 128 + 3, "{}", board.screen.text());
            costs.push(outcome.instructions - before);
            before = outcome.instructions;
        }
        println!("{path}: vi: to the first screen {}, then {:?}", costs[0], &costs[1..]);
        assert!(costs[0] < 1_000_000 && costs[1..].iter().all(|&c| c < 200_000), "{costs:?}");
    }
}
