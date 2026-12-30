//! The checked-in Windows programs, byte for byte, on gala micro's kernel
//! with the board's memory. Their expected results are Windows' own.
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

use gala_micro::kernel::{Kernel, Outcome, Platform};
use gala_micro::mem::PAGE;

/// A clock that moves with the interpreter's work, and jumps over idle
/// time: a run is the same every time.
struct Host {
    now: u64,
    out: Vec<u8>,
}

impl Platform for Host {
    fn now(&mut self) -> u64 {
        self.now += 10;
        self.now
    }
    fn write(&mut self, bytes: &[u8]) {
        self.out.extend_from_slice(bytes);
    }
    fn idle(&mut self, until: Option<u64>) {
        self.now = until.expect("idle with nothing to wait for").max(self.now);
    }
}

fn run_with(name: &str, pages: usize) -> (Outcome, String) {
    let path = format!("{}/../user/bin/{name}", env!("CARGO_MANIFEST_DIR"));
    let exe = std::fs::read(path).unwrap();
    let mut pool = vec![[0u8; PAGE]; pages];
    let mut host = Host { now: 0, out: Vec::new() };
    // What xtask's scenario gives it.
    let args = if name == "args_test.exe" { "alpha \"beta gamma\"" } else { "" };
    let outcome = Kernel::new(&mut pool, &mut host).args(args).run(name, &exe);
    (outcome, String::from_utf8_lossy(&host.out).into_owned())
}

/// What the board has (`BOARD_PAGES`), and what each program needs of it.
fn passes(name: &str) {
    let (outcome, out) = run_with(name, gala_micro::BOARD_PAGES);
    println!("{out}");
    assert_eq!(outcome.status, 0, "{name}: {out}");
    let ok = format!("{}: ok", name.trim_end_matches(".exe"));
    assert!(name == "hello.exe" || out.contains(&ok), "{out}");
}

macro_rules! programs {
    ($($name:ident)*) => { $(#[test] fn $name() { passes(concat!(stringify!($name), ".exe")); })* };
}

programs! {
    hello abi_test vm_test thread_test wait_test kuser_test chain_test isa_test straddle_test
    cas16_test cpus_test smp_test wake_test shootdown_test clockcal_test
    sysinfo_test threadinfo_test threadchurn_test peb_test args_test object_test section_test
    file_test async_test filemap_test dir_test cow_test image_test xmodify_test
}

#[test]
fn hello_says_hello() {
    assert!(run_with("hello.exe", 8).1.contains("Hello from user mode!\r\n"));
}

/// Out of memory ends the program, never the kernel, and says so.
#[test]
fn too_little_memory_ends_the_program() {
    let (outcome, out) = run_with("vm_test.exe", 8);
    assert_eq!(outcome.status, 0xc000_012d, "{out}");
    assert!(out.contains("out of memory"), "{out}");
}

/// Damaged programs are refused or end; the kernel goes on.
#[test]
fn damaged_programs_do_not_panic() {
    let path = format!("{}/../user/bin/hello.exe", env!("CARGO_MANIFEST_DIR"));
    let exe = std::fs::read(path).unwrap();
    let mut pool = vec![[0u8; PAGE]; 16];
    for at in 0..1024 {
        for value in [0x00, 0x7f, 0xff] {
            let mut bad = exe.clone();
            bad[at] = value;
            let mut host = Host { now: 0, out: Vec::new() };
            Kernel::new(&mut pool, &mut host).limit(200_000).run("bad.exe", &bad);
        }
    }
    for len in 0..exe.len() {
        let mut host = Host { now: 0, out: Vec::new() };
        Kernel::new(&mut pool, &mut host).limit(200_000).run("short.exe", &exe[..len]);
    }
}
