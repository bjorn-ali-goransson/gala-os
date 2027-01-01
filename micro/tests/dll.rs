//! Programs that import from the DLL (`micro/dlls/kernel32.dll`, built from
//! `user/micro_kernel32`): bound as on Windows, refused as on Windows, and
//! never a panic whatever the two files hold.
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

mod common;
#[path = "common/term.rs"]
mod term;

use common::Rng;
use gala_micro::kernel::{Dll, KERNEL32, Kernel, Outcome};
use gala_micro::mem::PAGE;
use term::Term;

const DLL: &[u8] = KERNEL32.file;
/// Writes with NtWriteFile and with kernel32's WriteFile.
const WRITES: &[u8] = include_bytes!("../../user/bin/stack_at_test.exe");
const MISSING: &[u8] = include_bytes!("../../user/bin/missing_import_test.exe");
const TWO_DLLS: &[u8] = include_bytes!("../../user/bin/trace_from_test.exe");

fn run(exe: &[u8], dll: Option<&[u8]>, pages: usize) -> (Outcome, Term) {
    let mut pool = vec![[0u8; PAGE]; pages];
    let mut term = Term::new();
    let mut kernel = Kernel::new(&mut pool, &mut term).limit(200_000);
    if let Some(file) = dll {
        kernel.dll(Dll { names: &["kernel32.dll"], file });
    }
    let outcome = kernel.run("test.exe", exe);
    (outcome, term)
}

#[test]
fn imports_are_bound() {
    let (outcome, term) = run(WRITES, Some(DLL), 32);
    assert_eq!((outcome.status, outcome.gaps), (0, 0), "{}", term.log);
    assert!(term.screen().contains("stack_at_test: ok"), "{}", term.screen());
}

/// The start-up code of the C++ compiler's that is in programs like Edit.
#[test]
fn the_c_runtimes_start() {
    let exe = include_bytes!("../dlls/micro_crt_test.exe");
    let mut pool = vec![[0u8; PAGE]; 32];
    let mut term = Term::new();
    let mut kernel = Kernel::new(&mut pool, &mut term).limit(20_000_000);
    kernel.dll(KERNEL32).args(r#""a b" c\"d "" e\\ "f""g""#);
    let outcome = kernel.run("micro_crt_test.exe", exe);
    assert!(term.screen().contains("micro_crt_test: ok"), "{}{}", term.log, term.screen());
    assert_eq!((outcome.status, outcome.gaps), (0, 0), "{}", term.log);
    // It used all the RAM there is, but for what the heap leaves.
    assert!((26..=30).contains(&outcome.pages), "{} pages", outcome.pages);
}

/// ntdll's startup loads kernel32 into a program that imports nothing, as
/// Windows' does, and says so; without the file the program does not start.
#[test]
fn a_startup_loads_kernel32() {
    let ntdll = common::testntdll();
    let exe = include_bytes!("../../user/bin/startup_test.exe");
    let start = |dll: bool| {
        let mut pool = vec![[0u8; PAGE]; 64];
        let mut term = Term::new();
        let mut kernel = Kernel::new(&mut pool, &mut term).limit(1_000_000);
        kernel.ntdll(&ntdll);
        if dll {
            kernel.dll(KERNEL32);
        }
        (kernel.run("startup_test.exe", exe), term)
    };
    let (outcome, term) = start(true);
    assert_eq!((outcome.status, outcome.gaps), (0, 0), "{}", term.log);
    let said = "startup_test.exe: kernel32.dll loaded by its startup, not by an import";
    assert!(term.log.contains(said), "{}", term.log);
    let (outcome, term) = start(false);
    assert_eq!(outcome.status, 0xc000_0135, "{}", term.log);
    let said = "startup_test.exe: kernel32.dll, which its startup loads, did not load: 0xc0000135";
    assert!(term.log.contains(said), "{}", term.log);
}

#[test]
fn what_is_missing_is_said() {
    let (outcome, term) = run(MISSING, Some(DLL), 32);
    assert_eq!((outcome.status, outcome.instructions), (0xc000_0139, 0));
    for name in ["GalaNoSuchFunctionOne", "GalaNoSuchFunctionTwo"] {
        assert!(term.log.contains(&format!("gap: no kernel32.dll!{name}")), "{}", term.log);
    }
    let (outcome, term) = run(TWO_DLLS, Some(DLL), 32);
    assert_eq!((outcome.status, outcome.instructions), (0xc000_0135, 0));
    assert!(term.log.contains("gap: no d2d1.dll"), "{}", term.log);
    let (outcome, _) = run(WRITES, None, 32);
    assert_eq!((outcome.status, outcome.instructions), (0xc000_0135, 0));
}

#[test]
fn little_memory() {
    for pages in 1..12 {
        let (outcome, _) = run(WRITES, Some(DLL), pages);
        assert!(outcome.pages <= pages);
    }
}

/// Bytes changed at random in the headers, the tables and anywhere, of the
/// program or of the DLL. `SEEDS=<from>..<to>` runs a longer campaign.
#[test]
fn damaged_files() {
    let seeds = std::env::var("SEEDS").ok().and_then(|s| {
        let (from, to) = s.split_once("..")?;
        Some(from.parse().ok()?..to.parse().ok()?)
    });
    let mut started = 0;
    for seed in seeds.unwrap_or(0..3000) {
        let mut rng = Rng::new(seed);
        let (mut exe, mut dll) = (WRITES.to_vec(), DLL.to_vec());
        // The program's .rdata (its imports) and the DLL's exports.
        let (file, tables) = if rng.below(2) == 0 {
            (&mut exe, table(WRITES, 1))
        } else {
            (&mut dll, table(DLL, 0))
        };
        for _ in 0..=rng.below(4) {
            let at = match rng.below(4) {
                0 => rng.below(0x400) as usize,
                1 => rng.below(file.len() as u64) as usize,
                _ => tables + rng.below(0x100) as usize,
            };
            let last = file.len() - 1;
            file[at.min(last)] = match rng.below(3) {
                0 => 0xff,
                1 => 0,
                _ => rng.next() as u8,
            };
        }
        let (outcome, _) = run(&exe, Some(&dll), 32);
        started += u32::from(outcome.instructions > 0);
    }
    assert!(started > 100 || std::env::var_os("SEEDS").is_some(), "only {started} started");
}

/// Where data directory `n` is in the file.
fn table(file: &[u8], n: usize) -> usize {
    let word = |at: usize| u32::from_le_bytes(file[at..at + 4].try_into().unwrap()) as usize;
    let pe = word(0x3c);
    let rva = word(pe + 24 + 112 + 8 * n);
    let sections = pe + 24 + (word(pe + 20) & 0xffff);
    let count = word(pe + 6) & 0xffff;
    let mut all = (0..count).map(|i| sections + 40 * i);
    let s = all.find(|&s| (word(s + 12)..word(s + 12) + word(s + 16)).contains(&rva)).unwrap();
    rva - word(s + 12) + word(s + 20)
}
