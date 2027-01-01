//! The checked-in Windows programs, byte for byte, on gala micro's kernel
//! with the board's memory. Their expected results are Windows' own.
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

use gala_micro::jit::Code;
#[path = "common/processor.rs"]
mod processor;

use gala_micro::jit::{Jit, Translator};
use gala_micro::kernel::{KERNEL32, Kernel, Outcome, Platform};
use gala_micro::mem::{CodeCache, PAGE};

/// A clock that moves with the interpreter's work, and jumps over idle
/// time: a run is the same every time. A turn (up to 2000 instructions,
/// which take the board some 10 ms) asks for the time a few times, so each
/// is 100 us: at 1 us, chain_test's wait beside a thread that spins ran so
/// many turns of it that these tests took 35 s, not 4.
struct Host {
    now: u64,
    out: Vec<u8>,
}

impl Platform for Host {
    fn now(&mut self) -> u64 {
        self.now += 1000;
        self.now
    }
    fn write(&mut self, bytes: &[u8]) {
        self.out.extend_from_slice(bytes);
    }
    fn idle(&mut self, until: Option<u64>) {
        self.now = until.expect("idle with nothing to wait for").max(self.now);
    }
}

fn binary(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/../user/bin/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn run_with(name: &str, pages: usize) -> (Outcome, String) {
    run(name, pages, None)
}

fn run(name: &str, pages: usize, ntdll: Option<&[u8]>) -> (Outcome, String) {
    both_ways(name, &binary(name), pages, ntdll, u64::MAX)
}

/// With decoded instructions kept and without: the same run; and as
/// generated code: the same results. (Its turns are longer by a part of a
/// block, and so the threads' order may be another.)
fn both_ways(
    name: &str,
    exe: &[u8],
    pages: usize,
    ntdll: Option<&[u8]>,
    limit: u64,
) -> (Outcome, String) {
    let mut pool = vec![[0u8; PAGE]; pages];
    // What xtask's scenario gives it.
    let args = if name == "args_test.exe" { "alpha \"beta gamma\"" } else { "" };
    let runs = [(false, false), (true, false), (true, true)].map(|(kept, translated)| {
        let mut cache = Box::new(CodeCache::new());
        let (mut jit, mut processor) = (Box::new(Jit::new()), processor::Simulated::default());
        let mut host = Host { now: 0, out: Vec::new() };
        let mut kernel = Kernel::new(&mut pool, &mut host).limit(limit);
        kernel.args(args);
        jit.cold = 0; // all of it, not what is worth it
        let translator = Translator { jit: &mut jit, processor: &mut processor };
        kernel.code(Code {
            cache: kept.then_some(&mut cache),
            translator: translated.then_some(translator),
        });
        if let Some(file) = ntdll {
            // Its startup loads kernel32 and ends a process without one.
            kernel.ntdll(file).dll(KERNEL32);
        }
        let outcome = kernel.run(name, exe);
        (outcome, String::from_utf8_lossy(&host.out).into_owned())
    });
    // The last line ends in what differs: `, <n> decoded`.
    let [plain, kept, _] = runs.each_ref().map(|(o, out)| {
        let out = out.trim_end().rsplit_once(", ").expect("a last line").0;
        (o.status, o.instructions, o.syscalls, o.pages, o.gaps, out)
    });
    assert!(plain == kept, "{plain:x?}\nand with the cache\n{kept:x?}");
    let [_, kept, translated] = runs;
    let said = |out: &str| -> Vec<String> {
        let own = out.lines().filter(|l| !l.contains("micro: ") || l.contains("micro: gap: "));
        // (What these two say hangs on when their threads had their turns.)
        let by_the_clock = matches!(name, "chain_test.exe" | "cas16_test.exe");
        own.map(|l| l.replace(|c: char| by_the_clock && c.is_ascii_digit(), "")).collect()
    };
    assert_eq!(
        (translated.0.status, translated.0.gaps, said(&translated.1)),
        (kept.0.status, kept.0.gaps, said(&kept.1)),
        "as generated code: {}",
        translated.1
    );
    kept
}

/// What the board has (`BOARD_PAGES`), and what each program needs of it.
fn passes(name: &str, ntdll: Option<&[u8]>) {
    let (outcome, out) = run(name, gala_micro::BOARD_PAGES, ntdll);
    println!("{out}");
    assert_eq!(outcome.status, 0, "{name}: {out}");
    let ok = format!("{}: ok", name.trim_end_matches(".exe"));
    assert!(name == "hello.exe" || out.contains(&ok), "{out}");
}

macro_rules! programs {
    ($($name:ident)*) => {
        $(#[test] fn $name() { passes(concat!(stringify!($name), ".exe"), None); })*
    };
}

programs! {
    hello abi_test vm_test thread_test wait_test kuser_test chain_test isa_test straddle_test
    cas16_test smc_test cpus_test smp_test wake_test shootdown_test clockcal_test
    sysinfo_test threadinfo_test threadchurn_test peb_test args_test object_test section_test
    file_test async_test filemap_test dir_test cow_test image_test xmodify_test
}

/// Programs that need an ntdll: gala's own (user/testntdll).
macro_rules! ntdll_programs {
    ($($name:ident)*) => { $(#[test] fn $name() {
        passes(concat!(stringify!($name), ".exe"), Some(&binary("testntdll.dll")));
    })* };
}

ntdll_programs! {
    startup_test sync_test exception_test seh_test context_test apc_test timer_test xm_test
    fpu_test cpu_entry_test
}

/// What needs no ntdll runs as well next to one.
#[test]
fn an_ntdll_changes_nothing_for_the_others() {
    let ntdll = binary("testntdll.dll");
    for name in ["hello", "thread_test", "vm_test", "wait_test", "wake_test", "smp_test"] {
        passes(&format!("{name}.exe"), Some(&ntdll));
    }
}

/// hello.exe with `code` at its entry point.
fn program(code: &[u8]) -> Vec<u8> {
    let mut exe = binary("hello.exe");
    let word = |at: usize| u32::from_le_bytes(exe[at..at + 4].try_into().unwrap()) as usize;
    let pe = word(0x3c);
    let (sections, entry) = (pe + 24 + (word(pe + 20) & 0xffff), word(pe + 40));
    let (size, rva, raw) = (word(sections + 16), word(sections + 12), word(sections + 20));
    let at = entry - rva + raw;
    assert!(at + code.len() <= raw + size, "{} bytes of code", raw + size - at);
    exe[at..at + code.len()].copy_from_slice(code);
    // A stack of 64 KB, less than the memory there is.
    exe[pe + 24 + 72..pe + 24 + 80].copy_from_slice(&0x1_0000u64.to_le_bytes());
    exe
}

fn run_code(code: &[u8], ntdll: Option<&[u8]>, pages: usize) -> (Outcome, String) {
    both_ways("code.exe", &program(code), pages, ntdll, 300_000)
}

/// A stack that runs out is STATUS_STACK_OVERFLOW, given to the ntdll on
/// the stack's last page. Unhandled, that page is too small for
/// testntdll's search (as in gala's own kernel without
/// SetThreadStackGuarantee): the second fault, in the ntdll, is the end.
#[test]
fn a_stack_overflow_says_so() {
    let forever = [0x50, 0xeb, 0xfd]; // push rax; jmp to it
    let ntdll = binary("testntdll.dll");
    for (file, status) in [(None, 0xc000_00fd), (Some(&ntdll[..]), 0xc000_0005)] {
        let (outcome, out) = run_code(&forever, file, 64);
        assert_eq!(outcome.status, status, "{out}");
        assert!(out.contains("stack overflow at"), "{out}");
    }
}

/// An exception with rsp anywhere ends the program, not the kernel.
#[test]
fn no_stack_for_an_exception() {
    let ntdll = binary("testntdll.dll");
    for rsp in [0, 8, 0x5c0, 0x7ffd_0100, 0x1_4000_0100, 1 << 47, 1 << 63, u64::MAX] {
        let code = [&[0x48, 0xbc][..], &rsp.to_le_bytes(), &[0x0f, 0x0b]].concat();
        let (outcome, out) = run_code(&code, Some(&ntdll), 64);
        assert!(outcome.status >= 0xc000_0000, "{rsp:#x}: {:#x} {out}", outcome.status);
    }
}

/// The board has some 520 KB, and most of it is for the program's pages.
#[test]
fn the_kernel_is_small() {
    let size = size_of::<Kernel<Host>>();
    println!("Kernel: {size} bytes");
    assert!(size <= 18 * 1024, "{size}");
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
    // Who had it: all eight pages.
    let held = out.lines().filter_map(|l| l.split_once(" pages: ")?.0.rsplit(' ').next());
    assert_eq!(held.filter_map(|n| n.parse::<usize>().ok()).sum::<usize>(), 8, "{out}");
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
    // The same for an ntdll, its headers and its export directory.
    let ntdll = binary("testntdll.dll");
    let exports = ntdll.windows(18).position(|w| w == b"LdrInitializeThunk").unwrap();
    for at in (0..1024).chain(exports.saturating_sub(64)..exports + 64) {
        let mut bad = ntdll.clone();
        bad[at] ^= 0xff;
        let mut host = Host { now: 0, out: Vec::new() };
        let mut kernel = Kernel::new(&mut pool, &mut host).limit(50_000);
        kernel.ntdll(&bad).dll(KERNEL32).run("hello.exe", &exe);
    }
    for len in 0..exe.len() {
        let mut host = Host { now: 0, out: Vec::new() };
        Kernel::new(&mut pool, &mut host).limit(200_000).run("short.exe", &exe[..len]);
    }
}
