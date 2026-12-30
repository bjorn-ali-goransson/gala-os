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

fn binary(name: &str) -> Vec<u8> {
    std::fs::read(format!("{}/../user/bin/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn run_with(name: &str, pages: usize) -> (Outcome, String) {
    run(name, pages, None)
}

fn run(name: &str, pages: usize, ntdll: Option<&[u8]>) -> (Outcome, String) {
    let exe = binary(name);
    let mut pool = vec![[0u8; PAGE]; pages];
    let mut host = Host { now: 0, out: Vec::new() };
    let mut kernel = Kernel::new(&mut pool, &mut host);
    if let Some(file) = ntdll {
        kernel = kernel.ntdll(file);
    }
    let outcome = kernel.run(name, &exe);
    (outcome, String::from_utf8_lossy(&host.out).into_owned())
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
    cas16_test cpus_test smp_test wake_test shootdown_test clockcal_test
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
    let exe = program(code);
    let mut pool = vec![[0u8; PAGE]; pages];
    let mut host = Host { now: 0, out: Vec::new() };
    let mut kernel = Kernel::new(&mut pool, &mut host).limit(300_000);
    if let Some(file) = ntdll {
        kernel = kernel.ntdll(file);
    }
    let outcome = kernel.run("code.exe", &exe);
    (outcome, String::from_utf8_lossy(&host.out).into_owned())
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

/// Every service with arguments of all sorts: errors, never a panic (nor
/// an overflow, which debug builds check).
#[test]
fn hostile_calls_do_not_panic() {
    const NUMBERS: [u16; 32] = [
        0x43, 0x45, 0x7f4e, 0x0a, 0x20, 0xc3, 0xcf, 0x12c, 0x12f, 0x146, 0x15a, 0xf2, 0x18d, 0x1bc,
        0xd9, 0x13d, 0x15f, 0x19e, 0xbd, 0x7f00, 0x7f5c, 0x7f5d, 0x7f2b, 0x23, 0x04, 0x5b, 0x34,
        0x3c, 0x48, 0x0f, 0x52, 0x4e,
    ];
    let ntdll = binary("testntdll.dll");
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let mut random = |below: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed >> 20) as usize % below
    };
    // Addresses in the PEB's page, which programs may write: the calls'
    // results are the later ones' arguments.
    let values = [
        0,
        1,
        2,
        4,
        8,
        12,
        16,
        20,
        0x80,
        0x7fff_ffff,
        0xffff_ffff,
        1 << 47,
        (1 << 47) - 8,
        1 << 63,
        u64::MAX,
        u64::MAX - 1,
        u64::MAX - 7,
        u64::MAX - 0x100,
        0x7ffd_0c00,
        0x7ffd_0c08,
        0x7ffd_0ffc,
        0x7ffd_0b00,
        0x7ffe_0000,
        0x1_4000_0000,
        0x1_4000_1000,
    ];
    let mut reached = 0;
    for _ in 0..2000 {
        let mut code = Vec::new();
        for _ in 0..4 {
            for _ in 0..7 {
                code.extend([0x48, 0xb8]); // mov rax, value; push rax
                code.extend(values[random(values.len())].to_le_bytes());
                code.push(0x50);
            }
            // r10, rdx, r8, r9
            for op in [[0x49, 0xba], [0x48, 0xba], [0x49, 0xb8], [0x49, 0xb9]] {
                code.extend(op);
                code.extend(values[random(values.len())].to_le_bytes());
            }
            code.push(0xb8); // mov eax, number; syscall
            code.extend(u32::from(NUMBERS[random(NUMBERS.len())]).to_le_bytes());
            code.extend([0x0f, 0x05]);
        }
        code.extend([0x0f, 0x0b]); // ud2
        let (outcome, _) = run_code(&code, Some(&ntdll), 64);
        reached += u32::from(outcome.status == 0xc000_001d);
    }
    assert!(reached > 500, "{reached} got to their ends");
}

/// The board has some 520 KB, and most of it is for the program's pages.
#[test]
fn the_kernel_is_small() {
    let size = size_of::<Kernel<Host>>();
    println!("Kernel: {size} bytes");
    assert!(size <= 16 * 1024, "{size}");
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
    // The same for an ntdll, its headers and its export directory.
    let ntdll = binary("testntdll.dll");
    let exports = ntdll.windows(18).position(|w| w == b"LdrInitializeThunk").unwrap();
    for at in (0..1024).chain(exports.saturating_sub(64)..exports + 64) {
        let mut bad = ntdll.clone();
        bad[at] ^= 0xff;
        let mut host = Host { now: 0, out: Vec::new() };
        Kernel::new(&mut pool, &mut host).limit(50_000).ntdll(&bad).run("hello.exe", &exe);
    }
    for len in 0..exe.len() {
        let mut host = Host { now: 0, out: Vec::new() };
        Kernel::new(&mut pool, &mut host).limit(200_000).run("short.exe", &exe[..len]);
    }
}
