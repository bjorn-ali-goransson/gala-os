//! What the hostile tests share: random numbers, a program built in memory
//! and a board that notices a kernel which does not come back.
#![allow(clippy::disallowed_methods, clippy::disallowed_macros, dead_code)]

use gala_micro::jit::Code;
use gala_micro::kernel::{KERNEL32, Kernel, Outcome, Platform};
use gala_micro::mem::{CodeCache, PAGE};
use std::any::Any;
use std::cell::RefCell;
use std::panic::{AssertUnwindSafe, catch_unwind, panic_any};
use std::sync::Once;

/// xorshift64*.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng((seed ^ 0x9e37_79b9_7f4a_7c15).wrapping_mul(0xbf58_476d_1ce4_e5b9) | 1)
    }
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 16) % n
    }
    pub fn one_in(&mut self, n: u64) -> bool {
        self.below(n) == 0
    }
    pub fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len() as u64) as usize]
    }
}

pub const BASE: u64 = 0x1_4000_0000;
pub const RX: u32 = 0x6000_0020;
pub const R: u32 = 0x4000_0040;
pub const RW: u32 = 0xc000_0040;

/// A PE32+ file at `BASE`: its sections one after the other from 0x1000
/// on (contents, pages in memory, flags), starting at the first.
pub fn pe(sections: &[(&[u8], u32, u32)]) -> Vec<u8> {
    let mut f = vec![0u8; 0x400];
    let mut put = |at: usize, b: &[u8]| f[at..at + b.len()].copy_from_slice(b);
    put(0, b"MZ");
    put(0x3c, &0x80u32.to_le_bytes());
    put(0x80, b"PE\0\0");
    put(0x84, &0x8664u16.to_le_bytes());
    put(0x86, &(sections.len() as u16).to_le_bytes());
    put(0x94, &0xf0u16.to_le_bytes()); // SizeOfOptionalHeader
    put(0x98, &0x20bu16.to_le_bytes());
    put(0x98 + 16, &0x1000u32.to_le_bytes()); // the entry
    put(0x98 + 24, &BASE.to_le_bytes());
    put(0x98 + 32, &0x1000u32.to_le_bytes());
    put(0x98 + 36, &0x200u32.to_le_bytes());
    put(0x98 + 60, &0x400u32.to_le_bytes()); // SizeOfHeaders
    put(0x98 + 72, &0x1_0000u64.to_le_bytes()); // SizeOfStackReserve
    put(0x98 + 108, &16u32.to_le_bytes());
    let mut rva = 0x1000u32;
    let mut raw = 0x400u32;
    for (i, (bytes, pages, flags)) in sections.iter().enumerate() {
        let at = 0x188 + 40 * i;
        let raw_size = (bytes.len() as u32).next_multiple_of(0x200);
        for (n, v) in [(8, pages * 0x1000), (12, rva), (16, raw_size), (20, raw), (36, *flags)] {
            put(at + n, &v.to_le_bytes());
        }
        rva += pages * 0x1000;
        raw += raw_size;
    }
    put(0x98 + 56, &rva.to_le_bytes()); // SizeOfImage
    for (bytes, ..) in sections {
        f.extend_from_slice(bytes);
        f.resize(f.len().next_multiple_of(0x200), 0);
    }
    f
}

pub const TABLE: u64 = BASE + 0x2000;
pub const DATA: u64 = BASE + 0x2_2000;
pub const DATA_PAGES: u64 = 6;
pub const SCRIPTS: usize = 4;
/// Bytes of the table a script has: 256 calls.
pub const SCRIPT: u64 = 0x8000;
pub const CONTEXTS: u64 = DATA + 0x1000;
pub const TEBS: u64 = DATA + 0x2800;
/// OBJECT_ATTRIBUTES with names, 0x80 bytes apart.
pub const NAMES: u64 = DATA + 0x2a00;
pub const ME: u64 = u64::MAX - 1;
pub const PROCESS: u64 = u64::MAX;

/// One system call: rax, its arguments, its stack (None: where the fifth
/// argument and on are) and where rax goes afterwards (0: nowhere).
#[derive(Clone, Debug)]
pub struct Call {
    pub script: usize,
    pub number: u64,
    pub args: [u64; 11],
    pub rsp: Option<u64>,
    pub store: u64,
}

pub fn call(number: u64, args: &[u64]) -> Call {
    let mut a = [0; 11];
    a[..args.len()].copy_from_slice(args);
    Call { script: 0, number, args: a, rsp: None, store: 0 }
}

/// Makes each script's calls in order, then ends its thread. Script n > 0
/// is a thread's whose CONTEXT is `CONTEXTS + 0x500 * (n - 1)`.
pub fn program(calls: &[Call]) -> Vec<u8> {
    let mut code = vec![0x48, 0xbe]; // mov rsi, the table
    code.extend(TABLE.to_le_bytes());
    code.extend([0x48, 0xbf]); // mov rdi, how many
    let of = |s: usize| calls.iter().filter(move |c| c.script == s);
    code.extend((of(0).count() as u64).to_le_bytes());
    code.extend([0xeb, 0x3c]); // to the loop's test
    let next = code.len();
    let body: &[&[u8]] = &[
        &[0x48, 0x8b, 0x06],                // mov rax, [rsi]
        &[0x4c, 0x8b, 0x56, 0x08],          // mov r10, [rsi+8]
        &[0x48, 0x8b, 0x56, 0x10],          // mov rdx, [rsi+16]
        &[0x4c, 0x8b, 0x46, 0x18],          // mov r8, [rsi+24]
        &[0x4c, 0x8b, 0x4e, 0x20],          // mov r9, [rsi+32]
        &[0x48, 0x8b, 0x66, 0x28],          // mov rsp, [rsi+40]
        &[0x0f, 0x05],                      // syscall
        &[0x48, 0x8b, 0x4e, 0x68],          // mov rcx, [rsi+104]
        &[0xe3, 0x03],                      // jrcxz over
        &[0x48, 0x89, 0x01],                // mov [rcx], rax
        &[0x48, 0x81, 0xc6, 0x80, 0, 0, 0], // over: add rsi, 128
        &[0x48, 0xff, 0xcf],                // dec rdi
    ];
    body.iter().for_each(|b| code.extend_from_slice(b));
    code[next - 1] = (code.len() - next) as u8;
    let test = code.len();
    code.extend([0x48, 0x85, 0xff, 0x75, 0]); // test rdi, rdi; jnz next
    let end = code.len();
    code[end - 1] = (next as i64 - end as i64) as u8;
    code.extend([0xb8, 0x53, 0, 0, 0, 0x49, 0xc7, 0xc2, 0xfe, 0xff, 0xff, 0xff]);
    code.extend([0x31, 0xd2, 0x0f, 0x05, 0x0f, 0x0b]); // NtTerminateThread(-2, 0); ud2

    let mut table = vec![0u8; SCRIPT as usize * SCRIPTS];
    let mut data = vec![0u8; 0x3000];
    let put = |b: &mut Vec<u8>, at: u64, v: u64| {
        b[at as usize..at as usize + 8].copy_from_slice(&v.to_le_bytes());
    };
    for s in 0..SCRIPTS {
        for (n, c) in of(s).enumerate() {
            let at = s as u64 * SCRIPT + 128 * n as u64;
            put(&mut table, at, c.number);
            for (i, &a) in c.args.iter().enumerate() {
                put(&mut table, at + if i < 4 { 8 } else { 16 } + 8 * i as u64, a);
            }
            // The fifth argument is at rsp + 0x28.
            put(&mut table, at + 40, c.rsp.unwrap_or(TABLE + at + 48 - 0x28));
            put(&mut table, at + 104, c.store);
        }
        if s > 0 {
            let at = CONTEXTS - DATA + 0x500 * (s as u64 - 1);
            put(&mut data, at + 0x30, 0x1f80_0010_000b); // ContextFlags, MxCsr
            put(&mut data, at + 0x38, 0x33);
            put(&mut data, at + 0x40, 0x202 << 32); // EFlags
            put(&mut data, at + 0x98, DATA + 0x5000);
            put(&mut data, at + 0xa8, TABLE + s as u64 * SCRIPT);
            put(&mut data, at + 0xb0, of(s).count() as u64);
            put(&mut data, at + 0xf8, BASE + 0x1000 + test as u64);
        }
        for (n, v) in [0, 0, DATA + 0x5000, DATA + 0x4000, DATA + 0x3000].iter().enumerate() {
            put(&mut data, TEBS - DATA + 0x40 * s as u64 + 8 * n as u64, *v);
        }
    }
    // OBJECT_ATTRIBUTES, its UNICODE_STRING and the text.
    for (n, name) in ["a", "A", "b", "a"].iter().enumerate() {
        let at = NAMES + 0x80 * n as u64;
        let text = format!("\\BaseNamedObjects\\{name}");
        put(&mut data, at - DATA, 0x30);
        put(&mut data, at - DATA + 0x10, at + 0x30);
        put(&mut data, at - DATA + 0x18, [0xc0, 0x80, 0x40, 0][n]);
        put(&mut data, at - DATA + 0x30, 2 * text.len() as u64);
        put(&mut data, at - DATA + 0x38, at + 0x40);
        for (i, c) in text.bytes().enumerate() {
            data[(at - DATA) as usize + 0x40 + 2 * i] = c;
        }
    }
    // What pointers to a size, a base, a time or handles find.
    for (n, v) in VALUES.iter().cycle().take(0x200).enumerate() {
        put(&mut data, 8 * n as u64, *v);
    }
    pe(&[
        (&code, 1, RX),
        (&table, (SCRIPT * SCRIPTS as u64 / 0x1000) as u32, R),
        (&data, DATA_PAGES as u32, RW),
    ])
}

/// `DATA`'s first page, over and over: 16 bases, 16 sizes, 16 times and 16
/// handles.
pub const VALUES: [u64; 64] = [
    0,
    0,
    0,
    0,
    0x5_0000,
    0x5_1000,
    0x5_2000,
    0x5_3000,
    0x6_0000,
    0x1_c000,
    0x30_0000,
    BASE,
    DATA + 0x3000,
    0x7ffe_0000,
    0x7ffd_0000,
    u64::MAX - 0xfff,
    // Sizes.
    0,
    0x1000,
    0x1000,
    0x2000,
    0x2000,
    0x3000,
    0x4000,
    0x1_0000,
    0x2_0000,
    1,
    0x1800,
    0x10_0000,
    1 << 32,
    (1 << 44) - 0x1000,
    0x7fff_fffe_ffff,
    u64::MAX,
    // Times.
    0,
    0,
    0,
    (-1i64) as u64,
    (-10i64) as u64,
    (-1000i64) as u64,
    (-10_000i64) as u64,
    (-1_000_000i64) as u64,
    EPOCH,
    EPOCH + 1000,
    EPOCH + 100_000,
    1,
    i64::MIN as u64,
    i64::MAX as u64,
    (-20_000i64) as u64,
    (-3i64) as u64,
    // Handles.
    8,
    12,
    16,
    20,
    24,
    28,
    8,
    12,
    ME,
    16,
    20,
    24,
    28,
    32,
    4,
    0,
];
/// When the board starts (2026-01-01).
pub const EPOCH: u64 = 134_116_992_000_000_000;

/// The end of a program that only sleeps, or waits for a key.
struct Asleep;

/// Time moves with the kernel's calls and jumps over idle time.
pub struct Host {
    pub now: u64,
    pub out: Vec<u8>,
    idles: u32,
    /// Bytes written since the kernel last asked for the time: it does for
    /// every turn.
    burst: usize,
    /// The program asked for a key; nobody types.
    awaited: bool,
}

impl Host {
    pub fn new() -> Self {
        Host { now: 0, out: Vec::new(), idles: 0, burst: 0, awaited: false }
    }
}

impl Platform for Host {
    fn now(&mut self) -> u64 {
        self.now += 10;
        self.burst = 0;
        self.now
    }
    fn write(&mut self, bytes: &[u8]) {
        self.burst += bytes.len();
        assert!(self.burst < 0x20_0000, "one call writes without end");
        if self.out.len() < 0x1_0000 {
            self.out.extend_from_slice(bytes);
        }
    }
    fn idle(&mut self, until: Option<u64>) {
        let Some(until) = until else {
            assert!(self.awaited, "idle with nothing to wait for");
            panic_any(Asleep);
        };
        self.idles += 1;
        if until > 1 << 60 || self.idles > 2000 {
            panic_any(Asleep);
        }
        self.now = until.max(self.now);
    }
    fn awaited(&mut self) {
        self.awaited = true;
    }
}

/// How a run ended: None, a program that only sleeps; Err, a panic.
pub fn run(exe: &[u8], pages: usize, limit: u64) -> Result<(Option<Outcome>, Vec<u8>), String> {
    run_with(exe, None, pages, limit)
}

pub fn testntdll() -> Vec<u8> {
    std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../user/bin/testntdll.dll")).unwrap()
}

/// `run`, next to an ntdll: without decoded instructions kept and with
/// them, which must be the same.
pub fn run_with(
    exe: &[u8],
    ntdll: Option<&[u8]>,
    pages: usize,
    limit: u64,
) -> Result<(Option<Outcome>, Vec<u8>), String> {
    let mut cache = Box::new(CodeCache::new());
    let kept = run_once(exe, ntdll, pages, limit, Some(&mut cache))?;
    let plain = run_once(exe, ntdll, pages, limit, None)?;
    // The last line ends in what differs: `, <n> decoded`.
    let said = |run: &(Option<Outcome>, Vec<u8>)| {
        let end = run.0.and_then(|_| run.1.iter().rposition(|b| *b == b','));
        run.1[..end.unwrap_or(run.1.len())].to_vec()
    };
    if plain.0 != kept.0 || said(&plain) != said(&kept) {
        let [a, b] = [&plain, &kept].map(|r| String::from_utf8_lossy(&r.1));
        return Err(format!("without a cache {:x?} {a}\nand with one {:x?} {b}", plain.0, kept.0));
    }
    Ok(kept)
}

fn run_once(
    exe: &[u8],
    ntdll: Option<&[u8]>,
    pages: usize,
    limit: u64,
    cache: Option<&mut CodeCache>,
) -> Result<(Option<Outcome>, Vec<u8>), String> {
    let mut pool = vec![[0u8; PAGE]; pages];
    let mut host = Host::new();
    let run = || {
        let mut kernel = Kernel::new(&mut pool, &mut host).limit(limit);
        if let Some(cache) = cache {
            kernel.code(Code::cached(cache));
        }
        if let Some(file) = ntdll {
            // Its startup loads kernel32 and ends a process without one.
            kernel.ntdll(file).dll(KERNEL32);
        }
        kernel.run("hostile.exe", exe)
    };
    let outcome = match quietly(run) {
        Ok(o) => Some(o),
        Err(e) if e.is::<Asleep>() => None,
        Err(e) => return Err(text(&*e)),
    };
    Ok((outcome, host.out))
}

thread_local! {
    /// While `quietly` runs: where it panicked.
    static PANIC: RefCell<Option<String>> = const { RefCell::new(None) };
}

/// `f`, its panic kept for `text` instead of printed.
pub fn quietly<T>(f: impl FnOnce() -> T) -> Result<T, Box<dyn Any + Send>> {
    static HOOK: Once = Once::new();
    HOOK.call_once(|| {
        let usual = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let quiet = PANIC.with_borrow_mut(|p| {
                let place = info.location().map(|l| format!("{}:{}", l.file(), l.line()));
                p.as_mut().map(|p| *p = place.unwrap_or_default()).is_some()
            });
            if !quiet {
                usual(info);
            }
        }));
    });
    PANIC.set(Some(String::new()));
    let r = catch_unwind(AssertUnwindSafe(f));
    let place = PANIC.take().unwrap_or_default();
    r.map_err(|e| {
        if e.is::<Asleep>() {
            return e;
        }
        let s = e.downcast_ref::<&str>().map(|s| (*s).to_owned());
        let s = s.or_else(|| e.downcast_ref::<String>().cloned()).unwrap_or_default();
        Box::new(format!("{s} at {place}"))
    })
}

pub fn text(e: &(dyn Any + Send)) -> String {
    e.downcast_ref::<String>().cloned().unwrap_or_default()
}

/// The shortest list still failing that leaving out operations finds.
pub fn shorten<T: Clone>(mut ops: Vec<T>, fails: impl Fn(&[T]) -> bool) -> Vec<T> {
    let mut n = ops.len().div_ceil(2).max(1);
    loop {
        let mut at = 0;
        let before = ops.len();
        while at < ops.len() {
            let mut fewer = ops.clone();
            fewer.drain(at..(at + n).min(ops.len()));
            if fails(&fewer) {
                ops = fewer;
            } else {
                at += n;
            }
        }
        if n == 1 && ops.len() == before {
            return ops;
        }
        n = (n / 2).max(1);
    }
}
