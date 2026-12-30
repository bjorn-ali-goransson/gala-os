//! What the hostile tests share: random numbers, a program built in memory
//! and a board that notices a kernel which does not come back.
#![allow(clippy::disallowed_methods, clippy::disallowed_macros, dead_code)]

use gala_micro::kernel::{Kernel, Outcome, Platform};
use gala_micro::mem::PAGE;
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

/// The end of a program that only sleeps.
struct Asleep;

/// Time moves with the kernel's calls and jumps over idle time.
pub struct Host {
    pub now: u64,
    pub out: Vec<u8>,
    idles: u32,
    /// Bytes written since the kernel last asked for the time: it does for
    /// every turn.
    burst: usize,
}

impl Host {
    pub fn new() -> Self {
        Host { now: 0, out: Vec::new(), idles: 0, burst: 0 }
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
        let until = until.expect("idle with nothing to wait for");
        self.idles += 1;
        if until > 1 << 60 || self.idles > 2000 {
            panic_any(Asleep);
        }
        self.now = until.max(self.now);
    }
}

/// How a run ended: None, a program that only sleeps; Err, a panic.
pub fn run(exe: &[u8], pages: usize, limit: u64) -> Result<(Option<Outcome>, String), String> {
    let mut pool = vec![[0u8; PAGE]; pages];
    let mut host = Host::new();
    let run = || Kernel::new(&mut pool, &mut host).limit(limit).run("hostile.exe", exe);
    let outcome = match quietly(run) {
        Ok(o) => Some(o),
        Err(e) if e.is::<Asleep>() => None,
        Err(e) => return Err(text(&*e)),
    };
    Ok((outcome, String::from_utf8_lossy(&host.out).into_owned()))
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
