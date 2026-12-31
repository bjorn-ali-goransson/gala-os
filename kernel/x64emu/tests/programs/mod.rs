//! Random programs, and a memory for them: what `run_local`'s test and
//! x64thumb's (kernel/x64thumb/tests/diff.rs) have in common.

#![allow(dead_code)]

use x64emu::cpu::{RCX, RSP};
use x64emu::decode::decode;
use x64emu::fast::CODE;
use x64emu::{Bus, Cache, Cpu, Decoded, Local, MemFault};

pub const PAGE: usize = 4096;
pub const R: u8 = 1;
pub const W: u8 = 2;
pub const X: u8 = 4;

/// Two stretches of pages in different 4 GiB, so that calls cross them.
pub const LOW: u64 = 0x1_4000_0000;
pub const HIGH: u64 = 0x7ff8_1000_0000;
/// Each stretch: two pages of code, two of code that can be written, data,
/// data that cannot be written, data, and then nothing.
pub const PAGES: [u8; 7] = [R | X, R | X, R | W | X, R | W | X, R | W, R, R | W];
pub const DATA: u64 = LOW + 4 * PAGE as u64;

pub struct Mem<const N: usize> {
    pub bytes: Vec<u8>,
    pub rights: Vec<u8>,
    pub cache: Cache<N>,
    /// Fetches, one per instruction that `exec` runs.
    pub fetches: u64,
    /// One in so many times nothing is at hand (0: never).
    pub absent: u64,
    pub rng: u64,
}

impl<const N: usize> Mem<N> {
    pub fn new() -> Self {
        Mem {
            bytes: vec![0; 2 * PAGES.len() * PAGE],
            rights: PAGES.repeat(2),
            cache: Cache::new(),
            fetches: 0,
            absent: 0,
            rng: 1,
        }
    }

    /// Where `addr` is in `bytes`.
    pub fn place(&self, addr: u64) -> Option<usize> {
        let size = (PAGES.len() * PAGE) as u64;
        match addr {
            _ if addr.wrapping_sub(LOW) < size => Some((addr - LOW) as usize),
            _ if addr.wrapping_sub(HIGH) < size => Some((addr - HIGH + size) as usize),
            _ => None,
        }
    }

    pub fn check(&self, addr: u64, right: u8) -> Result<usize, MemFault> {
        let place = self.place(addr);
        place.filter(|p| self.rights[p / PAGE] & right != 0).ok_or(MemFault {
            addr,
            present: place.is_some(),
            write: right == W,
            fetch: right == X,
        })
    }

    /// The first address of [addr, addr + len) that refuses is the fault's.
    pub fn check_all(&self, addr: u64, len: usize, right: u8) -> Result<(), MemFault> {
        self.check(addr, right)?;
        let to_next = PAGE - addr as usize % PAGE;
        for at in (to_next..len).step_by(PAGE) {
            self.check(addr.wrapping_add(at as u64), right)?;
        }
        Ok(())
    }

    pub fn put(&mut self, addr: u64, data: &[u8]) {
        for (i, b) in data.iter().enumerate() {
            let at = addr.wrapping_add(i as u64);
            let place = self.place(at).unwrap();
            self.bytes[place] = *b;
            if self.rights[place / PAGE] & X != 0 {
                self.cache.written(at, 1);
            }
        }
    }

    /// The bytes in a row at `addr`, now and then none of them.
    pub fn row(&mut self, addr: u64, len: usize, right: u8) -> Option<usize> {
        self.rng = self.rng.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
        if self.absent != 0 && (self.rng >> 33).is_multiple_of(self.absent) {
            return None;
        }
        (addr as usize % PAGE + len <= PAGE).then(|| self.check(addr, right).ok())?
    }
}

impl<const N: usize> Bus for Mem<N> {
    fn load(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), MemFault> {
        self.check_all(addr, buf.len(), R)?;
        for (i, b) in buf.iter_mut().enumerate() {
            *b = self.bytes[self.place(addr.wrapping_add(i as u64)).unwrap()];
        }
        Ok(())
    }
    fn store(&mut self, addr: u64, data: &[u8]) -> Result<(), MemFault> {
        self.check_all(addr, data.len(), W)?;
        self.put(addr, data);
        Ok(())
    }
    fn fetch(&mut self, addr: u64, buf: &mut [u8]) -> (usize, Option<MemFault>) {
        self.fetches += 1;
        for (i, b) in buf.iter_mut().enumerate() {
            match self.check(addr.wrapping_add(i as u64), X) {
                Ok(place) => *b = self.bytes[place],
                Err(f) => return (i, Some(f)),
            }
        }
        (buf.len(), None)
    }
    fn cmpxchg(&mut self, addr: u64, size: u8, old: u128, new: u128) -> Result<u128, MemFault> {
        let mut b = [0u8; 16];
        let b = &mut b[..size.into()];
        self.check_all(addr, b.len(), W)?;
        self.load(addr, b)?;
        let mut found = [0u8; 16];
        found[..b.len()].copy_from_slice(b);
        let found = u128::from_le_bytes(found);
        if found == old {
            self.put(addr, &new.to_le_bytes()[..size.into()]);
        }
        Ok(found)
    }
    fn rdtsc(&mut self) -> u64 {
        77
    }
}

/// `Mem` with the short ways, REP's included.
pub struct Short<const N: usize>(pub Mem<N>);

impl<const N: usize> Bus for Short<N> {
    fn load(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), MemFault> {
        self.0.load(addr, buf)
    }
    fn store(&mut self, addr: u64, data: &[u8]) -> Result<(), MemFault> {
        self.0.store(addr, data)
    }
    fn fetch(&mut self, addr: u64, buf: &mut [u8]) -> (usize, Option<MemFault>) {
        self.0.fetch(addr, buf)
    }
    fn cmpxchg(&mut self, addr: u64, size: u8, old: u128, new: u128) -> Result<u128, MemFault> {
        self.0.cmpxchg(addr, size, old, new)
    }
    fn rdtsc(&mut self) -> u64 {
        self.0.rdtsc()
    }
    fn copy(&mut self, to: u64, from: u64, len: usize, unit: usize) -> usize {
        let mut n = len.min(PAGE - to as usize % PAGE).min(PAGE - from as usize % PAGE);
        if to > from {
            n = n.min((to - from).min(PAGE as u64) as usize);
        }
        n = n / unit * unit;
        if n == 0 || self.0.row(to, 1, W).is_none() || self.0.row(from, 1, R).is_none() {
            return 0;
        }
        let from = self.0.place(from).unwrap();
        let data = self.0.bytes[from..from + n].to_vec();
        self.0.put(to, &data);
        n
    }
    fn fill(&mut self, to: u64, unit: &[u8], len: usize) -> usize {
        let n = len.min(PAGE - to as usize % PAGE) / unit.len() * unit.len();
        if n == 0 || self.0.row(to, 1, W).is_none() {
            return 0;
        }
        self.0.put(to, &unit.repeat(n / unit.len()));
        n
    }
}

impl<const N: usize> Local for Short<N> {
    fn at<const K: usize>(&mut self, addr: u64) -> Option<&[u8; K]> {
        let at = self.0.row(addr, K, R)?;
        self.0.bytes[at..].first_chunk()
    }
    fn at_mut<const K: usize>(&mut self, addr: u64) -> Option<&mut [u8; K]> {
        let at = self.0.row(addr, K, W)?;
        if self.0.rights[at / PAGE] & X != 0 {
            return None;
        }
        self.0.bytes[at..].first_chunk_mut()
    }
    fn code(&mut self, rip: u64) -> Option<&[u8; CODE]> {
        let at = self.0.row(rip, CODE, X)?;
        self.0.bytes[at..].first_chunk()
    }
    fn cached(&self, rip: u64) -> Option<&Decoded> {
        self.0.cache.get(rip)
    }
    fn keep(&mut self, _rip: u64, decoded: Decoded) {
        self.0.cache.put(decoded);
    }
}

pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 20) % n
    }
    pub fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len() as u64) as usize]
    }
}

/// An address in the pages, near an end of one more often than not.
pub fn address(rng: &mut Rng) -> u64 {
    let base = rng.pick(&[LOW, LOW, LOW, HIGH]);
    let page = rng.pick(&[2, 3, 4, 4, 4, 4, 5, 6, 6, 7]) * PAGE as u64;
    let offset = match rng.below(4) {
        0 => rng.below(32),
        1 => PAGE as u64 - rng.below(32),
        _ => rng.below(PAGE as u64) & !15,
    };
    base + page + offset
}

pub fn value(rng: &mut Rng) -> u64 {
    match rng.below(8) {
        0..=2 => address(rng),
        3 => rng.below(70),
        4 => rng.pick(&[0, 1, u64::MAX, 1 << 63, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff, 0xff]),
        5 => rng.next() as u32 as i32 as u64,
        _ => rng.next(),
    }
}

/// Mostly the instructions compilers use, with every operand they take;
/// sometimes others, prefixes, or no instruction at all.
pub fn instruction(rng: &mut Rng, out: &mut Vec<u8>) {
    if rng.below(40) == 0 {
        out.extend((0..1 + rng.below(6)).map(|_| rng.next() as u8));
        return;
    }
    let sse = rng.below(8) == 0;
    if rng.below(12) == 0 {
        out.push(0x66);
    } else if sse {
        out.extend(rng.pick(&[&[][..], &[0x66], &[0xf3], &[0xf2]]));
    }
    match rng.below(150) {
        0 => out.push(0xf0),
        1 => out.push(0x65),
        2 => out.push(0x67),
        3 => out.push(0xf3),
        4 => out.push(0x64),
        _ => {}
    }
    match rng.below(4) {
        0 => {}
        1 => out.push(0x40 | rng.below(16) as u8),
        _ => out.push(0x48 | rng.below(8) as u8),
    }
    let start = out.len();
    if sse {
        out.push(0x0f);
        out.push(rng.pick(&[
            0x10, 0x11, 0x28, 0x29, 0x6e, 0x6f, 0x7e, 0x7f, 0x54, 0x55, 0x56, 0x57, 0xef, 0xeb,
            0xdb, 0xdf, 0xd6, 0x70, 0x58, 0x2a, 0x2e, 0x58, 0x59, 0x5c, 0x5d, 0x5e, 0x5f, 0x2c,
            0x2f, 0x10, 0x12, 0x14, 0x15, 0x16, 0x51, 0x62, 0x6a, 0x6c, 0x6d, 0xc6, 0x13, 0x17,
            0x5a, 0x5b, 0xe6, 0xfe, 0xfa, 0xd4, 0xfb, 0x66, 0x76, 0xf4, 0x72, 0x73,
        ]));
    } else if rng.below(4) == 0 {
        out.push(0x0f);
        let cc = rng.below(16) as u8;
        out.push(rng.pick(&[
            0x40 | cc,
            0x40 | cc,
            0x80 | cc,
            0x90 | cc,
            0x90 | cc,
            0xb6,
            0xb7,
            0xbe,
            0xbf,
            0xaf,
            0xaf,
            0xa3,
            0xba,
            0xb0,
            0xb1,
            0xc0,
            0xc1,
            0xc7,
            0xc8 | cc & 7,
            0x1f,
            0xa4,
            0xac,
            0xbc,
            0xbd,
            0xab,
        ]));
    } else {
        let r = rng.below(8) as u8;
        let cc = rng.below(16) as u8;
        let alu = (rng.below(8) << 3 | rng.below(6)) as u8;
        let string = rng.pick(&[0xa4, 0xa5, 0xa6, 0xaa, 0xab, 0xae]);
        out.push(rng.pick(&[
            alu,
            alu,
            alu,
            0x50 | r,
            0x58 | r,
            0x63,
            0x68,
            0x69,
            0x6a,
            0x6b,
            0x70 | cc,
            0x70 | cc,
            0x80,
            0x81,
            0x83,
            0x83,
            0x84,
            0x85,
            0x86,
            0x87,
            0x88,
            0x89,
            0x8a,
            0x8b,
            0x89,
            0x8b,
            0x8d,
            0x8f,
            0x90 | r,
            0x98,
            0x99,
            0xa8,
            0xa9,
            string,
            0xb0 | r,
            0xb8 | r,
            0xc0,
            0xc1,
            0xc3,
            0xc6,
            0xc7,
            0xc9,
            0xd1,
            0xd3,
            0xe8,
            0xe9,
            0xeb,
            0xf6,
            0xf7,
            0xf7,
            0xfe,
            0xff,
            0xff,
            0x9c,
            0x9d,
        ]));
    }
    if matches!(out[start], 0xa4..=0xaf) && rng.below(2) == 0 {
        out.insert(start, rng.pick(&[0xf3, 0xf2]));
        return;
    }
    let (mut modrm, mut sib) = (rng.next() as u8, rng.next() as u8);
    // Often a register or a base with a small displacement.
    match rng.below(4) {
        0 => modrm |= 0xc0,
        1 => modrm = modrm & 0x3f | 0x40,
        _ => {}
    }
    // What a function has on its stack.
    let local = rng.below(5) == 0;
    if local {
        modrm = modrm & 0x38 | rng.pick(&[0x44, 0x84]);
    }
    if local {
        sib = 0x24;
    } else if rng.below(2) == 0 {
        sib = sib & 7 | 0x20; // no index
    }
    let long = rng.below(4) == 0;
    out.push(modrm);
    if modrm & 7 == 4 && modrm < 0xc0 {
        out.push(sib);
    }
    let mut small = || {
        let v = rng.below(48) as i32 - 24;
        if long { rng.next() as i32 } else { v }
    };
    // More bytes than it takes: what is left over are instructions too.
    let (mut a, b) = (small(), small());
    if local {
        a = rng.below(32) as i32 * rng.pick(&[4, 8, 16]);
    }
    match modrm >> 6 {
        1 => out.push(a as u8),
        0 | 2 if modrm >> 6 == 2 || modrm & 7 == 5 => out.extend(a.to_le_bytes()),
        _ => {}
    }
    if let Ok(i) = decode(&[&out[..], &[0; 16]].concat())
        && usize::from(i.len) > out.len()
    {
        let missing = usize::from(i.len) - out.len();
        out.extend(&b.to_le_bytes().repeat(4)[..missing.min(16)]);
    }
}

pub fn same(a: &Cpu, b: &Cpu, what: &str) {
    assert_eq!(a.gpr, b.gpr, "registers: {what}");
    assert_eq!(a.rip, b.rip, "rip: {what}");
    assert_eq!(a.rflags(), b.rflags(), "flags: {what}");
    assert_eq!((a.cs, a.mxcsr), (b.cs, b.mxcsr), "{what}");
    assert_eq!(a.xmm, b.xmm, "xmm: {what}");
    assert_eq!((a.x87.fsw, a.x87.regs), (b.x87.fsw, b.x87.regs), "x87: {what}");
    assert_eq!((a.branch_at, a.branches), (b.branch_at, b.branches), "branches: {what}");
    let counts = |c: &Cpu| {
        let s = &c.stats;
        (s.retired, s.syscalls, s.exceptions, s.unimplemented)
    };
    assert_eq!(counts(a), counts(b), "counts: {what}");
}

/// Random bytes, and programs in the pages that can be executed.
pub fn program<const N: usize>(rng: &mut Rng, a: &mut Mem<N>) {
    for b in &mut a.bytes {
        *b = rng.next() as u8;
    }
    for base in [LOW, HIGH] {
        for page in 0..2u64 {
            // Across the end of a page now and then.
            let mut code = Vec::new();
            while code.len() < 400 {
                instruction(rng, &mut code);
            }
            a.put(base + page * 2 * PAGE as u64 + PAGE as u64 - 200, &code);
        }
    }
}

/// Random registers (or half of them), somewhere in a program.
pub fn start(rng: &mut Rng, cpu: &mut Cpu, all: bool) {
    for r in 0..16 {
        if all || rng.below(2) == 0 {
            cpu.gpr[r] = value(rng);
        }
    }
    cpu.gpr[RSP] = address(rng) & !7;
    if rng.below(4) != 0 {
        cpu.gpr[RCX] = rng.below(100);
    }
    cpu.gs_base = address(rng);
    let base = rng.pick(&[LOW, HIGH]) + rng.below(2) * 2 * PAGE as u64;
    cpu.rip = base + PAGE as u64 - 200 + rng.below(300);
    let writable = 0xcd5;
    cpu.set_rflags(rng.next() & writable | if rng.below(50) == 0 { 0x100 } else { 0 });
    for x in &mut cpu.xmm {
        *x = u128::from(rng.next()) << 64 | u128::from(rng.next());
        if rng.below(2) == 0 {
            // A number near others.
            let small = (rng.below(2001) as f32 - 1000.0) / 8.0;
            *x = *x & !u128::from(u32::MAX) | u128::from(small.to_bits());
        } else if rng.below(3) != 0 {
            let small = (rng.below(2001) as f64 - 1000.0) / [8.0, 7.0][rng.below(2) as usize];
            *x = *x & !u128::from(u64::MAX) | u128::from(small.to_bits());
        }
    }
}
