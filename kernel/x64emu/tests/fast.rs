//! `run_local`, the short way through the common instructions, against
//! `run`: the same registers, flags, memory, faults and counts, whatever
//! the instructions, the size of the cache and what the platform has at
//! hand; and code that changes under it.

#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

use x64emu::cpu::{PF, RAX, RBX, RCX, RDI, RSI, RSP};
use x64emu::decode::decode;
use x64emu::fast::CODE;
use x64emu::{Bus, Cache, Cpu, Decoded, Exit, Local, MemFault, run, run_local};

const PAGE: usize = 4096;
const R: u8 = 1;
const W: u8 = 2;
const X: u8 = 4;

/// Two stretches of pages in different 4 GiB, so that calls cross them.
const LOW: u64 = 0x1_4000_0000;
const HIGH: u64 = 0x7ff8_0000_0000;
/// Each stretch: two pages of code, two of code that can be written, data,
/// data that cannot be written, data, and then nothing.
const PAGES: [u8; 7] = [R | X, R | X, R | W | X, R | W | X, R | W, R, R | W];
const DATA: u64 = LOW + 4 * PAGE as u64;

struct Mem<const N: usize> {
    bytes: Vec<u8>,
    rights: Vec<u8>,
    cache: Cache<N>,
    /// Fetches, one per instruction that `exec` runs.
    fetches: u64,
    /// One in so many times nothing is at hand (0: never).
    absent: u64,
    rng: u64,
}

impl<const N: usize> Mem<N> {
    fn new() -> Self {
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
    fn place(&self, addr: u64) -> Option<usize> {
        let size = (PAGES.len() * PAGE) as u64;
        match addr {
            _ if addr.wrapping_sub(LOW) < size => Some((addr - LOW) as usize),
            _ if addr.wrapping_sub(HIGH) < size => Some((addr - HIGH + size) as usize),
            _ => None,
        }
    }

    fn check(&self, addr: u64, right: u8) -> Result<usize, MemFault> {
        let place = self.place(addr);
        place.filter(|p| self.rights[p / PAGE] & right != 0).ok_or(MemFault {
            addr,
            present: place.is_some(),
            write: right == W,
            fetch: right == X,
        })
    }

    /// The first address of [addr, addr + len) that refuses is the fault's.
    fn check_all(&self, addr: u64, len: usize, right: u8) -> Result<(), MemFault> {
        self.check(addr, right)?;
        let to_next = PAGE - addr as usize % PAGE;
        for at in (to_next..len).step_by(PAGE) {
            self.check(addr.wrapping_add(at as u64), right)?;
        }
        Ok(())
    }

    fn put(&mut self, addr: u64, data: &[u8]) {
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
    fn row(&mut self, addr: u64, len: usize, right: u8) -> Option<usize> {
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
struct Short<const N: usize>(Mem<N>);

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

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 20) % n
    }
    fn pick<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.below(from.len() as u64) as usize]
    }
}

/// An address in the pages, near an end of one more often than not.
fn address(rng: &mut Rng) -> u64 {
    let base = rng.pick(&[LOW, LOW, LOW, HIGH]);
    let page = rng.pick(&[2, 3, 4, 4, 4, 4, 5, 6, 6, 7]) * PAGE as u64;
    let offset = match rng.below(4) {
        0 => rng.below(32),
        1 => PAGE as u64 - rng.below(32),
        _ => rng.below(PAGE as u64) & !15,
    };
    base + page + offset
}

fn value(rng: &mut Rng) -> u64 {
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
fn instruction(rng: &mut Rng, out: &mut Vec<u8>) {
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
            0xdb, 0xdf, 0xd6, 0x70, 0x58, 0x2a, 0x2e,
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
    if rng.below(2) == 0 {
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
    let (a, b) = (small(), small());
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

fn same(a: &Cpu, b: &Cpu, what: &str) {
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

/// Random programs, each run in random slices both ways.
fn random_programs<const N: usize>(seed: u64, programs: u64, absent: u64) {
    let mut rng = Rng(seed);
    let (mut all, mut slow) = (0, 0);
    for program in 0..programs {
        let mut a = Mem::<0>::new();
        for b in &mut a.bytes {
            *b = rng.next() as u8;
        }
        for base in [LOW, HIGH] {
            for page in 0..2u64 {
                // Across the end of a page now and then.
                let mut code = Vec::new();
                while code.len() < 400 {
                    instruction(&mut rng, &mut code);
                }
                a.put(base + page * 2 * PAGE as u64 + PAGE as u64 - 200, &code);
            }
        }
        let mut b = Short(Mem::<N>::new());
        b.0.bytes.copy_from_slice(&a.bytes);
        (b.0.absent, b.0.rng) = (absent, rng.next());
        let mut cpu = Cpu::default();
        let mut other = cpu.clone();
        let mut lost = true;
        for turn in 0..60 {
            if lost {
                for r in 0..16 {
                    if turn == 0 || rng.below(2) == 0 {
                        cpu.gpr[r] = value(&mut rng);
                    }
                }
                cpu.gpr[RSP] = address(&mut rng) & !7;
                if rng.below(4) != 0 {
                    cpu.gpr[RCX] = rng.below(100);
                }
                cpu.gs_base = address(&mut rng);
                let base = rng.pick(&[LOW, HIGH]) + rng.below(2) * 2 * PAGE as u64;
                cpu.rip = base + PAGE as u64 - 200 + rng.below(300);
                let writable = 0xcd5;
                cpu.set_rflags(rng.next() & writable | if rng.below(50) == 0 { 0x100 } else { 0 });
                for x in &mut cpu.xmm {
                    *x = u128::from(rng.next()) << 64 | u128::from(rng.next());
                }
                other.clone_from(&cpu);
            }
            let from = cpu.rip;
            let budget = rng.pick(&[1, 2, 7, 40, 300]);
            let end = run(&mut cpu, &mut a, budget);
            let what = format!("program {program} turn {turn} from {from:#x}, {end:x?}");
            assert_eq!(end, run_local(&mut other, &mut b, budget), "{what}");
            same(&cpu, &other, &what);
            assert!(a.bytes == b.0.bytes, "memory: {what}");
            lost = end != Exit::Budget || cpu.cs != x64emu::cpu::CS64;
            (cpu.cs, other.cs) = (x64emu::cpu::CS64, x64emu::cpu::CS64);
        }
        all += cpu.stats.retired;
        slow += b.0.fetches;
    }
    println!("{all} instructions, {slow} of them (or more) by `exec`");
    assert!(all > programs * 100, "too few instructions ran: {all}");
}

/// `FAST_RUNS=<n>`: random programs for each cache.
fn runs() -> u64 {
    std::env::var("FAST_RUNS").ok().and_then(|n| n.parse().ok()).unwrap_or(1500)
}

#[test]
fn random_programs_are_the_same_without_a_cache() {
    random_programs::<0>(1, runs(), 0);
}

#[test]
fn random_programs_are_the_same_with_a_small_cache() {
    random_programs::<16>(2, runs(), 9);
}

#[test]
fn random_programs_are_the_same_with_a_large_cache() {
    random_programs::<1024>(3, runs(), 0);
}

/// Each form `fast` knows, so that none is lost to `exec` unnoticed: they
/// run with every page at hand, and nothing else fetches.
#[test]
fn the_common_forms_take_the_short_way() {
    let forms: &[&[u8]] = &[
        &[0x48, 0x01, 0xd8],                                  // add rax, rbx
        &[0x31, 0xc0],                                        // xor eax, eax
        &[0x48, 0x3b, 0x06],                                  // cmp rax, [rsi]
        &[0x48, 0x29, 0x44, 0x24, 0x08],                      // sub [rsp+8], rax
        &[0x83, 0x3e, 0x05],                                  // cmp dword [rsi], 5
        &[0x81, 0x06, 0x78, 0x56, 0x34, 0x12],                // add dword [rsi], 0x12345678
        &[0x80, 0x3e, 0x05],                                  // cmp byte [rsi], 5
        &[0x66, 0x83, 0x3e, 0x05],                            // cmp word [rsi], 5
        &[0x3c, 0x0a],                                        // cmp al, 10
        &[0x48, 0x81, 0xfb, 0, 1, 0, 0],                      // cmp rbx, 256
        &[0x48, 0x89, 0xd8],                                  // mov rax, rbx
        &[0x48, 0xb8, 1, 2, 3, 4, 5, 6, 7, 8],                // mov rax, imm64
        &[0x48, 0xc7, 0x44, 0x24, 0x08, 0xef, 0xbe, 0xad, 0], // mov qword [rsp+8], imm32
        &[0x66, 0x89, 0x06],                                  // mov [rsi], ax
        &[0x8a, 0x06],                                        // mov al, [rsi]
        &[0xc6, 0x06, 0x01],                                  // mov byte [rsi], 1
        &[0x0f, 0xb6, 0x06],                                  // movzx eax, byte [rsi]
        &[0x48, 0x0f, 0xbf, 0x06],                            // movsx rax, word [rsi]
        &[0x48, 0x63, 0xc3],                                  // movsxd rax, ebx
        &[0x48, 0x8d, 0x04, 0xf3],                            // lea rax, [rbx+rsi*8]
        &[0x48, 0x8d, 0x05, 0, 0, 0, 0],                      // lea rax, [rip]
        &[0x65, 0x48, 0x8b, 0x04, 0x25, 0x30, 0, 0, 0],       // mov rax, gs:[0x30]
        &[0x53],                                              // push rbx
        &[0x6a, 0x05],                                        // push 5
        &[0xff, 0x36],                                        // push [rsi]
        &[0x58],                                              // pop rax
        &[0x74, 0x00],                                        // je next
        &[0x0f, 0x85, 0, 0, 0, 0],                            // jne next
        &[0xeb, 0x00],                                        // jmp next
        &[0xe8, 0, 0, 0, 0],                                  // call next
        &[0x48, 0xff, 0xc3],                                  // inc rbx
        &[0xff, 0x0e],                                        // dec dword [rsi]
        &[0xf7, 0xd8],                                        // neg eax
        &[0x48, 0xf7, 0x16],                                  // not qword [rsi]
        &[0x48, 0x85, 0xc0],                                  // test rax, rax
        &[0x84, 0xc0],                                        // test al, al
        &[0xf6, 0x06, 0x01],                                  // test byte [rsi], 1
        &[0xf7, 0xc3, 0, 1, 0, 0],                            // test ebx, 256
        &[0x48, 0xc1, 0xe0, 0x04],                            // shl rax, 4
        &[0xd3, 0xe8],                                        // shr eax, cl
        &[0x48, 0xd1, 0xf8],                                  // sar rax, 1
        &[0xc1, 0xc0, 0x05],                                  // rol eax, 5
        &[0x48, 0x0f, 0xaf, 0xc3],                            // imul rax, rbx
        &[0x6b, 0xc3, 0x0a],                                  // imul eax, ebx, 10
        &[0x48, 0xf7, 0xe3],                                  // mul rbx
        &[0x31, 0xd2],                                        // xor edx, edx
        &[0x48, 0xf7, 0xf6],                                  // div rsi
        &[0x99],                                              // cdq
        &[0xf7, 0xfe],                                        // idiv esi
        &[0x48, 0x98],                                        // cdqe
        &[0x0f, 0x94, 0xc0],                                  // sete al
        &[0x0f, 0x95, 0x06],                                  // setne [rsi]
        &[0x48, 0x0f, 0x44, 0xc3],                            // cmove rax, rbx
        &[0x0f, 0x42, 0x06],                                  // cmovb eax, [rsi]
        &[0x0f, 0xa3, 0xd8],                                  // bt eax, ebx
        &[0x48, 0x0f, 0xba, 0xe0, 0x05],                      // bt rax, 5
        &[0x0f, 0xc8],                                        // bswap eax
        &[0x48, 0x93],                                        // xchg rax, rbx
        &[0x87, 0x06],                                        // xchg [rsi], eax
        &[0xf0, 0x48, 0x0f, 0xc1, 0x06],                      // lock xadd [rsi], rax
        &[0xf0, 0x0f, 0xb1, 0x1e],                            // lock cmpxchg [rsi], ebx
        &[0xf0, 0x48, 0x0f, 0xc7, 0x0e],                      // lock cmpxchg16b [rsi]
        &[0xf0, 0xff, 0x06],                                  // lock inc dword [rsi]
        &[0x90],                                              // nop
        &[0x66, 0x0f, 0x1f, 0x44, 0, 0],                      // nop word [rax+rax]
        &[0x0f, 0x10, 0x06],                                  // movups xmm0, [rsi]
        &[0x0f, 0x29, 0x06],                                  // movaps [rsi], xmm0
        &[0xf3, 0x0f, 0x6f, 0x0e],                            // movdqu xmm1, [rsi]
        &[0x66, 0x0f, 0xef, 0xc0],                            // pxor xmm0, xmm0
        &[0x0f, 0x57, 0xc0],                                  // xorps xmm0, xmm0
        &[0x66, 0x48, 0x0f, 0x7e, 0xc0],                      // movq rax, xmm0
        &[0x66, 0x48, 0x0f, 0x6e, 0xc3],                      // movq xmm0, rbx
        &[0xf2, 0x0f, 0x11, 0x06],                            // movsd [rsi], xmm0
        &[0xf3, 0x0f, 0x7e, 0x06],                            // movq xmm0, [rsi]
    ];
    let mut mem = Short(Mem::<1024>::new());
    let mut cpu = Cpu { rip: LOW, gs_base: DATA + 0x100, ..Cpu::default() };
    (cpu.gpr[RSP], cpu.gpr[RSI], cpu.gpr[RBX]) = (DATA + 0x800, DATA + 0x400, 9);
    let mut at = LOW;
    for form in forms {
        mem.0.put(at, form);
        at += form.len() as u64;
    }
    for _ in forms {
        let (rip, before) = (cpu.rip, mem.0.fetches);
        assert_eq!(run_local(&mut cpu, &mut mem, 1), Exit::Budget, "{rip:#x}");
        let form = &mem.0.bytes[(rip - LOW) as usize..][..(cpu.rip - rip) as usize];
        assert_eq!(mem.0.fetches, before, "{form:02x?} is `exec`'s");
    }
    assert_eq!(cpu.rip, at);
}

/// Runs `code` at `at` (a page of code that can be written) both ways to
/// its INT3: rax.
fn runs_the_same(at: u64, code: &[u8]) -> u64 {
    let mut a = Mem::<0>::new();
    let mut b = Short(Mem::<1024>::new());
    a.put(at, code);
    b.0.put(at, code);
    let mut cpu = Cpu { rip: at, ..Cpu::default() };
    cpu.gpr[RSP] = DATA + 0x800;
    let mut other = cpu.clone();
    let end = run(&mut cpu, &mut a, 10_000);
    assert_eq!(end, run_local(&mut other, &mut b, 10_000));
    assert!(matches!(end, Exit::Exception { vector: 3, .. }), "{end:x?}");
    same(&cpu, &other, "code that changes itself");
    assert!(a.bytes == b.0.bytes);
    other.gpr[RAX]
}

const WRITABLE: u64 = LOW + 2 * PAGE as u64;

/// A loop that adds an immediate and counts that immediate up each time:
/// it has run, and was kept, before each change.
fn counting_loop() -> Vec<u8> {
    vec![
        0x31, 0xc0, // xor eax, eax
        0xb9, 5, 0, 0, 0, // mov ecx, 5
        0x48, 0x8d, 0x15, 1, 0, 0, 0, // lea rdx, [the immediate]
        0x05, 1, 0, 0, 0, // add eax, 1
        0xff, 0x02, // inc dword [rdx]
        0xff, 0xc9, // dec ecx
        0x75, 0xf5, // jne add
        0xcc,
    ]
}

#[test]
fn code_changes_in_its_own_page() {
    assert_eq!(runs_the_same(WRITABLE + 0x100, &counting_loop()), 1 + 2 + 3 + 4 + 5);
}

/// The immediate, or the instruction, on both sides of a page's end.
#[test]
fn code_changes_across_the_end_of_a_page() {
    for back in 1..=26 {
        let at = WRITABLE + PAGE as u64 - back;
        assert_eq!(runs_the_same(at, &counting_loop()), 15, "{back} bytes before");
    }
}

/// The next instruction, already kept, is what the store made of it.
#[test]
fn the_next_instruction_changes() {
    let code = [
        0x31, 0xc0, // xor eax, eax
        0xb9, 3, 0, 0, 0, // mov ecx, 3
        0xfe, 0x05, 1, 0, 0, 0, // inc byte [the next instruction's immediate]
        0x04, 1, // add al, 1
        0xff, 0xc9, // dec ecx
        0x75, 0xf4, // jne inc
        0xcc,
    ];
    assert_eq!(runs_the_same(WRITABLE, &code), 2 + 3 + 4);
}

/// The same by REP STOSB, a locked XADD and a 16-byte store.
#[test]
fn other_stores_change_code_too() {
    let after = |store: &[u8]| {
        let mut code = vec![
            0x31, 0xdb, // xor ebx, ebx
            0x48, 0x8d, 0x3d, 0, 0, 0, 0, // lea rdi, [what changes]
            0xb8, 0x90, 0x90, 0x90, 0x90, // mov eax, nops
            0xe8, 0, 0, 0, 0, // call what changes
            0xb9, 1, 0, 0, 0, // mov ecx, 1
        ];
        code.extend(store);
        code.extend([0xe8, 0, 0, 0, 0]); // call what changes
        code.extend([0x89, 0xd8, 0xcc]); // mov eax, ebx; int3
        let changes = code.len();
        let ends = [9, 19, changes - 3];
        for end in ends {
            let by = (changes - end) as u32;
            code[end - 4..end].copy_from_slice(&by.to_le_bytes());
        }
        code.extend([0xff, 0xc3, 0xff, 0xc3, 0xc3]); // inc ebx; inc ebx; ret
        code.extend([0x90; 16]);
        code
    };
    let stosb = [0xf3, 0x66, 0xab]; // rep stosw
    assert_eq!(runs_the_same(WRITABLE, &after(&stosb)), 2 + 1);
    let xadd = [0x29, 0xc0, 0x05, 0, 8, 0, 0, 0xf0, 0x0f, 0xc1, 0x07]; // inc ebx to dec ebx
    assert_eq!(runs_the_same(WRITABLE, &after(&xadd)), 2);
    let mut push = vec![0x48, 0x89, 0xe2, 0x48, 0x8d, 0x67, 0x04]; // mov rdx, rsp; lea rsp, [rdi+4]
    push.extend([0x66, 0x50, 0x48, 0x89, 0xd4]); // push ax; mov rsp, rdx
    assert_eq!(runs_the_same(WRITABLE, &after(&push)), 2 + 1);
}

/// What the platform clears is not run again.
#[test]
fn code_that_may_no_longer_run_faults() {
    let mut mem = Short(Mem::<1024>::new());
    mem.0.put(LOW, &[0xff, 0xc0, 0xeb, 0xfc]); // inc eax; jmp back
    let mut cpu = Cpu { rip: LOW, ..Cpu::default() };
    assert_eq!(run_local(&mut cpu, &mut mem, 100), Exit::Budget);
    mem.0.rights[0] = R;
    mem.0.cache.clear();
    let end = run_local(&mut cpu, &mut mem, 100);
    assert_eq!(end, Exit::Exception { vector: PF, error: 0x15, cr2: Some(cpu.rip) });
    assert_eq!(cpu.gpr[RAX], 50);
}

/// REP MOVS and STOS many at once are as one by one, over overlaps, page
/// ends, faults and the limit of one step.
#[test]
fn string_instructions_in_bulk() {
    let mut rng = Rng(9);
    for round in 0..3000 {
        let mut a = Mem::<0>::new();
        a.bytes.iter_mut().for_each(|b| *b = rng.next() as u8);
        let op = rng.pick(&[0xa4, 0xa5, 0xaa, 0xab]);
        let code = [0xf3, rng.pick(&[0x40, 0x48]), op, 0xcc];
        a.put(LOW, &code);
        let mut b = Short(Mem::<1024>::new());
        b.0.bytes.copy_from_slice(&a.bytes);
        let mut cpu = Cpu { rip: LOW, ..Cpu::default() };
        cpu.gpr[RAX] = value(&mut rng);
        cpu.gpr[RSI] = address(&mut rng);
        cpu.gpr[RDI] = match rng.below(3) {
            0 => cpu.gpr[RSI].wrapping_add(rng.below(40)).wrapping_sub(20),
            _ => address(&mut rng),
        };
        cpu.gpr[RCX] = rng.pick(&[0, 1, 3, 100, 1000, 4096, 5000, 9000]);
        if rng.below(8) == 0 {
            cpu.set_rflags(0x400);
        }
        let mut other = cpu.clone();
        loop {
            let end = run(&mut cpu, &mut a, 1);
            assert_eq!(end, run_local(&mut other, &mut b, 1), "round {round}");
            same(&cpu, &other, &format!("round {round}"));
            if end != Exit::Budget {
                break;
            }
        }
        assert!(a.bytes == b.0.bytes, "round {round}");
    }
}
