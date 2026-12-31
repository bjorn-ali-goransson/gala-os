//! Generated code, run by the simulator, against `x64emu::run`: the same
//! registers, flags, memory, faults and counts, whatever the instructions,
//! the frames there are for code and what the platform has at hand; and
//! code that changes under it.

#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

#[path = "../../x64emu/tests/programs/mod.rs"]
mod programs;

use programs::*;
use x64emu::cpu::{CS64, RAX, RSP};
use x64emu::fast::CODE;
use x64emu::{Bus, Cpu, Decoded, Exit, Local, MemFault};
use x64thumb::sim::{self, GUEST, JIT, POOL};
use x64thumb::{Host, Jit, Page};

/// `Short`, with page frames for code.
struct Machine {
    short: Short<16>,
    jit: Box<Jit>,
    pool: Vec<Page>,
    /// Frames nothing uses.
    free: Vec<usize>,
    /// Pages `reach` gave since the last `forget`, to read and to write.
    given: Vec<[bool; 2]>,
    cycles: u64,
}

impl Machine {
    fn new(frames: usize) -> Self {
        let mut jit = Box::new(Jit::new());
        assert!(jit.reset(POOL, JIT));
        let short = Short(Mem::new());
        Machine {
            given: vec![[false; 2]; short.0.rights.len()],
            short,
            jit,
            pool: vec![[0; PAGE]; frames],
            free: (0..frames).collect(),
            cycles: 0,
        }
    }

    fn wrote(&mut self, addr: u64, len: usize) {
        // As the platform would: no more than a page at a time.
        for at in (0..len).step_by(PAGE) {
            let n = (len - at).min(PAGE);
            self.jit.written(&mut self.pool, addr.wrapping_add(at as u64), n);
        }
    }

    fn forget(&mut self) {
        self.jit.forget();
        self.given.fill([false; 2]);
    }
}

impl Bus for Machine {
    fn load(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), MemFault> {
        self.short.load(addr, buf)
    }
    fn store(&mut self, addr: u64, data: &[u8]) -> Result<(), MemFault> {
        self.short.store(addr, data)?;
        self.wrote(addr, data.len());
        Ok(())
    }
    fn fetch(&mut self, addr: u64, buf: &mut [u8]) -> (usize, Option<MemFault>) {
        self.short.fetch(addr, buf)
    }
    fn cmpxchg(&mut self, addr: u64, size: u8, old: u128, new: u128) -> Result<u128, MemFault> {
        let found = self.short.cmpxchg(addr, size, old, new)?;
        self.wrote(addr, size.into());
        Ok(found)
    }
    fn rdtsc(&mut self) -> u64 {
        self.short.rdtsc()
    }
    fn copy(&mut self, to: u64, from: u64, len: usize, unit: usize) -> usize {
        let n = self.short.copy(to, from, len, unit);
        self.wrote(to, n);
        n
    }
    fn fill(&mut self, to: u64, unit: &[u8], len: usize) -> usize {
        let n = self.short.fill(to, unit, len);
        self.wrote(to, n);
        n
    }
}

impl Local for Machine {
    fn at<const K: usize>(&mut self, addr: u64) -> Option<&[u8; K]> {
        self.short.at(addr)
    }
    fn at_mut<const K: usize>(&mut self, addr: u64) -> Option<&mut [u8; K]> {
        self.short.at_mut(addr)
    }
    fn code(&mut self, rip: u64) -> Option<&[u8; CODE]> {
        self.short.code(rip)
    }
    fn cached(&self, rip: u64) -> Option<&Decoded> {
        self.short.cached(rip)
    }
    fn keep(&mut self, rip: u64, decoded: Decoded) {
        self.short.keep(rip, decoded);
    }
}

/// The program's memory as generated code may see it.
struct Guest<'a> {
    bytes: &'a mut [u8],
    given: &'a [[bool; 2]],
}

impl Guest<'_> {
    fn place(&self, addr: u32, size: u32, write: bool) -> usize {
        let at = (addr - GUEST) as usize;
        assert!(self.given[at / PAGE][usize::from(write)], "{addr:x} was not given");
        assert!(at % PAGE + size as usize <= PAGE, "{addr:x} is across a page's end");
        at
    }
}

impl sim::Memory for Guest<'_> {
    fn load(&mut self, addr: u32, size: u32) -> u32 {
        let at = self.place(addr, size, false);
        let mut b = [0; 4];
        b[..size as usize].copy_from_slice(&self.bytes[at..at + size as usize]);
        u32::from_le_bytes(b)
    }
    fn store(&mut self, addr: u32, size: u32, v: u32) {
        let at = self.place(addr, size, true);
        self.bytes[at..at + size as usize].copy_from_slice(&v.to_le_bytes()[..size as usize]);
    }
    fn fetch(&mut self, addr: u32) -> u16 {
        panic!("a jump into the program's memory: {addr:x}")
    }
}

impl Machine {
    /// A frame of code for something else.
    fn evict(&mut self) {
        if let Some(f) = self.jit.evict(&mut self.pool) {
            self.pool[f] = [0xff; PAGE];
            self.free.push(f);
        }
    }
}

impl Host for Machine {
    fn jit(&mut self) -> Option<(&mut Jit, &mut [Page])> {
        Some((&mut self.jit, &mut self.pool))
    }
    fn frame(&mut self) -> Option<usize> {
        self.free.pop()
    }
    fn reach(&mut self, addr: u64, write: bool) -> Option<u32> {
        let at = self.short.0.row(addr, 1, if write { W } else { R })? / PAGE;
        let rights = self.short.0.rights[at];
        if write && rights & (X | R) != R {
            return None;
        }
        // To write may take a frame that code has.
        if write && self.short.0.absent != 0 && self.short.0.rng.is_multiple_of(4) {
            self.evict();
        }
        self.given[at][usize::from(write)] = true;
        self.given[at][0] = true;
        Some(GUEST + (at * PAGE) as u32)
    }
    fn enter(&mut self, cpu: &mut Cpu) {
        let mut guest = Guest { bytes: &mut self.short.0.bytes, given: &self.given };
        self.cycles += sim::enter(&mut self.jit, &mut self.pool, cpu, &mut guest);
    }
}

/// `run_local`'s `same`, but for the branches: those of generated code are
/// not noted.
fn alike(a: &Cpu, b: &Cpu, what: &str) {
    let mut b = b.clone();
    (b.branch_at, b.branches) = (a.branch_at, a.branches);
    same(a, &b, what);
}

/// Runs `other` for about `budget` instructions, and `cpu` for as many.
fn both(cpu: &mut Cpu, a: &mut Mem<0>, other: &mut Cpu, b: &mut Machine, budget: u64) -> Exit {
    let before = other.stats.retired;
    let from = cpu.rip;
    let kept = std::env::var_os("DIFF_TRACE").map(|_| (cpu.clone(), a.bytes.clone()));
    let end = x64thumb::run(other, b, budget);
    let done = other.stats.retired - before;
    let more = u64::from(end != Exit::Budget);
    let expected = x64emu::run(cpu, a, done + more);
    let what = format!("from {from:#x}, {done} instructions, {end:x?}");
    if let Some((c, bytes)) = kept
        && (cpu.gpr != other.gpr || cpu.xmm != other.xmm || cpu.rflags() != other.rflags())
    {
        trace(c, bytes, done);
    }
    alike(cpu, other, &what);
    assert_eq!(expected, end, "{what}");
    assert!(a.bytes == b.short.0.bytes, "memory: {what}");
    end
}

/// `DIFF_TRACE=1`: the instructions of a run that went wrong, with the
/// registers before each.
fn trace(mut c: Cpu, bytes: Vec<u8>, done: u64) {
    let mut a = Mem::<0>::new();
    a.bytes = bytes;
    for i in 0..=done {
        if i + 40 > done {
            let mut code = [0; 15];
            a.fetch(c.rip, &mut code);
            let len = x64emu::decode::decode(&code).map_or(1, |i| i.len.into());
            println!("{:x} {:02x?} flags {:x} {:x?}", c.rip, &code[..len], c.rflags(), c.gpr);
        }
        x64emu::run(&mut c, &mut a, 1);
    }
}

fn runs() -> u64 {
    std::env::var("FAST_RUNS").ok().and_then(|n| n.parse().ok()).unwrap_or(400)
}

/// Random programs. `absent`: one in so many times no page is at hand.
fn random_programs(seed: u64, frames: usize, absent: u64) {
    // `FAST_SEED=<n>`: other programs.
    let more = std::env::var("FAST_SEED").ok().and_then(|n| n.parse::<u64>().ok());
    let mut rng = Rng(seed + 10 * more.unwrap_or(0));
    let mut stats = x64thumb::Stats::default();
    let (mut all, mut cycles) = (0, 0);
    for number in 0..runs() {
        let mut a = Mem::<0>::new();
        program(&mut rng, &mut a);
        let mut b = Machine::new(frames);
        b.short.0.bytes.copy_from_slice(&a.bytes);
        // (Programs this small run little twice, and no exit leads far.)
        b.jit.cold = (number % 4) as u8 / 2;
        b.jit.near = if number % 3 == 0 { 40 } else { b.jit.near };
        (b.short.0.absent, b.short.0.rng) = (absent, rng.next());
        let mut cpu = Cpu::default();
        let mut other = cpu.clone();
        let mut lost = true;
        for turn in 0..60 {
            if lost {
                start(&mut rng, &mut cpu, turn == 0);
                other.clone_from(&cpu);
            }
            match rng.below(30) {
                0 => {
                    // The platform needs a frame.
                    b.evict();
                }
                1 => b.forget(),
                2 => {
                    b.jit.clear();
                    b.free = (0..frames).collect();
                }
                _ => {}
            }
            let budget = rng.pick(&[1, 2, 7, 40, 300, 3000]);
            println!("program {number} turn {turn}");
            lost = both(&mut cpu, &mut a, &mut other, &mut b, budget) != Exit::Budget
                || cpu.cs != CS64;
            (cpu.cs, other.cs) = (CS64, CS64);
        }
        all += cpu.stats.retired;
        cycles += b.cycles;
        let s = &b.jit.stats;
        stats.done += s.done;
        stats.blocks += s.blocks;
        stats.translated += s.translated;
        stats.bytes += s.bytes;
        stats.evicted += s.evicted;
        stats.written += s.written;
        stats.refused += s.refused;
        for (a, b) in stats.left.iter_mut().zip(s.left) {
            *a += b;
        }
    }
    println!("{all} instructions, {cycles} cycles in generated code, {stats:?}");
    if frames != 0 {
        assert!(stats.done > all / 4, "too little ran as generated code");
    }
}

#[test]
fn random_programs_are_the_same() {
    random_programs(1, 16, 0);
}

#[test]
fn random_programs_are_the_same_with_few_frames_and_pages() {
    random_programs(2, 1, 9);
}

#[test]
fn random_programs_are_the_same_without_frames() {
    random_programs(3, 0, 0);
}

const WRITABLE: u64 = LOW + 2 * PAGE as u64;

/// Runs `code` at `at` both ways to its INT3: rax, and the machine.
fn runs_the_same(at: u64, code: &[u8]) -> (u64, Machine) {
    let mut a = Mem::<0>::new();
    let mut b = Machine::new(4);
    a.put(at, code);
    b.short.0.put(at, code);
    let mut cpu = Cpu { rip: at, ..Cpu::default() };
    cpu.gpr[RSP] = DATA + 0x800;
    let mut other = cpu.clone();
    let end = both(&mut cpu, &mut a, &mut other, &mut b, 1_000_000);
    assert!(matches!(end, Exit::Exception { vector: 3, .. }), "{end:x?}");
    (other.gpr[RAX], b)
}

/// A loop that adds an immediate and counts that immediate up each time.
#[test]
fn code_changes_under_a_translation() {
    let code = [
        0x31, 0xc0, // xor eax, eax
        0xb9, 9, 0, 0, 0, // mov ecx, 9
        0x48, 0x8d, 0x15, 1, 0, 0, 0, // lea rdx, [the immediate]
        0x05, 1, 0, 0, 0, // add eax, 1
        0xff, 0x02, // inc dword [rdx]
        0xff, 0xc9, // dec ecx
        0x75, 0xf5, // jne add
        0xcc,
    ];
    for back in 0..=30 {
        let (rax, b) = runs_the_same(WRITABLE + PAGE as u64 - back, &code);
        assert_eq!(rax, 45, "{back} bytes before the end");
        assert!(b.jit.stats.written > 0);
    }
}

/// The flags' result had its registers until the load of a CMOVcc took
/// them; to work the flags out then took those with what was loaded.
#[test]
fn a_conditional_load_after_flags_of_a_byte() {
    let code = [
        0x4c, 0x8d, 0x15, 0xf9, 0x3f, 0, 0, // lea r10, [DATA]
        0x49, 0xbb, 1, 2, 3, 4, 5, 6, 7, 8, // mov r11, 0x807060504030201
        0x4d, 0x89, 0x5a, 5, // mov [r10+5], r11
        0x6a, 10, 0x59, // push 10; pop rcx
        0xb0, 2, // l: mov al, 2
        0x41, 0x00, 0x02, // add [r10], al
        0x4d, 0x0f, 0x45, 0x4a, 5, // cmovne r9, [r10+5]
        0x4c, 0x89, 0xc8, // mov rax, r9
        0xff, 0xc9, // dec ecx
        0x75, 0xef, // jne l
        0xcc,
    ];
    let (rax, _) = runs_the_same(LOW, &code);
    assert_eq!(rax, 0x807_0605_0403_0201);
}

/// The same in a function called from afar: the way there is taken back
/// each time and has to lead to the same place again.
#[test]
fn a_function_far_away_changes() {
    let code = [
        0x31, 0xc0, // xor eax, eax
        0xb9, 9, 0, 0, 0, // mov ecx, 9
        0xe8, 0xf4, 0x1f, 0, 0, // l: call f
        0xff, 0x05, 0xef, 0x1f, 0, 0, // inc dword [the immediate]
        0xff, 0xc9, // dec ecx
        0x75, 0xf1, // jne l
        0xcc,
    ];
    let f = [0x05, 1, 0, 0, 0, 0xc3]; // add eax, 1; ret
    for near in [40, i32::from(i16::MAX)] {
        let mut b = Machine::new(4);
        (b.jit.cold, b.jit.near) = (0, near);
        b.short.0.put(LOW, &code);
        b.short.0.put(WRITABLE, &f);
        let mut cpu = Cpu { rip: LOW, ..Cpu::default() };
        cpu.gpr[RSP] = DATA + 0x800;
        let end = x64thumb::run(&mut cpu, &mut b, 1000);
        assert!(matches!(end, Exit::Exception { vector: 3, .. }), "{near}: {end:x?}");
        assert_eq!(cpu.gpr[RAX], 45, "{near}");
        assert!(b.jit.stats.written >= 8, "{near}: {:?}", b.jit.stats);
    }
}

/// A page whose code changes all the time is the interpreter's in the end.
#[test]
fn a_restless_page_is_given_up() {
    let code = [
        0x31, 0xc0, // xor eax, eax
        0xb9, 0xf4, 1, 0, 0, // mov ecx, 500
        0x48, 0x8d, 0x15, 1, 0, 0, 0, // lea rdx, [the immediate]
        0x05, 1, 0, 0, 0, // add eax, 1
        0xff, 0x02, // inc dword [rdx]
        0xff, 0xc9, // dec ecx
        0x75, 0xf5, // jne add
        0xcc,
    ];
    let (rax, b) = runs_the_same(WRITABLE, &code);
    assert_eq!(rax, 500 * 501 / 2);
    let s = &b.jit.stats;
    assert!(s.restless == 1 && s.blocks < 40, "{s:?}");
}

/// The first pages, which nobody has, up to their ends and across.
#[test]
fn nothing_is_at_low_addresses() {
    for at in (0..64 * PAGE as u64).step_by(PAGE).flat_map(|p| [p + 1, p + 4089, p + 4095]) {
        let mut b = Machine::new(4);
        b.jit.cold = 0;
        // mov rax, [rcx] or mov [rcx], rax
        for op in [0x8b, 0x89] {
            b.short.0.put(LOW, &[0x48, op, 0x01, 0xcc]);
            b.jit.clear();
            b.free = (0..4).collect();
            b.short.0.cache.clear();
            let mut cpu = Cpu { rip: LOW, ..Cpu::default() };
            cpu.gpr[1] = at;
            let end = x64thumb::run(&mut cpu, &mut b, 10);
            assert!(
                matches!(end, Exit::Exception { vector: 14, cr2: Some(_), .. }),
                "{at:x}: {end:x?}"
            );
            assert_eq!(cpu.rip, LOW);
        }
    }
}

/// So does one of double-precision arithmetic, but for the first inexact
/// result, which sets MXCSR's PE.
#[cfg(feature = "doubles")]
#[test]
fn doubles_stay_in_generated_code() {
    let code = [
        0x31, 0xc0, // xor eax, eax
        0xb9, 0xe8, 3, 0, 0, // mov ecx, 1000
        0xf2, 0x0f, 0x2a, 0xc1, // l: cvtsi2sd xmm0, ecx
        0x89, 0x0c, 0x24, // mov [rsp], ecx
        0xf2, 0x0f, 0x2a, 0x0c, 0x24, // cvtsi2sd xmm1, [rsp]
        0xf2, 0x0f, 0x51, 0xd0, // sqrtsd xmm2, xmm0
        0xf2, 0x0f, 0x5e, 0xc2, // divsd xmm0, xmm2
        0xf2, 0x0f, 0x59, 0xc2, // mulsd xmm0, xmm2
        0x66, 0x0f, 0x14, 0xca, // unpcklpd xmm1, xmm2
        0x66, 0x0f, 0x2f, 0xca, // comisd xmm1, xmm2
        0x0f, 0x92, 0xc2, // setb dl
        0xf2, 0x0f, 0x58, 0xc1, // addsd xmm0, xmm1
        0xf2, 0x0f, 0x2c, 0xd0, // cvttsd2si edx, xmm0
        0x01, 0xd0, // add eax, edx
        0xff, 0xc9, // dec ecx
        0x75, 0xcf, // jne l
        0xcc,
    ];
    let (rax, b) = runs_the_same(LOW, &code);
    // n / sqrt(n) * sqrt(n) + n: 2 n, or a little less.
    assert!((1_000_000..=1_001_000).contains(&rax), "{rax}");
    let s = &b.jit.stats;
    println!("{} cycles, {s:?}", b.cycles);
    assert!(s.left.iter().sum::<u32>() < 60, "{s:?}");
}

/// What this is for: a loop costs few cycles, and stays inside.
#[test]
fn a_loop_stays_in_generated_code() {
    let code = [
        0x31, 0xc0, // xor eax, eax
        0xb9, 0x10, 0x27, 0, 0, // mov ecx, 10000
        0x48, 0x89, 0x04, 0x24, // l: mov [rsp], rax
        0x48, 0x03, 0x04, 0x24, // add rax, [rsp]
        0x48, 0xff, 0xc0, // inc rax
        0xe8, 5, 0, 0, 0, // call f
        0xff, 0xc9, // dec ecx
        0x75, 0xec, // jne l
        0xcc, // int3
        0x0f, 0xb6, 0xc0, // f: movzx eax, al
        0xc3, // ret
    ];
    let (_, b) = runs_the_same(LOW, &code);
    let s = &b.jit.stats;
    println!("{} cycles, {s:?}", b.cycles);
    assert!(s.left.iter().sum::<u32>() < 60, "{s:?}");
    // (Half of these instructions reach memory, each through its checks.)
    assert!(b.cycles < 90_000 * 20, "{} cycles", b.cycles);
}

/// CDQ and IDIV: generated code's, but for what may not fit.
#[test]
fn signed_divisions() {
    const MIN: u32 = 1 << 31;
    for (a, by, fits) in [
        (100, 7, true),
        (-100i32 as u32, 7, true),
        (100, -7i32 as u32, true),
        (MIN, 3, true),
        (MIN, MIN, true),
        (5, MIN, true),
        (100, -1i32 as u32, false),
    ] {
        let mut code = vec![0x31, 0xdb, 0xbe, 200, 0, 0, 0, 0xb9]; // xor ebx, ebx; mov esi, 200
        code.extend(by.to_le_bytes()); // mov ecx, by
        code.push(0xb8); // l: mov eax, a
        code.extend(a.to_le_bytes());
        code.extend([
            0x29, 0xf0, // sub eax, esi
            0x99, // cdq
            0xf7, 0xf9, // idiv ecx
            0x01, 0xc3, // add ebx, eax
            0x01, 0xd3, // add ebx, edx
            0xff, 0xce, // dec esi
            0x75, 0xee, // jne l
            0x89, 0xd8, 0xcc, // mov eax, ebx
        ]);
        let (_, b) = runs_the_same(LOW, &code);
        let odd = b.jit.stats.left.iter().sum::<u32>();
        assert_eq!(odd < 10, fits, "{a:#x} by {by:#x}: {:?}", b.jit.stats);
    }
    // By zero, and what does not fit: the processor's exception.
    for (a, d, by) in [(1, 0, 0), (MIN, u32::MAX, u32::MAX), (0, 1, 1)] {
        let mut m = Mem::<0>::new();
        let mut b = Machine::new(4);
        m.put(LOW, &[0xf7, 0xf9]);
        b.short.0.put(LOW, &[0xf7, 0xf9]);
        let mut cpu = Cpu { rip: LOW, ..Cpu::default() };
        (cpu.gpr[RAX], cpu.gpr[1], cpu.gpr[2]) = (u64::from(a), u64::from(by), u64::from(d));
        let mut other = cpu.clone();
        let end = both(&mut cpu, &mut m, &mut other, &mut b, 10);
        assert!(matches!(end, Exit::Exception { vector: 0, .. }), "{end:x?}");
    }
}

/// Reckoning with a NaN stays in generated code once its flag is raised.
#[cfg(feature = "doubles")]
#[test]
fn doubles_that_are_none() {
    let code = [
        0xb9, 0xe8, 3, 0, 0, // mov ecx, 1000
        0x0f, 0x57, 0xc0, // xorps xmm0, xmm0
        0xf2, 0x0f, 0x5e, 0xc0, // divsd xmm0, xmm0
        0xf2, 0x0f, 0x2a, 0xc9, // l: cvtsi2sd xmm1, ecx
        0xf2, 0x0f, 0x58, 0xc1, // addsd xmm0, xmm1
        0x66, 0x0f, 0x2e, 0xc8, // ucomisd xmm1, xmm0
        0xff, 0xc9, // dec ecx
        0x75, 0xf0, // jne l
        0x66, 0x48, 0x0f, 0x7e, 0xc0, // movq rax, xmm0
        0xcc,
    ];
    let (rax, b) = runs_the_same(LOW, &code);
    assert_eq!(rax, 0xfff8 << 48);
    let s = &b.jit.stats;
    assert!(s.left.iter().sum::<u32>() < 60, "{s:?}");
}

/// Two pages whose slot is the same, read and written by turns: both stay
/// at hand (`context::PARTNERS`), and an access across the end of the one in
/// the partner's place is the interpreter's.
#[cfg(feature = "partners")]
#[test]
fn two_pages_of_one_slot_by_turns() {
    // HIGH's pages have LOW's slots.
    assert_eq!((HIGH - LOW) >> 12 & 63, 0);
    let mut code = vec![
        0x31, 0xc0, // xor eax, eax
        0xb9, 0xe8, 3, 0, 0, // mov ecx, 1000
        0x48, 0xbe, // mov rsi, DATA in LOW
    ];
    code.extend(DATA.to_le_bytes());
    code.extend([0x48, 0xbf]); // mov rdi, DATA in HIGH
    code.extend((DATA - LOW + HIGH).to_le_bytes());
    code.extend([
        0x48, 0xff, 0x06, // l: inc qword [rsi]
        0x48, 0xff, 0x07, // inc qword [rdi]
        0x48, 0x03, 0x06, // add rax, [rsi]
        0x48, 0x03, 0x07, // add rax, [rdi]
        0x48, 0x89, 0x46, 8, // mov [rsi + 8], rax
        0x48, 0x89, 0x47, 8, // mov [rdi + 8], rax
        0xff, 0xc9, // dec ecx
        0x75, 0xe8, // jne l
        0x48, 0x8b, 0x96, 0xfc, 0x0f, 0, 0, // mov rdx, [rsi + 4092]
        0xcc,
    ]);
    let (rax, b) = runs_the_same(LOW, &code);
    assert_eq!(rax, 1000 * 1001);
    let s = &b.jit.stats;
    println!("{} cycles, {s:?}", b.cycles);
    assert!(s.left.iter().sum::<u32>() < 60, "{s:?}");
}

#[test]
fn a_page_changed_by_the_platform() {
    let mut b = Machine::new(4);
    b.short.0.put(LOW, &[0xff, 0xc0, 0xeb, 0xfc]); // inc eax; jmp back
    let mut cpu = Cpu { rip: LOW, ..Cpu::default() };
    cpu.gpr[RSP] = DATA + 0x800;
    assert_eq!(x64thumb::run(&mut cpu, &mut b, 100), Exit::Budget);
    assert!(b.jit.stats.done > 50);
    b.short.0.rights[0] = R;
    b.jit.clear();
    b.short.0.cache.clear();
    let end = x64thumb::run(&mut cpu, &mut b, 100);
    assert!(matches!(end, Exit::Exception { vector: 14, .. }), "{end:x?}");
}
