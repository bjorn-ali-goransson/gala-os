//! The oracle for the integer instructions and their flags: each case
//! runs natively on the x86-64 host (inline assembly) and in the
//! interpreter, from the same registers and flags, with random and edge
//! operands, and the results must agree. Flags the SDM leaves undefined
//! for a case are masked (`Kind::undefined`). Only on an x86-64 host.
//!
//! The one place in x64emu with `unsafe`: an integration test (a crate of
//! its own) whose `asm!` blocks run single instructions on rax, rcx, rdx
//! and RFLAGS only (ARCHITECTURE "Safety boundary").

#![cfg(target_arch = "x86_64")]
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

use x64emu::flags::{AF, CF, OF, STATUS, ZF};
use x64emu::{Bus, Cpu, Exit, MemFault};

/// Flat memory for the interpreter's side: the instruction at `CODE`.
struct Flat(Vec<u8>);
const CODE: u64 = 0x1000;

impl Bus for Flat {
    fn load(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), MemFault> {
        let a = addr as usize;
        match self.0.get(a..a + buf.len()) {
            Some(s) => {
                buf.copy_from_slice(s);
                Ok(())
            }
            None => Err(MemFault { addr, present: false, write: false, fetch: false }),
        }
    }
    fn store(&mut self, addr: u64, data: &[u8]) -> Result<(), MemFault> {
        let a = addr as usize;
        match self.0.get_mut(a..a + data.len()) {
            Some(s) => {
                s.copy_from_slice(data);
                Ok(())
            }
            None => Err(MemFault { addr, present: false, write: true, fetch: false }),
        }
    }
    fn fetch(&mut self, addr: u64, buf: &mut [u8]) -> (usize, Option<MemFault>) {
        let a = addr as usize;
        let n = buf.len().min(self.0.len().saturating_sub(a));
        buf[..n].copy_from_slice(&self.0[a..a + n]);
        (n, None)
    }
    fn cmpxchg(
        &mut self,
        addr: u64,
        size: u8,
        expected: u128,
        new: u128,
    ) -> Result<u128, MemFault> {
        let mut b = [0u8; 16];
        self.load(addr, &mut b[..usize::from(size)])?;
        let old = u128::from_le_bytes(b);
        if old == expected {
            self.store(addr, &new.to_le_bytes()[..usize::from(size)])?;
        }
        Ok(old)
    }
    fn rdtsc(&mut self) -> u64 {
        0
    }
}

/// What a case's flags depend on (which the SDM leaves undefined).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    /// All six defined (add, sub, inc, neg, cmp, cmpxchg, xadd, popcnt).
    Arith,
    /// AND, OR, XOR, TEST: AF undefined.
    Logic,
    /// SHL/SHR/SAR by CL: nothing if the count is 0; AF undefined; OF
    /// only for 1; CF for SHL/SHR only below the width.
    Shift,
    /// ROL/ROR/RCL/RCR by CL: CF and OF (OF only for a count of 1).
    Rotate,
    /// MUL/IMUL: CF and OF.
    Mul,
    /// DIV/IDIV: no flag defined.
    Div,
    /// BSF/BSR: ZF only (the destination too when the source is 0).
    BitScan,
    /// BT/BTS/BTR/BTC: CF (ZF kept).
    BitTest,
    /// SHLD/SHRD: as shifts; counts above 16 bits' width undefined.
    DoubleShift,
    /// No flags change (SETcc, CMOVcc, MOVSX, BSWAP...) or all defined.
    Exact,
}

struct Case {
    text: &'static str,
    bytes: &'static [u8],
    size: u8,
    kind: Kind,
    native: fn(&mut [u64; 3], &mut u64),
}

macro_rules! case {
    ($text:literal, $size:expr, $kind:expr, [$($b:expr),*]) => {
        Case {
            text: $text,
            bytes: &[$($b),*],
            size: $size,
            kind: $kind,
            native: {
                fn f(r: &mut [u64; 3], flags: &mut u64) {
                    // SAFETY: the instruction reads and writes only rax,
                    // rcx, rdx and RFLAGS (all operands of the block);
                    // the flags pushed and popped around it are the
                    // status flags (no TF, no AC) and the stack is the
                    // block's own (no `nostack`).
                    unsafe {
                        core::arch::asm!(
                            "push {f}", "popfq", $text, "pushfq", "pop {f}",
                            f = inout(reg) *flags,
                            inout("rax") r[0], inout("rcx") r[1], inout("rdx") r[2],
                        )
                    }
                }
                f
            },
        }
    };
}

/// The four sizes of an r/m(rax), r(rcx) instruction with ModRM 0xc8.
macro_rules! alu4 {
    ($b8:literal, $b16:literal, $b32:literal, $b64:literal, $op:expr, $kind:expr) => {
        [
            case!($b8, 1, $kind, [$op, 0xc8]),
            case!($b16, 2, $kind, [0x66, $op + 1, 0xc8]),
            case!($b32, 4, $kind, [$op + 1, 0xc8]),
            case!($b64, 8, $kind, [0x48, $op + 1, 0xc8]),
        ]
    };
}

/// The four sizes of a group instruction on rax (F6/F7, FE/FF, D2/D3...).
macro_rules! grp4 {
    ($b8:literal, $b16:literal, $b32:literal, $b64:literal, $op:expr, $modrm:expr, $kind:expr) => {
        [
            case!($b8, 1, $kind, [$op, $modrm]),
            case!($b16, 2, $kind, [0x66, $op + 1, $modrm]),
            case!($b32, 4, $kind, [$op + 1, $modrm]),
            case!($b64, 8, $kind, [0x48, $op + 1, $modrm]),
        ]
    };
}

/// The three sizes (16, 32, 64) of a 0F instruction.
macro_rules! of3 {
    ($b16:literal, $b32:literal, $b64:literal, [$($p:expr),*], $kind:expr) => {
        [
            case!($b16, 2, $kind, [0x66, $($p),*]),
            case!($b32, 4, $kind, [$($p),*]),
            case!($b64, 8, $kind, [0x48, $($p),*]),
        ]
    };
}

fn cases() -> Vec<Case> {
    use Kind::*;
    let mut v = Vec::new();
    v.extend(alu4!("add al, cl", "add ax, cx", "add eax, ecx", "add rax, rcx", 0x00, Arith));
    v.extend(alu4!("or al, cl", "or ax, cx", "or eax, ecx", "or rax, rcx", 0x08, Logic));
    v.extend(alu4!("adc al, cl", "adc ax, cx", "adc eax, ecx", "adc rax, rcx", 0x10, Arith));
    v.extend(alu4!("sbb al, cl", "sbb ax, cx", "sbb eax, ecx", "sbb rax, rcx", 0x18, Arith));
    v.extend(alu4!("and al, cl", "and ax, cx", "and eax, ecx", "and rax, rcx", 0x20, Logic));
    v.extend(alu4!("sub al, cl", "sub ax, cx", "sub eax, ecx", "sub rax, rcx", 0x28, Arith));
    v.extend(alu4!("xor al, cl", "xor ax, cx", "xor eax, ecx", "xor rax, rcx", 0x30, Logic));
    v.extend(alu4!("cmp al, cl", "cmp ax, cx", "cmp eax, ecx", "cmp rax, rcx", 0x38, Arith));
    v.extend(alu4!("test al, cl", "test ax, cx", "test eax, ecx", "test rax, rcx", 0x84, Logic));
    v.extend(grp4!("inc al", "inc ax", "inc eax", "inc rax", 0xfe, 0xc0, Arith));
    v.extend(grp4!("dec al", "dec ax", "dec eax", "dec rax", 0xfe, 0xc8, Arith));
    v.extend(grp4!("not al", "not ax", "not eax", "not rax", 0xf6, 0xd0, Exact));
    v.extend(grp4!("neg al", "neg ax", "neg eax", "neg rax", 0xf6, 0xd8, Arith));
    v.extend(grp4!("rol al, cl", "rol ax, cl", "rol eax, cl", "rol rax, cl", 0xd2, 0xc0, Rotate));
    v.extend(grp4!("ror al, cl", "ror ax, cl", "ror eax, cl", "ror rax, cl", 0xd2, 0xc8, Rotate));
    v.extend(grp4!("rcl al, cl", "rcl ax, cl", "rcl eax, cl", "rcl rax, cl", 0xd2, 0xd0, Rotate));
    v.extend(grp4!("rcr al, cl", "rcr ax, cl", "rcr eax, cl", "rcr rax, cl", 0xd2, 0xd8, Rotate));
    v.extend(grp4!("shl al, cl", "shl ax, cl", "shl eax, cl", "shl rax, cl", 0xd2, 0xe0, Shift));
    v.extend(grp4!("shr al, cl", "shr ax, cl", "shr eax, cl", "shr rax, cl", 0xd2, 0xe8, Shift));
    v.extend(grp4!("sar al, cl", "sar ax, cl", "sar eax, cl", "sar rax, cl", 0xd2, 0xf8, Shift));
    v.extend(grp4!("mul cl", "mul cx", "mul ecx", "mul rcx", 0xf6, 0xe1, Mul));
    v.extend(grp4!("imul cl", "imul cx", "imul ecx", "imul rcx", 0xf6, 0xe9, Mul));
    v.extend(grp4!("div cl", "div cx", "div ecx", "div rcx", 0xf6, 0xf1, Div));
    v.extend(grp4!("idiv cl", "idiv cx", "idiv ecx", "idiv rcx", 0xf6, 0xf9, Div));
    v.extend(of3!("imul ax, cx", "imul eax, ecx", "imul rax, rcx", [0x0f, 0xaf, 0xc1], Mul));
    v.extend(of3!("bsf ax, cx", "bsf eax, ecx", "bsf rax, rcx", [0x0f, 0xbc, 0xc1], BitScan));
    v.extend(of3!("bsr ax, cx", "bsr eax, ecx", "bsr rax, rcx", [0x0f, 0xbd, 0xc1], BitScan));
    v.extend([
        case!("popcnt ax, cx", 2, Arith, [0x66, 0xf3, 0x0f, 0xb8, 0xc1]),
        case!("popcnt eax, ecx", 4, Arith, [0xf3, 0x0f, 0xb8, 0xc1]),
        case!("popcnt rax, rcx", 8, Arith, [0xf3, 0x48, 0x0f, 0xb8, 0xc1]),
    ]);
    v.extend(of3!("bt ax, cx", "bt eax, ecx", "bt rax, rcx", [0x0f, 0xa3, 0xc8], BitTest));
    v.extend(of3!("bts ax, cx", "bts eax, ecx", "bts rax, rcx", [0x0f, 0xab, 0xc8], BitTest));
    v.extend(of3!("btr ax, cx", "btr eax, ecx", "btr rax, rcx", [0x0f, 0xb3, 0xc8], BitTest));
    v.extend(of3!("btc ax, cx", "btc eax, ecx", "btc rax, rcx", [0x0f, 0xbb, 0xc8], BitTest));
    v.extend(of3!(
        "shld ax, dx, cl",
        "shld eax, edx, cl",
        "shld rax, rdx, cl",
        [0x0f, 0xa5, 0xd0],
        DoubleShift
    ));
    v.extend(of3!(
        "shrd ax, dx, cl",
        "shrd eax, edx, cl",
        "shrd rax, rdx, cl",
        [0x0f, 0xad, 0xd0],
        DoubleShift
    ));
    v.extend([
        case!("xadd al, cl", 1, Arith, [0x0f, 0xc0, 0xc8]),
        case!("xadd eax, ecx", 4, Arith, [0x0f, 0xc1, 0xc8]),
        case!("xadd rax, rcx", 8, Arith, [0x48, 0x0f, 0xc1, 0xc8]),
        case!("cmpxchg dl, cl", 1, Arith, [0x0f, 0xb0, 0xca]),
        case!("cmpxchg dx, cx", 2, Arith, [0x66, 0x0f, 0xb1, 0xca]),
        case!("cmpxchg rdx, rcx", 8, Arith, [0x48, 0x0f, 0xb1, 0xca]),
        case!("sahf", 8, Exact, [0x9e]),
        case!("lahf", 8, Exact, [0x9f]),
        case!("cmc", 8, Exact, [0xf5]),
        case!("cbw", 8, Exact, [0x66, 0x98]),
        case!("cwde", 8, Exact, [0x98]),
        case!("cdqe", 8, Exact, [0x48, 0x98]),
        case!("cwd", 8, Exact, [0x66, 0x99]),
        case!("cdq", 8, Exact, [0x99]),
        case!("cqo", 8, Exact, [0x48, 0x99]),
        case!("bswap eax", 8, Exact, [0x0f, 0xc8]),
        case!("bswap rax", 8, Exact, [0x48, 0x0f, 0xc8]),
        case!("movsx eax, cl", 8, Exact, [0x0f, 0xbe, 0xc1]),
        case!("movsx rax, cx", 8, Exact, [0x48, 0x0f, 0xbf, 0xc1]),
        case!("movzx eax, ch", 8, Exact, [0x0f, 0xb6, 0xc5]),
        case!("movsxd rax, ecx", 8, Exact, [0x48, 0x63, 0xc1]),
        case!("seto al", 8, Exact, [0x0f, 0x90, 0xc0]),
        case!("setno al", 8, Exact, [0x0f, 0x91, 0xc0]),
        case!("setb al", 8, Exact, [0x0f, 0x92, 0xc0]),
        case!("setae al", 8, Exact, [0x0f, 0x93, 0xc0]),
        case!("sete al", 8, Exact, [0x0f, 0x94, 0xc0]),
        case!("setne al", 8, Exact, [0x0f, 0x95, 0xc0]),
        case!("setbe al", 8, Exact, [0x0f, 0x96, 0xc0]),
        case!("seta al", 8, Exact, [0x0f, 0x97, 0xc0]),
        case!("sets al", 8, Exact, [0x0f, 0x98, 0xc0]),
        case!("setns al", 8, Exact, [0x0f, 0x99, 0xc0]),
        case!("setp al", 8, Exact, [0x0f, 0x9a, 0xc0]),
        case!("setnp al", 8, Exact, [0x0f, 0x9b, 0xc0]),
        case!("setl al", 8, Exact, [0x0f, 0x9c, 0xc0]),
        case!("setge al", 8, Exact, [0x0f, 0x9d, 0xc0]),
        case!("setle al", 8, Exact, [0x0f, 0x9e, 0xc0]),
        case!("setg al", 8, Exact, [0x0f, 0x9f, 0xc0]),
        case!("cmovl eax, ecx", 8, Exact, [0x0f, 0x4c, 0xc1]),
        case!("cmovbe rax, rcx", 8, Exact, [0x48, 0x0f, 0x46, 0xc1]),
        case!("cmovp ax, cx", 8, Exact, [0x66, 0x0f, 0x4a, 0xc1]),
    ]);
    v
}

/// The flags a case defines, given its operands.
fn defined(case: &Case, r: &[u64; 3]) -> u64 {
    let bits = u64::from(case.size) * 8;
    let count = r[1] & if case.size == 8 { 0x3f } else { 0x1f };
    match case.kind {
        Kind::Arith | Kind::Exact => STATUS,
        Kind::Logic => STATUS & !AF,
        Kind::Shift => {
            let mut d = STATUS & !AF;
            if count != 1 {
                d &= !OF;
            }
            if count >= bits && !case.text.starts_with("sar") {
                d &= !CF;
            }
            d
        }
        Kind::Rotate => {
            if count == 1 {
                CF | OF
            } else {
                CF
            }
        }
        Kind::Mul => CF | OF,
        Kind::Div => 0,
        Kind::BitScan => ZF,
        Kind::BitTest => CF | ZF,
        Kind::DoubleShift => {
            let mut d = STATUS & !AF;
            if count != 1 {
                d &= !OF;
            }
            d
        }
    }
}

/// Makes the operands valid for the case (no native #DE).
fn prepare(case: &Case, r: &mut [u64; 3]) -> bool {
    let bits = u32::from(case.size) * 8;
    let m = if bits == 64 { u64::MAX } else { (1u64 << bits) - 1 };
    match case.kind {
        Kind::Div => {
            let d = r[1] & m;
            if d == 0 {
                return false;
            }
            let signed = case.text.starts_with("idiv");
            if case.size == 1 {
                // AX / CL.
                let ax = r[0] & 0xffff;
                if signed {
                    let q = i64::from(ax as u16 as i16) / i64::from(d as u8 as i8);
                    if !(-128..=127).contains(&q) {
                        return false;
                    }
                } else if ax / d > 0xff {
                    return false;
                }
                return true;
            }
            if signed {
                // rDX the sign of rAX: the quotient fits unless MIN / -1.
                let neg = r[0] & (1 << (bits - 1)) != 0;
                r[2] = if neg { u64::MAX } else { 0 };
                let minus_one = d == m;
                let min = r[0] & m == 1 << (bits - 1);
                !(minus_one && min)
            } else {
                r[2] = (r[2] & m) % d;
                true
            }
        }
        // A 16-bit double shift beyond the width is undefined.
        Kind::DoubleShift if case.size == 2 => (r[1] & 0x1f) <= 16,
        _ => true,
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    /// Random values and the edges (0, 1, all ones, the signs' bits).
    fn operand(&mut self) -> u64 {
        let edges = [
            0,
            1,
            u64::MAX,
            0x7f,
            0x80,
            0xff,
            0x7fff,
            0x8000,
            0xffff,
            0x7fff_ffff,
            0x8000_0000,
            0xffff_ffff,
            i64::MAX as u64,
            1 << 63,
        ];
        match self.next() % 4 {
            0 => edges[(self.next() % edges.len() as u64) as usize],
            1 => self.next() % 70,
            _ => self.next(),
        }
    }
}

#[test]
fn integer_instructions_match_the_processor() {
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut failures = Vec::new();
    let cases = cases();
    for case in &cases {
        for _ in 0..3000 {
            let mut r = [rng.operand(), rng.operand(), rng.operand()];
            if !prepare(case, &mut r) {
                continue;
            }
            let flags_in = (rng.next() & STATUS) | 0x202;
            // The processor.
            let mut native = r;
            let mut native_flags = flags_in;
            (case.native)(&mut native, &mut native_flags);
            // The interpreter.
            let mut mem = vec![0u8; 0x2000];
            mem[CODE as usize..CODE as usize + case.bytes.len()].copy_from_slice(case.bytes);
            let mut bus = Flat(mem);
            let mut cpu = Cpu { rip: CODE, ..Cpu::default() };
            cpu.gpr[0] = r[0];
            cpu.gpr[1] = r[1];
            cpu.gpr[2] = r[2];
            cpu.set_rflags(flags_in);
            let exit = x64emu::run(&mut cpu, &mut bus, 1);
            let ours = [cpu.gpr[0], cpu.gpr[1], cpu.gpr[2]];
            let d = defined(case, &r);
            let mut regs_ok = ours == native;
            // BSF/BSR of 0: the destination is kept (undefined on Intel).
            if case.kind == Kind::BitScan && r[1] & ((1u128 << (case.size * 8)) - 1) as u64 == 0 {
                regs_ok = ours[1..] == native[1..];
            }
            let flags_ok = (cpu.rflags() ^ native_flags) & d == 0;
            if exit != Exit::Budget
                || cpu.rip != CODE + case.bytes.len() as u64
                || !regs_ok
                || !flags_ok
            {
                failures.push(format!(
                    "{}: in rax={:#x} rcx={:#x} rdx={:#x} flags={:#x}: native {:x?} flags {:#x}, \
                     interpreted {:x?} flags {:#x} ({exit:?}), compared flags {d:#x}",
                    case.text,
                    r[0],
                    r[1],
                    r[2],
                    flags_in,
                    native,
                    native_flags & STATUS,
                    ours,
                    cpu.rflags() & STATUS
                ));
            }
        }
    }
    let shown: Vec<_> = failures.iter().take(40).collect();
    assert!(
        failures.is_empty(),
        "{} mismatches of {} cases:\n{shown:#?}",
        failures.len(),
        cases.len()
    );
}

#[test]
fn division_faults_are_divide_errors() {
    // div rcx with rcx = 0, and idiv of INT64_MIN by -1: #DE, rip at the
    // instruction, registers unchanged.
    for (bytes, rax, rcx, rdx) in [
        (&[0x48u8, 0xf7, 0xf1][..], 5u64, 0u64, 0u64),
        (&[0x48, 0xf7, 0xf9][..], 1 << 63, u64::MAX, u64::MAX),
        (&[0xf6, 0xf1][..], 0x1000, 2, 0),
    ] {
        let mut mem = vec![0u8; 0x2000];
        mem[CODE as usize..CODE as usize + bytes.len()].copy_from_slice(bytes);
        let mut bus = Flat(mem);
        let mut cpu = Cpu { rip: CODE, ..Cpu::default() };
        cpu.gpr[0] = rax;
        cpu.gpr[1] = rcx;
        cpu.gpr[2] = rdx;
        let exit = x64emu::run(&mut cpu, &mut bus, 1);
        assert_eq!(exit, Exit::Exception { vector: 0, error: 0, cr2: None }, "{bytes:x?}");
        assert_eq!((cpu.rip, cpu.gpr[0], cpu.gpr[2]), (CODE, rax, rdx));
    }
}

// ---- SSE floating point -----------------------------------------------------

/// The lanes an SSE case's operands are made of.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Lanes {
    Single,
    Double,
    Int32,
}

/// An SSE case: `xmm0 op= xmm1` (or with rax), under a random MXCSR (every
/// exception masked; rounding, DAZ, FZ and the flags random).
struct FpCase {
    text: &'static str,
    bytes: &'static [u8],
    lanes: Lanes,
    native: fn(&mut [u128; 2], &mut u64, &mut u32, &mut u64),
}

macro_rules! fp {
    ($text:literal, $lanes:expr, [$($b:expr),*]) => {
        FpCase {
            text: $text,
            bytes: &[$($b),*],
            lanes: $lanes,
            native: {
                fn f(x: &mut [u128; 2], rax: &mut u64, mxcsr: &mut u32, flags: &mut u64) {
                    let default = 0x1f80u32;
                    // SAFETY: the instruction reads and writes xmm0, xmm1,
                    // rax, MXCSR and RFLAGS only (all declared); MXCSR is
                    // put back to its default (every exception masked, so
                    // none traps) before the block ends; the flags pushed
                    // around it are the status flags.
                    unsafe {
                        core::arch::asm!(
                            "ldmxcsr [{m}]",
                            "movdqu xmm0, [{x}]",
                            "movdqu xmm1, [{x} + 16]",
                            "push {f}", "popfq", $text, "pushfq", "pop {f}",
                            "movdqu [{x}], xmm0",
                            "movdqu [{x} + 16], xmm1",
                            "stmxcsr [{m}]",
                            "ldmxcsr [{d}]",
                            m = in(reg) mxcsr as *mut u32,
                            x = in(reg) x.as_mut_ptr(),
                            d = in(reg) &default,
                            f = inout(reg) *flags,
                            inout("rax") *rax,
                            out("xmm0") _, out("xmm1") _,
                        )
                    }
                }
                f
            },
        }
    };
}

/// The four forms (PS, PD, SS, SD) of a 0F arithmetic opcode.
macro_rules! fp4 {
    ($ps:literal, $pd:literal, $ss:literal, $sd:literal, $op:expr) => {
        [
            fp!($ps, Lanes::Single, [0x0f, $op, 0xc1]),
            fp!($pd, Lanes::Double, [0x66, 0x0f, $op, 0xc1]),
            fp!($ss, Lanes::Single, [0xf3, 0x0f, $op, 0xc1]),
            fp!($sd, Lanes::Double, [0xf2, 0x0f, $op, 0xc1]),
        ]
    };
}

fn fp_cases() -> Vec<FpCase> {
    use Lanes::*;
    let mut v = Vec::new();
    v.extend(fp4!(
        "addps xmm0, xmm1",
        "addpd xmm0, xmm1",
        "addss xmm0, xmm1",
        "addsd xmm0, xmm1",
        0x58
    ));
    v.extend(fp4!(
        "subps xmm0, xmm1",
        "subpd xmm0, xmm1",
        "subss xmm0, xmm1",
        "subsd xmm0, xmm1",
        0x5c
    ));
    v.extend(fp4!(
        "mulps xmm0, xmm1",
        "mulpd xmm0, xmm1",
        "mulss xmm0, xmm1",
        "mulsd xmm0, xmm1",
        0x59
    ));
    v.extend(fp4!(
        "divps xmm0, xmm1",
        "divpd xmm0, xmm1",
        "divss xmm0, xmm1",
        "divsd xmm0, xmm1",
        0x5e
    ));
    v.extend(fp4!(
        "minps xmm0, xmm1",
        "minpd xmm0, xmm1",
        "minss xmm0, xmm1",
        "minsd xmm0, xmm1",
        0x5d
    ));
    v.extend(fp4!(
        "maxps xmm0, xmm1",
        "maxpd xmm0, xmm1",
        "maxss xmm0, xmm1",
        "maxsd xmm0, xmm1",
        0x5f
    ));
    v.extend(fp4!(
        "sqrtps xmm0, xmm1",
        "sqrtpd xmm0, xmm1",
        "sqrtss xmm0, xmm1",
        "sqrtsd xmm0, xmm1",
        0x51
    ));
    v.extend([
        fp!("cmpss xmm0, xmm1, 0", Single, [0xf3, 0x0f, 0xc2, 0xc1, 0]),
        fp!("cmpss xmm0, xmm1, 1", Single, [0xf3, 0x0f, 0xc2, 0xc1, 1]),
        fp!("cmpss xmm0, xmm1, 2", Single, [0xf3, 0x0f, 0xc2, 0xc1, 2]),
        fp!("cmpss xmm0, xmm1, 3", Single, [0xf3, 0x0f, 0xc2, 0xc1, 3]),
        fp!("cmpss xmm0, xmm1, 4", Single, [0xf3, 0x0f, 0xc2, 0xc1, 4]),
        fp!("cmpss xmm0, xmm1, 5", Single, [0xf3, 0x0f, 0xc2, 0xc1, 5]),
        fp!("cmpss xmm0, xmm1, 6", Single, [0xf3, 0x0f, 0xc2, 0xc1, 6]),
        fp!("cmpss xmm0, xmm1, 7", Single, [0xf3, 0x0f, 0xc2, 0xc1, 7]),
        fp!("cmpsd xmm0, xmm1, 1", Double, [0xf2, 0x0f, 0xc2, 0xc1, 1]),
        fp!("cmpsd xmm0, xmm1, 4", Double, [0xf2, 0x0f, 0xc2, 0xc1, 4]),
        fp!("cmpps xmm0, xmm1, 6", Single, [0x0f, 0xc2, 0xc1, 6]),
        fp!("cmppd xmm0, xmm1, 3", Double, [0x66, 0x0f, 0xc2, 0xc1, 3]),
        fp!("ucomiss xmm0, xmm1", Single, [0x0f, 0x2e, 0xc1]),
        fp!("comiss xmm0, xmm1", Single, [0x0f, 0x2f, 0xc1]),
        fp!("ucomisd xmm0, xmm1", Double, [0x66, 0x0f, 0x2e, 0xc1]),
        fp!("comisd xmm0, xmm1", Double, [0x66, 0x0f, 0x2f, 0xc1]),
        fp!("cvtsi2ss xmm0, eax", Single, [0xf3, 0x0f, 0x2a, 0xc0]),
        fp!("cvtsi2ss xmm0, rax", Single, [0xf3, 0x48, 0x0f, 0x2a, 0xc0]),
        fp!("cvtsi2sd xmm0, eax", Double, [0xf2, 0x0f, 0x2a, 0xc0]),
        fp!("cvtsi2sd xmm0, rax", Double, [0xf2, 0x48, 0x0f, 0x2a, 0xc0]),
        fp!("cvttss2si eax, xmm1", Single, [0xf3, 0x0f, 0x2c, 0xc1]),
        fp!("cvttss2si rax, xmm1", Single, [0xf3, 0x48, 0x0f, 0x2c, 0xc1]),
        fp!("cvtss2si eax, xmm1", Single, [0xf3, 0x0f, 0x2d, 0xc1]),
        fp!("cvtss2si rax, xmm1", Single, [0xf3, 0x48, 0x0f, 0x2d, 0xc1]),
        fp!("cvttsd2si eax, xmm1", Double, [0xf2, 0x0f, 0x2c, 0xc1]),
        fp!("cvttsd2si rax, xmm1", Double, [0xf2, 0x48, 0x0f, 0x2c, 0xc1]),
        fp!("cvtsd2si eax, xmm1", Double, [0xf2, 0x0f, 0x2d, 0xc1]),
        fp!("cvtsd2si rax, xmm1", Double, [0xf2, 0x48, 0x0f, 0x2d, 0xc1]),
        fp!("cvtss2sd xmm0, xmm1", Single, [0xf3, 0x0f, 0x5a, 0xc1]),
        fp!("cvtsd2ss xmm0, xmm1", Double, [0xf2, 0x0f, 0x5a, 0xc1]),
        fp!("cvtps2pd xmm0, xmm1", Single, [0x0f, 0x5a, 0xc1]),
        fp!("cvtpd2ps xmm0, xmm1", Double, [0x66, 0x0f, 0x5a, 0xc1]),
        fp!("cvtdq2ps xmm0, xmm1", Int32, [0x0f, 0x5b, 0xc1]),
        fp!("cvtps2dq xmm0, xmm1", Single, [0x66, 0x0f, 0x5b, 0xc1]),
        fp!("cvttps2dq xmm0, xmm1", Single, [0xf3, 0x0f, 0x5b, 0xc1]),
        fp!("cvttpd2dq xmm0, xmm1", Double, [0x66, 0x0f, 0xe6, 0xc1]),
        fp!("cvtpd2dq xmm0, xmm1", Double, [0xf2, 0x0f, 0xe6, 0xc1]),
        fp!("cvtdq2pd xmm0, xmm1", Int32, [0xf3, 0x0f, 0xe6, 0xc1]),
        // SSE3.
        fp!("movsldup xmm0, xmm1", Single, [0xf3, 0x0f, 0x12, 0xc1]),
        fp!("movshdup xmm0, xmm1", Single, [0xf3, 0x0f, 0x16, 0xc1]),
        fp!("movddup xmm0, xmm1", Double, [0xf2, 0x0f, 0x12, 0xc1]),
        fp!("haddps xmm0, xmm1", Single, [0xf2, 0x0f, 0x7c, 0xc1]),
        fp!("haddpd xmm0, xmm1", Double, [0x66, 0x0f, 0x7c, 0xc1]),
        fp!("hsubps xmm0, xmm1", Single, [0xf2, 0x0f, 0x7d, 0xc1]),
        fp!("hsubpd xmm0, xmm1", Double, [0x66, 0x0f, 0x7d, 0xc1]),
        fp!("addsubps xmm0, xmm1", Single, [0xf2, 0x0f, 0xd0, 0xc1]),
        fp!("addsubpd xmm0, xmm1", Double, [0x66, 0x0f, 0xd0, 0xc1]),
    ]);
    v
}

impl Rng {
    /// A binary32 or binary64 operand: the special values (zeros,
    /// denormals, the extremes, infinities, NaNs of both kinds), values
    /// near an integer type's limits, ordinary and random bit patterns;
    /// sometimes `near` (the other operand) nudged or negated, for
    /// cancellation and ties.
    fn float(&mut self, double: bool, near: u64) -> u64 {
        let (sign, emax, m) =
            if double { (1u64 << 63, 0x7ffu64, 52) } else { (1u64 << 31, 0xff, 23) };
        let bias = emax >> 1;
        let s = if self.next() & 1 == 0 { 0 } else { sign };
        let frac = self.next() & ((1 << m) - 1);
        let r = self.next() % 16;
        match r {
            0 => s,
            1 => s | (frac | 1),                            // denormal
            2 => s | (1 << m),                              // smallest normal
            3 => s | (emax << m),                           // infinity
            4 => s | (emax << m) | (frac | (1 << (m - 1))), // QNaN
            5 => s | (emax << m) | ((frac >> 1) | 1),       // SNaN
            6 => s | (((emax - 1) << m) | frac),            // huge
            // Near 2^31 and 2^63 (the integer conversions' limits).
            7 => s | ((bias + if self.next() & 1 == 0 { 31 } else { 63 }) << m) | (frac & 0xff),
            8 => s | ((bias + 30) << m) | ((1 << m) - 1 - (frac & 3)),
            9 => near ^ (self.next() & 3),
            10 => near ^ sign,
            11 => s | ((bias + (self.next() % 40)) << m) | (frac & !0xfff),
            12 => s | ((self.next() % 3) << m) | frac, // tiny
            _ => s | (((bias - 20 + self.next() % 40) << m) | frac),
        }
    }
}

#[test]
fn sse_floating_point_matches_the_processor() {
    let mut rng = Rng(0x2545_f491_4f6c_dd1d);
    let mut failures = Vec::new();
    let cases = fp_cases();
    for case in &cases {
        for _ in 0..4000 {
            let mut x = [0u128; 2];
            let (bits, n) = match case.lanes {
                Lanes::Single => (32, 4),
                Lanes::Double => (64, 2),
                Lanes::Int32 => (32, 4),
            };
            for k in 0..n {
                let a = match case.lanes {
                    Lanes::Int32 => rng.operand() & 0xffff_ffff,
                    l => rng.float(l == Lanes::Double, 0),
                };
                let b = match case.lanes {
                    Lanes::Int32 => rng.operand() & 0xffff_ffff,
                    l => rng.float(l == Lanes::Double, a),
                };
                x[0] |= u128::from(a) << (bits * k);
                x[1] |= u128::from(b) << (bits * k);
            }
            let rax = rng.operand();
            let mxcsr = 0x1f80
                | ((rng.next() as u32 & 3) << 13)
                | (if rng.next().is_multiple_of(4) { 1 << 6 } else { 0 })
                | (if rng.next().is_multiple_of(4) { 1 << 15 } else { 0 })
                | (rng.next() as u32 & 0x3f);
            let flags_in = (rng.next() & STATUS) | 0x202;
            let (mut nx, mut nrax, mut nmx, mut nfl) = (x, rax, mxcsr, flags_in);
            (case.native)(&mut nx, &mut nrax, &mut nmx, &mut nfl);

            let mut mem = vec![0u8; 0x2000];
            mem[CODE as usize..CODE as usize + case.bytes.len()].copy_from_slice(case.bytes);
            let mut bus = Flat(mem);
            let mut cpu = Cpu { rip: CODE, ..Cpu::default() };
            cpu.xmm[0] = x[0];
            cpu.xmm[1] = x[1];
            cpu.gpr[0] = rax;
            cpu.mxcsr = mxcsr;
            cpu.set_rflags(flags_in);
            let exit = x64emu::run(&mut cpu, &mut bus, 1);
            if exit != Exit::Budget
                || cpu.xmm[0] != nx[0]
                || cpu.gpr[0] != nrax
                || cpu.mxcsr != nmx
                || cpu.rflags() & STATUS != nfl & STATUS
            {
                failures.push(format!(
                    "{}: in xmm0={:#034x} xmm1={:#034x} rax={rax:#x} mxcsr={mxcsr:#x}: native \
                     xmm0={:#034x} rax={nrax:#x} mxcsr={nmx:#x} flags={:#x}; interpreted \
                     xmm0={:#034x} rax={:#x} mxcsr={:#x} flags={:#x} ({exit:?})",
                    case.text,
                    x[0],
                    x[1],
                    nx[0],
                    nfl & STATUS,
                    cpu.xmm[0],
                    cpu.gpr[0],
                    cpu.mxcsr,
                    cpu.rflags() & STATUS,
                ));
            }
        }
    }
    let shown: Vec<_> = failures.iter().take(40).collect();
    assert!(
        failures.is_empty(),
        "{} mismatches of {} cases:\n{shown:#?}",
        failures.len(),
        cases.len()
    );
}
