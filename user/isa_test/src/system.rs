//! The string instructions with DF set and cleared, the status flags of
//! a few integer operations, CMPXCHG16B and CPUID's basic leaves.

use core::arch::asm;

use crate::fail;

struct Checks(u32);

impl Checks {
    fn eq(&mut self, name: &str, what: &str, got: u64, want: u64) {
        if got != want {
            fail(name, what, got.into(), want.into());
            self.0 += 1;
        }
    }
}

/// RFLAGS' status flags.
const STATUS: u64 = 0x8d5;
const CF: u64 = 0x01;
const PF: u64 = 0x04;
const AF: u64 = 0x10;
const ZF: u64 = 0x40;
const SF: u64 = 0x80;

#[repr(C, align(16))]
struct Pair([u64; 2]);

/// Runs the checks; the number that failed.
pub fn run() -> u32 {
    let mut c = Checks(0);

    // REP MOVSB backwards (DF set): an overlapping move up by two, as
    // memmove does it; RSI and RDI end one before where they stopped.
    let mut buf = *b"0123456789";
    let base = buf.as_mut_ptr();
    let (mut rsi, mut rdi, mut rcx) =
        (base.wrapping_add(7) as u64, base.wrapping_add(9) as u64, 8u64);
    // SAFETY: copies 8 bytes inside `buf` (from [0..8] to [2..10]); DF is
    // cleared again before the block ends.
    unsafe {
        asm!("std", "rep movsb", "cld", inout("rsi") rsi, inout("rdi") rdi, inout("rcx") rcx)
    };
    c.eq(
        "rep movsb df",
        "bytes",
        u64::from_le_bytes(buf[2..10].try_into().unwrap_or([0; 8])),
        u64::from_le_bytes(*b"01234567"),
    );
    c.eq("rep movsb df", "rsi", rsi, base.wrapping_sub(1) as u64);
    c.eq("rep movsb df", "rdi", rdi, base.wrapping_add(1) as u64);
    c.eq("rep movsb df", "rcx", rcx, 0);

    // REPNE SCASB: stops after the match, ZF set, RCX what is left.
    let hay = *b"abcxdef";
    let (mut rdi, mut rcx, flags): (u64, u64, u64);
    rdi = hay.as_ptr() as u64;
    rcx = 7;
    // SAFETY: reads at most `hay`'s 7 bytes.
    unsafe {
        asm!("repne scasb", "pushfq", "pop {f}", f = out(reg) flags,
            inout("rdi") rdi, inout("rcx") rcx, in("al") b'x')
    };
    c.eq("repne scasb", "rdi", rdi, hay.as_ptr() as u64 + 4);
    c.eq("repne scasb", "rcx", rcx, 3);
    c.eq("repne scasb", "zf", flags & ZF, ZF);

    // REPE CMPSB: stops after the first difference ('c' - 'x': CF, SF).
    let (a, b) = (*b"abcde", *b"abxde");
    let (mut rsi, mut rdi, mut rcx, flags): (u64, u64, u64, u64);
    rsi = a.as_ptr() as u64;
    rdi = b.as_ptr() as u64;
    rcx = 5;
    // SAFETY: reads at most 5 bytes of each.
    unsafe {
        asm!("repe cmpsb", "pushfq", "pop {f}", f = out(reg) flags,
            inout("rsi") rsi, inout("rdi") rdi, inout("rcx") rcx)
    };
    c.eq("repe cmpsb", "rcx", rcx, 2);
    c.eq("repe cmpsb", "rsi", rsi, a.as_ptr() as u64 + 3);
    c.eq("repe cmpsb", "rdi", rdi, b.as_ptr() as u64 + 3);
    c.eq("repe cmpsb", "flags", flags & STATUS, CF | SF | AF | PF);

    // REP STOSQ backwards.
    let mut q = [0u64; 4];
    let (mut rdi, mut rcx) = (q.as_mut_ptr().wrapping_add(3) as u64, 3u64);
    // SAFETY: writes q[1..4]; DF cleared again.
    unsafe {
        asm!("std", "rep stosq", "cld", inout("rdi") rdi, inout("rcx") rcx,
            in("rax") 0x0102_0304_0506_0708u64)
    };
    c.eq("rep stosq df", "q[0]", q[0], 0);
    c.eq("rep stosq df", "q[1]", q[1], 0x0102_0304_0506_0708);
    c.eq("rep stosq df", "q[3]", q[3], 0x0102_0304_0506_0708);
    c.eq("rep stosq df", "rdi", rdi, q.as_ptr() as u64);
    c.eq("rep stosq df", "rcx", rcx, 0);

    // Status flags: an add that carries out of every bit, a subtraction
    // that borrows.
    let flags: u64;
    // SAFETY: registers and flags only.
    unsafe {
        asm!("mov {r}, -1", "add {r}, 1", "pushfq", "pop {f}", r = out(reg) _, f = out(reg) flags)
    };
    c.eq("add -1+1", "flags", flags & STATUS, CF | PF | AF | ZF);
    let flags: u64;
    // SAFETY: registers and flags only.
    unsafe {
        asm!("xor {r:e}, {r:e}", "sub {r}, 1", "pushfq", "pop {f}", r = out(reg) _, f = out(reg) flags)
    };
    c.eq("sub 0-1", "flags", flags & STATUS, CF | PF | AF | SF);

    // CMPXCHG16B: a match stores RCX:RBX and sets ZF; a mismatch loads
    // RDX:RAX and clears it.
    let mut m = Pair([1, 2]);
    for (round, (expect_lo, expect_hi, zf, mem, out)) in
        [(1u64, 2u64, ZF, [3u64, 4u64], (1u64, 2u64)), (0, 0, 0, [3, 4], (3, 4))]
            .into_iter()
            .enumerate()
    {
        let (mut lo, mut hi, flags): (u64, u64, u64);
        lo = expect_lo;
        hi = expect_hi;
        // SAFETY: `m` is 16-byte aligned and ours; RBX (reserved by the
        // compiler) is swapped in and out around the instruction.
        unsafe {
            asm!(
                "xchg {b}, rbx",
                "lock cmpxchg16b [{m}]",
                "pushfq",
                "pop {f}",
                "xchg {b}, rbx",
                m = in(reg) m.0.as_mut_ptr(),
                b = inout(reg) 3u64 => _,
                f = out(reg) flags,
                inout("rax") lo,
                inout("rdx") hi,
                in("rcx") 4u64,
            )
        };
        let name = if round == 0 { "cmpxchg16b match" } else { "cmpxchg16b mismatch" };
        c.eq(name, "zf", flags & ZF, zf);
        c.eq(name, "mem lo", m.0[0], mem[0]);
        c.eq(name, "mem hi", m.0[1], mem[1]);
        c.eq(name, "rax", lo, out.0);
        c.eq(name, "rdx", hi, out.1);
    }

    // CPUID: leaf 0's highest leaf and a printable vendor; leaf 1's SSE
    // and SSE2 (x86-64 has them), CX8 and CMPXCHG16B (used above).
    let l0 = core::arch::x86_64::__cpuid(0);
    c.eq("cpuid 0", "max leaf >= 1", u64::from(l0.eax >= 1), 1);
    let printable = [l0.ebx, l0.edx, l0.ecx]
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .all(|b| (0x20..0x7f).contains(&b));
    c.eq("cpuid 0", "vendor printable", u64::from(printable), 1);
    let l1 = core::arch::x86_64::__cpuid(1);
    c.eq("cpuid 1", "edx sse sse2 cx8", u64::from(l1.edx & 0x0600_0100), 0x0600_0100);
    c.eq("cpuid 1", "ecx cx16", u64::from(l1.ecx & (1 << 13)), 1 << 13);
    c.0
}
