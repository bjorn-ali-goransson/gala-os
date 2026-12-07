//! SSE/SSE2 floating point and SSE3: each case runs one instruction on xmm0,
//! xmm1 and rax under a given MXCSR (every exception masked) and checks
//! xmm0, rax, MXCSR (the flags it raised) and, where the instruction sets
//! them, the status flags. The expected values are the processor's.

use core::arch::asm;

type Run = fn(&mut [u128; 2], &mut u64, &mut u32, &mut u64);

macro_rules! op {
    ($text:literal) => {{
        fn f(x: &mut [u128; 2], rax: &mut u64, mxcsr: &mut u32, flags: &mut u64) {
            let default = RN;
            // SAFETY: the instruction reads and writes xmm0, xmm1, rax,
            // MXCSR and RFLAGS only (all declared); MXCSR is back at its
            // default before the block ends; the flags pushed around it
            // are the status flags.
            unsafe {
                asm!(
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
        f as Run
    }};
}

/// MXCSR: every exception masked, the four rounding modes.
const RN: u32 = 0x1f80;
const RD: u32 = 0x3f80;
const RU: u32 = 0x5f80;
const RZ: u32 = 0x7f80;
const DAZ: u32 = 0x40;
const FTZ: u32 = 0x8000;
/// MXCSR's exception flags.
const IE: u32 = 0x01;
const DE: u32 = 0x02;
const ZE: u32 = 0x04;
const OE: u32 = 0x08;
const UE: u32 = 0x10;
const PE: u32 = 0x20;
/// RFLAGS: the status flags, all set on the way in.
const STATUS: u64 = 0x8d5;
const CF: u64 = 0x01;
const PF: u64 = 0x04;
const ZF: u64 = 0x40;

/// What stays in xmm0's upper half across a scalar double operation.
const HIGH: u128 = 0x1122_3344_5566_7788 << 64;

// binary64 values.
const ONE: u128 = 0x3ff0_0000_0000_0000;
const MINUS_ONE: u128 = 0xbff0_0000_0000_0000;
const TWO: u128 = 0x4000_0000_0000_0000;
const THREE: u128 = 0x4008_0000_0000_0000;
const HALF: u128 = 0x3fe0_0000_0000_0000;
const INF: u128 = 0x7ff0_0000_0000_0000;
const MAX: u128 = 0x7fef_ffff_ffff_ffff;
const MIN_NORMAL: u128 = 0x0010_0000_0000_0000;
const INDEFINITE: u128 = 0xfff8_0000_0000_0000;
const NEG_ZERO: u128 = 0x8000_0000_0000_0000;

/// Memory operands' bytes: 0, 1, 2, ...
static BYTES: [u8; 32] = {
    let mut b = [0u8; 32];
    let mut k = 0;
    while k < 32 {
        b[k] = k as u8;
        k += 1;
    }
    b
};

struct Case {
    name: &'static str,
    run: Run,
    a: u128,
    b: u128,
    rax: u64,
    mxcsr: u32,
    /// xmm0, rax and MXCSR afterwards.
    x: u128,
    out_rax: Option<u64>,
    out_mxcsr: u32,
    /// The status flags afterwards (None: not compared).
    flags: Option<u64>,
}

#[allow(clippy::too_many_arguments)]
const fn c(
    name: &'static str,
    run: Run,
    a: u128,
    b: u128,
    mxcsr: u32,
    x: u128,
    raised: u32,
) -> Case {
    Case {
        name,
        run,
        a,
        b,
        rax: 0,
        mxcsr,
        x,
        out_rax: None,
        out_mxcsr: mxcsr | raised,
        flags: None,
    }
}

fn cases() -> [Case; 56] {
    let divsd = op!("divsd xmm0, xmm1");
    let addsd = op!("addsd xmm0, xmm1");
    let mulsd = op!("mulsd xmm0, xmm1");
    let sqrtsd = op!("sqrtsd xmm0, xmm1");
    let minsd = op!("minsd xmm0, xmm1");
    let maxsd = op!("maxsd xmm0, xmm1");
    let cvtsd2ss = op!("cvtsd2ss xmm0, xmm1");
    let ucomisd = op!("ucomisd xmm0, xmm1");
    let comisd = op!("comisd xmm0, xmm1");
    let cvttsd2si32 = op!("cvttsd2si eax, xmm1");
    let cvtsd2si32 = op!("cvtsd2si eax, xmm1");
    let cvtsd2si64 = op!("cvtsd2si rax, xmm1");
    let cvtsi2ss32 = op!("cvtsi2ss xmm0, eax");
    let ints = [
        Case {
            rax: u64::MAX,
            out_rax: Some(0x8000_0000),
            ..c("cvttsd2si 2.9e9", cvttsd2si32, 0, 0x41e5_9b4f_a000_0000, RN, 0, IE)
        },
        Case {
            rax: u64::MAX,
            out_rax: Some(2),
            ..c("cvtsd2si 2.5 nearest", cvtsd2si32, 0, 0x4004_0000_0000_0000, RN, 0, PE)
        },
        Case {
            rax: u64::MAX,
            out_rax: Some(3),
            ..c("cvtsd2si 2.5 up", cvtsd2si32, 0, 0x4004_0000_0000_0000, RU, 0, PE)
        },
        Case {
            out_rax: Some((-2i64) as u64),
            ..c("cvtsd2si -1.5 nearest", cvtsd2si64, 0, 0xbff8_0000_0000_0000, RN, 0, PE)
        },
        Case {
            rax: 16_777_217,
            out_rax: Some(16_777_217),
            ..c("cvtsi2ss 2^24+1 nearest", cvtsi2ss32, HIGH, 0, RN, HIGH | 0x4b80_0000, PE)
        },
        Case {
            rax: 16_777_217,
            out_rax: Some(16_777_217),
            ..c("cvtsi2ss 2^24+1 up", cvtsi2ss32, HIGH, 0, RU, HIGH | 0x4b80_0001, PE)
        },
    ];
    let cmp = [
        Case {
            flags: Some(ZF | PF | CF),
            ..c("ucomisd 1, QNaN", ucomisd, ONE, INDEFINITE, RN, ONE, 0)
        },
        Case {
            flags: Some(ZF | PF | CF),
            ..c("comisd 1, QNaN", comisd, ONE, INDEFINITE, RN, ONE, IE)
        },
        Case { flags: Some(CF), ..c("ucomisd 1, 2", ucomisd, ONE, TWO, RN, ONE, 0) },
        Case { flags: Some(0), ..c("ucomisd 2, 1", ucomisd, TWO, ONE, RN, TWO, 0) },
        Case { flags: Some(ZF), ..c("ucomisd -0, 0", ucomisd, NEG_ZERO, 0, RN, NEG_ZERO, 0) },
    ];
    let [i0, i1, i2, i3, i4, i5] = ints;
    let [c0, c1, c2, c3, c4] = cmp;
    [
        // Rounding of 1/3 and -1/3 in each mode.
        c("divsd 1/3 nearest", divsd, HIGH | ONE, THREE, RN, HIGH | 0x3fd5_5555_5555_5555, PE),
        c("divsd 1/3 up", divsd, HIGH | ONE, THREE, RU, HIGH | 0x3fd5_5555_5555_5556, PE),
        c("divsd 1/3 down", divsd, HIGH | ONE, THREE, RD, HIGH | 0x3fd5_5555_5555_5555, PE),
        c("divsd 1/3 toward zero", divsd, HIGH | ONE, THREE, RZ, HIGH | 0x3fd5_5555_5555_5555, PE),
        c("divsd -1/3 down", divsd, MINUS_ONE, THREE, RD, 0xbfd5_5555_5555_5556, PE),
        c("divsd -1/3 up", divsd, MINUS_ONE, THREE, RU, 0xbfd5_5555_5555_5555, PE),
        // Division by zero, invalid operations.
        c("divsd 1/0", divsd, ONE, 0, RN, INF, ZE),
        c("divsd 0/0", divsd, 0, 0, RN, INDEFINITE, IE),
        c("sqrtsd 2", sqrtsd, HIGH, TWO, RN, HIGH | 0x3ff6_a09e_667f_3bcd, PE),
        c("sqrtsd 4", sqrtsd, 0, 0x4010_0000_0000_0000, RN, TWO, 0),
        c("sqrtsd -1", sqrtsd, 0, MINUS_ONE, RN, INDEFINITE, IE),
        // Overflow by rounding mode.
        c("addsd max+max nearest", addsd, MAX, MAX, RN, INF, OE | PE),
        c("addsd max+max toward zero", addsd, MAX, MAX, RZ, MAX, OE | PE),
        c("addsd -max-max up", addsd, MAX | NEG_ZERO, MAX | NEG_ZERO, RU, MAX | NEG_ZERO, OE | PE),
        // Underflow: tiny and inexact, tiny and exact, FTZ, denormals.
        c("mulsd tiny inexact", mulsd, MIN_NORMAL | 1, HALF, RN, 0x0008_0000_0000_0000, UE | PE),
        c("mulsd tiny exact", mulsd, MIN_NORMAL, HALF, RN, 0x0008_0000_0000_0000, 0),
        c("mulsd tiny exact ftz", mulsd, MIN_NORMAL, HALF, RN | FTZ, 0, UE | PE),
        c("addsd denormal", addsd, 1, 0, RN, 1, DE),
        c("addsd denormal daz", addsd, 1, 0, RN | DAZ, 0, 0),
        c("mulsd denormal*2 daz", mulsd, 3, TWO, RN | DAZ, 0, 0),
        // NaNs: the first operand's, made quiet; SNaN raises IE.
        c(
            "addsd SNaN+QNaN",
            addsd,
            0x7ff0_0000_0000_0005,
            0x7ff8_0000_0000_0001,
            RN,
            0x7ff8_0000_0000_0005,
            IE,
        ),
        c("addsd 1+QNaN", addsd, ONE, 0xfff8_0000_0000_0007, RN, 0xfff8_0000_0000_0007, 0),
        c("addsd 1+SNaN", addsd, ONE, 0x7ff0_0000_0000_0009, RN, 0x7ff8_0000_0000_0009, IE),
        // Exact zero sums: +0, but -0 rounding down.
        c("addsd 1-1 nearest", addsd, ONE, MINUS_ONE, RN, 0, 0),
        c("addsd 1-1 down", addsd, ONE, MINUS_ONE, RD, NEG_ZERO, 0),
        // MIN/MAX: the second operand for a NaN (IE even for a QNaN) and
        // for two zeros.
        c("minsd QNaN,1", minsd, INDEFINITE, ONE, RN, ONE, IE),
        c("maxsd -0,+0", maxsd, NEG_ZERO, 0, RN, 0, 0),
        c("minsd +0,-0", minsd, 0, NEG_ZERO, RN, NEG_ZERO, 0),
        c("maxsd 1,2", maxsd, ONE, TWO, RN, TWO, 0),
        // Narrowing and widening.
        c("cvtsd2ss 1e300 nearest", cvtsd2ss, 0, 0x7e37_e43c_8800_759c, RN, 0x7f80_0000, OE | PE),
        c(
            "cvtsd2ss 1e300 toward zero",
            cvtsd2ss,
            0,
            0x7e37_e43c_8800_759c,
            RZ,
            0x7f7f_ffff,
            OE | PE,
        ),
        c(
            "cvtss2sd SNaN",
            op!("cvtss2sd xmm0, xmm1"),
            0,
            0x7f80_0001,
            RN,
            0x7ff8_0000_2000_0000,
            IE,
        ),
        // Comparisons: all ones or zeros per lane.
        c("cmpsd nle QNaN", op!("cmpsd xmm0, xmm1, 6"), ONE, INDEFINITE, RN, u64::MAX as u128, IE),
        c("cmpsd unord QNaN", op!("cmpsd xmm0, xmm1, 3"), ONE, INDEFINITE, RN, u64::MAX as u128, 0),
        c(
            "cmpps lt",
            op!("cmpps xmm0, xmm1, 1"),
            0xc080_0000_4040_0000_4000_0000_3f80_0000,
            0x3f80_0000_3f00_0000_4000_0000_4000_0000,
            RN,
            0xffff_ffff_0000_0000_0000_0000_ffff_ffff,
            0,
        ),
        // Packed arithmetic and logic.
        c(
            "addps",
            op!("addps xmm0, xmm1"),
            0x3f00_0000_4040_0000_4000_0000_3f80_0000,
            0x3f80_0000_3f80_0000_3f80_0000_3f80_0000,
            RN,
            0x3fc0_0000_4080_0000_4040_0000_4000_0000,
            0,
        ),
        c(
            "sqrtps",
            op!("sqrtps xmm0, xmm1"),
            0,
            0x8000_0000_4000_0000_4180_0000_4080_0000,
            RN,
            0x8000_0000_3fb5_04f3_4080_0000_4000_0000,
            PE,
        ),
        c(
            "andpd abs",
            op!("andpd xmm0, xmm1"),
            0x7fff_ffff_ffff_ffff_7fff_ffff_ffff_ffff,
            (0x4004_0000_0000_0000 << 64) | 0xc004_0000_0000_0000,
            RN,
            (0x4004_0000_0000_0000 << 64) | 0x4004_0000_0000_0000,
            0,
        ),
        c(
            "cvttpd2dq",
            op!("cvttpd2dq xmm0, xmm1"),
            u128::MAX,
            (0xbff8_0000_0000_0000 << 64) | 0x4004_0000_0000_0000,
            RN,
            0xffff_ffff_0000_0002,
            PE,
        ),
        // SSE3 (the interpreter does not claim it in CPUID while FISTTP,
        // its x87 part, is missing; Rust's and MSVC's x64 code uses it
        // without asking).
        c(
            "haddps",
            op!("haddps xmm0, xmm1"),
            0x4080_0000_4040_0000_4000_0000_3f80_0000,
            0x4100_0000_40e0_0000_40c0_0000_40a0_0000,
            RN,
            0x4170_0000_4130_0000_40e0_0000_4040_0000,
            0,
        ),
        c(
            "hsubpd",
            op!("hsubpd xmm0, xmm1"),
            (ONE << 64) | THREE,
            (HALF << 64) | TWO,
            RN,
            (0x3ff8_0000_0000_0000 << 64) | TWO,
            0,
        ),
        c(
            "addsubps",
            op!("addsubps xmm0, xmm1"),
            0x4080_0000_4040_0000_4000_0000_3f80_0000,
            0x3f80_0000_3f80_0000_3f80_0000_3f80_0000,
            RN,
            0x40a0_0000_4000_0000_4040_0000_0000_0000,
            0,
        ),
        c(
            "movshdup",
            op!("movshdup xmm0, xmm1"),
            0,
            0x4444_4444_3333_3333_2222_2222_1111_1111,
            RN,
            0x4444_4444_4444_4444_2222_2222_2222_2222,
            0,
        ),
        Case {
            rax: core::ptr::addr_of!(BYTES) as u64,
            ..c(
                "movddup m64",
                op!("movddup xmm0, qword ptr [rax]"),
                u128::MAX,
                0,
                RN,
                0x0706_0504_0302_0100_0706_0504_0302_0100,
                0,
            )
        },
        Case {
            rax: core::ptr::addr_of!(BYTES) as u64 + 1,
            ..c(
                "lddqu unaligned",
                op!("lddqu xmm0, [rax]"),
                0,
                0,
                RN,
                0x100f_0e0d_0c0b_0a09_0807_0605_0403_0201,
                0,
            )
        },
        i0,
        i1,
        i2,
        i3,
        i4,
        i5,
        c0,
        c1,
        c2,
        c3,
        c4,
    ]
}

/// Runs the cases; the number that failed.
pub fn run() -> u32 {
    let mut failures = 0;
    for k in cases() {
        let mut x = [k.a, k.b];
        let (mut rax, mut mxcsr, mut flags) = (k.rax, k.mxcsr, 0x202 | STATUS);
        (k.run)(&mut x, &mut rax, &mut mxcsr, &mut flags);
        let mut ok = true;
        if x[0] != k.x {
            crate::fail(k.name, "xmm0", x[0], k.x);
            ok = false;
        }
        if let Some(want) = k.out_rax
            && rax != want
        {
            crate::fail(k.name, "rax", rax.into(), want.into());
            ok = false;
        }
        if mxcsr != k.out_mxcsr {
            crate::fail(k.name, "mxcsr", mxcsr.into(), k.out_mxcsr.into());
            ok = false;
        }
        if let Some(want) = k.flags
            && flags & STATUS != want
        {
            crate::fail(k.name, "rflags", (flags & STATUS).into(), want.into());
            ok = false;
        }
        if !ok {
            failures += 1;
        }
    }
    failures
}
