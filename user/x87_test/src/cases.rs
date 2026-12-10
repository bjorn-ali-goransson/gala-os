// The cases x87_test runs (included by main.rs, and by the program that
// recorded `want.rs` on an x86-64 processor): a name, the control word,
// ST(1) and ST(0) before (sign-exponent, significand), 16 bytes of memory
// at [{m}], and the instruction(s). Each runs after FNINIT, FLDCW and two
// FLDs, with eax 0 (ZF and PF set); then LAHF, FNSAVE.
//
// `exact!` cases compare every bit; `approx!` cases (the transcendentals,
// which the SDM bounds to an error under one unit in the last place)
// compare their registers within one unit.

const ONE: (u16, u64) = (0x3fff, 0x8000_0000_0000_0000);
const TWO: (u16, u64) = (0x4000, 0x8000_0000_0000_0000);
const THREE: (u16, u64) = (0x4000, 0xc000_0000_0000_0000);
const TEN: (u16, u64) = (0x4002, 0xa000_0000_0000_0000);
const HALF: (u16, u64) = (0x3ffe, 0x8000_0000_0000_0000);
const THIRD: (u16, u64) = (0x3ffd, 0xaaaa_aaaa_aaaa_aaab);
const MINUS_ONE: (u16, u64) = (0xbfff, 0x8000_0000_0000_0000);
const MINUS_2_5: (u16, u64) = (0xc000, 0xa000_0000_0000_0000);
const ZERO: (u16, u64) = (0, 0);
const HUGE: (u16, u64) = (0x7000, 0x8000_0000_0000_0001);
const DENORMAL: (u16, u64) = (0, 0x4000_0000_0000_0000);
const QNAN: (u16, u64) = (0x7fff, 0xc000_0000_0000_0001);

x87_cases! {
    exact!("fld m32 denormal", 0x037f, ONE, TWO, 0x1, "fld dword ptr [{m}]");
    exact!("fld m64 snan", 0x037f, ONE, TWO, 0x7ff0_0000_0000_0001, "fld qword ptr [{m}]");
    exact!("fld m80 pseudo-denormal", 0x037f, ONE, TWO, 0x0000_8000_0000_0000_0001, "fld tbyte ptr [{m}]");
    exact!("fild m64", 0x037f, ONE, TWO, 0xffff_fee0_8e1f_bb35, "fild qword ptr [{m}]");
    exact!("fbld", 0x037f, ONE, TWO, 0x8012_3456_7890_1234_5678, "fbld tbyte ptr [{m}]");
    exact!("fst m32 rounds", 0x037f, ONE, THIRD, 0, "fst dword ptr [{m}]");
    exact!("fst m32 overflow", 0x037f, ONE, (0x4400, 1 << 63), 0, "fst dword ptr [{m}]");
    exact!("fst m64 tiny", 0x037f, ONE, (0x3bdb, 0xc000_0000_0000_0000), 0, "fst qword ptr [{m}]");
    exact!("fstp m32 unmasked overflow", 0x0377, ONE, (0x4400, 1 << 63), 0, "fstp dword ptr [{m}]");
    exact!("fist m16 out of range", 0x037f, ONE, (0x400f, 1 << 63), 0, "fist word ptr [{m}]");
    exact!("fistp m32 round down", 0x077f, ONE, MINUS_2_5, 0, "fistp dword ptr [{m}]");
    exact!("fisttp m64", 0x037f, ONE, (0xc000, 0xb000_0000_0000_0000), 0, "fisttp qword ptr [{m}]");
    exact!("fbstp", 0x037f, ONE, (0xc005, 0xc700_0000_0000_0000), 0, "fbstp tbyte ptr [{m}]");
    exact!("fadd pc24", 0x007f, ONE, (0x3fe7, 0xc000_0000_0000_0000), 0, "fadd st, st(1)");
    exact!("fadd round up", 0x0b7f, ONE, (0x3fbf, 0x8000_0000_0000_0001), 0, "fadd st, st(1)");
    exact!("fadd denormal pc53", 0x027f, (0, 0x1ba9_5541_58b0_1f66), (0, 0x1ba9_5541_58b0_1f67), 0, "fadd st, st(1)");
    exact!("fmul overflow", 0x037f, HUGE, HUGE, 0, "fmul st, st(1)");
    exact!("fmul unmasked overflow", 0x0377, HUGE, HUGE, 0, "fmul st, st(1)");
    exact!("fdiv by zero", 0x037f, ZERO, ONE, 0, "fdiv st, st(1)");
    exact!("fdiv zero by zero", 0x037f, ZERO, ZERO, 0, "fdiv st, st(1)");
    exact!("fdivr", 0x037f, TWO, THREE, 0, "fdivr st, st(1)");
    exact!("fdiv unmasked denormal", 0x037d, DENORMAL, ONE, 0, "fdiv st, st(1)");
    exact!("fsqrt", 0x037f, ONE, TWO, 0, "fsqrt");
    exact!("fsqrt negative", 0x037f, ONE, MINUS_ONE, 0, "fsqrt");
    exact!("fprem partial", 0x037f, ONE, (0x4063, 0xc90f_daa2_2168_c235), 0, "fprem");
    exact!("fprem1", 0x037f, THREE, TEN, 0, "fprem1");
    exact!("frndint", 0x037f, ONE, MINUS_2_5, 0, "frndint");
    exact!("fscale", 0x037f, THREE, THIRD, 0, "fscale");
    exact!("fxtract", 0x037f, ONE, (0xc002, 0xa000_0000_0000_0000), 0, "fxtract");
    exact!("fchs", 0x037f, ONE, TWO, 0, "fchs");
    exact!("fucom unordered", 0x037f, QNAN, ONE, 0, "fucom st(1)");
    exact!("fcom unordered", 0x037f, QNAN, ONE, 0, "fcom st(1)");
    exact!("fcomi", 0x037f, TWO, ONE, 0, "fcomi st, st(1)");
    exact!("fucomip unordered", 0x037f, QNAN, ONE, 0, "fucomip st, st(1)");
    exact!("ftst", 0x037f, ONE, MINUS_2_5, 0, "ftst");
    exact!("fxam denormal", 0x037f, ONE, DENORMAL, 0, "fxam");
    exact!("fxch", 0x037f, ONE, TWO, 0, "fxch st(1)");
    exact!("fcmovb", 0x037f, ONE, TWO, 0, "stc\nfcmovb st, st(1)");
    exact!("fldpi round down", 0x077f, ONE, TWO, 0, "fldpi");
    exact!("fldl2e round up", 0x0b7f, ONE, TWO, 0, "fldl2e");
    exact!("ffree", 0x037f, ONE, TWO, 0, "ffree st(1)");
    exact!("fincstp", 0x037f, ONE, TWO, 0, "fincstp");
    exact!("fiadd m16", 0x037f, ONE, ONE, 0xfffe, "fiadd word ptr [{m}]");
    exact!("ficom m32", 0x037f, ONE, ONE, 1, "ficom dword ptr [{m}]");
    exact!("stack underflow", 0x037f, ONE, TWO, 0, "fadd st, st(3)");
    exact!("stack overflow", 0x037f, ONE, TWO, 0,
        "fld st(0)\nfld st(0)\nfld st(0)\nfld st(0)\nfld st(0)\nfld st(0)\nfld st(0)");
    approx!("fsin", 0x037f, ONE, (0x3ffe, 0xc000_0000_0000_0000), 0, "fsin");
    approx!("fsin large", 0x037f, ONE, (0x4012, 0xf424_0000_0000_0000), 0, "fsin");
    approx!("fcos", 0x037f, ONE, (0x4002, 0xa800_0000_0000_0000), 0, "fcos");
    approx!("fptan", 0x037f, ONE, HALF, 0, "fptan");
    approx!("fsincos", 0x037f, ONE, (0x4005, 0xc800_0000_0000_0000), 0, "fsincos");
    approx!("fpatan", 0x037f, ONE, TWO, 0, "fpatan");
    approx!("fyl2x", 0x037f, THIRD, TEN, 0, "fyl2x");
    approx!("fyl2xp1", 0x037f, ONE, (0x3ffd, 0x8000_0000_0000_0000), 0, "fyl2xp1");
    approx!("f2xm1", 0x037f, ONE, HALF, 0, "f2xm1");
}
