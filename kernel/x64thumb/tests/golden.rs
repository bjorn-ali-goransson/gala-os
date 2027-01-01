//! The encoder against an assembler: each form, its text as assembled by
//! llvm-mc (`-triple=thumbv8m.main-none-eabi`), and the halfwords that gave.
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

use x64thumb::t32::Alu::*;
use x64thumb::t32::Asm;
use x64thumb::t32::Cond::*;
use x64thumb::t32::Mem::*;
use x64thumb::t32::Op2::*;
use x64thumb::t32::Shift::*;

type Golden = (&'static str, fn(&mut Asm<'_>), &'static [u16]);

const fn g(text: &'static str, code: fn(&mut Asm<'_>), words: &'static [u16]) -> Golden {
    (text, code, words)
}

/// The flags wanted.
fn k<'a, 'b>(a: &'a mut Asm<'b>) -> &'a mut Asm<'b> {
    a.keep = true;
    a
}

#[rustfmt::skip]
const GOLDEN: &[Golden] = &[
    g("adds r0, r1, r2", |a| a.alu(Add, true, 0, 1, R(2)), &[0x1888]),
    g("add r8, r9", |a| a.alu(Add, false, 8, 8, R(9)), &[0x44c8]),
    g("add.w r0, r1, r2", |a| k(a).alu(Add, false, 0, 1, R(2)), &[0xeb01, 0x0002]),
    g("add.w r9, r10, r11, lsl #4", |a| a.alu(Add, false, 9, 10, S(11, Lsl, 4)), &[0xeb0a, 0x190b]),
    g("adds.w r9, r10, r11", |a| a.alu(Add, true, 9, 10, R(11)), &[0xeb1a, 0x090b]),
    g("adds r3, r4, #7", |a| a.alu(Add, true, 3, 4, I(7)), &[0x1de3]),
    g("adds r3, #255", |a| a.alu(Add, true, 3, 3, I(255)), &[0x33ff]),
    g("adds.w r3, r4, #255", |a| a.alu(Add, true, 3, 4, I(255)), &[0xf114, 0x03ff]),
    g("adds.w r3, r12, #0xff000000", |a| a.alu(Add, true, 3, 12, I(0xff00_0000)), &[0xf11c, 0x437f]),
    g("adds.w r3, r12, #0xff0", |a| a.alu(Add, true, 3, 12, I(0xff0)), &[0xf51c, 0x637f]),
    g("adds.w r3, r12, #0x1fe00000", |a| a.alu(Add, true, 3, 12, I(0x1fe0_0000)), &[0xf11c, 0x53ff]),
    g("subs r0, r1, r2", |a| a.alu(Sub, true, 0, 1, R(2)), &[0x1a88]),
    g("subs r5, r6, #1", |a| a.alu(Sub, true, 5, 6, I(1)), &[0x1e75]),
    g("subs r5, #100", |a| a.alu(Sub, true, 5, 5, I(100)), &[0x3d64]),
    g("subs.w r9, r9, #33", |a| a.alu(Sub, true, 9, 9, I(33)), &[0xf1b9, 0x0921]),
    g("adcs r1, r2", |a| a.alu(Adc, true, 1, 1, R(2)), &[0x4151]),
    g("adc r1, r2, #0", |a| k(a).alu(Adc, false, 1, 2, I(0)), &[0xf142, 0x0100]),
    g("adcs.w r10, r2, r3", |a| a.alu(Adc, true, 10, 2, R(3)), &[0xeb52, 0x0a03]),
    g("sbcs r1, r2", |a| a.alu(Sbc, true, 1, 1, R(2)), &[0x4191]),
    g("sbcs.w r1, r2, r3, lsr #17", |a| a.alu(Sbc, true, 1, 2, S(3, Lsr, 17)), &[0xeb72, 0x4153]),
    g("sbc r12, r2, #0x00ff00ff", |a| a.alu(Sbc, false, 12, 2, I(0xff_00ff)), &[0xf162, 0x1cff]),
    g("rsbs r1, r2, #0", |a| a.alu(Rsb, true, 1, 2, I(0)), &[0x4251]),
    g("rsb.w r1, r2, #32", |a| a.alu(Rsb, false, 1, 2, I(32)), &[0xf1c2, 0x0120]),
    g("subs r1, r3, r2", |a| a.alu(Rsb, true, 1, 2, R(3)), &[0x1a99]),
    g("ands r4, r5", |a| a.alu(And, true, 4, 4, R(5)), &[0x402c]),
    g("ands r4, r5", |a| a.alu(And, true, 4, 5, R(4)), &[0x402c]),
    g("and.w r4, r5, #0xff00ff00", |a| a.alu(And, false, 4, 5, I(0xff00_ff00)), &[0xf005, 0x24ff]),
    g("and.w r4, r5, #0x7f7f7f7f", |a| a.alu(And, false, 4, 5, I(0x7f7f_7f7f)), &[0xf005, 0x347f]),
    g("orrs r4, r5", |a| a.alu(Orr, true, 4, 4, R(5)), &[0x432c]),
    g("orrs.w r12, r3, r4, lsr #12", |a| a.alu(Orr, true, 12, 3, S(4, Lsr, 12)), &[0xea53, 0x3c14]),
    g("eors r4, r5", |a| a.alu(Eor, true, 4, 4, R(5)), &[0x406c]),
    g("eor.w r11, r4, r5, asr #31", |a| a.alu(Eor, false, 11, 4, S(5, Asr, 31)), &[0xea84, 0x7be5]),
    g("bics r4, r5", |a| a.alu(Bic, true, 4, 4, R(5)), &[0x43ac]),
    g("bic.w r4, r5, #0xff", |a| a.alu(Bic, false, 4, 5, I(0xff)), &[0xf025, 0x04ff]),
    g("orn r4, r5, r6", |a| a.alu(Orn, false, 4, 5, R(6)), &[0xea65, 0x0406]),
    g("cmp r1, r2", |a| a.cmp(1, R(2)), &[0x4291]),
    g("cmp r9, r2", |a| a.cmp(9, R(2)), &[0x4591]),
    g("cmp r2, r12", |a| a.cmp(2, R(12)), &[0x4562]),
    g("cmp r3, #200", |a| a.cmp(3, I(200)), &[0x2bc8]),
    g("cmp.w r3, #0xff0", |a| a.cmp(3, I(0xff0)), &[0xf5b3, 0x6f7f]),
    g("cmp.w r3, r4, lsl #24", |a| a.cmp(3, S(4, Lsl, 24)), &[0xebb3, 0x6f04]),
    g("cmn r1, r2", |a| a.cmn(1, R(2)), &[0x42d1]),
    g("cmn.w r1, #1", |a| a.cmn(1, I(1)), &[0xf111, 0x0f01]),
    g("tst r1, r2", |a| a.tst(1, R(2)), &[0x4211]),
    g("tst.w r1, #0x80000000", |a| a.tst(1, I(0x8000_0000)), &[0xf011, 0x4f00]),
    g("mov r1, r2", |a| a.mov(1, 2), &[0x4611]),
    g("mov r9, r2", |a| a.mov(9, 2), &[0x4691]),
    g("mvns r1, r2", |a| a.mvn(1, 2), &[0x43d1]),
    g("mvn.w r9, r2", |a| a.mvn(9, 2), &[0xea6f, 0x0902]),
    g("movs r1, #77", |a| a.imm(1, 77), &[0x214d]),
    g("mov.w r1, #77", |a| k(a).imm(1, 77), &[0xf04f, 0x014d]),
    g("mov.w r9, #0xff0", |a| a.imm(9, 0xff0), &[0xf44f, 0x697f]),
    g("mvn r2, #3", |a| a.imm(2, 0xffff_fffc), &[0xf06f, 0x0203]),
    g("movw r3, #0xabcd", |a| a.imm(3, 0xabcd), &[0xf64a, 0x33cd]),
    g("movw r11, #0x5678; movt r11, #0x1234", |a| a.imm(11, 0x1234_5678), &[0xf245, 0x6b78, 0xf2c1, 0x2b34]),
    g("addw r1, r2, #0xabc", |a| a.addw(1, 2, 0xabc), &[0xf602, 0x21bc]),
    g("subw r1, r2, #0xfff", |a| a.addw(1, 2, -0xfff), &[0xf6a2, 0x71ff]),
    g("subw r1, r2, #8", |a| a.addw(1, 2, -8), &[0xf2a2, 0x0108]),
    g("adds r1, r2, #5", |a| a.addw(1, 2, 5), &[0x1d51]),
    g("lsls r1, r2, #31", |a| a.shift(Lsl, true, 1, 2, 31), &[0x07d1]),
    g("lsrs r1, r2, #3", |a| a.shift(Lsr, true, 1, 2, 3), &[0x08d1]),
    g("asrs r1, r2, #3", |a| a.shift(Asr, true, 1, 2, 3), &[0x10d1]),
    g("lsl.w r9, r2, #24", |a| a.shift(Lsl, false, 9, 2, 24), &[0xea4f, 0x6902]),
    g("ror.w r1, r2, #7", |a| a.shift(Ror, false, 1, 2, 7), &[0xea4f, 0x11f2]),
    g("asrs.w r1, r12, #29", |a| a.shift(Asr, true, 1, 12, 29), &[0xea5f, 0x716c]),
    g("lsls r1, r2", |a| a.shift_by(Lsl, 1, 1, 2), &[0x4091]),
    g("lsr.w r1, r3, r2", |a| a.shift_by(Lsr, 1, 3, 2), &[0xfa23, 0xf102]),
    g("asr.w r9, r3, r2", |a| a.shift_by(Asr, 9, 3, 2), &[0xfa43, 0xf902]),
    g("rors r1, r2", |a| a.shift_by(Ror, 1, 1, 2), &[0x41d1]),
    g("ubfx r2, r10, #12, #3", |a| a.field(false, 2, 10, 12, 3), &[0xf3ca, 0x3202]),
    g("sbfx r12, r1, #7, #1", |a| a.field(true, 12, 1, 7, 1), &[0xf341, 0x1cc0]),
    g("bfi r3, r4, #8, #16", |a| a.insert(3, 4, 8, 16), &[0xf364, 0x2317]),
    g("uxtb r1, r2", |a| a.extend(false, false, 1, 2), &[0xb2d1]),
    g("uxth r1, r2", |a| a.extend(false, true, 1, 2), &[0xb291]),
    g("sxtb r1, r2", |a| a.extend(true, false, 1, 2), &[0xb251]),
    g("sxth r1, r2", |a| a.extend(true, true, 1, 2), &[0xb211]),
    g("uxtb.w r9, r2", |a| a.extend(false, false, 9, 2), &[0xfa5f, 0xf982]),
    g("uxth.w r9, r2", |a| a.extend(false, true, 9, 2), &[0xfa1f, 0xf982]),
    g("sxtb.w r1, r10", |a| a.extend(true, false, 1, 10), &[0xfa4f, 0xf18a]),
    g("sxth.w r9, r2", |a| a.extend(true, true, 9, 2), &[0xfa0f, 0xf982]),
    g("rev r1, r2", |a| a.rev(1, 2), &[0xba11]),
    g("rev.w r9, r2", |a| a.rev(9, 2), &[0xfa92, 0xf982]),
    g("mul r1, r2, r3", |a| a.mul(1, 2, 3), &[0xfb02, 0xf103]),
    g("mla r1, r2, r9, r4", |a| a.mla(1, 2, 9, 4), &[0xfb02, 0x4109]),
    g("umull r1, r2, r3, r4", |a| a.mull(false, 1, 2, 3, 4), &[0xfba3, 0x1204]),
    g("smull r9, r2, r3, r12", |a| a.mull(true, 9, 2, 3, 12), &[0xfb83, 0x920c]),
    g("umaal r1, r2, r3, r12", |a| a.umaal(1, 2, 3, 12), &[0xfbe3, 0x126c]),
    g("udiv r1, r2, r9", |a| a.udiv(1, 2, 9), &[0xfbb2, 0xf1f9]),
    g("sdiv r1, r2, r3", |a| a.sdiv(1, 2, 3), &[0xfb92, 0xf1f3]),
    g("mls r1, r2, r9, r4", |a| a.mls(1, 2, 9, 4), &[0xfb02, 0x4119]),
    g("ldr r1, [r2, #124]", |a| a.mem(Ldr, 1, 2, 124), &[0x6fd1]),
    g("ldr.w r1, [r2, #128]", |a| a.mem(Ldr, 1, 2, 128), &[0xf8d2, 0x1080]),
    g("ldr.w r9, [r2, #4095]", |a| a.mem(Ldr, 9, 2, 4095), &[0xf8d2, 0x9fff]),
    g("ldrb r1, [r2, #31]", |a| a.mem(Ldrb, 1, 2, 31), &[0x7fd1]),
    g("ldrb.w r1, [r2, #32]", |a| a.mem(Ldrb, 1, 2, 32), &[0xf892, 0x1020]),
    g("ldrh r1, [r2, #62]", |a| a.mem(Ldrh, 1, 2, 62), &[0x8fd1]),
    g("ldrh.w r1, [r2, #61]", |a| a.mem(Ldrh, 1, 2, 61), &[0xf8b2, 0x103d]),
    g("ldrsb.w r1, [r2, #1]", |a| a.mem(Ldrsb, 1, 2, 1), &[0xf992, 0x1001]),
    g("ldrsh.w r1, [r2]", |a| a.mem(Ldrsh, 1, 2, 0), &[0xf9b2, 0x1000]),
    g("str r1, [r2, #4]", |a| a.mem(Str, 1, 2, 4), &[0x6051]),
    g("str.w r10, [r2, #4]", |a| a.mem(Str, 10, 2, 4), &[0xf8c2, 0xa004]),
    g("strb r1, [r2, #4]", |a| a.mem(Strb, 1, 2, 4), &[0x7111]),
    g("strb.w r1, [r12, #4]", |a| a.mem(Strb, 1, 12, 4), &[0xf88c, 0x1004]),
    g("strh r1, [r2, #4]", |a| a.mem(Strh, 1, 2, 4), &[0x8091]),
    g("strh.w r1, [r12, #4]", |a| a.mem(Strh, 1, 12, 4), &[0xf8ac, 0x1004]),
    g("ldr r1, [r2, r3]", |a| a.mem_at(Ldr, 1, 2, 3), &[0x58d1]),
    g("ldrb r1, [r2, r3]", |a| a.mem_at(Ldrb, 1, 2, 3), &[0x5cd1]),
    g("ldrh r1, [r2, r3]", |a| a.mem_at(Ldrh, 1, 2, 3), &[0x5ad1]),
    g("ldrsb r1, [r2, r3]", |a| a.mem_at(Ldrsb, 1, 2, 3), &[0x56d1]),
    g("ldrsh r1, [r2, r3]", |a| a.mem_at(Ldrsh, 1, 2, 3), &[0x5ed1]),
    g("str r1, [r2, r3]", |a| a.mem_at(Str, 1, 2, 3), &[0x50d1]),
    g("strb r1, [r2, r3]", |a| a.mem_at(Strb, 1, 2, 3), &[0x54d1]),
    g("strh r1, [r2, r3]", |a| a.mem_at(Strh, 1, 2, 3), &[0x52d1]),
    g("ldr.w r1, [r12, r3]", |a| a.mem_at(Ldr, 1, 12, 3), &[0xf85c, 0x1003]),
    g("ldrsb.w r1, [r2, r12]", |a| a.mem_at(Ldrsb, 1, 2, 12), &[0xf912, 0x100c]),
    g("ldrsh.w r1, [r2, r12]", |a| a.mem_at(Ldrsh, 1, 2, 12), &[0xf932, 0x100c]),
    g("strb.w r10, [r2, r3]", |a| a.mem_at(Strb, 10, 2, 3), &[0xf802, 0xa003]),
    g("str.w r10, [r2, r3]", |a| a.mem_at(Str, 10, 2, 3), &[0xf842, 0xa003]),
    g("ldrd r1, r12, [r7, #120]", |a| a.pair(true, 1, 12, 7, 120), &[0xe9d7, 0x1c1e]),
    g("strd r0, r3, [r8, #1020]", |a| a.pair(false, 0, 3, 8, 1020), &[0xe9c8, 0x03ff]),
    g("ldm.w r8, {r0, r1, r9}", |a| a.many(true, 8, 0x203), &[0xe898, 0x0203]),
    g("stm.w r8, {r0, r1, r9}", |a| a.many(false, 8, 0x203), &[0xe888, 0x0203]),
    g("push.w {r4, r5, r11, lr}", |a| a.push(0x4830), &[0xe92d, 0x4830]),
    g("pop.w {r4, r5, r11, pc}", |a| a.pop(0x8830), &[0xe8bd, 0x8830]),
    g("it eq; moveq r1, r2", |a| { a.it(Eq, &[]); a.mov(1, 2) }, &[0xbf08, 0x4611]),
    g("it ls; cmpls r12, r1", |a| { a.it(Ls, &[]); a.cmp(12, R(1)) }, &[0xbf98, 0x458c]),
    g("ite lo; movlo r1, #1; movhs r1, #0", |a| { a.it(Lo, &[false]); a.imm(1, 1); a.imm(1, 0) }, &[0xbf34, 0x2101, 0x2100]),
    g("itte ne; addne r1, r2, r3; subne r1, #9; ldreq r1, [r2]", |a| { a.it(Ne, &[true, false]); a.alu(Add, false, 1, 2, R(3)); a.alu(Sub, false, 1, 1, I(9)); a.mem(Ldr, 1, 2, 0) }, &[0xbf1a, 0x18d1, 0x3909, 0x6811]),
    g("mrs r3, apsr", |a| a.mrs(3), &[0xf3ef, 0x8300]),
    g("msr apsr_nzcvq, r12", |a| a.msr(12), &[0xf38c, 0x8800]),
    g("bx r12", |a| a.bx(12), &[0x4760]),
    g("blx r3", |a| a.blx(3), &[0x4798]),
    g("b.n #-4", |a| a.b(0), &[0xe7fe]),
    g("b.n #100", |a| a.b(104), &[0xe032]),
    g("b.w #4000", |a| a.b(4004), &[0xf000, 0xbfd0]),
    g("b.w #-70000", |a| a.b(-69996), &[0xf7ee, 0xbf48]),
    g("b.w #9000000", |a| a.b(9_000_004), &[0xf095, 0x9a20]),
    g("b.w #100", |a| a.b_w(104), &[0xf000, 0xb832]),
    g("bl #-9000000", |a| a.bl(-8_999_996), &[0xf76a, 0xdde0]),
    g("bl #2000", |a| a.bl(2004), &[0xf000, 0xfbe8]),
    g("bne.w #1000", |a| { let s = a.b_if(Ne); a.lead(s, 1004) }, &[0xf040, 0x81f4]),
    g("bgt.w #1000000", |a| { let s = a.b_if(Gt); a.lead(s, 1_000_004) }, &[0xf334, 0xa920]),
    g("bls.n #4", |a| { let s = a.b_if_short(Ls); a.half(0xbf00); a.half(0xbf00); a.half(0xbf00); a.land_short(s) }, &[0xd902, 0xbf00, 0xbf00, 0xbf00]),
];

#[test]
fn golden() {
    for (text, code, words) in GOLDEN {
        let mut buf = [0u8; 64];
        let mut a = Asm::new(&mut buf);
        code(&mut a);
        assert!(!a.bad, "{text}");
        let n = a.at;
        let got: Vec<u16> = buf[..n].chunks(2).map(|b| u16::from_le_bytes([b[0], b[1]])).collect();
        assert_eq!(&got, words, "{text}: {got:04x?} for {words:04x?}");
    }
}

#[test]
fn modified_immediates() {
    // Every encoding, expanded as the manual says (ThumbExpandImm).
    let mut can = std::collections::HashSet::new();
    for i in 0..4096u32 {
        let b = i & 0xff;
        let v = match i >> 8 {
            0 => b,
            1 => b << 16 | b,
            2 => b << 24 | b << 8,
            3 => b * 0x0101_0101,
            _ => (b & 0x7f | 0x80).rotate_right(i >> 7),
        };
        can.insert(v);
        assert!(x64thumb::t32::modified(v).is_some(), "{v:x}");
    }
    let mut v = 1u32;
    for _ in 0..200_000 {
        v = v.wrapping_mul(0x5851_f42d).wrapping_add(0x1405_7b7f);
        for w in [v, v & 0xffff, v >> 20 << 4, v & 0xff00_ff00] {
            assert_eq!(x64thumb::t32::modified(w).is_some(), can.contains(&w), "{w:x}");
        }
    }
}
