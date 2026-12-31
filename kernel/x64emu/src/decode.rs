//! The instruction decoder: 64-bit mode's encoding and compatibility
//! mode's (32-bit code, a WOW64 thread's: `decode32`) from the Intel SDM
//! Volume 2 (chapter 2, "Instruction Format", and Appendix A, the opcode
//! maps) and the AMD64 APM Volume 3. It finds an instruction's length and
//! its parts (prefixes, REX, opcode map and byte, ModRM, SIB, displacement,
//! immediates); what each instruction does is `exec`'s.
//!
//! What compatibility mode changes (SDM Vol. 1 3.6 and Vol. 2 2.2.1, the
//! one-byte map's i64/o64 marks): no REX (40-4F are INC and DEC), the
//! default address size 32 (67 makes it 16, with the 16-bit ModRM forms
//! of SDM Vol. 2 table 2-1), mod 00 rm 101 an absolute disp32 rather than
//! RIP-relative, PUSH/POP/CALL/RET 32 bits wide, the opcodes 64-bit mode
//! made invalid valid again (PUSH/POP of segment registers, PUSHA/POPA,
//! the BCD adjustments, BOUND, ARPL, far CALL/JMP with an immediate
//! pointer, INTO), and C4/C5/62 a VEX or EVEX prefix only when the next
//! byte's top two bits are set (LES, LDS and BOUND otherwise).
//!
//! The lengths are checked against GNU objdump over gala's own x64 and
//! x86 binaries (`cargo xtask x64emu-decode-check`), never Microsoft's.

/// The opcode map an instruction's opcode byte belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Map {
    /// The one-byte map.
    Primary,
    /// 0F xx.
    M0F,
    /// 0F 38 xx.
    M0F38,
    /// 0F 3A xx.
    M0F3A,
    /// VEX- or EVEX-encoded (decoded for its length; not executed).
    Vex,
}

/// Prefix bits (`Insn::pfx`).
pub const LOCK: u8 = 1;
/// 66: operand size (or an SSE instruction's mandatory prefix).
pub const OPSIZE: u8 = 2;
/// 67: 32-bit addressing.
pub const ADDRSIZE: u8 = 4;

/// The segment override that matters in 64-bit mode (FS, GS); the others
/// are ignored there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seg {
    None,
    Fs,
    Gs,
}

/// Base register "RIP" in `Mem::base`.
pub const RIP: u8 = 16;
/// No register in `Mem::base` or `Mem::index`.
pub const NONE: u8 = 0xff;

/// A memory operand: `base + index * scale + disp` (RIP-relative: from
/// the next instruction's address).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mem {
    pub base: u8,
    pub index: u8,
    pub scale: u8,
    pub disp: i32,
    /// 67 in 64-bit mode, or compatibility mode's default: the address
    /// is truncated to 32 bits.
    pub addr32: bool,
    /// 67 in compatibility mode: 16-bit addressing (`base` and `index`
    /// from SDM Vol. 2 table 2-1, the address truncated to 16 bits).
    pub addr16: bool,
}

/// One decoded instruction.
#[derive(Clone, Copy, Debug)]
pub struct Insn {
    pub len: u8,
    pub map: Map,
    pub op: u8,
    /// `LOCK`, `OPSIZE`, `ADDRSIZE`.
    pub pfx: u8,
    /// The last of F2/F3 (REPNE/REP, or an SSE mandatory prefix), 0 if none.
    pub rep: u8,
    pub seg: Seg,
    /// The REX byte (0x40..0x4f), 0 if none.
    pub rex: u8,
    pub has_modrm: bool,
    /// mod, reg and rm as encoded (no REX bits).
    pub modrm: u8,
    pub mem: Option<Mem>,
    pub imm: u64,
    /// ENTER's second immediate (the nesting level).
    pub imm2: u8,
    /// Decoded as compatibility mode's (32-bit code, `decode32`).
    pub m32: bool,
}

impl Insn {
    pub fn rex_w(&self) -> bool {
        self.rex & 8 != 0
    }
    /// ModRM.reg with REX.R.
    pub fn reg(&self) -> u8 {
        ((self.modrm >> 3) & 7) | ((self.rex & 4) << 1)
    }
    /// ModRM.reg as encoded (a group's operation).
    pub fn ext(&self) -> u8 {
        (self.modrm >> 3) & 7
    }
    /// ModRM.rm with REX.B (a register operand, mod = 3).
    pub fn rm(&self) -> u8 {
        (self.modrm & 7) | ((self.rex & 1) << 3)
    }
    /// The low three bits of the opcode with REX.B (push/pop/mov/xchg/bswap r).
    pub fn op_reg(&self) -> u8 {
        (self.op & 7) | ((self.rex & 1) << 3)
    }
    /// Operand size in bytes for an instruction with 16/32/64 forms
    /// (REX.W, then 66, else 32).
    pub fn osize(&self) -> u8 {
        if self.rex_w() {
            8
        } else if self.pfx & OPSIZE != 0 {
            2
        } else {
            4
        }
    }
    /// Operand size of instructions that default to 64 bits (push, pop,
    /// near branches): 66 makes them 16. In compatibility mode they are
    /// 32 bits (16 with 66).
    pub fn osize64(&self) -> u8 {
        if self.pfx & OPSIZE != 0 && !self.rex_w() {
            2
        } else if self.m32 {
            4
        } else {
            8
        }
    }
    /// The address size in bytes: 8, or 4 with 67; in compatibility mode
    /// 4, or 2 with 67.
    pub fn asize(&self) -> u8 {
        match (self.m32, self.pfx & ADDRSIZE != 0) {
            (false, false) => 8,
            (false, true) | (true, false) => 4,
            (true, true) => 2,
        }
    }
}

/// Why an instruction does not decode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// Not an instruction in 64-bit mode (#UD).
    Invalid,
    /// More bytes than the slice holds are needed (the first missing one
    /// is at this offset): a fetch fault there, or #GP past 15 bytes.
    Truncated(usize),
}

/// The longest instruction (SDM Vol. 2, 2.3.11): longer ones are #GP.
pub const MAX_LEN: usize = 15;

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn byte(&mut self) -> Result<u8, DecodeError> {
        if self.at >= MAX_LEN {
            return Err(DecodeError::Truncated(MAX_LEN));
        }
        let v = *self.b.get(self.at).ok_or(DecodeError::Truncated(self.at))?;
        self.at += 1;
        Ok(v)
    }
    /// A little-endian value of `n` bytes, sign-extended to 64 bits.
    fn signed(&mut self, n: usize) -> Result<u64, DecodeError> {
        // Nearly always all of them are there.
        if self.at + n <= MAX_LEN
            && let Some(b) = self.b.get(self.at..self.at + n)
        {
            let v = match *b {
                [] => 0,
                [a] => a as i8 as i32,
                [a, b] => i16::from_le_bytes([a, b]).into(),
                [a, b, c, d] => i32::from_le_bytes([a, b, c, d]),
                [a, b, c, d, e, f, g, h] => {
                    self.at += 8;
                    return Ok(u64::from_le_bytes([a, b, c, d, e, f, g, h]));
                }
                _ => return Err(DecodeError::Invalid),
            };
            self.at += n;
            return Ok(i64::from(v) as u64);
        }
        let mut v: u64 = 0;
        for i in 0..n {
            v |= u64::from(self.byte()?) << (8 * i);
        }
        let shift = 64 - 8 * n as u32;
        Ok((((v << shift) as i64) >> shift) as u64)
    }
}

/// The immediate an opcode takes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Imm {
    None,
    B,
    /// 16 bits.
    W,
    /// 16 or 32 bits (by operand size), sign-extended.
    Z,
    /// 16, 32 or 64 bits (MOV r, imm).
    V,
    /// A memory offset of the address size (MOV moffs).
    Moffs,
    /// ENTER: 16 + 8.
    Enter,
    /// A far pointer (compatibility mode's far CALL/JMP): an offset of
    /// the operand size, then a 16-bit selector.
    Ptr,
}

/// One-byte map: (has ModRM, immediate), or None if invalid in 64-bit
/// mode. F6/F7's TEST immediate depends on ModRM.reg (handled by the
/// caller).
fn primary(op: u8) -> Option<(bool, Imm)> {
    use Imm::*;
    Some(match op {
        0x00..=0x3f => match op & 7 {
            0..=3 => (true, None),
            4 => (false, B),
            5 => (false, Z),
            // 06/07/0E/16/17/1E/1F/27/2F/37/3F are invalid in 64-bit mode
            // (26/2E/36/3E are prefixes, consumed before).
            _ => return Option::None,
        },
        0x50..=0x5f => (false, None),
        0x63 => (true, None),
        0x68 => (false, Z),
        0x69 => (true, Z),
        0x6a => (false, B),
        0x6b => (true, B),
        0x6c..=0x6f => (false, None),
        0x70..=0x7f => (false, B),
        0x80 | 0x83 => (true, B),
        0x81 => (true, Z),
        0x84..=0x8f => (true, None),
        0x90..=0x99 => (false, None),
        0x9b..=0x9f => (false, None),
        0xa0..=0xa3 => (false, Moffs),
        0xa4..=0xa7 => (false, None),
        0xa8 => (false, B),
        0xa9 => (false, Z),
        0xaa..=0xaf => (false, None),
        0xb0..=0xb7 => (false, B),
        0xb8..=0xbf => (false, V),
        0xc0 | 0xc1 => (true, B),
        0xc2 => (false, W),
        0xc3 => (false, None),
        0xc6 => (true, B),
        0xc7 => (true, Z),
        0xc8 => (false, Enter),
        0xc9 => (false, None),
        0xca => (false, W),
        0xcb | 0xcc => (false, None),
        0xcd => (false, B),
        0xcf => (false, None),
        0xd0..=0xd3 => (true, None),
        0xd7 => (false, None),
        0xd8..=0xdf => (true, None),
        0xe0..=0xe7 => (false, B),
        0xe8 | 0xe9 => (false, Z),
        0xeb => (false, B),
        0xec..=0xef => (false, None),
        0xf1 | 0xf4 | 0xf5 => (false, None),
        0xf6 | 0xf7 => (true, None),
        0xf8..=0xfd => (false, None),
        0xfe | 0xff => (true, None),
        _ => return Option::None,
    })
}

/// One-byte map in compatibility mode: 64-bit mode's, with the opcodes
/// it made invalid (or REX) valid again.
fn primary32(op: u8) -> Option<(bool, Imm)> {
    use Imm::*;
    Some(match op {
        // PUSH/POP ES, CS, SS, DS; DAA, DAS, AAA, AAS.
        0x06 | 0x07 | 0x0e | 0x16 | 0x17 | 0x1e | 0x1f | 0x27 | 0x2f | 0x37 | 0x3f => (false, None),
        // INC/DEC r32.
        0x40..=0x4f => (false, None),
        // PUSHA, POPA.
        0x60 | 0x61 => (false, None),
        // BOUND, ARPL (62 as EVEX is the caller's).
        0x62 | 0x63 => (true, None),
        0x82 => (true, B),
        // CALL far, JMP far ptr16:16/32.
        0x9a | 0xea => (false, Ptr),
        // LES, LDS (as VEX: the caller's).
        0xc4 | 0xc5 => (true, None),
        // INTO; SALC (undocumented: AL = CF ? 0xff : 0, in 32-bit code
        // that some compilers' runtimes still carry).
        0xce | 0xd6 => (false, None),
        // AAM, AAD.
        0xd4 | 0xd5 => (false, B),
        _ => return primary(op),
    })
}

/// Two-byte map (0F xx): (has ModRM, immediate), or None if invalid.
fn map0f(op: u8) -> Option<(bool, Imm)> {
    use Imm::*;
    Some(match op {
        0x00..=0x03 => (true, None),
        0x05..=0x09 | 0x0b | 0x0e => (false, None),
        0x0d => (true, None),
        // 3DNow!: ModRM, then the operation as an imm8.
        0x0f => (true, B),
        0x10..=0x23 => (true, None),
        0x28..=0x2f => (true, None),
        0x30..=0x35 | 0x37 => (false, None),
        0x40..=0x6f => (true, None),
        0x70..=0x73 => (true, B),
        0x74..=0x76 => (true, None),
        0x77 => (false, None),
        0x78..=0x7f => (true, None),
        0x80..=0x8f => (false, Z),
        0x90..=0x9f => (true, None),
        0xa0..=0xa2 | 0xa8..=0xaa => (false, None),
        0xa3 | 0xa5 | 0xab | 0xad..=0xaf => (true, None),
        0xa4 | 0xac => (true, B),
        0xb0..=0xb9 => (true, None),
        0xba => (true, B),
        0xbb..=0xc1 => (true, None),
        0xc2 => (true, B),
        0xc3 => (true, None),
        0xc4..=0xc6 => (true, B),
        0xc7 => (true, None),
        0xc8..=0xcf => (false, None),
        0xd0..=0xff => (true, None),
        _ => return Option::None,
    })
}

/// VEX/EVEX map 1 opcodes that take an imm8.
fn vex_map1_imm(op: u8) -> bool {
    matches!(op, 0x70..=0x73 | 0xc2 | 0xc4..=0xc6)
}

/// Decodes the 64-bit mode instruction at the start of `bytes` (at most
/// `MAX_LEN` of them are looked at).
pub fn decode(bytes: &[u8]) -> Result<Insn, DecodeError> {
    decode_in(bytes, false)
}

/// Decodes the compatibility mode (32-bit) instruction at the start of
/// `bytes`.
pub fn decode32(bytes: &[u8]) -> Result<Insn, DecodeError> {
    decode_in(bytes, true)
}

/// Decodes in compatibility mode when `m32`, else in 64-bit mode.
pub fn decode_in(bytes: &[u8], m32: bool) -> Result<Insn, DecodeError> {
    decode_here(bytes, m32)
}

/// The same as a part of its caller.
#[inline(always)]
pub(crate) fn decode_here(bytes: &[u8], m32: bool) -> Result<Insn, DecodeError> {
    let mut r = Reader { b: bytes, at: 0 };
    let mut insn = Insn {
        len: 0,
        map: Map::Primary,
        op: 0,
        pfx: 0,
        rep: 0,
        seg: Seg::None,
        rex: 0,
        has_modrm: false,
        modrm: 0,
        mem: None,
        imm: 0,
        imm2: 0,
        m32,
    };
    // Legacy prefixes and REX: a REX counts only right before the opcode
    // (one followed by another prefix is ignored, SDM 2.2.1).
    let op = loop {
        let b = r.byte()?;
        match b {
            0xf0 => insn.pfx |= LOCK,
            0xf2 | 0xf3 => insn.rep = b,
            0x66 => insn.pfx |= OPSIZE,
            0x67 => insn.pfx |= ADDRSIZE,
            0x26 | 0x2e | 0x36 | 0x3e => insn.seg = Seg::None,
            0x64 => insn.seg = Seg::Fs,
            0x65 => insn.seg = Seg::Gs,
            0x40..=0x4f if !m32 => {
                insn.rex = b;
                continue;
            }
            _ => break b,
        }
        insn.rex = 0;
    };
    let (has_modrm, mut imm) = match op {
        0x0f => {
            let op2 = r.byte()?;
            match op2 {
                0x38 => {
                    insn.map = Map::M0F38;
                    insn.op = r.byte()?;
                    (true, Imm::None)
                }
                0x3a => {
                    insn.map = Map::M0F3A;
                    insn.op = r.byte()?;
                    (true, Imm::B)
                }
                _ => {
                    insn.map = Map::M0F;
                    insn.op = op2;
                    map0f(op2).ok_or(DecodeError::Invalid)?
                }
            }
        }
        // In compatibility mode they are LES, LDS and BOUND unless the
        // next byte's top two bits are set (a ModRM with mod 11, which
        // those cannot take).
        0xc4 | 0xc5 | 0x62 if !m32 || r.b.get(r.at).is_some_and(|&m| m >> 6 == 3) => {
            // VEX (C4: three bytes, C5: two) and EVEX (62: four) are
            // always that in 64-bit mode.
            if insn.rex != 0 || insn.rep != 0 || insn.pfx & (OPSIZE | LOCK) != 0 {
                return Err(DecodeError::Invalid);
            }
            insn.map = Map::Vex;
            let vmap = match op {
                0xc5 => {
                    r.byte()?;
                    1
                }
                0xc4 => {
                    let p0 = r.byte()?;
                    r.byte()?;
                    p0 & 0x1f
                }
                _ => {
                    let p0 = r.byte()?;
                    r.byte()?;
                    r.byte()?;
                    p0 & 0x7
                }
            };
            insn.op = r.byte()?;
            match vmap {
                1 => {
                    // VZEROUPPER/VZEROALL have no ModRM.
                    if op != 0x62 && insn.op == 0x77 {
                        (false, Imm::None)
                    } else {
                        (true, if vex_map1_imm(insn.op) { Imm::B } else { Imm::None })
                    }
                }
                2 => (true, Imm::None),
                3 => (true, Imm::B),
                _ => return Err(DecodeError::Invalid),
            }
        }
        // AMD's XOP (8F with a map of 8 or more where POP r/m has its
        // ModRM.reg): decoded for its length, not executed.
        0x8f if r.b.get(r.at).is_some_and(|&m| m & 0x1f >= 8) => {
            insn.map = Map::Vex;
            let vmap = r.byte()? & 0x1f;
            r.byte()?;
            insn.op = r.byte()?;
            match vmap {
                8 => (true, Imm::B),
                9 => (true, Imm::None),
                0xa => (true, Imm::Z),
                _ => return Err(DecodeError::Invalid),
            }
        }
        _ => {
            insn.op = op;
            if m32 { primary32(op) } else { primary(op) }.ok_or(DecodeError::Invalid)?
        }
    };
    if has_modrm {
        insn.has_modrm = true;
        let modrm = r.byte()?;
        insn.modrm = modrm;
        let md = modrm >> 6;
        let rm = modrm & 7;
        if md != 3 && m32 && insn.pfx & ADDRSIZE != 0 {
            insn.mem = Some(modrm16(&mut r, md, rm)?);
        } else if md != 3 {
            let addr32 = m32 || insn.pfx & ADDRSIZE != 0;
            let rex_b = (insn.rex & 1) << 3;
            let rex_x = (insn.rex & 2) << 2;
            let mut mem = Mem { base: NONE, index: NONE, scale: 1, disp: 0, addr32, addr16: false };
            let disp_len;
            if rm == 4 {
                let sib = r.byte()?;
                let base = sib & 7;
                let index = ((sib >> 3) & 7) | rex_x;
                mem.scale = 1 << (sib >> 6);
                if index != 4 {
                    mem.index = index;
                }
                if base == 5 && md == 0 {
                    disp_len = 4;
                } else {
                    mem.base = base | rex_b;
                    disp_len = [0, 1, 4][md as usize];
                }
            } else if rm == 5 && md == 0 {
                // RIP-relative in 64-bit mode, an absolute disp32 in
                // compatibility mode.
                if !m32 {
                    mem.base = RIP;
                }
                disp_len = 4;
            } else {
                mem.base = rm | rex_b;
                disp_len = [0, 1, 4][md as usize];
            }
            mem.disp = r.signed(disp_len)? as i32;
            insn.mem = Some(mem);
        }
        // TEST r/m, imm (F6 /0, /1 and F7 /0, /1).
        if insn.map == Map::Primary && (op == 0xf6 || op == 0xf7) && (modrm >> 3) & 7 < 2 {
            imm = if op == 0xf6 { Imm::B } else { Imm::Z };
        }
        // XBEGIN (C7 F8 rel16/32) has the same shape as C7 /0; XABORT
        // (C6 F8 ib) as C6 /0.
    }
    let osize = insn.osize();
    // Near branches ignore 66 in 64-bit mode on Intel processors (rel32
    // always), which is also what objdump decodes; compatibility mode's
    // take a rel16 with it.
    let branch = !m32
        && (insn.map == Map::Primary && matches!(insn.op, 0xe8 | 0xe9)
            || insn.map == Map::M0F && (0x80..=0x8f).contains(&insn.op));
    insn.imm = match imm {
        Imm::None => 0,
        Imm::B => r.signed(1)?,
        Imm::W => r.signed(2)? & 0xffff,
        Imm::Z if osize == 2 && !branch => r.signed(2)?,
        Imm::Z => r.signed(4)?,
        Imm::V => r.signed(osize as usize)?,
        Imm::Moffs => r.signed(usize::from(insn.asize()))? & mask_of(insn.asize()),
        Imm::Enter => {
            let size = r.signed(2)? & 0xffff;
            insn.imm2 = r.byte()?;
            size
        }
        Imm::Ptr => {
            let offset = r.signed(usize::from(osize))? & mask_of(osize);
            offset | (r.signed(2)? & 0xffff) << 32
        }
    };
    insn.len = r.at as u8;
    Ok(insn)
}

/// All ones in `size` bytes.
fn mask_of(size: u8) -> u64 {
    if size >= 8 { u64::MAX } else { (1 << (8 * u32::from(size))) - 1 }
}

/// A 16-bit addressing ModRM's memory operand (SDM Vol. 2 table 2-1):
/// BX+SI, BX+DI, BP+SI, BP+DI, SI, DI, BP (a disp16 alone with mod 00),
/// BX; then no displacement, a disp8 or a disp16.
fn modrm16(r: &mut Reader<'_>, md: u8, rm: u8) -> Result<Mem, DecodeError> {
    const BX: u8 = 3;
    const BP: u8 = 5;
    const SI: u8 = 6;
    const DI: u8 = 7;
    let (base, index) = match rm {
        0 => (BX, SI),
        1 => (BX, DI),
        2 => (BP, SI),
        3 => (BP, DI),
        4 => (SI, NONE),
        5 => (DI, NONE),
        6 if md == 0 => (NONE, NONE),
        6 => (BP, NONE),
        _ => (BX, NONE),
    };
    let disp_len = match md {
        0 if rm == 6 => 2,
        0 => 0,
        1 => 1,
        _ => 2,
    };
    let disp = r.signed(disp_len)? as i32;
    Ok(Mem { base, index, scale: 1, disp, addr32: false, addr16: true })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn len(b: &[u8]) -> usize {
        decode(b).unwrap().len as usize
    }

    #[test]
    fn lengths_of_common_forms() {
        assert_eq!(len(&[0x90]), 1);
        assert_eq!(len(&[0x48, 0x89, 0xe5]), 3); // mov rbp, rsp
        assert_eq!(len(&[0x48, 0x8b, 0x05, 1, 2, 3, 4]), 7); // mov rax, [rip+x]
        assert_eq!(len(&[0x48, 0xb8, 1, 2, 3, 4, 5, 6, 7, 8]), 10); // movabs
        assert_eq!(len(&[0x66, 0xb8, 1, 2]), 4);
        assert_eq!(len(&[0xc7, 0x44, 0x24, 0x08, 1, 0, 0, 0]), 8);
        assert_eq!(len(&[0x66, 0xc7, 0x44, 0x24, 0x08, 1, 0]), 7);
        assert_eq!(len(&[0xf6, 0xc1, 0x01]), 3); // test cl, 1
        assert_eq!(len(&[0xf6, 0xd9]), 2); // neg cl
        assert_eq!(len(&[0x0f, 0x05]), 2);
        assert_eq!(len(&[0x0f, 0x84, 1, 2, 3, 4]), 6);
        assert_eq!(len(&[0x66, 0x0f, 0x3a, 0x0f, 0xc1, 0x08]), 6); // palignr
        assert_eq!(len(&[0xc5, 0xf8, 0x77]), 3); // vzeroupper
        assert_eq!(len(&[0xc4, 0xe3, 0x7d, 0x18, 0xc1, 0x01]), 6); // vinsertf128
        assert_eq!(len(&[0x42, 0x8b, 0x04, 0x85, 0, 0, 0, 0]), 8); // no base, disp32
        assert_eq!(len(&[0xc8, 0x10, 0x00, 0x00]), 4); // enter
        assert_eq!(len(&[0x67, 0xa1, 1, 2, 3, 4]), 6); // mov eax, [moffs32]
        assert_eq!(len(&[0xa1, 1, 2, 3, 4, 5, 6, 7, 8]), 9);
    }

    #[test]
    fn invalid_truncated_and_too_long() {
        assert_eq!(decode(&[0x06]).unwrap_err(), DecodeError::Invalid);
        assert_eq!(decode(&[0x48, 0x8b]).unwrap_err(), DecodeError::Truncated(2));
        let long = [0x66; 16];
        assert_eq!(decode(&long).unwrap_err(), DecodeError::Truncated(MAX_LEN));
    }

    #[test]
    fn operands() {
        // mov r9, [rbx + r12*8 + 0x10]
        let i = decode(&[0x4e, 0x8b, 0x4c, 0xe3, 0x10]).unwrap();
        assert_eq!(i.reg(), 9);
        assert_eq!(
            i.mem,
            Some(Mem { base: 3, index: 12, scale: 8, disp: 0x10, addr32: false, addr16: false })
        );
        // gs:[0x30]
        let i = decode(&[0x65, 0x48, 0x8b, 0x04, 0x25, 0x30, 0, 0, 0]).unwrap();
        assert_eq!(i.seg, Seg::Gs);
        assert_eq!(i.mem.unwrap().base, NONE);
        assert_eq!(i.mem.unwrap().disp, 0x30);
    }
}
