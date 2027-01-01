//! The instruction a guest writes a device's register with, read from its
//! bytes, for a hypervisor that leaves it to the program (Windows Hypervisor
//! Platform: its memory access exit gives the address and the instruction's
//! bytes, not what is written). KVM does this in the kernel and hands over the
//! bytes written (`kvm`).
//!
//! Only stores: what a guest reads of a device is memory (`pci`). And of
//! those what a driver's volatile write is compiled to: MOV, and OR and AND
//! for one of what was read there with bits set or cleared (Intel SDM
//! volume 2: "MOV", "OR", "AND", and chapter 2 for the instruction format).

/// Where a store's value comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Value {
    /// The low bytes of the general register of this number (0 RAX, 1 RCX,
    /// 2 RDX, 3 RBX, 4 RSP ... 15 R15).
    Register(u8),
    /// Bits 8 to 15 of that register: AH, CH, DH or BH.
    High(u8),
    Immediate(u64),
}

/// What is written, of the value and what is there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Set,
    Or,
    And,
}

/// The flags that OR and AND set: carry, parity, zero, sign, overflow (and
/// the adjust flag, which they leave undefined).
const CARRY: u64 = 1;
const PARITY: u64 = 1 << 2;
const ZERO: u64 = 1 << 6;
const SIGN: u64 = 1 << 7;
const OVERFLOW: u64 = 1 << 11;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Store {
    /// The instruction's length.
    pub length: u8,
    /// How many bytes it writes: 1, 2, 4 or 8.
    pub size: u8,
    pub op: Op,
    pub value: Value,
}

impl Store {
    /// What it writes, given its `value` and what was there (`old`), and
    /// the flags after it (`flags` before).
    pub fn result(&self, old: u64, value: u64, flags: u64) -> (u64, u64) {
        let new = match self.op {
            Op::Set => return (value, flags),
            Op::Or => old | value,
            Op::And => old & value,
        };
        let new = new << (64 - 8 * u32::from(self.size));
        let mut after = flags & !(CARRY | PARITY | ZERO | SIGN | OVERFLOW);
        for (flag, set) in [(ZERO, new == 0), (SIGN, new >> 63 != 0)] {
            after |= if set { flag } else { 0 };
        }
        let new = new >> (64 - 8 * u32::from(self.size));
        if (new as u8).count_ones().is_multiple_of(2) {
            after |= PARITY;
        }
        (new, after)
    }
}

/// The longest an instruction can be.
pub const LONGEST: usize = 15;

/// The store that `code` begins with, run in 64-bit mode; None: it is none
/// that this knows, or `code` is too short for it.
pub fn store(code: &[u8]) -> Option<Store> {
    let mut at = 0;
    let mut take = |n: usize| {
        let bytes = code.get(at..at + n)?;
        at += n;
        // Sign-extended, as displacements and immediates are.
        let mut wide = if bytes.last().is_some_and(|b| b & 0x80 != 0) { [0xff; 8] } else { [0; 8] };
        wide[..n].copy_from_slice(bytes);
        Some((u64::from_le_bytes(wide), at))
    };
    let mut byte = || take(1).map(|b| b.0 as u8);
    let mut halfword = false;
    let mut op = byte()?;
    loop {
        match op {
            0x66 => halfword = true,
            // Segments, and 32-bit addresses: neither changes what follows.
            0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0x67 => {}
            _ => break,
        }
        op = byte()?;
    }
    let rex = if op & 0xf0 == 0x40 { std::mem::replace(&mut op, byte()?) } else { 0 };
    // The immediate's length at most: none, or it is a register's value.
    let (mut kind, immediate) = match op {
        0x88 | 0x89 => (Op::Set, 0),
        0x08 | 0x09 => (Op::Or, 0),
        0x20 | 0x21 => (Op::And, 0),
        0xc6 | 0x80 | 0x83 => (Op::Set, 1),
        0xc7 | 0x81 => (Op::Set, 4),
        _ => return None,
    };
    let one_byte = op & 1 == 0;
    let size = match (one_byte, rex & 8 != 0, halfword) {
        (true, ..) => 1,
        (_, true, _) => 8,
        (_, _, true) => 2,
        _ => 4,
    };
    let modrm = byte()?;
    let (mode, reg, rm) = (modrm >> 6, modrm >> 3 & 7, modrm & 7);
    // Into a register.
    if mode == 3 {
        return None;
    }
    // With an immediate, the instruction is in the register's place.
    if immediate != 0 {
        kind = match (op, reg) {
            (0xc6 | 0xc7, 0) => Op::Set,
            (0x80..=0x83, 1) => Op::Or,
            (0x80..=0x83, 4) => Op::And,
            _ => return None,
        };
    }
    let base = if rm == 4 { byte()? & 7 } else { rm };
    match mode {
        0 if base != 5 => {}
        1 => _ = take(1)?,
        _ => _ = take(4)?,
    }
    let value = if immediate != 0 {
        Value::Immediate(take(usize::from(size).min(immediate))?.0)
    } else if one_byte && rex == 0 && reg >= 4 {
        Value::High(reg - 4)
    } else {
        Value::Register(reg | (rex & 4) << 1)
    };
    let length = take(0)?.1;
    (length <= LONGEST).then_some(Store { length: length as u8, size, op: kind, value })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reads(code: &[u8], length: u8, size: u8, value: Value) {
        reads_op(code, length, size, Op::Set, value);
    }

    fn reads_op(code: &[u8], length: u8, size: u8, op: Op, value: Value) {
        let wanted = Some(Store { length, size, op, value });
        // As an exit gives it: with what follows.
        let mut more = code.to_vec();
        more.resize(16, 0x90);
        assert_eq!((store(code), store(&more)), (wanted, wanted), "{code:x?}");
        // Cut short: not taken for another.
        for n in 0..code.len() {
            assert_eq!(store(&code[..n]), None, "{:x?}", &code[..n]);
        }
    }

    #[test]
    fn stores_of_registers() {
        use Value::*;
        // mov [rcx], al; mov [rcx], ah; mov [rcx], sil; mov [r9], r8b
        reads(&[0x88, 0x01], 2, 1, Register(0));
        reads(&[0x88, 0x21], 2, 1, High(0));
        reads(&[0x40, 0x88, 0x31], 3, 1, Register(6));
        reads(&[0x45, 0x88, 0x01], 3, 1, Register(8));
        // mov [rax+0x16], cx; mov [rax], edx; mov [rax], r15
        reads(&[0x66, 0x89, 0x48, 0x16], 4, 2, Register(1));
        reads(&[0x89, 0x10], 2, 4, Register(2));
        reads(&[0x4c, 0x89, 0x38], 3, 8, Register(15));
        // mov [rax+rcx*4], ebx; mov [rsp+8], edi; mov [r12], eax
        reads(&[0x89, 0x1c, 0x88], 3, 4, Register(3));
        reads(&[0x89, 0x7c, 0x24, 0x08], 4, 4, Register(7));
        reads(&[0x41, 0x89, 0x04, 0x24], 4, 4, Register(0));
        // mov [rip+0x1000], eax; mov [rbx*8+0x2000], eax
        reads(&[0x89, 0x05, 0, 0x10, 0, 0], 6, 4, Register(0));
        reads(&[0x89, 0x04, 0xdd, 0, 0x20, 0, 0], 7, 4, Register(0));
        // mov [rdx+0x12345678], ax, with a segment and the prefixes in
        // another order.
        reads(&[0x66, 0x3e, 0x89, 0x82, 0x78, 0x56, 0x34, 0x12], 8, 2, Register(0));
    }

    #[test]
    fn stores_of_immediates() {
        use Value::Immediate;
        // mov byte [rax+0x14], 0x0f; mov word [rax+0x1c], 1
        reads(&[0xc6, 0x40, 0x14, 0x0f], 4, 1, Immediate(0x0f));
        reads(&[0x66, 0xc7, 0x40, 0x1c, 1, 0], 6, 2, Immediate(1));
        // mov dword [rcx], 0x80000001; mov qword [rcx], -2
        reads(&[0xc7, 0x01, 1, 0, 0, 0x80], 6, 4, Immediate(0xffff_ffff_8000_0001));
        reads(&[0x48, 0xc7, 0x01, 0xfe, 0xff, 0xff, 0xff], 7, 8, Immediate(u64::MAX - 1));
    }

    #[test]
    fn bits_set_and_cleared() {
        use Value::*;
        // or dword [rsi+rcx+0xc], 1; or byte [rax], 0x80; and dword [rcx], -2
        reads_op(&[0x83, 0x4c, 0x0e, 0x0c, 1], 5, 4, Op::Or, Immediate(1));
        reads_op(&[0x80, 0x08, 0x80], 3, 1, Op::Or, Immediate(-128i64 as u64));
        reads_op(&[0x83, 0x21, 0xfe], 3, 4, Op::And, Immediate(-2i64 as u64));
        // or word [rax], 0x100; and qword [rcx], 0x7fffffff
        reads_op(&[0x66, 0x81, 0x08, 0, 1], 5, 2, Op::Or, Immediate(0x100));
        let wide = [0x48, 0x81, 0x21, 0xff, 0xff, 0xff, 0x7f];
        reads_op(&wide, 7, 8, Op::And, Immediate(0x7fff_ffff));
        // or [rcx], edx; or [rcx], ah; and [r9], r8d; and [rcx], al
        reads_op(&[0x09, 0x11], 2, 4, Op::Or, Register(2));
        reads_op(&[0x08, 0x21], 2, 1, Op::Or, High(0));
        reads_op(&[0x45, 0x21, 0x01], 3, 4, Op::And, Register(8));
        reads_op(&[0x20, 0x01], 2, 1, Op::And, Register(0));
        // Their neighbours: add, xor and cmp with an immediate.
        for code in [[0x83, 0x01, 1], [0x83, 0x31, 1], [0x83, 0x39, 1]] {
            assert_eq!(store(&code), None);
        }
    }

    #[test]
    fn what_is_written_and_the_flags() {
        let of = |op, size| Store { length: 3, size, op, value: Value::Immediate(0) };
        // Every flag set before, and interrupts on, which stay.
        let (all, on) = (0xad5 | 0x200, 0x210);
        assert_eq!(of(Op::Set, 4).result(5, 9, all), (9, all));
        assert_eq!(of(Op::Or, 4).result(0x10, 1, all), (0x11, on | PARITY));
        assert_eq!(of(Op::And, 4).result(1, !1, all), (0, on | ZERO | PARITY));
        // Only as wide as it is.
        assert_eq!(of(Op::Or, 4).result(0x8000_0000, !0, all), (0xffff_ffff, on | SIGN | PARITY));
        assert_eq!(of(Op::And, 1).result(0xff80, !0, on), (0x80, on | SIGN));
        assert_eq!(of(Op::Or, 8).result(0, 1 << 63, on), (1 << 63, on | SIGN | PARITY));
    }

    #[test]
    fn what_is_no_store() {
        // A load, to a register, xabort, a locked add, nothing.
        for code in [&[0x8b, 0x01][..], &[0x89, 0xc8], &[0xc6, 0xf8, 1], &[0xf0, 0x01, 0x01], &[]] {
            assert_eq!(store(code), None, "{code:x?}");
        }
        // Prefixes without end.
        assert_eq!(store(&[0x66; 16]), None);
        let mut long = vec![0x3e; 14];
        long.extend([0x89, 0x01]);
        assert_eq!(store(&long), None);
    }
}
