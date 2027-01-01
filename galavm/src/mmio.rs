//! The instruction a guest writes a device's register with, read from its
//! bytes, for a hypervisor that leaves it to the program (Windows Hypervisor
//! Platform: its memory access exit gives the address and the instruction's
//! bytes, not what is written). KVM does this in the kernel and hands over the
//! bytes written (`kvm`).
//!
//! Only stores: what a guest reads of a device is memory (`pci`). And of
//! those MOV, which is what a driver's volatile write is compiled to (Intel
//! SDM volume 2: "MOV", and chapter 2 for the instruction format).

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Store {
    /// The instruction's length.
    pub length: u8,
    /// How many bytes it writes: 1, 2, 4 or 8.
    pub size: u8,
    pub value: Value,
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
    let (one_byte, immediate) = match op {
        0x88 => (true, false),
        0x89 => (false, false),
        0xc6 => (true, true),
        0xc7 => (false, true),
        _ => return None,
    };
    let size = match (one_byte, rex & 8 != 0, halfword) {
        (true, ..) => 1,
        (_, true, _) => 8,
        (_, _, true) => 2,
        _ => 4,
    };
    let modrm = byte()?;
    let (mode, reg, rm) = (modrm >> 6, modrm >> 3 & 7, modrm & 7);
    // Into a register, or another instruction.
    if mode == 3 || immediate && reg != 0 {
        return None;
    }
    let base = if rm == 4 { byte()? & 7 } else { rm };
    match mode {
        0 if base != 5 => {}
        1 => _ = take(1)?,
        _ => _ = take(4)?,
    }
    let value = if immediate {
        Value::Immediate(take(usize::from(size).min(4))?.0)
    } else if one_byte && rex == 0 && reg >= 4 {
        Value::High(reg - 4)
    } else {
        Value::Register(reg | (rex & 4) << 1)
    };
    let length = take(0)?.1;
    (length <= LONGEST).then_some(Store { length: length as u8, size, value })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reads(code: &[u8], length: u8, size: u8, value: Value) {
        let wanted = Some(Store { length, size, value });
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
