// How a case runs (included by main.rs, and by the program that recorded
// `want.rs`): FNINIT, FLDCW, ST(1) and ST(0) loaded, [{m}] the case's
// memory, eax 0 (ZF and PF set, CF clear); the instruction; LAHF and
// FNSAVE (non-waiting: an unmasked exception the case leaves pending is
// saved, not raised, and FNSAVE then reinitializes the x87).

/// A case's state: the control word, ST(1), ST(0) (80 bits each, in
/// 16-byte slots), the memory, and the FNSAVE image after (108 bytes).
#[repr(C, align(16))]
pub struct Run {
    pub fcw: u16,
    pad: [u8; 14],
    pub a: [u8; 16],
    pub b: [u8; 16],
    pub mem: [u8; 16],
    pub save: [u8; 112],
}

impl Run {
    pub fn new(fcw: u16, a: (u16, u64), b: (u16, u64), mem: u128) -> Run {
        let mut r = Run { fcw, pad: [0; 14], a: [0; 16], b: [0; 16], mem: mem.to_le_bytes(), save: [0; 112] };
        r.a[..8].copy_from_slice(&a.1.to_le_bytes());
        r.a[8..10].copy_from_slice(&a.0.to_le_bytes());
        r.b[..8].copy_from_slice(&b.1.to_le_bytes());
        r.b[8..10].copy_from_slice(&b.0.to_le_bytes());
        r
    }

    pub fn fsw(&self) -> u16 {
        u16::from_le_bytes([self.save[4], self.save[5]])
    }

    pub fn tag(&self) -> u16 {
        u16::from_le_bytes([self.save[8], self.save[9]])
    }

    /// ST(i) after: (sign-exponent, significand).
    pub fn st(&self, i: usize) -> (u16, u64) {
        let at = 28 + 10 * i;
        let mut sig = [0u8; 8];
        sig.copy_from_slice(&self.save[at..at + 8]);
        (u16::from_le_bytes([self.save[at + 8], self.save[at + 9]]), u64::from_le_bytes(sig))
    }

    pub fn mem(&self) -> u128 {
        u128::from_le_bytes(self.mem)
    }
}

/// A case's function: runs it on a `Run`, returns AH after (LAHF).
macro_rules! harness {
    ($insn:literal) => {{
        fn run(r: &mut Run) -> u8 {
            let ax: u32;
            // SAFETY: x87 instructions on the `Run` (its memory at [{m}]
            // and the FNSAVE area); FNSAVE leaves the x87 initialized.
            unsafe {
                core::arch::asm!(
                    "fninit",
                    "fldcw word ptr [{s}]",
                    "fld tbyte ptr [{s} + 16]",
                    "fld tbyte ptr [{s} + 32]",
                    "lea {m}, [{s} + 48]",
                    "xor eax, eax",
                    $insn,
                    "lahf",
                    "fnsave [{s} + 64]",
                    s = in(reg) r as *mut Run,
                    m = out(reg) _,
                    out("eax") ax,
                    options(nostack),
                )
            };
            (ax >> 8) as u8
        }
        run as fn(&mut Run) -> u8
    }};
}
