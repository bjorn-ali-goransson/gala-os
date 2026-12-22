//! The guest processor's CPUID: one profile, what the interpreter
//! implements and nothing more, so a program that asks before it uses an
//! extension never reaches an instruction the interpreter lacks. Every
//! platform that runs programs through the interpreter answers with it
//! (gala-um's `--interp`, the web platform), the NT layer included (the
//! processor features in KUSER_SHARED_DATA, the registry's processor
//! key). Bits from the SDM Vol. 2 CPUID tables; a bit is added when its
//! instructions are (ARCHITECTURE "The x86-64 interpreter").

/// Leaf 0's vendor: "GenuineIntel" in EBX, EDX, ECX order. A vendor
/// programs know, so that they read the feature leaves at all: glibc
/// finds a processor's ISA level only for vendors it knows, and refuses
/// to start below x86-64's baseline ("CPU ISA level is lower than
/// required") on any other. What the profile implements is still only
/// what its feature bits say; the brand string names the interpreter.
pub const VENDOR: &[u8; 12] = b"GenuineIntel";
/// Leaves 0x80000002-4: the brand string.
pub const BRAND: &[u8; 48] = b"gala x86-64 user-mode interpreter\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";

/// Leaf 1 EDX: FPU, TSC, CX8, CMOV, CLFSH, MMX, FXSR, SSE, SSE2.
pub const LEAF1_EDX: u32 =
    1 | (1 << 4) | (1 << 8) | (1 << 15) | (1 << 19) | (1 << 23) | (1 << 24) | (1 << 25) | (1 << 26);
/// Leaf 1 ECX: CMPXCHG16B, POPCNT, RDRAND (the platform's entropy,
/// `Bus::rdrand`).
pub const LEAF1_ECX: u32 = (1 << 13) | (1 << 23) | (1 << 30);
/// Leaf 0x80000001 ECX: LAHF/SAHF in 64-bit mode.
pub const EXT1_ECX: u32 = 1;
/// Leaf 0x80000001 EDX: SYSCALL, NX, RDTSCP, long mode.
pub const EXT1_EDX: u32 = (1 << 11) | (1 << 20) | (1 << 27) | (1 << 29);
/// Leaf 1 EAX: family 6, model 0x0f, stepping 1 (an x86-64 processor
/// with nothing newer than SSE2 that programs might key on).
pub const SIGNATURE: u32 = 0x0000_06f1;

fn word(bytes: &[u8], i: usize) -> u32 {
    u32::from_le_bytes([bytes[4 * i], bytes[4 * i + 1], bytes[4 * i + 2], bytes[4 * i + 3]])
}

/// CPUID leaf `leaf`, subleaf `sub`: (eax, ebx, ecx, edx).
pub fn query(leaf: u32, _sub: u32) -> (u32, u32, u32, u32) {
    match leaf {
        0 => (1, word(VENDOR, 0), word(VENDOR, 2), word(VENDOR, 1)),
        // EBX: CLFLUSH line 8 * 8 bytes, one logical processor.
        1 => (SIGNATURE, (8 << 8) | (1 << 16), LEAF1_ECX, LEAF1_EDX),
        0x8000_0000 => (0x8000_0004, 0, 0, 0),
        0x8000_0001 => (0, 0, EXT1_ECX, EXT1_EDX),
        0x8000_0002..=0x8000_0004 => {
            let at = 4 * (leaf - 0x8000_0002) as usize;
            (word(BRAND, at), word(BRAND, at + 1), word(BRAND, at + 2), word(BRAND, at + 3))
        }
        _ => (0, 0, 0, 0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vendor_and_brand_read_back() {
        let (max, b, c, d) = query(0, 0);
        assert_eq!(max, 1);
        let mut v = [0u8; 12];
        v[..4].copy_from_slice(&b.to_le_bytes());
        v[4..8].copy_from_slice(&d.to_le_bytes());
        v[8..].copy_from_slice(&c.to_le_bytes());
        assert_eq!(&v, VENDOR);
        let mut brand = [0u8; 48];
        for (k, leaf) in (0x8000_0002u32..=0x8000_0004).enumerate() {
            let (a, b, c, d) = query(leaf, 0);
            for (j, r) in [a, b, c, d].iter().enumerate() {
                brand[16 * k + 4 * j..16 * k + 4 * j + 4].copy_from_slice(&r.to_le_bytes());
            }
        }
        assert_eq!(&brand, BRAND);
        // CX8, CX16 and LAHF/SAHF: the instructions are implemented.
        assert_ne!(query(1, 0).3 & (1 << 8), 0);
        assert_ne!(query(1, 0).2 & (1 << 13), 0);
        assert_ne!(query(0x8000_0001, 0).2 & 1, 0);
    }
}
