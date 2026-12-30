//! Message-signalled interrupts to the local APIC (what MSI-X entries
//! are programmed with: `arch::msix`). A message is a write of `data` to
//! `address`: the address is 0xfee0_0000 with the destination APIC id in
//! bits 19:12 (physical destination, no redirection hint), the data the
//! vector in bits 7:0 (fixed delivery, edge triggered) (Intel SDM vol. 3,
//! "Message Signalled Interrupts"). Vectors 0x50-0xdf are lent out one at
//! a time (`allocate`), all to the boot CPU; each one's handler counts it,
//! calls the owner's callback if it set one and ends it at the local APIC.

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use super::interrupts::{self, TrapFrame};
use super::{apic, smp};

/// The vectors lent to MSI and MSI-X (above the ISA range 0x40-0x4f,
/// below the IPIs and the spurious vector at the top).
pub const FIRST_VECTOR: u8 = 0x50;
pub const LAST_VECTOR: u8 = 0xdf;
const COUNT: usize = (LAST_VECTOR - FIRST_VECTOR) as usize + 1;

/// Which vectors are lent (a bit each).
static LENT: [AtomicU64; COUNT.div_ceil(64)] = [const { AtomicU64::new(0) }; COUNT.div_ceil(64)];
/// Interrupts taken on each vector.
static TAKEN: [AtomicU64; COUNT] = [const { AtomicU64::new(0) }; COUNT];
/// Each vector's callback (`fn()` as usize; 0: none).
static CALLBACKS: [AtomicUsize; COUNT] = [const { AtomicUsize::new(0) }; COUNT];
/// Interrupts on a vector not lent (a device that kept signalling after
/// its owner let go).
static STRAY: AtomicU64 = AtomicU64::new(0);

/// Why no vector was lent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MsiError {
    /// Every vector of 0x50-0xdf is lent.
    NoVector,
    /// The boot CPU's APIC id is above 255, which a message's 8-bit
    /// destination cannot name (x2APIC ids need interrupt remapping).
    Destination(u32),
}

/// A vector lent out and the message that raises it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Message {
    pub address: u64,
    pub data: u32,
    pub vector: u8,
    pub destination: u32,
}

/// The message for `vector` at APIC id `destination` (at most 255).
pub fn message(destination: u32, vector: u8) -> Message {
    Message {
        address: 0xfee0_0000 | u64::from(destination & 0xff) << 12,
        data: u32::from(vector),
        vector,
        destination,
    }
}

/// Lends a vector, routed to the boot CPU; `callback` (if any) runs in
/// the interrupt, after the count, before the EOI.
pub fn allocate(callback: Option<fn()>) -> Result<Message, MsiError> {
    let destination = smp::boot_cpu_apic_id();
    if destination > 0xff {
        return Err(MsiError::Destination(destination));
    }
    for i in 0..COUNT {
        let word = &LENT[i / 64];
        let bit = 1u64 << (i % 64);
        if word.fetch_or(bit, Ordering::AcqRel) & bit == 0 {
            CALLBACKS[i].store(callback.map_or(0, |f| f as usize), Ordering::Release);
            TAKEN[i].store(0, Ordering::Relaxed);
            let vector = FIRST_VECTOR + i as u8;
            interrupts::set_handler(vector, on_message);
            return Ok(message(destination, vector));
        }
    }
    Err(MsiError::NoVector)
}

/// Gives `vector` back (its device no longer signals it: the entry is
/// masked). Its handler stays, counting strays.
pub fn release(vector: u8) {
    let Some(i) = index(vector) else { return };
    CALLBACKS[i].store(0, Ordering::Release);
    LENT[i / 64].fetch_and(!(1u64 << (i % 64)), Ordering::AcqRel);
}

/// The interrupts taken on `vector` since it was lent.
pub fn taken(vector: u8) -> u64 {
    index(vector).map_or(0, |i| TAKEN[i].load(Ordering::Relaxed))
}

/// Interrupts on vectors not lent, since boot.
pub fn stray() -> u64 {
    STRAY.load(Ordering::Relaxed)
}

/// How many vectors are lent now.
pub fn lent() -> u32 {
    LENT.iter().map(|w| w.load(Ordering::Relaxed).count_ones()).sum()
}

fn index(vector: u8) -> Option<usize> {
    (FIRST_VECTOR..=LAST_VECTOR).contains(&vector).then(|| usize::from(vector - FIRST_VECTOR))
}

fn on_message(frame: &mut TrapFrame) {
    match index(frame.vector as u8) {
        Some(i) if LENT[i / 64].load(Ordering::Acquire) & 1 << (i % 64) != 0 => {
            TAKEN[i].fetch_add(1, Ordering::Relaxed);
            let raw = CALLBACKS[i].load(Ordering::Acquire);
            if raw != 0 {
                // SAFETY: only `allocate` stores non-zero values, and it
                // stores `fn()`s.
                let callback = unsafe { core::mem::transmute::<usize, fn()>(raw) };
                callback();
            }
        }
        _ => {
            STRAY.fetch_add(1, Ordering::Relaxed);
        }
    }
    apic::eoi();
}

#[cfg(test)]
mod tests {
    use super::{FIRST_VECTOR, LAST_VECTOR, message};

    #[test]
    fn messages_name_the_apic_and_the_vector() {
        let m = message(0, 0x50);
        assert_eq!((m.address, m.data), (0xfee0_0000, 0x50));
        let m = message(3, 0x61);
        assert_eq!((m.address, m.data), (0xfee0_3000, 0x61));
        let m = message(0xff, 0xdf);
        assert_eq!(m.address, 0xfeef_f000);
        // Above the ISA vectors (0x40 + 15), below the IPIs' and the
        // spurious vector.
        const { assert!(FIRST_VECTOR > 0x4f && LAST_VECTOR < 0xff) };
    }
}
