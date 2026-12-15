//! UEFI's runtime services on aarch64: not called yet (ARCHITECTURE
//! "UEFI runtime services"). The firmware's variables need the same
//! identity map as on x86-64 (`arch::x86_64::efi`) in TTBR0, entered with
//! AAPCS64; until that is written every service answers EFI_UNSUPPORTED,
//! which the NT layer reports as Windows does on a machine without UEFI
//! variables (STATUS_NOT_IMPLEMENTED).

use crate::boot::efi::Runtime;
use crate::boot::efi::status::UNSUPPORTED;

pub const DATA_ROOM: usize = 0;
pub const NAME_ROOM: usize = 0;

#[derive(Debug)]
pub enum InitError {
    NotPorted,
}

impl core::fmt::Display for InitError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "calling them is not ported to aarch64 yet")
    }
}

pub fn init(_rt: &Runtime) -> Result<(), InitError> {
    Err(InitError::NotPorted)
}

pub fn available() -> bool {
    false
}

pub fn calls_made() -> u64 {
    0
}

pub fn get_variable(_name: &[u16], _guid: &[u8; 16], _data: &mut [u8]) -> (u64, usize, u32) {
    (UNSUPPORTED, 0, 0)
}

pub fn set_variable(_name: &[u16], _guid: &[u8; 16], _attributes: u32, _data: &[u8]) -> u64 {
    UNSUPPORTED
}
