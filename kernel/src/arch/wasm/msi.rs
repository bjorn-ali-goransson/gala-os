//! Message-signalled interrupts: none yet on this architecture (the GIC
//! takes MSIs through an ITS or a GICv2m frame, which gala has no driver
//! for), so `allocate` fails and `arch::msix` says so; drivers poll.

/// Why no vector was lent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MsiError {
    /// No MSI target on this architecture yet.
    Unsupported,
}

/// A vector lent out and the message that raises it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Message {
    pub address: u64,
    pub data: u32,
    pub vector: u8,
    pub destination: u32,
}

pub fn allocate(_callback: Option<fn()>) -> Result<Message, MsiError> {
    Err(MsiError::Unsupported)
}

pub fn release(_vector: u8) {}

pub fn taken(_vector: u8) -> u64 {
    0
}

pub fn stray() -> u64 {
    0
}

pub fn lent() -> u32 {
    0
}
