//! The PC's legacy serial ports (x86-64's `uart`): none on AArch64
//! machines. Their UARTs (a PL011's beyond the console's) are not driven
//! yet (ROADMAP SER).

/// No ports.
pub fn count() -> usize {
    0
}

/// No ports.
pub fn describe(_index: usize) -> Option<(u16, &'static str, u8)> {
    None
}

/// Never: there are none.
pub fn probe(_index: usize) -> bool {
    false
}

/// No port: 0.
pub fn read(_index: usize, _reg: u8) -> u8 {
    0
}

/// No port: nothing.
pub fn write(_index: usize, _reg: u8, _value: u8) {}

/// No port: nothing to route.
pub fn route(_index: usize, _handler: fn(usize)) -> Option<(u32, u8, bool, bool)> {
    None
}

/// No port: nothing.
pub fn set_irq_enabled(_index: usize, _on: bool) {}
