//! Exceptions: x86-64's trap frame (`x64_frames`; the guest is x86-64).
//! Nothing is installed: there are no interrupts in WebAssembly, and a
//! trap of the WebAssembly code itself ends its Worker (wasm/js).

use super::unported;
pub use crate::arch::trap::{CpuMode, Fault, FaultAccess, TrapKind};
pub use crate::arch::x64_frames::{
    IP_NAME, SP_NAME, TrapFrame, VECTOR_BREAKPOINT, VECTOR_DOUBLE_FAULT, VECTOR_NMI,
    VECTOR_PAGE_FAULT, exception_name,
};

pub fn init() {
    unported("interrupts::init")
}

pub type Handler = fn(&mut TrapFrame);
pub type NmiHandler = fn(&TrapFrame);
pub type UserExceptionHandler = fn(&mut TrapFrame, Option<u64>);

pub fn set_nmi_handler(_handler: NmiHandler) {
    unported("interrupts::set_nmi_handler")
}

pub fn set_user_exception_handler(_handler: UserExceptionHandler) {
    unported("interrupts::set_user_exception_handler")
}

pub fn set_handler(_vector: u8, _handler: Handler) {
    unported("interrupts::set_handler")
}

pub fn breakpoint() {
    unported("interrupts::breakpoint")
}

pub fn breakpoint_count() -> u64 {
    0
}

pub fn provoke(_fault: Fault) -> ! {
    unported("interrupts::provoke")
}
