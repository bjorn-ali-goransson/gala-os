//! System calls and the user registers: x86-64's frames (`x64_frames`;
//! the guest is x86-64, `guest_x64`). There is no processor to enter user
//! mode on: the web platform's `UserEntry` (kernel/src/web) owns entering
//! and leaving user mode, so what the kernel's paths would call here does
//! not run.

use super::unported;
pub use crate::arch::x64_frames::{Gpr, SyscallFrame, UserRegs};
use crate::personality::Personality;

pub type Handler = fn(&mut SyscallFrame);

pub fn set_handler(_personality: Personality, _name: &'static str, _handler: Handler) {
    unported("syscall::set_handler")
}

pub fn init_cpu() {
    unported("syscall::init_cpu")
}

pub fn reissue(_frame: &mut SyscallFrame) -> ! {
    unported("syscall::reissue")
}

pub fn enter_user(_entry: u64, _stack: u64, _arg: u64) -> ! {
    unported("syscall::enter_user")
}

pub fn enter_user_regs(_regs: &UserRegs) -> ! {
    unported("syscall::enter_user_regs")
}

pub fn continue_with(_regs: UserRegs) {
    unported("syscall::continue_with")
}

pub type UserReturnHook = fn(&mut UserRegs, bool) -> bool;

pub fn set_user_return_hook(_hook: UserReturnHook) {
    unported("syscall::set_user_return_hook")
}
