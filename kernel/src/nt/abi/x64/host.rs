//! What the x64 ABI takes from the platform, in x86-64's terms. On an
//! x86-64 kernel and the x86-64 guest platforms (`guest_x64`) these are
//! the platform's own registers and state. On the aarch64 kernel, where an
//! x64 process's code runs in the interpreter (`emulates_x64`), the NT
//! layer's platform types are aarch64's and carry an x64 thread's
//! registers (`arch::x64`'s carrier: x0-x15 rax..r15, sp rsp, pc rip,
//! pstate rflags; V0-V31 its FXSAVE image): the functions here convert at
//! that boundary, so the rest of the module is the same code on both.

use crate::nt::crashreport::Note;
use crate::nt::object::ObjectRef;
use crate::nt::process::Process;
use crate::nt::status::NtStatus;
use crate::nt::syscalls::Call;

/// x86-64's debug registers: the same type on every platform, since
/// every one of them answers an x64 process's CONTEXT.
pub use crate::nt::platform::{DebugRegs, RefusedDebugRegs};

#[cfg(guest_x64)]
pub use crate::nt::platform::{
    FaultAccess, Gpr, TrapFrame, UserRegs, XState, continue_with, xrstor, xsave, xstate,
    xstate_enabled,
};
#[cfg(guest_x64)]
pub use crate::nt::platform::{SyscallFrame, cpuid};

#[cfg(emulates_x64)]
use crate::nt::platform as native;
#[cfg(emulates_x64)]
pub use crate::nt::platform::FaultAccess;
#[cfg(emulates_x64)]
pub use crate::nt::platform::x64_guest::xstate_enabled;
#[cfg(emulates_x64)]
pub use crate::nt::platform::x64_guest::{Gpr, TrapFrame, UserRegs};
#[cfg(emulates_x64)]
pub use crate::nt::platform::x64_guest::{XState, xstate};

/// A suspended thread's parked state, as the x64 ABI reads it.
pub struct Parked {
    pub regs: UserRegs,
    pub fx: XState,
    pub compat: bool,
}

#[cfg(guest_x64)]
mod imp {
    use super::*;

    pub fn caller_regs(call: &Call<'_>) -> UserRegs {
        crate::nt::syscalls::caller_regs(call)
    }

    pub fn return_regs(call: &Call<'_>) -> UserRegs {
        call.frame.return_regs()
    }

    pub fn parked_state(object: &ObjectRef) -> Result<Parked, NtStatus> {
        let p = crate::nt::thread::parked_state(object)?;
        Ok(Parked { regs: p.regs, fx: p.fx, compat: p.compat })
    }

    pub fn set_parked_state(
        object: &ObjectRef,
        regs: UserRegs,
        fx: Option<XState>,
    ) -> Result<(), NtStatus> {
        crate::nt::thread::set_parked_state(object, regs, fx)
    }

    pub fn note(
        process: &Process,
        status: NtStatus,
        access: Option<(u64, u64)>,
        regs: UserRegs,
        wow64: bool,
    ) -> Note {
        Note::new(process, status, access, regs, wow64)
    }

    pub fn note_regs(note: &Note) -> UserRegs {
        note.regs
    }
}

#[cfg(emulates_x64)]
mod imp {
    use super::*;
    use crate::nt::platform::x64::{
        from_carrier, to_carrier, xstate_from_carrier, xstate_to_carrier,
    };

    pub fn caller_regs(call: &Call<'_>) -> UserRegs {
        from_carrier(&crate::nt::syscalls::caller_regs(call))
    }

    pub fn return_regs(call: &Call<'_>) -> UserRegs {
        from_carrier(&call.frame.return_regs())
    }

    pub fn parked_state(object: &ObjectRef) -> Result<Parked, NtStatus> {
        let p = crate::nt::thread::parked_state(object)?;
        Ok(Parked { regs: from_carrier(&p.regs), fx: xstate_from_carrier(&p.fx), compat: p.compat })
    }

    pub fn set_parked_state(
        object: &ObjectRef,
        regs: UserRegs,
        fx: Option<XState>,
    ) -> Result<(), NtStatus> {
        crate::nt::thread::set_parked_state(
            object,
            to_carrier(&regs),
            fx.as_ref().map(xstate_to_carrier),
        )
    }

    pub fn note(
        process: &Process,
        status: NtStatus,
        access: Option<(u64, u64)>,
        regs: UserRegs,
        wow64: bool,
    ) -> Note {
        Note::new(process, status, access, to_carrier(&regs), wow64)
    }

    pub fn note_regs(note: &Note) -> UserRegs {
        from_carrier(&note.regs)
    }

    /// The thread's x87/SSE state (the interpreter's, out of it while the
    /// NT layer runs).
    pub fn xsave() -> XState {
        xstate_from_carrier(&native::xsave())
    }

    pub fn xrstor(state: &XState) {
        native::xrstor(&xstate_to_carrier(state))
    }

    /// Resumes the calling thread with `regs` (as an ARM64 thread's
    /// NtContinue does).
    pub fn continue_with(regs: UserRegs) {
        native::continue_with(to_carrier(&regs))
    }
}

pub use imp::*;
