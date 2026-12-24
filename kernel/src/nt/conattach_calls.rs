//! GalaConsoleAttach(Operation, ProcessId, Flags, *Out) 0x7f84: moving a
//! process between consoles (nt::conattach; ROADMAP CA). Out (8 bytes,
//! may be NULL) receives the session's id (0: the serial line) and, for
//! ATTACH, its host's process id.
//! - FREE: FreeConsole for the caller.
//! - ALLOC: AllocConsole for the caller (STATUS_ACCESS_DENIED when it
//!   has a console).
//! - ATTACH_TO: AttachConsole(ProcessId) for the caller (u32::MAX: its
//!   parent's console): STATUS_ACCESS_DENIED when it has a console or
//!   may not use that console (`conhost::Session::may_use`),
//!   STATUS_INVALID_PARAMETER for no such process, STATUS_INVALID_HANDLE
//!   for one without a console.
//! - ATTACH: `gala console attach`: a console window for process
//!   ProcessId, its standard handles swapped onto it (Flags 1: its
//!   running descendants too). STATUS_INVALID_CID for no such process,
//!   STATUS_ACCESS_DENIED for one of a higher integrity level than the
//!   caller's (as UIPI rules for windows) or whose descriptor does not
//!   grant the caller PROCESS_DUP_HANDLE | PROCESS_SET_INFORMATION (its
//!   handles change; the same for DETACH), STATUS_INVALID_DEVICE_STATE
//!   for one in a console window already, STATUS_NOT_SUPPORTED without a
//!   screen.
//! - DETACH: `gala console detach`: process ProcessId leaves its console
//!   window, its standard handles put back (STATUS_NOT_FOUND: it is in
//!   none).

use super::super::conattach;
use super::super::status::NtStatus;
use super::Call;

pub const FREE: u32 = 0;
pub const ALLOC: u32 = 1;
pub const ATTACH_TO: u32 = 2;
pub const ATTACH: u32 = 3;
pub const DETACH: u32 = 4;

pub fn gala_console_attach(call: &mut Call<'_>) -> NtStatus {
    // Operation, ProcessId and Flags are 32-bit (a WOW64 caller's are
    // too); the registers' upper halves are not theirs.
    let (op, pid, flags) = (arg!(call, 0) as u32, arg!(call, 1) as u32, arg!(call, 2) as u32);
    let out = arg!(call, 3);
    let (id, host) = match op {
        FREE => {
            conattach::free(&call.process);
            (0, 0)
        }
        ALLOC => (tri!(conattach::alloc(&call.process)).map_or(0, |s| s.id), 0),
        ATTACH_TO => (tri!(conattach::attach_to(&call.process, pid)).map_or(0, |s| s.id), 0),
        ATTACH | DETACH => {
            let target = super::process::by_id(u64::from(pid)).filter(|p| *p.exit_time.lock() == 0);
            let Some(target) = target else { return NtStatus::INVALID_CID };
            let from = crate::nt::window::Sender {
                pid: call.process.id as u32,
                level: call.process.integrity_level(),
            };
            if !crate::nt::window::may_act_on(from, target.id as u32, target.integrity_level()) {
                crate::warn!(
                    "console: pid {} ({}) may not move pid {} ({}) between consoles: its integrity level is higher",
                    call.process.id,
                    call.process.name,
                    target.id,
                    target.name
                );
                return NtStatus::ACCESS_DENIED;
            }
            // Its standard handles change: what another process may do
            // to it only with PROCESS_DUP_HANDLE and PROCESS_SET_INFORMATION
            // on it (its descriptor's check, refusals logged there).
            let Ok(object) = super::super::object::KObject::new(
                super::super::object::ObjectBody::Process(target.clone()),
            ) else {
                return NtStatus::NO_MEMORY;
            };
            const PROCESS_DUP_HANDLE: u32 = 0x0040;
            const PROCESS_SET_INFORMATION: u32 = 0x0200;
            tri!(super::security_calls::check_object(
                call,
                &object,
                PROCESS_DUP_HANDLE | PROCESS_SET_INFORMATION
            ));
            if op == ATTACH {
                let (s, host) = tri!(conattach::attach(&target, flags & 1 != 0));
                (s.id, host as u32)
            } else {
                (tri!(conattach::detach(&target, "gala console detach")).id, 0)
            }
        }
        _ => return NtStatus::INVALID_PARAMETER,
    };
    if out != 0 {
        let mut b = [0u8; 8];
        b[..4].copy_from_slice(&id.to_le_bytes());
        b[4..].copy_from_slice(&host.to_le_bytes());
        if call.process.write(out, &b).is_err() {
            return NtStatus::ACCESS_VIOLATION;
        }
    }
    NtStatus::SUCCESS
}
