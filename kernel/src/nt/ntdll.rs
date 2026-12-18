//! ntdll.dll: mapped into every new process when `C:\Windows\System32\
//! ntdll.dll` exists, as Windows does; the initial thread then starts at its
//! `LdrInitializeThunk(Context, NtdllBase)` (Windows Internals: the CONTEXT
//! holds the thread's real start, which ntdll resumes with NtContinue).
//! Without one, programs start directly at their entry point.
//!
//! A 32-bit (WOW64) process gets the 32-bit ntdll, `C:\Windows\SysWOW64\
//! ntdll.dll` (`get32`), whose LdrInitializeThunk its first thread enters
//! in 32-bit code (`nt::wow64`, ARCHITECTURE "Plan: WOW64").
//!
//! An x64 process on the aarch64 kernel gets the x64 ntdll,
//! `C:\Windows\SysX8664\ntdll.dll` (`get_for`): gala's directory for the
//! x64 system DLLs on ARM64, beside System32's ARM64 ones, which such a
//! process sees as System32 (`nt::sysview`: the mapped file name says
//! System32, as Windows on ARM's ARM64X ntdll's; ARCHITECTURE "x64
//! programs on ARM64").

use super::object::{KObject, ObjectBody, ObjectRef};
use super::section::Section;
use crate::sync::IrqMutex;

const PATH: &str = "\\Windows\\System32\\ntdll.dll";
/// The 32-bit ntdll (WOW64).
pub const PATH32: &str = "\\Windows\\SysWOW64\\ntdll.dll";
/// The x64 ntdll of the aarch64 kernel's x64 processes: System32's in
/// their view (`nt::sysview::X64_DIR`).
#[cfg(emulates_x64)]
pub const PATH_X64: &str = "\\Windows\\SysX8664\\ntdll.dll";

/// The ntdll image section and the RVA of LdrInitializeThunk.
#[derive(Clone)]
pub struct Ntdll {
    pub section: ObjectRef,
    pub thunk_rva: u32,
    /// KiUserExceptionDispatcher, if exported: user-mode exceptions are
    /// delivered there.
    pub dispatcher_rva: Option<u32>,
    /// KiUserApcDispatcher, if exported: user APCs run there.
    pub apc_dispatcher_rva: Option<u32>,
}

/// Loaded on first use; `Some(None)` once we know there is none.
static NTDLL: IrqMutex<Option<Option<Ntdll>>> = IrqMutex::new(None);
static NTDLL32: IrqMutex<Option<Option<Ntdll>>> = IrqMutex::new(None);
#[cfg(emulates_x64)]
static NTDLL_X64: IrqMutex<Option<Option<Ntdll>>> = IrqMutex::new(None);

/// What `slot` holds, loaded with `load` first if it holds nothing yet:
/// with the lock released, since reading the file may wait for a disk (its
/// pages on a disk-backed C:, or an installed disk's boot volume). Two
/// first uses at once both load; the first to finish is kept.
fn cached(
    slot: &IrqMutex<Option<Option<Ntdll>>>,
    load: impl FnOnce() -> Option<Ntdll>,
) -> Option<Ntdll> {
    if let Some(known) = slot.lock().as_ref() {
        return known.clone();
    }
    let loaded = load();
    slot.lock().get_or_insert(loaded).clone()
}

/// The system ntdll, if there is one.
pub fn get() -> Option<Ntdll> {
    cached(&NTDLL, || load(PATH, false, None))
}

/// The 32-bit ntdll (SysWOW64), if there is one: a PE32 image.
pub fn get32() -> Option<Ntdll> {
    cached(&NTDLL32, || load(PATH32, true, None))
}

/// The ntdll of a 64-bit process of `guest`: the system one, or an x64
/// process's on the aarch64 kernel (`PATH_X64`, an x64 image).
pub fn get_for(guest: super::abi::Guest) -> Option<Ntdll> {
    match guest {
        super::abi::Guest::Native => get(),
        #[cfg(emulates_x64)]
        super::abi::Guest::X64 => {
            cached(&NTDLL_X64, || load(PATH_X64, false, Some(super::pe::IMAGE_FILE_MACHINE_AMD64)))
        }
    }
}

/// Loads the ntdll at `path`: a PE32 image if `x86`, and of PE machine
/// `machine` when given.
fn load(path: &'static str, x86: bool, machine: Option<u16>) -> Option<Ntdll> {
    let node = super::file::lookup(path).ok()?;
    let data = match super::file::read_all(node) {
        Ok(d) => d,
        Err(e) => {
            warn!("ntdll: cannot read {path}: {e:?}");
            return None;
        }
    };
    let mut section = match Section::new_image(&data) {
        Ok(s) => s,
        Err(e) => {
            warn!("ntdll: {path} is not a usable image: {e:?}");
            return None;
        }
    };
    if section.image.as_ref().is_some_and(|i| i.info.x86 != x86) {
        let kind = if x86 { "32-bit (PE32)" } else { "64-bit (PE32+)" };
        warn!("ntdll: {path} is not a {kind} image");
        return None;
    }
    if let Some(machine) = machine
        && section.image.as_ref().is_some_and(|i| i.info.machine != machine)
    {
        warn!("ntdll: {path} is not an image for machine {machine:#x}");
        return None;
    }
    section.file_name = super::file::nt_path(node).ok();
    let Some(thunk_rva) = section.image.as_ref().and_then(|i| i.export(b"LdrInitializeThunk"))
    else {
        warn!("ntdll: {path} does not export LdrInitializeThunk");
        return None;
    };
    let dispatcher_rva =
        section.image.as_ref().and_then(|i| i.export(b"KiUserExceptionDispatcher"));
    let apc_dispatcher_rva = section.image.as_ref().and_then(|i| i.export(b"KiUserApcDispatcher"));
    let section = KObject::new(ObjectBody::Section(section)).ok()?;
    info!("ntdll: using {path}, LdrInitializeThunk at rva {thunk_rva:#x}");
    Some(Ntdll { section, thunk_rva, dispatcher_rva, apc_dispatcher_rva })
}
