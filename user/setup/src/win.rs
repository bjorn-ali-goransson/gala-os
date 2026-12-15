//! [`Platform`] on Windows (and gala): CreateFileW and DeviceIoControl on
//! the disk devices, and each step said to gala's kernel through
//! GalaDesktopAction's ACTION_SETUP_STEP (kernel/src/nt/action.rs), which
//! logs it (`setup:` lines) and emits it as a `setup` event; the machine
//! is restarted through its ACTION_RESTART. ntdll's GalaDesktopAction is
//! looked up when first needed: on Windows, whose ntdll has none, the
//! steps are only the front end's and a restart is not offered.
//!
//! The firmware's variables (`bootentry::Variables`, the boot entry an
//! install makes) are kernel32's GetFirmwareEnvironmentVariableExW and
//! SetFirmwareEnvironmentVariableExW, with SeSystemEnvironmentPrivilege
//! enabled in the process's token first, as Microsoft documents they need.

use alloc::vec::Vec;
use core::ffi::c_void;

use crate::install::{Platform, Progress};

type Bool = i32;
type Handle = *mut c_void;

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        security: *mut c_void,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
    fn DeviceIoControl(
        h: Handle,
        code: u32,
        input: *const c_void,
        input_size: u32,
        output: *mut c_void,
        output_size: u32,
        returned: *mut u32,
        overlapped: *mut c_void,
    ) -> Bool;
    fn ReadFile(h: Handle, buf: *mut u8, len: u32, read: *mut u32, ov: *mut c_void) -> Bool;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> Bool;
    fn SetFilePointerEx(h: Handle, distance: i64, new: *mut i64, method: u32) -> Bool;
    fn GetFileSizeEx(h: Handle, size: *mut i64) -> Bool;
    fn FlushFileBuffers(h: Handle) -> Bool;
    fn CloseHandle(h: Handle) -> Bool;
    fn GetLastError() -> u32;
    fn GetSystemTimeAsFileTime(time: *mut u64);
    fn GetModuleHandleW(name: *const u16) -> Handle;
    fn LoadLibraryW(name: *const u16) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> *mut c_void;
    fn GetCurrentProcess() -> Handle;
    fn GetFirmwareType(kind: *mut u32) -> Bool;
    fn GetFirmwareEnvironmentVariableExW(
        name: *const u16,
        guid: *const u16,
        buffer: *mut c_void,
        size: u32,
        attributes: *mut u32,
    ) -> u32;
    fn SetFirmwareEnvironmentVariableExW(
        name: *const u16,
        guid: *const u16,
        value: *const c_void,
        size: u32,
        attributes: u32,
    ) -> Bool;
}

/// advapi32's OpenProcessToken and AdjustTokenPrivileges, looked up at
/// run time (`environment_privilege`) and not imported: gala.exe imports
/// kernel32 and ntdll and nothing else, so it starts on every image
/// (gala_mcp's has no advapi32), and only the boot entry's step needs
/// them.
type OpenProcessTokenFn = unsafe extern "system" fn(Handle, u32, *mut Handle) -> Bool;
type AdjustTokenPrivilegesFn =
    unsafe extern "system" fn(Handle, Bool, *const u8, u32, *mut u8, *mut u32) -> Bool;

const TOKEN_ADJUST_PRIVILEGES: u32 = 0x20;
const TOKEN_QUERY: u32 = 0x8;
/// SeSystemEnvironmentPrivilege's LUID.
const SE_SYSTEM_ENVIRONMENT: u32 = 22;
const SE_PRIVILEGE_ENABLED: u32 = 2;

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const SHARE_READ_WRITE: u32 = 3;
const OPEN_EXISTING: u32 = 3;
const INVALID: Handle = -1isize as Handle;

/// GalaDesktopAction's request (kernel/src/nt/action.rs).
const REQUEST_VERSION: u32 = 1;
const REQUEST_HEADER: usize = 40;
const MAX_TEXT: usize = 520;
const ACTION_SETUP_STEP: u32 = 16;
const ACTION_RESTART: u32 = 17;
const ERROR_NOT_SUPPORTED: u32 = 50;
const ERROR_PRIVILEGE_NOT_HELD: u32 = 1314;
const STATUS_PRIVILEGE_NOT_HELD: u32 = 0xc000_0061;

type DesktopAction = unsafe extern "system" fn(*const u8, u32, *mut u8, u32, *mut u32) -> u32;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

fn last_error() -> u32 {
    // SAFETY: no arguments.
    unsafe { GetLastError() }
}

/// The platform of a process on gala or Windows.
#[derive(Default)]
pub struct Win {
    /// GalaDesktopAction, once looked up (None inside: not there).
    action: Option<Option<DesktopAction>>,
    /// SeSystemEnvironmentPrivilege enabled (once tried: Err is why not).
    privilege: Option<Result<(), u32>>,
}

impl Win {
    fn desktop_action(&mut self) -> Option<DesktopAction> {
        *self.action.get_or_insert_with(|| {
            let ntdll = wide("ntdll.dll");
            // SAFETY: NUL-terminated names; the address, if any, is
            // GalaDesktopAction's, whose signature this is.
            unsafe {
                let module = GetModuleHandleW(ntdll.as_ptr());
                if module.is_null() {
                    return None;
                }
                let f = GetProcAddress(module, c"GalaDesktopAction".as_ptr().cast());
                (!f.is_null()).then(|| core::mem::transmute::<*mut c_void, DesktopAction>(f))
            }
        })
    }
}

impl Win {
    /// Enables SeSystemEnvironmentPrivilege in the process's token: Err
    /// (ERROR_PRIVILEGE_NOT_HELD, 1300 in GetLastError) when the token
    /// does not hold it.
    fn environment_privilege(&mut self) -> Result<(), u32> {
        *self.privilege.get_or_insert_with(|| {
            let advapi32 = wide("advapi32.dll");
            // SAFETY: a NUL-terminated name; the names looked up are
            // NUL-terminated, and each pointer found is the export of
            // that name, whose signature the types above give.
            let (open, adjust) = unsafe {
                let module = LoadLibraryW(advapi32.as_ptr());
                if module.is_null() {
                    return Err(last_error());
                }
                let open = GetProcAddress(module, c"OpenProcessToken".as_ptr().cast());
                let adjust = GetProcAddress(module, c"AdjustTokenPrivileges".as_ptr().cast());
                if open.is_null() || adjust.is_null() {
                    return Err(last_error());
                }
                (
                    core::mem::transmute::<*mut c_void, OpenProcessTokenFn>(open),
                    core::mem::transmute::<*mut c_void, AdjustTokenPrivilegesFn>(adjust),
                )
            };
            let mut token: Handle = core::ptr::null_mut();
            // SAFETY: the current process's pseudo-handle and an output
            // pointer.
            let opened = unsafe {
                open(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token)
            };
            if opened == 0 {
                return Err(last_error());
            }
            // TOKEN_PRIVILEGES: one LUID_AND_ATTRIBUTES.
            let mut new = [0u8; 16];
            new[0..4].copy_from_slice(&1u32.to_le_bytes());
            new[4..8].copy_from_slice(&SE_SYSTEM_ENVIRONMENT.to_le_bytes());
            new[12..16].copy_from_slice(&SE_PRIVILEGE_ENABLED.to_le_bytes());
            // SAFETY: the token just opened, our TOKEN_PRIVILEGES and no
            // previous state asked for.
            let (ok, error) = unsafe {
                let ok = adjust(
                    token,
                    0,
                    new.as_ptr(),
                    16,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                );
                let error = GetLastError();
                CloseHandle(token);
                (ok, error)
            };
            // AdjustTokenPrivileges succeeds with ERROR_NOT_ALL_ASSIGNED
            // (1300) for a privilege the token does not hold.
            match (ok, error) {
                (0, e) => Err(e),
                (_, 0) => Ok(()),
                (_, _) => Err(ERROR_PRIVILEGE_NOT_HELD),
            }
        })
    }
}

impl crate::bootentry::Variables for Win {
    fn get(&mut self, name: &str, guid: &str, buf: &mut [u8]) -> Result<usize, u32> {
        self.environment_privilege()?;
        let (name, guid) = (wide(name), wide(guid));
        let mut attributes = 0u32;
        // SAFETY: NUL-terminated strings and a buffer of the size given.
        let n = unsafe {
            GetFirmwareEnvironmentVariableExW(
                name.as_ptr(),
                guid.as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
                &mut attributes,
            )
        };
        // An empty variable reads as 0 bytes with no error.
        match (n, last_error()) {
            (0, e) if e != 0 => Err(e),
            (n, _) => Ok(n as usize),
        }
    }

    fn set(&mut self, name: &str, guid: &str, data: &[u8], attributes: u32) -> Result<(), u32> {
        self.environment_privilege()?;
        let (name, guid) = (wide(name), wide(guid));
        // SAFETY: NUL-terminated strings and the value's bytes.
        let ok = unsafe {
            SetFirmwareEnvironmentVariableExW(
                name.as_ptr(),
                guid.as_ptr(),
                data.as_ptr().cast(),
                data.len() as u32,
                attributes,
            )
        };
        if ok == 0 { Err(last_error()) } else { Ok(()) }
    }
}

/// An open file or device of `Win`'s (a kernel handle, never
/// dereferenced here).
#[derive(Clone, Copy)]
pub struct File(Handle);

impl Platform for Win {
    type Handle = File;

    fn read_file(&mut self, path: &str) -> Result<Vec<u8>, u32> {
        let p = wide(path);
        // SAFETY: plain calls with our buffers; the handle is closed.
        unsafe {
            let h = CreateFileW(
                p.as_ptr(),
                GENERIC_READ,
                SHARE_READ_WRITE,
                core::ptr::null_mut(),
                OPEN_EXISTING,
                0,
                core::ptr::null_mut(),
            );
            if h == INVALID {
                return Err(last_error());
            }
            let mut size = 0i64;
            let mut data = Vec::new();
            let ok =
                GetFileSizeEx(h, &mut size) != 0 && data.try_reserve_exact(size as usize).is_ok();
            if !ok {
                CloseHandle(h);
                return Err(crate::install::ERROR_NOT_ENOUGH_MEMORY);
            }
            data.resize(size as usize, 0);
            let mut at = 0usize;
            while at < data.len() {
                let mut got = 0u32;
                let chunk = (data.len() - at).min(1 << 20) as u32;
                if ReadFile(h, data.as_mut_ptr().add(at), chunk, &mut got, core::ptr::null_mut())
                    == 0
                    || got == 0
                {
                    let e = last_error();
                    CloseHandle(h);
                    return Err(e);
                }
                at += got as usize;
            }
            CloseHandle(h);
            Ok(data)
        }
    }

    fn open(&mut self, path: &str) -> Result<File, u32> {
        let p = wide(path);
        // SAFETY: a NUL-terminated name.
        let h = unsafe {
            CreateFileW(
                p.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                SHARE_READ_WRITE,
                core::ptr::null_mut(),
                OPEN_EXISTING,
                0,
                core::ptr::null_mut(),
            )
        };
        if h == INVALID { Err(last_error()) } else { Ok(File(h)) }
    }

    fn control(&mut self, h: File, code: u32, input: &[u8], output: &mut [u8]) -> Result<u32, u32> {
        let mut n = 0;
        // SAFETY: our buffers with their lengths.
        let ok = unsafe {
            DeviceIoControl(
                h.0,
                code,
                if input.is_empty() { core::ptr::null() } else { input.as_ptr().cast() },
                input.len() as u32,
                if output.is_empty() { core::ptr::null_mut() } else { output.as_mut_ptr().cast() },
                output.len() as u32,
                &mut n,
                core::ptr::null_mut(),
            )
        };
        if ok != 0 { Ok(n) } else { Err(last_error()) }
    }

    fn read_at(&mut self, h: File, sector: u64, buf: &mut [u8]) -> Result<(), u32> {
        let mut n = 0;
        // SAFETY: our buffer with its length.
        let ok = unsafe {
            SetFilePointerEx(h.0, (sector * 512) as i64, core::ptr::null_mut(), 0) != 0
                && ReadFile(h.0, buf.as_mut_ptr(), buf.len() as u32, &mut n, core::ptr::null_mut())
                    != 0
        };
        if ok && n as usize == buf.len() { Ok(()) } else { Err(last_error()) }
    }

    fn write_at(&mut self, h: File, sector: u64, data: &[u8]) -> Result<(), u32> {
        let mut n = 0;
        // SAFETY: our buffer with its length.
        let ok = unsafe {
            SetFilePointerEx(h.0, (sector * 512) as i64, core::ptr::null_mut(), 0) != 0
                && WriteFile(h.0, data.as_ptr(), data.len() as u32, &mut n, core::ptr::null_mut())
                    != 0
        };
        if ok && n as usize == data.len() { Ok(()) } else { Err(last_error()) }
    }

    fn flush(&mut self, h: File) -> Result<(), u32> {
        // SAFETY: an open handle.
        if unsafe { FlushFileBuffers(h.0) } != 0 { Ok(()) } else { Err(last_error()) }
    }

    fn close(&mut self, h: File) {
        // SAFETY: an open handle, closed once.
        unsafe { CloseHandle(h.0) };
    }

    /// The clock and `salt` mixed (version-4 and variant bits set).
    fn guid(&mut self, salt: u64) -> [u8; 16] {
        let mut t = 0u64;
        // SAFETY: an output pointer.
        unsafe { GetSystemTimeAsFileTime(&mut t) };
        crate::install::guid_from(t, salt)
    }

    /// GetFirmwareType's answer on x86 and x86-64: FirmwareTypeBios (1) is a
    /// BIOS machine, anything else (or a failed call) UEFI. An ARM64
    /// machine has no BIOS: there it is UEFI whatever the call says (a
    /// kernel that came up through a handover has no runtime services,
    /// and kernel32 then answers BIOS: ARCHITECTURE "UEFI runtime
    /// services").
    fn firmware(&mut self) -> crate::install::Firmware {
        if !cfg!(any(target_arch = "x86", target_arch = "x86_64")) {
            return crate::install::Firmware::Uefi;
        }
        let mut kind = 0u32;
        // SAFETY: an output pointer.
        let ok = unsafe { GetFirmwareType(&mut kind) } != 0;
        if ok && kind == 1 {
            crate::install::Firmware::Bios
        } else {
            crate::install::Firmware::Uefi
        }
    }

    fn restart(&mut self) -> Result<(), u32> {
        let Some(action) = self.desktop_action() else { return Err(ERROR_NOT_SUPPORTED) };
        let mut request = [0u8; REQUEST_HEADER];
        request[0..4].copy_from_slice(&REQUEST_VERSION.to_le_bytes());
        request[4..8].copy_from_slice(&ACTION_RESTART.to_le_bytes());
        let mut got = 0u32;
        // SAFETY: GalaDesktopAction with our request and no output.
        let status = unsafe {
            action(request.as_ptr(), request.len() as u32, core::ptr::null_mut(), 0, &mut got)
        };
        match status {
            0 => Ok(()),
            STATUS_PRIVILEGE_NOT_HELD => Err(ERROR_PRIVILEGE_NOT_HELD),
            _ => Err(ERROR_NOT_SUPPORTED),
        }
    }

    fn note(&mut self, p: &Progress<'_>) {
        let Some(action) = self.desktop_action() else { return };
        let request = crate::install::step_request(p, REQUEST_VERSION, ACTION_SETUP_STEP);
        let request = &request[..request.len().min(REQUEST_HEADER + 2 * MAX_TEXT)];
        let mut got = 0u32;
        // SAFETY: GalaDesktopAction with our request and no output; what it
        // answers changes nothing here (the step goes on either way).
        unsafe {
            action(request.as_ptr(), request.len() as u32, core::ptr::null_mut(), 0, &mut got);
        }
    }
}
