//! NotifyAddrChange and CancelIPChangeNotify (iphlpapi.h): a wait for
//! the next change of the machine's address configuration (a DHCP lease
//! came, changed or was lost). Windows' iphlpapi asks its NSI driver,
//! whose interface is undocumented; gala's asks AFD with its own request,
//! GALA_IOCTL_AFD_ADDRESS_CHANGE (docs/ARCHITECTURE.md, "Network
//! interfaces"), on one helper handle the process keeps (opened at the
//! first call, never closed: the handle NotifyAddrChange gives is one a
//! program is told not to close).
//!
//! As Microsoft documents it: with an OVERLAPPED the call returns
//! ERROR_IO_PENDING, puts the handle in *Handle, and completes the
//! OVERLAPPED (its event signaled, Internal the status) at the next
//! change; without one it returns NO_ERROR once a change has happened.
//! CancelIPChangeNotify(Overlapped) cancels the request made with that
//! OVERLAPPED (TRUE; FALSE when there is none to cancel).

use core::ffi::c_void;
use core::sync::atomic::{AtomicUsize, Ordering};

#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn NtCreateFile(
        handle: *mut usize,
        access: u32,
        attributes: *const ObjectAttributes,
        iosb: *mut [usize; 2],
        allocation: *const i64,
        file_attributes: u32,
        share: u32,
        disposition: u32,
        options: u32,
        ea: *const u8,
        ea_length: u32,
    ) -> u32;
    fn NtDeviceIoControlFile(
        handle: usize,
        event: usize,
        apc: usize,
        apc_context: usize,
        iosb: *mut [usize; 2],
        code: u32,
        input: *const u8,
        input_length: u32,
        output: *mut u8,
        output_length: u32,
    ) -> u32;
    fn NtCancelIoFileEx(handle: usize, request: *mut [usize; 2], iosb: *mut [usize; 2]) -> u32;
    fn NtClose(handle: usize) -> u32;
    fn RtlNtStatusToDosError(status: u32) -> u32;
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn CreateEventW(attrs: *mut c_void, manual: i32, initial: i32, name: *const u16) -> usize;
    fn WaitForSingleObject(h: usize, ms: u32) -> u32;
    fn CloseHandle(h: usize) -> i32;
    fn SetLastError(e: u32);
}

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root_directory: usize,
    object_name: *const UnicodeString,
    attributes: u32,
    security_descriptor: usize,
    security_quality_of_service: usize,
}

/// OVERLAPPED: Internal and InternalHigh are the IO_STATUS_BLOCK.
#[repr(C)]
pub struct Overlapped {
    iosb: [usize; 2],
    offset: u64,
    event: usize,
}

/// kernel/src/nt/afd.rs: GALA_IOCTL_AFD_ADDRESS_CHANGE.
const GALA_IOCTL_AFD_ADDRESS_CHANGE: u32 = 0x12fc3;

const NO_ERROR: u32 = 0;
const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
const ERROR_NOT_FOUND: u32 = 1168;
const ERROR_IO_PENDING: u32 = 997;
const STATUS_PENDING: u32 = 0x103;
const INFINITE: u32 = u32::MAX;

/// The process's helper handle (0: not opened yet).
static HELPER: AtomicUsize = AtomicUsize::new(0);

/// The helper handle: `\Device\Afd\Endpoint` with no open packet (AFD's
/// helper, which takes this request and polls); NTSTATUS on failure.
fn helper() -> Result<usize, u32> {
    let h = HELPER.load(Ordering::Acquire);
    if h != 0 {
        return Ok(h);
    }
    let mut path = [0u16; 20];
    for (i, c) in "\\Device\\Afd\\Endpoint".encode_utf16().enumerate() {
        path[i] = c;
    }
    let name = UnicodeString { length: 40, maximum_length: 40, buffer: path.as_ptr() };
    let attributes = ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root_directory: 0,
        object_name: &name,
        attributes: 0x40, // OBJ_CASE_INSENSITIVE
        security_descriptor: 0,
        security_quality_of_service: 0,
    };
    let (mut handle, mut iosb) = (0usize, [0usize; 2]);
    // SAFETY: valid pointers to the structures above; no extended
    // attributes.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            0xc010_0000, // GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE
            &attributes,
            &mut iosb,
            core::ptr::null(),
            0,
            3, // FILE_SHARE_READ | FILE_SHARE_WRITE
            3, // FILE_OPEN_IF
            0,
            core::ptr::null(),
            0,
        )
    };
    if status != 0 {
        return Err(status);
    }
    // Two threads racing here: the first handle stays, the other goes.
    match HELPER.compare_exchange(0, handle, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => Ok(handle),
        Err(kept) => {
            // SAFETY: the handle opened above, not handed out.
            unsafe { NtClose(handle) };
            Ok(kept)
        }
    }
}

fn dos_error(status: u32) -> u32 {
    // SAFETY: a plain call.
    unsafe { RtlNtStatusToDosError(status) }
}

/// NotifyAddrChange(Handle, Overlapped).
#[unsafe(no_mangle)]
pub extern "system" fn NotifyAddrChange(handle: *mut usize, overlapped: *mut Overlapped) -> u32 {
    let h = match helper() {
        Ok(h) => h,
        Err(status) => return dos_error(status),
    };
    if !overlapped.is_null() {
        // SAFETY: the caller's OVERLAPPED, which lives until the request
        // ends (the documented contract).
        let (event, iosb) = unsafe { ((*overlapped).event, &raw mut (*overlapped).iosb) };
        // SAFETY: the request completes into the caller's OVERLAPPED.
        let status = unsafe {
            NtDeviceIoControlFile(
                h,
                event,
                0,
                overlapped as usize,
                iosb,
                GALA_IOCTL_AFD_ADDRESS_CHANGE,
                core::ptr::null(),
                0,
                core::ptr::null_mut(),
                0,
            )
        };
        if !handle.is_null() {
            // SAFETY: the caller's HANDLE.
            unsafe { *handle = h };
        }
        return match status {
            STATUS_PENDING => ERROR_IO_PENDING,
            0 => NO_ERROR,
            s => dos_error(s),
        };
    }
    // Synchronous: a request of our own, waited for.
    // SAFETY: a fresh unnamed manual-reset event.
    let event = unsafe { CreateEventW(core::ptr::null_mut(), 1, 0, core::ptr::null()) };
    if event == 0 {
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    let mut iosb = [0usize; 2];
    // SAFETY: our event and IO_STATUS_BLOCK, which outlive the request
    // (waited for below).
    let mut status = unsafe {
        NtDeviceIoControlFile(
            h,
            event,
            0,
            0,
            &mut iosb,
            GALA_IOCTL_AFD_ADDRESS_CHANGE,
            core::ptr::null(),
            0,
            core::ptr::null_mut(),
            0,
        )
    };
    if status == STATUS_PENDING {
        // SAFETY: our event.
        unsafe { WaitForSingleObject(event, INFINITE) };
        status = iosb[0] as u32;
    }
    // SAFETY: our event.
    unsafe { CloseHandle(event) };
    if status == 0 { NO_ERROR } else { dos_error(status) }
}

/// CancelIPChangeNotify(notifyOverlapped).
#[unsafe(no_mangle)]
pub extern "system" fn CancelIPChangeNotify(overlapped: *mut Overlapped) -> i32 {
    let h = HELPER.load(Ordering::Acquire);
    if overlapped.is_null() || h == 0 {
        // SAFETY: a plain call.
        unsafe { SetLastError(ERROR_NOT_FOUND) };
        return 0;
    }
    let mut iosb = [0usize; 2];
    // SAFETY: the request is named by the caller's OVERLAPPED's status
    // block, which is what NotifyAddrChange passed.
    let status = unsafe { NtCancelIoFileEx(h, &raw mut (*overlapped).iosb, &mut iosb) };
    if status == 0 {
        1
    } else {
        // SAFETY: a plain call.
        unsafe { SetLastError(dos_error(status)) };
        0
    }
}
