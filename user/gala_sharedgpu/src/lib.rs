//! The way to `\\.\SharedGpuResource`, gala's shared GPU resource
//! device (`kernel/src/nt/sharedgpu.rs`), shared by the two DLLs of
//! gala's own that speak to it.
//!
//! The device is not Windows' -- it is the protocol DXVK uses for a
//! Direct3D shared texture, published in DXVK's own source -- and three
//! of its fourteen requests are DXVK's, sent by DXVK itself. The eleven
//! here are gala's own, in the vendor-private function range: the
//! Vulkan layer's three (`user/vk_layer_gala`), which register a
//! section, find the section a global handle names and let a
//! registration go; gdi32's two (`user/gdi32/src/d3dkmt.rs`), which
//! write and read back the private runtime data a Direct3D runtime
//! describes a shared texture with; and the layer's six for a shared
//! timeline semaphore -- make one, open one, signal it, read its value,
//! wait for a value, let it go -- which a Direct3D hand-over needs
//! because lavapipe exports no semaphore of any Windows handle type.
//!
//! What is here is the plumbing and nothing else: the handle, opened
//! once and kept, and one request on it. A failure comes back as the
//! status it failed with, so each DLL records it in the ledger under its
//! own name rather than this crate's -- there is no name this crate
//! could use that would say which DLL was refused.

#![no_std]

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
        h: usize,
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
    fn NtClose(h: usize) -> u32;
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

const STATUS_SUCCESS: u32 = 0;
const OBJ_CASE_INSENSITIVE: u32 = 0x40;

/// The status a request gets when there is no such device: a gala
/// without it, or a Windows, which has none at all.
pub const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xc000_0034;

/// `\Device\SharedGpuResource`'s DOS name, as DXVK opens it.
const DEVICE_PATH: &[u16] = &[
    0x5c, 0x3f, 0x3f, 0x5c, // \??\
    0x53, 0x68, 0x61, 0x72, 0x65, 0x64, // Shared
    0x47, 0x70, 0x75, // Gpu
    0x52, 0x65, 0x73, 0x6f, 0x75, 0x72, 0x63, 0x65, // Resource
];

/// gala's eleven requests, `ctl_code(FILE_DEVICE_VIDEO = 0x23, function,
/// METHOD_BUFFERED, access)` with the function in the vendor-private
/// range (0x800 and up) so no number here can collide with one some
/// future third party sends this device. The kernel pins the same
/// arithmetic (`nt::sharedgpu`, `galas_codes_are_private_and_distinct`).
pub const IOCTL_REGISTER: u32 = (0x23 << 16) | (2 << 14) | (0x800 << 2);
pub const IOCTL_SECTION: u32 = (0x23 << 16) | (1 << 14) | (0x801 << 2);
pub const IOCTL_RELEASE: u32 = (0x23 << 16) | (2 << 14) | (0x802 << 2);
pub const IOCTL_SET_RUNTIME: u32 = (0x23 << 16) | (2 << 14) | (0x803 << 2);
pub const IOCTL_GET_RUNTIME: u32 = (0x23 << 16) | (1 << 14) | (0x804 << 2);
pub const IOCTL_FENCE_CREATE: u32 = (0x23 << 16) | (2 << 14) | (0x805 << 2);
pub const IOCTL_FENCE_OPEN: u32 = (0x23 << 16) | (2 << 14) | (0x806 << 2);
pub const IOCTL_FENCE_SIGNAL: u32 = (0x23 << 16) | (2 << 14) | (0x807 << 2);
pub const IOCTL_FENCE_VALUE: u32 = (0x23 << 16) | (1 << 14) | (0x808 << 2);
pub const IOCTL_FENCE_WAIT: u32 = (0x23 << 16) | (1 << 14) | (0x809 << 2);
pub const IOCTL_FENCE_RELEASE: u32 = (0x23 << 16) | (2 << 14) | (0x80a << 2);

/// A fence signal's input: the handle, four bytes of padding so the
/// value is where a `u64` belongs, and the value.
pub const FENCE_SIGNAL_LEN: usize = 16;
/// A fence wait's input: the handle, the flags (bit 0: a timeout is
/// given, else the wait is for ever), the value waited for and the NT
/// timeout (100 ns units, negative relative).
pub const FENCE_WAIT_LEN: usize = 24;

/// The open handle, per DLL. The kernel's requests of gala's own do not
/// touch the per-file binding DXVK's IOCTL_OPEN makes, so one handle
/// serves every resource. 0 is "not opened yet" and `usize::MAX` "the
/// device is not there", which is a boot without it rather than a
/// per-call failure and so is remembered.
static DEVICE_HANDLE: AtomicUsize = AtomicUsize::new(0);
const DEVICE_ABSENT: usize = usize::MAX;

/// The device handle, opening it on the first request. The error is the
/// status the open failed with -- STATUS_OBJECT_NAME_NOT_FOUND where
/// there is no such device -- and once it has failed that is the answer
/// every later call gets without asking again.
pub fn device() -> Result<usize, u32> {
    match DEVICE_HANDLE.load(Ordering::Acquire) {
        0 => {}
        DEVICE_ABSENT => return Err(STATUS_OBJECT_NAME_NOT_FOUND),
        h => return Ok(h),
    }
    let name = UnicodeString {
        length: (DEVICE_PATH.len() * 2) as u16,
        maximum_length: (DEVICE_PATH.len() * 2) as u16,
        buffer: DEVICE_PATH.as_ptr(),
    };
    let attributes = ObjectAttributes {
        length: core::mem::size_of::<ObjectAttributes>() as u32,
        root_directory: 0,
        object_name: &name,
        attributes: OBJ_CASE_INSENSITIVE,
        security_descriptor: 0,
        security_quality_of_service: 0,
    };
    let mut handle = 0usize;
    let mut iosb = [0usize; 2];
    // SAFETY: valid in and out pointers; the name outlives the call.
    let status = unsafe {
        NtCreateFile(
            &mut handle,
            0xc010_0000, // GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE
            &attributes,
            &mut iosb,
            core::ptr::null(),
            0,
            3,    // FILE_SHARE_READ | FILE_SHARE_WRITE
            1,    // FILE_OPEN
            0x60, // FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE
            core::ptr::null(),
            0,
        )
    };
    if status != STATUS_SUCCESS {
        DEVICE_HANDLE.store(DEVICE_ABSENT, Ordering::Release);
        return Err(status);
    }
    // Two threads may have opened it at once; the loser closes its own,
    // so the handle this DLL keeps is whichever landed first.
    match DEVICE_HANDLE.compare_exchange(0, handle, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => Ok(handle),
        Err(kept) => {
            // SAFETY: a handle this call opened and no one else has.
            unsafe { NtClose(handle) };
            Ok(kept)
        }
    }
}

/// One request: the input bytes in, the output bytes out, and how many
/// of the output the device wrote. Every request this device takes is
/// METHOD_BUFFERED and answered before the call returns, so there is
/// nothing to wait for.
pub fn control(code: u32, input: &[u8], output: &mut [u8]) -> Result<usize, u32> {
    let handle = device()?;
    let mut iosb = [0usize; 2];
    // SAFETY: valid buffers with their own lengths; the request is
    // answered before the call returns, so the IO_STATUS_BLOCK and both
    // buffers outlive it.
    let status = unsafe {
        NtDeviceIoControlFile(
            handle,
            0,
            0,
            0,
            &mut iosb,
            code,
            input.as_ptr(),
            input.len() as u32,
            output.as_mut_ptr(),
            output.len() as u32,
        )
    };
    if status == STATUS_SUCCESS { Ok(iosb[1]) } else { Err(status) }
}
