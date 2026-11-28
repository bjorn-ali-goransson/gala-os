//! The keyed mutex a Direct3D runtime hands a shared surface over with
//! (D3DKMT's nine `*KeyedMutex*` calls), and gala's kernel object behind
//! them (nt::keyed_mutex).
//!
//! A keyed mutex is not a mutex a thread owns. It is held by the
//! *handle* that took it, and it is taken and given back *at a key*: a
//! release names the key the next acquire must ask for and a fence value
//! that travels with it, and an acquire for any other key waits. That is
//! how two Direct3D devices pass one texture between them -- the
//! producer releases at the key the consumer acquires at, and the fence
//! says which frame the surface holds. DXVK's d3d11 asks for one for
//! every shared texture, and refusing the create is what stops Word
//! ("DxvkKeyedMutex: Failed to create mutex").
//!
//! gala has no display driver (GPU G2), so no surface is shared between
//! processes yet -- but the object itself is not about surfaces, and
//! within one process a runtime's own handover works exactly as it does
//! on Windows. The behaviour here is measured (`user/keyedmutex_test`,
//! which passes on real Windows): the initial value is both the key the
//! mutex starts at and the fence a first acquire reads; acquiring on the
//! handle that already holds it is STATUS_INVALID_PARAMETER, not a wait;
//! releasing when another handle holds it is the same; destroying the
//! holding handle abandons the mutex for good, and every later call on
//! any other handle answers STATUS_ABANDONED; destroying a handle that
//! holds nothing leaves the object alive for the others; private runtime
//! data has its size fixed when the mutex is created, and a buffer of
//! any other size -- or one offered to a mutex created without data --
//! is refused without the mutex changing hands.
//!
//! The v1 and v2 forms are one object: the v2 calls add the private
//! data and the create's flags, and a v1 release is seen by a v2
//! acquire. `D3DKMTOpenKeyedMutex2`'s buffer is an in-parameter the
//! measurement showed untouched, so it is not marshalled at all.
//!
//! All nine go to the kernel as one service with an operation number
//! (`GalaKeyedMutex`), because they are one object's operations and
//! differ only in what they carry; the marshalling is here, so a WOW64
//! program needs one argument-shape row (wow64::generic).
//!
//! Observability: the first mutex a process creates leaves a "reached"
//! row with the size of its private data, because a runtime that got its
//! mutex is not refused anything and leaves nothing else behind; private
//! data over gala's bound leaves an "unsupported" row naming the bound,
//! with the size asked for as its detail.

use super::{reached, unsupported};
use core::sync::atomic::{AtomicBool, Ordering};

const STATUS_SUCCESS: i32 = 0;
const STATUS_INVALID_PARAMETER: i32 = 0xc000_000d_u32 as i32;

/// gala's bound on the private runtime data, which the kernel enforces
/// (nt::keyed_mutex `PRIVATE_MAX`); named here only for the ledger row.
const PRIVATE_MAX: u32 = 2048;

/// The operations of the one service.
const OP_CREATE: usize = 1;
const OP_OPEN: usize = 2;
const OP_ACQUIRE: usize = 3;
const OP_RELEASE: usize = 4;
const OP_DESTROY: usize = 5;

#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GalaKeyedMutex(op: usize, args: *mut Args, timeout: *const i64, private: *mut u8) -> u32;
}

/// The block the service reads and writes, laid out alike in x86 and x64
/// so one argument shape serves both (nt::keyed_mutex `ARGS_LEN`). It is
/// gala's own, not a D3DKMT structure: the nine calls marshal into it.
#[repr(C)]
#[derive(Default)]
struct Args {
    handle: u32,
    shared: u32,
    key: u64,
    fence: u64,
    initial: u64,
    flags: u32,
    private_size: u32,
}

/// D3DKMT_CREATEKEYEDMUTEX.
#[repr(C)]
pub struct Create {
    initial: u64,
    shared: u32,
    mutex: u32,
}

/// D3DKMT_CREATEKEYEDMUTEX2, which adds the private runtime data and the
/// flags (of which only NtSecuritySharing is defined: it asks for an NT
/// handle instead of a global one, and `hSharedHandle` comes back 0).
#[repr(C)]
pub struct Create2 {
    initial: u64,
    shared: u32,
    mutex: u32,
    private: *mut u8,
    private_size: u32,
    flags: u32,
}

/// D3DKMT_OPENKEYEDMUTEX.
#[repr(C)]
pub struct Open {
    shared: u32,
    mutex: u32,
}

/// D3DKMT_OPENKEYEDMUTEX2. Its buffer is the private data the opener
/// offers, which Windows leaves untouched: nothing is marshalled.
#[repr(C)]
pub struct Open2 {
    shared: u32,
    mutex: u32,
    private: *mut u8,
    private_size: u32,
}

/// D3DKMT_ACQUIREKEYEDMUTEX: the key to take it at, how long to wait
/// (a `PLARGE_INTEGER`; null waits forever) and the fence the release
/// left, back.
#[repr(C)]
pub struct Acquire {
    mutex: u32,
    key: u64,
    timeout: *const i64,
    fence: u64,
}

/// D3DKMT_ACQUIREKEYEDMUTEX2, which also reads the private data out.
#[repr(C)]
pub struct Acquire2 {
    mutex: u32,
    key: u64,
    timeout: *const i64,
    fence: u64,
    private: *mut u8,
    private_size: u32,
}

/// D3DKMT_RELEASEKEYEDMUTEX: the key the next acquire must ask for and
/// the fence that travels to it.
#[repr(C)]
pub struct Release {
    mutex: u32,
    key: u64,
    fence: u64,
}

/// D3DKMT_RELEASEKEYEDMUTEX2, which also writes the private data.
#[repr(C)]
pub struct Release2 {
    mutex: u32,
    key: u64,
    fence: u64,
    private: *mut u8,
    private_size: u32,
}

/// D3DKMT_DESTROYKEYEDMUTEX.
#[repr(C)]
pub struct Destroy {
    mutex: u32,
}

/// The one service behind all nine calls. `private` is the caller's own
/// buffer: the kernel reads or writes exactly `args.private_size` bytes
/// of it, and nothing when that is 0.
fn call(op: usize, args: &mut Args, timeout: *const i64, private: *mut u8) -> i32 {
    // SAFETY: our own block, the caller's timeout (null or a
    // LARGE_INTEGER) and the caller's buffer, bounded by the size in the
    // block.
    unsafe { GalaKeyedMutex(op, args, timeout, private) as i32 }
}

/// A row for the first mutex a process creates, the size of its private
/// runtime data as the detail: a runtime that got its mutex is refused
/// nothing and leaves nothing else behind, so this row is what says it
/// asked.
fn note_create(private_size: u32) {
    static MADE: AtomicBool = AtomicBool::new(false);
    if !MADE.swap(true, Ordering::Relaxed) {
        reached(b"gdi32.dll!D3DKMTCreateKeyedMutex(made)", u64::from(private_size));
    }
}

/// Private runtime data over gala's bound, the size asked for as the
/// detail: the one way a create of gala's can fail that a Windows would
/// not, so it says so by name.
fn note_too_big(private_size: u32) {
    if private_size > PRIVATE_MAX {
        unsupported(
            b"gdi32.dll!D3DKMTCreateKeyedMutex2(private data over 2048 bytes)",
            u64::from(private_size),
        );
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn D3DKMTCreateKeyedMutex(info: *mut Create) -> i32 {
    // SAFETY: the caller's D3DKMT_CREATEKEYEDMUTEX, or nothing (which is
    // what the one argument being required means).
    let Some(info) = (unsafe { info.as_mut() }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let mut args = Args { initial: info.initial, ..Args::default() };
    let status = call(OP_CREATE, &mut args, core::ptr::null(), core::ptr::null_mut());
    if status == STATUS_SUCCESS {
        info.mutex = args.handle;
        info.shared = args.shared;
        note_create(0);
    }
    status
}

#[unsafe(no_mangle)]
pub extern "system" fn D3DKMTCreateKeyedMutex2(info: *mut Create2) -> i32 {
    // SAFETY: the caller's D3DKMT_CREATEKEYEDMUTEX2, or nothing.
    let Some(info) = (unsafe { info.as_mut() }) else {
        return STATUS_INVALID_PARAMETER;
    };
    note_too_big(info.private_size);
    let mut args = Args {
        initial: info.initial,
        flags: info.flags,
        private_size: info.private_size,
        ..Args::default()
    };
    let status = call(OP_CREATE, &mut args, core::ptr::null(), info.private);
    if status == STATUS_SUCCESS {
        info.mutex = args.handle;
        info.shared = args.shared;
        note_create(info.private_size);
    }
    status
}

#[unsafe(no_mangle)]
pub extern "system" fn D3DKMTOpenKeyedMutex(info: *mut Open) -> i32 {
    // SAFETY: the caller's D3DKMT_OPENKEYEDMUTEX, or nothing.
    let Some(info) = (unsafe { info.as_mut() }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let mut args = Args { shared: info.shared, ..Args::default() };
    let status = call(OP_OPEN, &mut args, core::ptr::null(), core::ptr::null_mut());
    if status == STATUS_SUCCESS {
        info.mutex = args.handle;
    }
    status
}

#[unsafe(no_mangle)]
pub extern "system" fn D3DKMTOpenKeyedMutex2(info: *mut Open2) -> i32 {
    // SAFETY: the caller's D3DKMT_OPENKEYEDMUTEX2, or nothing.
    let Some(info) = (unsafe { info.as_mut() }) else {
        return STATUS_INVALID_PARAMETER;
    };
    // Its buffer stays as the caller left it: nothing is marshalled.
    let mut args = Args { shared: info.shared, ..Args::default() };
    let status = call(OP_OPEN, &mut args, core::ptr::null(), core::ptr::null_mut());
    if status == STATUS_SUCCESS {
        info.mutex = args.handle;
    }
    status
}

#[unsafe(no_mangle)]
pub extern "system" fn D3DKMTAcquireKeyedMutex(info: *mut Acquire) -> i32 {
    // SAFETY: the caller's D3DKMT_ACQUIREKEYEDMUTEX, or nothing.
    let Some(info) = (unsafe { info.as_mut() }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let mut args = Args { handle: info.mutex, key: info.key, ..Args::default() };
    let status = call(OP_ACQUIRE, &mut args, info.timeout, core::ptr::null_mut());
    if status == STATUS_SUCCESS {
        info.fence = args.fence;
    }
    status
}

#[unsafe(no_mangle)]
pub extern "system" fn D3DKMTAcquireKeyedMutex2(info: *mut Acquire2) -> i32 {
    // SAFETY: the caller's D3DKMT_ACQUIREKEYEDMUTEX2, or nothing.
    let Some(info) = (unsafe { info.as_mut() }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let mut args = Args {
        handle: info.mutex,
        key: info.key,
        private_size: info.private_size,
        ..Args::default()
    };
    let status = call(OP_ACQUIRE, &mut args, info.timeout, info.private);
    if status == STATUS_SUCCESS {
        info.fence = args.fence;
    }
    status
}

#[unsafe(no_mangle)]
pub extern "system" fn D3DKMTReleaseKeyedMutex(info: *mut Release) -> i32 {
    // SAFETY: the caller's D3DKMT_RELEASEKEYEDMUTEX, or nothing.
    let Some(info) = (unsafe { info.as_ref() }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let mut args = Args { handle: info.mutex, key: info.key, fence: info.fence, ..Args::default() };
    call(OP_RELEASE, &mut args, core::ptr::null(), core::ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "system" fn D3DKMTReleaseKeyedMutex2(info: *mut Release2) -> i32 {
    // SAFETY: the caller's D3DKMT_RELEASEKEYEDMUTEX2, or nothing.
    let Some(info) = (unsafe { info.as_ref() }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let mut args = Args {
        handle: info.mutex,
        key: info.key,
        fence: info.fence,
        private_size: info.private_size,
        ..Args::default()
    };
    call(OP_RELEASE, &mut args, core::ptr::null(), info.private)
}

#[unsafe(no_mangle)]
pub extern "system" fn D3DKMTDestroyKeyedMutex(info: *const Destroy) -> i32 {
    // SAFETY: the caller's D3DKMT_DESTROYKEYEDMUTEX, or nothing.
    let Some(info) = (unsafe { info.as_ref() }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let mut args = Args { handle: info.mutex, ..Args::default() };
    call(OP_DESTROY, &mut args, core::ptr::null(), core::ptr::null_mut())
}
