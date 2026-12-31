//! The shared GPU resource device, `\Device\SharedGpuResource`, which a
//! Win32 program opens as `\\.\SharedGpuResource`.
//!
//! **This device is not Windows'.** Real Windows has no such device: an
//! open of that name answers ERROR_FILE_NOT_FOUND (measured;
//! `user/vk_share_test` stops there on a Windows machine, which is the
//! measurement). It is the protocol DXVK uses for a Direct3D shared
//! texture when the driver's Vulkan handle alone cannot carry a
//! texture's shape -- published in DXVK's own source
//! (`src/util/util_shared_res.cpp`) -- and gala answers it for the same
//! reason gala registers lavapipe as the system's Vulkan driver: gala's
//! Direct3D 11 *is* DXVK (THIRD_PARTY.md). A gala that implements
//! Direct3D itself has no use for this device and it goes; until then an
//! Office that shares a texture reaches it, because DXVK's
//! `OpenSharedResourceGeneric` has no other path on Windows and no
//! configuration switch turns it off. ARCHITECTURE "Sharing a texture"
//! names this as the one deliberate exception to "the expected results
//! are real Windows'".
//!
//! Two kinds of object live here. A *resource* is one shared
//! allocation: the section its memory lives in, the 32-bit handle a
//! program names it by, and two blocks of bytes the creator wrote -- DXVK's own metadata, and the private
//! runtime data a Direct3D runtime describes a shared texture with
//! (`user/gdi32/src/d3dkmt.rs`), which is the only one of the two that
//! carries the texture's keyed mutex. The 32-bit handle is what Windows calls a
//! D3DKMT global handle, and it has the shape a Direct3D runtime expects
//! of one: measured on a Windows machine, the handle a shared Direct3D
//! 11 texture is given is 32-bit with its top two bits never both zero
//! (one runtime answered the same request with a `0x4...` value and
//! then a `0x8...` one), which is how a runtime tells a global handle
//! from an NT handle -- DXVK refuses a handle with neither bit set
//! before it asks this device anything. So a handle here is
//! `HANDLE_INSTANCE` over a counter in the low 30 bits: never 0, so a
//! program cannot mistake it for failure, never a sign-extended NT
//! handle, and never reused in a boot (SECURITY "A shared GPU
//! resource").
//!
//! Three of the eight requests are DXVK's and their numbers are DXVK's
//! (`ctl_code` spells out the arithmetic, and a host test pins the
//! three): open a file on the resource a global handle names, write the
//! metadata through it, read the metadata back. The other five are
//! gala's own, in the vendor-private function range that no third party
//! uses, and only gala's own DLLs call them. Three are the Vulkan
//! layer's (`user/vk_layer_gala`): register a section and get the global
//! handle for it, find the section a global handle names, and let the
//! resource go. That is the whole of the sharing: the layer exports and
//! imports Vulkan memory, this device is where the two sides meet. The
//! next two are gdi32's, for the private runtime data: write it,
//! read it back. The last six are the Vulkan layer's again, for the
//! fence: make one, open one, signal it, read its value, wait for a
//! value, let it go. Every one of the eleven names its object by the
//! global handle in the input rather than through a bound file, as
//! DXVK's three do, because the calls that carry them name an object
//! and never open a file on it.
//!
//! A *fence* is one shared timeline: a value that only goes up, which
//! two Direct3D devices hand a texture over by. It is the other half of
//! a keyed-mutex hand-over -- the mutex says whose turn it is and the
//! fence says which frame the surface holds -- and it is here for the
//! same reason the memory is: lavapipe exports no semaphore of any
//! Windows handle type (`lvp_GetPhysicalDeviceExternalSemaphoreProperties`
//! answers only for a binary semaphore over a sync fd), so a shared
//! Vulkan timeline semaphore has to be an object of gala's with the
//! layer keeping each device's own semaphore in step with it. A fence's
//! handle comes out of the same counter a resource's does, so no handle
//! here names both. Its value is signalled above the one it holds, as
//! Vulkan requires of `vkSignalSemaphore`, and a wait for a value it
//! has not reached blocks on an event of its own until a signal reaches
//! it (the same way nt::keyed_mutex's acquire waits).
//!
//! The resource lives while it is registered and while any file is open
//! on it; the fence while anyone holds it open or waits on it; the memory itself lives as long as anyone's mapping of the
//! section, so a release while another device still has the memory
//! imported takes the *name* away and not the pages, which is what
//! Windows' refcounted resource does. A kernel handover is refused while
//! a resource exists (`any_open`), because this state is not carried.

use alloc::vec::Vec;

use super::object::{Event, EventType, KObject, ObjectBody, ObjectRef};
use super::status::NtStatus;
use super::wait::{self, Dispatcher, Timeout};
use crate::mm::heap::{KArc, TryVec};
use crate::sync::IrqMutex;

/// The device, and the DOS name a program opens (`\\.\SharedGpuResource`).
pub const DEVICE: &str = "\\Device\\SharedGpuResource";
pub const LINK: &str = "\\??\\SharedGpuResource";

/// CTL_CODE(DeviceType, Function, Method, Access), spelled out because
/// three of the six numbers below have to come out exactly as DXVK's
/// header makes them (`ioctl_codes_are_dxvks`).
const fn ctl_code(device: u32, function: u32, method: u32, access: u32) -> u32 {
    (device << 16) | (access << 14) | (function << 2) | method
}

const FILE_DEVICE_VIDEO: u32 = 0x23;
const METHOD_BUFFERED: u32 = 0;
const FILE_READ_ACCESS: u32 = 1;
const FILE_WRITE_ACCESS: u32 = 2;

/// DXVK's three (src/util/util_shared_res.cpp).
pub const IOCTL_OPEN: u32 = ctl_code(FILE_DEVICE_VIDEO, 1, METHOD_BUFFERED, FILE_WRITE_ACCESS);
pub const IOCTL_SET_METADATA: u32 =
    ctl_code(FILE_DEVICE_VIDEO, 4, METHOD_BUFFERED, FILE_WRITE_ACCESS);
pub const IOCTL_GET_METADATA: u32 =
    ctl_code(FILE_DEVICE_VIDEO, 5, METHOD_BUFFERED, FILE_READ_ACCESS);

/// gala's three, for gala's Vulkan layer alone: a section in, the global
/// handle out; a global handle in, a section handle out; a global handle
/// in, the resource let go. The function numbers are in the
/// vendor-private range (0x800 and up) so they cannot collide with a
/// number some future third party sends this device.
pub const IOCTL_REGISTER: u32 =
    ctl_code(FILE_DEVICE_VIDEO, 0x800, METHOD_BUFFERED, FILE_WRITE_ACCESS);
pub const IOCTL_SECTION: u32 =
    ctl_code(FILE_DEVICE_VIDEO, 0x801, METHOD_BUFFERED, FILE_READ_ACCESS);
pub const IOCTL_RELEASE: u32 =
    ctl_code(FILE_DEVICE_VIDEO, 0x802, METHOD_BUFFERED, FILE_WRITE_ACCESS);

/// gdi32's two, for the private runtime data a Direct3D runtime
/// describes a shared texture with: the global handle and the bytes in,
/// and the global handle in with the bytes out.
pub const IOCTL_SET_RUNTIME: u32 =
    ctl_code(FILE_DEVICE_VIDEO, 0x803, METHOD_BUFFERED, FILE_WRITE_ACCESS);
pub const IOCTL_GET_RUNTIME: u32 =
    ctl_code(FILE_DEVICE_VIDEO, 0x804, METHOD_BUFFERED, FILE_READ_ACCESS);

/// The shared timeline's six: make one at a value, open one by its
/// handle, signal it, read its value, wait for a value, let it go.
pub const IOCTL_FENCE_CREATE: u32 =
    ctl_code(FILE_DEVICE_VIDEO, 0x805, METHOD_BUFFERED, FILE_WRITE_ACCESS);
pub const IOCTL_FENCE_OPEN: u32 =
    ctl_code(FILE_DEVICE_VIDEO, 0x806, METHOD_BUFFERED, FILE_WRITE_ACCESS);
pub const IOCTL_FENCE_SIGNAL: u32 =
    ctl_code(FILE_DEVICE_VIDEO, 0x807, METHOD_BUFFERED, FILE_WRITE_ACCESS);
pub const IOCTL_FENCE_VALUE: u32 =
    ctl_code(FILE_DEVICE_VIDEO, 0x808, METHOD_BUFFERED, FILE_READ_ACCESS);
pub const IOCTL_FENCE_WAIT: u32 =
    ctl_code(FILE_DEVICE_VIDEO, 0x809, METHOD_BUFFERED, FILE_READ_ACCESS);
pub const IOCTL_FENCE_RELEASE: u32 =
    ctl_code(FILE_DEVICE_VIDEO, 0x80a, METHOD_BUFFERED, FILE_WRITE_ACCESS);

/// A fence wait's input: the handle, the flags (bit 0: a timeout is
/// given, else the wait is for ever), the value waited for and the NT
/// timeout (100 ns units, negative relative, as `Timeout::from_nt`
/// reads it).
pub const FENCE_WAIT_LEN: usize = 24;
/// A fence signal's input: the handle and the value.
pub const FENCE_SIGNAL_LEN: usize = 16;

/// Resources registered at once, and the metadata one of them carries:
/// what a program can make the kernel hold is bounded, and past a bound
/// the request answers STATUS_INSUFFICIENT_RESOURCES rather than
/// allocating without end. DXVK writes 48 bytes (its
/// `DxvkSharedTextureMetadata`) and Direct3D 9's path a little more.
const RESOURCE_MAX: usize = 256;
pub const METADATA_MAX: usize = 256;

/// The private runtime data one resource carries, and the longest input
/// a write of it can be (the global handle in front of the bytes).
/// Direct3D 11's block is 104 bytes and Direct3D 12's 264, so this is
/// the one bound here that a Windows structure is already close to.
pub const RUNTIME_MAX: usize = 512;
pub const SET_RUNTIME_MAX: usize = 4 + RUNTIME_MAX;

/// Shared timelines at once, and the waiters one of them may have, both
/// bounded for the reason the resources are: what a program can make
/// the kernel hold has an end, and past it the request is refused
/// rather than served by allocating without end.
const FENCE_MAX: usize = 256;
const FENCE_WAITER_MAX: usize = 64;

/// IOCTL_OPEN's packet: a handle and a name DXVK leaves empty but whose
/// length its structure does not bound. A longer input is some other
/// request, not this one.
pub const OPEN_MAX: usize = 520;
/// The bit a global handle carries so that a Direct3D runtime reads it
/// as one (the module comment). Windows keeps an instance field in the
/// top two bits; one bit is all gala needs, since the counter under it
/// is never reused.
const HANDLE_INSTANCE: u32 = 0x4000_0000;

/// Global handles issued over the life of the kernel: the counter is the
/// handle's low 30 bits, so it stops one short of HANDLE_INSTANCE.
const ISSUED_MAX: u32 = 0x3fff_ffff;

/// The kernel log (host unit tests have no console: nothing), as in
/// nt::keyed_mutex.
macro_rules! log {
    ($level:ident, $($arg:tt)*) => {
        #[cfg(not(test))]
        $level!($($arg)*);
    };
}

/// One shared allocation.
struct Resource {
    /// The global handle a program names it by (never 0).
    global: u32,
    /// The section the memory lives in, or none once released while a
    /// file is still open on it.
    section: Option<ObjectRef>,
    /// What the creator wrote, if anything yet (a resource with no
    /// metadata is not a texture, and a read of it fails).
    metadata: Option<Vec<u8>>,
    /// The private runtime data, if the creator's Direct3D runtime
    /// described the texture through gdi32 rather than through DXVK's
    /// own metadata. The two are separate because they are separate
    /// contracts: this one is the block Windows' own `D3DKMTOpenResource2`
    /// hands back, mutex handle and all.
    runtime: Option<Vec<u8>>,
    /// Files open on it (IOCTL_OPEN), which keep the entry while it is
    /// released.
    opens: u32,
    /// Whether the registration was let go.
    released: bool,
}

/// One shared timeline.
struct Fence {
    /// The global handle both sides name it by (never 0).
    global: u32,
    /// Where the timeline stands. It only ever goes up.
    value: u64,
    /// How many callers hold it open: the one that made it, and every
    /// one that opened it. The entry goes when the last lets go and
    /// nobody is waiting on it.
    holders: u32,
    /// Callers inside a wait for a value it has not reached.
    waiters: Vec<FenceWaiter>,
}

/// One caller waiting on a fence: the value it waits for, and the event
/// a signal that reaches that value sets.
struct FenceWaiter {
    value: u64,
    wake: ObjectRef,
}

#[derive(Default)]
struct Table {
    resources: Vec<Resource>,
    fences: Vec<Fence>,
    /// Global handles issued so far, which handle values count up from.
    /// One counter for both kinds, so no handle names an object of each.
    issued: u32,
}

static TABLE: IrqMutex<Table> =
    IrqMutex::new(Table { resources: Vec::new(), fences: Vec::new(), issued: 0 });

impl Table {
    fn find(&self, global: u32) -> Option<usize> {
        if global == 0 {
            return None;
        }
        self.resources.iter().position(|r| r.global == global)
    }

    fn find_fence(&self, global: u32) -> Option<usize> {
        if global == 0 {
            return None;
        }
        self.fences.iter().position(|f| f.global == global)
    }

    fn find_fence_waiter(&self, wake: &ObjectRef) -> Option<(usize, usize)> {
        self.fences.iter().enumerate().find_map(|(i, f)| {
            f.waiters.iter().position(|w| KArc::ptr_eq(&w.wake, wake)).map(|j| (i, j))
        })
    }

    /// The fence goes when nobody holds it and nobody waits on it.
    fn drop_fence_if_unused(&mut self, i: usize) {
        if self.fences[i].holders == 0 && self.fences[i].waiters.is_empty() {
            self.fences.remove(i);
        }
    }

    fn issue(&mut self) -> Result<u32, NtStatus> {
        if self.issued >= ISSUED_MAX {
            return Err(NtStatus::INSUFFICIENT_RESOURCES);
        }
        self.issued += 1;
        Ok(HANDLE_INSTANCE | self.issued)
    }

    /// The entry goes when the registration is gone and no file is open
    /// on it.
    fn drop_if_unused(&mut self, i: usize) {
        if self.resources[i].released && self.resources[i].opens == 0 {
            self.resources.remove(i);
        }
    }
}

/// What one open file on the device is: the resource IOCTL_OPEN bound it
/// to, if any, and the signal a completed request sets.
pub struct File {
    bound: IrqMutex<u32>,
    pub dispatcher: Dispatcher,
}

impl File {
    fn new() -> File {
        File { bound: IrqMutex::new(0), dispatcher: Dispatcher::new(1) }
    }

    /// The resource this file is bound to (0: none).
    pub fn bound(&self) -> u32 {
        *self.bound.lock()
    }
}

impl Drop for File {
    fn drop(&mut self) {
        let global = *self.bound.lock();
        if global == 0 {
            return;
        }
        let mut table = TABLE.lock();
        if let Some(i) = table.find(global) {
            table.resources[i].opens = table.resources[i].opens.saturating_sub(1);
            table.drop_if_unused(i);
        }
    }
}

fn event(what: &str, global: u32, detail: u64) {
    crate::events::emit(
        crate::events::Category::Display,
        "shared gpu resource",
        format_args!(r#""what":"{what}","global":{global},"detail":{detail}"#),
    );
}

/// Creates the device and the DOS name for it (nt::file's boot does the
/// same for `\Device\Null` and `\??\NUL`).
pub fn init() -> Result<(), NtStatus> {
    let device = KObject::with_permanence(ObjectBody::SharedGpuDevice, true)
        .map_err(|_| NtStatus::NO_MEMORY)?;
    *device.security.lock() = Some(super::disk::open_device_descriptor(false)?);
    super::namespace::create(None, &wide(DEVICE)?, device, false, false)?;
    let link = super::namespace::new_symbolic_link(&wide(DEVICE)?)?;
    super::namespace::create(None, &wide(LINK)?, link, false, false)?;
    Ok(())
}

fn wide(text: &str) -> Result<Vec<u16>, NtStatus> {
    let mut out = Vec::new();
    for c in text.encode_utf16() {
        out.try_push(c).map_err(|_| NtStatus::NO_MEMORY)?;
    }
    Ok(out)
}

/// An open of the device: a file bound to no resource yet.
pub fn open() -> Result<ObjectRef, NtStatus> {
    KObject::new(ObjectBody::SharedGpuFile(File::new())).map_err(|_| NtStatus::NO_MEMORY)
}

/// IOCTL_REGISTER: a section becomes a resource, and the global handle
/// it answers with is what the Vulkan layer hands the program as the
/// memory's win32 KMT handle.
pub fn register(section: ObjectRef) -> Result<u32, NtStatus> {
    let global = {
        let mut table = TABLE.lock();
        if table.resources.len() >= RESOURCE_MAX {
            return Err(NtStatus::INSUFFICIENT_RESOURCES);
        }
        let global = table.issue()?;
        let r = Resource {
            global,
            section: Some(section),
            metadata: None,
            runtime: None,
            opens: 0,
            released: false,
        };
        table.resources.try_push(r).map_err(|_| NtStatus::NO_MEMORY)?;
        global
    };
    event("registered", global, 0);
    log!(info, "gpu: shared resource {global} registered");
    Ok(global)
}

/// IOCTL_SECTION: the section a global handle names, for the layer to
/// map when a program imports the handle.
pub fn section_of(global: u32) -> Result<ObjectRef, NtStatus> {
    let table = TABLE.lock();
    let i = table.find(global).ok_or(NtStatus::INVALID_HANDLE)?;
    table.resources[i].section.clone().ok_or(NtStatus::INVALID_HANDLE)
}

/// IOCTL_RELEASE: the registration is let go (the pages live while
/// anyone's mapping of the section does: see the module comment).
pub fn release(global: u32) -> Result<(), NtStatus> {
    {
        let mut table = TABLE.lock();
        let i = table.find(global).ok_or(NtStatus::INVALID_HANDLE)?;
        if table.resources[i].released {
            return Err(NtStatus::INVALID_HANDLE);
        }
        table.resources[i].released = true;
        table.resources[i].section = None;
        table.drop_if_unused(i);
    }
    event("released", global, 0);
    Ok(())
}

/// The global handle a request names. IOCTL_OPEN's input is DXVK's
/// `{ unsigned int kmt_handle; WCHAR name[1]; }`, of which it fills the
/// handle and leaves the name zero; gala's two take the handle alone.
pub fn global_handle(input: &[u8]) -> Result<u32, NtStatus> {
    let bytes: [u8; 4] = input.get(..4).ok_or(NtStatus::INVALID_PARAMETER)?.try_into().unwrap();
    Ok(u32::from_le_bytes(bytes))
}

/// IOCTL_OPEN: this file is now the one the metadata requests speak
/// about. A file may be bound once (DXVK opens the device afresh for
/// every resource), and a resource whose registration is gone cannot be
/// opened.
pub fn bind(file: &File, global: u32) -> Result<(), NtStatus> {
    {
        let mut bound = file.bound.lock();
        if *bound != 0 {
            return Err(NtStatus::INVALID_DEVICE_STATE);
        }
        let mut table = TABLE.lock();
        let i = table.find(global).ok_or(NtStatus::INVALID_HANDLE)?;
        if table.resources[i].released {
            return Err(NtStatus::INVALID_HANDLE);
        }
        table.resources[i].opens += 1;
        *bound = global;
    }
    event("opened", global, 0);
    Ok(())
}

/// IOCTL_SET_METADATA: the bytes the creator describes the texture with,
/// which only its creator writes and which a later write replaces.
pub fn set_metadata(file: &File, bytes: &[u8]) -> Result<(), NtStatus> {
    if bytes.is_empty() || bytes.len() > METADATA_MAX {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let global = file.bound();
    {
        let mut table = TABLE.lock();
        let i = table.find(global).ok_or(NtStatus::INVALID_DEVICE_STATE)?;
        let mut data = Vec::new();
        data.try_extend_from_slice(bytes).map_err(|_| NtStatus::NO_MEMORY)?;
        table.resources[i].metadata = Some(data);
    }
    event("metadata written", global, bytes.len() as u64);
    log!(info, "gpu: shared resource {global} has {} bytes of metadata", bytes.len());
    Ok(())
}

/// IOCTL_GET_METADATA: what the creator wrote. A resource nobody has
/// described answers STATUS_INVALID_DEVICE_STATE, which is DXVK's
/// "Failed to get shared resource info for a texture" and the
/// E_INVALIDARG it returns to the program -- the right answer, because a
/// resource with no metadata is not a texture.
pub fn metadata(file: &File) -> Result<Vec<u8>, NtStatus> {
    let global = file.bound();
    let table = TABLE.lock();
    let i = table.find(global).ok_or(NtStatus::INVALID_DEVICE_STATE)?;
    let data = table.resources[i].metadata.as_ref().ok_or(NtStatus::INVALID_DEVICE_STATE)?;
    let mut out = Vec::new();
    out.try_extend_from_slice(data).map_err(|_| NtStatus::NO_MEMORY)?;
    Ok(out)
}

/// IOCTL_SET_RUNTIME: the private runtime data the creator's Direct3D
/// runtime describes the texture with. Its creator writes it once per
/// texture and a later write replaces it, as a metadata write does; a
/// resource that does not exist is STATUS_INVALID_HANDLE, because the
/// caller named it by a handle rather than through a file it opened.
pub fn set_runtime(global: u32, bytes: &[u8]) -> Result<(), NtStatus> {
    if bytes.is_empty() || bytes.len() > RUNTIME_MAX {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    {
        let mut table = TABLE.lock();
        let i = table.find(global).ok_or(NtStatus::INVALID_HANDLE)?;
        let mut data = Vec::new();
        data.try_extend_from_slice(bytes).map_err(|_| NtStatus::NO_MEMORY)?;
        table.resources[i].runtime = Some(data);
    }
    event("runtime data written", global, bytes.len() as u64);
    log!(info, "gpu: shared resource {global} has {} bytes of runtime data", bytes.len());
    Ok(())
}

/// IOCTL_GET_RUNTIME: that block back. A resource nobody described this
/// way answers STATUS_INVALID_DEVICE_STATE, which is what sends the
/// Direct3D runtime down its other path (the metadata above) rather
/// than giving it a texture with no shape.
pub fn runtime(global: u32) -> Result<Vec<u8>, NtStatus> {
    let table = TABLE.lock();
    let i = table.find(global).ok_or(NtStatus::INVALID_HANDLE)?;
    let data = table.resources[i].runtime.as_ref().ok_or(NtStatus::INVALID_DEVICE_STATE)?;
    let mut out = Vec::new();
    out.try_extend_from_slice(data).map_err(|_| NtStatus::NO_MEMORY)?;
    Ok(out)
}

/// IOCTL_FENCE_CREATE: a shared timeline at `initial`, and the global
/// handle the Vulkan layer hands the program as the semaphore's win32
/// handle. The maker holds it open.
pub fn fence_create(initial: u64) -> Result<u32, NtStatus> {
    let global = {
        let mut table = TABLE.lock();
        if table.fences.len() >= FENCE_MAX {
            return Err(NtStatus::INSUFFICIENT_RESOURCES);
        }
        let global = table.issue()?;
        let f = Fence { global, value: initial, holders: 1, waiters: Vec::new() };
        table.fences.try_push(f).map_err(|_| NtStatus::NO_MEMORY)?;
        global
    };
    event("fence made", global, initial);
    log!(info, "gpu: shared fence {global} starts at {initial}");
    Ok(global)
}

/// IOCTL_FENCE_OPEN: one more holder of a timeline, and where it stands
/// now. This is what the importing device's semaphore is bound to.
pub fn fence_open(global: u32) -> Result<u64, NtStatus> {
    let value = {
        let mut table = TABLE.lock();
        let i = table.find_fence(global).ok_or(NtStatus::INVALID_HANDLE)?;
        table.fences[i].holders = table.fences[i].holders.saturating_add(1);
        table.fences[i].value
    };
    event("fence opened", global, value);
    Ok(value)
}

/// IOCTL_FENCE_RELEASE: one holder fewer.
pub fn fence_release(global: u32) -> Result<(), NtStatus> {
    let mut table = TABLE.lock();
    let i = table.find_fence(global).ok_or(NtStatus::INVALID_HANDLE)?;
    table.fences[i].holders = table.fences[i].holders.saturating_sub(1);
    table.drop_fence_if_unused(i);
    Ok(())
}

/// IOCTL_FENCE_VALUE: where the timeline stands.
pub fn fence_value(global: u32) -> Result<u64, NtStatus> {
    let table = TABLE.lock();
    let i = table.find_fence(global).ok_or(NtStatus::INVALID_HANDLE)?;
    Ok(table.fences[i].value)
}

/// IOCTL_FENCE_SIGNAL: the timeline reaches `value`, and every waiter
/// for a value at or below it is woken. A signal at or below where the
/// timeline already stands is refused, as `vkSignalSemaphore` refuses
/// it: a timeline that could go backwards is not one.
pub fn fence_signal(global: u32, value: u64) -> Result<(), NtStatus> {
    let woken = {
        let mut table = TABLE.lock();
        let i = table.find_fence(global).ok_or(NtStatus::INVALID_HANDLE)?;
        let f = &mut table.fences[i];
        if value <= f.value {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        // Room for every wake first: nothing is changed by a call that
        // cannot then tell the waiters what happened.
        let mut woken = Vec::new();
        if woken.try_reserve(f.waiters.len()).is_err() {
            return Err(NtStatus::INSUFFICIENT_RESOURCES);
        }
        f.value = value;
        for w in f.waiters.iter() {
            // The room is reserved above, so this cannot fail.
            if w.value <= value && woken.try_push(w.wake.clone()).is_err() {
                break;
            }
        }
        woken
    };
    event("fence signalled", global, value);
    for wake in &woken {
        wait::set_signal(wake, 1);
    }
    Ok(())
}

/// IOCTL_FENCE_WAIT: until the timeline reaches `value`. A value it is
/// already at or past is answered at once; otherwise the caller waits on
/// an event of its own that a signal reaching the value sets.
pub fn fence_wait(global: u32, value: u64, timeout: Timeout) -> NtStatus {
    let wake = {
        let mut table = TABLE.lock();
        let Some(i) = table.find_fence(global) else { return NtStatus::INVALID_HANDLE };
        if table.fences[i].value >= value {
            return NtStatus::SUCCESS;
        }
        if timeout == Timeout::Poll {
            return NtStatus::TIMEOUT;
        }
        if table.fences[i].waiters.len() >= FENCE_WAITER_MAX {
            return NtStatus::INSUFFICIENT_RESOURCES;
        }
        let notify = Event { kind: EventType::Notification, dispatcher: Dispatcher::new(0) };
        let Ok(wake) = KObject::new(ObjectBody::Event(notify)) else {
            return NtStatus::NO_MEMORY;
        };
        let entry = FenceWaiter { value, wake: wake.clone() };
        if table.fences[i].waiters.try_push(entry).is_err() {
            return NtStatus::NO_MEMORY;
        }
        wake
    };
    event("fence waiting", global, value);
    let objects = [wake];
    let status =
        wait::wait_for_alertable(&objects, false, timeout, false, wait::WaitReason::Executive);
    let mut table = TABLE.lock();
    let Some((i, j)) = table.find_fence_waiter(&objects[0]) else {
        // Nothing withdraws an entry but the waiter itself, so this
        // cannot happen; answering the wait's own status says so.
        return status;
    };
    table.fences[i].waiters.remove(j);
    // A signal that reached the value wins whatever ended the wait.
    let answer = if table.fences[i].value >= value { NtStatus::SUCCESS } else { status };
    table.drop_fence_if_unused(i);
    drop(table);
    event("fence woke", global, value);
    answer
}

/// Whether any resource or fence exists, for the handover's refusal.
pub fn any_open() -> bool {
    TABLE.try_lock().is_none_or(|t| !t.resources.is_empty() || !t.fences.is_empty())
}

/// The state dump's line: how many resources are registered and how
/// many of them are described (one that is not is a program between its
/// registration and its description of the texture), and how many
/// shared timelines there are with how many callers waiting on them.
pub struct Summary;

impl core::fmt::Display for Summary {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match counts() {
            Some((n, with, fences, waiting)) => write!(
                f,
                "{n} registered, {with} described, {fences} fences with {waiting} waiting"
            ),
            None => f.write_str("(lock held)"),
        }
    }
}

/// How many resources are registered, how many carry a description of
/// either kind, how many fences there are and how many callers are
/// waiting on one.
fn counts() -> Option<(usize, usize, usize, usize)> {
    let table = TABLE.try_lock()?;
    let described =
        table.resources.iter().filter(|r| r.metadata.is_some() || r.runtime.is_some()).count();
    Some((
        table.resources.len(),
        described,
        table.fences.len(),
        table.fences.iter().map(|f| f.waiters.len()).sum(),
    ))
}

#[cfg(test)]
mod tests {
    use super::{
        FILE_DEVICE_VIDEO, FILE_READ_ACCESS, FILE_WRITE_ACCESS, IOCTL_FENCE_CREATE,
        IOCTL_FENCE_OPEN, IOCTL_FENCE_RELEASE, IOCTL_FENCE_SIGNAL, IOCTL_FENCE_VALUE,
        IOCTL_FENCE_WAIT, IOCTL_GET_METADATA, IOCTL_GET_RUNTIME, IOCTL_OPEN, IOCTL_REGISTER,
        IOCTL_RELEASE, IOCTL_SECTION, IOCTL_SET_METADATA, IOCTL_SET_RUNTIME, METHOD_BUFFERED,
        Table, ctl_code, global_handle,
    };

    /// The three numbers DXVK sends. CTL_CODE(FILE_DEVICE_VIDEO = 0x23,
    /// f, METHOD_BUFFERED, access) with the function and access of
    /// DXVK's three macros, worked out by hand: the device answers these
    /// exact values or it answers nothing DXVK asks.
    #[test]
    fn ioctl_codes_are_dxvks() {
        assert_eq!(IOCTL_OPEN, 0x0023_8004);
        assert_eq!(IOCTL_SET_METADATA, 0x0023_8010);
        assert_eq!(IOCTL_GET_METADATA, 0x0023_4014);
    }

    /// gala's own three are in the vendor-private function range and
    /// cannot collide with DXVK's (or with the functions 2 and 3 that
    /// DXVK's header leaves unused).
    #[test]
    fn galas_codes_are_private_and_distinct() {
        let codes = [
            IOCTL_OPEN,
            IOCTL_SET_METADATA,
            IOCTL_GET_METADATA,
            IOCTL_REGISTER,
            IOCTL_SECTION,
            IOCTL_RELEASE,
            IOCTL_SET_RUNTIME,
            IOCTL_GET_RUNTIME,
            IOCTL_FENCE_CREATE,
            IOCTL_FENCE_OPEN,
            IOCTL_FENCE_SIGNAL,
            IOCTL_FENCE_VALUE,
            IOCTL_FENCE_WAIT,
            IOCTL_FENCE_RELEASE,
        ];
        for (i, a) in codes.iter().enumerate() {
            for b in &codes[i + 1..] {
                assert_ne!(a, b);
            }
        }
        for code in codes.iter().skip(3) {
            assert!((code >> 2) & 0xfff >= 0x800, "{code:#x} is not private");
        }
        // And every one of the eleven is a buffered request on this device.
        for code in codes {
            assert_eq!(code >> 16, FILE_DEVICE_VIDEO);
            assert_eq!(code & 3, METHOD_BUFFERED);
        }
    }

    #[test]
    fn the_access_bits_are_the_ones_asked_for() {
        assert_eq!((ctl_code(0x23, 1, 0, FILE_WRITE_ACCESS) >> 14) & 3, FILE_WRITE_ACCESS);
        assert_eq!((ctl_code(0x23, 1, 0, FILE_READ_ACCESS) >> 14) & 3, FILE_READ_ACCESS);
    }

    /// The handle in DXVK's open packet, whatever follows it.
    #[test]
    fn an_open_reads_the_global_handle() {
        assert_eq!(global_handle(&[7, 0, 0, 0]), Ok(7));
        assert_eq!(global_handle(&[7, 0, 0, 0, 0, 0]), Ok(7));
        assert_eq!(global_handle(&0x0bad_f00du32.to_le_bytes()), Ok(0x0bad_f00d));
        assert!(global_handle(&[7, 0, 0]).is_err());
        assert!(global_handle(&[]).is_err());
    }

    /// A global handle has a D3DKMT global handle's shape (the module
    /// comment): its top two bits are never both zero, which is the
    /// test a Direct3D runtime makes before it opens one; it is never 0,
    /// so a program cannot mistake it for failure; it is never a
    /// sign-extended NT handle; and it is never issued twice.
    #[test]
    fn global_handles_have_a_d3dkmt_handles_shape() {
        let mut table = Table::default();
        let mut seen = Vec::new();
        for _ in 0..1000 {
            let global = table.issue().expect("issued");
            assert_ne!(global, 0);
            assert_ne!(global & 0xc000_0000, 0, "{global:#x} is not a global handle's shape");
            assert_eq!(global & 0x8000_0000, 0);
            assert!(!seen.contains(&global), "{global:#x} was issued twice");
            seen.push(global);
        }
        assert_eq!(table.find(0), None);
    }

    #[test]
    fn the_counter_stops_rather_than_wrapping() {
        let mut table = Table { issued: super::ISSUED_MAX - 1, ..Default::default() };
        assert!(table.issue().is_ok());
        assert!(table.issue().is_err());
        assert!(table.issue().is_err());
    }
}
