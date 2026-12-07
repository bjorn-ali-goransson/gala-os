//! The display driver's adapter enumeration (D3DKMT): the two calls the
//! Vulkan loader looks up by name before it looks for a driver, and
//! which DXVK's dxgi asks for an adapter's registry key.
//!
//! gala has no display driver (GPU G2), and what Windows answers on a
//! machine with no adapter is an answer gala can give truthfully:
//! `D3DKMTEnumAdapters2` succeeds and writes none, and
//! `D3DKMTQueryAdapterInfo` refuses every handle offered it with
//! STATUS_INVALID_PARAMETER -- which is what Windows answers for a
//! handle it did not issue, and no handle here was ever issued. The
//! nine keyed-mutex calls are not among them: a keyed mutex needs no
//! adapter, and gala has the object (`keyedmutex`).
//!
//! The sizes and the refusals are measured (`user/d3dkmt_test`, which
//! passes on a machine with adapters and on one without).
//!
//! # The adapter a LUID names
//!
//! One thing gala does have is a *rendering* adapter: lavapipe, behind
//! the Vulkan loader. It is not a display adapter -- it drives no
//! output, so it is still not enumerated here -- but a Direct3D runtime
//! asks about a shared surface through the adapter its Vulkan device's
//! LUID names, and with no adapter to open there is nowhere to ask.
//! So `D3DKMTOpenAdapterFromLuid` answers for one LUID,
//! `GALA_ADAPTER_LUID`, the same eight bytes gala's Vulkan layer
//! reports as the device's (`user/vk_layer_gala/src/lib.rs`, where the
//! reason lavapipe reports none is written down), and refuses every
//! other LUID with the STATUS_INVALID_PARAMETER Windows gives a LUID
//! that names no adapter. `D3DKMTCreateDevice` then makes the device
//! the per-resource calls take.
//!
//! The two sides of that are deliberately apart: an adapter openable by
//! its LUID that `D3DKMTEnumAdapters2` does not list is not what
//! Windows looks like, and the reason it stays that way for now is that
//! the Vulkan loader enumerates these adapters to find drivers -- an
//! adapter in that list with no driver registry key under it changes
//! which way the loader goes, and that is a change to measure on its
//! own rather than to carry along with this one. ROADMAP row GPU has
//! it.
//!
//! Observability: the first call that asks for adapters leaves a
//! "reached" row with the room the caller made, because a program told
//! there is no GPU leaves nothing else behind; a query leaves an
//! "unsupported" row naming its type, once per type. The ledger has a
//! fixed number of slots, so a row's name carries nothing of the
//! caller's -- with one exception, the first registry value a process
//! asks an adapter for, which is the one row that says what to answer
//! next.

use super::{reached, unsupported};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

const STATUS_SUCCESS: i32 = 0;
const STATUS_INVALID_PARAMETER: i32 = 0xc000_000d_u32 as i32;
const STATUS_NO_MEMORY: i32 = 0xc000_0017_u32 as i32;

/// The query types (KMTQAITYPE) this file knows by name.
const UMDRIVERNAME: u32 = 1;
const ADAPTERREGISTRYINFO: u32 = 8;
const ADAPTERTYPE: u32 = 15;
const QUERYREGISTRY: u32 = 48;

/// D3DDDI_QUERYREGISTRY_INFO: its size, which is the smallest a
/// QUERYREGISTRY query can be, and where its value name sits in it (a
/// WCHAR[MAX_PATH]).
const QRI_SIZE: usize = 552;
const QRI_VALUE_NAME: usize = 8;
const QRI_VALUE_NAME_BYTES: usize = 520;

/// D3DKMT_ENUMADAPTERS2: how many adapters there is room for (and, on
/// the way back, how many there are), and where to write them.
#[repr(C)]
pub struct EnumAdapters2 {
    num_adapters: u32,
    adapters: *mut u8,
}

/// D3DKMT_QUERYADAPTERINFO: which adapter, which question, and the
/// buffer the answer goes in.
#[repr(C)]
pub struct QueryAdapterInfo {
    adapter: u32,
    kind: u32,
    data: *mut u8,
    size: u32,
}

/// The adapters there are, of which gala has none. With no array this
/// is a question about room, and the answer is still none; with one,
/// nothing is written. `NumAdapters` comes back 0 either way, as a
/// Windows with no adapter answers, and no caller can be short of room
/// for none -- so the STATUS_BUFFER_TOO_SMALL a short array gets there
/// cannot arise here.
#[unsafe(no_mangle)]
pub extern "system" fn D3DKMTEnumAdapters2(info: *mut EnumAdapters2) -> i32 {
    // SAFETY: the caller's D3DKMT_ENUMADAPTERS2, or nothing (which is
    // what the one argument being required means).
    let Some(info) = (unsafe { info.as_mut() }) else {
        return STATUS_INVALID_PARAMETER;
    };
    note_enum(u64::from(info.num_adapters));
    info.num_adapters = 0;
    STATUS_SUCCESS
}

/// What an adapter answers about itself -- of which there is none. Every
/// handle a caller offers is one this file never issued, which is the
/// STATUS_INVALID_PARAMETER Windows answers for one of those, whatever
/// the query type and whatever size it was given.
#[unsafe(no_mangle)]
pub extern "system" fn D3DKMTQueryAdapterInfo(info: *mut QueryAdapterInfo) -> i32 {
    // SAFETY: the caller's D3DKMT_QUERYADAPTERINFO, or nothing.
    let Some(info) = (unsafe { info.as_ref() }) else {
        return STATUS_INVALID_PARAMETER;
    };
    note_query(info);
    STATUS_INVALID_PARAMETER
}

/// The eight bytes of gala's one rendering adapter's LUID. Shared with
/// gala's Vulkan layer, which reports them as the Vulkan device's: both
/// places spell the same four letters, and neither derives them from
/// the other, so both say so.
const GALA_ADAPTER_LUID: [u8; 8] = *b"gala\0\0\0\0";

/// The kinds of handle this file issues. The kind sits in bits 24..30
/// of a handle, so no value of one kind is ever read as another's.
const KIND_ADAPTER: u32 = 1;
const KIND_DEVICE: u32 = 2;

/// How many of each a process may hold at once. A Direct3D runtime
/// opens one adapter and one device per rendering device, and a program
/// with sixteen of those live at once is past what this answers for:
/// the table says so in the ledger rather than handing out a handle it
/// cannot recognise again.
const SLOTS: usize = 16;

static ADAPTERS: Handles = Handles::new(KIND_ADAPTER);
static DEVICES: Handles = Handles::new(KIND_DEVICE);

/// D3DKMT_OPENADAPTERFROMLUID: the LUID in, the adapter handle out.
#[repr(C)]
pub struct OpenAdapterFromLuid {
    luid: [u8; 8],
    adapter: u32,
}

/// D3DKMT_CLOSEADAPTER, and D3DKMT_DESTROYDEVICE, which have the same
/// shape: the one handle to let go of.
#[repr(C)]
pub struct OneHandle {
    handle: u32,
}

/// D3DKMT_CREATEDEVICE. The first field is a union of the adapter
/// handle and a pointer, so it is pointer-wide -- a 32-bit handle in a
/// 64-bit field on x64 -- and the fields after `device` are the command
/// buffer and the allocation and patch-location lists a driver with a
/// kernel-mode half fills in. gala has no such half and writes none of
/// them, so they are not named here; nothing reads past `device`.
#[repr(C)]
pub struct CreateDevice {
    adapter: usize,
    flags: u32,
    device: u32,
}

/// The adapter a LUID names. gala has one, and it answers for its own
/// LUID only: every other LUID gets the STATUS_INVALID_PARAMETER
/// Windows answers for a LUID no adapter has.
#[unsafe(no_mangle)]
pub extern "system" fn D3DKMTOpenAdapterFromLuid(info: *mut OpenAdapterFromLuid) -> i32 {
    // SAFETY: the caller's D3DKMT_OPENADAPTERFROMLUID, or nothing.
    let Some(info) = (unsafe { info.as_mut() }) else {
        return STATUS_INVALID_PARAMETER;
    };
    if info.luid != GALA_ADAPTER_LUID {
        // The detail is 0 on purpose: a LUID gala did not issue came
        // from somewhere outside it, and the ledger is read off a
        // machine that is not the one it was measured on.
        unsupported(b"gdi32.dll!D3DKMTOpenAdapterFromLuid(another adapter)", 0);
        return STATUS_INVALID_PARAMETER;
    }
    let Some(adapter) = ADAPTERS.issue() else {
        unsupported(b"gdi32.dll!D3DKMTOpenAdapterFromLuid(table full)", SLOTS as u64);
        return STATUS_NO_MEMORY;
    };
    info.adapter = adapter;
    reached(b"gdi32.dll!D3DKMTOpenAdapterFromLuid(gala)", ADAPTERS.live());
    STATUS_SUCCESS
}

/// Giving an adapter handle back. A handle this file did not issue, or
/// one of a slot since reused, is the STATUS_INVALID_PARAMETER Windows
/// answers for a handle it does not know.
#[unsafe(no_mangle)]
pub extern "system" fn D3DKMTCloseAdapter(info: *const OneHandle) -> i32 {
    // SAFETY: the caller's D3DKMT_CLOSEADAPTER, or nothing.
    let Some(info) = (unsafe { info.as_ref() }) else {
        return STATUS_INVALID_PARAMETER;
    };
    if !ADAPTERS.release(info.handle) {
        unsupported(b"gdi32.dll!D3DKMTCloseAdapter(unknown adapter)", 0);
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

/// A device on that adapter: the handle the per-resource calls take.
/// gala's device is the handle and nothing else -- no command buffer, no
/// allocation list -- because every one of those calls does its work in
/// the object it names rather than in a buffer the device holds.
#[unsafe(no_mangle)]
pub extern "system" fn D3DKMTCreateDevice(info: *mut CreateDevice) -> i32 {
    // SAFETY: the caller's D3DKMT_CREATEDEVICE, or nothing.
    let Some(info) = (unsafe { info.as_mut() }) else {
        return STATUS_INVALID_PARAMETER;
    };
    let adapter = info.adapter as u32;
    if !ADAPTERS.holds(adapter) {
        unsupported(b"gdi32.dll!D3DKMTCreateDevice(unknown adapter)", 0);
        return STATUS_INVALID_PARAMETER;
    }
    let Some(device) = DEVICES.issue() else {
        unsupported(b"gdi32.dll!D3DKMTCreateDevice(table full)", SLOTS as u64);
        return STATUS_NO_MEMORY;
    };
    info.device = device;
    reached(b"gdi32.dll!D3DKMTCreateDevice(made)", DEVICES.live());
    STATUS_SUCCESS
}

/// Giving a device handle back.
#[unsafe(no_mangle)]
pub extern "system" fn D3DKMTDestroyDevice(info: *const OneHandle) -> i32 {
    // SAFETY: the caller's D3DKMT_DESTROYDEVICE, or nothing.
    let Some(info) = (unsafe { info.as_ref() }) else {
        return STATUS_INVALID_PARAMETER;
    };
    if !DEVICES.release(info.handle) {
        unsupported(b"gdi32.dll!D3DKMTDestroyDevice(unknown device)", 0);
        return STATUS_INVALID_PARAMETER;
    }
    STATUS_SUCCESS
}

/// The handles of one kind this process holds. A handle is its kind in
/// bits 24..30, a generation in bits 8..23 and its slot in bits 0..7,
/// which makes three things true at once: a handle of one kind is never
/// read as another's, a handle of a slot since freed and reused is
/// refused rather than answered for its new owner, and the top two bits
/// are always zero -- which is what separates a handle one process was
/// given from the global shared handle any process may name
/// (`nt::sharedgpu`, whose handles have them non-zero).
struct Handles {
    kind: u32,
    /// Which slots are live. One bit each, so `SLOTS` is at most 32.
    used: AtomicU32,
    /// The handle each slot last had, live or not: the generation of the
    /// next one is read from it.
    issued: [AtomicU32; SLOTS],
}

impl Handles {
    const fn new(kind: u32) -> Self {
        Self { kind, used: AtomicU32::new(0), issued: [const { AtomicU32::new(0) }; SLOTS] }
    }

    /// A fresh handle in a free slot, or none when every slot is live.
    fn issue(&self) -> Option<u32> {
        loop {
            let used = self.used.load(Ordering::Relaxed);
            let slot = (!used).trailing_zeros();
            if slot as usize >= SLOTS {
                return None;
            }
            let bit = 1u32 << slot;
            if self
                .used
                .compare_exchange(used, used | bit, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
            {
                continue;
            }
            let cell = &self.issued[slot as usize];
            let generation = ((cell.load(Ordering::Relaxed) >> 8) & 0xffff).wrapping_add(1);
            let handle = self.kind << 24 | (generation & 0xffff) << 8 | slot;
            cell.store(handle, Ordering::Relaxed);
            return Some(handle);
        }
    }

    /// Whether this is a handle of this kind that is live right now.
    fn holds(&self, handle: u32) -> bool {
        let slot = (handle & 0xff) as usize;
        if slot >= SLOTS || handle >> 24 != self.kind {
            return false;
        }
        if self.used.load(Ordering::Relaxed) & (1u32 << slot) == 0 {
            return false;
        }
        self.issued[slot].load(Ordering::Relaxed) == handle
    }

    /// Frees the slot a live handle names; false for any other handle.
    fn release(&self, handle: u32) -> bool {
        if !self.holds(handle) {
            return false;
        }
        self.used.fetch_and(!(1u32 << (handle & 0xff)), Ordering::Relaxed);
        true
    }

    /// How many are live, for a ledger row's detail.
    fn live(&self) -> u64 {
        u64::from(self.used.load(Ordering::Relaxed).count_ones())
    }
}

/// A row for the first call that asks for adapters, the room the caller
/// made as its detail: a program that takes its "no GPU" path is not
/// refused anything and leaves nothing else behind, so this row is what
/// says it asked.
fn note_enum(room: u64) {
    static ASKED: AtomicBool = AtomicBool::new(false);
    if !ASKED.swap(true, Ordering::Relaxed) {
        reached(b"gdi32.dll!D3DKMTEnumAdapters2(no adapters)", room);
    }
}

/// A row naming the query type, once per type however often it is
/// asked, and for a registry query the value name as well (`note_value`).
/// A type of 64 or more leaves one row for the first of them: they are
/// not types any caller gala runs has asked for, and the slot is better
/// spent than lost.
fn note_query(info: &QueryAdapterInfo) {
    static LOW: AtomicU64 = AtomicU64::new(0);
    static HIGH: AtomicBool = AtomicBool::new(false);
    let first = match info.kind {
        kind @ 0..64 => {
            let mask = 1u64 << kind;
            LOW.fetch_or(mask, Ordering::Relaxed) & mask == 0
        }
        _ => !HIGH.swap(true, Ordering::Relaxed),
    };
    if first {
        let mut name = [0u8; 64];
        let n = query_name(info.kind, &mut name);
        unsupported(&name[..n], u64::from(info.kind));
    }
    if info.kind == QUERYREGISTRY {
        note_value(info);
    }
}

/// `gdi32.dll!D3DKMTQueryAdapterInfo(<type>)` in `name`, its length
/// back: the types this file knows by name, and the number for the
/// rest.
fn query_name(kind: u32, name: &mut [u8; 64]) -> usize {
    const PREFIX: &[u8] = b"gdi32.dll!D3DKMTQueryAdapterInfo(";
    name[..PREFIX.len()].copy_from_slice(PREFIX);
    let mut n = PREFIX.len();
    let known: &[u8] = match kind {
        UMDRIVERNAME => b"UMDRIVERNAME",
        ADAPTERREGISTRYINFO => b"ADAPTERREGISTRYINFO",
        ADAPTERTYPE => b"ADAPTERTYPE",
        QUERYREGISTRY => b"QUERYREGISTRY",
        _ => b"type ",
    };
    name[n..n + known.len()].copy_from_slice(known);
    n += known.len();
    if !matches!(kind, UMDRIVERNAME | ADAPTERREGISTRYINFO | ADAPTERTYPE | QUERYREGISTRY) {
        n += decimal(kind, &mut name[n..]);
    }
    name[n] = b')';
    n + 1
}

/// One row for the first registry value a process asks an adapter for
/// (the Vulkan loader asks for `VulkanDriverName`), its D3DDDI query
/// type -- the adapter's key, the service's, the driver store's -- as
/// the detail. The caller chooses the name, so this is the one row and
/// no more: the ledger's slots are fixed and a program that asked for a
/// new name each time would spend them all.
fn note_value(info: &QueryAdapterInfo) {
    static ASKED: AtomicBool = AtomicBool::new(false);
    if info.data.is_null() || (info.size as usize) < QRI_SIZE || ASKED.swap(true, Ordering::Relaxed)
    {
        return;
    }
    // SAFETY: the caller's D3DDDI_QUERYREGISTRY_INFO, which it says is
    // at least `size` bytes and which is at least the structure's own
    // size (both checked above).
    let query = unsafe { core::slice::from_raw_parts(info.data, QRI_SIZE) };
    const PREFIX: &[u8] = b"gdi32.dll!D3DKMTQueryAdapterInfo(QUERYREGISTRY ";
    let mut name = [0u8; 128];
    name[..PREFIX.len()].copy_from_slice(PREFIX);
    let mut n = PREFIX.len();
    let value = &query[QRI_VALUE_NAME..QRI_VALUE_NAME + QRI_VALUE_NAME_BYTES];
    let mut i = 0;
    while i + 1 < value.len() && n + 1 < name.len() {
        let c = u16::from_le_bytes([value[i], value[i + 1]]);
        if c == 0 {
            break;
        }
        name[n] = if (0x20..0x7f).contains(&c) { c as u8 } else { b'?' };
        n += 1;
        i += 2;
    }
    name[n] = b')';
    let key = u32::from_le_bytes([query[0], query[1], query[2], query[3]]);
    unsupported(&name[..n + 1], u64::from(key));
}

/// `v` in decimal at the start of `out`, how many bytes it took.
fn decimal(v: u32, out: &mut [u8]) -> usize {
    let mut digits = [0u8; 10];
    let mut at = digits.len();
    let mut left = v;
    loop {
        at -= 1;
        digits[at] = b'0' + (left % 10) as u8;
        left /= 10;
        if left == 0 {
            break;
        }
    }
    let n = digits.len() - at;
    out[..n].copy_from_slice(&digits[at..]);
    n
}
