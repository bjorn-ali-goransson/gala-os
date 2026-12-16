//! Calling UEFI's runtime services (ARCHITECTURE "UEFI runtime
//! services"): GetVariable and SetVariable, in physical mode, on x86-64
//! and aarch64 alike. What differs between the two processors -- the
//! identity map's root, the conditions a call is entered under, the call
//! itself -- is each architecture's `efi_cpu`; the rest is here.
//!
//! Limine leaves the firmware in physical mode (it never calls
//! SetVirtualAddressMap), and the kernel keeps it so: a call is made at
//! the service's physical address with the firmware's runtime regions
//! identity-mapped, as the UEFI specification allows until
//! SetVirtualAddressMap (2.3.4 for x64, 2.3.6 for AArch64: runtime memory
//! "identity mapped" unless relocated). Nothing irreversible is done to
//! the firmware, so a kernel handed over to, or one booted again from the
//! same memory, finds it as Limine left it.
//!
//! The identity map is a page table of its own (`init`), holding in the
//! lower half each EFI_MEMORY_RUNTIME region at its own address (runtime
//! code writable and executable, since a driver's image holds its data
//! too; runtime data writable; device memory uncached; none global, so
//! that nothing of it outlives the call in the TLB) and the bounce buffer
//! the arguments are passed in. The firmware is given identity addresses
//! only: its own regions and the bounce buffer, never the caller's memory.
//!
//! A call: one at a time (the services are not reentrant: the lock), with
//! interrupts off, through `efi_cpu::call`, which loads the identity map,
//! sets the floating-point state the specification's calling convention
//! asks for, calls and puts back what it changed.

use core::sync::atomic::{AtomicU64, Ordering};

#[cfg(target_arch = "aarch64")]
use super::aarch64::efi_cpu;
use super::paging;
#[cfg(target_arch = "x86_64")]
use super::x86_64::efi_cpu;
use crate::boot::efi::status::{
    BUFFER_TOO_SMALL as EFI_BUFFER_TOO_SMALL, INVALID_PARAMETER as EFI_INVALID_PARAMETER,
    OUT_OF_RESOURCES as EFI_OUT_OF_RESOURCES, UNSUPPORTED as EFI_UNSUPPORTED,
};
use crate::boot::efi::{Region, Runtime};
use crate::mm::PAGE_SIZE;
use crate::mm::paging::{CacheMode, PageFlags};
use crate::sync::IrqMutex;

/// The bounce buffer's size: what one call passes (the GUID, the
/// attributes, the sizes, the name and the data).
pub const BOUNCE_SIZE: usize = 64 * 1024;
/// Where in the bounce buffer each argument goes.
const GUID_AT: usize = 0;
const ATTRIBUTES_AT: usize = 16;
const SIZE_AT: usize = 24;
const NAME_AT: usize = 64;
/// The longest name passed, in bytes with its NUL (512 characters).
pub const NAME_ROOM: usize = 1024;
const DATA_AT: usize = NAME_AT + NAME_ROOM;
/// The most data one call reads or writes.
pub const DATA_ROOM: usize = BOUNCE_SIZE - DATA_AT;

#[repr(C, align(4096))]
struct Bounce([u8; BOUNCE_SIZE]);

/// What the calls need, kept from `init`.
struct State {
    /// The identity map's root (physical) and its tables, kept for ever.
    root: u64,
    _tables: efi_cpu::IdentityMap,
    /// The bounce buffer's physical (= identity) address.
    bounce_phys: u64,
    get_variable: u64,
    set_variable: u64,
}

struct Calls {
    state: Option<State>,
    bounce: Bounce,
}

static CALLS: IrqMutex<Calls> =
    IrqMutex::new(Calls { state: None, bounce: Bounce([0; BOUNCE_SIZE]) });

/// Calls made, for the log's end-of-run statistics.
static CALLS_MADE: AtomicU64 = AtomicU64::new(0);

/// Why `init` could not make the calls possible.
#[derive(Debug)]
pub enum InitError {
    /// The identity map could not be built (no memory for its tables, an
    /// address taken twice).
    Map(paging::PagingError),
    /// The bounce buffer is not one physical run (the kernel image was not
    /// loaded contiguously).
    BounceNotContiguous,
    NotInitialized,
    /// The processor is not set up as the specification says a service is
    /// entered (`efi_cpu::check`), and the kernel does not change it.
    Cpu(&'static str),
}

impl core::fmt::Display for InitError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            InitError::Map(e) => write!(f, "the identity map could not be built ({e:?})"),
            InitError::BounceNotContiguous => {
                write!(f, "the bounce buffer is not physically contiguous")
            }
            InitError::NotInitialized => write!(f, "the kernel's page tables are not up yet"),
            InitError::Cpu(why) => write!(f, "{why}"),
        }
    }
}

/// How region `r` is mapped for the firmware.
pub fn flags(r: &Region) -> PageFlags {
    let base = PageFlags { global: false, ..PageFlags::KERNEL_RW };
    if r.is_mmio() {
        PageFlags { cache: CacheMode::Uncached, ..base }
    } else if r.kind == crate::boot::efi::RUNTIME_CODE {
        PageFlags { executable: true, ..base }
    } else {
        base
    }
}

/// How the log names a mapping's kind.
pub fn flags_text(f: PageFlags) -> &'static str {
    match (f.cache, f.executable) {
        (CacheMode::Uncached, _) => "device, uncached",
        (_, true) => "code, read-write-execute",
        _ => "data, read-write",
    }
}

/// Builds the identity map of `rt`'s runtime regions and the bounce
/// buffer and keeps what the calls need; the bounce buffer's physical
/// address. Once, after the kernel's page tables are up.
pub fn init(rt: &Runtime) -> Result<u64, InitError> {
    efi_cpu::check().map_err(InitError::Cpu)?;
    let mut calls = CALLS.lock();
    let mut mapper = efi_cpu::identity_map()?;
    for r in rt.regions() {
        mapper
            .map_range(r.phys, r.phys, r.pages * PAGE_SIZE, flags(r), &mut paging::alloc_table)
            .map_err(|e| InitError::Map(e.into()))?;
    }
    // The bounce buffer: in the kernel's image, whose physical pages are
    // one run where the bootloader loaded it contiguously.
    let virt = calls.bounce.0.as_ptr() as u64;
    let phys = paging::translate(virt).ok_or(InitError::BounceNotContiguous)?.phys;
    for page in 1..(BOUNCE_SIZE as u64 / PAGE_SIZE) {
        let t = paging::translate(virt + page * PAGE_SIZE);
        if t.map(|t| t.phys) != Some(phys + page * PAGE_SIZE) {
            return Err(InitError::BounceNotContiguous);
        }
    }
    let data = PageFlags { global: false, ..PageFlags::KERNEL_RW };
    mapper
        .map_range(phys, phys, BOUNCE_SIZE as u64, data, &mut paging::alloc_table)
        .map_err(|e| InitError::Map(e.into()))?;
    calls.state = Some(State {
        root: mapper.root().start(),
        _tables: mapper,
        bounce_phys: phys,
        get_variable: rt.get_variable,
        set_variable: rt.set_variable,
    });
    Ok(phys)
}

/// Whether the runtime services can be called.
pub fn available() -> bool {
    CALLS.lock().state.is_some()
}

/// Calls made so far.
pub fn calls_made() -> u64 {
    CALLS_MADE.load(Ordering::Relaxed)
}

/// Calls the service at physical `entry` with five arguments in the
/// identity map rooted at `root`. Interrupts are off (the lock's).
fn call(root: u64, entry: u64, args: [u64; 5]) -> u64 {
    debug_assert!(!super::cpu::interrupts_enabled());
    let status = efi_cpu::call(root, entry, args);
    CALLS_MADE.fetch_add(1, Ordering::Relaxed);
    status
}

/// Puts the name (UTF-16, without its NUL) and the GUID into the bounce
/// buffer; false when the name is too long.
fn put_name(b: &mut Bounce, name: &[u16], guid: &[u8; 16]) -> bool {
    if (name.len() + 1) * 2 > NAME_ROOM {
        return false;
    }
    b.0[GUID_AT..GUID_AT + 16].copy_from_slice(guid);
    for (i, &u) in name.iter().chain(core::iter::once(&0)).enumerate() {
        b.0[NAME_AT + 2 * i..NAME_AT + 2 * i + 2].copy_from_slice(&u.to_le_bytes());
    }
    true
}

fn size_at(b: &Bounce) -> u64 {
    u64::from_le_bytes(b.0[SIZE_AT..SIZE_AT + 8].try_into().unwrap_or([0; 8]))
}

/// GetVariable(name, guid): into `data` (at most DATA_ROOM of it), the
/// EFI_STATUS, the size the variable has (its whole size when the status
/// is EFI_BUFFER_TOO_SMALL) and its attributes. EFI_UNSUPPORTED without
/// the services; EFI_INVALID_PARAMETER for a name too long to pass.
pub fn get_variable(name: &[u16], guid: &[u8; 16], data: &mut [u8]) -> (u64, usize, u32) {
    let mut calls = CALLS.lock();
    let Calls { state, bounce } = &mut *calls;
    let Some(s) = state.as_ref() else { return (EFI_UNSUPPORTED, 0, 0) };
    if !put_name(bounce, name, guid) {
        return (EFI_INVALID_PARAMETER, 0, 0);
    }
    let room = data.len().min(DATA_ROOM);
    bounce.0[SIZE_AT..SIZE_AT + 8].copy_from_slice(&(room as u64).to_le_bytes());
    bounce.0[ATTRIBUTES_AT..ATTRIBUTES_AT + 4].fill(0);
    let p = s.bounce_phys;
    let status = call(
        s.root,
        s.get_variable,
        [
            p + NAME_AT as u64,
            p + GUID_AT as u64,
            p + ATTRIBUTES_AT as u64,
            p + SIZE_AT as u64,
            p + DATA_AT as u64,
        ],
    );
    let size = size_at(bounce) as usize;
    let attributes =
        u32::from_le_bytes(bounce.0[ATTRIBUTES_AT..ATTRIBUTES_AT + 4].try_into().unwrap_or([0; 4]));
    if status == 0 {
        let n = size.min(room);
        data[..n].copy_from_slice(&bounce.0[DATA_AT..DATA_AT + n]);
        return (0, n, attributes);
    }
    if status == EFI_BUFFER_TOO_SMALL && size <= data.len() {
        // Larger than one call passes, though the caller had room: what
        // the bounce buffer cannot carry is said as such.
        return (EFI_OUT_OF_RESOURCES, size, attributes);
    }
    (status, size, attributes)
}

/// SetVariable(name, guid, attributes, data): the EFI_STATUS. A `data` of
/// no bytes deletes the variable. EFI_UNSUPPORTED without the services;
/// EFI_INVALID_PARAMETER for a name or data too large to pass.
pub fn set_variable(name: &[u16], guid: &[u8; 16], attributes: u32, data: &[u8]) -> u64 {
    let mut calls = CALLS.lock();
    let Calls { state, bounce } = &mut *calls;
    let Some(s) = state.as_ref() else { return EFI_UNSUPPORTED };
    if data.len() > DATA_ROOM || !put_name(bounce, name, guid) {
        return EFI_INVALID_PARAMETER;
    }
    bounce.0[DATA_AT..DATA_AT + data.len()].copy_from_slice(data);
    let p = s.bounce_phys;
    call(
        s.root,
        s.set_variable,
        [
            p + NAME_AT as u64,
            p + GUID_AT as u64,
            u64::from(attributes),
            data.len() as u64,
            p + DATA_AT as u64,
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boot::efi::{
        MEMORY_RUNTIME, MEMORY_UC, MEMORY_WB, MMIO, RUNTIME_CODE, RUNTIME_DATA,
    };

    fn region(kind: u32, attribute: u64) -> Region {
        Region { kind, phys: 0x4000_0000, pages: 16, attribute: MEMORY_RUNTIME | attribute }
    }

    /// Each runtime region as the firmware needs it, never global (UEFI
    /// 2.3.6.1: UC is device memory, WB normal write-back memory).
    #[test]
    fn regions_map_as_their_kind_and_attributes_say() {
        let code = flags(&region(RUNTIME_CODE, MEMORY_WB));
        assert!(code.executable && code.writable && !code.global && !code.user);
        assert_eq!(code.cache, CacheMode::WriteBack);
        let data = flags(&region(RUNTIME_DATA, MEMORY_WB));
        assert!(!data.executable && data.writable && !data.global);
        let flash = flags(&region(MMIO, MEMORY_UC));
        assert!(!flash.executable && flash.writable && !flash.global);
        assert_eq!(flash.cache, CacheMode::Uncached);
        // Data the firmware allows uncached only is device memory too.
        assert_eq!(flags(&region(RUNTIME_DATA, MEMORY_UC)).cache, CacheMode::Uncached);
        assert_eq!(flags_text(code), "code, read-write-execute");
        assert_eq!(flags_text(data), "data, read-write");
        assert_eq!(flags_text(flash), "device, uncached");
    }

    /// A name and GUID go into the bounce buffer as UTF-16 with its NUL;
    /// one longer than NAME_ROOM is refused.
    #[test]
    fn names_are_passed_with_their_nul_or_refused() {
        let mut b = Bounce([0xff; BOUNCE_SIZE]);
        let guid = [7u8; 16];
        assert!(put_name(&mut b, &[u16::from(b'A'), 0x263a], &guid));
        assert_eq!(&b.0[GUID_AT..GUID_AT + 16], &guid);
        assert_eq!(&b.0[NAME_AT..NAME_AT + 6], &[b'A', 0, 0x3a, 0x26, 0, 0]);
        let long = [u16::from(b'x'); NAME_ROOM / 2];
        assert!(!put_name(&mut b, &long, &guid));
        assert!(put_name(&mut b, &long[1..], &guid));
    }
}
