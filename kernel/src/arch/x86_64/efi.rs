//! Calling UEFI's runtime services (ARCHITECTURE "UEFI runtime
//! services"): GetVariable and SetVariable, in
//! physical mode.
//!
//! Limine leaves the firmware in physical mode (it never calls
//! SetVirtualAddressMap), and the kernel keeps it so: a call is made at
//! the service's physical address with the firmware's runtime regions
//! identity-mapped, as the UEFI specification allows until
//! SetVirtualAddressMap (2.3.4: long mode, "an identity mapping ... for
//! all of physical memory" the firmware uses). Nothing irreversible is
//! done to the firmware, so a kernel handed over to, or one booted again
//! from the same memory, finds it as Limine left it.
//!
//! The identity map is a page table of its own (`init`): the kernel's
//! upper half shared, as every address space's is, and in the lower half
//! each EFI_MEMORY_RUNTIME region at its own address (runtime code
//! writable and executable, since a driver's image holds its data too;
//! runtime data writable; device memory uncached; none global, so that
//! nothing of it outlives the call in the TLB) and the bounce buffer the
//! arguments are passed in. The firmware is given identity addresses
//! only: its own regions and the bounce buffer.
//!
//! A call (`call`): one at a time (the services are not reentrant: the
//! lock), interrupts off, the user's x87/SSE/AVX state saved (the kernel
//! is soft-float, so the registers hold the interrupted program's, and the
//! firmware's calling convention lets it clobber them) and the x87 and
//! MXCSR set as the specification wants them, the table loaded, the
//! service called with the x64 UEFI calling convention (`efiapi`), the
//! caller's table loaded again and its state restored.

use core::arch::asm;
use core::sync::atomic::{AtomicU64, Ordering};

use super::cpu;
use super::paging::{self, HhdmTables};
use crate::boot::efi::status::{
    BUFFER_TOO_SMALL as EFI_BUFFER_TOO_SMALL, INVALID_PARAMETER as EFI_INVALID_PARAMETER,
    OUT_OF_RESOURCES as EFI_OUT_OF_RESOURCES, UNSUPPORTED as EFI_UNSUPPORTED,
};
use crate::boot::efi::{Region, Runtime};
use crate::mm::PAGE_SIZE;
use crate::mm::frame::Frame;
use crate::mm::paging::{CacheMode, Mapper, PageFlags};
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
    _tables: Mapper<HhdmTables>,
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
}

impl core::fmt::Display for InitError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            InitError::Map(e) => write!(f, "the identity map could not be built ({e:?})"),
            InitError::BounceNotContiguous => {
                write!(f, "the bounce buffer is not physically contiguous")
            }
            InitError::NotInitialized => write!(f, "the kernel's page tables are not up yet"),
        }
    }
}

/// How region `r` is mapped for the firmware.
fn flags(r: &Region) -> PageFlags {
    let base = PageFlags { global: false, ..PageFlags::KERNEL_RW };
    if r.is_mmio() {
        PageFlags { cache: CacheMode::Uncached, ..base }
    } else if r.kind == crate::boot::efi::RUNTIME_CODE {
        PageFlags { executable: true, ..base }
    } else {
        base
    }
}

/// Builds the identity map of `rt`'s runtime regions and the bounce
/// buffer and keeps what the calls need. Once, after the kernel's page
/// tables are up.
pub fn init(rt: &Runtime) -> Result<(), InitError> {
    let mut calls = CALLS.lock();
    let kernel = paging::kernel_root();
    if kernel == 0 {
        return Err(InitError::NotInitialized);
    }
    let mut mapper = Mapper::new_sharing_kernel_half(
        paging::hhdm_tables(),
        Frame::containing(kernel),
        &mut paging::alloc_table,
    )
    .map_err(|e| InitError::Map(e.into()))?;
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
    Ok(())
}

/// Whether the runtime services can be called.
pub fn available() -> bool {
    CALLS.lock().state.is_some()
}

/// Calls made so far.
pub fn calls_made() -> u64 {
    CALLS_MADE.load(Ordering::Relaxed)
}

/// Calls the service at physical `entry` with five arguments, in the
/// identity map rooted at `root`, and returns its EFI_STATUS. Interrupts
/// must be off (the lock's), and every pointer argument an identity
/// address the map has.
fn call(root: u64, entry: u64, args: [u64; 5]) -> u64 {
    debug_assert!(!cpu::interrupts_enabled());
    let saved = super::xstate::save();
    // The x87 control word 0x037f (FNINIT's) and MXCSR 0x1f80, as UEFI
    // (2.3.4) says a service is entered.
    let mxcsr: u32 = 0x1f80;
    // SAFETY: FNINIT and LDMXCSR change only the floating-point state,
    // which was saved above and is restored below.
    unsafe {
        asm!("fninit", "ldmxcsr [{}]", in(reg) &mxcsr, options(nostack, readonly));
    }
    let old = cpu::read_cr3();
    // SAFETY: `root`'s upper half is the kernel's own, so the code, the
    // stack and the statics in use stay mapped where they are; interrupts
    // are off, so nothing else runs on this CPU in the identity map.
    unsafe { asm!("mov cr3, {}", in(reg) root, options(nostack, preserves_flags)) };
    // SAFETY: `entry` is a variable service's entry, checked at boot to be
    // inside a runtime code region, which the map holds at its own
    // address; the firmware is in physical mode (SetVirtualAddressMap was
    // never called), and every pointer passed is an identity address of
    // the bounce buffer, which is the caller's under the lock.
    let status = unsafe {
        let f: extern "efiapi" fn(u64, u64, u64, u64, u64) -> u64 = core::mem::transmute(entry);
        f(args[0], args[1], args[2], args[3], args[4])
    };
    // SAFETY: the table the caller ran in, loaded again: its kernel half
    // is the same, and the identity map's entries (none global) go with
    // the reload.
    unsafe { asm!("mov cr3, {}", in(reg) old, options(nostack, preserves_flags)) };
    super::xstate::restore(&saved);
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
