//! Raw Limine boot protocol structures, written from the protocol
//! specification (`PROTOCOL.md` in github.com/limine-bootloader/limine-protocol).
//!
//! Only the features the kernel uses are declared. All request statics live in
//! one `#[repr(C)]` struct so they are emitted contiguously between the start
//! and end markers and cannot be dropped individually by the linker.

use core::cell::UnsafeCell;
use core::ffi::c_char;
use core::ptr;

const COMMON_MAGIC: [u64; 2] = [0xc7b1dd30df4c8b88, 0x0a82e883a194f07b];
const BASE_REVISION_MAGIC: [u64; 2] = [0xf9562b2d5c95a6c8, 0x6a7b384944536bdc];
const REQUESTS_START_MARKER: [u64; 4] =
    [0xf6b8f4b39de7d1ae, 0xfab91a6940fcb9cf, 0x785c6ed015d3e316, 0x181e920a7852b9d9];
const REQUESTS_END_MARKER: [u64; 2] = [0xadc0e0531bb10d03, 0x9572709f31764c62];

/// The base revision we are written against. Revisions 0-5 are deprecated.
pub const REQUESTED_BASE_REVISION: u64 = 6;

/// A request the bootloader answers by storing a response pointer into it.
#[repr(C)]
pub struct Request<R> {
    id: [u64; 4],
    revision: u64,
    response: UnsafeCell<*const R>,
}

impl<R> Request<R> {
    /// Private so that IDs are only paired with response types in [`REQUESTS`].
    const fn new(id: [u64; 2]) -> Self {
        Self {
            id: [COMMON_MAGIC[0], COMMON_MAGIC[1], id[0], id[1]],
            revision: 0,
            response: UnsafeCell::new(ptr::null()),
        }
    }

    pub fn response(&self) -> Option<&'static R> {
        // SAFETY: the bootloader writes this field before jumping to the
        // kernel and nothing writes it afterwards; the volatile read keeps the
        // compiler from assuming the initial null. A non-null value points to a
        // response of type `R` (the ID/type pairing in `REQUESTS` matches the
        // spec) in bootloader-reclaimable memory, which is never reclaimed yet.
        // TODO: copy out everything needed before reclaiming that memory.
        unsafe { ptr::read_volatile(self.response.get()).as_ref() }
    }
}

#[repr(C)]
pub struct BootloaderInfoResponse {
    pub revision: u64,
    pub name: *const c_char,
    pub version: *const c_char,
}

#[repr(C)]
pub struct FirmwareTypeResponse {
    pub revision: u64,
    pub firmware_type: u64,
}

#[repr(C)]
pub struct ExecutableCmdlineResponse {
    pub revision: u64,
    pub cmdline: *const c_char,
}

#[repr(C)]
pub struct HhdmResponse {
    pub revision: u64,
    pub offset: u64,
}

#[repr(C)]
pub struct MemmapResponse {
    pub revision: u64,
    pub entry_count: u64,
    pub entries: *const *const MemmapEntry,
}

#[repr(C)]
pub struct MemmapEntry {
    pub base: u64,
    pub length: u64,
    pub type_: u64,
}

#[repr(C)]
pub struct FramebufferResponse {
    pub revision: u64,
    pub framebuffer_count: u64,
    pub framebuffers: *const *const RawFramebuffer,
}

/// Response revision 0's `struct limine_framebuffer`; a response of
/// revision 1 or later adds the modes ([`RawFramebufferModes`]).
#[repr(C)]
pub struct RawFramebuffer {
    pub address: *mut u8,
    pub width: u64,
    pub height: u64,
    pub pitch: u64,
    pub bpp: u16,
    pub memory_model: u8,
    pub red_mask_size: u8,
    pub red_mask_shift: u8,
    pub green_mask_size: u8,
    pub green_mask_shift: u8,
    pub blue_mask_size: u8,
    pub blue_mask_shift: u8,
    pub unused: [u8; 7],
    pub edid_size: u64,
    pub edid: *const u8,
}

/// `struct limine_framebuffer` at response revision 1: the video modes
/// the firmware offers for this framebuffer.
#[repr(C)]
pub struct RawFramebufferModes {
    pub base: RawFramebuffer,
    pub mode_count: u64,
    pub modes: *const *const RawVideoMode,
}

/// `struct limine_video_mode`.
#[repr(C)]
pub struct RawVideoMode {
    pub pitch: u64,
    pub width: u64,
    pub height: u64,
    pub bpp: u16,
    pub memory_model: u8,
    pub red_mask_size: u8,
    pub red_mask_shift: u8,
    pub green_mask_size: u8,
    pub green_mask_shift: u8,
    pub blue_mask_size: u8,
    pub blue_mask_shift: u8,
}

#[repr(C)]
pub struct ModuleResponse {
    pub revision: u64,
    pub module_count: u64,
    pub modules: *const *const RawFile,
}

/// `struct limine_file`: the file, then the medium it was read from.
#[repr(C)]
pub struct RawFile {
    pub revision: u64,
    pub address: *const u8,
    pub size: u64,
    pub path: *const c_char,
    pub string: *const c_char,
    /// `LIMINE_MEDIA_TYPE_*`: 0 generic, 1 optical, 2 TFTP.
    pub media_type: u32,
    pub unused: u32,
    pub tftp_ipv4: [u8; 4],
    pub tftp_port: u32,
    /// 1-based; 0 when the volume is a whole disk.
    pub partition_index: u32,
    pub mbr_disk_id: u32,
    /// GUIDs as the disk stores them (all zero when not known).
    pub gpt_disk_uuid: [u8; 16],
    pub gpt_part_uuid: [u8; 16],
    pub part_uuid: [u8; 16],
}

/// `LIMINE_MEDIA_TYPE_OPTICAL`.
pub const MEDIA_OPTICAL: u32 = 1;
/// `LIMINE_MEDIA_TYPE_TFTP`.
pub const MEDIA_TFTP: u32 = 2;

#[repr(C)]
pub struct DateAtBootResponse {
    pub revision: u64,
    pub timestamp: i64,
}

/// The executable file feature: the kernel's own ELF file, as loaded.
#[repr(C)]
pub struct ExecutableFileResponse {
    pub revision: u64,
    pub executable_file: *const RawFile,
}

#[repr(C)]
pub struct ExecutableAddressResponse {
    pub revision: u64,
    pub physical_base: u64,
    pub virtual_base: u64,
}

/// The MP (multiprocessor) request: a request with a trailing flags word
/// (bit 0 asks for x2APIC mode, not used).
#[repr(C)]
pub struct MpRequest {
    pub request: Request<MpResponse>,
    flags: u64,
}

/// `struct limine_mp_response` (x86_64).
#[cfg(not(target_arch = "aarch64"))]
#[repr(C)]
pub struct MpResponse {
    pub revision: u64,
    pub flags: u32,
    pub bsp_lapic_id: u32,
    pub cpu_count: u64,
    pub cpus: *const *const MpInfo,
}

#[cfg(not(target_arch = "aarch64"))]
impl MpResponse {
    /// The bootstrap processor's hardware id (its local APIC id).
    pub fn bsp_id(&self) -> u64 {
        u64::from(self.bsp_lapic_id)
    }
}

/// `struct limine_mp_response` (aarch64): the BSP's MPIDR affinity fields
/// (Res1, U and MT masked off).
#[cfg(target_arch = "aarch64")]
#[repr(C)]
pub struct MpResponse {
    pub revision: u64,
    pub flags: u64,
    pub bsp_mpidr: u64,
    pub cpu_count: u64,
    pub cpus: *const *const MpInfo,
}

#[cfg(target_arch = "aarch64")]
impl MpResponse {
    /// The bootstrap processor's hardware id (its MPIDR affinity).
    pub fn bsp_id(&self) -> u64 {
        self.bsp_mpidr
    }
}

/// `struct limine_mp_info` (x86_64). An AP spins until `goto_address` is
/// written, then jumps there with `rdi` pointing at this structure, on a
/// bootloader stack and with the bootloader's page tables and GDT.
#[cfg(not(target_arch = "aarch64"))]
#[repr(C)]
pub struct MpInfo {
    pub processor_id: u32,
    pub lapic_id: u32,
    reserved: u64,
    pub goto_address: core::sync::atomic::AtomicU64,
    pub extra_argument: core::sync::atomic::AtomicU64,
}

/// `struct limine_mp_info` (aarch64): the processor's MPIDR affinity; an AP
/// waits until `goto_address` is written (the port starts them, ROADMAP
/// AR).
#[cfg(target_arch = "aarch64")]
#[repr(C)]
pub struct MpInfo {
    pub processor_id: u32,
    reserved1: u32,
    pub mpidr: u64,
    reserved: u64,
    pub goto_address: core::sync::atomic::AtomicU64,
    pub extra_argument: core::sync::atomic::AtomicU64,
}

#[cfg(target_arch = "aarch64")]
impl MpInfo {
    /// The processor's hardware id (its MPIDR affinity).
    pub fn hw_id(&self) -> u64 {
        self.mpidr
    }
}

#[cfg(not(target_arch = "aarch64"))]
impl MpInfo {
    /// The processor's hardware id (its local APIC id).
    pub fn hw_id(&self) -> u64 {
        u64::from(self.lapic_id)
    }

    /// An entry of the kernel's own, in the same layout, for an AP the
    /// kernel starts itself (`arch::smp`: one the bootloader missed).
    pub const fn new(processor_id: u32, lapic_id: u32) -> Self {
        Self {
            processor_id,
            lapic_id,
            reserved: 0,
            goto_address: core::sync::atomic::AtomicU64::new(0),
            extra_argument: core::sync::atomic::AtomicU64::new(0),
        }
    }
}

/// `struct limine_rsdp_response`: the RSDP's address (HHDM-virtual at base
/// revision >= 4).
#[repr(C)]
pub struct RsdpResponse {
    pub revision: u64,
    pub address: u64,
}

/// `struct limine_smbios_response`: the SMBIOS entry points, 32-bit and
/// 64-bit, either of them null. The pointers are HHDM-virtual at every
/// base revision but 3 and 4 (where they are physical), so at
/// [`REQUESTED_BASE_REVISION`] they can be read as they are.
#[repr(C)]
pub struct SmbiosResponse {
    pub revision: u64,
    pub entry_32: *const u8,
    pub entry_64: *const u8,
}

/// `struct limine_efi_system_table_response`: the EFI system table's
/// address, HHDM-virtual at every base revision but 3 and 4. At base
/// revision 5 and later the table, the runtime services table it points
/// at and the firmware vendor string are mapped in the HHDM
/// (`LIMINE_MEMMAP_RESERVED_MAPPED`).
#[repr(C)]
pub struct EfiSystemTableResponse {
    pub revision: u64,
    pub address: *const u8,
}

/// `struct limine_efi_memmap_response`: the firmware's own memory map
/// (EFI_MEMORY_DESCRIPTORs of `desc_size` bytes), HHDM-virtual in
/// bootloader-reclaimable memory.
#[repr(C)]
pub struct EfiMemmapResponse {
    pub revision: u64,
    pub memmap: *const u8,
    pub memmap_size: u64,
    pub desc_size: u64,
    pub desc_version: u64,
}

pub const MP_INFO_EXTRA_ARGUMENT: usize = core::mem::offset_of!(MpInfo, extra_argument);

#[repr(C)]
pub struct Requests {
    start_marker: [u64; 4],
    base_revision: UnsafeCell<[u64; 3]>,
    pub bootloader_info: Request<BootloaderInfoResponse>,
    pub firmware_type: Request<FirmwareTypeResponse>,
    pub cmdline: Request<ExecutableCmdlineResponse>,
    pub hhdm: Request<HhdmResponse>,
    pub memmap: Request<MemmapResponse>,
    pub framebuffer: Request<FramebufferResponse>,
    pub executable_address: Request<ExecutableAddressResponse>,
    pub modules: Request<ModuleResponse>,
    pub date_at_boot: Request<DateAtBootResponse>,
    pub mp: MpRequest,
    pub executable_file: Request<ExecutableFileResponse>,
    pub rsdp: Request<RsdpResponse>,
    pub smbios: Request<SmbiosResponse>,
    pub efi_system_table: Request<EfiSystemTableResponse>,
    pub efi_memmap: Request<EfiMemmapResponse>,
    end_marker: [u64; 2],
}

// SAFETY: the interior-mutable fields are only written by the bootloader before
// the kernel runs; afterwards everything is read-only.
unsafe impl Sync for Requests {}

#[used]
// Only where the kernel is linked for a machine: WebAssembly has no
// sections a pointer can be placed in.
#[cfg_attr(target_os = "none", unsafe(link_section = ".limine_requests"))]
pub static REQUESTS: Requests = Requests {
    start_marker: REQUESTS_START_MARKER,
    base_revision: UnsafeCell::new([
        BASE_REVISION_MAGIC[0],
        BASE_REVISION_MAGIC[1],
        REQUESTED_BASE_REVISION,
    ]),
    bootloader_info: Request::new([0xf55038d8e2a1202f, 0x279426fcf5f59740]),
    firmware_type: Request::new([0x8c2f75d90bef28a8, 0x7045a4688eac00c3]),
    cmdline: Request::new([0x4b161536e598651e, 0xb390ad4a2f1f303a]),
    hhdm: Request::new([0x48dcf1cb8ad2b852, 0x63984e959a98244b]),
    memmap: Request::new([0x67cf3d9d378a806f, 0xe304acdfc50c3c62]),
    framebuffer: Request::new([0x9d5827dcd881dd75, 0xa3148604f6fab11b]),
    executable_address: Request::new([0x71ba76863cc55f63, 0xb2644a48c516a487]),
    modules: Request::new([0x3e7e279702be32af, 0xca1c4f3bd1280cee]),
    date_at_boot: Request::new([0x502746e184c088aa, 0xfbc5ec83e6327893]),
    mp: MpRequest { request: Request::new([0x95a67b819a1b857e, 0xa0b61b723b6a73e0]), flags: 0 },
    executable_file: Request::new([0xad97e90e83f1ed67, 0x31eb5d1c5ff23b69]),
    rsdp: Request::new([0xc5e77b6b397e7b43, 0x27637845accdcf3c]),
    smbios: Request::new([0x9e9046f11e095391, 0xaa4a520fefbde5ee]),
    efi_system_table: Request::new([0x5ceba5163eaaf6d6, 0x0a6981610cf65fcc]),
    efi_memmap: Request::new([0x7df62a431d6872d5, 0xa4fcdfb3e57306c8]),
    end_marker: REQUESTS_END_MARKER,
};

impl Requests {
    /// Whether the bootloader accepted [`REQUESTED_BASE_REVISION`] (it zeroes
    /// the third word), and the revision it actually used, if it reports one.
    pub fn base_revision(&self) -> (bool, Option<u64>) {
        let tag = self.base_revision.get().cast::<u64>();
        // SAFETY: `tag` points to our own `[u64; 3]`; see `Sync` impl above.
        let (loaded, requested) =
            unsafe { (ptr::read_volatile(tag.add(1)), ptr::read_volatile(tag.add(2))) };
        let loaded = (loaded != BASE_REVISION_MAGIC[1]).then_some(loaded);
        (requested == 0, loaded)
    }
}

/// Reads a bootloader-provided C string.
///
/// # Safety
/// `ptr` must be null or point to a NUL-terminated string that stays valid and
/// unmodified for `'static`.
pub unsafe fn c_str(ptr: *const c_char) -> &'static str {
    if ptr.is_null() {
        return "";
    }
    // SAFETY: forwarded to the caller.
    let s = unsafe { core::ffi::CStr::from_ptr(ptr) };
    s.to_str().unwrap_or("<non-UTF-8>")
}
