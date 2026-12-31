//! Bootloader handoff: turns Limine's responses into plain kernel types,
//! or, after a kernel handover (ROADMAP R9), the previous kernel's
//! handover record (`handover::record`).
//!
//! This layer is allowed to use `unsafe` because it trusts pointers handed
//! over by the bootloader (or the previous kernel); everything it exposes
//! is safe.

pub mod acpi;
pub mod efi;
mod framebuffer;
mod limine;
pub mod smbios;
pub mod stack;

use core::fmt;
use core::ops::Range;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::display::pixel::{MAX_MODES, Screen};
use crate::handover::record::{self, Record, RecordError};
use crate::mm::PAGE_SIZE;
use crate::mm::heap::TryVec;
use crate::mm::memmap::{MemoryRegion, RegionKind};
pub use framebuffer::Framebuffer;
pub use limine::{MP_INFO_EXTRA_ARGUMENT, MpInfo};
use limine::{MemmapEntry, REQUESTED_BASE_REVISION, REQUESTS};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirmwareType {
    X86Bios,
    Efi32,
    Efi64,
    Sbi,
    Unknown(u64),
}

#[derive(Clone, Copy, Debug)]
pub struct KernelAddress {
    pub physical_base: u64,
    pub virtual_base: u64,
}

/// The RSDP's virtual (HHDM) address from the bootloader (after a kernel
/// handover, from the record: `note_handover`), 0 without one: for what
/// reads the firmware's tables before `BootInfo` (aarch64's console and
/// GIC).
pub fn early_rsdp() -> u64 {
    if EARLY_HANDOVER[0].load(core::sync::atomic::Ordering::Acquire) != 0 {
        return EARLY_HANDOVER[3].load(core::sync::atomic::Ordering::Acquire);
    }
    REQUESTS.rsdp.response().map_or(0, |r| r.address)
}

/// What Limine's responses say about the HHDM offset, the kernel's
/// physical and virtual base and the RSDP's virtual address: copied by
/// `collect` (the responses are in the bootloader's memory, which the
/// kernel takes back), or after a kernel handover from the record
/// (`note_handover`); zero before either.
static EARLY_HANDOVER: [core::sync::atomic::AtomicU64; 4] =
    [const { core::sync::atomic::AtomicU64::new(0) }; 4];

/// Takes `early_addresses`' and `early_rsdp`'s answers from the previous
/// kernel's record, before `collect` (the console needs them first). A
/// record that does not parse leaves them unset: `collect` reports it.
pub fn note_handover(entry: HandoverEntry) {
    use core::sync::atomic::Ordering;
    let hhdm = entry.hhdm_offset;
    // SAFETY: as in `collect_handover`: the record is in kept RAM mapped
    // in the HHDM of the tables this kernel was entered with; the header
    // is read first, the length it claims bounded by MAX_LEN.
    let header = unsafe { phys_bytes(hhdm, entry.record_phys, record::HEADER_LEN as u64) };
    let Some(len) = record::claimed_len(header) else { return };
    // SAFETY: as above.
    let bytes = unsafe { phys_bytes(hhdm, entry.record_phys, len) };
    let Ok(rec) = record::parse(bytes) else { return };
    let Some(mut p) = rec.section(record::tag::PLATFORM) else { return };
    let platform = record::Platform::read(&mut p);
    EARLY_HANDOVER[1].store(platform.kernel_phys, Ordering::Relaxed);
    EARLY_HANDOVER[2].store(platform.kernel_virt, Ordering::Relaxed);
    EARLY_HANDOVER[3].store(firmware_rsdp(&rec, hhdm), Ordering::Relaxed);
    EARLY_HANDOVER[0].store(hhdm, Ordering::Release);
}

/// The HHDM offset and the kernel's load address, read straight from
/// Limine's responses (after a kernel handover, from the record:
/// `note_handover`): for what must run before [`collect`] (aarch64's
/// console maps its UART into the page tables it was entered with). None
/// without them.
pub fn early_addresses() -> Option<(u64, KernelAddress)> {
    use core::sync::atomic::Ordering;
    let handover = EARLY_HANDOVER[0].load(Ordering::Acquire);
    if handover != 0 {
        return Some((
            handover,
            KernelAddress {
                physical_base: EARLY_HANDOVER[1].load(Ordering::Relaxed),
                virtual_base: EARLY_HANDOVER[2].load(Ordering::Relaxed),
            },
        ));
    }
    let hhdm = REQUESTS.hhdm.response()?.offset;
    let kernel = REQUESTS.executable_address.response()?;
    Some((
        hhdm,
        KernelAddress { physical_base: kernel.physical_base, virtual_base: kernel.virtual_base },
    ))
}

impl FirmwareType {
    /// Limine's firmware type number.
    pub fn to_limine(self) -> u64 {
        match self {
            FirmwareType::X86Bios => 0,
            FirmwareType::Efi32 => 1,
            FirmwareType::Efi64 => 2,
            FirmwareType::Sbi => 3,
            FirmwareType::Unknown(n) => n,
        }
    }

    pub fn from_limine(n: u64) -> Self {
        match n {
            0 => FirmwareType::X86Bios,
            1 => FirmwareType::Efi32,
            2 => FirmwareType::Efi64,
            3 => FirmwareType::Sbi,
            other => FirmwareType::Unknown(other),
        }
    }
}

#[derive(Debug)]
pub enum BootError {
    UnsupportedBaseRevision {
        loaded: Option<u64>,
    },
    MissingResponse(&'static str),
    /// The previous kernel's handover record is not one this kernel takes.
    Handover(RecordError),
    /// The record lacks a section this kernel cannot start without.
    MissingSection(&'static str),
}

impl fmt::Display for BootError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BootError::UnsupportedBaseRevision { loaded } => write!(
                f,
                "bootloader does not support Limine base revision {REQUESTED_BASE_REVISION} \
                 (loaded with {loaded:?})"
            ),
            BootError::MissingResponse(what) => write!(f, "no {what} response from bootloader"),
            BootError::Handover(e) => write!(f, "handover record: {e}"),
            BootError::MissingSection(what) => write!(f, "handover record has no {what}"),
        }
    }
}

/// The memory map: the bootloader's, or the previous kernel's.
pub enum BootMemoryMap {
    Limine(&'static [*const MemmapEntry]),
    Record(record::Reader<'static>),
}

impl BootMemoryMap {
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn iter(&self) -> impl Iterator<Item = MemoryRegion> + '_ {
        let limine = match self {
            BootMemoryMap::Limine(entries) => *entries,
            BootMemoryMap::Record(_) => &[],
        };
        let from_limine = limine.iter().filter_map(|&entry| {
            // SAFETY: entries are non-null (and we skip null anyway) pointers to
            // `MemmapEntry` in bootloader-reclaimable memory; see `Request::response`.
            let entry = unsafe { entry.as_ref() }?;
            Some(MemoryRegion {
                base: entry.base,
                len: entry.length,
                kind: RegionKind::from_limine(entry.type_),
            })
        });
        let from_record = match self {
            BootMemoryMap::Record(r) => Some(record::read_ranges(r)),
            BootMemoryMap::Limine(_) => None,
        };
        from_limine.chain(from_record.into_iter().flatten().map(|r| MemoryRegion {
            base: r.base,
            len: r.len,
            kind: RegionKind::from_limine(r.what),
        }))
    }
}

/// A file loaded by the bootloader (`module_path` in limine.conf).
#[derive(Clone, Copy)]
pub struct Module {
    /// Path on the boot volume, with a leading slash.
    pub path: &'static str,
    pub cmdline: &'static str,
    pub data: &'static [u8],
}

impl Module {
    /// File name without directories.
    pub fn file_name(&self) -> &'static str {
        self.path.rsplit('/').next().unwrap_or(self.path)
    }
}

impl Module {
    /// Physical address of the contents.
    pub fn phys(&self, hhdm_offset: u64) -> u64 {
        (self.data.as_ptr() as u64).wrapping_sub(hhdm_offset)
    }
}

/// The boot modules: the bootloader's list, or the previous kernel's.
pub enum BootModules {
    Limine(&'static [*const limine::RawFile]),
    Record { modules: record::Reader<'static>, hhdm_offset: u64 },
}

/// `len` bytes of HHDM-mapped memory at physical `phys` (empty if the
/// range wraps).
///
/// # Safety
/// The range must be RAM that is HHDM-mapped and never written again
/// ("executable and modules" or a kept range of a handover record).
unsafe fn phys_bytes(hhdm_offset: u64, phys: u64, len: u64) -> &'static [u8] {
    let Some(virt) = hhdm_offset.checked_add(phys).filter(|v| v.checked_add(len).is_some()) else {
        return &[];
    };
    if len == 0 {
        return &[];
    }
    // SAFETY: forwarded to the caller.
    unsafe {
        core::slice::from_raw_parts(
            core::ptr::with_exposed_provenance::<u8>(virt as usize),
            len as usize,
        )
    }
}

impl BootModules {
    pub fn iter(&self) -> impl Iterator<Item = Module> + '_ {
        let limine = match self {
            BootModules::Limine(files) => *files,
            BootModules::Record { .. } => &[],
        };
        let from_limine = limine.iter().filter_map(|&f| {
            // SAFETY: entries point to `limine_file`s in bootloader-reclaimable
            // memory, and the contents of files with a hash in limine.conf
            // are there too (Limine reads them to check them): HHDM-mapped
            // and kept when that memory is taken back
            // (`bootloader_memory_in_use`), so `'static`.
            unsafe {
                let f = f.as_ref()?;
                let data = if f.address.is_null() {
                    &[][..]
                } else {
                    core::slice::from_raw_parts(f.address, f.size as usize)
                };
                Some(Module { path: limine::c_str(f.path), cmdline: limine::c_str(f.string), data })
            }
        });
        let from_record = match self {
            BootModules::Record { modules, hhdm_offset } => {
                Some((record::read_modules(modules), *hhdm_offset))
            }
            BootModules::Limine(_) => None,
        };
        let from_record = from_record.into_iter().flat_map(|(modules, hhdm)| {
            modules.map(move |m| Module {
                path: m.path,
                cmdline: m.cmdline,
                // SAFETY: the previous kernel listed the module where the
                // bootloader put it ("executable and modules" memory, never
                // reused); the record was checked (CRC) before this.
                data: unsafe { phys_bytes(hhdm, m.phys, m.len) },
            })
        });
        from_limine.chain(from_record)
    }

    pub fn find(&self, file_name: &str) -> Option<Module> {
        self.iter().find(|m| m.file_name().eq_ignore_ascii_case(file_name))
    }
}

/// The framebuffer as plain facts (physical address), kept for a handover
/// after the `Framebuffer` itself went to the console.
pub type FramebufferFacts = record::Framebuffer;

/// What the previous kernel handed over (ROADMAP R9).
pub struct Received {
    pub generation: u64,
    pub version: u32,
    pub record_phys: u64,
    pub record_len: u64,
    pub record: Record<'static>,
}

/// Everything the kernel takes from the bootloader (or from the previous
/// kernel, after a handover: `handover` is then set).
pub struct BootInfo {
    pub base_revision: u64,
    pub bootloader: Option<(&'static str, &'static str)>,
    pub firmware: Option<FirmwareType>,
    pub cmdline: &'static str,
    pub hhdm_offset: u64,
    pub kernel_address: Option<KernelAddress>,
    pub memory_map: BootMemoryMap,
    /// The framebuffer gala draws on (None: none given, or refused); the
    /// full description is `display::BOOT_SCREEN`.
    pub framebuffer: Option<Framebuffer>,
    pub modules: BootModules,
    /// UNIX time (seconds) of boot, from the RTC.
    pub boot_unix_time: Option<i64>,
    pub processors: Processors,
    /// The processors the firmware's MADT lists (Limine boots only): more
    /// than `processors` when the bootloader missed an AP.
    pub firmware_cpus: Option<Result<acpi::FirmwareCpus, acpi::AcpiError>>,
    /// The HPET and ACPI PM timer the firmware's tables list (Limine boots
    /// only): references for the TSC's calibration.
    pub clock_tables: acpi::ClockTables,
    /// PCI segment 0's ECAM window, from the MCFG (Limine boots only):
    /// aarch64's way to PCI configuration space (`arch::pci_config`).
    pub pci_ecam: Option<acpi::Ecam>,
    /// The firmware's IVRS table (Limine boots, or a handover's FIRMWARE
    /// section): the AMD-Vi IOMMUs, read by `iommu::init`.
    pub ivrs: Option<&'static [u8]>,
    /// How PSCI is called, from the FADT (Limine boots on aarch64):
    /// starting the CPUs the bootloader did not.
    pub psci: Option<acpi::Psci>,
    /// The firmware's SMBIOS entry point (Limine boots only): the machine
    /// a program asks GetSystemFirmwareTable about. The table itself is
    /// copied later, once the heap is up (`platform::init_firmware`).
    pub smbios: Option<smbios::EntryPoint>,
    /// The ACPI RSDP's virtual (HHDM) address, 0 without one: the
    /// bootloader's, or after a handover the record's FIRMWARE section's.
    pub rsdp: u64,
    /// UEFI's runtime services as the bootloader left them (Limine boots
    /// on UEFI only): what `arch::efi` calls the firmware's variables
    /// through, or why there are none.
    pub efi: Result<efi::Runtime, efi::Missing>,
    pub framebuffer_facts: Option<FramebufferFacts>,
    /// The kernel's own executable file (ELF), to hand over to next time.
    pub kernel_file: Option<&'static [u8]>,
    /// The volume the bootloader read the kernel's file from (None after
    /// a handover, or without a bootloader that says).
    pub boot_volume: Option<BootVolume>,
    pub handover: Option<Received>,
}

/// Where the bootloader read the kernel's file (and the boot modules,
/// from the same `boot():` volume) from, as Limine describes it
/// (ARCHITECTURE "The boot volume").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootVolume {
    /// A partition of a GPT disk: the disk's and the partition's GUIDs as
    /// the disk stores them, and its 1-based index in the entry array.
    Gpt { disk: [u8; 16], partition: [u8; 16], index: u32 },
    /// A partition of an MBR disk (its signature), or the whole disk
    /// (index 0).
    Mbr { disk_id: u32, index: u32 },
    /// A CD or DVD (an ISO image).
    Optical,
    /// The network (PXE and TFTP).
    Network,
}

impl BootVolume {
    /// As the handover record carries it (BOOT_VOLUME).
    pub fn record(&self) -> record::BootVolume {
        let mut r = record::BootVolume::default();
        match *self {
            BootVolume::Gpt { disk, partition, index } => {
                (r.kind, r.disk, r.partition, r.index) = (1, disk, partition, index);
            }
            BootVolume::Mbr { disk_id, index } => {
                (r.kind, r.mbr_disk_id, r.index) = (2, disk_id, index);
            }
            BootVolume::Optical => r.kind = 3,
            BootVolume::Network => r.kind = 4,
        }
        r
    }

    /// From the handover record's BOOT_VOLUME (None: a kind this build
    /// does not know).
    pub fn from_record(r: &record::BootVolume) -> Option<Self> {
        Some(match r.kind {
            1 => BootVolume::Gpt { disk: r.disk, partition: r.partition, index: r.index },
            2 => BootVolume::Mbr { disk_id: r.mbr_disk_id, index: r.index },
            3 => BootVolume::Optical,
            4 => BootVolume::Network,
            _ => return None,
        })
    }

    fn from_limine(f: &limine::RawFile) -> Self {
        if f.media_type == limine::MEDIA_TFTP {
            BootVolume::Network
        } else if f.media_type == limine::MEDIA_OPTICAL {
            BootVolume::Optical
        } else if f.gpt_part_uuid != [0; 16] {
            BootVolume::Gpt {
                disk: f.gpt_disk_uuid,
                partition: f.gpt_part_uuid,
                index: f.partition_index,
            }
        } else {
            BootVolume::Mbr { disk_id: f.mbr_disk_id, index: f.partition_index }
        }
    }
}

/// The processors the bootloader (or the previous kernel) found, all
/// parked until started.
pub struct Processors {
    /// The bootstrap processor's hardware id (`MpInfo::hw_id`: x86-64's
    /// local APIC id, aarch64's MPIDR affinity).
    pub bsp_id: u64,
    cpus: CpuList,
}

enum CpuList {
    Limine(&'static [*const limine::MpInfo]),
    /// Parked by the previous kernel (`arch::handover`), same layout.
    Parked(&'static [limine::MpInfo]),
}

impl Processors {
    pub fn len(&self) -> usize {
        match self.cpus {
            CpuList::Limine(c) => c.len(),
            CpuList::Parked(c) => c.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn iter(&self) -> impl Iterator<Item = &'static limine::MpInfo> + '_ {
        let (limine, parked) = match self.cpus {
            CpuList::Limine(c) => (c, &[][..]),
            CpuList::Parked(c) => (&[][..], c),
        };
        // SAFETY: each entry points to a `limine_mp_info` in
        // bootloader-reclaimable memory, per the protocol.
        limine.iter().filter_map(|&p| unsafe { p.as_ref() }).chain(parked.iter())
    }
}

/// Magic in `rdi` when a kernel is entered by a handover (rsi: the
/// record's physical address, rdx: the HHDM offset). Limine enters with
/// these registers zero.
pub const HANDOVER_MAGIC: u64 = u64::from_le_bytes(*b"GALAHAND");

/// How `kmain` was entered after a handover.
#[derive(Clone, Copy, Debug)]
pub struct HandoverEntry {
    pub record_phys: u64,
    pub hhdm_offset: u64,
}

/// The handover entry, if `kmain`'s arguments are one.
pub fn handover_entry(magic: u64, record_phys: u64, hhdm_offset: u64) -> Option<HandoverEntry> {
    (magic == HANDOVER_MAGIC).then_some(HandoverEntry { record_phys, hhdm_offset })
}

/// The RSDP's virtual (HHDM) address the record's FIRMWARE section gives,
/// 0 without one.
fn firmware_rsdp(rec: &record::Record<'_>, hhdm: u64) -> u64 {
    rec.section(record::tag::FIRMWARE)
        .map(|mut r| r.u64())
        .filter(|&phys| phys != 0)
        .map_or(0, |phys| hhdm.wrapping_add(phys))
}

/// Reads the previous kernel's record: what Limine would have answered.
fn collect_handover(entry: HandoverEntry) -> Result<BootInfo, BootError> {
    let hhdm = entry.hhdm_offset;
    // SAFETY: the previous kernel put the record in kept RAM mapped in the
    // HHDM of the tables it entered us with; the header is read first to
    // learn the length, which is bounded by MAX_LEN.
    let header = unsafe { phys_bytes(hhdm, entry.record_phys, record::HEADER_LEN as u64) };
    let len = record::claimed_len(header).ok_or(BootError::Handover(RecordError::BadMagic))?;
    // SAFETY: as above, for the length the header claims (checked by
    // `parse`: CRC over all of it).
    let bytes = unsafe { phys_bytes(hhdm, entry.record_phys, len) };
    let rec = record::parse(bytes).map_err(BootError::Handover)?;
    let section = |tag, what| rec.section(tag).ok_or(BootError::MissingSection(what));
    let platform = record::Platform::read(&mut section(record::tag::PLATFORM, "platform")?);
    let memory_map = BootMemoryMap::Record(section(record::tag::MEMORY_MAP, "memory map")?);
    let cmdline = rec
        .section(record::tag::CMDLINE)
        .map_or("", |r| core::str::from_utf8(r.rest()).unwrap_or(""));
    let modules = match rec.section(record::tag::MODULES) {
        Some(modules) => BootModules::Record { modules, hhdm_offset: hhdm },
        None => BootModules::Limine(&[]),
    };
    let framebuffer_facts =
        rec.section(record::tag::FRAMEBUFFER).map(|mut r| record::Framebuffer::read(&mut r));
    let raw = framebuffer_facts.and_then(|f| {
        Some(limine::RawFramebuffer {
            address: core::ptr::with_exposed_provenance_mut(hhdm.checked_add(f.phys)? as usize),
            width: f.width,
            height: f.height,
            pitch: f.pitch,
            bpp: f.bpp,
            memory_model: f.memory_model,
            red_mask_size: f.masks[0],
            red_mask_shift: f.masks[1],
            green_mask_size: f.masks[2],
            green_mask_shift: f.masks[3],
            blue_mask_size: f.masks[4],
            blue_mask_shift: f.masks[5],
            unused: [0; 7],
            edid_size: 0,
            edid: core::ptr::null(),
        })
    });
    *crate::display::BOOT_SCREEN.lock() = raw
        .as_ref()
        .map(|raw| Screen { handed_over: true, ..Screen::new(Framebuffer::mode_of(raw)) });
    // SAFETY: the framebuffer's memory is HHDM-mapped ("framebuffer" in
    // the memory map), and only the returned value draws on it, as in
    // the first boot.
    let framebuffer = raw.and_then(|raw| unsafe { Framebuffer::from_raw(&raw) }.ok());
    let cpus = record::Cpus::read(&mut section(record::tag::CPUS, "processors")?);
    let parked: &'static [limine::MpInfo] = if cpus.count == 0 || cpus.count > 256 {
        &[]
    } else {
        let bytes = u64::from(cpus.count) * core::mem::size_of::<limine::MpInfo>() as u64;
        // SAFETY: the previous kernel wrote `count` `limine_mp_info`
        // entries (same layout) at `parked_phys`, in kept memory, aligned
        // to a page; parked CPUs only read them until started.
        unsafe {
            let raw = phys_bytes(hhdm, cpus.parked_phys, bytes);
            if raw.len() as u64 != bytes || !(raw.as_ptr() as usize).is_multiple_of(8) {
                &[]
            } else {
                core::slice::from_raw_parts(raw.as_ptr().cast(), cpus.count as usize)
            }
        }
    };
    let rsdp = firmware_rsdp(&rec, hhdm);
    let kernel_file = rec.section(record::tag::KERNEL_FILE).and_then(|r| {
        let file = record::read_ranges(&r).next()?;
        // SAFETY: the kernel file is in "executable and modules" memory
        // (where the bootloader loaded it), never reused.
        Some(unsafe { phys_bytes(hhdm, file.base, file.len) })
    });
    Ok(BootInfo {
        base_revision: 0,
        bootloader: None,
        firmware: platform.firmware.checked_sub(1).map(FirmwareType::from_limine),
        cmdline,
        hhdm_offset: hhdm,
        kernel_address: Some(KernelAddress {
            physical_base: platform.kernel_phys,
            virtual_base: platform.kernel_virt,
        }),
        memory_map,
        framebuffer,
        modules,
        boot_unix_time: platform.boot_unix_time.checked_sub(1).map(|t| t as i64),
        processors: Processors {
            bsp_id: u64::from(cpus.bsp_lapic_id),
            cpus: CpuList::Parked(parked),
        },
        // The firmware's tables as the first kernel read them, where the
        // record says they are (FIRMWARE); none from an older writer.
        firmware_cpus: (rsdp != 0).then(|| acpi::read_madt(hhdm, rsdp)),
        clock_tables: if rsdp != 0 {
            acpi::read_clock_tables(hhdm, rsdp)
        } else {
            acpi::ClockTables::default()
        },
        pci_ecam: (rsdp != 0).then(|| acpi::read_mcfg(hhdm, rsdp)).flatten(),
        ivrs: (rsdp != 0).then(|| acpi::read_ivrs(hhdm, rsdp)).flatten(),
        psci: (rsdp != 0).then(|| acpi::read_psci(hhdm, rsdp)).flatten(),
        // The SMBIOS entry point was the first boot's firmware memory,
        // which the record does not carry: a handed-over kernel has no
        // firmware table to give out ("Firmware tables").
        smbios: None,
        rsdp,
        // Nor are the firmware's runtime services (the system table and
        // the memory map were the first boot's bootloader's).
        efi: Err(efi::Missing::Handover),
        framebuffer_facts,
        kernel_file,
        // From the record's BOOT_VOLUME section (none from an older
        // writer).
        boot_volume: rec
            .section(record::tag::BOOT_VOLUME)
            .and_then(|mut r| BootVolume::from_record(&record::BootVolume::read(&mut r))),
        handover: Some(Received {
            generation: rec.generation,
            version: rec.version,
            record_phys: entry.record_phys,
            record_len: len,
            record: rec,
        }),
    })
}

/// Reads the bootloader responses (or, after a handover, the previous
/// kernel's record). Call once, early in boot.
pub fn collect(handover: Option<HandoverEntry>) -> Result<BootInfo, BootError> {
    if let Some(entry) = handover {
        return collect_handover(entry);
    }
    let (supported, loaded) = REQUESTS.base_revision();
    if !supported {
        return Err(BootError::UnsupportedBaseRevision { loaded });
    }
    let hhdm_offset = REQUESTS.hhdm.response().ok_or(BootError::MissingResponse("HHDM"))?.offset;
    let kernel_address = REQUESTS
        .executable_address
        .response()
        .map(|r| KernelAddress { physical_base: r.physical_base, virtual_base: r.virtual_base });
    // What `early_addresses` and `early_rsdp` answer from now on: the
    // responses live in the bootloader's memory, which the kernel takes
    // back once it has started (`bootloader_memory_in_use`).
    if let Some(k) = kernel_address {
        use core::sync::atomic::Ordering;
        EARLY_HANDOVER[1].store(k.physical_base, Ordering::Relaxed);
        EARLY_HANDOVER[2].store(k.virtual_base, Ordering::Relaxed);
        EARLY_HANDOVER[3]
            .store(REQUESTS.rsdp.response().map_or(0, |r| r.address), Ordering::Relaxed);
        EARLY_HANDOVER[0].store(hhdm_offset, Ordering::Release);
    }

    // SAFETY (all `c_str` calls): response strings are NUL-terminated and live
    // in bootloader-reclaimable memory, per the protocol.
    let bootloader = REQUESTS
        .bootloader_info
        .response()
        .map(|r| unsafe { (limine::c_str(r.name), limine::c_str(r.version)) });
    let cmdline = REQUESTS.cmdline.response().map_or("", |r| unsafe { limine::c_str(r.cmdline) });
    let firmware =
        REQUESTS.firmware_type.response().map(|r| FirmwareType::from_limine(r.firmware_type));

    let memmap = REQUESTS.memmap.response().ok_or(BootError::MissingResponse("memory map"))?;
    let entries = if memmap.entries.is_null() {
        &[][..]
    } else {
        // SAFETY: the bootloader provides an array of `entry_count` entry
        // pointers in bootloader-reclaimable memory.
        unsafe { core::slice::from_raw_parts(memmap.entries, memmap.entry_count as usize) }
    };

    // First: an AP that answers Limine's startup IPIs only now (after it
    // gave up on it) runs Limine's trampoline, which needs the identity
    // map Limine has removed by now (ARCHITECTURE "Processors").
    if let Some(kernel) = kernel_address {
        let reclaimable = entries.iter().filter_map(|&e| {
            // SAFETY: non-null entry pointers to `MemmapEntry`s in
            // bootloader-reclaimable memory, per the protocol.
            let e = unsafe { e.as_ref()? };
            (RegionKind::from_limine(e.type_) == RegionKind::BootloaderReclaimable)
                .then_some((e.base, e.base + e.length))
        });
        crate::arch::smp::shelter_bootloader_aps(hhdm_offset, kernel, reclaimable);
    }

    let raw_framebuffer = REQUESTS.framebuffer.response().and_then(|r| {
        if r.framebuffers.is_null() || r.framebuffer_count == 0 {
            return None;
        }
        // SAFETY: `framebuffers` points to `framebuffer_count >= 1` non-null
        // pointers to framebuffer descriptions in bootloader-reclaimable
        // memory.
        unsafe { (*r.framebuffers).as_ref() }
    });
    let framebuffer_facts = raw_framebuffer.map(|raw| FramebufferFacts {
        phys: (raw.address as u64).wrapping_sub(hhdm_offset),
        width: raw.width,
        height: raw.height,
        pitch: raw.pitch,
        bpp: raw.bpp,
        memory_model: raw.memory_model,
        masks: [
            raw.red_mask_size,
            raw.red_mask_shift,
            raw.green_mask_size,
            raw.green_mask_shift,
            raw.blue_mask_size,
            raw.blue_mask_shift,
        ],
    });
    let response_revision = REQUESTS.framebuffer.response().map_or(0, |r| r.revision);
    if let Some(raw) = raw_framebuffer {
        // SAFETY: the first framebuffer's description, its modes (response
        // revision 1) and its EDID, in bootloader-reclaimable memory.
        unsafe { describe_screen(raw, response_revision) };
    }
    // SAFETY: the first framebuffer's memory is HHDM-mapped for `pitch *
    // height` bytes and only the returned wrapper touches it.
    let framebuffer = raw_framebuffer.and_then(|raw| unsafe { Framebuffer::from_raw(raw) }.ok());
    let kernel_file = REQUESTS.executable_file.response().and_then(|r| {
        // SAFETY: a `limine_file` in bootloader-reclaimable memory, its
        // contents too (Limine reads the kernel's file there): both kept
        // when that memory is taken back (`bootloader_memory_in_use`).
        unsafe {
            let f = r.executable_file.as_ref()?;
            (!f.address.is_null()).then(|| core::slice::from_raw_parts(f.address, f.size as usize))
        }
    });
    let boot_volume = REQUESTS.executable_file.response().and_then(|r| {
        // SAFETY: the same `limine_file`, read once here (the copy is the
        // kernel's: nothing points into the bootloader's memory).
        unsafe { r.executable_file.as_ref() }.map(BootVolume::from_limine)
    });

    let modules = REQUESTS.modules.response().map_or(&[][..], |r| {
        if r.modules.is_null() {
            &[][..]
        } else {
            // SAFETY: an array of `module_count` file pointers, per the protocol.
            unsafe { core::slice::from_raw_parts(r.modules, r.module_count as usize) }
        }
    });

    let (bsp_id, cpus) = REQUESTS.mp.request.response().map_or((0, &[][..]), |r| {
        let cpus = if r.cpus.is_null() {
            &[][..]
        } else {
            // SAFETY: an array of `cpu_count` info pointers, per the protocol.
            unsafe { core::slice::from_raw_parts(r.cpus, r.cpu_count as usize) }
        };
        (r.bsp_id(), cpus)
    });

    Ok(BootInfo {
        base_revision: loaded.unwrap_or(REQUESTED_BASE_REVISION),
        bootloader,
        firmware,
        cmdline,
        hhdm_offset,
        kernel_address,
        memory_map: BootMemoryMap::Limine(entries),
        framebuffer,
        modules: BootModules::Limine(modules),
        boot_unix_time: REQUESTS.date_at_boot.response().map(|r| r.timestamp),
        processors: Processors { bsp_id, cpus: CpuList::Limine(cpus) },
        firmware_cpus: Some(acpi::read_madt(
            hhdm_offset,
            REQUESTS.rsdp.response().map_or(0, |r| r.address),
        )),
        clock_tables: acpi::read_clock_tables(
            hhdm_offset,
            REQUESTS.rsdp.response().map_or(0, |r| r.address),
        ),
        pci_ecam: acpi::read_mcfg(hhdm_offset, REQUESTS.rsdp.response().map_or(0, |r| r.address)),
        ivrs: acpi::read_ivrs(hhdm_offset, REQUESTS.rsdp.response().map_or(0, |r| r.address)),
        psci: acpi::read_psci(hhdm_offset, REQUESTS.rsdp.response().map_or(0, |r| r.address)),
        smbios: read_smbios(),
        rsdp: REQUESTS.rsdp.response().map_or(0, |r| r.address),
        efi: read_efi(firmware, hhdm_offset),
        framebuffer_facts,
        kernel_file,
        boot_volume,
        handover: None,
    })
}

/// The first framebuffer described: its mode and format, the modes the
/// firmware offers (response revision 1 and later) and its screen's
/// EDID, copied out of the bootloader's memory into
/// `display::BOOT_SCREEN` (in place: no 4 KiB on the boot stack).
///
/// # Safety
/// `raw` is the bootloader's first `limine_framebuffer`, of a response of
/// revision `revision`: from revision 1 it is followed by the mode list,
/// whose pointers, and `edid` (`edid_size` bytes), are valid or null.
unsafe fn describe_screen(raw: &limine::RawFramebuffer, revision: u64) {
    let mut guard = crate::display::BOOT_SCREEN.lock();
    let screen = guard.insert(Screen::new(Framebuffer::mode_of(raw)));
    if revision >= 1 {
        // SAFETY: at response revision 1 `raw` is the start of a
        // `RawFramebufferModes` (the caller).
        let full = unsafe {
            &*(raw as *const limine::RawFramebuffer).cast::<limine::RawFramebufferModes>()
        };
        let count = if full.modes.is_null() { 0 } else { full.mode_count };
        screen.mode_count = Some(count);
        for i in 0..count.min(MAX_MODES as u64) as usize {
            // SAFETY: `modes` holds `mode_count` pointers (the protocol).
            let Some(m) = (unsafe { (*full.modes.add(i)).as_ref() }) else { continue };
            screen.modes[i] = crate::display::pixel::Mode {
                width: m.width,
                height: m.height,
                pitch: m.pitch,
                bpp: m.bpp,
                memory_model: m.memory_model,
                masks: [
                    m.red_mask_size,
                    m.red_mask_shift,
                    m.green_mask_size,
                    m.green_mask_shift,
                    m.blue_mask_size,
                    m.blue_mask_shift,
                ],
            };
        }
    }
    if !raw.edid.is_null() && raw.edid_size != 0 {
        screen.edid_size = raw.edid_size;
        let len = raw.edid_size.min(128) as usize;
        // SAFETY: `edid` points at `edid_size` bytes (the caller).
        let bytes = unsafe { core::slice::from_raw_parts(raw.edid, len) };
        screen.edid = crate::display::edid::parse_edid(bytes);
    }
}

/// UEFI's runtime services, as the bootloader left them: the system
/// table, its runtime services table and the runtime regions of the
/// firmware's memory map (`efi`), read through the HHDM while the
/// bootloader's memory is still there.
fn read_efi(firmware: Option<FirmwareType>, hhdm: u64) -> Result<efi::Runtime, efi::Missing> {
    if firmware != Some(FirmwareType::Efi64) {
        return Err(efi::Missing::NotUefi);
    }
    let st =
        REQUESTS.efi_system_table.response().ok_or(efi::Missing::NoResponse("system table"))?;
    if st.address.is_null() {
        return Err(efi::Missing::NoResponse("system table"));
    }
    // SAFETY: at base revision 5 and later the system table's address is
    // HHDM-virtual and the table, the runtime services table and the
    // vendor string are HHDM-mapped (`LIMINE_MEMMAP_RESERVED_MAPPED`),
    // firmware memory nothing writes while the kernel reads it here.
    let table = unsafe { core::slice::from_raw_parts(st.address, efi::SYSTEM_TABLE_LEN) };
    let (revision, vendor_phys, runtime_phys) = efi::parse_system_table(table)?;
    // SAFETY: as above, at the physical address the system table gives.
    let rt = unsafe { phys_bytes(hhdm, runtime_phys, efi::RUNTIME_TABLE_LEN as u64) };
    let services = efi::parse_runtime_table(rt)?;
    let mut vendor = [0u16; 32];
    if vendor_phys != 0 && vendor_phys % 2 == 0 {
        // SAFETY: the vendor string, HHDM-mapped as above; 64 bytes of it
        // at most (it is NUL-terminated, and only its start is kept).
        let raw = unsafe { phys_bytes(hhdm, vendor_phys, 64) };
        for (v, c) in vendor.iter_mut().zip(raw.chunks_exact(2)) {
            *v = u16::from_le_bytes([c[0], c[1]]);
            if *v == 0 {
                break;
            }
        }
    }
    let map = REQUESTS.efi_memmap.response().ok_or(efi::Missing::NoResponse("EFI memory map"))?;
    if map.memmap.is_null() || map.memmap_size == 0 {
        return Err(efi::Missing::NoResponse("EFI memory map"));
    }
    // SAFETY: the firmware's memory map, `memmap_size` bytes at an
    // HHDM-virtual address in bootloader-reclaimable memory, which is not
    // reclaimed while the kernel boots.
    let bytes = unsafe { core::slice::from_raw_parts(map.memmap, map.memmap_size as usize) };
    let mut regions = [efi::Region::default(); efi::MAX_REGIONS];
    let count = efi::runtime_regions(bytes, map.desc_size as usize, &mut regions)?;
    let table_phys = (st.address as u64).wrapping_sub(hhdm);
    efi::runtime(table_phys, revision, &vendor, services, regions, count)
}

/// The firmware's SMBIOS entry point, as the bootloader left it: the
/// 64-bit one (`_SM3_`) where there is one, else the 32-bit one. Only the
/// entry point is read here — it lives in the bootloader's memory, while
/// the table it points at is the firmware's own and stays put.
fn read_smbios() -> Option<smbios::EntryPoint> {
    let response = REQUESTS.smbios.response()?;
    // SAFETY: at base revisions other than 3 and 4 (this kernel asks for
    // `REQUESTED_BASE_REVISION`) a non-null entry-point pointer is
    // HHDM-virtual and points to an entry point of at least its own
    // length, which the parsers check before reading further.
    let at = |p: *const u8| unsafe {
        (!p.is_null()).then(|| core::slice::from_raw_parts(p, SMBIOS_ENTRY_READ))
    };
    at(response.entry_64)
        .and_then(smbios::parse_64)
        .or_else(|| at(response.entry_32).and_then(smbios::parse_32))
}

/// The firmware's SMBIOS structure table, copied into the kernel's heap:
/// the table itself stays in firmware memory, which the HHDM reaches but
/// the kernel's own page tables need not, so the NT layer gets a copy that
/// lives as long as the kernel (`platform::Kernel`'s `Firmware`). The
/// 64-bit entry point gives only a maximum size, so the copy ends where
/// the end-of-table structure does (`smbios::table_end`). Call once the
/// heap is up; the error says what stopped it, for the boot log.
pub fn copy_smbios_table(info: &BootInfo) -> Result<&'static [u8], &'static str> {
    let entry = info.smbios.ok_or("no entry point")?;
    let len = entry.table_len as usize;
    if len == 0 {
        return Err("an empty table");
    }
    // SAFETY: the firmware's structure table, at the address and length
    // its entry point gives, HHDM-mapped like the ACPI tables (Limine
    // base revision >= 4) and never written by anyone.
    let bytes = unsafe { phys_bytes(info.hhdm_offset, entry.table_phys, entry.table_len.into()) };
    if bytes.len() != len {
        return Err("a table the HHDM does not reach");
    }
    // A table that does not read as structures is kept whole: the length
    // the firmware declared is all that is known about it.
    let end = smbios::table_end(bytes).unwrap_or(len);
    let mut copy = alloc::vec::Vec::new();
    copy.try_reserve_exact(end).map_err(|_| "out of memory")?;
    copy.try_extend_from_slice(&bytes[..end]).map_err(|_| "out of memory")?;
    Ok(alloc::vec::Vec::leak(copy))
}

/// How much of an entry point is read: both kinds are shorter than this
/// (`smbios::ENTRY_32_LEN` is the longer, 0x1f), and the structure is
/// 16-byte aligned, so the read stays inside it.
const SMBIOS_ENTRY_READ: usize = 0x20;

/// Lowest address for kernel-owned allocations made here; memory below 1 MiB
/// is kept free for things that need it (e.g. SMP trampolines).
pub const LOW_MEMORY_END: u64 = 0x10_0000;

const USER_FRAMES: u32 = crate::handover::record::tag::USER_FRAMES;

static FRAME_BITMAP_TAKEN: AtomicBool = AtomicBool::new(false);

/// Carves `words` zero-initialized `u64`s out of usable RAM for the frame
/// allocator's bitmap. Returns the slice and the physical range it occupies,
/// which the caller must keep out of the allocator. Can be called once.
pub fn take_frame_bitmap(
    info: &BootInfo,
    words: usize,
) -> Option<(&'static mut [u64], Range<u64>)> {
    if FRAME_BITMAP_TAKEN.swap(true, Ordering::SeqCst) {
        return None;
    }
    let bytes = (words as u64).checked_mul(8)?.next_multiple_of(PAGE_SIZE);
    // After a handover, the room the previous kernel set aside (usable
    // memory may hold the programs' pages: USER_FRAMES).
    let kept = info.handover.as_ref().and_then(|r| {
        let section = r.record.section(crate::handover::record::tag::KEPT)?;
        crate::handover::record::read_ranges(&section).find(|k| {
            k.what == u64::from(crate::handover::record::purpose::BITMAP) && k.len >= bytes
        })
    });
    let base = match kept {
        Some(k) => k.base,
        None => {
            if info.handover.as_ref().is_some_and(|r| r.record.section(USER_FRAMES).is_some()) {
                // The programs' pages could be anywhere: no safe place.
                return None;
            }
            info.memory_map
                .iter()
                .find(|r| {
                    r.kind == RegionKind::Usable && r.base >= LOW_MEMORY_END && r.len >= bytes
                })?
                .base
        }
    };
    let phys = base..base + bytes;
    let virt = info.hhdm_offset.checked_add(base)?;
    // SAFETY: the range is usable RAM (so mapped in the HHDM at base revision
    // >= 3, page-aligned, and unused by anything else), the once-flag above
    // ensures it is handed out only once, and the frame allocator built on top
    // never hands it out. Zeroing first makes every `u64` initialized.
    let slice = unsafe {
        let ptr = core::ptr::with_exposed_provenance_mut::<u64>(virt as usize);
        ptr.write_bytes(0, words);
        core::slice::from_raw_parts_mut(ptr, words)
    };
    Some((slice, phys))
}

/// What this kernel reads of a handover record (`handover::version`), as an
/// ELF note in a section of its own (`.gala_note`, a PT_NOTE segment:
/// kernel/linker.ld) that a running kernel reads from the next kernel's
/// file before handing over (ROADMAP R9 (d)).
#[used]
// SAFETY: plain bytes in a read-only section of their own, which nothing
// else is placed in and the kernel only reads.
#[cfg_attr(target_os = "none", unsafe(link_section = ".gala_note"))]
pub static HANDOVER_NOTE: crate::handover::version::Note = crate::handover::version::NOTE_CONTENTS;

/// What of the bootloader's memory the kernel goes on reading once it has
/// started (`bootloader_memory_in_use`): kept when the rest is taken back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootKeep {
    /// The boot modules' contents: gala's DLLs and programs, read in place
    /// as C:'s boot files.
    Modules,
    /// The kernel's own file, which a kernel handover to the same kernel
    /// starts again (kept only when one may come: `handover=` without
    /// `handover_image=`).
    KernelFile,
    /// The boot thread's stack.
    Stack,
    /// The bootloader's descriptions: the command line, the memory map,
    /// the modules' and processors' records and the strings they point to.
    Descriptions,
}

impl BootKeep {
    pub const ALL: [BootKeep; 4] =
        [BootKeep::Modules, BootKeep::KernelFile, BootKeep::Stack, BootKeep::Descriptions];

    /// Its name in log lines.
    pub fn name(self) -> &'static str {
        match self {
            BootKeep::Modules => "boot modules",
            BootKeep::KernelFile => "kernel file",
            BootKeep::Stack => "boot stack",
            BootKeep::Descriptions => "the bootloader's descriptions",
        }
    }
}

/// Bytes kept of a `limine_file` (the protocol's struct is larger than
/// the fields `RawFile` reads).
const LIMINE_FILE_BYTES: u64 = 256;

/// Every range of the bootloader's memory the kernel still reads, as
/// `keep(what, physical start, physical end)`: what `BootInfo` points to
/// (each of its pointers into Limine's memory is listed here, so the list
/// is complete as long as `BootInfo` is) and the boot thread's stack.
/// Ranges may overlap and are not page-aligned. Err says why the kernel
/// cannot tell (then none of the bootloader's memory may be taken back).
pub fn bootloader_memory_in_use(
    info: &BootInfo,
    keep: &mut dyn FnMut(BootKeep, u64, u64),
) -> Result<(), &'static str> {
    // `info.kernel_file` is None once the kernel has let its file go
    // (`take_back_boot_memory` in lib.rs: no handover to it can come).
    let hhdm = info.hhdm_offset;
    let BootMemoryMap::Limine(entries) = &info.memory_map else {
        return Err("the memory map is not Limine's");
    };
    let BootModules::Limine(files) = &info.modules else {
        return Err("the modules are not Limine's");
    };
    let CpuList::Limine(cpus) = info.processors.cpus else {
        return Err("the processors are not Limine's");
    };
    let mut note = |what: BootKeep, virt: u64, len: u64| -> Result<(), &'static str> {
        if virt == 0 || len == 0 {
            return Ok(());
        }
        let phys = virt.checked_sub(hhdm).ok_or("a pointer outside the HHDM")?;
        keep(what, phys, phys.saturating_add(len));
        Ok(())
    };
    let str_bytes = |s: &str| (s.as_ptr() as u64, s.len() as u64 + 1);
    if let Some((name, version)) = info.bootloader {
        for s in [name, version] {
            let (p, n) = str_bytes(s);
            note(BootKeep::Descriptions, p, n)?;
        }
    }
    let (p, n) = str_bytes(info.cmdline);
    note(BootKeep::Descriptions, p, n)?;
    note(BootKeep::Descriptions, entries.as_ptr() as u64, (entries.len() * 8) as u64)?;
    for &e in entries.iter() {
        note(BootKeep::Descriptions, e as u64, core::mem::size_of::<MemmapEntry>() as u64)?;
    }
    note(BootKeep::Descriptions, files.as_ptr() as u64, (files.len() * 8) as u64)?;
    for &f in files.iter() {
        note(BootKeep::Descriptions, f as u64, LIMINE_FILE_BYTES)?;
    }
    for m in info.modules.iter() {
        for s in [m.path, m.cmdline] {
            let (p, n) = str_bytes(s);
            note(BootKeep::Descriptions, p, n)?;
        }
        note(BootKeep::Modules, m.data.as_ptr() as u64, m.data.len() as u64)?;
    }
    if let Some(file) = info.kernel_file {
        note(BootKeep::KernelFile, file.as_ptr() as u64, file.len() as u64)?;
    }
    note(BootKeep::Descriptions, cpus.as_ptr() as u64, (cpus.len() * 8) as u64)?;
    for &c in cpus.iter() {
        note(BootKeep::Descriptions, c as u64, core::mem::size_of::<limine::MpInfo>() as u64)?;
    }
    let top = crate::arch::hotpatch::boot_stack_top();
    if top == 0 {
        return Err("the boot stack's place is unknown");
    }
    // A page more than the stack Limine promises on either side: the top
    // `note_boot_stack` recorded is rounded up to a page.
    let (low, high) = (top - stack::SIZE - 4096, top + 4096);
    // `info` lives in `kernel_main`'s frame on that stack: outside what is
    // kept, the boot's own facts would be freed (and, in a debug build,
    // poisoned) under it.
    let at = info as *const BootInfo as u64;
    if at < low || at + core::mem::size_of::<BootInfo>() as u64 > high {
        return Err("the boot information lies outside the boot stack noted (note_boot_stack)");
    }
    note(BootKeep::Stack, low, high - low)?;
    Ok(())
}

/// Fills the bootloader's memory at physical `[start, end)` with 0xb0
/// before the kernel takes it back (debug builds: `mm::take_back_boot_memory`),
/// so that a read the kernel still makes of it shows as garbage at once
/// rather than reading stale data until the frames are reused.
pub fn poison_bootloader_memory(hhdm_offset: u64, start: u64, end: u64) {
    if end <= start {
        return;
    }
    // SAFETY: bootloader-reclaimable memory, HHDM-mapped (the kernel's
    // tables map that type), which nothing the kernel still uses lies in:
    // `bootloader_memory_in_use` listed every such range and the caller
    // excluded them; the frames are not yet in the allocator's hands.
    unsafe {
        core::ptr::write_bytes((hhdm_offset + start) as *mut u8, 0xb0, (end - start) as usize);
    }
}
