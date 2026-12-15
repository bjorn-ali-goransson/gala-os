//! The disk as Windows names it (D1): `\Device\Harddisk0\DR0`, with the
//! links `\Device\Harddisk0\Partition0` and `\??\PhysicalDrive0`, over
//! the platform's disk (`platform::disk_*`). Opening it (administrators and SYSTEM only, as on
//! Windows) gives raw sector access: reads and writes of whole sectors at
//! sector offsets, the disk IOCTLs below, FlushFileBuffers.
//! Design: docs/ARCHITECTURE.md, "Disk".

use super::namespace;
use super::object::{KObject, ObjectBody};
use super::platform::{self, DISK_SECTOR as SECTOR, DiskError};
use super::security::{self, Descriptor, SE_DACL_PRESENT};
use super::status::NtStatus;
use super::token::{LOCAL_SYSTEM, Sid};
use super::wait::Dispatcher;
use crate::mm::heap::TryVec;
use crate::sync::IrqMutex;
use alloc::vec::Vec;

pub const DEVICE: &str = "\\Device\\Harddisk0\\DR0";

pub const IOCTL_DISK_GET_DRIVE_GEOMETRY: u32 = 0x0007_0000;
pub const IOCTL_DISK_GET_DRIVE_GEOMETRY_EX: u32 = 0x0007_00a0;
pub const IOCTL_DISK_GET_LENGTH_INFO: u32 = 0x0007_405c;
pub const IOCTL_DISK_GET_DRIVE_LAYOUT_EX: u32 = 0x0007_0050;
pub const IOCTL_DISK_SET_DRIVE_LAYOUT_EX: u32 = 0x0007_c054;
pub const IOCTL_DISK_CREATE_DISK: u32 = 0x0007_c058;
pub const IOCTL_DISK_UPDATE_PROPERTIES: u32 = 0x0007_0140;
pub const IOCTL_DISK_GET_PARTITION_INFO_EX: u32 = 0x0007_0048;
/// MEDIA_TYPE FixedMedia.
const FIXED_MEDIA: u32 = 12;
/// The geometry Windows reports for disks (LBA translation).
const HEADS: u64 = 255;
const SECTORS_PER_TRACK: u64 = 63;

/// What a disk device covers: the whole disk (number 0) or partition
/// `number`'s sectors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    pub first: u64,
    pub sectors: u64,
    pub number: u32,
}

/// A sector's bytes, for offsets.
pub const SECTOR_BYTES: u64 = SECTOR as u64;

/// An open of the disk or of a partition.
pub struct DiskFile {
    /// What it reads and writes (offsets are relative to `range.first`).
    pub range: Range,
    /// The file pointer of a synchronous handle.
    pub position: IrqMutex<u64>,
    pub synchronous: bool,
    /// Signaled: transfers complete in the call.
    pub dispatcher: Dispatcher,
}

impl DiskFile {
    pub fn new(synchronous: bool, range: Range) -> Self {
        Self {
            range,
            position: IrqMutex::named("disk.position", 0),
            synchronous,
            dispatcher: Dispatcher::new(1),
        }
    }
}

fn wide(s: &str) -> Result<Vec<u16>, NtStatus> {
    let mut v = Vec::new();
    for c in s.encode_utf16() {
        v.try_push(c).map_err(|_| NtStatus::NO_MEMORY)?;
    }
    Ok(v)
}

/// What the disk device grants: everything to Administrators and SYSTEM,
/// nothing to anyone else.
fn admin_only() -> Result<Vec<u8>, NtStatus> {
    device_descriptor(0)
}

/// A storage device's descriptor: everything to Administrators and
/// SYSTEM, `everyone` (if not 0) to Everyone. The volume device grants
/// Everyone what opening it for its attributes needs (nt/file.rs).
pub fn device_descriptor(everyone: u32) -> Result<Vec<u8>, NtStatus> {
    const ADMINISTRATORS: Sid = Sid::new(5, &[32, 544]);
    const EVERYONE: Sid = Sid::new(1, &[0]);
    const FILE_ALL_ACCESS: u32 = 0x001f_01ff;
    let all = [(FILE_ALL_ACCESS, ADMINISTRATORS, 0), (FILE_ALL_ACCESS, LOCAL_SYSTEM, 0)];
    let dacl = if everyone == 0 {
        security::allow_acl(&all)?
    } else {
        security::allow_acl(&[all[0], all[1], (everyone, EVERYONE, 0)])?
    };
    Descriptor {
        control: SE_DACL_PRESENT,
        owner: Some(ADMINISTRATORS),
        group: Some(LOCAL_SYSTEM),
        dacl: Some(dacl),
        sacl: None,
    }
    .to_bytes(u32::MAX)
}

/// Names the disk, if the machine has one.
pub fn init() -> Result<(), NtStatus> {
    if platform::disk_sectors() == 0 {
        return Ok(());
    }
    namespace::create_directory(&wide("\\Device\\Harddisk0")?)?;
    let whole = Range { first: 0, sectors: platform::disk_sectors(), number: 0 };
    let device = KObject::with_permanence(ObjectBody::DiskDevice(whole), true)
        .map_err(|_| NtStatus::NO_MEMORY)?;
    *device.security.lock() = Some(admin_only()?);
    namespace::create(None, &wide(DEVICE)?, device, false, false)?;
    for name in ["\\Device\\Harddisk0\\Partition0", "\\??\\PhysicalDrive0"] {
        let link = namespace::new_symbolic_link(&wide(DEVICE)?)?;
        namespace::create(None, &wide(name)?, link, false, false)?;
    }
    publish_partitions(platform::disk_sectors())
}

/// The partition devices named now (`publish_partitions`).
static PARTITIONS: IrqMutex<Vec<super::object::ObjectRef>> =
    IrqMutex::named("disk.partitions", Vec::new());

/// Names a device for each partition of the disk's table (a GPT's in
/// array order, an MBR's numbered partitions: `mbr::Mbr::partitions`),
/// `\Device\Harddisk0\Partition1`..., after removing the ones named
/// before: at boot, after each table written and at
/// IOCTL_DISK_UPDATE_PROPERTIES. The table and each device are logged.
fn publish_partitions(sectors: u64) -> Result<(), NtStatus> {
    let table = read_table(sectors, true)?;
    let old = core::mem::take(&mut *PARTITIONS.lock());
    for object in &old {
        namespace::unlink(object);
    }
    let mut ranges: Vec<Range> = Vec::new();
    match &table {
        Table::Gpt(gpt) => {
            ranges.try_reserve_exact(gpt.partitions.len()).map_err(|_| NtStatus::NO_MEMORY)?;
            for (i, p) in gpt.partitions.iter().enumerate() {
                let number = i as u32 + 1;
                let range = Range { first: p.first, sectors: p.last - p.first + 1, number };
                ranges.try_push(range).map_err(|_| NtStatus::NO_MEMORY)?;
            }
        }
        Table::Mbr(mbr) => {
            log_mbr(mbr);
            ranges.try_reserve_exact(mbr.partitions().count()).map_err(|_| NtStatus::NO_MEMORY)?;
            for (number, e) in mbr.partitions() {
                let range = Range { first: e.first, sectors: e.sectors.into(), number };
                ranges.try_push(range).map_err(|_| NtStatus::NO_MEMORY)?;
            }
        }
        Table::None => {}
    }
    let mut named = Vec::new();
    named.try_reserve_exact(ranges.len()).map_err(|_| NtStatus::NO_MEMORY)?;
    for range in ranges {
        named.try_push(name_partition(range)?).map_err(|_| NtStatus::NO_MEMORY)?;
    }
    *PARTITIONS.lock() = named;
    Ok(())
}

/// Says what an MBR disk's table holds: the count of partitions (and of
/// logical ones and EBRs, with an extended partition), each EBR followed
/// (its logical partitions' numbers and where it links), each chain cut
/// short (where and why: a warning, the EBRs after it not read), and an
/// extended partition of Linux's type, which is not followed.
fn log_mbr(mbr: &super::mbr::Mbr) {
    use super::mbr::{LINUX_EXTENDED, is_container};
    let containers = mbr.slots.iter().flatten().filter(|e| is_container(e.kind)).count();
    if containers == 0 {
        crate::info!(
            "disk: MBR read: signature {:08x}, {} partitions",
            mbr.signature,
            mbr.partitions().count()
        );
    } else {
        crate::info!(
            "disk: MBR read: signature {:08x}, {} partitions ({} logical in {} EBRs)",
            mbr.signature,
            mbr.partitions().count(),
            mbr.logical(),
            mbr.ebrs.len()
        );
    }
    let mut number = mbr.partitions().count() as u32 - mbr.logical() as u32;
    for ebr in &mbr.ebrs {
        let mut link = None;
        for e in ebr.slots.iter().flatten() {
            if is_container(e.kind) {
                link = Some(e.first);
                continue;
            }
            number += 1;
            crate::info!(
                "disk: EBR at LBA {}: logical partition {number} (type {:#04x}) at LBA {} for {} sectors",
                ebr.lba,
                e.kind,
                e.first,
                e.sectors
            );
        }
        match link {
            Some(next) => crate::info!("disk: EBR at LBA {}: links to LBA {next}", ebr.lba),
            None => crate::info!("disk: EBR at LBA {}: the last of its chain", ebr.lba),
        }
    }
    for (i, slot) in mbr.slots.iter().enumerate() {
        let Some(e) = slot else { continue };
        if let Some(r) = mbr.rejected_at(i) {
            crate::warn!(
                "disk: MBR entry {} is an extended partition (type {:#04x}, LBA {} for {} sectors): its chain of EBRs is cut at the EBR at LBA {} ({}); the {} EBRs before it are read, it and any after it are not",
                i + 1,
                e.kind,
                e.first,
                e.sectors,
                r.ebr,
                r.why,
                r.taken
            );
        } else if e.kind == LINUX_EXTENDED {
            crate::info!(
                "disk: MBR entry {} is of type 0x85 (Linux's extended partition), which Windows does not follow: a partition, its EBRs not read",
                i + 1
            );
        }
    }
}

/// Names partition device `range` (`\Device\Harddisk0\Partition<N>`),
/// logged.
fn name_partition(range: Range) -> Result<super::object::ObjectRef, NtStatus> {
    let device = KObject::with_permanence(ObjectBody::DiskDevice(range), true)
        .map_err(|_| NtStatus::NO_MEMORY)?;
    *device.security.lock() = Some(admin_only()?);
    let mut buf = [0u8; 40];
    let name = partition_name(&mut buf, range.number);
    namespace::create(None, &wide(name)?, device.clone(), false, false)?;
    crate::info!("disk: {name}: LBA {} for {} sectors", range.first, range.sectors);
    Ok(device)
}

/// `\Device\Harddisk0\Partition<number>`, written into `buf`.
fn partition_name(buf: &mut [u8; 40], number: u32) -> &str {
    let prefix = b"\\Device\\Harddisk0\\Partition";
    buf[..prefix.len()].copy_from_slice(prefix);
    let mut digits = [0u8; 10];
    let (mut n, mut len) = (number, 0);
    loop {
        digits[len] = b'0' + (n % 10) as u8;
        len += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    for i in 0..len {
        buf[prefix.len() + i] = digits[len - 1 - i];
    }
    core::str::from_utf8(&buf[..prefix.len() + len]).unwrap_or("")
}

pub fn status(e: DiskError) -> NtStatus {
    match e {
        // Windows' code for a transfer beyond the disk is unverified.
        DiskError::OutOfRange | DiskError::Unaligned => NtStatus::INVALID_PARAMETER,
        DiskError::Device => NtStatus::IO_DEVICE_ERROR,
        DiskError::ReadOnly => NtStatus::MEDIA_WRITE_PROTECTED,
    }
}

/// The first sector of a transfer at byte `offset` (STATUS_INVALID_PARAMETER
/// unless it is a sector boundary).
pub fn sector_of(offset: u64) -> Result<u64, NtStatus> {
    if !offset.is_multiple_of(SECTOR as u64) {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    Ok(offset / SECTOR as u64)
}

/// DISK_GEOMETRY { Cylinders, MediaType, TracksPerCylinder,
/// SectorsPerTrack, BytesPerSector } of a disk of `sectors` sectors.
fn geometry(sectors: u64) -> [u8; 24] {
    let mut g = [0u8; 24];
    g[0..8].copy_from_slice(&(sectors / (HEADS * SECTORS_PER_TRACK)).to_le_bytes());
    g[8..12].copy_from_slice(&FIXED_MEDIA.to_le_bytes());
    g[12..16].copy_from_slice(&(HEADS as u32).to_le_bytes());
    g[16..20].copy_from_slice(&(SECTORS_PER_TRACK as u32).to_le_bytes());
    g[20..24].copy_from_slice(&(SECTOR as u32).to_le_bytes());
    g
}

/// The output of disk IOCTL `code` for a disk of `sectors` sectors, if it
/// is one gala knows (STATUS_INVALID_DEVICE_REQUEST otherwise); the caller
/// fails with STATUS_BUFFER_TOO_SMALL if the output does not fit.
/// GEOMETRY_EX gives DISK_GEOMETRY and DiskSize, without the partition
/// and detection information Windows appends.
pub fn control(code: u32, sectors: u64) -> Result<Vec<u8>, NtStatus> {
    let mut out = Vec::new();
    let size = sectors * SECTOR as u64;
    match code {
        IOCTL_DISK_GET_LENGTH_INFO => out.try_extend_from_slice(&size.to_le_bytes()),
        IOCTL_DISK_GET_DRIVE_GEOMETRY => out.try_extend_from_slice(&geometry(sectors)),
        IOCTL_DISK_GET_DRIVE_GEOMETRY_EX => out
            .try_extend_from_slice(&geometry(sectors))
            .and_then(|()| out.try_extend_from_slice(&size.to_le_bytes())),
        _ => return Err(NtStatus::INVALID_DEVICE_REQUEST),
    }
    .map_err(|_| NtStatus::NO_MEMORY)?;
    Ok(out)
}

pub const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002d_1400;
/// STORAGE_PROPERTY_ID StorageAccessAlignmentProperty.
const STORAGE_ACCESS_ALIGNMENT_PROPERTY: u32 = 6;
/// What the volume reports as its physical sector (as file.rs's
/// FileFsSectorSizeInformation: a 512e disk).
pub const PHYSICAL_SECTOR: u32 = 4096;

/// STORAGE_PROPERTY_ID StorageDeviceProperty.
const STORAGE_DEVICE_PROPERTY: u32 = 0;
/// sizeof(STORAGE_DEVICE_DESCRIPTOR): its fixed part, the strings after.
const DEVICE_DESCRIPTOR: usize = 40;

/// IOCTL_STORAGE_QUERY_PROPERTY on the disk device: StorageDeviceProperty
/// is the STORAGE_DEVICE_DESCRIPTOR of a fixed disk on bus `bus`
/// (STORAGE_BUS_TYPE) whose product is `product` (Version 40, Size, a
/// direct-access device, not removable; no vendor, revision or serial
/// number: offsets of 0; the product's string after the fixed part,
/// NUL-terminated; an empty product: none); nothing for an existence
/// query (QueryType 1). The other properties are the volume's
/// (`storage_property`). The model is what installers list a disk by
/// (user/setup's `disks`).
pub fn disk_property(input: &[u8], bus: u32, product: &str) -> Result<Vec<u8>, NtStatus> {
    let field =
        |at: usize| input.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let (Some(id), Some(kind)) = (field(0), field(4)) else {
        return Err(NtStatus::INVALID_PARAMETER);
    };
    if id != STORAGE_DEVICE_PROPERTY {
        return storage_property(input);
    }
    let mut out = Vec::new();
    if kind == 1 {
        return Ok(out);
    }
    let strings = if product.is_empty() { 0 } else { product.len() + 1 };
    let size = (DEVICE_DESCRIPTOR + strings) as u32;
    let product_at = if product.is_empty() { 0 } else { DEVICE_DESCRIPTOR as u32 };
    let mut fixed = [0u8; DEVICE_DESCRIPTOR];
    fixed[0..4].copy_from_slice(&(DEVICE_DESCRIPTOR as u32).to_le_bytes());
    fixed[4..8].copy_from_slice(&size.to_le_bytes());
    // DeviceType (DIRECT_ACCESS_DEVICE), its modifier, RemovableMedia and
    // CommandQueueing are 0; then the offsets (vendor, product, revision,
    // serial number), BusType, RawPropertiesLength.
    for (i, v) in [0, product_at, 0, 0, bus, 0].into_iter().enumerate() {
        fixed[12 + 4 * i..16 + 4 * i].copy_from_slice(&v.to_le_bytes());
    }
    let no_memory = |_| NtStatus::NO_MEMORY;
    out.try_extend_from_slice(&fixed).map_err(no_memory)?;
    if !product.is_empty() {
        out.try_extend_from_slice(product.as_bytes()).map_err(no_memory)?;
        out.try_push(0).map_err(no_memory)?;
    }
    Ok(out)
}

/// IOCTL_STORAGE_QUERY_PROPERTY's answer for STORAGE_PROPERTY_QUERY
/// `input` { PropertyId, QueryType }: the access alignment descriptor
/// (Version, Size, BytesPerCacheLine, BytesOffsetForCacheAlignment,
/// BytesPerLogicalSector, BytesPerPhysicalSector,
/// BytesOffsetForSectorAlignment) of a 512e device; for an existence query
/// (QueryType 1) nothing. Other properties: STATUS_NOT_SUPPORTED.
pub fn storage_property(input: &[u8]) -> Result<Vec<u8>, NtStatus> {
    let field =
        |at: usize| input.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    let (Some(id), Some(kind)) = (field(0), field(4)) else {
        return Err(NtStatus::INVALID_PARAMETER);
    };
    if id != STORAGE_ACCESS_ALIGNMENT_PROPERTY {
        return Err(NtStatus::NOT_SUPPORTED);
    }
    let mut out = Vec::new();
    if kind == 1 {
        return Ok(out);
    }
    for v in [28u32, 28, 64, 0, SECTOR as u32, PHYSICAL_SECTOR, 0] {
        out.try_extend_from_slice(&v.to_le_bytes()).map_err(|_| NtStatus::NO_MEMORY)?;
    }
    Ok(out)
}

/// Whether IOCTL `code` needs read access (its RequiredAccess bits).
pub fn needs_read(code: u32) -> bool {
    code >> 14 & 1 != 0
}

/// Whether IOCTL `code` needs write access (its RequiredAccess bits).
pub fn needs_write(code: u32) -> bool {
    code >> 15 & 1 != 0
}

/// Whether `code` is one of the partition table's IOCTLs (`layout`).
pub fn is_layout(code: u32) -> bool {
    matches!(
        code,
        IOCTL_DISK_GET_DRIVE_LAYOUT_EX
            | IOCTL_DISK_SET_DRIVE_LAYOUT_EX
            | IOCTL_DISK_CREATE_DISK
            | IOCTL_DISK_UPDATE_PROPERTIES
            | IOCTL_DISK_GET_PARTITION_INFO_EX
    )
}

/// A disk's partition table, as GET_DRIVE_LAYOUT_EX reports it.
enum Table {
    Gpt(super::gpt::Gpt),
    Mbr(super::mbr::Mbr),
    /// PARTITION_STYLE_RAW: no table, or none gala takes (`table_of`).
    None,
}

/// The disk's partition table through the platform's disk: its GPT
/// (`nt::gpt`), else the MBR in sector 0 (`nt::mbr`) with its extended
/// partitions' chains of EBRs (`mbr::read_logical`), else none.
/// With `log`, a sector 0 that is no table is said (`table_of`).
fn read_table(sectors: u64, log: bool) -> Result<Table, NtStatus> {
    if let Some(gpt) =
        super::gpt::read(sectors, |lba, buf| platform::disk_read(lba, buf).map_err(status))?
    {
        return Ok(Table::Gpt(gpt));
    }
    let mut s = [0u8; SECTOR];
    platform::disk_read(0, &mut s).map_err(status)?;
    let mut table = table_of(super::mbr::parse(&s, sectors), log);
    if let Table::Mbr(mbr) = &mut table {
        super::mbr::read_logical(mbr, |lba, buf| platform::disk_read(lba, buf).map_err(status))?;
    }
    Ok(table)
}

/// The table sector 0 makes when the disk has no valid GPT; with `log`,
/// says why a sector 0 that is not blank is no table (a protective MBR
/// without its GPT, entries no MBR holds).
fn table_of(sector0: super::mbr::Sector0, log: bool) -> Table {
    use super::mbr::Sector0;
    match sector0 {
        Sector0::Mbr(mbr) => Table::Mbr(mbr),
        Sector0::Blank => Table::None,
        Sector0::Protective => {
            if log {
                crate::warn!(
                    "disk: sector 0 is a GPT's protective MBR but the GPT is not valid; the disk has no partitions (RAW)"
                );
            }
            Table::None
        }
        Sector0::Invalid(why) => {
            if log {
                crate::warn!(
                    "disk: sector 0 has the boot signature but no valid MBR ({why}); the disk has no partitions (RAW)"
                );
            }
            Table::None
        }
    }
}

fn write_gpt(gpt: &super::gpt::Gpt, sectors: u64) -> Result<(), NtStatus> {
    for (lba, bytes) in super::gpt::write(gpt, sectors)? {
        platform::disk_write(lba, &bytes).map_err(status)?;
    }
    platform::disk_flush().map_err(status)
}

/// The partition table's IOCTLs (`is_layout`) with their `input`: the
/// output. GET_DRIVE_LAYOUT_EX reads the table (a GPT, else an MBR, else
/// PARTITION_STYLE_RAW); CREATE_DISK writes an empty GPT;
/// SET_DRIVE_LAYOUT_EX writes the GPT it is given (MBR tables are not
/// written: STATUS_NOT_SUPPORTED, recorded); UPDATE_PROPERTIES names the
/// partition devices again from what the disk holds now (each GET reads
/// the disk). Each change is logged.
pub fn layout(code: u32, input: &[u8], range: Range) -> Result<Vec<u8>, NtStatus> {
    let sectors = platform::disk_sectors();
    match code {
        IOCTL_DISK_GET_DRIVE_LAYOUT_EX => match read_table(sectors, false)? {
            Table::Gpt(gpt) => super::gpt::layout(Some(&gpt), sectors),
            Table::Mbr(mbr) => super::mbr::layout(&mbr),
            Table::None => super::gpt::layout(None, sectors),
        },
        IOCTL_DISK_GET_PARTITION_INFO_EX => match read_table(sectors, false)? {
            Table::Gpt(gpt) => super::gpt::partition_info(Some(&gpt), sectors, range.number),
            Table::Mbr(mbr) => super::mbr::partition_info(&mbr, sectors, range.number),
            Table::None => super::gpt::partition_info(None, sectors, range.number),
        },
        IOCTL_DISK_CREATE_DISK => {
            let gpt =
                super::gpt::create(input, sectors).inspect_err(|&e| mbr_write(code, input, e))?;
            write_gpt(&gpt, sectors)?;
            crate::info!("disk: an empty GPT written ({} entries)", gpt.entries);
            publish_partitions(sectors)?;
            Ok(Vec::new())
        }
        IOCTL_DISK_SET_DRIVE_LAYOUT_EX => {
            let gpt =
                super::gpt::set(input, sectors).inspect_err(|&e| mbr_write(code, input, e))?;
            write_gpt(&gpt, sectors)?;
            crate::info!("disk: GPT written with {} partitions", gpt.partitions.len());
            for (i, p) in gpt.partitions.iter().enumerate() {
                crate::info!("disk: partition {}: LBA {}..={}", i + 1, p.first, p.last);
            }
            publish_partitions(sectors)?;
            Ok(Vec::new())
        }
        IOCTL_DISK_UPDATE_PROPERTIES => {
            publish_partitions(sectors)?;
            Ok(Vec::new())
        }
        _ => Ok(Vec::new()),
    }
}

/// A table write that failed with `e`: when its input asked for an MBR
/// (PARTITION_STYLE_MBR, which gala does not write), logged and recorded
/// in the ledger.
fn mbr_write(code: u32, input: &[u8], e: NtStatus) {
    let style = input.get(..4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
    if e == NtStatus::NOT_SUPPORTED && style == Some(super::gpt::STYLE_MBR) {
        crate::warn!("disk: IOCTL {code:#x} asked for an MBR, which gala does not write");
        super::ledger::record("NtDeviceIoControlFile", "disk MBR write", code.into());
    }
}

/// FileStandardInformation of the disk: allocation size and end of file
/// are its size.
pub fn size() -> u64 {
    platform::disk_sectors() * SECTOR as u64
}

/// FILE_DEVICE_DISK, for FileFsDeviceInformation.
pub const FILE_DEVICE_DISK: u32 = 7;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_disk_says_its_model() {
        let d = disk_property(&[0; 12], 0x11, "QEMU NVMe Ctrl").unwrap();
        let at = |i: usize| u32::from_le_bytes(d[i..i + 4].try_into().unwrap());
        assert_eq!((at(0), at(4), d.len()), (40, 55, 55));
        assert_eq!((at(12), at(16), at(20), at(24), at(28)), (0, 40, 0, 0, 0x11));
        assert_eq!(&d[40..], b"QEMU NVMe Ctrl\0");
        // No product: no string; an existence query: nothing.
        let e = disk_property(&[0; 12], 0, "").unwrap();
        assert_eq!((e.len(), &e[16..20]), (40, &[0u8; 4][..]));
        assert_eq!(disk_property(&[0, 0, 0, 0, 1, 0, 0, 0], 0, "x"), Ok(Vec::new()));
        // The alignment is the volume's answer.
        let mut q = [0u8; 12];
        q[0] = 6;
        assert_eq!(disk_property(&q, 0, "x"), storage_property(&q));
        assert_eq!(disk_property(&[0, 0], 0, "x"), Err(NtStatus::INVALID_PARAMETER));
    }

    #[test]
    fn disk_ioctl_outputs() {
        let sectors = 32768; // 16 MiB
        let len = control(IOCTL_DISK_GET_LENGTH_INFO, sectors).unwrap();
        assert_eq!(len, (16u64 << 20).to_le_bytes());
        let g = control(IOCTL_DISK_GET_DRIVE_GEOMETRY, sectors).unwrap();
        // 2 whole cylinders of 255 * 63 sectors, fixed media, 512 bytes.
        assert_eq!(&g[0..8], &2u64.to_le_bytes());
        assert_eq!(&g[8..12], &12u32.to_le_bytes());
        assert_eq!(&g[12..16], &255u32.to_le_bytes());
        assert_eq!(&g[16..20], &63u32.to_le_bytes());
        assert_eq!(&g[20..24], &512u32.to_le_bytes());
        let ex = control(IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, sectors).unwrap();
        assert_eq!(&ex[..24], &g[..]);
        assert_eq!(&ex[24..], &(16u64 << 20).to_le_bytes());
        assert_eq!(control(0x0007_0004, sectors), Err(NtStatus::INVALID_DEVICE_REQUEST));
        assert!(needs_read(IOCTL_DISK_GET_LENGTH_INFO));
        assert!(!needs_read(IOCTL_DISK_GET_DRIVE_GEOMETRY));
    }

    #[test]
    fn the_access_alignment_of_a_512e_device() {
        let q = |id: u32, kind: u32| {
            let mut b = id.to_le_bytes().to_vec();
            b.extend_from_slice(&kind.to_le_bytes());
            b.extend_from_slice(&[0; 4]);
            storage_property(&b)
        };
        let d = q(6, 0).unwrap();
        let at = |i: usize| u32::from_le_bytes(d[4 * i..4 * i + 4].try_into().unwrap());
        assert_eq!(d.len(), 28);
        assert_eq!((at(0), at(1), at(4), at(5)), (28, 28, 512, 4096));
        assert_eq!(q(6, 1), Ok(vec![]));
        assert_eq!(q(0, 0), Err(NtStatus::NOT_SUPPORTED));
        assert_eq!(storage_property(&[6, 0]), Err(NtStatus::INVALID_PARAMETER));
    }

    #[test]
    fn transfers_start_on_sectors() {
        assert_eq!(sector_of(1024), Ok(2));
        assert_eq!(sector_of(7), Err(NtStatus::INVALID_PARAMETER));
    }
}
