//! A machine with several disks, as Windows names and serves each one
//! (documented contracts: the `\\.\PhysicalDrive<n>` names, winioctl.h's
//! STORAGE_DEVICE_NUMBER, DISK_GEOMETRY(_EX), CREATE_DISK and
//! DRIVE_LAYOUT_INFORMATION_EX; `\Device\Harddisk<n>\Partition<m>` with
//! Partition0 the whole disk). Runs as SYSTEM. xtask attaches four
//! scratch disks, each marked by the sector at 12 MiB ("gala
//! multi_disk_test disk A" to "D"): A (16 MiB) and B (24 MiB) on
//! virtio-blk, C (32 MiB) on NVMe, D (40 MiB) on AHCI (ROADMAP IN, more
//! than one disk).
//!
//! The disks are found by their marks, never by their numbers, so the
//! program means the same on Windows (scratch VHDs marked the same way)
//! as on gala; it prints which `PhysicalDrive<n>` each mark is on, which
//! the scenario expects in gala's order.
//!
//! - `\\.\PhysicalDrive0` to 15: each name opens or fails with
//!   ERROR_FILE_NOT_FOUND; each mark is on exactly one disk.
//! - Each marked disk: IOCTL_STORAGE_GET_DEVICE_NUMBER is { FILE_DEVICE_DISK,
//!   its n, partition 0 }; IOCTL_DISK_GET_LENGTH_INFO is its size;
//!   IOCTL_DISK_GET_DRIVE_GEOMETRY is fixed media of 512-byte sectors,
//!   whole cylinders within the disk; _EX is that geometry and the size;
//!   IOCTL_STORAGE_QUERY_PROPERTY answers StorageDeviceProperty; the
//!   layout is PARTITION_STYLE_RAW (no table); `\\?\GLOBALROOT\Device\
//!   Harddisk<n>\Partition0` is the whole disk (its length, the mark).
//! - B and C get a GPT each (IOCTL_DISK_CREATE_DISK, each its own disk
//!   GUID) and one partition (SET_DRIVE_LAYOUT_EX: B's at 1 MiB, 4 MiB
//!   long; C's at 2 MiB, 6 MiB long), then IOCTL_DISK_UPDATE_PROPERTIES.
//!   Each disk's layout is then its own: A and D still RAW, B and C GPT
//!   with their GUID and partition.
//! - `\\?\GLOBALROOT\Device\Harddisk<n>\Partition1` of B and of C: the
//!   device number (n, partition 1), the length, the partition's entry;
//!   a sector written through it lands at the partition's offset on that
//!   disk and on no other (xtask checks the four images too).
//!
//! Before writing anything, every mark must be found on a disk with no
//! partition table: otherwise the program writes nothing and exits with
//! 0xd15c (`multi_disk_test: refused`).
//!
//! Prints `multi_disk_test: ok` or exits with the number of the failing
//! check.

#![no_std]
#![no_main]

use core::ffi::c_void;

type Bool = i32;
type Handle = *mut c_void;

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        security: *const c_void,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
    fn CloseHandle(h: Handle) -> Bool;
    fn DeviceIoControl(
        h: Handle,
        code: u32,
        input: *const c_void,
        input_size: u32,
        output: *mut c_void,
        output_size: u32,
        returned: *mut u32,
        overlapped: *mut c_void,
    ) -> Bool;
    fn ReadFile(h: Handle, buf: *mut u8, len: u32, read: *mut u32, ov: *mut c_void) -> Bool;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> Bool;
    fn SetFilePointerEx(h: Handle, distance: i64, new: *mut i64, method: u32) -> Bool;
    fn GetLastError() -> u32;
    fn GetStdHandle(which: u32) -> Handle;
    fn ExitProcess(code: u32) -> !;
}

// The compiler's memcpy/memset/memcmp, from ntdll.
#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
}

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const FILE_SHARE_READ: u32 = 1;
const FILE_SHARE_WRITE: u32 = 2;
const OPEN_EXISTING: u32 = 3;
const FILE_BEGIN: u32 = 0;
const INVALID: Handle = -1isize as Handle;

const IOCTL_DISK_GET_DRIVE_GEOMETRY: u32 = 0x0007_0000;
const IOCTL_DISK_GET_DRIVE_GEOMETRY_EX: u32 = 0x0007_00a0;
const IOCTL_DISK_GET_LENGTH_INFO: u32 = 0x0007_405c;
const IOCTL_DISK_GET_DRIVE_LAYOUT_EX: u32 = 0x0007_0050;
const IOCTL_DISK_SET_DRIVE_LAYOUT_EX: u32 = 0x0007_c054;
const IOCTL_DISK_CREATE_DISK: u32 = 0x0007_c058;
const IOCTL_DISK_UPDATE_PROPERTIES: u32 = 0x0007_0140;
const IOCTL_DISK_GET_PARTITION_INFO_EX: u32 = 0x0007_0048;
/// CTL_CODE(IOCTL_STORAGE_BASE, 0x0420, METHOD_BUFFERED, FILE_ANY_ACCESS).
const IOCTL_STORAGE_GET_DEVICE_NUMBER: u32 = 0x002d_1080;
const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002d_1400;

const FILE_DEVICE_DISK: u64 = 7;
/// MEDIA_TYPE FixedMedia.
const FIXED_MEDIA: u64 = 12;
const PARTITION_STYLE_GPT: u32 = 1;
const PARTITION_STYLE_RAW: u32 = 2;
const ERROR_FILE_NOT_FOUND: u64 = 2;

const SECTOR: u64 = 512;
const MIB: u64 = 1 << 20;
/// Where each disk's mark is (past both GPTs' partitions).
const MARK_AT: u64 = 12 * MIB;
const MARK: &[u8] = b"gala multi_disk_test disk ";
/// The disks by their mark's letter: their sizes.
const SIZES: [u64; 4] = [16 * MIB, 24 * MIB, 32 * MIB, 40 * MIB];
const LETTERS: &[u8; 4] = b"ABCD";
/// The names looked at (`\\.\PhysicalDrive0` on).
const MAX_DISKS: u32 = 16;
/// DRIVE_LAYOUT_INFORMATION_EX's header (the GPT part padded to 40).
const LAYOUT_HEADER: usize = 48;
/// PARTITION_INFORMATION_EX.
const PARTITION: usize = 144;

/// {EBD0A0A2-B9E5-4433-87C0-68B6B72699C7}: basic data.
const DATA_TYPE: [u8; 16] =
    guid(0xebd0_a0a2, 0xb9e5, 0x4433, [0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99, 0xc7]);
/// B's and C's disk GUIDs and their partitions'.
const DISK_IDS: [[u8; 16]; 2] = [
    guid(0x6a1a_d15c, 0x00b0, 0x4000, [0x80, 0, 0, 0, 0, 0, 0, 0xb0]),
    guid(0x6a1a_d15c, 0x00c0, 0x4000, [0x80, 0, 0, 0, 0, 0, 0, 0xc0]),
];
const PART_IDS: [[u8; 16]; 2] = [
    guid(0x6a1a_d15c, 0x00b1, 0x4000, [0x80, 0, 0, 0, 0, 0, 0, 0xb1]),
    guid(0x6a1a_d15c, 0x00c1, 0x4000, [0x80, 0, 0, 0, 0, 0, 0, 0xc1]),
];
/// B's and C's partition: (offset, length).
const PARTS: [(u64, u64); 2] = [(MIB, 4 * MIB), (2 * MIB, 6 * MIB)];
/// What is written at the start of B's and C's partition (xtask checks).
const TEXTS: [&[u8]; 2] = [
    b"written by multi_disk_test to disk B's partition 1",
    b"written by multi_disk_test to disk C's partition 1",
];

/// A GUID's bytes as Windows' GUID structure holds them (and the GPT
/// stores them): Data1, Data2, Data3 little-endian, then Data4.
const fn guid(d1: u32, d2: u16, d3: u16, d4: [u8; 8]) -> [u8; 16] {
    let a = d1.to_le_bytes();
    let b = d2.to_le_bytes();
    let c = d3.to_le_bytes();
    [
        a[0], a[1], a[2], a[3], b[0], b[1], c[0], c[1], d4[0], d4[1], d4[2], d4[3], d4[4], d4[5],
        d4[6], d4[7],
    ]
}

fn out(text: &[u8]) {
    let mut written = 0;
    // SAFETY: valid buffer and output pointer.
    unsafe {
        WriteFile(
            GetStdHandle(-11i32 as u32),
            text.as_ptr(),
            text.len() as u32,
            &mut written,
            core::ptr::null_mut(),
        )
    };
}

fn hex(v: u32) -> [u8; 8] {
    let mut s = [0u8; 8];
    for (i, c) in s.iter_mut().enumerate() {
        let d = (v >> (28 - 4 * i)) & 0xf;
        *c = if d < 10 { b'0' + d as u8 } else { b'a' + d as u8 - 10 };
    }
    s
}

/// `n` in decimal.
fn decimal(buf: &mut [u8; 10], n: u32) -> &[u8] {
    let mut digits = [0u8; 10];
    let (mut v, mut len) = (n, 0);
    loop {
        digits[len] = b'0' + (v % 10) as u8;
        len += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    for i in 0..len {
        buf[i] = digits[len - 1 - i];
    }
    &buf[..len]
}

struct Checks(u32);

impl Checks {
    #[track_caller]
    fn ok(&mut self, cond: bool, got: u64) -> Result<(), u32> {
        self.0 += 1;
        if cond {
            return Ok(());
        }
        out(b"multi_disk_test: check ");
        out(&hex(self.0));
        out(b" got ");
        out(&hex(got as u32));
        out(b" (line ");
        let mut b = [0u8; 10];
        out(decimal(&mut b, core::panic::Location::caller().line()));
        out(b")\r\n");
        Err(self.0)
    }

    #[track_caller]
    fn eq(&mut self, got: u64, want: u64) -> Result<(), u32> {
        self.ok(got == want, got)
    }

    #[track_caller]
    fn same(&mut self, got: &[u8], want: &[u8]) -> Result<(), u32> {
        self.ok(got == want, got.first().copied().unwrap_or(0).into())
    }
}

fn last_error() -> u64 {
    // SAFETY: no arguments.
    unsafe { GetLastError() }.into()
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from(u32_at(b, at)) | u64::from(u32_at(b, at + 4)) << 32
}

fn put32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}

fn put64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

/// DeviceIoControl with `input`, into `output`: Ok(bytes returned) or
/// Err(the last error).
fn control(h: Handle, code: u32, input: &[u8], output: &mut [u8]) -> Result<u32, u64> {
    let mut n = 0;
    // SAFETY: valid buffers of the given lengths.
    let ok = unsafe {
        DeviceIoControl(
            h,
            code,
            if input.is_empty() { core::ptr::null() } else { input.as_ptr().cast() },
            input.len() as u32,
            if output.is_empty() { core::ptr::null_mut() } else { output.as_mut_ptr().cast() },
            output.len() as u32,
            &mut n,
            core::ptr::null_mut(),
        )
    };
    if ok != 0 { Ok(n) } else { Err(last_error()) }
}

fn read_at(h: Handle, offset: u64, buf: &mut [u8; 512]) -> bool {
    let mut n = 0;
    // SAFETY: valid buffers.
    unsafe {
        SetFilePointerEx(h, offset as i64, core::ptr::null_mut(), FILE_BEGIN) != 0
            && ReadFile(h, buf.as_mut_ptr(), 512, &mut n, core::ptr::null_mut()) != 0
            && n == 512
    }
}

fn write_at(h: Handle, offset: u64, buf: &[u8; 512]) -> bool {
    let mut n = 0;
    // SAFETY: valid buffers.
    unsafe {
        SetFilePointerEx(h, offset as i64, core::ptr::null_mut(), FILE_BEGIN) != 0
            && WriteFile(h, buf.as_ptr(), 512, &mut n, core::ptr::null_mut()) != 0
            && n == 512
    }
}

/// CreateFileW of `name` (ASCII) for reading and writing, shared.
fn open(name: &[u8]) -> Handle {
    let mut w = [0u16; 80];
    for (d, b) in w.iter_mut().take(79).zip(name) {
        *d = u16::from(*b);
    }
    // SAFETY: a NUL-terminated name.
    unsafe {
        CreateFileW(
            w.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            core::ptr::null(),
            OPEN_EXISTING,
            0,
            core::ptr::null_mut(),
        )
    }
}

/// `prefix`, `n` in decimal and `suffix`, into `buf`: the name's bytes.
fn name<'a>(buf: &'a mut [u8; 80], prefix: &[u8], n: u32, suffix: &[u8]) -> &'a [u8] {
    let mut d = [0u8; 10];
    let digits = decimal(&mut d, n);
    let mut len = 0;
    for &b in prefix.iter().chain(digits).chain(suffix) {
        if len < buf.len() {
            buf[len] = b;
            len += 1;
        }
    }
    &buf[..len]
}

fn close(h: Handle) {
    // SAFETY: an open handle.
    unsafe { CloseHandle(h) };
}

/// The letter of the mark in `sector`, if it is one of LETTERS.
fn mark_of(sector: &[u8; 512]) -> Option<usize> {
    if &sector[..MARK.len()] != MARK {
        return None;
    }
    LETTERS.iter().position(|&l| l == sector[MARK.len()])
}

/// The checks of one marked disk (`n`, of `size` bytes) before anything
/// is written.
fn check_disk(c: &mut Checks, disk: Handle, n: u32, size: u64, letter: usize) -> Result<(), u32> {
    // STORAGE_DEVICE_NUMBER { DeviceType, DeviceNumber, PartitionNumber }.
    let mut number = [0u8; 12];
    c.eq(control(disk, IOCTL_STORAGE_GET_DEVICE_NUMBER, &[], &mut number).unwrap_or(0).into(), 12)?;
    c.eq(u32_at(&number, 0).into(), FILE_DEVICE_DISK)?;
    c.eq(u32_at(&number, 4).into(), n.into())?;
    c.eq(u32_at(&number, 8).into(), 0)?;
    let mut len = [0u8; 8];
    c.ok(control(disk, IOCTL_DISK_GET_LENGTH_INFO, &[], &mut len).is_ok(), last_error())?;
    c.eq(u64_at(&len, 0), size)?;
    // DISK_GEOMETRY { Cylinders, MediaType, TracksPerCylinder,
    // SectorsPerTrack, BytesPerSector }.
    let mut g = [0u8; 24];
    c.eq(control(disk, IOCTL_DISK_GET_DRIVE_GEOMETRY, &[], &mut g).unwrap_or(0).into(), 24)?;
    c.eq(u32_at(&g, 8).into(), FIXED_MEDIA)?;
    c.eq(u32_at(&g, 20).into(), SECTOR)?;
    let cylinder = u64::from(u32_at(&g, 12)) * u64::from(u32_at(&g, 16)) * SECTOR;
    c.ok(cylinder != 0 && u64_at(&g, 0) * cylinder <= size, u64_at(&g, 0))?;
    // DISK_GEOMETRY_EX { Geometry, DiskSize, Data[] }: at least the two.
    let mut ex = [0u8; 256];
    let got = control(disk, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, &[], &mut ex);
    c.ok(got.is_ok_and(|n| n >= 32), got.unwrap_or(0).into())?;
    c.same(&ex[..24], &g)?;
    c.eq(u64_at(&ex, 24), size)?;
    // STORAGE_PROPERTY_QUERY { StorageDeviceProperty, PropertyStandardQuery }:
    // a STORAGE_DEVICE_DESCRIPTOR (Version, Size: at least its 40 bytes).
    let mut d = [0u8; 512];
    let got = control(disk, IOCTL_STORAGE_QUERY_PROPERTY, &[0; 12], &mut d);
    c.ok(got.is_ok_and(|n| n >= 40), got.unwrap_or(0).into())?;
    c.ok(u32_at(&d, 4) >= 40, u32_at(&d, 4).into())?;
    // The whole disk as partition 0.
    let mut path = [0u8; 80];
    let part0 = open(name(&mut path, b"\\\\?\\GLOBALROOT\\Device\\Harddisk", n, b"\\Partition0"));
    c.ok(part0 != INVALID, last_error())?;
    c.ok(control(part0, IOCTL_DISK_GET_LENGTH_INFO, &[], &mut len).is_ok(), last_error())?;
    c.eq(u64_at(&len, 0), size)?;
    let mut sector = [0u8; 512];
    c.ok(read_at(part0, MARK_AT, &mut sector), last_error())?;
    c.eq(mark_of(&sector).map_or(99, |l| l as u64), letter as u64)?;
    close(part0);
    Ok(())
}

/// The layout of `disk`: (style, partition count, the bytes).
fn layout(disk: Handle) -> Result<[u8; LAYOUT_HEADER + 4 * PARTITION], u64> {
    let mut l = [0u8; LAYOUT_HEADER + 4 * PARTITION];
    control(disk, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, &[], &mut l).map(|_| l)
}

/// Gives `disk` a GPT with `id` and one basic data partition (`part`,
/// `part_id`), then has the system read it again.
fn partition(
    c: &mut Checks,
    disk: Handle,
    id: &[u8; 16],
    part: (u64, u64),
    part_id: &[u8; 16],
) -> Result<(), u32> {
    // CREATE_DISK { PartitionStyle, { DiskId, MaxPartitionCount } }.
    let mut create = [0u8; 24];
    put32(&mut create, 0, PARTITION_STYLE_GPT);
    create[4..20].copy_from_slice(id);
    put32(&mut create, 20, 128);
    c.ok(control(disk, IOCTL_DISK_CREATE_DISK, &create, &mut []).is_ok(), last_error())?;
    let l = layout(disk);
    c.ok(l.is_ok(), l.err().unwrap_or(0))?;
    let l = l.unwrap_or([0; LAYOUT_HEADER + 4 * PARTITION]);
    let mut set = [0u8; LAYOUT_HEADER + PARTITION];
    set[..LAYOUT_HEADER].copy_from_slice(&l[..LAYOUT_HEADER]);
    put32(&mut set, 4, 1);
    let at = LAYOUT_HEADER;
    put32(&mut set, at, PARTITION_STYLE_GPT);
    put64(&mut set, at + 8, part.0);
    put64(&mut set, at + 16, part.1);
    set[at + 28] = 1; // RewritePartition
    set[at + 32..at + 48].copy_from_slice(&DATA_TYPE);
    set[at + 48..at + 64].copy_from_slice(part_id);
    c.ok(control(disk, IOCTL_DISK_SET_DRIVE_LAYOUT_EX, &set, &mut []).is_ok(), last_error())?;
    c.ok(control(disk, IOCTL_DISK_UPDATE_PROPERTIES, &[], &mut []).is_ok(), last_error())
}

/// `disk`'s layout is a GPT with `id` and the one partition given.
fn check_gpt(
    c: &mut Checks,
    disk: Handle,
    id: &[u8; 16],
    part: (u64, u64),
    part_id: &[u8; 16],
) -> Result<(), u32> {
    let l = layout(disk);
    c.ok(l.is_ok(), l.err().unwrap_or(0))?;
    let l = l.unwrap_or([0; LAYOUT_HEADER + 4 * PARTITION]);
    c.eq(u32_at(&l, 0).into(), PARTITION_STYLE_GPT.into())?;
    c.eq(u32_at(&l, 4).into(), 1)?;
    c.same(&l[8..24], id)?;
    let at = LAYOUT_HEADER;
    c.eq(u64_at(&l, at + 8), part.0)?;
    c.eq(u64_at(&l, at + 16), part.1)?;
    c.eq(u32_at(&l, at + 24).into(), 1)?;
    c.same(&l[at + 32..at + 48], &DATA_TYPE)?;
    c.same(&l[at + 48..at + 64], part_id)
}

fn check_raw(c: &mut Checks, disk: Handle) -> Result<(), u32> {
    let l = layout(disk);
    c.ok(l.is_ok(), l.err().unwrap_or(0))?;
    let l = l.unwrap_or([0; LAYOUT_HEADER + 4 * PARTITION]);
    c.eq(u32_at(&l, 0).into(), PARTITION_STYLE_RAW.into())?;
    c.eq(u32_at(&l, 4).into(), 0)
}

const REFUSED: u32 = 0xd15c;

fn run(c: &mut Checks) -> Result<(), u32> {
    // Every name, and the disk of each mark.
    let mut found: [Option<(u32, Handle)>; 4] = [None; 4];
    for n in 0..MAX_DISKS {
        let mut path = [0u8; 80];
        let disk = open(name(&mut path, b"\\\\.\\PhysicalDrive", n, b""));
        if disk == INVALID {
            c.eq(last_error(), ERROR_FILE_NOT_FOUND)?;
            continue;
        }
        let mut sector = [0u8; 512];
        let letter = if read_at(disk, MARK_AT, &mut sector) { mark_of(&sector) } else { None };
        let Some(letter) = letter else {
            close(disk);
            continue;
        };
        // Each mark on one disk.
        c.ok(found[letter].is_none(), n.into())?;
        found[letter] = Some((n, disk));
    }
    let mut disks = [(0u32, INVALID); 4];
    for (i, f) in found.iter().enumerate() {
        let Some(f) = f else {
            out(b"multi_disk_test: refused (disk ");
            out(&LETTERS[i..i + 1]);
            out(b"'s mark is on no disk)\r\n");
            return Err(REFUSED);
        };
        disks[i] = *f;
        // Scratch disks only: none has a table.
        if layout(f.1).is_ok_and(|l| u32_at(&l, 0) != PARTITION_STYLE_RAW) {
            out(b"multi_disk_test: refused (disk ");
            out(&LETTERS[i..i + 1]);
            out(b" has a partition table)\r\n");
            return Err(REFUSED);
        }
    }
    for (i, &(n, disk)) in disks.iter().enumerate() {
        out(b"multi_disk_test: disk ");
        out(&LETTERS[i..i + 1]);
        out(b" is PhysicalDrive");
        let mut b = [0u8; 10];
        out(decimal(&mut b, n));
        out(b"\r\n");
        check_disk(c, disk, n, SIZES[i], i)?;
        check_raw(c, disk)?;
    }

    // B and C partitioned, each through its own handle.
    for k in 0..2 {
        partition(c, disks[1 + k].1, &DISK_IDS[k], PARTS[k], &PART_IDS[k])?;
    }
    check_raw(c, disks[0].1)?;
    check_gpt(c, disks[1].1, &DISK_IDS[0], PARTS[0], &PART_IDS[0])?;
    check_gpt(c, disks[2].1, &DISK_IDS[1], PARTS[1], &PART_IDS[1])?;
    check_raw(c, disks[3].1)?;

    // Each partition's device is on its own disk.
    for k in 0..2 {
        let (n, disk) = disks[1 + k];
        let other = disks[2 - k].1;
        let mut path = [0u8; 80];
        let part =
            open(name(&mut path, b"\\\\?\\GLOBALROOT\\Device\\Harddisk", n, b"\\Partition1"));
        c.ok(part != INVALID, last_error())?;
        let mut number = [0u8; 12];
        c.ok(
            control(part, IOCTL_STORAGE_GET_DEVICE_NUMBER, &[], &mut number).is_ok(),
            last_error(),
        )?;
        c.eq(u32_at(&number, 0).into(), FILE_DEVICE_DISK)?;
        c.eq(u32_at(&number, 4).into(), n.into())?;
        c.eq(u32_at(&number, 8).into(), 1)?;
        let mut len = [0u8; 8];
        c.ok(control(part, IOCTL_DISK_GET_LENGTH_INFO, &[], &mut len).is_ok(), last_error())?;
        c.eq(u64_at(&len, 0), PARTS[k].1)?;
        let mut info = [0u8; PARTITION];
        let got = control(part, IOCTL_DISK_GET_PARTITION_INFO_EX, &[], &mut info);
        c.ok(got.is_ok(), got.err().unwrap_or(0))?;
        c.eq(u64_at(&info, 8), PARTS[k].0)?;
        c.eq(u64_at(&info, 16), PARTS[k].1)?;
        c.eq(u32_at(&info, 24).into(), 1)?;
        c.same(&info[48..64], &PART_IDS[k])?;
        let mut text = [0u8; 512];
        text[..TEXTS[k].len()].copy_from_slice(TEXTS[k]);
        c.ok(write_at(part, 0, &text), last_error())?;
        close(part);
        let mut sector = [0u8; 512];
        c.ok(read_at(disk, PARTS[k].0, &mut sector), last_error())?;
        c.same(&sector, &text)?;
        // Not on the other partitioned disk, at the same offset.
        c.ok(read_at(other, PARTS[k].0, &mut sector), last_error())?;
        c.ok(sector[..TEXTS[k].len()] != *TEXTS[k], 0)?;
    }
    for (_, disk) in disks {
        close(disk);
    }
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let mut c = Checks(0);
    let code = match run(&mut c) {
        Ok(()) => {
            out(b"multi_disk_test: ok\r\n");
            0
        }
        Err(id) => id,
    };
    // SAFETY: ends the process.
    unsafe { ExitProcess(code) }
}

// What core's code refers to (an unwind table's handler, the float
// marker); nothing here unwinds or formats floats.
#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

#[unsafe(no_mangle)]
pub extern "C" fn __CxxFrameHandler3() -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdeac) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdead) }
}
