//! An MBR partition table read through Windows' disk IOCTLs (ROADMAP IN
//! step 1). Runs as SYSTEM (an administrator on Windows). xtask attaches
//! an empty 64 MiB disk and checks afterwards that it holds what this
//! program wrote and nothing else.
//!
//! Sources: the MBR's on-disk layout as widely documented (the boot
//! signature 0x55AA at 510, the 32-bit disk signature at 440, four
//! 16-byte entries from 446: boot indicator, CHS start, type, CHS end,
//! first LBA, sector count); winioctl.h's DRIVE_LAYOUT_INFORMATION_EX,
//! DRIVE_LAYOUT_INFORMATION_MBR { Signature, CheckSum },
//! PARTITION_INFORMATION_EX and PARTITION_INFORMATION_MBR {
//! PartitionType, BootIndicator, RecognizedPartition, HiddenSectors,
//! PartitionId }, and Microsoft's documentation of
//! DRIVE_LAYOUT_INFORMATION_EX ("on hard disks with the MBR layout,
//! [PartitionCount] will always be a multiple of 4. Any partitions that
//! are actually unused will have a partition type of
//! PARTITION_ENTRY_UNUSED (0)") and of IOCTL_DISK_UPDATE_PROPERTIES (the
//! cached partition table is invalidated and read again).
//!
//! - The scratch disk is PARTITION_STYLE_RAW. The program writes its
//!   marker into the sector at 17 MiB, then sector 0: a disk signature,
//!   an empty table and the boot signature. After
//!   IOCTL_DISK_UPDATE_PROPERTIES the layout is PARTITION_STYLE_MBR with
//!   that Signature, four entries (624 bytes returned: the 48-byte header
//!   and 144 bytes each), every one unused (type 0, offset, length and
//!   number 0, not recognized).
//! - Sector 0 again with two partitions in the first two slots: an
//!   active NTFS/IFS one (0x07) at 1 MiB for 16 MiB and a FAT32 (LBA,
//!   0x0C) one at 17 MiB for 32 MiB. After UPDATE_PROPERTIES the layout
//!   has the same four entries: the two partitions numbered 1 and 2 with
//!   their offsets, lengths, types, boot indicators (TRUE, FALSE),
//!   RecognizedPartition TRUE (both types are in winioctl.h's
//!   IsRecognizedPartition in every version) and HiddenSectors their first
//!   LBA; slots 3 and 4 unused.
//! - `\\?\GLOBALROOT\Device\Harddisk<N>\Partition1` and `...Partition2`
//!   open (for reading): IOCTL_DISK_GET_PARTITION_INFO_EX is the layout's
//!   entry; IOCTL_DISK_GET_LENGTH_INFO partition 2's length; partition
//!   2's first sector is the marker written at the disk's 17 MiB.
//!
//! Not checked (unknown on Windows until it is run there, GitHub issue
//! #206): DRIVE_LAYOUT_INFORMATION_MBR.CheckSum and
//! PARTITION_INFORMATION_MBR.PartitionId, which Windows may fill in.
//!
//! The disk's number is the first argument (default 0: on gala the
//! scenario's disk; on Windows the scratch VHD's number from Disk
//! Management). Before anything is written the disk must be the scratch
//! disk (64 MiB, no partition table): otherwise nothing is written and the
//! program exits with 0xd15c (`mbr_partition_test: refused`).
//!
//! Prints `mbr_partition_test: ok` or exits with the number of the failing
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
    fn FlushFileBuffers(h: Handle) -> Bool;
    fn GetLastError() -> u32;
    fn GetStdHandle(which: u32) -> Handle;
    fn GetCommandLineW() -> *const u16;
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

const IOCTL_DISK_GET_LENGTH_INFO: u32 = 0x0007_405c;
const IOCTL_DISK_GET_DRIVE_LAYOUT_EX: u32 = 0x0007_0050;
const IOCTL_DISK_UPDATE_PROPERTIES: u32 = 0x0007_0140;
const IOCTL_DISK_GET_PARTITION_INFO_EX: u32 = 0x0007_0048;

const PARTITION_STYLE_MBR: u32 = 0;
const PARTITION_STYLE_RAW: u32 = 2;
/// winioctl.h's PARTITION_IFS and PARTITION_FAT32_XINT13.
const PARTITION_IFS: u8 = 0x07;
const PARTITION_FAT32_XINT13: u8 = 0x0c;

const DISK_SIZE: u64 = 64 << 20;
const SECTOR: u64 = 512;
const MIB: u64 = 1 << 20;
/// DRIVE_LAYOUT_INFORMATION_EX's header: PartitionStyle, PartitionCount,
/// then the union (DRIVE_LAYOUT_INFORMATION_MBR { Signature, CheckSum }
/// or the 40-byte GPT part).
const LAYOUT_HEADER: usize = 48;
/// PARTITION_INFORMATION_EX: PartitionStyle, StartingOffset (8),
/// PartitionLength (16), PartitionNumber (24), RewritePartition (28),
/// IsServicePartition (29), then the union at 32:
/// PARTITION_INFORMATION_MBR { PartitionType (32), BootIndicator (33),
/// RecognizedPartition (34), HiddenSectors (36), PartitionId (40) }.
const PARTITION: usize = 144;
/// The disk signature this program writes (xtask checks it).
const SIGNATURE: u32 = 0x6a1a_d15c;
/// What the program writes at the disk's 17 MiB, partition 2's first
/// sector (xtask checks it).
const MARKER: &[u8] = b"written by mbr_partition_test at 17 MiB";
/// The partitions: (first LBA, sectors, type, active).
const PARTS: [(u32, u32, u8, bool); 2] =
    [(2048, 32768, PARTITION_IFS, true), (34816, 65536, PARTITION_FAT32_XINT13, false)];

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

struct Checks(u32);

impl Checks {
    #[track_caller]
    fn ok(&mut self, cond: bool, got: u64) -> Result<(), u32> {
        self.0 += 1;
        if cond {
            return Ok(());
        }
        out(b"mbr_partition_test: check ");
        out(&hex(self.0));
        out(b" got ");
        out(&hex(got as u32));
        check_line(core::panic::Location::caller().line());
        out(b"\r\n");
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

/// DeviceIoControl with no input, into `output`: Ok(bytes returned) or
/// Err(the last error).
fn control(disk: Handle, code: u32, output: &mut [u8]) -> Result<u32, u64> {
    let mut n = 0;
    // SAFETY: a valid buffer of the given length.
    let ok = unsafe {
        DeviceIoControl(
            disk,
            code,
            core::ptr::null(),
            0,
            if output.is_empty() { core::ptr::null_mut() } else { output.as_mut_ptr().cast() },
            output.len() as u32,
            &mut n,
            core::ptr::null_mut(),
        )
    };
    if ok != 0 { Ok(n) } else { Err(last_error()) }
}

fn seek(h: Handle, offset: u64) -> bool {
    // SAFETY: a handle and no output.
    unsafe { SetFilePointerEx(h, offset as i64, core::ptr::null_mut(), FILE_BEGIN) != 0 }
}

fn read_sector(h: Handle, offset: u64, buf: &mut [u8; 512]) -> bool {
    let mut n = 0;
    // SAFETY: a valid buffer.
    seek(h, offset)
        && unsafe { ReadFile(h, buf.as_mut_ptr(), 512, &mut n, core::ptr::null_mut()) != 0 }
        && n == 512
}

fn write_sector(h: Handle, offset: u64, buf: &[u8; 512]) -> bool {
    let mut n = 0;
    // SAFETY: a valid buffer.
    seek(h, offset)
        && unsafe { WriteFile(h, buf.as_ptr(), 512, &mut n, core::ptr::null_mut()) != 0 }
        && n == 512
}

/// CreateFileW of `name` (ASCII) with `access`, shared.
fn open(name: &[u8], access: u32) -> Handle {
    let mut w = [0u16; 64];
    for (d, b) in w.iter_mut().zip(name) {
        *d = u16::from(*b);
    }
    // SAFETY: a NUL-terminated name.
    unsafe {
        CreateFileW(
            w.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            core::ptr::null(),
            OPEN_EXISTING,
            0,
            core::ptr::null_mut(),
        )
    }
}

/// `prefix` followed by `n` in decimal and `suffix`, into `buf`: its length.
fn name(buf: &mut [u8; 64], prefix: &[u8], n: u32, suffix: &[u8]) -> usize {
    let mut len = 0;
    let mut put = |b: u8| {
        if let Some(to) = buf.get_mut(len) {
            *to = b;
            len += 1;
        }
    };
    prefix.iter().for_each(|&b| put(b));
    let mut digits = [0u8; 10];
    let (mut v, mut d) = (n, 0);
    while d < digits.len() {
        digits[d] = b'0' + (v % 10) as u8;
        d += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    digits.iter().take(d).rev().for_each(|&b| put(b));
    suffix.iter().for_each(|&b| put(b));
    len
}

/// The disk's number: the first argument, 0 without one.
fn disk_number() -> u32 {
    // SAFETY: the process's command line, NUL-terminated.
    let line = unsafe { GetCommandLineW() };
    let at = |i: usize| -> u16 {
        // SAFETY: read up to and including the NUL.
        unsafe { *line.add(i) }
    };
    let mut i = 0;
    // The program's name, quoted or not.
    if at(0) == u16::from(b'"') {
        i = 1;
        while at(i) != 0 && at(i) != u16::from(b'"') {
            i += 1;
        }
        if at(i) != 0 {
            i += 1;
        }
    } else {
        while at(i) != 0 && at(i) != u16::from(b' ') && at(i) != u16::from(b'\t') {
            i += 1;
        }
    }
    while at(i) == u16::from(b' ') || at(i) == u16::from(b'\t') {
        i += 1;
    }
    let mut n = 0u32;
    while (u16::from(b'0')..=u16::from(b'9')).contains(&at(i)) {
        n = n.saturating_mul(10).saturating_add(u32::from(at(i) - u16::from(b'0')));
        i += 1;
    }
    n
}

/// Sector 0: the disk signature, `parts` in the first slots, the boot
/// signature. CHS fields say "beyond CHS" (0xFE, 0xFF, 0xFF), as tools do
/// for LBA-addressed partitions.
fn mbr(parts: &[(u32, u32, u8, bool)]) -> [u8; 512] {
    let mut s = [0u8; 512];
    s[440..444].copy_from_slice(&SIGNATURE.to_le_bytes());
    for (i, &(first, sectors, kind, active)) in parts.iter().enumerate() {
        let e = &mut s[446 + 16 * i..446 + 16 * (i + 1)];
        e[0] = if active { 0x80 } else { 0 };
        e[1..4].copy_from_slice(&[0xfe, 0xff, 0xff]);
        e[4] = kind;
        e[5..8].copy_from_slice(&[0xfe, 0xff, 0xff]);
        e[8..12].copy_from_slice(&first.to_le_bytes());
        e[12..16].copy_from_slice(&sectors.to_le_bytes());
    }
    s[510] = 0x55;
    s[511] = 0xaa;
    s
}

/// A PARTITION_INFORMATION_EX of an MBR disk at `b[at..]`: `part` (Some:
/// (first LBA, sectors, type, active)) numbered `number`, or an unused
/// entry.
fn check_entry(
    c: &mut Checks,
    b: &[u8],
    at: usize,
    part: Option<(u32, u32, u8, bool)>,
    number: u32,
) -> Result<(), u32> {
    let (first, sectors, kind, active) = part.unwrap_or((0, 0, 0, false));
    let used = part.is_some();
    c.eq(u32_at(b, at).into(), PARTITION_STYLE_MBR.into())?;
    c.eq(u64_at(b, at + 8), u64::from(first) * SECTOR)?;
    c.eq(u64_at(b, at + 16), u64::from(sectors) * SECTOR)?;
    c.eq(u32_at(b, at + 24).into(), number.into())?;
    c.eq(b[at + 32].into(), kind.into())?;
    c.eq(b[at + 33].into(), active.into())?;
    c.eq(b[at + 34].into(), used.into())?;
    c.eq(u32_at(b, at + 36).into(), first.into())
}

const REFUSED: u32 = 0xd15c;

fn run(c: &mut Checks) -> Result<(), u32> {
    let n = disk_number();
    let mut path = [0u8; 64];
    name(&mut path, b"\\\\.\\PhysicalDrive", n, b"\0");
    let disk = open(&path, GENERIC_READ | GENERIC_WRITE);
    c.ok(disk as isize != -1, last_error())?;
    let mut layout = [0u8; LAYOUT_HEADER + 8 * PARTITION];

    // The scratch disk, or nothing is written.
    let mut len = [0u8; 8];
    let scratch = control(disk, IOCTL_DISK_GET_LENGTH_INFO, &mut len).is_ok()
        && u64_at(&len, 0) == DISK_SIZE
        && control(disk, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, &mut layout).is_ok()
        && u32_at(&layout, 0) == PARTITION_STYLE_RAW;
    if !scratch {
        out(b"mbr_partition_test: refused (not an empty 64 MiB disk)\r\n");
        return Err(REFUSED);
    }

    // The marker first, while no partition covers it.
    let mut marker = [0u8; 512];
    marker[..MARKER.len()].copy_from_slice(MARKER);
    c.ok(write_sector(disk, 17 * MIB, &marker), last_error())?;

    // An MBR with no partitions.
    c.ok(write_sector(disk, 0, &mbr(&[])), last_error())?;
    // SAFETY: an open handle.
    c.ok(unsafe { FlushFileBuffers(disk) } != 0, last_error())?;
    c.ok(control(disk, IOCTL_DISK_UPDATE_PROPERTIES, &mut []).is_ok(), last_error())?;
    layout = [0; LAYOUT_HEADER + 8 * PARTITION];
    let got = control(disk, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, &mut layout);
    c.ok(got.is_ok(), got.err().unwrap_or(0))?;
    c.eq(got.unwrap_or(0).into(), (LAYOUT_HEADER + 4 * PARTITION) as u64)?;
    c.eq(u32_at(&layout, 0).into(), PARTITION_STYLE_MBR.into())?;
    c.eq(u32_at(&layout, 4).into(), 4)?;
    c.eq(u32_at(&layout, 8).into(), SIGNATURE.into())?;
    for i in 0..4 {
        check_entry(c, &layout, LAYOUT_HEADER + i * PARTITION, None, 0)?;
    }

    // Two partitions in slots 1 and 2.
    c.ok(write_sector(disk, 0, &mbr(&PARTS)), last_error())?;
    // SAFETY: an open handle.
    c.ok(unsafe { FlushFileBuffers(disk) } != 0, last_error())?;
    c.ok(control(disk, IOCTL_DISK_UPDATE_PROPERTIES, &mut []).is_ok(), last_error())?;
    layout = [0; LAYOUT_HEADER + 8 * PARTITION];
    let got = control(disk, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, &mut layout);
    c.ok(got.is_ok(), got.err().unwrap_or(0))?;
    c.eq(got.unwrap_or(0).into(), (LAYOUT_HEADER + 4 * PARTITION) as u64)?;
    c.eq(u32_at(&layout, 0).into(), PARTITION_STYLE_MBR.into())?;
    c.eq(u32_at(&layout, 4).into(), 4)?;
    c.eq(u32_at(&layout, 8).into(), SIGNATURE.into())?;
    check_entry(c, &layout, LAYOUT_HEADER, Some(PARTS[0]), 1)?;
    check_entry(c, &layout, LAYOUT_HEADER + PARTITION, Some(PARTS[1]), 2)?;
    check_entry(c, &layout, LAYOUT_HEADER + 2 * PARTITION, None, 0)?;
    check_entry(c, &layout, LAYOUT_HEADER + 3 * PARTITION, None, 0)?;

    // Each partition as its own device.
    for (i, part) in PARTS.iter().enumerate() {
        let number = i as u32 + 1;
        let mut path = [0u8; 64];
        let at = name(&mut path, b"\\\\?\\GLOBALROOT\\Device\\Harddisk", n, b"\\Partition");
        path[at] = b'0' + number as u8;
        let h = open(&path, GENERIC_READ);
        c.ok(h as isize != -1, last_error())?;
        let mut info = [0u8; PARTITION];
        let got = control(h, IOCTL_DISK_GET_PARTITION_INFO_EX, &mut info);
        c.ok(got.is_ok(), got.err().unwrap_or(0))?;
        check_entry(c, &info, 0, Some(*part), number)?;
        c.ok(control(h, IOCTL_DISK_GET_LENGTH_INFO, &mut len).is_ok(), last_error())?;
        c.eq(u64_at(&len, 0), u64::from(part.1) * SECTOR)?;
        if number == 2 {
            let mut sector = [0u8; 512];
            c.ok(read_sector(h, 0, &mut sector), last_error())?;
            c.same(&sector[..MARKER.len()], MARKER)?;
        }
        // SAFETY: an open handle.
        unsafe { CloseHandle(h) };
    }
    // SAFETY: an open handle.
    unsafe { CloseHandle(disk) };
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let mut c = Checks(0);
    let code = match run(&mut c) {
        Ok(()) => {
            out(b"mbr_partition_test: ok\r\n");
            0
        }
        Err(id) => id,
    };
    // SAFETY: ends the process.
    unsafe { ExitProcess(code) }
}

// What core's unwinding tables and float code name; never called.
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

/// ` (line L)`: the source line of the failing check.
fn check_line(line: u32) {
    let mut b = *b" (line 0000000000)";
    let mut digits = [0u8; 10];
    let (mut n, mut len) = (line, 0);
    loop {
        digits[len] = b'0' + (n % 10) as u8;
        len += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    for i in 0..len {
        b[7 + i] = digits[len - 1 - i];
    }
    b[7 + len] = b')';
    out(&b[..8 + len]);
}
