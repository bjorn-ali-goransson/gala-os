//! `gala setup <disk> --erase [--from <release.tar>]`: installs gala onto
//! a disk (ROADMAP IN step 4; ARCHITECTURE "Installing gala onto a
//! disk"). The disk (`\\.\PhysicalDrive<disk>`) gets a GPT through
//! Windows' disk IOCTLs: an EFI system partition of 256 MiB at 1 MiB,
//! holding a release's files (the tar `--from`, by default
//! `C:\gala\release.tar`: what the update feed publishes, Limine and
//! `EFI/BOOT/BOOTX64.EFI` among them) as FAT32 (the `setup` library), and
//! gala's C: partition over the rest, which the kernel formats at the
//! first boot from the disk. Everything on the disk is lost: without
//! `--erase` nothing is written. Each step is printed. Exit codes: 0
//! done, 1 usage, 4 failed (what failed is printed), 6 needs an
//! administrator (the raw disk), 7 cancelled.
//!
//! `gala setup` with no disk, in a console (the start menu's "Install
//! gala" runs it so, elevated through UAC's prompt, in a console window
//! of its own), asks instead: it lists the disks (number, size, what is
//! on them), asks which, then asks for ERASE typed out before it writes
//! anything; Enter alone cancels either question. A disk that holds
//! gala's C: partition is listed and not offered (it may be the one this
//! machine runs from; `gala setup <disk> --erase` still takes it). It
//! ends by waiting for Enter, so the window stays until its words are
//! read. With no console it is the usage error it was.

use alloc::string::String;
use alloc::vec::Vec;
use core::ffi::c_void;

use super::{Args, Bool, Handle, fail, out};

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        security: *mut c_void,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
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
    fn GetFileSizeEx(h: Handle, size: *mut i64) -> Bool;
    fn FlushFileBuffers(h: Handle) -> Bool;
    fn CloseHandle(h: Handle) -> Bool;
    fn GetLastError() -> u32;
    fn GetSystemTimeAsFileTime(time: *mut u64);
    fn GetStdHandle(which: u32) -> Handle;
    fn GetConsoleMode(h: Handle, mode: *mut u32) -> Bool;
}

const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const SHARE_READ_WRITE: u32 = 3;
const OPEN_EXISTING: u32 = 3;
const INVALID: Handle = -1isize as Handle;
const ERROR_ACCESS_DENIED: u32 = 5;

const IOCTL_DISK_GET_LENGTH_INFO: u32 = 0x0007_405c;
const IOCTL_DISK_GET_DRIVE_LAYOUT_EX: u32 = 0x0007_0050;
const IOCTL_DISK_SET_DRIVE_LAYOUT_EX: u32 = 0x0007_c054;
const IOCTL_DISK_CREATE_DISK: u32 = 0x0007_c058;
const IOCTL_DISK_UPDATE_PROPERTIES: u32 = 0x0007_0140;
const STYLE_GPT: u32 = 1;
const LAYOUT_HEADER: usize = 48;
const PARTITION: usize = 144;

const EXIT_USAGE: u32 = 1;
const EXIT_FAILED: u32 = 4;
const EXIT_ADMIN: u32 = 6;
const EXIT_CANCELLED: u32 = 7;
/// The disks the questions look for (`\\.\PhysicalDrive0` on).
const MAX_DISKS: u32 = 16;
/// The most partitions a listed disk's layout is read with.
const MAX_PARTITIONS: usize = 128;

const MIB: u64 = 1 << 20;
/// The EFI system partition: from 1 MiB, 256 MiB (FAT32 with one sector
/// per cluster: more than its 65525 clusters).
const ESP_START: u64 = MIB;
const ESP_SIZE: u64 = 256 * MIB;
/// The least room for C: after it.
const MIN_C: u64 = 64 * MIB;

/// {C12A7328-F81F-11D2-BA4B-00A0C93EC93B}: the EFI system partition.
const ESP_TYPE: [u8; 16] = [
    0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b,
];
/// gala's C: partition, {6A1A0C0D-E000-4C3A-8000-67616C614300} (the
/// kernel's `gpt::GALA_C_TYPE`).
const GALA_C_TYPE: [u8; 16] = [
    0x0d, 0x0c, 0x1a, 0x6a, 0x00, 0xe0, 0x3a, 0x4c, 0x80, 0x00, 0x67, 0x61, 0x6c, 0x61, 0x43, 0x00,
];

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(core::iter::once(0)).collect()
}

fn last_error() -> u32 {
    // SAFETY: no arguments.
    unsafe { GetLastError() }
}

fn open(path: &str) -> Result<Handle, u32> {
    let p = wide(path);
    // SAFETY: a NUL-terminated name.
    let h = unsafe {
        CreateFileW(
            p.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            SHARE_READ_WRITE,
            core::ptr::null_mut(),
            OPEN_EXISTING,
            0,
            core::ptr::null_mut(),
        )
    };
    if h == INVALID { Err(last_error()) } else { Ok(h) }
}

fn control(h: Handle, code: u32, input: &[u8], output: &mut [u8]) -> Result<u32, u32> {
    let mut n = 0;
    // SAFETY: our buffers with their lengths.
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

fn write_at(h: Handle, sector: u64, data: &[u8]) -> Result<(), u32> {
    let mut n = 0;
    // SAFETY: our buffer with its length.
    let ok = unsafe {
        SetFilePointerEx(h, (sector * 512) as i64, core::ptr::null_mut(), 0) != 0
            && WriteFile(h, data.as_ptr(), data.len() as u32, &mut n, core::ptr::null_mut()) != 0
    };
    if ok && n as usize == data.len() { Ok(()) } else { Err(last_error()) }
}

fn read_whole(path: &str) -> Result<Vec<u8>, u32> {
    let p = wide(path);
    // SAFETY: plain calls with our buffers; the handle is closed.
    unsafe {
        let h = CreateFileW(
            p.as_ptr(),
            GENERIC_READ,
            SHARE_READ_WRITE,
            core::ptr::null_mut(),
            OPEN_EXISTING,
            0,
            core::ptr::null_mut(),
        );
        if h == INVALID {
            return Err(last_error());
        }
        let mut size = 0i64;
        let mut data = Vec::new();
        let ok = GetFileSizeEx(h, &mut size) != 0 && data.try_reserve_exact(size as usize).is_ok();
        if !ok {
            CloseHandle(h);
            return Err(8);
        }
        data.resize(size as usize, 0);
        let mut at = 0usize;
        while at < data.len() {
            let mut got = 0u32;
            let chunk = (data.len() - at).min(1 << 20) as u32;
            if ReadFile(h, data.as_mut_ptr().add(at), chunk, &mut got, core::ptr::null_mut()) == 0
                || got == 0
            {
                let e = last_error();
                CloseHandle(h);
                return Err(e);
            }
            at += got as usize;
        }
        CloseHandle(h);
        Ok(data)
    }
}

/// A GUID for the disk or a partition: the clock and `salt` mixed
/// (version-4 and variant bits set).
fn new_guid(salt: u64) -> [u8; 16] {
    let mut t = 0u64;
    // SAFETY: an output pointer.
    unsafe { GetSystemTimeAsFileTime(&mut t) };
    let mut x = t ^ salt.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let mut g = [0u8; 16];
    for chunk in g.chunks_mut(8) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        chunk.copy_from_slice(&x.to_le_bytes());
    }
    g[7] = (g[7] & 0x0f) | 0x40;
    g[8] = (g[8] & 0x3f) | 0x80;
    g
}

fn put_partition(
    b: &mut [u8],
    at: usize,
    start: u64,
    length: u64,
    kind: &[u8; 16],
    id: [u8; 16],
    name: &str,
) {
    b[at..at + 4].copy_from_slice(&STYLE_GPT.to_le_bytes());
    b[at + 8..at + 16].copy_from_slice(&start.to_le_bytes());
    b[at + 16..at + 24].copy_from_slice(&length.to_le_bytes());
    b[at + 28] = 1;
    b[at + 32..at + 48].copy_from_slice(kind);
    b[at + 48..at + 64].copy_from_slice(&id);
    for (i, u) in name.encode_utf16().take(36).enumerate() {
        b[at + 72 + 2 * i..at + 74 + 2 * i].copy_from_slice(&u.to_le_bytes());
    }
}

fn say(parts: &[&str]) {
    for p in parts {
        out(p);
    }
    out("\r\n");
}

fn num(v: u64) -> String {
    let mut s = String::new();
    let mut digits = [0u8; 20];
    let (mut n, mut len) = (v, 0);
    loop {
        digits[len] = b'0' + (n % 10) as u8;
        len += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    for i in (0..len).rev() {
        s.push(digits[i] as char);
    }
    s
}

pub fn run(a: &Args) -> u32 {
    let usage = "gala setup <disk> --erase [--from <release.tar>]";
    let mut disk = None;
    let mut erase = false;
    let mut from = String::from("C:\\gala\\release.tar");
    let mut i = 2;
    while i < a.count {
        if a.is(i, "--erase") {
            erase = true;
        } else if a.is(i, "--from") && i + 1 < a.count {
            i += 1;
            from = String::from_utf16_lossy(a.get(i));
        } else if disk.is_none() {
            disk = super::number(a.get(i)).and_then(|n| u32::try_from(n).ok());
            if disk.is_none() {
                return fail(EXIT_USAGE, &[usage]);
            }
        } else {
            return fail(EXIT_USAGE, &[usage]);
        }
        i += 1;
    }
    if disk.is_none() && !erase && console_input() {
        let code = ask_and_install(&from);
        out("gala setup: press Enter to close.\r\n");
        let _ = read_line();
        return code;
    }
    let Some(disk) = disk else { return fail(EXIT_USAGE, &[usage]) };
    if !erase {
        return fail(
            EXIT_USAGE,
            &["gala setup erases the whole disk: say so with --erase (", usage, ")"],
        );
    }
    let tar = match read_release(&from) {
        Ok(t) => t,
        Err(code) => return code,
    };
    match release_entries(&tar, &from) {
        Ok(entries) => install_onto(disk, &entries),
        Err(code) => code,
    }
}

/// The release tar at `from`, its size said; else the exit code, what
/// failed printed.
fn read_release(from: &str) -> Result<Vec<u8>, u32> {
    read_whole(from).map_err(|e| {
        fail(EXIT_FAILED, &["gala setup: cannot read ", from, " (error ", &num(u64::from(e)), ")"])
    })
}

/// The files of release tar `tar` (read from `from`), counted; else the
/// exit code, what failed printed.
fn release_entries<'a>(tar: &'a [u8], from: &str) -> Result<Vec<setup::tar::Entry<'a>>, u32> {
    let entries = setup::tar::entries(tar).map_err(|e| {
        fail(
            EXIT_FAILED,
            &[
                "gala setup: ",
                from,
                " is not a release tar (",
                if e == setup::tar::Error::Truncated { "cut short" } else { "a damaged header" },
                ")",
            ],
        )
    })?;
    let bytes: u64 = entries.iter().map(|e| e.data.len() as u64).sum();
    say(&[
        "gala setup: release ",
        from,
        ": ",
        &num(entries.len() as u64),
        " files, ",
        &num(bytes / MIB),
        " MiB",
    ]);
    Ok(entries)
}

/// Installs release `entries` onto disk `disk`: the exit code, each step
/// printed.
fn install_onto(disk: u32, entries: &[setup::tar::Entry<'_>]) -> u32 {
    let disk_n = num(u64::from(disk));
    let h = match open(&alloc::format!("\\\\.\\PhysicalDrive{disk}")) {
        Ok(h) => h,
        Err(ERROR_ACCESS_DENIED) => {
            return fail(EXIT_ADMIN, &["gala setup: the disk needs an administrator"]);
        }
        Err(e) => {
            return fail(
                EXIT_FAILED,
                &["gala setup: no disk ", &disk_n, " (error ", &num(u64::from(e)), ")"],
            );
        }
    };
    let result = install(h, disk, entries);
    // SAFETY: an open handle.
    unsafe { CloseHandle(h) };
    match result {
        Ok(c_mib) => {
            say(&[
                "gala setup: done: disk ",
                &disk_n,
                " boots gala; C: (",
                &num(c_mib),
                " MiB) is formatted at its first boot",
            ]);
            0
        }
        Err(what) => fail(EXIT_FAILED, &["gala setup: ", &what]),
    }
}

/// Standard input is a console (someone can answer questions).
fn console_input() -> bool {
    let mut mode = 0;
    // SAFETY: our handle and an output pointer.
    unsafe { GetConsoleMode(GetStdHandle(-10i32 as u32), &mut mode) != 0 }
}

/// A line typed at the console, without its line break (None: the input
/// ended or failed).
fn read_line() -> Option<String> {
    let mut line = Vec::new();
    loop {
        let mut buf = [0u8; 64];
        let mut got = 0u32;
        // SAFETY: our buffer with its length.
        let ok = unsafe {
            ReadFile(
                GetStdHandle(-10i32 as u32),
                buf.as_mut_ptr(),
                buf.len() as u32,
                &mut got,
                core::ptr::null_mut(),
            )
        };
        if ok == 0 || got == 0 {
            return None;
        }
        line.extend_from_slice(&buf[..got as usize]);
        if line.contains(&b'\n') || line.len() > 256 {
            break;
        }
    }
    let text = String::from_utf8_lossy(&line);
    Some(String::from(text.trim()))
}

/// A disk as the questions list it.
struct Disk {
    n: u32,
    mib: u64,
    /// Its partitions (0: none, or no table).
    partitions: u32,
    /// One of them is gala's C: partition.
    gala_c: bool,
}

/// The machine's disks; Err(ERROR_ACCESS_DENIED) when they need an
/// administrator.
fn list_disks() -> Result<Vec<Disk>, u32> {
    let mut disks = Vec::new();
    for n in 0..MAX_DISKS {
        let h = match open(&alloc::format!("\\\\.\\PhysicalDrive{n}")) {
            Ok(h) => h,
            Err(ERROR_ACCESS_DENIED) => return Err(ERROR_ACCESS_DENIED),
            Err(_) => continue,
        };
        let mut length = [0u8; 8];
        let mib = match control(h, IOCTL_DISK_GET_LENGTH_INFO, &[], &mut length) {
            Ok(_) => u64::from_le_bytes(length) / MIB,
            Err(_) => 0,
        };
        let mut layout = alloc::vec![0u8; LAYOUT_HEADER + PARTITION * MAX_PARTITIONS];
        let (mut partitions, mut gala_c) = (0, false);
        if control(h, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, &[], &mut layout).is_ok() {
            let u32_at = |at: usize| {
                u32::from_le_bytes([layout[at], layout[at + 1], layout[at + 2], layout[at + 3]])
            };
            let (style, count) = (u32_at(0), (u32_at(4) as usize).min(MAX_PARTITIONS));
            for i in 0..count {
                let at = LAYOUT_HEADER + i * PARTITION;
                let length =
                    u64::from_le_bytes(layout[at + 16..at + 24].try_into().unwrap_or([0; 8]));
                if length == 0 {
                    continue;
                }
                partitions += 1;
                gala_c |= style == STYLE_GPT && layout[at + 32..at + 48] == GALA_C_TYPE;
            }
        }
        // SAFETY: an open handle.
        unsafe { CloseHandle(h) };
        disks.push(Disk { n, mib, partitions, gala_c });
    }
    Ok(disks)
}

/// The questions (`gala setup` with no disk, in a console): the exit
/// code.
fn ask_and_install(from: &str) -> u32 {
    say(&["gala setup: installs gala onto a disk; everything on the disk you choose is erased"]);
    let tar = match read_release(from) {
        Ok(t) => t,
        Err(code) => return code,
    };
    let entries = match release_entries(&tar, from) {
        Ok(e) => e,
        Err(code) => return code,
    };
    let disks = match list_disks() {
        Ok(d) => d,
        Err(_) => return fail(EXIT_ADMIN, &["gala setup: the disks need an administrator"]),
    };
    if disks.is_empty() {
        return fail(EXIT_FAILED, &["gala setup: this machine has no disk to install onto"]);
    }
    for d in &disks {
        let what = if d.gala_c {
            String::from("gala's C: is on it (not offered: this machine may run from it)")
        } else if d.partitions == 0 {
            String::from("empty")
        } else {
            alloc::format!("{} partitions (erased if chosen)", d.partitions)
        };
        say(&["  disk ", &num(u64::from(d.n)), ": ", &num(d.mib), " MiB, ", &what]);
    }
    if disks.iter().all(|d| d.gala_c) {
        return fail(EXIT_FAILED, &["gala setup: no disk to offer (each holds gala's C:)"]);
    }
    let chosen = loop {
        out("gala setup: which disk? (its number; Enter alone cancels) ");
        let Some(line) = read_line() else { return cancelled() };
        if line.is_empty() {
            return cancelled();
        }
        let units: Vec<u16> = line.encode_utf16().collect();
        let n = super::number(&units).and_then(|n| u32::try_from(n).ok());
        match disks.iter().find(|d| Some(d.n) == n) {
            Some(d) if d.gala_c => say(&["gala setup: not that one: gala's C: is on it"]),
            Some(d) => break d,
            None => say(&["gala setup: no such disk: ", &line]),
        }
    };
    let disk_n = num(u64::from(chosen.n));
    say(&["gala setup: disk ", &disk_n, " (", &num(chosen.mib), " MiB) will be erased, all of it"]);
    out("gala setup: type ERASE to go on (Enter alone cancels) ");
    match read_line() {
        Some(word) if word.eq_ignore_ascii_case("erase") => install_onto(chosen.n, &entries),
        _ => cancelled(),
    }
}

fn cancelled() -> u32 {
    say(&["gala setup: cancelled: nothing was written"]);
    EXIT_CANCELLED
}

/// Partitions the disk and fills its EFI system partition; C:'s size in
/// MiB, or what failed.
fn install(h: Handle, disk: u32, entries: &[setup::tar::Entry<'_>]) -> Result<u64, String> {
    let err = |what: &str, e: u32| alloc::format!("{what} failed (error {e})");
    let mut len = [0u8; 8];
    control(h, IOCTL_DISK_GET_LENGTH_INFO, &[], &mut len)
        .map_err(|e| err("reading the disk's size", e))?;
    let size = u64::from_le_bytes(len);
    // The GPT's usable range ends 34 sectors before the disk's end.
    let usable_end = size - 34 * 512;
    let c_start = ESP_START + ESP_SIZE;
    if usable_end < c_start + MIN_C {
        return Err(alloc::format!(
            "the disk ({} MiB) is too small: gala needs {} MiB",
            size / MIB,
            (c_start + MIN_C) / MIB + 1
        ));
    }
    let c_size = (usable_end - c_start) / MIB * MIB;

    let mut create = [0u8; 24];
    create[0..4].copy_from_slice(&STYLE_GPT.to_le_bytes());
    create[4..20].copy_from_slice(&new_guid(1));
    create[20..24].copy_from_slice(&128u32.to_le_bytes());
    control(h, IOCTL_DISK_CREATE_DISK, &create, &mut []).map_err(|e| err("writing a GPT", e))?;
    let mut layout = [0u8; LAYOUT_HEADER + 2 * PARTITION];
    layout[0..4].copy_from_slice(&STYLE_GPT.to_le_bytes());
    layout[4..8].copy_from_slice(&2u32.to_le_bytes());
    layout[8..24].copy_from_slice(&create[4..20]);
    layout[40..44].copy_from_slice(&128u32.to_le_bytes());
    put_partition(
        &mut layout,
        LAYOUT_HEADER,
        ESP_START,
        ESP_SIZE,
        &ESP_TYPE,
        new_guid(2),
        "EFI system partition",
    );
    put_partition(
        &mut layout,
        LAYOUT_HEADER + PARTITION,
        c_start,
        c_size,
        &GALA_C_TYPE,
        new_guid(3),
        "gala C:",
    );
    control(h, IOCTL_DISK_SET_DRIVE_LAYOUT_EX, &layout, &mut [])
        .map_err(|e| err("writing the partitions", e))?;
    control(h, IOCTL_DISK_UPDATE_PROPERTIES, &[], &mut [])
        .map_err(|e| err("updating the partitions", e))?;
    say(&[
        "gala setup: disk partitioned: EFI system partition ",
        &num(ESP_SIZE / MIB),
        " MiB, gala's C: ",
        &num(c_size / MIB),
        " MiB",
    ]);

    let esp = open(&alloc::format!("\\\\?\\GLOBALROOT\\Device\\Harddisk{disk}\\Partition1"))
        .map_err(|e| err("opening the EFI system partition", e))?;
    let files: Vec<(&str, &[u8])> = entries.iter().map(|e| (e.path.as_str(), e.data)).collect();
    let volume = setup::fat32::Volume {
        sectors: ESP_SIZE / 512,
        hidden: (ESP_START / 512) as u32,
        id: u32::from_le_bytes([create[4], create[5], create[6], create[7]]),
        label: *b"GALA ESP   ",
    };
    let made = setup::fat32::write(&volume, &files, |sector, data| write_at(esp, sector, data));
    // SAFETY: open handles.
    let flushed = unsafe { FlushFileBuffers(esp) != 0 && FlushFileBuffers(h) != 0 };
    // SAFETY: an open handle.
    unsafe { CloseHandle(esp) };
    match made {
        Ok(m) => say(&[
            "gala setup: EFI system partition written: FAT32, ",
            &num(files.len() as u64),
            " files, ",
            &num(u64::from(m.used) / 2048),
            " of ",
            &num(u64::from(m.clusters) / 2048),
            " MiB",
        ]),
        Err(setup::fat32::Error::Write(e)) => {
            return Err(err("writing the EFI system partition", e));
        }
        Err(setup::fat32::Error::Full) => {
            return Err(String::from("the release does not fit the EFI system partition"));
        }
        Err(_) => return Err(String::from("the EFI system partition could not be laid out")),
    }
    if !flushed {
        return Err(err("flushing the disk", last_error()));
    }
    Ok(c_size / MIB)
}
