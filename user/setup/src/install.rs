//! Installing gala onto a disk, step by step, for both of its front
//! ends: `gala setup` (the command, user/gala) and `installer.exe` (the
//! window, user/installer). The steps are the same for both and live
//! here once; a front end only asks its questions and shows the steps
//! (ROADMAP IN step 4, ARCHITECTURE "Installing gala onto a disk").
//!
//! The system is behind [`Platform`]: Windows' disk IOCTLs on
//! `\\.\PhysicalDrive<n>` (`crate::win`), or a disk in memory for the
//! host tests. Every step is reported twice, through the same
//! [`Progress`]: to the front end (its line, its page) and to
//! [`Platform::note`], which on gala is the kernel's `setup:` log line
//! and `setup` event (`crate::win`; OBSERVABILITY "Event stream"), so a
//! run says what the installer did whichever front end drove it.
//!
//! The steps: [`Step::Release`] reads the release tar and counts its
//! files; [`Step::Partition`] writes a GPT (IOCTL_DISK_CREATE_DISK, then
//! IOCTL_DISK_SET_DRIVE_LAYOUT_EX with an EFI system partition of 256 MiB
//! at 1 MiB and gala's C: partition over the rest, then
//! IOCTL_DISK_UPDATE_PROPERTIES); [`Step::Esp`] writes the release's
//! files as a FAT32 volume into the EFI system partition
//! (`\\?\GLOBALROOT\Device\Harddisk<n>\Partition1`); [`Step::Flush`]
//! flushes the disk; [`Step::Done`] says what the disk now is. C: is not
//! written: the first boot from the disk formats it.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::disks;

pub const IOCTL_DISK_GET_LENGTH_INFO: u32 = 0x0007_405c;
pub const IOCTL_DISK_GET_DRIVE_LAYOUT_EX: u32 = 0x0007_0050;
pub const IOCTL_DISK_SET_DRIVE_LAYOUT_EX: u32 = 0x0007_c054;
pub const IOCTL_DISK_CREATE_DISK: u32 = 0x0007_c058;
pub const IOCTL_DISK_UPDATE_PROPERTIES: u32 = 0x0007_0140;
pub const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002d_1400;
pub const STYLE_GPT: u32 = 1;
/// DRIVE_LAYOUT_INFORMATION_EX's header and a PARTITION_INFORMATION_EX.
pub const LAYOUT_HEADER: usize = 48;
pub const PARTITION: usize = 144;
pub const ERROR_ACCESS_DENIED: u32 = 5;
pub const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;

/// The exit codes both front ends end with.
pub const EXIT_DONE: u32 = 0;
pub const EXIT_USAGE: u32 = 1;
pub const EXIT_FAILED: u32 = 4;
pub const EXIT_ADMIN: u32 = 6;
pub const EXIT_CANCELLED: u32 = 7;

pub const MIB: u64 = 1 << 20;
/// The EFI system partition: from 1 MiB, 256 MiB (FAT32 with one sector
/// per cluster: more than its 65525 clusters).
pub const ESP_START: u64 = MIB;
pub const ESP_SIZE: u64 = 256 * MIB;
/// The least room for C: after it.
pub const MIN_C: u64 = 64 * MIB;
/// Where a front end reads the release from unless told otherwise.
pub const DEFAULT_RELEASE: &str = "C:\\gala\\release.tar";

/// {C12A7328-F81F-11D2-BA4B-00A0C93EC93B}: the EFI system partition.
pub const ESP_TYPE: [u8; 16] = [
    0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b,
];
/// gala's C: partition, {6A1A0C0D-E000-4C3A-8000-67616C614300} (the
/// kernel's `gpt::GALA_C_TYPE`).
pub const GALA_C_TYPE: [u8; 16] = [
    0x0d, 0x0c, 0x1a, 0x6a, 0x00, 0xe0, 0x3a, 0x4c, 0x80, 0x00, 0x67, 0x61, 0x6c, 0x61, 0x43, 0x00,
];

/// What a step is. The numbers are what the kernel's `setup` event names
/// (kernel/src/nt/action.rs, ACTION_SETUP_STEP): keep them in step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// The disks listed for a choice (one note a disk).
    Disks = 1,
    /// A disk chosen and the user asked to confirm its erasure.
    Confirm = 2,
    Release = 3,
    Partition = 4,
    Esp = 5,
    Flush = 6,
    Done = 7,
    /// The user cancelled: nothing was written.
    Cancelled = 8,
    /// The answer file of an unattended install read (`crate::answer`),
    /// or its rule refused.
    Answer = 9,
    /// The machine restarted after an unattended install (`reboot =
    /// yes`).
    Reboot = 10,
}

impl Step {
    /// The steps an install goes through, in order (what a progress view
    /// lists).
    pub const INSTALL: [Step; 4] = [Step::Release, Step::Partition, Step::Esp, Step::Flush];

    /// What a person reads for the step in a list.
    pub fn title(self) -> &'static str {
        match self {
            Step::Disks => "Finding the disks",
            Step::Confirm => "Confirming the disk",
            Step::Release => "Reading the release",
            Step::Partition => "Partitioning the disk",
            Step::Esp => "Writing the EFI system partition",
            Step::Flush => "Flushing the disk",
            Step::Done => "Done",
            Step::Cancelled => "Cancelled",
            Step::Answer => "Reading the answer file",
            Step::Reboot => "Restarting the machine",
        }
    }
}

/// Where a step is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// Something said, no work (a disk listed, a question asked).
    Noted = 0,
    Started = 1,
    Done = 2,
    Failed = 3,
}

/// One report: a step, where it is, the disk it is about (if any), the
/// Windows error that failed it (0: none) and what it says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress<'a> {
    pub step: Step,
    pub state: State,
    pub disk: Option<u32>,
    pub error: u32,
    pub text: &'a str,
}

/// Why an install stopped: the step, the exit code the front end ends
/// with (EXIT_FAILED, or EXIT_ADMIN when the disk needs an
/// administrator) and what to tell the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    pub step: Step,
    pub exit: u32,
    pub error: u32,
    pub message: String,
}

/// The system an install runs on. Errors are Windows error codes
/// (GetLastError's).
pub trait Platform {
    type Handle: Copy;
    /// A whole file's bytes.
    fn read_file(&mut self, path: &str) -> Result<Vec<u8>, u32>;
    /// Opens a disk or partition device for reading and writing.
    fn open(&mut self, path: &str) -> Result<Self::Handle, u32>;
    /// DeviceIoControl: the bytes it returned.
    fn control(
        &mut self,
        h: Self::Handle,
        code: u32,
        input: &[u8],
        output: &mut [u8],
    ) -> Result<u32, u32>;
    /// Writes `data` (whole sectors) at sector `sector`.
    fn write_at(&mut self, h: Self::Handle, sector: u64, data: &[u8]) -> Result<(), u32>;
    fn flush(&mut self, h: Self::Handle) -> Result<(), u32>;
    fn close(&mut self, h: Self::Handle);
    /// A new GUID (version 4); `salt` tells apart those made together.
    fn guid(&mut self, salt: u64) -> [u8; 16];
    /// Says `p` to the system (gala's log and event stream).
    fn note(&mut self, p: &Progress<'_>);
    /// Restarts the machine (an unattended install's `reboot = yes`).
    /// On gala it does not return; Err is why it cannot.
    fn restart(&mut self) -> Result<(), u32>;
}

/// `\\.\PhysicalDrive<disk>`.
pub fn disk_path(disk: u32) -> String {
    format!("\\\\.\\PhysicalDrive{disk}")
}

/// The EFI system partition of `disk` as a device.
pub fn esp_path(disk: u32) -> String {
    format!("\\\\?\\GLOBALROOT\\Device\\Harddisk{disk}\\Partition1")
}

/// How the disk is laid out: C:'s first byte and its size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plan {
    pub c_start: u64,
    pub c_size: u64,
}

impl Plan {
    /// The layout of a disk of `size` bytes: the EFI system partition,
    /// then C: in whole MiB up to the GPT's usable end (34 sectors
    /// before the disk's: the backup table). Err: the MiB gala needs.
    pub fn for_disk(size: u64) -> Result<Plan, u64> {
        let usable_end = size.saturating_sub(34 * 512);
        let c_start = ESP_START + ESP_SIZE;
        if usable_end < c_start + MIN_C {
            return Err((c_start + MIN_C) / MIB + 1);
        }
        Ok(Plan { c_start, c_size: (usable_end - c_start) / MIB * MIB })
    }
}

/// What an install left: C:'s size and the files in the EFI system
/// partition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Installed {
    pub disk: u32,
    pub c_mib: u64,
    pub files: usize,
}

/// The reporter both [`Platform::note`] and the front end hear.
struct Reporter<'r, P> {
    platform: &'r mut P,
    front: &'r mut dyn FnMut(&Progress<'_>),
    disk: Option<u32>,
}

impl<P: Platform> Reporter<'_, P> {
    fn say(&mut self, step: Step, state: State, error: u32, text: &str) {
        let p = Progress { step, state, disk: self.disk, error, text };
        self.platform.note(&p);
        (self.front)(&p);
    }

    fn fail(&mut self, step: Step, exit: u32, error: u32, message: String) -> Failure {
        self.say(step, State::Failed, error, &message);
        Failure { step, exit, error, message }
    }
}

/// Reads and checks the release tar at `path` (Step::Release): its bytes.
pub fn read_release<P: Platform>(
    p: &mut P,
    path: &str,
    front: &mut dyn FnMut(&Progress<'_>),
) -> Result<Vec<u8>, Failure> {
    let mut r = Reporter { platform: p, front, disk: None };
    r.say(Step::Release, State::Started, 0, &format!("reading {path}"));
    let tar = match r.platform.read_file(path) {
        Ok(t) => t,
        Err(e) => {
            return Err(r.fail(
                Step::Release,
                EXIT_FAILED,
                e,
                format!("cannot read {path} (error {e})"),
            ));
        }
    };
    let entries = match crate::tar::entries(&tar) {
        Ok(e) => e,
        Err(e) => {
            let why = match e {
                crate::tar::Error::Truncated => "cut short",
                crate::tar::Error::NoMemory => "no memory to read it",
                crate::tar::Error::BadHeader => "a damaged header",
            };
            return Err(r.fail(
                Step::Release,
                EXIT_FAILED,
                0,
                format!("{path} is not a release tar ({why})"),
            ));
        }
    };
    let bytes: u64 = entries.iter().map(|e| e.data.len() as u64).sum();
    let text = format!("release {path}: {} files, {} MiB", entries.len(), bytes / MIB);
    r.say(Step::Release, State::Done, 0, &text);
    Ok(tar)
}

/// Reports what the user was shown or did that is not an install step:
/// a listed disk (Step::Disks), the confirmation asked (Step::Confirm),
/// a cancel (Step::Cancelled).
pub fn note<P: Platform>(
    p: &mut P,
    step: Step,
    disk: Option<u32>,
    text: &str,
    front: &mut dyn FnMut(&Progress<'_>),
) {
    Reporter { platform: p, front, disk }.say(step, State::Noted, 0, text);
}

/// The text of the confirmation asked before `d` is erased.
pub fn confirm_text(d: &disks::Disk) -> String {
    format!("disk {} ({}) will be erased, all of it", d.n, d.size_and_model())
}

/// Installs the release `tar` (read by [`read_release`]) onto disk
/// `disk`: partitions it, writes the EFI system partition, flushes.
/// Each step is reported as it starts and as it ends.
pub fn install<P: Platform>(
    p: &mut P,
    disk: u32,
    tar: &[u8],
    front: &mut dyn FnMut(&Progress<'_>),
) -> Result<Installed, Failure> {
    let mut r = Reporter { platform: p, front, disk: Some(disk) };
    let entries = crate::tar::entries(tar).map_err(|_| {
        r.fail(Step::Release, EXIT_FAILED, 0, String::from("the release is not a tar"))
    })?;
    r.say(
        Step::Partition,
        State::Started,
        0,
        &format!("disk {disk}: a GPT with an EFI system partition and gala's C:"),
    );
    let h = match r.platform.open(&disk_path(disk)) {
        Ok(h) => h,
        Err(ERROR_ACCESS_DENIED) => {
            return Err(r.fail(
                Step::Partition,
                EXIT_ADMIN,
                ERROR_ACCESS_DENIED,
                String::from("the disk needs an administrator"),
            ));
        }
        Err(e) => {
            return Err(r.fail(
                Step::Partition,
                EXIT_FAILED,
                e,
                format!("no disk {disk} (error {e})"),
            ));
        }
    };
    let result = install_open(&mut r, h, disk, &entries);
    r.platform.close(h);
    let installed = result?;
    r.say(
        Step::Done,
        State::Done,
        0,
        &format!(
            "done: disk {disk} boots gala; C: ({} MiB) is formatted at its first boot",
            installed.c_mib
        ),
    );
    Ok(installed)
}

/// A step that failed with Windows error `e` while doing `what`.
fn failed<P: Platform>(r: &mut Reporter<'_, P>, step: Step, what: &str, e: u32) -> Failure {
    r.fail(step, EXIT_FAILED, e, format!("{what} failed (error {e})"))
}

fn install_open<P: Platform>(
    r: &mut Reporter<'_, P>,
    h: P::Handle,
    disk: u32,
    entries: &[crate::tar::Entry<'_>],
) -> Result<Installed, Failure> {
    let mut len = [0u8; 8];
    if let Err(e) = r.platform.control(h, IOCTL_DISK_GET_LENGTH_INFO, &[], &mut len) {
        return Err(failed(r, Step::Partition, "reading the disk's size", e));
    }
    let size = u64::from_le_bytes(len);
    let plan = Plan::for_disk(size).map_err(|need| {
        r.fail(
            Step::Partition,
            EXIT_FAILED,
            0,
            format!("the disk ({} MiB) is too small: gala needs {need} MiB", size / MIB),
        )
    })?;

    let disk_guid = r.platform.guid(1);
    if let Err(e) = r.platform.control(h, IOCTL_DISK_CREATE_DISK, &create_disk(disk_guid), &mut [])
    {
        return Err(failed(r, Step::Partition, "writing a GPT", e));
    }
    let ids = [r.platform.guid(2), r.platform.guid(3)];
    let layout = drive_layout(disk_guid, &plan, ids);
    if let Err(e) = r.platform.control(h, IOCTL_DISK_SET_DRIVE_LAYOUT_EX, &layout, &mut []) {
        return Err(failed(r, Step::Partition, "writing the partitions", e));
    }
    if let Err(e) = r.platform.control(h, IOCTL_DISK_UPDATE_PROPERTIES, &[], &mut []) {
        return Err(failed(r, Step::Partition, "updating the partitions", e));
    }
    r.say(
        Step::Partition,
        State::Done,
        0,
        &format!(
            "disk partitioned: EFI system partition {} MiB, gala's C: {} MiB",
            ESP_SIZE / MIB,
            plan.c_size / MIB
        ),
    );

    r.say(
        Step::Esp,
        State::Started,
        0,
        &format!("FAT32 with the release's {} files", entries.len()),
    );
    let esp = match r.platform.open(&esp_path(disk)) {
        Ok(h) => h,
        Err(e) => return Err(failed(r, Step::Esp, "opening the EFI system partition", e)),
    };
    let mut files = Vec::new();
    if files.try_reserve_exact(entries.len()).is_err() {
        r.platform.close(esp);
        return Err(failed(r, Step::Esp, "laying out the files", ERROR_NOT_ENOUGH_MEMORY));
    }
    files.extend(entries.iter().map(|e| (e.path.as_str(), e.data)));
    let volume = crate::fat32::Volume {
        sectors: ESP_SIZE / 512,
        hidden: (ESP_START / 512) as u32,
        id: u32::from_le_bytes([disk_guid[0], disk_guid[1], disk_guid[2], disk_guid[3]]),
        label: *b"GALA ESP   ",
    };
    let made = {
        let platform = &mut *r.platform;
        crate::fat32::write(&volume, &files, |sector, data| platform.write_at(esp, sector, data))
    };
    let flushed = made.is_ok().then(|| r.platform.flush(esp));
    r.platform.close(esp);
    let m = match made {
        Ok(m) => m,
        Err(crate::fat32::Error::Write(e)) => {
            return Err(failed(r, Step::Esp, "writing the EFI system partition", e));
        }
        Err(crate::fat32::Error::Full) => {
            return Err(r.fail(
                Step::Esp,
                EXIT_FAILED,
                0,
                String::from("the release does not fit the EFI system partition"),
            ));
        }
        Err(_) => {
            return Err(r.fail(
                Step::Esp,
                EXIT_FAILED,
                0,
                String::from("the EFI system partition could not be laid out"),
            ));
        }
    };
    if let Some(Err(e)) = flushed {
        return Err(failed(r, Step::Esp, "flushing the EFI system partition", e));
    }
    r.say(
        Step::Esp,
        State::Done,
        0,
        &format!(
            "EFI system partition written: FAT32, {} files, {} of {} MiB",
            files.len(),
            u64::from(m.used) / 2048,
            u64::from(m.clusters) / 2048
        ),
    );

    r.say(Step::Flush, State::Started, 0, "the disk's caches to the medium");
    if let Err(e) = r.platform.flush(h) {
        return Err(failed(r, Step::Flush, "flushing the disk", e));
    }
    r.say(Step::Flush, State::Done, 0, "disk flushed");
    Ok(Installed { disk, c_mib: plan.c_size / MIB, files: files.len() })
}

/// A GUID from the clock `t` and `salt` (version-4 and variant bits
/// set).
pub fn guid_from(t: u64, salt: u64) -> [u8; 16] {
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

/// The longest text a step's request carries (UTF-16 units: the
/// kernel's MAX_TEXT); a longer one is cut.
pub const STEP_TEXT: usize = 520;

/// GalaDesktopAction's request for `p` (kernel/src/nt/action.rs,
/// ACTION_SETUP_STEP): the four arguments are the step, the state, the
/// disk (-1: none) and the error; the text is the step's.
pub fn step_request(p: &Progress<'_>, version: u32, action: u32) -> Vec<u8> {
    let text: Vec<u16> = p.text.encode_utf16().take(STEP_TEXT).collect();
    let mut r = Vec::new();
    if r.try_reserve_exact(40 + 2 * text.len()).is_err() {
        return r;
    }
    r.extend_from_slice(&version.to_le_bytes());
    r.extend_from_slice(&action.to_le_bytes());
    r.extend_from_slice(&0u64.to_le_bytes());
    let disk = p.disk.map_or(-1, |d| d as i32);
    for v in [p.step as i32, p.state as i32, disk, p.error as i32] {
        r.extend_from_slice(&v.to_le_bytes());
    }
    r.extend_from_slice(&(text.len() as u32).to_le_bytes());
    r.extend_from_slice(&0u32.to_le_bytes());
    for u in text {
        r.extend_from_slice(&u.to_le_bytes());
    }
    r
}

/// CREATE_DISK for a GPT: the style, the disk's GUID, 128 entries.
pub fn create_disk(guid: [u8; 16]) -> [u8; 24] {
    let mut create = [0u8; 24];
    create[0..4].copy_from_slice(&STYLE_GPT.to_le_bytes());
    create[4..20].copy_from_slice(&guid);
    create[20..24].copy_from_slice(&128u32.to_le_bytes());
    create
}

/// DRIVE_LAYOUT_INFORMATION_EX with the EFI system partition and C:.
pub fn drive_layout(
    disk_guid: [u8; 16],
    plan: &Plan,
    ids: [[u8; 16]; 2],
) -> [u8; LAYOUT_HEADER + 2 * PARTITION] {
    let mut layout = [0u8; LAYOUT_HEADER + 2 * PARTITION];
    layout[0..4].copy_from_slice(&STYLE_GPT.to_le_bytes());
    layout[4..8].copy_from_slice(&2u32.to_le_bytes());
    layout[8..24].copy_from_slice(&disk_guid);
    layout[40..44].copy_from_slice(&128u32.to_le_bytes());
    put_partition(
        &mut layout,
        LAYOUT_HEADER,
        (ESP_START, ESP_SIZE),
        &ESP_TYPE,
        ids[0],
        "EFI system partition",
    );
    put_partition(
        &mut layout,
        LAYOUT_HEADER + PARTITION,
        (plan.c_start, plan.c_size),
        &GALA_C_TYPE,
        ids[1],
        "gala C:",
    );
    layout
}

fn put_partition(
    b: &mut [u8],
    at: usize,
    (start, length): (u64, u64),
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

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::string::ToString;
    use std::vec;

    /// A machine in memory: disks by number (their size, what was written
    /// to them), the release file, and what was reported.
    #[derive(Default)]
    pub(crate) struct Fake {
        pub(crate) disks: BTreeMap<u32, u64>,
        /// The layout a disk answers GET_DRIVE_LAYOUT_EX with.
        pub(crate) layouts: BTreeMap<u32, Vec<u8>>,
        /// The STORAGE_DEVICE_DESCRIPTOR a disk answers with.
        pub(crate) descriptors: BTreeMap<u32, Vec<u8>>,
        pub(crate) release: Option<Vec<u8>>,
        /// Other files by path (an answer file).
        pub(crate) files: BTreeMap<String, Vec<u8>>,
        pub(crate) denied: bool,
        /// An IOCTL that fails, and with what.
        pub(crate) failing: Option<(u32, u32)>,
        pub(crate) open: Vec<String>,
        pub(crate) calls: Vec<u32>,
        pub(crate) layout_set: Option<Vec<u8>>,
        /// The EFI system partition's sectors as written.
        pub(crate) esp: BTreeMap<u64, Vec<u8>>,
        pub(crate) flushed: Vec<String>,
        pub(crate) notes: Vec<String>,
        /// Restarts asked for, and the error one fails with.
        pub(crate) restarts: u32,
        pub(crate) restart_error: Option<u32>,
    }

    impl Platform for Fake {
        type Handle = usize;
        fn read_file(&mut self, path: &str) -> Result<Vec<u8>, u32> {
            match (&self.release, path) {
                (Some(r), DEFAULT_RELEASE) => Ok(r.clone()),
                _ => self.files.get(path).cloned().ok_or(2),
            }
        }
        fn open(&mut self, path: &str) -> Result<usize, u32> {
            if self.denied {
                return Err(ERROR_ACCESS_DENIED);
            }
            let known = self.disks.keys().any(|&d| path == disk_path(d) || path == esp_path(d));
            if !known {
                return Err(2);
            }
            self.open.push(path.to_string());
            Ok(self.open.len() - 1)
        }
        fn control(
            &mut self,
            h: usize,
            code: u32,
            input: &[u8],
            out: &mut [u8],
        ) -> Result<u32, u32> {
            self.calls.push(code);
            if let Some((c, e)) = self.failing
                && c == code
            {
                return Err(e);
            }
            let disk = *self.disks.keys().find(|&&d| self.open[h] == disk_path(d)).unwrap();
            match code {
                IOCTL_DISK_GET_LENGTH_INFO => {
                    out.copy_from_slice(&self.disks[&disk].to_le_bytes());
                    Ok(8)
                }
                IOCTL_DISK_GET_DRIVE_LAYOUT_EX => {
                    let l = self.layouts.get(&disk).cloned().unwrap_or_else(|| vec![0u8; 48]);
                    out[..l.len()].copy_from_slice(&l);
                    Ok(l.len() as u32)
                }
                IOCTL_STORAGE_QUERY_PROPERTY => match self.descriptors.get(&disk) {
                    Some(d) => {
                        let n = d.len().min(out.len());
                        out[..n].copy_from_slice(&d[..n]);
                        Ok(n as u32)
                    }
                    None => Err(1),
                },
                IOCTL_DISK_SET_DRIVE_LAYOUT_EX => {
                    self.layout_set = Some(input.to_vec());
                    Ok(0)
                }
                _ => Ok(0),
            }
        }
        fn write_at(&mut self, h: usize, sector: u64, data: &[u8]) -> Result<(), u32> {
            assert!(self.open[h].ends_with("Partition1"));
            assert_eq!(data.len() % 512, 0);
            self.esp.insert(sector, data.to_vec());
            Ok(())
        }
        fn flush(&mut self, h: usize) -> Result<(), u32> {
            self.flushed.push(self.open[h].clone());
            Ok(())
        }
        fn close(&mut self, _: usize) {}
        fn guid(&mut self, salt: u64) -> [u8; 16] {
            [salt as u8; 16]
        }
        fn note(&mut self, p: &Progress<'_>) {
            self.notes.push(std::format!("{:?} {:?} {}", p.step, p.state, p.text));
        }
        fn restart(&mut self) -> Result<(), u32> {
            self.restarts += 1;
            self.restart_error.map_or(Ok(()), Err)
        }
    }

    /// A DRIVE_LAYOUT_INFORMATION_EX of `style` with a partition of each
    /// type (1 MiB each).
    pub(crate) fn layout_with(style: u32, kinds: &[[u8; 16]]) -> Vec<u8> {
        let mut l = vec![0u8; LAYOUT_HEADER + PARTITION * kinds.len()];
        l[0..4].copy_from_slice(&style.to_le_bytes());
        l[4..8].copy_from_slice(&(kinds.len() as u32).to_le_bytes());
        for (i, kind) in kinds.iter().enumerate() {
            let at = LAYOUT_HEADER + i * PARTITION;
            l[at + 16..at + 24].copy_from_slice(&(1u64 << 20).to_le_bytes());
            l[at + 32..at + 48].copy_from_slice(kind);
        }
        l
    }

    pub(crate) fn release() -> Vec<u8> {
        let mut a = vec![];
        a.extend_from_slice(&crate::tar::tests::header("EFI/BOOT/BOOTX64.EFI", 3, b'0'));
        let mut data = [0u8; 512];
        data[..3].copy_from_slice(b"efi");
        a.extend_from_slice(&data);
        a.extend_from_slice(&crate::tar::tests::header("boot/kernel", 5, b'0'));
        data[..5].copy_from_slice(b"gala!");
        a.extend_from_slice(&data);
        a.extend_from_slice(&[0u8; 1024]);
        a
    }

    fn machine() -> Fake {
        let mut f = Fake::default();
        f.disks.insert(0, 512 << 20);
        f.release = Some(release());
        f
    }

    fn run(f: &mut Fake) -> (Result<Installed, Failure>, Vec<String>) {
        let mut heard = vec![];
        let mut front = |p: &Progress<'_>| heard.push(std::format!("{:?} {:?}", p.step, p.state));
        let result = read_release(f, DEFAULT_RELEASE, &mut front)
            .and_then(|tar| install(f, 0, &tar, &mut front));
        (result, heard)
    }

    #[test]
    fn a_step_request_is_the_kernels_layout() {
        let p = Progress {
            step: Step::Esp,
            state: State::Failed,
            disk: Some(1),
            error: 87,
            text: "ab",
        };
        let r = step_request(&p, 1, 16);
        assert_eq!(r.len(), 44);
        let at = |i: usize| u32::from_le_bytes(r[i..i + 4].try_into().unwrap());
        assert_eq!((at(0), at(4), at(16), at(20), at(24), at(28), at(32)), (1, 16, 5, 3, 1, 87, 2));
        assert_eq!(&r[40..], &[b'a', 0, b'b', 0]);
        // No disk is -1; a long text is cut to what the kernel takes.
        let long = "x".repeat(STEP_TEXT + 10);
        let r = step_request(&Progress { disk: None, text: &long, ..p }, 1, 16);
        assert_eq!(at(24), 1);
        assert_eq!(i32::from_le_bytes(r[24..28].try_into().unwrap()), -1);
        assert_eq!(r.len(), 40 + 2 * STEP_TEXT);
        // Guids are version 4, and differ by their salt.
        let (a, b) = (guid_from(5, 1), guid_from(5, 2));
        assert_ne!(a, b);
        assert_eq!((a[7] >> 4, a[8] >> 6), (4, 2));
    }

    #[test]
    fn the_plan_leaves_c_the_rest_in_whole_mib() {
        // 512 MiB: C: from 257 MiB to the usable end (512 MiB less the
        // backup table's 34 sectors), rounded down to a MiB.
        assert_eq!(Plan::for_disk(512 << 20), Ok(Plan { c_start: 257 << 20, c_size: 254 << 20 }));
        assert_eq!(Plan::for_disk(300 << 20), Err(322));
        assert_eq!(Plan::for_disk(0), Err(322));
    }

    #[test]
    fn the_steps_come_in_order_to_both_listeners() {
        let mut f = machine();
        let (result, heard) = run(&mut f);
        assert_eq!(result, Ok(Installed { disk: 0, c_mib: 254, files: 2 }));
        let want = [
            "Release Started",
            "Release Done",
            "Partition Started",
            "Partition Done",
            "Esp Started",
            "Esp Done",
            "Flush Started",
            "Flush Done",
            "Done Done",
        ];
        assert_eq!(heard, want);
        // The system heard the same steps, with their words.
        assert_eq!(f.notes.len(), want.len());
        assert_eq!(f.notes[1], "Release Done release C:\\gala\\release.tar: 2 files, 0 MiB");
        assert_eq!(
            f.notes[3],
            "Partition Done disk partitioned: EFI system partition 256 MiB, gala's C: 254 MiB"
        );
        assert!(f.notes[5].starts_with("Esp Done EFI system partition written: FAT32, 2 files, "));
        assert_eq!(
            f.notes[8],
            "Done Done done: disk 0 boots gala; C: (254 MiB) is formatted at its first boot"
        );
        // The IOCTLs in Windows' order, the partition then the disk flushed.
        assert_eq!(
            f.calls,
            [
                IOCTL_DISK_GET_LENGTH_INFO,
                IOCTL_DISK_CREATE_DISK,
                IOCTL_DISK_SET_DRIVE_LAYOUT_EX,
                IOCTL_DISK_UPDATE_PROPERTIES
            ]
        );
        assert_eq!(f.flushed, [esp_path(0), disk_path(0)]);
        // The layout: the EFI system partition at 1 MiB, C: after it.
        let l = f.layout_set.unwrap();
        assert_eq!(u32::from_le_bytes(l[4..8].try_into().unwrap()), 2);
        assert_eq!(&l[48 + 32..48 + 48], &ESP_TYPE);
        assert_eq!(u64::from_le_bytes(l[48 + 8..48 + 16].try_into().unwrap()), 1 << 20);
        assert_eq!(&l[192 + 32..192 + 48], &GALA_C_TYPE);
        assert_eq!(u64::from_le_bytes(l[192 + 16..192 + 24].try_into().unwrap()), 254 << 20);
        // The partition holds FAT32 with the release's files.
        let mut image = vec![0u8; ESP_SIZE as usize];
        for (sector, data) in &f.esp {
            let at = *sector as usize * 512;
            image[at..at + data.len()].copy_from_slice(data);
        }
        let files = crate::fat32::tests::read(&image);
        assert_eq!(files["EFI/BOOT/BOOTX64.EFI"], b"efi");
        assert_eq!(files["boot/kernel"], b"gala!");
    }

    #[test]
    fn a_failure_names_its_step_and_stops_there() {
        let mut f = machine();
        f.failing = Some((IOCTL_DISK_SET_DRIVE_LAYOUT_EX, 19));
        let (result, heard) = run(&mut f);
        let failure = result.unwrap_err();
        assert_eq!(failure.step, Step::Partition);
        assert_eq!((failure.exit, failure.error), (EXIT_FAILED, 19));
        assert_eq!(failure.message, "writing the partitions failed (error 19)");
        assert_eq!(heard.last().unwrap(), "Partition Failed");
        assert!(f.esp.is_empty(), "nothing after the failed step");
        assert_eq!(
            f.notes.last().unwrap(),
            "Partition Failed writing the partitions failed (error 19)"
        );
    }

    #[test]
    fn a_small_disk_a_missing_release_and_no_administrator_are_said() {
        let mut f = machine();
        f.disks.insert(0, 200 << 20);
        let failure = run(&mut f).0.unwrap_err();
        assert_eq!(failure.message, "the disk (200 MiB) is too small: gala needs 322 MiB");
        assert_eq!(f.calls, [IOCTL_DISK_GET_LENGTH_INFO], "nothing written");

        let mut f = machine();
        f.release = None;
        let failure = run(&mut f).0.unwrap_err();
        assert_eq!((failure.step, failure.exit), (Step::Release, EXIT_FAILED));
        assert_eq!(failure.message, "cannot read C:\\gala\\release.tar (error 2)");

        let mut f = machine();
        f.denied = true;
        let failure = run(&mut f).0.unwrap_err();
        assert_eq!((failure.step, failure.exit), (Step::Partition, EXIT_ADMIN));
        assert_eq!(failure.message, "the disk needs an administrator");

        let mut f = machine();
        f.release = Some(vec![1u8; 512]);
        let failure = run(&mut f).0.unwrap_err();
        assert_eq!(
            failure.message,
            "C:\\gala\\release.tar is not a release tar (a damaged header)"
        );
    }
}
