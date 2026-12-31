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
//! flushes the disk; [`Step::BootEntry`], after a free-space install
//! whose loader could not take the firmware's removable-media path,
//! makes the firmware's boot entry for it (`crate::bootentry`);
//! [`Step::Done`] says what the disk now is. C: is not written: the first
//! boot from the disk formats it.
//!
//! On a machine whose firmware is BIOS ([`Platform::firmware`]) an erased
//! disk gets a third partition, a BIOS boot partition in the gap before
//! 1 MiB, and [`Step::BiosBoot`] writes Limine's BIOS boot code from the
//! release (`boot/limine/limine-bios-hdd.bin`): its second stage into
//! that partition, its first stage into sector 0 with the protective
//! MBR's table kept and the second stage's place written in, as Limine's
//! `bios-install` does ([`bios_boot_sector`]). The EFI system partition
//! is written as on UEFI, so the disk boots by either firmware.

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
/// The BIOS boot partition (Limine's second stage) on a disk installed
/// on a BIOS machine: the gap between the GPT's first usable sector (34,
/// with 128 entries) and the EFI system partition at 1 MiB, 1007 KiB.
pub const BIOS_BOOT_FIRST: u64 = 34;
pub const BIOS_BOOT_LAST: u64 = ESP_START / 512 - 1;
/// {21686148-6449-6E6F-744E-656564454649}, whose bytes spell
/// "Hah!IdontNeedEFI": a BIOS boot partition.
pub const BIOS_BOOT_TYPE: [u8; 16] = *b"Hah!IdontNeedEFI";
/// Limine's BIOS boot code in a release: its first stage (one sector)
/// then its second (Limine's `limine-bios-hdd.bin`, which its
/// `bios-install` carries built in), and the stage the second loads,
/// which must be in a partition Limine reads (the EFI system partition's
/// `boot/limine/`).
pub const BIOS_CODE: &str = "boot/limine/limine-bios-hdd.bin";
pub const BIOS_LOADER: &str = "boot/limine/limine-bios.sys";
/// Where in the first stage the second stage's byte offset on the disk
/// goes (a u64, little-endian; Limine's `bios-install`).
const STAGE2_POINTER: usize = 0x1a4;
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
    /// The firmware's boot entry for gala's loader, made after a
    /// free-space install whose loader is not at the removable-media path
    /// (`crate::bootentry`). Failed is not the install's failure: the
    /// disk holds gala, which the firmware does not boot.
    BootEntry = 11,
    /// Limine's BIOS boot code written (sector 0 and the BIOS boot
    /// partition), on a BIOS machine.
    BiosBoot = 12,
}

impl Step {
    /// The steps an install goes through, in order (what a progress view
    /// lists).
    pub const INSTALL: [Step; 4] = [Step::Release, Step::Partition, Step::Esp, Step::Flush];
    /// The same on a BIOS machine (the boot code after the EFI system
    /// partition).
    pub const INSTALL_BIOS: [Step; 5] =
        [Step::Release, Step::Partition, Step::Esp, Step::BiosBoot, Step::Flush];

    /// The steps an install goes through on a machine with `firmware`.
    pub fn install(firmware: Firmware) -> &'static [Step] {
        match firmware {
            Firmware::Uefi => &Step::INSTALL,
            Firmware::Bios => &Step::INSTALL_BIOS,
        }
    }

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
            Step::BootEntry => "Creating the firmware's boot entry",
            Step::BiosBoot => "Writing the BIOS boot code",
        }
    }
}

/// What started the machine (GetFirmwareType's answer): what boots an
/// installed disk.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Firmware {
    #[default]
    Uefi,
    Bios,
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
/// (GetLastError's). Its firmware variables are where the boot entry
/// goes.
pub trait Platform: crate::bootentry::Variables {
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
    /// Reads whole sectors into `buf` from sector `sector`.
    fn read_at(&mut self, h: Self::Handle, sector: u64, buf: &mut [u8]) -> Result<(), u32>;
    /// Writes `data` (whole sectors) at sector `sector`.
    fn write_at(&mut self, h: Self::Handle, sector: u64, data: &[u8]) -> Result<(), u32>;
    fn flush(&mut self, h: Self::Handle) -> Result<(), u32>;
    fn close(&mut self, h: Self::Handle);
    /// A new GUID (version 4); `salt` tells apart those made together.
    fn guid(&mut self, salt: u64) -> [u8; 16];
    /// Says `p` to the system (gala's log and event stream).
    fn note(&mut self, p: &Progress<'_>);
    /// What firmware started the machine.
    fn firmware(&mut self) -> Firmware;
    /// Restarts the machine (an unattended install's `reboot = yes`).
    /// On gala it does not return; Err is why it cannot.
    fn restart(&mut self) -> Result<(), u32>;
}

/// `\\.\PhysicalDrive<disk>`.
pub fn disk_path(disk: u32) -> String {
    format!("\\\\.\\PhysicalDrive{disk}")
}

/// Partition `n` of `disk` as a device (the EFI system partition, to
/// write its volume).
pub fn partition_path(disk: u32, n: u32) -> String {
    format!("\\\\?\\GLOBALROOT\\Device\\Harddisk{disk}\\Partition{n}")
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

/// What an install left: C:'s size and partition, the files in the EFI
/// system partition and its number, whether the firmware's
/// removable-media path (`EFI/BOOT/BOOTX64.EFI`, or BOOTAA64.EFI) is
/// gala's loader, so that the disk boots gala with no boot entry, and
/// the firmware boot entry made when it is not (`Boot####`'s number), and
/// on a BIOS machine the BIOS boot partition holding Limine's second
/// stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Installed {
    pub disk: u32,
    pub c_mib: u64,
    pub files: usize,
    pub esp: u32,
    pub c: u32,
    pub boots: bool,
    pub entry: Option<u16>,
    pub bios: Option<u32>,
}

/// How an install takes the disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// The whole disk: a new GPT, everything on it lost.
    Erase,
    /// Into free space, every partition and its data kept: the largest
    /// free run, or the free space from this byte offset (a MiB) to the
    /// end of the run that holds it.
    FreeSpace(Option<u64>),
}

/// Where a free-space install puts gala's EFI system partition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EspPlan {
    /// A new one at the start of the free space.
    New { start: u64, size: u64 },
    /// The disk's own (its number now): gala's files go into its volume.
    Existing { number: u32, start: u64, length: u64, id: [u8; 16] },
}

/// A free-space install's layout: the free space it takes, the EFI
/// system partition, C: after it, and the partitions kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FreePlan {
    pub run: crate::layout::Run,
    pub esp: EspPlan,
    pub c_start: u64,
    pub c_size: u64,
    pub kept: usize,
}

impl FreePlan {
    /// What it does, for a person choosing it: "gala's EFI system
    /// partition (256 MiB) and C: (190 MiB) into the free space at 33
    /// MiB; the 2 partitions there are kept".
    pub fn text(&self) -> String {
        let kept = match self.kept {
            1 => String::from("the 1 partition there is kept"),
            n => format!("the {n} partitions there are kept"),
        };
        match self.esp {
            EspPlan::New { size, .. } => format!(
                "gala's EFI system partition ({} MiB) and C: ({} MiB) into the free space at {} \
                 MiB; {kept}",
                size / MIB,
                self.c_size / MIB,
                self.run.start / MIB
            ),
            EspPlan::Existing { number, .. } => format!(
                "gala's files into the EFI system partition there (partition {number}) and C: \
                 ({} MiB) into the free space at {} MiB; {kept}",
                self.c_size / MIB,
                self.run.start / MIB
            ),
        }
    }
}

/// Why gala does not go into a disk's free space on a BIOS machine, in a
/// refusal's words.
pub fn bios_free_space_refusal(disk: u32) -> String {
    format!(
        "this machine starts by BIOS, which boots the code in a disk's first sector: gala goes \
         onto a BIOS machine's disk by erasing it, as installing beside what is on disk {disk} \
         would replace its boot code (into free space is for UEFI machines); nothing written"
    )
}

/// Limine's BIOS boot code in the release's `entries` ([`BIOS_CODE`]),
/// checked: a first stage with the boot signature and a second that fits
/// the BIOS boot partition, and the stage it loads ([`BIOS_LOADER`])
/// there too. Err: why the release cannot boot a BIOS machine.
pub fn bios_code<'t>(entries: &[crate::tar::Entry<'t>]) -> Result<&'t [u8], String> {
    // At its path in the tree, or in its release directory (`installed`).
    let find = |path: &str| {
        entries
            .iter()
            .find(|e| {
                e.path.as_str() == path
                    || e.path
                        .strip_prefix(RELEASES_DIR)
                        .and_then(|r| r.split_once('/'))
                        .is_some_and(|(n, rest)| {
                            n.bytes().all(|b| b.is_ascii_digit()) && rest == path
                        })
            })
            .map(|e| e.data)
    };
    let room = (BIOS_BOOT_LAST - BIOS_BOOT_FIRST + 1) * 512;
    match (find(BIOS_CODE), find(BIOS_LOADER)) {
        (None, _) => Err(format!(
            "this machine starts by BIOS and the release has no BIOS boot code ({BIOS_CODE}): \
             it boots UEFI machines only; nothing written"
        )),
        (_, None) => Err(format!(
            "this machine starts by BIOS and the release has no {BIOS_LOADER}, which Limine's \
             BIOS boot code loads; nothing written"
        )),
        (Some(code), Some(_)) => {
            if code.len() <= 512 || code[510..512] != [0x55, 0xaa] {
                return Err(format!(
                    "the release's {BIOS_CODE} ({} bytes) is not Limine's BIOS boot code (no \
                     boot sector); nothing written",
                    code.len()
                ));
            }
            if (code.len() - 512) as u64 > room {
                return Err(format!(
                    "the release's {BIOS_CODE} needs {} bytes after its first sector: the BIOS \
                     boot partition holds {room}; nothing written",
                    code.len() - 512
                ));
            }
            Ok(code)
        }
    }
}

/// The disk's sector 0 with Limine's first stage (`code`'s first sector)
/// in place of the boot code in `current`: the second stage's byte offset
/// on the disk (`stage2`) written in at 0x1a4, and kept from `current`
/// the bytes Limine's `bios-install` keeps: the 6 at 218 (a disk
/// timestamp some systems write there) and the 70 from 440 (the disk
/// signature and the partition table, here the GPT's protective entry).
pub fn bios_boot_sector(code: &[u8], current: &[u8; 512], stage2: u64) -> [u8; 512] {
    let mut s = [0u8; 512];
    s.copy_from_slice(&code[..512]);
    s[STAGE2_POINTER..STAGE2_POINTER + 8].copy_from_slice(&stage2.to_le_bytes());
    s[218..224].copy_from_slice(&current[218..224]);
    s[440..510].copy_from_slice(&current[440..510]);
    s
}

/// The plural of a count of partitions: "1 partition", "2 partitions".
fn partitions(n: usize) -> String {
    format!("{n} partition{}", if n == 1 { "" } else { "s" })
}

/// Lays gala into the free space of disk `disk` (its `layout`): the
/// largest free run, or the free space from `at`. Err: why it cannot (an
/// MBR or no table, gala's C: there already, no such free space, too
/// little of it), in words that end "nothing written".
pub fn plan_free(
    layout: &crate::layout::Layout,
    disk: u32,
    at: Option<u64>,
) -> Result<FreePlan, String> {
    use crate::layout::{STYLE_MBR, STYLE_RAW};
    match layout.style {
        STYLE_GPT => {}
        STYLE_MBR => {
            return Err(format!(
                "disk {disk} has an MBR partition table: gala writes GPT tables only (writing MBR \
                 tables is not done yet); nothing written"
            ));
        }
        STYLE_RAW => {
            return Err(format!(
                "disk {disk} has no partition table, so nothing on it is known to be free (it may \
                 hold a volume without one): erase it to give gala the whole disk; nothing written"
            ));
        }
        other => {
            return Err(format!(
                "disk {disk} has a partition table of style {other}; nothing written"
            ));
        }
    }
    if let Some(c) = layout.gala_c() {
        return Err(format!(
            "disk {disk} holds gala's C: already (partition {}); nothing written",
            c.number
        ));
    }
    let run = match at {
        Some(at) => layout.free_from(at).ok_or_else(|| {
            format!(
                "no free space at {} MiB on disk {disk} (its free space: {}); nothing written",
                at / MIB,
                layout.free_text()
            )
        })?,
        None => layout.largest_free().ok_or_else(|| {
            format!(
                "disk {disk} has no free space (its partitions fill it); gala needs {} MiB; \
                 nothing written",
                (if layout.esp().is_some() { MIN_C } else { ESP_SIZE + MIN_C }) / MIB
            )
        })?,
    };
    let kept = layout.partitions.len();
    let (esp, c_start, need, what) = match layout.esp() {
        Some(e) => (
            EspPlan::Existing { number: e.number, start: e.start, length: e.length, id: e.id },
            run.start,
            MIN_C,
            format!(
                "C: of at least {} MiB; its files go into the EFI system partition there",
                MIN_C / MIB
            ),
        ),
        None => (
            EspPlan::New { start: run.start, size: ESP_SIZE },
            run.start + ESP_SIZE,
            ESP_SIZE + MIN_C,
            format!(
                "an EFI system partition of {} MiB and C: of at least {} MiB",
                ESP_SIZE / MIB,
                MIN_C / MIB
            ),
        ),
    };
    if run.length < need {
        return Err(format!(
            "the free space ({}) is too small: gala needs {} MiB ({what}); nothing written",
            run.text(),
            need / MIB
        ));
    }
    Ok(FreePlan { run, esp, c_start, c_size: (run.end() - c_start) / MIB * MIB, kept })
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

/// The text of the confirmation asked before `d` is erased, or before
/// gala goes into its free space.
pub fn confirm_text(d: &disks::Disk, mode: Mode) -> String {
    match mode {
        Mode::Erase => format!("disk {} ({}) will be erased, all of it", d.n, d.size_and_model()),
        Mode::FreeSpace(at) => match d.free_plan(at) {
            Ok(plan) => format!("disk {} ({}): {}", d.n, d.size_and_model(), plan.text()),
            Err(why) => format!("disk {} ({}): {why}", d.n, d.size_and_model()),
        },
    }
}

/// Installs the release `tar` (read by [`read_release`]) onto disk
/// `disk`, the whole of it or into its free space (`mode`): partitions
/// it, writes the EFI system partition, flushes. Each step is reported as
/// it starts and as it ends.
pub fn install<P: Platform>(
    p: &mut P,
    disk: u32,
    tar: &[u8],
    mode: Mode,
    front: &mut dyn FnMut(&Progress<'_>),
) -> Result<Installed, Failure> {
    let mut r = Reporter { platform: p, front, disk: Some(disk) };
    let entries = crate::tar::entries(tar).map_err(|_| {
        r.fail(Step::Release, EXIT_FAILED, 0, String::from("the release is not a tar"))
    })?;
    let entries = installed(entries);
    let firmware = r.platform.firmware();
    let what = match mode {
        Mode::Erase if firmware == Firmware::Bios => format!(
            "disk {disk}: a GPT with an EFI system partition, gala's C: and a BIOS boot \
             partition, and Limine's BIOS boot code (this machine starts by BIOS)"
        ),
        Mode::Erase => format!("disk {disk}: a GPT with an EFI system partition and gala's C:"),
        Mode::FreeSpace(None) => format!(
            "disk {disk}: gala's EFI system partition and C: into its largest free space, its \
             partitions kept"
        ),
        Mode::FreeSpace(Some(at)) => format!(
            "disk {disk}: gala's EFI system partition and C: into its free space at {} MiB, its \
             partitions kept",
            at / MIB
        ),
    };
    r.say(Step::Partition, State::Started, 0, &what);
    // A BIOS machine: the release's boot code checked before anything is
    // written; into free space refused.
    let bios = match (firmware, mode) {
        (Firmware::Uefi, _) => None,
        (Firmware::Bios, Mode::FreeSpace(_)) => {
            return Err(r.fail(Step::Partition, EXIT_FAILED, 0, bios_free_space_refusal(disk)));
        }
        (Firmware::Bios, Mode::Erase) => match bios_code(&entries) {
            Ok(code) => Some(code),
            Err(why) => return Err(r.fail(Step::Partition, EXIT_FAILED, 0, why)),
        },
    };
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
    let result = match mode {
        Mode::Erase => install_open(&mut r, h, disk, &entries, bios),
        Mode::FreeSpace(at) => install_free(&mut r, h, disk, &entries, at),
    };
    r.platform.close(h);
    let installed = result?;
    let text = match mode {
        Mode::Erase => match installed.bios {
            Some(n) => format!(
                "done: disk {disk} boots gala by BIOS (Limine's boot code in its first sector and \
                 partition {n}) and by UEFI; C: ({} MiB) is formatted at its first boot",
                installed.c_mib
            ),
            None => format!(
                "done: disk {disk} boots gala; C: ({} MiB) is formatted at its first boot",
                installed.c_mib
            ),
        },
        Mode::FreeSpace(_) if installed.boots => format!(
            "done: disk {disk} boots gala (its loader at the firmware's removable-media path on \
             partition {}); C: ({} MiB, partition {}) is formatted at its first boot",
            installed.esp, installed.c_mib, installed.c
        ),
        Mode::FreeSpace(_) => match installed.entry {
            Some(n) => format!(
                "done: disk {disk} boots gala through the firmware's boot entry {} (first in its \
                 boot order), which names gala's loader in {} on partition {}: the \
                 removable-media path there is another system's loader and was kept; C: ({} MiB, \
                 partition {}) is formatted at its first boot",
                crate::bootentry::boot_name(n),
                OWN_LOADER_DIR,
                installed.esp,
                installed.c_mib,
                installed.c
            ),
            None => format!(
                "done: gala is on disk {disk}, but the firmware's removable-media path on \
                 partition {} is another system's loader and was kept: gala's loader is {}, which \
                 boots only once a firmware boot entry names it (making one failed, as said \
                 above); C: ({} MiB, partition {}) is formatted at its first boot",
                installed.esp, OWN_LOADER_DIR, installed.c_mib, installed.c
            ),
        },
    };
    r.say(Step::Done, State::Done, 0, &text);
    Ok(installed)
}

/// Where gala's loader goes in an EFI system partition whose
/// removable-media path (`EFI/BOOT/`) holds another system's.
pub const OWN_LOADER_DIR: &str = "EFI/gala/";
const REMOVABLE_DIR: &str = "EFI/BOOT/";

/// A step that failed with Windows error `e` while doing `what`.
fn failed<P: Platform>(r: &mut Reporter<'_, P>, step: Step, what: &str, e: u32) -> Failure {
    r.fail(step, EXIT_FAILED, e, format!("{what} failed (error {e})"))
}

/// A partition's sectors through the platform (`fatadd`'s reads and
/// writes of an existing EFI system partition).
struct PartitionSectors<'a, P: Platform> {
    platform: &'a mut P,
    h: P::Handle,
}

impl<P: Platform> crate::fatadd::Sectors for PartitionSectors<'_, P> {
    type Error = u32;
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> Result<(), u32> {
        self.platform.read_at(self.h, sector, buf)
    }
    fn write(&mut self, sector: u64, data: &[u8]) -> Result<(), u32> {
        self.platform.write_at(self.h, sector, data)
    }
}

/// Where a release keeps an installed disk's own Limine files (xtask's
/// `trust::DISK_DIR`): its config, which leaves the boot files to the
/// kernel (read from the EFI system partition when used, not loaded:
/// ARCHITECTURE "The boot volume"), and the BIOS stage enrolled with it.
pub const DISK_DIR: &str = "boot/limine/disk/";

/// Where an installed disk keeps each release (`/gala/<release>/`).
pub const RELEASES_DIR: &str = "gala/";

/// The release a disk config (an installed disk's `limine.conf`) names
/// files of: the `<n>` of its first `boot():/gala/<n>/`.
pub fn release_named(config: &[u8]) -> Option<u64> {
    let text = core::str::from_utf8(config).ok()?;
    let (_, rest) = text.split_once("boot():/gala/")?;
    let (n, _) = rest.split_once('/')?;
    n.parse().ok()
}

/// The release's files as an installed disk has them. A release whose
/// disk config ([`DISK_DIR`]`limine.conf`) names a release directory:
/// every file of its tree in `gala/<release>/` (where its config finds
/// them, and where a later release goes beside it: the kernel's
/// `fs::release`), and the loader's directories holding copies of the
/// loader and the config sealed with it (`EFI/BOOT/` the UEFI loader
/// with the config beside it, which Limine reads first; `boot/limine/`
/// the BIOS stage and the config). Else (an unsigned build): those in
/// [`DISK_DIR`] in place of their namesakes in `boot/limine/` (the CD's
/// config and BIOS stage), and not in their own directory.
pub fn installed(entries: Vec<crate::tar::Entry<'_>>) -> Vec<crate::tar::Entry<'_>> {
    let conf = format!("{DISK_DIR}limine.conf");
    let release = entries.iter().find(|e| e.path == conf).and_then(|e| release_named(e.data));
    if let Some(n) = release {
        let find = |p: &str| entries.iter().find(|e| e.path == p).map(|e| e.data);
        let mut copies = Vec::new();
        for efi in ["EFI/BOOT/BOOTX64.EFI", "EFI/BOOT/BOOTAA64.EFI"] {
            if let Some(d) = find(efi) {
                copies.push((String::from(efi), d));
            }
        }
        if let Some(c) = find(&conf) {
            copies.push((String::from("EFI/BOOT/limine.conf"), c));
            if let Some(b) = find(&format!("{DISK_DIR}limine-bios.sys")) {
                copies.push((String::from(BIOS_LOADER), b));
            }
            copies.push((String::from("boot/limine/limine.conf"), c));
        }
        let mut out: Vec<crate::tar::Entry<'_>> = entries
            .iter()
            .map(|e| crate::tar::Entry {
                path: format!("{RELEASES_DIR}{n}/{}", e.path),
                data: e.data,
            })
            .collect();
        out.extend(copies.into_iter().map(|(path, data)| crate::tar::Entry { path, data }));
        return out;
    }
    let disk: Vec<String> = entries
        .iter()
        .filter_map(|e| e.path.strip_prefix(DISK_DIR))
        .filter(|name| !name.is_empty() && !name.contains('/'))
        .map(String::from)
        .collect();
    entries
        .into_iter()
        .filter(|e| {
            let replaced =
                e.path.strip_prefix("boot/limine/").is_some_and(|n| disk.iter().any(|d| d == n));
            !replaced && e.path.trim_end_matches('/') != DISK_DIR.trim_end_matches('/')
        })
        .map(|e| match e.path.strip_prefix(DISK_DIR) {
            Some(name) => crate::tar::Entry { path: format!("boot/limine/{name}"), data: e.data },
            None => e,
        })
        .collect()
}

/// The release's files by the paths they take in an EFI system partition,
/// and whether the removable-media path is gala's loader.
type EspFiles<'t> = (Vec<(String, &'t [u8])>, bool);

/// The release's files as they go into an existing EFI system partition:
/// each at its own path, but a loader in the removable-media directory
/// (`EFI/BOOT/`) that is there already goes into gala's own
/// (`EFI/gala/`) instead. Also whether the removable-media path is
/// gala's.
fn esp_files<'t, P: Platform>(
    volume: &crate::fatadd::Volume,
    sectors: &mut PartitionSectors<'_, P>,
    entries: &'t [crate::tar::Entry<'t>],
) -> Result<EspFiles<'t>, crate::fatadd::Error<u32>> {
    let mut files = Vec::new();
    files.try_reserve_exact(entries.len()).map_err(|_| crate::fatadd::Error::NoMemory)?;
    let mut boots = true;
    for e in entries {
        let path = e.path.as_str();
        let removable = path.len() > REMOVABLE_DIR.len()
            && path[..REMOVABLE_DIR.len()].eq_ignore_ascii_case(REMOVABLE_DIR);
        if removable && volume.lookup(sectors, path)?.is_some() {
            boots = false;
            files.push((format!("{OWN_LOADER_DIR}{}", &path[REMOVABLE_DIR.len()..]), e.data));
        } else {
            files.push((String::from(path), e.data));
        }
    }
    Ok((files, boots))
}

/// Why an existing EFI system partition (partition `n`) cannot take
/// gala's files, in a refusal's words.
fn esp_refusal(n: u32, e: crate::fatadd::Error<u32>) -> (u32, String) {
    use crate::fatadd::Error;
    match e {
        Error::NotFat32(why) => (
            0,
            format!(
                "the EFI system partition (partition {n}) is not a FAT32 volume gala can add to: \
                 {why}; nothing written"
            ),
        ),
        Error::Exists(path) => (
            0,
            format!(
                "the EFI system partition (partition {n}) holds {path} already: gala does not \
                 overwrite another system's files; nothing written"
            ),
        ),
        Error::Full { free, need } => (
            0,
            format!(
                "the EFI system partition (partition {n}) has {} MiB free: gala's files need {} \
                 MiB; nothing written",
                free / MIB,
                need.div_ceil(MIB)
            ),
        ),
        Error::BadPath => (0, String::from("the release has a path twice or an empty one")),
        Error::NoMemory => (
            ERROR_NOT_ENOUGH_MEMORY,
            format!("no memory to read the EFI system partition (partition {n})"),
        ),
        Error::Io(e) => {
            (e, format!("reading the EFI system partition (partition {n}) failed (error {e})"))
        }
    }
}

/// The disk's layout (IOCTL_DISK_GET_DRIVE_LAYOUT_EX).
fn read_layout<P: Platform>(
    r: &mut Reporter<'_, P>,
    h: P::Handle,
    step: Step,
) -> Result<crate::layout::Layout, Failure> {
    let room = LAYOUT_HEADER + PARTITION * crate::layout::MAX_PARTITIONS;
    let mut buf = Vec::new();
    if buf.try_reserve_exact(room).is_err() {
        return Err(failed(r, step, "reading the partitions", ERROR_NOT_ENOUGH_MEMORY));
    }
    buf.resize(room, 0);
    let got = match r.platform.control(h, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, &[], &mut buf) {
        Ok(n) => n as usize,
        Err(e) => return Err(failed(r, step, "reading the partitions", e)),
    };
    match crate::layout::Layout::parse(&buf[..got.min(room)]) {
        Some(l) => Ok(l),
        None => Err(failed(r, step, "reading the partitions", ERROR_NOT_ENOUGH_MEMORY)),
    }
}

/// A free-space install on the open disk `h`: the layout read and
/// planned (refused with nothing written when the free space, the table
/// or an existing EFI system partition will not do), the partitions
/// there given back unchanged with gala's added, then the EFI system
/// partition's files (a new volume, or added to the one there).
fn install_free<P: Platform>(
    r: &mut Reporter<'_, P>,
    h: P::Handle,
    disk: u32,
    entries: &[crate::tar::Entry<'_>],
    at: Option<u64>,
) -> Result<Installed, Failure> {
    let layout = read_layout(r, h, Step::Partition)?;
    let plan =
        plan_free(&layout, disk, at).map_err(|why| r.fail(Step::Partition, EXIT_FAILED, 0, why))?;
    // An EFI system partition there: checked before the table is
    // written, so that one that will not take gala's files is refused
    // with nothing written.
    if let EspPlan::Existing { number, length, .. } = plan.esp {
        let esp = match r.platform.open(&partition_path(disk, number)) {
            Ok(e) => e,
            Err(e) => {
                return Err(failed(r, Step::Partition, "opening the EFI system partition", e));
            }
        };
        let checked = {
            let mut sectors = PartitionSectors { platform: &mut *r.platform, h: esp };
            crate::fatadd::Volume::open(&mut sectors, length / 512).and_then(|v| {
                let (files, _) = esp_files(&v, &mut sectors, entries)?;
                let list: Vec<(&str, &[u8])> =
                    files.iter().map(|(p, d)| (p.as_str(), *d)).collect();
                v.plan(&mut sectors, &list).map(|_| ())
            })
        };
        r.platform.close(esp);
        if let Err(e) = checked {
            let (error, why) = esp_refusal(number, e);
            return Err(r.fail(Step::Partition, EXIT_FAILED, error, why));
        }
    }

    // The table: every partition there as the disk gave it, then gala's.
    let ids = [r.platform.guid(2), r.platform.guid(3)];
    // (first byte and length, type, id, name)
    type New<'n> = ((u64, u64), &'n [u8; 16], [u8; 16], &'n str);
    let mut new: Vec<New<'_>> = Vec::new();
    if let EspPlan::New { start, size } = plan.esp {
        new.push(((start, size), &ESP_TYPE, ids[0], "EFI system partition"));
    }
    new.push(((plan.c_start, plan.c_size), &GALA_C_TYPE, ids[1], "gala C:"));
    let count = layout.partitions.len() + new.len();
    let mut set = Vec::new();
    if set.try_reserve_exact(LAYOUT_HEADER + count * PARTITION).is_err() {
        return Err(failed(
            r,
            Step::Partition,
            "laying out the partitions",
            ERROR_NOT_ENOUGH_MEMORY,
        ));
    }
    set.resize(LAYOUT_HEADER + count * PARTITION, 0);
    set[0..4].copy_from_slice(&STYLE_GPT.to_le_bytes());
    set[4..8].copy_from_slice(&(count as u32).to_le_bytes());
    set[8..24].copy_from_slice(&layout.disk_id);
    set[24..32].copy_from_slice(&layout.usable_start.to_le_bytes());
    set[32..40].copy_from_slice(&layout.usable_length.to_le_bytes());
    set[40..44].copy_from_slice(&layout.max_partitions.to_le_bytes());
    for (i, e) in layout.partitions.iter().enumerate() {
        set[LAYOUT_HEADER + i * PARTITION..LAYOUT_HEADER + (i + 1) * PARTITION]
            .copy_from_slice(&e.raw);
    }
    for (k, (range, kind, id, name)) in new.iter().enumerate() {
        let at = LAYOUT_HEADER + (layout.partitions.len() + k) * PARTITION;
        put_partition(&mut set, at, *range, kind, *id, name);
    }
    if let Err(e) = r.platform.control(h, IOCTL_DISK_SET_DRIVE_LAYOUT_EX, &set, &mut []) {
        return Err(failed(r, Step::Partition, "writing the partitions", e));
    }
    if let Err(e) = r.platform.control(h, IOCTL_DISK_UPDATE_PROPERTIES, &[], &mut []) {
        return Err(failed(r, Step::Partition, "updating the partitions", e));
    }
    // The numbers are the system's: read back, by the partitions' ids.
    let now = read_layout(r, h, Step::Partition)?;
    let number_of = |id: &[u8; 16]| now.partitions.iter().find(|p| &p.id == id).map(|p| p.number);
    let esp_id = match plan.esp {
        EspPlan::New { .. } => ids[0],
        EspPlan::Existing { id, .. } => id,
    };
    let (Some(esp_n), Some(c_n)) = (number_of(&esp_id), number_of(&ids[1])) else {
        return Err(r.fail(
            Step::Partition,
            EXIT_FAILED,
            0,
            String::from("the partitions written are not in the disk's layout read back"),
        ));
    };
    let kept = partitions(plan.kept);
    let text = match plan.esp {
        EspPlan::New { size, .. } => format!(
            "disk partitioned: {kept} kept; EFI system partition {} MiB (partition {esp_n}) and \
             gala's C: {} MiB (partition {c_n}) in the free space at {} MiB",
            size / MIB,
            plan.c_size / MIB,
            plan.run.start / MIB
        ),
        EspPlan::Existing { .. } => format!(
            "disk partitioned: {kept} kept; gala's files go into the EFI system partition there \
             (partition {esp_n}); gala's C: {} MiB (partition {c_n}) in the free space at {} MiB",
            plan.c_size / MIB,
            plan.run.start / MIB
        ),
    };
    r.say(Step::Partition, State::Done, 0, &text);

    let (files, boots) = match plan.esp {
        EspPlan::New { start, size } => {
            let n = write_new_esp(r, disk, esp_n, (start, size), ids[0], entries)?;
            (n, true)
        }
        EspPlan::Existing { length, .. } => add_to_esp(r, disk, esp_n, length, entries)?,
    };
    r.say(Step::Flush, State::Started, 0, "the disk's caches to the medium");
    if let Err(e) = r.platform.flush(h) {
        return Err(failed(r, Step::Flush, "flushing the disk", e));
    }
    r.say(Step::Flush, State::Done, 0, "disk flushed");
    let entry = match plan.esp {
        EspPlan::Existing { start, length, id, .. } if !boots => {
            boot_entry(r, entries, esp_n, start, length, id)
        }
        _ => None,
    };
    Ok(Installed {
        disk,
        c_mib: plan.c_size / MIB,
        files,
        esp: esp_n,
        c: c_n,
        boots,
        entry,
        bios: None,
    })
}

/// The firmware's boot entry for gala's loader in `OWN_LOADER_DIR` of the
/// EFI system partition `n` (`start` and `length` in bytes, GPT
/// partition GUID `id`), reported as Step::BootEntry: its number, or None
/// when it could not be made (said as the step's failure; the install
/// goes on).
fn boot_entry<P: Platform>(
    r: &mut Reporter<'_, P>,
    entries: &[crate::tar::Entry<'_>],
    n: u32,
    start: u64,
    length: u64,
    id: [u8; 16],
) -> Option<u16> {
    // The loader: the release's file in the removable-media directory
    // that names the machine's default (BOOTX64.EFI, BOOTAA64.EFI).
    let loader = entries.iter().find_map(|e| {
        let p = e.path.as_str();
        let name = p.get(REMOVABLE_DIR.len()..)?;
        (p[..REMOVABLE_DIR.len()].eq_ignore_ascii_case(REMOVABLE_DIR)
            && !name.contains('/')
            && name.len() > 4
            && name[name.len() - 4..].eq_ignore_ascii_case(".efi"))
        .then_some(name)
    });
    let Some(loader) = loader else {
        r.say(
            Step::BootEntry,
            State::Failed,
            0,
            "no boot entry made: the release has no loader in EFI/BOOT/",
        );
        return None;
    };
    let path = format!("\\{}{loader}", OWN_LOADER_DIR.replace('/', "\\"));
    r.say(
        Step::BootEntry,
        State::Started,
        0,
        &format!("the firmware's boot entry for {path} on partition {n}"),
    );
    let target = crate::bootentry::Target {
        partition: n,
        start_lba: start / 512,
        size_lba: length / 512,
        guid: id,
        path,
    };
    match crate::bootentry::create(&mut *r.platform, &target) {
        Ok(c) => {
            let name = crate::bootentry::boot_name(c.number);
            let how = if c.reused { "gala's entry there, rewritten" } else { "a new entry" };
            r.say(
                Step::BootEntry,
                State::Done,
                0,
                &format!(
                    "boot entry {name} \"{}\" ({how}) names {} on partition {n}, first of the {} \
                     in BootOrder",
                    crate::bootentry::DESCRIPTION,
                    target.path,
                    c.options
                ),
            );
            Some(c.number)
        }
        Err(refused) => {
            r.say(
                Step::BootEntry,
                State::Failed,
                refused.error,
                &format!("no boot entry made: {}", refused.why),
            );
            None
        }
    }
}

/// Adds the release's files to the existing EFI system partition `n`
/// (`length` bytes): the files added and whether the removable-media
/// path is gala's loader.
fn add_to_esp<P: Platform>(
    r: &mut Reporter<'_, P>,
    disk: u32,
    n: u32,
    length: u64,
    entries: &[crate::tar::Entry<'_>],
) -> Result<(usize, bool), Failure> {
    r.say(
        Step::Esp,
        State::Started,
        0,
        &format!(
            "the release's {} files into the EFI system partition there (partition {n})",
            entries.len()
        ),
    );
    let esp = match r.platform.open(&partition_path(disk, n)) {
        Ok(h) => h,
        Err(e) => return Err(failed(r, Step::Esp, "opening the EFI system partition", e)),
    };
    let done = {
        let mut sectors = PartitionSectors { platform: &mut *r.platform, h: esp };
        crate::fatadd::Volume::open(&mut sectors, length / 512).and_then(|mut v| {
            let (files, boots) = esp_files(&v, &mut sectors, entries)?;
            let list: Vec<(&str, &[u8])> = files.iter().map(|(p, d)| (p.as_str(), *d)).collect();
            let plan = v.plan(&mut sectors, &list)?;
            let (need, free) = plan.bytes(&v);
            let total = u64::from(v.clusters) * u64::from(v.per_cluster) * 512;
            v.commit(&mut sectors, &list, plan)?;
            Ok((files.len(), boots, need, free, total))
        })
    };
    let flushed = done.is_ok().then(|| r.platform.flush(esp));
    r.platform.close(esp);
    let (files, boots, need, free, total) = match done {
        Ok(d) => d,
        Err(e) => {
            let (error, why) = esp_refusal(n, e);
            return Err(r.fail(Step::Esp, EXIT_FAILED, error, why));
        }
    };
    if let Some(Err(e)) = flushed {
        return Err(failed(r, Step::Esp, "flushing the EFI system partition", e));
    }
    let loader = if boots {
        String::from("gala's loader at the removable-media path")
    } else {
        format!("gala's loader in {OWN_LOADER_DIR} (the removable-media path is another system's)")
    };
    r.say(
        Step::Esp,
        State::Done,
        0,
        &format!(
            "EFI system partition written: {files} files added beside its own, {loader}; {} of \
             {} MiB used",
            (total - free + need).div_ceil(MIB),
            total / MIB
        ),
    );
    Ok((files, boots))
}

/// Writes a new FAT32 volume of the release's files into partition `n`
/// (at `start`, `size` bytes): the files written.
fn write_new_esp<P: Platform>(
    r: &mut Reporter<'_, P>,
    disk: u32,
    n: u32,
    (start, size): (u64, u64),
    guid: [u8; 16],
    entries: &[crate::tar::Entry<'_>],
) -> Result<usize, Failure> {
    r.say(
        Step::Esp,
        State::Started,
        0,
        &format!("FAT32 with the release's {} files", entries.len()),
    );
    let esp = match r.platform.open(&partition_path(disk, n)) {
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
        sectors: size / 512,
        hidden: u32::try_from(start / 512).unwrap_or(u32::MAX),
        id: u32::from_le_bytes([guid[0], guid[1], guid[2], guid[3]]),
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
    Ok(files.len())
}

fn install_open<P: Platform>(
    r: &mut Reporter<'_, P>,
    h: P::Handle,
    disk: u32,
    entries: &[crate::tar::Entry<'_>],
    bios: Option<&[u8]>,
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
    let bios_id = bios.map(|_| r.platform.guid(4));
    let (layout, len) = drive_layout(disk_guid, &plan, ids, bios_id);
    if let Err(e) = r.platform.control(h, IOCTL_DISK_SET_DRIVE_LAYOUT_EX, &layout[..len], &mut []) {
        return Err(failed(r, Step::Partition, "writing the partitions", e));
    }
    if let Err(e) = r.platform.control(h, IOCTL_DISK_UPDATE_PROPERTIES, &[], &mut []) {
        return Err(failed(r, Step::Partition, "updating the partitions", e));
    }
    let bios_part = if bios.is_some() {
        format!(
            ", BIOS boot partition {} KiB (partition 3)",
            (BIOS_BOOT_LAST - BIOS_BOOT_FIRST + 1) * 512 / 1024
        )
    } else {
        String::new()
    };
    r.say(
        Step::Partition,
        State::Done,
        0,
        &format!(
            "disk partitioned: EFI system partition {} MiB, gala's C: {} MiB{bios_part}",
            ESP_SIZE / MIB,
            plan.c_size / MIB
        ),
    );

    let files = write_new_esp(r, disk, 1, (ESP_START, ESP_SIZE), disk_guid, entries)?;
    if let Some(code) = bios {
        write_bios_boot(r, h, code)?;
    }

    r.say(Step::Flush, State::Started, 0, "the disk's caches to the medium");
    if let Err(e) = r.platform.flush(h) {
        return Err(failed(r, Step::Flush, "flushing the disk", e));
    }
    r.say(Step::Flush, State::Done, 0, "disk flushed");
    Ok(Installed {
        disk,
        c_mib: plan.c_size / MIB,
        files,
        esp: 1,
        c: 2,
        boots: true,
        entry: None,
        bios: bios.map(|_| 3),
    })
}

/// Writes Limine's BIOS boot code `code` (checked by [`bios_code`]) on
/// the open disk `h` (Step::BiosBoot): the second stage into the BIOS
/// boot partition, then sector 0, read first, with the first stage in
/// place of its boot code ([`bios_boot_sector`]). In that order, so that
/// a write cut short never leaves a first stage pointing at a second
/// that is not there.
fn write_bios_boot<P: Platform>(
    r: &mut Reporter<'_, P>,
    h: P::Handle,
    code: &[u8],
) -> Result<(), Failure> {
    let stage2 = &code[512..];
    r.say(
        Step::BiosBoot,
        State::Started,
        0,
        &format!(
            "Limine's BIOS boot code: its first stage into sector 0, its second ({} bytes) into \
             the BIOS boot partition at sector {BIOS_BOOT_FIRST}",
            stage2.len()
        ),
    );
    let mut padded = Vec::new();
    if padded.try_reserve_exact(stage2.len().div_ceil(512) * 512).is_err() {
        return Err(failed(r, Step::BiosBoot, "laying out the boot code", ERROR_NOT_ENOUGH_MEMORY));
    }
    padded.extend_from_slice(stage2);
    padded.resize(stage2.len().div_ceil(512) * 512, 0);
    if let Err(e) = r.platform.write_at(h, BIOS_BOOT_FIRST, &padded) {
        return Err(failed(r, Step::BiosBoot, "writing the BIOS boot partition", e));
    }
    let mut current = [0u8; 512];
    if let Err(e) = r.platform.read_at(h, 0, &mut current) {
        return Err(failed(r, Step::BiosBoot, "reading sector 0", e));
    }
    let sector = bios_boot_sector(code, &current, BIOS_BOOT_FIRST * 512);
    if let Err(e) = r.platform.write_at(h, 0, &sector) {
        return Err(failed(r, Step::BiosBoot, "writing sector 0", e));
    }
    r.say(
        Step::BiosBoot,
        State::Done,
        0,
        &format!(
            "BIOS boot code written: Limine's first stage in sector 0 (the protective MBR's \
             table kept), its second in partition 3 at sector {BIOS_BOOT_FIRST}; {BIOS_LOADER} \
             and limine.conf in the EFI system partition"
        ),
    );
    Ok(())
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

/// DRIVE_LAYOUT_INFORMATION_EX with the EFI system partition and C:,
/// and with `bios` (its GUID) the BIOS boot partition as the third, in
/// the gap before the first; and how many of its bytes are the layout.
pub fn drive_layout(
    disk_guid: [u8; 16],
    plan: &Plan,
    ids: [[u8; 16]; 2],
    bios: Option<[u8; 16]>,
) -> ([u8; LAYOUT_HEADER + 3 * PARTITION], usize) {
    let mut layout = [0u8; LAYOUT_HEADER + 3 * PARTITION];
    let count: u32 = if bios.is_some() { 3 } else { 2 };
    layout[0..4].copy_from_slice(&STYLE_GPT.to_le_bytes());
    layout[4..8].copy_from_slice(&count.to_le_bytes());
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
    if let Some(id) = bios {
        put_partition(
            &mut layout,
            LAYOUT_HEADER + 2 * PARTITION,
            (BIOS_BOOT_FIRST * 512, (BIOS_BOOT_LAST - BIOS_BOOT_FIRST + 1) * 512),
            &BIOS_BOOT_TYPE,
            id,
            "BIOS boot partition",
        );
    }
    (layout, LAYOUT_HEADER + count as usize * PARTITION)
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

    #[test]
    fn an_installed_disk_boots_with_its_own_limine_files() {
        let e = |path: &str, data: &'static [u8]| crate::tar::Entry { path: path.into(), data };
        let release = vec![
            e("EFI/BOOT/BOOTX64.EFI", b"efi"),
            e("boot/limine/limine.conf", b"cd"),
            e("boot/limine/limine-bios.sys", b"cd bios"),
            e("boot/limine/limine-uefi-cd.bin", b"esp"),
            e("boot/limine/disk/limine.conf", b"disk"),
            e("boot/limine/disk/limine-bios.sys", b"disk bios"),
            e("boot/kernel", b"k"),
        ];
        let got = installed(release);
        let got: Vec<(&str, &[u8])> = got.iter().map(|e| (e.path.as_str(), e.data)).collect();
        assert_eq!(
            got,
            [
                ("EFI/BOOT/BOOTX64.EFI", &b"efi"[..]),
                ("boot/limine/limine-uefi-cd.bin", b"esp"),
                ("boot/limine/limine.conf", b"disk"),
                ("boot/limine/limine-bios.sys", b"disk bios"),
                ("boot/kernel", b"k"),
            ]
        );
    }

    #[test]
    fn a_release_naming_its_directory_goes_there_whole_with_its_loaders_beside() {
        let e = |path: &str, data: &'static [u8]| crate::tar::Entry { path: path.into(), data };
        let conf: &'static [u8] = b"/gala-os\n    path: boot():/gala/7/boot/kernel#00\n";
        let release = vec![
            e("EFI/BOOT/BOOTX64.EFI", b"efi"),
            e("boot/limine/limine.conf", b"cd"),
            e("boot/limine/limine-bios.sys", b"cd bios"),
            e("boot/limine/limine-bios-hdd.bin", b"code"),
            e("boot/limine/disk/limine.conf", conf),
            e("boot/limine/disk/limine-bios.sys", b"disk bios"),
            e("boot/limine/disk/gala.others", b"others"),
            e("boot/kernel", b"k"),
        ];
        assert_eq!(release_named(conf), Some(7));
        let got = installed(release);
        let got: Vec<(&str, &[u8])> = got.iter().map(|e| (e.path.as_str(), e.data)).collect();
        assert_eq!(
            got,
            [
                ("gala/7/EFI/BOOT/BOOTX64.EFI", &b"efi"[..]),
                ("gala/7/boot/limine/limine.conf", b"cd"),
                ("gala/7/boot/limine/limine-bios.sys", b"cd bios"),
                ("gala/7/boot/limine/limine-bios-hdd.bin", b"code"),
                ("gala/7/boot/limine/disk/limine.conf", conf),
                ("gala/7/boot/limine/disk/limine-bios.sys", b"disk bios"),
                ("gala/7/boot/limine/disk/gala.others", b"others"),
                ("gala/7/boot/kernel", b"k"),
                ("EFI/BOOT/BOOTX64.EFI", b"efi"),
                ("EFI/BOOT/limine.conf", conf),
                ("boot/limine/limine-bios.sys", b"disk bios"),
                ("boot/limine/limine.conf", conf),
            ]
        );
        // The BIOS boot code is found in the release's directory.
        let entries = installed(vec![
            e("boot/limine/disk/limine.conf", conf),
            e("boot/limine/disk/limine-bios.sys", b"disk bios"),
            e(BIOS_CODE, b"short"),
        ]);
        let refused = bios_code(&entries).unwrap_err();
        assert!(refused.contains("is not Limine's BIOS boot code"), "{refused}");
    }

    /// A machine in memory: disks by number (their size, their sectors as
    /// written, the layout they answer with), the release file, and what
    /// was reported.
    #[derive(Default)]
    pub(crate) struct Fake {
        pub(crate) disks: BTreeMap<u32, u64>,
        /// The layout a disk answers GET_DRIVE_LAYOUT_EX with (none: RAW);
        /// CREATE_DISK and SET_DRIVE_LAYOUT_EX change it, as a disk's do.
        pub(crate) layouts: BTreeMap<u32, Vec<u8>>,
        /// The STORAGE_DEVICE_DESCRIPTOR a disk answers with.
        pub(crate) descriptors: BTreeMap<u32, Vec<u8>>,
        pub(crate) release: Option<Vec<u8>>,
        /// Other files by path (an answer file).
        pub(crate) files: BTreeMap<String, Vec<u8>>,
        pub(crate) denied: bool,
        /// An IOCTL that fails, and with what.
        pub(crate) failing: Option<(u32, u32)>,
        /// Each open: its path, disk, first sector and sectors.
        pub(crate) open: Vec<(String, u32, u64, u64)>,
        pub(crate) calls: Vec<u32>,
        pub(crate) layout_set: Option<Vec<u8>>,
        /// The disks' sectors as written (disk, LBA), and the opens
        /// written through.
        pub(crate) sectors: BTreeMap<(u32, u64), Vec<u8>>,
        pub(crate) written: Vec<String>,
        pub(crate) flushed: Vec<String>,
        pub(crate) notes: Vec<String>,
        /// Restarts asked for, and the error one fails with.
        pub(crate) restarts: u32,
        pub(crate) restart_error: Option<u32>,
        /// The firmware's variables.
        pub(crate) vars: crate::bootentry::tests::Store,
        /// What started the machine.
        pub(crate) firmware: Firmware,
    }

    impl crate::bootentry::Variables for Fake {
        fn get(&mut self, name: &str, guid: &str, buf: &mut [u8]) -> Result<usize, u32> {
            crate::bootentry::Variables::get(&mut self.vars, name, guid, buf)
        }
        fn set(&mut self, name: &str, guid: &str, data: &[u8], attributes: u32) -> Result<(), u32> {
            crate::bootentry::Variables::set(&mut self.vars, name, guid, data, attributes)
        }
    }

    impl Fake {
        /// `len` bytes of disk `disk` from byte `at`.
        pub(crate) fn bytes(&self, disk: u32, at: u64, len: usize) -> Vec<u8> {
            let mut out = vec![0u8; len];
            for (i, chunk) in out.chunks_mut(512).enumerate() {
                if let Some(s) = self.sectors.get(&(disk, at / 512 + i as u64)) {
                    chunk.copy_from_slice(&s[..chunk.len()]);
                }
            }
            out
        }

        /// Puts `data` on disk `disk` at byte `at` (whole sectors).
        pub(crate) fn put(&mut self, disk: u32, at: u64, data: &[u8]) {
            for (i, chunk) in data.chunks(512).enumerate() {
                let mut s = vec![0u8; 512];
                s[..chunk.len()].copy_from_slice(chunk);
                self.sectors.insert((disk, at / 512 + i as u64), s);
            }
        }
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
            let mut found = None;
            for (&d, &size) in &self.disks {
                if path == disk_path(d) {
                    found = Some((d, 0, size / 512));
                }
                let layout = self.layouts.get(&d).and_then(|l| crate::layout::Layout::parse(l));
                for p in layout.iter().flat_map(|l| l.partitions.iter()) {
                    if path == partition_path(d, p.number) {
                        found = Some((d, p.start / 512, p.length / 512));
                    }
                }
            }
            let (d, first, sectors) = found.ok_or(2u32)?;
            self.open.push((path.to_string(), d, first, sectors));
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
            let disk = self.open[h].1;
            match code {
                IOCTL_DISK_GET_LENGTH_INFO => {
                    out.copy_from_slice(&self.disks[&disk].to_le_bytes());
                    Ok(8)
                }
                IOCTL_DISK_GET_DRIVE_LAYOUT_EX => {
                    let mut raw = vec![0u8; 48];
                    raw[0..4].copy_from_slice(&crate::layout::STYLE_RAW.to_le_bytes());
                    let l = self.layouts.get(&disk).cloned().unwrap_or(raw);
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
                IOCTL_DISK_CREATE_DISK => {
                    let size = self.disks[&disk];
                    let mut l = vec![0u8; LAYOUT_HEADER];
                    l[0..4].copy_from_slice(&STYLE_GPT.to_le_bytes());
                    l[8..24].copy_from_slice(&input[4..20]);
                    l[24..32].copy_from_slice(&(34u64 * 512).to_le_bytes());
                    l[32..40].copy_from_slice(&(size - 68 * 512).to_le_bytes());
                    l[40..44].copy_from_slice(&128u32.to_le_bytes());
                    self.layouts.insert(disk, l);
                    Ok(0)
                }
                IOCTL_DISK_SET_DRIVE_LAYOUT_EX => {
                    self.layout_set = Some(input.to_vec());
                    // What the disk answers from now on: the partitions
                    // given, numbered from 1 in order.
                    let mut l = input.to_vec();
                    let count = u32::from_le_bytes(l[4..8].try_into().unwrap()) as usize;
                    for i in 0..count {
                        let at = LAYOUT_HEADER + i * PARTITION + 24;
                        l[at..at + 4].copy_from_slice(&(i as u32 + 1).to_le_bytes());
                    }
                    if let Some(old) = self.layouts.get(&disk)
                        && old.len() >= LAYOUT_HEADER
                    {
                        l[24..44].copy_from_slice(&old[24..44]);
                    }
                    self.layouts.insert(disk, l);
                    Ok(0)
                }
                _ => Ok(0),
            }
        }
        fn read_at(&mut self, h: usize, sector: u64, buf: &mut [u8]) -> Result<(), u32> {
            let (_, d, first, sectors) = self.open[h].clone();
            assert_eq!(buf.len() % 512, 0);
            assert!(sector + (buf.len() / 512) as u64 <= sectors, "a read past the end");
            let bytes = self.bytes(d, (first + sector) * 512, buf.len());
            buf.copy_from_slice(&bytes);
            Ok(())
        }
        fn write_at(&mut self, h: usize, sector: u64, data: &[u8]) -> Result<(), u32> {
            let (path, d, first, sectors) = self.open[h].clone();
            assert_eq!(data.len() % 512, 0);
            assert!(sector + (data.len() / 512) as u64 <= sectors, "a write past the end");
            self.put(d, (first + sector) * 512, data);
            if !self.written.contains(&path) {
                self.written.push(path);
            }
            Ok(())
        }
        fn flush(&mut self, h: usize) -> Result<(), u32> {
            self.flushed.push(self.open[h].0.clone());
            Ok(())
        }
        fn close(&mut self, _: usize) {}
        fn guid(&mut self, salt: u64) -> [u8; 16] {
            [salt as u8; 16]
        }
        fn note(&mut self, p: &Progress<'_>) {
            self.notes.push(std::format!("{:?} {:?} {}", p.step, p.state, p.text));
        }
        fn firmware(&mut self) -> Firmware {
            self.firmware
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
            .and_then(|tar| install(f, 0, &tar, Mode::Erase, &mut front));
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
        assert_eq!(
            result,
            Ok(Installed {
                disk: 0,
                c_mib: 254,
                files: 2,
                esp: 1,
                c: 2,
                boots: true,
                entry: None,
                bios: None
            })
        );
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
        assert_eq!(f.flushed, [partition_path(0, 1), disk_path(0)]);
        assert_eq!(f.written, [partition_path(0, 1)], "the disk itself only through IOCTLs");
        // The layout: the EFI system partition at 1 MiB, C: after it.
        let l = f.layout_set.clone().unwrap();
        assert_eq!(u32::from_le_bytes(l[4..8].try_into().unwrap()), 2);
        assert_eq!(&l[48 + 32..48 + 48], &ESP_TYPE);
        assert_eq!(u64::from_le_bytes(l[48 + 8..48 + 16].try_into().unwrap()), 1 << 20);
        assert_eq!(&l[192 + 32..192 + 48], &GALA_C_TYPE);
        assert_eq!(u64::from_le_bytes(l[192 + 16..192 + 24].try_into().unwrap()), 254 << 20);
        // The partition holds FAT32 with the release's files.
        let image = f.bytes(0, ESP_START, ESP_SIZE as usize);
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
        assert!(f.written.is_empty(), "nothing after the failed step");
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

    /// A 512 MiB disk with a GPT of `parts` (type, first MiB, MiB), each
    /// partition's first MiBs (at most 4) filled with its own byte (0xd0 +
    /// its number); an EFI
    /// system partition among them holds a FAT32 volume of `esp_files`.
    fn kept_machine(parts: &[([u8; 16], u64, u64)], esp_files: &[(&str, &[u8])]) -> Fake {
        let mut f = machine();
        f.layouts.insert(0, crate::layout::tests::gpt(512, parts));
        for (i, (kind, first, len)) in parts.iter().enumerate() {
            if *kind == ESP_TYPE {
                let sectors = len << 11;
                let mut image = vec![0u8; (len << 20) as usize];
                let v = crate::fat32::Volume {
                    sectors,
                    hidden: (first << 11) as u32,
                    id: 7,
                    label: *b"SYSTEM     ",
                };
                crate::fat32::write(&v, esp_files, |s, b| {
                    image[s as usize * 512..s as usize * 512 + b.len()].copy_from_slice(b);
                    Ok::<(), ()>(())
                })
                .unwrap();
                f.put(0, first << 20, &image);
            } else {
                f.put(0, first << 20, &vec![0xd1 + i as u8; (*len.min(&4) << 20) as usize]);
            }
        }
        f
    }

    fn run_free(f: &mut Fake, at: Option<u64>) -> (Result<Installed, Failure>, Vec<String>) {
        let mut heard = vec![];
        let mut front = |p: &Progress<'_>| heard.push(std::format!("{:?} {:?}", p.step, p.state));
        let result = read_release(f, DEFAULT_RELEASE, &mut front)
            .and_then(|tar| install(f, 0, &tar, Mode::FreeSpace(at), &mut front));
        (result, heard)
    }

    const DATA: [u8; 16] = [0xa2; 16];

    #[test]
    fn free_space_keeps_every_partition_and_its_bytes() {
        let parts = [(DATA, 1, 32), (DATA, 480, 31)];
        let mut f = kept_machine(&parts, &[]);
        let before = crate::layout::Layout::parse(&f.layouts[&0]).unwrap();
        let (result, heard) = run_free(&mut f, None);
        // The free run 33..480 MiB: the EFI system partition's 256 MiB,
        // then C: over the other 191.
        assert_eq!(
            result,
            Ok(Installed {
                disk: 0,
                c_mib: 191,
                files: 2,
                esp: 3,
                c: 4,
                boots: true,
                entry: None,
                bios: None
            })
        );
        assert_eq!(heard.len(), 9);
        assert_eq!(
            f.notes[3],
            "Partition Done disk partitioned: 2 partitions kept; EFI system partition 256 MiB \
             (partition 3) and gala's C: 191 MiB (partition 4) in the free space at 33 MiB"
        );
        assert_eq!(
            f.notes[8],
            "Done Done done: disk 0 boots gala (its loader at the firmware's removable-media \
             path on partition 3); C: (191 MiB, partition 4) is formatted at its first boot"
        );
        // No new table: the layout read, set with the partitions there as
        // they were and gala's after them, read back for the numbers.
        assert_eq!(
            f.calls,
            [
                IOCTL_DISK_GET_DRIVE_LAYOUT_EX,
                IOCTL_DISK_SET_DRIVE_LAYOUT_EX,
                IOCTL_DISK_UPDATE_PROPERTIES,
                IOCTL_DISK_GET_DRIVE_LAYOUT_EX
            ]
        );
        let set = crate::layout::Layout::parse(&f.layout_set.clone().unwrap()).unwrap();
        assert_eq!((set.disk_id, set.partitions.len()), (before.disk_id, 4));
        for (kept, was) in set.partitions.iter().zip(&before.partitions) {
            assert_eq!(kept.raw, was.raw, "a partition kept as the disk gave it");
        }
        let (esp, c) = (&set.partitions[2], &set.partitions[3]);
        assert_eq!((esp.kind, esp.start, esp.length), (ESP_TYPE, 33 << 20, ESP_SIZE));
        assert_eq!((c.kind, c.start, c.length), (GALA_C_TYPE, 289 << 20, 191 << 20));
        // Only the new EFI system partition was written; the partitions
        // kept hold their bytes.
        assert_eq!(f.written, [partition_path(0, 3)]);
        assert!(f.bytes(0, 1 << 20, 4 << 20).iter().all(|&b| b == 0xd1));
        assert!(f.bytes(0, 480 << 20, 4 << 20).iter().all(|&b| b == 0xd2));
        let files = crate::fat32::tests::read(&f.bytes(0, 33 << 20, ESP_SIZE as usize));
        assert_eq!(files["EFI/BOOT/BOOTX64.EFI"], b"efi");
        assert_eq!(f.flushed, [partition_path(0, 3), disk_path(0)]);

        // A place named: from 100 MiB to the run's end.
        let mut f = kept_machine(&parts, &[]);
        let (result, _) = run_free(&mut f, Some(100 << 20));
        assert_eq!(result.unwrap().c_mib, 480 - 100 - 256);
    }

    #[test]
    fn an_existing_esp_takes_gala_files_beside_its_own() {
        let bootmgr = vec![0x4du8; 3000];
        let parts = [(ESP_TYPE, 1, 100), (DATA, 101, 16)];
        let mut f = kept_machine(&parts, &[("EFI/Microsoft/Boot/bootmgfw.efi", &bootmgr)]);
        let (result, _) = run_free(&mut f, None);
        assert_eq!(
            result,
            Ok(Installed {
                disk: 0,
                c_mib: 394,
                files: 2,
                esp: 1,
                c: 3,
                boots: true,
                entry: None,
                bios: None
            })
        );
        assert_eq!(
            f.notes[3],
            "Partition Done disk partitioned: 2 partitions kept; gala's files go into the EFI \
             system partition there (partition 1); gala's C: 394 MiB (partition 3) in the free \
             space at 117 MiB"
        );
        assert!(f.notes[5].starts_with(
            "Esp Done EFI system partition written: 2 files added beside its own, gala's loader \
             at the removable-media path; "
        ));
        let set = crate::layout::Layout::parse(&f.layout_set.clone().unwrap()).unwrap();
        assert_eq!(set.partitions.len(), 3, "no second EFI system partition");
        assert_eq!(f.written, [partition_path(0, 1)]);
        let files = crate::fat32::tests::read(&f.bytes(0, 1 << 20, 100 << 20));
        assert_eq!(files["EFI/Microsoft/Boot/bootmgfw.efi"], bootmgr);
        assert_eq!(files["EFI/BOOT/BOOTX64.EFI"], b"efi");
        assert_eq!(files["boot/kernel"], b"gala!");
        assert!(f.bytes(0, 101 << 20, 4 << 20).iter().all(|&b| b == 0xd2));
    }

    #[test]
    fn a_taken_removable_path_keeps_its_loader_and_gala_gets_a_boot_entry() {
        let parts = [(ESP_TYPE, 1, 100)];
        let mut f = kept_machine(&parts, &[("EFI/BOOT/BOOTX64.EFI", b"theirs")]);
        // The firmware's own entry for the disk, first.
        f.vars.vars.insert("BootOrder".into(), (vec![0, 0], 7));
        f.vars.vars.insert("Boot0000".into(), (vec![1, 0, 0, 0, 0, 0, 0x7f, 0xff, 4, 0], 7));
        let (result, heard) = run_free(&mut f, None);
        let installed = result.unwrap();
        assert!(!installed.boots);
        assert_eq!(installed.entry, Some(1));
        assert!(heard.contains(&"BootEntry Done".into()));
        let files = crate::fat32::tests::read(&f.bytes(0, 1 << 20, 100 << 20));
        assert_eq!(files["EFI/BOOT/BOOTX64.EFI"], b"theirs");
        assert_eq!(files["EFI/gala/BOOTX64.EFI"], b"efi");
        assert!(
            f.notes[5].contains(
                "gala's loader in EFI/gala/ (the removable-media path is another system's)"
            )
        );
        assert_eq!(
            f.notes[8],
            "BootEntry Started the firmware's boot entry for \\EFI\\gala\\BOOTX64.EFI on \
             partition 1"
        );
        assert_eq!(
            f.notes[9],
            "BootEntry Done boot entry Boot0001 \"gala\" (a new entry) names \
             \\EFI\\gala\\BOOTX64.EFI on partition 1, first of the 2 in BootOrder"
        );
        assert_eq!(
            f.notes[10],
            "Done Done done: disk 0 boots gala through the firmware's boot entry Boot0001 (first \
             in its boot order), which names gala's loader in EFI/gala/ on partition 1: the \
             removable-media path there is another system's loader and was kept; C: (410 MiB, \
             partition 2) is formatted at its first boot"
        );
        assert_eq!(f.vars.vars["BootOrder"].0, vec![1, 0, 0, 0]);
        // The option names the partition as its GPT entry has it.
        let layout = crate::layout::Layout::parse(&f.layouts[&0]).unwrap();
        let esp = layout.esp().unwrap();
        let target = crate::bootentry::Target {
            partition: 1,
            start_lba: 2048,
            size_lba: 100 << 11,
            guid: esp.id,
            path: "\\EFI\\gala\\BOOTX64.EFI".into(),
        };
        assert_eq!(f.vars.vars["Boot0001"], (crate::bootentry::load_option(&target, "gala"), 7));
    }

    #[test]
    fn without_firmware_variables_the_install_says_no_entry_was_made() {
        let parts = [(ESP_TYPE, 1, 100)];
        let mut f = kept_machine(&parts, &[("EFI/BOOT/BOOTX64.EFI", b"theirs")]);
        f.vars.bios = true;
        let (result, _) = run_free(&mut f, None);
        let installed = result.unwrap();
        assert_eq!((installed.boots, installed.entry), (false, None));
        assert_eq!(
            f.notes[9],
            "BootEntry Failed no boot entry made: this machine has no UEFI variables (booted by a \
             BIOS?)"
        );
        assert_eq!(
            f.notes[10],
            "Done Done done: gala is on disk 0, but the firmware's removable-media path on \
             partition 1 is another system's loader and was kept: gala's loader is EFI/gala/, \
             which boots only once a firmware boot entry names it (making one failed, as said \
             above); C: (410 MiB, partition 2) is formatted at its first boot"
        );
    }

    #[test]
    fn free_space_refusals_say_why_and_write_nothing() {
        let refused = |f: &mut Fake, at: Option<u64>| -> std::string::String {
            let failure = run_free(f, at).0.unwrap_err();
            assert_eq!((failure.step, failure.exit), (Step::Partition, EXIT_FAILED));
            assert!(f.layout_set.is_none() && f.written.is_empty(), "nothing written");
            assert_eq!(
                f.notes.last().unwrap(),
                &std::format!("Partition Failed {}", failure.message)
            );
            failure.message
        };
        // No table, an MBR, gala's C: there already.
        let mut f = machine();
        assert!(refused(&mut f, None).starts_with("disk 0 has no partition table, so nothing"));
        let mut f = machine();
        let mut mbr = crate::layout::tests::gpt(512, &[(DATA, 1, 32)]);
        mbr[0..4].copy_from_slice(&crate::layout::STYLE_MBR.to_le_bytes());
        f.layouts.insert(0, mbr);
        assert_eq!(
            refused(&mut f, None),
            "disk 0 has an MBR partition table: gala writes GPT tables only (writing MBR tables \
             is not done yet); nothing written"
        );
        let mut f = kept_machine(&[(GALA_C_TYPE, 1, 32)], &[]);
        assert_eq!(
            refused(&mut f, None),
            "disk 0 holds gala's C: already (partition 1); nothing written"
        );
        // Too little free space, with the size needed.
        let mut f = kept_machine(&[(DATA, 1, 300)], &[]);
        assert_eq!(
            refused(&mut f, None),
            "the free space (210 MiB at 301 MiB) is too small: gala needs 320 MiB (an EFI system \
             partition of 256 MiB and C: of at least 64 MiB); nothing written"
        );
        let mut f = kept_machine(&[(ESP_TYPE, 1, 100), (DATA, 101, 380)], &[]);
        assert_eq!(
            refused(&mut f, None),
            "the free space (30 MiB at 481 MiB) is too small: gala needs 64 MiB (C: of at least \
             64 MiB; its files go into the EFI system partition there); nothing written"
        );
        let mut f = kept_machine(&[(DATA, 1, 32)], &[]);
        assert_eq!(
            refused(&mut f, Some(10 << 20)),
            "no free space at 10 MiB on disk 0 (its free space: 478 MiB at 33 MiB); nothing \
             written"
        );
        // An EFI system partition that already holds a path of gala's, or
        // has no room, or is no FAT32.
        let parts = [(ESP_TYPE, 1, 100)];
        let mut f = kept_machine(&parts, &[("boot/kernel", b"another")]);
        assert_eq!(
            refused(&mut f, None),
            "the EFI system partition (partition 1) holds boot/kernel already: gala does not \
             overwrite another system's files; nothing written"
        );
        // 201592 clusters of 512 bytes: the root's, the filler's, two free.
        let filler = vec![1u8; (201_592 - 3) * 512];
        let mut f = kept_machine(&parts, &[("filler", &filler)]);
        let m = refused(&mut f, None);
        assert!(
            m.starts_with(
                "the EFI system partition (partition 1) has 0 MiB free: gala's files need 1 MiB"
            ),
            "{m}"
        );
        let mut f = kept_machine(&parts, &[]);
        f.put(0, 1 << 20, &[0u8; 512]);
        assert_eq!(
            refused(&mut f, None),
            "the EFI system partition (partition 1) is not a FAT32 volume gala can add to: no \
             boot sector (no 0x55AA signature); nothing written"
        );
    }

    /// Limine's BIOS boot code as a release carries it: a first stage
    /// (its OEM name, the boot signature) and a second of 700 bytes.
    fn bios_code_bytes() -> Vec<u8> {
        let mut code = vec![0u8; 512 + 700];
        code[3..9].copy_from_slice(b"LIMINE");
        code[0x1a4..0x1ac].copy_from_slice(&[0xee; 8]);
        code[440..510].fill(0x11);
        code[510] = 0x55;
        code[511] = 0xaa;
        for (i, b) in code[512..].iter_mut().enumerate() {
            *b = (i % 251) as u8 + 1;
        }
        code
    }

    /// A release (`release()`'s two files) with Limine's BIOS files.
    fn bios_release(code: Option<&[u8]>, loader: bool) -> Vec<u8> {
        let mut a = release();
        a.truncate(a.len() - 1024);
        let mut add = |path: &str, data: &[u8]| {
            a.extend_from_slice(&crate::tar::tests::header(path, data.len(), b'0'));
            let mut padded = data.to_vec();
            padded.resize(data.len().div_ceil(512) * 512, 0);
            a.extend_from_slice(&padded);
        };
        if let Some(code) = code {
            add(BIOS_CODE, code);
        }
        if loader {
            add(BIOS_LOADER, b"limine-bios.sys");
        }
        a.extend_from_slice(&[0u8; 1024]);
        a
    }

    /// A BIOS machine with an empty 512 MiB disk whose sector 0 holds a
    /// protective MBR (as CREATE_DISK leaves it).
    fn bios_machine(code: Option<&[u8]>, loader: bool) -> Fake {
        let mut f = machine();
        f.firmware = Firmware::Bios;
        f.release = Some(bios_release(code, loader));
        let mut pmbr = vec![0u8; 512];
        pmbr[218..224].copy_from_slice(b"stamp!");
        pmbr[440..444].copy_from_slice(&[1, 2, 3, 4]);
        pmbr[0x1be + 4] = 0xee;
        pmbr[510] = 0x55;
        pmbr[511] = 0xaa;
        f.put(0, 0, &pmbr);
        f
    }

    #[test]
    fn on_a_bios_machine_the_disk_gets_limines_boot_code() {
        let code = bios_code_bytes();
        let mut f = bios_machine(Some(&code), true);
        let (result, heard) = run(&mut f);
        assert_eq!(
            result,
            Ok(Installed {
                disk: 0,
                c_mib: 254,
                files: 4,
                esp: 1,
                c: 2,
                boots: true,
                entry: None,
                bios: Some(3)
            })
        );
        assert_eq!(
            heard,
            [
                "Release Started",
                "Release Done",
                "Partition Started",
                "Partition Done",
                "Esp Started",
                "Esp Done",
                "BiosBoot Started",
                "BiosBoot Done",
                "Flush Started",
                "Flush Done",
                "Done Done",
            ]
        );
        assert_eq!(
            f.notes[3],
            "Partition Done disk partitioned: EFI system partition 256 MiB, gala's C: 254 MiB, \
             BIOS boot partition 1007 KiB (partition 3)"
        );
        assert!(
            f.notes[7].starts_with(
                "BiosBoot Done BIOS boot code written: Limine's first stage in sector 0"
            )
        );
        assert_eq!(
            f.notes[10],
            "Done Done done: disk 0 boots gala by BIOS (Limine's boot code in its first sector \
             and partition 3) and by UEFI; C: (254 MiB) is formatted at its first boot"
        );
        // The layout: the EFI system partition and C: as on UEFI, the BIOS
        // boot partition third, in the gap before 1 MiB.
        let l = f.layout_set.clone().unwrap();
        let at = |o: usize| u64::from_le_bytes(l[o..o + 8].try_into().unwrap());
        assert_eq!(u32::from_le_bytes(l[4..8].try_into().unwrap()), 3);
        assert_eq!(l.len(), LAYOUT_HEADER + 3 * PARTITION);
        let third = LAYOUT_HEADER + 2 * PARTITION;
        assert_eq!(&l[third + 32..third + 48], &BIOS_BOOT_TYPE);
        assert_eq!((at(third + 8), at(third + 16)), (34 * 512, 2014 * 512));
        // The second stage at sector 34, then sector 0: Limine's first
        // stage pointing at it, the protective MBR's table and the
        // timestamp kept.
        assert_eq!(f.bytes(0, 34 * 512, 700), code[512..]);
        let s0 = f.bytes(0, 0, 512);
        assert_eq!(&s0[..218], &code[..218]);
        assert_eq!(&s0[218..224], b"stamp!");
        assert_eq!(&s0[224..0x1a4], &code[224..0x1a4]);
        assert_eq!(u64::from_le_bytes(s0[0x1a4..0x1ac].try_into().unwrap()), 34 * 512);
        assert_eq!(&s0[440..444], &[1, 2, 3, 4]);
        assert_eq!(s0[0x1be + 4], 0xee);
        assert_eq!(&s0[510..], &[0x55, 0xaa]);
        assert_eq!(f.written, [partition_path(0, 1), disk_path(0)]);
        // The EFI system partition holds Limine's BIOS stage and the rest.
        let files = crate::fat32::tests::read(&f.bytes(0, ESP_START, ESP_SIZE as usize));
        assert_eq!(files[BIOS_LOADER], b"limine-bios.sys");
        assert_eq!(files["EFI/BOOT/BOOTX64.EFI"], b"efi");
    }

    #[test]
    fn a_bios_machine_refuses_free_space_and_a_release_without_boot_code() {
        let code = bios_code_bytes();
        let cases: [(Option<&[u8]>, bool, Mode, &str); 4] = [
            (Some(&code), true, Mode::FreeSpace(None), "this machine starts by BIOS, which boots"),
            (None, true, Mode::Erase, "the release has no BIOS boot code"),
            (Some(&code), false, Mode::Erase, "the release has no boot/limine/limine-bios.sys"),
            (Some(&code[..512]), true, Mode::Erase, "is not Limine's BIOS boot code"),
        ];
        for (code, loader, mode, words) in cases {
            let mut f = bios_machine(code, loader);
            let tar = f.release.clone().unwrap();
            let failure = install(&mut f, 0, &tar, mode, &mut |_| {}).unwrap_err();
            assert_eq!((failure.step, failure.exit), (Step::Partition, EXIT_FAILED));
            assert!(failure.message.contains(words), "{}", failure.message);
            assert!(failure.message.ends_with("; nothing written"), "{}", failure.message);
            assert!(f.calls.is_empty() && f.written.is_empty(), "nothing written");
        }
        // A second stage larger than the BIOS boot partition.
        let mut big = code.clone();
        big.resize(512 + 2015 * 512, 1);
        let mut f = bios_machine(Some(&big), true);
        let tar = f.release.clone().unwrap();
        let failure = install(&mut f, 0, &tar, Mode::Erase, &mut |_| {}).unwrap_err();
        assert!(failure.message.contains("the BIOS boot partition holds 1031168"));
        // The disks a BIOS machine lists offer no free-space install.
        let mut f = bios_machine(Some(&code), true);
        f.layouts.insert(0, crate::layout::tests::gpt(512, &[([0xa2; 16], 1, 32)]));
        let disks = crate::disks::list(&mut f).unwrap();
        assert_eq!(disks[0].firmware, Firmware::Bios);
        assert!(disks[0].free_plan(None).unwrap_err().contains("starts by BIOS"));
    }
}
