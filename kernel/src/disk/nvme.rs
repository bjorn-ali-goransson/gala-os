//! NVMe disks (the NVM Express Base and NVM Command Set specifications;
//! see THIRD_PARTY.md): every active namespace of a controller, each a
//! disk with an I/O queue pair of its own and up to `DEPTH` commands
//! outstanding on it, completing in any order (a command's id names its
//! slot). Each slot has its own 64 KiB data buffer and PRP list page.
//! Completions are noticed through each completion queue's MSI-X entry
//! (`start`'s `vectors`) or, without one, by polling. The admin queue
//! pair is polled (setup and reset only). Commands: Identify (controller,
//! active namespace list, namespace), Set Features (number of queues),
//! Create I/O Completion/Submission Queue; Read, Write, Flush. Design:
//! docs/ARCHITECTURE.md, "Disk".
//!
//! The driver is generic over `hw::Platform` so that its logic runs on
//! the host against a model of a controller (`tests`).

use super::hw::{self, Mem, Platform, SECOND, Text};
use super::{DEPTH, DiskError, Post, SECTOR, SlotState};

// Controller registers (Base specification, "Controller Registers").
const CAP: usize = 0x00;
const VS: usize = 0x08;
const CC: usize = 0x14;
const CSTS: usize = 0x1c;
const AQA: usize = 0x24;
const ASQ: usize = 0x28;
const ACQ: usize = 0x30;
const DOORBELLS: usize = 0x1000;

const CC_EN: u32 = 1 << 0;
/// I/O submission and completion queue entries of 2^6 and 2^4 bytes.
const CC_QUEUE_ENTRIES: u32 = 6 << 16 | 4 << 20;
const CSTS_RDY: u32 = 1 << 0;
const CSTS_CFS: u32 = 1 << 1;
/// CAP.CSS bit 37: the NVM command set.
const CAP_CSS_NVM: u64 = 1 << 37;

/// The register window: the registers and the doorbells (0x1000 bytes of
/// them: 512 queue pairs at the smallest stride).
pub const REGS_LEN: usize = 0x2000;

const PAGE: usize = 4096;
const SQE: usize = 64;
const CQE: usize = 16;
/// Entries per queue (each queue's memory is one page); an I/O queue
/// holds at most `DEPTH` commands, fewer than its entries (a submission
/// queue is full one entry before its head).
const QUEUE_ENTRIES: u16 = 16;

/// Namespaces driven per controller at most (each a disk).
pub const MAX_NAMESPACES: usize = 8;

// The control memory: the admin queue pair and the identify page.
const ASQ_AT: usize = 0;
const ACQ_AT: usize = PAGE;
const IDENTIFY_AT: usize = 2 * PAGE;
const CONTROL_LEN: usize = 3 * PAGE;

// A namespace's queue memory: its submission queue, its completion
// queue, then one PRP list page per slot.
const IOSQ_AT: usize = 0;
const IOCQ_AT: usize = PAGE;
const PRP_LISTS_AT: usize = 2 * PAGE;
const QUEUE_LEN: usize = PRP_LISTS_AT + DEPTH * PAGE;

/// The most bytes one command moves (a slot's buffer), unless the
/// controller's MDTS says less.
pub const MAX_TRANSFER: usize = 64 * 1024;

const ADMIN_CREATE_SQ: u8 = 0x01;
const ADMIN_CREATE_CQ: u8 = 0x05;
const ADMIN_IDENTIFY: u8 = 0x06;
const ADMIN_SET_FEATURES: u8 = 0x09;
const FEATURE_QUEUES: u32 = 0x07;
const CNS_NAMESPACE: u32 = 0x00;
const CNS_CONTROLLER: u32 = 0x01;
const CNS_ACTIVE_NAMESPACES: u32 = 0x02;

const IO_FLUSH: u8 = 0x00;
const IO_WRITE: u8 = 0x01;
const IO_READ: u8 = 0x02;

/// A command not finished by then is given up on and the controller set
/// up again.
pub const COMMAND_TIMEOUT: u64 = 30 * SECOND;

/// Why the controller or its namespaces are not usable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// No NVM command set (CAP.CSS).
    NoNvmCommandSet,
    /// The smallest memory page it takes is larger than 4 KiB.
    PageSize {
        mpsmin: u32,
    },
    /// The doorbell stride puts the doorbells outside the mapped window.
    Stride {
        dstrd: u32,
    },
    /// CSTS.RDY did not follow CC.EN within CAP.TO.
    NotReady {
        enable: bool,
        csts: u32,
    },
    /// The controller reported a fatal status (CSTS.CFS).
    Fatal {
        csts: u32,
    },
    NoMemory,
    /// An admin command failed with this status.
    Command {
        opcode: u8,
        status: Status,
    },
    /// An admin command did not complete.
    Timeout {
        opcode: u8,
    },
    /// CAP.MQES says one entry per queue (0, zero-based), which the
    /// specification calls invalid: a queue needs two.
    QueueSize {
        mqes: u16,
    },
    /// No active namespace.
    NoNamespace,
    /// A namespace's format: logical blocks of this many bytes, with
    /// metadata of `metadata` bytes (only 512 and none are supported).
    Format {
        nsid: u32,
        block: u64,
        metadata: u16,
    },
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            Error::NoNvmCommandSet => write!(f, "no NVM command set"),
            Error::PageSize { mpsmin } => {
                write!(f, "its smallest page is {} bytes (4096 is used)", 4096u64 << mpsmin)
            }
            Error::Stride { dstrd } => write!(f, "doorbell stride {dstrd} is not supported"),
            Error::NotReady { enable, csts } => write!(
                f,
                "it did not become {} within CAP.TO (CSTS {csts:#x})",
                if enable { "ready" } else { "disabled" }
            ),
            Error::Fatal { csts } => write!(f, "controller fatal status (CSTS {csts:#x})"),
            Error::NoMemory => write!(f, "no memory for its queues or buffers"),
            Error::Command { opcode, status } => {
                write!(f, "admin command {opcode:#04x} failed: {status}")
            }
            Error::Timeout { opcode } => write!(f, "admin command {opcode:#04x} did not complete"),
            Error::QueueSize { mqes } => {
                write!(f, "CAP.MQES {mqes} is invalid (a queue needs at least 2 entries)")
            }
            Error::NoNamespace => write!(f, "no active namespace"),
            Error::Format { nsid, block, metadata } => write!(
                f,
                "namespace {nsid} has {block}-byte blocks with {metadata} bytes of metadata (only 512 without is supported)"
            ),
        }
    }
}

/// A completion's status field (status code type, status code, do not
/// retry).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    pub sct: u8,
    pub sc: u8,
    pub dnr: bool,
}

impl Status {
    /// From completion dword 3.
    pub fn from_dw3(dw3: u32) -> Self {
        Self { sc: (dw3 >> 17) as u8, sct: (dw3 >> 25 & 7) as u8, dnr: dw3 & 1 << 31 != 0 }
    }

    pub fn ok(&self) -> bool {
        self.sct == 0 && self.sc == 0
    }

    /// What the specification calls it (the common ones).
    pub fn text(&self) -> &'static str {
        match (self.sct, self.sc) {
            (0, 0x00) => "successful completion",
            (0, 0x01) => "invalid command opcode",
            (0, 0x02) => "invalid field in command",
            (0, 0x03) => "command ID conflict",
            (0, 0x04) => "data transfer error",
            (0, 0x05) => "commands aborted due to power loss notification",
            (0, 0x06) => "internal error",
            (0, 0x07) => "command abort requested",
            (0, 0x08) => "command aborted due to SQ deletion",
            (0, 0x0b) => "invalid namespace or format",
            (0, 0x13) => "invalid PRP offset",
            (0, 0x80) => "LBA out of range",
            (0, 0x81) => "capacity exceeded",
            (0, 0x82) => "namespace not ready",
            (1, 0x00) => "completion queue invalid",
            (1, 0x01) => "invalid queue identifier",
            (1, 0x02) => "invalid queue size",
            (1, 0x08) => "invalid interrupt vector",
            (1, 0x80) => "conflicting attributes",
            (1, 0x82) => "attempted write to read only range",
            (2, 0x80) => "write fault",
            (2, 0x81) => "unrecovered read error",
            (2, 0x82) => "end-to-end guard check error",
            (2, 0x85) => "compare failure",
            (2, 0x86) => "access denied",
            (2, 0x87) => "deallocated or unwritten logical block",
            (0, _) => "generic command status",
            (1, _) => "command specific status",
            (2, _) => "media and data integrity error",
            (3, _) => "path related status",
            _ => "vendor specific status",
        }
    }
}

impl core::fmt::Display for Status {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "{} (type {}, code {:#04x}{})",
            self.text(),
            self.sct,
            self.sc,
            if self.dnr { ", do not retry" } else { "" }
        )
    }
}

/// PRP1, PRP2 and the PRP list for `len` bytes of a page-aligned,
/// contiguous buffer at `data`, with the list at `list` (Base
/// specification, "Physical Region Page Entry and List"): one page needs
/// PRP1 only, two pages PRP1 and PRP2, more pages PRP2 pointing at a list
/// of the second and later pages.
pub fn prps(data: u64, len: usize, list: u64) -> (u64, u64, [u64; MAX_TRANSFER / PAGE]) {
    let mut entries = [0u64; MAX_TRANSFER / PAGE];
    let pages = len.div_ceil(PAGE);
    let prp2 = match pages {
        0 | 1 => 0,
        2 => data + PAGE as u64,
        _ => {
            for (i, e) in entries.iter_mut().take(pages - 1).enumerate() {
                *e = data + ((i + 1) * PAGE) as u64;
            }
            list
        }
    };
    (data, prp2, entries)
}

/// What Identify Controller says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identity {
    pub model: Text<40>,
    pub serial: Text<20>,
    pub firmware: Text<8>,
    /// Namespaces (NN): the highest namespace id.
    pub namespaces: u32,
    /// MDTS: the largest transfer is 2^mdts minimum pages (0: no limit).
    pub mdts: u8,
    /// A volatile write cache (VWC), which Flush empties.
    pub write_cache: bool,
}

fn le32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn le64(b: &[u8], at: usize) -> u64 {
    u64::from(le32(b, at)) | u64::from(le32(b, at + 4)) << 32
}

/// The Identify Controller data structure (bytes 4-23 serial number,
/// 24-63 model, 64-71 firmware, 77 MDTS, 516-519 NN, 525 VWC).
pub fn parse_controller(id: &[u8; PAGE]) -> Identity {
    Identity {
        serial: Text::new(&id[4..24]),
        model: Text::new(&id[24..64]),
        firmware: Text::new(&id[64..72]),
        mdts: id[77],
        namespaces: le32(id, 516),
        write_cache: id[525] & 1 != 0,
    }
}

/// The active namespace list (Identify CNS 02h from NSID 0): up to 1024
/// ids in increasing order, ended by the first 0. The first `N`.
pub fn parse_active_list<const N: usize>(list: &[u8; PAGE]) -> ([u32; N], usize) {
    let mut ids = [0u32; N];
    let mut n = 0;
    for at in (0..PAGE).step_by(4) {
        let id = le32(list, at);
        if id == 0 || n == N {
            break;
        }
        ids[n] = id;
        n += 1;
    }
    (ids, n)
}

/// The Identify Namespace data structure: its size in logical blocks
/// (NSZE, bytes 0-7; 0 for an inactive id), which must be of 512 bytes
/// without metadata (the format FLBAS, byte 26, selects among the LBA
/// formats at byte 128).
pub fn parse_namespace(nsid: u32, id: &[u8; PAGE]) -> Result<u64, Error> {
    let sectors = le64(id, 0);
    if sectors == 0 {
        return Err(Error::NoNamespace);
    }
    let format = usize::from(id[26] & 0xf);
    let lbaf = le32(id, 128 + 4 * format);
    let metadata = lbaf as u16;
    let lbads = lbaf >> 16 & 0xff;
    let block = if lbads < 64 { 1u64 << lbads } else { 0 };
    if block != SECTOR as u64 || metadata != 0 {
        return Err(Error::Format { nsid, block, metadata });
    }
    Ok(sectors)
}

/// One submission and completion queue pair.
#[derive(Clone, Copy, Debug)]
struct Queue {
    id: u16,
    sq_at: usize,
    cq_at: usize,
    entries: u16,
    sq_tail: u16,
    cq_head: u16,
    /// The phase tag of new completions (starts 1, flips at each wrap).
    phase: bool,
}

impl Queue {
    fn new(id: u16, sq_at: usize, cq_at: usize, entries: u16) -> Self {
        Self { id, sq_at, cq_at, entries, sq_tail: 0, cq_head: 0, phase: true }
    }
}

/// What a slot's command is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InFlight {
    None,
    Read { sector: u64, len: usize },
    Write { sector: u64, len: usize },
    Flush,
}

/// One outstanding command's place: its buffer, what it is and how it
/// ended.
struct Slot<M> {
    data: M,
    flight: InFlight,
    /// Its command id: the slot's index, and a count above it that tells
    /// a late completion from the current one.
    cid: u16,
    completion: Option<Status>,
    /// The controller was set up again under it: never to complete.
    lost: bool,
    started: u64,
}

/// A namespace driven as a disk: its id and size, its I/O queue pair
/// (queue id: its index + 1), its slots.
pub struct Namespace<M> {
    pub nsid: u32,
    pub sectors: u64,
    io: Queue,
    mem: M,
    slots: [Option<Slot<M>>; DEPTH],
    /// Usable slots (those with a buffer; at most the queue's entries - 1).
    depth: usize,
    /// The MSI-X entry its completion queue signals, if any.
    vector: Option<u16>,
    seq: u16,
}

pub struct Nvme<P: Platform> {
    p: P,
    pub version: u32,
    pub identity: Identity,
    control: P::Mem,
    /// The doorbell stride: 4 << CAP.DSTRD bytes.
    stride: usize,
    /// CAP.TO: how long CSTS.RDY may take to follow CC.EN.
    ready_timeout: u64,
    entries: u16,
    admin: Queue,
    cid: u16,
    max_transfer: usize,
    namespaces: [Option<Namespace<P::Mem>>; MAX_NAMESPACES],
    count: usize,
    /// MSI-X entries routed for the I/O completion queues (1 to
    /// `vectors`; 0: none, the queues are polled).
    vectors: u16,
    /// Namespaces found but not driven (their format, too many), for the
    /// log: (nsid, why).
    pub refused: [Option<(u32, Error)>; 4],
}

impl<P: Platform> Nvme<P> {
    /// Takes the controller, resets and enables it, identifies it and its
    /// active namespaces, and creates an I/O queue pair for each one it
    /// drives (at most MAX_NAMESPACES). `vectors`: how many MSI-X entries
    /// (from entry 1) are routed for the I/O completion queues (0: none,
    /// polled); namespace i's queue signals entry 1 + i, the last one
    /// shared by those beyond.
    pub fn start(mut p: P, vectors: u16) -> Result<Self, Error> {
        let cap = p.read64(CAP);
        if cap & CAP_CSS_NVM == 0 {
            return Err(Error::NoNvmCommandSet);
        }
        let mpsmin = (cap >> 48 & 0xf) as u32;
        if mpsmin != 0 {
            return Err(Error::PageSize { mpsmin });
        }
        let dstrd = (cap >> 32 & 0xf) as u32;
        let stride = 4usize << dstrd;
        if DOORBELLS + 4 * stride > REGS_LEN {
            return Err(Error::Stride { dstrd });
        }
        // MQES is zero-based (0xffff: 65536 entries) and 0 is invalid: a
        // queue of one entry is always full.
        let mqes = (cap & 0xffff) as u16;
        if mqes == 0 {
            return Err(Error::QueueSize { mqes });
        }
        let entries = QUEUE_ENTRIES.min(mqes.saturating_add(1));
        let ready_timeout = (cap >> 24 & 0xff).max(1) * 500 * hw::MS;
        let control = p.alloc(CONTROL_LEN).ok_or(Error::NoMemory)?;
        let version = p.read32(VS);
        let mut dev = Self {
            p,
            version,
            identity: Identity {
                model: Text::new(b""),
                serial: Text::new(b""),
                firmware: Text::new(b""),
                namespaces: 0,
                mdts: 0,
                write_cache: false,
            },
            control,
            stride,
            ready_timeout,
            entries,
            admin: Queue::new(0, ASQ_AT, ACQ_AT, entries),
            cid: 0,
            max_transfer: MAX_TRANSFER,
            namespaces: [const { None }; MAX_NAMESPACES],
            count: 0,
            vectors,
            refused: [None; 4],
        };
        let result = dev.bring_up(true);
        if result.is_err() {
            // It must not write the memory once it is freed.
            let _ = dev.disable();
        }
        result.map(|()| dev)
    }

    /// CC.EN = 0 and CSTS.RDY following (a controller reset, which also
    /// deletes the I/O queues).
    fn disable(&mut self) -> Result<(), Error> {
        let cc = self.p.read32(CC);
        if cc & CC_EN != 0 {
            self.p.write32(CC, cc & !CC_EN);
        }
        if !hw::wait_for(&self.p, self.ready_timeout, |p| p.read32(CSTS) & CSTS_RDY == 0) {
            return Err(Error::NotReady { enable: false, csts: self.p.read32(CSTS) });
        }
        Ok(())
    }

    /// Stops the controller for good (a handover: nothing more is written
    /// to memory, no interrupt sent).
    pub fn quiesce(&mut self) {
        let _ = self.disable();
    }

    /// From any state: disable, give it the admin queues, enable, and set
    /// up each namespace's I/O queue pair (and, the first time, identify
    /// the controller and its namespaces). Commands that were outstanding
    /// and had not completed are lost (`SlotState::Lost`).
    fn bring_up(&mut self, identify: bool) -> Result<(), Error> {
        self.disable()?;
        self.control.zero(0, IDENTIFY_AT);
        self.admin = Queue::new(0, ASQ_AT, ACQ_AT, self.entries);
        for ns in self.namespaces.iter_mut().flatten() {
            ns.io = Queue::new(ns.io.id, IOSQ_AT, IOCQ_AT, self.entries);
            ns.mem.zero(0, PRP_LISTS_AT);
            for slot in ns.slots.iter_mut().flatten() {
                if slot.flight != InFlight::None && slot.completion.is_none() {
                    slot.lost = true;
                }
            }
        }
        let size = u32::from(self.entries - 1);
        self.p.write32(AQA, size << 16 | size);
        self.p.write64(ASQ, self.control.phys() + ASQ_AT as u64);
        self.p.write64(ACQ, self.control.phys() + ACQ_AT as u64);
        // NVM command set, 4 KiB pages, round robin.
        self.p.write32(CC, CC_QUEUE_ENTRIES);
        self.p.write32(CC, CC_QUEUE_ENTRIES | CC_EN);
        let ready = hw::wait_for(&self.p, self.ready_timeout, |p| {
            p.read32(CSTS) & (CSTS_RDY | CSTS_CFS) != 0
        });
        let csts = self.p.read32(CSTS);
        if csts & CSTS_CFS != 0 {
            return Err(Error::Fatal { csts });
        }
        if !ready {
            return Err(Error::NotReady { enable: true, csts });
        }
        if identify {
            self.identify()?;
        }
        // One I/O queue pair per namespace (zero-based counts); the
        // controller may give fewer (completion dword 0: the numbers of
        // submission and completion queues allocated, zero-based).
        let want = (self.count - 1) as u32;
        let dw0 = self.admin_command(
            ADMIN_SET_FEATURES,
            0,
            0,
            [FEATURE_QUEUES, want << 16 | want, 0, 0, 0, 0],
        )?;
        let allocated = ((dw0 & 0xffff).min(dw0 >> 16) + 1) as usize;
        // Each pair's doorbells must be inside the registers mapped (a
        // large CAP.DSTRD leaves room for few; the admin pair's and the
        // first I/O pair's were checked with the stride).
        let fit = (REGS_LEN - DOORBELLS) / (2 * self.stride) - 1;
        let given = allocated.min(fit);
        if given < self.count {
            log!(
                warn,
                "disk: NVMe: the controller gives {allocated} I/O queue pairs ({fit} fit in its mapped doorbells) for {} namespaces; namespaces past the first {given} are not driven",
                self.count
            );
            for ns in self.namespaces.iter_mut().skip(given) {
                *ns = None;
            }
            self.count = given;
        }
        let size = u32::from(self.entries - 1) << 16;
        for i in 0..self.count {
            let Some(ns) = &self.namespaces[i] else { continue };
            let qid = u32::from(ns.io.id);
            let cq = ns.mem.phys() + IOCQ_AT as u64;
            let sq = ns.mem.phys() + IOSQ_AT as u64;
            // Physically contiguous; interrupts enabled (bit 1) on its
            // MSI-X entry (bits 31:16) when it has one.
            let irq = match ns.vector {
                Some(v) => u32::from(v) << 16 | 1 << 1,
                None => 0,
            };
            self.admin_command(ADMIN_CREATE_CQ, 0, cq, [size | qid, irq | 1, 0, 0, 0, 0])?;
            self.admin_command(ADMIN_CREATE_SQ, 0, sq, [size | qid, qid << 16 | 1, 0, 0, 0, 0])?;
        }
        Ok(())
    }

    /// Identify Controller, the active namespace list (or, from a
    /// controller older than 1.1 that refuses it, ids 1 to NN), and each
    /// namespace; one with a format this driver cannot use is noted in
    /// `refused` and skipped.
    fn identify(&mut self) -> Result<(), Error> {
        let id_page = self.control.phys() + IDENTIFY_AT as u64;
        let mut id = [0u8; PAGE];
        self.admin_command(ADMIN_IDENTIFY, 0, id_page, [CNS_CONTROLLER, 0, 0, 0, 0, 0])?;
        self.control.copy_out(IDENTIFY_AT, &mut id);
        let identity = parse_controller(&id);
        self.identity = identity;
        // MDTS in minimum pages (4 KiB, see `start`).
        if identity.mdts != 0 && identity.mdts < 16 {
            self.max_transfer = MAX_TRANSFER.min(PAGE << identity.mdts);
        }
        const LOOK: usize = 32;
        let (mut ids, mut n) = ([0u32; LOOK], 0);
        self.control.zero(IDENTIFY_AT, PAGE);
        match self.admin_command(ADMIN_IDENTIFY, 0, id_page, [CNS_ACTIVE_NAMESPACES, 0, 0, 0, 0, 0])
        {
            Ok(_) => {
                self.control.copy_out(IDENTIFY_AT, &mut id);
                (ids, n) = parse_active_list::<LOOK>(&id);
            }
            Err(Error::Command { status, .. }) => {
                log!(
                    info,
                    "disk: NVMe: no active namespace list ({status}); looking at namespaces 1 to {}",
                    identity.namespaces
                );
                for nsid in 1..=identity.namespaces.min(LOOK as u32) {
                    ids[n] = nsid;
                    n += 1;
                }
            }
            Err(e) => return Err(e),
        }
        let mut first_refusal = None;
        let mut refusals = 0;
        for &nsid in &ids[..n] {
            self.admin_command(ADMIN_IDENTIFY, nsid, id_page, [CNS_NAMESPACE, 0, 0, 0, 0, 0])?;
            self.control.copy_out(IDENTIFY_AT, &mut id);
            let sectors = match parse_namespace(nsid, &id) {
                Ok(sectors) => sectors,
                Err(Error::NoNamespace) => continue,
                Err(e) => {
                    first_refusal.get_or_insert(e);
                    if let Some(r) = self.refused.get_mut(refusals) {
                        *r = Some((nsid, e));
                    }
                    refusals += 1;
                    continue;
                }
            };
            if self.count == MAX_NAMESPACES {
                log!(
                    warn,
                    "disk: NVMe: namespace {nsid} is beyond the {MAX_NAMESPACES} a controller's disks are driven for; left alone"
                );
                continue;
            }
            let ns = self.namespace(nsid, sectors)?;
            self.namespaces[self.count] = Some(ns);
            self.count += 1;
        }
        if self.count == 0 {
            return Err(first_refusal.unwrap_or(Error::NoNamespace));
        }
        Ok(())
    }

    /// A namespace's queue memory and slots (as many as memory gives, at
    /// least one).
    fn namespace(&mut self, nsid: u32, sectors: u64) -> Result<Namespace<P::Mem>, Error> {
        let index = self.count;
        let mem = self.p.alloc(QUEUE_LEN).ok_or(Error::NoMemory)?;
        let mut slots: [Option<Slot<P::Mem>>; DEPTH] = [const { None }; DEPTH];
        let most = DEPTH.min(usize::from(self.entries) - 1);
        let mut depth = 0;
        for (i, slot) in slots.iter_mut().take(most).enumerate() {
            let Some(data) = self.p.alloc(MAX_TRANSFER) else { break };
            *slot = Some(Slot {
                data,
                flight: InFlight::None,
                cid: i as u16,
                completion: None,
                lost: false,
                started: 0,
            });
            depth += 1;
        }
        if depth == 0 {
            return Err(Error::NoMemory);
        }
        let vector = (self.vectors > 0).then(|| (1 + index as u16).min(self.vectors));
        let qid = 1 + index as u16;
        Ok(Namespace {
            nsid,
            sectors,
            io: Queue::new(qid, IOSQ_AT, IOCQ_AT, self.entries),
            mem,
            slots,
            depth,
            vector,
            seq: 0,
        })
    }

    fn sq_doorbell(&self, q: &Queue) -> usize {
        DOORBELLS + 2 * usize::from(q.id) * self.stride
    }

    fn cq_doorbell(&self, q: &Queue) -> usize {
        DOORBELLS + (2 * usize::from(q.id) + 1) * self.stride
    }

    /// The namespaces driven (each a disk), in the order found.
    pub fn units(&self) -> usize {
        self.count
    }

    /// Namespace `unit`'s id and size.
    pub fn unit(&self, unit: usize) -> Option<&Namespace<P::Mem>> {
        self.namespaces.get(unit)?.as_ref()
    }

    /// How many commands may be outstanding on namespace `unit`.
    pub fn depth(&self, unit: usize) -> usize {
        self.unit(unit).map_or(0, |ns| ns.depth)
    }

    /// The MSI-X entry namespace `unit`'s completions signal, if any.
    pub fn vector(&self, unit: usize) -> Option<u16> {
        self.unit(unit).and_then(|ns| ns.vector)
    }

    /// Writes a command at the admin queue's tail and rings its doorbell;
    /// the command id.
    fn submit_admin(&mut self, opcode: u8, nsid: u32, prp: (u64, u64), cdw: [u32; 6]) -> u16 {
        self.cid = self.cid.wrapping_add(1);
        let cid = self.cid;
        let mut q = self.admin;
        let at = q.sq_at + usize::from(q.sq_tail) * SQE;
        write_command(&mut self.control, at, opcode, cid, nsid, prp, cdw);
        q.sq_tail = (q.sq_tail + 1) % q.entries;
        self.admin = q;
        let doorbell = self.sq_doorbell(&q);
        self.p.write32(doorbell, u32::from(q.sq_tail));
        cid
    }

    /// The admin queue's next completion, if the controller posted one:
    /// consumed, its head doorbell rung. (command id, status, dword 0)
    fn reap_admin(&mut self) -> Option<(u16, Status, u32)> {
        let mut q = self.admin;
        let entry = reap(&self.control, &mut q)?;
        self.admin = q;
        let doorbell = self.cq_doorbell(&q);
        self.p.write32(doorbell, u32::from(q.cq_head));
        Some(entry)
    }

    /// An admin command, waited for; its completion's dword 0.
    fn admin_command(
        &mut self,
        opcode: u8,
        nsid: u32,
        prp1: u64,
        cdw: [u32; 6],
    ) -> Result<u32, Error> {
        let cid = self.submit_admin(opcode, nsid, (prp1, 0), cdw);
        let start = self.p.now_ns();
        loop {
            if let Some((id, status, dw0)) = self.reap_admin() {
                if id != cid {
                    continue;
                }
                return if status.ok() { Ok(dw0) } else { Err(Error::Command { opcode, status }) };
            }
            let csts = self.p.read32(CSTS);
            if csts & CSTS_CFS != 0 {
                return Err(Error::Fatal { csts });
            }
            if self.p.now_ns().saturating_sub(start) > COMMAND_TIMEOUT {
                return Err(Error::Timeout { opcode });
            }
            core::hint::spin_loop();
        }
    }

    pub fn max_transfer(&self) -> usize {
        self.max_transfer
    }

    fn check_transfer(&self, unit: usize, sector: u64, len: usize) -> Result<u32, DiskError> {
        let ns = self.unit(unit).ok_or(DiskError::OutOfRange)?;
        if len == 0 || len > self.max_transfer || !len.is_multiple_of(SECTOR) {
            return Err(DiskError::Unaligned);
        }
        if sector + (len / SECTOR) as u64 > ns.sectors {
            return Err(DiskError::OutOfRange);
        }
        Ok((len / SECTOR) as u32)
    }

    /// Submits `opcode` on namespace `unit`'s queue for slot `slot`.
    fn post(
        &mut self,
        unit: usize,
        slot: usize,
        opcode: u8,
        flight: InFlight,
        data: Option<&[u8]>,
    ) -> Result<Post, DiskError> {
        let now = self.p.now_ns();
        let ns =
            self.namespaces.get_mut(unit).and_then(Option::as_mut).ok_or(DiskError::OutOfRange)?;
        ns.seq = ns.seq.wrapping_add(1);
        let cid = (slot as u16) | (ns.seq & 0xfff) << 4;
        let list_at = PRP_LISTS_AT + slot * PAGE;
        let list = ns.mem.phys() + list_at as u64;
        let s = ns.slots.get_mut(slot).and_then(Option::as_mut).ok_or(DiskError::Device)?;
        let (prp, cdw) = match flight {
            InFlight::Read { sector, len } | InFlight::Write { sector, len } => {
                if let Some(d) = data {
                    s.data.copy_in(0, d);
                }
                let (prp1, prp2, entries) = prps(s.data.phys(), len, list);
                if prp2 == list {
                    for (i, e) in entries.iter().enumerate() {
                        ns.mem.write32(list_at + 8 * i, *e as u32);
                        ns.mem.write32(list_at + 8 * i + 4, (*e >> 32) as u32);
                    }
                }
                let blocks = (len / SECTOR) as u32;
                ((prp1, prp2), [sector as u32, (sector >> 32) as u32, blocks - 1, 0, 0, 0])
            }
            _ => ((0, 0), [0; 6]),
        };
        s.flight = flight;
        s.cid = cid;
        s.completion = None;
        s.lost = false;
        s.started = now;
        let mut q = ns.io;
        let at = q.sq_at + usize::from(q.sq_tail) * SQE;
        write_command(&mut ns.mem, at, opcode, cid, ns.nsid, prp, cdw);
        q.sq_tail = (q.sq_tail + 1) % q.entries;
        ns.io = q;
        let doorbell = self.sq_doorbell(&q);
        self.p.write32(doorbell, u32::from(q.sq_tail));
        Ok(Post::Posted)
    }

    pub fn start_read(
        &mut self,
        unit: usize,
        slot: usize,
        sector: u64,
        len: usize,
    ) -> Result<Post, DiskError> {
        self.check_transfer(unit, sector, len)?;
        self.post(unit, slot, IO_READ, InFlight::Read { sector, len }, None)
    }

    pub fn start_write(
        &mut self,
        unit: usize,
        slot: usize,
        sector: u64,
        data: &[u8],
    ) -> Result<Post, DiskError> {
        let len = data.len();
        self.check_transfer(unit, sector, len)?;
        self.post(unit, slot, IO_WRITE, InFlight::Write { sector, len }, Some(data))
    }

    /// A Flush, or nothing if there is no volatile write cache.
    pub fn start_flush(&mut self, unit: usize, slot: usize) -> Result<Post, DiskError> {
        if self.unit(unit).is_none() {
            return Err(DiskError::OutOfRange);
        }
        if !self.identity.write_cache {
            return Ok(Post::Done);
        }
        self.post(unit, slot, IO_FLUSH, InFlight::Flush, None)
    }

    /// Takes namespace `unit`'s new completions (each marks its slot
    /// done) and rings the completion queue's head doorbell; the slots
    /// that completed (a bit each).
    pub fn poll(&mut self, unit: usize) -> u32 {
        let Some(ns) = self.namespaces.get_mut(unit).and_then(Option::as_mut) else { return 0 };
        let mut q = ns.io;
        let mut done = 0u32;
        let mut reaped = false;
        while let Some((cid, status, _)) = reap(&ns.mem, &mut q) {
            reaped = true;
            let slot = usize::from(cid & 0xf);
            match ns.slots.get_mut(slot).and_then(Option::as_mut) {
                Some(s) if s.cid == cid && s.flight != InFlight::None && s.completion.is_none() => {
                    s.completion = Some(status);
                    done |= 1 << slot;
                }
                _ => log!(
                    warn,
                    "disk: NVMe: namespace {}: a completion for command {cid:#x}, which is not outstanding ({status})",
                    ns.nsid
                ),
            }
        }
        ns.io = q;
        if reaped {
            let doorbell = self.cq_doorbell(&q);
            self.p.write32(doorbell, u32::from(q.cq_head));
        }
        done
    }

    /// Where slot `slot` of namespace `unit` is.
    pub fn state(&self, unit: usize, slot: usize) -> SlotState {
        let Some(s) = self.unit(unit).and_then(|ns| ns.slots.get(slot)?.as_ref()) else {
            return SlotState::Idle;
        };
        match (s.flight, s.lost, s.completion) {
            (InFlight::None, ..) => SlotState::Idle,
            (_, true, _) => SlotState::Lost,
            (_, _, Some(_)) => SlotState::Done,
            _ => SlotState::Pending,
        }
    }

    /// Lets slot `slot` go without its result (a request given up on).
    pub fn forget(&mut self, unit: usize, slot: usize) {
        if let Some(s) = self.slot_mut(unit, slot) {
            s.flight = InFlight::None;
            s.lost = false;
            s.completion = None;
        }
    }

    fn slot_mut(&mut self, unit: usize, slot: usize) -> Option<&mut Slot<P::Mem>> {
        self.namespaces.get_mut(unit)?.as_mut()?.slots.get_mut(slot)?.as_mut()
    }

    /// Whether the controller stopped for good (for a caller that cannot
    /// wait for `reset`: the panic path).
    pub fn failed(&self) -> bool {
        let csts = self.p.read32(CSTS);
        csts == !0 || csts & CSTS_CFS != 0 || csts & CSTS_RDY == 0
    }

    /// The oldest outstanding command that did not complete in
    /// COMMAND_TIMEOUT, if any: (nsid, slot, what).
    fn timed_out(&self) -> Option<(u32, usize, InFlight)> {
        let now = self.p.now_ns();
        for ns in self.namespaces.iter().flatten() {
            for (i, s) in ns.slots.iter().enumerate() {
                let Some(s) = s else { continue };
                if s.flight != InFlight::None
                    && s.completion.is_none()
                    && !s.lost
                    && now.saturating_sub(s.started) > COMMAND_TIMEOUT
                {
                    return Some((ns.nsid, i, s.flight));
                }
            }
        }
        None
    }

    fn reset_reason(&self) -> Option<&'static str> {
        let csts = self.p.read32(CSTS);
        if csts == !0 {
            return Some("the controller does not answer");
        }
        if csts & CSTS_CFS != 0 {
            return Some("controller fatal status");
        }
        if csts & CSTS_RDY == 0 || self.p.read32(CC) & CC_EN == 0 {
            return Some("the controller was disabled (reset)");
        }
        if self.timed_out().is_some() {
            return Some("a command did not complete in 30 s");
        }
        None
    }

    /// Whether the controller must be set up again (`reset`): it reported
    /// a fatal status, was disabled under the driver, or a command did not
    /// complete in COMMAND_TIMEOUT. Logged with the outstanding commands.
    pub fn needs_reset(&self) -> bool {
        let Some(why) = self.reset_reason() else { return false };
        log!(
            warn,
            "disk: NVMe: {why} (CSTS {:#x}, CC {:#x}; {} outstanding{})",
            self.p.read32(CSTS),
            self.p.read32(CC),
            self.outstanding(),
            Outstanding(self)
        );
        true
    }

    /// Commands outstanding on all namespaces.
    pub fn outstanding(&self) -> usize {
        self.namespaces
            .iter()
            .flatten()
            .flat_map(|ns| ns.slots.iter().flatten())
            .filter(|s| s.flight != InFlight::None && s.completion.is_none() && !s.lost)
            .count()
    }

    /// Sets the controller up again (ARCHITECTURE invariant 4): a
    /// controller reset, the admin queues, each namespace's I/O queue
    /// pair. The commands outstanding are lost (their callers submit
    /// them again).
    pub fn reset(&mut self) -> Result<(), Error> {
        self.bring_up(false)
    }

    /// For `diskreset=`: disables the controller under the driver.
    pub fn reset_now(&mut self) {
        let cc = self.p.read32(CC);
        self.p.write32(CC, cc & !CC_EN);
    }

    /// The result of slot `slot`'s completed command, and the slot free
    /// again; an error status is logged with the command.
    pub fn finish(&mut self, unit: usize, slot: usize) -> Result<(), DiskError> {
        let nsid = self.unit(unit).map_or(0, |ns| ns.nsid);
        let s = self.slot_mut(unit, slot).ok_or(DiskError::Device)?;
        let flight = core::mem::replace(&mut s.flight, InFlight::None);
        let lost = core::mem::replace(&mut s.lost, false);
        if flight == InFlight::None {
            return Ok(());
        }
        match s.completion.take() {
            Some(status) if status.ok() && !lost => Ok(()),
            Some(status) => {
                log!(warn, "disk: NVMe: namespace {nsid}: {flight:?} failed: {status}");
                Err(DiskError::Device)
            }
            None => Err(DiskError::Device),
        }
    }

    /// Copies slot `slot`'s completed read into `out`.
    pub fn finish_read(
        &mut self,
        unit: usize,
        slot: usize,
        out: &mut [u8],
    ) -> Result<(), DiskError> {
        let s = self.slot_mut(unit, slot).ok_or(DiskError::Device)?;
        let InFlight::Read { len, .. } = s.flight else { return Err(DiskError::Device) };
        self.finish(unit, slot)?;
        let s = self.slot_mut(unit, slot).ok_or(DiskError::Device)?;
        if out.len() != len {
            return Err(DiskError::Device);
        }
        s.data.copy_out(0, out);
        Ok(())
    }
}

/// The outstanding commands, for a log line: `: namespace 1 slot 3
/// Read { .. } for 31 s, ...` (the first few).
struct Outstanding<'a, P: Platform>(&'a Nvme<P>);

impl<P: Platform> core::fmt::Display for Outstanding<'_, P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let now = self.0.p.now_ns();
        let mut shown = 0;
        for ns in self.0.namespaces.iter().flatten() {
            for (i, s) in ns.slots.iter().enumerate() {
                let Some(s) = s else { continue };
                if s.flight == InFlight::None || s.completion.is_some() || s.lost || shown == 4 {
                    continue;
                }
                let sep = if shown == 0 { ": " } else { ", " };
                let ms = now.saturating_sub(s.started) / hw::MS;
                write!(f, "{sep}namespace {} slot {i} {:?} for {ms} ms", ns.nsid, s.flight)?;
                shown += 1;
            }
        }
        Ok(())
    }
}

/// Writes a submission queue entry at `at`.
fn write_command<M: Mem>(
    mem: &mut M,
    at: usize,
    opcode: u8,
    cid: u16,
    nsid: u32,
    prp: (u64, u64),
    cdw: [u32; 6],
) {
    mem.zero(at, SQE);
    mem.write32(at, u32::from(opcode) | u32::from(cid) << 16);
    mem.write32(at + 4, nsid);
    mem.write32(at + 24, prp.0 as u32);
    mem.write32(at + 28, (prp.0 >> 32) as u32);
    mem.write32(at + 32, prp.1 as u32);
    mem.write32(at + 36, (prp.1 >> 32) as u32);
    for (i, v) in cdw.iter().enumerate() {
        mem.write32(at + 40 + 4 * i, *v);
    }
}

/// The next completion on queue `q` in `mem`, if the controller posted one
/// (its phase tag is the current phase): consumed (the caller rings the
/// head doorbell). (command id, status, dword 0)
fn reap<M: Mem>(mem: &M, q: &mut Queue) -> Option<(u16, Status, u32)> {
    let at = q.cq_at + usize::from(q.cq_head) * CQE;
    let dw3 = mem.read32(at + 12);
    if (dw3 >> 16 & 1 != 0) != q.phase {
        return None;
    }
    let dw0 = mem.read32(at);
    q.cq_head += 1;
    if q.cq_head == q.entries {
        q.cq_head = 0;
        q.phase = !q.phase;
    }
    Some((dw3 as u16, Status::from_dw3(dw3), dw0))
}

#[cfg(not(test))]
mod kernel {
    use super::{MAX_NAMESPACES, Nvme, REGS_LEN};
    use crate::arch::mmio::Mmio;
    use crate::arch::msix::{self, Msix};
    use crate::arch::pci::{self, Function};
    use crate::disk::hw::KernelPlatform;

    const CLASS_STORAGE: u8 = 0x01;
    const SUBCLASS_NVM: u8 = 0x08;
    const PROG_IF_NVME: u32 = 0x02;

    /// Every NVMe controller, in PCI order (the first `N`).
    pub fn find<const N: usize>() -> [Option<Function>; N] {
        let mut found: [Option<Function>; N] = [None; N];
        let mut n = 0;
        pci::for_each(|f| {
            let prog_if = f.config_u32(0x08) >> 8 & 0xff;
            if n < N
                && f.class == CLASS_STORAGE
                && f.subclass == SUBCLASS_NVM
                && prog_if == PROG_IF_NVME
            {
                pci::claim(f.address, "nvme");
                found[n] = Some(*f);
                n += 1;
            }
        });
        found
    }

    /// The MSI-X entries for the I/O completion queues: entries 1 up to
    /// one per namespace driven at most (entry 0 is the admin queue's,
    /// which is polled), each raising `callback`; how many were routed
    /// (0, and no MSI-X, when none could be: the queues are polled,
    /// logged with why).
    fn interrupts(f: &Function, callback: fn()) -> (Option<Msix>, u16) {
        if super::super::FORCE_POLL.load(core::sync::atomic::Ordering::Relaxed) {
            info!("disk: NVMe at {}: completions polled (diskpoll)", f.address);
            return (None, 0);
        }
        let mut table = match Msix::new(f) {
            Ok(t) => t,
            Err(e) => {
                warn!("disk: NVMe at {}: no MSI-X ({e:?}); its completions are polled", f.address);
                return (None, 0);
            }
        };
        let wanted = usize::from(table.capability().table_size)
            .saturating_sub(1)
            .min(MAX_NAMESPACES)
            .min(msix::MAX_ROUTED);
        let mut routed = 0u16;
        for entry in 1..=wanted as u16 {
            match table.route(entry, Some(callback)) {
                Ok(_) => routed += 1,
                Err(e) => {
                    warn!(
                        "disk: NVMe at {}: MSI-X entry {entry} not routed ({e:?}); {} routed",
                        f.address, routed
                    );
                    break;
                }
            }
        }
        if routed == 0 {
            warn!("disk: NVMe at {}: no MSI-X entry routed; its completions are polled", f.address);
            return (None, 0);
        }
        (Some(table), routed)
    }

    /// Sets NVMe controller `f` (one of `find`'s) up, its completions
    /// raising `callback` when MSI-X can be had; one that is not usable
    /// says why in the log.
    pub fn probe(f: &Function, callback: fn()) -> Option<(Nvme<KernelPlatform>, Option<Msix>)> {
        // In a domain of its own before it can reach memory.
        let iommu = KernelPlatform::attach(f);
        f.enable_memory_and_dma();
        let regs = match Mmio::bar(f, 0, REGS_LEN) {
            Ok(regs) => regs,
            Err(e) => {
                warn!("disk: NVMe at {}: its registers could not be mapped ({e:?})", f.address);
                return None;
            }
        };
        let (msix, vectors) = interrupts(f, callback);
        match Nvme::start(KernelPlatform::new(regs, iommu), vectors) {
            Ok(dev) => {
                for (nsid, e) in dev.refused.iter().flatten() {
                    warn!("disk: NVMe at {}: namespace {nsid} not driven: {e}", f.address);
                }
                Some((dev, msix))
            }
            Err(e) => {
                warn!("disk: NVMe at {}: not usable: {e}", f.address);
                None
            }
        }
    }
}

#[cfg(not(test))]
pub use kernel::{find, probe};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::disk::hw::fake::{Clock, FakeMem, Phys, Shared};
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::rc::Rc;
    use std::vec::Vec;

    #[test]
    fn prps_by_length() {
        let (p1, p2, _) = prps(0x10000, 512, 0x9000);
        assert_eq!((p1, p2), (0x10000, 0));
        let (_, p2, _) = prps(0x10000, 4096, 0x9000);
        assert_eq!(p2, 0);
        let (_, p2, _) = prps(0x10000, 8192, 0x9000);
        assert_eq!(p2, 0x11000);
        let (_, p2, list) = prps(0x10000, 3 * 4096 + 512, 0x9000);
        assert_eq!(p2, 0x9000);
        assert_eq!(list[..4], [0x11000, 0x12000, 0x13000, 0]);
        let (_, _, list) = prps(0x10000, MAX_TRANSFER, 0x9000);
        assert_eq!(list[14], 0x1f000);
        assert_eq!(list[15], 0);
    }

    #[test]
    fn status_is_decoded() {
        // Phase 1, SC 0x80, SCT 0: LBA out of range.
        let s = Status::from_dw3(1 << 16 | 0x80 << 17);
        assert_eq!((s.sct, s.sc, s.dnr), (0, 0x80, false));
        assert_eq!(s.text(), "LBA out of range");
        let s = Status::from_dw3(2 << 25 | 0x81 << 17 | 1 << 31);
        assert_eq!(s.text(), "unrecovered read error");
        assert!(s.dnr && !s.ok());
        assert!(Status::from_dw3(1 << 16 | 0x1234).ok());
        assert_eq!(Status::from_dw3(7 << 25 | 1 << 17).text(), "vendor specific status");
    }

    fn namespace(sectors: u64, lbads: u32, metadata: u16) -> [u8; PAGE] {
        let mut id = [0u8; PAGE];
        id[..8].copy_from_slice(&sectors.to_le_bytes());
        id[25] = 1;
        id[26] = 1;
        id[128..132].copy_from_slice(&(12u32 << 16).to_le_bytes());
        id[132..136].copy_from_slice(&(lbads << 16 | u32::from(metadata)).to_le_bytes());
        id
    }

    fn controller(namespaces: u32) -> [u8; PAGE] {
        let mut id = [0u8; PAGE];
        id[4..24].copy_from_slice(b"gala0               ");
        id[24..64].copy_from_slice(b"QEMU NVMe Ctrl                          ");
        id[64..72].copy_from_slice(b"8.2.2   ");
        id[77] = 7;
        id[516..520].copy_from_slice(&namespaces.to_le_bytes());
        id[525] = 1;
        id
    }

    #[test]
    fn identify_is_parsed() {
        let c = parse_controller(&controller(1));
        assert_eq!(c.model.as_str(), "QEMU NVMe Ctrl");
        assert_eq!(c.serial.as_str(), "gala0");
        assert_eq!(c.firmware.as_str(), "8.2.2");
        assert_eq!((c.mdts, c.namespaces, c.write_cache), (7, 1, true));
        assert_eq!(parse_namespace(1, &namespace(32768, 9, 0)), Ok(32768));
        assert_eq!(
            parse_namespace(2, &namespace(32768, 12, 0)),
            Err(Error::Format { nsid: 2, block: 4096, metadata: 0 })
        );
        assert_eq!(
            parse_namespace(1, &namespace(32768, 9, 8)),
            Err(Error::Format { nsid: 1, block: 512, metadata: 8 })
        );
        assert_eq!(parse_namespace(1, &namespace(0, 9, 0)), Err(Error::NoNamespace));
        let mut list = [0u8; PAGE];
        list[..4].copy_from_slice(&1u32.to_le_bytes());
        list[4..8].copy_from_slice(&5u32.to_le_bytes());
        assert_eq!(parse_active_list::<4>(&list), ([1, 5, 0, 0], 2));
    }

    /// A queue pair as the controller sees it.
    #[derive(Clone, Copy, Debug)]
    struct Q {
        sq: u64,
        cq: u64,
        entries: u16,
        sq_head: u16,
        cq_tail: u16,
        phase: bool,
        /// The completion queue's interrupt: enabled, its MSI-X entry.
        irq: Option<u16>,
    }

    /// A model of an NVMe controller with namespaces, executing the
    /// commands up to a submission queue's tail when its doorbell rings;
    /// with `hold`, an I/O command's data moves at once but its completion
    /// waits for `release`.
    struct Ctrl {
        cap: u64,
        cc: u32,
        csts: u32,
        aqa: u32,
        asq: u64,
        acq: u64,
        /// Per queue id.
        queues: [Option<Q>; 10],
        /// The I/O queue pairs it gives (Set Features), at most.
        max_queues: u32,
        /// The namespaces by id: their Identify data and their blocks.
        namespaces: BTreeMap<u32, ([u8; PAGE], Vec<u8>)>,
        controller: [u8; PAGE],
        /// Identify's active namespace list is refused (before NVMe 1.1).
        no_active_list: bool,
        /// The next I/O command completes with this status (SCT << 8 | SC).
        fail_next: Option<u16>,
        hang: bool,
        hold: bool,
        /// Completions held: (queue id, command id, status).
        held: Vec<(usize, u16, u16)>,
        commands: Vec<(u8, u64, u32)>,
        /// Admin commands' dwords 10 and 11.
        admin_cdw: Vec<(u8, u32, u32)>,
        doorbells: Vec<(usize, u32)>,
    }

    struct FakeNvme {
        c: Rc<RefCell<Ctrl>>,
        phys: Shared,
        clock: Clock,
    }

    fn nvme(sectors: u64) -> (FakeNvme, Rc<RefCell<Ctrl>>) {
        let mut namespaces = BTreeMap::new();
        namespaces.insert(1, (namespace(sectors, 9, 0), std::vec![0; sectors as usize * SECTOR]));
        let state = Rc::new(RefCell::new(Ctrl {
            // MQES 63, CSS NVM, TO 1 (500 ms), DSTRD 0, MPSMIN 0.
            cap: 63 | 1 << 24 | CAP_CSS_NVM,
            cc: 0,
            csts: 0,
            aqa: 0,
            asq: 0,
            acq: 0,
            queues: [None; 10],
            max_queues: 64,
            namespaces,
            controller: controller(1),
            no_active_list: false,
            fail_next: None,
            hang: false,
            hold: false,
            held: Vec::new(),
            commands: Vec::new(),
            admin_cdw: Vec::new(),
            doorbells: Vec::new(),
        }));
        let fake = FakeNvme { c: state.clone(), phys: Phys::shared(), clock: Clock::default() };
        (fake, state)
    }

    /// A second namespace of `sectors` (and NN 2).
    fn add_namespace(state: &Rc<RefCell<Ctrl>>, nsid: u32, sectors: u64, lbads: u32) {
        let mut c = state.borrow_mut();
        c.namespaces
            .insert(nsid, (namespace(sectors, lbads, 0), std::vec![0; sectors as usize * SECTOR]));
        let nn = *c.namespaces.keys().max().unwrap();
        c.controller[516..520].copy_from_slice(&nn.to_le_bytes());
    }

    impl Ctrl {
        /// Gathers the data pages of a transfer from its PRPs.
        fn pages(m: &mut Phys, prp1: u64, prp2: u64, len: usize) -> Vec<u64> {
            let n = len.div_ceil(PAGE);
            let mut pages = std::vec![prp1];
            if n == 2 {
                pages.push(prp2);
            } else if n > 2 {
                for i in 0..n - 1 {
                    pages.push(m.read64(prp2 + 8 * i as u64));
                }
            }
            pages
        }

        fn complete(&mut self, m: &mut Phys, qid: usize, cid: u16, status: u16, dw0: u32) {
            let q = self.queues[qid].as_mut().expect("completion queue");
            let entry = q.cq + u64::from(q.cq_tail) * CQE as u64;
            m.write32(entry, dw0);
            m.write32(entry + 8, u32::from(q.sq_head) | (qid as u32) << 16);
            m.write32(
                entry + 12,
                u32::from(cid) | u32::from(q.phase) << 16 | u32::from(status) << 17,
            );
            q.cq_tail += 1;
            if q.cq_tail == q.entries {
                q.cq_tail = 0;
                q.phase = !q.phase;
            }
        }

        fn admin(
            &mut self,
            m: &mut Phys,
            opcode: u8,
            nsid: u32,
            prp1: u64,
            cdw: &[u32],
        ) -> (u16, u32) {
            self.commands.push((opcode, prp1, cdw[0]));
            self.admin_cdw.push((opcode, cdw[0], cdw[1]));
            match opcode {
                ADMIN_IDENTIFY if cdw[0] == CNS_CONTROLLER => m.write(prp1, &self.controller),
                ADMIN_IDENTIFY if cdw[0] == CNS_ACTIVE_NAMESPACES => {
                    if self.no_active_list {
                        return (2, 0);
                    }
                    let mut list = [0u8; PAGE];
                    for (i, id) in self.namespaces.keys().enumerate() {
                        list[4 * i..4 * i + 4].copy_from_slice(&id.to_le_bytes());
                    }
                    m.write(prp1, &list);
                }
                ADMIN_IDENTIFY => match self.namespaces.get(&nsid) {
                    Some((id, _)) => m.write(prp1, id),
                    None => m.write(prp1, &[0u8; PAGE]),
                },
                ADMIN_SET_FEATURES => {
                    assert_eq!(cdw[0], FEATURE_QUEUES);
                    let want = cdw[1] & 0xffff;
                    assert_eq!(want, cdw[1] >> 16);
                    let n = want.min(self.max_queues - 1);
                    return (0, n | n << 16);
                }
                ADMIN_CREATE_CQ => {
                    let qid = (cdw[0] & 0xffff) as usize;
                    assert_eq!(cdw[1] & 1, 1, "not physically contiguous");
                    let irq = (cdw[1] & 2 != 0).then_some((cdw[1] >> 16) as u16);
                    let n = (cdw[0] >> 16) as u16 + 1;
                    self.queues[qid] = Some(Q {
                        sq: 0,
                        cq: prp1,
                        entries: n,
                        sq_head: 0,
                        cq_tail: 0,
                        phase: true,
                        irq,
                    });
                }
                ADMIN_CREATE_SQ => {
                    let qid = (cdw[0] & 0xffff) as usize;
                    assert_eq!(cdw[1], (qid as u32) << 16 | 1, "SQ not on its own CQ");
                    let q = self.queues[qid].as_mut().expect("SQ before its CQ");
                    q.sq = prp1;
                }
                _ => return (1, 0),
            }
            (0, 0)
        }

        fn run(&mut self, qid: usize, tail: u16, phys: &Shared) {
            let mut m = phys.borrow_mut();
            let Some(q) = self.queues[qid] else {
                panic!("doorbell of queue {qid}, which does not exist");
            };
            let mut head = q.sq_head;
            while head != tail {
                let at = q.sq + u64::from(head) * SQE as u64;
                head = (head + 1) % q.entries;
                self.queues[qid].as_mut().unwrap().sq_head = head;
                let dw0 = m.read32(at);
                let (opcode, cid) = (dw0 as u8, (dw0 >> 16) as u16);
                let nsid = m.read32(at + 4);
                let prp1 = m.read64(at + 24);
                let prp2 = m.read64(at + 32);
                let cdw: Vec<u32> = (0..6).map(|i| m.read32(at + 40 + 4 * i)).collect();
                if qid == 0 {
                    let (status, dw0) = self.admin(&mut m, opcode, nsid, prp1, &cdw);
                    self.complete(&mut m, 0, cid, status, dw0);
                    continue;
                }
                let lba = u64::from(cdw[0]) | u64::from(cdw[1]) << 32;
                let blocks = (cdw[2] & 0xffff) + 1;
                self.commands.push((opcode, lba, blocks));
                if self.hang {
                    continue;
                }
                let mut status = 0;
                let at = lba as usize * SECTOR;
                let len = blocks as usize * SECTOR;
                if let Some(s) = self.fail_next.take() {
                    status = s;
                } else {
                    let pages = Self::pages(&mut m, prp1, prp2, len);
                    let disk = &mut self.namespaces.get_mut(&nsid).expect("namespace").1;
                    match opcode {
                        IO_READ | IO_WRITE => {
                            for (i, page) in pages.iter().enumerate() {
                                let part = (len - i * PAGE).min(PAGE);
                                let bytes = &mut disk[at + i * PAGE..][..part];
                                if opcode == IO_READ {
                                    m.write(*page, bytes);
                                } else {
                                    m.read(*page, bytes);
                                }
                            }
                        }
                        IO_FLUSH => {}
                        _ => status = 1,
                    }
                }
                if self.hold {
                    self.held.push((qid, cid, status));
                } else {
                    self.complete(&mut m, qid, cid, status, 0);
                }
            }
        }
    }

    impl FakeNvme {
        /// Posts the held completions in the order `order` gives (indices
        /// into the held list).
        fn release(state: &Rc<RefCell<Ctrl>>, phys: &Shared, order: &[usize]) {
            let mut c = state.borrow_mut();
            let held = c.held.clone();
            let mut m = phys.borrow_mut();
            for &i in order {
                let (qid, cid, status) = held[i];
                c.complete(&mut m, qid, cid, status, 0);
            }
            c.held = held
                .into_iter()
                .enumerate()
                .filter(|(i, _)| !order.contains(i))
                .map(|(_, h)| h)
                .collect();
        }
    }

    impl Platform for FakeNvme {
        type Mem = FakeMem;
        fn read32(&self, offset: usize) -> u32 {
            let c = self.c.borrow();
            match offset {
                0x00 => c.cap as u32,
                0x04 => (c.cap >> 32) as u32,
                VS => 0x0001_0400,
                CC => c.cc,
                CSTS => c.csts,
                _ => 0,
            }
        }

        fn write32(&mut self, offset: usize, v: u32) {
            let mut c = self.c.borrow_mut();
            c.doorbells.push((offset, v));
            match offset {
                CC => {
                    if v & CC_EN != 0 && c.cc & CC_EN == 0 {
                        assert_eq!(v & 0x00ff_0000, CC_QUEUE_ENTRIES);
                        let n = (c.aqa & 0xfff) as u16 + 1;
                        let (asq, acq) = (c.asq, c.acq);
                        c.queues = [None; 10];
                        c.queues[0] = Some(Q {
                            sq: asq,
                            cq: acq,
                            entries: n,
                            sq_head: 0,
                            cq_tail: 0,
                            phase: true,
                            irq: Some(0),
                        });
                        c.held.clear();
                        c.csts = CSTS_RDY;
                    } else if v & CC_EN == 0 {
                        c.queues = [None; 10];
                        c.held.clear();
                        c.csts = 0;
                    }
                    c.cc = v;
                }
                AQA => c.aqa = v,
                ASQ => c.asq = c.asq & !0xffff_ffff | u64::from(v),
                0x2c => c.asq = c.asq & 0xffff_ffff | u64::from(v) << 32,
                ACQ => c.acq = c.acq & !0xffff_ffff | u64::from(v),
                0x34 => c.acq = c.acq & 0xffff_ffff | u64::from(v) << 32,
                o if (DOORBELLS..REGS_LEN).contains(&o) => {
                    let stride = 4 << (c.cap >> 32 & 0xf);
                    let qid = (o - DOORBELLS) / (2 * stride);
                    assert!(qid < c.queues.len(), "doorbell {o:#x}");
                    if (o - DOORBELLS).is_multiple_of(2 * stride) {
                        c.run(qid, v as u16, &self.phys);
                    }
                }
                other => panic!("write to register {other:#x}"),
            }
        }

        fn alloc(&mut self, bytes: usize) -> Option<FakeMem> {
            let at = self.phys.borrow_mut().alloc(bytes);
            Some(FakeMem { phys: self.phys.clone(), at, len: bytes })
        }

        fn now_ns(&self) -> u64 {
            self.clock.now()
        }
    }

    /// Polls namespace `unit` until slot `slot` is done.
    fn run(dev: &mut Nvme<FakeNvme>, unit: usize, slot: usize) -> bool {
        (0..10).any(|_| {
            dev.poll(unit);
            dev.state(unit, slot) == SlotState::Done
        })
    }

    #[test]
    fn brings_the_controller_up() {
        let (fake, state) = nvme(64);
        let dev = Nvme::start(fake, 0).unwrap();
        assert_eq!(
            (dev.units(), dev.unit(0).unwrap().sectors, dev.unit(0).unwrap().nsid),
            (1, 64, 1)
        );
        assert_eq!(dev.identity.model.as_str(), "QEMU NVMe Ctrl");
        // MDTS 7: 512 KiB, more than the buffer.
        assert_eq!(dev.max_transfer(), MAX_TRANSFER);
        assert_eq!(dev.depth(0), DEPTH);
        let opcodes: Vec<u8> = state.borrow().commands.iter().map(|c| c.0).collect();
        assert_eq!(
            opcodes,
            [ADMIN_IDENTIFY, ADMIN_IDENTIFY, ADMIN_IDENTIFY, ADMIN_SET_FEATURES, 0x05, 0x01]
        );
        let c = state.borrow();
        assert_eq!(c.aqa, 15 << 16 | 15);
        // Polled: the completion queue has no interrupt.
        assert_eq!(c.queues[1].unwrap().irq, None);
    }

    #[test]
    fn completion_queues_signal_their_msix_entries() {
        let (fake, state) = nvme(64);
        add_namespace(&state, 2, 32, 9);
        add_namespace(&state, 3, 32, 9);
        // Two entries routed: namespace 1 on entry 1, the others share 2.
        let dev = Nvme::start(fake, 2).unwrap();
        assert_eq!(dev.units(), 3);
        assert_eq!((dev.vector(0), dev.vector(1), dev.vector(2)), (Some(1), Some(2), Some(2)));
        let c = state.borrow();
        assert_eq!(
            (c.queues[1].unwrap().irq, c.queues[2].unwrap().irq, c.queues[3].unwrap().irq),
            (Some(1), Some(2), Some(2))
        );
        // One Set Features for three pairs (zero-based 2).
        assert!(
            c.admin_cdw.iter().any(|&(op, _, c11)| op == ADMIN_SET_FEATURES && c11 == 2 << 16 | 2)
        );
    }

    #[test]
    fn refuses_formats_it_cannot_use() {
        let (fake, state) = nvme(64);
        state.borrow_mut().namespaces.get_mut(&1).unwrap().0 = namespace(64, 12, 0);
        assert_eq!(
            Nvme::start(fake, 0).err(),
            Some(Error::Format { nsid: 1, block: 4096, metadata: 0 })
        );
        assert_eq!(state.borrow().cc & CC_EN, 0, "left enabled after a refusal");
        let (fake, state) = nvme(64);
        state.borrow_mut().cap |= 1 << 48;
        assert_eq!(Nvme::start(fake, 0).err(), Some(Error::PageSize { mpsmin: 1 }));
        // A namespace it cannot use beside one it can: the other is driven.
        let (fake, state) = nvme(64);
        add_namespace(&state, 2, 64, 12);
        let dev = Nvme::start(fake, 0).unwrap();
        assert_eq!(dev.units(), 1);
        assert_eq!(dev.refused[0], Some((2, Error::Format { nsid: 2, block: 4096, metadata: 0 })));
    }

    /// CAP.MQES (zero-based) of 0xffff is 65536 entries, the most a
    /// controller may declare: gala's queues stay at QUEUE_ENTRIES. 0 is
    /// invalid (NVMe base specification, CAP.MQES): the controller is
    /// refused. A small one limits the queue depth (a queue is full one
    /// entry before its head).
    #[test]
    fn the_queue_size_follows_mqes_whatever_it_says() {
        let (fake, state) = nvme(64);
        state.borrow_mut().cap |= 0xffff;
        let mut dev = Nvme::start(fake, 0).unwrap();
        assert_eq!(state.borrow().aqa, 15 << 16 | 15);
        for _ in 0..2 * QUEUE_ENTRIES {
            dev.start_read(0, 0, 0, 512).unwrap();
            assert!(run(&mut dev, 0, 0));
            dev.finish_read(0, 0, &mut [0u8; 512]).unwrap();
        }
        let (fake, state) = nvme(64);
        state.borrow_mut().cap &= !0xffff;
        assert_eq!(Nvme::start(fake, 0).err(), Some(Error::QueueSize { mqes: 0 }));
        let (fake, state) = nvme(64);
        let cap = state.borrow().cap;
        state.borrow_mut().cap = cap & !0xffff | 3;
        let dev = Nvme::start(fake, 0).unwrap();
        assert_eq!(dev.depth(0), 3);
    }

    #[test]
    fn a_small_mdts_limits_the_transfer() {
        let (fake, state) = nvme(64);
        state.borrow_mut().controller[77] = 2;
        assert_eq!(Nvme::start(fake, 0).unwrap().max_transfer(), 16 * 1024);
    }

    #[test]
    fn reads_and_writes_through_every_prp_shape() {
        let (fake, state) = nvme(512);
        let mut dev = Nvme::start(fake, 0).unwrap();
        // More commands than queue entries: the queues wrap and the phase flips.
        let lens = [512, 4096, 8192, 12288, MAX_TRANSFER, 512, 1024, 4608, 65024, 512];
        for round in 0..2 {
            for (i, len) in lens.into_iter().enumerate() {
                let data: Vec<u8> = (0..len).map(|b| (b + i * 13 + round) as u8).collect();
                let sector = 3 + i as u64 * 7;
                let slot = (i + round) % DEPTH;
                dev.start_write(0, slot, sector, &data).unwrap();
                assert!(run(&mut dev, 0, slot));
                dev.finish(0, slot).unwrap();
                let mut out = std::vec![0u8; len];
                dev.start_read(0, slot, sector, len).unwrap();
                assert!(run(&mut dev, 0, slot));
                dev.finish_read(0, slot, &mut out).unwrap();
                assert_eq!(out, data, "{len} bytes");
            }
        }
        dev.start_flush(0, 0).unwrap();
        assert!(run(&mut dev, 0, 0));
        dev.finish(0, 0).unwrap();
        assert_eq!(state.borrow().commands.last(), Some(&(IO_FLUSH, 0, 1)));
        assert_eq!(dev.start_read(0, 0, 511, 1024), Err(DiskError::OutOfRange));
    }

    /// Several commands outstanding at once, completed in another order
    /// than submitted: each slot gets its own completion and data.
    #[test]
    fn commands_outstanding_together_complete_in_any_order() {
        let (fake, state) = nvme(256);
        let phys = fake.phys.clone();
        let mut dev = Nvme::start(fake, 1).unwrap();
        for slot in 0..4 {
            let data = std::vec![0x10 + slot as u8; 4096];
            dev.start_write(0, slot, slot as u64 * 8, &data).unwrap();
            dev.poll(0);
            dev.finish(0, slot).unwrap();
        }
        state.borrow_mut().hold = true;
        for slot in 0..4 {
            dev.start_read(0, slot, slot as u64 * 8, 4096).unwrap();
        }
        assert_eq!(dev.poll(0), 0);
        assert!((0..4).all(|s| dev.state(0, s) == SlotState::Pending));
        FakeNvme::release(&state, &phys, &[2, 0]);
        assert_eq!(dev.poll(0), 0b0101);
        assert_eq!(dev.state(0, 1), SlotState::Pending);
        let mut out = [0u8; 4096];
        dev.finish_read(0, 2, &mut out).unwrap();
        assert_eq!(out[0], 0x12);
        FakeNvme::release(&state, &phys, &[1, 0]);
        assert_eq!(dev.poll(0), 0b1010);
        for slot in [3, 1, 0] {
            dev.finish_read(0, slot, &mut out).unwrap();
            assert_eq!(out[4095], 0x10 + slot as u8);
        }
    }

    #[test]
    fn each_namespace_is_a_disk_on_its_own_queue() {
        let (fake, state) = nvme(64);
        add_namespace(&state, 4, 128, 9);
        let mut dev = Nvme::start(fake, 0).unwrap();
        assert_eq!(dev.units(), 2);
        assert_eq!((dev.unit(1).unwrap().nsid, dev.unit(1).unwrap().sectors), (4, 128));
        dev.start_write(1, 0, 100, &[0xab; 512]).unwrap();
        dev.start_write(0, 0, 10, &[0xcd; 512]).unwrap();
        assert!(run(&mut dev, 1, 0) && run(&mut dev, 0, 0));
        dev.finish(1, 0).unwrap();
        dev.finish(0, 0).unwrap();
        let c = state.borrow();
        assert_eq!(c.namespaces[&4].1[100 * SECTOR], 0xab);
        assert_eq!(c.namespaces[&1].1[10 * SECTOR], 0xcd);
        // Queue 2's submission doorbell (0x1010) rang for namespace 4.
        assert!(c.doorbells.iter().any(|&(o, _)| o == 0x1010));
        drop(c);
        assert_eq!(dev.start_read(0, 0, 64, 512), Err(DiskError::OutOfRange));
        assert!(dev.start_read(1, 0, 64, 512).is_ok());
    }

    #[test]
    fn fewer_queues_than_namespaces_drive_fewer_namespaces() {
        let (fake, state) = nvme(64);
        add_namespace(&state, 2, 64, 9);
        state.borrow_mut().max_queues = 1;
        let dev = Nvme::start(fake, 0).unwrap();
        assert_eq!(dev.units(), 1);
    }

    /// Doorbells 1 KiB apart (CAP.DSTRD 8): four in the mapped registers,
    /// the admin pair's and one I/O pair's.
    #[test]
    fn a_wide_doorbell_stride_drives_the_pairs_that_fit() {
        let (fake, state) = nvme(64);
        add_namespace(&state, 2, 64, 9);
        state.borrow_mut().cap |= 8 << 32;
        let mut dev = Nvme::start(fake, 0).unwrap();
        assert_eq!(dev.units(), 1);
        dev.start_write(0, 0, 1, &[0x77; 512]).unwrap();
        assert!(run(&mut dev, 0, 0));
        dev.finish(0, 0).unwrap();
        assert_eq!(state.borrow().doorbells.last().map(|d| d.0), Some(DOORBELLS + 3 * 1024));
    }

    #[test]
    fn a_controller_without_the_active_list_is_looked_at_by_id() {
        let (fake, state) = nvme(64);
        add_namespace(&state, 3, 64, 9);
        state.borrow_mut().no_active_list = true;
        let dev = Nvme::start(fake, 0).unwrap();
        // Ids 1 to NN (3): 2 is inactive (NSZE 0).
        assert_eq!((dev.units(), dev.unit(1).unwrap().nsid), (2, 3));
    }

    #[test]
    fn an_error_status_fails_the_command_only() {
        let (fake, state) = nvme(64);
        let mut dev = Nvme::start(fake, 0).unwrap();
        state.borrow_mut().fail_next = Some(2 << 8 | 0x81);
        dev.start_read(0, 0, 0, 512).unwrap();
        assert!(run(&mut dev, 0, 0));
        let mut out = [0u8; 512];
        assert_eq!(dev.finish_read(0, 0, &mut out), Err(DiskError::Device));
        assert!(!dev.needs_reset());
        dev.start_read(0, 0, 0, 512).unwrap();
        assert!(run(&mut dev, 0, 0));
        dev.finish_read(0, 0, &mut out).unwrap();
    }

    #[test]
    fn a_disabled_controller_is_noticed_and_brought_up_again() {
        let (fake, state) = nvme(64);
        let mut dev = Nvme::start(fake, 0).unwrap();
        state.borrow_mut().hang = true;
        dev.start_write(0, 0, 5, &[7; 1024]).unwrap();
        dev.start_read(0, 3, 0, 512).unwrap();
        dev.reset_now();
        assert!(dev.needs_reset());
        state.borrow_mut().hang = false;
        dev.reset().unwrap();
        assert!(!dev.needs_reset());
        // What was outstanding is lost, to be posted again.
        assert_eq!((dev.state(0, 0), dev.state(0, 3)), (SlotState::Lost, SlotState::Lost));
        dev.forget(0, 3);
        assert_eq!(dev.state(0, 3), SlotState::Idle);
        dev.start_write(0, 0, 5, &[7; 1024]).unwrap();
        assert!(run(&mut dev, 0, 0));
        dev.finish(0, 0).unwrap();
        assert_eq!(state.borrow().namespaces[&1].1[5 * SECTOR + 1023], 7);
        // Identify is not repeated.
        let identifies = state.borrow().commands.iter().filter(|c| c.0 == ADMIN_IDENTIFY).count();
        assert_eq!(identifies, 3);
    }

    #[test]
    fn a_command_that_never_completes_times_out() {
        let (fake, state) = nvme(64);
        let mut dev = Nvme::start(fake, 0).unwrap();
        state.borrow_mut().hang = true;
        dev.start_read(0, 0, 0, 512).unwrap();
        let mut polls = 0;
        while !dev.needs_reset() {
            dev.poll(0);
            assert_eq!(dev.state(0, 0), SlotState::Pending);
            polls += 1;
            assert!(polls < 1_000_000);
        }
        state.borrow_mut().hang = false;
        dev.reset().unwrap();
        dev.start_read(0, 0, 0, 512).unwrap();
        assert!(run(&mut dev, 0, 0));
    }

    #[test]
    fn a_fatal_status_needs_a_reset() {
        let (fake, state) = nvme(64);
        let dev = Nvme::start(fake, 0).unwrap();
        state.borrow_mut().csts |= CSTS_CFS;
        assert!(dev.failed());
        assert!(dev.needs_reset());
    }
}
