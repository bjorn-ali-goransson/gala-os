//! SATA disks on an AHCI host bus adapter (the Serial ATA AHCI 1.3.1
//! specification, Intel, and the ATA command set ACS; see THIRD_PARTY.md):
//! every implemented port with an ATA disk, each a disk. A port with
//! native command queuing (CAP.SNCQ and IDENTIFY word 76 bit 8) has up to
//! `DEPTH` commands outstanding (READ/WRITE FPDMA QUEUED, a command slot
//! and tag each, completing in any order); one without has one (READ/WRITE
//! DMA EXT in slot 0). A port's command list, received-FIS area and
//! command tables share a page; each slot has its own 64 KiB data buffer
//! (one PRDT entry). Completions are noticed through the HBA's MSI
//! (`start`'s `irq`: PxIE and GHC.IE) or, without it, by polling. Commands:
//! IDENTIFY DEVICE, READ/WRITE DMA EXT and FPDMA QUEUED (48-bit LBA),
//! FLUSH CACHE EXT. Design: docs/ARCHITECTURE.md, "Disk".
//!
//! The driver is generic over `hw::Platform` so that its logic runs on
//! the host against a model of an HBA (`tests`).

use super::hw::{self, MS, Mem, Platform, SECOND, Text};
use super::{DEPTH, DiskError, Post, SECTOR, SlotState};

// Generic host control (section 3.1).
const CAP: usize = 0x00;
const GHC: usize = 0x04;
const IS: usize = 0x08;
const PI: usize = 0x0c;
const VS: usize = 0x10;
const CAP2: usize = 0x24;
const BOHC: usize = 0x28;

const CAP_S64A: u32 = 1 << 31;
const CAP_SNCQ: u32 = 1 << 30;
const GHC_AE: u32 = 1 << 31;
const GHC_IE: u32 = 1 << 1;
const GHC_HR: u32 = 1 << 0;
const CAP2_BOH: u32 = 1 << 0;
const BOHC_BOS: u32 = 1 << 0;
const BOHC_OOS: u32 = 1 << 1;
const BOHC_BB: u32 = 1 << 4;

// Port registers (section 3.3), at 0x100 + 0x80 * port.
const P_CLB: usize = 0x00;
const P_CLBU: usize = 0x04;
const P_FB: usize = 0x08;
const P_FBU: usize = 0x0c;
const P_IS: usize = 0x10;
const P_IE: usize = 0x14;
const P_CMD: usize = 0x18;
const P_TFD: usize = 0x20;
const P_SIG: usize = 0x24;
const P_SSTS: usize = 0x28;
const P_SCTL: usize = 0x2c;
const P_SERR: usize = 0x30;
const P_SACT: usize = 0x34;
const P_CI: usize = 0x38;

const CMD_ST: u32 = 1 << 0;
const CMD_SUD: u32 = 1 << 1;
const CMD_POD: u32 = 1 << 2;
const CMD_FRE: u32 = 1 << 4;
const CMD_FR: u32 = 1 << 14;
const CMD_CR: u32 = 1 << 15;

const IS_TFES: u32 = 1 << 30;
/// Host bus fatal, host bus data and interface fatal errors: the port
/// stopped and must be set up again.
const IS_FATAL: u32 = 1 << 29 | 1 << 28 | 1 << 27;
/// The interrupts a port with completions by interrupt enables (PxIE,
/// section 3.3.6): a device-to-host register FIS (a non-queued command's
/// end), a PIO setup FIS, a set device bits FIS (a queued command's end),
/// a descriptor processed, and the errors.
const IE_COMPLETIONS: u32 = 1 << 0 | 1 << 1 | 1 << 3 | 1 << 5 | IS_TFES | IS_FATAL;

const TFD_ERR: u32 = 1 << 0;
const TFD_DRQ: u32 = 1 << 3;
const TFD_BSY: u32 = 1 << 7;

const DET_MASK: u32 = 0xf;
/// PxSSTS.DET: a device is present and communication is established.
const DET_PRESENT: u32 = 3;

/// PxSIG of an ATA disk (an ATAPI device, a CD, is 0xeb14_0101).
const SIG_ATA: u32 = 0x0000_0101;
/// PxSIG before the device's first register FIS.
const SIG_NONE: u32 = 0xffff_ffff;

/// The register window: the generic registers and 32 ports.
pub const REGS_LEN: usize = 0x100 + 32 * 0x80;

/// Disks driven per HBA at most (ports with an ATA disk, in port order).
pub const MAX_PORTS: usize = 8;

fn port_reg(port: usize, reg: usize) -> usize {
    0x100 + 0x80 * port + reg
}

// A port's control page: the command list (32 headers of 32 bytes, 1 KiB
// aligned; the first DEPTH used), the received FIS (256 bytes, 256-byte
// aligned), and one command table per slot (128-byte aligned: the command
// FIS, then the PRDT at 0x80; 0x100 bytes each).
const CONTROL_LEN: usize = 4096;
const FIS_AT: usize = 0x400;
const TABLES_AT: usize = 0x800;
const TABLE_LEN: usize = 0x100;
const PRDT: usize = 0x80;
const _: () = assert!(TABLES_AT + DEPTH * TABLE_LEN <= CONTROL_LEN);

/// The most bytes one command moves (a slot's buffer).
pub const MAX_TRANSFER: usize = 64 * 1024;

const ATA_IDENTIFY: u8 = 0xec;
const ATA_READ_DMA_EXT: u8 = 0x25;
const ATA_WRITE_DMA_EXT: u8 = 0x35;
const ATA_READ_FPDMA_QUEUED: u8 = 0x60;
const ATA_WRITE_FPDMA_QUEUED: u8 = 0x61;
const ATA_FLUSH_CACHE_EXT: u8 = 0xea;

/// A command not finished by then is given up on and the port set up
/// again (ATA's longest command timeouts are of this order).
pub const COMMAND_TIMEOUT: u64 = 30 * SECOND;
/// PxCMD.CR and FR clear within 500 ms of ST and FRE (section 10.1.2).
const ENGINE_STOP: u64 = 500 * MS;
/// GHC.HR clears within 1 s (section 10.4.3).
const HBA_RESET: u64 = SECOND;
/// A device may take this long to spin up after a COMRESET.
const SPIN_UP: u64 = 31 * SECOND;

/// Why the HBA or its disk is not usable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// No implemented port has an ATA disk.
    NoDisk,
    /// The firmware kept the HBA (BIOS/OS handoff, section 10.6).
    Handoff,
    /// GHC.HR did not clear.
    HbaReset,
    /// A port's command engine did not stop.
    EngineStuck { cmd: u32 },
    /// No link after a COMRESET.
    NoLink { ssts: u32 },
    /// The device stayed busy after a COMRESET.
    Busy { tfd: u32 },
    /// No memory for the command list or the data buffer.
    NoMemory,
    /// The memory is above 4 GiB and the HBA addresses 32 bits (CAP.S64A).
    Above4G { phys: u64 },
    /// A command at setup (IDENTIFY) failed.
    Command { tfd: u32, is: u32 },
    /// A command at setup did not finish.
    Timeout { tfd: u32, is: u32, ci: u32 },
    /// The disk has no 48-bit addressing.
    NoLba48,
    /// Logical sectors of this many bytes (only 512 is supported).
    SectorSize(u32),
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            Error::NoDisk => write!(f, "no ATA disk on its ports"),
            Error::Handoff => write!(f, "the firmware did not hand the HBA over"),
            Error::HbaReset => write!(f, "the HBA reset did not complete in 1 s"),
            Error::EngineStuck { cmd } => {
                write!(f, "the command engine did not stop (PxCMD {cmd:#010x})")
            }
            Error::NoLink { ssts } => write!(f, "no link after a COMRESET (PxSSTS {ssts:#x})"),
            Error::Busy { tfd } => write!(f, "the device stayed busy (PxTFD {tfd:#x})"),
            Error::NoMemory => write!(f, "no memory for the command list or buffer"),
            Error::Above4G { phys } => write!(
                f,
                "its memory at {phys:#x} is above 4 GiB and the HBA has no 64-bit addressing"
            ),
            Error::Command { tfd, is } => {
                write!(f, "IDENTIFY DEVICE failed (PxTFD {tfd:#x}, PxIS {is:#010x})")
            }
            Error::Timeout { tfd, is, ci } => write!(
                f,
                "IDENTIFY DEVICE did not finish (PxTFD {tfd:#x}, PxIS {is:#010x}, PxCI {ci:#x})"
            ),
            Error::NoLba48 => write!(f, "the disk has no 48-bit addressing"),
            Error::SectorSize(n) => {
                write!(f, "logical sectors of {n} bytes (only 512 is supported)")
            }
        }
    }
}

/// What IDENTIFY DEVICE says about the disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identity {
    pub sectors: u64,
    pub model: Text<40>,
    pub serial: Text<20>,
    pub firmware: Text<8>,
    /// FLUSH CACHE EXT is supported.
    pub flush: bool,
    /// Native command queuing: its queue depth (word 75 + 1), 0 without
    /// it (word 76 bit 8).
    pub queue_depth: u8,
}

fn word(id: &[u8; 512], w: usize) -> u16 {
    u16::from_le_bytes([id[2 * w], id[2 * w + 1]])
}

/// An ATA string: two characters a word, the first in the high byte.
fn ata_string<const N: usize>(id: &[u8; 512], first: usize) -> Text<N> {
    let mut raw = [0u8; N];
    for (i, pair) in raw.chunks_mut(2).enumerate() {
        let w = word(id, first + i).to_be_bytes();
        pair.copy_from_slice(&w[..pair.len()]);
    }
    Text::new(&raw)
}

/// Reads the IDENTIFY DEVICE data (ACS: words 10-19 serial number, 23-26
/// firmware, 27-46 model, 75 the queue depth, 76 the Serial ATA
/// capabilities (bit 8: NCQ), 83 the command sets supported, 100-103 the
/// 48-bit sector count, 106 and 117-118 the logical sector size).
pub fn parse_identify(id: &[u8; 512]) -> Result<Identity, Error> {
    let valid = |w: u16| w & 0xc000 == 0x4000;
    let w83 = word(id, 83);
    if !valid(w83) || w83 & 1 << 10 == 0 {
        return Err(Error::NoLba48);
    }
    let sectors = (0..4).fold(0u64, |acc, i| acc | u64::from(word(id, 100 + i)) << (16 * i));
    if sectors == 0 {
        return Err(Error::NoLba48);
    }
    let w106 = word(id, 106);
    let logical = if valid(w106) && w106 & 1 << 12 != 0 {
        // In 16-bit words.
        (u32::from(word(id, 117)) | u32::from(word(id, 118)) << 16).saturating_mul(2)
    } else {
        SECTOR as u32
    };
    if logical != SECTOR as u32 {
        return Err(Error::SectorSize(logical));
    }
    // Word 76 of 0 or 0xffff: not a Serial ATA device's.
    let w76 = word(id, 76);
    let ncq = w76 != 0 && w76 != 0xffff && w76 & 1 << 8 != 0;
    Ok(Identity {
        sectors,
        model: ata_string(id, 27),
        serial: ata_string(id, 10),
        firmware: ata_string(id, 23),
        flush: w83 & 1 << 13 != 0,
        queue_depth: if ncq { (word(id, 75) & 0x1f) as u8 + 1 } else { 0 },
    })
}

/// A Register host-to-device FIS (SATA; AHCI section 4.2.3's command
/// FIS) carrying `command` with a 48-bit LBA and sector count.
pub fn h2d_fis(command: u8, lba: u64, count: u16) -> [u8; 20] {
    let l = lba.to_le_bytes();
    let c = count.to_le_bytes();
    // Device: bit 6 selects LBA addressing (the transfer commands).
    let device = if command == ATA_IDENTIFY { 0 } else { 0x40 };
    [
        0x27, 0x80, command, 0, l[0], l[1], l[2], device, l[3], l[4], l[5], 0, c[0], c[1], 0, 0, 0,
        0, 0, 0,
    ]
}

/// The FIS of READ or WRITE FPDMA QUEUED (ACS; SATA's first-party DMA):
/// the sector count in the features field (bytes 3 and 11), the tag in
/// the count field's bits 7:3 (byte 12), the LBA and the device's LBA bit.
pub fn ncq_fis(command: u8, lba: u64, count: u16, tag: u8) -> [u8; 20] {
    let l = lba.to_le_bytes();
    let c = count.to_le_bytes();
    [
        0x27,
        0x80,
        command,
        c[0],
        l[0],
        l[1],
        l[2],
        0x40,
        l[3],
        l[4],
        l[5],
        c[1],
        (tag & 0x1f) << 3,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    ]
}

/// What a slot's command is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InFlight {
    None,
    Read { sector: u64, len: usize },
    Write { sector: u64, len: usize },
    Flush,
}

/// One outstanding command's place.
struct Slot<M> {
    data: M,
    flight: InFlight,
    /// Issued as a queued command (PxSACT).
    queued: bool,
    /// How it ended: Ok, or the task file and interrupt status of a
    /// failure.
    result: Option<Result<(), (u32, u32)>>,
    /// The port was set up again under it: never to finish.
    lost: bool,
    started: u64,
}

/// A port with an ATA disk.
pub struct Port<M> {
    pub port: usize,
    pub identity: Identity,
    control: M,
    slots: [Option<Slot<M>>; DEPTH],
    depth: usize,
    /// Commands are queued (NCQ).
    ncq: bool,
    /// After a queued command's error: this many commands are issued one
    /// at a time, non-queued, so the failing one fails by itself.
    serial: usize,
    /// Error recovery failed, or a fatal error was taken: the port is to
    /// be set up again.
    broken: bool,
}

pub struct Ahci<P: Platform> {
    p: P,
    /// The AHCI version (VS).
    pub version: u32,
    cap: u32,
    /// Completions by interrupt (PxIE, GHC.IE).
    irq: bool,
    ports: [Option<Port<P::Mem>>; MAX_PORTS],
    count: usize,
}

/// Turns on AHCI mode (GHC.AE; section 10.1.2 step 1), and the HBA's
/// interrupt when `irq`.
fn enable_ahci<P: Platform>(p: &mut P, irq: bool) {
    let ghc = p.read32(GHC);
    if ghc & GHC_AE == 0 {
        p.write32(GHC, ghc | GHC_AE);
    }
    if irq {
        let ghc = p.read32(GHC);
        if ghc & GHC_IE == 0 {
            p.write32(GHC, ghc | GHC_IE);
        }
    }
}

/// Takes the HBA from the firmware (section 10.6.3): asks for it (OOS) and
/// waits for the firmware to let go (BOS), longer while it says it is busy
/// (BB).
fn handoff<P: Platform>(p: &mut P) -> Result<(), Error> {
    let bohc = p.read32(BOHC);
    if bohc & BOHC_BOS == 0 && bohc & BOHC_OOS != 0 {
        return Ok(());
    }
    p.write32(BOHC, bohc | BOHC_OOS);
    if hw::wait_for(p, 25 * MS, |p| p.read32(BOHC) & BOHC_BOS == 0) {
        return Ok(());
    }
    if p.read32(BOHC) & BOHC_BB == 0 {
        // Not busy within 25 ms: the firmware is not going to answer, and
        // the OS may take the HBA.
        log!(warn, "disk: AHCI: the firmware did not answer the handoff; taking the HBA");
        return Ok(());
    }
    if hw::wait_for(p, 2 * SECOND, |p| p.read32(BOHC) & BOHC_BOS == 0) {
        Ok(())
    } else {
        Err(Error::Handoff)
    }
}

/// Memory for the HBA, below 4 GiB unless it has 64-bit addressing.
fn alloc<P: Platform>(p: &mut P, bytes: usize, s64a: bool) -> Result<P::Mem, Error> {
    let mem = p.alloc(bytes).ok_or(Error::NoMemory)?;
    let end = mem.phys() + mem.len() as u64;
    if !s64a && end > 1 << 32 {
        return Err(Error::Above4G { phys: mem.phys() });
    }
    Ok(mem)
}

fn ready(tfd: u32) -> bool {
    tfd & (TFD_BSY | TFD_DRQ) == 0
}

impl<P: Platform> Ahci<P> {
    /// Takes the HBA and sets up every implemented port with an ATA disk
    /// this driver can use, in port order (at most MAX_PORTS): AHCI mode,
    /// the handoff, then each port with a device present, its engine
    /// started and IDENTIFY DEVICE answered. Ports with another device (a
    /// CD) are left alone; a port that fails is logged and left stopped.
    /// `irq`: completions by the HBA's interrupt (its MSI is set up).
    pub fn start(mut p: P, irq: bool) -> Result<Self, Error> {
        enable_ahci(&mut p, false);
        if p.read32(CAP2) & CAP2_BOH != 0 {
            handoff(&mut p)?;
        }
        let cap = p.read32(CAP);
        let pi = p.read32(PI);
        let version = p.read32(VS);
        let mut dev = Self { p, version, cap, irq, ports: [const { None }; MAX_PORTS], count: 0 };
        let mut result = Err(Error::NoDisk);
        for port in (0..32).filter(|&port| pi & 1 << port != 0) {
            if dev.p.read32(port_reg(port, P_SSTS)) & DET_MASK != DET_PRESENT {
                continue;
            }
            let sig = dev.p.read32(port_reg(port, P_SIG));
            if sig != SIG_ATA && sig != SIG_NONE {
                continue;
            }
            if dev.count == MAX_PORTS {
                log!(
                    warn,
                    "disk: AHCI port {port}: beyond the {MAX_PORTS} disks an HBA is driven for; left alone"
                );
                continue;
            }
            match dev.take_port(port) {
                Ok(p) => {
                    dev.ports[dev.count] = Some(p);
                    dev.count += 1;
                }
                Err(e) => {
                    if e != Error::NoDisk {
                        log!(warn, "disk: AHCI port {port}: {e}");
                    }
                    if dev.count == 0 {
                        result = Err(e);
                    }
                }
            }
        }
        if dev.count == 0 {
            return result.map(|()| dev);
        }
        if irq {
            for unit in 0..dev.count {
                let port = dev.port_of(unit);
                dev.p.write32(port_reg(port, P_IE), IE_COMPLETIONS);
            }
            enable_ahci(&mut dev.p, true);
        }
        Ok(dev)
    }

    /// Sets port `port` up and identifies its disk; its slots' buffers
    /// (one, or the queue depth NCQ allows).
    fn take_port(&mut self, port: usize) -> Result<Port<P::Mem>, Error> {
        let s64a = self.cap & CAP_S64A != 0;
        let control = alloc(&mut self.p, CONTROL_LEN, s64a)?;
        let data = alloc(&mut self.p, MAX_TRANSFER, s64a)?;
        let mut slots: [Option<Slot<P::Mem>>; DEPTH] = [const { None }; DEPTH];
        slots[0] = Some(Slot {
            data,
            flight: InFlight::None,
            queued: false,
            result: None,
            lost: false,
            started: 0,
        });
        let mut p = Port {
            port,
            identity: Identity {
                sectors: 0,
                model: Text::new(b""),
                serial: Text::new(b""),
                firmware: Text::new(b""),
                flush: false,
                queue_depth: 0,
            },
            control,
            slots,
            depth: 1,
            ncq: false,
            serial: 0,
            broken: false,
        };
        let tried = self.setup_port(&mut p, false).and_then(|()| {
            if self.p.read32(port_reg(port, P_SIG)) != SIG_ATA {
                return Err(Error::NoDisk);
            }
            self.identify(&mut p)
        });
        let identity = match tried {
            Ok(identity) => identity,
            Err(e) => {
                // It must not write the memory once it is freed.
                if self.stop_engine(port).is_err() {
                    let _ = self.hba_reset();
                }
                return Err(e);
            }
        };
        p.identity = identity;
        // NCQ needs it of both: the HBA (CAP.SNCQ, its slots CAP.NCS) and
        // the disk (its queue depth).
        let hba_slots = (self.cap >> 8 & 0x1f) as usize + 1;
        if self.cap & CAP_SNCQ != 0 && identity.queue_depth > 1 {
            let most = DEPTH.min(hba_slots).min(usize::from(identity.queue_depth));
            for slot in p.slots.iter_mut().take(most).skip(1) {
                let Ok(data) = alloc(&mut self.p, MAX_TRANSFER, s64a) else { break };
                *slot = Some(Slot {
                    data,
                    flight: InFlight::None,
                    queued: false,
                    result: None,
                    lost: false,
                    started: 0,
                });
                p.depth += 1;
            }
            p.ncq = true;
        }
        Ok(p)
    }

    fn port_of(&self, unit: usize) -> usize {
        self.ports.get(unit).and_then(Option::as_ref).map_or(0, |p| p.port)
    }

    fn preg(&self, port: usize, reg: usize) -> u32 {
        self.p.read32(port_reg(port, reg))
    }

    fn pwrite(&mut self, port: usize, reg: usize, value: u32) {
        self.p.write32(port_reg(port, reg), value);
    }

    fn wait_port(&self, port: usize, timeout: u64, reg: usize, cond: impl Fn(u32) -> bool) -> bool {
        let at = port_reg(port, reg);
        hw::wait_for(&self.p, timeout, |p| cond(p.read32(at)))
    }

    /// Resets the whole HBA (GHC.HR, section 10.4.3) and turns AHCI mode
    /// back on: every port's engine stops.
    fn hba_reset(&mut self) -> Result<(), Error> {
        let ghc = self.p.read32(GHC);
        self.p.write32(GHC, ghc | GHC_HR);
        if !hw::wait_for(&self.p, HBA_RESET, |p| p.read32(GHC) & GHC_HR == 0) {
            return Err(Error::HbaReset);
        }
        enable_ahci(&mut self.p, self.irq);
        Ok(())
    }

    /// Stops the port's command engine, then its FIS receive (section
    /// 10.1.2: ST then CR, FRE then FR, 500 ms each).
    fn stop_engine(&mut self, port: usize) -> Result<(), Error> {
        let cmd = self.preg(port, P_CMD);
        if cmd & (CMD_ST | CMD_CR) != 0 {
            self.pwrite(port, P_CMD, cmd & !CMD_ST);
            if !self.wait_port(port, ENGINE_STOP, P_CMD, |c| c & CMD_CR == 0) {
                return Err(Error::EngineStuck { cmd: self.preg(port, P_CMD) });
            }
        }
        let cmd = self.preg(port, P_CMD);
        if cmd & (CMD_FRE | CMD_FR) != 0 {
            self.pwrite(port, P_CMD, cmd & !CMD_FRE);
            if !self.wait_port(port, ENGINE_STOP, P_CMD, |c| c & CMD_FR == 0) {
                return Err(Error::EngineStuck { cmd: self.preg(port, P_CMD) });
            }
        }
        Ok(())
    }

    /// A COMRESET (section 10.4.2): PxSCTL.DET = 1 for at least 1 ms, then
    /// 0; then the link comes back and the device's first register FIS
    /// clears BSY. The engine is stopped (ST = 0) and FIS receive on
    /// (FRE = 1).
    fn comreset(&mut self, port: usize) -> Result<(), Error> {
        let sctl = self.preg(port, P_SCTL) & !DET_MASK;
        self.pwrite(port, P_SCTL, sctl | 1);
        hw::delay(&self.p, 2 * MS);
        self.pwrite(port, P_SCTL, sctl);
        if !self.wait_port(port, SECOND, P_SSTS, |s| s & DET_MASK == DET_PRESENT) {
            return Err(Error::NoLink { ssts: self.preg(port, P_SSTS) });
        }
        self.pwrite(port, P_SERR, !0);
        self.pwrite(port, P_IS, !0);
        if !self.wait_port(port, SPIN_UP, P_TFD, ready) {
            return Err(Error::Busy { tfd: self.preg(port, P_TFD) });
        }
        Ok(())
    }

    /// Gives the port the command list and FIS area and turns on FIS
    /// receive, its interrupts off (they are enabled once it is set up).
    fn program_port(&mut self, p: &Port<P::Mem>) {
        let port = p.port;
        let clb = p.control.phys();
        let fb = clb + FIS_AT as u64;
        self.pwrite(port, P_CLB, clb as u32);
        self.pwrite(port, P_CLBU, (clb >> 32) as u32);
        self.pwrite(port, P_FB, fb as u32);
        self.pwrite(port, P_FBU, (fb >> 32) as u32);
        self.pwrite(port, P_IE, 0);
        let cmd = self.preg(port, P_CMD);
        self.pwrite(port, P_CMD, cmd | CMD_SUD | CMD_POD | CMD_FRE);
        self.pwrite(port, P_SERR, !0);
        self.pwrite(port, P_IS, !0);
    }

    /// Sets the port up from whatever state it is in (a firmware's, a
    /// previous kernel's, an error): stops it (resetting the HBA if it will
    /// not stop), gives it this driver's memory, resets the link if asked
    /// or if the device is not ready, and starts the engine (ST, which
    /// section 10.3.1 allows only with BSY and DRQ clear and the link up).
    /// The commands that were outstanding and had not finished are lost.
    fn setup_port(&mut self, p: &mut Port<P::Mem>, comreset: bool) -> Result<(), Error> {
        let port = p.port;
        for s in p.slots.iter_mut().flatten() {
            if s.flight != InFlight::None && s.result.is_none() {
                s.lost = true;
            }
        }
        if let Err(e) = self.stop_engine(port) {
            log!(warn, "disk: AHCI port {port}: {e}; resetting the HBA");
            self.hba_reset()?;
        }
        p.control.zero(0, CONTROL_LEN);
        // FIS receive before a COMRESET: the device's first register FIS,
        // which clears BSY in PxTFD, is received only with FRE on
        // (section 10.1.2).
        self.program_port(p);
        if comreset {
            self.comreset(port)?;
        }
        let up = |p: &P| {
            ready(p.read32(port_reg(port, P_TFD)))
                && p.read32(port_reg(port, P_SSTS)) & DET_MASK == DET_PRESENT
        };
        if !hw::wait_for(&self.p, SECOND, up) {
            self.comreset(port)?;
        }
        let cmd = self.preg(port, P_CMD);
        self.pwrite(port, P_CMD, cmd | CMD_ST);
        p.broken = false;
        p.serial = 0;
        Ok(())
    }

    /// Puts `fis` in slot `slot`'s command table and issues it: the
    /// command header (FIS length 5 dwords, the write bit, one PRDT entry
    /// for `bytes` of the slot's buffer), PxSACT first for a queued one,
    /// then PxCI.
    fn issue(
        &mut self,
        p: &mut Port<P::Mem>,
        slot: usize,
        fis: &[u8; 20],
        bytes: usize,
        write: bool,
        queued: bool,
    ) {
        let header = slot * 32;
        let table_at = TABLES_AT + slot * TABLE_LEN;
        let prdtl = u32::from(bytes > 0);
        p.control.write32(header, 5 | u32::from(write) << 6 | prdtl << 16);
        p.control.write32(header + 4, 0);
        let table = p.control.phys() + table_at as u64;
        p.control.write32(header + 8, table as u32);
        p.control.write32(header + 12, (table >> 32) as u32);
        p.control.zero(table_at, PRDT);
        p.control.copy_in(table_at, fis);
        if bytes > 0 {
            let dba = p.slots[slot].as_ref().map_or(0, |s| s.data.phys());
            p.control.write32(table_at + PRDT, dba as u32);
            p.control.write32(table_at + PRDT + 4, (dba >> 32) as u32);
            p.control.write32(table_at + PRDT + 8, 0);
            p.control.write32(table_at + PRDT + 12, (bytes - 1) as u32);
        }
        if queued {
            self.pwrite(p.port, P_SACT, 1 << slot);
        }
        self.pwrite(p.port, P_CI, 1 << slot);
    }

    /// IDENTIFY DEVICE in slot 0, waited for (at setup).
    fn identify(&mut self, p: &mut Port<P::Mem>) -> Result<Identity, Error> {
        let port = p.port;
        self.pwrite(port, P_IS, !0);
        self.issue(p, 0, &h2d_fis(ATA_IDENTIFY, 0, 0), 512, false, false);
        let finished = hw::wait_for(&self.p, COMMAND_TIMEOUT, |hba| {
            hba.read32(port_reg(port, P_CI)) & 1 == 0
                || hba.read32(port_reg(port, P_IS)) & (IS_TFES | IS_FATAL) != 0
        });
        let (tfd, is) = (self.preg(port, P_TFD), self.preg(port, P_IS));
        self.pwrite(port, P_IS, is);
        if !finished {
            return Err(Error::Timeout { tfd, is, ci: self.preg(port, P_CI) });
        }
        if is & (IS_TFES | IS_FATAL) != 0 || tfd & TFD_ERR != 0 {
            return Err(Error::Command { tfd, is });
        }
        let mut id = [0u8; 512];
        if let Some(s) = &p.slots[0] {
            s.data.copy_out(0, &mut id);
        }
        parse_identify(&id)
    }

    /// The disks driven (ports in port order).
    pub fn units(&self) -> usize {
        self.count
    }

    /// Port `unit`'s number, disk and queuing.
    pub fn unit(&self, unit: usize) -> Option<&Port<P::Mem>> {
        self.ports.get(unit)?.as_ref()
    }

    /// How many commands may be outstanding on disk `unit`.
    pub fn depth(&self, unit: usize) -> usize {
        self.unit(unit).map_or(0, |p| p.depth)
    }

    /// Whether disk `unit`'s commands are queued (NCQ).
    pub fn queued(&self, unit: usize) -> bool {
        self.unit(unit).is_some_and(|p| p.ncq)
    }

    pub fn max_transfer(&self) -> usize {
        MAX_TRANSFER
    }

    fn check_transfer(&self, unit: usize, sector: u64, len: usize) -> Result<u16, DiskError> {
        let p = self.unit(unit).ok_or(DiskError::OutOfRange)?;
        if len == 0 || len > MAX_TRANSFER || !len.is_multiple_of(SECTOR) {
            return Err(DiskError::Unaligned);
        }
        if sector + (len / SECTOR) as u64 > p.identity.sectors {
            return Err(DiskError::OutOfRange);
        }
        Ok((len / SECTOR) as u16)
    }

    /// Issues a command on slot `slot` of disk `unit`: queued when the
    /// port queues and `queueable` (a read or write), else non-queued,
    /// which ATA allows only with nothing else outstanding (and a queued
    /// one only with no non-queued one outstanding): Busy otherwise.
    fn post(
        &mut self,
        unit: usize,
        slot: usize,
        flight: InFlight,
        data: Option<&[u8]>,
    ) -> Result<Post, DiskError> {
        let now = self.p.now_ns();
        let mut p = self.ports.get_mut(unit).and_then(Option::take).ok_or(DiskError::OutOfRange)?;
        let result = self.post_on(&mut p, slot, flight, data, now);
        self.ports[unit] = Some(p);
        result
    }

    fn post_on(
        &mut self,
        p: &mut Port<P::Mem>,
        slot: usize,
        flight: InFlight,
        data: Option<&[u8]>,
        now: u64,
    ) -> Result<Post, DiskError> {
        let queue = p.ncq && p.serial == 0 && !matches!(flight, InFlight::Flush);
        let busy = p.slots.iter().enumerate().any(|(i, s)| {
            s.as_ref().is_some_and(|s| {
                i != slot
                    && s.flight != InFlight::None
                    && s.result.is_none()
                    && !s.lost
                    && (!queue || !s.queued)
            })
        });
        if busy {
            return Ok(Post::Busy);
        }
        let s = p.slots.get_mut(slot).and_then(Option::as_mut).ok_or(DiskError::Device)?;
        let tag = slot as u8;
        let (fis, bytes, write) = match flight {
            InFlight::Read { sector, len } => {
                let count = (len / SECTOR) as u16;
                let fis = if queue {
                    ncq_fis(ATA_READ_FPDMA_QUEUED, sector, count, tag)
                } else {
                    h2d_fis(ATA_READ_DMA_EXT, sector, count)
                };
                (fis, len, false)
            }
            InFlight::Write { sector, len } => {
                if let Some(d) = data {
                    s.data.copy_in(0, d);
                }
                let count = (len / SECTOR) as u16;
                let fis = if queue {
                    ncq_fis(ATA_WRITE_FPDMA_QUEUED, sector, count, tag)
                } else {
                    h2d_fis(ATA_WRITE_DMA_EXT, sector, count)
                };
                (fis, len, true)
            }
            InFlight::Flush => (h2d_fis(ATA_FLUSH_CACHE_EXT, 0, 0), 0, false),
            InFlight::None => return Err(DiskError::Device),
        };
        s.flight = flight;
        s.queued = queue;
        s.result = None;
        s.lost = false;
        s.started = now;
        self.issue(p, slot, &fis, bytes, write, queue);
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
        self.post(unit, slot, InFlight::Read { sector, len }, None)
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
        self.post(unit, slot, InFlight::Write { sector, len }, Some(data))
    }

    /// FLUSH CACHE EXT, or nothing if the disk does not have it.
    pub fn start_flush(&mut self, unit: usize, slot: usize) -> Result<Post, DiskError> {
        let p = self.unit(unit).ok_or(DiskError::OutOfRange)?;
        if !p.identity.flush {
            return Ok(Post::Done);
        }
        self.post(unit, slot, InFlight::Flush, None)
    }

    /// Takes disk `unit`'s port's news: its interrupt status cleared (the
    /// port's PxIS, then its bit of IS: section 10.7.2's order), then each
    /// outstanding command that finished (PxCI, and PxSACT for a queued
    /// one, clear) marked done; an error ends the non-queued command with
    /// it, or makes every queued one outstanding lost (the device aborts
    /// them all) and the next ones non-queued; the port recovered. The
    /// slots that ended (a bit each).
    pub fn poll(&mut self, unit: usize) -> u32 {
        let Some(mut p) = self.ports.get_mut(unit).and_then(Option::take) else { return 0 };
        let done = self.poll_port(&mut p);
        self.ports[unit] = Some(p);
        done
    }

    fn poll_port(&mut self, p: &mut Port<P::Mem>) -> u32 {
        let port = p.port;
        let is = self.preg(port, P_IS);
        if is != 0 {
            self.pwrite(port, P_IS, is);
        }
        self.p.write32(IS, 1 << port);
        let (ci, sact, tfd) =
            (self.preg(port, P_CI), self.preg(port, P_SACT), self.preg(port, P_TFD));
        let mut done = 0u32;
        for (i, s) in p.slots.iter_mut().enumerate() {
            let Some(s) = s else { continue };
            if s.flight == InFlight::None || s.result.is_some() || s.lost {
                continue;
            }
            let bit = 1u32 << i;
            let finished = ci & bit == 0 && (!s.queued || sact & bit == 0);
            if finished {
                let failed = !s.queued && tfd & TFD_ERR != 0;
                s.result = Some(if failed { Err((tfd, is)) } else { Ok(()) });
                done |= bit;
            }
        }
        if is & IS_FATAL != 0 {
            log!(
                warn,
                "disk: AHCI port {port}: a fatal error (PxIS {is:#010x}, PxSERR {:#010x}, PxTFD {tfd:#x}); the port is set up again",
                self.preg(port, P_SERR)
            );
            p.broken = true;
            return done;
        }
        if is & IS_TFES == 0 {
            return done;
        }
        let mut queued = 0usize;
        for (i, s) in p.slots.iter_mut().enumerate() {
            let Some(s) = s else { continue };
            if s.flight == InFlight::None || s.result.is_some() || s.lost {
                continue;
            }
            if s.queued {
                s.lost = true;
                queued += 1;
            } else {
                s.result = Some(Err((tfd, is)));
            }
            log!(
                warn,
                "disk: AHCI port {port}: {:?} in slot {i} failed{}: status {:#04x}, error {:#04x} (PxIS {is:#010x}, PxSERR {:#010x}, PxSACT {sact:#x}, PxCI {ci:#x})",
                s.flight,
                if s.queued { " (queued: issued again, non-queued)" } else { "" },
                tfd & 0xff,
                tfd >> 8 & 0xff,
                self.preg(port, P_SERR)
            );
            done |= 1 << i;
        }
        self.recover(p, queued > 0);
        p.serial = p.serial.max(queued);
        done
    }

    /// Where slot `slot` of disk `unit` is.
    pub fn state(&self, unit: usize, slot: usize) -> SlotState {
        let Some(s) = self.unit(unit).and_then(|p| p.slots.get(slot)?.as_ref()) else {
            return SlotState::Idle;
        };
        match (s.flight, s.lost, s.result) {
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
            s.result = None;
        }
    }

    fn slot_mut(&mut self, unit: usize, slot: usize) -> Option<&mut Slot<P::Mem>> {
        self.ports.get_mut(unit)?.as_mut()?.slots.get_mut(slot)?.as_mut()
    }

    /// Whether disk `unit`'s port stopped for good (for a caller that
    /// cannot wait for `reset`: the panic path).
    pub fn failed(&self, unit: usize) -> bool {
        let Some(p) = self.unit(unit) else { return true };
        self.p.read32(GHC) == !0
            || self.preg(p.port, P_IS) & IS_FATAL != 0
            || self.preg(p.port, P_CMD) & CMD_ST == 0
            || p.broken
    }

    /// Why the port must be set up again (`reset`), if it must: the HBA
    /// was reset or left AHCI mode, the engine stopped or lost its command
    /// list, a fatal error, a failed error recovery, or a command that did
    /// not finish in COMMAND_TIMEOUT.
    fn reset_reason(&self, p: &Port<P::Mem>) -> Option<&'static str> {
        let ghc = self.p.read32(GHC);
        if ghc == !0 {
            return Some("the HBA does not answer");
        }
        if ghc & GHC_AE == 0 {
            return Some("the HBA left AHCI mode (reset)");
        }
        if self.preg(p.port, P_CMD) & CMD_ST == 0 {
            return Some("the port's command engine stopped");
        }
        if self.preg(p.port, P_CLB) != p.control.phys() as u32 {
            return Some("the port lost its command list");
        }
        if self.preg(p.port, P_IS) & IS_FATAL != 0 {
            return Some("a fatal port error");
        }
        if p.broken {
            return Some("error recovery failed, or a fatal error");
        }
        let now = self.p.now_ns();
        let late = p.slots.iter().flatten().any(|s| {
            s.flight != InFlight::None
                && s.result.is_none()
                && !s.lost
                && now.saturating_sub(s.started) > COMMAND_TIMEOUT
        });
        if late {
            return Some("a command did not finish in 30 s");
        }
        None
    }

    /// Whether disk `unit`'s port must be set up again; logged with the
    /// port's registers and its outstanding commands.
    pub fn needs_reset(&self, unit: usize) -> bool {
        let Some(p) = self.unit(unit) else { return false };
        let Some(why) = self.reset_reason(p) else { return false };
        log!(
            warn,
            "disk: AHCI port {}: {why} (PxCMD {:#x}, PxIS {:#x}, PxTFD {:#x}, PxSERR {:#x}, PxSACT {:#x}, PxCI {:#x}; {} outstanding{})",
            p.port,
            self.preg(p.port, P_CMD),
            self.preg(p.port, P_IS),
            self.preg(p.port, P_TFD),
            self.preg(p.port, P_SERR),
            self.preg(p.port, P_SACT),
            self.preg(p.port, P_CI),
            outstanding(p),
            Outstanding(p, now_of(&self.p))
        );
        true
    }

    /// Commands outstanding on disk `unit`.
    pub fn outstanding(&self, unit: usize) -> usize {
        self.unit(unit).map_or(0, outstanding)
    }

    /// Sets disk `unit`'s port up again after `needs_reset` (ARCHITECTURE
    /// invariant 4): AHCI mode back on, the engine stopped, a COMRESET,
    /// the engine started, its interrupts enabled. The commands
    /// outstanding are lost (their callers issue them again).
    pub fn reset(&mut self, unit: usize) -> Result<(), Error> {
        if !hw::wait_for(&self.p, HBA_RESET, |p| p.read32(GHC) & GHC_HR == 0) {
            return Err(Error::HbaReset);
        }
        enable_ahci(&mut self.p, self.irq);
        let mut p = self.ports.get_mut(unit).and_then(Option::take).ok_or(Error::NoDisk)?;
        let result = self.setup_port(&mut p, true);
        if result.is_ok() && self.irq {
            self.pwrite(p.port, P_IE, IE_COMPLETIONS);
        }
        self.ports[unit] = Some(p);
        result
    }

    /// For `diskreset=`: resets the HBA under the driver.
    pub fn reset_now(&mut self) {
        let ghc = self.p.read32(GHC);
        self.p.write32(GHC, ghc | GHC_HR);
    }

    /// Stops every port for good (a handover: nothing more is written to
    /// memory, no interrupt sent).
    pub fn quiesce(&mut self) {
        let ghc = self.p.read32(GHC);
        self.p.write32(GHC, ghc & !GHC_IE);
        for unit in 0..self.count {
            let port = self.port_of(unit);
            self.pwrite(port, P_IE, 0);
            let _ = self.stop_engine(port);
        }
    }

    /// After a command error (PxIS.TFES), section 6.2.2.1: stop the engine
    /// (which clears PxCI and PxSACT), clear the errors, COMRESET if the
    /// device is still busy (or after a queued command's error, which
    /// leaves the device's queue in an error state a reset clears), start
    /// again.
    fn recover(&mut self, p: &mut Port<P::Mem>, after_queued: bool) {
        let port = p.port;
        let result = (|| {
            let cmd = self.preg(port, P_CMD);
            self.pwrite(port, P_CMD, cmd & !CMD_ST);
            if !self.wait_port(port, ENGINE_STOP, P_CMD, |c| c & CMD_CR == 0) {
                return Err(Error::EngineStuck { cmd: self.preg(port, P_CMD) });
            }
            self.pwrite(port, P_SERR, !0);
            self.pwrite(port, P_IS, !0);
            if after_queued || !ready(self.preg(port, P_TFD)) {
                self.comreset(port)?;
            }
            let cmd = self.preg(port, P_CMD);
            self.pwrite(port, P_CMD, cmd | CMD_ST);
            Ok(())
        })();
        if let Err(e) = result {
            log!(warn, "disk: AHCI port {port}: error recovery failed: {e}");
            p.broken = true;
        }
    }

    /// The result of slot `slot`'s finished command, the slot free again;
    /// a failure was logged when it was seen (`poll`).
    pub fn finish(&mut self, unit: usize, slot: usize) -> Result<(), DiskError> {
        let p = self.ports.get_mut(unit).and_then(Option::as_mut).ok_or(DiskError::Device)?;
        let s = p.slots.get_mut(slot).and_then(Option::as_mut).ok_or(DiskError::Device)?;
        let flight = core::mem::replace(&mut s.flight, InFlight::None);
        let lost = core::mem::replace(&mut s.lost, false);
        let result = s.result.take();
        if flight == InFlight::None {
            return Ok(());
        }
        if !s.queued && p.serial > 0 {
            p.serial -= 1;
        }
        match result {
            Some(Ok(())) if !lost => Ok(()),
            _ => Err(DiskError::Device),
        }
    }

    /// Copies slot `slot`'s finished read into `out`.
    pub fn finish_read(
        &mut self,
        unit: usize,
        slot: usize,
        out: &mut [u8],
    ) -> Result<(), DiskError> {
        let s = self.slot_mut(unit, slot).ok_or(DiskError::Device)?;
        let InFlight::Read { len, .. } = s.flight else { return Err(DiskError::Device) };
        self.finish(unit, slot)?;
        if out.len() != len {
            return Err(DiskError::Device);
        }
        let s = self.slot_mut(unit, slot).ok_or(DiskError::Device)?;
        s.data.copy_out(0, out);
        Ok(())
    }
}

fn now_of<P: Platform>(p: &P) -> u64 {
    p.now_ns()
}

fn outstanding<M>(p: &Port<M>) -> usize {
    p.slots
        .iter()
        .flatten()
        .filter(|s| s.flight != InFlight::None && s.result.is_none() && !s.lost)
        .count()
}

/// A port's outstanding commands, for a log line (the first few).
struct Outstanding<'a, M>(&'a Port<M>, u64);

impl<M> core::fmt::Display for Outstanding<'_, M> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut shown = 0;
        for (i, s) in self.0.slots.iter().enumerate() {
            let Some(s) = s else { continue };
            if s.flight == InFlight::None || s.result.is_some() || s.lost || shown == 4 {
                continue;
            }
            let sep = if shown == 0 { ": " } else { ", " };
            let ms = self.1.saturating_sub(s.started) / MS;
            let how = if s.queued { "queued" } else { "non-queued" };
            write!(f, "{sep}slot {i} {:?} ({how}) for {ms} ms", s.flight)?;
            shown += 1;
        }
        Ok(())
    }
}

#[cfg(not(test))]
mod kernel {
    use super::super::Interrupt;
    use super::{Ahci, Error, REGS_LEN};
    use crate::arch::mmio::Mmio;
    use crate::arch::msix::{Msi, MsixError};
    use crate::arch::pci::{self, Function};
    use crate::disk::hw::KernelPlatform;

    const CLASS_STORAGE: u8 = 0x01;
    const SUBCLASS_SATA: u8 = 0x06;
    const PROG_IF_AHCI: u32 = 0x01;
    /// ABAR, the HBA's registers.
    const ABAR: u8 = 5;

    /// Every AHCI HBA, in PCI order (the first `N`).
    pub fn find<const N: usize>() -> [Option<Function>; N] {
        let mut found: [Option<Function>; N] = [None; N];
        let mut n = 0;
        pci::for_each(|f| {
            let prog_if = f.config_u32(0x08) >> 8 & 0xff;
            if f.class == CLASS_STORAGE
                && f.subclass == SUBCLASS_SATA
                && prog_if == PROG_IF_AHCI
                && n < N
            {
                pci::claim(f.address, "ahci");
                found[n] = Some(*f);
                n += 1;
            }
        });
        found
    }

    /// The HBA's interrupt, raising `callback`: its MSI, else (or with
    /// `diskintx`) its INTx line where the firmware's `_PRT` routes it;
    /// None (its completions polled, logged with why) without either.
    fn interrupt(f: &Function, callback: fn()) -> Option<Interrupt> {
        use core::sync::atomic::Ordering::Relaxed;
        if super::super::FORCE_POLL.load(Relaxed) {
            info!("disk: AHCI at {}: completions polled (diskpoll)", f.address);
            return None;
        }
        if super::super::FORCE_INTX.load(Relaxed) {
            info!("disk: AHCI at {}: INTx (diskintx): MSI not used", f.address);
            return line(f, callback, "MSI not used (diskintx)");
        }
        match Msi::new(f, Some(callback)) {
            Ok(msi) => Some(Interrupt::Msi(msi)),
            Err(MsixError::NoCapability) => line(f, callback, "no MSI capability"),
            Err(e) => {
                warn!(
                    "disk: AHCI at {}: its MSI could not be set up ({e:?}); its completions are polled",
                    f.address
                );
                None
            }
        }
    }

    /// The HBA's INTx line, routed through the I/O APIC to the GSI the
    /// ACPI `_PRT` gives its pin (`acpi::pci_interrupt`); None, logged
    /// with why (`why` says why MSI is not used), where there is none.
    #[cfg(all(metal, target_arch = "x86_64"))]
    fn line(f: &Function, callback: fn(), why: &str) -> Option<Interrupt> {
        let a = f.address;
        let Some(pin) = f.interrupt_pin() else {
            warn!("disk: AHCI at {a}: {why}, and no INTx pin; its completions are polled");
            return None;
        };
        let Some(route) = crate::acpi::pci_interrupt(a.bus, a.device, pin) else {
            warn!(
                "disk: AHCI at {a}: {why}, and the firmware's _PRT routes no INT{} for it (no AML, no entry, or behind a bridge); its completions are polled",
                char::from(b'A' + pin)
            );
            return None;
        };
        match crate::arch::ioapic::route_line(route.gsi, route.level, route.active_low, callback) {
            Ok(line) => {
                f.enable_intx();
                info!("disk: AHCI at {a}: {why}: completions by INTx, {route}: {line}");
                Some(Interrupt::Line(line))
            }
            Err(e) => {
                warn!(
                    "disk: AHCI at {a}: {why}, and its INTx ({route}) cannot be routed ({e}); its completions are polled"
                );
                None
            }
        }
    }

    /// No INTx here: aarch64's GIC lines from the DSDT's `_PRT` are not
    /// routed yet (ROADMAP HW step 5), and gala-um has no AML.
    #[cfg(not(all(metal, target_arch = "x86_64")))]
    fn line(f: &Function, _callback: fn(), why: &str) -> Option<Interrupt> {
        warn!(
            "disk: AHCI at {}: {why}, and INTx lines are not routed on this architecture; its completions are polled",
            f.address
        );
        None
    }

    /// Sets AHCI HBA `f` (one of `find`'s) up with its ATA disks, its
    /// completions raising `callback` when MSI can be had; an HBA that has
    /// none says why in the log.
    pub fn probe(
        f: &Function,
        callback: fn(),
    ) -> Option<(Ahci<KernelPlatform>, Option<Interrupt>)> {
        // In a domain of its own before it can reach memory.
        let iommu = KernelPlatform::attach(f);
        f.enable_memory_and_dma();
        let regs = match Mmio::bar(f, ABAR, REGS_LEN) {
            Ok(regs) => regs,
            Err(e) => {
                warn!("disk: AHCI at {}: its registers could not be mapped ({e:?})", f.address);
                return None;
            }
        };
        let irq = interrupt(f, callback);
        match Ahci::start(KernelPlatform::new(regs, iommu), irq.is_some()) {
            Ok(dev) => Some((dev, irq)),
            Err(Error::NoDisk) => {
                info!("disk: AHCI at {}: no ATA disk", f.address);
                None
            }
            Err(e) => {
                warn!("disk: AHCI at {}: not usable: {e}", f.address);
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
    use std::rc::Rc;
    use std::vec::Vec;

    /// IDENTIFY DEVICE data of a disk of `sectors` 512-byte sectors, with
    /// NCQ of `queue_depth` (0: none).
    fn identity_block(sectors: u64, model: &str, queue_depth: u16) -> [u8; 512] {
        let mut id = [0u8; 512];
        let mut set = |w: usize, v: u16| id[2 * w..2 * w + 2].copy_from_slice(&v.to_le_bytes());
        set(83, 0x4000 | 1 << 10 | 1 << 13);
        for i in 0..4 {
            set(100 + i, (sectors >> (16 * i)) as u16);
        }
        set(106, 0x4000);
        if queue_depth > 0 {
            set(75, queue_depth - 1);
            set(76, 1 << 8 | 1 << 2);
        }
        let mut text = [b' '; 40];
        text[..model.len()].copy_from_slice(model.as_bytes());
        for i in 0..20 {
            set(27 + i, u16::from_be_bytes([text[2 * i], text[2 * i + 1]]));
        }
        set(10, u16::from_be_bytes(*b"SN"));
        set(11, u16::from_be_bytes(*b"42"));
        id
    }

    #[test]
    fn identify_is_parsed() {
        let id = identity_block(0x1_0000_0001, "QEMU HARDDISK", 0);
        let identity = parse_identify(&id).unwrap();
        assert_eq!(identity.sectors, 0x1_0000_0001);
        assert_eq!(identity.model.as_str(), "QEMU HARDDISK");
        assert_eq!(identity.serial.as_str(), "SN42");
        assert!(identity.flush);
        assert_eq!(identity.queue_depth, 0);
        assert_eq!(parse_identify(&identity_block(8, "D", 32)).unwrap().queue_depth, 32);
    }

    #[test]
    fn identify_refuses_what_the_driver_cannot_address() {
        let mut id = identity_block(100, "D", 0);
        id[2 * 83 + 1] &= !(1 << 2); // word 83 bit 10: no LBA48
        assert_eq!(parse_identify(&id), Err(Error::NoLba48));
        let mut id = identity_block(100, "D", 0);
        // Word 106: logical sectors longer than 256 words; 117-118: 2048 words.
        id[2 * 106..2 * 106 + 2].copy_from_slice(&(0x4000u16 | 1 << 12).to_le_bytes());
        id[2 * 117..2 * 117 + 2].copy_from_slice(&2048u16.to_le_bytes());
        assert_eq!(parse_identify(&id), Err(Error::SectorSize(4096)));
        // Word 106 not valid: 512 is assumed.
        id[2 * 106 + 1] = 0;
        assert!(parse_identify(&id).is_ok());
    }

    #[test]
    fn fis_encodes_a_48_bit_command() {
        let fis = h2d_fis(ATA_WRITE_DMA_EXT, 0x0605_0403_0201, 0x0180);
        assert_eq!(&fis[..4], &[0x27, 0x80, 0x35, 0]);
        assert_eq!(&fis[4..8], &[0x01, 0x02, 0x03, 0x40]);
        assert_eq!(&fis[8..11], &[0x04, 0x05, 0x06]);
        assert_eq!(&fis[12..14], &[0x80, 0x01]);
        assert_eq!(h2d_fis(ATA_IDENTIFY, 0, 0)[7], 0);
        // FPDMA: the count in the features, the tag in count bits 7:3.
        let fis = ncq_fis(ATA_READ_FPDMA_QUEUED, 0x0605_0403_0201, 0x0180, 5);
        assert_eq!(&fis[..4], &[0x27, 0x80, 0x60, 0x80]);
        assert_eq!(&fis[4..8], &[0x01, 0x02, 0x03, 0x40]);
        assert_eq!((fis[11], fis[12], fis[13]), (0x01, 5 << 3, 0));
    }

    /// A model of an HBA with a CD on port 0 and SATA disks (port 2, and
    /// with `second` port 3), executing a command when PxCI is written;
    /// with `hold`, a command's data moves at once and its end waits for
    /// `release`.
    struct Hba {
        ghc: u32,
        cap: u32,
        is: u32,
        ports: [Port; 4],
        /// The next transfer fails with an ABORT (TFES).
        fail_next: bool,
        /// Commands never complete (a hung device).
        hang: bool,
        hold: bool,
        /// Held ends: (port, slot, queued).
        held: Vec<(usize, usize, bool)>,
        commands: Vec<(usize, u8, u64, u16)>,
    }

    #[derive(Default, Clone)]
    struct Port {
        clb: u64,
        fb: u64,
        is: u32,
        ie: u32,
        cmd: u32,
        tfd: u32,
        sig: u32,
        ssts: u32,
        sctl: u32,
        serr: u32,
        sact: u32,
        ci: u32,
        comresets: u32,
        /// The device's register FIS after a reset, not received yet:
        /// PxTFD reads 0x7f until FIS receive is on (FRE).
        fis_pending: bool,
        disk: Vec<u8>,
        identity: Vec<u8>,
    }

    struct FakeHba {
        hba: Rc<RefCell<Hba>>,
        phys: Shared,
        clock: Clock,
    }

    fn disk_port(sectors: u64, model: &str, queue_depth: u16) -> Port {
        Port {
            sig: SIG_ATA,
            ssts: 0x113,
            tfd: 0x50,
            disk: std::vec![0; sectors as usize * SECTOR],
            identity: identity_block(sectors, model, queue_depth).to_vec(),
            ..Port::default()
        }
    }

    /// `ncq`: the HBA and disk queue 32 commands.
    fn hba(sectors: u64, ncq: bool) -> (FakeHba, Rc<RefCell<Hba>>, Shared) {
        let mut ports: [Port; 4] = Default::default();
        ports[0] = Port { sig: 0xeb14_0101, ssts: 0x113, tfd: 0x50, ..Port::default() };
        ports[2] = disk_port(sectors, "FAKE DISK", if ncq { 32 } else { 0 });
        let state = Rc::new(RefCell::new(Hba {
            ghc: 0,
            cap: if ncq { CAP_SNCQ | 31 << 8 } else { 0 },
            is: 0,
            ports,
            fail_next: false,
            hang: false,
            hold: false,
            held: Vec::new(),
            commands: Vec::new(),
        }));
        let phys = Phys::shared();
        let fake = FakeHba { hba: state.clone(), phys: phys.clone(), clock: Clock::default() };
        (fake, state, phys)
    }

    impl Hba {
        fn hba_reset(&mut self) {
            self.ghc = 0;
            self.is = 0;
            for port in &mut self.ports {
                port.cmd = 0;
                port.is = 0;
                port.ie = 0;
                port.ci = 0;
                port.sact = 0;
                if port.ssts & 0xf == 3 {
                    port.tfd = 0x7f;
                    port.fis_pending = true;
                }
            }
            self.held.clear();
        }

        /// A command's end: PxCI (non-queued) or PxSACT (queued) cleared,
        /// the FIS's interrupt status set.
        fn end(&mut self, n: usize, slot: usize, queued: bool) {
            let p = &mut self.ports[n];
            if queued {
                p.sact &= !(1 << slot);
                p.is |= 1 << 3;
            } else {
                p.ci &= !(1 << slot);
                p.is |= 1 << 0;
            }
            p.tfd = 0x50;
            if p.is & p.ie != 0 {
                self.is |= 1 << n;
            }
        }

        fn execute(&mut self, n: usize, slot: usize, phys: &Shared) {
            let port = self.ports[n].clone();
            let mut m = phys.borrow_mut();
            let header = port.clb + slot as u64 * 32;
            let dw0 = m.read32(header);
            let table = m.read64(header + 8);
            let mut fis = [0u8; 20];
            m.read(table, &mut fis);
            assert_eq!((fis[0], fis[1], dw0 & 0x1f), (0x27, 0x80, 5));
            let lba = u64::from_le_bytes([fis[4], fis[5], fis[6], fis[8], fis[9], fis[10], 0, 0]);
            let queued = matches!(fis[2], ATA_READ_FPDMA_QUEUED | ATA_WRITE_FPDMA_QUEUED);
            let count = if queued {
                assert_eq!(usize::from(fis[12] >> 3), slot, "tag not the slot");
                assert_ne!(port.sact & 1 << slot, 0, "queued without PxSACT");
                u16::from_le_bytes([fis[3], fis[11]])
            } else {
                assert_eq!(port.sact, 0, "a non-queued command with queued ones outstanding");
                u16::from_le_bytes([fis[12], fis[13]])
            };
            self.commands.push((slot, fis[2], lba, count));
            if self.hang {
                return;
            }
            let prdt = if dw0 >> 16 > 0 {
                let dba = m.read64(table + 0x80);
                let dbc = (m.read32(table + 0x8c) & 0x3f_ffff) as usize + 1;
                Some((dba, dbc))
            } else {
                None
            };
            let p = &mut self.ports[n];
            if p.identity.is_empty() || self.fail_next {
                self.fail_next = false;
                p.tfd = 0x04 << 8 | 0x51;
                p.is |= IS_TFES;
                if queued {
                    p.ci &= !(1 << slot);
                }
                if p.is & p.ie != 0 {
                    self.is |= 1 << n;
                }
                return;
            }
            let at = lba as usize * SECTOR;
            let bytes = usize::from(count) * SECTOR;
            match fis[2] {
                ATA_IDENTIFY => m.write(prdt.unwrap().0, &p.identity),
                ATA_READ_DMA_EXT | ATA_READ_FPDMA_QUEUED => {
                    assert_eq!(prdt.unwrap().1, bytes);
                    assert_eq!(dw0 & 1 << 6, 0);
                    m.write(prdt.unwrap().0, &p.disk[at..at + bytes]);
                }
                ATA_WRITE_DMA_EXT | ATA_WRITE_FPDMA_QUEUED => {
                    assert_eq!(prdt.unwrap().1, bytes);
                    assert_ne!(dw0 & 1 << 6, 0);
                    m.read(prdt.unwrap().0, &mut p.disk[at..at + bytes]);
                }
                ATA_FLUSH_CACHE_EXT => {}
                other => panic!("unexpected command {other:#x}"),
            }
            if queued {
                // The device took the command: PxCI clears now, PxSACT at
                // its end.
                p.ci &= !(1 << slot);
            }
            if self.hold {
                self.held.push((n, slot, queued));
            } else {
                self.end(n, slot, queued);
            }
        }

        /// Ends the held commands in the order given (indices into the
        /// held list).
        fn release(&mut self, order: &[usize]) {
            let held = self.held.clone();
            for &i in order {
                let (n, slot, queued) = held[i];
                self.end(n, slot, queued);
            }
            self.held = held
                .into_iter()
                .enumerate()
                .filter(|(i, _)| !order.contains(i))
                .map(|(_, h)| h)
                .collect();
        }
    }

    impl Platform for FakeHba {
        type Mem = FakeMem;
        fn read32(&self, offset: usize) -> u32 {
            let h = self.hba.borrow();
            match offset {
                CAP => h.cap,
                GHC => h.ghc,
                IS => h.is,
                PI => 0b1111,
                VS => 0x0001_0301,
                CAP2 | BOHC => 0,
                _ => {
                    let n = (offset - 0x100) / 0x80;
                    let Some(p) = h.ports.get(n) else { return 0 };
                    match (offset - 0x100) % 0x80 {
                        P_CLB => p.clb as u32,
                        P_CLBU => (p.clb >> 32) as u32,
                        P_IS => p.is,
                        P_IE => p.ie,
                        P_CMD => p.cmd,
                        P_TFD => p.tfd,
                        P_SIG => p.sig,
                        P_SSTS => p.ssts,
                        P_SCTL => p.sctl,
                        P_SERR => p.serr,
                        P_SACT => p.sact,
                        P_CI => p.ci,
                        _ => 0,
                    }
                }
            }
        }

        fn write32(&mut self, offset: usize, v: u32) {
            let mut h = self.hba.borrow_mut();
            match offset {
                GHC => {
                    if v & GHC_HR != 0 {
                        h.hba_reset();
                    } else {
                        h.ghc = v;
                    }
                }
                IS => h.is &= !v,
                CAP | PI | VS | CAP2 | BOHC => {}
                _ => {
                    let n = (offset - 0x100) / 0x80;
                    assert_ne!(h.ghc & GHC_AE, 0, "port register written outside AHCI mode");
                    let p = &mut h.ports[n];
                    match (offset - 0x100) % 0x80 {
                        P_CLB => p.clb = p.clb & !0xffff_ffff | u64::from(v),
                        P_CLBU => p.clb = p.clb & 0xffff_ffff | u64::from(v) << 32,
                        P_FB => p.fb = p.fb & !0xffff_ffff | u64::from(v),
                        P_FBU => p.fb = p.fb & 0xffff_ffff | u64::from(v) << 32,
                        P_IS => p.is &= !v,
                        P_SERR => p.serr &= !v,
                        P_IE => p.ie = v,
                        P_CMD => {
                            if v & CMD_ST != 0 {
                                assert_ne!(v & CMD_FRE, 0, "ST without FRE");
                                assert_eq!(p.tfd & 0x88, 0, "ST while BSY or DRQ");
                            } else if p.cmd & CMD_ST != 0 {
                                // ST 1 to 0 clears PxCI and PxSACT.
                                p.ci = 0;
                                p.sact = 0;
                            }
                            p.cmd = v & !(CMD_CR | CMD_FR);
                            if v & CMD_ST != 0 {
                                p.cmd |= CMD_CR;
                            }
                            if v & CMD_FRE != 0 {
                                p.cmd |= CMD_FR;
                                if p.fis_pending {
                                    p.fis_pending = false;
                                    p.tfd = 0x50;
                                }
                            }
                        }
                        P_SCTL => {
                            assert_eq!(p.cmd & CMD_ST, 0, "COMRESET with the engine running");
                            if p.sctl & 0xf == 1 && v & 0xf == 0 {
                                p.comresets += 1;
                                p.ci = 0;
                                p.sact = 0;
                                // The device's register FIS clears BSY
                                // once it can be received.
                                p.fis_pending = p.cmd & CMD_FRE == 0;
                                p.tfd = if p.fis_pending { 0x7f } else { 0x50 };
                            }
                            p.sctl = v;
                        }
                        P_SACT => {
                            assert_ne!(p.cmd & CMD_ST, 0, "PxSACT with the engine off");
                            p.sact |= v;
                        }
                        P_CI => {
                            assert_ne!(p.cmd & CMD_ST, 0, "command issued with the engine off");
                            assert_eq!(p.ci & v, 0, "a slot issued twice");
                            p.ci |= v;
                            let phys = self.phys.clone();
                            for slot in 0..32 {
                                if v & 1 << slot != 0 {
                                    h.execute(n, slot, &phys);
                                }
                            }
                        }
                        other => panic!("write to port register {other:#x}"),
                    }
                }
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

    fn run(dev: &mut Ahci<FakeHba>, unit: usize, slot: usize) -> bool {
        (0..10).any(|_| {
            dev.poll(unit);
            dev.state(unit, slot) == SlotState::Done
        })
    }

    #[test]
    fn sets_up_the_disk_port_and_leaves_the_cd_alone() {
        let (fake, state, _) = hba(64, false);
        let dev = Ahci::start(fake, false).unwrap();
        assert_eq!(dev.units(), 1);
        let p = dev.unit(0).unwrap();
        assert_eq!((p.port, p.identity.sectors, dev.depth(0), dev.queued(0)), (2, 64, 1, false));
        assert_eq!(p.identity.model.as_str(), "FAKE DISK");
        let h = state.borrow();
        assert_ne!(h.ghc & GHC_AE, 0);
        assert_eq!(h.ghc & GHC_IE, 0, "interrupts on for a polled HBA");
        assert_eq!(h.ports[0].cmd, 0, "the CD's port was touched");
        assert_eq!(h.ports[2].cmd & (CMD_ST | CMD_FRE), CMD_ST | CMD_FRE);
        assert_eq!(h.ports[2].clb, p.control.phys());
        assert_eq!(h.ports[2].fb, p.control.phys() + FIS_AT as u64);
        assert_eq!(h.commands, [(0, ATA_IDENTIFY, 0, 0)]);
    }

    #[test]
    fn every_port_with_an_ata_disk_is_a_disk() {
        let (fake, state, _) = hba(64, false);
        state.borrow_mut().ports[3] = disk_port(128, "SECOND DISK", 0);
        let mut dev = Ahci::start(fake, false).unwrap();
        assert_eq!(dev.units(), 2);
        assert_eq!((dev.unit(1).unwrap().port, dev.unit(1).unwrap().identity.sectors), (3, 128));
        dev.start_write(1, 0, 100, &[0x3c; 512]).unwrap();
        dev.start_write(0, 0, 10, &[0x2c; 512]).unwrap();
        assert!(run(&mut dev, 1, 0) && run(&mut dev, 0, 0));
        dev.finish(1, 0).unwrap();
        dev.finish(0, 0).unwrap();
        let h = state.borrow();
        assert_eq!((h.ports[3].disk[100 * SECTOR], h.ports[2].disk[10 * SECTOR]), (0x3c, 0x2c));
    }

    #[test]
    fn interrupts_are_enabled_and_acknowledged() {
        let (fake, state, _) = hba(64, false);
        let mut dev = Ahci::start(fake, true).unwrap();
        assert_ne!(state.borrow().ghc & GHC_IE, 0);
        assert_eq!(state.borrow().ports[2].ie, IE_COMPLETIONS);
        dev.start_read(0, 0, 1, 512).unwrap();
        assert_eq!(state.borrow().is, 1 << 2, "the port's completion not in IS");
        assert_eq!(dev.poll(0), 1);
        let h = state.borrow();
        assert_eq!((h.is, h.ports[2].is), (0, 0), "the interrupt was not acknowledged");
    }

    #[test]
    fn no_disk_without_an_ata_signature() {
        let (fake, state, _) = hba(64, false);
        state.borrow_mut().ports[2].sig = 0xc33c_0101; // an enclosure
        assert_eq!(Ahci::start(fake, false).err(), Some(Error::NoDisk));
    }

    #[test]
    fn refuses_memory_above_4g_without_64_bit_addressing() {
        let (fake, _, phys) = hba(64, false);
        phys.borrow_mut().alloc(1 << 32);
        assert!(matches!(Ahci::start(fake, false).err(), Some(Error::Above4G { .. })));
        let (fake, state, phys) = hba(64, false);
        phys.borrow_mut().alloc(1 << 32);
        state.borrow_mut().cap = CAP_S64A;
        let dev = Ahci::start(fake, false).unwrap();
        assert_eq!(state.borrow().ports[2].clb, dev.unit(0).unwrap().control.phys());
    }

    #[test]
    fn reads_and_writes_sectors() {
        let (fake, state, _) = hba(256, false);
        let mut dev = Ahci::start(fake, false).unwrap();
        let data: Vec<u8> = (0..MAX_TRANSFER).map(|i| (i * 7) as u8).collect();
        dev.start_write(0, 0, 100, &data).unwrap();
        assert!(run(&mut dev, 0, 0));
        dev.finish(0, 0).unwrap();
        assert_eq!(&state.borrow().ports[2].disk[100 * SECTOR..][..MAX_TRANSFER], &data[..]);
        dev.start_read(0, 0, 101, 1024).unwrap();
        assert!(run(&mut dev, 0, 0));
        let mut out = [0u8; 1024];
        dev.finish_read(0, 0, &mut out).unwrap();
        assert_eq!(&out[..], &data[SECTOR..SECTOR + 1024]);
        dev.start_flush(0, 0).unwrap();
        assert!(run(&mut dev, 0, 0));
        dev.finish(0, 0).unwrap();
        let commands = &state.borrow().commands;
        assert_eq!(commands[1..], [(0, 0x35, 100, 128), (0, 0x25, 101, 2), (0, 0xea, 0, 0)]);
        assert_eq!(dev.start_read(0, 0, 255, 1024), Err(DiskError::OutOfRange));
    }

    /// NCQ: the queue depth is the smallest of DEPTH, the HBA's slots and
    /// the disk's queue; queued commands complete in any order; a flush
    /// (non-queued) waits until none is outstanding, and nothing queued is
    /// issued while it is.
    #[test]
    fn queued_commands_complete_in_any_order() {
        let (fake, state, _) = hba(256, true);
        let mut dev = Ahci::start(fake, true).unwrap();
        assert_eq!((dev.depth(0), dev.queued(0)), (DEPTH, true));
        for slot in 0..4 {
            dev.start_write(0, slot, slot as u64 * 8, &[0x40 + slot as u8; 4096]).unwrap();
        }
        assert_eq!(dev.poll(0), 0b1111);
        for slot in 0..4 {
            dev.finish(0, slot).unwrap();
        }
        state.borrow_mut().hold = true;
        for slot in 0..4 {
            assert_eq!(dev.start_read(0, slot, slot as u64 * 8, 4096), Ok(Post::Posted));
        }
        assert_eq!(dev.start_flush(0, 4), Ok(Post::Busy));
        assert_eq!(dev.poll(0), 0);
        state.borrow_mut().release(&[3, 1]);
        assert_eq!(dev.poll(0), 0b1010);
        let mut out = [0u8; 4096];
        dev.finish_read(0, 3, &mut out).unwrap();
        assert_eq!(out[0], 0x43);
        state.borrow_mut().release(&[0, 1]);
        assert_eq!(dev.poll(0), 0b0101);
        for slot in [0, 1, 2] {
            dev.finish_read(0, slot, &mut out).unwrap();
            assert_eq!(out[4095], 0x40 + slot as u8);
        }
        assert_eq!(dev.start_flush(0, 4), Ok(Post::Posted));
        assert_eq!(dev.start_read(0, 0, 0, 512), Ok(Post::Busy));
        state.borrow_mut().release(&[0]);
        assert!(run(&mut dev, 0, 4));
        dev.finish(0, 4).unwrap();
        let ops: Vec<u8> = state.borrow().commands.iter().map(|c| c.1).collect();
        assert_eq!(ops[1..5], [ATA_WRITE_FPDMA_QUEUED; 4]);
        assert_eq!(ops[5..9], [ATA_READ_FPDMA_QUEUED; 4]);
        assert_eq!(ops[9], ATA_FLUSH_CACHE_EXT);
    }

    #[test]
    fn the_queue_depth_follows_the_hba_and_the_disk() {
        let (fake, state, _) = hba(64, true);
        state.borrow_mut().cap = CAP_SNCQ | 2 << 8;
        assert_eq!(Ahci::start(fake, false).unwrap().depth(0), 3);
        let (fake, state, _) = hba(64, true);
        state.borrow_mut().ports[2].identity = identity_block(64, "D", 2).to_vec();
        assert_eq!(Ahci::start(fake, false).unwrap().depth(0), 2);
        let (fake, state, _) = hba(64, true);
        state.borrow_mut().cap = 31 << 8;
        let dev = Ahci::start(fake, false).unwrap();
        assert_eq!((dev.depth(0), dev.queued(0)), (1, false));
    }

    #[test]
    fn a_failed_command_is_reported_and_the_port_recovers() {
        let (fake, state, _) = hba(64, false);
        let mut dev = Ahci::start(fake, false).unwrap();
        state.borrow_mut().fail_next = true;
        dev.start_read(0, 0, 0, 512).unwrap();
        assert!(run(&mut dev, 0, 0));
        let mut out = [0u8; 512];
        assert_eq!(dev.finish_read(0, 0, &mut out), Err(DiskError::Device));
        assert!(!dev.needs_reset(0));
        // The next command works.
        dev.start_read(0, 0, 0, 512).unwrap();
        assert!(run(&mut dev, 0, 0));
        dev.finish_read(0, 0, &mut out).unwrap();
    }

    /// A queued command's error aborts every queued one outstanding: they
    /// are lost (posted again by their callers), the port is reset, and as
    /// many commands as were outstanding go non-queued, so the failing one
    /// fails by itself; then commands are queued again.
    #[test]
    fn a_queued_error_loses_the_queue_and_goes_one_at_a_time() {
        let (fake, state, _) = hba(64, true);
        let mut dev = Ahci::start(fake, false).unwrap();
        state.borrow_mut().hold = true;
        dev.start_read(0, 0, 0, 512).unwrap();
        dev.start_read(0, 1, 8, 512).unwrap();
        state.borrow_mut().hold = false;
        state.borrow_mut().fail_next = true;
        dev.start_read(0, 2, 16, 512).unwrap();
        assert_eq!(dev.poll(0), 0b111);
        assert!((0..3).all(|s| dev.state(0, s) == SlotState::Lost));
        assert_eq!(state.borrow().ports[2].comresets, 1);
        assert!(!dev.needs_reset(0));
        for slot in 0..3 {
            dev.forget(0, slot);
        }
        dev.start_read(0, 0, 0, 512).unwrap();
        assert_eq!(dev.start_read(0, 1, 8, 512), Ok(Post::Busy));
        assert!(run(&mut dev, 0, 0));
        dev.finish(0, 0).unwrap();
        for slot in [1, 2] {
            dev.start_read(0, slot, 8, 512).unwrap();
            assert!(run(&mut dev, 0, slot));
            dev.finish(0, slot).unwrap();
        }
        dev.start_read(0, 3, 24, 512).unwrap();
        let ops: Vec<u8> = state.borrow().commands.iter().map(|c| c.1).collect();
        assert_eq!(ops[4..7], [ATA_READ_DMA_EXT; 3]);
        assert_eq!(ops[7], ATA_READ_FPDMA_QUEUED);
    }

    #[test]
    fn an_hba_reset_under_the_driver_is_noticed_and_recovered() {
        let (fake, state, _) = hba(64, false);
        let mut dev = Ahci::start(fake, true).unwrap();
        state.borrow_mut().hang = true;
        dev.start_write(0, 0, 3, &[0x5a; 512]).unwrap();
        dev.reset_now();
        assert!(dev.needs_reset(0));
        state.borrow_mut().hang = false;
        dev.reset(0).unwrap();
        assert!(!dev.needs_reset(0));
        assert_eq!(dev.state(0, 0), SlotState::Lost);
        let h = state.borrow();
        assert_eq!(h.ports[2].comresets, 1);
        assert_ne!(h.ghc & GHC_IE, 0, "interrupts off after the reset");
        assert_eq!(h.ports[2].ie, IE_COMPLETIONS);
        drop(h);
        dev.start_write(0, 0, 3, &[0x5a; 512]).unwrap();
        assert!(run(&mut dev, 0, 0));
        dev.finish(0, 0).unwrap();
        assert_eq!(state.borrow().ports[2].disk[3 * SECTOR], 0x5a);
    }

    #[test]
    fn a_command_that_never_finishes_times_out() {
        let (fake, state, _) = hba(64, false);
        let mut dev = Ahci::start(fake, false).unwrap();
        state.borrow_mut().hang = true;
        dev.start_read(0, 0, 0, 512).unwrap();
        let mut polls = 0;
        while !dev.needs_reset(0) {
            dev.poll(0);
            assert_eq!(dev.state(0, 0), SlotState::Pending);
            polls += 1;
            assert!(polls < 1_000_000);
        }
        state.borrow_mut().hang = false;
        dev.reset(0).unwrap();
        dev.start_read(0, 0, 0, 512).unwrap();
        assert!(run(&mut dev, 0, 0));
    }

    #[test]
    fn a_port_left_running_is_stopped_before_it_is_reprogrammed() {
        let (fake, state, _) = hba(64, false);
        {
            let mut h = state.borrow_mut();
            h.ghc = GHC_AE;
            h.ports[2].cmd = CMD_ST | CMD_CR | CMD_FRE | CMD_FR;
            h.ports[2].clb = 0xdead_0000;
        }
        let dev = Ahci::start(fake, false).unwrap();
        assert_eq!(state.borrow().ports[2].clb, dev.unit(0).unwrap().control.phys());
    }

    #[test]
    fn quiesce_stops_the_ports_and_interrupts() {
        let (fake, state, _) = hba(64, true);
        let mut dev = Ahci::start(fake, true).unwrap();
        dev.quiesce();
        let h = state.borrow();
        assert_eq!((h.ghc & GHC_IE, h.ports[2].ie, h.ports[2].cmd & (CMD_ST | CMD_FRE)), (0, 0, 0));
    }
}
