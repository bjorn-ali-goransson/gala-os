//! USB mass storage: the Bulk-Only Transport (USB Mass Storage Class,
//! Bulk-Only Transport, revision 1.0: the Command Block Wrapper, the
//! data, the Command Status Wrapper, and the error handling of its
//! section 5.3 and 6.7) carrying SCSI commands (SPC-4 and SBC-3: INQUIRY,
//! TEST UNIT READY, REQUEST SENSE, READ CAPACITY, READ(10), WRITE(10),
//! SYNCHRONIZE CACHE(10)), as a USB stick speaks them. See THIRD_PARTY.md
//! (specifications only).
//!
//! The transport is behind `Pipe` (the device's two bulk endpoints and
//! its class requests): `xhci` drives a real one, the host tests a model
//! of a stick. Everything here is logic on bytes: what to send, what an
//! answer says, what to do when an endpoint stalls.
//!
//! Limits: LUN 0 only; 512-byte blocks (a stick of another block size is
//! refused, said so); READ(10) and WRITE(10), so the first 2 TiB.

use super::cdc::Bulk;
use core::fmt;

/// The interface class, subclass and protocol of a stick this driver
/// reads: mass storage, SCSI transparent command set, Bulk-Only.
pub const CLASS: u8 = 0x08;
pub const SUBCLASS_SCSI: u8 = 0x06;
pub const PROTOCOL_BOT: u8 = 0x50;
/// USB Attached SCSI (a stick's faster protocol, usually in another
/// alternate setting of the same interface): not driven.
pub const PROTOCOL_UAS: u8 = 0x62;

/// The class requests (BOT 3.1, 3.2): Bulk-Only Mass Storage Reset and
/// Get Max LUN.
pub const REQUEST_RESET: u8 = 0xff;
pub const REQUEST_MAX_LUN: u8 = 0xfe;

const CBW_SIGNATURE: u32 = 0x4342_5355;
const CSW_SIGNATURE: u32 = 0x5342_5355;
pub const CBW_LEN: usize = 31;
pub const CSW_LEN: usize = 13;
/// The block size this driver reads and writes.
pub const BLOCK: usize = 512;

/// A mass-storage interface in a configuration descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Function {
    pub configuration: u8,
    pub interface: u8,
    pub alt: u8,
    pub bulk_in: Bulk,
    pub bulk_out: Bulk,
}

const DESC_CONFIGURATION: u8 = 2;
const DESC_INTERFACE: u8 = 4;
const DESC_ENDPOINT: u8 = 5;

/// The descriptors in `desc`: (offset, bytes) of each, a zero-length one
/// ending the walk.
fn walk(desc: &[u8]) -> impl Iterator<Item = (usize, &[u8])> {
    let mut at = 0;
    core::iter::from_fn(move || {
        let len = usize::from(*desc.get(at)?);
        if len < 2 || at + len > desc.len() {
            return None;
        }
        let d = &desc[at..at + len];
        let here = at;
        at += len;
        Some((here, d))
    })
}

/// The first Bulk-Only SCSI interface setting of configuration `desc`,
/// with its bulk IN and OUT endpoints.
pub fn find(desc: &[u8]) -> Option<Function> {
    let mut configuration = None;
    let mut current: Option<(u8, u8)> = None;
    let mut bulk_in = None;
    let mut bulk_out = None;
    for (_, d) in walk(desc) {
        match d[1] {
            DESC_CONFIGURATION if d.len() >= 9 => configuration = Some(d[5]),
            DESC_INTERFACE if d.len() >= 9 => {
                if let (Some((i, a)), Some(bi), Some(bo)) = (current, bulk_in, bulk_out) {
                    return Some(Function {
                        configuration: configuration?,
                        interface: i,
                        alt: a,
                        bulk_in: bi,
                        bulk_out: bo,
                    });
                }
                current = (d[5] == CLASS && d[6] == SUBCLASS_SCSI && d[7] == PROTOCOL_BOT)
                    .then_some((d[2], d[3]));
                (bulk_in, bulk_out) = (None, None);
            }
            DESC_ENDPOINT if d.len() >= 7 && current.is_some() && d[3] & 3 == 2 => {
                let e = Bulk { address: d[2], mps: u16::from_le_bytes([d[4], d[5]]) & 0x7ff };
                if d[2] & 0x80 != 0 {
                    bulk_in.get_or_insert(e);
                } else {
                    bulk_out.get_or_insert(e);
                }
            }
            _ => {}
        }
    }
    match (current, bulk_in, bulk_out) {
        (Some((interface, alt)), Some(bulk_in), Some(bulk_out)) => {
            Some(Function { configuration: configuration?, interface, alt, bulk_in, bulk_out })
        }
        _ => None,
    }
}

/// Why a transfer on the pipe did not complete.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fail {
    /// The endpoint stalled (it is halted until cleared).
    Stall,
    /// The controller's completion code for another failure.
    Code(u8),
    /// No completion in time.
    Timeout,
    /// The device is gone (unplugged, or given up on).
    Gone,
    NoMemory,
}

impl fmt::Display for Fail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Fail::Stall => f.write_str("the endpoint stalled"),
            Fail::Code(cc) => write!(f, "the transfer failed (completion code {cc})"),
            Fail::Timeout => f.write_str("no completion in time"),
            Fail::Gone => f.write_str("the device is gone"),
            Fail::NoMemory => f.write_str("out of memory"),
        }
    }
}

/// A stick's bulk endpoints and class requests.
pub trait Pipe {
    /// The most bytes one data phase may move.
    fn max_transfer(&self) -> usize;
    /// Sends `data` on the bulk OUT endpoint.
    fn send(&mut self, data: &[u8]) -> Result<(), Fail>;
    /// Receives at most `buf.len()` bytes on the bulk IN endpoint: how
    /// many came (a short packet ends a transfer early).
    fn receive(&mut self, buf: &mut [u8]) -> Result<usize, Fail>;
    /// Clears a halted bulk endpoint (the controller's endpoint reset
    /// and the device's CLEAR_FEATURE(ENDPOINT_HALT)): OUT or IN.
    fn clear_halt(&mut self, out: bool) -> Result<(), Fail>;
    /// The Bulk-Only Mass Storage Reset class request.
    fn reset(&mut self) -> Result<(), Fail>;
}

/// What REQUEST SENSE said: the sense key and additional sense code and
/// qualifier (SPC-4, fixed format).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sense {
    pub key: u8,
    pub asc: u8,
    pub ascq: u8,
}

impl Sense {
    pub const NOT_READY: u8 = 0x02;
    pub const UNIT_ATTENTION: u8 = 0x06;

    fn parse(b: &[u8]) -> Option<Sense> {
        // Response code 0x70 or 0x71 (current or deferred, fixed).
        if b.len() < 14 || b[0] & 0x7e != 0x70 {
            return None;
        }
        Some(Sense { key: b[2] & 0x0f, asc: b[12], ascq: b[13] })
    }
}

impl fmt::Display for Sense {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self.key {
            0x0 => "no sense",
            0x1 => "recovered error",
            0x2 => "not ready",
            0x3 => "medium error",
            0x4 => "hardware error",
            0x5 => "illegal request",
            0x6 => "unit attention",
            0x7 => "data protect (write-protected)",
            0xb => "aborted command",
            _ => "other",
        };
        write!(
            f,
            "sense key {:#x} ({name}), ASC {:#04x} ASCQ {:#04x}",
            self.key, self.asc, self.ascq
        )
    }
}

/// Why a command did not succeed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The transport failed (after the recovery BOT prescribes).
    Pipe(Fail),
    /// The CSW was not one (signature, tag or length): reset recovery
    /// was done.
    BadCsw,
    /// The device reported a phase error: reset recovery was done.
    Phase,
    /// The command failed; what REQUEST SENSE said (None if it could not
    /// be read).
    Check(Option<Sense>),
    /// An answer too short or that says what it should not.
    Answer(&'static str),
    /// A block size other than 512 bytes.
    BlockSize(u32),
    /// A request past the end of the medium.
    Range,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Pipe(e) => write!(f, "{e}"),
            Error::BadCsw => f.write_str("its status wrapper was not one (reset recovery done)"),
            Error::Phase => f.write_str("it reported a phase error (reset recovery done)"),
            Error::Check(Some(s)) => write!(f, "the command failed: {s}"),
            Error::Check(None) => f.write_str("the command failed (no sense data)"),
            Error::Answer(what) => write!(f, "a bad answer: {what}"),
            Error::BlockSize(n) => write!(f, "blocks of {n} bytes (gala reads 512-byte blocks)"),
            Error::Range => f.write_str("past the end of the medium"),
        }
    }
}

impl From<Fail> for Error {
    fn from(f: Fail) -> Self {
        Error::Pipe(f)
    }
}

/// The data phase of a command.
pub enum Data<'a> {
    None,
    In(&'a mut [u8]),
    Out(&'a [u8]),
}

/// The Command Block Wrapper (BOT 5.1).
pub fn cbw(tag: u32, len: u32, data_in: bool, lun: u8, cdb: &[u8]) -> [u8; CBW_LEN] {
    let mut b = [0u8; CBW_LEN];
    b[0..4].copy_from_slice(&CBW_SIGNATURE.to_le_bytes());
    b[4..8].copy_from_slice(&tag.to_le_bytes());
    b[8..12].copy_from_slice(&len.to_le_bytes());
    b[12] = if data_in { 0x80 } else { 0 };
    b[13] = lun & 0x0f;
    let n = cdb.len().min(16);
    b[14] = n as u8;
    b[15..15 + n].copy_from_slice(&cdb[..n]);
    b
}

/// The Command Status Wrapper's residue and status, if `b` is a valid
/// one for `tag` (BOT 6.3: 13 bytes, its signature and tag).
pub fn csw(b: &[u8], tag: u32) -> Option<(u32, u8)> {
    if b.len() != CSW_LEN {
        return None;
    }
    let u = |at: usize| u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
    (u(0) == CSW_SIGNATURE && u(4) == tag && b[12] <= 2).then(|| (u(8), b[12]))
}

/// A stick's identity and size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Info {
    /// INQUIRY's vendor, product and revision (ASCII, space-padded).
    pub vendor: [u8; 8],
    pub product: [u8; 16],
    pub revision: [u8; 4],
    pub removable: bool,
    /// The blocks the medium has (READ CAPACITY's last LBA + 1).
    pub blocks: u64,
}

/// A command session with a stick: its tags and LUN.
pub struct Bot {
    tag: u32,
    lun: u8,
}

impl Default for Bot {
    fn default() -> Self {
        Bot { tag: 1, lun: 0 }
    }
}

impl Bot {
    /// Reset recovery (BOT 5.3.4): the class reset, then both bulk
    /// endpoints' halts cleared.
    fn recover(p: &mut impl Pipe) -> Result<(), Fail> {
        p.reset()?;
        p.clear_halt(false)?;
        p.clear_halt(true)
    }

    /// One command through the transport (BOT 5.3 and 6.7's host side):
    /// the CBW, the data, the CSW, each stall handled as the
    /// specification says. The residue on success.
    pub fn command(&mut self, p: &mut impl Pipe, cdb: &[u8], data: Data) -> Result<u32, Error> {
        let tag = self.tag;
        self.tag = self.tag.wrapping_add(1);
        let (len, data_in) = match &data {
            Data::None => (0, false),
            Data::In(b) => (b.len(), true),
            Data::Out(b) => (b.len(), false),
        };
        if len > p.max_transfer() {
            return Err(Error::Answer("a transfer larger than the pipe takes"));
        }
        let wrapper = cbw(tag, len as u32, data_in, self.lun, cdb);
        if let Err(e) = p.send(&wrapper) {
            // A CBW the device does not take: it must be reset (6.6.1).
            if e == Fail::Stall {
                Self::recover(p)?;
            }
            return Err(Error::Pipe(e));
        }
        let moved = match data {
            Data::None => Ok(()),
            Data::In(b) => p.receive(b).map(|_| ()),
            Data::Out(b) => p.send(b),
        };
        match moved {
            Ok(()) => {}
            // A stalled data phase: clear it, then the CSW (6.7.2, 6.7.3).
            Err(Fail::Stall) => p.clear_halt(!data_in)?,
            Err(e) => return Err(Error::Pipe(e)),
        }
        let mut status = [0u8; CSW_LEN];
        let n = match p.receive(&mut status) {
            Ok(n) => n,
            // A stalled CSW: cleared, and read once more (5.3.3, fig. 2).
            Err(Fail::Stall) => {
                p.clear_halt(false)?;
                match p.receive(&mut status) {
                    Ok(n) => n,
                    Err(e) => {
                        Self::recover(p)?;
                        return Err(Error::Pipe(e));
                    }
                }
            }
            Err(e) => return Err(Error::Pipe(e)),
        };
        let Some((residue, code)) = csw(&status[..n], tag) else {
            Self::recover(p)?;
            return Err(Error::BadCsw);
        };
        match code {
            0 => Ok(residue),
            1 => Err(Error::Check(self.sense(p))),
            _ => {
                Self::recover(p)?;
                Err(Error::Phase)
            }
        }
    }

    /// REQUEST SENSE after a failed command.
    fn sense(&mut self, p: &mut impl Pipe) -> Option<Sense> {
        let mut b = [0u8; 18];
        self.command(p, &[0x03, 0, 0, 0, 18, 0], Data::In(&mut b)).ok()?;
        Sense::parse(&b)
    }

    /// Readies the stick and says what it is: INQUIRY, TEST UNIT READY
    /// until it is ready (`wait` is called between tries with the try's
    /// number and says whether to go on: a stick spinning up or just
    /// reset answers NOT READY or UNIT ATTENTION for a while), READ
    /// CAPACITY.
    pub fn open(
        &mut self,
        p: &mut impl Pipe,
        mut wait: impl FnMut(u32) -> bool,
    ) -> Result<Info, Error> {
        let mut inq = [0u8; 36];
        let residue = self.command(p, &[0x12, 0, 0, 0, 36, 0], Data::In(&mut inq))?;
        // The vendor and product fields at least (SPC-4: 36 bytes are
        // the standard answer).
        if 36usize.saturating_sub(residue as usize) < 32 {
            return Err(Error::Answer("INQUIRY shorter than its product field"));
        }
        let mut info = Info {
            vendor: [0; 8],
            product: [0; 16],
            revision: [0; 4],
            removable: inq[1] & 0x80 != 0,
            blocks: 0,
        };
        info.vendor.copy_from_slice(&inq[8..16]);
        info.product.copy_from_slice(&inq[16..32]);
        info.revision.copy_from_slice(&inq[32..36]);
        let mut tries = 0;
        loop {
            match self.command(p, &[0; 6], Data::None) {
                Ok(_) => break,
                Err(Error::Check(_)) if wait(tries) => tries += 1,
                Err(e) => return Err(e),
            }
        }
        let mut cap = [0u8; 8];
        self.command(p, &[0x25, 0, 0, 0, 0, 0, 0, 0, 0, 0], Data::In(&mut cap))?;
        let last = u32::from_be_bytes([cap[0], cap[1], cap[2], cap[3]]);
        let block = u32::from_be_bytes([cap[4], cap[5], cap[6], cap[7]]);
        if block as usize != BLOCK {
            return Err(Error::BlockSize(block));
        }
        // 0xFFFFFFFF: larger than READ(10) reaches; its first 2 TiB used.
        info.blocks = u64::from(last) + 1;
        Ok(info)
    }

    fn check_range(info: &Info, lba: u64, bytes: usize) -> Result<u32, Error> {
        let blocks = (bytes / BLOCK) as u64;
        if !bytes.is_multiple_of(BLOCK) || lba + blocks > info.blocks.min(1 << 32) {
            return Err(Error::Range);
        }
        Ok(lba as u32)
    }

    fn rw10(op: u8, lba: u32, blocks: u16) -> [u8; 10] {
        let l = lba.to_be_bytes();
        let n = blocks.to_be_bytes();
        [op, 0, l[0], l[1], l[2], l[3], 0, n[0], n[1], 0]
    }

    /// Reads whole blocks from `lba` into `buf`, in commands of at most
    /// the pipe's largest transfer.
    pub fn read(
        &mut self,
        p: &mut impl Pipe,
        info: &Info,
        lba: u64,
        buf: &mut [u8],
    ) -> Result<(), Error> {
        let first = Self::check_range(info, lba, buf.len())?;
        let step = (p.max_transfer() / BLOCK).max(1) * BLOCK;
        for (k, chunk) in buf.chunks_mut(step).enumerate() {
            let at = first + (k * step / BLOCK) as u32;
            let cdb = Self::rw10(0x28, at, (chunk.len() / BLOCK) as u16);
            let residue = self.command(p, &cdb, Data::In(chunk))?;
            if residue != 0 {
                return Err(Error::Answer("READ(10) returned fewer blocks than asked"));
            }
        }
        Ok(())
    }

    /// Writes whole blocks from `lba`, in commands of at most the pipe's
    /// largest transfer. A UNIT ATTENTION (a stick that was reset says
    /// so once) is tried again once.
    pub fn write(
        &mut self,
        p: &mut impl Pipe,
        info: &Info,
        lba: u64,
        data: &[u8],
    ) -> Result<(), Error> {
        let first = Self::check_range(info, lba, data.len())?;
        let step = (p.max_transfer() / BLOCK).max(1) * BLOCK;
        for (k, chunk) in data.chunks(step).enumerate() {
            let at = first + (k * step / BLOCK) as u32;
            let cdb = Self::rw10(0x2a, at, (chunk.len() / BLOCK) as u16);
            let mut again = true;
            loop {
                match self.command(p, &cdb, Data::Out(chunk)) {
                    Ok(0) => break,
                    Ok(_) => return Err(Error::Answer("WRITE(10) took fewer blocks than sent")),
                    Err(Error::Check(Some(s))) if again && s.key == Sense::UNIT_ATTENTION => {
                        again = false;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(())
    }

    /// SYNCHRONIZE CACHE(10): what was written is on the medium. A stick
    /// without the command (ILLEGAL REQUEST) has no cache to flush: Ok.
    pub fn sync(&mut self, p: &mut impl Pipe) -> Result<(), Error> {
        match self.command(p, &[0x35, 0, 0, 0, 0, 0, 0, 0, 0, 0], Data::None) {
            Err(Error::Check(Some(s))) if s.key == 0x05 => Ok(()),
            r => r.map(|_| ()),
        }
    }
}

/// ASCII text of an INQUIRY field, trailing spaces dropped, other bytes
/// shown as `?`.
pub struct Ascii<'a>(pub &'a [u8]);

impl fmt::Display for Ascii<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let end = self.0.iter().rposition(|&b| b != b' ' && b != 0).map_or(0, |i| i + 1);
        for &b in &self.0[..end] {
            let c = if (0x20..0x7f).contains(&b) { char::from(b) } else { '?' };
            write!(f, "{c}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests;
