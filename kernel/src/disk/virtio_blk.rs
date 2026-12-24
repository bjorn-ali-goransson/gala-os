//! virtio-blk over the modern PCI interface (`arch::virtio::ModernDevice`;
//! the virtio 1.x specification's block device chapter, OASIS, see
//! THIRD_PARTY.md).
//! One request queue with one slot: a request is the 16-byte header
//! (type, reserved, sector), the data, and the status byte; the device
//! reads the header (and a write's data) and writes the status (and a
//! read's data), so each request is a two-descriptor chain.

use crate::arch::pci::{self, Function};
use crate::arch::virtio::{InitError, ModernDevice};

const VENDOR_VIRTIO: u16 = 0x1af4;
/// Transitional virtio-blk (its subsystem id says block), and the
/// modern-only id (0x1040 + device type 2): both have the modern
/// interface.
const DEVICE_BLK_TRANSITIONAL: u16 = 0x1001;
const SUBSYSTEM_BLK: u16 = 2;
const DEVICE_BLK_MODERN: u16 = 0x1042;

const F_RO: u64 = 1 << 5;
const F_FLUSH: u64 = 1 << 9;
/// The features asked for (VERSION_1 is always: `ModernDevice`).
const WANTED: u64 = F_RO | F_FLUSH;

const T_IN: u32 = 0;
const T_OUT: u32 = 1;
const T_FLUSH: u32 = 4;
const S_OK: u8 = 0;

const QUEUE: u16 = 0;
const HEADER: usize = 16;
/// The most bytes one request moves.
pub const MAX_TRANSFER: usize = 64 * 1024;
const SLOT: usize = HEADER + MAX_TRANSFER + 1;

#[derive(Debug)]
pub enum Error {
    NotFound,
    Init(InitError),
    NoQueue,
}

impl From<InitError> for Error {
    fn from(e: InitError) -> Self {
        Self::Init(e)
    }
}

use super::DiskError;

/// What the request on the device is.
#[derive(Clone, Copy)]
enum InFlight {
    None,
    /// A read of `len` bytes (status after them), or a write or flush
    /// (status at `len`, after the header and data).
    Read {
        len: usize,
    },
    Status {
        at: usize,
    },
}

pub struct VirtioBlk {
    dev: ModernDevice,
    pub at: pci::Address,
    /// Its PCI device id (transitional 0x1001, or modern-only 0x1042).
    pub device_id: u16,
    pub sectors: u64,
    pub read_only: bool,
    flush: bool,
    in_flight: InFlight,
}

impl VirtioBlk {
    /// Every virtio-blk function, in PCI order (the first `N`).
    pub fn find<const N: usize>() -> [Option<Function>; N] {
        let mut found: [Option<Function>; N] = [None; N];
        let mut n = 0;
        pci::for_each(|f| {
            let blk = f.vendor == VENDOR_VIRTIO
                && (f.device == DEVICE_BLK_MODERN
                    || (f.device == DEVICE_BLK_TRANSITIONAL && f.subsystem == SUBSYSTEM_BLK));
            if blk && n < N {
                pci::claim(f.address, "virtio-blk");
                found[n] = Some(*f);
                n += 1;
            }
        });
        found
    }

    /// Starts virtio-blk function `function` (one of `find`'s).
    pub fn start(function: &Function) -> Result<Self, Error> {
        let function = *function;
        let mut dev = ModernDevice::new(&function, WANTED)?;
        let features = dev.features();
        // Configuration: capacity (u64, in 512-byte sectors) first.
        let sectors = u64::from(dev.config_u32(0)) | u64::from(dev.config_u32(4)) << 32;
        dev.setup_chained_queue(QUEUE, 1, SLOT)?;
        dev.start();
        Ok(Self {
            dev,
            at: function.address,
            device_id: function.device,
            sectors,
            read_only: features & F_RO != 0,
            flush: features & F_FLUSH != 0,
            in_flight: InFlight::None,
        })
    }

    pub fn failed(&self) -> bool {
        self.dev.failed()
    }

    /// Whether the device must be set up again (`reset`).
    pub fn needs_reset(&self) -> bool {
        self.dev.needs_reset()
    }

    /// Sets the device up again after it gave up or was reset (ARCHITECTURE
    /// invariant 4): the same function, features and queue; the request
    /// that was in flight is forgotten (the caller posts it again).
    pub fn reset(&mut self) -> Result<(), Error> {
        // In place: a second device value would reset the device again
        // when the old one is dropped.
        self.dev.reinit()?;
        self.dev.setup_chained_queue(QUEUE, 1, SLOT)?;
        self.dev.start();
        self.in_flight = InFlight::None;
        Ok(())
    }

    /// For `diskreset=`: resets the device under the driver.
    pub fn reset_now(&mut self) {
        self.dev.reset_now();
    }

    fn post(
        &mut self,
        kind: u32,
        sector: u64,
        data: &[u8],
        read_len: usize,
    ) -> Result<(), DiskError> {
        let mut header = [0u8; HEADER];
        header[..4].copy_from_slice(&kind.to_le_bytes());
        header[8..].copy_from_slice(&sector.to_le_bytes());
        let q = self.dev.queue(QUEUE).ok_or(DiskError::Device)?;
        let readable = HEADER + data.len();
        let ok = q.write_slot(0, 0, &header)
            && q.write_slot(0, HEADER, data)
            // The status byte starts as an error the device overwrites.
            && q.write_slot(0, readable + read_len, &[0xff])
            && q.post_chain(0, readable, read_len + 1);
        if !ok {
            return Err(DiskError::Device);
        }
        self.dev.notify(QUEUE);
        Ok(())
    }

    pub fn start_read(&mut self, sector: u64, len: usize) -> Result<(), DiskError> {
        self.post(T_IN, sector, &[], len)?;
        self.in_flight = InFlight::Read { len };
        Ok(())
    }

    pub fn start_write(&mut self, sector: u64, data: &[u8]) -> Result<(), DiskError> {
        if self.read_only {
            return Err(DiskError::ReadOnly);
        }
        self.post(T_OUT, sector, data, 0)?;
        self.in_flight = InFlight::Status { at: HEADER + data.len() };
        Ok(())
    }

    /// A flush, or nothing if the device has no write cache to flush.
    pub fn start_flush(&mut self) -> Result<(), DiskError> {
        if !self.flush {
            self.in_flight = InFlight::None;
            return Ok(());
        }
        self.post(T_FLUSH, 0, &[], 0)?;
        self.in_flight = InFlight::Status { at: HEADER };
        Ok(())
    }

    /// Whether the request on the device has finished (or there is none).
    pub fn done(&mut self) -> bool {
        if matches!(self.in_flight, InFlight::None) {
            return true;
        }
        let Some(q) = self.dev.queue(QUEUE) else { return true };
        q.pop_used().is_some()
    }

    fn status(&mut self, at: usize) -> Result<(), DiskError> {
        let q = self.dev.queue(QUEUE).ok_or(DiskError::Device)?;
        let mut status = [0xffu8];
        if !q.read_slot(0, at, &mut status) || status[0] != S_OK {
            return Err(DiskError::Device);
        }
        Ok(())
    }

    /// The result of a finished write or flush.
    pub fn finish(&mut self) -> Result<(), DiskError> {
        let flight = core::mem::replace(&mut self.in_flight, InFlight::None);
        match flight {
            InFlight::None => Ok(()),
            InFlight::Status { at } => self.status(at),
            InFlight::Read { .. } => Err(DiskError::Device),
        }
    }

    /// Copies a finished read's data into `out`.
    pub fn finish_read(&mut self, out: &mut [u8]) -> Result<(), DiskError> {
        let flight = core::mem::replace(&mut self.in_flight, InFlight::None);
        let InFlight::Read { len } = flight else { return Err(DiskError::Device) };
        self.status(HEADER + len)?;
        let q = self.dev.queue(QUEUE).ok_or(DiskError::Device)?;
        if out.len() != len || !q.read_slot(0, HEADER, out) {
            return Err(DiskError::Device);
        }
        Ok(())
    }
}
