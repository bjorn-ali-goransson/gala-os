//! The virtio sound driver's transport in the kernel: the device's modern
//! virtio-pci interface (`arch::virtio::ModernDevice`, as virtio-gpu's),
//! its control queue (one request in flight, answered in the same slot),
//! its event queue (kept full of empty events), and its tx and rx queues,
//! one period per slot: the stream's id, then the frames (tx) or room for
//! them (rx), then the device's status.
//!
//! A control request is waited for by spinning (bounded by
//! REPLY_TIMEOUT_NS), as virtio-gpu's are; the I/O queues are polled by
//! the `sound` thread. A request with no answer in time marks the device
//! broken, so the driver resets it.

use super::driver::{Transport, TransportError};
use super::proto;
use crate::arch::pci::{self, Function};
use crate::arch::virtio::{InitError, ModernDevice};

const VENDOR_VIRTIO: u16 = 0x1af4;
/// Modern device ids are 0x1040 + the device type; sound is type 25.
pub const DEVICE_SOUND: u16 = 0x1059;

const CONTROL: u16 = 0;
const EVENT: u16 = 1;
const TX: u16 = 2;
const RX: u16 = 3;
/// A control request and its answer: room for 16 streams' information.
const CONTROL_SLOT: usize = 1024;
const EVENT_SLOTS: u16 = 8;
/// The I/O queues' slots: a stream's buffer has at most this many
/// periods at the device.
const IO_SLOTS: u16 = 16;
/// The most PCM bytes in one period (48 kHz stereo 32-bit float: 21 ms).
pub const MAX_PERIOD_BYTES: usize = 8192;
const IO_SLOT: usize = proto::XFER + MAX_PERIOD_BYTES + proto::STATUS;
const REPLY_TIMEOUT_NS: u64 = 2_000_000_000;

#[derive(Debug)]
pub enum Error {
    NotFound,
    Init(InitError),
}

impl From<InitError> for Error {
    fn from(e: InitError) -> Self {
        Self::Init(e)
    }
}

pub struct VirtioSoundPci {
    dev: ModernDevice,
    pub at: pci::Address,
    /// A request went unanswered: the device must be reset.
    broken: bool,
    /// The PCM bytes each tx slot carries (where its status is).
    tx_len: [usize; 64],
    rx_len: [usize; 64],
}

impl VirtioSoundPci {
    /// Finds the first virtio sound function and starts it.
    pub fn probe() -> Result<Self, Error> {
        let mut found: Option<Function> = None;
        pci::for_each(|f| {
            if f.vendor == VENDOR_VIRTIO && f.device == DEVICE_SOUND && found.is_none() {
                pci::claim(f.address, "virtio-sound");
                found = Some(*f);
            }
        });
        let function = found.ok_or(Error::NotFound)?;
        let mut snd = Self {
            dev: ModernDevice::new(&function, 0)?,
            at: function.address,
            broken: false,
            tx_len: [0; 64],
            rx_len: [0; 64],
        };
        snd.queues()?;
        Ok(snd)
    }

    fn queues(&mut self) -> Result<(), InitError> {
        self.dev.setup_chained_queue(CONTROL, 1, CONTROL_SLOT)?;
        self.dev.setup_queue(EVENT, EVENT_SLOTS, proto::EVENT, true)?;
        self.dev.setup_chained_queue(TX, IO_SLOTS, IO_SLOT)?;
        self.dev.setup_chained_queue(RX, IO_SLOTS, IO_SLOT)?;
        self.dev.start();
        // The event queue is kept full of empty events.
        if let Some(q) = self.dev.queue(EVENT) {
            for slot in 0..q.slots() {
                q.post(slot, proto::EVENT);
            }
        }
        self.dev.notify(EVENT);
        Ok(())
    }

    fn usable(&self) -> Result<(), TransportError> {
        if self.broken || self.dev.needs_reset() {
            return Err(TransportError::DeviceReset);
        }
        Ok(())
    }
}

impl Transport for VirtioSoundPci {
    fn control(&mut self, req: &[u8], resp: &mut [u8]) -> Result<usize, TransportError> {
        self.usable()?;
        let q = self.dev.queue(CONTROL).ok_or(TransportError::NoSlot)?;
        if req.len() + resp.len() > q.slot_size() {
            return Err(TransportError::TooLarge);
        }
        if !(q.write_slot(0, 0, req) && q.post_chain(0, req.len(), resp.len())) {
            return Err(TransportError::NoSlot);
        }
        self.dev.notify(CONTROL);
        let start = crate::time::raw_monotonic_ns();
        let written = loop {
            let q = self.dev.queue(CONTROL).ok_or(TransportError::NoSlot)?;
            if let Some((_, written)) = q.pop_used() {
                break written;
            }
            if self.dev.needs_reset() {
                self.broken = true;
                return Err(TransportError::DeviceReset);
            }
            if crate::time::raw_monotonic_ns().saturating_sub(start) > REPLY_TIMEOUT_NS {
                self.broken = true;
                return Err(TransportError::Timeout);
            }
            core::hint::spin_loop();
        };
        let written = written.min(resp.len());
        let q = self.dev.queue(CONTROL).ok_or(TransportError::NoSlot)?;
        if !q.read_slot(0, req.len(), &mut resp[..written]) {
            return Err(TransportError::NoSlot);
        }
        Ok(written)
    }

    fn config_u32(&self, offset: u16) -> u32 {
        self.dev.config_u32(offset)
    }

    fn needs_reset(&self) -> bool {
        self.broken || self.dev.needs_reset()
    }

    fn reinit(&mut self) -> Result<(), TransportError> {
        self.dev.reinit().map_err(|_| TransportError::DeviceReset)?;
        self.queues().map_err(|_| TransportError::NoSlot)?;
        self.broken = false;
        Ok(())
    }

    fn io_slots(&self, input: bool) -> u16 {
        // The device may have allowed fewer than `IO_SLOTS`.
        self.dev.queue_ref(if input { RX } else { TX }).map_or(0, |q| q.slots())
    }

    fn max_period_bytes(&self) -> usize {
        MAX_PERIOD_BYTES
    }

    fn post_tx(&mut self, stream: u32, data: &[u8]) -> Result<u16, TransportError> {
        self.usable()?;
        let q = self.dev.queue(TX).ok_or(TransportError::NoSlot)?;
        if data.len() > MAX_PERIOD_BYTES {
            return Err(TransportError::TooLarge);
        }
        let slot = q.free_slot().ok_or(TransportError::NoSlot)?;
        if !(q.write_slot(slot, 0, &stream.to_le_bytes())
            && q.write_slot(slot, proto::XFER, data)
            && q.post_chain(slot, proto::XFER + data.len(), proto::STATUS))
        {
            return Err(TransportError::NoSlot);
        }
        self.tx_len[usize::from(slot) % 64] = data.len();
        self.dev.notify(TX);
        Ok(slot)
    }

    fn post_rx(&mut self, stream: u32, len: usize) -> Result<u16, TransportError> {
        self.usable()?;
        let q = self.dev.queue(RX).ok_or(TransportError::NoSlot)?;
        if len > MAX_PERIOD_BYTES {
            return Err(TransportError::TooLarge);
        }
        let slot = q.free_slot().ok_or(TransportError::NoSlot)?;
        if !(q.write_slot(slot, 0, &stream.to_le_bytes())
            && q.post_chain(slot, proto::XFER, len + proto::STATUS))
        {
            return Err(TransportError::NoSlot);
        }
        self.rx_len[usize::from(slot) % 64] = len;
        self.dev.notify(RX);
        Ok(slot)
    }

    fn pop_tx(&mut self) -> Option<(u16, u32, u32)> {
        let q = self.dev.queue(TX)?;
        let (slot, _) = q.pop_used()?;
        let mut status = [0u8; proto::STATUS];
        let at = proto::XFER + self.tx_len[usize::from(slot) % 64];
        q.read_slot(slot, at, &mut status);
        Some((slot, proto::le32(&status, 0), proto::le32(&status, 4)))
    }

    fn pop_rx(&mut self, out: &mut [u8]) -> Option<(u16, usize, u32, u32)> {
        let q = self.dev.queue(RX)?;
        let (slot, written) = q.pop_used()?;
        let len = self.rx_len[usize::from(slot) % 64];
        // The device fills the frames, then the status after the room
        // it was given (a full period: the device completes a message
        // only once it is full).
        let frames = written.saturating_sub(proto::STATUS).min(len).min(out.len());
        let mut status = [0u8; proto::STATUS];
        q.read_slot(slot, proto::XFER, &mut out[..frames]);
        q.read_slot(slot, proto::XFER + len, &mut status);
        Some((slot, frames, proto::le32(&status, 0), proto::le32(&status, 4)))
    }

    fn pop_event(&mut self) -> Option<(u32, u32)> {
        let q = self.dev.queue(EVENT)?;
        let (slot, _) = q.pop_used()?;
        let mut e = [0u8; proto::EVENT];
        q.read_slot(slot, 0, &mut e);
        q.post(slot, proto::EVENT);
        self.dev.notify(EVENT);
        Some((proto::le32(&e, 0), proto::le32(&e, 4)))
    }
}
