//! virtio-net over the modern PCI interface (`arch::virtio::ModernDevice`),
//! as a smoltcp `Device`. Queue 0 receives, queue 1 transmits; every
//! buffer starts with the 12-byte `virtio_net_hdr` VERSION_1 gives it
//! (with `num_buffers`; no offloads negotiated, so it is all zeros on
//! transmit and ignored on receive).
//!
//! Its interrupt (MSI-X entry 0, both queues') wakes the `net` thread,
//! which has it off while it works (`watch`): one interrupt for a burst
//! of frames, however long. A card without MSI-X, or on a machine that
//! lends it no vector, is polled (`interrupts`).

use super::card::{RX_BYTES, RX_FRAMES, TX_BYTES, TX_FRAMES, TX_FULL};
use crate::arch::msix::Msix;
use crate::arch::pci::{self, Function};
use crate::arch::virtio::{InitError, ModernDevice};
use core::sync::atomic::{AtomicU64, Ordering};
use smoltcp::phy::{self, DeviceCapabilities, Medium};
use smoltcp::time::Instant;

const VENDOR_VIRTIO: u16 = 0x1af4;
/// Transitional virtio-net (its subsystem id says network), and the
/// modern-only id (0x1040 + device type 1): both have the modern
/// interface.
const DEVICE_NET_TRANSITIONAL: u16 = 0x1000;
const SUBSYSTEM_NET: u16 = 1;
const DEVICE_NET_MODERN: u16 = 0x1041;

const F_MAC: u64 = 1 << 5;
/// VIRTIO_NET_F_STATUS: the configuration's `status` (offset 6, u16)
/// says whether the link is up (bit 0, VIRTIO_NET_S_LINK_UP).
const F_STATUS: u64 = 1 << 16;
const CONFIG_STATUS: u16 = 6;
const S_LINK_UP: u8 = 1;

const RX: u16 = 0;
const TX: u16 = 1;
const HEADER: usize = 12;
/// Header plus the largest Ethernet frame without FCS.
const SLOT: usize = 2048;
use super::card::MTU;
/// Frames each way at once: the most a queue takes (`Virtqueue`).
const SLOTS: u16 = 64;
/// The MSI-X entry both queues signal.
const ENTRY: u16 = 0;

/// `netreset=<n>`: the device is reset under the driver after the n-th
/// frame sent (the driver's recovery test; 0: never).
pub static RESET_AT: AtomicU64 = AtomicU64::new(0);
/// Times the device was set up again.
pub static RESETS: AtomicU64 = AtomicU64::new(0);

pub struct VirtioNet {
    dev: ModernDevice,
    /// None: polled. After `dev`, whose drop resets the card: it signals
    /// no more when its entry goes.
    msix: Option<Msix>,
    /// A frame found no free transmit slot: the next one is waited for.
    blocked: bool,
    pub mac: [u8; 6],
    pub at: pci::Address,
    /// Its PCI device id (transitional 0x1000, or modern-only 0x1041).
    pub device_id: u16,
}

#[derive(Debug)]
pub enum Error {
    NotFound,
    Init(InitError),
    NoMac,
}

impl From<InitError> for Error {
    fn from(e: InitError) -> Self {
        Self::Init(e)
    }
}

impl VirtioNet {
    /// Finds the first virtio-net function and starts it.
    pub fn probe() -> Result<Self, Error> {
        let mut found: Option<Function> = None;
        pci::for_each(|f| {
            let net = f.vendor == VENDOR_VIRTIO
                && (f.device == DEVICE_NET_MODERN
                    || (f.device == DEVICE_NET_TRANSITIONAL && f.subsystem == SUBSYSTEM_NET));
            if net && found.is_none() {
                pci::claim(f.address, "virtio-net");
                found = Some(*f);
            }
        });
        let function = found.ok_or(Error::NotFound)?;
        let dev = ModernDevice::new(&function, F_MAC | F_STATUS)?;
        if dev.features() & F_MAC == 0 {
            return Err(Error::NoMac);
        }
        let mut mac = [0; 6];
        for (i, byte) in mac.iter_mut().enumerate() {
            *byte = dev.config_u8(i as u16);
        }
        let msix = Self::route(&function);
        let (at, device_id) = (function.address, function.device);
        let mut net = Self { dev, msix, blocked: false, mac, at, device_id };
        net.setup()?;
        Ok(net)
    }

    /// The card's interrupt, waking the `net` thread.
    fn route(function: &Function) -> Option<Msix> {
        let routed =
            Msix::new(function).and_then(|mut m| m.route(ENTRY, Some(super::tcp::kick)).map(|_| m));
        routed
            .inspect_err(|e| {
                crate::warn!(
                    "net: virtio-net at {}: no interrupt ({e:?}); polled every millisecond",
                    function.address
                );
            })
            .ok()
    }

    /// The interrupts it took; None: it has none, and must be polled.
    pub fn interrupts(&self) -> Option<u64> {
        self.msix.as_ref().map(|m| m.taken(ENTRY))
    }

    /// Before its owner sleeps (`on`) it is to interrupt for a frame, or
    /// for a transmit slot if one was missing; while its owner works, not.
    /// Whether there is something already, which it may not interrupt for.
    pub fn watch(&mut self, on: bool) -> bool {
        let slots = self.blocked;
        self.blocked &= on;
        let mut waiting = false;
        for (index, wanted) in [(RX, true), (TX, slots)] {
            if let Some(q) = self.dev.queue(index).filter(|_| wanted) {
                q.set_interrupts(on);
                waiting |= q.has_used();
            }
        }
        waiting
    }

    /// The queues, the device started, every receive buffer posted.
    fn setup(&mut self) -> Result<(), InitError> {
        self.dev.setup_queue(RX, SLOTS, SLOT, true)?;
        self.dev.setup_queue(TX, SLOTS, SLOT, false)?;
        // A queue that refuses its entry leaves the card without its
        // interrupt: polled.
        if self.msix.is_some()
            && let Err(e) = [RX, TX].into_iter().try_for_each(|q| self.dev.route_queue(q, ENTRY))
        {
            crate::warn!("net: virtio-net at {}: {e:?}; polled every millisecond", self.at);
            self.msix = None;
        }
        self.dev.start();
        self.watch(false);
        if let Some(tx) = self.dev.queue(TX) {
            tx.set_interrupts(false);
        }
        if let Some(rx) = self.dev.queue(RX) {
            for slot in 0..rx.slots() {
                rx.post(slot, SLOT);
            }
        }
        self.dev.notify(RX);
        Ok(())
    }

    /// Sets the device up again if it gave up or was reset under the
    /// driver (ARCHITECTURE invariant 4): in place, the queues new; frames
    /// in flight are lost (TCP sends them again).
    fn recover(&mut self) {
        if !self.dev.needs_reset() {
            return;
        }
        crate::warn!("net: the device was reset or gave up; setting it up again");
        let again = self.dev.reinit();
        if again.is_err() || self.dev.features() & F_MAC == 0 || self.setup().is_err() {
            crate::warn!("net: the device could not be set up again");
            return;
        }
        RESETS.fetch_add(1, Ordering::Relaxed);
    }

    pub fn failed(&self) -> bool {
        self.dev.failed()
    }

    /// Whether the link is up: the device's status, or always for a
    /// device that does not report one (no VIRTIO_NET_F_STATUS).
    pub fn link_up(&self) -> bool {
        self.dev.features() & F_STATUS == 0 || self.dev.config_u8(CONFIG_STATUS) & S_LINK_UP != 0
    }

    /// Takes back the transmit slots the device has sent.
    fn reclaim_tx(&mut self) {
        if let Some(tx) = self.dev.queue(TX) {
            while tx.pop_used().is_some() {}
        }
    }
}

pub struct RxToken {
    frame: [u8; MTU],
    len: usize,
}

impl phy::RxToken for RxToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.frame[..self.len])
    }
}

pub struct TxToken<'a>(&'a mut VirtioNet);

impl phy::TxToken for TxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut frame = [0u8; HEADER + MTU];
        let len = len.min(MTU);
        let result = f(&mut frame[HEADER..HEADER + len]);
        let net = self.0;
        // Fault injection: the frame is lost (TCP retransmits).
        if crate::failpoint::hit(crate::failpoint::Point::NetTx) {
            TX_FULL.fetch_add(1, Ordering::Relaxed);
            return result;
        }
        let sent = net.dev.queue(TX).is_some_and(|tx| {
            tx.free_slot().is_some_and(|slot| {
                tx.write_slot(slot, 0, &frame[..HEADER + len]) && tx.post(slot, HEADER + len)
            })
        });
        if sent {
            net.dev.notify(TX);
            let n = TX_FRAMES.fetch_add(1, Ordering::Relaxed) + 1;
            TX_BYTES.fetch_add(len as u64, Ordering::Relaxed);
            if RESET_AT.load(Ordering::Relaxed) == n {
                net.dev.reset_now();
                // It cannot say so itself.
                super::tcp::kick();
            }
        } else {
            TX_FULL.fetch_add(1, Ordering::Relaxed);
        }
        result
    }
}

impl phy::Device for VirtioNet {
    type RxToken<'a> = RxToken;
    type TxToken<'a> = TxToken<'a>;

    fn receive(&mut self, _now: Instant) -> Option<(RxToken, TxToken<'_>)> {
        self.recover();
        self.reclaim_tx();
        let rx = self.dev.queue(RX)?;
        let (slot, written) = rx.pop_used()?;
        let mut token = RxToken { frame: [0; MTU], len: written.saturating_sub(HEADER).min(MTU) };
        rx.read_slot(slot, HEADER, &mut token.frame[..token.len]);
        rx.post(slot, SLOT);
        self.dev.notify(RX);
        RX_FRAMES.fetch_add(1, Ordering::Relaxed);
        RX_BYTES.fetch_add(token.len as u64, Ordering::Relaxed);
        Some((token, TxToken(self)))
    }

    fn transmit(&mut self, _now: Instant) -> Option<TxToken<'_>> {
        self.recover();
        self.reclaim_tx();
        self.blocked = self.dev.queue(TX)?.free_slot().is_none();
        (!self.blocked).then_some(TxToken(self))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = MTU;
        caps
    }
}
