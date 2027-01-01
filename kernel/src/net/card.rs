//! What the stack sends on besides loopback: a virtio-net card, a USB
//! CDC-ECM/NCM adapter (`usb::cdc`, driven by `usb::xhci`) or a program's
//! TUN interface (`tun`), as one smoltcp `Device` (the stack has one per
//! card, `tcp::Nic`); and the frame counters the real ones keep together.
//! The `net` thread polls every millisecond while one of those is there
//! (`tcp::Stack::poll_delay_ms`): a virtio-net card raises no interrupt;
//! a USB adapter's frames wake it at once.

use super::tun::Tun;
use super::virtio_net::{self, VirtioNet};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};
use smoltcp::phy::{self, DeviceCapabilities, Medium};
use smoltcp::time::Instant;

pub static RX_FRAMES: AtomicU64 = AtomicU64::new(0);
pub static TX_FRAMES: AtomicU64 = AtomicU64::new(0);
/// Frames dropped because the card had no free transmit slot.
pub static TX_FULL: AtomicU64 = AtomicU64::new(0);
/// Ethernet bytes received and sent (the task manager's network graph).
pub static RX_BYTES: AtomicU64 = AtomicU64::new(0);
pub static TX_BYTES: AtomicU64 = AtomicU64::new(0);

/// The largest Ethernet frame without FCS.
pub const MTU: usize = 1514;

// Each card's interface is boxed with it (`tcp::Nic`), so the size the
// virtio variant gives every Card is one allocation's, never a stack's
// array of them.
#[allow(clippy::large_enum_variant)]
pub enum Card {
    Virtio(VirtioNet),
    /// The USB adapter `usb` holds (the controller's lock is taken per
    /// frame, inside the stack's: STACK before USB, never the reverse).
    Usb(UsbNet),
    /// A program's (no Ethernet: whole IP packets).
    Tun(Tun),
    /// What the platform has in a card's place (gala-um: a network
    /// interface of its host's), and its MAC address.
    Wire(alloc::boxed::Box<dyn Wire>, [u8; 6]),
}

/// An Ethernet that the platform carries: frames without FCS.
pub trait Wire: Send {
    /// The next frame that came, into `frame`; None: none now.
    fn receive(&mut self, frame: &mut [u8; MTU]) -> Option<usize>;
    /// Sends a frame; whether it went.
    fn send(&mut self, frame: &[u8]) -> bool;
}

impl Card {
    /// Its MAC address (a TUN interface has none: zeros).
    pub fn mac(&self) -> [u8; 6] {
        match self {
            Card::Virtio(v) => v.mac,
            Card::Usb(u) => u.mac,
            Card::Tun(_) => [0; 6],
            Card::Wire(_, mac) => *mac,
        }
    }

    /// Whether a virtio-net card's link is up (its status). A USB
    /// adapter's link comes with its presence (`usb::net_states`, read by
    /// the stack's poll), and a TUN interface's when its program sets it up
    /// or down (`tun::set_up`): None here.
    pub fn link_up(&self) -> Option<bool> {
        match self {
            Card::Virtio(v) => Some(v.link_up()),
            Card::Usb(_) | Card::Tun(_) => None,
            Card::Wire(..) => Some(true),
        }
    }

    /// The link speed gala reports for it and takes its route metric
    /// from (`route`: nominal, not read from the device).
    pub fn speed(&self) -> u64 {
        match self {
            Card::Virtio(_) | Card::Wire(..) => super::route::VIRTIO_SPEED,
            Card::Usb(_) => super::route::USB_SPEED,
            Card::Tun(_) => super::route::TUN_SPEED,
        }
    }

    /// What it is, for the logs.
    pub fn kind(&self) -> &'static str {
        match self {
            Card::Virtio(_) => "virtio-net",
            Card::Usb(_) => "usb adapter",
            Card::Tun(_) => "tun",
            Card::Wire(..) => "host's interface",
        }
    }

    /// The next frame (a TUN interface: packet) that came, without room
    /// for an answer (`phy::Device::receive` is both).
    pub(super) fn take(&mut self, now: Instant) -> Option<RxToken> {
        match self {
            Card::Tun(t) => t.take().map(RxToken::Tun),
            _ => phy::Device::receive(self, now).map(|(rx, _)| rx),
        }
    }

    /// Sends the `len` bytes `fill` writes, or drops them with no room on
    /// the card.
    pub(super) fn send(&mut self, now: Instant, len: usize, fill: impl FnOnce(&mut [u8])) {
        match phy::Device::transmit(self, now) {
            Some(tx) => phy::TxToken::consume(tx, len, fill),
            None => {
                TX_FULL.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// A USB Ethernet adapter, as the stack sees it: the frames go to the
/// adapter `usb` knows by `id` (an adapter plugged in again is another
/// id; the stack follows which are plugged in, `tcp::Stack::tend_cards`).
pub struct UsbNet {
    pub mac: [u8; 6],
    pub id: u32,
}

pub enum RxToken {
    Virtio(virtio_net::RxToken),
    /// A USB adapter's frame, or a `Wire`'s.
    Usb(UsbRx),
    Tun(Vec<u8>),
}

impl RxToken {
    pub(super) fn bytes_mut(&mut self) -> &mut [u8] {
        match self {
            RxToken::Virtio(t) => t.bytes_mut(),
            RxToken::Usb(t) => &mut t.frame[..t.len],
            RxToken::Tun(packet) => packet,
        }
    }
}

/// A frame already taken off a card (`Card::take`), as the device the
/// stack receives it from; what it answers goes out by the card.
pub(super) struct Taken<'a> {
    pub(super) rx: Option<RxToken>,
    pub(super) card: &'a mut Card,
}

impl phy::Device for Taken<'_> {
    type RxToken<'a>
        = RxToken
    where
        Self: 'a;
    type TxToken<'a>
        = TxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, now: Instant) -> Option<(RxToken, TxToken<'_>)> {
        // Without room for an answer the frame is lost, as on a full card.
        let rx = self.rx.take()?;
        Some((rx, self.card.transmit(now)?))
    }

    fn transmit(&mut self, now: Instant) -> Option<TxToken<'_>> {
        self.card.transmit(now)
    }

    fn capabilities(&self) -> DeviceCapabilities {
        self.card.capabilities()
    }
}

pub enum TxToken<'a> {
    Virtio(virtio_net::TxToken<'a>),
    /// The adapter's id.
    Usb(u32),
    /// The interface, and room for the packet.
    Tun(&'a mut Tun, Vec<u8>),
    Wire(&'a mut dyn Wire),
}

pub struct UsbRx {
    frame: [u8; MTU],
    len: usize,
}

impl phy::RxToken for RxToken {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        match self {
            RxToken::Virtio(t) => t.consume(f),
            RxToken::Usb(t) => f(&t.frame[..t.len]),
            RxToken::Tun(packet) => f(&packet),
        }
    }
}

impl phy::TxToken for TxToken<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        match self {
            TxToken::Virtio(t) => t.consume(len, f),
            TxToken::Tun(tun, room) => tun.send(room, len, f),
            TxToken::Wire(wire) => {
                let mut frame = [0u8; MTU];
                let len = len.min(MTU);
                let result = f(&mut frame[..len]);
                // Fault injection: the frame is lost (TCP retransmits).
                if !crate::failpoint::hit(crate::failpoint::Point::NetTx)
                    && wire.send(&frame[..len])
                {
                    TX_FRAMES.fetch_add(1, Ordering::Relaxed);
                    TX_BYTES.fetch_add(len as u64, Ordering::Relaxed);
                } else {
                    TX_FULL.fetch_add(1, Ordering::Relaxed);
                }
                result
            }
            TxToken::Usb(id) => {
                let mut frame = [0u8; MTU];
                let len = len.min(MTU);
                let result = f(&mut frame[..len]);
                // Fault injection: the frame is lost (TCP retransmits).
                if !crate::failpoint::hit(crate::failpoint::Point::NetTx)
                    && crate::usb::net_send(id, &frame[..len])
                {
                    TX_FRAMES.fetch_add(1, Ordering::Relaxed);
                    TX_BYTES.fetch_add(len as u64, Ordering::Relaxed);
                } else {
                    TX_FULL.fetch_add(1, Ordering::Relaxed);
                }
                result
            }
        }
    }
}

impl phy::Device for Card {
    type RxToken<'a> = RxToken;
    type TxToken<'a> = TxToken<'a>;

    fn receive(&mut self, now: Instant) -> Option<(RxToken, TxToken<'_>)> {
        match self {
            Card::Virtio(v) => {
                v.receive(now).map(|(rx, tx)| (RxToken::Virtio(rx), TxToken::Virtio(tx)))
            }
            Card::Usb(u) => {
                let mut t = UsbRx { frame: [0; MTU], len: 0 };
                t.len = crate::usb::net_receive(u.id, &mut t.frame)?;
                RX_FRAMES.fetch_add(1, Ordering::Relaxed);
                RX_BYTES.fetch_add(t.len as u64, Ordering::Relaxed);
                Some((RxToken::Usb(t), TxToken::Usb(u.id)))
            }
            Card::Tun(t) => {
                let (packet, room) = t.receive()?;
                Some((RxToken::Tun(packet), TxToken::Tun(t, room)))
            }
            Card::Wire(wire, _) => {
                let mut t = UsbRx { frame: [0; MTU], len: 0 };
                t.len = wire.receive(&mut t.frame)?.min(MTU);
                RX_FRAMES.fetch_add(1, Ordering::Relaxed);
                RX_BYTES.fetch_add(t.len as u64, Ordering::Relaxed);
                Some((RxToken::Usb(t), TxToken::Wire(&mut **wire)))
            }
        }
    }

    fn transmit(&mut self, now: Instant) -> Option<TxToken<'_>> {
        match self {
            Card::Virtio(v) => v.transmit(now).map(TxToken::Virtio),
            // Whether a slot is free is known once the frame is handed
            // over (`usb::net_send`); a full adapter drops it there.
            Card::Usb(u) => Some(TxToken::Usb(u.id)),
            Card::Tun(t) => {
                let room = t.room()?;
                Some(TxToken::Tun(t, room))
            }
            Card::Wire(wire, _) => Some(TxToken::Wire(&mut **wire)),
        }
    }

    fn capabilities(&self) -> DeviceCapabilities {
        if let Card::Tun(t) = self {
            return t.capabilities();
        }
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ethernet;
        caps.max_transmission_unit = MTU;
        caps
    }
}
