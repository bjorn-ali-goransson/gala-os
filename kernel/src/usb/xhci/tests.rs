//! The driver against a model of an xHCI controller: its registers, a
//! command ring and an event ring it walks and writes in guest memory, and
//! full-speed devices that answer endpoint 0's requests: HID devices (a
//! boot keyboard, a wheel mouse) that send the reports a test gives them,
//! and a CDC Ethernet adapter (ECM or NCM, in its second configuration)
//! whose bulk endpoints carry the frames a test gives and takes and whose
//! notification endpoint the notifications a test gives; and the serial
//! adapters, a CDC-ACM function (with its SERIAL_STATE endpoint) and an
//! FTDI FT232 (bulk endpoints only, a status header on every packet in);
//! and a USB stick (`storage::tests::Stick` behind its bulk endpoints,
//! stalls and halts included).

use super::*;
use crate::disk::hw::fake::{Clock, FakeMem, Phys, Shared};
use std::cell::RefCell;
use std::rc::Rc;
use std::vec::Vec;

const OP: usize = 0x40;
const RT: usize = 0x1000;
const DB: usize = 0x2000;
const REGS_LEN: usize = 0x3000;
/// The extended capabilities, when modelled: a protocol capability
/// whose next pointer leads to the USB Legacy Support one.
const XECP: usize = 0x2800;
const LEGACY: usize = XECP + 0x10;

const WHEEL_MOUSE: &[u8] = &[
    0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x09, 0x01, 0xa1, 0x00, 0x05, 0x09, 0x19, 0x01, 0x29, 0x03,
    0x15, 0x00, 0x25, 0x01, 0x95, 0x03, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x05, 0x81, 0x01,
    0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x09, 0x38, 0x15, 0x81, 0x25, 0x7f, 0x75, 0x08, 0x95, 0x03,
    0x81, 0x06, 0xc0, 0xc0,
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum What {
    Keyboard,
    Mouse,
    Net(cdc::Model),
    Acm,
    Ftdi,
    /// A touch screen: Microsoft's parallel/hybrid sample descriptor
    /// with its configuration collection (`touch_descriptor`).
    Touch,
    /// A USB stick (Bulk-Only mass storage).
    Storage,
    /// A hub (gala drives none).
    Hub,
}

/// The model touch screen's report descriptor.
fn touch_descriptor() -> Vec<u8> {
    let mut d = crate::usb::touch::tests::PARALLEL_HYBRID.to_vec();
    d.extend_from_slice(crate::usb::touch::tests::CONFIGURATION);
    d
}

/// The Contact Count Maximum the model touch screen answers.
const TOUCH_MAX: u8 = 6;

impl What {
    /// A device whose bulk endpoints are 0x81 IN and 0x02 OUT.
    fn bulk(self) -> bool {
        matches!(self, What::Net(_) | What::Acm | What::Ftdi | What::Storage)
    }
}

/// The adapter's MAC address and its string (iMACAddress 3).
const MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
const MAC_STRING: &str = "525400123456";
/// The adapter's bulk endpoints (0x81 IN, 0x02 OUT): their DCIs.
const NET_IN_DCI: u8 = 3;
const NET_OUT_DCI: u8 = 4;
/// Its notification endpoint (0x83, 16 bytes, every 32 ms).
const NET_NOTIFY_DCI: u8 = 7;
const NET_MPS: usize = 64;

/// The model stick's size in blocks.
const STICK_BLOCKS: usize = 4096;

/// The index of bulk DCI `dci` in a device's halted and reset flags.
fn bulk_index(dci: u32) -> usize {
    match dci {
        d if d == u32::from(NET_IN_DCI) => 0,
        d if d == u32::from(NET_OUT_DCI) => 1,
        d => panic!("bulk endpoint DCI {d}"),
    }
}

/// Where a model device is: its root port and route string.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Loc {
    port: u8,
    route: u32,
}

impl From<u8> for Loc {
    fn from(port: u8) -> Self {
        Self { port, route: 0 }
    }
}

/// Root port `port`, then the hub ports of `hubs` in order: `at(1, &[2,
/// 3])` is 1.2.3.
fn at(port: u8, hubs: &[u8]) -> Loc {
    let route = hubs.iter().enumerate().fold(0, |r, (t, &p)| r | u32::from(p) << (4 * t));
    Loc { port, route }
}

/// A hub's state in the model: each port's power, whether a device is
/// on it (and its speed ID), enabled, the change bits not cleared, and
/// the ports whose change its status change endpoint has not said yet.
#[derive(Clone, Debug, Default)]
struct FakeHub {
    ports: u8,
    usb3: bool,
    powered: [bool; 15],
    attached: [Option<u32>; 15],
    enabled: [bool; 15],
    change: [u16; 15],
    /// Ports reset and their device not yet addressed (address 0).
    unaddressed: [bool; 15],
    pending: u16,
    /// SET_HUB_DEPTH's value, the resets asked per port.
    depth: Option<u16>,
    resets: [u32; 15],
    /// The slot context its second Configure Endpoint gave: Hub, number
    /// of ports, TTT.
    slot_ctx: Option<(bool, u8, u8)>,
}

impl FakeHub {
    fn status(&self, p: usize) -> u16 {
        let mut s = 0;
        if self.powered[p] {
            s |= if self.usb3 { 1 << 9 } else { 1 << 8 };
            if let Some(speed) = self.attached[p] {
                s |= 1;
                if self.enabled[p] {
                    s |= 2;
                    if !self.usb3 {
                        s |= match speed {
                            SPEED_LOW => 1 << 9,
                            SPEED_HIGH => 1 << 10,
                            _ => 0,
                        };
                    }
                }
            }
        }
        s
    }

    /// The change bit a ClearPortFeature selector clears.
    fn change_bit(&self, feature: u16) -> u16 {
        match feature {
            16..=20 => 1 << (feature - 16),
            29 => 1 << 5,
            25 => 1 << 6,
            26 => 1 << 7,
            f => panic!("ClearPortFeature {f}"),
        }
    }

    fn changed(&mut self, p: usize, bit: u16) {
        self.change[p] |= bit;
        self.pending |= 1 << (p + 1);
    }
}

/// A ring the model reads: where it is and the cycle it expects.
#[derive(Default, Clone, Copy)]
struct Cursor {
    deq: u64,
    ccs: u32,
}

impl Cursor {
    fn from(ptr: u64) -> Self {
        Self { deq: ptr & !0xf, ccs: (ptr & 1) as u32 }
    }

    /// The next TRB the driver handed over (Link TRBs followed); its
    /// address and contents.
    fn next(&mut self, phys: &Shared) -> Option<(u64, [u32; 4])> {
        loop {
            let at = self.deq;
            let mut p = phys.borrow_mut();
            let trb = [p.read32(at), p.read32(at + 4), p.read32(at + 8), p.read32(at + 12)];
            if trb[3] & 1 != self.ccs {
                return None;
            }
            if trb_type(&trb) == TRB_LINK {
                self.deq = param(&trb) & !0xf;
                if trb[3] & TRB_TC != 0 {
                    self.ccs ^= 1;
                }
                continue;
            }
            self.deq += 16;
            return Some((at, trb));
        }
    }
}

struct FakeDevice {
    what: What,
    port: u8,
    /// Its route string behind hubs (0 on the root port).
    route: u32,
    /// Its speed ID (a root port enables it at this speed, a hub says it).
    speed: u32,
    /// A hub's ports.
    hub: Option<FakeHub>,
    /// The slot context Address Device gave it: route string, speed,
    /// root port, TT hub slot and port.
    slot_ctx: Option<(u32, u32, u8, u8, u8)>,
    connected: bool,
    slot: u8,
    ep0: Cursor,
    mps0: u32,
    /// Endpoint 0 stalls every request (a broken device).
    stalls: bool,
    halted: bool,
    setup: [u32; 2],
    intr: Cursor,
    dci: u8,
    interval: u32,
    /// Requests that changed state: (request type, request, value).
    requests: Vec<(u8, u8, u16)>,
    /// The data of requests out (SET_NTB_INPUT_SIZE's).
    data_out: Vec<Vec<u8>>,
    /// Endpoint 0 stalls SET_ETHERNET_PACKET_FILTER.
    filter_stalls: bool,
    /// Reset Endpoint ran on endpoint 0 since it halted.
    ep0_reset: bool,
    /// The bulk endpoints of an adapter.
    bulk_in: Cursor,
    bulk_out: Cursor,
    /// Bulk OUT transfers are left queued (a busy device) until
    /// `Bus::take_out`.
    out_paused: bool,
    /// The bytes of the transfer out being read, the transfers out
    /// whole (a TRB with IOC ends one), and each TRB's length.
    out_partial: Vec<u8>,
    sent: Vec<Vec<u8>>,
    out_trbs: Vec<usize>,
    /// A stick's disk and protocol, and its bulk endpoints halted (IN,
    /// OUT) and reset by the controller since.
    stick: Option<storage::tests::Stick>,
    bulk_halted: [bool; 2],
    bulk_reset: [bool; 2],
}

#[derive(Default)]
struct Model {
    usbcmd: u32,
    config: u32,
    crcr: u64,
    dcbaap: u64,
    erstsz: u32,
    erstba: u64,
    erdp: u64,
    portsc: [u32; 4],
    cmd: Cursor,
    ev_seg: u64,
    ev_size: usize,
    ev_enq: usize,
    ev_pcs: u32,
    /// The slots enabled (bit per slot).
    enabled: u32,
    devices: Vec<FakeDevice>,
    /// Command types run, in order.
    commands: Vec<u32>,
    legacy: Option<Legacy>,
    /// Interrupt transfers completed (port, data) when the next Enable
    /// Slot runs: reports that come while a device is set up.
    inject: Vec<(u8, Vec<u8>)>,
    /// Interrupter 0's IMAN and IMOD, and the USBSTS bits written.
    iman: u32,
    imod: u32,
    sts_cleared: u32,
}

/// The USB Legacy Support capability and the firmware behind it.
#[derive(Clone, Copy)]
struct Legacy {
    cap: u32,
    ctl: u32,
    /// The firmware never lets go of the controller.
    stubborn: bool,
    /// The capability and control words when the controller was reset.
    at_reset: Option<(u32, u32)>,
}

impl Legacy {
    const BIOS: u32 = 1 << 16;
    const OS: u32 = 1 << 24;
    /// The SMI enables the firmware set: USB, host system error, OS
    /// ownership change, PCI command, BAR; and a status bit (29) that
    /// the driver must not touch.
    const SMIS: u32 = 1 | 1 << 4 | 1 << 13 | 1 << 14 | 1 << 15;

    fn new(stubborn: bool) -> Self {
        Self { cap: 1 | Self::BIOS, ctl: Self::SMIS | 1 << 29, stubborn, at_reset: None }
    }
}

struct Fake {
    m: Rc<RefCell<Model>>,
    phys: Shared,
    clock: Clock,
}

fn set_lo(r: &mut u64, v: u32) {
    *r = *r & !0xffff_ffff | u64::from(v);
}

fn set_hi(r: &mut u64, v: u32) {
    *r = *r & 0xffff_ffff | u64::from(v) << 32;
}

impl Model {
    fn event(&mut self, phys: &Shared, trb: [u32; 4]) {
        assert!(self.ev_size > 0, "an event before the event ring was set up");
        let at = self.ev_seg + (self.ev_enq * 16) as u64;
        let mut p = phys.borrow_mut();
        p.write32(at, trb[0]);
        p.write32(at + 4, trb[1]);
        p.write32(at + 8, trb[2]);
        p.write32(at + 12, trb[3] & !1 | self.ev_pcs);
        self.ev_enq += 1;
        if self.ev_enq == self.ev_size {
            self.ev_enq = 0;
            self.ev_pcs ^= 1;
        }
    }

    fn run(&mut self, phys: &Shared) {
        self.cmd = Cursor::from(self.crcr);
        let mut p = phys.borrow_mut();
        self.ev_seg = p.read64(self.erstba);
        self.ev_size = p.read32(self.erstba + 8) as usize;
        assert_eq!(self.erstsz, 1);
        assert_eq!(self.erdp & !0xf, self.ev_seg);
        self.ev_enq = 0;
        self.ev_pcs = 1;
    }

    /// The hub above `at` (its index in `devices`) and `at`'s port on it
    /// (from 0).
    fn hub_of(&self, at: Loc) -> (usize, usize) {
        let t = hub::tier(at.route) - 1;
        let up = Loc { port: at.port, route: at.route & !(0xf << (4 * t)) };
        let hub = self.devices.iter().position(|d| d.is(up) && d.hub.is_some()).expect("no hub");
        (hub, (at.route >> (4 * t) & 0xf) as usize - 1)
    }

    fn device(&mut self, slot: u8) -> &mut FakeDevice {
        self.devices.iter_mut().find(|d| d.slot == slot).expect("no device on the slot")
    }

    /// A Port Status Change event for `port`, if the controller runs.
    fn port_event(&mut self, phys: &Shared, port: u8) {
        if self.usbcmd & CMD_RS != 0 {
            self.event(phys, [u32::from(port) << 24, 0, 1 << 24, TRB_PORT_STATUS_CHANGE << 10]);
        }
    }

    /// The device on `port` completes its oldest interrupt transfer with
    /// `data` (or fails it with `cc`).
    fn complete(&mut self, phys: &Shared, at: Loc, data: &[u8], cc: u32) {
        let d = self.devices.iter_mut().find(|d| d.is(at)).unwrap();
        let (at, trb) = d.intr.next(phys).expect("no interrupt transfer queued");
        assert_eq!(trb_type(&trb), TRB_NORMAL);
        let len = (trb[2] & 0x1ffff) as usize;
        let n = data.len().min(len);
        phys.borrow_mut().write(param(&trb), &data[..n]);
        let cc = if cc == 1 && n < len { 13 } else { cc };
        let (slot, dci) = (d.slot, d.dci);
        self.event(
            phys,
            [
                at as u32,
                (at >> 32) as u32,
                cc << 24 | (len - n) as u32,
                TRB_TRANSFER_EVENT << 10 | u32::from(dci) << 16 | u32::from(slot) << 24,
            ],
        );
    }

    fn commands(&mut self, phys: &Shared) {
        while let Some((at, trb)) = self.cmd.next(phys) {
            let t = trb_type(&trb);
            self.commands.push(t);
            let input = param(&trb);
            let mut slot = (trb[3] >> 24) as u8;
            let read = |o: u64| phys.borrow_mut().read32(input + o);
            let cc = match t {
                TRB_ENABLE_SLOT => {
                    for (port, data) in core::mem::take(&mut self.inject) {
                        self.complete(phys, port.into(), &data, 1);
                    }
                    // The lowest slot free.
                    match (1..=self.config as u8).find(|s| self.enabled & 1 << s == 0) {
                        Some(s) => {
                            self.enabled |= 1 << s;
                            slot = s;
                            1
                        }
                        None => 9, // no slots available
                    }
                }
                TRB_DISABLE_SLOT => {
                    assert_ne!(self.enabled & 1 << slot, 0, "slot {slot} disabled twice");
                    self.enabled &= !(1 << slot);
                    if let Some(d) = self.devices.iter_mut().find(|d| d.slot == slot) {
                        d.slot = 0;
                    }
                    1
                }
                TRB_ADDRESS_DEVICE => {
                    assert_eq!(read(4), 0b11, "address: add flags");
                    assert_ne!(self.enabled & 1 << slot, 0, "address of slot {slot}, not enabled");
                    let port = (read(32 + 4) >> 16 & 0xff) as u8;
                    let route = read(32) & 0xf_ffff;
                    let speed = read(32) >> 20 & 0xf;
                    let (tt_slot, tt_port) =
                        ((read(32 + 8) & 0xff) as u8, (read(32 + 8) >> 8) as u8);
                    let deq = u64::from(read(64 + 8)) | u64::from(read(64 + 12)) << 32;
                    let mps0 = read(64 + 4) >> 16;
                    let out = phys.borrow_mut().read64(self.dcbaap + u64::from(slot) * 8);
                    assert_ne!(out, 0, "no output context for slot {slot}");
                    let here = Loc { port, route };
                    if route != 0 {
                        // Through its hub's port, which must be enabled.
                        let t = hub::tier(route) - 1;
                        let up = Loc { port, route: route & !(0xf << (4 * t)) };
                        let p = (route >> (4 * t) & 0xf) as usize - 1;
                        let h = self
                            .devices
                            .iter_mut()
                            .find(|d| d.is(up))
                            .and_then(|d| d.hub.as_mut())
                            .expect("no hub above the device addressed");
                        assert!(h.enabled[p], "a device addressed behind a hub port not enabled");
                        h.unaddressed[p] = false;
                    }
                    let d = self
                        .devices
                        .iter_mut()
                        .find(|d| d.is(here))
                        .expect("no device on the port");
                    assert_eq!(speed, d.speed, "the slot context's speed");
                    d.slot_ctx = Some((route, speed, port, tt_slot, tt_port));
                    d.slot = slot;
                    d.ep0 = Cursor::from(deq);
                    d.mps0 = mps0;
                    1
                }
                TRB_EVALUATE_CONTEXT => {
                    let mps0 = read(64 + 4) >> 16;
                    self.device(slot).mps0 = mps0;
                    1
                }
                TRB_CONFIGURE_ENDPOINT if read(4) == 1 => {
                    // A hub's slot context alone: Hub, its ports, TTT.
                    let d = self.device(slot);
                    let h = d.hub.as_mut().expect("a slot-only Configure Endpoint of no hub");
                    assert_eq!(read(32) >> 27, u32::from(d.dci), "context entries kept");
                    h.slot_ctx = Some((
                        read(32) >> 26 & 1 != 0,
                        (read(32 + 4) >> 24) as u8,
                        (read(32 + 8) >> 16 & 3) as u8,
                    ));
                    1
                }
                TRB_CONFIGURE_ENDPOINT if read(4).count_ones() == 4 => {
                    // An adapter's two bulk endpoints and its
                    // notification endpoint.
                    let add = read(4);
                    let (i, o) = (u32::from(NET_IN_DCI), u32::from(NET_OUT_DCI));
                    let n = u32::from(NET_NOTIFY_DCI);
                    assert_eq!(add, 1 | 1 << i | 1 << o | 1 << n, "configure: add flags");
                    assert_eq!(read(32) >> 27, n, "context entries");
                    let e = u64::from((1 + n) * 32);
                    assert_eq!(read(e + 4) >> 3 & 7, 7, "an interrupt IN endpoint");
                    assert_eq!(read(e + 4) >> 16, 16, "the notification endpoint's packet");
                    let interval = read(e) >> 16 & 0xff;
                    let notify =
                        Cursor::from(u64::from(read(e + 8)) | u64::from(read(e + 12)) << 32);
                    let mut cursors = [Cursor::default(); 2];
                    for (n, (dci, ty)) in [(i, 6), (o, 2)].into_iter().enumerate() {
                        let e = u64::from((1 + dci) * 32);
                        assert_eq!(read(e + 4) >> 3 & 7, ty, "endpoint type of DCI {dci}");
                        assert_eq!(read(e + 4) >> 16, NET_MPS as u32, "max packet");
                        let deq = u64::from(read(e + 8)) | u64::from(read(e + 12)) << 32;
                        cursors[n] = Cursor::from(deq);
                    }
                    let d = self.device(slot);
                    assert!(matches!(d.what, What::Net(_) | What::Acm));
                    (d.bulk_in, d.bulk_out) = (cursors[0], cursors[1]);
                    (d.dci, d.interval, d.intr) = (n as u8, interval, notify);
                    1
                }
                TRB_CONFIGURE_ENDPOINT if read(4).count_ones() == 3 => {
                    // An FTDI chip's two bulk endpoints, no other.
                    let (i, o) = (u32::from(NET_IN_DCI), u32::from(NET_OUT_DCI));
                    assert_eq!(read(4), 1 | 1 << i | 1 << o, "configure: add flags");
                    assert_eq!(read(32) >> 27, o, "context entries");
                    let mut cursors = [Cursor::default(); 2];
                    for (n, (dci, ty)) in [(i, 6), (o, 2)].into_iter().enumerate() {
                        let e = u64::from((1 + dci) * 32);
                        assert_eq!(read(e + 4) >> 3 & 7, ty, "endpoint type of DCI {dci}");
                        assert_eq!(read(e + 4) >> 16, NET_MPS as u32, "max packet");
                        let deq = u64::from(read(e + 8)) | u64::from(read(e + 12)) << 32;
                        cursors[n] = Cursor::from(deq);
                    }
                    let d = self.device(slot);
                    assert!(matches!(d.what, What::Ftdi | What::Storage));
                    (d.bulk_in, d.bulk_out) = (cursors[0], cursors[1]);
                    1
                }
                TRB_CONFIGURE_ENDPOINT => {
                    let add = read(4);
                    assert_eq!(add & 1, 1, "configure: the slot context's add flag");
                    let dci = 31 - (add & !1).leading_zeros();
                    let e = u64::from((1 + dci) * 32);
                    assert_eq!(read(e + 4) >> 3 & 7, 7, "an interrupt IN endpoint");
                    assert_eq!(read(32) >> 27, dci, "context entries");
                    let interval = read(e) >> 16 & 0xff;
                    let deq = u64::from(read(e + 8)) | u64::from(read(e + 12)) << 32;
                    let d = self.device(slot);
                    d.dci = dci as u8;
                    d.interval = interval;
                    d.intr = Cursor::from(deq);
                    1
                }
                TRB_RESET_ENDPOINT if trb[3] >> 16 & 0x1f != 1 => {
                    let k = bulk_index(trb[3] >> 16 & 0x1f);
                    let d = self.device(slot);
                    if d.bulk_halted[k] {
                        d.bulk_reset[k] = true;
                        1
                    } else {
                        19 // context state error: not halted
                    }
                }
                TRB_SET_TR_DEQUEUE if trb[3] >> 16 & 0x1f != 1 => {
                    let k = bulk_index(trb[3] >> 16 & 0x1f);
                    let d = self.device(slot);
                    assert!(
                        d.bulk_reset[k] || !d.bulk_halted[k],
                        "dequeue set on a halted endpoint not reset"
                    );
                    let c = Cursor::from(param(&trb));
                    if k == 0 {
                        d.bulk_in = c;
                    } else {
                        d.bulk_out = c;
                    }
                    d.bulk_halted[k] = false;
                    d.bulk_reset[k] = false;
                    1
                }
                TRB_STOP_ENDPOINT => 1,
                TRB_RESET_ENDPOINT => {
                    assert_eq!(trb[3] >> 16 & 0x1f, 1, "reset of endpoint 0");
                    let d = self.device(slot);
                    assert!(d.halted, "reset of an endpoint not halted");
                    d.ep0_reset = true;
                    1
                }
                TRB_SET_TR_DEQUEUE => {
                    assert_eq!(trb[3] >> 16 & 0x1f, 1, "dequeue of endpoint 0");
                    let d = self.device(slot);
                    assert!(d.ep0_reset, "dequeue set before the endpoint was reset");
                    d.ep0 = Cursor::from(param(&trb));
                    d.halted = false;
                    d.ep0_reset = false;
                    1
                }
                _ => 9, // TRB error
            };
            self.event(
                phys,
                [
                    at as u32,
                    (at >> 32) as u32,
                    cc << 24,
                    TRB_COMMAND_COMPLETION << 10 | u32::from(slot) << 24,
                ],
            );
        }
    }

    fn control(&mut self, phys: &Shared, slot: u8) {
        let mut events = Vec::new();
        {
            let d = self.device(slot);
            while !d.halted {
                let Some((at, trb)) = d.ep0.next(phys) else { break };
                match trb_type(&trb) {
                    TRB_SETUP => {
                        assert_ne!(trb[3] & TRB_IDT, 0);
                        d.setup = [trb[0], trb[1]];
                        let filter = trb[0] & 0xffff == 0x4321;
                        if d.stalls || d.filter_stalls && filter {
                            d.halted = true;
                            events.push([at as u32, (at >> 32) as u32, 6 << 24]);
                        }
                    }
                    TRB_DATA if d.setup[0] & 0x80 == 0 => {
                        let len = (trb[2] & 0x1ffff) as usize;
                        let mut data = std::vec![0u8; len];
                        phys.borrow_mut().read(param(&trb), &mut data);
                        d.data_out.push(data);
                    }
                    TRB_DATA => {
                        let len = (trb[2] & 0x1ffff) as usize;
                        let reply = d.reply();
                        let n = reply.len().min(len);
                        phys.borrow_mut().write(param(&trb), &reply[..n]);
                        if trb[3] & (TRB_IOC | TRB_ISP) != 0 && n < len {
                            events.push([
                                at as u32,
                                (at >> 32) as u32,
                                13 << 24 | (len - n) as u32,
                            ]);
                        }
                    }
                    TRB_STATUS => {
                        if let Some(stick) = d.stick.as_mut() {
                            match (d.setup[0] as u8, (d.setup[0] >> 8) as u8) {
                                // CLEAR_FEATURE(ENDPOINT_HALT) of 0x81 or 0x02.
                                (0x02, 1) => stick.clear(d.setup[1] & 0xff == 0x02),
                                (0x21, storage::REQUEST_RESET) => stick.reset(),
                                _ => {}
                            }
                        }
                        if let Some(h) = d.hub.as_mut() {
                            let (feature, port) = ((d.setup[0] >> 16) as u16, d.setup[1] & 0xff);
                            let p = (port as usize).wrapping_sub(1);
                            match (d.setup[0] as u8, (d.setup[0] >> 8) as u8) {
                                (0x23, 3) if feature == hub::PORT_POWER => {
                                    h.powered[p] = true;
                                    if h.attached[p].is_some() {
                                        // A SuperSpeed port's link trains:
                                        // enabled with no reset.
                                        h.enabled[p] = h.usb3;
                                        h.changed(p, 1);
                                    }
                                }
                                (0x23, 3) if feature == hub::PORT_RESET => {
                                    assert!(h.powered[p], "a reset of a port not powered");
                                    h.resets[p] += 1;
                                    if h.attached[p].is_some() {
                                        h.enabled[p] = true;
                                        h.unaddressed[p] = true;
                                        h.changed(p, 1 << 4);
                                    }
                                }
                                (0x23, 1) => {
                                    let bit = h.change_bit(feature);
                                    assert_ne!(h.change[p] & bit, 0, "a change cleared not set");
                                    h.change[p] &= !bit;
                                }
                                (0x20, hub::SET_HUB_DEPTH) => h.depth = Some(feature),
                                _ => {}
                            }
                        }
                        if d.setup[0] & 0x80 == 0 {
                            let request = d.setup[0];
                            d.requests.push((
                                request as u8,
                                (request >> 8) as u8,
                                (request >> 16) as u16,
                            ));
                        }
                        if trb[3] & TRB_IOC != 0 {
                            events.push([at as u32, (at >> 32) as u32, 1 << 24]);
                        }
                    }
                    t => panic!("TRB type {t} on endpoint 0"),
                }
            }
        }
        for e in events {
            self.event(
                phys,
                [e[0], e[1], e[2], TRB_TRANSFER_EVENT << 10 | 1 << 16 | u32::from(slot) << 24],
            );
        }
        self.hub_deliver(phys, slot);
        // One device behind hubs at address 0 at a time (USB 2.0 9.1.2).
        let unaddressed: usize = self
            .devices
            .iter()
            .filter_map(|d| d.hub.as_ref())
            .map(|h| h.unaddressed.iter().filter(|&&u| u).count())
            .sum();
        assert!(unaddressed <= 1, "{unaddressed} devices behind hubs reset and not addressed");
    }

    /// A hub on `slot` with changes not said yet completes its oldest
    /// status change transfer with them (a hub NAKs that endpoint until
    /// something changes: USB 2.0 11.12.4).
    fn hub_deliver(&mut self, phys: &Shared, slot: u8) {
        let Some(d) = self.devices.iter_mut().find(|d| d.slot == slot && d.connected) else {
            return;
        };
        let Some(h) = d.hub.as_mut() else { return };
        if h.pending == 0 || d.dci == 0 {
            return;
        }
        let Some((at, trb)) = d.intr.next(phys) else { return };
        let bits = core::mem::take(&mut h.pending);
        let len = (trb[2] & 0x1ffff) as usize;
        let data = bits.to_le_bytes();
        let n = len.min(2);
        phys.borrow_mut().write(param(&trb), &data[..n]);
        let dci = d.dci;
        self.event(
            phys,
            [
                at as u32,
                (at >> 32) as u32,
                13 << 24 | (len - n) as u32,
                TRB_TRANSFER_EVENT << 10 | u32::from(dci) << 16 | u32::from(slot) << 24,
            ],
        );
    }

    /// A stick's transfers on bulk endpoint DCI `dci`: each TRB a
    /// transfer, handed to the stick (stalls halt the endpoint).
    fn stick(&mut self, phys: &Shared, slot: u8, dci: u32) {
        let mut events = Vec::new();
        {
            let d = self.device(slot);
            let k = bulk_index(dci);
            while !d.bulk_halted[k] {
                let cursor = if k == 0 { &mut d.bulk_in } else { &mut d.bulk_out };
                let Some((at, trb)) = cursor.next(phys) else { break };
                assert_eq!(trb_type(&trb), TRB_NORMAL);
                let len = (trb[2] & 0x1ffff) as usize;
                assert!(
                    param(&trb) / 65536 == (param(&trb) + len.max(1) as u64 - 1) / 65536,
                    "a TRB's buffer crosses a 64 KiB boundary"
                );
                let stick = d.stick.as_mut().unwrap();
                let r = if k == 0 {
                    stick.input(len).map(|data| {
                        phys.borrow_mut().write(param(&trb), &data);
                        data.len()
                    })
                } else {
                    let mut data = std::vec![0u8; len];
                    phys.borrow_mut().read(param(&trb), &mut data);
                    stick.out(&data).map(|()| len)
                };
                let (cc, n) = match r {
                    Ok(n) if n < len => (13, n),
                    Ok(n) => (1, n),
                    Err(storage::Fail::Stall) => {
                        d.bulk_halted[k] = true;
                        (6, 0)
                    }
                    Err(e) => panic!("the stick: {e:?}"),
                };
                events.push([at as u32, (at >> 32) as u32, cc << 24 | (len - n) as u32]);
            }
        }
        for e in events {
            self.event(
                phys,
                [e[0], e[1], e[2], TRB_TRANSFER_EVENT << 10 | dci << 16 | u32::from(slot) << 24],
            );
        }
    }

    /// An adapter reads the transfers queued on its bulk OUT endpoint.
    fn bulk_out(&mut self, phys: &Shared, slot: u8) {
        let mut events = Vec::new();
        {
            let d = self.device(slot);
            if d.out_paused {
                return;
            }
            while let Some((at, trb)) = d.bulk_out.next(phys) {
                assert_eq!(trb_type(&trb), TRB_NORMAL);
                let len = (trb[2] & 0x1ffff) as usize;
                // A packet short of the largest ends the transfer; a
                // zero-length one is that short packet.
                let mut data = std::vec![0u8; len];
                if len != 0 {
                    phys.borrow_mut().read(param(&trb), &mut data);
                }
                d.out_partial.extend_from_slice(&data);
                d.out_trbs.push(len);
                if trb[3] & TRB_IOC != 0 {
                    d.sent.push(core::mem::take(&mut d.out_partial));
                    events.push(at);
                }
            }
        }
        for at in events {
            self.event(
                phys,
                [
                    at as u32,
                    (at >> 32) as u32,
                    1 << 24,
                    TRB_TRANSFER_EVENT << 10 | u32::from(NET_OUT_DCI) << 16 | u32::from(slot) << 24,
                ],
            );
        }
    }
}

impl FakeDevice {
    fn new(what: What, port: u8) -> Self {
        Self {
            what,
            port,
            route: 0,
            speed: SPEED_FULL,
            hub: (what == What::Hub).then(|| FakeHub { ports: 4, ..FakeHub::default() }),
            slot_ctx: None,
            connected: true,
            slot: 0,
            ep0: Cursor::default(),
            mps0: 0,
            stalls: false,
            halted: false,
            setup: [0; 2],
            intr: Cursor::default(),
            dci: 0,
            interval: 0,
            requests: Vec::new(),
            data_out: Vec::new(),
            filter_stalls: false,
            ep0_reset: false,
            bulk_in: Cursor::default(),
            bulk_out: Cursor::default(),
            out_paused: false,
            out_partial: Vec::new(),
            sent: Vec::new(),
            out_trbs: Vec::new(),
            stick: (what == What::Storage).then(|| storage::tests::Stick::new(STICK_BLOCKS)),
            bulk_halted: [false; 2],
            bulk_reset: [false; 2],
        }
    }

    /// The same device on another port.
    fn on(mut self, port: u8) -> Self {
        self.port = port;
        self
    }

    /// The same device at `loc` (behind hubs).
    fn at(mut self, loc: Loc) -> Self {
        (self.port, self.route) = (loc.port, loc.route);
        self
    }

    /// The same device at another speed (a hub's: high speed, or a
    /// SuperSpeed hub's ports).
    fn speed(mut self, speed: u32) -> Self {
        self.speed = speed;
        if let Some(h) = self.hub.as_mut() {
            h.usb3 = speed >= SPEED_SUPER;
        }
        self
    }

    fn loc(&self) -> Loc {
        Loc { port: self.port, route: self.route }
    }

    fn is(&self, at: Loc) -> bool {
        self.connected && self.loc() == at
    }

    /// An adapter's configurations: the first a vendor's (RNDIS-like,
    /// which gala leaves alone), the second the CDC one.
    fn net_config(model: cdc::Model, index: u16) -> Vec<u8> {
        let mps = NET_MPS as u8;
        let mut c = std::vec![9, 2, 0, 0, 2, index as u8 + 1, 0, 0xc0, 50];
        let (subclass, data_protocol) = match (index, model) {
            (0, _) => (0x02, 0),
            (_, cdc::Model::Ecm) => (0x06, 0),
            (_, cdc::Model::Ncm) => (0x0d, 1),
        };
        c.extend_from_slice(&[9, 4, 0, 0, 1, 2, subclass, if index == 0 { 0xff } else { 0 }, 0]);
        c.extend_from_slice(&[5, 0x24, 0x00, 0x10, 0x01]); // header
        c.extend_from_slice(&[5, 0x24, 0x06, 0, 1]); // union: data interface 1
        if index != 0 {
            c.extend_from_slice(&[13, 0x24, 0x0f, 3, 0, 0, 0, 0, 0xea, 0x05, 0, 0, 0]);
        }
        if subclass == 0x0d {
            c.extend_from_slice(&[6, 0x24, 0x1a, 0x00, 0x01, 0]);
        }
        c.extend_from_slice(&[7, 5, 0x83, 3, 16, 0, 32]); // notifications
        if index != 0 {
            // The data interface's setting without endpoints.
            c.extend_from_slice(&[9, 4, 1, 0, 0, 0x0a, 0, data_protocol, 0]);
        }
        let alt = if index == 0 { 0 } else { 1 };
        c.extend_from_slice(&[9, 4, 1, alt, 2, 0x0a, 0, data_protocol, 0]);
        c.extend_from_slice(&[7, 5, 0x81, 2, mps, 0, 0]);
        c.extend_from_slice(&[7, 5, 0x02, 2, mps, 0, 0]);
        let total = c.len() as u16;
        c[2..4].copy_from_slice(&total.to_le_bytes());
        c
    }

    /// A board's CDC-ACM configuration: communications interface 0
    /// (header, call management, ACM with line coding and break, union)
    /// with SERIAL_STATE on 0x83, data interface 1 with 0x81 and 0x02.
    fn acm_config() -> Vec<u8> {
        let mps = NET_MPS as u8;
        let mut c = std::vec![9, 2, 0, 0, 2, 1, 0, 0x80, 50];
        c.extend_from_slice(&[9, 4, 0, 0, 1, 2, 2, 1, 0]);
        c.extend_from_slice(&[5, 0x24, 0x00, 0x10, 0x01]);
        c.extend_from_slice(&[5, 0x24, 0x01, 0x00, 1]);
        c.extend_from_slice(&[4, 0x24, 0x02, 0x06]);
        c.extend_from_slice(&[5, 0x24, 0x06, 0, 1]);
        c.extend_from_slice(&[7, 5, 0x83, 3, 16, 0, 16]);
        c.extend_from_slice(&[9, 4, 1, 0, 2, 0x0a, 0, 0, 0]);
        c.extend_from_slice(&[7, 5, 0x81, 2, mps, 0, 0]);
        c.extend_from_slice(&[7, 5, 0x02, 2, mps, 0, 0]);
        let total = c.len() as u16;
        c[2..4].copy_from_slice(&total.to_le_bytes());
        c
    }

    /// An FT232's configuration: one vendor interface, 0x81 and 0x02.
    fn ftdi_config() -> Vec<u8> {
        let mps = NET_MPS as u8;
        std::vec![
            9, 2, 32, 0, 1, 1, 0, 0xa0, 45, //
            9, 4, 0, 0, 2, 0xff, 0xff, 0xff, 2, //
            7, 5, 0x81, 2, mps, 0, 0, //
            7, 5, 0x02, 2, mps, 0, 0,
        ]
    }

    /// A stick: one interface, Bulk-Only SCSI, its bulk endpoints.
    fn storage_config() -> Vec<u8> {
        let mps = NET_MPS as u8;
        std::vec![
            9, 2, 32, 0, 1, 1, 0, 0x80, 50, //
            9, 4, 0, 0, 2, 8, 6, 0x50, 0, //
            7, 5, 0x81, 2, mps, 0, 0, //
            7, 5, 0x02, 2, mps, 0, 0,
        ]
    }

    fn config(&self) -> Vec<u8> {
        let (protocol, report_len, mps) = match self.what {
            What::Keyboard => (1, 63u16, 8),
            What::Mouse => (2, WHEEL_MOUSE.len() as u16, 4),
            What::Touch => (0, touch_descriptor().len() as u16, 16),
            What::Net(model) => {
                return Self::net_config(model, (self.setup[0] >> 16) as u16 & 0xff);
            }
            What::Acm => return Self::acm_config(),
            What::Ftdi => return Self::ftdi_config(),
            What::Storage => return Self::storage_config(),
            What::Hub => {
                return std::vec![
                    9, 2, 25, 0, 1, 1, 0, 0xe0, 0, 9, 4, 0, 0, 1, 9, 0, 0, 0, 7, 5, 0x81, 3, 1, 0,
                    12
                ];
            }
        };
        let mut c = std::vec![9, 2, 0, 0, 1, 1, 0, 0xa0, 50];
        c.extend_from_slice(&[9, 4, 0, 0, 1, 3, 1, protocol, 0]);
        c.extend_from_slice(&[
            9,
            0x21,
            0x11,
            0x01,
            0,
            1,
            0x22,
            report_len as u8,
            (report_len >> 8) as u8,
        ]);
        c.extend_from_slice(&[7, 5, 0x81, 3, mps, 0, 10]);
        let total = c.len() as u16;
        c[2..4].copy_from_slice(&total.to_le_bytes());
        c
    }

    /// The data stage of the request set up.
    fn reply(&self) -> Vec<u8> {
        let request_type = self.setup[0] as u8;
        let request = (self.setup[0] >> 8) as u8;
        let value = (self.setup[0] >> 16) as u16;
        let net = matches!(self.what, What::Net(_));
        match (request_type, request, value) {
            (0x80, 6, 0x0100) => {
                let (vendor, product, configurations) = match self.what {
                    What::Keyboard => (0x1234u16, 0x0001u16, 1),
                    What::Mouse => (0x1234, 0x0002, 1),
                    What::Net(_) => (0x1234, 0x0003, 2),
                    What::Acm => (0x1234, 0x0004, 1),
                    What::Ftdi => (0x0403, 0x6001, 1),
                    What::Touch => (0x1234, 0x0005, 1),
                    What::Storage => (0x1234, 0x0006, 1),
                    What::Hub => (0x1234, 0x0007, 1),
                };
                let class = if self.what == What::Hub { 9 } else { 0 };
                let mut d = std::vec![18, 1, 0x00, 0x02, class, 0, 0, 8];
                d.extend_from_slice(&vendor.to_le_bytes());
                d.extend_from_slice(&product.to_le_bytes());
                d.extend_from_slice(&[0, 4, 0, 0, 0, configurations]);
                d
            }
            (0x80, 6, 0x0200) => self.config(),
            // The hub's descriptor: per-port power and over-current, TT
            // think time 01; 100 ms to power good.
            (0xa0, 6, 0x2900) if self.hub.as_ref().is_some_and(|h| !h.usb3) => {
                std::vec![9, 0x29, self.hub.as_ref().unwrap().ports, 0x29, 0, 50, 0, 0, 0xff]
            }
            (0xa0, 6, 0x2a00) if self.hub.as_ref().is_some_and(|h| h.usb3) => {
                std::vec![12, 0x2a, self.hub.as_ref().unwrap().ports, 0x09, 0, 50, 0, 0, 0, 0, 0, 0]
            }
            (0xa0, 0, 0) if self.hub.is_some() => std::vec![0; 4],
            (0xa3, 0, 0) if self.hub.is_some() => {
                let h = self.hub.as_ref().unwrap();
                let p = (self.setup[1] & 0xff) as usize - 1;
                let (st, ch) = (h.status(p), h.change[p]);
                [st.to_le_bytes(), ch.to_le_bytes()].concat()
            }
            (0x80, 6, 0x0201) if net => self.config(),
            (0x80, 6, 0x0303) if net => {
                assert_eq!(self.setup[1] & 0xffff, 0x0409, "the string's language");
                let mut d = std::vec![2 + 2 * MAC_STRING.len() as u8, 3];
                for c in MAC_STRING.encode_utf16() {
                    d.extend_from_slice(&c.to_le_bytes());
                }
                d
            }
            // GET_NTB_PARAMETERS: 16 KiB blocks in, 2 KiB out, datagrams
            // out aligned to 4.
            (0xa1, 0x80, 0) if matches!(self.what, What::Net(cdc::Model::Ncm)) => {
                let mut d = std::vec![0u8; 28];
                d[0..2].copy_from_slice(&28u16.to_le_bytes());
                d[2..4].copy_from_slice(&1u16.to_le_bytes());
                d[4..8].copy_from_slice(&16384u32.to_le_bytes());
                d[8..10].copy_from_slice(&4u16.to_le_bytes());
                d[16..20].copy_from_slice(&2048u32.to_le_bytes());
                d[20..22].copy_from_slice(&4u16.to_le_bytes());
                d[26..28].copy_from_slice(&0u16.to_le_bytes());
                d
            }
            (0x81, 6, 0x2200) if self.what == What::Mouse => WHEEL_MOUSE.to_vec(),
            (0x81, 6, 0x2200) if self.what == What::Touch => touch_descriptor(),
            // GET_REPORT, feature report 1: Contact Count Maximum.
            (0xa1, 1, 0x0301) if self.what == What::Touch => std::vec![1, TOUCH_MAX],
            // Get Max LUN: one.
            (0xa1, storage::REQUEST_MAX_LUN, 0) if self.what == What::Storage => std::vec![0],
            r => panic!("{:?}: request {r:x?} not modelled", self.what),
        }
    }
}

impl Fake {
    fn new(devices: Vec<FakeDevice>) -> (Self, Rc<RefCell<Model>>) {
        let mut model = Model { devices, ..Model::default() };
        // The devices behind hubs from the start: on their hubs' ports.
        for i in 0..model.devices.len() {
            let d = &model.devices[i];
            if d.route != 0 {
                let (at, speed) = (d.loc(), d.speed);
                let (hub, p) = model.hub_of(at);
                model.devices[hub].hub.as_mut().unwrap().attached[p] = Some(speed);
            }
        }
        for i in 0..4 {
            let connected = model.devices.iter().any(|d| d.port == i as u8 + 1 && d.connected);
            model.portsc[i] = PORT_PP | if connected { PORT_CCS | 1 << 17 } else { 0 };
        }
        let m = Rc::new(RefCell::new(model));
        (Self { m: m.clone(), phys: Phys::shared(), clock: Clock::default() }, m)
    }
}

impl Platform for Fake {
    type Mem = FakeMem;

    fn read32(&self, offset: usize) -> u32 {
        let m = self.m.borrow();
        match offset {
            CAPLENGTH => 0x40 | 0x0110 << 16,
            HCSPARAMS1 => 32 | 1 << 8 | 4 << 24,
            HCSPARAMS2 => 0,
            HCCPARAMS1 => {
                if m.legacy.is_some() {
                    1 | (XECP as u32 / 4) << 16
                } else {
                    1
                }
            }
            // A Supported Protocol capability (ID 2), four dwords long.
            XECP if m.legacy.is_some() => 2 | 4 << 8,
            o if (XECP + 4..LEGACY).contains(&o) && m.legacy.is_some() => 0,
            LEGACY if m.legacy.is_some() => m.legacy.unwrap().cap,
            o if o == LEGACY + 4 && m.legacy.is_some() => m.legacy.unwrap().ctl,
            DBOFF => DB as u32,
            RTSOFF => RT as u32,
            o if o == OP + USBCMD => m.usbcmd,
            o if o == OP + USBSTS => {
                if m.usbcmd & CMD_RS == 0 {
                    STS_HCH
                } else {
                    0
                }
            }
            o if o == OP + PAGESIZE => 1,
            o if o == RT + IR0 + IMAN => m.iman,
            o if o == RT + IR0 + IMOD => m.imod,
            o if o == OP + CONFIG => m.config,
            o if (OP + PORTSC..OP + PORTSC + 0x40).contains(&o) && o % 0x10 == 0 => {
                m.portsc[(o - OP - PORTSC) / 0x10]
            }
            o => panic!("read of register {o:#x}"),
        }
    }

    fn write32(&mut self, offset: usize, value: u32) {
        let mut m = self.m.borrow_mut();
        let m = &mut *m;
        match offset {
            o if o == OP + USBCMD => {
                if value & CMD_HCRST != 0 {
                    assert_eq!(m.usbcmd & CMD_RS, 0, "reset while running");
                    let legacy = m.legacy.map(|l| Legacy { at_reset: Some((l.cap, l.ctl)), ..l });
                    *m = Model {
                        devices: core::mem::take(&mut m.devices),
                        portsc: m.portsc,
                        legacy,
                        ..Model::default()
                    };
                    return;
                }
                if value & CMD_RS != 0 && m.usbcmd & CMD_RS == 0 {
                    m.run(&self.phys);
                }
                m.usbcmd = value;
            }
            LEGACY if m.legacy.is_some() => {
                let l = m.legacy.as_mut().unwrap();
                // Only the OS-owned semaphore is the driver's to write.
                assert_eq!(value & !Legacy::OS, l.cap & !Legacy::OS, "capability word changed");
                l.cap = value;
                if value & Legacy::OS != 0 && !l.stubborn {
                    l.cap &= !Legacy::BIOS;
                }
            }
            o if o == LEGACY + 4 && m.legacy.is_some() => {
                let l = m.legacy.as_mut().unwrap();
                l.ctl = value;
            }
            o if o == OP + CONFIG => m.config = value,
            o if o == OP + CRCR => set_lo(&mut m.crcr, value),
            o if o == OP + CRCR + 4 => set_hi(&mut m.crcr, value),
            o if o == OP + DCBAAP => set_lo(&mut m.dcbaap, value),
            o if o == OP + DCBAAP + 4 => set_hi(&mut m.dcbaap, value),
            o if (OP + PORTSC..OP + PORTSC + 0x40).contains(&o) && o % 0x10 == 0 => {
                let i = (o - OP - PORTSC) / 0x10;
                let r = &mut m.portsc[i];
                assert_eq!(value & PORT_PED, 0, "a write of PED disables the port");
                *r &= !(value & PORT_CHANGES);
                if value & PORT_PR != 0 && *r & PORT_CCS != 0 {
                    let port = i as u8 + 1;
                    let speed = m
                        .devices
                        .iter()
                        .find(|d| d.is(port.into()))
                        .map_or(SPEED_FULL, |d| d.speed);
                    let r = &mut m.portsc[i];
                    *r = *r & !(0xf << 10) | PORT_PED | PORT_PRC | speed << 10;
                    m.port_event(&self.phys, i as u8 + 1);
                }
            }
            o if o == RT + IR0 + ERSTSZ => m.erstsz = value,
            o if o == RT + IR0 + IMAN => {
                // IP is write 1 to clear, IE read and write.
                m.iman = m.iman & !(value & IMAN_IP) & !IMAN_IE | value & IMAN_IE;
            }
            o if o == RT + IR0 + IMOD => m.imod = value,
            o if o == OP + USBSTS => m.sts_cleared |= value,
            o if o == RT + IR0 + ERSTBA => set_lo(&mut m.erstba, value),
            o if o == RT + IR0 + ERSTBA + 4 => set_hi(&mut m.erstba, value),
            o if o == RT + IR0 + ERDP => set_lo(&mut m.erdp, value),
            o if o == RT + IR0 + ERDP + 4 => set_hi(&mut m.erdp, value),
            DB => {
                assert_ne!(m.usbcmd & CMD_RS, 0, "a doorbell while halted");
                m.commands(&self.phys);
            }
            o if (DB + 4..DB + 4 * 33).contains(&o) => {
                let slot = ((o - DB) / 4) as u8;
                assert_ne!(m.enabled & 1 << slot, 0, "a doorbell of slot {slot}, not enabled");
                let net = m.device(slot).what.bulk();
                let stick = m.device(slot).what == What::Storage;
                match value {
                    1 => m.control(&self.phys, slot),
                    t if stick => m.stick(&self.phys, slot, t),
                    t if net && t == u32::from(NET_OUT_DCI) => m.bulk_out(&self.phys, slot),
                    t if net => assert!(
                        t == u32::from(NET_IN_DCI) || t == u32::from(NET_NOTIFY_DCI),
                        "a doorbell for DCI {t}"
                    ),
                    t => {
                        assert_eq!(
                            t,
                            u32::from(m.device(slot).dci),
                            "a doorbell for another endpoint"
                        );
                        m.hub_deliver(&self.phys, slot);
                    }
                }
            }
            o => panic!("write of {value:#x} to register {o:#x}"),
        }
    }

    fn alloc(&mut self, bytes: usize) -> Option<FakeMem> {
        let at = self.phys.borrow_mut().alloc(bytes);
        Some(FakeMem { phys: self.phys.clone(), at, len: bytes.div_ceil(4096) * 4096 })
    }

    fn now_ns(&self) -> u64 {
        self.clock.now()
    }
}

/// What a test does to the model while the driver holds the platform.
struct Bus {
    m: Rc<RefCell<Model>>,
    phys: Shared,
}

impl Bus {
    /// The device at `at` completes its oldest interrupt transfer with
    /// `data` (or fails it with `cc`).
    fn complete(&self, at: impl Into<Loc>, data: &[u8], cc: u32) {
        self.m.borrow_mut().complete(&self.phys, at.into(), data, cc);
    }

    /// The device at `at` is unplugged: its root port says so (no
    /// connection, disabled, the connection changed) with an event, as
    /// QEMU's does, or its hub's port (C_PORT_CONNECTION, on its status
    /// change endpoint); its transfers stay where they are.
    fn unplug(&self, at: impl Into<Loc>) {
        let at = at.into();
        let mut m = self.m.borrow_mut();
        let d = m.devices.iter_mut().find(|d| d.is(at)).unwrap();
        d.connected = false;
        if at.route != 0 {
            let (hub, p) = m.hub_of(at);
            let h = m.devices[hub].hub.as_mut().unwrap();
            h.attached[p] = None;
            h.enabled[p] = false;
            if h.powered[p] {
                h.changed(p, 1 | if h.usb3 { 0 } else { 1 << 1 });
            }
            let slot = m.devices[hub].slot;
            m.hub_deliver(&self.phys, slot);
            return;
        }
        let port = at.port;
        let r = &mut m.portsc[usize::from(port - 1)];
        *r = *r & !(PORT_CCS | PORT_PED | 0xf << 10) | PORT_CSC;
        m.port_event(&self.phys, port);
    }

    /// A device is plugged in: on a root port, connected, not yet enabled
    /// (a USB 2 port: it is enabled by a reset); behind a hub, its port's
    /// connection changes (a SuperSpeed hub's enabled with no reset).
    fn plug(&self, device: FakeDevice) {
        let mut m = self.m.borrow_mut();
        let at = device.loc();
        let speed = device.speed;
        m.devices.retain(|d| d.loc() != at || d.connected || d.slot != 0);
        m.devices.push(device);
        if at.route != 0 {
            let (hub, p) = m.hub_of(at);
            let h = m.devices[hub].hub.as_mut().unwrap();
            h.attached[p] = Some(speed);
            if h.powered[p] {
                h.enabled[p] = h.usb3;
                h.changed(p, 1);
            }
            let slot = m.devices[hub].slot;
            m.hub_deliver(&self.phys, slot);
            return;
        }
        let port = at.port;
        let r = &mut m.portsc[usize::from(port - 1)];
        *r = *r & !PORT_PED | PORT_CCS | PORT_CSC;
        m.port_event(&self.phys, port);
    }

    fn report(&self, at: impl Into<Loc>, data: &[u8]) {
        self.complete(at, data, 1);
    }

    /// The adapter at `at` completes its oldest bulk IN transfer with
    /// `data` (or fails it with `cc`).
    fn receive_cc(&self, at: impl Into<Loc>, data: &[u8], cc: u32) {
        let at = at.into();
        let mut m = self.m.borrow_mut();
        let d = m.devices.iter_mut().find(|d| d.is(at)).unwrap();
        let (at, trb) = d.bulk_in.next(&self.phys).expect("no bulk IN transfer queued");
        assert_eq!(trb_type(&trb), TRB_NORMAL);
        let len = (trb[2] & 0x1ffff) as usize;
        assert!(data.len() <= len, "a frame longer than the transfer");
        self.phys.borrow_mut().write(param(&trb), data);
        let cc = if cc == 1 && data.len() < len { 13 } else { cc };
        let slot = d.slot;
        m.event(
            &self.phys,
            [
                at as u32,
                (at >> 32) as u32,
                cc << 24 | (len - data.len()) as u32,
                TRB_TRANSFER_EVENT << 10 | u32::from(NET_IN_DCI) << 16 | u32::from(slot) << 24,
            ],
        );
    }

    fn receive(&self, at: impl Into<Loc>, data: &[u8]) {
        self.receive_cc(at, data, 1);
    }

    /// The adapter at `at` stops or resumes reading its bulk OUT
    /// transfers (and reads those queued meanwhile).
    fn pause_out(&self, at: impl Into<Loc>, paused: bool) {
        let at = at.into();
        let mut m = self.m.borrow_mut();
        let d = m.devices.iter_mut().find(|d| d.is(at)).unwrap();
        d.out_paused = paused;
        let slot = d.slot;
        if !paused {
            m.bulk_out(&self.phys, slot);
        }
    }

    fn device<T>(&self, at: impl Into<Loc>, f: impl FnOnce(&FakeDevice) -> T) -> T {
        let at = at.into();
        let m = self.m.borrow();
        f(m.devices.iter().find(|d| d.is(at)).unwrap())
    }
}

fn start(devices: Vec<FakeDevice>) -> (Xhci<Fake>, Bus) {
    let (fake, m) = Fake::new(devices);
    let phys = fake.phys.clone();
    let x = Xhci::start(fake, REGS_LEN).expect("start");
    (x, Bus { m, phys })
}

fn both() -> Vec<FakeDevice> {
    std::vec![FakeDevice::new(What::Keyboard, 1), FakeDevice::new(What::Mouse, 2)]
}

fn poll(x: &mut Xhci<Fake>) -> Vec<hid::Event> {
    let mut out = Vec::new();
    x.poll(usize::MAX, |e| out.push(e));
    out
}

#[test]
fn both_devices_are_set_up() {
    let (x, bus) = start(both());
    let devices: Vec<_> = x.devices().collect();
    assert_eq!(devices, [(Path::root(1), "keyboard"), (Path::root(2), "mouse")]);
    let m = bus.m.borrow();
    assert_eq!(m.config, 32.min(MAX_DEVICES as u32));
    let kb = &m.devices[0];
    // SET_CONFIGURATION 1, SET_PROTOCOL boot, SET_IDLE.
    assert_eq!(kb.requests, [(0x00, 9, 1), (0x21, 0x0b, 0), (0x21, 0x0a, 0)]);
    assert_eq!((kb.dci, kb.mps0), (3, 8));
    // 10 ms at full speed: 2^6 125-microsecond frames.
    assert_eq!(kb.interval, 6);
    let mouse = &m.devices[1];
    // The report protocol (no SET_PROTOCOL) and no SET_IDLE.
    assert_eq!(mouse.requests, [(0x00, 9, 1)]);
    assert_eq!(x.strays(), 0);
}

#[test]
fn keyboard_reports_are_key_presses() {
    let (mut x, bus) = start(both());
    bus.report(1, &[0, 0, 0x04, 0, 0, 0, 0, 0]);
    assert_eq!(poll(&mut x), [hid::Event::Key { usage: 0x04, down: true }]);
    bus.report(1, &[0x02, 0, 0x04, 0, 0, 0, 0, 0]);
    assert_eq!(poll(&mut x), [hid::Event::Key { usage: 0xe1, down: true }]);
    bus.report(1, &[0; 8]);
    let up = poll(&mut x);
    assert!(up.contains(&hid::Event::Key { usage: 0x04, down: false }), "{up:?}");
    assert!(up.contains(&hid::Event::Key { usage: 0xe1, down: false }), "{up:?}");
    assert_eq!(x.stats.reports, 3);
}

#[test]
fn many_reports_wrap_the_rings() {
    // More reports than the interrupt and event rings hold: the driver
    // requeues each transfer and follows both rings round.
    let (mut x, bus) = start(both());
    let mut events = 0;
    for i in 0..3 * RING_TRBS {
        let key = if i % 2 == 0 { 0x05 } else { 0 };
        bus.report(1, &[0, 0, key, 0, 0, 0, 0, 0]);
        events += poll(&mut x).len();
    }
    assert_eq!(events, 3 * RING_TRBS);
    assert_eq!(x.stats.reports, 3 * RING_TRBS as u64);
    assert_eq!(x.strays(), 0);
}

#[test]
fn reports_queued_together_are_all_read() {
    let (mut x, bus) = start(both());
    for _ in 0..INTERRUPT_TRBS / 2 {
        bus.report(1, &[0, 0, 0x06, 0, 0, 0, 0, 0]);
        bus.report(1, &[0; 8]);
    }
    assert_eq!(poll(&mut x).len(), INTERRUPT_TRBS);
    // The transfers were queued again.
    bus.report(1, &[0, 0, 0x07, 0, 0, 0, 0, 0]);
    assert_eq!(poll(&mut x), [hid::Event::Key { usage: 0x07, down: true }]);
}

#[test]
fn mouse_reports_are_pointer_moves() {
    let (mut x, bus) = start(both());
    bus.report(2, &[0b001, 0xfe, 3, 0xff]);
    assert_eq!(poll(&mut x), [hid::Event::Pointer { dx: -2, dy: 3, buttons: 1, dz: -1 }]);
    // A short report: no wheel byte.
    bus.report(2, &[0b100, 5, 0]);
    assert_eq!(poll(&mut x), [hid::Event::Pointer { dx: 5, dy: 0, buttons: 4, dz: 0 }]);
}

#[test]
fn a_failed_transfer_stops_reading_the_device() {
    let (mut x, bus) = start(both());
    bus.complete(1, &[], 4);
    assert_eq!(poll(&mut x), []);
    assert_eq!(x.stats.errors, 1);
    bus.report(1, &[0, 0, 0x04, 0, 0, 0, 0, 0]);
    assert_eq!(poll(&mut x), []);
    // The mouse is still read.
    bus.report(2, &[0, 1, 1, 0]);
    assert_eq!(poll(&mut x).len(), 1);
}

#[test]
fn a_touch_screen_is_set_to_multiple_input_and_reports_contacts() {
    let (mut x, bus) = start(std::vec![FakeDevice::new(What::Touch, 1)]);
    assert_eq!(x.devices().collect::<Vec<_>>(), [(Path::root(1), "touch screen")]);
    {
        let m = bus.m.borrow();
        let d = &m.devices[0];
        // SET_CONFIGURATION 1, then SET_REPORT of feature report 3 (the
        // GET_REPORT before it has a data stage in and is not listed).
        assert_eq!(d.requests, [(0x00, 9, 1), (0x21, 9, 0x0303)]);
        // Report 3: Device Mode 2 (multiple input), Device Identifier 0.
        assert_eq!(d.data_out, [std::vec![3, 2, 0]]);
    }
    assert_eq!(x.touch_screens(), (1, u32::from(TOUCH_MAX)));
    // Two contacts down in one report (report ID 1, then each contact's
    // tip, in range and confidence bits, ID, X and Y, then the count).
    let report = |c: [(bool, u8, u16, u16); 2], count: u8| {
        let mut r = std::vec![1u8];
        for (tip, id, x, y) in c {
            r.push(u8::from(tip) | 0b110);
            r.push(id);
            r.extend(x.to_le_bytes());
            r.extend(y.to_le_bytes());
        }
        r.push(count);
        r
    };
    bus.report(1, &report([(true, 1, 0, 0), (true, 2, 32767, 32767)], 2));
    let touch = |id, x, y, phase| hid::Event::Touch { id, x, y, phase };
    assert_eq!(
        poll(&mut x),
        [touch(1, 0, 0, hid::Phase::Down), touch(2, 65535, 65535, hid::Phase::Down)]
    );
    assert_eq!(
        x.touch_list().map(|t| (t.0, t.1, t.2)).collect::<Vec<_>>(),
        [(Path::root(1), 6, 2)]
    );
    // Unplugged with both down: both lifted.
    bus.unplug(1);
    settle(&mut x, |c| !c.is_empty());
    let up = poll(&mut x);
    assert_eq!(up.len(), 2, "{up:?}");
    assert!(up.iter().all(|e| matches!(e, hid::Event::Touch { phase: hid::Phase::Up, .. })));
}

#[test]
fn a_device_that_stalls_is_left_out() {
    let mut devices = both();
    devices[0].stalls = true;
    let (mut x, bus) = start(devices);
    assert_eq!(x.devices().collect::<Vec<_>>(), [(Path::root(2), "mouse")]);
    bus.report(2, &[0, 1, 1, 0]);
    assert_eq!(poll(&mut x).len(), 1);
}

fn start_with_firmware(stubborn: bool) -> Legacy {
    let (fake, m) = Fake::new(both());
    m.borrow_mut().legacy = Some(Legacy::new(stubborn));
    let x = Xhci::start(fake, REGS_LEN).expect("start");
    assert_eq!(x.devices().count(), 2);
    m.borrow().legacy.expect("the capability")
}

#[test]
fn firmware_hands_the_controller_over_before_the_reset() {
    let l = start_with_firmware(false);
    let (cap, ctl) = l.at_reset.expect("the controller was reset");
    assert_eq!(cap & (Legacy::BIOS | Legacy::OS), Legacy::OS);
    // The SMI enables are off; the status bit is left alone.
    assert_eq!(ctl, 1 << 29);
}

#[test]
fn a_firmware_that_holds_on_is_overridden() {
    let l = start_with_firmware(true);
    let (cap, ctl) = l.at_reset.expect("the controller was reset");
    assert_eq!(cap & (Legacy::BIOS | Legacy::OS), Legacy::BIOS | Legacy::OS);
    assert_eq!(ctl, 1 << 29);
}

#[test]
fn no_devices() {
    let (mut x, bus) = start(std::vec![]);
    assert_eq!(x.devices().count(), 0);
    assert_eq!(poll(&mut x), []);
    assert_eq!(bus.m.borrow().commands, []);
}

#[test]
fn find_hid_skips_other_interfaces() {
    let desc: &[u8] = &[
        9, 2, 0, 0, 2, 3, 0, 0xa0, 50, // configuration 3
        9, 4, 0, 0, 1, 8, 6, 0x50, 0, // mass storage
        7, 5, 0x81, 2, 0, 2, 0, // its bulk IN
        9, 4, 1, 1, 1, 3, 1, 1, 0, // HID, alternate setting 1
        9, 0x21, 0x11, 1, 0, 1, 0x22, 40, 0, //
        7, 5, 0x83, 3, 8, 0, 4, //
        9, 4, 1, 0, 1, 3, 0, 0, 0, // HID, setting 0, report protocol
        9, 0x21, 0x11, 1, 0, 1, 0x22, 77, 0, //
        7, 5, 0x02, 3, 8, 0, 1, // an OUT endpoint first
        7, 5, 0x84, 3, 16, 0, 2, //
    ];
    assert_eq!(
        find_hid(desc),
        Some(HidInterface {
            configuration: 3,
            number: 1,
            subclass: 0,
            protocol: 0,
            endpoint: 0x84,
            max_packet: 16,
            interval: 2,
            report_len: 77,
        })
    );
    assert_eq!(find_hid(&desc[..37]), None);
    // A truncated descriptor ends the walk.
    assert_eq!(find_hid(&[9, 2, 0, 0, 1, 1, 0, 0, 0, 9, 4]), None);
}

#[test]
fn intervals() {
    assert_eq!(interval(SPEED_FULL, 1), 3);
    assert_eq!(interval(SPEED_FULL, 10), 6);
    assert_eq!(interval(SPEED_LOW, 255), 10);
    assert_eq!(interval(SPEED_HIGH, 4), 3);
    assert_eq!(interval(4, 1), 0);
}

fn net(model: cdc::Model) -> FakeDevice {
    FakeDevice::new(What::Net(model), 1)
}

/// A frame of `len` bytes whose bytes count from `seed`.
fn frame(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| seed.wrapping_add(i as u8)).collect()
}

fn receive(x: &mut Xhci<Fake>) -> Option<Vec<u8>> {
    let mut buf = [0u8; 2048];
    x.net_receive(&mut buf).map(|n| buf[..n].to_vec())
}

/// An NTB16 the way a device may build one: the datagrams first, each
/// aligned to four, then one NDP16 listing them.
fn ntb(frames: &[&[u8]]) -> Vec<u8> {
    let mut b = std::vec![0u8; 12];
    let mut entries = Vec::new();
    for f in frames {
        while !b.len().is_multiple_of(4) {
            b.push(0);
        }
        entries.push((b.len() as u16, f.len() as u16));
        b.extend_from_slice(f);
    }
    while !b.len().is_multiple_of(4) {
        b.push(0);
    }
    let ndp = b.len();
    // At least one entry and the terminator (NCM 1.0 table 3-3).
    let ndp_len = 8 + 4 * (entries.len() + 1).max(2);
    b.extend_from_slice(&cdc::NDP16_SIGNATURE.to_le_bytes());
    b.extend_from_slice(&(ndp_len as u16).to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    for (index, len) in entries {
        b.extend_from_slice(&index.to_le_bytes());
        b.extend_from_slice(&len.to_le_bytes());
    }
    b.resize(ndp + ndp_len, 0);
    let total = b.len() as u16;
    b[0..4].copy_from_slice(&cdc::NTH16_SIGNATURE.to_le_bytes());
    b[4..6].copy_from_slice(&12u16.to_le_bytes());
    b[8..10].copy_from_slice(&total.to_le_bytes());
    b[10..12].copy_from_slice(&(ndp as u16).to_le_bytes());
    b
}

#[test]
fn an_ecm_adapter_is_set_up_in_its_cdc_configuration() {
    let (x, bus) = start(std::vec![net(cdc::Model::Ecm)]);
    assert_eq!(x.devices().collect::<Vec<_>>(), [(Path::root(1), "CDC-ECM")]);
    assert_eq!(x.net_mac(), Some((MAC, cdc::Model::Ecm)));
    bus.device(1, |d| {
        // SET_CONFIGURATION 2, SET_INTERFACE 1 of interface 1, the
        // packet filter (directed, broadcast, multicast).
        assert_eq!(d.requests, [(0x00, 9, 2), (0x01, 11, 1), (0x21, 0x43, 0x0e)]);
    });
    assert_eq!(x.strays(), 0);
}

#[test]
fn ecm_frames_are_received_round_the_ring() {
    let (mut x, bus) = start(std::vec![net(cdc::Model::Ecm)]);
    assert_eq!(receive(&mut x), None);
    // One at a time, past the slots: each is queued again once read.
    for i in 0..3 * NET_SLOTS {
        let f = frame(60 + i, i as u8);
        bus.receive(1, &f);
        assert_eq!(receive(&mut x), Some(f));
    }
    // A slot's worth at once: read in order.
    let frames: Vec<_> = (0..NET_SLOTS).map(|i| frame(1514, 7 * i as u8)).collect();
    for f in &frames {
        bus.receive(1, f);
    }
    for f in &frames {
        assert_eq!(receive(&mut x).as_ref(), Some(f));
    }
    assert_eq!(receive(&mut x), None);
    assert_eq!((x.stats.errors, x.strays()), (0, 0));
}

#[test]
fn ecm_frames_are_sent_with_a_zero_length_packet_when_whole() {
    let (mut x, bus) = start(std::vec![net(cdc::Model::Ecm)]);
    let (a, b) = (frame(60, 1), frame(2 * NET_MPS, 2));
    assert!(x.net_send(&a));
    assert!(x.net_send(&b));
    bus.device(1, |d| {
        assert_eq!(d.sent, [a.clone(), b.clone()]);
        assert_eq!(d.out_trbs, [60, 2 * NET_MPS, 0]);
    });
    // Too long for a slot: dropped.
    assert!(!x.net_send(&frame(NET_SLOT + 1, 0)));
}

#[test]
fn sends_stop_while_every_slot_is_in_flight() {
    let (mut x, bus) = start(std::vec![net(cdc::Model::Ecm)]);
    bus.pause_out(1, true);
    for i in 0..NET_SLOTS {
        assert!(x.net_send(&frame(100, i as u8)), "frame {i}");
    }
    assert!(!x.net_send(&frame(100, 0xff)));
    bus.pause_out(1, false);
    assert!(x.net_send(&frame(100, 0xee)));
    bus.device(1, |d| {
        assert_eq!(d.sent.len(), NET_SLOTS + 1);
        assert_eq!(d.sent[NET_SLOTS], frame(100, 0xee));
    });
}

#[test]
fn an_ncm_adapter_sets_its_block_size() {
    let (x, bus) = start(std::vec![net(cdc::Model::Ncm)]);
    assert_eq!(x.devices().collect::<Vec<_>>(), [(Path::root(1), "CDC-NCM")]);
    assert_eq!(x.net_mac(), Some((MAC, cdc::Model::Ncm)));
    bus.device(1, |d| {
        assert_eq!(d.requests, [(0x00, 9, 2), (0x21, 0x86, 0), (0x01, 11, 1), (0x21, 0x43, 0x0e)]);
        // SET_NTB_INPUT_SIZE: no larger than a slot.
        assert_eq!(d.data_out, [(NET_SLOT as u32).to_le_bytes().to_vec()]);
    });
}

#[test]
fn ncm_blocks_are_read_a_datagram_at_a_time() {
    let (mut x, bus) = start(std::vec![net(cdc::Model::Ncm)]);
    let (a, b, c) = (frame(60, 1), frame(99, 2), frame(1514, 3));
    bus.receive(1, &ntb(&[&a, &b]));
    bus.receive(1, &ntb(&[]));
    bus.receive(1, &ntb(&[&c]));
    assert_eq!(receive(&mut x), Some(a));
    assert_eq!(receive(&mut x), Some(b));
    // The empty block is passed over.
    assert_eq!(receive(&mut x), Some(c));
    assert_eq!(receive(&mut x), None);
    // Blocks keep coming round the slots.
    for i in 0..2 * NET_SLOTS {
        let f = frame(70, i as u8);
        bus.receive(1, &ntb(&[&f]));
        assert_eq!(receive(&mut x), Some(f));
    }
    assert_eq!(x.stats.errors, 0);
}

#[test]
fn a_bad_ncm_block_is_counted_and_passed_over() {
    let (mut x, bus) = start(std::vec![net(cdc::Model::Ncm)]);
    let mut bad = ntb(&[&frame(60, 1)]);
    // A datagram beyond the block's end.
    let ndp = usize::from(u16::from_le_bytes([bad[10], bad[11]]));
    bad[ndp + 10..ndp + 12].copy_from_slice(&4000u16.to_le_bytes());
    bus.receive(1, &bad);
    let good = frame(80, 9);
    bus.receive(1, &ntb(&[&good]));
    assert_eq!(receive(&mut x), Some(good));
    assert_eq!(x.stats.errors, 1);
}

#[test]
fn ncm_frames_are_sent_in_blocks() {
    let (mut x, bus) = start(std::vec![net(cdc::Model::Ncm)]);
    let (a, b) = (frame(60, 1), frame(1514, 2));
    assert!(x.net_send(&a));
    assert!(x.net_send(&b));
    bus.device(1, |d| {
        assert_eq!(d.sent.len(), 2);
        for (block, want) in d.sent.iter().zip([&a, &b]) {
            let mut got = Vec::new();
            assert_eq!(cdc::ntb16_frames(block, |f| got.push(f.to_vec())), Ok(1));
            assert_eq!(got, core::slice::from_ref(want));
        }
        // The sequence numbers count up.
        assert_eq!(&d.sent[0][6..8], &[0, 0]);
        assert_eq!(&d.sent[1][6..8], &[1, 0]);
    });
}

#[test]
fn a_failed_bulk_transfer_stops_using_the_adapter() {
    let (mut x, bus) = start(std::vec![net(cdc::Model::Ecm)]);
    bus.receive_cc(1, &[], 4);
    assert_eq!(receive(&mut x), None);
    assert_eq!(x.stats.errors, 1);
    assert_eq!(x.net_mac(), None);
    assert!(!x.net_send(&frame(60, 0)));
    bus.device(1, |d| assert!(d.sent.is_empty()));
}

#[test]
fn a_stalled_packet_filter_leaves_the_default() {
    let mut d = net(cdc::Model::Ecm);
    d.filter_stalls = true;
    let (mut x, bus) = start(std::vec![d]);
    assert_eq!(x.net_mac(), Some((MAC, cdc::Model::Ecm)));
    let commands = bus.m.borrow().commands.clone();
    assert!(commands.ends_with(&[TRB_RESET_ENDPOINT, TRB_SET_TR_DEQUEUE]), "{commands:?}");
    bus.device(1, |d| assert_eq!(d.requests, [(0x00, 9, 2), (0x01, 11, 1)]));
    // Endpoint 0 and the bulk endpoints still work.
    let f = frame(64, 5);
    bus.receive(1, &f);
    assert_eq!(receive(&mut x), Some(f));
}

#[test]
fn a_keyboard_and_an_adapter_together() {
    let mut devices = std::vec![FakeDevice::new(What::Keyboard, 1)];
    devices.push(FakeDevice::new(What::Net(cdc::Model::Ecm), 2));
    let (mut x, bus) = start(devices);
    assert_eq!(
        x.devices().collect::<Vec<_>>(),
        [(Path::root(1), "keyboard"), (Path::root(2), "CDC-ECM")]
    );
    bus.receive(2, &frame(60, 1));
    bus.report(1, &[0, 0, 0x04, 0, 0, 0, 0, 0]);
    assert_eq!(poll(&mut x), [hid::Event::Key { usage: 0x04, down: true }]);
    assert_eq!(receive(&mut x), Some(frame(60, 1)));
    assert!(x.net_send(&frame(60, 2)));
    bus.device(2, |d| assert_eq!(d.sent, [frame(60, 2)]));
    assert_eq!(x.strays(), 0);
}

/// A notification from the adapter: the header (CDC 1.2 table 66), no
/// data.
fn notification(code: u8, value: u16) -> [u8; 8] {
    let v = value.to_le_bytes();
    [0xa1, code, v[0], v[1], 0, 0, 0, 0]
}

#[test]
fn the_adapter_says_its_link_state_in_notifications() {
    let (mut x, bus) = start(std::vec![net(cdc::Model::Ecm)]);
    // 32 ms at full speed: 2^8 125-microsecond frames.
    bus.device(1, |d| assert_eq!((d.dci, d.interval), (NET_NOTIFY_DCI, 8)));
    // Up until the adapter says otherwise.
    assert!(x.net_link_up());
    // More than the transfers queued: each is queued again once read.
    for i in 0..2 * INTERRUPT_TRBS {
        let up = i % 2 == 1;
        bus.report(1, &notification(0x00, u16::from(up)));
        assert_eq!(x.net_link_up(), up, "notification {i}");
    }
    // Frames still come, and another notification is read and passed over.
    bus.report(1, &notification(0x01, 0));
    bus.receive(1, &frame(60, 1));
    assert_eq!(receive(&mut x), Some(frame(60, 1)));
    assert!(x.net_link_up());
    assert_eq!((x.stats.errors, x.strays()), (0, 0));
    // A packet that begins no notification is counted.
    bus.report(1, &[1, 2, 3]);
    assert!(x.net_link_up());
    assert_eq!(x.stats.errors, 1);
}

#[test]
fn a_failed_notification_transfer_takes_the_link_down() {
    let (mut x, bus) = start(std::vec![net(cdc::Model::Ecm)]);
    bus.complete(1, &[], 4);
    assert!(!x.net_link_up());
    assert_eq!(x.net_mac(), None);
}

/// Looks at the ports until `done` says the changes seen are enough (a
/// device plugged in is set up after its debounce: about 2000 looks at
/// the model's clock, which moves 50 microseconds a reading).
fn settle(x: &mut Xhci<Fake>, done: impl Fn(&[Change]) -> bool) -> Vec<Change> {
    let mut changes = Vec::new();
    for _ in 0..20_000 {
        x.service(|c| changes.push(c));
        if done(&changes) {
            return changes;
        }
    }
    panic!("the ports did not settle: {changes:?}");
}

fn attached(changes: &[Change]) -> bool {
    changes.iter().any(|c| matches!(c, Change::Attached { .. } | Change::Failed { .. }))
}

#[test]
fn an_adapter_unplugged_and_plugged_in_again_is_set_up_again() {
    let (mut x, bus) = start(std::vec![net(cdc::Model::Ecm)]);
    let first = x.net_adapter().expect("the adapter");
    assert_eq!((first.id, first.port, first.mac), (1, 1, MAC));
    // Nothing changed: nothing happens.
    x.service(|c| panic!("{c:?}"));
    bus.unplug(1);
    let changes = settle(&mut x, |c| !c.is_empty());
    assert_eq!(
        changes,
        [Change::Detached {
            path: Path::root(1),
            id: 1,
            kind: "CDC-ECM",
            vendor: 0x1234,
            product: 0x0003,
            slot: 1
        }]
    );
    assert!(changes[0].is_net());
    assert_eq!(x.net_adapter(), None);
    assert!(!x.net_link_up());
    assert!(!x.net_send(&frame(60, 1)));
    assert_eq!(receive(&mut x), None);
    assert_eq!(bus.m.borrow().commands.last(), Some(&TRB_DISABLE_SLOT));
    assert_eq!(bus.m.borrow().enabled, 0);
    assert_eq!(x.ports().next(), Some((1, Port::Empty)));
    // Back: set up as at boot, on the slot given back, as another device.
    bus.plug(net(cdc::Model::Ecm));
    let changes = settle(&mut x, attached);
    assert!(
        matches!(
            changes[..],
            [Change::Attached {
                path: Path { port: 1, route: 0, .. },
                id: 2,
                kind: "CDC-ECM",
                slot: 1,
                ..
            }]
        ),
        "{changes:?}"
    );
    let again = x.net_adapter().expect("the adapter again");
    assert_eq!((again.id, again.mac), (2, MAC));
    bus.device(1, |d| {
        assert_eq!(d.requests, [(0x00, 9, 2), (0x01, 11, 1), (0x21, 0x43, 0x0e)]);
    });
    // Frames each way and notifications, as before.
    let f = frame(70, 3);
    bus.receive(1, &f);
    assert_eq!(receive(&mut x), Some(f));
    assert!(x.net_send(&frame(60, 4)));
    bus.device(1, |d| assert_eq!(d.sent, [frame(60, 4)]));
    bus.report(1, &notification(0x00, 0));
    assert!(!x.net_link_up());
    assert_eq!((x.stats.attached, x.stats.detached, x.stats.errors, x.strays()), (1, 1, 0, 0));
}

#[test]
fn a_device_unplugged_waits_out_no_debounce_and_one_plugged_in_does() {
    let (mut x, bus) = start(std::vec![FakeDevice::new(What::Keyboard, 1)]);
    bus.plug(FakeDevice::new(What::Mouse, 2));
    // Not yet: the connection is debounced before the port is reset.
    x.service(|c| panic!("{c:?}"));
    assert_eq!(x.ports().nth(1).map(|p| matches!(p.1, Port::Debounce { .. })), Some(true));
    let commands = bus.m.borrow().commands.len();
    // Gone before its debounce ended: never set up.
    bus.unplug(2);
    for _ in 0..3000 {
        x.service(|c| panic!("{c:?}"));
    }
    assert_eq!(bus.m.borrow().commands.len(), commands);
    assert_eq!(x.ports().nth(1), Some((2, Port::Empty)));
    // Plugged in for good.
    bus.plug(FakeDevice::new(What::Mouse, 2));
    let changes = settle(&mut x, attached);
    assert!(
        matches!(
            changes[..],
            [Change::Attached { path: Path { port: 2, route: 0, .. }, kind: "mouse", .. }]
        ),
        "{changes:?}"
    );
    assert!(!changes[0].is_net());
    bus.report(2, &[0b001, 1, 2, 0]);
    assert_eq!(poll(&mut x), [hid::Event::Pointer { dx: 1, dy: 2, buttons: 1, dz: 0 }]);
    assert_eq!(
        x.devices().collect::<Vec<_>>(),
        [(Path::root(1), "keyboard"), (Path::root(2), "mouse")]
    );
}

#[test]
fn a_keyboard_unplugged_lets_go_of_its_keys() {
    let (mut x, bus) = start(both());
    bus.report(1, &[0x02, 0, 0x04, 0, 0, 0, 0, 0]);
    assert_eq!(poll(&mut x).len(), 2);
    // A report read off the ring and not yet by `poll` is dropped with it.
    bus.report(1, &[0x02, 0, 0x04, 0x05, 0, 0, 0, 0]);
    assert!(!x.net_link_up());
    bus.unplug(1);
    settle(&mut x, |c| !c.is_empty());
    let released = poll(&mut x);
    assert!(released.contains(&hid::Event::Key { usage: 0x04, down: false }), "{released:?}");
    assert!(released.contains(&hid::Event::Key { usage: 0xe1, down: false }), "{released:?}");
    assert_eq!(released.len(), 2, "{released:?}");
    // The mouse goes on; its unplugging lets go of its buttons too.
    bus.report(2, &[0b001, 0, 0, 0]);
    assert_eq!(poll(&mut x).len(), 1);
    bus.unplug(2);
    settle(&mut x, |c| !c.is_empty());
    assert_eq!(poll(&mut x), [hid::Event::Pointer { dx: 0, dy: 0, buttons: 0, dz: 0 }]);
    assert_eq!(x.devices().count(), 0);
    assert_eq!(x.strays(), 0);
}

#[test]
fn reports_that_come_while_a_device_is_set_up_are_kept() {
    let (mut x, bus) = start(std::vec![FakeDevice::new(What::Keyboard, 1)]);
    let keys = [0x04u8, 0, 0x05, 0];
    bus.m.borrow_mut().inject =
        keys.iter().map(|&k| (1, std::vec![0, 0, k, 0, 0, 0, 0, 0])).collect();
    bus.plug(net(cdc::Model::Ecm).on(2));
    settle(&mut x, attached);
    assert!(bus.m.borrow().inject.is_empty(), "the reports came");
    let events = poll(&mut x);
    assert_eq!(
        events,
        [
            hid::Event::Key { usage: 0x04, down: true },
            hid::Event::Key { usage: 0x04, down: false },
            hid::Event::Key { usage: 0x05, down: true },
            hid::Event::Key { usage: 0x05, down: false },
        ]
    );
    assert_eq!(x.strays(), 0);
    assert_eq!(x.net_adapter().map(|a| (a.id, a.port)), Some((2, 2)));
}

#[test]
fn a_device_that_cannot_be_set_up_gives_its_slot_back_and_waits_to_be_unplugged() {
    let (mut x, bus) = start(std::vec![]);
    let mut broken = FakeDevice::new(What::Mouse, 1);
    broken.stalls = true;
    bus.plug(broken);
    let changes = settle(&mut x, attached);
    assert_eq!(changes, [Change::Failed { path: Path::root(1) }]);
    assert_eq!(bus.m.borrow().commands, [TRB_ENABLE_SLOT, TRB_ADDRESS_DEVICE, TRB_DISABLE_SLOT]);
    assert_eq!(bus.m.borrow().enabled, 0);
    // Not tried again while it stays.
    for _ in 0..3000 {
        x.service(|c| panic!("{c:?}"));
    }
    assert_eq!(bus.m.borrow().commands.len(), 3);
    bus.unplug(1);
    bus.plug(FakeDevice::new(What::Keyboard, 1));
    let changes = settle(&mut x, attached);
    assert!(matches!(
        changes[..],
        [Change::Attached { path: Path { port: 1, route: 0, .. }, kind: "keyboard", slot: 1, .. }]
    ));
    assert_eq!((x.stats.attached, x.stats.failed), (1, 1));
}

#[test]
fn a_device_unplugged_and_plugged_in_between_two_looks_is_another() {
    let (mut x, bus) = start(std::vec![net(cdc::Model::Ecm)]);
    bus.unplug(1);
    bus.plug(net(cdc::Model::Ecm));
    let changes = settle(&mut x, attached);
    assert!(
        matches!(changes[..], [Change::Detached { id: 1, .. }, Change::Attached { id: 2, .. }]),
        "{changes:?}"
    );
    assert_eq!(x.net_adapter().map(|a| a.id), Some(2));
}

#[test]
fn transfers_ended_after_an_unplug_are_not_strays() {
    let (mut x, bus) = start(both());
    bus.unplug(1);
    settle(&mut x, |c| !c.is_empty());
    // The controller ends the keyboard's transfers with an error after
    // its slot was disabled: dropped, not counted.
    {
        let mut m = bus.m.borrow_mut();
        let d = m.devices.iter_mut().find(|d| d.port == 1).unwrap();
        let (at, _) = d.intr.next(&bus.phys).unwrap();
        m.event(
            &bus.phys,
            [at as u32, (at >> 32) as u32, 4 << 24, TRB_TRANSFER_EVENT << 10 | 3 << 16 | 1 << 24],
        );
    }
    assert_eq!(poll(&mut x), []);
    assert_eq!((x.strays(), x.stats.errors, x.event_counts().1), (0, 0, 1));
}

/// Two adapters at once (ROADMAP WF layer 1): each listed with its own
/// id, each frame read from and sent on the adapter named, and one
/// unplugged leaves the other.
#[test]
fn two_adapters_are_driven_apart() {
    let (mut x, bus) = start(std::vec![net(cdc::Model::Ecm), net(cdc::Model::Ncm).on(2)]);
    let none =
        Adapter { id: 0, port: 0, mac: [0; 6], model: cdc::Model::Ecm, link: false, used: false };
    let mut states = [none; 4];
    assert_eq!(x.net_states(&mut states), 2);
    let (a, b) = (states[0], states[1]);
    assert_ne!(a.id, b.id);
    assert_eq!((a.port, a.model, b.port, b.model), (1, cdc::Model::Ecm, 2, cdc::Model::Ncm));
    // No room: as many as fit.
    assert_eq!(x.net_states(&mut states[..1]), 1);

    let mut buf = [0u8; 2048];
    let f = frame(80, 3);
    bus.receive(2, &ntb(&[&f]));
    assert_eq!(x.net_receive_on(Some(a.id), &mut buf), None);
    assert_eq!(x.net_receive_on(Some(b.id), &mut buf).map(|n| buf[..n].to_vec()), Some(f));
    let g = frame(70, 9);
    bus.receive(1, &g);
    assert_eq!(x.net_receive_on(Some(b.id), &mut buf), None);
    assert_eq!(x.net_receive_on(Some(a.id), &mut buf).map(|n| buf[..n].to_vec()), Some(g));

    let h = frame(60, 5);
    assert!(x.net_send_on(Some(a.id), &h));
    bus.device(1, |d| assert_eq!(d.sent, core::slice::from_ref(&h)));
    bus.device(2, |d| assert!(d.sent.is_empty()));
    // An id no adapter has: nothing sent.
    assert!(!x.net_send_on(Some(99), &h));

    bus.unplug(1);
    settle(&mut x, |c| !c.is_empty());
    assert_eq!(x.net_states(&mut states), 1);
    assert_eq!(states[0].id, b.id);
    assert!(!x.net_send_on(Some(a.id), &h));
    assert!(x.net_send_on(Some(b.id), &h));
}

fn line(baud: u32, bits: u8, parity: u8, stop: u8, brk: bool) -> serial::Line {
    serial::Line { baud, bits, parity, stop, brk }
}

fn serial_receive(x: &mut Xhci<Fake>, id: u32) -> (Vec<u8>, serial::Received) {
    let mut buf = [0u8; 1024];
    let r = x.serial_receive(id, &mut buf).expect("the adapter");
    (buf[..r.len].to_vec(), r)
}

#[test]
fn a_cdc_acm_function_is_set_up_and_carries_its_requests_bytes_and_state() {
    let (mut x, bus) = start(std::vec![FakeDevice::new(What::Acm, 1)]);
    let mut ports =
        [serial::Info { id: 0, port: 0, model: serial::Model::Acm, vendor: 0, product: 0 }; 2];
    assert_eq!(x.serial_ports(&mut ports), 1);
    assert_eq!(
        ports[0],
        serial::Info { id: 1, port: 1, model: serial::Model::Acm, vendor: 0x1234, product: 0x0004 }
    );
    // Configuration 1, the lines off.
    bus.device(1, |d| assert_eq!(d.requests, [(0x00, 9, 1), (0x21, 0x22, 0)]));
    // 115200 8N1: SET_LINE_CODING with its seven bytes.
    x.serial_line(1, &line(115_200, 8, 0, 0, false)).expect("line coding");
    bus.device(1, |d| {
        assert_eq!(d.requests.last(), Some(&(0x21, 0x20, 0)));
        assert_eq!(d.data_out.last().map(Vec::as_slice), Some(&[0x00, 0xc2, 0x01, 0, 0, 0, 8][..]));
    });
    // A break on: SEND_BREAK for as long as it is not ended.
    x.serial_line(1, &line(115_200, 8, 0, 0, true)).expect("break");
    bus.device(1, |d| assert_eq!(d.requests.last(), Some(&(0x21, 0x23, 0xffff))));
    x.serial_line(1, &line(115_200, 8, 0, 0, false)).expect("break off");
    bus.device(1, |d| assert_eq!(d.requests.last(), Some(&(0x21, 0x23, 0))));
    // Nine data bits: no request at all.
    let before = bus.device(1, |d| d.requests.len());
    assert_eq!(x.serial_line(1, &line(9600, 9, 0, 0, false)), Err(serial::Failure::Unsupported));
    assert_eq!(bus.device(1, |d| d.requests.len()), before);
    // DTR and RTS.
    x.serial_modem(1, true, true).expect("lines");
    bus.device(1, |d| assert_eq!(d.requests.last(), Some(&(0x21, 0x22, 3))));
    // Bytes each way.
    bus.receive(1, b"hello");
    let (got, r) = serial_receive(&mut x, 1);
    assert_eq!(got, b"hello");
    assert_eq!((r.errors, r.ring), (0, false));
    assert_eq!(x.serial_send(1, b"world"), Ok(5));
    bus.device(1, |d| assert_eq!(d.sent, [b"world".to_vec()]));
    assert_eq!(x.serial_tx_idle(1), Ok(true));
    // SERIAL_STATE: DCD, DSR and an overrun; CTS taken as on.
    bus.report(1, &[0xa1, 0x20, 0, 0, 0, 0, 2, 0, 0x43, 0]);
    let (got, r) = serial_receive(&mut x, 1);
    assert!(got.is_empty());
    assert_eq!(r.lines, serial::DCD | serial::DSR | serial::CTS);
    assert_eq!(r.errors, serial::OVERRUN);
    // The errors are said once.
    assert_eq!(serial_receive(&mut x, 1).1.errors, 0);
    // Unplugged: every request says gone.
    bus.unplug(1);
    let changes = settle(&mut x, |c| !c.is_empty());
    assert!(changes[0].is_serial() && !changes[0].is_net(), "{changes:?}");
    assert_eq!(x.serial_ports(&mut ports), 0);
    assert_eq!(x.serial_send(1, b"x"), Err(serial::Failure::Gone));
    assert_eq!(x.serial_line(1, &line(9600, 8, 0, 0, false)), Err(serial::Failure::Gone));
    assert_eq!(x.stats.errors, 0);
}

#[test]
fn an_ftdi_chip_gets_its_vendor_requests_and_its_status_bytes_are_taken_off() {
    let (mut x, bus) = start(std::vec![FakeDevice::new(What::Ftdi, 1)]);
    let mut ports =
        [serial::Info { id: 0, port: 0, model: serial::Model::Acm, vendor: 0, product: 0 }; 2];
    assert_eq!(x.serial_ports(&mut ports), 1);
    assert_eq!(
        ports[0],
        serial::Info {
            id: 1,
            port: 1,
            model: serial::Model::Ftdi,
            vendor: 0x0403,
            product: 0x6001
        }
    );
    // Reset, the lines off, no flow control, a 16 ms latency timer.
    bus.device(1, |d| {
        assert_eq!(
            d.requests,
            [(0x00, 9, 1), (0x40, 0, 0), (0x40, 1, 0x0300), (0x40, 2, 0), (0x40, 9, 16)]
        );
    });
    // 9600 7E2: the divisor 312.5, then the data format.
    x.serial_line(1, &line(9600, 7, 2, 2, false)).expect("line");
    bus.device(1, |d| {
        let n = d.requests.len();
        assert_eq!(d.requests[n - 2..], [(0x40, 3, 0x4138), (0x40, 4, 7 | 2 << 8 | 2 << 11)]);
    });
    // A rate no divisor comes near and 1.5 stop bits: nothing sent.
    let before = bus.device(1, |d| d.requests.len());
    assert_eq!(x.serial_line(1, &line(100, 8, 0, 0, false)), Err(serial::Failure::Unsupported));
    assert_eq!(x.serial_line(1, &line(9600, 8, 0, 1, false)), Err(serial::Failure::Unsupported));
    assert_eq!(bus.device(1, |d| d.requests.len()), before);
    // DTR on, RTS off.
    x.serial_modem(1, true, false).expect("lines");
    bus.device(1, |d| assert_eq!(d.requests.last(), Some(&(0x40, 1, 0x0301))));
    // Two packets in one transfer: each starts with the two status bytes
    // (CTS and DSR, the transmitter empty); a framing error on the second.
    let mut t = std::vec![0x31, 0x60];
    t.extend_from_slice(&[b'a'; NET_MPS - 2]);
    t.extend_from_slice(&[0x31, 0x68, b'b', b'c']);
    bus.receive(1, &t);
    let (got, r) = serial_receive(&mut x, 1);
    let mut want = std::vec![b'a'; NET_MPS - 2];
    want.extend_from_slice(b"bc");
    assert_eq!(got, want);
    assert_eq!(r.lines, serial::CTS | serial::DSR);
    assert_eq!(r.errors, serial::FRAMING);
    // A status packet alone: no bytes, the lines now DCD too.
    bus.receive(1, &[0xb1, 0x60]);
    let (got, r) = serial_receive(&mut x, 1);
    assert!(got.is_empty());
    assert_eq!(r.lines, serial::CTS | serial::DSR | serial::DCD);
    // Bytes out go as they are.
    assert_eq!(x.serial_send(1, b"ping"), Ok(4));
    bus.device(1, |d| assert_eq!(d.sent, [b"ping".to_vec()]));
    // Purging: the chip's own buffers too.
    x.serial_purge(1, true, true).expect("purge");
    bus.device(1, |d| {
        let n = d.requests.len();
        assert_eq!(d.requests[n - 2..], [(0x40, 0, 1), (0x40, 0, 2)]);
    });
    bus.unplug(1);
    let changes = settle(&mut x, |c| !c.is_empty());
    assert!(changes[0].is_serial(), "{changes:?}");
    assert_eq!(x.serial_modem(1, false, false), Err(serial::Failure::Gone));
    assert_eq!(x.stats.errors, 0);
}

/// A stick through the driver: each transfer started, then polled.
struct UsbPipe<'a> {
    x: &'a mut Xhci<Fake>,
    id: u32,
}

impl storage::Pipe for UsbPipe<'_> {
    fn max_transfer(&self) -> usize {
        MSC_WINDOW
    }
    fn send(&mut self, data: &[u8]) -> Result<(), storage::Fail> {
        self.x.storage_start(self.id, Some(data), data.len())?;
        self.x.storage_poll(self.id, &mut []).expect("the model completes at once").map(|_| ())
    }
    fn receive(&mut self, buf: &mut [u8]) -> Result<usize, storage::Fail> {
        self.x.storage_start(self.id, None, buf.len())?;
        self.x.storage_poll(self.id, buf).expect("the model completes at once")
    }
    fn clear_halt(&mut self, out: bool) -> Result<(), storage::Fail> {
        self.x.storage_clear_halt(self.id, out)
    }
    fn reset(&mut self) -> Result<(), storage::Fail> {
        self.x.storage_reset(self.id)
    }
}

#[test]
fn a_usb_stick_is_set_up_read_and_written_through_its_bulk_endpoints() {
    let (mut x, bus) =
        start(std::vec![FakeDevice::new(What::Keyboard, 1), FakeDevice::new(What::Storage, 2)]);
    let mut ids = [0u32; 4];
    assert_eq!(x.storage_ids(&mut ids), 1);
    let id = ids[0];
    assert_eq!(x.storage_device(id), Some((Path::root(2), 0x1234, 0x0006, 1)));
    let (seen, lost) = x.seen();
    let seen: Vec<Seen> = seen.copied().collect();
    assert_eq!(lost, 0);
    assert_eq!(seen.len(), 2);
    assert_eq!(
        (seen[1].port, seen[1].kind, seen[1].interfaces[0]),
        (Path::root(2), Some("mass storage"), (8, 6, 0x50))
    );
    // SET_CONFIGURATION 1.
    assert!(bus.device(2, |d| d.requests.contains(&(0x00, 9, 1))));
    let mut bot = storage::Bot::default();
    let mut p = UsbPipe { x: &mut x, id };
    let info = bot.open(&mut p, |_| true).unwrap();
    assert_eq!(info.blocks, STICK_BLOCKS as u64);
    // 80 blocks: more than one window.
    let data: Vec<u8> = (0..80 * 512).map(|i| (i % 251) as u8).collect();
    bot.write(&mut p, &info, 7, &data).unwrap();
    let mut back = std::vec![0u8; data.len()];
    bot.read(&mut p, &info, 7, &mut back).unwrap();
    assert_eq!(back, data);
    bot.sync(&mut p).unwrap();
    bus.device(2, |d| {
        assert_eq!(d.stick.as_ref().unwrap().disk[7 * 512..87 * 512], data[..]);
    });
    // A stalled data phase: the controller's endpoint and the device's
    // halt both cleared, the next command read.
    bus.m
        .borrow_mut()
        .devices
        .iter_mut()
        .find(|d| d.port == 2)
        .unwrap()
        .stick
        .as_mut()
        .unwrap()
        .faults
        .stall_data_in = true;
    let mut p = UsbPipe { x: &mut x, id };
    assert!(matches!(
        bot.read(&mut p, &info, 0, &mut [0u8; 512]),
        Err(storage::Error::Check(Some(_)))
    ));
    bot.read(&mut p, &info, 7, &mut back[..512]).unwrap();
    assert_eq!(back[..512], data[..512]);
    // A phase error: reset recovery, the stick read again.
    bus.m
        .borrow_mut()
        .devices
        .iter_mut()
        .find(|d| d.port == 2)
        .unwrap()
        .stick
        .as_mut()
        .unwrap()
        .faults
        .phase_error = true;
    assert_eq!(bot.read(&mut p, &info, 0, &mut [0u8; 512]), Err(storage::Error::Phase));
    bot.read(&mut p, &info, 7, &mut back[..512]).unwrap();
    bus.device(2, |d| assert_eq!(d.stick.as_ref().unwrap().resets, 1));
    // The keyboard still works beside it, and the stick is still in use.
    assert_eq!(x.storage_ids(&mut ids), 1);
}

/// Services the controller until no port waits on a time (the devices
/// behind hubs set up); the changes.
fn settle_hubs(x: &mut Xhci<Fake>) -> Vec<Change> {
    let mut changes = Vec::new();
    for _ in 0..50_000 {
        let _ = x.service(|c| changes.push(c));
        if !x.settling() {
            return changes;
        }
    }
    panic!("the hubs did not settle: {changes:?}");
}

fn hub_state<T>(bus: &Bus, at: impl Into<Loc>, f: impl FnOnce(&FakeHub) -> T) -> T {
    bus.device(at, |d| f(d.hub.as_ref().unwrap()))
}

#[test]
fn a_hub_and_the_devices_behind_it_are_set_up() {
    let (mut x, bus) = start(std::vec![
        FakeDevice::new(What::Hub, 1),
        FakeDevice::new(What::Keyboard, 1).at(at(1, &[1])),
        FakeDevice::new(What::Mouse, 1).at(at(1, &[3])),
    ]);
    // At start the hub alone, its ports powered.
    assert_eq!(x.devices().collect::<Vec<_>>(), [(Path::root(1), "hub")]);
    bus.device(1, |d| {
        let power: Vec<_> = (1..=4).map(|p| (0x23, 3, hub::PORT_POWER, p)).collect();
        let sent: Vec<_> = d.requests.iter().filter(|r| r.0 == 0x23 && r.1 == 3).collect();
        assert_eq!(sent.len(), power.len(), "{:?}", d.requests);
    });
    hub_state(&bus, 1, |h| {
        assert_eq!(
            h.powered,
            [
                true, true, true, true, false, false, false, false, false, false, false, false,
                false, false, false
            ]
        );
        // The slot made a hub's: Hub, 4 ports; a full-speed hub has no TT.
        assert_eq!(h.slot_ctx, Some((true, 4, 0)));
    });
    // Its ports read once their power is good: both devices set up, one
    // port reset at a time (the model checks).
    let changes = settle_hubs(&mut x);
    assert_eq!(changes.len(), 2, "{changes:?}");
    let kb = Path { controller: 0, port: 1, route: 0x1 };
    let mouse = Path { controller: 0, port: 1, route: 0x3 };
    assert!(matches!(changes[0], Change::Attached { path, kind: "keyboard", .. } if path == kb));
    assert!(matches!(changes[1], Change::Attached { path, kind: "mouse", .. } if path == mouse));
    assert_eq!(std::format!("{kb}"), "1.1");
    hub_state(&bus, 1, |h| assert_eq!(h.resets[..4], [1, 0, 1, 0]));
    // Addressed through the hub: route string, root port, no TT.
    bus.device(at(1, &[1]), |d| assert_eq!(d.slot_ctx, Some((0x1, SPEED_FULL, 1, 0, 0))));
    bus.device(at(1, &[3]), |d| assert_eq!(d.slot_ctx, Some((0x3, SPEED_FULL, 1, 0, 0))));
    // And read as on a root port.
    bus.report(at(1, &[1]), &[0, 0, 0x04, 0, 0, 0, 0, 0]);
    bus.report(at(1, &[3]), &[0b001, 1, 2, 0]);
    let events = poll(&mut x);
    assert!(events.contains(&hid::Event::Key { usage: 0x04, down: true }), "{events:?}");
    assert!(events.contains(&hid::Event::Pointer { dx: 1, dy: 2, buttons: 1, dz: 0 }));
    // The hardware report's list has the hub and both behind it.
    let (seen, _) = x.seen();
    let seen: Vec<_> = seen.map(|s| (std::format!("{}", s.port), s.kind)).collect();
    assert_eq!(
        seen,
        [
            ("1".into(), Some("hub")),
            ("1.1".into(), Some("keyboard")),
            ("1.3".into(), Some("mouse"))
        ]
    );
    // Nothing changes: nothing happens.
    for _ in 0..100 {
        let _ = x.service(|c| panic!("{c:?}"));
    }
    assert_eq!(x.strays(), 0);
}

#[test]
fn devices_behind_a_high_speed_hub_use_its_transaction_translator() {
    let (mut x, bus) = start(std::vec![
        FakeDevice::new(What::Hub, 2).speed(SPEED_HIGH),
        FakeDevice::new(What::Keyboard, 2).at(at(2, &[2])),
        FakeDevice::new(What::Storage, 2).at(at(2, &[3])).speed(SPEED_HIGH),
    ]);
    let changes = settle_hubs(&mut x);
    assert_eq!(changes.len(), 2, "{changes:?}");
    let hub_slot = bus.device(2, |d| d.slot);
    // TT think time from the descriptor (01) in the hub's slot context.
    hub_state(&bus, 2, |h| assert_eq!(h.slot_ctx, Some((true, 4, 1))));
    // The full-speed keyboard through the hub's TT on its port; the
    // high-speed stick needs none.
    bus.device(at(2, &[2]), |d| assert_eq!(d.slot_ctx, Some((0x2, SPEED_FULL, 2, hub_slot, 2))));
    bus.device(at(2, &[3]), |d| assert_eq!(d.slot_ctx, Some((0x3, SPEED_HIGH, 2, 0, 0))));
    let mut ids = [0; 4];
    assert_eq!(x.storage_ids(&mut ids), 1);
    assert_eq!(
        x.storage_device(ids[0]).map(|d| d.0),
        Some(Path { controller: 0, port: 2, route: 3 })
    );
}

#[test]
fn two_hubs_nested() {
    // A high-speed hub on port 1, a full-speed hub on its port 2, a
    // keyboard and an adapter behind that.
    let (mut x, bus) = start(std::vec![
        FakeDevice::new(What::Hub, 1).speed(SPEED_HIGH),
        FakeDevice::new(What::Hub, 1).at(at(1, &[2])),
        FakeDevice::new(What::Keyboard, 1).at(at(1, &[2, 3])),
        net(cdc::Model::Ecm).at(at(1, &[2, 1])),
    ]);
    let changes = settle_hubs(&mut x);
    assert_eq!(changes.len(), 3, "{changes:?}");
    let outer = bus.device(1, |d| d.slot);
    // The inner hub (full speed) through the outer's TT on port 2, and so
    // its devices too.
    bus.device(at(1, &[2]), |d| assert_eq!(d.slot_ctx, Some((0x2, SPEED_FULL, 1, outer, 2))));
    bus.device(at(1, &[2, 3]), |d| assert_eq!(d.slot_ctx, Some((0x32, SPEED_FULL, 1, outer, 2))));
    bus.device(at(1, &[2, 1]), |d| assert_eq!(d.slot_ctx, Some((0x12, SPEED_FULL, 1, outer, 2))));
    let kb = x.devices().find(|d| d.1 == "keyboard").unwrap().0;
    assert_eq!(std::format!("{kb}"), "1.2.3");
    // A USB 2.0 hub gets no SET_HUB_DEPTH.
    hub_state(&bus, at(1, &[2]), |h| assert_eq!(h.depth, None));
    // Frames each way through both hubs.
    let f = frame(70, 3);
    bus.receive(at(1, &[2, 1]), &f);
    assert_eq!(receive(&mut x), Some(f));
    assert!(x.net_send(&frame(60, 4)));
    bus.device(at(1, &[2, 1]), |d| assert_eq!(d.sent, [frame(60, 4)]));
    bus.report(at(1, &[2, 3]), &[0, 0, 0x05, 0, 0, 0, 0, 0]);
    assert_eq!(poll(&mut x), [hid::Event::Key { usage: 0x05, down: true }]);
    assert_eq!(x.strays(), 0);
}

#[test]
fn a_device_plugged_in_and_unplugged_behind_a_hub() {
    let (mut x, bus) = start(std::vec![FakeDevice::new(What::Hub, 1)]);
    assert!(settle_hubs(&mut x).is_empty());
    bus.plug(FakeDevice::new(What::Keyboard, 1).at(at(1, &[4])));
    let changes = settle(&mut x, attached);
    let kb = Path { controller: 0, port: 1, route: 4 };
    assert!(matches!(changes[..], [Change::Attached { path, kind: "keyboard", .. }] if path == kb));
    hub_state(&bus, 1, |h| assert_eq!(h.resets[3], 1));
    bus.report(at(1, &[4]), &[0x02, 0, 0x04, 0, 0, 0, 0, 0]);
    assert_eq!(poll(&mut x).len(), 2);
    // Unplugged: torn down as on a root port, its keys let go of.
    bus.unplug(at(1, &[4]));
    let changes = settle(&mut x, |c| !c.is_empty());
    assert!(matches!(changes[..], [Change::Detached { path, kind: "keyboard", .. }] if path == kb));
    let released = poll(&mut x);
    assert_eq!(released.len(), 2, "{released:?}");
    assert_eq!(x.devices().collect::<Vec<_>>(), [(Path::root(1), "hub")]);
    assert_eq!(bus.m.borrow().commands.last(), Some(&TRB_DISABLE_SLOT));
    // In again: set up again, as another device.
    bus.plug(FakeDevice::new(What::Mouse, 1).at(at(1, &[4])));
    let changes = settle(&mut x, attached);
    assert!(matches!(changes[..], [Change::Attached { kind: "mouse", id: 3, .. }]), "{changes:?}");
    assert_eq!(x.strays(), 0);
}

#[test]
fn a_hub_unplugged_takes_its_devices_with_it() {
    let (mut x, bus) = start(std::vec![
        FakeDevice::new(What::Keyboard, 2),
        FakeDevice::new(What::Hub, 1),
        FakeDevice::new(What::Hub, 1).at(at(1, &[1])),
        FakeDevice::new(What::Mouse, 1).at(at(1, &[1, 2])),
        FakeDevice::new(What::Storage, 1).at(at(1, &[3])),
    ]);
    assert_eq!(settle_hubs(&mut x).len(), 3);
    assert_eq!(bus.m.borrow().enabled.count_ones(), 5);
    bus.unplug(1);
    let changes = settle(&mut x, |c| c.len() >= 4);
    // The deepest first: no slot is disabled above one still enabled.
    let gone: Vec<_> = changes
        .iter()
        .map(|c| match c {
            Change::Detached { path, kind, .. } => (std::format!("{path}"), *kind),
            c => panic!("{c:?}"),
        })
        .collect();
    assert_eq!(
        gone,
        [
            ("1.1.2".into(), "mouse"),
            ("1.1".into(), "hub"),
            ("1.3".into(), "mass storage"),
            ("1".into(), "hub")
        ]
    );
    // Only the keyboard's slot is left.
    assert_eq!(bus.m.borrow().enabled.count_ones(), 1);
    assert_eq!(x.devices().collect::<Vec<_>>(), [(Path::root(2), "keyboard")]);
    assert_eq!(x.storage_ids(&mut [0; 4]), 0);
    assert_eq!(x.stats.detached, 4);
}

#[test]
fn a_superspeed_hub_gets_its_depth_and_its_devices_need_no_reset() {
    let (mut x, bus) = start(std::vec![
        FakeDevice::new(What::Hub, 4).speed(SPEED_SUPER),
        FakeDevice::new(What::Storage, 4).at(at(4, &[1])).speed(SPEED_SUPER),
    ]);
    assert_eq!(settle_hubs(&mut x).len(), 1);
    hub_state(&bus, 4, |h| {
        assert_eq!(h.depth, Some(0));
        assert_eq!(h.slot_ctx, Some((true, 4, 0)));
        // Its port enabled itself as its link trained.
        assert_eq!(h.resets[0], 0);
    });
    bus.device(at(4, &[1]), |d| assert_eq!(d.slot_ctx, Some((0x1, SPEED_SUPER, 4, 0, 0))));
}

#[test]
fn a_hub_that_stops_answering_is_no_longer_used() {
    let (mut x, bus) = start(std::vec![FakeDevice::new(What::Hub, 1)]);
    settle_hubs(&mut x);
    bus.m.borrow_mut().devices[0].stalls = true;
    bus.plug(FakeDevice::new(What::Keyboard, 1).at(at(1, &[2])));
    for _ in 0..100 {
        let _ = x.service(|c| panic!("{c:?}"));
    }
    // Marked so, and not looked at again (the state dump says it).
    assert_eq!(x.device_list().map(|d| d.6).collect::<Vec<_>>(), [false]);
    assert_eq!(x.stats.errors, 1);
}

#[test]
fn ports_step_through_debounce_reset_and_set_up() {
    let seen = |connected, changed, enabled| Observed { connected, changed, enabled, speed: 1 };
    let ms = MS;
    // Plugged in: debounced 100 ms, then reset (unless another reset is
    // under way), enabled 10 ms after: set up.
    let (s, gone, a) = step(Port::Empty, seen(true, true, false), 0, true);
    assert_eq!((s, gone, a), (Port::Debounce { since: 0 }, None, Step::Plugged));
    assert_eq!(step(s, seen(true, false, false), 50 * ms, true).2, Step::Nothing);
    assert_eq!(step(s, seen(true, false, false), 100 * ms, false), (s, None, Step::Nothing));
    let (s, _, a) = step(s, seen(true, false, false), 100 * ms, true);
    assert_eq!((s, a), (Port::Resetting { since: 100 * ms }, Step::Reset));
    assert_eq!(due(s, 100 * ms), Some(110 * ms));
    assert_eq!(step(s, seen(true, false, true), 105 * ms, true).2, Step::Nothing);
    assert_eq!(step(s, seen(true, false, true), 110 * ms, true).2, Step::Attach);
    // A reset that never completes.
    assert_eq!(
        step(s, seen(true, false, false), 700 * ms, true),
        (Port::Failed, None, Step::ResetTimeout)
    );
    // A device in use whose connection changed: gone, and the new one
    // debounced.
    let (s, gone, a) = step(Port::Device(3), seen(true, true, true), 900 * ms, true);
    assert_eq!(
        (s, gone, a),
        (Port::Debounce { since: 900 * ms }, Some(Port::Device(3)), Step::Plugged)
    );
    // Unplugged.
    assert_eq!(
        step(Port::Device(3), seen(false, true, false), 0, true),
        (Port::Empty, Some(Port::Device(3)), Step::Nothing)
    );
    // A USB 3 port that enabled itself: set up with no reset.
    assert_eq!(
        step(Port::Debounce { since: 0 }, seen(true, false, true), 100 * ms, true).2,
        Step::Attach
    );
}

#[test]
fn paths_name_the_controller_the_root_port_and_the_hubs() {
    assert_eq!(std::format!("{}", Path::root(3)), "3");
    let p = Path { controller: 1, port: 2, route: 0x31 };
    assert_eq!(std::format!("{p}"), "1-2.1.3");
    assert_eq!(p.tier(), 2);
    assert_eq!(Path::root(1).below(4), Some(Path { controller: 0, port: 1, route: 4 }));
    assert_eq!(Path { controller: 0, port: 1, route: 0x1_1111 }.below(1), None);
}

#[test]
fn a_second_controller_s_devices_carry_its_number() {
    let (fake, m) = Fake::new(std::vec![FakeDevice::new(What::Keyboard, 1)]);
    let phys = fake.phys.clone();
    let x = Xhci::start_as(fake, REGS_LEN, 1).expect("start");
    let _bus = Bus { m, phys };
    assert_eq!(std::format!("{}", x.devices().next().unwrap().0), "1-1");
    assert_eq!(x.device_list().next().map(|d| d.1), Some(1 << 16 | 1));
}

#[test]
fn the_interrupter_is_enabled_and_acknowledged() {
    let (mut x, bus) = start(both());
    assert!(!x.interrupts());
    assert_eq!(bus.m.borrow().usbcmd & CMD_INTE, 0, "polled until asked");
    x.enable_interrupts();
    {
        let m = bus.m.borrow();
        assert_eq!(
            (m.iman & IMAN_IE, m.imod, m.usbcmd & CMD_INTE),
            (IMAN_IE, MODERATION, CMD_INTE)
        );
    }
    assert!(x.interrupts());
    // An event waits until it is read.
    assert!(!x.events_waiting());
    bus.report(1, &[0, 0, 0x04, 0, 0, 0, 0, 0]);
    assert!(x.events_waiting());
    bus.m.borrow_mut().iman |= IMAN_IP;
    x.acknowledge();
    {
        let m = bus.m.borrow();
        assert_eq!(m.iman, IMAN_IE, "IP cleared, IE kept");
        assert_ne!(m.sts_cleared & STS_EINT, 0);
    }
    let _ = x.service(|c| panic!("{c:?}"));
    assert_eq!(x.take_activity(), ACTIVITY_HID);
    assert_eq!(x.take_activity(), 0);
    assert!(!x.events_waiting());
    assert_eq!(poll(&mut x), [hid::Event::Key { usage: 0x04, down: true }]);
}
