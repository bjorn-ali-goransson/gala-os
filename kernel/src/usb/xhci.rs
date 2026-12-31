//! An xHCI USB host controller (the eXtensible Host Controller Interface
//! specification, revision 1.2; USB 2.0 chapter 9 for the requests; see
//! THIRD_PARTY.md): the devices on its root ports at boot, each set up
//! through its first HID interface (a keyboard in the boot protocol, a
//! mouse in the report protocol as its report descriptor describes it),
//! then read through that interface's interrupt IN endpoint; or, with no
//! HID interface in any of its configurations, through a CDC-ECM or
//! CDC-NCM Ethernet function (`cdc`): its two bulk endpoints, and its
//! communications interface's interrupt IN endpoint for the link state.
//!
//! Polled: no interrupter is enabled; `Xhci::poll` and the network calls
//! read the event ring (`drain`), which stashes the HID devices' events
//! for `poll` and keeps the Ethernet function's itself. One command
//! ring, one event ring (one segment), a transfer ring for each device's
//! endpoint 0 and one for each other endpoint it uses, each a page of
//! 256 TRBs ending in a Link TRB back to the start. Control transfers
//! move at most `DATA_LEN` bytes, either way. Devices come and go: the
//! root ports are looked at by `Xhci::service` (a device plugged in is
//! debounced, its port reset and the device set up as at boot; one
//! unplugged has its slot disabled and its memory freed), and the events
//! a command's wait passes over are set aside for `drain` rather than
//! dropped, so a device set up while others are in use loses none of
//! theirs. Limits: root ports only (no hubs), the first HID interface (or
//! Ethernet function) of a device, one Ethernet function in use, the
//! default port speed IDs. Design: docs/ARCHITECTURE.md, "USB".
//!
//! The driver is generic over `hw::Platform` so that its logic runs on
//! the host against a model of a controller (`tests`).

use super::{cdc, hid, hub, serial, storage, touch};
use crate::disk::hw::{self, MS, Mem, Platform, SECOND};

// Capability registers.
const CAPLENGTH: usize = 0x00;
const HCSPARAMS1: usize = 0x04;
const HCSPARAMS2: usize = 0x08;
const HCCPARAMS1: usize = 0x10;
const DBOFF: usize = 0x14;
const RTSOFF: usize = 0x18;

// Operational registers (from CAPLENGTH).
const USBCMD: usize = 0x00;
const USBSTS: usize = 0x04;
const PAGESIZE: usize = 0x08;
const CRCR: usize = 0x18;
const DCBAAP: usize = 0x30;
const CONFIG: usize = 0x38;
const PORTSC: usize = 0x400;

const CMD_RS: u32 = 1 << 0;
const CMD_HCRST: u32 = 1 << 1;
/// Interrupter Enable: the interrupters' interrupts reach the system.
const CMD_INTE: u32 = 1 << 2;
const STS_HCH: u32 = 1 << 0;
/// Event Interrupt (write 1 to clear): an interrupter's IP was set.
const STS_EINT: u32 = 1 << 3;
const STS_CNR: u32 = 1 << 11;

const PORT_CCS: u32 = 1 << 0;
const PORT_PED: u32 = 1 << 1;
const PORT_PR: u32 = 1 << 4;
const PORT_PP: u32 = 1 << 9;
/// Connect Status Change: a device came or went since it was cleared.
const PORT_CSC: u32 = 1 << 17;
const PORT_PRC: u32 = 1 << 21;
/// The change bits (write 1 to clear).
const PORT_CHANGES: u32 = 0x7f << 17;
/// The bits a write must give back as read: power, indicator, wake
/// enables. The others are either write-1-to-clear (PED: writing it back
/// would disable the port) or act when written.
const PORT_PRESERVE: u32 = PORT_PP | 3 << 14 | 7 << 25;

// Interrupter 0 (runtime registers + 0x20; xHCI 1.2, 5.5.2).
const IR0: usize = 0x20;
const IMAN: usize = 0x00;
const IMOD: usize = 0x04;
/// IMAN's Interrupt Pending (write 1 to clear) and Interrupt Enable.
const IMAN_IP: u32 = 1 << 0;
const IMAN_IE: u32 = 1 << 1;
/// The moderation interval, in 250 ns units: at most an interrupt a
/// millisecond (the specification's reset value, 4000).
pub const MODERATION: u32 = 4000;
const ERSTSZ: usize = 0x08;
const ERSTBA: usize = 0x10;
const ERDP: usize = 0x18;
const ERDP_EHB: u64 = 1 << 3;

// TRB types.
const TRB_NORMAL: u32 = 1;
const TRB_SETUP: u32 = 2;
const TRB_DATA: u32 = 3;
const TRB_STATUS: u32 = 4;
const TRB_LINK: u32 = 6;
const TRB_ENABLE_SLOT: u32 = 9;
const TRB_DISABLE_SLOT: u32 = 10;
const TRB_ADDRESS_DEVICE: u32 = 11;
const TRB_CONFIGURE_ENDPOINT: u32 = 12;
const TRB_EVALUATE_CONTEXT: u32 = 13;
const TRB_RESET_ENDPOINT: u32 = 14;
const TRB_SET_TR_DEQUEUE: u32 = 16;
const TRB_TRANSFER_EVENT: u32 = 32;
const TRB_COMMAND_COMPLETION: u32 = 33;
const TRB_PORT_STATUS_CHANGE: u32 = 34;

const TRB_CYCLE: u32 = 1 << 0;
const TRB_TC: u32 = 1 << 1;
const TRB_ISP: u32 = 1 << 2;
const TRB_IOC: u32 = 1 << 5;
const TRB_IDT: u32 = 1 << 6;
const TRB_DIR_IN: u32 = 1 << 16;

const CC_SUCCESS: u8 = 1;
const CC_STALL: u8 = 6;
const CC_SHORT_PACKET: u8 = 13;
const TRB_STOP_ENDPOINT: u32 = 15;

const PAGE: usize = 4096;
/// TRBs in a ring (a page), the last a Link TRB.
const RING_TRBS: usize = PAGE / 16;
/// Devices this driver keeps (the slots it enables), hubs among them.
pub const MAX_DEVICES: usize = 16;
/// The most scratchpad buffers accepted (each a page).
const MAX_SCRATCHPADS: u32 = 256;

// A device's buffer (a page): the interrupt transfers' slices first,
// the data of control transfers in its second half.
const SLICE: usize = 64;
const INTERRUPT_TRBS: usize = 16;
const DATA_AT: usize = PAGE / 2;
pub const DATA_LEN: usize = PAGE / 2;

/// An Ethernet function's transfers: slots of a frame (ECM) or a block
/// (NCM) each, received and sent.
const NET_SLOT: usize = 2048;
const NET_SLOTS: usize = 8;
/// A serial adapter's transfers: slots each way (a page's worth), each
/// a transfer of up to `SER_SLOT` bytes.
const SER_SLOT: usize = 512;
const SER_SLOTS: usize = 8;
/// A stick's bounce buffer: 64 KiB, of which a 32 KiB window that does
/// not cross a 64 KiB boundary (a TRB's buffer may not: xHCI 1.2,
/// 6.4.1) carries every phase of a command, one TRB each.
const MSC_BUF: usize = 64 * 1024;
pub const MSC_WINDOW: usize = 32 * 1024;
/// The devices seen (set up or not) the hardware report lists.
pub const SEEN: usize = 16;
/// HID transfer events read by `drain` and not yet by `poll`.
const PENDING: usize = MAX_DEVICES * INTERRUPT_TRBS;
/// Events a command's or a control transfer's wait passed over, kept for
/// `drain` (an event ring's worth).
const DEFERRED: usize = RING_TRBS;
/// Root ports the driver follows (`Xhci::service`).
pub const MAX_PORTS: usize = 32;
/// A connection is debounced this long before its port is reset (USB
/// 2.0, 7.1.7.3: TATTDB).
const DEBOUNCE: u64 = 100 * MS;
/// The reset recovery time before a reset port's device is addressed
/// (USB 2.0, 7.1.7.5: TRSTRCY).
const RESET_RECOVERY: u64 = 10 * MS;
/// How long a port reset may take before the device is given up.
const RESET_TIMEOUT: u64 = 500 * MS;
/// Key and button releases a device unplugged leaves for `poll`: every
/// modifier and key of a boot keyboard.
const RELEASES: usize = 16;

// Port speed IDs (the default Protocol Speed ID mapping).
const SPEED_FULL: u32 = 1;
const SPEED_LOW: u32 = 2;
const SPEED_HIGH: u32 = 3;
const SPEED_SUPER: u32 = 4;

/// Why the controller, or one device on it, is not used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The controller kept a bit set (or clear) past its timeout.
    Timeout(&'static str),
    NoMemory,
    /// Memory above 4 GiB for a controller that cannot address it.
    Above4G,
    PageSize(u32),
    Scratchpads(u32),
    /// A command's completion code.
    Command(u32, u8),
    /// A transfer's completion code.
    Transfer(u8),
    /// No event for a command or transfer within a second.
    NoEvent(&'static str),
    /// A descriptor that does not say what it should.
    Descriptor(&'static str),
    /// No interface this driver reads.
    NoInterface,
    NoSlot,
    /// A hub below five others: its devices' route strings would need a
    /// sixth tier (xHCI 1.2, 8.9; USB 2.0 4.1.1).
    TooDeep,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Timeout(what) => write!(f, "timed out waiting for {what}"),
            Error::NoMemory => f.write_str("out of memory"),
            Error::Above4G => f.write_str("memory above 4 GiB and the controller is 32-bit"),
            Error::PageSize(p) => write!(f, "no 4 KiB page size (PAGESIZE {p:#x})"),
            Error::Scratchpads(n) => write!(f, "{n} scratchpad buffers asked for"),
            Error::Command(t, cc) => write!(f, "command {t} failed (completion code {cc})"),
            Error::Transfer(cc) => write!(f, "transfer failed (completion code {cc})"),
            Error::NoEvent(what) => write!(f, "no completion for {what}"),
            Error::Descriptor(what) => write!(f, "bad descriptor: {what}"),
            Error::NoInterface => f.write_str(
                "no HID keyboard or mouse interface, nor a CDC Ethernet, USB serial or Bulk-Only mass storage function",
            ),
            Error::NoSlot => f.write_str("no device slot left"),
            Error::TooDeep => f.write_str("a hub below five hubs (no route string reaches past it)"),
        }
    }
}

/// A transfer or command ring: TRBs written by the driver, the last a
/// Link TRB back to the first that flips the cycle bit.
struct Ring<M> {
    mem: M,
    enq: usize,
    cycle: u32,
}

impl<M: Mem> Ring<M> {
    fn new(mut mem: M) -> Self {
        let link = (RING_TRBS - 1) * 16;
        let phys = mem.phys();
        mem.write32(link, phys as u32);
        mem.write32(link + 4, (phys >> 32) as u32);
        mem.write32(link + 8, 0);
        mem.write32(link + 12, TRB_LINK << 10 | TRB_TC);
        Self { mem, enq: 0, cycle: TRB_CYCLE }
    }

    /// The dequeue pointer the controller starts from (with the cycle).
    fn start(&self) -> u64 {
        self.mem.phys() | 1
    }

    /// Writes a TRB (its cycle bit last); its physical address.
    fn push(&mut self, trb: [u32; 4]) -> u64 {
        let at = self.enq * 16;
        self.mem.write32(at, trb[0]);
        self.mem.write32(at + 4, trb[1]);
        self.mem.write32(at + 8, trb[2]);
        self.mem.write32(at + 12, trb[3] & !TRB_CYCLE | self.cycle);
        let phys = self.mem.phys() + at as u64;
        self.enq += 1;
        if self.enq == RING_TRBS - 1 {
            let link = self.enq * 16;
            self.mem.write32(link + 12, TRB_LINK << 10 | TRB_TC | self.cycle);
            self.cycle ^= TRB_CYCLE;
            self.enq = 0;
        }
        phys
    }

    /// The TRB at `phys` if it is one of this ring's.
    fn trb(&self, phys: u64) -> Option<[u32; 4]> {
        let o = phys.checked_sub(self.mem.phys())? as usize;
        if o >= (RING_TRBS - 1) * 16 || !o.is_multiple_of(16) {
            return None;
        }
        Some([
            self.mem.read32(o),
            self.mem.read32(o + 4),
            self.mem.read32(o + 8),
            self.mem.read32(o + 12),
        ])
    }
}

fn trb_type(trb: &[u32; 4]) -> u32 {
    trb[3] >> 10 & 0x3f
}

fn completion(trb: &[u32; 4]) -> u8 {
    (trb[2] >> 24) as u8
}

fn param(trb: &[u32; 4]) -> u64 {
    u64::from(trb[0]) | u64::from(trb[1]) << 32
}

/// Where a device is: its controller (from 0, in the order PCI lists
/// them), the root port it is behind and its route string (xHCI 1.2,
/// 8.9: a port per hub between, four bits a tier, 0 on the root port).
/// Written as USB's own paths are: `2` for root port 2, `2.3.1` behind
/// two hubs, with `1-` before them for the second controller.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Path {
    pub controller: u8,
    pub port: u8,
    pub route: u32,
}

impl Path {
    /// Root port `port` of the first controller.
    pub const fn root(port: u8) -> Self {
        Self { controller: 0, port, route: 0 }
    }

    /// Port `port` of the hub at this path, None past the fifth tier.
    pub fn below(self, port: u8) -> Option<Self> {
        Some(Self { route: hub::route(self.route, port)?, ..self })
    }

    /// How many hubs are between the device and its root port.
    pub fn tier(&self) -> u8 {
        hub::tier(self.route)
    }
}

impl core::fmt::Display for Path {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if self.controller != 0 {
            write!(f, "{}-", self.controller)?;
        }
        write!(f, "{}", self.port)?;
        for t in 0..self.tier() {
            write!(f, ".{}", self.route >> (4 * t) & 0xf)?;
        }
        Ok(())
    }
}

/// A hub's state: its descriptor and each port's.
pub struct HubState {
    pub interface: hub::Interface,
    pub desc: hub::Descriptor,
    /// Each port's state (port N at N - 1), as the root ports' are kept.
    pub ports: [Port; hub::MAX_HUB_PORTS],
    /// The ports whose status changed and was not read yet (bit N port
    /// N, bit 0 the hub itself), from its status change endpoint.
    pub changed: u16,
    /// When the ports' power is good (ns): their status is read once
    /// then, the ports with a device found as they were plugged in.
    pub ready_at: Option<u64>,
    /// Its status change endpoint's reports read, and the port status
    /// changes read since it was set up.
    pub reports: u64,
    pub port_changes: u64,
}

/// What a device is read as.
pub enum Kind {
    Keyboard(hid::Keyboard),
    /// A mouse, or a tablet when its X and Y are absolute.
    Mouse(hid::MouseLayout),
    /// A touch screen (a HID digitizer, `touch`).
    Touch(alloc::boxed::Box<TouchScreen>),
    /// An Ethernet adapter (`Xhci::net_send`, `net_receive`).
    Net(cdc::Model),
    /// A serial adapter (`Xhci::serial_send`, `serial_receive`).
    Serial(serial::Model),
    /// A USB stick (Bulk-Only mass storage; `Xhci::storage_start`).
    Storage,
    /// A hub (USB 2.0 chapter 11, USB 3.2 chapter 10): the devices on
    /// its ports are this driver's too (`Xhci::service`).
    Hub(alloc::boxed::Box<HubState>),
}

impl Kind {
    pub fn name(&self) -> &'static str {
        match self {
            Kind::Keyboard(_) => "keyboard",
            Kind::Mouse(l) if l.absolute.is_some() => "tablet",
            Kind::Mouse(_) => "mouse",
            Kind::Touch(_) => "touch screen",
            Kind::Net(model) => model.name(),
            Kind::Serial(model) => model.name(),
            Kind::Storage => "mass storage",
            Kind::Hub(_) => "hub",
        }
    }
}

/// A touch screen's layout, its reports' frames and its contacts.
pub struct TouchScreen {
    pub layout: touch::Layout,
    pub frames: touch::Frames,
    pub tracker: touch::Tracker,
    /// The most contacts at once (`touch::Layout::contacts`).
    pub contacts: usize,
}

/// A device set up on a slot.
struct Device<M> {
    slot: u8,
    path: Path,
    speed: u32,
    /// The hub it is behind (its index in `Xhci::devices`) and that hub's
    /// port, None on a root port.
    parent: Option<(u8, u8)>,
    /// The transaction translator serving it (its hub's slot and port;
    /// (0, 0) for none: `hub::transaction_translator`).
    tt: (u8, u8),
    /// A hub's slot context fields: its ports and TT think time (written
    /// by the Configure Endpoint that follows its descriptor).
    hub_ports: u8,
    ttt: u8,
    ep0: Ring<M>,
    /// The device context the controller writes (its DCBAA entry).
    _output: M,
    input: M,
    buf: M,
    mps0: u32,
    /// The interrupt endpoint (a HID interface's reports, an Ethernet
    /// function's notifications): its context index, its ring, packet
    /// size.
    dci: u8,
    intr: Option<Ring<M>>,
    intr_mps: usize,
    kind: Option<Kind>,
    /// A transfer on its interrupt (or bulk) endpoint failed; it is not
    /// read.
    dead: bool,
    vendor: u16,
    product: u16,
    /// bNumConfigurations.
    configurations: u8,
    net: Option<Net<M>>,
    ser: Option<Ser<M>>,
    msc: Option<Msc<M>>,
    /// Which device set up since the controller started this is (from
    /// 1): an adapter unplugged and plugged in again is another.
    id: u32,
    /// bDeviceClass, and the interfaces of its first configuration (class,
    /// subclass, protocol), for the hardware report.
    class: u8,
    interfaces: [(u8, u8, u8); 4],
    n_interfaces: u8,
}

/// A stick's bulk endpoints, its bounce buffer and the transfer in
/// flight (one at a time: a Bulk-Only command's phases follow each
/// other).
struct Msc<M> {
    function: storage::Function,
    in_dci: u8,
    out_dci: u8,
    in_ring: Ring<M>,
    out_ring: Ring<M>,
    buf: M,
    /// Where in `buf` the window starts.
    window: usize,
    /// The transfer queued: its DCI, its TRB's address, the bytes asked.
    busy: Option<(u8, u64, usize)>,
    /// Its completion once `drain` read it: the completion code and the
    /// bytes not moved.
    done: Option<(u8, usize)>,
    /// Get Max LUN's answer (0 when the stick stalled it: one LUN).
    max_lun: u8,
}

/// A device the controller saw on a port, set up or not: what the
/// hardware report lists (ARCHITECTURE "The hardware report").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seen {
    pub port: Path,
    pub speed: u32,
    /// Zero when the device did not get as far as its descriptor.
    pub vendor: u16,
    pub product: u16,
    pub class: u8,
    pub interfaces: [(u8, u8, u8); 4],
    pub n_interfaces: u8,
    /// What it is read as, or None and why not.
    pub kind: Option<&'static str>,
    pub error: Option<Error>,
}

impl Seen {
    pub fn speed_name(&self) -> &'static str {
        speed_name(self.speed)
    }
}

/// An Ethernet function's bulk endpoints and their buffers.
struct Net<M> {
    function: cdc::Function,
    mac: [u8; 6],
    in_dci: u8,
    out_dci: u8,
    rx_ring: Ring<M>,
    tx_ring: Ring<M>,
    /// `NET_SLOTS` slots of `NET_SLOT` bytes each way.
    rx: M,
    tx: M,
    /// The bytes received into each rx slot, once its transfer is done.
    rx_len: [Option<u16>; NET_SLOTS],
    /// The rx slot read next (they complete in order).
    rx_next: usize,
    /// NCM: the datagram of the block in `rx_next` read next.
    ncm_at: usize,
    tx_next: usize,
    /// Transfers queued on the OUT endpoint not yet completed.
    tx_busy: usize,
    /// NCM: the next block's wSequence, and the largest block out.
    sequence: u16,
    ntb_out_max: usize,
    /// Whether the link is up, as the last NETWORK_CONNECTION said (up
    /// until one says otherwise), the NETWORK_CONNECTIONs read, and the
    /// notifications being put together.
    link: bool,
    connections: u64,
    notifications: cdc::Notifications,
    /// The last notification read (a repeated one is not logged again).
    last: Option<cdc::Notification>,
}

impl<M> Net<M> {
    /// Takes a packet from the notification endpoint; whether it was
    /// one (a malformed one is logged and counted by the caller).
    fn notified(&mut self, port: Path, packet: &[u8]) -> bool {
        let Some(n) = self.notifications.feed(packet) else { return true };
        // A device may repeat a notification on every poll (QEMU's
        // usb-net sends NETWORK_CONNECTION each time): each is logged
        // when it differs from the one before, NETWORK_CONNECTION when it
        // changes the link and the first time.
        let repeated = self.last == Some(n);
        self.last = Some(n);
        match n {
            cdc::Notification::Connection(up) => {
                self.connections += 1;
                if up != self.link || self.connections == 1 {
                    self.link = up;
                    let what = if up { "up" } else { "down" };
                    log!(
                        info,
                        "usb: cdc: link {what} (port {port}, NETWORK_CONNECTION {} of {})",
                        u8::from(up),
                        self.connections
                    );
                }
            }
            cdc::Notification::Speed { down, up } if !repeated => {
                log!(info, "usb: cdc: port {port}: speed {down} bit/s down, {up} bit/s up");
            }
            cdc::Notification::Other { code, value } if !repeated => {
                log!(
                    info,
                    "usb: cdc: port {port}: notification {code:#04x} (value {value:#x}) not read"
                );
            }
            cdc::Notification::Malformed { first, len } => {
                if !repeated {
                    log!(
                        warn,
                        "usb: cdc: port {port}: a {len}-byte packet on the notification endpoint begins no notification (first byte {first:#04x}; counted in errors)"
                    );
                }
                return false;
            }
            _ => {}
        }
        true
    }
}

/// A serial adapter's bulk endpoints, their buffers, and what it said
/// of its lines.
struct Ser<M> {
    function: serial::Function,
    in_dci: u8,
    out_dci: u8,
    rx_ring: Ring<M>,
    tx_ring: Ring<M>,
    /// `SER_SLOTS` slots of `SER_SLOT` bytes each way.
    rx: M,
    tx: M,
    /// The data bytes in each rx slot, once its transfer is done (an
    /// FTDI's status bytes taken off: `serial::ftdi_strip`).
    rx_len: [Option<u16>; SER_SLOTS],
    /// The rx slot read next, and how far it has been read.
    rx_next: usize,
    rx_at: usize,
    tx_next: usize,
    /// Transfers queued on the OUT endpoint not yet completed.
    tx_busy: usize,
    /// The modem lines (a 16550's MSR high nibble) as the adapter last
    /// said them, the line errors since they were last taken, a ring.
    lines: u8,
    errors: u8,
    ring: bool,
    /// ACM: whether a break is being sent (SEND_BREAK went out).
    brk: bool,
    /// ACM: the notifications being put together, the SERIAL_STATEs read.
    notifications: cdc::Notifications,
    states: u64,
    /// Bytes received and sent, for the log.
    bytes_in: u64,
    bytes_out: u64,
}

impl<M> Ser<M> {
    /// Takes a packet from an ACM function's notification endpoint;
    /// whether it was one.
    fn notified(&mut self, port: Path, packet: &[u8]) -> bool {
        match self.notifications.feed(packet) {
            None => true,
            Some(cdc::Notification::SerialState(bits)) => {
                let (lines, errors, ring) = serial::serial_state(bits);
                self.states += 1;
                if lines != self.lines || self.states == 1 {
                    log!(
                        info,
                        "usb: serial: port {port}: SERIAL_STATE {bits:#06x} (DCD {}, DSR {})",
                        u8::from(lines & serial::DCD != 0),
                        u8::from(lines & serial::DSR != 0)
                    );
                }
                self.lines = lines | serial::CTS;
                self.errors |= errors;
                self.ring |= ring;
                true
            }
            Some(cdc::Notification::Malformed { first, len }) => {
                log!(
                    warn,
                    "usb: serial: port {port}: a {len}-byte packet on the notification endpoint begins no notification (first byte {first:#04x}; counted in errors)"
                );
                false
            }
            Some(other) => {
                log!(info, "usb: serial: port {port}: notification {other:?} not read");
                true
            }
        }
    }
}

/// The notification endpoint, for the line that says how an Ethernet
/// function was set up.
struct NotifyNote(Option<cdc::Interrupt>);

impl core::fmt::Display for NotifyNote {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            Some(n) => write!(f, "notifications {:#x}/{}", n.address, n.mps),
            None => f.write_str("no notification endpoint (the link taken as up)"),
        }
    }
}

/// How a serial function is read, for the line that says it was set up.
struct SerNote(serial::Function, Option<cdc::Interrupt>);

impl core::fmt::Display for SerNote {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match (self.0.model, self.1) {
            (serial::Model::Ftdi, _) => write!(
                f,
                "status bytes on every packet in, latency timer {} ms",
                serial::FTDI_LATENCY_MS
            ),
            (serial::Model::Acm, Some(n)) => write!(
                f,
                "SERIAL_STATE on {:#x}/{}, ACM capabilities {:#04x}",
                n.address, n.mps, self.0.capabilities
            ),
            (serial::Model::Acm, None) => write!(
                f,
                "no notification endpoint (DSR and DCD taken as off), ACM capabilities {:#04x}",
                self.0.capabilities
            ),
        }
    }
}

/// A HID interface of a configuration descriptor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HidInterface {
    pub configuration: u8,
    pub number: u8,
    pub subclass: u8,
    pub protocol: u8,
    /// The interrupt IN endpoint's address, packet size and interval.
    pub endpoint: u8,
    pub max_packet: u16,
    pub interval: u8,
    /// The report descriptor's length (the HID descriptor's).
    pub report_len: u16,
}

/// The first HID interface (alternate setting 0) with an interrupt IN
/// endpoint in a configuration descriptor and those that follow it.
pub fn find_hid(desc: &[u8]) -> Option<HidInterface> {
    let mut configuration = None;
    let mut current: Option<HidInterface> = None;
    let mut at = 0;
    while at + 2 <= desc.len() {
        let len = desc[at] as usize;
        if len < 2 || at + len > desc.len() {
            break;
        }
        let d = &desc[at..at + len];
        match d[1] {
            2 if len >= 9 => configuration = Some(d[5]),
            4 if len >= 9 => {
                if let Some(i) = current
                    && i.endpoint != 0
                    && i.report_len != 0
                {
                    return Some(i);
                }
                current = (d[5] == 3 && d[3] == 0).then_some(HidInterface {
                    configuration: configuration?,
                    number: d[2],
                    subclass: d[6],
                    protocol: d[7],
                    endpoint: 0,
                    max_packet: 0,
                    interval: 0,
                    report_len: 0,
                });
            }
            0x21 if len >= 9 => {
                if let Some(i) = current.as_mut() {
                    // The class descriptors that follow: the report
                    // descriptor's type and length.
                    let n = d[5] as usize;
                    for k in 0..n {
                        let o = 6 + 3 * k;
                        if o + 3 <= len && d[o] == 0x22 {
                            i.report_len = u16::from_le_bytes([d[o + 1], d[o + 2]]);
                        }
                    }
                }
            }
            5 if len >= 7 => {
                if let Some(i) = current.as_mut()
                    && i.endpoint == 0
                    && d[2] & 0x80 != 0
                    && d[3] & 3 == 3
                {
                    i.endpoint = d[2];
                    i.max_packet = u16::from_le_bytes([d[4], d[5]]) & 0x7ff;
                    i.interval = d[6];
                }
            }
            _ => {}
        }
        at += len;
    }
    current.filter(|i| i.endpoint != 0 && i.report_len != 0)
}

/// The Interval field of an interrupt endpoint's context: 2^Interval
/// 125-microsecond frames.
fn interval(speed: u32, b_interval: u8) -> u32 {
    if speed == SPEED_FULL || speed == SPEED_LOW {
        // bInterval in milliseconds (1 to 255): floor(log2(ms * 8)).
        let frames = u32::from(b_interval.max(1)) * 8;
        (31 - frames.leading_zeros()).clamp(3, 10)
    } else {
        // 2^(bInterval-1) frames.
        u32::from(b_interval.clamp(1, 16)) - 1
    }
}

/// The controller with its rings; the devices are `Xhci`'s.
struct Hc<P: Platform> {
    p: P,
    op: usize,
    rt: usize,
    db: usize,
    ac64: bool,
    csz: usize,
    ports: u8,
    slots: u8,
    dcbaa: P::Mem,
    _scratch: Option<(P::Mem, P::Mem)>,
    cmd: Ring<P::Mem>,
    events: P::Mem,
    deq: usize,
    ccs: u32,
    /// Events no one waited for (the log says what they were).
    strays: u64,
    /// Events a wait passed over, oldest first, for `drain`.
    deferred: [[u32; 4]; DEFERRED],
    deferred_at: usize,
    deferred_len: usize,
    /// Slots disabled since they were last enabled (bit per slot): the
    /// events their transfers still raise are dropped, not strays.
    gone: u32,
    /// Port Status Change events read (the ports themselves are read by
    /// `Xhci::service`).
    port_events: u64,
    /// Transfer events of a disabled slot, dropped.
    stale: u64,
    /// The devices seen on the ports, set up or not (the hardware
    /// report's), and those past SEEN not kept.
    seen: [Option<Seen>; SEEN],
    seen_lost: u32,
    /// Which controller this is (from 0): its devices' paths and ids.
    controller: u8,
}

impl<P: Platform> Hc<P> {
    /// Keeps what was seen of a device for the hardware report.
    fn note(&mut self, seen: Seen) {
        match self.seen.iter_mut().find(|s| s.is_none()) {
            Some(slot) => *slot = Some(seen),
            None => self.seen_lost += 1,
        }
    }

    fn alloc(&mut self, bytes: usize) -> Result<P::Mem, Error> {
        let m = self.p.alloc(bytes).ok_or(Error::NoMemory)?;
        if !self.ac64 && m.phys() + m.len() as u64 > 1 << 32 {
            return Err(Error::Above4G);
        }
        Ok(m)
    }

    fn portsc(&self, port: u8) -> usize {
        self.op + PORTSC + 0x10 * (usize::from(port) - 1)
    }

    fn ring(&mut self, slot: u8, target: u32) {
        self.p.write32(self.db + 4 * usize::from(slot), target);
    }

    /// The next event, if the controller wrote one (the dequeue pointer
    /// moves past it).
    fn next_event(&mut self) -> Option<[u32; 4]> {
        let at = self.deq * 16;
        let d3 = self.events.read32(at + 12);
        if d3 & TRB_CYCLE != self.ccs {
            return None;
        }
        let trb =
            [self.events.read32(at), self.events.read32(at + 4), self.events.read32(at + 8), d3];
        self.deq += 1;
        if self.deq == RING_TRBS {
            self.deq = 0;
            self.ccs ^= TRB_CYCLE;
        }
        let erdp = (self.events.phys() + (self.deq * 16) as u64) | ERDP_EHB;
        self.p.write64(self.rt + IR0 + ERDP, erdp);
        Some(trb)
    }

    /// The next event to handle: one a wait set aside, else the ring's.
    fn next_pending(&mut self) -> Option<[u32; 4]> {
        if self.deferred_len == 0 {
            return self.next_event();
        }
        let ev = self.deferred[self.deferred_at];
        self.deferred_at = (self.deferred_at + 1) % DEFERRED;
        self.deferred_len -= 1;
        Some(ev)
    }

    /// Sets an event aside for `drain` (a wait was after another): the
    /// other devices' reports and frames while one is set up. A Port
    /// Status Change is only counted (`Xhci::service` reads the ports);
    /// with no room left the event is a stray.
    fn defer(&mut self, ev: [u32; 4]) {
        if trb_type(&ev) == TRB_PORT_STATUS_CHANGE {
            self.port_events += 1;
            return;
        }
        if self.deferred_len == DEFERRED {
            log!(warn, "usb: xhci: {DEFERRED} events set aside already; this one is dropped");
            self.stray(&ev);
            return;
        }
        self.deferred[(self.deferred_at + self.deferred_len) % DEFERRED] = ev;
        self.deferred_len += 1;
    }

    /// Drops the events set aside for `slot`'s transfers (its device is
    /// gone).
    fn purge(&mut self, slot: u8) {
        let mut kept = 0;
        for k in 0..self.deferred_len {
            let ev = self.deferred[(self.deferred_at + k) % DEFERRED];
            if trb_type(&ev) == TRB_TRANSFER_EVENT && (ev[3] >> 24) as u8 == slot {
                self.stale += 1;
                continue;
            }
            self.deferred[(self.deferred_at + kept) % DEFERRED] = ev;
            kept += 1;
        }
        self.deferred_len = kept;
    }

    /// Waits a second for the event `want` picks; the others are set
    /// aside for `drain`.
    fn wait(
        &mut self,
        what: &'static str,
        mut want: impl FnMut(&[u32; 4]) -> bool,
    ) -> Result<[u32; 4], Error> {
        let start = self.p.now_ns();
        loop {
            if let Some(ev) = self.next_event() {
                if want(&ev) {
                    return Ok(ev);
                }
                self.defer(ev);
                continue;
            }
            if self.p.now_ns().saturating_sub(start) > SECOND {
                return Err(Error::NoEvent(what));
            }
            core::hint::spin_loop();
        }
    }

    fn stray(&mut self, ev: &[u32; 4]) {
        self.strays += 1;
        log!(
            warn,
            "usb: xhci: unexpected event type {} (completion code {}, slot {}, parameter {:#x})",
            trb_type(ev),
            completion(ev),
            ev[3] >> 24,
            param(ev)
        );
    }

    /// Runs a command; its completion event.
    fn command(&mut self, trb: [u32; 4]) -> Result<[u32; 4], Error> {
        let t = trb_type(&trb);
        let at = self.cmd.push(trb);
        self.ring(0, 0);
        let ev =
            self.wait("a command", |ev| trb_type(ev) == TRB_COMMAND_COMPLETION && param(ev) == at)?;
        match completion(&ev) {
            CC_SUCCESS => Ok(ev),
            cc => Err(Error::Command(t, cc)),
        }
    }

    /// A control transfer on a device's endpoint 0: `setup` is the setup
    /// packet; its wLength bytes (at most `DATA_LEN`) go in or out at
    /// `buf[DATA_AT..]`.
    fn transfer(
        &mut self,
        dev: &mut Device<P::Mem>,
        setup: [u32; 2],
        data_in: bool,
    ) -> Result<(), Error> {
        let len = setup[1] >> 16;
        let transfer_type = match (len, data_in) {
            (0, _) => 0,
            (_, true) => 3,
            (_, false) => 2,
        };
        dev.ep0.push([setup[0], setup[1], 8, TRB_SETUP << 10 | TRB_IDT | transfer_type << 16]);
        if len != 0 {
            let data = dev.buf.phys() + DATA_AT as u64;
            let dir = if data_in { TRB_DIR_IN } else { 0 };
            dev.ep0.push([data as u32, (data >> 32) as u32, len, TRB_DATA << 10 | dir]);
        }
        // The status stage goes the other way from the data (IN if none).
        let status_dir = if len != 0 && data_in { 0 } else { TRB_DIR_IN };
        let status = dev.ep0.push([0, 0, 0, TRB_STATUS << 10 | TRB_IOC | status_dir]);
        let slot = dev.slot;
        self.ring(slot, 1);
        let ev = self.wait("a control transfer", |ev| {
            trb_type(ev) == TRB_TRANSFER_EVENT
                && (ev[3] >> 24) as u8 == slot
                && (param(ev) == status || !matches!(completion(ev), CC_SUCCESS | CC_SHORT_PACKET))
        })?;
        match completion(&ev) {
            CC_SUCCESS | CC_SHORT_PACKET => Ok(()),
            cc => Err(Error::Transfer(cc)),
        }
    }

    /// A control transfer with `len` bytes (at most `DATA_LEN`) in to the
    /// host at `buf[DATA_AT..]`, or none.
    fn control(
        &mut self,
        dev: &mut Device<P::Mem>,
        request_type: u8,
        request: u8,
        value: u16,
        index: u16,
        len: u16,
    ) -> Result<(), Error> {
        let len = len.min(DATA_LEN as u16);
        dev.buf.zero(DATA_AT, DATA_LEN);
        let setup = [
            u32::from(request_type) | u32::from(request) << 8 | u32::from(value) << 16,
            u32::from(index) | u32::from(len) << 16,
        ];
        self.transfer(dev, setup, true)
    }

    /// A control transfer with `data` (at most `DATA_LEN` bytes) out to
    /// the device.
    fn control_out(
        &mut self,
        dev: &mut Device<P::Mem>,
        request_type: u8,
        request: u8,
        value: u16,
        index: u16,
        data: &[u8],
    ) -> Result<(), Error> {
        let data = &data[..data.len().min(DATA_LEN)];
        dev.buf.copy_in(DATA_AT, data);
        let setup = [
            u32::from(request_type) | u32::from(request) << 8 | u32::from(value) << 16,
            u32::from(index) | (data.len() as u32) << 16,
        ];
        self.transfer(dev, setup, false)
    }

    /// Endpoint 0 again after a request the device stalled (a stall
    /// halts the endpoint): Reset Endpoint, then its dequeue pointer set
    /// past the stalled transfer (xHCI 1.2, 4.6.8 and 4.6.10).
    fn recover_ep0(&mut self, dev: &mut Device<P::Mem>) -> Result<(), Error> {
        let slot = u32::from(dev.slot) << 24;
        self.command([0, 0, 0, TRB_RESET_ENDPOINT << 10 | slot | 1 << 16])?;
        let deq = (dev.ep0.mem.phys() + (dev.ep0.enq * 16) as u64) | u64::from(dev.ep0.cycle);
        self.command([
            deq as u32,
            (deq >> 32) as u32,
            0,
            TRB_SET_TR_DEQUEUE << 10 | slot | 1 << 16,
        ])?;
        Ok(())
    }

    fn get_descriptor(
        &mut self,
        dev: &mut Device<P::Mem>,
        value: u16,
        len: u16,
    ) -> Result<(), Error> {
        self.control(dev, 0x80, 6, value, 0, len)
    }

    /// The input context's offset of context `i` (0 the slot, then the
    /// endpoints by their DCI).
    fn ctx(&self, i: usize) -> usize {
        (1 + i) * self.csz
    }

    /// The slot context (xHCI 1.2, 6.2.2): the route string, speed, the
    /// Hub flag and context entries; the root port and a hub's ports; the
    /// TT's hub slot and port and a hub's TT think time. MTT stays 0: a
    /// multi-TT hub is used in its single-TT setting.
    fn write_slot_context(&self, dev: &mut Device<P::Mem>, entries: u32) {
        let s = self.ctx(0);
        let hub = u32::from(dev.hub_ports != 0);
        let route = dev.path.route & 0xf_ffff;
        dev.input.write32(s, route | dev.speed << 20 | hub << 26 | entries << 27);
        dev.input.write32(s + 4, u32::from(dev.path.port) << 16 | u32::from(dev.hub_ports) << 24);
        let (tt_slot, tt_port) = dev.tt;
        dev.input.write32(
            s + 8,
            u32::from(tt_slot) | u32::from(tt_port) << 8 | u32::from(dev.ttt) << 16,
        );
    }

    fn write_ep0_context(&self, dev: &mut Device<P::Mem>) {
        let e = self.ctx(1);
        // Error count 3, type control.
        dev.input.write32(e + 4, 3 << 1 | 4 << 3 | dev.mps0 << 16);
        let start = dev.ep0.start();
        dev.input.write32(e + 8, start as u32);
        dev.input.write32(e + 12, (start >> 32) as u32);
        dev.input.write32(e + 16, 8);
    }

    /// A slot for the device at `place`, addressed, with its endpoint 0
    /// working. On a failure the slot is disabled again.
    fn address(&mut self, place: Place) -> Result<Device<P::Mem>, Error> {
        let ev = self.command([0, 0, 0, TRB_ENABLE_SLOT << 10])?;
        let slot = (ev[3] >> 24) as u8;
        if slot == 0 || slot > self.slots {
            if slot != 0 {
                self.disable_slot(slot);
            }
            return Err(Error::NoSlot);
        }
        // `slots` is at most MAX_DEVICES: the slot's bit is in `gone`.
        self.gone &= !(1 << slot);
        let mut dev = match self.new_device(slot, place) {
            Ok(dev) => dev,
            Err(e) => {
                self.disable_slot(slot);
                return Err(e);
            }
        };
        match self.address_device(&mut dev) {
            Ok(()) => Ok(dev),
            Err(e) => {
                self.release(dev);
                Err(e)
            }
        }
    }

    /// Disable Slot (xHCI 1.2, 4.6.4): the controller lets go of the
    /// slot's endpoints and its device context. Whether it did.
    fn disable_slot(&mut self, slot: u8) -> bool {
        match self.command([0, 0, 0, TRB_DISABLE_SLOT << 10 | u32::from(slot) << 24]) {
            Ok(_) => {
                if slot <= self.slots {
                    self.dcbaa.write32(usize::from(slot) * 8, 0);
                    self.dcbaa.write32(usize::from(slot) * 8 + 4, 0);
                    self.gone |= 1 << slot;
                }
                self.purge(slot);
                true
            }
            Err(e) => {
                log!(warn, "usb: xhci: slot {slot} not disabled ({e})");
                false
            }
        }
    }

    /// Gives a device's slot back and frees its memory; a slot the
    /// controller did not let go of keeps its memory (leaked, logged), as
    /// the controller may still write there. Whether the slot was
    /// disabled.
    fn release(&mut self, dev: Device<P::Mem>) -> bool {
        if self.disable_slot(dev.slot) {
            drop(dev);
            true
        } else {
            log!(
                warn,
                "usb: port {}: slot {}'s memory is kept (the controller may still use it)",
                dev.path,
                dev.slot
            );
            core::mem::forget(dev);
            false
        }
    }

    /// The memory of a device on `slot`: its contexts, endpoint 0's
    /// ring and its buffer.
    fn new_device(&mut self, slot: u8, place: Place) -> Result<Device<P::Mem>, Error> {
        let speed = place.speed;
        let output = self.alloc(PAGE)?;
        let input = self.alloc(PAGE)?;
        let ring = self.alloc(PAGE)?;
        let buf = self.alloc(PAGE)?;
        let mps0 = match speed {
            SPEED_LOW | SPEED_FULL => 8,
            SPEED_HIGH => 64,
            _ => 512,
        };
        Ok(Device {
            slot,
            path: place.path,
            speed,
            parent: place.parent,
            tt: place.tt,
            hub_ports: 0,
            ttt: 0,
            ep0: Ring::new(ring),
            _output: output,
            input,
            buf,
            mps0,
            dci: 0,
            intr: None,
            intr_mps: 0,
            kind: None,
            dead: false,
            vendor: 0,
            product: 0,
            configurations: 0,
            net: None,
            ser: None,
            msc: None,
            id: 0,
            class: 0,
            interfaces: [(0, 0, 0); 4],
            n_interfaces: 0,
        })
    }

    /// Address Device, endpoint 0's packet size, the device descriptor.
    fn address_device(&mut self, dev: &mut Device<P::Mem>) -> Result<(), Error> {
        let (slot, speed) = (dev.slot, dev.speed);
        let out = dev._output.phys();
        self.dcbaa.write32(usize::from(slot) * 8, out as u32);
        self.dcbaa.write32(usize::from(slot) * 8 + 4, (out >> 32) as u32);
        // Add the slot and endpoint 0.
        dev.input.write32(4, 0b11);
        self.write_slot_context(dev, 1);
        self.write_ep0_context(dev);
        let at = dev.input.phys();
        self.command([
            at as u32,
            (at >> 32) as u32,
            0,
            TRB_ADDRESS_DEVICE << 10 | u32::from(slot) << 24,
        ])?;
        // The first 8 bytes of the device descriptor say endpoint 0's
        // packet size (a power of 2 at SuperSpeed).
        self.get_descriptor(dev, 0x0100, 8)?;
        let raw = dev.buf.read32(DATA_AT + 4) >> 24;
        let mps0 = if speed > SPEED_HIGH { 1 << raw.min(12) } else { raw };
        if mps0 == 0 {
            return Err(Error::Descriptor("endpoint 0 packet size 0"));
        }
        if mps0 != dev.mps0 {
            dev.mps0 = mps0;
            dev.input.zero(0, PAGE);
            dev.input.write32(4, 0b10);
            self.write_ep0_context(dev);
            self.command([
                at as u32,
                (at >> 32) as u32,
                0,
                TRB_EVALUATE_CONTEXT << 10 | u32::from(slot) << 24,
            ])?;
        }
        self.get_descriptor(dev, 0x0100, 18)?;
        let ids = dev.buf.read32(DATA_AT + 8);
        dev.vendor = ids as u16;
        dev.product = (ids >> 16) as u16;
        dev.class = dev.buf.read32(DATA_AT + 4) as u8;
        dev.configurations = (dev.buf.read32(DATA_AT + 16) >> 8) as u8;
        Ok(())
    }

    /// Configures the device for the first of its configurations with a
    /// HID keyboard or mouse interface, or else a CDC Ethernet function
    /// (a USB network adapter often has another configuration first,
    /// RNDIS or a vendor's); what it is read as.
    fn configure(&mut self, dev: &mut Device<P::Mem>) -> Result<Kind, Error> {
        let mut net = None;
        let mut ser = None;
        let mut msc = None;
        for index in 0..dev.configurations.max(1) {
            let value = 0x0200 | u16::from(index);
            self.get_descriptor(dev, value, 9)?;
            let total = (dev.buf.read32(DATA_AT) >> 16) as u16;
            if total < 9 {
                return Err(Error::Descriptor("configuration shorter than its header"));
            }
            let total = total.min(DATA_LEN as u16);
            self.get_descriptor(dev, value, total)?;
            let mut desc = [0u8; DATA_LEN];
            let desc = &mut desc[..usize::from(total)];
            dev.buf.copy_out(DATA_AT, desc);
            if index == 0 {
                note_interfaces(dev, desc);
            }
            if let Some(iface) = hub::find(desc) {
                return self.configure_hub(dev, iface);
            }
            if let Some(hid) = find_hid(desc) {
                return self.configure_hid(dev, hid);
            }
            if net.is_none() {
                net = cdc::find(desc);
            }
            if ser.is_none() {
                ser = serial::find_acm(desc)
                    .or_else(|| serial::find_ftdi(dev.vendor, dev.product, desc));
            }
            if msc.is_none() {
                msc = storage::find(desc);
            }
        }
        match (net, ser, msc) {
            (Some(function), _, _) => self.configure_net(dev, function),
            (None, Some(function), _) => self.configure_serial(dev, function),
            (None, None, Some(function)) => self.configure_storage(dev, function),
            (None, None, None) => Err(Error::NoInterface),
        }
    }

    /// Configures the device for its HID interface `hid`.
    fn configure_hid(
        &mut self,
        dev: &mut Device<P::Mem>,
        hid: HidInterface,
    ) -> Result<Kind, Error> {
        let keyboard = hid.protocol == 1 && hid.subclass == 1;
        if hid.protocol == 1 && !keyboard {
            // A keyboard's reports are read in the boot protocol only.
            return Err(Error::NoInterface);
        }
        self.configure_interrupt_in(dev, hid.endpoint, hid.max_packet, hid.interval)?;
        // SET_CONFIGURATION.
        self.control(dev, 0x00, 9, u16::from(hid.configuration), 0, 0)?;
        let iface = u16::from(hid.number);
        if keyboard {
            // SET_PROTOCOL (boot), SET_IDLE (a report only on a change).
            self.control(dev, 0x21, 0x0b, 0, iface, 0)?;
            self.control(dev, 0x21, 0x0a, 0, iface, 0)?;
            return Ok(Kind::Keyboard(hid::Keyboard::default()));
        }
        // A mouse, tablet or touch screen: its report descriptor says
        // where its fields are. No SET_IDLE: a mouse may stall it, and a
        // stall halts endpoint 0.
        self.control(dev, 0x81, 6, 0x2200, iface, hid.report_len)?;
        let n = usize::from(hid.report_len).min(DATA_LEN);
        let mut report = [0u8; DATA_LEN];
        dev.buf.copy_out(DATA_AT, &mut report[..n]);
        if let Ok(layout) = touch::parse(&report[..n]) {
            return self.configure_touch(dev, iface, layout);
        }
        match hid::parse_mouse(&report[..n]) {
            Ok(layout) => Ok(Kind::Mouse(layout)),
            Err(e) if hid.subclass == 1 && hid.protocol == 2 => {
                log!(
                    info,
                    "usb: port {}: report descriptor not understood ({e:?}); the boot protocol instead",
                    dev.path
                );
                self.control(dev, 0x21, 0x0b, 0, iface, 0)?;
                Ok(Kind::Mouse(hid::MouseLayout::boot()))
            }
            Err(e) => {
                log!(info, "usb: port {}: report descriptor not understood ({e:?})", dev.path);
                Err(Error::NoInterface)
            }
        }
    }

    /// Configure Endpoint for the interrupt IN endpoint `endpoint` (a HID
    /// interface's reports, a hub's status changes): its context and a
    /// ring, read one packet a transfer into the device buffer's slices.
    fn configure_interrupt_in(
        &mut self,
        dev: &mut Device<P::Mem>,
        endpoint: u8,
        max_packet: u16,
        b_interval: u8,
    ) -> Result<(), Error> {
        let mps = usize::from(max_packet);
        if mps == 0 {
            return Err(Error::Descriptor("interrupt endpoint packet size 0"));
        }
        // The interrupt endpoint's context.
        let dci = (endpoint & 0xf) * 2 + 1;
        let ring = Ring::new(self.alloc(PAGE)?);
        dev.input.zero(0, PAGE);
        dev.input.write32(4, 1 | 1 << dci);
        self.write_slot_context(dev, u32::from(dci));
        let e = self.ctx(usize::from(dci));
        let mps32 = u32::from(max_packet);
        dev.input.write32(e, interval(dev.speed, b_interval) << 16);
        // Error count 3, type interrupt IN.
        dev.input.write32(e + 4, 3 << 1 | 7 << 3 | mps32 << 16);
        let start = ring.start();
        dev.input.write32(e + 8, start as u32);
        dev.input.write32(e + 12, (start >> 32) as u32);
        dev.input.write32(e + 16, mps32 | mps32 << 16);
        let at = dev.input.phys();
        self.command([
            at as u32,
            (at >> 32) as u32,
            0,
            TRB_CONFIGURE_ENDPOINT << 10 | u32::from(dev.slot) << 24,
        ])?;
        dev.dci = dci;
        dev.intr = Some(ring);
        dev.intr_mps = mps.min(SLICE);
        Ok(())
    }

    /// Configures a hub (USB 2.0 11.23, USB 3.2 10.15): its status change
    /// endpoint, the configuration, a SuperSpeed hub's depth
    /// (SET_HUB_DEPTH), its descriptor, the slot made a hub's (Hub, its
    /// ports, TT think time: a second Configure Endpoint, of the slot
    /// context alone, xHCI 1.2 4.6.6) and every port it has powered
    /// (SetPortFeature PORT_POWER). Its ports are read once their power
    /// is good (`service`), the change endpoint's reports from then on.
    fn configure_hub(
        &mut self,
        dev: &mut Device<P::Mem>,
        iface: hub::Interface,
    ) -> Result<Kind, Error> {
        if dev.path.tier() >= hub::MAX_TIERS {
            log!(
                warn,
                "usb: port {}: a hub ({:04x}:{:04x}) below five hubs; the devices behind it are not seen",
                dev.path,
                dev.vendor,
                dev.product
            );
            return Err(Error::TooDeep);
        }
        self.configure_interrupt_in(dev, iface.endpoint, iface.max_packet, iface.interval)?;
        // SET_CONFIGURATION.
        self.control(dev, 0x00, 9, u16::from(iface.configuration), 0, 0)?;
        let usb3 = dev.speed >= SPEED_SUPER;
        if usb3 {
            // SET_HUB_DEPTH (USB 3.2 10.16.2.9): which nibble of a route
            // string is the hub's to read.
            let depth = u16::from(dev.path.tier());
            self.control_out(dev, hub::TO_HUB, hub::SET_HUB_DEPTH, depth, 0, &[])?;
        }
        let ty = if usb3 { hub::DESC_SS_HUB } else { hub::DESC_HUB };
        self.control(dev, hub::FROM_HUB, hub::GET_DESCRIPTOR, u16::from(ty) << 8, 0, 32)?;
        let mut raw = [0u8; 32];
        dev.buf.copy_out(DATA_AT, &mut raw);
        let desc = hub::Descriptor::parse(&raw, usb3).ok_or(Error::Descriptor("hub descriptor"))?;
        if desc.ports == 0 {
            return Err(Error::Descriptor("a hub with no ports"));
        }
        // The slot made a hub's.
        dev.hub_ports = desc.ports;
        dev.ttt = if dev.speed == SPEED_HIGH { desc.think_time() } else { 0 };
        dev.input.zero(0, PAGE);
        dev.input.write32(4, 1);
        let dci = u32::from(dev.dci);
        self.write_slot_context(dev, dci);
        let at = dev.input.phys();
        self.command([
            at as u32,
            (at >> 32) as u32,
            0,
            TRB_CONFIGURE_ENDPOINT << 10 | u32::from(dev.slot) << 24,
        ])?;
        for port in 1..=desc.followed() {
            self.control_out(
                dev,
                hub::TO_PORT,
                hub::SET_FEATURE,
                hub::PORT_POWER,
                port.into(),
                &[],
            )?;
        }
        let kind = match (usb3, dev.speed) {
            (true, _) => "USB 3 SuperSpeed",
            (false, SPEED_HIGH) => "USB 2.0 high-speed",
            _ => "USB full-speed",
        };
        let tt = match (dev.speed, iface.protocol) {
            (SPEED_HIGH, 2) => " multi-TT hub used as single-TT,",
            (SPEED_HIGH, _) => " single TT,",
            _ => "",
        };
        log!(
            info,
            "usb: port {}: a {kind} hub ({:04x}:{:04x}) on slot {}, route {:#07x}: {} ports ({} followed),{tt} {}{}, power good {} ms after it is switched on; status changes on endpoint {:#x}/{}",
            dev.path,
            dev.vendor,
            dev.product,
            dev.slot,
            dev.path.route,
            desc.ports,
            desc.followed(),
            desc.power_switching(),
            if desc.compound() { ", part of a compound device" } else { "" },
            desc.power_good_ms,
            iface.endpoint,
            iface.max_packet
        );
        let state = HubState {
            interface: iface,
            desc,
            ports: [Port::Empty; hub::MAX_HUB_PORTS],
            changed: 0,
            ready_at: Some(self.p.now_ns() + u64::from(desc.power_good_ms) * MS),
            reports: 0,
            port_changes: 0,
        };
        Ok(Kind::Hub(crate::mm::heap::try_box(state).map_err(|_| Error::NoMemory)?))
    }

    /// A touch screen's set-up (Microsoft's touch screen requirements):
    /// its Contact Count Maximum read (GET_REPORT of the feature report),
    /// and Device Mode set to multiple input where it has a Device
    /// Configuration collection (SET_REPORT). A device that stalls either
    /// keeps its declared maximum or its own mode, logged.
    fn configure_touch(
        &mut self,
        dev: &mut Device<P::Mem>,
        iface: u16,
        layout: touch::Layout,
    ) -> Result<Kind, Error> {
        let mut answered = None;
        if let Some(m) = layout.max {
            let value = 0x0300 | u16::from(m.report_id);
            match self.control(dev, 0xa1, 0x01, value, iface, m.len as u16) {
                Ok(()) => {
                    let mut answer = [0u8; 16];
                    let len = m.len.min(answer.len());
                    dev.buf.copy_out(DATA_AT, &mut answer[..len]);
                    answered = layout.read_max(&answer[..len]);
                }
                Err(e) => {
                    log!(
                        info,
                        "usb: port {}: touch screen: Contact Count Maximum not read ({e}); its descriptor's {} taken",
                        dev.path,
                        layout.max_logical
                    );
                    self.recover_ep0(dev)?;
                }
            }
        }
        let mut mode = [0u8; 16];
        let set = match layout.mode_report(&mut mode) {
            Some(len) => {
                let value = 0x0300 | u16::from(mode[0]);
                let value = if layout.report_id.is_some() { value } else { 0x0300 };
                match self.control_out(dev, 0x21, 0x09, value, iface, &mode[..len]) {
                    Ok(()) => "Device Mode set to multiple input",
                    Err(e) => {
                        log!(
                            info,
                            "usb: port {}: touch screen: Device Mode not set ({e}); its own mode stays",
                            dev.path
                        );
                        self.recover_ep0(dev)?;
                        "Device Mode not set"
                    }
                }
            }
            None => "no Device Mode to set",
        };
        let contacts = layout.contacts(answered);
        let ((px, py, unit, exp), fingers) = (layout.physical, layout.n_fingers);
        log!(
            info,
            "usb: port {}: touch screen: up to {contacts} contacts ({} asked, {} declared), {fingers} per report{}, X {}..{} Y {}..{} (physical {}..{} by {}..{}, unit {unit:#x} exponent {exp}), {set}",
            dev.path,
            answered.map_or(-1, |n| n),
            layout.max_logical,
            if layout.count.is_some() { "" } else { " (no Contact Count: a frame per report)" },
            layout.x.0,
            layout.x.1,
            layout.y.0,
            layout.y.1,
            px.0,
            px.1,
            py.0,
            py.1
        );
        let screen = TouchScreen {
            layout,
            frames: touch::Frames::default(),
            tracker: touch::Tracker::default(),
            contacts,
        };
        Ok(Kind::Touch(crate::mm::heap::try_box(screen).map_err(|_| Error::NoMemory)?))
    }

    /// Configures the device for its Ethernet function: the bulk
    /// endpoints, the configuration, the MAC address, NCM's block size,
    /// the data interface's setting with the endpoints, and the packet
    /// filter (ECM 1.2 ch. 6, NCM 1.0 ch. 6-7).
    fn configure_net(
        &mut self,
        dev: &mut Device<P::Mem>,
        function: cdc::Function,
    ) -> Result<Kind, Error> {
        let (bin, bout) = (function.bulk_in, function.bulk_out);
        if bin.mps == 0 || bout.mps == 0 {
            return Err(Error::Descriptor("bulk endpoint packet size 0"));
        }
        let rx = self.alloc(NET_SLOT * NET_SLOTS)?;
        let tx = self.alloc(NET_SLOT * NET_SLOTS)?;
        // The notification endpoint, read like a HID interface's (one
        // packet per transfer, into the device buffer's slices). Without
        // one the link is taken as up.
        let notify = function.notify.filter(|n| n.mps != 0);
        let (in_dci, out_dci, rx_ring, tx_ring) =
            self.configure_endpoints(dev, bin, bout, notify, NET_SLOT)?;
        // SET_CONFIGURATION.
        self.control(dev, 0x00, 9, u16::from(function.configuration), 0, 0)?;
        // The MAC address string (US English).
        self.control(dev, 0x80, 6, 0x0300 | u16::from(function.mac_string), 0x0409, 255)?;
        let mut string = [0u8; 255];
        dev.buf.copy_out(DATA_AT, &mut string);
        let mac = cdc::parse_mac(&string).ok_or(Error::Descriptor("MAC address string"))?;
        let comm = u16::from(function.comm);
        let mut ntb_out_max = NET_SLOT;
        if function.model == cdc::Model::Ncm {
            // GET_NTB_PARAMETERS (NCM 1.0, 6.2.1): the largest blocks
            // each way and how datagrams out are aligned.
            self.control(dev, 0xa1, 0x80, 0, comm, 28)?;
            let in_max = dev.buf.read32(DATA_AT + 4) as usize;
            let out_max = dev.buf.read32(DATA_AT + 16) as usize;
            let divisor = (dev.buf.read32(DATA_AT + 20) & 0xffff) as usize;
            let remainder = (dev.buf.read32(DATA_AT + 20) >> 16) as usize;
            if out_max < 64 {
                return Err(Error::Descriptor("NCM blocks out smaller than 64 bytes"));
            }
            ntb_out_max = out_max.min(NET_SLOT);
            // gala's blocks carry their datagram at offset 12.
            if divisor > 1 && 12 % divisor != remainder % divisor {
                log!(
                    warn,
                    "usb: port {}: NCM asks datagrams out at {remainder} mod {divisor}; gala's sit at 12",
                    dev.path
                );
            }
            // SET_NTB_INPUT_SIZE (6.2.7): blocks in no larger than a slot.
            let size = (in_max.min(NET_SLOT) as u32).to_le_bytes();
            self.control_out(dev, 0x21, 0x86, 0, comm, &size)?;
        }
        // SET_INTERFACE: the data interface's setting with the endpoints.
        self.control(dev, 0x01, 11, u16::from(function.data_alt), u16::from(function.data), 0)?;
        // SET_ETHERNET_PACKET_FILTER: directed, broadcast, multicast. A
        // device may stall it (the filter is then its default, which
        // passes those); the stall halts endpoint 0, so it is reset.
        if let Err(e) = self.control_out(dev, 0x21, 0x43, 0x0e, comm, &[]) {
            log!(
                info,
                "usb: port {}: packet filter not set ({e}); the device's default stays",
                dev.path
            );
            self.recover_ep0(dev)?;
        }
        let notes = NotifyNote(notify);
        log!(
            info,
            "usb: {} on port {}, mac {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}, bulk in {:#x}/{} out {:#x}/{}, {notes}",
            function.model.name(),
            dev.path,
            mac[0],
            mac[1],
            mac[2],
            mac[3],
            mac[4],
            mac[5],
            bin.address,
            bin.mps,
            bout.address,
            bout.mps
        );
        dev.net = Some(Net {
            function,
            mac,
            in_dci,
            out_dci,
            rx_ring,
            tx_ring,
            rx,
            tx,
            rx_len: [None; NET_SLOTS],
            rx_next: 0,
            ncm_at: 0,
            tx_next: 0,
            tx_busy: 0,
            sequence: 0,
            ntb_out_max,
            link: true,
            connections: 0,
            notifications: cdc::Notifications::default(),
            last: None,
        });
        Ok(Kind::Net(function.model))
    }

    /// Configure Endpoint for a function's bulk IN and OUT endpoints (one
    /// ring each, transfers of up to `transfer` bytes) and its interrupt
    /// IN notification endpoint if it has one (read as a HID interface's:
    /// one packet per transfer into the device buffer's slices): the
    /// bulk endpoints' DCIs and rings.
    #[allow(clippy::type_complexity)]
    fn configure_endpoints(
        &mut self,
        dev: &mut Device<P::Mem>,
        bin: cdc::Bulk,
        bout: cdc::Bulk,
        notify: Option<cdc::Interrupt>,
        transfer: usize,
    ) -> Result<(u8, u8, Ring<P::Mem>, Ring<P::Mem>), Error> {
        let in_dci = (bin.address & 0xf) * 2 + 1;
        let out_dci = (bout.address & 0xf) * 2;
        let rx_ring = Ring::new(self.alloc(PAGE)?);
        let tx_ring = Ring::new(self.alloc(PAGE)?);
        let notify_dci = notify.map_or(0, |n| (n.address & 0xf) * 2 + 1);
        let intr = match notify {
            Some(_) => Some(Ring::new(self.alloc(PAGE)?)),
            None => None,
        };
        dev.input.zero(0, PAGE);
        let notify_flag = if notify.is_some() { 1 << notify_dci } else { 0 };
        dev.input.write32(4, 1 | 1 << in_dci | 1 << out_dci | notify_flag);
        self.write_slot_context(dev, u32::from(in_dci.max(out_dci).max(notify_dci)));
        if let (Some(n), Some(ring)) = (notify, intr.as_ref()) {
            let e = self.ctx(usize::from(notify_dci));
            let mps32 = u32::from(n.mps);
            dev.input.write32(e, interval(dev.speed, n.interval) << 16);
            // Error count 3, type interrupt IN.
            dev.input.write32(e + 4, 3 << 1 | 7 << 3 | mps32 << 16);
            let start = ring.start();
            dev.input.write32(e + 8, start as u32);
            dev.input.write32(e + 12, (start >> 32) as u32);
            dev.input.write32(e + 16, mps32 | mps32 << 16);
        }
        // Error count 3, type bulk IN (6) or OUT (2).
        for (dci, ty, mps, ring) in
            [(in_dci, 6, bin.mps, &rx_ring), (out_dci, 2, bout.mps, &tx_ring)]
        {
            let e = self.ctx(usize::from(dci));
            dev.input.write32(e + 4, 3 << 1 | ty << 3 | u32::from(mps) << 16);
            let start = ring.start();
            dev.input.write32(e + 8, start as u32);
            dev.input.write32(e + 12, (start >> 32) as u32);
            dev.input.write32(e + 16, transfer as u32);
        }
        let at = dev.input.phys();
        self.command([
            at as u32,
            (at >> 32) as u32,
            0,
            TRB_CONFIGURE_ENDPOINT << 10 | u32::from(dev.slot) << 24,
        ])?;
        if let Some(n) = notify {
            dev.dci = notify_dci;
            dev.intr = intr;
            dev.intr_mps = usize::from(n.mps).min(SLICE);
        }
        Ok((in_dci, out_dci, rx_ring, tx_ring))
    }

    /// Configures the device for its serial function: the bulk endpoints
    /// (and an ACM function's notification endpoint), the configuration,
    /// the data interface's setting; an FTDI chip is reset and its
    /// latency timer set. DTR and RTS stay off and the line's settings
    /// are the adapter's until `nt::serial` sets them (`serial_line`,
    /// `serial_modem`).
    fn configure_serial(
        &mut self,
        dev: &mut Device<P::Mem>,
        function: serial::Function,
    ) -> Result<Kind, Error> {
        let (bin, bout) = (function.bulk_in, function.bulk_out);
        if bin.mps <= 2 || bout.mps == 0 {
            return Err(Error::Descriptor("bulk endpoint packet size too small"));
        }
        let rx = self.alloc(SER_SLOT * SER_SLOTS)?;
        let tx = self.alloc(SER_SLOT * SER_SLOTS)?;
        let notify = function.notify.filter(|n| n.mps != 0);
        let (in_dci, out_dci, rx_ring, tx_ring) =
            self.configure_endpoints(dev, bin, bout, notify, SER_SLOT)?;
        // SET_CONFIGURATION.
        self.control(dev, 0x00, 9, u16::from(function.configuration), 0, 0)?;
        if function.data_alt != 0 {
            // SET_INTERFACE: the data interface's setting with the endpoints.
            let (alt, data) = (u16::from(function.data_alt), u16::from(function.data));
            self.control(dev, 0x01, 11, alt, data, 0)?;
        }
        let control = u16::from(function.control);
        match function.model {
            serial::Model::Acm => {
                // DTR and RTS off until a program opens the port.
                let value = serial::control_line_state(false, false);
                if let Err(e) = self.control_out(
                    dev,
                    serial::ACM_REQUEST_TYPE,
                    serial::SET_CONTROL_LINE_STATE,
                    value,
                    control,
                    &[],
                ) {
                    log!(
                        info,
                        "usb: serial: port {}: SET_CONTROL_LINE_STATE refused ({e}); the function has no DTR and RTS",
                        dev.path
                    );
                    self.recover_ep0(dev)?;
                }
            }
            serial::Model::Ftdi => {
                let t = serial::FTDI_REQUEST_TYPE;
                self.control_out(dev, t, serial::FTDI_RESET, 0, 0, &[])?;
                self.control_out(
                    dev,
                    t,
                    serial::FTDI_MODEM_CTRL,
                    serial::ftdi_modem(false, false),
                    0,
                    &[],
                )?;
                self.control_out(dev, t, serial::FTDI_SET_FLOW_CTRL, 0, 0, &[])?;
                let latency = serial::FTDI_LATENCY_MS;
                self.control_out(dev, t, serial::FTDI_SET_LATENCY_TIMER, latency, 0, &[])?;
            }
        }
        log!(
            info,
            "usb: serial: {} on port {} ({:04x}:{:04x}), bulk in {:#x}/{} out {:#x}/{}, {}",
            function.model.name(),
            dev.path,
            dev.vendor,
            dev.product,
            bin.address,
            bin.mps,
            bout.address,
            bout.mps,
            SerNote(function, notify)
        );
        dev.ser = Some(Ser {
            function,
            in_dci,
            out_dci,
            rx_ring,
            tx_ring,
            rx,
            tx,
            rx_len: [None; SER_SLOTS],
            rx_next: 0,
            rx_at: 0,
            tx_next: 0,
            tx_busy: 0,
            // ACM has no CTS: taken as on, so a CTS handshake does not
            // hold what is sent forever; DSR and DCD off until a
            // SERIAL_STATE says otherwise. An FTDI's first packet says.
            lines: serial::CTS,
            errors: 0,
            ring: false,
            brk: false,
            notifications: cdc::Notifications::default(),
            states: 0,
            bytes_in: 0,
            bytes_out: 0,
        });
        Ok(Kind::Serial(function.model))
    }

    /// Configures the device for its Bulk-Only mass-storage interface:
    /// the bulk endpoints, the configuration, the interface's setting,
    /// Get Max LUN (BOT 3.2; a stick with one LUN may stall it). The
    /// stick is readied and read by `storage::Bot` through
    /// `Xhci::storage_start` and `storage_poll`, outside set-up.
    fn configure_storage(
        &mut self,
        dev: &mut Device<P::Mem>,
        function: storage::Function,
    ) -> Result<Kind, Error> {
        let (bin, bout) = (function.bulk_in, function.bulk_out);
        if bin.mps == 0 || bout.mps == 0 {
            return Err(Error::Descriptor("bulk endpoint packet size 0"));
        }
        let buf = self.alloc(MSC_BUF)?;
        let off = (buf.phys() % MSC_BUF as u64) as usize;
        let window = if off + MSC_WINDOW <= MSC_BUF { 0 } else { MSC_BUF - off };
        let (in_dci, out_dci, in_ring, out_ring) =
            self.configure_endpoints(dev, bin, bout, None, MSC_WINDOW)?;
        // SET_CONFIGURATION.
        self.control(dev, 0x00, 9, u16::from(function.configuration), 0, 0)?;
        let iface = u16::from(function.interface);
        if function.alt != 0 {
            // SET_INTERFACE: the Bulk-Only setting.
            self.control(dev, 0x01, 11, u16::from(function.alt), iface, 0)?;
        }
        let max_lun = match self.control(dev, 0xa1, storage::REQUEST_MAX_LUN, 0, iface, 1) {
            Ok(()) => dev.buf.read32(DATA_AT) as u8 & 0x0f,
            Err(_) => {
                self.recover_ep0(dev)?;
                0
            }
        };
        log!(
            info,
            "usb: mass storage on port {} ({:04x}:{:04x}), interface {} setting {}, bulk in {:#x}/{} out {:#x}/{}, {} LUN(s) (LUN 0 read)",
            dev.path,
            dev.vendor,
            dev.product,
            function.interface,
            function.alt,
            bin.address,
            bin.mps,
            bout.address,
            bout.mps,
            u32::from(max_lun) + 1
        );
        dev.msc = Some(Msc {
            function,
            in_dci,
            out_dci,
            in_ring,
            out_ring,
            buf,
            window,
            busy: None,
            done: None,
            max_lun,
        });
        Ok(Kind::Storage)
    }

    /// Queues a bulk IN transfer into a serial adapter's rx slot `k`.
    fn queue_ser_rx(ser: &mut Ser<P::Mem>, k: usize) {
        let at = ser.rx.phys() + (k * SER_SLOT) as u64;
        ser.rx_ring.push([
            at as u32,
            (at >> 32) as u32,
            SER_SLOT as u32,
            TRB_NORMAL << 10 | TRB_IOC | TRB_ISP,
        ]);
    }

    /// Queues a device's interrupt transfers (and an adapter's bulk IN
    /// ones) and rings their doorbells.
    fn start_transfers(&mut self, dev: &mut Device<P::Mem>) {
        if dev.intr.is_some() {
            for k in 0..INTERRUPT_TRBS {
                self.queue_interrupt(dev, k);
            }
            let (slot, dci) = (dev.slot, dev.dci);
            self.ring(slot, u32::from(dci));
        }
        if let Some(net) = dev.net.as_mut() {
            for k in 0..NET_SLOTS {
                Self::queue_rx(net, k);
            }
            let (slot, dci) = (dev.slot, net.in_dci);
            self.ring(slot, u32::from(dci));
        }
        if let Some(ser) = dev.ser.as_mut() {
            for k in 0..SER_SLOTS {
                Self::queue_ser_rx(ser, k);
            }
            let (slot, dci) = (dev.slot, ser.in_dci);
            self.ring(slot, u32::from(dci));
        }
    }

    /// Queues a bulk IN transfer into rx slot `k`.
    fn queue_rx(net: &mut Net<P::Mem>, k: usize) {
        let at = net.rx.phys() + (k * NET_SLOT) as u64;
        net.rx_ring.push([
            at as u32,
            (at >> 32) as u32,
            NET_SLOT as u32,
            TRB_NORMAL << 10 | TRB_IOC | TRB_ISP,
        ]);
    }

    /// Queues a transfer into slice `k` of the device's buffer.
    fn queue_interrupt(&mut self, dev: &mut Device<P::Mem>, k: usize) {
        let Some(ring) = dev.intr.as_mut() else { return };
        let at = dev.buf.phys() + (k * SLICE) as u64;
        ring.push([
            at as u32,
            (at >> 32) as u32,
            dev.intr_mps as u32,
            TRB_NORMAL << 10 | TRB_IOC | TRB_ISP,
        ]);
    }
}

/// Counters for the log and the `usb:` line at exit.
#[derive(Debug, Default, Clone, Copy)]
pub struct Stats {
    pub reports: u64,
    pub errors: u64,
    /// Devices set up after the controller started, and devices gone.
    pub attached: u64,
    pub detached: u64,
    /// Devices plugged in that could not be set up.
    pub failed: u64,
}

/// Where a device to be set up is: its path, speed, the hub and port it
/// is on (None: a root port) and the TT that serves it.
#[derive(Clone, Copy, Debug)]
struct Place {
    path: Path,
    speed: u32,
    parent: Option<(u8, u8)>,
    tt: (u8, u8),
}

impl Place {
    fn root(controller: u8, port: u8, speed: u32) -> Self {
        Self { path: Path { controller, port, route: 0 }, speed, parent: None, tt: (0, 0) }
    }
}

/// What a root port or a hub's port holds, as the driver follows it
/// (`Xhci::service`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Port {
    /// Nothing connected.
    Empty,
    /// A device connected at `since` (ns), waiting out its debounce.
    Debounce { since: u64 },
    /// The port was reset at `since`; its device is set up once the
    /// port is enabled and the recovery time has passed.
    Resetting { since: u64 },
    /// Its device is `devices[i]`.
    Device(u8),
    /// A device that could not be set up, left until it is unplugged.
    Failed,
}

/// What a look at a port saw (a root port's PORTSC, a hub port's
/// GetPortStatus).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observed {
    pub connected: bool,
    /// The connection changed since the last look.
    pub changed: bool,
    pub enabled: bool,
    /// The device's speed ID, once the port is enabled.
    pub speed: u32,
}

/// What a port's look asks of the driver (`step`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Nothing,
    /// A device came: its debounce starts.
    Plugged,
    /// Its debounce is over and the port is not enabled: reset it.
    Reset,
    /// The port is enabled (reset and recovered, or a USB 3 port that
    /// enabled itself): set its device up.
    Attach,
    /// The reset did not complete in time: the device is not used.
    ResetTimeout,
}

/// One look at a port in `state` that showed `seen` at `now`: the port's
/// state after it, the state it was in if its device went (unplugged,
/// or unplugged and plugged in again between two looks: a connection
/// change under a device), and what to do. A debounced connection is
/// reset only if `may_reset` (no other device behind a hub is being
/// reset). The same machine runs a root port and a hub's port.
pub fn step(state: Port, seen: Observed, now: u64, may_reset: bool) -> (Port, Option<Port>, Step) {
    let mut state = state;
    let mut gone = None;
    if state != Port::Empty && (!seen.connected || seen.changed) {
        gone = Some(state);
        state = Port::Empty;
    }
    if !seen.connected {
        return (state, gone, Step::Nothing);
    }
    let (state, action) = match state {
        Port::Empty => (Port::Debounce { since: now }, Step::Plugged),
        Port::Debounce { since } if now.saturating_sub(since) >= DEBOUNCE => {
            if seen.enabled {
                (state, Step::Attach)
            } else if may_reset {
                (Port::Resetting { since: now }, Step::Reset)
            } else {
                (state, Step::Nothing)
            }
        }
        Port::Resetting { since } => {
            let waited = now.saturating_sub(since);
            if seen.enabled && waited >= RESET_RECOVERY {
                (state, Step::Attach)
            } else if waited > RESET_TIMEOUT {
                (Port::Failed, Step::ResetTimeout)
            } else {
                (state, Step::Nothing)
            }
        }
        _ => (state, Step::Nothing),
    };
    (state, gone, action)
}

/// When a port in `state` next needs a look whatever changes: its
/// debounce's end, its reset's recovery (then every 10 ms until it
/// completes or times out).
fn due(state: Port, now: u64) -> Option<u64> {
    match state {
        Port::Debounce { since } => Some(since + DEBOUNCE),
        Port::Resetting { since } => Some((since + RESET_RECOVERY).max(now + 10 * MS)),
        _ => None,
    }
}

fn earliest(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// A device that came or went (`Xhci::service`), for the caller's
/// events and for the class drivers above (the network stack follows an
/// adapter's `id`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    Attached {
        path: Path,
        id: u32,
        kind: &'static str,
        vendor: u16,
        product: u16,
        slot: u8,
    },
    Detached {
        path: Path,
        id: u32,
        kind: &'static str,
        vendor: u16,
        product: u16,
        slot: u8,
    },
    /// A device plugged in and not set up (the log says why).
    Failed {
        path: Path,
    },
}

impl Change {
    /// Whether an Ethernet adapter came or went.
    pub fn is_net(&self) -> bool {
        matches!(self, Change::Attached { kind, .. } | Change::Detached { kind, .. }
            if *kind == "CDC-ECM" || *kind == "CDC-NCM")
    }

    /// Whether a serial adapter came or went.
    pub fn is_serial(&self) -> bool {
        matches!(self, Change::Attached { kind, .. } | Change::Detached { kind, .. }
            if *kind == serial::Model::Acm.name() || *kind == serial::Model::Ftdi.name())
    }
}

/// The adapter in use (`Xhci::net_adapter`): which device it is, its MAC
/// address and model.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Adapter {
    pub id: u32,
    pub port: u8,
    pub mac: [u8; 6],
    pub model: cdc::Model,
    /// Its link, as its last NETWORK_CONNECTION said (`net_link_up`).
    pub link: bool,
    /// Whether it is still used (no transfer of its failed).
    pub used: bool,
}

/// A HID report taken off the event ring but not yet read: the device's
/// index, its buffer's slice, the bytes in it. A slice is queued at most
/// once, so `PENDING` of them never overflow.
#[derive(Clone, Copy, Default)]
struct Report {
    dev: u8,
    k: u8,
    len: u8,
}

pub struct Xhci<P: Platform> {
    hc: Hc<P>,
    devices: [Option<Device<P::Mem>>; MAX_DEVICES],
    pub version: u16,
    pub stats: Stats,
    /// Reports taken while the network was served (`drain`), read by
    /// the next `poll`, in order.
    pending: [Report; PENDING],
    pending_at: usize,
    pending_len: usize,
    /// Each root port's state (port N at N - 1).
    ports: [Port; MAX_PORTS],
    /// Devices set up so far (the last one's `id`).
    ids: u32,
    /// The releases an unplugged keyboard or mouse leaves (`poll` hands
    /// them on first): no key stays down for a device that is gone.
    releases: [Option<hid::Event>; RELEASES],
    /// What the events read since `take_activity` were (`ACTIVITY_*`).
    activity: u32,
    /// Whether interrupter 0 signals its events (`enable_interrupts`).
    interrupts: bool,
}

/// What the events `drain` read were about (`Xhci::take_activity`): a
/// HID report, an adapter's frame, a serial adapter's bytes, a stick's
/// transfer, a port's or a hub's change.
pub const ACTIVITY_HID: u32 = 1 << 0;
pub const ACTIVITY_NET: u32 = 1 << 1;
pub const ACTIVITY_SERIAL: u32 = 1 << 2;
pub const ACTIVITY_STICK: u32 = 1 << 3;
pub const ACTIVITY_PORT: u32 = 1 << 4;
pub const ACTIVITY_HUB: u32 = 1 << 5;

impl<P: Platform> Xhci<P> {
    /// Resets and starts the controller whose registers `p` reaches
    /// (`regs_len` bytes of them) and sets up the devices on its root
    /// ports: the first controller (`start_as`).
    pub fn start(p: P, regs_len: usize) -> Result<Self, Error> {
        Self::start_as(p, regs_len, 0)
    }

    /// `start` for controller `controller` (from 0): its devices' paths
    /// say it from the second on, and their ids carry it in bits 16 and
    /// up, so ids differ across controllers. The devices behind hubs
    /// found here are set up by the `service` calls that follow.
    pub fn start_as(mut p: P, regs_len: usize, controller: u8) -> Result<Self, Error> {
        let caplength = (p.read32(CAPLENGTH) & 0xff) as usize;
        let version = (p.read32(CAPLENGTH) >> 16) as u16;
        let hcs1 = p.read32(HCSPARAMS1);
        let hcs2 = p.read32(HCSPARAMS2);
        let hcc1 = p.read32(HCCPARAMS1);
        let op = caplength;
        let db = (p.read32(DBOFF) & !3) as usize;
        let rt = (p.read32(RTSOFF) & !0x1f) as usize;
        let slots = (hcs1 & 0xff).min(MAX_DEVICES as u32) as u8;
        let ports = (hcs1 >> 24) as u8;
        let ac64 = hcc1 & 1 != 0;
        let csz = if hcc1 & 1 << 2 != 0 { 64 } else { 32 };

        bios_handoff(&mut p, (hcc1 >> 16) as usize * 4, regs_len);

        if !hw::wait_for(&p, SECOND, |p| p.read32(op + USBSTS) & STS_CNR == 0) {
            return Err(Error::Timeout("controller ready"));
        }
        if p.read32(op + USBCMD) & CMD_RS != 0 {
            let cmd = p.read32(op + USBCMD);
            p.write32(op + USBCMD, cmd & !CMD_RS);
            if !hw::wait_for(&p, 100 * MS, |p| p.read32(op + USBSTS) & STS_HCH != 0) {
                return Err(Error::Timeout("halt"));
            }
        }
        p.write32(op + USBCMD, CMD_HCRST);
        hw::delay(&p, MS);
        if !hw::wait_for(&p, SECOND, |p| {
            p.read32(op + USBCMD) & CMD_HCRST == 0 && p.read32(op + USBSTS) & STS_CNR == 0
        }) {
            return Err(Error::Timeout("reset"));
        }
        let pagesize = p.read32(op + PAGESIZE);
        if pagesize & 1 == 0 {
            return Err(Error::PageSize(pagesize));
        }

        let alloc = |p: &mut P, bytes| -> Result<P::Mem, Error> {
            let m = p.alloc(bytes).ok_or(Error::NoMemory)?;
            if !ac64 && m.phys() + m.len() as u64 > 1 << 32 {
                return Err(Error::Above4G);
            }
            Ok(m)
        };
        let mut dcbaa = alloc(&mut p, PAGE)?;
        let scratchpads = (hcs2 >> 27 & 0x1f) | (hcs2 >> 21 & 0x1f) << 5;
        let scratch = if scratchpads == 0 {
            None
        } else if scratchpads > MAX_SCRATCHPADS {
            return Err(Error::Scratchpads(scratchpads));
        } else {
            let mut array = alloc(&mut p, scratchpads as usize * 8)?;
            let bufs = alloc(&mut p, scratchpads as usize * PAGE)?;
            for i in 0..scratchpads as usize {
                let at = bufs.phys() + (i * PAGE) as u64;
                array.write32(i * 8, at as u32);
                array.write32(i * 8 + 4, (at >> 32) as u32);
            }
            dcbaa.write32(0, array.phys() as u32);
            dcbaa.write32(4, (array.phys() >> 32) as u32);
            Some((array, bufs))
        };
        let cmd = Ring::new(alloc(&mut p, PAGE)?);
        // The event ring's segment, then its one-entry segment table.
        let mut events = alloc(&mut p, 2 * PAGE)?;
        let seg = events.phys();
        events.write32(PAGE, seg as u32);
        events.write32(PAGE + 4, (seg >> 32) as u32);
        events.write32(PAGE + 8, RING_TRBS as u32);

        p.write32(op + CONFIG, u32::from(slots));
        p.write64(op + DCBAAP, dcbaa.phys());
        p.write64(op + CRCR, cmd.start());
        p.write32(rt + IR0 + ERSTSZ, 1);
        p.write64(rt + IR0 + ERDP, seg);
        p.write64(rt + IR0 + ERSTBA, seg + PAGE as u64);
        p.write32(op + USBCMD, CMD_RS);
        if !hw::wait_for(&p, 100 * MS, |p| p.read32(op + USBSTS) & STS_HCH == 0) {
            return Err(Error::Timeout("run"));
        }

        let mut hc = Hc {
            p,
            op,
            rt,
            db,
            ac64,
            csz,
            ports,
            slots,
            dcbaa,
            _scratch: scratch,
            cmd,
            events,
            deq: 0,
            ccs: TRB_CYCLE,
            strays: 0,
            deferred: [[0; 4]; DEFERRED],
            deferred_at: 0,
            deferred_len: 0,
            gone: 0,
            port_events: 0,
            stale: 0,
            seen: [None; SEEN],
            seen_lost: 0,
            controller,
        };
        log!(
            info,
            "usb: xhci: version {}.{:02x}, {} ports, {} slots used, {}-byte contexts, {}-bit, {} scratchpads",
            version >> 8,
            version & 0xff,
            ports,
            slots,
            csz,
            if ac64 { 64 } else { 32 },
            scratchpads
        );
        let mut devices: [Option<Device<P::Mem>>; MAX_DEVICES] = core::array::from_fn(|_| None);
        let mut ports = [Port::Empty; MAX_PORTS];
        let mut used = 0;
        let mut ids = 0;
        for port in connected_ports(&mut hc).iter().flatten() {
            let (port, speed) = *port;
            // `connected_ports` gives the first MAX_PORTS ports.
            let Some(state) = ports.get_mut(usize::from(port - 1)) else { continue };
            *state = Port::Failed;
            if used == MAX_DEVICES {
                log!(warn, "usb: port {port}: more than {MAX_DEVICES} devices; not set up");
                continue;
            }
            match setup(&mut hc, Place::root(controller, port, speed)) {
                Ok(mut dev) => {
                    ids += 1;
                    dev.id = u32::from(controller) << 16 | ids;
                    devices[used] = Some(dev);
                    *state = Port::Device(used as u8);
                    used += 1;
                }
                Err(e) => log!(
                    warn,
                    "usb: port {}: device not used: {e}",
                    Path { controller, port, route: 0 }
                ),
            }
        }
        // A device on a port that could not be enabled is not set up
        // either, until it is plugged in again.
        for port in 1..=hc.ports.min(MAX_PORTS as u8) {
            let state = &mut ports[usize::from(port - 1)];
            if *state == Port::Empty && hc.p.read32(hc.portsc(port)) & PORT_CCS != 0 {
                *state = Port::Failed;
            }
        }
        let mut xhci = Self {
            hc,
            devices,
            version,
            stats: Stats::default(),
            pending: [Report::default(); PENDING],
            pending_at: 0,
            pending_len: 0,
            ports,
            ids,
            releases: [None; RELEASES],
            activity: 0,
            interrupts: false,
        };
        // The interrupt and bulk IN transfers, queued once every device
        // is set up (their events would otherwise come among the
        // commands').
        for dev in xhci.devices.iter_mut().flatten() {
            xhci.hc.start_transfers(dev);
        }
        Ok(xhci)
    }

    /// Looks at the root ports and the hubs' ports: a device unplugged is
    /// let go of (its slot disabled, its memory freed, a keyboard's keys
    /// released; a hub's devices first); one plugged in is debounced, its
    /// port reset and the device set up as at boot. Each step is taken
    /// when its time has come, so this is called again and again (on the
    /// controller's interrupt, and at the time it returns) rather than
    /// waiting: only setting a device up waits, for its commands and
    /// control transfers, and a hub's port is read with a control
    /// transfer. `f` is told of each device that came, went or could not
    /// be set up. The controller's events are read first. When the next
    /// look is due (ns) if a port is waiting on a time: a debounce, a
    /// reset, a hub's power; None if only a change can move one.
    pub fn service(&mut self, mut f: impl FnMut(Change)) -> Option<u64> {
        self.drain(RING_TRBS);
        let mut next: Option<u64> = None;
        for port in 1..=self.hc.ports.min(MAX_PORTS as u8) {
            let i = usize::from(port - 1);
            let r = self.hc.portsc(port);
            let v = self.hc.p.read32(r);
            if v & PORT_CHANGES != 0 {
                self.hc.p.write32(r, v & PORT_PRESERVE | v & PORT_CHANGES);
            }
            let seen = Observed {
                connected: v & PORT_CCS != 0,
                changed: v & PORT_CSC != 0,
                enabled: v & PORT_PED != 0,
                speed: v >> 10 & 0xf,
            };
            let place = Place::root(self.hc.controller, port, seen.speed);
            let now = self.hc.p.now_ns();
            let (state, gone, action) = step(self.ports[i], seen, now, true);
            self.ports[i] = state;
            if let Some(gone) = gone {
                self.unplugged(place.path, gone, &mut f);
            }
            match action {
                Step::Nothing => {}
                Step::Plugged => log!(info, "usb: port {}: device plugged in", place.path),
                Step::Reset => self.hc.p.write32(r, v & PORT_PRESERVE | PORT_PR),
                Step::Attach => self.ports[i] = self.attach(place, &mut f),
                Step::ResetTimeout => {
                    log!(
                        warn,
                        "usb: port {}: reset did not complete; the device is not used",
                        place.path
                    );
                    self.stats.failed += 1;
                    f(Change::Failed { path: place.path });
                }
            }
            next = earliest(next, due(self.ports[i], now));
        }
        for h in 0..MAX_DEVICES {
            let hub = self.devices[h]
                .as_ref()
                .is_some_and(|d| !d.dead && matches!(d.kind, Some(Kind::Hub(_))));
            if hub {
                next = earliest(next, self.service_hub(h, &mut f));
            }
        }
        next
    }

    /// Looks at hub `devices[h]`'s ports, as `service` does the root
    /// ports': those its status change endpoint named, every one once
    /// their power is good, and those waiting on a time that has come,
    /// each read with GetPortStatus and its changes cleared. A hub that
    /// does not answer is no longer used (its own port says when it is
    /// gone). When its next look is due.
    fn service_hub(&mut self, h: usize, f: &mut impl FnMut(Change)) -> Option<u64> {
        let now = self.hc.p.now_ns();
        let mut next = None;
        // Only one device behind a hub is reset (and so at address 0) at
        // a time on the controller (USB 2.0 9.1.2): a reset waits while
        // another is under way.
        let mut resetting = self.devices.iter().flatten().any(|d| match d.kind.as_ref() {
            Some(Kind::Hub(s)) => s.ports.iter().any(|p| matches!(p, Port::Resetting { .. })),
            _ => false,
        });
        let (path, slot, speed, tt, look, followed, usb3) = {
            let dev = self.devices[h].as_mut()?;
            let Some(Kind::Hub(s)) = dev.kind.as_mut() else { return None };
            let followed = s.desc.followed();
            let all = ((1u32 << (followed + 1)) - 2) as u16;
            // Its ports are read once their power is good (USB 2.0
            // 11.23.2.1, bPwrOn2PwrGood); the changes said before wait.
            let mut look = 0;
            match s.ready_at {
                Some(at) if now >= at => {
                    s.ready_at = None;
                    look |= all;
                    log!(info, "usb: hub {}: its ports are powered; their status read", dev.path);
                }
                Some(at) => return Some(at),
                None => {}
            }
            look |= core::mem::take(&mut s.changed);
            for p in 1..=followed {
                let state = s.ports[usize::from(p - 1)];
                match due(state, now) {
                    Some(at) if at <= now => look |= 1 << p,
                    at => next = earliest(next, at),
                }
                if matches!(state, Port::Resetting { .. }) {
                    look |= 1 << p;
                }
            }
            let up = hub::Upstream { slot: dev.slot, speed: dev.speed, tt: dev.tt };
            (dev.path, up.slot, up.speed, up.tt, look, followed, s.desc.usb3)
        };
        if look & 1 != 0 {
            self.hub_status(h);
        }
        for p in 1..=followed {
            if look & 1 << p == 0 {
                continue;
            }
            let st = self.hub_port_status(h, p, usb3)?;
            let Some(child) = path.below(p) else { continue };
            let i = usize::from(p - 1);
            let state = match self.devices[h].as_ref().and_then(|d| d.kind.as_ref()) {
                Some(Kind::Hub(s)) => s.ports[i],
                _ => return None,
            };
            let seen = Observed {
                connected: st.connected(),
                changed: st.connect_changed(),
                enabled: st.enabled(),
                speed: st.speed(),
            };
            let (mut state, gone, action) = step(state, seen, now, !resetting);
            if let Some(gone) = gone {
                self.unplugged(child, gone, f);
            }
            match action {
                Step::Nothing => {}
                Step::Plugged => log!(info, "usb: port {child}: device plugged in"),
                Step::Reset => {
                    log!(info, "usb: hub {path}: port {p}: reset");
                    resetting = true;
                    if !self.hub_request(h, hub::SET_FEATURE, hub::PORT_RESET, p) {
                        return None;
                    }
                }
                Step::Attach => {
                    let up = hub::Upstream { slot, speed, tt };
                    let place = Place {
                        path: child,
                        speed: seen.speed,
                        parent: Some((h as u8, p)),
                        tt: hub::transaction_translator(up, p, seen.speed),
                    };
                    state = self.attach(place, f);
                }
                Step::ResetTimeout => {
                    log!(
                        warn,
                        "usb: port {child}: the hub's reset of its port did not complete; the device is not used"
                    );
                    self.stats.failed += 1;
                    f(Change::Failed { path: child });
                }
            }
            if let Some(Some(Kind::Hub(s))) = self.devices[h].as_mut().map(|d| d.kind.as_mut()) {
                s.ports[i] = state;
            }
            next = earliest(next, due(state, now));
        }
        next
    }

    /// The hub's own status (GetHubStatus, USB 2.0 11.24.2.6): a change
    /// of its local power or an over-current, logged and cleared.
    fn hub_status(&mut self, h: usize) {
        let Some(dev) = self.devices[h].as_mut() else { return };
        if let Err(e) = self.hc.control(dev, hub::FROM_HUB, hub::GET_STATUS, 0, 0, 4) {
            log!(warn, "usb: hub {}: its status not read ({e})", dev.path);
            return;
        }
        let v = dev.buf.read32(DATA_AT);
        let (status, change) = (v as u16, (v >> 16) as u16);
        log!(
            info,
            "usb: hub {}: hub status {status:#06x} (local power {}, over current {}), changes {change:#06x}",
            dev.path,
            if status & 1 != 0 { "lost" } else { "good" },
            if status & 2 != 0 { "yes" } else { "no" }
        );
        for (bit, feature) in [(0, hub::C_HUB_LOCAL_POWER), (1, hub::C_HUB_OVER_CURRENT)] {
            if change & 1 << bit != 0 {
                let _ = self.hc.control_out(dev, hub::TO_HUB, hub::CLEAR_FEATURE, feature, 0, &[]);
            }
        }
    }

    /// A class request with no data to port `port` of hub `devices[h]`
    /// (SetPortFeature, ClearPortFeature); whether it was taken. A hub
    /// that refuses one is no longer used (logged).
    fn hub_request(&mut self, h: usize, request: u8, feature: u16, port: u8) -> bool {
        let Some(dev) = self.devices[h].as_mut() else { return false };
        match self.hc.control_out(dev, hub::TO_PORT, request, feature, u16::from(port), &[]) {
            Ok(()) => true,
            Err(e) => {
                log!(
                    warn,
                    "usb: hub {}: port {port}: request {request} feature {feature} refused ({e}); the hub is no longer used",
                    dev.path
                );
                dev.dead = true;
                self.stats.errors += 1;
                false
            }
        }
    }

    /// Port `port` of hub `devices[h]`: its status read and its changes
    /// cleared, the change logged; None if the hub does not answer (it
    /// is then no longer used).
    fn hub_port_status(&mut self, h: usize, port: u8, usb3: bool) -> Option<hub::PortStatus> {
        let dev = self.devices[h].as_mut()?;
        let read = self.hc.control(dev, hub::FROM_PORT, hub::GET_STATUS, 0, u16::from(port), 4);
        let mut raw = [0u8; 4];
        dev.buf.copy_out(DATA_AT, &mut raw);
        let st = match read.ok().and_then(|()| hub::PortStatus::parse(&raw, usb3)) {
            Some(st) => st,
            None => {
                log!(
                    warn,
                    "usb: hub {}: port {port}: its status not read; the hub is no longer used",
                    dev.path
                );
                dev.dead = true;
                self.stats.errors += 1;
                return None;
            }
        };
        if st.change != 0 {
            log!(info, "usb: hub {}: port {port}: {st}", dev.path);
            if let Some(Kind::Hub(s)) = dev.kind.as_mut() {
                s.port_changes += 1;
            }
        }
        for feature in st.clears() {
            if !self.hub_request(h, hub::CLEAR_FEATURE, feature, port) {
                return None;
            }
        }
        Some(st)
    }

    /// The device a port showed is gone (`state`, the port's state till
    /// then): let go of if it was set up.
    fn unplugged(&mut self, path: Path, state: Port, f: &mut impl FnMut(Change)) {
        match state {
            Port::Empty => {}
            Port::Device(d) => {
                log!(info, "usb: port {path}: device unplugged");
                self.detach(usize::from(d), f);
            }
            Port::Failed => log!(info, "usb: port {path}: device unplugged"),
            Port::Debounce { .. } | Port::Resetting { .. } => {
                log!(info, "usb: port {path}: device unplugged before it was set up")
            }
        }
    }

    /// Sets up the device at `place` (its port enabled) and starts its
    /// transfers; the port's state from now on.
    fn attach(&mut self, place: Place, f: &mut impl FnMut(Change)) -> Port {
        let path = place.path;
        log!(info, "usb: port {path}: device connected, speed {}", speed_name(place.speed));
        let Some(index) = self.devices.iter().position(Option::is_none) else {
            log!(warn, "usb: port {path}: more than {MAX_DEVICES} devices; not set up");
            self.stats.failed += 1;
            f(Change::Failed { path });
            return Port::Failed;
        };
        match setup(&mut self.hc, place) {
            Ok(mut dev) => {
                self.ids += 1;
                dev.id = u32::from(self.hc.controller) << 16 | self.ids;
                self.hc.start_transfers(&mut dev);
                self.stats.attached += 1;
                let kind = dev.kind.as_ref().map_or("?", Kind::name);
                f(Change::Attached {
                    path,
                    id: dev.id,
                    kind,
                    vendor: dev.vendor,
                    product: dev.product,
                    slot: dev.slot,
                });
                self.devices[index] = Some(dev);
                Port::Device(index as u8)
            }
            Err(e) => {
                log!(warn, "usb: port {path}: device not used: {e}");
                self.stats.failed += 1;
                f(Change::Failed { path });
                Port::Failed
            }
        }
    }

    /// Lets go of `devices[index]`, which was unplugged (or whose hub
    /// was): a hub's devices first, then its reports not yet read
    /// dropped, a keyboard's keys and a mouse's buttons released, its
    /// slot disabled and its memory freed.
    fn detach(&mut self, index: usize, f: &mut impl FnMut(Change)) {
        // Behind a hub that goes: its devices go first, the deepest
        // first, so no slot is disabled under one still enabled below it.
        for child in 0..MAX_DEVICES {
            let below = self.devices[child]
                .as_ref()
                .is_some_and(|d| d.parent.is_some_and(|(p, _)| usize::from(p) == index));
            if below {
                if let Some(d) = self.devices[child].as_ref() {
                    log!(info, "usb: port {}: gone with its hub", d.path);
                }
                self.detach(child, f);
            }
        }
        let Some(mut dev) = self.devices.get_mut(index).and_then(Option::take) else { return };
        // Its reports put aside and not read.
        let mut kept = 0;
        for k in 0..self.pending_len {
            let r = self.pending[(self.pending_at + k) % PENDING];
            if usize::from(r.dev) != index {
                self.pending[(self.pending_at + kept) % PENDING] = r;
                kept += 1;
            }
        }
        self.pending_len = kept;
        let mut release = |e| {
            if let Some(slot) = self.releases.iter_mut().find(|s| s.is_none()) {
                *slot = Some(e);
            }
        };
        match dev.kind.as_mut() {
            Some(Kind::Keyboard(kb)) => kb.report(&[0; 8], &mut release),
            Some(Kind::Mouse(_)) => {
                release(hid::Event::Pointer { dx: 0, dy: 0, buttons: 0, dz: 0 })
            }
            Some(Kind::Touch(t)) => t.tracker.release(&mut release),
            _ => {}
        }
        let kind = dev.kind.as_ref().map_or("?", Kind::name);
        let (port, id, vendor, product, slot) =
            (dev.path, dev.id, dev.vendor, dev.product, dev.slot);
        if let Some(Kind::Hub(h)) = dev.kind.as_ref() {
            log!(
                info,
                "usb: hub {port}: gone ({} status change reports, {} port changes read)",
                h.reports,
                h.port_changes
            );
        }
        if let Some(ser) = dev.ser.as_ref() {
            log!(
                info,
                "usb: serial: port {port}: {kind} gone ({} bytes in, {} out, {} SERIAL_STATE notifications)",
                ser.bytes_in,
                ser.bytes_out,
                ser.states
            );
        }
        if let Some(net) = dev.net.as_ref() {
            let m = net.mac;
            log!(
                info,
                "usb: cdc: port {port}: {kind} adapter {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} gone ({} NETWORK_CONNECTION notifications read)",
                m[0],
                m[1],
                m[2],
                m[3],
                m[4],
                m[5],
                net.connections
            );
        }
        let freed = self.hc.release(dev);
        log!(
            info,
            "usb: port {port}: {kind} {vendor:04x}:{product:04x} on slot {slot} gone; {}",
            if freed { "the slot disabled" } else { "the slot not disabled, its memory kept" }
        );
        self.stats.detached += 1;
        f(Change::Detached { path: port, id, kind, vendor, product, slot });
    }

    /// Whether a port still waits on a time (a debounce, a reset) or a
    /// hub's ports on their power: the devices at boot not all set up.
    pub fn settling(&self) -> bool {
        let busy = |p: &Port| matches!(p, Port::Debounce { .. } | Port::Resetting { .. });
        self.ports.iter().any(busy)
            || self.devices.iter().flatten().filter(|d| !d.dead).any(|d| match d.kind.as_ref() {
                Some(Kind::Hub(h)) => h.ready_at.is_some() || h.ports.iter().any(busy),
                _ => false,
            })
    }

    /// Each hub in use with its path, for the state dump.
    pub fn hub_list(&self, mut f: impl FnMut(Path, &HubState)) {
        for d in self.devices.iter().flatten() {
            if let Some(Kind::Hub(h)) = d.kind.as_ref() {
                f(d.path, h);
            }
        }
    }

    /// Each root port's state, for the state dump.
    pub fn ports(&self) -> impl Iterator<Item = (u8, Port)> + '_ {
        let n = usize::from(self.hc.ports).min(MAX_PORTS);
        self.ports[..n].iter().enumerate().map(|(i, p)| (i as u8 + 1, *p))
    }

    /// A device set up, for the state dump: its port, id, slot, what it
    /// is read as, vendor and product, and whether it is still read.
    pub fn device_list(
        &self,
    ) -> impl Iterator<Item = (Path, u32, u8, &'static str, u16, u16, bool)> + '_ {
        self.devices.iter().flatten().map(|d| {
            (
                d.path,
                d.id,
                d.slot,
                d.kind.as_ref().map_or("?", Kind::name),
                d.vendor,
                d.product,
                !d.dead,
            )
        })
    }

    /// Port Status Change events read, events of disabled slots dropped,
    /// and events set aside now.
    pub fn event_counts(&self) -> (u64, u64, usize) {
        (self.hc.port_events, self.hc.stale, self.hc.deferred_len)
    }

    /// The devices set up: (port, what it is read as).
    /// The touch screens in use and the most contacts any follows.
    pub fn touch_screens(&self) -> (u32, u32) {
        let mut out = (0, 0);
        for d in self.devices.iter().flatten().filter(|d| !d.dead) {
            if let Some(Kind::Touch(t)) = d.kind.as_ref() {
                out = (out.0 + 1, out.1.max(t.contacts as u32));
            }
        }
        out
    }

    /// Each touch screen's port, contacts down and frames lost, for the
    /// state dump.
    pub fn touch_list(&self) -> impl Iterator<Item = (Path, usize, usize, u64, u64, u64)> + '_ {
        self.devices.iter().flatten().filter_map(|d| match d.kind.as_ref() {
            Some(Kind::Touch(t)) => Some((
                d.path,
                t.contacts,
                t.tracker.active(),
                t.frames.broken,
                t.frames.strays,
                t.tracker.ignored,
            )),
            _ => None,
        })
    }

    pub fn devices(&self) -> impl Iterator<Item = (Path, &'static str)> + '_ {
        self.devices.iter().flatten().map(|d| (d.path, d.kind.as_ref().map_or("?", Kind::name)))
    }

    /// Takes at most `limit` events of the controller's (at least one,
    /// at most a ring's worth: a controller writing events without end
    /// cannot keep the caller here): a network transfer done is noted in
    /// its device, a HID report is put aside for `poll`. The events
    /// taken.
    fn drain(&mut self, limit: usize) -> usize {
        let mut taken = 0;
        while taken < limit.clamp(1, RING_TRBS) {
            let Some(ev) = self.hc.next_pending() else { break };
            taken += 1;
            if trb_type(&ev) == TRB_PORT_STATUS_CHANGE {
                // `service` reads the ports themselves.
                self.hc.port_events += 1;
                self.activity |= ACTIVITY_PORT;
                continue;
            }
            if trb_type(&ev) != TRB_TRANSFER_EVENT {
                self.hc.stray(&ev);
                continue;
            }
            let slot = (ev[3] >> 24) as u8;
            let dci = (ev[3] >> 16 & 0x1f) as u8;
            let Some((index, dev)) = self
                .devices
                .iter_mut()
                .enumerate()
                .find_map(|(i, d)| d.as_mut().filter(|d| d.slot == slot).map(|d| (i, d)))
            else {
                if slot < 32 && self.hc.gone & 1 << slot != 0 {
                    // A transfer of a device unplugged, ended by the
                    // controller after its slot was disabled.
                    self.hc.stale += 1;
                } else {
                    self.hc.stray(&ev);
                }
                continue;
            };
            if dev.dead {
                continue;
            }
            let cc = completion(&ev);
            // A stick's transfer, failed or not: `storage_poll` says what
            // its completion means (a stall is part of Bulk-Only's
            // protocol, not a broken device).
            if let Some(msc) = dev.msc.as_mut()
                && (dci == msc.in_dci || dci == msc.out_dci)
            {
                match msc.busy {
                    Some((d, at, _)) if d == dci && param(&ev) == at => {
                        msc.done = Some((cc, (ev[2] & 0xff_ffff) as usize));
                        self.activity |= ACTIVITY_STICK;
                    }
                    _ => self.hc.stray(&ev),
                }
                continue;
            }
            if !matches!(cc, CC_SUCCESS | CC_SHORT_PACKET) {
                self.stats.errors += 1;
                dev.dead = true;
                log!(
                    warn,
                    "usb: port {}: {} transfer on endpoint {dci} failed (completion code {cc}); the device is no longer used",
                    dev.path,
                    dev.kind.as_ref().map_or("?", Kind::name)
                );
                continue;
            }
            let residual = (ev[2] & 0xff_ffff) as usize;
            if (dev.net.is_some() || dev.ser.is_some()) && dci == dev.dci {
                // An Ethernet function's notification (the link state is
                // the adapter's) or an ACM function's SERIAL_STATE: read
                // now, its transfer queued again.
                let Some(trb) = dev.intr.as_ref().and_then(|r| r.trb(param(&ev))) else {
                    self.hc.stray(&ev);
                    continue;
                };
                let k = (param(&trb).wrapping_sub(dev.buf.phys()) as usize) / SLICE;
                if k >= INTERRUPT_TRBS {
                    self.hc.stray(&ev);
                    continue;
                }
                let asked = (trb[2] & 0x1ffff) as usize;
                let len = asked.saturating_sub(residual).min(SLICE);
                let mut packet = [0u8; SLICE];
                dev.buf.copy_out(k * SLICE, &mut packet[..len]);
                let port = dev.path;
                if let Some(net) = dev.net.as_mut()
                    && !net.notified(port, &packet[..len])
                {
                    self.stats.errors += 1;
                }
                if let Some(ser) = dev.ser.as_mut()
                    && !ser.notified(port, &packet[..len])
                {
                    self.stats.errors += 1;
                }
                self.hc.queue_interrupt(dev, k);
                let (slot, dci) = (dev.slot, dev.dci);
                self.hc.ring(slot, u32::from(dci));
                continue;
            }
            if let Some(net) = dev.net.as_mut() {
                if dci == net.in_dci {
                    let Some(trb) = net.rx_ring.trb(param(&ev)) else {
                        self.hc.stray(&ev);
                        continue;
                    };
                    let k = (param(&trb).wrapping_sub(net.rx.phys()) as usize) / NET_SLOT;
                    let Some(len) = net.rx_len.get_mut(k) else {
                        self.hc.stray(&ev);
                        continue;
                    };
                    *len = Some(NET_SLOT.saturating_sub(residual) as u16);
                    self.activity |= ACTIVITY_NET;
                } else if dci == net.out_dci {
                    net.tx_busy = net.tx_busy.saturating_sub(1);
                } else {
                    self.hc.stray(&ev);
                }
                continue;
            }
            if let Some(ser) = dev.ser.as_mut() {
                if dci == ser.in_dci {
                    let Some(trb) = ser.rx_ring.trb(param(&ev)) else {
                        self.hc.stray(&ev);
                        continue;
                    };
                    let k = (param(&trb).wrapping_sub(ser.rx.phys()) as usize) / SER_SLOT;
                    if k >= SER_SLOTS {
                        self.hc.stray(&ev);
                        continue;
                    }
                    let mut len = SER_SLOT.saturating_sub(residual);
                    if ser.function.model == serial::Model::Ftdi {
                        // The status bytes come off every packet; what
                        // they say is the adapter's lines and errors.
                        let mut raw = [0u8; SER_SLOT];
                        ser.rx.copy_out(k * SER_SLOT, &mut raw[..len]);
                        let mps = usize::from(ser.function.bulk_in.mps);
                        let (data, status) = serial::ftdi_strip(&mut raw[..len], mps);
                        if let Some(st) = status {
                            ser.lines = st.lines;
                            ser.errors |= st.errors;
                        }
                        ser.rx.copy_in(k * SER_SLOT, &raw[..data]);
                        len = data;
                    }
                    ser.bytes_in += len as u64;
                    ser.rx_len[k] = Some(len as u16);
                    self.activity |= ACTIVITY_SERIAL;
                } else if dci == ser.out_dci {
                    ser.tx_busy = ser.tx_busy.saturating_sub(1);
                } else {
                    self.hc.stray(&ev);
                }
                continue;
            }
            if dci != dev.dci {
                self.hc.stray(&ev);
                continue;
            }
            let Some(trb) = dev.intr.as_ref().and_then(|r| r.trb(param(&ev))) else {
                self.hc.stray(&ev);
                continue;
            };
            let k = (param(&trb).wrapping_sub(dev.buf.phys()) as usize) / SLICE;
            if let Some(Kind::Hub(h)) = dev.kind.as_mut() {
                // The status change bitmap (USB 2.0 11.12.4): bit 0 the
                // hub, bit N port N; `service` reads those ports. Its
                // transfer is queued again at once.
                if k >= INTERRUPT_TRBS {
                    self.hc.stray(&ev);
                    continue;
                }
                let asked = (trb[2] & 0x1ffff) as usize;
                let len = asked.saturating_sub(residual).min(2);
                let mut bits = [0u8; 2];
                dev.buf.copy_out(k * SLICE, &mut bits[..len]);
                h.changed |= u16::from_le_bytes(bits);
                h.reports += 1;
                self.activity |= ACTIVITY_HUB;
                self.hc.queue_interrupt(dev, k);
                let (slot, dci) = (dev.slot, dev.dci);
                self.hc.ring(slot, u32::from(dci));
                continue;
            }
            if k >= INTERRUPT_TRBS || self.pending_len == PENDING {
                self.hc.stray(&ev);
                continue;
            }
            let asked = (trb[2] & 0x1ffff) as usize;
            let len = asked.saturating_sub(residual).min(SLICE);
            self.pending[(self.pending_at + self.pending_len) % PENDING] =
                Report { dev: index as u8, k: k as u8, len: len as u8 };
            self.pending_len += 1;
            self.activity |= ACTIVITY_HID;
        }
        taken
    }

    /// Reads what the devices reported, at most `limit` reports (and
    /// events of the controller's, `drain`); `f` gets each key and
    /// pointer change. The reports read (keyboards', mice's), counted
    /// once their transfers are queued again.
    pub fn poll(&mut self, limit: usize, mut f: impl FnMut(hid::Event)) -> (u64, u64) {
        for e in self.releases.iter_mut().filter_map(Option::take) {
            f(e);
        }
        self.drain(limit);
        let mut n = (0, 0);
        for _ in 0..limit.max(1) {
            if self.pending_len == 0 {
                break;
            }
            let r = self.pending[self.pending_at];
            self.pending_at = (self.pending_at + 1) % PENDING;
            self.pending_len -= 1;
            let Some(Some(dev)) = self.devices.get_mut(usize::from(r.dev)) else { continue };
            if dev.dead {
                continue;
            }
            let (k, len) = (usize::from(r.k), usize::from(r.len));
            let mut report = [0u8; SLICE];
            dev.buf.copy_out(k * SLICE, &mut report[..len]);
            match dev.kind.as_mut() {
                Some(Kind::Keyboard(kb)) => {
                    kb.report(&report[..len], &mut f);
                    n.0 += 1;
                }
                Some(Kind::Mouse(layout)) => {
                    if let Some(e) = layout.decode(&report[..len]) {
                        f(e);
                    }
                    n.1 += 1;
                }
                Some(Kind::Touch(t)) => {
                    let TouchScreen { layout, frames, tracker, .. } = &mut **t;
                    frames.report(layout, &report[..len], |c| tracker.frame(c, &mut f));
                    n.1 += 1;
                }
                _ => {}
            }
            self.stats.reports += 1;
            self.hc.queue_interrupt(dev, k);
            let (slot, dci) = (dev.slot, dev.dci);
            self.hc.ring(slot, u32::from(dci));
        }
        n
    }

    /// The first Ethernet adapter in use: its MAC address and model.
    pub fn net_mac(&self) -> Option<([u8; 6], cdc::Model)> {
        self.net_adapter().filter(|a| a.used).map(|a| (a.mac, a.model))
    }

    /// The first Ethernet adapter plugged in: which device it is (an
    /// adapter plugged in again is another), its port, MAC address,
    /// model and link (down for one no longer used: a transfer failed).
    pub fn net_adapter(&self) -> Option<Adapter> {
        self.devices.iter().flatten().find_map(|d| {
            d.net.as_ref().map(|n| Adapter {
                id: d.id,
                port: d.path.port,
                mac: n.mac,
                model: n.function.model,
                link: n.link && !d.dead,
                used: !d.dead,
            })
        })
    }

    /// The adapter in use and its link, the controller's events read
    /// first: both from one look (`net_adapter`, `net_link_up`).
    pub fn net_state(&mut self) -> Option<Adapter> {
        self.drain(RING_TRBS);
        self.net_adapter()
    }

    /// Every Ethernet adapter plugged in, in the controller's device
    /// order, into `out` (as many as fit); how many. Each as
    /// `net_adapter` describes the first. The controller's events are
    /// read first, so each adapter's presence and link come from one
    /// look (the stack's poll: an adapter unplugged is gone, not a link
    /// that went down).
    pub fn net_states(&mut self, out: &mut [Adapter]) -> usize {
        self.drain(RING_TRBS);
        let mut n = 0;
        for d in self.devices.iter().flatten() {
            let Some(net) = d.net.as_ref() else { continue };
            let Some(slot) = out.get_mut(n) else { break };
            *slot = Adapter {
                id: d.id,
                port: d.path.port,
                mac: net.mac,
                model: net.function.model,
                link: net.link && !d.dead,
                used: !d.dead,
            };
            n += 1;
        }
        n
    }

    /// Whether the first adapter's link is up: as its last
    /// NETWORK_CONNECTION notification said (up before the first, and
    /// for an adapter without a notification endpoint); down for one no
    /// longer used. The controller's events are read first.
    pub fn net_link_up(&mut self) -> bool {
        self.drain(RING_TRBS);
        self.devices
            .iter()
            .flatten()
            .find(|d| d.net.is_some())
            .is_some_and(|d| !d.dead && d.net.as_ref().is_some_and(|n| n.link))
    }

    /// The `nth` adapter's link (from 0, in `net_states`' order) as the
    /// end-of-run line gives it: its port, the NETWORK_CONNECTIONs read,
    /// the link, whether it has a notification endpoint and is still used.
    pub fn net_link_summary(&self, nth: usize) -> Option<(Path, u64, bool, bool, bool)> {
        self.devices
            .iter()
            .flatten()
            .filter_map(|d| {
                let n = d.net.as_ref()?;
                Some((d.path, n.connections, n.link, d.intr.is_some(), !d.dead))
            })
            .nth(nth)
    }

    /// The adapter in use with device id `id` (None: the first).
    fn net_device(&mut self, id: Option<u32>) -> Option<&mut Device<P::Mem>> {
        self.devices
            .iter_mut()
            .flatten()
            .find(|d| d.net.is_some() && !d.dead && id.is_none_or(|id| d.id == id))
    }

    /// Sends one Ethernet frame on the first adapter (`net_send_on`).
    pub fn net_send(&mut self, frame: &[u8]) -> bool {
        self.net_send_on(None, frame)
    }

    /// Sends one Ethernet frame on adapter `id` (None: the first); false
    /// if it is gone, every tx slot is in flight, or the frame does not
    /// fit a slot (the caller drops it, as a full queue would).
    pub fn net_send_on(&mut self, id: Option<u32>, frame: &[u8]) -> bool {
        self.drain(RING_TRBS);
        let Some(dev) = self.net_device(id) else {
            return false;
        };
        let slot = dev.slot;
        let Some(net) = dev.net.as_mut() else { return false };
        // A frame takes one TRB, two with its zero-length packet.
        if net.tx_busy == NET_SLOTS || frame.len() > NET_SLOT {
            return false;
        }
        let k = net.tx_next;
        let len = match net.function.model {
            cdc::Model::Ecm => {
                net.tx.copy_in(k * NET_SLOT, frame);
                frame.len()
            }
            cdc::Model::Ncm => {
                let mut block = [0u8; NET_SLOT];
                let Some(len) =
                    cdc::ntb16_build(frame, net.sequence, &mut block[..net.ntb_out_max])
                else {
                    return false;
                };
                net.sequence = net.sequence.wrapping_add(1);
                net.tx.copy_in(k * NET_SLOT, &block[..len]);
                len
            }
        };
        // A transfer whose length is a whole number of packets ends with
        // a zero-length packet (USB 2.0 5.8.3), except an NCM block of
        // the largest size the device takes (NCM 1.0 3.2.2).
        let mps = usize::from(net.function.bulk_out.mps);
        let zlp =
            len % mps == 0 && !(net.function.model == cdc::Model::Ncm && len == net.ntb_out_max);
        let at = net.tx.phys() + (k * NET_SLOT) as u64;
        let data = TRB_NORMAL << 10 | if zlp { 0 } else { TRB_IOC };
        net.tx_ring.push([at as u32, (at >> 32) as u32, len as u32, data]);
        if zlp {
            net.tx_ring.push([0, 0, 0, TRB_NORMAL << 10 | TRB_IOC]);
        }
        net.tx_busy += 1;
        net.tx_next = (k + 1) % NET_SLOTS;
        let dci = net.out_dci;
        self.hc.ring(slot, u32::from(dci));
        true
    }

    /// The next frame received on the first adapter (`net_receive_on`).
    pub fn net_receive(&mut self, out: &mut [u8]) -> Option<usize> {
        self.net_receive_on(None, out)
    }

    /// Copies the next Ethernet frame received on adapter `id` (None: the
    /// first) into `out`; its length, or None if none is waiting. A frame
    /// longer than `out` is cut short.
    pub fn net_receive_on(&mut self, id: Option<u32>, out: &mut [u8]) -> Option<usize> {
        self.drain(RING_TRBS);
        let mut errors = 0;
        let found = {
            let dev = self.net_device(id)?;
            let (slot, port) = (dev.slot, dev.path);
            let net = dev.net.as_mut()?;
            let mut found = None;
            let mut requeued = false;
            // At most every slot once: an NCM block may hold no frame.
            for _ in 0..NET_SLOTS {
                let k = net.rx_next;
                let Some(len) = net.rx_len[k] else { break };
                let len = usize::from(len);
                let mut done = true;
                match net.function.model {
                    cdc::Model::Ecm => {
                        let n = len.min(out.len());
                        net.rx.copy_out(k * NET_SLOT, &mut out[..n]);
                        if len > 0 {
                            found = Some(n);
                        }
                    }
                    cdc::Model::Ncm => {
                        let mut block = [0u8; NET_SLOT];
                        net.rx.copy_out(k * NET_SLOT, &mut block[..len]);
                        let (mut i, want) = (0, net.ncm_at);
                        let walked = cdc::ntb16_frames(&block[..len], |frame| {
                            if i == want {
                                let n = frame.len().min(out.len());
                                out[..n].copy_from_slice(&frame[..n]);
                                found = Some(n);
                            }
                            i += 1;
                        });
                        match walked {
                            Ok(count) if net.ncm_at + 1 < count => {
                                net.ncm_at += 1;
                                done = false;
                            }
                            Ok(_) => {}
                            Err(e) => {
                                errors += 1;
                                log!(
                                    warn,
                                    "usb: port {port}: NCM block of {len} bytes not read ({e:?})"
                                );
                            }
                        }
                    }
                }
                if done {
                    net.rx_len[k] = None;
                    net.ncm_at = 0;
                    Hc::<P>::queue_rx(net, k);
                    net.rx_next = (k + 1) % NET_SLOTS;
                    requeued = true;
                }
                if found.is_some() {
                    break;
                }
            }
            if requeued {
                let dci = net.in_dci;
                self.hc.ring(slot, u32::from(dci));
            }
            found
        };
        self.stats.errors += errors;
        found
    }

    /// The serial adapters in use, in the controller's device order, into
    /// `out` (as many as fit); how many.
    pub fn serial_ports(&self, out: &mut [serial::Info]) -> usize {
        let mut n = 0;
        for d in self.devices.iter().flatten().filter(|d| !d.dead) {
            let Some(ser) = d.ser.as_ref() else { continue };
            let Some(slot) = out.get_mut(n) else { break };
            *slot = serial::Info {
                id: d.id,
                port: d.path.port,
                model: ser.function.model,
                vendor: d.vendor,
                product: d.product,
            };
            n += 1;
        }
        n
    }

    /// The serial adapter with device id `id`, if it is still in use.
    fn ser_device(
        devices: &mut [Option<Device<P::Mem>>; MAX_DEVICES],
        id: u32,
    ) -> Result<&mut Device<P::Mem>, serial::Failure> {
        devices
            .iter_mut()
            .flatten()
            .find(|d| d.ser.is_some() && !d.dead && d.id == id)
            .ok_or(serial::Failure::Gone)
    }

    /// Copies what serial adapter `id` received into `out` (the
    /// controller's events read first), with its lines now and the
    /// errors and ring since the last call.
    pub fn serial_receive(
        &mut self,
        id: u32,
        out: &mut [u8],
    ) -> Result<serial::Received, serial::Failure> {
        self.drain(RING_TRBS);
        let dev = Self::ser_device(&mut self.devices, id)?;
        let slot = dev.slot;
        let Some(ser) = dev.ser.as_mut() else { return Err(serial::Failure::Gone) };
        let mut got = 0;
        let mut requeued = false;
        // At most every slot once.
        for _ in 0..SER_SLOTS {
            let k = ser.rx_next;
            let Some(len) = ser.rx_len[k] else { break };
            let len = usize::from(len);
            let n = (len - ser.rx_at.min(len)).min(out.len() - got);
            ser.rx.copy_out(k * SER_SLOT + ser.rx_at, &mut out[got..got + n]);
            got += n;
            ser.rx_at += n;
            if ser.rx_at < len {
                break;
            }
            ser.rx_len[k] = None;
            ser.rx_at = 0;
            Hc::<P>::queue_ser_rx(ser, k);
            ser.rx_next = (k + 1) % SER_SLOTS;
            requeued = true;
            if got == out.len() {
                break;
            }
        }
        if requeued {
            let dci = ser.in_dci;
            self.hc.ring(slot, u32::from(dci));
        }
        let r = serial::Received {
            len: got,
            lines: ser.lines,
            errors: core::mem::take(&mut ser.errors),
            ring: core::mem::take(&mut ser.ring),
        };
        Ok(r)
    }

    /// Queues what of `data` fits a free transfer slot of serial adapter
    /// `id` (at most `SER_SLOT` bytes); how many bytes were taken (0
    /// while every slot is in flight).
    pub fn serial_send(&mut self, id: u32, data: &[u8]) -> Result<usize, serial::Failure> {
        self.drain(RING_TRBS);
        let dev = Self::ser_device(&mut self.devices, id)?;
        let slot = dev.slot;
        let Some(ser) = dev.ser.as_mut() else { return Err(serial::Failure::Gone) };
        if ser.tx_busy == SER_SLOTS || data.is_empty() {
            return Ok(0);
        }
        let n = data.len().min(SER_SLOT);
        let k = ser.tx_next;
        ser.tx.copy_in(k * SER_SLOT, &data[..n]);
        let at = ser.tx.phys() + (k * SER_SLOT) as u64;
        ser.tx_ring.push([at as u32, (at >> 32) as u32, n as u32, TRB_NORMAL << 10 | TRB_IOC]);
        ser.tx_busy += 1;
        ser.tx_next = (k + 1) % SER_SLOTS;
        ser.bytes_out += n as u64;
        let dci = ser.out_dci;
        self.hc.ring(slot, u32::from(dci));
        Ok(n)
    }

    /// Whether everything sent to serial adapter `id` has been taken by
    /// it (no transfer out in flight).
    pub fn serial_tx_idle(&mut self, id: u32) -> Result<bool, serial::Failure> {
        self.drain(RING_TRBS);
        let dev = Self::ser_device(&mut self.devices, id)?;
        Ok(dev.ser.as_ref().is_some_and(|s| s.tx_busy == 0))
    }

    /// A class or vendor request out to serial adapter `dev`; a stall is
    /// recovered from (endpoint 0 reset) and is `Refused`.
    fn ser_request(
        hc: &mut Hc<P>,
        dev: &mut Device<P::Mem>,
        request_type: u8,
        request: u8,
        value: u16,
        index: u16,
        data: &[u8],
    ) -> Result<(), serial::Failure> {
        match hc.control_out(dev, request_type, request, value, index, data) {
            Ok(()) => Ok(()),
            Err(e) => {
                log!(
                    info,
                    "usb: serial: port {}: request {request:#04x} (value {value:#x}) refused: {e}",
                    dev.path
                );
                if matches!(e, Error::Transfer(_)) && hc.recover_ep0(dev).is_ok() {
                    Err(serial::Failure::Refused)
                } else {
                    dev.dead = true;
                    Err(serial::Failure::Gone)
                }
            }
        }
    }

    /// Sets serial adapter `id`'s line: ACM's SET_LINE_CODING (and
    /// SEND_BREAK when the break changes), or an FTDI's baud rate divisor
    /// and data characteristics (the break among them).
    pub fn serial_line(&mut self, id: u32, line: &serial::Line) -> Result<(), serial::Failure> {
        serial::check(serial_model(&self.devices, id)?, line)?;
        let dev = Self::ser_device(&mut self.devices, id)?;
        let Some(ser) = dev.ser.as_ref() else { return Err(serial::Failure::Gone) };
        let (model, control) = (ser.function.model, u16::from(ser.function.control));
        match model {
            serial::Model::Acm => {
                let coding = serial::line_coding(line);
                let t = serial::ACM_REQUEST_TYPE;
                Self::ser_request(
                    &mut self.hc,
                    dev,
                    t,
                    serial::SET_LINE_CODING,
                    0,
                    control,
                    &coding,
                )?;
                // SEND_BREAK only when the break changes (a function
                // without it in its capabilities may stall it).
                let Some(ser) = dev.ser.as_ref() else { return Err(serial::Failure::Gone) };
                if line.brk == ser.brk {
                    return Ok(());
                }
                if ser.function.capabilities & serial::ACM_BREAK == 0 {
                    return Err(serial::Failure::Unsupported);
                }
                let duration = if line.brk { 0xffff } else { 0 };
                Self::ser_request(
                    &mut self.hc,
                    dev,
                    t,
                    serial::SEND_BREAK,
                    duration,
                    control,
                    &[],
                )?;
                if let Some(ser) = dev.ser.as_mut() {
                    ser.brk = line.brk;
                }
                Ok(())
            }
            serial::Model::Ftdi => {
                let (value, index, _) =
                    serial::ftdi_divisor(line.baud).ok_or(serial::Failure::Unsupported)?;
                let data = serial::ftdi_data(line).ok_or(serial::Failure::Unsupported)?;
                let t = serial::FTDI_REQUEST_TYPE;
                Self::ser_request(
                    &mut self.hc,
                    dev,
                    t,
                    serial::FTDI_SET_BAUD_RATE,
                    value,
                    index,
                    &[],
                )?;
                Self::ser_request(&mut self.hc, dev, t, serial::FTDI_SET_DATA, data, 0, &[])
            }
        }
    }

    /// Sets serial adapter `id`'s DTR and RTS.
    pub fn serial_modem(&mut self, id: u32, dtr: bool, rts: bool) -> Result<(), serial::Failure> {
        let dev = Self::ser_device(&mut self.devices, id)?;
        let Some(ser) = dev.ser.as_ref() else { return Err(serial::Failure::Gone) };
        let (model, control) = (ser.function.model, u16::from(ser.function.control));
        match model {
            serial::Model::Acm => {
                let value = serial::control_line_state(dtr, rts);
                let t = serial::ACM_REQUEST_TYPE;
                Self::ser_request(
                    &mut self.hc,
                    dev,
                    t,
                    serial::SET_CONTROL_LINE_STATE,
                    value,
                    control,
                    &[],
                )
            }
            serial::Model::Ftdi => {
                let value = serial::ftdi_modem(dtr, rts);
                let t = serial::FTDI_REQUEST_TYPE;
                Self::ser_request(&mut self.hc, dev, t, serial::FTDI_MODEM_CTRL, value, 0, &[])
            }
        }
    }

    /// Drops what serial adapter `id` received and gala has not read
    /// (`rx`), and what the adapter holds each way where it says how (an
    /// FTDI's purges).
    pub fn serial_purge(&mut self, id: u32, rx: bool, tx: bool) -> Result<(), serial::Failure> {
        self.drain(RING_TRBS);
        let dev = Self::ser_device(&mut self.devices, id)?;
        let slot = dev.slot;
        let Some(ser) = dev.ser.as_mut() else { return Err(serial::Failure::Gone) };
        let model = ser.function.model;
        if rx {
            let mut requeued = false;
            for _ in 0..SER_SLOTS {
                let k = ser.rx_next;
                if ser.rx_len[k].take().is_none() {
                    break;
                }
                Hc::<P>::queue_ser_rx(ser, k);
                ser.rx_next = (k + 1) % SER_SLOTS;
                requeued = true;
            }
            ser.rx_at = 0;
            if requeued {
                let dci = ser.in_dci;
                self.hc.ring(slot, u32::from(dci));
            }
        }
        if model == serial::Model::Ftdi {
            let t = serial::FTDI_REQUEST_TYPE;
            for (wanted, value) in [(rx, serial::FTDI_PURGE_RX), (tx, serial::FTDI_PURGE_TX)] {
                if wanted {
                    Self::ser_request(&mut self.hc, dev, t, serial::FTDI_RESET, value, 0, &[])?;
                }
            }
        }
        Ok(())
    }

    /// The devices seen on the ports since the controller started (set
    /// up or not), and how many more there were than SEEN.
    pub fn seen(&self) -> (impl Iterator<Item = &Seen> + '_, u32) {
        (self.hc.seen.iter().flatten(), self.hc.seen_lost)
    }

    /// The sticks in use: each one's id into `out`; how many.
    pub fn storage_ids(&self, out: &mut [u32]) -> usize {
        let mut n = 0;
        for d in self.devices.iter().flatten().filter(|d| !d.dead && d.msc.is_some()) {
            if let Some(slot) = out.get_mut(n) {
                *slot = d.id;
                n += 1;
            }
        }
        n
    }

    /// Stick `id`'s port, vendor and product, and its LUNs.
    pub fn storage_device(&self, id: u32) -> Option<(Path, u16, u16, u8)> {
        let d = self.devices.iter().flatten().find(|d| d.id == id && !d.dead)?;
        Some((d.path, d.vendor, d.product, d.msc.as_ref()?.max_lun + 1))
    }

    fn msc_dev(&mut self, id: u32) -> Result<&mut Device<P::Mem>, storage::Fail> {
        self.devices
            .iter_mut()
            .flatten()
            .find(|d| d.id == id && !d.dead && d.msc.is_some())
            .ok_or(storage::Fail::Gone)
    }

    /// Queues one bulk transfer on stick `id`: `data` out (OUT), or `len`
    /// bytes in; at most MSC_WINDOW bytes, one TRB in the window.
    /// `storage_poll` says when it is done.
    pub fn storage_start(
        &mut self,
        id: u32,
        out: Option<&[u8]>,
        len: usize,
    ) -> Result<(), storage::Fail> {
        let dev = self.msc_dev(id)?;
        let slot = dev.slot;
        let Some(msc) = dev.msc.as_mut() else { return Err(storage::Fail::Gone) };
        if msc.busy.is_some() {
            return Err(storage::Fail::Code(0));
        }
        let len = out.map_or(len, <[u8]>::len).min(MSC_WINDOW);
        if let Some(data) = out {
            msc.buf.copy_in(msc.window, &data[..len]);
        }
        let at = msc.buf.phys() + msc.window as u64;
        let trb = [at as u32, (at >> 32) as u32, len as u32, TRB_NORMAL << 10 | TRB_IOC | TRB_ISP];
        let (dci, ring) = match out {
            Some(_) => (msc.out_dci, &mut msc.out_ring),
            None => (msc.in_dci, &mut msc.in_ring),
        };
        let trb_at = ring.push(trb);
        msc.busy = Some((dci, trb_at, len));
        msc.done = None;
        self.hc.ring(slot, u32::from(dci));
        Ok(())
    }

    /// Whether stick `id`'s transfer is done (the controller's events read
    /// first): the bytes moved, an IN transfer's copied into `into`; a
    /// stall (the endpoint is halted until `storage_clear_halt`) or
    /// another failure.
    pub fn storage_poll(
        &mut self,
        id: u32,
        into: &mut [u8],
    ) -> Option<Result<usize, storage::Fail>> {
        self.drain(RING_TRBS);
        let dev = match self.msc_dev(id) {
            Ok(d) => d,
            Err(e) => return Some(Err(e)),
        };
        let msc = dev.msc.as_mut()?;
        let (cc, residual) = msc.done.take()?;
        let (dci, _, len) = msc.busy.take()?;
        let moved = len.saturating_sub(residual);
        match cc {
            CC_SUCCESS | CC_SHORT_PACKET => {
                if dci == msc.in_dci {
                    let n = moved.min(into.len());
                    msc.buf.copy_out(msc.window, &mut into[..n]);
                }
                Some(Ok(moved))
            }
            CC_STALL => Some(Err(storage::Fail::Stall)),
            cc => Some(Err(storage::Fail::Code(cc))),
        }
    }

    /// Clears stick `id`'s halted bulk endpoint (OUT or IN): the
    /// controller's Reset Endpoint and its dequeue pointer set past the
    /// transfer (xHCI 1.2, 4.6.8, 4.6.10), then the device's
    /// CLEAR_FEATURE(ENDPOINT_HALT) (USB 2.0, 9.4.1), which also resets
    /// its data toggle.
    pub fn storage_clear_halt(&mut self, id: u32, out: bool) -> Result<(), storage::Fail> {
        let index = self
            .devices
            .iter()
            .position(|d| d.as_ref().is_some_and(|d| d.id == id && !d.dead && d.msc.is_some()))
            .ok_or(storage::Fail::Gone)?;
        let Some(mut dev) = self.devices[index].take() else { return Err(storage::Fail::Gone) };
        let r = self.clear_halt(&mut dev, out);
        self.devices[index] = Some(dev);
        r.map_err(|e| {
            log!(warn, "usb: mass storage: halt not cleared ({e})");
            storage::Fail::Gone
        })
    }

    fn clear_halt(&mut self, dev: &mut Device<P::Mem>, out: bool) -> Result<(), Error> {
        let slot = u32::from(dev.slot) << 24;
        let Some(msc) = dev.msc.as_mut() else { return Err(Error::NoInterface) };
        msc.busy = None;
        msc.done = None;
        let (dci, ring, address) = if out {
            (msc.out_dci, &msc.out_ring, msc.function.bulk_out.address)
        } else {
            (msc.in_dci, &msc.in_ring, msc.function.bulk_in.address)
        };
        let ep = u32::from(dci) << 16;
        let deq = (ring.mem.phys() + (ring.enq * 16) as u64) | u64::from(ring.cycle);
        // Reset Endpoint answers Context State Error on an endpoint that
        // is not halted (the device stalled, the controller did not see
        // it so): the dequeue pointer is set all the same.
        let _ = self.hc.command([0, 0, 0, TRB_RESET_ENDPOINT << 10 | slot | ep]);
        self.hc.command([
            deq as u32,
            (deq >> 32) as u32,
            0,
            TRB_SET_TR_DEQUEUE << 10 | slot | ep,
        ])?;
        self.hc.control(dev, 0x02, 1, 0, u16::from(address), 0)
    }

    /// The Bulk-Only Mass Storage Reset class request to stick `id`.
    pub fn storage_reset(&mut self, id: u32) -> Result<(), storage::Fail> {
        let index = self
            .devices
            .iter()
            .position(|d| d.as_ref().is_some_and(|d| d.id == id && !d.dead && d.msc.is_some()))
            .ok_or(storage::Fail::Gone)?;
        let Some(mut dev) = self.devices[index].take() else { return Err(storage::Fail::Gone) };
        let iface = dev.msc.as_ref().map_or(0, |m| u16::from(m.function.interface));
        let r = self.hc.control_out(&mut dev, 0x21, storage::REQUEST_RESET, 0, iface, &[]);
        self.devices[index] = Some(dev);
        r.map_err(|e| {
            log!(warn, "usb: mass storage: Bulk-Only reset not taken ({e})");
            storage::Fail::Gone
        })
    }

    /// Gives up on stick `id` (a transfer that never completed): its
    /// endpoints stopped and the device no longer used.
    pub fn storage_abandon(&mut self, id: u32) {
        let Ok(dev) = self.msc_dev(id) else { return };
        dev.dead = true;
        let slot = u32::from(dev.slot) << 24;
        let dcis = dev.msc.as_ref().map(|m| [m.in_dci, m.out_dci]);
        for dci in dcis.into_iter().flatten() {
            let _ =
                self.hc.command([0, 0, 0, TRB_STOP_ENDPOINT << 10 | slot | u32::from(dci) << 16]);
        }
        self.stats.errors += 1;
    }

    /// Turns interrupter 0's interrupt on (xHCI 1.2, 4.17): its
    /// moderation (`MODERATION`), IMAN's Interrupt Enable, USBCMD's
    /// Interrupter Enable. The interrupt is then the controller's MSI-X
    /// entry 0 or its MSI, which the caller routed first; each event
    /// written raises it (no more often than the moderation lets), and
    /// `acknowledge` lets the next one come.
    pub fn enable_interrupts(&mut self) {
        let (op, ir) = (self.hc.op, self.hc.rt + IR0);
        self.hc.p.write32(ir + IMOD, MODERATION);
        self.hc.p.write32(ir + IMAN, IMAN_IE | IMAN_IP);
        let cmd = self.hc.p.read32(op + USBCMD);
        self.hc.p.write32(op + USBCMD, cmd | CMD_INTE);
        self.interrupts = true;
    }

    /// Whether interrupter 0 signals the events (`enable_interrupts`).
    pub fn interrupts(&self) -> bool {
        self.interrupts
    }

    /// After an interrupt, before the ring is read: USBSTS's Event
    /// Interrupt and IMAN's Interrupt Pending cleared (both write 1 to
    /// clear; xHCI 1.2, 5.4.2 and 5.5.2.1), so an event written from now
    /// on is another interrupt. The Event Handler Busy flag is cleared as
    /// the dequeue pointer moves (`next_event`).
    pub fn acknowledge(&mut self) {
        let (op, ir) = (self.hc.op, self.hc.rt + IR0);
        self.hc.p.write32(op + USBSTS, STS_EINT);
        let iman = self.hc.p.read32(ir + IMAN);
        self.hc.p.write32(ir + IMAN, iman & IMAN_IE | IMAN_IP);
    }

    /// Whether an event is waiting on the ring, unread (for a look that
    /// came on its time rather than on an interrupt: an event found then
    /// had no interrupt yet).
    pub fn events_waiting(&self) -> bool {
        self.hc.deferred_len != 0
            || self.hc.events.read32(self.hc.deq * 16 + 12) & TRB_CYCLE == self.hc.ccs
    }

    /// What the events read since the last call were about
    /// (`ACTIVITY_*`), for the thread that took the interrupt: whom to
    /// wake.
    pub fn take_activity(&mut self) -> u32 {
        core::mem::take(&mut self.activity)
    }

    /// Events no one asked for, since the start.
    pub fn strays(&self) -> u64 {
        self.hc.strays
    }
}

/// The model of serial adapter `id`, if it is in use.
fn serial_model<M>(
    devices: &[Option<Device<M>>; MAX_DEVICES],
    id: u32,
) -> Result<serial::Model, serial::Failure> {
    devices
        .iter()
        .flatten()
        .find(|d| !d.dead && d.id == id)
        .and_then(|d| d.ser.as_ref())
        .map(|s| s.function.model)
        .ok_or(serial::Failure::Gone)
}

/// Takes the controller from the firmware (the USB Legacy Support
/// extended capability), if the firmware has it, and turns off the
/// firmware's SMIs.
fn bios_handoff<P: Platform>(p: &mut P, first: usize, regs_len: usize) {
    let mut at = first;
    while at != 0 && at + 8 <= regs_len {
        let cap = p.read32(at);
        if cap & 0xff == 1 {
            if cap & 1 << 16 != 0 {
                p.write32(at, cap | 1 << 24);
                if !hw::wait_for(p, SECOND, |p| p.read32(at) & 1 << 16 == 0) {
                    log!(
                        warn,
                        "usb: xhci: the firmware did not hand the controller over; taken anyway"
                    );
                }
            }
            let ctl = p.read32(at + 4);
            p.write32(at + 4, ctl & !(1 | 1 << 4 | 1 << 13 | 1 << 14 | 1 << 15));
            return;
        }
        let next = (cap >> 8 & 0xff) as usize * 4;
        if next == 0 {
            return;
        }
        at += next;
    }
}

/// Powers the ports, resets those with a device, and says which are
/// enabled: (port, speed ID).
fn connected_ports<P: Platform>(hc: &mut Hc<P>) -> [Option<(u8, u32)>; 32] {
    let mut out = [None; 32];
    let mut powered = false;
    for port in 1..=hc.ports {
        let r = hc.portsc(port);
        let v = hc.p.read32(r);
        if v & PORT_PP == 0 {
            hc.p.write32(r, v & PORT_PRESERVE | PORT_PP);
            powered = true;
        }
    }
    if powered {
        hw::delay(&hc.p, 100 * MS);
    }
    let mut n = 0;
    for port in 1..=hc.ports {
        let r = hc.portsc(port);
        let v = hc.p.read32(r);
        if v & PORT_CCS == 0 {
            continue;
        }
        let path = Path { controller: hc.controller, port, route: 0 };
        if v & PORT_PED == 0 {
            // A USB 2 port: reset it to enable it (a USB 3 port enables
            // itself when its link trains).
            hc.p.write32(r, v & PORT_PRESERVE | PORT_PR);
            if !hw::wait_for(&hc.p, 500 * MS, |p| p.read32(r) & PORT_PRC != 0) {
                log!(warn, "usb: port {path}: reset did not complete");
                hc.note(port_failure(path, "the port's reset"));
                continue;
            }
            // The reset recovery time (USB 2.0, 7.1.7.5).
            hw::delay(&hc.p, 10 * MS);
        }
        let v = hc.p.read32(r);
        hc.p.write32(r, v & PORT_PRESERVE | PORT_CHANGES);
        if v & PORT_PED == 0 {
            log!(warn, "usb: port {path}: device present but the port is not enabled");
            hc.note(port_failure(path, "the port to be enabled"));
            continue;
        }
        let speed = v >> 10 & 0xf;
        log!(info, "usb: port {path}: device connected, speed {}", speed_name(speed));
        if n < out.len() {
            out[n] = Some((port, speed));
            n += 1;
        }
    }
    out
}

/// A device on `port` that never got as far as a slot.
fn port_failure(port: Path, what: &'static str) -> Seen {
    Seen {
        port,
        speed: 0,
        vendor: 0,
        product: 0,
        class: 0,
        interfaces: [(0, 0, 0); 4],
        n_interfaces: 0,
        kind: None,
        error: Some(Error::Timeout(what)),
    }
}

fn speed_name(speed: u32) -> &'static str {
    match speed {
        SPEED_FULL => "full (12 Mb/s)",
        SPEED_LOW => "low (1.5 Mb/s)",
        SPEED_HIGH => "high (480 Mb/s)",
        4 => "super (5 Gb/s)",
        5 => "super+ (10 Gb/s)",
        _ => "unknown",
    }
}

/// Where a device behind a hub is, for its set-up line: its root port
/// and its TT.
struct Behind {
    root: u8,
    hub: bool,
    tt: (u8, u8),
}

impl core::fmt::Display for Behind {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if !self.hub {
            return Ok(());
        }
        write!(f, ", root port {}", self.root)?;
        match self.tt {
            (0, _) => Ok(()),
            (slot, port) => write!(f, ", TT of slot {slot} port {port}"),
        }
    }
}

/// What the hardware report keeps of `dev`.
fn seen_of<M>(dev: &Device<M>, kind: Option<&'static str>, error: Option<Error>) -> Seen {
    Seen {
        port: dev.path,
        speed: dev.speed,
        vendor: dev.vendor,
        product: dev.product,
        class: dev.class,
        interfaces: dev.interfaces,
        n_interfaces: dev.n_interfaces,
        kind,
        error,
    }
}

/// The interfaces of a device's first configuration (class, subclass,
/// protocol of each first setting), for the hardware report.
fn note_interfaces<M>(dev: &mut Device<M>, desc: &[u8]) {
    let mut at = 0;
    dev.n_interfaces = 0;
    while at + 2 <= desc.len() {
        let len = usize::from(desc[at]);
        if len < 2 || at + len > desc.len() {
            break;
        }
        let d = &desc[at..at + len];
        if d[1] == 4
            && len >= 9
            && d[3] == 0
            && usize::from(dev.n_interfaces) < dev.interfaces.len()
        {
            dev.interfaces[usize::from(dev.n_interfaces)] = (d[5], d[6], d[7]);
            dev.n_interfaces += 1;
        }
        at += len;
    }
}

fn setup<P: Platform>(hc: &mut Hc<P>, place: Place) -> Result<Device<P::Mem>, Error> {
    let port = place.path;
    let mut dev = match hc.address(place) {
        Ok(dev) => dev,
        Err(e) => {
            hc.note(Seen {
                port,
                speed: place.speed,
                vendor: 0,
                product: 0,
                class: 0,
                interfaces: [(0, 0, 0); 4],
                n_interfaces: 0,
                kind: None,
                error: Some(e),
            });
            return Err(e);
        }
    };
    let behind = Behind { root: port.port, hub: dev.parent.is_some(), tt: dev.tt };
    log!(
        info,
        "usb: port {port}: device {:04x}:{:04x} on slot {}, route {:#07x}{behind}",
        dev.vendor,
        dev.product,
        dev.slot,
        port.route
    );
    let kind = match hc.configure(&mut dev) {
        Ok(kind) => kind,
        Err(e) => {
            hc.note(seen_of(&dev, None, Some(e)));
            hc.release(dev);
            return Err(e);
        }
    };
    hc.note(seen_of(&dev, Some(kind.name()), None));
    log!(info, "usb: {} on port {port}", kind.name());
    dev.kind = Some(kind);
    Ok(dev)
}

#[cfg(test)]
mod tests;
