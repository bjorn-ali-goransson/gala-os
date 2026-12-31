//! The console on a USB cable: the device's side of a CDC-ACM serial port
//! ("USB Class Definitions for Communications Devices" 1.2 and its PSTN
//! subclass; chapter 9 of USB 2.0), which Windows, Linux and macOS open
//! with a driver of their own.
//!
//! No registers here: the board tells what happened on the bus and does
//! what `Controller` says. Endpoint 0 is the control pipe, 1 the
//! notifications (none are sent), 2 the text in both directions.

/// The packets of endpoints 0 and 2.
pub const PACKET: usize = 64;
/// The text's endpoint.
pub const TEXT: u8 = 2;

/// Written before a terminal opened the port, the last of it waits here.
const OUTPUT: usize = 2048;
const INPUT: usize = 256;

/// The board's USB device controller. `odd`: the packet is a DATA1.
pub trait Controller {
    /// The host may take this packet from the endpoint.
    fn send(&mut self, endpoint: u8, packet: &[u8], odd: bool);
    /// The host may give the endpoint a packet.
    fn receive(&mut self, endpoint: u8, odd: bool);
    /// Endpoint 0 answers STALL until the next request.
    fn refuse(&mut self);
    fn set_address(&mut self, address: u8);
}

const DEVICE: [u8; 18] = [
    18, 1, 0x00, 0x02, // USB 2.0
    0xef, 2, 1,  // its functions are in interface associations
    64, // endpoint 0's packets
    // pid.codes' test number: a board that is sold needs one of its own.
    0x09, 0x12, 0x01, 0x00, //
    0x00, 0x01, // release 1.00
    1, 2, 0, // manufacturer, product, no serial number
    1, // configuration
];

const CONFIGURATION: [u8; 75] = [
    9, 2, 75, 0, 2, 1, 0, 0x80, 250, // 2 interfaces, powered by the bus: 500 mA
    8, 11, 0, 2, 2, 2, 0, 0, // interfaces 0 and 1 are one function: ACM
    9, 4, 0, 0, 1, 2, 2, 0, 0, // interface 0: control
    5, 0x24, 0, 0x20, 0x01, // CDC 1.20
    5, 0x24, 1, 0, 1, // no call management
    4, 0x24, 2, 2, // line coding and line state
    5, 0x24, 6, 0, 1, // interface 0 controls 1
    7, 5, 0x81, 3, 8, 0, 16, // endpoint 1 in: interrupt
    9, 4, 1, 0, 2, 10, 0, 0, 0, // interface 1: data
    7, 5, 0x02, 2, 64, 0, 0, // endpoint 2 out: bulk
    7, 5, 0x82, 2, 64, 0, 0, // endpoint 2 in: bulk
];

/// The strings' language: English (United States).
const LANGUAGES: [u8; 4] = [4, 3, 0x09, 0x04];
const NAMES: [&str; 2] = ["gala", "gala micro console"];

struct Ring<const N: usize> {
    bytes: [u8; N],
    start: usize,
    len: usize,
}

impl<const N: usize> Ring<N> {
    const NEW: Self = Ring { bytes: [0; N], start: 0, len: 0 };

    /// False: it is full.
    fn push(&mut self, byte: u8) -> bool {
        let room = self.len < N;
        if room {
            self.bytes[(self.start + self.len) % N] = byte;
            self.len += 1;
        }
        room
    }

    fn pop(&mut self) -> Option<u8> {
        let byte = self.bytes[self.start];
        self.len = self.len.checked_sub(1)?;
        self.start = (self.start + 1) % N;
        Some(byte)
    }
}

/// Where endpoint 0 is in a control transfer.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    Idle,
    /// `reply` goes out; this many bytes of it went.
    Reply(usize),
    /// The host's empty packet that ends a reply.
    ReplyEnd,
    /// The host's data for SET_LINE_CODING.
    Data,
    /// The device's empty packet that ends any other request.
    Done,
}

pub struct Cdc {
    stage: Stage,
    reply: [u8; CONFIGURATION.len()],
    reply_len: usize,
    /// It takes effect once the request that gave it is over.
    address: Option<u8>,
    configured: bool,
    open: bool,
    /// A terminal opened the port since `opened` was last cleared.
    opened: bool,
    /// The line coding: kept and given back, it means nothing here.
    line: [u8; 7],
    output: Ring<OUTPUT>,
    input: Ring<INPUT>,
    /// The text packet the host has not taken yet.
    packet: [u8; PACKET],
    packet_len: usize,
    sending: bool,
    receiving: bool,
    /// The next text packet's DATA0 or DATA1, each way.
    odd_out: bool,
    odd_in: bool,
}

impl Default for Cdc {
    fn default() -> Self {
        Self::new()
    }
}

impl Cdc {
    pub const fn new() -> Self {
        Cdc {
            stage: Stage::Idle,
            reply: [0; CONFIGURATION.len()],
            reply_len: 0,
            address: None,
            configured: false,
            open: false,
            opened: false,
            line: [0x00, 0xc2, 0x01, 0x00, 0, 0, 8], // 115200 8N1
            output: Ring::NEW,
            input: Ring::NEW,
            packet: [0; PACKET],
            packet_len: 0,
            sending: false,
            receiving: false,
            odd_out: false,
            odd_in: false,
        }
    }

    // --- The console ------------------------------------------------------

    /// A terminal has the port open (it raised DTR).
    pub fn open(&self) -> bool {
        self.configured && self.open
    }

    /// A terminal has opened the port since `forget_opened`.
    pub fn opened(&self) -> bool {
        self.opened
    }

    pub fn forget_opened(&mut self) {
        self.opened = false;
    }

    /// What was typed waits to be read.
    pub fn typed(&self) -> bool {
        self.input.len > 0
    }

    /// Everything written has been taken by the host.
    pub fn flushed(&self) -> bool {
        self.output.len == 0 && !self.sending
    }

    /// A byte for the terminal. False: there is no room until the host
    /// takes a packet.
    pub fn write(&mut self, byte: u8, usb: &mut impl Controller) -> bool {
        let room = self.output.push(byte);
        self.pump(usb);
        room
    }

    /// A byte for a terminal that may come later: the oldest makes room.
    pub fn keep(&mut self, byte: u8) {
        if self.output.len == OUTPUT {
            self.output.pop();
        }
        self.output.push(byte);
    }

    pub fn read(&mut self, usb: &mut impl Controller) -> Option<u8> {
        let byte = self.input.pop();
        self.listen(usb);
        byte
    }

    // --- The bus ----------------------------------------------------------

    /// The host reset the bus: address 0, not configured. The text stays.
    pub fn reset(&mut self) {
        self.stage = Stage::Idle;
        self.address = None;
        self.configured = false;
        self.open = false;
        self.receiving = false;
    }

    /// A request arrived on endpoint 0.
    pub fn setup(&mut self, setup: [u8; 8], usb: &mut impl Controller) {
        let [kind, request, low, high, index, _, len_low, len_high] = setup;
        let len = usize::from(u16::from_le_bytes([len_low, len_high]));
        self.address = None;
        match (kind, request) {
            // GET_DESCRIPTOR
            (0x80, 6) => match (high, low) {
                (1, _) => self.answer(&DEVICE, len, usb),
                (2, 0) => self.answer(&CONFIGURATION, len, usb),
                (3, 0) => self.answer(&LANGUAGES, len, usb),
                (3, n) if usize::from(n) <= NAMES.len() => {
                    let mut string = [0; 64];
                    let mut end = 2;
                    for unit in NAMES[usize::from(n) - 1].encode_utf16() {
                        string[end..end + 2].copy_from_slice(&unit.to_le_bytes());
                        end += 2;
                    }
                    string[0] = end as u8;
                    string[1] = 3;
                    self.answer(&string[..end], len, usb);
                }
                // A device qualifier among them: there is no high speed.
                _ => self.refuse(usb),
            },
            // GET_STATUS of the device, an interface, an endpoint
            (0x80..=0x82, 0) => self.answer(&[0, 0], len, usb),
            // GET_CONFIGURATION, GET_INTERFACE
            (0x80, 8) => self.answer(&[self.configured.into()], len, usb),
            (0x81, 10) => self.answer(&[0], len, usb),
            // SET_ADDRESS
            (0x00, 5) => {
                self.address = Some(low);
                self.done(usb);
            }
            // SET_CONFIGURATION
            (0x00, 9) if low <= 1 => {
                self.configured = low == 1;
                self.open = false;
                if self.configured {
                    self.restart_out(usb);
                    self.restart_in(usb);
                }
                self.done(usb);
            }
            // SET_INTERFACE: the one setting there is
            (0x01, 11) if low == 0 => self.done(usb),
            // CLEAR_FEATURE(ENDPOINT_HALT): that endpoint from DATA0 again
            (0x02, 1) if low == 0 && self.configured => {
                match index {
                    0x02 => self.restart_out(usb),
                    0x82 => self.restart_in(usb),
                    _ => {}
                }
                self.done(usb);
            }
            // SET_LINE_CODING, GET_LINE_CODING
            (0x21, 0x20) if len == self.line.len() => {
                self.stage = Stage::Data;
                usb.receive(0, true);
            }
            (0xa1, 0x21) => self.answer(&{ self.line }, len, usb),
            // SET_CONTROL_LINE_STATE: bit 0 is DTR
            (0x21, 0x22) => {
                let open = low & 1 != 0;
                self.opened |= open && !self.open;
                self.open = open;
                self.done(usb);
                self.pump(usb);
            }
            // SEND_BREAK
            (0x21, 0x23) => self.done(usb),
            _ => self.refuse(usb),
        }
    }

    /// The host took the packet of an endpoint.
    pub fn sent(&mut self, endpoint: u8, usb: &mut impl Controller) {
        match (endpoint, self.stage) {
            (0, Stage::Reply(sent)) => self.reply_from(sent, usb),
            (0, Stage::Done) => {
                self.stage = Stage::Idle;
                if let Some(address) = self.address.take() {
                    usb.set_address(address);
                }
            }
            (TEXT, _) if self.sending => {
                self.sending = false;
                self.odd_in = !self.odd_in;
                self.pump(usb);
            }
            _ => {}
        }
    }

    /// The host gave an endpoint a packet.
    pub fn received(&mut self, endpoint: u8, packet: &[u8], usb: &mut impl Controller) {
        match (endpoint, self.stage) {
            (0, Stage::Data) => {
                if let Ok(line) = packet.try_into() {
                    self.line = line;
                }
                self.done(usb);
            }
            (0, Stage::ReplyEnd) => self.stage = Stage::Idle,
            (TEXT, _) if self.receiving => {
                self.receiving = false;
                self.odd_out = !self.odd_out;
                // `listen` saw to the room.
                for &byte in packet {
                    self.input.push(byte);
                }
                self.listen(usb);
            }
            _ => {}
        }
    }

    // --- Endpoint 0 -------------------------------------------------------

    fn answer(&mut self, bytes: &[u8], len: usize, usb: &mut impl Controller) {
        self.reply_len = bytes.len().min(len);
        self.reply[..self.reply_len].copy_from_slice(&bytes[..self.reply_len]);
        // A reply shorter than asked for ends with a packet that is not
        // full; the only one of whole packets would be 64 bytes long, and
        // none here is.
        const { assert!(!CONFIGURATION.len().is_multiple_of(PACKET)) };
        self.send_reply(0, usb);
    }

    fn reply_from(&mut self, sent: usize, usb: &mut impl Controller) {
        if sent < self.reply_len {
            self.send_reply(sent, usb);
        } else {
            self.stage = Stage::ReplyEnd;
            usb.receive(0, true);
        }
    }

    fn send_reply(&mut self, from: usize, usb: &mut impl Controller) {
        let to = self.reply_len.min(from + PACKET);
        self.stage = Stage::Reply(to);
        usb.send(0, &self.reply[from..to], (from / PACKET).is_multiple_of(2));
    }

    fn done(&mut self, usb: &mut impl Controller) {
        self.stage = Stage::Done;
        usb.send(0, &[], true);
    }

    fn refuse(&mut self, usb: &mut impl Controller) {
        self.stage = Stage::Idle;
        usb.refuse();
    }

    // --- Endpoint 2 -------------------------------------------------------

    fn restart_out(&mut self, usb: &mut impl Controller) {
        self.odd_out = false;
        self.receiving = false;
        self.listen(usb);
    }

    /// The packet the host has not taken goes again.
    fn restart_in(&mut self, usb: &mut impl Controller) {
        self.odd_in = false;
        if self.sending {
            usb.send(TEXT, &self.packet[..self.packet_len], false);
        }
    }

    /// The next packet of text, if a terminal waits for one.
    fn pump(&mut self, usb: &mut impl Controller) {
        if self.sending || !self.open() {
            return;
        }
        // The host hands its reader what it has once a packet is not full:
        // after a full one with nothing behind it goes an empty one.
        if self.output.len == 0 && self.packet_len < PACKET {
            return;
        }
        self.packet_len = 0;
        while self.packet_len < PACKET {
            let Some(byte) = self.output.pop() else { break };
            self.packet[self.packet_len] = byte;
            self.packet_len += 1;
        }
        self.sending = true;
        usb.send(TEXT, &self.packet[..self.packet_len], self.odd_in);
    }

    /// Takes a packet if there is room for a full one.
    fn listen(&mut self, usb: &mut impl Controller) {
        if self.configured && !self.receiving && INPUT - self.input.len >= PACKET {
            self.receiving = true;
            usb.receive(TEXT, self.odd_out);
        }
    }
}
