//! A Bluetooth Low Energy keyboard, from the HCI up: `Ble` finds one,
//! pairs, and gives what is typed on it as the bytes a terminal sends.
//! No hardware here (that is `hci::Hci`'s other side), no allocation, no
//! waiting: `poll` does what there is to do and says when it wants to be
//! called again.
//!
//! - `hci`: the packets' way to the controller.
//! - `l2cap`: messages out of packets and back.
//! - `crypto`: AES-CMAC and pairing's functions, on the controller's AES.
//! - `smp`: pairing and the bond.
//! - `gatt`, `report`: the keyboard's service, and what its reports mean.
//! - `keys`: layout, modifiers and repeat.
//! - `say`: what a person sees and the log gets.
//!
//! The way of a keyboard: the controller starts; scan; a keyboard that is
//! in pairing mode (or the bonded one, by its identity) is connected to;
//! pairing, or encryption with the key kept; the service's parts; keys.
//! Nothing it sends counts as typed before the link is encrypted. Every
//! failure names its `Step` and `Code`, ends the connection and scans
//! again.
//!
//! A keyboard that has lost its half of the bond may pair anew, but not
//! with less than before: one that was paired with a passkey needs a
//! passkey. Otherwise anybody could take its address and its place.
//!
//! Named limits: one keyboard at a time; Bluetooth LE alone (a keyboard
//! with Classic only is never found); a keyboard that was here before the
//! board was switched off loses what is typed until its parts are found
//! again; the key pair is the controller's, so without its commands for
//! elliptic curves pairing is the legacy kind.
//!
//! After the Bluetooth Core Specification, HID over GATT 1.0 and USB HID
//! 1.11 with its usage tables (THIRD_PARTY.md says how).

pub mod crypto;
mod gatt;
pub mod hci;
pub mod keys;
mod l2cap;
pub mod report;
pub mod say;
mod smp;

use crypto::{Calc, Goal, is_hash, reversed};
use gatt::Gatt;
use hci::Hci;
use keys::{Keyboard, Layout};
use l2cap::{Inbox, Outbox};
use say::{Address, Caption, Code, Event, Name, Show, Step};
pub use smp::Bond;
use smp::{News, Smp, Want, With};

const MS: u64 = 10_000;
const SECOND: u64 = 1000 * MS;

/// The longest packet from the controller: an event (255 bytes and its
/// header) or an ACL packet of LE's longest payload (251).
const PACKET: usize = 258;
/// Packets one `poll` takes, so that it always comes back.
const PACKETS: usize = 16;

/// A command's answer.
const ANSWER: u64 = 2 * SECOND;
/// How long names and stronger keyboards are waited for once one is found.
const CHOICE: u64 = 800 * MS;
/// A connection to a keyboard that has just advertised.
const CONNECT: u64 = 5 * SECOND;
/// From a connection to keys, a person's six digits included.
const READY: u64 = 120 * SECOND;
/// After a failure, before the next try.
const REST: u64 = 3 * SECOND;
/// For the last message before we hang up.
const LAST: u64 = 300 * MS;
/// How long a keyboard may take to ask for its own connection times.
const TIMES: u64 = 5 * SECOND;

// Commands (Core Specification Vol 4, Part E, 7).
const DISCONNECT: u16 = 0x0406;
const SET_EVENT_MASK: u16 = 0x0c01;
const RESET: u16 = 0x0c03;
const SUPPORTED_COMMANDS: u16 = 0x1002;
const BUFFER_SIZE: u16 = 0x1005;
const OWN_ADDRESS: u16 = 0x1009;
const LE_EVENT_MASK: u16 = 0x2001;
const LE_BUFFER_SIZE: u16 = 0x2002;
const LE_SCAN_PARAMETERS: u16 = 0x200b;
const LE_SCAN: u16 = 0x200c;
const LE_CONNECT: u16 = 0x200d;
const LE_CONNECT_CANCEL: u16 = 0x200e;
const LE_UPDATE: u16 = 0x2013;
const LE_ENCRYPT: u16 = 0x2017;
const LE_RAND: u16 = 0x2018;
const LE_ENABLE_ENCRYPTION: u16 = 0x2019;
const LE_PARAMETERS_REPLY: u16 = 0x2020;
const LE_PARAMETERS_REFUSE: u16 = 0x2021;
const LE_LOCAL_KEY: u16 = 0x2025;
const LE_DHKEY: u16 = 0x2026;

/// What the controller is told at first, one after another. Events: the
/// end of a connection, encryption, a hardware error, LE's; of LE's the
/// connection's, advertising, its times, the elliptic curve's. Scanning:
/// active (for the names), 30 ms of every 60.
const START: &[(u16, &[u8])] = &[
    (RESET, &[]),
    (SUPPORTED_COMMANDS, &[]),
    (OWN_ADDRESS, &[]),
    (SET_EVENT_MASK, &[0x90, 0x80, 0, 0, 0, 0x80, 0, 0x20]),
    (LE_EVENT_MASK, &[0xa7, 0x01, 0, 0, 0, 0, 0, 0]),
    (LE_BUFFER_SIZE, &[]),
    (BUFFER_SIZE, &[]),
    (LE_SCAN_PARAMETERS, &[1, 0x60, 0, 0x30, 0, 0, 0]),
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    /// Which of `START` is next.
    Start(usize),
    /// Nothing until then; true: the controller starts again.
    Rest(u64, bool),
    ScanOn,
    Scan,
    /// Scanning ends, for a connection to `chosen`.
    ScanOff,
    Connect,
    /// Until when; whether it was cancelled then.
    Connecting(u64, bool),
    /// Whether the connection is encrypted, and ours to end.
    Linked,
}

/// A keyboard that was found.
#[derive(Clone, Copy)]
struct Choice {
    address: Address,
    signal: i8,
    /// When it is taken; 0: at once, it is the bonded one.
    at: u64,
    bonded: bool,
}

/// The connection.
#[derive(Clone, Copy)]
struct Link {
    handle: u16,
    encrypted: bool,
    until: u64,
    /// We hang up: at the latest then; and it was said.
    closing: Option<(u64, bool)>,
}

/// Connection times a keyboard asked for: interval (from, to), latency,
/// timeout.
type Times = [u16; 4];

pub struct Ble {
    now: u64,
    state: State,
    /// The command that is out, and since when; whether another may come.
    busy: Option<(u16, u64)>,
    ready: bool,
    // The controller's:
    address: Address,
    curve: bool,
    acl_len: usize,
    acl_all: u16,
    acl_room: u16,
    /// It works on a key pair or a DHKey; whether that is for a
    /// connection that is gone.
    curving: bool,
    stale: bool,
    // The connection's:
    link: Option<Link>,
    chosen: Option<Choice>,
    inbox: Inbox,
    outbox: Outbox,
    calc: Calc,
    /// `Want` was told the controller.
    told: bool,
    smp: Smp,
    gatt: Gatt,
    /// Times to agree to: over the link layer (its command) or not.
    times: Option<(Times, bool)>,
    relax: Option<u64>,
    // The keyboard's:
    keyboard: Keyboard,
    bond: Option<Bond>,
    bond_changed: bool,
    forgotten: bool,
    /// Addresses that are not it: no keyboards, or others' private ones.
    others: [Address; 6],
    other: usize,
    /// The one whose hash is being made.
    trying: Option<(Address, i8)>,
    // What is said:
    caption: Caption,
    changes: u32,
    events: [Event; 8],
    written: usize,
    lost: u16,
    /// Packets the driver had no room for: `poll` is wanted soon.
    refused: bool,
}

impl Ble {
    pub const fn new(layout: &'static Layout) -> Self {
        Ble {
            now: 0,
            state: State::Start(0),
            busy: None,
            ready: true,
            address: Address::NONE,
            curve: false,
            acl_len: 27,
            acl_all: 0,
            acl_room: 0,
            curving: false,
            stale: false,
            link: None,
            chosen: None,
            inbox: Inbox::new(),
            outbox: Outbox::new(),
            calc: Calc::new(),
            told: false,
            smp: Smp::new(),
            gatt: Gatt::new(),
            times: None,
            relax: None,
            keyboard: Keyboard::new(layout),
            bond: None,
            bond_changed: false,
            forgotten: false,
            others: [Address::NONE; 6],
            other: 0,
            trying: None,
            caption: Caption { show: Show::Starting, name: Name::NONE },
            changes: 0,
            events: [Event::Lost(0); 8],
            written: 0,
            lost: 0,
            refused: false,
        }
    }

    // --- For the board ------------------------------------------------------

    /// The keyboard of last time, from the board's store.
    pub fn remember(&mut self, bond: Bond) {
        self.bond = Some(bond);
        self.bond_changed = false;
        self.gatt.known = false;
    }

    /// Pairs with another keyboard: the one there is, is forgotten.
    pub fn forget(&mut self) {
        self.bond = None;
        self.bond_changed = true;
        self.forgotten = false;
        self.gatt = Gatt::new();
        self.others = [Address::NONE; 6];
        self.caption.name = Name::NONE;
        if self.link.is_some() {
            self.close();
        } else if matches!(self.state, State::Scan) {
            self.chosen = None;
            self.show(Show::PairingMode);
        }
    }

    /// Once for every change: the bond to store, or that there is none.
    pub fn bond(&mut self) -> Option<Option<Bond>> {
        core::mem::take(&mut self.bond_changed).then_some(self.bond)
    }

    /// What was typed, as much as fits: how many bytes.
    pub fn read(&mut self, now: u64, buf: &mut [u8]) -> usize {
        self.keyboard.read(now, buf)
    }

    /// The line for a person, and how often it has changed.
    pub fn caption(&self) -> (&Caption, u32) {
        (&self.caption, self.changes)
    }

    /// The next line for the log.
    pub fn event(&mut self) -> Option<Event> {
        if self.written == 0 {
            let lost = core::mem::take(&mut self.lost);
            return (lost > 0).then_some(Event::Lost(lost));
        }
        let first = self.events[0];
        self.events.copy_within(1..self.written, 0);
        self.written -= 1;
        Some(first)
    }

    /// Does what there is to do. The time to call it again (100 ns), if no
    /// packet comes before. Not inlined: the packet's room is taken only as
    /// long as it lasts.
    #[inline(never)]
    pub fn poll(&mut self, now: u64, hci: &mut impl Hci) -> u64 {
        self.now = now;
        self.refused = false;
        let mut packet = [0; PACKET];
        for _ in 0..PACKETS {
            self.send(hci);
            match hci.receive(&mut packet) {
                Some(len) => self.packet(&packet[..len.min(PACKET)]),
                None => {
                    // Only now is it known what is late, and which key is
                    // still held: a program may have worked for seconds.
                    self.clock();
                    self.send(hci);
                    return self.next();
                }
            }
        }
        self.send(hci);
        now
    }

    // --- What is said ---------------------------------------------------------

    fn show(&mut self, show: Show) {
        if self.caption.show != show {
            self.caption.show = show;
            self.changes = self.changes.wrapping_add(1);
        }
    }

    fn say(&mut self, event: Event) {
        // A peer that repeats itself does not fill the log.
        if self.written > 0 && self.events[self.written - 1] == event {
            return;
        }
        match self.events.get_mut(self.written) {
            Some(place) => {
                *place = event;
                self.written += 1;
            }
            None => self.lost = self.lost.saturating_add(1),
        }
    }

    fn gap(&mut self, what: &'static str, number: u16) {
        self.say(Event::Gap(what, number));
    }

    // --- Time -----------------------------------------------------------------

    /// When something is due though no packet comes.
    fn next(&self) -> u64 {
        let state = match self.state {
            State::Rest(at, _) => Some(at),
            State::Scan => self.chosen.map(|c| c.at),
            State::Connecting(at, _) => Some(at),
            _ => None,
        };
        let link = self.link.map(|l| l.closing.map_or(l.until, |c| c.0));
        let all = [
            state,
            link,
            self.busy.map(|b| b.1 + ANSWER),
            self.smp.until,
            self.gatt.until,
            self.relax,
            self.keyboard.next(self.now),
            self.refused.then_some(self.now + MS),
        ];
        let first = all.into_iter().flatten().min().unwrap_or(self.now + SECOND);
        first.max(self.now)
    }

    fn clock(&mut self) {
        let now = self.now;
        self.keyboard.poll(now);
        if self.keyboard.lost > 0 {
            let lost = core::mem::take(&mut self.keyboard.lost);
            self.gap("keys nobody has read in time", lost);
        }
        if self.busy.is_some_and(|(_, since)| now >= since + ANSWER) {
            let step = self.step();
            return self.restart(step, Code::Silence);
        }
        match self.state {
            State::Rest(at, false) if now >= at => self.state = State::ScanOn,
            State::Rest(at, true) if now >= at => self.state = State::Start(0),
            State::Scan if self.chosen.is_some_and(|c| now >= c.at) => {
                self.state = State::ScanOff;
            }
            // The cancellation did not come through either.
            State::Connecting(at, true) if now >= at => {
                self.restart(Step::Connect, Code::Silence);
            }
            _ => {}
        }
        let Some(link) = self.link else { return };
        if let Some((at, said)) = link.closing {
            if said && now >= at {
                self.restart(Step::Disconnect, Code::Silence);
            }
            return;
        }
        let late = |until: Option<u64>| until.is_some_and(|u| now >= u);
        if late(self.smp.until) && self.curving {
            // It is the controller that owes an answer.
            self.restart(self.step(), Code::Silence);
        } else if late(self.smp.until) || late(self.gatt.until) || now >= link.until {
            self.fail(self.step(), Code::Silence);
        } else if late(self.relax) {
            // It did not ask: a latency that lets it sleep between keys.
            self.relax = None;
            self.times = Some(([12, 24, 20, 600], false));
        }
    }

    // --- Failure ----------------------------------------------------------------

    /// Where things are.
    fn step(&self) -> Step {
        match self.state {
            State::Start(_) | State::Rest(_, true) => Step::Start,
            State::Rest(..) | State::ScanOn | State::Scan | State::ScanOff => Step::Scan,
            State::Connect | State::Connecting(..) => Step::Connect,
            State::Linked if !self.smp.is_idle() => self.smp.step(),
            State::Linked => self.gatt.step(),
        }
    }

    fn fail(&mut self, step: Step, code: Code) {
        self.say(Event::Failed(step, code));
        self.show(Show::Failed(step, code));
        if self.link.is_none() {
            self.rest(REST);
        } else {
            self.close();
        }
    }

    /// The controller does not do what it must: from its reset again.
    fn restart(&mut self, step: Step, code: Code) {
        self.say(Event::Failed(step, code));
        self.show(Show::Failed(step, code));
        self.unlinked();
        (self.busy, self.ready) = (None, true);
        (self.curving, self.stale) = (false, false);
        self.state = State::Rest(self.now + REST, true);
    }

    fn rest(&mut self, long: u64) {
        self.chosen = None;
        self.state = State::Rest(self.now + long, false);
    }

    /// Hangs up, once what is to be sent is out.
    fn close(&mut self) {
        if let Some(link) = &mut self.link
            && link.closing.is_none()
        {
            link.closing = Some((self.now + LAST, false));
            self.quit();
        }
    }

    /// Ends what the connection was busy with.
    fn quit(&mut self) {
        self.smp = Smp::new();
        self.calc = Calc::new();
        self.gatt.until = None;
        (self.told, self.times, self.relax) = (false, None, None);
        self.stale = self.curving;
        // Nothing is held down any more.
        self.keyboard.set(Default::default(), self.now);
    }

    /// The connection is gone.
    fn unlinked(&mut self) {
        self.quit();
        (self.link, self.chosen, self.trying) = (None, None, None);
        (self.inbox, self.outbox) = (Inbox::new(), Outbox::new());
        self.acl_room = self.acl_all;
    }

    // --- To the controller --------------------------------------------------------

    fn send(&mut self, hci: &mut impl Hci) {
        self.work();
        if let Some(link) = self.link {
            let mut room = self.acl_room;
            if !self.outbox.flush(link.handle, self.acl_len, &mut room, hci) {
                self.refused = true;
            }
            self.acl_room = room;
        }
        self.command(hci);
    }

    /// The next request to the keyboard.
    fn work(&mut self) {
        let Some(Link { encrypted: true, closing: None, .. }) = self.link else { return };
        if self.smp.is_idle() && self.outbox.is_empty() {
            let caps = self.keyboard.caps();
            if let Err(code) = self.gatt.next(caps, self.now, &mut self.outbox) {
                self.fail(self.gatt.step(), code);
            }
        }
    }

    /// One command, if there is one and the controller takes it.
    fn command(&mut self, hci: &mut impl Hci) {
        if self.busy.is_some() || !self.ready {
            return;
        }
        let mut packet = [0; 4 + 64];
        let mut len = 0;
        let mut put = |bytes: &[u8]| {
            packet[4 + len..4 + len + bytes.len()].copy_from_slice(bytes);
            len += bytes.len();
        };
        let two = |n: u16| n.to_le_bytes();
        let handle = self.link.map_or([0; 2], |l| two(l.handle));
        let quiet = self.outbox.is_empty() && self.acl_room == self.acl_all;
        let closing = self.link.and_then(|l| l.closing);
        let curve_free = !self.curving;
        let code = if let Some((_, false)) = closing.filter(|c| quiet || self.now >= c.0) {
            put(&handle);
            put(&[0x13]);
            DISCONNECT
        } else if let (Some((times, by_link)), None) = (self.times, closing) {
            put(&handle);
            times.iter().for_each(|&t| put(&two(t)));
            put(&[0; 4]);
            match (by_link, is_sound(&times)) {
                (true, true) => LE_PARAMETERS_REPLY,
                (true, false) => {
                    // The handle, and "unacceptable connection parameters".
                    len = 2;
                    packet[6] = 0x3b;
                    len += 1;
                    LE_PARAMETERS_REFUSE
                }
                _ => LE_UPDATE,
            }
        } else if let Some(block) = self.calc.input() {
            put(&block);
            LE_ENCRYPT
        } else if !self.told && self.smp.want == Want::Random {
            LE_RAND
        } else if !self.told && self.smp.want == Want::LocalKey && curve_free {
            LE_LOCAL_KEY
        } else if !self.told && self.smp.want == Want::DhKey && curve_free {
            put(&self.smp.peer_key());
            LE_DHKEY
        } else if !self.told && self.smp.want == Want::Encrypt {
            let bond = &self.smp.bond;
            put(&handle);
            put(&bond.rand);
            put(&two(bond.ediv));
            put(&reversed(bond.ltk));
            LE_ENABLE_ENCRYPTION
        } else {
            match self.state {
                State::Start(n) => {
                    let Some((code, parameters)) = START.get(n) else { return };
                    put(parameters);
                    *code
                }
                State::ScanOn => {
                    put(&[1, 0]);
                    LE_SCAN
                }
                State::ScanOff => {
                    put(&[0, 0]);
                    LE_SCAN
                }
                State::Connect => {
                    let Some(choice) = self.chosen else { return };
                    // Scanning as before; then 15 to 30 ms between two
                    // looks, every one of them kept at first, and 4 s
                    // without any until the connection is lost.
                    put(&[0x60, 0, 0x30, 0, 0, choice.address.kind]);
                    put(&choice.address.bytes);
                    put(&[0, 12, 0, 24, 0, 0, 0, 0x90, 1, 0, 0, 0, 0]);
                    LE_CONNECT
                }
                State::Connecting(at, false) if self.now >= at => LE_CONNECT_CANCEL,
                _ => return,
            }
        };
        let [c0, c1] = two(code);
        packet[..4].copy_from_slice(&[1, c0, c1, len as u8]);
        if !hci.send(&packet[..4 + len]) {
            self.refused = true;
            return;
        }
        self.busy = Some((code, self.now));
        match code {
            DISCONNECT => {
                if let Some(link) = &mut self.link {
                    link.closing = Some((self.now + CONNECT, true));
                }
            }
            LE_UPDATE | LE_PARAMETERS_REPLY | LE_PARAMETERS_REFUSE => self.times = None,
            LE_ENCRYPT => self.calc.sent = true,
            LE_RAND | LE_ENABLE_ENCRYPTION => self.told = true,
            LE_LOCAL_KEY | LE_DHKEY => (self.told, self.curving) = (true, true),
            LE_CONNECT => self.state = State::Connecting(self.now + CONNECT, false),
            LE_CONNECT_CANCEL => self.state = State::Connecting(self.now + CONNECT, true),
            _ => {}
        }
    }

    // --- From the controller --------------------------------------------------------

    fn packet(&mut self, packet: &[u8]) {
        match packet {
            [4, code, len, data @ ..] => match data.get(..usize::from(*len)) {
                Some(data) => {
                    if self.event_packet(*code, data).is_none() {
                        self.gap("an event that is too short", (*code).into());
                    }
                }
                None => self.gap("an event that is cut", (*code).into()),
            },
            [2, h0, h1, l0, l1, data @ ..] => {
                let (head, len) = (u16::from_le_bytes([*h0, *h1]), u16::from_le_bytes([*l0, *l1]));
                match data.get(..usize::from(len)) {
                    Some(data) => self.fragment(head, data),
                    None => self.gap("a data packet that is cut", head),
                }
            }
            _ => self.gap("a packet of no known type", packet.first().copied().unwrap_or(0).into()),
        }
    }

    /// None: it is shorter than it must be.
    fn event_packet(&mut self, code: u8, data: &[u8]) -> Option<()> {
        match code {
            0x0e => {
                let &[credits, c0, c1, ref values @ ..] = data else { return None };
                self.answered(credits, u16::from_le_bytes([c0, c1]), values, true);
            }
            0x0f => {
                let &[status, credits, c0, c1, ..] = data else { return None };
                self.answered(credits, u16::from_le_bytes([c0, c1]), &[status], false);
            }
            0x05 => {
                let &[status, h0, h1, reason, ..] = data else { return None };
                if status == 0 && self.is_ours(h0, h1) {
                    self.disconnected(reason);
                }
            }
            // Encryption is on, or its key was changed.
            0x08 => {
                let &[status, h0, h1, on, ..] = data else { return None };
                if self.is_ours(h0, h1) {
                    self.encryption(status, on != 0);
                }
            }
            0x30 => {}
            0x10 => {
                let &[what, ..] = data else { return None };
                self.gap("a hardware error of the controller's", what.into());
                self.restart(self.step(), Code::Status(3));
            }
            // Packets the controller is done with.
            0x13 => {
                let (_, pairs) = data.split_first()?;
                for pair in pairs.chunks_exact(4) {
                    if self.is_ours(pair[0], pair[1]) {
                        let done = u16::from_le_bytes([pair[2], pair[3]]);
                        self.acl_room = self.acl_room.saturating_add(done).min(self.acl_all);
                    }
                }
            }
            0x3e => {
                let (&code, data) = data.split_first()?;
                return self.le_event(code, data);
            }
            _ => self.gap("an event", code.into()),
        }
        Some(())
    }

    fn is_ours(&self, h0: u8, h1: u8) -> bool {
        self.link.is_some_and(|l| l.handle == u16::from_le_bytes([h0, h1]) & 0xfff)
    }

    fn le_event(&mut self, code: u8, data: &[u8]) -> Option<()> {
        match code {
            1 => {
                let &[status, h0, h1, _, _, _, _, _, _, _, _, i0, i1, l0, l1, ..] = data else {
                    return None;
                };
                self.connected(status, u16::from_le_bytes([h0, h1]) & 0xfff);
                if status == 0 {
                    self.say_times([i0, i1], [l0, l1]);
                }
            }
            2 => {
                let (&count, mut rest) = data.split_first()?;
                for _ in 0..count {
                    let &[kind, address, a, b, c, d, e, f, len, ref more @ ..] = rest else {
                        return None;
                    };
                    let (said, after) = more.split_at_checked(len.into())?;
                    let (&signal, after) = after.split_first()?;
                    rest = after;
                    let address = Address { kind: address & 1, bytes: [a, b, c, d, e, f] };
                    self.advertised(kind, address, said, signal as i8);
                }
            }
            3 => {
                let &[status, h0, h1, i0, i1, l0, l1, ..] = data else { return None };
                if self.is_ours(h0, h1) {
                    if status == 0 {
                        self.say_times([i0, i1], [l0, l1]);
                    } else {
                        self.gap("connection times that did not come about", status.into());
                    }
                }
            }
            6 => {
                let &[h0, h1, a, b, c, d, e, f, g, h, ..] = data else { return None };
                if self.is_ours(h0, h1) {
                    self.relax = None;
                    let times = [[a, b], [c, d], [e, f], [g, h]].map(u16::from_le_bytes);
                    self.times = Some((times, true));
                }
            }
            8 | 9 => {
                let (&status, key) = data.split_first()?;
                self.curving = false;
                if core::mem::take(&mut self.stale) {
                    return Some(());
                }
                self.told = false;
                let mut with = With { calc: &mut self.calc, out: &mut self.outbox, now: self.now };
                let done = match (code, status) {
                    (8, 0) => self.smp.local_key(Some(key.first_chunk()?), &mut with),
                    (_, 0) => self.smp.dhkey(key.first_chunk()?),
                    _ => Err(Code::Status(status)),
                };
                self.paired(done);
            }
            _ => self.gap("an LE event", code.into()),
        }
        Some(())
    }

    fn say_times(&mut self, interval: [u8; 2], latency: [u8; 2]) {
        let (interval, latency) = (u16::from_le_bytes(interval), u16::from_le_bytes(latency));
        self.say(Event::Times { interval, latency });
    }

    /// The controller's answer to a command: its values, the status first;
    /// not `complete`: only that it has begun.
    fn answered(&mut self, credits: u8, code: u16, values: &[u8], complete: bool) {
        self.ready = credits > 0;
        // Command 0 is for the credits alone.
        if code == 0 {
            return;
        }
        if self.busy.is_none_or(|b| b.0 != code) {
            return self.gap("an answer to no command", code);
        }
        self.busy = None;
        let status = values.first().copied().unwrap_or(0xff);
        let values = values.get(1..).unwrap_or(&[]);
        match code {
            LE_SCAN if status == 0 => match self.state {
                State::ScanOn => {
                    self.state = State::Scan;
                    self.show(match self.bond {
                        None => Show::PairingMode,
                        Some(_) if self.forgotten => Show::Forgotten,
                        Some(_) => Show::Lost,
                    });
                }
                State::ScanOff => self.state = State::Connect,
                _ => {}
            },
            LE_CONNECT if status != 0 => self.fail(Step::Connect, Code::Status(status)),
            // The connection came first: its event says so.
            LE_CONNECT_CANCEL => {}
            LE_ENCRYPT => {
                if status == 0
                    && let Some(block) = values.first_chunk()
                {
                    if let Some((goal, value)) = self.calc.output(*block) {
                        self.calculated(goal, value);
                    }
                } else if core::mem::take(&mut self.calc.sent) {
                    self.restart(self.step(), Code::Status(status));
                }
            }
            LE_RAND => {
                if !core::mem::take(&mut self.told) {
                    return;
                }
                let done = match values.first_chunk() {
                    Some(bytes) if status == 0 => {
                        let (calc, out) = (&mut self.calc, &mut self.outbox);
                        self.smp.random(*bytes, &mut With { calc, out, now: self.now })
                    }
                    _ => Err(Code::Status(status)),
                };
                self.paired(done);
            }
            LE_LOCAL_KEY | LE_DHKEY if status != 0 => {
                self.curving = false;
                if core::mem::take(&mut self.stale) {
                    return;
                }
                if code == LE_DHKEY {
                    return self.fail(self.step(), Code::Status(status));
                }
                // It cannot, whatever it says it can: the older pairing.
                self.gap("a controller without elliptic curves", status.into());
                (self.curve, self.told) = (false, false);
                self.request();
            }
            LE_ENABLE_ENCRYPTION if status != 0 && self.smp.is_encrypting() => {
                self.fail(Step::Encrypt, Code::Status(status));
            }
            // The connection ended by itself meanwhile: its event comes.
            DISCONNECT | LE_UPDATE | LE_PARAMETERS_REPLY | LE_PARAMETERS_REFUSE => {
                if status != 0 {
                    self.gap("a connection's command that was refused", status.into());
                }
            }
            _ if status != 0 => {
                // Only this one the rest can do without.
                if code == SUPPORTED_COMMANDS {
                    self.gap("a controller that does not say what it can", status.into());
                    self.started(code, &[]);
                } else {
                    self.restart(self.step(), Code::Status(status));
                }
            }
            _ if complete => self.started(code, values),
            _ => {}
        }
    }

    /// One of `START` is done.
    fn started(&mut self, code: u16, values: &[u8]) {
        let State::Start(n) = self.state else { return };
        let pair = |at: usize| Some(u16::from_le_bytes([*values.get(at)?, *values.get(at + 1)?]));
        match code {
            // Octet 34: LE Read Local P-256 Public Key, LE Generate DHKey.
            SUPPORTED_COMMANDS => self.curve = values.get(34).is_some_and(|b| b & 6 == 6),
            OWN_ADDRESS => {
                let Some(&bytes) = values.first_chunk() else {
                    return self.restart(Step::Start, Code::Malformed);
                };
                self.address = Address { kind: 0, bytes };
                self.say(Event::Started { address: self.address, curve: self.curve });
            }
            LE_BUFFER_SIZE | BUFFER_SIZE => {
                // LE's own buffers, or (all zeros) those of Classic.
                let count =
                    if code == LE_BUFFER_SIZE { values.get(2).map(|&n| n.into()) } else { pair(3) };
                let (Some(len), Some(count)) = (pair(0), count) else {
                    return self.restart(Step::Start, Code::Malformed);
                };
                if code == LE_BUFFER_SIZE {
                    self.acl_all = 0;
                }
                if self.acl_all == 0 && len != 0 && count != 0 {
                    if len < 27 {
                        return self.restart(Step::Start, Code::Malformed);
                    }
                    (self.acl_len, self.acl_all) = (len.into(), count);
                    self.acl_room = count;
                } else if code == BUFFER_SIZE && self.acl_all == 0 {
                    return self.restart(Step::Start, Code::Malformed);
                }
            }
            _ => {}
        }
        self.state = State::Start(n + 1);
        if n + 1 == START.len() {
            self.rest(0);
        }
    }

    // --- Finding it -----------------------------------------------------------------

    fn shun(&mut self, address: Address) {
        self.others[self.other] = address;
        self.other = (self.other + 1) % self.others.len();
    }

    fn advertised(&mut self, kind: u8, address: Address, said: &[u8], signal: i8) {
        if self.state != State::Scan {
            return;
        }
        let said = Said::new(said);
        // A scan response has the name, often, and nothing to connect to.
        if kind == 4 {
            if self.chosen.is_some_and(|c| c.address == address) && !said.name.is_none() {
                self.name(said.name);
            }
            return;
        }
        // Connectable: to all (0), to us (1).
        if kind > 1 || self.chosen.is_some_and(|c| c.bonded) || self.others.contains(&address) {
            return;
        }
        let new = kind == 0 && said.is_keyboard && said.is_pairing;
        if let Some(bond) = &self.bond {
            if self.forgotten && new {
                // It lost the bond, and is ready for another.
            } else if bond.address == address {
                return self.returns(address, signal, said.name);
            } else {
                // A private address that can be resolved starts with 01.
                let private = address.kind == 1 && address.bytes[5] >> 6 == 1;
                if private && bond.irk != [0; 16] && self.calc.is_idle() && self.trying.is_none() {
                    self.trying = Some((address, signal));
                    self.calc.ah(&bond.irk, &address.bytes);
                }
                return;
            }
        } else if !new {
            return;
        }
        // The strongest one, for as long as the first one waits.
        let at = self.chosen.map_or(self.now + CHOICE, |c| c.at);
        let same = self.chosen.is_some_and(|c| c.address == address);
        if same || self.chosen.is_none_or(|c| signal > c.signal) {
            self.chosen = Some(Choice { address, signal, at, bonded: false });
            if !same || !said.name.is_none() {
                self.name(said.name);
            }
        }
    }

    fn name(&mut self, name: Name) {
        if self.caption.name != name {
            self.caption.name = name;
            self.changes = self.changes.wrapping_add(1);
        }
    }

    /// The bonded keyboard is there again.
    fn returns(&mut self, address: Address, signal: i8, name: Name) {
        self.chosen = Some(Choice { address, signal, at: 0, bonded: true });
        if !name.is_none() {
            self.name(name);
        }
    }

    fn connected(&mut self, status: u8, handle: u16) {
        let (State::Connecting(_, cancelled), Some(choice)) = (self.state, self.chosen) else {
            return self.gap("a connection nobody asked for", handle);
        };
        if status != 0 {
            // Cancelled, as it did not answer: it may have gone to sleep.
            let code = if cancelled { Code::Silence } else { Code::Status(status) };
            return self.fail(Step::Connect, code);
        }
        let Choice { address, signal, bonded, .. } = choice;
        self.say(Event::Found { address, signal });
        self.say(Event::Connected { address });
        self.unlinked();
        self.chosen = Some(choice);
        self.state = State::Linked;
        let until = self.now + READY;
        self.link = Some(Link { handle, encrypted: false, until, closing: None });
        self.show(Show::Found);
        match self.bond {
            Some(bond) if bonded => self.smp.resume(&bond, self.now),
            // It was forgotten while the connection came about.
            None if bonded => self.close(),
            _ => {
                self.gatt = Gatt::new();
                let strict = self.bond.is_some_and(|b| b.passkey);
                self.smp.pair(&self.address, &address, self.curve, strict, self.now);
                if !self.curve {
                    self.request();
                }
            }
        }
    }

    /// Legacy pairing's request: there is no key to wait for.
    fn request(&mut self) {
        let mut with = With { calc: &mut self.calc, out: &mut self.outbox, now: self.now };
        let done = self.smp.local_key(None, &mut with);
        self.paired(done);
    }

    fn disconnected(&mut self, reason: u8) {
        let (step, closing) = (self.step(), self.link.is_some_and(|l| l.closing.is_some()));
        let choice = self.chosen;
        let bonded = choice.is_some_and(|c| c.bonded);
        let encrypting = self.smp.is_encrypting() && bonded;
        self.unlinked();
        if closing {
            return self.rest(REST);
        }
        self.say(Event::Failed(step, Code::Ended(reason)));
        if encrypting && matches!(reason, 0x05 | 0x06 | 0x3d) {
            self.forgotten = true;
        }
        // A keyboard that goes to sleep is no failure to a person.
        if matches!(step, Step::Ready | Step::Light) || bonded {
            self.show(Show::Lost);
            self.rest(0);
        } else {
            self.show(Show::Failed(step, Code::Ended(reason)));
            self.rest(REST);
        }
    }

    // --- The connection ----------------------------------------------------------------

    fn calculated(&mut self, goal: Goal, value: crypto::Block) {
        if goal != Goal::Address {
            let mut with = With { calc: &mut self.calc, out: &mut self.outbox, now: self.now };
            let done = self.smp.calculated(goal, value, &mut with);
            return self.paired(done);
        }
        let Some((address, signal)) = self.trying.take() else { return };
        if self.state != State::Scan {
            return;
        }
        if is_hash(&value, &address.bytes) {
            self.returns(address, signal, Name::NONE);
        } else {
            self.shun(address);
        }
    }

    /// After every step of a pairing.
    fn paired(&mut self, done: Result<(), Code>) {
        if let Err(code) = done {
            let step = self.smp.step();
            if let Code::Refusing(_) | Code::Malformed = code {
                // Unspecified reason: it is out of step.
                let reason = if let Code::Refusing(reason) = code { reason } else { 8 };
                self.outbox.reply(l2cap::SMP, &[&[5, reason]]);
            }
            return self.fail(step, code);
        }
        match self.smp.news() {
            None => {}
            Some(News::Type(digits)) => self.show(Show::Type(digits)),
            Some(News::Done { new: false }) => {
                self.forgotten = false;
                self.say(Event::Returned);
                self.gatt.connected();
            }
            Some(News::Done { new: true }) => {
                let (secure, passkey) = self.smp.kind();
                let bonded = self.smp.is_bond();
                self.say(Event::Paired { secure, passkey, bonded });
                self.bond = bonded.then_some(self.smp.bond);
                self.bond_changed = true;
                self.forgotten = false;
                self.gatt.connected();
            }
        }
    }

    fn encryption(&mut self, status: u8, on: bool) {
        let bonded = self.chosen.is_some_and(|c| c.bonded);
        if status == 0 && on {
            if !self.smp.is_encrypting() {
                return;
            }
            if let Some(link) = &mut self.link {
                link.encrypted = true;
            }
            self.told = false;
            self.smp.encrypted();
            return self.paired(Ok(()));
        }
        // Off, or not on: nothing more of it counts.
        if let Some(link) = &mut self.link {
            link.encrypted = false;
            if link.closing.is_some() {
                return;
            }
        }
        let status = if status == 0 { 0x05 } else { status };
        self.fail(Step::Encrypt, Code::Status(status));
        if bonded && matches!(status, 0x05 | 0x06 | 0x3d) {
            self.forgotten = true;
            self.show(Show::Forgotten);
        }
    }

    /// A data packet: `head` is its handle and, above, what part it is.
    fn fragment(&mut self, head: u16, data: &[u8]) {
        let [h0, h1] = head.to_le_bytes();
        if !self.is_ours(h0, h1) || self.link.is_some_and(|l| l.closing.is_some()) {
            return;
        }
        let got = self.inbox.add(head >> 12 & 3 != 1, data);
        if core::mem::take(&mut self.inbox.cut) {
            self.gap("a message cut short", head);
        }
        match got {
            Ok(l2cap::Got::More) => {}
            Ok(l2cap::Got::TooLong(channel, len)) => {
                self.gap("a message that is too long, on a channel", channel);
                self.gap("its length", len);
            }
            Err(_) => self.gap("a data packet that fits nowhere", head),
            Ok(l2cap::Got::Message) => {
                let (channel, message, len) = self.inbox.message();
                self.message(channel, &message[..len]);
            }
        }
    }

    fn message(&mut self, channel: u16, message: &[u8]) {
        match channel {
            l2cap::ATT => self.att(message),
            l2cap::SIGNALS => self.signal(message),
            l2cap::SMP => {
                // After pairing there is nothing it could still want.
                if self.smp.is_idle() {
                    let code = message.first().copied().unwrap_or(0);
                    return self.gap("a pairing message after pairing", code.into());
                }
                // Keys to keep come encrypted, or they are nobody's.
                let mut with = With { calc: &mut self.calc, out: &mut self.outbox, now: self.now };
                let done = self.smp.received(message, &mut with);
                self.paired(done);
            }
            _ => self.gap("a message on a channel", channel),
        }
    }

    fn att(&mut self, message: &[u8]) {
        let Some(&code) = message.first() else { return self.gap("an empty ATT message", 0) };
        if gatt::is_request(code) {
            if let Some(what) = gatt::answer(message, &mut self.outbox) {
                self.gap(what, code.into());
            }
            return;
        }
        // Anybody could have sent it. It is not kept until encryption is on
        // either: nothing would tell it from what was sent in clear.
        if !self.link.is_some_and(|l| l.encrypted) || !self.smp.is_idle() {
            return self.gap("an ATT message before encryption", code.into());
        }
        let step = self.gatt.step();
        let got = self.gatt.received(message, &mut self.outbox);
        if let Some((what, number)) = self.gatt.gap.take() {
            self.gap(what, number);
        }
        match got {
            Ok(gatt::Got::Nothing) => {}
            Ok(gatt::Got::Keys(down)) => self.keyboard.set(down, self.now),
            Ok(gatt::Got::Ready) => {
                self.say(Event::Ready { boot: self.gatt.boot });
                self.show(Show::Connected);
                self.relax = Some(self.now + TIMES);
                if let Some(link) = &mut self.link {
                    link.until = u64::MAX;
                }
            }
            Err(code) => {
                if code == Code::NoKeyboard {
                    // It would be found again and again.
                    if let Some(choice) = self.chosen {
                        self.shun(choice.address);
                    }
                    (self.bond, self.bond_changed) = (None, true);
                }
                self.fail(step, code);
            }
        }
    }

    /// L2CAP's own channel: a request for other connection times; to the
    /// rest a polite no.
    fn signal(&mut self, message: &[u8]) {
        let &[code, id, _, _, ref data @ ..] = message else {
            return self.gap("a signal that is too short", 0);
        };
        if let (0x12, &[a, b, c, d, e, f, g, h]) = (code, data) {
            let times = [[a, b], [c, d], [e, f], [g, h]].map(u16::from_le_bytes);
            let sound = is_sound(&times);
            self.outbox.reply(l2cap::SIGNALS, &[&[0x13, id, 2, 0, u8::from(!sound), 0]]);
            if sound {
                self.relax = None;
                self.times = Some((times, false));
            } else {
                self.gap("connection times that make no sense", times[1]);
            }
            return;
        }
        // Rejects and responses have no answer.
        if !matches!(code, 0x01 | 0x03 | 0x05 | 0x07 | 0x0b | 0x13 | 0x15) {
            self.outbox.reply(l2cap::SIGNALS, &[&[1, id, 2, 0, 0, 0]]);
        }
        self.gap("an L2CAP signal", code.into());
    }
}

/// Connection times as the Core Specification allows them (Vol 6, Part B,
/// 4.5): the timeout, in 10 ms, longer than two rounds of the interval, in
/// 1.25 ms, with its latency.
fn is_sound(&[least, most, latency, timeout]: &Times) -> bool {
    let round = (1 + u32::from(latency)) * u32::from(most);
    (6..=3200).contains(&least)
        && (least..=3200).contains(&most)
        && latency <= 499
        && (10..=3200).contains(&timeout)
        && u32::from(timeout) * 4 > round
}

/// What an advertisement says.
struct Said {
    name: Name,
    is_keyboard: bool,
    is_pairing: bool,
}

impl Said {
    fn new(mut data: &[u8]) -> Self {
        let mut said = Said { name: Name::NONE, is_keyboard: false, is_pairing: false };
        let (mut hid, mut looks) = (false, 0);
        while let Some((&len, rest)) = data.split_first() {
            let Some((entry, rest)) = rest.split_at_checked(len.into()) else { break };
            data = rest;
            let Some((&kind, value)) = entry.split_first() else { continue };
            match (kind, value) {
                // Limited or general discoverable.
                (1, [flags, ..]) => said.is_pairing = flags & 3 != 0,
                // Services, some or all of them.
                (2 | 3, _) => hid |= value.chunks_exact(2).any(|s| s == [0x12, 0x18]),
                (8 | 9, _) => said.name = Name::new(value),
                (0x19, &[a, b]) => looks = u16::from_le_bytes([a, b]),
                _ => {}
            }
        }
        // 0x03c1 is a keyboard; the others from 0x03c2 are mice and the
        // like, whatever service they have.
        said.is_keyboard = looks == 0x03c1 || (hid && !(0x03c2..=0x03ff).contains(&looks));
        said
    }
}
