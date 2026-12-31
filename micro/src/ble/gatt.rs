//! The keyboard behind the encrypted link: ATT's client (Core
//! Specification Vol 3, Part F) as far as HID over GATT takes it. One
//! request at a time: the service, its parts, the report map, the reports'
//! numbers, then notifications of the reports that have keys. What was
//! found is kept while the bond is: a keyboard that comes back types at
//! once.

use super::l2cap::{self, MTU, Outbox};
use super::report::{Down, Light, Map};
use super::{Code, Step};

/// Between a request and its response (100 ns).
const PATIENCE: u64 = 30 * 10_000_000;
/// An attribute's longest value.
const LONGEST: u16 = 512;
/// The report characteristics that are looked at.
const REPORTS: usize = 12;

const HID_SERVICE: u16 = 0x1812;
const REPORT: u16 = 0x2a4d;
const REPORT_MAP: u16 = 0x2a4b;
const PROTOCOL_MODE: u16 = 0x2a4e;
const BOOT_INPUT: u16 = 0x2a22;
const BOOT_OUTPUT: u16 = 0x2a32;
const CONFIGURATION: u16 = 0x2902;
const REFERENCE: u16 = 0x2908;

// A report reference's type.
const INPUT: u8 = 1;
const OUTPUT: u8 = 2;

/// A report characteristic: the handles of its value and descriptors (0:
/// there is none), its number and type.
#[derive(Clone, Copy)]
struct Report {
    value: u16,
    configuration: u16,
    reference: u16,
    number: u8,
    kind: u8,
}

const NONE: Report = Report { value: 0, configuration: 0, reference: 0, number: 0, kind: 0 };

/// The characteristic whose descriptors come.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Last {
    Report,
    Boot,
    Other,
}

pub struct Gatt {
    step: Step,
    /// The request that is out, and until when it may be.
    asked: Option<u8>,
    pub until: Option<u64>,
    mtu: u16,
    /// The service: where the search goes on, and its end.
    from: u16,
    end: u16,
    last: Last,
    map_at: u16,
    protocol: u16,
    boot_input: Report,
    boot_output: u16,
    /// How much of the map has come.
    offset: u16,
    pub map: Map,
    reports: [Report; REPORTS],
    used: usize,
    /// The one `step` is about.
    at: usize,
    /// The parts are known: this keyboard was here before.
    pub known: bool,
    pub boot: bool,
    /// It was told so on this connection.
    switched: bool,
    /// The light: its characteristic, and what it shows (None: not known).
    light: Option<(u16, Light)>,
    lit: Option<bool>,
    /// A thing that is not there, for the log.
    pub gap: Option<(&'static str, u16)>,
}

/// What a message of the peer's was.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Got {
    Nothing,
    /// The keys come from now on.
    Ready,
    Keys(Down),
}

fn half(from: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*from.get(at)?, *from.get(at + 1)?]))
}

impl Gatt {
    pub const fn new() -> Self {
        Gatt {
            step: Step::Mtu,
            asked: None,
            until: None,
            mtu: 23,
            from: 1,
            end: 0,
            last: Last::Other,
            map_at: 0,
            protocol: 0,
            boot_input: NONE,
            boot_output: 0,
            offset: 0,
            map: Map::new(),
            reports: [NONE; REPORTS],
            used: 0,
            at: 0,
            known: false,
            boot: false,
            switched: false,
            light: None,
            lit: None,
            gap: None,
        }
    }

    /// A new connection: the first step, whatever is known.
    pub fn connected(&mut self) {
        if !self.known {
            *self = Gatt::new();
        }
        (self.step, self.asked, self.until) = (Step::Mtu, None, None);
        (self.mtu, self.lit, self.at, self.switched) = (23, None, 0, false);
    }

    pub fn step(&self) -> Step {
        self.step
    }

    /// Forgets the service; the next search begins at `from`.
    fn service(&mut self, from: u16) {
        let mtu = self.mtu;
        *self = Gatt { step: Step::Service, mtu, from, ..Gatt::new() };
    }

    fn ask(&mut self, out: &mut Outbox, now: u64, parts: &[&[u8]]) -> Result<(), Code> {
        self.asked = parts.first().and_then(|p| p.first()).copied();
        self.until = Some(now + PATIENCE);
        out.put(l2cap::ATT, parts)
    }

    /// The next request, if none is out. `caps`: the light as it should be.
    pub fn next(&mut self, caps: bool, now: u64, out: &mut Outbox) -> Result<(), Code> {
        if self.asked.is_some() {
            return Ok(());
        }
        let [f0, f1] = self.from.to_le_bytes();
        let [e0, e1] = self.end.to_le_bytes();
        match self.step {
            Step::Mtu => self.ask(out, now, &[&[2, MTU as u8, 0]]),
            Step::Service => {
                let [h0, h1] = HID_SERVICE.to_le_bytes();
                // Find By Type Value: primary services (0x2800).
                self.ask(out, now, &[&[6, f0, f1, 0xff, 0xff, 0x00, 0x28, h0, h1]])
            }
            Step::Handles => self.ask(out, now, &[&[4, f0, f1, e0, e1]]),
            Step::ReportMap => {
                let ([h0, h1], [o0, o1]) = (self.map_at.to_le_bytes(), self.offset.to_le_bytes());
                if self.offset == 0 {
                    self.ask(out, now, &[&[0x0a, h0, h1]])
                } else {
                    self.ask(out, now, &[&[0x0c, h0, h1, o0, o1]])
                }
            }
            Step::ReportReference => {
                let [h0, h1] = self.reports[self.at].reference.to_le_bytes();
                self.ask(out, now, &[&[0x0a, h0, h1]])
            }
            // A write command, which has no response: every connection
            // starts with the report protocol.
            Step::Subscribe if self.boot && !self.switched => {
                self.switched = true;
                let [h0, h1] = self.protocol.to_le_bytes();
                out.put(l2cap::ATT, &[&[0x52, h0, h1, 0]])
            }
            Step::Subscribe => {
                let [h0, h1] = self.reports[self.at].configuration.to_le_bytes();
                self.ask(out, now, &[&[0x12, h0, h1, 1, 0]])
            }
            Step::Ready | Step::Light if self.lit != Some(caps) => {
                let Some((handle, light)) = self.light else { return Ok(()) };
                self.step = Step::Light;
                let mut report = [0; 8];
                if let Some(byte) = report.get_mut(usize::from(light.at / 8)) {
                    *byte = u8::from(caps) << (light.at % 8);
                }
                self.lit = Some(caps);
                let [h0, h1] = handle.to_le_bytes();
                self.ask(out, now, &[&[0x12, h0, h1], &report[..usize::from(light.len)]])
            }
            _ => Ok(()),
        }
    }

    /// A message of the peer's on the encrypted link.
    pub fn received(&mut self, message: &[u8], out: &mut Outbox) -> Result<Got, Code> {
        let Some((&code, value)) = message.split_first() else { return Err(Code::Malformed) };
        // A notification; an indication wants an answer.
        if matches!(code, 0x1b | 0x1d) {
            if code == 0x1d {
                out.reply(l2cap::ATT, &[&[0x1e]]);
            }
            return Ok(self.notified(value));
        }
        // An error names its request; a response's code is the request's
        // and one.
        let to = if code == 1 { value.first().copied() } else { Some(code - 1) };
        if self.asked.is_none() || to != self.asked {
            self.gap = Some(("a response to nothing asked", code.into()));
            return Ok(Got::Nothing);
        }
        (self.asked, self.until) = (None, None);
        if code == 1 {
            return self.refused(value.get(3).copied().unwrap_or(0));
        }
        match self.step {
            Step::Mtu => {
                let theirs = half(value, 0).ok_or(Code::Malformed)?;
                self.mtu = theirs.clamp(23, MTU as u16);
                self.greeted()
            }
            Step::Service => {
                let (first, end) = half(value, 0).zip(half(value, 2)).ok_or(Code::Malformed)?;
                if first < self.from || end < first {
                    return Err(Code::Malformed);
                }
                (self.from, self.end, self.step) = (first, end, Step::Handles);
                Ok(Got::Nothing)
            }
            Step::Handles => self.handles(value),
            Step::ReportMap => {
                self.map.parse(value);
                self.offset = self.offset.saturating_add(value.len() as u16);
                // A response that is not full was the last.
                if value.len() + 1 < usize::from(self.mtu) || self.offset >= LONGEST {
                    return self.mapped();
                }
                Ok(Got::Nothing)
            }
            Step::ReportReference => {
                let &[number, kind, ..] = value else { return Err(Code::Malformed) };
                let report = &mut self.reports[self.at];
                (report.number, report.kind) = (number, kind);
                self.at += 1;
                self.references()
            }
            Step::Subscribe => {
                self.at += 1;
                self.subscribe()
            }
            Step::Light => {
                self.step = Step::Ready;
                Ok(Got::Nothing)
            }
            _ => Err(Code::Malformed),
        }
    }

    /// An error response to our request.
    fn refused(&mut self, code: u8) -> Result<Got, Code> {
        const NOT_FOUND: u8 = 0x0a;
        match self.step {
            // It has only the smallest size.
            Step::Mtu => self.greeted(),
            Step::Service if code == NOT_FOUND => Err(Code::NoKeyboard),
            Step::Handles if code == NOT_FOUND => self.parts(),
            // Past the end: an invalid offset, or an attribute that is not
            // long. The map was whole.
            Step::ReportMap if self.offset > 0 && matches!(code, 0x07 | 0x0b) => self.mapped(),
            Step::ReportReference => {
                self.gap = Some(("a report whose number cannot be read", code.into()));
                self.at += 1;
                self.references()
            }
            Step::Light => {
                self.gap = Some(("a Caps Lock light that is refused", code.into()));
                (self.light, self.step) = (None, Step::Ready);
                Ok(Got::Nothing)
            }
            _ => Err(Code::Att(code)),
        }
    }

    fn greeted(&mut self) -> Result<Got, Code> {
        if self.known {
            self.at = 0;
            return self.subscribe();
        }
        self.step = Step::Service;
        Ok(Got::Nothing)
    }

    /// Find Information's response: handles and what is there.
    fn handles(&mut self, value: &[u8]) -> Result<Got, Code> {
        let (&form, pairs) = value.split_first().ok_or(Code::Malformed)?;
        let size = match form {
            1 => 4,
            // Types of 16 bytes: a vendor's own.
            2 => 18,
            _ => return Err(Code::Malformed),
        };
        if pairs.len() < size {
            return Err(Code::Malformed);
        }
        for pair in pairs.chunks_exact(size) {
            let (handle, kind) = half(pair, 0).zip(half(pair, 2)).ok_or(Code::Malformed)?;
            if handle < self.from || handle > self.end {
                return Err(Code::Malformed);
            }
            self.part(handle, if form == 1 { kind } else { 0 });
            // The last handle there can be, or the service's last.
            if handle == self.end {
                return self.parts();
            }
            self.from = handle + 1;
        }
        Ok(Got::Nothing)
    }

    fn part(&mut self, handle: u16, kind: u16) {
        match kind {
            REPORT => {
                self.last = Last::Other;
                if let Some(report) = self.reports.get_mut(self.used) {
                    *report = Report { value: handle, ..NONE };
                    self.used += 1;
                    self.last = Last::Report;
                } else {
                    self.gap = Some(("a keyboard with more reports", handle));
                }
            }
            CONFIGURATION | REFERENCE => {
                let report = match self.last {
                    Last::Report => &mut self.reports[self.used - 1],
                    Last::Boot => &mut self.boot_input,
                    Last::Other => return,
                };
                let place = if kind == REFERENCE {
                    &mut report.reference
                } else {
                    &mut report.configuration
                };
                *place = handle;
            }
            BOOT_INPUT => {
                self.boot_input = Report { value: handle, kind: INPUT, ..NONE };
                self.last = Last::Boot;
            }
            _ => {
                match kind {
                    REPORT_MAP => self.map_at = handle,
                    PROTOCOL_MODE => self.protocol = handle,
                    BOOT_OUTPUT => self.boot_output = handle,
                    _ => {}
                }
                self.last = Last::Other;
            }
        }
    }

    /// The service's parts are all known.
    fn parts(&mut self) -> Result<Got, Code> {
        if self.map_at == 0 {
            return self.instead();
        }
        self.step = Step::ReportMap;
        Ok(Got::Nothing)
    }

    /// The map is whole.
    fn mapped(&mut self) -> Result<Got, Code> {
        if let Some(what) = self.map.gap.take() {
            self.gap = Some((what, self.map_at));
        }
        if !self.map.is_keyboard() {
            return self.instead();
        }
        (self.step, self.at) = (Step::ReportReference, 0);
        self.references()
    }

    /// The next report whose number is to be read.
    fn references(&mut self) -> Result<Got, Code> {
        while self.at < self.used && self.reports[self.at].reference == 0 {
            self.at += 1;
        }
        if self.at < self.used {
            return Ok(Got::Nothing);
        }
        let light = self.map.light();
        self.light = light.and_then(|light| {
            let mut all = self.reports[..self.used].iter();
            let report = all.find(|r| r.kind == OUTPUT && r.number == light.report)?;
            Some((report.value, light))
        });
        if !(0..self.used).any(|n| self.is_wanted(n)) {
            return self.instead();
        }
        self.at = 0;
        self.subscribe()
    }

    /// Whether a report has keys and can say so.
    fn is_wanted(&self, n: usize) -> bool {
        let r = &self.reports[n];
        r.kind == INPUT && r.configuration != 0 && self.map.has_keys(r.number)
    }

    fn subscribe(&mut self) -> Result<Got, Code> {
        self.step = Step::Subscribe;
        while self.at < self.used && !self.is_wanted(self.at) {
            self.at += 1;
        }
        if self.at < self.used {
            return Ok(Got::Nothing);
        }
        (self.step, self.known) = (Step::Ready, true);
        Ok(Got::Ready)
    }

    /// No keys in the report protocol: the boot protocol, or the next
    /// service of a device that has several.
    fn instead(&mut self) -> Result<Got, Code> {
        if self.boot_input.configuration != 0 && self.protocol != 0 {
            (self.boot, self.map) = (true, Map::boot());
            (self.reports[0], self.used, self.at) = (self.boot_input, 1, 0);
            self.light = match self.boot_output {
                0 => None,
                handle => self.map.light().map(|light| (handle, light)),
            };
            return self.subscribe();
        }
        if self.end == 0xffff {
            return Err(Code::NoKeyboard);
        }
        self.service(self.end + 1);
        Ok(Got::Nothing)
    }

    fn notified(&mut self, value: &[u8]) -> Got {
        let Some(handle) = half(value, 0) else { return Got::Nothing };
        // What was asked for, or what a keyboard that comes back still
        // knows; not before the parts are known.
        let ours = (0..self.used).find(|&n| self.reports[n].value == handle && self.is_wanted(n));
        let subscribed = self.known || matches!(self.step, Step::Subscribe);
        let Some(n) = ours.filter(|_| subscribed) else {
            self.gap = Some(("a notification nobody asked for", handle));
            return Got::Nothing;
        };
        match self.map.decode(self.reports[n].number, &value[2..]) {
            Some(down) => Got::Keys(down),
            None => Got::Nothing,
        }
    }
}

/// The answer to what the peer asks of us, who have no attributes: what it
/// asked if that is more than usual, and the reply's bytes.
pub fn answer(message: &[u8], out: &mut Outbox) -> Option<&'static str> {
    let &[code, ref value @ ..] = message else { return None };
    let handle = [value.first().copied().unwrap_or(0), value.get(1).copied().unwrap_or(0)];
    let error = match code {
        2 => {
            out.reply(l2cap::ATT, &[&[3, MTU as u8, 0]]);
            return None;
        }
        // Searches: there is nothing.
        0x04 | 0x06 | 0x08 | 0x10 => 0x0a,
        // Reads and writes: no such handle.
        0x0a | 0x0c | 0x0e | 0x12 | 0x16 | 0x20 => 0x01,
        // Commands get no answer.
        c if c & 0x40 != 0 => return Some("an ATT command"),
        _ => 0x06,
    };
    out.reply(l2cap::ATT, &[&[1, code, handle[0], handle[1], error]]);
    Some("an ATT request")
}

/// Whether an ATT message is a request (or a command) of a client's.
pub fn is_request(code: u8) -> bool {
    // Responses are odd, and so are notifications, indications (0x1b,
    // 0x1d) and the multiple notification (0x23); a confirmation (0x1e)
    // is no request.
    code & 1 == 0 && code != 0x1e
}
