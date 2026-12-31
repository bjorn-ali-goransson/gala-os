//! What a person must see (`Show`), what the log gets (`Event`), and why
//! something failed (`Code`), which both name.

use core::fmt::{self, Display, Formatter};

/// A device's address: its type (0 public, 1 random), then its bytes as
/// they are on the wire, the last one first.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Address {
    pub kind: u8,
    pub bytes: [u8; 6],
}

impl Address {
    pub const NONE: Self = Address { kind: 0, bytes: [0; 6] };
}

impl Display for Address {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.bytes;
        let kind = if self.kind == 0 { "public" } else { "random" };
        write!(f, "{g:02x}:{e:02x}:{d:02x}:{c:02x}:{b:02x}:{a:02x} ({kind})")
    }
}

/// A name a device gave itself: plain ASCII, whatever it sent, as it goes
/// to a terminal.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Name {
    text: [u8; 24],
    len: u8,
}

impl Name {
    pub const NONE: Self = Name { text: [0; 24], len: 0 };

    pub fn new(from: &[u8]) -> Self {
        let mut name = Self::NONE;
        for (to, &b) in name.text.iter_mut().zip(from) {
            *to = if (0x20..0x7f).contains(&b) { b } else { b'?' };
            name.len += 1;
        }
        name
    }

    pub fn is_none(&self) -> bool {
        self.len == 0
    }
}

impl Display for Name {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let text = core::str::from_utf8(&self.text[..usize::from(self.len)]).unwrap_or("");
        f.write_str(if text.is_empty() { "the keyboard" } else { text })
    }
}

/// Where the way to a keyboard is, or ended.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Step {
    Start,
    Scan,
    Connect,
    /// The local public key, the peer's features, its public key, the DHKey.
    LocalKey,
    Features,
    PublicKey,
    DhKey,
    Random,
    /// The confirm values and randoms, which show who has the passkey.
    Confirm,
    Check,
    Encrypt,
    KeyExchange,
    Mtu,
    Service,
    Handles,
    ReportMap,
    ReportReference,
    Subscribe,
    Light,
    Ready,
    Disconnect,
}

impl Display for Step {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Step::Start => "starting the controller",
            Step::Scan => "looking for keyboards",
            Step::Connect => "connecting",
            Step::LocalKey => "pairing: making a key",
            Step::Features => "pairing: the request",
            Step::PublicKey => "pairing: public keys",
            Step::DhKey => "pairing: the shared key",
            Step::Random => "pairing: random numbers",
            Step::Confirm => "pairing: the confirmation",
            Step::Check => "pairing: the last check",
            Step::Encrypt => "encryption",
            Step::KeyExchange => "pairing: the keys to keep",
            Step::Mtu => "the packet size",
            Step::Service => "finding the keyboard service",
            Step::Handles => "finding its parts",
            Step::ReportMap => "reading the report map",
            Step::ReportReference => "reading the reports' numbers",
            Step::Subscribe => "asking for its keys",
            Step::Light => "the Caps Lock light",
            Step::Ready => "in use",
            Step::Disconnect => "disconnecting",
        })
    }
}

/// Why: whose code it is matters as much as the number.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Code {
    /// The controller's status (Core Specification Vol 1, Part F).
    Status(u8),
    /// The connection ended, with this reason (the same list).
    Ended(u8),
    /// The keyboard's Pairing Failed (Vol 3, Part H, 3.5.5).
    Refused(u8),
    /// Ours to it, of the same list.
    Refusing(u8),
    /// An ATT error (Vol 3, Part F, 3.4.1.1).
    Att(u8),
    /// No answer in time.
    Silence,
    /// An answer that is none, or to nothing that was asked.
    Malformed,
    /// It is no keyboard this can use.
    NoKeyboard,
}

fn status(code: u8) -> &'static str {
    match code {
        0x01 => "unknown command",
        0x02 => "no such connection",
        0x03 => "hardware failure",
        0x05 => "authentication failure",
        0x06 => "the key is missing",
        0x07 => "out of memory",
        0x08 => "out of reach",
        0x0c => "not allowed now",
        0x12 => "invalid parameters",
        0x13 => "by the keyboard",
        0x14 | 0x15 => "the keyboard turns off",
        0x16 => "by us",
        0x22 | 0x28 => "no answer from its radio",
        0x3b => "unacceptable parameters",
        0x3d => "a wrong key",
        0x3e => "it did not come about",
        _ => "",
    }
}

fn pairing(code: u8) -> &'static str {
    match code {
        0x01 => "the passkey was not entered",
        0x02 => "it wants out-of-band data",
        0x03 => "it does not do what is required",
        0x04 => "a wrong passkey",
        0x05 => "it does not pair",
        0x06 => "the key is too short",
        0x07 => "unknown command",
        0x09 => "too many tries, wait",
        0x0a => "invalid parameters",
        0x0b => "the keys do not match",
        _ => "",
    }
}

fn att(code: u8) -> &'static str {
    match code {
        0x01 => "invalid handle",
        0x02 | 0x03 => "not permitted",
        0x05 => "it wants a passkey",
        0x06 => "not supported",
        0x0a => "not found",
        0x0c | 0x0f => "it wants encryption",
        0x0e => "unlikely error",
        _ => "",
    }
}

impl Display for Code {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let (who, code, text) = match *self {
            Code::Status(c) => ("the controller says", c, status(c)),
            Code::Ended(c) => ("the connection ended", c, status(c)),
            Code::Refused(c) => ("the keyboard refuses", c, pairing(c)),
            Code::Refusing(c) => ("refused", c, pairing(c)),
            Code::Att(c) => ("the keyboard says", c, att(c)),
            Code::Silence => return f.write_str("no answer"),
            Code::Malformed => return f.write_str("an answer that makes no sense"),
            Code::NoKeyboard => return f.write_str("it is no keyboard"),
        };
        write!(f, "{who}: {code:#04x}")?;
        if text.is_empty() { Ok(()) } else { write!(f, " ({text})") }
    }
}

/// What the log gets.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Event {
    /// The controller is ready: our address, whether it does the elliptic
    /// curve (without it pairing is the older, weaker kind).
    Started {
        address: Address,
        curve: bool,
    },
    Found {
        address: Address,
        signal: i8,
    },
    Connected {
        address: Address,
    },
    /// Paired: with Secure Connections, with a passkey, and whether the
    /// keyboard gave a key to come back with.
    Paired {
        secure: bool,
        passkey: bool,
        bonded: bool,
    },
    /// The old key was good.
    Returned,
    /// Keys come: the boot protocol's, or as the report map says.
    Ready {
        boot: bool,
    },
    Failed(Step, Code),
    /// What a peer wants, or has, that is not there; and its number.
    Gap(&'static str, u16),
    /// The connection's times: interval (1.25 ms), latency (events).
    Times {
        interval: u16,
        latency: u16,
    },
    /// Events there was no room for.
    Lost(u16),
}

impl Display for Event {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Event::Started { address, curve } => {
                let kind =
                    if *curve { "" } else { ", without elliptic curves: legacy pairing only" };
                write!(f, "ble: the controller is {address}{kind}")
            }
            Event::Found { address, signal } => write!(f, "ble: found {address}, {signal} dBm"),
            Event::Connected { address } => write!(f, "ble: connected to {address}"),
            Event::Paired { secure, passkey, bonded } => {
                let kind = if *secure { "Secure Connections" } else { "legacy" };
                let how = if *passkey { "a passkey" } else { "no passkey" };
                let kept = if *bonded { "" } else { "; it gave no key to come back with" };
                write!(f, "ble: paired: {kind}, {how}{kept}")
            }
            Event::Returned => f.write_str("ble: encrypted with the key kept"),
            Event::Ready { boot: true } => f.write_str("ble: ready, with the boot protocol"),
            Event::Ready { boot: false } => f.write_str("ble: ready"),
            Event::Failed(step, code) => write!(f, "ble: FAILED at {step}: {code}"),
            Event::Gap(what, number) => write!(f, "gap: ble: {what}, number {number:#x}"),
            Event::Times { interval, latency } => {
                let us = u32::from(*interval) * 1250;
                write!(f, "ble: every {}.{:02} ms, latency {latency}", us / 1000, us % 1000 / 10)
            }
            Event::Lost(n) => write!(f, "ble: {n} lines lost here"),
        }
    }
}

/// What a person must see now.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Show {
    Starting,
    /// No keyboard yet: one in pairing mode is looked for.
    PairingMode,
    Found,
    /// These six digits, on the keyboard.
    Type(u32),
    Connected,
    /// It was here, or in the bond: it comes back by itself.
    Lost,
    /// It no longer has its half of the bond.
    Forgotten,
    Failed(Step, Code),
}

/// `Show` as a line of at most 79 characters.
pub struct Caption {
    pub show: Show,
    pub name: Name,
}

impl Display for Caption {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let name = &self.name;
        match self.show {
            Show::Starting => f.write_str("Bluetooth starts"),
            Show::PairingMode => f.write_str("Put the Bluetooth keyboard into pairing mode"),
            Show::Found => write!(f, "Found {name}"),
            Show::Type(digits) => write!(f, "Type {digits:06} on {name}, then Enter"),
            Show::Connected => write!(f, "Connected: {name}"),
            Show::Lost => write!(f, "Lost {name}: press a key on it"),
            Show::Forgotten => write!(f, "Pairing lost: put {name} into pairing mode"),
            Show::Failed(..) if self.name.is_none() => f.write_str("Bluetooth failed: see the log"),
            Show::Failed(_, Code::Refused(4) | Code::Refusing(4)) => {
                write!(f, "Wrong digits on {name}: again")
            }
            Show::Failed(_, Code::NoKeyboard) => write!(f, "{name} has no keys: another one?"),
            Show::Failed(..) => write!(f, "{name} failed: see the log. Again"),
        }
    }
}
