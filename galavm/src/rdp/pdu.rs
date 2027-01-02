//! The messages of an RDP connection, server side, from [MS-RDPBCGR]
//! (Basic Connectivity and Graphics Remoting) and the T.120 standards it
//! is built on (T.123's TPKT, X.224, T.125's MCS, T.124's GCC): only
//! bytes in and bytes out here, no connection. Everything is little
//! endian but the T.120 layers.

use super::der::{self, OCTETS, SEQUENCE, element};
use crate::pointer::Shape;
use crate::screen::Mode;

/// The MCS channels: the server's own user, the one everything of the
/// desktop goes through, and the client's user. The static virtual
/// channels follow from `VIRTUAL`.
pub const SERVER: u16 = 1002;
pub const GLOBAL: u16 = 1003;
pub const USER: u16 = 1007;
const VIRTUAL: u16 = 1010;
const SHARE: u32 = 0x0001_03ea;

/// Network level authentication, as X.224's negotiation names it.
pub const PROTOCOL_HYBRID: u32 = 2;

/// Reads a message front to back; every read past the end is None.
pub struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }
    pub fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }
    pub fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    fn be16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }
    /// A length in PER: one byte, or two with the top bit set.
    fn per_length(&mut self) -> Option<usize> {
        let a = self.u8()?;
        Some(if a & 0x80 == 0 {
            a.into()
        } else {
            usize::from(a & 0x7f) << 8 | usize::from(self.u8()?)
        })
    }
}

fn per_length(n: usize) -> Vec<u8> {
    if n < 0x80 { vec![n as u8] } else { (n as u16 | 0x8000).to_be_bytes().to_vec() }
}

/// A message's length by its first bytes, slow path (TPKT) or fast path;
/// None: more bytes are needed; Some(Err): neither.
pub fn message_length(start: &[u8]) -> Option<Result<usize, ()>> {
    let first = *start.first()?;
    let (len, least) = if first == 3 {
        (usize::from(u16::from_be_bytes([*start.get(2)?, *start.get(3)?])), 7)
    } else if first & 3 == 0 {
        (Reader(&start[1..]).per_length()?, 3)
    } else {
        return Some(Err(()));
    };
    Some(if len < least { Err(()) } else { Ok(len) })
}

fn tpkt(body: &[&[u8]]) -> Vec<u8> {
    let n = 4 + body.iter().map(|b| b.len()).sum::<usize>();
    let mut m = vec![3, 0];
    m.extend((n as u16).to_be_bytes());
    body.iter().for_each(|b| m.extend(*b));
    m
}

/// An X.224 data unit.
fn data(body: &[&[u8]]) -> Vec<u8> {
    tpkt(&[&[&[2, 0xf0, 0x80][..]], body].concat())
}

/// The body of an X.224 data unit.
fn of_data(m: &[u8]) -> Option<&[u8]> {
    m.get(4..)?.strip_prefix(&[2, 0xf0, 0x80])
}

/// The client's first message, X.224's connection request: the security
/// protocols it has (0 with no negotiation at all).
pub fn connection_request(m: &[u8]) -> Option<u32> {
    let body = m.get(4..)?;
    if body.get(1)? & 0xf0 != 0xe0 {
        return None;
    }
    // After the fixed part, a routing cookie's line may come first.
    let mut rest = body.get(7..)?;
    if rest.starts_with(b"Cookie:") || rest.starts_with(b"tsv:") {
        let end = rest.windows(2).position(|w| w == b"\r\n")?;
        rest = &rest[end + 2..];
    }
    let mut r = Reader(rest);
    match r.take(4) {
        Some([1, _, 8, 0]) => r.u32(),
        _ => Some(0),
    }
}

/// The answer: network level authentication, or that it is needed.
pub fn connection_confirm(accepted: bool) -> Vec<u8> {
    let (kind, flags, value) = if accepted { (2, 1, PROTOCOL_HYBRID) } else { (3, 0, 5) };
    let fixed = [14, 0xd0, 0, 0, 0x12, 0x34, 0, kind, flags, 8, 0];
    tpkt(&[&fixed, &value.to_le_bytes()])
}

/// What the client says of itself in MCS's connect message (GCC's client
/// data blocks).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Client {
    pub version: u32,
    pub width: u16,
    pub height: u16,
    pub build: u32,
    pub name: String,
    /// It takes 32-bit pixels.
    pub deep: bool,
    protocols: u32,
    pub channels: Vec<String>,
}

pub fn connect_initial(m: &[u8]) -> Option<Client> {
    // [APPLICATION 101] is a two-byte tag; its length is read as any.
    let body = of_data(m)?.strip_prefix(&[0x7f])?;
    let mut all = body;
    let mut c = der::take(&mut all, 0x65)?;
    der::take(&mut c, OCTETS)?;
    der::take(&mut c, OCTETS)?;
    der::take(&mut c, 1)?;
    for _ in 0..3 {
        der::take(&mut c, SEQUENCE)?;
    }
    let gcc = der::take(&mut c, OCTETS)?;
    // The conference's description, then its user data under Microsoft's
    // key.
    let at = gcc.windows(4).position(|w| w == b"Duca")?;
    let mut r = Reader(&gcc[at + 4..]);
    let n = r.per_length()?;
    let mut blocks = Reader(r.take(n)?);
    let mut client = Client::default();
    let mut core = false;
    while let (Some(kind), Some(len)) = (blocks.u16(), blocks.u16()) {
        let mut b = Reader(blocks.take(usize::from(len).checked_sub(4)?)?);
        match kind {
            0xc001 => {
                core = true;
                client.version = b.u32()?;
                (client.width, client.height) = (b.u16()?, b.u16()?);
                b.take(8)?;
                client.build = b.u32()?;
                let name: Vec<u16> =
                    b.take(32)?.chunks(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                let name = name.split(|u| *u == 0).next().unwrap_or(&[]);
                client.name = String::from_utf16_lossy(name);
                // The rest came with later versions.
                let mut later = || {
                    b.take(12 + 64 + 4 + 4 + 2 + 2)?;
                    let early = b.u16()?;
                    client.deep = early & 2 != 0;
                    b.take(64 + 2)?;
                    client.protocols = b.u32()?;
                    Some(())
                };
                later();
            }
            0xc003 => {
                for _ in 0..b.u32()?.min(31) {
                    let name = b.take(12)?[..8].split(|c| *c == 0).next().unwrap_or(&[]);
                    client.channels.push(String::from_utf8_lossy(name).into_owned());
                }
            }
            _ => {}
        }
    }
    core.then_some(client)
}

/// `asked`: the protocols of the connection request.
pub fn connect_response(client: &Client, asked: u32) -> Vec<u8> {
    let mut blocks = Vec::new();
    let mut block = |kind: u16, body: &[u8]| {
        blocks.extend(kind.to_le_bytes());
        blocks.extend((4 + body.len() as u16).to_le_bytes());
        blocks.extend(body);
    };
    // The core: RDP 5 and up, the protocols asked for (so that the client
    // sees nobody changed them on the way), no early capabilities.
    let core = [0x0008_0004u32.to_le_bytes(), asked.to_le_bytes(), [0; 4]].concat();
    block(0x0c01, &core);
    // RDP's own encryption: none, TLS has it.
    block(0x0c02, &[0; 8]);
    let mut net = GLOBAL.to_le_bytes().to_vec();
    net.extend((client.channels.len() as u16).to_le_bytes());
    for id in (VIRTUAL..).take(client.channels.len()) {
        net.extend(id.to_le_bytes());
    }
    net.resize(net.len().next_multiple_of(4), 0);
    block(0x0c03, &net);
    // GCC's ConferenceCreateResponse, as [MS-RDPBCGR] 4.1.4 has it.
    let user = [
        &[0x14, 0x76, 0x0a, 1, 1, 0, 1, 0xc0, 0, b'M', b'c', b'D', b'n'][..],
        &per_length(blocks.len()),
        &blocks,
    ]
    .concat();
    let gcc = [&[0, 5, 0, 0x14, 0x7c, 0, 1][..], &per_length(user.len()), &user].concat();
    let domain: Vec<u8> =
        [34, 3, 0, 1, 0, 1, 0xfff8, 2].into_iter().flat_map(der::integer).collect();
    let body = element(
        0x66,
        &[
            &[0x0a, 1, 0], // successful
            &der::integer(0),
            &element(SEQUENCE, &[&domain]),
            &element(OCTETS, &[&gcc]),
        ],
    );
    data(&[&[0x7f], &body])
}

/// MCS's messages from the client, once connected.
#[derive(Debug, PartialEq, Eq)]
pub enum Mcs<'a> {
    ErectDomain,
    AttachUser,
    Join(u16),
    Data(u16, &'a [u8]),
    Disconnect,
}

pub fn mcs(m: &[u8]) -> Option<Mcs<'_>> {
    let mut r = Reader(of_data(m)?);
    Some(match r.u8()? >> 2 {
        1 => Mcs::ErectDomain,
        8 => Mcs::Disconnect,
        10 => Mcs::AttachUser,
        14 => {
            r.be16()?;
            Mcs::Join(r.be16()?)
        }
        25 => {
            r.be16()?;
            let channel = r.be16()?;
            r.u8()?;
            let n = r.per_length()?;
            Mcs::Data(channel, r.take(n)?)
        }
        _ => return None,
    })
}

pub fn attach_confirm() -> Vec<u8> {
    data(&[&[0x2e, 0], &(USER - 1001).to_be_bytes()])
}

pub fn join_confirm(channel: u16) -> Vec<u8> {
    let id = channel.to_be_bytes();
    data(&[&[0x3e, 0], &(USER - 1001).to_be_bytes(), &id, &id])
}

/// A message on the global channel.
fn send(body: &[u8]) -> Vec<u8> {
    let head = [&[0x68][..], &(SERVER - 1001).to_be_bytes(), &GLOBAL.to_be_bytes(), &[0x70]];
    data(&[&head.concat(), &per_length(body.len()), body])
}

/// A client info message: the security header's flag for it.
pub fn is_client_info(body: &[u8]) -> bool {
    Reader(body).u16().is_some_and(|f| f & 0x40 != 0)
}

/// Licensing's end at its beginning: no licence is needed.
pub fn no_licence() -> Vec<u8> {
    send(&[0x80, 0, 0, 0, 0xff, 3, 16, 0, 7, 0, 0, 0, 2, 0, 0, 0, 4, 0, 0, 0])
}

const DEMAND_ACTIVE: u16 = 0x11;
const CONFIRM_ACTIVE: u16 = 0x13;
const DATA: u16 = 0x17;

/// A share control header and what it is the head of.
fn control(kind: u16, body: &[u8]) -> Vec<u8> {
    let mut m = (6 + body.len() as u16).to_le_bytes().to_vec();
    m.extend(kind.to_le_bytes());
    m.extend(SERVER.to_le_bytes());
    m.extend(body);
    send(&m)
}

/// What the server can do, and the size of its screen, which the client
/// takes.
pub fn demand_active(mode: Mode) -> Vec<u8> {
    let (w, h) = (mode.width as u16, mode.height as u16);
    let words = |w: &[u16]| w.iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<u8>>();
    // Fast-path output, long credentials, bitmaps with no header of their
    // own; the client may ask for a refresh or for silence.
    let general = [words(&[1, 3, 0x200, 0, 0, 0x0405, 0, 0, 0]), vec![1, 1]].concat();
    // 32 bits, resizing, compression, several rectangles an update;
    // pixels may come with no alpha.
    let bitmap = [words(&[32, 1, 1, 1, w, h, 0, 1, 1]), vec![0, 8], words(&[1, 0])].concat();
    // No drawing orders: only their general flags, which must be set.
    let mut order = vec![0; 84];
    order[20..32].copy_from_slice(&words(&[1, 20, 0, 1, 0, 0x2a]));
    let pointer = words(&[1, 25, 25]);
    // Scan codes, the fourth and fifth button, fast-path input (both
    // versions' flags), Unicode.
    let mut input = vec![0; 84];
    input[..2].copy_from_slice(&0x003du16.to_le_bytes());
    let share = words(&[SERVER, 0]);
    let channels = vec![0; 8];
    let fragments = 0x0001_0000u32.to_le_bytes().to_vec();
    let all: [(u16, Vec<u8>); 8] = [
        (9, share),
        (1, general),
        (0x14, channels),
        (2, bitmap),
        (3, order),
        (8, pointer),
        (0x0d, input),
        (0x1a, fragments),
    ];
    let mut sets = words(&[all.len() as u16, 0]);
    for (kind, body) in &all {
        sets.extend(kind.to_le_bytes());
        sets.extend((4 + body.len() as u16).to_le_bytes());
        sets.extend(body);
    }
    let mut m = SHARE.to_le_bytes().to_vec();
    m.extend(4u16.to_le_bytes());
    m.extend((sets.len() as u16).to_le_bytes());
    m.extend(b"RDP\0");
    m.extend(sets);
    m.extend([0; 4]); // the session
    control(DEMAND_ACTIVE, &m)
}

/// A share data message.
fn share(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut m = SHARE.to_le_bytes().to_vec();
    m.extend([0, 1]);
    m.extend((4 + 4 + body.len() as u16).to_le_bytes());
    m.extend([kind, 0, 0, 0]);
    m.extend(body);
    control(DATA, &m)
}

pub fn synchronize() -> Vec<u8> {
    share(31, &[&[1, 0][..], &USER.to_le_bytes()].concat())
}

pub fn cooperate() -> Vec<u8> {
    share(20, &[4, 0, 0, 0, 0, 0, 0, 0])
}

pub fn granted() -> Vec<u8> {
    let of = [&[2, 0][..], &USER.to_le_bytes(), &u32::from(SERVER).to_le_bytes()];
    share(20, &of.concat())
}

pub fn font_map() -> Vec<u8> {
    share(40, &[0, 0, 0, 0, 3, 0, 4, 0])
}

/// The client asks whether it may close: the session goes on without it,
/// which the client is told by a refusal and then simply leaves.
pub fn shutdown_denied() -> Vec<u8> {
    share(37, &[])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Input {
    Key {
        scan: u8,
        extended: bool,
        down: bool,
    },
    /// Pointer flags, and where.
    Mouse {
        flags: u16,
        x: u16,
        y: u16,
    },
    /// The client got the focus back: every key it does not say is held is
    /// not.
    Synchronize,
}

/// The client's messages on the global channel, once the capabilities are
/// out.
#[derive(Debug, PartialEq, Eq)]
pub enum Said {
    ConfirmActive,
    ControlRequested,
    /// The last of the client's start: it waits for the screen.
    FontList,
    Input(Vec<Input>),
    /// Show everything again.
    Refresh,
    /// Whether the client wants the screen's changes at all.
    Wanted(bool),
    Shutdown,
    /// Nothing for the server to do.
    Other,
}

pub fn said(m: &[u8]) -> Option<Said> {
    let mut r = Reader(m);
    let _len = r.u16()?;
    let kind = r.u16()? & 0x1f;
    r.u16()?;
    match kind {
        CONFIRM_ACTIVE => return Some(Said::ConfirmActive),
        DATA => {}
        _ => return Some(Said::Other),
    }
    r.take(4 + 1 + 1 + 2)?;
    let kind = r.u8()?;
    r.take(3)?;
    Some(match kind {
        20 if r.u16()? == 1 => Said::ControlRequested,
        28 => {
            let n = r.u16()?;
            r.u16()?;
            let mut events = Vec::new();
            for _ in 0..n {
                r.u32()?;
                let kind = r.u16()?;
                let (a, b, c) = (r.u16()?, r.u16()?, r.u16()?);
                match kind {
                    0 => events.push(Input::Synchronize),
                    // E1's prefix (Pause) is the PS/2 keyboard's to lack.
                    4 if a & 0x200 == 0 && b < 0x80 => events.push(Input::Key {
                        scan: b as u8,
                        extended: a & 0x100 != 0,
                        down: a & 0x8000 == 0,
                    }),
                    0x8001 => events.push(Input::Mouse { flags: a, x: b, y: c }),
                    _ => {}
                }
            }
            Said::Input(events)
        }
        33 => Said::Refresh,
        35 => Said::Wanted(r.u8()? != 0),
        36 => Said::Shutdown,
        39 => Said::FontList,
        _ => Said::Other,
    })
}

/// A fast-path input message.
pub fn fast_input(m: &[u8]) -> Option<Vec<Input>> {
    let mut r = Reader(m);
    let head = r.u8()?;
    // Encrypted with RDP's own encryption, which is off.
    if head & 0xc0 != 0 {
        return None;
    }
    r.per_length()?;
    let n = match head >> 2 & 15 {
        0 => r.u8()?,
        n => n,
    };
    let mut events = Vec::new();
    for _ in 0..n {
        let e = r.u8()?;
        let flags = e & 0x1f;
        match e >> 5 {
            0 => {
                let scan = r.u8()?;
                if flags & 4 == 0 && scan < 0x80 {
                    let (down, extended) = (flags & 1 == 0, flags & 2 != 0);
                    events.push(Input::Key { scan, extended, down });
                }
            }
            1 => events.push(Input::Mouse { flags: r.u16()?, x: r.u16()?, y: r.u16()? }),
            2 | 5 => drop(r.take(6)?), // more buttons; relative moves
            3 => events.push(Input::Synchronize),
            4 => drop(r.take(2)?), // Unicode: a PS/2 keyboard has none
            6 => drop(r.take(4)?), // a time stamp
            _ => return None,
        }
    }
    Some(events)
}

/// A fast-path update.
fn update(code: u8, body: &[u8]) -> Vec<u8> {
    let n = 3 + 3 + body.len();
    let mut m = vec![0];
    m.extend((n as u16 | 0x8000).to_be_bytes());
    m.push(code);
    m.extend((body.len() as u16).to_le_bytes());
    m.extend(body);
    m
}

/// The client draws no pointer of its own: the guest's is in the picture.
pub fn no_pointer() -> Vec<u8> {
    update(5, &[])
}

/// The side of a pointer every client takes.
const POINTER: u32 = 32;

/// The client's own pointer looks like `shape` from now on: 32 bits a
/// pixel with alpha, and the mask of what is not there; both bottom-up.
pub fn pointer(shape: &Shape) -> Vec<u8> {
    let pixels = shape.square(POINTER);
    let rows = || pixels.chunks(POINTER as usize).rev();
    let colours: Vec<u8> = rows().flatten().flat_map(|p| p.to_le_bytes()).collect();
    let gone = |bits: &[u32]| bits.iter().fold(0, |m, p| m << 1 | u8::from(p >> 24 == 0));
    let mask: Vec<u8> = rows().flat_map(|r| r.chunks(8).map(gone)).collect();
    let mut m = Vec::new();
    for v in [32, 0, shape.hot.0, shape.hot.1, POINTER, POINTER] {
        m.extend((v as u16).to_le_bytes());
    }
    m.extend((mask.len() as u16).to_le_bytes());
    m.extend((colours.len() as u16).to_le_bytes());
    m.extend(colours);
    m.extend(mask);
    m.push(0);
    update(0xb, &m)
}

/// One tile of the screen, compressed (`planar.rs`).
pub fn tile(x: u32, y: u32, width: u32, height: u32, coded: &[u8]) -> Vec<u8> {
    let mut m = vec![1, 0, 1, 0]; // a bitmap update of one rectangle
    let (right, bottom) = (x + width - 1, y + height - 1);
    for v in [x, y, right, bottom, width, height, 32, 0x0401, coded.len() as u32] {
        m.extend((v as u16).to_le_bytes());
    }
    m.extend(coded);
    update(1, &m)
}
