//! The pairing over the data channel (SECURITY "Remote sessions from a
//! browser"): who may use gala's desktop is decided by a code on gala's
//! screen and its owner's approval, never by the link alone.
//!
//! 1. gala sends [`HELLO`] (the computer's name, the attempts left) once
//!    the channel opens, and shows a fresh 6-digit pairing code.
//! 2. The remote user types the code; the page runs SPAKE2 (RustCrypto's
//!    `spake2`, Ed25519 group) as side A, gala as side B. The password is
//!    SHA-256 of a label, the link's secret and the code; the identities
//!    are the DTLS certificate fingerprints, the browser's (A) and gala's
//!    (B), as each side saw them in its handshake. A man in the middle of
//!    the DTLS connection would have different fingerprints on each leg
//!    and derives different keys; one online guess per exchange, nothing
//!    offline (SPAKE2's property).
//! 3. Key confirmation: the page sends [`CONFIRM_A`], HMAC-SHA256 under
//!    the shared key over both SPAKE2 messages; a wrong one is a wrong
//!    code ([`WRONG`] with the attempts left; none left ends the
//!    session); a right one is answered with [`CONFIRM_B`], gala's own
//!    confirmation, and gala asks its owner.
//! 4. [`APPROVED`] (the owner said yes): from then on every message on
//!    the channel is the RDP connection's bytes. [`DENIED`] ends it.

use alloc::vec::Vec;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use spake2::{Ed25519Group, Identity, Password, Spake2};

pub const HELLO: u8 = 1;
pub const PAKE_A: u8 = 2;
pub const PAKE_B: u8 = 3;
pub const CONFIRM_A: u8 = 4;
pub const WRONG: u8 = 5;
pub const CONFIRM_B: u8 = 6;
pub const APPROVED: u8 = 7;
pub const DENIED: u8 = 8;

/// The pairing protocol's version, in HELLO.
pub const VERSION: u8 = 1;
/// Wrong codes allowed before the session ends.
pub const ATTEMPTS: u8 = 3;
/// The pairing code's digits.
pub const DIGITS: usize = 6;

/// Why gala ended the pairing ([`DENIED`]'s byte).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denied {
    /// The owner said no.
    Owner = 1,
    /// Too many wrong codes.
    Attempts = 2,
    /// Nobody answered in time (the code, or the owner's approval).
    TimedOut = 3,
    /// The owner withdrew the offer.
    Withdrawn = 4,
}

impl Denied {
    pub fn from_byte(b: u8) -> Option<Denied> {
        Some(match b {
            1 => Denied::Owner,
            2 => Denied::Attempts,
            3 => Denied::TimedOut,
            4 => Denied::Withdrawn,
            _ => return None,
        })
    }

    pub fn describe(self) -> &'static str {
        match self {
            Denied::Owner => "the owner did not allow the session",
            Denied::Attempts => "too many wrong codes",
            Denied::TimedOut => "nobody answered in time",
            Denied::Withdrawn => "the owner withdrew the offer",
        }
    }
}

/// 64 bytes of the caller's randomness as the RNG SPAKE2 asks for (it
/// draws one scalar: 64 bytes); more is refused loudly rather than
/// repeated.
struct Given([u8; 64], usize);

impl rand_core::RngCore for Given {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        self.fill_bytes(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        self.fill_bytes(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        assert!(self.1 + dest.len() <= 64, "SPAKE2 drew more randomness than given");
        dest.copy_from_slice(&self.0[self.1..self.1 + dest.len()]);
        self.1 += dest.len();
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl rand_core::CryptoRng for Given {}

/// What both sides put into SPAKE2.
fn inputs(
    secret: &[u8; 16],
    code: &[u8],
    client_fp: &[u8; 32],
    server_fp: &[u8; 32],
) -> (Password, Identity, Identity) {
    let mut h = Sha256::new();
    h.update(b"gala remote pairing v1");
    h.update(secret);
    h.update(code);
    let password = Password::new(h.finalize());
    let mut a = Vec::with_capacity(52);
    a.extend_from_slice(b"gala remote client");
    a.extend_from_slice(client_fp);
    let mut b = Vec::with_capacity(52);
    b.extend_from_slice(b"gala remote server");
    b.extend_from_slice(server_fp);
    (password, Identity::new(&a), Identity::new(&b))
}

fn confirm(key: &[u8], label: &[u8], a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("any key");
    m.update(label);
    m.update(a);
    m.update(b);
    m.finalize().into_bytes().into()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

/// A code typed in: its digits, spaces and dashes dropped. None unless
/// six digits remain.
pub fn normalize_code(typed: &str) -> Option<[u8; DIGITS]> {
    let mut out = [0u8; DIGITS];
    let mut n = 0;
    for c in typed.chars() {
        if c.is_ascii_digit() {
            if n == DIGITS {
                return None;
            }
            out[n] = c as u8;
            n += 1;
        } else if !(c == ' ' || c == '-') {
            return None;
        }
    }
    (n == DIGITS).then_some(out)
}

/// A pairing code from 4 random bytes: 6 digits, uniform (values at or
/// above the largest multiple of a million are redrawn by the caller:
/// None).
pub fn code_from(random: [u8; 4]) -> Option<[u8; DIGITS]> {
    let v = u32::from_be_bytes(random);
    if v >= 4_294_000_000 {
        return None;
    }
    let mut n = v % 1_000_000;
    let mut out = [b'0'; DIGITS];
    for d in out.iter_mut().rev() {
        *d = b'0' + (n % 10) as u8;
        n /= 10;
    }
    Some(out)
}

/// What gala's side does next.
#[derive(Debug, PartialEq, Eq)]
pub enum ServerStep {
    /// Send this and wait.
    Send(Vec<u8>),
    /// A wrong code: send this ([`WRONG`]); `left` attempts remain (0:
    /// the session ends).
    Wrong { reply: Vec<u8>, left: u8 },
    /// The code was right: send this ([`CONFIRM_B`]) and ask the owner.
    Paired(Vec<u8>),
    /// A message that does not belong here.
    Refused(&'static str),
}

/// gala's side of the pairing.
pub struct Server {
    code: [u8; DIGITS],
    secret: [u8; 16],
    client_fp: [u8; 32],
    server_fp: [u8; 32],
    left: u8,
    /// The exchange in progress: the shared key and both messages.
    exchange: Option<([u8; 32], Vec<u8>, Vec<u8>)>,
    paired: bool,
}

impl Server {
    pub fn new(
        code: [u8; DIGITS],
        secret: [u8; 16],
        client_fp: [u8; 32],
        server_fp: [u8; 32],
    ) -> Server {
        Server::with_attempts(code, secret, client_fp, server_fp, ATTEMPTS)
    }

    /// A pairing with `left` attempts: what an offer has left after the
    /// wrong codes of earlier browsers (the attempts are the offer's, so
    /// reconnecting buys no new ones).
    pub fn with_attempts(
        code: [u8; DIGITS],
        secret: [u8; 16],
        client_fp: [u8; 32],
        server_fp: [u8; 32],
        left: u8,
    ) -> Server {
        Server { code, secret, client_fp, server_fp, left, exchange: None, paired: false }
    }

    pub fn attempts_left(&self) -> u8 {
        self.left
    }

    /// HELLO: the version, the attempts left and the computer's name.
    pub fn hello(&self, name: &str) -> Vec<u8> {
        let name = &name.as_bytes()[..name.len().min(64)];
        let mut m = alloc::vec![HELLO, VERSION, self.left, name.len() as u8];
        m.extend_from_slice(name);
        m
    }

    /// Takes a message from the page; `random` is fresh randomness for
    /// SPAKE2's scalar.
    pub fn handle(&mut self, msg: &[u8], random: [u8; 64]) -> ServerStep {
        if self.paired || self.left == 0 {
            return ServerStep::Refused("the pairing is over");
        }
        match msg.split_first() {
            Some((&PAKE_A, a)) => {
                let (pw, ida, idb) =
                    inputs(&self.secret, &self.code, &self.client_fp, &self.server_fp);
                let (s, b) =
                    Spake2::<Ed25519Group>::start_b_with_rng(&pw, &ida, &idb, Given(random, 0));
                let Ok(key) = s.finish(a) else {
                    return ServerStep::Refused("not a SPAKE2 message");
                };
                let Ok(key) = <[u8; 32]>::try_from(&key[..]) else {
                    return ServerStep::Refused("SPAKE2 gave another key length");
                };
                self.exchange = Some((key, a.to_vec(), b.clone()));
                let mut reply = alloc::vec![PAKE_B];
                reply.extend_from_slice(&b);
                ServerStep::Send(reply)
            }
            Some((&CONFIRM_A, mac)) => {
                let Some((key, a, b)) = self.exchange.take() else {
                    return ServerStep::Refused("a confirmation before an exchange");
                };
                if ct_eq(mac, &confirm(&key, b"client confirm", &a, &b)) {
                    self.paired = true;
                    let mut reply = alloc::vec![CONFIRM_B];
                    reply.extend_from_slice(&confirm(&key, b"server confirm", &a, &b));
                    ServerStep::Paired(reply)
                } else {
                    self.left -= 1;
                    ServerStep::Wrong { reply: alloc::vec![WRONG, self.left], left: self.left }
                }
            }
            _ => ServerStep::Refused("an unexpected message"),
        }
    }
}

/// What the page's side does next.
#[derive(Debug, PartialEq, Eq)]
pub enum ClientStep {
    Send(Vec<u8>),
    /// gala confirmed: the code was right; wait for the owner.
    Paired,
    /// The code was wrong; `left` attempts remain.
    Wrong(u8),
    /// The owner allowed it: the channel is RDP's from here.
    Approved,
    Denied(Option<Denied>),
    /// gala's HELLO: its pairing version, the attempts left, its name.
    Hello {
        version: u8,
        left: u8,
        name: alloc::string::String,
    },
    Refused(&'static str),
}

/// The page's side of the pairing.
pub struct Client {
    secret: [u8; 16],
    client_fp: [u8; 32],
    server_fp: [u8; 32],
    pending: Option<(Spake2<Ed25519Group>, Vec<u8>)>,
    key: Option<([u8; 32], Vec<u8>, Vec<u8>)>,
}

impl Client {
    pub fn new(secret: [u8; 16], client_fp: [u8; 32], server_fp: [u8; 32]) -> Client {
        Client { secret, client_fp, server_fp, pending: None, key: None }
    }

    /// Starts an exchange with the code typed: the PAKE_A message.
    pub fn start(&mut self, code: [u8; DIGITS], random: [u8; 64]) -> Vec<u8> {
        let (pw, ida, idb) = inputs(&self.secret, &code, &self.client_fp, &self.server_fp);
        let (s, a) = Spake2::<Ed25519Group>::start_a_with_rng(&pw, &ida, &idb, Given(random, 0));
        let mut m = alloc::vec![PAKE_A];
        m.extend_from_slice(&a);
        self.pending = Some((s, a));
        self.key = None;
        m
    }

    pub fn handle(&mut self, msg: &[u8]) -> ClientStep {
        match msg.split_first() {
            Some((&HELLO, rest)) if rest.len() >= 3 => {
                let n = usize::from(rest[2]).min(rest.len() - 3);
                ClientStep::Hello {
                    version: rest[0],
                    left: rest[1],
                    name: alloc::string::String::from_utf8_lossy(&rest[3..3 + n]).into_owned(),
                }
            }
            Some((&PAKE_B, b)) => {
                let Some((s, a)) = self.pending.take() else {
                    return ClientStep::Refused("gala answered an exchange not started");
                };
                let Ok(key) = s.finish(b) else {
                    return ClientStep::Refused("not a SPAKE2 message");
                };
                let Ok(key) = <[u8; 32]>::try_from(&key[..]) else {
                    return ClientStep::Refused("SPAKE2 gave another key length");
                };
                let mac = confirm(&key, b"client confirm", &a, b);
                self.key = Some((key, a, b.to_vec()));
                let mut m = alloc::vec![CONFIRM_A];
                m.extend_from_slice(&mac);
                ClientStep::Send(m)
            }
            Some((&WRONG, rest)) => ClientStep::Wrong(rest.first().copied().unwrap_or(0)),
            Some((&CONFIRM_B, mac)) => {
                let Some((key, a, b)) = &self.key else {
                    return ClientStep::Refused("a confirmation before an exchange");
                };
                if ct_eq(mac, &confirm(key, b"server confirm", a, b)) {
                    ClientStep::Paired
                } else {
                    ClientStep::Refused("gala's confirmation does not match")
                }
            }
            Some((&APPROVED, _)) => ClientStep::Approved,
            Some((&DENIED, rest)) => {
                ClientStep::Denied(rest.first().and_then(|&b| Denied::from_byte(b)))
            }
            _ => ClientStep::Refused("an unexpected message"),
        }
    }
}
