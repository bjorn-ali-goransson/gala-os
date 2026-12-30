//! The server's side of NTLMv2, from [MS-NLMP] (NT LAN Manager
//! Authentication Protocol): what CredSSP (`credssp.rs`) proves the
//! password with. One account, the one `--rdp-user` names. Only the
//! strong form is taken: extended session security, 128-bit keys, signing
//! and sealing; there is no NTLMv1 and no LM.

use hmac::{Hmac, Mac};
use md4::{Digest, Md4};
use md5::Md5;

const UNICODE: u32 = 1;
const REQUEST_TARGET: u32 = 4;
const SIGN: u32 = 0x10;
const SEAL: u32 = 0x20;
const NTLM: u32 = 0x200;
const ALWAYS_SIGN: u32 = 0x8000;
const TARGET_TYPE_SERVER: u32 = 0x2_0000;
const EXTENDED_SECURITY: u32 = 0x8_0000;
const TARGET_INFO: u32 = 0x80_0000;
const VERSION: u32 = 0x200_0000;
const KEY_128: u32 = 0x2000_0000;
const KEY_EXCHANGE: u32 = 0x4000_0000;
const KEY_56: u32 = 0x8000_0000;
/// What both sides must have, or the exchange ends.
const NEEDED: u32 = UNICODE | SIGN | SEAL | EXTENDED_SECURITY | KEY_128;
const SUPPORTED: u32 =
    NEEDED | REQUEST_TARGET | NTLM | ALWAYS_SIGN | VERSION | KEY_EXCHANGE | KEY_56;
const SIGNATURE: &[u8; 8] = b"NTLMSSP\0";
/// Windows 10, NTLM revision 15.
const OS_VERSION: [u8; 8] = [10, 0, 0, 0, 0, 0, 0, 15];
/// The server's name, as every name of the challenge.
const NAME: &str = "GALA";

pub fn hmac_md5(key: &[u8], parts: &[&[u8]]) -> [u8; 16] {
    let mut m = Hmac::<Md5>::new_from_slice(key).expect("HMAC takes a key of any length");
    parts.iter().for_each(|p| m.update(p));
    m.finalize().into_bytes().into()
}

fn md5(parts: &[&[u8]]) -> [u8; 16] {
    let mut m = Md5::new();
    parts.iter().for_each(|p| m.update(p));
    m.finalize().into()
}

pub fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn text(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16_lossy(&units)
}

/// Equal, in a time that does not say where they differ.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0, |d, (x, y)| d | (x ^ y)) == 0
}

/// NTOWFv2: the key the password gives this user of this domain.
pub fn ntowf_v2(password: &str, user: &str, domain: &str) -> [u8; 16] {
    let hash = Md4::digest(utf16(password));
    hmac_md5(&hash, &[&utf16(&user.to_uppercase()), &utf16(domain)])
}

pub struct Rc4 {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    pub fn new(key: &[u8]) -> Rc4 {
        let mut s: [u8; 256] = std::array::from_fn(|i| i as u8);
        let mut j = 0u8;
        for i in 0..256 {
            j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
            s.swap(i, usize::from(j));
        }
        Rc4 { s, i: 0, j: 0 }
    }

    pub fn apply(&mut self, data: &mut [u8]) {
        for b in data {
            self.i = self.i.wrapping_add(1);
            let x = self.s[usize::from(self.i)];
            self.j = self.j.wrapping_add(x);
            self.s.swap(usize::from(self.i), usize::from(self.j));
            let y = self.s[usize::from(self.i)];
            *b ^= self.s[usize::from(x.wrapping_add(y))];
        }
    }
}

/// One direction's signing key, sealing stream and sequence number.
pub struct Direction {
    sign: [u8; 16],
    stream: Rc4,
    sequence: u32,
    exchanged: bool,
}

impl Direction {
    pub fn new(session: &[u8; 16], from_client: bool, exchanged: bool) -> Direction {
        let way = if from_client { "client-to-server" } else { "server-to-client" };
        let key = |what: &str| {
            let magic = format!("session key to {way} {what} key magic constant\0");
            md5(&[session, magic.as_bytes()])
        };
        Direction {
            sign: key("signing"),
            stream: Rc4::new(&key("sealing")),
            sequence: 0,
            exchanged,
        }
    }

    fn signature(&mut self, plain: &[u8]) -> [u8; 16] {
        let n = self.sequence.to_le_bytes();
        self.sequence += 1;
        let mut sum = [0; 8];
        sum.copy_from_slice(&hmac_md5(&self.sign, &[&n, plain])[..8]);
        if self.exchanged {
            self.stream.apply(&mut sum);
        }
        let mut out = [0; 16];
        out[0] = 1;
        out[4..12].copy_from_slice(&sum);
        out[12..].copy_from_slice(&n);
        out
    }

    /// The signature, then the sealed message.
    pub fn seal(&mut self, plain: &[u8]) -> Vec<u8> {
        let mut data = plain.to_vec();
        self.stream.apply(&mut data);
        [&self.signature(plain)[..], &data].concat()
    }

    pub fn unseal(&mut self, sealed: &[u8]) -> Option<Vec<u8>> {
        let (signature, data) = sealed.split_at_checked(16)?;
        let mut data = data.to_vec();
        self.stream.apply(&mut data);
        same(&self.signature(&data), signature).then_some(data)
    }
}

fn u32_at(m: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(m.get(at..at + 4)?.try_into().ok()?))
}

/// The field whose length and offset are at `at`.
fn field(m: &[u8], at: usize) -> Option<&[u8]> {
    let len = usize::from(u16::from_le_bytes(m.get(at..at + 2)?.try_into().ok()?));
    let start = u32_at(m, at + 4)? as usize;
    m.get(start..start.checked_add(len)?)
}

fn kind(m: &[u8]) -> Option<u32> {
    if !m.starts_with(SIGNATURE) {
        return None;
    }
    u32_at(m, 8)
}

/// The attribute `id` of a list of AV pairs.
fn attribute(pairs: &[u8], id: u16) -> Option<&[u8]> {
    let mut at = 0;
    loop {
        let head = pairs.get(at..at + 4)?;
        let (this, len) = (u16::from_le_bytes([head[0], head[1]]), [head[2], head[3]]);
        let value = pairs.get(at + 4..at + 4 + usize::from(u16::from_le_bytes(len)))?;
        match this {
            0 => return None,
            _ if this == id => return Some(value),
            _ => at += 4 + value.len(),
        }
    }
}

/// Both directions of an exchange that succeeded.
pub struct Keys {
    pub receive: Direction,
    pub send: Direction,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// The wrong name or password: the name given.
    Logon(String),
    Malformed(&'static str),
}

/// An exchange begun: the client's NEGOTIATE answered with a CHALLENGE.
pub struct Challenge {
    negotiate: Vec<u8>,
    pub message: Vec<u8>,
    nonce: [u8; 8],
}

impl Challenge {
    /// `time`: now, as a FILETIME.
    pub fn new(negotiate: &[u8], nonce: [u8; 8], time: u64) -> Result<Challenge, Refused> {
        let asked = u32_at(negotiate, 12).filter(|_| kind(negotiate) == Some(1));
        let asked = asked.ok_or(Refused::Malformed("no NTLM NEGOTIATE message"))?;
        if asked & NEEDED != NEEDED {
            return Err(Refused::Malformed("the client's NTLM is too weak (not 128-bit NTLMv2)"));
        }
        let flags = asked & SUPPORTED | REQUEST_TARGET | TARGET_TYPE_SERVER | TARGET_INFO | VERSION;
        let name = utf16(NAME);
        let mut pairs = Vec::new();
        let mut pair = |id: u16, value: &[u8]| {
            pairs.extend(id.to_le_bytes());
            pairs.extend((value.len() as u16).to_le_bytes());
            pairs.extend(value);
        };
        // The NetBIOS and DNS names of the domain and the computer, the
        // time (with it the client signs the whole exchange), the end.
        for id in [2, 1, 4, 3] {
            pair(id, &name);
        }
        pair(7, &time.to_le_bytes());
        pair(0, &[]);
        let place = |m: &mut Vec<u8>, len: usize, at: usize| {
            m.extend((len as u16).to_le_bytes());
            m.extend((len as u16).to_le_bytes());
            m.extend((at as u32).to_le_bytes());
        };
        let mut m = SIGNATURE.to_vec();
        m.extend(2u32.to_le_bytes());
        place(&mut m, name.len(), 56);
        m.extend(flags.to_le_bytes());
        m.extend(nonce);
        m.extend([0; 8]);
        place(&mut m, pairs.len(), 56 + name.len());
        m.extend(OS_VERSION);
        m.extend(&name);
        m.extend(&pairs);
        Ok(Challenge { negotiate: negotiate.to_vec(), message: m, nonce })
    }

    /// Checks the client's AUTHENTICATE message against the account.
    pub fn accept(self, m: &[u8], user: &str, password: &str) -> Result<Keys, Refused> {
        let bad = |what| move || Refused::Malformed(what);
        if kind(m) != Some(3) {
            return Err(Refused::Malformed("no NTLM AUTHENTICATE message"));
        }
        let flags = u32_at(m, 60).ok_or_else(bad("AUTHENTICATE: no flags"))?;
        if flags & NEEDED != NEEDED {
            return Err(Refused::Malformed("the client's NTLM is too weak (not 128-bit NTLMv2)"));
        }
        let response = field(m, 20).ok_or_else(bad("AUTHENTICATE: no response"))?;
        let domain = text(field(m, 28).ok_or_else(bad("AUTHENTICATE: no domain"))?);
        let name = text(field(m, 36).ok_or_else(bad("AUTHENTICATE: no user"))?);
        // An NTLMv1 response is 24 bytes; NTLMv2's is the proof and at
        // least the 28 fixed bytes of what it proves.
        if response.len() < 16 + 28 {
            return Err(Refused::Logon(name));
        }
        let (proof, proved) = response.split_at(16);
        let key = ntowf_v2(password, &name, &domain);
        let expected = hmac_md5(&key, &[&self.nonce, proved]);
        if !same(&expected, proof) | (name.to_uppercase() != user.to_uppercase()) {
            return Err(Refused::Logon(name));
        }
        let mut session = hmac_md5(&key, &[proof]);
        let exchanged = flags & KEY_EXCHANGE != 0;
        if exchanged {
            let mut sent: [u8; 16] = field(m, 52)
                .and_then(|k| k.try_into().ok())
                .ok_or_else(bad("AUTHENTICATE: no session key"))?;
            Rc4::new(&session).apply(&mut sent);
            session = sent;
        }
        // MsvAvFlags' bit 1: the message carries a signature of all three.
        if attribute(&proved[28..], 6).is_some_and(|f| f.first().is_some_and(|f| f & 2 != 0)) {
            let given = m.get(72..88).ok_or_else(bad("AUTHENTICATE: no signature"))?;
            let zeroed = [&m[..72], &[0; 16], &m[88..]].concat();
            let mic = hmac_md5(&session, &[&self.negotiate, &self.message, &zeroed]);
            if !same(&mic, given) {
                return Err(Refused::Malformed("the NTLM exchange was changed on its way"));
            }
        }
        Ok(Keys {
            receive: Direction::new(&session, true, exchanged),
            send: Direction::new(&session, false, exchanged),
        })
    }
}

/// The client's side, for the tests' client.
#[cfg(test)]
pub mod client {
    use super::*;

    pub fn negotiate() -> Vec<u8> {
        let mut m = SIGNATURE.to_vec();
        m.extend(1u32.to_le_bytes());
        m.extend(SUPPORTED.to_le_bytes());
        m.extend([0; 16]);
        m.extend(OS_VERSION);
        m
    }

    /// The AUTHENTICATE message, and the keys (`receive` is the server's
    /// direction).
    pub fn authenticate(challenge: &[u8], user: &str, password: &str) -> (Vec<u8>, Keys) {
        let nonce = &challenge[24..32];
        let given = field(challenge, 40).unwrap();
        let key = ntowf_v2(password, user, "");
        let mut proved = vec![1, 1, 0, 0, 0, 0, 0, 0];
        proved.extend(attribute(given, 7).unwrap());
        proved.extend([0xaa; 8]);
        proved.extend([0; 4]);
        proved.extend(&given[..given.len() - 4]);
        proved.extend([6, 0, 4, 0, 2, 0, 0, 0]);
        proved.extend([0; 8]);
        let proof = hmac_md5(&key, &[nonce, &proved]);
        let base = hmac_md5(&key, &[&proof]);
        let session = [0x55; 16];
        let mut sent = session;
        Rc4::new(&base).apply(&mut sent);
        let response = [&proof[..], &proved].concat();
        let (name, mut m, mut payload) = (utf16(user), SIGNATURE.to_vec(), Vec::<u8>::new());
        m.extend(3u32.to_le_bytes());
        for f in [&[0; 24][..], &response, &[], &name, &[], &sent] {
            m.extend((f.len() as u16).to_le_bytes());
            m.extend((f.len() as u16).to_le_bytes());
            m.extend((88 + payload.len() as u32).to_le_bytes());
            payload.extend(f);
        }
        m.extend(SUPPORTED.to_le_bytes());
        m.extend(OS_VERSION);
        m.extend([0; 16]);
        m.extend(payload);
        let mic = hmac_md5(&session, &[&negotiate(), challenge, &m]);
        m[72..88].copy_from_slice(&mic);
        let keys = Keys {
            receive: Direction::new(&session, false, true),
            send: Direction::new(&session, true, true),
        };
        (m, keys)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// [MS-NLMP] 4.2.4's values: user "User", domain "Domain", password
    /// "Password", the session key 0x55 sixteen times.
    #[test]
    fn the_specifications_values() {
        let key = ntowf_v2("Password", "User", "Domain");
        assert_eq!(hex(&key), "0c868a403bfd7a93a3001ef22ef02e3f");
        let mut d = Direction::new(&[0x55; 16], true, true);
        assert_eq!(
            hex(&d.seal(&utf16("Plaintext"))),
            "010000007fb38ec5c55d49760000000054e50165bf1936dc996020c1811b0f06fb5f"
        );
    }

    fn exchange(user: &str, password: &str) -> Result<(Keys, Keys), Refused> {
        let c = Challenge::new(&client::negotiate(), [7; 8], 0x1dc_0000_0000_0000)?;
        let (m, theirs) = client::authenticate(&c.message, user, password);
        Ok((c.accept(&m, "gala", "a password")?, theirs))
    }

    #[test]
    fn the_password_decides() {
        let (mut ours, mut theirs) = exchange("Gala", "a password").ok().unwrap();
        for text in [&b"one"[..], b"and two"] {
            assert_eq!(ours.receive.unseal(&theirs.send.seal(text)).as_deref(), Some(text));
            assert_eq!(theirs.receive.unseal(&ours.send.seal(text)).as_deref(), Some(text));
        }
        let mut sealed = theirs.send.seal(b"three");
        sealed[17] ^= 1;
        assert!(ours.receive.unseal(&sealed).is_none());
        for (user, password) in [("gala", "A password"), ("gala", ""), ("root", "a password")] {
            let refused = exchange(user, password).err();
            assert_eq!(refused, Some(Refused::Logon(user.into())));
        }
    }

    #[test]
    fn what_was_changed_or_weakened_is_refused() {
        let start = || Challenge::new(&client::negotiate(), [7; 8], 1).ok().unwrap();
        let c = start();
        let (mut m, _) = client::authenticate(&c.message, "gala", "a password");
        m[66] ^= 1; // the version: only the signature covers it
        assert!(matches!(c.accept(&m, "gala", "a password"), Err(Refused::Malformed(_))));
        let mut weak = client::negotiate();
        weak[15] &= !0x20; // 128-bit keys
        assert!(Challenge::new(&weak, [7; 8], 1).is_err());
        for n in 0..m.len() {
            assert!(start().accept(&m[..n], "gala", "a password").is_err(), "{n}");
        }
    }
}
