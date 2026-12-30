//! Network level authentication's server side, from [MS-CSSP] (Credential
//! Security Support Provider Protocol): inside TLS and before anything
//! else, the client proves the password with NTLM (`ntlm.rs`), and both
//! prove they see the same TLS key, so nobody sits between them. Then the
//! client hands over the credentials themselves, which galavm has no use
//! for and drops.
//!
//! Versions below 5 are refused: their proof of the key can be relayed
//! (CVE-2018-0886), and every client since 2018 has 5 or 6.

use std::io::{self, Read, Write};

use ring::digest::{SHA256, digest};

use super::der::{self, OCTETS, SEQUENCE, context, element, integer};
use super::ntlm::{Challenge, Refused};

const VERSION: u32 = 6;
/// Longer than any message of an honest client.
const LONGEST: usize = 64 << 10;
const STATUS_LOGON_FAILURE: u32 = 0xc000_006d;

const TO_SERVER: &[u8] = b"CredSSP Client-To-Server Binding Hash\0";
const TO_CLIENT: &[u8] = b"CredSSP Server-To-Client Binding Hash\0";

/// A TSRequest.
#[derive(Default, Debug, PartialEq, Eq)]
pub struct Request {
    pub version: u32,
    pub token: Option<Vec<u8>>,
    pub credentials: Option<Vec<u8>>,
    pub key_proof: Option<Vec<u8>>,
    pub error: Option<u32>,
    pub nonce: Option<Vec<u8>>,
}

impl Request {
    pub fn write(&self) -> Vec<u8> {
        let octets = |n, v: &Option<Vec<u8>>| {
            v.as_ref().map_or(vec![], |v| element(context(n), &[&element(OCTETS, &[v])]))
        };
        let token = self.token.as_ref().map_or(vec![], |t| {
            let one = element(SEQUENCE, &[&element(context(0), &[&element(OCTETS, &[t])])]);
            element(context(1), &[&element(SEQUENCE, &[&one])])
        });
        element(
            SEQUENCE,
            &[
                &element(context(0), &[&integer(self.version)]),
                &token,
                &octets(2, &self.credentials),
                &octets(3, &self.key_proof),
                // An NTSTATUS, signed: Windows takes four bytes, and calls
                // the five an unsigned one needs a bad message.
                &self.error.map_or(vec![], |e| {
                    let e = element(der::INTEGER, &[&e.to_be_bytes()]);
                    element(context(4), &[&e])
                }),
                &octets(5, &self.nonce),
            ],
        )
    }

    pub fn read(mut m: &[u8]) -> Option<Request> {
        let mut m = der::take(&mut m, SEQUENCE)?;
        let version = der::take_integer(&mut der::take(&mut m, context(0))?)?;
        let mut r = Request { version, ..Request::default() };
        if let Some(mut tokens) = der::take(&mut m, context(1)) {
            let mut one = der::take(&mut der::take(&mut tokens, SEQUENCE)?, SEQUENCE)?;
            r.token = Some(der::take(&mut der::take(&mut one, context(0))?, OCTETS)?.to_vec());
        }
        let mut octets = |n| {
            der::take(&mut m, context(n))
                .and_then(|mut v| der::take(&mut v, OCTETS))
                .map(<[u8]>::to_vec)
        };
        (r.credentials, r.key_proof) = (octets(2), octets(3));
        if let Some(mut e) = der::take(&mut m, context(4)) {
            r.error = der::take_integer(&mut e);
        }
        r.nonce = der::take(&mut m, context(5))
            .and_then(|mut v| der::take(&mut v, OCTETS))
            .map(<[u8]>::to_vec);
        Some(r)
    }

    /// The next one of `from`.
    pub fn receive(from: &mut impl Read) -> io::Result<Request> {
        let bad = |what| io::Error::new(io::ErrorKind::InvalidData, what);
        let mut m = Vec::new();
        let len = loop {
            let mut b = [0];
            from.read_exact(&mut b)?;
            m.push(b[0]);
            if m[0] != SEQUENCE || m.len() > 6 {
                return Err(bad("not a CredSSP message"));
            }
            if let Some(len) = der::whole(&m) {
                break len;
            }
        };
        if len > LONGEST {
            return Err(bad("a CredSSP message too long"));
        }
        let start = m.len();
        m.resize(len.max(start), 0);
        from.read_exact(&mut m[start..])?;
        Request::read(&m).ok_or_else(|| bad("a CredSSP message that cannot be read"))
    }
}

/// The proof that one side sees the TLS key `public`.
pub fn proof(to_client: bool, nonce: &[u8], public: &[u8]) -> Vec<u8> {
    let magic = if to_client { TO_CLIENT } else { TO_SERVER };
    digest(&SHA256, &[magic, nonce, public].concat()).as_ref().to_vec()
}

#[derive(Debug)]
pub enum Failure {
    Io(io::Error),
    Refused(Refused),
}

impl From<io::Error> for Failure {
    fn from(e: io::Error) -> Failure {
        Failure::Io(e)
    }
}

impl From<Refused> for Failure {
    fn from(r: Refused) -> Failure {
        Failure::Refused(r)
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Failure::Io(e) => write!(f, "{e}"),
            Failure::Refused(Refused::Logon(user)) => {
                write!(f, "wrong user name or password (user {user:?})")
            }
            Failure::Refused(Refused::Malformed(what)) => write!(f, "{what}"),
        }
    }
}

/// Lets in whoever has the password; `public` is the TLS certificate's
/// key, `nonce` and `time` are NTLM's.
pub fn accept(
    tls: &mut (impl Read + Write),
    public: &[u8],
    (user, password): (&str, &str),
    nonce: [u8; 8],
    time: u64,
) -> Result<(), Failure> {
    let malformed = |what| Failure::Refused(Refused::Malformed(what));
    let hello = Request::receive(tls)?;
    if hello.version < 5 {
        return Err(malformed("the client's CredSSP is older than version 5"));
    }
    let version = hello.version.min(VERSION);
    let token = hello.token.ok_or(malformed("CredSSP begins with no NTLM message"))?;
    let challenge = Challenge::new(&token, nonce, time)?;
    let reply = Request { version, token: Some(challenge.message.clone()), ..Request::default() };
    tls.write_all(&reply.write())?;
    tls.flush()?;

    let answer = Request::receive(tls)?;
    let token = answer.token.ok_or(malformed("CredSSP goes on with no NTLM message"))?;
    let mut keys = match challenge.accept(&token, user, password) {
        Ok(keys) => keys,
        Err(refused) => {
            // Said to the client, which then asks for the password again.
            let error = Some(STATUS_LOGON_FAILURE);
            let _ = tls.write_all(&Request { version, error, ..Request::default() }.write());
            let _ = tls.flush();
            return Err(refused.into());
        }
    };
    // The client's proof may come with the message that logs it on, or
    // (not seen from any) after it.
    let answer = if answer.key_proof.is_some() {
        (answer.key_proof, answer.nonce)
    } else {
        let next = Request::receive(tls)?;
        (next.key_proof, next.nonce.or(answer.nonce))
    };
    let (Some(given), Some(nonce)) = answer else {
        return Err(malformed("CredSSP without a proof of the TLS key"));
    };
    if keys.receive.unseal(&given) != Some(proof(false, &nonce, public)) {
        return Err(malformed("the client sees another TLS key: something is between us"));
    }
    let ours = keys.send.seal(&proof(true, &nonce, public));
    tls.write_all(&Request { version, key_proof: Some(ours), ..Request::default() }.write())?;
    tls.flush()?;
    let last = Request::receive(tls)?;
    last.credentials
        .and_then(|c| keys.receive.unseal(&c))
        .map(drop)
        .ok_or(malformed("CredSSP ends with no credentials"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_come_back() {
        let r = Request {
            version: 6,
            token: Some(vec![1; 300]),
            credentials: Some(vec![2]),
            key_proof: Some(vec![3; 48]),
            error: Some(STATUS_LOGON_FAILURE),
            nonce: Some(vec![4; 32]),
        };
        let m = r.write();
        assert_eq!(Request::read(&m).as_ref(), Some(&r));
        assert_eq!(Request::receive(&mut &m[..]).unwrap(), r);
        for n in 0..m.len() {
            assert!(Request::receive(&mut &m[..n]).is_err());
        }
        // The answer to a wrong password, as Windows reads it.
        let refusal = Request { version: 6, error: r.error, ..Request::default() }.write();
        let want = [0x30, 13, 0xa0, 3, 2, 1, 6, 0xa4, 6, 2, 4, 0xc0, 0, 0, 0x6d];
        assert_eq!(refusal, want);
        assert!(Request::receive(&mut &[0x30, 0x84, 0x7f, 0, 0, 0][..]).is_err());
    }
}
