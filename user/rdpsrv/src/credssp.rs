//! CredSSP's messages ([MS-CSSP] 2.2.1, 3.1.5): the TSRequest the two
//! sides exchange (DER), the client's TSCredentials, and the public key
//! proofs that bind the authentication to the TLS connection: from
//! version 5 on, SHA-256 over a magic string, the client's nonce and the
//! server's SubjectPublicKey; before it, the key itself (the server
//! answering with its first byte plus one). The SPNEGO / NTLM tokens
//! inside are the security package's (secur32) business.

use alloc::vec::Vec;

use crate::wire::{self, Error, Reader, Result};

/// The version this server speaks (the highest [MS-CSSP] defines).
pub const VERSION: u32 = 6;

/// A TSRequest; absent fields are None.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TsRequest {
    pub version: u32,
    pub nego_token: Option<Vec<u8>>,
    pub auth_info: Option<Vec<u8>>,
    pub pub_key_auth: Option<Vec<u8>>,
    pub error_code: Option<u32>,
    pub client_nonce: Option<[u8; 32]>,
}

/// The length of the DER TSRequest at the start of `buf`, once its header
/// is there (None: more is needed).
pub fn request_length(buf: &[u8]) -> Result<Option<usize>> {
    if buf.len() < 2 {
        return Ok(None);
    }
    if buf[0] != 0x30 {
        return Err(Error("not a TSRequest"));
    }
    let (n, head) = match buf[1] {
        n @ 0..=0x7f => (usize::from(n), 2),
        0x81 if buf.len() >= 3 => (usize::from(buf[2]), 3),
        0x82 if buf.len() >= 4 => (usize::from(u16::from_be_bytes([buf[2], buf[3]])), 4),
        0x81 | 0x82 => return Ok(None),
        _ => return Err(Error("TSRequest too long")),
    };
    Ok(Some(head + n))
}

pub fn parse_request(der: &[u8]) -> Result<TsRequest> {
    let mut outer = Reader::new(der);
    let mut r = Reader::new(outer.ber_tlv(0x30)?);
    let mut req = TsRequest::default();
    while r.remaining() > 0 {
        let (tag, body) = r.ber_any()?;
        let mut b = Reader::new(body);
        match tag {
            0xa0 => req.version = wire::ber_uint(b.ber_tlv(0x02)?)? as u32,
            0xa1 => {
                // NegoData: SEQUENCE OF SEQUENCE { negoToken [0] OCTET STRING };
                // the first one is used (only one is ever sent).
                let mut items = Reader::new(b.ber_tlv(0x30)?);
                let mut item = Reader::new(items.ber_tlv(0x30)?);
                let mut field = Reader::new(item.ber_tlv(0xa0)?);
                req.nego_token = Some(field.ber_tlv(0x04)?.to_vec());
            }
            0xa2 => req.auth_info = Some(b.ber_tlv(0x04)?.to_vec()),
            0xa3 => req.pub_key_auth = Some(b.ber_tlv(0x04)?.to_vec()),
            0xa4 => req.error_code = Some(wire::ber_uint(b.ber_tlv(0x02)?)? as u32),
            0xa5 => {
                let n = b.ber_tlv(0x04)?;
                req.client_nonce = Some(n.try_into().map_err(|_| Error("nonce is not 32 bytes"))?);
            }
            _ => {}
        }
    }
    Ok(req)
}

fn explicit(out: &mut Vec<u8>, n: u8, inner_tag: u8, value: &[u8]) {
    let mut inner = Vec::new();
    wire::put_ber(&mut inner, inner_tag, value);
    wire::put_ber(out, 0xa0 | n, &inner);
}

pub fn encode_request(req: &TsRequest) -> Vec<u8> {
    let mut body = Vec::new();
    explicit(&mut body, 0, 0x02, &wire::ber_int_contents(i64::from(req.version)));
    if let Some(token) = &req.nego_token {
        let mut field = Vec::new();
        explicit(&mut field, 0, 0x04, token);
        let mut item = Vec::new();
        wire::put_ber(&mut item, 0x30, &field);
        let mut items = Vec::new();
        wire::put_ber(&mut items, 0x30, &item);
        wire::put_ber(&mut body, 0xa1, &items);
    }
    if let Some(a) = &req.auth_info {
        explicit(&mut body, 2, 0x04, a);
    }
    if let Some(p) = &req.pub_key_auth {
        explicit(&mut body, 3, 0x04, p);
    }
    if let Some(e) = req.error_code {
        // An NTSTATUS, as a 32-bit signed INTEGER.
        explicit(&mut body, 4, 0x02, &wire::ber_int_contents(i64::from(e as i32)));
    }
    if let Some(n) = &req.client_nonce {
        explicit(&mut body, 5, 0x04, n);
    }
    let mut out = Vec::new();
    wire::put_ber(&mut out, 0x30, &body);
    out
}

/// The client's delegated credentials.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasswordCreds {
    pub domain: Vec<u16>,
    pub user: Vec<u16>,
    pub password: Vec<u16>,
}

impl Drop for PasswordCreds {
    fn drop(&mut self) {
        // The password leaves no copy behind in this record.
        for c in self.password.iter_mut() {
            // SAFETY: `c` is a valid, aligned unit of the vector; volatile so
            // the clearing is not optimized away.
            unsafe { core::ptr::write_volatile(c, 0) };
        }
    }
}

/// TSCredentials with TSPasswordCreds (credType 1); others (smart card,
/// Remote Credential Guard) are refused.
pub fn parse_credentials(der: &[u8]) -> Result<PasswordCreds> {
    let mut outer = Reader::new(der);
    let mut r = Reader::new(outer.ber_tlv(0x30)?);
    let mut kind = Reader::new(r.ber_tlv(0xa0)?);
    if wire::ber_uint(kind.ber_tlv(0x02)?)? != 1 {
        return Err(Error("credentials other than a password"));
    }
    let mut c = Reader::new(r.ber_tlv(0xa1)?);
    let creds = c.ber_tlv(0x04)?;
    let mut seq = Reader::new(creds);
    let mut p = Reader::new(seq.ber_tlv(0x30)?);
    let mut field = |n: u8| -> Result<Vec<u16>> {
        let mut f = Reader::new(p.ber_tlv(0xa0 | n)?);
        let bytes = f.ber_tlv(0x04)?;
        Ok(bytes.chunks_exact(2).map(|x| u16::from_le_bytes([x[0], x[1]])).collect())
    };
    let domain = field(0)?;
    let user = field(1)?;
    let password = field(2)?;
    Ok(PasswordCreds { domain, user, password })
}

const CLIENT_TO_SERVER: &[u8] = b"CredSSP Client-To-Server Binding Hash\0";
const SERVER_TO_CLIENT: &[u8] = b"CredSSP Server-To-Client Binding Hash\0";

/// What the client's pubKeyAuth must decrypt to (version 5 and later:
/// with its nonce; before: the key itself).
pub fn client_binding(version: u32, nonce: Option<&[u8; 32]>, key: &[u8]) -> Vec<u8> {
    match (version >= 5, nonce) {
        (true, Some(n)) => hash(CLIENT_TO_SERVER, n, key).to_vec(),
        _ => key.to_vec(),
    }
}

/// What the server's pubKeyAuth encrypts.
pub fn server_binding(version: u32, nonce: Option<&[u8; 32]>, key: &[u8]) -> Vec<u8> {
    match (version >= 5, nonce) {
        (true, Some(n)) => hash(SERVER_TO_CLIENT, n, key).to_vec(),
        _ => {
            let mut k = key.to_vec();
            if let Some(first) = k.first_mut() {
                *first = first.wrapping_add(1);
            }
            k
        }
    }
}

fn hash(magic: &[u8], nonce: &[u8; 32], key: &[u8]) -> [u8; 32] {
    let mut h = gala_sha256::Sha256::new();
    h.update(magic);
    h.update(nonce);
    h.update(key);
    h.finish()
}

/// The SubjectPublicKey of a DER X.509 certificate: the contents of the
/// subjectPublicKeyInfo's BIT STRING after its unused-bits byte (what
/// CredSSP binds to).
pub fn subject_public_key(cert: &[u8]) -> Result<Vec<u8>> {
    let mut c = Reader::new(cert);
    let mut certificate = Reader::new(c.ber_tlv(0x30)?);
    let mut tbs = Reader::new(certificate.ber_tlv(0x30)?);
    // [0] version (optional), serial, signature, issuer, validity,
    // subject, then subjectPublicKeyInfo.
    let (mut tag, mut body) = tbs.ber_any()?;
    if tag == 0xa0 {
        (tag, body) = tbs.ber_any()?;
    }
    let _ = (tag, body);
    for _ in 0..4 {
        tbs.ber_any()?;
    }
    let mut spki = Reader::new(tbs.ber_tlv(0x30)?);
    spki.ber_tlv(0x30)?; // algorithm
    let bits = spki.ber_tlv(0x03)?;
    if bits.first() != Some(&0) {
        return Err(Error("public key is not whole bytes"));
    }
    Ok(bits[1..].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn freerdp_first_request() {
        // FreeRDP 3.33's first TSRequest: version 6, an NTLM NEGOTIATE,
        // the client nonce.
        let hex = "305ba003020106a130302e302ca02a04284e544c4d5353500001000000b78208e2000000000000000000000000000000000a0067580000000fa5220420a0de965c08a66646b57b4b4b3631cc4dc994f286b26eb27972be0f7abf5e2d5d";
        let der: Vec<u8> = (0..hex.len() / 2)
            .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        assert_eq!(request_length(&der), Ok(Some(der.len())));
        let r = parse_request(&der).unwrap();
        assert_eq!(r.version, 6);
        assert_eq!(&r.nego_token.as_ref().unwrap()[..8], b"NTLMSSP\0");
        assert_eq!(r.client_nonce.unwrap()[0], 0xa0);
        // What we encode reads back the same, and is byte for byte what
        // FreeRDP wrote.
        assert_eq!(encode_request(&r), der);
    }

    #[test]
    fn error_codes_and_credentials() {
        let r = TsRequest { version: 6, error_code: Some(0xc000_006d), ..TsRequest::default() };
        let der = encode_request(&r);
        assert_eq!(parse_request(&der).unwrap().error_code, Some(0xffff_ffff_c000_006d_u64 as u32));
        // TSCredentials { 1, TSPasswordCreds { "", "u", "pw" } }.
        let mut creds = Vec::new();
        for (n, s) in [(0u8, ""), (1, "u"), (2, "pw")] {
            let units: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
            explicit(&mut creds, n, 0x04, &units);
        }
        let mut seq = Vec::new();
        wire::put_ber(&mut seq, 0x30, &creds);
        let mut body = Vec::new();
        explicit(&mut body, 0, 0x02, &[1]);
        explicit(&mut body, 1, 0x04, &seq);
        let mut der = Vec::new();
        wire::put_ber(&mut der, 0x30, &body);
        let c = parse_credentials(&der).unwrap();
        assert_eq!(c.user, [u16::from(b'u')]);
        assert_eq!(c.password, [u16::from(b'p'), u16::from(b'w')]);
        assert!(c.domain.is_empty());
    }

    #[test]
    fn bindings() {
        let key = [4u8, 1, 2];
        let nonce = [7u8; 32];
        assert_eq!(client_binding(2, None, &key), key);
        assert_eq!(server_binding(3, None, &key), [5, 1, 2]);
        assert_eq!(client_binding(6, Some(&nonce), &key).len(), 32);
        assert_ne!(client_binding(6, Some(&nonce), &key), server_binding(6, Some(&nonce), &key));
    }
}
