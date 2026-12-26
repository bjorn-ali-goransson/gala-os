//! The server's certificate: made on first start (ARCHITECTURE "Plan:
//! sessions and remote desktops", RDP's security), self-signed as
//! Windows' Remote Desktop certificate is: an ECDSA P-256 key, the
//! computer's name as the common name, server authentication as its only
//! extended key usage (RFC 5280; ECDSA with SHA-256, RFC 5758). The
//! private key goes to CNG as a BCRYPT_ECCPRIVATE_BLOB (X, Y, d), which
//! is also how it is kept between starts.

use alloc::vec::Vec;

use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};

use crate::wire::{self, Error, Result};

const ECDSA_WITH_SHA256: [u8; 8] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const EC_PUBLIC_KEY: [u8; 7] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const PRIME256V1: [u8; 8] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const COMMON_NAME: [u8; 3] = [0x55, 0x04, 0x03];
const EXT_KEY_USAGE: [u8; 3] = [0x55, 0x1d, 0x25];
const SERVER_AUTH: [u8; 8] = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
const KEY_USAGE: [u8; 3] = [0x55, 0x1d, 0x0f];
/// BCRYPT_ECDSA_PRIVATE_P256_MAGIC ("ECS2").
const ECDSA_PRIVATE_P256: u32 = 0x3253_4345;

/// A certificate and its key.
pub struct SelfSigned {
    /// The DER certificate.
    pub der: Vec<u8>,
    /// The key as a BCRYPT_ECCPRIVATE_BLOB.
    pub private_blob: Vec<u8>,
}

/// A date (UTC) for the validity period.
#[derive(Clone, Copy)]
pub struct Date {
    pub year: u16,
    pub month: u8,
    pub day: u8,
}

fn utc_time(d: Date) -> Vec<u8> {
    // UTCTime YYMMDDHHMMSSZ covers 1950-2049; GeneralizedTime after
    // (RFC 5280 4.1.2.5).
    let mut text = alloc::format!("{:02}{:02}{:02}000000Z", d.year % 100, d.month, d.day);
    let tag = if d.year < 2050 {
        0x17
    } else {
        text = alloc::format!("{:04}{:02}{:02}000000Z", d.year, d.month, d.day);
        0x18
    };
    let mut out = Vec::new();
    wire::put_ber(&mut out, tag, text.as_bytes());
    out
}

fn name(cn: &str) -> Vec<u8> {
    let mut atv = Vec::new();
    wire::put_ber(&mut atv, 0x06, &COMMON_NAME);
    wire::put_ber(&mut atv, 0x0c, cn.as_bytes());
    let mut seq = Vec::new();
    wire::put_ber(&mut seq, 0x30, &atv);
    let mut set = Vec::new();
    wire::put_ber(&mut set, 0x31, &seq);
    let mut out = Vec::new();
    wire::put_ber(&mut out, 0x30, &set);
    out
}

fn unsigned_integer(bytes: &[u8]) -> Vec<u8> {
    let mut v: Vec<u8> = bytes.iter().copied().skip_while(|&b| b == 0).collect();
    if v.first().is_none_or(|&b| b & 0x80 != 0) {
        v.insert(0, 0);
    }
    let mut out = Vec::new();
    wire::put_ber(&mut out, 0x02, &v);
    out
}

/// A self-signed certificate for `cn` from the 32-byte secret scalar
/// `secret` (random; the caller's) with serial number `serial`, valid
/// from `from` for `years` years.
pub fn generate(
    secret: &[u8; 32],
    serial: &[u8; 16],
    cn: &str,
    from: Date,
    years: u16,
) -> Result<SelfSigned> {
    let key = SigningKey::from_bytes(secret.into()).map_err(|_| Error("not a P-256 scalar"))?;
    let point = key.verifying_key().to_encoded_point(false);
    let public = point.as_bytes();
    if public.len() != 65 {
        return Err(Error("unexpected public point"));
    }
    let mut algorithm = Vec::new();
    let mut oid = Vec::new();
    wire::put_ber(&mut oid, 0x06, &ECDSA_WITH_SHA256);
    wire::put_ber(&mut algorithm, 0x30, &oid);

    let mut tbs = Vec::new();
    wire::put_ber(&mut tbs, 0xa0, &[0x02, 0x01, 0x02]); // v3
    let mut s = *serial;
    s[0] &= 0x7f;
    tbs.extend_from_slice(&unsigned_integer(&s));
    tbs.extend_from_slice(&algorithm);
    let subject = name(cn);
    tbs.extend_from_slice(&subject);
    let mut validity = utc_time(from);
    validity.extend_from_slice(&utc_time(Date { year: from.year + years, ..from }));
    wire::put_ber(&mut tbs, 0x30, &validity);
    tbs.extend_from_slice(&subject);
    let mut spki_alg = Vec::new();
    wire::put_ber(&mut spki_alg, 0x06, &EC_PUBLIC_KEY);
    wire::put_ber(&mut spki_alg, 0x06, &PRIME256V1);
    let mut spki = Vec::new();
    wire::put_ber(&mut spki, 0x30, &spki_alg);
    let mut bits = vec![0u8];
    bits.extend_from_slice(public);
    wire::put_ber(&mut spki, 0x03, &bits);
    wire::put_ber(&mut tbs, 0x30, &spki);
    // Extensions: extended key usage serverAuth; key usage
    // digitalSignature (critical).
    let mut exts = Vec::new();
    let mut eku_oids = Vec::new();
    wire::put_ber(&mut eku_oids, 0x06, &SERVER_AUTH);
    let mut eku_value = Vec::new();
    wire::put_ber(&mut eku_value, 0x30, &eku_oids);
    let mut eku = Vec::new();
    wire::put_ber(&mut eku, 0x06, &EXT_KEY_USAGE);
    wire::put_ber(&mut eku, 0x04, &eku_value);
    wire::put_ber(&mut exts, 0x30, &eku);
    let mut ku = Vec::new();
    wire::put_ber(&mut ku, 0x06, &KEY_USAGE);
    wire::put_ber(&mut ku, 0x01, &[0xff]);
    wire::put_ber(&mut ku, 0x04, &[0x03, 0x02, 0x07, 0x80]);
    wire::put_ber(&mut exts, 0x30, &ku);
    let mut ext_seq = Vec::new();
    wire::put_ber(&mut ext_seq, 0x30, &exts);
    wire::put_ber(&mut tbs, 0xa3, &ext_seq);
    let mut tbs_der = Vec::new();
    wire::put_ber(&mut tbs_der, 0x30, &tbs);

    let signature: Signature = key.sign(&tbs_der);
    let (r, s) = signature.split_bytes();
    let mut rs = unsigned_integer(&r);
    rs.extend_from_slice(&unsigned_integer(&s));
    let mut sig_der = vec![0u8];
    wire::put_ber(&mut sig_der, 0x30, &rs);
    let mut cert = tbs_der;
    cert.extend_from_slice(&algorithm);
    wire::put_ber(&mut cert, 0x03, &sig_der);
    let mut der = Vec::new();
    wire::put_ber(&mut der, 0x30, &cert);

    let mut private_blob = Vec::with_capacity(8 + 96);
    wire::put_u32(&mut private_blob, ECDSA_PRIVATE_P256);
    wire::put_u32(&mut private_blob, 32);
    private_blob.extend_from_slice(&public[1..]);
    private_blob.extend_from_slice(secret);
    Ok(SelfSigned { der, private_blob })
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::VerifyingKey;
    use p256::ecdsa::signature::Verifier;

    #[test]
    fn a_self_signed_certificate_verifies() {
        let secret = [0x11u8; 32];
        let c = generate(&secret, &[0xaa; 16], "GALA", Date { year: 2026, month: 12, day: 25 }, 5)
            .unwrap();
        // Its public key is what CredSSP binds to.
        let key = crate::credssp::subject_public_key(&c.der).unwrap();
        assert_eq!(key.len(), 65);
        assert_eq!(&c.private_blob[8..72], &key[1..]);
        // The signature over the TBSCertificate verifies with that key.
        let mut r = crate::wire::Reader::new(&c.der);
        let body = r.ber_tlv(0x30).unwrap();
        let mut b = crate::wire::Reader::new(body);
        let start = b.position();
        b.ber_tlv(0x30).unwrap();
        let tbs = &body[start..b.position()];
        b.ber_tlv(0x30).unwrap();
        let bits = b.ber_tlv(0x03).unwrap();
        let mut seq = crate::wire::Reader::new(&bits[1..]);
        let mut ints = crate::wire::Reader::new(seq.ber_tlv(0x30).unwrap());
        let mut rs = [0u8; 64];
        for half in 0..2 {
            let v = ints.ber_tlv(0x02).unwrap();
            let v = &v[v.len().saturating_sub(32)..];
            rs[32 * half + 32 - v.len()..32 * (half + 1)].copy_from_slice(v);
        }
        let sig = Signature::from_slice(&rs).unwrap();
        let vk = VerifyingKey::from_sec1_bytes(&key).unwrap();
        assert!(vk.verify(tbs, &sig).is_ok());
        assert!(c.der.windows(13).any(|w| w == b"261225000000Z"));
        assert!(c.der.windows(13).any(|w| w == b"311225000000Z"));
    }
}
