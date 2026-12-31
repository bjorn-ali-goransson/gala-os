//! Just enough DER to take the public key out of the client's
//! certificate (RFC 5280 section 4.1): Certificate, its tbsCertificate,
//! and that's SubjectPublicKeyInfo.

const EC_PUBLIC_KEY: [u8; 7] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const PRIME256V1: [u8; 8] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

/// One TLV: its tag and contents, and what follows it.
fn tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = data.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 3 || rest.len() < n {
            return None;
        }
        let mut len = 0usize;
        for &b in &rest[..n] {
            len = (len << 8) | usize::from(b);
        }
        (len, &rest[n..])
    };
    if rest.len() < len {
        return None;
    }
    Some((tag, &rest[..len], &rest[len..]))
}

/// What a certificate's key is.
#[derive(Debug, PartialEq, Eq)]
pub enum PublicKey<'a> {
    /// An uncompressed P-256 point (65 bytes).
    P256(&'a [u8]),
    /// Another algorithm or curve (its algorithm OID's bytes).
    Other(&'a [u8]),
}

/// The subject public key of a DER certificate.
pub fn public_key(cert: &[u8]) -> Option<PublicKey<'_>> {
    let (0x30, cert, _) = tlv(cert)? else { return None };
    let (0x30, tbs, _) = tlv(cert)? else { return None };
    let mut rest = tbs;
    // version [0] EXPLICIT, optional.
    if rest.first() == Some(&0xa0) {
        rest = tlv(rest)?.2;
    }
    // serialNumber, signature, issuer, validity, subject.
    for _ in 0..5 {
        rest = tlv(rest)?.2;
    }
    let (0x30, spki, _) = tlv(rest)? else { return None };
    let (0x30, alg, rest) = tlv(spki)? else { return None };
    let (0x03, bits, _) = tlv(rest)? else { return None };
    let (0x06, oid, params) = tlv(alg)? else { return None };
    if oid != EC_PUBLIC_KEY {
        return Some(PublicKey::Other(oid));
    }
    let (0x06, curve, _) = tlv(params)? else { return None };
    if curve != PRIME256V1 {
        return Some(PublicKey::Other(curve));
    }
    let (&0, point) = bits.split_first()? else { return None };
    Some(PublicKey::P256(point))
}
