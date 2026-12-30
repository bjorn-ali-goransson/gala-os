//! What a CredSSP negoToken is, for the log: NTLM's own message, or
//! SPNEGO's (RFC 4178, [MS-SPNG]) InitialContextToken with the
//! mechanisms the client offers, or a NegTokenResp and what it carries.
//! The tokens themselves are secur32's business (its Negotiate package,
//! which answers them); this only reads them to say what came.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

use crate::wire::{Reader, Result};

/// The kind of package a client's first negoToken calls for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Package {
    /// NTLM's own NEGOTIATE (FreeRDP, IronRDP's NTLM mode).
    Ntlm,
    /// SPNEGO's InitialContextToken (mstsc and the Windows App:
    /// Negotiate).
    Negotiate,
}

/// Which package the client's first negoToken is for, if either.
pub fn package_of(token: &[u8]) -> Option<Package> {
    if token.starts_with(b"NTLMSSP\0") {
        Some(Package::Ntlm)
    } else if token.first() == Some(&0x60) {
        Some(Package::Negotiate)
    } else {
        None
    }
}

const MECHS: [(&[u8], &str); 6] = [
    (&[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a], "NTLM"),
    (&[0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 0x01, 0x02, 0x02], "MS-KRB5"),
    (&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02], "KRB5"),
    (&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02, 0x03], "KRB5-U2U"),
    (&[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x1e], "NEGOEX"),
    (&[0x2b, 0x06, 0x01, 0x05, 0x02, 0x05], "IAKERB"),
];

fn mech(out: &mut String, oid: &[u8]) {
    match MECHS.iter().find(|m| m.0 == oid) {
        Some(m) => out.push_str(m.1),
        None => {
            out.push_str("OID ");
            for b in oid {
                let _ = write!(out, "{b:02x}");
            }
        }
    }
}

/// What a mechanism token is: an NTLM message by its type, else its size.
fn inner(out: &mut String, token: &[u8]) {
    if token.starts_with(b"NTLMSSP\0") && token.len() >= 12 {
        let kind = u32::from_le_bytes([token[8], token[9], token[10], token[11]]);
        out.push_str(match kind {
            1 => "NTLM NEGOTIATE",
            2 => "NTLM CHALLENGE",
            3 => "NTLM AUTHENTICATE",
            _ => "an NTLM message of another type",
        });
    } else {
        let _ = write!(out, "{} bytes", token.len());
    }
}

fn init(out: &mut String, token: &[u8]) -> Result<()> {
    let mut r = Reader::new(token);
    let mut body = Reader::new(r.ber_tlv(0x60)?);
    if body.ber_tlv(0x06)? != [0x2b, 0x06, 0x01, 0x05, 0x05, 0x02] {
        out.push_str("an InitialContextToken of another mechanism than SPNEGO");
        return Ok(());
    }
    let mut choice = Reader::new(body.ber_tlv(0xa0)?);
    let mut fields = Reader::new(choice.ber_tlv(0x30)?);
    out.push_str("NegTokenInit: mechTypes ");
    while fields.remaining() > 0 {
        let (tag, value) = fields.ber_any()?;
        let mut v = Reader::new(value);
        match tag {
            0xa0 => {
                let mut list = Reader::new(v.ber_tlv(0x30)?);
                let mut first = true;
                while list.remaining() > 0 {
                    if !first {
                        out.push_str(", ");
                    }
                    first = false;
                    mech(out, list.ber_tlv(0x06)?);
                }
            }
            0xa2 => {
                out.push_str("; mechToken ");
                inner(out, v.ber_tlv(0x04)?);
            }
            0xa3 => out.push_str("; mechListMIC"),
            _ => {}
        }
    }
    Ok(())
}

fn resp(out: &mut String, token: &[u8]) -> Result<()> {
    let mut r = Reader::new(token);
    let mut choice = Reader::new(r.ber_tlv(0xa1)?);
    let mut fields = Reader::new(choice.ber_tlv(0x30)?);
    out.push_str("NegTokenResp:");
    let mut parts: Vec<String> = Vec::new();
    while fields.remaining() > 0 {
        let (tag, value) = fields.ber_any()?;
        let mut v = Reader::new(value);
        let mut part = String::new();
        match tag {
            0xa0 => {
                let state = v.ber_tlv(0x0a)?;
                part.push_str(match state {
                    [0] => "accept-completed",
                    [1] => "accept-incomplete",
                    [2] => "reject",
                    [3] => "request-mic",
                    _ => "negState unknown",
                });
            }
            0xa1 => {
                part.push_str("supportedMech ");
                mech(&mut part, v.ber_tlv(0x06)?);
            }
            0xa2 => {
                part.push_str("responseToken ");
                inner(&mut part, v.ber_tlv(0x04)?);
            }
            0xa3 => part.push_str("mechListMIC"),
            _ => part.push_str("a field of another tag"),
        }
        parts.push(part);
    }
    if !parts.iter().any(|p| p == "mechListMIC") {
        parts.push("no mechListMIC".into());
    }
    out.push(' ');
    out.push_str(&parts.join(", "));
    Ok(())
}

/// A negoToken described: `NTLM NEGOTIATE`, `NegTokenInit: mechTypes
/// MS-KRB5, KRB5, NTLM; mechToken 1234 bytes`, `NegTokenResp:
/// responseToken NTLM AUTHENTICATE, mechListMIC`.
pub fn describe(token: &[u8]) -> String {
    let mut out = String::new();
    let parsed = match token.first() {
        Some(b'N') => {
            inner(&mut out, token);
            Ok(())
        }
        Some(0x60) => init(&mut out, token),
        Some(0xa1) => resp(&mut out, token),
        _ => {
            let _ = write!(out, "neither NTLM nor SPNEGO ({} bytes)", token.len());
            Ok(())
        }
    };
    if let Err(e) = parsed {
        let _ = write!(out, " (malformed: {})", e.0);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiate_init_as_mstsc_sends_it() {
        // InitialContextToken { SPNEGO, NegTokenInit { mechTypes
        // [MS-KRB5, KRB5, NEGOEX, NTLM], mechToken (4 bytes) } }.
        let mut list = Vec::new();
        for oid in [MECHS[1].0, MECHS[2].0, MECHS[4].0, MECHS[0].0] {
            crate::wire::put_ber(&mut list, 0x06, oid);
        }
        let mut types = Vec::new();
        crate::wire::put_ber(&mut types, 0x30, &list);
        let mut fields = Vec::new();
        crate::wire::put_ber(&mut fields, 0xa0, &types);
        let mut octets = Vec::new();
        crate::wire::put_ber(&mut octets, 0x04, &[1, 2, 3, 4]);
        crate::wire::put_ber(&mut fields, 0xa2, &octets);
        let mut seq = Vec::new();
        crate::wire::put_ber(&mut seq, 0x30, &fields);
        let mut body = vec![0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];
        crate::wire::put_ber(&mut body, 0xa0, &seq);
        let mut token = Vec::new();
        crate::wire::put_ber(&mut token, 0x60, &body);
        assert_eq!(package_of(&token), Some(Package::Negotiate));
        assert_eq!(
            describe(&token),
            "NegTokenInit: mechTypes MS-KRB5, KRB5, NEGOEX, NTLM; mechToken 4 bytes"
        );
    }

    #[test]
    fn resp_and_ntlm() {
        let mut auth = b"NTLMSSP\0".to_vec();
        auth.extend_from_slice(&3u32.to_le_bytes());
        assert_eq!(package_of(&auth), Some(Package::Ntlm));
        assert_eq!(describe(&auth), "NTLM AUTHENTICATE");
        let mut octets = Vec::new();
        crate::wire::put_ber(&mut octets, 0x04, &auth);
        let mut fields = Vec::new();
        crate::wire::put_ber(&mut fields, 0xa2, &octets);
        let mut seq = Vec::new();
        crate::wire::put_ber(&mut seq, 0x30, &fields);
        let mut token = Vec::new();
        crate::wire::put_ber(&mut token, 0xa1, &seq);
        assert_eq!(
            describe(&token),
            "NegTokenResp: responseToken NTLM AUTHENTICATE, no mechListMIC"
        );
        assert_eq!(package_of(&[0xa1, 0]), None);
        assert_eq!(describe(&[0x30, 0]), "neither NTLM nor SPNEGO (2 bytes)");
        assert!(describe(&[0x60, 5, 6]).contains("malformed"));
    }
}
