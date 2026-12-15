//! The Key Data of message 3 and of group message 1 (12.7.2 j)): elements
//! and KDEs one after another, then padding (0xdd and zeros), wrapped
//! with the KEK (RFC 3394).

use crate::crypto::aes_key_unwrap;
use crate::eapol::MAX_KEY_DATA;
use crate::{Gtk, Igtk, Reject};
use zeroize::Zeroize;

/// The OUI and data type of a GTK KDE (12.7.2, Table 12-9).
const GTK_KDE: [u8; 4] = [0x00, 0x0f, 0xac, 1];
/// The OUI and data type of an IGTK KDE (12.7.2).
const IGTK_KDE: [u8; 4] = [0x00, 0x0f, 0xac, 9];
/// The CCMP-128 cipher suite (9.4.2.24.2, Table 9-149).
const CCMP_128: [u8; 4] = [0x00, 0x0f, 0xac, 4];

/// What the Key Data carries that the supplicant uses.
pub(crate) struct KeyData<'a> {
    /// The first RSNE (message 3: the Beacon's).
    pub rsne: Option<&'a [u8]>,
    /// A second RSNE (message 3: the pairwise cipher assignment,
    /// 12.7.6.4).
    pub second_rsne: Option<&'a [u8]>,
    /// The first GTK KDE.
    pub gtk: Option<Gtk>,
    /// The first IGTK KDE.
    pub igtk: Option<Igtk>,
}

/// Unwraps `wrapped` with the KEK into a buffer of the crate's, hands the
/// plaintext to `f` and wipes the buffer, whatever `f` gives.
pub(crate) fn unwrap_with<T>(
    kek: &[u8; 16],
    wrapped: &[u8],
    f: impl FnOnce(&[u8]) -> Result<T, Reject>,
) -> Result<T, Reject> {
    if wrapped.len() < 24 || wrapped.len() > MAX_KEY_DATA {
        return Err(Reject::KeyDataUnwrap);
    }
    let mut buf = [0u8; MAX_KEY_DATA];
    let plain = &mut buf[..wrapped.len() - 8];
    let r = match aes_key_unwrap(kek, wrapped, plain) {
        Ok(()) => f(plain),
        Err(_) => Err(Reject::KeyDataUnwrap),
    };
    buf.zeroize();
    r
}

/// Walks the elements and KDEs up to the padding. `rsc` is the frame's
/// Key RSC, the GTK's receive counter.
pub(crate) fn parse(kd: &[u8], rsc: [u8; 8]) -> Result<KeyData<'_>, Reject> {
    let mut d = KeyData { rsne: None, second_rsne: None, gtk: None, igtk: None };
    let mut i = 0;
    while i < kd.len() {
        let id = kd[i];
        if id == 0xdd && kd.get(i + 1).is_none_or(|&l| l == 0) {
            break; // padding
        }
        let Some(&len) = kd.get(i + 1) else { return Err(Reject::KeyDataFormat) };
        let end = i + 2 + len as usize;
        let body = kd.get(i + 2..end).ok_or(Reject::KeyDataFormat)?;
        if id == 48 {
            match (d.rsne, d.second_rsne) {
                (None, _) => d.rsne = Some(&kd[i..end]),
                (Some(_), None) => d.second_rsne = Some(&kd[i..end]),
                // Message 3 has one RSNE, or two (12.7.6.4).
                (Some(_), Some(_)) => return Err(Reject::KeyDataFormat),
            }
        } else if id == 0xdd && body.len() >= 4 && body[..4] == GTK_KDE && d.gtk.is_none() {
            // GTK KDE: Key ID (bits 0-1), Tx (bit 2), a reserved octet,
            // the GTK.
            let g = &body[4..];
            if g.len() < 2 + 16 || g.len() > 2 + 32 {
                return Err(Reject::KeyDataFormat);
            }
            let mut gtk = Gtk {
                key: [0; 32],
                len: (g.len() - 2) as u8,
                key_id: g[0] & 3,
                tx: g[0] & 4 != 0,
                rsc,
            };
            gtk.key[..g.len() - 2].copy_from_slice(&g[2..]);
            d.gtk = Some(gtk);
        } else if id == 0xdd && body.len() >= 4 && body[..4] == IGTK_KDE && d.igtk.is_none() {
            // IGTK KDE: Key ID (2 octets, 4 or 5), IPN (6 octets), the
            // IGTK (16 octets for BIP-CMAC-128, the only one here).
            let g = &body[4..];
            if g.len() != 2 + 6 + 16 {
                return Err(Reject::KeyDataFormat);
            }
            let key_id = u16::from_le_bytes([g[0], g[1]]);
            if !matches!(key_id, 4 | 5) {
                return Err(Reject::KeyDataFormat);
            }
            let mut igtk = Igtk::new(key_id, [0; 16], [0; 6]);
            igtk.ipn.copy_from_slice(&g[2..8]);
            igtk.key.copy_from_slice(&g[8..]);
            d.igtk = Some(igtk);
        }
        i = end;
    }
    Ok(d)
}

/// The pairwise cipher suites of an RSNE (9.4.2.24.1: Version, Group
/// Data Cipher Suite, Pairwise Cipher Suite Count, the suites), or none
/// if it stops before them.
fn pairwise_suites(rsne: &[u8]) -> Option<&[u8]> {
    let body = rsne.get(2..)?;
    let count = u16::from_le_bytes([*body.get(6)?, *body.get(7)?]) as usize;
    body.get(8..8 + 4 * count)
}

/// 12.7.6.4: a second RSNE in message 3 assigns the pairwise cipher,
/// which the STA uses or else refuses the association. The assignment is
/// one suite; the STA can use it if it is CCMP-128 (the only pairwise
/// cipher here) and the STA offered it in its own RSNE (an RSNE without a
/// pairwise list offers CCMP-128, the default of 9.4.2.24.1).
pub(crate) fn pairwise_assignment_usable(second: &[u8], own: &[u8]) -> bool {
    let assigned = pairwise_suites(second) == Some(&CCMP_128[..]);
    let offered = pairwise_suites(own).is_none_or(|s| s.chunks_exact(4).any(|c| c == CCMP_128));
    assigned && offered
}
