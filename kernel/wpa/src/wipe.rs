//! Key material wiped when it is dropped: the PMK, the PTK, the GTK and
//! the IGTK clear their key octets with `zeroize`'s volatile writes, which the
//! compiler may not remove as dead stores (the crate stays
//! `forbid(unsafe_code)`). Replacing a key (`Option` assigned, a rekey)
//! drops, and so wipes, the old one.
//!
//! What this does not reach: a value moved is copied, and the copy it
//! leaves behind (on a stack, in a register) is not the value's to wipe;
//! the hash and cipher states inside RustCrypto's HMAC and AES are theirs.
//! The buffers the crate fills itself with secrets (the PTK before it is
//! split, PBKDF2's blocks, unwrapped Key Data) are wiped where they are
//! used.

use crate::{Gtk, Igtk, Pmk, Ptk};
use zeroize::Zeroize;

impl Zeroize for Pmk {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for Pmk {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl Zeroize for Ptk {
    fn zeroize(&mut self) {
        self.kck.zeroize();
        self.kek.zeroize();
        self.tk.zeroize();
    }
}

impl Drop for Ptk {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// The key and its length; the Key ID, Tx and RSC are not secret.
impl Zeroize for Gtk {
    fn zeroize(&mut self) {
        self.key.zeroize();
        self.len.zeroize();
    }
}

impl Drop for Gtk {
    fn drop(&mut self) {
        self.zeroize();
    }
}

/// The key; the Key ID and IPN are not secret.
impl Zeroize for Igtk {
    fn zeroize(&mut self) {
        self.key.zeroize();
    }
}

impl Drop for Igtk {
    fn drop(&mut self) {
        self.zeroize();
    }
}
