//! The remote session from a browser, without Windows (ROADMAP RS;
//! ARCHITECTURE "Remote sessions from a browser"): what galaremote.exe
//! (`gala remote allow`) is made of, host-tested.
//!
//! - [`portmap`]: asking the router to forward one UDP port (PCP, RFC
//!   6887; NAT-PMP, RFC 6886) and learning the public address.
//! - [`qr`]: the link's QR code as lines of console text.
//! - [`offer`]: one offer: the WebRTC Direct endpoint, the pairing code,
//!   the owner's approval, and the bridge between the data channel and
//!   the RDP server, as a state machine the program feeds with
//!   datagrams, keys and the RDP connection's bytes.

#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod offer;
pub mod portmap;
pub mod qr;

#[cfg(test)]
mod tests;
