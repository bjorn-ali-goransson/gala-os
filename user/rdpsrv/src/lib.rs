//! gala's RDP server, its protocol half (ROADMAP RS step B3b;
//! ARCHITECTURE "Plan: sessions and remote desktops"): the PDUs of
//! [MS-RDPBCGR] and [MS-CSSP] a server needs, written from Microsoft's
//! Open Specifications, and the connection's state machine with no I/O,
//! host-tested (`cargo test -p rdpsrv`; xtask/rdp_client's loopback
//! test connects IronRDP's client to it). The service around it (TCP, TLS through Schannel,
//! CredSSP through secur32, the session's desktop through GalaSession) is
//! `src/main.rs`, rdpsrv.exe.
//!
//! Why not IronRDP's server crates: `ironrdp-pdu` needs `std` (its
//! `ironrdp-core`, `pkcs1` and `x509-cert` with their `std` features), and
//! `ironrdp-acceptor` and `ironrdp-server` add `ironrdp-connector` with
//! `sspi` and, for the server, tokio; gala's freestanding programs have
//! `core` and `alloc` only. IronRDP's client is what the host tests and
//! xtask's RDP client use (THIRD_PARTY.md).

#![no_std]

#[macro_use]
extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod assist;
pub mod bitmap;
pub mod cert;
pub mod connection;
pub mod credssp;
pub mod input;
pub mod mcs;
pub mod share;
pub mod spnego;
pub mod wire;
pub mod x224;
