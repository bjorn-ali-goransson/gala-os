//! The real backend's place (ROADMAP AMD stage A1 onward): gala's own
//! driver for RDNA4 (gfx12) cards. What exists is what needs no card and
//! is tested on the host: the parsers of what the card and its firmware
//! describe themselves with, and the encoders of what the driver will
//! write. Nothing here touches hardware; no device is made from it yet.
//!
//! Each piece is ported from an amdgpu file under AMD's MIT notice
//! (Linux 6.18; THIRD_PARTY.md names each): layouts and constants are
//! amdgpu's, the code is gala's.

pub mod discovery;
pub mod firmware;
pub mod gmc;
pub mod pm4;
