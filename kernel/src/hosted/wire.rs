//! gala-um's network card (um's `--card=<interface>`): a TAP interface of
//! the host's, whose Ethernet frames are the card's. The host is what is
//! at the other end of the cable: with 10.0.2.2/24 on the interface it is
//! the gateway of gala's static address (`net::ADDRESS`), as QEMU's is.
//!
//! The host's user needs the right to use the interface (its root, or the
//! owner of one made before: `ip tuntap add <interface> mode tap user
//! <name>`).

use crate::net::card::{Card, MTU, Wire};
use alloc::string::String;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::sync::Mutex;

static CARD: Mutex<Option<File>> = Mutex::new(None);

/// Opens the host's interface (before the layer starts).
pub fn configure(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() >= libc::IFNAMSIZ || name.contains(['/', '%', '\0']) {
        return Err(alloc::format!("--card={name}: not an interface's name"));
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open("/dev/net/tun")
        .map_err(|e| alloc::format!("--card={name}: /dev/net/tun: {e}"))?;
    // SAFETY: an all-zero ifreq is a valid value.
    let mut request: libc::ifreq = unsafe { core::mem::zeroed() };
    for (to, &from) in request.ifr_name.iter_mut().zip(name.as_bytes()) {
        *to = from as libc::c_char;
    }
    request.ifr_ifru.ifru_flags = (libc::IFF_TAP | libc::IFF_NO_PI) as libc::c_short;
    // SAFETY: reads and fills `request`, for a descriptor `file` keeps open.
    if unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &mut request) } != 0 {
        let e = std::io::Error::last_os_error();
        return Err(alloc::format!("--card={name}: {e}"));
    }
    crate::info!("gala-um: the host's interface {name} is at the card's other end");
    super::arrival::watch(file.as_raw_fd(), crate::net::tcp::kick);
    *CARD.lock().unwrap_or_else(|e| e.into_inner()) = Some(file);
    Ok(())
}

/// The card, if `configure` was given one. Its MAC address is a local one
/// with the process's id, so that two on a bridge differ.
pub(super) fn card() -> Option<Card> {
    let file = CARD.lock().unwrap_or_else(|e| e.into_inner()).take()?;
    let id = std::process::id().to_be_bytes();
    let wire = crate::mm::heap::try_box(Tap(file)).ok()?;
    Some(Card::Wire(wire, [2, 0x67, id[0], id[1], id[2], id[3]]))
}

struct Tap(File);

impl Wire for Tap {
    fn receive(&mut self, frame: &mut [u8; MTU]) -> Option<usize> {
        self.0.read(frame).ok().filter(|&n| n > 0)
    }

    fn send(&mut self, frame: &[u8]) -> bool {
        // The host's queue full, or the interface down: the frame is lost,
        // as on a cable.
        self.0.write(frame).is_ok_and(|n| n == frame.len())
    }
}
