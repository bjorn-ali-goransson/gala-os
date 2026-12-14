//! Whether gala is on a network, out of the kernel's own interface
//! records (the GALA_NETWORK_INTERFACES class of
//! `kernel/src/nt/sysinfo.rs`, which `user/iphlpapi/src/tables.rs` reads
//! for its interface and address tables).
//!
//! A card that is not loopback, has an address and its link up is a
//! connection; the same card with a default gateway is the internet. That is the whole
//! of what gala knows about its own network, and it is what the three
//! questions of INetworkListManager answer from -- nothing here is
//! assumed, so a guest booted without a card says "disconnected" and a
//! program that asks is told the truth about this machine.

use crate::{LEDGER_REACHED, record};

#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn NtQuerySystemInformation(class: u32, buf: *mut u8, len: u32, ret: *mut u32) -> u32;
}

/// The kernel's class and the size of one record (INTERFACE_RECORD; a
/// buffer with room for fewer bytes per record is refused with
/// STATUS_INFO_LENGTH_MISMATCH, so this follows the kernel's).
const GALA_NETWORK_INTERFACES: u32 = 0x6761_0001;
const RECORD: usize = 80;
/// The record's flags (at 40): the card's link is down.
const FLAG_LINK_DOWN: u32 = 4;
/// The interfaces a record can describe: loopback and the card.
const MOST: usize = 2;

/// IANA's ifType for the loopback interface, which is not a network a
/// program can reach anything over.
const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;

/// NLM_CONNECTIVITY (netlistmgr.h). gala is IPv4 only, so the IPv6 bits
/// are never set.
pub const NLM_CONNECTIVITY_DISCONNECTED: u32 = 0x0;
pub const NLM_CONNECTIVITY_IPV4_SUBNET: u32 = 0x10;
pub const NLM_CONNECTIVITY_IPV4_LOCALNETWORK: u32 = 0x20;
pub const NLM_CONNECTIVITY_IPV4_INTERNET: u32 = 0x40;

/// What gala's network is, as the three questions answer it.
#[derive(Clone, Copy)]
pub struct State {
    /// A card other than loopback has an address.
    pub connected: bool,
    /// That card has a default gateway, so traffic can leave the link.
    pub internet: bool,
}

impl State {
    /// The connectivity bits for this state: an address reaches its own
    /// subnet, and a gateway reaches past it.
    pub fn connectivity(&self) -> u32 {
        if self.internet {
            NLM_CONNECTIVITY_IPV4_SUBNET
                | NLM_CONNECTIVITY_IPV4_LOCALNETWORK
                | NLM_CONNECTIVITY_IPV4_INTERNET
        } else if self.connected {
            NLM_CONNECTIVITY_IPV4_SUBNET
        } else {
            NLM_CONNECTIVITY_DISCONNECTED
        }
    }
}

/// The state, asked of the kernel at every call: a card can come up
/// while a program holds the object, and Windows' answers change with
/// it. The first answer of a run leaves a row saying which it was, so a
/// log says what the program was told without the program having to.
pub fn state() -> State {
    let mut buf = [0u8; MOST * RECORD];
    let mut ret = 0u32;
    // SAFETY: our own buffer, and the length we pass is its length.
    let status = unsafe {
        NtQuerySystemInformation(
            GALA_NETWORK_INTERFACES,
            buf.as_mut_ptr(),
            buf.len() as u32,
            &mut ret,
        )
    };
    let mut state = State { connected: false, internet: false };
    if status != 0 {
        record(b"the kernel has no interface table", LEDGER_REACHED, u64::from(status));
        return state;
    }
    for i in 0..(ret as usize / RECORD).min(MOST) {
        let r = &buf[i * RECORD..(i + 1) * RECORD];
        let if_type = u32::from_le_bytes([r[4], r[5], r[6], r[7]]);
        if if_type == IF_TYPE_SOFTWARE_LOOPBACK {
            continue;
        }
        // The address is at 24 and the default gateway at 36, both four
        // bytes, both zero when there is none; a card whose link is down
        // reaches nothing, whatever address it keeps.
        let flags = u32::from_le_bytes([r[40], r[41], r[42], r[43]]);
        if r[24..28] != [0, 0, 0, 0] && flags & FLAG_LINK_DOWN == 0 {
            state.connected = true;
            if r[36..40] != [0, 0, 0, 0] {
                state.internet = true;
            }
        }
    }
    say(&state);
    state
}

/// The row for what a run answered, once per state (a card coming up
/// changes it, and that is worth a second row).
fn say(state: &State) {
    use core::sync::atomic::{AtomicU32, Ordering};
    static SAID: AtomicU32 = AtomicU32::new(u32::MAX);
    let bits = state.connectivity();
    if SAID.swap(bits, Ordering::Relaxed) == bits {
        return;
    }
    let what: &[u8] = if state.internet {
        b"the network is the internet (a card with a gateway)"
    } else if state.connected {
        b"the network is this link only (a card with no gateway)"
    } else {
        b"there is no network (no card with an address)"
    };
    record(what, LEDGER_REACHED, u64::from(bits));
}
