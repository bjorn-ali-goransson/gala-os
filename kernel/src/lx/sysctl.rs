//! /proc/sys/net/ipv4's switches of forwarding (`net::router`), which a
//! root program reads and writes as on Linux (ip-sysctl; forward_test,
//! recorded on Linux, is the spec):
//! - `conf/<interface>/forwarding`: packets that come in by it go on to
//!   other interfaces; `conf/default/forwarding`: new interfaces' value;
//!   `conf/all/forwarding`, and `ip_forward`, the same: a change sets
//!   every interface's and the default.
//! - `conf/<interface>/share_address`, which is gala's own: what is
//!   forwarded out by it leaves under its address, and only answers come
//!   back in. Linux has no such file: there it is a rule of netfilter's
//!   (`iptables -t nat ... -j MASQUERADE`), which gala has not.
//!
//! The files are found by their whole path as devices are (`lx::file`'s
//! `device_at`), and read as they are at that moment. An interface's do not
//! show in a listing of `conf`. Anyone reads them, uid 0 writes.

use super::dispatch::{Call, Result};
use super::errno::{EBADF, EFAULT, EINVAL, EIO, ENOMEM};
use super::file::Device;
use crate::mm::heap::TryVec;
use crate::net::router::{self, Switch};
use crate::net::tun::{Fail, Name};
use crate::nt::platform;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

/// One of the files.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Sysctl {
    IpForward,
    All,
    Default,
    Interface(Name, Switch),
}

const DIR: &[u8] = b"/proc/sys/net/ipv4/";
const FORWARDING: &[u8] = b"/forwarding";
const SHARE: &[u8] = b"/share_address";

/// The file at `path`, if there is one.
pub fn at(path: &[u8]) -> Option<Sysctl> {
    let rest = path.strip_prefix(DIR)?;
    if rest == b"ip_forward" {
        return Some(Sysctl::IpForward);
    }
    let rest = rest.strip_prefix(b"conf/")?;
    let (name, switch) = match rest.strip_suffix(FORWARDING) {
        Some(name) => (name, Switch::Forwards),
        None => (rest.strip_suffix(SHARE)?, Switch::Shares),
    };
    match (name, switch) {
        (b"all", Switch::Forwards) => Some(Sysctl::All),
        (b"default", Switch::Forwards) => Some(Sysctl::Default),
        _ => {
            // No NUL ends a name within a path.
            let name = Name::of(name)?;
            router::get(&name, switch)?;
            Some(Sysctl::Interface(name, switch))
        }
    }
}

/// Its path, for /proc/self/fd.
pub fn path(s: &Sysctl) -> core::result::Result<Vec<u8>, u16> {
    let mut v = Vec::new();
    let mut add = |part: &[u8]| v.try_extend_from_slice(part).map_err(|_| ENOMEM);
    add(DIR)?;
    match s {
        Sysctl::IpForward => add(b"ip_forward")?,
        Sysctl::All => add(b"conf/all/forwarding")?,
        Sysctl::Default => add(b"conf/default/forwarding")?,
        Sysctl::Interface(name, switch) => {
            add(b"conf/")?;
            add(name.as_bytes())?;
            add(if *switch == Switch::Forwards { FORWARDING } else { SHARE })?;
        }
    }
    Ok(v)
}

/// read(2): the value and a newline, from where the descriptor is.
pub fn read(call: &Call<'_>, dev: &Device, s: &Sysctl, buf: u64, count: u64) -> Result {
    if !dev.readable {
        return Err(EBADF);
    }
    let on = match s {
        Sysctl::IpForward | Sysctl::All => router::all(),
        Sysctl::Default => router::new(),
        // Its interface went.
        Sysctl::Interface(name, switch) => router::get(name, *switch).unwrap_or(false),
    };
    // As Linux's numbers: whole, or nothing once it was read.
    if count == 0 || dev.at.load(Ordering::Relaxed) != 0 {
        return Ok(0);
    }
    let text = if on { b"1\n" } else { b"0\n" };
    let n = count.min(2) as usize;
    call.process.write(buf, &text[..n]).map_err(|_| EFAULT)?;
    dev.at.fetch_add(n as u64, Ordering::Relaxed);
    Ok(n as u64)
}

/// The number in what was written: blanks, a sign, digits (Linux takes
/// 0x and 0 before others; here decimals only), then a blank or the end.
fn number(text: &[u8]) -> Option<i64> {
    let blank = |b: &u8| b.is_ascii_whitespace() || *b == 0;
    let from = text.iter().position(|b| !blank(b))?;
    let text = &text[from..];
    let text = &text[..text.iter().position(blank).unwrap_or(text.len())];
    let text = core::str::from_utf8(text).ok()?;
    text.parse::<i32>().ok().map(i64::from)
}

/// write(2): a number, 0 off, any other on.
pub fn write(dev: &Device, s: &Sysctl, text: &[u8]) -> Result {
    if !dev.writable {
        return Err(EBADF);
    }
    let len = text.len() as u64;
    // Only what is written at the start counts (sysctl_writes_strict).
    if len == 0 || dev.at.fetch_add(len, Ordering::Relaxed) != 0 {
        return Ok(len);
    }
    let on = match number(text) {
        Some(n) => n != 0,
        None => {
            dev.at.store(0, Ordering::Relaxed);
            return Err(EINVAL);
        }
    };
    let mut seed = [0; 8];
    if on && !platform::fill_entropy(&mut seed) {
        return Err(EIO);
    }
    let seed = u64::from_le_bytes(seed);
    match s {
        Sysctl::IpForward | Sysctl::All => router::set_all(on, seed),
        Sysctl::Default => {
            router::set_new(on, seed);
            Ok(())
        }
        Sysctl::Interface(name, switch) => router::set(name, *switch, on, seed),
    }
    .map_err(|e| if e == Fail::NoMemory { ENOMEM } else { EIO })?;
    Ok(len)
}

/// The most of a write that is looked at.
pub const TEXT: usize = 64;

/// The boot option `share=<interface>` (`router::share`).
pub fn share(interface: &str) {
    let mut seed = [0; 8];
    if !platform::fill_entropy(&mut seed) {
        // Strangers could guess the chains of the connections' table.
        crate::warn!(
            "net: share={interface}: no random numbers yet: the ports it gives are guessable"
        );
    }
    match router::share(interface, u64::from_le_bytes(seed)) {
        Ok(()) => {}
        Err(e) => crate::error!("net: share={interface}: not shared ({e:?})"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        assert_eq!(at(b"/proc/sys/net/ipv4/ip_forward"), Some(Sysctl::IpForward));
        assert_eq!(at(b"/proc/sys/net/ipv4/conf/all/forwarding"), Some(Sysctl::All));
        assert_eq!(at(b"/proc/sys/net/ipv4/conf/default/forwarding"), Some(Sysctl::Default));
        for p in [
            &b"/proc/sys/net/ipv4/"[..],
            b"/proc/sys/net/ipv4/conf/",
            b"/proc/sys/net/ipv4/conf/forwarding",
            b"/proc/sys/net/ipv4/conf//forwarding",
            b"/proc/sys/net/ipv4/conf/a/b/forwarding",
            b"/proc/sys/net/ipv4/conf/all/share_address",
            b"/proc/sys/net/ipv4/ip_forward/",
        ] {
            assert_eq!(at(p), None, "{p:?}");
        }
        assert_eq!(path(&Sysctl::All).unwrap(), b"/proc/sys/net/ipv4/conf/all/forwarding");
        let i = Sysctl::Interface(Name::of(b"tun0").unwrap(), Switch::Shares);
        assert_eq!(path(&i).unwrap(), b"/proc/sys/net/ipv4/conf/tun0/share_address");
    }

    #[test]
    fn numbers() {
        for (text, n) in [
            (&b"1"[..], Some(1)),
            (b"1\n", Some(1)),
            (b" 0 \n", Some(0)),
            (b"-1\n", Some(-1)),
            (b"1 2\n", Some(1)),
            (b"", None),
            (b"\n", None),
            (b"x", None),
            (b"1x\n", None),
            (b"99999999999", None),
        ] {
            assert_eq!(number(text), n, "{text:?}");
        }
    }
}
