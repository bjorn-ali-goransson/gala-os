//! Network interfaces for the Linux personality: netdevice(7)'s ioctls,
//! which a program makes on any IPv4 or IPv6 socket (user/lx/netif_test
//! and tun_test, recorded on Linux, are the spec).
//!
//! Loopback is `lo`, number 1; a network card `eth<n>` and a program's TUN
//! interface by its own name, number 2 and its slot (`net::tun`). Asked
//! are the name, number, flags, address, mask, MTU, hardware address,
//! queue length and the list of those with an address. Set (uid 0 only)
//! are a TUN interface's address, mask, MTU and IFF_UP; a real card's come
//! from the boot options or DHCP, and setting them is EOPNOTSUPP and in
//! the ledger unless it changes nothing, as is every request not built
//! (routes, broadcast addresses, netlink).

use super::dispatch::{Call, Result};
use super::errno::{EADDRNOTAVAIL, EFAULT, EINVAL, ENODEV, ENOMEM, EOPNOTSUPP, EPERM};
use crate::net::tun::{self, Fail, Interface, Kind, Name};
use crate::nt::ledger;

const SIOCGIFNAME: u32 = 0x8910;
const SIOCGIFCONF: u32 = 0x8912;
const SIOCGIFFLAGS: u32 = 0x8913;
const SIOCSIFFLAGS: u32 = 0x8914;
const SIOCGIFADDR: u32 = 0x8915;
const SIOCSIFADDR: u32 = 0x8916;
const SIOCGIFDSTADDR: u32 = 0x8917;
const SIOCGIFBRDADDR: u32 = 0x8919;
const SIOCGIFNETMASK: u32 = 0x891b;
const SIOCSIFNETMASK: u32 = 0x891c;
const SIOCGIFMETRIC: u32 = 0x891d;
const SIOCGIFMTU: u32 = 0x8921;
const SIOCSIFMTU: u32 = 0x8922;
const SIOCGIFHWADDR: u32 = 0x8927;
const SIOCGIFINDEX: u32 = 0x8933;
const SIOCGIFTXQLEN: u32 = 0x8942;

const IFF_UP: u16 = 0x1;
const IFF_BROADCAST: u16 = 0x2;
const IFF_LOOPBACK: u16 = 0x8;
const IFF_POINTOPOINT: u16 = 0x10;
const IFF_RUNNING: u16 = 0x40;
const IFF_NOARP: u16 = 0x80;
const IFF_MULTICAST: u16 = 0x1000;

/// What a program may set besides IFF_UP, and what a new TUN interface has
/// of it.
const SETTABLE: u16 = IFF_NOARP | IFF_MULTICAST;
pub const TUN_FLAGS: u16 = SETTABLE;

const ARPHRD_ETHER: u16 = 1;
const ARPHRD_LOOPBACK: u16 = 772;
const ARPHRD_NONE: u16 = 0xfffe;

/// Where a request's answer starts: after the name.
const AT: usize = 16;

/// `struct ifreq`: an interface's name and 24 bytes about it.
pub struct IfReq([u8; 40]);

impl IfReq {
    pub fn named(name: &Name) -> IfReq {
        let mut r = IfReq([0; 40]);
        r.set_name(name);
        r
    }

    pub fn read(call: &Call<'_>, addr: u64) -> core::result::Result<IfReq, u16> {
        let mut r = IfReq([0; 40]);
        call.process.read(addr, &mut r.0).map_err(|_| EFAULT)?;
        // At most 15 bytes of name.
        r.0[AT - 1] = 0;
        Ok(r)
    }

    pub fn write(&self, call: &Call<'_>, addr: u64) -> Result {
        call.process.write(addr, &self.0).map_err(|_| EFAULT)?;
        Ok(0)
    }

    pub fn name(&self) -> [u8; AT] {
        let mut name = [0; AT];
        name.copy_from_slice(&self.0[..AT]);
        name
    }

    pub fn set_name(&mut self, name: &Name) {
        self.0[..AT].copy_from_slice(&name.padded());
    }

    pub fn u16(&self) -> u16 {
        u16::from_le_bytes([self.0[AT], self.0[AT + 1]])
    }

    pub fn set_u16(&mut self, v: u16) {
        self.0[AT..AT + 2].copy_from_slice(&v.to_le_bytes());
    }

    fn int(&self) -> i32 {
        i32::from_le_bytes([self.0[AT], self.0[AT + 1], self.0[AT + 2], self.0[AT + 3]])
    }

    fn set_int(&mut self, v: i32) {
        self.0[AT..AT + 4].copy_from_slice(&v.to_le_bytes());
    }

    /// The IPv4 address in its `sockaddr_in`; EINVAL for another family.
    fn address(&self) -> core::result::Result<[u8; 4], u16> {
        if self.u16() != super::socket::AF_INET {
            return Err(EINVAL);
        }
        Ok([self.0[AT + 4], self.0[AT + 5], self.0[AT + 6], self.0[AT + 7]])
    }

    fn set_address(&mut self, a: [u8; 4]) {
        self.0[AT..].fill(0);
        self.set_u16(super::socket::AF_INET);
        self.0[AT + 4..AT + 8].copy_from_slice(&a);
    }
}

fn mask_of(prefix: u8) -> [u8; 4] {
    let bits = u32::MAX.checked_shl(32 - u32::from(prefix.min(32))).unwrap_or(0);
    bits.to_be_bytes()
}

/// The prefix `mask` is; None for one with a hole.
fn prefix_of(mask: [u8; 4]) -> Option<u8> {
    let bits = u32::from_be_bytes(mask);
    (bits.leading_ones() + bits.trailing_zeros() >= 32).then_some(bits.leading_ones() as u8)
}

fn flags_of(i: &Interface) -> u16 {
    let kind = match i.kind {
        Kind::Loopback => IFF_LOOPBACK,
        Kind::Ethernet => IFF_BROADCAST | IFF_MULTICAST,
        Kind::Tun => IFF_POINTOPOINT | i.flags,
    };
    kind | if i.up { IFF_UP } else { 0 } | if i.running { IFF_RUNNING } else { 0 }
}

fn errno_of(e: Fail) -> u16 {
    match e {
        Fail::NoDevice | Fail::NoStack => ENODEV,
        Fail::NoAddress => EADDRNOTAVAIL,
        Fail::NoMemory => ENOMEM,
        Fail::NotATun => EOPNOTSUPP,
        _ => EINVAL,
    }
}

/// The request on a socket, if it is one about interfaces.
pub fn ioctl(call: &Call<'_>, request: u32, arg: u64) -> Option<Result> {
    Some(match request {
        SIOCGIFCONF => list(call, arg),
        SIOCGIFNAME => by_number(call, arg),
        SIOCGIFFLAGS | SIOCGIFADDR | SIOCGIFDSTADDR | SIOCGIFBRDADDR | SIOCGIFNETMASK
        | SIOCGIFMETRIC | SIOCGIFMTU | SIOCGIFHWADDR | SIOCGIFINDEX | SIOCGIFTXQLEN => {
            ask(call, request, arg)
        }
        SIOCSIFFLAGS | SIOCSIFADDR | SIOCSIFNETMASK | SIOCSIFMTU => set(call, request, arg),
        // The rest of SIOCxIFxxx and the routes'.
        0x890b..=0x890d | 0x8911..=0x8970 => {
            ledger::record("ioctl", "linux option missing", u64::from(request));
            Err(EOPNOTSUPP)
        }
        _ => return None,
    })
}

fn find(r: &IfReq) -> core::result::Result<Interface, u16> {
    Name::of(&r.name()).and_then(|n| tun::named(&n)).ok_or(ENODEV)
}

fn ask(call: &Call<'_>, request: u32, arg: u64) -> Result {
    let mut r = IfReq::read(call, arg)?;
    let i = find(&r)?;
    let address = i.address.ok_or(EADDRNOTAVAIL);
    match request {
        SIOCGIFFLAGS => r.set_u16(flags_of(&i)),
        // An interface's far end is the address itself unless one is set.
        SIOCGIFADDR | SIOCGIFDSTADDR => r.set_address(address?),
        SIOCGIFNETMASK => {
            address?;
            r.set_address(mask_of(i.prefix));
        }
        SIOCGIFBRDADDR => {
            let (a, m) = (address?, mask_of(i.prefix));
            let all = [0, 1, 2, 3].map(|n| a[n] | !m[n]);
            r.set_address(if i.kind == Kind::Ethernet { all } else { [0; 4] });
        }
        SIOCGIFMETRIC => r.set_int(0),
        SIOCGIFMTU => r.set_int(i.mtu as i32),
        SIOCGIFINDEX => r.set_int(i.index as i32),
        SIOCGIFTXQLEN => r.set_int(match i.kind {
            Kind::Tun => tun::QUEUE as i32,
            Kind::Loopback | Kind::Ethernet => 1000,
        }),
        _ => {
            r.0[AT..].fill(0);
            r.set_u16(match i.kind {
                Kind::Loopback => ARPHRD_LOOPBACK,
                Kind::Ethernet => ARPHRD_ETHER,
                Kind::Tun => ARPHRD_NONE,
            });
            r.0[AT + 2..AT + 8].copy_from_slice(&i.mac);
        }
    }
    r.write(call, arg)
}

fn set(call: &Call<'_>, request: u32, arg: u64) -> Result {
    let r = IfReq::read(call, arg)?;
    if super::identity::of_process(&call.process).uid != 0 {
        return Err(EPERM);
    }
    let i = find(&r)?;
    let done = match request {
        SIOCSIFFLAGS => {
            let up = r.u16() & IFF_UP != 0;
            if i.kind != Kind::Tun && up == i.up {
                return Ok(0);
            }
            tun::set_up(&i.name, up, r.u16() & SETTABLE)
        }
        SIOCSIFADDR => {
            let a = r.address()?;
            if i.kind != Kind::Tun && i.address == Some(a) {
                return Ok(0);
            }
            tun::set_address(&i.name, Some(a).filter(|a| *a != [0; 4]))
        }
        SIOCSIFNETMASK => {
            i.address.ok_or(EADDRNOTAVAIL)?;
            let prefix = prefix_of(r.address()?).ok_or(EINVAL)?;
            if prefix == i.prefix {
                return Ok(0);
            }
            tun::set_prefix(&i.name, prefix)
        }
        _ => {
            let mtu = usize::try_from(r.int()).map_err(|_| EINVAL)?;
            if mtu == i.mtu {
                return Ok(0);
            }
            tun::set_mtu(&i.name, mtu)
        }
    };
    if done == Err(Fail::NotATun) {
        ledger::record("ioctl", "linux option missing", u64::from(request));
    }
    done.map(|()| 0).map_err(errno_of)
}

/// SIOCGIFNAME: the name of a number.
fn by_number(call: &Call<'_>, arg: u64) -> Result {
    let mut r = IfReq::read(call, arg)?;
    let i = u32::try_from(r.int()).ok().and_then(tun::numbered).ok_or(ENODEV)?;
    r.set_name(&i.name);
    r.write(call, arg)
}

/// SIOCGIFCONF: the interfaces with an address, as many as fit (without a
/// buffer: how many bytes they take).
fn list(call: &Call<'_>, arg: u64) -> Result {
    let mut b = [0u8; 16];
    call.process.read(arg, &mut b).map_err(|_| EFAULT)?;
    let room = i32::from_le_bytes([b[0], b[1], b[2], b[3]]);
    let to = b.last_chunk::<8>().map_or(0, |b| u64::from_le_bytes(*b));
    if to != 0 && room < 0 {
        return Err(EINVAL);
    }
    let mut all = [None; crate::net::tun::MOST];
    let n = tun::interfaces(&mut all);
    let size = size_of::<IfReq>();
    let mut len = 0;
    for i in all[..n].iter().flatten() {
        let Some(address) = i.address else { continue };
        if to != 0 {
            if len + size > room as usize {
                break;
            }
            let mut r = IfReq::named(&i.name);
            r.set_address(address);
            r.write(call, to + len as u64)?;
        }
        len += size;
    }
    call.process.write(arg, &(len as u32).to_le_bytes()).map_err(|_| EFAULT)?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_and_prefixes() {
        assert_eq!(mask_of(0), [0; 4]);
        assert_eq!(mask_of(23), [255, 255, 254, 0]);
        assert_eq!(mask_of(32), [255; 4]);
        for prefix in 0..=32 {
            assert_eq!(prefix_of(mask_of(prefix)), Some(prefix));
        }
        assert_eq!(prefix_of([255, 0, 255, 0]), None);
        assert_eq!(prefix_of([0, 255, 255, 255]), None);
    }
}
