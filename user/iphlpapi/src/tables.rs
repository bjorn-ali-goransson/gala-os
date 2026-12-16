//! The interface and unicast address tables (netioapi.h layouts: no
//! pointers in them, so x64's are x86's too, their 64-bit fields 8-byte
//! aligned on both) over the kernel's GALA_NETWORK_INTERFACES records.

use core::ffi::c_void;

#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn NtQuerySystemInformation(class: u32, buf: *mut u8, len: u32, ret: *mut u32) -> u32;
    fn NtQuerySystemTime(time: *mut i64) -> u32;
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GetProcessHeap() -> *mut c_void;
    fn HeapAlloc(heap: *mut c_void, flags: u32, bytes: usize) -> *mut u8;
    fn HeapFree(heap: *mut c_void, flags: u32, p: *mut u8) -> i32;
}

const NO_ERROR: u32 = 0;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
const ERROR_INVALID_PARAMETER: u32 = 87;

/// The kernel's class and record (kernel/src/nt/sysinfo.rs).
const GALA_NETWORK_INTERFACES: u32 = 0x6761_0001;
const RECORD: usize = 96;
/// The most records: loopback and the kernel's eight cards.
pub const MOST: usize = 9;
/// The record's flags: the address is DHCP's; a lease is held; the
/// link is down.
const FLAG_DHCP: u32 = 1;
const FLAG_LEASE: u32 = 2;
const FLAG_LINK_DOWN: u32 = 4;

const IF_TYPE_ETHERNET_CSMACD: u32 = 6;
pub const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;
const AF_UNSPEC: u16 = 0;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 23;

/// MIB_IF_ROW2 and MIB_UNICASTIPADDRESS_ROW sizes; tables put their rows
/// at 8 (after NumEntries, aligned).
const ROW2: usize = 1352;
const UNICAST_ROW: usize = 80;

#[derive(Clone, Copy)]
pub struct Interface {
    pub index: u32,
    pub if_type: u32,
    pub mtu: u32,
    pub mac_len: u32,
    pub mac: [u8; 8],
    pub ipv4: [u8; 4],
    pub prefix: u32,
    pub luid_index: u32,
    /// The IPv4 default gateway (0.0.0.0: none).
    pub gateway: [u8; 4],
    /// FLAG_DHCP, FLAG_LEASE, FLAG_LINK_DOWN.
    pub flags: u32,
    pub dhcp_server: [u8; 4],
    pub dns: [[u8; 4]; 3],
    pub dns_count: u32,
    /// NT system time; 0 without a lease.
    pub lease_obtained: u64,
    pub lease_expires: u64,
    /// Its link speed (bits/s) and interface metric, the kernel's (its
    /// routes are chosen by the metric).
    pub speed: u64,
    pub metric: u32,
}

impl Interface {
    /// Its alias (MIB_IF_ROW2, IP_ADAPTER_ADDRESSES' FriendlyName): as
    /// Windows names them, "Ethernet" for the first card, "Ethernet 2"
    /// for the next and so on.
    pub fn alias(&self) -> &'static str {
        const CARDS: [&str; 8] = [
            "Ethernet",
            "Ethernet 2",
            "Ethernet 3",
            "Ethernet 4",
            "Ethernet 5",
            "Ethernet 6",
            "Ethernet 7",
            "Ethernet 8",
        ];
        if self.if_type == IF_TYPE_SOFTWARE_LOOPBACK {
            return "Loopback Pseudo-Interface 1";
        }
        CARDS[(self.luid_index.saturating_sub(32768) as usize).min(CARDS.len() - 1)]
    }

    /// InterfaceGuid: stable per interface (gala's own values), in
    /// memory order.
    pub fn guid(&self) -> [u8; 16] {
        [0x67, 0x61, 0x6c, 0x61, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, self.index as u8]
    }

    /// The interface's description (MIB_IF_ROW2, IP_ADAPTER_INFO).
    pub fn description(&self) -> &'static str {
        if self.if_type == IF_TYPE_SOFTWARE_LOOPBACK {
            "Software Loopback Interface 1"
        } else {
            "VirtIO Ethernet Adapter"
        }
    }

    /// NL_PREFIX_ORIGIN / NL_SUFFIX_ORIGIN of its address: well known
    /// (loopback) 2, manual 1, DHCP 3 (the two enumerations number these
    /// alike).
    pub fn origin(&self) -> u32 {
        if self.if_type == IF_TYPE_SOFTWARE_LOOPBACK {
            2
        } else if self.dhcp() {
            3
        } else {
            1
        }
    }

    /// Whether the address is DHCP's (DhcpEnabled, the origins).
    pub fn dhcp(&self) -> bool {
        self.flags & FLAG_DHCP != 0
    }

    /// IF_OPER_STATUS: IfOperStatusUp (1), or IfOperStatusDown (2) while
    /// its link is down (a cable pulled: Windows' "Media disconnected").
    pub fn oper_status(&self) -> u32 {
        if self.flags & FLAG_LINK_DOWN != 0 { 2 } else { 1 }
    }

    /// Whether it has an IPv4 address (DHCP may not have given one yet).
    pub fn has_address(&self) -> bool {
        self.ipv4 != [0; 4]
    }

    /// The lease's remaining seconds (None: no lease; an address without
    /// one does not expire).
    pub fn lease_left(&self) -> Option<u32> {
        if self.flags & FLAG_LEASE == 0 {
            return None;
        }
        let now = system_time();
        Some((self.lease_expires.saturating_sub(now) / 10_000_000).min(u64::from(u32::MAX - 1))
            as u32)
    }

    /// Its DNS servers.
    pub fn dns(&self) -> &[[u8; 4]] {
        &self.dns[..(self.dns_count as usize).min(3)]
    }

    /// NET_LUID: NetLuidIndex in bits 24-47, IfType in 48-63.
    pub fn luid(&self) -> u64 {
        (u64::from(self.if_type) << 48) | (u64::from(self.luid_index) << 24)
    }
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from(u32_at(b, at)) | u64::from(u32_at(b, at + 4)) << 32
}

fn ip_at(b: &[u8], at: usize) -> [u8; 4] {
    [b[at], b[at + 1], b[at + 2], b[at + 3]]
}

/// Now, NT system time.
pub fn system_time() -> u64 {
    let mut t = 0i64;
    // SAFETY: our output.
    unsafe { NtQuerySystemTime(&mut t) };
    t as u64
}

/// The interfaces the kernel reports (at most MOST: loopback and the
/// cards there).
pub fn interfaces() -> ([Option<Interface>; MOST], usize) {
    let mut buf = [0u8; MOST * RECORD];
    let mut ret = 0u32;
    // SAFETY: our buffer.
    let status = unsafe {
        NtQuerySystemInformation(
            GALA_NETWORK_INTERFACES,
            buf.as_mut_ptr(),
            buf.len() as u32,
            &mut ret,
        )
    };
    let mut list = [None; MOST];
    if status != 0 {
        return (list, 0);
    }
    let n = (ret as usize / RECORD).min(MOST);
    for (i, slot) in list.iter_mut().enumerate().take(n) {
        let r = &buf[i * RECORD..(i + 1) * RECORD];
        let mut mac = [0u8; 8];
        mac.copy_from_slice(&r[16..24]);
        *slot = Some(Interface {
            index: u32_at(r, 0),
            if_type: u32_at(r, 4),
            mtu: u32_at(r, 8),
            mac_len: u32_at(r, 12),
            mac,
            ipv4: ip_at(r, 24),
            prefix: u32_at(r, 28),
            luid_index: u32_at(r, 32),
            gateway: ip_at(r, 36),
            flags: u32_at(r, 40),
            dhcp_server: ip_at(r, 44),
            dns_count: u32_at(r, 48),
            dns: [ip_at(r, 52), ip_at(r, 56), ip_at(r, 60)],
            lease_obtained: u64_at(r, 64),
            lease_expires: u64_at(r, 72),
            speed: u64_at(r, 80),
            metric: u32_at(r, 88),
        });
    }
    (list, n)
}

fn put(row: &mut [u8], at: usize, v: &[u8]) {
    row[at..at + v.len()].copy_from_slice(v);
}

fn put_wide(row: &mut [u8], at: usize, s: &str) {
    for (i, b) in s.bytes().enumerate() {
        put(row, at + 2 * i, &u16::from(b).to_le_bytes());
    }
}

/// Fills a MIB_IF_ROW2 (zeroed) for `i`.
fn if_row(i: &Interface, row: &mut [u8]) {
    let loopback = i.if_type == IF_TYPE_SOFTWARE_LOOPBACK;
    put(row, 0, &i.luid().to_le_bytes());
    put(row, 8, &i.index.to_le_bytes());
    put(row, 12, &i.guid());
    put_wide(row, 28, i.alias());
    put_wide(row, 542, i.description());
    put(row, 1056, &i.mac_len.to_le_bytes());
    put(row, 1060, &i.mac[..6]);
    put(row, 1092, &i.mac[..6]);
    put(row, 1124, &i.mtu.to_le_bytes());
    put(row, 1128, &i.if_type.to_le_bytes());
    // TunnelType none; MediaType NdisMedium802_3 (0); PhysicalMediumType
    // 802.3 for the card; AccessType loopback (1) or broadcast (2).
    if !loopback {
        put(row, 1140, &14u32.to_le_bytes());
    }
    put(row, 1144, &(if loopback { 1u32 } else { 2 }).to_le_bytes());
    // InterfaceAndOperStatusFlags: a hardware interface with a connector.
    if !loopback {
        row[1152] = 0b11;
    }
    let status = i.oper_status();
    put(row, 1156, &status.to_le_bytes()); // OperStatus
    put(row, 1160, &1u32.to_le_bytes()); // AdminStatus: up
    // MediaConnectState: connected (1), or disconnected (2) when down.
    put(row, 1164, &status.to_le_bytes());
    put(row, 1184, &1u32.to_le_bytes()); // ConnectionType: dedicated
    put(row, 1192, &i.speed.to_le_bytes());
    put(row, 1200, &i.speed.to_le_bytes());
}

/// Fills a MIB_UNICASTIPADDRESS_ROW (zeroed) for `i`'s IPv4 address.
fn unicast_row(i: &Interface, row: &mut [u8]) {
    put(row, 0, &AF_INET.to_le_bytes());
    put(row, 4, &i.ipv4);
    put(row, 32, &i.luid().to_le_bytes());
    put(row, 40, &i.index.to_le_bytes());
    // Prefix and suffix origins: well known (loopback), manual, or DHCP.
    let origin = i.origin();
    put(row, 44, &origin.to_le_bytes());
    put(row, 48, &origin.to_le_bytes());
    // ValidLifetime and PreferredLifetime: the lease's rest, or infinite.
    let life = i.lease_left().unwrap_or(u32::MAX);
    put(row, 52, &life.to_le_bytes());
    put(row, 56, &life.to_le_bytes());
    row[60] = i.prefix as u8;
    put(row, 64, &4u32.to_le_bytes()); // DadState: IpDadStatePreferred
}

/// A MIB_*_TABLE of `count` rows of `size` from the heap (FreeMibTable).
fn new_table(count: usize, size: usize) -> Option<*mut u8> {
    // SAFETY: plain calls; HEAP_ZERO_MEMORY.
    let p = unsafe { HeapAlloc(GetProcessHeap(), 8, 8 + count * size) };
    if p.is_null() {
        return None;
    }
    // SAFETY: our allocation.
    unsafe { p.cast::<u32>().write(count as u32) };
    Some(p)
}

/// The row at `i` of a table from `new_table`.
fn row_of<'a>(table: *mut u8, i: usize, size: usize) -> &'a mut [u8] {
    // SAFETY: inside the allocation of `new_table`.
    unsafe { core::slice::from_raw_parts_mut(table.add(8 + i * size), size) }
}

/// GetIfTable2(*Table): every interface.
#[unsafe(no_mangle)]
pub extern "system" fn GetIfTable2(out: *mut *mut u8) -> u32 {
    if out.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let (list, n) = interfaces();
    let Some(table) = new_table(n, ROW2) else { return ERROR_NOT_ENOUGH_MEMORY };
    for (k, i) in list.iter().flatten().enumerate() {
        if_row(i, row_of(table, k, ROW2));
    }
    // SAFETY: the caller's output.
    unsafe { *out = table };
    NO_ERROR
}

/// GetIfTable2Ex(Level, *Table): as GetIfTable2 (gala has no hidden
/// filter interfaces).
#[unsafe(no_mangle)]
pub extern "system" fn GetIfTable2Ex(_level: u32, out: *mut *mut u8) -> u32 {
    GetIfTable2(out)
}

/// GetIfEntry2(*Row): the row of InterfaceLuid, or else InterfaceIndex.
#[unsafe(no_mangle)]
pub extern "system" fn GetIfEntry2(row: *mut u8) -> u32 {
    if row.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    // SAFETY: the caller's MIB_IF_ROW2.
    let row = unsafe { core::slice::from_raw_parts_mut(row, ROW2) };
    let luid = u64::from_le_bytes(row[0..8].try_into().unwrap_or([0; 8]));
    let index = u32_at(row, 8);
    if luid == 0 && index == 0 {
        return ERROR_INVALID_PARAMETER;
    }
    let (list, _) = interfaces();
    let found =
        list.iter().flatten().find(|i| if luid != 0 { i.luid() == luid } else { i.index == index });
    match found {
        Some(i) => {
            row.fill(0);
            if_row(i, row);
            NO_ERROR
        }
        None => ERROR_FILE_NOT_FOUND,
    }
}

/// GetUnicastIpAddressTable(Family, *Table): the IPv4 addresses (gala
/// has no IPv6: none for AF_INET6).
#[unsafe(no_mangle)]
pub extern "system" fn GetUnicastIpAddressTable(family: u16, out: *mut *mut u8) -> u32 {
    if out.is_null() || !matches!(family, AF_UNSPEC | AF_INET | AF_INET6) {
        return ERROR_INVALID_PARAMETER;
    }
    let (list, n) = interfaces();
    let n = if family == AF_INET6 { 0 } else { n };
    // An interface DHCP has not given an address yet has none.
    let with = || list.iter().flatten().take(n).filter(|i| i.has_address());
    let n = with().count();
    let Some(table) = new_table(n, UNICAST_ROW) else { return ERROR_NOT_ENOUGH_MEMORY };
    for (k, i) in with().enumerate() {
        unicast_row(i, row_of(table, k, UNICAST_ROW));
    }
    // SAFETY: the caller's output.
    unsafe { *out = table };
    NO_ERROR
}

/// GetAnycastIpAddressTable(Family, *Table): none.
#[unsafe(no_mangle)]
pub extern "system" fn GetAnycastIpAddressTable(family: u16, out: *mut *mut u8) -> u32 {
    if out.is_null() || !matches!(family, AF_UNSPEC | AF_INET | AF_INET6) {
        return ERROR_INVALID_PARAMETER;
    }
    let Some(table) = new_table(0, 48) else { return ERROR_NOT_ENOUGH_MEMORY };
    // SAFETY: the caller's output.
    unsafe { *out = table };
    NO_ERROR
}

/// MIB_IPADDRROW's size, after MIB_IPADDRTABLE's dwNumEntries.
const IPADDR_ROW: usize = 24;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
/// MIB_IPADDRROW's wType: a primary address; a DHCP one.
const MIB_IPADDR_PRIMARY: u16 = 0x1;
const MIB_IPADDR_DYNAMIC: u16 = 0x4;

/// GetIpAddrTable(pIpAddrTable, pdwSize, bOrder): the interface-to-IPv4
/// address table, a MIB_IPADDRROW per interface with an address (a card
/// whose link is down has none: Windows lists only valid addresses).
/// bOrder sorts the rows by address in network byte order. A null size
/// pointer is ERROR_INVALID_PARAMETER; no buffer or too small one is
/// ERROR_INSUFFICIENT_BUFFER with the bytes needed in *pdwSize.
#[unsafe(no_mangle)]
pub extern "system" fn GetIpAddrTable(table: *mut u8, size: *mut u32, order: i32) -> u32 {
    if size.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let (list, n) = interfaces();
    let mut rows = [None; MOST];
    let mut count = 0;
    for i in list.iter().take(n).flatten().filter(|i| i.has_address()) {
        rows[count] = Some(*i);
        count += 1;
    }
    let rows = &mut rows[..count];
    if order != 0 {
        rows.sort_unstable_by_key(|i| i.map(|i| u32::from_be_bytes(i.ipv4)));
    }
    let needed = (4 + count * IPADDR_ROW) as u32;
    // SAFETY: the caller's size.
    let have = unsafe { *size };
    if table.is_null() || have < needed {
        // SAFETY: as above.
        unsafe { *size = needed };
        return ERROR_INSUFFICIENT_BUFFER;
    }
    // SAFETY: the caller's buffer of `have` >= `needed` bytes.
    let out = unsafe { core::slice::from_raw_parts_mut(table, needed as usize) };
    out.fill(0);
    put(out, 0, &(count as u32).to_le_bytes());
    for (k, i) in rows.iter().flatten().enumerate() {
        let row = &mut out[4 + k * IPADDR_ROW..4 + (k + 1) * IPADDR_ROW];
        let mask = if i.prefix == 0 { 0 } else { u32::MAX << (32 - i.prefix.min(32)) };
        let broadcast = u32::from_be_bytes(i.ipv4) | !mask;
        put(row, 0, &i.ipv4);
        put(row, 4, &i.index.to_le_bytes());
        put(row, 8, &mask.to_be_bytes());
        put(row, 12, &broadcast.to_be_bytes());
        put(row, 16, &65535u32.to_le_bytes());
        let kind = MIB_IPADDR_PRIMARY | if i.dhcp() { MIB_IPADDR_DYNAMIC } else { 0 };
        put(row, 22, &kind.to_le_bytes());
    }
    NO_ERROR
}

/// FreeMibTable: tables come from the process heap.
#[unsafe(no_mangle)]
pub extern "system" fn FreeMibTable(table: *mut u8) {
    if !table.is_null() {
        // SAFETY: a table from this DLL.
        unsafe { HeapFree(GetProcessHeap(), 0, table) };
    }
}

/// The interface-name prefix of an IFTYPE (`loopback_0`, `ethernet_32768`).
fn type_name(if_type: u32) -> Option<&'static str> {
    match if_type {
        IF_TYPE_SOFTWARE_LOOPBACK => Some("loopback"),
        IF_TYPE_ETHERNET_CSMACD => Some("ethernet"),
        _ => None,
    }
}

/// ConvertInterfaceLuidToNameW(*Luid, Name, Length): `<type>_<index>`.
#[unsafe(no_mangle)]
pub extern "system" fn ConvertInterfaceLuidToNameW(
    luid: *const u64,
    name: *mut u16,
    length: usize,
) -> u32 {
    if luid.is_null() || name.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    // SAFETY: the caller's LUID.
    let luid = unsafe { *luid };
    let Some(prefix) = type_name((luid >> 48) as u32) else { return ERROR_INVALID_PARAMETER };
    let mut digits = [0u8; 8];
    let mut v = (luid >> 24) & 0xff_ffff;
    let mut d = 0;
    loop {
        digits[d] = b'0' + (v % 10) as u8;
        d += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    let total = prefix.len() + 1 + d;
    if length < total + 1 {
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    let chars = prefix.bytes().chain(*b"_").chain(digits[..d].iter().rev().copied()).chain([0]);
    for (k, b) in chars.enumerate() {
        // SAFETY: the caller's buffer of `length` > total characters.
        unsafe { *name.add(k) = u16::from(b) };
    }
    NO_ERROR
}

/// ConvertInterfaceNameToLuidW(Name, *Luid): the inverse.
#[unsafe(no_mangle)]
pub extern "system" fn ConvertInterfaceNameToLuidW(name: *const u16, luid: *mut u64) -> u32 {
    if name.is_null() || luid.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let mut text = [0u8; 32];
    let mut n = 0;
    // SAFETY: the caller's NUL-terminated name.
    unsafe {
        while *name.add(n) != 0 {
            if n == text.len() || *name.add(n) > 0x7f {
                return ERROR_INVALID_PARAMETER;
            }
            text[n] = *name.add(n) as u8;
            n += 1;
        }
    }
    let text = &text[..n];
    let Some(split) = text.iter().rposition(|&b| b == b'_') else { return ERROR_INVALID_PARAMETER };
    let (prefix, digits) = (&text[..split], &text[split + 1..]);
    let if_type = [IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_ETHERNET_CSMACD]
        .into_iter()
        .find(|&t| type_name(t).is_some_and(|p| p.as_bytes() == prefix));
    let Some(if_type) = if_type else { return ERROR_INVALID_PARAMETER };
    if digits.is_empty() || digits.len() > 8 || !digits.iter().all(u8::is_ascii_digit) {
        return ERROR_INVALID_PARAMETER;
    }
    let index = digits.iter().fold(0u64, |v, &d| v * 10 + u64::from(d - b'0'));
    // SAFETY: the caller's output.
    unsafe { *luid = (u64::from(if_type) << 48) | ((index & 0xff_ffff) << 24) };
    NO_ERROR
}

/// ConvertInterfaceLuidToIndex(*Luid, *Index)
#[unsafe(no_mangle)]
pub extern "system" fn ConvertInterfaceLuidToIndex(luid: *const u64, index: *mut u32) -> u32 {
    if luid.is_null() || index.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let (list, _) = interfaces();
    // SAFETY: the caller's LUID and output.
    unsafe {
        match list.iter().flatten().find(|i| i.luid() == *luid) {
            Some(i) => {
                *index = i.index;
                NO_ERROR
            }
            None => ERROR_FILE_NOT_FOUND,
        }
    }
}

/// ConvertInterfaceIndexToLuid(Index, *Luid)
#[unsafe(no_mangle)]
pub extern "system" fn ConvertInterfaceIndexToLuid(index: u32, luid: *mut u64) -> u32 {
    if luid.is_null() {
        return ERROR_INVALID_PARAMETER;
    }
    let (list, _) = interfaces();
    // SAFETY: the caller's output.
    unsafe {
        match list.iter().flatten().find(|i| i.index == index) {
            Some(i) => {
                *luid = i.luid();
                NO_ERROR
            }
            None => ERROR_FILE_NOT_FOUND,
        }
    }
}

/// if_nametoindex(InterfaceName): the index of the interface whose
/// ConvertInterfaceLuidToNameA name this is (`loopback_0`), or 0.
#[unsafe(no_mangle)]
pub extern "system" fn if_nametoindex(name: *const u8) -> u32 {
    if name.is_null() {
        return 0;
    }
    let mut wide = [0u16; 33];
    let mut n = 0;
    // SAFETY: the caller's NUL-terminated name.
    unsafe {
        while *name.add(n) != 0 {
            if n == wide.len() - 1 {
                return 0;
            }
            wide[n] = u16::from(*name.add(n));
            n += 1;
        }
    }
    let (mut luid, mut index) = (0u64, 0u32);
    if ConvertInterfaceNameToLuidW(wide.as_ptr(), &mut luid) != NO_ERROR
        || ConvertInterfaceLuidToIndex(&luid, &mut index) != NO_ERROR
    {
        return 0;
    }
    index
}

/// if_indextoname(InterfaceIndex, InterfaceName): the interface's name
/// (`loopback_0`) in the caller's IF_NAMESIZE (256) buffer, which is
/// returned; NULL for an unknown index.
#[unsafe(no_mangle)]
pub extern "system" fn if_indextoname(index: u32, name: *mut u8) -> *mut u8 {
    let mut luid = 0u64;
    let mut wide = [0u16; 33];
    if name.is_null()
        || ConvertInterfaceIndexToLuid(index, &mut luid) != NO_ERROR
        || ConvertInterfaceLuidToNameW(&luid, wide.as_mut_ptr(), wide.len()) != NO_ERROR
    {
        return core::ptr::null_mut();
    }
    // The names are ASCII (`<type>_<index>`), NUL included.
    for (k, &c) in wide.iter().enumerate() {
        // SAFETY: the caller's IF_NAMESIZE buffer; names are shorter.
        unsafe { *name.add(k) = c as u8 };
        if c == 0 {
            break;
        }
    }
    name
}
