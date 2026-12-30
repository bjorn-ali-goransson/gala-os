//! Encoders for NtQuerySystemInformation and NtQueryInformationProcess
//! results (public x64 layouts: winternl.h / mingw-w64), kept pure so they
//! can be host-tested.

use super::platform::{CpuLoad, CpuTimes};
use crate::mm::heap::TryVec;
use alloc::vec::Vec;

pub const SYSTEM_BASIC_INFORMATION: u32 = 0;
pub const SYSTEM_PERFORMANCE_INFORMATION: u32 = 2;
pub const SYSTEM_TIME_OF_DAY_INFORMATION: u32 = 3;
pub const SYSTEM_PROCESS_INFORMATION: u32 = 5;
pub const SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION: u32 = 8;
pub const SYSTEM_PAGEFILE_INFORMATION: u32 = 18;
/// The system file cache's working-set limits, which
/// SetSystemFileCacheSize sets; the Ex form carries the flags.
pub const SYSTEM_FILE_CACHE_INFORMATION: u32 = 21;
pub const SYSTEM_FILE_CACHE_INFORMATION_EX: u32 = 81;
pub const SYSTEM_FIRMWARE_TABLE_INFORMATION: u32 = 76;
pub const SYSTEM_QUERY_PERFORMANCE_COUNTER_INFORMATION: u32 = 124;

/// SYSTEM_FIRMWARE_TABLE_INFORMATION's header: the provider's signature,
/// the action, the table's id and the length of the buffer after it, which
/// comes back as the length the table needs.
pub const FIRMWARE_TABLE_HEADER: usize = 16;
/// Its actions: enumerate the providers' table ids (0), get a table (1).
pub const FIRMWARE_TABLE_GET: u32 = 1;
/// The SMBIOS provider, 'RSMB' with 'R' highest, as a program writes the
/// four characters: the only provider gala has.
pub const FIRMWARE_PROVIDER_RSMB: u32 = 0x5253_4d42;

/// What the SMBIOS provider gives (RawSMBIOSData): whether the SMBIOS 2.0
/// calling method was used (never here, so 0), the version the firmware
/// reports, the DMI revision, the table's length, then the table.
pub fn raw_smbios(
    (major, minor, docrev): (u8, u8, u8),
    table: &[u8],
) -> Result<Vec<u8>, super::status::NtStatus> {
    const NOMEM: super::status::NtStatus = super::status::NtStatus::NO_MEMORY;
    let mut out = Vec::new();
    out.try_reserve_exact(8 + table.len()).map_err(|_| NOMEM)?;
    out.try_extend_from_slice(&[0, major, minor, docrev]).map_err(|_| NOMEM)?;
    out.try_extend_from_slice(&(table.len() as u32).to_le_bytes()).map_err(|_| NOMEM)?;
    out.try_extend_from_slice(table).map_err(|_| NOMEM)?;
    Ok(out)
}

/// SYSTEM_QUERY_PERFORMANCE_COUNTER_INFORMATION: Version 1; Flags and
/// ValidFlags (QUERY_PERFORMANCE_COUNTER_FLAGS) with KernelQpc set: gala's
/// QueryPerformanceCounter is a system call, not a user-mode TSC read.
pub fn query_performance_counter_information() -> [u8; 12] {
    let mut info = [0u8; 12];
    info[0..4].copy_from_slice(&1u32.to_le_bytes());
    info[4..8].copy_from_slice(&1u32.to_le_bytes());
    info[8..12].copy_from_slice(&1u32.to_le_bytes());
    info
}
/// gala's own class (not Windows'): the network interfaces, for gala's
/// iphlpapi.dll. Windows' iphlpapi asks its NSI driver, whose interface
/// is undocumented; this one is documented in docs/ARCHITECTURE.md
/// ("Network interfaces"). Records of `INTERFACE_RECORD` bytes: index,
/// IFTYPE, MTU, MAC length (u32 each), MAC (8 bytes), IPv4 address (4;
/// 0.0.0.0: none yet), prefix length (u32), NetLuidIndex (u32), IPv4
/// default gateway (4; 0.0.0.0: none), flags (u32: bit 0 the address is
/// DHCP's, bit 1 a lease is held, bit 2 the link is down), the DHCP
/// server (4), the DNS servers'
/// count (u32) and up to three (4 each), the lease obtained and expiring
/// (NT system time, u64 each; 0 without a lease), the link speed (bits/s,
/// u64) and the interface metric (u32, then 4 bytes of padding). Loopback
/// first, then each card there in interface order.
pub const GALA_NETWORK_INTERFACES: u32 = 0x6761_0001;
pub const INTERFACE_RECORD: usize = 96;
/// The most records: loopback and every card.
pub const INTERFACES: usize = 1 + crate::net::tcp::MAX_CARDS;

/// INTERFACE_RECORD's flags.
pub const INTERFACE_DHCP: u32 = 1;
pub const INTERFACE_LEASE: u32 = 2;
pub const INTERFACE_LINK_DOWN: u32 = 4;

/// gala's own class (not Windows'): the sessions that exist, for gala's
/// wtsapi32.dll (Windows' asks its Remote Desktop service over RPC).
/// Records of `SESSION_RECORD` bytes, in the order the sessions were
/// made: the id and flags (bit 0: the console shows it), u32 each.
pub const GALA_SESSIONS: u32 = 0x6761_0002;
pub const SESSION_RECORD: usize = 8;

/// GALA_SESSIONS' records.
pub fn sessions() -> Result<alloc::vec::Vec<u8>, super::status::NtStatus> {
    let ids = super::session::ids()?;
    let console = super::session::active_console();
    let nomem = |_| super::status::NtStatus::NO_MEMORY;
    let mut out = alloc::vec::Vec::new();
    for id in ids {
        out.try_extend_from_slice(&id.to_le_bytes()).map_err(nomem)?;
        out.try_extend_from_slice(&u32::from(id == console).to_le_bytes()).map_err(nomem)?;
    }
    Ok(out)
}

/// One interface for GALA_NETWORK_INTERFACES.
pub struct Interface {
    pub index: u32,
    pub if_type: u32,
    pub mtu: u32,
    pub mac: [u8; 6],
    pub mac_len: u32,
    pub ipv4: [u8; 4],
    pub prefix: u32,
    pub luid_index: u32,
    pub gateway: [u8; 4],
    pub flags: u32,
    pub dhcp_server: [u8; 4],
    pub dns: [[u8; 4]; 3],
    pub dns_count: u32,
    pub lease_obtained: u64,
    pub lease_expires: u64,
    pub speed: u64,
    pub metric: u32,
}

/// The loopback interface (always) and each card's in `cards`: index 1
/// (as Windows numbers loopback), and 2 + the card's slot
/// (`Ethernet::number`: 2 for the first, which a card plugged in again
/// keeps).
pub fn interfaces(
    cards: &[crate::net::tcp::Ethernet],
) -> ([u8; INTERFACES * INTERFACE_RECORD], usize) {
    let mut list: [Option<Interface>; INTERFACES] = Default::default();
    list[0] = Some(Interface {
        index: 1,
        if_type: 24, // IF_TYPE_SOFTWARE_LOOPBACK
        mtu: u32::MAX,
        mac: [0; 6],
        mac_len: 0,
        ipv4: [127, 0, 0, 1],
        prefix: 8,
        luid_index: 0,
        gateway: [0; 4],
        flags: 0,
        dhcp_server: [0; 4],
        dns: [[0; 4]; 3],
        dns_count: 0,
        lease_obtained: 0,
        lease_expires: 0,
        speed: crate::net::route::LOOPBACK_SPEED,
        metric: crate::net::route::LOOPBACK_METRIC,
    });
    for (slot, e) in list[1..].iter_mut().zip(cards) {
        let mut flags = if e.dhcp { INTERFACE_DHCP } else { 0 };
        if e.lease.is_some() {
            flags |= INTERFACE_LEASE;
        }
        if !e.link {
            flags |= INTERFACE_LINK_DOWN;
        }
        *slot = Some(Interface {
            index: 2 + e.number,
            if_type: 6, // IF_TYPE_ETHERNET_CSMACD
            mtu: 1500,
            mac: e.mac,
            mac_len: 6,
            ipv4: e.ip,
            prefix: u32::from(e.prefix),
            // The first Ethernet interface's is 32768.
            luid_index: 32768 + e.number,
            gateway: e.gateway,
            flags,
            dhcp_server: e.lease.map_or([0; 4], |l| l.server),
            dns: e.dns,
            dns_count: e.dns_count.min(3) as u32,
            lease_obtained: e.lease.map_or(0, |l| l.obtained),
            lease_expires: e.lease.map_or(0, |l| l.expires()),
            speed: e.speed,
            metric: e.metric,
        });
    }
    let mut out = [0u8; INTERFACES * INTERFACE_RECORD];
    let mut n = 0;
    for i in list.iter().flatten() {
        let r = &mut out[n * INTERFACE_RECORD..(n + 1) * INTERFACE_RECORD];
        r[0..4].copy_from_slice(&i.index.to_le_bytes());
        r[4..8].copy_from_slice(&i.if_type.to_le_bytes());
        r[8..12].copy_from_slice(&i.mtu.to_le_bytes());
        r[12..16].copy_from_slice(&i.mac_len.to_le_bytes());
        r[16..22].copy_from_slice(&i.mac);
        r[24..28].copy_from_slice(&i.ipv4);
        r[28..32].copy_from_slice(&i.prefix.to_le_bytes());
        r[32..36].copy_from_slice(&i.luid_index.to_le_bytes());
        r[36..40].copy_from_slice(&i.gateway);
        r[40..44].copy_from_slice(&i.flags.to_le_bytes());
        r[44..48].copy_from_slice(&i.dhcp_server);
        r[48..52].copy_from_slice(&i.dns_count.to_le_bytes());
        for (k, d) in i.dns.iter().enumerate() {
            r[52 + 4 * k..56 + 4 * k].copy_from_slice(d);
        }
        r[64..72].copy_from_slice(&i.lease_obtained.to_le_bytes());
        r[72..80].copy_from_slice(&i.lease_expires.to_le_bytes());
        r[80..88].copy_from_slice(&i.speed.to_le_bytes());
        r[88..92].copy_from_slice(&i.metric.to_le_bytes());
        n += 1;
    }
    (out, n * INTERFACE_RECORD)
}

/// Lowest and highest user-mode addresses reported (64 KiB null region,
/// top 64 KiB below 2^47 reserved), as on x64 Windows.
pub const MINIMUM_USER_ADDRESS: u64 = 0x1_0000;
pub const MAXIMUM_USER_ADDRESS: u64 = 0x7fff_fffe_ffff;

/// SYSTEM_BASIC_INFORMATION (64 bytes).
pub fn basic_information(
    physical_pages: u64,
    frame_span: u64,
    processors: u8,
    timer_resolution: u32,
) -> [u8; 64] {
    let mut b = [0u8; 64];
    b[4..8].copy_from_slice(&timer_resolution.to_le_bytes()); // 100 ns units
    b[8..12].copy_from_slice(&4096u32.to_le_bytes()); // PageSize
    let pages = u32::try_from(physical_pages).unwrap_or(u32::MAX);
    b[12..16].copy_from_slice(&pages.to_le_bytes()); // NumberOfPhysicalPages
    b[16..20].copy_from_slice(&1u32.to_le_bytes()); // LowestPhysicalPageNumber
    // The top of the physical page *range*, which is not the memory
    // count: on any machine whose memory has a hole in it (the PCI hole,
    // above about 2 GiB) the range is wider than the memory in it, and
    // Windows reports the range here. Reporting the count in both says
    // the memory runs unbroken from page 1, which is false wherever it
    // matters. `frame_span` is one past the highest frame the allocator
    // tracks, rounded up to the 64 frames of a bitmap word, so this is
    // that top to within a word.
    let highest = u32::try_from(frame_span.saturating_sub(1)).unwrap_or(u32::MAX);
    b[20..24].copy_from_slice(&highest.to_le_bytes()); // HighestPhysicalPageNumber
    b[24..28].copy_from_slice(&0x1_0000u32.to_le_bytes()); // AllocationGranularity
    b[32..40].copy_from_slice(&MINIMUM_USER_ADDRESS.to_le_bytes());
    b[40..48].copy_from_slice(&MAXIMUM_USER_ADDRESS.to_le_bytes());
    let mask = if processors >= 64 { u64::MAX } else { (1u64 << processors) - 1 };
    b[48..56].copy_from_slice(&mask.to_le_bytes()); // ActiveProcessorsAffinityMask
    b[56] = processors;
    b
}

/// SYSTEM_PERFORMANCE_INFORMATION's size on x64 (TODO: check against the
/// pinned build).
pub const PERFORMANCE_INFORMATION_SIZE: usize = 0x158;

/// SYSTEM_PERFORMANCE_INFORMATION: only the memory counts are filled in
/// (AvailablePages at 0x2c, CommittedPages at 0x30, CommitLimit at 0x34,
/// PeakCommitment at 0x38, after the idle time and the I/O counters; the
/// commit figures are nt::charge's); the rest is zero.
pub fn performance_information(
    available: u64,
    committed: u64,
    limit: u64,
    peak: u64,
) -> [u8; PERFORMANCE_INFORMATION_SIZE] {
    let mut b = [0u8; PERFORMANCE_INFORMATION_SIZE];
    let pages = |v: u64| u32::try_from(v).unwrap_or(u32::MAX).to_le_bytes();
    b[0x2c..0x30].copy_from_slice(&pages(available));
    b[0x30..0x34].copy_from_slice(&pages(committed));
    b[0x34..0x38].copy_from_slice(&pages(limit));
    b[0x38..0x3c].copy_from_slice(&pages(peak));
    b
}

/// SYSTEM_TIMEOFDAY_INFORMATION (48 bytes): boot and current NT times; time
/// zone fields are UTC (bias 0).
pub fn time_of_day(boot: u64, now: u64) -> [u8; 48] {
    let mut b = [0u8; 48];
    b[0..8].copy_from_slice(&boot.to_le_bytes());
    b[8..16].copy_from_slice(&now.to_le_bytes());
    b
}

/// A UNICODE_STRING header followed by the string and a terminator, as
/// returned in place to a buffer at user address `buffer`. Returns the
/// bytes; their length is the required ReturnLength.
pub fn unicode_string_in_place(name: &[u16], buffer: u64) -> Option<Vec<u8>> {
    let bytes = name.len() * 2;
    let length = u16::try_from(bytes + 2).ok()?;
    let mut out = Vec::new();
    out.try_reserve_exact(16 + bytes + 2).ok()?;
    out.resize(16 + bytes + 2, 0u8);
    out[0..2].copy_from_slice(&((bytes) as u16).to_le_bytes());
    out[2..4].copy_from_slice(&length.to_le_bytes());
    out[8..16].copy_from_slice(&(buffer + 16).to_le_bytes());
    for (i, c) in name.iter().enumerate() {
        out[16 + 2 * i..18 + 2 * i].copy_from_slice(&c.to_le_bytes());
    }
    Some(out)
}

/// SYSTEM_PAGEFILE_INFORMATION for one page file at user address
/// `buffer`: NextEntryOffset 0 (the last), TotalSize, TotalInUse and
/// PeakUsage in pages, then PageFileName (a UNICODE_STRING whose
/// characters follow the entry, NUL-terminated). None without memory.
pub fn pagefile_information(
    (total, in_use, peak): (u32, u32, u32),
    name: &[u16],
    buffer: u64,
) -> Option<Vec<u8>> {
    let string = unicode_string_in_place(name, buffer + 16)?;
    let mut out = Vec::new();
    out.try_reserve_exact(16 + string.len()).ok()?;
    out.resize(16, 0u8);
    out[4..8].copy_from_slice(&total.to_le_bytes());
    out[8..12].copy_from_slice(&in_use.to_le_bytes());
    out[12..16].copy_from_slice(&peak.to_le_bytes());
    out.try_extend_from_slice(&string).ok()?;
    Some(out)
}

/// Processor time counted in cycles is time by a nominal 3 GHz clock, here
/// as in kernel32's QueryThreadCycleTime (Windows counts the processor's
/// own; the documentation says not to turn them into time).
const CYCLES_PER_NS: u64 = 3;

/// SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION's size.
pub const PROCESSOR_PERFORMANCE_ENTRY: usize = 48;

/// SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION of a processor: IdleTime,
/// KernelTime (idle time is part of it), UserTime, DpcTime, InterruptTime,
/// InterruptCount. gala has no DPCs, and an interrupt's time is the
/// thread's it interrupts, so the last three are 0.
pub fn processor_performance(load: CpuLoad) -> [u8; PROCESSOR_PERFORMANCE_ENTRY] {
    let mut out = [0u8; PROCESSOR_PERFORMANCE_ENTRY];
    for (to, ns) in out.chunks_exact_mut(8).zip([load.idle, load.idle + load.kernel, load.user]) {
        to.copy_from_slice(&(ns / 100).to_le_bytes());
    }
    out
}

/// A process for SystemProcessInformation.
pub struct ProcessRecord<'a> {
    pub id: u64,
    pub parent_id: u64,
    pub create_time: u64,
    /// How long its threads have run.
    pub ran: CpuTimes,
    pub handle_count: u32,
    /// The image file name (empty for the idle process).
    pub name: &'a str,
}

/// One of its threads.
pub struct ThreadRecord {
    pub id: u64,
    pub start: u64,
    pub create_time: u64,
    pub ran: CpuTimes,
    /// ContextSwitches: times a processor switched to it.
    pub context_switches: u32,
    /// WaitReason (KWAIT_REASON) of the dispatcher wait or delay it is
    /// in (`NtThread::wait_reason`); None: in none.
    pub wait_reason: Option<u8>,
    /// ThreadState (KTHREAD_STATE: 2 Running, 1 Ready, 5 Waiting, 4
    /// Terminated), from the scheduler (`platform::thread_state`).
    pub state: u32,
}

/// SYSTEM_PROCESS_INFORMATION's size on x64; its SYSTEM_THREAD_INFORMATION
/// entries follow it, then the image name.
pub const PROCESS_ENTRY: usize = 0x100;
pub const THREAD_ENTRY: usize = 0x50;
/// KPRIORITY of a normal process / thread.
const NORMAL_PRIORITY: u32 = 8;
/// KTHREAD_STATE Waiting.
const WAITING: u32 = 5;
/// KWAIT_REASON UserRequest: what every waiting thread of a program
/// reads on a Windows 11 machine (build 26200, measured), for a wait
/// on an event and for a sleep alike. It is the *last* wait's reason, so
/// a running thread keeps it too, which is why it says nothing about
/// where a thread is stuck and gala's own answer is the task manager's
/// Wait column instead (`sched::stats::WaitClass`; the ledger carries
/// the reasons gala does not model).
const USER_REQUEST: u32 = 6;

/// A thread's WaitReason: the reason of the NT wait it is in, from the
/// moment a signal reaches it (`wait::WaitReason`: UserRequest, WrQueue
/// for an I/O completion port, WrKeyedEvent; iocp_test waits for its
/// worker to show WrQueue); Executive (0) for a thread the scheduler has
/// waiting in none (a wait of the kernel's own: a signal to an NT object
/// does not reach it, so wait_test, pulsing once its workers show
/// UserRequest, does not take it for one); UserRequest otherwise, the
/// last wait's reason a running thread keeps.
fn wait_reason(t: &ThreadRecord) -> u32 {
    match t.wait_reason {
        Some(r) => u32::from(r),
        None if t.state == WAITING => 0,
        None => USER_REQUEST,
    }
}

/// Appends `p`'s entry (to be copied to user address `buffer`) to `out`
/// and links the previous entry to it (NextEntryOffset; the last is 0).
pub fn push_process(
    out: &mut Vec<u8>,
    p: &ProcessRecord<'_>,
    threads: &[ThreadRecord],
    buffer: u64,
) -> Result<(), crate::mm::heap::AllocError> {
    let start = out.len();
    let name_at = PROCESS_ENTRY + THREAD_ENTRY * threads.len();
    let name_bytes = 2 * p.name.len();
    let size = (name_at + if p.name.is_empty() { 0 } else { name_bytes + 2 }).next_multiple_of(8);
    out.try_reserve(size).map_err(|_| crate::mm::heap::AllocError)?;
    out.resize(start + size, 0);
    let e = &mut out[start..];
    let put = |e: &mut [u8], at: usize, v: &[u8]| e[at..at + v.len()].copy_from_slice(v);
    put(e, 0x04, &(threads.len() as u32).to_le_bytes()); // NumberOfThreads
    put(e, 0x18, &(p.ran.total() * CYCLES_PER_NS).to_le_bytes()); // CycleTime
    put(e, 0x20, &p.create_time.to_le_bytes()); // CreateTime
    put(e, 0x28, &(p.ran.user / 100).to_le_bytes()); // UserTime
    put(e, 0x30, &(p.ran.kernel / 100).to_le_bytes()); // KernelTime
    if !p.name.is_empty() {
        // ImageName: UNICODE_STRING {Length, MaximumLength, Buffer}.
        put(e, 0x38, &(name_bytes as u16).to_le_bytes());
        put(e, 0x3a, &(name_bytes as u16 + 2).to_le_bytes());
        put(e, 0x40, &(buffer + (start + name_at) as u64).to_le_bytes());
        for (i, c) in p.name.bytes().enumerate() {
            put(e, name_at + 2 * i, &u16::from(c).to_le_bytes());
        }
    }
    let priority = if p.id == 0 { 0 } else { NORMAL_PRIORITY };
    put(e, 0x48, &priority.to_le_bytes()); // BasePriority
    put(e, 0x50, &p.id.to_le_bytes()); // UniqueProcessId
    put(e, 0x58, &p.parent_id.to_le_bytes()); // InheritedFromUniqueProcessId
    put(e, 0x60, &p.handle_count.to_le_bytes()); // HandleCount
    for (i, t) in threads.iter().enumerate() {
        let at = PROCESS_ENTRY + THREAD_ENTRY * i;
        put(e, at, &(t.ran.kernel / 100).to_le_bytes()); // KernelTime
        put(e, at + 0x08, &(t.ran.user / 100).to_le_bytes()); // UserTime
        put(e, at + 0x10, &t.create_time.to_le_bytes()); // CreateTime
        put(e, at + 0x20, &t.start.to_le_bytes()); // StartAddress
        put(e, at + 0x28, &p.id.to_le_bytes()); // ClientId.UniqueProcess
        put(e, at + 0x30, &t.id.to_le_bytes()); // ClientId.UniqueThread
        put(e, at + 0x38, &NORMAL_PRIORITY.to_le_bytes()); // Priority
        put(e, at + 0x3c, &NORMAL_PRIORITY.to_le_bytes()); // BasePriority
        put(e, at + 0x40, &t.context_switches.to_le_bytes()); // ContextSwitches
        put(e, at + 0x44, &t.state.to_le_bytes()); // ThreadState
        put(e, at + 0x48, &wait_reason(t).to_le_bytes()); // WaitReason
    }
    // Link the previous entry to this one.
    let mut prev = 0;
    while prev < start {
        let next = u32::from_le_bytes(out[prev..prev + 4].try_into().unwrap_or([0; 4])) as usize;
        if next == 0 {
            out[prev..prev + 4].copy_from_slice(&((start - prev) as u32).to_le_bytes());
            break;
        }
        prev += next;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn raw_smbios_is_the_head_windows_gives_and_then_the_table() {
        let table = [1u8, 4, 0, 0, 0, 0, 127, 4, 1, 0, 0, 0];
        let b = super::raw_smbios((3, 4, 1), &table).expect("the table");
        assert_eq!(&b[..4], &[0, 3, 4, 1]);
        assert_eq!(u32::from_le_bytes(b[4..8].try_into().unwrap()), table.len() as u32);
        assert_eq!(&b[8..], &table);
        assert_eq!(b.len(), 8 + table.len());
    }

    #[test]
    fn performance_information_has_the_memory_counts() {
        let b = super::performance_information(100, 300, 400, 350);
        let at = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap());
        assert_eq!((at(0x2c), at(0x30), at(0x34), at(0x38)), (100, 300, 400, 350));
        assert_eq!(b.len(), 0x158);
    }

    use super::*;

    #[test]
    fn basic_information_layout() {
        // A machine with a hole: 0x2_0000 pages of memory spread over a
        // range of 0x2_8000 frames.
        let b = basic_information(0x2_0000, 0x2_8000, 1, 10_000);
        assert_eq!(u32::from_le_bytes(b[8..12].try_into().unwrap()), 4096);
        assert_eq!(u32::from_le_bytes(b[12..16].try_into().unwrap()), 0x2_0000);
        // Lowest is 1, and Highest is one below the span -- the top of
        // the range, which is above the memory count, not equal to it.
        assert_eq!(u32::from_le_bytes(b[16..20].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(b[20..24].try_into().unwrap()), 0x2_7fff);
        assert_eq!(u32::from_le_bytes(b[24..28].try_into().unwrap()), 0x1_0000);
        assert_eq!(u64::from_le_bytes(b[40..48].try_into().unwrap()), 0x7fff_fffe_ffff);
        assert_eq!(u64::from_le_bytes(b[48..56].try_into().unwrap()), 1);
        assert_eq!(b[56], 1);
        assert_eq!(
            u64::from_le_bytes(basic_information(1, 1, 4, 0)[48..56].try_into().unwrap()),
            0xf
        );
    }

    #[test]
    fn unicode_string_layout() {
        let name: Vec<u16> = "\\A".encode_utf16().collect();
        let b = unicode_string_in_place(&name, 0x1000).unwrap();
        assert_eq!(b.len(), 16 + 4 + 2);
        assert_eq!(u16::from_le_bytes([b[0], b[1]]), 4);
        assert_eq!(u16::from_le_bytes([b[2], b[3]]), 6);
        assert_eq!(u64::from_le_bytes(b[8..16].try_into().unwrap()), 0x1010);
        assert_eq!(&b[16..22], &[b'\\', 0, b'A', 0, 0, 0]);
    }

    #[test]
    fn process_information_layout() {
        let base = 0x10_0000;
        let mut out = Vec::new();
        let idle = ProcessRecord {
            id: 0,
            parent_id: 0,
            create_time: 0,
            ran: CpuTimes { kernel: 5000, user: 0 },
            handle_count: 0,
            name: "",
        };
        push_process(&mut out, &idle, &[], base).unwrap();
        let p = ProcessRecord {
            id: 8,
            parent_id: 4,
            create_time: 77,
            ran: CpuTimes { kernel: 1300, user: 2500 },
            handle_count: 3,
            name: "a.exe",
        };
        let thread = |id, state, wait_reason| ThreadRecord {
            id,
            start: 0x1400,
            create_time: 78,
            ran: CpuTimes { kernel: 1100, user: 2200 },
            context_switches: 9,
            wait_reason,
            state,
        };
        // One in NtWaitForSingleObject (UserRequest), one running.
        let threads = [thread(12, 5, Some(6)), thread(13, 2, None)];
        push_process(&mut out, &p, &threads, base).unwrap();
        let u32_at = |at: usize| u32::from_le_bytes(out[at..at + 4].try_into().unwrap());
        let u64_at = |at: usize| u64::from_le_bytes(out[at..at + 8].try_into().unwrap());
        // The idle entry links to the next; the last has no next.
        assert_eq!(u32_at(0), PROCESS_ENTRY as u32);
        let e = PROCESS_ENTRY;
        assert_eq!(u32_at(e), 0);
        assert_eq!(u32_at(e + 4), 2);
        assert_eq!(u64_at(e + 0x20), 77);
        // The cycles, and the user and the kernel time in 100 ns units (the
        // idle process's is the kernel's).
        assert_eq!((u64_at(e + 0x18), u64_at(e + 0x28), u64_at(e + 0x30)), (11400, 25, 13));
        assert_eq!((u64_at(0x18), u64_at(0x28), u64_at(0x30)), (15000, 0, 50));
        assert_eq!(u64_at(e + 0x50), 8);
        assert_eq!(u64_at(e + 0x58), 4);
        assert_eq!(u32_at(e + 0x60), 3);
        // The thread entry, then the name the UNICODE_STRING points at.
        let t = e + PROCESS_ENTRY;
        assert_eq!((u64_at(t), u64_at(t + 8)), (11, 22));
        assert_eq!(u64_at(t + 0x28), 8);
        assert_eq!(u64_at(t + 0x30), 12);
        assert_eq!(u64_at(t + 0x20), 0x1400);
        assert_eq!(u32_at(t + 0x40), 9);
        // Waiting with UserRequest; then Running, keeping UserRequest (the
        // last wait's reason, as on Windows 11).
        assert_eq!(u32_at(t + 0x44), 5);
        assert_eq!(u32_at(t + 0x48), 6);
        assert_eq!(u64_at(t + THREAD_ENTRY + 0x30), 13);
        assert_eq!(u32_at(t + THREAD_ENTRY + 0x44), 2);
        assert_eq!(u32_at(t + THREAD_ENTRY + 0x48), 6);
        assert_eq!(out[e + 0x38], 10);
        let name = (u64_at(e + 0x40) - base) as usize;
        assert_eq!(name, t + 2 * THREAD_ENTRY);
        let text: Vec<u8> = (0..5).map(|i| out[name + 2 * i]).collect();
        assert_eq!(text, b"a.exe");
        assert_eq!(out.len() % 8, 0);
    }
}
