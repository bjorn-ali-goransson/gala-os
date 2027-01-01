//! Wall-clock references for calibrating the TSC and the LAPIC timer
//! (ARCHITECTURE "Interrupts and time", calibration), best first: the
//! HPET's main counter (MMIO, usually 100 MHz or 14.318 MHz), the ACPI
//! PM timer (an I/O port at 3.579545 MHz, 24 or 32 bits), the PIT's
//! channel 2 as a free-running 16-bit counter (read by latching it). Each
//! is read as a monotonic count that extends the hardware's wrap-around
//! (`read`), so a sample's window can be longer than the counter's
//! period as long as reads come more often than one wrap (the PIT's 55 ms
//! is the tightest; a pause longer than that gives an outlier, which the
//! median filter drops).
//!
//! Also the CMOS RTC's seconds register (`rtc_seconds`), the slow check
//! after boot, and the CPUID leaves that may state the TSC's rate.
//!
//! Under QEMU every one of them follows the host's clock, as the TSC
//! does, so a vCPU paused between two reads does not change the ratio.

use super::{cpu, paging, pit, port::Port};

/// Which reference a clock is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Hpet,
    PmTimer,
    Pit,
    /// Not measured: the rates a kernel handover carried.
    Carried,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Hpet => "HPET",
            Kind::PmTimer => "ACPI PM timer",
            Kind::Pit => "PIT",
            Kind::Carried => "the previous kernel",
        }
    }
}

const HPET_CAPABILITIES: u64 = 0x00;
const HPET_CONFIG: u64 = 0x10;
const HPET_COUNTER: u64 = 0xf0;
const HPET_ENABLE: u32 = 1;
/// The HPET specification's longest tick: 100 ns in femtoseconds.
const HPET_MAX_PERIOD_FS: u64 = 100_000_000;
const PM_TIMER_HZ: u64 = 3_579_545;
/// PIT channel 2's latch command (channel 2, counter latch).
const PIT_LATCH_2: u8 = 0b1000_0000;

/// A reference clock being read.
pub struct RefClock {
    kind: Kind,
    hz: u64,
    /// HPET: the mapped registers; PM timer: the port.
    addr: u64,
    mask: u64,
    last: u64,
    total: u64,
}

impl RefClock {
    /// The best reference the machine has.
    pub fn best(hpet: Option<u64>, pm_timer: Option<(u16, bool)>) -> RefClock {
        hpet.and_then(Self::hpet)
            .or_else(|| pm_timer.and_then(|(port, bits32)| Self::pm_timer(port, bits32)))
            .unwrap_or_else(Self::pit)
    }

    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// Ticks per second.
    pub fn hz(&self) -> u64 {
        self.hz
    }

    fn new(kind: Kind, hz: u64, addr: u64, bits: u32) -> RefClock {
        let mut c = RefClock { kind, hz, addr, mask: (1u64 << bits) - 1, last: 0, total: 0 };
        c.last = c.raw();
        c
    }

    /// The HPET at physical `phys`, enabled; None if its period is out of
    /// specification or its counter does not move.
    fn hpet(phys: u64) -> Option<RefClock> {
        let virt = paging::map_mmio(phys, 0x400).ok()?;
        let period_fs = u64::from(mmio_read(virt + HPET_CAPABILITIES + 4));
        if period_fs == 0 || period_fs > HPET_MAX_PERIOD_FS {
            return None;
        }
        let config = mmio_read(virt + HPET_CONFIG);
        if config & HPET_ENABLE == 0 {
            // Only the main counter: no timer's interrupt is enabled, and
            // legacy replacement (bit 1) stays off.
            mmio_write(virt + HPET_CONFIG, config | HPET_ENABLE);
        }
        // The low 32 bits (a 64-bit read may not be supported).
        Self::new(Kind::Hpet, 1_000_000_000_000_000 / period_fs, virt, 32).moving()
    }

    fn pm_timer(port: u16, bits32: bool) -> Option<RefClock> {
        Self::new(Kind::PmTimer, PM_TIMER_HZ, u64::from(port), if bits32 { 32 } else { 24 })
            .moving()
    }

    /// PIT channel 2 counting down from 65536 for ever (mode 2).
    fn pit() -> RefClock {
        pit::start_free_running();
        Self::new(Kind::Pit, pit::FREQUENCY_HZ, 0, 16)
    }

    /// Self, if the counter advances within a short spin (a disabled or
    /// absent device reads constant).
    fn moving(mut self) -> Option<RefClock> {
        let start = self.read();
        for _ in 0..1_000_000 {
            if self.read() != start {
                return Some(self);
            }
            core::hint::spin_loop();
        }
        None
    }

    fn raw(&self) -> u64 {
        match self.kind {
            Kind::Hpet => u64::from(mmio_read(self.addr + HPET_COUNTER)),
            Kind::PmTimer => {
                // SAFETY: the FADT's PM timer port; reading it has no side
                // effect.
                let mut port = unsafe { Port::<u32>::new(self.addr as u16) };
                u64::from(port.read())
            }
            // Counting down: negated to count up.
            Kind::Pit | Kind::Carried => u64::from(pit::read_count_2(PIT_LATCH_2)).wrapping_neg(),
        }
    }

    /// Ticks since the clock was set up (wrap-arounds counted).
    pub fn read(&mut self) -> u64 {
        let raw = self.raw();
        self.total += raw.wrapping_sub(self.last) & self.mask;
        self.last = raw;
        self.total
    }
}

fn mmio_read(addr: u64) -> u32 {
    // SAFETY: `addr` is a register of the HPET mapped (uncached) by
    // `map_mmio`; reading it has no side effect.
    unsafe { core::ptr::with_exposed_provenance::<u32>(addr as usize).read_volatile() }
}

fn mmio_write(addr: u64, value: u32) {
    // SAFETY: as above; the only write sets the HPET's enable bit.
    unsafe { core::ptr::with_exposed_provenance_mut::<u32>(addr as usize).write_volatile(value) }
}

const CMOS_INDEX: u16 = 0x70;
const CMOS_DATA: u16 = 0x71;
const CMOS_SECONDS: u8 = 0x00;
const CMOS_STATUS_A: u8 = 0x0a;
const CMOS_UPDATING: u8 = 0x80;
/// Bit 7 of the index port disables NMIs while set: kept clear.
const CMOS_NMI_ENABLED: u8 = 0;

fn cmos_read(reg: u8) -> u8 {
    // SAFETY: the CMOS index/data ports; selecting a register and reading
    // it has no side effect beyond the selection (NMIs stay enabled). The
    // caller runs with interrupts off, so the pair is not split.
    let (mut index, mut data) =
        unsafe { (Port::<u8>::new(CMOS_INDEX), Port::<u8>::new(CMOS_DATA)) };
    index.write(reg | CMOS_NMI_ENABLED);
    data.read()
}

/// The RTC's seconds (0-59, decoded from BCD unless status B says
/// binary), or None while the RTC is updating them.
pub fn rtc_seconds() -> Option<u8> {
    const CMOS_STATUS_B: u8 = 0x0b;
    const BINARY: u8 = 1 << 2;
    let restore = cpu::disable_interrupts();
    let r = if cmos_read(CMOS_STATUS_A) & CMOS_UPDATING != 0 {
        None
    } else {
        let raw = cmos_read(CMOS_SECONDS);
        let binary = cmos_read(CMOS_STATUS_B) & BINARY != 0;
        Some(if binary { raw } else { (raw >> 4) * 10 + (raw & 0xf) })
    };
    if restore {
        cpu::enable_interrupts();
    }
    r
}

/// The RTC's date and time as seconds since 1970-01-01 (as the RTC keeps
/// them: a sleep's length is the difference of two readings), or None
/// while it keeps updating or reads as no date. The MC146818's registers
/// (seconds 0x00, minutes 0x02, hours 0x04, day 0x07, month 0x08, year
/// 0x09; status B's bit 2 binary, bit 1 24-hour, else BCD and hour bit 7
/// PM), read twice until two readings agree outside an update; the
/// century is taken as 19xx for years 70-99, else 20xx.
pub fn rtc_unix_seconds() -> Option<u64> {
    const CMOS_STATUS_B: u8 = 0x0b;
    const BINARY: u8 = 1 << 2;
    const HOURS_24: u8 = 1 << 1;
    let restore = cpu::disable_interrupts();
    let read_all = || -> Option<[u8; 6]> {
        // An update lasts under 2 ms; a reading taken in one is dropped.
        for _ in 0..100_000 {
            if cmos_read(CMOS_STATUS_A) & CMOS_UPDATING == 0 {
                return Some([0x00, 0x02, 0x04, 0x07, 0x08, 0x09].map(cmos_read));
            }
        }
        None
    };
    let mut got = None;
    let mut last = read_all();
    for _ in 0..8 {
        let now = read_all();
        if now.is_some() && now == last {
            got = now;
            break;
        }
        last = now;
    }
    let b = cmos_read(CMOS_STATUS_B);
    if restore {
        cpu::enable_interrupts();
    }
    let [s, m, h, day, month, year] = got?;
    let bcd = |v: u8| if b & BINARY != 0 { v } else { (v >> 4) * 10 + (v & 0xf) };
    let pm = b & HOURS_24 == 0 && h & 0x80 != 0;
    let mut hour = bcd(h & 0x7f);
    if b & HOURS_24 == 0 {
        hour = hour % 12 + if pm { 12 } else { 0 };
    }
    unix_seconds(bcd(year), bcd(month), bcd(day), hour, bcd(m), bcd(s))
}

/// The UNIX time of an RTC's date and time (binary, 24-hour): `year` its
/// two digits (70-99: 19xx, else 20xx); None for values out of range.
pub fn unix_seconds(year: u8, month: u8, day: u8, hour: u8, m: u8, s: u8) -> Option<u64> {
    if s > 59 || m > 59 || hour > 23 || !(1..=31).contains(&day) || !(1..=12).contains(&month) {
        return None;
    }
    let year = u64::from(year) + if year >= 70 { 1900 } else { 2000 };
    let leap = |y: u64| (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400);
    let mut days: u64 = (1970..year).map(|y| if leap(y) { 366 } else { 365 }).sum();
    const MONTH_DAYS: [u64; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    days += MONTH_DAYS[..usize::from(month) - 1].iter().sum::<u64>();
    if month > 2 && leap(year) {
        days += 1;
    }
    days += u64::from(day) - 1;
    Some(days * 86_400 + u64::from(hour) * 3600 + u64::from(m) * 60 + u64::from(s))
}

/// The rates CPUID states.
#[derive(Clone, Copy, Debug)]
pub struct Stated {
    pub tsc_hz: u64,
    /// The LAPIC timer's, before it is divided.
    pub timer_hz: Option<u64>,
    /// The leaf that says so.
    pub leaf: &'static str,
}

/// What CPUID says of the TSC's and the LAPIC timer's rates: leaf 0x15
/// (crystal clock times the TSC/crystal ratio, when the crystal's rate is
/// given; the LAPIC timer then runs at the crystal's, Intel SDM volume 3,
/// "APIC timer") or the hypervisor timing leaf 0x40000010 (TSC and LAPIC
/// timer kHz; QEMU/KVM, VMware, galavm). Not to be believed alone: an
/// emulator may state a rate its TSC does not run at (`clockcal::choose`,
/// `clockcal::confirms`).
pub fn stated() -> Option<Stated> {
    let max = cpu::cpuid(0, 0).eax;
    if max >= 0x15 {
        let l = cpu::cpuid(0x15, 0);
        if l.eax != 0 && l.ebx != 0 && l.ecx != 0 {
            return Some(Stated {
                tsc_hz: u64::from(l.ecx) * u64::from(l.ebx) / u64::from(l.eax),
                timer_hz: Some(u64::from(l.ecx)),
                leaf: "CPUID 0x15",
            });
        }
    }
    const HYPERVISOR: u32 = 1 << 31;
    if cpu::cpuid(1, 0).ecx & HYPERVISOR != 0 && cpu::cpuid(0x4000_0000, 0).eax >= 0x4000_0010 {
        let l = cpu::cpuid(0x4000_0010, 0);
        if l.eax != 0 {
            return Some(Stated {
                tsc_hz: u64::from(l.eax) * 1000,
                timer_hz: (l.ebx != 0).then_some(u64::from(l.ebx) * 1000),
                leaf: "CPUID 0x40000010",
            });
        }
    }
    None
}

#[cfg(test)]
mod rtc_tests {
    use super::unix_seconds;

    #[test]
    fn an_rtc_date_is_its_unix_time() {
        assert_eq!(unix_seconds(70, 1, 1, 0, 0, 0), Some(0));
        // 2000-03-01 00:00:00 (after a leap day of a year divisible by 400).
        assert_eq!(unix_seconds(0, 3, 1, 0, 0, 0), Some(951_868_800));
        // 2027-01-01 12:34:56.
        assert_eq!(unix_seconds(27, 1, 1, 12, 34, 56), Some(1_798_806_896));
        assert_eq!(unix_seconds(27, 13, 1, 0, 0, 0), None);
        assert_eq!(unix_seconds(27, 1, 1, 24, 0, 0), None);
    }
}
