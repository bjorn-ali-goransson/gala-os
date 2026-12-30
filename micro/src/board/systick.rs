//! Time from SysTick, the timer every Cortex-M33 has (Armv8-M Architecture
//! Reference Manual, B11): it counts the processor's cycles down through a
//! period of 1 ms, and its interrupt counts the periods. A board with a
//! better clock need not use it.

use super::{Masked, read, wait_for_interrupt, write};
use core::sync::atomic::{AtomicU32, Ordering::Relaxed};

const CSR: usize = 0xe000_e010;
const RVR: usize = 0xe000_e014;
const CVR: usize = 0xe000_e018;
const ICSR: usize = 0xe000_ed04;
const PENDSTSET: u32 = 1 << 26;

/// 1 ms in 100 ns.
const PERIOD: u32 = 10_000;

static CYCLES_PER_100_NS: AtomicU32 = AtomicU32::new(1);
/// The periods that have ended, a u64 in two halves: only the handler
/// writes them, and `now` reads them with interrupts masked.
static PERIODS: [AtomicU32; 2] = [AtomicU32::new(0), AtomicU32::new(0)];

pub fn start(cycles_per_100_ns: u32) {
    CYCLES_PER_100_NS.store(cycles_per_100_ns, Relaxed);
    write(RVR, cycles_per_100_ns * PERIOD - 1);
    write(CVR, 0);
    write(CSR, 0b111); // the processor's clock, the interrupt, enabled
}

pub extern "C" fn handler() {
    let low = PERIODS[0].load(Relaxed).wrapping_add(1);
    PERIODS[0].store(low, Relaxed);
    if low == 0 {
        PERIODS[1].store(PERIODS[1].load(Relaxed).wrapping_add(1), Relaxed);
    }
}

/// 100 ns since `start`. The interrupt becomes pending as the counter
/// reaches 0, so a period begins with 0, then counts down from its reload
/// value.
pub fn now() -> u64 {
    let _masked = Masked::new();
    let cycles = CYCLES_PER_100_NS.load(Relaxed);
    let into = |counter: u32| if counter == 0 { 0 } else { cycles * PERIOD - counter };
    let (ended, into) = loop {
        let counter = read(CVR);
        if read(ICSR) & PENDSTSET != 0 {
            // A period ended that the handler has not counted, perhaps
            // after `counter` was read: the counter now is in the new one.
            break (1, into(read(CVR)));
        }
        // 0 with nothing pending is the moment between the two (QEMU's
        // timer has one): which period it is in shows with the next cycle.
        if counter != 0 {
            break (0, into(counter));
        }
    };
    let periods = u64::from(PERIODS[1].load(Relaxed)) << 32 | u64::from(PERIODS[0].load(Relaxed));
    (periods + ended) * u64::from(PERIOD) + u64::from(into / cycles)
}

/// Sleeps to the next interrupt, 1 ms away at most, or not at all when
/// `until` is nearer than that.
pub fn idle(until: Option<u64>) {
    if until.is_none_or(|t| t.saturating_sub(now()) >= PERIOD.into()) {
        wait_for_interrupt();
    }
}
