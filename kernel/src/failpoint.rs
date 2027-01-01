//! Fault injection (ROADMAP R2): named failure points where the kernel's
//! fallible operations are. `hit(Point::Heap)` says whether this
//! occurrence should fail; the caller then fails as it would for real
//! (a null allocation, no frame, a device error, a lost packet).
//!
//! Configured from the kernel command line (gala-um: `--failpoint=` and
//! `--failseed=`):
//!
//! - `failpoint=heap:every:97`: every 97th heap allocation fails (the
//!   97th, 194th, ...);
//! - `failpoint=heap:nth:1234`: only the 1234th;
//! - `failpoint=frame:random:5`: each frame allocation fails with
//!   probability 5/1000, decided by a hash of `failseed=<n>` (default 0),
//!   the point and the occurrence's number, so a run repeats from its
//!   seed (as far as the order of occurrences repeats);
//! - `failpoint=disk_io:delay:5`: nothing fails, each disk request waits
//!   5 ms first (added latency, live mocking R7; `disk_io` only, whose
//!   callers may sleep);
//! - `failpoint=unix_wait:spin:30`: nothing fails, each AF_UNIX wait that
//!   would block spins 30 ms before its `prepare` and 30 ms after it,
//!   interrupts on (`lx::unix::wait_on`): a peer's change lands while the
//!   waiter still runs, and the timer preempts it between `prepare` and
//!   its second look (ARCHITECTURE "Threads and scheduling", preempted
//!   waits; scenario `onecpu_lx_unix_wait`);
//! - `failpoint=serial_gone:delay:300`: nothing fails, each serial port
//!   whose adapter went waits 300 ms between being claimed for letting
//!   go and its names' removal (`nt::serial::let_go`): a program that
//!   sees the adapter gone in that window must still find the names
//!   gone (scenario `usb_serial_slow_gone`);
//! - several, comma-separated: `failpoint=heap:every:97,disk_io:nth:3`.
//!
//! Points: `heap` (the kernel heap's global allocator: every fallible
//! allocation path goes through it), `frame` (the physical frame
//! allocator), `disk_io` (each virtio-blk request), `net_tx` (each packet
//! sent: it is dropped, as a lost packet), `pageout` (each write of a
//! batch of pages to the page file: the disk fails it, `nt::pagefile`),
//! `unix_wait` (each AF_UNIX wait that would block; `spin` only),
//! `serial_gone` (each serial port let go; `delay` only), `power_cut`
//! (the steps of an update's install and switch on the boot volume,
//! `fs::release::Step`: the machine stops there as if its power went,
//! nothing pending written; its occurrences are the steps' own numbers,
//! the same in both kernels of a handover, so `power_cut:nth:5` is step
//! 5 wherever it runs; `hit_at`).
//!
//! The rules apply only while armed (`arm`/`disarm`): the kernel arms them
//! while the `start=`/`run=` programs run, gala-um while its program runs,
//! so the boot itself (which may stop on an allocation failure) is not
//! hit.
//!
//! Cost: compiled in for debug builds (boot tests, gala-um, host tests);
//! in release builds (`COMPILED_IN` is false) `hit` is a constant `false`
//! that the compiler folds away, so release images carry no test hook in
//! the allocator's path (live mocking's rule: off in release images).
//! Compiled in but not armed, a check is one relaxed load of `ARMED`.
//! Counters are atomics; nothing allocates.

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering::Relaxed};

/// Whether the checks exist in this build (see the module comment).
pub const COMPILED_IN: bool = cfg!(any(debug_assertions, host_std));

/// A named failure point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Point {
    Heap = 0,
    Frame = 1,
    DiskIo = 2,
    NetTx = 3,
    PageOut = 4,
    UnixWait = 5,
    SerialGone = 6,
    PowerCut = 7,
}

const POINTS: usize = 8;

impl Point {
    pub const ALL: [Point; POINTS] = [
        Point::Heap,
        Point::Frame,
        Point::DiskIo,
        Point::NetTx,
        Point::PageOut,
        Point::UnixWait,
        Point::SerialGone,
        Point::PowerCut,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Point::Heap => "heap",
            Point::Frame => "frame",
            Point::DiskIo => "disk_io",
            Point::NetTx => "net_tx",
            Point::PageOut => "pageout",
            Point::UnixWait => "unix_wait",
            Point::SerialGone => "serial_gone",
            Point::PowerCut => "power_cut",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.name() == name)
    }
}

/// When a point fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Every n-th occurrence (n >= 1).
    Every(u64),
    /// Only the n-th occurrence (n >= 1).
    Nth(u64),
    /// Each occurrence with probability n/1000 (n <= 1000), from the seed.
    Random(u64),
    /// Nothing fails; each occurrence waits n milliseconds first (added
    /// latency, live mocking R7). Only for points whose callers may
    /// sleep: `disk_io`, `serial_gone`.
    Delay(u64),
    /// Nothing fails; each occurrence spins n milliseconds with interrupts
    /// on, at the places the caller chooses (a window widened for the
    /// timer's preemption to land in). Only `unix_wait`, which has no
    /// other mode.
    Spin(u64),
}

/// A configuration: the mode of each point (by `Point as usize`).
pub type Config = [Option<Mode>; POINTS];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// Not `point:mode:number`.
    Syntax,
    UnknownPoint,
    UnknownMode,
    /// Not a number, 0 for `every`/`nth`, over 1000 for `random`.
    BadNumber,
}

/// Parses a `failpoint=` value: `point:mode:n[,point:mode:n...]`. A point
/// named twice takes the last rule.
pub fn parse(spec: &str) -> Result<Config, ParseError> {
    let mut config = [None; POINTS];
    for rule in spec.split(',').filter(|r| !r.is_empty()) {
        let mut parts = rule.split(':');
        let (Some(point), Some(mode), Some(n), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(ParseError::Syntax);
        };
        let point = Point::from_name(point).ok_or(ParseError::UnknownPoint)?;
        let n: u64 = n.parse().map_err(|_| ParseError::BadNumber)?;
        let mode = match mode {
            _ if point == Point::UnixWait && mode != "spin" => return Err(ParseError::UnknownMode),
            _ if point == Point::SerialGone && mode != "delay" => {
                return Err(ParseError::UnknownMode);
            }
            "every" if n > 0 => Mode::Every(n),
            "nth" if n > 0 => Mode::Nth(n),
            "random" if n <= 1000 => Mode::Random(n),
            "delay" if point != Point::DiskIo && point != Point::SerialGone => {
                return Err(ParseError::UnknownMode);
            }
            "delay" if n <= 10_000 => Mode::Delay(n),
            "spin" if point != Point::UnixWait => return Err(ParseError::UnknownMode),
            "spin" if (1..=1000).contains(&n) => Mode::Spin(n),
            "every" | "nth" | "random" | "delay" | "spin" => return Err(ParseError::BadNumber),
            _ => return Err(ParseError::UnknownMode),
        };
        config[point as usize] = Some(mode);
    }
    Ok(config)
}

/// SplitMix64's finalizer: a well-mixed 64-bit hash.
const fn mix(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Whether occurrence `n` (1-based) of `point` fails under `mode`.
pub fn decide(mode: Mode, point: Point, n: u64, seed: u64) -> bool {
    match mode {
        Mode::Every(k) => n.is_multiple_of(k),
        Mode::Nth(k) => n == k,
        Mode::Random(per_mille) => {
            let h = mix(seed ^ mix(n ^ ((point as u64) << 56)).wrapping_add(0x9e37_79b9_7f4a_7c15));
            h % 1000 < per_mille
        }
        Mode::Delay(_) | Mode::Spin(_) => false,
    }
}

/// Mode encoding in `KIND`.
const NONE: u8 = 0;
const EVERY: u8 = 1;
const NTH: u8 = 2;
const RANDOM: u8 = 3;
const DELAY: u8 = 4;
const SPIN: u8 = 5;

/// The configured rules (stored by `configure`).
static KIND: [AtomicU8; POINTS] = [const { AtomicU8::new(NONE) }; POINTS];
static ARG: [AtomicU64; POINTS] = [const { AtomicU64::new(0) }; POINTS];
static SEED: AtomicU64 = AtomicU64::new(0);
/// Bit per point with a rule.
static CONFIGURED: AtomicU32 = AtomicU32::new(0);
/// Bit per point checked now (configured and armed).
static ARMED: AtomicU32 = AtomicU32::new(0);
/// `failtrace`: log each injected failure with a backtrace.
static TRACE: AtomicBool = AtomicBool::new(false);
/// Occurrences seen while armed, and those that failed.
static COUNT: [AtomicU64; POINTS] = [const { AtomicU64::new(0) }; POINTS];
static FAILED: [AtomicU64; POINTS] = [const { AtomicU64::new(0) }; POINTS];

/// Installs `config` and `seed` (not armed yet); counters restart.
pub fn configure(config: &Config, seed: u64) {
    ARMED.store(0, Relaxed);
    SEED.store(seed, Relaxed);
    let mut mask = 0;
    for (i, mode) in config.iter().enumerate() {
        let (kind, arg) = match *mode {
            None => (NONE, 0),
            Some(Mode::Every(n)) => (EVERY, n),
            Some(Mode::Nth(n)) => (NTH, n),
            Some(Mode::Random(n)) => (RANDOM, n),
            Some(Mode::Delay(n)) => (DELAY, n),
            Some(Mode::Spin(n)) => (SPIN, n),
        };
        KIND[i].store(kind, Relaxed);
        ARG[i].store(arg, Relaxed);
        COUNT[i].store(0, Relaxed);
        FAILED[i].store(0, Relaxed);
        if kind != NONE {
            mask |= 1 << i;
        }
    }
    CONFIGURED.store(mask, Relaxed);
}

/// Parses and installs a `failpoint=` value and an optional `failseed=`.
pub fn configure_from(spec: &str, seed: Option<&str>) -> Result<(), ParseError> {
    let config = parse(spec)?;
    let seed = match seed {
        Some(s) => s.parse().map_err(|_| ParseError::BadNumber)?,
        None => 0,
    };
    configure(&config, seed);
    Ok(())
}

/// Whether any rule is configured.
pub fn configured() -> bool {
    CONFIGURED.load(Relaxed) != 0
}

/// Starts checking the configured points.
pub fn arm() {
    if COMPILED_IN {
        ARMED.store(CONFIGURED.load(Relaxed), Relaxed);
    }
}

/// Stops checking (the counters are kept for `summary`).
pub fn disarm() {
    ARMED.store(0, Relaxed);
}

/// Whether `point` is being checked (one relaxed load); callers with a
/// cheaper-first condition of their own (gala-um's allocator) ask this
/// before `hit`.
#[inline]
pub fn armed(point: Point) -> bool {
    COMPILED_IN && ARMED.load(Relaxed) & (1 << point as u32) != 0
}

/// Counts an occurrence of `point` and says whether it should fail.
#[inline]
pub fn hit(point: Point) -> bool {
    armed(point) && hit_armed(point)
}

#[inline(never)]
fn hit_armed(point: Point) -> bool {
    let i = point as usize;
    let n = COUNT[i].fetch_add(1, Relaxed) + 1;
    let arg = ARG[i].load(Relaxed);
    let mode = match KIND[i].load(Relaxed) {
        EVERY => Mode::Every(arg),
        NTH => Mode::Nth(arg),
        RANDOM => Mode::Random(arg),
        _ => return false,
    };
    let fail = decide(mode, point, n, SEED.load(Relaxed));
    if fail {
        FAILED[i].fetch_add(1, Relaxed);
        if TRACE.load(Relaxed) {
            report(point, n);
        }
    }
    fail
}

/// Says whether occurrence `n` of `point` (a number the caller gives,
/// not the count: `power_cut`'s steps) should fail; counted as checked.
#[inline]
pub fn hit_at(point: Point, n: u64) -> bool {
    if !armed(point) {
        return false;
    }
    let i = point as usize;
    COUNT[i].fetch_add(1, Relaxed);
    let arg = ARG[i].load(Relaxed);
    let mode = match KIND[i].load(Relaxed) {
        EVERY => Mode::Every(arg),
        NTH => Mode::Nth(arg),
        RANDOM => Mode::Random(arg),
        _ => return false,
    };
    let fail = decide(mode, point, n, SEED.load(Relaxed));
    if fail {
        FAILED[i].fetch_add(1, Relaxed);
    }
    fail
}

/// Milliseconds the caller should wait before this occurrence of `point`
/// (`delay` mode; 0 otherwise). Counted as a delayed occurrence (the
/// caller has counted it as checked with `hit` first).
#[inline]
pub fn delay_ms(point: Point) -> u64 {
    if !armed(point) || KIND[point as usize].load(Relaxed) != DELAY {
        return 0;
    }
    let i = point as usize;
    FAILED[i].fetch_add(1, Relaxed);
    ARG[i].load(Relaxed)
}

/// Milliseconds the caller should spin at each of its places for this
/// occurrence of `point` (`spin` mode; 0 otherwise, or not armed). Counts
/// the occurrence as checked and as widened: the caller calls this alone
/// (no `hit`).
#[inline]
pub fn spin_ms(point: Point) -> u64 {
    if !armed(point) || KIND[point as usize].load(Relaxed) != SPIN {
        return 0;
    }
    let i = point as usize;
    COUNT[i].fetch_add(1, Relaxed);
    FAILED[i].fetch_add(1, Relaxed);
    ARG[i].load(Relaxed)
}

/// `failtrace` on the kernel command line (um: `--failtrace`): each
/// injected failure is logged with a backtrace, to find the code that
/// mishandled it (the failure itself may surface much later).
pub fn set_trace(on: bool) {
    TRACE.store(on, Relaxed);
}

/// The kernel: the point, the occurrence and the return addresses
/// (`cargo xtask symbolize` resolves them). Nothing allocates.
#[cfg(not(any(test, host_std)))]
fn report(point: Point, n: u64) {
    struct Backtrace;
    impl core::fmt::Display for Backtrace {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            let mut result = Ok(());
            crate::arch::backtrace::walk(|ret| {
                if result.is_ok() {
                    result = write!(f, " {ret:#x}");
                }
            });
            result
        }
    }
    crate::console::emergency_println(format_args!(
        "failpoint: {} #{n} failed here; backtrace:{Backtrace}",
        point.name()
    ));
}

/// gala-um: std's symbolized backtrace (host code: allocating is fine).
#[cfg(host_std)]
fn report(point: Point, n: u64) {
    crate::host::report_failure(point.name(), n);
}

#[cfg(all(test, metal))]
fn report(_: Point, _: u64) {}

/// `failpoint: heap 4321 checked, 44 failed; ...` for the configured
/// points (what the fault tests look for).
pub struct Summary;

impl core::fmt::Display for Summary {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mask = CONFIGURED.load(Relaxed);
        let mut first = true;
        for p in Point::ALL {
            if mask & (1 << p as u32) == 0 {
                continue;
            }
            let i = p as usize;
            if !first {
                f.write_str("; ")?;
            }
            first = false;
            write!(
                f,
                "{} {} checked, {} {}",
                p.name(),
                COUNT[i].load(Relaxed),
                FAILED[i].load(Relaxed),
                match KIND[i].load(Relaxed) {
                    DELAY => DelayText::Delay(ARG[i].load(Relaxed)),
                    SPIN => DelayText::Spin(ARG[i].load(Relaxed)),
                    _ => DelayText::Failed,
                }
            )?;
        }
        Ok(())
    }
}

/// "failed", "delayed by <n> ms" for a `delay` rule or "spun <n> ms" for
/// a `spin` rule (no allocation).
enum DelayText {
    Failed,
    Delay(u64),
    Spin(u64),
}

impl core::fmt::Display for DelayText {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match *self {
            DelayText::Delay(ms) => write!(f, "delayed by {ms} ms"),
            DelayText::Spin(ms) => write!(f, "spun {ms} ms around prepare"),
            DelayText::Failed => f.write_str("failed"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delay_rules() {
        assert_eq!(parse("disk_io:delay:5").unwrap()[2], Some(Mode::Delay(5)));
        assert_eq!(parse("net_tx:delay:5"), Err(ParseError::UnknownMode));
        assert_eq!(parse("disk_io:delay:20000"), Err(ParseError::BadNumber));
        assert!(!decide(Mode::Delay(5), Point::DiskIo, 1, 0));
    }

    #[test]
    fn spin_rules() {
        let c = parse("unix_wait:spin:30").unwrap();
        assert_eq!(c[Point::UnixWait as usize], Some(Mode::Spin(30)));
        assert_eq!(parse("disk_io:spin:30"), Err(ParseError::UnknownMode));
        assert_eq!(parse("unix_wait:every:3"), Err(ParseError::UnknownMode));
        assert_eq!(parse("unix_wait:delay:3"), Err(ParseError::UnknownMode));
        let c = parse("serial_gone:delay:300").unwrap();
        assert_eq!(c[Point::SerialGone as usize], Some(Mode::Delay(300)));
        assert_eq!(parse("serial_gone:every:2"), Err(ParseError::UnknownMode));
        assert_eq!(parse("unix_wait:spin:0"), Err(ParseError::BadNumber));
        assert_eq!(parse("unix_wait:spin:1001"), Err(ParseError::BadNumber));
        assert!(!decide(Mode::Spin(5), Point::UnixWait, 1, 0));
    }

    #[test]
    fn parses_rules() {
        let c = parse("heap:every:97").unwrap();
        assert_eq!(c[Point::Heap as usize], Some(Mode::Every(97)));
        assert_eq!(c[Point::Frame as usize], None);
        let c = parse("heap:nth:1234,frame:random:5,disk_io:every:1,net_tx:nth:2").unwrap();
        assert_eq!(c[0], Some(Mode::Nth(1234)));
        assert_eq!(c[1], Some(Mode::Random(5)));
        assert_eq!(c[2], Some(Mode::Every(1)));
        assert_eq!(c[3], Some(Mode::Nth(2)));
        // The last rule for a point wins; empty parts are ignored.
        let c = parse("heap:every:3,,heap:nth:7,").unwrap();
        assert_eq!(c[0], Some(Mode::Nth(7)));
        assert_eq!(parse("").unwrap(), [None; POINTS]);
        assert_eq!(parse("frame:random:1000").unwrap()[1], Some(Mode::Random(1000)));
        assert_eq!(parse("frame:random:0").unwrap()[1], Some(Mode::Random(0)));
    }

    #[test]
    fn rejects_bad_rules() {
        assert_eq!(parse("heap"), Err(ParseError::Syntax));
        assert_eq!(parse("heap:every"), Err(ParseError::Syntax));
        assert_eq!(parse("heap:every:1:2"), Err(ParseError::Syntax));
        assert_eq!(parse("disk:every:1"), Err(ParseError::UnknownPoint));
        assert_eq!(parse("heap:sometimes:1"), Err(ParseError::UnknownMode));
        assert_eq!(parse("heap:every:0"), Err(ParseError::BadNumber));
        assert_eq!(parse("heap:nth:0"), Err(ParseError::BadNumber));
        assert_eq!(parse("heap:random:1001"), Err(ParseError::BadNumber));
        assert_eq!(parse("heap:every:x"), Err(ParseError::BadNumber));
        assert_eq!(parse("heap:every:-1"), Err(ParseError::BadNumber));
        assert_eq!(configure_from("heap:every:2", Some("x")), Err(ParseError::BadNumber));
    }

    #[test]
    fn every_and_nth() {
        let fails =
            |mode| (1..=12).filter(|&n| decide(mode, Point::Heap, n, 0)).collect::<Vec<_>>();
        assert_eq!(fails(Mode::Every(4)), [4, 8, 12]);
        assert_eq!(fails(Mode::Every(1)).len(), 12);
        assert_eq!(fails(Mode::Nth(5)), [5]);
        assert_eq!(fails(Mode::Nth(13)), [] as [u64; 0]);
    }

    #[test]
    fn random_repeats_from_its_seed() {
        let run = |seed, point| {
            (1..=10_000).filter(|&n| decide(Mode::Random(50), point, n, seed)).collect::<Vec<_>>()
        };
        let a = run(7, Point::Heap);
        assert_eq!(a, run(7, Point::Heap), "same seed, same failures");
        assert_ne!(a, run(8, Point::Heap), "another seed, other failures");
        assert_ne!(a, run(7, Point::Frame), "points are independent");
        // About 5%.
        assert!((400..600).contains(&a.len()), "{} of 10000", a.len());
        assert!((1..=1000).all(|n| !decide(Mode::Random(0), Point::Heap, n, 1)));
        assert!((1..=1000).all(|n| decide(Mode::Random(1000), Point::Heap, n, 1)));
    }

    #[test]
    fn counts_only_while_armed() {
        // heap and disk_io: no other host test reaches those checks (the
        // host tests' allocator is std's; disk tests stop before I/O).
        configure_from("heap:every:3,disk_io:nth:2,unix_wait:spin:7,power_cut:nth:5", Some("1"))
            .unwrap();
        assert!(configured());
        // Not armed: nothing fails, nothing counted.
        assert!((0..10).all(|_| !hit(Point::Heap)));
        arm();
        let heap: Vec<bool> = (0..7).map(|_| hit(Point::Heap)).collect();
        assert_eq!(heap, [false, false, true, false, false, true, false]);
        assert!(!hit(Point::DiskIo));
        assert!(hit(Point::DiskIo));
        assert!(!hit(Point::DiskIo));
        assert_eq!(spin_ms(Point::UnixWait), 7);
        assert_eq!(spin_ms(Point::DiskIo), 0, "not a spin rule");
        // A step's own number decides, whatever came before.
        assert!(!hit_at(Point::PowerCut, 6));
        assert!(hit_at(Point::PowerCut, 5));
        assert!(!hit_at(Point::PowerCut, 4));
        // No rule: never fails.
        assert!(!armed(Point::Frame));
        disarm();
        assert!(!hit(Point::Heap));
        assert_eq!(spin_ms(Point::UnixWait), 0, "not armed");
        assert!(!hit_at(Point::PowerCut, 5), "not armed");
        let mut s = String::new();
        core::fmt::write(&mut s, format_args!("{Summary}")).unwrap();
        assert_eq!(
            s,
            "heap 7 checked, 2 failed; disk_io 3 checked, 1 failed; \
             unix_wait 1 checked, 1 spun 7 ms around prepare; power_cut 3 checked, 1 failed"
        );
        configure(&[None; POINTS], 0);
        assert!(!configured());
    }
}
