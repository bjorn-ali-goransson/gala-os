//! State dumps on request (docs/OBSERVABILITY.md, "State
//! dump"): a boot test that times out used to end with "timed out
//! after 300s" and nothing else. Now xtask first injects an NMI (QEMU's
//! monitor command `nmi`, delivered to every CPU) and waits for the dump;
//! gala-um gets SIGQUIT (xtask sends it at the run's deadline). The
//! dump has two parts:
//!
//! 1. From the NMI itself, which may interrupt any code holding any lock:
//!    each CPU records where it was (rip, kernel backtrace); the first one
//!    in waits for the others, then prints with the lock-free console
//!    (`statedump: cpu N ...`, `statedump: cpu N backtrace: ...` which xtask
//!    symbolizes), which of the main locks are held (a deadlock shows as a
//!    lock held for the whole dump), heap and frame figures, and the
//!    flight recorder. Only atomics and `try_lock` here.
//! 2. From a normal context, which may take locks: the boot thread's wait
//!    for its `run=` program wakes once a second and, when asked, logs every
//!    NT thread (system call, wait object), every process (commit, pool
//!    and handle quotas), every scheduler thread, the ledger and the
//!    statistics, then `statedump: end`. A machine too stuck
//!    for that still has part 1.
//!
//! Cheap when off: nothing runs until an NMI or SIGQUIT arrives.

use core::sync::atomic::{AtomicBool, Ordering};

/// Set when a dump was asked for; the normal-context part takes it.
static REQUESTED: AtomicBool = AtomicBool::new(false);

/// Marks a dump as wanted (from the NMI or a signal handler: one store).
pub fn request() {
    REQUESTED.store(true, Ordering::Release);
}

/// Whether a dump was asked for since the last call (clears it).
pub fn take_request() -> bool {
    REQUESTED.swap(false, Ordering::AcqRel)
}

/// Part 2: everything that needs locks, from a thread that may wait.
pub fn full_dump() {
    info!("statedump: threads (NT, then scheduler), the ledger, the statistics:");
    #[cfg(not(any(test, host_std)))]
    ticks_since_nmi_part();
    #[cfg(metal)]
    if crate::hotswap::swapped() {
        info!("statedump: {}", crate::hotswap::Mark);
    }
    crate::nt::thread::dump();
    // Each process's commit and its pool and handle quotas (nt::quota).
    crate::nt::process::dump();
    #[cfg(metal)]
    crate::sched::dump();
    crate::nt::ledger::dump();
    // Armed registry change notifications and who waits on them.
    crate::nt::regnotify::dump();
    // The socket requests still pending on each endpoint, how long they
    // have waited and whether a thread is serving one: a request that
    // never completes leaves a thread waiting on an event and nothing
    // else (OBSERVABILITY "The state dump").
    crate::nt::afd::dump();
    // The network's interfaces (a card that came or went: ROADMAP WF)
    // and the USB controller's ports and devices.
    crate::net::tcp::dump();
    crate::usb::dump();
    // Each disk's requests on the device and the threads waiting on them.
    crate::disk::dump();
    // The firmware's AML: the namespace, the last errors, the accesses
    // refused (ARCHITECTURE "ACPI in the kernel").
    #[cfg(all(metal, any(target_arch = "x86_64", target_arch = "aarch64")))]
    crate::acpi::dump();
    // The IOMMUs: each unit's state, each domain's device and pages, the
    // faults (the event logs read first).
    crate::iommu::dump();
    // The sound device and each open stream: its process, state and
    // position, underruns (ROADMAP SND).
    crate::sound::dump();
    // C:'s write-back: what is dirty, the syncs by cause, throttling.
    if crate::nt::persist::has_area() {
        info!("statedump: persist: {}", crate::nt::persist::WritebackStats);
    }
    // Linux threads (masks, pending signals, blocked or not), epoll sets
    // and futex waiters (ROADMAP LX).
    crate::lx::dump();
    crate::unix::dump();
    // The Wayland server's clients and their objects (ROADMAP LD).
    crate::wayland::dump();
    // Each session's windows (RS step B2).
    crate::nt::session::dump();
    // Shared textures a Direct3D runtime registered (ROADMAP GPU G2).
    if crate::nt::sharedgpu::any_open() {
        info!("statedump: shared gpu resources: {}", crate::nt::sharedgpu::Summary);
    }
    // Every handle to a GPU object (\Device\Gpu0's opens and exports;
    // the render node's descriptors are the Linux lines').
    crate::nt::gpu::dump();
    // wlanapi's sessions: what each is registered for, what is queued,
    // and whether a notification thread is waiting (ROADMAP WF).
    if crate::nt::wlan::any_open() {
        info!("statedump: wlan: {}", crate::nt::wlan::Summary);
    }
    // The panel's brightness requests (\\.\LCD, ROADMAP HW step 5 (h)).
    crate::nt::lcd::dump();
    // Console sessions and the processes in each; what `gala console
    // attach` swapped (ROADMAP CA).
    info!("statedump: consoles: {}", crate::nt::conhost::Summary);
    info!("statedump: console attachments: {}", crate::nt::conattach::Summary);
    if crate::nt::serial::any() {
        info!("statedump: serial: {}", crate::nt::serial::Summary);
    }
    if crate::nt::kiosk::on() {
        info!("statedump: kiosk: {}", crate::nt::kiosk::Summary);
    }
    // The web platform: its threads' starts on the page's Workers.
    #[cfg(feature = "web")]
    crate::web::dump();
    // gala-um: the host's allocator, no frame figures worth printing.
    #[cfg(metal)]
    {
        let heap = crate::mm::heap::stats();
        stats_line(Some(heap), crate::mm::try_frame_stats());
        info!("statedump: heap by owner: {}", crate::nt::stats::HeapOwners::now(heap.in_use));
        info!("statedump: image pages: {}", crate::nt::section::PageStats);
        info!("statedump: pagefile: {}", crate::nt::pagefile::Summary);
    }
    // What the run armed and what it saw (nt::log_armed_stats): the
    // same argument as the `dump=` files below. A capture armed on a
    // call that never came and one whose filter passed over every call
    // read alike until this line, and the run that most needs to tell
    // them apart is the one cut short -- which is the only kind that
    // reaches this dump instead of the end-of-run step.
    crate::nt::log_armed_stats();
    // The files `dump=` names, last because they are the longest part:
    // the end-of-run step that prints them is never reached by a run cut
    // short, and a program's own log of its start-up is the only account
    // of what it stopped for when the kernel cannot see inside it.
    crate::dump_requested_files();
    info!("statedump: end");
}

/// The heap and frame figures as one line (xtask's triage reads it);
/// `None` for a lock that was held.
pub fn stats_line(heap: Option<crate::mm::heap::HeapStats>, frames: Option<(u64, u64, u64)>) {
    struct Line(Option<crate::mm::heap::HeapStats>, Option<(u64, u64, u64)>);
    impl core::fmt::Display for Line {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            match self.0 {
                Some(h) => write!(
                    f,
                    "statedump: heap {} KiB in use (peak {} KiB, {} large pages, {} slab pages)",
                    h.in_use / 1024,
                    h.peak_in_use / 1024,
                    h.large_pages,
                    h.slab_pages
                )?,
                None => f.write_str("statedump: heap (lock held)")?,
            }
            match self.1 {
                Some((free, total, low)) => {
                    write!(f, "; frames free {free} of {total} (fewest free {low})")
                }
                None => f.write_str("; frames (lock held)"),
            }
        }
    }
    crate::console::emergency_line(format_args!("{}", Line(heap, frames)));
    match crate::mm::try_frame_uses() {
        Some(uses) => crate::console::emergency_line(format_args!(
            "statedump: frames in use by {}",
            crate::mm::FrameUses(uses)
        )),
        None => {
            crate::console::emergency_line(format_args!("statedump: frames by use (lock held)"))
        }
    }
}

#[cfg(not(any(test, host_std)))]
pub use nmi::{init, on_nmi, ticks_since_nmi_part, trace_cpu, traced};

#[cfg(not(any(test, host_std)))]
mod nmi {
    use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};

    use crate::arch::interrupts::{CpuMode, TrapFrame};
    use crate::arch::smp::MAX_CPUS;
    use crate::console::{emergency_line, emergency_println};

    /// Return addresses kept per CPU.
    const FRAMES: usize = 24;
    const NS: u64 = 1_000_000_000;

    /// What each CPU was doing when the NMI came: the instruction and
    /// stack pointers, the mode (`CpuMode` as a number), then the return
    /// addresses of a kernel backtrace (0 ends them).
    struct Snapshot {
        ip: AtomicU64,
        sp: AtomicU64,
        mode: AtomicU8,
        frames: [AtomicU64; FRAMES],
    }

    static SNAPSHOTS: [Snapshot; MAX_CPUS] = [const {
        Snapshot {
            ip: AtomicU64::new(0),
            sp: AtomicU64::new(0),
            mode: AtomicU8::new(0),
            frames: [const { AtomicU64::new(0) }; FRAMES],
        }
    }; MAX_CPUS];
    /// CPUs that recorded their snapshot for this dump.
    static ANSWERED: AtomicU64 = AtomicU64::new(0);
    /// 1 while a CPU prints the dump.
    static DUMPING: AtomicU64 = AtomicU64::new(0);
    /// When (ns) the last dump ended: an NMI just after it is a slow CPU's
    /// part of the same request, not a new one.
    static LAST_END: AtomicU64 = AtomicU64::new(0);
    /// Each CPU's timer interrupts when the last NMI part ended
    /// (`ticks_since_nmi_part`).
    static BEATS_AT_END: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
    /// CPUs asked for their own backtrace only (`trace_cpu`), not a dump.
    static TRACE_ONLY: AtomicU64 = AtomicU64::new(0);
    /// CPUs that have printed such a backtrace since boot (`traced`).
    static TRACED: AtomicU64 = AtomicU64::new(0);

    /// Whether CPU `cpu` has printed the backtrace the hang watchdog asked
    /// of it (`hangtest`'s CPU spins until it has: the report is whole).
    pub fn traced(cpu: usize) -> bool {
        TRACED.load(Ordering::Acquire) & (1 << cpu) != 0
    }

    /// Asks CPU `cpu` (by NMI, which reaches it with interrupts off) to
    /// print where it is: the hang watchdog's stuck CPU.
    pub fn trace_cpu(cpu: usize) {
        let Some((_, hw_id)) = crate::arch::smp::online_cpus().find(|&(i, _)| i as usize == cpu)
        else {
            return;
        };
        TRACE_ONLY.fetch_or(1 << cpu, Ordering::AcqRel);
        crate::arch::smp::send_nmi(hw_id);
    }

    /// Installs the NMI handler (once the per-CPU data and the clock are
    /// set up).
    pub fn init() {
        crate::arch::interrupts::set_nmi_handler(on_nmi);
    }

    /// This CPU's index (the arch NMI entry made GS the kernel's).
    fn me() -> usize {
        crate::arch::percpu::cpu_index() as usize
    }

    pub fn on_nmi(frame: &TrapFrame) {
        // Another CPU writing a hot swap's kernel entries (SN step 1e):
        // nothing runs here until they are whole.
        crate::hotswap::wait_while_patching();
        // A profiler sample (asked by another CPU's tick) is no dump
        // request. (A dump NMI that arrives while one is pending merges
        // with it: that CPU then misses the dump, which waits for it at
        // most half a second.)
        if crate::time::on_sample_nmi(frame) {
            return;
        }
        let cpu = me();
        let Some(snap) = SNAPSHOTS.get(cpu) else { return };
        // A hot swap asked for at a resumed machine's first instruction
        // (ROADMAP SN step 1d): no dump request (the watchdog's
        // backtrace requests are not looked at).
        let traced = TRACE_ONLY.load(Ordering::Acquire) & (1 << cpu) != 0;
        if !traced && crate::hotswap::on_nmi(frame.from_user_mode()) {
            return;
        }
        snap.ip.store(frame.ip(), Ordering::Relaxed);
        snap.sp.store(frame.sp(), Ordering::Relaxed);
        snap.mode.store(frame.mode() as u8, Ordering::Relaxed);
        let mut n = 0;
        if !frame.from_user_mode() {
            crate::arch::backtrace::walk_trap(frame, |ret| {
                if n < FRAMES {
                    snap.frames[n].store(ret, Ordering::Relaxed);
                    n += 1;
                }
            });
        }
        if n < FRAMES {
            snap.frames[n].store(0, Ordering::Relaxed);
        }
        if TRACE_ONLY.fetch_and(!(1 << cpu), Ordering::AcqRel) & (1 << cpu) != 0 {
            print_cpu("watchdog: CPU", cpu, snap);
            TRACED.fetch_or(1 << cpu, Ordering::AcqRel);
            return;
        }
        ANSWERED.fetch_or(1 << cpu, Ordering::AcqRel);
        let now = crate::time::raw_monotonic_ns();
        let last = LAST_END.load(Ordering::Relaxed);
        if last != 0 && now.saturating_sub(last) < 2 * NS {
            return;
        }
        if DUMPING.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Relaxed).is_err() {
            return;
        }
        // This CPU prints. The others' NMIs arrive at about the same time:
        // wait (at most half a second) until every online CPU has answered.
        let online = crate::arch::smp::online_mask();
        let start = crate::time::raw_monotonic_ns();
        while ANSWERED.load(Ordering::Acquire) & online != online
            && crate::time::raw_monotonic_ns().saturating_sub(start) < NS / 2
        {
            core::hint::spin_loop();
        }
        let answered = ANSWERED.swap(0, Ordering::AcqRel);
        print(cpu, answered, online);
        for (i, beats) in BEATS_AT_END.iter().enumerate() {
            beats.store(crate::flight::heartbeat(i), Ordering::Relaxed);
        }
        LAST_END.store(crate::time::raw_monotonic_ns().max(1), Ordering::Relaxed);
        DUMPING.store(0, Ordering::Release);
        super::request();
    }

    /// Whether every online CPU took timer interrupts after the last NMI
    /// part (waiting until 20 ms have passed since it): an NMI must leave
    /// the interrupted code's interrupt mask as it found it, and one that
    /// left it off stops the CPU's ticks for good when it interrupted
    /// user mode (aarch64's mask is the GIC's priority mask, which the
    /// exception return does not restore). Says which CPU did not.
    pub fn ticks_since_nmi_part() {
        let end = LAST_END.load(Ordering::Relaxed);
        if end == 0 {
            return;
        }
        while crate::time::raw_monotonic_ns().saturating_sub(end) < 20_000_000 {
            core::hint::spin_loop();
        }
        let ms = crate::time::raw_monotonic_ns().saturating_sub(end) / 1_000_000;
        let mut stopped = 0u64;
        for (cpu, _) in crate::arch::smp::online_cpus() {
            let cpu = cpu as usize;
            let Some(then) = BEATS_AT_END.get(cpu) else { continue };
            if crate::flight::heartbeat(cpu) == then.load(Ordering::Relaxed) {
                stopped |= 1 << cpu;
                warn!(
                    "statedump: CPU {cpu} took no timer interrupt in the {ms} ms since the NMI \
                     part (its interrupt mask left off by the NMI?)"
                );
            }
        }
        if stopped == 0 {
            info!("statedump: every CPU took timer interrupts since the NMI part ({ms} ms)");
        }
    }

    /// One CPU's snapshot: `<prefix> N user|kernel rip .. rsp ..` (aarch64:
    /// `pc .. sp ..`, `interrupts::IP_NAME`), then
    /// `<prefix> N backtrace: ..` for kernel code (xtask symbolizes it).
    fn print_cpu(prefix: &str, cpu: usize, snap: &Snapshot) {
        let rip = snap.ip.load(Ordering::Relaxed);
        // 32-bit code (a WOW64 thread): its eip and esp.
        let mode = CpuMode::from_u8(snap.mode.load(Ordering::Relaxed));
        emergency_line(format_args!(
            "{prefix} {cpu} {} {} {rip:#x} {} {:#x}",
            mode.name(),
            crate::arch::interrupts::IP_NAME,
            crate::arch::interrupts::SP_NAME,
            snap.sp.load(Ordering::Relaxed)
        ));
        if mode != CpuMode::Kernel {
            return;
        }
        // As a panic's (rip first).
        struct Trace<'a>(u64, &'a Snapshot);
        impl core::fmt::Display for Trace<'_> {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, " {:#x}", self.0)?;
                for ret in self.1.frames.iter().map(|r| r.load(Ordering::Relaxed)) {
                    if ret == 0 {
                        break;
                    }
                    write!(f, " {ret:#x}")?;
                }
                Ok(())
            }
        }
        emergency_line(format_args!("{prefix} {cpu} backtrace:{}", Trace(rip, snap)));
    }

    fn print(me: usize, answered: u64, online: u64) {
        emergency_println(format_args!(
            "statedump: begin (NMI on CPU {me}; CPUs answered {answered:#x} of online {online:#x}; \
             now {} ms since boot)",
            crate::time::raw_monotonic_ns() / 1_000_000
        ));
        for (cpu, snap) in SNAPSHOTS.iter().enumerate().filter(|(c, _)| answered & (1 << c) != 0) {
            print_cpu("statedump: cpu", cpu, snap);
        }
        for cpu in (0..MAX_CPUS).filter(|c| online & !answered & (1 << c) != 0) {
            emergency_line(format_args!(
                "statedump: cpu {cpu} did not answer the NMI within half a second"
            ));
        }
        // A lock another CPU still holds after 100 ms of trying is
        // probably what everything waits for: those CPUs went on after
        // their snapshot, so one that was going to let go has let go.
        // A lock this CPU holds is a different report altogether. What
        // would release it is the code this NMI interrupted, so no
        // amount of waiting takes it: the budget goes on learning
        // nothing, and the lock is then named the way a stuck kernel is
        // named. CPU 0 idle in the scheduler's own critical section,
        // scanning for work, is the common way in. Ask the lock who
        // holds it and say so instead.
        enum Lock {
            Free,
            Interrupted(usize),
            Stuck,
        }
        impl core::fmt::Display for Lock {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                match self {
                    Lock::Free => f.write_str("free"),
                    Lock::Interrupted(cpu) => {
                        write!(f, "held by cpu {cpu}, which this NMI interrupted")
                    }
                    Lock::Stuck => f.write_str("HELD"),
                }
            }
        }
        let held = |try_it: &dyn Fn() -> bool, owner: &dyn Fn() -> Option<u32>| {
            if owner().is_some_and(|cpu| cpu as usize == me) {
                return Lock::Interrupted(me);
            }
            let start = crate::time::raw_monotonic_ns();
            loop {
                if try_it() {
                    return Lock::Free;
                }
                if crate::time::raw_monotonic_ns().saturating_sub(start) > NS / 10 {
                    return Lock::Stuck;
                }
                core::hint::spin_loop();
            }
        };
        let sched = held(
            &|| {
                crate::sched::try_cpu_threads(|cpu, id, name, state| {
                    emergency_line(format_args!(
                        "statedump: cpu {cpu} runs thread {id} ({name}) {state}"
                    ));
                })
            },
            &crate::sched::lock_owner,
        );
        let heap = held(&|| crate::mm::heap::try_stats().is_some(), &crate::mm::heap::lock_owner);
        let frames = held(&|| crate::mm::try_frame_stats().is_some(), &crate::mm::frame_lock_owner);
        let console = held(&|| crate::arch::serial::COM1.try_lock_untracked().is_some(), &|| {
            crate::arch::serial::COM1.owner_cpu()
        });
        emergency_line(format_args!(
            "statedump: locks: scheduler {sched}, heap {heap}, frames {frames}, console {console}"
        ));
        super::stats_line(crate::mm::heap::try_stats(), crate::mm::try_frame_stats());
        crate::flight::dump(u64::MAX, 64, emergency_line);
        emergency_line(format_args!(
            "statedump: NMI part done; the threads follow from the boot thread if it still runs"
        ));
    }
}

/// Host builds: no NMIs.
#[cfg(any(test, host_std))]
pub fn init() {}

#[cfg(any(test, host_std))]
pub fn traced(_cpu: usize) -> bool {
    false
}
