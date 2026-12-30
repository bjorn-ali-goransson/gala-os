//! Always-on counters of where the NT layer spends time: system calls by
//! service (waits apart: their time is mostly sleeping), user faults by
//! what they came to, and process creation. Two clock reads per event;
//! printed at the end of a run (`nt: ...`), so a run can be broken down
//! without the event stream (whose own cost, one debug-port write per
//! event, changes what it measures).

use super::platform;
use super::syscalls::{SERVICES, service_at};
use crate::counters::Counters;

/// Each service's calls and their nanoseconds, by its place in the
/// dispatcher's table; one more for the numbers no service has.
static CALLS: Counters<{ SERVICES + 1 }> = Counters::new();
static FAULTS: Counters<{ FAULT_KINDS.len() }> = Counters::new();
static PROCESSES: Counters<1> = Counters::new();

/// Counts a call of the service at `index` (None: an unknown one) that
/// took `ns`.
#[inline]
pub fn called(index: Option<usize>, ns: u64) {
    CALLS.add(index.unwrap_or(SERVICES), ns);
}

/// Counts a process made in `ns`.
pub fn spawned(ns: u64) {
    PROCESSES.add(0, ns);
}

/// What a user fault came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum FaultKind {
    /// A new page of zeroes: private memory's first touch.
    Zero,
    /// A section's page mapped: an image's, a file's, shared memory's.
    Section,
    /// A copy made of a page about to be written.
    Copy,
    /// The page was there: another processor's fault mapped it first, or
    /// its access was brought up to date.
    There,
    /// Read back from the page file.
    PagedIn,
    /// A guard page: a stack grew, or the program was told.
    Guard,
    /// Not allowed: the program gets an access violation.
    Refused,
}

const FAULT_KINDS: [(FaultKind, &str); 7] = [
    (FaultKind::Zero, "zeroed"),
    (FaultKind::Section, "of sections"),
    (FaultKind::Copy, "copied at a write"),
    (FaultKind::There, "there already"),
    (FaultKind::PagedIn, "read back"),
    (FaultKind::Guard, "guards"),
    (FaultKind::Refused, "refused"),
];

/// Counts a fault resolved (or refused) in `ns`.
pub fn faulted(kind: FaultKind, ns: u64) {
    FAULTS.add(kind as usize, ns);
}

/// Pages mapped with a section's page a fault was at (`section::resident`).
static AROUND: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Counts `pages` mapped around a faulted one.
pub fn mapped_around(pages: u64) {
    AROUND.fetch_add(pages, core::sync::atomic::Ordering::Relaxed);
}

/// Whether service `name` mostly sleeps (its time is waiting, not work).
pub const fn is_wait(name: &str) -> bool {
    // By hand, to run at build time (`syscalls`' WAITS).
    const fn starts(name: &str, with: &str) -> bool {
        let (name, with) = (name.as_bytes(), with.as_bytes());
        let mut i = 0;
        while i < with.len() {
            if i == name.len() || name[i] != with[i] {
                return false;
            }
            i += 1;
        }
        true
    }
    // NtRemoveIoCompletion and NtRemoveIoCompletionEx.
    starts(name, "NtWait")
        || starts(name, "NtDelayExecution")
        || starts(name, "NtRemoveIoCompletion")
}

/// (events, milliseconds) of `counts` summed.
fn sum(counts: impl Iterator<Item = (u64, u64)>) -> (u64, u64) {
    let (count, ns) = counts.fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1));
    (count, ns / 1_000_000)
}

/// One line for the end of a run (`info!("nt: {}", Summary)`).
pub struct Summary;

impl core::fmt::Display for Summary {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let of = |wait: bool| {
            sum((0..=SERVICES)
                .filter(|&i| service_at(i).is_some_and(is_wait) == wait)
                .map(|i| CALLS.get(i)))
        };
        let ((calls, calls_ms), (waits, waits_ms)) = (of(false), of(true));
        let (faults, faults_ms) = sum((0..FAULT_KINDS.len()).map(|i| FAULTS.get(i)));
        let (spawns, spawns_ms) = sum([PROCESSES.get(0)].into_iter());
        write!(
            out,
            "{calls} system calls in {calls_ms} ms (and {waits} waits, {waits_ms} ms), \
             {faults} user faults in {faults_ms} ms, {spawns} processes created in {spawns_ms} ms"
        )
    }
}

/// The services that took longest, waits left out, and the faults by kind
/// (`info!("nt: {}", Breakdown)`): where to look first.
pub struct Breakdown;

/// Services `Breakdown` names.
const BUSIEST: usize = 14;

impl core::fmt::Display for Breakdown {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.write_str("services by time:")?;
        // The largest left, `BUSIEST` times: no sorting of a table that
        // would sit on the stack.
        let mut below = (u64::MAX, usize::MAX);
        for shown in 0..BUSIEST {
            let next = (0..=SERVICES)
                .filter(|&i| !service_at(i).is_some_and(is_wait))
                .map(|i| (CALLS.get(i).1, i))
                .filter(|&row| row < below && row.0 != 0)
                .max();
            let Some((ns, i)) = next else { break };
            below = (ns, i);
            write!(
                out,
                "{} {} {} in {}.{} ms",
                if shown == 0 { "" } else { "," },
                service_at(i).unwrap_or("unknown services"),
                CALLS.get(i).0,
                ns / 1_000_000,
                ns / 100_000 % 10
            )?;
        }
        out.write_str("; faults:")?;
        for (i, (_, name)) in FAULT_KINDS.iter().enumerate() {
            let (count, ns) = FAULTS.get(i);
            let comma = if i == 0 { "" } else { "," };
            write!(out, "{comma} {count} {name} in {}.{} ms", ns / 1_000_000, ns / 100_000 % 10)?;
        }
        let around = AROUND.load(core::sync::atomic::Ordering::Relaxed);
        write!(out, "; {around} pages mapped with a section's before a fault of their own")?;
        Ok(())
    }
}

/// Nanoseconds since `started`.
pub fn since(started: u64) -> u64 {
    platform::monotonic_ns().saturating_sub(started)
}

/// The kernel heap by owner (`heap by owner: ...`): what the registry, the
/// file system and the image cache's layouts hold, from their
/// structures' capacities, and the rest
/// of the heap in use (`in_use`, bytes) as "other" (processes, handles,
/// sections' bookkeeping, buffers, allocator rounding). The lines that
/// print it: the end of a run, the state dump, `persist`'s low-memory
/// warning (OBSERVABILITY "Serial log").
pub struct HeapOwners {
    pub in_use: usize,
    /// None: its lock was held (the state dump does not wait).
    pub registry: Option<super::registry::HeapUse>,
    pub files: Option<crate::fs::ramfs::HeapUse>,
    /// The image cache's layouts: bytes, count.
    pub images: Option<(usize, usize)>,
}

impl HeapOwners {
    /// Measures now (try-locks: safe from the state dump).
    pub fn now(in_use: usize) -> Self {
        Self {
            in_use,
            registry: super::registry::try_heap_use(),
            files: super::file::try_heap_use(),
            images: super::section::try_image_heap(),
        }
    }
}

impl core::fmt::Display for HeapOwners {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut known = 0;
        match self.registry {
            Some(r) => {
                known += r.bytes;
                write!(
                    out,
                    "registry {} KiB ({} keys, {} values, {} KiB of value data)",
                    r.bytes / 1024,
                    r.keys,
                    r.values,
                    r.data / 1024
                )?;
            }
            None => out.write_str("registry (lock held)")?,
        }
        match self.files {
            Some(f) => {
                known += f.tree + f.pages;
                write!(
                    out,
                    ", file tree {} KiB ({} nodes), files' pages {} KiB",
                    f.tree / 1024,
                    f.nodes,
                    f.pages / 1024
                )?;
            }
            None => out.write_str(", files (lock held)")?,
        }
        match self.images {
            Some((bytes, count)) => {
                known += bytes;
                write!(out, ", image layouts {} KiB ({count} images)", bytes / 1024)?;
            }
            None => out.write_str(", image layouts (lock held)")?,
        }
        write!(
            out,
            ", other {} KiB, of {} KiB in use",
            self.in_use.saturating_sub(known) / 1024,
            self.in_use / 1024
        )
    }
}
