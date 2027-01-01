//! The commit charge (ROADMAP R6, ARCHITECTURE "Commit charge"): committed
//! private memory is charged to its process, to the process's jobs and to
//! the system, and a commit that would go over a limit fails with
//! STATUS_COMMITMENT_LIMIT instead of the machine running out of frames
//! later (when a fault on committed memory finds none, every program
//! suffers, not the one using too much).
//!
//! The VAD counts each process's committed MEM_PRIVATE pages exactly
//! (`Vad::private_commit`); `Process::commit` is what was charged for them.
//! `try_charge` checks and charges a new commit before the VAD takes it;
//! `sync` brings the charge back in line with the VAD after any change
//! (a failed commit, a decommit, a release, commits the kernel makes
//! itself for stacks and TEBs, which are charged without a limit); `ended`
//! gives a finished process's charge back.
//!
//! Limits: the system's commit limit is the machine's memory plus the
//! page file (which grows when a commit would pass it, `vm::allocate`),
//! each job's per-process limit (JOB_OBJECT_LIMIT_PROCESS_MEMORY) and its
//! job-wide one (JOB_OBJECT_LIMIT_JOB_MEMORY): nt::job keeps the jobs'
//! part. Lock order: the VAD, then the process's job pointer, then one
//! job's state at a time.

use core::sync::atomic::{AtomicU64, Ordering};

use super::job;
use super::platform;
use super::process::Process;
use super::status::NtStatus;

/// Pages charged in the whole system, and the most ever.
static COMMITTED: AtomicU64 = AtomicU64::new(0);
static PEAK: AtomicU64 = AtomicU64::new(0);

/// The system's commit limit, in pages: memory plus the page file
/// (`nt::pagefile`; none: memory).
pub fn limit() -> u64 {
    platform::frame_stats().1 + super::pagefile::pages()
}

/// Pages charged now, and the most ever.
pub fn committed() -> (u64, u64) {
    (COMMITTED.load(Ordering::Relaxed), PEAK.load(Ordering::Relaxed))
}

/// Charges `pages` more to `process`, its jobs and the system, or fails
/// with STATUS_COMMITMENT_LIMIT if that would exceed a limit. The caller
/// holds the process's VAD lock (one change of a process's charge at a
/// time).
pub fn try_charge(process: &Process, pages: u64) -> Result<(), NtStatus> {
    if pages == 0 || process.commit_ended.load(Ordering::Relaxed) {
        return Ok(());
    }
    let own = process.commit.load(Ordering::Relaxed) + pages;
    // The system first: one atomic step, so concurrent commits in
    // different processes cannot both slip under the limit.
    let limit = limit();
    COMMITTED
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |c| {
            (c + pages <= limit).then_some(c + pages)
        })
        .map_err(|_| NtStatus::COMMITMENT_LIMIT)?;
    if let Err(e) = job::charge(process, pages, own, true) {
        COMMITTED.fetch_sub(pages, Ordering::Relaxed);
        return Err(e);
    }
    PEAK.fetch_max(COMMITTED.load(Ordering::Relaxed), Ordering::Relaxed);
    process.commit.store(own, Ordering::Relaxed);
    process.commit_peak.fetch_max(own, Ordering::Relaxed);
    Ok(())
}

/// Brings `process`'s charge to `pages` (its VAD's private commit) with no
/// limit checked. The caller holds the VAD lock.
pub fn sync(process: &Process, pages: u64) {
    if process.commit_ended.load(Ordering::Relaxed) {
        return;
    }
    let charged = process.commit.load(Ordering::Relaxed);
    if pages > charged {
        let more = pages - charged;
        PEAK.fetch_max(COMMITTED.fetch_add(more, Ordering::Relaxed) + more, Ordering::Relaxed);
        let _ = job::charge(process, more, pages, false);
    } else if pages < charged {
        let less = charged - pages;
        COMMITTED.fetch_sub(less, Ordering::Relaxed);
        job::uncharge(process, less);
    }
    process.commit.store(pages, Ordering::Relaxed);
    process.commit_peak.fetch_max(pages, Ordering::Relaxed);
}

/// A process has ended: its charge goes back (its memory is freed when the
/// last reference to it goes, soon after).
pub fn ended(process: &Process) {
    let _vad = process.vad.lock();
    process.commit_ended.store(true, Ordering::Relaxed);
    let pages = process.commit.swap(0, Ordering::Relaxed);
    COMMITTED.fetch_sub(pages, Ordering::Relaxed);
    job::uncharge(process, pages);
}
