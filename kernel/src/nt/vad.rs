//! Virtual address descriptors: the reservations of a process's user
//! address space and the commit state/protection of every page in them.
//!
//! Pure bookkeeping (host-tested). Page tables are updated by the caller
//! (`nt::vm`); frames are attached lazily on first access.
//!
//! Semantics follow Microsoft's documentation of NtAllocateVirtualMemory,
//! NtFreeVirtualMemory, NtProtectVirtualMemory and NtQueryVirtualMemory.

use alloc::vec::Vec;

use super::status::NtStatus;
use crate::mm::heap::{AllocError, TryVec};

pub const PAGE: u64 = 4096;
/// Reservations start on 64 KiB boundaries.
pub const ALLOCATION_GRANULARITY: u64 = 0x1_0000;
/// Lowest and (exclusive) highest addresses available to user allocations.
pub const USER_MIN: u64 = 0x1_0000;
pub const USER_MAX: u64 = 0x7fff_ffff_0000;

// Page protection constants (winnt.h).
pub const PAGE_NOACCESS: u32 = 0x01;
pub const PAGE_READONLY: u32 = 0x02;
pub const PAGE_READWRITE: u32 = 0x04;
pub const PAGE_WRITECOPY: u32 = 0x08;
pub const PAGE_EXECUTE: u32 = 0x10;
pub const PAGE_EXECUTE_READ: u32 = 0x20;
pub const PAGE_EXECUTE_READWRITE: u32 = 0x40;
pub const PAGE_EXECUTE_WRITECOPY: u32 = 0x80;
pub const PAGE_GUARD: u32 = 0x100;
pub const PAGE_NOCACHE: u32 = 0x200;
pub const PAGE_WRITECOMBINE: u32 = 0x400;

// Region states and types (winnt.h).
pub const MEM_COMMIT: u32 = 0x1000;
pub const MEM_RESERVE: u32 = 0x2000;
pub const MEM_FREE: u32 = 0x1_0000;
pub const MEM_PRIVATE: u32 = 0x2_0000;
pub const MEM_MAPPED: u32 = 0x4_0000;
pub const MEM_IMAGE: u32 = 0x100_0000;

/// Access rights implied by a protection value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Access {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

/// Validates a protection value (exactly one base protection, optional
/// modifier) and returns the access it grants.
pub fn access_of(protect: u32) -> Result<Access, NtStatus> {
    let base = protect & 0xff;
    let modifiers = protect & !0xff;
    if !base.is_power_of_two() || modifiers & !(PAGE_GUARD | PAGE_NOCACHE | PAGE_WRITECOMBINE) != 0
    {
        return Err(NtStatus::INVALID_PAGE_PROTECTION);
    }
    // PAGE_NOCACHE and PAGE_WRITECOMBINE go neither together nor with
    // PAGE_GUARD (Memory Protection Constants).
    let cache = modifiers & (PAGE_NOCACHE | PAGE_WRITECOMBINE);
    if cache == PAGE_NOCACHE | PAGE_WRITECOMBINE || (cache != 0 && modifiers & PAGE_GUARD != 0) {
        return Err(NtStatus::INVALID_PAGE_PROTECTION);
    }
    let (read, write, execute) = match base {
        PAGE_NOACCESS => (false, false, false),
        PAGE_READONLY => (true, false, false),
        PAGE_READWRITE | PAGE_WRITECOPY => (true, true, false),
        PAGE_EXECUTE => (false, false, true),
        PAGE_EXECUTE_READ => (true, false, true),
        _ => (true, true, true), // EXECUTE_READWRITE, EXECUTE_WRITECOPY
    };
    if base == PAGE_NOACCESS && modifiers != 0 {
        return Err(NtStatus::INVALID_PAGE_PROTECTION);
    }
    Ok(Access { read, write, execute })
}

/// What protection `protect` does to the pages of a section it is given
/// to a view of: a copy-on-write one only reads them, its writes go to
/// copies.
pub fn section_access(protect: u32) -> Result<Access, NtStatus> {
    let a = access_of(protect)?;
    let copy = matches!(protect & 0xff, PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY);
    Ok(Access { write: a.write && !copy, ..a })
}

/// Whether `new` does no more to a section's pages than `max` does
/// (`section_access`; else STATUS_SECTION_PROTECTION): the rule between a
/// section's protection and its views', and between a view's and what its
/// pages are changed to. So what may be read may be copied on write, and
/// PAGE_EXECUTE does not include reading (Windows 11's whole table:
/// section_test).
pub fn within(max: u32, new: u32) -> Result<(), NtStatus> {
    let (have, want) = (section_access(max)?, section_access(new)?);
    if (want.read && !have.read) || (want.write && !have.write) || (want.execute && !have.execute) {
        return Err(NtStatus::SECTION_PROTECTION);
    }
    Ok(())
}

/// The protection a page of a view (MEM_MAPPED or MEM_IMAGE) gets when
/// `new` is asked of it (NtProtectVirtualMemory, MEM_COMMIT), given the
/// most its view allows, `max`: the protection the view was mapped with
/// (an image's is PAGE_EXECUTE_WRITECOPY), itself within the section's
/// and the handle's (`section::map_view`). VirtualProtect: for mapped
/// views the new protection "must be compatible with the access
/// protection specified when the view was mapped".
///
/// - Access beyond `max`'s is STATUS_SECTION_PROTECTION (`within`): a
///   read-only view never writes to the section, a view mapped without
///   execute never executes.
/// - Write asked of an image's pages (`image`) is copy-on-write: the
///   write gives the view a private copy, never the section's shared
///   frame (Windows turns read/write on an image's pages into
///   copy-on-write). A data view mapped PAGE_WRITECOPY refuses
///   read/write (cow_test).
/// - Caching modifiers are refused (STATUS_INVALID_PAGE_PROTECTION):
///   PAGE_NOCACHE "can be used only when allocating private memory",
///   and a section's frames, which other views and the kernel map
///   write-back, must not be mapped with another memory type.
///
/// Invariant: no user call makes a frame writable through a view unless
/// the view's maximum allows writing to that frame (a shared one) or the
/// write is a private copy. Every NT change of a view page's protection
/// goes through here (`vm::protect`, `vm::allocate`); a copy-on-write
/// fault's PAGE_READWRITE is set on a page already made private.
pub fn view_protection(max: u32, new: u32, image: bool) -> Result<u32, NtStatus> {
    access_of(new)?;
    if new & (PAGE_NOCACHE | PAGE_WRITECOMBINE) != 0 {
        return Err(NtStatus::INVALID_PAGE_PROTECTION);
    }
    let base = match new & 0xff {
        PAGE_READWRITE if image => PAGE_WRITECOPY,
        PAGE_EXECUTE_READWRITE if image => PAGE_EXECUTE_WRITECOPY,
        other => other,
    };
    let new = (new & !0xff) | base;
    within(max, new)?;
    Ok(new)
}

/// A page as `Vad::at` finds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct At {
    pub state: PageState,
    /// Its reservation's kind (`MEM_PRIVATE`, `MEM_MAPPED`, `MEM_IMAGE`).
    pub kind: u32,
    /// The addresses of the pages around it in the same state, its own
    /// among them.
    pub run: core::ops::Range<u64>,
}

/// State of a run of pages inside an allocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageState {
    pub committed: bool,
    /// Protection if committed (0 if only reserved).
    pub protect: u32,
}

const RESERVED: PageState = PageState { committed: false, protect: 0 };

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Run {
    /// First page (relative to the allocation base) and page count.
    start: u64,
    pages: u64,
    state: PageState,
}

#[derive(Debug)]
struct Allocation {
    base: u64,
    pages: u64,
    kind: u32,
    alloc_protect: u32,
    /// Sorted, contiguous, covering `0..pages`, adjacent runs differ.
    runs: Vec<Run>,
}

impl Allocation {
    fn end(&self) -> u64 {
        self.base + self.pages * PAGE
    }

    fn contains(&self, addr: u64) -> bool {
        (self.base..self.end()).contains(&addr)
    }

    /// Committed pages among `[first, first + count)`.
    fn committed(&self, first: u64, count: u64) -> u64 {
        let end = first + count;
        let i = self.runs.partition_point(|r| r.start + r.pages <= first);
        self.runs[i..]
            .iter()
            .take_while(|r| r.start < end)
            .filter(|r| r.state.committed)
            .map(|r| (r.start + r.pages).min(end) - r.start.max(first))
            .sum()
    }

    /// Committed pages that count towards the commit charge.
    fn charged(&self, first: u64, count: u64) -> u64 {
        if self.kind == MEM_PRIVATE { self.committed(first, count) } else { 0 }
    }

    fn run_at(&self, page: u64) -> &Run {
        let i = self.runs.partition_point(|r| r.start + r.pages <= page);
        &self.runs[i]
    }

    /// Sets pages `[start, start + pages)` (inside the allocation) to
    /// `state`, in place: the overlapped runs are found by binary search
    /// and replaced by at most three (what is left of the first and the
    /// last, and the new run, merged with equal neighbours), so a change
    /// costs the same in an allocation of thousands of runs (a JIT's or an
    /// allocator's reservation) as in a fresh one. Allocates only when the
    /// runs grow (fallibly, before anything changes).
    fn set(&mut self, start: u64, pages: u64, state: PageState) -> Result<(), AllocError> {
        let end = start + pages;
        if pages == 0 || end > self.pages {
            return Ok(());
        }
        // Runs [i, j) overlap the range (at least one: runs cover the
        // allocation).
        let i = self.runs.partition_point(|r| r.start + r.pages <= start);
        let j = self.runs.partition_point(|r| r.start < end);
        let (first, last) = (self.runs[i], self.runs[j - 1]);
        let last_end = last.start + last.pages;
        // The range to replace and the new run's extent.
        let (mut lo, mut hi) = (i, j);
        let (mut new_start, mut new_end) = (start, end);
        let mut left = None;
        let mut right = None;
        if first.start < start {
            if first.state == state {
                new_start = first.start;
            } else {
                left = Some(Run {
                    start: first.start,
                    pages: start - first.start,
                    state: first.state,
                });
            }
        } else if i > 0 && self.runs[i - 1].state == state {
            lo = i - 1;
            new_start = self.runs[lo].start;
        }
        if last_end > end {
            if last.state == state {
                new_end = last_end;
            } else {
                right = Some(Run { start: end, pages: last_end - end, state: last.state });
            }
        } else if j < self.runs.len() && self.runs[j].state == state {
            hi = j + 1;
            new_end = self.runs[j].start + self.runs[j].pages;
        }
        let new = Run { start: new_start, pages: new_end - new_start, state };
        let pieces = [left, Some(new), right];
        let k = pieces.iter().flatten().count();
        if k > hi - lo {
            // Room for the extra runs: reserved first (nothing changes on
            // failure), then the runs after the range move right.
            let extra = k - (hi - lo);
            self.runs.try_reserve(extra).map_err(|_| AllocError)?;
            for _ in 0..extra {
                self.runs.try_push(new)?;
            }
            self.runs[hi..].rotate_right(extra);
            hi += extra;
        }
        let mut at = lo;
        for piece in pieces.into_iter().flatten() {
            self.runs[at] = piece;
            at += 1;
        }
        self.runs.drain(at..hi);
        Ok(())
    }
}

/// What NtQueryVirtualMemory reports for an address (MEMORY_BASIC_INFORMATION).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegionInfo {
    pub base: u64,
    pub allocation_base: u64,
    pub allocation_protect: u32,
    pub size: u64,
    pub state: u32,
    pub protect: u32,
    pub kind: u32,
}

/// Who asked for a range to stop being mapped (`Gone`). A user call's
/// address is where its system call returns to -- the caller of ntdll's
/// stub, which for a program that frees through kernel32 is KERNELBASE
/// and not the DLL that asked. The range and the time are what the
/// record is for; naming the DLL behind such a call takes a stack
/// capture on it (OBSERVABILITY "Stack captures").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum By {
    /// The kernel itself: a thread's stack as the thread ends, a
    /// rollback, a hot swap.
    Kernel,
    /// `at` is an address in the process `pid`, which is the process the
    /// range belonged to except when one process frees another's memory.
    User { at: u64, pid: u64 },
}

/// How a range stopped being mapped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum How {
    /// MEM_RELEASE: the addresses are free again.
    Released,
    /// MEM_DECOMMIT: still reserved, with nothing mapped.
    Decommitted,
    /// A view of a section unmapped; an image's is a module gone from
    /// under every pointer into it.
    View { image: bool },
}

/// A range that stopped being mapped: the question a fault at an address
/// nothing is mapped at (or at a page the program believes it committed)
/// raises next, which is whether that memory was ever mapped and who
/// unmapped it. No Windows API answers it and nothing else in the system
/// remembers, so the map keeps the last few itself -- a fixed ring, no
/// allocation, written under the lock the map is already taken with and
/// read by nt::crashreport alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gone {
    pub base: u64,
    pub end: u64,
    pub how: How,
    pub by: By,
    /// Uptime in ms when it happened (`platform::monotonic_ns`), which a
    /// report says as a distance from itself.
    pub at_ms: u64,
}

/// How many unmappings a process keeps. Small on purpose: what is wanted
/// is the moments before a fault, and every process pays for the record.
pub const GONE: usize = 32;

#[derive(Default, Debug)]
pub struct Vad {
    /// Sorted by base, non-overlapping.
    allocs: Vec<Allocation>,
    /// Committed pages in MEM_PRIVATE allocations: what the process is
    /// charged for (nt::charge, the commit charge).
    private_commit: u64,
    /// The end of the range addresses are chosen in (`find_free`): a
    /// 32-bit process's 2 or 4 GiB (WOW64); 0 for the whole user half.
    /// Placements at a given address are not limited by it (the 64-bit
    /// PEB and TEBs of a WOW64 process stay where they always are).
    limit: u64,
    /// The most bytes reserved and committed (all kinds) that `sizes`
    /// has seen: VM_COUNTERS' PeakVirtualSize and PeakWorkingSetSize.
    peaks: (u64, u64),
    /// The last `GONE` ranges unmapped (`Gone`), newest at `gone_next`
    /// minus one, and how many rolled off before them -- so that "no
    /// record" can be told from "no record kept".
    gone: [Option<Gone>; GONE],
    gone_next: usize,
    gone_lost: u64,
}

/// `[start, start + size)` widened to whole pages; INVALID_PARAMETER if it
/// runs past the end of the address space.
pub fn page_round(start: u64, size: u64) -> Result<(u64, u64), NtStatus> {
    let end = start.checked_add(size).ok_or(NtStatus::INVALID_PARAMETER)?;
    let s = start / PAGE * PAGE;
    let e = end.checked_next_multiple_of(PAGE).ok_or(NtStatus::INVALID_PARAMETER)?;
    Ok((s, e))
}

impl Vad {
    fn index_of(&self, addr: u64) -> Option<usize> {
        let i = self.allocs.partition_point(|a| a.end() <= addr);
        (i < self.allocs.len() && self.allocs[i].contains(addr)).then_some(i)
    }

    fn is_free(&self, start: u64, end: u64) -> bool {
        let i = self.allocs.partition_point(|a| a.end() <= start);
        self.allocs.get(i).is_none_or(|a| a.base >= end)
    }

    /// A copy of the whole map (a Linux fork's child starts with its
    /// parent's).
    pub fn try_clone(&self) -> Result<Vad, AllocError> {
        let mut allocs = Vec::new();
        allocs.try_reserve_exact(self.allocs.len()).map_err(|_| AllocError)?;
        for a in &self.allocs {
            let mut runs = Vec::new();
            runs.try_reserve_exact(a.runs.len()).map_err(|_| AllocError)?;
            runs.try_extend_from_slice(&a.runs)?;
            allocs.try_push(Allocation {
                base: a.base,
                pages: a.pages,
                kind: a.kind,
                alloc_protect: a.alloc_protect,
                runs,
            })?;
        }
        Ok(Vad {
            allocs,
            private_commit: self.private_commit,
            limit: self.limit,
            peaks: self.peaks,
            // A fork's child inherits the records: the ranges its parent
            // unmapped are unmapped in it too, and `By::User`'s pid says
            // whose call it was.
            gone: self.gone,
            gone_next: self.gone_next,
            gone_lost: self.gone_lost,
        })
    }

    /// Limits the addresses chosen for allocations without a given address
    /// to below `limit` (a WOW64 process's 32-bit address space).
    pub fn set_limit(&mut self, limit: u64) {
        self.limit = limit.min(USER_MAX);
    }

    /// The end of the range `find_free` chooses in.
    pub fn limit(&self) -> u64 {
        if self.limit == 0 { USER_MAX } else { self.limit }
    }

    /// Lowest (or highest, if `top_down`) free 64K-aligned range of `size`.
    fn find_free(&self, size: u64, top_down: bool) -> Option<u64> {
        let mut gaps: Vec<(u64, u64)> = Vec::new();
        gaps.try_reserve(self.allocs.len() + 1).ok()?;
        let limit = self.limit();
        let mut prev = USER_MIN;
        for a in &self.allocs {
            if a.base >= limit {
                break;
            }
            if a.base > prev {
                let _ = gaps.try_push((prev, a.base));
            }
            prev = prev.max(a.end());
        }
        if prev < limit {
            let _ = gaps.try_push((prev, limit));
        }
        let fit = |&(s, e): &(u64, u64)| -> Option<u64> {
            if top_down {
                let base = e.checked_sub(size)? / ALLOCATION_GRANULARITY * ALLOCATION_GRANULARITY;
                (base >= s).then_some(base)
            } else {
                let base = s.next_multiple_of(ALLOCATION_GRANULARITY);
                (base.checked_add(size)? <= e).then_some(base)
            }
        };
        if top_down { gaps.iter().rev().find_map(fit) } else { gaps.iter().find_map(fit) }
    }

    /// Reserves address space (MEM_RESERVE). `base` is rounded down to the
    /// allocation granularity, the end up to a page. Returns `(base, size)`.
    pub fn reserve(
        &mut self,
        base: Option<u64>,
        size: u64,
        protect: u32,
        kind: u32,
        top_down: bool,
    ) -> Result<(u64, u64), NtStatus> {
        access_of(protect)?;
        if size == 0 {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let (start, end) = match base {
            Some(b) => {
                let start = b / ALLOCATION_GRANULARITY * ALLOCATION_GRANULARITY;
                let (_, end) = page_round(b, size)?;
                (start, end)
            }
            None => {
                let size =
                    size.checked_next_multiple_of(PAGE).ok_or(NtStatus::INVALID_PARAMETER)?;
                let start = self.find_free(size, top_down).ok_or(NtStatus::NO_MEMORY)?;
                (start, start + size)
            }
        };
        if start < USER_MIN || end > USER_MAX {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        if !self.is_free(start, end) {
            return Err(NtStatus::CONFLICTING_ADDRESSES);
        }
        let pages = (end - start) / PAGE;
        let mut runs = Vec::new();
        runs.try_push(Run { start: 0, pages, state: RESERVED }).map_err(|_| NtStatus::NO_MEMORY)?;
        let i = self.allocs.partition_point(|a| a.base < start);
        self.allocs
            .try_insert(i, Allocation { base: start, pages, kind, alloc_protect: protect, runs })
            .map_err(|_| NtStatus::NO_MEMORY)?;
        Ok((start, end - start))
    }

    /// Commits pages (MEM_COMMIT) inside one existing reservation.
    pub fn commit(&mut self, base: u64, size: u64, protect: u32) -> Result<(u64, u64), NtStatus> {
        access_of(protect)?;
        let (start, end) = page_round(base, size.max(1))?;
        let i = self.index_of(start).ok_or(NtStatus::CONFLICTING_ADDRESSES)?;
        let a = &mut self.allocs[i];
        if end > a.end() {
            return Err(NtStatus::CONFLICTING_ADDRESSES);
        }
        let (first, count) = ((start - a.base) / PAGE, (end - start) / PAGE);
        let before = a.charged(first, count);
        a.set(first, count, PageState { committed: true, protect })
            .map_err(|_| NtStatus::NO_MEMORY)?;
        let added = a.charged(first, count) - before;
        self.private_commit += added;
        Ok((start, end - start))
    }

    /// Pages a commit of `[base, base + size)` would add to the charge
    /// (uncommitted pages of a MEM_PRIVATE allocation; 0 if the range is
    /// not inside one allocation, which the commit then refuses).
    pub fn commit_cost(&self, base: u64, size: u64) -> u64 {
        let Ok((start, end)) = page_round(base, size.max(1)) else { return 0 };
        let Some(i) = self.index_of(start) else { return 0 };
        let a = &self.allocs[i];
        if end > a.end() || a.kind != MEM_PRIVATE {
            return 0;
        }
        let (first, count) = ((start - a.base) / PAGE, (end - start) / PAGE);
        count - a.committed(first, count)
    }

    /// Committed pages of MEM_PRIVATE allocations.
    /// ((reserved, committed), (peak reserved, peak committed)) in bytes,
    /// all kinds (images and views too): VM_COUNTERS' VirtualSize and
    /// WorkingSetSize (gala keeps committed pages resident) with their
    /// peaks. Kept in the kernel so that kernel32 need not walk the
    /// address space for them (GlobalMemoryStatusEx is called often).
    pub fn sizes(&mut self) -> ((u64, u64), (u64, u64)) {
        let reserved: u64 = self.allocs.iter().map(|a| a.pages * PAGE).sum();
        let committed: u64 = self
            .allocs
            .iter()
            .flat_map(|a| a.runs.iter())
            .filter(|r| r.state.committed)
            .map(|r| r.pages * PAGE)
            .sum();
        self.peaks = (self.peaks.0.max(reserved), self.peaks.1.max(committed));
        ((reserved, committed), self.peaks)
    }

    /// Forgets every reservation, as an exited process's address space
    /// does (`process::release_space`). The peaks stay, so VM_COUNTERS
    /// still answers for the process that was; the commit charge is given
    /// back separately (`charge::ended`).
    pub fn clear(&mut self) {
        self.allocs = Vec::new();
        self.private_commit = 0;
    }

    /// (reservations, regions): how many allocations, and how many runs
    /// of pages with one state in them (what a walk with
    /// NtQueryVirtualMemory visits, besides the free gaps).
    pub fn shape(&self) -> (usize, usize) {
        (self.allocs.len(), self.allocs.iter().map(|a| a.runs.len()).sum())
    }

    pub fn private_commit(&self) -> u64 {
        self.private_commit
    }

    /// Decommits pages (MEM_DECOMMIT). Size 0 means the whole allocation,
    /// with `base` its base.
    pub fn decommit(&mut self, base: u64, size: u64) -> Result<(u64, u64), NtStatus> {
        let i = self.index_of(base).ok_or(NtStatus::MEMORY_NOT_ALLOCATED)?;
        let a = &mut self.allocs[i];
        // Size 0 is the whole reservation, from its base only: elsewhere
        // STATUS_FREE_VM_NOT_AT_BASE (Windows 11 25H2), as for MEM_RELEASE.
        if size == 0 && base / PAGE * PAGE != a.base {
            return Err(NtStatus::FREE_VM_NOT_AT_BASE);
        }
        let (start, end) =
            if size == 0 { (base / PAGE * PAGE, a.end()) } else { page_round(base, size)? };
        if end > a.end() {
            return Err(NtStatus::UNABLE_TO_FREE_VM);
        }
        let (first, count) = ((start - a.base) / PAGE, (end - start) / PAGE);
        let before = a.charged(first, count);
        a.set(first, count, RESERVED).map_err(|_| NtStatus::NO_MEMORY)?;
        self.private_commit -= before;
        Ok((start, end - start))
    }

    /// Releases a whole reservation (MEM_RELEASE): `base` must be its base
    /// and `size` 0 (or its full size). Returns `(base, size)`.
    pub fn release(&mut self, base: u64, size: u64) -> Result<(u64, u64), NtStatus> {
        let i = self.index_of(base).ok_or(NtStatus::MEMORY_NOT_ALLOCATED)?;
        let a = &self.allocs[i];
        if a.base != base / PAGE * PAGE {
            return Err(NtStatus::FREE_VM_NOT_AT_BASE);
        }
        let full = a.pages * PAGE;
        if size != 0 && page_round(base, size)?.1 - a.base != full {
            return Err(NtStatus::UNABLE_TO_FREE_VM);
        }
        let a = self.allocs.remove(i);
        self.private_commit -= a.charged(0, a.pages);
        Ok((a.base, full))
    }

    /// Changes the protection of committed pages; returns the old
    /// protection of the first page and the affected range.
    pub fn protect(
        &mut self,
        base: u64,
        size: u64,
        protect: u32,
    ) -> Result<(u32, u64, u64), NtStatus> {
        access_of(protect)?;
        let (start, end) = page_round(base, size.max(1))?;
        let i = self.index_of(start).ok_or(NtStatus::CONFLICTING_ADDRESSES)?;
        let a = &mut self.allocs[i];
        if end > a.end() {
            return Err(NtStatus::CONFLICTING_ADDRESSES);
        }
        let (first, count) = ((start - a.base) / PAGE, (end - start) / PAGE);
        let mut page = first;
        while page < first + count {
            let r = a.run_at(page);
            if !r.state.committed {
                return Err(NtStatus::NOT_COMMITTED);
            }
            page = r.start + r.pages;
        }
        let old = a.run_at(first).state.protect;
        a.set(first, count, PageState { committed: true, protect })
            .map_err(|_| NtStatus::NO_MEMORY)?;
        Ok((old, start, end - start))
    }

    /// Whether the protection `protect` on `[base, base + size)` would make
    /// code of what is none: it lets something run that can be written
    /// too, or that cannot run now. (A range `protect` refuses makes none.)
    pub fn makes_code(&self, base: u64, size: u64, protect: u32) -> bool {
        let Ok(new) = access_of(protect) else { return false };
        if !new.execute || new.write {
            return new.execute;
        }
        let Ok((mut at, end)) = page_round(base, size.max(1)) else { return false };
        while at < end {
            match self.at(at) {
                Some(p) if p.state.committed => {
                    if !access_of(p.state.protect).is_ok_and(|now| now.execute) {
                        return true;
                    }
                    at = p.run.end;
                }
                _ => return false,
            }
        }
        false
    }

    /// The page containing `addr`, if it is in a reservation, and the pages
    /// around it in the same state: all a page fault asks, in one search.
    pub fn at(&self, addr: u64) -> Option<At> {
        let a = &self.allocs[self.index_of(addr)?];
        let r = a.run_at((addr - a.base) / PAGE);
        let start = a.base + r.start * PAGE;
        Some(At { state: r.state, kind: a.kind, run: start..start + r.pages * PAGE })
    }

    /// State of the page containing `addr`, if it is in a reservation.
    pub fn page(&self, addr: u64) -> Option<PageState> {
        let a = &self.allocs[self.index_of(addr)?];
        Some(a.run_at((addr - a.base) / PAGE).state)
    }

    /// Records that `[base, end)` stopped being mapped (`Gone`).
    pub fn record_gone(&mut self, base: u64, end: u64, how: How, by: By) {
        if self.gone[self.gone_next].is_some() {
            self.gone_lost += 1;
        }
        let at_ms = super::platform::monotonic_ns() / 1_000_000;
        self.gone[self.gone_next] = Some(Gone { base, end, how, by, at_ms });
        self.gone_next = (self.gone_next + 1) % GONE;
    }

    /// The most recent record covering `addr`, and whether older records
    /// have rolled off (nt::crashreport).
    pub fn gone_at(&self, addr: u64) -> (Option<Gone>, bool) {
        let mut newest_first =
            (0..GONE).rev().filter_map(|i| self.gone[(self.gone_next + i) % GONE]);
        (newest_first.find(|g| (g.base..g.end).contains(&addr)), self.gone_lost > 0)
    }

    /// The allocation nearest below `addr`: its base, its end and its
    /// kind. `query` only answers upwards -- a free run it reports
    /// starts at the page asked about and ends at the next reservation
    /// -- and for an address nothing is mapped at the question is the
    /// other way: a gap that starts right after a live mapping is an
    /// overrun past its end, and one far from anything is an address
    /// that was never memory (nt::crashreport::Region).
    pub fn nearest_below(&self, addr: u64) -> Option<(u64, u64, u32)> {
        let i = self.allocs.partition_point(|a| a.end() <= addr);
        self.allocs[..i].last().map(|a| (a.base, a.end(), a.kind))
    }

    /// MEMORY_BASIC_INFORMATION for `addr`.
    pub fn query(&self, addr: u64) -> Result<RegionInfo, NtStatus> {
        if addr >= USER_MAX {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let page_addr = addr / PAGE * PAGE;
        if let Some(i) = self.index_of(addr) {
            let a = &self.allocs[i];
            let r = a.run_at((addr - a.base) / PAGE);
            return Ok(RegionInfo {
                base: page_addr,
                allocation_base: a.base,
                allocation_protect: a.alloc_protect,
                size: a.base + (r.start + r.pages) * PAGE - page_addr,
                state: if r.state.committed { MEM_COMMIT } else { MEM_RESERVE },
                protect: r.state.protect,
                kind: a.kind,
            });
        }
        let next = self.allocs.iter().map(|a| a.base).find(|&b| b > addr).unwrap_or(USER_MAX);
        Ok(RegionInfo {
            base: page_addr,
            allocation_base: 0,
            allocation_protect: 0,
            size: next - page_addr,
            state: MEM_FREE,
            protect: PAGE_NOACCESS,
            kind: 0,
        })
    }
}

/// Page-granular mappings for the Linux personality (`lx::mm`): mmap,
/// munmap and brk work on single pages, without NT's 64 KiB reservation
/// granularity, and munmap may cut a reservation into pieces.
impl Vad {
    /// Whether no reservation touches `[start, end)`.
    pub fn is_range_free(&self, start: u64, end: u64) -> bool {
        self.is_free(start, end)
    }

    /// Reserves exactly `[start, end)` (page aligned, free) as one
    /// allocation of `kind`, all of it committed with `protect`.
    pub fn map_exact(
        &mut self,
        start: u64,
        end: u64,
        protect: u32,
        kind: u32,
    ) -> Result<(), NtStatus> {
        access_of(protect)?;
        if !start.is_multiple_of(PAGE) || !end.is_multiple_of(PAGE) || start >= end {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        if start < USER_MIN || end > USER_MAX {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        if !self.is_free(start, end) {
            return Err(NtStatus::CONFLICTING_ADDRESSES);
        }
        let pages = (end - start) / PAGE;
        let mut runs = Vec::new();
        let state = PageState { committed: true, protect };
        runs.try_push(Run { start: 0, pages, state }).map_err(|_| NtStatus::NO_MEMORY)?;
        let i = self.allocs.partition_point(|a| a.base < start);
        let a = Allocation { base: start, pages, kind, alloc_protect: protect, runs };
        let charged = a.charged(0, pages);
        self.allocs.try_insert(i, a).map_err(|_| NtStatus::NO_MEMORY)?;
        self.private_commit += charged;
        Ok(())
    }

    /// The highest page-aligned free range of `size` bytes that ends at
    /// or below `below` (Linux's top-down mmap placement).
    pub fn find_free_below(&self, size: u64, below: u64) -> Option<u64> {
        let below = below.min(USER_MAX) / PAGE * PAGE;
        let mut end = below;
        // Walk the reservations from the top down.
        for a in self.allocs.iter().rev() {
            if a.base >= end {
                continue;
            }
            if a.end() <= end {
                // The gap between this reservation and `end`.
                if end - a.end() >= size {
                    return Some(end - size);
                }
            }
            end = end.min(a.base);
        }
        (end >= USER_MIN && end - USER_MIN >= size).then(|| end - size)
    }

    /// The parts of reservations inside `[start, end)`, as (start, end)
    /// pairs in address order.
    pub fn pieces(&self, start: u64, end: u64) -> Result<Vec<(u64, u64)>, AllocError> {
        let mut out = Vec::new();
        let i = self.allocs.partition_point(|a| a.end() <= start);
        for a in self.allocs[i..].iter().take_while(|a| a.base < end) {
            out.try_push((a.base.max(start), a.end().min(end)))?;
        }
        Ok(out)
    }

    /// Whether every page of `[start, end)` is committed.
    pub fn all_committed(&self, start: u64, end: u64) -> bool {
        let mut addr = start;
        while addr < end {
            let Some(i) = self.index_of(addr) else { return false };
            let a = &self.allocs[i];
            let r = a.run_at((addr - a.base) / PAGE);
            if !r.state.committed {
                return false;
            }
            addr = (a.base + (r.start + r.pages) * PAGE).min(end);
        }
        true
    }

    /// Removes the pages `[start, end)` (page aligned) from every
    /// reservation, cutting reservations that extend past either end
    /// into pieces (munmap). Unreserved pages in the range are fine.
    pub fn unmap_range(&mut self, start: u64, end: u64) -> Result<(), NtStatus> {
        if !start.is_multiple_of(PAGE) || !end.is_multiple_of(PAGE) || start > end {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let first = self.allocs.partition_point(|a| a.end() <= start);
        let last = self.allocs.partition_point(|a| a.base < end);
        if first >= last {
            return Ok(());
        }
        // The pieces that stay, built before anything changes (all or
        // nothing on out of memory).
        let mut kept: Vec<Allocation> = Vec::new();
        kept.try_reserve(2).map_err(|_| NtStatus::NO_MEMORY)?;
        let mut released = 0;
        for a in &self.allocs[first..last] {
            let cut_from = (start.max(a.base) - a.base) / PAGE;
            let cut_to = (end.min(a.end()) - a.base) / PAGE;
            released += a.charged(cut_from, cut_to - cut_from);
            if cut_from > 0 {
                let _ = kept.try_push(a.slice(0, cut_from).map_err(|_| NtStatus::NO_MEMORY)?);
            }
            if cut_to < a.pages {
                let _ = kept.try_push(a.slice(cut_to, a.pages).map_err(|_| NtStatus::NO_MEMORY)?);
            }
        }
        self.allocs.try_reserve(kept.len()).map_err(|_| NtStatus::NO_MEMORY)?;
        self.allocs.drain(first..last);
        // Appended (room reserved above) and rotated into place: no
        // insert, which may allocate.
        let n = kept.len();
        for a in kept {
            let _ = self.allocs.try_push(a);
        }
        self.allocs[first..].rotate_right(n);
        self.private_commit -= released;
        Ok(())
    }
}

impl Allocation {
    /// Pages `[from, to)` as an allocation of their own.
    fn slice(&self, from: u64, to: u64) -> Result<Allocation, AllocError> {
        let mut runs = Vec::new();
        for r in &self.runs {
            let (s, e) = (r.start.max(from), (r.start + r.pages).min(to));
            if s < e {
                runs.try_push(Run { start: s - from, pages: e - s, state: r.state })?;
            }
        }
        Ok(Allocation {
            base: self.base + from * PAGE,
            pages: to - from,
            kind: self.kind,
            alloc_protect: self.alloc_protect,
            runs,
        })
    }
}

/// The VAD in a kernel handover record (ROADMAP R9, `handover::programs`):
/// one entry, version 1: the private commit (u64), the allocation count
/// (u32), then each allocation as an entry: base, pages (u64), kind,
/// allocation protection (u32), the run count (u32) and its runs (start,
/// pages: u64; committed, protect: u32). Entries may gain fields at their
/// end.
impl Vad {
    pub fn write_to(&self, w: &mut crate::handover::record::Writer) -> Result<(), AllocError> {
        let vad = w.begin_entry()?;
        w.u64(self.private_commit)?;
        w.u32(self.allocs.len() as u32)?;
        for a in &self.allocs {
            let e = w.begin_entry()?;
            w.u64(a.base)?;
            w.u64(a.pages)?;
            w.u32(a.kind)?;
            w.u32(a.alloc_protect)?;
            w.u32(a.runs.len() as u32)?;
            for r in &a.runs {
                w.u64(r.start)?;
                w.u64(r.pages)?;
                w.u32(u32::from(r.state.committed))?;
                w.u32(r.state.protect)?;
            }
            w.end_entry(e)?;
        }
        w.end_entry(vad)
    }

    /// Reads what `write_to` wrote, checking that allocations are sorted,
    /// apart and inside user space, and that their runs cover them.
    pub fn read_from(r: &mut crate::handover::record::Reader<'_>) -> Result<Vad, NtStatus> {
        let mut r = r.entry().ok_or(NtStatus::INVALID_PARAMETER)?;
        let private_commit = r.u64();
        let count = r.u32() as usize;
        let mut allocs: Vec<Allocation> = Vec::new();
        allocs.try_reserve(count.min(4096)).map_err(|_| NtStatus::NO_MEMORY)?;
        for _ in 0..count {
            let mut e = r.entry().ok_or(NtStatus::INVALID_PARAMETER)?;
            let (base, pages, kind, alloc_protect) = (e.u64(), e.u64(), e.u32(), e.u32());
            let n = e.u32() as usize;
            let mut runs = Vec::new();
            runs.try_reserve(n.min(4096)).map_err(|_| NtStatus::NO_MEMORY)?;
            let mut next = 0;
            for _ in 0..n {
                let (start, run_pages) = (e.u64(), e.u64());
                let (committed, protect) = (e.u32() != 0, e.u32());
                if start != next || run_pages == 0 {
                    return Err(NtStatus::INVALID_PARAMETER);
                }
                next = start + run_pages;
                let state = PageState { committed, protect };
                runs.try_push(Run { start, pages: run_pages, state })
                    .map_err(|_| NtStatus::NO_MEMORY)?;
            }
            let end = pages.checked_mul(PAGE).and_then(|len| base.checked_add(len));
            let after_previous = allocs.last().is_none_or(|p| p.end() <= base);
            if next != pages
                || base < USER_MIN
                || end.is_none_or(|e| e > USER_MAX)
                || !after_previous
            {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            allocs
                .try_push(Allocation { base, pages, kind, alloc_protect, runs })
                .map_err(|_| NtStatus::NO_MEMORY)?;
        }
        Ok(Vad { allocs, private_commit, limit: 0, peaks: (0, 0), ..Default::default() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rw() -> u32 {
        PAGE_READWRITE
    }

    #[test]
    fn unmapped_ranges_stay_on_record_until_newer_ones_push_them_off() {
        let mut v = Vad::default();
        assert_eq!(v.gone_at(0x1_0040), (None, false));
        let by = By::User { at: 0x1_4000_204c, pid: 4 };
        v.record_gone(0x1_0000, 0x2_0000, How::Released, by);
        let (g, lost) = v.gone_at(0x1_0040);
        assert_eq!(
            g.map(|g| (g.base, g.end, g.how, g.by)),
            Some((0x1_0000, 0x2_0000, How::Released, by))
        );
        assert!(!lost);
        // Half-open, as every range in the map is: the end is past it.
        assert_eq!(v.gone_at(0x2_0000).0, None);
        // The newest record covering an address wins, because the same
        // pages are reserved and released over and over.
        v.record_gone(0x1_0000, 0x1_1000, How::Decommitted, By::Kernel);
        assert_eq!(
            v.gone_at(0x1_0040).0.map(|g| (g.how, g.by)),
            Some((How::Decommitted, By::Kernel))
        );
        assert_eq!(v.gone_at(0x1_8000).0.map(|g| g.how), Some(How::Released));
        // A full ring drops the oldest records and says that it did, so
        // that a report cannot read silence as "never mapped".
        for i in 0..GONE as u64 {
            let (base, end) = (0x10_0000 + i * PAGE, 0x10_1000 + i * PAGE);
            v.record_gone(base, end, How::View { image: true }, By::Kernel);
        }
        assert_eq!(v.gone_at(0x1_0040), (None, true));
        assert_eq!(v.gone_at(0x10_0000).0.map(|g| g.how), Some(How::View { image: true }));
    }

    #[test]
    fn linux_mappings_are_page_granular_and_cut_by_unmap() {
        let mut v = Vad::default();
        let base = 0x7000_0000_1000;
        v.map_exact(base, base + 3 * PAGE, rw(), MEM_PRIVATE).unwrap();
        assert_eq!(v.private_commit(), 3);
        assert!(v.all_committed(base, base + 3 * PAGE));
        assert!(!v.is_range_free(base + PAGE, base + 2 * PAGE));
        // The middle page goes: two pieces stay.
        v.protect(base + 2 * PAGE, PAGE, PAGE_READONLY).unwrap();
        v.unmap_range(base + PAGE, base + 2 * PAGE).unwrap();
        assert_eq!(v.private_commit(), 2);
        assert!(v.page(base + PAGE).is_none());
        assert_eq!(v.page(base).unwrap().protect, rw());
        assert_eq!(v.page(base + 2 * PAGE).unwrap().protect, PAGE_READONLY);
        assert_eq!(v.pieces(base, base + 3 * PAGE).unwrap().len(), 2);
        assert!(!v.all_committed(base, base + 3 * PAGE));
        // Unmapping unmapped pages is fine; then all of it.
        v.unmap_range(base + PAGE, base + 2 * PAGE).unwrap();
        v.unmap_range(base - PAGE, base + 4 * PAGE).unwrap();
        assert_eq!(v.private_commit(), 0);
        assert!(v.is_range_free(base, base + 3 * PAGE));
        assert!(v.unmap_range(base + 1, base + PAGE).is_err());
    }

    /// A WOW64 process's allocations stay below its 32-bit limit; given
    /// addresses above it are still placed (its 64-bit PEB and TEBs).
    #[test]
    fn the_limit_bounds_chosen_addresses_only() {
        let mut v = Vad::default();
        v.set_limit(0x8000_0000);
        let high = 0x7ff0_0000_0000;
        v.reserve(Some(high), PAGE, rw(), MEM_PRIVATE, false).unwrap();
        let (top, _) = v.reserve(None, 0x1_0000, rw(), MEM_PRIVATE, true).unwrap();
        assert_eq!(top, 0x8000_0000 - 0x1_0000);
        let (low, _) = v.reserve(None, 0x1_0000, rw(), MEM_PRIVATE, false).unwrap();
        assert_eq!(low, USER_MIN);
        assert_eq!(
            v.reserve(None, 0x8000_0000, rw(), MEM_PRIVATE, false),
            Err(NtStatus::NO_MEMORY)
        );
        assert_eq!(v.try_clone().unwrap().limit(), 0x8000_0000);
        assert_eq!(Vad::default().limit(), USER_MAX);
    }

    /// A Linux fork's child starts with the same map, then they differ.
    #[test]
    fn a_clone_is_the_same_map_and_independent() {
        let mut v = Vad::default();
        let base = 0x7000_0000_1000;
        v.map_exact(base, base + 3 * PAGE, rw(), MEM_PRIVATE).unwrap();
        v.protect(base + PAGE, PAGE, PAGE_READONLY).unwrap();
        let mut c = v.try_clone().unwrap();
        assert_eq!(c.private_commit(), 3);
        for p in 0..3 {
            assert_eq!(c.page(base + p * PAGE), v.page(base + p * PAGE));
        }
        c.unmap_range(base, base + PAGE).unwrap();
        assert!(c.page(base).is_none());
        assert_eq!(v.page(base).unwrap().protect, rw());
        assert_eq!((v.private_commit(), c.private_commit()), (3, 2));
    }

    #[test]
    fn linux_placement_is_top_down_below_a_limit() {
        let mut v = Vad::default();
        let top = 0x7000_0000_0000;
        let a = v.find_free_below(2 * PAGE, top).unwrap();
        assert_eq!(a, top - 2 * PAGE);
        v.map_exact(a, a + 2 * PAGE, rw(), MEM_PRIVATE).unwrap();
        let b = v.find_free_below(PAGE, top).unwrap();
        assert_eq!(b, a - PAGE);
        v.map_exact(b, b + PAGE, rw(), MEM_PRIVATE).unwrap();
        // A hole fits a smaller request only.
        v.unmap_range(a, a + PAGE).unwrap();
        assert_eq!(v.find_free_below(PAGE, top), Some(a));
        assert_eq!(v.find_free_below(2 * PAGE, top), Some(b - 2 * PAGE));
        assert_eq!(v.find_free_below(USER_MAX, top), None);
        assert!(v.map_exact(b, b + PAGE, rw(), MEM_PRIVATE).is_err());
    }

    #[test]
    fn handover_round_trip() {
        use crate::handover::record::{self, Writer, tag};
        let mut v = Vad::default();
        let (base, _) = v.reserve(Some(0x10_0000), 0x4_0000, rw(), MEM_PRIVATE, false).unwrap();
        v.commit(base + 0x1000, 0x2000, rw()).unwrap();
        v.commit(base + 0x3000, 0x1000, PAGE_READWRITE | PAGE_GUARD).unwrap();
        v.reserve(Some(0x40_0000), 0x2000, PAGE_EXECUTE_WRITECOPY, MEM_IMAGE, false).unwrap();
        v.commit(0x40_0000, 0x2000, PAGE_EXECUTE_READ).unwrap();
        let encode = |v: &Vad| {
            let mut w = Writer::new(1).unwrap();
            w.section(tag::ADDRESS_SPACES, 1, record::REQUIRED).unwrap();
            v.write_to(&mut w).unwrap();
            w.finish().unwrap()
        };
        let bytes = encode(&v);
        let rec = record::parse(&bytes).unwrap();
        let back = Vad::read_from(&mut rec.section(tag::ADDRESS_SPACES).unwrap()).unwrap();
        assert_eq!(back.private_commit(), v.private_commit());
        for addr in [base, base + 0x1000, base + 0x3000, base + 0x3_f000, 0x40_1000, 0x50_0000] {
            assert_eq!(back.query(addr), v.query(addr), "at {addr:#x}");
        }
        // Damage: allocations that overlap, or whose runs do not cover
        // them, are refused.
        let mut bad = Vad::default();
        bad.reserve(Some(0x10_0000), 0x2000, rw(), MEM_PRIVATE, false).unwrap();
        bad.allocs[0].pages = 3;
        let bytes = encode(&bad);
        let rec = record::parse(&bytes).unwrap();
        assert!(Vad::read_from(&mut rec.section(tag::ADDRESS_SPACES).unwrap()).is_err());
        let mut bad = Vad::default();
        bad.reserve(Some(0x10_0000), 0x2_0000, rw(), MEM_PRIVATE, false).unwrap();
        bad.reserve(Some(0x20_0000), 0x1_0000, rw(), MEM_PRIVATE, false).unwrap();
        bad.allocs[1].base = 0x10_1000;
        let bytes = encode(&bad);
        let rec = record::parse(&bytes).unwrap();
        assert!(Vad::read_from(&mut rec.section(tag::ADDRESS_SPACES).unwrap()).is_err());
        // A truncated section reads as missing entries.
        let mut r = rec.section(tag::ADDRESS_SPACES).unwrap();
        let _ = r.entry();
        assert!(Vad::read_from(&mut r).is_err());
    }

    #[test]
    fn protection_validation() {
        assert_eq!(
            access_of(PAGE_READWRITE).unwrap(),
            Access { read: true, write: true, execute: false }
        );
        assert_eq!(
            access_of(PAGE_EXECUTE_READ).unwrap(),
            Access { read: true, write: false, execute: true }
        );
        assert!(access_of(PAGE_READWRITE | PAGE_GUARD).is_ok());
        assert_eq!(access_of(0), Err(NtStatus::INVALID_PAGE_PROTECTION));
        assert_eq!(
            access_of(PAGE_READWRITE | PAGE_READONLY),
            Err(NtStatus::INVALID_PAGE_PROTECTION)
        );
        assert_eq!(access_of(PAGE_NOACCESS | PAGE_GUARD), Err(NtStatus::INVALID_PAGE_PROTECTION));
        assert_eq!(access_of(PAGE_READWRITE | 0x1000), Err(NtStatus::INVALID_PAGE_PROTECTION));
        for cache in [PAGE_NOCACHE, PAGE_WRITECOMBINE] {
            assert!(access_of(PAGE_READWRITE | cache).is_ok());
            assert_eq!(
                access_of(PAGE_READWRITE | PAGE_GUARD | cache),
                Err(NtStatus::INVALID_PAGE_PROTECTION)
            );
        }
        assert_eq!(
            access_of(PAGE_READWRITE | PAGE_NOCACHE | PAGE_WRITECOMBINE),
            Err(NtStatus::INVALID_PAGE_PROTECTION)
        );
    }

    #[test]
    fn views_keep_within_their_mapped_protection() {
        let denied = Err(NtStatus::SECTION_PROTECTION);
        // A read-only view: less, the same or copies, never write or
        // execute.
        assert_eq!(view_protection(PAGE_READONLY, PAGE_READONLY, false), Ok(PAGE_READONLY));
        assert_eq!(view_protection(PAGE_READONLY, PAGE_WRITECOPY, false), Ok(PAGE_WRITECOPY));
        assert_eq!(view_protection(PAGE_READONLY, PAGE_NOACCESS, false), Ok(PAGE_NOACCESS));
        let guarded = PAGE_READONLY | PAGE_GUARD;
        assert_eq!(view_protection(PAGE_READONLY, guarded, false), Ok(guarded));
        for more in [
            PAGE_READWRITE,
            PAGE_EXECUTE,
            PAGE_EXECUTE_READ,
            PAGE_EXECUTE_READWRITE,
            PAGE_EXECUTE_WRITECOPY,
        ] {
            assert_eq!(view_protection(PAGE_READONLY, more, false), denied, "{more:#x}");
        }
        // To execute is not to read.
        assert_eq!(view_protection(PAGE_EXECUTE, PAGE_READONLY, false), denied);
        assert_eq!(view_protection(PAGE_EXECUTE_READ, PAGE_EXECUTE, false), Ok(PAGE_EXECUTE));
        // A shared read/write view: writes through, or a private copy.
        assert_eq!(view_protection(PAGE_READWRITE, PAGE_READWRITE, false), Ok(PAGE_READWRITE));
        assert_eq!(view_protection(PAGE_READWRITE, PAGE_WRITECOPY, false), Ok(PAGE_WRITECOPY));
        assert_eq!(view_protection(PAGE_READWRITE, PAGE_EXECUTE_READ, false), denied);
        // Copy-on-write views and images: write is copy-on-write.
        assert_eq!(view_protection(PAGE_WRITECOPY, PAGE_READWRITE, false), denied);
        assert_eq!(view_protection(PAGE_WRITECOPY, PAGE_WRITECOPY, false), Ok(PAGE_WRITECOPY));
        let image = PAGE_EXECUTE_WRITECOPY;
        assert_eq!(view_protection(image, PAGE_READWRITE, true), Ok(PAGE_WRITECOPY));
        assert_eq!(view_protection(image, PAGE_EXECUTE_READWRITE, true), Ok(image));
        assert_eq!(
            view_protection(image, PAGE_EXECUTE_READWRITE | PAGE_GUARD, true),
            Ok(image | PAGE_GUARD)
        );
        assert_eq!(view_protection(image, PAGE_EXECUTE_READ, true), Ok(PAGE_EXECUTE_READ));
        // No caching modifiers on a section's frames; invalid values as
        // anywhere.
        let invalid = Err(NtStatus::INVALID_PAGE_PROTECTION);
        assert_eq!(view_protection(PAGE_READWRITE, PAGE_READWRITE | PAGE_NOCACHE, false), invalid);
        assert_eq!(view_protection(image, PAGE_READONLY | PAGE_WRITECOMBINE, true), invalid);
        assert_eq!(view_protection(PAGE_READWRITE, 0, false), invalid);
    }

    #[test]
    fn reserve_picks_aligned_free_space() {
        let mut v = Vad::default();
        let (a, sa) = v.reserve(None, 0x1234, rw(), MEM_PRIVATE, false).unwrap();
        assert_eq!((a, sa), (USER_MIN, 0x2000));
        let (b, _) = v.reserve(None, 0x1000, rw(), MEM_PRIVATE, false).unwrap();
        assert_eq!(b, USER_MIN + ALLOCATION_GRANULARITY);
        let (t, _) = v.reserve(None, 0x1000, rw(), MEM_PRIVATE, true).unwrap();
        assert_eq!(t, (USER_MAX - 0x1000) / ALLOCATION_GRANULARITY * ALLOCATION_GRANULARITY);
    }

    #[test]
    fn reserve_at_address_rounds_and_detects_conflicts() {
        let mut v = Vad::default();
        let (b, s) = v.reserve(Some(0x50_1234), 0x1000, rw(), MEM_PRIVATE, false).unwrap();
        assert_eq!((b, s), (0x50_0000, 0x3000));
        assert_eq!(
            v.reserve(Some(0x50_2000), 0x1000, rw(), MEM_PRIVATE, false),
            Err(NtStatus::CONFLICTING_ADDRESSES)
        );
        assert!(v.reserve(Some(0x51_0000), 0x1000, rw(), MEM_PRIVATE, false).is_ok());
        assert_eq!(
            v.reserve(Some(0x1000), 0x1000, rw(), MEM_PRIVATE, false),
            Err(NtStatus::INVALID_PARAMETER)
        );
        assert_eq!(v.reserve(None, 0, rw(), MEM_PRIVATE, false), Err(NtStatus::INVALID_PARAMETER));
    }

    #[test]
    fn commit_decommit_and_query_regions() {
        let mut v = Vad::default();
        let (b, _) =
            v.reserve(Some(0x100_0000), 0x10_0000, PAGE_NOACCESS, MEM_PRIVATE, false).unwrap();
        assert_eq!(v.commit(b + 0x2100, 0x1000, rw()).unwrap(), (b + 0x2000, 0x2000));
        let q = v.query(b).unwrap();
        assert_eq!((q.base, q.size, q.state, q.protect), (b, 0x2000, MEM_RESERVE, 0));
        assert_eq!(
            (q.allocation_base, q.allocation_protect, q.kind),
            (b, PAGE_NOACCESS, MEM_PRIVATE)
        );
        let q = v.query(b + 0x2fff).unwrap();
        assert_eq!((q.base, q.size, q.state, q.protect), (b + 0x2000, 0x2000, MEM_COMMIT, rw()));
        let q = v.query(b + 0x4000).unwrap();
        assert_eq!((q.base, q.size, q.state), (b + 0x4000, 0x10_0000 - 0x4000, MEM_RESERVE));
        assert_eq!(v.page(b + 0x3000), Some(PageState { committed: true, protect: rw() }));
        v.decommit(b + 0x2000, 0x1000).unwrap();
        assert_eq!(v.page(b + 0x2000), Some(RESERVED));
        assert!(v.page(b + 0x3000).unwrap().committed);
        assert_eq!(v.commit(0x900_0000, 1, rw()), Err(NtStatus::CONFLICTING_ADDRESSES));
        assert_eq!(v.commit(b + 0xf_f000, 0x2000, rw()), Err(NtStatus::CONFLICTING_ADDRESSES));
    }

    #[test]
    fn private_commit_is_counted_once() {
        let mut v = Vad::default();
        let (b, _) = v.reserve(None, 0x10_0000, rw(), MEM_PRIVATE, false).unwrap();
        assert_eq!(v.commit_cost(b, 0x4000), 4);
        v.commit(b, 0x4000, rw()).unwrap();
        assert_eq!(v.private_commit(), 4);
        assert_eq!(v.commit_cost(b + 0x2000, 0x4000), 2);
        v.commit(b + 0x2000, 0x4000, PAGE_READONLY).unwrap();
        assert_eq!(v.private_commit(), 6);
        v.decommit(b + 0x1000, 0x2000).unwrap();
        assert_eq!(v.private_commit(), 4);
        v.release(b, 0).unwrap();
        assert_eq!(v.private_commit(), 0);
        // Mapped and image memory is not charged here.
        let (m, _) = v.reserve(None, 0x4000, rw(), MEM_MAPPED, false).unwrap();
        assert_eq!(v.commit_cost(m, 0x4000), 0);
        v.commit(m, 0x4000, rw()).unwrap();
        assert_eq!(v.private_commit(), 0);
    }

    #[test]
    fn free_space_queries() {
        let mut v = Vad::default();
        v.reserve(Some(0x200_0000), 0x1000, rw(), MEM_PRIVATE, false).unwrap();
        let q = v.query(0x10_0000).unwrap();
        assert_eq!(
            (q.state, q.base, q.size, q.protect),
            (MEM_FREE, 0x10_0000, 0x200_0000 - 0x10_0000, PAGE_NOACCESS)
        );
        let q = v.query(0x300_0000).unwrap();
        assert_eq!(q.size, USER_MAX - 0x300_0000);
        assert_eq!(v.query(USER_MAX), Err(NtStatus::INVALID_PARAMETER));
    }

    #[test]
    fn protect_requires_committed_pages() {
        let mut v = Vad::default();
        let (b, _) = v.reserve(Some(0x100_0000), 0x4000, rw(), MEM_PRIVATE, false).unwrap();
        v.commit(b, 0x2000, rw()).unwrap();
        assert_eq!(v.protect(b, 0x3000, PAGE_READONLY), Err(NtStatus::NOT_COMMITTED));
        assert_eq!(
            v.protect(b + 0x1000, 0x1000, PAGE_READONLY).unwrap(),
            (rw(), b + 0x1000, 0x1000)
        );
        assert_eq!(v.page(b).unwrap().protect, rw());
        assert_eq!(v.page(b + 0x1000).unwrap().protect, PAGE_READONLY);
        // Merging back yields one committed region again.
        v.protect(b + 0x1000, 0x1000, rw()).unwrap();
        assert_eq!(v.query(b).unwrap().size, 0x2000);
    }

    #[test]
    fn release_rules() {
        let mut v = Vad::default();
        let (b, _) = v.reserve(Some(0x100_0000), 0x4000, rw(), MEM_PRIVATE, false).unwrap();
        assert_eq!(v.release(b + 0x1000, 0), Err(NtStatus::FREE_VM_NOT_AT_BASE));
        assert_eq!(v.release(b, 0x1000), Err(NtStatus::UNABLE_TO_FREE_VM));
        assert_eq!(v.release(b, 0).unwrap(), (b, 0x4000));
        assert_eq!(v.release(b, 0), Err(NtStatus::MEMORY_NOT_ALLOCATED));
        assert_eq!(v.query(b).unwrap().state, MEM_FREE);
    }

    #[test]
    fn many_splits_stay_consistent() {
        let mut v = Vad::default();
        let (b, _) = v.reserve(Some(0x100_0000), 64 * PAGE, rw(), MEM_PRIVATE, false).unwrap();
        for i in (0..64).step_by(2) {
            v.commit(b + i * PAGE, PAGE, rw()).unwrap();
        }
        for i in 0..64 {
            assert_eq!(v.page(b + i * PAGE).unwrap().committed, i % 2 == 0, "page {i}");
        }
        v.commit(b, 64 * PAGE, rw()).unwrap();
        assert_eq!(v.query(b).unwrap().size, 64 * PAGE);
    }

    /// Random state changes against a page-by-page model: the same state
    /// for every page, and runs that stay sorted, contiguous, non-empty
    /// and different from their neighbours.
    #[test]
    fn run_edits_match_a_page_model() {
        const PAGES: u64 = 97;
        let states = [
            RESERVED,
            PageState { committed: true, protect: PAGE_READWRITE },
            PageState { committed: true, protect: PAGE_READONLY },
        ];
        let mut a = Allocation {
            base: 0,
            pages: PAGES,
            kind: MEM_PRIVATE,
            alloc_protect: PAGE_READWRITE,
            runs: alloc::vec![Run { start: 0, pages: PAGES, state: RESERVED }],
        };
        let mut model = [RESERVED; PAGES as usize];
        let mut seed: u64 = 0x2545_f491_4f6c_dd1d;
        let mut next = |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        for step in 0..5000 {
            let start = next(PAGES);
            // Mostly short ranges (splits), sometimes long ones (merges).
            let len =
                1 + if next(8) == 0 { next(PAGES - start) } else { next(3).min(PAGES - start - 1) };
            let state = states[next(3) as usize];
            a.set(start, len, state).unwrap();
            for p in start..start + len {
                model[p as usize] = state;
            }
            let mut at = 0;
            for (k, r) in a.runs.iter().enumerate() {
                assert_eq!(r.start, at, "step {step}: runs contiguous");
                assert!(r.pages > 0, "step {step}: no empty run");
                if k > 0 {
                    assert_ne!(a.runs[k - 1].state, r.state, "step {step}: neighbours differ");
                }
                for p in r.start..r.start + r.pages {
                    assert_eq!(model[p as usize], r.state, "step {step}: page {p}");
                }
                at += r.pages;
            }
            assert_eq!(at, PAGES, "step {step}: runs cover the allocation");
        }
    }
}
