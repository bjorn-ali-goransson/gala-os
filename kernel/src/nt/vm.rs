//! Virtual memory services on top of the VAD and the user page tables.

use super::charge;
use super::platform;
use super::platform::PAGE_SIZE;
use super::platform::{CacheMode, PageFlags};
use super::process::Process;
use super::stats::FaultKind;
use super::status::NtStatus;
use super::vad::{self, PageState};

/// Page-table flags for a committed page with `protect`. Pages without user
/// access (NOACCESS, GUARD) stay mapped but kernel-only, so any user access
/// faults while their contents survive.
pub fn flags_for(protect: u32) -> PageFlags {
    let access = vad::access_of(protect).unwrap_or(vad::Access {
        read: false,
        write: false,
        execute: false,
    });
    let user = (access.read || access.execute) && protect & vad::PAGE_GUARD == 0;
    // Copy-on-write pages are mapped read-only; the first write faults and
    // gets a private copy (`resolve_fault`).
    let writable = access.write && !is_write_copy(protect);
    let cache = if protect & vad::PAGE_NOCACHE != 0 {
        CacheMode::Uncached
    } else if protect & vad::PAGE_WRITECOMBINE != 0 {
        CacheMode::WriteCombining
    } else {
        CacheMode::WriteBack
    };
    PageFlags {
        writable: user && writable,
        executable: user && access.execute,
        user,
        global: false,
        cache,
        borrowed: false,
    }
}

/// Whether `protect` is PAGE_WRITECOPY or PAGE_EXECUTE_WRITECOPY.
pub fn is_write_copy(protect: u32) -> bool {
    matches!(protect & 0xff, vad::PAGE_WRITECOPY | vad::PAGE_EXECUTE_WRITECOPY)
}

/// What a copy-on-write page becomes once copied (modifiers kept).
fn after_copy(protect: u32) -> u32 {
    let base = match protect & 0xff {
        vad::PAGE_EXECUTE_WRITECOPY => vad::PAGE_EXECUTE_READWRITE,
        _ => vad::PAGE_READWRITE,
    };
    (protect & !0xff) | base
}

/// The protection `new` comes to on the view (or image) whose allocation
/// `q` describes (`vad::view_protection`: never beyond the view's
/// protection, copy-on-write where the view is). A refusal is logged:
/// it answers a program that asked for more than its view allows, and a
/// program that then fails says nothing of why.
fn within_view(
    process: &Process,
    q: &vad::RegionInfo,
    new: u32,
    call: &str,
) -> Result<u32, NtStatus> {
    vad::view_protection(q.allocation_protect, new, q.kind == vad::MEM_IMAGE).inspect_err(
        |status| {
            crate::info!(
                "vm: pid {}: {call} {new:#x} refused in the {} at {:#x} (mapped {:#x}): {:#x}",
                process.id,
                if q.kind == vad::MEM_IMAGE { "image" } else { "view" },
                q.allocation_base,
                q.allocation_protect,
                status.0,
            );
        },
    )
}

/// Whether `kind` (a VAD allocation's) is a view of a section.
fn is_view(kind: u32) -> bool {
    kind == vad::MEM_MAPPED || kind == vad::MEM_IMAGE
}

/// Kind of user access that faulted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessKind {
    Read,
    Write,
    Execute,
}

/// What a user page fault comes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// The page is usable now: retry the access.
    Resolved,
    /// Raise this exception (the guard is gone; a retry may succeed).
    Raise(NtStatus),
    /// Not allowed: an access violation.
    Denied,
    /// No memory to resolve it now (`resolve_fault` retries).
    OutOfMemory,
    /// The page is in the page file (`resolve_fault` reads it back).
    PagedOut,
}

/// How often `resolve_fault` retries a fault that found no memory, 1 ms
/// apart.
const OOM_RETRIES: u32 = 100;

/// Resolves a fault on a committed page: maps a zeroed (or section) frame
/// on first use, and handles guard pages (one-shot
/// STATUS_GUARD_PAGE_VIOLATION, or stack growth for the current thread's
/// stack guard). A fault on committed memory does not fail on Windows for
/// lack of memory (the commit charge guarantees it; the memory manager
/// waits for a page), so a shortage is waited out for a while before the
/// program gets an access violation (the commit charge, nt::charge,
/// covers private memory only, not the kernel's own use). Fault
/// injection found this: one failed allocation in a copy-on-write fault
/// raised an access violation that exception_test's handler continued
/// from for ever.
pub fn resolve_fault(process: &Process, addr: u64, kind: AccessKind) -> Fault {
    let started = platform::monotonic_ns();
    let mut came_to = FaultKind::Refused;
    let fault = resolve(process, addr, kind, &mut came_to);
    super::stats::faulted(came_to, super::stats::since(started));
    fault
}

/// `resolve_fault`, saying in `came_to` what the fault was.
fn resolve(process: &Process, addr: u64, kind: AccessKind, came_to: &mut FaultKind) -> Fault {
    // Short of memory, image pages go first (they are built again from
    // their files when touched): the file cache's pages, then images'.
    super::persist::relieve();
    let mut tries = 0;
    let mut paged_in = false;
    while tries < OOM_RETRIES {
        let fault = match resolve_once(process, addr, kind, came_to) {
            // Read back with no lock held, then the fault again (a write to
            // a copy-on-write page, a guard page: as for any mapped page).
            Fault::PagedOut => match super::pagefile::page_in(process, addr) {
                Fault::Resolved => {
                    paged_in = true;
                    continue;
                }
                other => other,
            },
            other => other,
        };
        if paged_in {
            *came_to = FaultKind::PagedIn;
        }
        match fault {
            Fault::OutOfMemory => {
                // Whatever image pages can go (none if none can), then
                // private pages to the page file.
                super::section::trim(256);
                super::persist::relieve();
                platform::sleep_ms(1);
                tries += 1;
            }
            other => return other,
        }
    }
    out_of_memory(process, addr);
    Fault::Denied
}

/// One try at the fault: mapped from what is in memory, or, for a section's
/// page that is not, made and then looked at anew.
fn resolve_once(process: &Process, addr: u64, kind: AccessKind, came_to: &mut FaultKind) -> Fault {
    // A process that has exited has no address space to fault in
    // (`process::release_space`): a copy through a handle to it ends here
    // (`Core::with_faults`).
    let Some(space_of) = process.space_now() else { return Fault::Denied };
    let mut hold = None;
    let mut step = map_resident(process, &space_of, addr, kind, came_to, &mut hold);
    if let Step::Make { image } = step {
        // With no lock held: an image's page is built from its file, a
        // file's may be read from the disk, and the file system then
        // delivers change notifications, which write user memory.
        match super::section::frame_for(process, addr) {
            Some(page) => {
                if let Some(page) = page.hold() {
                    super::thread::hold_fault_page(page);
                }
            }
            // An image page always has a frame (its view maps the private
            // ones at once): no memory to make it.
            None if image => return Fault::OutOfMemory,
            // Past the section's end (a Linux file mapping's page beyond
            // the file's last: SIGBUS), or no memory for the page.
            None => {
                return match super::section::beyond_end(&process.views.lock(), addr) {
                    Some(true) => Fault::Raise(NtStatus::IN_PAGE_ERROR),
                    Some(false) => Fault::OutOfMemory,
                    None => Fault::Denied,
                };
            }
        }
        step = map_resident(process, &space_of, addr, kind, came_to, &mut hold);
    }
    // Kept for this thread until it moves on (forward progress: the
    // trimmer leaves it until the instruction that faulted has run).
    if let Some(page) = hold {
        super::thread::hold_fault_page(page);
    }
    match step {
        Step::Done(fault) => fault,
        // Gone again, or its view is another: looked at again (the retry of
        // a fault that found no memory).
        Step::Make { .. } => Fault::OutOfMemory,
    }
}

/// What `map_resident` came to.
enum Step {
    Done(Fault),
    /// The page is a section's (an image's, if `image`) and not in memory.
    Make {
        image: bool,
    },
}

/// Resolves the fault from what is in memory. The VAD and the page tables
/// change together: the locks (in their order: views, VAD, space) are held
/// from reading the page's state to mapping it, as in every service that
/// changes either. A second thread faulting on the page, or a protect, free
/// or unmap on another processor, then sees the state before or after,
/// never between: with the VAD read first and the page mapped later, a
/// copy-on-write fault that had made the page private in the VAD let
/// another thread's fault find it "read/write and mapped" and make the
/// shared frame writable (smpcow_test).
///
/// A section's page brings those around it that are in memory too
/// (`section::resident`): programs read on, and an entry costs a small part
/// of a fault. `hold` is given an image page to be held once the locks are
/// gone.
fn map_resident(
    process: &Process,
    space_of: &platform::SpaceLock,
    addr: u64,
    kind: AccessKind,
    came_to: &mut FaultKind,
    hold: &mut Option<super::section::Hold>,
) -> Step {
    use Step::Done;
    let views = process.views.lock();
    let mut vad = process.vad.lock();
    let Some(at) = vad.at(addr) else { return Done(Fault::Denied) };
    let PageState { committed: true, protect } = at.state else { return Done(Fault::Denied) };
    let Ok(access) = vad::access_of(protect) else { return Done(Fault::Denied) };
    let allowed = match kind {
        AccessKind::Read => access.read,
        AccessKind::Write => access.write,
        AccessKind::Execute => access.execute,
    };
    if !allowed {
        return Done(Fault::Denied);
    }
    let guard = protect & vad::PAGE_GUARD != 0;
    let image = at.kind == vad::MEM_IMAGE;
    let of_section = image || at.kind == vad::MEM_MAPPED;
    // Section views (data and image) map their pages at the first touch.
    // Looked up before the space is locked (the order: a section's pages,
    // then the space).
    let mut found = match of_section && !guard {
        true => super::section::resident(process, &views, addr, at.run),
        false => None,
    };
    let mut space = space_of.lock();
    let there = match space.look(addr) {
        platform::Leaf::Absent => false,
        platform::Leaf::Mapped => true,
        // Read back first (`resolve`), with no lock held; nothing below may
        // map over its token.
        platform::Leaf::PagedOut => return Done(Fault::PagedOut),
    };
    if guard {
        drop(space);
        *came_to = FaultKind::Guard;
        return Done(guard_hit(process, &mut vad, addr, protect & !vad::PAGE_GUARD));
    }
    let frame = found.as_ref().and_then(|f| f.frame());
    if of_section && !there && frame.is_none() {
        return Step::Make { image };
    }
    *hold = found.as_mut().and_then(|f| f.take_hold());
    // The guards must go in the reverse order of taking (dropping `views`
    // first turned interrupts back on with the VAD lock still held; lockdep
    // then saw that lock held across a preemption): all stay to the end.
    if kind == AccessKind::Write && is_write_copy(protect) {
        *came_to = FaultKind::Copy;
        return Done(copy_on_write(&mut space, &mut vad, addr, protect, frame));
    }
    let flags = flags_for(protect);
    let done = match found {
        _ if there => {
            // Present and allowed by the VAD: a write to a page whose frame
            // a fork shares (copy-on-write: copied now, or made writable if
            // the other owners are gone), or a stale PTE (another
            // processor's fault on the page mapped it first): re-synced.
            *came_to = FaultKind::There;
            match kind {
                AccessKind::Write => space.make_writable(addr, flags).is_ok(),
                _ => space.set_flags(addr, flags).is_ok(),
            }
        }
        Some(found) => {
            *came_to = FaultKind::Section;
            let mapped = found.map(&mut space, flags);
            super::stats::mapped_around(mapped.as_ref().map_or(0, |n| n.saturating_sub(1)));
            mapped.is_ok()
        }
        None => {
            *came_to = FaultKind::Zero;
            space.map_zero_page(addr, flags).is_ok()
        }
    };
    Done(if done { Fault::Resolved } else { Fault::OutOfMemory })
}

/// A committed page could not be given a frame: the machine is out of
/// memory. The commit charge (nt::charge) makes this rare: what is not
/// charged (the kernel heap, section and image pages) can still use the
/// frames up, so the program sees an access violation; this is logged (once per
/// process) and counted in the ledger so it is not mistaken for a bug.
fn out_of_memory(process: &Process, addr: u64) {
    let (free, total) = platform::frame_stats();
    super::ledger::record("user page fault", "out of memory", free);
    if !process.oom_logged.swap(true, core::sync::atomic::Ordering::Relaxed) {
        // What holds the frames (atomics only: a fault may hold locks).
        let heap = crate::mm::heap::stats();
        crate::warn!(
            "vm: out of memory in pid {} at {addr:#x} ({free} of {total} frames free; \
             frames in use by {}; heap {} KiB in use, peak {} KiB)",
            process.id,
            platform::FrameUses(platform::frame_uses()),
            heap.in_use / 1024,
            heap.peak_in_use / 1024,
        );
    }
}

/// A write to a copy-on-write page: the page becomes private to this view
/// (a copy of the shared frame, or the frame it already owns) and is
/// reported as PAGE_READWRITE (or PAGE_EXECUTE_READWRITE) from now on.
fn copy_on_write(
    space: &mut platform::UserSpace,
    vad: &mut vad::Vad,
    addr: u64,
    protect: u32,
    section_frame: Option<platform::Frame>,
) -> Fault {
    let page = addr / PAGE_SIZE * PAGE_SIZE;
    let writable = after_copy(protect);
    let flags = flags_for(writable);
    // The copy first, the VAD after: a page the VAD calls private is never
    // the shared frame (after a failed copy the page is still
    // copy-on-write, and the retry copies it).
    let done = match space.mapping(page) {
        Some((frame, true)) => space.map_private_copy(page, frame, flags).is_ok(),
        // Its own copy already, or one a fork shares (copied now).
        Some((_, false)) => space.make_writable(page, flags).is_ok(),
        None => match section_frame {
            Some(frame) => space.map_private_copy(page, frame, flags).is_ok(),
            None => space.map_zero_page(page, flags).is_ok(),
        },
    };
    // Only an allocation fails in the VAD (the page is committed); the
    // private page stays mapped and the retry finds it.
    if done && vad.protect(page, PAGE_SIZE, writable).is_ok() {
        Fault::Resolved
    } else {
        Fault::OutOfMemory
    }
}

/// A touched guard page: the guard is removed. In the current thread's
/// stack (a WOW64 thread's 32-bit one too: its TEB32's), the guard moves
/// one page down and StackLimit follows, silently, while the stack the
/// thread keeps for its overflow handling (TEB GuaranteedStackBytes,
/// from SetThreadStackGuarantee; 64-bit stacks) still fits below the new
/// guard, above the bottom page that stays reserved. Otherwise the stack
/// overflows: the pages of the guarantee below the touched one are
/// committed without a guard, StackLimit goes to the lowest, and the
/// exception is dispatched on them. Elsewhere the program gets
/// STATUS_GUARD_PAGE_VIOLATION.
fn guard_hit(process: &Process, vad: &mut vad::Vad, addr: u64, protect: u32) -> Fault {
    use super::layout::{teb, wow64::teb32};
    let page = addr / PAGE_SIZE * PAGE_SIZE;
    // (the stack, where its StackLimit is, that field's width, the
    // guarantee rounded up to pages)
    let stack = super::thread::current_stack(process)
        .map(|(t, bottom, base)| ((t + teb::STACK_LIMIT, bottom, base), 8, guarantee(process, t)))
        .filter(|((_, bottom, base), _, _)| (*bottom..*base).contains(&page))
        .or_else(|| {
            super::thread::current_stack32(process)
                .map(|(t, bottom, base)| ((t + teb32::STACK_LIMIT, bottom, base), 4, 0))
        });
    let (result, new_limit) = {
        if vad.protect(page, PAGE_SIZE, protect).is_err() {
            return Fault::OutOfMemory;
        }
        match stack {
            Some(((limit_at, bottom, base), width, kept)) if (bottom..base).contains(&page) => {
                let next = page - PAGE_SIZE;
                let room = next > bottom && next - bottom > kept;
                let grown = room
                    && match vad.page(next) {
                        Some(PageState { committed: true, .. }) => true,
                        Some(_) => vad.commit(next, PAGE_SIZE, protect | vad::PAGE_GUARD).is_ok(),
                        None => false,
                    };
                let (result, limit) = if grown {
                    (Fault::Resolved, page)
                } else {
                    // The guarantee's pages, above the reserved bottom one.
                    let low = page.saturating_sub(kept).max(bottom + PAGE_SIZE).min(page);
                    let low = if low < page && vad.commit(low, page - low, protect).is_err() {
                        page
                    } else {
                        low
                    };
                    crate::warn!(
                        "vm: stack overflow in pid {} at {addr:#x} (stack {bottom:#x}..{base:#x}; \
                         guarantee {kept:#x}, handling on {low:#x}..{page:#x} and the touched page)",
                        process.id
                    );
                    (Fault::Raise(NtStatus::STACK_OVERFLOW), low)
                };
                charge::sync(process, vad.private_commit());
                (result, Some((limit_at, limit, width)))
            }
            _ => (Fault::Raise(NtStatus::GUARD_PAGE_VIOLATION), None),
        }
    };
    let Some(space_of) = process.space_now() else { return Fault::Denied };
    let mut space = space_of.lock();
    if space.is_mapped(page) {
        let _ = space.set_flags(page, flags_for(protect));
    }
    if let Some((at, limit, width)) = new_limit {
        let _ = space.write(at, &limit.to_le_bytes()[..width]);
    }
    result
}

/// The current thread's TEB GuaranteedStackBytes, rounded up to pages.
fn guarantee(process: &Process, teb_at: u64) -> u64 {
    let Some(space_of) = process.space_now() else { return 0 };
    let mut b = [0u8; 4];
    if space_of.lock().read(teb_at + super::layout::teb::GUARANTEED_STACK_BYTES, &mut b).is_err() {
        return 0;
    }
    u64::from(u32::from_le_bytes(b)).div_ceil(PAGE_SIZE) * PAGE_SIZE
}

/// Re-applies VAD state to the page tables for `[start, start + size)`:
/// committed pages get their flags, others lose their frame. The caller
/// holds the VAD lock from its change to this (see `resolve_once`).
pub fn sync_range(process: &Process, vad: &vad::Vad, start: u64, size: u64) {
    // Only mapped pages have anything to sync: they are visited, absent
    // page tables skipped (a free or protect of a large, mostly untouched
    // range costs its mapped pages). An exited process has no space to
    // sync (`process::release_space`), and nothing left to sync it to.
    let Some(space_of) = process.space_now() else { return };
    let mut space = space_of.lock();
    let end = start + size;
    let mut next = space.next_mapped(start, end);
    while let Some(addr) = next {
        match vad.page(addr) {
            Some(PageState { committed: true, protect }) => {
                let _ = space.set_flags(addr, flags_for(protect));
            }
            _ => {
                space.unmap_page(addr);
            }
        }
        next = space.next_mapped(addr + PAGE_SIZE, end);
    }
}

/// `eagercommit` (kernel command line, a diagnostic): committed private
/// pages get their frames at once instead of at the first touch, so user
/// code takes no demand-zero page faults (tells page-fault bugs from
/// others).
pub static EAGER_COMMIT: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Maps zeroed frames for the committed, accessible, not yet mapped pages
/// of `[start, start + size)` (`eagercommit`). Best effort: a page left
/// out is still mapped at its first touch.
fn map_now(process: &Process, vad: &vad::Vad, start: u64, size: u64) {
    let Some(space_of) = process.space_now() else { return };
    let mut space = space_of.lock();
    let mut addr = start;
    while addr < start + size {
        if let Some(PageState { committed: true, protect }) = vad.page(addr)
            && protect & vad::PAGE_GUARD == 0
            && !is_write_copy(protect)
            && vad::access_of(protect).is_ok_and(|a| a.read || a.write)
            && !space.is_mapped(addr)
            && space.swapped(addr).is_none()
            && space.map_zero_page(addr, flags_for(protect)).is_err()
        {
            return;
        }
        addr += PAGE_SIZE;
    }
}

pub const MEM_RESET: u32 = 0x8_0000;
/// Windows 8+: takes back a MEM_RESET; succeeds when the data is intact.
pub const MEM_RESET_UNDO: u32 = 0x100_0000;
pub const MEM_TOP_DOWN: u32 = 0x10_0000;
pub const MEM_DECOMMIT: u32 = 0x4000;
pub const MEM_RELEASE: u32 = 0x8000;

/// NtAllocateVirtualMemory core: returns the final (base, size). A commit
/// that would pass the commit limit grows the page file first (with no
/// lock held), as Windows grows a system-managed one, and is tried again.
pub fn allocate(
    process: &Process,
    base: u64,
    size: u64,
    kind: u32,
    protect: u32,
) -> Result<(u64, u64), NtStatus> {
    process.live_space()?;
    let mut need = 0;
    match allocate_once(process, base, size, kind, protect, &mut need) {
        Err(NtStatus::COMMITMENT_LIMIT) if need > 0 => {
            let (committed, _) = charge::committed();
            let short = (committed + need).saturating_sub(charge::limit());
            if short > 0 && super::pagefile::grow(short) {
                allocate_once(process, base, size, kind, protect, &mut need)
            } else {
                Err(NtStatus::COMMITMENT_LIMIT)
            }
        }
        other => other,
    }
}

fn allocate_once(
    process: &Process,
    base: u64,
    size: u64,
    kind: u32,
    protect: u32,
    need: &mut u64,
) -> Result<(u64, u64), NtStatus> {
    let known = vad::MEM_COMMIT | vad::MEM_RESERVE | MEM_RESET | MEM_TOP_DOWN;
    // MEM_RESET_UNDO goes alone.
    let alone = kind == MEM_RESET_UNDO;
    if !alone
        && (kind & !known != 0 || kind & (vad::MEM_COMMIT | vad::MEM_RESERVE | MEM_RESET) == 0)
    {
        return Err(NtStatus::INVALID_PARAMETER_5);
    }
    if kind & (MEM_RESET | MEM_RESET_UNDO) != 0 {
        // MEM_RESET "cannot be used with any other value", and its
        // protection, though ignored, must be a valid one (VirtualAlloc).
        // Measured on Windows (vm_test): with another type it is
        // STATUS_INVALID_PARAMETER, and at a base that is not page aligned
        // STATUS_CONFLICTING_ADDRESSES.
        if kind & MEM_RESET != 0 {
            if kind != MEM_RESET {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            vad::access_of(protect)?;
            if !base.is_multiple_of(PAGE_SIZE) {
                return Err(NtStatus::CONFLICTING_ADDRESSES);
            }
        }
        // Contents may be discarded; keeping them is a valid implementation
        // (and MEM_RESET_UNDO then finds them intact: success).
        let (start, end) = vad::page_round(base, size)?;
        if end > vad::USER_MAX {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        return Ok((start, end - start));
    }
    let reserve = kind & vad::MEM_RESERVE != 0 || base == 0;
    // A commit inside an existing allocation that is a view looks at the
    // view's section (`view_commit`): the views lock first, in its order.
    let views = (!reserve).then(|| process.views.lock());
    let mut vad = process.vad.lock();
    charge::sync(process, vad.private_commit());
    let (base, size) = if reserve {
        let at = (base != 0).then_some(base);
        vad.reserve(at, size, protect, vad::MEM_PRIVATE, kind & MEM_TOP_DOWN != 0)?
    } else {
        (base, size)
    };
    if kind & vad::MEM_COMMIT != 0 {
        let protect = match &views {
            Some(views) => view_commit(process, views, &vad, base, protect)?,
            None => protect,
        };
        // Charged before the VAD takes it; a failed commit is given back.
        *need = vad.commit_cost(base, size);
        let charged = charge::try_charge(process, *need);
        let result = charged.and_then(|()| vad.commit(base, size, protect));
        charge::sync(process, vad.private_commit());
        match result {
            Ok(range) => {
                // Pages committed already take the new protection: their
                // mappings follow (as NtProtectVirtualMemory's do).
                sync_range(process, &vad, range.0, range.1);
                if EAGER_COMMIT.load(core::sync::atomic::Ordering::Relaxed) {
                    map_now(process, &vad, range.0, range.1);
                }
                return Ok(range);
            }
            Err(e) => {
                if reserve {
                    let _ = vad.release(base, 0);
                }
                return Err(e);
            }
        }
    }
    Ok((base, size))
}

/// The protection a MEM_COMMIT at `base` (inside an existing allocation)
/// gives its pages. Private memory takes `protect` as it is. An image
/// view and a view of a file's data section are committed whole and
/// refuse it whatever `protect` is (STATUS_ALREADY_COMMITTED: "the
/// specified address range is already committed"; measured on Windows:
/// cow_test). A view of a page-file section holds `protect` to the view's
/// protection first (`vad::view_protection`: more is
/// STATUS_SECTION_PROTECTION, measured: section_test); within it, a
/// SEC_RESERVE section's view commits its pages and a SEC_COMMIT
/// section's refuses (STATUS_ALREADY_COMMITTED).
fn view_commit(
    process: &Process,
    views: &[super::section::View],
    vad: &vad::Vad,
    base: u64,
    protect: u32,
) -> Result<u32, NtStatus> {
    let Ok(q) = vad.query(base) else { return Ok(protect) };
    if !is_view(q.kind) {
        return Ok(protect);
    }
    let section =
        views.iter().find(|v| (v.base..v.base + v.size).contains(&base)).map(|v| v.section());
    let on_file = q.kind == vad::MEM_IMAGE || section.is_some_and(|s| s.on_file());
    let refuse = |why: &str| {
        crate::info!(
            "vm: pid {}: MEM_COMMIT {protect:#x} refused in the {} at {:#x}: {why} \
             (STATUS_ALREADY_COMMITTED)",
            process.id,
            if q.kind == vad::MEM_IMAGE { "image" } else { "view" },
            q.allocation_base,
        );
        NtStatus::ALREADY_COMMITTED
    };
    if on_file {
        return Err(refuse("a file's pages, committed whole"));
    }
    let protect = within_view(process, &q, protect, "MEM_COMMIT")?;
    if !section.is_some_and(|s| s.attributes & super::section::SEC_RESERVE != 0) {
        return Err(refuse("committed whole"));
    }
    Ok(protect)
}

/// NtFreeVirtualMemory core.
pub fn free(
    process: &Process,
    base: u64,
    size: u64,
    free_type: u32,
    by: vad::By,
) -> Result<(u64, u64), NtStatus> {
    process.live_space()?;
    // The kind is checked under the hold that frees: a view mapped at once
    // where the range was must not lose its VAD allocation here.
    let mut vad = process.vad.lock();
    if vad.query(base).is_ok_and(|q| is_view(q.kind)) {
        return Err(NtStatus::UNABLE_TO_DELETE_SECTION);
    }
    let (range, how) = match free_type {
        MEM_DECOMMIT => (vad.decommit(base, size)?, vad::How::Decommitted),
        MEM_RELEASE => (vad.release(base, size)?, vad::How::Released),
        _ => return Err(NtStatus::INVALID_PARAMETER_4),
    };
    // A fault here afterwards is the one the map cannot answer from its
    // allocations, because there is nothing left to read (vad::Gone).
    vad.record_gone(range.0, range.0 + range.1, how, by);
    charge::sync(process, vad.private_commit());
    // Before the VAD lock goes: memory allocated at once at the same place
    // must not find these frames still mapped (and their old contents).
    sync_range(process, &vad, range.0, range.1);
    Ok(range)
}

/// NtProtectVirtualMemory core: returns (old protection, base, size).
/// Without `new_code` it makes no code (`Vad::makes_code`:
/// STATUS_DYNAMIC_CODE_BLOCKED), asked under the lock the change is made
/// under, so that no other thread changes the pages in between.
pub fn protect(
    process: &Process,
    base: u64,
    size: u64,
    new: u32,
    new_code: bool,
) -> Result<(u32, u64, u64), NtStatus> {
    process.live_space()?;
    let mut vad = process.vad.lock();
    if !new_code && vad.makes_code(base, size, new) {
        return Err(NtStatus::DYNAMIC_CODE_BLOCKED);
    }
    // A view's pages stay within its protection (`vad::view_protection`),
    // checked under the same hold as the change (a range is inside one
    // allocation, or `Vad::protect` refuses it).
    let new = match vad.query(base) {
        // A caching modifier on a view's pages is refused as an invalid
        // fourth parameter (measured on Windows: section_test).
        Ok(q) if is_view(q.kind) && new & (vad::PAGE_NOCACHE | vad::PAGE_WRITECOMBINE) != 0 => {
            crate::info!(
                "vm: pid {}: protection {new:#x} refused in the view at {:#x}: caching modifiers \
                 are for private memory (STATUS_INVALID_PARAMETER_4)",
                process.id,
                q.allocation_base,
            );
            return Err(NtStatus::INVALID_PARAMETER_4);
        }
        Ok(q) if is_view(q.kind) => within_view(process, &q, new, "protection")?,
        _ => new,
    };
    let result = vad.protect(base, size, new)?;
    sync_range(process, &vad, result.1, result.2);
    Ok(result)
}

/// Registers an already mapped (or demand-zero) region in the VAD.
pub fn register(
    process_vad: &mut vad::Vad,
    base: u64,
    size: u64,
    kind: u32,
    protect: u32,
) -> Result<(), NtStatus> {
    process_vad.reserve(Some(base), size, protect, kind, false)?;
    process_vad.commit(base, size, protect)?;
    Ok(())
}
