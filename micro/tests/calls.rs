//! System calls whose answers were not Windows': each test is a program of
//! a few calls, and what they return.
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

mod common;
use common::{CONTEXTS, Call, DATA, ME, PROCESS, TABLE, TEBS, call, program, run};

const OUT: u64 = DATA + 0x3000;
/// Where `results` keeps the statuses.
const KEPT: u64 = DATA + 0x5800;

const QPC: u64 = 0x31;
const CREATE_EVENT: u64 = 0x48;
const CREATE_THREAD: u64 = 0x4e;
const DUPLICATE: u64 = 0x3c;
const CLOSE: u64 = 0x0f;
const WAIT: u64 = 0x04;
const WAIT_MANY: u64 = 0x5b;
const ALLOCATE: u64 = 0x18;
const PROTECT: u64 = 0x50;
const WRITE: u64 = 0x08;
const DELAY: u64 = 0x34;
const EVENT_ALL: u64 = 0x1f_0003;
const AV: u64 = 0xc000_0005;

/// Each call's status in order (whichever script makes it), then the
/// first words at `OUT`.
fn results(mut calls: Vec<Call>) -> (Vec<u64>, [u64; 8]) {
    let n = calls.len() as u64;
    calls.iter_mut().zip(0..).for_each(|(c, n)| c.store = KEPT + 8 * n);
    let last = calls.iter().map(|c| c.script).max().unwrap_or(0);
    let tell = |at, len| Call { script: last, ..call(WRITE, &[4, 0, 0, 0, OUT + 0x800, at, len]) };
    calls.push(tell(KEPT, 8 * n));
    calls.push(tell(OUT, 64));
    calls.push(Call { script: last, ..call(0x2c, &[PROCESS, 0]) });
    let (outcome, out) = run(&program(&calls), 64, 1_000_000).unwrap();
    let log = String::from_utf8_lossy(&out).into_owned();
    assert_eq!(outcome.map(|o| o.status), Some(0), "{log}");
    let end = b"micro: hostile.exe: exit";
    let end = out.windows(end.len()).rposition(|w| w == end).unwrap();
    let words: Vec<u64> = out[end - 64 - 8 * n as usize..end]
        .chunks(8)
        .map(|w| u64::from_le_bytes(w.try_into().unwrap()))
        .collect();
    let (kept, at_out) = words.split_at(n as usize);
    (kept.to_vec(), at_out.try_into().unwrap())
}

fn statuses(calls: Vec<Call>) -> Vec<u64> {
    results(calls).0
}

/// Values in `DATA`'s first page (`common::VALUES`).
fn value(v: u64) -> u64 {
    DATA + 8 * common::VALUES.iter().position(|x| *x == v).unwrap() as u64
}

fn event(out: u64, access: u64, signaled: u64) -> Call {
    call(CREATE_EVENT, &[out, access, 0, 0, signaled])
}

/// A thread's output may be on the part of its stack it has not touched:
/// the stack grows for the kernel's write as for its own.
#[test]
fn output_below_the_committed_stack() {
    let (s, out) = results(vec![
        call(QPC, &[0x1_dff8, 0]),
        call(QPC, &[0x1_cff8, 0]),
        // Across the new guard page and the page above it.
        call(QPC, &[0x1_bffc, 0]),
        // MEMORY_BASIC_INFORMATION of the page below: the guard.
        call(0x23, &[PROCESS, 0x1_a000, 0, OUT, 48, 0]),
    ]);
    assert_eq!(s, [0; 4]);
    assert_eq!((out[3], out[4]), (0x1000, 0x104_0000_1000));
}

/// A guard page elsewhere is taken once, by a system call too.
#[test]
fn output_on_a_guard_page() {
    let s = statuses(vec![
        call(PROTECT, &[PROCESS, value(DATA + 0x3000), value(0x1000), 0x104, DATA + 0x4000]),
        call(QPC, &[DATA + 0x3800, 0]),
        call(QPC, &[DATA + 0x3800, 0]),
    ]);
    assert_eq!(s, [0, 0x8000_0001, 0]);
}

/// The outputs are checked before the call does anything.
#[test]
fn nothing_happens_when_the_outputs_cannot_be_written() {
    let (zero, page) = (TABLE + 128 * 9 + 8, TABLE + 128 * 9 + 16); // the last call's arguments
    let (s, out) = results(vec![
        event(OUT + 8, EVENT_ALL, 0),
        call(ALLOCATE, &[PROCESS, zero, 0, page, 0x3000, 4]),
        // The first fit is still where the first would have been.
        call(ALLOCATE, &[PROCESS, OUT, 0, value(0x1000), 0x3000, 4]),
        call(0x1e, &[PROCESS, OUT, page, 0x8000]),
        call(PROTECT, &[PROCESS, OUT, value(0x1000), 2, zero]),
        call(QPC, &[0x3_0000, 0]), // so it is neither free nor read-only
        event(OUT + 16, EVENT_ALL, 0),
        call(CLOSE, &[8]),
        call(CLOSE, &[12]),
        call(0x7f2e, &[0, 0x1000]),
    ]);
    assert_eq!(s, [0, AV, 0, AV, AV, 0, 0, 0, 0, 0]);
    assert_eq!(out[..3], [0x3_0000, 8, 12]);
}

/// GetCurrentThread() is duplicated to get a real handle.
#[test]
fn duplicate_the_current_thread() {
    let (s, out) = results(vec![
        call(DUPLICATE, &[PROCESS, ME, PROCESS, OUT, 0, 0, 2]),
        call(WAIT, &[8, 0, value(0)]),
        call(CLOSE, &[8]),
    ]);
    assert_eq!((&s[..], out[0]), (&[0, 0x102, 0][..], 8));
}

/// DUPLICATE_CLOSE_SOURCE closes the source whatever else happens, and
/// only closes it without a target.
#[test]
fn duplicate_closes_its_source() {
    let s = statuses(vec![
        event(OUT, EVENT_ALL, 0),
        event(OUT, EVENT_ALL, 0),
        call(DUPLICATE, &[PROCESS, 8, PROCESS, 8, 0, 0, 3]), // nowhere to write to
        call(CLOSE, &[8]),
        call(DUPLICATE, &[PROCESS, 12, 0, 0, 0, 0, 1]),
        call(CLOSE, &[12]),
    ]);
    assert_eq!(s, [0, 0, AV, 0xc000_0008, 0, 0xc000_0008]);
}

/// The current thread is the caller, not the one in the first slot.
#[test]
fn resume_the_current_thread() {
    let thread = |script, context: u64, suspended| Call {
        script,
        ..call(
            CREATE_THREAD,
            &[OUT + 8, 0x1f_ffff, 0, PROCESS, 0, CONTEXTS + 0x500 * context, TEBS, suspended],
        )
    };
    let by = |script, c| Call { script, ..c };
    let (s, out) = results(vec![
        thread(0, 1, 0), // script 2; script 0 ends and leaves its slot
        by(1, call(QPC, &[0, 0])),
        by(2, call(WAIT, &[8, 0, value((-1000i64) as u64)])),
        thread(2, 0, 1), // script 1, suspended, in the first slot
        by(2, call(0x52, &[ME, OUT])),
        by(2, call(DELAY, &[0, value((-1_000_000i64) as u64)])),
    ]);
    // The second (script 1's, which would fail) was never made.
    assert_eq!((&s[..], out[0]), (&[0, 0, 0x102, 0, 0, 0][..], 0));
}

/// NtWaitForMultipleObjects' refusals.
#[test]
fn waits_that_cannot_be() {
    let mut calls: Vec<Call> = (0..5).map(|_| event(OUT, EVENT_ALL, 1)).collect();
    calls.extend([
        call(DUPLICATE, &[PROCESS, 8, PROCESS, OUT, 0, 0, 2]),
        call(DUPLICATE, &[PROCESS, 8, PROCESS, OUT + 8, 0, 0, 2]),
        call(WAIT_MANY, &[2, OUT, 0, 0, 0]), // two handles, one event
        call(WAIT_MANY, &[2, OUT, 1, 0, 0]),
        call(WAIT_MANY, &[1, value(8), 2, 0, 0]),
    ]);
    assert_eq!(statuses(calls)[5..], [0, 0, 0xc000_0030, 0, 0xc000_00f1]);
}

/// Generic rights and MAXIMUM_ALLOWED are the object type's own.
#[test]
fn generic_access() {
    for (access, set, wait) in [
        (0x1000_0000, 0, 0),
        (0x200_0000, 0, 0),
        (0x4000_0000, 0, 0xc000_0022),
        (0x2000_0000, 0xc000_0022, 0),
        (0x8000_0000, 0xc000_0022, 0xc000_0022),
    ] {
        let s = statuses(vec![
            event(OUT, access, 1),
            call(0x0e, &[8, 0]),
            call(WAIT, &[8, 0, value(0)]),
        ]);
        assert_eq!(s, [0, set, wait], "{access:#x}");
    }
}

/// CLIENT_ID may be left out.
#[test]
fn a_thread_without_a_client_id() {
    let s = statuses(vec![
        call(CREATE_THREAD, &[OUT, 0x1f_ffff, 0, PROCESS, 0, CONTEXTS, TEBS, 0]),
        call(WAIT, &[8, 0, 0]),
    ]);
    assert_eq!(s, [0, 0]);
}

/// A thread that is not made leaves no handle.
#[test]
fn a_failed_thread_leaves_no_handle() {
    let s = statuses(vec![
        call(CREATE_THREAD, &[OUT, 0x1f_ffff, 0, PROCESS, 8, CONTEXTS, TEBS, 1]),
        call(CLOSE, &[8]),
    ]);
    assert_eq!(s, [AV, 0xc000_0008]);
}

/// Refusals of NtAllocateVirtualMemory: an allocation type that is none,
/// and a commit in the image.
#[test]
fn allocations_refused() {
    let base = value(DATA + 0x3000);
    let s = statuses(vec![
        call(ALLOCATE, &[PROCESS, OUT, 0, value(0x1000), 0x4000, 4]),
        call(ALLOCATE, &[PROCESS, OUT, 0, value(0x1000), 0, 4]),
        call(ALLOCATE, &[PROCESS, base, 0, value(0x1000), 0x1000, 4]),
    ]);
    assert_eq!(s, [0xc000_00f3, 0xc000_00f3, 0xc000_0021]);
}

/// A time that must be there, and a period that cannot be.
#[test]
fn times_refused() {
    let s = statuses(vec![
        call(0xd9, &[OUT, EVENT_ALL, 0, 0]),
        call(0x19e, &[8, 0, 0, 0, 0, 0, 0]),
        call(0x19e, &[8, value(0), 0, 0, 0, u64::MAX, 0]),
        call(DELAY, &[0, 0]),
    ]);
    assert_eq!(s, [0, 0xc000_00f0, 0xc000_00f4, AV]);
}

/// Memory that takes no RAM can be large: writing it out is refused, not
/// done in one call that lasts for hours.
#[test]
fn a_flood_of_output() {
    let s = statuses(vec![
        call(ALLOCATE, &[PROCESS, OUT + 8, 0, value(1 << 32), 0x3000, 4]),
        call(WRITE, &[4, 0, 0, 0, OUT + 0x20, 0x10_0000, 0xffff_ffff]),
    ]);
    assert_eq!(s, [0, 0xc000_0017]);
}

/// Threads come and go with everything of theirs: only so many fit at a
/// time, but any number one after the other.
#[test]
fn threads_leave_nothing() {
    let mut calls = Vec::new();
    for _ in 0..80 {
        calls.push(call(CREATE_THREAD, &[OUT, 0x1f_ffff, 0, PROCESS, 0, CONTEXTS, TEBS, 0]));
        calls.push(call(WAIT, &[8, 0, 0]));
        calls.push(call(CLOSE, &[8]));
    }
    let (outcome, _) = run(&program(&calls), 16, 1_000_000).unwrap();
    assert_eq!(outcome.map(|o| (o.status, o.gaps)), Some((0, 0)));
}
