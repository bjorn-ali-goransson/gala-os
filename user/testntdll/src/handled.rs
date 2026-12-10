//! The account of the exceptions a program's own handlers take.
//!
//! An exception a handler takes ends nothing: the dispatcher resumes the
//! thread, no crash report is written and no gap is reported, so without
//! an account of it nothing anywhere names such an exception -- and a
//! program that raises one in a loop (DXVK's d3d11.dll throws a C++
//! exception, catches it at its landing pad and throws the next one)
//! looks exactly like a thread quietly at work. The kernel's exception
//! path sees only the exceptions the kernel delivered, and a raise is
//! dispatched entirely in user mode, so the account belongs here: a
//! handler either continues the thread where the exception happened or
//! unwinds it to itself, and both of those resumes are ntdll's own
//! (`dispatch_exception`'s NtContinue, and RtlUnwindEx's: the landing
//! pad of a C++ catch is reached by the second, so the first alone
//! missed every throw DXVK's loop catches).
//!
//! A system call per exception would be millions of them on a path that
//! costs nothing on Windows, so the account is kept here and reported
//! sparsely: the first exception of each distinct (code, raise address)
//! pair, and then each time that pair's count reaches the next power of
//! ten. The kernel decodes what was thrown and writes the row
//! (`nt::crashreport::handled`), because reading the thrown object there
//! costs a failed read where reading it here would risk a nested fault
//! inside the dispatcher, and the modules an address belongs to are the
//! kernel's to resolve.

use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

/// Distinct (code, raise address) pairs the account keeps. A program
/// raising at more sites than this loses the ones after them: what the
/// account is for is naming a loop, and a loop is one pair.
const PAIRS: usize = 64;

/// A bare unwind: RtlUnwindEx called with no exception record of its
/// own, which unwinds a program's frames without an exception to handle
/// (a `return` out of a __try, Rust's panic). The record ntdll makes for
/// it is no exception of the program's and is not accounted for.
const STATUS_UNWIND: u32 = 0xc000_0027;

/// EXCEPTION_RECORD.ExceptionAddress, which is pointer-sized in both
/// layouts (the 64-bit record's fields before it are padded to it).
#[cfg(target_pointer_width = "64")]
const ER_ADDRESS: usize = 0x10;
#[cfg(target_pointer_width = "32")]
const ER_ADDRESS: usize = 0x0c;

/// One pair: the exception's code and the address it was raised at, how
/// many of them this pair has taken, and the count the next report is
/// made at.
struct Pair {
    code: AtomicU32,
    at: AtomicUsize,
    count: AtomicUsize,
    next: AtomicUsize,
}

static TABLE: [Pair; PAIRS] = [const {
    Pair {
        code: AtomicU32::new(0),
        at: AtomicUsize::new(0),
        count: AtomicUsize::new(0),
        next: AtomicUsize::new(1),
    }
}; PAIRS];

/// Pairs taken, in order; slots past it are untouched.
static USED: AtomicUsize = AtomicUsize::new(0);
/// The pair the last exception was, tried before the others: a loop
/// raises the same exception at the same address every time, so the
/// whole account is then two loads, an add and a compare.
static LAST: AtomicUsize = AtomicUsize::new(0);

/// Accounts for one exception a handler took: `record` is its
/// EXCEPTION_RECORD, `resume` the pc the dispatcher is about to resume
/// the thread at (its landing pad, for a C++ catch).
pub(crate) fn note(record: *const u8, resume: usize) {
    // SAFETY: an EXCEPTION_RECORD, whose ExceptionCode is its first
    // field and whose ExceptionAddress is at ER_ADDRESS.
    let (code, at) = unsafe {
        (
            record.cast::<u32>().read_unaligned(),
            record.add(ER_ADDRESS).cast::<usize>().read_unaligned(),
        )
    };
    if code == STATUS_UNWIND {
        return;
    }
    let Some(pair) = find(code, at) else { return };
    let count = pair.count.fetch_add(1, Ordering::Relaxed).saturating_add(1);
    if count < pair.next.load(Ordering::Relaxed) {
        return;
    }
    // The next report is a tenfold of this one, so a loop is named by
    // the order of magnitude it reached and a few million exceptions
    // cost a handful of calls. Two threads on one pair may report the
    // same count, which costs a line and not correctness.
    pair.next.store(count.saturating_mul(10), Ordering::Relaxed);
    crate::GalaHandledException(
        record,
        resume,
        count,
        usize::from(cfg!(target_pointer_width = "32")),
    );
}

/// The pair for this exception, taking a free slot for one not seen
/// before; None: the table is full of other pairs. Two threads raising
/// the same new exception at once may take a slot each, which splits
/// that pair's count between two rows that both name it.
fn find(code: u32, at: usize) -> Option<&'static Pair> {
    let last = LAST.load(Ordering::Relaxed);
    if let Some(pair) = TABLE.get(last)
        && pair.code.load(Ordering::Relaxed) == code
        && pair.at.load(Ordering::Relaxed) == at
    {
        return Some(pair);
    }
    let used = USED.load(Ordering::Acquire).min(PAIRS);
    for (i, pair) in TABLE[..used].iter().enumerate() {
        if pair.code.load(Ordering::Relaxed) == code && pair.at.load(Ordering::Relaxed) == at {
            LAST.store(i, Ordering::Relaxed);
            return Some(pair);
        }
    }
    if used >= PAIRS {
        return None;
    }
    let pair = TABLE.get(USED.fetch_add(1, Ordering::AcqRel))?;
    pair.code.store(code, Ordering::Relaxed);
    pair.at.store(at, Ordering::Relaxed);
    LAST.store(USED.load(Ordering::Relaxed) - 1, Ordering::Relaxed);
    Some(pair)
}
