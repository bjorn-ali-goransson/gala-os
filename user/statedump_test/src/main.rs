//! A program that never ends, on purpose: the test of xtask's state dump
//! on a timeout (docs/OBSERVABILITY.md, "State dump"). Its main
//! thread waits for ever on an event nobody sets (NtWaitForSingleObject)
//! and a second thread spins in user code; a third waits for ever on a
//! keyed event (as a lock does; the dump names the key, the value there
//! and the waiters queued for it, and the caller of the system call stub
//! with its module); a fourth takes a handful of access violations that
//! its vectored handler continues past, as a program carrying on through
//! faults of its own does, and the dump must account for them (an
//! exception a handler takes ends nothing and leaves no crash report, so
//! the dump's count of them and ntdll's report of the first of each
//! (code, place) pair are all there is of them); a fifth raises exceptions of its own
//! (RtlRaiseException) that its handler continues past, which no fault
//! and so no part of the kernel's exception path sees at all -- only
//! NtContinue does, and the dump must account for that too, as must
//! ntdll's report of the loop they go round (its first, and then each
//! tenfold of its count). On Windows it hangs the same way. The boot scenario `statedump` lets it time out after a few
//! seconds: xtask then injects an NMI and the kernel's dump must show all
//! of them (the wait with its event, the spinning thread's CPU in user
//! mode, the faults handed to the fourth), every CPU and the flight
//! recorder; in gala-um, SIGQUIT asks for the same dump.
//!
//! A sixth waits for several objects at once (NtWaitForMultipleObjects:
//! a semaphore of its own, signalled, and the event nobody sets, all of
//! them), where the dump used to say which call the thread was in and
//! not one word of what it was waiting for -- the handles of such a wait
//! are in an array the call points at, not in its first argument. Word's
//! main thread sits in exactly that call.
//!
//! A seventh waits with a deadline (a thousand seconds), where every
//! other thread here waits for ever. What a wait means to do is in the
//! timeout the call points at and nowhere else, so until the dump read
//! it a thread stopped for ever and a thread about to come back looked
//! the same.
//!
//! Prints `statedump_test: waiting` once every thread is where it stays.
//!
//! It also leaves a note on C: (`\Users\Public\statedump_test.note`),
//! which the scenario names in `dump=`. A run that times out never
//! reaches the end of its programs, and so never reaches the end-of-run
//! `dump=` step: the state dump is the only place those lines can come
//! from, and a program's own log is what explains a program that stopped
//! for reasons the kernel cannot see.

#![no_std]
#![no_main]

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use ntrt::*;

const EVENT_ALL_ACCESS: u32 = 0x1f_0003;
const NOTIFICATION_EVENT: u32 = 0;
const EXCEPTION_CONTINUE_EXECUTION: i32 = -1;
const EXCEPTION_CONTINUE_SEARCH: i32 = 0;
const STATUS_ACCESS_VIOLATION: u32 = 0xc000_0005;

static SPINNING: AtomicBool = AtomicBool::new(false);

/// What the faulting thread's store writes, and reads back afterwards:
/// the retried store must have gone through.
const WRITTEN: u32 = 0x5a5a_5a5a;

/// How many faults the fourth thread takes before it settles down, so
/// that the dump's account of them is a number this test can name.
const FAULTS_WANTED: u32 = 4;

/// The page the fourth thread's store faults on, for its handler to make
/// writable (0 until it is allocated).
static FAULT_PAGE: AtomicUsize = AtomicUsize::new(0);

/// How many of those faults have been continued past.
static FAULTS: AtomicU32 = AtomicU32::new(0);

/// The exception the fifth thread raises itself: a code of its own, so
/// that no other exception in this process can be taken for one of its.
const RAISED: u32 = 0xe0a1_a000;

/// How many times the fifth thread raises it before it settles down, so
/// that the dump's account of its resumes is a number this test names.
const RAISES_WANTED: u32 = 17;

/// How many of those raises have been continued past. Counted after the
/// raise has returned, not in the handler: the kernel's account is made
/// as it resumes the thread, which is later than the handler, so a count
/// kept in the handler could say the last raise was done before the dump
/// could have seen it.
static RAISES: AtomicU32 = AtomicU32::new(0);

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn NtCreateKeyedEvent(h: *mut Handle, access: u32, attrs: *const u8, flags: u32) -> NtStatus;
    fn NtWaitForKeyedEvent(h: Handle, key: usize, alertable: u8, timeout: *const i64) -> NtStatus;
}

/// EXCEPTION_POINTERS, a vectored handler's one argument.
#[repr(C)]
struct Pointers {
    record: *const u32,
    _context: *mut u8,
}

/// An EXCEPTION_RECORD as RtlRaiseException takes it: flags 0 is a
/// continuable exception, and a handler that continues execution resumes
/// the raiser at its return address.
#[repr(C)]
struct Record {
    code: u32,
    flags: u32,
    inner: u64,
    address: u64,
    parameters: u32,
    _pad: u32,
    info: [u64; 15],
}

/// The code of the exception a vectored handler was called for. Both
/// handlers here read it: they are called for every exception in the
/// process, whichever thread raised it, so each must leave the other's
/// to it (EXCEPTION_CONTINUE_SEARCH).
fn code_of(pointers: *mut u8) -> u32 {
    // SAFETY: a vectored handler's EXCEPTION_POINTERS, whose record
    // begins with its ExceptionCode.
    unsafe {
        let p = pointers as *const Pointers;
        *(*p).record
    }
}

/// The key the third thread waits on: a lock word's address, as locks use.
static LOCK_WORD: u64 = 0x6a1a;

/// Waits for ever on the keyed event `h` for `LOCK_WORD`'s address.
extern "C" fn keyed_wait(h: usize) -> ! {
    // SAFETY: a keyed event handle; nobody releases the key.
    unsafe { NtWaitForKeyedEvent(Handle(h), &raw const LOCK_WORD as usize, 0, core::ptr::null()) };
    loop {
        core::hint::spin_loop();
    }
}

/// The fourth thread's vectored handler: it makes the page the store
/// faulted on writable again and has the store retried, so the thread
/// carries on with no handler frame and nothing reported -- the fault
/// loop WINWORD's own threads sit in (ROADMAP OF).
extern "system" fn recommitting(pointers: *mut u8) -> i32 {
    if code_of(pointers) != STATUS_ACCESS_VIOLATION {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    let page = FAULT_PAGE.load(Ordering::SeqCst);
    let (status, _old) = ntrt::protect(page, 0x1000, ntrt::PAGE_READWRITE);
    if status != STATUS_SUCCESS {
        print("statedump_test: the handler could not make the page writable\r\n");
        ntrt::exit(6)
    }
    FAULTS.fetch_add(1, Ordering::SeqCst);
    EXCEPTION_CONTINUE_EXECUTION
}

/// The one store the fourth thread faults on, out of line so that every
/// fault is at the one address however the loop around it is compiled:
/// the dump's count of faults in a row at the same place is the point.
#[inline(never)]
extern "C" fn touch(page: usize) {
    // SAFETY: a committed page of this process, read-only when the store
    // faults and writable by the time the handler has it retried.
    unsafe { core::ptr::write_volatile(page as *mut u32, WRITTEN) };
}

/// Takes `FAULTS_WANTED` access violations its handler continues past,
/// then waits for ever on the event nobody sets: a thread still running
/// with faults behind it, which is all a program that ends on its time
/// limit leaves of them.
extern "C" fn faulting(event: usize) -> ! {
    let (status, page, _) =
        ntrt::allocate(0, 0x1000, ntrt::MEM_COMMIT | ntrt::MEM_RESERVE, ntrt::PAGE_READWRITE);
    if status != STATUS_SUCCESS {
        print("statedump_test: no page to fault on\r\n");
        ntrt::exit(6)
    }
    FAULT_PAGE.store(page, Ordering::SeqCst);
    let add = find_ntdll().and_then(|n| find_export(n, b"RtlAddVectoredExceptionHandler"));
    let Some(add) = add else {
        print("statedump_test: no RtlAddVectoredExceptionHandler\r\n");
        ntrt::exit(6)
    };
    // SAFETY: the documented signature (First, Handler), returning the
    // cookie the handler would be withdrawn with (null: refused).
    let add: extern "system" fn(u32, usize) -> usize = unsafe { core::mem::transmute(add) };
    if add(1, recommitting as *const () as usize) == 0 {
        print("statedump_test: the vectored handler was refused\r\n");
        ntrt::exit(6)
    }
    while FAULTS.load(Ordering::Acquire) < FAULTS_WANTED {
        let (status, _old) = ntrt::protect(page, 0x1000, ntrt::PAGE_READONLY);
        if status != STATUS_SUCCESS {
            print("statedump_test: the page could not be made read-only\r\n");
            ntrt::exit(6)
        }
        touch(page);
        // SAFETY: the page the handler made writable again, holding what
        // the retried store put there.
        if unsafe { core::ptr::read_volatile(page as *const u32) } != WRITTEN {
            print("statedump_test: the retried store did not go through\r\n");
            ntrt::exit(6)
        }
    }
    // Nobody sets it.
    wait(Handle(event), None);
    loop {
        core::hint::spin_loop();
    }
}

/// Spins in user code for ever (no system calls).
extern "C" fn spin(_: usize) -> ! {
    SPINNING.store(true, Ordering::Release);
    let mut n: u64 = 0;
    loop {
        n = core::hint::black_box(n.wrapping_add(1));
        core::hint::spin_loop();
    }
}

/// The fifth thread's vectored handler: it continues execution having
/// done nothing at all, which resumes the raiser at its return address.
/// Nothing faulted, so no page fault, no note and no crash report
/// records the exception, and the thread's line in the dump is the one a
/// thread quietly at work gets -- the loop WINWORD's main thread sits in
/// (ROADMAP OF). NtContinue is the one place in the kernel it passes
/// through, and the dump's account of it is the only trace there is.
extern "system" fn continuing(pointers: *mut u8) -> i32 {
    if code_of(pointers) != RAISED {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    EXCEPTION_CONTINUE_EXECUTION
}

/// The one raise the fifth thread makes, out of line so that every
/// resume goes to the one address however the loop around it is
/// compiled: the dump's count of resumes to the same place is the point.
#[inline(never)]
extern "C" fn raise_once(raise: extern "system" fn(*mut Record)) {
    let mut record = Record {
        code: RAISED,
        flags: 0,
        inner: 0,
        address: 0,
        parameters: 0,
        _pad: 0,
        info: [0; 15],
    };
    raise(&mut record);
}

/// Raises `RAISES_WANTED` exceptions of its own, each continued past,
/// then waits for ever on the event nobody sets: a thread that has gone
/// round the raise-and-continue loop with nothing but NtContinue to
/// show for it.
extern "C" fn raising(event: usize) -> ! {
    let ntdll = find_ntdll();
    let add = ntdll.and_then(|n| find_export(n, b"RtlAddVectoredExceptionHandler"));
    let raise = ntdll.and_then(|n| find_export(n, b"RtlRaiseException"));
    let (Some(add), Some(raise)) = (add, raise) else {
        print("statedump_test: no RtlAddVectoredExceptionHandler or RtlRaiseException\r\n");
        ntrt::exit(7)
    };
    // SAFETY: the documented signature (First, Handler), returning the
    // cookie the handler would be withdrawn with (null: refused).
    let add: extern "system" fn(u32, usize) -> usize = unsafe { core::mem::transmute(add) };
    if add(1, continuing as *const () as usize) == 0 {
        print("statedump_test: the raiser's vectored handler was refused\r\n");
        ntrt::exit(7)
    }
    // SAFETY: ntdll's RtlRaiseException(*ExceptionRecord).
    let raise: extern "system" fn(*mut Record) = unsafe { core::mem::transmute(raise) };
    while RAISES.load(Ordering::Acquire) < RAISES_WANTED {
        raise_once(raise);
        RAISES.fetch_add(1, Ordering::Release);
    }
    // Nobody sets it.
    let _ = wait(Handle(event), None);
    loop {
        core::hint::spin_loop();
    }
}

/// The deadline the seventh thread's wait carries, in the negative 100 ns
/// units NT reads as "from now": a thousand seconds, which is long enough
/// that the wait is still standing when the dump comes and a round number
/// of milliseconds for the dump to be read against.
const DEADLINE_100NS: i64 = -10_000_000_000;

/// The seventh thread: a wait that will give up one day, where the others
/// wait for ever.
extern "C" fn deadline_wait(event: usize) -> ! {
    // Nobody sets it, and the deadline is long past the end of this test.
    let _ = wait(Handle(event), Some(DEADLINE_100NS));
    loop {
        core::hint::spin_loop();
    }
}

/// The sixth thread: a wait on several objects that never ends. The
/// semaphore it makes is signalled and the event (its argument) is not,
/// and it waits for all of them, so the wait stands and the semaphore's
/// count is not taken -- the dump must name both, each with its kind and
/// its signal state.
extern "C" fn multi_wait(event: usize) -> ! {
    let (s, semaphore) = create_semaphore(1, 1);
    if s != STATUS_SUCCESS {
        print("statedump_test: no semaphore for the wait on several\r\n");
        ntrt::exit(8)
    }
    let handles = [semaphore, Handle(event)];
    // WaitAll (wait type 0), no timeout.
    let _ = wait_multiple(&handles, 0, None);
    loop {
        core::hint::spin_loop();
    }
}

/// What the note holds: two lines, so that the dump is seen to print a
/// file's lines and not only its first.
const NOTE: &str = "statedump_test: the note a timed-out run must still print\r\n\
                    statedump_test: and its second line\r\n";

/// How much NUL follows the note's text. A program that preallocates
/// its log leaves its file padded with NUL from its last line to the end
/// (Office's diagnostics log is 20 MiB from the first line on), and a
/// dump that prints that padding spends a run's dump on nothing: the
/// dump must say how much it left out instead.
const PADDING: usize = 4096;

/// Writes the note the scenario's `dump=` names. Nothing here checks it:
/// the scenario's expectations do, against the log.
fn write_note() {
    let path = wide!("\\??\\C:\\Users\\Public\\statedump_test.note");
    let path = UnicodeString::new(&path);
    let attrs = ObjectAttributes::new(&path, Handle(0), OBJ_CASE_INSENSITIVE);
    let (s, h, _) = create_file(
        &attrs,
        GENERIC_WRITE,
        0,
        FILE_OVERWRITE_IF,
        FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE,
    );
    if s != STATUS_SUCCESS {
        print("statedump_test: the note could not be created\r\n");
        return;
    }
    let (s, n) = write_file_info(h, NOTE.as_bytes());
    if s != STATUS_SUCCESS || n != NOTE.len() {
        print("statedump_test: the note could not be written\r\n");
    }
    // The padding a preallocated log carries after its last line.
    let padding = [0u8; PADDING];
    let (s, n) = write_file_info(h, &padding);
    if s != STATUS_SUCCESS || n != PADDING {
        print("statedump_test: the note's padding could not be written\r\n");
    }
    close(h);
}

fn main() -> u32 {
    let (s, event) = create_event(EVENT_ALL_ACCESS, NOTIFICATION_EVENT, false);
    if s != STATUS_SUCCESS {
        return 1;
    }
    let (s, _thread, _) = create_thread(spin, 0, false);
    if s != STATUS_SUCCESS {
        return 2;
    }
    let mut keyed = Handle(0);
    // SAFETY: a fresh keyed event (KEYEDEVENT_ALL_ACCESS).
    if unsafe { NtCreateKeyedEvent(&mut keyed, 0xf_0003, core::ptr::null(), 0) } != STATUS_SUCCESS {
        return 4;
    }
    let (s, _waiter, _) = create_thread(keyed_wait, keyed.0, false);
    if s != STATUS_SUCCESS {
        return 5;
    }
    let (s, _faulter, _) = create_thread(faulting, event.0, false);
    if s != STATUS_SUCCESS {
        return 6;
    }
    let (s, _raiser, _) = create_thread(raising, event.0, false);
    if s != STATUS_SUCCESS {
        return 7;
    }
    let (s, _multi, _) = create_thread(multi_wait, event.0, false);
    if s != STATUS_SUCCESS {
        return 8;
    }
    let (s, _deadline, _) = create_thread(deadline_wait, event.0, false);
    if s != STATUS_SUCCESS {
        return 9;
    }
    while !SPINNING.load(Ordering::Acquire)
        || FAULTS.load(Ordering::Acquire) < FAULTS_WANTED
        || RAISES.load(Ordering::Acquire) < RAISES_WANTED
    {
        // A millisecond at a time (the spinner may share our processor).
        let _ = wait(event, Some(-10_000));
    }
    write_note();
    print("statedump_test: waiting\r\n");
    // Nobody sets it.
    wait(event, None);
    3
}

entry!(main);
