//! A program that never ends, on purpose: the test of xtask's state dump
//! on a timeout (docs/OBSERVABILITY.md, "State dump"). Its main
//! thread waits for ever on an event nobody sets (NtWaitForSingleObject)
//! and a second thread spins in user code; a third waits for ever on a
//! keyed event (as a lock does; the dump names the key, the value there
//! and the waiters queued for it, and the caller of the system call stub
//! with its module); a fourth takes a handful of access violations that
//! its vectored handler continues past, as a program carrying on through
//! faults of its own does, and the dump must account for them (nothing
//! else does: an exception a handler takes ends nothing and leaves no
//! crash report). On Windows it hangs the same way. The boot scenario `statedump` lets it time out after a few
//! seconds: xtask then injects an NMI and the kernel's dump must show all
//! of them (the wait with its event, the spinning thread's CPU in user
//! mode, the faults handed to the fourth), every CPU and the flight
//! recorder; in gala-um, SIGQUIT asks for the same dump.
//!
//! Prints `statedump_test: waiting` once every thread is where it stays.

#![no_std]
#![no_main]

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use ntrt::*;

const EVENT_ALL_ACCESS: u32 = 0x1f_0003;
const NOTIFICATION_EVENT: u32 = 0;
const EXCEPTION_CONTINUE_EXECUTION: i32 = -1;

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

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn NtCreateKeyedEvent(h: *mut Handle, access: u32, attrs: *const u8, flags: u32) -> NtStatus;
    fn NtWaitForKeyedEvent(h: Handle, key: usize, alertable: u8, timeout: *const i64) -> NtStatus;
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
extern "system" fn recommitting(_pointers: *mut u8) -> i32 {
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
    while !SPINNING.load(Ordering::Acquire) || FAULTS.load(Ordering::Acquire) < FAULTS_WANTED {
        // A millisecond at a time (the spinner may share our processor).
        let _ = wait(event, Some(-10_000));
    }
    print("statedump_test: waiting\r\n");
    // Nobody sets it.
    wait(event, None);
    3
}

entry!(main);
