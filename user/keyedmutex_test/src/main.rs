//! The keyed mutex a Direct3D 11 runtime hands a shared texture between
//! two devices (`D3DKMTCreateKeyedMutex` and the eight calls around it,
//! which gdi32 exports): how the key and the fence travel, which handle
//! may release it, what a waiter is woken by, and what destroying the
//! handle that holds it leaves behind.
//!
//! A keyed mutex is one object with four pieces of state: a key (64
//! bits), a fence (64 bits), the handle holding it (or none), and
//! private runtime data whose size is fixed when it is created. It is
//! acquired *at a key*: a caller asking for key K waits until the mutex
//! is free and at K, and takes the fence the release carried with it.
//! That is how two devices hand a texture back and forth.
//!
//! What any Windows answers, measured on build 26300:
//!
//! - All nine calls are there, and `D3DKMTCreateKeyedMutex` needs
//!   neither an adapter nor a device: nothing in its structure names
//!   one.
//! - Create hands back two handles: `hKeyedMutex`, which only the
//!   creating process may use, and `hSharedHandle`, which any process
//!   may open for another `hKeyedMutex` on the same object. Offering
//!   the shared handle where a process handle belongs:
//!   STATUS_INVALID_PARAMETER, as is any handle no call issued, in
//!   open, acquire, release and destroy. With
//!   `D3DKMT_CREATEKEYEDMUTEX2_FLAG_NtSecuritySharing` the call
//!   succeeds and `hSharedHandle` comes back 0.
//! - `InitialValue` is the key the mutex starts at, and the fence
//!   starts there too. Created at 5, an acquire of key 0 answers
//!   STATUS_TIMEOUT and an acquire of key 5 succeeds with fence 5.
//! - `acquire(key, timeout)`: free and at that key, SUCCESS with the
//!   stored fence. Free but at another key, or held by another handle,
//!   the wait: STATUS_TIMEOUT (0x102) once the timeout runs out, and a
//!   `pTimeout` of NULL is an infinite wait. On a handle that already
//!   holds it -- whichever thread acquired on it -- it is not a wait at
//!   all but STATUS_INVALID_PARAMETER, for its own key as for any
//!   other: a keyed mutex is owned by the handle, not the thread, and a
//!   thread that acquires and exits leaves it held.
//! - `release(key, fence)` sets both and frees the mutex, and only the
//!   handle holding it may: any other answers
//!   STATUS_INVALID_PARAMETER. Any key may be released to and a fence
//!   lower than the last is accepted. The fence travels: released with
//!   3, the acquire of that key reads 3.
//! - A release to the key a blocked waiter asked for hands the mutex
//!   straight to that waiter, with the fence the release carried; a
//!   release to any other key leaves it waiting. With two callers after
//!   one key, exactly one gets it and the other waits on.
//! - Destroying a handle that holds the mutex abandons the object for
//!   good: every later acquire and release, on any handle and for any
//!   key, answers STATUS_ABANDONED (0x80) with fence 0, and it never
//!   recovers. Destroying a handle that holds nothing is just that: the
//!   object lives while another handle refers to it. Destroying the
//!   same handle twice, or acquiring on a destroyed one:
//!   STATUS_INVALID_PARAMETER.
//! - Private runtime data: the size is fixed at create, and a buffer of
//!   exactly that size is copied out by `acquire2` and in by
//!   `release2`. A buffer of any other size, or any buffer at all on a
//!   mutex created without data, is STATUS_INVALID_PARAMETER and
//!   nothing is copied -- and nothing else happens either: the refused
//!   acquire does not take the mutex. No buffer at all is always
//!   allowed. `open2`'s buffer is an *in* parameter, left untouched
//!   when the mutex already has data. A size with no buffer, and no
//!   structure at all, are STATUS_INVALID_PARAMETER.
//! - The v1 calls and the v2 calls are one object: a mutex created by
//!   `D3DKMTCreateKeyedMutex` is acquired by `D3DKMTAcquireKeyedMutex2`
//!   and the other way about.
//!
//! Assumed of the machine it runs on: nothing. No adapter, no device
//! and no display driver are named by any of these calls, and the
//! waiting is this process's own threads.
//!
//! Prints `keyedmutex_test: ok`, or `keyedmutex_test: check N failed
//! (line L): <what>, got 0x<value>` and exits with N.

#![no_std]
#![no_main]

use core::ffi::c_void;

use ntrt as _;

const NAME: &str = "keyedmutex_test";

type Handle = usize;

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, overlapped: usize) -> i32;
    fn LoadLibraryA(name: *const u8) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> usize;
    fn CreateEventW(attributes: usize, manual: i32, initial: i32, name: *const u16) -> Handle;
    fn SetEvent(h: Handle) -> i32;
    fn CreateThread(
        attributes: *const c_void,
        stack: usize,
        start: unsafe extern "system" fn(*mut c_void) -> u32,
        parameter: *mut c_void,
        flags: u32,
        id: *mut u32,
    ) -> Handle;
    fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
    fn CloseHandle(h: Handle) -> i32;
    fn GetTickCount64() -> u64;
    fn Sleep(ms: u32);
    fn ExitProcess(code: u32) -> !;
}

const STATUS_SUCCESS: i32 = 0;
const STATUS_ABANDONED: i32 = 0x80;
const STATUS_TIMEOUT: i32 = 0x102;
const STATUS_INVALID_PARAMETER: i32 = 0xc000_000d_u32 as i32;

const WAIT_OBJECT_0: u32 = 0;

/// D3DKMT_CREATEKEYEDMUTEX2_FLAG_NtSecuritySharing.
const NT_SECURITY_SHARING: u32 = 1;

/// A handle no D3DKMT call ever issues.
const NOT_A_MUTEX: u32 = 0xdead_beef;

/// How long a thread of this test holds the mutex before releasing it,
/// and the least the waiting thread must therefore have waited. The
/// lower bound is what says the wait was a wait; there is no upper one,
/// which would only measure the machine.
const HOLD_MS: u32 = 400;
const HOLD_LEAST_MS: u64 = 200;

/// The timeout a blocked acquire is given, and the least it must have
/// waited before answering STATUS_TIMEOUT.
const WAIT_MS: u32 = 1000;
const WAIT_LEAST_MS: u64 = 500;

/// How long a thread is given to reach its acquire, and to finish.
const SETTLE_MS: u32 = 500;
const JOIN_MS: u32 = 10_000;

/// The private runtime data this test gives a mutex, and a size that is
/// not its size.
const PRIVATE: usize = 16;
const WRONG_SMALL: u32 = 8;
const WRONG_BIG: u32 = 32;

/// What an untouched out buffer is filled with, so that "nothing was
/// copied" is something this test can see.
const UNTOUCHED: u8 = 0xee;

#[repr(C)]
struct Create {
    initial: u64,
    shared: u32,
    mutex: u32,
}

#[repr(C)]
struct Create2 {
    initial: u64,
    shared: u32,
    mutex: u32,
    private: *mut u8,
    private_size: u32,
    flags: u32,
}

#[repr(C)]
struct Open {
    shared: u32,
    mutex: u32,
}

#[repr(C)]
struct Open2 {
    shared: u32,
    mutex: u32,
    private: *mut u8,
    private_size: u32,
}

#[repr(C)]
struct Acquire {
    mutex: u32,
    key: u64,
    timeout: *const i64,
    fence: u64,
}

#[repr(C)]
struct Acquire2 {
    mutex: u32,
    key: u64,
    timeout: *const i64,
    fence: u64,
    private: *mut u8,
    private_size: u32,
}

#[repr(C)]
struct Release {
    mutex: u32,
    key: u64,
    fence: u64,
}

#[repr(C)]
struct Release2 {
    mutex: u32,
    key: u64,
    fence: u64,
    private: *mut u8,
    private_size: u32,
}

#[repr(C)]
struct Destroy {
    mutex: u32,
}

/// The nine calls, as gdi32 exports them.
struct Api {
    create: unsafe extern "system" fn(*mut Create) -> i32,
    create2: unsafe extern "system" fn(*mut Create2) -> i32,
    open: unsafe extern "system" fn(*mut Open) -> i32,
    open2: unsafe extern "system" fn(*mut Open2) -> i32,
    acquire: unsafe extern "system" fn(*mut Acquire) -> i32,
    acquire2: unsafe extern "system" fn(*mut Acquire2) -> i32,
    release: unsafe extern "system" fn(*mut Release) -> i32,
    release2: unsafe extern "system" fn(*mut Release2) -> i32,
    destroy: unsafe extern "system" fn(*const Destroy) -> i32,
}

/// How long an acquire may wait. `Forever` is `pTimeout` NULL, which is
/// an infinite wait; `Poll` is a relative timeout of zero.
#[derive(Clone, Copy)]
enum Wait {
    Poll,
    Ms(u32),
    Forever,
}

impl Wait {
    /// A relative timeout in 100 ns units, which is what the structure
    /// points at.
    fn units(self) -> i64 {
        match self {
            Wait::Poll | Wait::Forever => 0,
            Wait::Ms(ms) => -(i64::from(ms) * 10_000),
        }
    }
}

impl Api {
    /// A mutex starting at `initial`, through the v1 call: its process
    /// handle and its shared handle.
    fn create(&self, initial: u64) -> (i32, u32, u32) {
        let mut s = Create { initial, shared: 0, mutex: 0 };
        // SAFETY: our structure, and the export's documented signature.
        let st = unsafe { (self.create)(&mut s) };
        (st, s.mutex, s.shared)
    }

    /// The same through the v2 call, which also carries private runtime
    /// data and the flags.
    fn create2(&self, initial: u64, private: *mut u8, size: u32, flags: u32) -> (i32, u32, u32) {
        let mut s = Create2 { initial, shared: 0, mutex: 0, private, private_size: size, flags };
        // SAFETY: our structure; `private` holds `size` bytes, or is
        // null -- which is one of the things asked about.
        let st = unsafe { (self.create2)(&mut s) };
        (st, s.mutex, s.shared)
    }

    fn open(&self, shared: u32) -> (i32, u32) {
        let mut s = Open { shared, mutex: 0 };
        // SAFETY: our structure.
        let st = unsafe { (self.open)(&mut s) };
        (st, s.mutex)
    }

    fn open2(&self, shared: u32, private: *mut u8, size: u32) -> (i32, u32) {
        let mut s = Open2 { shared, mutex: 0, private, private_size: size };
        // SAFETY: our structure, and a buffer of `size` bytes or none.
        let st = unsafe { (self.open2)(&mut s) };
        (st, s.mutex)
    }

    /// The v1 acquire: the status and the fence it read.
    fn acquire(&self, mutex: u32, key: u64, wait: Wait) -> (i32, u64) {
        let units = wait.units();
        let timeout =
            if matches!(wait, Wait::Forever) { core::ptr::null() } else { &raw const units };
        let mut s = Acquire { mutex, key, timeout, fence: 0 };
        // SAFETY: our structure, and a timeout that lives until the
        // call returns.
        let st = unsafe { (self.acquire)(&mut s) };
        (st, s.fence)
    }

    /// The v2 acquire, which also copies the private runtime data out.
    fn acquire2(
        &self,
        mutex: u32,
        key: u64,
        wait: Wait,
        private: *mut u8,
        size: u32,
    ) -> (i32, u64) {
        let units = wait.units();
        let timeout =
            if matches!(wait, Wait::Forever) { core::ptr::null() } else { &raw const units };
        let mut s = Acquire2 { mutex, key, timeout, fence: 0, private, private_size: size };
        // SAFETY: as above, with a buffer of `size` bytes or none.
        let st = unsafe { (self.acquire2)(&mut s) };
        (st, s.fence)
    }

    fn release(&self, mutex: u32, key: u64, fence: u64) -> i32 {
        let mut s = Release { mutex, key, fence };
        // SAFETY: our structure.
        unsafe { (self.release)(&mut s) }
    }

    fn release2(&self, mutex: u32, key: u64, fence: u64, private: *mut u8, size: u32) -> i32 {
        let mut s = Release2 { mutex, key, fence, private, private_size: size };
        // SAFETY: our structure, and a buffer of `size` bytes or none.
        unsafe { (self.release2)(&mut s) }
    }

    fn destroy(&self, mutex: u32) -> i32 {
        let s = Destroy { mutex };
        // SAFETY: our structure.
        unsafe { (self.destroy)(&s) }
    }
}

struct Line {
    buf: [u8; 400],
    n: usize,
}

impl Line {
    fn new() -> Self {
        Self { buf: [0; 400], n: 0 }
    }

    fn s(mut self, s: &[u8]) -> Self {
        for &b in s {
            if self.n < self.buf.len() {
                self.buf[self.n] = b;
                self.n += 1;
            }
        }
        self
    }

    fn dec(self, v: u64) -> Self {
        let mut d = [0u8; 20];
        let mut i = d.len();
        let mut v = v;
        loop {
            i -= 1;
            d[i] = b'0' + (v % 10) as u8;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        self.s(&d[i..])
    }

    fn hex(self, v: u64) -> Self {
        let mut d = [0u8; 18];
        d[0] = b'0';
        d[1] = b'x';
        for i in 0..16 {
            d[2 + i] = b"0123456789abcdef"[((v >> (60 - 4 * i)) & 0xf) as usize];
        }
        self.s(&d)
    }

    fn print(self) {
        let mut written = 0;
        // SAFETY: our buffer; the standard output handle.
        unsafe {
            WriteFile(
                GetStdHandle(-11i32 as u32),
                self.buf.as_ptr(),
                self.n as u32,
                &mut written,
                0,
            )
        };
    }
}

fn info(what: &[u8], v: u64) {
    Line::new().s(NAME.as_bytes()).s(b": info ").s(what).s(b" ").dec(v).s(b"\r\n").print();
}

struct Checks(u32);

impl Checks {
    #[track_caller]
    fn ok(&mut self, cond: bool, got: u64, what: &[u8]) -> Result<(), u32> {
        self.0 += 1;
        if cond {
            return Ok(());
        }
        Line::new()
            .s(NAME.as_bytes())
            .s(b": check ")
            .dec(u64::from(self.0))
            .s(b" failed (line ")
            .dec(u64::from(core::panic::Location::caller().line()))
            .s(b"): ")
            .s(what)
            .s(b", got ")
            .hex(got)
            .s(b"\r\n")
            .print();
        Err(self.0)
    }

    #[track_caller]
    fn eq(&mut self, got: u64, want: u64, what: &[u8]) -> Result<(), u32> {
        self.ok(got == want, got, what)
    }

    /// An NTSTATUS, which is what every answer here is.
    #[track_caller]
    fn ret(&mut self, got: i32, want: i32, what: &[u8]) -> Result<(), u32> {
        self.ok(got == want, got as u32 as u64, what)
    }

    /// An acquire: its status and the fence it read.
    #[track_caller]
    fn acquired(&mut self, got: (i32, u64), fence: u64, what: &[u8]) -> Result<(), u32> {
        self.ret(got.0, STATUS_SUCCESS, what)?;
        self.eq(got.1, fence, what)
    }
}

/// The structure the holding thread is given: it acquires `key` on
/// `mutex`, says so, holds it for `HOLD_MS`, then releases to
/// `release_key` with `fence`.
struct Holder {
    api: *const Api,
    mutex: u32,
    key: u64,
    release_key: u64,
    fence: u64,
    acquired: Handle,
    acquire_status: i32,
    release_status: i32,
}

/// Acquires, says so, holds, releases.
unsafe extern "system" fn hold(p: *mut c_void) -> u32 {
    // SAFETY: the main thread's structure, which outlives this thread:
    // it waits for us before dropping it.
    let h = unsafe { &mut *(p as *mut Holder) };
    // SAFETY: the calls the main thread resolved.
    let api = unsafe { &*h.api };
    h.acquire_status = api.acquire2(h.mutex, h.key, Wait::Poll, core::ptr::null_mut(), 0).0;
    // SAFETY: the event the main thread made.
    unsafe { SetEvent(h.acquired) };
    // SAFETY: no argument of ours.
    unsafe { Sleep(HOLD_MS) };
    h.release_status = api.release2(h.mutex, h.release_key, h.fence, core::ptr::null_mut(), 0);
    0
}

/// The structure the second waiter is given: it waits `WAIT_MS` for
/// `key` on `mutex` and, if it gets it, releases to `after` so that the
/// object is free again.
struct Waiter {
    api: *const Api,
    mutex: u32,
    key: u64,
    after: u64,
    status: i32,
    fence: u64,
}

/// Waits for a key, and hands the mutex back if it gets it.
unsafe extern "system" fn wait_for_key(p: *mut c_void) -> u32 {
    // SAFETY: the main thread's structure, which outlives this thread.
    let w = unsafe { &mut *(p as *mut Waiter) };
    // SAFETY: the calls the main thread resolved.
    let api = unsafe { &*w.api };
    let got = api.acquire2(w.mutex, w.key, Wait::Ms(WAIT_MS), core::ptr::null_mut(), 0);
    w.status = got.0;
    w.fence = got.1;
    if got.0 == STATUS_SUCCESS {
        api.release2(w.mutex, w.after, got.1, core::ptr::null_mut(), 0);
    }
    0
}

/// One mutex and one handle: the key, the fence, who may release, and
/// what a destroyed handle answers.
fn one_handle(c: &mut Checks, api: &Api) -> Result<(), u32> {
    let (st, mutex, shared) = api.create(0);
    c.ret(st, STATUS_SUCCESS, b"a mutex with no adapter and no device")?;
    c.ok(mutex != 0, u64::from(mutex), b"the process handle a create hands back")?;
    c.ok(shared != 0, u64::from(shared), b"the shared handle a create hands back")?;
    c.ok(mutex != shared, u64::from(mutex), b"the two handles are not one handle")?;

    c.acquired(api.acquire(mutex, 0, Wait::Poll), 0, b"the key a fresh mutex is at")?;
    c.ret(
        api.acquire(mutex, 0, Wait::Poll).0,
        STATUS_INVALID_PARAMETER,
        b"its own key, on the handle that holds it",
    )?;
    c.ret(
        api.acquire(mutex, 99, Wait::Poll).0,
        STATUS_INVALID_PARAMETER,
        b"another key, on the handle that holds it",
    )?;

    c.ret(api.release(mutex, 2, 3), STATUS_SUCCESS, b"a release by the handle that holds it")?;
    c.ret(api.release(mutex, 2, 3), STATUS_INVALID_PARAMETER, b"a release holding nothing")?;
    c.ret(api.acquire(mutex, 0, Wait::Poll).0, STATUS_TIMEOUT, b"free, but at another key")?;
    c.acquired(api.acquire(mutex, 2, Wait::Poll), 3, b"the fence a release carried")?;
    c.ret(api.release(mutex, 4, 2), STATUS_SUCCESS, b"a fence lower than the last")?;
    c.acquired(api.acquire(mutex, 4, Wait::Forever), 2, b"no timeout, on a key that is there")?;

    // The v1 calls and the v2 calls are one object.
    c.ret(api.release2(mutex, 5, 6, core::ptr::null_mut(), 0), STATUS_SUCCESS, b"a v2 release")?;
    c.acquired(api.acquire(mutex, 5, Wait::Poll), 6, b"a v1 acquire of a v2 release's key")?;
    c.ret(api.release(mutex, 5, 6), STATUS_SUCCESS, b"a v1 release")?;

    c.ret(api.destroy(mutex), STATUS_SUCCESS, b"destroying a handle that holds nothing")?;
    c.ret(api.destroy(mutex), STATUS_INVALID_PARAMETER, b"destroying the same handle twice")?;
    c.ret(
        api.acquire(mutex, 5, Wait::Poll).0,
        STATUS_INVALID_PARAMETER,
        b"acquiring on a destroyed handle",
    )?;

    // The initial value is the key it starts at, and the fence too.
    let (st, mutex, _) = api.create(5);
    c.ret(st, STATUS_SUCCESS, b"a mutex starting at key 5")?;
    c.ret(api.acquire(mutex, 0, Wait::Poll).0, STATUS_TIMEOUT, b"key 0 of a mutex made at 5")?;
    c.acquired(api.acquire(mutex, 5, Wait::Poll), 5, b"key 5 of a mutex made at 5")?;
    c.ret(api.release(mutex, 5, 5), STATUS_SUCCESS, b"the release of that key")?;
    c.ret(api.destroy(mutex), STATUS_SUCCESS, b"destroying it")?;

    // NtSecuritySharing: a mutex shared by an NT handle instead, so
    // there is no shared D3DKMT handle to hand out.
    let (st, mutex, shared) = api.create2(0, core::ptr::null_mut(), 0, NT_SECURITY_SHARING);
    c.ret(st, STATUS_SUCCESS, b"a mutex shared by NT security")?;
    c.ok(mutex != 0, u64::from(mutex), b"its process handle")?;
    c.eq(u64::from(shared), 0, b"no shared handle, when NT security shares it")?;
    c.acquired(api.acquire2(mutex, 0, Wait::Poll, core::ptr::null_mut(), 0), 0, b"its first key")?;
    c.ret(api.release2(mutex, 0, 0, core::ptr::null_mut(), 0), STATUS_SUCCESS, b"its release")?;
    c.ret(api.destroy(mutex), STATUS_SUCCESS, b"destroying it")?;
    Ok(())
}

/// A second handle on the same object: what it may do, and how long the
/// object lives.
fn two_handles(c: &mut Checks, api: &Api) -> Result<(), u32> {
    let (st, first, shared) = api.create(0);
    c.ret(st, STATUS_SUCCESS, b"a mutex to open twice")?;
    let (st, second) = api.open(shared);
    c.ret(st, STATUS_SUCCESS, b"opening the shared handle")?;
    c.ok(second != 0, u64::from(second), b"the handle an open hands back")?;
    c.ok(second != first, u64::from(second), b"a handle of its own, not the creator's")?;
    let (st, third) = api.open2(shared, core::ptr::null_mut(), 0);
    c.ret(st, STATUS_SUCCESS, b"opening it a third time, through v2")?;
    c.ok(third != 0 && third != first && third != second, u64::from(third), b"a third handle")?;

    c.acquired(api.acquire(first, 0, Wait::Poll), 0, b"the creator takes it")?;
    c.ret(
        api.acquire(second, 0, Wait::Poll).0,
        STATUS_TIMEOUT,
        b"its key, while another handle holds it",
    )?;
    c.ret(
        api.release(second, 0, 1),
        STATUS_INVALID_PARAMETER,
        b"a release by a handle that does not hold it",
    )?;
    c.ret(api.release(first, 4, 11), STATUS_SUCCESS, b"the creator hands it over")?;
    c.acquired(api.acquire(second, 4, Wait::Poll), 11, b"the other handle takes it")?;
    c.ret(api.release(second, 4, 11), STATUS_SUCCESS, b"and hands it back")?;

    c.ret(api.destroy(first), STATUS_SUCCESS, b"destroying the creator's handle")?;
    c.acquired(api.acquire(second, 4, Wait::Poll), 11, b"the object outlives that handle")?;
    c.ret(api.release(second, 4, 11), STATUS_SUCCESS, b"a release after it")?;
    c.ret(api.destroy(second), STATUS_SUCCESS, b"destroying the second handle")?;
    c.ret(api.destroy(third), STATUS_SUCCESS, b"destroying the third")?;
    Ok(())
}

/// Handles nobody issued, and the shared handle offered where a process
/// handle belongs.
fn not_issued(c: &mut Checks, api: &Api) -> Result<(), u32> {
    c.ret(api.open(NOT_A_MUTEX).0, STATUS_INVALID_PARAMETER, b"opening a handle nobody issued")?;
    c.ret(
        api.acquire2(NOT_A_MUTEX, 0, Wait::Poll, core::ptr::null_mut(), 0).0,
        STATUS_INVALID_PARAMETER,
        b"acquiring a handle nobody issued",
    )?;
    c.ret(
        api.release2(NOT_A_MUTEX, 0, 0, core::ptr::null_mut(), 0),
        STATUS_INVALID_PARAMETER,
        b"releasing a handle nobody issued",
    )?;
    c.ret(
        api.destroy(NOT_A_MUTEX),
        STATUS_INVALID_PARAMETER,
        b"destroying a handle nobody issued",
    )?;

    let (st, mutex, shared) = api.create(0);
    c.ret(st, STATUS_SUCCESS, b"a mutex whose shared handle to misuse")?;
    c.ret(
        api.acquire(shared, 0, Wait::Poll).0,
        STATUS_INVALID_PARAMETER,
        b"the shared handle where a process handle belongs",
    )?;
    c.ret(api.destroy(mutex), STATUS_SUCCESS, b"destroying it")?;
    Ok(())
}

/// Destroying the handle that holds the mutex, which abandons the
/// object for good.
fn abandoned(c: &mut Checks, api: &Api) -> Result<(), u32> {
    let (st, holder, shared) = api.create(2);
    c.ret(st, STATUS_SUCCESS, b"a mutex to abandon")?;
    let (st, other) = api.open(shared);
    c.ret(st, STATUS_SUCCESS, b"a second handle to watch it from")?;
    c.acquired(api.acquire(holder, 2, Wait::Poll), 2, b"the holder takes it")?;
    c.ret(api.destroy(holder), STATUS_SUCCESS, b"destroying the handle that holds it")?;

    let got = api.acquire(other, 2, Wait::Poll);
    c.ret(got.0, STATUS_ABANDONED, b"its key, after the holder was destroyed")?;
    c.eq(got.1, 0, b"no fence with an abandoned mutex")?;
    c.ret(api.acquire(other, 9, Wait::Poll).0, STATUS_ABANDONED, b"any other key, abandoned")?;
    c.ret(api.release(other, 6, 60), STATUS_ABANDONED, b"a release of an abandoned mutex")?;
    let got = api.acquire(other, 6, Wait::Poll);
    c.ret(got.0, STATUS_ABANDONED, b"the key that release named: it never recovers")?;
    c.eq(got.1, 0, b"still no fence")?;
    c.ret(api.destroy(other), STATUS_SUCCESS, b"destroying the last handle")?;
    Ok(())
}

/// The private runtime data a mutex carries, whose size is fixed when
/// it is created.
fn private_data(c: &mut Checks, api: &Api) -> Result<(), u32> {
    let mut given = [0u8; PRIVATE];
    for (i, b) in given.iter_mut().enumerate() {
        *b = 0xa0 + i as u8;
    }
    let (st, mutex, shared) = api.create2(0, given.as_mut_ptr(), PRIVATE as u32, 0);
    c.ret(st, STATUS_SUCCESS, b"a mutex with private runtime data")?;

    let mut out = [UNTOUCHED; WRONG_BIG as usize];
    c.acquired(
        api.acquire2(mutex, 0, Wait::Poll, out.as_mut_ptr(), PRIVATE as u32),
        0,
        b"an acquire that reads the private data",
    )?;
    c.ok(out[..PRIVATE] == given[..], u64::from(out[0]), b"the data the create was given")?;

    let mut replaced = [0u8; PRIVATE];
    for (i, b) in replaced.iter_mut().enumerate() {
        *b = 0x10 + i as u8;
    }
    c.ret(
        api.release2(mutex, 1, 9, replaced.as_mut_ptr(), PRIVATE as u32),
        STATUS_SUCCESS,
        b"a release that replaces the private data",
    )?;
    out = [UNTOUCHED; WRONG_BIG as usize];
    c.acquired(
        api.acquire2(mutex, 1, Wait::Poll, out.as_mut_ptr(), PRIVATE as u32),
        9,
        b"the next acquire of it",
    )?;
    c.ok(out[..PRIVATE] == replaced[..], u64::from(out[0]), b"the data that release carried")?;

    c.ret(
        api.release2(mutex, 2, 10, core::ptr::null_mut(), 0),
        STATUS_SUCCESS,
        b"a release with no buffer, on a mutex with data",
    )?;
    for size in [WRONG_SMALL, WRONG_BIG] {
        out = [UNTOUCHED; WRONG_BIG as usize];
        c.ret(
            api.acquire2(mutex, 2, Wait::Poll, out.as_mut_ptr(), size).0,
            STATUS_INVALID_PARAMETER,
            b"a buffer that is not the size the create fixed",
        )?;
        c.ok(out.iter().all(|&b| b == UNTOUCHED), u64::from(out[0]), b"and nothing copied")?;
    }
    // Nothing else happened either: the refused acquire left the mutex
    // free, so this handle holds nothing to release.
    c.ret(
        api.release2(mutex, 3, 11, core::ptr::null_mut(), 0),
        STATUS_INVALID_PARAMETER,
        b"a refused acquire does not take the mutex",
    )?;
    c.acquired(
        api.acquire2(mutex, 2, Wait::Poll, core::ptr::null_mut(), 0),
        10,
        b"no buffer at all, on a mutex with data",
    )?;
    c.ret(
        api.release2(mutex, 3, 11, core::ptr::null_mut(), 0),
        STATUS_SUCCESS,
        b"the release after it",
    )?;

    // open2's buffer is an in parameter, and the mutex already has
    // data, so nothing is written to it.
    out = [UNTOUCHED; WRONG_BIG as usize];
    let (st, opened) = api.open2(shared, out.as_mut_ptr(), PRIVATE as u32);
    c.ret(st, STATUS_SUCCESS, b"opening it with a buffer")?;
    c.ok(out.iter().all(|&b| b == UNTOUCHED), u64::from(out[0]), b"which open2 leaves alone")?;
    c.ret(api.destroy(opened), STATUS_SUCCESS, b"destroying the opened handle")?;
    c.ret(api.destroy(mutex), STATUS_SUCCESS, b"destroying the first")?;

    // A size with no buffer, and no structure at all.
    c.ret(
        api.create2(0, core::ptr::null_mut(), PRIVATE as u32, 0).0,
        STATUS_INVALID_PARAMETER,
        b"a private-data size with no buffer",
    )?;
    // SAFETY: no structure is what is being asked about.
    c.ret(
        unsafe { (api.create2)(core::ptr::null_mut()) },
        STATUS_INVALID_PARAMETER,
        b"no structure",
    )?;

    // And a mutex with no private data refuses every buffer.
    let (st, bare, _) = api.create2(0, core::ptr::null_mut(), 0, 0);
    c.ret(st, STATUS_SUCCESS, b"a mutex with no private data")?;
    out = [UNTOUCHED; WRONG_BIG as usize];
    c.ret(
        api.acquire2(bare, 0, Wait::Poll, out.as_mut_ptr(), PRIVATE as u32).0,
        STATUS_INVALID_PARAMETER,
        b"a buffer on a mutex that has no data",
    )?;
    c.ok(out.iter().all(|&b| b == UNTOUCHED), u64::from(out[0]), b"and nothing copied")?;
    c.acquired(
        api.acquire2(bare, 0, Wait::Poll, core::ptr::null_mut(), 0),
        0,
        b"no buffer, which is always allowed",
    )?;
    c.ret(
        api.release2(bare, 1, 1, out.as_mut_ptr(), PRIVATE as u32),
        STATUS_INVALID_PARAMETER,
        b"a release with a buffer, on a mutex that has no data",
    )?;
    c.ret(
        api.release2(bare, 1, 1, core::ptr::null_mut(), 0),
        STATUS_SUCCESS,
        b"the release that handle still owed",
    )?;
    c.ret(api.destroy(bare), STATUS_SUCCESS, b"destroying it")?;
    Ok(())
}

/// What a waiter is woken by: the thing a Direct3D runtime hands a
/// texture over with.
fn handover(c: &mut Checks, api: &Api) -> Result<(), u32> {
    let (st, mine, shared) = api.create(0);
    c.ret(st, STATUS_SUCCESS, b"a mutex two threads will hand over")?;
    let (st, theirs) = api.open(shared);
    c.ret(st, STATUS_SUCCESS, b"the handle the other thread holds on")?;
    // SAFETY: no argument of ours.
    let acquired = unsafe { CreateEventW(0, 1, 0, core::ptr::null()) };
    c.ok(acquired != 0, acquired as u64, b"an event to say the thread has it")?;

    // A release to the key a blocked waiter asked for hands the mutex
    // to that waiter, with the fence the release carried.
    let mut h = Holder {
        api,
        mutex: theirs,
        key: 0,
        release_key: 7,
        fence: 22,
        acquired,
        acquire_status: STATUS_TIMEOUT,
        release_status: STATUS_TIMEOUT,
    };
    // SAFETY: the start routine reads the structure, which lives until
    // this function waits for the thread below.
    let thread = unsafe {
        CreateThread(core::ptr::null(), 0, hold, (&raw mut h).cast(), 0, core::ptr::null_mut())
    };
    c.ok(thread != 0, thread as u64, b"the thread that holds it")?;
    // SAFETY: the event and the thread are ours.
    c.eq(
        u64::from(unsafe { WaitForSingleObject(acquired, JOIN_MS) }),
        u64::from(WAIT_OBJECT_0),
        b"the thread said it has it",
    )?;
    // SAFETY: no argument of ours.
    let start = unsafe { GetTickCount64() };
    let got = api.acquire(mine, 7, Wait::Ms(JOIN_MS));
    // SAFETY: no argument of ours.
    let waited = unsafe { GetTickCount64() } - start;
    info(b"waited", waited);
    c.acquired(got, 22, b"the key the holder released to, and its fence")?;
    c.ok(waited >= HOLD_LEAST_MS, waited, b"which it waited for, rather than polling")?;
    // SAFETY: the thread is ours.
    c.eq(
        u64::from(unsafe { WaitForSingleObject(thread, JOIN_MS) }),
        u64::from(WAIT_OBJECT_0),
        b"the thread finished",
    )?;
    // SAFETY: the thread is ours, and finished.
    unsafe { CloseHandle(thread) };
    c.ret(h.acquire_status, STATUS_SUCCESS, b"the thread's own acquire")?;
    c.ret(h.release_status, STATUS_SUCCESS, b"the thread's own release")?;
    c.ret(api.release(mine, 0, 23), STATUS_SUCCESS, b"handing it back to key 0")?;

    // A release to any other key leaves the waiter waiting, and the key
    // it went to is there for whoever asks next.
    // SAFETY: the event is ours.
    unsafe { SetEvent(acquired) };
    let mut h = Holder {
        api,
        mutex: theirs,
        key: 0,
        release_key: 5,
        fence: 50,
        acquired,
        acquire_status: STATUS_TIMEOUT,
        release_status: STATUS_TIMEOUT,
    };
    // SAFETY: as above.
    let thread = unsafe {
        CreateThread(core::ptr::null(), 0, hold, (&raw mut h).cast(), 0, core::ptr::null_mut())
    };
    c.ok(thread != 0, thread as u64, b"the thread that releases elsewhere")?;
    // SAFETY: the thread is ours.
    let start = unsafe { GetTickCount64() };
    let got = api.acquire(mine, 7, Wait::Ms(WAIT_MS));
    // SAFETY: no argument of ours.
    let waited = unsafe { GetTickCount64() } - start;
    info(b"waited elsewhere", waited);
    c.ret(got.0, STATUS_TIMEOUT, b"a release to another key leaves it waiting")?;
    c.eq(got.1, 0, b"no fence with a timeout")?;
    c.ok(waited >= WAIT_LEAST_MS, waited, b"the whole timeout, not an early answer")?;
    // SAFETY: the thread is ours.
    c.eq(
        u64::from(unsafe { WaitForSingleObject(thread, JOIN_MS) }),
        u64::from(WAIT_OBJECT_0),
        b"that thread finished",
    )?;
    // SAFETY: the thread is ours, and finished.
    unsafe { CloseHandle(thread) };
    c.ret(h.release_status, STATUS_SUCCESS, b"its release to the other key")?;
    c.acquired(api.acquire(mine, 5, Wait::Poll), 50, b"the key that release went to")?;

    // Two callers after one key: one gets it, the other waits on. (This
    // thread holds it, so both of them must wait.)
    let mut w = Waiter { api, mutex: theirs, key: 7, after: 0, status: STATUS_TIMEOUT, fence: 0 };
    // SAFETY: as above.
    let thread = unsafe {
        CreateThread(
            core::ptr::null(),
            0,
            wait_for_key,
            (&raw mut w).cast(),
            0,
            core::ptr::null_mut(),
        )
    };
    c.ok(thread != 0, thread as u64, b"a second caller after one key")?;
    // SAFETY: no argument of ours. Long enough for it to be waiting.
    unsafe { Sleep(SETTLE_MS) };
    c.ret(api.release(mine, 7, 70), STATUS_SUCCESS, b"the key both of them want")?;
    let got = api.acquire(mine, 7, Wait::Ms(WAIT_MS));
    // SAFETY: the thread is ours.
    c.eq(
        u64::from(unsafe { WaitForSingleObject(thread, JOIN_MS) }),
        u64::from(WAIT_OBJECT_0),
        b"the second caller finished",
    )?;
    // SAFETY: the thread is ours, and finished.
    unsafe { CloseHandle(thread) };
    info(b"this thread", got.0 as u32 as u64);
    info(b"the other thread", w.status as u32 as u64);
    // Which of the two gets it is theirs to decide; that only one does
    // is not.
    let one = (got.0 == STATUS_SUCCESS) != (w.status == STATUS_SUCCESS);
    let other_timed_out = got.0 == STATUS_TIMEOUT || w.status == STATUS_TIMEOUT;
    c.ok(one && other_timed_out, got.0 as u32 as u64, b"one of the two gets it, not both")?;
    let fence = if got.0 == STATUS_SUCCESS { got.1 } else { w.fence };
    c.eq(fence, 70, b"and it reads the fence that release carried")?;
    if got.0 == STATUS_SUCCESS {
        c.ret(api.release(mine, 0, 70), STATUS_SUCCESS, b"handing it back")?;
    }

    // SAFETY: the event is ours.
    unsafe { CloseHandle(acquired) };
    c.ret(api.destroy(theirs), STATUS_SUCCESS, b"destroying the other handle")?;
    c.ret(api.destroy(mine), STATUS_SUCCESS, b"destroying this one")?;
    Ok(())
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);

    // SAFETY: a name of ours, and the module it names.
    let gdi32 = unsafe { LoadLibraryA(b"gdi32.dll\0".as_ptr()) };
    c.ok(gdi32 != 0, gdi32 as u64, b"gdi32.dll is loaded")?;

    let names: [&[u8]; 9] = [
        b"D3DKMTCreateKeyedMutex\0",
        b"D3DKMTCreateKeyedMutex2\0",
        b"D3DKMTOpenKeyedMutex\0",
        b"D3DKMTOpenKeyedMutex2\0",
        b"D3DKMTAcquireKeyedMutex\0",
        b"D3DKMTAcquireKeyedMutex2\0",
        b"D3DKMTReleaseKeyedMutex\0",
        b"D3DKMTReleaseKeyedMutex2\0",
        b"D3DKMTDestroyKeyedMutex\0",
    ];
    let mut found = [0usize; 9];
    for (slot, name) in found.iter_mut().zip(names.iter()) {
        // SAFETY: the module, and a name of ours.
        *slot = unsafe { GetProcAddress(gdi32, name.as_ptr()) };
        c.ok(*slot != 0, *slot as u64, &name[..name.len() - 1])?;
    }

    // SAFETY: the exports, with the signatures their documentation
    // gives (shared/d3dkmthk.h).
    let api = unsafe {
        Api {
            create: core::mem::transmute::<usize, unsafe extern "system" fn(*mut Create) -> i32>(
                found[0],
            ),
            create2: core::mem::transmute::<usize, unsafe extern "system" fn(*mut Create2) -> i32>(
                found[1],
            ),
            open: core::mem::transmute::<usize, unsafe extern "system" fn(*mut Open) -> i32>(
                found[2],
            ),
            open2: core::mem::transmute::<usize, unsafe extern "system" fn(*mut Open2) -> i32>(
                found[3],
            ),
            acquire: core::mem::transmute::<usize, unsafe extern "system" fn(*mut Acquire) -> i32>(
                found[4],
            ),
            acquire2: core::mem::transmute::<usize, unsafe extern "system" fn(*mut Acquire2) -> i32>(
                found[5],
            ),
            release: core::mem::transmute::<usize, unsafe extern "system" fn(*mut Release) -> i32>(
                found[6],
            ),
            release2: core::mem::transmute::<usize, unsafe extern "system" fn(*mut Release2) -> i32>(
                found[7],
            ),
            destroy: core::mem::transmute::<usize, unsafe extern "system" fn(*const Destroy) -> i32>(
                found[8],
            ),
        }
    };

    // The structures are the ABI, so their sizes are part of the
    // contract -- on 64 bits, where they were measured.
    if core::mem::size_of::<usize>() == 8 {
        for (got, want, what) in [
            (core::mem::size_of::<Create>(), 16, &b"D3DKMT_CREATEKEYEDMUTEX"[..]),
            (core::mem::size_of::<Create2>(), 32, &b"D3DKMT_CREATEKEYEDMUTEX2"[..]),
            (core::mem::size_of::<Open>(), 8, &b"D3DKMT_OPENKEYEDMUTEX"[..]),
            (core::mem::size_of::<Open2>(), 24, &b"D3DKMT_OPENKEYEDMUTEX2"[..]),
            (core::mem::size_of::<Acquire>(), 32, &b"D3DKMT_ACQUIREKEYEDMUTEX"[..]),
            (core::mem::size_of::<Acquire2>(), 48, &b"D3DKMT_ACQUIREKEYEDMUTEX2"[..]),
            (core::mem::size_of::<Release>(), 24, &b"D3DKMT_RELEASEKEYEDMUTEX"[..]),
            (core::mem::size_of::<Release2>(), 40, &b"D3DKMT_RELEASEKEYEDMUTEX2"[..]),
            (core::mem::size_of::<Destroy>(), 4, &b"D3DKMT_DESTROYKEYEDMUTEX"[..]),
        ] {
            c.eq(got as u64, want, what)?;
        }
    }

    one_handle(&mut c, &api)?;
    two_handles(&mut c, &api)?;
    not_issued(&mut c, &api)?;
    abandoned(&mut c, &api)?;
    private_data(&mut c, &api)?;
    handover(&mut c, &api)?;
    info(b"checks", u64::from(c.0));
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let code = match run() {
        Ok(()) => {
            Line::new().s(NAME.as_bytes()).s(b": ok\r\n").print();
            0
        }
        Err(n) => n,
    };
    // SAFETY: ends the process.
    unsafe { ExitProcess(code) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xc000_0409) }
}
