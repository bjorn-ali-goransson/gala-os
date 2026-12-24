//! The dynamic loader, through ntdll's exports that LoadLibrary and
//! GetProcAddress build on: LdrLoadDll, LdrGetProcedureAddress,
//! LdrGetDllHandle and LdrUnloadDll. testdll.dll and testdll2.dll (which
//! imports from testdll) sit next to the exe; neither is imported, so the
//! loader maps them on demand. Checks reference counting, lookup by name
//! and by ordinal, the error statuses (an ordinal inside the range whose
//! export address table slot is 0, testdll's #2, is no export, and
//! testdll_gap.dll, which imports it, does not load: checked on gala, the
//! answers printed as `info` lines on Windows), that DllMain sees one
//! DLL_PROCESS_ATTACH, and that a DLL's own imports are bound.
//!
//! PEB.Ldr (PEB_LDR_DATA, LDR_DATA_TABLE_ENTRY: the layouts winternl.h
//! and debuggers document), as crash reporters walk it: Initialized; in
//! load order the executable first (DllBase is PEB.ImageBaseAddress),
//! ntdll second; every entry's links consistent both ways, its
//! SizeOfImage the image's, its BaseDllName the end of its FullDllName; a
//! loaded DLL in all three lists (load, memory and initialization order),
//! the executable never in the initialization order; an unloaded DLL in
//! none.
//!
//! RtlGetUnloadEventTraceEx (documented on learn.microsoft.com; Crashpad
//! reads it for its reports): the element size (at least an
//! RTL_UNLOAD_EVENT_TRACE's 100 bytes), the count, and the address of the
//! pointer to the array; after testdll2 and testdll are unloaded the
//! array holds both (base, image size, name), testdll's sequence after
//! testdll2's.
//!
//! An export gala ships only as an unimplemented stub (`gala_stubs`'
//! `.gstub` section) is refused although the name is in the export
//! table, so that a program probing for an optional function takes its
//! fallback; the ledger records it as a "stub refused" and not as a
//! missing export, because the two ask for different work (write the
//! body, or add the export) and a program that binds the name by delay
//! load does not probe at all. Asked of gala only: testdll.dll exports
//! `gala_no_body` from that section and nothing else, so that writing a
//! shipped DLL's missing body cannot take the example away.
//!
//! A DLL's path is UTF-16, with directories as long as a file name may
//! be: one under `Jürgen Программы\<70 characters>\` named `tëst.dll`
//! loads, and is found by that name. A forwarder to a module whose name
//! has a dot (`testdll.dot.gala_add`) is that module's export. A relative
//! path with a directory
//! (`gala_rel\testdll.dll`) is searched for with all of it after each
//! directory searched, and is not the testdll.dll beside the executable.
//!
//! A DLL loaded by path takes its dependencies from the usual places, or
//! with LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR from its own directory first
//! (the program copies both DLLs to %TEMP%\gala_loader\sub, and removes
//! them at the end), or with
//! LOAD_LIBRARY_SEARCH_USER_DIRS from LdrAddDllDirectory's directories
//! only (found nowhere once LdrRemoveDllDirectory took it out). A path
//! with `.` and `..` components loads the DLL it resolves to. A
//! path-qualified load of a DLL whose name another loaded DLL has (from
//! another directory) maps the file named, a second module. An empty
//! file is no image and does not load.
//!
//! The loader lock, as LdrLockLoaderLock(Flags, Disposition, Cookie) and
//! LdrUnlockLoaderLock(Flags, Cookie) hand it out (the argument checks
//! are those Wine's ntdll test `test_LdrLockLoaderLock` records for
//! Windows: an unknown flag is STATUS_INVALID_PARAMETER_1 with both
//! outputs zeroed, LDR_LOCK_LOADER_LOCK_FLAG_TRY_ONLY without a
//! Disposition STATUS_INVALID_PARAMETER_2, no Cookie
//! STATUS_INVALID_PARAMETER_3): taken it is LOCK_ACQUIRED with a cookie;
//! it nests (a second take, and a TRY_ONLY one, by the holder succeed);
//! TRY_ONLY from another thread while it is held answers
//! LOCK_NOT_ACQUIRED with STATUS_SUCCESS and no cookie, and once it is
//! let go that thread takes it; a cookie that is not the one handed out
//! is refused with an error status (which one is printed as `info`:
//! no Windows-validated source names it; gala's is
//! STATUS_INVALID_PARAMETER_2); a zero cookie is nothing to let go of;
//! a blocking take by another thread waits until the holder lets go
//! (held 1.2 s: on gala the waiter's `waited` ledger rows name the
//! holder and the wait, which the scenario checks).
//! PEB.Ldr's lists are walked holding it, as anything reading them while
//! another thread may load or unload a DLL must: Windows' own loader
//! threads change them under it.
//!
//! Prints `loader_test: ok` or exits with the number of the failing
//! check.

#![no_std]
#![no_main]

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use ntrt::*;

const STATUS_ENTRYPOINT_NOT_FOUND: NtStatus = 0xc000_0139;
const STATUS_DLL_NOT_FOUND: NtStatus = 0xc000_0135;
const STATUS_ORDINAL_NOT_FOUND: NtStatus = 0xc000_0138;
const STATUS_INVALID_FILE_FOR_SECTION: NtStatus = 0xc000_0020;
const INITIAL_VALUE: u64 = 0x1234_5678_9abc;
const STATUS_INVALID_PARAMETER_1: NtStatus = 0xc000_00ef;
const STATUS_INVALID_PARAMETER_2: NtStatus = 0xc000_00f0;
const STATUS_INVALID_PARAMETER_3: NtStatus = 0xc000_00f1;
/// LDR_LOCK_LOADER_LOCK_FLAG_RAISE_ON_ERRORS (and
/// LDR_UNLOCK_LOADER_LOCK_FLAG_RAISE_ON_ERRORS).
const LOCK_RAISE_ON_ERRORS: u32 = 1;
/// LDR_LOCK_LOADER_LOCK_FLAG_TRY_ONLY.
const LOCK_TRY_ONLY: u32 = 2;
/// LDR_LOCK_LOADER_LOCK_DISPOSITION_INVALID, _LOCK_ACQUIRED,
/// _LOCK_NOT_ACQUIRED.
const DISPOSITION_INVALID: u32 = 0;
const DISPOSITION_ACQUIRED: u32 = 1;
const DISPOSITION_NOT_ACQUIRED: u32 = 2;

#[repr(C)]
struct AnsiString {
    length: u16,
    maximum_length: u16,
    buffer: *const u8,
}

impl AnsiString {
    fn new(s: &[u8]) -> Self {
        AnsiString { length: s.len() as u16, maximum_length: s.len() as u16, buffer: s.as_ptr() }
    }
}

type LoadDll =
    extern "system" fn(*const u16, *const u32, *const UnicodeString, *mut usize) -> NtStatus;
type GetProc = extern "system" fn(usize, *const AnsiString, u32, *mut usize) -> NtStatus;
type GetHandle =
    extern "system" fn(*const u16, *const u32, *const UnicodeString, *mut usize) -> NtStatus;
type Unload = extern "system" fn(usize) -> NtStatus;
type LockLoader = extern "system" fn(u32, *mut u32, *mut usize) -> NtStatus;
type UnlockLoader = extern "system" fn(u32, usize) -> NtStatus;

struct Api {
    load: LoadDll,
    get_proc: GetProc,
    get_handle: GetHandle,
    unload: Unload,
    lock: LockLoader,
    unlock: UnlockLoader,
}

impl Api {
    fn load(&self, name: &[u16]) -> (NtStatus, usize) {
        let mut base = 0;
        let s =
            (self.load)(core::ptr::null(), core::ptr::null(), &UnicodeString::new(name), &mut base);
        (s, base)
    }

    fn handle(&self, name: &[u16]) -> (NtStatus, usize) {
        let mut base = 0;
        let s = (self.get_handle)(
            core::ptr::null(),
            core::ptr::null(),
            &UnicodeString::new(name),
            &mut base,
        );
        (s, base)
    }

    fn proc(&self, module: usize, name: &[u8]) -> (NtStatus, usize) {
        let mut addr = 0;
        let s = (self.get_proc)(module, &AnsiString::new(name), 0, &mut addr);
        (s, addr)
    }

    fn proc_by_ordinal(&self, module: usize, ordinal: u32) -> (NtStatus, usize) {
        let mut addr = 0;
        let s = (self.get_proc)(module, core::ptr::null(), ordinal, &mut addr);
        (s, addr)
    }

    /// LdrLockLoaderLock(flags, &disposition, &cookie), both outputs
    /// set to garbage first: (status, disposition, cookie).
    fn lock_loader(&self, flags: u32) -> (NtStatus, u32, usize) {
        let (mut disposition, mut cookie) = (10, 0xdead_beef);
        let s = (self.lock)(flags, &mut disposition, &mut cookie);
        (s, disposition, cookie)
    }
}

struct Checks(u32);

impl Checks {
    #[track_caller]
    fn eq(&mut self, got: u64, want: u64) -> Result<(), u32> {
        self.ok(got == want, got)
    }

    #[track_caller]
    fn ok(&mut self, cond: bool, got: u64) -> Result<(), u32> {
        self.0 += 1;
        if cond {
            return Ok(());
        }
        print("loader_test: check ");
        write_file(stdout(), &hex32(self.0));
        print(" got ");
        write_file(stdout(), &hex32(got as u32));
        check_line(core::panic::Location::caller().line());
        print("\r\n");
        Err(self.0)
    }
}

fn u32_at(addr: usize) -> u32 {
    // SAFETY: callers read inside a mapped image.
    unsafe { (addr as *const u32).read_unaligned() }
}

fn c_str(addr: usize) -> &'static [u8] {
    let mut n = 0;
    // SAFETY: export names are NUL-terminated strings in the image.
    unsafe {
        while *((addr + n) as *const u8) != 0 {
            n += 1;
        }
        core::slice::from_raw_parts(addr as *const u8, n)
    }
}

/// An `info` line: what Windows answers, for the record.
fn info(what: &str, v: u64) {
    print("loader_test: info ");
    print(what);
    print(" ");
    write_file(stdout(), &hex32((v >> 32) as u32));
    write_file(stdout(), &hex32(v as u32));
    print("\r\n");
}

/// The ordinal of export `name` of the image at `base` (Base plus its
/// index in the address table).
fn ordinal_of(base: usize, name: &[u8]) -> Option<u32> {
    let pe = base + u32_at(base + 0x3c) as usize;
    let dir = base + u32_at(pe + 24 + 112) as usize; // DataDirectory[0]
    let names = base + u32_at(dir + 32) as usize;
    let ordinals = base + u32_at(dir + 36) as usize;
    let i = (0..u32_at(dir + 24) as usize)
        .find(|&i| c_str(base + u32_at(names + 4 * i) as usize) == name)?;
    // SAFETY: inside the export directory.
    let index = unsafe { ((ordinals + 2 * i) as *const u16).read_unaligned() };
    Some(u32_at(dir + 16) + u32::from(index))
}

fn usize_at(addr: usize) -> usize {
    // SAFETY: callers read the loader's lists in this process.
    unsafe { (addr as *const usize).read_unaligned() }
}

/// The loader's data (PEB.Ldr).
fn ldr_data() -> usize {
    // TEB+0x60 is the PEB.
    usize_at(ntrt::teb_field(0x60) + 0x18)
}

/// The DllBase of each entry of the PEB.Ldr list whose head is at `head`
/// (+0x10 load, +0x20 memory, +0x30 initialization order) and whose links
/// sit at `links` in an entry; checks each entry's back link and fields.
fn ldr_list(
    c: &mut Checks,
    head: usize,
    links: usize,
    out: &mut [usize; 64],
) -> Result<usize, u32> {
    let mut n = 0;
    let mut prev = head;
    let mut cur = usize_at(head);
    while cur != head {
        c.ok(n < out.len() && cur != 0, n as u64)?;
        c.eq(usize_at(cur + 8) as u64, prev as u64)?; // Blink
        let entry = cur - links;
        let base = usize_at(entry + 0x30);
        let pe = base + u32_at(base + 0x3c) as usize;
        c.eq(u32_at(entry + 0x40).into(), u32_at(pe + 24 + 56).into())?; // SizeOfImage
        // BaseDllName reads as the end of FullDllName. Its buffer may be
        // its own (Windows 11 25H2: ntdll's is not inside FullDllName's;
        // gala's point into it), so the text is compared, without case.
        let (full_len, full) = (usize::from(u32_at(entry + 0x48) as u16), usize_at(entry + 0x50));
        let (name_len, name) = (usize::from(u32_at(entry + 0x58) as u16), usize_at(entry + 0x60));
        let lower = |at: usize| {
            // SAFETY: a character of the loader's UNICODE_STRING.
            let ch = unsafe { (at as *const u16).read() };
            if (u16::from(b'A')..=u16::from(b'Z')).contains(&ch) { ch + 32 } else { ch }
        };
        let tail = full + full_len.saturating_sub(name_len);
        c.ok(
            name_len > 0
                && name_len <= full_len
                && (0..name_len / 2).all(|i| lower(name + 2 * i) == lower(tail + 2 * i)),
            name_len as u64,
        )?;
        out[n] = base;
        n += 1;
        prev = cur;
        cur = usize_at(cur);
    }
    c.eq(usize_at(head + 8) as u64, prev as u64)?; // the head's Blink: the last
    Ok(n)
}

/// Whether the base name of PEB.Ldr's entry for `base` is `want`
/// (ASCII, case-insensitive).
fn ldr_name_is(base: usize, want: &[u8]) -> bool {
    let head = ldr_data() + 0x10;
    let mut cur = usize_at(head);
    while cur != head && cur != 0 {
        if usize_at(cur + 0x30) == base {
            let (len, name) = (usize::from(u32_at(cur + 0x58) as u16) / 2, usize_at(cur + 0x60));
            // SAFETY: the entry's name, `len` units.
            let name = unsafe { core::slice::from_raw_parts(name as *const u16, len) };
            return name.len() == want.len()
                && name
                    .iter()
                    .zip(want)
                    .all(|(&a, &b)| u8::try_from(a).is_ok_and(|a| a.to_ascii_lowercase() == b));
        }
        cur = usize_at(cur);
    }
    false
}

/// Checks PEB.Ldr's lists; `dll` (if not 0) must be in all three, else in
/// none (`absent`). Holding the loader lock: the lists are the loader's,
/// changed under that lock by whichever thread loads or unloads a DLL
/// (Windows' loader has threads of its own), and an entry read without
/// it may be one being taken out and freed.
fn check_ldr(c: &mut Checks, api: &Api, dll: usize, absent: usize) -> Result<(), u32> {
    let (s, disposition, cookie) = api.lock_loader(0);
    c.eq(s.into(), STATUS_SUCCESS.into())?;
    c.eq(disposition.into(), DISPOSITION_ACQUIRED.into())?;
    let checked = check_ldr_locked(c, dll, absent);
    let s = (api.unlock)(0, cookie);
    checked?;
    c.eq(s.into(), STATUS_SUCCESS.into())
}

fn check_ldr_locked(c: &mut Checks, dll: usize, absent: usize) -> Result<(), u32> {
    let data = ldr_data();
    c.ok(data != 0, 0)?;
    c.ok(u32_at(data + 4) != 0, u32_at(data + 4).into())?; // Initialized
    let (mut load, mut memory, mut init) = ([0; 64], [0; 64], [0; 64]);
    let loads = ldr_list(c, data + 0x10, 0, &mut load)?;
    let memories = ldr_list(c, data + 0x20, 0x10, &mut memory)?;
    let inits = ldr_list(c, data + 0x30, 0x20, &mut init)?;
    c.ok(loads >= 2, loads as u64)?;
    c.eq(load[0] as u64, image_base() as u64)?;
    c.ok(Some(load[1]) == find_ntdll(), load[1] as u64)?;
    c.ok(ldr_name_is(load[1], b"ntdll.dll"), 0)?;
    c.eq(memories as u64, loads as u64)?;
    c.ok(!init[..inits].contains(&image_base()), inits as u64)?;
    c.ok(init[..inits].iter().all(|b| load[..loads].contains(b)), inits as u64)?;
    if dll != 0 {
        c.ok(load[..loads].contains(&dll), dll as u64)?;
        c.ok(memory[..memories].contains(&dll), dll as u64)?;
        c.ok(init[..inits].contains(&dll), dll as u64)?;
        c.ok(ldr_name_is(dll, b"testdll.dll"), 0)?;
    }
    if absent != 0 {
        c.ok(!load[..loads].contains(&absent), absent as u64)?;
        c.ok(!memory[..memories].contains(&absent), absent as u64)?;
        c.ok(!init[..inits].contains(&absent), absent as u64)?;
    }
    Ok(())
}

fn resolve(c: &mut Checks) -> Result<Api, u32> {
    let Some(ntdll) = find_ntdll() else {
        c.0 += 1;
        return Err(c.0);
    };
    let mut get = |name: &[u8]| {
        let f = find_export(ntdll, name);
        c.ok(f.is_some(), 0).map(|()| f.unwrap_or(0))
    };
    let (load, get_proc, get_handle, unload, lock, unlock) = (
        get(b"LdrLoadDll")?,
        get(b"LdrGetProcedureAddress")?,
        get(b"LdrGetDllHandle")?,
        get(b"LdrUnloadDll")?,
        get(b"LdrLockLoaderLock")?,
        get(b"LdrUnlockLoaderLock")?,
    );
    // SAFETY: ntdll's exports with these signatures.
    unsafe {
        Ok(Api {
            load: core::mem::transmute::<usize, LoadDll>(load),
            get_proc: core::mem::transmute::<usize, GetProc>(get_proc),
            get_handle: core::mem::transmute::<usize, GetHandle>(get_handle),
            unload: core::mem::transmute::<usize, Unload>(unload),
            lock: core::mem::transmute::<usize, LockLoader>(lock),
            unlock: core::mem::transmute::<usize, UnlockLoader>(unlock),
        })
    }
}

/// The second thread of `loader_lock`: its two events (go, done), the
/// lock functions it calls, and what it saw.
static WORKER_EVENTS: [AtomicUsize; 2] = [const { AtomicUsize::new(0) }; 2];
static WORKER_FNS: [AtomicUsize; 2] = [const { AtomicUsize::new(0) }; 2];
static WORKER_SAW: [AtomicU64; 7] = [const { AtomicU64::new(u64::MAX) }; 7];

/// Takes turns with `loader_lock`: says it is running (its start-up,
/// which may take the loader lock, is over), then on each go: a TRY_ONLY
/// take while the other thread holds the lock (status, disposition,
/// cookie), then a blocking take, which waits until the other thread
/// lets go (status, disposition, whether there is a cookie, and the
/// release's status).
extern "C" fn lock_worker(_: usize) -> ! {
    let go = Handle(WORKER_EVENTS[0].load(Ordering::SeqCst));
    let done = Handle(WORKER_EVENTS[1].load(Ordering::SeqCst));
    // SAFETY: ntdll's exports with these signatures (see `resolve`).
    let (lock, unlock) = unsafe {
        (
            core::mem::transmute::<usize, LockLoader>(WORKER_FNS[0].load(Ordering::SeqCst)),
            core::mem::transmute::<usize, UnlockLoader>(WORKER_FNS[1].load(Ordering::SeqCst)),
        )
    };
    set_event(done);
    wait(go, None);
    let (mut disposition, mut cookie) = (10u32, 0xdead_beefusize);
    let s = lock(LOCK_TRY_ONLY, &mut disposition, &mut cookie);
    WORKER_SAW[0].store(s.into(), Ordering::SeqCst);
    WORKER_SAW[1].store(disposition.into(), Ordering::SeqCst);
    WORKER_SAW[2].store(cookie as u64, Ordering::SeqCst);
    if s == STATUS_SUCCESS && disposition == DISPOSITION_ACQUIRED {
        unlock(0, cookie);
    }
    set_event(done);
    wait(go, None);
    let (mut disposition, mut cookie) = (10u32, 0usize);
    let s = lock(0, &mut disposition, &mut cookie);
    WORKER_SAW[3].store(s.into(), Ordering::SeqCst);
    WORKER_SAW[4].store(disposition.into(), Ordering::SeqCst);
    WORKER_SAW[5].store(u64::from(cookie != 0), Ordering::SeqCst);
    WORKER_SAW[6].store(unlock(0, cookie).into(), Ordering::SeqCst);
    set_event(done);
    exit_thread(0)
}

/// LdrLockLoaderLock and LdrUnlockLoaderLock (the module's doc comment).
fn loader_lock(c: &mut Checks, api: &Api) -> Result<(), u32> {
    let ok = u64::from(STATUS_SUCCESS);
    // The arguments (Wine's test_LdrLockLoaderLock, run on Windows): an
    // unknown flag, TRY_ONLY with no Disposition, no Cookie.
    let (s, disposition, cookie) = api.lock_loader(0x10);
    c.eq(s.into(), STATUS_INVALID_PARAMETER_1.into())?;
    c.eq(disposition.into(), DISPOSITION_INVALID.into())?;
    c.eq(cookie as u64, 0)?;
    let mut cookie = 0xdead_beefusize;
    let s = (api.lock)(LOCK_TRY_ONLY, core::ptr::null_mut(), &mut cookie);
    c.eq(s.into(), STATUS_INVALID_PARAMETER_2.into())?;
    c.eq(cookie as u64, 0)?;
    let mut disposition = 10u32;
    let s = (api.lock)(0, &mut disposition, core::ptr::null_mut());
    c.eq(s.into(), STATUS_INVALID_PARAMETER_3.into())?;
    c.eq(disposition.into(), DISPOSITION_INVALID.into())?;

    // The second thread, running before the lock is taken: its start-up
    // may need the lock itself.
    let (s, go) = create_event(EVENT_ALL_ACCESS, SYNCHRONIZATION_EVENT, false);
    c.eq(s.into(), ok)?;
    let (s, done) = create_event(EVENT_ALL_ACCESS, SYNCHRONIZATION_EVENT, false);
    c.eq(s.into(), ok)?;
    WORKER_EVENTS[0].store(go.0, Ordering::SeqCst);
    WORKER_EVENTS[1].store(done.0, Ordering::SeqCst);
    WORKER_FNS[0].store(api.lock as usize, Ordering::SeqCst);
    WORKER_FNS[1].store(api.unlock as usize, Ordering::SeqCst);
    let (s, thread, _) = create_thread(lock_worker, 0, false);
    c.eq(s.into(), ok)?;
    let turn = |c: &mut Checks| c.eq(wait(done, Some(relative_ms(10_000))).into(), ok);
    turn(c)?;

    // Taken, and nested: a second take and a TRY_ONLY one by the holder
    // (whose Disposition is optional without TRY_ONLY).
    let (s, disposition, outer) = api.lock_loader(0);
    c.eq(s.into(), ok)?;
    c.eq(disposition.into(), DISPOSITION_ACQUIRED.into())?;
    c.ok(outer != 0, 0)?;
    let (s, disposition, tried) = api.lock_loader(LOCK_TRY_ONLY);
    c.eq(s.into(), ok)?;
    c.eq(disposition.into(), DISPOSITION_ACQUIRED.into())?;
    c.ok(tried != 0, 0)?;
    let mut inner = 0usize;
    let s = (api.lock)(LOCK_RAISE_ON_ERRORS, core::ptr::null_mut(), &mut inner);
    c.eq(s.into(), ok)?;
    c.ok(inner != 0, 0)?;

    // A cookie that is not one handed out (another thread's bits, the
    // top nibble set). Microsoft documents no answer; Windows 11 (CI's
    // runner) answers STATUS_SUCCESS, measured, and what it lets go then
    // is not known, so the call is made on gala alone, where it is
    // refused and lets nothing go (ROADMAP P1).
    if on_gala() {
        let s = (api.unlock)(0, inner ^ 0x1fff_0000);
        info("unlock with a bad cookie: status", s.into());
        c.eq(s.into(), STATUS_INVALID_PARAMETER_2.into())?;
    }
    // A zero cookie (a TRY_ONLY take that did not get the lock) is
    // nothing to let go of.
    c.eq((api.unlock)(0, 0).into(), ok)?;
    // An unknown flag with it: gala refuses the flag; Windows' answer
    // is printed.
    let s = (api.unlock)(0x10, 0);
    info("unlock with an unknown flag: status", s.into());
    if on_gala() {
        c.eq(s.into(), STATUS_INVALID_PARAMETER_1.into())?;
    }

    // Held: another thread's TRY_ONLY take does not get it.
    c.eq(set_event(go).0.into(), ok)?;
    turn(c)?;
    c.eq(WORKER_SAW[0].load(Ordering::SeqCst), ok)?;
    c.eq(WORKER_SAW[1].load(Ordering::SeqCst), DISPOSITION_NOT_ACQUIRED.into())?;
    c.eq(WORKER_SAW[2].load(Ordering::SeqCst), 0)?;

    // The other thread waits for it (on gala, past a second: the
    // ledger's `waited` rows, which the scenario expects); let go of,
    // innermost first, it is the other thread's.
    c.eq(set_event(go).0.into(), ok)?;
    delay(relative_ms(1200));
    c.eq(WORKER_SAW[3].load(Ordering::SeqCst), u64::MAX)?;
    c.eq((api.unlock)(LOCK_RAISE_ON_ERRORS, inner).into(), ok)?;
    c.eq((api.unlock)(0, tried).into(), ok)?;
    c.eq((api.unlock)(0, outer).into(), ok)?;
    turn(c)?;
    c.eq(WORKER_SAW[3].load(Ordering::SeqCst), ok)?;
    c.eq(WORKER_SAW[4].load(Ordering::SeqCst), DISPOSITION_ACQUIRED.into())?;
    c.eq(WORKER_SAW[5].load(Ordering::SeqCst), 1)?;
    c.eq(WORKER_SAW[6].load(Ordering::SeqCst), ok)?;
    c.eq(wait(thread, Some(relative_ms(10_000))).into(), ok)?;
    close(thread);
    close(go);
    close(done);
    Ok(())
}

/// A path built in place: UTF-16 units, no NUL.
struct Path {
    b: [u16; 300],
    n: usize,
}

impl Path {
    fn new() -> Self {
        Path { b: [0; 300], n: 0 }
    }
    fn units(mut self, s: &[u16]) -> Self {
        for &u in s {
            if self.n < self.b.len() {
                self.b[self.n] = u;
                self.n += 1;
            }
        }
        self
    }
    fn s(self, s: &str) -> Self {
        let mut p = self;
        for u in s.encode_utf16() {
            p = p.units(&[u]);
        }
        p
    }
    fn get(&self) -> &[u16] {
        &self.b[..self.n]
    }
    /// The NT form (`\??\` before a DOS path).
    fn nt(&self) -> Path {
        let p = Path::new();
        let p = if self.get().starts_with(&wide!("\\??\\")) { p } else { p.s("\\??\\") };
        p.units(self.get())
    }
}

/// `PEB->ProcessParameters` (public x64 layout).
fn params() -> *const u8 {
    // SAFETY: the loader always provides ProcessParameters.
    unsafe { *(peb().add(0x20) as *const *const u8) }
}

/// The directory of this executable (ImagePathName up to its last `\`).
fn exe_dir() -> &'static [u16] {
    // SAFETY: ImagePathName (+0x60) is a UNICODE_STRING the loader filled.
    let path = unsafe {
        let len = usize::from(*(params().add(0x60) as *const u16)) / 2;
        core::slice::from_raw_parts(*(params().add(0x68) as *const *const u16), len)
    };
    &path[..path.iter().rposition(|&u| u == u16::from(b'\\')).unwrap_or(0)]
}

/// The environment variable `name`'s value (ProcessParameters'
/// Environment, +0x80: `NAME=value` strings, an empty one last).
fn env(name: &str) -> Option<&'static [u16]> {
    // SAFETY: the environment block is NUL-terminated strings ending in an
    // empty one.
    unsafe {
        let mut p = *(params().add(0x80) as *const *const u16);
        loop {
            let mut n = 0;
            while *p.add(n) != 0 {
                n += 1;
            }
            if n == 0 {
                return None;
            }
            let entry = core::slice::from_raw_parts(p, n);
            let k = name.len();
            if n > k
                && entry[k] == u16::from(b'=')
                && entry[..k]
                    .iter()
                    .zip(name.bytes())
                    .all(|(&a, b)| u8::try_from(a).is_ok_and(|a| a.eq_ignore_ascii_case(&b)))
            {
                return Some(&entry[k + 1..]);
            }
            p = p.add(n + 1);
        }
    }
}

/// NtCreateFile of `path` (a DOS path): the status and the handle.
fn open_path(path: &Path, access: u32, disposition: u32, options: u32) -> (NtStatus, Handle) {
    let nt = path.nt();
    let name = UnicodeString::new(nt.get());
    let attrs = ObjectAttributes::new(&name, Handle(0), OBJ_CASE_INSENSITIVE);
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    let options = options | FILE_SYNCHRONOUS_IO_NONALERT;
    let (st, h, _) = create_file(&attrs, access, share, disposition, options);
    (st, h)
}

/// Makes directory `path` (or opens the one there).
fn make_dir(path: &Path) -> NtStatus {
    let (st, h) = open_path(path, FILE_LIST_DIRECTORY, FILE_OPEN_IF, FILE_DIRECTORY_FILE);
    if st == STATUS_SUCCESS {
        close(h);
    }
    st
}

/// Copies file `from` to `to` (replaced if there).
fn copy_file(from: &Path, to: &Path) -> NtStatus {
    let (st, src) = open_path(from, GENERIC_READ, FILE_OPEN, FILE_NON_DIRECTORY_FILE);
    if st != STATUS_SUCCESS {
        return st;
    }
    let (st, dst) = open_path(to, GENERIC_WRITE, FILE_OVERWRITE_IF, FILE_NON_DIRECTORY_FILE);
    let mut result = st;
    if st == STATUS_SUCCESS {
        let mut buf = [0u8; 4096];
        loop {
            let (st, n) = read_file(src, &mut buf, None);
            if st != STATUS_SUCCESS || n == 0 {
                break;
            }
            result = write_file(dst, &buf[..n]);
            if result != STATUS_SUCCESS {
                break;
            }
        }
        close(dst);
    }
    close(src);
    result
}

/// Deletes file or (empty) directory `path`, if it is there.
fn remove_path(path: &Path, directory: bool) {
    let kind = if directory { FILE_DIRECTORY_FILE } else { FILE_NON_DIRECTORY_FILE };
    let (st, h) = open_path(path, DELETE, FILE_OPEN, kind | FILE_DELETE_ON_CLOSE);
    if st == STATUS_SUCCESS {
        close(h);
    }
}

/// `%TEMP%\gala_loader` and its `sub`, with copies of testdll.dll and
/// testdll2.dll from beside the exe in `sub`: a DLL loaded by path from
/// there (Windows has no C:\gala; the copies go in %TEMP%, which an
/// ordinary user may write). An earlier run's are replaced.
fn sub_dir(c: &mut Checks) -> Result<(Path, Path), u32> {
    let temp = env("TEMP");
    c.ok(temp.is_some(), 0)?;
    let temp = temp.unwrap_or(&[]);
    let temp = if temp.ends_with(&[u16::from(b'\\')]) { &temp[..temp.len() - 1] } else { temp };
    let top = Path::new().units(temp).s("\\gala_loader");
    let sub = Path::new().units(top.get()).s("\\sub");
    c.eq(make_dir(&top).into(), STATUS_SUCCESS.into())?;
    c.eq(make_dir(&sub).into(), STATUS_SUCCESS.into())?;
    for name in ["\\testdll.dll", "\\testdll2.dll"] {
        let from = Path::new().units(exe_dir()).s(name);
        let to = Path::new().units(sub.get()).s(name);
        c.eq(copy_file(&from, &to).into(), STATUS_SUCCESS.into())?;
    }
    Ok((top, sub))
}

/// Case-insensitive (ASCII) suffix test of two UTF-16 strings.
fn ends_with_units(s: &[u16], suffix: &[u16]) -> bool {
    let up = |u: u16| if (0x61..=0x7a).contains(&u) { u - 32 } else { u };
    s.len() >= suffix.len()
        && s[s.len() - suffix.len()..].iter().zip(suffix).all(|(&a, &b)| up(a) == up(b))
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    let api = resolve(&mut c)?;
    loader_lock(&mut c, &api)?;

    // Loading by file name, then again without the extension.
    let (s, dll) = api.load(&wide!("testdll.dll"));
    c.eq(s.into(), STATUS_SUCCESS.into())?;
    let (s, mbi) = query(dll);
    c.eq(s.into(), STATUS_SUCCESS.into())?;
    c.eq(mbi.kind.into(), MEM_IMAGE.into())?;
    c.eq(mbi.allocation_base as u64, dll as u64)?;
    let mut buf = [0u8; 600];
    c.ok(mapped_file_name(dll, &mut buf).is_ok_and(|name| ends_with_ci(name, "\\testdll.dll")), 0)?;
    let (s, again) = api.load(&wide!("testdll"));
    c.eq(s.into(), STATUS_SUCCESS.into())?;
    c.eq(again as u64, dll as u64)?;

    // Exports by name and by ordinal.
    let (s, add) = api.proc(dll, b"gala_add");
    c.eq(s.into(), STATUS_SUCCESS.into())?;
    c.ok(find_export(dll, b"gala_add") == Some(add), add as u64)?;
    // SAFETY: testdll's gala_add.
    let add_fn = unsafe { core::mem::transmute::<usize, extern "C" fn(u64, u64) -> u64>(add) };
    c.eq(add_fn(40, 2), 42)?;
    let Some(ordinal) = ordinal_of(dll, b"gala_add") else { return c.ok(false, 0) };
    let (s, by_ordinal) = api.proc_by_ordinal(dll, ordinal);
    c.eq(s.into(), STATUS_SUCCESS.into())?;
    c.eq(by_ordinal as u64, add as u64)?;
    let (s, _) = api.proc(dll, b"no_such_export");
    // By name: STATUS_ENTRYPOINT_NOT_FOUND (Windows 11 25H2).
    c.eq(s.into(), STATUS_ENTRYPOINT_NOT_FOUND.into())?;
    // An ordinal past the highest (gala: STATUS_ORDINAL_NOT_FOUND).
    let (s, _) = api.proc_by_ordinal(dll, 0xfff0);
    info("ordinal past the highest: status", s.into());
    if on_gala() {
        c.eq(s.into(), STATUS_ORDINAL_NOT_FOUND.into())?;
    }
    // An ordinal inside the range with no export: testdll numbers gala_add
    // 1 and gala_get_value 3 (its build.rs), so the export address table's
    // slot for 2 holds RVA 0. GetProcAddress's documentation warns that
    // Windows may answer such a gap with a non-NULL address: printed to
    // measure; gala answers STATUS_ORDINAL_NOT_FOUND, never the image's
    // base (an import bound there runs the DOS header).
    c.eq(ordinal_of(dll, b"gala_get_value").map_or(0, u64::from), u64::from(ordinal) + 2)?;
    let (s, gap) = api.proc_by_ordinal(dll, ordinal + 1);
    info("ordinal with no export: status", s.into());
    info("ordinal with no export: address - base", (gap as u64).wrapping_sub(dll as u64));
    if on_gala() {
        c.eq(s.into(), STATUS_ORDINAL_NOT_FOUND.into())?;
    }
    // A DLL importing that ordinal: on gala the load fails as for any
    // missing ordinal (and the ledger names `testdll.dll!#2`, the
    // scenario checks it); Windows' answer is printed.
    let (s, gap_dll) = api.load(&wide!("testdll_gap.dll"));
    info("import of an ordinal with no export: load status", s.into());
    if on_gala() {
        c.eq(s.into(), STATUS_ORDINAL_NOT_FOUND.into())?;
    }
    if s == STATUS_SUCCESS {
        (api.unload)(gap_dll);
    }
    let (s, count) = api.proc(dll, b"GALA_ATTACH_COUNT");
    c.eq(s.into(), STATUS_SUCCESS.into())?;
    // SAFETY: testdll's exported counter.
    let attaches = || unsafe { core::ptr::read_volatile(count as *const u64) };
    c.eq(attaches(), 1)?;
    // Loaded at run time: DllMain's lpvReserved was NULL.
    let (s, reserved) = api.proc(dll, b"GALA_ATTACH_RESERVED");
    c.eq(s.into(), STATUS_SUCCESS.into())?;
    // SAFETY: testdll's exported value.
    c.eq(unsafe { core::ptr::read_volatile(reserved as *const u64) }, 0)?;

    // PEB.Ldr with testdll in it.
    check_ldr(&mut c, &api, dll, 0)?;

    // Handles of loaded modules; missing DLLs.
    let (s, ntdll) = api.handle(&wide!("ntdll.dll"));
    c.eq(s.into(), STATUS_SUCCESS.into())?;
    c.ok(find_ntdll() == Some(ntdll), ntdll as u64)?;
    let (s, h) = api.handle(&wide!("TESTDLL.DLL"));
    c.eq(s.into(), STATUS_SUCCESS.into())?;
    c.eq(h as u64, dll as u64)?;
    let (s, _) = api.load(&wide!("no_such_dll.dll"));
    c.eq(s.into(), STATUS_DLL_NOT_FOUND.into())?;
    let (s, _) = api.handle(&wide!("testdll2.dll"));
    c.eq(s.into(), STATUS_DLL_NOT_FOUND.into())?;

    // A DLL with imports of its own (from the already loaded testdll).
    let (s, dll2) = api.load(&wide!("testdll2.dll"));
    c.eq(s.into(), STATUS_SUCCESS.into())?;
    c.ok(dll2 != 0 && dll2 != dll, dll2 as u64)?;
    let (s, add3) = api.proc(dll2, b"gala2_add3");
    c.eq(s.into(), STATUS_SUCCESS.into())?;
    // SAFETY: testdll2's gala2_add3.
    let add3 = unsafe { core::mem::transmute::<usize, extern "C" fn(u64, u64, u64) -> u64>(add3) };
    c.eq(add3(2, 3, 4), 9)?;
    let (s, value) = api.proc(dll2, b"gala2_get_value");
    c.eq(s.into(), STATUS_SUCCESS.into())?;
    // SAFETY: testdll2's gala2_get_value.
    let value = unsafe { core::mem::transmute::<usize, extern "C" fn() -> u64>(value) };
    c.eq(value(), INITIAL_VALUE)?;
    c.eq(attaches(), 1)?;

    // Their image sizes, for the unload trace.
    let size_of = |base: usize| u32_at(base + u32_at(base + 0x3c) as usize + 24 + 56);
    let (size, size2) = (size_of(dll), size_of(dll2));

    // Unloading: testdll2 goes at once; testdll after its second unload.
    c.eq((api.unload)(dll2).into(), STATUS_SUCCESS.into())?;
    let (s, _) = api.handle(&wide!("testdll2.dll"));
    c.eq(s.into(), STATUS_DLL_NOT_FOUND.into())?;
    c.eq((api.unload)(dll).into(), STATUS_SUCCESS.into())?;
    let (s, h) = api.handle(&wide!("testdll.dll"));
    c.eq(s.into(), STATUS_SUCCESS.into())?;
    c.eq(h as u64, dll as u64)?;
    c.eq((api.unload)(dll).into(), STATUS_SUCCESS.into())?;
    let (s, _) = api.handle(&wide!("testdll.dll"));
    c.eq(s.into(), STATUS_DLL_NOT_FOUND.into())?;
    let (s, _) = query(dll);
    c.ok(s != STATUS_SUCCESS || query(dll).1.kind != MEM_IMAGE, 0)?;
    // Unloaded: in none of PEB.Ldr's lists.
    check_ldr(&mut c, &api, 0, dll)?;

    // Both are in the unload event trace.
    let ntdll = find_ntdll().unwrap_or(0);
    let trace = find_export(ntdll, b"RtlGetUnloadEventTraceEx");
    c.ok(trace.is_some(), 0)?;
    // SAFETY: RtlGetUnloadEventTraceEx(PULONG*, PULONG*, PVOID*).
    let trace = unsafe {
        core::mem::transmute::<usize, extern "system" fn(*mut usize, *mut usize, *mut usize)>(
            trace.unwrap_or(0),
        )
    };
    let (mut size_ptr, mut count_ptr, mut array_ptr) = (0usize, 0usize, 0usize);
    trace(&mut size_ptr, &mut count_ptr, &mut array_ptr);
    c.ok(size_ptr != 0 && count_ptr != 0 && array_ptr != 0, 0)?;
    let (element, count) = (u32_at(size_ptr) as usize, u32_at(count_ptr) as usize);
    c.ok(element >= 100, element as u64)?;
    c.ok((2..=1024).contains(&count), count as u64)?;
    let array = usize_at(array_ptr);
    c.ok(array != 0, 0)?;
    let find = |base: usize, image: usize, name: &[u8]| {
        (0..count).find_map(|i| {
            let e = array + i * element;
            // ImageName: WCHAR[32] at +0x1c.
            // SAFETY: an entry of the array, 32 units of name.
            let units = unsafe { core::slice::from_raw_parts((e + 0x1c) as *const u16, 32) };
            let n = units.iter().position(|&u| u == 0).unwrap_or(32);
            let same = n == name.len()
                && units[..n]
                    .iter()
                    .zip(name)
                    .all(|(&a, &b)| u8::try_from(a).is_ok_and(|a| a.to_ascii_lowercase() == b));
            (usize_at(e) == base && usize_at(e + 8) == image && same).then(|| u32_at(e + 0x10))
        })
    };
    let seq2 = find(dll2, size2 as usize, b"testdll2.dll");
    let seq = find(dll, size as usize, b"testdll.dll");
    c.ok(seq2.is_some(), 0)?;
    c.ok(seq.is_some(), 0)?;
    c.ok(seq > seq2, u64::from(seq.unwrap_or(0)))?;

    // A DLL loaded by path: its dependencies come from the usual places
    // (testdll next to the exe), or, with LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR
    // (0x100, passed in DllPath with its low bit set, as LoadLibraryExW
    // does), from the DLL's own directory first (%TEMP%\gala_loader\sub's
    // testdll; CPython loads _ctypes.pyd and its libffi-8.dll from DLLs so).
    let (top, sub) = sub_dir(&mut c)?;
    let sub2 = Path::new().units(sub.get()).s("\\testdll2.dll");
    let sub2 = sub2.get();
    // Beside the exe: its directory without the drive ("\gala" on gala).
    let dir = exe_dir();
    let beside =
        Path::new().units(&dir[dir.iter().position(|&u| u == 0x3a).map_or(0, |i| i + 1)..]);
    let beside = beside.s("\\testdll.dll");
    let in_sub = wide!("\\sub\\testdll.dll");
    for (flags, dir) in [(0usize, beside.get()), (0x101, &in_sub[..])] {
        let mut dll2 = 0;
        let path = if flags == 0 { core::ptr::null() } else { flags as *const u16 };
        let s = (api.load)(path, core::ptr::null(), &UnicodeString::new(sub2), &mut dll2);
        c.eq(s.into(), STATUS_SUCCESS.into())?;
        let (s, dep) = api.handle(&wide!("testdll.dll"));
        c.eq(s.into(), STATUS_SUCCESS.into())?;
        let mut buf = [0u8; 600];
        c.ok(
            mapped_file_name(dep, &mut buf).is_ok_and(|name| ends_with_units(name, dir)),
            flags as u64,
        )?;
        c.eq((api.unload)(dll2).into(), STATUS_SUCCESS.into())?;
        let (s, _) = api.handle(&wide!("testdll.dll"));
        c.eq(s.into(), STATUS_DLL_NOT_FOUND.into())?;
    }

    // A path with "." and ".." components names the same file, as the
    // Win32 path it is made from is resolved (the Khronos Vulkan loader
    // loads a driver as `<manifest's directory>\.\<dll>`).
    for tail in ["\\.\\testdll2.dll", "\\..\\sub\\.\\testdll2.dll"] {
        let dotted = Path::new().units(sub.get()).s(tail);
        let mut dll2 = 0;
        let s = (api.load)(
            core::ptr::null(),
            core::ptr::null(),
            &UnicodeString::new(dotted.get()),
            &mut dll2,
        );
        c.eq(s.into(), STATUS_SUCCESS.into())?;
        c.ok(dll2 != 0, 0)?;
        c.eq((api.unload)(dll2).into(), STATUS_SUCCESS.into())?;
    }

    // Two DLLs of one name in different directories: a path-qualified load
    // maps the file it names even while the other is loaded (a program's
    // own dxgi.dll beside it, and the Vulkan loader's System32\dxgi.dll),
    // and loading that path again takes another reference on it.
    let mut first = 0;
    let s = (api.load)(
        core::ptr::null(),
        core::ptr::null(),
        &UnicodeString::new(&wide!("testdll.dll")),
        &mut first,
    );
    c.eq(s.into(), STATUS_SUCCESS.into())?;
    let in_sub = Path::new().units(sub.get()).s("\\testdll.dll");
    let (mut second, mut again) = (0, 0);
    let s = (api.load)(
        core::ptr::null(),
        core::ptr::null(),
        &UnicodeString::new(in_sub.get()),
        &mut second,
    );
    c.eq(s.into(), STATUS_SUCCESS.into())?;
    c.ok(second != 0 && second != first, second as u64)?;
    let mut buf = [0u8; 600];
    c.ok(
        mapped_file_name(second, &mut buf)
            .is_ok_and(|name| ends_with_ci(name, "\\sub\\testdll.dll")),
        0,
    )?;
    let s = (api.load)(
        core::ptr::null(),
        core::ptr::null(),
        &UnicodeString::new(in_sub.get()),
        &mut again,
    );
    c.eq(s.into(), STATUS_SUCCESS.into())?;
    c.eq(again as u64, second as u64)?;
    for module in [again, second, first] {
        c.eq((api.unload)(module).into(), STATUS_SUCCESS.into())?;
    }

    // LdrAddDllDirectory (kernel32's AddDllDirectory): with
    // LOAD_LIBRARY_SEARCH_USER_DIRS (0x400) alone, the dependencies come
    // from the added directories only (numpy finds its OpenBLAS so);
    // once removed, testdll is found nowhere.
    let ntdll = find_ntdll().unwrap_or(0);
    let (Some(add), Some(remove)) =
        (find_export(ntdll, b"LdrAddDllDirectory"), find_export(ntdll, b"LdrRemoveDllDirectory"))
    else {
        return c.ok(false, 0);
    };
    // SAFETY: ntdll's exports with these signatures.
    let (add, remove) = unsafe {
        (
            core::mem::transmute::<
                usize,
                extern "system" fn(*const UnicodeString, *mut usize) -> NtStatus,
            >(add),
            core::mem::transmute::<usize, extern "system" fn(usize) -> NtStatus>(remove),
        )
    };
    let mut cookie = 0usize;
    c.eq(add(&UnicodeString::new(sub.get()), &mut cookie).into(), STATUS_SUCCESS.into())?;
    c.ok(cookie != 0, 0)?;
    let user_dirs = 0x401 as *const u16;
    let mut dll2 = 0;
    let s = (api.load)(user_dirs, core::ptr::null(), &UnicodeString::new(sub2), &mut dll2);
    c.eq(s.into(), STATUS_SUCCESS.into())?;
    let (s, dep) = api.handle(&wide!("testdll.dll"));
    c.eq(s.into(), STATUS_SUCCESS.into())?;
    let mut buf = [0u8; 600];
    c.ok(
        mapped_file_name(dep, &mut buf).is_ok_and(|name| ends_with_ci(name, "\\sub\\testdll.dll")),
        0,
    )?;
    c.eq((api.unload)(dll2).into(), STATUS_SUCCESS.into())?;
    c.eq(remove(cookie).into(), STATUS_SUCCESS.into())?;
    let s = (api.load)(user_dirs, core::ptr::null(), &UnicodeString::new(sub2), &mut dll2);
    c.eq(s.into(), STATUS_DLL_NOT_FOUND.into())?;
    // An empty file is no image: Windows answers
    // STATUS_INVALID_FILE_FOR_SECTION (measured; LoadLibraryW reports it
    // as NULL with ERROR_BAD_EXE_FORMAT). Office's install leaves 16
    // such 0-byte DLLs under its root where Windows has reparse points
    // (ROADMAP OF), so a loader that took one for a module with no
    // exports would turn one load failure into a run of GetProcAddress
    // misses.
    let empty = Path::new().units(top.get()).s("\\empty.dll");
    let (st, h) = open_path(&empty, GENERIC_WRITE, FILE_OVERWRITE_IF, FILE_NON_DIRECTORY_FILE);
    c.eq(st.into(), STATUS_SUCCESS.into())?;
    close(h);
    let mut none = 0;
    let s = (api.load)(
        core::ptr::null(),
        core::ptr::null(),
        &UnicodeString::new(empty.get()),
        &mut none,
    );
    c.eq(s.into(), STATUS_INVALID_FILE_FOR_SECTION.into())?;
    remove_path(&empty, false);

    // An export that is there and has no body: testdll.dll exports
    // `gala_no_body` from the `.gstub` section (the one gala's
    // unwritten exports live in, `gala_stubs`). The export table
    // carries the name, and GetProcAddress still answers
    // STATUS_ENTRYPOINT_NOT_FOUND, so that a program probing for an
    // optional function keeps its fallback. The scenario checks that
    // the ledger calls the row a "stub refused": a `missing export`
    // row would say gala has never heard of the name, which is the
    // opposite of what is true, and a delay load of it ends a process
    // with 0xc06d007f and nothing else to read. The export is
    // testdll's own: a shipped DLL's stub stops being one the day its
    // body is written, and took this check with it.
    if on_gala() {
        let (s, stubs) = api.load(&wide!("testdll.dll"));
        c.eq(s.into(), STATUS_SUCCESS.into())?;
        c.ok(find_export(stubs, b"gala_no_body").is_some(), stubs as u64)?;
        let (s, address) = api.proc(stubs, b"gala_no_body");
        c.eq(s.into(), STATUS_ENTRYPOINT_NOT_FOUND.into())?;
        c.eq(address as u64, 0)?;
        (api.unload)(stubs);
    }

    // Paths are UTF-16 and their directories as long as a file name may
    // be: testdll.dll copied to `%TEMP%\gala_loader\Jürgen Программы\`
    // + a directory of 70 characters, as `tëst.dll`, loads from there
    // (the file mapped is that one), and LdrGetDllHandle finds it by that
    // name.
    let wide_dir = Path::new()
        .units(top.get())
        .s("\\J\u{fc}rgen \u{41f}\u{440}\u{43e}\u{433}\u{440}\u{430}\u{43c}\u{43c}\u{44b}");
    let mut long = Path::new().units(wide_dir.get()).s("\\");
    for _ in 0..70 {
        long = long.s("d");
    }
    let tail = Path::new().units(&long.get()[top.get().len()..]).s("\\t\u{eb}st.dll");
    let in_long = Path::new().units(top.get()).units(tail.get());
    c.eq(make_dir(&wide_dir).into(), STATUS_SUCCESS.into())?;
    c.eq(make_dir(&long).into(), STATUS_SUCCESS.into())?;
    let from = Path::new().units(exe_dir()).s("\\testdll.dll");
    c.eq(copy_file(&from, &in_long).into(), STATUS_SUCCESS.into())?;
    let mut wide_dll = 0;
    let s = (api.load)(
        core::ptr::null(),
        core::ptr::null(),
        &UnicodeString::new(in_long.get()),
        &mut wide_dll,
    );
    c.eq(s.into(), STATUS_SUCCESS.into())?;
    let mut buf = [0u8; 600];
    c.ok(
        mapped_file_name(wide_dll, &mut buf).is_ok_and(|name| ends_with_units(name, tail.get())),
        0,
    )?;
    let (s, found) = api.handle(Path::new().s("t\u{eb}st.dll").get());
    c.eq(s.into(), STATUS_SUCCESS.into())?;
    c.eq(found as u64, wide_dll as u64)?;
    c.eq((api.unload)(wide_dll).into(), STATUS_SUCCESS.into())?;
    remove_path(&in_long, false);
    remove_path(&long, true);
    remove_path(&wide_dir, true);

    // A relative path with a directory: "the entire relative path is
    // appended to every token in the DLL search path" (LoadLibraryEx), so
    // `gala_rel\testdll.dll` is the copy in the executable's directory's
    // `gala_rel`, not the testdll.dll beside the executable; loaded again
    // it is the same module, and a name found under no directory is not
    // found.
    let rel_dir = Path::new().units(exe_dir()).s("\\gala_rel");
    let rel_copy = Path::new().units(rel_dir.get()).s("\\testdll.dll");
    c.eq(make_dir(&rel_dir).into(), STATUS_SUCCESS.into())?;
    c.eq(copy_file(&from, &rel_copy).into(), STATUS_SUCCESS.into())?;
    let (s, relative) = api.load(&wide!("gala_rel\\testdll.dll"));
    c.eq(s.into(), STATUS_SUCCESS.into())?;
    let mut buf = [0u8; 600];
    c.ok(
        mapped_file_name(relative, &mut buf)
            .is_ok_and(|name| ends_with_ci(name, "\\gala_rel\\testdll.dll")),
        0,
    )?;
    let (s, again) = api.load(&wide!("gala_rel\\testdll.dll"));
    c.eq(s.into(), STATUS_SUCCESS.into())?;
    c.eq(again as u64, relative as u64)?;
    c.eq((api.unload)(again).into(), STATUS_SUCCESS.into())?;
    c.eq((api.unload)(relative).into(), STATUS_SUCCESS.into())?;
    let (s, _) = api.load(&wide!("gala_rel\\testdll2.dll"));
    c.eq(s.into(), STATUS_DLL_NOT_FOUND.into())?;
    remove_path(&rel_copy, false);
    remove_path(&rel_dir, true);

    // A forwarder to a module whose name has a dot: testdll's
    // gala_dotted_add is `testdll.dot.gala_add`, the gala_add of
    // testdll.dot.dll (a copy beside the executable), not of a file named
    // `testdll.dot`.
    let dotted = Path::new().units(exe_dir()).s("\\testdll.dot.dll");
    c.eq(copy_file(&from, &dotted).into(), STATUS_SUCCESS.into())?;
    let (s, dll) = api.load(&wide!("testdll.dll"));
    c.eq(s.into(), STATUS_SUCCESS.into())?;
    let (s, forwarded) = api.proc(dll, b"gala_dotted_add");
    // What resolves the forwarder, for the record: whether its module
    // was loaded under the name with ".dll", and, if the forwarder did
    // not resolve, the same with a copy named `testdll.dot` beside it.
    info("forwarder testdll.dot.gala_add, testdll.dot.dll beside", s.into());
    info("testdll.dot.dll then loaded", api.handle(&wide!("testdll.dot.dll")).0.into());
    if u64::from(s) != u64::from(STATUS_SUCCESS) {
        let bare = Path::new().units(exe_dir()).s("\\testdll.dot");
        info("copy as testdll.dot", copy_file(&from, &bare).into());
        info("forwarder, testdll.dot beside too", api.proc(dll, b"gala_dotted_add").0.into());
        info("testdll.dot then loaded", api.handle(&wide!("testdll.dot")).0.into());
        remove_path(&bare, false);
    }
    c.eq(s.into(), STATUS_SUCCESS.into())?;
    let (s, dot) = api.handle(&wide!("testdll.dot.dll"));
    c.eq(s.into(), STATUS_SUCCESS.into())?;
    c.ok(dot != dll, dot as u64)?;
    let (s, add) = api.proc(dot, b"gala_add");
    c.eq(s.into(), STATUS_SUCCESS.into())?;
    c.eq(forwarded as u64, add as u64)?;
    c.eq((api.unload)(dll).into(), STATUS_SUCCESS.into())?;
    // The copy stays while the forwarder's module is loaded; replaced
    // by the next run's.
    remove_path(&dotted, false);

    // No leftovers (an earlier round's moved later checks).
    for name in ["\\testdll.dll", "\\testdll2.dll"] {
        remove_path(&Path::new().units(sub.get()).s(name), false);
    }
    remove_path(&sub, true);
    remove_path(&top, true);
    Ok(())
}

fn main() -> u32 {
    match run() {
        Ok(()) => {
            print("loader_test: ok\r\n");
            0
        }
        Err(id) => id,
    }
}

entry!(main);

/// ` (line L)`: the source line of the failing check, from
/// `#[track_caller]` on Checks' methods (so a report names the line
/// without anyone counting checks).
fn check_line(line: u32) {
    let mut b = *b" (line 0000000000)";
    let mut digits = [0u8; 10];
    let (mut n, mut len) = (line, 0);
    loop {
        digits[len] = b'0' + (n % 10) as u8;
        len += 1;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    for i in 0..len {
        b[7 + i] = digits[len - 1 - i];
    }
    b[7 + len] = b')';
    print(core::str::from_utf8(&b[..8 + len]).unwrap_or(""));
}
