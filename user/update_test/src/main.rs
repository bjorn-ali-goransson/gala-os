//! gala's updater, `gala system update` (ROADMAP R8, ARCHITECTURE "The
//! updater"), against update feeds xtask serves from the host
//! (`feed::update_feeds`: made with the `feed publish` machinery, the
//! test feed keys and the release key; the image ships the feeds' root as
//! its trusted root). gala's own command and kernel service, so there is
//! no Windows run to compare with: what is checked is TUF's rules (the
//! specification's client workflow) and the kernel's (the release key,
//! the rollback floor).
//!
//! The image runs release 3 with floor 3 (trust::SCENARIO_SIGNING); the
//! feeds offer release 4, every release carrying both machines' trees
//! (x86-64's and aarch64's, each under its directory). Modes (the argument), each its own scenario
//! (`update_refused_<mode>`), each with its own store
//! (`C:\update\<mode>`):
//!
//! - `expired`: the feed's timestamp expired (a frozen feed).
//! - `keys`: the feed's metadata signed by keys the trusted root does not
//!   list.
//! - `tampered`: the release's kernel changed after it was signed.
//! - `rollback`: the store has taken a feed at targets 3; a feed whose
//!   newer timestamp and snapshot list targets 1 is refused.
//! - `otherkey`: the feed is sound, but the release's manifest is signed
//!   with another key than the release key the kernel trusts: the kernel
//!   refuses it.
//! - `floor`: the feed calls it release 4, but its manifest (signed with
//!   the release key) is release 2: below the rollback floor, refused by
//!   the kernel.
//!
//! Each is refused: `gala` exits 4 with the reason, and nothing is staged
//! or changed (the kernel's status: nothing staged, the same release,
//! floor and disk floor; the store holds only the release's files that
//! checked out: none for refused metadata, not the changed kernel).
//!
//! - `after` (scenario update_handover, run after `gala system update
//!   apply` handed the machine over to release 4 and committed it):
//!   release 4 runs, by the update, in kernel generation 1; the disk's
//!   highest release is 4, its floor 3 (the boot files are release 3's);
//!   `status` says so, and `apply` again finds nothing newer.
//! - `staged`: the sound feed: release 4 is fetched, checked and staged
//!   by the kernel; this boot takes no handover (`handover=0`), so it
//!   stays staged (`gala` exits 3) and nothing else changes.
//!
//! The image as a feed's release (scenarios `update_release_image` and
//! `update_release_image_handover`): the image is made as the
//! downloadable image is (`cargo xtask iso --release-tree`), from the
//! release tree of a local feed's release 2 (`release-tree --feed`), so
//! it runs release 2 (floor 2) and ships that feed's root and URL
//! (`http://10.0.2.100/live/`). The feed `next` is the same feed one
//! release later (release 3, floor 3, `release-tree --feed` again).
//!
//! - `image`: `gala system update check` with nothing given (the root and
//!   feed the image ships, the default store) finds release 2 current,
//!   fetching this machine's files alone (`<arch>/`, none of the other
//!   machine's); `apply` from `no-<arch>` (release 3 without this
//!   machine's tree) is refused, nothing staged; `apply` from `next`
//!   fetches release 3 and the kernel stages it (no `handover=`: it stays
//!   staged).
//!
//! Both release image modes run on x86-64 and, as the aarch64 twins
//! `arm_update_release_image` and `arm_update_release_image_handover`, on
//! aarch64 (this program's ARM64 build): each machine takes its own
//! files of the same releases.
//! - `image_after` (run after `gala system update apply` from `next`
//!   handed the machine over to release 3 and committed it): release 3
//!   runs, by the update, in kernel generation 1; the boot files are
//!   release 2's, so the disk's floor is 2 and its highest release 3.
//!
//! On an installed disk (the boot files in release directories,
//! `/gala/<release>/`; the feeds `full` and `badfile` offer a whole
//! release 4, floor 4, `feed::installed_feeds`):
//!
//! - `installed` (scenario update_installed, after `gala system update
//!   apply` handed over to release 4 and committed it): release 4 runs
//!   by the update and the loader boots it (the commit switched it), the
//!   disk's floor is 4; `status` says so.
//! - `release4` (release 4's own command line, run when a cold boot
//!   boots it): release 4 runs whole from its directory: not by an
//!   update, its boot files release 4's, the loader's release, its own
//!   file on C: (`C:\gala\release4.txt`, which release 3 has not).
//! - `waits` (`handover=0`): the whole release is written beside
//!   release 3 and waits for a live handover (`gala` exits 3, saying
//!   why); nothing is switched: the loader boots release 3.
//! - `waits_desktop` (`handover=1`, after windc_test made the console
//!   session's desktop live): a window of its own given a composition
//!   layer first (GalaWindowCompose, as dcomp.dll gives one), the same,
//!   the reason what the desktop holds that a handover cannot carry yet
//!   (composition layers, ROADMAP R9 "Next" 2; a live desktop alone is
//!   carried: scenario update_desktop).
//! - `badfile`: a DLL of the release changed after it was signed: the
//!   kernel refuses it, the release is dropped (`gala` exits 4), its
//!   directory removed, nothing switched.
//! - `cut` (scenarios update_cut_<n>, `failpoint=power_cut:nth:<n>`): the
//!   first boot notes on C: that it started (flushed) and applies the
//!   release, which the power cut stops at step n; the boot after (of
//!   release 3, the same command line) finds the note and checks that
//!   release 3 runs whole, nothing of release 4 mixed in. A boot of
//!   release 4 runs `release4`.
//!
//! Prints `update_test: ok` or exits with the number of the failing
//! check.

#![no_std]
#![no_main]

use core::ffi::c_void;

type Bool = i32;
type Handle = *mut c_void;

#[repr(C)]
struct SecurityAttributes {
    length: u32,
    descriptor: *mut c_void,
    inherit: Bool,
}

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> Bool;
    fn ReadFile(h: Handle, buf: *mut u8, len: u32, read: *mut u32, ov: *mut c_void) -> Bool;
    fn ExitProcess(code: u32) -> !;
    fn CloseHandle(h: Handle) -> Bool;
    fn GetCommandLineW() -> *const u16;
    fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
    fn GetExitCodeProcess(h: Handle, code: *mut u32) -> Bool;
    fn GetLastError() -> u32;
    fn CreatePipe(
        read: *mut Handle,
        write: *mut Handle,
        sa: *const SecurityAttributes,
        size: u32,
    ) -> Bool;
    fn SetHandleInformation(h: Handle, mask: u32, flags: u32) -> Bool;
    #[allow(clippy::too_many_arguments)]
    fn CreateProcessW(
        application: *const u16,
        command_line: *mut u16,
        process_attributes: *mut c_void,
        thread_attributes: *mut c_void,
        inherit: Bool,
        flags: u32,
        environment: *mut c_void,
        directory: *const u16,
        startup: *const u8,
        info: *mut [usize; 3],
    ) -> Bool;
    fn FindFirstFileW(name: *const u16, data: *mut u32) -> Handle;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share: u32,
        sa: *mut c_void,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
    fn FlushFileBuffers(h: Handle) -> Bool;
    fn GetFileAttributesW(name: *const u16) -> u32;
    fn FindNextFileW(h: Handle, data: *mut u32) -> Bool;
    fn FindClose(h: Handle) -> Bool;
    fn LoadLibraryA(name: *const u8) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> *const c_void;
}

/// WNDCLASSEXW.
#[repr(C)]
struct WndClassExW {
    size: u32,
    style: u32,
    proc_: *const c_void,
    class_extra: i32,
    window_extra: i32,
    instance: Handle,
    icon: Handle,
    cursor: Handle,
    background: Handle,
    menu_name: *const u16,
    class_name: *const u16,
    icon_small: Handle,
}

/// A window of its own with a composition layer (GalaWindowCompose, as
/// dcomp.dll gives one: a 4 x 4 opaque picture over its client area),
/// through user32 loaded here (the other cases do not need it): what a
/// desktop holds that a handover does not carry yet. It lasts as long as
/// the process. Whether it is there.
fn compose_layer() -> bool {
    type Register = unsafe extern "system" fn(*const WndClassExW) -> u16;
    type Create = unsafe extern "system" fn(
        u32,
        *const u16,
        *const u16,
        u32,
        i32,
        i32,
        i32,
        i32,
        Handle,
        Handle,
        Handle,
        *mut c_void,
    ) -> usize;
    // SAFETY: NUL-terminated names; each function's type is user32's; our
    // structures, request and pixels.
    unsafe {
        let user32 = LoadLibraryA(c"user32.dll".as_ptr().cast());
        if user32.is_null() {
            return false;
        }
        let f = |name: &core::ffi::CStr| GetProcAddress(user32, name.as_ptr().cast());
        let (default, register, create) =
            (f(c"DefWindowProcW"), f(c"RegisterClassExW"), f(c"CreateWindowExW"));
        if [default, register, create].iter().any(|p| p.is_null()) {
            return false;
        }
        let register: Register = core::mem::transmute(register);
        let create: Create = core::mem::transmute(create);
        let mut class = [0u16; 16];
        for (c, b) in class.iter_mut().zip(b"UpdateTestLayer") {
            *c = u16::from(*b);
        }
        let null = core::ptr::null_mut();
        let wc = WndClassExW {
            size: core::mem::size_of::<WndClassExW>() as u32,
            style: 0,
            proc_: default,
            class_extra: 0,
            window_extra: 0,
            instance: null,
            icon: null,
            cursor: null,
            background: null,
            menu_name: core::ptr::null(),
            class_name: class.as_ptr(),
            icon_small: null,
        };
        if register(&wc) == 0 {
            return false;
        }
        // WS_OVERLAPPEDWINDOW, not shown.
        let hwnd = create(
            0,
            class.as_ptr(),
            class.as_ptr(),
            0x00cf_0000,
            10,
            10,
            120,
            90,
            null,
            null,
            null,
            null,
        );
        if hwnd == 0 {
            return false;
        }
        let pixels = [0xff20_4080u32; 16];
        let request = [40u32, 1, 4, 4, 0, 0, 4, 4, 0, 0];
        GalaWindowCompose(hwnd as u64, request.as_ptr(), pixels.as_ptr().cast(), 16) == 0
    }
}

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn GalaUpdate(op: u64, a: u64, b: u64, c: u64, d: u64) -> u32;
    fn GalaWindowCompose(hwnd: u64, request: *const u32, pixels: *const u8, stride: usize) -> u32;
}

#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn __chkstk();
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
}

#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

#[unsafe(no_mangle)]
pub extern "C" fn __CxxFrameHandler3() -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdeac) }
}

const STARTF_USESTDHANDLES: u32 = 0x100;
const INVALID_HANDLE: Handle = -1isize as Handle;
/// The feeds' host (xtask serve-page, forwarded by QEMU).
const FEEDS: &str = "http://10.0.2.100/";
const ROOT: &str = "C:\\Windows\\System32\\gala\\update-root.json";
/// This machine's directory in a release, and the other machine's.
const ARCH: &[u8] = if cfg!(target_arch = "aarch64") { b"aarch64" } else { b"x86_64" };
const OTHER: &[u8] = if cfg!(target_arch = "aarch64") { b"x86_64" } else { b"aarch64" };

fn out(text: &[u8]) {
    let mut written = 0;
    // SAFETY: valid buffer and output pointer.
    unsafe {
        WriteFile(
            GetStdHandle(-11i32 as u32),
            text.as_ptr(),
            text.len() as u32,
            &mut written,
            core::ptr::null_mut(),
        )
    };
}

fn dec(mut n: u64, buf: &mut [u8; 20]) -> &[u8] {
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            return &buf[i..];
        }
    }
}

fn say(parts: &[&[u8]]) {
    out(b"update_test: ");
    for p in parts {
        out(p);
    }
    out(b"\r\n");
}

/// A UTF-16 string being built (ASCII in).
struct W {
    b: [u16; 512],
    n: usize,
}

impl W {
    fn new(text: &[u8]) -> W {
        let mut w = W { b: [0; 512], n: 0 };
        w.add(text);
        w
    }

    fn add(&mut self, text: &[u8]) -> &mut W {
        for &c in text {
            if self.n < self.b.len() - 1 {
                self.b[self.n] = u16::from(c);
                self.n += 1;
            }
        }
        self
    }

    fn ptr(&mut self) -> *mut u16 {
        self.b[self.n] = 0;
        self.b.as_mut_ptr()
    }
}

/// `gala`'s output (stdout and stderr together).
struct Output {
    b: [u8; 65536],
    n: usize,
}

impl Output {
    fn has(&self, what: &[u8]) -> bool {
        self.b[..self.n].windows(what.len()).any(|w| w == what)
    }
}

/// Runs `gala.exe system update <words>`: its exit code and output, the
/// output printed as it is (each line prefixed).
fn gala(words: &[&[u8]]) -> (u32, Output) {
    let mut o = Output { b: [0; 65536], n: 0 };
    let null = core::ptr::null_mut();
    let sa = SecurityAttributes { length: 24, descriptor: null, inherit: 1 };
    let (mut r, mut w) = (null, null);
    let mut line = W::new(b"gala.exe system update");
    out(b"update_test: running gala system update");
    for word in words {
        line.add(b" ").add(word);
        out(b" ");
        out(word);
    }
    out(b"\r\n");
    let mut exe = W::new(b"C:\\gala\\gala.exe");
    // SAFETY: plain calls with our buffers and handles.
    unsafe {
        if CreatePipe(&mut r, &mut w, &sa, 0) == 0 {
            return (0xffff_0000 | GetLastError(), o);
        }
        SetHandleInformation(r, 1, 0);
        let mut startup = [0u8; 104];
        startup[0] = 104;
        startup[60..64].copy_from_slice(&STARTF_USESTDHANDLES.to_le_bytes());
        startup[80..88].copy_from_slice(&(GetStdHandle(-10i32 as u32) as u64).to_le_bytes());
        startup[88..96].copy_from_slice(&(w as u64).to_le_bytes());
        startup[96..104].copy_from_slice(&(w as u64).to_le_bytes());
        let mut info = [0usize; 3];
        let ok = CreateProcessW(
            exe.ptr(),
            line.ptr(),
            null,
            null,
            1,
            0,
            null,
            core::ptr::null(),
            startup.as_ptr(),
            &mut info,
        );
        CloseHandle(w);
        if ok == 0 {
            CloseHandle(r);
            return (0xfffe_0000 | GetLastError(), o);
        }
        let mut got = 0;
        // The last of the output is kept (a whole release's install says a
        // line a file; its outcome comes last).
        loop {
            let half = o.b.len() / 2;
            if o.n == o.b.len() {
                o.b.copy_within(half.., 0);
                o.n -= half;
            }
            let room = (o.b.len() - o.n) as u32;
            if ReadFile(r, o.b.as_mut_ptr().add(o.n), room, &mut got, null) == 0 || got == 0 {
                break;
            }
            o.n += got as usize;
        }
        CloseHandle(r);
        WaitForSingleObject(info[0] as Handle, 120_000);
        let mut code = 0xdead_0000;
        GetExitCodeProcess(info[0] as Handle, &mut code);
        CloseHandle(info[0] as Handle);
        CloseHandle(info[1] as Handle);
        for l in o.b[..o.n].split(|&c| c == b'\n') {
            let l = l.strip_suffix(b"\r").unwrap_or(l);
            if !l.is_empty() {
                say(&[b"| ", l]);
            }
        }
        let mut d = [0u8; 20];
        say(&[b"gala exited with ", dec(u64::from(code), &mut d)]);
        (code, o)
    }
}

/// The kernel's UPDATE_STATUS: running release, floor, key id, boot
/// release, staged release, staged floor, disk floor, disk highest,
/// generation, flags, staged kernel size; the installed release (the
/// loader's), the release staged on the disk, the one a cold boot runs,
/// why no live handover, the files written and to write.
fn status() -> [u64; 16] {
    let mut b = [0u8; 128];
    // SAFETY: our buffer with its length.
    let s = unsafe { GalaUpdate(0, b.as_mut_ptr() as u64, 128, 0, 0) };
    let mut w = [0u64; 16];
    if s != 0 {
        w[0] = u64::MAX;
        return w;
    }
    for (i, v) in w.iter_mut().enumerate() {
        let mut x = [0u8; 8];
        x.copy_from_slice(&b[8 * i..8 * i + 8]);
        *v = u64::from_le_bytes(x);
    }
    w
}

/// How many files `dir` holds.
fn files_in(dir: &[u8]) -> u32 {
    let mut p = W::new(dir);
    p.add(b"\\*");
    let mut data = [0u32; 148];
    let mut n = 0;
    // SAFETY: our buffers; the handle is closed.
    unsafe {
        let h = FindFirstFileW(p.ptr(), data.as_mut_ptr());
        if h == INVALID_HANDLE {
            return 0;
        }
        loop {
            // Not a directory ("." and "..").
            if data[0] & 0x10 == 0 {
                n += 1;
            }
            if FindNextFileW(h, data.as_mut_ptr()) == 0 {
                break;
            }
        }
        FindClose(h);
    }
    n
}

struct Checks(u32);

impl Checks {
    fn ok(&mut self, cond: bool, what: &[u8]) -> Result<(), u32> {
        self.0 += 1;
        if cond {
            return Ok(());
        }
        let mut d = [0u8; 20];
        say(&[b"check ", dec(u64::from(self.0), &mut d), b" failed: ", what]);
        Err(self.0)
    }
}

/// The argument: the last word of the command line.
fn mode() -> [u8; 16] {
    let mut m = [0u8; 16];
    // SAFETY: the process's NUL-terminated command line.
    unsafe {
        let p = GetCommandLineW();
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        let line = core::slice::from_raw_parts(p, n);
        let end = line.iter().rposition(|&c| c != 32).map_or(0, |e| e + 1);
        let start = line[..end].iter().rposition(|&c| c == 32 || c == 34).map_or(0, |s| s + 1);
        for (d, &s) in m.iter_mut().zip(&line[start..end]) {
            *d = s as u8;
        }
    }
    m
}

fn concat<'a>(buf: &'a mut [u8; 128], parts: &[&[u8]]) -> &'a [u8] {
    let mut n = 0;
    for p in parts {
        let k = p.len().min(buf.len() - n);
        buf[n..n + k].copy_from_slice(&p[..k]);
        n += k;
    }
    &buf[..n]
}

/// `apply` from feed `feed` into store `C:\update\<case>`.
fn apply(case: &[u8], feed: &[u8]) -> (u32, Output) {
    let (mut a, mut b) = ([0u8; 128], [0u8; 128]);
    let url = concat(&mut a, &[FEEDS.as_bytes(), feed, b"/"]);
    let store = concat(&mut b, &[b"C:\\update\\", case]);
    gala(&[b"apply", b"--feed", url, b"--store", store, b"--root", ROOT.as_bytes()])
}

/// Whether file `path` is there.
fn exists(path: &[u8]) -> bool {
    let mut p = W::new(path);
    // SAFETY: our NUL-terminated name.
    unsafe { GetFileAttributesW(p.ptr()) != u32::MAX }
}

/// Makes file `path` and has it on the disk (FlushFileBuffers).
fn note(path: &[u8]) -> bool {
    let mut p = W::new(path);
    // SAFETY: our NUL-terminated name; the handle is closed.
    unsafe {
        let h = CreateFileW(
            p.ptr(),
            0x4000_0000,
            0,
            core::ptr::null_mut(),
            2,
            0x80,
            core::ptr::null_mut(),
        );
        if h == INVALID_HANDLE {
            return false;
        }
        let mut written = 0;
        let ok = WriteFile(h, b"started".as_ptr(), 7, &mut written, core::ptr::null_mut()) != 0
            && FlushFileBuffers(h) != 0;
        CloseHandle(h);
        ok
    }
}

/// Release 4's own file on C: (its image's; release 3's has none).
const RELEASE4_FILE: &[u8] = b"C:\\gala\\release4.txt";
/// The note a `cut` boot leaves before it applies.
const CUT_NOTE: &[u8] = b"C:\\gala\\cut-started.txt";

/// What runs is one release, whole: the boot's files, the loader's and
/// the kernel's the same release, not by an update, nothing staged; its
/// own file on C: exactly when it is release 4.
fn whole(c: &mut Checks, s: &[u64; 16]) -> Result<u64, u32> {
    let mut d = [0u8; 20];
    say(&[b"release ", dec(s[0], &mut d), b" runs"]);
    c.ok(s[0] == 3 || s[0] == 4, b"release 3 or 4 runs")?;
    c.ok(s[3] == s[0], b"its boot files are its own")?;
    c.ok(s[11] == s[0], b"the loader boots it (installed)")?;
    c.ok(s[13] == s[0], b"a cold boot runs it next")?;
    c.ok(s[9] & 2 == 0, b"not by an update")?;
    c.ok(s[4] == 0, b"nothing is staged in memory")?;
    c.ok(exists(RELEASE4_FILE) == (s[0] == 4), b"release 4's file on C: exactly with release 4")?;
    Ok(s[0])
}

/// The modes on an installed disk (None: not one of them).
fn installed_modes(c: &mut Checks, case: &[u8]) -> Option<Result<(), u32>> {
    let s = status();
    let mut d = [0u8; 20];
    Some(match case {
        b"installed" => (|| {
            say(&[b"release ", dec(s[0], &mut d), b" runs"]);
            c.ok(s[0] == 4 && s[1] == 4, b"release 4 (floor 4) runs")?;
            c.ok(s[9] & 2 != 0 && s[8] == 1, b"by the update, in generation 1")?;
            c.ok(s[3] == 3, b"this boot's files are release 3's")?;
            c.ok(s[11] == 4 && s[13] == 4, b"the loader boots release 4: a cold boot runs it")?;
            c.ok(s[12] == 0, b"no other release on the disk")?;
            c.ok(s[6] == 4 && s[7] == 4, b"the disk: floor 4, highest 4")?;
            let (code, o) = gala(&[b"status"]);
            c.ok(code == 0, b"gala system update status")?;
            c.ok(o.has(b"installed: release 4 (the loader boots it from /gala/4)"), b"installed")?;
            c.ok(o.has(b"boots next: release 4"), b"boots next")?;
            say(&[b"installed: release 4 runs and the loader boots it"]);
            Ok(())
        })(),
        b"release4" => (|| {
            whole(c, &s)?;
            c.ok(s[0] == 4 && s[8] == 0, b"release 4, booted cold")?;
            c.ok(s[12] == 0, b"no other release on the disk")?;
            let (code, o) = gala(&[b"status"]);
            c.ok(code == 0 && o.has(b"installed: release 4"), b"status: release 4 installed")?;
            say(&[b"release4: release 4 runs whole from /gala/4"]);
            Ok(())
        })(),
        b"waits" | b"waits_desktop" => (|| {
            // Why it waits: `handover=0`, or (`waits_desktop`, a boot that
            // takes handovers) a window's composition layer on the
            // desktop, which a handover cannot carry yet.
            let desktop = case == b"waits_desktop";
            if desktop {
                c.ok(compose_layer(), b"a window of its own has a composition layer")?;
            }
            let (why, reason): (&[u8], u64) = if desktop {
                (b"waits for a live handover: the desktop holds what a handover cannot carry yet", 2)
            } else {
                (b"waits for a live handover: this boot takes no handover requests", 1)
            };
            c.ok(s[0] == 3 && s[11] == 3, b"release 3 runs and is installed")?;
            let (code, o) = apply(b"waits", b"full");
            c.ok(code == 3, b"gala exits 3: the release waits")?;
            c.ok(o.has(b"written beside the release that runs"), b"its files are written")?;
            c.ok(o.has(why), b"it says why it waits")?;
            c.ok(o.has(b"nothing is switched: a cold boot runs release 3"), b"nothing switched")?;
            let a = status();
            c.ok(a[4] == 4 && a[12] == 4, b"release 4 staged, in memory and on the disk")?;
            c.ok(a[11] == 3 && a[13] == 3, b"the loader boots release 3")?;
            c.ok(a[14] == reason, b"the reason it waits")?;
            c.ok(a[15] >> 32 == a[15] & 0xffff_ffff && a[15] != 0, b"every file written")?;
            c.ok(a[6] == s[6], b"the floor kept")?;
            let (code, o) = gala(&[b"status"]);
            c.ok(code == 0, b"gala system update status")?;
            c.ok(
                o.has(b"staged on the disk: release 4 (/gala/4), waits for a live handover"),
                b"status: staged on the disk, waiting",
            )?;
            c.ok(o.has(b"boots next: release 3"), b"status: boots next release 3")?;
            say(&[case, b": release 4 is on the disk and waits for a live handover"]);
            Ok(())
        })(),
        b"badfile" => (|| {
            c.ok(s[0] == 3 && s[11] == 3, b"release 3 runs and is installed")?;
            let (code, o) = apply(case, b"badfile");
            c.ok(code == 4, b"gala exits 4: refused")?;
            c.ok(o.has(b"the kernel refused boot/kernel32.dll"), b"the file it refused")?;
            c.ok(o.has(b"the release is dropped, nothing is switched"), b"nothing switched")?;
            let a = status();
            c.ok(a[4] == 0, b"nothing is staged")?;
            c.ok(a[12] == 0, b"no release directory left beside")?;
            c.ok(a[11] == 3 && a[0] == 3 && a[6] == s[6], b"release 3, the floor kept")?;
            say(&[b"badfile: refused, nothing switched"]);
            Ok(())
        })(),
        b"cut" => (|| {
            if exists(CUT_NOTE) {
                let n = whole(c, &s)?;
                say(&[b"cut: after the power cut release ", dec(n, &mut d), b" runs whole"]);
                return Ok(());
            }
            c.ok(s[0] == 3, b"release 3 runs")?;
            c.ok(note(CUT_NOTE), b"the note is on the disk")?;
            let (code, _) = apply(case, b"full");
            let mut e = [0u8; 20];
            say(&[b"cut: no power cut came (gala exited ", dec(u64::from(code), &mut e), b")"]);
            Err(98)
        })(),
        _ => return None,
    })
}

fn run(case: &[u8]) -> Result<(), u32> {
    let mut c = Checks(0);
    if let Some(r) = installed_modes(&mut c, case) {
        return r;
    }
    let before = status();
    let mut d = [0u8; 20];
    say(&[b"release ", dec(before[0], &mut d), b" runs"]);
    match case {
        b"image" => return image(&mut c, &before),
        b"image_after" => return image_after(&mut c),
        _ => {}
    }
    if case != b"after" {
        c.ok(before[0] == 3 && before[1] == 3, b"release 3 with floor 3 runs")?;
        c.ok(before[4] == 0, b"nothing is staged at the start")?;
    }
    let mut sb = [0u8; 128];
    let blobs = concat(&mut sb, &[b"C:\\update\\", case, b"\\blobs"]);
    // The text each refusal is printed with, and how many of the
    // release's files the store may hold: none where the metadata was
    // refused, the manifest alone where the kernel was changed (it is
    // fetched first, and checked out), both where the kernel refused them
    // (the feed was sound).
    let (feed, refusal, files_kept): (&[u8], &[u8], u32) = match case {
        b"expired" => (b"expired", b"timestamp: expired at", 0),
        b"keys" => (b"keys", b"timestamp: 0 valid signatures of the 1 its keys must give", 0),
        b"tampered" => (b"tampered", b": refused: x86_64/boot/kernel: SHA-256 ", 1),
        b"rollback" => {
            let (mut a, mut b) = ([0u8; 128], [0u8; 128]);
            let url = concat(&mut a, &[FEEDS.as_bytes(), b"ahead/"]);
            let store = concat(&mut b, &[b"C:\\update\\", case]);
            let (code, o) =
                gala(&[b"check", b"--feed", url, b"--store", store, b"--root", ROOT.as_bytes()]);
            c.ok(code == 0, b"the feed at targets 3 is taken")?;
            c.ok(o.has(b"targets 3 taken"), b"targets 3 is trusted")?;
            (b"behind", b"targets: version 1 below the trusted 3: a rollback", 2)
        }
        b"otherkey" => (
            b"otherkey",
            b"release 4: the kernel refused its manifest: not signed by the release key it trusts",
            2,
        ),
        b"floor" => (
            b"floor",
            b"release 4: the kernel refused it: below the rollback floor or not newer",
            2,
        ),
        b"after" => {
            // Run after `gala system update apply` took release 4 by a
            // handover and committed it (scenario update_handover).
            let mut d = [0u8; 20];
            say(&[b"generation ", dec(before[8], &mut d)]);
            return after(&mut c);
        }
        b"staged" => {
            let (code, o) = apply(case, b"good");
            c.ok(code == 3, b"gala exits 3: staged, no handover here")?;
            c.ok(o.has(b"release 4 staged: the kernel checked"), b"release 4 is staged")?;
            c.ok(o.has(b"stays staged"), b"it stays staged")?;
            let after = status();
            c.ok(after[4] == 4 && after[5] == 3, b"the kernel holds release 4 (floor 3)")?;
            c.ok(after[0] == 3 && after[6] == before[6], b"release 3 still runs, the floor kept")?;
            // A second apply finds it staged already.
            let (code, o) = apply(case, b"good");
            c.ok(code == 3 && o.has(b"release 4 is staged already"), b"staged once")?;
            say(&[b"staged: release 4 is staged and waits for a handover"]);
            return Ok(());
        }
        _ => {
            say(&[b"no such mode"]);
            return Err(99);
        }
    };
    let (code, o) = apply(case, feed);
    c.ok(code == 4, b"gala exits 4: refused")?;
    c.ok(o.has(b"gala: update refused: "), b"it says it refused")?;
    c.ok(o.has(refusal), refusal)?;
    c.ok(o.has(b"nothing is staged"), b"it says nothing is staged")?;
    let after = status();
    c.ok(after[4] == 0, b"nothing is staged")?;
    c.ok(after[0] == before[0] && after[1] == before[1], b"the same release runs")?;
    c.ok(after[6] == before[6] && after[7] == before[7], b"the disk's floor is unchanged")?;
    let kept = files_in(blobs);
    let mut d = [0u8; 20];
    say(&[b"the store keeps ", dec(u64::from(kept), &mut d), b" files of the release"]);
    c.ok(kept == files_kept, b"only the files that checked out are kept")?;
    say(&[case, b": refused, nothing staged or changed"]);
    Ok(())
}

/// After the update: release 4 runs, by the update, in the next kernel
/// generation; the boot files are still release 3's; the disk's highest
/// release seen is 4 and its floor stays 3 (the boot volume is release 3,
/// which a cold boot runs); nothing is staged; the updater finds nothing
/// newer and commits nothing again.
fn after(c: &mut Checks) -> Result<(), u32> {
    let s = status();
    let mut d = [0u8; 20];
    say(&[b"release ", dec(s[0], &mut d), b" runs"]);
    c.ok(s[0] == 4 && s[1] == 3, b"release 4 (floor 3) runs")?;
    c.ok(s[3] == 3, b"the boot files are release 3's")?;
    c.ok(s[9] & 2 != 0, b"it came by an update")?;
    c.ok(s[8] == 1, b"in kernel generation 1")?;
    c.ok(s[4] == 0, b"nothing is staged")?;
    c.ok(s[7] == 4 && s[6] == 3, b"the disk: highest release 4, floor 3")?;
    let (code, o) = gala(&[b"status"]);
    c.ok(code == 0, b"gala system update status")?;
    c.ok(o.has(b"running: release 4 (floor 3, key "), b"status: release 4 runs")?;
    c.ok(o.has(b", come by an update; boot files: release 3"), b"status: by an update")?;
    c.ok(o.has(b"store: release 4 (floor 3) trusted"), b"status: the store's release")?;
    let mut a = [0u8; 128];
    let url = concat(&mut a, &[FEEDS.as_bytes(), b"good/"]);
    let (code, o) = gala(&[b"apply", b"--feed", url]);
    c.ok(code == 0, b"apply again: nothing to do")?;
    c.ok(o.has(b"nothing newer"), b"apply again: nothing newer")?;
    c.ok(!o.has(b"committed"), b"apply again: nothing committed again")?;
    say(&[b"after: release 4 runs and is committed"]);
    Ok(())
}

/// The image is the local feed's release 2, made as the downloadable
/// image is: it runs release 2 (floor 2) from boot files of release 2,
/// and `gala system update check` with nothing given -- the root and the
/// feed the image ships, the default store -- finds it the feed's latest.
/// Then the feed one release later (`next`): `apply` fetches release 3
/// and the kernel stages it; this boot takes no handover, so it stays
/// staged and release 2 runs on.
fn image(c: &mut Checks, before: &[u64; 16]) -> Result<(), u32> {
    c.ok(before[0] == 2 && before[1] == 2, b"release 2 (floor 2) runs: the feed's release")?;
    c.ok(before[3] == 2, b"the boot files are release 2's")?;
    c.ok(before[9] & 1 != 0, b"the image's manifest verified (signed)")?;
    c.ok(before[4] == 0, b"nothing is staged at the start")?;
    let (code, o) = gala(&[b"check"]);
    c.ok(code == 0, b"gala system update check, nothing given")?;
    c.ok(
        o.has(b"checking http://10.0.2.100/live/ (store C:\\ProgramData\\gala\\update)"),
        b"it checks the feed the image ships, into the default store",
    )?;
    c.ok(
        o.has(b"release 2 runs; the feed's latest is release 2 (floor 2): nothing newer"),
        b"release 2 is the feed's latest: current",
    )?;
    let mut b1 = [0u8; 128];
    c.ok(
        o.has(concat(&mut b1, &[b"for ", ARCH, b"'s files"])),
        b"it checks for this machine's files",
    )?;
    c.ok(
        o.has(concat(&mut b1, &[b"are this machine's, under ", ARCH, b"/"])),
        b"it takes this machine's files of the release",
    )?;
    // The image's own release: every file taken from its release tree
    // (C:\gala\release.tar, checked against the signed targets), none
    // fetched.
    c.ok(
        o.has(concat(&mut b1, &[ARCH, b"/boot/kernel: "])) && o.has(b" taken from the image's release tree (C:\\gala\\release.tar), checked: not fetched"),
        b"this machine's kernel is taken from the image's release tree",
    )?;
    c.ok(
        o.has(b"release 2: 0 of this machine's "),
        b"the first check fetches none of the release's files",
    )?;
    c.ok(o.has(b" files fetched (0 bytes), "), b"no byte of them")?;
    c.ok(!o.has(b"bytes fetched and checked"), b"no file is fetched")?;
    c.ok(!o.has(concat(&mut b1, &[OTHER, b"/"])), b"none of the other machine's files is")?;
    let s = status();
    c.ok(s[4] == 0 && s[0] == 2, b"a check stages nothing")?;
    say(&[b"image: release 2 runs and is current (the root and feed it ships)"]);
    // Release 3 without this machine's tree: refused (in a store of its
    // own: its metadata, which checked out, is kept there).
    let (mut a, mut b2) = ([0u8; 128], [0u8; 128]);
    let url = concat(&mut a, &[FEEDS.as_bytes(), b"no-", ARCH, b"/"]);
    let (code, o) = gala(&[b"apply", b"--feed", url, b"--store", b"C:\\update\\lacking"]);
    c.ok(code == 4, b"gala exits 4: refused")?;
    c.ok(
        o.has(concat(&mut b2, &[b"gala: update refused: release 3 has no files for ", ARCH])),
        b"it says the release has nothing for this machine",
    )?;
    c.ok(o.has(concat(&mut b1, &[b"it carries ", OTHER, b"'s"])), b"and what it carries")?;
    c.ok(o.has(b"nothing is staged"), b"it says nothing is staged")?;
    let s = status();
    c.ok(s[4] == 0 && s[0] == 2 && s[6] == before[6], b"nothing is staged or changed")?;
    c.ok(files_in(b"C:\\update\\lacking\\blobs") == 0, b"none of its files is fetched")?;
    say(&[b"image: a release lacking this machine is refused, nothing staged"]);
    let mut a = [0u8; 128];
    let url = concat(&mut a, &[FEEDS.as_bytes(), b"next/"]);
    let (code, o) = gala(&[b"apply", b"--feed", url]);
    c.ok(code == 3, b"gala exits 3: staged, no handover here")?;
    c.ok(o.has(b"release 3 (floor 3) fetched and checked"), b"release 3 is found")?;
    c.ok(o.has(b"release 3 staged: the kernel checked"), b"release 3 is staged")?;
    c.ok(o.has(b"stays staged"), b"it stays staged")?;
    let s = status();
    c.ok(s[4] == 3 && s[5] == 3, b"the kernel holds release 3 (floor 3)")?;
    c.ok(s[0] == 2 && s[6] == before[6], b"release 2 still runs, the floor kept")?;
    say(&[b"image: the next release, 3, is found and staged"]);
    Ok(())
}

/// After `gala system update apply` from `next` took release 3 by a
/// handover and committed it: release 3 runs, by the update, in kernel
/// generation 1; the boot files are still the image's release 2, so the
/// disk's floor is 2 (a cold boot runs release 2 again) and its highest
/// release seen 3; the updater finds nothing newer and commits nothing
/// again.
fn image_after(c: &mut Checks) -> Result<(), u32> {
    let s = status();
    c.ok(s[0] == 3 && s[1] == 3, b"release 3 (floor 3) runs")?;
    c.ok(s[3] == 2, b"the boot files are release 2's")?;
    c.ok(s[9] & 2 != 0, b"it came by an update")?;
    c.ok(s[8] == 1, b"in kernel generation 1")?;
    c.ok(s[4] == 0, b"nothing is staged")?;
    c.ok(s[7] == 3 && s[6] == 2, b"the disk: highest release 3, floor 2")?;
    let (code, o) = gala(&[b"status"]);
    c.ok(code == 0, b"gala system update status")?;
    c.ok(o.has(b"running: release 3 (floor 3, key "), b"status: release 3 runs")?;
    c.ok(o.has(b", come by an update; boot files: release 2"), b"status: by an update")?;
    c.ok(o.has(b"store: release 3 (floor 3) trusted"), b"status: the store's release")?;
    let mut a = [0u8; 128];
    let url = concat(&mut a, &[FEEDS.as_bytes(), b"next/"]);
    let (code, o) = gala(&[b"apply", b"--feed", url]);
    c.ok(code == 0, b"apply again: nothing to do")?;
    c.ok(o.has(b"nothing newer"), b"apply again: nothing newer")?;
    c.ok(!o.has(b"committed"), b"apply again: nothing committed again")?;
    say(&[b"image_after: release 3 runs and is committed over the image's release 2"]);
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let m = mode();
    let len = m.iter().position(|&b| b == 0).unwrap_or(m.len());
    let code = match run(&m[..len]) {
        Ok(()) => {
            out(b"update_test: ok\r\n");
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
    unsafe { ExitProcess(0xdead) }
}
