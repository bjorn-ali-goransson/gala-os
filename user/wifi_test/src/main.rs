//! Wi-Fi as the user sees it (ROADMAP WF layer 2, its UI): `gala wifi`
//! and the taskbar's network icon and flyout, over the simulated adapter
//! (`wlan=sim`: kernel/src/nt/wlan/). gala's own command and shell, so
//! there is no Windows run to compare with; what they report is what
//! wlanapi reports (Microsoft's documented structures, as wlan_test and
//! wlan_connect_test check them against the documentation), and every
//! outcome is checked through wlanapi itself as well:
//!
//! - No argument (scenario wifi_cli): `gala wifi` and `gala wifi status`
//!   name the adapter, its state, the network it is connected to (the
//!   scripted gala-wpa2: BSSID, signal 90% and its four bars, WPA2-Personal,
//!   channel 6); `gala wifi scan` lists the three networks in range, the
//!   connected one first then by signal (gala-wpa2 ####, gala-wpa3 ###.,
//!   gala-open ##..), with their security and saved state. `connect` with
//!   a wrong pass-phrase fails with Microsoft's reason for it (the PSK
//!   mismatch: "wrong password", exit code 4) and warns that a password
//!   given on the command line is visible to other processes; with the
//!   right one read from standard input it connects (WlanQueryInterface's
//!   current connection agrees) and saves the profile; an open network
//!   needs none; a saved network connects by its profile; `disconnect`
//!   disconnects (and is no error when nothing is connected); `forget`
//!   deletes the profile (exit code 2 when there is none). A network not
//!   in range is exit code 2; a secured one with no profile and no
//!   pass-phrase, a pass-phrase of the wrong length and two password
//!   options together are usage errors (1). No output ever holds a
//!   pass-phrase.
//! - `none` (scenario wifi_none, no `wlan=`): no wireless adapter, exit
//!   code 2.
//! - `trial` (scenario wifi_trial): `gala wifi connect --trial`, the
//!   change of network made from afar. From gala-wpa2 (autoconfig's): a
//!   trial of gala-wpa3 with a wrong pass-phrase fails SAE (the PSK
//!   mismatch, "wrong password") and is back on gala-wpa2, the profile it
//!   saved gone again; a trial of gala-open (an isolated guest network)
//!   that must reach 10.0.2.2 probes it in vain for its two seconds and
//!   rolls back to gala-wpa2 (exit code 4); a trial of gala-wpa3 with the
//!   right pass-phrase reaches the network's gateway and is kept.
//!   Usage errors: a trial of no seconds, an endpoint that is not an
//!   IPv4 address, an endpoint without a trial. gala's own command (no
//!   Windows run to compare with); every outcome checked through
//!   wlanapi's current connection.
//! - `ui` (scenario wifi_ui, UEFI: shasha's screen): the program watches
//!   wlanapi's ACM notifications while xtask clicks the network icon
//!   and drives the flyout from the keyboard (WIFI_UI_SCREEN): gala-wpa3
//!   with a wrong pass-phrase (connection_attempt_fail, the PSK
//!   mismatch), then the right one (connection_complete, success), then
//!   Disconnect (disconnected).
//! - `handover` (scenario wifi_handover, `handover=1`): a kernel handover
//!   under the taskbar's network icon. The program watches wlanapi's ACM
//!   notifications (its wlanapi thread waits in the kernel for the next
//!   one, as the agent's does) and asks for a handover until one is made
//!   (the kernel refuses while the agent is still starting). Afterwards
//!   the interface is still on gala-wpa2 (the next kernel joined it
//!   again, telling no one: no notification came), and `gala wifi
//!   disconnect` reaches the program's session through the wait its
//!   wlanapi thread makes again (the carried agent's session hears it
//!   too). gala's own (no Windows run); GalaRequestHandover is gala's
//!   test-only service.
//!
//! Prints `wifi_test: ok` or exits with the number of the failing check.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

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
    fn GetModuleHandleA(name: *const u8) -> Handle;
    fn LoadLibraryA(name: *const u8) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> *mut c_void;
    fn GetLastError() -> u32;
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, written: *mut u32, ov: *mut c_void) -> Bool;
    fn ReadFile(h: Handle, buf: *mut u8, len: u32, read: *mut u32, ov: *mut c_void) -> Bool;
    fn ExitProcess(code: u32) -> !;
    fn CloseHandle(h: Handle) -> Bool;
    fn GetCommandLineW() -> *const u16;
    fn WaitForSingleObject(h: Handle, ms: u32) -> u32;
    fn GetExitCodeProcess(h: Handle, code: *mut u32) -> Bool;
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
    fn CreateEventW(sa: *mut c_void, manual: Bool, initial: Bool, name: *const u16) -> Handle;
    fn Sleep(ms: u32);
    fn SetEvent(h: Handle) -> Bool;
}

#[repr(C)]
struct Guid([u8; 16]);

#[repr(C)]
struct NotificationData {
    source: u32,
    code: u32,
    guid: Guid,
    data_size: u32,
    data: *const u8,
}

type Callback = extern "system" fn(*const NotificationData, *mut c_void);

#[link(name = "wlanapi", kind = "raw-dylib")]
unsafe extern "system" {
    fn WlanOpenHandle(
        version: u32,
        reserved: *mut c_void,
        negotiated: *mut u32,
        h: *mut Handle,
    ) -> u32;
    fn WlanCloseHandle(h: Handle, reserved: *mut c_void) -> u32;
    fn WlanEnumInterfaces(h: Handle, reserved: *mut c_void, list: *mut *mut u8) -> u32;
    fn WlanRegisterNotification(
        h: Handle,
        sources: u32,
        ignore_duplicate: Bool,
        callback: Option<Callback>,
        context: *mut c_void,
        reserved: *mut c_void,
        previous: *mut u32,
    ) -> u32;
    fn WlanQueryInterface(
        h: Handle,
        guid: *const Guid,
        opcode: u32,
        reserved: *mut c_void,
        size: *mut u32,
        data: *mut *mut u8,
        value_type: *mut u32,
    ) -> u32;
    fn WlanFreeMemory(p: *mut c_void);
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

fn hex(v: u32) -> [u8; 8] {
    let mut s = [0u8; 8];
    for (i, c) in s.iter_mut().enumerate() {
        let d = (v >> (28 - 4 * i)) & 0xf;
        *c = if d < 10 { b'0' + d as u8 } else { b'a' + d as u8 - 10 };
    }
    s
}

/// UTF-16 of an ASCII string, NUL-terminated, in a fixed buffer.
struct W {
    b: [u16; 512],
    n: usize,
}

impl W {
    fn new(text: &str) -> W {
        let mut w = W { b: [0; 512], n: 0 };
        w.add(text.as_bytes());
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

// ---- Running `gala` ---------------------------------------------------

/// `gala`'s output (stdout and stderr together).
struct Output {
    b: [u8; 8192],
    n: usize,
}

impl Output {
    fn text(&self) -> &[u8] {
        &self.b[..self.n]
    }

    fn has(&self, what: &[u8]) -> bool {
        contains(self.text(), what)
    }

    fn lines(&self) -> impl Iterator<Item = &[u8]> {
        self.text().split(|&c| c == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l))
    }

    /// The line that starts with `start`.
    fn line(&self, start: &[u8]) -> Option<&[u8]> {
        self.lines().find(|l| l.starts_with(start))
    }

    /// Where the line starting with `start` is (counted from 0).
    fn index(&self, start: &[u8]) -> Option<usize> {
        self.lines().position(|l| l.starts_with(start))
    }
}

fn contains(hay: &[u8], what: &[u8]) -> bool {
    what.is_empty() || hay.windows(what.len()).any(|w| w == what)
}

/// Runs `gala <args>` with `input` on its standard input: its exit
/// code and output.
fn gala(args: &str, input: &[u8]) -> (u32, Output) {
    let mut o = Output { b: [0; 8192], n: 0 };
    let null = core::ptr::null_mut();
    let sa = SecurityAttributes { length: 24, descriptor: null, inherit: 1 };
    let (mut r, mut w) = (null, null);
    let (mut ir, mut iw) = (null, null);
    let mut line = W::new("gala.exe ");
    line.add(args.as_bytes());
    let mut exe = W::new("C:\\gala\\gala.exe");
    // SAFETY: plain calls with our buffers and handles.
    unsafe {
        if CreatePipe(&mut r, &mut w, &sa, 0) == 0 || CreatePipe(&mut ir, &mut iw, &sa, 0) == 0 {
            return (0xffff_0000 | GetLastError(), o);
        }
        SetHandleInformation(r, 1, 0);
        SetHandleInformation(iw, 1, 0);
        let mut written = 0;
        if !input.is_empty() {
            WriteFile(iw, input.as_ptr(), input.len() as u32, &mut written, null);
        }
        CloseHandle(iw);
        let mut startup = [0u8; 104];
        startup[0] = 104;
        startup[60..64].copy_from_slice(&STARTF_USESTDHANDLES.to_le_bytes());
        startup[80..88].copy_from_slice(&(ir as u64).to_le_bytes());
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
        CloseHandle(ir);
        if ok == 0 {
            CloseHandle(r);
            return (0xfffe_0000 | GetLastError(), o);
        }
        let mut got = 0;
        while o.n < o.b.len()
            && ReadFile(r, o.b.as_mut_ptr().add(o.n), (o.b.len() - o.n) as u32, &mut got, null) != 0
            && got > 0
        {
            o.n += got as usize;
        }
        CloseHandle(r);
        WaitForSingleObject(info[0] as Handle, 60_000);
        let mut code = 0xdead_0000;
        GetExitCodeProcess(info[0] as Handle, &mut code);
        CloseHandle(info[0] as Handle);
        CloseHandle(info[1] as Handle);
        (code, o)
    }
}

struct Checks(core::cell::Cell<u32>);

impl Checks {
    #[track_caller]
    fn ok(&self, cond: bool, got: u64) -> Result<(), u32> {
        self.0.set(self.0.get() + 1);
        if cond {
            return Ok(());
        }
        out(b"wifi_test: check ");
        out(&hex(self.0.get()));
        out(b" got ");
        out(&hex(got as u32));
        check_line(core::panic::Location::caller().line());
        out(b"\r\n");
        Err(self.0.get())
    }

    /// `gala <args>` (standard input `input`) exits with `code` and its
    /// output has `has`; no output ever holds a pass-phrase.
    #[track_caller]
    fn run(&self, args: &str, input: &[u8], code: u32, has: &[u8]) -> Result<Output, u32> {
        let (got, o) = gala(args, input);
        let secret = PASSPHRASES.iter().any(|p| o.has(p));
        if got != code || !o.has(has) || secret {
            out(b"wifi_test: gala ");
            out(args.as_bytes());
            out(b" -> ");
            out(&hex(got));
            out(b":\r\n");
            out(o.text());
        }
        self.ok(!secret, 0x5ec)?;
        self.ok(got == code && o.has(has), got.into())?;
        Ok(o)
    }

    /// The output's line starting with `start` has `has`.
    #[track_caller]
    fn line(&self, o: &Output, start: &[u8], has: &[u8]) -> Result<(), u32> {
        let ok = o.line(start).is_some_and(|l| contains(l, has));
        if !ok {
            out(b"wifi_test: no line ");
            out(start);
            out(b" with ");
            out(has);
            out(b"\r\n");
        }
        self.ok(ok, 0)
    }
}

/// The pass-phrases this program types: none may be in an output.
const PASSPHRASES: &[&[u8]] =
    &[b"gala-wpa3-passphrase", b"wrong-passphrase-1", b"wrong-passphrase-2", b"wrong-passphrase-3"];

const EXIT_USAGE: u32 = 1;
const EXIT_NOT_FOUND: u32 = 2;
const EXIT_FAILED: u32 = 4;

// ---- wlanapi, to check what `gala` did --------------------------------

const WLAN_OPCODE_CURRENT_CONNECTION: u32 = 7;
const SOURCE_ACM: u32 = 0x8;
const ACM_CONNECTION_COMPLETE: u32 = 10;
const ACM_CONNECTION_ATTEMPT_FAIL: u32 = 11;
const ACM_DISCONNECTED: u32 = 21;
const REASON_SUCCESS: u32 = 0;
const REASON_PSK_MISMATCH: u32 = 0x0004_8014;

struct Wlan {
    h: Handle,
    guid: Guid,
}

impl Wlan {
    /// The first interface, if any.
    fn open() -> Option<Wlan> {
        let mut h = core::ptr::null_mut();
        let mut version = 0;
        // SAFETY: our outputs; the list is wlanapi's, freed once read.
        unsafe {
            if WlanOpenHandle(2, core::ptr::null_mut(), &mut version, &mut h) != 0 {
                return None;
            }
            let mut list = core::ptr::null_mut();
            if WlanEnumInterfaces(h, core::ptr::null_mut(), &mut list) != 0 {
                return None;
            }
            let count = (list as *const u32).read_unaligned();
            let mut guid = Guid([0; 16]);
            if count > 0 {
                memcpy(guid.0.as_mut_ptr(), list.add(8), 16);
            }
            WlanFreeMemory(list.cast());
            (count > 0).then_some(Wlan { h, guid })
        }
    }

    /// The SSID connected to (empty: none).
    fn connected(&self, ssid: &mut [u8; 32]) -> usize {
        let (mut size, mut data, mut vt) = (0u32, core::ptr::null_mut(), 0u32);
        // SAFETY: our outputs; the data is wlanapi's (604 bytes: SSID at
        // 520, its length first), freed once read.
        unsafe {
            if WlanQueryInterface(
                self.h,
                &self.guid,
                WLAN_OPCODE_CURRENT_CONNECTION,
                core::ptr::null_mut(),
                &mut size,
                &mut data,
                &mut vt,
            ) != 0
            {
                return 0;
            }
            let n = ((data.add(520) as *const u32).read_unaligned() as usize).min(32);
            memcpy(ssid.as_mut_ptr(), data.add(524), n);
            WlanFreeMemory(data.cast());
            n
        }
    }
}

/// `gala wifi`'s current connection is `want` (empty: none), as wlanapi
/// says.
fn connected_to(w: &Wlan, want: &[u8]) -> bool {
    let mut ssid = [0u8; 32];
    let n = w.connected(&mut ssid);
    &ssid[..n] == want
}

// ---- The command ------------------------------------------------------

fn cli() -> Result<(), u32> {
    let c = Checks(core::cell::Cell::new(0));
    let Some(w) = Wlan::open() else {
        out(b"wifi_test: wlanapi found no interface (is wlan=sim on the command line?)\r\n");
        return Err(0xff);
    };
    // The adapter as scripted: connected to gala-wpa2.
    for args in ["wifi", "wifi status"] {
        let o = c.run(args, b"", 0, b"gala simulated Wi-Fi adapter")?;
        c.line(&o, b"adapter ", b"gala simulated Wi-Fi adapter")?;
        c.line(&o, b"guid ", b"{67616c61-0057-4669-8000-000000000001}")?;
        c.line(&o, b"state ", b"connected")?;
        c.line(&o, b"ssid ", b"gala-wpa2")?;
        c.line(&o, b"bssid ", b"02:67:61:6c:61:01")?;
        c.line(&o, b"signal ", b"90% ####")?;
        c.line(&o, b"security ", b"WPA2-Personal")?;
        c.line(&o, b"channel ", b"6")?;
        c.line(&o, b"address ", b"")?;
    }
    // The networks: the connected one first, then by signal.
    let o = c.run("wifi scan", b"", 0, b"SSID")?;
    c.line(&o, b"gala-wpa2 ", b"90% ####  WPA2-Personal  connected, saved")?;
    c.line(&o, b"gala-wpa3 ", b"66% ###.  WPA3-Personal")?;
    c.line(&o, b"gala-open ", b"52% ##..  Open")?;
    c.ok(o.index(b"gala-wpa2") < o.index(b"gala-wpa3"), 1)?;
    c.ok(o.index(b"gala-wpa3") < o.index(b"gala-open"), 2)?;
    c.ok(!o.line(b"gala-wpa3 ").is_some_and(|l| contains(l, b"saved")), 3)?;

    // Usage: a secured network with no profile needs a pass-phrase, of
    // 8 to 63 characters, from one place.
    c.run("wifi connect gala-wpa3", b"", EXIT_USAGE, b"gala-wpa3 is secured")?;
    c.run("wifi connect gala-wpa3 --password short", b"", EXIT_USAGE, b"8 to 63")?;
    c.run(
        "wifi connect gala-wpa3 --password wrong-passphrase-1 --password-stdin",
        b"",
        EXIT_USAGE,
        b"one way",
    )?;
    c.run("wifi connect nosuch", b"", EXIT_NOT_FOUND, b"no network nosuch in range")?;
    c.run("wifi connect", b"", EXIT_USAGE, b"connect to what?")?;
    c.ok(connected_to(&w, b"gala-wpa2"), 4)?;

    // A wrong pass-phrase: Microsoft's reason for it, and the warning.
    let o = c.run(
        "wifi connect gala-wpa3 --password wrong-passphrase-1",
        b"",
        EXIT_FAILED,
        b"couldn't connect to gala-wpa3: wrong password",
    )?;
    c.ok(o.has(b"visible to other processes"), 5)?;
    c.ok(connected_to(&w, b""), 6)?;
    let o = c.run("wifi scan", b"", 0, b"gala-wpa3")?;
    c.ok(!o.line(b"gala-wpa3 ").is_some_and(|l| contains(l, b"saved")), 7)?;

    // The right one, from standard input: connected, the profile saved.
    let o = c.run(
        "wifi connect gala-wpa3 --password-stdin",
        b"gala-wpa3-passphrase\r\n",
        0,
        b"connected to gala-wpa3",
    )?;
    c.ok(!o.has(b"visible to other processes"), 8)?;
    c.ok(connected_to(&w, b"gala-wpa3"), 9)?;
    let o = c.run("wifi status", b"", 0, b"gala-wpa3")?;
    c.line(&o, b"ssid ", b"gala-wpa3")?;
    c.line(&o, b"signal ", b"66% ###.")?;
    c.line(&o, b"security ", b"WPA3-Personal")?;
    c.line(&o, b"channel ", b"36")?;
    let o = c.run("wifi scan", b"", 0, b"gala-wpa3")?;
    c.ok(o.index(b"gala-wpa3") < o.index(b"gala-wpa2"), 10)?;
    c.line(&o, b"gala-wpa3 ", b"connected, saved")?;
    c.line(&o, b"gala-wpa2 ", b"saved")?;

    // An open network needs no pass-phrase; a saved one connects by its
    // profile (the name matched without regard to case).
    c.run("wifi connect gala-open", b"", 0, b"connected to gala-open")?;
    c.ok(connected_to(&w, b"gala-open"), 11)?;
    c.run("wifi connect GALA-WPA2", b"", 0, b"connected to gala-wpa2")?;
    c.ok(connected_to(&w, b"gala-wpa2"), 12)?;

    // Disconnect, twice.
    c.run("wifi disconnect", b"", 0, b"disconnected from gala-wpa2")?;
    c.ok(connected_to(&w, b""), 13)?;
    let o = c.run("wifi status", b"", 0, b"state ")?;
    c.line(&o, b"state ", b"disconnected")?;
    c.ok(o.line(b"ssid ").is_none(), 14)?;
    c.run("wifi disconnect", b"", 0, b"not connected")?;

    // Forget: the profile goes; a second time there is none.
    c.run("wifi forget gala-wpa3", b"", 0, b"forgot gala-wpa3")?;
    let o = c.run("wifi scan", b"", 0, b"gala-wpa3")?;
    c.ok(!o.line(b"gala-wpa3 ").is_some_and(|l| contains(l, b"saved")), 15)?;
    c.run("wifi forget gala-wpa3", b"", EXIT_NOT_FOUND, b"no saved network gala-wpa3")?;
    c.run("wifi forget", b"", EXIT_USAGE, b"forget what?")?;
    // SAFETY: our handle.
    unsafe { WlanCloseHandle(w.h, core::ptr::null_mut()) };
    Ok(())
}

/// No adapter: every subcommand says so.
fn none() -> Result<(), u32> {
    let c = Checks(core::cell::Cell::new(0));
    c.ok(Wlan::open().is_none(), 1)?;
    for args in ["wifi", "wifi scan", "wifi connect gala-open", "wifi disconnect"] {
        c.run(args, b"", EXIT_NOT_FOUND, b"no wireless adapter")?;
    }
    Ok(())
}

// ---- Trial connections -------------------------------------------------

fn trial() -> Result<(), u32> {
    let c = Checks(core::cell::Cell::new(0));
    let Some(w) = Wlan::open() else {
        out(b"wifi_test: wlanapi found no interface (is wlan=sim on the command line?)\r\n");
        return Err(0xff);
    };
    c.ok(connected_to(&w, b"gala-wpa2"), 1)?;
    // Usage.
    c.run("wifi connect gala-open --trial 0", b"", EXIT_USAGE, b"--trial is a number of seconds")?;
    c.run(
        "wifi connect gala-open --trial soon",
        b"",
        EXIT_USAGE,
        b"--trial is a number of seconds",
    )?;
    c.run(
        "wifi connect gala-open --trial 5 --endpoint 10.0.2",
        b"",
        EXIT_USAGE,
        b"--endpoint is an IPv4 address",
    )?;
    c.run("wifi connect gala-open --endpoint 10.0.2.2", b"", EXIT_USAGE, b"for a --trial connect")?;
    c.ok(connected_to(&w, b"gala-wpa2"), 2)?;

    // A wrong pass-phrase: SAE fails, back on gala-wpa2, no profile kept.
    let o = c.run(
        "wifi connect gala-wpa3 --password wrong-passphrase-3 --trial 5",
        b"",
        EXIT_FAILED,
        b"couldn't connect to gala-wpa3: wrong password; back on gala-wpa2",
    )?;
    c.ok(o.has(b"trial: gala-wpa3 for 5 s: kept if the network's gateway answers"), 3)?;
    c.ok(connected_to(&w, b"gala-wpa2"), 4)?;
    let o = c.run("wifi scan", b"", 0, b"gala-wpa3")?;
    c.ok(!o.line(b"gala-wpa3 ").is_some_and(|l| contains(l, b"saved")), 5)?;

    // An isolated network that cannot reach the endpoint: rolled back.
    let o = c.run(
        "wifi connect gala-open --trial 2 --endpoint 10.0.2.2",
        b"",
        EXIT_FAILED,
        b"10.0.2.2 did not answer over gala-open in 2 s",
    )?;
    c.ok(o.has(b"trial: probe 1: no answer from 10.0.2.2"), 6)?;
    c.ok(o.has(b"back on gala-wpa2"), 7)?;
    c.ok(connected_to(&w, b"gala-wpa2"), 8)?;
    let o = c.run("wifi scan", b"", 0, b"gala-open")?;
    c.ok(!o.line(b"gala-open ").is_some_and(|l| contains(l, b"saved")), 9)?;

    // The right pass-phrase: the gateway answers, kept.
    c.run(
        "wifi connect gala-wpa3 --password-stdin --trial 5",
        b"gala-wpa3-passphrase\r\n",
        0,
        b"kept gala-wpa3: the network's gateway answered after",
    )?;
    c.ok(connected_to(&w, b"gala-wpa3"), 10)?;
    let o = c.run("wifi scan", b"", 0, b"gala-wpa3")?;
    c.line(&o, b"gala-wpa3 ", b"connected, saved")?;
    // Back to how the machine was.
    c.run("wifi connect gala-wpa2", b"", 0, b"connected to gala-wpa2")?;
    c.run("wifi forget gala-wpa3", b"", 0, b"forgot gala-wpa3")?;
    // SAFETY: our handle.
    unsafe { WlanCloseHandle(w.h, core::ptr::null_mut()) };
    Ok(())
}

// ---- The flyout -------------------------------------------------------

/// The ACM notifications seen: (code, reason) for each, in order.
static SEEN: [AtomicU32; 64] = [const { AtomicU32::new(0) }; 64];
static REASONS: [AtomicU32; 64] = [const { AtomicU32::new(0) }; 64];
static COUNT: AtomicUsize = AtomicUsize::new(0);
static EVENT: AtomicUsize = AtomicUsize::new(0);

extern "system" fn on_note(n: *const NotificationData, _: *mut c_void) {
    // SAFETY: wlanapi's notification, valid for the call; a connection's
    // data is WLAN_CONNECTION_NOTIFICATION_DATA (wlanReasonCode at 560).
    let (source, code, reason) = unsafe {
        let n = &*n;
        let reason = if n.data_size >= 564 && !n.data.is_null() {
            (n.data.add(560) as *const u32).read_unaligned()
        } else {
            0
        };
        (n.source, n.code, reason)
    };
    if source != SOURCE_ACM {
        return;
    }
    let i = COUNT.fetch_add(1, Ordering::SeqCst);
    if i < SEEN.len() {
        SEEN[i].store(code, Ordering::SeqCst);
        REASONS[i].store(reason, Ordering::SeqCst);
    }
    // SAFETY: the event made before registering.
    unsafe { SetEvent(EVENT.load(Ordering::SeqCst) as Handle) };
}

/// Waits (up to 15 minutes: xtask types slowly on a busy host) for
/// notification `code` with `reason` after the first `from` seen; where
/// it was.
fn wait_note(from: usize, code: u32, reason: u32) -> Option<usize> {
    for _ in 0..900 {
        let n = COUNT.load(Ordering::SeqCst).min(SEEN.len());
        for i in from..n {
            if SEEN[i].load(Ordering::SeqCst) == code && REASONS[i].load(Ordering::SeqCst) == reason
            {
                return Some(i);
            }
        }
        // SAFETY: our event.
        unsafe { WaitForSingleObject(EVENT.load(Ordering::SeqCst) as Handle, 1000) };
    }
    None
}

fn ui() -> Result<(), u32> {
    let c = Checks(core::cell::Cell::new(0));
    let Some(w) = Wlan::open() else {
        return Err(0xff);
    };
    watch(&c, &w)?;
    c.ok(connected_to(&w, b"gala-wpa2"), 1)?;
    // The taskbar is on a desktop that shows: a console program's boot
    // leaves the splash up until a program uses the screen, as this asks
    // its size through user32 (on Windows the desktop always shows).
    c.ok(screen_width() > 0, 2)?;
    out(b"wifi_test: ui ready\r\n");
    // The flyout's gala-wpa3 with a wrong pass-phrase, then the right one.
    let failed = wait_note(0, ACM_CONNECTION_ATTEMPT_FAIL, REASON_PSK_MISMATCH);
    c.ok(failed.is_some(), 2)?;
    out(b"wifi_test: the flyout's wrong pass-phrase failed\r\n");
    let done = wait_note(failed.unwrap_or(0) + 1, ACM_CONNECTION_COMPLETE, REASON_SUCCESS);
    c.ok(done.is_some(), 3)?;
    c.ok(connected_to(&w, b"gala-wpa3"), 4)?;
    out(b"wifi_test: connected to gala-wpa3 through the flyout\r\n");
    // Then its Disconnect.
    let gone = wait_note(done.unwrap_or(0) + 1, ACM_DISCONNECTED, REASON_SUCCESS);
    c.ok(gone.is_some(), 5)?;
    c.ok(connected_to(&w, b""), 6)?;
    out(b"wifi_test: disconnected through the flyout\r\n");
    // SAFETY: our handle.
    unsafe { WlanCloseHandle(w.h, core::ptr::null_mut()) };
    Ok(())
}

/// Registers `w` for ACM notifications (`on_note`).
fn watch(c: &Checks, w: &Wlan) -> Result<(), u32> {
    // SAFETY: plain calls; the callback is ours.
    unsafe {
        EVENT.store(
            CreateEventW(core::ptr::null_mut(), 0, 0, core::ptr::null()) as usize,
            Ordering::SeqCst,
        );
        let r = WlanRegisterNotification(
            w.h,
            SOURCE_ACM,
            0,
            Some(on_note),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        );
        c.ok(r == 0, r.into())
    }
}

fn handover() -> Result<(), u32> {
    let c = Checks(core::cell::Cell::new(0));
    let Some(w) = Wlan::open() else {
        return Err(0xff);
    };
    watch(&c, &w)?;
    c.ok(connected_to(&w, b"gala-wpa2"), 1)?;
    c.ok(screen_width() > 0, 2)?;
    // Asked again after each refusal (the agent starting, a thread in a
    // call that cannot be made again) until a handover is made: up to 2
    // minutes.
    let mut generation = 0;
    'asked: for _ in 0..24 {
        c.ok(request_handover() == 0, 3)?;
        for _ in 0..50 {
            let (st, g, _) = handover_pause();
            c.ok(st == 0, st.into())?;
            if g >= 1 {
                generation = g;
                break 'asked;
            }
            // SAFETY: a plain call.
            unsafe { Sleep(100) };
        }
    }
    c.ok(generation >= 1, 4)?;
    out(b"wifi_test: handed over\r\n");
    // The connection came across: still gala-wpa2, and nothing was said.
    c.ok(connected_to(&w, b"gala-wpa2"), 5)?;
    c.ok(COUNT.load(Ordering::SeqCst) == 0, COUNT.load(Ordering::SeqCst) as u64)?;
    // The program's session and the agent's both hear of a disconnection.
    c.run("wifi disconnect", b"", 0, b"disconnected from gala-wpa2")?;
    c.ok(wait_note(0, ACM_DISCONNECTED, REASON_SUCCESS).is_some(), 6)?;
    c.ok(connected_to(&w, b""), 7)?;
    out(b"wifi_test: disconnected after the handover\r\n");
    // SAFETY: our handle.
    unsafe { WlanCloseHandle(w.h, core::ptr::null_mut()) };
    Ok(())
}

/// GalaRequestHandover (gala's test-only service 0x7f5a).
fn request_handover() -> u32 {
    let status: u32;
    // SAFETY: a system call with no arguments; the registers it may
    // change are declared.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!(
            "syscall",
            inout("eax") 0x7f5au32 => status,
            inout("r10") 0usize => _,
            lateout("rcx") _,
            lateout("rdx") _,
            lateout("r8") _,
            lateout("r9") _,
            lateout("r11") _,
            options(nostack),
        );
        // ARM64: the number in the SVC's immediate, the result in x0.
        #[cfg(target_arch = "aarch64")]
        {
            let x0: u64;
            core::arch::asm!("svc #0x7f5a", inlateout("x0") 0u64 => x0, clobber_abi("C"));
            status = x0 as u32;
        }
    };
    status
}

/// GalaHandoverPause (gala's test-only service 0x7f5b): (status, the
/// kernel's generation, how long the last handover stopped the programs).
fn handover_pause() -> (u32, u64, u64) {
    let mut info = [0u64; 2];
    let status: u32;
    // SAFETY: a system call writing 16 bytes to `info`; the registers it
    // may change are declared.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!(
            "syscall",
            inout("eax") 0x7f5bu32 => status,
            inout("r10") info.as_mut_ptr() => _,
            lateout("rcx") _,
            lateout("rdx") _,
            lateout("r8") _,
            lateout("r9") _,
            lateout("r11") _,
            options(nostack),
        );
        #[cfg(target_arch = "aarch64")]
        {
            let x0: u64;
            core::arch::asm!(
                "svc #0x7f5b",
                inlateout("x0") info.as_mut_ptr() as u64 => x0,
                clobber_abi("C"),
            );
            status = x0 as u32;
        }
    };
    (status, info[0], info[1])
}

/// The mode: the command line's last word.
fn mode() -> [u8; 8] {
    let mut m = [0u8; 8];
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

/// GetSystemMetrics(SM_CXSCREEN) through user32 loaded at run time (the
/// other modes run without user32); 0 without it.
fn screen_width() -> i32 {
    // SAFETY: NUL-terminated names; GetSystemMetrics is
    // `int WINAPI GetSystemMetrics(int)`.
    unsafe {
        let user32 = LoadLibraryA(c"user32.dll".as_ptr().cast());
        if user32.is_null() {
            return 0;
        }
        let f = GetProcAddress(user32, c"GetSystemMetrics".as_ptr().cast());
        if f.is_null() {
            return 0;
        }
        let f: unsafe extern "system" fn(i32) -> i32 = core::mem::transmute(f);
        f(0)
    }
}

/// Whether this runs on gala (gala.exe and its shell are gala's own).
fn on_gala() -> bool {
    // SAFETY: NUL-terminated names.
    unsafe {
        let ntdll = GetModuleHandleA(c"ntdll.dll".as_ptr().cast());
        ntdll.is_null() || !GetProcAddress(ntdll, c"GalaConsoleCreate".as_ptr().cast()).is_null()
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    if !on_gala() {
        out(b"wifi_test: skipped (gala.exe is gala's own)\r\n");
        // SAFETY: ends the process.
        unsafe { ExitProcess(0) }
    }
    let mode = mode();
    let result = if mode.starts_with(b"none\0") {
        none()
    } else if mode.starts_with(b"ui\0") {
        ui()
    } else if mode.starts_with(b"handover") {
        handover()
    } else if mode.starts_with(b"trial\0") {
        trial()
    } else {
        cli()
    };
    let code = match result {
        Ok(()) => {
            out(b"wifi_test: ok\r\n");
            0
        }
        Err(id) => id,
    };
    // SAFETY: ends the process.
    unsafe { ExitProcess(code) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdead) }
}

/// ` (line L)`: the source line of the failing check.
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
    out(&b[..8 + len]);
}
