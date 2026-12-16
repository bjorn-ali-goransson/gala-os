//! A device context a program keeps while its window changes size, which
//! is what Office does and what gala's window DCs did not survive: the
//! DC held the window's pixels as a raw pointer, so a blit through it
//! after the window's buffer had been replaced wrote into memory that
//! was no longer mapped.
//!
//! What this measures on Windows 11 and gala builds:
//!
//! - A window DC's clip box is the client area, as a SIMPLEREGION:
//!   (0, 0) to the client's width and height, whatever the DC was made
//!   before.
//! - A DC taken before SetWindowPos grows the window keeps drawing into
//!   it: its clip box is the *new* client area, SetPixel answers with
//!   the colour (not CLR_INVALID) both inside the old area and in the
//!   part only the new one covers, and a DC taken afterwards says the
//!   same. Shrinking follows the same way.
//! - A DC still out when its window is destroyed goes inert rather than
//!   drawing anywhere: SetPixel and GetPixel are CLR_INVALID,
//!   GetDeviceCaps(HORZRES) is 0, GetClipBox is ERROR (0) and leaves the
//!   rectangle it was given alone, and ReleaseDC fails.
//!
//! The checks read return values and the clip box rather than pixels
//! back off the screen, so they hold on a machine whose desktop nothing
//! is composing (CI's Windows runner among them).

#![no_std]
#![no_main]

type Handle = *mut core::ffi::c_void;
type Hwnd = Handle;
type Bool = i32;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
struct WndClassExW {
    size: u32,
    style: u32,
    proc_: Option<unsafe extern "system" fn(Hwnd, u32, usize, isize) -> isize>,
    class_extra: i32,
    window_extra: i32,
    instance: Handle,
    icon: Handle,
    cursor: Handle,
    background: Handle,
    menu: *const u16,
    class_name: *const u16,
    icon_small: Handle,
}

#[repr(C)]
struct Msg {
    hwnd: Hwnd,
    message: u32,
    wparam: usize,
    lparam: isize,
    time: u32,
    pt: [i32; 2],
}

const WS_OVERLAPPEDWINDOW: u32 = 0x00cf_0000;
const SW_SHOW: i32 = 5;
const SWP_NOZORDER: u32 = 0x0004;
const SWP_NOMOVE: u32 = 0x0002;
const PM_REMOVE: u32 = 1;
const SIMPLEREGION: i32 = 2;
const RGN_ERROR: i32 = 0;
const CLR_INVALID: u32 = 0xffff_ffff;
const HORZRES: i32 = 8;
const OBJ_BITMAP: u32 = 7;

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetModuleHandleW(name: *const u16) -> Handle;
    fn GetStdHandle(which: u32) -> Handle;
    fn WriteFile(h: Handle, buf: *const u8, len: u32, done: *mut u32, ov: *mut u8) -> Bool;
    fn ExitProcess(code: u32) -> !;
    fn GetLastError() -> u32;
}

#[link(name = "user32", kind = "raw-dylib")]
unsafe extern "system" {
    fn RegisterClassExW(class: *const WndClassExW) -> u16;
    fn DefWindowProcW(hwnd: Hwnd, message: u32, wparam: usize, lparam: isize) -> isize;
    #[allow(clippy::too_many_arguments)]
    fn CreateWindowExW(
        ex: u32,
        class: *const u16,
        name: *const u16,
        style: u32,
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        parent: Hwnd,
        menu: Handle,
        instance: Handle,
        param: *mut core::ffi::c_void,
    ) -> Hwnd;
    fn ShowWindow(hwnd: Hwnd, cmd: i32) -> Bool;
    fn GetDC(hwnd: Hwnd) -> Handle;
    fn ReleaseDC(hwnd: Hwnd, hdc: Handle) -> i32;
    fn SetWindowPos(hwnd: Hwnd, after: Hwnd, x: i32, y: i32, w: i32, h: i32, flags: u32) -> Bool;
    fn DestroyWindow(hwnd: Hwnd) -> Bool;
    fn GetClientRect(hwnd: Hwnd, r: *mut Rect) -> Bool;
    fn PeekMessageW(msg: *mut Msg, hwnd: Hwnd, first: u32, last: u32, flags: u32) -> Bool;
    fn TranslateMessage(msg: *const Msg) -> Bool;
    fn DispatchMessageW(msg: *const Msg) -> isize;
    fn IsWindow(hwnd: Hwnd) -> Bool;
}

#[link(name = "gdi32", kind = "raw-dylib")]
unsafe extern "system" {
    fn SetPixel(hdc: Handle, x: i32, y: i32, colour: u32) -> u32;
    fn GetPixel(hdc: Handle, x: i32, y: i32) -> u32;
    fn GetClipBox(hdc: Handle, r: *mut Rect) -> i32;
    fn GetDeviceCaps(hdc: Handle, index: i32) -> i32;
    fn GetCurrentObject(hdc: Handle, kind: u32) -> Handle;
}

// What the compiler's output expects from a C runtime.
#[unsafe(no_mangle)]
pub static _fltused: i32 = 0;

#[allow(dead_code)]
#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "C" {
    fn memcpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8;
    fn memset(dst: *mut u8, value: i32, n: usize) -> *mut u8;
    fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32;
}

#[unsafe(no_mangle)]
pub extern "C" fn __CxxFrameHandler3() -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdeac) }
}

fn out(text: &[u8]) {
    let mut written = 0;
    // SAFETY: a buffer of ours and a place for the count.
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

/// Writes a number, so a check past nine names itself.
fn num(mut v: u32) {
    let mut digits = [0u8; 10];
    let mut n = 0;
    loop {
        digits[n] = b'0' + (v % 10) as u8;
        v /= 10;
        n += 1;
        if v == 0 {
            break;
        }
    }
    let mut text = [0u8; 10];
    for (i, d) in text[..n].iter_mut().enumerate() {
        *d = digits[n - 1 - i];
    }
    out(&text[..n]);
}

fn wide<const N: usize>(s: &str) -> [u16; N] {
    let mut w = [0u16; N];
    for (d, b) in w.iter_mut().zip(s.bytes()) {
        *d = u16::from(b);
    }
    w
}

/// The check number is the program's own count, so a failure names the
/// line of this file to look at and what was seen there.
struct Checks(u32);

impl Checks {
    fn ok(&mut self, cond: bool, got: u64) -> Result<(), u32> {
        self.0 += 1;
        if cond {
            return Ok(());
        }
        out(b"windc_test: check ");
        num(self.0);
        out(b" got ");
        num(got as u32);
        out(b"\n");
        Err(self.0)
    }

    fn eq(&mut self, got: u64, want: u64) -> Result<(), u32> {
        let ok = got == want;
        if !ok {
            self.0 += 1;
            out(b"windc_test: check ");
            num(self.0);
            out(b" got ");
            num(got as u32);
            out(b" want ");
            num(want as u32);
            out(b"\n");
            return Err(self.0);
        }
        self.0 += 1;
        Ok(())
    }
}

/// Anything the window has to say about a change of size: SetWindowPos
/// sends its messages to this thread, and DefWindowProcW answers them.
fn pump() {
    let mut msg: Msg = unsafe { core::mem::zeroed() };
    // SAFETY: a message of ours; the queue is this thread's.
    unsafe {
        while PeekMessageW(&mut msg, core::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

fn client(hwnd: Hwnd) -> (i32, i32) {
    let mut r = Rect::default();
    // SAFETY: the window's, and a rectangle of ours.
    unsafe { GetClientRect(hwnd, &mut r) };
    (r.right, r.bottom)
}

/// The clip box of `hdc`: its kind and the rectangle it left.
fn clip(hdc: Handle) -> (i32, Rect) {
    let mut r = Rect { left: -1, top: -1, right: -1, bottom: -1 };
    // SAFETY: the caller's DC, and a rectangle of ours.
    let kind = unsafe { GetClipBox(hdc, &mut r) };
    (kind, r)
}

fn run() -> Result<(), u32> {
    let mut c = Checks(0);
    let class = wide::<16>("gala.windc");
    let title = wide::<16>("windc");
    // SAFETY: the module's own handle, and a class of ours.
    let instance = unsafe { GetModuleHandleW(core::ptr::null()) };
    let wc = WndClassExW {
        size: core::mem::size_of::<WndClassExW>() as u32,
        style: 0,
        proc_: Some(DefWindowProcW),
        class_extra: 0,
        window_extra: 0,
        instance,
        icon: core::ptr::null_mut(),
        cursor: core::ptr::null_mut(),
        background: core::ptr::null_mut(),
        menu: core::ptr::null(),
        class_name: class.as_ptr(),
        icon_small: core::ptr::null_mut(),
    };
    // SAFETY: the class just filled in.
    let atom = unsafe { RegisterClassExW(&wc) };
    c.ok(atom != 0, u64::from(unsafe { GetLastError() }))?;

    // SAFETY: the class just registered.
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPEDWINDOW,
            100,
            100,
            400,
            300,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
            instance,
            core::ptr::null_mut(),
        )
    };
    c.ok(!hwnd.is_null(), u64::from(unsafe { GetLastError() }))?;
    // SAFETY: the window just made.
    unsafe { ShowWindow(hwnd, SW_SHOW) };
    pump();

    // The DC the program keeps for the whole of what follows.
    // SAFETY: the window's.
    let hdc = unsafe { GetDC(hwnd) };
    c.ok(!hdc.is_null(), 0)?;

    // Its clip box is the client area, which is smaller than the window.
    let (cw0, ch0) = client(hwnd);
    c.ok(cw0 > 0 && ch0 > 0, (cw0 as u32).into())?;
    let (kind, r) = clip(hdc);
    c.eq(kind as u64, SIMPLEREGION as u64)?;
    c.eq(r.left as u64, 0)?;
    c.eq(r.top as u64, 0)?;
    c.eq(r.right as u64, cw0 as u64)?;
    c.eq(r.bottom as u64, ch0 as u64)?;

    // Drawing through it answers with the colour, not CLR_INVALID.
    // SAFETY: the DC just taken.
    c.ok(unsafe { SetPixel(hdc, 10, 10, 0x0000_ff) } != CLR_INVALID, 1)?;

    // The window grows while that DC is still out. Its client area is
    // larger, and the DC's clip box with it: the DC draws into the
    // window as it is now, not into the buffer it was made over.
    // SAFETY: the window's.
    c.ok(
        unsafe {
            SetWindowPos(hwnd, core::ptr::null_mut(), 0, 0, 900, 700, SWP_NOZORDER | SWP_NOMOVE)
        } != 0,
        2,
    )?;
    pump();
    let (cw1, ch1) = client(hwnd);
    c.ok(cw1 > cw0 && ch1 > ch0, (cw1 as u32).into())?;
    let (kind, r) = clip(hdc);
    c.eq(kind as u64, SIMPLEREGION as u64)?;
    c.eq(r.right as u64, cw1 as u64)?;
    c.eq(r.bottom as u64, ch1 as u64)?;

    // A pixel inside what the window covered before, and one only the
    // new size covers: the second is the write that went outside the
    // old buffer.
    // SAFETY: the DC, still the window's.
    c.ok(unsafe { SetPixel(hdc, 20, 20, 0x00_ff00) } != CLR_INVALID, 3)?;
    let (fx, fy) = (cw0 + (cw1 - cw0) / 2, ch0 + (ch1 - ch0) / 2);
    // SAFETY: as above.
    c.ok(unsafe { SetPixel(hdc, fx, fy, 0xff_0000) } != CLR_INVALID, 4)?;

    // A DC taken now says the same, and the kept one is no different.
    // SAFETY: the window's.
    let fresh = unsafe { GetDC(hwnd) };
    c.ok(!fresh.is_null(), 5)?;
    let (kind, fr) = clip(fresh);
    c.eq(kind as u64, SIMPLEREGION as u64)?;
    c.eq(fr.right as u64, r.right as u64)?;
    c.eq(fr.bottom as u64, r.bottom as u64)?;
    // SAFETY: the DC just taken, released here.
    c.ok(unsafe { ReleaseDC(hwnd, fresh) } == 1, 6)?;

    // Shrinking follows the same way.
    // SAFETY: the window's.
    c.ok(
        unsafe {
            SetWindowPos(hwnd, core::ptr::null_mut(), 0, 0, 300, 200, SWP_NOZORDER | SWP_NOMOVE)
        } != 0,
        7,
    )?;
    pump();
    let (cw2, ch2) = client(hwnd);
    c.ok(cw2 < cw1 && ch2 < ch1, (cw2 as u32).into())?;
    let (kind, r) = clip(hdc);
    c.eq(kind as u64, SIMPLEREGION as u64)?;
    c.eq(r.right as u64, cw2 as u64)?;
    c.eq(r.bottom as u64, ch2 as u64)?;
    // SAFETY: the DC, still the window's.
    c.ok(unsafe { SetPixel(hdc, 5, 5, 0x00_ffff) } != CLR_INVALID, 8)?;

    // A DC on a window that is gone draws nowhere and says so.
    // SAFETY: the window's, destroyed with the DC still out.
    c.ok(unsafe { DestroyWindow(hwnd) } != 0, 9)?;
    pump();
    // SAFETY: the window's handle, now of no window.
    c.eq(unsafe { IsWindow(hwnd) } as u64, 0)?;
    // SAFETY: a DC whose window is gone.
    c.eq(u64::from(unsafe { SetPixel(hdc, 30, 30, 0x00_ffff) }), u64::from(CLR_INVALID))?;
    // SAFETY: as above.
    c.eq(u64::from(unsafe { GetPixel(hdc, 30, 30) }), u64::from(CLR_INVALID))?;
    // SAFETY: as above.
    c.eq(unsafe { GetDeviceCaps(hdc, HORZRES) } as u64, 0)?;
    let (kind, gone) = clip(hdc);
    c.eq(kind as u64, RGN_ERROR as u64)?;
    // The rectangle it was given is left as it was.
    c.eq(gone.right as u32 as u64, (-1i32) as u32 as u64)?;
    // SAFETY: as above; the release of a DC with no window fails.
    c.eq(unsafe { ReleaseDC(hwnd, hdc) } as u64, 0)?;
    // A bitmap it may or may not still name is not what this measures;
    // that the DC answers at all, without faulting, is.
    // SAFETY: as above.
    let _ = unsafe { GetCurrentObject(hdc, OBJ_BITMAP) };

    out(b"windc_test: ok\n");
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let code = run().err().unwrap_or(0);
    // SAFETY: ends the process.
    unsafe { ExitProcess(code) }
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    // SAFETY: ends the process.
    unsafe { ExitProcess(0xdead) }
}
