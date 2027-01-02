//! The machine's screen in a window on Windows. A thread of its own looks
//! at the screen every few milliseconds; what changed (`screen::Viewer`) is
//! all that is painted, so a static screen paints nothing. A second thread
//! says when to look, by a posted message: Windows' own timer messages, as
//! its paint messages, come only once no input is left, so a moving mouse
//! would hold the picture back. Closing the window
//! ends the machine, as pulling a PC's plug does: what the guest had not
//! written to its disk is lost.
//!
//! While the window has the focus its keys are the guest's, Alt+F4 and
//! F10 too; what Windows keeps for itself (Alt+Tab, Ctrl+Alt+Del) stays
//! Windows'. The guest's pointer follows the host's, which is hidden over
//! the picture: nothing is captured but while a button is held.

// SAFETY (every block below): Win32 calls of Microsoft's documentation, on
// the thread that made the window, with structures that outlive the call.

use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::time::Instant;

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::Controls::WM_MOUSELEAVE;
use windows_sys::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetThreadDpiAwarenessContext,
};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    ReleaseCapture, SetCapture, TME_LEAVE, TRACKMOUSEEVENT, TrackMouseEvent, VK_NUMLOCK, VK_PAUSE,
    VK_SHIFT,
};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use crate::input::{self, Input};
use crate::output;
use crate::screen::{Pace, Screen, Viewer};
use crate::times::{Answers, Times};

/// Posted to the window: look at the screen.
const LOOK: u32 = WM_APP;
const STYLE: WINDOW_STYLE = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;

struct Shown {
    screen: Arc<Screen>,
    input: Arc<Input>,
    look: RefCell<Look>,
    /// A `LOOK` is posted and not handled yet: there is never a second.
    asked: Arc<AtomicBool>,
}

struct Look {
    viewer: Viewer,
    pace: Pace,
    /// The host's pointer is over the picture.
    inside: bool,
    /// Parts of a wheel notch not sent yet (WHEEL_DELTA a notch).
    wheel: i32,
    looks: u64,
    answers: Answers,
    /// What each picture took: to find in the guest's memory, to paint.
    read: Times,
    painted: Times,
    pixels: u64,
}

/// Opens the window; returns once it is on the desktop, or why it is not.
pub fn open(screen: Arc<Screen>, input: Arc<Input>) -> Result<(), String> {
    let (tell, told) = mpsc::channel();
    let run = move || {
        let viewer = screen.viewer();
        let look = Look {
            viewer,
            pace: Pace::default(),
            inside: false,
            wheel: 0,
            looks: 0,
            answers: Answers::default(),
            read: Times::default(),
            painted: Times::default(),
            pixels: 0,
        };
        let asked = Arc::new(AtomicBool::new(false));
        let shown = Box::new(Shown { screen, input, look: RefCell::new(look), asked });
        let began = Instant::now();
        let made = create(&shown);
        let ok = made.is_ok();
        let _ = tell.send(made);
        if !ok {
            return;
        }
        // SAFETY: as the module says.
        unsafe {
            let mut m: MSG = std::mem::zeroed();
            while GetMessageW(&raw mut m, 0, 0, 0) > 0 {
                TranslateMessage(&raw const m);
                DispatchMessageW(&raw const m);
            }
        }
        let l = shown.look.borrow();
        output::say(format_args!(
            "galavm: window: {}; a picture was read from the screen in {}, painted in {}",
            l.answers, l.read, l.painted
        ));
        output::say(format_args!(
            "galavm: window closed, the machine ends: {} s, {} looks at the screen, {} with changes, {} pixels painted; input: {}",
            began.elapsed().as_secs(),
            l.looks,
            l.read.count(),
            l.pixels,
            shown.input.summary()
        ));
        output::flush();
        std::process::exit(0);
    };
    std::thread::Builder::new()
        .name("window".into())
        .spawn(run)
        .map_err(|e| format!("starting the window's thread: {e}"))?;
    told.recv().map_err(|_| "the window's thread ended".to_string())?
}

fn last_error(what: &str) -> String {
    format!("{what}: {}", std::io::Error::last_os_error())
}

fn create(shown: &Shown) -> Result<(), String> {
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let (class, title) = (wide("galavm"), wide("gala"));
    let mode = shown.screen.mode();
    // SAFETY: as the module says; `shown` outlives the window (`open`).
    unsafe {
        // The guest's pixels are the monitor's, not stretched by its scale.
        SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
        let instance = GetModuleHandleW(std::ptr::null());
        let mut c: WNDCLASSW = std::mem::zeroed();
        c.lpfnWndProc = Some(procedure);
        c.hInstance = instance;
        c.hCursor = LoadCursorW(0, IDC_ARROW);
        c.lpszClassName = class.as_ptr();
        if RegisterClassW(&raw const c) == 0 {
            return Err(last_error("RegisterClassW"));
        }
        let mut r = RECT { left: 0, top: 0, right: mode.width as i32, bottom: mode.height as i32 };
        AdjustWindowRectEx(&raw mut r, STYLE, 0, 0);
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            STYLE,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            r.right - r.left,
            r.bottom - r.top,
            0,
            0,
            instance,
            std::ptr::null(),
        );
        if hwnd == 0 {
            return Err(last_error("CreateWindowExW"));
        }
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, (&raw const *shown) as isize);
        // The frame is made for the monitor's scale, known only now.
        let dpi = windows_sys::Win32::UI::HiDpi::GetDpiForWindow(hwnd);
        let mut r = RECT { left: 0, top: 0, right: mode.width as i32, bottom: mode.height as i32 };
        windows_sys::Win32::UI::HiDpi::AdjustWindowRectExForDpi(&raw mut r, STYLE, 0, 0, dpi);
        let (w, h) = (r.right - r.left, r.bottom - r.top);
        SetWindowPos(hwnd, 0, 0, 0, w, h, SWP_NOMOVE | SWP_NOZORDER);
        ShowWindow(hwnd, SW_SHOW);
        let asked = shown.asked.clone();
        let ask = move || {
            let pace = Pace::default();
            // Until the window is gone.
            while asked.swap(true, Ordering::AcqRel) || PostMessageW(hwnd, LOOK, 0, 0) != 0 {
                pace.rest();
            }
        };
        std::thread::Builder::new()
            .name("window looks".into())
            .spawn(ask)
            .map_err(|e| format!("starting the thread that paces the window: {e}"))?;
    }
    output::say(format_args!("galavm: window: {}x{}", mode.width, mode.height));
    Ok(())
}

impl Shown {
    /// Brings the picture up to date and has what changed painted.
    fn look(&self, hwnd: HWND) {
        let mut l = self.look.borrow_mut();
        if !l.pace.due() {
            self.asked.store(false, Ordering::Release);
            return;
        }
        let looked = Instant::now();
        let update = match self.screen.update(&mut l.viewer) {
            Ok(u) => u,
            Err(e) => {
                // `asked` stays set, so this is the last look.
                output::say(format_args!("galavm: window: the screen is no longer followed: {e}"));
                return;
            }
        };
        l.looks += 1;
        let began = Instant::now();
        let changed = !update.rects.is_empty();
        let asked = l.answers.looked(began, changed);
        if changed {
            l.read.add(began - looked);
            l.pace.show();
        }
        for r in &update.rects {
            l.pixels += u64::from(r.width) * u64::from(r.height);
            let (left, top) = (r.x as i32, r.y as i32);
            let area =
                RECT { left, top, right: left + r.width as i32, bottom: top + r.height as i32 };
            // SAFETY: as the module says.
            unsafe { InvalidateRect(hwnd, &raw const area, 0) };
        }
        drop(l);
        // Now, not once the input is read. Nothing invalid, nothing done.
        // SAFETY: as the module says.
        unsafe { UpdateWindow(hwnd) };
        if changed {
            let mut l = self.look.borrow_mut();
            l.painted.add(began.elapsed());
            if let Some(asked) = asked {
                l.answers.left.add(asked.elapsed());
            }
        }
        self.asked.store(false, Ordering::Release);
    }

    /// Paints the picture; Windows clips it to what is invalid.
    fn paint(&self, hwnd: HWND) {
        let mode = self.screen.mode();
        let l = self.look.borrow();
        // SAFETY: as the module says; the picture is `width * height`
        // pixels, which the header describes (top-down, 32 bits).
        unsafe {
            let mut p: PAINTSTRUCT = std::mem::zeroed();
            let dc = BeginPaint(hwnd, &raw mut p);
            let mut info: BITMAPINFO = std::mem::zeroed();
            info.bmiHeader.biSize = size_of::<BITMAPINFOHEADER>() as u32;
            info.bmiHeader.biWidth = mode.width as i32;
            info.bmiHeader.biHeight = -(mode.height as i32);
            info.bmiHeader.biPlanes = 1;
            info.bmiHeader.biBitCount = 32;
            info.bmiHeader.biCompression = BI_RGB;
            SetDIBitsToDevice(
                dc,
                0,
                0,
                mode.width,
                mode.height,
                0,
                0,
                0,
                mode.height,
                l.viewer.picture.as_ptr().cast(),
                &raw const info,
                DIB_RGB_COLORS,
            );
            EndPaint(hwnd, &raw const p);
        }
    }

    /// A key message: its scan code is set 1's already.
    fn key(&self, vk: u16, lp: LPARAM) {
        let (scan, extended) = ((lp >> 16) as u8, lp & (1 << 24) != 0);
        let down = lp & (1 << 31) == 0;
        let (scan, extended) = match vk {
            // The right Shift says it is extended, and is not; Num Lock
            // says so too, to be told from Pause.
            VK_SHIFT | VK_NUMLOCK => (scan, false),
            // Pause is an E1 sequence gala does not read.
            VK_PAUSE => return,
            _ => (scan, extended),
        };
        // 0: made by a program (SendInput with no scan code).
        if (1..0x80).contains(&scan) {
            self.look.borrow_mut().answers.asked(Instant::now());
            self.input.key(scan, extended, down);
        }
    }

    fn mouse(&self, hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) {
        let entered = {
            let mut l = self.look.borrow_mut();
            let now = Instant::now();
            if msg == WM_MOUSEMOVE {
                l.answers.moved(now)
            } else {
                l.answers.asked(now)
            }
            !std::mem::replace(&mut l.inside, true)
        };
        if entered {
            self.input.lose_pointer();
            // SAFETY: as the module says.
            unsafe {
                let mut t = TRACKMOUSEEVENT {
                    cbSize: size_of::<TRACKMOUSEEVENT>() as u32,
                    dwFlags: TME_LEAVE,
                    hwndTrack: hwnd,
                    dwHoverTime: 0,
                };
                TrackMouseEvent(&raw mut t);
            }
        }
        self.input.point_at(i32::from(lp as i16), i32::from((lp >> 16) as i16));
        let (button, down) = match msg {
            WM_LBUTTONDOWN => (input::LEFT, true),
            WM_LBUTTONUP => (input::LEFT, false),
            WM_RBUTTONDOWN => (input::RIGHT, true),
            WM_RBUTTONUP => (input::RIGHT, false),
            WM_MBUTTONDOWN => (input::MIDDLE, true),
            WM_MBUTTONUP => (input::MIDDLE, false),
            _ => return,
        };
        self.input.button(button, down);
        // A drag goes on outside the window until every button is up
        // (MK_LBUTTON, MK_RBUTTON, MK_MBUTTON).
        // SAFETY: as the module says.
        unsafe {
            if down {
                SetCapture(hwnd);
            } else if wp & 0x13 == 0 {
                ReleaseCapture();
            }
        }
    }

    fn wheel(&self, wp: WPARAM) {
        let mut l = self.look.borrow_mut();
        l.wheel += i32::from((wp >> 16) as i16);
        let notches = l.wheel / WHEEL_DELTA as i32;
        l.wheel -= notches * WHEEL_DELTA as i32;
        if notches != 0 {
            self.input.mouse(0, 0, notches);
        }
    }
}

unsafe extern "system" fn procedure(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    // SAFETY: null, or the `Shown` `create` stored, which outlives the
    // window; only this thread uses it, and only through shared references
    // (a call here may send this window another message).
    let shown = unsafe { (GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const Shown).as_ref() };
    match (msg, shown) {
        (LOOK, Some(s)) => s.look(hwnd),
        (WM_PAINT, Some(s)) => s.paint(hwnd),
        (WM_KEYDOWN | WM_KEYUP | WM_SYSKEYDOWN | WM_SYSKEYUP, Some(s)) => s.key(wp as u16, lp),
        // The menu Alt and a letter would open.
        (WM_SYSCHAR, _) => {}
        (WM_MOUSEMOVE..=WM_MBUTTONDBLCLK, Some(s)) => s.mouse(hwnd, msg, wp, lp),
        (WM_MOUSEWHEEL, Some(s)) => s.wheel(wp),
        (WM_MOUSELEAVE, Some(s)) => s.look.borrow_mut().inside = false,
        (WM_KILLFOCUS, Some(s)) => s.input.release_all(),
        // Over the picture the guest's pointer is the pointer.
        (WM_SETCURSOR, Some(_)) if lp as u32 & 0xffff == HTCLIENT => {
            // SAFETY: as the module says.
            unsafe { SetCursor(0) };
            return 1;
        }
        // Every pixel is the picture's: nothing to erase.
        (WM_ERASEBKGND, _) => return 1,
        // SAFETY: as the module says.
        (WM_DESTROY, _) => unsafe { PostQuitMessage(0) },
        // SAFETY: as the module says.
        _ => return unsafe { DefWindowProcW(hwnd, msg, wp, lp) },
    }
    0
}
