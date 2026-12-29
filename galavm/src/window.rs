//! The machine's screen in a window on Windows. A thread of its own looks
//! at the screen 60 times a second; what changed (`screen::Viewer`) is all
//! that is painted, so a static screen paints nothing. Closing the window
//! ends the machine, as pulling a PC's plug does: nothing in it is saved
//! (it has no disk yet).

// SAFETY (every block below): Win32 calls of Microsoft's documentation, on
// the thread that made the window, with structures that outlive the call.

use std::sync::{Arc, mpsc};

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::*;
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::UI::HiDpi::{
    DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, SetThreadDpiAwarenessContext,
};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use crate::screen::{Screen, Viewer};

/// Milliseconds between two looks at the screen (60 a second).
const LOOK_MS: u32 = 16;
const STYLE: WINDOW_STYLE = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;

struct Shown {
    screen: Arc<Screen>,
    viewer: Viewer,
    looks: u64,
    changed: u64,
    pixels: u64,
}

/// Opens the window; returns once it is on the desktop, or why it is not.
pub fn open(screen: Arc<Screen>) -> Result<(), String> {
    let (tell, told) = mpsc::channel();
    let run = move || {
        let viewer = screen.viewer();
        let mut shown = Box::new(Shown { screen, viewer, looks: 0, changed: 0, pixels: 0 });
        let made = create(&mut shown);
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
        println!(
            "galavm: window closed, the machine ends: {} looks at the screen, {} with changes, {} pixels painted",
            shown.looks, shown.changed, shown.pixels
        );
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

fn create(shown: &mut Shown) -> Result<(), String> {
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
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, (&raw mut *shown) as isize);
        // The frame is made for the monitor's scale, known only now.
        let dpi = windows_sys::Win32::UI::HiDpi::GetDpiForWindow(hwnd);
        let mut r = RECT { left: 0, top: 0, right: mode.width as i32, bottom: mode.height as i32 };
        windows_sys::Win32::UI::HiDpi::AdjustWindowRectExForDpi(&raw mut r, STYLE, 0, 0, dpi);
        let (w, h) = (r.right - r.left, r.bottom - r.top);
        SetWindowPos(hwnd, 0, 0, 0, w, h, SWP_NOMOVE | SWP_NOZORDER);
        if SetTimer(hwnd, 1, LOOK_MS, None) == 0 {
            return Err(last_error("SetTimer"));
        }
        ShowWindow(hwnd, SW_SHOW);
    }
    println!("galavm: window: {}x{}", mode.width, mode.height);
    Ok(())
}

impl Shown {
    /// Brings the picture up to date and has what changed painted.
    fn look(&mut self, hwnd: HWND) {
        let update = match self.screen.update(&mut self.viewer) {
            Ok(u) => u,
            Err(e) => {
                println!("galavm: window: the screen is no longer followed: {e}");
                // SAFETY: as the module says.
                unsafe { KillTimer(hwnd, 1) };
                return;
            }
        };
        self.looks += 1;
        self.changed += u64::from(!update.rects.is_empty());
        for r in &update.rects {
            self.pixels += u64::from(r.width) * u64::from(r.height);
            let (left, top) = (r.x as i32, r.y as i32);
            let area =
                RECT { left, top, right: left + r.width as i32, bottom: top + r.height as i32 };
            // SAFETY: as the module says.
            unsafe { InvalidateRect(hwnd, &raw const area, 0) };
        }
    }

    /// Paints the picture; Windows clips it to what is invalid.
    fn paint(&self, hwnd: HWND) {
        let mode = self.screen.mode();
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
                self.viewer.picture.as_ptr().cast(),
                &raw const info,
                DIB_RGB_COLORS,
            );
            EndPaint(hwnd, &raw const p);
        }
    }
}

unsafe extern "system" fn procedure(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    // SAFETY: null, or the `Shown` `create` stored, which outlives the
    // window; only this thread uses it, one message at a time (nothing
    // called while it is borrowed sends this window a message).
    let shown = unsafe { (GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut Shown).as_mut() };
    match (msg, shown) {
        (WM_TIMER, Some(s)) => s.look(hwnd),
        (WM_PAINT, Some(s)) => s.paint(hwnd),
        // Every pixel is the picture's: nothing to erase.
        (WM_ERASEBKGND, _) => return 1,
        // SAFETY: as the module says.
        (WM_DESTROY, _) => unsafe { PostQuitMessage(0) },
        // SAFETY: as the module says.
        _ => return unsafe { DefWindowProcW(hwnd, msg, wp, lp) },
    }
    0
}
