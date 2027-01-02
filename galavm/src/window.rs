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
//! Windows'. The guest's pointer follows the host's, which looks like the
//! guest's over the picture while it is what moves it, and is hidden while
//! somebody else does and the guest's is in the picture (`pointer`).
//! Nothing is captured but while a button is held.
//!
//! Windows does not say of every key that it was let go: with both Shifts
//! down it tells of the last one only, and a program's hook may keep a
//! release to itself. So for the keys that change what others mean the
//! keyboard itself is asked whether they are still down.
//!
//! The title says how many people elsewhere see the machine too.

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
    GetAsyncKeyState, ReleaseCapture, SetCapture, TME_LEAVE, TRACKMOUSEEVENT, TrackMouseEvent,
    VK_LCONTROL, VK_LMENU, VK_LSHIFT, VK_LWIN, VK_NUMLOCK, VK_PAUSE, VK_RCONTROL, VK_RMENU,
    VK_RSHIFT, VK_RWIN, VK_SHIFT,
};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

use crate::input::{self, Input};
use crate::output;
use crate::pointer::Shape;
use crate::screen::{Pace, Screen, Viewer};
use crate::times::{Answers, Times};

/// Posted to the window: look at the screen.
const LOOK: u32 = WM_APP;
const STYLE: WINDOW_STYLE = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;

/// The keys that change what others mean: as Windows calls them, and their
/// scan codes.
const MODIFIERS: [(u16, u8, bool); 8] = [
    (VK_LSHIFT, 0x2a, false),
    (VK_RSHIFT, 0x36, false),
    (VK_LCONTROL, 0x1d, false),
    (VK_RCONTROL, 0x1d, true),
    (VK_LMENU, 0x38, false),
    (VK_RMENU, 0x38, true),
    (VK_LWIN, 0x5b, true),
    (VK_RWIN, 0x5c, true),
];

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
    /// Who the host's pointer is, as `Input` knows it.
    hand: u32,
    /// The guest's pointer as Windows' own, and the shape it was made of.
    cursor: Option<(Arc<Shape>, HCURSOR)>,
    /// Which of `MODIFIERS` this window holds down in the machine.
    held: [bool; 8],
    /// Parts of a wheel notch not sent yet (WHEEL_DELTA a notch).
    wheel: i32,
    looks: u64,
    answers: Answers,
    /// What each picture took: to find in the guest's memory, to paint.
    read: Times,
    painted: Times,
    pixels: u64,
    /// The people elsewhere the title speaks of.
    remotes: u32,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn title(remotes: u32) -> String {
    match remotes {
        0 => "gala".into(),
        1 => "gala - 1 remote user".into(),
        n => format!("gala - {n} remote users"),
    }
}

/// Opens the window; returns once it is on the desktop, or why it is not.
pub fn open(screen: Arc<Screen>, input: Arc<Input>) -> Result<(), String> {
    let (tell, told) = mpsc::channel();
    let run = move || {
        let shown = Box::new(Shown::new(screen, input));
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
    let (class, title) = (wide("galavm"), wide(&title(0)));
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

/// `shape` as a pointer of Windows'; 0: it cannot be made.
fn cursor_of(shape: &Shape) -> HCURSOR {
    let (w, h) = (shape.width as i32, shape.height as i32);
    // Rows of whole 16-bit words, 1 where there is nothing.
    let mask: Vec<u8> = shape
        .pixels
        .chunks(shape.width as usize)
        .flat_map(|row| {
            let mut bits = vec![0xffu8; row.len().div_ceil(16) * 2];
            for (x, _) in row.iter().enumerate().filter(|(_, p)| **p >> 24 != 0) {
                bits[x / 8] &= !(0x80 >> (x % 8));
            }
            bits
        })
        .collect();
    // SAFETY: as the module says; CreateBitmap copies the pixels, and the
    // cursor has copies of the bitmaps.
    unsafe {
        let info = ICONINFO {
            fIcon: 0,
            xHotspot: shape.hot.0,
            yHotspot: shape.hot.1,
            hbmMask: CreateBitmap(w, h, 1, 1, mask.as_ptr().cast()),
            hbmColor: CreateBitmap(w, h, 1, 32, shape.pixels.as_ptr().cast()),
        };
        let cursor = CreateIconIndirect(&raw const info);
        if cursor == 0 {
            output::say(format_args!("galavm: window: {}", last_error("CreateIconIndirect")));
        }
        DeleteObject(info.hbmMask);
        DeleteObject(info.hbmColor);
        cursor
    }
}

impl Look {
    /// The pointer to show over the picture: the guest's, as Windows' own,
    /// while the guest's is where the host's is; else none (0).
    fn cursor(&mut self, screen: &Screen, input: &Input) -> HCURSOR {
        let Some((shape, ..)) = input.holds(self.hand).then(|| screen.pointer()).flatten() else {
            return 0;
        };
        match &self.cursor {
            Some((of, cursor)) if *of == shape => *cursor,
            _ => {
                let cursor = cursor_of(&shape);
                if let Some((_, old)) = self.cursor.replace((shape, cursor)) {
                    // SAFETY: as the module says; made by `cursor_of`, and
                    // shown no more.
                    unsafe {
                        if GetCursor() == old {
                            SetCursor(cursor);
                        }
                        DestroyCursor(old);
                    }
                }
                cursor
            }
        }
    }
}

impl Shown {
    fn new(screen: Arc<Screen>, input: Arc<Input>) -> Shown {
        let viewer = screen.viewer();
        let look = Look {
            viewer,
            pace: Pace::default(),
            inside: false,
            hand: input.somebody(),
            cursor: None,
            held: [false; 8],
            wheel: 0,
            looks: 0,
            answers: Answers::default(),
            read: Times::default(),
            painted: Times::default(),
            pixels: 0,
            remotes: 0,
        };
        let asked = Arc::new(AtomicBool::new(false));
        Shown { screen, input, look: RefCell::new(look), asked }
    }

    /// Lets go of the modifiers that are up. Not while a key waits to be
    /// told: it may have been pressed while they were down.
    fn let_go(&self) {
        // SAFETY: as the module says.
        let waits = unsafe { GetQueueStatus(QS_KEY) } >> 16 & QS_KEY != 0;
        if !waits {
            // SAFETY: as the module says. Negative: the key is down.
            self.let_go_of(|vk| unsafe { GetAsyncKeyState(i32::from(vk)) } >= 0);
        }
    }

    fn let_go_of(&self, up: impl Fn(u16) -> bool) {
        let mut l = self.look.borrow_mut();
        for (held, (vk, scan, extended)) in l.held.iter_mut().zip(MODIFIERS) {
            if *held && up(vk) {
                *held = false;
                self.input.key(scan, extended, false);
                output::say(format_args!(
                    "galavm: window: key {scan:#04x} (extended: {extended}) was let go and Windows did not say so"
                ));
            }
        }
    }

    /// Keeps the title true.
    fn entitle(&self, hwnd: HWND) {
        let now = self.screen.remotes();
        // Given back before the call, which sends this window messages.
        if std::mem::replace(&mut self.look.borrow_mut().remotes, now) != now {
            // SAFETY: as the module says.
            unsafe { SetWindowTextW(hwnd, wide(&title(now)).as_ptr()) };
        }
    }

    /// Brings the picture up to date and has what changed painted.
    fn look(&self, hwnd: HWND) {
        self.entitle(hwnd);
        self.let_go();
        let mut l = self.look.borrow_mut();
        if !l.pace.due() {
            self.asked.store(false, Ordering::Release);
            return;
        }
        // Somebody else may have moved the pointer, or the guest itself.
        let own = l.cursor(&self.screen, &self.input);
        if (own != 0) != l.viewer.own_pointer {
            l.viewer.own_pointer = own != 0;
            if l.inside {
                // SAFETY: as the module says.
                unsafe { SetCursor(own) };
            }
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
            l.pace.show(looked);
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
            let this = |m: &(u16, u8, bool)| (m.1, m.2) == (scan, extended);
            if let Some(i) = MODIFIERS.iter().position(this) {
                self.look.borrow_mut().held[i] = down;
            }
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
        let hand = self.look.borrow().hand;
        self.input.point_at(hand, i32::from(lp as i16), i32::from((lp >> 16) as i16));
        if entered {
            // WM_SETCURSOR came before the guest's pointer was here.
            let cursor = self.look.borrow_mut().cursor(&self.screen, &self.input);
            // SAFETY: as the module says.
            unsafe { SetCursor(cursor) };
        }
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
        (WM_KILLFOCUS, Some(s)) => {
            s.look.borrow_mut().held = [false; 8];
            s.input.release_all();
        }
        (WM_SETCURSOR, Some(s)) if lp as u32 & 0xffff == HTCLIENT => {
            let cursor = s.look.borrow_mut().cursor(&s.screen, &s.input);
            // SAFETY: as the module says.
            unsafe { SetCursor(cursor) };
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screen::Mode;

    /// The shape as Windows draws it: over white, the same pixels as in a
    /// picture (`pointer::over`).
    #[test]
    fn a_shape_becomes_windows_pointer() {
        let (width, height) = (14u32, 21u32);
        let pixel = |i: u32| match i % 5 {
            0 => 0xff10_1010,
            1 => 0xff12_3456,
            2 => 70 << 24,
            _ => 0,
        };
        let pixels = (0..width * height).map(pixel).collect();
        let shape = Shape { width, height, hot: (3, 4), pixels };
        let cursor = cursor_of(&shape);
        assert_ne!(cursor, 0);
        // SAFETY: as the module says; a memory bitmap of this test's own.
        unsafe {
            let mut info: ICONINFO = std::mem::zeroed();
            assert_ne!(GetIconInfo(cursor, &raw mut info), 0);
            assert_eq!((info.fIcon, info.xHotspot, info.yHotspot), (0, 3, 4));
            DeleteObject(info.hbmMask);
            DeleteObject(info.hbmColor);
            let dc = CreateCompatibleDC(0);
            let mut head: BITMAPINFO = std::mem::zeroed();
            head.bmiHeader.biSize = size_of::<BITMAPINFOHEADER>() as u32;
            (head.bmiHeader.biWidth, head.bmiHeader.biHeight) = (width as i32, -(height as i32));
            (head.bmiHeader.biPlanes, head.bmiHeader.biBitCount) = (1, 32);
            let mut bits = std::ptr::null_mut();
            let bitmap = CreateDIBSection(dc, &raw const head, DIB_RGB_COLORS, &raw mut bits, 0, 0);
            assert!(bitmap != 0 && !bits.is_null());
            let old = SelectObject(dc, bitmap);
            let drawn = std::slice::from_raw_parts_mut(bits.cast::<u32>(), shape.pixels.len());
            drawn.fill(0x00ff_ffff);
            assert_ne!(DrawIconEx(dc, 0, 0, cursor, 0, 0, 0, 0, DI_NORMAL), 0);
            GdiFlush();
            for (i, (got, p)) in drawn.iter().zip(&shape.pixels).enumerate() {
                let want = crate::pointer::over(0xff_ffff, *p);
                let near = |shift: u32| (got >> shift & 0xff).abs_diff(want >> shift & 0xff) <= 1;
                assert!(near(0) && near(8) && near(16), "{i}: {got:#x}, not {want:#x}");
            }
            SelectObject(dc, old);
            DeleteObject(bitmap);
            DeleteDC(dc);
            DestroyCursor(cursor);
        }
    }

    /// A window nobody sees, with what it does to the machine.
    fn with(f: impl Fn(HWND, &Shown, &dyn Fn() -> Vec<u8>)) {
        let mode = Mode { width: 320, height: 320 };
        let screen = Screen::new(mode, Box::new(vec![0u8; mode.bytes() as usize])).unwrap();
        let (screen, input) = (Arc::new(screen), Arc::new(Input::new(mode)));
        // The guest turns the keyboard and the wheel mouse on.
        input.write(0xf4);
        for b in [0xf3, 200, 0xf3, 100, 0xf3, 80, 0xf2, 0xf4] {
            input.command(0xd4);
            input.write(b);
        }
        let read = || {
            let mut all = Vec::new();
            while input.status() & 1 != 0 {
                all.push(input.data());
            }
            all
        };
        read();
        let shown = Shown::new(screen, input.clone());
        // SAFETY: as the module says; `shown` outlives the window.
        unsafe {
            let class = wide("STATIC");
            let hwnd = CreateWindowExW(
                0,
                class.as_ptr(),
                class.as_ptr(),
                0,
                0,
                0,
                9,
                9,
                0,
                0,
                0,
                std::ptr::null(),
            );
            assert!(hwnd != 0);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, (&raw const shown) as isize);
            SetWindowLongPtrW(hwnd, GWLP_WNDPROC, procedure as *const () as isize);
            f(hwnd, &shown, &read);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            DestroyWindow(hwnd);
        }
    }

    #[test]
    fn the_wheel() {
        with(|hwnd, _, read| {
            // SAFETY: as the module says.
            let turn = |by: i16| unsafe {
                SendMessageW(hwnd, WM_MOUSEWHEEL, usize::from(by as u16) << 16, 0);
            };
            turn(120);
            assert_eq!(read(), [8, 0, 0, 0xff]);
            turn(-240);
            assert_eq!(read(), [8, 0, 0, 2]);
            // A touchpad's, in parts.
            (0..3).for_each(|_| turn(-40));
            assert_eq!(read(), [8, 0, 0, 1]);
        });
    }

    #[test]
    fn a_shift_windows_does_not_tell_of() {
        with(|hwnd, shown, read| {
            let key = |msg, scan: isize, up: isize| {
                // SAFETY: as the module says.
                unsafe {
                    SendMessageW(hwnd, msg, usize::from(VK_SHIFT), scan << 16 | up << 30 | 1)
                };
            };
            // Both down; only the right one's release is told of.
            key(WM_KEYDOWN, 0x2a, 0);
            key(WM_KEYDOWN, 0x36, 0);
            key(WM_KEYUP, 0x36, 3);
            assert_eq!(read(), [0x2a, 0x36, 0xb6]);
            shown.let_go_of(|_| false);
            assert_eq!(read(), [], "still down");
            shown.let_go_of(|vk| vk == VK_LSHIFT);
            assert_eq!(read(), [0xaa]);
            shown.let_go_of(|_| true);
            assert_eq!(read(), [], "once");
            // What another person holds is theirs.
            shown.input.key(0x2a, false, true);
            shown.let_go_of(|_| true);
            assert_eq!(read(), [0x2a]);
        });
    }

    #[test]
    fn titles() {
        let all = [0, 1, 2].map(super::title);
        assert_eq!(all, ["gala", "gala - 1 remote user", "gala - 2 remote users"]);
    }
}
