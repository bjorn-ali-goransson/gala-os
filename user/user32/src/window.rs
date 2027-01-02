//! Windows, classes and message queues (the window manager's first
//! milestone). Top-level windows are the desktop's (the kernel draws their
//! frame and composites them: GalaWindow* services); their client area is
//! a pixel buffer here, which gdi32 draws into (GalaCreateSurfaceDC) and
//! EndPaint/ReleaseDC present. One message queue holds every thread's
//! posted messages (each tagged with its thread); GetMessage takes the
//! calling thread's, else makes WM_PAINT for one of its invalid windows,
//! else waits on the queue's event. SendMessage calls the window
//! procedure directly. Metrics: the desktop's frame is BORDER and
//! CAPTION here and in kernel/src/nt/desktop.rs; GetSystemMetrics
//! answers from them (ARCHITECTURE "Window, Transform and title
//! bars").

use core::cell::UnsafeCell;
use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

pub(crate) type Handle = *mut c_void;
pub(crate) type Hwnd = usize;
pub type WndProc = extern "system" fn(Hwnd, u32, usize, isize) -> isize;

#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GalaWindowCreate(
        x: i32,
        y: i32,
        w: u32,
        h: u32,
        title: *const u16,
        len: usize,
        id: *mut u32,
        style: u32,
    ) -> u32;
    fn GalaWindowShow(id: u32, show: u8) -> u32;
    fn GalaWindowDrag(id: u32) -> u32;
    fn GalaWindowBlend(id: u32, flags: u32, opacity: u32, key: u32) -> u32;
    fn GalaWindowResize(id: u32, edges: u32) -> u32;
    fn GalaWindowPresent(
        id: u32,
        x: i32,
        y: i32,
        w: u32,
        h: u32,
        pixels: *const u32,
        stride: usize,
    ) -> u32;
    fn GalaWindowDestroy(id: u32) -> u32;
    fn GalaWindowListen(event: Handle) -> u32;
    fn GalaWindowInput(records: *mut u8, max: u32, count: *mut u32) -> u32;
    pub(crate) fn GalaWindowCapture(id: u32) -> u32;
    fn GalaWindowSetIcon(id: u32, pixels: *const u32, size: usize) -> u32;
    fn GalaRecordMissing(name: *const u8, length: usize, what: u32, detail: u64) -> u32;
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GetCurrentThreadId() -> u32;
    fn CreateEventW(sa: *const c_void, manual: i32, initial: i32, name: *const u16) -> Handle;
    fn SetEvent(h: Handle) -> i32;
    fn WaitForMultipleObjects(count: u32, handles: *const Handle, all: i32, ms: u32) -> u32;
    fn LoadLibraryW(name: *const u16) -> Handle;
    fn GetProcAddress(module: Handle, name: *const u8) -> *const c_void;
    fn GetTickCount() -> u32;
    fn SetLastError(code: u32);
    fn GetProcessHeap() -> usize;
    fn HeapAlloc(heap: usize, flags: u32, size: usize) -> *mut u8;
    fn HeapReAlloc(heap: usize, flags: u32, p: *mut u8, size: usize) -> *mut u8;
}

pub const BORDER: i32 = 1;
pub const CAPTION: i32 = 32;
/// The width of a caption button (SM_CXSIZE).
const CAPTION_BUTTON: i32 = 46;
/// A menu bar's height (SM_CYMENU).
pub const MENU_BAR: i32 = 20;
/// The size of a menu item's check mark (SM_CXMENUCHECK, SM_CYMENUCHECK).
const MENU_CHECK: i32 = 15;
/// The first application atom. Every window class has one, which is
/// what bounds a program's classes here as it does on Windows: there
/// are 0x10000 - 0xc000 of them.
const FIRST_ATOM: u16 = 0xc000;
/// As many classes as there are atoms to name them with.
const MAX_CLASSES: usize = 0x1_0000 - FIRST_ATOM as usize;
/// The slots the first registration buys; doubled as they fill.
const FIRST_CLASSES: usize = 32;
pub(crate) const MAX_WINDOWS: usize = 512;
const QUEUE: usize = 256;

const WM_NCCREATE: u32 = 0x0081;
const WM_NCDESTROY: u32 = 0x0082;
const WM_CREATE: u32 = 0x0001;
const WM_DESTROY: u32 = 0x0002;
const WM_PAINT: u32 = 0x000f;
const WM_CLOSE: u32 = 0x0010;
const WM_QUIT: u32 = 0x0012;
pub(crate) const WM_SHOWWINDOW: u32 = 0x0018;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_GETICON: u32 = 0x007f;
/// The desktop's request to move a window (Snap; kernel desktop
/// GALA_WM_PLACE): wParam MAKELONG(left, top), lParam MAKELONG(width,
/// height), as WM_MOVE and WM_SIZE (signed positions, so they fit a
/// 32-bit program's WPARAM/LPARAM too).
const GALA_WM_PLACE: u32 = 0x0001_0001;
/// The desktop minimized (wParam 1) or restored (0) the window itself
/// (its caption button, its taskbar button, Win+Down): user32 keeps
/// IsIconic.
const GALA_WM_MINIMIZED: u32 = 0x0001_0002;
/// The screen's DPI changed (the kernel's GALA_WM_DPICHANGED, to a
/// per-monitor-aware window): wParam the new DPI, lParam the old.
const GALA_WM_DPICHANGED: u32 = 0x0001_0013;
/// WM_DPICHANGED.
const WM_DPICHANGED: u32 = 0x02e0;
/// A click activates the top-level window (WA_CLICKACTIVE) on its own
/// thread, before the click itself is dispatched.
const GALA_WM_ACTIVATE: u32 = 0x0001_0003;
/// A left-button press in a window that draws its own frame: its
/// WM_NCHITTEST decides, on its thread, whether it is a caption drag
/// (HTCAPTION) or the click it was (wParam, lParam: the click's).
const GALA_WM_NCDOWN: u32 = 0x0001_0004;
const WM_NCHITTEST: u32 = 0x0084;
const HTCLIENT: isize = 1;
const HTCAPTION: isize = 2;
const WM_ACTIVATE: u32 = 0x0006;
const WM_NCACTIVATE: u32 = 0x0086;
const WA_INACTIVE: usize = 0;
const WA_ACTIVE: usize = 1;
const WA_CLICKACTIVE: usize = 2;
const WM_SETICON: u32 = 0x0080;
const WS_VISIBLE: u32 = 0x1000_0000;
const WS_CHILD: u32 = 0x4000_0000;
const WS_POPUP: u32 = 0x8000_0000;
const WS_CAPTION: u32 = 0x00c0_0000;
const WS_CLIPSIBLINGS: u32 = 0x0400_0000;
const WS_DLGFRAME: u32 = 0x0040_0000;
const WS_THICKFRAME: u32 = 0x0004_0000;
const WS_DISABLED: u32 = 0x0800_0000;
const WS_MAXIMIZE: u32 = 0x0100_0000;
const WS_MINIMIZE: u32 = 0x2000_0000;
const WS_EX_DLGMODALFRAME: u32 = 0x0000_0001;
const WS_EX_WINDOWEDGE: u32 = 0x0000_0100;
const CW_USEDEFAULT: i32 = 0x8000_0000u32 as i32;
const ERROR_INVALID_WINDOW_HANDLE: u32 = 1400;
const ERROR_CLASS_DOES_NOT_EXIST: u32 = 1411;
const ERROR_CLASS_ALREADY_EXISTS: u32 = 1410;
const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
/// HeapAlloc's and HeapReAlloc's flag for zeroed bytes.
const HEAP_ZERO_MEMORY: u32 = 8;

#[derive(Clone, Copy)]
pub(crate) struct Class {
    used: bool,
    pub(crate) atom: u16,
    name: [u16; 64],
    /// The name as registered (GetClassName).
    pub(crate) spelled: [u16; 64],
    pub(crate) proc_: Option<WndProc>,
    background: usize,
    style: u32,
    /// The class's icons (WNDCLASSEX hIcon, hIconSm).
    pub(crate) icon: usize,
    pub(crate) icon_small: usize,
    /// Its windows' extra bytes (cbWndExtra; extra.rs).
    pub(crate) window_extra: u32,
}

#[derive(Clone, Copy)]
pub(crate) struct Window {
    pub(crate) used: bool,
    pub(crate) class: usize,
    pub(crate) proc_: Option<WndProc>,
    /// The desktop's id (0: no screen; nothing is shown).
    pub(crate) desktop: u32,
    pub(crate) x: i32,
    pub(crate) y: i32,
    pub(crate) w: i32,
    pub(crate) h: i32,
    pub(crate) style: u32,
    pub(crate) visible: bool,
    pub(crate) invalid: bool,
    pub(crate) erase: bool,
    pub(crate) thread: u32,
    pub(crate) pixels: *mut u32,
    /// The section the buffer is in (`surface`; top-level windows).
    pub(crate) section: Handle,
    pub(crate) cw: i32,
    pub(crate) ch: i32,
    pub(crate) user_data: isize,
    /// The title (NUL-terminated, truncated to 127 characters).
    pub(crate) title: [u16; 128],
    /// A child window's parent (0: a top-level window). A child's x and y
    /// are relative to the parent's client area and it has no frame (its
    /// client area is the whole window).
    pub(crate) parent: Hwnd,
    /// A child's id (CreateWindowEx's hMenu).
    pub(crate) id: usize,
    pub(crate) ex_style: u32,
    /// Disabled (EnableWindow FALSE, WS_DISABLED). Kept negative so an
    /// unused slot is all zeros (the table goes in .bss, not the DLL).
    pub(crate) disabled: bool,
    /// Z order among siblings: smaller is higher (children are added at
    /// the bottom, top-level windows at the top).
    pub(crate) z: i64,
    pub(crate) instance: usize,
    /// Maximized (SC_MAXIMIZE) and the rectangle SC_RESTORE goes back to.
    pub(crate) zoomed: bool,
    pub(crate) restore: [i32; 4],
    /// A top-level window whose focus is on something that takes typed
    /// text (`tree::note_text_focus`): FLAG_TEXT_FOCUS on its record, for
    /// the desktop's on-screen keyboard.
    pub(crate) text_focus: bool,
    /// Minimized (SC_MINIMIZE, ShowWindow SW_MINIMIZE, or the desktop's
    /// minimize button): IsIconic.
    pub(crate) iconic: bool,
    /// What a minimized window comes back to: maximized
    /// (WPF_RESTORETOMAXIMIZED, GetWindowPlacement's flags). Windows
    /// keeps the two states apart -- while a window is minimized its
    /// style has WS_MINIMIZE and not WS_MAXIMIZE and IsZoomed is false,
    /// and this is what SW_RESTORE brings it back to
    /// (user32_test `style_bits`).
    pub(crate) restore_zoomed: bool,
    /// A frameless desktop popup (a top-level WS_POPUP window without
    /// WS_CAPTION: menus, drop-down lists, tooltips): all client area.
    pub(crate) popup: bool,
    /// The menu bar's height (0: no menu). A top-level window's buffer
    /// holds the bar's rows above the client area's; `pixels` points at
    /// the client area's first row.
    pub(crate) bar: i32,
    /// Its icons (WM_SETICON ICON_BIG, ICON_SMALL; 0: none, the class's).
    pub(crate) icon: usize,
    pub(crate) icon_small: usize,
    /// A top-level window's part (client coordinates) drawn since it was
    /// last shown on the desktop (empty: right <= left), and since when
    /// (GetTickCount): see `present`.
    pub(crate) dirty: [i32; 4],
    pub(crate) dirty_at: u32,
    /// A top-level window's owner (0: none): the top-level window of
    /// CreateWindowEx's hWndParent for a window without WS_CHILD
    /// (GetWindow GW_OWNER).
    pub(crate) owner: Hwnd,
    /// A frame the window's procedure chose (WM_NCCALCSIZE): the left,
    /// right and bottom border and the height above the client area.
    /// The desktop then shows a frameless window over the client area
    /// and the program draws its own frame (Chromium); None: gala's frame.
    pub(crate) custom: Option<(i32, i32)>,
    /// SetLayeredWindowAttributes' colour key, alpha and LWA_* flags (a
    /// WS_EX_LAYERED window that was given them).
    pub(crate) layered: Option<(u32, u8, u32)>,
    /// UpdateLayeredWindow gave it its picture, at this opacity.
    pub(crate) carried: Option<u8>,
    /// A top-level window made with WS_EX_NOREDIRECTIONBITMAP: it has no
    /// picture of its own, so nothing it paints shows, only its
    /// composition layers and what is behind them. Until a swap chain
    /// draws in it (`claim`).
    pub(crate) unredirected: bool,
    /// The owned popup activated last (GetLastActivePopup).
    pub(crate) last_popup: Hwnd,
    /// A message-only window: HWND_MESSAGE was its parent.
    pub(crate) message: bool,
    /// Hidden by ShowOwnedPopups(owner, FALSE), shown again by TRUE.
    pub(crate) hidden_with_owner: bool,
    /// The class's extra bytes for this window (extra.rs; null for none).
    pub(crate) extra: *mut u8,
    pub(crate) extra_len: u32,
    /// SetWindowContextHelpId's id (0: none).
    pub(crate) help_id: u32,
    /// Being printed: PrintWindow has asked the window to paint and has
    /// not had its answer yet (IsWindowRedirectedForPrint). It is the
    /// window's own, not the thread's -- another window of the same
    /// thread reads false while this one is printing -- and
    /// PW_RENDERFULLCONTENT does not set it (user32_test
    /// `print_window`).
    pub(crate) printing: bool,
    /// The DPI hosting behaviour the window's thread had when the window
    /// was made, which it keeps for the rest of its life
    /// (GetWindowDpiHostingBehavior; 0 DPI_HOSTING_BEHAVIOR_DEFAULT, 1
    /// MIXED).
    pub(crate) dpi_hosting: i32,
    /// The DPI awareness context its thread had when it was made, which
    /// it keeps for life (GetWindowDpiAwarenessContext): the DPI it is
    /// drawn at and told (`dpi::dpi_of`), and whether the desktop
    /// stretches it.
    pub(crate) dpi_context: isize,
}

/// WM_NCCALCSIZE.
pub(crate) const WM_NCCALCSIZE: u32 = 0x0083;

/// NCCALCSIZE_PARAMS: three rectangles, then the WINDOWPOS.
#[repr(C)]
struct NcCalcSizeParams {
    rects: [[i32; 4]; 3],
    pos: *mut c_void,
}

/// Asks top-level window `hwnd`'s procedure for its client area within
/// its rectangle (WM_NCCALCSIZE; wParam TRUE when the frame changed:
/// SetWindowPos's SWP_FRAMECHANGED) and takes its frame: gala's
/// (DefWindowProc's answer) or the program's own (`custom`).
pub(crate) fn calc_frame(hwnd: Hwnd, changed: bool) {
    let Some(i) = index_of(hwnd) else { return };
    let w = with(|s| s.windows[i]);
    if !w.used || w.parent != 0 || (w.popup && w.custom.is_none()) {
        return;
    }
    let rect = [w.x, w.y, w.x + w.w, w.y + w.h];
    let mut params = NcCalcSizeParams { rects: [rect; 3], pos: core::ptr::null_mut() };
    SendMessageW(hwnd, WM_NCCALCSIZE, usize::from(changed), (&raw mut params) as isize);
    let [l, t, r, b] = params.rects[0];
    let insets = (l - w.x, t - w.y, w.x + w.w - r, w.y + w.h - b);
    let custom = if insets == (BORDER, BORDER + CAPTION + w.bar, BORDER, BORDER) {
        None
    } else {
        if insets.0 != insets.2 || insets.0 != insets.3 || w.bar != 0 {
            // gala's frames have equal sides and bottom; a menu bar is
            // gala's to draw.
            unsupported(b"user32.dll!WM_NCCALCSIZE(uneven frame or menu bar)", 0);
        }
        Some((insets.0.clamp(0, w.w / 2), insets.1.clamp(0, w.h)))
    };
    if custom != w.custom {
        set_frame(i, custom);
    }
}

/// Where top-level window `w` at (x, y), w x h is on the desktop: its
/// rectangle, or its client area's for a frame of its own. Either way at
/// least the size that leaves a pixel of client area, the extent every
/// window's buffer has here (`buffer_size`), so that the desktop's window
/// and this one's buffer hold the same pixels -- a window smaller than
/// its own frame (Office makes one) has no client area at all, keeps the
/// size it reports and is drawn at this one.
pub(crate) fn desktop_rect(w: &Window, x: i32, y: i32, wd: i32, ht: i32) -> (i32, i32, i32, i32) {
    match w.custom {
        Some((b, t)) => (x + b, y + t, (wd - 2 * b).max(1), (ht - t - b).max(1)),
        None => {
            let (b, top) = frame(w);
            (x, y, wd.max(2 * b + 1), ht.max(top + b + 1))
        }
    }
}

/// Gives window `i` a frame (`calc_frame`): a new client buffer and a
/// desktop window of the right kind (frameless for the program's own
/// frame), shown again if it was.
fn set_frame(i: usize, custom: Option<(i32, i32)>) {
    with(|s| s.windows[i].custom = custom);
    let w = with(|s| s.windows[i]);
    let (b, top) = frame(&w);
    crate::tree::resize_client(i, (w.w - 2 * b).max(0), (w.h - top - b).max(0));
    let w = with(|s| s.windows[i]);
    let len = w.title.iter().position(|&c| c == 0).unwrap_or(0);
    let (x, y, wd, ht) = desktop_rect(&w, w.x, w.y, w.w, w.h);
    let mut id = 0;
    // SAFETY: plain calls on our desktop window and title.
    unsafe {
        if w.desktop != 0 {
            GalaWindowDestroy(w.desktop);
        }
        // The desktop's styles: 1 a popup, 2 an application window that
        // draws its own frame.
        let style = if w.popup {
            1
        } else if w.custom.is_some() {
            2
        } else {
            0
        } | crate::dpi::desktop_style(w.dpi_context);
        let _ = GalaWindowCreate(x, y, wd as u32, ht as u32, w.title.as_ptr(), len, &mut id, style);
    }
    with(|s| s.windows[i].desktop = id);
    blend(i);
    if id != 0 && w.visible {
        // SAFETY: our desktop window.
        unsafe { GalaWindowShow(id, 1) };
    }
    let hwnd = hwnd_of(i);
    crate::foreign::sync(hwnd);
    show_icon(hwnd);
    // The new window has its whole area to paint -- unless its picture is
    // its own (a layered window: see `system_paints`).
    invalidate_moved(hwnd);
}

/// A top-level window's frame: the left, right and bottom border, and the
/// height above the client area (the caption and the menu bar).
pub(crate) fn frame(w: &Window) -> (i32, i32) {
    let (b, top) = desktop_frame(w);
    (b, top + w.bar)
}

/// The frame the desktop draws (the menu bar is in the desktop's client
/// area, drawn by user32).
pub(crate) fn desktop_frame(w: &Window) -> (i32, i32) {
    match w.custom {
        Some(f) => f,
        None if w.popup => (0, 0),
        None => (BORDER, BORDER + CAPTION),
    }
}

/// The start of a top-level window's buffer (the menu bar's first row).
/// WS_EX_LAYERED: the window's picture is not the system's to paint.
pub(crate) const WS_EX_LAYERED: u32 = 0x0008_0000;

/// Tells the desktop how window `i` lies over what is behind it: what
/// its layered attributes or UpdateLayeredWindow's picture say, or that
/// it has no picture of its own (ARCHITECTURE "See-through windows").
pub(crate) fn blend(i: usize) {
    const SEE_THROUGH: u32 = 1;
    const POINTER_THROUGH: u32 = 2;
    const KEY: u32 = 4;
    const LWA_COLORKEY: u32 = 1;
    const LWA_ALPHA: u32 = 2;
    let w = with(|s| s.windows[i]);
    if w.desktop == 0 {
        return;
    }
    let layered = w.ex_style & WS_EX_LAYERED != 0;
    let (flags, opacity, key) = match (w.layered, w.carried) {
        (Some((key, alpha, set)), _) if layered => (
            if set & LWA_COLORKEY != 0 { KEY } else { 0 },
            if set & LWA_ALPHA != 0 { alpha } else { 255 },
            rgb(key),
        ),
        (None, Some(opacity)) if layered => (SEE_THROUGH | POINTER_THROUGH, opacity, 0),
        _ if w.unredirected => (SEE_THROUGH, 255, 0),
        _ => (0, 255, 0),
    };
    // SAFETY: a plain call on our desktop window.
    let status = unsafe { GalaWindowBlend(w.desktop, flags, opacity.into(), key) };
    if status != 0 {
        unsupported(b"user32.dll!window blending (GalaWindowBlend failed)", status.into());
    }
}

/// A COLORREF (0x00BBGGRR) as a pixel (0x00RRGGBB).
pub(crate) fn rgb(c: u32) -> u32 {
    (c & 0xff) << 16 | (c & 0xff00) | (c >> 16) & 0xff
}

/// Something drew on a DC that GetDC gave of window `hwnd` or a child of
/// it: if its top-level window has no picture of its own
/// (`unredirected`), it has one from here on. On Windows GDI drawing in
/// such a window goes nowhere, and a swap chain shows there without GDI;
/// gala's swap chains (Vulkan's and OpenGL's software presenters) draw
/// with GDI on such a DC, and painting, which must not show, comes
/// through BeginPaint.
fn claim(hwnd: Hwnd) {
    let Some(i) = index_of(crate::tree::GetAncestor(hwnd, 2)) else { return };
    if with(|s| core::mem::replace(&mut s.windows[i].unredirected, false)) {
        reached(b"user32.dll!WS_EX_NOREDIRECTIONBITMAP(drawn in through a DC)", hwnd as u64);
        blend(i);
    }
}

/// Whether window `hwnd`'s top-level window has no picture of its own.
fn unredirected(hwnd: Hwnd) -> bool {
    window(crate::tree::GetAncestor(hwnd, 2)).is_some_and(|w| w.unredirected)
}

/// Whether gala paints and erases the window of its own accord.
///
/// A WS_EX_LAYERED window that SetLayeredWindowAttributes has not claimed
/// is painted by nothing the system does on its own: measured on Windows
/// (a C program over the system user32.dll), showing one sends it no
/// WM_PAINT, WM_ERASEBKGND or WM_NCPAINT, whether or not
/// UpdateLayeredWindow has given it a picture, and neither does a move or
/// a size. An InvalidateRect the program itself calls does paint it, and
/// never erases it. The attributes put it back on the ordinary path (and
/// invalidate it), because then the window paints itself and the
/// compositor blends what it painted.
///
/// Word's own frame is such a window (the state dump: class OpusApp,
/// ex-style 0x80010), so nothing gala does paints it -- what put it on
/// screen is its children, which are not layered and paint themselves.
/// Its start-up dialog is not layered at all (class NUIDialog, ex-style
/// 0x1); the layered windows around it are its drop shadows.
pub(crate) fn system_paints(w: &Window) -> bool {
    w.ex_style & WS_EX_LAYERED == 0 || w.layered.is_some()
}

/// The style bits Windows decides for itself, whatever the caller asked
/// (user32_test `style_bits`, measured over the system user32):
///
/// - a window that is not WS_CHILD always has WS_CLIPSIBLINGS -- at
///   creation, and put back by every SetWindowLong of the style;
/// - a window that is neither WS_CHILD nor WS_POPUP gains WS_CAPTION,
///   and only at creation: SetWindowLong can take it away again;
/// - WS_EX_WINDOWEDGE is never the caller's to give (asked for without
///   being earned, it is dropped): it is on exactly when the style has
///   WS_DLGFRAME or WS_THICKFRAME or the extended style has
///   WS_EX_DLGMODALFRAME, recomputed by every SetWindowLong of either.
///   A child window earns it the same way, and WS_EX_TOOLWINDOW does not
///   take it away.
///
/// They are not cosmetic: a program that reads GWL_EXSTYLE back and
/// gives it to AdjustWindowRectEx gets a different frame without
/// WS_EX_WINDOWEDGE, and Word reads both styles of its own windows.
pub(crate) fn settled_styles(style: u32, ex_style: u32, creating: bool) -> (u32, u32) {
    let mut style = style;
    if style & WS_CHILD == 0 {
        style |= WS_CLIPSIBLINGS;
        if creating && style & WS_POPUP == 0 {
            style |= WS_CAPTION;
        }
    }
    let edge = style & (WS_DLGFRAME | WS_THICKFRAME) != 0 || ex_style & WS_EX_DLGMODALFRAME != 0;
    let ex_style = if edge { ex_style | WS_EX_WINDOWEDGE } else { ex_style & !WS_EX_WINDOWEDGE };
    (style, ex_style)
}

/// The style as every GetWindowLong answers it, here or in another
/// process: the stored bits with the four a window's state owns, which
/// gala keeps beside the style and Windows keeps in it. The one place
/// that composes them, so the local answer, the answer about another
/// process's window (`foreign::local_info`) and the kernel's state dump
/// cannot drift apart.
pub(crate) fn effective_style(w: &Window) -> u32 {
    // As created or set, those two may say what no longer holds.
    w.style & !(WS_VISIBLE | WS_DISABLED)
        | if w.visible { WS_VISIBLE } else { 0 }
        | if w.disabled { WS_DISABLED } else { 0 }
        | if w.zoomed { WS_MAXIMIZE } else { 0 }
        | if w.iconic { WS_MINIMIZE } else { 0 }
}

/// gala's own invalidation: the repaint a window gets because it was
/// shown, moved or sized, as against the InvalidateRect a program calls.
/// A window whose picture is its own gets none (`system_paints`).
pub(crate) fn invalidate_moved(hwnd: Hwnd) {
    if window(hwnd).is_some_and(|w| !system_paints(&w)) {
        return;
    }
    invalidate(hwnd, true);
}

pub(crate) fn buffer_base(w: &Window) -> *mut u32 {
    if w.pixels.is_null() {
        return w.pixels;
    }
    // SAFETY: the buffer holds `bar` rows of `buffer_size().0` before the
    // client area.
    unsafe { w.pixels.sub((w.bar * buffer_size(w).0) as usize) }
}

/// The extent of a window's buffer: its client area, or one pixel of it
/// where the client area is nothing at all (a window smaller than its own
/// frame, which `GetClientRect` answers 0 x 0 for). A DC needs a pixel to
/// be a DC, so the buffer always has one.
pub(crate) fn buffer_size(w: &Window) -> (i32, i32) {
    (w.cw.max(1), w.ch.max(1))
}

/// Whether a top-level window of `style` is a frameless popup.
pub(crate) fn is_popup(style: u32) -> bool {
    const WS_POPUP: u32 = 0x8000_0000;
    const WS_CAPTION: u32 = 0x00c0_0000;
    style & WS_POPUP != 0 && style & WS_CAPTION != WS_CAPTION
}

/// The smallest a window with a frame is made or sized: SM_CXMIN x
/// SM_CYMIN, which is what WM_GETMINMAXINFO answers for such a window.
/// Its height is the frame's own height, so the smallest one has no
/// client height at all (Windows 11 26300: 136 x 39, for a frame of
/// 16 x 39).
pub(crate) const MIN_TRACK: (i32, i32) = (3 * CAPTION_BUTTON + 2 * BORDER, CAPTION + 2 * BORDER);

/// MINMAXINFO: WM_GETMINMAXINFO's lParam, filled before the message is
/// sent. The window procedure changes what it likes of it; DefWindowProc
/// does nothing with it and answers 0, and a window whose procedure
/// never calls DefWindowProc is held to these same sizes (measured on
/// Windows 11 26300).
#[repr(C)]
pub struct MinMaxInfo {
    pub reserved: [i32; 2],
    pub max_size: [i32; 2],
    pub max_position: [i32; 2],
    pub min_track: [i32; 2],
    pub max_track: [i32; 2],
}

/// The smallest size `hwnd` may be given: what the window answers
/// WM_GETMINMAXINFO with, never below `floor`. A window with no frame of
/// its own has no minimum and is never asked for one: Windows sends the
/// message to a window with a sizing border or with neither WS_POPUP nor
/// WS_CHILD, and gala draws a sizing border on neither a popup nor a
/// child (ARCHITECTURE, "The size a window may be given").
///
/// The maximized size and position are what gala's own metrics say
/// (SM_CXMAXIMIZED, SM_CYMAXIMIZED and SM_CX/CYMAXTRACK); gala's desktop
/// does the maximizing and takes neither from this message.
pub(crate) fn min_size(hwnd: Hwnd, w: &Window, floor: (i32, i32)) -> (i32, i32) {
    const WM_GETMINMAXINFO: u32 = 0x0024;
    if w.popup || w.parent != 0 {
        return (0, 0);
    }
    let (screen, work) = crate::monitor::screen();
    let mut info = MinMaxInfo {
        reserved: [0; 2],
        max_size: [screen[2] + 2 * BORDER, work[3] + 2 * BORDER],
        max_position: [-BORDER, -BORDER],
        min_track: [MIN_TRACK.0, MIN_TRACK.1],
        max_track: [screen[2] + 2 * BORDER + 4, screen[3] + 2 * BORDER + 4],
    };
    SendMessageW(hwnd, WM_GETMINMAXINFO, 0, &mut info as *mut MinMaxInfo as isize);
    (info.min_track[0].max(floor.0), info.min_track[1].max(floor.1))
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Msg {
    pub hwnd: Hwnd,
    pub message: u32,
    pub wparam: usize,
    pub lparam: isize,
    pub time: u32,
    pub pt: [i32; 2],
    pub private: u32,
}

/// A posted message waiting in the queue. `seq` orders the queue: the
/// slots are reused in any order, and messages come out oldest first.
#[derive(Clone, Copy)]
struct Queued {
    used: bool,
    thread: u32,
    seq: u64,
    /// Input from the desktop (`pump`), which comes out only when no
    /// posted message waits, as from Windows' input queue.
    input: bool,
    msg: Msg,
    /// What the desktop's input carries beside the message
    /// (GetMessageExtraInfo; a pointer message's type and frame).
    extra: u64,
}

/// The classes a program has registered, in a block that grows as it
/// registers more.
///
/// A fixed table of a few dozen is a limit real programs reach: Word's
/// startup registers its own classes and every Office library's, and
/// died in `IfrRegisterWndClasses` while gala held 32 (ROADMAP OF).
/// Windows bounds them only by the atom space, and so does this. A
/// slot's index is its class's atom, so unregistering frees the atom
/// with the name, and no two live classes can share one.
pub(crate) struct Classes {
    p: *mut Class,
    cap: usize,
}

impl Classes {
    const fn new() -> Self {
        Self { p: core::ptr::null_mut(), cap: 0 }
    }

    /// A free slot's index, growing the table when every slot is taken:
    /// None when the heap refuses or every atom is spent, which
    /// RegisterClassEx reports.
    fn free(&mut self) -> Option<usize> {
        if let Some(i) = self.iter().position(|c| !c.used) {
            return Some(i);
        }
        if self.cap >= MAX_CLASSES {
            return None;
        }
        let want = (self.cap * 2).clamp(FIRST_CLASSES, MAX_CLASSES);
        let bytes = want * core::mem::size_of::<Class>();
        // SAFETY: plain calls. `p` is null (nothing to move) or this
        // table's own block, and the bytes it gains are zeroed, which
        // is a free slot: every field of `Class` is zero when it is
        // unused, `proc_` being a null function pointer (None).
        let grown = unsafe {
            let heap = GetProcessHeap();
            if self.p.is_null() {
                HeapAlloc(heap, HEAP_ZERO_MEMORY, bytes)
            } else {
                HeapReAlloc(heap, HEAP_ZERO_MEMORY, self.p.cast::<u8>(), bytes)
            }
        }
        .cast::<Class>();
        if grown.is_null() {
            return None;
        }
        let was = self.cap;
        self.p = grown;
        self.cap = want;
        if was > 0 {
            // A program that outgrew the first block is worth a row:
            // nothing else in a run says how many classes it needed,
            // and the row's own number is the measurement. Taken under
            // the state lock, which the ledger does not touch
            // (extra::alloc's note).
            let mut text = [0u8; 96];
            let n = grew_text(want, &mut text);
            reached(&text[..n], want as u64);
        }
        Some(was)
    }
}

/// `user32.dll!RegisterClassExW(the class table grew to <n>)` for the
/// ledger: the number is in the name and not only the detail, so a run
/// that grew the table more than once keeps a row for each size.
fn grew_text(n: usize, text: &mut [u8; 96]) -> usize {
    let prefix = b"user32.dll!RegisterClassExW(the class table grew to ";
    text[..prefix.len()].copy_from_slice(prefix);
    let mut at = prefix.len();
    let mut digits = [0u8; 20];
    let mut i = digits.len();
    let mut left = n;
    loop {
        i -= 1;
        digits[i] = b'0' + (left % 10) as u8;
        left /= 10;
        if left == 0 {
            break;
        }
    }
    for &d in &digits[i..] {
        text[at] = d;
        at += 1;
    }
    text[at] = b')';
    at + 1
}

impl core::ops::Deref for Classes {
    type Target = [Class];

    fn deref(&self) -> &[Class] {
        if self.p.is_null() {
            return &[];
        }
        // SAFETY: `cap` slots at `p`, every one of them written (zeroed
        // when the block grew, which is an unused class).
        unsafe { core::slice::from_raw_parts(self.p, self.cap) }
    }
}

impl core::ops::DerefMut for Classes {
    fn deref_mut(&mut self) -> &mut [Class] {
        if self.p.is_null() {
            return &mut [];
        }
        // SAFETY: as above, and `&mut self` is the only borrow.
        unsafe { core::slice::from_raw_parts_mut(self.p, self.cap) }
    }
}

pub(crate) const NO_WINDOW: Window = Window {
    used: false,
    class: 0,
    proc_: None,
    desktop: 0,
    x: 0,
    y: 0,
    w: 0,
    h: 0,
    style: 0,
    visible: false,
    invalid: false,
    erase: false,
    thread: 0,
    pixels: core::ptr::null_mut(),
    section: core::ptr::null_mut(),
    cw: 0,
    ch: 0,
    user_data: 0,
    title: [0; 128],
    parent: 0,
    id: 0,
    ex_style: 0,
    disabled: false,
    z: 0,
    instance: 0,
    zoomed: false,
    restore: [0; 4],
    text_focus: false,
    iconic: false,
    restore_zoomed: false,
    popup: false,
    bar: 0,
    icon: 0,
    icon_small: 0,
    dirty: [0; 4],
    dirty_at: 0,
    owner: 0,
    custom: None,
    layered: None,
    carried: None,
    unredirected: false,
    message: false,
    last_popup: 0,
    hidden_with_owner: false,
    extra: core::ptr::null_mut(),
    extra_len: 0,
    help_id: 0,
    printing: false,
    dpi_hosting: 0,
    dpi_context: -1,
};
const NO_MSG: Msg =
    Msg { hwnd: 0, message: 0, wparam: 0, lparam: 0, time: 0, pt: [0; 2], private: 0 };

pub(crate) struct State {
    pub(crate) classes: Classes,
    pub(crate) windows: [Window; MAX_WINDOWS],
    queue: [Queued; QUEUE],
    /// Messages posted so far (the next one's `seq`).
    posted: u64,
}

struct Shared {
    lock: AtomicBool,
    state: UnsafeCell<State>,
}

// SAFETY: every access is under `lock`.
unsafe impl Sync for Shared {}

static SHARED: Shared = Shared {
    lock: AtomicBool::new(false),
    state: UnsafeCell::new(State {
        classes: Classes::new(),
        windows: [NO_WINDOW; MAX_WINDOWS],
        queue: [Queued { used: false, thread: 0, seq: 0, input: false, msg: NO_MSG, extra: 0 };
            QUEUE],
        posted: 0,
    }),
};

/// The queue's event (auto-reset), made on first use.
static EVENT: AtomicUsize = AtomicUsize::new(0);

pub(crate) fn with<R>(f: impl FnOnce(&mut State) -> R) -> R {
    while SHARED.lock.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        core::hint::spin_loop();
    }
    // SAFETY: under the lock.
    let r = f(unsafe { &mut *SHARED.state.get() });
    SHARED.lock.store(false, Ordering::Release);
    r
}

fn event() -> Handle {
    let e = EVENT.load(Ordering::Acquire);
    if e != 0 {
        return e as Handle;
    }
    // SAFETY: a plain call.
    let new = unsafe { CreateEventW(core::ptr::null(), 0, 0, core::ptr::null()) } as usize;
    match EVENT.compare_exchange(0, new, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => {
            // The desktop signals it when input arrives for our windows
            // (STATUS_NOT_SUPPORTED without a screen: nothing comes).
            // SAFETY: our event.
            unsafe { GalaWindowListen(new as Handle) };
            new as Handle
        }
        Err(other) => other as Handle,
    }
}

/// The process's queue event exists and the kernel sets it (WinEvent
/// hooks need it before any window is made).
pub(crate) fn listen() {
    event();
}

/// Each thread's own wake event (auto-reset), made when it first waits
/// for a message: (thread id, event). Every thread that waits in
/// GetMessage or MsgWaitForMultipleObjects waits on its own event and on
/// the process's (`event`, which the kernel sets); `wake` sets every
/// thread's, so each waiting thread looks at its queue again. One
/// auto-reset event for the process alone woke one waiter, which might
/// not be the thread the message, timer or paint was for: that thread
/// slept on (ODT's setup.exe waits in GetMessage on three threads).
static WAITERS: [(AtomicU32, AtomicUsize); MAX_WAITERS] =
    [const { (AtomicU32::new(0), AtomicUsize::new(0)) }; MAX_WAITERS];
const MAX_WAITERS: usize = 64;
/// Threads waiting without an event of their own (WAITERS was full, or
/// CreateEvent failed): `wake` sets the process's event too while any.
static UNLISTED: AtomicU32 = AtomicU32::new(0);

/// The calling thread's wake event, made on first use; None if there is
/// no room (recorded) or no event.
fn own_event() -> Option<Handle> {
    let me = me();
    if let Some((_, e)) = WAITERS.iter().find(|(t, _)| t.load(Ordering::Acquire) == me) {
        let e = e.load(Ordering::Acquire);
        return (e != 0).then_some(e as Handle);
    }
    let Some((_, slot)) = WAITERS
        .iter()
        .find(|(t, _)| t.compare_exchange(0, me, Ordering::AcqRel, Ordering::Relaxed).is_ok())
    else {
        unsupported(b"user32.dll!message wait: more than 64 waiting threads", MAX_WAITERS as u64);
        return None;
    };
    // An ended thread's event is kept for the next one (never closed, so
    // a concurrent `wake` never sets a handle that was reused).
    let mut e = slot.load(Ordering::Acquire);
    if e == 0 {
        // SAFETY: a plain call.
        e = unsafe { CreateEventW(core::ptr::null(), 0, 0, core::ptr::null()) } as usize;
        slot.store(e, Ordering::Release);
    }
    (e != 0).then_some(e as Handle)
}

/// The thread ended: its slot is free; its event stays for the next.
fn drop_own_event() {
    let me = me();
    if let Some((t, _)) = WAITERS.iter().find(|(t, _)| t.load(Ordering::Acquire) == me) {
        t.store(0, Ordering::Release);
    }
}

/// Tells every waiting thread of the process to look at its queue again.
pub(crate) fn wake() {
    wake_others(0);
    if UNLISTED.load(Ordering::Acquire) != 0 {
        // SAFETY: our event.
        unsafe { SetEvent(event()) };
    }
}

/// Sets every thread's wake event but `except`'s.
fn wake_others(except: u32) {
    for (t, e) in WAITERS.iter() {
        let tid = t.load(Ordering::Acquire);
        let h = e.load(Ordering::Acquire);
        if tid != 0 && tid != except && h != 0 {
            // SAFETY: our event (closed only by its thread, at its end).
            unsafe { SetEvent(h as Handle) };
        }
    }
}

/// Waits for `handles` (the caller's, at most 63) or for a wake of the
/// calling thread, up to `ms`: WaitForMultipleObjects' result, the
/// wake being WAIT_OBJECT_0 + handles.len(). A wake from the kernel
/// (the process's event: input, messages from other processes, sent
/// messages) may be another thread's: they are all told.
fn wait_wake(handles: &[Handle], ms: u32) -> u32 {
    // Nothing in the queue and about to block: the process is input
    // idle, which another process may be waiting for
    // (WaitForInputIdle). Reported once a process's life, here and in
    // PeekMessage, the two places a thread finds its queue empty.
    crate::foreign::report_idle(b"user32.dll!GetMessage(the process is input idle)");
    let n = handles.len();
    let mut all = [0 as Handle; 66];
    all[..n].copy_from_slice(handles);
    all[n] = event();
    let own = if n + 2 <= 64 { own_event() } else { None };
    let count = match own {
        Some(h) => {
            all[n + 1] = h;
            n + 2
        }
        None => {
            if n + 2 > 64 {
                unsupported(b"user32.dll!MsgWaitForMultipleObjects(63 handles: no own wake)", 63);
            }
            UNLISTED.fetch_add(1, Ordering::AcqRel);
            n + 1
        }
    };
    // SAFETY: our array of `count` handles.
    let r = unsafe { WaitForMultipleObjects(count as u32, all.as_ptr(), 0, ms) };
    if own.is_none() {
        UNLISTED.fetch_sub(1, Ordering::AcqRel);
    }
    if r == n as u32 {
        wake_others(me());
    }
    if r == n as u32 + 1 { n as u32 } else { r }
}

pub(crate) fn set_last_error(code: u32) {
    // SAFETY: a plain call.
    unsafe { SetLastError(code) };
}

pub(crate) fn me() -> u32 {
    // SAFETY: a plain call.
    unsafe { GetCurrentThreadId() }
}

/// The window slot of `hwnd` (HWNDs come from the kernel's registry:
/// crate::foreign).
pub(crate) fn index_of(hwnd: Hwnd) -> Option<usize> {
    crate::foreign::index_of(hwnd)
}

pub(crate) fn hwnd_of(i: usize) -> Hwnd {
    crate::foreign::hwnd_of(i)
}

/// The window's state, if `hwnd` is one.
pub(crate) fn window(hwnd: Hwnd) -> Option<Window> {
    let i = index_of(hwnd)?;
    with(|s| s.windows[i].used.then_some(s.windows[i]))
}

/// Says that there is no such window (ERROR_INVALID_WINDOW_HANDLE) and
/// gives back `answer`, what the function that was asked about it returns
/// then. Every function that takes a window says so (badwindow_test has
/// them all): most answer 0, which without the error would read as
/// something about a window there is.
pub(crate) fn no_window<T>(answer: T) -> T {
    set_last_error(ERROR_INVALID_WINDOW_HANDLE);
    answer
}

/// Whether `hwnd` is a window, whoever's; if not, that is said.
pub(crate) fn exists(hwnd: Hwnd) -> bool {
    IsWindow(hwnd) != 0 || no_window(false)
}

/// The state of our window `hwnd`, for `call`, which does nothing yet with
/// another program's: a window there is but not ours goes to the ledger
/// (`user32.dll!<call>(another program's window)`), a handle that is no
/// window is said.
pub(crate) fn ours(hwnd: Hwnd, call: &[u8]) -> Option<Window> {
    let ours = window(hwnd);
    if ours.is_none() && exists(hwnd) {
        let mut row = [0u8; 96];
        let mut n = 0;
        for part in [b"user32.dll!".as_slice(), call, b"(another program's window)"] {
            let part = &part[..part.len().min(row.len() - n)];
            row[n..n + part.len()].copy_from_slice(part);
            n += part.len();
        }
        unsupported(&row[..n], 0);
    }
    ours
}

pub(crate) fn unsupported(what: &[u8], detail: u64) {
    // SAFETY: our string.
    unsafe { GalaRecordMissing(what.as_ptr(), what.len(), 2, detail) };
}

/// A row saying a program got this far: an answer gala gave, which a
/// caller cannot tell from a measurement (crate::spi, note_metric).
pub(crate) fn reached(what: &[u8], detail: u64) {
    // SAFETY: our string.
    unsafe { GalaRecordMissing(what.as_ptr(), what.len(), 9, detail) };
}

// ---- gdi32, loaded when first needed ----

pub(crate) struct Gdi {
    create_dc: extern "system" fn(*mut u32, i32, i32, i32) -> Handle,
    delete_dc: extern "system" fn(Handle) -> i32,
    solid_brush: extern "system" fn(u32) -> Handle,
    select: extern "system" fn(Handle, Handle) -> Handle,
    pat_blt: extern "system" fn(Handle, i32, i32, i32, i32, u32) -> i32,
    create_child_dc: ChildDc,
    /// BitBlt: how the picture UpdateLayeredWindow is handed reaches
    /// the window's own buffer (`effects`).
    pub(crate) bit_blt: Blt,
    /// GetObjectType, GetCurrentObject and GetObjectW: whether a source
    /// handle is a DC at all, and whether a memory DC still carries the
    /// stock 1x1 monochrome bitmap -- the one source Windows refuses to
    /// take a layered window's picture from.
    pub(crate) object_type: extern "system" fn(Handle) -> u32,
    pub(crate) current_object: extern "system" fn(Handle, u32) -> Handle,
    pub(crate) object_w: ObjW,
    /// SetBoundsRect and GetBoundsRect (what a DC drew: `surface`).
    pub(crate) set_bounds: extern "system" fn(Handle, *const [i32; 4], u32) -> u32,
    pub(crate) get_bounds: extern "system" fn(Handle, *mut [i32; 4], u32) -> u32,
    /// GalaSetDcThread: the thread a window DC was handed out for (`drew`
    /// shows what any other thread draws on it).
    set_dc_thread: extern "system" fn(Handle, u32) -> i32,
    /// GalaRepointDC: a DC already handed out draws into the buffer its
    /// window has now (`follow_buffer`).
    repoint_dc: Repoint,
}

type Repoint =
    extern "system" fn(Handle, *mut u32, i32, i32, i32, i32, i32, *const [i32; 4]) -> i32;

type ChildDc = extern "system" fn(*mut u32, i32, i32, i32, i32, i32, *const [i32; 4]) -> Handle;
type Blt = extern "system" fn(Handle, i32, i32, i32, i32, Handle, i32, i32, u32) -> i32;
type ObjW = extern "system" fn(Handle, i32, *mut u8) -> i32;

static GDI: AtomicUsize = AtomicUsize::new(0);
static GDI_FNS: Shared2 = Shared2(UnsafeCell::new(None));

struct Shared2(UnsafeCell<Option<Gdi>>);
// SAFETY: written once before GDI is set (Release), read after (Acquire).
unsafe impl Sync for Shared2 {}

pub(crate) fn gdi() -> Option<&'static Gdi> {
    if GDI.load(Ordering::Acquire) == 2 {
        // SAFETY: set before GDI became 2.
        return unsafe { (*GDI_FNS.0.get()).as_ref() };
    }
    let name: [u16; 10] = {
        let mut n = [0u16; 10];
        for (d, b) in n.iter_mut().zip(b"gdi32.dll") {
            *d = u16::from(*b);
        }
        n
    };
    // SAFETY: a loaded DLL's exports, with the signatures gdi32 defines.
    unsafe {
        let m = LoadLibraryW(name.as_ptr());
        if m.is_null() {
            return None;
        }
        let f = |n: &[u8]| GetProcAddress(m, n.as_ptr());
        let (a, b, c, d, e) = (
            f(b"GalaCreateSurfaceDC\0"),
            f(b"GalaDeleteSurfaceDC\0"),
            f(b"CreateSolidBrush\0"),
            f(b"SelectObject\0"),
            f(b"PatBlt\0"),
        );
        let child = f(b"GalaCreateChildDC\0");
        let (set_bounds, get_bounds) = (f(b"SetBoundsRect\0"), f(b"GetBoundsRect\0"));
        let (set_thread, set_hook) = (f(b"GalaSetDcThread\0"), f(b"GalaSetPresentHook\0"));
        let (blt, otype) = (f(b"BitBlt\0"), f(b"GetObjectType\0"));
        let repoint = f(b"GalaRepointDC\0");
        let (curobj, objw) = (f(b"GetCurrentObject\0"), f(b"GetObjectW\0"));
        if [a, b, c, d, e, child, set_bounds, get_bounds, set_thread, set_hook]
            .iter()
            .chain([blt, otype, curobj, objw, repoint].iter())
            .any(|p| p.is_null())
        {
            return None;
        }
        if GDI.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            *GDI_FNS.0.get() = Some(Gdi {
                create_dc: core::mem::transmute::<
                    *const c_void,
                    extern "system" fn(*mut u32, i32, i32, i32) -> Handle,
                >(a),
                delete_dc: core::mem::transmute::<*const c_void, extern "system" fn(Handle) -> i32>(
                    b,
                ),
                solid_brush: core::mem::transmute::<*const c_void, extern "system" fn(u32) -> Handle>(
                    c,
                ),
                select: core::mem::transmute::<
                    *const c_void,
                    extern "system" fn(Handle, Handle) -> Handle,
                >(d),
                pat_blt: core::mem::transmute::<
                    *const c_void,
                    extern "system" fn(Handle, i32, i32, i32, i32, u32) -> i32,
                >(e),
                create_child_dc: core::mem::transmute::<*const c_void, ChildDc>(child),
                bit_blt: core::mem::transmute::<*const c_void, Blt>(blt),
                object_type: core::mem::transmute::<*const c_void, extern "system" fn(Handle) -> u32>(
                    otype,
                ),
                current_object: core::mem::transmute::<
                    *const c_void,
                    extern "system" fn(Handle, u32) -> Handle,
                >(curobj),
                object_w: core::mem::transmute::<*const c_void, ObjW>(objw),
                set_bounds: core::mem::transmute::<
                    *const c_void,
                    extern "system" fn(Handle, *const [i32; 4], u32) -> u32,
                >(set_bounds),
                get_bounds: core::mem::transmute::<
                    *const c_void,
                    extern "system" fn(Handle, *mut [i32; 4], u32) -> u32,
                >(get_bounds),
                set_dc_thread: core::mem::transmute::<
                    *const c_void,
                    extern "system" fn(Handle, u32) -> i32,
                >(set_thread),
                repoint_dc: core::mem::transmute::<*const c_void, Repoint>(repoint),
            });
            // What a thread other than the window's draws on its DC shows
            // at once, through `drew`.
            core::mem::transmute::<*const c_void, extern "system" fn(*const c_void)>(set_hook)(
                drew as *const c_void,
            );
            GDI.store(2, Ordering::Release);
        }
        while GDI.load(Ordering::Acquire) != 2 {
            core::hint::spin_loop();
        }
        (*GDI_FNS.0.get()).as_ref()
    }
}

// ---- Classes ----

#[repr(C)]
pub struct WndClassExW {
    size: u32,
    style: u32,
    proc_: Option<WndProc>,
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

impl WndClassExW {
    /// A zeroed WNDCLASSEXW with its cbSize, for GetClassInfoExW to fill.
    pub(crate) const EMPTY: WndClassExW = WndClassExW {
        size: size_of::<WndClassExW>() as u32,
        style: 0,
        proc_: None,
        class_extra: 0,
        window_extra: 0,
        instance: core::ptr::null_mut(),
        icon: core::ptr::null_mut(),
        cursor: core::ptr::null_mut(),
        background: core::ptr::null_mut(),
        menu_name: core::ptr::null(),
        class_name: core::ptr::null(),
        icon_small: core::ptr::null_mut(),
    };

    /// The WNDCLASSW of the same class (GetClassInfoW).
    pub(crate) fn without_size(&self) -> WndClassW {
        WndClassW {
            style: self.style,
            proc_: self.proc_,
            class_extra: self.class_extra,
            window_extra: self.window_extra,
            instance: self.instance,
            icon: self.icon,
            cursor: self.cursor,
            background: self.background,
            menu_name: self.menu_name,
            class_name: self.class_name,
        }
    }

    /// A system class (user32's controls): its name, its procedure, the
    /// arrow cursor's class style, no background (the control paints it).
    pub(crate) fn system(name: *const u16, proc_: WndProc) -> WndClassExW {
        WndClassExW {
            size: core::mem::size_of::<WndClassExW>() as u32,
            style: 0x8 | 0x4000, // CS_DBLCLKS | CS_GLOBALCLASS
            proc_: Some(proc_),
            class_extra: 0,
            window_extra: 0,
            instance: core::ptr::null_mut(),
            icon: core::ptr::null_mut(),
            cursor: core::ptr::null_mut(),
            background: core::ptr::null_mut(),
            menu_name: core::ptr::null(),
            class_name: name,
            icon_small: core::ptr::null_mut(),
        }
    }
}

/// The NUL-terminated name, case-folded, in a fixed buffer.
fn class_key(name: *const u16) -> [u16; 64] {
    let mut out = [0u16; 64];
    for (i, o) in out.iter_mut().take(63).enumerate() {
        // SAFETY: the caller's NUL-terminated string.
        let c = unsafe { *name.add(i) };
        if c == 0 {
            break;
        }
        *o = if (u16::from(b'a')..=u16::from(b'z')).contains(&c) { c - 32 } else { c };
    }
    out
}

/// A name as given (up to 63 characters).
fn spelled(name: *const u16) -> [u16; 64] {
    let mut out = [0u16; 64];
    for (i, o) in out.iter_mut().take(63).enumerate() {
        // SAFETY: the caller's NUL-terminated string.
        let c = unsafe { *name.add(i) };
        if c == 0 {
            break;
        }
        *o = c;
    }
    out
}

/// GetClassNameW(hwnd, buf, n): the window's class name, truncated to
/// n - 1 characters; the characters copied (without the NUL), 0 for a
/// window that is not one.
#[unsafe(no_mangle)]
pub extern "system" fn GetClassNameW(hwnd: Hwnd, buf: *mut u16, n: i32) -> i32 {
    if hwnd == crate::tree::DESKTOP {
        // The desktop's window has a class of the system's.
        return crate::foreign::copy_out(&b"#32769".map(u16::from), buf, n);
    }
    let Some(w) = window(hwnd) else {
        if let Some(info) = crate::foreign::remote(hwnd) {
            return crate::foreign::copy_out(info.class(), buf, n);
        }
        set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return 0;
    };
    if buf.is_null() || n <= 0 {
        return 0;
    }
    let name = with(|s| s.classes[w.class].spelled);
    let len = name.iter().position(|&c| c == 0).unwrap_or(63).min(n as usize - 1);
    // SAFETY: the caller's buffer of `n` characters.
    unsafe {
        core::ptr::copy_nonoverlapping(name.as_ptr(), buf, len);
        *buf.add(len) = 0;
    }
    len as i32
}

#[unsafe(no_mangle)]
pub extern "system" fn GetClassNameA(hwnd: Hwnd, buf: *mut u8, n: i32) -> i32 {
    let mut w = [0u16; 64];
    let len = GetClassNameW(hwnd, w.as_mut_ptr(), 64);
    if buf.is_null() || n <= 0 || len == 0 {
        return 0;
    }
    let k = (len as usize).min(n as usize - 1);
    for (i, &c) in w.iter().take(k).enumerate() {
        // SAFETY: the caller's buffer of `n` bytes.
        unsafe { *buf.add(i) = if c < 0x80 { c as u8 } else { b'?' } };
    }
    // SAFETY: as above.
    unsafe { *buf.add(k) = 0 };
    k as i32
}

/// Whether `class` is registered; if not, the ledger gets
/// `user32.dll!CreateWindowExW(<class>)` (so a program's missing control
/// classes show by name) and the last error is
/// ERROR_CANNOT_FIND_WND_CLASS.
fn class_known(class: *const u16) -> bool {
    crate::controls::register_system_classes();
    if with(|s| find_class(s, class).is_some()) {
        return true;
    }
    let mut text = [0u8; 96];
    let n = class_text(b"user32.dll!CreateWindowExW(", class, &mut text);
    // The atom as the detail (0 for a name: one line per class).
    let atom = if (class as usize) < 0x1_0000 { class as usize as u64 } else { 0 };
    unsupported(&text[..n], atom);
    set_last_error(1407); // ERROR_CANNOT_FIND_WND_CLASS
    false
}

/// A ledger row's text: `prefix` and then the class, which is a
/// NUL-terminated name or (under 0x10000) an atom, closed with `)`.
/// Returns how much of `text` it filled. Non-ASCII goes in as `?`, so a
/// row is one line of printable bytes whatever a program named its
/// class.
fn class_text(prefix: &[u8], class: *const u16, text: &mut [u8; 96]) -> usize {
    text[..prefix.len()].copy_from_slice(prefix);
    let mut n = prefix.len();
    if (class as usize) < 0x1_0000 {
        for &b in b"atom" {
            text[n] = b;
            n += 1;
        }
    } else {
        let mut i = 0;
        // SAFETY: the caller's NUL-terminated class name.
        while n < text.len() - 1 && unsafe { *class.add(i) } != 0 {
            let c = unsafe { *class.add(i) };
            text[n] = if c < 0x80 { c as u8 } else { b'?' };
            n += 1;
            i += 1;
        }
    }
    text[n] = b')';
    n + 1
}

/// A class by name (or atom: a value under 0x10000).
pub(crate) fn find_class(s: &State, name: *const u16) -> Option<usize> {
    if (name as usize) < 0x1_0000 {
        let atom = name as usize as u16;
        return s.classes.iter().position(|c| c.used && c.atom == atom);
    }
    let key = class_key(name);
    s.classes.iter().position(|c| c.used && c.name == key)
}

/// UnregisterClassW(name, instance): the class (a name or an atom) goes;
/// ERROR_CLASS_HAS_WINDOWS while a window of it is there. gala's classes are
/// process-wide, so the instance is not compared.
#[unsafe(no_mangle)]
pub extern "system" fn UnregisterClassW(name: *const u16, _instance: usize) -> i32 {
    const ERROR_CLASS_HAS_WINDOWS: u32 = 1412;
    let r = with(|s| {
        let Some(i) = find_class(s, name) else { return Err(ERROR_CLASS_DOES_NOT_EXIST) };
        if s.windows.iter().any(|w| w.used && w.class == i) {
            return Err(ERROR_CLASS_HAS_WINDOWS);
        }
        s.classes[i].used = false;
        Ok(())
    });
    match r {
        Ok(()) => 1,
        Err(e) => {
            set_last_error(e);
            0
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn RegisterClassExW(wc: *const WndClassExW) -> u16 {
    // SAFETY: the caller's WNDCLASSEXW.
    let wc = unsafe { &*wc };
    let r = with(|s| {
        if find_class(s, wc.class_name).is_some() {
            return Err((ERROR_CLASS_ALREADY_EXISTS, 0));
        }
        // How many slots the table held says which refusal this is: the
        // atom space spent, or the heap refusing a table that could
        // still have grown.
        let Some(i) = s.classes.free() else {
            return Err((ERROR_NOT_ENOUGH_MEMORY, s.classes.len() as u64));
        };
        // The slot's own atom: freeing the slot frees it, as
        // unregistering a class frees its name. `i` is under
        // MAX_CLASSES, which is how many atoms there are.
        let atom = FIRST_ATOM + i as u16;
        s.classes[i] = Class {
            used: true,
            atom,
            name: class_key(wc.class_name),
            spelled: spelled(wc.class_name),
            proc_: wc.proc_,
            background: wc.background as usize,
            style: wc.style,
            icon: wc.icon as usize,
            icon_small: wc.icon_small as usize,
            window_extra: crate::extra::class_extra(wc.window_extra),
        };
        Ok(atom)
    });
    match r {
        Ok(atom) => atom,
        Err((e, held)) => {
            // A class a program cannot register is a window it cannot
            // make, so the row names it. Recorded outside the lock (the
            // ledger takes none of user32's); a name already taken is
            // the program's own business and not a gap.
            if e == ERROR_NOT_ENOUGH_MEMORY {
                let mut text = [0u8; 96];
                let n = class_text(b"user32.dll!RegisterClassExW(", wc.class_name, &mut text);
                unsupported(&text[..n], held);
            }
            // SAFETY: a plain call.
            unsafe { SetLastError(e) };
            0
        }
    }
}

/// RegisterClassExA: RegisterClassExW with the class and menu names
/// widened (WNDCLASSEXA has WNDCLASSEXW's layout; an id stays an id).
/// As with gala's other A functions, the procedure gets the wide forms of
/// messages (gala's windows are all Unicode).
#[unsafe(no_mangle)]
pub extern "system" fn RegisterClassExA(wc: *const WndClassExW) -> u16 {
    if wc.is_null() {
        set_last_error(87); // ERROR_INVALID_PARAMETER
        return 0;
    }
    let (mut class, mut menu) = ([0u16; 256], [0u16; 256]);
    // SAFETY: the caller's WNDCLASSEXA, whose names are char pointers.
    let mut w = unsafe { wc.read() };
    w.class_name = ansi_into_ptr(w.class_name.cast(), &mut class);
    if !w.menu_name.is_null() {
        w.menu_name = ansi_into_ptr(w.menu_name.cast(), &mut menu);
    }
    RegisterClassExW(&w)
}

/// WNDCLASSW: WNDCLASSEXW without the size and the small icon.
#[repr(C)]
pub struct WndClassW {
    style: u32,
    proc_: Option<WndProc>,
    class_extra: i32,
    window_extra: i32,
    instance: Handle,
    icon: Handle,
    cursor: Handle,
    background: Handle,
    menu_name: *const u16,
    class_name: *const u16,
}

#[unsafe(no_mangle)]
pub extern "system" fn RegisterClassW(wc: *const WndClassW) -> u16 {
    // SAFETY: the caller's WNDCLASSW.
    let wc = unsafe { &*wc };
    let ex = WndClassExW {
        size: size_of::<WndClassExW>() as u32,
        style: wc.style,
        proc_: wc.proc_,
        class_extra: wc.class_extra,
        window_extra: wc.window_extra,
        instance: wc.instance,
        icon: wc.icon,
        cursor: wc.cursor,
        background: wc.background,
        menu_name: wc.menu_name,
        class_name: wc.class_name,
        icon_small: core::ptr::null_mut(),
    };
    RegisterClassExW(&ex)
}

/// RegisterClassA: RegisterClassW with the names widened (WNDCLASSA has
/// WNDCLASSW's layout), as RegisterClassExA.
#[unsafe(no_mangle)]
pub extern "system" fn RegisterClassA(wc: *const WndClassW) -> u16 {
    if wc.is_null() {
        set_last_error(87); // ERROR_INVALID_PARAMETER
        return 0;
    }
    // SAFETY: the caller's WNDCLASSA.
    let wc = unsafe { &*wc };
    let ex = WndClassExW {
        size: size_of::<WndClassExW>() as u32,
        style: wc.style,
        proc_: wc.proc_,
        class_extra: wc.class_extra,
        window_extra: wc.window_extra,
        instance: wc.instance,
        icon: wc.icon,
        cursor: wc.cursor,
        background: wc.background,
        menu_name: wc.menu_name,
        class_name: wc.class_name,
        icon_small: core::ptr::null_mut(),
    };
    RegisterClassExA(&ex)
}

// ---- Windows ----

#[repr(C)]
struct CreateStructW {
    create_params: *mut c_void,
    instance: Handle,
    menu: Handle,
    parent: Hwnd,
    cy: i32,
    cx: i32,
    y: i32,
    x: i32,
    style: i32,
    name: *const u16,
    class: *const u16,
    ex_style: u32,
}

/// comctl32's tooltip class.
const TOOLTIPS: [u16; 17] = {
    let name = b"tooltips_class32\0";
    let mut w = [0u16; 17];
    let mut i = 0;
    while i < 17 {
        w[i] = name[i] as u16;
        i += 1;
    }
    w
};

#[allow(clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub extern "system" fn CreateWindowExW(
    ex_style: u32,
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
    param: *mut c_void,
) -> Hwnd {
    if !class_known(class) {
        return 0;
    }
    // A tooltip is always a popup (Windows' tooltip class makes itself
    // WS_POPUP when created: wx creates one with neither WS_POPUP nor
    // WS_CHILD); gala chooses the frame before WM_NCCREATE, so here.
    let style = if class as usize >= 0x1_0000 && class_key(class) == class_key(TOOLTIPS.as_ptr()) {
        (style | 0x8000_0000) & !(WS_CHILD | 0x00c0_0000)
    } else {
        style
    };
    // The bits Windows adds, drops and recomputes for itself, settled
    // here because gala chooses the frame before WM_NCCREATE.
    let (style, ex_style) = settled_styles(style, ex_style, true);
    // The thread's DPI awareness, which the window keeps (read before the
    // window lock: the table has a lock of its own).
    let context = crate::dpi::thread_context();
    if style & WS_CHILD != 0 {
        return crate::tree::create_child(
            ex_style,
            class,
            name,
            style,
            x,
            y,
            w,
            h,
            parent,
            menu as usize,
            instance,
            param,
        );
    }
    let (x, y) = if x == CW_USEDEFAULT { (60, 60) } else { (x, y) };
    // A top-level window's hWndParent is its owner: the top-level window
    // of the one named (as Windows documents; HWND_MESSAGE and the
    // desktop give none).
    let owner = match parent {
        0 | crate::tree::DESKTOP => 0,
        crate::foreign::HWND_MESSAGE => 0,
        p => crate::tree::GetAncestor(p, 2),
    };
    let message = parent == crate::foreign::HWND_MESSAGE;
    let popup = is_popup(style);
    // A top-level window's hMenu is its menu bar.
    let bar = if !popup && !menu.is_null() && crate::menu::IsMenu(menu as usize) != 0 {
        MENU_BAR
    } else {
        0
    };
    let (b, top) = if popup { (0, 0) } else { (BORDER, BORDER + CAPTION) };
    let (asked_w, asked_h) = if w == CW_USEDEFAULT { (640, 480) } else { (w.max(0), h.max(0)) };
    // A window with a frame is never made smaller than the minimum such a
    // window has (`MIN_TRACK`); a popup has no minimum and is the size it
    // was asked for, which may be nothing at all. The window is asked for
    // a minimum of its own below, once it exists and can answer.
    let (w, h) = if popup {
        (asked_w, asked_h)
    } else {
        (asked_w.max(MIN_TRACK.0), asked_h.max(MIN_TRACK.1))
    };
    // What is left of it is the client area, and nothing at all is a
    // client area too: its buffer keeps a pixel (`buffer_size`), its
    // GetClientRect is 0 x 0.
    let (cw, ch) = ((w - 2 * b).max(0), (h - top - bar - b).max(0));
    // SAFETY: plain calls; the title is the caller's NUL-terminated string.
    let (pixels, section, desktop) = unsafe {
        let Some((base, section)) = crate::surface::alloc(cw.max(1), ch.max(1), bar) else {
            return 0;
        };
        let pixels = base.add((bar * cw.max(1)) as usize);
        let mut len = 0;
        if !name.is_null() {
            while len < 256 && *name.add(len) != 0 {
                len += 1;
            }
        }
        let mut id = 0;
        // Without a screen the window exists but is never shown, and a
        // message-only one has no place on any.
        if !message {
            let style = u32::from(popup) | crate::dpi::desktop_style(context);
            let _ = GalaWindowCreate(x, y, w as u32, h as u32, name, len, &mut id, style);
        }
        (pixels, section, id)
    };
    let mut title = [0u16; 128];
    if !name.is_null() {
        // SAFETY: the caller's NUL-terminated string.
        unsafe {
            let mut i = 0;
            while i < 127 && *name.add(i) != 0 {
                title[i] = *name.add(i);
                i += 1;
            }
        }
    }
    // Read before the window lock is taken: the hosting table has a
    // lock of its own and the two are never held together.
    let hosting = crate::dpi::thread_hosting();
    let created = with(|s| {
        let class = find_class(s, class)?;
        let i = s.windows.iter().position(|w| !w.used)?;
        s.windows[i] = Window {
            used: true,
            help_id: 0,
            class,
            proc_: s.classes[class].proc_,
            desktop,
            x,
            y,
            w,
            h,
            style,
            visible: false,
            // The new window has its whole area to paint -- unless its
            // picture is its own, which nothing gala does of its own
            // accord may paint over (`system_paints`: `layered` is None
            // until the attributes are given, so the style bit decides
            // it here).
            invalid: ex_style & WS_EX_LAYERED == 0,
            erase: ex_style & WS_EX_LAYERED == 0,
            thread: me(),
            pixels,
            section,
            cw,
            ch,
            user_data: 0,
            title,
            parent: 0,
            id: 0,
            ex_style,
            disabled: false,
            z: crate::tree::next_z(false),
            instance: instance as usize,
            zoomed: false,
            restore: [0; 4],
            text_focus: false,
            iconic: false,
            restore_zoomed: false,
            popup,
            bar,
            icon: 0,
            icon_small: 0,
            dirty: [0; 4],
            dirty_at: 0,
            owner,
            custom: None,
            layered: None,
            carried: None,
            unredirected: ex_style & crate::tree::WS_EX_NOREDIRECTIONBITMAP != 0,
            message,
            last_popup: 0,
            hidden_with_owner: false,
            extra: crate::extra::alloc(s.classes[class].window_extra),
            extra_len: s.classes[class].window_extra,
            printing: false,
            dpi_hosting: hosting,
            dpi_context: context,
        };
        if s.windows[i].extra.is_null() {
            s.windows[i].extra_len = 0;
        }
        Some(i)
    });
    let Some(i) = created else {
        // SAFETY: our buffer and window.
        unsafe {
            crate::surface::free(pixels.sub((bar * cw.max(1)) as usize), section);
            if desktop != 0 {
                GalaWindowDestroy(desktop);
            }
            SetLastError(ERROR_CLASS_DOES_NOT_EXIST);
        }
        return 0;
    };
    crate::foreign::assign(i);
    crate::surface::register(hwnd_of(i), section, cw.max(1), ch.max(1), bar);
    if bar != 0 {
        crate::menu::attach(hwnd_of(i), menu as usize);
    }
    show_icon(hwnd_of(i));
    blend(i);
    // The CREATESTRUCT keeps the size that was asked for, whatever the
    // window was made at (measured).
    finish_create(
        i, ex_style, class, name, style, x, y, asked_w, asked_h, parent, menu, instance, param,
    )
}

/// What CreateWindowEx does once the window exists: WH_CBT, WM_NCCREATE,
/// WM_CREATE, WS_VISIBLE; the window or 0.
#[allow(clippy::too_many_arguments)]
pub(crate) fn finish_create(
    i: usize,
    ex_style: u32,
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
    param: *mut c_void,
) -> Hwnd {
    let hwnd = hwnd_of(i);
    let cs = CreateStructW {
        create_params: param,
        instance,
        menu,
        parent,
        cy: h,
        cx: w,
        y,
        x,
        style: style as i32,
        name,
        class,
        ex_style,
    };
    let lp = &cs as *const CreateStructW as isize;
    // WH_CBT first: HCBT_CREATEWND with a CBT_CREATEWND (the
    // CREATESTRUCT, the window it goes after); nonzero refuses the window,
    // which then goes without a message.
    if crate::hook::any(crate::hook::WH_CBT) {
        let cbt: [isize; 2] = [lp, 0];
        let refused = crate::hook::call(
            crate::hook::WH_CBT,
            crate::hook::HCBT_CREATEWND,
            hwnd,
            cbt.as_ptr() as isize,
        );
        if refused != 0 {
            let gone = with(|s| core::mem::replace(&mut s.windows[i], NO_WINDOW));
            crate::extra::free(gone.extra);
            // SAFETY: the window's buffer and desktop window.
            unsafe {
                if gone.desktop != 0 {
                    GalaWindowDestroy(gone.desktop);
                }
                if !gone.pixels.is_null() {
                    crate::surface::free(buffer_base(&gone), gone.section);
                }
            }
            return 0;
        }
    }
    // The minimum the window has of its own: WM_GETMINMAXINFO, after the
    // hook and before WM_NCCREATE, where Windows sends it (measured on
    // Windows 11 26300). A window that answers with a larger minimum than
    // the system's is made at that size; one that answers with a smaller
    // is made as small as it asked for, down to twice its own border
    // (16 x 16 there, twice the sizing frame such a window has). A popup
    // and a child are not asked, and never resized here.
    if let Some(v) = window(hwnd).filter(|v| !v.popup && v.parent == 0) {
        let (b, _) = frame(&v);
        let (mw, mh) = min_size(hwnd, &v, (2 * b, 2 * b));
        let (nw, nh) = (w.max(mw), h.max(mh));
        if (nw, nh) != (v.w, v.h) {
            crate::tree::resize_top_level(i, nw, nh);
        }
    }
    if SendMessageW(hwnd, WM_NCCREATE, 0, lp) == 0 {
        DestroyWindow(hwnd);
        return 0;
    }
    // The frame, as on Windows between WM_NCCREATE and WM_CREATE.
    calc_frame(hwnd, false);
    if SendMessageW(hwnd, WM_CREATE, 0, lp) == -1 {
        DestroyWindow(hwnd);
        return 0;
    }
    use crate::winevent::{CHILDID_SELF, EVENT_OBJECT_CREATE, OBJID_WINDOW, raise};
    raise(EVENT_OBJECT_CREATE, hwnd, OBJID_WINDOW, CHILDID_SELF);
    if style & WS_VISIBLE != 0 {
        ShowWindow(hwnd, 5);
    }
    hwnd
}

/// DestroyWindow: the window hidden, WM_DESTROY, WM_NCDESTROY, then the
/// window is gone.
#[unsafe(no_mangle)]
pub extern "system" fn DestroyWindow(hwnd: Hwnd) -> i32 {
    if window(hwnd).is_none() {
        // SAFETY: a plain call.
        unsafe { SetLastError(ERROR_INVALID_WINDOW_HANDLE) };
        return 0;
    }
    crate::hook::call(crate::hook::WH_CBT, crate::hook::HCBT_DESTROYWND, hwnd, 0);
    let was_shown = IsWindowVisible(hwnd) != 0;
    let parent = window(hwnd).map_or(0, |w| w.parent);
    use crate::winevent::{
        CHILDID_SELF, EVENT_OBJECT_DESTROY, EVENT_OBJECT_HIDE, OBJID_WINDOW, raise,
    };
    if was_shown {
        raise(EVENT_OBJECT_HIDE, hwnd, OBJID_WINDOW, CHILDID_SELF);
    }
    // It is hidden before WM_DESTROY, without WM_SHOWWINDOW: its
    // procedure sees IsWindowVisible 0 there, and a ShowWindow(SW_HIDE)
    // of its own returns 0 (setup.exe's splash does that).
    let hidden_desktop = with(|s| {
        index_of(hwnd).map_or(0, |i| {
            let w = &mut s.windows[i];
            let d = if w.visible { w.desktop } else { 0 };
            w.visible = false;
            d
        })
    });
    crate::foreign::sync(hwnd);
    if hidden_desktop != 0 {
        // SAFETY: our desktop window, hidden.
        unsafe { GalaWindowShow(hidden_desktop, 0) };
    }
    // WM_DESTROY to the window, then its children (and theirs).
    SendMessageW(hwnd, WM_DESTROY, 0, 0);
    for child in crate::tree::children_of(hwnd).iter().copied().filter(|&c| c != 0) {
        DestroyWindow(child);
    }
    crate::tree::destroy_foreign_children(hwnd);
    SendMessageW(hwnd, WM_NCDESTROY, 0, 0);
    raise(EVENT_OBJECT_DESTROY, hwnd, OBJID_WINDOW, CHILDID_SELF);
    let Some(i) = index_of(hwnd) else { return 0 };
    free_slot(i);
    // Its area of the parent shows the parent again.
    if parent != 0 && was_shown {
        invalidate(parent, true);
    }
    1
}

/// Window slot `i` is free: its HWND unregistered, its buffer, desktop
/// window, timers and posted messages gone (no messages sent).
fn free_slot(i: usize) {
    let hwnd = hwnd_of(i);
    crate::tree::forget(hwnd);
    crate::session::forget_props(hwnd);
    crate::timer::window_destroyed(hwnd);
    crate::menu::window_destroyed(hwnd);
    crate::foreign::release(i);
    let gone = with(|s| {
        let w = s.windows[i];
        s.windows[i] = NO_WINDOW;
        // Its posted messages go too.
        for q in s.queue.iter_mut() {
            if q.used && q.msg.hwnd == hwnd {
                q.used = false;
            }
        }
        w
    });
    crate::extra::free(gone.extra);
    // SAFETY: the window's buffer and desktop window.
    unsafe {
        if gone.desktop != 0 {
            GalaWindowDestroy(gone.desktop);
        }
        if !gone.pixels.is_null() {
            crate::surface::free(buffer_base(&gone), gone.section);
        }
    }
    // The window is out of the table and its buffer gone, so every DC
    // still out on it -- or on a window that was inside it -- is a DC of
    // no window, and goes as it does on Windows.
    drop_dcs_of_gone_windows();
}

/// The calling thread is ending (DLL_THREAD_DETACH): its windows are
/// destroyed with it, as on Windows (without messages: the thread is
/// going), and its queue's messages go.
pub(crate) fn thread_ended() {
    let thread = me();
    for _ in 0..MAX_WINDOWS {
        let next = with(|s| {
            (0..s.windows.len()).find(|&i| s.windows[i].used && s.windows[i].thread == thread)
        });
        let Some(i) = next else { break };
        free_slot(i);
    }
    with(|s| {
        for q in s.queue.iter_mut() {
            if q.used && q.thread == thread {
                q.used = false;
            }
        }
    });
    crate::timer::thread_ended(thread);
    crate::foreign::thread_ended();
    drop_own_event();
    drop_extra_slot(thread);
}

#[unsafe(no_mangle)]
pub extern "system" fn IsWindow(hwnd: Hwnd) -> i32 {
    i32::from(
        hwnd == crate::tree::DESKTOP
            || window(hwnd).is_some()
            || crate::foreign::remote(hwnd).is_some(),
    )
}

#[unsafe(no_mangle)]
pub extern "system" fn IsWindowVisible(hwnd: Hwnd) -> i32 {
    if hwnd == crate::tree::DESKTOP {
        return 1;
    }
    let ours = with(|s| {
        let i = index_of(hwnd)?;
        s.windows[i].used.then(|| crate::tree::shown(s, i))
    });
    match ours {
        Some(shown) => i32::from(shown),
        None => match crate::foreign::remote(hwnd) {
            Some(info) => i32::from(crate::foreign::remote_shown(&info)),
            None => no_window(0),
        },
    }
}

/// ShowWindow: whether it was visible before.
#[unsafe(no_mangle)]
pub extern "system" fn ShowWindow(hwnd: Hwnd, cmd: i32) -> i32 {
    if hwnd != 0 && index_of(hwnd).is_none() && crate::foreign::remote(hwnd).is_some() {
        // Another process's window: it shows it (GALA_SHOWWINDOW).
        return SendMessageW(hwnd, crate::tree::GALA_SHOWWINDOW, cmd as u32 as usize, 0) as i32;
    }
    let Some(i) = index_of(hwnd) else { return no_window(0) };
    let show = cmd != 0; // SW_HIDE
    // A change of visibility is announced first, while the window is
    // still as it was: WM_SHOWWINDOW(shown, 0 for ShowWindow). Showing a
    // shown window or hiding a hidden one sends nothing.
    if window(hwnd).is_some_and(|w| w.visible != show) {
        SendMessageW(hwnd, WM_SHOWWINDOW, usize::from(show), 0);
        if window(hwnd).is_none() {
            return 0;
        }
    }
    if window(hwnd).is_some_and(|w| w.parent != 0) {
        return crate::tree::show_child(hwnd, show);
    }
    let (was, desktop, iconic) = with(|s| {
        let w = &mut s.windows[i];
        let was = w.visible;
        if w.used {
            w.visible = show;
            if show && !was && system_paints(w) {
                w.invalid = true;
                w.erase = true;
            }
        }
        (was, w.desktop, w.iconic)
    });
    crate::foreign::sync(hwnd);
    {
        use crate::winevent::{
            CHILDID_SELF, EVENT_OBJECT_HIDE, EVENT_OBJECT_SHOW, OBJID_WINDOW, raise,
        };
        if show != was {
            let event = if show { EVENT_OBJECT_SHOW } else { EVENT_OBJECT_HIDE };
            raise(event, hwnd, OBJID_WINDOW, CHILDID_SELF);
        }
    }
    if desktop != 0 {
        // SAFETY: our desktop window (2: shown minimized; 3: shown
        // without activating it, SW_SHOWNOACTIVATE and SW_SHOWNA, so the
        // desktop's keyboard stays with the active window as user32's
        // foreground does below).
        unsafe {
            GalaWindowShow(
                desktop,
                if !show {
                    0
                } else if iconic {
                    2
                } else if matches!(cmd, 4 | 8) {
                    3
                } else {
                    1
                },
            )
        };
        if show {
            crate::track::draw_bar(hwnd);
        }
    }
    if show {
        // A popup (a menu, a drop-down list) leaves the focus and the
        // foreground where they are.
        if !window(hwnd).is_some_and(|w| w.popup) {
            // SW_SHOWNOACTIVATE (4), SW_SHOWMINNOACTIVE (7) and SW_SHOWNA
            // (8) leave the active window as it is -- and so the focus,
            // which a top-level window takes as part of being activated
            // and not as part of being shown (user32_test's
            // `activation`: a window shown with SW_SHOWNOACTIVATE is
            // visible while the active window and the focus are still
            // the other window's).
            if !matches!(cmd, 4 | 7 | 8) {
                set_foreground(hwnd);
                crate::tree::shown_top_level(hwnd);
            }
        }
        // The repaint a show is worth, which a window whose picture is
        // its own does not get (`system_paints`).
        invalidate_moved(hwnd);
        wake();
        // SW_MINIMIZE, SW_SHOWMAXIMIZED, SW_RESTORE...
        crate::tree::show_state(hwnd, cmd);
    }
    i32::from(was)
}

/// UpdateWindow: sends WM_PAINT now if the window needs painting.
#[unsafe(no_mangle)]
pub extern "system" fn UpdateWindow(hwnd: Hwnd) -> i32 {
    if ours(hwnd, b"UpdateWindow").is_none() {
        return 0;
    }
    // The window, then its children that need painting.
    let mut order = [0usize; 64];
    let n = crate::tree::subtree(hwnd, &mut order);
    for &h in &order[..n] {
        if window(h).is_some_and(|w| w.invalid) && IsWindowVisible(h) != 0 {
            SendMessageW(h, WM_PAINT, 0, 0);
        }
    }
    1
}

/// InvalidateRect(hwnd, rect, erase): the whole client area needs
/// painting (the rectangle is not tracked yet).
#[unsafe(no_mangle)]
pub extern "system" fn InvalidateRect(hwnd: Hwnd, _rect: *const [i32; 4], erase: i32) -> i32 {
    if hwnd == 0 {
        // Every window there is; ours, here.
        for i in 0..MAX_WINDOWS {
            if with(|s| s.windows[i].used && s.windows[i].parent == 0) {
                invalidate(hwnd_of(i), erase != 0);
            }
        }
    } else if ours(hwnd, b"InvalidateRect").is_some() {
        invalidate(hwnd, erase != 0);
    }
    // TRUE without such a window too, as on Windows, which says why.
    1
}

/// Our window `hwnd` is to be painted again, and erased before with
/// `erase`; nothing if it is gone.
pub(crate) fn invalidate(hwnd: Hwnd, erase: bool) {
    if window(hwnd).is_none() {
        return;
    }
    // Children paint over their parent's area: they are invalid with it,
    // but for those whose picture is their own (`system_paints`).
    let mut all = [0usize; 64];
    let n = crate::tree::subtree(hwnd, &mut all);
    with(|s| {
        for &h in &all[..n] {
            if let Some(i) = index_of(h) {
                let w = &mut s.windows[i];
                let paints = system_paints(w);
                w.invalid |= w.used && (h == hwnd || paints);
                w.erase |= w.used && (erase || h != hwnd) && paints;
            }
        }
    });
    wake();
}

#[unsafe(no_mangle)]
pub extern "system" fn ValidateRect(hwnd: Hwnd, _rect: *const [i32; 4]) -> i32 {
    if hwnd == 0 {
        // Windows takes it for "every window" and invalidates them all.
        return InvalidateRect(0, core::ptr::null(), 1);
    }
    let (Some(i), Some(_)) = (index_of(hwnd), ours(hwnd, b"ValidateRect")) else { return 0 };
    with(|s| {
        s.windows[i].invalid = false;
        i32::from(s.windows[i].used)
    })
}

/// InvalidateRgn: InvalidateRect without a rectangle. gala invalidates
/// the whole window either way: it keeps no update region (`invalid`,
/// ARCHITECTURE "Painting"), which is also what GetUpdateRect and
/// GetUpdateRgn answer with.
#[unsafe(no_mangle)]
pub extern "system" fn InvalidateRgn(hwnd: Hwnd, _region: usize, erase: i32) -> i32 {
    if hwnd != 0 && !exists(hwnd) {
        return 0;
    }
    InvalidateRect(hwnd, core::ptr::null(), erase)
}

/// The window LockWindowUpdate holds (0: none).
static LOCKED: AtomicUsize = AtomicUsize::new(0);

/// LockWindowUpdate: one window at a time can be locked, and NULL
/// unlocks it; locking another while one is locked fails. Unlocking
/// invalidates the window that was locked, which is what makes the
/// drawing a program held back appear.
///
/// gala does not hold the drawing back: what is drawn while the window
/// is locked is shown (a program locking a window to hide its flicker
/// still flickers). The lock is kept so the calls answer as Windows'
/// do; ROADMAP has the drawing side.
#[unsafe(no_mangle)]
pub extern "system" fn LockWindowUpdate(hwnd: Hwnd) -> i32 {
    if hwnd == 0 {
        let was = LOCKED.swap(0, Ordering::AcqRel);
        if was != 0 {
            InvalidateRect(was, core::ptr::null(), 1);
        }
        return 1;
    }
    if window(hwnd).is_none() {
        crate::set_last_error(1400); // ERROR_INVALID_WINDOW_HANDLE
        return 0;
    }
    match LOCKED.compare_exchange(0, hwnd, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => 1,
        Err(_) => 0,
    }
}

/// SetWindowContextHelpId: the help context a window carries (MFC and
/// the dialog manager keep it for F1, which WM_HELP then names).
#[unsafe(no_mangle)]
pub extern "system" fn SetWindowContextHelpId(hwnd: Hwnd, id: u32) -> i32 {
    if ours(hwnd, b"SetWindowContextHelpId").is_none() {
        return 0;
    }
    with(|s| {
        if let Some(i) = index_of(hwnd) {
            s.windows[i].help_id = id;
        }
    });
    1
}

/// GetWindowContextHelpId: the id SetWindowContextHelpId gave the
/// window (0: none).
#[unsafe(no_mangle)]
pub extern "system" fn GetWindowContextHelpId(hwnd: Hwnd) -> u32 {
    ours(hwnd, b"GetWindowContextHelpId").map_or(0, |w| w.help_id)
}

/// WinHelpW: gala has no help viewer, as Windows 11 has none for .hlp
/// files either. Quitting help (HELP_QUIT) has nothing to close and
/// succeeds; any other command is reported to the ledger with its
/// number and fails with ERROR_CALL_NOT_IMPLEMENTED, which is what a
/// program sees when no help is installed.
#[unsafe(no_mangle)]
pub extern "system" fn WinHelpW(_hwnd: Hwnd, _file: *const u16, command: u32, _data: usize) -> i32 {
    const HELP_QUIT: u32 = 0x0002;
    if command == HELP_QUIT {
        return 1;
    }
    unsupported(b"user32.dll!WinHelpW", command.into());
    crate::set_last_error(120); // ERROR_CALL_NOT_IMPLEMENTED
    0
}

/// RedrawWindow(hwnd, rect, region, flags): RDW_INVALIDATE (1) or
/// RDW_INTERNALPAINT (2) invalidate the window (with its children, as
/// InvalidateRect here; RDW_ERASE (4) asks for WM_ERASEBKGND),
/// RDW_VALIDATE (8) validates it, RDW_UPDATENOW (0x100) paints what is
/// invalid before returning. The rectangle and region are not kept:
/// the whole window is (in)validated. A NULL window is the desktop's,
/// which the compositor repaints itself.
#[unsafe(no_mangle)]
pub extern "system" fn RedrawWindow(
    hwnd: Hwnd,
    rect: *const [i32; 4],
    _region: Handle,
    flags: u32,
) -> i32 {
    if hwnd == 0 {
        return 1;
    }
    if ours(hwnd, b"RedrawWindow").is_none() {
        return 0;
    }
    if flags & 3 != 0 {
        InvalidateRect(hwnd, rect, i32::from(flags & 4 != 0));
    }
    if flags & 8 != 0 {
        ValidateRect(hwnd, rect);
    }
    if flags & 0x100 != 0 {
        UpdateWindow(hwnd);
    }
    1
}

// ---- Painting ----

#[repr(C)]
pub struct PaintStruct {
    hdc: Handle,
    erase: i32,
    paint: [i32; 4],
    restore: i32,
    inc_update: i32,
    reserved: [u8; 32],
}

impl PaintStruct {
    /// For BeginPaint to fill.
    pub(crate) const EMPTY: PaintStruct = PaintStruct {
        hdc: core::ptr::null_mut(),
        erase: 0,
        paint: [0; 4],
        restore: 0,
        inc_update: 0,
        reserved: [0; 32],
    };
}

/// A DC on the window's client area (a child's: its part of the
/// top-level window's buffer), registered as handed out (`keep_dc`).
fn client_dc(hwnd: Hwnd) -> Handle {
    let Some(g) = gdi() else { return core::ptr::null_mut() };
    let Some((root, offset, visible)) = crate::tree::placement(hwnd) else {
        return core::ptr::null_mut();
    };
    let (bw, bh) = buffer_size(&root);
    let hdc = if offset == (0, 0) && window(hwnd).is_some_and(|w| w.parent == 0) {
        (g.create_dc)(root.pixels, bw, bh, bw)
    } else {
        (g.create_child_dc)(root.pixels, bw, bh, bw, offset.0, offset.1, &visible)
    };
    keep_dc(hdc, hwnd);
    // The window's thread, not the one asking: what another thread draws
    // on this DC shows as it is drawn (`drew`), since no idle moment of
    // this window's thread need follow it.
    (g.set_dc_thread)(hdc, window(hwnd).map_or(0, |w| w.thread));
    hdc
}

/// gdi32 calls this when a thread that is not the window's has drawn on a
/// DC of it: what the window has drawn goes to the desktop now. On
/// Windows GDI drawing on a window DC reaches the device as it is drawn;
/// in gala it waits for the owning thread's idle moment (`flush`), which
/// a thread waiting for a message never reaches again -- and a swapchain
/// blits each frame from a presenter thread of its own (ARCHITECTURE
/// "Deferred presenting"; `paint_thread_test`, `d3d11_test`).
extern "system" fn drew(hdc: Handle) {
    let hwnd = dc_window(hdc as usize);
    if hwnd == 0 {
        return;
    }
    if !painting(hdc) {
        claim(hwnd);
    }
    if let Some((root, _)) = mark_dirty(hwnd) {
        flush_window(root);
    }
}

// ---- Window DCs a program keeps ----
//
// What a window's DC draws goes to the window's buffer and shows at
// ReleaseDC or EndPaint (`present`). A program may keep its DC instead
// (CS_OWNDC; an OpenGL program, whose SwapBuffers has the ICD draw the
// frame into it): at the thread's idle moments (`flush`) a DC still out
// shows the whole window the first time and from then on what it drew
// (its bounds, which gdi32 accumulates once asked: short GetDC/ReleaseDC
// pairs never pay for that). The table also answers WindowFromDC.

/// DCs out at once; more are not tracked (in the ledger: their drawing
/// shows at ReleaseDC only, and WindowFromDC gives NULL for them).
const KEPT_DCS: usize = 64;

#[derive(Clone, Copy)]
struct KeptDc {
    hdc: usize,
    hwnd: Hwnd,
    /// Bounds accumulate (it was out at an idle moment, or its window
    /// has no picture of its own: `claim`).
    bounded: bool,
    /// BeginPaint gave it.
    painting: bool,
}

const NO_KEPT: KeptDc = KeptDc { hdc: 0, hwnd: 0, bounded: false, painting: false };

struct KeptTable {
    lock: AtomicBool,
    dcs: UnsafeCell<[KeptDc; KEPT_DCS]>,
}

// SAFETY: `dcs` is only reached under `lock`.
unsafe impl Sync for KeptTable {}

static KEPT: KeptTable =
    KeptTable { lock: AtomicBool::new(false), dcs: UnsafeCell::new([NO_KEPT; KEPT_DCS]) };
/// How many entries are in use (`flush` skips the table when none).
static KEPT_COUNT: AtomicUsize = AtomicUsize::new(0);

fn with_kept<R>(f: impl FnOnce(&mut [KeptDc; KEPT_DCS]) -> R) -> R {
    while KEPT.lock.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        core::hint::spin_loop();
    }
    // SAFETY: the lock is held.
    let r = f(unsafe { &mut *KEPT.dcs.get() });
    KEPT.lock.store(false, Ordering::Release);
    r
}

fn keep_dc(hdc: Handle, hwnd: Hwnd) {
    if hdc.is_null() {
        return;
    }
    let kept = with_kept(|t| match t.iter_mut().find(|k| k.hdc == 0) {
        Some(k) => {
            *k = KeptDc { hdc: hdc as usize, hwnd, bounded: false, painting: false };
            KEPT_COUNT.fetch_add(1, Ordering::Relaxed);
            true
        }
        None => false,
    });
    if !kept {
        unsupported(b"user32.dll!GetDC(more DCs out than tracked)", KEPT_DCS as u64);
    }
}

/// Every DC still out draws into the buffer its own window has as it is
/// now: a window DC follows its window on Windows, so one taken before
/// a resize draws into the window afterwards and its clip box is the
/// new client area (`windc_test`). Without this a DC kept across a
/// resize still held the pixels it was made over, which the resize had
/// unmapped. Each is pointed at its own window's buffer, whichever
/// window was resized, so the pass says the same thing however it is
/// reached.
///
/// The entries are copied out before any of it, so that the window
/// state is never read with the table's lock held.
pub(crate) fn follow_buffer() {
    if KEPT_COUNT.load(Ordering::Relaxed) == 0 {
        return;
    }
    let Some(g) = gdi() else { return };
    let mut out = [NO_KEPT; KEPT_DCS];
    let mut n = 0;
    with_kept(|t| {
        for k in t.iter().filter(|k| k.hdc != 0) {
            out[n] = *k;
            n += 1;
        }
    });
    let mut moved = 0u64;
    for k in &out[..n] {
        let Some((owner, offset, visible)) = crate::tree::placement(k.hwnd) else {
            continue;
        };
        let (bw, bh) = buffer_size(&owner);
        let top = offset == (0, 0) && window(k.hwnd).is_some_and(|w| w.parent == 0);
        let bounds: *const [i32; 4] = if top { core::ptr::null() } else { &visible };
        // SAFETY: a DC gdi32 handed out, and the window's own buffer.
        if (g.repoint_dc)(k.hdc as Handle, owner.pixels, bw, bh, bw, offset.0, offset.1, bounds)
            != 0
        {
            moved += 1;
        }
    }
    if moved != 0 {
        reached(b"user32.dll!GetDC(DCs re-pointed at a new buffer)", moved);
    }
}

/// The DCs of windows that are gone: a DC still out when its window is
/// destroyed is destroyed with it on Windows, so what is asked of it
/// afterwards fails (SetPixel and GetPixel CLR_INVALID, GetClipBox
/// ERROR, GetDeviceCaps 0, ReleaseDC 0) rather than drawing into a
/// buffer nothing owns any more (`windc_test`).
pub(crate) fn drop_dcs_of_gone_windows() {
    if KEPT_COUNT.load(Ordering::Relaxed) == 0 {
        return;
    }
    let Some(g) = gdi() else { return };
    let mut out = [NO_KEPT; KEPT_DCS];
    let mut n = 0;
    with_kept(|t| {
        for k in t.iter().filter(|k| k.hdc != 0) {
            out[n] = *k;
            n += 1;
        }
    });
    let mut gone = 0u64;
    for k in &out[..n] {
        if crate::tree::placement(k.hwnd).is_some() {
            continue;
        }
        forget_dc(k.hdc as Handle);
        (g.delete_dc)(k.hdc as Handle);
        gone += 1;
    }
    if gone != 0 {
        reached(b"user32.dll!DestroyWindow(DCs still out)", gone);
    }
}

/// The DC is released (ReleaseDC, EndPaint).
fn forget_dc(hdc: Handle) {
    with_kept(|t| {
        if let Some(k) = t.iter_mut().find(|k| k.hdc == hdc as usize) {
            *k = NO_KEPT;
            KEPT_COUNT.fetch_sub(1, Ordering::Relaxed);
        }
    });
}

/// Whether BeginPaint gave this DC.
fn painting(hdc: Handle) -> bool {
    with_kept(|t| t.iter().any(|k| k.hdc == hdc as usize && k.painting))
}

/// The window a DC handed out draws on (WindowFromDC), or 0.
pub(crate) fn dc_window(hdc: usize) -> Hwnd {
    if hdc == 0 || KEPT_COUNT.load(Ordering::Relaxed) == 0 {
        return 0;
    }
    with_kept(|t| t.iter().find(|k| k.hdc == hdc).map_or(0, |k| k.hwnd))
}

/// Marks what DCs still out drew as due for the desktop (`flush`).
fn present_kept() {
    if KEPT_COUNT.load(Ordering::Relaxed) == 0 {
        return;
    }
    let Some(g) = gdi() else { return };
    let kept = with_kept(|t| *t);
    for k in kept.iter().filter(|k| k.hdc != 0) {
        if window(k.hwnd).is_none() {
            // Its window is gone: nothing to show.
            continue;
        }
        let hdc = k.hdc as Handle;
        let drew = if k.bounded {
            let mut drawn = [0i32; 4];
            // DCB_RESET (1); DCB_SET (3) when something was drawn.
            (g.get_bounds)(hdc, &mut drawn, 1) & 3 == 3
        } else {
            // DCB_ENABLE | DCB_RESET: accumulate from now on; what it drew
            // before is not known, so all of it shows once.
            (g.set_bounds)(hdc, core::ptr::null(), 4 | 1);
            with_kept(|t| {
                if let Some(e) = t.iter_mut().find(|e| e.hdc == k.hdc) {
                    e.bounded = true;
                }
            });
            true
        };
        if drew {
            if !k.painting {
                claim(k.hwnd);
            }
            mark_dirty(k.hwnd);
        }
    }
}

/// A DC over `pixels` (w x h, rows `stride` pixels apart), or null.
pub(crate) fn surface_dc(pixels: *mut u32, w: i32, h: i32, stride: i32) -> Handle {
    gdi().map_or(core::ptr::null_mut(), |g| (g.create_dc)(pixels, w, h, stride))
}

pub(crate) fn free_surface_dc(hdc: Handle) {
    if let Some(g) = gdi() {
        (g.delete_dc)(hdc);
    }
}

/// Shows a top-level window's menu bar rows on the desktop.
pub(crate) fn present_bar(hwnd: Hwnd) {
    let Some(w) = window(hwnd) else { return };
    if w.desktop == 0 || !w.visible || w.bar == 0 || w.pixels.is_null() {
        return;
    }
    // SAFETY: the window's own buffer: `bar` rows of `cw` pixels first.
    unsafe {
        GalaWindowPresent(
            w.desktop,
            0,
            0,
            w.cw as u32,
            w.bar as u32,
            buffer_base(&w),
            (w.cw * 4) as usize,
        )
    };
}

/// How long drawing that goes on without a break (no idle moment) may
/// stay off the screen, in ms.
const PRESENT_LAG: u32 = 50;

/// Shows the window's area (of its top-level window's buffer) on the
/// desktop: not at once, but at the thread's next idle moment (`flush`:
/// no message to retrieve, or about to wait), so the many draws of one
/// change reach the desktop as one copy. A resize repaints every child,
/// and every GetDC/ReleaseDC pair ends here, also one that only measured
/// text (wx does that often); copying and composing each of them on its
/// own made FileZilla's repaint after a snap take seconds under emulation
/// (a screendump then caught it half done). Drawing that goes on without
/// a break still shows every PRESENT_LAG ms.
pub(crate) fn present(hwnd: Hwnd) {
    if let Some((root, true)) = mark_dirty(hwnd) {
        flush_window(root);
    }
}

/// Adds the window's area to its top-level window's damage: that
/// window's slot, and whether its damage is older than PRESENT_LAG.
fn mark_dirty(hwnd: Hwnd) -> Option<(usize, bool)> {
    let i = index_of(hwnd)?;
    // SAFETY: a plain call.
    let now = unsafe { GetTickCount() };
    with(|s| {
        if !s.windows[i].used {
            return None;
        }
        let (root, _, [l, t, r, b]) = crate::tree::place_in(s, i);
        if r <= l || b <= t {
            return None;
        }
        let w = &mut s.windows[root];
        if w.unredirected {
            return None;
        }
        w.dirty = if w.dirty[2] <= w.dirty[0] {
            w.dirty_at = now;
            [l, t, r, b]
        } else {
            crate::rect::union(w.dirty, [l, t, r, b])
        };
        Some((root, now.wrapping_sub(w.dirty_at) >= PRESENT_LAG))
    })
}

/// Copies top-level window `i`'s drawn part to the desktop.
fn flush_window(i: usize) {
    let taken = with(|s| {
        let w = &mut s.windows[i];
        if !w.used || w.dirty[2] <= w.dirty[0] {
            return None;
        }
        let d = core::mem::take(&mut w.dirty);
        Some((*w, d))
    });
    let Some((root, d)) = taken else { return };
    // Within the buffer (it may have shrunk since).
    let [l, t, r, b] = [d[0].max(0), d[1].max(0), d[2].min(root.cw), d[3].min(root.ch)];
    if r <= l || b <= t || root.desktop == 0 || root.pixels.is_null() {
        return;
    }
    // SAFETY: the top-level window's own buffer; the rectangle is inside.
    unsafe {
        GalaWindowPresent(
            root.desktop,
            l,
            t + root.bar,
            (r - l) as u32,
            (b - t) as u32,
            root.pixels.add((t * root.cw + l) as usize),
            (root.cw * 4) as usize,
        )
    };
}

/// Shows what was drawn and not yet shown, for every window (`present`,
/// and what DCs still out drew: `present_kept`).
pub(crate) fn flush() {
    present_kept();
    let mut pending = [0u64; MAX_WINDOWS / 64];
    let any = with(|s| {
        let mut any = false;
        for (i, w) in s.windows.iter().enumerate() {
            if w.used && w.dirty[2] > w.dirty[0] {
                pending[i / 64] |= 1 << (i % 64);
                any = true;
            }
        }
        any
    });
    if !any {
        return;
    }
    for i in 0..MAX_WINDOWS {
        if pending[i / 64] & (1 << (i % 64)) != 0 {
            flush_window(i);
        }
    }
}

/// BeginPaint: a DC on the client area, the area to paint (all of it),
/// WM_ERASEBKGND first if the background needs erasing; the window is
/// valid again.
#[unsafe(no_mangle)]
pub extern "system" fn BeginPaint(hwnd: Hwnd, ps: *mut PaintStruct) -> Handle {
    let (Some(i), Some(w)) = (index_of(hwnd), ours(hwnd, b"BeginPaint")) else {
        return core::ptr::null_mut();
    };
    let hdc = client_dc(hwnd);
    if hdc.is_null() {
        return hdc;
    }
    with_kept(|t| {
        if let Some(k) = t.iter_mut().find(|k| k.hdc == hdc as usize) {
            k.painting = true;
        }
    });
    let erase = with(|s| {
        let w = &mut s.windows[i];
        w.invalid = false;
        core::mem::replace(&mut w.erase, false)
    });
    let erased = erase && SendMessageW(hwnd, WM_ERASEBKGND, hdc as usize, 0) != 0;
    // SAFETY: the caller's PAINTSTRUCT.
    unsafe {
        *ps = PaintStruct {
            hdc,
            erase: i32::from(erase && !erased),
            paint: [0, 0, w.cw, w.ch],
            restore: 0,
            inc_update: 0,
            reserved: [0; 32],
        };
    }
    hdc
}

#[unsafe(no_mangle)]
pub extern "system" fn EndPaint(hwnd: Hwnd, ps: *const PaintStruct) -> i32 {
    if ours(hwnd, b"EndPaint").is_none() {
        return 0;
    }
    present(hwnd);
    // SAFETY: the PAINTSTRUCT BeginPaint filled.
    let hdc = unsafe { (*ps).hdc };
    forget_dc(hdc);
    if let Some(g) = gdi() {
        (g.delete_dc)(hdc);
    }
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn GetDC(hwnd: Hwnd) -> Handle {
    if matches!(hwnd, 0 | crate::tree::DESKTOP) {
        return crate::icon::screen_dc();
    }
    match window(hwnd) {
        Some(_) => {
            let hdc = client_dc(hwnd);
            if unredirected(hwnd) {
                // What it draws decides (`claim`): its bounds from the
                // start.
                if let Some(g) = gdi() {
                    (g.set_bounds)(hdc, core::ptr::null(), 4 | 1);
                }
                with_kept(|t| {
                    if let Some(k) = t.iter_mut().find(|k| k.hdc == hdc as usize) {
                        k.bounded = true;
                    }
                });
            }
            hdc
        }
        // Another process's window: its surface.
        None => crate::surface::foreign_dc(hwnd),
    }
}

/// ReleaseDC: what was drawn shows.
#[unsafe(no_mangle)]
pub extern "system" fn ReleaseDC(hwnd: Hwnd, hdc: Handle) -> i32 {
    if matches!(hwnd, 0 | crate::tree::DESKTOP) {
        return gdi().map_or(0, |g| (g.delete_dc)(hdc));
    }
    if window(hwnd).is_none() {
        return crate::surface::release_foreign(hwnd, hdc).unwrap_or(0);
    }
    if unredirected(hwnd) {
        let mut drawn = [0i32; 4];
        // DCB_SET (3): something was drawn.
        if gdi().is_some_and(|g| (g.get_bounds)(hdc, &mut drawn, 0) & 3 == 3) {
            claim(hwnd);
        }
    }
    present(hwnd);
    forget_dc(hdc);
    gdi().map_or(0, |g| (g.delete_dc)(hdc))
}

/// GetSysColor: gala's colours (COLORREF).
#[unsafe(no_mangle)]
pub extern "system" fn GetSysColor(index: i32) -> u32 {
    match index {
        5 => 0x00ff_ffff,      // COLOR_WINDOW
        8 | 18 => 0x0000_0000, // COLOR_WINDOWTEXT, COLOR_BTNTEXT
        15 => 0x00f0_f0f0,     // COLOR_BTNFACE
        13 => 0x00d7_7800,     // COLOR_HIGHLIGHT
        14 => 0x00ff_ffff,     // COLOR_HIGHLIGHTTEXT
        1 => 0x00a5_6e3a,      // COLOR_DESKTOP (the desktop's colour)
        _ => 0x00c0_c0c0,
    }
}

static SYS_BRUSHES: [AtomicUsize; 32] = [const { AtomicUsize::new(0) }; 32];

#[unsafe(no_mangle)]
pub extern "system" fn GetSysColorBrush(index: i32) -> Handle {
    let Some(slot) = SYS_BRUSHES.get(index as usize) else { return core::ptr::null_mut() };
    let b = slot.load(Ordering::Acquire);
    if b != 0 {
        return b as Handle;
    }
    let Some(g) = gdi() else { return core::ptr::null_mut() };
    let new = (g.solid_brush)(GetSysColor(index)) as usize;
    match slot.compare_exchange(0, new, Ordering::AcqRel, Ordering::Acquire) {
        Ok(_) => new as Handle,
        Err(other) => other as Handle,
    }
}

/// FillRect(hdc, rect, brush): the brush (or system colour index + 1)
/// over the rectangle.
#[unsafe(no_mangle)]
pub extern "system" fn FillRect(hdc: Handle, rect: *const [i32; 4], brush: Handle) -> i32 {
    let Some(g) = gdi() else { return 0 };
    let brush = if (brush as usize) <= 32 { GetSysColorBrush(brush as i32 - 1) } else { brush };
    if brush.is_null() {
        return 0;
    }
    // SAFETY: the caller's RECT.
    let [l, t, r, b] = unsafe { *rect };
    let old = (g.select)(hdc, brush);
    let ok = (g.pat_blt)(hdc, l, t, r - l, b - t, 0x00f0_0021); // PATCOPY
    if !old.is_null() {
        (g.select)(hdc, old);
    }
    ok
}

// ---- Messages ----

/// DefWindowProcW: WM_NCCREATE succeeds, WM_CLOSE destroys the window,
/// WM_ERASEBKGND fills the class background, WM_PAINT validates.
/// Shows a top-level window's icon on its taskbar button: its own
/// (WM_SETICON, big before small) or its class's.
pub(crate) fn show_icon(hwnd: Hwnd) {
    let Some(w) = window(hwnd) else { return };
    if w.desktop == 0 || w.parent != 0 {
        return;
    }
    let class = with(|s| s.classes[w.class]);
    let h = [w.icon, w.icon_small, class.icon, class.icon_small]
        .into_iter()
        .find(|&h| h != 0)
        .unwrap_or(0);
    let mut px = [0u32; 64 * 64];
    let size = if h == 0 { None } else { crate::icon::argb(h, &mut px) };
    // SAFETY: our pixels, size x size of them (none: no icon).
    unsafe {
        match size {
            Some(n) => GalaWindowSetIcon(w.desktop, px.as_ptr(), n),
            None => GalaWindowSetIcon(w.desktop, core::ptr::null(), 0),
        }
    };
}

#[unsafe(no_mangle)]
pub extern "system" fn DefWindowProcW(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize {
    if index_of(hwnd).is_none() && !exists(hwnd) {
        return 0;
    }
    if let Some(r) = crate::pointer::def_window_proc(hwnd, msg, wparam, lparam) {
        return r;
    }
    if let Some(r) = crate::tree::def_window_proc(hwnd, msg, wparam, lparam) {
        return r;
    }
    match msg {
        WM_NCCREATE => 1,
        // Activated and not minimized: the window takes the focus (unless
        // it is already in it).
        WM_ACTIVATE => {
            if wparam & 0xffff != WA_INACTIVE && wparam >> 16 == 0 {
                let focus = crate::tree::GetFocus();
                if focus == 0 || crate::tree::GetAncestor(focus, 2) != hwnd {
                    crate::tree::SetFocus(hwnd);
                }
            }
            0
        }
        // The desktop draws gala's frames and handles clicks on them, so
        // what reaches a window is its client area.
        WM_NCHITTEST => HTCLIENT,
        // The caption's state: nothing to draw (the desktop draws it);
        // TRUE lets the change proceed.
        WM_NCACTIVATE => 1,
        // Alt+F4 (the Alt bit is lParam's bit 29) while the Alt key is
        // held: WM_SYSCOMMAND SC_CLOSE posted to the top-level window. The
        // message alone, given to DefWindowProc while Alt is not held,
        // leaves the window on Windows (measured on 26200, issue #59);
        // that the thread's key state is what it checks is gala's reading
        // of that (not measured with Alt held).
        WM_SYSKEYDOWN if wparam == 0x73 && lparam & (1 << 29) != 0 && key_down(VK_MENU) => {
            let top = crate::tree::GetAncestor(hwnd, 2);
            PostMessageW(if top == 0 { hwnd } else { top }, 0x0112, 0xf060, 0);
            0
        }
        // gala's frame around a top-level window's client area: the
        // border, the caption and a menu bar.
        WM_NCCALCSIZE => {
            if let Some(w) = window(hwnd)
                && w.parent == 0
                && !w.popup
                && lparam != 0
            {
                // SAFETY: the RECT (or NCCALCSIZE_PARAMS, which starts
                // with it) the message carries.
                let r = unsafe { &mut *(lparam as *mut [i32; 4]) };
                r[0] += BORDER;
                r[1] += BORDER + CAPTION + w.bar;
                r[2] -= BORDER;
                r[3] -= BORDER;
            }
            0
        }
        // WM_SETICON: ICON_BIG (1) or ICON_SMALL (0); the previous one.
        WM_SETICON => {
            let Some(i) = index_of(hwnd) else { return 0 };
            let old = with(|s| {
                let w = &mut s.windows[i];
                let slot = if wparam == 1 { &mut w.icon } else { &mut w.icon_small };
                core::mem::replace(slot, lparam as usize)
            });
            show_icon(hwnd);
            old as isize
        }
        // WM_GETICON: ICON_BIG, ICON_SMALL, or ICON_SMALL2 (2: the small
        // one, else the big one).
        WM_GETICON => {
            let Some(w) = window(hwnd) else { return 0 };
            (match wparam {
                1 => w.icon,
                2 if w.icon_small == 0 => w.icon,
                _ => w.icon_small,
            }) as isize
        }
        // The controls' colours: text in COLOR_WINDOWTEXT on the face
        // (COLOR_3DFACE), or on COLOR_WINDOW for edits and list boxes.
        0x0132..=0x0138 => {
            let face = if msg == 0x0133 || msg == 0x0134 { 5 } else { 15 };
            static SET_TEXT: AtomicUsize = AtomicUsize::new(0);
            static SET_BK: AtomicUsize = AtomicUsize::new(0);
            let (t, b) = (
                crate::icon::gdi_proc(&SET_TEXT, b"SetTextColor\0"),
                crate::icon::gdi_proc(&SET_BK, b"SetBkColor\0"),
            );
            if t != 0 && b != 0 {
                type SetColor = extern "system" fn(Handle, u32) -> u32;
                // SAFETY: gdi32's functions of those names.
                let (t, b) = unsafe {
                    (
                        core::mem::transmute::<usize, SetColor>(t),
                        core::mem::transmute::<usize, SetColor>(b),
                    )
                };
                t(wparam as Handle, GetSysColor(8));
                b(wparam as Handle, GetSysColor(face));
            }
            GetSysColorBrush(face) as isize
        }
        WM_CLOSE => {
            DestroyWindow(hwnd);
            0
        }
        WM_ERASEBKGND => {
            let Some(w) = window(hwnd) else { return 0 };
            let background = with(|s| s.classes[w.class].background);
            if background == 0 {
                return 0;
            }
            FillRect(wparam as Handle, &[0, 0, w.cw, w.ch], background as Handle);
            1
        }
        WM_PAINT => {
            let mut ps = PaintStruct {
                hdc: core::ptr::null_mut(),
                erase: 0,
                paint: [0; 4],
                restore: 0,
                inc_update: 0,
                reserved: [0; 32],
            };
            if !BeginPaint(hwnd, &mut ps).is_null() {
                EndPaint(hwnd, &ps);
            }
            0
        }
        _ => 0,
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn DefWindowProcA(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize {
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

#[unsafe(no_mangle)]
pub extern "system" fn SendMessageA(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize {
    SendMessageW(hwnd, msg, wparam, lparam)
}

/// The window with the mouse capture (SetCapture), the one last shown or
/// clicked (GetForegroundWindow), and the pointer's last known screen
/// position (from mouse messages).
static CAPTURE: AtomicUsize = AtomicUsize::new(0);
static FOREGROUND: AtomicUsize = AtomicUsize::new(0);

/// The foreground window changes: EVENT_SYSTEM_FOREGROUND when it is
/// another. ShowWindow, SetForegroundWindow and SetWindowPos activate
/// through it.
pub(crate) fn set_foreground(hwnd: Hwnd) {
    activate(hwnd, WA_ACTIVE);
}

/// A left-button press at client point `lparam` of top-level window
/// `top`, which draws its own frame: HTCAPTION from its WM_NCHITTEST (the
/// screen point) makes the desktop drag it, a border (HTLEFT..
/// HTBOTTOMRIGHT) resize it; otherwise the press goes to the window under
/// it as usual.
fn nc_down(top: Hwnd, wparam: usize, lparam: isize) {
    let Some(w) = window(top) else { return };
    let (cx, cy) = (lparam as i16 as i32, (lparam >> 16) as i16 as i32);
    let (b, t) = desktop_frame(&w);
    let (sx, sy) = (w.x + b + cx, w.y + t + cy);
    let screen = (sx as u16 as isize) | (sy as u16 as isize) << 16;
    let hit = SendMessageW(top, WM_NCHITTEST, 0, screen);
    if hit == HTCAPTION && w.desktop != 0 {
        // SAFETY: our desktop window.
        unsafe { GalaWindowDrag(w.desktop) };
        return;
    }
    // HTLEFT..HTBOTTOMRIGHT (10..17): the desktop's edges (1 left, 2 top,
    // 4 right, 8 bottom).
    let edges = match hit {
        10 => 1,
        11 => 4,
        12 => 2,
        13 => 2 | 1,
        14 => 2 | 4,
        15 => 8,
        16 => 8 | 1,
        17 => 8 | 4,
        _ => 0,
    };
    if edges != 0 && w.desktop != 0 {
        // SAFETY: our desktop window.
        unsafe { GalaWindowResize(w.desktop, edges) };
        return;
    }
    let (to, lparam) = crate::tree::route(top, 0x0201, lparam);
    SendMessageW(to, 0x0201, wparam, lparam);
}

/// Top-level window `hwnd` becomes the active (and foreground) window, as
/// on Windows: the one it replaces gets WM_NCACTIVATE (FALSE) and
/// WM_ACTIVATE (WA_INACTIVE, lParam the new one) and loses the focus;
/// `hwnd` gets WM_NCACTIVATE (TRUE) and WM_ACTIVATE (`state`, lParam the
/// old one), whose DefWindowProc gives it the focus. Programs keep their
/// keyboard focus by these (Chromium's views take keys only once their
/// window is activated).
///
/// One on a desktop that is not the user's (`tree::off_screen`) is
/// activated for its thread alone: there is one foreground window, and it
/// is on the user's.
pub(crate) fn activate(hwnd: Hwnd, state: usize) {
    let old = if crate::tree::off_screen(hwnd) {
        crate::input::active_of(window(hwnd).map_or(0, |w| w.thread))
    } else {
        FOREGROUND.swap(hwnd, Ordering::Relaxed)
    };
    if old == hwnd {
        return;
    }
    // The foreground window is the desktop's one notion; the active
    // window is per input state, and the threads that share one see the
    // same (crate::input, AttachThreadInput).
    let (thread, old_thread) =
        (window(hwnd).map_or(0, |w| w.thread), window(old).map_or(0, |w| w.thread));
    crate::input::activated(thread, hwnd, old_thread, old);
    use crate::winevent::{CHILDID_SELF, EVENT_SYSTEM_FOREGROUND, OBJID_WINDOW, raise};
    raise(EVENT_SYSTEM_FOREGROUND, hwnd, OBJID_WINDOW, CHILDID_SELF);
    if let Some(w) = window(old) {
        SendMessageW(old, WM_NCACTIVATE, 0, 0);
        SendMessageW(old, WM_ACTIVATE, WA_INACTIVE | usize::from(w.iconic) << 16, hwnd as isize);
        // The focus leaves the window when no window of ours takes it.
        let focus = crate::tree::GetFocus();
        if window(hwnd).is_none() && focus != 0 && crate::tree::GetAncestor(focus, 2) == old {
            crate::tree::SetFocus(0);
        }
    }
    if let Some(w) = window(hwnd) {
        // Its owner's last active popup (GetLastActivePopup).
        if let Some(o) = (w.owner != 0).then(|| index_of(w.owner)).flatten() {
            with(|s| s.windows[o].last_popup = hwnd);
        }
        SendMessageW(hwnd, WM_NCACTIVATE, 1, 0);
        SendMessageW(hwnd, WM_ACTIVATE, state | usize::from(w.iconic) << 16, old as isize);
    }
}
static CURSOR: AtomicUsize = AtomicUsize::new(0);
/// The time and pointer position (packed as GetMessagePos's) of the last
/// message GetMessage or PeekMessage retrieved.
static LAST_TIME: AtomicU32 = AtomicU32::new(0);
static LAST_POS: AtomicUsize = AtomicUsize::new(0);
/// The window TrackMouseEvent's TME_LEAVE watches (WM_MOUSELEAVE when the
/// pointer goes to another window).
static TRACKED: AtomicUsize = AtomicUsize::new(0);

const WM_MOUSELEAVE: u32 = 0x02a3;
const TME_LEAVE: u32 = 0x2;
const TME_CANCEL: u32 = 0x8000_0000;
const TME_QUERY: u32 = 0x4000_0000;

/// TrackMouseEvent(tme): TME_LEAVE, a WM_MOUSELEAVE when the pointer leaves
/// the window (once); TME_CANCEL ends it, TME_QUERY tells it. Hover
/// tracking (TME_HOVER) is accepted but sends nothing yet.
#[unsafe(no_mangle)]
pub extern "system" fn TrackMouseEvent(tme: *mut u8) -> i32 {
    if tme.is_null() {
        set_last_error(87);
        return 0;
    }
    // SAFETY: the caller's TRACKMOUSEEVENT: cbSize, dwFlags, hwndTrack,
    // dwHoverTime.
    let (flags_at, hwnd_at) = unsafe { (tme.add(4) as *mut u32, tme.add(8) as *mut Hwnd) };
    // SAFETY: as above.
    let (flags, hwnd) = unsafe { (flags_at.read_unaligned(), hwnd_at.read_unaligned()) };
    if flags & TME_QUERY != 0 {
        let t = TRACKED.load(Ordering::Relaxed);
        // SAFETY: as above.
        unsafe {
            flags_at.write_unaligned(if t != 0 { TME_LEAVE } else { 0 });
            hwnd_at.write_unaligned(t);
        }
        return 1;
    }
    if window(hwnd).is_none() {
        set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return 0;
    }
    if flags & TME_LEAVE != 0 {
        if flags & TME_CANCEL != 0 {
            let _ = TRACKED.compare_exchange(hwnd, 0, Ordering::Relaxed, Ordering::Relaxed);
        } else {
            TRACKED.store(hwnd, Ordering::Relaxed);
        }
    }
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn GetMessageTime() -> i32 {
    LAST_TIME.load(Ordering::Relaxed) as i32
}

#[unsafe(no_mangle)]
pub extern "system" fn GetMessagePos() -> u32 {
    LAST_POS.load(Ordering::Relaxed) as u32
}

#[unsafe(no_mangle)]
pub extern "system" fn SetCapture(hwnd: Hwnd) -> Hwnd {
    if hwnd != 0 && !exists(hwnd) {
        return 0;
    }
    CAPTURE.swap(hwnd, Ordering::Relaxed)
}

/// A window that goes no longer has the capture.
pub(crate) fn release_capture_of(hwnd: Hwnd) {
    let _ = CAPTURE.compare_exchange(hwnd, 0, Ordering::Relaxed, Ordering::Relaxed);
}

#[unsafe(no_mangle)]
pub extern "system" fn ReleaseCapture() -> i32 {
    CAPTURE.store(0, Ordering::Relaxed);
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn GetCapture() -> Hwnd {
    CAPTURE.load(Ordering::Relaxed)
}

/// GetForegroundWindow: the window of ours last shown or clicked (gala's
/// user32 sees only its own process's windows), else NULL; NULL also for
/// a thread on another desktop than that window's.
#[unsafe(no_mangle)]
pub extern "system" fn GetForegroundWindow() -> Hwnd {
    let h = FOREGROUND.load(Ordering::Relaxed);
    match window(h) {
        Some(w) if crate::winsta::same_desktop(w.thread, me()) => h,
        _ => 0,
    }
}

/// GetCursorPos: where the last mouse message put the pointer (screen
/// coordinates); (0, 0) before any.
#[unsafe(no_mangle)]
pub extern "system" fn GetCursorPos(point: *mut [i32; 2]) -> i32 {
    if point.is_null() {
        return 0;
    }
    let packed = CURSOR.load(Ordering::Relaxed);
    // SAFETY: the caller's POINT.
    unsafe { *point = [(packed & 0xffff) as i16 as i32, (packed >> 16) as i16 as i32] };
    1
}

/// FindWindowW: a top-level window of the calling thread's desktop, any
/// process's, with that class (NULL: any) and title (NULL: any), else
/// NULL.
#[unsafe(no_mangle)]
pub extern "system" fn FindWindowW(class: *const u16, title: *const u16) -> Hwnd {
    crate::foreign::find_any(class, title)
}

/// FindWindowExW(parent, after, class, title): the next child of
/// `parent` (NULL: the desktop's top-level windows, then its message-only
/// ones; HWND_MESSAGE: those) after `after` with that class and title.
#[unsafe(no_mangle)]
pub extern "system" fn FindWindowExW(
    parent: Hwnd,
    after: Hwnd,
    class: *const u16,
    title: *const u16,
) -> Hwnd {
    if parent == 0 && after == 0 {
        return crate::foreign::find_any(class, title);
    }
    let parent = if parent == crate::tree::DESKTOP { 0 } else { parent };
    if parent != 0 && parent != crate::foreign::HWND_MESSAGE && !exists(parent) {
        return 0;
    }
    crate::foreign::find(parent, after, class, title)
}

#[unsafe(no_mangle)]
pub extern "system" fn FindWindowExA(
    parent: Hwnd,
    after: Hwnd,
    class: *const u8,
    title: *const u8,
) -> Hwnd {
    let mut c = [0u16; 64];
    let mut t = [0u16; 256];
    let wc = if class.is_null() || (class as usize) <= 0xffff {
        class.cast()
    } else {
        ansi_into(class, &mut c)
    };
    let wt = if title.is_null() { core::ptr::null() } else { ansi_into(title, &mut t) };
    FindWindowExW(parent, after, wc, wt)
}

/// The name of our class with atom `atom`.
pub(crate) fn class_name(atom: u16) -> Option<[u16; 64]> {
    with(|s| s.classes.iter().find(|c| c.used && c.atom == atom).map(|c| c.spelled))
}

#[unsafe(no_mangle)]
pub extern "system" fn FindWindowA(class: *const u8, title: *const u8) -> Hwnd {
    let mut c = [0u16; 64];
    let mut t = [0u16; 256];
    let wc = if class.is_null() { core::ptr::null() } else { ansi_into(class, &mut c) };
    let wt = if title.is_null() { core::ptr::null() } else { ansi_into(title, &mut t) };
    FindWindowW(wc, wt)
}

/// An ANSI string (or NULL, or an id below 0x10000) as UTF-16 in `buf`.
pub(crate) fn ansi_into_ptr(s: *const u8, buf: &mut [u16]) -> *const u16 {
    if (s as usize) < 0x10000 {
        return s.cast();
    }
    ansi_into(s, buf)
}

/// `s` (ANSI, NUL-terminated) as UTF-16 in `buf` (Latin-1, truncated).
fn ansi_into(s: *const u8, buf: &mut [u16]) -> *const u16 {
    let mut i = 0;
    // SAFETY: the caller's NUL-terminated string.
    unsafe {
        while i + 1 < buf.len() && *s.add(i) != 0 {
            buf[i] = u16::from(*s.add(i));
            i += 1;
        }
    }
    buf[i] = 0;
    buf.as_ptr()
}

const QS_KEY: u32 = 0x1;
const QS_MOUSEMOVE: u32 = 0x2;
const QS_MOUSEBUTTON: u32 = 0x4;
const QS_POSTMESSAGE: u32 = 0x8;
const QS_PAINT: u32 = 0x20;
const QS_TIMER: u32 = 0x10;
const QS_SENDMESSAGE: u32 = 0x40;

/// GetQueueStatus(flags): what is in this thread's queue (high word) and,
/// as gala keeps no "since last call" state, the same in the low word. A
/// message another thread or process sent counts and is left alone, as in
/// the waits: only what retrieves messages runs its window's procedure.
#[unsafe(no_mangle)]
pub extern "system" fn GetQueueStatus(flags: u32) -> u32 {
    pump_posted();
    let thread = me();
    let mut have = with(|s| {
        let mut have = 0;
        for q in s.queue.iter().filter(|q| q.used && q.thread == thread) {
            have |= match q.msg.message {
                0x0100..=0x0109 => QS_KEY,
                0x0200 => QS_MOUSEMOVE,
                0x0201..=0x020d => QS_MOUSEBUTTON,
                _ => QS_POSTMESSAGE,
            };
        }
        if (0..s.windows.len()).any(|i| {
            let w = &s.windows[i];
            w.used && w.thread == thread && w.invalid && crate::tree::shown(s, i)
        }) {
            have |= QS_PAINT;
        }
        have
    });
    if crate::timer::wait_ms() == 0 {
        have |= QS_TIMER;
    }
    if flags & QS_SENDMESSAGE != 0 && crate::foreign::sent_waits() {
        have |= QS_SENDMESSAGE;
    }
    have &= flags;
    have << 16 | have
}

/// GetInputState(): whether this thread's queue holds a key or a mouse
/// button -- what GetQueueStatus answers for those two, as a flag. The
/// mouse merely moving is not input here, which Windows' own two flags
/// say (QS_KEY and QS_MOUSEBUTTON, not QS_MOUSEMOVE), and a posted
/// message is not either. The last error is left alone.
#[unsafe(no_mangle)]
pub extern "system" fn GetInputState() -> i32 {
    i32::from(GetQueueStatus(QS_KEY | QS_MOUSEBUTTON) >> 16 != 0)
}

/// SendMessageW: the window procedure, called now on this thread, or on
/// the window's thread (another one of ours or another process's) through
/// the kernel. 0 with ERROR_INVALID_WINDOW_HANDLE for no window (a
/// thread's windows go when it ends).
#[unsafe(no_mangle)]
pub extern "system" fn SendMessageW(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> isize {
    match send_with(hwnd, msg, wparam, lparam, crate::foreign::WAIT) {
        Ok(r) => r,
        Err(e) => {
            set_last_error(e);
            0
        }
    }
}

/// Whether `hwnd` is a window of the calling thread, or one of ours whose
/// message user32 itself answers on any thread.
fn handled_here(hwnd: Hwnd, msg: u32) -> bool {
    window(hwnd).is_some_and(|w| {
        w.thread == me()
            || msg == crate::track::GALA_MENU
            || msg == crate::uia::GALA_UIA
            || msg == crate::tree::GALA_SETWINDOWPOS
            || msg == crate::tree::GALA_SHOWWINDOW
            || msg == crate::tree::GALA_SETPARENT
    })
}

/// SendMessage the way `mode` says (crate::foreign::Mode): the result, or
/// the error code. A window of the calling thread is called directly
/// whatever the mode.
pub(crate) fn send_with(
    hwnd: Hwnd,
    msg: u32,
    wparam: usize,
    lparam: isize,
    mode: crate::foreign::Mode,
) -> Result<isize, u32> {
    // Another process's window: through the kernel, the pointers
    // marshaled.
    if hwnd != 0
        && index_of(hwnd).is_none()
        && let Some(r) = crate::foreign::send_remote(hwnd, msg, wparam, lparam, mode)
    {
        return r;
    }
    // gala's menu message for UI Automation: user32's own.
    if msg == crate::track::GALA_MENU && window(hwnd).is_some() {
        return Ok(crate::track::menu_message(hwnd, wparam, lparam));
    }
    // Another process's UI Automation asking our provider: user32's own,
    // handed to our UIAutomationCore.
    if msg == crate::uia::GALA_UIA && window(hwnd).is_some() {
        return Ok(crate::uia::uia_message(hwnd, wparam, lparam));
    }
    // Another process's SetWindowPos of our window: user32's own too.
    if msg == crate::tree::GALA_SETWINDOWPOS && window(hwnd).is_some() {
        return Ok(crate::tree::set_window_pos_message(hwnd, lparam));
    }
    // And its ShowWindow of our window.
    if msg == crate::tree::GALA_SHOWWINDOW && window(hwnd).is_some() {
        return Ok(ShowWindow(hwnd, wparam as u32 as i32) as isize);
    }
    // Another process adopting it.
    if msg == crate::tree::GALA_SETPARENT && window(hwnd).is_some() {
        return Ok(crate::tree::SetParent(hwnd, wparam) as isize);
    }
    // Its parent, another process's, is being destroyed.
    if msg == crate::tree::GALA_DESTROYWINDOW && window(hwnd).is_some_and(|w| w.thread == me()) {
        return Ok(DestroyWindow(hwnd) as isize);
    }
    // A window of another thread of ours: its procedure runs on that
    // thread, when it next calls a message function.
    if let Some(w) = window(hwnd)
        && w.thread != me()
    {
        return crate::foreign::send_to_thread(hwnd, msg, wparam, lparam, mode);
    }
    // WH_CALLWNDPROC sees it first: a CWPSTRUCT (lParam, wParam, message,
    // window), wParam nonzero (sent by this thread).
    if crate::hook::any(crate::hook::WH_CALLWNDPROC) {
        #[repr(C)]
        struct CwpStruct {
            lparam: isize,
            wparam: usize,
            message: u32,
            hwnd: Hwnd,
        }
        let cwp = CwpStruct { lparam, wparam, message: msg, hwnd };
        crate::hook::call(crate::hook::WH_CALLWNDPROC, 0, 1, &cwp as *const CwpStruct as isize);
    }
    match window(hwnd) {
        Some(Window { proc_: Some(p), .. }) => Ok(p(hwnd, msg, wparam, lparam)),
        Some(_) => Ok(DefWindowProcW(hwnd, msg, wparam, lparam)),
        None => Err(ERROR_INVALID_WINDOW_HANDLE),
    }
}

const HWND_BROADCAST: Hwnd = 0xffff;
const ERROR_MESSAGE_SYNC_ONLY: u32 = 1159;

/// SendMessageTimeoutW(hwnd, msg, wParam, lParam, flags, ms, *result):
/// nonzero with the result in *result; 0 with ERROR_TIMEOUT when the
/// window's thread did not answer within `ms` (it still handles the
/// message) or is hung (SMTO_ABORTIFHUNG: a message sent to it has
/// waited 5 s). SMTO_BLOCK: messages sent to this thread wait meanwhile.
/// A window of this thread is called directly. HWND_BROADCAST reaches no
/// window yet (TODO) and succeeds.
#[unsafe(no_mangle)]
pub extern "system" fn SendMessageTimeoutW(
    hwnd: Hwnd,
    msg: u32,
    wparam: usize,
    lparam: isize,
    flags: u32,
    ms: u32,
    result: *mut usize,
) -> isize {
    const SMTO_BLOCK: u32 = 1;
    const SMTO_ABORTIFHUNG: u32 = 2;
    const SMTO_NOTIMEOUTIFNOTHUNG: u32 = 8;
    let put = |r: isize| {
        if !result.is_null() {
            // SAFETY: the caller's result.
            unsafe { *result = r as usize };
        }
    };
    if hwnd == HWND_BROADCAST {
        put(0);
        return 1;
    }
    let ms = if flags & SMTO_NOTIMEOUTIFNOTHUNG != 0 { 0xffff_ffff } else { ms };
    let mode = crate::foreign::Mode::Wait {
        ms,
        block: flags & SMTO_BLOCK != 0,
        hung: flags & (SMTO_ABORTIFHUNG | SMTO_NOTIMEOUTIFNOTHUNG) != 0,
    };
    match send_with(hwnd, msg, wparam, lparam, mode) {
        Ok(r) => {
            put(r);
            1
        }
        Err(e) => {
            set_last_error(e);
            0
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn SendMessageTimeoutA(
    hwnd: Hwnd,
    msg: u32,
    wparam: usize,
    lparam: isize,
    flags: u32,
    ms: u32,
    result: *mut usize,
) -> isize {
    SendMessageTimeoutW(hwnd, msg, wparam, lparam, flags, ms, result)
}

/// The checks of the asynchronous send functions (SendNotifyMessage,
/// SendMessageCallback) for a window of another thread: Err(code) for no
/// window, or a system message whose parameters carry a pointer.
fn async_target(hwnd: Hwnd, msg: u32) -> Result<(), u32> {
    if window(hwnd).is_none() && crate::foreign::remote(hwnd).is_none() {
        return Err(ERROR_INVALID_WINDOW_HANDLE);
    }
    if crate::foreign::carries_pointer(msg) {
        return Err(ERROR_MESSAGE_SYNC_ONLY);
    }
    Ok(())
}

/// SendNotifyMessageW: a window of this thread is called now (returning
/// when its procedure has); another thread's gets the message as a sent
/// one (handled before posted ones, when that thread next calls a message
/// function) and this returns at once.
#[unsafe(no_mangle)]
pub extern "system" fn SendNotifyMessageW(
    hwnd: Hwnd,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> i32 {
    if hwnd == HWND_BROADCAST {
        return 1;
    }
    if handled_here(hwnd, msg) {
        SendMessageW(hwnd, msg, wparam, lparam);
        return 1;
    }
    let sent = async_target(hwnd, msg)
        .and_then(|()| send_with(hwnd, msg, wparam, lparam, crate::foreign::Mode::Notify));
    match sent {
        Ok(_) => 1,
        Err(e) => {
            set_last_error(e);
            0
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn SendNotifyMessageA(
    hwnd: Hwnd,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> i32 {
    SendNotifyMessageW(hwnd, msg, wparam, lparam)
}

/// SendMessageCallbackW(hwnd, msg, wParam, lParam, callback, data): a
/// window of this thread is called now and the callback right after;
/// another thread's gets the message as a sent one and this returns at
/// once; the callback (window, message, data, result) runs when this
/// thread next calls GetMessage, PeekMessage or WaitMessage after the
/// reply.
#[unsafe(no_mangle)]
pub extern "system" fn SendMessageCallbackW(
    hwnd: Hwnd,
    msg: u32,
    wparam: usize,
    lparam: isize,
    callback: Option<crate::foreign::SendAsyncProc>,
    data: usize,
) -> i32 {
    if handled_here(hwnd, msg) {
        let r = SendMessageW(hwnd, msg, wparam, lparam);
        if let Some(cb) = callback {
            cb(hwnd, msg, data, r);
        }
        return 1;
    }
    let mode = crate::foreign::Mode::Callback { callback, data };
    let sent = async_target(hwnd, msg).and_then(|()| send_with(hwnd, msg, wparam, lparam, mode));
    match sent {
        Ok(_) => 1,
        Err(e) => {
            set_last_error(e);
            0
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn SendMessageCallbackA(
    hwnd: Hwnd,
    msg: u32,
    wparam: usize,
    lparam: isize,
    callback: Option<crate::foreign::SendAsyncProc>,
    data: usize,
) -> i32 {
    SendMessageCallbackW(hwnd, msg, wparam, lparam, callback, data)
}

/// PostThreadMessageW(thread, msg, wParam, lParam): into the queue of any
/// process's thread (ours too), without a window. ERROR_INVALID_THREAD_ID
/// when it is no thread or has no message queue (a thread gets one with
/// its first window or message function call).
#[unsafe(no_mangle)]
pub extern "system" fn PostThreadMessageW(
    thread: u32,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> i32 {
    crate::foreign::post_thread(thread, msg, wparam, lparam)
}

#[unsafe(no_mangle)]
pub extern "system" fn PostThreadMessageA(
    thread: u32,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> i32 {
    PostThreadMessageW(thread, msg, wparam, lparam)
}

fn post(thread: u32, msg: Msg) -> bool {
    queue(thread, msg, false, 0)
}

/// Queues the desktop's input for `thread` (after posted messages).
fn post_input(thread: u32, msg: Msg) -> bool {
    queue(thread, msg, true, 0)
}

/// `post_input` with what the message carries beside it
/// (GetMessageExtraInfo, a pointer message's type and frame).
pub(crate) fn post_input_extra(thread: u32, msg: Msg, extra: u64) -> bool {
    queue(thread, msg, true, extra)
}

fn queue(thread: u32, msg: Msg, input: bool, extra: u64) -> bool {
    let ok = with(|s| {
        let seq = s.posted;
        match s.queue.iter_mut().find(|q| !q.used) {
            Some(q) => {
                *q = Queued { used: true, thread, seq, input, msg, extra };
                s.posted += 1;
                true
            }
            None => false,
        }
    });
    if ok {
        wake();
    } else {
        // Every entry taken: the message is lost (a key, the WM_CHAR
        // TranslateMessage makes of it, a click), which nothing else
        // would show. Recorded after the lock (the ledger takes none of
        // ours); the detail is the message.
        unsupported(b"user32.dll!message queue full", u64::from(msg.message));
    }
    ok
}

/// Posts `m` to our thread `thread`'s queue (for crate::foreign).
pub(crate) fn post_to(thread: u32, m: Msg) -> bool {
    post(thread, m)
}

pub(crate) fn message(hwnd: Hwnd, message: u32, wparam: usize, lparam: isize) -> Msg {
    // SAFETY: a plain call.
    let time = unsafe { GetTickCount() };
    let c = CURSOR.load(Ordering::Relaxed);
    let pt = [c as u16 as i16 as i32, (c >> 16) as u16 as i16 as i32];
    Msg { hwnd, message, wparam, lparam, time, pt, private: 0 }
}

/// PostMessageW: to the window's thread (a null window: this thread).
#[unsafe(no_mangle)]
pub extern "system" fn PostMessageW(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> i32 {
    let thread = if hwnd == 0 {
        me()
    } else {
        match window(hwnd) {
            Some(w) => w.thread,
            None => return crate::foreign::post_remote(hwnd, msg, wparam, lparam),
        }
    };
    i32::from(post(thread, message(hwnd, msg, wparam, lparam)))
}

#[unsafe(no_mangle)]
pub extern "system" fn PostMessageA(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> i32 {
    PostMessageW(hwnd, msg, wparam, lparam)
}

#[unsafe(no_mangle)]
pub extern "system" fn PostQuitMessage(code: i32) {
    post(me(), message(0, WM_QUIT, code as usize, 0));
}

/// Keys held (by virtual key), from the input seen: GetKeyState.
static KEYS: [AtomicBool; 256] = [const { AtomicBool::new(false) }; 256];
/// Caps Lock's toggle.
static CAPS: AtomicBool = AtomicBool::new(false);
/// The keys as the messages read so far say (GetKeyState, TranslateMessage):
/// Windows documents that this state changes as the thread reads key
/// messages, unlike GetAsyncKeyState's (KEYS, the input as it arrives).
/// gala keeps one per process, not per thread.
static SYNC_KEYS: [AtomicBool; 256] = [const { AtomicBool::new(false) }; 256];
static SYNC_CAPS: AtomicBool = AtomicBool::new(false);

/// A key message taken from the queue: the synchronous key state follows.
fn read_key(m: &Msg) {
    if matches!(m.message, WM_KEYDOWN | WM_SYSKEYDOWN | WM_KEYUP | WM_SYSKEYUP) {
        let down = matches!(m.message, WM_KEYDOWN | WM_SYSKEYDOWN);
        if let Some(k) = SYNC_KEYS.get(m.wparam & 0xff) {
            if down && m.wparam & 0xff == VK_CAPITAL && !k.load(Ordering::Relaxed) {
                SYNC_CAPS.fetch_xor(true, Ordering::Relaxed);
            }
            k.store(down, Ordering::Relaxed);
        }
    }
}

const WM_KEYDOWN: u32 = 0x0100;
const WM_KEYUP: u32 = 0x0101;
const WM_CHAR: u32 = 0x0102;
const WM_SYSKEYDOWN: u32 = 0x0104;
const WM_SYSKEYUP: u32 = 0x0105;
const WM_SYSCHAR: u32 = 0x0106;
const VK_SHIFT: usize = 0x10;
const VK_CONTROL: usize = 0x11;
const VK_MENU: usize = 0x12;
const VK_CAPITAL: usize = 0x14;

/// Moves the desktop's input for our windows into the queue (to each
/// window's thread), keeping the key state.
fn pump() {
    crate::foreign::take_sent();
    pump_posted();
}

/// `pump` without the messages sent to this thread.
fn pump_posted() {
    crate::info::apply_pending(me());
    crate::foreign::take_posted();
    crate::foreign::take_callbacks();
    crate::winevent::deliver();
    let mut records = [0u8; RECORD * 32];
    loop {
        let mut n = 0u32;
        // SAFETY: our buffer of 32 records.
        let status = unsafe { GalaWindowInput(records.as_mut_ptr(), 32, &mut n) };
        if status != 0 || n == 0 {
            return;
        }
        for r in records.chunks_exact(RECORD).take(n as usize) {
            let id = u32::from_le_bytes([r[0], r[1], r[2], r[3]]);
            let message = u32::from_le_bytes([r[4], r[5], r[6], r[7]]);
            let wparam = u64::from_le_bytes(r[8..16].try_into().unwrap_or([0; 8])) as usize;
            let lparam = u64::from_le_bytes(r[16..24].try_into().unwrap_or([0; 8])) as isize;
            let extra = u64::from_le_bytes(r[24..32].try_into().unwrap_or([0; 8]));
            // A touch contact's message (screen coordinates): the primary
            // one is where the cursor is (Windows moves it to a touch).
            if crate::pointer::is_pointer(message) && wparam >> 16 & 0x2000 != 0 {
                CURSOR.store(lparam as u32 as usize, Ordering::Relaxed);
            }
            if matches!(message, WM_KEYDOWN | WM_SYSKEYDOWN | WM_KEYUP | WM_SYSKEYUP) {
                let down = matches!(message, WM_KEYDOWN | WM_SYSKEYDOWN);
                if let Some(k) = KEYS.get(wparam & 0xff) {
                    if down && wparam == VK_CAPITAL && !k.load(Ordering::Relaxed) {
                        CAPS.fetch_xor(true, Ordering::Relaxed);
                    }
                    k.store(down, Ordering::Relaxed);
                }
            }
            if (0x0200..=0x020d).contains(&message) {
                // The pointer's screen position: the window's client origin
                // plus the client position.
                if let Some(w) =
                    with(|s| s.windows.iter().find(|w| w.used && w.desktop == id).copied())
                {
                    let (cx, cy) = (lparam as i16 as i32, (lparam >> 16) as i16 as i32);
                    let (b, top) = desktop_frame(&w);
                    let (sx, sy) = (w.x + b + cx, w.y + top + cy);
                    CURSOR.store(
                        (sx as u16 as usize) | (sy as u16 as usize) << 16,
                        Ordering::Relaxed,
                    );
                }
            }
            let target = with(|s| {
                s.windows
                    .iter()
                    .position(|w| w.used && w.desktop == id && id != 0)
                    .map(|i| (i, s.windows[i].thread))
            });
            if let Some((i, thread)) = target {
                let top = hwnd_of(i);
                // A click activates the window, on its own thread, before
                // the click is dispatched; a popup (a menu, a drop-down
                // list) leaves the activation where it is, as ShowWindow
                // does.
                if (message == 0x0201 || message == 0x0204 || message == 0x0246)
                    && !with(|s| s.windows[i].popup)
                {
                    post_input(thread, message_at(top, GALA_WM_ACTIVATE, WA_CLICKACTIVE, 0));
                }
                // In a frame the program draws, its WM_NCHITTEST says
                // whether a press is on its caption.
                if message == 0x0201 && with(|s| s.windows[i].custom.is_some()) {
                    post_input(thread, message_at(top, GALA_WM_NCDOWN, wparam, lparam));
                    continue;
                }
                // The desktop moved the window (a drag): its position.
                if message == 0x0003 {
                    crate::tree::moved_by_desktop(top, lparam);
                }
                // Snap: the window's thread moves it (DispatchMessage).
                if message == GALA_WM_PLACE
                    || message == GALA_WM_MINIMIZED
                    || message == GALA_WM_DPICHANGED
                {
                    post_input(thread, message_at(top, message, wparam, lparam));
                    continue;
                }
                // A pointer message goes to the child under its point,
                // keeping its screen coordinates.
                if crate::pointer::is_pointer(message) {
                    let w = with(|s| s.windows[i]);
                    let (b, frame_top) = desktop_frame(&w);
                    let (sx, sy) = (lparam as i16 as i32, (lparam >> 16) as i16 as i32);
                    let (cx, cy) = (sx - w.x - b, sy - w.y - frame_top);
                    let client = ((cy as i16 as u16 as isize) << 16) | cx as i16 as u16 as isize;
                    let (to, _) = crate::tree::route(top, 0x0200, client);
                    post_input_extra(thread, message_at(to, message, wparam, lparam), extra);
                    continue;
                }
                // Mouse input goes to the child under the pointer (or the
                // capture), keys to the focus.
                // The menu bar (above the client area) is user32's.
                if (0x0200..=0x020d).contains(&message)
                    && crate::track::bar_input(top, message, lparam)
                {
                    continue;
                }
                let (to, lparam) = crate::tree::route(top, message, lparam);
                // WM_MOUSEWHEEL's position is the screen's.
                let lparam = if message == 0x020a {
                    CURSOR.load(Ordering::Relaxed) as isize
                } else {
                    lparam
                };
                // The pointer left the window TrackMouseEvent watches.
                let tracked = TRACKED.load(Ordering::Relaxed);
                if message == 0x0200 && tracked != 0 && tracked != to {
                    TRACKED.store(0, Ordering::Relaxed);
                    if let Some(w) = window(tracked) {
                        post_input(w.thread, message_at(tracked, WM_MOUSELEAVE, 0, 0));
                    }
                }
                // Keys go to the focus as it is when the message is taken
                // (a click queued just before may move the focus first):
                // `next` routes them.
                if (0x0100..=0x0109).contains(&message) {
                    let mut m = message_at(top, message, wparam, lparam);
                    m.private = ROUTE_KEY;
                    post_input(thread, m);
                    continue;
                }
                post_input(thread, message_at(to, message, wparam, lparam));
            }
        }
        if n < 32 {
            return;
        }
    }
}

/// Each thread's extra information: (thread, what the message `next`
/// takes carries beside it, the last message's GetMessageExtraInfo).
/// Windows keeps the latter per thread; a slot is the thread's from its
/// first message to its end (`thread_ended`), and a thread that finds
/// every slot taken gets 0.
static EXTRA: [(AtomicU32, AtomicU64, AtomicUsize); MAX_WAITERS] =
    [const { (AtomicU32::new(0), AtomicU64::new(0), AtomicUsize::new(0)) }; MAX_WAITERS];

fn extra_slot(thread: u32) -> Option<&'static (AtomicU32, AtomicU64, AtomicUsize)> {
    if let Some(e) = EXTRA.iter().find(|e| e.0.load(Ordering::Acquire) == thread) {
        return Some(e);
    }
    EXTRA.iter().find(|e| {
        e.0.compare_exchange(0, thread, Ordering::AcqRel, Ordering::Acquire).is_ok()
            || e.0.load(Ordering::Acquire) == thread
    })
}

/// Thread `thread` ended: its slot is free for another.
fn drop_extra_slot(thread: u32) {
    if let Some(e) = EXTRA.iter().find(|e| e.0.load(Ordering::Acquire) == thread) {
        e.1.store(0, Ordering::Relaxed);
        e.2.store(0, Ordering::Relaxed);
        e.0.store(0, Ordering::Release);
    }
}

/// The calling thread's GetMessageExtraInfo from now on.
fn set_extra_info(v: usize) {
    if let Some(e) = extra_slot(me()) {
        e.2.store(v, Ordering::Relaxed);
    }
}

/// GetMessageExtraInfo: what the last message the calling thread took
/// carried beside it: a mouse message made from a touch
/// (`pointer::def_window_proc`) has the touch signature, the others 0.
pub(crate) fn extra_info() -> usize {
    extra_slot(me()).map_or(0, |e| e.2.load(Ordering::Relaxed))
}

/// GalaWindowInput's record: window, message, wParam, lParam, extra.
const RECORD: usize = 32;

fn message_at(hwnd: Hwnd, msg: u32, wparam: usize, lparam: isize) -> Msg {
    message(hwnd, msg, wparam, lparam)
}

fn async_key_down(vk: usize) -> bool {
    KEYS.get(vk).is_some_and(|k| k.load(Ordering::Relaxed))
}

fn key_down(vk: usize) -> bool {
    SYNC_KEYS.get(vk).is_some_and(|k| k.load(Ordering::Relaxed))
}

/// The character a key makes (US layout), with Shift, Caps Lock and Ctrl.
/// With Ctrl, the US layout's control characters: a letter's (Ctrl+A is
/// 1), Ctrl+[ ESC, Ctrl+\\ FS, Ctrl+] GS, Ctrl+Shift+2 NUL, Ctrl+Shift+6
/// RS, Ctrl+Shift+- US; another digit or punctuation key makes none
/// (Ctrl+Shift+2 is no `@`: Explorer's Ctrl+Shift+2 is a view, not a
/// character).
fn char_of(vk: usize) -> Option<u16> {
    let shift = key_down(VK_SHIFT);
    let ctrl = key_down(VK_CONTROL);
    // The digit row and the punctuation keys (VK_OEM_*) with Ctrl.
    if ctrl && matches!(vk, 0x30..=0x39 | 0xba..=0xc0 | 0xdb..=0xde) {
        return match (vk, shift) {
            (0xdb, false) => Some(0x1b),
            (0xdc, false) => Some(0x1c),
            (0xdd, false) => Some(0x1d),
            (0x32, true) => Some(0x00),
            (0x36, true) => Some(0x1e),
            (0xbd, true) => Some(0x1f),
            _ => None,
        };
    }
    let c = match vk {
        0x41..=0x5a => {
            if ctrl {
                return Some((vk - 0x40) as u16);
            }
            let upper = shift != SYNC_CAPS.load(Ordering::Relaxed);
            if upper { vk as u8 } else { vk as u8 + 32 }
        }
        0x30..=0x39 if shift => b")!@#$%^&*("[vk - 0x30],
        0x30..=0x39 => vk as u8,
        0x60..=0x69 => b'0' + (vk - 0x60) as u8, // keypad
        0x20 => b' ',
        0x0d => b'\r',
        0x08 => 0x08,
        0x09 => b'\t',
        0x1b => 0x1b,
        0x6a => b'*',
        0x6b => b'+',
        0x6d => b'-',
        0x6e => b'.',
        0x6f => b'/',
        0xba => {
            if shift {
                b':'
            } else {
                b';'
            }
        }
        0xbb => {
            if shift {
                b'+'
            } else {
                b'='
            }
        }
        0xbc => {
            if shift {
                b'<'
            } else {
                b','
            }
        }
        0xbd => {
            if shift {
                b'_'
            } else {
                b'-'
            }
        }
        0xbe => {
            if shift {
                b'>'
            } else {
                b'.'
            }
        }
        0xbf => {
            if shift {
                b'?'
            } else {
                b'/'
            }
        }
        0xc0 => {
            if shift {
                b'~'
            } else {
                b'`'
            }
        }
        0xdb => {
            if shift {
                b'{'
            } else {
                b'['
            }
        }
        0xdc => {
            if shift {
                b'|'
            } else {
                b'\\'
            }
        }
        0xdd => {
            if shift {
                b'}'
            } else {
                b']'
            }
        }
        0xde => {
            if shift {
                b'"'
            } else {
                b'\''
            }
        }
        _ => return None,
    };
    Some(u16::from(c))
}

/// TranslateMessage: WM_KEYDOWN posts the character the key makes as
/// WM_CHAR (WM_SYSKEYDOWN: WM_SYSCHAR) to the same window; nonzero when it
/// did.
#[unsafe(no_mangle)]
pub extern "system" fn TranslateMessage(msg: *const Msg) -> i32 {
    if msg.is_null() {
        return 0;
    }
    // SAFETY: the caller's MSG.
    let m = unsafe { *msg };
    let kind = match m.message {
        WM_KEYDOWN => WM_CHAR,
        WM_SYSKEYDOWN => WM_SYSCHAR,
        _ => return 0,
    };
    let Some(c) = char_of(m.wparam & 0xff) else { return 0 };
    let thread = window(m.hwnd).map_or_else(me, |w| w.thread);
    i32::from(post(thread, message(m.hwnd, kind, usize::from(c), m.lparam)))
}

/// GetKeyState: bit 15 when the key is down (as the input seen so far
/// says), bit 0 for Caps Lock's toggle.
#[unsafe(no_mangle)]
pub extern "system" fn GetKeyState(vk: i32) -> i16 {
    let vk = vk as usize & 0xff;
    let held = match vk {
        0xa0 | 0xa1 => key_down(VK_SHIFT),
        0xa2 | 0xa3 => key_down(VK_CONTROL),
        0xa4 | 0xa5 => key_down(VK_MENU),
        _ => key_down(vk),
    };
    let toggled = vk == VK_CAPITAL && SYNC_CAPS.load(Ordering::Relaxed);
    (if held { -0x8000i32 } else { 0 } | i32::from(toggled)) as i16
}

/// GetAsyncKeyState: bit 15 when the key is down now (as the input that
/// arrived says, read or not).
#[unsafe(no_mangle)]
pub extern "system" fn GetAsyncKeyState(vk: i32) -> i16 {
    let vk = vk as usize & 0xff;
    let held = match vk {
        0xa0 | 0xa1 => async_key_down(VK_SHIFT),
        0xa2 | 0xa3 => async_key_down(VK_CONTROL),
        0xa4 | 0xa5 => async_key_down(VK_MENU),
        _ => async_key_down(vk),
    };
    if held { -0x8000 } else { 0 }
}

/// The calling thread's next message (matching the filter): posted ones
/// in order (the desktop's input first moved in), then WM_PAINT for an
/// invalid visible window. Removed if `remove`.
/// Marks (in MSG's private field) a key message whose window is the
/// focus at the time it is taken from the queue; `hwnd` holds its
/// top-level window until then.
const ROUTE_KEY: u32 = 0x6761_6b01;

fn next(hwnd: Hwnd, min: u32, max: u32, remove: bool) -> Option<Msg> {
    let slot = extra_slot(me());
    if let Some(e) = slot {
        e.1.store(0, Ordering::Relaxed);
    }
    let mut m = next_raw(hwnd, min, max, remove)?;
    let extra = slot.map_or(0, |e| e.1.swap(0, Ordering::Relaxed));
    set_extra_info(if crate::pointer::is_pointer(m.message) { 0 } else { extra as usize });
    crate::pointer::taken(&m, extra);
    if m.private == ROUTE_KEY {
        m.hwnd = crate::tree::route(m.hwnd, m.message, m.lparam).0;
        m.private = 0;
    }
    // WH_GETMESSAGE sees (and may change) it: wParam PM_REMOVE or
    // PM_NOREMOVE.
    if crate::hook::any(crate::hook::WH_GETMESSAGE) {
        let lp = &mut m as *mut Msg as isize;
        crate::hook::call(crate::hook::WH_GETMESSAGE, 0, usize::from(remove), lp);
    }
    if remove {
        read_key(&m);
    }
    LAST_TIME.store(m.time, Ordering::Relaxed);
    LAST_POS.store((m.pt[0] as u16 as usize) | (m.pt[1] as u16 as usize) << 16, Ordering::Relaxed);
    Some(m)
}

fn next_raw(hwnd: Hwnd, min: u32, max: u32, remove: bool) -> Option<Msg> {
    let m = next_raw_inner(hwnd, min, max, remove);
    // Nothing to do: an idle moment, what was drawn shows.
    if m.is_none() {
        flush();
    }
    m
}

fn next_raw_inner(hwnd: Hwnd, min: u32, max: u32, remove: bool) -> Option<Msg> {
    pump();
    let thread = me();
    let fits = |m: &Msg| {
        (hwnd == 0 || m.hwnd == hwnd || m.message == WM_QUIT)
            && ((min == 0 && max == 0) || (min..=max).contains(&m.message))
    };
    with(|s| {
        if let Some(q) = s
            .queue
            .iter_mut()
            .filter(|q| q.used && q.thread == thread && fits(&q.msg))
            // Posted messages first, oldest first; then input, as
            // GetMessage takes them on Windows (sent, posted, input).
            .min_by_key(|q| (q.input, q.seq))
        {
            if remove {
                q.used = false;
            }
            if let Some(e) = extra_slot(thread) {
                e.1.store(q.extra, Ordering::Relaxed);
            }
            return Some(q.msg);
        }
        // An invalid shown window whose ancestors are valid (parents paint
        // before their children).
        let i = (0..s.windows.len()).find(|&i| {
            let w = &s.windows[i];
            w.used
                && w.thread == thread
                && w.invalid
                && crate::tree::shown(s, i)
                && !crate::tree::ancestor_invalid(s, i)
        });
        i.map(|i| message(hwnd_of(i), WM_PAINT, 0, 0)).filter(|m| fits(m))
    })
    .or_else(|| crate::timer::due(fits, remove))
}

#[unsafe(no_mangle)]
pub extern "system" fn GetMessageW(msg: *mut Msg, hwnd: Hwnd, min: u32, max: u32) -> i32 {
    // The thread's wake event and the process's (the kernel's listener)
    // exist before it looks at its queue: a wake between the look and the
    // wait is kept. A process whose listener was registered only on its
    // first wait lost a message another process sent in between (the
    // kernel had no event to set): flaui_test's target never answered
    // UI Automation's WM_GETOBJECT, about one boot in ten.
    event();
    own_event();
    loop {
        if let Some(m) = next(hwnd, min, max, true) {
            // SAFETY: the caller's MSG.
            unsafe { *msg = m };
            return i32::from(m.message != WM_QUIT);
        }
        // Until a message comes or the next timer is due.
        wait_wake(&[], crate::timer::wait_ms());
    }
}

/// MsgWaitForMultipleObjectsEx(count, handles, ms, mask, flags): until one
/// of the handles is signalled (WAIT_OBJECT_0 + its index), a message of
/// the wake mask is in the queue (WAIT_OBJECT_0 + count; gala does not tell
/// new input from old, so it is as with MWMO_INPUTAVAILABLE), or the
/// time-out. MWMO_WAITALL waits for all the handles alone.
#[unsafe(no_mangle)]
pub extern "system" fn MsgWaitForMultipleObjectsEx(
    count: u32,
    handles: *const Handle,
    ms: u32,
    mask: u32,
    flags: u32,
) -> u32 {
    const MWMO_WAITALL: u32 = 1;
    const WAIT_TIMEOUT: u32 = 258;
    const WAIT_FAILED: u32 = 0xffff_ffff;
    const INFINITE: u32 = 0xffff_ffff;
    if count > 63 || (count > 0 && handles.is_null()) {
        set_last_error(87); // ERROR_INVALID_PARAMETER
        return WAIT_FAILED;
    }
    // About to wait: what was drawn shows.
    flush();
    if flags & MWMO_WAITALL != 0 {
        // SAFETY: the caller's array of `count` handles.
        return unsafe { WaitForMultipleObjects(count, handles, 1, ms) };
    }
    // As in GetMessageW: the wake events before the first look.
    event();
    own_event();
    let mut all = [0 as Handle; 63];
    for (i, h) in all.iter_mut().take(count as usize).enumerate() {
        // SAFETY: the caller's array of `count` handles.
        *h = unsafe { *handles.add(i) };
    }
    // SAFETY: a plain call.
    let start = unsafe { GetTickCount() };
    loop {
        if GetQueueStatus(mask) >> 16 != 0 {
            return count;
        }
        // SAFETY: a plain call.
        let gone = unsafe { GetTickCount() }.wrapping_sub(start);
        let left = if ms == INFINITE { INFINITE } else { ms.saturating_sub(gone) };
        let timer = if mask & QS_TIMER != 0 { crate::timer::wait_ms() } else { INFINITE };
        let r = wait_wake(&all[..count as usize], left.min(timer));
        match r {
            // A handle of the caller's (or abandoned: WAIT_ABANDONED_0 + i).
            _ if r < count || (0x80..0x80 + count).contains(&r) => return r,
            WAIT_TIMEOUT if timer >= left => return WAIT_TIMEOUT,
            WAIT_FAILED => return r,
            _ => {}
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn MsgWaitForMultipleObjects(
    count: u32,
    handles: *const Handle,
    all: i32,
    ms: u32,
    mask: u32,
) -> u32 {
    MsgWaitForMultipleObjectsEx(count, handles, ms, mask, u32::from(all != 0))
}

/// WaitMessage: until a message is in the queue.
#[unsafe(no_mangle)]
pub extern "system" fn WaitMessage() -> i32 {
    MsgWaitForMultipleObjectsEx(0, core::ptr::null(), 0xffff_ffff, 0x04ff, 0);
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn GetMessageA(msg: *mut Msg, hwnd: Hwnd, min: u32, max: u32) -> i32 {
    GetMessageW(msg, hwnd, min, max)
}

/// PeekMessageW(msg, hwnd, min, max, remove): PM_REMOVE (1) takes it.
#[unsafe(no_mangle)]
pub extern "system" fn PeekMessageW(
    msg: *mut Msg,
    hwnd: Hwnd,
    min: u32,
    max: u32,
    remove: u32,
) -> i32 {
    let remove = remove & 1 != 0;
    match next(hwnd, min, max, remove) {
        Some(m) => {
            // SAFETY: the caller's MSG.
            unsafe { *msg = m };
            1
        }
        None => {
            // A pump that only peeks never blocks, and Windows counts
            // its empty answer as input idle all the same -- whatever
            // the filter, and only when the peek was one that takes
            // (`waitidle_test`: PM_NOREMOVE alone never makes a process
            // idle, however long it peeks). Office's pumps are of this
            // kind, and without this nothing that waits for Word ever
            // stops waiting (ROADMAP OF).
            if remove {
                crate::foreign::report_idle(b"user32.dll!PeekMessage(the process is input idle)");
            }
            0
        }
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn PeekMessageA(
    msg: *mut Msg,
    hwnd: Hwnd,
    min: u32,
    max: u32,
    remove: u32,
) -> i32 {
    PeekMessageW(msg, hwnd, min, max, remove)
}

#[unsafe(no_mangle)]
pub extern "system" fn DispatchMessageW(msg: *const Msg) -> isize {
    // SAFETY: the caller's MSG.
    let m = unsafe { *msg };
    // WM_TIMER with a TIMERPROC: the procedure, not the window's.
    if m.message == crate::timer::WM_TIMER && m.lparam != 0 {
        type TimerProc = extern "system" fn(Hwnd, u32, usize, u32);
        // SAFETY: the TIMERPROC SetTimer was given (WM_TIMER's lParam).
        let p = unsafe { core::mem::transmute::<isize, TimerProc>(m.lparam) };
        // SAFETY: a plain call.
        p(m.hwnd, m.message, m.wparam, unsafe { GetTickCount() });
        return 0;
    }
    if m.hwnd == 0 {
        return 0;
    }
    if m.message == GALA_WM_ACTIVATE {
        activate(m.hwnd, m.wparam);
        return 0;
    }
    if m.message == GALA_WM_NCDOWN {
        nc_down(m.hwnd, m.wparam, m.lparam);
        return 0;
    }
    if m.message == GALA_WM_PLACE {
        let (x, y) = (i32::from(m.wparam as u16 as i16), i32::from((m.wparam >> 16) as u16 as i16));
        let (w, h) = (i32::from(m.lparam as u16), i32::from((m.lparam as usize >> 16) as u16));
        crate::tree::snap(m.hwnd, x, y, w, h);
        return 0;
    }
    if m.message == GALA_WM_MINIMIZED {
        crate::tree::minimize(m.hwnd, m.wparam != 0, false);
        return 0;
    }
    if m.message == GALA_WM_DPICHANGED {
        return dpi_changed(m.hwnd, m.wparam as u32, m.lparam as u32);
    }
    SendMessageW(m.hwnd, m.message, m.wparam, m.lparam)
}

/// The screen went from `old` to `dpi` DPI under a per-monitor-aware
/// window: WM_DPICHANGED to it, as Windows sends, with MAKEWPARAM(dpi,
/// dpi) and the rectangle suggested for the new DPI (its place, its size
/// scaled), which the program may SetWindowPos to.
fn dpi_changed(hwnd: Hwnd, dpi: u32, old: u32) -> isize {
    crate::dpi::screen_changed(dpi);
    let Some(w) = window(hwnd) else { return 0 };
    let by = |v: i32| (i64::from(v) * i64::from(dpi) / i64::from(old.max(1))) as i32;
    let rect = [w.x, w.y, w.x + by(w.w), w.y + by(w.h)];
    let wparam = (dpi as usize) << 16 | dpi as usize;
    SendMessageW(hwnd, WM_DPICHANGED, wparam, rect.as_ptr() as isize)
}

#[unsafe(no_mangle)]
pub extern "system" fn DispatchMessageA(msg: *const Msg) -> isize {
    DispatchMessageW(msg)
}

/// LoadCursorW/LoadIconW: a stand-in handle (there is no pointer yet).
#[unsafe(no_mangle)]
pub extern "system" fn SetCursor(_cursor: Handle) -> Handle {
    0x0001_0003 as Handle
}

/// GetCursor: the cursor SetCursor last set (gala draws no pointer of
/// its own yet: the same stand-in handle).
#[unsafe(no_mangle)]
pub extern "system" fn GetCursor() -> Handle {
    0x0001_0003 as Handle
}

/// IsWindowUnicode: every window gala's user32 makes is a Unicode window
/// (its ANSI functions convert and call the W ones); FALSE for a handle
/// that is not a window.
#[unsafe(no_mangle)]
pub extern "system" fn IsWindowUnicode(hwnd: Hwnd) -> i32 {
    i32::from(exists(hwnd))
}

/// GetDoubleClickTime: Windows' default, 500 ms (gala has no setting to
/// change it; comctl32's tooltips derive their delays from it).
#[unsafe(no_mangle)]
pub extern "system" fn GetDoubleClickTime() -> u32 {
    500
}

/// GetSystemMetrics: the sizes and switches a program lays its windows
/// out from, in three kinds.
///
/// The sizes a theme decides are the same on any Windows 11 at 96 dpi
/// and are Windows' own, measured (`metrics_test`): a scroll bar 17, an
/// icon 32 and a small one 16, a menu bar 20 with 19-pixel buttons and
/// a 15-pixel check mark, the double-click and drag slop 4, a window
/// edge 2, a focus border 1, a minimized window 160 x 28, desktop
/// icons 75 apart.
///
/// The sizes a window frame decides are gala's desktop's own frame (a
/// one-pixel border, a 32-pixel caption with 46-pixel buttons, no
/// padded border), in the relations Windows holds them in: a maximized
/// window is the work area and two frames and two padded borders, the
/// greatest tracking size is the screen and those and four more, the
/// smallest window is a caption and those high and three buttons wide.
/// A program that sizes itself from these gets a window that fits
/// gala's frame, which is what the relations are for.
///
/// The switches are what gala has: a three-button mouse with a wheel
/// and no horizontal wheel, an IME, a blinking caret, one display
/// format, a network; and no to the rest -- SM_CLEANBOOT above all,
/// which a Click-to-Run Office refuses to start for.
///
/// What is left to `unknown_metric` is what gala has no answer of its
/// own for: SM_MIDEASTENABLED (74), which this Windows answers yes to
/// because its RTL support is always there and gala has none to speak
/// of, and 93, which Windows does not document. Each leaves a ledger
/// row every run rather than a 0 no caller can tell from a measurement
/// (ROADMAP OF).
///
/// The sizes a theme decides are given at the calling thread's DPI
/// (`dpi::metric_at`: an aware program's at the system's or the
/// screen's); the frame's and the screen's are the desktop's as the
/// thread sees them.
#[unsafe(no_mangle)]
pub extern "system" fn GetSystemMetrics(index: i32) -> i32 {
    note_metric(index);
    crate::dpi::metric_at(index, crate::dpi::thread_dpi())
}

/// A metric at 96 DPI (the screen's and the frame's as the calling
/// thread sees them).
pub(crate) fn base_metric(index: i32) -> i32 {
    let (screen, work) = crate::monitor::screen();
    match index {
        // The screen, the work area and the monitors.
        0 | 78 => screen[2],     // SM_CXSCREEN, SM_CXVIRTUALSCREEN
        1 | 79 => screen[3],     // SM_CYSCREEN, SM_CYVIRTUALSCREEN
        76 | 77 => 0,            // SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN
        16 => work[2],           // SM_CXFULLSCREEN
        17 => work[3] - CAPTION, // SM_CYFULLSCREEN
        80 => 1,                 // SM_CMONITORS
        81 => 1,                 // SM_SAMEDISPLAYFORMAT: one screen
        // gala's desktop's frame.
        4 | 51 => CAPTION,         // SM_CYCAPTION, SM_CYSMCAPTION
        5 | 6 => BORDER,           // SM_CXBORDER, SM_CYBORDER
        7 | 8 | 32 | 33 => BORDER, // SM_CX/CYDLGFRAME, SM_CX/CYFRAME
        92 => 0,                   // SM_CXPADDEDBORDER: none
        30 | 52 => CAPTION_BUTTON, // SM_CXSIZE, SM_CXSMSIZE
        31 | 53 => CAPTION,        // SM_CYSIZE, SM_CYSMSIZE
        15 => MENU_BAR,            // SM_CYMENU
        54 | 55 => 19,             // SM_CXMENUSIZE, SM_CYMENUSIZE
        71 | 72 => MENU_CHECK,     // SM_CXMENUCHECK, SM_CYMENUCHECK
        // The sizes that frame gives a window, as Windows derives them.
        28 | 34 => MIN_TRACK.0,           // SM_CXMIN, SM_CXMINTRACK
        29 | 35 => MIN_TRACK.1,           // SM_CYMIN, SM_CYMINTRACK
        59 => screen[2] + 2 * BORDER + 4, // SM_CXMAXTRACK
        60 => screen[3] + 2 * BORDER + 4, // SM_CYMAXTRACK
        61 => screen[2] + 2 * BORDER,     // SM_CXMAXIMIZED
        62 => work[3] + 2 * BORDER,       // SM_CYMAXIMIZED
        // A minimized window, the icons and the cursor.
        47 | 57 => 160, // SM_CXMINSPACING, SM_CXMINIMIZED
        48 | 58 => 28,  // SM_CYMINSPACING, SM_CYMINIMIZED
        56 => 8,        // SM_ARRANGE: ARW_HIDE
        38 | 39 => 75,  // SM_CXICONSPACING, SM_CYICONSPACING
        11..=14 => 32,  // SM_CXICON, SM_CYICON, SM_CXCURSOR, SM_CYCURSOR
        49 | 50 => 16,  // SM_CXSMICON, SM_CYSMICON
        // The scroll bars, and the slop a drag and a double click have.
        2 | 3 | 9 | 10 | 20 | 21 => 17, // SM_CX/CYVSCROLL, HSCROLL, HTHUMB, VTHUMB
        36 | 37 => 4,                   // SM_CXDOUBLECLK, SM_CYDOUBLECLK
        68 | 69 => 4,                   // SM_CXDRAG, SM_CYDRAG
        45 | 46 => 2,                   // SM_CXEDGE, SM_CYEDGE
        83 | 84 => 1,                   // SM_CXFOCUSBORDER, SM_CYFOCUSBORDER
        // What gala has.
        19 => 1,     // SM_MOUSEPRESENT
        43 => 3,     // SM_CMOUSEBUTTONS
        75 => 1,     // SM_MOUSEWHEELPRESENT
        82 => 1,     // SM_IMMENABLED: crate imm32
        0x2002 => 1, // SM_CARETBLINKINGENABLED
        63 => 1,     // SM_NETWORK: bit 0, a network is present
        // What it has not: SM_DEBUG, SM_SWAPBUTTON,
        // SM_MENUDROPALIGNMENT, SM_PENWINDOWS, SM_DBCSENABLED,
        // SM_SECURE, SM_SHOWSOUNDS, SM_CLEANBOOT, SM_SLOWMACHINE,
        // SM_TABLETPC .. SM_MOUSEHORIZONTALWHEELPRESENT, a remote
        // session, a slate and a dock.
        18 | 22 | 23 | 40 | 41 | 42 | 44 | 67 | 70 | 73 => 0,
        // A touch screen, when one is attached (crate::pointer).
        94 | 95 => crate::pointer::metric(index), // SM_DIGITIZER, SM_MAXIMUMTOUCHES
        86..=91 => 0,
        0x1000 | 0x2000 | 0x2001 | 0x2003 | 0x2004 => 0,
        _ => unknown_metric(index),
    }
}

/// `user32.dll!GetSystemMetrics(<index>)` in `name`, its length back.
fn metric_name(index: i32, name: &mut [u8; 48]) -> usize {
    let mut n = 0;
    for &b in b"user32.dll!GetSystemMetrics(" {
        name[n] = b;
        n += 1;
    }
    let mut digits = [0u8; 10];
    let mut at = digits.len();
    let mut left = index as u32;
    loop {
        at -= 1;
        digits[at] = b'0' + (left % 10) as u8;
        left /= 10;
        if left == 0 {
            break;
        }
    }
    while at < digits.len() {
        name[n] = digits[at];
        n += 1;
        at += 1;
    }
    name[n] = b')';
    n + 1
}

/// Every index a program asks for, once: the first call for an index
/// leaves a "reached" ledger row naming it, and nothing after it does.
///
/// This is what finds a divergence in a value gala answers
/// successfully. A wrong size is not refused and leaves nothing behind
/// -- the caller lays its windows out from it and goes on -- so the
/// only way to ask whether a metric mattered to a program is to know
/// that it read it. The ledger's own `hits` then says how often, and
/// its `first` and `last` when, against the rest of the run.
///
/// Bounded by construction, which is what makes it affordable in a
/// layout loop: one row and one kernel call an index for the life of
/// the process, at most 134 of them, whatever a program asks. An index
/// Windows does not document has no bit here and is left to
/// `unknown_metric`, which records it as a gap instead.
fn note_metric(index: i32) {
    static ASKED: [AtomicU64; 3] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];
    let bit = match index {
        0..=127 => index as u32,
        0x1000 => 128,
        0x2000..=0x2004 => 129 + (index - 0x2000) as u32,
        _ => return,
    };
    let (word, mask) = ((bit / 64) as usize, 1u64 << (bit % 64));
    if ASKED[word].fetch_or(mask, Ordering::Relaxed) & mask != 0 {
        return;
    }
    let mut name = [0u8; 48];
    let n = metric_name(index, &mut name);
    // SAFETY: our string.
    unsafe { GalaRecordMissing(name.as_ptr(), n, 9, u64::from(index as u32)) };
}

/// An index GetSystemMetrics has no answer of gala's own for: 0, and a
/// ledger row naming it (`user32.dll!GetSystemMetrics(<index>)`,
/// "unsupported", the index as the detail). Windows answers a size or a
/// flag for every index it documents and 0 for almost none of them, so
/// a 0 here is a guess that no caller can tell from a measurement --
/// which is what makes it worth a row: the row is the question, and
/// what a real Windows answers for that index decides whether it is a
/// divergence (`metrics_test`, ROADMAP OF).
fn unknown_metric(index: i32) -> i32 {
    let mut name = [0u8; 48];
    let n = metric_name(index, &mut name);
    unsupported(&name[..n], u64::from(index as u32));
    0
}

/// AdjustWindowRectEx(rect, style, menu, ex_style): the window rectangle
/// for that client rectangle: gala's frame (none for a child or a popup
/// without a caption) and the menu bar.
#[unsafe(no_mangle)]
pub extern "system" fn AdjustWindowRectEx(
    rect: *mut [i32; 4],
    style: u32,
    menu: i32,
    _ex: u32,
) -> i32 {
    if rect.is_null() {
        set_last_error(87);
        return 0;
    }
    const WS_CHILD: u32 = 0x4000_0000;
    let framed = style & WS_CHILD == 0 && !is_popup(style);
    let (b, top) = if framed { (BORDER, BORDER + CAPTION) } else { (0, 0) };
    let bar = if framed && menu != 0 { MENU_BAR } else { 0 };
    // SAFETY: the caller's RECT.
    unsafe {
        let r = &mut *rect;
        r[0] -= b;
        r[1] -= top + bar;
        r[2] += b;
        r[3] += b;
    }
    1
}

#[unsafe(no_mangle)]
pub extern "system" fn AdjustWindowRect(rect: *mut [i32; 4], style: u32, menu: i32) -> i32 {
    AdjustWindowRectEx(rect, style, menu, 0)
}

/// CallWindowProcW(proc, hwnd, msg, wparam, lparam): calls the procedure
/// (a subclassed window's previous one); 0 for none.
#[unsafe(no_mangle)]
pub extern "system" fn CallWindowProcW(
    proc_: Option<WndProc>,
    hwnd: Hwnd,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    proc_.map_or(0, |p| p(hwnd, msg, wparam, lparam))
}

/// CallWindowProcA: as CallWindowProcW (the ANSI code page is UTF-8 and
/// gala's procedures are all wide).
#[unsafe(no_mangle)]
pub extern "system" fn CallWindowProcA(
    proc_: Option<WndProc>,
    hwnd: Hwnd,
    msg: u32,
    wparam: usize,
    lparam: isize,
) -> isize {
    CallWindowProcW(proc_, hwnd, msg, wparam, lparam)
}

/// GetUpdateRgn(hwnd, rgn, erase): the region to paint in `rgn` (client
/// coordinates). gala invalidates whole windows, so it is the client area
/// while the window is invalid and empty otherwise; SIMPLEREGION or
/// NULLREGION.
#[unsafe(no_mangle)]
pub extern "system" fn GetUpdateRgn(hwnd: Hwnd, rgn: Handle, _erase: i32) -> i32 {
    let Some(w) = ours(hwnd, b"GetUpdateRgn") else { return 0 };
    static SET_RECT_RGN: AtomicUsize = AtomicUsize::new(0);
    let f = crate::icon::gdi_proc(&SET_RECT_RGN, b"SetRectRgn\0");
    if f == 0 {
        return 0;
    }
    type SetRectRgn = extern "system" fn(Handle, i32, i32, i32, i32) -> i32;
    // SAFETY: gdi32's SetRectRgn.
    let set: SetRectRgn = unsafe { core::mem::transmute::<usize, SetRectRgn>(f) };
    if to_paint(hwnd, &w) {
        set(rgn, 0, 0, w.cw, w.ch);
        2 // SIMPLEREGION
    } else {
        set(rgn, 0, 0, 0, 0);
        1 // NULLREGION
    }
}

/// Whether window `w` waits to be painted: one that is not shown does not,
/// whatever was invalidated (it is invalidated as a whole when it shows).
fn to_paint(hwnd: Hwnd, w: &Window) -> bool {
    w.invalid && index_of(hwnd).is_some_and(|i| with(|s| crate::tree::shown(s, i)))
}

/// GetUpdateRect(hwnd, rect, erase): whether the window needs painting,
/// and the client area as the rectangle (or an empty one).
#[unsafe(no_mangle)]
pub extern "system" fn GetUpdateRect(hwnd: Hwnd, rect: *mut [i32; 4], _erase: i32) -> i32 {
    let Some(w) = ours(hwnd, b"GetUpdateRect") else { return 0 };
    let waits = to_paint(hwnd, &w);
    if !rect.is_null() {
        // SAFETY: the caller's RECT.
        unsafe { *rect = if waits { [0, 0, w.cw, w.ch] } else { [0; 4] } };
    }
    i32::from(waits)
}

/// GetDialogBaseUnits: the system font's average character width (low
/// word) and height (high word): 8 and 16 at 96 dpi.
#[unsafe(no_mangle)]
pub extern "system" fn GetDialogBaseUnits() -> i32 {
    8 | 16 << 16
}

/// GetActiveWindow: the active window of the calling thread's input
/// state (crate::input), which is not always the foreground window --
/// another thread's window may be in front of it -- and which the
/// threads that share one state see alike.
#[unsafe(no_mangle)]
pub extern "system" fn GetActiveWindow() -> Hwnd {
    let h = crate::input::active();
    if window(h).is_some() { h } else { 0 }
}

/// FlashWindowEx(info): whether the window's caption was active before
/// (FLASHWINFO: cbSize, hwnd, dwFlags, uCount, dwTimeout). The desktop
/// does not flash captions or taskbar buttons yet.
#[unsafe(no_mangle)]
pub extern "system" fn FlashWindowEx(info: *const [usize; 2]) -> i32 {
    if info.is_null() {
        set_last_error(87);
        return 0;
    }
    // SAFETY: the caller's FLASHWINFO: cbSize (padded to a pointer), hwnd.
    let hwnd = unsafe { info.read_unaligned()[1] };
    FlashWindow(hwnd, 1)
}

/// FlashWindow(hwnd, invert): as FlashWindowEx.
#[unsafe(no_mangle)]
pub extern "system" fn FlashWindow(hwnd: Hwnd, _invert: i32) -> i32 {
    if IsWindow(hwnd) == 0 {
        set_last_error(87); // ERROR_INVALID_PARAMETER, here
        return 0;
    }
    i32::from(GetActiveWindow() == hwnd)
}

/// SetActiveWindow: activates a top-level window of the calling thread;
/// the previous active window.
#[unsafe(no_mangle)]
pub extern "system" fn SetActiveWindow(hwnd: Hwnd) -> Hwnd {
    let previous = GetActiveWindow();
    if hwnd != 0 {
        if ours(hwnd, b"SetActiveWindow").is_none() {
            return 0;
        }
        SetForegroundWindow(hwnd);
    }
    previous
}

/// SetForegroundWindow: the window becomes the foreground (and active)
/// window, raised on the desktop; one on a desktop that is not the user's
/// cannot.
#[unsafe(no_mangle)]
pub extern "system" fn SetForegroundWindow(hwnd: Hwnd) -> i32 {
    if ours(hwnd, b"SetForegroundWindow").is_none()
        || crate::tree::off_screen(crate::tree::GetAncestor(hwnd, 2))
    {
        return 0;
    }
    set_foreground(hwnd);
    let desktop = window(crate::tree::GetAncestor(hwnd, 2)).map_or(0, |w| w.desktop);
    if desktop != 0 {
        // SAFETY: our desktop window.
        unsafe { GalaWindowShow(desktop, 4) };
    }
    BringWindowToTop(hwnd)
}

/// BringWindowToTop: to the top of the z order (SetWindowPos HWND_TOP).
#[unsafe(no_mangle)]
pub extern "system" fn BringWindowToTop(hwnd: Hwnd) -> i32 {
    crate::tree::SetWindowPos(hwnd, 0, 0, 0, 0, 0, 0x1 | 0x2 | 0x10) // NOSIZE | NOMOVE | NOACTIVATE
}

/// GetClassInfoExW(hInstance, lpszClass, lpwcx): the class's WNDCLASSEXW
/// (style, procedure, window extra bytes, background, icons; the name as
/// given); its atom, or
/// 0 with ERROR_CLASS_DOES_NOT_EXIST.
#[unsafe(no_mangle)]
pub extern "system" fn GetClassInfoExW(
    instance: Handle,
    name: *const u16,
    out: *mut WndClassExW,
) -> i32 {
    if out.is_null() {
        set_last_error(87);
        return 0;
    }
    crate::controls::register_system_classes();
    let found = with(|s| find_class(s, name).map(|i| s.classes[i]));
    let Some(c) = found else {
        set_last_error(ERROR_CLASS_DOES_NOT_EXIST);
        return 0;
    };
    // SAFETY: the caller's WNDCLASSEXW (its cbSize is theirs).
    unsafe {
        let size = (*out).size;
        out.write(WndClassExW {
            size,
            style: c.style,
            proc_: c.proc_,
            class_extra: 0,
            window_extra: c.window_extra as i32,
            instance,
            icon: c.icon as Handle,
            cursor: core::ptr::null_mut(),
            background: c.background as Handle,
            menu_name: core::ptr::null(),
            class_name: name,
            icon_small: c.icon_small as Handle,
        });
    }
    i32::from(c.atom)
}

/// GetClassLongPtrW(hWnd, nIndex): the window's class's procedure
/// (GCLP_WNDPROC), background (GCLP_HBRBACKGROUND), icons (GCLP_HICON,
/// GCLP_HICONSM), atom (GCW_ATOM) and style (GCL_STYLE); 0 for the
/// others (no extra class bytes, menus or cursors are kept).
#[unsafe(no_mangle)]
pub extern "system" fn GetClassLongPtrW(hwnd: Hwnd, index: i32) -> usize {
    let class = window(hwnd).map(|w| with(|s| s.classes[w.class]));
    let Some(c) = class else {
        set_last_error(1400);
        return 0;
    };
    match index {
        -24 => c.proc_.map_or(0, |p| p as usize),
        -10 => c.background,
        -14 => c.icon,
        -34 => c.icon_small,
        -32 => usize::from(c.atom),
        -26 => c.style as usize,
        _ => 0,
    }
}

/// GetClassLongW(hWnd, nIndex): GetClassLongPtrW's value as a DWORD
/// (what 32-bit programs call: their GetClassLongPtrW is this).
#[unsafe(no_mangle)]
pub extern "system" fn GetClassLongW(hwnd: Hwnd, index: i32) -> u32 {
    GetClassLongPtrW(hwnd, index) as u32
}

/// SetClassLongW(hWnd, nIndex, value): SetClassLongPtrW with a DWORD.
#[unsafe(no_mangle)]
pub extern "system" fn SetClassLongW(hwnd: Hwnd, index: i32, value: i32) -> u32 {
    SetClassLongPtrW(hwnd, index, value as usize) as u32
}

/// SetClassLongPtrW(hWnd, nIndex, value): changes the window's class
/// (for every window of the class, as documented) and returns the old
/// value: the procedure (GCLP_WNDPROC), background (GCLP_HBRBACKGROUND),
/// icons (GCLP_HICON, GCLP_HICONSM) and style (GCL_STYLE), the ones
/// GetClassLongPtrW reads. Another index (extra class bytes, the
/// cursor, the menu name) is not kept: recorded in the ledger, 0 returned
/// with ERROR_INVALID_INDEX.
#[unsafe(no_mangle)]
pub extern "system" fn SetClassLongPtrW(hwnd: Hwnd, index: i32, value: usize) -> usize {
    let Some(w) = window(hwnd) else {
        set_last_error(1400);
        return 0;
    };
    let old = with(|s| {
        let c = &mut s.classes[w.class];
        Some(match index {
            -24 => {
                let old = c.proc_.map_or(0, |p| p as usize);
                // SAFETY: the caller gives a window procedure (or NULL), as
                // SetClassLongPtr requires.
                c.proc_ = unsafe { core::mem::transmute::<usize, Option<WndProc>>(value) };
                old
            }
            -10 => core::mem::replace(&mut c.background, value),
            -14 => core::mem::replace(&mut c.icon, value),
            -34 => core::mem::replace(&mut c.icon_small, value),
            -26 => core::mem::replace(&mut c.style, value as u32) as usize,
            _ => return None,
        })
    });
    match old {
        Some(v) => {
            set_last_error(0);
            v
        }
        None => {
            unsupported(b"user32.dll!SetClassLongPtrW(index)", index as u64);
            set_last_error(1413); // ERROR_INVALID_INDEX
            0
        }
    }
}

/// SetGestureConfig: accepted for an existing window (else
/// ERROR_INVALID_WINDOW_HANDLE, checked first) given at least one
/// GESTURECONFIG of exactly 12 bytes; no entries, a NULL array or another
/// size is ERROR_INVALID_PARAMETER ("reset" is not spelled (0, NULL, 0);
/// Windows 11). gala has no touch input, so no gesture is ever delivered.
#[unsafe(no_mangle)]
pub extern "system" fn SetGestureConfig(
    hwnd: Hwnd,
    _reserved: u32,
    count: u32,
    config: *const u8,
    size: u32,
) -> i32 {
    const GESTURECONFIG_SIZE: u32 = 12;
    // The window first (win32_misc_test: a NULL hwnd with no entries is
    // ERROR_INVALID_WINDOW_HANDLE), then the entries (gui_test).
    if IsWindow(hwnd) == 0 {
        set_last_error(1400); // ERROR_INVALID_WINDOW_HANDLE
        return 0;
    }
    if count == 0 || config.is_null() || size != GESTURECONFIG_SIZE {
        set_last_error(87); // ERROR_INVALID_PARAMETER
        return 0;
    }
    1
}

/// RegisterTouchHitTestingWindow: a window says it does its own touch hit
/// testing (WM_TOUCHHITTESTING). Only the window's own thread may say it,
/// and only for a window: a window of another thread, of another process
/// or the desktop is ERROR_ACCESS_DENIED, and a handle that is no window
/// is ERROR_INVALID_WINDOW_HANDLE, looked at before the value. The value
/// is never validated -- TOUCH_HIT_TESTING_DEFAULT (0), ..._CLIENT (1),
/// ..._NONE (2) and values nothing names are all taken, repeat calls and
/// going back to the default among them -- and a call that is taken
/// leaves the last error as it was (Windows 11; `gui_test`,
/// `paint_thread_test`). gala has no touch input, so no
/// WM_TOUCHHITTESTING is ever sent and nothing follows from the
/// registration; MSO's UI delay-loads this and ends the process without
/// it (ROADMAP OF).
#[unsafe(no_mangle)]
pub extern "system" fn RegisterTouchHitTestingWindow(hwnd: Hwnd, _value: u32) -> i32 {
    // The calling thread's own window: taken, last error untouched.
    if window(hwnd).is_some_and(|w| w.thread == me()) {
        return 1;
    }
    // Somebody else's window (another thread of this process, another
    // process, or the desktop) against a handle that is no window at all.
    let someone_else = hwnd == crate::tree::DESKTOP
        || window(hwnd).is_some()
        || crate::foreign::remote(hwnd).is_some();
    set_last_error(if someone_else { 5 } else { 1400 });
    0
}

/// GetGestureInfo: a NULL GESTUREINFO is ERROR_INVALID_PARAMETER before
/// the handle is looked at (Windows 11 25H2); otherwise no WM_GESTURE is
/// ever sent, so no gesture handle is valid (ERROR_INVALID_HANDLE).
#[unsafe(no_mangle)]
pub extern "system" fn GetGestureInfo(_gesture: usize, info: *mut u8) -> i32 {
    set_last_error(if info.is_null() { 87 } else { 6 });
    0
}

/// CloseGestureInfoHandle: as GetGestureInfo, no handle is valid.
#[unsafe(no_mangle)]
pub extern "system" fn CloseGestureInfoHandle(_gesture: usize) -> i32 {
    set_last_error(6);
    0
}
