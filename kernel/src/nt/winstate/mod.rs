//! A desktop's window state, apart from composition (ROADMAP RS step B3a,
//! ARCHITECTURE "Presenters (B3a)", Target design item 1): its top-level
//! windows bottom to top (rectangles, shown, minimized, maximized, docked,
//! popups), the active window, the mouse capture, each window's title,
//! icon and last client pixels, the input queued for programs and the
//! events that wake them. Every kernel builds it: shasha's compositor
//! (`nt::desktop`) draws frames, the taskbar, the start menu and the
//! wallpaper on top of it, and the server kernel (`desktop_off.rs`, no
//! compositor) keeps the same state with nothing to compose it, ready for
//! a remote presenter (B3b).
//!
//! What is here is what a program can ask about or change through its
//! window calls, and what the shell's named actions (`Action`) do to it;
//! how windows look (captions, shadows, the pointer) is the compositor's.
//! `Window::chrome` is the compositor's per-window data (`()` without
//! one), and `Window::look` counts changes to what a frame shows (title,
//! icon, size, maximized), so a compositor knows when to draw it again.

pub mod layers;

use super::object::ObjectRef;
use super::status::NtStatus;
use crate::mm::heap::TryVec;
use alloc::vec::Vec;

/// Frame metrics (what user32's GetSystemMetrics reports): Windows 11's
/// (a 1-pixel border, a 32-pixel caption, 46 x 32 caption buttons).
pub const BORDER: u32 = 1;
pub const CAPTION: u32 = 32;
/// The caption buttons' width.
pub const CAPTION_BUTTON: i64 = 46;
/// The taskbar's rows at the bottom of a desktop: not in its work area
/// (maximized windows and Snap stop above it).
pub const TASKBAR: u32 = 48;

/// The size of a desktop no screen sizes: a session's desktop made while
/// nothing shows it, `presenter=test`'s frame. QEMU's default UEFI mode,
/// and what user32 assumes without screen information.
pub const DEFAULT_SIZE: (u32, u32) = (1280, 800);

/// The largest window gala accepts (each pixel is kept twice).
pub const MAX_SIDE: u32 = 4096;
/// Input waiting for programs (oldest dropped beyond this).
const MAX_INPUT: usize = 512;

/// Window messages the desktop sends to programs.
pub const WM_MOVE: u32 = 0x0003;
pub const WM_CLOSE: u32 = 0x0010;
pub const WM_SYSCOMMAND: u32 = 0x0112;
pub const SC_CLOSE: u64 = 0xf060;
pub const SC_MAXIMIZE: u64 = 0xf030;
pub const SC_RESTORE: u64 = 0xf120;
/// gala's request to a window's program to move it (Snap): wParam the
/// left and top, lParam the width and height (low and high 32 bits).
/// Above 0xFFFF: no Windows message has this number.
pub const GALA_WM_PLACE: u32 = 0x0001_0001;
/// gala's notice to a window's program that the desktop minimized
/// (wParam 1) or restored (0) its window itself (user32 keeps IsIconic).
pub const GALA_WM_MINIMIZED: u32 = 0x0001_0002;
/// gala's notice to a window's server (a kernel thread serving the
/// owner's windows, `Listener::Server`: the Wayland server) that the
/// window became the active one (wParam 1) or no longer is (0). Only
/// served owners get it: user32 follows activation itself.
pub const GALA_WM_ACTIVE: u32 = 0x0001_0010;
/// gala's notice to a window's server that the pointer is no longer over
/// its client area (it moved onto a frame, another window, the desktop).
/// Only served owners get it (user32 has TrackMouseEvent).
pub const GALA_WM_POINTER_LEFT: u32 = 0x0001_0011;
/// gala's notice to the owner of a popup grab (`State::popup_grab`: the
/// Wayland server's xdg_popup.grab) that the desktop ended it: a mouse
/// button went down outside every window of that owner. Queued for the
/// grab's window (the topmost grabbing popup); the press goes nowhere
/// else.
pub const GALA_WM_POPUP_DONE: u32 = 0x0001_0012;
pub const WM_MOUSEMOVE: u32 = 0x0200;
pub const WM_MOUSEWHEEL: u32 = 0x020a;
/// Pointer messages (touch): lParam the screen point, wParam the pointer
/// ID (low word) and POINTER_MESSAGE_FLAG_* (high word).
pub const WM_POINTERUPDATE: u32 = 0x0245;
pub const WM_POINTERDOWN: u32 = 0x0246;
pub const WM_POINTERUP: u32 = 0x0247;
pub const WM_POINTERENTER: u32 = 0x0249;
pub const WM_POINTERLEAVE: u32 = 0x024a;
/// One wheel notch (WHEEL_DELTA).
pub const WHEEL_DELTA: i64 = 120;
pub const WM_LBUTTONDOWN: u32 = 0x0201;
pub const WM_LBUTTONUP: u32 = 0x0202;
pub const WM_RBUTTONDOWN: u32 = 0x0204;
pub const WM_RBUTTONUP: u32 = 0x0205;
/// A right click on a caption (wParam HTCAPTION, lParam the screen point).
pub const WM_NCRBUTTONDOWN: u32 = 0x00a4;
pub const WM_NCRBUTTONUP: u32 = 0x00a5;
pub const HTCAPTION: u64 = 2;
pub const WM_KEYDOWN: u32 = 0x0100;
pub const WM_KEYUP: u32 = 0x0101;
pub const WM_SYSKEYDOWN: u32 = 0x0104;
pub const WM_SYSKEYUP: u32 = 0x0105;
pub const VK_MENU: u8 = 0x12;
/// F4, which with Alt closes the active window (`Desktop::key`).
pub const VK_F4: u8 = 0x73;

/// GalaWindowCreate's style: a frameless popup.
pub const STYLE_POPUP: u32 = 0x1;
/// GalaWindowCreate's style: an application window that draws its own
/// frame (WM_NCCALCSIZE took gala's away): all client area, otherwise as
/// a framed window (active, on the taskbar, in the usual order).
pub const STYLE_FRAMELESS: u32 = 0x2;

/// GalaWindowCreate's style, bits 16-31: the DPI its program draws the
/// window at (ARCHITECTURE "Display scaling (DPI)"). 0: none said (a
/// Wayland client's, an older user32's): shown as drawn, no DPI news.
/// DPI_PER_MONITOR: a per-monitor-aware program's, drawn at the screen's
/// DPI whatever it is and told when it changes (GALA_WM_DPICHANGED).
/// Anything else (96 for a DPI-unaware program, the system DPI for a
/// system-aware one): stretched by the screen's DPI over it.
pub const STYLE_DPI_SHIFT: u32 = 16;
pub const DPI_PER_MONITOR: u32 = 0xffff;

/// gala's notice to a per-monitor-aware window's program that the
/// screen's DPI changed: wParam the new DPI, lParam the old one. user32
/// sends WM_DPICHANGED with the rectangle it suggests (the window's
/// place, its size at the new scale). The GALA_WM_* numbers the kernel
/// sends share user32's queue with user32's own private ones
/// (GALA_WM_ACTIVATE 0x1_0003, GALA_WM_NCDOWN 0x1_0004): a kernel one
/// is never one of those.
pub const GALA_WM_DPICHANGED: u32 = 0x0001_0013;

/// The smallest a framed window is made by the desktop itself -- a
/// drag of its frame, a snap, a named `Action::Place` -- so that what
/// the user is pointing at keeps a caption worth pointing at. It is the
/// desktop's own rule and not the window API's: a program may ask for
/// any size `size_fits` allows.
pub const DRAG_MIN: (u32, u32) =
    (2 * BORDER + 2 * CAPTION_BUTTON as u32 + 40, 2 * BORDER + CAPTION + 1);

/// Whether an outer size suits a window: the limit is what the window
/// state can represent, not what a frame looks good at. A window
/// smaller than its own frame has no client pixels and a caption with
/// no room for its buttons; both are drawn clipped (`Canvas::put`), and
/// Windows makes such windows -- Office's shared runtime creates one,
/// hidden, before Word's first real window -- so their size is no
/// reason to refuse them. What the desktop itself may do to a window is
/// `DRAG_MIN`.
pub fn size_fits(w: u32, h: u32) -> bool {
    w <= MAX_SIDE && h <= MAX_SIDE
}

/// The client size inside an outer size with that frame: what is left
/// of the window, and nothing at all when the frame is the whole of it
/// (never a wrapped subtraction).
pub fn client_dims(w: u32, h: u32, b: u32, top: u32) -> (u32, u32) {
    (w.saturating_sub(2 * b), h.saturating_sub(top + b))
}

/// Input for a program's window: a window message and its parameters
/// (mouse positions in client coordinates).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InputEvent {
    pub owner: u64,
    pub window: u32,
    pub message: u32,
    pub wparam: u64,
    pub lparam: u64,
    /// What the message carries beside its parameters: a WM_POINTER
    /// message's pointer type (high half) and frame (low half); 0 for the
    /// others (`State::send_extra`).
    pub extra: u64,
}

impl InputEvent {
    pub const NONE: InputEvent =
        InputEvent { owner: 0, window: 0, message: 0, wparam: 0, lparam: 0, extra: 0 };
}

/// Who is told that input waits for a process's windows.
#[derive(Clone)]
pub enum Listener {
    /// A program's event, signalled (GalaWindowListen: user32's queue
    /// event).
    Event(ObjectRef),
    /// A kernel thread serving the process's windows (the Wayland server
    /// for a Linux client), woken. Its owner also gets GALA_WM_ACTIVE,
    /// GALA_WM_POINTER_LEFT and GALA_WM_POPUP_DONE.
    Server(crate::nt::platform::ThreadId),
}

/// Messages `recent_input` notes: mouse buttons and keys.
fn is_noted(message: u32) -> bool {
    matches!(message, 0x0100..=0x0105 | 0x0201..=0x020d)
}

/// Where Snap puts a window (Win+arrow keys, `gala snap`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapTo {
    /// The left or right half of the work area.
    Left,
    Right,
    /// Maximized.
    Up,
    /// Back from maximized or snapped, else minimized.
    Down,
}

/// The shell's named actions on a top-level window: what the taskbar,
/// the caption buttons and the Snap keys do, and what GalaDesktopAction
/// asks for (ARCHITECTURE "Server and desktop workloads": CLI parity).
/// The program moves its own window (WM_SYSCOMMAND, GALA_WM_PLACE), as
/// with the mouse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// On top and active (a minimized one restored): a taskbar click.
    Activate,
    Minimize,
    /// SC_MAXIMIZE (a minimized one restored first).
    Maximize,
    /// Back from minimized, maximized (SC_RESTORE) or snapped.
    Restore,
    /// SC_CLOSE (the program decides).
    Close,
    Snap(SnapTo),
    /// To this outer rectangle.
    Place {
        x: i32,
        y: i32,
        w: u32,
        h: u32,
    },
}

/// A message's screen coordinates as a stretched window's program has
/// them (the screen's over its scale): WM_MOVE's client position, a
/// caption's right click and a pointer's screen point, GALA_WM_PLACE's
/// rectangle. The mouse's client coordinates are its own already
/// (`State::client_lparam`).
fn to_program<X>(w: &Window<X>, message: u32, wparam: u64, lparam: u64) -> (u64, u64) {
    let pair = |v: u64| {
        let lo = w.down(i64::from(v as u16 as i16)) as i16 as u16;
        let hi = w.down(i64::from((v >> 16) as u16 as i16)) as i16 as u16;
        u64::from(lo) | u64::from(hi) << 16 | (v & !0xffff_ffff)
    };
    match message {
        WM_MOVE | WM_NCRBUTTONDOWN | WM_NCRBUTTONUP | WM_POINTERUPDATE..=WM_POINTERLEAVE => {
            (wparam, pair(lparam))
        }
        GALA_WM_PLACE => (pair(wparam), pair(lparam)),
        _ => (wparam, lparam),
    }
}

/// A window as the taskbar lists it (GalaDesktopAction's window list).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Listed {
    pub id: u32,
    pub owner: u64,
    /// LISTED_MINIMIZED, LISTED_MAXIMIZED, LISTED_ACTIVE, LISTED_SNAPPED.
    pub flags: u32,
    /// The outer rectangle: x, y, width, height.
    pub rect: [i32; 4],
    pub title: [u16; LISTED_TITLE],
    pub title_len: usize,
}

pub const LISTED_TITLE: usize = 128;
pub const LISTED_MINIMIZED: u32 = 1;
pub const LISTED_MAXIMIZED: u32 = 2;
pub const LISTED_ACTIVE: u32 = 4;
/// Against the left or right edge, the work area's height (Snap).
pub const LISTED_SNAPPED: u32 = 8;

/// The size the taskbar draws a window's icon at.
pub const ICON: usize = 24;
/// The caption's icon size (Windows' small icon, SM_CXSMICON).
pub const SMALL_ICON: usize = 16;

/// An icon of `size` x `size` 0xAARRGGBB pixels scaled to ICON x ICON:
/// each output pixel averages the source area it covers (box filter,
/// weighted by alpha so transparent pixels don't darken the edges).
pub fn scale_icon(src: &[u32], size: usize) -> Option<Vec<u32>> {
    scale_icon_to(src, size, ICON)
}

/// `scale_icon` to `to` x `to` pixels.
pub fn scale_icon_to(src: &[u32], size: usize, to: usize) -> Option<Vec<u32>> {
    let mut out = Vec::new();
    out.try_reserve_exact(to * to).ok()?;
    if size == 0 || src.len() < size * size {
        return None;
    }
    for oy in 0..to {
        for ox in 0..to {
            // The source span [x0, x1) in units of 1/to of a source pixel.
            let (x0, x1) = (ox * size, (ox + 1) * size);
            let (y0, y1) = (oy * size, (oy + 1) * size);
            let (mut a, mut r, mut g, mut b, mut area) = (0u64, 0u64, 0u64, 0u64, 0u64);
            for sy in y0 / to..y1.div_ceil(to) {
                let hy = ((sy + 1) * to).min(y1) - (sy * to).max(y0);
                for sx in x0 / to..x1.div_ceil(to) {
                    let wx = ((sx + 1) * to).min(x1) - (sx * to).max(x0);
                    let wgt = (wx * hy) as u64;
                    let p = src[sy * size + sx];
                    let pa = u64::from(p >> 24);
                    a += pa * wgt;
                    r += u64::from((p >> 16) & 0xff) * pa * wgt;
                    g += u64::from((p >> 8) & 0xff) * pa * wgt;
                    b += u64::from(p & 0xff) * pa * wgt;
                    area += wgt;
                }
            }
            let pixel = if a == 0 {
                0
            } else {
                let alpha = (a + area / 2) / area;
                let c = |v: u64| ((v + a / 2) / a) as u32;
                ((alpha as u32) << 24) | (c(r) << 16) | (c(g) << 8) | c(b)
            };
            out.try_push(pixel).ok()?;
        }
    }
    Some(out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rect {
    pub x: i64,
    pub y: i64,
    pub w: i64,
    pub h: i64,
}

impl Rect {
    pub fn contains(&self, x: i64, y: i64) -> bool {
        x >= self.x && y >= self.y && x < self.x + self.w && y < self.y + self.h
    }

    /// Clipped to the screen `(0, 0, sw, sh)`.
    pub fn clip(self, sw: i64, sh: i64) -> Option<Rect> {
        let (x0, y0) = (self.x.max(0), self.y.max(0));
        let (x1, y1) = ((self.x + self.w).min(sw), (self.y + self.h).min(sh));
        (x1 > x0 && y1 > y0).then_some(Rect { x: x0, y: y0, w: x1 - x0, h: y1 - y0 })
    }

    /// The part inside `other`, if any.
    pub fn intersect(self, other: Rect) -> Option<Rect> {
        let (x0, y0) = (self.x.max(other.x), self.y.max(other.y));
        let (x1, y1) =
            ((self.x + self.w).min(other.x + other.w), (self.y + self.h).min(other.y + other.h));
        (x1 > x0 && y1 > y0).then_some(Rect { x: x0, y: y0, w: x1 - x0, h: y1 - y0 })
    }

    pub fn offset(self, dx: i64, dy: i64) -> Rect {
        Rect { x: self.x + dx, y: self.y + dy, ..self }
    }
}

/// How far a compositor draws outside a window (its shadow): the reach
/// on every side and the drop below. A window's damage covers it; (0, 0)
/// without a compositor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shadow {
    pub reach: i64,
    pub drop: i64,
}

/// A top-level window; `X` is the compositor's own data for it.
pub struct Window<X> {
    pub id: u32,
    pub owner: u64,
    pub x: i32,
    pub y: i32,
    /// The outer size (frame included).
    pub w: u32,
    pub h: u32,
    /// Shown by its program.
    pub visible: bool,
    /// Minimized by the user (on the taskbar only).
    pub minimized: bool,
    /// It fills the work area (square corners, no shadow; the maximize
    /// button shows "restore").
    pub maximized: bool,
    /// It fills the work area's height against its left or right edge
    /// (docked, as Snap puts it): square corners and no shadow too.
    pub docked: bool,
    /// The client area's pixels (client_w * client_h), white at first:
    /// its program's last ones, with its composition layers blended in.
    pub client: Vec<u32>,
    /// Its program's pixels alone, while it has layers (`layers`).
    base: Option<Vec<u32>>,
    /// The title (UTF-16).
    pub title: Vec<u16>,
    /// Its program's name (the executable's file name, UTF-16; empty if
    /// unknown): a taskbar tile's initial when the title has none.
    pub program: Vec<u16>,
    /// A frameless popup (STYLE_POPUP: a menu, a drop-down list, a
    /// tooltip): all client area, above the framed windows, not on the
    /// taskbar, never active.
    pub popup: bool,
    /// An application window without gala's frame (STYLE_FRAMELESS).
    pub frameless: bool,
    /// Its icon (GalaWindowSetIcon), ICON x ICON 0xAARRGGBB pixels
    /// (straight alpha); empty: none (the taskbar shows a lettered tile).
    pub icon: Vec<u32>,
    /// The same at SMALL_ICON for the caption.
    pub small_icon: Vec<u32>,
    /// Its rectangle before Snap put it on a half of the screen (Win+Down
    /// gives it back).
    pub unsnapped: Option<(i32, i32, u32, u32)>,
    /// Counts changes to what its frame shows (title, icon, size,
    /// maximized): a compositor draws the frame again when it moved on.
    pub look: u32,
    /// Its keyboard focus is on something that takes typed text (an
    /// edit control, a console window): its program's user32 says so
    /// (FLAG_TEXT_FOCUS on its record, `set_text_focus`). The desktop
    /// asks for an on-screen keyboard while such a window is active.
    pub text_focus: bool,
    /// How it lies over what is behind it.
    pub blend: Blend,
    /// The DPI its program draws it at (STYLE_DPI_SHIFT: 0 none said,
    /// DPI_PER_MONITOR, or a DPI).
    pub dpi: u32,
    /// The scale it is shown at, the screen's DPI over the one it is
    /// drawn at (reduced; (1, 1) unscaled): its frame and client pixels
    /// are stretched by it, as Windows' compositor stretches a window
    /// whose program is not aware of the screen's DPI.
    pub scale: (u32, u32),
    /// Its outer size as its program draws it (`x`, `y`, `w` and `h` are
    /// the screen's): `w` and `h` over the scale, the same unscaled.
    pub lw: u32,
    pub lh: u32,
    /// The compositor's data (its caption's pixels).
    pub chrome: X,
}

/// How a window lies over what is behind it on the screen
/// (GalaWindowBlend; ARCHITECTURE "See-through windows"). The default is
/// a plain window's: it hides what it covers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Blend {
    /// Its client pixels are premultiplied 0xAARRGGBB: what is behind
    /// shows through them. Without, their fourth byte means nothing.
    pub see_through: bool,
    /// The pointer goes through where it shows nothing (a layered window,
    /// by its picture's alpha; not one that only has no picture of its
    /// own under its composition layers).
    pub pointer_through: bool,
    /// How faint the whole window is, frame and shadow too: 0 not at all,
    /// 255 not there. (255 less the opacity, so that a record from before
    /// it, which reads as 0, is a plain window.)
    pub faint: u8,
    /// A client pixel of this colour (0x00RRGGBB) is not there, nor is it
    /// for the pointer.
    pub key: Option<u32>,
}

/// A scale for a window drawn at `dpi` on a screen of `screen` DPI.
pub fn scale_for(dpi: u32, screen: u32) -> (u32, u32) {
    if dpi == 0 || dpi == DPI_PER_MONITOR || dpi == screen || screen == 0 {
        return (1, 1);
    }
    let (mut a, mut b) = (screen, dpi);
    while b != 0 {
        (a, b) = (b, a % b);
    }
    (screen / a, dpi / a)
}

impl<X> Window<X> {
    /// The frame's left/right/bottom width and its top (caption) height,
    /// as its program draws them (the screen's are `up` of them).
    pub fn frame(&self) -> (u32, u32) {
        if self.popup || self.frameless { (0, 0) } else { (BORDER, BORDER + CAPTION) }
    }

    /// Whether it is stretched.
    pub fn scaled(&self) -> bool {
        self.scale != (1, 1)
    }

    /// A length as its program draws it, on the screen.
    pub fn up(&self, v: i64) -> i64 {
        (v * i64::from(self.scale.0)).div_euclid(i64::from(self.scale.1))
    }

    /// A length on the screen, as its program draws it.
    pub fn down(&self, v: i64) -> i64 {
        (v * i64::from(self.scale.1)).div_euclid(i64::from(self.scale.0))
    }

    /// Screen point (x, y) in its own coordinates as its program draws
    /// it, from its outer top-left corner.
    pub fn local(&self, x: i64, y: i64) -> (i64, i64) {
        (self.down(x - i64::from(self.x)), self.down(y - i64::from(self.y)))
    }

    /// Its client pixels' size (as its program draws them).
    pub fn client_size(&self) -> (u32, u32) {
        let (b, top) = self.frame();
        client_dims(self.lw, self.lh, b, top)
    }

    /// A rectangle of its client pixels, on the screen.
    pub fn client_to_screen(&self, r: Rect) -> Rect {
        let (ox, oy) = self.client_origin();
        let (x0, y0) = (self.up(r.x), self.up(r.y));
        let (x1, y1) = (self.up(r.x + r.w), self.up(r.y + r.h));
        Rect { x: ox + x0, y: oy + y0, w: x1 - x0, h: y1 - y0 }
    }

    /// Its client pixel at screen-relative client point (cx, cy) (from
    /// the client area's top-left corner on the screen), premultiplied
    /// 0xAARRGGBB as its `blend` has it: opaque in a plain window, whose
    /// fourth byte is not its own, and white where it has none.
    pub fn client_at(&self, cx: i64, cy: i64) -> u32 {
        let (cw, ch) = self.client_size();
        let (lx, ly) = (self.down(cx), self.down(cy));
        if lx < 0 || ly < 0 || lx >= i64::from(cw) || ly >= i64::from(ch) {
            return 0xffff_ffff;
        }
        self.client.get((ly * i64::from(cw) + lx) as usize).map_or(0xffff_ffff, |&p| self.shows(p))
    }

    /// Client pixel `p` as the screen is to have it (`client_at`).
    pub fn shows(&self, p: u32) -> u32 {
        if self.blend.key == Some(p & 0x00ff_ffff) {
            0
        } else if self.blend.see_through {
            p
        } else {
            p | 0xff00_0000
        }
    }

    /// Whether the pointer goes through it at client point (cx, cy) (from
    /// the client area's corner, as its program draws it) to what is
    /// behind: nothing of a layered window shows there.
    pub fn lets_through(&self, cx: i64, cy: i64) -> bool {
        if self.blend.faint == 255 {
            return true;
        }
        if !self.blend.pointer_through && self.blend.key.is_none() {
            return false;
        }
        let (cw, ch) = self.client_size();
        if cx < 0 || cy < 0 || cx >= i64::from(cw) || cy >= i64::from(ch) {
            return false;
        }
        let Some(&p) = self.client.get((cy * i64::from(cw) + cx) as usize) else { return false };
        self.blend.key == Some(p & 0x00ff_ffff)
            || (self.blend.pointer_through && self.shows(p) >> 24 == 0)
    }

    /// What a client pixel nobody has painted is: white, or not there.
    fn unpainted(&self) -> u32 {
        if self.blend.see_through { 0 } else { 0x00ff_ffff }
    }

    pub fn shown(&self) -> bool {
        self.visible && !self.minimized
    }

    /// The screen rectangle it covers.
    pub fn rect(&self) -> Rect {
        Rect { x: i64::from(self.x), y: i64::from(self.y), w: self.w.into(), h: self.h.into() }
    }

    /// Square corners and no shadow: maximized or docked.
    pub fn square(&self) -> bool {
        self.maximized || self.docked
    }

    /// With its shadow.
    pub fn bounds(&self, shadow: Shadow) -> Rect {
        let r = self.rect();
        if self.square() || self.popup {
            return r;
        }
        Rect {
            x: r.x - shadow.reach,
            y: r.y - shadow.reach,
            w: r.w + 2 * shadow.reach,
            h: r.h + 2 * shadow.reach + shadow.drop,
        }
    }

    /// Its client area's top-left corner on the screen.
    pub fn client_origin(&self) -> (i64, i64) {
        let (b, top) = self.frame();
        (i64::from(self.x) + self.up(b.into()), i64::from(self.y) + self.up(top.into()))
    }

    pub fn caption_rect(&self) -> Rect {
        Rect {
            x: i64::from(self.x),
            y: i64::from(self.y),
            w: self.w.into(),
            h: self.up(i64::from(BORDER + CAPTION)),
        }
    }

    /// What its frame shows changed.
    fn restyled(&mut self) {
        self.look = self.look.wrapping_add(1);
    }
}

/// A desktop's window state (one per session: nt::desktop's `Shell`, the
/// server kernel's too). Bottom to top; damage collects the screen areas
/// changes touched, for whatever composes the desktop (dropped where
/// nothing does).
pub struct State<X> {
    /// Bottom to top.
    pub windows: Vec<Window<X>>,
    next_id: u32,
    /// Its size is known (laid out): it keeps its windows and their
    /// pixels from then on, whether or not anything shows it.
    pub live: bool,
    /// The desktop's size (0 x 0 until known).
    pub screen: (i64, i64),
    pub active: Option<u32>,
    /// The window with the mouse capture (GalaWindowCapture): it gets all
    /// mouse input, wherever the pointer is.
    pub captured: Option<u32>,
    /// A popup grab (`set_popup_grab`): the window of its topmost popup.
    /// Input goes where it always does (the owner gets its own windows'
    /// as usual); a button pressed outside the owner's windows ends it
    /// (GALA_WM_POPUP_DONE) instead of going there.
    pub popup_grab: Option<u32>,
    pub damage: Vec<Rect>,
    /// The composition layers of the desktop's windows (`layers`).
    layers: Vec<layers::Layer>,
    /// What the taskbar lists changed (a window shown, hidden, minimized,
    /// activated, renamed, given an icon, gone).
    pub listing_changed: bool,
    shadow: Shadow,
    /// Input queued for programs, oldest first.
    pub input: Vec<InputEvent>,
    /// Each process's event to signal when input arrives for it
    /// (GalaWindowListen), and the processes with new input.
    listeners: Vec<(u64, Listener)>,
    woken: Vec<u64>,
    /// The window whose client area the pointer is over (the last to get
    /// its moves): GALA_WM_POINTER_LEFT when that changes.
    pub hovered: Option<u32>,
    /// The last mouse buttons and keys delivered (`note_button`,
    /// `key`), newest at `input_at - 1`, each with when its program took
    /// it: the state dump shows them, so input a program did not act on
    /// shows where it went and whether the program had it, without a
    /// trace switched on (one that changes the timing it is about).
    recent_input: [InputNote; RECENT_INPUT],
    input_at: usize,
    /// Input dropped because the queue was full (MAX_INPUT).
    pub input_dropped: u64,
    /// Per process with input waiting: since when (monotonic ns) it has
    /// not taken its input (set when input comes for a process that had
    /// none, moved on each time it takes some and more waits; gone when
    /// none waits). "Not responding" (`not_responding`).
    waiting: Vec<(u64, u64)>,
    /// Kiosk mode (nt::kiosk, ARCHITECTURE "Kiosk mode"): the process id
    /// of the one program the desktop shows (0 while it is not running).
    /// No taskbar (the work area is the whole screen), the program's
    /// framed windows maximized when shown and kept so, nothing
    /// minimized; None outside kiosk mode.
    pub kiosk: Option<u64>,
    /// Keys down that went to a window (`key_to_active`), with the
    /// window: a kernel handover sends their WM_KEYUP before it goes
    /// (`carry`), so no program is left with a key held for ever.
    held: Vec<HeldKey>,
    /// Keys whose WM_KEYUP a kernel handover sent already: the device's
    /// own release, when it comes, goes nowhere (once).
    swallowed: Vec<u8>,
    /// The screen's DPI (`display::dpi`; 96 until the desktop chooses):
    /// what per-monitor-aware programs draw at, and what a window drawn
    /// at another DPI is stretched to.
    pub dpi: u32,
    /// The system DPI: the screen's when the session began, which
    /// system-aware programs draw at for as long as it lasts (Windows'
    /// until the user signs out).
    pub system_dpi: u32,
}

/// A key held down and where it went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeldKey {
    pub vk: u8,
    pub scan: u8,
    pub extended: bool,
    pub window: u32,
}

/// How long input may wait untaken before its program is "Not
/// responding": Windows' 5 seconds (IsHungAppWindow: not called
/// PeekMessage or GetMessage within them, not waiting for input).
pub const HUNG_NS: u64 = 5_000_000_000;

/// How many deliveries `recent_input` keeps.
pub const RECENT_INPUT: usize = 16;

/// A mouse button or key delivered: when (monotonic ns), the message,
/// the screen point (a key: x its virtual key), the window, whether a
/// capture took it; when the program took it from the queue (0: not
/// yet), whether the full queue dropped it first.
#[derive(Clone, Copy, Default, Debug)]
pub struct InputNote {
    pub t: u64,
    pub message: u32,
    pub x: i64,
    pub y: i64,
    pub window: u32,
    pub captured: bool,
    pub taken: u64,
    pub dropped: bool,
}

impl<X: Default> State<X> {
    pub const fn new(shadow: Shadow) -> Self {
        State {
            windows: Vec::new(),
            next_id: 1,
            live: false,
            screen: (0, 0),
            active: None,
            captured: None,
            popup_grab: None,
            layers: Vec::new(),
            damage: Vec::new(),
            listing_changed: true,
            shadow,
            input: Vec::new(),
            listeners: Vec::new(),
            woken: Vec::new(),
            hovered: None,
            recent_input: [InputNote {
                t: 0,
                message: 0,
                x: 0,
                y: 0,
                window: 0,
                captured: false,
                taken: 0,
                dropped: false,
            }; RECENT_INPUT],
            input_at: 0,
            input_dropped: 0,
            waiting: Vec::new(),
            kiosk: None,
            held: Vec::new(),
            swallowed: Vec::new(),
            dpi: crate::display::dpi::BASE,
            system_dpi: crate::display::dpi::BASE,
        }
    }

    /// The rows at the bottom of the screen the taskbar takes: TASKBAR,
    /// none in kiosk mode.
    pub fn taskbar_rows(&self) -> u32 {
        if self.kiosk.is_some() { 0 } else { TASKBAR }
    }

    /// The work area's size (the screen without the taskbar): where
    /// maximized windows and Snap go.
    pub fn work(&self) -> (i64, i64) {
        (self.screen.0, self.screen.1 - i64::from(self.taskbar_rows()))
    }

    /// Whether window `id` is held by kiosk mode: a framed window of the
    /// kiosk program, kept maximized.
    pub fn kiosk_held(&self, id: u32) -> bool {
        self.window(id).is_some_and(|w| {
            !w.popup && !w.frameless && self.kiosk.is_some_and(|k| k != 0 && k == w.owner)
        })
    }

    /// The last mouse buttons and keys delivered, oldest first.
    pub fn recent_input(&self) -> impl Iterator<Item = &InputNote> {
        let n = self.input_at.min(RECENT_INPUT);
        (self.input_at - n..self.input_at).map(|i| &self.recent_input[i % RECENT_INPUT])
    }

    /// Records a delivery in `recent_input`.
    fn note_input(&mut self, note: InputNote) {
        self.recent_input[self.input_at % RECENT_INPUT] = note;
        self.input_at += 1;
    }

    /// The oldest note of `window`'s `message` neither taken nor dropped
    /// (buttons and keys reach a window in order), marked as taken now
    /// or as dropped.
    fn settle_note(&mut self, window: u32, message: u32, dropped: bool) {
        let n = self.input_at.min(RECENT_INPUT);
        for i in self.input_at - n..self.input_at {
            let note = &mut self.recent_input[i % RECENT_INPUT];
            if note.window == window && note.message == message && note.taken == 0 && !note.dropped
            {
                if dropped {
                    note.dropped = true;
                } else {
                    note.taken = crate::nt::platform::monotonic_ns().max(1);
                }
                return;
            }
        }
    }

    pub fn shadow(&self) -> Shadow {
        self.shadow
    }

    pub fn add_damage(&mut self, r: Rect) {
        if self.damage.len() >= 64 {
            self.damage.clear();
            let _ = self.damage.try_push(Rect { x: 0, y: 0, w: self.screen.0, h: self.screen.1 });
        } else if !self
            .damage
            .iter()
            .any(|d| d.contains(r.x, r.y) && d.contains(r.x + r.w - 1, r.y + r.h - 1))
        {
            let _ = self.damage.try_push(r);
        }
    }

    fn find(&mut self, id: u32, owner: u64) -> Result<&mut Window<X>, NtStatus> {
        self.windows
            .iter_mut()
            .find(|w| w.id == id && w.owner == owner)
            .ok_or(NtStatus::INVALID_HANDLE)
    }

    /// `owner`'s window `id`, if it has it.
    pub fn owned(&self, id: u32, owner: u64) -> Option<&Window<X>> {
        self.windows.iter().find(|w| w.id == id && w.owner == owner)
    }

    pub fn window(&self, id: u32) -> Option<&Window<X>> {
        self.windows.iter().find(|w| w.id == id)
    }

    pub fn index(&self, id: u32) -> Option<usize> {
        self.windows.iter().position(|w| w.id == id)
    }

    // ---- What programs do ----------------------------------------------

    /// A new hidden window of outer size w x h at (x, y) titled `title`;
    /// `style` STYLE_POPUP: a frameless popup.
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        &mut self,
        owner: u64,
        x: i32,
        y: i32,
        w: u32,
        h: u32,
        title: &[u16],
        style: u32,
    ) -> Result<u32, NtStatus> {
        let popup = style & STYLE_POPUP != 0;
        let frameless = style & STYLE_FRAMELESS != 0;
        let dpi = style >> STYLE_DPI_SHIFT;
        let flags = style & ((1 << STYLE_DPI_SHIFT) - 1);
        if flags & !(STYLE_POPUP | STYLE_FRAMELESS) != 0
            || (popup && frameless)
            || !size_fits(w, h)
            || (dpi != 0 && dpi != DPI_PER_MONITOR && crate::display::dpi::accepted(dpi).is_none())
        {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let scale = scale_for(dpi, self.dpi);
        let up = |v: i64| (v * i64::from(scale.0)).div_euclid(i64::from(scale.1));
        let (pw, ph) = (up(w.into()) as u32, up(h.into()) as u32);
        if !size_fits(pw, ph) {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let (b, top) = if popup || frameless { (0, 0) } else { (BORDER, BORDER + CAPTION) };
        let mut client = Vec::new();
        let (cw, ch) = client_dims(w, h, b, top);
        let n = (cw * ch) as usize;
        client.try_reserve_exact(n).map_err(|_| NtStatus::NO_MEMORY)?;
        client.resize(n, 0x00_ff_ff_ff);
        let mut name = Vec::new();
        name.try_extend_from_slice(title).map_err(|_| NtStatus::NO_MEMORY)?;
        let id = self.next_id;
        let window = Window {
            id,
            owner,
            x: up(x.into()) as i32,
            y: up(y.into()) as i32,
            w: pw,
            h: ph,
            dpi,
            scale,
            lw: w,
            lh: h,
            visible: false,
            minimized: false,
            maximized: false,
            docked: false,
            client,
            base: None,
            title: name,
            program: Vec::new(),
            icon: Vec::new(),
            small_icon: Vec::new(),
            unsnapped: None,
            popup,
            frameless,
            look: 0,
            text_focus: false,
            blend: Blend::default(),
            chrome: X::default(),
        };
        self.windows.try_reserve(1).map_err(|_| NtStatus::NO_MEMORY)?;
        self.windows.try_push(window).map_err(|_| NtStatus::NO_MEMORY)?;
        self.next_id += 1;
        Ok(id)
    }

    /// Shows or hides a window (shown: on top and active).
    pub fn show(&mut self, id: u32, owner: u64, visible: bool) -> Result<Rect, NtStatus> {
        self.show_as(id, owner, visible, true)
    }

    /// Shows a window on top without activating it (ShowWindow's
    /// SW_SHOWNOACTIVATE and SW_SHOWNA): the active window, which the
    /// keyboard's keys go to, stays as it was.
    pub fn show_inactive(&mut self, id: u32, owner: u64) -> Result<Rect, NtStatus> {
        self.show_as(id, owner, true, false)
    }

    fn show_as(
        &mut self,
        id: u32,
        owner: u64,
        visible: bool,
        activate: bool,
    ) -> Result<Rect, NtStatus> {
        let shadow = self.shadow;
        let win = self.find(id, owner)?;
        let was = win.visible;
        let was_minimized = win.minimized;
        win.visible = visible;
        win.minimized = false;
        let bounds = win.bounds(shadow);
        if !visible && was {
            note_left(&win.title, "hidden");
        }
        if visible && !was {
            // Screen checks wait for it (not in host unit tests, which
            // have no console).
            #[cfg(not(test))]
            {
                let (text, n) = ascii_title(&win.title);
                let (prog, pn) = ascii_title(&win.program);
                // The program and the place as well as the title: a
                // screendump of this moment is read against them, and
                // a splash screen has no title to be read against.
                crate::info!(
                    "desktop: shown window '{}' by {} (pid {}) at {},{} {}x{}",
                    core::str::from_utf8(&text[..n]).unwrap_or("?"),
                    core::str::from_utf8(&prog[..pn]).unwrap_or("?"),
                    win.owner,
                    win.x,
                    win.y,
                    win.w,
                    win.h
                );
                // What a hook armed for this event asks for, which for
                // `shot` is a screendump of the desktop as it is now
                // (nt::hooks). Nothing happens when none is armed.
                crate::nt::hooks::window_shown(id, win.owner, &win.program, &win.title);
            }
            let popup = self.window(id).is_some_and(|w| w.popup);
            self.raise(id);
            if !popup && activate {
                self.activate(Some(id));
            }
            // Kiosk mode: the program's framed window covers the screen,
            // as its program would maximize it (DefWindowProc).
            if self.kiosk_held(id) && !self.window(id).is_some_and(|w| w.maximized) {
                self.send(id, WM_SYSCOMMAND, SC_MAXIMIZE, 0);
            }
        }
        if visible && was && was_minimized {
            // Restored (SC_RESTORE of a minimized window): on top and
            // active again.
            self.raise(id);
            self.activate(Some(id));
        }
        if !visible && self.active == Some(id) {
            self.activate_top();
        }
        self.listing_changed = true;
        self.add_damage(bounds);
        Ok(bounds)
    }

    /// The program makes a shown window the foreground one (GalaWindowShow
    /// 3: SetForegroundWindow): on top and active, a popup too, which
    /// showing alone does not activate. A hidden or minimized one stays
    /// as it is.
    pub fn foreground(&mut self, id: u32, owner: u64) -> Result<Rect, NtStatus> {
        let shadow = self.shadow;
        let win = self.find(id, owner)?;
        let (shown, bounds) = (win.shown(), win.bounds(shadow));
        if shown {
            self.raise(id);
            self.activate(Some(id));
        }
        Ok(bounds)
    }

    /// Shows a window minimized (GalaWindowShow 2: the program's
    /// SC_MINIMIZE or ShowWindow SW_MINIMIZE): on the taskbar only.
    pub fn show_minimized(&mut self, id: u32, owner: u64) -> Result<Rect, NtStatus> {
        let shadow = self.shadow;
        let win = self.find(id, owner)?;
        win.visible = true;
        let bounds = win.bounds(shadow);
        self.set_minimized(id);
        Ok(bounds)
    }

    /// Copies a w x h rectangle at (x, y) of the client area from `pixels`
    /// (rows of `stride` pixels); the screen area to redraw.
    pub fn present(
        &mut self,
        id: u32,
        r: Rect,
        pixels: &[u32],
        stride: usize,
    ) -> Result<Rect, NtStatus> {
        let State { windows, layers, .. } = self;
        let win = windows.iter_mut().find(|w| w.id == id).ok_or(NtStatus::INVALID_HANDLE)?;
        let (cw, ch) = win.client_size();
        let clipped = r.clip(cw.into(), ch.into()).ok_or(NtStatus::INVALID_PARAMETER)?;
        let (dx, dy) = (clipped.x - r.x, clipped.y - r.y);
        for row in 0..clipped.h {
            let src = ((dy + row) as usize) * stride + dx as usize;
            let dst = ((clipped.y + row) as u32 * cw) as usize + clipped.x as usize;
            let n = clipped.w as usize;
            let (Some(from), Some(to)) =
                (pixels.get(src..src + n), win.painted().get_mut(dst..dst + n))
            else {
                return Err(NtStatus::INVALID_PARAMETER);
            };
            to.copy_from_slice(from);
        }
        win.blend(layers, clipped);
        let area = win.client_to_screen(clipped);
        if win.shown() {
            self.add_damage(area);
        }
        Ok(area)
    }

    /// How window `id` lies over what is behind it from now on. Its client
    /// pixels mean something else once it is or is no longer see-through,
    /// so those it has go: its program paints them again.
    pub fn set_blend(&mut self, id: u32, owner: u64, blend: Blend) -> Result<(), NtStatus> {
        let shadow = self.shadow;
        let win = self.find(id, owner)?;
        if win.blend == blend {
            return Ok(());
        }
        let turned = win.blend.see_through != blend.see_through;
        win.blend = blend;
        let (bounds, shown) = (win.bounds(shadow), win.shown());
        if turned {
            let unpainted = win.unpainted();
            win.painted().fill(unpainted);
            let (cw, ch) = win.client_size();
            let State { windows, layers, .. } = self;
            if let Some(win) = windows.iter_mut().find(|w| w.id == id) {
                win.blend(layers, Rect { x: 0, y: 0, w: cw.into(), h: ch.into() });
            }
        }
        if shown {
            self.add_damage(bounds);
        }
        Ok(())
    }

    /// Moves and resizes a window (outer rectangle, as its program draws
    /// it: stretched by its scale); its client pixels keep what fits, new
    /// ones white (not there, in a see-through one). The area to redraw.
    pub fn place(
        &mut self,
        id: u32,
        owner: u64,
        x: i32,
        y: i32,
        w: u32,
        h: u32,
    ) -> Result<Rect, NtStatus> {
        let shadow = self.shadow;
        let win = self.find(id, owner)?;
        let (pw, ph) = (win.up(w.into()) as u32, win.up(h.into()) as u32);
        if !size_fits(w, h) || !size_fits(pw, ph) {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let (x, y) = (win.up(x.into()) as i32, win.up(y.into()) as i32);
        let old = win.bounds(shadow);
        if (w, h) != (win.lw, win.lh) {
            let (ow, oh) = win.client_size();
            let (b, top) = win.frame();
            let (nw, nh) = client_dims(w, h, b, top);
            let mut client = Vec::new();
            client.try_reserve_exact((nw * nh) as usize).map_err(|_| NtStatus::NO_MEMORY)?;
            client.resize((nw * nh) as usize, win.unpainted());
            let painted = win.painted();
            for y in 0..oh.min(nh) {
                for x in 0..ow.min(nw) {
                    client[(y * nw + x) as usize] = painted[(y * ow + x) as usize];
                }
            }
            if win.base.is_some() {
                let mut base = Vec::new();
                base.try_extend_from_slice(&client).map_err(|_| NtStatus::NO_MEMORY)?;
                win.base = Some(base);
            }
            win.client = client;
            win.lw = w;
            win.lh = h;
            let State { windows, layers, .. } = self;
            if let Some(win) = windows.iter_mut().find(|w| w.id == id) {
                win.blend(layers, Rect { x: 0, y: 0, w: nw.into(), h: nh.into() });
            }
        }
        let win = self.find(id, owner)?;
        win.x = x;
        win.y = y;
        win.w = pw;
        win.h = ph;
        let work = self.work();
        let win = self.find(id, owner)?;
        // Maximized or docked as the program placed it: at its scale, the
        // work area over it (a stretched window's sizes are its own).
        let work = (win.down(work.0), win.down(work.1));
        let (x, y) = (win.down(x.into()), win.down(y.into()));
        let (w, h) = (i64::from(w), i64::from(h));
        win.maximized = (x, y) == (0, 0) && (w, h) == work && work.0 > 0;
        win.docked =
            !win.maximized && work.0 > 0 && y == 0 && h == work.1 && (x == 0 || x + w == work.0);
        win.restyled();
        let new = win.bounds(shadow);
        self.add_damage(old);
        self.add_damage(new);
        Ok(new)
    }

    /// The screen's DPI is now `dpi` (the user chose another scale, or
    /// the desktop its first): every window drawn at a fixed DPI is
    /// stretched by the new scale, where it was, and every per-monitor-
    /// aware one's program is told (GALA_WM_DPICHANGED), which then
    /// draws it again at that DPI. How many windows of each kind it changed.
    pub fn set_dpi(&mut self, dpi: u32) -> (usize, usize) {
        let old = self.dpi;
        if dpi == old || dpi == 0 {
            return (0, 0);
        }
        self.dpi = dpi;
        let (mut stretched, mut told) = (0, 0);
        let mut tell: Vec<u32> = Vec::new();
        for w in self.windows.iter_mut() {
            if w.dpi == DPI_PER_MONITOR {
                if tell.try_push(w.id).is_ok() {
                    told += 1;
                }
                continue;
            }
            if w.dpi == 0 {
                continue;
            }
            let (lx, ly) = (w.down(w.x.into()), w.down(w.y.into()));
            w.scale = scale_for(w.dpi, dpi);
            w.x = w.up(lx) as i32;
            w.y = w.up(ly) as i32;
            w.w = w.up(w.lw.into()) as u32;
            w.h = w.up(w.lh.into()) as u32;
            w.restyled();
            stretched += 1;
        }
        for id in tell {
            self.send(id, GALA_WM_DPICHANGED, u64::from(dpi), u64::from(old));
        }
        self.listing_changed = true;
        self.add_damage(Rect { x: 0, y: 0, w: self.screen.0, h: self.screen.1 });
        (stretched, told)
    }

    /// Window `id`'s program name (`program_name`): set once it is made.
    pub fn set_program(&mut self, id: u32, owner: u64, name: &[u16]) -> Result<(), NtStatus> {
        let mut v = Vec::new();
        v.try_extend_from_slice(name).map_err(|_| NtStatus::NO_MEMORY)?;
        let win = self.find(id, owner)?;
        win.program = v;
        self.listing_changed = true;
        Ok(())
    }

    /// A window's new title (the caption and the taskbar show it).
    /// Whether `owner`'s window `id`'s focus takes typed text
    /// (`Window::text_focus`).
    pub fn set_text_focus(&mut self, id: u32, owner: u64, on: bool) -> Result<(), NtStatus> {
        self.find(id, owner)?.text_focus = on;
        Ok(())
    }

    pub fn set_title(&mut self, id: u32, owner: u64, title: &[u16]) -> Result<Rect, NtStatus> {
        let mut name = Vec::new();
        name.try_extend_from_slice(title).map_err(|_| NtStatus::NO_MEMORY)?;
        let win = self.find(id, owner)?;
        // A shown window's new title (screen checks wait for it: GIMP's
        // names the image it opened); not in host unit tests.
        #[cfg(not(test))]
        if win.visible && win.title[..] != name[..] {
            let (text, n) = ascii_title(&name);
            crate::info!(
                "desktop: window titled '{}'",
                core::str::from_utf8(&text[..n]).unwrap_or("?")
            );
        }
        win.title = name;
        win.restyled();
        let r = win.caption_rect();
        self.listing_changed = true;
        self.add_damage(r);
        Ok(r)
    }

    /// `owner`'s window `id`'s icon: `size` x `size` 0xAARRGGBB pixels
    /// (none when empty), shown on its taskbar button.
    pub fn set_icon(
        &mut self,
        id: u32,
        owner: u64,
        pixels: &[u32],
        size: usize,
    ) -> Result<(), NtStatus> {
        let (icon, small) = if pixels.is_empty() {
            (Vec::new(), Vec::new())
        } else {
            (
                scale_icon(pixels, size).ok_or(NtStatus::NO_MEMORY)?,
                scale_icon_to(pixels, size, SMALL_ICON).ok_or(NtStatus::NO_MEMORY)?,
            )
        };
        let win = self.find(id, owner)?;
        win.icon = icon;
        win.small_icon = small;
        win.restyled();
        let r = win.caption_rect();
        self.add_damage(r);
        self.listing_changed = true;
        Ok(())
    }

    /// Gives `owner`'s window `id` the mouse capture (0: releases the
    /// capture if one of `owner`'s windows has it).
    pub fn capture(&mut self, id: u32, owner: u64) -> Result<(), NtStatus> {
        if id == 0 {
            if self.captured.and_then(|c| self.window(c)).is_some_and(|w| w.owner == owner) {
                self.captured = None;
            }
            return Ok(());
        }
        self.find(id, owner)?;
        self.captured = Some(id);
        Ok(())
    }

    /// Gives `owner`'s window `id` the popup grab (0: ends it if one of
    /// `owner`'s windows has it), without a notice.
    pub fn set_popup_grab(&mut self, id: u32, owner: u64) -> Result<(), NtStatus> {
        if id == 0 {
            if self.popup_grab.and_then(|g| self.window(g)).is_some_and(|w| w.owner == owner) {
                self.popup_grab = None;
            }
            return Ok(());
        }
        self.find(id, owner)?;
        self.popup_grab = Some(id);
        Ok(())
    }

    /// Whether a press going to window `target` (None: no window's client
    /// area: a frame, the taskbar, the desktop) is outside the popup
    /// grab's owner's windows. False without a grab.
    pub fn outside_popup_grab(&self, target: Option<u32>) -> bool {
        let Some(owner) = self.popup_grab.and_then(|g| self.window(g)).map(|w| w.owner) else {
            return false;
        };
        !target.and_then(|t| self.window(t)).is_some_and(|w| w.owner == owner)
    }

    /// The desktop ends the popup grab (a press outside at screen (x, y)):
    /// its window's owner gets GALA_WM_POPUP_DONE.
    pub fn end_popup_grab(&mut self, x: i64, y: i64) {
        let Some(id) = self.popup_grab.take() else { return };
        let owner = self.window(id).map_or(0, |w| w.owner);
        crate::events::emit(
            crate::events::Category::Window,
            "popup grab ended",
            format_args!(r#""window":{id},"owner":{owner},"x":{x},"y":{y}"#),
        );
        self.send(id, GALA_WM_POPUP_DONE, 0, 0);
    }

    pub fn destroy(&mut self, id: u32, owner: u64) -> Result<Rect, NtStatus> {
        let i = self.windows.iter().position(|w| w.id == id && w.owner == owner);
        let i = i.ok_or(NtStatus::INVALID_HANDLE)?;
        let w = self.windows.remove(i);
        if w.visible {
            note_left(&w.title, "closed");
        }
        let bounds = w.bounds(self.shadow);
        self.forget(id);
        self.add_damage(bounds);
        Ok(bounds)
    }

    /// Removes `owner`'s windows (and adds their areas to the damage).
    /// A process's end: allocates nothing, so nothing is left behind
    /// (a capture or activation of a window that is gone).
    pub fn destroy_owned(&mut self, owner: u64) {
        self.waiting.retain(|(o, _)| *o != owner);
        self.drop_layers(|_, o, _| o == owner);
        let mut i = 0;
        while i < self.windows.len() {
            if self.windows[i].owner != owner {
                i += 1;
                continue;
            }
            let w = self.windows.remove(i);
            if w.visible {
                note_left(&w.title, "its process ended");
            }
            self.forget(w.id);
            self.add_damage(w.bounds(self.shadow));
        }
        self.input.retain(|e| e.owner != owner);
        self.listeners.retain(|(o, _)| *o != owner);
        self.woken.retain(|o| *o != owner);
    }

    /// A window went: nothing refers to it any more.
    fn forget(&mut self, id: u32) {
        self.unplace_layers(id);
        if self.captured == Some(id) {
            self.captured = None;
        }
        if self.popup_grab == Some(id) {
            self.popup_grab = None;
        }
        if self.hovered == Some(id) {
            self.hovered = None;
        }
        if self.active == Some(id) {
            self.activate_top();
        }
        // The end of a popup grab is its owner's news even when the
        // window it named went meanwhile (the owner's other popups go
        // with it).
        self.input.retain(|e| e.window != id || e.message == GALA_WM_POPUP_DONE);
        self.listing_changed = true;
    }

    // ---- Input for programs ----------------------------------------------

    /// Input waiting for `owner`'s windows, oldest first, at most
    /// `out.len()`; how many.
    pub fn take_input(&mut self, owner: u64, out: &mut [InputEvent]) -> usize {
        let mut n = 0;
        self.input.retain(|e| {
            if e.owner == owner && n < out.len() {
                out[n] = *e;
                n += 1;
                false
            } else {
                true
            }
        });
        // Its input is taken: what still waits waits from now.
        let now = crate::nt::platform::monotonic_ns();
        let still = self.has_input(owner);
        self.waiting.retain_mut(|(o, since)| {
            if *o == owner {
                *since = now;
            }
            *o != owner || still
        });
        for e in &out[..n] {
            if is_noted(e.message) {
                self.settle_note(e.window, e.message, false);
                // `events=window`: the taking, on the thread that took it
                // (the export links it to its `button` or `key`, which
                // reach a window in order).
                crate::events::emit(
                    crate::events::Category::Window,
                    "input taken",
                    format_args!(
                        r#""message":{},"window":{},"owner":{owner}"#,
                        e.message, e.window
                    ),
                );
            }
        }
        n
    }

    /// Whether `owner` is "Not responding" at `now`: input has waited for
    /// it, untaken, for HUNG_NS or more (Windows' rule for a window's
    /// thread that neither takes its messages nor waits for them).
    pub fn not_responding(&self, owner: u64, now: u64) -> bool {
        self.waiting.iter().any(|&(o, since)| o == owner && now.saturating_sub(since) >= HUNG_NS)
            && self.has_input(owner)
    }

    pub fn has_input(&self, owner: u64) -> bool {
        self.input.iter().any(|e| e.owner == owner)
    }

    /// Since when (monotonic ns) `owner`'s input has waited untaken (see
    /// `waiting`), if any waits.
    pub fn input_since(&self, owner: u64) -> Option<u64> {
        self.waiting.iter().find(|(o, _)| *o == owner).map(|&(_, since)| since)
    }

    /// Queues a message for window `window`'s program (a move replaces the
    /// window's unread one; the oldest goes beyond MAX_INPUT).
    pub fn send(&mut self, window: u32, message: u32, wparam: u64, lparam: u64) {
        self.send_extra(window, message, wparam, lparam, 0);
    }

    /// `send` with what the message carries beside its parameters
    /// (`InputEvent::extra`). A pointer's update replaces its previous
    /// unread one to the same window, as a mouse move does (Windows
    /// coalesces WM_POINTERUPDATE so).
    pub fn send_extra(&mut self, window: u32, message: u32, wparam: u64, lparam: u64, extra: u64) {
        let Some(w) = self.window(window) else { return };
        let owner = w.owner;
        let (wparam, lparam) =
            if w.scaled() { to_program(w, message, wparam, lparam) } else { (wparam, lparam) };
        // A move replaces the window's previous unread one.
        if (message == WM_MOUSEMOVE || message == WM_POINTERUPDATE)
            && let Some(last) = self.input.last_mut()
            && last.window == window
            && last.message == message
            && (message == WM_MOUSEMOVE || last.wparam & 0xffff == wparam & 0xffff)
        {
            last.wparam = wparam;
            last.lparam = lparam;
            last.extra = extra;
            return;
        }
        if self.input.len() >= MAX_INPUT {
            let lost = self.input.remove(0);
            self.input_dropped += 1;
            if is_noted(lost.message) {
                self.settle_note(lost.window, lost.message, true);
            }
        }
        let _ = self.input.try_push(InputEvent { owner, window, message, wparam, lparam, extra });
        if !self.waiting.iter().any(|(o, _)| *o == owner) {
            // Without the memory to note it, it is never "Not responding"
            // (never the other way round).
            let _ = self.waiting.try_push((owner, crate::nt::platform::monotonic_ns()));
        }
        if !self.woken.contains(&owner) {
            let _ = self.woken.try_push(owner);
        }
    }

    /// Who to tell when input arrives for `owner` (one per process; a new
    /// one replaces the old).
    pub fn listen(&mut self, owner: u64, listener: Listener) -> Result<(), NtStatus> {
        self.listeners.try_reserve(1).map_err(|_| NtStatus::NO_MEMORY)?;
        self.listeners.retain(|(o, _)| *o != owner);
        let _ = self.listeners.try_push((owner, listener));
        if self.has_input(owner) && !self.woken.contains(&owner) {
            let _ = self.woken.try_push(owner);
        }
        Ok(())
    }

    /// `owner` is no longer served by `thread` (its last Wayland
    /// connection closed): its listener goes if it is that one.
    pub fn unlisten_server(&mut self, owner: u64, thread: crate::nt::platform::ThreadId) {
        self.listeners
            .retain(|(o, l)| *o != owner || !matches!(l, Listener::Server(t) if *t == thread));
    }

    /// Whether `owner`'s windows are served by a kernel thread.
    pub fn served(&self, owner: u64) -> bool {
        self.listeners.iter().any(|(o, l)| *o == owner && matches!(l, Listener::Server(_)))
    }

    /// Queues `message` for window `id` if its owner is served (gala's
    /// notices user32 does not take).
    fn notify_served(&mut self, id: u32, message: u32, wparam: u64) {
        if self.window(id).is_some_and(|w| self.served(w.owner)) {
            self.send(id, message, wparam, 0);
        }
    }

    /// The pointer is over window `id`'s client area (None: no client
    /// area): the window it was over before is told it left, if served.
    pub fn pointer_over(&mut self, id: Option<u32>) {
        if self.hovered == id {
            return;
        }
        if let Some(old) = self.hovered {
            self.notify_served(old, GALA_WM_POINTER_LEFT, 0);
        }
        self.hovered = id;
    }

    /// Who to wake for processes with new input (each told by the caller
    /// after letting go of the desktop).
    pub fn take_wakes(&mut self) -> Vec<Listener> {
        let mut out = Vec::new();
        for owner in core::mem::take(&mut self.woken) {
            if let Some((_, l)) = self.listeners.iter().find(|(o, _)| *o == owner) {
                let _ = out.try_push(l.clone());
            }
        }
        out
    }

    /// A key went down or up: to the active window as WM_KEYDOWN/WM_KEYUP
    /// (with Alt held, `alt`: WM_SYSKEYDOWN/WM_SYSKEYUP), lParam as Windows
    /// packs it (repeat 1, scan code, extended bit, context and transition
    /// bits). Without an active window it goes nowhere, and is noted so
    /// (window 0).
    pub fn key_to_active(&mut self, vk: u8, scan: u8, extended: bool, down: bool, alt: bool) {
        // A release a kernel handover already sent (`carry`) goes nowhere.
        if let Some(at) = self.swallowed.iter().position(|&k| k == vk) {
            self.swallowed.swap_remove(at);
            if !down {
                return;
            }
        }
        let id = self.active.unwrap_or(0);
        if down {
            // A key that went to no window needs no release from a
            // handover. Without the memory to note it, a handover sends
            // no release for it (never a release that was not held).
            if id != 0 && !self.held.iter().any(|k| k.vk == vk) {
                let _ = self.held.try_push(HeldKey { vk, scan, extended, window: id });
            }
        } else {
            self.held.retain(|k| k.vk != vk);
        }
        let mut lparam = 1u64 | u64::from(scan) << 16 | u64::from(extended) << 24;
        if alt {
            lparam |= 1 << 29;
        }
        if !down {
            lparam |= 3 << 30;
        }
        let message = match (alt || vk == VK_MENU, down) {
            (false, true) => WM_KEYDOWN,
            (false, false) => WM_KEYUP,
            (true, true) => WM_SYSKEYDOWN,
            (true, false) => WM_SYSKEYUP,
        };
        // Where a key went (`events=window`): a program that does not
        // react to one shows whether it had it.
        let owner = self.window(id).map_or(0, |w| w.owner);
        let t = crate::nt::platform::monotonic_ns();
        self.note_input(InputNote {
            t,
            message,
            x: i64::from(vk),
            y: 0,
            window: id,
            captured: false,
            taken: 0,
            dropped: false,
        });
        crate::events::emit(
            crate::events::Category::Window,
            "key",
            format_args!(
                r#""vk":{vk},"down":{down},"message":{message},"window":{id},"owner":{owner}"#
            ),
        );
        if id != 0 {
            self.send(id, message, u64::from(vk), lparam);
        }
    }

    /// Where a mouse button went (`events=window`, as `key` for keys): the
    /// window, the message, the screen point, the owner, and whether a
    /// capture took it. A click a program does not act on shows whether
    /// and where it had it.
    pub fn note_button(&mut self, id: u32, message: u32, x: i64, y: i64, captured: bool) {
        let t = crate::nt::platform::monotonic_ns();
        self.note_input(InputNote {
            t,
            message,
            x,
            y,
            window: id,
            captured,
            taken: 0,
            dropped: false,
        });
        let owner = self.window(id).map_or(0, |w| w.owner);
        crate::events::emit(
            crate::events::Category::Window,
            "button",
            format_args!(
                r#""message":{message},"x":{x},"y":{y},"window":{id},"owner":{owner},"captured":{captured}"#
            ),
        );
    }

    /// Screen point (x, y) in window `id`'s client coordinates, as a
    /// mouse message's lParam.
    pub fn client_lparam(&self, id: u32, x: i64, y: i64) -> u64 {
        let (cx, cy) = self.window(id).map_or((x, y), |w| {
            let (ox, oy) = w.client_origin();
            (w.down(x - ox), w.down(y - oy))
        });
        let (cx, cy) = (cx as i16 as u16, cy as i16 as u16);
        u64::from(cy) << 16 | u64::from(cx)
    }

    // ---- Window management ---------------------------------------------

    /// Does `action` to window `id` (a framed window its program shows):
    /// the one path for the taskbar, the caption buttons, the Snap keys
    /// and GalaDesktopAction. STATUS_INVALID_HANDLE for another window
    /// (none, a popup, a hidden one), STATUS_INVALID_PARAMETER for a size
    /// no window may have.
    pub fn act(&mut self, id: u32, action: Action) -> Result<(), NtStatus> {
        let i = self.index(id).ok_or(NtStatus::INVALID_HANDLE)?;
        let w = &self.windows[i];
        if w.popup || !w.visible {
            return Err(NtStatus::INVALID_HANDLE);
        }
        let (minimized, maximized) = (w.minimized, w.maximized);
        // Kiosk mode: nothing is minimized (no taskbar brings it back),
        // and the program's windows stay maximized.
        if self.kiosk.is_some() {
            let held = self.kiosk_held(id);
            let refused = match action {
                Action::Minimize | Action::Snap(SnapTo::Down) => true,
                Action::Restore | Action::Snap(_) | Action::Place { .. } => held,
                Action::Activate | Action::Maximize | Action::Close => false,
            };
            if refused {
                return Err(NtStatus::ACCESS_DENIED);
            }
        }
        match action {
            Action::Activate if minimized => self.restore(id),
            Action::Activate => {
                self.raise(id);
                self.activate(Some(id));
            }
            Action::Minimize => {
                if !minimized {
                    self.minimize(id);
                }
            }
            Action::Maximize => {
                if minimized {
                    self.restore(id);
                }
                if !maximized {
                    self.send(id, WM_SYSCOMMAND, SC_MAXIMIZE, 0);
                }
                self.raise(id);
                self.activate(Some(id));
            }
            Action::Restore if minimized => self.restore(id),
            Action::Restore if maximized => self.send(id, WM_SYSCOMMAND, SC_RESTORE, 0),
            Action::Restore => {
                if let Some(r) = self.windows[i].unsnapped.take() {
                    self.send_place(id, r);
                }
            }
            Action::Close => self.send(id, WM_SYSCOMMAND, SC_CLOSE, 0),
            Action::Snap(to) => self.snap(id, to)?,
            Action::Place { x, y, w, h } => {
                // The desktop's own placement, so its own minimum.
                if !size_fits(w, h) || w < DRAG_MIN.0 || h < DRAG_MIN.1 {
                    return Err(NtStatus::INVALID_PARAMETER);
                }
                if minimized {
                    self.restore(id);
                }
                // restore() raises it: its index may have changed.
                let i = self.index(id).ok_or(NtStatus::INVALID_HANDLE)?;
                self.windows[i].unsnapped = None;
                self.send_place(id, (x, y, w, h));
            }
        }
        Ok(())
    }

    /// GALA_WM_PLACE: the program moves its window to (x, y, w, h).
    pub fn send_place(&mut self, id: u32, (x, y, w, h): (i32, i32, u32, u32)) {
        self.send(
            id,
            GALA_WM_PLACE,
            // MAKELONG pairs, as WM_MOVE and WM_SIZE: they fit a 32-bit
            // program's WPARAM/LPARAM too (WOW64).
            u64::from(x as i16 as u16) | u64::from(y as i16 as u16) << 16,
            u64::from(w.min(0xffff) as u16) | u64::from(h.min(0xffff) as u16) << 16,
        );
    }

    /// Snap, as Windows 11 does it with the Windows key: Left and Right
    /// put the window on that half of the work area, Up maximizes it,
    /// Down restores it (a maximized or snapped one) or minimizes it.
    /// The program moves its window (GALA_WM_PLACE, WM_SYSCOMMAND).
    fn snap(&mut self, id: u32, to: SnapTo) -> Result<(), NtStatus> {
        let sw = self.screen.0;
        let i = self.index(id).ok_or(NtStatus::INVALID_HANDLE)?;
        if sw <= 0 {
            return Err(NtStatus::NOT_SUPPORTED);
        }
        let w = &self.windows[i];
        let (minimized, maximized) = (w.minimized, w.maximized);
        if minimized {
            // Down leaves a minimized window alone; the others bring it
            // back first.
            if to == SnapTo::Down {
                return Ok(());
            }
            self.restore(id);
        }
        // restore() raises it: its index may have changed.
        let i = self.index(id).ok_or(NtStatus::INVALID_HANDLE)?;
        let work_h = self.work().1.max(1) as u32;
        match to {
            SnapTo::Up if !maximized => self.send(id, WM_SYSCOMMAND, SC_MAXIMIZE, 0),
            SnapTo::Up => {}
            SnapTo::Down if maximized => self.send(id, WM_SYSCOMMAND, SC_RESTORE, 0),
            SnapTo::Down => match self.windows[i].unsnapped.take() {
                Some(r) => self.send_place(id, r),
                None => self.minimize(id),
            },
            SnapTo::Left | SnapTo::Right => {
                let half = (sw / 2) as u32;
                let (x, width) =
                    if to == SnapTo::Left { (0, half) } else { (half as i32, sw as u32 - half) };
                let w = &self.windows[i];
                if w.unsnapped.is_none() && !maximized {
                    self.windows[i].unsnapped = Some((w.x, w.y, w.w, w.h));
                }
                self.send_place(id, (x, 0, width, work_h));
            }
        }
        if to != SnapTo::Down {
            self.raise(id);
            self.activate(Some(id));
        }
        Ok(())
    }

    /// The framed windows their programs show (shown or minimized), in
    /// the order they were made: the taskbar's buttons.
    pub fn visible_windows(&self) -> Vec<u32> {
        let mut ids: Vec<u32> = Vec::new();
        for w in self.windows.iter().filter(|w| w.visible && !w.popup) {
            let _ = ids.try_push(w.id);
        }
        ids.sort_unstable();
        ids
    }

    /// The windows the taskbar shows (in its order).
    pub fn list(&self) -> Vec<Listed> {
        let mut out = Vec::new();
        let work = self.work();
        for id in self.visible_windows() {
            let Some(w) = self.window(id) else { continue };
            let mut flags = 0;
            if w.minimized {
                flags |= LISTED_MINIMIZED;
            }
            if w.maximized {
                flags |= LISTED_MAXIMIZED;
            }
            if self.active == Some(id) {
                flags |= LISTED_ACTIVE;
            }
            if w.docked && work.0 > 0 {
                flags |= LISTED_SNAPPED;
            }
            let mut title = [0u16; LISTED_TITLE];
            let n = w.title.len().min(LISTED_TITLE);
            title[..n].copy_from_slice(&w.title[..n]);
            let entry = Listed {
                id,
                owner: w.owner,
                flags,
                rect: [w.x, w.y, w.w as i32, w.h as i32],
                title,
                title_len: n,
            };
            if out.try_push(entry).is_err() {
                break;
            }
        }
        out
    }

    /// To the top of its layer: framed windows stay below the popups.
    pub fn raise(&mut self, id: u32) {
        self.stack(id, true);
    }

    /// The program puts a window above or below the others of its kind
    /// (GalaWindowShow 5 and 6: SetWindowPos's HWND_TOP and HWND_BOTTOM),
    /// the active one staying as it was.
    pub fn restack(&mut self, id: u32, owner: u64, top: bool) -> Result<Rect, NtStatus> {
        let shadow = self.shadow;
        let bounds = self.find(id, owner)?.bounds(shadow);
        self.stack(id, top);
        Ok(bounds)
    }

    fn stack(&mut self, id: u32, top: bool) {
        let Some(i) = self.index(id) else { return };
        let w = self.windows.remove(i);
        let bounds = w.bounds(self.shadow);
        let popups = self.windows.iter().position(|o| o.popup).unwrap_or(self.windows.len());
        let at = match (w.popup, top) {
            (true, true) => self.windows.len(),
            (true, false) | (false, true) => popups,
            (false, false) => 0,
        };
        // Back in (the capacity it left), then into place.
        let _ = self.windows.try_push(w);
        self.windows[at..].rotate_right(1);
        if at != i {
            self.add_damage(bounds);
        }
    }

    /// The active window becomes `id`: the old and the new one are told
    /// if served (GALA_WM_ACTIVE), in that order.
    pub fn activate(&mut self, id: Option<u32>) {
        if self.active != id {
            let old = core::mem::replace(&mut self.active, id);
            if let Some(old) = old {
                self.notify_served(old, GALA_WM_ACTIVE, 0);
            }
            if let Some(new) = id {
                self.notify_served(new, GALA_WM_ACTIVE, 1);
            }
            self.listing_changed = true;
        }
    }

    /// The topmost shown window becomes active (or none).
    pub fn activate_top(&mut self) {
        let top = self.windows.iter().rev().find(|w| w.shown() && !w.popup).map(|w| w.id);
        self.activate(top);
    }

    /// The user minimizes a window: its program is told
    /// (GALA_WM_MINIMIZED), so IsIconic says so.
    fn minimize(&mut self, id: u32) {
        self.set_minimized(id);
        self.send(id, GALA_WM_MINIMIZED, 1, 0);
    }

    fn set_minimized(&mut self, id: u32) {
        let Some(i) = self.index(id) else { return };
        self.windows[i].minimized = true;
        let bounds = self.windows[i].bounds(self.shadow);
        self.add_damage(bounds);
        if self.active == Some(id) {
            self.activate_top();
        }
        self.listing_changed = true;
    }

    /// The user restores a minimized window (its taskbar button).
    fn restore(&mut self, id: u32) {
        let Some(i) = self.index(id) else { return };
        self.send(id, GALA_WM_MINIMIZED, 0, 0);
        self.windows[i].minimized = false;
        let bounds = self.windows[i].bounds(self.shadow);
        self.add_damage(bounds);
        self.raise(id);
        self.activate(Some(id));
        self.listing_changed = true;
    }

    /// Moves a window to (x, y), its caption kept on the screen.
    pub fn move_to(&mut self, id: u32, x: i64, y: i64) {
        let (sw, sh) = self.screen;
        let shadow = self.shadow;
        let rows = i64::from(self.taskbar_rows());
        // Kiosk mode keeps the program's window where it is.
        if self.kiosk_held(id) {
            return;
        }
        let Some(i) = self.index(id) else { return };
        let w = &self.windows[i];
        let ww = i64::from(w.w);
        let x = x.clamp(-ww + 80, (sw - 80).max(0));
        let y = y.clamp(0, (sh - rows - i64::from(CAPTION)).max(0));
        if (x, y) == (i64::from(w.x), i64::from(w.y)) {
            return;
        }
        let old = w.bounds(shadow);
        let w = &mut self.windows[i];
        w.x = x as i32;
        w.y = y as i32;
        let new = w.bounds(shadow);
        self.add_damage(old);
        self.add_damage(new);
    }
}

/// A window's title for the log: ASCII (other characters as `?`), at
/// most 64 bytes.
#[cfg_attr(test, allow(dead_code))]
pub(super) fn ascii_title(title: &[u16]) -> ([u8; 64], usize) {
    let mut text = [0u8; 64];
    let n = title.len().min(text.len());
    for (t, &c) in text.iter_mut().zip(&title[..n]) {
        *t = if (0x20..0x7f).contains(&c) { c as u8 } else { b'?' };
    }
    (text, n)
}

/// A shown window left the screen (and the taskbar): `how` it went.
/// The counterpart of `desktop: shown window`: a screen check whose
/// input depends on the taskbar's buttons waits for it (the start button
/// moves with each window: `linux_menu` after `exit` in an xterm).
fn note_left(title: &[u16], how: &str) {
    #[cfg(not(test))]
    {
        let (text, n) = ascii_title(title);
        crate::info!(
            "desktop: window '{}' left the screen ({how})",
            core::str::from_utf8(&text[..n]).unwrap_or("?")
        );
    }
    #[cfg(test)]
    let _ = (title, how);
}

/// A top-level window as data (a kernel handover): `Window` without the
/// compositor's own data, which the next kernel draws again.
#[derive(Debug, PartialEq, Eq)]
pub struct CarriedWindow {
    pub id: u32,
    pub owner: u64,
    pub x: i32,
    pub y: i32,
    pub w: u32,
    pub h: u32,
    pub visible: bool,
    pub minimized: bool,
    pub maximized: bool,
    pub docked: bool,
    pub client: Vec<u32>,
    pub title: Vec<u16>,
    pub program: Vec<u16>,
    pub popup: bool,
    pub frameless: bool,
    pub icon: Vec<u32>,
    pub small_icon: Vec<u32>,
    pub unsnapped: Option<(i32, i32, u32, u32)>,
    pub look: u32,
    pub text_focus: bool,
    /// The DPI its program draws it at (`Window::dpi`) and its outer size
    /// so (`lw`, `lh`: `w`, `h` when it is not stretched). Written after
    /// the rest of the window's entry: a kernel from before reads the
    /// window unstretched.
    pub dpi: u32,
    pub lw: u32,
    pub lh: u32,
    /// How it lies over what is behind it. After the rest too: a kernel
    /// from before shows the window plain.
    pub blend: Blend,
}

/// A desktop's window state as data (a kernel handover, ARCHITECTURE
/// "Desktops across a handover"), listeners' events as `O`. Not carried:
/// the damage (the next kernel draws the desktop whole), the recent
/// input notes (the state dump's; the next kernel's start empty) and the
/// processes to wake (every owner with input waiting is woken).
#[derive(Debug, PartialEq, Eq)]
pub struct Carried<O> {
    pub windows: Vec<CarriedWindow>,
    pub next_id: u32,
    pub live: bool,
    pub screen: (i64, i64),
    pub active: Option<u32>,
    pub captured: Option<u32>,
    pub popup_grab: Option<u32>,
    pub input: Vec<InputEvent>,
    pub listeners: Vec<(u64, O)>,
    pub hovered: Option<u32>,
    pub input_dropped: u64,
    pub waiting: Vec<(u64, u64)>,
    pub kiosk: Option<u64>,
    /// Keys whose WM_KEYUP is in `input` (sent by the handover) and whose
    /// device release is to go nowhere.
    pub swallowed: Vec<u8>,
    /// The windows' composition layers and the painted pictures under
    /// them (LAYERS, a section of its own: DESKTOPS' windows carry the
    /// blended client).
    pub layers: layers::CarriedLayers,
}

impl<O> Carried<O> {
    /// The same with every listener's event turned into a `P`.
    pub fn map<P>(
        self,
        mut f: impl FnMut(O) -> Result<P, NtStatus>,
    ) -> Result<Carried<P>, NtStatus> {
        let mut listeners = Vec::new();
        for (owner, o) in self.listeners {
            listeners.try_push((owner, f(o)?)).map_err(|_| NtStatus::NO_MEMORY)?;
        }
        Ok(Carried {
            windows: self.windows,
            next_id: self.next_id,
            live: self.live,
            screen: self.screen,
            active: self.active,
            captured: self.captured,
            popup_grab: self.popup_grab,
            input: self.input,
            listeners,
            hovered: self.hovered,
            input_dropped: self.input_dropped,
            waiting: self.waiting,
            kiosk: self.kiosk,
            swallowed: self.swallowed,
            layers: self.layers,
        })
    }
}

/// Why a desktop's window state cannot be carried.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotCarried {
    /// A process's windows are served by a kernel thread (the Wayland
    /// server's), which a handover does not carry.
    Served(u64),
    NoMemory,
}

fn copy<T: Copy>(v: &[T]) -> Result<Vec<T>, NotCarried> {
    let mut out = Vec::new();
    out.try_extend_from_slice(v).map_err(|_| NotCarried::NoMemory)?;
    Ok(out)
}

impl<X: Default> State<X> {
    /// The state as data, with the keys held released: each one's
    /// WM_KEYUP (WM_SYSKEYUP for Alt) queued for the window it went down
    /// in, as Windows sends when input is taken away, so no program waits
    /// for ever for a release the next kernel never sees. The live state
    /// is left as it is (a refused handover changes nothing).
    pub fn carry(&self) -> Result<Carried<ObjectRef>, NotCarried> {
        let nomem = |_| NotCarried::NoMemory;
        let mut windows = Vec::new();
        for w in &self.windows {
            windows
                .try_push(CarriedWindow {
                    id: w.id,
                    owner: w.owner,
                    x: w.x,
                    y: w.y,
                    w: w.w,
                    h: w.h,
                    visible: w.visible,
                    minimized: w.minimized,
                    maximized: w.maximized,
                    docked: w.docked,
                    client: copy(&w.client)?,
                    title: copy(&w.title)?,
                    program: copy(&w.program)?,
                    popup: w.popup,
                    frameless: w.frameless,
                    icon: copy(&w.icon)?,
                    small_icon: copy(&w.small_icon)?,
                    unsnapped: w.unsnapped,
                    look: w.look,
                    text_focus: w.text_focus,
                    dpi: w.dpi,
                    lw: w.lw,
                    lh: w.lh,
                    blend: w.blend,
                })
                .map_err(nomem)?;
        }
        let mut listeners = Vec::new();
        for (owner, l) in &self.listeners {
            match l {
                Listener::Event(e) => listeners.try_push((*owner, e.clone())).map_err(nomem)?,
                Listener::Server(_) => return Err(NotCarried::Served(*owner)),
            }
        }
        let mut input = copy(&self.input)?;
        let mut swallowed = copy(&self.swallowed)?;
        for k in &self.held {
            let Some(owner) = self.window(k.window).map(|w| w.owner) else { continue };
            let message = if k.vk == VK_MENU { WM_SYSKEYUP } else { WM_KEYUP };
            let lparam = 1u64 | u64::from(k.scan) << 16 | u64::from(k.extended) << 24 | 3 << 30;
            input
                .try_push(InputEvent {
                    owner,
                    window: k.window,
                    message,
                    wparam: u64::from(k.vk),
                    lparam,
                    extra: 0,
                })
                .map_err(nomem)?;
            if !swallowed.contains(&k.vk) {
                swallowed.try_push(k.vk).map_err(nomem)?;
            }
        }
        Ok(Carried {
            windows,
            next_id: self.next_id,
            live: self.live,
            screen: self.screen,
            active: self.active,
            captured: self.captured,
            popup_grab: self.popup_grab,
            input,
            listeners,
            hovered: self.hovered,
            input_dropped: self.input_dropped,
            waiting: copy(&self.waiting)?,
            kiosk: self.kiosk,
            swallowed,
            layers: self.carry_layers()?,
        })
    }

    /// Takes a carried state (the next kernel, before the programs' threads
    /// start): every owner with input waiting is to be woken
    /// (`take_wakes`), its frames and captions drawn again.
    pub fn adopt(&mut self, c: Carried<ObjectRef>) -> Result<(), NtStatus> {
        let nomem = |_| NtStatus::NO_MEMORY;
        let mut windows = Vec::new();
        for w in c.windows {
            windows
                .try_push(Window {
                    id: w.id,
                    owner: w.owner,
                    x: w.x,
                    y: w.y,
                    w: w.w,
                    h: w.h,
                    visible: w.visible,
                    minimized: w.minimized,
                    maximized: w.maximized,
                    docked: w.docked,
                    client: w.client,
                    title: w.title,
                    program: w.program,
                    popup: w.popup,
                    frameless: w.frameless,
                    icon: w.icon,
                    small_icon: w.small_icon,
                    unsnapped: w.unsnapped,
                    look: w.look,
                    text_focus: w.text_focus,
                    // The next kernel's screen DPI is its own choice
                    // (`set_dpi` follows when it differs).
                    scale: scale_for(w.dpi, self.dpi),
                    dpi: w.dpi,
                    lw: w.lw,
                    lh: w.lh,
                    blend: w.blend,
                    // Under layers, the painted picture comes with them
                    // (`adopt_layers`, below).
                    base: None,
                    chrome: X::default(),
                })
                .map_err(nomem)?;
        }
        let mut listeners = Vec::new();
        for (owner, e) in c.listeners {
            listeners.try_push((owner, Listener::Event(e))).map_err(nomem)?;
        }
        let mut woken: Vec<u64> = Vec::new();
        for e in &c.input {
            if !woken.contains(&e.owner) {
                woken.try_push(e.owner).map_err(nomem)?;
            }
        }
        self.windows = windows;
        self.next_id = c.next_id.max(1);
        self.live = c.live;
        self.screen = c.screen;
        self.active = c.active;
        self.captured = c.captured;
        self.popup_grab = c.popup_grab;
        self.input = c.input;
        self.listeners = listeners;
        self.woken = woken;
        self.hovered = c.hovered;
        self.input_dropped = c.input_dropped;
        self.waiting = c.waiting;
        self.kiosk = c.kiosk;
        self.held = Vec::new();
        self.swallowed = c.swallowed;
        self.listing_changed = true;
        self.layers = Vec::new();
        self.adopt_layers(c.layers)
    }

    /// The keys held down that went to windows (the state dump, tests).
    pub fn held_keys(&self) -> &[HeldKey] {
        &self.held
    }
}

#[cfg(test)]
mod tests;
