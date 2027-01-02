//! Window effects and shutdown etiquette Delphi's VCL (Inno Setup) asks
//! for: SetLayeredWindowAttributes/GetLayeredWindowAttributes (a
//! WS_EX_LAYERED window's colour key, alpha and LWA_* flags, kept and
//! read back; gala's desktop does not blend yet: recorded),
//! UpdateLayeredWindow (a window moved, sized and given its whole
//! picture in one silent call: the shape a Direct2D dialog has),
//! AnimateWindow (the window shown or hidden as documented, with its
//! failure cases; the animation itself is not played: recorded),
//! DisableProcessWindowsGhosting (gala does not ghost hung windows), and
//! ShutdownBlockReasonCreate/Query/Destroy (a top-level window's reason,
//! kept until destroyed; gala never shuts down under a program, so no one
//! is shown it); GetLastActivePopup (the owned popup activated last, which
//! `window::activate` records with its owner) and ShowOwnedPopups.
//!
//! And PrintWindow with IsWindowRedirectedForPrint, the pair Word's
//! start-up dialog paints through: the window is asked to paint and its
//! picture is copied into the caller's device context, which the window
//! can tell it is being asked for.

use crate::window::{
    Handle, Hwnd, IsWindow, SendMessageW, ShowWindow, WS_EX_LAYERED, index_of, me, reached,
    set_last_error, unsupported, window, with,
};
use alloc::vec::Vec;

const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_INVALID_WINDOW_HANDLE: u32 = 1400;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_GEN_FAILURE: u32 = 31;
const LWA_COLORKEY: u32 = 1;
const LWA_ALPHA: u32 = 2;

/// SetLayeredWindowAttributes(hwnd, key, alpha, flags): kept for a
/// WS_EX_LAYERED window (GetLayeredWindowAttributes reads them back);
/// FALSE with ERROR_INVALID_PARAMETER for a window that is not layered.
#[unsafe(no_mangle)]
pub extern "system" fn SetLayeredWindowAttributes(
    hwnd: Hwnd,
    key: u32,
    alpha: u8,
    flags: u32,
) -> i32 {
    let Some(i) = index_of(hwnd) else {
        set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return 0;
    };
    let ok = with(|s| {
        let w = &mut s.windows[i];
        if !w.used || w.ex_style & WS_EX_LAYERED == 0 {
            return false;
        }
        w.layered = Some((key, alpha, flags & (LWA_COLORKEY | LWA_ALPHA)));
        true
    });
    if !ok {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    crate::window::blend(i);
    // Giving the attributes is itself a repaint: a layered window nothing
    // painted until now is on the ordinary paint path from here on
    // (`window::system_paints`), and measured on Windows the call paints
    // and erases a window that is already shown.
    crate::window::InvalidateRect(hwnd, core::ptr::null(), 1);
    1
}

// ---- UpdateLayeredWindow: a picture drawn somewhere else ----

const ULW_COLORKEY: u32 = 1;
const ULW_ALPHA: u32 = 2;
const ULW_OPAQUE: u32 = 4;
const SRCCOPY: u32 = 0x00cc_0020;
/// GetObjectType's answers: a DC, a memory DC; GetCurrentObject's bitmap.
const OBJ_DC: u32 = 3;
const OBJ_MEMDC: u32 = 10;
const OBJ_BITMAP: u32 = 7;

/// A POINT or a SIZE the caller may not have passed.
fn pair(p: *const i32) -> Option<(i32, i32)> {
    if p.is_null() {
        return None;
    }
    // SAFETY: the caller's POINT or SIZE, two LONGs.
    unsafe { Some((*p, *p.add(1))) }
}

/// Whether a handle is a device context a picture can be taken from.
///
/// Windows refuses one source and one only, measured over the system
/// gdi32: a memory DC that still carries the stock 1x1 monochrome bitmap
/// every CreateCompatibleDC starts with -- a DC nothing was ever drawn
/// into. It is not a size rule and not a depth rule: a 1x1 32bpp DIB, a
/// 16bpp DIB, an 8bpp DIB and a monochrome bitmap of the asked-for size
/// are all taken.
fn usable_source(src: Handle) -> bool {
    let Some(g) = crate::window::gdi() else {
        // A source handle with no gdi32 to ask about it: the refusal
        // below would otherwise look like the program's own mistake.
        unsupported(b"user32.dll!UpdateLayeredWindow(no gdi32)", 0);
        return false;
    };
    let kind = (g.object_type)(src);
    if kind != OBJ_DC && kind != OBJ_MEMDC {
        return false;
    }
    if kind != OBJ_MEMDC {
        return true;
    }
    let bitmap = (g.current_object)(src, OBJ_BITMAP);
    if bitmap.is_null() {
        return false;
    }
    // BITMAP: bmType, bmWidth, bmHeight and bmWidthBytes a LONG each,
    // then bmPlanes and bmBitsPixel a WORD each (bmBits follows at 24).
    let mut bm = [0u8; 32];
    if (g.object_w)(bitmap, 32, bm.as_mut_ptr()) == 0 {
        return false;
    }
    let long = |at: usize| i32::from_le_bytes([bm[at], bm[at + 1], bm[at + 2], bm[at + 3]]);
    let bpp = u16::from_le_bytes([bm[18], bm[19]]);
    !(long(4) == 1 && long(8) == 1 && bpp == 1)
}

/// The picture reaches the window's own buffer: a DC over it, a plain
/// copy from the source, and the desktop told at the thread's next idle
/// moment (`window::present`). The buffer is premultiplied 0xAARRGGBB
/// from then on, as the desktop is told (`window::blend`): the source's
/// own alpha with `alpha`, else opaque, and nothing where the source is
/// of colour `key`.
fn carry(hwnd: Hwnd, src: Handle, sx: i32, sy: i32, alpha: bool, key: Option<u32>) {
    let Some(g) = crate::window::gdi() else { return };
    let Some(w) = window(hwnd) else { return };
    if w.pixels.is_null() {
        return;
    }
    let (bw, bh) = crate::window::buffer_size(&w);
    let (b, top) = crate::window::frame(&w);
    if b != 0 || top != 0 {
        // On Windows the picture covers the whole window, its frame
        // included; a gala window's buffer is its client area, so the
        // frame's rows have nowhere to go and the desktop draws its own.
        unsupported(
            b"user32.dll!UpdateLayeredWindow(frame not covered)",
            ((b as u64) << 16) | top as u64,
        );
    }
    let hdc = crate::window::surface_dc(w.pixels, bw, bh, bw);
    if hdc.is_null() {
        return;
    }
    (g.bit_blt)(hdc, 0, 0, bw, bh, src, sx, sy, SRCCOPY);
    crate::window::free_surface_dc(hdc);
    // A copy between two 32-bit surfaces keeps the source's fourth byte
    // (gdi32's `StretchBlt` keeps it for an AlphaBlend to read later).
    if !alpha || key.is_some() {
        for k in 0..(bw as usize * bh as usize) {
            // SAFETY: inside the window's own buffer, bw by bh.
            let p = unsafe { &mut *w.pixels.add(k) };
            if key == Some(*p & 0x00ff_ffff) {
                *p = 0;
            } else if !alpha {
                *p |= 0xff00_0000;
            }
        }
    }
    crate::window::present(hwnd);
}

/// UpdateLayeredWindow(hwnd, hdcDst, pptDst, psize, hdcSrc, pptSrc, key,
/// pblend, flags): a WS_EX_LAYERED window is moved, sized and given its
/// whole picture in one call that sends no message of any kind -- the
/// shape a Direct2D dialog has, which draws into a texture of its own and
/// is never asked to paint.
///
/// What it refuses, and with which error, was measured over the system
/// user32 (`user/layered_test` asserts every line of this):
///   ERROR_INVALID_WINDOW_HANDLE  a handle that is not a window
///   ERROR_INVALID_PARAMETER      a flag outside the ULW_* bits, a
///                                negative size, a window without
///                                WS_EX_LAYERED, and a window
///                                SetLayeredWindowAttributes has claimed
///   ERROR_GEN_FAILURE            ULW_ALPHA with no BLENDFUNCTION, a size
///                                with no source, a size of nothing, and
///                                a source that is not a DC or is one
///                                nothing was drawn into
/// hdcDst is not read at all (NULL is taken); a source with no size keeps
/// the window's size, and neither a source nor a size is a move.
#[allow(clippy::too_many_arguments)]
#[unsafe(no_mangle)]
pub extern "system" fn UpdateLayeredWindow(
    hwnd: Hwnd,
    _dst: usize,
    pos: *const i32,
    size: *const i32,
    src: usize,
    src_pos: *const i32,
    key: u32,
    blend: *const u8,
    flags: u32,
) -> i32 {
    let (Some(i), Some(w)) = (index_of(hwnd), window(hwnd)) else {
        set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return 0;
    };
    let asked = pair(size);
    if flags & !(ULW_COLORKEY | ULW_ALPHA | ULW_OPAQUE) != 0
        || w.ex_style & WS_EX_LAYERED == 0
        || w.layered.is_some()
        || asked.is_some_and(|(cx, cy)| cx < 0 || cy < 0)
    {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (flags & ULW_ALPHA != 0 && blend.is_null())
        || asked.is_some_and(|(cx, cy)| cx == 0 || cy == 0)
        || (asked.is_some() && src == 0)
        || (src != 0 && !usable_source(src as Handle))
    {
        set_last_error(ERROR_GEN_FAILURE);
        return 0;
    }
    let (nx, ny) = pair(pos).unwrap_or((w.x, w.y));
    let (nw, nh) = asked.unwrap_or((w.w, w.h));
    if (nx, ny, nw, nh) != (w.x, w.y, w.w, w.h) {
        // Silently: no WM_WINDOWPOSCHANGING, no WM_MOVE, no WM_SIZE and
        // no repaint, so SetWindowPos cannot stand in for it.
        crate::tree::place_top_level(i, nx, ny, nw, nh);
    }
    // SAFETY: the caller's BLENDFUNCTION when it passed one: BlendOp,
    // BlendFlags, SourceConstantAlpha, AlphaFormat, a byte each.
    let (constant, per_pixel) = if blend.is_null() {
        (255u8, false)
    } else {
        unsafe { (*blend.add(2), *blend.add(3) != 0) }
    };
    let blends = flags & ULW_ALPHA != 0;
    // A call with neither a picture nor a blend keeps what the window has.
    if src != 0 || (blends && w.carried.is_some()) {
        with(|s| s.windows[i].carried = Some(if blends { constant } else { 255 }));
        // Before the picture: a window that becomes see-through drops the
        // pixels it had.
        crate::window::blend(i);
    }
    if src != 0 {
        let (sx, sy) = pair(src_pos).unwrap_or((0, 0));
        let key = (flags & ULW_COLORKEY != 0).then(|| crate::window::rgb(key));
        carry(hwnd, src as Handle, sx, sy, blends && per_pixel, key);
    }
    // Which window got a picture of its own, and how big: the one record
    // of a call that is otherwise invisible (no message, no paint).
    reached(b"user32.dll!UpdateLayeredWindow", ((nw as u16 as u64) << 16) | nh as u16 as u64);
    1
}

/// GetLayeredWindowAttributes(hwnd, *key, *alpha, *flags): what
/// SetLayeredWindowAttributes gave a window that is still layered; FALSE
/// otherwise (the pointers may be NULL).
#[unsafe(no_mangle)]
pub extern "system" fn GetLayeredWindowAttributes(
    hwnd: Hwnd,
    key: *mut u32,
    alpha: *mut u8,
    flags: *mut u32,
) -> i32 {
    let Some(w) = window(hwnd) else {
        set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return 0;
    };
    let Some((k, a, f)) = w.layered.filter(|_| w.ex_style & WS_EX_LAYERED != 0) else {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    };
    // SAFETY: the caller's optional out-parameters.
    unsafe {
        if !key.is_null() {
            *key = k;
        }
        if !alpha.is_null() {
            *alpha = a;
        }
        if !flags.is_null() {
            *flags = f;
        }
    }
    1
}

const AW_HOR_POSITIVE: u32 = 0x1;
const AW_HOR_NEGATIVE: u32 = 0x2;
const AW_VER_POSITIVE: u32 = 0x4;
const AW_VER_NEGATIVE: u32 = 0x8;
const AW_CENTER: u32 = 0x10;
const AW_HIDE: u32 = 0x1_0000;
const AW_ACTIVATE: u32 = 0x2_0000;
const AW_BLEND: u32 = 0x8_0000;
const SW_HIDE: i32 = 0;
const SW_SHOW: i32 = 5;
const SW_SHOWNA: i32 = 8;

/// AnimateWindow(hwnd, time, flags): shows (activated with AW_ACTIVATE)
/// or hides (AW_HIDE) the window. Fails, as documented, for a window
/// already in that state, a slide or roll with no direction, AW_BLEND on
/// a child window and a window of another thread.
#[unsafe(no_mangle)]
pub extern "system" fn AnimateWindow(hwnd: Hwnd, _time: u32, flags: u32) -> i32 {
    // Windows says nothing of a window that is none, here.
    if crate::window::IsWindow(hwnd) == 0 {
        return 0;
    }
    let Some(w) = crate::window::ours(hwnd, b"AnimateWindow") else { return 0 };
    let directions = AW_HOR_POSITIVE | AW_HOR_NEGATIVE | AW_VER_POSITIVE | AW_VER_NEGATIVE;
    let hide = flags & AW_HIDE != 0;
    let visible = crate::window::IsWindowVisible(hwnd) != 0;
    if w.thread != me() {
        set_last_error(ERROR_ACCESS_DENIED);
        return 0;
    }
    if hide != visible
        || (flags & (AW_BLEND | AW_CENTER) == 0 && flags & directions == 0)
        || (flags & AW_BLEND != 0 && w.parent != 0)
    {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    unsupported(b"user32.dll!AnimateWindow(no animation)", u64::from(flags));
    let cmd = if hide {
        SW_HIDE
    } else if flags & AW_ACTIVATE != 0 {
        SW_SHOW
    } else {
        SW_SHOWNA
    };
    ShowWindow(hwnd, cmd);
    1
}

/// DisableProcessWindowsGhosting: nothing to disable (gala does not
/// replace hung windows with ghosts).
#[unsafe(no_mangle)]
pub extern "system" fn DisableProcessWindowsGhosting() {}

/// The shutdown-block reasons (window, text) of this process's windows.
struct Reasons {
    lock: core::sync::atomic::AtomicBool,
    items: core::cell::UnsafeCell<Vec<(Hwnd, Vec<u16>)>>,
}

// SAFETY: `items` is only touched under `lock`.
unsafe impl Sync for Reasons {}

static REASONS: Reasons = Reasons {
    lock: core::sync::atomic::AtomicBool::new(false),
    items: core::cell::UnsafeCell::new(Vec::new()),
};

fn reasons<R>(f: impl FnOnce(&mut Vec<(Hwnd, Vec<u16>)>) -> R) -> R {
    use core::sync::atomic::Ordering;
    while REASONS.lock.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err()
    {
        core::hint::spin_loop();
    }
    // SAFETY: under the lock.
    let r = f(unsafe { &mut *REASONS.items.get() });
    REASONS.lock.store(false, Ordering::Release);
    r
}

/// A window of this thread (ShutdownBlockReason* are for one's own).
fn own(hwnd: Hwnd) -> bool {
    match window(hwnd) {
        Some(w) if w.thread == me() => true,
        Some(_) => {
            set_last_error(ERROR_ACCESS_DENIED);
            false
        }
        None => {
            set_last_error(ERROR_INVALID_WINDOW_HANDLE);
            false
        }
    }
}

/// ShutdownBlockReasonCreate(hwnd, reason): the window's reason (replaced
/// if it had one).
#[unsafe(no_mangle)]
pub extern "system" fn ShutdownBlockReasonCreate(hwnd: Hwnd, reason: *const u16) -> i32 {
    if !own(hwnd) {
        return 0;
    }
    if reason.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let mut n = 0;
    // SAFETY: the caller's NUL-terminated string.
    while unsafe { *reason.add(n) } != 0 {
        n += 1;
    }
    let mut text = Vec::new();
    if text.try_reserve_exact(n).is_err() {
        set_last_error(8); // ERROR_NOT_ENOUGH_MEMORY
        return 0;
    }
    // SAFETY: the n characters just counted.
    text.extend_from_slice(unsafe { core::slice::from_raw_parts(reason, n) });
    let ok = reasons(|items| {
        // Windows that are gone take their reasons with them.
        items.retain(|e| index_of(e.0).is_some());
        if let Some(e) = items.iter_mut().find(|e| e.0 == hwnd) {
            e.1 = text;
            return true;
        }
        if items.try_reserve(1).is_err() {
            return false;
        }
        items.push((hwnd, text));
        true
    });
    if !ok {
        set_last_error(8);
    }
    i32::from(ok)
}

/// ShutdownBlockReasonQuery(hwnd, buffer, *chars): the reason; with no
/// buffer *chars is set to its length with the NUL; FALSE when the
/// window has none.
#[unsafe(no_mangle)]
pub extern "system" fn ShutdownBlockReasonQuery(
    hwnd: Hwnd,
    buffer: *mut u16,
    chars: *mut u32,
) -> i32 {
    if !own(hwnd) {
        return 0;
    }
    if chars.is_null() {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let r = reasons(|items| {
        let e = items.iter().find(|e| e.0 == hwnd)?;
        let need = e.1.len() as u32 + 1;
        // SAFETY: the caller's count.
        let room = unsafe { *chars };
        if buffer.is_null() {
            return Some(Ok(need));
        }
        if room < need {
            return Some(Err(need));
        }
        // SAFETY: the caller's buffer of `room` characters.
        unsafe {
            core::ptr::copy_nonoverlapping(e.1.as_ptr(), buffer, e.1.len());
            *buffer.add(e.1.len()) = 0;
        }
        Some(Ok(need))
    });
    match r {
        None => {
            set_last_error(2); // ERROR_FILE_NOT_FOUND: no reason
            0
        }
        Some(Ok(need)) => {
            // SAFETY: the caller's count.
            unsafe { *chars = need };
            1
        }
        Some(Err(need)) => {
            // SAFETY: the caller's count.
            unsafe { *chars = need };
            set_last_error(ERROR_INSUFFICIENT_BUFFER);
            0
        }
    }
}

/// ShutdownBlockReasonDestroy(hwnd): the window's reason goes (TRUE even
/// when it had none, as the documentation describes no failure for it).
#[unsafe(no_mangle)]
pub extern "system" fn ShutdownBlockReasonDestroy(hwnd: Hwnd) -> i32 {
    if !own(hwnd) {
        return 0;
    }
    reasons(|items| items.retain(|e| e.0 != hwnd));
    1
}

/// GetLastActivePopup(hwnd): the popup owned by `hwnd` that was activated
/// last, if it is still there and shown; otherwise `hwnd` itself (also
/// for a window that is owned, as documented).
#[unsafe(no_mangle)]
pub extern "system" fn GetLastActivePopup(hwnd: Hwnd) -> Hwnd {
    let Some(w) = window(hwnd) else {
        set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return 0;
    };
    if w.owner != 0 || w.parent != 0 || w.last_popup == 0 {
        return hwnd;
    }
    match window(w.last_popup) {
        Some(p) if p.owner == hwnd && crate::window::IsWindowVisible(w.last_popup) != 0 => {
            w.last_popup
        }
        _ => hwnd,
    }
}

/// ShowOwnedPopups(hwnd, show): FALSE hides the shown popups `hwnd` owns,
/// TRUE shows again the ones it hid (without activating them); TRUE.
#[unsafe(no_mangle)]
pub extern "system" fn ShowOwnedPopups(hwnd: Hwnd, show: i32) -> i32 {
    if window(hwnd).is_none() {
        set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return 0;
    }
    let mut owned = [0 as Hwnd; 64];
    let mut n = 0;
    with(|s| {
        for (i, w) in s.windows.iter_mut().enumerate() {
            if !(w.used && w.owner == hwnd && n < owned.len()) {
                continue;
            }
            let pick = if show != 0 { w.hidden_with_owner } else { w.visible };
            if pick {
                w.hidden_with_owner = show == 0;
                owned[n] = crate::window::hwnd_of(i);
                n += 1;
            }
        }
    });
    if n == owned.len() {
        unsupported(b"user32.dll!ShowOwnedPopups(over 64 popups)", n as u64);
    }
    for &p in &owned[..n] {
        ShowWindow(p, if show != 0 { SW_SHOWNA } else { SW_HIDE });
    }
    1
}

// ---- PrintWindow: the window asked to paint, somewhere else ----

const PW_CLIENTONLY: u32 = 1;
const PW_RENDERFULLCONTENT: u32 = 2;
const ERROR_INVALID_HANDLE: u32 = 6;
const WM_PAINT: u32 = 0x000f;

/// The window's own pixels into the caller's device context: `at` is
/// where its client area lands there. A top-level window's pixels are
/// its own buffer; a child has none of its own, so they come out of the
/// top-level window's buffer at the child's offset, clipped to the part
/// the child actually shows in (`tree::placement`).
fn print_pixels(hwnd: Hwnd, dst: Handle, at: (i32, i32)) {
    let Some(g) = crate::window::gdi() else {
        // No gdi32 to copy with: the destination keeps what it had, and
        // this row says why rather than leaving the caller to wonder.
        unsupported(b"user32.dll!PrintWindow(no gdi32)", 0);
        return;
    };
    let Some(w) = window(hwnd) else { return };
    let (root, origin, visible) = if w.parent == 0 {
        (w, (0, 0), [0, 0, w.cw, w.ch])
    } else {
        match crate::tree::placement(hwnd) {
            Some(p) => p,
            None => return,
        }
    };
    if root.pixels.is_null() {
        return;
    }
    let (cx, cy) = (visible[0], visible[1]);
    let (cw, ch) = (visible[2] - visible[0], visible[3] - visible[1]);
    if cw <= 0 || ch <= 0 {
        return;
    }
    let (bw, bh) = crate::window::buffer_size(&root);
    let src = crate::window::surface_dc(root.pixels, bw, bh, bw);
    if src.is_null() {
        return;
    }
    (g.bit_blt)(dst, at.0 + cx - origin.0, at.1 + cy - origin.1, cw, ch, src, cx, cy, SRCCOPY);
    crate::window::free_surface_dc(src);
}

/// PrintWindow(hwnd, hdcBlt, nFlags): the window is asked to paint and
/// its picture is copied into the caller's device context.
///
/// Measured over the system user32 (`user/user32_test` `print_window`
/// asserts every line of this): the only message the window gets is
/// WM_PAINT -- no WM_PRINT, no WM_PRINTCLIENT -- with the whole client
/// area owed, and the erase is the window's own (BeginPaint sends
/// WM_ERASEBKGND, so fErase is FALSE); afterwards the window owes
/// nothing. Flags 0 takes the whole window, the client area landing
/// inside the frame; PW_CLIENTONLY takes the client area alone, at the
/// destination's origin, and decides the geometry even when
/// PW_RENDERFULLCONTENT is asked for with it. Any other bit is FALSE
/// with ERROR_INVALID_PARAMETER and nothing painted. A handle that is no
/// window is FALSE with ERROR_INVALID_WINDOW_HANDLE, and the handle is
/// looked at before the flags; a destination that is no device context
/// paints the window all the same and still says TRUE, leaving
/// ERROR_INVALID_HANDLE behind. A window that was never shown is asked
/// to paint but not to erase, which is why the erase here is the
/// window's visibility and not simply TRUE.
///
/// Two things are gala's, and said out loud (ARCHITECTURE "user32"):
///
/// - the paint goes into the window's own buffer, so printing a window
///   that is on screen redraws it there too. Windows paints into a
///   redirection surface of its own, which gala has nothing to stand in
///   for; a program that prints a window it is showing sees its own
///   drawing appear, which is what it would have drawn anyway.
/// - PW_RENDERFULLCONTENT is the plain print. On Windows it reads the
///   compositor's copy, so a window with Direct3D content in it comes
///   out whole; a gala window's buffer already holds everything the
///   window ever presented, so there is nothing else to read. What the
///   flag does change is kept: the window is not told it is being
///   printed, and the last error is left alone.
#[unsafe(no_mangle)]
pub extern "system" fn PrintWindow(hwnd: Hwnd, dst: Handle, flags: u32) -> i32 {
    let (Some(i), Some(w)) = (index_of(hwnd), window(hwnd)) else {
        if IsWindow(hwnd) != 0 {
            // The desktop, or another process's window: its pixels are
            // not this user32's to ask for a paint. Windows prints both.
            unsupported(b"user32.dll!PrintWindow(not this process's window)", hwnd as u64);
            return 0;
        }
        set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return 0;
    };
    if flags & !(PW_CLIENTONLY | PW_RENDERFULLCONTENT) != 0 {
        set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let told = flags & PW_RENDERFULLCONTENT == 0;
    with(|s| {
        let w = &mut s.windows[i];
        w.invalid = true;
        w.erase = w.visible;
        w.printing = told;
    });
    SendMessageW(hwnd, WM_PAINT, 0, 0);
    with(|s| s.windows[i].printing = false);
    // The destination is looked at only now: the paint happens either
    // way, and a destination that is no DC is the caller's mistake to
    // read out of the last error, not a failure of the call.
    let usable = crate::window::gdi().is_some_and(|g| {
        let kind = (g.object_type)(dst);
        kind == OBJ_DC || kind == OBJ_MEMDC
    });
    if !usable {
        set_last_error(ERROR_INVALID_HANDLE);
        return 1;
    }
    // Where the client area lands: at the destination's origin for
    // PW_CLIENTONLY and for a child (all client area), inside the frame
    // for a whole top-level window.
    let at = if flags & PW_CLIENTONLY != 0 || w.parent != 0 {
        (0, 0)
    } else {
        let (b, top) = crate::window::frame(&w);
        if b != 0 || top != 0 {
            // On Windows the destination gets the frame's pixels too; a
            // gala window's buffer is its client area, so there are
            // none to copy and the destination keeps what it had around
            // the client area (`carry` says the same of a layered
            // window's picture).
            unsupported(
                b"user32.dll!PrintWindow(frame not covered)",
                ((b as u64) << 16) | top as u64,
            );
        }
        (b, top)
    };
    print_pixels(hwnd, dst, at);
    if told {
        set_last_error(0);
    }
    1
}

/// IsWindowRedirectedForPrint(hwnd): whether this window is the one
/// PrintWindow is printing, asked from inside the paint it caused. An
/// undocumented export, which is why there is no import library entry
/// for it anywhere -- a caller finds it with GetProcAddress, and Word's
/// start-up dialog asks it 26 times while it paints.
///
/// It is the window's, not the thread's: another window of the same
/// thread reads FALSE while this one is printing, and so does the window
/// itself under PW_RENDERFULLCONTENT (user32_test `print_window`). The
/// last error is left alone for a window and set to
/// ERROR_INVALID_WINDOW_HANDLE for a handle that is not one.
#[unsafe(no_mangle)]
pub extern "system" fn IsWindowRedirectedForPrint(hwnd: Hwnd) -> i32 {
    if let Some(w) = window(hwnd) {
        return i32::from(w.printing);
    }
    if IsWindow(hwnd) == 0 {
        set_last_error(ERROR_INVALID_WINDOW_HANDLE);
    }
    // The desktop, and another process's window: gala never prints one
    // (PrintWindow records a row saying so), so neither is redirected.
    0
}
