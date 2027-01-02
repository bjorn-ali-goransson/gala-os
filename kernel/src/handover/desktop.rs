//! Desktops across a kernel handover (ROADMAP R9 "Next" 2, RS B5;
//! ARCHITECTURE "Desktops across a handover"): the record's formats for
//! each session's window state, its window stations and desktops, and
//! each process's connection to them. Plain data, host-tested; `carry`
//! fills them from the running kernel and gives them back to the next.
//!
//! All four sections are REQUIRED and written only when there is such
//! state (`version::present`): a record without a desktop still goes to
//! a kernel that predates them.
//!
//! ```text
//! DESKTOPS        a header entry: the next HWND's index (u64), the
//!                 session the console shows (u32), the wallpaper's name
//!                 (str), whether the console's desktop was on the screen
//!                 (u32); then an entry per session with windows:
//!   session u32
//!   registry      table of windows (nt::window::Info's bytes, its own
//!                 version inside), table of posted messages, table of
//!                 queue listeners (pid, event id), table of input-idle
//!                 latches (pid, idle, event id), the next send id (u64),
//!                 a count and an entry per sent message, table of message
//!                 queues (pid, tid), table of UIPI filters, table of
//!                 surfaces (pid, section id, hwnd, offset, size)
//!   hooks         the next id (u32), table of hooks (8 u32), table of
//!                 waiting events (40 bytes, GalaWinEventTake's record)
//!   shell         0, or 1 and: the window state (nt::winstate: an entry
//!                 per window with its client pixels, the active, capture
//!                 and grab windows, the input queue, the listeners, the
//!                 keys whose release was sent), the pointer, the programs
//!                 started from the start menu (names), the notification
//!                 area's icons, what showed it (kind, width, height)
//!   on            table of the windows' desktops (hwnd u64, the desktop
//!                 object's id u32, 0 u32)
//!   version 2 (`handover_next` only): the handovers the desktop came
//!                 through (u32), marked must-understand to stand in for
//!                 such a change
//! LAYERS         an entry per session whose windows have composition
//!                 layers: session u32, the count of painted pictures
//!                 (u32) and an entry each (window id u32, its painted
//!                 pixels: the client area as the program drew it, under
//!                 the layers; DESKTOPS' client is the blended one), the
//!                 count of layers (u32) and an entry each: HWND u64,
//!                 owner pid u64, level u32 (0 below the children, 1
//!                 above), width u32, height u32, placed u32 (0: shows
//!                 nowhere) and, placed, the top-level window's id u32,
//!                 x, y (i64 as u64) and the clip (x, y, w, h, i64 as
//!                 u64), then the pixels (premultiplied 0xAARRGGBB)
//! WINDOW_STATIONS an entry per station or desktop object: id, session,
//!                 station name, desktop name (empty: a station), 0 or 1
//!                 and the owner's SID (68 bytes: a logon session's
//!                 station, made for that user if the next kernel has not);
//!                 since version 2, flags (MADE_STATION, MADE_DESKTOP: a
//!                 program's, made again by name) and the desktop's heap
//!                 size (KB). Version 1 reads them as 0 (the system's:
//!                 a writer of version 1 carried no program's); an entry
//!                 with a flag needs a version-2 reader (`must_read`)
//! WINSTA_CONNECTIONS an entry per process: pid, how its station was
//!                 chosen (origin, its parent's pid), what it asked for,
//!                 the inherited station's id and its handle's access,
//!                 the resolution (0 none, 1 station id and desktop id,
//!                 2 the status) and the access each grants, the station
//!                 SetProcessWindowStation gave it (id, 0 none), its
//!                 station and desktop handles, table of threads' desktops
//! ```
//!
//! Object ids are those of the programs' objects (`handover::programs`):
//! the events and sections the registry names are carried with them.

use super::record::{Reader, Writer};
use super::version;
use crate::mm::heap::{AllocError, TryVec};
use crate::nt::desktop::{CarriedIcon, CarriedShell};
use crate::nt::status::NtStatus;
use crate::nt::token::Sid;
use crate::nt::window::{self, CarriedSent, CarriedSurface, INFO_SIZE, Info, Posted};
use crate::nt::winevent;
use crate::nt::winsta::{CarriedConnection, Named, Origin};
use crate::nt::winstate::{self, CarriedWindow, InputEvent};
use alloc::vec::Vec;

/// One session's window state, objects as `O`.
#[derive(Debug, PartialEq, Eq)]
pub struct Desk<O> {
    pub session: u32,
    pub windows: window::Carried<O>,
    pub hooks: winevent::Carried,
    pub shell: Option<CarriedShell<O>>,
    /// The desktop each window is on (`window::Info::on`, the kernel's
    /// own number, which the next kernel's desktops do not share), by
    /// HWND: a window with none is on no desktop.
    pub on: Vec<(u64, O)>,
    /// DESKTOPS version 2 (`handover_next`): the handovers it came
    /// through (0 from an older writer).
    pub handovers: u32,
}

/// What DESKTOPS holds.
#[derive(Debug, PartialEq, Eq)]
pub struct Desktops<O> {
    pub next_hwnd: u64,
    pub console: u32,
    pub wallpaper: Vec<u8>,
    /// The console session's desktop was on the screen (the Console
    /// presenter): the next kernel leaves the screen as it is until it
    /// shows the desktop again (`on_screen`), instead of its splash.
    pub on_screen: bool,
    pub desks: Vec<Desk<O>>,
}

fn copy<T: Copy>(v: &[T]) -> Result<Vec<T>, AllocError> {
    let mut out = Vec::new();
    out.try_extend_from_slice(v)?;
    Ok(out)
}

fn u32s_as_bytes(v: &[u32]) -> Result<Vec<u8>, AllocError> {
    let mut out = Vec::new();
    out.try_reserve_exact(v.len() * 4).map_err(|_| AllocError)?;
    for p in v {
        out.try_extend_from_slice(&p.to_le_bytes())?;
    }
    Ok(out)
}

fn bytes_as_u32s(b: &[u8]) -> Result<Vec<u32>, AllocError> {
    let mut out = Vec::new();
    out.try_reserve_exact(b.len() / 4).map_err(|_| AllocError)?;
    for c in b.chunks_exact(4) {
        out.try_push(u32::from_le_bytes([c[0], c[1], c[2], c[3]]))?;
    }
    Ok(out)
}

fn wide_vec(r: &mut Reader<'_>) -> Result<Vec<u16>, AllocError> {
    r.wide().to_vec()
}

fn opt(v: Option<u32>) -> u64 {
    v.map_or(0, |x| 1 << 32 | u64::from(x))
}

fn unopt(v: u64) -> Option<u32> {
    (v >> 32 != 0).then_some(v as u32)
}

const POSTED_STRIDE: u32 = 40;
const INPUT_STRIDE: u32 = 40;
const SURFACE_STRIDE: u32 = 32;
const FILTER_STRIDE: u32 = 16;
const HOOK_STRIDE: u32 = 32;

/// Writes DESKTOPS: `id` names an object.
pub fn write<O>(w: &mut Writer, d: &Desktops<O>, id: impl Fn(&O) -> u32) -> Result<(), AllocError> {
    let tag = super::record::tag::DESKTOPS;
    let must_read = version::kind_of(tag).map_or(0, |k| k.must_read);
    w.section_needing(tag, version::writes(tag), super::record::REQUIRED, must_read)?;
    let e = w.begin_entry()?;
    w.u64(d.next_hwnd)?;
    w.u32(d.console)?;
    w.blob(&d.wallpaper)?;
    w.u32(u32::from(d.on_screen))?;
    w.end_entry(e)?;
    for desk in &d.desks {
        let e = w.begin_entry()?;
        w.u32(desk.session)?;
        write_registry(w, &desk.windows, &id)?;
        write_hooks(w, &desk.hooks)?;
        match &desk.shell {
            None => w.u32(0)?,
            Some(s) => {
                w.u32(1)?;
                write_shell(w, s, &id)?;
            }
        }
        w.table(desk.on.len() as u32, 16)?;
        for (hwnd, o) in &desk.on {
            w.u64(*hwnd)?;
            w.u32(id(o))?;
            w.u32(0)?;
        }
        if version::writes(tag) >= 2 {
            w.u32(desk.handovers)?;
        }
        w.end_entry(e)?;
    }
    Ok(())
}

fn write_registry<O>(
    w: &mut Writer,
    r: &window::Carried<O>,
    id: &impl Fn(&O) -> u32,
) -> Result<(), AllocError> {
    w.table(r.windows.len() as u32, INFO_SIZE as u32)?;
    for info in &r.windows {
        let mut b = [0u8; INFO_SIZE];
        info.to_bytes(&mut b);
        w.bytes(&b)?;
    }
    w.table(r.posted.len() as u32, POSTED_STRIDE)?;
    for m in &r.posted {
        w.u32(m.pid)?;
        w.u32(m.tid)?;
        w.u64(m.hwnd)?;
        w.u32(m.message)?;
        w.u32(0)?;
        w.u64(m.wparam)?;
        w.u64(m.lparam)?;
    }
    w.table(r.listeners.len() as u32, 8)?;
    for (pid, o) in &r.listeners {
        w.u32(*pid)?;
        w.u32(id(o))?;
    }
    w.table(r.idle.len() as u32, 12)?;
    for (pid, idle, o) in &r.idle {
        w.u32(*pid)?;
        w.u32(u32::from(*idle))?;
        w.u32(id(o))?;
    }
    w.u64(r.next_sent)?;
    w.u32(r.sent.len() as u32)?;
    for m in &r.sent {
        let e = w.begin_entry()?;
        w.u64(m.id)?;
        w.u32(m.from_pid)?;
        w.u32(m.from_tid)?;
        w.u32(m.to_pid)?;
        w.u32(m.to_tid)?;
        w.u64(m.hwnd)?;
        w.u32(m.message)?;
        w.u32(m.out_max)?;
        w.u64(m.wparam)?;
        w.u64(m.lparam)?;
        w.u32(m.flags)?;
        w.u32(u32::from(m.taken) | u32::from(m.failed) << 1 | u32::from(m.abandoned) << 2)?;
        w.u64(m.queued_at)?;
        w.u32(id(&m.done))?;
        w.blob(&m.data)?;
        match &m.reply {
            None => w.u32(0)?,
            Some((result, out)) => {
                w.u32(1)?;
                w.u64(*result as u64)?;
                w.blob(out)?;
            }
        }
        w.end_entry(e)?;
    }
    w.table(r.queues.len() as u32, 8)?;
    for (pid, tid) in &r.queues {
        w.u32(*pid)?;
        w.u32(*tid)?;
    }
    w.table(r.filters.len() as u32, FILTER_STRIDE)?;
    for (pid, hwnd, message) in &r.filters {
        w.u32(*pid)?;
        w.u32(*message)?;
        w.u64(*hwnd)?;
    }
    w.table(r.surfaces.len() as u32, SURFACE_STRIDE)?;
    for s in &r.surfaces {
        w.u32(s.pid)?;
        w.u32(id(&s.section))?;
        w.u64(s.hwnd)?;
        w.u64(s.offset)?;
        w.u32(s.width)?;
        w.u32(s.height)?;
    }
    Ok(())
}

fn write_hooks(w: &mut Writer, h: &winevent::Carried) -> Result<(), AllocError> {
    w.u32(h.next)?;
    w.table(h.hooks.len() as u32, HOOK_STRIDE)?;
    for hook in &h.hooks {
        for v in hook {
            w.u32(*v)?;
        }
    }
    w.table(h.waiting.len() as u32, winevent::RECORD_SIZE as u32)?;
    for r in &h.waiting {
        w.u32(r.pid)?;
        w.u32(r.tid)?;
        w.u32(r.hook)?;
        w.u32(r.event)?;
        w.u64(r.hwnd)?;
        w.u32(r.object as u32)?;
        w.u32(r.child as u32)?;
        w.u32(r.thread)?;
        w.u32(r.time)?;
    }
    Ok(())
}

fn write_input(w: &mut Writer, e: &InputEvent) -> Result<(), AllocError> {
    w.u64(e.owner)?;
    w.u32(e.window)?;
    w.u32(e.message)?;
    w.u64(e.wparam)?;
    w.u64(e.lparam)?;
    w.u64(e.extra)
}

fn write_shell<O>(
    w: &mut Writer,
    s: &CarriedShell<O>,
    id: &impl Fn(&O) -> u32,
) -> Result<(), AllocError> {
    let st = &s.state;
    w.u32(st.next_id)?;
    w.u32(u32::from(st.live))?;
    w.u64(st.screen.0 as u64)?;
    w.u64(st.screen.1 as u64)?;
    w.u64(opt(st.active))?;
    w.u64(opt(st.captured))?;
    w.u64(opt(st.popup_grab))?;
    w.u64(opt(st.hovered))?;
    w.u64(st.input_dropped)?;
    w.u64(st.kiosk.map_or(0, |k| k + 1))?;
    w.u32(st.windows.len() as u32)?;
    for win in &st.windows {
        let e = w.begin_entry()?;
        w.u32(win.id)?;
        w.u32(
            u32::from(win.visible)
                | u32::from(win.minimized) << 1
                | u32::from(win.maximized) << 2
                | u32::from(win.docked) << 3
                | u32::from(win.popup) << 4
                | u32::from(win.frameless) << 5
                | u32::from(win.text_focus) << 6
                | u32::from(win.unsnapped.is_some()) << 7
                | u32::from(win.blend.see_through) << 8
                | u32::from(win.blend.pointer_through) << 9
                | u32::from(win.blend.key.is_some()) << 10,
        )?;
        w.u64(win.owner)?;
        w.u32(win.x as u32)?;
        w.u32(win.y as u32)?;
        w.u32(win.w)?;
        w.u32(win.h)?;
        w.u32(win.look)?;
        let (ux, uy, uw, uh) = win.unsnapped.unwrap_or((0, 0, 0, 0));
        w.u32(ux as u32)?;
        w.u32(uy as u32)?;
        w.u32(uw)?;
        w.u32(uh)?;
        w.wide(&win.title)?;
        w.wide(&win.program)?;
        w.blob(&u32s_as_bytes(&win.icon)?)?;
        w.blob(&u32s_as_bytes(&win.small_icon)?)?;
        w.blob(&u32s_as_bytes(&win.client)?)?;
        // After the rest: a kernel from before ignores them.
        w.u32(win.dpi)?;
        w.u32(win.lw)?;
        w.u32(win.lh)?;
        w.u32(win.blend.faint.into())?;
        w.u32(win.blend.key.unwrap_or(0))?;
        w.end_entry(e)?;
    }
    w.table(st.input.len() as u32, INPUT_STRIDE)?;
    for e in &st.input {
        write_input(w, e)?;
    }
    w.table(st.listeners.len() as u32, 16)?;
    for (owner, o) in &st.listeners {
        w.u64(*owner)?;
        w.u32(id(o))?;
        w.u32(0)?;
    }
    w.table(st.waiting.len() as u32, 16)?;
    for (owner, since) in &st.waiting {
        w.u64(*owner)?;
        w.u64(*since)?;
    }
    w.blob(&st.swallowed)?;
    w.u64(s.pointer.0 as u64)?;
    w.u64(s.pointer.1 as u64)?;
    w.u32(s.recent.len() as u32)?;
    for name in &s.recent {
        w.blob(name)?;
    }
    w.u32(s.tray.len() as u32)?;
    for i in &s.tray {
        let e = w.begin_entry()?;
        w.u64(i.owner)?;
        w.u64(i.hwnd)?;
        w.u32(i.uid)?;
        w.u32(i.callback)?;
        w.u32(i.version)?;
        w.u32(u32::from(i.hidden) | u32::from(i.show_tip) << 1 | u32::from(i.guid.is_some()) << 2)?;
        w.bytes(&i.guid.unwrap_or([0; 16]))?;
        w.blob(&u32s_as_bytes(&i.icon)?)?;
        w.wide(&i.tip)?;
        w.end_entry(e)?;
    }
    let (fh, fu) = s.tray_focus.unwrap_or((0, 0));
    w.u32(u32::from(s.tray_focus.is_some()))?;
    w.u64(fh)?;
    w.u32(fu)?;
    w.u32(s.presenter.0)?;
    w.u32(s.presenter.1)?;
    w.u32(s.presenter.2)?;
    // After the rest: a kernel from before ignores it (its reader then
    // sleeps until its own timer, as with no event given).
    w.u32(s.damage_listener.as_ref().map_or(0, id))
}

/// Reads DESKTOPS (object ids as they are): STATUS_INVALID_PARAMETER for
/// a damaged entry (a window record of an unknown version, a short one).
pub fn read(mut r: Reader<'_>) -> Result<Desktops<u32>, NtStatus> {
    let nomem = |_| NtStatus::NO_MEMORY;
    let version = r.version;
    let mut header = r.entry().ok_or(NtStatus::INVALID_PARAMETER)?;
    let next_hwnd = header.u64();
    let console = header.u32();
    let wallpaper = copy(header.blob()).map_err(nomem)?;
    let on_screen = header.u32() != 0;
    let mut desks = Vec::new();
    while let Some(mut e) = r.entry() {
        let session = e.u32();
        let windows = read_registry(&mut e)?;
        let hooks = read_hooks(&mut e).map_err(nomem)?;
        let shell = match e.u32() {
            0 => None,
            _ => Some(read_shell(&mut e)?),
        };
        let mut on = Vec::new();
        for mut row in e.table().iter() {
            on.try_push((row.u64(), row.u32())).map_err(nomem)?;
        }
        let handovers = if version >= 2 { e.u32() } else { 0 };
        desks.try_push(Desk { session, windows, hooks, shell, on, handovers }).map_err(nomem)?;
    }
    Ok(Desktops { next_hwnd, console, wallpaper, on_screen, desks })
}

fn read_registry(e: &mut Reader<'_>) -> Result<window::Carried<u32>, NtStatus> {
    let nomem = |_| NtStatus::NO_MEMORY;
    let mut windows = Vec::new();
    let table = e.table();
    for row in table.iter() {
        let info = Info::from_bytes(row.rest()).ok_or(NtStatus::INVALID_PARAMETER)?;
        windows.try_push(info).map_err(nomem)?;
    }
    let mut posted = Vec::new();
    for mut m in e.table().iter() {
        let (pid, tid, hwnd, message) = (m.u32(), m.u32(), m.u64(), m.u32());
        m.u32();
        let (wparam, lparam) = (m.u64(), m.u64());
        posted.try_push(Posted { pid, tid, hwnd, message, wparam, lparam }).map_err(nomem)?;
    }
    let mut listeners = Vec::new();
    for mut l in e.table().iter() {
        listeners.try_push((l.u32(), l.u32())).map_err(nomem)?;
    }
    let mut idle = Vec::new();
    for mut i in e.table().iter() {
        idle.try_push((i.u32(), i.u32() != 0, i.u32())).map_err(nomem)?;
    }
    let next_sent = e.u64();
    let mut sent = Vec::new();
    for _ in 0..e.u32() {
        let mut m = e.entry().ok_or(NtStatus::INVALID_PARAMETER)?;
        let id = m.u64();
        let (from_pid, from_tid, to_pid, to_tid) = (m.u32(), m.u32(), m.u32(), m.u32());
        let hwnd = m.u64();
        let (message, out_max) = (m.u32(), m.u32());
        let (wparam, lparam) = (m.u64(), m.u64());
        let (flags, bits) = (m.u32(), m.u32());
        let queued_at = m.u64();
        let done = m.u32();
        let data = copy(m.blob()).map_err(nomem)?;
        let reply = match m.u32() {
            0 => None,
            _ => {
                let result = m.u64() as i64;
                Some((result, copy(m.blob()).map_err(nomem)?))
            }
        };
        sent.try_push(CarriedSent {
            id,
            from_pid,
            from_tid,
            to_pid,
            to_tid,
            hwnd,
            message,
            wparam,
            lparam,
            data,
            out_max,
            flags,
            queued_at,
            taken: bits & 1 != 0,
            reply,
            failed: bits & 2 != 0,
            abandoned: bits & 4 != 0,
            done,
        })
        .map_err(nomem)?;
    }
    let mut queues = Vec::new();
    for mut q in e.table().iter() {
        queues.try_push((q.u32(), q.u32())).map_err(nomem)?;
    }
    let mut filters = Vec::new();
    for mut f in e.table().iter() {
        let (pid, message, hwnd) = (f.u32(), f.u32(), f.u64());
        filters.try_push((pid, hwnd, message)).map_err(nomem)?;
    }
    let mut surfaces = Vec::new();
    for mut s in e.table().iter() {
        let (pid, section, hwnd, offset) = (s.u32(), s.u32(), s.u64(), s.u64());
        let (width, height) = (s.u32(), s.u32());
        surfaces
            .try_push(CarriedSurface { pid, hwnd, section, offset, width, height })
            .map_err(nomem)?;
    }
    Ok(window::Carried {
        windows,
        posted,
        listeners,
        idle,
        sent,
        next_sent,
        queues,
        filters,
        surfaces,
    })
}

fn read_hooks(e: &mut Reader<'_>) -> Result<winevent::Carried, AllocError> {
    let next = e.u32();
    let mut hooks = Vec::new();
    for mut h in e.table().iter() {
        let mut hook = [0u32; 8];
        for v in hook.iter_mut() {
            *v = h.u32();
        }
        hooks.try_push(hook)?;
    }
    let mut waiting = Vec::new();
    for mut r in e.table().iter() {
        waiting.try_push(winevent::Record {
            pid: r.u32(),
            tid: r.u32(),
            hook: r.u32(),
            event: r.u32(),
            hwnd: r.u64(),
            object: r.u32() as i32,
            child: r.u32() as i32,
            thread: r.u32(),
            time: r.u32(),
        })?;
    }
    Ok(winevent::Carried { hooks, waiting, next })
}

fn read_shell(e: &mut Reader<'_>) -> Result<CarriedShell<u32>, NtStatus> {
    let nomem = |_| NtStatus::NO_MEMORY;
    let next_id = e.u32();
    let live = e.u32() != 0;
    let screen = (e.u64() as i64, e.u64() as i64);
    let (active, captured, popup_grab, hovered) =
        (unopt(e.u64()), unopt(e.u64()), unopt(e.u64()), unopt(e.u64()));
    let input_dropped = e.u64();
    let kiosk = e.u64().checked_sub(1);
    let mut windows = Vec::new();
    for _ in 0..e.u32() {
        let mut w = e.entry().ok_or(NtStatus::INVALID_PARAMETER)?;
        let id = w.u32();
        let bits = w.u32();
        let owner = w.u64();
        let (x, y, ww, wh, look) = (w.u32() as i32, w.u32() as i32, w.u32(), w.u32(), w.u32());
        let unsnapped = (w.u32() as i32, w.u32() as i32, w.u32(), w.u32());
        let title = wide_vec(&mut w).map_err(nomem)?;
        let program = wide_vec(&mut w).map_err(nomem)?;
        let icon = bytes_as_u32s(w.blob()).map_err(nomem)?;
        let small_icon = bytes_as_u32s(w.blob()).map_err(nomem)?;
        let client = bytes_as_u32s(w.blob()).map_err(nomem)?;
        // Written after the rest (0: a kernel from before, unstretched).
        let (dpi, lw, lh) = (w.u32(), w.u32(), w.u32());
        let (lw, lh) = if lw == 0 && lh == 0 { (ww, wh) } else { (lw, lh) };
        // And after those (0: a plain window).
        let (faint, key) = (w.u32(), w.u32());
        let blend = winstate::Blend {
            see_through: bits & 0x100 != 0,
            pointer_through: bits & 0x200 != 0,
            faint: faint.min(255) as u8,
            key: (bits & 0x400 != 0).then_some(key),
        };
        let (cw, ch) = {
            let (b, top) = if bits & 0x30 != 0 {
                (0, 0)
            } else {
                (winstate::BORDER, winstate::BORDER + winstate::CAPTION)
            };
            winstate::client_dims(lw, lh, b, top)
        };
        // A client area of another size than its pixels is damage (the
        // compositor reads it by its size).
        if client.len() != cw as usize * ch as usize && !client.is_empty() {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        windows
            .try_push(CarriedWindow {
                id,
                owner,
                x,
                y,
                w: ww,
                h: wh,
                visible: bits & 1 != 0,
                minimized: bits & 2 != 0,
                maximized: bits & 4 != 0,
                docked: bits & 8 != 0,
                client,
                title,
                program,
                popup: bits & 0x10 != 0,
                frameless: bits & 0x20 != 0,
                icon,
                small_icon,
                unsnapped: (bits & 0x80 != 0).then_some(unsnapped),
                look,
                text_focus: bits & 0x40 != 0,
                dpi,
                lw,
                lh,
                blend,
            })
            .map_err(nomem)?;
    }
    let mut input = Vec::new();
    for mut i in e.table().iter() {
        input
            .try_push(InputEvent {
                owner: i.u64(),
                window: i.u32(),
                message: i.u32(),
                wparam: i.u64(),
                lparam: i.u64(),
                extra: i.u64(),
            })
            .map_err(nomem)?;
    }
    let mut listeners = Vec::new();
    for mut l in e.table().iter() {
        listeners.try_push((l.u64(), l.u32())).map_err(nomem)?;
    }
    let mut waiting = Vec::new();
    for mut w in e.table().iter() {
        waiting.try_push((w.u64(), w.u64())).map_err(nomem)?;
    }
    let swallowed = copy(e.blob()).map_err(nomem)?;
    let pointer = (e.u64() as i64, e.u64() as i64);
    let mut recent = Vec::new();
    for _ in 0..e.u32() {
        recent.try_push(copy(e.blob()).map_err(nomem)?).map_err(nomem)?;
    }
    let mut tray = Vec::new();
    for _ in 0..e.u32() {
        let mut i = e.entry().ok_or(NtStatus::INVALID_PARAMETER)?;
        let (owner, hwnd) = (i.u64(), i.u64());
        let (uid, callback, version, bits) = (i.u32(), i.u32(), i.u32(), i.u32());
        let guid = i.array::<16>();
        let icon = bytes_as_u32s(i.blob()).map_err(nomem)?;
        let tip = wide_vec(&mut i).map_err(nomem)?;
        tray.try_push(CarriedIcon {
            owner,
            hwnd,
            uid,
            guid: (bits & 4 != 0).then_some(guid),
            callback,
            version,
            hidden: bits & 1 != 0,
            show_tip: bits & 2 != 0,
            icon,
            tip,
        })
        .map_err(nomem)?;
    }
    let focused = e.u32() != 0;
    let focus = (e.u64(), e.u32());
    let presenter = (e.u32(), e.u32(), e.u32());
    // Written after the rest (0: none, or a kernel from before).
    let listener = e.u32();
    Ok(CarriedShell {
        state: winstate::Carried {
            windows,
            next_id,
            live,
            screen,
            active,
            captured,
            popup_grab,
            input,
            listeners,
            hovered,
            input_dropped,
            waiting,
            kiosk,
            swallowed,
            // LAYERS' (`read_layers`).
            layers: Default::default(),
        },
        pointer,
        recent,
        tray,
        tray_focus: focused.then_some(focus),
        presenter,
        damage_listener: (listener != 0).then_some(listener),
    })
}

/// Whether any session's windows have composition layers (LAYERS is
/// written only then).
pub fn any_layers<O>(d: &Desktops<O>) -> bool {
    d.desks.iter().any(|k| k.shell.as_ref().is_some_and(|s| !s.state.layers.is_empty()))
}

/// Writes LAYERS for the sessions whose windows have layers (the caller
/// opened the section).
pub fn write_layers<O>(w: &mut Writer, d: &Desktops<O>) -> Result<(), AllocError> {
    for desk in &d.desks {
        let Some(s) = &desk.shell else { continue };
        let l = &s.state.layers;
        if l.is_empty() {
            continue;
        }
        let e = w.begin_entry()?;
        w.u32(desk.session)?;
        w.u32(l.bases.len() as u32)?;
        for (id, base) in &l.bases {
            let b = w.begin_entry()?;
            w.u32(*id)?;
            w.blob(&u32s_as_bytes(base)?)?;
            w.end_entry(b)?;
        }
        w.u32(l.layers.len() as u32)?;
        for layer in &l.layers {
            let b = w.begin_entry()?;
            w.u64(layer.hwnd)?;
            w.u64(layer.owner)?;
            w.u32(layer.level.number())?;
            w.u32(layer.w)?;
            w.u32(layer.h)?;
            match layer.place {
                None => w.u32(0)?,
                Some(p) => {
                    w.u32(1)?;
                    w.u32(p.window)?;
                    for v in [p.x, p.y, p.clip.x, p.clip.y, p.clip.w, p.clip.h] {
                        w.u64(v as u64)?;
                    }
                }
            }
            w.blob(&u32s_as_bytes(&layer.pixels)?)?;
            w.end_entry(b)?;
        }
        w.end_entry(e)?;
    }
    Ok(())
}

/// Reads LAYERS into the sessions DESKTOPS gave (`d`): each entry's
/// layers go with its session's window state. STATUS_INVALID_PARAMETER
/// for a damaged entry or one for a session with no window state (the
/// sizes are checked when the state takes them, `State::adopt`).
pub fn read_layers(mut r: Reader<'_>, d: &mut Desktops<u32>) -> Result<(), NtStatus> {
    let (nomem, bad) = (|_| NtStatus::NO_MEMORY, NtStatus::INVALID_PARAMETER);
    while let Some(mut e) = r.entry() {
        let session = e.u32();
        let shell = d
            .desks
            .iter_mut()
            .find(|k| k.session == session)
            .and_then(|k| k.shell.as_mut())
            .ok_or(bad)?;
        let mut l = winstate::layers::CarriedLayers::default();
        for _ in 0..e.u32() {
            let mut b = e.entry().ok_or(bad)?;
            let id = b.u32();
            let pixels = bytes_as_u32s(b.blob()).map_err(nomem)?;
            l.bases.try_push((id, pixels)).map_err(nomem)?;
        }
        for _ in 0..e.u32() {
            let mut b = e.entry().ok_or(bad)?;
            let (hwnd, owner) = (b.u64(), b.u64());
            let level = winstate::layers::Level::from_number(b.u32()).ok_or(bad)?;
            let (w, h) = (b.u32(), b.u32());
            let place = match b.u32() {
                0 => None,
                _ => {
                    let window = b.u32();
                    let mut v = [0i64; 6];
                    for x in &mut v {
                        *x = b.u64() as i64;
                    }
                    let clip = winstate::Rect { x: v[2], y: v[3], w: v[4], h: v[5] };
                    Some(winstate::layers::Place { window, x: v[0], y: v[1], clip })
                }
            };
            let pixels = bytes_as_u32s(b.blob()).map_err(nomem)?;
            l.layers
                .try_push(winstate::layers::CarriedLayer {
                    hwnd,
                    owner,
                    level,
                    w,
                    h,
                    pixels,
                    place,
                })
                .map_err(nomem)?;
        }
        shell.state.layers = l;
    }
    Ok(())
}

/// WINDOW_STATIONS' flags: the station, the desktop, is a program's.
pub const MADE_STATION: u32 = 1;
pub const MADE_DESKTOP: u32 = 2;

/// WINDOW_STATIONS' `must_read`: a station or desktop a program made
/// would be taken for the system's (or not found) by a reader older than
/// version 2.
pub fn stations_must_read(any_made: bool) -> u16 {
    let k = version::kind_of(super::record::tag::WINDOW_STATIONS).map_or(0, |k| k.must_read);
    if any_made { k.max(2) } else { k }
}

/// A window station or desktop object as WINDOW_STATIONS carries it.
pub fn write_station(w: &mut Writer, id: u32, n: &Named) -> Result<(), AllocError> {
    let e = w.begin_entry()?;
    w.u32(id)?;
    w.u32(n.session)?;
    w.u32(u32::from(n.desktop.is_some()))?;
    w.wide(&n.station)?;
    w.wide(n.desktop.as_deref().unwrap_or(&[]))?;
    match &n.owner {
        None => w.u32(0)?,
        Some(sid) => {
            w.u32(1)?;
            w.bytes(&sid.to_padded())?;
        }
    }
    let flags = if n.made_station { MADE_STATION } else { 0 }
        | if n.made_desktop { MADE_DESKTOP } else { 0 };
    w.u32(flags)?;
    w.u32(n.heap)?;
    w.end_entry(e)
}

pub fn read_station(e: &mut Reader<'_>) -> Result<(u32, Named), AllocError> {
    let (id, session, is_desktop) = (e.u32(), e.u32(), e.u32() != 0);
    let station = wide_vec(e)?;
    let desktop = wide_vec(e)?;
    let owner = match e.u32() {
        0 => None,
        _ => Sid::parse(&e.array::<68>()),
    };
    let (flags, heap) = (e.u32(), e.u32());
    Ok((
        id,
        Named {
            session,
            station,
            desktop: is_desktop.then_some(desktop),
            owner,
            made_station: flags & MADE_STATION != 0,
            made_desktop: flags & MADE_DESKTOP != 0,
            heap,
        },
    ))
}

fn origin_code(o: Origin) -> (u32, u64) {
    match o {
        Origin::Logon => (0, 0),
        Origin::OtherSession(pid) => (5, pid),
        Origin::Shell => (6, 0),
        Origin::StartupInfo => (1, 0),
        Origin::Parent(pid) => (2, pid),
        Origin::Handle => (3, 0),
        Origin::Set => (4, 0),
    }
}

fn origin_of(code: u32, pid: u64) -> Option<Origin> {
    Some(match code {
        0 => Origin::Logon,
        1 => Origin::StartupInfo,
        2 => Origin::Parent(pid),
        3 => Origin::Handle,
        4 => Origin::Set,
        5 => Origin::OtherSession(pid),
        6 => Origin::Shell,
        _ => return None,
    })
}

/// A process's connection as WINSTA_CONNECTIONS carries it.
pub fn write_connection<O>(
    w: &mut Writer,
    pid: u64,
    c: &CarriedConnection<O>,
    id: impl Fn(&O) -> u32,
) -> Result<(), AllocError> {
    let e = w.begin_entry()?;
    w.u64(pid)?;
    let (origin, parent) = origin_code(c.origin);
    w.u32(origin)?;
    w.u32(c.inherited.as_ref().map_or(0, |(o, _)| id(o)))?;
    w.u32(c.inherited.as_ref().map_or(0, |(_, access)| *access))?;
    w.u64(parent)?;
    w.wide(&c.spec)?;
    let (kind, a, b, (sa, da)) = match &c.resolved {
        None => (0, 0, 0, (0, 0)),
        Some(Ok(((s, sa), (d, da)))) => (1, id(s), id(d), (*sa, *da)),
        Some(Err(status)) => (2, status.0, 0, (0, 0)),
    };
    for v in [kind, a, b, sa, da] {
        w.u32(v)?;
    }
    w.u32(c.station.as_ref().map_or(0, &id))?;
    w.u64(c.station_handle)?;
    w.u64(c.desktop_handle)?;
    w.table(c.threads.len() as u32, 24)?;
    for (tid, handle, o) in &c.threads {
        w.u64(*tid)?;
        w.u64(*handle)?;
        w.u32(id(o))?;
        w.u32(0)?;
    }
    w.end_entry(e)
}

pub fn read_connection(e: &mut Reader<'_>) -> Result<(u64, CarriedConnection<u32>), NtStatus> {
    let nomem = |_| NtStatus::NO_MEMORY;
    let pid = e.u64();
    let (origin, inherited, inherited_access, parent) = (e.u32(), e.u32(), e.u32(), e.u64());
    let origin = origin_of(origin, parent).ok_or(NtStatus::INVALID_PARAMETER)?;
    let spec = wide_vec(e).map_err(nomem)?;
    let (kind, a, b, sa, da) = (e.u32(), e.u32(), e.u32(), e.u32(), e.u32());
    let resolved = match kind {
        0 => None,
        1 => Some(Ok(((a, sa), (b, da)))),
        2 => Some(Err(NtStatus(a))),
        _ => return Err(NtStatus::INVALID_PARAMETER),
    };
    let station = e.u32();
    let (station_handle, desktop_handle) = (e.u64(), e.u64());
    let mut threads = Vec::new();
    for mut t in e.table().iter() {
        threads.try_push((t.u64(), t.u64(), t.u32())).map_err(nomem)?;
    }
    Ok((
        pid,
        CarriedConnection {
            origin,
            spec,
            inherited: (inherited != 0).then_some((inherited, inherited_access)),
            resolved,
            station: (station != 0).then_some(station),
            station_handle,
            desktop_handle,
            threads,
        },
    ))
}

/// Whether the record's DESKTOPS says the console's desktop was on the
/// screen (its header alone is read: the boot asks before it has a heap).
pub fn on_screen(mut r: Reader<'_>) -> bool {
    let Some(mut header) = r.entry() else { return false };
    header.u64();
    header.u32();
    header.blob();
    header.u32() != 0
}

#[cfg(test)]
mod tests;
