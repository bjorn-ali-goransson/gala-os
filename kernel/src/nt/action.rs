//! GalaDesktopAction: the shell's named actions behind one system call,
//! for the `gala` command (user/gala) as for shasha's own mouse and keys
//! (ROADMAP SD "CLI parity", ARCHITECTURE "Server and desktop
//! workloads"). Starting a program works on every kernel; the window
//! actions are shasha's shell's (`nt::desktop::Action`, `has_shell`) and
//! fail with STATUS_NOT_SUPPORTED where a desktop is bare (no shell runs
//! on it: `profile=server`, no screen and no `presenter=`).
//!
//! The request (little-endian, version 1):
//!
//! | bytes  | field |
//! |--------|-------|
//! | 0..4   | version (1) |
//! | 4..8   | action (ACTION_*) |
//! | 8..16  | the window's HWND (the registry's) |
//! | 16..32 | four i32 arguments: Snap's side (0 left, 1 right, 2 up, 3 down); Move's x, y, width, height; TrayClick's icon id and button (0 left, 1 right); LinuxProgress's state and percent; InstallProgress's state, percent and gala's exit code; SetupStep's step, state, disk (-1: none) and Windows error |
//! | 32..36 | the text's length in UTF-16 units (at most MAX_TEXT) |
//! | 36..40 | zero |
//! | 40..   | the text (UTF-16): Start's program and arguments, Wallpaper's name, LinuxProgress's distribution, InstallProgress's package id, SetupStep's words |
//!
//! The output: Start writes the new process id (u64). Windows, Programs
//! and Tray write a header (u32 version 1, u32 how many there are), then
//! as many entries as fit (WINDOW_ENTRY / PROGRAM_ENTRY / TRAY_ENTRY
//! bytes each).

use super::desktop::{self, Action, SnapTo};
use super::status::NtStatus;
use crate::mm::heap::TryVec;
use alloc::vec::Vec;

pub const REQUEST_VERSION: u32 = 1;
pub const REQUEST_HEADER: usize = 40;
/// The longest text a request carries (UTF-16 units).
pub const MAX_TEXT: usize = 520;

pub const ACTION_START: u32 = 1;
pub const ACTION_WINDOWS: u32 = 2;
pub const ACTION_ACTIVATE: u32 = 3;
pub const ACTION_MINIMIZE: u32 = 4;
pub const ACTION_MAXIMIZE: u32 = 5;
pub const ACTION_RESTORE: u32 = 6;
pub const ACTION_CLOSE: u32 = 7;
pub const ACTION_SNAP: u32 = 8;
pub const ACTION_MOVE: u32 = 9;
pub const ACTION_WALLPAPER: u32 = 10;
pub const ACTION_PROGRAMS: u32 = 11;
/// The notification area's icons (`gala tray`).
pub const ACTION_TRAY: u32 = 12;
/// A click on a notification-area icon: the request's HWND and its icon
/// id (args[0]), the button in args[1] (0 left, 1 right).
pub const ACTION_TRAY_CLICK: u32 = 13;
/// An install's progress for the start menu's Linux section (`gala
/// linux-install`): the text the distribution's name, args[0] the state
/// (0 downloading, 1 importing, 2 done, 3 failed), args[1] the percent
/// downloaded.
pub const ACTION_LINUX_PROGRESS: u32 = 14;
/// Where the install of a catalog package is, for its start menu tile
/// (`gala install <id>`, which a tile runs without a window): the text
/// the winget id, args[0] the state (0 resolving, 1 downloading, 2
/// installing, 3 done, 4 failed), args[1] the percent downloaded,
/// args[2] the exit code gala fails with (galapkg's `Kind`).
pub const ACTION_INSTALL_PROGRESS: u32 = 15;
/// A step of gala's installer (user/setup's `install`, which both
/// `gala setup` and installer.exe run): args[0] the step, args[1] the
/// state, args[2] the disk (-1: none), args[3] the Windows error (0:
/// none); the text what the step says. Logged (`setup:`) and a `setup`
/// event; nothing else (ARCHITECTURE "Installing gala onto a disk").
pub const ACTION_SETUP_STEP: u32 = 16;
/// Restarts the machine (an unattended install's `reboot = yes`,
/// user/setup's `answer`): for an elevated caller (an administrator's
/// full token, SYSTEM), else STATUS_PRIVILEGE_NOT_HELD; C: is written
/// back first, the restart logged (`power:`) and a `restart` event
/// (`process`). STATUS_NOT_SUPPORTED where the platform cannot restart
/// (gala-um, the browser). On success it does not return.
pub const ACTION_RESTART: u32 = 17;
/// What the taskbar's network icon and flyout show (`gala wifi agent`,
/// the agent the shell started: STATUS_ACCESS_DENIED from anyone else;
/// STATUS_NOT_SUPPORTED where no shell runs): the text the agent's
/// message (`desktop::wifi::State::parse`).
pub const ACTION_WIFI_STATE: u32 = 18;
/// A `gala wifi` action's outcome: the text what was done and what came
/// of it, args[0] the Windows error, args[1] the reason code. Logged
/// (`wifi:`) and a `wifi` event; never holds a password.
pub const ACTION_WIFI_NOTE: u32 = 19;
/// The password the flyout took for the `gala wifi connect
/// --password-from-flyout` it started: given to that process alone,
/// once, for the SSID the text names (STATUS_NOT_FOUND otherwise); the
/// output its UTF-16, wiped in the kernel once copied out.
pub const ACTION_WIFI_SECRET: u32 = 20;
/// Kiosk mode (nt::kiosk): args[0] KIOSK_STATE (the output kiosk mode's
/// state as ASCII text), KIOSK_SET (the text the program and its
/// arguments, found as Start finds a program; args[1] the watchdog's
/// seconds, -1 the default) or KIOSK_OFF. Setting and leaving are for an
/// elevated caller only (STATUS_PRIVILEGE_NOT_HELD otherwise: never the
/// program at the screen), logged with who asked; KIOSK_SET while kiosk
/// mode is on is STATUS_INVALID_DEVICE_STATE, KIOSK_OFF while it is off
/// STATUS_NOT_FOUND.
pub const ACTION_KIOSK: u32 = 21;
pub const KIOSK_STATE: i32 = 0;
pub const KIOSK_SET: i32 = 1;
pub const KIOSK_OFF: i32 = 2;

/// The installer's steps by their numbers (user/setup's `Step`).
pub fn setup_step_name(step: i32) -> Option<&'static str> {
    Some(match step {
        1 => "disks",
        2 => "confirm",
        3 => "release",
        4 => "partition",
        5 => "esp",
        6 => "flush",
        7 => "done",
        8 => "cancelled",
        9 => "answer",
        10 => "reboot",
        11 => "boot entry",
        12 => "bios boot",
        _ => return None,
    })
}

/// The installer's states by their numbers (user/setup's `State`).
pub fn setup_state_name(state: i32) -> Option<&'static str> {
    Some(match state {
        0 => "noted",
        1 => "started",
        2 => "done",
        3 => "failed",
        _ => return None,
    })
}

/// `text` (UTF-16; an unpaired surrogate as U+FFFD) as UTF-8 in `buf`,
/// cut where it is full.
fn utf8<'a>(text: &[u16], buf: &'a mut [u8]) -> &'a str {
    let mut n = 0;
    for c in char::decode_utf16(text.iter().copied()) {
        let c = c.unwrap_or(char::REPLACEMENT_CHARACTER);
        if n + c.len_utf8() > buf.len() {
            break;
        }
        n += c.encode_utf8(&mut buf[n..]).len();
    }
    core::str::from_utf8(&buf[..n]).unwrap_or("")
}

/// A setup step's line: `<step> <state>[ (disk N)][ (error N)]: <text>`
/// (what `setup:` lines say after the process). Made by `SetupLine::new`,
/// which checks the step and the state.
pub struct SetupLine<'a> {
    step: &'static str,
    state: &'static str,
    disk: i32,
    error: u32,
    text: &'a str,
}

impl<'a> SetupLine<'a> {
    pub fn new(r: &Request, text: &'a str) -> Result<Self, NtStatus> {
        Ok(SetupLine {
            step: setup_step_name(r.args[0]).ok_or(NtStatus::INVALID_PARAMETER)?,
            state: setup_state_name(r.args[1]).ok_or(NtStatus::INVALID_PARAMETER)?,
            disk: r.args[2],
            error: r.args[3] as u32,
            text,
        })
    }
}

impl core::fmt::Display for SetupLine<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{} {}", self.step, self.state)?;
        if self.disk >= 0 {
            write!(f, " (disk {})", self.disk)?;
        }
        if self.error != 0 {
            write!(f, " (error {})", self.error)?;
        }
        write!(f, ": {}", self.text)
    }
}

/// ACTION_SETUP_STEP for process `pid`: the `setup:` line and the
/// `setup` event.
fn setup_step_noted(pid: u32, r: &Request) -> Result<(), NtStatus> {
    let mut buf = [0u8; 3 * MAX_TEXT];
    let text = utf8(&r.text, &mut buf);
    let line = SetupLine::new(r, text)?;
    crate::info!("setup: pid {pid}: {line}");
    crate::events::emit(
        crate::events::Category::Setup,
        "setup",
        format_args!(
            r#""pid":{pid},"step":"{}","state":"{}","disk":{},"error":{},"text":{}"#,
            line.step,
            line.state,
            line.disk,
            line.error,
            crate::events::Str(text)
        ),
    );
    Ok(())
}

/// ACTION_WIFI_NOTE for process `pid`: the `wifi:` line and the `wifi`
/// event.
fn wifi_noted(pid: u32, r: &Request) {
    let mut buf = [0u8; 3 * MAX_TEXT];
    let text = utf8(&r.text, &mut buf);
    let (error, reason) = (r.args[0] as u32, r.args[1] as u32);
    let mut more = [0u8; 64];
    let mut w = Cursor { buf: &mut more, n: 0 };
    if error != 0 {
        let _ = core::fmt::Write::write_fmt(&mut w, format_args!(", error {error}"));
    }
    if reason != 0 {
        let _ = core::fmt::Write::write_fmt(&mut w, format_args!(", reason {reason:#x}"));
    }
    let n = w.n;
    let more = core::str::from_utf8(&more[..n]).unwrap_or("");
    crate::info!("wifi: {text} (pid {pid}{more})");
    crate::events::emit(
        crate::events::Category::Net,
        "wifi",
        format_args!(
            r#""pid":{pid},"error":{error},"reason":{reason},"text":{}"#,
            crate::events::Str(text)
        ),
    );
}

/// A `fmt::Write` into a fixed buffer, cut where it is full.
struct Cursor<'a> {
    buf: &'a mut [u8],
    n: usize,
}

impl core::fmt::Write for Cursor<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let room = self.buf.len() - self.n;
        let take = s.len().min(room);
        self.buf[self.n..self.n + take].copy_from_slice(&s.as_bytes()[..take]);
        self.n += take;
        Ok(())
    }
}

/// ACTION_RESTART for `caller`: returns only when the machine is not
/// restarted (why, as a status).
fn restart(caller: &Caller) -> Result<(), NtStatus> {
    let pid = caller.pid;
    if !caller.elevated {
        crate::warn!("power: pid {pid} asked to restart the machine and is not elevated: refused");
        return Err(NtStatus::PRIVILEGE_NOT_HELD);
    }
    if !super::platform::restart_offered() {
        crate::warn!("power: pid {pid} asked to restart the machine: this platform cannot");
        return Err(NtStatus::NOT_SUPPORTED);
    }
    crate::events::emit(
        crate::events::Category::Process,
        "restart",
        format_args!(r#""pid":{pid}"#),
    );
    // What programs wrote is on the disk before the machine goes.
    super::persist::flush(super::persist::Cause::Shutdown);
    crate::info!("power: pid {pid} restarts the machine (C: written back)");
    super::platform::restart();
    crate::error!("power: the machine did not restart");
    Err(NtStatus::NOT_SUPPORTED)
}

/// ACTION_KIOSK for `caller`.
fn kiosk(r: &Request, caller: &Caller, out: &mut Vec<u8>) -> Result<(), NtStatus> {
    use super::kiosk;
    let op = r.args[0];
    if op == KIOSK_STATE {
        return kiosk::describe(out);
    }
    let who = kiosk::Who::of(caller.pid);
    let what = match op {
        KIOSK_SET => "start kiosk mode",
        KIOSK_OFF => "leave kiosk mode",
        _ => return Err(NtStatus::INVALID_PARAMETER),
    };
    if !caller.elevated {
        kiosk::refused(&who, what);
        return Err(NtStatus::PRIVILEGE_NOT_HELD);
    }
    if op == KIOSK_OFF {
        return kiosk::leave(&who);
    }
    let mut buf = [0u8; MAX_TEXT];
    let text = ascii(&r.text, &mut buf).ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
    let (program, args) = split_program(text);
    if program.is_empty() {
        return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
    }
    let (path, own) = resolve(program, &caller.desk.shell)?;
    let mut joined = [0u8; MAX_TEXT + 64];
    let args = entry_args(own, args, &mut joined)?;
    let watchdog = match r.args[1] {
        -1 => kiosk::WATCHDOG_DEFAULT_S,
        s if s >= 0 => s as u32,
        _ => return Err(NtStatus::INVALID_PARAMETER),
    };
    kiosk::set(&who, path, args, watchdog)
}

/// The list outputs' version and header size.
pub const LIST_VERSION: u32 = 1;
pub const LIST_HEADER: usize = 8;
/// A window: HWND (u64), process id (u32), screen window id (u32), flags
/// (u32: 1 minimized, 2 maximized, 4 active, 8 snapped), the outer
/// rectangle x, y, width, height (4 x i32), the title's length (u32) and
/// the title (128 UTF-16 units).
pub const WINDOW_ENTRY: usize = 40 + 2 * desktop::LISTED_TITLE;
/// A start menu program: the name's and the path's lengths (2 x u32), the
/// name (32 UTF-16 units) and the path (128).
pub const PROGRAM_ENTRY: usize = 8 + 2 * PROGRAM_NAME + 2 * PROGRAM_PATH;
/// A notification-area icon: HWND (u64), icon id (u32), process id
/// (u32), version (u32), flags (u32: 1 hidden), the screen rectangle x,
/// y, width, height (4 x i32; zero when hidden), the tip's length (u32)
/// and the tip (128 UTF-16 units).
pub const TRAY_ENTRY: usize = 44 + 2 * desktop::tray::TIP_LEN;
const PROGRAM_NAME: usize = 32;
const PROGRAM_PATH: usize = 128;

/// A decoded request.
#[derive(Debug, PartialEq, Eq)]
pub struct Request {
    pub action: u32,
    pub hwnd: u64,
    pub args: [i32; 4],
    pub text: Vec<u16>,
}

impl Request {
    /// Decodes a request: STATUS_INVALID_PARAMETER for another version, a
    /// short buffer or a text too long.
    pub fn parse(b: &[u8]) -> Result<Request, NtStatus> {
        let u32_at = |at: usize| -> Result<u32, NtStatus> {
            let bytes = b.get(at..at + 4).ok_or(NtStatus::INVALID_PARAMETER)?;
            Ok(u32::from_le_bytes(bytes.try_into().map_err(|_| NtStatus::INVALID_PARAMETER)?))
        };
        if b.len() < REQUEST_HEADER || u32_at(0)? != REQUEST_VERSION {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let len = u32_at(32)? as usize;
        if len > MAX_TEXT || b.len() < REQUEST_HEADER + 2 * len {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let mut text = Vec::new();
        text.try_reserve_exact(len).map_err(|_| NtStatus::NO_MEMORY)?;
        let units = &b[REQUEST_HEADER..REQUEST_HEADER + 2 * len];
        text.extend(units.chunks_exact(2).map(|u| u16::from_le_bytes([u[0], u[1]])));
        let mut hwnd = [0u8; 8];
        hwnd.copy_from_slice(&b[8..16]);
        Ok(Request {
            action: u32_at(4)?,
            hwnd: u64::from_le_bytes(hwnd),
            args: [u32_at(16)? as i32, u32_at(20)? as i32, u32_at(24)? as i32, u32_at(28)? as i32],
            text,
        })
    }
}

/// The window action a request asks for (None: not a window action).
pub fn window_action(r: &Request) -> Result<Option<Action>, NtStatus> {
    Ok(Some(match r.action {
        ACTION_ACTIVATE => Action::Activate,
        ACTION_MINIMIZE => Action::Minimize,
        ACTION_MAXIMIZE => Action::Maximize,
        ACTION_RESTORE => Action::Restore,
        ACTION_CLOSE => Action::Close,
        ACTION_SNAP => Action::Snap(match r.args[0] {
            0 => SnapTo::Left,
            1 => SnapTo::Right,
            2 => SnapTo::Up,
            3 => SnapTo::Down,
            _ => return Err(NtStatus::INVALID_PARAMETER),
        }),
        ACTION_MOVE => {
            let [x, y, w, h] = r.args;
            if w <= 0 || h <= 0 {
                return Err(NtStatus::INVALID_PARAMETER);
            }
            Action::Place { x, y, w: w as u32, h: h as u32 }
        }
        _ => return Ok(None),
    }))
}

/// Who asks (GalaDesktopAction's caller): its process and integrity
/// level for UIPI, the primary token Start gives the program (a copy of
/// the caller's) and its session's desktop: window actions and lists
/// never leave it (ROADMAP RS step B2; another session's HWND is no
/// window, STATUS_INVALID_HANDLE).
pub struct Caller {
    pub pid: u32,
    pub level: u32,
    /// Its primary token is elevated (ACTION_RESTART's check).
    pub elevated: bool,
    pub token: Option<super::object::ObjectRef>,
    pub desk: crate::mm::heap::KArc<super::session::Desk>,
}

/// Runs request `r` for `caller`; what it writes to the caller. A window
/// action needs the caller to pass UIPI against the window's process (an
/// equal or higher integrity level: STATUS_ACCESS_DENIED otherwise);
/// `level_of` gives a process's level (None: it has ended).
pub fn run(
    r: &Request,
    caller: &Caller,
    level_of: impl Fn(u32) -> Option<u32>,
) -> Result<Vec<u8>, NtStatus> {
    let mut out = Vec::new();
    if let Some(action) = window_action(r)? {
        // Without shasha nothing is on the screen to act on (checked
        // before the window, so a server always says so).
        let shell = &caller.desk.shell;
        if !desktop::has_shell(shell) {
            return Err(NtStatus::NOT_SUPPORTED);
        }
        let info = caller.desk.windows.query(r.hwnd).ok_or(NtStatus::INVALID_HANDLE)?;
        if info.desktop == 0 {
            return Err(NtStatus::INVALID_HANDLE);
        }
        let level = level_of(info.pid).ok_or(NtStatus::INVALID_HANDLE)?;
        let from = super::window::Sender { pid: caller.pid, level: caller.level };
        if !super::window::may_act_on(from, info.pid, level) {
            return Err(NtStatus::ACCESS_DENIED);
        }
        desktop::window_action(shell, u64::from(info.pid), info.desktop, action)?;
        return Ok(out);
    }
    match r.action {
        ACTION_START => {
            let pid = start(&r.text, caller.token.clone(), &caller.desk.shell)?;
            out.try_extend_from_slice(&pid.to_le_bytes()).map_err(|_| NtStatus::NO_MEMORY)?;
        }
        ACTION_WINDOWS => {
            let listed = desktop::list_windows(&caller.desk.shell)?;
            list_header(&mut out, listed.len())?;
            for w in &listed {
                let hwnd = caller.desk.windows.hwnd_of_desktop(w.owner as u32, w.id).unwrap_or(0);
                window_entry(&mut out, hwnd, w)?;
            }
        }
        ACTION_PROGRAMS => {
            if !desktop::has_shell(&caller.desk.shell) {
                return Err(NtStatus::NOT_SUPPORTED);
            }
            let programs = desktop::start_menu();
            list_header(&mut out, programs.len())?;
            for (name, path, _) in &programs {
                program_entry(&mut out, name, path)?;
            }
        }
        ACTION_TRAY => {
            let icons = desktop::tray_list(&caller.desk.shell)?;
            list_header(&mut out, icons.len())?;
            for icon in &icons {
                tray_entry(&mut out, icon)?;
            }
        }
        ACTION_TRAY_CLICK => {
            let button = match r.args[1] {
                0 => desktop::tray::Button::Left,
                1 => desktop::tray::Button::Right,
                _ => return Err(NtStatus::INVALID_PARAMETER),
            };
            // The clicked icon's window must pass UIPI, as a window's.
            if !desktop::has_shell(&caller.desk.shell) {
                return Err(NtStatus::NOT_SUPPORTED);
            }
            let info = caller.desk.windows.query(r.hwnd).ok_or(NtStatus::INVALID_HANDLE)?;
            let level = level_of(info.pid).ok_or(NtStatus::INVALID_HANDLE)?;
            let from = super::window::Sender { pid: caller.pid, level: caller.level };
            if !super::window::may_act_on(from, info.pid, level) {
                return Err(NtStatus::ACCESS_DENIED);
            }
            let key = desktop::tray::Key::Id(r.hwnd, r.args[0] as u32);
            desktop::tray_click(&caller.desk.shell, key, button)?;
        }
        ACTION_WALLPAPER => {
            let mut name = [0u8; 32];
            let name = ascii(&r.text, &mut name).ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
            desktop::set_wallpaper(&caller.desk.shell, name)?;
        }
        ACTION_LINUX_PROGRESS => {
            let mut name = [0u8; desktop::linux::NAME];
            let name = ascii(&r.text, &mut name).ok_or(NtStatus::INVALID_PARAMETER)?;
            let [state, percent, ..] = r.args;
            linux_progress_noted(name, state, percent);
            desktop::linux_progress(&caller.desk.shell, name.as_bytes(), state, percent)?;
        }
        ACTION_SETUP_STEP => setup_step_noted(caller.pid, r)?,
        ACTION_WIFI_STATE => desktop::wifi_state(&caller.desk.shell, caller.pid.into(), &r.text)?,
        ACTION_WIFI_NOTE => wifi_noted(caller.pid, r),
        ACTION_WIFI_SECRET => {
            desktop::wifi_secret(&caller.desk.shell, caller.pid.into(), &r.text, &mut out)?
        }
        ACTION_RESTART => restart(caller)?,
        ACTION_KIOSK => kiosk(r, caller, &mut out)?,
        ACTION_INSTALL_PROGRESS => {
            let mut id = [0u8; MAX_ID];
            let id = ascii(&r.text, &mut id).ok_or(NtStatus::INVALID_PARAMETER)?;
            let [state, percent, exit, _] = r.args;
            install_progress_noted(id, state, percent, exit);
            desktop::install_progress(&caller.desk.shell, id.as_bytes(), state, percent, exit)?;
        }
        _ => return Err(NtStatus::INVALID_PARAMETER),
    }
    Ok(out)
}

fn push(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), NtStatus> {
    out.try_extend_from_slice(bytes).map_err(|_| NtStatus::NO_MEMORY)
}

fn list_header(out: &mut Vec<u8>, count: usize) -> Result<(), NtStatus> {
    push(out, &LIST_VERSION.to_le_bytes())?;
    push(out, &(count as u32).to_le_bytes())
}

fn window_entry(out: &mut Vec<u8>, hwnd: u64, w: &desktop::Listed) -> Result<(), NtStatus> {
    push(out, &hwnd.to_le_bytes())?;
    push(out, &(w.owner as u32).to_le_bytes())?;
    push(out, &w.id.to_le_bytes())?;
    push(out, &w.flags.to_le_bytes())?;
    for v in w.rect {
        push(out, &v.to_le_bytes())?;
    }
    push(out, &(w.title_len as u32).to_le_bytes())?;
    for c in w.title {
        push(out, &c.to_le_bytes())?;
    }
    Ok(())
}

fn tray_entry(out: &mut Vec<u8>, t: &desktop::TrayListed) -> Result<(), NtStatus> {
    push(out, &t.hwnd.to_le_bytes())?;
    push(out, &t.uid.to_le_bytes())?;
    push(out, &(t.owner as u32).to_le_bytes())?;
    push(out, &t.version.to_le_bytes())?;
    push(out, &u32::from(t.hidden).to_le_bytes())?;
    for v in [t.rect.x, t.rect.y, t.rect.w, t.rect.h] {
        push(out, &(v as i32).to_le_bytes())?;
    }
    push(out, &(t.tip_len as u32).to_le_bytes())?;
    for c in t.tip {
        push(out, &c.to_le_bytes())?;
    }
    Ok(())
}

fn program_entry(out: &mut Vec<u8>, name: &str, path: &str) -> Result<(), NtStatus> {
    let (n, p) = (name.len().min(PROGRAM_NAME), path.len().min(PROGRAM_PATH));
    push(out, &(n as u32).to_le_bytes())?;
    push(out, &(p as u32).to_le_bytes())?;
    for (text, room) in [(name, PROGRAM_NAME), (path, PROGRAM_PATH)] {
        let mut units = [0u16; PROGRAM_PATH];
        for (u, b) in units.iter_mut().zip(text.bytes().take(room)) {
            *u = u16::from(b);
        }
        for u in &units[..room] {
            push(out, &u.to_le_bytes())?;
        }
    }
    Ok(())
}

/// `text` as ASCII in `buf` (None: not ASCII, or too long).
fn ascii<'a>(text: &[u16], buf: &'a mut [u8]) -> Option<&'a str> {
    if text.len() > buf.len() {
        return None;
    }
    for (b, &c) in buf.iter_mut().zip(text) {
        *b = u8::try_from(c).ok().filter(u8::is_ascii)?;
    }
    core::str::from_utf8(&buf[..text.len()]).ok()
}

/// Splits Start's text into the program and its arguments: the program
/// runs to the first space, or is quoted.
pub fn split_program(text: &str) -> (&str, &str) {
    let text = text.trim_start();
    if let Some(rest) = text.strip_prefix('"') {
        return match rest.find('"') {
            Some(end) => (&rest[..end], rest[end + 1..].trim_start()),
            None => (rest, ""),
        };
    }
    match text.find(' ') {
        Some(at) => (&text[..at], text[at + 1..].trim_start()),
        None => (text, ""),
    }
}

/// Where Start looks for a program named without a path, in order.
const SEARCH: [&str; 3] = ["C:\\gala\\", "C:\\", "C:\\Windows\\System32\\"];

/// Starts the program `text` names (a path on C:, a start menu name, or a
/// file name found in SEARCH, `.exe` added if missing), with the rest of
/// `text` as its arguments (after a start menu entry's own, as a
/// shortcut's Arguments come before what is added to them), under
/// primary token `token` (see `start_path`); its process id.
/// STATUS_OBJECT_NAME_NOT_FOUND when there is no such program.
pub fn start(
    text: &[u16],
    token: Option<super::object::ObjectRef>,
    shell: &desktop::Shell,
) -> Result<u64, NtStatus> {
    let mut buf = [0u8; MAX_TEXT];
    let text = ascii(text, &mut buf).ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
    let (program, args) = split_program(text);
    if program.is_empty() {
        return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
    }
    let (path, own) = resolve(program, shell)?;
    let mut joined = [0u8; MAX_TEXT + 64];
    start_path(path, entry_args(own, args, &mut joined)?, None, token)
}

/// A start menu entry's own arguments (`own`, a shortcut's Arguments),
/// then those given after its name, in `buf`.
fn entry_args<'b>(own: &str, args: &'b str, buf: &'b mut [u8]) -> Result<&'b str, NtStatus> {
    if own.is_empty() {
        return Ok(args);
    }
    let sep: &[u8] = if args.is_empty() { b"" } else { b" " };
    join(buf, &[own.as_bytes(), sep, args.as_bytes()]).ok_or(NtStatus::BUFFER_TOO_SMALL)
}

/// Starts the program at `path` in `directory` (a start menu tile's
/// "Start in", `desktop::Program::start_directory`; None: the program's
/// own directory) (shasha's start menu: `token` None, the boot user;
/// `gala start`: a copy of the caller's primary token); its process id,
/// logged.
pub fn start_path(
    path: &'static str,
    args: &str,
    directory: Option<&str>,
    token: Option<super::object::ObjectRef>,
) -> Result<u64, NtStatus> {
    match super::process::launch(path, args, directory, token, None) {
        Ok(pid) => {
            crate::info!("desktop: started {path} (pid {pid})");
            Ok(pid)
        }
        Err(e) => {
            crate::warn!("desktop: cannot start {path}: {e:?}");
            Err(e)
        }
    }
}

/// What a start menu tile does (`menu_request`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MenuRequest {
    /// Start the program at its path with this index (it exists), with
    /// the entry's arguments.
    Start(usize),
    /// Install its package: `gala install <id>`.
    Install(&'static str),
    /// Ask the page for its package (`platform::package_ask`), then start
    /// it.
    Fetch(&'static str),
    /// Nothing: one of gala's own programs whose file is gone.
    Missing,
}

/// What a click on `program`'s tile does, `exists` saying whether a path
/// exists: start the program where it is, else install its package (a
/// winget package's `gala install`, a page's package asked of the page).
pub fn menu_request(
    program: &desktop::Program,
    exists: &mut impl FnMut(&str) -> bool,
) -> MenuRequest {
    match (program.find(exists, &mut [0; 260]), program.package) {
        (Some((i, _)), _) => MenuRequest::Start(i),
        (None, Some(desktop::Package::Winget(id))) => MenuRequest::Install(id),
        (None, Some(desktop::Package::Page(name))) => MenuRequest::Fetch(name),
        (None, None) => MenuRequest::Missing,
    }
}

/// Where gala's own programs are that the start menu runs: gala.exe for
/// `gala install`, conhost.exe for console windows (System32 as kernel32's
/// CreatePseudoConsole looks there, else the boot modules' C:\gala).
const GALA_EXE: &[&str] = &["C:\\gala\\gala.exe"];
/// gala's graphical installer, which "Install gala" runs.
const INSTALLER_EXE: &[&str] = &["C:\\gala\\installer.exe"];
const CONHOST_EXE: &[&str] = &["%SystemRoot%\\System32\\conhost.exe", "C:\\gala\\conhost.exe"];

/// gala's conhost.exe, where it is (System32's, else C:\gala's): the
/// host of a console window (nt::conattach starts one too).
pub fn conhost_exe() -> Option<&'static str> {
    first_existing(CONHOST_EXE)
}

/// The first of `paths` that exists (expanded; interned).
fn first_existing(paths: &'static [&'static str]) -> Option<&'static str> {
    let p = desktop::Program {
        name: "",
        paths,
        arguments: "",
        start_in: "",
        colors: (0, 0),
        package: None,
    };
    let mut buf = [0; 260];
    let (_, path) = p.find(&mut |path| super::process::program_exists(path), &mut buf)?;
    super::process::intern(path).ok()
}

/// The token a start menu tile starts its program with: None (the boot
/// user's, whose session is the console's) unless the boot user is
/// SYSTEM (`as=system`), whose own token is session 0's: then SYSTEM's in
/// the menu's session, so the program's windows are on the desktop whose
/// menu started it, not on session 0's, which nothing shows.
fn menu_token(session: u32) -> Result<Option<super::object::ObjectRef>, NtStatus> {
    if !super::token::boot_system() {
        return Ok(None);
    }
    let mut data = super::token::TokenData::system()?;
    data.session = session;
    let token = super::object::KObject::new(super::object::ObjectBody::Token(
        super::token::Token::new(data),
    ))
    .map_err(|_| NtStatus::NO_MEMORY)?;
    Ok(Some(token))
}

/// A desktop's start menu asked for `program` (the mouse or keys on the
/// console, or injected input): started as the boot user, whose session
/// is the console's at boot; a catalog entry not installed yet runs
/// `gala install <id>` instead. A console program gets a console window
/// (`start_in_window`). Logged, with a `window` event `start menu`.
/// Another session's start menu starts nothing yet: a session has no
/// user of its own until B4's session manager (ROADMAP RS), so a program
/// started for it would land in session 1.
pub fn start_from_menu(session: u32, launch: desktop::Launch) {
    let program = match launch {
        desktop::Launch::Program(p) => p,
        desktop::Launch::Wifi(r) => {
            start_wifi(session, r);
            return;
        }
        desktop::Launch::Linux(r) => {
            if session == super::session::CONSOLE {
                start_linux(session, r);
            } else {
                crate::warn!(
                    "desktop: session {session}'s start menu asked for {r:?}: not started (a session other than {} has no user to start it as yet)",
                    super::session::CONSOLE
                );
                super::ledger::record("start menu", "session without a user", session.into());
            }
            return;
        }
    };
    if session != super::session::CONSOLE {
        crate::warn!(
            "desktop: session {session}'s start menu asked for {}: not started (a session other than {} has no user to start it as yet)",
            program.name,
            super::session::CONSOLE
        );
        super::ledger::record("start menu", "session without a user", session.into());
        desktop::install_started(session, program, None);
        return;
    }
    // Existence again, now: an install may have finished since the menu
    // was drawn.
    let request = menu_request(program, &mut |path| super::process::program_exists(path));
    let (op, target, started) = match request {
        MenuRequest::Start(_) if program.name == desktop::INSTALL_GALA => {
            ("install gala", INSTALLER_EXE[0], install_gala(session))
        }
        MenuRequest::Start(i) => {
            let mut buf = [0u8; 260];
            let raw = program.paths.get(i).copied().unwrap_or("");
            let path = super::process::expand_environment(raw, &mut buf)
                .and_then(|p| super::process::intern(p).ok());
            let Some(path) = path else {
                crate::warn!("desktop: start menu: no memory to start {}", program.name);
                desktop::install_started(session, program, None);
                return;
            };
            // Its "Start in", as the boot user's environment expands it
            // (the user the tile starts as: their profile for Command
            // Prompt), else the target's own directory.
            let mut dir = [0u8; 260];
            let directory = program
                .start_directory(path, &mut dir)
                .and_then(|d| super::process::intern(d).ok());
            let Some(directory) = directory else {
                crate::warn!(
                    "desktop: start menu: {}'s start-in directory {:?} does not fit or no memory",
                    program.name,
                    program.start_in
                );
                desktop::install_started(session, program, None);
                return;
            };
            let args = program.arguments;
            let sep = if args.is_empty() { "" } else { " " };
            crate::info!(
                "desktop: start menu starts {}: {path}; command line \"{path}\"{sep}{args}; in {directory}",
                program.name
            );
            // A shortcut whose "Start in" is not a directory starts
            // nothing: CreateProcess fails with ERROR_DIRECTORY.
            if super::process::directory_exists(directory) {
                let started = match menu_token(session) {
                    Ok(token) => start_in_window_as(path, args, Some(directory), token, None),
                    Err(e) => Err(e),
                };
                ("start", path, started)
            } else {
                crate::warn!(
                    "desktop: start menu: {} not started: its start-in directory {directory} ({}) is not a directory",
                    program.name,
                    program.start_in
                );
                ("start", path, Err(NtStatus::NOT_A_DIRECTORY))
            }
        }
        MenuRequest::Fetch(name) => {
            crate::info!(
                "desktop: start menu: {} is not installed: the page's package {name} is asked for",
                program.name
            );
            let asked = super::platform::package_ask(name, session, program);
            let progress = match asked {
                Ok(()) => desktop::pkg::Progress::Resolving,
                Err(code) => {
                    crate::warn!(
                        "desktop: start menu: {}: the page's package {name} was not asked for: {}",
                        program.name,
                        desktop::pkg::page_failure(code).unwrap_or("no reason known")
                    );
                    super::ledger::record("start menu", "page package not asked for", 0);
                    desktop::pkg::Progress::Failed(code)
                }
            };
            desktop::package_progress(session, program, Some(progress));
            ("fetch", name, asked.map(|()| 0).map_err(|_| NtStatus::NOT_SUPPORTED))
        }
        MenuRequest::Install(id) => {
            let Some(gala) = first_existing(GALA_EXE) else {
                crate::warn!(
                    "desktop: start menu cannot install {} ({id}): no gala.exe at {}",
                    program.name,
                    GALA_EXE[0]
                );
                desktop::install_started(session, program, None);
                return;
            };
            crate::info!(
                "desktop: start menu: {} is not installed: {gala} install {id} (no window)",
                program.name
            );
            // No console window: the install says where it is through
            // ACTION_INSTALL_PROGRESS and the tile draws it, as a Linux
            // distribution's install does. Its output is still in the
            // log (a process without a console writes there).
            let mut buf = [0u8; 160];
            let started = match join(&mut buf, &[b"install ", id.as_bytes()]) {
                Some(args) => start_path(gala, args, None, None),
                None => Err(NtStatus::BUFFER_TOO_SMALL),
            };
            ("install", id, started)
        }
        MenuRequest::Missing => {
            crate::warn!(
                "desktop: start menu: {} is not on this machine (none of {:?} exists)",
                program.name,
                program.paths
            );
            ("missing", "", Err(NtStatus::OBJECT_NAME_NOT_FOUND))
        }
    };
    let (pid, status) = match started {
        Ok(pid) => (pid, 0),
        Err(e) => (0, e.0),
    };
    crate::events::emit(
        crate::events::Category::Window,
        "start menu",
        format_args!(
            r#""op":"{op}","session":{session},"name":{},"target":{},"pid":{pid},"status":{status}"#,
            crate::events::Str(program.name),
            crate::events::Str(target)
        ),
    );
    // The tile hears what became of the install it asked for: a pid to
    // wait for a word from, or nothing to wait for at all (a program
    // that is not on this machine and has no package, `MenuRequest`'s
    // Missing, ends here too).
    if matches!(op, "install" | "missing") {
        desktop::install_started(session, program, (status == 0).then_some(pid));
    }
}

/// The network flyout's `gala wifi` command (`desktop::wifi::Request`),
/// as the boot user, without a window (its output is in the log). A
/// connect with the password typed starts suspended: the shell binds the
/// password to the new process (`desktop::wifi_bind`) before it runs, so
/// no other process can take it.
fn start_wifi(session: u32, r: desktop::wifi::Request) {
    let Some(desk) = super::session::desk(session) else { return };
    let with_password = r.op == desktop::wifi::Op::ConnectWithPassword;
    let refused = |why: &str| {
        crate::warn!("desktop: wifi flyout: {:?} {} not run: {why}", r.op, r.ssid);
        if with_password {
            desktop::wifi_bind(&desk.shell, None);
        }
    };
    if session != super::session::CONSOLE {
        refused("a session other than the console's has no user to run it as yet");
        return;
    }
    let Some(gala) = first_existing(GALA_EXE) else {
        refused("no gala.exe at C:\\gala");
        return;
    };
    let mut buf = [0u8; 200];
    let Some(args) = r.args(&mut buf) else {
        refused("the SSID does not fit a command line");
        return;
    };
    let (pid, status) = match super::process::launch_suspended(gala, args, None) {
        Ok((process, thread)) => {
            if with_password {
                desktop::wifi_bind(&desk.shell, Some(process.id));
            }
            super::thread::resume(&thread);
            crate::info!("desktop: wifi flyout runs {gala} {args} (pid {})", process.id);
            (process.id, 0)
        }
        Err(e) => {
            refused("it could not start");
            crate::warn!("desktop: wifi flyout: cannot start {gala}: {e:?}");
            (0, e.0)
        }
    };
    crate::events::emit(
        crate::events::Category::Window,
        "wifi flyout",
        format_args!(
            r#""session":{session},"op":"run","args":{},"pid":{pid},"status":{status}"#,
            crate::events::Str(args)
        ),
    );
}

/// Starts `gala wifi agent` for the console's desktop (boot, when it has
/// a shell and there is a wireless adapter): the network icon's source.
/// Suspended until the shell knows it as its agent, so its first
/// WifiState is taken.
pub fn start_wifi_agent() {
    let Some(desk) = super::session::desk(super::session::CONSOLE) else { return };
    if let Some(pid) = desktop::wifi_agent_of(&desk.shell) {
        crate::info!(
            "desktop: the network icon's agent (pid {pid}) came across the handover: not started \
             again"
        );
        return;
    }
    let Some(gala) = first_existing(GALA_EXE) else {
        crate::warn!("desktop: no network icon: no gala.exe at {} to run its agent", GALA_EXE[0]);
        return;
    };
    match super::process::launch_suspended(gala, "wifi agent", None) {
        Ok((process, thread)) => {
            desktop::set_wifi_agent(&desk.shell, process.id);
            super::thread::resume(&thread);
            crate::info!(
                "desktop: the network icon's agent: {gala} wifi agent (pid {})",
                process.id
            );
        }
        Err(e) => crate::warn!("desktop: cannot start the network icon's agent {gala}: {e:?}"),
    }
}

/// The start menu's "Install gala" (ROADMAP IN step 4): the graphical
/// installer (installer.exe, a GUI program: no console window) with the
/// boot user's full token once UAC's consent prompt says yes
/// (`nt::elevate`, no one waiting for the outcome: the request's lines
/// and event say it). A boot user who is elevated already (`as=system`)
/// needs no prompt. The installer's pid when it started at once; 0 when
/// UAC was asked (the `elevation` event and `elevate:` lines go on from
/// there). `gala setup` stays the command line's installer.
fn install_gala(session: u32) -> Result<u64, NtStatus> {
    let Some(gala) = first_existing(INSTALLER_EXE) else {
        crate::warn!(
            "desktop: start menu cannot install gala: no installer at {}",
            INSTALLER_EXE[0]
        );
        return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
    };
    let own = super::token::for_new_process(None)?;
    match super::elevate::full_token(&own) {
        Ok(full) => {
            let desk = super::session::desk(session).ok_or(NtStatus::INVALID_DEVICE_STATE)?;
            crate::info!("desktop: start menu: {} asks UAC for {gala}", desktop::INSTALL_GALA);
            super::elevate::ask(&desk, gala, "", full, 0, None).map(|_| 0)
        }
        Err(NtStatus::NO_SUCH_LOGON_SESSION) if super::elevate::is_elevated(&own) => {
            crate::info!("desktop: start menu: {gala}, elevated already (no prompt)");
            start_in_window_as(gala, "", None, Some(own), None)
        }
        Err(e) => {
            crate::warn!(
                "desktop: start menu cannot install gala: no administrator's token to elevate to ({e:?})"
            );
            Err(e)
        }
    }
}

/// wsl.exe, where Windows has it.
const WSL_EXE: &[&str] = &["%SystemRoot%\\System32\\wsl.exe"];
/// LD step 6's desktop session, in the distribution (rootful Xwayland on
/// display :1 as one window, twm and an xterm: user/lx/xdesktop).
const DESKTOP_SESSION: &str = "/lx/xdesktop/session.sh";

/// The `linux_mirror=` boot option: suggestions are fetched from
/// `<mirror>/<file name>` (the scenario's host).
static MIRROR: crate::sync::IrqMutex<Option<&'static str>> = crate::sync::IrqMutex::new(None);

/// `linux_mirror=<base URL>` (percent-decoded by the caller, interned).
pub fn set_linux_mirror(url: &'static str) {
    *MIRROR.lock() = Some(url);
}

/// LinuxProgress logged when its state changes (and each tenth of a
/// download), with a `window` event.
fn linux_progress_noted(name: &str, state: i32, percent: i32) {
    use core::sync::atomic::{AtomicI32, Ordering};
    static LAST: AtomicI32 = AtomicI32::new(-1);
    let key = state * 1000 + if state == 0 { percent / 10 } else { 0 };
    if LAST.swap(key, Ordering::Relaxed) == key {
        return;
    }
    let what = match state {
        0 => "downloading",
        1 => "importing",
        2 => "installed",
        3 => "failed",
        _ => "unknown state",
    };
    crate::info!("desktop: start menu: Linux distribution {name}: {what} ({percent}%)");
    crate::events::emit(
        crate::events::Category::Window,
        "start menu",
        format_args!(
            r#""op":"linux progress","name":{},"state":"{what}","percent":{percent}"#,
            crate::events::Str(name)
        ),
    );
}

/// The longest package id a progress report carries (winget's ids are
/// `Publisher.Package[.Variant]`; the catalog's longest is far shorter).
const MAX_ID: usize = 128;

/// InstallProgress logged when its state changes (and each tenth of a
/// download), with a `window` event. The failure says gala's exit code
/// and what it stands for; which step failed is in gala's own line
/// above it, since a tile's install has no window to show it in.
fn install_progress_noted(id: &str, state: i32, percent: i32, exit: i32) {
    use core::sync::atomic::{AtomicI32, Ordering};
    static LAST: AtomicI32 = AtomicI32::new(-1);
    let key = state * 1000 + if state == 1 { percent / 10 } else { 0 };
    if LAST.swap(key, Ordering::Relaxed) == key {
        return;
    }
    let what = match state {
        0 => "resolving",
        1 => "downloading",
        2 => "installing",
        3 => "installed",
        4 => "failed",
        _ => "unknown state",
    };
    if state == 4 {
        // What the code stands for when it stands for something; gala's
        // own line above says which step failed either way.
        match desktop::pkg::install_failure(exit) {
            Some(why) => {
                crate::info!("desktop: start menu: install {id}: failed (gala exit {exit}: {why})");
            }
            None => crate::info!("desktop: start menu: install {id}: failed (gala exit {exit})"),
        }
    } else {
        crate::info!("desktop: start menu: install {id}: {what} ({percent}%)");
    }
    crate::events::emit(
        crate::events::Category::Window,
        "start menu",
        format_args!(
            r#""op":"install progress","name":{},"state":"{what}","percent":{percent},"exit":{exit}"#,
            crate::events::Str(id)
        ),
    );
}

/// What the start menu's Linux section asked for: an install (`gala
/// linux-install <name> <url>`, no window: its progress is on the tile),
/// a distribution's desktop (wsl.exe running LD step 6's session, no
/// window of its own), a terminal (`wsl -d <name>` in a console window)
/// or an application (`wsl -d <name> --exec <its Exec>`). Logged, with a
/// `window` event `start menu` (op `linux install`, `linux desktop`,
/// `linux terminal`, `linux app`).
pub fn start_linux(session: u32, r: desktop::linux::Request) {
    use desktop::linux::{Request, SUGGESTIONS, exec_words, source_url, valid_name};
    let name = match r {
        Request::Install(n, _)
        | Request::Desktop(n)
        | Request::Terminal(n)
        | Request::App(n, _) => n,
    };
    let name_text = name.as_str();
    if !valid_name(name.as_bytes()) {
        crate::warn!("desktop: start menu: {name_text:?} is not a distribution's name");
        return;
    }
    let mut args = [0u8; 512];
    let (op, program, args, window): (&str, Option<&'static str>, Option<&str>, bool) = match r {
        Request::Install(_, s) => {
            let mirror = *MIRROR.lock();
            let mut url = [0u8; 300];
            let url = SUGGESTIONS.get(s).and_then(|s| source_url(s, mirror, &mut url));
            let args = url.and_then(|u| {
                join(&mut args, &[b"linux-install ", name.as_bytes(), b" ", u.as_bytes()])
            });
            ("linux install", first_existing(GALA_EXE), args, false)
        }
        Request::Desktop(_) => {
            // The session is gala's script in the distribution (the
            // stand-in rootfs carries it); without it nothing starts.
            let has = desktop::distro_root_of(name.as_bytes()).is_some_and(|root| {
                crate::lx::file::resolve_in(root, DESKTOP_SESSION.as_bytes(), true)
                    .is_ok_and(|f| f.node.is_some())
            });
            if !has {
                crate::warn!(
                    "desktop: start menu: {name_text} has no desktop session ({DESKTOP_SESSION} is not in it): not started"
                );
                super::ledger::record("start menu", "linux desktop session missing", 0);
                crate::events::emit(
                    crate::events::Category::Window,
                    "start menu",
                    format_args!(
                        r#""op":"linux desktop","session":{session},"name":{},"target":"{DESKTOP_SESSION}","pid":0,"status":{}"#,
                        crate::events::Str(name_text),
                        NtStatus::OBJECT_NAME_NOT_FOUND.0
                    ),
                );
                return;
            }
            let args = join(
                &mut args,
                &[b"-d ", name.as_bytes(), b" --exec /bin/sh ", DESKTOP_SESSION.as_bytes()],
            );
            ("linux desktop", first_existing(WSL_EXE), args, false)
        }
        Request::Terminal(_) => (
            "linux terminal",
            first_existing(WSL_EXE),
            join(&mut args, &[b"-d ", name.as_bytes()]),
            true,
        ),
        Request::App(_, app) => {
            // --exec's words, each quoted (CommandLineToArgvW's rules; a
            // word with a quote of its own is left out).
            let mut n = 0;
            let mut ok = true;
            let mut put = |part: &[u8]| {
                ok &= args.get_mut(n..n + part.len()).map(|s| s.copy_from_slice(part)).is_some();
                n += part.len();
            };
            put(b"-d ");
            put(name.as_bytes());
            put(b" --exec");
            for word in exec_words(app.exec.as_bytes()).iter().filter(|w| !w.contains(&b'"')) {
                put(b" \"");
                put(word);
                put(b"\"");
            }
            let a = if ok { core::str::from_utf8(&args[..n]).ok() } else { None };
            ("linux app", first_existing(WSL_EXE), a, false)
        }
    };
    let target = match r {
        Request::App(_, app) => app.name,
        _ => desktop::linux::Text::cut(op),
    };
    let started = match (program, args) {
        (Some(program), Some(args)) => {
            crate::info!("desktop: start menu: {op} {name_text}: {program} {args}");
            if window {
                start_in_window(program, args, None)
            } else {
                start_path(program, args, None, None)
            }
        }
        (None, _) => {
            crate::warn!(
                "desktop: start menu: {op} {name_text}: no {}",
                if matches!(r, Request::Install(..)) { GALA_EXE[0] } else { WSL_EXE[0] }
            );
            Err(NtStatus::OBJECT_NAME_NOT_FOUND)
        }
        (Some(_), None) => {
            crate::warn!("desktop: start menu: {op} {name_text}: its command line does not fit");
            Err(NtStatus::BUFFER_TOO_SMALL)
        }
    };
    let (pid, status) = match started {
        Ok(pid) => (pid, 0),
        Err(e) => (0, e.0),
    };
    crate::events::emit(
        crate::events::Category::Window,
        "start menu",
        format_args!(
            r#""op":"{op}","session":{session},"name":{},"target":{},"pid":{pid},"status":{status}"#,
            crate::events::Str(name_text),
            crate::events::Str(target.as_str())
        ),
    );
    // As a package's install does, the tile hears what became of it.
    if matches!(r, Request::Install(..)) {
        desktop::linux_install_started(session, name, (status == 0).then_some(pid));
    }
}

/// Starts the program at `path` with `args` as the boot user (`start_path`)
/// and, when it is a console program, in a new console window: a console
/// session hosted by conhost.exe, started first with the session's id and
/// the program's file name, as `console=` does at boot. On Windows a
/// console program started from Explorer gets its own console the same
/// way (CreateProcess without a console to inherit), and the console is
/// there before the program runs: so here the program waits (`WAITING`)
/// until its host is input idle, its window up and painted
/// (`console_host_idle`), and is dropped if the host ends before that
/// (`console_host_ended`). A console program's process id is therefore
/// its host's (the program's own is logged when it starts).
fn start_in_window(
    path: &'static str,
    args: &str,
    directory: Option<&'static str>,
) -> Result<u64, NtStatus> {
    start_in_window_as(path, args, directory, None, None)
}

/// `start_in_window` in `directory` (None: the program's own; the
/// program's, not its console host's, which starts in its own) under
/// primary token `token` (None: the boot user's),
/// the console's host under it too (an elevated program's console is
/// not a process the filtered token may write to, as on Windows).
/// `reply` (UAC's GalaElevate, `nt::elevate`) hears the program's
/// process once it is started, or why it was not: at once for a GUI
/// program, when its console window is ready for a console one. On an
/// error returned here `reply` has heard nothing: the caller tells it.
pub fn start_in_window_as(
    path: &'static str,
    args: &str,
    directory: Option<&'static str>,
    token: Option<super::object::ObjectRef>,
    reply: Option<crate::mm::heap::KArc<super::elevate::Reply>>,
) -> Result<u64, NtStatus> {
    if !super::process::is_console_program(path)? {
        let Some(reply) = reply else { return start_path(path, args, directory, token) };
        let process = super::process::launch_process(path, args, directory, token, None)
            .inspect_err(|e| {
                crate::warn!("desktop: cannot start {path}: {e:?}");
            })?;
        let pid = process.id;
        crate::info!("desktop: started {path} (pid {pid})");
        reply.finish(Ok(process));
        return Ok(pid);
    }
    let Some(host) = first_existing(CONHOST_EXE) else {
        crate::warn!("desktop: no conhost.exe for {path}'s console window ({CONHOST_EXE:?})");
        return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
    };
    let session = super::conhost::create()?;
    match &token {
        Some(t) => session.set_user_of(t),
        None => session.set_user(&super::token::TokenData::boot()?),
    }
    let file = path.rsplit('\\').next().unwrap_or(path);
    // conhost.exe's arguments: the session's id and the program's name.
    let mut digits = [0u8; 10];
    let mut d = digits.len();
    let mut id = session.id;
    loop {
        d -= 1;
        digits[d] = b'0' + (id % 10) as u8;
        id /= 10;
        if id == 0 {
            break;
        }
    }
    let mut buf = [0u8; 128];
    let host_args =
        join(&mut buf, &[&digits[d..], b" ", file.as_bytes()]).ok_or(NtStatus::BUFFER_TOO_SMALL)?;
    let mut owned = Vec::new();
    owned.try_extend_from_slice(args.as_bytes()).map_err(|_| NtStatus::NO_MEMORY)?;
    // Reserved before the host starts, so that a host already idle cannot
    // find the list without room for its program.
    WAITING.lock().try_reserve(1).map_err(|_| NtStatus::NO_MEMORY)?;
    let host_pid = start_path(host, host_args, None, token.clone())?;
    let id = session.id;
    let waiting = Waiting {
        host: host_pid,
        path,
        args: owned,
        directory,
        session,
        since: super::platform::monotonic_ns(),
        token,
        reply,
    };
    WAITING.lock().try_push(waiting).map_err(|_| NtStatus::NO_MEMORY)?;
    crate::info!(
        "desktop: {path} waits for its console window (console {id}, {host} pid {host_pid})"
    );
    Ok(host_pid)
}

/// A console program `start_in_window` started a window for, waiting for
/// its host to be ready.
struct Waiting {
    host: u64,
    path: &'static str,
    args: Vec<u8>,
    /// Where it starts (None: its own directory).
    directory: Option<&'static str>,
    session: crate::mm::heap::KArc<super::conhost::Session>,
    /// When it began to wait (monotonic ns).
    since: u64,
    /// Its primary token (None: the boot user's) and who hears of its
    /// start (`start_in_window_as`).
    token: Option<super::object::ObjectRef>,
    reply: Option<crate::mm::heap::KArc<super::elevate::Reply>>,
}

static WAITING: crate::sync::IrqMutex<Vec<Waiting>> = crate::sync::IrqMutex::new(Vec::new());

/// Whether a console program still waits for its window (a handover
/// cannot carry the wait: `conhost::carry_refusal`).
pub fn console_launch_pending() -> bool {
    !WAITING.lock().is_empty()
}

/// Process `pid` has gone input idle for the first time
/// (GalaWindowIdle): if it is a console host a program waits for, its
/// window is up and painted, and the program starts in its console now.
/// Logged with how long it waited, and a `console` event `program start`.
pub fn console_host_idle(pid: u64) {
    let waiting = {
        let mut list = WAITING.lock();
        let Some(i) = list.iter().position(|w| w.host == pid) else { return };
        list.swap_remove(i)
    };
    let ms = super::platform::monotonic_ns().saturating_sub(waiting.since) / 1_000_000;
    let args = core::str::from_utf8(&waiting.args).unwrap_or("");
    let id = waiting.session.id;
    let path = waiting.path;
    let started = super::process::launch_process(
        path,
        args,
        waiting.directory,
        waiting.token,
        Some(waiting.session),
    );
    let (child, status) = match &started {
        Ok(child) => {
            let child = child.id;
            crate::info!(
                "desktop: started {path} (pid {child}) in its console window (console {id}, host pid {pid} ready after {ms} ms)"
            );
            (child, 0)
        }
        Err(e) => {
            crate::warn!(
                "desktop: cannot start {path} in its console window (console {id}): {e:?}"
            );
            (0, e.0)
        }
    };
    if let Some(reply) = waiting.reply {
        reply.finish(started);
    }
    crate::events::emit(
        crate::events::Category::Console,
        "program start",
        format_args!(
            r#""id":{id},"host":{pid},"target":{},"pid":{child},"waited_ms":{ms},"status":{status}"#,
            crate::events::Str(path)
        ),
    );
}

/// Process `pid` has ended: a program waiting for it as its console host
/// never starts (its console window never came up). Logged as a warning,
/// with a `console` event `program start` whose status is
/// STATUS_PROCESS_IS_TERMINATING.
pub fn console_host_ended(pid: u64) {
    let waiting = {
        let mut list = WAITING.lock();
        let Some(i) = list.iter().position(|w| w.host == pid) else { return };
        list.swap_remove(i)
    };
    let ms = super::platform::monotonic_ns().saturating_sub(waiting.since) / 1_000_000;
    let id = waiting.session.id;
    if let Some(reply) = &waiting.reply {
        reply.finish(Err(NtStatus::PROCESS_IS_TERMINATING));
    }
    crate::warn!(
        "desktop: {} not started: its console host (pid {pid}, console {id}) ended after {ms} ms, before its window was ready",
        waiting.path
    );
    crate::events::emit(
        crate::events::Category::Console,
        "program start",
        format_args!(
            r#""id":{id},"host":{pid},"target":{},"pid":0,"waited_ms":{ms},"status":{}"#,
            crate::events::Str(waiting.path),
            NtStatus::PROCESS_IS_TERMINATING.0
        ),
    );
}

/// `parts` one after another in `buf` (None: they do not fit).
fn join<'b>(buf: &'b mut [u8], parts: &[&[u8]]) -> Option<&'b str> {
    let mut n = 0;
    for part in parts {
        buf.get_mut(n..n + part.len())?.copy_from_slice(part);
        n += part.len();
    }
    core::str::from_utf8(&buf[..n]).ok()
}

/// The path of the program `name` names and the arguments that come
/// with it (see `start`; the start menu's names, with their entries'
/// arguments, when `shell`'s desktop is on the screen; none otherwise).
fn resolve(name: &str, shell: &desktop::Shell) -> Result<(&'static str, &'static str), NtStatus> {
    let mut path = [0u8; MAX_TEXT + 32];
    let has_drive = name.len() > 2 && name.as_bytes()[1] == b':';
    if !has_drive {
        // A start menu name.
        if desktop::has_shell(shell)
            && let Some(&(_, path, args)) =
                desktop::start_menu().iter().find(|(n, _, _)| n.eq_ignore_ascii_case(name))
        {
            return Ok((path, args));
        }
    }
    let exe = if name.len() > 4 && name[name.len() - 4..].eq_ignore_ascii_case(".exe") {
        ""
    } else {
        ".exe"
    };
    let dirs: &[&str] = if has_drive { &[""] } else { &SEARCH };
    for dir in dirs {
        for ext in ["", exe] {
            let mut n = 0;
            for part in [*dir, name, ext] {
                for b in part.bytes() {
                    if n == path.len() {
                        return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
                    }
                    path[n] = if b == b'/' { b'\\' } else { b };
                    n += 1;
                }
            }
            let candidate =
                core::str::from_utf8(&path[..n]).map_err(|_| NtStatus::OBJECT_NAME_NOT_FOUND)?;
            if super::process::program_exists(candidate) {
                let path = super::process::intern(candidate).map_err(|_| NtStatus::NO_MEMORY)?;
                return Ok((path, ""));
            }
        }
    }
    Err(NtStatus::OBJECT_NAME_NOT_FOUND)
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    fn request(action: u32, hwnd: u64, args: [i32; 4], text: &str) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&REQUEST_VERSION.to_le_bytes());
        b.extend_from_slice(&action.to_le_bytes());
        b.extend_from_slice(&hwnd.to_le_bytes());
        for a in args {
            b.extend_from_slice(&a.to_le_bytes());
        }
        let units: Vec<u16> = text.encode_utf16().collect();
        b.extend_from_slice(&(units.len() as u32).to_le_bytes());
        b.extend_from_slice(&[0; 4]);
        for u in units {
            b.extend_from_slice(&u.to_le_bytes());
        }
        b
    }

    #[test]
    fn a_setup_step_is_named_and_said() {
        let r =
            Request::parse(&request(ACTION_SETUP_STEP, 0, [4, 2, 0, 0], "partitioned")).unwrap();
        let said = |r: &Request, text| SetupLine::new(r, text).map(|l| std::format!("{l}"));
        assert_eq!(said(&r, "partitioned").unwrap(), "partition done (disk 0): partitioned");
        let r = Request::parse(&request(ACTION_SETUP_STEP, 0, [3, 3, -1, 2], "")).unwrap();
        assert_eq!(said(&r, "cannot read x").unwrap(), "release failed (error 2): cannot read x");
        // Every step and state user/setup sends has its name; no others.
        assert!((1..=12).all(|s| setup_step_name(s).is_some()));
        assert_eq!((setup_step_name(0), setup_step_name(13)), (None, None));
        assert!((0..=3).all(|s| setup_state_name(s).is_some()));
        let r = Request::parse(&request(ACTION_SETUP_STEP, 0, [13, 0, 0, 0], "")).unwrap();
        assert_eq!(said(&r, "").err(), Some(NtStatus::INVALID_PARAMETER));
        // Text as UTF-8, an unpaired surrogate replaced, cut where full.
        let mut buf = [0u8; 8];
        assert_eq!(utf8(&[0x61, 0xd800, 0x62], &mut buf), "a\u{fffd}b");
        assert_eq!(utf8(&[0xe9; 6], &mut buf), "\u{e9}\u{e9}\u{e9}\u{e9}");
    }

    #[test]
    fn a_start_menu_tile_starts_its_program_or_installs_its_package() {
        let find = |name: &str| desktop::PROGRAMS.iter().find(|p| p.name == name).unwrap();
        let none = &mut |_: &str| false;
        // Not installed: `gala install <id>`; gala's own program: nothing.
        assert_eq!(menu_request(find("7-Zip"), none), MenuRequest::Install("7zip.7zip"));
        assert_eq!(menu_request(find("Python"), none), MenuRequest::Install("Python.Python.3.13"));
        assert_eq!(menu_request(find("Command Prompt"), none), MenuRequest::Missing);
        // Installed: the path that exists.
        let python = "C:\\Program Files\\Python313\\python.exe";
        assert_eq!(menu_request(find("Python"), &mut |p| p == python), MenuRequest::Start(1));
        let cmd = "C:\\gala\\cmd.exe";
        assert_eq!(menu_request(find("Command Prompt"), &mut |p| p == cmd), MenuRequest::Start(1));
        // The page's package: asked of the page until its program is
        // there, then started with the entry's arguments.
        let nginx = find(desktop::WEB_SERVER);
        assert_eq!(menu_request(nginx, none), MenuRequest::Fetch("nginx"));
        let exe = "C:\\nginx\\nginx.exe";
        assert_eq!(menu_request(nginx, &mut |p| p == exe), MenuRequest::Start(0));
        assert_eq!(nginx.arguments, "-p C:/nginx/ -c conf/nginx-web.conf");
        // A shortcut with arguments: its target and its Arguments.
        let args = find(desktop::ARGUMENTS_TEST);
        let exe = "C:\\gala\\args\\args_test.exe";
        assert_eq!(menu_request(args, &mut |p| p == exe), MenuRequest::Start(0));
        assert_eq!(args.arguments, "alpha \"beta gamma\"");
    }

    #[test]
    fn requests_decode_and_name_their_window_actions() {
        let b = request(ACTION_SNAP, 0x20010, [1, 0, 0, 0], "");
        let r = Request::parse(&b).unwrap();
        assert_eq!((r.action, r.hwnd, r.args[0]), (ACTION_SNAP, 0x20010, 1));
        assert_eq!(window_action(&r), Ok(Some(Action::Snap(SnapTo::Right))));
        let r = Request::parse(&request(ACTION_MOVE, 1, [10, 20, 300, 200], "")).unwrap();
        assert_eq!(window_action(&r), Ok(Some(Action::Place { x: 10, y: 20, w: 300, h: 200 })));
        // A size of 0 or less, a side that does not exist: refused.
        let r = Request::parse(&request(ACTION_MOVE, 1, [10, 20, 0, 200], "")).unwrap();
        assert_eq!(window_action(&r), Err(NtStatus::INVALID_PARAMETER));
        let r = Request::parse(&request(ACTION_SNAP, 1, [4, 0, 0, 0], "")).unwrap();
        assert_eq!(window_action(&r), Err(NtStatus::INVALID_PARAMETER));
        for (a, want) in [
            (ACTION_ACTIVATE, Action::Activate),
            (ACTION_MINIMIZE, Action::Minimize),
            (ACTION_MAXIMIZE, Action::Maximize),
            (ACTION_RESTORE, Action::Restore),
            (ACTION_CLOSE, Action::Close),
        ] {
            let r = Request::parse(&request(a, 1, [0; 4], "")).unwrap();
            assert_eq!(window_action(&r), Ok(Some(want)));
        }
        // Start and the lists are not window actions; the text comes along.
        let r = Request::parse(&request(ACTION_START, 0, [0; 4], "gui_test x")).unwrap();
        assert_eq!(window_action(&r), Ok(None));
        assert_eq!(String::from_utf16(&r.text).unwrap(), "gui_test x");
        // Another version, a short buffer, a text longer than it says.
        let mut b = request(ACTION_START, 0, [0; 4], "abc");
        b[0] = 2;
        assert_eq!(Request::parse(&b), Err(NtStatus::INVALID_PARAMETER));
        b[0] = 1;
        assert_eq!(Request::parse(&b[..REQUEST_HEADER + 4]), Err(NtStatus::INVALID_PARAMETER));
        assert_eq!(Request::parse(&b[..20]), Err(NtStatus::INVALID_PARAMETER));
    }

    #[test]
    fn start_splits_the_program_from_its_arguments() {
        assert_eq!(split_program("gui_test.exe"), ("gui_test.exe", ""));
        assert_eq!(split_program("  a.exe one two"), ("a.exe", "one two"));
        assert_eq!(split_program("\"C:\\My Apps\\a.exe\" -x"), ("C:\\My Apps\\a.exe", "-x"));
        assert_eq!(split_program("\"open"), ("open", ""));
    }

    #[test]
    fn windows_list_as_fixed_entries() {
        let mut title = [0u16; desktop::LISTED_TITLE];
        title[..2].copy_from_slice(&[u16::from(b'H'), u16::from(b'i')]);
        let w = desktop::Listed {
            id: 3,
            owner: 77,
            flags: desktop::LISTED_ACTIVE,
            rect: [0, 0, 640, 752],
            title,
            title_len: 2,
        };
        let mut out = Vec::new();
        list_header(&mut out, 1).unwrap();
        window_entry(&mut out, 0x20030, &w).unwrap();
        assert_eq!(out.len(), LIST_HEADER + WINDOW_ENTRY);
        assert_eq!(out[4..8], 1u32.to_le_bytes());
        let e = &out[LIST_HEADER..];
        assert_eq!(e[0..8], 0x20030u64.to_le_bytes());
        assert_eq!(e[8..12], 77u32.to_le_bytes());
        assert_eq!(e[16..20], 4u32.to_le_bytes());
        assert_eq!(e[28..32], 640i32.to_le_bytes());
        assert_eq!(e[40..44], [b'H', 0, b'i', 0]);
        let mut tip = [0u16; desktop::tray::TIP_LEN];
        tip[0] = u16::from(b'T');
        let t = desktop::TrayListed {
            hwnd: 0x20040,
            uid: 9,
            owner: 77,
            version: 4,
            hidden: false,
            rect: desktop::Rect { x: 1100, y: 756, w: 32, h: 40 },
            tip,
            tip_len: 1,
        };
        let mut out = Vec::new();
        tray_entry(&mut out, &t).unwrap();
        assert_eq!(out.len(), TRAY_ENTRY);
        assert_eq!(out[8..12], 9u32.to_le_bytes());
        assert_eq!(out[24..28], 1100i32.to_le_bytes());
        assert_eq!(out[40..46], [1, 0, 0, 0, b'T', 0]);
        let mut out = Vec::new();
        program_entry(&mut out, "Hello window", "C:\\gui_test.exe").unwrap();
        assert_eq!(out.len(), PROGRAM_ENTRY);
        assert_eq!(out[0..4], 12u32.to_le_bytes());
    }
}
