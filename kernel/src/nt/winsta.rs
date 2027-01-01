//! Window stations and desktops (ROADMAP RS step B3a; ARCHITECTURE "Window
//! stations and desktops"): the kernel objects behind user32's
//! GetProcessWindowStation, OpenWindowStation, GetThreadDesktop,
//! OpenDesktop, OpenInputDesktop and GetUserObjectInformation.
//!
//! Every session has the interactive window station `WinSta0` with its
//! desktop `Default`, named in the session's window stations directory
//! (`\Sessions\<n>\Windows\WindowStations\WinSta0`, session 0's under
//! `\Windows\WindowStations`). A process in a non-interactive logon
//! session (SYSTEM's services, a network logon) gets a station named after
//! its logon session, `Service-0x<high>-<low>$` (SYSTEM's is
//! `Service-0x0-3e7$`, made with session 0), made on first use with its
//! own `Default` desktop, as Microsoft documents ("Process Connection to
//! a Window Station"). Desktops are not in the object namespace: a
//! station holds them, and they are opened by name relative to the
//! caller's station (as Windows' window station parses them).
//!
//! A program makes stations and desktops too (CreateWindowStation,
//! CreateDesktop: Chromium's sandbox starts its children on a desktop of
//! its own, in a station of its own). Those live as long as something
//! holds them: a handle, or a process connected to them. A station made
//! so has no desktop until the program makes one.
//!
//! A process's connection ([`Connection`]): what it asked for when it was
//! created (STARTUPINFO.lpDesktop, else its parent's station and desktop,
//! else an inherited window station handle, else its logon session's
//! default), resolved when it loads user32 (or by its first window
//! station call), and the handles user32 hands out for it: the process's
//! station handle and each thread's desktop handle, which cannot be
//! closed (NtClose fails with STATUS_HANDLE_NOT_CLOSABLE, CloseDesktop
//! with STATUS_DEVICE_BUSY) while they are in use.
//!
//! All desktops of a session share its window state (`session::Desk`):
//! a window's record says which desktop it is on (`window::Info::on`),
//! which is what EnumWindows and FindWindow go by, and only the windows
//! of the desktop that receives the input reach the screen. Switching the
//! input to another desktop (SwitchDesktop) is later work.
//!
//! Each station holds its clipboard (`nt::clipboard`), shared by the
//! processes connected to it.

use alloc::vec::Vec;

use core::sync::atomic::{AtomicU64, Ordering};

use super::object::{
    GenericMapping, KObject, NamePin, ObjectBody, ObjectRef, READ_CONTROL, STANDARD_RIGHTS_REQUIRED,
};
use super::security::{
    self, CONTAINER_INHERIT_ACE, Descriptor, INHERIT_ONLY_ACE, NO_PROPAGATE_INHERIT_ACE,
    OBJECT_INHERIT_ACE,
};
use super::status::NtStatus;
use super::token::Sid;
use crate::mm::heap::{KArc, TryVec};
use crate::sync::IrqMutex;

/// The kernel log (host unit tests have no console: nothing).
macro_rules! log {
    ($level:ident, $($arg:tt)*) => {
        #[cfg(not(test))]
        $level!($($arg)*);
    };
}

// Window station access rights (winuser.h).
pub const WINSTA_ENUMDESKTOPS: u32 = 0x0001;
pub const WINSTA_READATTRIBUTES: u32 = 0x0002;
pub const WINSTA_ACCESSCLIPBOARD: u32 = 0x0004;
pub const WINSTA_CREATEDESKTOP: u32 = 0x0008;
pub const WINSTA_WRITEATTRIBUTES: u32 = 0x0010;
pub const WINSTA_ACCESSGLOBALATOMS: u32 = 0x0020;
pub const WINSTA_EXITWINDOWS: u32 = 0x0040;
pub const WINSTA_ENUMERATE: u32 = 0x0100;
pub const WINSTA_READSCREEN: u32 = 0x0200;
pub const WINSTA_ALL_ACCESS: u32 = 0x037f;

/// "Window Station Security and Access Rights".
pub const WINSTA_MAPPING: GenericMapping = GenericMapping {
    read: READ_CONTROL
        | WINSTA_ENUMDESKTOPS
        | WINSTA_ENUMERATE
        | WINSTA_READATTRIBUTES
        | WINSTA_READSCREEN,
    write: READ_CONTROL | WINSTA_ACCESSCLIPBOARD | WINSTA_CREATEDESKTOP | WINSTA_WRITEATTRIBUTES,
    execute: READ_CONTROL | WINSTA_ACCESSGLOBALATOMS | WINSTA_EXITWINDOWS,
    all: STANDARD_RIGHTS_REQUIRED | WINSTA_ALL_ACCESS,
};

// Desktop access rights (winuser.h).
pub const DESKTOP_READOBJECTS: u32 = 0x0001;
pub const DESKTOP_CREATEWINDOW: u32 = 0x0002;
pub const DESKTOP_CREATEMENU: u32 = 0x0004;
pub const DESKTOP_HOOKCONTROL: u32 = 0x0008;
pub const DESKTOP_JOURNALRECORD: u32 = 0x0010;
pub const DESKTOP_JOURNALPLAYBACK: u32 = 0x0020;
pub const DESKTOP_ENUMERATE: u32 = 0x0040;
pub const DESKTOP_WRITEOBJECTS: u32 = 0x0080;
pub const DESKTOP_SWITCHDESKTOP: u32 = 0x0100;
pub const DESKTOP_ALL_ACCESS: u32 = 0x01ff;

/// "Desktop Security and Access Rights".
pub const DESKTOP_MAPPING: GenericMapping = GenericMapping {
    read: READ_CONTROL | DESKTOP_ENUMERATE | DESKTOP_READOBJECTS,
    write: READ_CONTROL
        | DESKTOP_CREATEMENU
        | DESKTOP_CREATEWINDOW
        | DESKTOP_HOOKCONTROL
        | DESKTOP_JOURNALPLAYBACK
        | DESKTOP_JOURNALRECORD
        | DESKTOP_WRITEOBJECTS,
    execute: READ_CONTROL | DESKTOP_SWITCHDESKTOP,
    all: STANDARD_RIGHTS_REQUIRED | DESKTOP_ALL_ACCESS,
};

/// The interactive window station of every session.
pub const INTERACTIVE: &str = "WinSta0";
/// The desktop every window station the system makes has.
pub const DEFAULT_DESKTOP: &str = "Default";

/// UOI_HEAPSIZE (KB) of the desktop that receives the input and of any
/// other, as Windows 11 reports them; gala's windows are not kept in a
/// heap of that size.
pub const INPUT_HEAP: u32 = 20480;
pub const OTHER_HEAP: u32 = 768;

const SYSTEM: Sid = super::token::LOCAL_SYSTEM;
const ADMINISTRATORS: Sid = Sid::new(5, &[32, 544]);
/// The interactive logons (S-1-5-4). Windows names the one logon session
/// whose station it is, and seclogon adds the others it lets in; a
/// process opens only its own session's stations, so in gala the group
/// says the same.
const INTERACTIVE_LOGON: Sid = Sid::new(5, &[4]);
const RESTRICTED: Sid = Sid::new(5, &[12]);
/// ALL APPLICATION PACKAGES and ALL RESTRICTED APPLICATION PACKAGES.
const APP_PACKAGES: Sid = Sid::new(15, &[2, 1]);
const RESTRICTED_APP_PACKAGES: Sid = Sid::new(15, &[2, 2]);

const GENERIC_ALL: u32 = 0x1000_0000;
const GENERIC_EXECUTE: u32 = 0x2000_0000;
const GENERIC_READ_EXECUTE: u32 = 0xa000_0000;
/// What a station's desktops inherit, and what is the station's alone.
const DESKTOPS: u8 = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE | INHERIT_ONLY_ACE;
const ITSELF: u8 = NO_PROPAGATE_INHERIT_ACE;

/// WinSta0's DACL, as GetSecurityInfo reports it on Windows 11 (see
/// `INTERACTIVE_LOGON`; without the window manager's own accounts).
const INTERACTIVE_ACES: &[(u32, Sid, u8)] = &[
    (GENERIC_ALL, INTERACTIVE_LOGON, DESKTOPS),
    (WINSTA_MAPPING.all, INTERACTIVE_LOGON, ITSELF),
    (GENERIC_ALL, RESTRICTED, DESKTOPS),
    (WINSTA_MAPPING.all, RESTRICTED, ITSELF),
    (GENERIC_EXECUTE | 0x00c7, ADMINISTRATORS, DESKTOPS),
    (0x0002_0166, ADMINISTRATORS, ITSELF),
    (GENERIC_ALL, SYSTEM, DESKTOPS),
    (WINSTA_MAPPING.all, SYSTEM, ITSELF),
    (GENERIC_READ_EXECUTE, RESTRICTED_APP_PACKAGES, DESKTOPS),
    (0x0002_0327, RESTRICTED_APP_PACKAGES, ITSELF),
    (GENERIC_READ_EXECUTE, APP_PACKAGES, DESKTOPS),
    (0x0002_0327, APP_PACKAGES, ITSELF),
];

/// WinSta0\Default's DACL there.
const DEFAULT_ACES: &[(u32, Sid, u8)] = &[
    (DESKTOP_MAPPING.all, INTERACTIVE_LOGON, 0),
    (DESKTOP_MAPPING.all, RESTRICTED, 0),
    (0x0002_01c7, ADMINISTRATORS, 0),
    (DESKTOP_MAPPING.all, SYSTEM, 0),
    (0x000f_00ff, RESTRICTED_APP_PACKAGES, 0),
    (0x000f_00ff, APP_PACKAGES, 0),
];

/// The next desktop's number.
static NEXT_DESKTOP: AtomicU64 = AtomicU64::new(1);

// GetUserObjectInformation's indexes.
pub const UOI_FLAGS: u32 = 1;
pub const UOI_NAME: u32 = 2;
pub const UOI_TYPE: u32 = 3;
pub const UOI_USER_SID: u32 = 4;
pub const UOI_HEAPSIZE: u32 = 5;
pub const UOI_IO: u32 = 6;
/// USEROBJECTFLAGS.dwFlags of a window station with visible display
/// surfaces.
pub const WSF_VISIBLE: u32 = 1;

/// A window station: a session's, holding its desktops.
pub struct WindowStation {
    pub name: Vec<u16>,
    pub session: u32,
    /// WinSta0 (it can receive input), not a logon session's station.
    pub interactive: bool,
    desktops: IrqMutex<Vec<ObjectRef>>,
    /// Its clipboard (nt::clipboard), shared by every process connected
    /// to it.
    pub clipboard: super::clipboard::Clipboard,
}

impl WindowStation {
    /// USEROBJECTFLAGS' WSF_VISIBLE: the interactive station of a user
    /// session. Session 0's WinSta0 is never displayed (Windows' session
    /// 0 isolation) and gala does not mark it.
    pub fn visible(&self) -> bool {
        self.interactive && self.session != super::session::SERVICES
    }

    /// Its desktop named `name` (case-insensitive), held until it is let
    /// go of or has a handle (`NamePin`).
    pub fn desktop(&self, name: &[u16]) -> Option<NamePin> {
        let desktops = self.desktops.lock();
        desktops
            .iter()
            .find(|d| desktop_of(d).is_some_and(|d| same(&d.name, name)))
            .map(|d| NamePin::new(d.clone()))
    }

    /// Adds `desktop`, unless one of its name exists by now: that one,
    /// and whether `desktop` was added.
    fn add(&self, desktop: ObjectRef) -> Result<(NamePin, bool), NtStatus> {
        let Some(new) = desktop_of(&desktop) else { return Err(NtStatus::OBJECT_TYPE_MISMATCH) };
        let mut desktops = self.desktops.lock();
        let found =
            desktops.iter().find(|d| desktop_of(d).is_some_and(|d| same(&d.name, &new.name)));
        if let Some(d) = found {
            return Ok((NamePin::new(d.clone()), false));
        }
        desktops.try_push(desktop.clone()).map_err(|_| NtStatus::NO_MEMORY)?;
        Ok((NamePin::new(desktop), true))
    }

    /// Its desktops' names, the newest first (as Windows lists them).
    pub fn desktop_names(&self) -> Result<Vec<Vec<u16>>, NtStatus> {
        let desktops = self.desktops.lock();
        let mut out = Vec::new();
        for d in desktops.iter().rev().filter_map(|d| desktop_of(d)) {
            out.try_push(owned(&d.name)?).map_err(|_| NtStatus::NO_MEMORY)?;
        }
        Ok(out)
    }
}

/// A desktop of a window station.
pub struct Desktop {
    pub name: Vec<u16>,
    /// Its window station's object.
    pub station: ObjectRef,
    /// Its number, never used again: what a window's record says of the
    /// desktop it is on (`window::Info::on`).
    pub id: u64,
    /// UOI_HEAPSIZE (KB): what CreateDesktopEx asked for.
    pub heap: u32,
}

impl Desktop {
    /// UOI_IO: the desktop that receives the user's input (each
    /// interactive station's Default; SwitchDesktop does not exist yet).
    pub fn receives_input(&self) -> bool {
        station_of(&self.station).is_some_and(|s| s.interactive)
            && same(&self.name, &w(DEFAULT_DESKTOP))
    }
}

/// The last handle to `desktop`, one a program made, closed and no
/// process is connected to it (`KObject::drop_handle`): it leaves its
/// station, unless it was opened again meanwhile (`WindowStation::desktop`
/// pins what it finds under the same lock).
pub fn desktop_closed(desktop: &ObjectRef) {
    let Some(d) = desktop_of(desktop) else { return };
    let Some(station) = station_of(&d.station) else { return };
    let gone = {
        let mut desktops = station.desktops.lock();
        if desktop.handle_count() > 0 {
            return;
        }
        let at = desktops.iter().position(|o| KArc::ptr_eq(o, desktop));
        at.map(|i| desktops.remove(i))
    };
    if gone.is_some() {
        note("closed", station, &d.name);
    }
}

/// `what` happened to window station `station`, or to its desktop
/// `desktop` (not empty): the `winsta` event of the `window` category.
fn note(what: &str, station: &WindowStation, desktop: &[u16]) {
    crate::events::emit(
        crate::events::Category::Window,
        "winsta",
        format_args!(
            r#""op":"{what}","session":{},"station":{},"desktop":{}"#,
            station.session,
            crate::events::Utf16(&station.name),
            crate::events::Utf16(desktop)
        ),
    );
}

pub fn station_of(o: &ObjectRef) -> Option<&WindowStation> {
    match &o.body {
        ObjectBody::WindowStation(s) => Some(s),
        _ => None,
    }
}

pub fn desktop_of(o: &ObjectRef) -> Option<&Desktop> {
    match &o.body {
        ObjectBody::Desktop(d) => Some(d),
        _ => None,
    }
}

/// An ASCII name as UTF-16 (fixed names only: no allocation).
fn w(s: &str) -> [u16; 16] {
    let mut out = [0u16; 16];
    for (d, b) in out.iter_mut().zip(s.bytes()) {
        *d = u16::from(b);
    }
    out
}

/// Names compare case-insensitively (ASCII), the trailing NULs of `w`'s
/// arrays ignored.
fn same(a: &[u16], b: &[u16]) -> bool {
    let trim = |s: &[u16]| s.iter().position(|&c| c == 0).map_or(s.len(), |n| n);
    let (a, b) = (&a[..trim(a)], &b[..trim(b)]);
    let fold = |c: u16| if (u16::from(b'a')..=u16::from(b'z')).contains(&c) { c - 32 } else { c };
    a.len() == b.len() && a.iter().zip(b).all(|(&x, &y)| fold(x) == fold(y))
}

fn owned(s: &[u16]) -> Result<Vec<u16>, NtStatus> {
    let mut v = Vec::new();
    v.try_extend_from_slice(s).map_err(|_| NtStatus::NO_MEMORY)?;
    Ok(v)
}

fn push_str(out: &mut Vec<u16>, s: &str) -> Result<(), NtStatus> {
    for b in s.bytes() {
        out.try_push(u16::from(b)).map_err(|_| NtStatus::NO_MEMORY)?;
    }
    Ok(())
}

/// `n` in lower-case hexadecimal, no leading zeros.
fn push_hex(out: &mut Vec<u16>, n: u32) -> Result<(), NtStatus> {
    let mut started = false;
    for i in (0..8).rev() {
        let d = (n >> (4 * i)) & 0xf;
        if d != 0 || started || i == 0 {
            started = true;
            let c = if d < 10 { b'0' + d as u8 } else { b'a' + d as u8 - 10 };
            out.try_push(u16::from(c)).map_err(|_| NtStatus::NO_MEMORY)?;
        }
    }
    Ok(())
}

/// The window station name of a non-interactive logon session:
/// `Service-0x<high>-<low>$` (its LUID's halves in hexadecimal).
pub fn logon_station_name(luid: u64) -> Result<Vec<u16>, NtStatus> {
    let mut name = Vec::new();
    push_str(&mut name, "Service-0x")?;
    push_hex(&mut name, (luid >> 32) as u32)?;
    push_str(&mut name, "-")?;
    push_hex(&mut name, luid as u32)?;
    push_str(&mut name, "$")?;
    Ok(name)
}

/// An lpDesktop-style name split at its backslash: (`station`,
/// `desktop`) for `station\desktop`, (None, `desktop`) for a desktop
/// alone, (None, None) for an empty name.
pub fn split_spec(spec: &[u16]) -> (Option<&[u16]>, Option<&[u16]>) {
    let spec = &spec[..spec.iter().position(|&c| c == 0).unwrap_or(spec.len())];
    if spec.is_empty() {
        return (None, None);
    }
    match spec.iter().position(|&c| c == u16::from(b'\\')) {
        Some(i) => (Some(&spec[..i]), Some(&spec[i + 1..]).filter(|d| !d.is_empty())),
        None => (None, Some(spec)),
    }
}

/// The descriptors of a window station the system makes and of its
/// desktop Default.
type Descriptors = (Descriptor, Descriptor);

/// A session's WinSta0: open to the session's user and, by its label, to
/// Low programs, which run on the user's desktop.
fn interactive_descriptors() -> Result<Descriptors, NtStatus> {
    const LOW: u32 = super::window::LOW_LEVEL;
    Ok((
        security::of_system(INTERACTIVE_ACES, Some(LOW))?,
        security::of_system(DEFAULT_ACES, Some(LOW))?,
    ))
}

/// A service's logon session's: `user`'s, who owns both. Administrators
/// may see that there is such a station, and list and look at its
/// desktops. As Windows Server 2025 (build 26100) has them for SYSTEM's,
/// LOCAL SERVICE's and NETWORK SERVICE's.
fn service_descriptors(user: &Sid) -> Result<Descriptors, NtStatus> {
    /// Every right of a desktop but journals and DESKTOP_SWITCHDESKTOP.
    const DESKTOP: u32 = 0x000f_00cf;
    /// DESKTOP_ENUMERATE, DESKTOP_READOBJECTS, DESKTOP_WRITEOBJECTS.
    const LOOK: u32 = 0x00c1;
    let station = [
        (0x000f_006e, *user, 0),
        (DESKTOP, *user, OBJECT_INHERIT_ACE | NO_PROPAGATE_INHERIT_ACE | INHERIT_ONLY_ACE),
        (WINSTA_ENUMERATE, ADMINISTRATORS, 0),
        (LOOK, ADMINISTRATORS, OBJECT_INHERIT_ACE | NO_PROPAGATE_INHERIT_ACE | INHERIT_ONLY_ACE),
    ];
    let desktop = [(DESKTOP, *user, 0), (LOOK, ADMINISTRATORS, 0)];
    let of = |aces: &[(u32, Sid, u8)]| -> Result<Descriptor, NtStatus> {
        let mut d = security::of_system(aces, None)?;
        (d.owner, d.group) = (Some(*user), Some(*user));
        Ok(d)
    };
    Ok((of(&station)?, of(&desktop)?))
}

/// A new window station object with no desktop.
fn station_object(
    name: &[u16],
    session: u32,
    interactive: bool,
    permanent: bool,
) -> Result<ObjectRef, NtStatus> {
    let station = WindowStation {
        name: owned(name)?,
        session,
        interactive,
        desktops: IrqMutex::new(Vec::new()),
        clipboard: super::clipboard::Clipboard::new(),
    };
    KObject::with_permanence(ObjectBody::WindowStation(station), permanent)
        .map_err(|_| NtStatus::NO_MEMORY)
}

/// A new desktop object of `station`, which does not hold it yet.
fn desktop_object(
    name: &[u16],
    station: &ObjectRef,
    heap: u32,
    permanent: bool,
) -> Result<ObjectRef, NtStatus> {
    let desktop = Desktop {
        name: owned(name)?,
        station: station.clone(),
        id: NEXT_DESKTOP.fetch_add(1, Ordering::Relaxed),
        heap,
    };
    KObject::with_permanence(ObjectBody::Desktop(desktop), permanent)
        .map_err(|_| NtStatus::NO_MEMORY)
}

/// A new window station object with its desktop Default (permanent:
/// they live as long as their session), each with its descriptor.
fn new_station(
    name: &[u16],
    session: u32,
    interactive: bool,
    (of_station, of_desktop): Descriptors,
) -> Result<ObjectRef, NtStatus> {
    let station = station_object(name, session, interactive, true)?;
    let mut desktop_name = Vec::new();
    push_str(&mut desktop_name, DEFAULT_DESKTOP)?;
    let heap = if interactive { INPUT_HEAP } else { OTHER_HEAP };
    let desktop = desktop_object(&desktop_name, &station, heap, true)?;
    *station.security.lock() = Some(of_station.to_bytes(u32::MAX)?);
    *desktop.security.lock() = Some(of_desktop.to_bytes(u32::MAX)?);
    if let Some(s) = station_of(&station) {
        s.add(desktop)?;
    }
    Ok(station)
}

/// Session `session`'s window stations directory followed by `\name`.
fn station_path(session: u32, name: &[u16]) -> Result<Vec<u16>, NtStatus> {
    let mut path = super::session::window_stations_path(session)?;
    push_str(&mut path, "\\")?;
    path.try_extend_from_slice(name).map_err(|_| NtStatus::NO_MEMORY)?;
    Ok(path)
}

/// Puts `station` in `session`'s directory as `name`, or finds the one
/// there; whether it is the new one.
fn link_station(
    session: u32,
    name: &[u16],
    station: ObjectRef,
) -> Result<(NamePin, bool), NtStatus> {
    let path = station_path(session, name)?;
    let (found, existed) = super::namespace::create_pinned(None, &path, station, true, true)?;
    if station_of(&found).is_none() {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    Ok((found, !existed))
}

/// Makes (or finds) the system's window station `name` in `session`'s
/// directory, with its desktop Default; whether it was made.
fn make_station(
    session: u32,
    name: &[u16],
    interactive: bool,
    descriptors: Descriptors,
) -> Result<(NamePin, bool), NtStatus> {
    link_station(session, name, new_station(name, session, interactive, descriptors)?)
}

/// CreateWindowStation of a name that does not exist: a window station
/// with no desktop, `security` its descriptor, kept by its handles;
/// whether it was made (another thread may have been faster).
pub fn create_station(
    session: u32,
    name: &[u16],
    security: Vec<u8>,
) -> Result<(NamePin, bool), NtStatus> {
    let station = station_object(name, session, false, false)?;
    *station.security.lock() = Some(security);
    let (station, made) = link_station(session, name, station)?;
    if made && let Some(s) = station_of(&station) {
        note("made", s, &[]);
    }
    Ok((station, made))
}

/// CreateDesktop of a name `station` does not have: a desktop with
/// descriptor `security`, kept by its handles and the processes connected
/// to it; whether it was made.
pub fn create_desktop(
    station: &ObjectRef,
    name: &[u16],
    heap: u32,
    security: Vec<u8>,
) -> Result<(NamePin, bool), NtStatus> {
    let Some(s) = station_of(station) else { return Err(NtStatus::OBJECT_TYPE_MISMATCH) };
    let heap = if heap == 0 { OTHER_HEAP } else { heap };
    let desktop = desktop_object(name, station, heap, false)?;
    *desktop.security.lock() = Some(security);
    let (desktop, made) = s.add(desktop)?;
    if made {
        note("made", s, name);
    }
    Ok((desktop, made))
}

/// A session's window stations, made with it (`session::ensure`): WinSta0
/// and, in session 0, SYSTEM's `Service-0x0-3e7$` (the services').
pub fn make_session(session: u32) -> Result<(), NtStatus> {
    make_station(session, &w(INTERACTIVE)[..INTERACTIVE.len()], true, interactive_descriptors()?)?;
    if session == super::session::SERVICES {
        let name = logon_station_name(super::token::SYSTEM_LOGON)?;
        make_station(session, &name, false, service_descriptors(&SYSTEM)?)?;
    }
    Ok(())
}

/// Window station `name` of `session` (OpenWindowStation):
/// STATUS_OBJECT_NAME_NOT_FOUND for an unknown or empty name,
/// STATUS_OBJECT_PATH_NOT_FOUND for a name with a backslash (as Windows
/// answers).
pub fn station_by_name(session: u32, name: &[u16]) -> Result<NamePin, NtStatus> {
    if name.is_empty() {
        return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
    }
    if name.contains(&u16::from(b'\\')) {
        return Err(NtStatus::OBJECT_PATH_NOT_FOUND);
    }
    let path = station_path(session, name)?;
    let found = super::namespace::lookup_pinned(None, &path, true, true)?;
    if station_of(&found).is_none() {
        return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
    }
    Ok(found)
}

/// The window station OpenWindowStation(`name`) opens for a process with
/// `token` in `session`: the empty name is the process's logon session's
/// own station, `Service-0x<high>-<low>$`, if it exists (it is not made:
/// an interactive logon whose processes are all on WinSta0 has none, and
/// the name is then STATUS_OBJECT_NAME_NOT_FOUND, as on a Windows Server
/// 2025 CI runner; a Windows 11 desktop's logon had one); a name starting
/// with a backslash is STATUS_OBJECT_PATH_SYNTAX_BAD; otherwise
/// [`station_by_name`].
pub fn station_to_open(session: u32, token: &ObjectRef, name: &[u16]) -> Result<NamePin, NtStatus> {
    if name.is_empty() {
        let own = logon_station_name(logon_of(token).1)?;
        return station_by_name(session, &own);
    }
    if name[0] == u16::from(b'\\') {
        return Err(NtStatus::OBJECT_PATH_SYNTAX_BAD);
    }
    station_by_name(session, name)
}

/// The window station of `token`'s logon session in `session`, made with
/// its desktop Default if it does not exist yet ("Process Connection to a
/// Window Station": a non-interactive logon's station).
pub fn logon_station(session: u32, token: &ObjectRef) -> Result<NamePin, NtStatus> {
    let ObjectBody::Token(t) = &token.body else { return Err(NtStatus::OBJECT_TYPE_MISMATCH) };
    let (luid, descriptors) = {
        let t = t.data.lock();
        (t.authentication_id, service_descriptors(&t.user.sid)?)
    };
    let name = logon_station_name(luid)?;
    let (station, made) = make_station(session, &name, false, descriptors)?;
    if made {
        log!(info, "winsta: made window station {} in session {session}", Plain(&name));
        if let Some(s) = station_of(&station) {
            note("made", s, &w(DEFAULT_DESKTOP)[..DEFAULT_DESKTOP.len()]);
        }
    }
    Ok(station)
}

/// The names of `session`'s window stations (EnumWindowStations).
pub fn station_names(session: u32) -> Result<Vec<Vec<u16>>, NtStatus> {
    let dir =
        super::namespace::lookup(None, &super::session::window_stations_path(session)?, true)?;
    let mut out = Vec::new();
    for (name, kind) in super::namespace::directory_entries(&dir, 0)? {
        if kind == "WindowStation" {
            out.try_push(name).map_err(|_| NtStatus::NO_MEMORY)?;
        }
    }
    Ok(out)
}

/// A UTF-16 name as text (for the log).
#[cfg_attr(test, allow(dead_code))]
pub struct Plain<'a>(pub &'a [u16]);

impl core::fmt::Display for Plain<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for c in char::decode_utf16(self.0.iter().copied()) {
            core::fmt::Write::write_char(f, c.unwrap_or(char::REPLACEMENT_CHARACTER))?;
        }
        Ok(())
    }
}

/// How a process's window station was chosen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// Its logon session's default (a process the kernel started, or one
    /// whose creator named nothing and has no station itself).
    Logon,
    /// The same, for its creator (pid), whose station it would start on,
    /// is in another session.
    OtherSession(u64),
    /// STARTUPINFO.lpDesktop.
    StartupInfo,
    /// Its parent's (pid), as CreateProcess passes it on.
    Parent(u64),
    /// A window station handle it inherited.
    Handle,
    /// SetProcessWindowStation.
    Set,
    /// The shell's (`nt::process::launch`: the start menu, the taskbar, a
    /// console window's host, an elevation): its session's interactive
    /// desktop, `WinSta0\Default`, as Explorer's children are on
    /// Explorer's, whatever their token.
    Shell,
}

impl core::fmt::Display for Origin {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Origin::Logon => f.write_str("its logon session's"),
            Origin::OtherSession(pid) => {
                write!(f, "its logon session's: its parent, pid {pid}, is in another session")
            }
            Origin::StartupInfo => f.write_str("STARTUPINFO.lpDesktop"),
            Origin::Parent(pid) => write!(f, "its parent's, pid {pid}"),
            Origin::Handle => f.write_str("an inherited window station handle"),
            Origin::Set => f.write_str("SetProcessWindowStation"),
            Origin::Shell => f.write_str("the shell's: started from the desktop"),
        }
    }
}

impl Origin {
    /// Its name in the event stream.
    pub fn tag(&self) -> &'static str {
        match self {
            Origin::Logon | Origin::OtherSession(_) => "logon",
            Origin::StartupInfo => "startupinfo",
            Origin::Parent(_) => "parent",
            Origin::Handle => "handle",
            Origin::Set => "set",
            Origin::Shell => "shell",
        }
    }
}

/// What a process was given to connect to: where that came from, the
/// names, and an inherited station with its handle's access.
pub type Request = (Origin, Vec<u16>, Option<(ObjectRef, u32)>);

/// What a process is connected to: its station and startup desktop, or
/// why it has none.
type Place = Result<(ObjectRef, ObjectRef), NtStatus>;

/// The station and desktop a process started on, held as by handles, and
/// the access its handles to them grant: what its token had when it
/// connected (a sandbox's child gives its token up afterwards).
pub struct Held {
    pub station: (NamePin, u32),
    pub desktop: (NamePin, u32),
}

/// A process's window station and desktops (see the module comment).
pub struct Connection(IrqMutex<State>);

struct State {
    origin: Origin,
    /// What it asked for: `station\desktop`, `desktop`, or empty.
    spec: Vec<u16>,
    /// The window station of a handle it inherited, and the access that
    /// handle grants.
    inherited: Option<(ObjectRef, u32)>,
    /// The window station and desktop it started on, once resolved (or
    /// why they could not be): held as by handles while it runs, and what
    /// its children start on.
    resolved: Option<Result<Held, NtStatus>>,
    /// The station SetProcessWindowStation gave it (its handle keeps it).
    station: Option<ObjectRef>,
    /// The process's window station handle (0: not opened yet).
    station_handle: u64,
    /// The startup desktop's handle, every thread's unless set.
    desktop_handle: u64,
    /// (thread id, desktop handle, desktop) set with SetThreadDesktop.
    threads: Vec<(u64, u64, ObjectRef)>,
}

impl Default for Connection {
    fn default() -> Self {
        Self::new()
    }
}

impl Connection {
    pub fn new() -> Connection {
        Connection(IrqMutex::named(
            "process.winsta",
            State {
                origin: Origin::Logon,
                spec: Vec::new(),
                inherited: None,
                resolved: None,
                station: None,
                station_handle: 0,
                desktop_handle: 0,
                threads: Vec::new(),
            },
        ))
    }

    /// What its creator chose (before the process runs): a name, a
    /// parent's names, or an inherited station (with its handle's access).
    pub fn request(&self, origin: Origin, spec: Vec<u16>, inherited: Option<(ObjectRef, u32)>) {
        let mut s = self.0.lock();
        s.origin = origin;
        s.spec = spec;
        s.inherited = inherited;
    }

    /// Whether `handle` is one the process's connection uses (the
    /// station's, the startup desktop's or a thread's): NtClose refuses
    /// it.
    pub fn holds(&self, handle: u64) -> bool {
        let s = self.0.lock();
        handle != 0
            && (s.station_handle == handle
                || s.desktop_handle == handle
                || s.threads.iter().any(|t| t.1 == handle))
    }

    /// Whether `handle` is a thread's desktop handle (CloseDesktop:
    /// STATUS_DEVICE_BUSY).
    pub fn desktop_in_use(&self, handle: u64) -> bool {
        let s = self.0.lock();
        handle != 0 && (s.desktop_handle == handle || s.threads.iter().any(|t| t.1 == handle))
    }

    /// Its station now and its startup desktop, if resolved.
    pub fn resolved(&self) -> Option<Place> {
        self.0.lock().place()
    }

    /// The station and desktop it started on, if resolved: a child's that
    /// is told no other, also after SetProcessWindowStation (Windows 11).
    pub fn startup(&self) -> Option<Place> {
        let s = self.0.lock();
        s.resolved.as_ref().map(started)
    }

    /// The station and desktop it started on, each with the access it
    /// has to it, if it is connected.
    pub fn held(&self) -> Option<((ObjectRef, u32), (ObjectRef, u32))> {
        match self.0.lock().resolved.as_ref()? {
            Ok(h) => {
                Some((((*h.station.0).clone(), h.station.1), ((*h.desktop.0).clone(), h.desktop.1)))
            }
            Err(_) => None,
        }
    }

    /// Records the resolution (the first one wins: whether it is this
    /// one).
    pub fn set_resolved(&self, r: Result<Held, NtStatus>) -> (Place, bool) {
        let mut s = self.0.lock();
        let late = match s.resolved {
            None => {
                s.resolved = Some(r);
                None
            }
            // Another thread was faster: this resolution's pins go
            // outside the lock.
            Some(_) => Some(r),
        };
        let place = s.place().unwrap_or(Err(NtStatus::INVALID_HANDLE));
        drop(s);
        (place, late.is_none())
    }

    /// The process ended: what it was connected to is held no more.
    pub fn process_ended(&self) {
        let mut s = self.0.lock();
        let held = s.resolved.replace(Err(NtStatus::PROCESS_IS_TERMINATING));
        let station = s.station.take();
        let threads = core::mem::take(&mut s.threads);
        drop(s);
        drop((held, station, threads));
    }

    /// (origin, spec copy, inherited station) for resolving.
    pub fn request_of(&self) -> Result<Request, NtStatus> {
        let s = self.0.lock();
        Ok((s.origin, owned(&s.spec)?, s.inherited.clone()))
    }

    pub fn station_handle(&self) -> u64 {
        self.0.lock().station_handle
    }

    /// Records the station handle opened for it (unless another thread
    /// did meanwhile: then that one, and `opened` is to be closed).
    pub fn set_station_handle(&self, opened: u64) -> u64 {
        let mut s = self.0.lock();
        if s.station_handle == 0 {
            s.station_handle = opened;
        }
        s.station_handle
    }

    /// SetProcessWindowStation: the station and its handle.
    pub fn set_station(&self, handle: u64, station: ObjectRef) {
        let mut s = self.0.lock();
        s.station_handle = handle;
        s.origin = Origin::Set;
        let before = s.station.replace(station);
        drop(s);
        drop(before);
    }

    /// The desktop of thread `tid`: the one it set, else the startup one
    /// (None before the process is connected).
    pub fn desktop_of_thread(&self, tid: u64) -> Option<ObjectRef> {
        let s = self.0.lock();
        match s.threads.iter().find(|t| t.0 == tid) {
            Some(t) => Some(t.2.clone()),
            None => s.place()?.ok().map(|(_, d)| d),
        }
    }

    /// The desktop handle of thread `tid` (0: the startup desktop's, not
    /// opened yet).
    pub fn thread_desktop(&self, tid: u64) -> u64 {
        let s = self.0.lock();
        s.threads.iter().find(|t| t.0 == tid).map_or(s.desktop_handle, |t| t.1)
    }

    /// Records the startup desktop handle (as `set_station_handle`).
    pub fn set_desktop_handle(&self, opened: u64) -> u64 {
        let mut s = self.0.lock();
        if s.desktop_handle == 0 {
            s.desktop_handle = opened;
        }
        s.desktop_handle
    }

    /// SetThreadDesktop: thread `tid`'s desktop handle is `handle`
    /// (the startup desktop's: no entry).
    pub fn set_thread_desktop(
        &self,
        tid: u64,
        handle: u64,
        desktop: ObjectRef,
    ) -> Result<(), NtStatus> {
        let mut s = self.0.lock();
        s.threads.retain(|t| t.0 != tid);
        if handle != s.desktop_handle {
            s.threads.try_push((tid, handle, desktop)).map_err(|_| NtStatus::NO_MEMORY)?;
        }
        Ok(())
    }

    /// Thread `tid` ended: its desktop handle is free to close.
    pub fn thread_ended(&self, tid: u64) {
        self.0.lock().threads.retain(|t| t.0 != tid);
    }

    /// The origin, for the log.
    pub fn origin(&self) -> Origin {
        self.0.lock().origin
    }
}

/// The objects a resolution names.
fn started(r: &Result<Held, NtStatus>) -> Place {
    match r {
        Ok(h) => Ok(((*h.station.0).clone(), (*h.desktop.0).clone())),
        Err(e) => Err(*e),
    }
}

impl State {
    fn place(&self) -> Option<Place> {
        let started = self.resolved.as_ref().map(started)?;
        Some(started.map(|(s, d)| (self.station.clone().unwrap_or(s), d)))
    }
}

/// A window station or desktop object by name, as a kernel handover
/// carries it: its session, its station's name and, for a desktop, its
/// own; for a logon session's station, the user its descriptors are
/// made for (their owner). The system's are permanent objects every
/// session makes again (`make_session`, `logon_station`), so the next
/// kernel finds or makes the same one; a program's (CreateWindowStation,
/// CreateDesktop: a sandbox's) are made again by name, empty, their
/// descriptors the handover's SECURITY section's, and live as long as
/// their handles and connections there.
#[derive(Debug, PartialEq, Eq)]
pub struct Named {
    pub session: u32,
    pub station: Vec<u16>,
    pub desktop: Option<Vec<u16>>,
    pub owner: Option<Sid>,
    /// The station is a program's (not permanent).
    pub made_station: bool,
    /// The desktop is a program's.
    pub made_desktop: bool,
    /// The desktop's heap size (UOI_HEAPSIZE, KB).
    pub heap: u32,
}

/// The desktop numbered `id` (`Desktop::id`, what a window's record says
/// it is on) among session `session`'s stations.
pub fn desktop_by_id(session: u32, id: u64) -> Option<ObjectRef> {
    for name in station_names(session).ok()? {
        let Ok(station) = station_by_name(session, &name) else { continue };
        let Some(s) = station_of(&station) else { continue };
        let desktops = s.desktops.lock();
        if let Some(d) = desktops.iter().find(|d| desktop_of(d).is_some_and(|d| d.id == id)) {
            return Some(d.clone());
        }
    }
    None
}

/// Desktop object `o`'s number (`Desktop::id`).
pub fn desktop_number(o: &ObjectRef) -> Option<u64> {
    desktop_of(o).map(|d| d.id)
}

/// `o`'s names, if it is a window station or desktop.
pub fn named(o: &ObjectRef) -> Result<Option<Named>, NtStatus> {
    let (station, desktop, made_desktop, heap) = match (station_of(o), desktop_of(o)) {
        (Some(_), _) => (o, None, false, 0),
        (None, Some(d)) => (&d.station, Some(owned(&d.name)?), !o.permanent, d.heap),
        (None, None) => return Ok(None),
    };
    let s = station_of(station).ok_or(NtStatus::OBJECT_TYPE_MISMATCH)?;
    let owner = if s.interactive {
        None
    } else {
        let security = station.security.lock();
        security.as_deref().and_then(|b| super::security::Descriptor::parse(b).ok()?.owner)
    };
    Ok(Some(Named {
        session: s.session,
        station: owned(&s.name)?,
        desktop,
        owner,
        made_station: !station.permanent,
        made_desktop,
        heap,
    }))
}

/// The station or desktop `n` names, in this kernel: the session made if
/// it is not yet, a logon session's station made if it is not
/// (`logon_station` makes them on first use as well), a program's made
/// again, empty and with no descriptor yet (the caller gives it the one
/// carried). Pinned as by a handle: a program's lives while the pin does,
/// until its handles and connections hold it. Made ones are logged.
pub fn find_named(n: &Named) -> Result<NamePin, NtStatus> {
    super::session::ensure(n.session)?;
    let interactive = same(&n.station, &w(INTERACTIVE)[..INTERACTIVE.len()]);
    let station = match station_by_name(n.session, &n.station) {
        Ok(s) => s,
        Err(NtStatus::OBJECT_NAME_NOT_FOUND) if n.made_station => {
            let (station, _) = create_station(n.session, &n.station, Vec::new())?;
            log!(
                info,
                "winsta: window station {} in session {} made again (a program's)",
                Plain(&n.station),
                n.session
            );
            station
        }
        // A logon session's station, made on first use: made for its
        // user, as `logon_station` makes it.
        Err(NtStatus::OBJECT_NAME_NOT_FOUND) if !interactive => {
            let user = n.owner.ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
            make_station(n.session, &n.station, false, service_descriptors(&user)?)?.0
        }
        Err(e) => return Err(e),
    };
    let Some(name) = &n.desktop else { return Ok(station) };
    let s = station_of(&station).ok_or(NtStatus::OBJECT_TYPE_MISMATCH)?;
    if let Some(d) = s.desktop(name) {
        return Ok(d);
    }
    if !n.made_desktop {
        return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
    }
    let (desktop, _) = create_desktop(&station, name, n.heap, Vec::new())?;
    log!(
        info,
        "winsta: desktop {}\\{} in session {} made again (a program's)",
        Plain(&n.station),
        Plain(name),
        n.session
    );
    Ok(desktop)
}

/// A resolved connection as data: its station and desktop, each with the
/// access its handles grant (`Held`).
pub type CarriedHeld<O> = ((O, u32), (O, u32));

/// A process's connection as data (a kernel handover), objects as `O`.
#[derive(Debug, PartialEq, Eq)]
pub struct CarriedConnection<O> {
    pub origin: Origin,
    pub spec: Vec<u16>,
    /// An inherited handle's station, and the access it grants.
    pub inherited: Option<(O, u32)>,
    /// None: not resolved; Ok((station, access), (desktop, access));
    /// Err(why not).
    pub resolved: Option<Result<CarriedHeld<O>, NtStatus>>,
    /// The station SetProcessWindowStation gave it.
    pub station: Option<O>,
    pub station_handle: u64,
    pub desktop_handle: u64,
    pub threads: Vec<(u64, u64, O)>,
}

impl<O> CarriedConnection<O> {
    /// The same with every object turned into a `P`.
    pub fn map<P>(
        self,
        mut f: impl FnMut(O) -> Result<P, NtStatus>,
    ) -> Result<CarriedConnection<P>, NtStatus> {
        let inherited = match self.inherited {
            Some((o, access)) => Some((f(o)?, access)),
            None => None,
        };
        let resolved = match self.resolved {
            None => None,
            Some(Err(e)) => Some(Err(e)),
            Some(Ok(((s, sa), (d, da)))) => Some(Ok(((f(s)?, sa), (f(d)?, da)))),
        };
        let station = self.station.map(&mut f).transpose()?;
        let mut threads = Vec::new();
        for (tid, handle, o) in self.threads {
            threads.try_push((tid, handle, f(o)?)).map_err(|_| NtStatus::NO_MEMORY)?;
        }
        Ok(CarriedConnection {
            origin: self.origin,
            spec: self.spec,
            inherited,
            resolved,
            station,
            station_handle: self.station_handle,
            desktop_handle: self.desktop_handle,
            threads,
        })
    }

    /// Every object it names.
    pub fn objects(&self) -> impl Iterator<Item = &O> {
        let resolved = match &self.resolved {
            Some(Ok(((s, _), (d, _)))) => [Some(s), Some(d)],
            _ => [None, None],
        };
        self.inherited
            .iter()
            .map(|(o, _)| o)
            .chain(resolved.into_iter().flatten())
            .chain(self.station.iter())
            .chain(self.threads.iter().map(|t| &t.2))
    }
}

impl Connection {
    /// The connection as data (a kernel handover).
    pub fn carry(&self) -> Result<CarriedConnection<ObjectRef>, NtStatus> {
        let s = self.0.lock();
        let mut threads = Vec::new();
        for (tid, handle, o) in &s.threads {
            threads.try_push((*tid, *handle, o.clone())).map_err(|_| NtStatus::NO_MEMORY)?;
        }
        Ok(CarriedConnection {
            origin: s.origin,
            spec: owned(&s.spec)?,
            inherited: s.inherited.clone(),
            resolved: match &s.resolved {
                None => None,
                Some(Err(e)) => Some(Err(*e)),
                Some(Ok(h)) => Some(Ok((
                    ((*h.station.0).clone(), h.station.1),
                    ((*h.desktop.0).clone(), h.desktop.1),
                ))),
            },
            station: s.station.clone(),
            station_handle: s.station_handle,
            desktop_handle: s.desktop_handle,
            threads,
        })
    }

    /// Takes a carried connection (the next kernel's process, before it
    /// runs).
    pub fn adopt(&self, c: CarriedConnection<ObjectRef>) {
        let mut s = self.0.lock();
        s.origin = c.origin;
        s.spec = c.spec;
        s.inherited = c.inherited;
        // Held as by handles again (`Held`: a desktop a program made
        // leaves its station when the last goes).
        s.resolved = c.resolved.map(|r| {
            r.map(|((st, sa), (d, da))| Held {
                station: (NamePin::new(st), sa),
                desktop: (NamePin::new(d), da),
            })
        });
        s.station = c.station;
        s.station_handle = c.station_handle;
        s.desktop_handle = c.desktop_handle;
        s.threads = c.threads;
    }
}

/// Whether token object `token` is an interactive logon's (it holds the
/// INTERACTIVE group, S-1-5-4), and its logon session's LUID.
fn logon_of(token: &ObjectRef) -> (bool, u64) {
    match &token.body {
        ObjectBody::Token(t) => {
            let d = t.data.lock();
            (d.groups.iter().any(|g| g.sid == INTERACTIVE_LOGON), d.authentication_id)
        }
        _ => (true, 0),
    }
}

/// The logon SID of `token` (S-1-5-5-x-y), what UOI_USER_SID names a
/// station's user by; None for a token without one (SYSTEM's).
pub fn logon_sid(token: &ObjectRef) -> Option<Sid> {
    use super::token::SE_GROUP_LOGON_ID;
    let ObjectBody::Token(t) = &token.body else { return None };
    let d = t.data.lock();
    d.groups.iter().find(|g| g.attributes & SE_GROUP_LOGON_ID == SE_GROUP_LOGON_ID).map(|g| g.sid)
}

/// The name of the window station of `token`'s logon session (the one
/// CreateWindowStation makes without a name).
pub fn own_station_name(token: &ObjectRef) -> Result<Vec<u16>, NtStatus> {
    logon_station_name(logon_of(token).1)
}

/// Chooses a process's window station and startup desktop ("Process
/// Connection to a Window Station", "Thread Connection to a Desktop"): an
/// inherited station handle's station, else the station `spec` names,
/// else WinSta0 for an interactive logon or the logon session's station
/// (made if need be); the desktop `spec` names, else Default. Names are
/// looked up in `session`.
pub fn choose(
    session: u32,
    token: &ObjectRef,
    spec: &[u16],
    inherited: Option<ObjectRef>,
) -> Result<(NamePin, NamePin), NtStatus> {
    let (station_name, desktop_name) = split_spec(spec);
    let station = match (inherited, station_name) {
        (Some(s), _) => NamePin::new(s),
        (None, Some(name)) => station_by_name(session, name)?,
        (None, None) if logon_of(token).0 => {
            station_by_name(session, &w(INTERACTIVE)[..INTERACTIVE.len()])?
        }
        (None, None) => logon_station(session, token)?,
    };
    let default = w(DEFAULT_DESKTOP);
    let desktop_name = desktop_name.unwrap_or(&default[..DEFAULT_DESKTOP.len()]);
    let desktop = station_of(&station)
        .and_then(|s| s.desktop(desktop_name))
        .ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
    Ok((station, desktop))
}

/// `station\desktop`, the names of a resolved connection (a child's
/// inherited lpDesktop).
pub fn spec_of(station: &ObjectRef, desktop: &ObjectRef) -> Result<Vec<u16>, NtStatus> {
    let mut spec = Vec::new();
    if let Some(s) = station_of(station) {
        spec.try_extend_from_slice(&s.name).map_err(|_| NtStatus::NO_MEMORY)?;
    }
    push_str(&mut spec, "\\")?;
    if let Some(d) = desktop_of(desktop) {
        spec.try_extend_from_slice(&d.name).map_err(|_| NtStatus::NO_MEMORY)?;
    }
    Ok(spec)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mm::heap::KArc;

    fn wv(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    #[test]
    fn logon_station_names() {
        assert_eq!(logon_station_name(0x3e7).unwrap(), wv("Service-0x0-3e7$"));
        assert_eq!(logon_station_name(0x1_0002_a3b4).unwrap(), wv("Service-0x1-2a3b4$"));
    }

    #[test]
    fn specs() {
        let spec = wv("winsta0\\default");
        assert_eq!(split_spec(&spec), (Some(&spec[..7]), Some(&spec[8..])));
        let spec = wv("Default");
        assert_eq!(split_spec(&spec), (None, Some(&spec[..])));
        assert_eq!(split_spec(&[]), (None, None));
        let spec = wv("WinSta0\\");
        assert_eq!(split_spec(&spec), (Some(&spec[..7]), None));
    }

    #[test]
    fn sessions_have_their_stations() {
        crate::nt::namespace::test_init();
        crate::nt::session::ensure(5).unwrap();
        // WinSta0 with Default in every session, case-insensitively.
        let s5 = station_by_name(5, &wv("winsta0")).unwrap();
        let s1 = station_by_name(1, &wv("WinSta0")).unwrap();
        assert!(!KArc::ptr_eq(&s5, &s1));
        let st = station_of(&s5).unwrap();
        assert_eq!(st.name, wv("WinSta0"));
        assert!(st.interactive && st.visible() && st.session == 5);
        let d = st.desktop(&wv("DEFAULT")).unwrap();
        assert!(desktop_of(&d).unwrap().receives_input());
        assert!(KArc::ptr_eq(&desktop_of(&d).unwrap().station, &s5));
        assert_eq!(st.desktop_names().unwrap(), [wv("Default")]);
        // Session 0: WinSta0 (not visible) and SYSTEM's services' station.
        let s0 = station_of(&station_by_name(0, &wv("WinSta0")).unwrap()).unwrap().visible();
        assert!(!s0);
        let svc = station_by_name(0, &wv("Service-0x0-3e7$")).unwrap();
        let svc = station_of(&svc).unwrap();
        assert!(!svc.interactive && !svc.visible());
        let names = station_names(0).unwrap();
        assert!(names.contains(&wv("WinSta0")) && names.contains(&wv("Service-0x0-3e7$")));
        // Errors as Windows reports them.
        assert_eq!(station_by_name(1, &wv("nope")).err(), Some(NtStatus::OBJECT_NAME_NOT_FOUND));
        assert_eq!(station_by_name(1, &[]).err(), Some(NtStatus::OBJECT_NAME_NOT_FOUND));
        assert_eq!(station_by_name(1, &wv("a\\b")).err(), Some(NtStatus::OBJECT_PATH_NOT_FOUND));
        // A logon session's station, made once.
        let token = crate::nt::token::for_new_process(None).unwrap();
        let ObjectBody::Token(t) = &token.body else { panic!("a token") };
        t.data.lock().authentication_id = 0x1234;
        let a = logon_station(5, &token).unwrap();
        let b = logon_station(5, &token).unwrap();
        assert!(KArc::ptr_eq(&a, &b));
        assert!(station_by_name(5, &wv("Service-0x0-1234$")).is_ok());
        assert!(station_of(&a).unwrap().desktop(&wv("Default")).is_some());
        assert!(
            !desktop_of(&station_of(&a).unwrap().desktop(&wv("Default")).unwrap())
                .unwrap()
                .receives_input()
        );
    }

    #[test]
    fn choosing() {
        crate::nt::namespace::test_init();
        let user = crate::nt::token::for_new_process(None).unwrap();
        // The boot user: an interactive logon, WinSta0\Default.
        let (s, d) = choose(1, &user, &[], None).unwrap();
        assert_eq!(station_of(&s).unwrap().name, wv("WinSta0"));
        assert_eq!(desktop_of(&d).unwrap().name, wv("Default"));
        assert_eq!(spec_of(&s, &d).unwrap(), wv("WinSta0\\Default"));
        // OpenWindowStation(""): the logon session's own station, not
        // WinSta0, and not visible, once it exists (never made by it).
        assert_eq!(station_to_open(1, &user, &[]).err(), Some(NtStatus::OBJECT_NAME_NOT_FOUND));
        logon_station(1, &user).unwrap();
        let own = station_to_open(1, &user, &[]).unwrap();
        let own = station_of(&own).unwrap();
        assert_eq!(own.name, logon_station_name(logon_of(&user).1).unwrap());
        assert!(!own.interactive && !own.visible());
        assert_eq!(
            station_to_open(1, &user, &wv("\\")).err(),
            Some(NtStatus::OBJECT_PATH_SYNTAX_BAD)
        );
        assert_eq!(
            station_to_open(1, &user, &wv(".")).err(),
            Some(NtStatus::OBJECT_NAME_NOT_FOUND)
        );
        // Named.
        let (s2, _) = choose(1, &user, &wv("winsta0\\default"), None).unwrap();
        assert!(KArc::ptr_eq(&s, &s2));
        assert_eq!(
            choose(1, &user, &wv("nosuch\\Default"), None).err(),
            Some(NtStatus::OBJECT_NAME_NOT_FOUND)
        );
        assert_eq!(
            choose(1, &user, &wv("WinSta0\\nosuch"), None).err(),
            Some(NtStatus::OBJECT_NAME_NOT_FOUND)
        );
        // An inherited station wins over the name.
        let svc = station_by_name(0, &wv("Service-0x0-3e7$")).unwrap();
        let (s3, _) = choose(1, &user, &wv("WinSta0\\Default"), Some((*svc).clone())).unwrap();
        assert!(KArc::ptr_eq(&s3, &svc));
        // The connection's handles.
        let c = Connection::new();
        assert!(!c.holds(0) && !c.holds(8));
        assert_eq!(c.set_station_handle(8), 8);
        assert_eq!(c.set_station_handle(12), 8);
        assert_eq!(c.set_desktop_handle(16), 16);
        assert!(c.holds(8) && c.holds(16) && c.desktop_in_use(16));
        c.set_thread_desktop(7, 20, (*d).clone()).unwrap();
        assert_eq!(c.thread_desktop(7), 20);
        assert_eq!(c.thread_desktop(9), 16);
        assert!(c.desktop_in_use(20));
        c.set_thread_desktop(7, 16, (*d).clone()).unwrap();
        assert!(!c.desktop_in_use(20) && c.thread_desktop(7) == 16);
        c.thread_ended(7);
    }

    /// Session 1's station and desktop `spec` names, as a connection holds
    /// them.
    fn held(token: &ObjectRef, spec: &str) -> Held {
        let (station, desktop) = choose(1, token, &wv(spec), None).unwrap();
        Held { station: (station, 0), desktop: (desktop, 1) }
    }

    /// A station and a desktop a program made go with what held them
    /// last; the names are free again.
    #[test]
    fn made_ones_go_with_their_last_holder() {
        crate::nt::namespace::test_init();
        let user = crate::nt::token::for_new_process(None).unwrap();
        let (name, desk) = (wv("made"), wv("alternate"));
        let (station, made) = create_station(1, &name, Vec::new()).unwrap();
        assert!(made && !create_station(1, &wv("MADE"), Vec::new()).unwrap().1);
        let s = station_of(&station).unwrap();
        assert!(!s.interactive && s.desktop_names().unwrap().is_empty());
        let (first, made) = create_desktop(&station, &desk, 0, Vec::new()).unwrap();
        assert!(made && !desktop_of(&first).unwrap().receives_input());
        assert_eq!(desktop_of(&first).unwrap().heap, OTHER_HEAP);
        let (second, _) = create_desktop(&station, &wv("second"), 512, Vec::new()).unwrap();
        assert_eq!(desktop_of(&second).unwrap().heap, 512);
        assert_eq!(s.desktop_names().unwrap(), [wv("second"), desk.clone()]);
        assert_ne!(desktop_of(&first).unwrap().id, desktop_of(&second).unwrap().id);
        // A process connected to it holds it.
        let c = Connection::new();
        assert!(c.set_resolved(Ok(held(&user, "made\\alternate"))).0.is_ok());
        drop(first);
        assert!(s.desktop(&desk).is_some());
        c.process_ended();
        assert!(s.desktop(&desk).is_none());
        assert_eq!(s.desktop_names().unwrap(), [wv("second")]);
        // The station's desktop does not keep its name.
        drop(station);
        assert!(station_by_name(1, &name).is_err());
        drop(second);
    }

    /// SetProcessWindowStation moves the process, not what its children
    /// start on.
    #[test]
    fn children_start_where_their_parent_did() {
        crate::nt::namespace::test_init();
        let user = crate::nt::token::for_new_process(None).unwrap();
        let c = Connection::new();
        assert!(c.startup().is_none() && c.desktop_of_thread(3).is_none());
        c.set_resolved(Ok(held(&user, ""))).0.unwrap();
        assert_eq!(c.held().unwrap().1.1, 1);
        let (other, _) = create_station(1, &wv("elsewhere"), Vec::new()).unwrap();
        c.set_station(8, (*other).clone());
        let (now, desktop) = c.resolved().unwrap().unwrap();
        assert!(KArc::ptr_eq(&now, &other));
        let (s, d) = c.startup().unwrap().unwrap();
        assert_eq!(spec_of(&s, &d).unwrap(), wv("WinSta0\\Default"));
        assert!(KArc::ptr_eq(&d, &desktop));
        assert!(KArc::ptr_eq(&c.desktop_of_thread(3).unwrap(), &d));
        c.process_ended();
        assert!(c.startup().unwrap().is_err());
    }
}
