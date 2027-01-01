//! gala's window station and desktop services over `nt::winsta`, for
//! gala's user32 (ARCHITECTURE "Window stations and desktops"): making
//! and opening by name, the process's and threads' connection handles,
//! setting them, closing, GetUserObjectInformation and the lists of
//! names and windows.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use super::super::job;
use super::super::object::{
    Handle, HandleEntry, MAXIMUM_ALLOWED, NamePin, OBJ_OWN_CLOSE, ObjectBody, ObjectRef,
};
use super::super::security::Descriptor;
use super::super::status::NtStatus;
use super::super::thread;
use super::super::winsta::{
    self, DEFAULT_DESKTOP, DESKTOP_CREATEWINDOW, DESKTOP_MAPPING, DESKTOP_READOBJECTS,
    DESKTOP_WRITEOBJECTS, Held, Plain, UOI_FLAGS, UOI_HEAPSIZE, UOI_IO, UOI_NAME, UOI_TYPE,
    UOI_USER_SID, WINSTA_CREATEDESKTOP, WINSTA_ENUMDESKTOPS, WINSTA_MAPPING, WSF_VISIBLE,
    desktop_of, station_of,
};
use super::security_calls::{check_object, effective_elevated, new_descriptor};
use super::{Call, HANDLE_ATTRIBUTES};
use crate::mm::heap::TryVec;

/// Opens named failures logged so far (the first 32 are).
static NOT_FOUND: AtomicU32 = AtomicU32::new(0);
/// Refused accesses logged so far (the first 32 are).
static REFUSED: AtomicU32 = AtomicU32::new(0);

/// What an open of a desktop asks for besides what its caller does
/// (Windows 11: OpenDesktop for 0 grants 0x81).
const DESKTOP_OPENED: u32 = DESKTOP_READOBJECTS | DESKTOP_WRITEOBJECTS;

/// The longest name a caller may pass (characters).
const MAX_NAME: u64 = 256;

impl Call<'_> {
    /// The caller's window station and startup desktop, chosen now if
    /// this is its first window station or desktop call (logged, with
    /// where the choice came from, and an event).
    pub(super) fn connection(&self) -> Result<(ObjectRef, ObjectRef), NtStatus> {
        let ui = &self.process.ui;
        if let Some(r) = ui.resolved() {
            return r;
        }
        let (origin, spec, inherited) = ui.request_of()?;
        let token = self.process.token.lock().clone();
        let (inherited, granted) = match inherited {
            Some((station, access)) => (Some(station), Some(access)),
            None => (None, None),
        };
        let chosen = winsta::choose(self.process.session, &token, &spec, inherited)
            .and_then(|(station, desktop)| self.hold(station, granted, desktop));
        let (r, first) = ui.set_resolved(chosen);
        if first {
            let (pid, name, session) = (self.process.id, self.process.name, self.process.session);
            match &r {
                Ok((s, d)) => {
                    let (s, d) = (station_of(s), desktop_of(d));
                    let (s, d) = (s.map_or(&[][..], |s| &s.name), d.map_or(&[][..], |d| &d.name));
                    info!(
                        "winsta: pid {pid} ({name}, session {session}) is on {}\\{} ({origin})",
                        Plain(s),
                        Plain(d)
                    );
                    crate::events::emit(
                        crate::events::Category::Window,
                        "winsta",
                        format_args!(
                            r#""op":"connect","pid":{pid},"session":{session},"station":{},"desktop":{},"from":"{}""#,
                            crate::events::Utf16(s),
                            crate::events::Utf16(d),
                            origin.tag()
                        ),
                    );
                }
                Err(e) => {
                    warn!(
                        "winsta: pid {pid} ({name}, session {session}) has no window station: \
                         \"{}\" ({origin}) gives {:#010x} (user32 does not start in it)",
                        Plain(&spec),
                        e.0
                    );
                    crate::events::emit(
                        crate::events::Category::Window,
                        "winsta",
                        format_args!(
                            r#""op":"connect failed","pid":{pid},"session":{session},"spec":{},"from":"{}","status":{}"#,
                            crate::events::Utf16(&spec),
                            origin.tag(),
                            e.0
                        ),
                    );
                }
            }
        }
        r
    }

    /// `station` and `desktop`, which the process is to be on, held with
    /// all the access the calling thread has to them (it may act as
    /// another than its process: a sandbox's child has more rights while
    /// it starts than after), or why it may not be there.
    fn hold(
        &self,
        station: NamePin,
        granted: Option<u32>,
        desktop: NamePin,
    ) -> Result<Held, NtStatus> {
        let of_station = match granted {
            Some(access) => access,
            None => self.checked("window station", &station, MAXIMUM_ALLOWED)?,
        };
        let of_desktop = self.checked("desktop", &desktop, MAXIMUM_ALLOWED | DESKTOP_OPENED)?;
        Ok(Held { station: (station, of_station), desktop: (desktop, of_desktop) })
    }

    /// The access an open of `object`, a window station or desktop, with
    /// `access` is granted. A refusal is logged (the first 32) and in the
    /// event stream: whoever gets one often says nothing.
    fn checked(&self, what: &str, object: &ObjectRef, access: u32) -> Result<u32, NtStatus> {
        check_object(self, object, access).inspect_err(|e| {
            let name = station_of(object).map(|s| &s.name).or(desktop_of(object).map(|d| &d.name));
            note_refused(self, what, name.map_or(&[], |n| n), access, *e);
        })
    }

    /// The desktop the calling thread is on.
    pub(super) fn own_desktop(&self) -> Result<ObjectRef, NtStatus> {
        self.connection()?;
        self.process.ui.desktop_of_thread(current_tid()?).ok_or(NtStatus::INVALID_HANDLE)
    }

    /// Its number (`window::Info::on`).
    pub(super) fn own_desktop_id(&self) -> Result<u64, NtStatus> {
        let on = self.own_desktop()?;
        desktop_of(&on).map(|d| d.id).ok_or(NtStatus::OBJECT_TYPE_MISMATCH)
    }

    /// A new handle to `object` granting `access` (the handles the
    /// connection opens itself, not inheritable).
    fn connection_handle(
        &self,
        (object, access): (ObjectRef, u32),
        attributes: u32,
    ) -> Result<u64, NtStatus> {
        let entry = HandleEntry { object, access, attributes };
        self.process.handles.lock().insert(entry).map(|h| h.0)
    }

    /// The process's window station handle, opened on first use.
    fn station_handle(&self) -> Result<u64, NtStatus> {
        self.connection()?;
        match self.process.ui.station_handle() {
            0 => {
                let (station, _) = self.process.ui.held().ok_or(NtStatus::INVALID_HANDLE)?;
                let opened = self.connection_handle(station, 0)?;
                let kept = self.process.ui.set_station_handle(opened);
                if kept != opened {
                    let entry = self.process.handles.lock().close(Handle(opened));
                    drop(entry);
                }
                Ok(kept)
            }
            h => Ok(h),
        }
    }

    /// The desktop handle of thread `tid` (the startup desktop's, opened
    /// on first use, unless the thread set its own).
    fn desktop_handle(&self, tid: u64) -> Result<u64, NtStatus> {
        self.connection()?;
        match self.process.ui.thread_desktop(tid) {
            0 => {
                let (_, desktop) = self.process.ui.held().ok_or(NtStatus::INVALID_HANDLE)?;
                let opened = self.connection_handle(desktop, OBJ_OWN_CLOSE)?;
                let kept = self.process.ui.set_desktop_handle(opened);
                if kept != opened {
                    let entry = self.process.handles.lock().close(Handle(opened));
                    drop(entry);
                }
                Ok(kept)
            }
            h => Ok(h),
        }
    }
}

/// The calling thread's id.
fn current_tid() -> Result<u64, NtStatus> {
    let me = thread::current().ok_or(NtStatus::INVALID_HANDLE)?;
    match &me.body {
        ObjectBody::Thread(t) => Ok(t.id),
        _ => Err(NtStatus::INVALID_HANDLE),
    }
}

/// An open of `what` "`name`" found nothing: logged (the first 32
/// times), so a program's failing open explains itself.
fn note_not_found(call: &Call<'_>, what: &str, name: &[u16], status: NtStatus) {
    if NOT_FOUND.fetch_add(1, Ordering::Relaxed) < 32 {
        info!(
            "winsta: pid {} ({}, session {}) asked for {what} \"{}\": {:#010x}",
            call.process.id,
            call.process.name,
            call.process.session,
            Plain(name),
            status.0
        );
    }
}

/// The caller may not have `access` to window station or desktop `name`,
/// or may not make it.
fn note_refused(call: &Call<'_>, what: &str, name: &[u16], access: u32, status: NtStatus) {
    let (pid, session) = (call.process.id, call.process.session);
    if REFUSED.fetch_add(1, Ordering::Relaxed) < 32 {
        warn!(
            "winsta: pid {pid} ({}, session {session}) is refused access {access:#010x} to {what} \
             \"{}\": {:#010x}",
            call.process.name,
            Plain(name),
            status.0
        );
    }
    crate::events::emit(
        crate::events::Category::Window,
        "winsta",
        format_args!(
            r#""op":"refused","pid":{pid},"session":{session},"what":"{what}","name":{},"access":{access},"status":{}"#,
            crate::events::Utf16(name),
            status.0
        ),
    );
}

/// `CreateWindowStationW` in the caller's session: the window station
/// `name` ("": the logon session's own, `Service-0x0-<luid>$`; any other
/// name takes an administrator), made without a desktop if there is none,
/// else opened, unless `flags` has CWF_CREATE_ONLY. The others are
/// ignored, as Windows does.
fn create_station(
    call: &Call<'_>,
    name: Vec<u16>,
    access: u32,
    flags: u32,
    given: Option<Descriptor>,
    attributes: u32,
    out: u64,
) -> NtStatus {
    const CWF_CREATE_ONLY: u32 = 1;
    let named = !name.is_empty();
    let name = if named {
        name
    } else {
        let token = call.process.token.lock().clone();
        tri!(winsta::own_station_name(&token))
    };
    if access == 0 || named && !effective_elevated(call) {
        note_refused(call, "window station", &name, access, NtStatus::ACCESS_DENIED);
        return NtStatus::ACCESS_DENIED;
    }
    let session = call.process.session;
    let (station, made) = match winsta::station_by_name(session, &name) {
        Ok(s) => (s, false),
        Err(NtStatus::OBJECT_NAME_NOT_FOUND) => {
            let security = tri!(new_descriptor(call, None, given, &WINSTA_MAPPING));
            tri!(winsta::create_station(session, &name, security))
        }
        Err(e) => return e,
    };
    if made {
        return call.return_handle(out, (*station).clone(), access, attributes);
    }
    if flags & CWF_CREATE_ONLY != 0 {
        return NtStatus::OBJECT_NAME_COLLISION;
    }
    let granted = tri!(call.checked("window station", &station, access));
    call.return_handle(out, (*station).clone(), granted, attributes)
}

/// `CreateDesktopExW` in the caller's window station: desktop `name`,
/// opened if it exists, whatever the case, else made with `given` or what
/// the station's descriptor passes on (`heap`: UOI_HEAPSIZE, 0 the
/// usual). Making one takes WINSTA_CREATEDESKTOP of the station (by the
/// caller's token, not by the station handle's access) and asking for
/// DESKTOP_CREATEWINDOW; its maker gets what it asks for, whatever the
/// descriptor says. The statuses are Windows 11's errors.
fn create_desktop(
    call: &Call<'_>,
    name: &[u16],
    access: u32,
    (flags, heap): (u32, u32),
    given: Option<Descriptor>,
    attributes: u32,
    out: u64,
) -> NtStatus {
    const DF_ALLOWOTHERACCOUNTHOOK: u32 = 1;
    if flags & !DF_ALLOWOTHERACCOUNTHOOK != 0 {
        return NtStatus::INVALID_PARAMETER;
    }
    tri!(desktop_name(name));
    if job::forbids(&call.process, job::UI_DESKTOP, "making a desktop") {
        return NtStatus::ACCESS_DENIED;
    }
    let (station, _) = tri!(call.connection());
    let Some(s) = station_of(&station) else { return NtStatus::OBJECT_TYPE_MISMATCH };
    let attributes = attributes | OBJ_OWN_CLOSE;
    let (desktop, made) = match s.desktop(name) {
        Some(d) => (d, false),
        None => {
            tri!(call.checked("window station", &station, WINSTA_CREATEDESKTOP));
            if DESKTOP_MAPPING.map(access) & DESKTOP_CREATEWINDOW == 0 {
                return NtStatus::NO_MEMORY;
            }
            let security = tri!(new_descriptor(call, Some(&station), given, &DESKTOP_MAPPING));
            tri!(winsta::create_desktop(&station, name, heap, security))
        }
    };
    if made {
        return call.return_handle(out, (*desktop).clone(), access, attributes);
    }
    let granted = tri!(call.checked("desktop", &desktop, access));
    call.return_handle(out, (*desktop).clone(), granted, attributes)
}

/// Whether `name` can be a desktop's: "" is STATUS_OBJECT_TYPE_MISMATCH,
/// a backslash STATUS_OBJECT_PATH_SYNTAX_BAD, as Windows reports them.
fn desktop_name(name: &[u16]) -> Result<(), NtStatus> {
    if name.is_empty() {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    }
    if name.contains(&u16::from(b'\\')) {
        return Err(NtStatus::OBJECT_PATH_SYNTAX_BAD);
    }
    Ok(())
}

/// GalaUserObjectCreate(Kind, *ObjectAttributes, DesiredAccess, Flags,
/// Heap, *Handle): Kind 0 is CreateWindowStationW (`create_station`), 1
/// CreateDesktopExW (`create_desktop`); the attributes give the name, the
/// descriptor and OBJ_INHERIT. A new handle each time.
pub(super) fn gala_user_object_create(call: &mut Call<'_>) -> NtStatus {
    let (kind, attributes, access) = (arg!(call, 0) as u32, arg!(call, 1), arg!(call, 2) as u32);
    let (flags, heap, out) = (arg!(call, 3) as u32, arg!(call, 4) as u32, arg!(call, 5));
    let Some((_, name, bits)) = tri!(call.raw_object_attributes(attributes)) else {
        return NtStatus::INVALID_PARAMETER;
    };
    if name.len() as u64 > MAX_NAME {
        return NtStatus::INVALID_PARAMETER;
    }
    let given = tri!(call.attributes_descriptor(attributes));
    let inherit = bits & HANDLE_ATTRIBUTES;
    match kind {
        0 => create_station(call, name, access, flags, given, inherit, out),
        1 => create_desktop(call, &name, access, (flags, heap), given, inherit, out),
        _ => NtStatus::INVALID_PARAMETER,
    }
}

/// GalaUserObjectOpen(Kind, *Name, NameLength, DesiredAccess, Inherit,
/// *Handle): Kind 0 opens window station Name of the caller's session
/// (OpenWindowStationW; no access asked for is refused), 1 desktop Name
/// of the caller's window station (OpenDesktopW: `desktop_name`'s errors;
/// always to read and write its objects too), 2 the input desktop
/// (OpenInputDesktop: STATUS_INVALID_DEVICE_REQUEST from a window station
/// that cannot receive input). A new handle each time.
pub(super) fn gala_user_object_open(call: &mut Call<'_>) -> NtStatus {
    let (kind, ptr, len) = (arg!(call, 0) as u32, arg!(call, 1), arg!(call, 2) as u32 as u64);
    let (access, inherit, out) = (arg!(call, 3) as u32, arg!(call, 4) as u32, arg!(call, 5));
    if len > MAX_NAME {
        return NtStatus::INVALID_PARAMETER;
    }
    let name = tri!(call.read_wide(ptr, len));
    let object = match kind {
        0 => match winsta::station_to_open(
            call.process.session,
            &call.process.token.lock().clone(),
            &name,
        ) {
            Ok(s) => s,
            Err(e) => {
                note_not_found(call, "window station", &name, e);
                return e;
            }
        },
        1 | 2 => {
            let (station, _) = tri!(call.connection());
            let Some(st) = station_of(&station) else { return NtStatus::OBJECT_TYPE_MISMATCH };
            let wanted: Vec<u16> = if kind == 1 {
                tri!(desktop_name(&name));
                name
            } else {
                if !st.interactive {
                    note_not_found(
                        call,
                        "the input desktop of",
                        &st.name,
                        NtStatus::INVALID_DEVICE_REQUEST,
                    );
                    return NtStatus::INVALID_DEVICE_REQUEST;
                }
                let mut d = Vec::new();
                for b in DEFAULT_DESKTOP.bytes() {
                    tri!(d.try_push(u16::from(b)).map_err(|_| NtStatus::NO_MEMORY));
                }
                d
            };
            match st.desktop(&wanted) {
                Some(d) => d,
                None => {
                    note_not_found(call, "desktop", &wanted, NtStatus::OBJECT_NAME_NOT_FOUND);
                    return NtStatus::OBJECT_NAME_NOT_FOUND;
                }
            }
        }
        _ => return NtStatus::INVALID_PARAMETER,
    };
    let attributes = if inherit != 0 { HANDLE_ATTRIBUTES } else { 0 };
    let (what, access, attributes) = match kind {
        0 if access == 0 => return NtStatus::ACCESS_DENIED,
        0 => ("window station", access, attributes),
        _ => ("desktop", access | DESKTOP_OPENED, attributes | OBJ_OWN_CLOSE),
    };
    let granted = tri!(call.checked(what, &object, access));
    call.return_handle(out, (*object).clone(), granted, attributes)
}

/// GalaUserObjectConnection(What, ThreadId, *Handle): What 0 is the
/// process's window station handle (GetProcessWindowStation), 1 the
/// desktop handle of thread ThreadId of the caller's process (0: the
/// calling thread; GetThreadDesktop). The same handle each time; it
/// cannot be closed while in use. What 2 connects the process without
/// opening a handle: user32 asks for it as it starts, when Windows
/// connects, and does not start if the answer is an error. What 3 gives
/// the number of the desktop thread ThreadId is on, 0 for the one that
/// gets the input, also without opening a handle.
pub(super) fn gala_user_object_connection(call: &mut Call<'_>) -> NtStatus {
    let (what, tid, out) = (arg!(call, 0) as u32, arg!(call, 1) as u32 as u64, arg!(call, 2));
    let handle = match what {
        0 => tri!(call.station_handle()),
        1 => {
            let tid = if tid == 0 { tri!(current_tid()) } else { tid };
            let threads = tri!(call.process.threads().map_err(|_| NtStatus::NO_MEMORY));
            let ours =
                threads.iter().any(|t| matches!(&t.body, ObjectBody::Thread(t) if t.id == tid));
            if !ours {
                return NtStatus::INVALID_PARAMETER;
            }
            tri!(call.desktop_handle(tid))
        }
        2 => {
            tri!(call.connection());
            return NtStatus::SUCCESS;
        }
        3 => {
            tri!(call.connection());
            let tid = if tid == 0 { tri!(current_tid()) } else { tid };
            let on = call.process.ui.desktop_of_thread(tid);
            let Some(on) = on.as_ref().and_then(|o| desktop_of(o)) else {
                return NtStatus::INVALID_HANDLE;
            };
            if on.receives_input() { 0 } else { on.id }
        }
        _ => return NtStatus::INVALID_PARAMETER,
    };
    tri!(call.write_u64(out, handle));
    NtStatus::SUCCESS
}

/// GalaUserObjectSet(What, Handle): What 0 makes Handle (a window
/// station) the process's (SetProcessWindowStation; its threads stay on
/// their desktops), 1 makes Handle (a desktop) the calling thread's
/// (SetThreadDesktop: STATUS_DEVICE_BUSY for a thread that has a window,
/// also to the desktop it is on).
pub(super) fn gala_user_object_set(call: &mut Call<'_>) -> NtStatus {
    let (what, h) = (arg!(call, 0) as u32, arg!(call, 1));
    let entry = tri!(call.handle(Handle(h)));
    tri!(call.connection());
    match what {
        0 => {
            if station_of(&entry.object).is_none() {
                return NtStatus::OBJECT_TYPE_MISMATCH;
            }
            call.process.ui.set_station(h, entry.object.clone());
        }
        1 => {
            if desktop_of(&entry.object).is_none() {
                return NtStatus::OBJECT_TYPE_MISMATCH;
            }
            let tid = tri!(current_tid());
            if call.process.desk.windows.thread_has(call.process.id as u32, tid as u32) {
                return NtStatus::DEVICE_BUSY;
            }
            // The startup desktop's handle exists first, so that setting
            // it back is told apart from setting another handle.
            tri!(call.desktop_handle(0));
            tri!(call.process.ui.set_thread_desktop(tid, h, entry.object.clone()));
        }
        _ => return NtStatus::INVALID_PARAMETER,
    }
    NtStatus::SUCCESS
}

/// GalaUserObjectClose(Kind, Handle): CloseWindowStation (Kind 0) or
/// CloseDesktop (1): the handle must be of that kind
/// (STATUS_OBJECT_TYPE_MISMATCH) and not in use by the process's
/// connection (STATUS_DEVICE_BUSY).
pub(super) fn gala_user_object_close(call: &mut Call<'_>) -> NtStatus {
    let (kind, h) = (arg!(call, 0) as u32, arg!(call, 1));
    let entry = tri!(call.handle(Handle(h)));
    let (right_kind, busy) = match kind {
        0 => (station_of(&entry.object).is_some(), call.process.ui.holds(h)),
        1 => (desktop_of(&entry.object).is_some(), call.process.ui.desktop_in_use(h)),
        _ => return NtStatus::INVALID_PARAMETER,
    };
    if !right_kind {
        return NtStatus::OBJECT_TYPE_MISMATCH;
    }
    if busy {
        return NtStatus::DEVICE_BUSY;
    }
    drop(entry);
    let closed = call.process.handles.lock().close(Handle(h));
    drop(closed);
    NtStatus::SUCCESS
}

/// Appends `s` and a NUL as UTF-16 bytes.
fn push_text(out: &mut Vec<u8>, s: impl Iterator<Item = u16>) -> Result<(), NtStatus> {
    for c in s.chain(core::iter::once(0)) {
        out.try_extend_from_slice(&c.to_le_bytes()).map_err(|_| NtStatus::NO_MEMORY)?;
    }
    Ok(())
}

/// Copies `bytes` to the caller's buffer, their size to *Needed (if
/// given); STATUS_BUFFER_TOO_SMALL if Length is short.
fn give(call: &Call<'_>, bytes: &[u8], buffer: u64, length: u64, needed: u64) -> NtStatus {
    if needed != 0 {
        tri!(call.write_u32(needed, bytes.len() as u32));
    }
    if buffer == 0 || length < bytes.len() as u64 {
        return NtStatus::BUFFER_TOO_SMALL;
    }
    if call.process.write(buffer, bytes).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    NtStatus::SUCCESS
}

/// GalaUserObjectInformation(Handle, Index, *Buffer, Length, *Needed):
/// GetUserObjectInformationW of a window station or desktop handle:
/// UOI_FLAGS (USEROBJECTFLAGS: the handle's inheritance, WSF_VISIBLE for
/// a visible station), UOI_NAME, UOI_TYPE ("WindowStation", "Desktop";
/// UTF-16 with the NUL), a desktop's UOI_IO (a BOOL: it receives input)
/// and UOI_HEAPSIZE (KB; a window station answers either with
/// ERROR_INVALID_FUNCTION and needs 0 bytes, as Windows does),
/// UOI_USER_SID (the user of the interactive station and its input
/// desktop, as the caller's token names it; the others have none: 0
/// bytes). *Needed gets the size, also when Length is short.
pub(super) fn gala_user_object_information(call: &mut Call<'_>) -> NtStatus {
    let (h, index, buffer) = (arg!(call, 0), arg!(call, 1) as u32, arg!(call, 2));
    let (length, needed) = (arg!(call, 3) as u32 as u64, arg!(call, 4));
    let entry = tri!(call.handle(Handle(h)));
    let (station, desktop) = (station_of(&entry.object), desktop_of(&entry.object));
    if station.is_none() && desktop.is_none() {
        return NtStatus::OBJECT_TYPE_MISMATCH;
    }
    let mut bytes = Vec::new();
    match index {
        UOI_FLAGS => {
            let inherit = u32::from(entry.attributes & HANDLE_ATTRIBUTES != 0);
            let flags = if station.is_some_and(|s| s.visible()) { WSF_VISIBLE } else { 0 };
            for v in [inherit, 0, flags] {
                tri!(
                    bytes.try_extend_from_slice(&v.to_le_bytes()).map_err(|_| NtStatus::NO_MEMORY)
                );
            }
        }
        UOI_NAME => {
            let name = station.map(|s| &s.name).or(desktop.map(|d| &d.name));
            tri!(push_text(&mut bytes, name.map_or(&[][..], |n| n).iter().copied()));
        }
        UOI_TYPE => {
            tri!(push_text(&mut bytes, entry.object.type_name().bytes().map(u16::from)));
        }
        UOI_IO | UOI_HEAPSIZE => {
            // A desktop's alone: STATUS_NOT_IMPLEMENTED is
            // ERROR_INVALID_FUNCTION.
            let Some(desktop) = desktop else {
                if needed != 0 {
                    tri!(call.write_u32(needed, 0));
                }
                return NtStatus::NOT_IMPLEMENTED;
            };
            let v =
                if index == UOI_IO { u32::from(desktop.receives_input()) } else { desktop.heap };
            tri!(bytes.try_extend_from_slice(&v.to_le_bytes()).map_err(|_| NtStatus::NO_MEMORY));
        }
        UOI_USER_SID => {
            let user = station.is_some_and(|s| s.interactive)
                || desktop.is_some_and(|d| d.receives_input());
            let token = call.process.token.lock().clone();
            if user && let Some(sid) = winsta::logon_sid(&token) {
                let mut b = [0u8; 68];
                sid.write(&mut b);
                tri!(bytes.try_extend_from_slice(&b[..sid.len()]).map_err(|_| NtStatus::NO_MEMORY));
            }
            if bytes.is_empty() {
                if needed != 0 {
                    tri!(call.write_u32(needed, 0));
                }
                return NtStatus::SUCCESS;
            }
        }
        _ => {
            // UOI_TIMERPROC_EXCEPTION_SUPPRESSION: a process's.
            super::super::ledger::record("GalaUserObjectInformation", "index", u64::from(index));
            return NtStatus::INVALID_PARAMETER;
        }
    }
    give(call, &bytes, buffer, length, needed)
}

/// The most windows a desktop's list names.
const MAX_LISTED: usize = 1024;

/// GalaUserObjectEnum(Handle, *Buffer, Length, *Needed): the names of the
/// caller's session's window stations (Handle 0; EnumWindowStationsW) or
/// of a window station's desktops (WINSTA_ENUMDESKTOPS; EnumDesktopsW),
/// each UTF-16 with its NUL, then one more NUL; or a desktop's top-level
/// windows (DESKTOP_READOBJECTS; EnumDesktopWindows), the highest first,
/// a ULONG64 each.
pub(super) fn gala_user_object_enum(call: &mut Call<'_>) -> NtStatus {
    let (h, buffer, length, needed) =
        (arg!(call, 0), arg!(call, 1), arg!(call, 2) as u32 as u64, arg!(call, 3));
    let names = if h == 0 {
        tri!(winsta::station_names(call.process.session))
    } else {
        let entry = tri!(call.handle(Handle(h)));
        if let Some(desktop) = desktop_of(&entry.object) {
            tri!(entry.require(DESKTOP_READOBJECTS));
            let mut hwnds = Vec::new();
            tri!(hwnds.try_reserve_exact(MAX_LISTED).map_err(|_| NtStatus::NO_MEMORY));
            hwnds.resize(MAX_LISTED, 0u64);
            let n = call.process.desk.windows.children(0, desktop.id, &mut hwnds);
            let mut bytes = Vec::new();
            for hwnd in &hwnds[..n.min(MAX_LISTED)] {
                tri!(
                    bytes
                        .try_extend_from_slice(&hwnd.to_le_bytes())
                        .map_err(|_| NtStatus::NO_MEMORY)
                );
            }
            return give(call, &bytes, buffer, length, needed);
        }
        let Some(station) = station_of(&entry.object) else {
            return NtStatus::OBJECT_TYPE_MISMATCH;
        };
        tri!(entry.require(WINSTA_ENUMDESKTOPS));
        tri!(station.desktop_names())
    };
    let mut bytes = Vec::new();
    for name in &names {
        tri!(push_text(&mut bytes, name.iter().copied()));
    }
    tri!(bytes.try_extend_from_slice(&[0, 0]).map_err(|_| NtStatus::NO_MEMORY));
    give(call, &bytes, buffer, length, needed)
}
