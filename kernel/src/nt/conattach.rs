//! Moving a running process between consoles (ROADMAP CA, ARCHITECTURE
//! "Attaching a console"). A process's console is the session in
//! `Process::console` (the window or pseudo console its console output
//! goes to and its console input comes from), or none: then the serial
//! line, or, after FreeConsole, no console at all (`console_freed`).
//!
//! - `gala console attach <pid>` (`attach`): a new session for a process
//!   that is running, hosted by gala's conhost.exe in a window, and the
//!   process's standard handles swapped onto new console objects of it,
//!   in one hold of its handle table's lock, so that every system call it
//!   makes is wholly before or wholly after the swap. The handles it had
//!   are *parked* (still counted as handles, so a pipe it wrote to is not
//!   seen closed) and put back by `detach`; other processes' handles to
//!   the same objects never change. A NULL standard handle gets a new
//!   handle, written into its parameters. Optionally its descendants
//!   that are running come along (each swapped the same way); processes
//!   it starts later inherit the session as any console's children do.
//! - `gala console detach <pid>`: the handles go back, the process leaves
//!   the session; a session made by an attach closes when the last
//!   process leaves it (its host, the window, then ends). Closing the
//!   window detaches the processes attached to it instead of ending them.
//! - kernel32's FreeConsole, AllocConsole and AttachConsole (`free`,
//!   `alloc`, `attach_to`): kernel32 sets the standard handles itself, as
//!   Windows' does.
//!
//! Every move is a `console:` line and a `console` event (`console
//! attach`, `console detach`, `console free`, `console alloc`); the state
//! dump's `statedump: consoles:` line has every session, its origin and
//! its processes (`conhost::Summary`), and `statedump: console
//! attachments:` the handles each attached process has parked.

use super::conhost::{self, Origin, Session};
use super::layout;
use super::object::{Handle, HandleEntry, KObject, ObjectBody, ObjectRef};
use super::process::Process;
use super::status::NtStatus;
use crate::mm::heap::{KArc, TryVec};
use crate::sync::IrqMutex;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

/// One standard handle `attach` swapped.
struct Swapped {
    /// Which (0 input, 1 output, 2 error) and its value.
    which: usize,
    handle: u64,
    /// What the process had there, parked (None: nothing, or a NULL
    /// standard handle, `filled`).
    old: Option<HandleEntry>,
    /// The console object put there.
    new: ObjectRef,
    /// The standard handle was NULL: `handle` is new, and written into
    /// the process's parameters.
    filled: bool,
}

/// A process `attach` put in a session.
struct Attachment {
    pid: u64,
    name: &'static str,
    session: KArc<Session>,
    /// The process `gala console attach` named (itself, or the ancestor
    /// it came along with).
    made_for: u64,
    swapped: Vec<Swapped>,
}

static ATTACHED: IrqMutex<Vec<Attachment>> = IrqMutex::new(Vec::new());

/// Whether any process is attached to a console by `gala console attach`
/// (a handover cannot carry the attachment: `conhost::carry_refusal`).
pub fn attached() -> bool {
    !ATTACHED.lock().is_empty()
}

/// What a process's standard handles were before the attach, as the
/// state dump shows them.
pub struct Summary;

impl core::fmt::Display for Summary {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let list = ATTACHED.lock();
        if list.is_empty() {
            return f.write_str("none");
        }
        for (i, a) in list.iter().enumerate() {
            if i > 0 {
                f.write_str("; ")?;
            }
            write!(
                f,
                "pid {} ({}) console {} for pid {}:",
                a.pid, a.name, a.session.id, a.made_for
            )?;
            for s in &a.swapped {
                let was = match &s.old {
                    Some(e) => e.object.type_name(),
                    None if s.filled => "NULL",
                    None => "nothing",
                };
                write!(f, " {}=0x{:x} (was {was})", STD_NAMES[s.which], s.handle)?;
            }
        }
        Ok(())
    }
}

const STD_NAMES: [&str; 3] = ["stdin", "stdout", "stderr"];

/// Whether process `p` has ended (its exit is recorded).
fn ended(p: &Process) -> bool {
    *p.exit_time.lock() != 0
}

/// The running processes in session `s` other than `except`.
fn members(s: &Session, except: u64) -> usize {
    match super::process::running() {
        Ok(list) => list.iter().filter(|p| p.id != except && p.in_console(s)).count(),
        // Without memory to look, it is taken as used (never closed then).
        Err(_) => 1,
    }
}

/// A session made for running processes (AllocConsole, `gala console
/// attach`) that nothing is in any more closes: its host (the window)
/// ends. Sessions programs were started with are left as they are.
fn close_if_empty(s: &KArc<Session>, except: u64) {
    if s.origin() == Origin::Start || s.is_closed() || members(s, except) > 0 {
        return;
    }
    crate::info!("console: session {} closes: no process is in it any more", s.id);
    conhost::close(s);
}

/// Wakes what waits on session `s` for its processes (a cooked read, a
/// raw read, a control-handler thread): one that left it looks again.
fn wake(s: &Session) {
    super::wait::set_signal(&s.input_ready, 1);
    super::wait::set_signal(&s.ctrl_event, 1);
}

/// Starts conhost.exe for session `s` (its window titled `title`) under
/// a copy of `token`; the host's process id.
fn start_host(s: &Session, title: &str, token: &ObjectRef) -> Result<u64, NtStatus> {
    let Some(host) = super::action::conhost_exe() else {
        crate::warn!("console: no conhost.exe for console {} ({title})", s.id);
        return Err(NtStatus::OBJECT_NAME_NOT_FOUND);
    };
    let mut buf = [0u8; 160];
    let mut w = Text { buf: &mut buf, at: 0 };
    core::fmt::write(&mut w, format_args!("{} {title}", s.id))
        .map_err(|_| NtStatus::BUFFER_TOO_SMALL)?;
    let at = w.at;
    let args = core::str::from_utf8(&buf[..at]).map_err(|_| NtStatus::INVALID_PARAMETER)?;
    let token = super::token::for_new_process(Some(token))?;
    super::action::start_path(host, args, None, Some(token))
}

/// Text formatted into a fixed buffer (a conhost.exe command line).
struct Text<'a> {
    buf: &'a mut [u8],
    at: usize,
}

impl core::fmt::Write for Text<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let end = self.at + s.len();
        self.buf.get_mut(self.at..end).ok_or(core::fmt::Error)?.copy_from_slice(s.as_bytes());
        self.at = end;
        Ok(())
    }
}

/// Whether process `p`'s desktop has a shell to show a window on.
fn has_screen(p: &Process) -> bool {
    super::desktop::has_shell(&p.desk.shell)
}

/// `gala console attach <pid>`: a console window for process `target`,
/// which has none, its standard handles swapped onto it; with
/// `children`, its running descendants come along. The session and its
/// host's process id.
pub fn attach(target: &KArc<Process>, children: bool) -> Result<(KArc<Session>, u64), NtStatus> {
    if ended(target) {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    if let Some(s) = target.console() {
        crate::warn!(
            "console: pid {} ({}) not attached: it is in console {} already",
            target.id,
            target.name,
            s.id
        );
        return Err(NtStatus::INVALID_DEVICE_STATE);
    }
    if !has_screen(target) {
        crate::warn!("console: pid {} ({}) not attached: no screen here", target.id, target.name);
        return Err(NtStatus::NOT_SUPPORTED);
    }
    // Who comes along (read first: the list takes memory).
    let mut along: Vec<KArc<Process>> = Vec::new();
    along.try_push(target.clone()).map_err(|_| NtStatus::NO_MEMORY)?;
    if children {
        let running = super::process::running().map_err(|_| NtStatus::NO_MEMORY)?;
        // Descendants: a pass per generation, until none is added.
        loop {
            let before = along.len();
            for p in running.iter() {
                let child = along.iter().any(|a| a.id == p.parent_id)
                    && !along.iter().any(|a| a.id == p.id);
                if child && p.console().is_none() {
                    along.try_push(p.clone()).map_err(|_| NtStatus::NO_MEMORY)?;
                }
            }
            if along.len() == before {
                break;
            }
        }
    }
    let session = conhost::create()?;
    session.set_origin(Origin::Attach);
    let token = target.token.lock().clone();
    session.set_user_of(&token);
    let host = match start_host(&session, target.name, &token) {
        Ok(pid) => pid,
        Err(e) => {
            conhost::close(&session);
            return Err(e);
        }
    };
    let mut moved = 0;
    for p in along.iter() {
        match swap_in(p, &session, target.id) {
            Ok(n) => {
                moved += 1;
                crate::info!(
                    "console: pid {} ({}) attached to console {} (host conhost.exe pid {host}, by gala console attach {}): {n} standard handle(s) swapped",
                    p.id,
                    p.name,
                    session.id,
                    target.id
                );
                crate::events::emit(
                    crate::events::Category::Console,
                    "console attach",
                    format_args!(
                        r#""id":{},"pid":{},"name":{},"host":{host},"by":"gala","for":{},"handles":{n}"#,
                        session.id,
                        p.id,
                        crate::events::Str(p.name),
                        target.id
                    ),
                );
            }
            Err(e) => crate::warn!(
                "console: pid {} ({}) not attached to console {}: {e:?}",
                p.id,
                p.name,
                session.id
            ),
        }
    }
    if moved == 0 {
        conhost::close(&session);
        return Err(NtStatus::PROCESS_IS_TERMINATING);
    }
    Ok((session, host))
}

/// Process `p`'s standard handles onto new console objects of session
/// `s`, and `p` into `s`, in one hold of its handle table's lock;
/// recorded for `detach`. How many handles were swapped.
fn swap_in(p: &KArc<Process>, s: &KArc<Session>, made_for: u64) -> Result<usize, NtStatus> {
    // The standard handles' values, from its parameters (user memory:
    // read before any lock is taken).
    let params = p
        .read_u64(layout::PEB_ADDRESS + layout::peb::PROCESS_PARAMETERS)
        .map_err(|_| NtStatus::ACCESS_VIOLATION)?;
    let mut std = [0u64; 3];
    for (i, v) in std.iter_mut().enumerate() {
        *v = p.read_u64(params + layout::params::STANDARD_INPUT + 8 * i as u64).unwrap_or(0);
    }
    let input = KObject::new(ObjectBody::ConsoleInput).map_err(|_| NtStatus::NO_MEMORY)?;
    let output = KObject::new(ObjectBody::ConsoleOutput).map_err(|_| NtStatus::NO_MEMORY)?;
    // Room in the list first: nothing fails once the handles are swapped.
    ATTACHED.lock().try_reserve(1).map_err(|_| NtStatus::NO_MEMORY)?;
    let mut swapped: Vec<Swapped> = Vec::new();
    swapped.try_reserve_exact(3).map_err(|_| NtStatus::NO_MEMORY)?;
    {
        let mut table = p.handles.lock();
        if ended(p) {
            return Err(NtStatus::PROCESS_IS_TERMINATING);
        }
        for (which, &h) in std.iter().enumerate() {
            let object = if which == 0 { input.clone() } else { output.clone() };
            let entry = HandleEntry {
                object: object.clone(),
                access: object.mapping().all,
                attributes: super::object::OBJ_INHERIT,
            };
            // Standard output and error are often one handle.
            if h != 0 && swapped.iter().any(|s| s.handle == h) {
                continue;
            }
            if h == 0 {
                // A WOW64 process's 32-bit side reads its own copy of the
                // parameters, which is not written here.
                if p.wow64.is_some() {
                    continue;
                }
                // Over its handle quota it stays NULL (the others are
                // swapped already: the attach goes on).
                match table.insert(entry) {
                    Ok(new) => {
                        let _ = swapped.try_push(Swapped {
                            which,
                            handle: new.0,
                            old: None,
                            new: object,
                            filled: true,
                        });
                    }
                    Err(e) => crate::warn!(
                        "console: pid {} ({}): its NULL {} not filled: {e:?}",
                        p.id,
                        p.name,
                        STD_NAMES[which]
                    ),
                }
                continue;
            }
            match table.replace(Handle(h), entry) {
                Ok(old) => {
                    let _ = swapped.try_push(Swapped {
                        which,
                        handle: h,
                        old,
                        new: object,
                        filled: false,
                    });
                }
                Err(_) => crate::warn!(
                    "console: pid {} ({}): its {} 0x{h:x} is no handle value; left as it is",
                    p.id,
                    p.name,
                    STD_NAMES[which]
                ),
            }
        }
        p.set_console(Some(s.clone()));
        p.console_freed.store(false, Ordering::Release);
    }
    for sw in swapped.iter().filter(|sw| sw.filled) {
        let at = params + layout::params::STANDARD_INPUT + 8 * sw.which as u64;
        if p.write_u64(at, sw.handle).is_err() {
            crate::warn!(
                "console: pid {}: its parameters' {} not written",
                p.id,
                STD_NAMES[sw.which]
            );
        }
    }
    let n = swapped.len();
    let record = Attachment { pid: p.id, name: p.name, session: s.clone(), made_for, swapped };
    // Reserved above.
    let _ = ATTACHED.lock().try_push(record);
    Ok(n)
}

/// Puts back what `a` swapped (handles the process changed since are
/// left as they are, their parked ones let go) and takes the process out
/// of the session, if it is still there. How many went back.
fn restore(a: Attachment) -> usize {
    let Some(p) = super::process::by_id(a.pid) else {
        a.swapped.into_iter().filter_map(|s| s.old).for_each(KObject::release_parked);
        return 0;
    };
    let mut back = 0;
    let mut cleared: [Option<usize>; 3] = [None; 3];
    {
        let mut table = p.handles.lock();
        for s in a.swapped {
            let ours = table.get(Handle(s.handle)).is_some_and(|e| KArc::ptr_eq(&e.object, &s.new));
            if !ours {
                if let Some(old) = s.old {
                    KObject::release_parked(old);
                }
                continue;
            }
            back += 1;
            match s.old {
                Some(old) => match table.put_back(Handle(s.handle), old) {
                    Ok(Some(console)) => KObject::release_parked(console),
                    Ok(None) => {}
                    Err(_) => {}
                },
                None => {
                    drop(table.close(Handle(s.handle)));
                    if s.filled {
                        cleared[s.which] = Some(s.handle as usize);
                    }
                }
            }
        }
        if p.in_console(&a.session) {
            p.set_console(None);
        }
    }
    // A handle written into the parameters goes from there too.
    if let Ok(params) = p.read_u64(layout::PEB_ADDRESS + layout::peb::PROCESS_PARAMETERS) {
        for (which, h) in cleared.iter().enumerate() {
            let at = params + layout::params::STANDARD_INPUT + 8 * which as u64;
            if let Some(h) = h
                && p.read_u64(at).is_ok_and(|v| v == *h as u64)
            {
                let _ = p.write_u64(at, 0);
            }
        }
    }
    back
}

/// The attachments of process `pid`, or, `with_made`, every one made by
/// `gala console attach <pid>` (its descendants that came along).
fn take(pid: u64, with_made: bool) -> Vec<Attachment> {
    let mut out = Vec::new();
    let mut list = ATTACHED.lock();
    let mut i = 0;
    while i < list.len() {
        let a = &list[i];
        if a.pid == pid || (with_made && a.made_for == pid) {
            if out.try_reserve(1).is_err() {
                break;
            }
            // Reserved above: cannot fail.
            let _ = out.try_push(list.swap_remove(i));
        } else {
            i += 1;
        }
    }
    out
}

/// `gala console detach <pid>`: process `target` leaves its console
/// session (and so do the processes `gala console attach <pid>` brought
/// along); its standard handles go back. The session it left.
pub fn detach(target: &KArc<Process>, why: &str) -> Result<KArc<Session>, NtStatus> {
    let Some(session) = target.console() else {
        return Err(NtStatus::NOT_FOUND);
    };
    let mut back = 0;
    for a in take(target.id, true) {
        let (pid, name) = (a.pid, a.name);
        let n = restore(a);
        if pid == target.id {
            back = n;
        } else {
            note_detach(&session, pid, name, n, why);
        }
    }
    // One that was in it without an attach (a program started in a
    // window) leaves it too; its handles are console objects already,
    // which now write to the serial line.
    target.set_console(None);
    note_detach(&session, target.id, target.name, back, why);
    wake(&session);
    close_if_empty(&session, 0);
    Ok(session)
}

fn note_detach(s: &Session, pid: u64, name: &str, back: usize, why: &str) {
    crate::info!(
        "console: pid {pid} ({name}) detached from console {} ({why}): {back} standard handle(s) put back",
        s.id
    );
    crate::events::emit(
        crate::events::Category::Console,
        "console detach",
        format_args!(
            r#""id":{},"pid":{pid},"name":{},"why":{},"handles":{back}"#,
            s.id,
            crate::events::Str(name),
            crate::events::Str(why)
        ),
    );
}

/// Session `s`'s host ended (its window was closed): the processes
/// `gala console attach` put in it are let go, not ended with it.
pub fn host_ended(s: &KArc<Session>) {
    let mut gone = Vec::new();
    {
        let mut list = ATTACHED.lock();
        let mut i = 0;
        while i < list.len() {
            if KArc::ptr_eq(&list[i].session, s) && gone.try_reserve(1).is_ok() {
                // Reserved in the condition: cannot fail.
                let _ = gone.try_push(list.swap_remove(i));
            } else {
                i += 1;
            }
        }
    }
    for a in gone {
        let (pid, name) = (a.pid, a.name);
        let back = restore(a);
        note_detach(s, pid, name, back, "its window closed");
    }
    wake(s);
}

/// Process `p` has ended: its attachments go (their parked handles are
/// let go), and a session made for running processes that it was the
/// last in closes.
pub fn process_ended(p: &Process) {
    for a in take(p.id, false) {
        a.swapped.into_iter().filter_map(|s| s.old).for_each(KObject::release_parked);
    }
    if let Some(s) = p.console() {
        close_if_empty(&s, p.id);
    }
}

/// FreeConsole: the caller leaves its console (a session, or the serial
/// line) and has none. Its standard handles stay as they are (kernel32
/// closes those it opened); handles `gala console attach` parked are
/// let go.
pub fn free(caller: &KArc<Process>) {
    let was_freed = caller.console_freed.swap(true, Ordering::AcqRel);
    for a in take(caller.id, false) {
        a.swapped.into_iter().filter_map(|s| s.old).for_each(KObject::release_parked);
    }
    let old = caller.set_console(None);
    let id = old.as_ref().map_or(0, |s| s.id);
    if !was_freed {
        crate::info!(
            "console: pid {} ({}) frees its console ({})",
            caller.id,
            caller.name,
            if id == 0 { "the serial line" } else { "a session" }
        );
        crate::events::emit(
            crate::events::Category::Console,
            "console free",
            format_args!(
                r#""id":{id},"pid":{},"name":{}"#,
                caller.id,
                crate::events::Str(caller.name)
            ),
        );
    }
    if let Some(s) = old {
        wake(&s);
        close_if_empty(&s, 0);
    }
}

/// AllocConsole: a console window for the caller, which has no console
/// (STATUS_ACCESS_DENIED when it has one). Without a screen it gets the
/// serial line's console. The session (None: the serial line).
pub fn alloc(caller: &KArc<Process>) -> Result<Option<KArc<Session>>, NtStatus> {
    if !caller.console_freed.load(Ordering::Acquire) {
        return Err(NtStatus::ACCESS_DENIED);
    }
    let session = if has_screen(caller) {
        let session = conhost::create()?;
        session.set_origin(Origin::Alloc);
        let token = caller.token.lock().clone();
        session.set_user_of(&token);
        match start_host(&session, caller.name, &token) {
            Ok(host) => {
                crate::info!(
                    "console: pid {} ({}) allocates console {} (host conhost.exe pid {host})",
                    caller.id,
                    caller.name,
                    session.id
                );
                Some(session)
            }
            Err(e) => {
                conhost::close(&session);
                return Err(e);
            }
        }
    } else {
        crate::info!(
            "console: pid {} ({}) allocates a console: no screen here, the serial line",
            caller.id,
            caller.name
        );
        None
    };
    caller.set_console(session.clone());
    caller.console_freed.store(false, Ordering::Release);
    crate::events::emit(
        crate::events::Category::Console,
        "console alloc",
        format_args!(
            r#""id":{},"pid":{},"name":{}"#,
            session.as_ref().map_or(0, |s| s.id),
            caller.id,
            crate::events::Str(caller.name)
        ),
    );
    Ok(session)
}

/// AttachConsole(pid): the caller, which has no console
/// (STATUS_ACCESS_DENIED when it has one), joins process `pid`'s
/// (u32::MAX: its parent's): STATUS_INVALID_PARAMETER when there is no
/// such process, STATUS_INVALID_HANDLE when it has no console. The
/// session it joined (None: the serial line).
pub fn attach_to(caller: &KArc<Process>, pid: u32) -> Result<Option<KArc<Session>>, NtStatus> {
    if !caller.console_freed.load(Ordering::Acquire) {
        return Err(NtStatus::ACCESS_DENIED);
    }
    let id = if pid == u32::MAX { caller.parent_id } else { u64::from(pid) };
    let target = (id != 0)
        .then(|| super::process::by_id(id))
        .flatten()
        .filter(|p| !ended(p))
        .ok_or(NtStatus::INVALID_PARAMETER)?;
    if target.console_freed.load(Ordering::Acquire) {
        return Err(NtStatus::INVALID_HANDLE);
    }
    let session = target.console();
    if session.as_ref().is_some_and(|s| s.is_closed()) {
        return Err(NtStatus::INVALID_HANDLE);
    }
    // Another user's console (or a higher level's) is not joined by
    // naming one of its processes.
    if let Some(s) = session.as_ref().filter(|s| !s.may_use(caller)) {
        crate::warn!(
            "security: pid {} ({}) may not attach to console {} of pid {} ({}): another user's",
            caller.id,
            caller.name,
            s.id,
            target.id,
            target.name
        );
        return Err(NtStatus::ACCESS_DENIED);
    }
    caller.set_console(session.clone());
    caller.console_freed.store(false, Ordering::Release);
    let sid = session.as_ref().map_or(0, |s| s.id);
    crate::info!(
        "console: pid {} ({}) attached to console {sid} of pid {} ({}) (AttachConsole)",
        caller.id,
        caller.name,
        target.id,
        target.name
    );
    crate::events::emit(
        crate::events::Category::Console,
        "console attach",
        format_args!(
            r#""id":{sid},"pid":{},"name":{},"host":{},"by":"AttachConsole","for":{},"handles":0"#,
            caller.id,
            crate::events::Str(caller.name),
            session.as_ref().map_or(0, |s| s.host()),
            target.id
        ),
    );
    Ok(session)
}
