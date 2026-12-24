//! UAC's elevation (docs/SECURITY.md "Elevation"): a program started
//! with the boot user's full token once the user has said yes to the
//! consent prompt. Two askers: shell32's "runas" for a caller whose token
//! is the filtered half of a split token (GalaElevate, which waits for
//! the answer and returns the program's process handle), and the start
//! menu's entries that need an administrator (`ask` with no reply).
//!
//! The prompt is the desktop shell's (`desktop::consent`), shown on the
//! asker's session's desktop when the console shows it, one request at a
//! time per session (the others wait in `PENDING`, in order). Only the
//! keyboard and mouse answer it: input a program injects is refused while
//! it is up. Where no prompt can be shown (nothing shows desktops, or
//! not this one) the request is declined at once, as a prompt nobody can
//! answer would be. Every request, answer and withdrawal is logged
//! (`elevate:` lines) with a `logon` event `elevation`.

use super::object::{Event, EventType, KObject, ObjectBody, ObjectRef};
use super::process::Process;
use super::status::NtStatus;
use super::wait::Dispatcher;
use crate::mm::heap::{KArc, TryVec};
use crate::sync::IrqMutex;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

/// What an asker that waits hears: the program's process once it is
/// started, or why there is none (STATUS_CANCELLED: the user said no).
pub struct Reply {
    event: ObjectRef,
    outcome: IrqMutex<Option<Result<KArc<Process>, NtStatus>>>,
}

impl Reply {
    pub fn new() -> Result<KArc<Reply>, NtStatus> {
        let event = KObject::new(ObjectBody::Event(Event {
            kind: EventType::Notification,
            dispatcher: Dispatcher::new(0),
        }))
        .map_err(|_| NtStatus::NO_MEMORY)?;
        KArc::try_new(Reply { event, outcome: IrqMutex::new(None) })
            .map_err(|_| NtStatus::NO_MEMORY)
    }

    /// The outcome (the first one told counts), and the waiter wakes.
    pub fn finish(&self, outcome: Result<KArc<Process>, NtStatus>) {
        {
            let mut o = self.outcome.lock();
            if o.is_none() {
                *o = Some(outcome);
            }
        }
        super::wait::set_signal(&self.event, 1);
    }

    /// The event set when there is an outcome.
    pub fn event(&self) -> &ObjectRef {
        &self.event
    }

    pub fn take(&self) -> Option<Result<KArc<Process>, NtStatus>> {
        self.outcome.lock().take()
    }
}

/// A request waiting for its answer.
struct Pending {
    id: u64,
    desk: KArc<super::session::Desk>,
    path: &'static str,
    args: Vec<u8>,
    /// The full token the program gets (primary).
    token: ObjectRef,
    /// Who asked: a process id, 0 for the start menu.
    asker: u64,
    reply: Option<KArc<Reply>>,
    /// When it was asked (monotonic ns), and whether its prompt is up.
    since: u64,
    shown: bool,
}

static PENDING: IrqMutex<Vec<Pending>> = IrqMutex::new(Vec::new());
static NEXT_ID: AtomicU64 = AtomicU64::new(1);

/// The full token a program elevated from primary token `own` gets: the
/// other half of its split token, primary, a token of its own
/// (STATUS_NO_SUCH_LOGON_SESSION: `own` is not the filtered half of a
/// split token, so there is nothing to elevate to without credentials).
pub fn full_token(own: &ObjectRef) -> Result<ObjectRef, NtStatus> {
    let ObjectBody::Token(t) = &own.body else { return Err(NtStatus::OBJECT_TYPE_MISMATCH) };
    let linked = {
        let d = t.data.lock();
        if d.elevation_type != 3 {
            return Err(NtStatus::NO_SUCH_LOGON_SESSION);
        }
        d.linked()
    };
    let mut data = linked.ok_or(NtStatus::NO_SUCH_LOGON_SESSION)??;
    data.kind = super::token::TokenType::Primary;
    super::token::object(data)
}

/// Whether primary token `token` is elevated (TokenElevation 1).
pub fn is_elevated(token: &ObjectRef) -> bool {
    match &token.body {
        ObjectBody::Token(t) => t.data.lock().elevated(),
        _ => false,
    }
}

/// Asks the user whether the program at `path` (with `args`) may start
/// with primary token `token` (`full_token`), on `desk`'s session: the
/// request's id. `asker` is the asking process (0: the start menu);
/// `reply`, if any, hears the outcome. STATUS_NOT_SUPPORTED or
/// STATUS_INVALID_DEVICE_STATE when no prompt can be shown there
/// (`desktop::show_consent`): declined at once, logged, `reply` told
/// nothing (the caller has the status).
pub fn ask(
    desk: &KArc<super::session::Desk>,
    path: &'static str,
    args: &str,
    token: ObjectRef,
    asker: u64,
    reply: Option<KArc<Reply>>,
) -> Result<u64, NtStatus> {
    let session = desk.shell.session();
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let mut owned = Vec::new();
    owned.try_extend_from_slice(args.as_bytes()).map_err(|_| NtStatus::NO_MEMORY)?;
    let pending = Pending {
        id,
        desk: desk.clone(),
        path,
        args: owned,
        token,
        asker,
        reply,
        since: super::platform::monotonic_ns(),
        shown: false,
    };
    PENDING.lock().try_push(pending).map_err(|_| NtStatus::NO_MEMORY)?;
    crate::info!(
        "elevate: request {id}: {path} for {} on session {session}: asking the user",
        Asker(asker)
    );
    note("asked", id, path, asker, 0, 0);
    // Shown now unless another request's prompt is up on the session.
    if let Err(e) = show_next(session, Some(id)) {
        PENDING.lock().retain(|p| p.id != id);
        let why = match e {
            NtStatus::NOT_SUPPORTED => "nothing shows desktops",
            NtStatus::INVALID_DEVICE_STATE => {
                "no keyboard or mouse reaches its desktop: a test presenter or nothing shows it"
            }
            _ => "the desktop cannot show it",
        };
        crate::warn!(
            "elevate: request {id}: no prompt can be shown on session {session} ({why}, {e:?}): declined"
        );
        note("no prompt", id, path, asker, 0, e.0);
        return Err(e);
    }
    Ok(id)
}

/// The user answered request `id`'s prompt (`by` says with what): on yes
/// the program starts with the full token (in a console window if it is
/// a console program, `action::start_in_window_as`), on no its asker
/// hears STATUS_CANCELLED. Then the session's next request is shown.
pub fn answered(id: u64, yes: bool, by: &str) {
    let Some(p) = take(id) else {
        crate::warn!("elevate: an answer for request {id}, which is not waiting");
        return;
    };
    let ms = super::platform::monotonic_ns().saturating_sub(p.since) / 1_000_000;
    let session = p.desk.shell.session();
    let what = if yes { "allowed" } else { "declined" };
    crate::info!("elevate: request {id}: {} {what} by the user ({by}, after {ms} ms)", p.path);
    if yes {
        let args = core::str::from_utf8(&p.args).unwrap_or("");
        let started =
            super::action::start_in_window_as(p.path, args, None, Some(p.token), p.reply.clone());
        match started {
            Ok(pid) if super::process::is_console_program(p.path).unwrap_or(false) => {
                crate::info!(
                    "elevate: request {id}: {} starts elevated once its console window is ready (host pid {pid})",
                    p.path
                );
                note(what, id, p.path, p.asker, ms, 0);
            }
            Ok(pid) => {
                crate::info!("elevate: request {id}: {} started elevated (pid {pid})", p.path);
                note(what, id, p.path, p.asker, ms, 0);
            }
            Err(e) => {
                crate::warn!("elevate: request {id}: {} not started: {e:?}", p.path);
                note(what, id, p.path, p.asker, ms, e.0);
                if let Some(reply) = &p.reply {
                    reply.finish(Err(e));
                }
            }
        }
    } else {
        note(what, id, p.path, p.asker, ms, NtStatus::CANCELLED.0);
        if let Some(reply) = &p.reply {
            reply.finish(Err(NtStatus::CANCELLED));
        }
    }
    next(session);
}

/// Request `id`'s asker stopped waiting (its thread is ending): the
/// request goes, its prompt with it if it was up.
pub fn withdraw(id: u64) {
    let Some(p) = take(id) else { return };
    let session = p.desk.shell.session();
    if p.shown {
        super::desktop::hide_consent(&p.desk.shell, id);
    }
    crate::warn!(
        "elevate: request {id}: {} withdrawn ({} stopped waiting)",
        p.path,
        Asker(p.asker)
    );
    note("withdrawn", id, p.path, p.asker, 0, NtStatus::CANCELLED.0);
    next(session);
}

/// Whether request `id` is still waiting for its answer.
pub fn waiting(id: u64) -> bool {
    PENDING.lock().iter().any(|p| p.id == id)
}

fn take(id: u64) -> Option<Pending> {
    let mut list = PENDING.lock();
    let i = list.iter().position(|p| p.id == id)?;
    Some(list.remove(i))
}

/// Shows the next request of `session`, declining (logged, its asker
/// told) each whose prompt cannot be shown.
fn next(session: u32) {
    loop {
        let Some(id) = first_unshown(session) else { return };
        let Err(e) = show_next(session, None) else { return };
        let Some(p) = take(id) else { return };
        crate::warn!(
            "elevate: request {id}: {} declined: its prompt cannot be shown on session {session} ({e:?})",
            p.path
        );
        note("no prompt", id, p.path, p.asker, 0, e.0);
        if let Some(reply) = &p.reply {
            reply.finish(Err(e));
        }
    }
}

fn first_unshown(session: u32) -> Option<u64> {
    PENDING.lock().iter().find(|p| p.desk.shell.session() == session && !p.shown).map(|p| p.id)
}

/// Shows `session`'s first request unless one of its prompts is up
/// already. The error is the one showing it gave; `only` limits the
/// attempt to that request (`ask`'s own).
fn show_next(session: u32, only: Option<u64>) -> Result<(), NtStatus> {
    let (id, desk, path) = {
        let mut list = PENDING.lock();
        if list.iter().any(|p| p.desk.shell.session() == session && p.shown) {
            return Ok(());
        }
        let Some(p) = list.iter_mut().find(|p| p.desk.shell.session() == session) else {
            return Ok(());
        };
        if only.is_some_and(|o| o != p.id) {
            return Ok(());
        }
        p.shown = true;
        (p.id, p.desk.clone(), p.path)
    };
    let shown = super::desktop::show_consent(&desk.shell, id, path);
    match shown {
        Ok(()) => {
            crate::info!("elevate: request {id}: the consent prompt is up on session {session}");
            Ok(())
        }
        Err(e) => {
            if let Some(p) = PENDING.lock().iter_mut().find(|p| p.id == id) {
                p.shown = false;
            }
            Err(e)
        }
    }
}

/// A `logon` event `elevation`.
fn note(op: &str, id: u64, path: &str, asker: u64, ms: u64, status: u32) {
    crate::events::emit(
        crate::events::Category::Logon,
        "elevation",
        format_args!(
            r#""op":"{op}","id":{id},"target":{},"asker":{asker},"ms":{ms},"status":{status}"#,
            crate::events::Str(path)
        ),
    );
}

/// An asker as the log names it.
struct Asker(u64);

impl core::fmt::Display for Asker {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            0 => f.write_str("the start menu"),
            pid => write!(f, "pid {pid}"),
        }
    }
}
