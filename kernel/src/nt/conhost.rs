//! Console sessions (ARCHITECTURE "Console windows"): what the processes of
//! a console write, kept for the session's host (gala's conhost.exe, which
//! draws it in a window), and the keys the host queues for them. A
//! process belongs to at most one session (`Process::console`), which the
//! processes it creates inherit.
//!
//! A *pseudo console* (ConPTY: CreatePseudoConsole, or Win32-OpenSSH's
//! `conhost.exe --headless`) is a session whose host is gala's conhost.exe
//! in pseudo-console mode: it carries the output to a pipe as VT text and
//! turns the VT input from another pipe into key records. Its output does
//! not go to the serial line (`conpty=trace` logs both directions), a bare
//! LF is written as CR LF (the console's processed output without
//! DISABLE_NEWLINE_AUTO_RETURN: a terminal's LF only moves down), it has a
//! size the programs see (GetConsoleScreenBufferInfo) and that the host or
//! the creator changes (ResizePseudoConsole), and closing it
//! (ClosePseudoConsole, or its host ending) ends its processes.

use super::object::{Event, EventType, KObject, ObjectBody, ObjectRef};
use super::status::NtStatus;
use super::wait::Dispatcher;
use crate::mm::heap::{KArc, TryVec};
use crate::sync::IrqMutex;
use alloc::vec::Vec;

/// The output ring's size: older bytes are dropped when it is full.
pub const RING: usize = 64 * 1024;
/// Queued key records at most.
pub const MAX_INPUT: usize = 256;

/// A key record as the host queues it (KEY_EVENT_RECORD's fields).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Key {
    /// KEY_EVENT_RECORD's bKeyDown. A WINDOW_BUFFER_SIZE_EVENT is a record
    /// with `size` set instead (gala's own encoding between the kernel and
    /// kernel32: bKeyDown 0x8000_0004, then columns and rows as u16).
    pub down: bool,
    pub size: Option<(u16, u16)>,
    pub repeat: u16,
    pub vk: u16,
    pub scan: u16,
    pub ch: u16,
    pub control: u32,
}

pub struct Session {
    pub id: u32,
    /// A pseudo console (ConPTY): output to its host's pipe only, LF as
    /// CR LF.
    pub pseudo: bool,
    /// The process that created it (0: the kernel): it may resize and
    /// close it as the host may.
    pub owner: u64,
    inner: IrqMutex<Inner>,
    /// Set while keys are queued (a reader waits on it).
    pub input_ready: ObjectRef,
    /// Set when Ctrl+C was typed (processed input): the session's
    /// processes' control-handler threads wait on it (GalaConsoleCtrl).
    pub ctrl_event: ObjectRef,
    /// When the last Ctrl+C came (raw monotonic ns): how late each
    /// process's handler thread takes it is logged.
    pub ctrl_raised_ns: core::sync::atomic::AtomicU64,
    /// Set whenever a process's handler thread takes a Ctrl+C: a process
    /// ending because of one waits on it (`others_took`).
    pub ctrl_taken: ObjectRef,
    /// What made it (`Origin` as u8): a session made for a running
    /// process closes when the last process leaves it (nt::conattach).
    origin: core::sync::atomic::AtomicU8,
    /// Whose it is: the user SID and integrity level of the token it was
    /// made for (`set_user`; None until then: only SYSTEM, the creator
    /// and the host may use it).
    user: IrqMutex<Option<(super::token::Sid, u32)>>,
}

/// What made a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// A program started with it (`console=`, the start menu, ConPTY).
    Start = 0,
    /// AllocConsole, for the calling process.
    Alloc = 1,
    /// `gala console attach`, for a running process.
    Attach = 2,
}

impl Origin {
    pub fn name(self) -> &'static str {
        match self {
            Origin::Start => "start",
            Origin::Alloc => "AllocConsole",
            Origin::Attach => "gala console attach",
        }
    }
}

/// The console's input modes (SetConsoleMode) the session acts on.
pub const ENABLE_PROCESSED_INPUT: u32 = 0x1;
pub const ENABLE_LINE_INPUT: u32 = 0x2;
pub const ENABLE_ECHO_INPUT: u32 = 0x4;
/// Resizes are queued as WINDOW_BUFFER_SIZE_EVENT records only with it.
pub const ENABLE_WINDOW_INPUT: u32 = 0x8;
/// Output modes (SetConsoleMode on the output).
pub const ENABLE_PROCESSED_OUTPUT: u32 = 0x1;
pub const DISABLE_NEWLINE_AUTO_RETURN: u32 = 0x8;
/// A console window's size until its host says (columns, rows): what
/// kernel32 reported before sessions had sizes.
pub const DEFAULT_SIZE: (u16, u16) = (120, 30);

/// The longest line a cooked read collects (characters).
pub const MAX_LINE: usize = 1024;

struct Inner {
    ring: Vec<u8>,
    /// The oldest byte's index in `ring`, and how many are kept.
    head: usize,
    len: usize,
    input: Vec<Key>,
    /// The host's event, set when output arrives.
    event: Option<ObjectRef>,
    host: u64,
    /// The line being typed (UTF-16) and the finished lines waiting for a
    /// cooked read (UTF-8, each ending with CR LF).
    editing: Vec<u16>,
    ready: Vec<u8>,
    /// The input mode (ENABLE_*_INPUT; the default: processed, line, echo).
    mode: u32,
    /// How many Ctrl+C events there have been.
    ctrl_count: u32,
    /// The processes whose control-handler thread waits for Ctrl+C
    /// (GalaConsoleCtrl): (pid, the last Ctrl+C it has taken, the last
    /// whose handlers it has finished).
    takers: Vec<(u64, u32, u32)>,
    /// The output mode (ENABLE_PROCESSED_OUTPUT, DISABLE_NEWLINE_AUTO_RETURN).
    output_mode: u32,
    /// The last byte written was CR (a following LF is not translated).
    after_cr: bool,
    /// Columns and rows.
    size: (u16, u16),
    /// Closed (ClosePseudoConsole, the host gone): no new host or member.
    closed: bool,
}

static SESSIONS: IrqMutex<Vec<KArc<Session>>> = IrqMutex::new(Vec::new());
static NEXT_ID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(1);

/// `conpty=trace`: pseudo consoles' hosts log their VT traffic
/// (GalaConsoleTrace).
static TRACE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn set_tracing(on: bool) {
    TRACE.store(on, core::sync::atomic::Ordering::Relaxed);
}

pub fn tracing() -> bool {
    TRACE.load(core::sync::atomic::Ordering::Relaxed)
}

/// Bytes shown as text: printable ASCII as is, the rest (escape, control
/// characters, `\`, UTF-8 bytes) as `\xNN`, so a VT trace is one line.
pub struct Escaped<'a>(pub &'a [u8]);

impl core::fmt::Display for Escaped<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for &b in self.0 {
            if (0x20..0x7f).contains(&b) && b != b'\\' {
                core::fmt::Write::write_char(f, char::from(b))?;
            } else {
                write!(f, "\\x{b:02x}")?;
            }
        }
        Ok(())
    }
}

impl Session {
    pub fn new() -> Result<KArc<Session>, NtStatus> {
        Self::with(false, 0, DEFAULT_SIZE)
    }

    pub fn with(pseudo: bool, owner: u64, size: (u16, u16)) -> Result<KArc<Session>, NtStatus> {
        Self::with_id(pseudo, owner, size, None)
    }

    /// `with`, with id `id` (a carried session's) or the next one.
    fn with_id(
        pseudo: bool,
        owner: u64,
        size: (u16, u16),
        id: Option<u32>,
    ) -> Result<KArc<Session>, NtStatus> {
        let mut ring = Vec::new();
        ring.try_reserve_exact(RING).map_err(|_| NtStatus::NO_MEMORY)?;
        ring.resize(RING, 0);
        let mut input = Vec::new();
        input.try_reserve_exact(MAX_INPUT).map_err(|_| NtStatus::NO_MEMORY)?;
        let mut editing = Vec::new();
        editing.try_reserve_exact(MAX_LINE).map_err(|_| NtStatus::NO_MEMORY)?;
        let mut ready = Vec::new();
        ready.try_reserve_exact(4 * MAX_LINE + 2).map_err(|_| NtStatus::NO_MEMORY)?;
        let input_ready = KObject::new(ObjectBody::Event(Event {
            kind: EventType::Notification,
            dispatcher: Dispatcher::new(0),
        }))
        .map_err(|_| NtStatus::NO_MEMORY)?;
        let ctrl_event = KObject::new(ObjectBody::Event(Event {
            kind: EventType::Notification,
            dispatcher: Dispatcher::new(0),
        }))
        .map_err(|_| NtStatus::NO_MEMORY)?;
        let ctrl_taken = KObject::new(ObjectBody::Event(Event {
            kind: EventType::Notification,
            dispatcher: Dispatcher::new(0),
        }))
        .map_err(|_| NtStatus::NO_MEMORY)?;
        let id = id.unwrap_or_else(|| NEXT_ID.fetch_add(1, core::sync::atomic::Ordering::Relaxed));
        KArc::try_new(Session {
            id,
            pseudo,
            owner,
            inner: IrqMutex::new(Inner {
                ring,
                head: 0,
                len: 0,
                input,
                event: None,
                host: 0,
                editing,
                ready,
                mode: ENABLE_PROCESSED_INPUT | ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT,
                ctrl_count: 0,
                takers: Vec::new(),
                // ENABLE_PROCESSED_OUTPUT | ENABLE_WRAP_AT_EOL_OUTPUT.
                output_mode: ENABLE_PROCESSED_OUTPUT | 0x2,
                after_cr: false,
                size,
                closed: false,
            }),
            input_ready,
            ctrl_event,
            ctrl_raised_ns: core::sync::atomic::AtomicU64::new(0),
            ctrl_taken,
            origin: core::sync::atomic::AtomicU8::new(Origin::Start as u8),
            user: IrqMutex::new(None),
        })
        .map_err(|_| NtStatus::NO_MEMORY)
    }

    /// Records whose session this is: the holder of `token` (the creator,
    /// or the program a kernel-made console is for).
    pub fn set_user(&self, token: &super::token::TokenData) {
        *self.user.lock() = Some((token.user.sid, token.integrity_level()));
    }

    /// `set_user` with token object `token`.
    pub fn set_user_of(&self, token: &ObjectRef) {
        if let ObjectBody::Token(t) = &token.body {
            self.set_user(&t.data.lock());
        }
    }

    /// Whether `process` may host the session or start a program in it
    /// by its id (a pseudo console's HPCON is its creator's handle on
    /// Windows; gala names it by id, so the id alone grants nothing): its
    /// creator, its host, a process already in it, SYSTEM, or a process
    /// of the session's user at or above its integrity level.
    pub fn may_use(&self, process: &super::process::Process) -> bool {
        if process.id == self.owner
            || process.id == self.host()
            || process.console().is_some_and(|c| c.id == self.id)
        {
            return true;
        }
        let token = process.token.lock().clone();
        let ObjectBody::Token(t) = &token.body else { return false };
        let t = t.data.lock();
        if t.user.sid == super::token::LOCAL_SYSTEM {
            return true;
        }
        let user = *self.user.lock();
        user.is_some_and(|(sid, level)| t.user.sid == sid && t.integrity_level() >= level)
    }

    /// What made it.
    pub fn origin(&self) -> Origin {
        match self.origin.load(core::sync::atomic::Ordering::Relaxed) {
            1 => Origin::Alloc,
            2 => Origin::Attach,
            _ => Origin::Start,
        }
    }

    pub fn set_origin(&self, origin: Origin) {
        self.origin.store(origin as u8, core::sync::atomic::Ordering::Relaxed);
    }

    /// Bytes of output its host has not taken yet.
    pub fn pending_output(&self) -> usize {
        self.inner.lock().len
    }

    /// Output from one of the session's processes; the host's event to
    /// set (by the caller, outside the lock).
    pub fn write(&self, bytes: &[u8]) -> Option<ObjectRef> {
        let mut s = self.inner.lock();
        if self.pseudo {
            // A terminal's LF only moves down: the console's processed
            // output returns too (unless DISABLE_NEWLINE_AUTO_RETURN).
            let translate = s.output_mode & ENABLE_PROCESSED_OUTPUT != 0
                && s.output_mode & DISABLE_NEWLINE_AUTO_RETURN == 0;
            for &b in bytes {
                if translate && b == b'\n' && !s.after_cr {
                    s.append(b"\r");
                }
                s.after_cr = b == b'\r';
                s.append(&[b]);
            }
        } else {
            s.append(bytes);
        }
        s.event.clone()
    }

    /// The output mode (SetConsoleMode on the output).
    pub fn set_output_mode(&self, mode: u32) {
        self.inner.lock().output_mode = mode;
    }

    /// Columns and rows.
    pub fn size(&self) -> (u16, u16) {
        self.inner.lock().size
    }

    /// A new size (ResizePseudoConsole, the window's): queued as a
    /// WINDOW_BUFFER_SIZE_EVENT when the input mode asks for those; whether
    /// one was (the caller then sets `input_ready`).
    pub fn resize(&self, size: (u16, u16)) -> bool {
        let mut s = self.inner.lock();
        if s.size == size {
            return false;
        }
        s.size = size;
        if s.mode & ENABLE_WINDOW_INPUT != 0 && s.input.len() < MAX_INPUT {
            let record = Key { size: Some(size), ..Key::default() };
            return s.input.try_push(record).is_ok();
        }
        false
    }

    /// Closes the session: whether this call did (the first), and the
    /// host's event to set.
    pub fn close(&self) -> (bool, Option<ObjectRef>) {
        let mut s = self.inner.lock();
        let first = !s.closed;
        s.closed = true;
        (first, s.event.clone())
    }

    pub fn is_closed(&self) -> bool {
        self.inner.lock().closed
    }

    /// Takes up to `out.len()` bytes of output, oldest first; how many.
    pub fn read(&self, out: &mut [u8]) -> usize {
        let mut s = self.inner.lock();
        let n = out.len().min(s.len);
        for o in out.iter_mut().take(n) {
            *o = s.ring[s.head];
            s.head = (s.head + 1) % RING;
            s.len -= 1;
        }
        n
    }

    /// The host (process `host`) and its event; set at once if output is
    /// waiting. Only one host: another process is refused.
    pub fn set_host(&self, host: u64, event: ObjectRef) -> Result<Option<ObjectRef>, NtStatus> {
        let mut s = self.inner.lock();
        if (s.host != 0 && s.host != host) || s.closed {
            return Err(NtStatus::ACCESS_DENIED);
        }
        s.host = host;
        s.event = Some(event.clone());
        Ok((s.len > 0).then_some(event))
    }

    pub fn host(&self) -> u64 {
        self.inner.lock().host
    }

    /// Queues keys typed in the host's window (dropped when the queue is
    /// full): how many, and whether Ctrl+C came (with processed input it
    /// is not a key but a CTRL_C_EVENT). The caller sets `input_ready`
    /// and `ctrl_event` (outside the lock).
    pub fn push_input(&self, keys: &[Key]) -> (usize, bool) {
        let mut s = self.inner.lock();
        let (mut queued, mut ctrl) = (0, false);
        for &k in keys {
            if s.mode & ENABLE_PROCESSED_INPUT != 0 && k.ch == 3 {
                if k.down {
                    s.ctrl_count = s.ctrl_count.wrapping_add(1);
                    ctrl = true;
                }
                continue;
            }
            if s.input.len() < MAX_INPUT && s.input.try_push(k).is_ok() {
                queued += 1;
            }
        }
        (queued, ctrl)
    }

    /// The input mode (SetConsoleMode on the input).
    pub fn set_mode(&self, mode: u32) {
        self.inner.lock().mode = mode;
    }

    pub fn mode(&self) -> u32 {
        self.inner.lock().mode
    }

    /// How many Ctrl+C events there have been.
    pub fn ctrl_count(&self) -> u32 {
        self.inner.lock().ctrl_count
    }

    /// Process `pid`'s handler thread has taken the Ctrl+C events up to
    /// `count` (its first call registers it with the count so far, all of
    /// them handled).
    pub fn took(&self, pid: u64, count: u32) -> Result<(), NtStatus> {
        let mut s = self.inner.lock();
        if let Some(t) = s.takers.iter_mut().find(|t| t.0 == pid) {
            t.1 = count;
            return Ok(());
        }
        s.takers.try_push((pid, count, count)).map_err(|_| NtStatus::NO_MEMORY)
    }

    /// Process `pid` is done with the Ctrl+C events up to `count`: its
    /// handler thread came back to wait for the next one (its handlers
    /// returned), or it is ending.
    pub fn handled(&self, pid: u64, count: u32) {
        if let Some(t) = self.inner.lock().takers.iter_mut().find(|t| t.0 == pid) {
            t.2 = count;
        }
    }

    /// The last Ctrl+C process `pid`'s handler thread took, if it has one.
    pub fn taken_by(&self, pid: u64) -> Option<u32> {
        self.inner.lock().takers.iter().find(|t| t.0 == pid).map(|t| t.1)
    }

    /// Process `pid` has left the session (it ended): it takes nothing
    /// more.
    pub fn forget_taker(&self, pid: u64) {
        self.inner.lock().takers.retain(|t| t.0 != pid);
    }

    /// The processes other than `pid` that are not yet done with Ctrl+C
    /// `count` (`handled`).
    pub fn not_yet_handled(&self, pid: u64, count: u32, out: &mut [u64]) -> usize {
        let s = self.inner.lock();
        let mut n = 0;
        for t in s.takers.iter().filter(|t| t.0 != pid && (t.2.wrapping_sub(count) as i32) < 0) {
            if n < out.len() {
                out[n] = t.0;
            }
            n += 1;
        }
        n
    }

    /// A cooked read's editing, as the console's default input mode does
    /// it (ENABLE_LINE_INPUT, ECHO_INPUT, PROCESSED_INPUT): the queued keys
    /// are consumed; characters are echoed into the output, Backspace takes
    /// the last one back, Enter finishes the line (CR LF) and stops there
    /// (keys after it wait for the next read). The host's event to set
    /// when something was echoed.
    /// Without ENABLE_LINE_INPUT every character is ready at once (Enter
    /// as CR alone), nothing echoed; without ENABLE_ECHO_INPUT the line is
    /// edited unseen.
    pub fn cook(&self) -> Option<ObjectRef> {
        let mut s = self.inner.lock();
        if s.mode & ENABLE_LINE_INPUT == 0 {
            let mut used = 0;
            while used < s.input.len() {
                let k = s.input[used];
                used += 1;
                if !k.down || k.ch == 0 {
                    continue;
                }
                let mut utf8 = [0u8; 4];
                let ch = char::from_u32(u32::from(k.ch)).unwrap_or('?');
                let len = ch.encode_utf8(&mut utf8).len();
                let _ = s.ready.try_extend_from_slice(&utf8[..len]);
            }
            s.input.drain(..used);
            return None;
        }
        let echo = s.mode & ENABLE_ECHO_INPUT != 0;
        let mut echoed = false;
        let mut used = 0;
        while used < s.input.len() {
            let k = s.input[used];
            used += 1;
            if !k.down || k.ch == 0 {
                continue;
            }
            match k.ch {
                0x0d => {
                    let mut utf8 = [0u8; 4];
                    let line = core::mem::take(&mut s.editing);
                    for c in char::decode_utf16(line.iter().copied()) {
                        let e = c.unwrap_or(char::REPLACEMENT_CHARACTER).encode_utf8(&mut utf8);
                        let _ = s.ready.try_extend_from_slice(e.as_bytes());
                    }
                    s.editing = line;
                    s.editing.clear();
                    let _ = s.ready.try_extend_from_slice(b"\r\n");
                    if echo {
                        s.append(b"\r\n");
                        echoed = true;
                    }
                    break;
                }
                0x08 => {
                    if s.editing.pop().is_some() && echo {
                        s.append(b"\x08 \x08");
                        echoed = true;
                    }
                }
                c if c >= 0x20 && s.editing.len() < MAX_LINE => {
                    let _ = s.editing.try_push(c);
                    let mut utf8 = [0u8; 4];
                    let ch = char::from_u32(u32::from(c)).unwrap_or('?');
                    let len = ch.encode_utf8(&mut utf8).len();
                    if echo {
                        s.append(&utf8[..len]);
                        echoed = true;
                    }
                }
                _ => {}
            }
        }
        s.input.drain(..used);
        if echoed { s.event.clone() } else { None }
    }

    /// Takes up to `out.len()` bytes of finished lines (a cooked read);
    /// how many.
    pub fn read_line(&self, out: &mut [u8]) -> usize {
        let mut s = self.inner.lock();
        let n = out.len().min(s.ready.len());
        out[..n].copy_from_slice(&s.ready[..n]);
        s.ready.drain(..n);
        n
    }

    /// Resets `input_ready` if no key is queued (after the queue was
    /// emptied). The check and the reset happen in one hold of the
    /// dispatcher lock, which setting the event takes too: checked first
    /// and reset after (as up to 2026-11-03), a key queued and signaled in
    /// between was left queued with the event reset, and a thread waiting
    /// on the console's input slept on (hygiene sweep). Lock order: the
    /// dispatcher, then the session's state.
    pub fn settle(&self) {
        let _ = super::wait::update_signal(&self.input_ready, |signal| {
            Ok::<i32, ()>(if self.inner.lock().input.is_empty() { 0 } else { signal })
        });
    }

    /// Copies up to `out.len()` queued keys, oldest first, without taking
    /// them (PeekConsoleInput); how many.
    pub fn peek_input(&self, out: &mut [Key]) -> usize {
        let s = self.inner.lock();
        let n = out.len().min(s.input.len());
        out[..n].copy_from_slice(&s.input[..n]);
        n
    }

    /// Takes up to `out.len()` queued keys, oldest first; how many.
    pub fn take_input(&self, out: &mut [Key]) -> usize {
        let mut s = self.inner.lock();
        let n = out.len().min(s.input.len());
        out[..n].copy_from_slice(&s.input[..n]);
        s.input.drain(..n);
        n
    }

    pub fn input_count(&self) -> usize {
        self.inner.lock().input.len()
    }
}

impl Inner {
    /// Bytes into the output ring (the oldest go when it is full).
    /// The output the host has not taken, in order: the ring from `head`
    /// to its end, then from its start.
    fn pending(&self) -> Result<Vec<u8>, crate::mm::heap::AllocError> {
        use crate::mm::heap::AllocError;
        let first = self.len.min(RING - self.head);
        let mut out = Vec::new();
        out.try_reserve_exact(self.len).map_err(|_| AllocError)?;
        out.try_extend_from_slice(&self.ring[self.head..self.head + first])
            .map_err(|_| AllocError)?;
        out.try_extend_from_slice(&self.ring[..self.len - first]).map_err(|_| AllocError)?;
        Ok(out)
    }

    fn append(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if self.len == RING {
                self.head = (self.head + 1) % RING;
                self.len -= 1;
            }
            let at = (self.head + self.len) % RING;
            self.ring[at] = b;
            self.len += 1;
        }
    }
}

/// A new session, kept until the kernel stops (sessions are few: one per
/// console window).
pub fn create() -> Result<KArc<Session>, NtStatus> {
    create_with(false, 0, DEFAULT_SIZE)
}

/// A new session (`pseudo`: a pseudo console created by process `owner`);
/// closed sessions nothing refers to any more are forgotten first (a
/// pseudo console per ssh login would otherwise add up).
pub fn create_with(pseudo: bool, owner: u64, size: (u16, u16)) -> Result<KArc<Session>, NtStatus> {
    let session = Session::with(pseudo, owner, size)?;
    let mut sessions = SESSIONS.lock();
    sessions.retain(|s| !(s.is_closed() && KArc::strong_count(s) == 1));
    sessions.try_push(session.clone()).map_err(|_| NtStatus::NO_MEMORY)?;
    Ok(session)
}

/// Closes session `s` (ClosePseudoConsole, its host gone): its processes
/// other than the host and the creator end with STATUS_CONTROL_C_EXIT,
/// as a closed console's do on Windows (CTRL_CLOSE_EVENT, then the end);
/// how many.
pub fn close(s: &KArc<Session>) -> usize {
    let (first, event) = s.close();
    if let Some(e) = event {
        super::wait::set_signal(&e, 1);
    }
    // Readers waiting for keys look again (and find the session closed).
    super::wait::set_signal(&s.input_ready, 1);
    if !first {
        return 0;
    }
    let host = s.host();
    let Ok(running) = super::process::running() else { return 0 };
    let mut ended = 0;
    for p in running.iter() {
        let member = p.in_console(s);
        if member && p.id != host && p.id != s.owner {
            super::process::terminate(p, NtStatus::CONTROL_C_EXIT, false);
            ended += 1;
        }
    }
    crate::events::emit(
        crate::events::Category::Console,
        "console close",
        format_args!(r#""id":{},"pseudo":{},"ended":{ended}"#, s.id, s.pseudo),
    );
    ended
}

/// A process ended: the sessions it hosted close (their programs end, as
/// when Windows' console host goes).
pub fn process_ended(pid: u64) {
    let hosted: Option<KArc<Session>> = {
        let sessions = SESSIONS.lock();
        sessions.iter().find(|s| s.host() == pid && !s.is_closed()).cloned()
    };
    if let Some(s) = hosted {
        crate::info!("console: session {} closes: its host (pid {pid}) ended", s.id);
        // Processes `gala console attach` put in it are let go (their
        // window was closed), not ended with it.
        super::conattach::host_ended(&s);
        close(&s);
    }
}

/// Every session that is open, for the state dump
/// (`statedump: consoles: ...`): `#id origin host=pid [pseudo]
/// [closed] pending=bytes members=pid,pid`, or `none`.
pub struct Summary;

impl core::fmt::Display for Summary {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let Ok(sessions) = crate::mm::heap::try_to_vec(&SESSIONS.lock()[..]) else {
            return f.write_str("(no memory to list them)");
        };
        let running = super::process::running().ok();
        let mut any = false;
        for s in sessions.iter().filter(|s| !s.is_closed() || s.pending_output() > 0) {
            if any {
                f.write_str("; ")?;
            }
            any = true;
            let members = running.as_deref().unwrap_or(&[]);
            let members = members.iter().filter(|p| p.in_console(s)).map(|p| p.id);
            write_session(f, s, members)?;
        }
        if !any {
            f.write_str("none")?;
        }
        Ok(())
    }
}

/// One session as `Summary` shows it, its member processes `members`.
fn write_session(
    f: &mut core::fmt::Formatter<'_>,
    s: &Session,
    members: impl Iterator<Item = u64>,
) -> core::fmt::Result {
    write!(f, "#{} {} host={}", s.id, s.origin().name(), s.host())?;
    if s.pseudo {
        f.write_str(" pseudo")?;
    }
    if s.is_closed() {
        f.write_str(" closed")?;
    }
    write!(f, " pending={} members=", s.pending_output())?;
    let mut first = true;
    for pid in members {
        if !first {
            f.write_str(",")?;
        }
        first = false;
        write!(f, "{pid}")?;
    }
    if first {
        f.write_str("none")?;
    }
    Ok(())
}

pub fn find(id: u32) -> Option<KArc<Session>> {
    SESSIONS.lock().iter().find(|s| s.id == id).cloned()
}

/// A console session as a kernel handover carries it (ARCHITECTURE
/// "Console windows across a handover"), objects named as `O` (the
/// host's event). The screen itself is the host's (conhost.exe draws it
/// from the output it took): a program, carried as any. What the kernel
/// keeps is here: the output the host has not taken yet, the keys queued,
/// the line being typed and the finished lines, the modes, the Ctrl+C
/// bookkeeping, the size, and the processes in it.
#[derive(Debug, PartialEq, Eq)]
pub struct Carried<O> {
    pub id: u32,
    pub pseudo: bool,
    pub owner: u64,
    pub origin: u8,
    /// The user SID's bytes (padded) and integrity level it is for.
    pub user: Option<([u8; 68], u32)>,
    /// The output not taken yet, oldest first.
    pub output: Vec<u8>,
    pub input: Vec<Key>,
    pub host: u64,
    pub event: Option<O>,
    pub editing: Vec<u16>,
    pub ready: Vec<u8>,
    pub mode: u32,
    pub ctrl_count: u32,
    pub takers: Vec<(u64, u32, u32)>,
    pub output_mode: u32,
    pub after_cr: bool,
    pub size: (u16, u16),
    pub closed: bool,
    /// Its three events' states: bit 0 `input_ready`, 1 `ctrl_event`,
    /// 2 `ctrl_taken`.
    pub signals: u32,
    /// The processes in it.
    pub members: Vec<u64>,
}

impl<O> Carried<O> {
    pub fn map<P, E>(self, f: impl FnOnce(O) -> Result<P, E>) -> Result<Carried<P>, E> {
        let event = match self.event {
            Some(o) => Some(f(o)?),
            None => None,
        };
        Ok(Carried {
            id: self.id,
            pseudo: self.pseudo,
            owner: self.owner,
            origin: self.origin,
            user: self.user,
            output: self.output,
            input: self.input,
            host: self.host,
            event,
            editing: self.editing,
            ready: self.ready,
            mode: self.mode,
            ctrl_count: self.ctrl_count,
            takers: self.takers,
            output_mode: self.output_mode,
            after_cr: self.after_cr,
            size: self.size,
            closed: self.closed,
            signals: self.signals,
            members: self.members,
        })
    }
}

/// The sessions a handover carries (those open, or with a process or
/// output left), and the next session id. `members` lists each process
/// in a session (pid, session id).
pub fn carry(
    members: &[(u64, u32)],
) -> Result<(Vec<Carried<ObjectRef>>, u32), crate::mm::heap::AllocError> {
    let sessions = crate::mm::heap::try_to_vec(&SESSIONS.lock()[..])?;
    let mut out = Vec::new();
    for session in sessions.iter() {
        let mut pids = Vec::new();
        for &(pid, _) in members.iter().filter(|m| m.1 == session.id) {
            pids.try_push(pid)?;
        }
        if session.is_closed() && pids.is_empty() && session.pending_output() == 0 {
            continue;
        }
        let signals = u32::from(signaled(&session.input_ready))
            | u32::from(signaled(&session.ctrl_event)) << 1
            | u32::from(signaled(&session.ctrl_taken)) << 2;
        let user = session.user.lock().map(|(sid, level)| (sid.to_padded(), level));
        let s = session.inner.lock();
        let output = s.pending()?;
        out.try_push(Carried {
            id: session.id,
            pseudo: session.pseudo,
            owner: session.owner,
            origin: session.origin() as u8,
            user,
            output,
            input: crate::mm::heap::try_to_vec(&s.input)?,
            host: s.host,
            event: s.event.clone(),
            editing: crate::mm::heap::try_to_vec(&s.editing)?,
            ready: crate::mm::heap::try_to_vec(&s.ready)?,
            mode: s.mode,
            ctrl_count: s.ctrl_count,
            takers: crate::mm::heap::try_to_vec(&s.takers)?,
            output_mode: s.output_mode,
            after_cr: s.after_cr,
            size: s.size,
            closed: s.closed,
            signals,
            members: pids,
        })?;
    }
    Ok((out, NEXT_ID.load(core::sync::atomic::Ordering::Relaxed)))
}

fn signaled(o: &ObjectRef) -> bool {
    match &o.body {
        ObjectBody::Event(e) => e.dispatcher.signal_state() != 0,
        _ => false,
    }
}

/// Makes carried session `c` again (the next kernel; its processes are
/// put in it by the caller). Session ids go on from `next_id`.
pub fn adopt(c: Carried<ObjectRef>, next_id: u32) -> Result<KArc<Session>, NtStatus> {
    use core::sync::atomic::Ordering::Relaxed;
    NEXT_ID.fetch_max(next_id.max(c.id.saturating_add(1)), Relaxed);
    let session = Session::with_id(c.pseudo, c.owner, c.size, Some(c.id))?;
    let s = &*session;
    s.set_origin(match c.origin {
        1 => Origin::Alloc,
        2 => Origin::Attach,
        _ => Origin::Start,
    });
    if let Some((sid, level)) = c.user {
        let sid = super::token::Sid::parse(&sid).ok_or(NtStatus::INVALID_PARAMETER)?;
        *s.user.lock() = Some((sid, level));
    }
    {
        let mut i = s.inner.lock();
        if c.output.len() > RING
            || c.input.len() > MAX_INPUT
            || c.editing.len() > MAX_LINE
            || c.ready.len() > 4 * MAX_LINE + 2
        {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        i.append(&c.output);
        i.input.try_extend_from_slice(&c.input).map_err(|_| NtStatus::NO_MEMORY)?;
        i.editing.try_extend_from_slice(&c.editing).map_err(|_| NtStatus::NO_MEMORY)?;
        i.ready.try_extend_from_slice(&c.ready).map_err(|_| NtStatus::NO_MEMORY)?;
        i.host = c.host;
        i.event = c.event;
        i.mode = c.mode;
        i.ctrl_count = c.ctrl_count;
        i.takers = c.takers;
        i.output_mode = c.output_mode;
        i.after_cr = c.after_cr;
        i.closed = c.closed;
    }
    for (bit, event) in [(0, &s.input_ready), (1, &s.ctrl_event), (2, &s.ctrl_taken)] {
        if c.signals & (1 << bit) != 0 {
            super::wait::set_signal(event, 1);
        }
    }
    SESSIONS.lock().try_push(session.clone()).map_err(|_| NtStatus::NO_MEMORY)?;
    Ok(session)
}

/// Whether anything is under way that a handover cannot carry: a
/// console window still being made for a program (the start menu's
/// launch waits for its host), or `gala console attach`'s attachments.
pub fn carry_refusal() -> Option<&'static str> {
    if super::action::console_launch_pending() {
        return Some("a program waiting for its console window");
    }
    if super::conattach::attached() {
        return Some("a console attached to a running program (gala console attach)");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn who_is_not_yet_done_with_a_ctrl_c() {
        let s = Session::new().unwrap();
        // The shell (pid 4) and its child (8) register at count 0.
        s.took(4, 0).unwrap();
        s.took(8, 0).unwrap();
        let mut late = [0u64; 4];
        assert_eq!(s.not_yet_handled(8, 0, &mut late), 0);
        // Ctrl+C 1: the child, ending with it, waits for the shell.
        assert_eq!(s.not_yet_handled(8, 1, &mut late), 1);
        assert_eq!(late[0], 4);
        // The shell's thread woke (took it): its handler has not run yet.
        s.took(4, 1).unwrap();
        assert_eq!(s.not_yet_handled(8, 1, &mut late), 1);
        // Back to wait: its handler returned.
        s.handled(4, 1);
        assert_eq!(s.not_yet_handled(8, 1, &mut late), 0);
        assert_eq!((s.taken_by(4), s.taken_by(99)), (Some(1), None));
        // A process that ended takes nothing more and is not waited for.
        s.took(12, 0).unwrap();
        assert_eq!(s.not_yet_handled(8, 1, &mut late), 1);
        s.forget_taker(12);
        assert_eq!(s.not_yet_handled(8, 1, &mut late), 0);
        // Two processes ending with it do not wait for each other.
        s.took(16, 1).unwrap();
        s.handled(16, 1);
        assert_eq!(s.not_yet_handled(8, 1, &mut late), 0);
        // Counts wrap.
        s.took(4, u32::MAX).unwrap();
        s.handled(4, u32::MAX);
        assert_eq!(s.not_yet_handled(8, 0, &mut late), 1);
    }

    #[test]
    fn output_is_kept_in_order_and_the_oldest_goes_when_full() {
        let s = Session::new().unwrap();
        assert!(s.write(b"hello ").is_none());
        s.write(b"world");
        let mut out = [0u8; 8];
        assert_eq!(s.read(&mut out), 8);
        assert_eq!(&out, b"hello wo");
        assert_eq!(s.read(&mut out), 3);
        assert_eq!(&out[..3], b"rld");
        assert_eq!(s.read(&mut out), 0);
        // More than the ring holds: the last RING bytes stay.
        let big: Vec<u8> = (0..RING + 10).map(|i| (i % 251) as u8).collect();
        s.write(&big);
        let mut all = alloc::vec![0u8; RING + 10];
        assert_eq!(s.read(&mut all), RING);
        assert_eq!(&all[..RING], &big[10..]);
    }

    #[test]
    fn carried_output_is_the_ring_in_order_where_it_wraps() {
        let s = Session::new().unwrap();
        let big: Vec<u8> = (0..RING - 4).map(|i| (i % 251) as u8).collect();
        s.write(&big);
        let mut taken = alloc::vec![0u8; RING - 8];
        assert_eq!(s.read(&mut taken), RING - 8);
        // Four bytes left at the ring's end, then ten from its start.
        s.write(b"0123456789");
        let pending = s.inner.lock().pending().unwrap();
        assert_eq!(&pending[..4], &big[RING - 8..]);
        assert_eq!(&pending[4..], b"0123456789");
        // The next kernel's session holds the same bytes, in order.
        let again = Session::new().unwrap();
        again.inner.lock().append(&pending);
        let mut out = [0u8; 32];
        assert_eq!(again.read(&mut out), 14);
        assert_eq!(&out[..14], &pending[..]);
    }

    #[test]
    fn keys_queue_up_to_the_limit() {
        let s = Session::new().unwrap();
        let k = Key { down: true, vk: 0x41, ch: u16::from(b'a'), ..Key::default() };
        assert_eq!(s.push_input(&[k, k]), (2, false));
        assert_eq!(s.input_count(), 2);
        let mut out = [Key::default(); 4];
        assert_eq!(s.take_input(&mut out), 2);
        assert_eq!(out[0], k);
        let many = alloc::vec![k; MAX_INPUT + 5];
        assert_eq!(s.push_input(&many), (MAX_INPUT, false));
    }

    #[test]
    fn cooked_input_echoes_edits_and_finishes_lines() {
        let s = Session::new().unwrap();
        let key = |ch: u8| Key { down: true, ch: u16::from(ch), ..Key::default() };
        let up = Key { down: false, ch: u16::from(b'x'), ..Key::default() };
        // "hx", Backspace, "i", a key release (ignored): no line yet.
        s.push_input(&[key(b'h'), key(b'x'), key(8), key(b'i'), up]);
        s.cook();
        let mut line = [0u8; 16];
        assert_eq!(s.read_line(&mut line), 0);
        assert_eq!(s.input_count(), 0);
        // Enter finishes it; what follows waits for the next read.
        s.push_input(&[key(b'\r'), key(b'z')]);
        s.cook();
        assert_eq!(s.read_line(&mut line), 4);
        assert_eq!(&line[..4], b"hi\r\n");
        assert_eq!(s.input_count(), 1);
        // The echo: the characters, the Backspace undoing "x", CR LF.
        let mut echo = [0u8; 16];
        let n = s.read(&mut echo);
        assert_eq!(&echo[..n], b"hx\x08 \x08i\r\n");
        // Raw readers see the records (PeekConsoleInput keeps them).
        let mut keys = [Key::default(); 4];
        assert_eq!(s.peek_input(&mut keys), 1);
        assert_eq!(s.take_input(&mut keys), 1);
        assert_eq!(keys[0].ch, u16::from(b'z'));
    }

    #[test]
    fn modes_turn_off_line_editing_and_echo_and_ctrl_c_is_an_event() {
        let s = Session::new().unwrap();
        let key = |ch: u16| Key { down: true, ch, ..Key::default() };
        // Processed input: Ctrl+C is counted, not queued.
        assert_eq!(s.push_input(&[key(3), key(u16::from(b'a'))]), (1, true));
        assert_eq!(s.ctrl_count(), 1);
        // Line input and echo off: each character at once, Enter as CR,
        // nothing echoed.
        s.set_mode(ENABLE_PROCESSED_INPUT);
        s.push_input(&[key(u16::from(b'b')), key(13)]);
        assert!(s.cook().is_none());
        let mut out = [0u8; 8];
        assert_eq!(s.read_line(&mut out), 3);
        assert_eq!(&out[..3], b"ab\r");
        assert_eq!(s.read(&mut out), 0);
        // Echo off with line input: edited unseen, finished by Enter.
        s.set_mode(ENABLE_PROCESSED_INPUT | ENABLE_LINE_INPUT);
        s.push_input(&[key(u16::from(b'q')), key(13)]);
        s.cook();
        assert_eq!(s.read_line(&mut out), 3);
        assert_eq!(s.read(&mut out), 0);
        // Not processed: Ctrl+C is a character.
        s.set_mode(0);
        assert_eq!(s.push_input(&[key(3)]), (1, false));
        assert_eq!(s.ctrl_count(), 1);
    }

    #[test]
    fn a_session_is_shown_with_its_origin_host_and_members() {
        struct Shown<'a>(&'a Session, &'a [u64]);
        impl core::fmt::Display for Shown<'_> {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write_session(f, self.0, self.1.iter().copied())
            }
        }
        let s = Session::new().unwrap();
        assert_eq!(s.origin(), Origin::Start);
        s.set_origin(Origin::Attach);
        s.write(b"abc");
        let text = alloc::format!("{}", Shown(&s, &[12, 16]));
        assert_eq!(
            text,
            alloc::format!("#{} gala console attach host=0 pending=3 members=12,16", s.id)
        );
        s.close();
        let text = alloc::format!("{}", Shown(&s, &[]));
        assert!(text.ends_with("host=0 closed pending=3 members=none"), "{text}");
    }

    #[test]
    fn a_pseudo_console_returns_at_line_feeds_and_resizes() {
        let s = Session::with(true, 7, (80, 25)).unwrap();
        // A bare LF becomes CR LF; CR LF stays (also across writes).
        s.write(b"a\nb\r");
        s.write(b"\nc\n");
        let mut out = [0u8; 16];
        let n = s.read(&mut out);
        assert_eq!(&out[..n], b"a\r\nb\r\nc\r\n");
        // DISABLE_NEWLINE_AUTO_RETURN: LF alone.
        s.set_output_mode(ENABLE_PROCESSED_OUTPUT | DISABLE_NEWLINE_AUTO_RETURN);
        s.write(b"d\n");
        let n = s.read(&mut out);
        assert_eq!(&out[..n], b"d\n");
        // A window's session is not translated.
        let w = Session::new().unwrap();
        w.write(b"e\n");
        assert_eq!(w.read(&mut out), 2);
        // Resizes: the size, and a record only with ENABLE_WINDOW_INPUT.
        assert_eq!(s.size(), (80, 25));
        assert!(!s.resize((100, 30)));
        assert_eq!(s.size(), (100, 30));
        s.set_mode(ENABLE_WINDOW_INPUT);
        assert!(s.resize((90, 20)));
        assert!(!s.resize((90, 20)));
        let mut keys = [Key::default(); 2];
        assert_eq!(s.take_input(&mut keys), 1);
        assert_eq!(keys[0].size, Some((90, 20)));
        // Closing: once; a closed session takes no host.
        assert!(s.close().0);
        assert!(!s.close().0);
        let event = KObject::new(ObjectBody::Event(Event {
            kind: EventType::Notification,
            dispatcher: Dispatcher::new(0),
        }))
        .unwrap();
        assert!(s.set_host(9, event).is_err());
    }
}
