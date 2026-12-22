//! The bridge from the page to gala's own servers (ROADMAP WA
//! "Networking"; ARCHITECTURE "The web platform", the bridge; GALA_WEB
//! "The bridge"): the page's service worker answers a URL under its scope
//! (`<scope>localhost/<port>/<path>`) by asking the page, which asks the
//! kernel here; the kernel makes the request over its loopback TCP stack
//! to that port, as a program on this machine would, and hands the answer
//! back a piece at a time. So a tab in the visitor's own browser shows
//! what a server inside gala (Nginx) serves.
//!
//! Nothing but this machine's loopback is reached: the page names a port
//! and a path, never a host (`net::http1::Ask`: GET or HEAD, a path of
//! visible ASCII, a few of the browser's headers), and the connection is
//! to 127.0.0.1. Bounded: SLOTS requests at once, a request of at most
//! REQUEST bytes, an answer of at most MAX_BODY body bytes, TIMEOUT_MS for
//! the whole exchange (the page's reading included).
//!
//! The shared memory (`Area`, published in the web block's `bridge`
//! word): a header, then SLOTS slots, each a state word and its turn's
//! data. The state says whose turn it is, and only that side touches the
//! slot's bytes; a side hands the turn over by storing the state
//! (Release) and notifying it:
//!
//! | state | set by | meaning |
//! |---|---|---|
//! | FREE 0 | page, kernel | nobody's: the page may claim it |
//! | CLAIMED 1 | page | the page writes the request |
//! | ASKED 2 | page | the request is in `request` (`len` bytes); the page rings `doorbell` |
//! | TAKEN 3 | kernel | a bridge thread has it |
//! | HEAD 4 | kernel | the answer's head is in `window` (`len` bytes, `result` its status) |
//! | PIECE 5 | kernel | `len` body bytes are in `window` |
//! | WANT 6 | page | the page took them: the next |
//! | END 7 | kernel | no more: `result` 0, or a failure (below); the page frees it |
//! | CANCEL 8 | page | the page wants no more; the kernel frees it |
//!
//! The page's side is wasm/js/gala.mjs (`BRIDGE`, `Gala.bridge`); the
//! offsets and states here must match it.

use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicUsize, Ordering};

use super::{js, threads};
use crate::mm::heap::TryVec;
use crate::net::Ip;
use crate::net::http1::{self, Ask, Body, Head};
use crate::net::tcp::{self, Addr, NetError, Owner};

/// Requests carried at once.
pub const SLOTS: usize = 4;
/// The most a request (`METHOD PORT PATH` and its header lines) may be.
pub const REQUEST: usize = 8 << 10;
/// The most of an answer handed over at once (a head, or body bytes).
pub const WINDOW: usize = 64 << 10;
/// The most body bytes an answer may have.
pub const MAX_BODY: u64 = 64 << 20;
/// The most a whole exchange may take, the page's reading included.
pub const TIMEOUT_MS: u64 = 30_000;
/// The port the page offers to open (`serving`: Nginx's on the page).
pub const WEB_PORT: u16 = 80;

/// "BRDG", the area's first word.
const MAGIC: u32 = 0x4744_5242;
const VERSION: u32 = 1;

// The states (module comment).
const FREE: u32 = 0;
const ASKED: u32 = 2;
const TAKEN: u32 = 3;
const HEAD: u32 = 4;
const PIECE: u32 = 5;
const WANT: u32 = 6;
const END: u32 = 7;
const CANCEL: u32 = 8;

// Failures, END's negative results (gala.mjs's BRIDGE_FAILURES).
/// Nothing listens on that port of the loopback.
const REFUSED: i32 = -1;
/// The request is not one the bridge carries (`Ask::parse`).
const BAD_REQUEST: i32 = -2;
/// TIMEOUT_MS passed.
const TIMED_OUT: i32 = -3;
/// The answer's body is over MAX_BODY.
const TOO_BIG: i32 = -4;
/// The server's answer is not HTTP/1.x (or it reset the connection).
const BAD_RESPONSE: i32 = -5;
/// No memory, no thread or no socket for it.
const NO_RESOURCES: i32 = -6;

/// One request's words and bytes.
#[repr(C)]
struct Slot {
    state: AtomicU32,
    len: AtomicU32,
    result: AtomicI32,
    /// The request's number (the log's), set when a thread takes it.
    serial: AtomicU32,
    request: UnsafeCell<[u8; REQUEST]>,
    window: UnsafeCell<[u8; WINDOW]>,
}

/// The shared area (gala.mjs's BRIDGE offsets).
#[repr(C)]
struct Area {
    magic: AtomicU32,
    version: AtomicU32,
    slots: AtomicU32,
    /// A slot's size in bytes (its words, REQUEST and WINDOW).
    slot_size: AtomicU32,
    request_max: AtomicU32,
    window: AtomicU32,
    /// Bumped (and notified) by the page when it asked in a slot.
    doorbell: AtomicU32,
    /// 1 while something listens on the loopback's WEB_PORT (the page
    /// shows its link then), else 0.
    serving: AtomicU32,
    slot: [Slot; SLOTS],
}

// SAFETY: a slot's bytes are touched only by the side whose turn its
// state word says it is (module comment), and the turn is handed over by
// a Release store of the state that the other side's Acquire load sees;
// everything else is atomic.
unsafe impl Sync for Area {}

/// The area, once `start` made it.
static AREA: AtomicUsize = AtomicUsize::new(0);
/// Requests taken so far (the log's numbers).
static SERIAL: AtomicU32 = AtomicU32::new(0);

fn area() -> Option<&'static Area> {
    let at = AREA.load(Ordering::Acquire);
    // SAFETY: `start` leaked a zeroed, initialized Area at `at`, never
    // freed.
    (at != 0).then(|| unsafe { &*(at as *const Area) })
}

/// Makes the area (published by `block::publish` in the web block) and
/// starts the bridge's thread, which hands each request to a thread of
/// its own. Logs why when it cannot.
pub fn start() {
    let layout = core::alloc::Layout::new::<Area>();
    // SAFETY: a non-zero layout; zeroed memory is a valid Area (atomics
    // and byte arrays).
    let at = unsafe { alloc::alloc::alloc_zeroed(layout) };
    if at.is_null() {
        crate::warn!(
            "web: bridge: no memory for its {} KiB; the page cannot open gala's servers",
            { layout.size() / 1024 }
        );
        return;
    }
    // SAFETY: just allocated, zeroed: an Area nobody else sees yet.
    let a: &'static Area = unsafe { &*(at as *const Area) };
    a.slots.store(SLOTS as u32, Ordering::Relaxed);
    a.slot_size.store(core::mem::size_of::<Slot>() as u32, Ordering::Relaxed);
    a.request_max.store(REQUEST as u32, Ordering::Relaxed);
    a.window.store(WINDOW as u32, Ordering::Relaxed);
    a.version.store(VERSION, Ordering::Relaxed);
    a.magic.store(MAGIC, Ordering::Release);
    AREA.store(at as usize, Ordering::Release);
    if let Err(e) = threads::spawn("web bridge", dispatch, 0, || {}) {
        crate::warn!("web: bridge: no thread ({e:?}); the page cannot open gala's servers");
        return;
    }
    crate::info!(
        "web: bridge: up ({SLOTS} requests at once, GET and HEAD to this machine's loopback, \
         {} MiB and {} s an answer at most)",
        MAX_BODY >> 20,
        TIMEOUT_MS / 1000
    );
}

/// The area's address for the web block (0: none).
pub fn address() -> usize {
    AREA.load(Ordering::Acquire)
}

/// The bridge's thread: each request the page asked in a slot goes to a
/// thread of its own (`serve`); once a second, whether WEB_PORT is served.
fn dispatch(_: usize) {
    let Some(a) = area() else { return };
    loop {
        // Read before the slots: a ring after it ends the wait at once.
        let rung = a.doorbell.load(Ordering::Acquire);
        let serving = u32::from(tcp::listening(WEB_PORT));
        if a.serving.swap(serving, Ordering::AcqRel) != serving {
            if serving == 1 {
                crate::info!(
                    "web: bridge: 127.0.0.1:{WEB_PORT} is served: the page offers to open it \
                     (<scope>localhost/{WEB_PORT}/)"
                );
            } else {
                crate::info!("web: bridge: nothing listens on 127.0.0.1:{WEB_PORT} any more");
            }
        }
        for (i, slot) in a.slot.iter().enumerate() {
            if slot
                .state
                .compare_exchange(ASKED, TAKEN, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                let serial = SERIAL.fetch_add(1, Ordering::Relaxed) + 1;
                slot.serial.store(serial, Ordering::Relaxed);
                if let Err(e) = threads::spawn("bridge", serve, i, || {}) {
                    crate::warn!("web: bridge: request {serial}: no thread for it ({e:?})");
                    end(slot, NO_RESOURCES);
                }
            }
        }
        js::wait(&a.doorbell, rung, Some(1000));
    }
}

/// Ends the slot's exchange with `result` (the page's turn: it frees it).
fn end(slot: &Slot, result: i32) {
    slot.result.store(result, Ordering::Relaxed);
    slot.state.store(END, Ordering::Release);
    js::notify(&slot.state);
}

/// Why an exchange stopped short.
struct Failed {
    result: i32,
    why: &'static str,
}

fn failed(result: i32, why: &'static str) -> Failed {
    Failed { result, why }
}

/// What an exchange did, for its log line.
#[derive(Default)]
struct Done {
    status: u16,
    body: u64,
}

/// A request's thread: the request checked, carried and answered, and
/// one log line for it (`web: bridge: GET :80/: 200, 896 body bytes in
/// 12 ms`, or why it was refused or stopped).
fn serve(i: usize) {
    let Some(a) = area() else { return };
    let slot = &a.slot[i];
    let serial = slot.serial.load(Ordering::Relaxed);
    let started = crate::runtime::ticks();
    let deadline = started + TIMEOUT_MS;
    let len = (slot.len.load(Ordering::Relaxed) as usize).min(REQUEST);
    let mut request = Vec::new();
    // SAFETY: TAKEN: the kernel's turn; the page wrote `len` bytes before
    // it stored ASKED (seen by `dispatch`'s Acquire exchange).
    let bytes = unsafe { &(&*slot.request.get())[..len] };
    if request.try_extend_from_slice(bytes).is_err() {
        crate::warn!("web: bridge: request {serial}: no memory for it");
        return end(slot, NO_RESOURCES);
    }
    let first = request.split(|&b| b == b'\n').next().unwrap_or(b"");
    let shown = core::str::from_utf8(&first[..first.len().min(200)]).unwrap_or("?");
    let ask = match Ask::parse(&request) {
        Ok(ask) => ask,
        Err(why) => {
            crate::warn!("web: bridge: request {serial} refused ({why}): {shown:?}");
            return end(slot, BAD_REQUEST);
        }
    };
    let mut done = Done::default();
    let result = exchange(slot, &ask, deadline, &mut done);
    let ms = crate::runtime::ticks().saturating_sub(started);
    let dropped = if ask.dropped > 0 { " (headers it does not carry left out)" } else { "" };
    match result {
        Ok(()) => {
            crate::info!(
                "web: bridge: {shown}: {}, {} body bytes in {ms} ms{dropped}",
                done.status,
                done.body
            );
            end(slot, 0);
        }
        Err(Failed { result: CANCEL_RESULT, .. }) => {
            crate::info!(
                "web: bridge: {shown}: {}, the page stopped reading after {} body bytes \
                 ({ms} ms)",
                done.status,
                done.body
            );
            slot.state.store(FREE, Ordering::Release);
        }
        Err(Failed { result, why }) => {
            crate::warn!(
                "web: bridge: {shown}: {why} (status {}, {} body bytes, {ms} ms)",
                done.status,
                done.body
            );
            end(slot, result);
        }
    }
}

/// `serve`'s marker for a page that cancelled (no END: the slot is freed).
const CANCEL_RESULT: i32 = i32::MIN;

/// Connects to the loopback's port, sends the request and hands the
/// answer over (`hand`), closing the connection whatever happens.
fn exchange(slot: &Slot, ask: &Ask, deadline: u64, done: &mut Done) -> Result<(), Failed> {
    let message = ask.message().map_err(|_| failed(NO_RESOURCES, "no memory for the request"))?;
    let remote = Addr { ip: Ip::V4([127, 0, 0, 1]), port: ask.port };
    let id = tcp::connect(None, remote, Owner::thread())
        .map_err(|_| failed(NO_RESOURCES, "no socket for it"))?;
    let result = carry(slot, ask, id, &message, deadline, done);
    tcp::close(id, result.is_err());
    result
}

fn carry(
    slot: &Slot,
    ask: &Ask,
    id: tcp::SocketId,
    message: &[u8],
    deadline: u64,
    done: &mut Done,
) -> Result<(), Failed> {
    let ready = until(id, deadline, |r| r.connected || r.refused)?;
    if ready.refused {
        return Err(failed(REFUSED, "nothing listens on that port of 127.0.0.1"));
    }
    let mut rest = message;
    while !rest.is_empty() {
        match tcp::send(id, rest) {
            Ok(n) => rest = &rest[n..],
            Err(NetError::WouldBlock) => {
                until(id, deadline, |r| r.writable || r.hangup)?;
            }
            Err(_) => return Err(failed(BAD_RESPONSE, "the server closed before the request")),
        }
    }
    // The head, then what came after it.
    let mut head = Vec::new();
    let mut buf = [0u8; 16 << 10];
    let end = loop {
        if let Some(end) = http1::head_end(&head) {
            break end;
        }
        if head.len() > http1::MAX_HEAD {
            return Err(failed(BAD_RESPONSE, "a response head over 16 KiB"));
        }
        let n = receive(id, &mut buf, deadline)?;
        if n == 0 {
            return Err(failed(BAD_RESPONSE, "the server closed before its response's head"));
        }
        head.try_extend_from_slice(&buf[..n])
            .map_err(|_| failed(NO_RESOURCES, "no memory for the head"))?;
    };
    let parsed = Head::parse(&head[..end], ask.head_only)
        .map_err(|_| failed(BAD_RESPONSE, "the server's answer is not HTTP/1.x"))?;
    done.status = parsed.status;
    let page_head =
        parsed.for_page().map_err(|_| failed(NO_RESOURCES, "no memory for the head"))?;
    if page_head.len() > WINDOW {
        return Err(failed(BAD_RESPONSE, "a response head over the window"));
    }
    // SAFETY: TAKEN: the kernel's turn.
    unsafe { (&mut *slot.window.get())[..page_head.len()].copy_from_slice(&page_head) };
    slot.result.store(i32::from(parsed.status), Ordering::Relaxed);
    hand(slot, HEAD, page_head.len(), deadline)?;
    // The body, a window at a time.
    let mut body = Body::new(parsed.framing);
    let mut fill = 0usize;
    let mut bad = None;
    {
        let window = slot.window.get();
        let mut take = |d: &[u8]| {
            // SAFETY: the kernel's turn (WANT, or before HEAD's hand-over
            // ended: `fill` is 0 then); at most the room asked for
            // (`receive` reads no more than it, and undoing a framing
            // never adds bytes).
            unsafe { (&mut *window)[fill..fill + d.len()].copy_from_slice(d) };
            fill += d.len();
        };
        if let Err(e) = body.feed(&head[end..], &mut take) {
            bad = Some(e);
        }
    }
    if bad.is_some() {
        return Err(failed(BAD_RESPONSE, "the server's body is not framed as it says"));
    }
    loop {
        if body.done() {
            break;
        }
        if fill == WINDOW {
            done.body += fill as u64;
            hand(slot, PIECE, fill, deadline)?;
            fill = 0;
        }
        let room = (WINDOW - fill).min(buf.len());
        let n = match tcp::recv(id, &mut buf[..room]) {
            Ok(n) => n,
            Err(NetError::WouldBlock) if fill > 0 => {
                // Hand over what there is while the server is quiet.
                done.body += fill as u64;
                hand(slot, PIECE, fill, deadline)?;
                fill = 0;
                continue;
            }
            Err(NetError::WouldBlock) => {
                until(id, deadline, |r| r.readable || r.hangup)?;
                continue;
            }
            Err(_) => return Err(failed(BAD_RESPONSE, "the server reset the connection")),
        };
        if n == 0 {
            body.end().map_err(|why| failed(BAD_RESPONSE, why))?;
            break;
        }
        let window = slot.window.get();
        let mut take = |d: &[u8]| {
            // SAFETY: as above.
            unsafe { (&mut *window)[fill..fill + d.len()].copy_from_slice(d) };
            fill += d.len();
        };
        body.feed(&buf[..n], &mut take)
            .map_err(|_| failed(BAD_RESPONSE, "the server's body is not framed as it says"))?;
        if done.body + fill as u64 > MAX_BODY {
            return Err(failed(TOO_BIG, "an answer over 64 MiB"));
        }
    }
    if fill > 0 {
        done.body += fill as u64;
        hand(slot, PIECE, fill, deadline)?;
    }
    Ok(())
}

/// The next bytes from the server into `buf`, waiting for them (0: it
/// closed).
fn receive(id: tcp::SocketId, buf: &mut [u8], deadline: u64) -> Result<usize, Failed> {
    loop {
        match tcp::recv(id, buf) {
            Ok(n) => return Ok(n),
            Err(NetError::WouldBlock) => {
                until(id, deadline, |r| r.readable || r.hangup)?;
            }
            Err(_) => return Err(failed(BAD_RESPONSE, "the server reset the connection")),
        }
    }
}

/// Waits until the socket's readiness satisfies `want` (the stack's poll
/// wakes this thread: `Owner::thread`), at most until `deadline` (ticks).
fn until(
    id: tcp::SocketId,
    deadline: u64,
    want: impl Fn(&tcp::Readiness) -> bool,
) -> Result<tcp::Readiness, Failed> {
    use crate::runtime as rt;
    loop {
        let r = tcp::readiness(id).map_err(|_| failed(BAD_RESPONSE, "the connection is gone"))?;
        if want(&r) {
            return Ok(r);
        }
        if rt::ticks() >= deadline {
            return Err(failed(TIMED_OUT, "no answer within 30 s"));
        }
        rt::prepare_wait(Some(deadline));
        // A change between the look above and the wait must not be lost.
        if tcp::readiness(id).is_ok_and(|r| want(&r)) {
            rt::wake(rt::current());
        }
        rt::wait();
    }
}

/// Hands the page `len` bytes of the window as `state` (HEAD or PIECE)
/// and waits for its turn to end: WANT goes on, CANCEL stops
/// (CANCEL_RESULT), and the deadline ends it (the page's turn taken back
/// with END by `serve`).
fn hand(slot: &Slot, state: u32, len: usize, deadline: u64) -> Result<(), Failed> {
    slot.len.store(len as u32, Ordering::Relaxed);
    slot.state.store(state, Ordering::Release);
    js::notify(&slot.state);
    loop {
        let now = slot.state.load(Ordering::Acquire);
        match now {
            WANT => {
                slot.state.store(TAKEN, Ordering::Relaxed);
                return Ok(());
            }
            CANCEL => return Err(failed(CANCEL_RESULT, "the page stopped reading")),
            _ => {}
        }
        let left = deadline.saturating_sub(crate::runtime::ticks());
        if left == 0 {
            // Taken back unless the page answered meanwhile.
            if slot
                .state
                .compare_exchange(state, TAKEN, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Err(failed(TIMED_OUT, "the page did not read the answer within 30 s"));
            }
            continue;
        }
        js::wait(&slot.state, now, Some(left));
    }
}
