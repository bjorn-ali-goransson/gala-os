//! HTTP carried by the page's fetch (`nt::hosthttp`'s host here; the
//! page's side is wasm/js/http.mjs, on its main thread). A request is an
//! `Exchange` in the shared memory: the kernel thread asks for one
//! operation at a time (`js::http`, which posts it to the main thread) and
//! waits on its `state` word for the answer in `result`. Invariant: an
//! exchange is freed only when no operation of it is outstanding: after
//! its answer, or after CLOSE, which aborts whatever is under way and
//! whose aborted operation still answers (`ask`'s time-out path waits for
//! that answer).

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};

use super::js;
use crate::nt::hosthttp::Failure;

/// The page's operations (http.mjs START, HEAD, READ, CLOSE).
#[derive(Clone, Copy)]
#[repr(u32)]
enum Op {
    Start = 1,
    Head = 2,
    Read = 3,
    Close = 4,
}

/// http.mjs's failures (negative results).
const REFUSED: i32 = -1;
const INSECURE: i32 = -3;
const ABORTED: i32 = -4;

/// One request's words, which http.mjs answers in (`STATE`, `RESULT`).
#[repr(C, align(8))]
struct Exchange {
    /// 0 while an operation is asked, 1 once answered.
    state: AtomicU32,
    /// The answer: a length, or a failure.
    result: AtomicI32,
}

fn failure(result: i32) -> Failure {
    match result {
        INSECURE => Failure::Insecure,
        ABORTED => Failure::TimedOut,
        REFUSED => Failure::Refused,
        _ => Failure::Refused,
    }
}

fn exchange(id: usize) -> &'static Exchange {
    // SAFETY: `id` is an exchange `start` leaked and `close` has not
    // freed (nt::hosthttp calls read and close with its own id only).
    unsafe { &*(id as *const Exchange) }
}

/// Asks the page for `op` on `x` and waits for its answer, at most
/// `timeout_ms`; on the time-out the request is aborted (CLOSE) and the
/// aborted operation's answer awaited, so nothing answers into a freed
/// exchange.
fn ask(
    x: &Exchange,
    op: Op,
    data: &[u8],
    p: usize,
    n: usize,
    timeout_ms: u32,
) -> Result<i32, Failure> {
    x.state.store(0, Ordering::SeqCst);
    let addr = x as *const Exchange as usize;
    js::http(op as u32, addr, data, p, n);
    let deadline = js::now_ns() + f64::from(timeout_ms) * 1e6;
    // Off the thread's processor while the page answers (cpus.rs): parked
    // with Workers as CPUs (`block`), else its Worker blocks.
    if super::cpus::multiplexed() {
        wait_answer(x, addr, deadline)
    } else {
        super::cpus::off(|| wait_answer(x, addr, deadline))
    }
}

/// `ask`'s wait for the page's answer, at most until `deadline`.
fn wait_answer(x: &Exchange, addr: usize, deadline: f64) -> Result<i32, Failure> {
    while x.state.load(Ordering::SeqCst) == 0 {
        let left = (deadline - js::now_ns()) / 1e6;
        if left <= 0.0 {
            js::http(Op::Close as u32, addr, &[], 0, 0);
            while x.state.load(Ordering::SeqCst) == 0 {
                block(x, None);
            }
            return Err(Failure::TimedOut);
        }
        block(x, Some(left.ceil() as u64));
    }
    Ok(x.result.load(Ordering::SeqCst))
}

/// Waits while `x` is not answered, at most `ms`: parked with Workers as
/// CPUs (its Worker waits on the word while idle, and the processor's
/// holder looks at it at each point: `cpus::due_on`), else (or when the
/// thread cannot park) on the word, blocking its Worker.
fn block(x: &Exchange, ms: Option<u64>) {
    let until_ns = ms.map_or(u64::MAX, |ms| {
        super::threads::raw_ns().saturating_add(ms.saturating_mul(1_000_000))
    });
    let addr = x.state.as_ptr() as usize;
    let parked = super::cpus::park(super::cpus::Until::Word { addr, expected: 0, until_ns }, |t| {
        let due = x.state.load(Ordering::SeqCst) != 0;
        if !due {
            super::cpus::mark_parked(t);
        }
        !due
    });
    if !parked {
        js::wait(&x.state, 0, ms);
    }
}

/// Starts `request` (hosthttp's form): the exchange's id and the
/// response's head as the page has it.
pub fn start(request: &[u8], timeout_ms: u32) -> Result<(usize, Vec<u8>), Failure> {
    let x =
        crate::mm::heap::try_box(Exchange { state: AtomicU32::new(0), result: AtomicI32::new(0) })
            .map_err(|_| Failure::NoMemory)?;
    let x: &'static Exchange = Box::leak(x);
    let id = x as *const Exchange as usize;
    let done = |e: Failure| {
        free(id);
        e
    };
    let len = ask(x, Op::Start, request, 0, 0, timeout_ms).map_err(done)?;
    if len < 0 {
        return Err(done(failure(len)));
    }
    let mut head = Vec::new();
    if head.try_reserve_exact(len as usize).is_err() {
        close(id);
        return Err(Failure::NoMemory);
    }
    head.resize(len as usize, 0);
    match ask(x, Op::Head, &[], head.as_mut_ptr() as usize, head.len(), timeout_ms) {
        Ok(n) if n >= 0 => {
            head.truncate(n as usize);
            Ok((id, head))
        }
        Ok(n) => {
            close(id);
            Err(failure(n))
        }
        Err(e) => Err(done(e)),
    }
}

/// The next of the body into `buf` (0: its end).
pub fn read(id: usize, buf: &mut [u8], timeout_ms: u32) -> Result<usize, Failure> {
    let n = ask(exchange(id), Op::Read, &[], buf.as_mut_ptr() as usize, buf.len(), timeout_ms)?;
    if n < 0 { Err(failure(n)) } else { Ok((n as usize).min(buf.len())) }
}

/// Ends the request (nothing of it is outstanding) and frees it.
pub fn close(id: usize) {
    js::http(Op::Close as u32, id, &[], 0, 0);
    free(id);
}

fn free(id: usize) {
    // SAFETY: leaked by `start`, freed once: no operation is outstanding
    // (module comment).
    drop(unsafe { Box::from_raw(id as *mut Exchange) });
}
