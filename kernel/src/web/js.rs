//! What the page gives the kernel: the imports of module `gala`, which
//! wasm/js/worker.mjs provides to every Worker's instance (docs/GALA_WEB.md
//! "The imports"). Each is wrapped here in a safe function; nothing else
//! in `web` names them.

use alloc::string::String;
use alloc::vec::Vec;

#[link(wasm_import_module = "gala")]
unsafe extern "C" {
    /// The kernel's log: `len` bytes of UTF-8 at `ptr` (Node: standard
    /// error; a page: the console and its log pane).
    fn gala_log(ptr: *const u8, len: usize);
    /// A program's console output (Node: standard output).
    fn gala_out(ptr: *const u8, len: usize);
    /// Nanoseconds since the page started the kernel (performance.now(),
    /// the same origin in every Worker).
    safe fn gala_now_ns() -> f64;
    /// Milliseconds since 1970 (Date.now()).
    safe fn gala_unix_ms() -> f64;
    /// Fills `len` bytes at `ptr` with crypto.getRandomValues; false
    /// without a generator.
    fn gala_random(ptr: *mut u8, len: usize) -> bool;
    /// The host's processors (navigator.hardwareConcurrency).
    safe fn gala_cpus() -> u32;
    /// Copies the boot's command line to `ptr` (at most `cap` bytes);
    /// returns its length.
    fn gala_cmdline(ptr: *mut u8, cap: usize) -> usize;
    /// The size and alignment of a thread's thread-local storage
    /// (the module's `__tls_size`, `__tls_align`).
    safe fn gala_tls_size() -> usize;
    safe fn gala_tls_align() -> usize;
    /// Starts thread `id`: on an idle started Worker of the page's pool
    /// (at once; returns 1), else on a new Worker the page's main thread
    /// makes (asynchronously; returns 2); 0 if neither can. It runs
    /// `gala_thread_start(id)` with its stack pointer at `stack_top` and
    /// its thread-local storage at `tls`; the name is for the page's
    /// messages.
    fn gala_spawn(id: u32, stack_top: usize, tls: usize, name: *const u8, name_len: usize) -> u32;
    /// Ends the calling thread: unwinds out of the module (a JavaScript
    /// exception its Worker catches) and closes the Worker.
    safe fn gala_thread_exit() -> !;
    /// Atomics.wait on the 32-bit word at `addr` while it holds
    /// `expected`, at most `timeout_ms` (negative: no limit): 0 woken, 1
    /// not equal, 2 timed out.
    fn gala_wait(addr: usize, expected: u32, timeout_ms: f64) -> u32;
    /// Atomics.notify on the 32-bit word at `addr`.
    fn gala_notify(addr: usize);
    /// Where the web block is (`super::block`): the page reads the frame
    /// and writes its input there.
    safe fn gala_web_block(addr: usize);
    /// The size in bytes of the page's file bundle (`super::bundle`; 0:
    /// none).
    safe fn gala_bundle_size() -> f64;
    /// Copies the bundle's bytes from `offset`, `len` of them, to `ptr`;
    /// false if the page has no such bytes.
    fn gala_bundle_read(ptr: *mut u8, offset: f64, len: usize) -> bool;
    /// `run=` ended: `status` is the last program's exit status (Node's
    /// node-run.mjs exits with it, the page shows it).
    safe fn gala_run_done(status: u32);
    /// Translated code (jit.rs, wasm/js/x64wasm.mjs): module `id`'s slot
    /// in this Worker's function table, from the `len` bytes at `ptr` if
    /// the Worker has not got it (`len` 0: asked before); 0 if it does
    /// not compile (the page logs why). `words` 0: compiled now, on the
    /// calling thread; else the processor's arrival words (`ARRIVALS`):
    /// compiled off the thread, `PENDING_NEW` (or `PENDING`) returned
    /// until it arrived.
    fn gala_jit_bind(id: u32, ptr: *const u8, len: usize, words: usize) -> u32;
    /// Module `id` is dropped: this Worker frees its slot; 1 if it was
    /// still compiling (it is never installed).
    safe fn gala_jit_drop(id: u32) -> u32;
    /// Workers as CPUs: suspends the calling thread's stack (a
    /// `WebAssembly.Suspending` import) until its Worker took a module
    /// that arrived from its compile Worker (`words`' first word above
    /// 0), at once if none is on its way.
    safe fn gala_jit_receive(words: usize) -> u32;
    /// Whether the page has JSPI's standard API (`WebAssembly.Suspending`,
    /// `WebAssembly.promising`): 1 if it has.
    safe fn gala_jspi() -> u32;
    /// Workers as CPUs (cpus.rs): asks the page for `n` Workers, one per
    /// processor, each running the thread its word of the `n` at `run`
    /// names (worker.mjs `cpuLoop`).
    safe fn gala_cpu_workers(n: u32, run: usize);
    /// Workers as CPUs: suspends the calling thread's stack (a
    /// `WebAssembly.Suspending` import: its Worker runs the next thread)
    /// until its processor's Worker resumes it, holding the processor
    /// again (0). A parked thread's watch: `due_ns` (the page's clock,
    /// `now_ns`'s; 0: none) and the 32-bit word at `word` (0: none) no
    /// longer holding `expected`; while its processor is free its Worker
    /// resumes it when either comes (1: it holds no processor then).
    safe fn gala_cpu_switch(due_ns: f64, word: usize, expected: u32) -> u32;
    /// Workers as CPUs: ends the calling thread's stack (a JavaScript
    /// exception its Worker catches) for it to move: the Worker then
    /// marks its launch block's stack gone (`live`).
    safe fn gala_thread_move() -> !;
    /// Asks the page's main thread for HTTP operation `op` on the exchange
    /// at `x` (`super::http`; wasm/js/http.mjs answers in its words): the
    /// `len` bytes at `data` (copied before the call returns), and `n`
    /// bytes of room at `p`.
    fn gala_http(op: u32, x: usize, data: *const u8, len: usize, p: usize, n: usize);
}

pub fn log(text: &str) {
    // SAFETY: a valid UTF-8 buffer of that length, read during the call.
    unsafe { gala_log(text.as_ptr(), text.len()) }
}

pub fn out(bytes: &[u8]) {
    // SAFETY: a valid buffer of that length, read during the call.
    unsafe { gala_out(bytes.as_ptr(), bytes.len()) }
}

pub fn now_ns() -> f64 {
    gala_now_ns()
}

pub fn unix_ms() -> f64 {
    gala_unix_ms()
}

pub fn random(buf: &mut [u8]) -> bool {
    // SAFETY: a valid buffer of that length, written during the call.
    unsafe { gala_random(buf.as_mut_ptr(), buf.len()) }
}

pub fn cpus() -> u32 {
    gala_cpus()
}

/// The boot's command line (at most 4 KiB).
pub fn cmdline() -> String {
    let mut buf: Vec<u8> = alloc::vec![0; 4096];
    // SAFETY: a valid buffer of that capacity, written during the call.
    let n = unsafe { gala_cmdline(buf.as_mut_ptr(), buf.len()) }.min(buf.len());
    buf.truncate(n);
    String::from_utf8_lossy(&buf).into_owned()
}

pub fn tls_layout() -> (usize, usize) {
    (gala_tls_size(), gala_tls_align())
}

/// How the page started a thread (`gala_spawn`'s answer).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Started {
    /// It could not.
    Not = 0,
    /// On an idle Worker of its pool, which already runs the module.
    Pool = 1,
    /// On a new Worker its main thread makes.
    Fresh = 2,
}

/// Asks the page for a Worker running thread `id` (see `gala_spawn`).
pub fn spawn(id: u32, stack_top: usize, tls: usize, name: &str) -> Started {
    // SAFETY: plain values and a name buffer read during the call; the
    // stack and storage are the new thread's alone (`threads::spawn`).
    match unsafe { gala_spawn(id, stack_top, tls, name.as_ptr(), name.len()) } {
        1 => Started::Pool,
        2 => Started::Fresh,
        _ => Started::Not,
    }
}

pub fn thread_exit() -> ! {
    gala_thread_exit()
}

/// Waits while `word` holds `expected` (see `gala_wait`).
pub fn wait(word: &core::sync::atomic::AtomicU32, expected: u32, timeout_ms: Option<u64>) -> u32 {
    let timeout = timeout_ms.map_or(-1.0, |ms| ms as f64);
    // SAFETY: the address of a live, aligned 32-bit atomic.
    unsafe { gala_wait(word.as_ptr() as usize, expected, timeout) }
}

pub fn notify(word: &core::sync::atomic::AtomicU32) {
    // SAFETY: the address of a live, aligned 32-bit atomic.
    unsafe { gala_notify(word.as_ptr() as usize) }
}

pub fn web_block(addr: usize) {
    gala_web_block(addr)
}

/// The page's file bundle (`super::bundle`), if it gave one.
pub fn bundle() -> Option<Vec<u8>> {
    let size = gala_bundle_size();
    if size.is_nan() || size <= 0.0 {
        return None;
    }
    let Ok(len) = usize::try_from(size as u64) else {
        crate::error!("web: bundle: {size} bytes do not fit the address space");
        return None;
    };
    let mut buf: Vec<u8> = Vec::new();
    if buf.try_reserve_exact(len).is_err() {
        crate::error!("web: bundle: no memory for its {len} bytes");
        return None;
    }
    buf.resize(len, 0);
    // In pieces of 16 MiB (the page copies each into shared memory).
    const PIECE: usize = 16 << 20;
    for (k, chunk) in buf.chunks_mut(PIECE).enumerate() {
        let offset = (k * PIECE) as f64;
        // SAFETY: a valid buffer of that length, written during the call.
        if !unsafe { gala_bundle_read(chunk.as_mut_ptr(), offset, chunk.len()) } {
            crate::error!("web: bundle: the page could not give bytes at {offset}");
            return None;
        }
    }
    Some(buf)
}

/// Module `id`'s `run` in this Worker's function table (`gala_jit_bind`):
/// its slot, 0 if the Worker could not compile `bytes`, or `PENDING_NEW`
/// / `PENDING` while it compiles off the thread (`words` not 0).
pub fn jit_bind(id: u32, bytes: &[u8], words: usize) -> u32 {
    // SAFETY: a valid buffer of that length, read during the call.
    unsafe { gala_jit_bind(id, bytes.as_ptr(), bytes.len(), words) }
}

/// `gala_jit_bind`'s answers while a module compiles off the thread:
/// handed to the compile Worker now, or still in flight.
pub const PENDING_NEW: u32 = u32::MAX;
pub const PENDING: u32 = u32::MAX - 1;

/// Whether module `id` was still compiling when dropped.
pub fn jit_drop(id: u32) -> bool {
    gala_jit_drop(id) == 1
}

pub fn jit_receive(words: usize) {
    gala_jit_receive(words);
}

/// Tells the page `run=` ended with `status`.
pub fn http(op: u32, x: usize, data: &[u8], p: usize, n: usize) {
    // SAFETY: `data` is read during the call; `x` and `p` are the
    // caller's to keep valid until the answer (super::http).
    unsafe { gala_http(op, x, data.as_ptr(), data.len(), p, n) }
}

pub fn run_done(status: u32) {
    gala_run_done(status)
}

pub fn jspi() -> bool {
    gala_jspi() == 1
}

pub fn cpu_workers(n: u32, run: usize) {
    gala_cpu_workers(n, run)
}

/// `gala_cpu_switch`: true when the thread's watch resumed it (it holds
/// no processor), false when its processor's grant did.
pub fn cpu_switch(due_ns: Option<u64>, word: usize, expected: u32) -> bool {
    gala_cpu_switch(due_ns.map_or(0.0, |ns| ns as f64), word, expected) == 1
}

pub fn thread_move() -> ! {
    gala_thread_move()
}
