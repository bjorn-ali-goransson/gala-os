//! gala in WebAssembly (ROADMAP WA; docs/GALA_WEB.md): the module's
//! exports and its allocator. Everything else is the kernel library's
//! `web` platform (kernel/src/web); the page's side is wasm/js.
//!
//! Every Worker instantiates this module on the one shared memory. The
//! first (the boot Worker) runs on the module's own stack and
//! thread-local storage and calls `gala_boot`; every other sets its
//! stack pointer and storage (`__wasm_init_tls`) to what the kernel
//! made for its thread and calls `gala_thread_start` (wasm/js/worker.mjs).

/// Page-sized, page-aligned allocations are the kernel's frames (ramfs
/// file pages that sections map), as in the kernel's heap.
#[global_allocator]
static ALLOCATOR: kernel::web::memory::Allocator = kernel::web::memory::Allocator;

/// The boot, on the boot Worker: the NT layer, the console session's
/// desktop; then this Worker answers the page's requests for good.
#[unsafe(no_mangle)]
pub extern "C" fn gala_boot() {
    kernel::web::boot()
}

/// Thread `id`'s start, on the Worker the page made for it
/// (`kernel::web::threads::spawn`).
#[unsafe(no_mangle)]
pub extern "C" fn gala_thread_start(id: u32) {
    kernel::web::threads::start(id)
}

/// A moved program thread's restart (Workers as CPUs), on the Worker of
/// the processor it was given, its stack pointer and storage set to its
/// own (`kernel::web::threads::restart`).
#[unsafe(no_mangle)]
pub extern "C" fn gala_thread_resume(id: u32) {
    kernel::web::threads::restart(id)
}

/// The address of thread `id`'s word that its Worker clears once it left
/// the thread's stack (`kernel::web::threads::reclaim`): worker.mjs asks
/// for it on the thread's own stack before starting it, and clears it
/// after the thread's `gala_thread_exit`. A leaf that reads the thread
/// table.
#[unsafe(no_mangle)]
pub extern "C" fn gala_thread_live(id: u32) -> usize {
    kernel::web::threads::live_word(id)
}

/// The shared memory's size as the kernel's heap last grew it
/// (`kernel::web::memory::grown_to`): what worker.mjs compares with the
/// size its own instance sees, at a thread's start and in a trap's lines.
/// A leaf that reads one word: callable after a trap.
#[unsafe(no_mangle)]
pub extern "C" fn gala_memory_end() -> usize {
    kernel::web::memory::grown_to()
}

/// The boot Worker's thread-local storage (the module's static block, as
/// no allocator can run before it is set): the page passes it to
/// `__wasm_init_tls` before `gala_boot`.
const BOOT_TLS: usize = 16 << 10;

#[repr(C, align(64))]
struct BootTls(core::cell::UnsafeCell<[u8; BOOT_TLS]>);

// SAFETY: only the boot Worker's thread-local storage, written by
// `__wasm_init_tls` and then by that thread alone.
unsafe impl Sync for BootTls {}

static BOOT_TLS_BLOCK: BootTls = BootTls(core::cell::UnsafeCell::new([0; BOOT_TLS]));

/// Where the boot Worker's thread-local storage is, for `size` bytes
/// (the module's `__tls_size`); 0 if they do not fit, which the page
/// reports. Uses neither the stack's frame nor thread-local storage.
#[unsafe(no_mangle)]
pub extern "C" fn gala_boot_tls(size: usize) -> usize {
    if size > BOOT_TLS { 0 } else { BOOT_TLS_BLOCK.0.get() as usize }
}
