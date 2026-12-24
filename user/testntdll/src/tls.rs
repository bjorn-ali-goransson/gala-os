//! Static TLS (the PE TLS directory) and thread notifications, as the PE
//! format and "Thread Local Storage" document them.
//!
//! Each image with a TLS directory gets an index when it is loaded, written
//! to its `AddressOfIndex`. Each thread has an array of block pointers at
//! TEB.ThreadLocalStoragePointer (gs:[0x58]; fs:[0x2c] in x86); a block is a copy of the
//! image's template followed by `SizeOfZeroFill` zero bytes. A DLL loaded
//! later gets a block in every thread that already exists; new threads get
//! blocks for every image when they start (`GalaInitializeThread`).
//!
//! Thread notifications: a starting thread calls each image's TLS
//! callbacks and each DLL's DllMain with DLL_THREAD_ATTACH (in load order;
//! not for DLLs that called DisableThreadLibraryCalls), an exiting thread
//! with DLL_THREAD_DETACH in reverse order (`LdrShutdownThread`, as
//! kernel32's ExitThread calls it on Windows). Threads that existed before
//! a DLL was loaded get no DLL_THREAD_ATTACH from it, but its detach.
//!
//! An unloaded image's index is free again (its blocks are freed in every
//! thread first). There are as many indexes as the module table has
//! modules, and the executable's, so the table is full before they run
//! out; should none be free all the same, the load fails with
//! STATUS_NO_MEMORY and a ledger row, because an image run with the
//! `_tls_index` its file holds (0) would use the executable's block.
//!
//! The threads' arrays are listed, with a handle to each thread, so that
//! a DLL loaded later can give each a block. A thread that ends without
//! LdrShutdownThread (TerminateThread) leaves its entry behind; when the
//! list is full, the entries of threads that have ended are freed (their
//! handles are signaled) before a new thread is refused one.
//!
//! Everything here runs under the loader lock (`loader_lock`).

use crate::{
    GalaRecordMissing, MODULE_COUNT, NtClose, NtDuplicateObject, NtWaitForSingleObject,
    PEB_PROCESS_HEAP, PTR, directory, entry_point, heap, peb, rd32, rdp, set_tls_array, tls_array,
    with_modules,
};

pub const DLL_PROCESS_DETACH: u32 = 0;
pub const DLL_PROCESS_ATTACH: u32 = 1;
pub const DLL_THREAD_ATTACH: u32 = 2;
pub const DLL_THREAD_DETACH: u32 = 3;

/// TLS indexes: one for each module the table can hold, and the
/// executable's (which is not in it).
const MAX_TLS: usize = MODULE_COUNT + 1;
/// Threads with a TLS array at one time.
const MAX_THREADS: usize = 1024;

/// A thread's TLS array and a handle to the thread (to tell, once the
/// list is full, whether it has ended).
#[derive(Clone, Copy)]
struct Thread {
    array: usize,
    handle: usize,
}

struct State {
    /// The image owning each index (0: free).
    owners: [usize; MAX_TLS],
    /// The threads with a TLS array (array 0: a free entry).
    threads: [Thread; MAX_THREADS],
}

struct Shared(core::cell::UnsafeCell<State>);

// SAFETY: only used under the loader lock.
unsafe impl Sync for Shared {}

static STATE: Shared = Shared(core::cell::UnsafeCell::new(State {
    owners: [0; MAX_TLS],
    threads: [Thread { array: 0, handle: 0 }; MAX_THREADS],
}));

fn state() -> &'static mut State {
    // SAFETY: the loader lock serializes every caller.
    unsafe { &mut *STATE.0.get() }
}

/// An image's IMAGE_TLS_DIRECTORY64 (IMAGE_TLS_DIRECTORY32 in the x86
/// build: pointer-sized fields): (template start, template end, the
/// index's address, the callback array's address, zero fill).
fn tls_directory(base: usize) -> Option<(usize, usize, usize, usize, usize)> {
    let (rva, size) = directory(base, 9); // IMAGE_DIRECTORY_ENTRY_TLS
    if rva == 0 || size < 4 * PTR + 8 {
        return None;
    }
    let d = base + rva;
    Some((rdp(d), rdp(d + PTR), rdp(d + 2 * PTR), rdp(d + 3 * PTR), rd32(d + 4 * PTR) as usize))
}

fn process_heap() -> *mut u8 {
    rdp(peb() + PEB_PROCESS_HEAP) as *mut u8
}

/// A new block for the image at `base`: its template, then zeros.
fn new_block(base: usize) -> usize {
    let Some((start, end, _, _, zero_fill)) = tls_directory(base) else { return 0 };
    let template = end.saturating_sub(start);
    let block = heap::RtlAllocateHeap(process_heap(), 0x8, (template + zero_fill).max(16)); // zeroed
    if !block.is_null() {
        // SAFETY: the template inside the image; a block of its size.
        unsafe { core::ptr::copy_nonoverlapping(start as *const u8, block, template) };
    }
    block as usize
}

fn current_array() -> usize {
    tls_array()
}

/// Frees a thread's blocks and its array.
fn free_array(array: usize) {
    for index in 0..MAX_TLS {
        let slot = (array + PTR * index) as *const usize;
        // SAFETY: a thread's array; blocks came from the heap.
        unsafe {
            if *slot != 0 {
                heap::RtlFreeHeap(process_heap(), 0, *slot as *mut u8);
            }
        }
    }
    heap::RtlFreeHeap(process_heap(), 0, array as *mut u8);
}

/// Frees the entries of threads that have ended without LdrShutdownThread
/// (their handles are signaled); how many.
fn reap(s: &mut State) -> usize {
    let mut freed = 0;
    let now = 0i64;
    for t in s.threads.iter_mut().filter(|t| t.array != 0 && t.handle != 0) {
        if NtWaitForSingleObject(t.handle, 0, &now) == 0 {
            free_array(t.array);
            NtClose(t.handle);
            *t = Thread { array: 0, handle: 0 };
            freed += 1;
        }
    }
    freed
}

/// A free entry of the thread list, those of ended threads freed first if
/// none is.
fn free_entry(s: &mut State) -> Option<usize> {
    let free = |s: &State| s.threads.iter().position(|t| t.array == 0);
    free(s).or_else(|| {
        reap(s);
        free(s)
    })
}

/// Gives the current thread its TLS array and a block for every image with
/// TLS (those it does not have yet).
pub fn thread_init() {
    let s = state();
    let mut array = current_array();
    if array == 0 {
        let Some(entry) = free_entry(s) else {
            let what = b"ntdll.dll!TLS(too many threads)";
            GalaRecordMissing(what.as_ptr(), what.len(), 2, MAX_THREADS as u64);
            return;
        };
        // A handle to this thread (the pseudo-handle -2, duplicated
        // with its access), to see later whether it has ended.
        let mut handle = 0usize;
        let status = NtDuplicateObject(-1, -2isize as usize, -1, &mut handle, 0, 0, 2);
        if status != 0 {
            // Its entry is then freed only by LdrShutdownThread.
            let what = b"ntdll.dll!TLS(no handle to the thread)";
            GalaRecordMissing(what.as_ptr(), what.len(), 2, u64::from(status));
            handle = 0;
        }
        array = heap::RtlAllocateHeap(process_heap(), 0x8, PTR * MAX_TLS) as usize;
        if array == 0 {
            if handle != 0 {
                NtClose(handle);
            }
            return;
        }
        s.threads[entry] = Thread { array, handle };
        set_tls_array(array);
    }
    for (index, &owner) in s.owners.iter().enumerate() {
        let slot = (array + PTR * index) as *mut usize;
        // SAFETY: inside this thread's array.
        unsafe {
            if owner != 0 && *slot == 0 {
                *slot = new_block(owner);
            }
        }
    }
}

/// Assigns the image at `base` its TLS index, if it has a TLS directory,
/// and gives every thread a block; whether it has TLS. Err when no index
/// is free (the image must not run with the index its file holds).
pub fn register(base: usize) -> Result<bool, u32> {
    const STATUS_NO_MEMORY: u32 = 0xc000_0017;
    let Some((_, _, index_at, _, _)) = tls_directory(base) else { return Ok(false) };
    let s = state();
    let Some(index) = s.owners.iter().position(|&o| o == 0) else {
        let what = b"ntdll.dll!TLS(too many images)";
        GalaRecordMissing(what.as_ptr(), what.len(), 2, MAX_TLS as u64);
        return Err(STATUS_NO_MEMORY);
    };
    s.owners[index] = base;
    // SAFETY: the image's _tls_index (writable data).
    unsafe { *(index_at as *mut u32) = index as u32 };
    for t in s.threads.iter().filter(|t| t.array != 0) {
        // SAFETY: a thread's array of MAX_TLS slots.
        unsafe { *((t.array + PTR * index) as *mut usize) = new_block(base) };
    }
    Ok(true)
}

/// Forgets an unloaded image's TLS: its blocks are freed in every thread,
/// and its index is free for another image.
pub fn unregister(base: usize) {
    let s = state();
    for index in 0..MAX_TLS {
        if s.owners[index] != base {
            continue;
        }
        s.owners[index] = 0;
        for &Thread { array, .. } in s.threads.iter().filter(|t| t.array != 0) {
            let slot = (array + PTR * index) as *mut usize;
            // SAFETY: a thread's array; the block came from the heap.
            unsafe {
                if *slot != 0 {
                    heap::RtlFreeHeap(process_heap(), 0, *slot as *mut u8);
                    *slot = 0;
                }
            }
        }
    }
}

/// Calls the image's TLS callbacks with `reason`.
pub fn callbacks(base: usize, reason: u32) {
    let Some((_, _, _, list, _)) = tls_directory(base) else { return };
    if list == 0 {
        return;
    }
    let mut at = list;
    loop {
        let f = rdp(at);
        if f == 0 {
            break;
        }
        // SAFETY: a PIMAGE_TLS_CALLBACK the image lists.
        let f: extern "system" fn(usize, u32, usize) = unsafe { core::mem::transmute(f) };
        f(base, reason, 0);
        at += PTR;
    }
}

/// Frees the current thread's TLS blocks and array.
fn thread_exit() {
    let array = current_array();
    if array == 0 {
        return;
    }
    let s = state();
    if let Some(t) = s.threads.iter_mut().find(|t| t.array == array) {
        if t.handle != 0 {
            NtClose(t.handle);
        }
        *t = Thread { array: 0, handle: 0 };
    }
    free_array(array);
    set_tls_array(0);
}

/// The loaded modules as (base, whether DllMain gets thread
/// notifications), in load order.
fn modules(out: &mut [(usize, bool); MODULE_COUNT]) -> usize {
    with_modules(|m| {
        let mut n = 0;
        for module in m.iter().filter(|m| m.base != 0) {
            out[n] = (module.base, module.attached && !module.no_thread_calls);
            n += 1;
        }
        n
    })
}

/// A new thread: its TLS blocks, then DLL_THREAD_ATTACH to every image's
/// TLS callbacks and DLL's DllMain. gala's kernel32 calls it first thing in
/// every thread it starts (Windows does this in LdrInitializeThunk).
#[unsafe(no_mangle)]
pub extern "system" fn GalaInitializeThread() {
    crate::with_loader_lock(|| {
        thread_init();
        let mut list = [(0usize, false); MODULE_COUNT];
        let n = modules(&mut list);
        for &(base, dll_main) in &list[..n] {
            callbacks(base, DLL_THREAD_ATTACH);
            if dll_main && let Some(entry) = entry_point(base) {
                entry(base, DLL_THREAD_ATTACH, 0);
            }
        }
    });
}

/// LdrShutdownThread: DLL_THREAD_DETACH to every DLL's DllMain and image's
/// TLS callbacks (in reverse load order), then the thread's TLS is freed.
#[unsafe(no_mangle)]
pub extern "system" fn LdrShutdownThread() {
    crate::with_loader_lock(|| {
        let mut list = [(0usize, false); MODULE_COUNT];
        let n = modules(&mut list);
        for &(base, dll_main) in list[..n].iter().rev() {
            if dll_main && let Some(entry) = entry_point(base) {
                entry(base, DLL_THREAD_DETACH, 0);
            }
            callbacks(base, DLL_THREAD_DETACH);
        }
        thread_exit();
    });
}

/// LdrDisableThreadCalloutsForDll: no DLL_THREAD_ATTACH/DETACH to this
/// DLL's DllMain (its TLS callbacks still run).
#[unsafe(no_mangle)]
pub extern "system" fn LdrDisableThreadCalloutsForDll(base: usize) -> u32 {
    crate::with_loader_lock(|| {
        with_modules(|m| match m.iter_mut().find(|m| m.base == base && base != 0) {
            Some(module) => {
                module.no_thread_calls = true;
                0
            }
            None => 0xc000_0135, // STATUS_DLL_NOT_FOUND
        })
    })
}

/// The process's first thread: its TLS array, and the executable's TLS
/// (before its imports load).
pub fn process_init(image: usize) {
    thread_init();
    // The first index: always free.
    let _ = register(image);
}
