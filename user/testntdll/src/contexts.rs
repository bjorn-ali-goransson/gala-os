//! Activation contexts in the loader: a DLL asked for by its bare name is
//! the file the active contexts name for it, if they name one
//! (docs/ARCHITECTURE.md "The loader follows a manifest").
//!
//! The contexts are kernel32's (`user/kernel32/src/actctx.rs`): it reads
//! manifests, finds assemblies and keeps each thread's activations. The
//! loader only needs answers, so kernel32's DllMain registers the routines
//! that give them. Nothing is asked before a manifest names a file or an
//! assembly: a program without either pays a look at its manifest when it
//! starts and one at the manifest of each DLL that has one.

use super::*;

/// The routines, each called under the loader lock.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ContextRoutines {
    /// Makes the process's default context, out of the program's manifest:
    /// an NTSTATUS (STATUS_SXS_CANT_GEN_ACTCTX when it cannot be made).
    start: extern "system" fn() -> u32,
    /// The full path of the file the active contexts name for a DLL's
    /// name: its length, without a NUL (0: they name none; more than
    /// `room`: it did not fit, and nothing was written).
    redirect: extern "system" fn(*const u16, usize, *mut u16, usize) -> usize,
    /// Makes the context of the DLL at the base given, which has a
    /// manifest of its own, and activates it: an NTSTATUS, and the cookie
    /// for `leave`.
    enter: extern "system" fn(usize, *mut usize) -> u32,
    leave: extern "system" fn(usize),
    /// The DLL at the base given is about to go, and what was kept for it.
    forget: extern "system" fn(usize),
}

struct Routines(core::cell::UnsafeCell<Option<ContextRoutines>>);

// SAFETY: used under the loader lock.
unsafe impl Sync for Routines {}

static ROUTINES: Routines = Routines(core::cell::UnsafeCell::new(None));

/// GalaSetContextRoutines(*Routines): kernel32's, from its DllMain (so
/// under the loader lock).
///
/// # Safety
/// `routines` must point at a `ContextRoutines`.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn GalaSetContextRoutines(routines: *const ContextRoutines) {
    // SAFETY: the caller's structure; the loader lock is held.
    unsafe { *ROUTINES.0.get() = Some(*routines) };
}

fn routines() -> Option<ContextRoutines> {
    // SAFETY: under the loader lock.
    unsafe { *ROUTINES.0.get() }
}

/// The routines, kernel32 loaded for them if it is not yet: it stays, as
/// it does in every Windows process.
fn loaded_routines() -> Result<ContextRoutines, u32> {
    if let Some(r) = routines() {
        return Ok(r);
    }
    let slot = load_module(b"kernel32.dll", Search::Default)?;
    with_modules(|m| m[slot].refs = PINNED);
    routines().ok_or(STATUS_DLL_INIT_FAILED)
}

/// Before the program's imports: if its manifest (resource 1, else the
/// file `<program>.manifest`) names assemblies or files, its context is
/// made now, for them to be found in. A program whose context cannot be
/// made does not start.
pub fn start(image: usize) -> Result<(), u32> {
    let names = match manifest(image, 1) {
        Some(text) => names_files(text),
        None => manifest_beside(),
    };
    if !names {
        return Ok(());
    }
    match (loaded_routines()?.start)() {
        STATUS_SUCCESS => Ok(()),
        status => Err(status),
    }
}

/// The file the active contexts name for the DLL `name` (normalized), in
/// `path`: its length, 0 if they name none.
pub fn redirect(name: &[u8], path: &mut [u16; MAX_PATH]) -> Result<usize, u32> {
    let Some(r) = routines() else { return Ok(0) };
    let mut units = [0u16; MAX_COMPONENT + 4];
    let n = name_units(name, &mut units);
    match (r.redirect)(units.as_ptr(), n, path.as_mut_ptr(), path.len()) {
        n if n <= path.len() => Ok(n),
        n => Err(refuse(b"ntdll.dll!LdrLoadDll(a context's path not kept)", n)),
    }
}

/// While its imports are bound and its DllMain runs, a DLL whose manifest
/// (resource 2) names assemblies or files is in its own context: the
/// cookie for `leave`, 0 for any other DLL.
pub fn enter(base: usize) -> Result<usize, u32> {
    if !manifest(base, 2).is_some_and(names_files) {
        return Ok(0);
    }
    let mut cookie = 0;
    match (loaded_routines()?.enter)(base, &mut cookie) {
        STATUS_SUCCESS => Ok(cookie),
        status => Err(status),
    }
}

pub fn leave(cookie: usize) {
    if let Some(r) = routines().filter(|_| cookie != 0) {
        (r.leave)(cookie);
    }
}

pub fn forget(base: usize) {
    if let Some(r) = routines() {
        (r.forget)(base);
    }
}

/// Whether a manifest names an assembly it depends on or a file: only then
/// does its context have an answer for the loader. A look at the words
/// (UTF-8, or UTF-16 with its zero bytes skipped), not at the grammar: one
/// too many costs a context, and the reader refuses what it cannot read.
fn names_files(manifest: &[u8]) -> bool {
    let word_at = |i: usize, word: &[u8]| {
        let mut rest = manifest[i..].iter().filter(|&&b| b != 0);
        word.iter().all(|w| rest.next() == Some(w))
    };
    manifest.iter().enumerate().any(|(i, b)| match b {
        b'd' => word_at(i, b"dependentAssembly"),
        // A tag, with its namespace's prefix or without.
        b'<' | b':' => word_at(i + 1, b"file"),
        _ => false,
    })
}

/// Whether there is a file `<program>.manifest`.
fn manifest_beside() -> bool {
    let program = image_path();
    let dir = program.iter().rposition(|&c| c == u16::from(b'\\')).map_or(0, |i| i + 1);
    let mut name = [0u16; MAX_COMPONENT];
    let ext = b".manifest";
    let len = program.len() - dir + ext.len();
    if len > name.len() {
        return false;
    }
    let units = program[dir..].iter().copied().chain(ext.iter().map(|&b| u16::from(b)));
    for (slot, c) in name.iter_mut().zip(units) {
        *slot = c;
    }
    let mut path = NtPath::new();
    let mut basic = [0u8; 40]; // FILE_BASIC_INFORMATION
    path.set(&program[..dir], &[], &name[..len]).is_ok()
        && path.with_attributes(|a| NtQueryAttributesFile(a, basic.as_mut_ptr())) == STATUS_SUCCESS
}

/// The bytes of manifest `id` (an RT_MANIFEST resource, in the first
/// language it has) of the image at `base`.
fn manifest(base: usize, id: u32) -> Option<&'static [u8]> {
    const RT_MANIFEST: u32 = 24;
    let (rva, size) = directory(base, 2);
    if rva == 0 {
        return None;
    }
    let root = base + rva;
    // The entry of the directory at `at` (an offset into the resources)
    // that `wanted` takes: IMAGE_RESOURCE_DIRECTORY has its counts of
    // entries by name and by id at 12 and 14, the entries (name or id,
    // offset) from 16 on, those by id last.
    let entry = |at: u32, wanted: &dyn Fn(u32) -> bool| {
        let at = at as usize;
        if at + 16 > size {
            return None;
        }
        let counts = rd32(root + at + 12);
        let count = ((counts & 0xffff) + (counts >> 16)) as usize;
        if at + 16 + 8 * count > size {
            return None;
        }
        (0..count)
            .map(|i| root + at + 16 + 8 * i)
            .find(|&e| wanted(rd32(e)))
            .map(|e| rd32(e + 4) & 0x7fff_ffff)
    };
    let names = entry(0, &|t| t == RT_MANIFEST)?;
    let languages = entry(names, &|n| n == id)?;
    let data = entry(languages, &|_| true)? as usize;
    if data + 16 > size {
        return None;
    }
    // IMAGE_RESOURCE_DATA_ENTRY: the data's address in the image, its size.
    let (at, len) = (rd32(root + data) as usize, rd32(root + data + 4) as usize);
    let image = rd32(base + rd32(base + 0x3c) as usize + 24 + 56) as usize; // SizeOfImage
    if at.checked_add(len).is_none_or(|end| end > image) {
        return None;
    }
    // SAFETY: inside the mapped image, which stays while it is looked at.
    Some(unsafe { core::slice::from_raw_parts((base + at) as *const u8, len) })
}
