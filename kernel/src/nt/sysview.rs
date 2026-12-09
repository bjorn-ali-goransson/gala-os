//! An x64 process's view of the system directory on the aarch64 kernel
//! (ROADMAP XT, ARCHITECTURE "x64 programs on ARM64", "Where its DLLs
//! are").
//!
//! On Windows on ARM an x64 program loads the system's DLLs from
//! System32, as on x86-64 Windows: they are ARM64X images (Microsoft's
//! "Arm64X PE files"), one file with ARM64 code for a native process and
//! ARM64EC code for an x64 one, so the program sees System32 by every
//! name -- GetSystemDirectory, the loader's search and module paths, the
//! mapped file names -- and no file system redirection (WOW64's SysWOW64
//! is for x86 programs only).
//!
//! gala's system DLLs are one machine each (the boundary, ROADMAP XT
//! step 3: x64 DLLs loaded as on x86-64), its x64 ones in `SysX8664`
//! beside System32's ARM64 ones. An x64 process's view joins the two the
//! way one ARM64X file does: an open of `\Windows\System32\<name>` is
//! served by `\Windows\SysX8664\<name>` when that exists, and by System32
//! otherwise (its data files, `drivers`, `config`, and whatever has no x64
//! build), and every name the kernel reports to such a process for a file
//! in SysX8664 (its file name, its object name, the mapped file name of a
//! view) is System32's. What SysX8664 holds decides what is served, never
//! the name or the kind of file: the image puts gala's x64 DLLs there
//! (xtask's `X64_ON_ARM64_SYSTEM_DIR`), as Windows' ARM64X set is its
//! DLLs and not its programs.
//!
//! Every other process (an ARM64 one; the x86-64 kernel's, where this view
//! never applies) sees the volume as it is.

use alloc::vec::Vec;

use super::abi::Guest;
use super::file::{self, FilePath};
use crate::fs::ramfs;
use crate::mm::heap::TryVec;

/// The system directory, relative to the volume.
pub const SYSTEM_DIR: &str = "\\Windows\\System32";
/// Where gala's x64 system DLLs are on the aarch64 kernel, relative to
/// the volume (gala's own name, after IMAGE_FILE_MACHINE_AMD64, in the
/// pattern of SysWOW64; no claim that Windows has it).
pub const X64_DIR: &str = "\\Windows\\SysX8664";

const BACKSLASH: u16 = b'\\' as u16;

/// Whether `guest`'s processes see System32 through this view.
fn applies(guest: Guest) -> bool {
    match guest {
        Guest::Native => false,
        #[cfg(emulates_x64)]
        Guest::X64 => true,
    }
}

/// The length of `place` at the start of `name`, when `name` is `place`
/// itself or something below it (case-insensitively, at a whole
/// component).
fn prefix_len(name: &[u16], place: &str) -> Option<usize> {
    let mut n = 0;
    for c in place.encode_utf16() {
        match name.get(n) {
            Some(&a) if fold(a) == fold(c) => n += 1,
            _ => return None,
        }
    }
    matches!(name.get(n), None | Some(&BACKSLASH)).then_some(n)
}

fn fold(c: u16) -> u16 {
    if (u16::from(b'a')..=u16::from(b'z')).contains(&c) { c - 32 } else { c }
}

/// `name` with its leading `from` replaced by `to`, if it names something
/// below `from` (not `from` itself: the directory is the volume's own).
pub fn moved(name: &[u16], from: &str, to: &str) -> Option<Vec<u16>> {
    let n = prefix_len(name, from)?;
    let rest = &name[n..];
    if rest.iter().all(|&c| c == BACKSLASH) {
        return None;
    }
    let mut out = Vec::new();
    for c in to.encode_utf16() {
        out.try_push(c).ok()?;
    }
    out.try_extend_from_slice(rest).ok()?;
    Some(out)
}

/// The path an open by a process of `guest` reaches: SysX8664's file for
/// a name below System32 that SysX8664 has (an x64 process on the
/// aarch64 kernel). None leaves the open as it was asked.
pub fn redirect(guest: Guest, path: &FilePath, pid: u64) -> Option<FilePath> {
    if !applies(guest) || path.start != ramfs::ROOT || path.linux.is_some() {
        return None;
    }
    let name = moved(&path.name, SYSTEM_DIR, X64_DIR)?;
    let served = FilePath { start: ramfs::ROOT, name, linux: None };
    if !matches!(file::lookup_path(&served), Ok((Some(_), _))) {
        return None;
    }
    served_event(pid, &path.name, &served.name);
    Some(served)
}

/// `name` as a process of `guest` is told it: a file in SysX8664 under
/// System32's name. `name` is relative to the volume, or an NT path on it
/// (`\Device\HarddiskVolume1\...`); anything else is left as it is.
pub fn shown(guest: Guest, name: &mut [u16]) {
    if applies(guest) {
        show_x64(name);
    }
}

/// SysX8664 in `name` (relative to the volume or an NT path on it)
/// renamed System32. The two names are the same length, so this is in
/// place: no allocation to fail.
fn show_x64(name: &mut [u16]) {
    let device = prefix_len(name, file::VOLUME_DEVICE).unwrap_or(0);
    let rest = &mut name[device..];
    if let Some(n) = prefix_len(rest, X64_DIR)
        && n == SYSTEM_DIR.len()
        && rest[n..].iter().any(|&c| c != BACKSLASH)
    {
        for (slot, c) in rest.iter_mut().zip(SYSTEM_DIR.encode_utf16()) {
            *slot = c;
        }
    }
}

/// The `file` event of an open SysX8664 served (`events=file`): what was
/// asked and what answered, so a run shows every system file an x64
/// process got in its own machine's build.
fn served_event(pid: u64, asked: &[u16], served: &[u16]) {
    use crate::events::{Category, Str, emit, enabled};
    if !enabled(Category::File) {
        return;
    }
    let mut asked_text = [0u8; 256];
    let mut served_text = [0u8; 256];
    emit(
        Category::File,
        "x64 view",
        format_args!(
            r#""pid":{pid},"asked":{},"served":{}"#,
            Str(narrow(asked, &mut asked_text)),
            Str(narrow(served, &mut served_text))
        ),
    );
}

/// `path` as text, cut to what `text` holds.
fn narrow<'a>(path: &[u16], text: &'a mut [u8]) -> &'a str {
    let mut n = 0;
    for c in char::decode_utf16(path.iter().copied()) {
        let c = c.unwrap_or('?');
        if n + c.len_utf8() > text.len() {
            break;
        }
        n += c.encode_utf8(&mut text[n..]).len();
    }
    core::str::from_utf8(&text[..n]).unwrap_or("?")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn moved_text(name: &str, from: &str, to: &str) -> Option<String> {
        moved(&wide(name), from, to).map(|p| String::from_utf16_lossy(&p))
    }

    #[test]
    fn a_name_below_system32_moves_to_the_x64_directory() {
        assert_eq!(
            moved_text("\\Windows\\System32\\kernel32.dll", SYSTEM_DIR, X64_DIR).as_deref(),
            Some("\\Windows\\SysX8664\\kernel32.dll")
        );
        // Case is the volume's: any, and the rest is kept as asked.
        assert_eq!(
            moved_text("\\WINDOWS\\system32\\Drivers\\x.sys", SYSTEM_DIR, X64_DIR).as_deref(),
            Some("\\Windows\\SysX8664\\Drivers\\x.sys")
        );
    }

    #[test]
    fn the_directory_itself_and_its_neighbours_stay() {
        assert_eq!(moved_text("\\Windows\\System32", SYSTEM_DIR, X64_DIR), None);
        assert_eq!(moved_text("\\Windows\\System32\\", SYSTEM_DIR, X64_DIR), None);
        assert_eq!(moved_text("\\Windows\\System320\\x.dll", SYSTEM_DIR, X64_DIR), None);
        assert_eq!(moved_text("\\Windows\\SysWOW64\\x.dll", SYSTEM_DIR, X64_DIR), None);
        assert_eq!(moved_text("\\Windows\\notepad.exe", SYSTEM_DIR, X64_DIR), None);
        assert_eq!(moved_text("System32\\x.dll", SYSTEM_DIR, X64_DIR), None);
    }

    #[test]
    fn the_x64_directory_is_shown_as_system32() {
        assert_eq!(
            moved_text("\\Windows\\SysX8664\\ntdll.dll", X64_DIR, SYSTEM_DIR).as_deref(),
            Some("\\Windows\\System32\\ntdll.dll")
        );
        // Both names are the same length: `shown` rewrites in place.
        assert_eq!(SYSTEM_DIR.len(), X64_DIR.len());
    }

    fn shown_text(name: &str) -> String {
        let mut name = wide(name);
        show_x64(&mut name);
        String::from_utf16_lossy(&name)
    }

    #[test]
    fn an_nt_path_or_a_volume_path_in_the_x64_directory_is_system32s() {
        assert_eq!(
            shown_text("\\Device\\HarddiskVolume1\\Windows\\SysX8664\\ntdll.dll"),
            "\\Device\\HarddiskVolume1\\Windows\\System32\\ntdll.dll"
        );
        assert_eq!(
            shown_text("\\windows\\sysx8664\\KERNEL32.DLL"),
            "\\Windows\\System32\\KERNEL32.DLL"
        );
        // Not below it: as it is.
        assert_eq!(shown_text("\\Windows\\SysX8664"), "\\Windows\\SysX8664");
        assert_eq!(shown_text("\\Windows\\SysX86640\\a"), "\\Windows\\SysX86640\\a");
        assert_eq!(
            shown_text("\\Device\\HarddiskVolume1\\gala\\x.dll"),
            "\\Device\\HarddiskVolume1\\gala\\x.dll"
        );
    }

    #[test]
    fn a_native_process_sees_the_volume_as_it_is() {
        let mut name = wide("\\Device\\HarddiskVolume1\\Windows\\SysX8664\\ntdll.dll");
        let before = name.clone();
        shown(Guest::Native, &mut name);
        assert_eq!(name, before);
        let path = FilePath { start: ramfs::ROOT, name: wide(SYSTEM_DIR), linux: None };
        assert!(redirect(Guest::Native, &path, 1).is_none());
    }
}
