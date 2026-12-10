//! Context menus and data objects over the shell namespace (ROADMAP EX;
//! ARCHITECTURE "The file explorer"): IShellFolder::GetUIObjectOf and
//! IShellItem::BindToHandler hand out the IContextMenu another program
//! shows for gala's items and the IDataObject it copies or drags them
//! with.
//!
//! The verbs, their order and their canonical names are Windows 11's
//! for the same selection (measured against its shell32: a file's menu
//! is Open, then Cut and Copy, then Create shortcut, Delete and Rename,
//! then Properties, with separators between the groups and Open the
//! default item; the canonical verbs are lower case). gala offers the
//! ones it can carry out, and records the rest:
//!
//! - **open** runs the item's association (ShellExecuteW), a folder
//!   being opened by Explorer;
//! - **copy** and **cut** put the items on the clipboard as CF_HDROP
//!   with CFSTR_PREFERREDDROPEFFECT, which is what a paste reads;
//! - **delete** is SHFileOperationW's FO_DELETE to the Recycle Bin, as
//!   Windows' delete verb is;
//! - **rename**, **properties** and anything else need a window of the
//!   shell's, which gala has none of: they are
//!   `shell32.dll!IContextMenu::InvokeCommand(<verb>)` in the ledger and
//!   E_NOTIMPL. Explorer's own menu does these itself.
//!
//! The data object carries CF_HDROP (the items' paths) and
//! CFSTR_SHELLIDLIST (their item ID lists, which a shell-aware drop
//! target reads); the other formats Windows' own object offers
//! (FileContents, FileGroupDescriptorW, ZoneIdentifier) are
//! `shell32.dll!IDataObject::GetData(<format>)`.

use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, Ordering};

use shellns::{Guid, Item};

use super::namespace::{
    E_NOINTERFACE, E_NOTIMPL, HResult, Head, OLE, S_FALSE, boxed, data1, desktop_dir, free, iid,
    items_of, put, query, this, wstr,
};
use super::{E_FAIL, E_INVALIDARG, E_OUTOFMEMORY, S_OK, unsupported};
use crate::link::VTable;

pub(crate) const IID_ICONTEXTMENU: Guid = shellns::guid(0x0002_14e4, 0, 0, OLE);
pub(crate) const IID_IDATAOBJECT: Guid = shellns::guid(0x0000_010e, 0, 0, OLE);
const IID_IENUMFORMATETC: Guid = shellns::guid(0x0000_0103, 0, 0, OLE);
/// BHID_SFUIObject and BHID_DataObject: IShellItem::BindToHandler's.
pub(crate) const BHID_SFUIOBJECT: Guid =
    shellns::guid(0x3981_e228, 0xf559, 0x11d3, [0x8e, 0x3a, 0x00, 0xc0, 0x4f, 0x68, 0x37, 0xd5]);
pub(crate) const BHID_DATAOBJECT: Guid =
    shellns::guid(0xb8c0_bd9f, 0xed24, 0x455c, [0x83, 0xe6, 0xd5, 0x39, 0x0c, 0x4f, 0xe8, 0xc4]);

/// DV_E_FORMATETC: a format the data object has not.
const DV_E_FORMATETC: HResult = 0x8004_0064u32 as i32;
/// DV_E_TYMED: a medium it cannot give.
const DV_E_TYMED: HResult = 0x8004_0069u32 as i32;
/// OLE_E_ADVISENOTSUPPORTED: DAdvise on a shell data object.
const OLE_E_ADVISENOTSUPPORTED: HResult = 0x8004_0003u32 as i32;

const CF_HDROP: u16 = 15;
const TYMED_HGLOBAL: u32 = 1;
const DVASPECT_CONTENT: u32 = 1;
const GMEM_MOVEABLE: u32 = 2;
const DROPEFFECT_COPY: u32 = 1;
const DROPEFFECT_MOVE: u32 = 2;

// Menu flags and the command-string kinds.
const MF_BYPOSITION: u32 = 0x400;
const MF_SEPARATOR: u32 = 0x800;
const MF_STRING: u32 = 0;
const GCS_VERBA: u32 = 0;
const GCS_HELPTEXTA: u32 = 1;
const GCS_VALIDATEA: u32 = 2;
const GCS_VERBW: u32 = 4;
const GCS_HELPTEXTW: u32 = 5;
const GCS_VALIDATEW: u32 = 6;
/// CMF_DEFAULTONLY: only the default verb is wanted.
const CMF_DEFAULTONLY: u32 = 1;
/// CMIC_MASK_UNICODE: the EX structure's wide strings are filled in.
const CMIC_MASK_UNICODE: u32 = 0x0000_4000;
const SW_SHOWNORMAL: i32 = 1;

#[cfg_attr(
    target_arch = "x86",
    link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn GlobalAlloc(flags: u32, bytes: usize) -> *mut c_void;
    fn GlobalLock(h: *mut c_void) -> *mut u8;
    fn GlobalUnlock(h: *mut c_void) -> i32;
    fn GlobalFree(h: *mut c_void) -> *mut c_void;
}

/// One verb of the menu: its canonical name, the text Windows shows and
/// its help text.
struct Verb {
    name: &'static str,
    text: &'static str,
    help: &'static str,
    /// A separator goes above it.
    separated: bool,
}

const FILE_VERBS: &[Verb] = &[
    Verb { name: "open", text: "&Open", help: "Opens the selected items.", separated: false },
    Verb {
        name: "cut",
        text: "Cu&t",
        help: "Prepares the selected items to be moved.",
        separated: true,
    },
    Verb {
        name: "copy",
        text: "&Copy",
        help: "Prepares the selected items to be copied.",
        separated: false,
    },
    Verb { name: "delete", text: "&Delete", help: "Deletes the selected items.", separated: true },
    Verb { name: "rename", text: "Rena&me", help: "Renames the selected item.", separated: false },
    Verb {
        name: "properties",
        text: "P&roperties",
        help: "Shows the properties of the selected items.",
        separated: true,
    },
];

/// A virtual folder (This PC, the Recycle Bin, Linux) can be opened and
/// has a property sheet; it cannot be cut, copied or deleted.
const VIRTUAL_VERBS: &[Verb] = &[
    Verb { name: "open", text: "&Open", help: "Opens the selected items.", separated: false },
    Verb {
        name: "properties",
        text: "P&roperties",
        help: "Shows the properties of the selected items.",
        separated: true,
    },
];

/// A deleted item can be deleted for good and has a property sheet;
/// putting it back where it came from is ROADMAP EX step 3's.
const RECYCLED_VERBS: &[Verb] = &[
    Verb { name: "delete", text: "&Delete", help: "Deletes the selected items.", separated: false },
    Verb {
        name: "properties",
        text: "P&roperties",
        help: "Shows the properties of the selected items.",
        separated: true,
    },
];

/// The verbs for a selection: the file-system ones for files and folders
/// (which can be opened, moved and renamed), the deleted ones for what
/// is in the Recycle Bin, and the virtual ones for everything else (a
/// root, a drive, a distribution: they cannot be cut or deleted).
fn verbs(selection: &[Vec<Item>]) -> &'static [Verb] {
    if selection.iter().all(|items| matches!(items.last(), Some(Item::Recycled { .. }))) {
        return RECYCLED_VERBS;
    }
    if selection.iter().all(|items| matches!(items.last(), Some(Item::Fs { .. }))) {
        return FILE_VERBS;
    }
    VIRTUAL_VERBS
}

/// The file-system paths of a selection (those that have one).
fn paths(selection: &[Vec<Item>]) -> Vec<Vec<u16>> {
    let desktop = desktop_dir();
    selection.iter().filter_map(|items| shellns::fs_path(items, &desktop)).collect()
}

// ---- IContextMenu -----------------------------------------------------------

#[repr(C)]
struct ContextMenu {
    head: Head<1>,
    /// Each selected item's absolute list.
    selection: Vec<Vec<Item>>,
    /// The id QueryContextMenu numbered the verbs from.
    id_first: AtomicU32,
}

const MENU_IIDS: &[(Guid, usize)] = &[(IID_ICONTEXTMENU, 0)];

fn menu<'a>(p: *mut c_void) -> &'a mut ContextMenu {
    this::<ContextMenu>(p, 0)
}

/// A new context menu over `selection`, as interface `riid`.
pub(crate) fn menu_as(
    selection: Vec<Vec<Item>>,
    riid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    put(out, core::ptr::null_mut());
    let m = boxed(ContextMenu {
        head: Head {
            vtables: [(&MENU_VTABLE as *const VTable<6>).cast()],
            refs: AtomicU32::new(1),
        },
        selection,
        id_first: AtomicU32::new(0),
    });
    if m.is_null() {
        return E_OUTOFMEMORY;
    }
    // SAFETY: the new object.
    let me = unsafe { &mut *m };
    let r = query(
        m.cast(),
        &me.head.refs,
        MENU_IIDS,
        riid,
        out,
        b"shell32.dll!IContextMenu(QueryInterface)",
    );
    menu_release(m.cast());
    r
}

extern "system" fn menu_qi(p: *mut c_void, riid: *const Guid, out: *mut *mut c_void) -> HResult {
    let me = menu(p);
    let base = (me as *mut ContextMenu).cast();
    query(base, &me.head.refs, MENU_IIDS, riid, out, b"shell32.dll!IContextMenu(QueryInterface)")
}
extern "system" fn menu_add_ref(p: *mut c_void) -> u32 {
    menu(p).head.refs.fetch_add(1, Ordering::Relaxed) + 1
}
extern "system" fn menu_release(p: *mut c_void) -> u32 {
    let me = menu(p);
    let left = me.head.refs.fetch_sub(1, Ordering::AcqRel) - 1;
    if left == 0 {
        free(me as *mut ContextMenu);
    }
    left
}

/// IContextMenu::QueryContextMenu(hmenu, index, idCmdFirst, idCmdLast,
/// flags): the verbs added to the caller's menu, Open the default item;
/// S_OK whose code is how many ids were used, as Windows' is.
extern "system" fn menu_query(
    p: *mut c_void,
    hmenu: usize,
    index: u32,
    id_first: u32,
    id_last: u32,
    flags: u32,
) -> HResult {
    let me = menu(p);
    me.id_first.store(id_first, Ordering::Relaxed);
    let all = verbs(&me.selection);
    let wanted: &[Verb] = if flags & CMF_DEFAULTONLY != 0 { &all[..1] } else { all };
    let (Some(insert), Some(default)) = (
        import!(
            "user32.dll",
            "InsertMenuW",
            extern "system" fn(usize, u32, u32, usize, *const u16) -> i32
        ),
        import!("user32.dll", "SetMenuDefaultItem", extern "system" fn(usize, u32, u32) -> i32),
    ) else {
        unsupported(b"shell32.dll!IContextMenu::QueryContextMenu(user32)", 0);
        return E_NOTIMPL;
    };
    let mut at = index;
    let mut used = 0u32;
    for (offset, verb) in wanted.iter().enumerate() {
        let id = id_first + offset as u32;
        if id > id_last {
            break;
        }
        if verb.separated && at > index {
            insert(hmenu, at, MF_BYPOSITION | MF_SEPARATOR, 0, core::ptr::null());
            at += 1;
        }
        let text: Vec<u16> = verb.text.encode_utf16().chain(core::iter::once(0)).collect();
        if insert(hmenu, at, MF_BYPOSITION | MF_STRING, id as usize, text.as_ptr()) == 0 {
            break;
        }
        at += 1;
        used = offset as u32 + 1;
    }
    if used > 0 {
        default(hmenu, id_first, 0);
    }
    // MAKE_HRESULT(SEVERITY_SUCCESS, 0, used).
    used as HResult
}

/// CMINVOKECOMMANDINFOEX, whose first fields are CMINVOKECOMMANDINFO's.
#[repr(C)]
struct InvokeInfo {
    size: u32,
    mask: u32,
    window: usize,
    verb: *const u8,
    parameters: *const u8,
    directory: *const u8,
    show: i32,
    hot_key: u32,
    icon: usize,
    title: *const u8,
    verb_w: *const u16,
    parameters_w: *const u16,
    directory_w: *const u16,
    title_w: *const u16,
}

/// The verb a CMINVOKECOMMANDINFO names: its canonical name, or the
/// offset QueryContextMenu numbered it with (a pointer whose high word
/// is zero is an id, as IS_INTRESOURCE says).
fn invoked<'a>(me: &ContextMenu, info: &InvokeInfo) -> Option<&'a Verb> {
    let all = verbs(&me.selection);
    let wide = info.mask & CMIC_MASK_UNICODE != 0
        && info.size as usize >= core::mem::size_of::<InvokeInfo>();
    let as_id = |p: usize| (p >> 16 == 0).then_some(p as u32);
    if let Some(offset) = as_id(info.verb as usize) {
        return all.get(offset as usize);
    }
    let name: Vec<u16> = if wide && !info.verb_w.is_null() {
        wstr(info.verb_w).to_vec()
    } else {
        // SAFETY: the caller's NUL-terminated ANSI verb.
        let mut n = 0;
        unsafe {
            while *info.verb.add(n) != 0 {
                n += 1;
            }
            core::slice::from_raw_parts(info.verb, n)
        }
        .iter()
        .map(|&c| u16::from(c))
        .collect()
    };
    all.iter().find(|v| {
        v.name.len() == name.len()
            && v.name
                .bytes()
                .zip(&name)
                .all(|(a, b)| u8::try_from(*b).is_ok_and(|b| a.eq_ignore_ascii_case(&b)))
    })
}

/// IContextMenu::InvokeCommand(info).
extern "system" fn menu_invoke(p: *mut c_void, info: *const InvokeInfo) -> HResult {
    if info.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's structure (its size says how much is there).
    let info = unsafe { &*info };
    if (info.size as usize) < 8 {
        return E_INVALIDARG;
    }
    let me = menu(p);
    let Some(verb) = invoked(me, info) else {
        unsupported(b"shell32.dll!IContextMenu::InvokeCommand(verb)", 0);
        return E_INVALIDARG;
    };
    let paths = paths(&me.selection);
    if paths.is_empty() {
        unsupported(b"shell32.dll!IContextMenu::InvokeCommand(virtual folder)", 0);
        return E_NOTIMPL;
    }
    match verb.name {
        "open" => open(info.window, &paths),
        "copy" => to_clipboard(info.window, &paths, DROPEFFECT_COPY),
        "cut" => to_clipboard(info.window, &paths, DROPEFFECT_MOVE),
        "delete" => recycle(&paths),
        other => {
            let mut what = Vec::new();
            what.extend_from_slice(b"shell32.dll!IContextMenu::InvokeCommand(");
            what.extend_from_slice(other.as_bytes());
            what.push(b')');
            unsupported(&what, 0);
            E_NOTIMPL
        }
    }
}

/// The open verb: each item through its association.
fn open(window: usize, paths: &[Vec<u16>]) -> HResult {
    for path in paths {
        let p = zt(path);
        let verb: [u16; 5] =
            [u16::from(b'o'), u16::from(b'p'), u16::from(b'e'), u16::from(b'n'), 0];
        let r = super::shellops::ShellExecuteW(
            window,
            verb.as_ptr(),
            p.as_ptr(),
            core::ptr::null(),
            core::ptr::null(),
            SW_SHOWNORMAL,
        );
        if r <= 32 {
            return E_FAIL;
        }
    }
    S_OK
}

/// The copy and cut verbs: CF_HDROP and CFSTR_PREFERREDDROPEFFECT on the
/// clipboard, which is what a paste reads.
fn to_clipboard(window: usize, paths: &[Vec<u16>], effect: u32) -> HResult {
    let (Some(open), Some(empty), Some(set), Some(close)) = (
        import!("user32.dll", "OpenClipboard", extern "system" fn(usize) -> i32),
        import!("user32.dll", "EmptyClipboard", extern "system" fn() -> i32),
        import!(
            "user32.dll",
            "SetClipboardData",
            extern "system" fn(u32, *mut c_void) -> *mut c_void
        ),
        import!("user32.dll", "CloseClipboard", extern "system" fn() -> i32),
    ) else {
        unsupported(b"shell32.dll!IContextMenu::InvokeCommand(clipboard)", 0);
        return E_NOTIMPL;
    };
    let drop = hdrop(paths);
    if drop.is_null() {
        return E_OUTOFMEMORY;
    }
    if open(window) == 0 {
        // SAFETY: our own block, never put on the clipboard.
        unsafe { GlobalFree(drop) };
        return E_FAIL;
    }
    empty();
    set(u32::from(CF_HDROP), drop);
    if let Some(format) = clipboard_format("Preferred DropEffect") {
        let block = global(4);
        if !block.is_null() {
            // SAFETY: a fresh four-byte block.
            unsafe {
                let p = GlobalLock(block);
                if !p.is_null() {
                    p.cast::<u32>().write_unaligned(effect);
                    GlobalUnlock(block);
                    set(format, block);
                } else {
                    GlobalFree(block);
                }
            }
        }
    }
    close();
    S_OK
}

/// The delete verb: to the Recycle Bin, as Windows' delete verb is.
fn recycle(paths: &[Vec<u16>]) -> HResult {
    match super::shellops::delete_to_recycle_bin(paths) {
        0 => S_OK,
        e => super::namespace::from_win32(e),
    }
}

fn clipboard_format(name: &str) -> Option<u32> {
    let n: Vec<u16> = name.encode_utf16().chain(core::iter::once(0)).collect();
    let register =
        import!("user32.dll", "RegisterClipboardFormatW", extern "system" fn(*const u16) -> u32)?;
    let f = register(n.as_ptr());
    (f != 0).then_some(f)
}

/// `s` with a NUL.
fn zt(s: &[u16]) -> Vec<u16> {
    let mut v = Vec::new();
    if v.try_reserve_exact(s.len() + 1).is_ok() {
        v.extend_from_slice(s);
        v.push(0);
    }
    v
}

fn global(bytes: usize) -> *mut c_void {
    // SAFETY: plain call.
    unsafe { GlobalAlloc(GMEM_MOVEABLE, bytes.max(1)) }
}

/// `bytes` in a moveable global block (an HGLOBAL for a clipboard format
/// or a data object's medium).
fn global_bytes(bytes: &[u8]) -> *mut c_void {
    let h = global(bytes.len());
    if h.is_null() {
        return h;
    }
    // SAFETY: a fresh block of that size.
    unsafe {
        let p = GlobalLock(h);
        if p.is_null() {
            GlobalFree(h);
            return core::ptr::null_mut();
        }
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), p, bytes.len());
        GlobalUnlock(h);
    }
    h
}

/// A CF_HDROP block: DROPFILES (20 bytes, the names at its end, wide)
/// then the double-NUL-terminated paths.
fn hdrop(paths: &[Vec<u16>]) -> *mut c_void {
    let mut block: Vec<u8> = Vec::new();
    block.extend_from_slice(&20u32.to_le_bytes()); // pFiles
    block.extend_from_slice(&[0; 8]); // pt
    block.extend_from_slice(&0u32.to_le_bytes()); // fNC
    block.extend_from_slice(&1u32.to_le_bytes()); // fWide
    for path in paths {
        for &c in path {
            block.extend_from_slice(&c.to_le_bytes());
        }
        block.extend_from_slice(&[0, 0]);
    }
    block.extend_from_slice(&[0, 0]);
    global_bytes(&block)
}

/// A CFSTR_SHELLIDLIST block (CIDA): the number of items, the offset of
/// the parent's list and of each item's, then the lists.
fn shell_id_list(selection: &[Vec<Item>]) -> *mut c_void {
    let Some(first) = selection.first() else { return core::ptr::null_mut() };
    let parent = &first[..first.len().saturating_sub(1)];
    let mut lists: Vec<Vec<u8>> = Vec::new();
    lists.push(shellns::encode_list(parent));
    for items in selection {
        lists.push(shellns::encode_list(&items[parent.len().min(items.len())..]));
    }
    let header = 4 * (1 + lists.len());
    let mut block: Vec<u8> = Vec::new();
    block.extend_from_slice(&(selection.len() as u32).to_le_bytes());
    let mut at = header;
    for list in &lists {
        block.extend_from_slice(&(at as u32).to_le_bytes());
        at += list.len();
    }
    for list in &lists {
        block.extend_from_slice(list);
    }
    global_bytes(&block)
}

/// IContextMenu::GetCommandString(offset, kind, reserved, name, cch).
extern "system" fn menu_string(
    p: *mut c_void,
    offset: usize,
    kind: u32,
    _reserved: *mut u32,
    name: *mut u8,
    cch: u32,
) -> HResult {
    let me = menu(p);
    let Some(verb) = verbs(&me.selection).get(offset) else { return E_INVALIDARG };
    let text = match kind {
        GCS_VERBA | GCS_VERBW => verb.name,
        GCS_HELPTEXTA | GCS_HELPTEXTW => verb.help,
        GCS_VALIDATEA | GCS_VALIDATEW => return S_OK,
        other => {
            unsupported(b"shell32.dll!IContextMenu::GetCommandString(kind)", u64::from(other));
            return E_NOTIMPL;
        }
    };
    if name.is_null() || cch == 0 {
        return E_INVALIDARG;
    }
    let wide = matches!(kind, GCS_VERBW | GCS_HELPTEXTW);
    let units = text.chars().count();
    if units + 1 > cch as usize {
        return E_OUTOFMEMORY;
    }
    // SAFETY: the caller's buffer of `cch` characters of that width.
    unsafe {
        if wide {
            let out = name.cast::<u16>();
            for (i, c) in text.encode_utf16().enumerate() {
                out.add(i).write_unaligned(c);
            }
            out.add(units).write_unaligned(0);
        } else {
            for (i, c) in text.bytes().enumerate() {
                name.add(i).write(c);
            }
            name.add(units).write(0);
        }
    }
    S_OK
}

static MENU_VTABLE: VTable<6> = VTable([
    menu_qi as *const (),
    menu_add_ref as *const (),
    menu_release as *const (),
    menu_query as *const (),
    menu_invoke as *const (),
    menu_string as *const (),
]);

// ---- IDataObject ------------------------------------------------------------

/// FORMATETC.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FormatEtc {
    format: u16,
    device: *mut c_void,
    aspect: u32,
    index: i32,
    tymed: u32,
}

/// STGMEDIUM.
#[repr(C)]
struct StgMedium {
    tymed: u32,
    handle: *mut c_void,
    release: *mut c_void,
}

#[repr(C)]
struct DataObject {
    head: Head<1>,
    selection: Vec<Vec<Item>>,
}

const DATA_IIDS: &[(Guid, usize)] = &[(IID_IDATAOBJECT, 0)];

fn data<'a>(p: *mut c_void) -> &'a mut DataObject {
    this::<DataObject>(p, 0)
}

/// A new data object over `selection`, as interface `riid`.
pub(crate) fn data_as(
    selection: Vec<Vec<Item>>,
    riid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    put(out, core::ptr::null_mut());
    let d = boxed(DataObject {
        head: Head {
            vtables: [(&DATA_VTABLE as *const VTable<12>).cast()],
            refs: AtomicU32::new(1),
        },
        selection,
    });
    if d.is_null() {
        return E_OUTOFMEMORY;
    }
    // SAFETY: the new object.
    let me = unsafe { &mut *d };
    let r = query(
        d.cast(),
        &me.head.refs,
        DATA_IIDS,
        riid,
        out,
        b"shell32.dll!IDataObject(QueryInterface)",
    );
    data_release(d.cast());
    r
}

extern "system" fn data_qi(p: *mut c_void, riid: *const Guid, out: *mut *mut c_void) -> HResult {
    let me = data(p);
    let base = (me as *mut DataObject).cast();
    query(base, &me.head.refs, DATA_IIDS, riid, out, b"shell32.dll!IDataObject(QueryInterface)")
}
extern "system" fn data_add_ref(p: *mut c_void) -> u32 {
    data(p).head.refs.fetch_add(1, Ordering::Relaxed) + 1
}
extern "system" fn data_release(p: *mut c_void) -> u32 {
    let me = data(p);
    let left = me.head.refs.fetch_sub(1, Ordering::AcqRel) - 1;
    if left == 0 {
        free(me as *mut DataObject);
    }
    left
}

/// The formats the object offers, in the order Windows' own lists them
/// (CFSTR_SHELLIDLIST first, then CF_HDROP).
fn formats() -> Vec<u16> {
    let mut out = Vec::new();
    if let Some(cida) = clipboard_format("Shell IDList Array") {
        out.push(cida as u16);
    }
    out.push(CF_HDROP);
    out
}

/// The block for `format`, or NULL when the object has no such format.
fn block_for(selection: &[Vec<Item>], format: u16) -> *mut c_void {
    if format == CF_HDROP {
        let paths = paths(selection);
        if paths.is_empty() {
            return core::ptr::null_mut();
        }
        return hdrop(&paths);
    }
    if clipboard_format("Shell IDList Array") == Some(u32::from(format)) {
        return shell_id_list(selection);
    }
    core::ptr::null_mut()
}

/// IDataObject::GetData(format, *medium).
extern "system" fn data_get(
    p: *mut c_void,
    format: *const FormatEtc,
    medium: *mut StgMedium,
) -> HResult {
    if format.is_null() || medium.is_null() {
        return E_INVALIDARG;
    }
    put(
        medium,
        StgMedium { tymed: 0, handle: core::ptr::null_mut(), release: core::ptr::null_mut() },
    );
    // SAFETY: the caller's FORMATETC.
    let want = unsafe { format.read_unaligned() };
    if want.tymed & TYMED_HGLOBAL == 0 {
        return DV_E_TYMED;
    }
    let me = data(p);
    let block = block_for(&me.selection, want.format);
    if block.is_null() {
        unsupported(b"shell32.dll!IDataObject::GetData(format)", u64::from(want.format));
        return DV_E_FORMATETC;
    }
    put(medium, StgMedium { tymed: TYMED_HGLOBAL, handle: block, release: core::ptr::null_mut() });
    S_OK
}

extern "system" fn data_get_here(
    _p: *mut c_void,
    _format: *const FormatEtc,
    _medium: *mut StgMedium,
) -> HResult {
    unsupported(b"shell32.dll!IDataObject::GetDataHere", 0);
    E_NOTIMPL
}

/// IDataObject::QueryGetData(format): S_OK for a format the object
/// offers, S_FALSE for any other (Windows 11's answer, measured).
extern "system" fn data_query_get(_p: *mut c_void, format: *const FormatEtc) -> HResult {
    if format.is_null() {
        return E_INVALIDARG;
    }
    // SAFETY: the caller's FORMATETC.
    let want = unsafe { format.read_unaligned() };
    if want.tymed & TYMED_HGLOBAL == 0 {
        return DV_E_TYMED;
    }
    // S_FALSE for a format the object does not offer, as Windows 11
    // answers (measured); GetData of one is DV_E_FORMATETC.
    if formats().contains(&want.format) { S_OK } else { S_FALSE }
}

extern "system" fn data_canonical(
    _p: *mut c_void,
    _format: *const FormatEtc,
    out: *mut FormatEtc,
) -> HResult {
    if out.is_null() {
        return E_INVALIDARG;
    }
    // S_FALSE: the format given is already canonical.
    1
}

extern "system" fn data_set(
    _p: *mut c_void,
    _format: *const FormatEtc,
    _medium: *mut StgMedium,
    _release: i32,
) -> HResult {
    unsupported(b"shell32.dll!IDataObject::SetData", 0);
    E_NOTIMPL
}

/// IDataObject::EnumFormatEtc(direction, *IEnumFORMATETC): DATADIR_GET
/// only (a shell data object takes nothing).
extern "system" fn data_enum(p: *mut c_void, direction: u32, out: *mut *mut c_void) -> HResult {
    if out.is_null() {
        return E_INVALIDARG;
    }
    put(out, core::ptr::null_mut());
    if direction != 1 {
        unsupported(b"shell32.dll!IDataObject::EnumFormatEtc(SET)", u64::from(direction));
        return E_NOTIMPL;
    }
    let _ = data(p);
    let list: Vec<FormatEtc> = formats()
        .into_iter()
        .map(|format| FormatEtc {
            format,
            device: core::ptr::null_mut(),
            aspect: DVASPECT_CONTENT,
            index: -1,
            tymed: TYMED_HGLOBAL,
        })
        .collect();
    new_format_enum(list, out)
}

extern "system" fn data_advise(
    _p: *mut c_void,
    _format: *const FormatEtc,
    _flags: u32,
    _sink: *mut c_void,
    connection: *mut u32,
) -> HResult {
    put(connection, 0);
    OLE_E_ADVISENOTSUPPORTED
}
extern "system" fn data_unadvise(_p: *mut c_void, _connection: u32) -> HResult {
    OLE_E_ADVISENOTSUPPORTED
}
extern "system" fn data_enum_advise(_p: *mut c_void, out: *mut *mut c_void) -> HResult {
    put(out, core::ptr::null_mut());
    OLE_E_ADVISENOTSUPPORTED
}

static DATA_VTABLE: VTable<12> = VTable([
    data_qi as *const (),
    data_add_ref as *const (),
    data_release as *const (),
    data_get as *const (),
    data_get_here as *const (),
    data_query_get as *const (),
    data_canonical as *const (),
    data_set as *const (),
    data_enum as *const (),
    data_advise as *const (),
    data_unadvise as *const (),
    data_enum_advise as *const (),
]);

// ---- IEnumFORMATETC ---------------------------------------------------------

#[repr(C)]
struct FormatEnum {
    head: Head<1>,
    formats: Vec<FormatEtc>,
    at: usize,
}

const FORMAT_ENUM_IIDS: &[(Guid, usize)] = &[(IID_IENUMFORMATETC, 0)];

fn new_format_enum(formats: Vec<FormatEtc>, out: *mut *mut c_void) -> HResult {
    let e = boxed(FormatEnum {
        head: Head {
            vtables: [(&FORMAT_ENUM_VTABLE as *const VTable<7>).cast()],
            refs: AtomicU32::new(1),
        },
        formats,
        at: 0,
    });
    put(out, e.cast());
    if e.is_null() { E_OUTOFMEMORY } else { S_OK }
}

fn format_enum<'a>(p: *mut c_void) -> &'a mut FormatEnum {
    this::<FormatEnum>(p, 0)
}

extern "system" fn fe_qi(p: *mut c_void, riid: *const Guid, out: *mut *mut c_void) -> HResult {
    let me = format_enum(p);
    let base = (me as *mut FormatEnum).cast();
    query(
        base,
        &me.head.refs,
        FORMAT_ENUM_IIDS,
        riid,
        out,
        b"shell32.dll!IEnumFORMATETC(QueryInterface)",
    )
}
extern "system" fn fe_add_ref(p: *mut c_void) -> u32 {
    format_enum(p).head.refs.fetch_add(1, Ordering::Relaxed) + 1
}
extern "system" fn fe_release(p: *mut c_void) -> u32 {
    let me = format_enum(p);
    let left = me.head.refs.fetch_sub(1, Ordering::AcqRel) - 1;
    if left == 0 {
        free(me as *mut FormatEnum);
    }
    left
}
extern "system" fn fe_next(
    p: *mut c_void,
    count: u32,
    out: *mut FormatEtc,
    fetched: *mut u32,
) -> HResult {
    if out.is_null() || (count > 1 && fetched.is_null()) {
        return E_INVALIDARG;
    }
    let me = format_enum(p);
    let mut n = 0u32;
    while n < count && me.at < me.formats.len() {
        // SAFETY: the caller's array of `count` structures.
        unsafe { out.add(n as usize).write_unaligned(me.formats[me.at]) };
        n += 1;
        me.at += 1;
    }
    put(fetched, n);
    if n == count { S_OK } else { 1 }
}
extern "system" fn fe_skip(p: *mut c_void, count: u32) -> HResult {
    let me = format_enum(p);
    let left = me.formats.len() - me.at;
    me.at += (count as usize).min(left);
    if count as usize <= left { S_OK } else { 1 }
}
extern "system" fn fe_reset(p: *mut c_void) -> HResult {
    format_enum(p).at = 0;
    S_OK
}
extern "system" fn fe_clone(p: *mut c_void, out: *mut *mut c_void) -> HResult {
    if out.is_null() {
        return E_INVALIDARG;
    }
    let me = format_enum(p);
    let r = new_format_enum(me.formats.clone(), out);
    if r == S_OK {
        // SAFETY: the new enumerator.
        format_enum(unsafe { *out }).at = me.at;
    }
    r
}

static FORMAT_ENUM_VTABLE: VTable<7> = VTable([
    fe_qi as *const (),
    fe_add_ref as *const (),
    fe_release as *const (),
    fe_next as *const (),
    fe_skip as *const (),
    fe_reset as *const (),
    fe_clone as *const (),
]);

// ---- What GetUIObjectOf and BindToHandler hand out --------------------------

/// The UI object `riid` for `selection` (absolute item lists).
pub(crate) fn ui_object(
    selection: Vec<Vec<Item>>,
    riid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    put(out, core::ptr::null_mut());
    if selection.is_empty() {
        return E_INVALIDARG;
    }
    let want = iid(riid);
    if want == IID_ICONTEXTMENU {
        return menu_as(selection, riid, out);
    }
    if want == IID_IDATAOBJECT {
        return data_as(selection, riid, out);
    }
    unsupported(b"shell32.dll!IShellFolder::GetUIObjectOf", data1(&want));
    E_NOINTERFACE
}

/// The absolute lists of `count` children of `folder` (each a list
/// relative to it), for GetUIObjectOf.
pub(crate) fn selection_of(
    folder: &[Item],
    count: u32,
    lists: *const *const u8,
) -> Option<Vec<Vec<Item>>> {
    if count == 0 || lists.is_null() {
        return Some(alloc::vec![folder.to_vec()]);
    }
    let mut out = Vec::new();
    for i in 0..count as usize {
        // SAFETY: the caller's array of `count` lists.
        let list = unsafe { *lists.add(i) };
        let mut items = folder.to_vec();
        items.extend(items_of(list)?);
        out.push(items);
    }
    Some(out)
}

/// A list of one item, for a caller that wants the parent's own list.
pub(crate) fn one(items: &[Item]) -> Vec<Vec<Item>> {
    alloc::vec![items.to_vec()]
}
