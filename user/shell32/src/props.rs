//! Property stores over the shell namespace (ROADMAP EX; ARCHITECTURE
//! "The file explorer"): IShellItem2's own store
//! (IShellItem2::GetPropertyStore and its typed getters) and the store a
//! parsing name gives (SHGetPropertyStoreFromParsingName,
//! SHGetPropertyStoreFromIDList) -- two ways in to one read-only
//! IPropertyStore over what the namespace and the file system know about
//! an item.
//!
//! The keys, their types and the answers for a missing one are those
//! real Windows 11 gives (measured with a probe against its shell32 and
//! propsys; the full store there holds some sixty keys, of which gala
//! answers the ones it can know):
//!
//! - a file-system item: System.ItemNameDisplay, ItemName, FileName,
//!   ItemNameDisplayWithoutExtension, FileExtension, ItemType,
//!   ItemTypeText, Size (VT_EMPTY for a folder), FileAttributes,
//!   DateModified, DateCreated, DateAccessed, ItemDate, SFGAOFlags,
//!   IsFolder, ParsingName, ParsingPath, ItemPathDisplay,
//!   ItemFolderNameDisplay, ItemFolderPathDisplay and, for a folder,
//!   FolderNameDisplay;
//! - a virtual folder (This PC, the Recycle Bin, Linux): the name, the
//!   parsing name and path, SFGAOFlags, IsFolder, FolderNameDisplay --
//!   no size, attributes or times, as Windows' store has none;
//! - a deleted item adds System.Recycle.DeletedFrom (the directory it
//!   was deleted from) and System.Recycle.DateDeleted.
//!
//! What Windows answers and gala does not is the ledger's
//! (`shell32.dll!IPropertyStore::GetValue`, with the key's pid): a key
//! the store does not hold is S_OK with VT_EMPTY, which is also
//! Windows' answer for a key an item has no value for, so a caller
//! cannot tell the two apart -- the ledger line is what says which it
//! was. The store is read-only: SetValue and Commit are
//! STG_E_ACCESSDENIED, as Windows' GPS_DEFAULT store is.

use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::AtomicU32;

use shellns::{Guid, Item};

use super::namespace::{
    E_NOINTERFACE, E_NOTIMPL, E_POINTER, HResult, Head, SIGDN_DESKTOPABSOLUTEPARSING,
    SIGDN_NORMALDISPLAY, SIGDN_PARENTRELATIVEEDITING, SIGDN_PARENTRELATIVEPARSING, attributes_of,
    boxed, desktop_dir, find_one, free, iid, items_of, name_of, put, query, resolve, task_string,
    this, wstr,
};
use super::{E_FAIL, E_INVALIDARG, E_OUTOFMEMORY, S_OK, reached, unsupported};
use crate::link::VTable;

/// HRESULT_FROM_WIN32(ERROR_NOT_FOUND): a typed getter of a value the
/// store does not hold (measured on Windows 11).
const E_NOT_FOUND: HResult = 0x8007_0490u32 as i32;
/// TYPE_E_TYPEMISMATCH: a typed getter of another type's value.
const TYPE_E_TYPEMISMATCH: HResult = 0x8002_8ca0u32 as i32;
/// STG_E_ACCESSDENIED: the read-only store's SetValue and Commit.
const STG_E_ACCESSDENIED: HResult = 0x8003_0005u32 as i32;

const VT_EMPTY: u16 = 0;
const VT_BOOL: u16 = 11;
const VT_UI4: u16 = 19;
const VT_UI8: u16 = 21;
const VT_LPWSTR: u16 = 31;
const VT_FILETIME: u16 = 64;

pub(crate) const IID_IPROPERTYSTORE: Guid =
    shellns::guid(0x886d_8eeb, 0x8cf2, 0x4446, [0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99]);
pub(crate) const IID_ISHELLITEM2: Guid =
    shellns::guid(0x7e9f_b0d3, 0x919f, 0x4307, [0xab, 0x2e, 0x9b, 0x18, 0x60, 0x31, 0x0c, 0x93]);
/// BHID_PropertyStore: IShellItem::BindToHandler's store.
pub(crate) const BHID_PROPERTYSTORE: Guid =
    shellns::guid(0x0384_e1a4, 0x1523, 0x439c, [0xa4, 0xc8, 0xab, 0x91, 0x10, 0x52, 0xf5, 0x86]);
const IID_IPROPERTYSTORECAPABILITIES: Guid =
    shellns::guid(0xc8e2_d566, 0x186e, 0x4d49, [0xbf, 0x41, 0x69, 0x09, 0xea, 0xd5, 0x6a, 0xcc]);

/// A PROPERTYKEY: a format id and a property id within it.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PropertyKey {
    pub fmtid: Guid,
    pub pid: u32,
}

const fn key(fmtid: Guid, pid: u32) -> PropertyKey {
    PropertyKey { fmtid, pid }
}

/// FMTID_Storage: the file-system properties (System.ItemNameDisplay and
/// its neighbours).
const STORAGE: Guid =
    shellns::guid(0xb725_f130, 0x47ef, 0x101a, [0xa5, 0xf1, 0x02, 0x60, 0x8c, 0x9e, 0xeb, 0xac]);
/// FMTID_ShellDetails: System.ItemType, ParsingName, ParsingPath,
/// SFGAOFlags.
const DETAILS: Guid =
    shellns::guid(0x2863_6aa6, 0x953d, 0x11d2, [0xb5, 0xd6, 0x00, 0xc0, 0x4f, 0xd9, 0x18, 0xd0]);

const PKEY_ITEM_FOLDER_NAME_DISPLAY: PropertyKey = key(STORAGE, 2);
const PKEY_ITEM_TYPE_TEXT: PropertyKey = key(STORAGE, 4);
const PKEY_ITEM_NAME_DISPLAY: PropertyKey = key(STORAGE, 10);
const PKEY_SIZE: PropertyKey = key(STORAGE, 12);
const PKEY_FILE_ATTRIBUTES: PropertyKey = key(STORAGE, 13);
const PKEY_DATE_MODIFIED: PropertyKey = key(STORAGE, 14);
const PKEY_DATE_CREATED: PropertyKey = key(STORAGE, 15);
const PKEY_DATE_ACCESSED: PropertyKey = key(STORAGE, 16);
const PKEY_NAME_DISPLAY_WITHOUT_EXTENSION: PropertyKey = key(STORAGE, 24);
const PKEY_FOLDER_NAME_DISPLAY: PropertyKey = key(STORAGE, 25);
const PKEY_IS_FOLDER: PropertyKey = key(
    shellns::guid(0x0932_9b74, 0x40a3, 0x4c68, [0xbf, 0x07, 0xaf, 0x9a, 0x57, 0x2f, 0x60, 0x7c]),
    100,
);
const PKEY_ITEM_TYPE: PropertyKey = key(DETAILS, 11);
const PKEY_PARSING_NAME: PropertyKey = key(DETAILS, 24);
const PKEY_SFGAO_FLAGS: PropertyKey = key(DETAILS, 25);
const PKEY_PARSING_PATH: PropertyKey = key(DETAILS, 30);
const PKEY_ITEM_NAME: PropertyKey = key(
    shellns::guid(0x6b8d_a074, 0x3b5c, 0x43bc, [0x88, 0x6f, 0x0a, 0x2c, 0xdc, 0xe0, 0x0b, 0x6f]),
    100,
);
const PKEY_FILE_NAME: PropertyKey = key(
    shellns::guid(0x41cf_5ae0, 0xf75a, 0x4806, [0xbd, 0x87, 0x59, 0xc7, 0xd9, 0x24, 0x8e, 0xb9]),
    100,
);
const PKEY_FILE_EXTENSION: PropertyKey = key(
    shellns::guid(0xe4f1_0a3c, 0x49e6, 0x405d, [0x82, 0x88, 0xa2, 0x3b, 0xd4, 0xee, 0xaa, 0x6c]),
    100,
);
const PKEY_ITEM_DATE: PropertyKey = key(
    shellns::guid(0xf7db_74b4, 0x4287, 0x4103, [0xaf, 0xba, 0xf1, 0xb1, 0x3d, 0xcd, 0x75, 0xcf]),
    100,
);
const DISPLAY_INFO: Guid =
    shellns::guid(0xe3e0_584c, 0xb788, 0x4a5a, [0xbb, 0x20, 0x7f, 0x5a, 0x44, 0xc9, 0xac, 0xdd]);
const PKEY_ITEM_FOLDER_PATH_DISPLAY: PropertyKey = key(DISPLAY_INFO, 6);
const PKEY_ITEM_PATH_DISPLAY: PropertyKey = key(DISPLAY_INFO, 7);
const RECYCLE: Guid =
    shellns::guid(0x9b17_4b33, 0x40ff, 0x11d2, [0xa2, 0x7e, 0x00, 0xc0, 0x4f, 0xc3, 0x08, 0x71]);
const PKEY_RECYCLE_DELETED_FROM: PropertyKey = key(RECYCLE, 2);
const PKEY_RECYCLE_DATE_DELETED: PropertyKey = key(RECYCLE, 3);

/// GETPROPERTYSTOREFLAGS. The flags a parsing name's store answers for
/// are measured on Windows and kept by `shell32_test`: the ones below
/// have each their own answer, a flag outside GPS_MASK_VALID is
/// E_INVALIDARG, and every other flag of the mask gives the same
/// read-only store GPS_DEFAULT does.
const GPS_DEFAULT: u32 = 0;
/// A property handler's store: the file format's business, nothing gala
/// has (E_FAIL for a file, E_NOINTERFACE for a folder, as on Windows).
const GPS_HANDLERPROPERTIESONLY: u32 = 0x1;
/// A writable store, which is the handler's as well.
const GPS_READWRITE: u32 = 0x2;
/// An empty writable store of its own, which gala has not got.
const GPS_TEMPORARY: u32 = 0x4;
/// The shell's extrinsic store (E_FAIL for a file and for a folder).
const GPS_EXTRINSICPROPERTIESONLY: u32 = 0x400;
/// An empty read-only store of its own, which gala has not got.
const GPS_VOLATILEPROPERTIESONLY: u32 = 0x1000;
/// Every flag the pinned build takes; anything else is E_INVALIDARG.
const GPS_MASK_VALID: u32 = 0x1fff;

// ---- The values -------------------------------------------------------------

/// One property's value, in the form the store hands out.
#[derive(Clone)]
pub(crate) enum Value {
    Empty,
    Str(Vec<u16>),
    U32(u32),
    U64(u64),
    /// A FILETIME (100 ns since 1601), as VT_FILETIME.
    Time(u64),
    Bool(bool),
}

impl Value {
    fn vt(&self) -> u16 {
        match self {
            Value::Empty => VT_EMPTY,
            Value::Str(_) => VT_LPWSTR,
            Value::U32(_) => VT_UI4,
            Value::U64(_) => VT_UI8,
            Value::Time(_) => VT_FILETIME,
            Value::Bool(_) => VT_BOOL,
        }
    }
}

/// A PROPVARIANT, as x64 and x86 lay it out (vt, three reserved words,
/// then one pointer-pair of value).
#[repr(C)]
pub struct PropVariant {
    vt: u16,
    reserved: [u16; 3],
    value: [usize; 2],
}

/// `v` in a PROPVARIANT's value words.
fn words(v: u64) -> [usize; 2] {
    #[cfg(target_pointer_width = "64")]
    {
        [v as usize, 0]
    }
    #[cfg(target_pointer_width = "32")]
    {
        [(v & 0xffff_ffff) as usize, (v >> 32) as usize]
    }
}

/// `value` as a fresh PROPVARIANT the caller owns (a string of its own,
/// freed by PropVariantClear). None when out of memory.
fn variant(value: &Value) -> Option<PropVariant> {
    let words = match value {
        Value::Empty => [0, 0],
        Value::Str(s) => {
            let p = task_string(s);
            if p.is_null() {
                return None;
            }
            [p as usize, 0]
        }
        Value::U32(v) => words(u64::from(*v)),
        Value::U64(v) | Value::Time(v) => words(*v),
        // VARIANT_BOOL: -1 true, 0 false.
        Value::Bool(b) => words(u64::from(u16::from(*b).wrapping_neg())),
    };
    Some(PropVariant { vt: value.vt(), reserved: [0; 3], value: words })
}

/// The name without its extension, and the extension with its dot.
fn split_extension(name: &[u16]) -> (&[u16], &[u16]) {
    match name.iter().rposition(|&c| c == u16::from(b'.')) {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, &[]),
    }
}

/// FindData's pairs of words (a FILETIME, a size) as one number.
fn qword(low: u32, high: u32) -> u64 {
    u64::from(low) | u64::from(high) << 32
}

/// The properties of `items`, in the order the store lists them.
pub(crate) fn properties(items: &[Item]) -> Vec<(PropertyKey, Value)> {
    let mut out: Vec<(PropertyKey, Value)> = Vec::new();
    let mut add = |k: PropertyKey, v: Value| out.push((k, v));
    let desktop = desktop_dir();
    let name = |sigdn: u32| name_of(items, sigdn).unwrap_or_default();
    let in_folder = name(SIGDN_PARENTRELATIVEPARSING);
    let editing = name(SIGDN_PARENTRELATIVEEDITING);
    let path = shellns::fs_path(items, &desktop);
    let folder = items.last().is_none_or(Item::is_folder);
    let (stem, extension) = split_extension(&in_folder);

    // The editing name, not the display name: they part for a deleted
    // item, whose System.ItemNameDisplay is the base name it had and
    // whose display name is the path it came from (measured).
    add(PKEY_ITEM_NAME_DISPLAY, Value::Str(editing.clone()));
    add(PKEY_ITEM_NAME, Value::Str(in_folder.clone()));
    add(PKEY_NAME_DISPLAY_WITHOUT_EXTENSION, Value::Str(stem.to_vec()));
    add(PKEY_PARSING_NAME, Value::Str(in_folder.clone()));
    add(PKEY_PARSING_PATH, Value::Str(name(SIGDN_DESKTOPABSOLUTEPARSING)));
    add(PKEY_SFGAO_FLAGS, Value::U32(attributes_of(items)));
    add(PKEY_IS_FOLDER, Value::Bool(folder));
    if folder {
        add(PKEY_FOLDER_NAME_DISPLAY, Value::Str(editing.clone()));
    }
    // The parent's name and path (the desktop's own children have the
    // Desktop directory above them).
    let above = &items[..items.len().saturating_sub(1)];
    if !items.is_empty() {
        add(
            PKEY_ITEM_FOLDER_NAME_DISPLAY,
            Value::Str(name_of(above, SIGDN_NORMALDISPLAY).unwrap_or_default()),
        );
    }
    let Some(path) = path else {
        // A virtual folder: Windows' store holds no file-system
        // properties for one, and neither does gala's.
        return out;
    };
    add(PKEY_ITEM_PATH_DISPLAY, Value::Str(path.clone()));
    // The parent's own path, which a drive's parent (This PC) has not
    // got: an item whose folder is a virtual one holds no
    // System.ItemFolderPathDisplay rather than an empty one (measured,
    // `shell32_test`).
    if let Some(parent) = shellns::fs_path(above, &desktop) {
        add(PKEY_ITEM_FOLDER_PATH_DISPLAY, Value::Str(parent));
    }
    add(PKEY_FILE_NAME, Value::Str(editing));
    add(PKEY_FILE_EXTENSION, Value::Str(extension.to_vec()));
    // System.ItemType is the extension, or "Directory" for a folder; a
    // drive has neither and holds no value for it (measured).
    if !matches!(items.last(), Some(Item::Drive(_))) {
        add(PKEY_ITEM_TYPE, Value::Str(crate::fileinfo::item_type(&path, folder)));
    }
    add(PKEY_ITEM_TYPE_TEXT, Value::Str(crate::fileinfo::type_name(&path, folder)));
    let found = find_one(&path).ok();
    if let Some(found) = &found {
        let size = qword(found.size_low, found.size_high);
        add(PKEY_SIZE, if folder { Value::Empty } else { Value::U64(size) });
        add(PKEY_FILE_ATTRIBUTES, Value::U32(found.attributes));
        let modified = qword(found.times[4], found.times[5]);
        add(PKEY_DATE_MODIFIED, Value::Time(modified));
        add(PKEY_DATE_CREATED, Value::Time(qword(found.times[0], found.times[1])));
        add(PKEY_DATE_ACCESSED, Value::Time(qword(found.times[2], found.times[3])));
        add(PKEY_ITEM_DATE, Value::Time(modified));
    }
    if let Some(Item::Recycled { origin, .. }) = items.last() {
        add(PKEY_RECYCLE_DELETED_FROM, Value::Str(shellns::parent_path(origin).to_vec()));
        // When the item was deleted: the store file's write time, which
        // is when SHFileOperationW moved it there.
        if let Some(found) = &found {
            add(PKEY_RECYCLE_DATE_DELETED, Value::Time(qword(found.times[4], found.times[5])));
        }
    }
    out
}

// ---- IPropertyStore ---------------------------------------------------------

#[repr(C)]
struct Store {
    head: Head<1>,
    props: Vec<(PropertyKey, Value)>,
}

const STORE_IIDS: &[(Guid, usize)] = &[(IID_IPROPERTYSTORE, 0)];

fn store<'a>(p: *mut c_void) -> &'a mut Store {
    this::<Store>(p, 0)
}

/// A new read-only store of `items`' properties, as interface `riid`.
pub(crate) fn store_as(items: &[Item], riid: *const Guid, out: *mut *mut c_void) -> HResult {
    put(out, core::ptr::null_mut());
    let s = boxed(Store {
        head: Head {
            vtables: [(&STORE_VTABLE as *const VTable<8>).cast()],
            refs: AtomicU32::new(1),
        },
        props: properties(items),
    });
    if s.is_null() {
        return E_OUTOFMEMORY;
    }
    // SAFETY: the new object.
    let me = unsafe { &mut *s };
    let r = query(
        s.cast(),
        &me.head.refs,
        STORE_IIDS,
        riid,
        out,
        b"shell32.dll!IPropertyStore(QueryInterface)",
    );
    store_release(s.cast());
    r
}

/// The store of `items` for the GETPROPERTYSTOREFLAGS `flags` (anything
/// but the read-only default is recorded and answered with it).
pub(crate) fn store_with_flags(
    items: &[Item],
    flags: u32,
    riid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    if flags != GPS_DEFAULT {
        unsupported(b"shell32.dll!IShellItem2::GetPropertyStore(flags)", u64::from(flags));
    }
    store_as(items, riid, out)
}

extern "system" fn store_qi(p: *mut c_void, riid: *const Guid, out: *mut *mut c_void) -> HResult {
    let me = store(p);
    let base = (me as *mut Store).cast();
    if iid(riid) == IID_IPROPERTYSTORECAPABILITIES {
        // The store cannot be written: Windows' own read-only store
        // refuses this interface too.
        put(out, core::ptr::null_mut());
        return E_NOINTERFACE;
    }
    query(base, &me.head.refs, STORE_IIDS, riid, out, b"shell32.dll!IPropertyStore(QueryInterface)")
}
extern "system" fn store_add_ref(p: *mut c_void) -> u32 {
    store(p).head.refs.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1
}
extern "system" fn store_release(p: *mut c_void) -> u32 {
    let me = store(p);
    let left = me.head.refs.fetch_sub(1, core::sync::atomic::Ordering::AcqRel) - 1;
    if left == 0 {
        free(me as *mut Store);
    }
    left
}
/// IPropertyStore::GetCount(*count).
extern "system" fn store_count(p: *mut c_void, out: *mut u32) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, store(p).props.len() as u32);
    S_OK
}
/// IPropertyStore::GetAt(index, *key).
extern "system" fn store_at(p: *mut c_void, index: u32, out: *mut PropertyKey) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    match store(p).props.get(index as usize) {
        Some((k, _)) => {
            put(out, *k);
            S_OK
        }
        // Past the last one is E_FAIL, not E_INVALIDARG: measured on
        // Windows and kept by `shell32_test`.
        None => E_FAIL,
    }
}
/// IPropertyStore::GetValue(key, *value): VT_EMPTY and S_OK for a key
/// the store does not hold, as Windows answers for a key an item has no
/// value for (the ledger says when it was gala that did not know it).
extern "system" fn store_value(
    p: *mut c_void,
    k: *const PropertyKey,
    out: *mut PropVariant,
) -> HResult {
    if out.is_null() || k.is_null() {
        return E_POINTER;
    }
    put(out, PropVariant { vt: VT_EMPTY, reserved: [0; 3], value: [0, 0] });
    // SAFETY: the caller's key.
    let want = unsafe { k.read_unaligned() };
    let Some(value) = value_of(store(p), &want) else {
        unsupported(b"shell32.dll!IPropertyStore::GetValue", u64::from(want.pid));
        return S_OK;
    };
    match variant(&value) {
        Some(v) => {
            put(out, v);
            S_OK
        }
        None => E_OUTOFMEMORY,
    }
}
extern "system" fn store_set(
    _p: *mut c_void,
    k: *const PropertyKey,
    _v: *const PropVariant,
) -> HResult {
    let pid = if k.is_null() {
        0
    } else {
        // SAFETY: the caller's key.
        unsafe { k.read_unaligned() }.pid
    };
    unsupported(b"shell32.dll!IPropertyStore::SetValue", u64::from(pid));
    STG_E_ACCESSDENIED
}
extern "system" fn store_commit(_p: *mut c_void) -> HResult {
    unsupported(b"shell32.dll!IPropertyStore::Commit", 0);
    STG_E_ACCESSDENIED
}

static STORE_VTABLE: VTable<8> = VTable([
    store_qi as *const (),
    store_add_ref as *const (),
    store_release as *const (),
    store_count as *const (),
    store_at as *const (),
    store_value as *const (),
    store_set as *const (),
    store_commit as *const (),
]);

fn value_of(s: &Store, want: &PropertyKey) -> Option<Value> {
    s.props.iter().find(|(k, _)| k == want).map(|(_, v)| v.clone())
}

// ---- IShellItem2's typed getters --------------------------------------------

/// The value of `key` for `items`, for one of IShellItem2's typed
/// getters: None when the store does not hold it (ERROR_NOT_FOUND), and
/// `Value::Empty` for a key it holds without a value (which Windows also
/// answers ERROR_NOT_FOUND for).
fn typed(items: &[Item], key: *const PropertyKey) -> Option<Value> {
    if key.is_null() {
        return None;
    }
    // SAFETY: the caller's key.
    let want = unsafe { key.read_unaligned() };
    let found = properties(items).into_iter().find(|(k, _)| *k == want).map(|(_, v)| v);
    match found {
        None => {
            unsupported(b"shell32.dll!IShellItem2::GetProperty", u64::from(want.pid));
            None
        }
        Some(Value::Empty) => None,
        v => v,
    }
}

/// IShellItem2::GetProperty(key, *value): every key answers, VT_EMPTY
/// for one the item has no value for.
pub(crate) fn item_property(
    items: &[Item],
    key: *const PropertyKey,
    out: *mut PropVariant,
) -> HResult {
    if out.is_null() || key.is_null() {
        return E_POINTER;
    }
    let empty = PropVariant { vt: VT_EMPTY, reserved: [0; 3], value: [0, 0] };
    put(out, empty);
    match typed(items, key) {
        None => S_OK,
        Some(v) => match variant(&v) {
            Some(v) => {
                put(out, v);
                S_OK
            }
            None => E_OUTOFMEMORY,
        },
    }
}

/// IShellItem2::GetString: the value as text. A number is written out in
/// decimal, as Windows' own store does for System.FileAttributes.
pub(crate) fn item_string(items: &[Item], key: *const PropertyKey, out: *mut *mut u16) -> HResult {
    if out.is_null() {
        return E_POINTER;
    }
    put(out, core::ptr::null_mut());
    let Some(value) = typed(items, key) else { return E_NOT_FOUND };
    let text = match value {
        Value::Str(s) => s,
        Value::U32(v) => decimal(u64::from(v)),
        Value::U64(v) | Value::Time(v) => decimal(v),
        Value::Bool(b) => decimal(u64::from(u8::from(b))),
        Value::Empty => return E_NOT_FOUND,
    };
    let s = task_string(&text);
    put(out, s);
    if s.is_null() { E_OUTOFMEMORY } else { S_OK }
}

fn decimal(mut v: u64) -> Vec<u16> {
    let mut digits = Vec::new();
    loop {
        digits.push(u16::from(b'0') + (v % 10) as u16);
        v /= 10;
        if v == 0 {
            break;
        }
    }
    digits.reverse();
    digits
}

/// IShellItem2::GetUInt32, GetInt32, GetUInt64, GetFileTime and GetBool:
/// the value when it is of that kind, TYPE_E_TYPEMISMATCH when it is of
/// another.
pub(crate) fn item_number(items: &[Item], key: *const PropertyKey) -> Result<u64, HResult> {
    match typed(items, key) {
        None => Err(E_NOT_FOUND),
        Some(Value::U32(v)) => Ok(u64::from(v)),
        Some(Value::U64(v) | Value::Time(v)) => Ok(v),
        Some(Value::Bool(b)) => Ok(u64::from(u8::from(b))),
        Some(_) => Err(TYPE_E_TYPEMISMATCH),
    }
}

// ---- The exported functions -------------------------------------------------

/// SHGetPropertyStoreFromParsingName(name, bc, flags, riid, *out).
#[unsafe(no_mangle)]
pub extern "system" fn SHGetPropertyStoreFromParsingName(
    name: *const u16,
    _bc: *mut c_void,
    flags: u32,
    riid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() {
        return E_INVALIDARG;
    }
    put(out, core::ptr::null_mut());
    if name.is_null() {
        return E_INVALIDARG;
    }
    // Recorded with its flags, so that a program which stops after this
    // call leaves behind what it asked for.
    reached(b"shell32.dll!SHGetPropertyStoreFromParsingName(flags)", u64::from(flags));
    if flags & !GPS_MASK_VALID != 0 {
        return E_INVALIDARG;
    }
    let items = match resolve(wstr(name)) {
        Ok(items) => items,
        Err(e) => return e,
    };
    if flags & (GPS_HANDLERPROPERTIESONLY | GPS_READWRITE) != 0 {
        let folder = items.last().is_none_or(Item::is_folder);
        return if folder { E_NOINTERFACE } else { E_FAIL };
    }
    if flags & GPS_EXTRINSICPROPERTIESONLY != 0 {
        return E_FAIL;
    }
    if flags & (GPS_TEMPORARY | GPS_VOLATILEPROPERTIESONLY) != 0 {
        unsupported(
            b"shell32.dll!SHGetPropertyStoreFromParsingName(store of its own)",
            u64::from(flags),
        );
        return E_NOTIMPL;
    }
    store_as(&items, riid, out)
}

/// SHGetPropertyStoreFromIDList(list, flags, riid, *out).
#[unsafe(no_mangle)]
pub extern "system" fn SHGetPropertyStoreFromIDList(
    list: *const u8,
    flags: u32,
    riid: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    if out.is_null() {
        return E_INVALIDARG;
    }
    put(out, core::ptr::null_mut());
    match items_of(list) {
        Some(items) if !list.is_null() => store_with_flags(&items, flags, riid, out),
        _ => E_INVALIDARG,
    }
}
