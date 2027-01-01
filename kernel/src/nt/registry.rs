//! The configuration manager: an in-memory registry under `\Registry`.
//!
//! Keys form one tree (`\REGISTRY`, with `MACHINE` and `USER` below it),
//! kept in an arena under one lock. A key object (an open handle) names a
//! node by index; a deleted key stays in the arena, marked deleted, while
//! key objects refer to it (they then get STATUS_KEY_DELETED) and is freed
//! with the last one. Lookups are case-insensitive and case-preserving, as
//! on Windows; subkeys are kept in name order (case-insensitive), the order
//! enumeration returns, and values in the order they were first set.
//!
//! The tree starts from `registry.seed` (the keys real programs read). It
//! lives in memory; with the boot option `persist` its changes are kept
//! across boots (D3, nt::reglog), volatile keys excepted, and a volatile
//! key's children must be volatile. There are no symbolic link keys (the
//! seed has `CurrentControlSet` itself). While a change notification is
//! armed (nt::regnotify) every change is noted with the key it touched and
//! that key's ancestors (`Change`), and `with` hands the notes to
//! regnotify once the registry is released. The 32-bit view (WOW64) is a
//! choice of name, made per open or create (nt::regview). See
//! docs/ARCHITECTURE.md, "Registry".

use alloc::vec::Vec;

use super::object::{GenericMapping, READ_CONTROL, STANDARD_RIGHTS_REQUIRED};
use super::reglog::RegOp;
use super::status::NtStatus;
use crate::mm::heap::{AllocError, TryVec};
use crate::sync::IrqMutex;

pub const KEY_QUERY_VALUE: u32 = 0x0001;
pub const KEY_SET_VALUE: u32 = 0x0002;
pub const KEY_CREATE_SUB_KEY: u32 = 0x0004;
pub const KEY_ENUMERATE_SUB_KEYS: u32 = 0x0008;
pub const KEY_NOTIFY: u32 = 0x0010;
pub const KEY_CREATE_LINK: u32 = 0x0020;
/// KEY_WOW64_64KEY | KEY_WOW64_32KEY: views (nt::regview), not rights.
pub const KEY_WOW64_RES: u32 = 0x0300;
pub const KEY_ALL_ACCESS: u32 = STANDARD_RIGHTS_REQUIRED | 0x3f;

/// KEY_READ / KEY_WRITE / KEY_EXECUTE / KEY_ALL_ACCESS (winnt.h).
pub const KEY_MAPPING: GenericMapping = GenericMapping {
    read: READ_CONTROL | KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS | KEY_NOTIFY,
    write: READ_CONTROL | KEY_SET_VALUE | KEY_CREATE_SUB_KEY,
    execute: READ_CONTROL | KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS | KEY_NOTIFY,
    all: KEY_ALL_ACCESS,
};

/// STATUS_KEY_DELETED: the key was deleted while open.
pub const KEY_DELETED: NtStatus = NtStatus(0xc000_017c);
/// STATUS_CANNOT_DELETE: a key with subkeys, or a hive root.
pub const CANNOT_DELETE: NtStatus = NtStatus(0xc000_0121);
/// STATUS_CHILD_MUST_BE_VOLATILE.
pub const CHILD_MUST_BE_VOLATILE: NtStatus = NtStatus(0xc000_0181);

/// REG_NOTIFY_CHANGE_* (winnt.h): what a change is, for the
/// notifications that watch for it (nt::regnotify).
pub const REG_NOTIFY_CHANGE_NAME: u32 = 0x1;
pub const REG_NOTIFY_CHANGE_ATTRIBUTES: u32 = 0x2;
pub const REG_NOTIFY_CHANGE_LAST_SET: u32 = 0x4;
pub const REG_NOTIFY_CHANGE_SECURITY: u32 = 0x8;

/// REG_OPTION_VOLATILE (CreateOptions of NtCreateKey).
pub const REG_OPTION_VOLATILE: u32 = 1;
/// REG_CREATED_NEW_KEY / REG_OPENED_EXISTING_KEY (NtCreateKey's Disposition).
pub const REG_CREATED_NEW_KEY: u32 = 1;
pub const REG_OPENED_EXISTING_KEY: u32 = 2;

/// Longest key name component and value name, in characters (Windows'
/// documented limits).
const MAX_KEY_NAME: usize = 255;
const MAX_VALUE_NAME: usize = 16_383;

const BACKSLASH: u16 = b'\\' as u16;

/// A key's index in the arena.
pub type KeyId = usize;

/// The root, `\REGISTRY`.
pub const ROOT: KeyId = 0;

/// A key on the way down to another: its name and stored descriptor.
pub type ChainLink = (Vec<u16>, Option<Vec<u8>>);

pub struct Value {
    pub name: Vec<u16>,
    pub kind: u32,
    pub data: Vec<u8>,
}

struct Node {
    name: Vec<u16>,
    parent: KeyId,
    /// In name order (case-insensitive).
    children: Vec<KeyId>,
    values: Vec<Value>,
    class: Vec<u16>,
    /// LastWriteTime (100 ns units since 1601).
    last_write: u64,
    volatile: bool,
    deleted: bool,
    /// Key objects referring to this node.
    opens: usize,
    /// Its security descriptor (self-relative; nt::security), if assigned.
    security: Option<Vec<u8>>,
    /// Made by the boot (the seed, the boot's own keys).
    boot: bool,
    /// Made or changed since boot, or by the change log (`snapshot`).
    dirty: bool,
}

/// One change, for the notifications (nt::regnotify): the key it touched,
/// then that key's ancestors up to the root (a watch on the key sees it;
/// one on an ancestor only if it watches the subtree), what it was
/// (REG_NOTIFY_CHANGE_*), and whether it was that key's deletion (its own
/// watch then ends with STATUS_NOTIFY_CLEANUP).
#[derive(Debug, PartialEq, Eq)]
pub struct Change {
    pub chain: Vec<KeyId>,
    pub bits: u32,
    pub deleted: bool,
}

/// The registry tree.
pub struct Registry {
    nodes: Vec<Option<Node>>,
    /// Slots of `nodes` that hold no key, for the next one to take.
    /// Placing a key must not look through the table for a hole: a mount
    /// replays a registry's keys one after another (42956 of them for an
    /// installed Office), and a scan for each made that replay quadratic
    /// -- the hang watchdog reported a CPU inside one taking no timer
    /// interrupt for 5 s.
    free: Vec<KeyId>,
    /// A freed slot that `free` had no room for (no memory). The next key
    /// that finds `free` empty looks the holes up once, so that the table
    /// does not grow past them for the rest of the boot.
    free_lost: bool,
    /// Changes are recorded (nt::reglog) while this is on.
    pub recording: bool,
    /// The boot's own keys are made (`mark_boot_done`): from here the
    /// keys made, changed or deleted are noted as such (`Node::boot`,
    /// `Node::dirty`, the tombstones) with or without a change log, so a
    /// kernel handover can carry what the next kernel's boot would not
    /// make again (`carry_each`).
    tracking: bool,
    replaying: bool,
    ops: Vec<RegOp>,
    ops_lost: bool,
    /// Full names of boot keys deleted (or renamed) since boot.
    tombstones: Vec<Vec<u16>>,
    /// Changes are noted for the notifications while this is on
    /// (nt::regnotify: some watch exists).
    pub noting: bool,
    changes: Vec<Change>,
    /// A change could not be noted (no memory): every watch must hear of
    /// something.
    changes_lost: bool,
}

/// What the registry holds on the kernel heap (`Registry::heap_use`),
/// from its structures' capacities (allocator rounding not counted).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeapUse {
    /// Everything: keys, names, values, descriptors, records not yet
    /// written, notifications.
    pub bytes: usize,
    /// Of `bytes`, the values' data.
    pub data: usize,
    pub keys: usize,
    pub values: usize,
}

impl Registry {
    /// What it holds on the kernel heap (statistics: the end-of-run
    /// `heap by owner` line, the state dump, low-memory warnings).
    pub fn heap_use(&self) -> HeapUse {
        use core::mem::size_of;
        let mut u = HeapUse {
            bytes: self.nodes.capacity() * size_of::<Option<Node>>()
                + self.free.capacity() * size_of::<KeyId>(),
            ..HeapUse::default()
        };
        for n in self.nodes.iter().flatten() {
            u.keys += 1;
            u.values += n.values.len();
            u.bytes += 2 * (n.name.capacity() + n.class.capacity());
            u.bytes += n.children.capacity() * size_of::<KeyId>();
            u.bytes += n.values.capacity() * size_of::<Value>();
            u.bytes += n.security.as_ref().map_or(0, Vec::capacity);
            for v in &n.values {
                u.bytes += 2 * v.name.capacity() + v.data.capacity();
                u.data += v.data.capacity();
            }
        }
        u.bytes += self.tombstones.iter().map(|t| 2 * t.capacity()).sum::<usize>();
        u.bytes += self.ops.capacity() * size_of::<RegOp>();
        u.bytes +=
            self.changes.iter().map(|c| c.chain.capacity() * size_of::<KeyId>()).sum::<usize>();
        u
    }
}

/// The registry's heap use, or None while its lock is held (the state
/// dump must not wait).
pub fn try_heap_use() -> Option<HeapUse> {
    REGISTRY.try_lock().map(|r| r.as_ref().map(Registry::heap_use).unwrap_or_default())
}

fn upcase(c: u16) -> u16 {
    // TODO: the full Unicode upcase table, as the configuration manager uses.
    if (u16::from(b'a')..=u16::from(b'z')).contains(&c) { c - 32 } else { c }
}

/// Compares names as the registry does (case-insensitively).
fn compare(a: &[u16], b: &[u16]) -> core::cmp::Ordering {
    a.iter().map(|&c| upcase(c)).cmp(b.iter().map(|&c| upcase(c)))
}

fn same(a: &[u16], b: &[u16]) -> bool {
    compare(a, b).is_eq()
}

fn copy(s: &[u16]) -> Result<Vec<u16>, AllocError> {
    let mut v = Vec::new();
    v.try_reserve_exact(s.len()).map_err(|_| AllocError)?;
    v.try_extend_from_slice(s)?;
    Ok(v)
}

fn copy_bytes(s: &[u8]) -> Option<Vec<u8>> {
    let mut v = Vec::new();
    v.try_extend_from_slice(s).ok()?;
    Some(v)
}

fn nomem(_: AllocError) -> NtStatus {
    NtStatus::NO_MEMORY
}

impl Registry {
    /// A tree with only `\REGISTRY`, `\REGISTRY\MACHINE` and `\REGISTRY\USER`.
    pub fn new() -> Result<Registry, AllocError> {
        let mut r = Registry {
            nodes: Vec::new(),
            free: Vec::new(),
            free_lost: false,
            recording: false,
            tracking: false,
            replaying: false,
            ops: Vec::new(),
            ops_lost: false,
            tombstones: Vec::new(),
            noting: false,
            changes: Vec::new(),
            changes_lost: false,
        };
        r.nodes.try_push(Some(Node {
            name: copy(&wide::<8>("REGISTRY"))?,
            parent: ROOT,
            children: Vec::new(),
            values: Vec::new(),
            class: Vec::new(),
            last_write: 0,
            volatile: false,
            deleted: false,
            opens: 1, // never freed
            security: None,
            boot: true,
            dirty: false,
        }))?;
        for name in ["MACHINE", "USER"] {
            let w = wide::<8>(name);
            r.create_child(ROOT, &w[..name.len()], false, &[], 0).map_err(|_| AllocError)?;
        }
        Ok(r)
    }

    /// A key's security descriptor (None: none assigned) and parent.
    pub fn security(&self, id: KeyId) -> Result<(Option<&[u8]>, KeyId), NtStatus> {
        let n = self.node(id)?;
        Ok((n.security.as_deref(), n.parent))
    }

    /// The keys from the root down to `id` (`id` last): each one's name
    /// and stored descriptor (copied), what `security_calls` folds into
    /// the descriptor of a key that has none of its own.
    pub fn security_chain(&self, id: KeyId) -> Result<Vec<ChainLink>, NtStatus> {
        let mut chain = Vec::new();
        let mut at = id;
        loop {
            let n = self.node(at)?;
            let mut name = Vec::new();
            name.try_extend_from_slice(&n.name).map_err(nomem)?;
            let stored = match n.security.as_deref() {
                Some(b) => Some(copy_bytes(b).ok_or(NtStatus::NO_MEMORY)?),
                None => None,
            };
            chain.try_push((name, stored)).map_err(nomem)?;
            if at == ROOT {
                break;
            }
            at = n.parent;
        }
        chain.reverse();
        Ok(chain)
    }

    pub fn set_security(&mut self, id: KeyId, sd: Vec<u8>) -> Result<(), NtStatus> {
        self.node_mut(id)?.security = Some(sd);
        // The descriptor is one of the key's attributes too
        // (RegNotifyChangeKeyValue's documentation of
        // REG_NOTIFY_CHANGE_ATTRIBUTES).
        self.note(id, REG_NOTIFY_CHANGE_SECURITY | REG_NOTIFY_CHANGE_ATTRIBUTES);
        self.record(id, |key, n| {
            let descriptor = copy_bytes(n.security.as_deref().unwrap_or(&[]))?;
            Some(RegOp::SetSecurity { key, descriptor })
        });
        Ok(())
    }

    fn node(&self, id: KeyId) -> Result<&Node, NtStatus> {
        match self.nodes.get(id) {
            Some(Some(n)) if !n.deleted => Ok(n),
            Some(Some(_)) => Err(KEY_DELETED),
            _ => Err(NtStatus::INVALID_HANDLE),
        }
    }

    fn node_mut(&mut self, id: KeyId) -> Result<&mut Node, NtStatus> {
        match self.nodes.get_mut(id) {
            Some(Some(n)) if !n.deleted => Ok(n),
            Some(Some(_)) => Err(KEY_DELETED),
            _ => Err(NtStatus::INVALID_HANDLE),
        }
    }

    /// The child of `parent` called `name`.
    fn child(&self, parent: KeyId, name: &[u16]) -> Result<Option<KeyId>, NtStatus> {
        let node = self.node(parent)?;
        let found = node.children.binary_search_by(|&c| match &self.nodes[c] {
            Some(n) => compare(&n.name, name),
            None => core::cmp::Ordering::Less,
        });
        Ok(found.ok().map(|i| node.children[i]))
    }

    /// Splits `path` into its components; an empty component (`a\\b`) or one
    /// over 255 characters is invalid.
    fn components(path: &[u16]) -> impl Iterator<Item = Result<&[u16], NtStatus>> {
        let trimmed = match path.last() {
            Some(&BACKSLASH) => &path[..path.len() - 1],
            _ => path,
        };
        let empty = trimmed.is_empty();
        trimmed.split(|&c| c == BACKSLASH).filter(move |_| !empty).map(|c| {
            if c.is_empty() || c.len() > MAX_KEY_NAME {
                Err(NtStatus::OBJECT_NAME_INVALID)
            } else {
                Ok(c)
            }
        })
    }

    /// The key `path` names below `start` (an empty path is `start`).
    pub fn lookup(&self, start: KeyId, path: &[u16]) -> Result<KeyId, NtStatus> {
        self.node(start)?;
        let mut at = start;
        for component in Self::components(path) {
            at = self.child(at, component?)?.ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
        }
        Ok(at)
    }

    /// Resolves an absolute name (`\Registry\...`) to (start, rest): the
    /// first component must be `REGISTRY`.
    pub fn absolute(path: &[u16]) -> Result<&[u16], NtStatus> {
        let Some((&BACKSLASH, rest)) = path.split_first() else {
            return Err(NtStatus::OBJECT_PATH_SYNTAX_BAD);
        };
        let end = rest.iter().position(|&c| c == BACKSLASH).unwrap_or(rest.len());
        if !same(&rest[..end], &wide::<8>("REGISTRY")[..8]) {
            return Err(NtStatus::OBJECT_PATH_NOT_FOUND);
        }
        Ok(rest.get(end + 1..).unwrap_or(&[]))
    }

    /// A slot of `nodes` holding no key, if there is one. O(1), except
    /// the once after a freed slot was lost for want of memory.
    fn take_free(&mut self) -> Option<KeyId> {
        if let Some(slot) = self.free.pop() {
            return Some(slot);
        }
        if !self.free_lost {
            return None;
        }
        // The holes a `free` that could not grow dropped: found by the
        // scan this list exists to avoid, once, and kept from here on.
        self.free_lost = false;
        for slot in (0..self.nodes.len()).rev() {
            if self.nodes[slot].is_none() {
                self.remember_free(slot);
                if self.free_lost {
                    break;
                }
            }
        }
        self.free.pop()
    }

    /// `slot` of `nodes` holds no key any more and the next one may take
    /// it. Nothing is lost if the list cannot grow: `free_lost` has the
    /// next key look for it.
    fn remember_free(&mut self, slot: KeyId) {
        if self.free.try_push(slot).is_err() {
            self.free_lost = true;
        }
    }

    fn create_child(
        &mut self,
        parent: KeyId,
        name: &[u16],
        volatile: bool,
        class: &[u16],
        now: u64,
    ) -> Result<KeyId, NtStatus> {
        let parent_volatile = self.node(parent)?.volatile;
        if parent_volatile && !volatile {
            return Err(CHILD_MUST_BE_VOLATILE);
        }
        let node = Node {
            name: copy(name).map_err(nomem)?,
            parent,
            children: Vec::new(),
            values: Vec::new(),
            class: copy(class).map_err(nomem)?,
            last_write: now,
            volatile,
            deleted: false,
            opens: 0,
            security: None,
            boot: !self.tracks(),
            dirty: false,
        };
        // Room first, so that a failure leaves the tree as it was.
        self.node_mut(parent)?.children.try_reserve(1).map_err(|_| NtStatus::NO_MEMORY)?;
        let id = match self.take_free() {
            Some(slot) => {
                self.nodes[slot] = Some(node);
                slot
            }
            None => {
                self.nodes.try_push(Some(node)).map_err(nomem)?;
                self.nodes.len() - 1
            }
        };
        let at = {
            let p = self.node(parent)?;
            p.children.partition_point(|&c| match &self.nodes[c] {
                Some(n) => compare(&n.name, name).is_lt(),
                None => true,
            })
        };
        let replaying = self.replaying;
        let p = self.node_mut(parent)?;
        let _ = p.children.try_insert(at, id);
        // A replayed change sets only the times its records carry (a
        // snapshot's parent comes with its own).
        if !replaying {
            p.last_write = now;
        }
        self.note(parent, REG_NOTIFY_CHANGE_NAME);
        self.record(id, |key, n| {
            let class = copy(&n.class).ok()?;
            Some(RegOp::CreateKey { key, class, last_write: n.last_write, reset: false })
        });
        Ok(id)
    }

    /// NtCreateKey: opens `path` below `start`, or creates its last
    /// component (the others must exist). Returns (key, created).
    pub fn create(
        &mut self,
        start: KeyId,
        path: &[u16],
        options: u32,
        class: &[u16],
        now: u64,
    ) -> Result<(KeyId, bool), NtStatus> {
        self.node(start)?;
        let mut components = Self::components(path).peekable();
        let mut at = start;
        while let Some(component) = components.next() {
            let component = component?;
            match self.child(at, component)? {
                Some(next) => at = next,
                None if components.peek().is_none() => {
                    let volatile = options & REG_OPTION_VOLATILE != 0;
                    return Ok((self.create_child(at, component, volatile, class, now)?, true));
                }
                None => return Err(NtStatus::OBJECT_NAME_NOT_FOUND),
            }
        }
        Ok((at, false))
    }

    /// A key object now refers to `id`.
    pub fn retain(&mut self, id: KeyId) {
        if let Some(Some(n)) = self.nodes.get_mut(id) {
            n.opens += 1;
        }
    }

    /// A key object referring to `id` is gone; frees a deleted key with it.
    pub fn release(&mut self, id: KeyId) {
        if let Some(Some(n)) = self.nodes.get_mut(id) {
            n.opens = n.opens.saturating_sub(1);
            if n.deleted && n.opens == 0 {
                self.nodes[id] = None;
                self.remember_free(id);
            }
        }
    }

    /// NtDeleteKey: only a key without subkeys, and not a hive root.
    pub fn delete_key(&mut self, id: KeyId, now: u64) -> Result<(), NtStatus> {
        let node = self.node(id)?;
        if !node.children.is_empty() || id == ROOT || node.parent == ROOT {
            return Err(CANNOT_DELETE);
        }
        let parent = node.parent;
        self.record_delete(id);
        // The key's own watches hear that it is gone, its parent's that a
        // subkey went.
        self.note_change(id, REG_NOTIFY_CHANGE_NAME, true);
        self.note(parent, REG_NOTIFY_CHANGE_NAME);
        let replaying = self.replaying;
        let p = self.node_mut(parent)?;
        p.children.retain(|&c| c != id);
        // A replayed deletion leaves the parent's time as its records
        // have it.
        if !replaying {
            p.last_write = now;
        }
        if let Some(Some(n)) = self.nodes.get_mut(id) {
            n.deleted = true;
            n.values = Vec::new();
            if n.opens == 0 {
                self.nodes[id] = None;
                self.remember_free(id);
            }
        }
        Ok(())
    }

    pub fn value(&self, id: KeyId, name: &[u16]) -> Result<&Value, NtStatus> {
        self.node(id)?
            .values
            .iter()
            .find(|v| same(&v.name, name))
            .ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)
    }

    pub fn value_at(&self, id: KeyId, index: usize) -> Result<&Value, NtStatus> {
        self.node(id)?.values.get(index).ok_or(NtStatus::NO_MORE_ENTRIES)
    }

    /// NtSetValueKey: replaces the value's type and data, or adds it.
    pub fn set_value(
        &mut self,
        id: KeyId,
        name: &[u16],
        kind: u32,
        data: &[u8],
        now: u64,
    ) -> Result<(), NtStatus> {
        if name.len() > MAX_VALUE_NAME {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(data.len()).map_err(|_| NtStatus::NO_MEMORY)?;
        let _ = bytes.try_extend_from_slice(data);
        let node = self.node_mut(id)?;
        node.last_write = now;
        // A value set again to its own type and data is no change to
        // watch (Windows: the watch does not fire; regnotify_test).
        let mut changed = true;
        if let Some(v) = node.values.iter_mut().find(|v| same(&v.name, name)) {
            changed = v.kind != kind || v.data != bytes;
            v.kind = kind;
            v.data = bytes;
        } else {
            let value = Value { name: copy(name).map_err(nomem)?, kind, data: bytes };
            node.values.try_push(value).map_err(nomem)?;
        }
        if changed {
            self.note(id, REG_NOTIFY_CHANGE_LAST_SET);
        }
        self.record(id, |key, _| {
            Some(RegOp::SetValue { key, name: copy(name).ok()?, kind, data: copy_bytes(data)? })
        });
        Ok(())
    }

    /// NtSetInformationKey(KeyWriteTimeInformation): the key's
    /// LastWriteTime.
    pub fn set_write_time(&mut self, id: KeyId, time: u64) -> Result<(), NtStatus> {
        self.node_mut(id)?.last_write = time;
        self.note(id, REG_NOTIFY_CHANGE_ATTRIBUTES);
        self.record(id, |key, n| {
            let class = copy(&n.class).ok()?;
            Some(RegOp::CreateKey { key, class, last_write: time, reset: false })
        });
        Ok(())
    }

    /// NtDeleteValueKey.
    pub fn delete_value(&mut self, id: KeyId, name: &[u16], now: u64) -> Result<(), NtStatus> {
        let node = self.node_mut(id)?;
        let at = node
            .values
            .iter()
            .position(|v| same(&v.name, name))
            .ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
        node.values.remove(at);
        node.last_write = now;
        self.note(id, REG_NOTIFY_CHANGE_LAST_SET);
        self.record(id, |key, _| Some(RegOp::DeleteValue { key, name: copy(name).ok()? }));
        Ok(())
    }

    /// NtRenameKey: key `id` takes the name `name` (one component) under
    /// the same parent; its subkeys and values go with it. A name a
    /// sibling has, or its own (in any case), is STATUS_CANNOT_DELETE, as
    /// is a hive root; an empty name, a path or one over 255 characters
    /// is STATUS_INVALID_PARAMETER (Wine's conformance tests, which pass
    /// on Windows). The key's LastWriteTime becomes `now`.
    pub fn rename(&mut self, id: KeyId, name: &[u16], now: u64) -> Result<(), NtStatus> {
        if name.is_empty() || name.len() > MAX_KEY_NAME || name.contains(&BACKSLASH) {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let parent = self.node(id)?.parent;
        if id == ROOT || parent == ROOT || self.child(parent, name)?.is_some() {
            return Err(CANNOT_DELETE);
        }
        // What can fail first: the new name and the old full name the
        // change log records.
        let new_name = copy(name).map_err(nomem)?;
        let logged = self.tracks();
        let old = if logged { Some(self.full_name(id)) } else { None };
        let p = self.node_mut(parent)?;
        let Some(at) = p.children.iter().position(|&c| c == id) else {
            return Err(NtStatus::INVALID_HANDLE);
        };
        p.children.remove(at);
        if let Some(Some(n)) = self.nodes.get_mut(id) {
            n.name = new_name;
            n.last_write = now;
        }
        let at = {
            let p = self.node(parent)?;
            p.children.partition_point(|&c| match &self.nodes[c] {
                Some(n) => compare(&n.name, name).is_lt(),
                None => true,
            })
        };
        // Room is there: the key was just taken out.
        let _ = self.node_mut(parent)?.children.try_insert(at, id);
        self.note(id, REG_NOTIFY_CHANGE_NAME);
        self.note(parent, REG_NOTIFY_CHANGE_NAME);
        match old {
            Some(Ok(old)) => self.record_rename(id, old, name),
            Some(Err(_)) => self.ops_lost = true,
            None => {}
        }
        Ok(())
    }

    /// The `index`th subkey (in name order).
    pub fn subkey(&self, id: KeyId, index: usize) -> Result<KeyId, NtStatus> {
        self.node(id)?.children.get(index).copied().ok_or(NtStatus::NO_MORE_ENTRIES)
    }

    /// Notes a change of key `id` for the notifications (`Change`), while
    /// some watch exists.
    fn note(&mut self, id: KeyId, bits: u32) {
        self.note_change(id, bits, false);
    }

    /// `note`, saying whether the change is the key's deletion.
    fn note_change(&mut self, id: KeyId, bits: u32, deleted: bool) {
        if !self.noting {
            return;
        }
        let mut chain = Vec::new();
        let mut at = id;
        let complete = loop {
            if chain.try_push(at).is_err() {
                break false;
            }
            match self.nodes.get(at) {
                Some(Some(n)) if at != ROOT => at = n.parent,
                _ => break true,
            }
        };
        if !complete || self.changes.try_push(Change { chain, bits, deleted }).is_err() {
            self.changes_lost = true;
        }
    }

    /// The changes noted since the last call, and whether some could not
    /// be.
    pub fn take_changes(&mut self) -> (Vec<Change>, bool) {
        let lost = core::mem::take(&mut self.changes_lost);
        (core::mem::take(&mut self.changes), lost)
    }

    /// Notes that something of key `id` changed that the registry does not
    /// keep (NtSetInformationKey's flags): REG_NOTIFY_CHANGE_ATTRIBUTES.
    pub fn touch_attributes(&mut self, id: KeyId) -> Result<(), NtStatus> {
        self.node(id)?;
        self.note(id, REG_NOTIFY_CHANGE_ATTRIBUTES);
        Ok(())
    }

    /// The key's own name (its last component, as created).
    pub fn key_name(&self, id: KeyId) -> Result<&[u16], NtStatus> {
        Ok(&self.node(id)?.name)
    }

    /// The hive key `id` is in, named by its root: the key two levels
    /// under `\REGISTRY` that `id` is or is under
    /// (`\REGISTRY\MACHINE\SOFTWARE`, `\REGISTRY\USER\<SID>`: where
    /// Windows mounts its hives). `\REGISTRY` and the keys right under it
    /// are their own.
    pub fn hive(&self, id: KeyId) -> Result<KeyId, NtStatus> {
        let mut at = id;
        loop {
            let parent = self.node(at)?.parent;
            if at == ROOT || parent == ROOT || self.node(parent)?.parent == ROOT {
                return Ok(at);
            }
            at = parent;
        }
    }

    /// The full name, `\REGISTRY\...`.
    pub fn full_name(&self, id: KeyId) -> Result<Vec<u16>, NtStatus> {
        let mut chain = Vec::new();
        let mut at = id;
        loop {
            chain.try_push(at).map_err(nomem)?;
            if at == ROOT {
                break;
            }
            at = self.node(at)?.parent;
        }
        let mut name = Vec::new();
        for &k in chain.iter().rev() {
            name.try_push(BACKSLASH).map_err(nomem)?;
            name.try_extend_from_slice(&self.node(k)?.name).map_err(nomem)?;
        }
        Ok(name)
    }

    /// NtQueryKey / NtEnumerateKey information about key `id`, in class
    /// `class`: (the whole structure, the size of its fixed part).
    pub fn key_information(&self, id: KeyId, class: u32) -> Result<(Vec<u8>, usize), NtStatus> {
        let node = self.node(id)?;
        let mut b = Bytes::new();
        let name_bytes = 2 * node.name.len() as u32;
        let class_bytes = 2 * node.class.len() as u32;
        match class {
            // KEY_BASIC_INFORMATION
            0 => {
                b.u64(node.last_write)?;
                b.u32(0)?;
                b.u32(name_bytes)?;
                b.wide(&node.name)?;
                Ok((b.0, 16))
            }
            // KEY_NODE_INFORMATION: the class follows the name.
            1 => {
                b.u64(node.last_write)?;
                b.u32(0)?;
                let offset = if node.class.is_empty() { u32::MAX } else { 24 + name_bytes };
                b.u32(offset)?;
                b.u32(class_bytes)?;
                b.u32(name_bytes)?;
                b.wide(&node.name)?;
                b.wide(&node.class)?;
                Ok((b.0, 24))
            }
            // KEY_FULL_INFORMATION
            2 => {
                let (max_name, max_class) = self.subkey_maxima(node);
                let (max_value_name, max_data) = value_maxima(node);
                b.u64(node.last_write)?;
                b.u32(0)?;
                b.u32(if node.class.is_empty() { u32::MAX } else { 44 })?;
                b.u32(class_bytes)?;
                b.u32(node.children.len() as u32)?;
                b.u32(max_name)?;
                b.u32(max_class)?;
                b.u32(node.values.len() as u32)?;
                b.u32(max_value_name)?;
                b.u32(max_data)?;
                b.wide(&node.class)?;
                Ok((b.0, 44))
            }
            // KEY_NAME_INFORMATION: the full name.
            3 => name_information(&self.full_name(id)?),
            // KEY_CACHED_INFORMATION
            4 => {
                let (max_name, _) = self.subkey_maxima(node);
                let (max_value_name, max_data) = value_maxima(node);
                b.u64(node.last_write)?;
                b.u32(0)?;
                b.u32(node.children.len() as u32)?;
                b.u32(max_name)?;
                b.u32(node.values.len() as u32)?;
                b.u32(max_value_name)?;
                b.u32(max_data)?;
                b.u32(name_bytes)?;
                Ok((b.0, 36))
            }
            // KEY_FLAGS_INFORMATION (Wow64Flags, KeyFlags, ControlFlags) and
            // KeyHandleTagsInformation: none set.
            5 => Ok((zeros(12)?, 12)),
            7 => Ok((zeros(4)?, 4)),
            _ => Err(NtStatus::INVALID_INFO_CLASS),
        }
    }

    /// Longest subkey name and class, in bytes.
    fn subkey_maxima(&self, node: &Node) -> (u32, u32) {
        node.children.iter().filter_map(|&c| self.nodes[c].as_ref()).fold((0, 0), |(n, c), k| {
            (n.max(2 * k.name.len() as u32), c.max(2 * k.class.len() as u32))
        })
    }

    /// Adds `\`-separated `path` below the root as needed (for the seed).
    fn ensure(&mut self, path: &[u16], now: u64) -> Result<KeyId, NtStatus> {
        let mut at = ROOT;
        for component in Self::components(path) {
            let component = component?;
            at = match self.child(at, component)? {
                Some(next) => next,
                None => self.create_child(at, component, false, &[], now)?,
            };
        }
        Ok(at)
    }

    /// Loads `seed` (see `registry.seed` for the format).
    pub fn load(&mut self, seed: &str, now: u64) -> Result<(), NtStatus> {
        let mut key = None;
        let mut name = Vec::new();
        let mut data = Vec::new();
        for line in seed.lines().map(str::trim) {
            if line.is_empty() || line.starts_with(';') {
                continue;
            }
            if let Some(path) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
                let path = utf16(path)?;
                key = Some(self.ensure(Self::absolute(&path)?, now)?);
                continue;
            }
            let id = key.ok_or(NtStatus::INVALID_PARAMETER)?;
            let (value_name, rest) = line.split_once('=').ok_or(NtStatus::INVALID_PARAMETER)?;
            let value_name = value_name.trim();
            name.clear();
            if value_name != "@" {
                let quoted = value_name.strip_prefix('"').and_then(|n| n.strip_suffix('"'));
                name = utf16(quoted.ok_or(NtStatus::INVALID_PARAMETER)?)?;
            }
            let (kind, text) = rest.trim().split_once(':').ok_or(NtStatus::INVALID_PARAMETER)?;
            data.clear();
            let kind = seed_data(kind, text, &mut data)?;
            self.set_value(id, &name, kind, &data, now)?;
        }
        Ok(())
    }
}

/// Longest value name and data, in bytes.
fn value_maxima(node: &Node) -> (u32, u32) {
    node.values
        .iter()
        .fold((0, 0), |(n, d), v| (n.max(2 * v.name.len() as u32), d.max(v.data.len() as u32)))
}

/// NtQueryValueKey / NtEnumerateValueKey information about `value` in
/// class `class`: (the whole structure, the size of its fixed part).
/// The change log (nt::reglog): recording, replay and snapshots.
impl Registry {
    /// Whether changes are noted (a change log records them, one is
    /// replayed, or the boot's keys are made: `mark_boot_done`).
    fn tracks(&self) -> bool {
        self.recording || self.replaying || self.tracking
    }

    /// The boot's own keys are made: changes are noted from here on.
    pub fn mark_boot_done(&mut self) {
        self.tracking = true;
    }

    fn push_op(&mut self, op: RegOp) {
        if self.ops.try_push(op).is_err() {
            self.ops_lost = true;
        }
    }

    /// Records a change of key `id` (not of a volatile one), marking it
    /// dirty.
    fn record(&mut self, id: KeyId, make: impl FnOnce(Vec<u16>, &Node) -> Option<RegOp>) {
        let active = self.tracks();
        let Ok(n) = self.node_mut(id) else { return };
        if n.volatile || !active {
            return;
        }
        n.dirty = true;
        if !self.recording {
            return;
        }
        let op = match (self.full_name(id), self.node(id)) {
            (Ok(key), Ok(n)) => make(key, n),
            _ => None,
        };
        match op {
            Some(op) => self.push_op(op),
            None => self.ops_lost = true,
        }
    }

    /// Records that key `id` goes (a tombstone if the boot made it).
    fn record_delete(&mut self, id: KeyId) {
        let Ok(n) = self.node(id) else { return };
        if n.volatile || !self.tracks() {
            return;
        }
        let boot = n.boot;
        let Ok(key) = self.full_name(id) else {
            self.ops_lost = true;
            return;
        };
        if boot {
            self.tombstone(&key);
        }
        if self.recording {
            self.push_op(RegOp::DeleteKey { key });
        }
    }

    /// Keeps the full name `key` of a boot key that is gone: a snapshot
    /// deletes it (with everything below it) first. One a tombstone
    /// already covers adds nothing; the ones below it go.
    fn tombstone(&mut self, key: &[u16]) {
        let under = |t: &[u16], k: &[u16]| {
            t.len() > k.len() && t[k.len()] == BACKSLASH && same(&t[..k.len()], k)
        };
        if self.tombstones.iter().any(|t| same(t, key) || under(key, t)) {
            return;
        }
        self.tombstones.retain(|t| !under(t, key));
        if copy(key).ok().is_none_or(|k| self.tombstones.try_push(k).is_err()) {
            self.ops_lost = true;
        }
    }

    /// Records that key `id`, called `old` until now, was renamed to
    /// `name`. Its old name is a tombstone if the boot made it, and it and
    /// everything below it count as made since boot, so a snapshot
    /// writes them again under the new name.
    fn record_rename(&mut self, id: KeyId, old: Vec<u16>, name: &[u16]) {
        let Ok(n) = self.node(id) else { return };
        if n.volatile {
            return;
        }
        if n.boot {
            self.tombstone(&old);
        }
        let mut stack = Vec::new();
        if stack.try_push(id).is_err() {
            self.ops_lost = true;
        }
        while let Some(k) = stack.pop() {
            let Some(Some(n)) = self.nodes.get_mut(k) else { continue };
            n.boot = false;
            if !n.volatile {
                n.dirty = true;
            }
            for i in 0..n.children.len() {
                let c = n.children[i];
                if stack.try_push(c).is_err() {
                    self.ops_lost = true;
                }
            }
        }
        if self.recording {
            match copy(name) {
                Ok(name) => self.push_op(RegOp::RenameKey { key: old, name }),
                Err(_) => self.ops_lost = true,
            }
        }
    }

    /// The changes recorded since the last call, and whether some could
    /// not be (then only a `snapshot` describes them).
    pub fn take_ops(&mut self) -> (Vec<RegOp>, bool) {
        let lost = core::mem::take(&mut self.ops_lost);
        (core::mem::take(&mut self.ops), lost)
    }

    pub fn has_ops(&self) -> bool {
        !self.ops.is_empty() || self.ops_lost
    }

    /// Forgets the recorded changes: the next sync writes a snapshot.
    pub fn lose_ops(&mut self) {
        self.ops = Vec::new();
        self.ops_lost = true;
    }

    /// The key a full name (`\REGISTRY\...`) names.
    fn by_name(&self, key: &[u16]) -> Result<KeyId, NtStatus> {
        self.lookup(ROOT, Self::absolute(key)?)
    }

    /// Removes `id` and everything below it (nothing has them open while
    /// the log is replayed; an open one stays as a deleted key).
    fn delete_tree(&mut self, id: KeyId) -> Result<(), NtStatus> {
        let children = {
            let mut v = Vec::new();
            v.try_extend_from_slice(&self.node(id)?.children).map_err(nomem)?;
            v
        };
        for c in children {
            self.delete_tree(c)?;
        }
        self.delete_key(id, 0)
    }

    /// Replays one change (marking what it touches dirty, recording
    /// nothing). A change to a key that is not there is skipped.
    pub fn apply(&mut self, op: &RegOp) -> Result<(), NtStatus> {
        self.apply_as(op, false)
    }

    /// `apply`, a CreateKey making its key volatile with `volatile` (a
    /// kernel handover's volatile keys, `carry_each`).
    pub fn apply_as(&mut self, op: &RegOp, volatile: bool) -> Result<(), NtStatus> {
        let was = core::mem::replace(&mut self.recording, false);
        self.replaying = true;
        let result = self.apply_inner(op, volatile);
        self.replaying = false;
        self.recording = was;
        match result {
            Err(NtStatus::OBJECT_NAME_NOT_FOUND | NtStatus::OBJECT_PATH_NOT_FOUND) => Ok(()),
            other => other,
        }
    }

    fn apply_inner(&mut self, op: &RegOp, volatile: bool) -> Result<(), NtStatus> {
        match op {
            RegOp::CreateKey { key, class, last_write, reset } => {
                let mut at = ROOT;
                let mut components = Self::components(Self::absolute(key)?).peekable();
                while let Some(component) = components.next() {
                    let component = component?;
                    let last = components.peek().is_none();
                    at = match self.child(at, component)? {
                        Some(next) => next,
                        None => {
                            let v = volatile && last;
                            self.create_child(at, component, v, class, *last_write)?
                        }
                    };
                }
                let n = self.node_mut(at)?;
                if *reset {
                    n.values = Vec::new();
                }
                n.last_write = *last_write;
                if !n.volatile {
                    n.dirty = true;
                }
                Ok(())
            }
            // Value changes keep the key's time (the log has no times for
            // them; a snapshot's CreateKey carries the key's).
            RegOp::SetValue { key, name, kind, data } => {
                let id = self.by_name(key)?;
                let time = self.node(id)?.last_write;
                self.set_value(id, name, *kind, data, time)
            }
            RegOp::DeleteValue { key, name } => {
                let id = self.by_name(key)?;
                let time = self.node(id)?.last_write;
                self.delete_value(id, name, time)
            }
            RegOp::DeleteKey { key } => {
                let id = self.by_name(key)?;
                self.delete_tree(id)
            }
            RegOp::SetSecurity { key, descriptor } => {
                let id = self.by_name(key)?;
                let sd = copy_bytes(descriptor).ok_or(NtStatus::NO_MEMORY)?;
                self.set_security(id, sd)
            }
            RegOp::RenameKey { key, name } => {
                let id = self.by_name(key)?;
                let time = self.node(id)?.last_write;
                self.rename(id, name, time)
            }
        }
    }

    /// The changes since boot from scratch: the boot keys that are gone,
    /// then every dirty key (parents first) with its descriptor and values.
    pub fn snapshot(&self) -> Result<Vec<RegOp>, NtStatus> {
        let mut ops = Vec::new();
        self.snapshot_each(|op| ops.try_push(op).map_err(nomem))?;
        Ok(ops)
    }

    /// `snapshot_each` as the registry's new log: the changes recorded so
    /// far are in the snapshot, so they are dropped in the same hold of
    /// the registry. Recorded changes left behind would be appended after
    /// the snapshot and replayed over a state that already holds them: a
    /// key created and renamed before the walk was made again under its
    /// old name, and its rename then failed (`handover_disk`'s persist_test
    /// found the renamed key "Before" again). If the walk or the write
    /// fails, the caller loses the ops (`lose_ops`): the next sync writes
    /// a snapshot again.
    pub fn snapshot_as_log(
        &mut self,
        f: impl FnMut(RegOp) -> Result<(), NtStatus>,
    ) -> Result<(), NtStatus> {
        self.ops = Vec::new();
        self.ops_lost = false;
        self.snapshot_each(f)
    }

    /// `snapshot`'s records one at a time to `f` (which may stop the walk
    /// with an error), so that a large registry's snapshot is never held
    /// whole (persist writes it as it comes).
    pub fn snapshot_each(
        &self,
        mut f: impl FnMut(RegOp) -> Result<(), NtStatus>,
    ) -> Result<(), NtStatus> {
        for t in &self.tombstones {
            f(RegOp::DeleteKey { key: copy(t).map_err(nomem)? })?;
        }
        let mut stack = Vec::new();
        stack.try_push(ROOT).map_err(nomem)?;
        while let Some(id) = stack.pop() {
            let n = self.node(id)?;
            if n.volatile {
                continue;
            }
            if n.dirty {
                let key = self.full_name(id)?;
                let k = || copy(&key).map_err(nomem);
                let class = copy(&n.class).map_err(nomem)?;
                f(RegOp::CreateKey { key: k()?, class, last_write: n.last_write, reset: true })?;
                if let Some(sd) = &n.security {
                    let descriptor = copy_bytes(sd).ok_or(NtStatus::NO_MEMORY)?;
                    f(RegOp::SetSecurity { key: k()?, descriptor })?;
                }
                for v in &n.values {
                    let (name, data) = (copy(&v.name).map_err(nomem)?, copy_bytes(&v.data));
                    let data = data.ok_or(NtStatus::NO_MEMORY)?;
                    f(RegOp::SetValue { key: k()?, name, kind: v.kind, data })?;
                }
            }
            for &c in n.children.iter().rev() {
                stack.try_push(c).map_err(nomem)?;
            }
        }
        Ok(())
    }
}

/// A kernel handover's side of the registry (ROADMAP R9, ARCHITECTURE
/// "Registry keys across a handover").
impl Registry {
    /// What the next kernel's boot would not make again, one change at a
    /// time to `f` with whether its key is volatile: with `all` (no change
    /// log keeps them) the boot keys that are gone and every key made or
    /// changed since boot, as `snapshot_each` writes them; then, either
    /// way, every volatile key (parents first) with its descriptor and
    /// values, which no log keeps.
    pub fn carry_each(
        &self,
        all: bool,
        mut f: impl FnMut(RegOp, bool) -> Result<(), NtStatus>,
    ) -> Result<(), NtStatus> {
        if all {
            for t in &self.tombstones {
                f(RegOp::DeleteKey { key: copy(t).map_err(nomem)? }, false)?;
            }
        }
        let mut stack = Vec::new();
        stack.try_push(ROOT).map_err(nomem)?;
        while let Some(id) = stack.pop() {
            let n = self.node(id)?;
            if n.volatile || (all && n.dirty) {
                let key = self.full_name(id)?;
                let k = || copy(&key).map_err(nomem);
                let class = copy(&n.class).map_err(nomem)?;
                let create =
                    RegOp::CreateKey { key: k()?, class, last_write: n.last_write, reset: true };
                f(create, n.volatile)?;
                if let Some(sd) = &n.security {
                    let descriptor = copy_bytes(sd).ok_or(NtStatus::NO_MEMORY)?;
                    f(RegOp::SetSecurity { key: k()?, descriptor }, n.volatile)?;
                }
                for v in &n.values {
                    let (name, data) = (copy(&v.name).map_err(nomem)?, copy_bytes(&v.data));
                    let data = data.ok_or(NtStatus::NO_MEMORY)?;
                    f(RegOp::SetValue { key: k()?, name, kind: v.kind, data }, n.volatile)?;
                }
            }
            for &c in n.children.iter().rev() {
                stack.try_push(c).map_err(nomem)?;
            }
        }
        Ok(())
    }

    /// The key a carried key object refers to (by its full name), retained
    /// for a new key object; a key deleted while open is made again as a
    /// deleted key that only that object refers to (its handles read
    /// STATUS_KEY_DELETED, as before).
    pub fn adopt_key(&mut self, full: &[u16], deleted: bool) -> Result<KeyId, NtStatus> {
        if !deleted {
            let id = self.by_name(full)?;
            self.retain(id);
            return Ok(id);
        }
        let node = Node {
            name: Vec::new(),
            parent: ROOT,
            children: Vec::new(),
            values: Vec::new(),
            class: Vec::new(),
            last_write: 0,
            volatile: false,
            deleted: true,
            opens: 1,
            security: None,
            boot: false,
            dirty: false,
        };
        match self.take_free() {
            Some(slot) => {
                self.nodes[slot] = Some(node);
                Ok(slot)
            }
            None => {
                self.nodes.try_push(Some(node)).map_err(nomem)?;
                Ok(self.nodes.len() - 1)
            }
        }
    }

    /// Whether key `id` was deleted while open (a handover carries its
    /// object as such).
    pub fn is_deleted(&self, id: KeyId) -> bool {
        matches!(self.nodes.get(id), Some(Some(n)) if n.deleted)
    }
}

/// The boot's own keys are made (`Registry::mark_boot_done`).
pub fn mark_boot_done() {
    let _ = with(|r| {
        r.mark_boot_done();
        Ok(())
    });
}

pub fn value_information(value: &Value, class: u32) -> Result<(Vec<u8>, usize), NtStatus> {
    let mut b = Bytes::new();
    let name_bytes = 2 * value.name.len() as u32;
    let data_bytes = value.data.len() as u32;
    match class {
        // KEY_VALUE_BASIC_INFORMATION
        0 => {
            b.u32(0)?;
            b.u32(value.kind)?;
            b.u32(name_bytes)?;
            b.wide(&value.name)?;
            Ok((b.0, 12))
        }
        // KEY_VALUE_FULL_INFORMATION(_ALIGN64): the data follows the name,
        // aligned to 4 (8).
        1 | 3 => {
            let align = if class == 1 { 4 } else { 8 };
            let offset = (20 + name_bytes).next_multiple_of(align);
            b.u32(0)?;
            b.u32(value.kind)?;
            b.u32(offset)?;
            b.u32(data_bytes)?;
            b.u32(name_bytes)?;
            b.wide(&value.name)?;
            b.pad_to(offset as usize)?;
            b.bytes(&value.data)?;
            Ok((b.0, 20))
        }
        // KEY_VALUE_PARTIAL_INFORMATION
        2 => {
            b.u32(0)?;
            b.u32(value.kind)?;
            b.u32(data_bytes)?;
            b.bytes(&value.data)?;
            Ok((b.0, 12))
        }
        // KEY_VALUE_PARTIAL_INFORMATION_ALIGN64: Type, DataLength, Data.
        4 => {
            b.u32(value.kind)?;
            b.u32(data_bytes)?;
            b.bytes(&value.data)?;
            Ok((b.0, 8))
        }
        _ => Err(NtStatus::INVALID_INFO_CLASS),
    }
}

/// How much of an information structure goes to a caller's buffer of
/// `length` bytes: (bytes to copy, status). Less than the fixed part is
/// STATUS_BUFFER_TOO_SMALL (nothing copied); less than the whole is
/// STATUS_BUFFER_OVERFLOW (what fits is copied).
pub fn fit(total: usize, fixed: usize, length: usize) -> (usize, NtStatus) {
    if length < fixed {
        (0, NtStatus::BUFFER_TOO_SMALL)
    } else if length < total {
        (length, NtStatus::BUFFER_OVERFLOW)
    } else {
        (total, NtStatus::SUCCESS)
    }
}

struct Bytes(Vec<u8>);

impl Bytes {
    fn new() -> Bytes {
        Bytes(Vec::new())
    }
    fn bytes(&mut self, b: &[u8]) -> Result<(), NtStatus> {
        self.0.try_extend_from_slice(b).map_err(nomem)
    }
    fn u32(&mut self, v: u32) -> Result<(), NtStatus> {
        self.bytes(&v.to_le_bytes())
    }
    fn u64(&mut self, v: u64) -> Result<(), NtStatus> {
        self.bytes(&v.to_le_bytes())
    }
    fn wide(&mut self, s: &[u16]) -> Result<(), NtStatus> {
        self.0.try_reserve(2 * s.len()).map_err(|_| NtStatus::NO_MEMORY)?;
        for c in s {
            self.bytes(&c.to_le_bytes())?;
        }
        Ok(())
    }
    fn pad_to(&mut self, len: usize) -> Result<(), NtStatus> {
        while self.0.len() < len {
            self.0.try_push(0).map_err(nomem)?;
        }
        Ok(())
    }
}

fn zeros(n: usize) -> Result<Vec<u8>, NtStatus> {
    let mut b = Bytes::new();
    b.pad_to(n)?;
    Ok(b.0)
}

/// `s` in UTF-16, for names of up to N ASCII characters (zero-padded).
fn wide<const N: usize>(s: &str) -> [u16; N] {
    let mut w = [0u16; N];
    for (d, c) in w.iter_mut().zip(s.bytes()) {
        *d = c.into();
    }
    w
}

fn utf16(s: &str) -> Result<Vec<u16>, NtStatus> {
    let mut v = Vec::new();
    v.try_reserve_exact(s.len()).map_err(|_| NtStatus::NO_MEMORY)?;
    for c in s.encode_utf16() {
        let _ = v.try_push(c);
    }
    Ok(v)
}

fn push_wide(data: &mut Vec<u8>, s: &str) -> Result<(), NtStatus> {
    for c in s.encode_utf16() {
        data.try_extend_from_slice(&c.to_le_bytes()).map_err(nomem)?;
    }
    Ok(())
}

fn number(text: &str) -> Result<u64, NtStatus> {
    let parsed = match text.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => text.parse(),
    };
    parsed.map_err(|_| NtStatus::INVALID_PARAMETER)
}

/// A seed value's data; returns its REG_* type.
fn seed_data(kind: &str, text: &str, data: &mut Vec<u8>) -> Result<u32, NtStatus> {
    let nul = |data: &mut Vec<u8>| data.try_extend_from_slice(&[0, 0]).map_err(nomem);
    Ok(match kind {
        "sz" | "expand" => {
            push_wide(data, text)?;
            nul(data)?;
            if kind == "sz" { 1 } else { 2 }
        }
        "multi" => {
            for item in text.split('|').filter(|s| !s.is_empty()) {
                push_wide(data, item)?;
                nul(data)?;
            }
            nul(data)?;
            7
        }
        "dword" => {
            let v = u32::try_from(number(text)?).map_err(|_| NtStatus::INVALID_PARAMETER)?;
            data.try_extend_from_slice(&v.to_le_bytes()).map_err(nomem)?;
            4
        }
        "qword" => {
            data.try_extend_from_slice(&number(text)?.to_le_bytes()).map_err(nomem)?;
            11
        }
        "hex" => {
            for byte in text.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let b = u8::from_str_radix(byte, 16).map_err(|_| NtStatus::INVALID_PARAMETER)?;
                data.try_push(b).map_err(nomem)?;
            }
            3
        }
        _ => return Err(NtStatus::INVALID_PARAMETER),
    })
}

/// The registry's keys real programs read at startup.
const SEED: &str = include_str!("registry.seed");

static REGISTRY: IrqMutex<Option<Registry>> = IrqMutex::new(None);

/// Builds the registry from the seed.
pub fn init(now: u64) -> Result<(), NtStatus> {
    let mut registry = Registry::new().map_err(nomem)?;
    registry.load(SEED, now)?;
    let cpu = Processor::this();
    for index in 0..super::platform::online_count() {
        registry.add_processor(index, &cpu, now)?;
    }
    registry.add_processor_environment(super::platform::online_count(), &cpu, now)?;
    *REGISTRY.lock() = Some(registry);
    Ok(())
}

/// What `HARDWARE\DESCRIPTION\System\CentralProcessor\<n>` says about
/// a processor (x64: from CPUID).
pub struct Processor {
    /// The brand string (leaves 0x80000002-4).
    pub name: [u8; 48],
    /// The vendor (leaf 0), e.g. "GenuineIntel".
    pub vendor: [u8; 12],
    pub family: u32,
    pub model: u32,
    pub stepping: u32,
    /// The base frequency in MHz (leaf 0x16), 0 if unknown.
    pub mhz: u32,
}

impl Processor {
    /// This processor's (`abi::processor`; x64: from CPUID).
    fn this() -> Processor {
        super::abi::processor()
    }
}

/// Appends `v` in decimal.
fn push_decimal(out: &mut Vec<u8>, v: u32) -> Result<(), NtStatus> {
    let mut digits = [0u8; 10];
    let mut n = 0;
    let mut v = v;
    loop {
        digits[n] = b'0' + (v % 10) as u8;
        n += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    for &d in digits[..n].iter().rev() {
        out.try_push(d).map_err(nomem)?;
    }
    Ok(())
}

/// A CPUID string without its NUL padding and leading spaces.
fn trim(s: &[u8]) -> &[u8] {
    let end = s.iter().position(|&b| b == 0).unwrap_or(s.len());
    let s = &s[..end];
    let start = s.iter().position(|&b| b != b' ').unwrap_or(s.len());
    &s[start..]
}

fn ascii_sz(text: &[u8]) -> Result<Vec<u8>, NtStatus> {
    let mut data = Vec::new();
    data.try_reserve_exact(2 * text.len() + 2).map_err(|_| NtStatus::NO_MEMORY)?;
    for &b in text.iter().chain(&[0]) {
        let _ = data.try_extend_from_slice(&[b, 0]);
    }
    Ok(data)
}

impl Registry {
    /// Adds `HARDWARE\DESCRIPTION\System\CentralProcessor\<index>` with
    /// the values Windows keeps there.
    pub fn add_processor(&mut self, index: u32, cpu: &Processor, now: u64) -> Result<(), NtStatus> {
        let mut path = Vec::new();
        path.try_extend_from_slice(b"MACHINE\\HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\")
            .map_err(nomem)?;
        push_decimal(&mut path, index)?;
        let wide_path = utf16(core::str::from_utf8(&path).unwrap_or(""))?;
        let key = self.ensure(&wide_path, now)?;
        let identifier = cpu.identifier()?;
        let name = |s: &str| utf16(s);
        self.set_value(key, &name("ProcessorNameString")?, 1, &ascii_sz(trim(&cpu.name))?, now)?;
        self.set_value(key, &name("VendorIdentifier")?, 1, &ascii_sz(trim(&cpu.vendor))?, now)?;
        self.set_value(key, &name("Identifier")?, 1, &ascii_sz(&identifier)?, now)?;
        self.set_value(key, &name("~MHz")?, 4, &cpu.mhz.to_le_bytes(), now)
    }

    /// The processor variables Windows keeps with the system's environment
    /// (`Session Manager\Environment`, which CreateEnvironmentBlock reads):
    /// NUMBER_OF_PROCESSORS, PROCESSOR_IDENTIFIER ("Intel64 Family 6 Model
    /// 85 Stepping 7, GenuineIntel"), PROCESSOR_LEVEL (the family) and
    /// PROCESSOR_REVISION (model and stepping, four hex digits).
    pub fn add_processor_environment(
        &mut self,
        cpus: u32,
        cpu: &Processor,
        now: u64,
    ) -> Result<(), NtStatus> {
        let path =
            utf16("MACHINE\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment")?;
        let key = self.ensure(&path, now)?;
        let mut identifier = cpu.identifier()?;
        identifier.try_extend_from_slice(b", ").map_err(nomem)?;
        identifier.try_extend_from_slice(trim(&cpu.vendor)).map_err(nomem)?;
        let mut count = Vec::new();
        push_decimal(&mut count, cpus)?;
        let mut level = Vec::new();
        push_decimal(&mut level, cpu.family)?;
        let revision = (cpu.model & 0xff) << 8 | (cpu.stepping & 0xff);
        let hex = b"0123456789abcdef";
        let digits = [12, 8, 4, 0].map(|s| hex[(revision >> s & 0xf) as usize]);
        for (name, value) in [
            ("NUMBER_OF_PROCESSORS", &count[..]),
            ("PROCESSOR_IDENTIFIER", &identifier[..]),
            ("PROCESSOR_LEVEL", &level[..]),
            ("PROCESSOR_REVISION", &digits[..]),
        ] {
            self.set_value(key, &utf16(name)?, 1, &ascii_sz(value)?, now)?;
        }
        Ok(())
    }
}

impl Processor {
    /// "Intel64 Family 6 Model 85 Stepping 7", "AMD64 Family 25 ...".
    fn identifier(&self) -> Result<Vec<u8>, NtStatus> {
        let mut identifier = Vec::new();
        let arch: &[u8] = if &self.vendor == b"GenuineIntel" { b"Intel64" } else { b"AMD64" };
        identifier.try_extend_from_slice(arch).map_err(nomem)?;
        for (part, v) in [
            (b" Family " as &[u8], self.family),
            (b" Model ", self.model),
            (b" Stepping ", self.stepping),
        ] {
            identifier.try_extend_from_slice(part).map_err(nomem)?;
            push_decimal(&mut identifier, v)?;
        }
        Ok(identifier)
    }
}

/// Adds a scenario's keys and values (a boot module with the module
/// string `registry`, in the seed's format) to the registry: what an
/// installer would have written, such as an MSI's Registry table.
pub fn load_more(seed: &str, now: u64) -> Result<(), NtStatus> {
    with(|r| r.load(seed, now))
}

/// Runs `f` on the registry.
/// The changes it made are handed to the notifications (nt::regnotify)
/// after the registry is released.
pub fn with<R>(f: impl FnOnce(&mut Registry) -> Result<R, NtStatus>) -> Result<R, NtStatus> {
    let (result, changes) = {
        let mut guard = REGISTRY.lock();
        let Some(r) = guard.as_mut() else { return Err(NtStatus::OBJECT_PATH_NOT_FOUND) };
        r.noting = super::regnotify::active();
        let result = f(r);
        if r.recording && r.has_ops() {
            super::persist::note_registry_pending();
        }
        (result, r.take_changes())
    };
    super::regnotify::deliver(changes);
    result
}

/// The body of a key object: a reference to a node. Made after
/// `Registry::retain` (under the registry lock); dropping it releases the
/// node, which takes the lock, so a key object must never be dropped
/// while the registry is held.
pub struct KeyObject {
    pub id: KeyId,
    /// Its full name as it was opened (display_name); empty: the stored
    /// names (full_name).
    pub name: Vec<u16>,
}

impl KeyObject {
    /// What its change notification is known by (nt::regnotify): its
    /// address, which is stable while the object lives.
    pub fn owner(&self) -> usize {
        self as *const Self as usize
    }
}

/// A copy of a name.
pub fn copy_name(s: &[u16]) -> Result<Vec<u16>, NtStatus> {
    copy(s).map_err(nomem)
}

/// The full name a key opened by `spelled` reports (KeyNameInformation):
/// each component of its stored full name `stored` (`\REGISTRY\...`) in
/// the case the caller spelled it, as long as the spelled path names the
/// key's own components; from the first that differs (a link followed,
/// a WOW64 redirection to WOW6432Node) the stored names. Windows gives
/// `\Registry\Machine\SOFTWARE\...` back for an NtOpenKey of that path
/// and `\REGISTRY\MACHINE\...` for the same key through RegOpenKeyExW,
/// which opens `\REGISTRY\MACHINE` (measured on 26200, issue #59).
pub fn display_name(stored: &[u16], spelled: &[u16]) -> Result<Vec<u16>, NtStatus> {
    let mut out = Vec::new();
    out.try_reserve_exact(stored.len()).map_err(|_| NtStatus::NO_MEMORY)?;
    let mut theirs = spelled.split(|&c| c == BACKSLASH).filter(|c| !c.is_empty());
    let mut matching = true;
    for ours in stored.split(|&c| c == BACKSLASH).filter(|c| !c.is_empty()) {
        let component = match theirs.next() {
            Some(t) if matching && same(t, ours) => t,
            _ => {
                matching = false;
                ours
            }
        };
        out.try_push(BACKSLASH).map_err(nomem)?;
        out.try_extend_from_slice(component).map_err(nomem)?;
    }
    Ok(out)
}

/// KEY_NAME_INFORMATION for the full name `name`: (the structure, its
/// fixed part's size).
pub fn name_information(name: &[u16]) -> Result<(Vec<u8>, usize), NtStatus> {
    let mut b = Bytes::new();
    b.u32(2 * name.len() as u32)?;
    b.wide(name)?;
    Ok((b.0, 4))
}

impl Drop for KeyObject {
    fn drop(&mut self) {
        // Its change notification ends first (waiting requests:
        // STATUS_NOTIFY_CLEANUP).
        super::regnotify::cleanup(self.owner());
        let id = self.id;
        let _ = with(|r| {
            r.release(id);
            Ok(())
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn s(v: &[u16]) -> String {
        String::from_utf16_lossy(v)
    }

    #[test]
    fn display_name_echoes_the_spelling_of_the_keys_own_components() {
        let stored = w("\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft");
        let d = |spelled: &str| s(&display_name(&stored, &w(spelled)).unwrap());
        assert_eq!(
            d("\\Registry\\Machine\\SOFTWARE\\Microsoft"),
            "\\Registry\\Machine\\SOFTWARE\\Microsoft"
        );
        assert_eq!(
            d("\\registry\\machine\\software\\microsoft\\"),
            "\\registry\\machine\\software\\microsoft"
        );
        // A component that is not the key's (a link, WOW6432Node): the
        // stored names from there on.
        assert_eq!(
            d("\\Registry\\Machine\\Other\\microsoft"),
            "\\Registry\\Machine\\SOFTWARE\\Microsoft"
        );
        assert_eq!(d(""), "\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft");
    }

    fn reg() -> Registry {
        let mut r = Registry::new().unwrap();
        r.load(
            "[\\Registry\\Machine\\SOFTWARE\\Microsoft]\n\"a\"=sz:x\n@=dword:0x10\n\
             [\\REGISTRY\\MACHINE\\software\\Beta]\n\
             [\\REGISTRY\\USER\\Old]\n\"v\"=dword:5\n\
             [\\REGISTRY\\USER\\Old\\Inner]\n\"w\"=dword:6\n",
            7,
        )
        .unwrap();
        r
    }

    /// A key takes a slot a deleted one left, and the table does not
    /// grow while a slot is free. Placing a key must not look for the
    /// hole: a mount creates keys one after another, and a scan of the
    /// table for each is quadratic over a registry's keys.
    #[test]
    fn a_new_key_takes_a_freed_slot_and_the_table_does_not_grow() {
        let mut r = reg();
        let user = r.lookup(ROOT, &w("USER")).unwrap();
        let (gone, _) = r.create(user, &w("Gone"), 0, &[], 9).unwrap();
        let slots = r.nodes.len();
        r.delete_key(gone, 9).unwrap();
        assert_eq!(r.free, vec![gone]);
        let (again, _) = r.create(user, &w("Again"), 0, &[], 9).unwrap();
        assert_eq!(again, gone);
        assert_eq!(r.nodes.len(), slots);
        assert!(r.free.is_empty());
        // And the next key does grow it: the hole is taken.
        let (third, _) = r.create(user, &w("Third"), 0, &[], 9).unwrap();
        assert_eq!(third, slots);
        assert_eq!(r.nodes.len(), slots + 1);
    }

    /// A slot freed while a key object still refers to it is free when
    /// that object goes, not before.
    #[test]
    fn a_slot_is_free_when_the_last_key_object_lets_go() {
        let mut r = reg();
        let user = r.lookup(ROOT, &w("USER")).unwrap();
        let (gone, _) = r.create(user, &w("Gone"), 0, &[], 9).unwrap();
        r.retain(gone);
        r.delete_key(gone, 9).unwrap();
        assert!(r.free.is_empty(), "a key object still refers to it");
        r.release(gone);
        assert_eq!(r.free, vec![gone]);
    }

    /// A freed slot the list had no room for is not lost: the next key
    /// that finds the list empty looks the holes up, once.
    #[test]
    fn a_freed_slot_the_list_could_not_keep_is_found_again() {
        let mut r = reg();
        let user = r.lookup(ROOT, &w("USER")).unwrap();
        let (gone, _) = r.create(user, &w("Gone"), 0, &[], 9).unwrap();
        let slots = r.nodes.len();
        r.delete_key(gone, 9).unwrap();
        // As a `free.try_push` that found no memory leaves it.
        r.free.clear();
        r.free_lost = true;
        let (again, _) = r.create(user, &w("Again"), 0, &[], 9).unwrap();
        assert_eq!(again, gone);
        assert_eq!(r.nodes.len(), slots);
        assert!(!r.free_lost);
    }

    /// `heap_use` counts every key and value, and the values' data.
    #[test]
    fn heap_use_counts_keys_values_and_data() {
        let r = reg();
        let u = r.heap_use();
        // ROOT, REGISTRY's MACHINE and USER, SOFTWARE, Microsoft, Beta,
        // Old, Inner: whatever the arena holds, every key at least once.
        assert!(u.keys >= 6, "{u:?}");
        assert_eq!(u.values, 4);
        // "x" (UTF-16 with its NUL) and three DWORDs.
        assert!(u.data >= 4 + 3 * 4, "{u:?}");
        assert!(u.bytes > u.data);
    }

    #[test]
    fn lookup_is_case_insensitive_and_preserving() {
        let r = reg();
        let path = w("\\registry\\machine\\SOFTWARE\\microsoft");
        let rest = Registry::absolute(&path).unwrap();
        let id = r.lookup(ROOT, rest).unwrap();
        assert_eq!(s(&r.full_name(id).unwrap()), "\\REGISTRY\\MACHINE\\SOFTWARE\\Microsoft");
        assert_eq!(
            r.lookup(ROOT, &w("MACHINE\\SOFTWARE\\")).unwrap(),
            r.lookup(ROOT, &w("machine\\software")).unwrap()
        );
        assert_eq!(r.lookup(ROOT, &w("MACHINE\\nope\\x")), Err(NtStatus::OBJECT_NAME_NOT_FOUND));
        assert_eq!(r.lookup(ROOT, &w("MACHINE\\\\x")), Err(NtStatus::OBJECT_NAME_INVALID));
        assert_eq!(Registry::absolute(&w("\\Device\\x")), Err(NtStatus::OBJECT_PATH_NOT_FOUND));
        assert_eq!(Registry::absolute(&w("Registry")), Err(NtStatus::OBJECT_PATH_SYNTAX_BAD));
        assert_eq!(Registry::absolute(&w("\\Registry")).unwrap(), &[] as &[u16]);
    }

    #[test]
    fn subkeys_in_name_order_values_in_set_order() {
        let mut r = reg();
        let sw = r.lookup(ROOT, &w("MACHINE\\SOFTWARE")).unwrap();
        r.create(sw, &w("alpha"), 0, &[], 1).unwrap();
        r.create(sw, &w("Zed"), 0, &[], 1).unwrap();
        let names: Vec<String> = (0..4)
            .map(|i| {
                let (b, _) = r.key_information(r.subkey(sw, i).unwrap(), 0).unwrap();
                s(&b[16..].chunks(2).map(|p| u16::from_le_bytes([p[0], p[1]])).collect::<Vec<_>>())
            })
            .collect();
        assert_eq!(names, ["alpha", "Beta", "Microsoft", "Zed"]);
        assert_eq!(r.subkey(sw, 4), Err(NtStatus::NO_MORE_ENTRIES));
        let ms = r.lookup(sw, &w("MICROSOFT")).unwrap();
        r.set_value(ms, &w("b"), 3, &[1], 2).unwrap();
        r.set_value(ms, &w("A"), 4, &[2, 0, 0, 0], 2).unwrap(); // replaces "a"
        let order: Vec<String> = (0..3).map(|i| s(&r.value_at(ms, i).unwrap().name)).collect();
        assert_eq!(order, ["a", "", "b"]);
        assert_eq!(r.value(ms, &w("a")).unwrap().kind, 4);
        r.delete_value(ms, &w(""), 3).unwrap();
        assert_eq!(r.delete_value(ms, &w(""), 3), Err(NtStatus::OBJECT_NAME_NOT_FOUND));
    }

    #[test]
    fn create_rules() {
        let mut r = reg();
        let sw = r.lookup(ROOT, &w("MACHINE\\SOFTWARE")).unwrap();
        assert_eq!(r.create(sw, &w("x\\y"), 0, &[], 1), Err(NtStatus::OBJECT_NAME_NOT_FOUND));
        let (v, created) = r.create(sw, &w("v"), REG_OPTION_VOLATILE, &w("cls"), 1).unwrap();
        assert!(created);
        assert_eq!(r.create(sw, &w("V"), 0, &[], 1).unwrap(), (v, false));
        assert_eq!(r.create(v, &w("child"), 0, &[], 1), Err(CHILD_MUST_BE_VOLATILE));
        assert!(r.create(v, &w("child"), REG_OPTION_VOLATILE, &[], 1).unwrap().1);
        let (b, fixed) = r.key_information(v, 1).unwrap();
        assert_eq!(fixed, 24);
        assert_eq!(u32::from_le_bytes(b[12..16].try_into().unwrap()), 24 + 2); // ClassOffset
        assert_eq!(u32::from_le_bytes(b[16..20].try_into().unwrap()), 6); // ClassLength
    }

    #[test]
    fn deleted_keys_and_open_references() {
        let mut r = reg();
        let sw = r.lookup(ROOT, &w("MACHINE\\SOFTWARE")).unwrap();
        let ms = r.lookup(sw, &w("Microsoft")).unwrap();
        assert_eq!(r.delete_key(sw, 1), Err(CANNOT_DELETE));
        let machine = r.lookup(ROOT, &w("MACHINE")).unwrap();
        assert_eq!(r.delete_key(machine, 1), Err(CANNOT_DELETE));
        r.retain(ms);
        r.delete_key(ms, 1).unwrap();
        assert_eq!(r.value(ms, &w("a")).err(), Some(KEY_DELETED));
        assert_eq!(r.set_value(ms, &w("a"), 1, &[], 1), Err(KEY_DELETED));
        assert_eq!(r.lookup(sw, &w("Microsoft")), Err(NtStatus::OBJECT_NAME_NOT_FOUND));
        r.release(ms);
        assert_eq!(r.value(ms, &w("a")).err(), Some(NtStatus::INVALID_HANDLE));
        // The freed slot is reused.
        let (again, _) = r.create(sw, &w("New"), 0, &[], 1).unwrap();
        assert_eq!(again, ms);
    }

    #[test]
    fn information_layouts() {
        let r = reg();
        let ms = r.lookup(ROOT, &w("MACHINE\\SOFTWARE\\Microsoft")).unwrap();
        let v = r.value(ms, &w("a")).unwrap();
        let (partial, fixed) = value_information(v, 2).unwrap();
        assert_eq!((partial.len(), fixed), (12 + 4, 12));
        assert_eq!(&partial[4..12], &[1, 0, 0, 0, 4, 0, 0, 0]);
        let (full, _) = value_information(v, 1).unwrap();
        assert_eq!(u32::from_le_bytes(full[8..12].try_into().unwrap()), 24); // 20 + 2 -> 24
        assert_eq!(&full[24..28], &[b'x', 0, 0, 0]);
        let (full64, _) = value_information(v, 3).unwrap();
        assert_eq!(u32::from_le_bytes(full64[8..12].try_into().unwrap()), 24);
        let (b, _) = r.key_information(ms, 2).unwrap();
        assert_eq!(u32::from_le_bytes(b[32..36].try_into().unwrap()), 2); // values
        assert_eq!(u32::from_le_bytes(b[40..44].try_into().unwrap()), 4); // max data
        assert_eq!(fit(24, 12, 4), (0, NtStatus::BUFFER_TOO_SMALL));
        assert_eq!(fit(24, 12, 12), (12, NtStatus::BUFFER_OVERFLOW));
        assert_eq!(fit(24, 12, 64), (24, NtStatus::SUCCESS));
        assert_eq!(r.key_information(ms, 99).err(), Some(NtStatus::INVALID_INFO_CLASS));
    }

    #[test]
    fn processors() {
        let mut r = Registry::new().unwrap();
        let mut name = [0u8; 48];
        name[..9].copy_from_slice(b"  Gala Q9");
        let cpu = Processor {
            name,
            vendor: *b"GenuineIntel",
            family: 6,
            model: 85,
            stepping: 7,
            mhz: 2100,
        };
        r.add_processor(1, &cpu, 0).unwrap();
        let key = r
            .lookup(ROOT, &w("MACHINE\\HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\1"))
            .unwrap();
        let text = |v: &str| {
            let d = &r.value(key, &w(v)).unwrap().data;
            s(&d.chunks(2).map(|p| u16::from_le_bytes([p[0], p[1]])).collect::<Vec<_>>())
        };
        assert_eq!(text("ProcessorNameString"), "Gala Q9\0");
        assert_eq!(text("Identifier"), "Intel64 Family 6 Model 85 Stepping 7\0");
        assert_eq!(text("VendorIdentifier"), "GenuineIntel\0");
        assert_eq!(r.value(key, &w("~MHz")).unwrap().data, 2100u32.to_le_bytes());
    }

    #[test]
    fn a_second_seed_adds_to_the_first() {
        let mut r = reg();
        r.load("[\\Registry\\Machine\\SOFTWARE\\Microsoft]\n\"b\"=dword:3\n", 8).unwrap();
        let key = r.lookup(ROOT, &w("MACHINE\\SOFTWARE\\Microsoft")).unwrap();
        assert_eq!(
            r.value(key, &w("a")).unwrap().data,
            w("x\0").iter().flat_map(|u| u.to_le_bytes()).collect::<Vec<u8>>()
        );
        assert_eq!(r.value(key, &w("b")).unwrap().data, 3u32.to_le_bytes());
    }

    #[test]
    fn the_seed_loads() {
        let mut r = Registry::new().unwrap();
        r.load(SEED, 0).unwrap();
        let cv =
            r.lookup(ROOT, &w("MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion")).unwrap();
        assert_eq!(
            r.value(cv, &w("CurrentBuild")).unwrap().data,
            b"2\x006\x001\x000\x000\x00\x00\x00"
        );
    }

    /// What a program changes after boot (`reg()` is the boot's tree).
    fn change(r: &mut Registry) {
        r.recording = true;
        let sw = r.lookup(ROOT, &w("MACHINE\\SOFTWARE")).unwrap();
        let (k, _) = r.create(sw, &w("Gala"), 0, &w("cls"), 9).unwrap();
        r.set_value(k, &w("n"), 4, &[42, 0, 0, 0], 9).unwrap();
        r.set_value(k, &w("gone"), 1, &[0, 0], 9).unwrap();
        r.delete_value(k, &w("gone"), 9).unwrap();
        r.set_security(k, vec![1, 0, 4, 0x80]).unwrap();
        let (v, _) = r.create(k, &w("Vol"), REG_OPTION_VOLATILE, &[], 9).unwrap();
        r.set_value(v, &w("x"), 4, &[1, 0, 0, 0], 9).unwrap();
        // A boot key changed, another deleted.
        let ms = r.lookup(sw, &w("Microsoft")).unwrap();
        r.set_value(ms, &w("a"), 1, &[b'y', 0], 9).unwrap();
        let beta = r.lookup(sw, &w("Beta")).unwrap();
        r.delete_key(beta, 9).unwrap();
        // A boot key renamed, with its boot subkey; a new key renamed.
        let old = r.lookup(ROOT, &w("USER\\Old")).unwrap();
        r.rename(old, &w("New"), 9).unwrap();
        let (t, _) = r.create(k, &w("Temp"), 0, &[], 9).unwrap();
        r.set_value(t, &w("t"), 4, &[3, 0, 0, 0], 9).unwrap();
        r.rename(t, &w("Kept"), 9).unwrap();
    }

    /// A snapshot written as the log holds every change recorded before
    /// it: none is left to be appended after it. Left behind (the old
    /// way: the ops taken before the walk, more recorded meanwhile), a key
    /// created and renamed in that window comes back under its old name.
    #[test]
    fn a_snapshot_as_log_leaves_no_change_behind() {
        let make = |r: &mut Registry| {
            r.recording = true;
            let user = r.lookup(ROOT, &w("USER")).unwrap();
            let (b, _) = r.create(user, &w("Before"), 0, &[], 9).unwrap();
            r.set_value(b, &w("m"), 4, &[9, 0, 0, 0], 9).unwrap();
            r.rename(b, &w("After"), 9).unwrap();
        };
        let replay = |log: &[RegOp]| {
            let mut fresh = reg();
            for op in log {
                let _ = fresh.apply(op);
            }
            fresh
        };
        // The old way: a snapshot walked with the changes still recorded,
        // which a later sync appends.
        let mut r = reg();
        make(&mut r);
        let mut log = r.snapshot().unwrap();
        let (left, _) = r.take_ops();
        assert!(!left.is_empty());
        log.extend(left);
        let wrong = replay(&log);
        assert!(wrong.lookup(ROOT, &w("USER\\Before")).is_ok(), "the race's symptom");
        // As a log: nothing left; the replay is the registry's state.
        let mut r = reg();
        make(&mut r);
        let mut log = Vec::new();
        r.snapshot_as_log(|op| {
            log.push(op);
            Ok(())
        })
        .unwrap();
        assert!(!r.has_ops());
        let (left, lost) = r.take_ops();
        assert!(left.is_empty() && !lost);
        let right = replay(&log);
        assert!(right.lookup(ROOT, &w("USER\\Before")).is_err());
        let after = right.lookup(ROOT, &w("USER\\After")).unwrap();
        assert_eq!(right.value(after, &w("m")).unwrap().data, [9, 0, 0, 0]);
    }

    fn check(r: &Registry) {
        let k = r.lookup(ROOT, &w("MACHINE\\SOFTWARE\\Gala")).unwrap();
        assert_eq!(r.value(k, &w("n")).unwrap().data, [42, 0, 0, 0]);
        assert!(r.value(k, &w("gone")).is_err());
        assert_eq!(r.security(k).unwrap().0, Some(&[1u8, 0, 4, 0x80][..]));
        assert!(r.lookup(k, &w("Vol")).is_err(), "volatile keys are not kept");
        let ms = r.lookup(ROOT, &w("MACHINE\\SOFTWARE\\Microsoft")).unwrap();
        assert_eq!(r.value(ms, &w("a")).unwrap().data, [b'y', 0]);
        assert_eq!(r.value(ms, &[]).unwrap().data, [0x10, 0, 0, 0]);
        assert!(r.lookup(ROOT, &w("MACHINE\\SOFTWARE\\Beta")).is_err());
        assert!(r.lookup(ROOT, &w("USER\\Old")).is_err(), "a renamed boot key is gone");
        let new = r.lookup(ROOT, &w("USER\\New")).unwrap();
        assert_eq!(r.value(new, &w("v")).unwrap().data, [5, 0, 0, 0]);
        let inner = r.lookup(new, &w("Inner")).unwrap();
        assert_eq!(r.value(inner, &w("w")).unwrap().data, [6, 0, 0, 0]);
        assert!(r.lookup(k, &w("Temp")).is_err());
        let kept = r.lookup(k, &w("Kept")).unwrap();
        assert_eq!(r.value(kept, &w("t")).unwrap().data, [3, 0, 0, 0]);
    }

    /// A kernel handover's registry: without a change log the keys made,
    /// changed and deleted since boot are noted all the same
    /// (`mark_boot_done`), and `carry_each` applied over a fresh boot's
    /// keys gives the same registry, volatile keys included; with a log
    /// only the volatile keys are carried.
    #[test]
    fn a_handover_carries_the_changes_and_the_volatile_keys() {
        let mut r = reg();
        r.mark_boot_done();
        change(&mut r);
        r.recording = false;
        let carried = |r: &Registry, all| {
            let mut ops = Vec::new();
            r.carry_each(all, |op, v| {
                ops.push((op, v));
                Ok(())
            })
            .unwrap();
            ops
        };
        let ops = carried(&r, true);
        let mut next = reg();
        next.mark_boot_done();
        for (op, v) in &ops {
            next.apply_as(op, *v).unwrap();
        }
        let vol = next.lookup(ROOT, &w("MACHINE\\SOFTWARE\\Gala\\Vol")).unwrap();
        assert!(next.nodes[vol].as_ref().unwrap().volatile);
        assert_eq!(next.value(vol, &w("x")).unwrap().data, [1, 0, 0, 0]);
        // The rest is what a log's replay gives (`check`, which wants no
        // volatile key: gone once deleted).
        next.delete_key(vol, 9).unwrap();
        check(&next);
        // Carried again from the next kernel: the same changes.
        let mut again = reg();
        for (op, v) in &ops {
            again.apply_as(op, *v).unwrap();
        }
        assert_eq!(carried(&again, true), ops);
        // With a log (`persist`): the volatile keys alone.
        let only: Vec<_> = carried(&r, false);
        assert!(!only.is_empty() && only.iter().all(|(_, v)| *v));
        // Without `mark_boot_done` a change is a boot key's: nothing to
        // carry but the volatile keys.
        let mut untracked = reg();
        let sw = untracked.lookup(ROOT, &w("MACHINE\\SOFTWARE")).unwrap();
        untracked.create(sw, &w("Early"), 0, &[], 9).unwrap();
        assert!(carried(&untracked, true).is_empty());
    }

    /// A key deleted while open comes back as a deleted key its object
    /// alone refers to: STATUS_KEY_DELETED, freed with that object.
    #[test]
    fn a_deleted_key_is_adopted_as_deleted() {
        let mut r = reg();
        let k = r.adopt_key(&[], true).unwrap();
        assert!(r.is_deleted(k));
        assert_eq!(r.value(k, &[]).err(), Some(KEY_DELETED));
        r.release(k);
        assert!(r.nodes[k].is_none());
        let by_name = r.adopt_key(&w("\\REGISTRY\\MACHINE\\SOFTWARE\\Beta"), false).unwrap();
        assert!(!r.is_deleted(by_name));
        assert_eq!(r.nodes[by_name].as_ref().unwrap().opens, 1);
        assert!(r.adopt_key(&w("\\REGISTRY\\MACHINE\\Nowhere"), false).is_err());
    }

    #[test]
    fn rename_rules() {
        let mut r = reg();
        let sw = r.lookup(ROOT, &w("MACHINE\\SOFTWARE")).unwrap();
        let beta = r.lookup(sw, &w("Beta")).unwrap();
        // A sibling's name or its own, in any case; a hive root.
        assert_eq!(r.rename(beta, &w("MICROSOFT"), 1), Err(CANNOT_DELETE));
        assert_eq!(r.rename(beta, &w("beta"), 1), Err(CANNOT_DELETE));
        let machine = r.lookup(ROOT, &w("MACHINE")).unwrap();
        assert_eq!(r.rename(machine, &w("M2"), 1), Err(CANNOT_DELETE));
        assert_eq!(r.rename(ROOT, &w("R"), 1), Err(CANNOT_DELETE));
        for bad in ["", "a\\b"] {
            assert_eq!(r.rename(beta, &w(bad), 1), Err(NtStatus::INVALID_PARAMETER));
        }
        let long: Vec<u16> = core::iter::repeat_n(u16::from(b'x'), 256).collect();
        assert_eq!(r.rename(beta, &long, 1), Err(NtStatus::INVALID_PARAMETER));
        // Renamed: found by its new name only, in name order, its time set.
        r.rename(beta, &w("Zulu"), 5).unwrap();
        assert_eq!(s(&r.full_name(beta).unwrap()), "\\REGISTRY\\MACHINE\\SOFTWARE\\Zulu");
        assert_eq!(r.lookup(sw, &w("zulu")).unwrap(), beta);
        assert!(r.lookup(sw, &w("Beta")).is_err());
        assert_eq!(r.subkey(sw, 1).unwrap(), beta);
        let (b, _) = r.key_information(beta, 0).unwrap();
        assert_eq!(u64::from_le_bytes(b[..8].try_into().unwrap()), 5);
        r.rename(beta, &w("Alpha"), 6).unwrap();
        assert_eq!(r.subkey(sw, 0).unwrap(), beta);
        // A deleted key cannot be renamed.
        r.retain(beta);
        r.delete_key(beta, 7).unwrap();
        assert_eq!(r.rename(beta, &w("Again"), 8), Err(KEY_DELETED));
    }

    #[test]
    fn a_key_s_hive_is_named_by_the_key_two_levels_under_the_root() {
        let r = reg();
        let machine = r.lookup(ROOT, &w("MACHINE")).unwrap();
        let sw = r.lookup(ROOT, &w("MACHINE\\SOFTWARE")).unwrap();
        let ms = r.lookup(sw, &w("Microsoft")).unwrap();
        assert_eq!(r.hive(ms), Ok(sw));
        assert_eq!(r.hive(sw), Ok(sw));
        assert_eq!(r.hive(machine), Ok(machine));
        assert_eq!(r.hive(ROOT), Ok(ROOT));
    }

    #[test]
    fn changes_are_noted_with_the_key_and_its_ancestors() {
        let mut r = reg();
        let sw = r.lookup(ROOT, &w("MACHINE\\SOFTWARE")).unwrap();
        let machine = r.lookup(ROOT, &w("MACHINE")).unwrap();
        let ms = r.lookup(sw, &w("Microsoft")).unwrap();
        // Nothing is noted while no watch exists.
        r.set_value(ms, &w("x"), 4, &[0; 4], 1).unwrap();
        assert_eq!(r.take_changes(), (vec![], false));
        r.noting = true;
        r.set_value(ms, &w("x"), 4, &[1; 4], 1).unwrap();
        // The same type and data again: no change.
        r.set_value(ms, &w("x"), 4, &[1; 4], 1).unwrap();
        let (k, _) = r.create(ms, &w("Sub"), 0, &[], 1).unwrap();
        r.rename(k, &w("Sub2"), 1).unwrap();
        r.delete_value(ms, &w("x"), 1).unwrap();
        r.set_security(ms, vec![1]).unwrap();
        r.delete_key(k, 1).unwrap();
        let chain = |ids: &[KeyId]| ids.to_vec();
        let at_ms = chain(&[ms, sw, machine, ROOT]);
        let at_k = chain(&[k, ms, sw, machine, ROOT]);
        let (changes, lost) = r.take_changes();
        assert!(!lost);
        // The key's deletion is marked as such on its own change only.
        let want = [
            (at_ms.clone(), REG_NOTIFY_CHANGE_LAST_SET, false),
            (at_ms.clone(), REG_NOTIFY_CHANGE_NAME, false),
            (at_k.clone(), REG_NOTIFY_CHANGE_NAME, false),
            (at_ms.clone(), REG_NOTIFY_CHANGE_NAME, false),
            (at_ms.clone(), REG_NOTIFY_CHANGE_LAST_SET, false),
            (at_ms.clone(), REG_NOTIFY_CHANGE_SECURITY | REG_NOTIFY_CHANGE_ATTRIBUTES, false),
            (at_k, REG_NOTIFY_CHANGE_NAME, true),
            (at_ms, REG_NOTIFY_CHANGE_NAME, false),
        ];
        let got: Vec<(Vec<KeyId>, u32, bool)> =
            changes.into_iter().map(|c| (c.chain, c.bits, c.deleted)).collect();
        assert_eq!(got, want);
    }

    #[test]
    fn registry_changes_replay_over_the_boot_keys() {
        let mut r = reg();
        change(&mut r);
        let (ops, lost) = r.take_ops();
        assert!(!lost);
        let mut next = reg();
        for op in &ops {
            next.apply(op).unwrap();
        }
        check(&next);
        assert!(!next.has_ops());
    }

    #[test]
    fn a_registry_snapshot_replays_to_the_same_state() {
        let mut r = reg();
        change(&mut r);
        let snap = r.snapshot().unwrap();
        let mut next = reg();
        for op in &snap {
            next.apply(op).unwrap();
        }
        check(&next);
        assert_eq!(next.snapshot().unwrap(), snap);
    }
}
