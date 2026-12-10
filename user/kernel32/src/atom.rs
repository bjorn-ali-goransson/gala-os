//! The atom tables, as documented: the global one (GlobalAddAtomW/A,
//! GlobalFindAtomW/A, GlobalDeleteAtom, GlobalGetAtomNameW/A) and the
//! process's local one (AddAtomW/A, FindAtomW/A, DeleteAtom,
//! GetAtomNameW/A, InitAtomTable). An integer atom (MAKEINTATOM, or a
//! "#1234" string) is its own value (1..0xBFFF); a string atom is 0xC000
//! plus its slot, found case-insensitively, counted by references (each add
//! one, each delete one; the last delete frees it). GetAtomName copies as
//! much of the name as fits with its NUL (Wine's atom.c tests record that
//! of Windows' local table) and returns the characters copied. ANSI names
//! are the ANSI code page's (UTF-8 in gala). Delphi's VCL makes its
//! window-property atoms with the global table as it starts; Office's
//! React Native UI (OfficeC2RClient.exe) imports the local functions.
//!
//! How many: a table holds `SLOTS` string atoms, which is not a number
//! chosen here but every value an atom has left for strings,
//! 0x10000 - 0xC000 = 16384, which is what Windows holds (`atom_test`).
//! Office's UI asks for several hundred as it starts. The slots are
//! grown on the process heap as they are asked for, and each name is
//! kept at its own length, so a program that adds a dozen atoms pays
//! for a dozen; a name is matched through a hash of its folded
//! characters, so filling the table is not quadratic. A freed slot is
//! where the next new name goes.
//!
//! Limit: the global table is the process's own too; Windows keeps one
//! per session (NtAddAtom), so another process does not see its atoms
//! (TODO: the session's table in the kernel, ROADMAP AG). The local table
//! has the same number of slots whatever InitAtomTable asks, which asks
//! for hash buckets rather than for room.

use super::buf::Buf;
use super::heap;
use super::*;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

/// Every value an atom has left for strings.
const SLOTS: usize = 0x1_0000 - STRING_BASE as usize;
const MAX_NAME: usize = 255;
const STRING_BASE: u16 = 0xC000;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;

/// A bucket whose slot was freed: probing goes on past it.
const TOMB: u32 = u32::MAX;

/// The buckets a table starts with, and the load they are kept under
/// (a quarter, counting the freed ones, so probes stay short).
const FIRST_BUCKETS: usize = 64;

#[derive(Clone, Copy)]
struct Slot {
    refs: u32,
    len: u16,
    /// The name on the process heap, `len` characters; null when free.
    name: *mut u16,
}

/// The slots, the hash over them, and the slots given back.
struct Store {
    slots: Buf<Slot>,
    /// Open addressing over `slots`: a slot's index plus one, 0 where
    /// nothing was ever put, TOMB where what was there was freed.
    buckets: Buf<u32>,
    /// Buckets in use, the tombs among them: what the load is measured
    /// against.
    used: usize,
    /// Slots holding a name.
    live: usize,
    /// Slots whose name was freed, newest first.
    freed: Buf<u32>,
}

struct Table {
    lock: AtomicBool,
    store: UnsafeCell<Store>,
    /// The ledger's name when the table is full.
    full: &'static [u8],
    /// ...and when the heap, not the table, is what ran out.
    no_memory: &'static [u8],
    /// The ledger's name, without its number, when the table grows.
    grew: &'static [u8],
}

// SAFETY: `store` is only used under `lock`.
unsafe impl Sync for Table {}

impl Store {
    const fn new() -> Self {
        Store { slots: Buf::new(), buckets: Buf::new(), used: 0, live: 0, freed: Buf::new() }
    }
}

static GLOBAL: Table = Table {
    lock: AtomicBool::new(false),
    store: UnsafeCell::new(Store::new()),
    full: b"kernel32.dll!GlobalAddAtomW(table full)",
    no_memory: b"kernel32.dll!GlobalAddAtomW(out of memory)",
    grew: b"kernel32.dll!GlobalAddAtomW(the atom table grew to ",
};

static LOCAL: Table = Table {
    lock: AtomicBool::new(false),
    store: UnsafeCell::new(Store::new()),
    full: b"kernel32.dll!AddAtomW(table full)",
    no_memory: b"kernel32.dll!AddAtomW(out of memory)",
    grew: b"kernel32.dll!AddAtomW(the atom table grew to ",
};

/// A name's hash, folded as the matching is (FNV-1a).
fn hash(text: &[u16]) -> usize {
    let mut h: u32 = 0x811c_9dc5;
    for &c in text {
        h ^= u32::from(fold(c));
        h = h.wrapping_mul(0x0100_0193);
    }
    h as usize
}

/// `<table>(the atom table grew to <n>)` in the ledger, the number in
/// the name and not only the detail, so a run that grew the table more
/// than once keeps a row for each size: that is the only measure of how
/// many atoms a program needed, and one that never outgrew the first
/// sixteen leaves none (user32's class table is recorded the same way).
/// Not a gap, so it is recorded as "other".
fn grew(prefix: &[u8], names: usize) {
    let mut text = [0u8; 96];
    if prefix.len() + 21 > text.len() {
        return;
    }
    text[..prefix.len()].copy_from_slice(prefix);
    let mut at = prefix.len();
    let mut digits = [0u8; 20];
    let mut i = digits.len();
    let mut left = names;
    loop {
        i -= 1;
        digits[i] = b'0' + (left % 10) as u8;
        left /= 10;
        if left == 0 {
            break;
        }
    }
    for &d in &digits[i..] {
        text[at] = d;
        at += 1;
    }
    text[at] = b')';
    note(&text[..at + 1], names as u64);
}

/// A copy of `text` on the process heap, or null.
fn alloc_name(text: &[u16]) -> *mut u16 {
    let p = heap::HeapAlloc(heap::GetProcessHeap(), 0, (text.len() * 2).max(2)).cast::<u16>();
    if p.is_null() {
        return p;
    }
    // SAFETY: `text.len()` characters were just allocated.
    unsafe { core::ptr::copy_nonoverlapping(text.as_ptr(), p, text.len()) };
    p
}

fn free_name(p: *mut u16) {
    heap::HeapFree(heap::GetProcessHeap(), 0, p.cast());
}

/// A live slot's name.
fn name_of(slot: &Slot) -> &[u16] {
    if slot.name.is_null() {
        return &[];
    }
    // SAFETY: a live slot's name is `len` characters on the heap, and
    // it lives as long as the slot holds it.
    unsafe { core::slice::from_raw_parts(slot.name, usize::from(slot.len)) }
}

impl Store {
    /// The bucket holding `text`, and the slot it names.
    fn bucket_of(&self, text: &[u16]) -> Option<(usize, usize)> {
        let buckets = self.buckets.as_slice();
        if buckets.is_empty() {
            return None;
        }
        let mask = buckets.len() - 1;
        let mut b = hash(text) & mask;
        for _ in 0..buckets.len() {
            match buckets[b] {
                0 => return None,
                TOMB => {}
                v => {
                    let i = v as usize - 1;
                    let slot = self.slots.as_slice()[i];
                    if slot.refs > 0 && same(&slot, text) {
                        return Some((b, i));
                    }
                }
            }
            b = (b + 1) & mask;
        }
        None
    }

    /// Lay the buckets out again, dropping the tombs and making room
    /// for one more name; false if the heap refused.
    fn rehash(&mut self, name: &[u8]) -> bool {
        let want = ((self.live + 1) * 4).next_power_of_two().max(FIRST_BUCKETS);
        let want = want.max(self.buckets.len());
        let more = want - self.buckets.len();
        if more > 0 && !self.buckets.reserve(more) {
            return false;
        }
        for b in self.buckets.as_mut_slice() {
            *b = 0;
        }
        for _ in 0..more {
            // Room was reserved above, so this cannot fail.
            self.buckets.push(0);
        }
        if more > 0 {
            // A quarter of the buckets is the names the table holds
            // before the next layout, and never more than it has
            // values for.
            grew(name, (want / 4).min(SLOTS));
        }
        let (slots, buckets) = (&self.slots, &mut self.buckets);
        let buckets = buckets.as_mut_slice();
        let mask = buckets.len() - 1;
        for (i, slot) in slots.as_slice().iter().enumerate() {
            if slot.refs == 0 {
                continue;
            }
            let mut b = hash(name_of(slot)) & mask;
            while buckets[b] != 0 {
                b = (b + 1) & mask;
            }
            buckets[b] = i as u32 + 1;
        }
        self.used = self.live;
        true
    }

    /// Put `slot` at the first bucket `text` probes to.
    fn insert(&mut self, text: &[u16], slot: usize) {
        let buckets = self.buckets.as_mut_slice();
        let mask = buckets.len() - 1;
        let mut b = hash(text) & mask;
        while buckets[b] != 0 && buckets[b] != TOMB {
            b = (b + 1) & mask;
        }
        if buckets[b] == 0 {
            self.used += 1;
        }
        buckets[b] = slot as u32 + 1;
    }

    /// AddAtom's slot for `text`: its own if it has one (one reference
    /// more), else a new one. None with `full` saying which wall was
    /// met -- the table's, or the heap's.
    fn add(&mut self, text: &[u16], grew_name: &[u8]) -> Result<usize, bool> {
        if let Some((_, i)) = self.bucket_of(text) {
            self.slots.as_mut_slice()[i].refs += 1;
            return Ok(i);
        }
        // The name first: a slot taken and then given back again would
        // leave the table's order harder to say than it is worth.
        let name = alloc_name(text);
        if name.is_null() {
            return Err(false);
        }
        if self.used * 4 >= self.buckets.len() && !self.rehash(grew_name) {
            free_name(name);
            return Err(false);
        }
        let slot = Slot { refs: 1, len: text.len() as u16, name };
        let i = if let Some(i) = self.freed.pop() {
            self.slots.as_mut_slice()[i as usize] = slot;
            i as usize
        } else if self.slots.len() == SLOTS {
            free_name(name);
            return Err(true);
        } else if !self.slots.push(slot) {
            free_name(name);
            return Err(false);
        } else {
            self.slots.len() - 1
        };
        self.live += 1;
        self.insert(text, i);
        Ok(i)
    }

    /// DeleteAtom: one reference less, and the name back to the heap
    /// with the last of them. False if the slot holds nothing.
    fn delete(&mut self, i: usize) -> bool {
        let Some(slot) = self.slots.as_slice().get(i).copied() else { return false };
        if slot.refs == 0 {
            return false;
        }
        if slot.refs > 1 {
            self.slots.as_mut_slice()[i].refs -= 1;
            return true;
        }
        if let Some((b, _)) = self.bucket_of(name_of(&slot)) {
            self.buckets.as_mut_slice()[b] = TOMB;
        }
        free_name(slot.name);
        self.slots.as_mut_slice()[i] = Slot { refs: 0, len: 0, name: core::ptr::null_mut() };
        self.live -= 1;
        // Without memory for the list the slot is simply never reused:
        // a leak of one slot, not a wrong answer.
        let _ = self.freed.push(i as u32);
        true
    }
}

impl Table {
    fn with<R>(&self, f: impl FnOnce(&mut Store) -> R) -> R {
        while self
            .lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
        // SAFETY: under the lock.
        let r = f(unsafe { &mut *self.store.get() });
        self.lock.store(false, Ordering::Release);
        r
    }

    /// AddAtom: the atom of `name`, added (or its count raised).
    fn add(&self, name: Option<Name<'_>>) -> u16 {
        match name {
            None => fail_with(ERROR_INVALID_PARAMETER, 0),
            Some(Name::Integer(v)) => v,
            Some(Name::Text(text)) => match self.with(|s| s.add(text, self.grew)) {
                Ok(i) => STRING_BASE + i as u16,
                Err(full) => {
                    if full {
                        unsupported(self.full, SLOTS as u64);
                    } else {
                        unsupported(self.no_memory, (text.len() * 2) as u64);
                    }
                    fail_with(ERROR_NOT_ENOUGH_MEMORY, 0)
                }
            },
        }
    }

    /// FindAtom: the atom of `name`, or 0 (ERROR_FILE_NOT_FOUND).
    fn find(&self, name: Option<Name<'_>>) -> u16 {
        match name {
            None => fail_with(ERROR_INVALID_PARAMETER, 0),
            Some(Name::Integer(v)) => v,
            Some(Name::Text(text)) => match self.with(|s| s.bucket_of(text).map(|(_, i)| i)) {
                Some(i) => STRING_BASE + i as u16,
                None => fail_with(ERROR_FILE_NOT_FOUND, 0),
            },
        }
    }

    /// DeleteAtom: one reference less (an integer atom: nothing); 0 on
    /// success, the atom itself if it is not in the table.
    fn delete(&self, atom: u16) -> u16 {
        if atom < STRING_BASE {
            return 0;
        }
        let i = usize::from(atom - STRING_BASE);
        if self.with(|s| s.delete(i)) { 0 } else { fail_with(ERROR_INVALID_HANDLE, atom) }
    }

    /// The atom's name ("#<n>" for an integer atom) into `text`; its
    /// length, or None (last error set).
    fn name(&self, atom: u16, text: &mut [u16; MAX_NAME]) -> Option<usize> {
        if atom == 0 {
            return fail_with(ERROR_INVALID_PARAMETER, None);
        }
        if atom < STRING_BASE {
            let mut digits = [0u8; 6];
            let mut v = atom;
            let mut k = digits.len();
            loop {
                k -= 1;
                digits[k] = b'0' + (v % 10) as u8;
                v /= 10;
                if v == 0 {
                    break;
                }
            }
            text[0] = u16::from(b'#');
            for (d, &c) in text[1..].iter_mut().zip(&digits[k..]) {
                *d = c.into();
            }
            return Some(1 + digits.len() - k);
        }
        let i = usize::from(atom - STRING_BASE);
        let found = self.with(|s| {
            s.slots.as_slice().get(i).filter(|slot| slot.refs > 0).map(|slot| {
                let name = name_of(slot);
                text[..name.len()].copy_from_slice(name);
                name.len()
            })
        });
        match found {
            Some(n) => Some(n),
            None => fail_with(ERROR_INVALID_HANDLE, None),
        }
    }

    /// GetAtomNameW: as much of the name as fits in `size` characters
    /// with its NUL; the characters copied, or 0.
    fn name_w(&self, atom: u16, buf: *mut u16, size: i32) -> u32 {
        if buf.is_null() || size <= 0 {
            return fail_with(ERROR_INVALID_PARAMETER, 0);
        }
        let mut text = [0u16; MAX_NAME];
        let Some(n) = self.name(atom, &mut text) else { return 0 };
        let n = n.min(size as usize - 1);
        // SAFETY: the caller's buffer of `size` characters.
        unsafe {
            core::ptr::copy_nonoverlapping(text.as_ptr(), buf, n);
            *buf.add(n) = 0;
        }
        n as u32
    }

    /// GetAtomNameA: the same in the ANSI code page, `size` bytes.
    fn name_a(&self, atom: u16, buf: *mut u8, size: i32) -> u32 {
        if buf.is_null() || size <= 0 {
            return fail_with(ERROR_INVALID_PARAMETER, 0);
        }
        let mut text = [0u16; MAX_NAME];
        let Some(n) = self.name(atom, &mut text) else { return 0 };
        let mut bytes = [0u8; 3 * MAX_NAME];
        let mut len = 0;
        for c in char::decode_utf16(text[..n].iter().copied()) {
            let mut b = [0u8; 4];
            let s = c.unwrap_or(char::REPLACEMENT_CHARACTER).encode_utf8(&mut b);
            bytes[len..len + s.len()].copy_from_slice(s.as_bytes());
            len += s.len();
        }
        let len = len.min(size as usize - 1);
        // SAFETY: the caller's buffer of `size` bytes.
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, len);
            *buf.add(len) = 0;
        }
        len as u32
    }
}

/// What an atom argument names.
enum Name<'a> {
    Integer(u16),
    Text(&'a [u16]),
}

/// MAKEINTATOM or "#<decimal>" (an integer atom), else the string;
/// None if invalid (0, too large, too long).
fn parse(text: &[u16]) -> Option<Name<'_>> {
    let digits = text.get(1..).unwrap_or(&[]);
    if text.first() == Some(&u16::from(b'#'))
        && !digits.is_empty()
        && digits.iter().all(|&c| (u16::from(b'0')..=u16::from(b'9')).contains(&c))
    {
        let mut v: u32 = 0;
        for &c in digits {
            v = v.saturating_mul(10).saturating_add(u32::from(c - u16::from(b'0')));
        }
        return (1..u32::from(STRING_BASE)).contains(&v).then_some(Name::Integer(v as u16));
    }
    (!text.is_empty() && text.len() <= MAX_NAME).then_some(Name::Text(text))
}

/// An integer atom passed as a pointer (MAKEINTATOM), if it is one.
fn integer(p: usize) -> Option<Option<Name<'static>>> {
    if p >> 16 != 0 {
        return None;
    }
    let v = p as u16;
    Some((1..STRING_BASE).contains(&v).then_some(Name::Integer(v)))
}

fn parse_w<'a>(name: *const u16) -> Option<Name<'a>> {
    if name.is_null() {
        return None;
    }
    if let Some(n) = integer(name as usize) {
        return n;
    }
    parse(wide_slice(name))
}

/// An ANSI name widened into `buf`, then parsed.
fn parse_a(name: *const u8, buf: &mut [u16; MAX_NAME + 1]) -> Option<Name<'_>> {
    if name.is_null() {
        return None;
    }
    if let Some(n) = integer(name as usize) {
        return n;
    }
    let n = super::sync::ansi_to_wide(name, buf)?;
    parse(&buf[..n])
}

fn fold(c: u16) -> u16 {
    if (u16::from(b'a')..=u16::from(b'z')).contains(&c) { c - 32 } else { c }
}

fn same(slot: &Slot, text: &[u16]) -> bool {
    slot.refs > 0
        && usize::from(slot.len) == text.len()
        && name_of(slot).iter().zip(text).all(|(&a, &b)| fold(a) == fold(b))
}

// ---- The global table -------------------------------------------------

#[unsafe(no_mangle)]
pub extern "system" fn GlobalAddAtomW(name: *const u16) -> u16 {
    GLOBAL.add(parse_w(name))
}

#[unsafe(no_mangle)]
pub extern "system" fn GlobalAddAtomA(name: *const u8) -> u16 {
    let mut buf = [0u16; MAX_NAME + 1];
    GLOBAL.add(parse_a(name, &mut buf))
}

#[unsafe(no_mangle)]
pub extern "system" fn GlobalFindAtomW(name: *const u16) -> u16 {
    GLOBAL.find(parse_w(name))
}

#[unsafe(no_mangle)]
pub extern "system" fn GlobalFindAtomA(name: *const u8) -> u16 {
    let mut buf = [0u16; MAX_NAME + 1];
    GLOBAL.find(parse_a(name, &mut buf))
}

#[unsafe(no_mangle)]
pub extern "system" fn GlobalDeleteAtom(atom: u16) -> u16 {
    GLOBAL.delete(atom)
}

#[unsafe(no_mangle)]
pub extern "system" fn GlobalGetAtomNameW(atom: u16, buf: *mut u16, size: i32) -> u32 {
    GLOBAL.name_w(atom, buf, size)
}

#[unsafe(no_mangle)]
pub extern "system" fn GlobalGetAtomNameA(atom: u16, buf: *mut u8, size: i32) -> u32 {
    GLOBAL.name_a(atom, buf, size)
}

// ---- The process's local table --------------------------------------

#[unsafe(no_mangle)]
pub extern "system" fn AddAtomW(name: *const u16) -> u16 {
    LOCAL.add(parse_w(name))
}

#[unsafe(no_mangle)]
pub extern "system" fn AddAtomA(name: *const u8) -> u16 {
    let mut buf = [0u16; MAX_NAME + 1];
    LOCAL.add(parse_a(name, &mut buf))
}

#[unsafe(no_mangle)]
pub extern "system" fn FindAtomW(name: *const u16) -> u16 {
    LOCAL.find(parse_w(name))
}

#[unsafe(no_mangle)]
pub extern "system" fn FindAtomA(name: *const u8) -> u16 {
    let mut buf = [0u16; MAX_NAME + 1];
    LOCAL.find(parse_a(name, &mut buf))
}

#[unsafe(no_mangle)]
pub extern "system" fn DeleteAtom(atom: u16) -> u16 {
    LOCAL.delete(atom)
}

#[unsafe(no_mangle)]
pub extern "system" fn GetAtomNameW(atom: u16, buf: *mut u16, size: i32) -> u32 {
    LOCAL.name_w(atom, buf, size)
}

#[unsafe(no_mangle)]
pub extern "system" fn GetAtomNameA(atom: u16, buf: *mut u8, size: i32) -> u32 {
    LOCAL.name_a(atom, buf, size)
}

/// InitAtomTable(nSize): the local table's hash size, which gala grows
/// of itself; TRUE as documented, and the table is left as it is.
#[unsafe(no_mangle)]
pub extern "system" fn InitAtomTable(_size: u32) -> Bool {
    1
}
