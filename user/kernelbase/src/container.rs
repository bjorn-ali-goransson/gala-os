//! App containers, kernelbase's part (ARCHITECTURE "App containers"): the
//! SIDs of packages and capabilities, made from their names; the user's list
//! of packages, which gives a SID its name again; and CreateAppContainerToken,
//! which makes a package's directories of named objects and the token that
//! keeps them. kernel32's CreateProcess and userenv's profiles are built on
//! it. What each does, its errors too, is Windows' (`appcontainer_test`).
//! Memory is the process heap's, so LocalFree and FreeSid free it.

use core::ffi::c_void;

use super::{RtlNtStatusToDosError, set_last_error, set_last_error_code};

#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum: u16,
    buffer: *mut u16,
}

#[repr(C)]
struct ObjectAttributes {
    length: u32,
    root: usize,
    name: *const UnicodeString,
    attributes: u32,
    descriptor: *const u8,
    quality: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SidAndAttributes {
    sid: *const u8,
    attributes: u32,
}

/// SECURITY_CAPABILITIES (winnt.h).
#[repr(C)]
pub struct SecurityCapabilities {
    package: *const u8,
    capabilities: *const SidAndAttributes,
    count: u32,
    reserved: u32,
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn RtlAllocateHeap(heap: usize, flags: u32, size: usize) -> *mut c_void;
    fn RtlFreeHeap(heap: usize, flags: u32, p: *mut c_void) -> u8;
    fn RtlFormatCurrentUserKeyPath(out: *mut UnicodeString) -> u32;
    fn RtlFreeUnicodeString(s: *mut UnicodeString);
    fn RtlConvertSidToUnicodeString(out: *mut UnicodeString, sid: *const u8, new: u8) -> u32;
    fn NtClose(h: usize) -> u32;
    fn NtOpenProcessToken(process: isize, access: u32, token: *mut usize) -> u32;
    fn NtQueryInformationToken(
        token: usize,
        class: u32,
        out: *mut u8,
        length: u32,
        needed: *mut u32,
    ) -> u32;
    fn NtCreateLowBoxToken(
        new: *mut usize,
        token: usize,
        access: u32,
        attributes: *const ObjectAttributes,
        package: *const u8,
        count: u32,
        capabilities: *const SidAndAttributes,
        handle_count: u32,
        handles: *const usize,
    ) -> u32;
    fn NtCreateDirectoryObject(
        handle: *mut usize,
        access: u32,
        attributes: *const ObjectAttributes,
    ) -> u32;
    fn NtCreateSymbolicLinkObject(
        handle: *mut usize,
        access: u32,
        attributes: *const ObjectAttributes,
        target: *const UnicodeString,
    ) -> u32;
    fn NtOpenKey(handle: *mut usize, access: u32, attributes: *const ObjectAttributes) -> u32;
    fn NtCreateKey(
        handle: *mut usize,
        access: u32,
        attributes: *const ObjectAttributes,
        title: u32,
        class: *const UnicodeString,
        options: u32,
        disposition: *mut u32,
    ) -> u32;
    fn NtDeleteKey(h: usize) -> u32;
    fn NtSetValueKey(
        h: usize,
        name: *const UnicodeString,
        title: u32,
        kind: u32,
        data: *const u8,
        size: u32,
    ) -> u32;
    fn NtQueryValueKey(
        h: usize,
        name: *const UnicodeString,
        class: u32,
        out: *mut u8,
        length: u32,
        needed: *mut u32,
    ) -> u32;
}

const STATUS_SUCCESS: u32 = 0;
const STATUS_NAME_EXISTS: u32 = 0x4000_0000;
const STATUS_NO_MEMORY: u32 = 0xc000_0017;
const STATUS_NAME_NOT_FOUND: u32 = 0xc000_0034;

const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_ALREADY_EXISTS: u32 = 183;
const ERROR_NOT_APPCONTAINER: u32 = 4250;

const TOKEN_DUPLICATE: u32 = 2;
const TOKEN_QUERY: u32 = 8;
const TOKEN_ALL_ACCESS: u32 = 0x000f_01ff;
const TOKEN_USER: u32 = 1;
const TOKEN_GROUPS: u32 = 2;
const TOKEN_CAPABILITIES: u32 = 30;
const TOKEN_PACKAGE: u32 = 31;

/// HRESULT_FROM_WIN32.
fn hresult(error: u32) -> i32 {
    if error == 0 { 0 } else { (0x8007_0000 | error) as i32 }
}

fn hresult_of(status: u32) -> i32 {
    // SAFETY: a plain call.
    hresult(unsafe { RtlNtStatusToDosError(status) })
}

/// The process environment block.
fn peb() -> usize {
    let peb: usize;
    // SAFETY: the TEB's pointer to it.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        core::arch::asm!("mov {}, gs:[0x60]", out(reg) peb, options(nostack, preserves_flags, readonly));
        #[cfg(target_arch = "x86")]
        core::arch::asm!("mov {}, fs:[0x30]", out(reg) peb, options(nostack, preserves_flags, readonly));
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("ldr {}, [x18, #0x60]", out(reg) peb, options(nostack, preserves_flags, readonly));
    }
    peb
}

/// PEB.ProcessHeap.
fn heap() -> usize {
    const AT: usize = if size_of::<usize>() == 8 { 0x30 } else { 0x18 };
    // SAFETY: the running process's PEB.
    unsafe { *((peb() + AT) as *const usize) }
}

/// PEB.SessionId.
fn session() -> u32 {
    const AT: usize = if size_of::<usize>() == 8 { 0x2c0 } else { 0x1d4 };
    // SAFETY: the running process's PEB.
    unsafe { *((peb() + AT) as *const u32) }
}

/// A block of the process heap, freed with this unless it is given away.
struct Block(*mut c_void);

impl Block {
    fn new(size: usize) -> Result<Block, u32> {
        // SAFETY: the process heap.
        let p = unsafe { RtlAllocateHeap(heap(), 0, size.max(1)) };
        if p.is_null() { Err(STATUS_NO_MEMORY) } else { Ok(Block(p)) }
    }

    fn give<T>(self) -> *mut T {
        let p = self.0;
        core::mem::forget(self);
        p.cast()
    }
}

impl Drop for Block {
    fn drop(&mut self) {
        // SAFETY: ours.
        unsafe { RtlFreeHeap(heap(), 0, self.0) };
    }
}

/// A handle, closed with this.
struct Owned(usize);

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: ours.
        unsafe { NtClose(self.0) };
    }
}

/// The characters of a NUL-terminated string (none for null).
fn chars<'a>(p: *const u16) -> &'a [u16] {
    if p.is_null() {
        return &[];
    }
    // SAFETY: the caller's string.
    unsafe {
        let mut n = 0;
        while *p.add(n) != 0 {
            n += 1;
        }
        core::slice::from_raw_parts(p, n)
    }
}

/// Text of at most `N` characters; what does not fit is an error when it is
/// used (`string`).
struct Text<const N: usize> {
    chars: [u16; N],
    len: usize,
}

impl<const N: usize> Text<N> {
    fn new() -> Self {
        Text { chars: [0; N], len: 0 }
    }

    fn put(&mut self, c: u16) {
        if let Some(slot) = self.chars.get_mut(self.len) {
            *slot = c;
        }
        self.len += 1;
    }

    fn text(&mut self, s: &str) -> &mut Self {
        s.encode_utf16().for_each(|c| self.put(c));
        self
    }

    fn wide(&mut self, s: &[u16]) -> &mut Self {
        s.iter().for_each(|&c| self.put(c));
        self
    }

    fn number(&mut self, v: u32) -> &mut Self {
        let mut divisor = 1_000_000_000;
        while divisor > 1 && v / divisor == 0 {
            divisor /= 10;
        }
        while divisor > 0 {
            self.put(u16::from(b'0') + (v / divisor % 10) as u16);
            divisor /= 10;
        }
        self
    }

    fn sid(&mut self, sid: *const u8) -> Result<&mut Self, u32> {
        let mut text = [0u16; 192];
        let mut s = UnicodeString {
            length: 0,
            maximum: size_of_val(&text) as u16,
            buffer: text.as_mut_ptr(),
        };
        // SAFETY: a SID, and room of that many bytes.
        let status = unsafe { RtlConvertSidToUnicodeString(&mut s, sid, 0) };
        if status != STATUS_SUCCESS {
            return Err(status);
        }
        Ok(self.wide(&text[..usize::from(s.length) / 2]))
    }

    /// The first `len` characters as an NT string.
    fn string(&self, len: usize) -> Result<UnicodeString, u32> {
        const STATUS_NAME_TOO_LONG: u32 = 0xc000_0106;
        if self.len > N {
            return Err(STATUS_NAME_TOO_LONG);
        }
        let bytes = (2 * len) as u16;
        Ok(UnicodeString { length: bytes, maximum: bytes, buffer: self.chars.as_ptr().cast_mut() })
    }
}

/// OBJECT_ATTRIBUTES of `name`.
fn attributes(name: &UnicodeString, bits: u32, descriptor: *const u8) -> ObjectAttributes {
    const OBJ_CASE_INSENSITIVE: u32 = 0x40;
    ObjectAttributes {
        length: size_of::<ObjectAttributes>() as u32,
        root: 0,
        name,
        attributes: OBJ_CASE_INSENSITIVE | bits,
        descriptor,
        quality: 0,
    }
}

// ---- SIDs ----

/// The most bytes a SID takes.
const MAX_SID: usize = 8 + 4 * 15;

/// A SID's sub-authorities, if it has authority 15 (packages and
/// capabilities).
fn package_parts(sid: *const u8, out: &mut [u32; 15]) -> Option<&[u32]> {
    // SAFETY: a SID: revision, count, the authority's six bytes, the parts.
    unsafe {
        let head: [u8; 8] = sid.cast::<[u8; 8]>().read();
        let n = usize::from(head[1]);
        if head[0] != 1 || n > 15 || head[2..] != [0, 0, 0, 0, 0, 15] {
            return None;
        }
        for (i, part) in out.iter_mut().enumerate().take(n) {
            *part = sid.add(8 + 4 * i).cast::<u32>().read_unaligned();
        }
        Some(&out[..n])
    }
}

/// The error a SID that should be a package's makes: none for S-1-15-2- and
/// seven parts more. A package within a package (four parts more), which gala
/// does not have, is as unknown as Windows finds one nobody made.
fn not_a_package(sid: *const u8) -> Option<u32> {
    match package_parts(sid, &mut [0; 15]) {
        Some([2, rest @ ..]) if rest.len() == 7 => None,
        Some([2, rest @ ..]) if rest.len() == 11 => Some(ERROR_FILE_NOT_FOUND),
        _ => Some(ERROR_NOT_APPCONTAINER),
    }
}

/// The bytes of a SID.
fn sid_bytes<'a>(sid: *const u8) -> &'a [u8] {
    // SAFETY: a SID, as long as its count of parts says.
    unsafe { core::slice::from_raw_parts(sid, 8 + 4 * usize::from(*sid.add(1))) }
}

/// A new SID on the heap.
fn new_sid(authority: u8, first: &[u32], hash: &[u32]) -> Result<Block, u32> {
    let parts = first.iter().chain(hash);
    let n = first.len() + hash.len();
    let block = Block::new(8 + 4 * n)?;
    let p = block.0.cast::<u8>();
    // SAFETY: a block of that size.
    unsafe {
        p.cast::<[u8; 8]>().write([1, n as u8, 0, 0, 0, 0, 0, authority]);
        for (i, &v) in parts.enumerate() {
            p.add(8 + 4 * i).cast::<u32>().write_unaligned(v);
        }
    }
    Ok(block)
}

/// SHA-256 (FIPS 180-4) of the characters' bytes, as the little-endian
/// numbers SIDs are made of.
fn sha256(text: impl Iterator<Item = u16>) -> [u32; 8] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    fn block(h: &mut [u32; 8], bytes: &[u8; 64]) {
        let mut w = [0u32; 64];
        for (w, b) in w.iter_mut().zip(bytes.chunks_exact(4)) {
            *w = u32::from_be_bytes([b[0], b[1], b[2], b[3]]);
        }
        for i in 16..64 {
            let (a, b) = (w[i - 15], w[i - 2]);
            let s0 = a.rotate_right(7) ^ a.rotate_right(18) ^ (a >> 3);
            let s1 = b.rotate_right(17) ^ b.rotate_right(19) ^ (b >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let mut v = *h;
        for i in 0..64 {
            let [a, b, c, d, e, f, g, last] = v;
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let one = last
                .wrapping_add(s1)
                .wrapping_add((e & f) ^ (!e & g))
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let two = s0.wrapping_add((a & b) ^ (a & c) ^ (b & c));
            v = [one.wrapping_add(two), a, b, c, d.wrapping_add(one), e, f, g];
        }
        for (h, v) in h.iter_mut().zip(v) {
            *h = h.wrapping_add(v);
        }
    }
    let mut h = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let (mut buffer, mut used, mut total) = ([0u8; 64], 0, 0u64);
    for c in text {
        buffer[used..used + 2].copy_from_slice(&c.to_le_bytes());
        used += 2;
        total += 2;
        if used == 64 {
            block(&mut h, &buffer);
            used = 0;
        }
    }
    buffer[used] = 0x80;
    buffer[used + 1..].fill(0);
    if used + 1 > 56 {
        block(&mut h, &buffer);
        buffer.fill(0);
    }
    buffer[56..].copy_from_slice(&(8 * total).to_be_bytes());
    block(&mut h, &buffer);
    h.map(u32::swap_bytes)
}

/// One character's other case, where that is one character too.
fn mapped(c: u16, to: impl Iterator<Item = char>) -> u16 {
    let mut units = [0u16; 2];
    let mut to = to;
    match (to.next(), to.next()) {
        (Some(one), None) if one.len_utf16() == 1 => one.encode_utf16(&mut units)[0],
        _ => c,
    }
}

fn lower(c: u16) -> u16 {
    char::from_u32(c.into()).map_or(c, |ch| mapped(c, ch.to_lowercase()))
}

fn upper(c: u16) -> u16 {
    char::from_u32(c.into()).map_or(c, |ch| mapped(c, ch.to_uppercase()))
}

/// AppContainerDeriveSidFromMoniker(name, *sid), an HRESULT: S-1-15-2- and
/// the first seven numbers of the hash of the name in small letters. userenv's
/// DeriveAppContainerSidFromAppContainerName is this.
#[unsafe(no_mangle)]
pub extern "system" fn AppContainerDeriveSidFromMoniker(
    name: *const u16,
    out: *mut *mut u8,
) -> i32 {
    const MAX_NAME: usize = 64;
    let name = chars(name);
    if name.is_empty() || name.len() > MAX_NAME || out.is_null() {
        return hresult(ERROR_INVALID_PARAMETER);
    }
    let hash = sha256(name.iter().map(|&c| lower(c)));
    match new_sid(15, &[2], &hash[..7]) {
        Ok(sid) => {
            // SAFETY: the caller's output.
            unsafe { *out = sid.give() };
            0
        }
        Err(status) => hresult_of(status),
    }
}

/// The capabilities Windows had before capabilities had names: S-1-15-3-1 and
/// on.
const NUMBERED: [&str; 12] = [
    "INTERNETCLIENT",
    "INTERNETCLIENTSERVER",
    "PRIVATENETWORKCLIENTSERVER",
    "PICTURESLIBRARY",
    "VIDEOSLIBRARY",
    "MUSICLIBRARY",
    "DOCUMENTSLIBRARY",
    "ENTERPRISEAUTHENTICATION",
    "SHAREDUSERCERTIFICATES",
    "REMOVABLESTORAGE",
    "APPOINTMENTS",
    "CONTACTS",
];

/// DeriveCapabilitySidsFromName(name, **groups, *group count, **capabilities,
/// *capability count): one of each, made of the hash of the name in capital
/// letters. Arrays and SIDs are freed with LocalFree.
#[unsafe(no_mangle)]
pub extern "system" fn DeriveCapabilitySidsFromName(
    name: *const u16,
    groups: *mut *mut *mut u8,
    group_count: *mut u32,
    capabilities: *mut *mut *mut u8,
    capability_count: *mut u32,
) -> i32 {
    let outputs = [groups.is_null(), group_count.is_null(), capabilities.is_null()];
    if name.is_null() || outputs.contains(&true) || capability_count.is_null() {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        return 0;
    }
    let name = chars(name);
    let hash = sha256(name.iter().map(|&c| upper(c)));
    let number = NUMBERED.iter().position(|known| {
        known.len() == name.len() && known.bytes().zip(name).all(|(a, &b)| u16::from(a) == upper(b))
    });
    let make = || -> Result<[Block; 4], u32> {
        let array = Block::new(size_of::<usize>())?;
        let group = new_sid(5, &[32], &hash)?;
        let own = match number {
            Some(i) => new_sid(15, &[3, i as u32 + 1], &[])?,
            None => new_sid(15, &[3, 1024], &hash)?,
        };
        Ok([array, group, Block::new(size_of::<usize>())?, own])
    };
    match make() {
        Ok([group_array, group, own_array, own]) => {
            let (group_array, own_array) =
                (group_array.give::<*mut u8>(), own_array.give::<*mut u8>());
            // SAFETY: the caller's outputs, and our arrays of one.
            unsafe {
                *group_array = group.give();
                *own_array = own.give();
                *groups = group_array;
                *group_count = 1;
                *capabilities = own_array;
                *capability_count = 1;
            }
            1
        }
        Err(status) => {
            set_last_error(status);
            0
        }
    }
}

// ---- Descriptors ----

const LOCAL_SYSTEM: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
const ADMINISTRATORS: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0];
const EVERYONE: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
const CREATOR_OWNER: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0];
const LOW_LABEL: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 16, 0, 0x10, 0, 0];

/// A self-relative security descriptor: a DACL, and a Low label for what a
/// container writes to.
struct Descriptor {
    bytes: [u8; Self::ROOM],
}

impl Descriptor {
    const HEAD: usize = 20;
    const LABEL: usize = 8 + 8 + LOW_LABEL.len();
    /// Twelve entries at most: no list here has more.
    const ROOM: usize = Self::HEAD + Self::LABEL + 8 + 12 * (8 + MAX_SID);

    /// `entries`: flags, mask and SID of what is allowed.
    fn new(entries: &[(u8, u32, &[u8])], low: bool) -> Descriptor {
        let mut d = Descriptor { bytes: [0; Self::ROOM] };
        let b = &mut d.bytes;
        // SE_SELF_RELATIVE, with SE_DACL_PRESENT and SE_SACL_PRESENT.
        let control = 0x8004 | if low { 0x10 } else { 0 };
        b[0] = 1;
        b[2..4].copy_from_slice(&u16::to_le_bytes(control));
        let mut at = Self::HEAD;
        if low {
            // SYSTEM_MANDATORY_LABEL_ACE, no write up.
            b[12..16].copy_from_slice(&(at as u32).to_le_bytes());
            at = Self::list(b, at, 0x11, &[(0, 1, &LOW_LABEL)]);
        }
        b[16..20].copy_from_slice(&(at as u32).to_le_bytes());
        Self::list(b, at, 0, entries);
        d
    }

    /// Writes an ACL of entries of `kind` at `start`; where it ends.
    fn list(b: &mut [u8], start: usize, kind: u8, entries: &[(u8, u32, &[u8])]) -> usize {
        let mut at = start + 8;
        for (flags, mask, sid) in entries {
            let size = 8 + sid.len();
            b[at] = kind;
            b[at + 1] = *flags;
            b[at + 2..at + 4].copy_from_slice(&(size as u16).to_le_bytes());
            b[at + 4..at + 8].copy_from_slice(&mask.to_le_bytes());
            b[at + 8..at + size].copy_from_slice(sid);
            at += size;
        }
        b[start] = 2;
        b[start + 2..start + 4].copy_from_slice(&((at - start) as u16).to_le_bytes());
        b[start + 4..start + 6].copy_from_slice(&(entries.len() as u16).to_le_bytes());
        at
    }
}

// ---- Tokens ----

/// What NtQueryInformationToken says of `class`.
fn query(token: usize, class: u32) -> Result<Block, u32> {
    const STATUS_BUFFER_TOO_SMALL: u32 = 0xc000_0023;
    const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xc000_0004;
    let mut size = 256;
    loop {
        let block = Block::new(size as usize)?;
        let mut needed = 0;
        // SAFETY: our block of that size.
        let status =
            unsafe { NtQueryInformationToken(token, class, block.0.cast(), size, &mut needed) };
        match status {
            STATUS_SUCCESS => return Ok(block),
            STATUS_BUFFER_TOO_SMALL | STATUS_INFO_LENGTH_MISMATCH if needed > size => size = needed,
            _ => return Err(status),
        }
    }
}

/// The entries of a TOKEN_GROUPS.
fn groups(block: &Block) -> &[SidAndAttributes] {
    // SAFETY: a count, then the array, aligned as its pointers are.
    unsafe {
        let n = *block.0.cast::<u32>() as usize;
        core::slice::from_raw_parts(block.0.cast::<usize>().add(1).cast(), n)
    }
}

/// The process's token.
fn process_token(access: u32) -> Result<Owned, u32> {
    let mut h = 0;
    // SAFETY: our output.
    let status = unsafe { NtOpenProcessToken(-1, access, &mut h) };
    if status == STATUS_SUCCESS { Ok(Owned(h)) } else { Err(status) }
}

/// The package of a container's token, `None` of another.
fn package_of(token: usize) -> Result<Option<[u8; MAX_SID]>, u32> {
    let info = query(token, TOKEN_PACKAGE)?;
    // SAFETY: a pointer to the SID, or null.
    let sid = unsafe { *info.0.cast::<*const u8>() };
    if sid.is_null() {
        return Ok(None);
    }
    let mut out = [0; MAX_SID];
    let bytes = sid_bytes(sid);
    out[..bytes.len()].copy_from_slice(bytes);
    Ok(Some(out))
}

/// Whether each of `a` is in `b` with the same attributes.
fn all_in(a: &[SidAndAttributes], b: &[SidAndAttributes]) -> bool {
    a.iter().all(|x| {
        b.iter().any(|y| x.attributes == y.attributes && sid_bytes(x.sid) == sid_bytes(y.sid))
    })
}

/// The directories a package's programs name objects in, open, and the links
/// among them.
struct Directories {
    package: Owned,
    global: Owned,
    rpc: Owned,
    _links: [Owned; 2],
}

/// Makes `\Sessions\<n>\AppContainerNamedObjects\<package>`, or opens it: open
/// to the token's user and logon session and to the package, whose links
/// `Local` and `Session` lead back to it, and whose `Global` and `RPC Control`
/// stand for the system's. They last as long as the package's tokens do: each
/// keeps the directories it is made with and the links in them.
fn directories(token: usize, package: *const u8) -> Result<Directories, u32> {
    const ALL: u32 = 0x000f_000f;
    const GENERIC_ALL: u32 = 0x1000_0000;
    /// Object and container inherit, inherit only.
    const PASSED_ON: u8 = 0xb;
    const LOGON_ID: u32 = 0xc000_0000;
    let user = query(token, TOKEN_USER)?;
    let held = query(token, TOKEN_GROUPS)?;
    // SAFETY: a TOKEN_USER starts with the SID's pointer.
    let user = sid_bytes(unsafe { *user.0.cast::<*const u8>() });
    let logon = groups(&held).iter().find(|g| g.attributes & LOGON_ID == LOGON_ID);
    // Without a logon session's SID, SYSTEM's entry twice.
    let logon = logon.map_or(&LOCAL_SYSTEM[..], |g| sid_bytes(g.sid));
    let package = sid_bytes(package);
    let entries = [
        (0, ALL, &LOCAL_SYSTEM[..]),
        (0, ALL, user),
        (0, ALL, logon),
        (0, ALL, package),
        (0, 0x0002_000f, &ADMINISTRATORS[..]),
        (0, 0x3, &EVERYONE[..]),
        (PASSED_ON, GENERIC_ALL, &LOCAL_SYSTEM[..]),
        (PASSED_ON, GENERIC_ALL, &CREATOR_OWNER[..]),
        (PASSED_ON, GENERIC_ALL, logon),
        (PASSED_ON, GENERIC_ALL, package),
    ];
    let mut path = Text::<300>::new();
    path.text("\\Sessions\\").number(session()).text("\\AppContainerNamedObjects\\");
    path.sid(package.as_ptr())?;
    let own = path.len;
    let made = make_directory(&path, &Descriptor::new(&entries, true))?;
    // The directories within get what this one passes on beside theirs.
    let within = Descriptor::new(&entries[..6], true);
    let mut sub = |name: &str| {
        path.len = own;
        make_directory(path.text(name), &within)
    };
    let (global, rpc) = (sub("\\Global")?, sub("\\RPC Control")?);
    let mut link = |name: &str| {
        path.len = own;
        path.text(name);
        let (link, target) = (path.string(path.len)?, path.string(own)?);
        let mut h = 0;
        // SAFETY: our strings and output.
        let status = unsafe {
            let attributes = attributes(&link, OBJ_OPENIF, core::ptr::null());
            NtCreateSymbolicLinkObject(&mut h, 0x000f_0001, &attributes, &target)
        };
        match status {
            STATUS_SUCCESS | STATUS_NAME_EXISTS => Ok(Owned(h)),
            _ => Err(status),
        }
    };
    let links = [link("\\Local")?, link("\\Session")?];
    Ok(Directories { package: made, global, rpc, _links: links })
}

const OBJ_OPENIF: u32 = 0x80;

/// Makes the directory `path`, or opens it.
fn make_directory<const N: usize>(path: &Text<N>, descriptor: &Descriptor) -> Result<Owned, u32> {
    let name = path.string(path.len)?;
    let mut h = 0;
    // SAFETY: our name, descriptor and output.
    let status = unsafe {
        let attributes = attributes(&name, OBJ_OPENIF, descriptor.bytes.as_ptr());
        NtCreateDirectoryObject(&mut h, 0x000f_000f, &attributes)
    };
    match status {
        STATUS_SUCCESS | STATUS_NAME_EXISTS => Ok(Owned(h)),
        _ => Err(status),
    }
}

enum Error {
    Win32(u32),
    Status(u32),
}

impl From<u32> for Error {
    fn from(status: u32) -> Error {
        Error::Status(status)
    }
}

/// CreateAppContainerToken(token, *SECURITY_CAPABILITIES, *new): `token` (null:
/// the process's) as a container's, a primary token. Of a token that is one
/// already, nothing is made (a null handle) if it is the same one's, and any
/// other is refused.
#[unsafe(no_mangle)]
pub extern "system" fn CreateAppContainerToken(
    token: usize,
    given: *const SecurityCapabilities,
    new: *mut usize,
) -> i32 {
    if given.is_null() || new.is_null() {
        set_last_error_code(ERROR_INVALID_PARAMETER);
        return 0;
    }
    // SAFETY: the caller's output and SECURITY_CAPABILITIES.
    let result = unsafe {
        *new = 0;
        contained(token, &*given)
    };
    match result {
        Ok(h) => {
            // SAFETY: as above.
            unsafe { *new = h };
            1
        }
        Err(Error::Win32(error)) => {
            set_last_error_code(error);
            0
        }
        Err(Error::Status(status)) => {
            set_last_error(status);
            0
        }
    }
}

fn contained(token: usize, given: &SecurityCapabilities) -> Result<usize, Error> {
    if given.package.is_null() || (given.count != 0 && given.capabilities.is_null()) {
        return Err(Error::Win32(ERROR_INVALID_PARAMETER));
    }
    if let Some(error) = not_a_package(given.package) {
        return Err(Error::Win32(error));
    }
    let own;
    let token = if token != 0 {
        token
    } else {
        own = process_token(TOKEN_DUPLICATE | TOKEN_QUERY)?;
        own.0
    };
    let capabilities = if given.count == 0 {
        &[]
    } else {
        // SAFETY: the caller's array.
        unsafe { core::slice::from_raw_parts(given.capabilities, given.count as usize) }
    };
    if capabilities.iter().any(|c| c.sid.is_null()) {
        return Err(Error::Win32(ERROR_INVALID_PARAMETER));
    }
    if let Some(package) = package_of(token)? {
        let held = query(token, TOKEN_CAPABILITIES)?;
        let held = groups(&held);
        let same = package.starts_with(sid_bytes(given.package))
            && held.len() == capabilities.len()
            && all_in(capabilities, held)
            && all_in(held, capabilities);
        return if same { Ok(0) } else { Err(Error::Win32(ERROR_INVALID_PARAMETER)) };
    }
    let kept = directories(token, given.package)?;
    let handles = [kept.package.0, kept.global.0, kept.rpc.0];
    let mut new = 0;
    // SAFETY: the caller's package and capabilities, our handles and output.
    let status = unsafe {
        NtCreateLowBoxToken(
            &mut new,
            token,
            TOKEN_ALL_ACCESS,
            core::ptr::null(),
            given.package,
            given.count,
            given.capabilities,
            handles.len() as u32,
            handles.as_ptr(),
        )
    };
    if status == STATUS_SUCCESS { Ok(new) } else { Err(status.into()) }
}

// ---- The user's list of packages ----

/// Where the list is below the user's key.
const LIST: &str = "\\Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\
                    \\CurrentVersion\\AppContainer\\Mappings\\";
const KEY_ALL_ACCESS: u32 = 0x000f_003f;
const KEY_READ: u32 = 0x0002_0019;
type Path = Text<400>;

/// The key of package `sid`, and how much of it is the user's own key (or
/// HKEY_USERS\.DEFAULT's, whose hive is there for a user without one).
fn entry(sid: *const u8) -> Result<(Path, usize), u32> {
    let mut user = UnicodeString { length: 0, maximum: 0, buffer: core::ptr::null_mut() };
    // SAFETY: our output.
    let status = unsafe { RtlFormatCurrentUserKeyPath(&mut user) };
    if status != STATUS_SUCCESS {
        return Err(status);
    }
    let mut path = Path::new();
    // SAFETY: the string made, freed once copied.
    unsafe {
        let text = core::slice::from_raw_parts(user.buffer, usize::from(user.length) / 2);
        path.wide(text);
        RtlFreeUnicodeString(&mut user);
    }
    if matches!(open_key(&path, KEY_READ), Err(STATUS_NAME_NOT_FOUND)) {
        path.len = 0;
        path.text("\\REGISTRY\\USER\\.DEFAULT");
    }
    let root = path.len;
    path.text(LIST).sid(sid)?;
    Ok((path, root))
}

fn open_key(path: &Path, access: u32) -> Result<Owned, u32> {
    let name = path.string(path.len)?;
    let mut h = 0;
    // SAFETY: our name and output.
    let status = unsafe { NtOpenKey(&mut h, access, &attributes(&name, 0, core::ptr::null())) };
    if status == STATUS_SUCCESS { Ok(Owned(h)) } else { Err(status) }
}

/// Creates key `path`, and those above it down from `root` that are missing;
/// whether it is new.
fn create_key(
    path: &Path,
    root: usize,
    descriptor: Option<&Descriptor>,
) -> Result<(Owned, bool), u32> {
    let create = |len: usize| -> Result<(Owned, bool), u32> {
        let last = len == path.len;
        let given = descriptor.filter(|_| last).map_or(core::ptr::null(), |d| d.bytes.as_ptr());
        let name = path.string(len)?;
        let (mut h, mut disposition) = (0, 0);
        // SAFETY: our name, descriptor and outputs.
        let status = unsafe {
            NtCreateKey(
                &mut h,
                if last { KEY_ALL_ACCESS } else { KEY_READ },
                &attributes(&name, 0, given),
                0,
                core::ptr::null(),
                0,
                &mut disposition,
            )
        };
        const CREATED_NEW: u32 = 1;
        if status == STATUS_SUCCESS {
            Ok((Owned(h), disposition == CREATED_NEW))
        } else {
            Err(status)
        }
    };
    match create(path.len) {
        Err(STATUS_NAME_NOT_FOUND) => {}
        done => return done,
    }
    for at in root + 1..path.len {
        if path.chars[at] == u16::from(b'\\')
            && let Err(status) = create(at)
            // Those the user may only read are there.
            && open_prefix(path, at).is_err()
        {
            return Err(status);
        }
    }
    create(path.len)
}

fn open_prefix(path: &Path, len: usize) -> Result<Owned, u32> {
    let mut to = Path::new();
    to.wide(&path.chars[..len]);
    open_key(&to, KEY_READ)
}

/// Sets REG_SZ value `name` of `key`.
fn set_text(key: &Owned, name: &str, value: &[u16]) -> Result<(), u32> {
    const REG_SZ: u32 = 1;
    let mut wide = Text::<16>::new();
    wide.text(name);
    let name = wide.string(wide.len)?;
    // SAFETY: the caller's text ends in a NUL, which is stored too.
    let status = unsafe {
        let size = 2 * (value.len() as u32 + 1);
        NtSetValueKey(key.0, &name, 0, REG_SZ, value.as_ptr().cast(), size)
    };
    if status == STATUS_SUCCESS { Ok(()) } else { Err(status) }
}

/// AppContainerRegisterSid(sid, name, title), an HRESULT: puts a package in the
/// user's list. One that is there keeps its name and gets the title
/// (ERROR_ALREADY_EXISTS).
#[unsafe(no_mangle)]
pub extern "system" fn AppContainerRegisterSid(
    sid: *const u8,
    name: *const u16,
    title: *const u16,
) -> i32 {
    const FULL: u32 = KEY_ALL_ACCESS;
    const INHERITED: u8 = 3;
    if sid.is_null() || chars(name).is_empty() || title.is_null() {
        return hresult(ERROR_INVALID_PARAMETER);
    }
    let register = || -> Result<bool, u32> {
        let user = query(process_token(TOKEN_QUERY)?.0, TOKEN_USER)?;
        // SAFETY: a TOKEN_USER starts with the SID's pointer.
        let user = sid_bytes(unsafe { *user.0.cast::<*const u8>() });
        let descriptor = Descriptor::new(
            &[
                (INHERITED, FULL, &LOCAL_SYSTEM[..]),
                (INHERITED, KEY_READ, &CREATOR_OWNER[..]),
                (INHERITED, FULL, &ADMINISTRATORS[..]),
                (INHERITED, FULL, user),
                (INHERITED, KEY_READ, sid_bytes(sid)),
            ],
            false,
        );
        let (path, root) = entry(sid)?;
        let (key, new) = create_key(&path, root, Some(&descriptor))?;
        set_text(&key, "DisplayName", chars(title))?;
        if new {
            set_text(&key, "Moniker", chars(name))?;
        }
        Ok(new)
    };
    match register() {
        Ok(true) => 0,
        Ok(false) => hresult(ERROR_ALREADY_EXISTS),
        Err(status) => hresult_of(status),
    }
}

/// AppContainerUnregisterSid(sid), an HRESULT: takes a package out of the
/// list.
#[unsafe(no_mangle)]
pub extern "system" fn AppContainerUnregisterSid(sid: *const u8) -> i32 {
    const DELETE: u32 = 0x0001_0000;
    if sid.is_null() {
        return hresult(ERROR_INVALID_PARAMETER);
    }
    let remove = |path: &Path| -> Result<(), u32> {
        let key = open_key(path, DELETE)?;
        // SAFETY: our handle.
        match unsafe { NtDeleteKey(key.0) } {
            STATUS_SUCCESS => Ok(()),
            status => Err(status),
        }
    };
    let result = entry(sid).and_then(|(mut path, _)| {
        // A profile's has a key within (userenv's CreateAppContainerProfile).
        let own = path.len;
        match remove(path.text("\\Children")) {
            Ok(()) | Err(STATUS_NAME_NOT_FOUND) => {}
            Err(status) => return Err(status),
        }
        path.len = own;
        remove(&path)
    });
    result.map_or_else(hresult_of, |()| 0)
}

/// AppContainerLookupMoniker(sid, *name), an HRESULT: a package's name, freed
/// with AppContainerFreeMemory.
#[unsafe(no_mangle)]
pub extern "system" fn AppContainerLookupMoniker(sid: *const u8, name: *mut *mut u16) -> i32 {
    /// KEY_VALUE_PARTIAL_INFORMATION: three numbers, then the data.
    const PARTIAL: u32 = 2;
    const HEAD: usize = 12;
    /// Names have 64 characters at most, but the list takes any.
    const ROOM: usize = HEAD + 2 * 1024;
    if sid.is_null() || name.is_null() {
        return hresult(ERROR_INVALID_PARAMETER);
    }
    if let Some(error) = not_a_package(sid) {
        return hresult(error);
    }
    let find = || -> Result<*mut u16, u32> {
        let (path, _) = entry(sid)?;
        let key = open_key(&path, KEY_READ)?;
        let mut wide = Text::<16>::new();
        wide.text("Moniker");
        let value = wide.string(wide.len)?;
        // The data, then a NUL more.
        let info = Block::new(ROOM + 2)?;
        let mut needed = 0;
        // SAFETY: our strings, and block of more than that size.
        unsafe {
            let p = info.0.cast::<u8>();
            let status = NtQueryValueKey(key.0, &value, PARTIAL, p, ROOM as u32, &mut needed);
            if status != STATUS_SUCCESS {
                return Err(status);
            }
            let size = *p.add(8).cast::<u32>() as usize & !1;
            core::ptr::copy(p.add(HEAD), p, size);
            p.add(size).cast::<u16>().write(0);
        }
        Ok(info.give())
    };
    match find() {
        Ok(found) => {
            // SAFETY: the caller's output.
            unsafe { *name = found };
            0
        }
        Err(status) => hresult_of(status),
    }
}

/// AppContainerFreeMemory(what AppContainerLookupMoniker gave).
#[unsafe(no_mangle)]
pub extern "system" fn AppContainerFreeMemory(p: *mut c_void) {
    if !p.is_null() {
        drop(Block(p));
    }
}
