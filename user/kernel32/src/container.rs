//! App containers, kernel32's part (ARCHITECTURE "App containers"): where the
//! programs of a package name their objects, what a token may answer to
//! (CheckTokenMembershipEx, CheckTokenCapability), and starting a program in a
//! container (PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES). The packages and
//! their tokens are kernelbase's.

use super::heap::{GetProcessHeap, HeapAlloc, HeapFree};
use super::*;
use core::sync::atomic::{AtomicPtr, Ordering};

#[cfg_attr(
    target_arch = "x86",
    link(name = "ntdll", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "ntdll", kind = "raw-dylib"))]
unsafe extern "system" {
    fn NtOpenProcessToken(process: isize, access: u32, token: *mut usize) -> u32;
    fn NtOpenThreadToken(thread: isize, access: u32, as_self: u8, token: *mut usize) -> u32;
    fn NtQueryInformationToken(
        token: usize,
        class: u32,
        info: *mut u32,
        length: u32,
        needed: *mut u32,
    ) -> u32;
    fn RtlConvertSidToUnicodeString(out: *mut UnicodeString, sid: *const u8, new: u8) -> u32;
    fn RtlEqualSid(a: *const u8, b: *const u8) -> u8;
}

#[cfg_attr(
    target_arch = "x86",
    link(name = "kernelbase", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernelbase", kind = "raw-dylib"))]
unsafe extern "system" {
    fn CreateAppContainerToken(token: usize, given: *const c_void, new: *mut usize) -> Bool;
    fn AppContainerLookupMoniker(sid: *const u8, name: *mut *mut u16) -> i32;
    fn AppContainerFreeMemory(p: *mut u16);
}

const TOKEN_QUERY: u32 = 8;
const TOKEN_USER: u32 = 1;
const TOKEN_GROUPS: u32 = 2;
const TOKEN_TYPE: u32 = 8;
const TOKEN_RESTRICTED_SIDS: u32 = 11;
const TOKEN_CAPABILITIES: u32 = 30;
const TOKEN_PACKAGE: u32 = 31;
const SE_GROUP_ENABLED: u32 = 4;
const SE_GROUP_USE_FOR_DENY_ONLY: u32 = 0x10;

const ERROR_ENVVAR_NOT_FOUND: u32 = 203;
const ERROR_NO_IMPERSONATION_TOKEN: u32 = 1309;
const ERROR_NOT_APPCONTAINER: u32 = 4250;

#[repr(C)]
struct SidAndAttributes {
    sid: *const u8,
    attributes: u32,
}

/// A block of the process heap.
struct Block(*mut c_void);

impl Drop for Block {
    fn drop(&mut self) {
        HeapFree(GetProcessHeap(), 0, self.0);
    }
}

/// A token's handle, closed with this.
pub(crate) struct Token(usize);

impl Token {
    pub(crate) fn handle(&self) -> usize {
        self.0
    }
}

impl Drop for Token {
    fn drop(&mut self) {
        CloseHandle(self.0 as Handle);
    }
}

/// What NtQueryInformationToken says of `class`; the error.
fn query(token: usize, class: u32) -> Result<Block, u32> {
    const STATUS_BUFFER_TOO_SMALL: u32 = 0xc000_0023;
    const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xc000_0004;
    let mut size = 512;
    loop {
        let block = Block(HeapAlloc(GetProcessHeap(), 0, size as usize));
        if block.0.is_null() {
            return Err(ERROR_NOT_ENOUGH_MEMORY);
        }
        let mut needed = 0;
        // SAFETY: our block of that size.
        let status =
            unsafe { NtQueryInformationToken(token, class, block.0.cast(), size, &mut needed) };
        match status {
            STATUS_SUCCESS => return Ok(block),
            STATUS_BUFFER_TOO_SMALL | STATUS_INFO_LENGTH_MISMATCH if needed > size => size = needed,
            // SAFETY: a plain call.
            _ => return Err(unsafe { RtlNtStatusToDosError(status) }),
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

/// The pointer a TOKEN_USER or TOKEN_APPCONTAINER_INFORMATION starts with.
fn sid_in(block: &Block) -> *const u8 {
    // SAFETY: as above.
    unsafe { *block.0.cast::<*const u8>() }
}

fn equal(a: *const u8, b: *const u8) -> bool {
    // SAFETY: two SIDs.
    unsafe { RtlEqualSid(a, b) != 0 }
}

/// The process's token, or the thread's if it has one and `effective`.
fn own_token(effective: bool) -> Result<Token, u32> {
    let mut h = 0;
    // SAFETY: our output.
    let status = unsafe {
        match NtOpenThreadToken(-2, TOKEN_QUERY, 1, &mut h) {
            STATUS_SUCCESS if effective => STATUS_SUCCESS,
            opened => {
                if opened == STATUS_SUCCESS {
                    CloseHandle(h as Handle);
                }
                NtOpenProcessToken(-1, TOKEN_QUERY, &mut h)
            }
        }
    };
    // SAFETY: a plain call.
    if status == STATUS_SUCCESS {
        Ok(Token(h))
    } else {
        Err(unsafe { RtlNtStatusToDosError(status) })
    }
}

/// Whether `sid` has authority 15 and its parts pass `ok`.
fn package_authority(sid: *const u8, ok: impl Fn(u32, usize) -> bool) -> bool {
    // SAFETY: a SID: revision, count, the authority's six bytes, the parts.
    unsafe {
        let head: [u8; 8] = sid.cast::<[u8; 8]>().read();
        head[0] == 1
            && head[1] > 1
            && head[2..] == [0, 0, 0, 0, 0, 15]
            && ok(sid.add(8).cast::<u32>().read_unaligned(), usize::from(head[1]))
    }
}

const CONTAINERS: &[u8] = b"AppContainerNamedObjects\\";

/// Text of a package's directory.
struct Path {
    len: usize,
    chars: [u16; 260],
}

impl Path {
    /// `AppContainerNamedObjects\<package>` after `before`.
    fn new(before: impl Iterator<Item = u16>, package: *const u8) -> Result<Path, u32> {
        let mut path = Path { len: 0, chars: [0; 260] };
        for c in before.chain(CONTAINERS.iter().map(|&b| b.into())) {
            *path.chars.get_mut(path.len).ok_or(ERROR_INVALID_PARAMETER)? = c;
            path.len += 1;
        }
        let rest = &mut path.chars[path.len..];
        let mut sid = UnicodeString {
            length: 0,
            maximum_length: size_of_val(rest) as u16,
            buffer: rest.as_mut_ptr(),
        };
        // SAFETY: a SID, and room of that many bytes.
        let status = unsafe { RtlConvertSidToUnicodeString(&mut sid, package, 0) };
        if status != STATUS_SUCCESS {
            // SAFETY: a plain call.
            return Err(unsafe { RtlNtStatusToDosError(status) });
        }
        path.len += usize::from(sid.length) / 2;
        Ok(path)
    }
}

/// The program's directory: null until asked for, `NONE` outside of a
/// container, else on the heap. A process stays what it was started as.
static OWN: AtomicPtr<Path> = AtomicPtr::new(core::ptr::null_mut());
const NONE: *mut Path = core::ptr::without_provenance_mut(align_of::<Path>());

/// The NT path of the directory an app container's program names its objects
/// in; `None` for a program outside.
pub(crate) fn own_directory() -> Option<&'static [u16]> {
    let mut own = OWN.load(Ordering::Acquire);
    if own.is_null() {
        let found = find_own().unwrap_or(NONE);
        own = match OWN.compare_exchange(own, found, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => found,
            Err(first) => {
                if found != NONE {
                    HeapFree(GetProcessHeap(), 0, found.cast());
                }
                first
            }
        };
    }
    if own == NONE {
        return None;
    }
    // SAFETY: made by `find_own`, never freed once here.
    let path = unsafe { &*own };
    Some(&path.chars[..path.len])
}

fn find_own() -> Option<*mut Path> {
    let info = query(own_token(false).ok()?.0, TOKEN_PACKAGE).ok()?;
    let package = sid_in(&info);
    if package.is_null() {
        return None;
    }
    let mut digits = [0u16; 10];
    let (mut n, mut v) = (digits.len(), super::sync::session_id());
    while n == digits.len() || v != 0 {
        n -= 1;
        digits[n] = u16::from(b'0') + (v % 10) as u16;
        v /= 10;
    }
    let session = "\\Sessions\\".encode_utf16().chain(digits[n..].iter().copied());
    let path = Path::new(session.chain([BACKSLASH]), package).ok()?;
    let p = HeapAlloc(GetProcessHeap(), 0, size_of::<Path>()).cast::<Path>();
    if p.is_null() {
        return None;
    }
    // SAFETY: a new block of that size.
    unsafe { p.write(path) };
    Some(p)
}

/// GetAppContainerNamedObjectPath(token, sid, characters, buffer, *needed):
/// the directory of the objects of `sid`'s package, `token`'s, or the
/// caller's, below the session's BaseNamedObjects.
#[unsafe(no_mangle)]
pub extern "system" fn GetAppContainerNamedObjectPath(
    token: usize,
    sid: *const u8,
    room: u32,
    buffer: *mut u16,
    needed: *mut u32,
) -> Bool {
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    if (token != 0 && !sid.is_null()) || needed.is_null() {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    let find = || -> Result<Path, u32> {
        if !sid.is_null() {
            return if package_authority(sid, |kind, parts| kind == 2 && parts == 8) {
                Path::new(core::iter::empty(), sid)
            } else {
                Err(ERROR_NOT_APPCONTAINER)
            };
        }
        let info = if token != 0 {
            query(token, TOKEN_PACKAGE)?
        } else {
            query(own_token(false)?.0, TOKEN_PACKAGE)?
        };
        let package = sid_in(&info);
        if package.is_null() {
            return Err(ERROR_NOT_APPCONTAINER);
        }
        Path::new(core::iter::empty(), package)
    };
    let path = match find() {
        Ok(path) => path,
        Err(e) => return fail_with(e, FALSE),
    };
    // SAFETY: the caller's outputs, of `room` characters.
    unsafe {
        *needed = path.len as u32 + 1;
        if buffer.is_null() || (room as usize) <= path.len {
            return fail_with(ERROR_INSUFFICIENT_BUFFER, FALSE);
        }
        core::ptr::copy_nonoverlapping(path.chars.as_ptr(), buffer, path.len);
        *buffer.add(path.len) = 0;
    }
    TRUE
}

/// CheckTokenMembershipEx(token, sid, flags, *member): whether the SID is the
/// user or an enabled group (not deny-only) of an impersonation token, and
/// among the restricting SIDs of a restricted one. A null token is the
/// caller's. An app container's belongs to nothing, unless
/// CTMF_INCLUDE_APPCONTAINER asks what the user in it does. advapi32's
/// CheckTokenMembership is this without flags.
#[unsafe(no_mangle)]
pub extern "system" fn CheckTokenMembershipEx(
    token: usize,
    sid: *const u8,
    flags: u32,
    member: *mut Bool,
) -> Bool {
    const INCLUDE_APPCONTAINER: u32 = 1;
    const TOKEN_IMPERSONATION: u32 = 2;
    if sid.is_null() || member.is_null() || flags & !INCLUDE_APPCONTAINER != 0 {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    let check = || -> Result<bool, u32> {
        let own;
        let token = if token != 0 {
            let mut kind = 0u32;
            let mut n = 0;
            // SAFETY: our 4-byte output.
            let status =
                unsafe { NtQueryInformationToken(token, TOKEN_TYPE, &mut kind, 4, &mut n) };
            if status != STATUS_SUCCESS {
                // SAFETY: a plain call.
                return Err(unsafe { RtlNtStatusToDosError(status) });
            }
            if kind != TOKEN_IMPERSONATION {
                return Err(ERROR_NO_IMPERSONATION_TOKEN);
            }
            token
        } else {
            own = own_token(true)?;
            own.0
        };
        if flags & INCLUDE_APPCONTAINER == 0 && !sid_in(&query(token, TOKEN_PACKAGE)?).is_null() {
            return Ok(false);
        }
        let deny_only = |g: &SidAndAttributes| g.attributes & SE_GROUP_USE_FOR_DENY_ONLY != 0;
        let user = query(token, TOKEN_USER)?;
        // SAFETY: a TOKEN_USER is a SID_AND_ATTRIBUTES.
        let user = unsafe { &*user.0.cast::<SidAndAttributes>() };
        let held = query(token, TOKEN_GROUPS)?;
        let mut held = groups(&held).iter();
        if !(equal(user.sid, sid) && !deny_only(user))
            && !held
                .any(|g| g.attributes & SE_GROUP_ENABLED != 0 && !deny_only(g) && equal(g.sid, sid))
        {
            return Ok(false);
        }
        let restricting = query(token, TOKEN_RESTRICTED_SIDS)?;
        let restricting = groups(&restricting);
        Ok(restricting.is_empty() || restricting.iter().any(|g| equal(g.sid, sid)))
    };
    answer(check(), member)
}

/// CheckTokenCapability(token, sid, *has): whether an app container's token
/// has the capability, enabled. Any other has them all. A null token is the
/// caller's.
#[unsafe(no_mangle)]
pub extern "system" fn CheckTokenCapability(token: usize, sid: *const u8, has: *mut Bool) -> Bool {
    if sid.is_null() || has.is_null() || !package_authority(sid, |kind, _| kind == 3) {
        return fail_with(ERROR_INVALID_PARAMETER, FALSE);
    }
    let check = || -> Result<bool, u32> {
        let own;
        let token = if token != 0 {
            token
        } else {
            own = own_token(true)?;
            own.0
        };
        if sid_in(&query(token, TOKEN_PACKAGE)?).is_null() {
            return Ok(true);
        }
        let held = query(token, TOKEN_CAPABILITIES)?;
        Ok(groups(&held).iter().any(|g| g.attributes & SE_GROUP_ENABLED != 0 && equal(g.sid, sid)))
    };
    answer(check(), has)
}

fn answer(result: Result<bool, u32>, out: *mut Bool) -> Bool {
    match result {
        Ok(yes) => {
            // SAFETY: the caller's output.
            unsafe { *out = if yes { TRUE } else { FALSE } };
            TRUE
        }
        Err(e) => fail_with(e, FALSE),
    }
}

/// The name of a package, freed with this.
pub(crate) struct Name(*mut u16);

impl Drop for Name {
    fn drop(&mut self) {
        // SAFETY: from AppContainerLookupMoniker.
        unsafe { AppContainerFreeMemory(self.0) };
    }
}

/// The token of a program started in the container `given` (a
/// SECURITY_CAPABILITIES) describes instead of with `token` (0: the caller's),
/// and its package's name, which the user's list of packages must have.
/// `None` where that token is the same container's already.
pub(crate) fn token_for(token: usize, given: usize) -> Result<Option<(Token, Name)>, u32> {
    if given == 0 {
        return Err(ERROR_INVALID_PARAMETER);
    }
    // SAFETY: the caller's SECURITY_CAPABILITIES, which starts with the
    // package's SID.
    let package = unsafe { *(given as *const *const u8) };
    if package.is_null() {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let mut name = core::ptr::null_mut();
    // SAFETY: the caller's SID, our output.
    let found = unsafe { AppContainerLookupMoniker(package, &mut name) };
    if found != 0 {
        // The error in the HRESULT.
        return Err(found as u32 & 0xffff);
    }
    let name = Name(name);
    let mut new = 0;
    // SAFETY: the caller's SECURITY_CAPABILITIES, our output.
    if unsafe { CreateAppContainerToken(token, given as *const c_void, &mut new) } == FALSE {
        return Err(GetLastError());
    }
    Ok((new != 0).then(|| (Token(new), name)))
}

/// Environment `block` as a program of package `name` has it: LOCALAPPDATA,
/// TEMP and TMP are its own folders. In memory FreeEnvironmentStringsW frees.
pub(crate) fn environment(block: *const u16, name: &Name) -> Result<*mut u16, u32> {
    const OWN: [(&str, &str); 3] =
        [("LOCALAPPDATA", "\\AC"), ("TEMP", "\\AC\\Temp"), ("TMP", "\\AC\\Temp")];
    let upper = |c: u16| if (0x61..=0x7a).contains(&c) { c - 32 } else { c };
    // Each variable, `NAME=value`, and its name.
    let variables = || {
        let mut at = block;
        core::iter::from_fn(move || {
            let variable = wide_slice(at);
            if variable.is_empty() {
                return None;
            }
            // SAFETY: past its NUL, within the block.
            at = unsafe { at.add(variable.len() + 1) };
            let equals = u16::from(b'=');
            let end = variable.iter().skip(1).position(|&c| c == equals);
            Some((variable, &variable[..end.map_or(variable.len(), |i| i + 1)]))
        })
    };
    let order = |a: &[u16], b: &str| a.iter().map(|&c| upper(c)).cmp(b.encode_utf16());
    let local = variables().find(|(_, n)| order(n, OWN[0].0).is_eq());
    let Some(local) = local.map(|(v, n)| &v[(n.len() + 1).min(v.len())..]) else {
        return Err(ERROR_ENVVAR_NOT_FOUND);
    };
    let package = wide_slice(name.0);
    // Each of the three is `NAME=<local>\Packages\<package>\AC\Temp` at most.
    let more = OWN.len() * (32 + local.len() + package.len() + 32);
    let units = variables().map(|(v, _)| v.len() + 1).sum::<usize>() + more + 2;
    let out = VirtualAlloc(core::ptr::null_mut(), units * 2, 0x3000, 4).cast::<u16>();
    if out.is_null() {
        return Err(ERROR_NOT_ENOUGH_MEMORY);
    }
    let mut n = 0;
    let mut put = |c: u16| {
        // SAFETY: `units` counts all that is put, and the zero after it.
        unsafe { *out.add(n) = c };
        n += 1;
    };
    // In the order of names, which `OWN` is in too.
    let mut kept =
        variables().filter(|(_, n)| !OWN.iter().any(|(o, _)| order(n, o).is_eq())).peekable();
    let mut left = OWN.iter().peekable();
    loop {
        let own_first = match (kept.peek(), left.peek()) {
            (Some((_, n)), Some((o, _))) => order(n, o).is_gt(),
            (_, own) => own.is_some(),
        };
        if own_first && let Some((name, folder)) = left.next() {
            name.encode_utf16().chain([u16::from(b'=')]).for_each(&mut put);
            local.iter().copied().chain("\\Packages\\".encode_utf16()).for_each(&mut put);
            package.iter().copied().chain(folder.encode_utf16()).for_each(&mut put);
        } else if let Some((variable, _)) = kept.next() {
            variable.iter().copied().for_each(&mut put);
        } else {
            return Ok(out);
        }
        put(0);
    }
}
