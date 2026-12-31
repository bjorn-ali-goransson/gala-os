//! The token services over `nt::token` (docs/SECURITY.md, phase S1).
//! Their numbers are gala's until verified on the pinned build (reached
//! through ntdll's exports).

use super::super::container;
use super::super::object::{
    Handle, HandleEntry, KObject, NamePin, ObjectBody, ObjectRef,
    PROCESS_QUERY_LIMITED_INFORMATION, THREAD_QUERY_LIMITED_INFORMATION,
};
use super::super::status::NtStatus;
use super::super::thread;
use super::super::token::{
    self, Privilege, SECURITY_DELEGATION, SECURITY_IDENTIFICATION, SECURITY_IMPERSONATION,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_DUPLICATE, TOKEN_IMPERSONATE, TOKEN_QUERY, Token, TokenType,
};
use super::{Call, HANDLE_ATTRIBUTES};
use crate::mm::heap::{KArc, TryVec};
use alloc::vec::Vec;

/// THREAD_SET_THREAD_TOKEN: what NtSetInformationThread(ThreadImpersonationToken) needs.
const THREAD_SET_THREAD_TOKEN: u32 = 0x0080;
/// The most entries a caller's privilege or group list may have.
const MAX_ENTRIES: usize = 256;

fn token_of(o: &ObjectRef) -> Option<&Token> {
    match &o.body {
        ObjectBody::Token(t) => Some(t),
        _ => None,
    }
}

impl Call<'_> {
    /// The token object behind handle `h`, granting `access`.
    pub(super) fn token(&self, h: u64, access: u32) -> Result<ObjectRef, NtStatus> {
        // The type first, then the access (as Windows reports them).
        let entry = self.handle(Handle(h))?;
        if token_of(&entry.object).is_none() {
            return Err(NtStatus::OBJECT_TYPE_MISMATCH);
        }
        Ok(entry.require(access)?.clone())
    }

    pub(super) fn read_bytes(&self, addr: u64, out: &mut [u8]) -> Result<(), NtStatus> {
        self.process.read(addr, out).map_err(|_| NtStatus::ACCESS_VIOLATION)
    }

    fn read_vec(&self, addr: u64, len: usize) -> Result<Vec<u8>, NtStatus> {
        let mut v = Vec::new();
        v.try_reserve_exact(len).map_err(|_| NtStatus::NO_MEMORY)?;
        v.resize(len, 0u8);
        self.read_bytes(addr, &mut v)?;
        Ok(v)
    }

    fn read_u32_at(&self, addr: u64) -> Result<u32, NtStatus> {
        let mut b = [0u8; 4];
        self.read_bytes(addr, &mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    /// The SIDs of a caller's TOKEN_GROUPS (null: none).
    fn read_groups(&self, ptr: u64) -> Result<Vec<token::Sid>, NtStatus> {
        if ptr == 0 {
            return Ok(Vec::new());
        }
        let count = self.read_u32_at(ptr)? as usize;
        if count > MAX_ENTRIES {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let mut sids = Vec::new();
        for g in self.read_sids(ptr.wrapping_add(8), count)? {
            sids.try_push(g.sid).map_err(|_| NtStatus::NO_MEMORY)?;
        }
        Ok(sids)
    }

    /// A caller's array of `count` SID_AND_ATTRIBUTES at `ptr`.
    fn read_sids(&self, ptr: u64, count: usize) -> Result<Vec<token::Group>, NtStatus> {
        let entries = self.read_vec(ptr, 16 * count)?;
        token::parse_groups(&entries, |at, out| self.read_bytes(at, out))
    }

    /// A caller's LUID_AND_ATTRIBUTES array of `count` at `ptr`.
    fn read_privileges(&self, ptr: u64, count: usize) -> Result<Vec<Privilege>, NtStatus> {
        if count > MAX_ENTRIES {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let raw = self.read_vec(ptr, 12 * count)?;
        token::parse_privileges(&raw, count)
    }
}

fn open_process_token(
    call: &mut Call<'_>,
    h: u64,
    access: u32,
    attributes: u32,
    out: u64,
) -> NtStatus {
    let entry = tri!(call.handle(Handle(h)));
    let ObjectBody::Process(p) = &entry.object.body else { return NtStatus::OBJECT_TYPE_MISMATCH };
    tri!(entry.require(PROCESS_QUERY_LIMITED_INFORMATION));
    let token = p.token.lock().clone();
    // The token's own descriptor decides, as for any open
    // (OpenProcessToken: "the access rights ... are compared with the
    // discretionary access control list of the token").
    call.return_opened(out, token, access, attributes & HANDLE_ATTRIBUTES)
}

/// NtOpenProcessToken(ProcessHandle, DesiredAccess, *TokenHandle)
pub(super) fn nt_open_process_token(call: &mut Call<'_>) -> NtStatus {
    let (h, access, out) = (arg!(call, 0), arg!(call, 1) as u32, arg!(call, 2));
    open_process_token(call, h, access, 0, out)
}

/// NtOpenProcessTokenEx(ProcessHandle, DesiredAccess, HandleAttributes, *TokenHandle)
pub(super) fn nt_open_process_token_ex(call: &mut Call<'_>) -> NtStatus {
    let (h, access, attributes, out) =
        (arg!(call, 0), arg!(call, 1) as u32, arg!(call, 2) as u32, arg!(call, 3));
    open_process_token(call, h, access, attributes, out)
}

/// The thread's impersonation token, or STATUS_NO_TOKEN, checked
/// against the token's descriptor in the context OpenAsSelf names
/// (OpenThreadToken): TRUE, the process's primary token; FALSE, the
/// caller's effective token (an identification-level one cannot open:
/// STATUS_BAD_IMPERSONATION_LEVEL).
fn open_thread_token(
    call: &mut Call<'_>,
    h: u64,
    access: u32,
    as_self: bool,
    attributes: u32,
    out: u64,
) -> NtStatus {
    let entry = tri!(call.handle(Handle(h)));
    let ObjectBody::Thread(t) = &entry.object.body else { return NtStatus::OBJECT_TYPE_MISMATCH };
    tri!(entry.require(THREAD_QUERY_LIMITED_INFORMATION));
    let Some(token) = t.impersonation.lock().clone() else { return NtStatus::NO_TOKEN };
    let granted = if as_self {
        super::security_calls::check_object_as_process(call, &token, access)
    } else {
        super::security_calls::check_object(call, &token, access)
    };
    call.return_handle(out, token, tri!(granted), attributes & HANDLE_ATTRIBUTES)
}

/// NtOpenThreadToken(ThreadHandle, DesiredAccess, OpenAsSelf, *TokenHandle)
pub(super) fn nt_open_thread_token(call: &mut Call<'_>) -> NtStatus {
    let (h, access, as_self, out) =
        (arg!(call, 0), arg!(call, 1) as u32, arg!(call, 2) as u8 != 0, arg!(call, 3));
    open_thread_token(call, h, access, as_self, 0, out)
}

/// NtOpenThreadTokenEx(ThreadHandle, DesiredAccess, OpenAsSelf,
/// HandleAttributes, *TokenHandle)
pub(super) fn nt_open_thread_token_ex(call: &mut Call<'_>) -> NtStatus {
    let (h, access, as_self, attributes, out) = (
        arg!(call, 0),
        arg!(call, 1) as u32,
        arg!(call, 2) as u8 != 0,
        arg!(call, 3) as u32,
        arg!(call, 4),
    );
    open_thread_token(call, h, access, as_self, attributes, out)
}

/// NtQueryInformationToken(TokenHandle, Class, Information, Length,
/// *ReturnLength): STATUS_BUFFER_TOO_SMALL (with the size) when it does
/// not fit.
pub(super) fn nt_query_information_token(call: &mut Call<'_>) -> NtStatus {
    let (h, class, buffer, length, ret) =
        (arg!(call, 0), arg!(call, 1) as u32, arg!(call, 2), arg!(call, 3) as u32, arg!(call, 4));
    let object = tri!(call.token(h, token::query_access(class)));
    let Some(t) = token_of(&object) else { return NtStatus::OBJECT_TYPE_MISMATCH };
    if class == token::TOKEN_LINKED_TOKEN {
        return query_linked(call, t, buffer, length, ret);
    }
    let data = {
        let d = t.data.lock();
        token::query(t.id, &d, class, buffer)
    };
    let data = match data {
        Ok(d) => d,
        Err(NtStatus::INVALID_INFO_CLASS) => {
            if !token::is_unanswered(class) {
                super::super::ledger::record("NtQueryInformationToken", "info class", class.into());
            }
            return NtStatus::INVALID_INFO_CLASS;
        }
        Err(e) => return e,
    };
    if ret != 0 {
        tri!(call.write_u32(ret, data.len() as u32));
    }
    if (length as usize) < data.len() {
        return NtStatus::BUFFER_TOO_SMALL;
    }
    match call.process.write(buffer, &data) {
        Ok(()) => NtStatus::SUCCESS,
        Err(_) => NtStatus::ACCESS_VIOLATION,
    }
}

/// TokenLinkedToken: a handle (TOKEN_ALL_ACCESS) to a new token object
/// holding the other token of `t`'s split pair (`TokenData::linked`), in
/// a lineage of its own: a primary token for a caller with
/// SeTcbPrivilege enabled, else an impersonation token at identification
/// level, which opens nothing and never becomes a primary token, so a
/// filtered program cannot run anything with the full token through it.
/// STATUS_NO_SUCH_LOGON_SESSION for a token that is not split.
fn query_linked(call: &mut Call<'_>, t: &Token, buffer: u64, length: u32, ret: u64) -> NtStatus {
    const SE_TCB: u64 = 7;
    let linked = t.data.lock().linked();
    let Some(data) = linked else { return NtStatus::NO_SUCH_LOGON_SESSION };
    let mut data = tri!(data);
    if ret != 0 {
        tri!(call.write_u32(ret, 8));
    }
    if length < 8 {
        return NtStatus::BUFFER_TOO_SMALL;
    }
    data.kind = if super::security_calls::effective_privilege(call, SE_TCB) {
        TokenType::Primary
    } else {
        TokenType::Impersonation(SECURITY_IDENTIFICATION)
    };
    let object = tri!(token::object(data));
    call.return_handle(buffer, object, token::TOKEN_ALL_ACCESS, 0)
}

/// NtAdjustPrivilegesToken(TokenHandle, DisableAllPrivileges, NewState,
/// BufferLength, *PreviousState, *ReturnLength): STATUS_NOT_ALL_ASSIGNED
/// (a success) when a privilege asked for is not held;
/// STATUS_BUFFER_TOO_SMALL, changing nothing, when PreviousState cannot
/// hold the previous state.
pub(super) fn nt_adjust_privileges_token(call: &mut Call<'_>) -> NtStatus {
    let (h, disable_all, new_ptr) = (arg!(call, 0), arg!(call, 1) as u8 != 0, arg!(call, 2));
    let (length, previous_ptr, ret) = (arg!(call, 3) as u32, arg!(call, 4), arg!(call, 5));
    let access = TOKEN_ADJUST_PRIVILEGES | if previous_ptr != 0 { TOKEN_QUERY } else { 0 };
    let object = tri!(call.token(h, access));
    let Some(t) = token_of(&object) else { return NtStatus::OBJECT_TYPE_MISMATCH };
    let new = if disable_all {
        Vec::new()
    } else {
        if new_ptr == 0 {
            return NtStatus::INVALID_PARAMETER;
        }
        let count = tri!(call.read_u32_at(new_ptr)) as usize;
        tri!(call.read_privileges(new_ptr + 4, count))
    };
    let room = (previous_ptr != 0).then_some(length as usize);
    let adjusted = {
        let mut d = t.data.lock();
        tri!(token::adjust_privileges(&mut d, disable_all, &new, room))
    };
    let adjusted = match adjusted {
        Ok(a) => a,
        Err(needed) => {
            if ret != 0 {
                tri!(call.write_u32(ret, needed as u32));
            }
            return NtStatus::BUFFER_TOO_SMALL;
        }
    };
    let size = 4 + 12 * adjusted.previous.len();
    if previous_ptr != 0 {
        let mut b = Vec::new();
        if b.try_reserve_exact(size).is_err() {
            return NtStatus::NO_MEMORY;
        }
        let _ = b.try_extend_from_slice(&(adjusted.previous.len() as u32).to_le_bytes());
        for p in &adjusted.previous {
            let _ = b.try_extend_from_slice(&p.luid.to_le_bytes());
            let _ = b.try_extend_from_slice(&p.attributes.to_le_bytes());
        }
        if call.process.write(previous_ptr, &b).is_err() {
            return NtStatus::ACCESS_VIOLATION;
        }
    }
    if ret != 0 {
        tri!(call.write_u32(ret, size as u32));
    }
    if adjusted.not_all_assigned { NtStatus::NOT_ALL_ASSIGNED } else { NtStatus::SUCCESS }
}

/// OBJECT_ATTRIBUTES' Attributes and its SECURITY_QUALITY_OF_SERVICE's
/// ImpersonationLevel and EffectiveOnly (null: 0, anonymous, false).
fn attributes_and_quality(call: &Call<'_>, ptr: u64) -> Result<(u32, u32, bool), NtStatus> {
    if ptr == 0 {
        return Ok((0, token::SECURITY_ANONYMOUS, false));
    }
    let mut oa = [0u8; 48];
    call.read_bytes(ptr, &mut oa)?;
    let attributes = u32::from_le_bytes([oa[24], oa[25], oa[26], oa[27]]);
    let qos = u64::from_le_bytes(oa[40..48].try_into().map_err(|_| NtStatus::INVALID_PARAMETER)?);
    if qos == 0 {
        return Ok((attributes, token::SECURITY_ANONYMOUS, false));
    }
    // SECURITY_QUALITY_OF_SERVICE: Length, ImpersonationLevel,
    // ContextTrackingMode, EffectiveOnly.
    let mut q = [0u8; 12];
    call.read_bytes(qos, &mut q)?;
    Ok((attributes, u32::from_le_bytes([q[4], q[5], q[6], q[7]]), q[9] != 0))
}

/// NtDuplicateToken(ExistingTokenHandle, DesiredAccess, ObjectAttributes,
/// EffectiveOnly, TokenType, *NewTokenHandle): the impersonation level
/// comes from the attributes' security quality of service.
pub(super) fn nt_duplicate_token(call: &mut Call<'_>) -> NtStatus {
    let (h, access, attrs_ptr) = (arg!(call, 0), arg!(call, 1) as u32, arg!(call, 2));
    let (effective_only, kind, out) =
        (arg!(call, 3) as u8 != 0, arg!(call, 4) as u32, arg!(call, 5));
    let object = tri!(call.token(h, TOKEN_DUPLICATE));
    let Some(t) = token_of(&object) else { return NtStatus::OBJECT_TYPE_MISMATCH };
    // DesiredAccess 0: the existing handle's access ("to request the same
    // access rights as the existing token, specify zero": DuplicateTokenEx).
    let access = if access == 0 {
        let entry: HandleEntry = tri!(call.handle(Handle(h)));
        entry.access
    } else {
        access
    };
    let (attributes, level, qos_effective) = tri!(attributes_and_quality(call, attrs_ptr));
    if level > SECURITY_DELEGATION {
        return NtStatus::INVALID_PARAMETER;
    }
    let kind = match kind {
        1 => TokenType::Primary,
        2 => TokenType::Impersonation(level),
        _ => return NtStatus::INVALID_PARAMETER,
    };
    let new = tri!(t.duplicate(kind, effective_only || qos_effective));
    let Ok(new) = KObject::new(ObjectBody::Token(new)) else { return NtStatus::NO_MEMORY };
    tri!(super::security_calls::assign_token(call, &new, None));
    call.return_handle(out, new, access, attributes & HANDLE_ATTRIBUTES)
}

/// NtFilterToken(ExistingTokenHandle, Flags, SidsToDisable,
/// PrivilegesToDelete, RestrictedSids, *NewTokenHandle): the new handle
/// has the existing handle's access.
pub(super) fn nt_filter_token(call: &mut Call<'_>) -> NtStatus {
    let (h, flags, disable_ptr) = (arg!(call, 0), arg!(call, 1) as u32, arg!(call, 2));
    let (delete_ptr, restrict_ptr, out) = (arg!(call, 3), arg!(call, 4), arg!(call, 5));
    let entry: HandleEntry = tri!(call.handle(Handle(h)));
    let Some(t) = token_of(&entry.object) else { return NtStatus::OBJECT_TYPE_MISMATCH };
    tri!(entry.require(TOKEN_DUPLICATE));
    let disable = tri!(call.read_groups(disable_ptr));
    let delete = if delete_ptr == 0 {
        Vec::new()
    } else {
        let count = tri!(call.read_u32_at(delete_ptr)) as usize;
        tri!(call.read_privileges(delete_ptr + 4, count))
    };
    let mut luids = Vec::new();
    for p in &delete {
        if luids.try_push(p.luid).is_err() {
            return NtStatus::NO_MEMORY;
        }
    }
    let restrict = tri!(call.read_groups(restrict_ptr));
    let new = tri!(t.filter(flags, &disable, &luids, &restrict));
    let Ok(new) = KObject::new(ObjectBody::Token(new)) else { return NtStatus::NO_MEMORY };
    tri!(super::security_calls::assign_token(call, &new, None));
    call.return_handle(out, new, entry.access, 0)
}

/// NtCreateLowBoxToken(*NewTokenHandle, ExistingTokenHandle, DesiredAccess,
/// ObjectAttributes, PackageSid, CapabilityCount, Capabilities, HandleCount,
/// Handles): a primary token for an app container's programs (nt::container;
/// `Token::contained`), which keeps the directories the handles are to. Who
/// is below Medium, or acts for someone who is, makes none.
pub(super) fn nt_create_low_box_token(call: &mut Call<'_>) -> NtStatus {
    let (out, h, access, attrs_ptr) =
        (arg!(call, 0), arg!(call, 1), arg!(call, 2) as u32, arg!(call, 3));
    let (package, count, capabilities) = (arg!(call, 4), arg!(call, 5) as u32, arg!(call, 6));
    let (handle_count, handles) = (arg!(call, 7) as u32, arg!(call, 8));
    let entry: HandleEntry = tri!(call.handle(Handle(h)));
    let Some(t) = token_of(&entry.object) else { return NtStatus::OBJECT_TYPE_MISMATCH };
    tri!(entry.require(TOKEN_DUPLICATE));
    if package == 0 {
        return NtStatus::INVALID_PARAMETER;
    }
    if count as usize > container::MAX_CAPABILITIES {
        super::super::ledger::record("NtCreateLowBoxToken", "capabilities", count.into());
        return NtStatus::INVALID_PARAMETER;
    }
    if (count != 0 && capabilities == 0) || (handle_count != 0 && handles == 0) {
        return NtStatus::INVALID_PARAMETER_MIX;
    }
    if handle_count as usize > container::MAX_DIRECTORIES {
        return NtStatus::INVALID_PARAMETER_1;
    }
    let mut directories = Vec::new();
    for i in 0..u64::from(handle_count) {
        let entry = tri!(call.handle(Handle(tri!(call.read_u64(handles.wrapping_add(8 * i))))));
        let Some(directory) = entry.object.as_directory() else {
            return NtStatus::INVALID_PARAMETER;
        };
        // With the links in it (the package's `Local` and `Session`), which
        // no handle keeps.
        for link in directory.entries.lock().iter() {
            if link.object.as_symbolic_link().is_some()
                && directories.try_push(NamePin::new(link.object.clone())).is_err()
            {
                return NtStatus::NO_MEMORY;
            }
        }
        if directories.try_push(NamePin::new(entry.object.clone())).is_err() {
            return NtStatus::NO_MEMORY;
        }
    }
    let package = tri!(read_sid(call, package));
    let capabilities = tri!(call.read_sids(capabilities, count as usize));
    let (attributes, _, _) = tri!(attributes_and_quality(call, attrs_ptr));
    if super::security_calls::effective_level(call) < token::MEDIUM_LEVEL {
        return NtStatus::ACCESS_DENIED;
    }
    let new = tri!(t.contained(package, capabilities, directories));
    let Ok(new) = KObject::new(ObjectBody::Token(new)) else { return NtStatus::NO_MEMORY };
    tri!(super::security_calls::assign_token(call, &new, Some(package)));
    // Access 0: the existing handle's, as NtDuplicateToken's.
    let access = if access == 0 { entry.access } else { access };
    call.return_handle(out, new, access, attributes & HANDLE_ATTRIBUTES)
}

/// NtPrivilegeCheck(ClientToken, RequiredPrivileges, *Result): a primary
/// token (Windows 11 25H2's PrivilegeCheck accepts one, although the docs
/// speak of a client's impersonation token) or an impersonation token at
/// identification level or above; the privileges
/// found enabled are marked SE_PRIVILEGE_USED_FOR_ACCESS in the caller's
/// PRIVILEGE_SET, and *Result (a BOOLEAN) says whether they suffice.
pub(super) fn nt_privilege_check(call: &mut Call<'_>) -> NtStatus {
    let (h, set_ptr, result) = (arg!(call, 0), arg!(call, 1), arg!(call, 2));
    let object = tri!(call.token(h, TOKEN_QUERY));
    let Some(t) = token_of(&object) else { return NtStatus::OBJECT_TYPE_MISMATCH };
    let mut head = [0u8; 8];
    tri!(call.read_bytes(set_ptr, &mut head));
    let count = u32::from_le_bytes([head[0], head[1], head[2], head[3]]) as usize;
    let all = u32::from_le_bytes([head[4], head[5], head[6], head[7]]) & 1 != 0;
    let mut set = tri!(call.read_privileges(set_ptr + 8, count));
    let held = {
        let d = t.data.lock();
        match d.level() {
            Some(l) if l < SECURITY_IDENTIFICATION => return NtStatus::BAD_IMPERSONATION_LEVEL,
            None | Some(_) => token::privilege_check(&d, &mut set, all),
        }
    };
    for (i, p) in set.iter().enumerate() {
        tri!(call.write_u32(set_ptr + 8 + 12 * i as u64 + 8, p.attributes));
    }
    match call.process.write(result, &[u8::from(held)]) {
        Ok(()) => NtStatus::SUCCESS,
        Err(_) => NtStatus::ACCESS_VIOLATION,
    }
}

/// NtSetInformationThread(ThreadHandle, ThreadImpersonationToken,
/// &TokenHandle, 8): the thread impersonates with that impersonation
/// token, or reverts with a null handle.
pub(super) fn set_thread_token(
    call: &mut Call<'_>,
    entry: &HandleEntry,
    buffer: u64,
    length: u32,
) -> NtStatus {
    let ObjectBody::Thread(t) = &entry.object.body else { return NtStatus::OBJECT_TYPE_MISMATCH };
    tri!(entry.require(THREAD_SET_THREAD_TOKEN));
    if length != 8 {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    let h = tri!(call.read_u64(buffer));
    if h == 0 {
        *t.impersonation.lock() = None;
        return NtStatus::SUCCESS;
    }
    let token = tri!(call.token(h, TOKEN_IMPERSONATE));
    let impersonation = token_of(&token).is_some_and(|t| t.data.lock().level().is_some());
    if !impersonation {
        return NtStatus::BAD_TOKEN_TYPE;
    }
    let token = tri!(as_permitted(call, &t.process, token, "SetThreadToken"));
    *t.impersonation.lock() = Some(token);
    NtStatus::SUCCESS
}

/// THREAD_IMPERSONATE: what NtImpersonateAnonymousToken needs.
const THREAD_IMPERSONATE: u32 = 0x0100;

/// NtImpersonateAnonymousToken(ThreadHandle): the thread acts for nobody
/// (`TokenData::anonymous`); a program with a restricted primary token may
/// not, as everyone is more than it may be, and an app container's stays in
/// its container.
pub(super) fn nt_impersonate_anonymous_token(call: &mut Call<'_>) -> NtStatus {
    let entry = tri!(call.handle(Handle(arg!(call, 0))));
    let ObjectBody::Thread(t) = &entry.object.body else { return NtStatus::OBJECT_TYPE_MISMATCH };
    tri!(entry.require(THREAD_IMPERSONATE));
    let primary = call.process.token.lock().clone();
    let mut data = tri!(token::TokenData::anonymous());
    if let Some(primary) = token_of(&primary) {
        let p = primary.data.lock();
        if !p.restricted.is_empty() {
            return NtStatus::ACCESS_DENIED;
        }
        if let Some(container) = &p.container {
            data.container = Some(tri!(container.try_clone()));
            data.session = p.session;
        }
    }
    let token = Token::new(data);
    let Ok(token) = KObject::new(ObjectBody::Token(token)) else { return NtStatus::NO_MEMORY };
    tri!(super::security_calls::assign_token(call, &token, Some(token::ANONYMOUS)));
    *t.impersonation.lock() = Some(token);
    NtStatus::SUCCESS
}

/// SeImpersonatePrivilege's LUID.
const SE_IMPERSONATE: u64 = 29;

/// Why a thread of a process with primary token `holder` may impersonate
/// `token` at impersonation level or above, or None if it may not: the
/// conditions ImpersonateLoggedOnUser, ImpersonateNamedPipeClient and
/// SetThreadToken document. The holder has SeImpersonatePrivilege
/// enabled; or the token is the holder's user's and its integrity level
/// is not above the holder's; or it came from a logon with explicit
/// credentials (LogonUserW) by a process in the holder's logon session.
/// A token below impersonation level asks for nothing. An app container's
/// program acts only for programs of its own package.
pub(super) fn may_impersonate(
    holder: &token::TokenData,
    token: &token::TokenData,
) -> Option<&'static str> {
    if token.level().is_some_and(|l| l < SECURITY_IMPERSONATION) {
        return Some("below impersonation level");
    }
    if let Some(own) = &holder.container
        && !token.container.as_ref().is_some_and(|t| t.package.sid() == own.package.sid())
    {
        return None;
    }
    if holder.privileges.iter().any(|p| p.luid == SE_IMPERSONATE && p.attributes & 2 != 0) {
        return Some("SeImpersonatePrivilege");
    }
    if holder.user.sid == token.user.sid && token.integrity_level() <= holder.integrity_level() {
        return Some("its own user");
    }
    if token.logon_creator != 0 && token.logon_creator == holder.authentication_id {
        return Some("a logon of its own");
    }
    None
}

/// The token a thread of `process` gets when it impersonates `token`
/// (`service` names the way, for the log): `token` itself when
/// `may_impersonate` allows it, else a copy at identification level
/// (its descriptor the caller's default, as any new token's), which
/// Windows gives instead of a failure. The downgrade is a log line and a `logon` event
/// (`impersonation`).
pub(super) fn as_permitted(
    call: &Call<'_>,
    process: &super::super::process::Process,
    token: ObjectRef,
    service: &str,
) -> Result<ObjectRef, NtStatus> {
    let holder = process.token.lock().clone();
    let (Some(h), Some(t)) = (token_of(&holder), token_of(&token)) else {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    };
    // (Two locks: never the same token's, which is primary and not an
    // impersonation token.)
    let allowed = KArc::ptr_eq(&holder, &token) || {
        let (hd, td) = (h.data.lock(), t.data.lock());
        may_impersonate(&hd, &td).is_some()
    };
    if allowed {
        return Ok(token);
    }
    let copy = t.duplicate(TokenType::Impersonation(SECURITY_IDENTIFICATION), false)?;
    let copy = KObject::new(ObjectBody::Token(copy)).map_err(|_| NtStatus::NO_MEMORY)?;
    super::security_calls::assign_token(call, &copy, None)?;
    crate::info!(
        "security: pid {} ({}) impersonates token {} at identification level ({}): it holds no SeImpersonatePrivilege, and the token is neither its own user's at or below its integrity level nor from a logon of its own (or this is an app container's program and the token no such one's of its package)",
        process.id,
        process.name,
        t.id,
        service
    );
    crate::events::emit(
        crate::events::Category::Logon,
        "impersonation",
        format_args!(
            r#""pid":{},"token":{},"how":{},"level":{}"#,
            process.id,
            t.id,
            crate::events::Str(service),
            SECURITY_IDENTIFICATION
        ),
    );
    Ok(copy)
}

/// A pipe client's security context when it connects (`attrs_ptr`: its
/// NtCreateFile's OBJECT_ATTRIBUTES): a copy of its effective token (the
/// thread's impersonation token, else the process's primary token) at
/// the level its SECURITY_QUALITY_OF_SERVICE asks for (kernel32's
/// CreateFileW with SECURITY_SQOS_PRESENT; anonymous, identification,
/// impersonation or delegation; EffectiveOnly drops the disabled groups
/// and privileges), else at impersonation level (CreateFile without
/// SECURITY_SQOS_PRESENT is SecurityImpersonation). A client token below
/// the level asked stays at its own.
pub(super) fn client_token(call: &Call<'_>, attrs_ptr: u64) -> Result<ObjectRef, NtStatus> {
    let impersonation = thread::current().and_then(|me| match &me.body {
        ObjectBody::Thread(t) => t.impersonation.lock().clone(),
        _ => None,
    });
    let effective = impersonation.unwrap_or_else(|| call.process.token.lock().clone());
    let t = token_of(&effective).ok_or(NtStatus::NO_TOKEN)?;
    let (level, effective_only) = match quality_of_service(call, attrs_ptr)? {
        Some((level, effective_only)) => (level.min(SECURITY_DELEGATION), effective_only),
        None => (SECURITY_IMPERSONATION, false),
    };
    let have = t.data.lock().level().unwrap_or(SECURITY_DELEGATION);
    let copy = t.duplicate(TokenType::Impersonation(level.min(have)), effective_only)?;
    let object = KObject::new(ObjectBody::Token(copy)).map_err(|_| NtStatus::NO_MEMORY)?;
    // The copy keeps the client token's descriptor: who may open the
    // client's token may open the server thread's copy of it.
    *object.security.lock() = Some(super::security_calls::descriptor_bytes(&effective)?);
    Ok(object)
}

/// OBJECT_ATTRIBUTES' SECURITY_QUALITY_OF_SERVICE: its
/// ImpersonationLevel and EffectiveOnly, or None when there is none.
fn quality_of_service(call: &Call<'_>, ptr: u64) -> Result<Option<(u32, bool)>, NtStatus> {
    if ptr == 0 {
        return Ok(None);
    }
    let mut oa = [0u8; 48];
    call.read_bytes(ptr, &mut oa)?;
    let qos = u64::from_le_bytes(oa[40..48].try_into().map_err(|_| NtStatus::INVALID_PARAMETER)?);
    if qos == 0 {
        return Ok(None);
    }
    let mut q = [0u8; 12];
    call.read_bytes(qos, &mut q)?;
    Ok(Some((u32::from_le_bytes([q[4], q[5], q[6], q[7]]), q[9] != 0)))
}

/// FSCTL_PIPE_IMPERSONATE: the calling thread impersonates the pipe's
/// client (the token captured when it connected, at the level the client
/// allowed), at identification level unless `may_impersonate` allows more.
pub(super) fn impersonate_pipe_client(
    call: &Call<'_>,
    end: &super::super::pipe::PipeEnd,
) -> NtStatus {
    let Some(me) = thread::current() else { return NtStatus::INVALID_HANDLE };
    let ObjectBody::Thread(t) = &me.body else { return NtStatus::INVALID_HANDLE };
    let Some(client) = end.client_token() else { return NtStatus::CANNOT_IMPERSONATE };
    let client = tri!(as_permitted(call, &t.process, client, "ImpersonateNamedPipeClient"));
    *t.impersonation.lock() = Some(client);
    NtStatus::SUCCESS
}

/// GalaAccountNames(Which, Buffer, Length, *ReturnLength): the account
/// database's names, for anyone, as LSA's lookups (LookupAccountNameW,
/// LookupAccountSidW) answer anyone on Windows while the database itself
/// (HKLM\SAM) is SYSTEM's alone. Which 0: the local users, each entry
/// (RID: u32, characters: u32, the name in UTF-16, padded to 4 bytes);
/// 1: the SID-to-name mappings, each (SID bytes: u32, the SID padded to
/// 4, domain characters: u32, the domain padded, account characters:
/// u32, the account padded; no account for a domain's own). Nothing
/// else of an account (its password hash) leaves the kernel.
/// STATUS_BUFFER_TOO_SMALL with the size needed in *ReturnLength.
pub(super) fn gala_account_names(call: &mut Call<'_>) -> NtStatus {
    let (which, buffer, length, needed) =
        (arg!(call, 0) as u32, arg!(call, 1), arg!(call, 2) as usize, arg!(call, 3));
    let mut out: Vec<u8> = Vec::new();
    fn put(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), NtStatus> {
        out.try_extend_from_slice(&(bytes.len() as u32).to_le_bytes())
            .map_err(|_| NtStatus::NO_MEMORY)?;
        out.try_extend_from_slice(bytes).map_err(|_| NtStatus::NO_MEMORY)?;
        while !out.len().is_multiple_of(4) {
            out.try_push(0).map_err(|_| NtStatus::NO_MEMORY)?;
        }
        Ok(())
    }
    fn units(out: &mut Vec<u8>, text: &[u16]) -> Result<(), NtStatus> {
        out.try_extend_from_slice(&(text.len() as u32).to_le_bytes())
            .map_err(|_| NtStatus::NO_MEMORY)?;
        for c in text {
            out.try_extend_from_slice(&c.to_le_bytes()).map_err(|_| NtStatus::NO_MEMORY)?;
        }
        while !out.len().is_multiple_of(4) {
            out.try_push(0).map_err(|_| NtStatus::NO_MEMORY)?;
        }
        Ok(())
    }
    let built = match which {
        0 => super::super::accounts::local_users().and_then(|users| {
            for (name, rid) in users {
                out.try_extend_from_slice(&rid.to_le_bytes()).map_err(|_| NtStatus::NO_MEMORY)?;
                units(&mut out, &name)?;
            }
            Ok(())
        }),
        1 => super::super::accounts::name_mappings().and_then(|mappings| {
            for (sid, domain, account) in mappings {
                put(&mut out, &sid)?;
                units(&mut out, &domain)?;
                units(&mut out, &account)?;
            }
            Ok(())
        }),
        _ => Err(NtStatus::INVALID_PARAMETER),
    };
    tri!(built);
    if needed != 0 {
        tri!(call.write_u32(needed, out.len() as u32));
    }
    if length < out.len() {
        return NtStatus::BUFFER_TOO_SMALL;
    }
    match call.process.write(buffer, &out) {
        Ok(()) => NtStatus::SUCCESS,
        Err(_) => NtStatus::ACCESS_VIOLATION,
    }
}

/// GalaLogonUser(*UserName, *Domain, *Password, LogonType, *TokenHandle):
/// LogonUserW's logon (nt::accounts) as gala's own service: a primary
/// token handle with TOKEN_ALL_ACCESS; STATUS_LOGON_FAILURE.
pub(super) fn gala_logon_user(call: &mut Call<'_>) -> NtStatus {
    let (user, domain, password) = (arg!(call, 0), arg!(call, 1), arg!(call, 2));
    let (kind, out) = (arg!(call, 3) as u32, arg!(call, 4));
    let string = |p: u64| if p == 0 { Ok(Vec::new()) } else { call.unicode_string(p) };
    let user = tri!(string(user));
    let domain = tri!(string(domain));
    let password = tri!(string(password));
    // LogonType | GALA_LOGON_S4U: an S4U logon (no password: LsaLogonUser
    // with MSV1_0_S4U_LOGON), for callers with SeTcbPrivilege enabled.
    const GALA_LOGON_S4U: u32 = 0x8000_0000;
    let s4u = kind & GALA_LOGON_S4U != 0;
    if s4u && !super::security_calls::effective_privilege(call, 7) {
        return NtStatus::PRIVILEGE_NOT_HELD;
    }
    // LogonType | GALA_LOGON_VIRTUAL: a virtual account's logon
    // (LogonUserExExW, LOGON32_PROVIDER_VIRTUAL), also for SeTcbPrivilege.
    const GALA_LOGON_VIRTUAL: u32 = 0x4000_0000;
    let virtual_account = kind & GALA_LOGON_VIRTUAL != 0;
    if virtual_account && !super::security_calls::effective_privilege(call, 7) {
        return NtStatus::PRIVILEGE_NOT_HELD;
    }
    let password = if s4u { None } else { Some(&password[..]) };
    let kind = kind & !(GALA_LOGON_S4U | GALA_LOGON_VIRTUAL);
    let result = if virtual_account {
        if !password.is_none_or(<[u16]>::is_empty) {
            Err(super::super::accounts::LOGON_FAILURE)
        } else {
            super::super::accounts::virtual_logon(&user, &domain, kind)
        }
    } else {
        super::super::accounts::logon(&user, &domain, password, kind)
    };
    // Logons in the event stream (who, how, the result; never the
    // password).
    let how = if s4u {
        "s4u"
    } else if virtual_account {
        "virtual"
    } else {
        "password"
    };
    crate::events::emit(
        crate::events::Category::Logon,
        "logon",
        format_args!(
            r#""pid":{},"user":{},"domain":{},"type":{kind},"how":"{how}","status":{}"#,
            call.process.id,
            crate::events::Utf16(&user),
            crate::events::Utf16(&domain),
            result.as_ref().err().map_or(0, |s| s.0)
        ),
    );
    let mut data = tri!(result);
    // The logon's token is in the caller's session (a service's logons,
    // sshd's among them, are session 0's); a SeTcbPrivilege holder moves
    // it with SetTokenInformation(TokenSessionId).
    data.session = call.process.session;
    // A logon with the caller's own credentials (a password): its
    // threads, and those of every process in its logon session, may
    // impersonate the token (ImpersonateLoggedOnUser's third condition).
    if !s4u && !virtual_account {
        let own = call.process.token.lock().clone();
        data.logon_creator = token_of(&own).map_or(0, |t| t.data.lock().authentication_id);
    }
    let object = tri!(token::object(data));
    // Its descriptor is its creator's defaults (as a duplicate's): the
    // caller that logged on may open the token again (OpenThreadToken
    // while impersonating it).
    tri!(super::security_calls::assign_token(call, &object, None));
    call.return_handle(out, object, token::TOKEN_ALL_ACCESS, 0)
}

/// GalaLogonNetwork(*UserName, *Domain, Challenge, Length, *SessionKey,
/// *TokenHandle): a network logon with NTLMv2 (secur32's NTLM server side,
/// MSV1_0's network logon on Windows). Challenge points to Length bytes:
/// the server's 8-byte challenge, then the client's NtChallengeResponse
/// (at most 2048 bytes). On success the 16-byte SessionBaseKey goes to
/// SessionKey and a NETWORK logon's primary token (TOKEN_ALL_ACCESS, in
/// the caller's session) to TokenHandle; STATUS_LOGON_FAILURE for an
/// unknown user, another domain or a wrong response. Any caller, as
/// LogonUserW: what it proves is that the client knows the password.
pub(super) fn gala_logon_network(call: &mut Call<'_>) -> NtStatus {
    let (user, domain, request, length) =
        (arg!(call, 0), arg!(call, 1), arg!(call, 2), arg!(call, 3));
    let (key_out, out) = (arg!(call, 4), arg!(call, 5));
    if !(8 + 16..=8 + 2048).contains(&length) {
        return NtStatus::INVALID_PARAMETER;
    }
    let string = |p: u64| if p == 0 { Ok(Vec::new()) } else { call.unicode_string(p) };
    let user = tri!(string(user));
    let domain = tri!(string(domain));
    let request = tri!(call.read_vec(request, length as usize));
    let mut challenge = [0u8; 8];
    challenge.copy_from_slice(&request[..8]);
    let result = super::super::accounts::network_logon(&user, &domain, &challenge, &request[8..]);
    crate::events::emit(
        crate::events::Category::Logon,
        "logon",
        format_args!(
            r#""pid":{},"user":{},"domain":{},"type":3,"how":"ntlm","status":{}"#,
            call.process.id,
            crate::events::Utf16(&user),
            crate::events::Utf16(&domain),
            result.as_ref().err().map_or(0, |s| s.0)
        ),
    );
    let (mut data, key) = tri!(result);
    data.session = call.process.session;
    if call.process.write(key_out, &key).is_err() {
        return NtStatus::ACCESS_VIOLATION;
    }
    let object = tri!(token::object(data));
    tri!(super::security_calls::assign_token(call, &object, None));
    call.return_handle(out, object, token::TOKEN_ALL_ACCESS, 0)
}

/// A caller's SID at `ptr`.
fn read_sid(call: &Call<'_>, ptr: u64) -> Result<token::Sid, NtStatus> {
    if ptr == 0 {
        return Err(NtStatus::INVALID_SID);
    }
    let mut head = [0u8; 8];
    call.read_bytes(ptr, &mut head)?;
    if head[0] != 1 || head[1] > 15 {
        return Err(NtStatus::INVALID_SID);
    }
    let bytes = call.read_vec(ptr, 8 + 4 * usize::from(head[1]))?;
    token::Sid::parse(&bytes).ok_or(NtStatus::INVALID_SID)
}

/// NtSetInformationToken(TokenHandle, Class, Information, Length):
/// TokenOwner (the user or a group with SE_GROUP_OWNER, else
/// STATUS_INVALID_OWNER), TokenPrimaryGroup (the user or one of its
/// groups, else STATUS_INVALID_PRIMARY_GROUP), TokenDefaultDacl (an ACL,
/// or NULL for none) and TokenIntegrityLevel (lowering it; raising needs
/// SeTcbPrivilege), with TOKEN_ADJUST_DEFAULT; TokenSessionId with
/// SeTcbPrivilege. gala's service number until verified.
pub(super) fn nt_set_information_token(call: &mut Call<'_>) -> NtStatus {
    const TOKEN_OWNER: u32 = 4;
    const TOKEN_PRIMARY_GROUP: u32 = 5;
    const TOKEN_DEFAULT_DACL: u32 = 6;
    const TOKEN_SESSION_ID: u32 = 12;
    const TOKEN_INTEGRITY_LEVEL: u32 = 25;
    const SE_TCB: u64 = 7;
    let (h, class, info, length) =
        (arg!(call, 0), arg!(call, 1) as u32, arg!(call, 2), arg!(call, 3) as u32);
    let needed = match class {
        TOKEN_OWNER | TOKEN_PRIMARY_GROUP => 8,
        TOKEN_DEFAULT_DACL => 8,
        TOKEN_SESSION_ID => 4,
        TOKEN_INTEGRITY_LEVEL => 16,
        _ => {
            super::super::ledger::record("NtSetInformationToken", "info class", class.into());
            return NtStatus::INVALID_INFO_CLASS;
        }
    };
    let access = if class == TOKEN_SESSION_ID {
        token::TOKEN_ADJUST_SESSIONID
    } else {
        token::TOKEN_ADJUST_DEFAULT
    };
    let object = tri!(call.token(h, access));
    let Some(t) = token_of(&object) else { return NtStatus::OBJECT_TYPE_MISMATCH };
    if (length as usize) < needed {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    match class {
        TOKEN_OWNER | TOKEN_PRIMARY_GROUP => {
            let sid = tri!(read_sid(call, tri!(call.read_u64(info))));
            let mut d = t.data.lock();
            if class == TOKEN_OWNER {
                let may = d.user.sid == sid
                    || d.groups
                        .iter()
                        .any(|g| g.sid == sid && g.attributes & token::SE_GROUP_OWNER != 0);
                if !may {
                    return NtStatus::INVALID_OWNER;
                }
                d.owner = sid;
            } else {
                if d.user.sid != sid && !d.groups.iter().any(|g| g.sid == sid) {
                    return NtStatus::INVALID_PRIMARY_GROUP;
                }
                d.primary_group = sid;
            }
            d.modified_id = token::next_luid();
        }
        TOKEN_DEFAULT_DACL => {
            let acl = tri!(call.read_u64(info));
            let bytes = if acl == 0 {
                Vec::new()
            } else {
                let mut head = [0u8; 8];
                tri!(call.read_bytes(acl, &mut head));
                let size = usize::from(u16::from_le_bytes([head[2], head[3]]));
                let bytes = tri!(call.read_vec(acl, size.max(8)));
                if super::super::security::valid_acl(&bytes).is_none() {
                    return NtStatus::INVALID_ACL;
                }
                bytes
            };
            // The token's own descriptor stays what it was (it is not
            // derived from the default DACL after creation).
            tri!(super::security_calls::keep_token_descriptor(&object));
            // Its dynamic part is charged for what the new default DACL
            // takes (nt::quota; the data's lock is not held meanwhile: the
            // quota's is taken before it when the token is claimed).
            let new = token::dynamic_charge(bytes.len());
            let old = t.dynamic.swap(new, core::sync::atomic::Ordering::AcqRel);
            if new > old
                && let Err(e) =
                    super::super::quota::grow(&object, super::super::quota::Pool::Paged, new - old)
            {
                t.dynamic.store(old, core::sync::atomic::Ordering::Release);
                return e;
            }
            if new < old {
                super::super::quota::shrink(&object, super::super::quota::Pool::Paged, old - new);
            }
            let mut d = t.data.lock();
            d.default_dacl = bytes;
            d.modified_id = token::next_luid();
        }
        TOKEN_SESSION_ID => {
            if !super::security_calls::effective_privilege(call, SE_TCB) {
                return NtStatus::PRIVILEGE_NOT_HELD;
            }
            let session = tri!(call.read_u32_at(info));
            let mut d = t.data.lock();
            d.session = session;
            d.modified_id = token::next_luid();
        }
        _ => {
            // TOKEN_MANDATORY_LABEL { SID_AND_ATTRIBUTES Label }.
            let sid = tri!(read_sid(call, tri!(call.read_u64(info))));
            let Some(level) = token::label_level(&sid) else { return NtStatus::INVALID_SID };
            let tcb = super::security_calls::effective_privilege(call, SE_TCB);
            let mut d = t.data.lock();
            if level > d.integrity_level() && !tcb {
                return NtStatus::PRIVILEGE_NOT_HELD;
            }
            tri!(d.set_integrity(sid));
            d.modified_id = token::next_luid();
        }
    }
    NtStatus::SUCCESS
}

/// NtAllocateLocallyUniqueId(*Luid): a new LUID (unique until reboot).
pub(super) fn nt_allocate_locally_unique_id(call: &mut Call<'_>) -> NtStatus {
    let out = arg!(call, 0);
    tri!(call.write_u64(out, token::next_luid()));
    NtStatus::SUCCESS
}

/// The token handle `h` given to process creation (CreateProcessAsUserW),
/// checked: TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY, a primary
/// token (STATUS_BAD_TOKEN_TYPE), one the caller may assign
/// (STATUS_PRIVILEGE_NOT_HELD).
pub(super) fn token_for_process(
    call: &Call<'_>,
    h: u64,
    caller: &ObjectRef,
) -> Result<ObjectRef, NtStatus> {
    let object = call.token(h, TOKEN_QUERY | TOKEN_DUPLICATE | token::TOKEN_ASSIGN_PRIMARY)?;
    let (Some(t), Some(c)) = (token_of(&object), token_of(caller)) else {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    };
    if t.data.lock().level().is_some() {
        return Err(NtStatus::BAD_TOKEN_TYPE);
    }
    if !t.may_assign(c) {
        return Err(NtStatus::PRIVILEGE_NOT_HELD);
    }
    Ok(object)
}
