//! Security descriptors on objects (docs/SECURITY.md, phase S2):
//! NtQuerySecurityObject and NtSetSecurityObject over `nt::security`,
//! and what object creation assigns. Files keep their descriptor on the
//! ramfs node, keys on the registry node, other objects on the KObject.
//! Objects nothing assigned one to (boot files and keys, processes,
//! threads, unnamed objects created without one) report a default.
//! Service numbers are gala's until verified (reached through ntdll).

use super::super::file;
use super::super::object::{FILE_MAPPING, GenericMapping, Handle, KObject, ObjectBody, ObjectRef};
use super::super::registry::{self, KEY_MAPPING};
use super::super::security::{
    self, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION, Descriptor, GROUP_SECURITY_INFORMATION,
    LABEL_SECURITY_INFORMATION, OBJECT_INHERIT_ACE, OWNER_SECURITY_INFORMATION,
    SACL_SECURITY_INFORMATION, SE_DACL_PRESENT,
};
use super::super::status::NtStatus;
use super::super::thread;
use super::super::token::{LOCAL_SYSTEM, Sid, TOKEN_MAPPING, TokenData};
use super::Call;
use crate::fs::ramfs::NodeId;

const READ_CONTROL: u32 = 0x0002_0000;
const WRITE_DAC: u32 = 0x0004_0000;
const WRITE_OWNER: u32 = 0x0008_0000;
const ACCESS_SYSTEM_SECURITY: u32 = 0x0100_0000;

const FILE_ALL_ACCESS: u32 = 0x001f_01ff;
const KEY_ALL_ACCESS: u32 = 0x000f_003f;
const ADMINISTRATORS: Sid = Sid::new(5, &[32, 544]);
const USERS: Sid = Sid::new(5, &[32, 545]);

/// Runs `f` on the effective token of the caller: its thread's
/// impersonation token, else its process's primary token.
fn with_token<R>(call: &Call<'_>, f: impl FnOnce(&TokenData) -> R) -> R {
    let impersonation = thread::current().and_then(|me| match &me.body {
        ObjectBody::Thread(t) => t.impersonation.lock().clone(),
        _ => None,
    });
    let token = impersonation.unwrap_or_else(|| call.process.token.lock().clone());
    match &token.body {
        ObjectBody::Token(t) => f(&t.data.lock()),
        _ => unreachable!("tokens are token objects"),
    }
}

/// What files and keys without a descriptor of their own (those the
/// boot puts there) have: fixed, whoever asks (as Windows' system files
/// are): owner Administrators, all access for the boot user `gala`,
/// Administrators and SYSTEM, reading and executing for BUILTIN\\Users
/// (inherited by children with `flags`).
fn default_for(all: u32, read: u32, flags: u8) -> Result<Descriptor, NtStatus> {
    let user = super::super::token::USER;
    let dacl = security::allow_acl(&[
        (all, user, flags),
        (all, ADMINISTRATORS, flags),
        (all, LOCAL_SYSTEM, flags),
        (read, USERS, flags),
    ])?;
    Ok(Descriptor {
        control: SE_DACL_PRESENT,
        owner: Some(ADMINISTRATORS),
        group: Some(LOCAL_SYSTEM),
        dacl: Some(dacl),
        sacl: None,
    })
}

fn file_default(directory: bool) -> Result<Descriptor, NtStatus> {
    const FILE_GENERIC_READ_EXECUTE: u32 = 0x0012_00a9;
    let flags = if directory { OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE } else { 0 };
    default_for(FILE_ALL_ACCESS, FILE_GENERIC_READ_EXECUTE, flags)
}

/// NT SERVICE\\TrustedInstaller, the owner of Windows' system files.
const TRUSTED_INSTALLER: Sid =
    Sid::new(5, &[80, 956_008_885, 3_418_522_649, 1_831_038_044, 1_853_292_631, 2_271_478_464]);

/// What the boot's program files have (`ramfs::Node::is_program_file`)
/// while no descriptor was set on them: a Windows system file's (as
/// `icacls C:\Windows\System32\kernel32.dll` shows it): owner and full
/// control TrustedInstaller; reading and executing for Administrators,
/// SYSTEM and Users. Nobody else writes one; deleting one takes
/// FILE_DELETE_CHILD on its directory, as on Windows. A copy is the
/// copier's (its descriptor inherited from where it goes).
fn program_file_default() -> Result<Descriptor, NtStatus> {
    const FILE_GENERIC_READ_EXECUTE: u32 = 0x0012_00a9;
    let dacl = security::allow_acl(&[
        (FILE_ALL_ACCESS, TRUSTED_INSTALLER, 0),
        (FILE_GENERIC_READ_EXECUTE, ADMINISTRATORS, 0),
        (FILE_GENERIC_READ_EXECUTE, LOCAL_SYSTEM, 0),
        (FILE_GENERIC_READ_EXECUTE, USERS, 0),
    ])?;
    Ok(Descriptor {
        control: SE_DACL_PRESENT,
        owner: Some(TRUSTED_INSTALLER),
        group: Some(TRUSTED_INSTALLER),
        dacl: Some(dacl),
        sacl: None,
    })
}

fn key_default() -> Result<Descriptor, NtStatus> {
    const KEY_READ: u32 = 0x0002_0019;
    default_for(KEY_ALL_ACCESS, KEY_READ, CONTAINER_INHERIT_ACE)
}

/// The descriptor of file system node `node` (its own or the default).
fn node_descriptor(node: NodeId) -> Result<Descriptor, NtStatus> {
    let stored = file::with_fs(|fs| {
        fs.node(node).map(|n| {
            (n.security.as_deref().map(Descriptor::parse), n.is_dir(), n.is_program_file())
        })
    });
    match stored {
        Some((Some(d), _, _)) => d,
        Some((None, _, true)) => program_file_default(),
        Some((None, directory, false)) => file_default(directory),
        None => Err(NtStatus::FILE_DELETED),
    }
}

fn key_descriptor(id: registry::KeyId) -> Result<Descriptor, NtStatus> {
    let stored = registry::with(|r| Ok(r.security(id)?.0.map(Descriptor::parse)))?;
    match stored {
        Some(d) => d,
        None => key_default(),
    }
}

/// The descriptor `object` has of its own (stored, or its type's
/// default), or None for an object of a type that needs none and has
/// none (an unnamed event made without one), which `descriptor_of`
/// completes from the asker's defaults. Computed before any token's lock
/// is taken: the object may be the asker's own token, or a process or
/// thread whose token it is.
fn known_descriptor(object: &ObjectRef) -> Option<Result<Descriptor, NtStatus>> {
    let stored = || object.security.lock().as_deref().map(Descriptor::parse);
    Some(match &object.body {
        ObjectBody::File(f) => node_descriptor(f.node),
        ObjectBody::Key(k) => key_descriptor(k.id),
        // Processes, threads and tokens always have one (Windows' types
        // that require security): stored at creation, else (a kernel
        // handover's object) the same default computed now -- never the
        // asker's.
        ObjectBody::Process(p) => {
            let stored = p.security.lock().as_deref().map(Descriptor::parse);
            match stored {
                Some(d) => d,
                None => {
                    let token = p.token.lock().clone();
                    super::super::process::default_descriptor(&token, &object.mapping())
                }
            }
        }
        ObjectBody::Thread(t) => match stored() {
            Some(d) => d,
            None => {
                let token = t.process.token.lock().clone();
                super::super::process::default_descriptor(&token, &object.mapping())
            }
        },
        ObjectBody::Token(t) => match stored() {
            Some(d) => d,
            None => token_default(&t.data.lock()),
        },
        _ => stored()?,
    })
}

/// The descriptor `object` has (`known`: its `known_descriptor`), checked
/// or reported to the holder of `token`.
fn descriptor_of(
    known: Option<Result<Descriptor, NtStatus>>,
    token: &TokenData,
    object: &ObjectRef,
) -> Result<Descriptor, NtStatus> {
    match known {
        Some(d) => d,
        None => security::assign(None, None, false, token, &object.mapping(), false),
    }
}

/// The descriptor of a token nothing assigned one to (a logon's, a new
/// process's copy of its creator's): owner, group and default DACL its
/// own, so its user (and SYSTEM) may open it and others may not, and a
/// label of its own integrity level with no-write-up (a Low process may
/// still adjust its own token).
pub(super) fn token_default(data: &TokenData) -> Result<Descriptor, NtStatus> {
    let level = data.integrity_level();
    security::creator_default(data, &TOKEN_MAPPING, level, security::LABEL_NO_WRITE_UP)
}

/// Stores on token object `token`, made by the caller (NtDuplicateToken,
/// NtFilterToken), the descriptor DuplicateTokenEx documents for one made
/// without attributes: the creator's effective token's default DACL and
/// owner, with a label of the new token's own level.
pub(super) fn assign_token(call: &Call<'_>, token: &ObjectRef) -> Result<(), NtStatus> {
    let ObjectBody::Token(t) = &token.body else { return Ok(()) };
    let level = t.data.lock().integrity_level();
    let d = with_token(call, |creator| {
        security::creator_default(creator, &TOKEN_MAPPING, level, security::LABEL_NO_WRITE_UP)
    })?;
    *token.security.lock() = Some(d.to_bytes(u32::MAX)?);
    Ok(())
}

/// Before token `token`'s default DACL changes (TokenDefaultDacl): a
/// token whose descriptor is still its own default keeps the one it had,
/// as Windows' token keeps the descriptor it was created with.
pub(super) fn keep_token_descriptor(token: &ObjectRef) -> Result<(), NtStatus> {
    let ObjectBody::Token(t) = &token.body else { return Ok(()) };
    let mut stored = token.security.lock();
    if stored.is_none() {
        *stored = Some(token_default(&t.data.lock())?.to_bytes(u32::MAX)?);
    }
    Ok(())
}

fn store(object: &ObjectRef, d: &Descriptor) -> Result<(), NtStatus> {
    let bytes = d.to_bytes(u32::MAX)?;
    match &object.body {
        // A process's descriptor is the process's, whichever object
        // wraps it.
        ObjectBody::Process(p) => {
            *p.security.lock() = Some(bytes);
            Ok(())
        }
        ObjectBody::File(f) => {
            file::with_fs(|fs| fs.set_security(f.node, bytes)).map_err(|_| NtStatus::FILE_DELETED)
        }
        ObjectBody::Key(k) => registry::with(|r| r.set_security(k.id, bytes)),
        // A service's descriptor is its key's `Security\Security` value
        // (SetServiceObjectSecurity), which every later open reads.
        ObjectBody::Service(s) => {
            let now = super::super::platform::system_time();
            registry::with(|r| super::super::scm::store_descriptor(r, &s.name, &bytes, now))?;
            *object.security.lock() = Some(bytes);
            Ok(())
        }
        _ => {
            *object.security.lock() = Some(bytes);
            Ok(())
        }
    }
}

/// The access NtQuerySecurityObject (`set` false) or
/// NtSetSecurityObject needs for `info`.
fn needed_access(info: u32, set: bool) -> u32 {
    let mut access = 0;
    if info & (OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION)
        != 0
    {
        access |= if set { WRITE_OWNER } else { READ_CONTROL };
    }
    if info & DACL_SECURITY_INFORMATION != 0 {
        access |= if set { WRITE_DAC } else { READ_CONTROL };
    }
    if info & SACL_SECURITY_INFORMATION != 0 {
        access |= ACCESS_SYSTEM_SECURITY;
    }
    access
}

impl Call<'_> {
    /// The descriptor at `ptr` in the caller's memory.
    fn capture_descriptor(&self, ptr: u64) -> Result<Descriptor, NtStatus> {
        Descriptor::capture(ptr, |at, out| {
            self.process.read(at, out).map_err(|_| NtStatus::ACCESS_VIOLATION)
        })
    }

    /// OBJECT_ATTRIBUTES.SecurityDescriptor, captured (None: none given).
    pub(super) fn attributes_descriptor(
        &self,
        attrs_ptr: u64,
    ) -> Result<Option<Descriptor>, NtStatus> {
        if attrs_ptr == 0 {
            return Ok(None);
        }
        let field = attrs_ptr.checked_add(32).ok_or(NtStatus::ACCESS_VIOLATION)?;
        match self.read_u64(field)? {
            0 => Ok(None),
            sd => Ok(Some(self.capture_descriptor(sd)?)),
        }
    }
}

/// Assigns a new kernel object (not a file or key) its descriptor: the
/// given one completed with the creator's owner and group, else the
/// token's default DACL (kept for named objects, which others may open by
/// name; an unnamed one reports it when asked).
pub(super) fn assign_object(
    call: &Call<'_>,
    object: &KObject,
    attrs_ptr: u64,
) -> Result<(), NtStatus> {
    let captured = capture_object_security(call, attrs_ptr)?;
    assign_captured(call, object, captured)
}

/// What `assign_object` reads of OBJECT_ATTRIBUTES: the descriptor given
/// and whether the object is named. Taken by a service before it makes
/// anything (NtCreateThread), so a bad pointer fails it with nothing
/// made.
pub(super) struct ObjectSecurity {
    given: Option<Descriptor>,
    named: bool,
}

pub(super) fn capture_object_security(
    call: &Call<'_>,
    attrs_ptr: u64,
) -> Result<ObjectSecurity, NtStatus> {
    let given = call.attributes_descriptor(attrs_ptr)?;
    // ObjectName, at +16: below the descriptor's +32 just read.
    let named = attrs_ptr != 0 && call.read_u64(attrs_ptr + 16)? != 0;
    Ok(ObjectSecurity { given, named })
}

/// `assign_object` with OBJECT_ATTRIBUTES already read.
pub(super) fn assign_captured(
    call: &Call<'_>,
    object: &KObject,
    captured: ObjectSecurity,
) -> Result<(), NtStatus> {
    let ObjectSecurity { given, named } = captured;
    if given.is_none() && !named {
        return Ok(());
    }
    let mapping = object.mapping();
    let d = with_token(call, |t| security::assign(None, given, false, t, &mapping, false))?;
    *object.security.lock() = Some(d.to_bytes(u32::MAX)?);
    Ok(())
}

/// Assigns a file or directory just created its descriptor, inheriting
/// from its parent directory (automatic inheritance).
pub(super) fn assign_file(
    call: &Call<'_>,
    object: &ObjectRef,
    attrs_ptr: u64,
) -> Result<(), NtStatus> {
    let ObjectBody::File(f) = &object.body else { return Ok(()) };
    let given = call.attributes_descriptor(attrs_ptr)?;
    let (parent, directory) = file::with_fs(|fs| fs.node(f.node).map(|n| (n.parent(), n.is_dir())))
        .ok_or(NtStatus::FILE_DELETED)?;
    let d = with_token(call, |t| -> Result<Descriptor, NtStatus> {
        let parent = node_descriptor(parent)?;
        security::assign(Some(&parent), given, directory, t, &FILE_MAPPING, true)
    })?;
    store(object, &d)
}

/// Assigns a registry key just created its descriptor, inheriting from
/// its parent key.
pub(super) fn assign_key(
    call: &Call<'_>,
    id: registry::KeyId,
    attrs_ptr: u64,
) -> Result<(), NtStatus> {
    let given = call.attributes_descriptor(attrs_ptr)?;
    let parent = registry::with(|r| Ok(r.security(id)?.1))?;
    let d = with_token(call, |t| -> Result<Descriptor, NtStatus> {
        let parent = key_descriptor(parent)?;
        security::assign(Some(&parent), given, true, t, &KEY_MAPPING, true)
    })?;
    let bytes = d.to_bytes(u32::MAX)?;
    registry::with(|r| r.set_security(id, bytes))
}

/// NtQuerySecurityObject(Handle, SecurityInformation, SecurityDescriptor,
/// Length, *LengthNeeded): the parts asked for, self-relative;
/// STATUS_BUFFER_TOO_SMALL with the size when they do not fit.
pub(super) fn nt_query_security_object(call: &mut Call<'_>) -> NtStatus {
    let (h, info, buffer, length, needed) =
        (arg!(call, 0), arg!(call, 1) as u32, arg!(call, 2), arg!(call, 3) as u32, arg!(call, 4));
    let entry = tri!(call.handle(Handle(h)));
    tri!(entry.require(needed_access(info, false)));
    let known = known_descriptor(&entry.object);
    let d = tri!(with_token(call, |t| descriptor_of(known, t, &entry.object)));
    let bytes = tri!(d.to_bytes(info));
    if needed != 0 {
        tri!(call.write_u32(needed, bytes.len() as u32));
    }
    if (length as usize) < bytes.len() {
        return NtStatus::BUFFER_TOO_SMALL;
    }
    match call.process.write(buffer, &bytes) {
        Ok(()) => NtStatus::SUCCESS,
        Err(_) => NtStatus::ACCESS_VIOLATION,
    }
}

/// NtSetSecurityObject(Handle, SecurityInformation, SecurityDescriptor):
/// the parts `info` names replace the object's.
pub(super) fn nt_set_security_object(call: &mut Call<'_>) -> NtStatus {
    let (h, info, ptr) = (arg!(call, 0), arg!(call, 1) as u32, arg!(call, 2));
    let entry = tri!(call.handle(Handle(h)));
    tri!(entry.require(needed_access(info, true)));
    if ptr == 0 {
        return NtStatus::ACCESS_VIOLATION;
    }
    let new = tri!(call.capture_descriptor(ptr));
    // The setter's token decides which owners it may set and whether its
    // privileges count: an identification-level one may not act.
    let known = known_descriptor(&entry.object);
    let result = with_access_token(call, |t| -> Result<Descriptor, NtStatus> {
        let mut d = descriptor_of(known, t, &entry.object)?;
        security::set(&mut d, info, new, t)?;
        Ok(d)
    });
    let d = tri!(result);
    tri!(store(&entry.object, &d));
    NtStatus::SUCCESS
}

/// Runs `f` on the token opens are checked against: the thread's
/// impersonation token (STATUS_BAD_IMPERSONATION_LEVEL below impersonation
/// level), else the process's.
fn with_access_token<R>(
    call: &Call<'_>,
    f: impl FnOnce(&TokenData) -> Result<R, NtStatus>,
) -> Result<R, NtStatus> {
    with_token(call, |t| {
        if t.level().is_some_and(|l| l < super::super::token::SECURITY_IMPERSONATION) {
            return Err(NtStatus::BAD_IMPERSONATION_LEVEL);
        }
        f(t)
    })
}

/// SeDebugPrivilege's LUID.
const SE_DEBUG: u64 = 20;

/// The access an open of `object` (not a file or key) with `desired` is
/// granted (STATUS_ACCESS_DENIED). A process or thread opens with any
/// access for a caller whose effective token has SeDebugPrivilege
/// enabled, whatever its descriptor and label say ("Privilege
/// Constants": "Required to debug and adjust the memory of a process
/// owned by another account"). A denial of a process, thread or token is
/// recorded (`denied`).
pub(super) fn check_object(
    call: &Call<'_>,
    object: &ObjectRef,
    desired: u32,
) -> Result<u32, NtStatus> {
    let known = known_descriptor(object);
    let result = with_access_token(call, |t| {
        let mapping = object.mapping();
        let debug = matches!(object.body, ObjectBody::Process(_) | ObjectBody::Thread(_))
            && t.privileges.iter().any(|p| p.luid == SE_DEBUG && p.attributes & 2 != 0);
        if debug && desired & security::ACCESS_SYSTEM_SECURITY == 0 {
            let wanted = security::map_mask(desired & !security::MAXIMUM_ALLOWED, &mapping);
            let all = if desired & security::MAXIMUM_ALLOWED != 0 { mapping.all } else { 0 };
            return Ok(wanted | all);
        }
        let d = descriptor_of(known, t, object)?;
        security::access_check(&d, t, desired, &mapping, false)
    });
    if let Err(status) = result {
        denied(call, object, desired, status);
    }
    result
}

/// `check_object` with the caller's process's primary token, whatever
/// its thread impersonates (OpenThreadToken's OpenAsSelf).
pub(super) fn check_object_as_process(
    call: &Call<'_>,
    object: &ObjectRef,
    desired: u32,
) -> Result<u32, NtStatus> {
    let token = call.process.token.lock().clone();
    let ObjectBody::Token(t) = &token.body else { return Err(NtStatus::NO_TOKEN) };
    let known = known_descriptor(object);
    let result = {
        let data = t.data.lock();
        descriptor_of(known, &data, object)
            .and_then(|d| security::access_check(&d, &data, desired, &object.mapping(), false))
    };
    if let Err(status) = result {
        denied(call, object, desired, status);
    }
    result
}

/// `object`'s descriptor (its own or its type's default), self-relative.
pub(super) fn descriptor_bytes(object: &ObjectRef) -> Result<alloc::vec::Vec<u8>, NtStatus> {
    let stored = object.security.lock().as_deref().map(security::copy_bytes);
    match stored {
        Some(b) => b,
        None => match &object.body {
            ObjectBody::Token(t) => token_default(&t.data.lock())?.to_bytes(u32::MAX),
            _ => Err(NtStatus::INVALID_PARAMETER),
        },
    }
}

/// Whether the caller may create `object` in object directory `dir`.
/// The sessions' BaseNamedObjects directories are their sessions' (on
/// Windows, a session's directory's DACL grants its logon's user;
/// gala's sessions are named by number): a process of another session
/// creates nothing in `\Sessions\<n>\BaseNamedObjects` unless it is
/// SYSTEM or holds SeTcbPrivilege. In the global `\BaseNamedObjects`,
/// a file mapping (section) from a session other than 0 takes
/// SeCreateGlobalPrivilege (CreateFileMapping: "Creating a file mapping
/// object in the global namespace from a session other than session
/// zero requires the SeCreateGlobalPrivilege privilege"). Other
/// directories keep their own descriptors' checks (none yet: see
/// SECURITY "Status"). A refusal is a `security:` warning:
/// STATUS_ACCESS_DENIED.
pub(super) fn may_create_in(
    call: &Call<'_>,
    dir: &ObjectRef,
    object: &ObjectRef,
) -> Result<(), NtStatus> {
    const SE_TCB: u64 = 7;
    const SE_CREATE_GLOBAL: u64 = 30;
    let Some(session) =
        super::super::session::ids().map_err(|_| NtStatus::NO_MEMORY)?.into_iter().find(|&id| {
            super::super::session::bno(id).is_some_and(|d| crate::mm::heap::KArc::ptr_eq(&d, dir))
        })
    else {
        return Ok(());
    };
    let mine = call.process.session;
    let system = with_token(call, |t| t.user.sid == LOCAL_SYSTEM);
    let refused = if session != 0 {
        session != mine && !system && !holds_privilege(call, SE_TCB)
    } else {
        matches!(object.body, ObjectBody::Section(_))
            && mine != 0
            && !holds_privilege(call, SE_CREATE_GLOBAL)
    };
    if !refused {
        return Ok(());
    }
    crate::warn!(
        "security: pid {} ({}, session {mine}) may not create {} in session {session}'s \
         BaseNamedObjects{}",
        call.process.id,
        call.process.name,
        object.type_name(),
        if session == 0 { " (no SeCreateGlobalPrivilege)" } else { "" }
    );
    Err(NtStatus::ACCESS_DENIED)
}

/// How many process, thread and token opens were refused (the first
/// ones, then every hundredth, are log lines).
static DENIALS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Records that `call`'s process may not have `desired` of process,
/// thread or token `object` (`status`: STATUS_ACCESS_DENIED, or
/// STATUS_BAD_IMPERSONATION_LEVEL for an identification token): an
/// `access denied` event in the `process` category, and a log line for
/// the first 64 and every hundredth after (a task manager polling what
/// it may not open would otherwise fill the log).
fn denied(call: &Call<'_>, object: &ObjectRef, desired: u32, status: NtStatus) {
    let (kind, id, name) = match &object.body {
        ObjectBody::Process(p) => ("process", p.id, p.name),
        ObjectBody::Thread(t) => ("thread", t.id, t.process.name),
        ObjectBody::Token(t) => ("token", t.id, ""),
        _ => return,
    };
    let n = DENIALS.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1;
    if n <= 64 || n.is_multiple_of(100) {
        crate::warn!(
            "security: pid {} ({}) denied {} access {:#010x} to {} {} ({}): {:#010x} ({} refusals so far)",
            call.process.id,
            call.process.name,
            kind,
            desired,
            kind,
            id,
            name,
            status.0,
            n
        );
    }
    crate::events::emit(
        crate::events::Category::Process,
        "access denied",
        format_args!(
            r#""by":{},"type":"{kind}","id":{id},"desired":{desired},"status":{}"#,
            call.process.id, status.0
        ),
    );
}

/// The access an open of key `id` is granted.
pub(super) fn check_key(
    call: &Call<'_>,
    id: registry::KeyId,
    desired: u32,
    backup: bool,
) -> Result<u32, NtStatus> {
    with_access_token(call, |t| {
        let d = key_descriptor(id)?;
        security::access_check(&d, t, desired, &KEY_MAPPING, backup)
    })
}

/// Creating a subkey of `parent` needs KEY_CREATE_SUB_KEY on it.
pub(super) fn check_key_create(call: &Call<'_>, parent: registry::KeyId) -> Result<(), NtStatus> {
    const KEY_CREATE_SUB_KEY: u32 = 0x0004;
    check_key(call, parent, KEY_CREATE_SUB_KEY, false).map(drop)
}

// Directory and file rights the checks use.
const FILE_LIST_DIRECTORY: u32 = 0x0001;
const FILE_ADD_FILE: u32 = 0x0002;
const FILE_ADD_SUBDIRECTORY: u32 = 0x0004;
const FILE_DELETE_CHILD: u32 = 0x0040;
const FILE_READ_ATTRIBUTES: u32 = 0x0080;
const DELETE: u32 = 0x0001_0000;
const FILE_DIRECTORY_FILE: u32 = 0x0001;
const FILE_OPEN_FOR_BACKUP_INTENT: u32 = 0x4000;

/// The access NtCreateFile/NtOpenFile of `path` with `desired` is granted:
/// an existing file's descriptor decides, where its parent directory
/// adds DELETE (FILE_DELETE_CHILD) and FILE_READ_ATTRIBUTES
/// (FILE_LIST_DIRECTORY), as documented; creating one needs FILE_ADD_FILE
/// (FILE_ADD_SUBDIRECTORY for a directory) on the parent and grants what
/// was asked. Backup intent lets SeBackup/SeRestore grant access.
pub(super) fn file_access(
    call: &Call<'_>,
    path: &file::FilePath,
    desired: u32,
    disposition: u32,
    options: u32,
) -> Result<u32, NtStatus> {
    let (node, parent) = file::lookup_path(path)?;
    let backup = options & FILE_OPEN_FOR_BACKUP_INTENT != 0;
    let maximum = desired & security::MAXIMUM_ALLOWED != 0;
    with_access_token(call, |t| {
        let parent_grants = match parent {
            Some(p) => {
                let pd = node_descriptor(p)?;
                security::access_check(&pd, t, security::MAXIMUM_ALLOWED, &FILE_MAPPING, backup)
                    .unwrap_or(0)
            }
            None => 0,
        };
        let Some(node) = node else {
            if parent.is_none() || matches!(disposition, file::FILE_OPEN | file::FILE_OVERWRITE) {
                // Missing: the open reports it.
                return Ok(FILE_MAPPING.map(desired));
            }
            let need = if options & FILE_DIRECTORY_FILE != 0 {
                FILE_ADD_SUBDIRECTORY
            } else {
                FILE_ADD_FILE
            };
            if parent_grants & need == 0 {
                return Err(NtStatus::ACCESS_DENIED);
            }
            return Ok(FILE_MAPPING.map(desired));
        };
        let d = node_descriptor(node)?;
        let mut extra = 0;
        if parent_grants & FILE_DELETE_CHILD != 0 {
            extra |= DELETE;
        }
        if parent_grants & FILE_LIST_DIRECTORY != 0 {
            extra |= FILE_READ_ATTRIBUTES;
        }
        let wanted = security::map_mask(desired & !security::MAXIMUM_ALLOWED, &FILE_MAPPING);
        let rest = (desired & security::MAXIMUM_ALLOWED) | (wanted & !extra);
        match security::access_check(&d, t, rest, &FILE_MAPPING, backup) {
            Ok(g) => Ok(g | (extra & if maximum { u32::MAX } else { wanted })),
            Err(NtStatus::ACCESS_DENIED)
                if wanted & !extra == 0 && (extra & wanted != 0 || maximum && extra != 0) =>
            {
                Ok(extra & if maximum { u32::MAX } else { wanted })
            }
            Err(e) => Err(e),
        }
    })
}

/// Runs `f` on the caller's effective token if it may act for the
/// caller: a primary token, or an impersonation token at impersonation
/// level or above. A thread impersonating at identification or anonymous
/// level holds no privileges and is no one's elevation (its holder may
/// identify the client, "cannot impersonate the client"), so the
/// privilege and elevation checks answer `None` for it.
fn with_acting_token<R>(call: &Call<'_>, f: impl FnOnce(&TokenData) -> R) -> Option<R> {
    with_token(call, |t| {
        if t.level().is_some_and(|l| l < super::super::token::SECURITY_IMPERSONATION) {
            return None;
        }
        Some(f(t))
    })
}

/// Whether the caller's effective token holds privilege `luid`, enabled
/// or not (never an identification-level token: `with_acting_token`).
pub(super) fn holds_privilege(call: &Call<'_>, luid: u64) -> bool {
    with_acting_token(call, |t| t.privileges.iter().any(|p| p.luid == luid)).unwrap_or(false)
}

/// Whether privilege `luid` is enabled in the caller's effective token
/// (never an identification-level token's).
pub(super) fn effective_privilege(call: &Call<'_>, luid: u64) -> bool {
    with_acting_token(call, |t| {
        t.privileges.iter().any(|p| p.luid == luid && p.attributes & 2 != 0)
    })
    .unwrap_or(false)
}

/// Whether the caller's effective token is elevated (BUILTIN\\Administrators
/// enabled, not deny-only) or LocalSystem's: wlanapi's plaintext keys
/// (WLAN_PROFILE_GET_PLAINTEXT_KEY) are for these only. An
/// identification-level token is not.
pub(super) fn effective_elevated(call: &Call<'_>) -> bool {
    with_acting_token(call, |t| t.elevated() || t.user.sid == LOCAL_SYSTEM).unwrap_or(false)
}

/// The token a private-object call names (`h`, needing TOKEN_QUERY), or
/// None for a NULL handle; `f` runs on its data.
fn with_client_token<R>(
    call: &Call<'_>,
    h: u64,
    f: impl FnOnce(Option<&TokenData>) -> Result<R, NtStatus>,
) -> Result<R, NtStatus> {
    if h == 0 {
        return f(None);
    }
    let entry = call.handle(Handle(h))?;
    let ObjectBody::Token(t) = &entry.object.body else {
        return Err(NtStatus::OBJECT_TYPE_MISMATCH);
    };
    entry.require(super::super::token::TOKEN_QUERY)?;
    f(Some(&t.data.lock()))
}

impl Call<'_> {
    /// A caller's GENERIC_MAPPING (four ULONGs, the same in x86 and x64).
    fn capture_mapping(&self, ptr: u64) -> Result<GenericMapping, NtStatus> {
        let mut b = [0u8; 16];
        self.process.read(ptr, &mut b).map_err(|_| NtStatus::ACCESS_VIOLATION)?;
        let at = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        Ok(GenericMapping { read: at(0), write: at(4), execute: at(8), all: at(12) })
    }

    /// An optional descriptor argument (0: none).
    fn optional_descriptor(&self, ptr: u64) -> Result<Option<Descriptor>, NtStatus> {
        if ptr == 0 { Ok(None) } else { self.capture_descriptor(ptr).map(Some) }
    }

    /// Writes a private object's new descriptor, self-relative, to the
    /// caller's buffer (its size to `needed`); STATUS_BUFFER_TOO_SMALL
    /// when it does not fit.
    fn put_descriptor(&self, d: &Descriptor, buffer: u64, length: u32, needed: u64) -> NtStatus {
        let bytes = tri!(d.to_bytes(u32::MAX));
        if needed != 0 {
            tri!(self.write_u32(needed, bytes.len() as u32));
        }
        if (length as usize) < bytes.len() {
            return NtStatus::BUFFER_TOO_SMALL;
        }
        match self.process.write(buffer, &bytes) {
            Ok(()) => NtStatus::SUCCESS,
            Err(_) => NtStatus::ACCESS_VIOLATION,
        }
    }
}

/// The SEF_* flags the private-object calls act on (or need not: no
/// OWNER RIGHTS restriction is applied to a creator's DACL, so
/// SEF_AVOID_OWNER_RESTRICTION, 0x1000, changes nothing); others are
/// recorded (SEF_DEFAULT_DESCRIPTOR_FOR_OBJECT only matters with object
/// types, the mandatory-label flags are not implemented).
const SEF_KNOWN: u32 = 0x1000
    | security::SEF_DACL_AUTO_INHERIT
    | security::SEF_SACL_AUTO_INHERIT
    | security::SEF_DEFAULT_DESCRIPTOR_FOR_OBJECT
    | security::SEF_AVOID_PRIVILEGE_CHECK
    | security::SEF_AVOID_OWNER_CHECK
    | security::SEF_DEFAULT_OWNER_FROM_PARENT
    | security::SEF_DEFAULT_GROUP_FROM_PARENT;

fn record_flags(service: &'static str, flags: u32) {
    if flags & !SEF_KNOWN != 0 {
        super::super::ledger::record(service, "SEF flags", u64::from(flags & !SEF_KNOWN));
    }
}

/// GalaNewSecurityObject(ParentDescriptor, CreatorDescriptor,
/// IsContainer, AutoInheritFlags, Token, GenericMapping, Buffer, Length,
/// *LengthNeeded): advapi32's CreatePrivateObjectSecurity* (gala's
/// service: Windows computes these in user mode; here the kernel's
/// inheritance rules serve both). The descriptors may be absolute or
/// self-relative; the result is self-relative.
pub(super) fn gala_new_security_object(call: &mut Call<'_>) -> NtStatus {
    let (parent, creator, container, flags, token) = (
        arg!(call, 0),
        arg!(call, 1),
        arg!(call, 2) as u32 != 0,
        arg!(call, 3) as u32,
        arg!(call, 4),
    );
    let (mapping, buffer, length, needed) =
        (arg!(call, 5), arg!(call, 6), arg!(call, 7) as u32, arg!(call, 8));
    record_flags("GalaNewSecurityObject", flags);
    let mapping = tri!(call.capture_mapping(mapping));
    let parent = tri!(call.optional_descriptor(parent));
    let creator = tri!(call.optional_descriptor(creator));
    let d = tri!(with_client_token(call, token, |t| {
        security::new_private(parent.as_ref(), creator, container, flags, t, &mapping)
    }));
    call.put_descriptor(&d, buffer, length, needed)
}

/// GalaSetSecurityObject(SecurityInformation, ModificationDescriptor,
/// ObjectsDescriptor, AutoInheritFlags, Token, GenericMapping, Buffer,
/// Length, *LengthNeeded): advapi32's SetPrivateObjectSecurity*: the
/// object's descriptor with `info`'s parts of the modification merged.
pub(super) fn gala_set_security_object(call: &mut Call<'_>) -> NtStatus {
    let (info, modification, object, flags, token) =
        (arg!(call, 0) as u32, arg!(call, 1), arg!(call, 2), arg!(call, 3) as u32, arg!(call, 4));
    let (mapping, buffer, length, needed) =
        (arg!(call, 5), arg!(call, 6), arg!(call, 7) as u32, arg!(call, 8));
    record_flags("GalaSetSecurityObject", flags);
    let mapping = tri!(call.capture_mapping(mapping));
    if modification == 0 || object == 0 {
        return NtStatus::ACCESS_VIOLATION;
    }
    let new = tri!(call.capture_descriptor(modification));
    let current = tri!(call.capture_descriptor(object));
    let d = tri!(with_client_token(call, token, |t| {
        security::set_private(current, info, new, flags, t, &mapping)
    }));
    call.put_descriptor(&d, buffer, length, needed)
}
