//! Security descriptors on objects (docs/SECURITY.md, phase S2):
//! NtQuerySecurityObject and NtSetSecurityObject over `nt::security`,
//! and what object creation assigns. Files keep their descriptor on the
//! ramfs node, keys on the registry node, other objects on the KObject.
//! Objects nothing assigned one to (boot files and keys, processes,
//! threads, unnamed objects created without one) report a default.
//! Service numbers are gala's until verified (reached through ntdll).

use super::super::container::{ALL_PACKAGES, ALL_RESTRICTED_PACKAGES};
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
use super::super::token::{
    ANONYMOUS, LOCAL_SYSTEM, MEDIUM_LEVEL, Sid, TOKEN_MAPPING, TOKEN_QUERY, TokenData,
};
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

// The boot's files, directories and keys (and keys and directories a
// program makes without a descriptor reaching them) have no descriptor
// stored. They have Windows' layout instead: an explicit DACL at each of
// the places Windows sets one (`FILE_ANCHORS`, `KEY_ANCHORS`, the users'
// hives), and below those what that DACL passes on by inheritance, as
// if the boot had made them there (`security::inherit_from`). So a
// boot-made file reports, and is checked against, the descriptor it
// would have on Windows, and a program's new file inherits the same.

const EVERYONE: Sid = Sid::new(1, &[0]);
const AUTHENTICATED_USERS: Sid = Sid::new(5, &[11]);
const RESTRICTED: Sid = Sid::new(5, &[12]);
const CREATOR_OWNER: Sid = security::CREATOR_OWNER;
const OICI: u8 = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
const IO: u8 = security::INHERIT_ONLY_ACE;

const FILE_GENERIC_READ_EXECUTE: u32 = 0x0012_00a9;
/// icacls' (M): reading, writing, executing and deleting, not changing
/// the DACL or the owner.
const FILE_MODIFY: u32 = 0x0013_01bf;
/// FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | FILE_WRITE_EA |
/// FILE_WRITE_ATTRIBUTES (icacls' WD,AD,WEA,WA): what ProgramData and
/// Public let Users do in a folder: make things (theirs, by CREATOR
/// OWNER), not change what others made.
const FILE_CREATE_CHILDREN: u32 = 0x0000_0116;
/// SYNCHRONIZE | FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | FILE_TRAVERSE
/// (icacls' S,WD,AD,X): `C:\Windows\Temp`'s for Users, who make files
/// there without listing it.
const FILE_CREATE_UNLISTED: u32 = 0x0010_0026;
const KEY_READ: u32 = 0x0002_0019;
const READ_CONTROL_WRITE_DAC: u32 = READ_CONTROL | WRITE_DAC;

/// A place with Windows' own DACL: its path in lower case (a volume
/// path without the leading `\`, or a registry name), its owner and its
/// ACEs (mask, SID, inheritance).
struct Anchor {
    path: &'static str,
    owner: Sid,
    aces: &'static [(u32, Sid, u8)],
}

/// Full control for TrustedInstaller, SYSTEM and Administrators (and a
/// creator, who is one of them), reading and executing for Users and for
/// app containers: the Windows tree's and Program Files' (icacls on Windows 11).
const SYSTEM_TREE: &[(u32, Sid, u8)] = &[
    (FILE_ALL_ACCESS, TRUSTED_INSTALLER, OICI),
    (FILE_ALL_ACCESS, LOCAL_SYSTEM, OICI),
    (FILE_ALL_ACCESS, ADMINISTRATORS, OICI),
    (FILE_ALL_ACCESS, CREATOR_OWNER, OICI | IO),
    (FILE_GENERIC_READ_EXECUTE, USERS, OICI),
    (FILE_GENERIC_READ_EXECUTE, ALL_PACKAGES, OICI),
    (FILE_GENERIC_READ_EXECUTE, ALL_RESTRICTED_PACKAGES, OICI),
];

/// A shared folder anyone may add to, each keeping what they made:
/// ProgramData's and Public's.
const SHARED_TREE: &[(u32, Sid, u8)] = &[
    (FILE_ALL_ACCESS, LOCAL_SYSTEM, OICI),
    (FILE_ALL_ACCESS, ADMINISTRATORS, OICI),
    (FILE_ALL_ACCESS, CREATOR_OWNER, OICI | IO),
    (FILE_GENERIC_READ_EXECUTE, USERS, OICI),
    (FILE_CREATE_CHILDREN, USERS, CONTAINER_INHERIT_ACE),
];

/// The volume paths with Windows' explicit DACLs. The root's is Windows'
/// `C:\`: Authenticated Users may make folders there (not files), and
/// a folder made there is theirs to change (Modify, inherited); the
/// rest read it. So a folder the boot makes at the root (`C:\gala`, the
/// run directory with the run's programs and data, and the trees
/// scenarios unpack there) is what a user's own working folder at the
/// root is on Windows: its programs and data readable, new files
/// anyone's to make and change, the boot's program files still no one's
/// to replace (Modify has no FILE_DELETE_CHILD).
const FILE_ANCHORS: &[Anchor] = &[
    Anchor {
        path: "",
        owner: TRUSTED_INSTALLER,
        aces: &[
            (FILE_ALL_ACCESS, ADMINISTRATORS, OICI),
            (FILE_ALL_ACCESS, LOCAL_SYSTEM, OICI),
            (FILE_GENERIC_READ_EXECUTE, USERS, OICI),
            (FILE_MODIFY, AUTHENTICATED_USERS, OICI | IO),
            (FILE_ADD_SUBDIRECTORY, AUTHENTICATED_USERS, 0),
        ],
    },
    Anchor { path: "windows", owner: TRUSTED_INSTALLER, aces: SYSTEM_TREE },
    Anchor {
        path: "windows\\temp",
        owner: LOCAL_SYSTEM,
        aces: &[
            (FILE_ALL_ACCESS, LOCAL_SYSTEM, OICI),
            (FILE_ALL_ACCESS, ADMINISTRATORS, OICI),
            (FILE_ALL_ACCESS, CREATOR_OWNER, OICI | IO),
            (FILE_CREATE_UNLISTED, USERS, CONTAINER_INHERIT_ACE),
        ],
    },
    // The registry's files (the log holds the SAM's hashes) and
    // SYSTEM's profile: SYSTEM's and Administrators' alone.
    Anchor {
        path: "windows\\system32\\config",
        owner: LOCAL_SYSTEM,
        aces: &[(FILE_ALL_ACCESS, LOCAL_SYSTEM, OICI), (FILE_ALL_ACCESS, ADMINISTRATORS, OICI)],
    },
    Anchor { path: "program files", owner: TRUSTED_INSTALLER, aces: SYSTEM_TREE },
    Anchor { path: "program files (x86)", owner: TRUSTED_INSTALLER, aces: SYSTEM_TREE },
    Anchor { path: "programdata", owner: LOCAL_SYSTEM, aces: SHARED_TREE },
    Anchor {
        path: "users",
        owner: LOCAL_SYSTEM,
        aces: &[
            (FILE_ALL_ACCESS, LOCAL_SYSTEM, OICI),
            (FILE_ALL_ACCESS, ADMINISTRATORS, OICI),
            (FILE_GENERIC_READ_EXECUTE, USERS, OICI),
            (FILE_GENERIC_READ_EXECUTE, EVERYONE, OICI),
        ],
    },
    Anchor { path: "users\\public", owner: LOCAL_SYSTEM, aces: SHARED_TREE },
];

/// The machine's and the users' roots: SYSTEM's and Administrators',
/// read by everyone (their hives have their own).
const REGISTRY_ROOT: &[(u32, Sid, u8)] = &[
    (KEY_ALL_ACCESS, LOCAL_SYSTEM, CONTAINER_INHERIT_ACE),
    (KEY_ALL_ACCESS, ADMINISTRATORS, CONTAINER_INHERIT_ACE),
    (KEY_READ, EVERYONE, CONTAINER_INHERIT_ACE),
    (KEY_READ, RESTRICTED, CONTAINER_INHERIT_ACE),
    (KEY_READ, ALL_PACKAGES, CONTAINER_INHERIT_ACE),
    (KEY_READ, REGISTRY_READ, CONTAINER_INHERIT_ACE),
];

/// The capability registryRead, which a less privileged container needs to
/// read the registry.
const REGISTRY_READ: Sid = Sid::new(
    15,
    &[
        3,
        1024,
        1_065_365_936,
        1_281_604_716,
        3_511_738_428,
        1_654_721_687,
        432_734_479,
        3_232_135_806,
        4_053_264_122,
        3_456_934_681,
    ],
);

/// HKLM\SOFTWARE's and HKLM\SYSTEM's: full control for SYSTEM,
/// Administrators and TrustedInstaller (and a creator), reading for
/// Users and for app containers.
const MACHINE_HIVE: &[(u32, Sid, u8)] = &[
    (KEY_ALL_ACCESS, LOCAL_SYSTEM, CONTAINER_INHERIT_ACE),
    (KEY_ALL_ACCESS, ADMINISTRATORS, CONTAINER_INHERIT_ACE),
    (KEY_ALL_ACCESS, TRUSTED_INSTALLER, CONTAINER_INHERIT_ACE),
    (KEY_ALL_ACCESS, CREATOR_OWNER, CONTAINER_INHERIT_ACE | IO),
    (KEY_READ, USERS, CONTAINER_INHERIT_ACE),
    (KEY_READ, ALL_PACKAGES, CONTAINER_INHERIT_ACE),
    (KEY_READ, REGISTRY_READ, CONTAINER_INHERIT_ACE),
];

/// HKLM\SAM's and HKLM\SECURITY's (regedit's Permissions on Windows):
/// SYSTEM all access; Administrators READ_CONTROL and WRITE_DAC only (an
/// administrator may change the DACL, not read the secrets without
/// doing so); nobody else anything.
const SECRET_HIVE: &[(u32, Sid, u8)] = &[
    (KEY_ALL_ACCESS, LOCAL_SYSTEM, CONTAINER_INHERIT_ACE),
    (READ_CONTROL_WRITE_DAC, ADMINISTRATORS, CONTAINER_INHERIT_ACE),
];

const KEY_ANCHORS: &[Anchor] = &[
    Anchor { path: "\\registry", owner: ADMINISTRATORS, aces: REGISTRY_ROOT },
    Anchor { path: "\\registry\\machine", owner: ADMINISTRATORS, aces: REGISTRY_ROOT },
    Anchor { path: "\\registry\\machine\\sam", owner: ADMINISTRATORS, aces: SECRET_HIVE },
    Anchor { path: "\\registry\\machine\\security", owner: ADMINISTRATORS, aces: SECRET_HIVE },
    Anchor { path: "\\registry\\machine\\software", owner: ADMINISTRATORS, aces: MACHINE_HIVE },
    Anchor { path: "\\registry\\machine\\system", owner: ADMINISTRATORS, aces: MACHINE_HIVE },
    Anchor { path: "\\registry\\user", owner: ADMINISTRATORS, aces: REGISTRY_ROOT },
    Anchor {
        path: "\\registry\\user\\.default",
        owner: LOCAL_SYSTEM,
        aces: &[
            (KEY_ALL_ACCESS, LOCAL_SYSTEM, CONTAINER_INHERIT_ACE),
            (KEY_ALL_ACCESS, ADMINISTRATORS, CONTAINER_INHERIT_ACE),
            (KEY_READ, USERS, CONTAINER_INHERIT_ACE),
        ],
    },
];

/// Where nothing is inherited: SYSTEM's and Administrators' (what a
/// creator with an administrator's default DACL would give).
const FALLBACK: &[(u32, Sid, u8)] =
    &[(FILE_ALL_ACCESS, LOCAL_SYSTEM, 0), (FILE_ALL_ACCESS, ADMINISTRATORS, 0)];
const KEY_FALLBACK: &[(u32, Sid, u8)] =
    &[(KEY_ALL_ACCESS, LOCAL_SYSTEM, 0), (KEY_ALL_ACCESS, ADMINISTRATORS, 0)];

/// An anchor's descriptor: its owner, SYSTEM's group, its DACL
/// auto-inherited (and protected below the root, as Windows' are).
fn anchor_descriptor(
    owner: Sid,
    aces: &[(u32, Sid, u8)],
    top: bool,
) -> Result<Descriptor, NtStatus> {
    let mut control = SE_DACL_PRESENT | security::SE_DACL_AUTO_INHERITED;
    if !top {
        control |= security::SE_DACL_PROTECTED;
    }
    Ok(Descriptor {
        control,
        owner: Some(owner),
        group: Some(LOCAL_SYSTEM),
        dacl: Some(security::allow_acl(aces)?),
        sacl: None,
    })
}

/// Whether `path` (UTF-16) is `lower` (ASCII, lower case), ignoring case.
fn same_path(path: &[u16], lower: &str) -> bool {
    path.len() == lower.len()
        && path
            .iter()
            .zip(lower.bytes())
            .all(|(&c, p)| u8::try_from(c).is_ok_and(|c| c.to_ascii_lowercase() == p))
}

/// NT SERVICE\\TrustedInstaller, the owner of Windows' system files.
const TRUSTED_INSTALLER: Sid =
    Sid::new(5, &[80, 956_008_885, 3_418_522_649, 1_831_038_044, 1_853_292_631, 2_271_478_464]);

/// What the boot's program files have (`ramfs::Node::is_program_file`)
/// while no descriptor was set on them: a Windows system file's (as
/// `icacls C:\Windows\System32\kernel32.dll` shows it): owner and full
/// control TrustedInstaller; reading and executing for Administrators,
/// SYSTEM, Users and app containers. Nobody else writes one; deleting one takes
/// FILE_DELETE_CHILD on its directory, as on Windows. A copy is the
/// copier's (its descriptor inherited from where it goes).
fn program_file_default() -> Result<Descriptor, NtStatus> {
    let dacl = security::allow_acl(&[
        (FILE_ALL_ACCESS, TRUSTED_INSTALLER, 0),
        (FILE_GENERIC_READ_EXECUTE, ADMINISTRATORS, 0),
        (FILE_GENERIC_READ_EXECUTE, LOCAL_SYSTEM, 0),
        (FILE_GENERIC_READ_EXECUTE, USERS, 0),
        (FILE_GENERIC_READ_EXECUTE, ALL_PACKAGES, 0),
        (FILE_GENERIC_READ_EXECUTE, ALL_RESTRICTED_PACKAGES, 0),
    ])?;
    Ok(Descriptor {
        control: SE_DACL_PRESENT,
        owner: Some(TRUSTED_INSTALLER),
        group: Some(TRUSTED_INSTALLER),
        dacl: Some(dacl),
        sacl: None,
    })
}

/// One node on the way from a tree's root to a file (`node_descriptor`).
struct Step {
    stored: Option<alloc::vec::Vec<u8>>,
    directory: bool,
    program: bool,
    anchor: Option<&'static Anchor>,
}

/// The integrity level of file `node` (`security::label`).
pub fn file_level(node: NodeId) -> Result<u32, NtStatus> {
    // Most images are the boot's, which have no label.
    let plain = file::with_fs(|fs| {
        fs.node(node).is_some_and(|n| n.security.is_none() && n.is_program_file())
    });
    if plain {
        return Ok(MEDIUM_LEVEL);
    }
    Ok(security::label(&node_descriptor(node)?).0)
}

/// The descriptor of file system node `node`: its own, else (a boot
/// file or directory) Windows' layout's (`FILE_ANCHORS`), inherited down
/// from the nearest node above it that has one of its own or is an
/// anchor. The boot's program files have a system file's.
fn node_descriptor(node: NodeId) -> Result<Descriptor, NtStatus> {
    use crate::mm::heap::TryVec;
    let steps = file::with_fs(|fs| -> Result<alloc::vec::Vec<Step>, NtStatus> {
        let mut ids = alloc::vec::Vec::new();
        let mut at = node;
        loop {
            let n = fs.node(at).ok_or(NtStatus::FILE_DELETED)?;
            ids.try_push(at).map_err(|_| NtStatus::NO_MEMORY)?;
            // A boot file with no descriptor needs nothing above it.
            if ids.len() == 1 && n.security.is_none() && n.is_program_file() {
                break;
            }
            if n.security.is_some() || at == n.volume() || n.parent() == at {
                break;
            }
            at = n.parent();
        }
        ids.reverse();
        // The anchors are C:'s (the root tree's); another volume's root
        // has the root's DACL.
        let top = ids[0];
        let c_tree = fs.node(top).is_some_and(|n| n.volume() == crate::fs::ramfs::ROOT);
        let at_root = fs.node(top).is_some_and(|n| top == n.volume() || n.parent() == top);
        // The path so far, without its leading `\`: the walk may have
        // stopped at a node with a descriptor of its own, and anchors
        // below it are still matched by their full path.
        let mut path = if at_root {
            alloc::vec::Vec::new()
        } else {
            let mut p = fs.path_of(top).map_err(|_| NtStatus::NO_MEMORY)?;
            p.remove(0);
            p
        };
        let mut steps = alloc::vec::Vec::new();
        for (i, &id) in ids.iter().enumerate() {
            let n = fs.node(id).ok_or(NtStatus::FILE_DELETED)?;
            if i > 0 {
                if !path.is_empty() {
                    path.try_push(u16::from(b'\\')).map_err(|_| NtStatus::NO_MEMORY)?;
                }
                path.try_extend_from_slice(n.name()).map_err(|_| NtStatus::NO_MEMORY)?;
            }
            let anchor = if i == 0 && at_root {
                Some(&FILE_ANCHORS[0])
            } else if c_tree {
                FILE_ANCHORS[1..].iter().find(|a| same_path(&path, a.path))
            } else {
                None
            };
            let stored = match n.security.as_deref() {
                Some(b) => Some(security::copy_bytes(b)?),
                None => None,
            };
            steps
                .try_push(Step {
                    stored,
                    directory: n.is_dir(),
                    program: n.is_program_file(),
                    anchor,
                })
                .map_err(|_| NtStatus::NO_MEMORY)?;
        }
        Ok(steps)
    })?;
    fold_steps(&steps)
}

/// The descriptor of the last of `steps` (root first): the deepest one
/// with a descriptor of its own or an anchor's, inherited the rest of
/// the way down.
fn fold_steps(steps: &[Step]) -> Result<Descriptor, NtStatus> {
    let last = steps.len().checked_sub(1).ok_or(NtStatus::FILE_DELETED)?;
    if steps[last].stored.is_none() && steps[last].program {
        return program_file_default();
    }
    let start = steps
        .iter()
        .rposition(|s| s.stored.is_some() || s.anchor.is_some())
        .ok_or(NtStatus::FILE_DELETED)?;
    let own = |s: &Step| -> Result<Descriptor, NtStatus> {
        match (&s.stored, s.anchor) {
            (Some(b), _) => Descriptor::parse(b),
            (None, Some(a)) => anchor_descriptor(a.owner, a.aces, a.path.is_empty()),
            (None, None) => Err(NtStatus::FILE_DELETED),
        }
    };
    let mut d = own(&steps[start])?;
    for s in &steps[start + 1..] {
        d = if s.stored.is_none() && s.program {
            program_file_default()?
        } else {
            security::inherit_from(&d, s.directory, &FILE_MAPPING, FALLBACK)?
        };
    }
    Ok(d)
}

/// The DACL a user's hive (`HKEY_USERS\<SID>`, `<SID>_Classes`) has on
/// Windows: full control for the user, SYSTEM and Administrators,
/// reading for RESTRICTED and for app containers.
fn user_hive(name: &[u16]) -> Option<Sid> {
    let prefix = "\\registry\\user\\";
    if name.len() <= prefix.len() || !same_path(&name[..prefix.len()], prefix) {
        return None;
    }
    let rest = &name[prefix.len()..];
    if rest.contains(&u16::from(b'\\')) {
        return None;
    }
    let suffix = "_classes";
    let text = if rest.len() > suffix.len() && same_path(&rest[rest.len() - suffix.len()..], suffix)
    {
        &rest[..rest.len() - suffix.len()]
    } else {
        rest
    };
    super::super::accounts::parse_sid_text(text)
}

/// The descriptor of key `id`: its own, else Windows' layout's
/// (`KEY_ANCHORS` and the users' hives), inherited down from the nearest
/// key above it that has one of its own or is an anchor.
fn key_descriptor(id: registry::KeyId) -> Result<Descriptor, NtStatus> {
    use crate::mm::heap::TryVec;
    let chain = registry::with(|r| r.security_chain(id))?;
    let mut name: alloc::vec::Vec<u16> = alloc::vec::Vec::new();
    // (stored, anchor, the user of a hive) for each key, root first.
    let mut start = None;
    let mut found: alloc::vec::Vec<(Option<&'static Anchor>, Option<Sid>)> = alloc::vec::Vec::new();
    for (i, (part, stored)) in chain.iter().enumerate() {
        name.try_push(u16::from(b'\\')).map_err(|_| NtStatus::NO_MEMORY)?;
        name.try_extend_from_slice(part).map_err(|_| NtStatus::NO_MEMORY)?;
        let anchor = KEY_ANCHORS.iter().find(|a| same_path(&name, a.path));
        let hive = if anchor.is_none() { user_hive(&name) } else { None };
        if stored.is_some() || anchor.is_some() || hive.is_some() {
            start = Some(i);
        }
        found.try_push((anchor, hive)).map_err(|_| NtStatus::NO_MEMORY)?;
    }
    let start = start.ok_or(NtStatus::INVALID_HANDLE)?;
    let mut d = match (&chain[start].1, found[start]) {
        (Some(b), _) => Descriptor::parse(b)?,
        (None, (Some(a), _)) => anchor_descriptor(a.owner, a.aces, start == 0)?,
        (None, (None, Some(user))) => anchor_descriptor(
            user,
            &[
                (KEY_ALL_ACCESS, user, CONTAINER_INHERIT_ACE),
                (KEY_ALL_ACCESS, LOCAL_SYSTEM, CONTAINER_INHERIT_ACE),
                (KEY_ALL_ACCESS, ADMINISTRATORS, CONTAINER_INHERIT_ACE),
                (KEY_READ, RESTRICTED, CONTAINER_INHERIT_ACE),
                (KEY_READ, ALL_PACKAGES, CONTAINER_INHERIT_ACE),
                (KEY_READ, REGISTRY_READ, CONTAINER_INHERIT_ACE),
            ],
            false,
        )?,
        (None, (None, None)) => return Err(NtStatus::INVALID_HANDLE),
    };
    for _ in &chain[start + 1..] {
        d = security::inherit_from(&d, true, &KEY_MAPPING, KEY_FALLBACK)?;
    }
    Ok(d)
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
        // The pipe's, whichever end is asked.
        ObjectBody::Pipe(end) => end.security().transpose()?.and_then(|b| Descriptor::parse(&b)),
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
/// owner, with a label of the creator's level, whatever the new token's is.
/// `also` may do anything with it too: an app container's package with its
/// new token (NtCreateLowBoxToken), the anonymous user with theirs.
pub(super) fn assign_token(
    call: &Call<'_>,
    token: &ObjectRef,
    also: Option<Sid>,
) -> Result<(), NtStatus> {
    let mut d = with_token(call, |creator| {
        let level = creator.integrity_level();
        security::creator_default(creator, &TOKEN_MAPPING, level, security::LABEL_NO_WRITE_UP)
    })?;
    if let (Some(also), Some(dacl)) = (also, &mut d.dacl) {
        *dacl = super::super::token::acl_with(dacl, TOKEN_MAPPING.all, also)?;
    }
    *token.security.lock() = Some(d.to_bytes(u32::MAX)?);
    Ok(())
}

/// The integrity level the caller acts at.
pub(super) fn effective_level(call: &Call<'_>) -> u32 {
    with_token(call, TokenData::integrity_level)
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
        // A pipe's is the pipe's; this end keeps it for a kernel handover.
        ObjectBody::Pipe(end) => {
            end.set_security(security::copy_bytes(&bytes)?);
            *object.security.lock() = Some(bytes);
            Ok(())
        }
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

/// `assign_object` for a type whose objects always have a descriptor of
/// their own, unnamed ones too, and in it a mandatory label: their maker's
/// level, if none is given (jobs).
pub(super) fn assign_labelled(
    call: &Call<'_>,
    object: &KObject,
    attrs_ptr: u64,
) -> Result<(), NtStatus> {
    let given = call.attributes_descriptor(attrs_ptr)?;
    let mapping = object.mapping();
    let d = with_token(call, |t| {
        let mut d = security::assign(None, given, false, t, &mapping, false)?;
        if d.sacl.is_none() {
            d.sacl = Some(security::label_acl(t.integrity_level(), security::NO_WRITE_UP)?);
            d.control |= security::SE_SACL_PRESENT;
        }
        Ok::<_, NtStatus>(d)
    })?;
    *object.security.lock() = Some(d.to_bytes(u32::MAX)?);
    Ok(())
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

/// The descriptor, self-relative, of a new object of `mapping`'s type
/// that its maker holds before anything else can find it: `given`
/// completed with the maker's owner and group, a list it does not give
/// taken from `parent`'s inheritable ACEs (a window station's, for a
/// desktop), else from the maker's token.
pub(super) fn new_descriptor(
    call: &Call<'_>,
    parent: Option<&ObjectRef>,
    given: Option<Descriptor>,
    mapping: &GenericMapping,
) -> Result<alloc::vec::Vec<u8>, NtStatus> {
    let parent = parent.and_then(known_descriptor).transpose()?;
    // Inherited ACEs come unmarked, and never beside a list that is given
    // (Windows 11: a desktop in a station).
    let inherit = given.as_ref().is_none_or(|g| g.control & security::SE_DACL_PRESENT == 0);
    with_token(call, |t| security::assign(parent.as_ref(), given, false, t, mapping, inherit))?
        .to_bytes(u32::MAX)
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
        security::set(&mut d, info, new, t, &entry.object.mapping())?;
        Ok(d)
    });
    let d = tri!(result);
    tri!(store(&entry.object, &d));
    NtStatus::SUCCESS
}

/// Runs `f` on the token opens are checked against: the thread's
/// impersonation token (STATUS_BAD_IMPERSONATION_LEVEL below impersonation
/// level), else the process's.
pub(super) fn with_access_token<R>(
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

/// NtAccessCheck(SecurityDescriptor, ClientToken, DesiredAccess,
/// GenericMapping, *PrivilegeSet, *PrivilegeSetLength, *GrantedAccess,
/// *AccessStatus): what a client's impersonation token may do with an
/// object of the caller's own that has the descriptor. The answer, a
/// refusal too, is in *AccessStatus; the call itself fails only for what
/// it was given. A client asking for nothing is refused. The set names the
/// privileges that granted something nothing else did.
pub(super) fn nt_access_check(call: &mut Call<'_>) -> NtStatus {
    let (descriptor, token, desired) = (arg!(call, 0), arg!(call, 1), arg!(call, 2) as u32);
    let (mapping, set, length) = (arg!(call, 3), arg!(call, 4), arg!(call, 5));
    let (granted, answer) = (arg!(call, 6), arg!(call, 7));
    // A PRIVILEGE_SET of one, the least that is taken.
    const ONE: u32 = 20;
    let room = tri!(call.read_u32(length));
    if room < ONE {
        tri!(call.write_u32(length, ONE));
        return NtStatus::BUFFER_TOO_SMALL;
    }
    tri!(call.write_u32(set, 0));
    if desired & security::GENERIC_BITS != 0 {
        return NtStatus::GENERIC_NOT_MAPPED;
    }
    let object = tri!(call.token(token, TOKEN_QUERY));
    let ObjectBody::Token(token) = &object.body else { return NtStatus::OBJECT_TYPE_MISMATCH };
    let mut m = [0u8; 16];
    tri!(call.read_bytes(mapping, &mut m));
    let [read, write, execute, all] = core::array::from_fn(|i| {
        u32::from_le_bytes([m[4 * i], m[4 * i + 1], m[4 * i + 2], m[4 * i + 3]])
    });
    let mapping = GenericMapping { read, write, execute, all };
    if descriptor == 0 {
        return NtStatus::INVALID_SECURITY_DESCR;
    }
    let d = tri!(call.capture_descriptor(descriptor));
    if d.owner.is_none() || d.group.is_none() {
        return NtStatus::INVALID_SECURITY_DESCR;
    }
    let result = {
        let t = token.data.lock();
        match t.level() {
            None => return NtStatus::NO_IMPERSONATION_TOKEN,
            Some(l) if l < super::super::token::SECURITY_IDENTIFICATION => {
                return NtStatus::BAD_IMPERSONATION_LEVEL;
            }
            Some(_) if desired == 0 => Err(NtStatus::ACCESS_DENIED),
            Some(_) => security::check_as_written(&d, &t, desired, &mapping),
        }
    };
    let (access, by_privilege, status) = match result {
        Ok(g) => (g.access, g.by_privilege, NtStatus::SUCCESS),
        Err(status) => (0, 0, status),
    };
    if status != NtStatus::PRIVILEGE_NOT_HELD {
        let used = security::privileges_for(by_privilege);
        let count = used.iter().flatten().count() as u32;
        let needed = 8 + 12 * count;
        if room < needed {
            tri!(call.write_u32(length, needed));
            return NtStatus::BUFFER_TOO_SMALL;
        }
        for (i, luid) in used.iter().flatten().enumerate() {
            let at = set + 8 + 12 * i as u64;
            tri!(call.write_u64(at, *luid));
            tri!(call.write_u32(at + 8, super::super::token::SE_PRIVILEGE_USED_FOR_ACCESS));
        }
        tri!(call.write_u32(set, count));
        tri!(call.write_u32(set + 4, 0));
    }
    tri!(call.write_u32(granted, access));
    tri!(call.write_u32(answer, status.0));
    NtStatus::SUCCESS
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
/// zero requires the SeCreateGlobalPrivilege privilege"). A directory with
/// a descriptor (one a program made, the app containers') asks for the
/// right to make an object in it, or a directory; the system's others are
/// no app container's to make anything in. A refusal is a `security:`
/// warning: STATUS_ACCESS_DENIED. What the directory's list passes on is
/// added to the object's.
pub(super) fn may_create_in(
    call: &Call<'_>,
    dir: &ObjectRef,
    object: &ObjectRef,
) -> Result<(), NtStatus> {
    const SE_TCB: u64 = 7;
    const SE_CREATE_GLOBAL: u64 = 30;
    const DIRECTORY_CREATE_OBJECT: u32 = 0x4;
    const DIRECTORY_CREATE_SUBDIRECTORY: u32 = 0x8;
    if let Some(d) = known_descriptor(dir).transpose()? {
        let right = if object.as_directory().is_some() {
            DIRECTORY_CREATE_SUBDIRECTORY
        } else {
            DIRECTORY_CREATE_OBJECT
        };
        check_object(call, dir, right)?;
        return inherit_from_directory(&d, object);
    }
    if in_container(call) {
        denied(call, dir, DIRECTORY_CREATE_OBJECT, NtStatus::ACCESS_DENIED);
        return Err(NtStatus::ACCESS_DENIED);
    }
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

/// Adds what object directory `d` passes on to the list of the new object
/// `object` in it, after its own entries, as Windows does also beside a
/// list that was given.
fn inherit_from_directory(d: &Descriptor, object: &ObjectRef) -> Result<(), NtStatus> {
    let mut stored = object.security.lock();
    let Some(mut own) = stored.as_deref().map(Descriptor::parse).transpose()? else {
        return Ok(());
    };
    let container = object.as_directory().is_some();
    if security::add_inherited(&mut own, d, container, &object.mapping())? {
        *stored = Some(own.to_bytes(u32::MAX)?);
    }
    Ok(())
}

/// Whether the caller is an app container's program, or acts for one.
fn in_container(call: &Call<'_>) -> bool {
    call.process.container().is_some() || with_token(call, |t| t.container.is_some())
}

/// A pipe's name (below `\Device\NamedPipe`) as the caller's: in an app
/// container `LOCAL\x` is `x` of its package's own.
pub(super) fn pipe_name(
    call: &Call<'_>,
    name: alloc::vec::Vec<u16>,
) -> Result<alloc::vec::Vec<u16>, NtStatus> {
    use crate::mm::heap::TryVec;
    const LOCAL: &str = "\\local\\";
    let Some((package, _)) = call.process.container() else { return Ok(name) };
    if name.len() <= LOCAL.len() || !same_path(&name[..LOCAL.len()], LOCAL) {
        return Ok(name);
    }
    let mut full = super::super::session::package_path(call.process.session, &package)?;
    full.try_extend_from_slice(&name[LOCAL.len()..]).map_err(|_| NtStatus::NO_MEMORY)?;
    Ok(full)
}

/// What the caller asks of a pipe's descriptor (`check_object`, before
/// there is an object).
fn check_pipe(
    call: &Call<'_>,
    name: &[u16],
    security: &[u8],
    desired: u32,
    what: &str,
) -> Result<u32, NtStatus> {
    let result = with_access_token(call, |t| {
        security::access_check(&Descriptor::parse(security)?, t, desired, &FILE_MAPPING, false)
    });
    if let Err(status) = result {
        denied_open(call, "pipe", "", name, what, desired, status);
    }
    result
}

/// Opening the client end of pipe `name`, which has descriptor `security`.
pub(super) fn may_open_pipe(
    call: &Call<'_>,
    name: &[u16],
    security: &[u8],
    desired: u32,
) -> Result<(), NtStatus> {
    check_pipe(call, name, security, desired, "open").map(drop)
}

/// Creating an instance of pipe `name` (NtCreateNamedPipeFile): the
/// descriptor it will have, and whether it is the first of the name. An app
/// container's program names only its package's own pipes. Another instance
/// takes FILE_CREATE_PIPE_INSTANCE on those there are, whose descriptor it
/// has too. A first one without a descriptor is open to its creator (and
/// its package), SYSTEM and Administrators, and to everyone for reading
/// ("Named Pipe Security and Access Rights").
pub(super) fn new_pipe(
    call: &Call<'_>,
    name: &[u16],
    attrs_ptr: u64,
) -> Result<(alloc::vec::Vec<u8>, bool), NtStatus> {
    const FILE_CREATE_PIPE_INSTANCE: u32 = 0x4;
    const FILE_GENERIC_READ: u32 = 0x0012_0089;
    if in_container(call) {
        let package = with_token(call, |t| t.container.as_ref().map(|c| *c.package.sid()));
        let package = package.or_else(|| call.process.container().map(|(sid, _)| sid));
        let own = package
            .map(|p| super::super::session::package_path(call.process.session, &p))
            .transpose()?
            .unwrap_or_default();
        if name.len() <= own.len() || !starts_with(name, &own) {
            let status = NtStatus::ACCESS_DENIED;
            denied_open(call, "pipe", "", name, "create", FILE_CREATE_PIPE_INSTANCE, status);
            return Err(status);
        }
    }
    let given = call.attributes_descriptor(attrs_ptr)?;
    if let Some(theirs) = super::super::pipe::security_of(name)? {
        check_pipe(call, name, &theirs, FILE_CREATE_PIPE_INSTANCE, "create")?;
        return Ok((theirs, false));
    }
    let d = with_token(call, |t| {
        let given = match given {
            Some(d) if d.control & SE_DACL_PRESENT != 0 => d,
            other => {
                let mut dacl = security::allow_acl(&[
                    (FILE_ALL_ACCESS, LOCAL_SYSTEM, 0),
                    (FILE_ALL_ACCESS, ADMINISTRATORS, 0),
                    (FILE_ALL_ACCESS, t.owner, 0),
                    (FILE_GENERIC_READ, EVERYONE, 0),
                    (FILE_GENERIC_READ, ANONYMOUS, 0),
                ])?;
                if let Some(c) = &t.container {
                    dacl = super::super::token::acl_with(&dacl, FILE_ALL_ACCESS, *c.package.sid())?;
                }
                let mut d = other.unwrap_or(Descriptor {
                    control: 0,
                    owner: None,
                    group: None,
                    dacl: None,
                    sacl: None,
                });
                d.control |= SE_DACL_PRESENT;
                d.dacl = Some(dacl);
                d
            }
        };
        security::assign(None, Some(given), false, t, &FILE_MAPPING, false)
    })?;
    Ok((d.to_bytes(u32::MAX)?, true))
}

/// Whether `name` starts with `prefix`, ignoring case.
fn starts_with(name: &[u16], prefix: &[u16]) -> bool {
    let lower = |c: u16| u8::try_from(c).map_or(c, |b| u16::from(b.to_ascii_lowercase()));
    name.len() >= prefix.len() && name.iter().zip(prefix).all(|(&a, &b)| lower(a) == lower(b))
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
        _ => {
            // Something with a name: an event, a section, a directory.
            let name = super::super::namespace::full_name(object).unwrap_or_default();
            return denied_open(call, object.type_name(), "", &name, "open", desired, status);
        }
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
    check_key_as(call, id, desired, backup, "open")
}

fn check_key_as(
    call: &Call<'_>,
    id: registry::KeyId,
    desired: u32,
    backup: bool,
    what: &str,
) -> Result<u32, NtStatus> {
    let result = with_access_token(call, |t| {
        let d = key_descriptor(id)?;
        security::access_check(&d, t, desired, &KEY_MAPPING, backup)
    });
    if let Err(status @ NtStatus::ACCESS_DENIED) = result {
        let name = registry::with(|r| r.full_name(id)).unwrap_or_default();
        denied_open(call, "key", "", &name, what, desired, status);
    }
    result
}

/// Creating a subkey of `parent` needs KEY_CREATE_SUB_KEY on it.
pub(super) fn check_key_create(call: &Call<'_>, parent: registry::KeyId) -> Result<(), NtStatus> {
    const KEY_CREATE_SUB_KEY: u32 = 0x0004;
    check_key_as(call, parent, KEY_CREATE_SUB_KEY, false, "create a subkey of").map(drop)
}

/// UTF-16 text as it is (unpaired surrogates replaced), for log lines.
struct Plain<'a>(&'a [u16]);

impl core::fmt::Display for Plain<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        use core::fmt::Write;
        for c in char::decode_utf16(self.0.iter().copied()) {
            f.write_char(c.unwrap_or(char::REPLACEMENT_CHARACTER))?;
        }
        Ok(())
    }
}

/// Who a token is, for a refusal's record: its user, its integrity
/// level, its app container's package (and whether that is a less
/// privileged one), and whether it is an administrator's filtered or
/// elevated half or an impersonation.
struct Who {
    user: Sid,
    package: Option<(Sid, bool)>,
    level: u32,
    elevation_type: u32,
    impersonating: bool,
}

impl core::fmt::Display for Who {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let level = match self.level {
            0 => "Untrusted",
            0x1000 => "Low",
            0x2000 => "Medium",
            0x2100 => "Medium Plus",
            0x3000 => "High",
            0x4000 => "System",
            _ => "other",
        };
        write!(f, "{} at {level}", self.user)?;
        match self.elevation_type {
            2 => f.write_str(", elevated")?,
            3 => f.write_str(", filtered (not elevated)")?,
            _ => {}
        }
        if self.impersonating {
            f.write_str(", impersonating")?;
        }
        if let Some((package, less)) = &self.package {
            let kind = if *less { "less privileged app container" } else { "app container" };
            write!(f, ", in {kind} {package}")?;
        }
        Ok(())
    }
}

/// How many file and key opens were refused (the first ones, then every
/// hundredth, are log lines).
static OPEN_DENIALS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Says that a handle to `file` lacks some of `need`, which a section of it
/// takes.
pub fn section_denied(call: &Call<'_>, file: &ObjectRef, need: u32) {
    let name = super::object_name(file).unwrap_or_default();
    denied_open(call, "file", "", &name, "map by this handle", need, NtStatus::ACCESS_DENIED);
}

/// Records that `call`'s process may not `what` (open, create, create a
/// subkey of) file or key `name` (`prefix` before it: `C:` for a volume
/// path) with `access` (for a file's creation: of its directory): an `access denied` event
/// in the `file` category with the object, the token and the access, and
/// a `security:` warning for the first 64 and every hundredth after.
fn denied_open(
    call: &Call<'_>,
    kind: &str,
    prefix: &str,
    name: &[u16],
    what: &str,
    access: u32,
    status: NtStatus,
) {
    let who = with_token(call, |t| Who {
        user: t.user.sid,
        package: t.container.as_ref().map(|c| (*c.package.sid(), c.less_privileged)),
        level: t.integrity_level(),
        elevation_type: t.elevation_type,
        impersonating: t.level().is_some(),
    });
    let n = OPEN_DENIALS.fetch_add(1, core::sync::atomic::Ordering::Relaxed) + 1;
    if n <= 64 || n.is_multiple_of(100) {
        crate::warn!(
            "security: pid {} ({}) may not {what} {kind} {prefix}{}: access {access:#010x}{} \
             denied to token {who}: {:#010x} ({n} file and key refusals so far)",
            call.process.id,
            call.process.name,
            Plain(name),
            if what == "create" && kind == "file" { " of its directory" } else { "" },
            status.0,
        );
    }
    crate::events::emit(
        crate::events::Category::File,
        "access denied",
        format_args!(
            r#""by":{},"type":"{kind}","what":"{what}","name":{},"desired":{access},"user":"{}","integrity":{},"package":"{}","elevation_type":{},"status":{}"#,
            call.process.id,
            crate::events::Utf16(name),
            who.user,
            who.level,
            super::super::container::Name(who.package.as_ref().map(|(p, _)| p)),
            who.elevation_type,
            status.0
        ),
    );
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
    // What a refused creation needed of the directory (for the record).
    let mut needed = 0;
    let result = with_access_token(call, |t| {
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
                needed = need;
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
    });
    if let Err(status @ NtStatus::ACCESS_DENIED) = result {
        let name = file::with_fs(|fs| match (node, parent) {
            (Some(n), _) => fs.path_of(n).ok(),
            (None, Some(p)) => file::components(&path.name, path.start != crate::fs::ramfs::ROOT)
                .ok()
                .and_then(|parts| parts.last().and_then(|last| fs.entry_path(p, last).ok())),
            (None, None) => None,
        });
        let (what, access) = if needed != 0 { ("create", needed) } else { ("open", desired) };
        let directory = match node {
            Some(n) => file::with_fs(|fs| fs.node(n).is_some_and(|n| n.is_dir())),
            None => options & FILE_DIRECTORY_FILE != 0,
        };
        let kind = if directory { "directory" } else { "file" };
        denied_open(call, kind, "C:", name.as_deref().unwrap_or(&[]), what, access, status);
    }
    result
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
