//! Access tokens (docs/SECURITY.md, "Tokens"): a kernel object type
//! holding a security context as documented in "Access Tokens" (Microsoft
//! Learn): the user, groups with attributes, privileges with attributes,
//! restricting SIDs, the owner and primary group, the default DACL, the
//! logon session, the token type and impersonation level.
//!
//! A process holds a primary token (`Process::token`); a thread may hold
//! an impersonation token (`NtThread::impersonation`). Processes the
//! kernel starts get the boot user's token (`gala`, a standard user of
//! the interactive logon session); a child gets a copy of its creator's
//! primary token. Nothing is enforced yet (phase S3): tokens are kept,
//! queried, adjusted, duplicated and filtered, and handles to them carry
//! granted access like any other object's.
//!
//! The information classes are laid out as `NtQueryInformationToken`
//! returns them (the documented TOKEN_* structures, x64): pointers inside
//! the data point into the caller's buffer, so `query` takes its address.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use super::container::Container;
use super::object::{GenericMapping, NamePin, READ_CONTROL, STANDARD_RIGHTS_REQUIRED};
use super::status::NtStatus;
use crate::mm::heap::TryVec;
use crate::sync::IrqMutex;

pub const TOKEN_ASSIGN_PRIMARY: u32 = 0x0001;
pub const TOKEN_DUPLICATE: u32 = 0x0002;
pub const TOKEN_IMPERSONATE: u32 = 0x0004;
pub const TOKEN_QUERY: u32 = 0x0008;
pub const TOKEN_QUERY_SOURCE: u32 = 0x0010;
pub const TOKEN_ADJUST_PRIVILEGES: u32 = 0x0020;
pub const TOKEN_ADJUST_GROUPS: u32 = 0x0040;
pub const TOKEN_ADJUST_DEFAULT: u32 = 0x0080;
pub const TOKEN_ADJUST_SESSIONID: u32 = 0x0100;
pub const TOKEN_ALL_ACCESS: u32 = STANDARD_RIGHTS_REQUIRED | 0x01ff;

/// TOKEN_READ, TOKEN_WRITE, TOKEN_EXECUTE (winnt.h).
pub const TOKEN_MAPPING: GenericMapping = GenericMapping {
    read: READ_CONTROL | TOKEN_QUERY,
    write: READ_CONTROL | TOKEN_ADJUST_PRIVILEGES | TOKEN_ADJUST_GROUPS | TOKEN_ADJUST_DEFAULT,
    execute: READ_CONTROL,
    all: TOKEN_ALL_ACCESS,
};

// SECURITY_IMPERSONATION_LEVEL.
pub const SECURITY_ANONYMOUS: u32 = 0;
pub const SECURITY_IDENTIFICATION: u32 = 1;
pub const SECURITY_IMPERSONATION: u32 = 2;
pub const SECURITY_DELEGATION: u32 = 3;

// Group attributes (SE_GROUP_*).
pub const SE_GROUP_MANDATORY: u32 = 0x0000_0001;
pub const SE_GROUP_ENABLED_BY_DEFAULT: u32 = 0x0000_0002;
pub const SE_GROUP_ENABLED: u32 = 0x0000_0004;
pub const SE_GROUP_USE_FOR_DENY_ONLY: u32 = 0x0000_0010;
pub const SE_GROUP_OWNER: u32 = 0x0000_0008;
pub const SE_GROUP_INTEGRITY: u32 = 0x0000_0020;
pub const SE_GROUP_INTEGRITY_ENABLED: u32 = 0x0000_0040;
pub const SE_GROUP_LOGON_ID: u32 = 0xc000_0000;

// Privilege attributes (SE_PRIVILEGE_*).
pub const SE_PRIVILEGE_ENABLED_BY_DEFAULT: u32 = 0x0000_0001;
pub const SE_PRIVILEGE_ENABLED: u32 = 0x0000_0002;
pub const SE_PRIVILEGE_REMOVED: u32 = 0x0000_0004;
pub const SE_PRIVILEGE_USED_FOR_ACCESS: u32 = 0x8000_0000;

/// SeChangeNotifyPrivilege's LUID: the one DISABLE_MAX_PRIVILEGE keeps.
pub const SE_CHANGE_NOTIFY: u64 = 23;
/// SeIncreaseWorkingSetPrivilege's: an app container's token keeps both.
const SE_INCREASE_WORKING_SET: u64 = 33;

// NtFilterToken flags.
pub const DISABLE_MAX_PRIVILEGE: u32 = 0x1;
pub const SANDBOX_INERT: u32 = 0x2;

/// The logon session of the boot user (an interactive logon's LUID; the
/// logon SID is S-1-5-5-0-LOGON_ID): its filtered token's.
/// The logon session of what acts for nobody, and its user.
const ANONYMOUS_LOGON: u64 = 0x3e6;
pub const ANONYMOUS: Sid = Sid::new(5, &[7]);
pub const LOGON_ID: u64 = 0x0002_a3b4;
/// The logon session of the boot user's full token, linked to LOGON_ID's
/// filtered one (an administrator's logon with UAC on makes two; both
/// tokens carry LOGON_ID's logon SID).
pub const FULL_LOGON_ID: u64 = 0x0002_a3b5;

/// A SID (revision 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Sid {
    authority: [u8; 6],
    count: u8,
    subs: [u32; 15],
}

/// `S-1-5-32-544`, as ConvertSidToStringSid writes it.
impl core::fmt::Display for Sid {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let authority = self.authority.iter().fold(0u64, |a, &b| (a << 8) | u64::from(b));
        write!(f, "S-1-{authority}")?;
        for sub in &self.subs[..usize::from(self.count).min(15)] {
            write!(f, "-{sub}")?;
        }
        Ok(())
    }
}

impl Sid {
    /// A SID whose identifier authority fits in its last byte (all the
    /// well-known ones do: 1 world, 2 local, 5 NT, 16 mandatory label).
    pub const fn new(authority: u8, subs: &[u32]) -> Sid {
        let mut s = [0u32; 15];
        let mut i = 0;
        while i < subs.len() && i < 15 {
            s[i] = subs[i];
            i += 1;
        }
        Sid { authority: [0, 0, 0, 0, 0, authority], count: i as u8, subs: s }
    }

    #[allow(clippy::len_without_is_empty)] // a SID is never empty
    pub fn len(&self) -> usize {
        8 + 4 * usize::from(self.count)
    }

    /// The SID's bytes, at the start of `out` (at least `len()` long).
    pub fn write(&self, out: &mut [u8]) {
        out[0] = 1;
        out[1] = self.count;
        out[2..8].copy_from_slice(&self.authority);
        for i in 0..usize::from(self.count) {
            out[8 + 4 * i..12 + 4 * i].copy_from_slice(&self.subs[i].to_le_bytes());
        }
    }

    /// The SID's bytes, zero-padded to the largest SID (68 bytes).
    pub fn to_padded(&self) -> [u8; 68] {
        let mut out = [0u8; 68];
        self.write(&mut out);
        out
    }

    /// A SID from its bytes (the start of `b`), if valid.
    pub fn parse(b: &[u8]) -> Option<Sid> {
        if b.len() < 8 || b[0] != 1 || b[1] > 15 || b.len() < 8 + 4 * usize::from(b[1]) {
            return None;
        }
        let mut sid = Sid { authority: [0; 6], count: b[1], subs: [0; 15] };
        sid.authority.copy_from_slice(&b[2..8]);
        for i in 0..usize::from(b[1]) {
            let at = 8 + 4 * i;
            sid.subs[i] = u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]]);
        }
        Some(sid)
    }

    /// Its last sub-authority (a local account's RID), if it has any.
    pub fn last_sub(&self) -> Option<u32> {
        self.count.checked_sub(1).map(|i| self.subs[usize::from(i)])
    }

    fn is_label(&self) -> bool {
        self.authority == [0, 0, 0, 0, 0, 16] && self.count == 1
    }

    /// Its sub-authorities, if it is the app package authority's (S-1-15).
    fn of_packages(&self) -> Option<&[u32]> {
        let subs = &self.subs[..usize::from(self.count).min(15)];
        (self.authority == [0, 0, 0, 0, 0, 15]).then_some(subs)
    }

    /// What follows S-1-15-2 in it: seven sub-authorities are an app
    /// container's package, eleven a child package's, one stands for many
    /// packages.
    pub fn packages(&self) -> Option<&[u32]> {
        self.of_packages()?.strip_prefix(&[2])
    }

    /// Whether it is a capability's (S-1-15-3-...).
    pub fn is_capability(&self) -> bool {
        self.of_packages().is_some_and(|subs| subs.len() > 1 && subs[0] == 3)
    }
}

/// The integrity level (the RID) of a mandatory label SID (S-1-16-x).
pub fn label_level(sid: &Sid) -> Option<u32> {
    sid.is_label().then_some(sid.subs[0])
}

/// SECURITY_MANDATORY_MEDIUM_RID: the level of what has no label.
pub const MEDIUM_LEVEL: u32 = 0x2000;
/// SECURITY_MANDATORY_LOW_RID: an app container's.
const LOW_LEVEL: u32 = 0x1000;

/// A SID with its attributes (SID_AND_ATTRIBUTES).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Group {
    pub sid: Sid,
    pub attributes: u32,
}

/// A privilege (LUID_AND_ATTRIBUTES).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Privilege {
    pub luid: u64,
    pub attributes: u32,
}

/// TOKEN_TYPE, with the impersonation level of impersonation tokens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenType {
    Primary,
    Impersonation(u32),
}

/// What a token holds (all but its id).
pub struct TokenData {
    pub kind: TokenType,
    /// The user (attributes 0, or deny-only once filtered).
    pub user: Group,
    pub groups: Vec<Group>,
    pub privileges: Vec<Privilege>,
    /// Restricting SIDs (CreateRestrictedToken); empty: not restricted.
    pub restricted: Vec<Group>,
    pub primary_group: Sid,
    /// TokenOwner: the default owner of the objects it creates (the user,
    /// or a group it holds with SE_GROUP_OWNER: SYSTEM's is Administrators).
    pub owner: Sid,
    /// The default DACL (an ACL), or empty: none.
    pub default_dacl: Vec<u8>,
    pub authentication_id: u64,
    pub modified_id: u64,
    pub session: u32,
    /// TOKEN_ELEVATION_TYPE: 1 default (not a split token).
    pub elevation_type: u32,
    /// TOKEN_SOURCE: the source name and its id.
    pub source: ([u8; 8], u64),
    /// Created with SANDBOX_INERT.
    pub sandbox_inert: bool,
    /// The logon session (AuthenticationId) of the process whose
    /// LogonUserW made this token's logon with explicit credentials (0:
    /// none, or not known: a kernel handover does not carry it). A thread
    /// of a process in that logon session may impersonate it fully
    /// (`may_impersonate`), as ImpersonateLoggedOnUser documents.
    pub logon_creator: u64,
    /// The two values of the security attribute `TSA://ProcUnique`: other
    /// ones for each process, whose token's copies keep them (a kernel
    /// handover does not).
    pub unique: [u64; 2],
    /// An app container's token (NtCreateLowBoxToken); None: an ordinary
    /// one.
    pub container: Option<Container>,
}

/// A token object.
pub struct Token {
    /// TokenStatistics.TokenId.
    pub id: u64,
    /// The id of the token this one derives from by duplication, filtering
    /// or a new process's copy (its own id for a logon's token): a caller
    /// may start a process with a token of its own primary token's lineage
    /// without SeAssignPrimaryTokenPrivilege (nt::token::may_assign).
    pub origin: u64,
    pub data: IrqMutex<TokenData>,
    /// What its groups, privileges, restricting SIDs and capabilities take
    /// (fixed at creation), and its dynamic part (TOKEN_STATISTICS.DynamicCharged:
    /// what its default DACL may take, `dynamic_charge`): charged to the
    /// token's holder's paged pool quota (nt::quota), the dynamic part
    /// again when a larger default DACL is set.
    pub fixed: u64,
    pub dynamic: core::sync::atomic::AtomicU64,
}

/// The least a token's dynamic part is charged (gala's DynamicCharged
/// floor).
pub const DYNAMIC_CHARGE: u64 = 4096;

/// A token's DynamicCharged for a default DACL of `dacl_len` bytes.
pub fn dynamic_charge(dacl_len: usize) -> u64 {
    DYNAMIC_CHARGE.max(dacl_len as u64)
}

impl TokenData {
    /// What its groups, privileges, restricting SIDs and capabilities take.
    fn fixed_bytes(&self) -> u64 {
        let capabilities = self.container.as_ref().map_or(0, |c| c.capabilities.len());
        ((1 + self.groups.len() + self.restricted.len() + capabilities)
            * core::mem::size_of::<Group>()
            + self.privileges.len() * core::mem::size_of::<Privilege>()) as u64
    }
}

/// A token object holding `data`.
pub fn object(data: TokenData) -> Result<super::object::ObjectRef, NtStatus> {
    super::object::KObject::new(super::object::ObjectBody::Token(Token::new(data)))
        .map_err(|_| NtStatus::NO_MEMORY)
}

/// A primary token for a new process: a copy of `parent`'s (its creator's
/// primary token), or the boot user's for processes the kernel starts.
pub fn for_new_process(
    parent: Option<&super::object::ObjectRef>,
) -> Result<super::object::ObjectRef, NtStatus> {
    let token = match parent.map(|p| &p.body) {
        Some(super::object::ObjectBody::Token(t)) => {
            let mut data = t.data.lock().try_clone()?;
            data.kind = TokenType::Primary;
            data.unique = process_unique();
            Token::derived(data, t.origin)
        }
        _ => Token::new(TokenData::boot()?),
    };
    super::object::KObject::new(super::object::ObjectBody::Token(token))
        .map_err(|_| NtStatus::NO_MEMORY)
}

/// Makes an app container's new token a less privileged one's
/// (PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY); an ordinary one
/// stays what it is.
pub fn opt_out_of_all_packages(token: &super::object::ObjectRef) {
    if let super::object::ObjectBody::Token(t) = &token.body
        && let Some(c) = &mut t.data.lock().container
    {
        c.less_privileged = true;
    }
}

/// The TokenSessionId of token object `token` (the console session for
/// an object that is not a token).
pub fn session_of(token: &super::object::ObjectRef) -> u32 {
    match &token.body {
        super::object::ObjectBody::Token(t) => t.data.lock().session,
        _ => super::session::CONSOLE,
    }
}

/// The system logon session's LUID (SYSTEM_LUID).
pub const SYSTEM_LOGON: u64 = 0x3e7;

static BOOT_SYSTEM: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The boot options `as=system` and `start_as=system`: processes the
/// kernel starts from here on run as SYSTEM.
pub fn set_boot_system(on: bool) {
    BOOT_SYSTEM.store(on, Ordering::Relaxed);
}

/// Whether the processes the kernel starts now run as SYSTEM.
pub fn boot_system() -> bool {
    BOOT_SYSTEM.load(Ordering::Relaxed)
}

static BOOT_ADMIN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// The boot option `as=admin`: processes the kernel starts run with the
/// boot user's full token, elevated, as "Run as administrator" answered
/// Yes would start them (unless `as=system` or `start_as=system` holds).
pub fn set_boot_admin(on: bool) {
    BOOT_ADMIN.store(on, Ordering::Relaxed);
}

/// Who the processes the kernel starts now run as, for log lines.
pub fn boot_account() -> &'static str {
    if BOOT_SYSTEM.load(Ordering::Relaxed) {
        "SYSTEM"
    } else if BOOT_ADMIN.load(Ordering::Relaxed) {
        "the boot user, elevated"
    } else {
        "the boot user"
    }
}

/// `TokenData::unique` for another process: how many there were, and a LUID.
pub fn process_unique() -> [u64; 2] {
    static PROCESSES: AtomicU64 = AtomicU64::new(0);
    [PROCESSES.fetch_add(1, Ordering::Relaxed) + 1, next_luid()]
}

static NEXT_LUID: AtomicU64 = AtomicU64::new(0x0010_0000);

/// A new locally unique id (above the well-known logon session LUIDs).
pub fn next_luid() -> u64 {
    NEXT_LUID.fetch_add(1, Ordering::Relaxed)
}

/// The boot user `gala`: S-1-5-21-1000000001-1000000002-1000000003-1001
/// (the machine GALA's domain, RID 1001; advapi32 knows the same SID).
pub const USER: Sid = Sid::new(5, &[21, 1_000_000_001, 1_000_000_002, 1_000_000_003, 1001]);
pub const LOCAL_SYSTEM: Sid = Sid::new(5, &[18]);
/// BUILTIN\Administrators (S-1-5-32-544).
pub const ADMINISTRATORS: Sid = Sid::new(5, &[32, 544]);
pub const LOGON_SID: Sid = Sid::new(5, &[5, 0, LOGON_ID as u32]);

/// The privileges an elevated administrator's token holds (`whoami
/// /priv` in an elevated prompt), as (LUID, enabled): SeIncreaseQuota 5,
/// SeSecurity 8, SeTakeOwnership 9, SeLoadDriver 10, SeSystemProfile 11,
/// SeSystemtime 12, SeProfileSingleProcess 13, SeIncreaseBasePriority 14,
/// SeCreatePagefile 15, SeBackup 17, SeRestore 18, SeShutdown 19,
/// SeDebug 20, SeSystemEnvironment 22, SeChangeNotify 23,
/// SeRemoteShutdown 24, SeUndock 25, SeManageVolume 28, SeImpersonate 29,
/// SeCreateGlobal 30, SeIncreaseWorkingSet 33, SeTimeZone 34,
/// SeCreateSymbolicLink 35, SeDelegateSessionUserImpersonate 36.
const ADMIN_HELD: [(u64, bool); 24] = [
    (5, false),
    (8, false),
    (9, false),
    (10, false),
    (11, false),
    (12, false),
    (13, false),
    (14, false),
    (15, false),
    (17, false),
    (18, false),
    (19, false),
    (20, false),
    (22, false),
    (23, true),
    (24, false),
    (25, false),
    (28, false),
    (29, true),
    (30, true),
    (33, false),
    (34, false),
    (35, false),
    (36, false),
];

/// The groups of a standard interactive user's token, as Windows gives
/// them (SE_GROUP_MANDATORY | ENABLED_BY_DEFAULT | ENABLED = 7; the
/// logon SID adds SE_GROUP_LOGON_ID; the label is SE_GROUP_INTEGRITY |
/// SE_GROUP_INTEGRITY_ENABLED).
pub const GROUPS: [Group; 10] = [
    Group { sid: Sid::new(1, &[0]), attributes: 7 }, // Everyone
    Group { sid: Sid::new(2, &[0]), attributes: 7 }, // LOCAL
    Group { sid: Sid::new(2, &[1]), attributes: 7 }, // CONSOLE LOGON
    Group { sid: Sid::new(5, &[4]), attributes: 7 }, // INTERACTIVE
    Group { sid: Sid::new(5, &[32, 545]), attributes: 7 }, // BUILTIN\Users
    Group { sid: Sid::new(5, &[11]), attributes: 7 }, // Authenticated Users
    Group { sid: Sid::new(5, &[15]), attributes: 7 }, // This Organization
    Group { sid: LOGON_SID, attributes: SE_GROUP_LOGON_ID | 7 },
    Group { sid: Sid::new(5, &[64, 10]), attributes: 7 }, // NTLM Authentication
    Group {
        sid: Sid::new(16, &[8192]),
        attributes: SE_GROUP_INTEGRITY | SE_GROUP_INTEGRITY_ENABLED,
    }, // Medium
];

/// The privileges a standard user holds: SeShutdown (19), SeChangeNotify
/// (23, enabled by default), SeUndock (25), SeIncreaseWorkingSet (33),
/// SeTimeZone (34).
const PRIVILEGES: [Privilege; 5] = [
    Privilege { luid: 19, attributes: 0 },
    Privilege { luid: 23, attributes: SE_PRIVILEGE_ENABLED_BY_DEFAULT | SE_PRIVILEGE_ENABLED },
    Privilege { luid: 25, attributes: 0 },
    Privilege { luid: 33, attributes: 0 },
    Privilege { luid: 34, attributes: 0 },
];

pub(super) fn copy<T: Copy>(from: &[T]) -> Result<Vec<T>, NtStatus> {
    let mut v = Vec::new();
    v.try_extend_from_slice(from).map_err(|_| NtStatus::NO_MEMORY)?;
    Ok(v)
}

/// ACCESS_ALLOWED_ACE entries as an ACL (revision 2).
fn acl(aces: &[(u32, Sid)]) -> Result<Vec<u8>, NtStatus> {
    let size = 8 + aces.iter().map(|(_, s)| 8 + s.len()).sum::<usize>();
    let mut b = Vec::new();
    b.try_reserve_exact(size).map_err(|_| NtStatus::NO_MEMORY)?;
    b.resize(size, 0u8);
    b[0] = 2;
    b[2..4].copy_from_slice(&(size as u16).to_le_bytes());
    b[4..6].copy_from_slice(&(aces.len() as u16).to_le_bytes());
    let mut at = 8;
    for (mask, sid) in aces {
        let len = 8 + sid.len();
        b[at + 2..at + 4].copy_from_slice(&(len as u16).to_le_bytes());
        b[at + 4..at + 8].copy_from_slice(&mask.to_le_bytes());
        sid.write(&mut b[at + 8..]);
        at += len;
    }
    Ok(b)
}

/// `list` (an ACL) with one more ACCESS_ALLOWED_ACE at its end.
pub(super) fn acl_with(list: &[u8], mask: u32, sid: Sid) -> Result<Vec<u8>, NtStatus> {
    let mut b = copy(list)?;
    b.try_extend_from_slice(&acl(&[(mask, sid)])?[8..]).map_err(|_| NtStatus::NO_MEMORY)?;
    let size = u16::try_from(b.len()).map_err(|_| NtStatus::INVALID_ACL)?;
    let count = u16::from_le_bytes([b[4], b[5]]) + 1;
    b[2..4].copy_from_slice(&size.to_le_bytes());
    b[4..6].copy_from_slice(&count.to_le_bytes());
    Ok(b)
}

impl TokenData {
    /// The token's integrity level (its label group's RID; Medium if it
    /// has none).
    pub fn integrity_level(&self) -> u32 {
        self.groups.iter().find_map(|g| label_level(&g.sid)).unwrap_or(MEDIUM_LEVEL)
    }

    /// TokenElevation's TokenIsElevated: the token holds
    /// BUILTIN\Administrators enabled (not deny-only), as a full
    /// administrator's token does (SYSTEM's, an elevated administrator's,
    /// one with UAC off); a standard user's and a token whose
    /// Administrators group was made deny-only (CreateRestrictedToken) are
    /// not elevated.
    pub fn elevated(&self) -> bool {
        self.groups.iter().any(|g| {
            g.sid == ADMINISTRATORS
                && g.attributes & SE_GROUP_ENABLED != 0
                && g.attributes & SE_GROUP_USE_FOR_DENY_ONLY == 0
        })
    }

    /// Makes `label` the token's integrity label.
    pub fn set_integrity(&mut self, label: Sid) -> Result<(), NtStatus> {
        let attributes = SE_GROUP_INTEGRITY | SE_GROUP_INTEGRITY_ENABLED;
        match self.groups.iter_mut().find(|g| g.sid.is_label()) {
            Some(g) => g.sid = label,
            None => self
                .groups
                .try_push(Group { sid: label, attributes })
                .map_err(|_| NtStatus::NO_MEMORY)?,
        }
        Ok(())
    }

    /// The privileges become an elevated administrator's (ADMIN_HELD).
    fn hold_admin_privileges(&mut self) -> Result<(), NtStatus> {
        self.privileges.clear();
        for (luid, on) in ADMIN_HELD {
            let attributes =
                if on { SE_PRIVILEGE_ENABLED_BY_DEFAULT | SE_PRIVILEGE_ENABLED } else { 0 };
            self.privileges
                .try_push(Privilege { luid, attributes })
                .map_err(|_| NtStatus::NO_MEMORY)?;
        }
        Ok(())
    }

    /// A logon's standard user token (`standard_user`) made an
    /// administrator's, as LogonUserW gives an account in the local
    /// Administrators group when nothing splits it (a network logon, as
    /// Win32-OpenSSH's sessions of an administrator are elevated):
    /// BUILTIN\Administrators enabled and the owner, the High label, the
    /// privileges an elevated administrator holds, a default DACL of
    /// GENERIC_ALL to Administrators and SYSTEM, read and execute to the
    /// logon SID; TokenElevationType 1 (not split).
    pub fn administrator(mut self) -> Result<TokenData, NtStatus> {
        let at = self.groups.iter().position(|g| g.sid == Sid::new(5, &[32, 545])).unwrap_or(0);
        self.groups
            .try_insert(at, Group { sid: ADMINISTRATORS, attributes: SE_GROUP_OWNER | 7 })
            .map_err(|_| NtStatus::NO_MEMORY)?;
        for g in self.groups.iter_mut() {
            if g.sid.is_label() {
                g.sid = Sid::new(16, &[12288]);
            }
        }
        self.hold_admin_privileges()?;
        let logon_sid = self
            .groups
            .iter()
            .find(|g| g.attributes & SE_GROUP_LOGON_ID == SE_GROUP_LOGON_ID)
            .map_or(LOGON_SID, |g| g.sid);
        self.owner = ADMINISTRATORS;
        self.default_dacl = acl(&[
            (0x1000_0000, ADMINISTRATORS),
            (0x1000_0000, LOCAL_SYSTEM),
            (0xa000_0000, logon_sid),
        ])?;
        self.elevation_type = 1;
        Ok(self)
    }

    /// The boot user's primary token: the standard user's groups and
    /// privileges, owner the user, the default DACL Windows gives such a
    /// user (GENERIC_ALL to the user and SYSTEM, GENERIC_READ |
    /// GENERIC_EXECUTE to the logon SID). TODO(S2): the primary group of a
    /// local account is the machine's "None" (RID 513); it is the user
    /// here, as advapi32 answered before.
    ///
    /// The boot user is an administrator with UAC on (SECURITY.md
    /// "Elevation"): this is its filtered token, a standard user's with
    /// BUILTIN\Administrators deny-only and TokenElevationType 3
    /// (limited), linked to `boot_user_full` (`linked`).
    pub fn boot_user() -> Result<TokenData, NtStatus> {
        let mut data = TokenData::standard_user(USER, LOGON_ID, &GROUPS)?;
        // After BUILTIN\Users' place in GROUPS, as Windows lists them.
        let at = data.groups.iter().position(|g| g.sid == Sid::new(5, &[32, 545])).unwrap_or(0);
        data.groups
            .try_insert(at, Group { sid: ADMINISTRATORS, attributes: SE_GROUP_USE_FOR_DENY_ONLY })
            .map_err(|_| NtStatus::NO_MEMORY)?;
        data.elevation_type = 3;
        Ok(data)
    }

    /// The boot user's full token, the one an elevation starts a program
    /// with: in its own logon session (FULL_LOGON_ID; the same logon
    /// SID), BUILTIN\Administrators enabled and the token's owner, the
    /// High label, the privileges an elevated administrator holds (`whoami
    /// /priv` in an elevated prompt: SeChangeNotify, SeImpersonate and
    /// SeCreateGlobal enabled), TokenElevationType 2 (full), and a default
    /// DACL of GENERIC_ALL to Administrators and SYSTEM, read and execute
    /// to the logon SID.
    pub fn boot_user_full() -> Result<TokenData, NtStatus> {
        let mut data = TokenData::boot_user()?;
        for g in data.groups.iter_mut() {
            if g.sid == ADMINISTRATORS {
                g.attributes = SE_GROUP_OWNER | 7;
            } else if g.sid.is_label() {
                g.sid = Sid::new(16, &[12288]);
            }
        }
        data.hold_admin_privileges()?;
        data.owner = ADMINISTRATORS;
        data.default_dacl = acl(&[
            (0x1000_0000, ADMINISTRATORS),
            (0x1000_0000, LOCAL_SYSTEM),
            (0xa000_0000, LOGON_SID),
        ])?;
        data.authentication_id = FULL_LOGON_ID;
        data.source = (*b"User32 \0", FULL_LOGON_ID);
        data.elevation_type = 2;
        Ok(data)
    }

    /// The other token of `self`'s split pair (TokenLinkedToken), in
    /// `self`'s session: the boot user's full token for its filtered one
    /// and the reverse; None for a token that is not split (elevation
    /// type 1: SYSTEM, a logon's standard user).
    pub fn linked(&self) -> Option<Result<TokenData, NtStatus>> {
        if self.user.sid != USER {
            return None;
        }
        let other = match (self.authentication_id, self.elevation_type) {
            (LOGON_ID, 3) => TokenData::boot_user_full(),
            (FULL_LOGON_ID, 2) => TokenData::boot_user(),
            _ => return None,
        };
        Some(other.map(|mut d| {
            d.session = self.session;
            d
        }))
    }

    /// The token processes the kernel starts get: SYSTEM's with the boot
    /// option `as=system` (set_boot_system), the boot user's full one with
    /// `as=admin` (set_boot_admin), else the boot user's filtered one.
    pub fn boot() -> Result<TokenData, NtStatus> {
        if BOOT_SYSTEM.load(Ordering::Relaxed) {
            TokenData::system()
        } else if BOOT_ADMIN.load(Ordering::Relaxed) {
            TokenData::boot_user_full()
        } else {
            TokenData::boot_user()
        }
    }

    /// LocalSystem's token, as Windows gives a service running as SYSTEM:
    /// user S-1-5-18, groups BUILTIN\Administrators (an owner group, the
    /// token's owner), Everyone, Authenticated Users and the System
    /// mandatory level; the system logon session (0x3e7), session 0; the
    /// privileges LocalSystem holds, enabled as `whoami /priv` shows them
    /// in such a process.
    pub fn system() -> Result<TokenData, NtStatus> {
        let groups = [
            Group { sid: ADMINISTRATORS, attributes: SE_GROUP_OWNER | 7 },
            Group { sid: Sid::new(1, &[0]), attributes: 7 },
            Group { sid: Sid::new(5, &[11]), attributes: 7 },
            Group {
                sid: Sid::new(16, &[16384]),
                attributes: SE_GROUP_INTEGRITY | SE_GROUP_INTEGRITY_ENABLED,
            },
        ];
        // (LUID, enabled): SeAssignPrimaryToken 3, SeLockMemory 4,
        // SeIncreaseQuota 5, SeTcb 7, SeSecurity 8, SeTakeOwnership 9,
        // SeLoadDriver 10, SeSystemProfile 11, SeSystemtime 12,
        // SeProfileSingleProcess 13, SeIncreaseBasePriority 14,
        // SeCreatePagefile 15, SeCreatePermanent 16, SeBackup 17,
        // SeRestore 18, SeShutdown 19, SeDebug 20, SeAudit 21,
        // SeSystemEnvironment 22, SeChangeNotify 23, SeUndock 25,
        // SeManageVolume 28, SeImpersonate 29, SeCreateGlobal 30,
        // SeIncreaseWorkingSet 33, SeTimeZone 34, SeCreateSymbolicLink 35,
        // SeDelegateSessionUserImpersonate 36.
        const HELD: [(u64, bool); 28] = [
            (3, false),
            (4, true),
            (5, false),
            (7, true),
            (8, false),
            (9, false),
            (10, false),
            (11, true),
            (12, false),
            (13, true),
            (14, true),
            (15, true),
            (16, true),
            (17, false),
            (18, false),
            (19, false),
            (20, true),
            (21, true),
            (22, false),
            (23, true),
            (25, false),
            (28, false),
            (29, true),
            (30, true),
            (33, true),
            (34, true),
            (35, true),
            (36, true),
        ];
        let mut privileges = Vec::new();
        for (luid, on) in HELD {
            let attributes =
                if on { SE_PRIVILEGE_ENABLED_BY_DEFAULT | SE_PRIVILEGE_ENABLED } else { 0 };
            privileges.try_push(Privilege { luid, attributes }).map_err(|_| NtStatus::NO_MEMORY)?;
        }
        Ok(TokenData {
            kind: TokenType::Primary,
            user: Group { sid: LOCAL_SYSTEM, attributes: 0 },
            groups: copy(&groups)?,
            privileges,
            restricted: Vec::new(),
            primary_group: LOCAL_SYSTEM,
            owner: ADMINISTRATORS,
            // GENERIC_ALL to SYSTEM, GENERIC_READ | GENERIC_EXECUTE |
            // READ_CONTROL to Administrators.
            default_dacl: acl(&[(0x1000_0000, LOCAL_SYSTEM), (0xa002_0000, ADMINISTRATORS)])?,
            authentication_id: SYSTEM_LOGON,
            modified_id: next_luid(),
            session: 0,
            elevation_type: 1,
            source: (*b"*SYSTEM*", 0),
            sandbox_inert: false,
            logon_creator: 0,
            unique: process_unique(),
            container: None,
        })
    }

    /// The token a thread gets that acts for nobody
    /// (ImpersonateAnonymousToken): user ANONYMOUS LOGON in its logon
    /// session (0x3e6), Untrusted, in no group, Everyone neither, and
    /// without privileges; at impersonation level.
    pub fn anonymous() -> Result<TokenData, NtStatus> {
        const ALL: u32 = 0x000f_01ff;
        let groups = [Group {
            sid: Sid::new(16, &[0]),
            attributes: SE_GROUP_INTEGRITY | SE_GROUP_INTEGRITY_ENABLED,
        }];
        Ok(TokenData {
            kind: TokenType::Impersonation(SECURITY_IMPERSONATION),
            privileges: Vec::new(),
            default_dacl: acl(&[(ALL, Sid::new(1, &[0])), (ALL, ANONYMOUS)])?,
            session: 0,
            source: ([0; 8], 0),
            ..TokenData::standard_user(ANONYMOUS, ANONYMOUS_LOGON, &groups)?
        })
    }

    /// A standard user's primary token for `user` in logon session
    /// `logon` (its logon SID S-1-5-5-0-logon) with `groups` (the logon
    /// SID in them is replaced).
    pub fn standard_user(user: Sid, logon: u64, groups: &[Group]) -> Result<TokenData, NtStatus> {
        let logon_sid = Sid::new(5, &[5, (logon >> 32) as u32, logon as u32]);
        let mut groups = copy(groups)?;
        for g in groups.iter_mut() {
            if g.attributes & SE_GROUP_LOGON_ID == SE_GROUP_LOGON_ID {
                g.sid = logon_sid;
            }
        }
        Ok(TokenData {
            kind: TokenType::Primary,
            user: Group { sid: user, attributes: 0 },
            groups,
            privileges: copy(&PRIVILEGES)?,
            restricted: Vec::new(),
            primary_group: user,
            owner: user,
            default_dacl: acl(&[
                (0x1000_0000, user),
                (0x1000_0000, LOCAL_SYSTEM),
                (0xa000_0000, logon_sid),
            ])?,
            authentication_id: logon,
            modified_id: next_luid(),
            session: 1,
            elevation_type: 1,
            source: (*b"User32 \0", logon),
            sandbox_inert: false,
            logon_creator: 0,
            unique: process_unique(),
            container: None,
        })
    }

    pub fn try_clone(&self) -> Result<TokenData, NtStatus> {
        Ok(TokenData {
            kind: self.kind,
            user: self.user,
            groups: copy(&self.groups)?,
            privileges: copy(&self.privileges)?,
            restricted: copy(&self.restricted)?,
            primary_group: self.primary_group,
            owner: self.owner,
            default_dacl: copy(&self.default_dacl)?,
            authentication_id: self.authentication_id,
            modified_id: self.modified_id,
            session: self.session,
            elevation_type: self.elevation_type,
            source: self.source,
            sandbox_inert: self.sandbox_inert,
            logon_creator: self.logon_creator,
            unique: self.unique,
            container: self.container.as_ref().map(Container::try_clone).transpose()?,
        })
    }

    pub fn level(&self) -> Option<u32> {
        match self.kind {
            TokenType::Primary => None,
            TokenType::Impersonation(level) => Some(level),
        }
    }
}

impl Token {
    /// A token derived from one of lineage `origin`.
    pub fn derived(data: TokenData, origin: u64) -> Token {
        Token::with_ids(next_luid(), origin, data)
    }

    pub fn new(data: TokenData) -> Token {
        let id = next_luid();
        Token::with_ids(id, id, data)
    }

    /// A token a kernel handover carried over, with its id and lineage
    /// (LUIDs go on above them).
    pub fn adopt(id: u64, origin: u64, data: TokenData) -> Token {
        NEXT_LUID.fetch_max(id.max(origin).saturating_add(1), Ordering::Relaxed);
        Token::with_ids(id, origin, data)
    }

    fn with_ids(id: u64, origin: u64, data: TokenData) -> Token {
        let (fixed, dynamic) = (data.fixed_bytes(), dynamic_charge(data.default_dacl.len()));
        Token {
            id,
            origin,
            data: IrqMutex::new(data),
            fixed,
            dynamic: core::sync::atomic::AtomicU64::new(dynamic),
        }
    }

    /// Whether the holder of `caller` (a process's primary token) may make
    /// this token a new process's primary token: one of its own lineage
    /// (a duplicate or restricted version of it, as documented for
    /// CreateProcessAsUser), or with SeAssignPrimaryTokenPrivilege.
    pub fn may_assign(&self, caller: &Token) -> bool {
        const SE_ASSIGN_PRIMARY_TOKEN: u64 = 3;
        let privileged =
            caller.data.lock().privileges.iter().any(|p| {
                p.luid == SE_ASSIGN_PRIMARY_TOKEN && p.attributes & SE_PRIVILEGE_ENABLED != 0
            });
        privileged || self.origin == caller.origin
    }

    /// NtDuplicateToken's copy: of type `kind`; with `effective_only`,
    /// without the disabled groups and privileges. An impersonation token
    /// duplicates at most at its own level, and only one at impersonation
    /// level or above becomes a primary token.
    pub fn duplicate(&self, kind: TokenType, effective_only: bool) -> Result<Token, NtStatus> {
        let mut data = self.data.lock().try_clone()?;
        if let Some(have) = data.level() {
            let enough = match kind {
                TokenType::Primary => have >= SECURITY_IMPERSONATION,
                TokenType::Impersonation(want) => want <= have,
            };
            if !enough {
                return Err(NtStatus::BAD_IMPERSONATION_LEVEL);
            }
        }
        data.kind = kind;
        if effective_only {
            data.groups.retain(|g| g.attributes & SE_GROUP_ENABLED != 0 || g.sid.is_label());
            data.privileges.retain(|p| p.attributes & SE_PRIVILEGE_ENABLED != 0);
        }
        Ok(Token::derived(data, self.origin))
    }

    /// NtFilterToken's restricted copy (same type): `disable` SIDs (the
    /// user or groups) become deny-only; `delete` privileges go (with
    /// DISABLE_MAX_PRIVILEGE all but SeChangeNotify); `restrict` SIDs are
    /// the restricting SIDs (intersected with the existing ones if the
    /// token is restricted already, as documented).
    pub fn filter(
        &self,
        flags: u32,
        disable: &[Sid],
        delete: &[u64],
        restrict: &[Sid],
    ) -> Result<Token, NtStatus> {
        let mut data = self.data.lock().try_clone()?;
        let deny_only = |g: &mut Group| {
            if disable.contains(&g.sid) {
                g.attributes &= !(SE_GROUP_ENABLED | SE_GROUP_ENABLED_BY_DEFAULT);
                g.attributes |= SE_GROUP_USE_FOR_DENY_ONLY;
            }
        };
        deny_only(&mut data.user);
        data.groups.iter_mut().for_each(deny_only);
        if flags & DISABLE_MAX_PRIVILEGE != 0 {
            data.privileges.retain(|p| p.luid == SE_CHANGE_NOTIFY);
        }
        data.privileges.retain(|p| !delete.contains(&p.luid));
        if !restrict.is_empty() {
            let attributes = SE_GROUP_MANDATORY | SE_GROUP_ENABLED_BY_DEFAULT | SE_GROUP_ENABLED;
            let mut list = Vec::new();
            for sid in restrict {
                let keep =
                    data.restricted.is_empty() || data.restricted.iter().any(|g| g.sid == *sid);
                if keep && !list.iter().any(|g: &Group| g.sid == *sid) {
                    list.try_push(Group { sid: *sid, attributes })
                        .map_err(|_| NtStatus::NO_MEMORY)?;
                }
            }
            data.restricted = list;
        }
        data.sandbox_inert |= flags & SANDBOX_INERT != 0;
        data.modified_id = next_luid();
        Ok(Token::derived(data, self.origin))
    }

    /// NtCreateLowBoxToken's: a primary token for the programs of
    /// `package`'s app container, with `capabilities`; it keeps
    /// `directories`. It is this one at Low integrity, whatever that has,
    /// with no privileges but the two every user holds and the package let
    /// in by its default DACL (if there is one). A container's own token
    /// makes none.
    pub fn contained(
        &self,
        package: Sid,
        capabilities: Vec<Group>,
        directories: Vec<NamePin>,
    ) -> Result<Token, NtStatus> {
        const GENERIC_ALL: u32 = 0x1000_0000;
        let mut data = self.data.lock().try_clone()?;
        if data.level().is_some_and(|l| l < SECURITY_IMPERSONATION) {
            return Err(NtStatus::BAD_IMPERSONATION_LEVEL);
        }
        if data.container.is_some() {
            return Err(NtStatus::ACCESS_DENIED);
        }
        data.container = Some(Container::new(package, capabilities, directories)?);
        data.kind = TokenType::Primary;
        data.set_integrity(Sid::new(16, &[LOW_LEVEL]))?;
        data.privileges.retain(|p| matches!(p.luid, SE_CHANGE_NOTIFY | SE_INCREASE_WORKING_SET));
        if !data.default_dacl.is_empty() {
            data.default_dacl = acl_with(&data.default_dacl, GENERIC_ALL, package)?;
        }
        data.modified_id = next_luid();
        Ok(Token::derived(data, self.origin))
    }
}

/// The result of NtAdjustPrivilegesToken's changes.
pub struct Adjusted {
    /// The privileges whose state changed, as they were (PreviousState).
    pub previous: Vec<Privilege>,
    /// Some privilege asked for is not held (STATUS_NOT_ALL_ASSIGNED).
    pub not_all_assigned: bool,
}

/// NtAdjustPrivilegesToken: with `disable_all`, every enabled privilege is
/// disabled (`new` ignored); otherwise each privilege of `new` held by the
/// token is enabled or disabled as its SE_PRIVILEGE_ENABLED bit says, or
/// removed (SE_PRIVILEGE_REMOVED). `previous_room` is the PreviousState
/// buffer's size (None: not asked for): if the previous state does not fit,
/// nothing changes (Err(needed size)).
pub fn adjust_privileges(
    data: &mut TokenData,
    disable_all: bool,
    new: &[Privilege],
    previous_room: Option<usize>,
) -> Result<Result<Adjusted, usize>, NtStatus> {
    let mut changes: Vec<(usize, u32)> = Vec::new(); // (index, new attributes)
    let mut not_all_assigned = false;
    let mut remove = Vec::new();
    for (i, p) in data.privileges.iter().enumerate() {
        let wanted = if disable_all {
            Some(p.attributes & !SE_PRIVILEGE_ENABLED)
        } else {
            new.iter().rev().find(|n| n.luid == p.luid).map(|n| {
                if n.attributes & SE_PRIVILEGE_REMOVED != 0 {
                    u32::MAX
                } else {
                    (p.attributes & !SE_PRIVILEGE_ENABLED) | (n.attributes & SE_PRIVILEGE_ENABLED)
                }
            })
        };
        match wanted {
            Some(u32::MAX) => remove.try_push(i).map_err(|_| NtStatus::NO_MEMORY)?,
            Some(a) if a != p.attributes => {
                changes.try_push((i, a)).map_err(|_| NtStatus::NO_MEMORY)?
            }
            _ => {}
        }
    }
    if !disable_all {
        not_all_assigned = new.iter().any(|n| !data.privileges.iter().any(|p| p.luid == n.luid));
    }
    let mut previous = Vec::new();
    for &(i, _) in &changes {
        previous.try_push(data.privileges[i]).map_err(|_| NtStatus::NO_MEMORY)?;
    }
    for &i in &remove {
        previous.try_push(data.privileges[i]).map_err(|_| NtStatus::NO_MEMORY)?;
    }
    let needed = 4 + 12 * previous.len();
    if previous_room.is_some_and(|room| room < needed) {
        return Ok(Err(needed));
    }
    for &(i, a) in &changes {
        data.privileges[i].attributes = a;
    }
    for &i in remove.iter().rev() {
        data.privileges.remove(i);
    }
    if !changes.is_empty() || !remove.is_empty() {
        data.modified_id = next_luid();
    }
    Ok(Ok(Adjusted { previous, not_all_assigned }))
}

/// NtPrivilegeCheck: whether the enabled privileges satisfy `set` (all of
/// them, or any with `all` false); the enabled ones are marked
/// SE_PRIVILEGE_USED_FOR_ACCESS.
pub fn privilege_check(data: &TokenData, set: &mut [Privilege], all: bool) -> bool {
    let mut held = 0;
    for p in set.iter_mut() {
        let enabled = data
            .privileges
            .iter()
            .any(|t| t.luid == p.luid && t.attributes & SE_PRIVILEGE_ENABLED != 0);
        if enabled {
            p.attributes |= SE_PRIVILEGE_USED_FOR_ACCESS;
            held += 1;
        }
    }
    if all { held == set.len() } else { held > 0 }
}

/// Builds an information class's bytes for a buffer at `base`.
struct Out {
    b: Vec<u8>,
    base: u64,
}

impl Out {
    fn put(&mut self, bytes: &[u8]) -> Result<(), NtStatus> {
        self.b.try_extend_from_slice(bytes).map_err(|_| NtStatus::NO_MEMORY)
    }

    fn u32(&mut self, v: u32) -> Result<(), NtStatus> {
        self.put(&v.to_le_bytes())
    }

    fn u64(&mut self, v: u64) -> Result<(), NtStatus> {
        self.put(&v.to_le_bytes())
    }

    fn align(&mut self, to: usize) -> Result<(), NtStatus> {
        while !self.b.len().is_multiple_of(to) {
            self.put(&[0])?;
        }
        Ok(())
    }

    fn set_u32(&mut self, at: usize, v: u32) {
        self.b[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn set_u64(&mut self, at: usize, v: u64) {
        self.b[at..at + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn here(&self) -> u64 {
        self.base.wrapping_add(self.b.len() as u64)
    }

    fn sid(&mut self, sid: &Sid) -> Result<(), NtStatus> {
        let mut s = [0u8; 68];
        sid.write(&mut s);
        self.put(&s[..sid.len()])
    }

    /// SID_AND_ATTRIBUTES entries for `list` here (8-aligned), the SIDs
    /// after them.
    fn sid_list(&mut self, list: &[Group]) -> Result<(), NtStatus> {
        let start = self.b.len();
        for _ in list {
            self.put(&[0; 16])?;
        }
        for (i, g) in list.iter().enumerate() {
            let e = start + 16 * i;
            let at = self.here();
            self.set_u64(e, at);
            self.set_u32(e + 8, g.attributes);
            self.sid(&g.sid)?;
        }
        Ok(())
    }

    /// TOKEN_GROUPS: GroupCount (padded to 8), then the list.
    fn groups(&mut self, list: &[Group]) -> Result<(), NtStatus> {
        self.u32(list.len() as u32)?;
        self.u32(0)?;
        self.sid_list(list)
    }

    /// TOKEN_SECURITY_ATTRIBUTES_INFORMATION: a version, how many there are
    /// and where, then each one's name (a UNICODE_STRING), type, flags,
    /// number of values and where they are; the names and values after.
    fn attributes(&mut self, list: &[(&str, u16, u32, &[u64])]) -> Result<(), NtStatus> {
        const ENTRY: usize = 40;
        self.u32(1)?;
        self.u32(list.len() as u32)?;
        self.u64(self.here() + 8)?;
        let start = self.b.len();
        for _ in list {
            self.put(&[0; ENTRY])?;
        }
        for (i, &(name, kind, flags, values)) in list.iter().enumerate() {
            let at = start + ENTRY * i;
            let bytes = 2 * name.len() as u32;
            self.set_u32(at, bytes << 16 | bytes);
            self.set_u64(at + 8, self.here());
            for c in name.encode_utf16() {
                self.put(&c.to_le_bytes())?;
            }
            self.align(8)?;
            self.set_u32(at + 16, kind.into());
            self.set_u32(at + 20, flags);
            self.set_u32(at + 24, values.len() as u32);
            self.set_u64(at + 32, self.here());
            for &v in values {
                self.u64(v)?;
            }
        }
        Ok(())
    }

    /// A pointer to the SID that follows it.
    fn sid_pointer(&mut self, sid: &Sid) -> Result<(), NtStatus> {
        let at = self.here() + 8;
        self.u64(at)?;
        self.sid(sid)
    }
}

fn privileges(o: &mut Out, list: &[Privilege]) -> Result<(), NtStatus> {
    for p in list {
        o.u64(p.luid)?;
        o.u32(p.attributes)?;
    }
    Ok(())
}

// Token information classes (TOKEN_INFORMATION_CLASS).
pub const TOKEN_USER: u32 = 1;
pub const TOKEN_GROUPS: u32 = 2;
pub const TOKEN_PRIVILEGES: u32 = 3;
pub const TOKEN_OWNER: u32 = 4;
pub const TOKEN_PRIMARY_GROUP: u32 = 5;
pub const TOKEN_DEFAULT_DACL: u32 = 6;
pub const TOKEN_SOURCE: u32 = 7;
pub const TOKEN_TYPE: u32 = 8;
pub const TOKEN_IMPERSONATION_LEVEL: u32 = 9;
pub const TOKEN_STATISTICS: u32 = 10;
pub const TOKEN_RESTRICTED_SIDS: u32 = 11;
pub const TOKEN_SESSION_ID: u32 = 12;
pub const TOKEN_GROUPS_AND_PRIVILEGES: u32 = 13;
pub const TOKEN_SANDBOX_INERT: u32 = 15;
pub const TOKEN_ELEVATION_TYPE: u32 = 18;
pub const TOKEN_LINKED_TOKEN: u32 = 19;
pub const TOKEN_ELEVATION: u32 = 20;
pub const TOKEN_HAS_RESTRICTIONS: u32 = 21;
pub const TOKEN_VIRTUALIZATION_ALLOWED: u32 = 23;
pub const TOKEN_VIRTUALIZATION_ENABLED: u32 = 24;
pub const TOKEN_INTEGRITY_LEVEL: u32 = 25;
pub const TOKEN_UI_ACCESS: u32 = 26;
pub const TOKEN_MANDATORY_POLICY: u32 = 27;
pub const TOKEN_LOGON_SID: u32 = 28;
pub const TOKEN_IS_APP_CONTAINER: u32 = 29;
pub const TOKEN_CAPABILITIES: u32 = 30;
pub const TOKEN_APP_CONTAINER_SID: u32 = 31;
pub const TOKEN_APP_CONTAINER_NUMBER: u32 = 32;
pub const TOKEN_SECURITY_ATTRIBUTES: u32 = 39;
pub const TOKEN_IS_RESTRICTED: u32 = 40;
pub const TOKEN_PROCESS_TRUST_LEVEL: u32 = 41;
pub const TOKEN_PRIVATE_NAME_SPACE: u32 = 42;
pub const TOKEN_IS_LESS_PRIVILEGED_APP_CONTAINER: u32 = 46;
pub const TOKEN_IS_SANDBOXED: u32 = 47;
pub const TOKEN_IS_APP_SILO: u32 = 48;

/// Classes Windows has a name for and answers for no token of ours
/// (TokenImpersonationLevel: a primary one).
pub fn is_unanswered(class: u32) -> bool {
    matches!(class, TOKEN_IMPERSONATION_LEVEL | TOKEN_IS_LESS_PRIVILEGED_APP_CONTAINER)
}

/// The access a class needs (TOKEN_QUERY, TokenSource TOKEN_QUERY_SOURCE).
pub fn query_access(class: u32) -> u32 {
    if class == TOKEN_SOURCE { TOKEN_QUERY_SOURCE } else { TOKEN_QUERY }
}

/// Information class `class` of the token `id` holding `data`, laid out
/// for a buffer at `base`. INVALID_INFO_CLASS for classes gala does not
/// answer and for TokenImpersonationLevel of a primary token.
pub fn query(id: u64, data: &TokenData, class: u32, base: u64) -> Result<Vec<u8>, NtStatus> {
    let mut o = Out { b: Vec::new(), base };
    let dword = |v: u32| -> Result<Vec<u8>, NtStatus> {
        let mut b = Vec::new();
        b.try_extend_from_slice(&v.to_le_bytes()).map_err(|_| NtStatus::NO_MEMORY)?;
        Ok(b)
    };
    match class {
        TOKEN_USER => o.sid_list(core::slice::from_ref(&data.user))?,
        TOKEN_GROUPS => o.groups(&data.groups)?,
        TOKEN_RESTRICTED_SIDS => o.groups(&data.restricted)?,
        TOKEN_LOGON_SID => {
            let mut logon = [Group { sid: LOGON_SID, attributes: 0 }; 1];
            let found =
                data.groups.iter().find(|g| g.attributes & SE_GROUP_LOGON_ID == SE_GROUP_LOGON_ID);
            match found {
                Some(g) => logon[0] = *g,
                None => return Err(NtStatus::NOT_FOUND),
            }
            o.groups(&logon)?
        }
        TOKEN_CAPABILITIES => {
            o.groups(data.container.as_ref().map_or(&[], |c| &c.capabilities[..]))?
        }
        TOKEN_PRIVILEGES => {
            o.u32(data.privileges.len() as u32)?;
            privileges(&mut o, &data.privileges)?;
        }
        TOKEN_OWNER => o.sid_pointer(&data.owner)?,
        TOKEN_PRIMARY_GROUP => o.sid_pointer(&data.primary_group)?,
        TOKEN_DEFAULT_DACL => {
            if data.default_dacl.is_empty() {
                o.u64(0)?;
            } else {
                let at = o.here() + 8;
                o.u64(at)?;
                o.put(&data.default_dacl)?;
            }
        }
        TOKEN_SOURCE => {
            o.put(&data.source.0)?;
            o.u64(data.source.1)?;
        }
        TOKEN_TYPE => return dword(if data.level().is_some() { 2 } else { 1 }),
        TOKEN_IMPERSONATION_LEVEL => match data.level() {
            Some(level) => return dword(level),
            None => return Err(NtStatus::INVALID_INFO_CLASS),
        },
        TOKEN_STATISTICS => {
            o.u64(id)?; // TokenId
            o.u64(data.authentication_id)?;
            o.u64(i64::MAX as u64)?; // ExpirationTime: never
            o.u32(if data.level().is_some() { 2 } else { 1 })?;
            o.u32(data.level().unwrap_or(0))?;
            let charged = dynamic_charge(data.default_dacl.len());
            o.u32(charged as u32)?; // DynamicCharged
            o.u32((charged - data.default_dacl.len() as u64) as u32)?; // DynamicAvailable
            o.u32(data.groups.len() as u32)?;
            o.u32(data.privileges.len() as u32)?;
            o.u64(data.modified_id)?;
        }
        TOKEN_GROUPS_AND_PRIVILEGES => {
            // SidCount, SidLength, Sids, RestrictedSidCount,
            // RestrictedSidLength, RestrictedSids, PrivilegeCount,
            // PrivilegeLength, Privileges, AuthenticationId.
            o.put(&[0; 56])?;
            let sids_at = o.b.len();
            let mut all = Vec::new();
            all.try_push(data.user).map_err(|_| NtStatus::NO_MEMORY)?;
            all.try_extend_from_slice(&data.groups).map_err(|_| NtStatus::NO_MEMORY)?;
            o.sid_list(&all)?;
            let sids_len = o.b.len() - sids_at;
            o.align(8)?;
            let restricted_at = o.b.len();
            o.sid_list(&data.restricted)?;
            let restricted_len = o.b.len() - restricted_at;
            o.align(4)?;
            let privileges_at = o.b.len();
            privileges(&mut o, &data.privileges)?;
            let privileges_len = o.b.len() - privileges_at;
            o.set_u32(0, all.len() as u32);
            o.set_u32(4, sids_len as u32);
            o.set_u64(8, base.wrapping_add(sids_at as u64));
            o.set_u32(16, data.restricted.len() as u32);
            o.set_u32(20, restricted_len as u32);
            let restricted_ptr = if data.restricted.is_empty() {
                0
            } else {
                base.wrapping_add(restricted_at as u64)
            };
            o.set_u64(24, restricted_ptr);
            o.set_u32(32, data.privileges.len() as u32);
            o.set_u32(36, privileges_len as u32);
            o.set_u64(40, base.wrapping_add(privileges_at as u64));
            o.set_u64(48, data.authentication_id);
        }
        TOKEN_SESSION_ID => return dword(data.session),
        TOKEN_SANDBOX_INERT => return dword(u32::from(data.sandbox_inert)),
        TOKEN_ELEVATION_TYPE => return dword(data.elevation_type),
        TOKEN_HAS_RESTRICTIONS => {
            return dword(u32::from(!data.restricted.is_empty() || data.container.is_some()));
        }
        TOKEN_IS_RESTRICTED => return dword(u32::from(!data.restricted.is_empty())),
        TOKEN_ELEVATION => return dword(u32::from(data.elevated())),
        TOKEN_VIRTUALIZATION_ALLOWED
        | TOKEN_VIRTUALIZATION_ENABLED
        | TOKEN_UI_ACCESS
        | TOKEN_PRIVATE_NAME_SPACE
        | TOKEN_IS_APP_SILO => return dword(0),
        TOKEN_IS_APP_CONTAINER | TOKEN_IS_SANDBOXED => {
            return dword(u32::from(data.container.is_some()));
        }
        TOKEN_APP_CONTAINER_NUMBER => {
            return dword(data.container.as_ref().map_or(0, |c| c.package.number()));
        }
        // TOKEN_MANDATORY_POLICY_NO_WRITE_UP | NEW_PROCESS_MIN; a
        // container's has the first alone.
        TOKEN_MANDATORY_POLICY => return dword(if data.container.is_some() { 1 } else { 3 }),
        TOKEN_APP_CONTAINER_SID => match &data.container {
            Some(c) => o.sid_pointer(c.package.sid())?,
            None => o.u64(0)?,
        },
        // No protected process's.
        TOKEN_PROCESS_TRUST_LEVEL => o.u64(0)?,
        TOKEN_SECURITY_ATTRIBUTES => {
            const UINT64: u16 = 2;
            const NON_INHERITABLE_AND_UNIQUE: u32 = 0x41;
            let all: [(&str, u16, u32, &[u64]); 2] = [
                ("TSA://ProcUnique", UINT64, NON_INHERITABLE_AND_UNIQUE, &data.unique),
                ("WIN://NOALLAPPPKG", UINT64, 0, &[1]),
            ];
            let less = data.container.as_ref().is_some_and(|c| c.less_privileged);
            o.attributes(&all[..if less { 2 } else { 1 }])?;
        }
        TOKEN_INTEGRITY_LEVEL => {
            // TOKEN_MANDATORY_LABEL: the label with SE_GROUP_INTEGRITY |
            // SE_GROUP_INTEGRITY_ENABLED (0x60, as Windows 11 25H2 reports
            // it).
            let attributes = SE_GROUP_INTEGRITY | SE_GROUP_INTEGRITY_ENABLED;
            let label = data.groups.iter().find(|g| g.sid.is_label()).map_or(
                Group { sid: Sid::new(16, &[8192]), attributes },
                |g| Group { sid: g.sid, attributes },
            );
            o.sid_list(&[label])?
        }
        _ => return Err(NtStatus::INVALID_INFO_CLASS),
    }
    Ok(o.b)
}

/// The SIDs of an array of SID_AND_ATTRIBUTES (a TOKEN_GROUPS' or alone)
/// from its bytes, with their attributes; `read(address, buffer)` reads the
/// caller's memory (the SIDs may be anywhere in it).
pub fn parse_groups(
    entries: &[u8],
    read: impl Fn(u64, &mut [u8]) -> Result<(), NtStatus>,
) -> Result<Vec<Group>, NtStatus> {
    let mut groups = Vec::new();
    for e in entries.as_chunks::<16>().0 {
        let ptr = u64::from_le_bytes([e[0], e[1], e[2], e[3], e[4], e[5], e[6], e[7]]);
        let mut b = [0u8; 68];
        read(ptr, &mut b[..8])?;
        let n = 8 + 4 * usize::from(b[1].min(15));
        read(ptr + 8, &mut b[8..n])?;
        let sid = Sid::parse(&b[..n]).ok_or(NtStatus::INVALID_SID)?;
        let attributes = u32::from_le_bytes([e[8], e[9], e[10], e[11]]);
        groups.try_push(Group { sid, attributes }).map_err(|_| NtStatus::NO_MEMORY)?;
    }
    Ok(groups)
}

/// LUID_AND_ATTRIBUTES entries from their bytes.
pub fn parse_privileges(raw: &[u8], count: usize) -> Result<Vec<Privilege>, NtStatus> {
    let mut list = Vec::new();
    for i in 0..count {
        let e = raw.get(12 * i..12 * i + 12).ok_or(NtStatus::INVALID_PARAMETER)?;
        let luid = u64::from_le_bytes(e[0..8].try_into().map_err(|_| NtStatus::INVALID_PARAMETER)?);
        let attributes = u32::from_le_bytes([e[8], e[9], e[10], e[11]]);
        list.try_push(Privilege { luid, attributes }).map_err(|_| NtStatus::NO_MEMORY)?;
    }
    Ok(list)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rd32(b: &[u8], at: usize) -> u32 {
        u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
    }

    fn rd64(b: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
    }

    #[test]
    fn sid_round_trip() {
        let mut b = [0u8; 68];
        USER.write(&mut b);
        assert_eq!(&b[..8], &[1, 5, 0, 0, 0, 0, 0, 5]);
        assert_eq!(Sid::parse(&b[..USER.len()]), Some(USER));
        assert_eq!(Sid::parse(&b[..USER.len() - 1]), None);
    }

    #[test]
    fn elevation_is_an_enabled_administrators_group() {
        let user = TokenData::boot_user().unwrap();
        assert_eq!(query(7, &user, TOKEN_ELEVATION, 0).unwrap(), 0u32.to_le_bytes());
        let mut system = TokenData::system().unwrap();
        assert_eq!(query(7, &system, TOKEN_ELEVATION, 0).unwrap(), 1u32.to_le_bytes());
        assert_eq!(query(7, &system, TOKEN_ELEVATION_TYPE, 0).unwrap(), 1u32.to_le_bytes());
        // Administrators made deny-only (CreateRestrictedToken): not elevated.
        for g in system.groups.iter_mut().filter(|g| g.sid == ADMINISTRATORS) {
            g.attributes = SE_GROUP_USE_FOR_DENY_ONLY;
        }
        assert!(!system.elevated());
    }

    #[test]
    fn the_boot_users_split_tokens_link_to_each_other() {
        let filtered = TokenData::boot_user().unwrap();
        assert_eq!(filtered.elevation_type, 3);
        assert!(!filtered.elevated());
        let full = filtered.linked().unwrap().unwrap();
        assert_eq!((full.elevation_type, full.authentication_id), (2, FULL_LOGON_ID));
        assert!(full.elevated());
        assert_eq!(full.integrity_level(), 12288);
        assert_eq!(full.owner, ADMINISTRATORS);
        // The same logon SID, the way back, and none for SYSTEM.
        let logon = |d: &TokenData| d.groups.iter().find(|g| g.sid == LOGON_SID).copied();
        assert_eq!(logon(&full), logon(&filtered));
        let back = full.linked().unwrap().unwrap();
        assert_eq!((back.elevation_type, back.authentication_id), (3, LOGON_ID));
        assert!(TokenData::system().unwrap().linked().is_none());
    }

    #[test]
    fn user_and_groups_point_into_the_buffer() {
        let data = TokenData::boot_user().unwrap();
        let base = 0x1000;
        let b = query(7, &data, TOKEN_USER, base).unwrap();
        assert_eq!(rd64(&b, 0), base + 16);
        assert_eq!(Sid::parse(&b[16..]), Some(USER));
        let b = query(7, &data, TOKEN_GROUPS, base).unwrap();
        // GROUPS and BUILTIN\Administrators, deny-only (UAC's filtered
        // token).
        assert_eq!(rd32(&b, 0), 11);
        let first = (rd64(&b, 8) - base) as usize;
        assert_eq!(first, 8 + 16 * 11);
        assert_eq!(Sid::parse(&b[first..]), Some(Sid::new(1, &[0])));
        let b = query(7, &data, TOKEN_STATISTICS, base).unwrap();
        assert_eq!(b.len(), 56);
        assert_eq!(rd64(&b, 0), 7);
        assert_eq!(rd64(&b, 8), LOGON_ID);
        assert_eq!(rd32(&b, 24), 1);
        assert!(query(7, &data, TOKEN_IMPERSONATION_LEVEL, base).is_err());
    }

    #[test]
    fn groups_and_privileges_lengths() {
        let data = TokenData::boot_user().unwrap();
        let base = 0x2000;
        let b = query(1, &data, TOKEN_GROUPS_AND_PRIVILEGES, base).unwrap();
        assert_eq!(rd32(&b, 0), 12);
        assert_eq!(rd64(&b, 8), base + 56);
        assert_eq!(rd32(&b, 32), 5);
        let p = (rd64(&b, 40) - base) as usize;
        assert_eq!(rd32(&b, 36), 60);
        assert_eq!(p + 60, b.len());
        assert_eq!(rd64(&b, p + 12), 23);
    }

    #[test]
    fn adjusting_privileges() {
        let mut data = TokenData::boot_user().unwrap();
        let before = data.modified_id;
        let on = [Privilege { luid: 19, attributes: SE_PRIVILEGE_ENABLED }];
        // Too small a previous state: nothing changes.
        assert_eq!(adjust_privileges(&mut data, false, &on, Some(4)).unwrap().err(), Some(16));
        assert_eq!(data.privileges[0].attributes, 0);
        let a = adjust_privileges(&mut data, false, &on, Some(16)).unwrap().ok().unwrap();
        assert_eq!(a.previous, [Privilege { luid: 19, attributes: 0 }]);
        assert!(!a.not_all_assigned);
        assert_eq!(data.privileges[0].attributes, SE_PRIVILEGE_ENABLED);
        assert_ne!(data.modified_id, before);
        // Again: no change, nothing previous.
        let a = adjust_privileges(&mut data, false, &on, Some(4)).unwrap().ok().unwrap();
        assert!(a.previous.is_empty());
        // Not held.
        let debug = [Privilege { luid: 20, attributes: SE_PRIVILEGE_ENABLED }];
        assert!(
            adjust_privileges(&mut data, false, &debug, None)
                .unwrap()
                .ok()
                .unwrap()
                .not_all_assigned
        );
        // Disable all: SeShutdown and SeChangeNotify.
        let a = adjust_privileges(&mut data, true, &[], None).unwrap().ok().unwrap();
        assert_eq!(a.previous.len(), 2);
        assert!(data.privileges.iter().all(|p| p.attributes & SE_PRIVILEGE_ENABLED == 0));
        // Removed.
        let gone = [Privilege { luid: 25, attributes: SE_PRIVILEGE_REMOVED }];
        adjust_privileges(&mut data, false, &gone, None).unwrap().ok().unwrap();
        assert!(!data.privileges.iter().any(|p| p.luid == 25));
    }

    #[test]
    fn checking_privileges() {
        let data = TokenData::boot_user().unwrap();
        let mut set =
            [Privilege { luid: 23, attributes: 0 }, Privilege { luid: 19, attributes: 0 }];
        assert!(!privilege_check(&data, &mut set, true));
        assert_eq!(set[0].attributes, SE_PRIVILEGE_USED_FOR_ACCESS);
        assert_eq!(set[1].attributes, 0);
        assert!(privilege_check(&data, &mut set, false));
    }

    #[test]
    fn duplicating_and_filtering() {
        let token = Token::new(TokenData::boot_user().unwrap());
        let imp =
            token.duplicate(TokenType::Impersonation(SECURITY_IDENTIFICATION), false).unwrap();
        assert_ne!(imp.id, token.id);
        assert!(matches!(
            imp.duplicate(TokenType::Impersonation(SECURITY_IMPERSONATION), false),
            Err(NtStatus::BAD_IMPERSONATION_LEVEL)
        ));
        assert!(imp.duplicate(TokenType::Primary, false).is_err());
        let effective = token.duplicate(TokenType::Primary, true).unwrap();
        assert_eq!(effective.data.lock().privileges.len(), 1);

        let everyone = Sid::new(1, &[0]);
        let filtered = token.filter(DISABLE_MAX_PRIVILEGE, &[everyone], &[], &[everyone]).unwrap();
        let d = filtered.data.lock();
        assert_eq!(d.privileges.len(), 1);
        assert_eq!(
            d.groups[0].attributes & (SE_GROUP_ENABLED | SE_GROUP_USE_FOR_DENY_ONLY),
            SE_GROUP_USE_FOR_DENY_ONLY
        );
        assert_eq!(d.restricted.len(), 1);
        // Restricting again intersects.
        drop(d);
        let local = Sid::new(2, &[0]);
        let again = filtered.filter(0, &[], &[], &[local, everyone]).unwrap();
        assert_eq!(again.data.lock().restricted.len(), 1);
        assert_eq!(token.data.lock().restricted.len(), 0);
    }

    #[test]
    fn parsing_user_lists() {
        let mut memory = [0u8; 12];
        Sid::new(1, &[0]).write(&mut memory);
        let read = |at: u64, out: &mut [u8]| {
            let at = at.checked_sub(0x5000).ok_or(NtStatus::ACCESS_VIOLATION)? as usize;
            let from = memory.get(at..at + out.len()).ok_or(NtStatus::ACCESS_VIOLATION)?;
            out.copy_from_slice(from);
            Ok(())
        };
        let mut entry = [0u8; 16];
        entry[..8].copy_from_slice(&0x5000u64.to_le_bytes());
        entry[8] = 7;
        let everyone = Group { sid: Sid::new(1, &[0]), attributes: 7 };
        assert_eq!(parse_groups(&entry, read).unwrap(), [everyone]);
        entry[..8].copy_from_slice(&0x4000u64.to_le_bytes());
        assert!(parse_groups(&entry, read).is_err());
        let p = parse_privileges(&[19, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0], 1).unwrap();
        assert_eq!(p, [Privilege { luid: 19, attributes: 2 }]);
    }
}
