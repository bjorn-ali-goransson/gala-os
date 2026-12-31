//! Security descriptors kept on objects (docs/SECURITY.md, phase S2), as
//! documented in "Security Descriptors", "ACE Inheritance Rules" and
//! "Creating a Security Descriptor for a New Object" (Microsoft Learn):
//!
//! - Objects store a self-relative descriptor (files on their ramfs node,
//!   keys on their registry node, other objects on the KObject).
//! - At creation (`assign`): the owner and group are the creator's (the
//!   given ones, or the token's owner and primary group); the DACL is the
//!   given one (with the parent's inheritable ACEs after it when the
//!   object type uses automatic inheritance and it is not protected), else
//!   the parent's inheritable ACEs, else the token's default DACL.
//! - Inherited ACEs follow the documented rules for containers and
//!   objects (OI, CI, NP, IO), get INHERITED_ACE, and an effective ACE has
//!   generic rights mapped and CREATOR OWNER / CREATOR GROUP replaced
//!   (with an inherit-only copy of the original when it also propagates).
//! - `set` merges NtSetSecurityObject's parts; an owner must be the
//!   caller's user or one of its groups with SE_GROUP_OWNER.
//!
//! Nothing checks access against these yet (phase S3); handles still
//! carry their granted access (READ_CONTROL, WRITE_DAC, WRITE_OWNER are
//! checked by the services).

use alloc::vec::Vec;

use super::container::{Container, names_a_package};
use super::object::GenericMapping;
use super::status::NtStatus;
use super::token::{Sid, TokenData};
use crate::mm::heap::TryVec;

// SECURITY_DESCRIPTOR_CONTROL.
pub const SE_OWNER_DEFAULTED: u16 = 0x0001;
pub const SE_GROUP_DEFAULTED: u16 = 0x0002;
pub const SE_DACL_PRESENT: u16 = 0x0004;
pub const SE_DACL_DEFAULTED: u16 = 0x0008;
pub const SE_SACL_PRESENT: u16 = 0x0010;
pub const SE_SACL_DEFAULTED: u16 = 0x0020;
pub const SE_DACL_AUTO_INHERIT_REQ: u16 = 0x0100;
pub const SE_SACL_AUTO_INHERIT_REQ: u16 = 0x0200;
pub const SE_DACL_AUTO_INHERITED: u16 = 0x0400;
pub const SE_SACL_AUTO_INHERITED: u16 = 0x0800;
pub const SE_DACL_PROTECTED: u16 = 0x1000;
pub const SE_SACL_PROTECTED: u16 = 0x2000;
pub const SE_SELF_RELATIVE: u16 = 0x8000;

const DACL_BITS: u16 = SE_DACL_PRESENT
    | SE_DACL_DEFAULTED
    | SE_DACL_AUTO_INHERIT_REQ
    | SE_DACL_AUTO_INHERITED
    | SE_DACL_PROTECTED;
const SACL_BITS: u16 = SE_SACL_PRESENT
    | SE_SACL_DEFAULTED
    | SE_SACL_AUTO_INHERIT_REQ
    | SE_SACL_AUTO_INHERITED
    | SE_SACL_PROTECTED;

// SECURITY_INFORMATION.
pub const OWNER_SECURITY_INFORMATION: u32 = 0x1;
pub const GROUP_SECURITY_INFORMATION: u32 = 0x2;
pub const DACL_SECURITY_INFORMATION: u32 = 0x4;
pub const SACL_SECURITY_INFORMATION: u32 = 0x8;
pub const LABEL_SECURITY_INFORMATION: u32 = 0x10;
pub const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x8000_0000;
pub const PROTECTED_SACL_SECURITY_INFORMATION: u32 = 0x4000_0000;
pub const UNPROTECTED_DACL_SECURITY_INFORMATION: u32 = 0x2000_0000;
pub const UNPROTECTED_SACL_SECURITY_INFORMATION: u32 = 0x1000_0000;

// ACE flags.
pub const OBJECT_INHERIT_ACE: u8 = 0x01;
pub const CONTAINER_INHERIT_ACE: u8 = 0x02;
pub const NO_PROPAGATE_INHERIT_ACE: u8 = 0x04;
pub const INHERIT_ONLY_ACE: u8 = 0x08;
pub const INHERITED_ACE: u8 = 0x10;
/// SUCCESSFUL_ACCESS_ACE_FLAG and FAILED_ACCESS_ACE_FLAG (audit ACEs):
/// kept by inheritance.
const AUDIT_FLAGS: u8 = 0xc0;
/// "Critical": an access check that does not know the ACE's kind may not pass
/// over it. An app container's folder has it on its package's.
const CRITICAL_ACE_FLAG: u8 = 0x20;

const ACL_REVISION: u8 = 2;

/// CREATOR OWNER (S-1-3-0) and CREATOR GROUP (S-1-3-1).
pub const CREATOR_OWNER: Sid = Sid::new(3, &[0]);
const CREATOR_GROUP: Sid = Sid::new(3, &[1]);

pub const GENERIC_BITS: u32 = 0xf000_0000;

/// A descriptor's parts. `dacl`/`sacl` are ACL bytes; a present NULL DACL
/// is `SE_DACL_PRESENT` with `dacl` None.
#[derive(Debug, PartialEq, Eq)]
pub struct Descriptor {
    pub control: u16,
    pub owner: Option<Sid>,
    pub group: Option<Sid>,
    pub dacl: Option<Vec<u8>>,
    pub sacl: Option<Vec<u8>>,
}

fn nomem<T>(_: T) -> NtStatus {
    NtStatus::NO_MEMORY
}

/// `b` copied (fallibly).
pub fn copy_bytes(b: &[u8]) -> Result<Vec<u8>, NtStatus> {
    copy(b)
}

fn copy(b: &[u8]) -> Result<Vec<u8>, NtStatus> {
    let mut v = Vec::new();
    v.try_extend_from_slice(b).map_err(nomem)?;
    Ok(v)
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes([*b.get(at)?, *b.get(at + 1)?, *b.get(at + 2)?, *b.get(at + 3)?]))
}

/// The ACL at the start of `b` if well formed (revision, size, ACE sizes):
/// its bytes (AclSize long).
pub fn valid_acl(b: &[u8]) -> Option<&[u8]> {
    let size = usize::from(u16_at(b, 2)?);
    let count = usize::from(u16_at(b, 4)?);
    if !(2..=4).contains(b.first()?) || size < 8 || size > b.len() {
        return None;
    }
    let mut at = 8;
    for _ in 0..count {
        let len = usize::from(u16_at(b, at + 2)?);
        if len < 4 || at + len > size {
            return None;
        }
        at += len;
    }
    Some(&b[..size])
}

/// One ACE of an ACL: (type, flags, its bytes).
fn aces(acl: &[u8]) -> impl Iterator<Item = (u8, u8, &[u8])> {
    let count = u16_at(acl, 4).unwrap_or(0);
    let mut at = 8usize;
    (0..count).map_while(move |_| {
        let len = usize::from(u16_at(acl, at + 2)?);
        let ace = acl.get(at..at + len)?;
        at += len;
        Some((ace[0], ace[1], ace))
    })
}

/// The ACCESS_ALLOWED ACEs of an ACL that are for the object itself, not
/// only for what inherits them: (mask, SID) each.
pub fn allowed(acl: &[u8]) -> impl Iterator<Item = (u32, Sid)> + '_ {
    aces(acl).filter_map(|(kind, flags, ace)| {
        if kind != 0 || flags & INHERIT_ONLY_ACE != 0 {
            return None;
        }
        Some((u32_at(ace, 4)?, Sid::parse(ace.get(8..)?)?))
    })
}

/// An ACL from ACE bytes.
fn build_acl(revision: u8, ace_bytes: &[u8], count: usize) -> Result<Vec<u8>, NtStatus> {
    let size = 8 + ace_bytes.len();
    if size > usize::from(u16::MAX) {
        return Err(NtStatus::INVALID_ACL);
    }
    let mut b = Vec::new();
    b.try_reserve_exact(size).map_err(nomem)?;
    b.try_extend_from_slice(&[revision, 0]).map_err(nomem)?;
    b.try_extend_from_slice(&(size as u16).to_le_bytes()).map_err(nomem)?;
    b.try_extend_from_slice(&(count as u16).to_le_bytes()).map_err(nomem)?;
    b.try_extend_from_slice(&[0, 0]).map_err(nomem)?;
    b.try_extend_from_slice(ace_bytes).map_err(nomem)?;
    Ok(b)
}

/// Whether the ACE type has a mask and a SID right after its header
/// (ACCESS_ALLOWED, ACCESS_DENIED, SYSTEM_AUDIT, SYSTEM_ALARM,
/// SYSTEM_MANDATORY_LABEL...).
fn simple(kind: u8) -> bool {
    matches!(kind, 0..=3 | 0x11)
}

/// Generic rights in an ACE mask mapped to specific ones (others kept).
pub fn map_mask(mask: u32, mapping: &GenericMapping) -> u32 {
    let mut m = mask & !GENERIC_BITS;
    if mask & 0x8000_0000 != 0 {
        m |= mapping.read;
    }
    if mask & 0x4000_0000 != 0 {
        m |= mapping.write;
    }
    if mask & 0x2000_0000 != 0 {
        m |= mapping.execute;
    }
    if mask & 0x1000_0000 != 0 {
        m |= mapping.all;
    }
    m
}

/// Appends a simple ACE.
fn push_ace(out: &mut Vec<u8>, kind: u8, flags: u8, mask: u32, sid: &Sid) -> Result<(), NtStatus> {
    let len = 8 + sid.len();
    let mut s = [0u8; 68];
    sid.write(&mut s);
    out.try_extend_from_slice(&[kind, flags]).map_err(nomem)?;
    out.try_extend_from_slice(&(len as u16).to_le_bytes()).map_err(nomem)?;
    out.try_extend_from_slice(&mask.to_le_bytes()).map_err(nomem)?;
    out.try_extend_from_slice(&s[..sid.len()]).map_err(nomem)
}

/// An ACE copied with new flags (any type).
fn push_copy(out: &mut Vec<u8>, ace: &[u8], flags: u8) -> Result<(), NtStatus> {
    let at = out.len();
    out.try_extend_from_slice(ace).map_err(nomem)?;
    out[at + 1] = flags;
    Ok(())
}

/// The ACEs `parent_acl` passes to a new child (a container or not),
/// as ACE bytes and their count; `mark`: each is flagged INHERITED_ACE.
pub fn inherited_aces(
    parent_acl: &[u8],
    container: bool,
    owner: &Sid,
    group: &Sid,
    mapping: &GenericMapping,
    mark: bool,
) -> Result<(Vec<u8>, usize), NtStatus> {
    let (mut out, mut count) = (Vec::new(), 0);
    let marked = if mark { INHERITED_ACE } else { 0 };
    for (kind, flags, ace) in aces(parent_acl) {
        let oi = flags & OBJECT_INHERIT_ACE != 0;
        let ci = flags & CONTAINER_INHERIT_ACE != 0;
        let np = flags & NO_PROPAGATE_INHERIT_ACE != 0;
        let (effective, propagate) = if container { (ci, (oi || ci) && !np) } else { (oi, false) };
        if !effective && !propagate {
            continue;
        }
        let inheritable = flags & (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE);
        let audit = flags & (AUDIT_FLAGS | CRITICAL_ACE_FLAG);
        // The effective ACE: generic rights mapped, creator SIDs replaced.
        let (changed, mask, sid) = if simple(kind) && ace.len() >= 8 {
            let mask = u32_at(ace, 4).unwrap_or(0);
            let sid = Sid::parse(&ace[8..]);
            let replaced = match sid {
                Some(s) if s == CREATOR_OWNER => Some(*owner),
                Some(s) if s == CREATOR_GROUP => Some(*group),
                _ => None,
            };
            let mapped = map_mask(mask, mapping);
            (mapped != mask || replaced.is_some(), mapped, replaced.or(sid))
        } else {
            (false, 0, None)
        };
        if effective {
            match sid {
                Some(sid) if changed => {
                    push_ace(&mut out, kind, marked | audit, mask, &sid)?;
                    count += 1;
                    if propagate {
                        push_copy(&mut out, ace, inheritable | INHERIT_ONLY_ACE | marked | audit)?;
                        count += 1;
                    }
                }
                _ => {
                    let keep = if propagate { inheritable } else { 0 };
                    push_copy(&mut out, ace, keep | marked | audit)?;
                    count += 1;
                }
            }
        } else {
            push_copy(&mut out, ace, inheritable | INHERIT_ONLY_ACE | marked | audit)?;
            count += 1;
        }
    }
    Ok((out, count))
}

/// An ACL of `aces` (mask, SID, flags) as ACCESS_ALLOWED ACEs.
pub fn allow_acl(list: &[(u32, Sid, u8)]) -> Result<Vec<u8>, NtStatus> {
    let mut b = Vec::new();
    for (mask, sid, flags) in list {
        push_ace(&mut b, 0, *flags, *mask, sid)?;
    }
    build_acl(ACL_REVISION, &b, list.len())
}

/// The mandatory label policies (SYSTEM_MANDATORY_LABEL_NO_WRITE_UP,
/// _NO_READ_UP).
pub const LABEL_NO_WRITE_UP: u32 = NO_WRITE_UP;
pub const LABEL_NO_READ_UP: u32 = NO_READ_UP;

/// A SACL holding one SYSTEM_MANDATORY_LABEL_ACE: integrity level `level`
/// (the label's RID: 0x2000 Medium) with `policy`.
pub fn label_acl(level: u32, policy: u32) -> Result<Vec<u8>, NtStatus> {
    let mut b = Vec::new();
    push_ace(&mut b, MANDATORY_LABEL_ACE, 0, policy, &Sid::new(16, &[level]))?;
    build_acl(ACL_REVISION, &b, 1)
}

/// The descriptor of an object the system makes: Administrators its
/// owner, SYSTEM its group, `aces` (mask, SID, flags) its DACL and, if
/// given, a mandatory label of integrity level `label` with no-write-up.
pub fn of_system(aces: &[(u32, Sid, u8)], label: Option<u32>) -> Result<Descriptor, NtStatus> {
    let sacl = match label {
        Some(level) => Some(label_acl(level, NO_WRITE_UP)?),
        None => None,
    };
    Ok(Descriptor {
        control: SE_DACL_PRESENT | if sacl.is_some() { SE_SACL_PRESENT } else { 0 },
        owner: Some(Sid::new(5, &[32, 544])),
        group: Some(super::token::LOCAL_SYSTEM),
        dacl: Some(allow_acl(aces)?),
        sacl,
    })
}

/// The descriptor an object of a type that always has one (processes,
/// threads, tokens) gets when created without one, as documented for
/// CreateProcess, CreateThread and DuplicateTokenEx ("the ACLs in the
/// default security descriptor ... come from the primary or impersonation
/// token of the creator"): owner and group `token`'s, its default DACL
/// (generic rights mapped through `mapping`), and a mandatory label of
/// integrity `level` with `policy` (processes: no-write-up and
/// no-read-up, "Mandatory Integrity Control").
pub fn creator_default(
    token: &TokenData,
    mapping: &GenericMapping,
    level: u32,
    policy: u32,
) -> Result<Descriptor, NtStatus> {
    let mut d = assign(None, None, false, token, mapping, false)?;
    d.sacl = Some(label_acl(level, policy)?);
    d.control |= SE_SACL_PRESENT;
    Ok(d)
}

/// The descriptor of an object made in `parent` (a container or not)
/// by its own owner, with none given: what an object the boot (not a
/// program) puts in a directory or under a key has. Owner and group are
/// `parent`'s; the DACL is `parent`'s inheritable ACEs (CREATOR OWNER
/// and CREATOR GROUP become that owner and group), marked inherited when
/// `parent`'s DACL is auto-inherited, as `assign` makes them. A parent
/// with a NULL DACL passes it on; one with nothing to inherit gives
/// `fallback`'s ACEs (what a creator's default DACL would be).
pub fn inherit_from(
    parent: &Descriptor,
    container: bool,
    mapping: &GenericMapping,
    fallback: &[(u32, Sid, u8)],
) -> Result<Descriptor, NtStatus> {
    let owner = parent.owner.unwrap_or(super::token::LOCAL_SYSTEM);
    let group = parent.group.unwrap_or(owner);
    let auto = parent.control & SE_DACL_AUTO_INHERITED != 0;
    let mut control = SE_DACL_PRESENT;
    let dacl = match parent.dacl.as_deref() {
        None if parent.control & SE_DACL_PRESENT != 0 => None,
        acl => {
            let (aces, count) = match acl {
                Some(acl) => inherited_aces(acl, container, &owner, &group, mapping, auto)?,
                None => (Vec::new(), 0),
            };
            if count == 0 {
                Some(allow_acl(fallback)?)
            } else {
                if auto {
                    control |= SE_DACL_AUTO_INHERITED;
                }
                Some(build_acl(ACL_REVISION, &aces, count)?)
            }
        }
    };
    Ok(Descriptor { control, owner: Some(owner), group: Some(group), dacl, sacl: None })
}

/// `acl` with generic rights mapped to the object type's own, as an object
/// stores its list (Windows 11: events, sections, files, keys). An
/// inherit-only ACE keeps them: they are for what inherits it.
fn mapped_acl(acl: &[u8], mapping: &GenericMapping) -> Result<Vec<u8>, NtStatus> {
    let mut out = Vec::new();
    let mut count = 0;
    for (kind, flags, ace) in aces(acl) {
        let at = out.len();
        push_copy(&mut out, ace, flags)?;
        if simple(kind) && ace.len() >= 8 && flags & INHERIT_ONLY_ACE == 0 {
            let mask = map_mask(u32_at(ace, 4).unwrap_or(0), mapping);
            out[at + 4..at + 8].copy_from_slice(&mask.to_le_bytes());
        }
        count += 1;
    }
    build_acl(acl[0], &out, count)
}

/// The token's default DACL with generic rights mapped (what an object
/// created without a DACL or inheritable ACEs gets).
fn default_dacl(token: &TokenData, mapping: &GenericMapping) -> Result<Option<Vec<u8>>, NtStatus> {
    valid_acl(&token.default_dacl).map(|acl| mapped_acl(acl, mapping)).transpose()
}

/// Whether `owner` may be set by the holder of `token`: its user, or a
/// group with SE_GROUP_OWNER (or with SeRestorePrivilege enabled).
pub fn valid_owner(token: &TokenData, owner: &Sid) -> bool {
    const SE_GROUP_OWNER: u32 = 0x8;
    const SE_RESTORE: u64 = 18;
    *owner == token.user.sid
        || token.groups.iter().any(|g| g.sid == *owner && g.attributes & SE_GROUP_OWNER != 0)
        || token.privileges.iter().any(|p| p.luid == SE_RESTORE && p.attributes & 2 != 0)
}

/// The ACEs of `acl` that `keep` takes the kind of, back to back, and how
/// many.
fn chosen_aces(acl: &[u8], keep: impl Fn(u8) -> bool) -> Result<(Vec<u8>, usize), NtStatus> {
    let (mut out, mut count) = (Vec::new(), 0);
    for (_, _, ace) in aces(acl).filter(|a| keep(a.0)) {
        out.try_extend_from_slice(ace).map_err(nomem)?;
        count += 1;
    }
    Ok((out, count))
}

/// An object's integrity level and its label's policy: its SACL's label,
/// one that is not only for what inherits it, else Medium with
/// no-write-up.
pub fn label(d: &Descriptor) -> (u32, u32) {
    let label = d.sacl.as_deref().and_then(|sacl| {
        aces(sacl).find_map(|(kind, flags, ace)| {
            if kind != MANDATORY_LABEL_ACE || flags & INHERIT_ONLY_ACE != 0 {
                return None;
            }
            Some((ace_level(ace)?, u32_at(ace, 4).unwrap_or(NO_WRITE_UP)))
        })
    });
    label.unwrap_or((super::token::MEDIUM_LEVEL, NO_WRITE_UP))
}

/// The integrity level a SYSTEM_MANDATORY_LABEL_ACE names.
fn ace_level(ace: &[u8]) -> Option<u32> {
    super::token::label_level(&Sid::parse(ace.get(8..)?)?)
}

/// Whether the holder of `token` may give an object the label `ace`: not
/// one above its own level, unless it has SeRelabelPrivilege enabled.
fn may_label(token: &TokenData, ace: &[u8]) -> bool {
    ace_level(ace).is_some_and(|l| l <= token.integrity_level()) || enabled(token, SE_RELABEL)
}

/// The SACL of a new object whose descriptor gives one (`control`: that
/// descriptor's), and its control bits. A list of labels makes the first
/// the object's, whose inheritance flags only a container keeps; a list
/// with anything else in it, with nothing in it or a protected one is an
/// audit list, which takes SeSecurityPrivilege (Windows 11: "S:", "S:P(ML
/// ...)" and "S:(ML...)(AU...)" fail without it). Either is marked
/// auto-inherited.
fn given_sacl(
    given: Option<Vec<u8>>,
    control: u16,
    container: bool,
    token: &TokenData,
) -> Result<(Option<Vec<u8>>, u16), NtStatus> {
    let list = given.as_deref().unwrap_or(&[]);
    let label = aces(list).next().filter(|_| {
        control & SE_SACL_PROTECTED == 0 && aces(list).all(|a| a.0 == MANDATORY_LABEL_ACE)
    });
    let Some((_, flags, ace)) = label else {
        if !enabled(token, SE_SECURITY) {
            return Err(NtStatus::PRIVILEGE_NOT_HELD);
        }
        return Ok((given, control & SACL_BITS | SE_SACL_AUTO_INHERITED));
    };
    if !may_label(token, ace) {
        return Err(NtStatus::PRIVILEGE_NOT_HELD);
    }
    let mut b = Vec::new();
    push_copy(&mut b, ace, if container { flags & !INHERITED_ACE } else { 0 })?;
    let acl = build_acl(ACL_REVISION, &b, 1)?;
    Ok((Some(acl), SE_SACL_PRESENT | SE_SACL_AUTO_INHERITED))
}

/// The SACL of a new object whose descriptor gives none, and its control
/// bits: the label `parent`'s SACL passes on; else, made by a token below
/// Medium, one of that token's level, or its maker could not write it
/// again; else none, which counts as Medium.
fn unlabelled_sacl(
    parent: Option<&[u8]>,
    container: bool,
    token: &TokenData,
    owner: &Sid,
    group: &Sid,
    mapping: &GenericMapping,
) -> Result<(Option<Vec<u8>>, u16), NtStatus> {
    if let Some(parent) = parent {
        let (labels, n) = chosen_aces(parent, |kind| kind == MANDATORY_LABEL_ACE)?;
        let labels = build_acl(ACL_REVISION, &labels, n)?;
        let (passed, n) = inherited_aces(&labels, container, owner, group, mapping, true)?;
        if n > 0 {
            let acl = build_acl(ACL_REVISION, &passed, n)?;
            // One above its maker's level it may not give, passed on or not
            // (an untrusted container's program in its own Low folder).
            if !aces(&acl).all(|(_, _, ace)| may_label(token, ace)) {
                return Err(NtStatus::PRIVILEGE_NOT_HELD);
            }
            return Ok((Some(acl), SE_SACL_PRESENT | SE_SACL_AUTO_INHERITED));
        }
    }
    match token.integrity_level() {
        super::token::MEDIUM_LEVEL.. => Ok((None, 0)),
        level => Ok((Some(label_acl(level, NO_WRITE_UP)?), SE_SACL_PRESENT)),
    }
}

/// The descriptor a new object gets (see the module comment).
/// `auto_inherit`: the object type merges inherited ACEs after a given
/// DACL and marks inherited DACLs auto-inherited (files and keys).
pub fn assign(
    parent: Option<&Descriptor>,
    given: Option<Descriptor>,
    container: bool,
    token: &TokenData,
    mapping: &GenericMapping,
    auto_inherit: bool,
) -> Result<Descriptor, NtStatus> {
    let given = given.unwrap_or(Descriptor {
        control: 0,
        owner: None,
        group: None,
        dacl: None,
        sacl: None,
    });
    let (owner, owner_defaulted) = match given.owner {
        Some(o) => {
            if !valid_owner(token, &o) {
                return Err(NtStatus::INVALID_OWNER);
            }
            (o, given.control & SE_OWNER_DEFAULTED)
        }
        None => (token.owner, SE_OWNER_DEFAULTED),
    };
    let (group, group_defaulted) = match given.group {
        Some(g) => (g, given.control & SE_GROUP_DEFAULTED),
        None => (token.primary_group, SE_GROUP_DEFAULTED),
    };
    // Inherited ACEs are marked INHERITED_ACE, and the child's DACL
    // auto-inherited, only when the parent's DACL is auto-inherited
    // (Windows 11 25H2: a file in a directory made from
    // "D:P(A;OICI;FA;;;WD)" gets the ACE with flags 0). A given DACL that
    // is merged with them keeps the marks (not measured), as do the
    // object types without auto-inheritance.
    let parent_auto = parent.is_some_and(|p| p.control & SE_DACL_AUTO_INHERITED != 0);
    let merged = given.control & SE_DACL_PRESENT != 0;
    let mark = merged || !auto_inherit || parent_auto;
    let inherited = match parent.and_then(|p| p.dacl.as_deref()) {
        Some(acl) => inherited_aces(acl, container, &owner, &group, mapping, mark)?,
        None => (Vec::new(), 0),
    };
    let mut control = owner_defaulted | group_defaulted;
    let dacl = if given.control & SE_DACL_PRESENT != 0 {
        let protected = given.control & SE_DACL_PROTECTED != 0;
        // A given DACL's auto-inherited mark is kept: it decides whether
        // the object's own children get marked ACEs.
        let kept = SE_DACL_PROTECTED | SE_DACL_DEFAULTED | SE_DACL_AUTO_INHERITED;
        control |= SE_DACL_PRESENT | (given.control & kept);
        match given.dacl.map(|acl| mapped_acl(&acl, mapping)).transpose()? {
            Some(acl) if auto_inherit && !protected => {
                // The given (non-inherited) ACEs, then the inherited ones.
                let mut b = Vec::new();
                let mut count = 0;
                for (_, flags, ace) in aces(&acl) {
                    if flags & INHERITED_ACE == 0 {
                        b.try_extend_from_slice(ace).map_err(nomem)?;
                        count += 1;
                    }
                }
                b.try_extend_from_slice(&inherited.0).map_err(nomem)?;
                control |= SE_DACL_AUTO_INHERITED;
                Some(build_acl(acl[0], &b, count + inherited.1)?)
            }
            other => other,
        }
    } else if inherited.1 > 0 {
        control |= SE_DACL_PRESENT;
        if auto_inherit && parent_auto {
            control |= SE_DACL_AUTO_INHERITED;
        }
        Some(build_acl(ACL_REVISION, &inherited.0, inherited.1)?)
    } else {
        let acl = default_dacl(token, mapping)?;
        if acl.is_some() {
            control |= SE_DACL_PRESENT | SE_DACL_DEFAULTED;
        }
        acl
    };
    let (sacl, sacl_control) = if given.control & SE_SACL_PRESENT != 0 {
        given_sacl(given.sacl, given.control, container, token)?
    } else {
        let parent = parent.and_then(|p| p.sacl.as_deref());
        unlabelled_sacl(parent, container, token, &owner, &group, mapping)?
    };
    Ok(Descriptor {
        control: control | sacl_control,
        owner: Some(owner),
        group: Some(group),
        dacl,
        sacl,
    })
}

/// Adds the entries `parent` passes on to a child (a container or not) after
/// those of `d`'s DACL; whether there were any. A child everyone may do
/// anything to (no list) stays so.
pub fn add_inherited(
    d: &mut Descriptor,
    parent: &Descriptor,
    container: bool,
    mapping: &GenericMapping,
) -> Result<bool, NtStatus> {
    let (Some(theirs), Some(own)) = (&parent.dacl, &d.dacl) else { return Ok(false) };
    let nobody = Sid::new(0, &[0]);
    let (owner, group) = (d.owner.unwrap_or(nobody), d.group.unwrap_or(nobody));
    let (more, count) = inherited_aces(theirs, container, &owner, &group, mapping, false)?;
    if count == 0 {
        return Ok(false);
    }
    let mut all = Vec::new();
    let mut n = 0;
    for (_, _, ace) in aces(own) {
        all.try_extend_from_slice(ace).map_err(nomem)?;
        n += 1;
    }
    all.try_extend_from_slice(&more).map_err(nomem)?;
    d.dacl = Some(build_acl(own[0], &all, n + count)?);
    Ok(true)
}

/// NtSetSecurityObject's merge of `info`'s parts of `new` into `current`,
/// the descriptor of an object of `mapping`'s type.
pub fn set(
    current: &mut Descriptor,
    info: u32,
    new: Descriptor,
    token: &TokenData,
    mapping: &GenericMapping,
) -> Result<(), NtStatus> {
    if info & OWNER_SECURITY_INFORMATION != 0 {
        let owner = new.owner.ok_or(NtStatus::INVALID_OWNER)?;
        if !valid_owner(token, &owner) {
            return Err(NtStatus::INVALID_OWNER);
        }
        current.owner = Some(owner);
        current.control &= !SE_OWNER_DEFAULTED;
    }
    if info & GROUP_SECURITY_INFORMATION != 0 {
        current.group = Some(new.group.ok_or(NtStatus::INVALID_PRIMARY_GROUP)?);
        current.control &= !SE_GROUP_DEFAULTED;
    }
    if info & DACL_SECURITY_INFORMATION != 0 {
        current.control = (current.control & !DACL_BITS) | (new.control & DACL_BITS);
        current.dacl = match new.dacl {
            Some(acl) if new.control & SE_DACL_PRESENT != 0 => Some(mapped_acl(&acl, mapping)?),
            _ => None,
        };
        if info & PROTECTED_DACL_SECURITY_INFORMATION != 0 {
            current.control |= SE_DACL_PROTECTED;
        } else if info & UNPROTECTED_DACL_SECURITY_INFORMATION != 0 {
            current.control &= !SE_DACL_PROTECTED;
        }
    }
    let (audits, labels) =
        (info & SACL_SECURITY_INFORMATION != 0, info & LABEL_SECURITY_INFORMATION != 0);
    if audits || labels {
        // The SACL has two parts, set apart: what is asked for comes from
        // the new list, the rest stays.
        let asked = |kind| if kind == MANDATORY_LABEL_ACE { labels } else { audits };
        let given = if new.control & SE_SACL_PRESENT != 0 { new.sacl.as_deref() } else { None };
        let list = given.unwrap_or(&[]);
        let above =
            |(kind, _, ace)| kind == MANDATORY_LABEL_ACE && asked(kind) && !may_label(token, ace);
        if aces(list).any(above) {
            return Err(NtStatus::INVALID_LABEL);
        }
        let (mut b, n) = chosen_aces(list, asked)?;
        let (kept, m) = chosen_aces(current.sacl.as_deref().unwrap_or(&[]), |kind| !asked(kind))?;
        b.try_extend_from_slice(&kept).map_err(nomem)?;
        let bits = if audits {
            new.control & SACL_BITS | if m > 0 { SE_SACL_PRESENT } else { 0 }
        } else {
            SE_SACL_PRESENT | new.control & SE_SACL_PROTECTED
        };
        current.control = (current.control & !SACL_BITS) | bits;
        // Taking the label away leaves an empty list (Windows 11: "S:").
        let list = given.is_some() || labels || m > 0;
        current.sacl = if list { Some(build_acl(ACL_REVISION, &b, n + m)?) } else { None };
        if info & PROTECTED_SACL_SECURITY_INFORMATION != 0 {
            current.control |= SE_SACL_PROTECTED;
        } else if info & UNPROTECTED_SACL_SECURITY_INFORMATION != 0 {
            current.control &= !SE_SACL_PROTECTED;
        }
    }
    Ok(())
}

// --- Private objects' descriptors ----------------------------------------
//
// CreatePrivateObjectSecurityWithMultipleInheritance and
// SetPrivateObjectSecurityEx (advapi32, for resource managers that keep
// objects of their own: the offline registry library's keys), as their
// documentation describes them: the same inheritance rules as the
// kernel's objects, with the caller choosing them by the SEF_* flags
// rather than the object type.

pub const SEF_DACL_AUTO_INHERIT: u32 = 0x01;
pub const SEF_SACL_AUTO_INHERIT: u32 = 0x02;
pub const SEF_DEFAULT_DESCRIPTOR_FOR_OBJECT: u32 = 0x04;
pub const SEF_AVOID_PRIVILEGE_CHECK: u32 = 0x08;
pub const SEF_AVOID_OWNER_CHECK: u32 = 0x10;
pub const SEF_DEFAULT_OWNER_FROM_PARENT: u32 = 0x20;
pub const SEF_DEFAULT_GROUP_FROM_PARENT: u32 = 0x40;

/// Whether an ACE has a mappable element: generic rights, or CREATOR
/// OWNER / CREATOR GROUP as its SID.
fn mappable(kind: u8, ace: &[u8]) -> bool {
    if !simple(kind) || ace.len() < 8 {
        return false;
    }
    let generic = u32_at(ace, 4).unwrap_or(0) & GENERIC_BITS != 0;
    generic || Sid::parse(&ace[8..]).is_some_and(|s| s == CREATOR_OWNER || s == CREATOR_GROUP)
}

/// A caller's explicit ACEs (those not marked INHERITED_ACE when
/// `explicit_only`) as the new descriptor keeps them: an effective ACE
/// with a mappable element becomes the mapped ACE (CREATOR OWNER/GROUP
/// replaced) and, when it is inheritable and `container` and it
/// propagates, an inherit-only copy of the original; others as they are.
fn explicit_aces(
    acl: &[u8],
    explicit_only: bool,
    container: bool,
    owner: &Sid,
    group: &Sid,
    mapping: &GenericMapping,
) -> Result<(Vec<u8>, usize), NtStatus> {
    let (mut out, mut count) = (Vec::new(), 0);
    for (kind, flags, ace) in aces(acl) {
        if explicit_only && flags & INHERITED_ACE != 0 {
            continue;
        }
        if flags & INHERIT_ONLY_ACE != 0 || !mappable(kind, ace) {
            out.try_extend_from_slice(ace).map_err(nomem)?;
            count += 1;
            continue;
        }
        let mask = map_mask(u32_at(ace, 4).unwrap_or(0), mapping);
        let sid = match Sid::parse(&ace[8..]) {
            Some(s) if s == CREATOR_OWNER => *owner,
            Some(s) if s == CREATOR_GROUP => *group,
            Some(s) => s,
            None => return Err(NtStatus::INVALID_ACL),
        };
        let inheritable = flags & (OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE);
        push_ace(&mut out, kind, flags & AUDIT_FLAGS, mask, &sid)?;
        count += 1;
        if container && inheritable != 0 && flags & NO_PROPAGATE_INHERIT_ACE == 0 {
            push_copy(&mut out, ace, flags | INHERIT_ONLY_ACE)?;
            count += 1;
        }
    }
    Ok((out, count))
}

/// The ACEs of `acl` marked INHERITED_ACE.
fn inherited_only(acl: &[u8]) -> Result<(Vec<u8>, usize), NtStatus> {
    let (mut out, mut count) = (Vec::new(), 0);
    for (_, flags, ace) in aces(acl) {
        if flags & INHERITED_ACE != 0 {
            out.try_extend_from_slice(ace).map_err(nomem)?;
            count += 1;
        }
    }
    Ok((out, count))
}

/// An ACL of two runs of ACE bytes (explicit first: the canonical order).
fn join_acl(
    revision: u8,
    first: (Vec<u8>, usize),
    second: (Vec<u8>, usize),
) -> Result<Vec<u8>, NtStatus> {
    let (mut b, n) = first;
    b.try_extend_from_slice(&second.0).map_err(nomem)?;
    build_acl(revision, &b, n + second.1)
}

/// Which ACL a rule works on: its control bits and the descriptor's.
#[derive(Clone, Copy)]
struct AclKind {
    present: u16,
    defaulted: u16,
    protected: u16,
    auto_inherited: u16,
    bits: u16,
}

const DACL_KIND: AclKind = AclKind {
    present: SE_DACL_PRESENT,
    defaulted: SE_DACL_DEFAULTED,
    protected: SE_DACL_PROTECTED,
    auto_inherited: SE_DACL_AUTO_INHERITED,
    bits: DACL_BITS,
};
const SACL_KIND: AclKind = AclKind {
    present: SE_SACL_PRESENT,
    defaulted: SE_SACL_DEFAULTED,
    protected: SE_SACL_PROTECTED,
    auto_inherited: SE_SACL_AUTO_INHERITED,
    bits: SACL_BITS,
};

/// A new private object's DACL or SACL and its control bits: with
/// automatic inheritance, the creator's explicit ACEs (unless protected:
/// its ACL as given) then the parent's inheritable ones, marked
/// INHERITED_ACE, and the auto-inherited bit; without, the creator's ACL,
/// else the parent's inheritable ACEs; else `default` (the token's
/// default DACL for a DACL).
#[allow(clippy::too_many_arguments)]
fn private_acl(
    kind: AclKind,
    parent: Option<&[u8]>,
    creator: Option<(u16, Option<Vec<u8>>)>,
    auto: bool,
    container: bool,
    owner: &Sid,
    group: &Sid,
    mapping: &GenericMapping,
    default: impl FnOnce() -> Result<Option<Vec<u8>>, NtStatus>,
) -> Result<(u16, Option<Vec<u8>>), NtStatus> {
    let inherited = match parent {
        Some(acl) => inherited_aces(acl, container, owner, group, mapping, true)?,
        None => (Vec::new(), 0),
    };
    let auto_bit = if auto { kind.auto_inherited } else { 0 };
    match creator {
        Some((control, acl)) => {
            let protected = control & kind.protected;
            let Some(acl) = acl else {
                // A NULL ACL: no ACEs to inherit or map.
                return Ok((kind.present | protected | auto_bit, None));
            };
            let merge = auto && protected == 0;
            let explicit = explicit_aces(&acl, merge, container, owner, group, mapping)?;
            let acl = if merge {
                join_acl(acl[0], explicit, inherited)?
            } else {
                build_acl(acl[0], &explicit.0, explicit.1)?
            };
            let kept = control & (kind.defaulted | kind.protected | kind.auto_inherited);
            Ok((kind.present | kept | auto_bit, Some(acl)))
        }
        None if inherited.1 > 0 => {
            Ok((kind.present | auto_bit, Some(build_acl(ACL_REVISION, &inherited.0, inherited.1)?)))
        }
        None => match default()? {
            Some(acl) => Ok((kind.present | kind.defaulted, Some(acl))),
            None => Ok((0, None)),
        },
    }
}

/// Whether `token` may name `owner`, as the owner checks need (no token:
/// STATUS_NO_TOKEN; not its user or an owner group: STATUS_INVALID_OWNER).
fn check_owner(token: Option<&TokenData>, owner: &Sid) -> Result<(), NtStatus> {
    let token = token.ok_or(NtStatus::NO_TOKEN)?;
    if valid_owner(token, owner) { Ok(()) } else { Err(NtStatus::INVALID_OWNER) }
}

/// Whether `token` has SeSecurityPrivilege enabled, as setting a SACL
/// needs (STATUS_NO_TOKEN, STATUS_PRIVILEGE_NOT_HELD).
fn check_security_privilege(token: Option<&TokenData>) -> Result<(), NtStatus> {
    let token = token.ok_or(NtStatus::NO_TOKEN)?;
    if enabled(token, SE_SECURITY) { Ok(()) } else { Err(NtStatus::PRIVILEGE_NOT_HELD) }
}

/// CreatePrivateObjectSecurityWithMultipleInheritance's descriptor for a
/// new object under `parent` from `creator`'s, by the SEF_* `flags`
/// (`token`: the client's, None when the caller passed none).
pub fn new_private(
    parent: Option<&Descriptor>,
    creator: Option<Descriptor>,
    container: bool,
    flags: u32,
    token: Option<&TokenData>,
    mapping: &GenericMapping,
) -> Result<Descriptor, NtStatus> {
    let from_parent = |pick: fn(&Descriptor) -> Option<Sid>| parent.and_then(pick);
    let (owner, owner_defaulted) = match creator.as_ref().and_then(|c| c.owner) {
        Some(o) => (o, creator.as_ref().map_or(0, |c| c.control & SE_OWNER_DEFAULTED)),
        None => {
            match from_parent(|p| p.owner).filter(|_| flags & SEF_DEFAULT_OWNER_FROM_PARENT != 0) {
                Some(o) => (o, SE_OWNER_DEFAULTED),
                None => (token.ok_or(NtStatus::NO_TOKEN)?.owner, SE_OWNER_DEFAULTED),
            }
        }
    };
    let (group, group_defaulted) = match creator.as_ref().and_then(|c| c.group) {
        Some(g) => (g, creator.as_ref().map_or(0, |c| c.control & SE_GROUP_DEFAULTED)),
        None => {
            match from_parent(|p| p.group).filter(|_| flags & SEF_DEFAULT_GROUP_FROM_PARENT != 0) {
                Some(g) => (g, SE_GROUP_DEFAULTED),
                None => (token.ok_or(NtStatus::NO_TOKEN)?.primary_group, SE_GROUP_DEFAULTED),
            }
        }
    };
    if flags & SEF_AVOID_OWNER_CHECK == 0 {
        check_owner(token, &owner)?;
    }
    let (creator_control, creator_dacl, creator_sacl) = match creator {
        Some(c) => (c.control, c.dacl, c.sacl),
        None => (0, None, None),
    };
    let given = |kind: AclKind, acl: Option<Vec<u8>>| {
        (creator_control & kind.present != 0).then_some((creator_control, acl))
    };
    let creator_sacl = given(SACL_KIND, creator_sacl);
    if creator_sacl.is_some() && flags & SEF_AVOID_PRIVILEGE_CHECK == 0 {
        check_security_privilege(token)?;
    }
    let (dacl_control, dacl) = private_acl(
        DACL_KIND,
        parent.and_then(|p| p.dacl.as_deref()),
        given(DACL_KIND, creator_dacl),
        flags & SEF_DACL_AUTO_INHERIT != 0,
        container,
        &owner,
        &group,
        mapping,
        || match token {
            Some(t) => default_dacl(t, mapping),
            None => Ok(None),
        },
    )?;
    let (sacl_control, sacl) = private_acl(
        SACL_KIND,
        parent.and_then(|p| p.sacl.as_deref()),
        creator_sacl,
        flags & SEF_SACL_AUTO_INHERIT != 0,
        container,
        &owner,
        &group,
        mapping,
        || Ok(None),
    )?;
    Ok(Descriptor {
        control: owner_defaulted | group_defaulted | dacl_control | sacl_control,
        owner: Some(owner),
        group: Some(group),
        dacl,
        sacl,
    })
}

/// SetPrivateObjectSecurityEx's ACL of `kind`: the modification's, and
/// with automatic inheritance (neither descriptor protected) its explicit
/// ACEs then the current descriptor's inherited ones; a protected
/// modification's ACEs lose INHERITED_ACE.
fn set_private_acl(
    kind: AclKind,
    current: (u16, Option<Vec<u8>>),
    new: (u16, Option<Vec<u8>>),
    auto: bool,
    owner: &Sid,
    group: &Sid,
    mapping: &GenericMapping,
) -> Result<(u16, Option<Vec<u8>>), NtStatus> {
    let (control, acl) = new;
    let present = control & kind.present;
    let protected = control & kind.protected;
    let Some(acl) = acl.filter(|_| present != 0) else {
        return Ok((present | protected, None));
    };
    if !auto {
        let explicit = explicit_aces(&acl, false, true, owner, group, mapping)?;
        let kept = control & (kind.bits & !kind.present);
        return Ok((kind.present | kept, Some(build_acl(acl[0], &explicit.0, explicit.1)?)));
    }
    if protected != 0 {
        let (mut b, n) = explicit_aces(&acl, false, true, owner, group, mapping)?;
        let mut at = 0;
        for _ in 0..n {
            b[at + 1] &= !INHERITED_ACE;
            at += usize::from(u16_at(&b, at + 2).unwrap_or(4));
        }
        let acl = build_acl(acl[0], &b, n)?;
        return Ok((kind.present | kind.protected | kind.auto_inherited, Some(acl)));
    }
    if current.0 & kind.protected != 0 {
        let explicit = explicit_aces(&acl, false, true, owner, group, mapping)?;
        let acl = build_acl(acl[0], &explicit.0, explicit.1)?;
        return Ok((kind.present | kind.auto_inherited, Some(acl)));
    }
    let explicit = explicit_aces(&acl, true, true, owner, group, mapping)?;
    let inherited = match current.1.as_deref() {
        Some(c) => inherited_only(c)?,
        None => (Vec::new(), 0),
    };
    Ok((kind.present | kind.auto_inherited, Some(join_acl(acl[0], explicit, inherited)?)))
}

/// SetPrivateObjectSecurityEx's merge of `info`'s parts of `new` into
/// the private object's `current` descriptor, by the SEF_* `flags`
/// (SEF_AVOID_PRIVILEGE_CHECK skips the owner check, as documented).
pub fn set_private(
    current: Descriptor,
    info: u32,
    new: Descriptor,
    flags: u32,
    token: Option<&TokenData>,
    mapping: &GenericMapping,
) -> Result<Descriptor, NtStatus> {
    let mut d = current;
    if info & OWNER_SECURITY_INFORMATION != 0 {
        let owner = new.owner.ok_or(NtStatus::INVALID_OWNER)?;
        if flags & SEF_AVOID_PRIVILEGE_CHECK == 0 {
            check_owner(token, &owner)?;
        }
        d.owner = Some(owner);
        d.control = (d.control & !SE_OWNER_DEFAULTED) | (new.control & SE_OWNER_DEFAULTED);
    }
    if info & GROUP_SECURITY_INFORMATION != 0 {
        d.group = Some(new.group.ok_or(NtStatus::INVALID_PRIMARY_GROUP)?);
        d.control = (d.control & !SE_GROUP_DEFAULTED) | (new.control & SE_GROUP_DEFAULTED);
    }
    let owner = d.owner.ok_or(NtStatus::INVALID_OWNER)?;
    let group = d.group.ok_or(NtStatus::INVALID_PRIMARY_GROUP)?;
    if info & DACL_SECURITY_INFORMATION != 0 {
        let (control, acl) = set_private_acl(
            DACL_KIND,
            (d.control, d.dacl.take()),
            (new.control, new.dacl),
            flags & SEF_DACL_AUTO_INHERIT != 0,
            &owner,
            &group,
            mapping,
        )?;
        d.control = (d.control & !DACL_BITS) | control;
        d.dacl = acl;
    }
    if info & SACL_SECURITY_INFORMATION != 0 {
        let (control, acl) = set_private_acl(
            SACL_KIND,
            (d.control, d.sacl.take()),
            (new.control, new.sacl),
            flags & SEF_SACL_AUTO_INHERIT != 0,
            &owner,
            &group,
            mapping,
        )?;
        d.control = (d.control & !SACL_BITS) | control;
        d.sacl = acl;
    }
    Ok(d)
}

impl Descriptor {
    /// The self-relative form with the parts `info` asks for (all:
    /// u32::MAX): header, owner, group, SACL (its audit ACEs, its labels or
    /// both), DACL.
    pub fn to_bytes(&self, info: u32) -> Result<Vec<u8>, NtStatus> {
        let mut b = Vec::new();
        b.try_extend_from_slice(&[0u8; 20]).map_err(nomem)?;
        b[0] = 1;
        let mut control = SE_SELF_RELATIVE;
        let sid_part = |b: &mut Vec<u8>, sid: &Option<Sid>, field: usize| -> Result<(), NtStatus> {
            if let Some(sid) = sid {
                let at = b.len() as u32;
                let mut s = [0u8; 68];
                sid.write(&mut s);
                b.try_extend_from_slice(&s[..sid.len()]).map_err(nomem)?;
                b[field..field + 4].copy_from_slice(&at.to_le_bytes());
            }
            Ok(())
        };
        if info & OWNER_SECURITY_INFORMATION != 0 {
            sid_part(&mut b, &self.owner, 4)?;
            control |= self.control & SE_OWNER_DEFAULTED;
        }
        if info & GROUP_SECURITY_INFORMATION != 0 {
            sid_part(&mut b, &self.group, 8)?;
            control |= self.control & SE_GROUP_DEFAULTED;
        }
        let acl_part =
            |b: &mut Vec<u8>, acl: &Option<Vec<u8>>, field: usize| -> Result<(), NtStatus> {
                if let Some(acl) = acl {
                    let at = b.len() as u32;
                    b.try_extend_from_slice(acl).map_err(nomem)?;
                    b[field..field + 4].copy_from_slice(&at.to_le_bytes());
                }
                Ok(())
            };
        let (audits, labels) =
            (info & SACL_SECURITY_INFORMATION != 0, info & LABEL_SECURITY_INFORMATION != 0);
        if audits && labels {
            acl_part(&mut b, &self.sacl, 12)?;
        } else if (audits || labels)
            && let Some(sacl) = &self.sacl
        {
            let (part, n) = chosen_aces(sacl, |kind| (kind == MANDATORY_LABEL_ACE) == labels)?;
            acl_part(&mut b, &Some(build_acl(ACL_REVISION, &part, n)?), 12)?;
        }
        if audits || labels {
            control |= self.control & SACL_BITS;
        }
        if info & DACL_SECURITY_INFORMATION != 0 {
            acl_part(&mut b, &self.dacl, 16)?;
            control |= self.control & DACL_BITS;
        }
        b[2..4].copy_from_slice(&control.to_le_bytes());
        Ok(b)
    }

    /// A self-relative descriptor's parts (as stored).
    pub fn parse(b: &[u8]) -> Result<Descriptor, NtStatus> {
        let bad = NtStatus::INVALID_SECURITY_DESCR;
        let control = u16_at(b, 2).ok_or(bad)?;
        if b.first() != Some(&1) || control & SE_SELF_RELATIVE == 0 {
            return Err(bad);
        }
        let offset = |field: usize| u32_at(b, field).map(|o| o as usize).ok_or(bad);
        let sid = |field: usize| -> Result<Option<Sid>, NtStatus> {
            match offset(field)? {
                0 => Ok(None),
                o => Ok(Some(b.get(o..).and_then(Sid::parse).ok_or(bad)?)),
            }
        };
        let acl = |field: usize, present: bool| -> Result<Option<Vec<u8>>, NtStatus> {
            match offset(field)? {
                0 => Ok(None),
                _ if !present => Ok(None),
                o => Ok(Some(copy(b.get(o..).and_then(valid_acl).ok_or(NtStatus::INVALID_ACL)?)?)),
            }
        };
        Ok(Descriptor {
            control: control & !SE_SELF_RELATIVE,
            owner: sid(4)?,
            group: sid(8)?,
            sacl: acl(12, control & SE_SACL_PRESENT != 0)?,
            dacl: acl(16, control & SE_DACL_PRESENT != 0)?,
        })
    }

    /// A caller's descriptor (absolute or self-relative) at `ptr`, read
    /// with `read(address, buffer)` from its memory.
    pub fn capture(
        ptr: u64,
        read: impl Fn(u64, &mut [u8]) -> Result<(), NtStatus>,
    ) -> Result<Descriptor, NtStatus> {
        let bad = NtStatus::INVALID_SECURITY_DESCR;
        let mut head = [0u8; 40];
        read(ptr, &mut head[..20])?;
        let control = u16::from_le_bytes([head[2], head[3]]);
        if head[0] != 1 {
            return Err(NtStatus::UNKNOWN_REVISION);
        }
        // The addresses of the owner, group, SACL and DACL (0: none).
        let addresses: [u64; 4] = if control & SE_SELF_RELATIVE != 0 {
            let o = |f: usize| {
                let v = u32::from_le_bytes([head[f], head[f + 1], head[f + 2], head[f + 3]]);
                if v == 0 { 0 } else { ptr + u64::from(v) }
            };
            [o(4), o(8), o(12), o(16)]
        } else {
            read(ptr + 20, &mut head[20..40])?;
            let p = |f: usize| u64::from_le_bytes(head[f..f + 8].try_into().unwrap_or([0; 8]));
            [p(8), p(16), p(24), p(32)]
        };
        let sid = |at: u64| -> Result<Option<Sid>, NtStatus> {
            if at == 0 {
                return Ok(None);
            }
            let mut s = [0u8; 68];
            read(at, &mut s[..8])?;
            let n = 8 + 4 * usize::from(s[1].min(15));
            read(at + 8, &mut s[8..n])?;
            Ok(Some(Sid::parse(&s[..n]).ok_or(NtStatus::INVALID_SID)?))
        };
        let acl = |at: u64, present: bool| -> Result<Option<Vec<u8>>, NtStatus> {
            if at == 0 || !present {
                return Ok(None);
            }
            let mut h = [0u8; 8];
            read(at, &mut h)?;
            let size = usize::from(u16::from_le_bytes([h[2], h[3]]));
            if size < 8 {
                return Err(NtStatus::INVALID_ACL);
            }
            let mut v = Vec::new();
            v.try_reserve_exact(size).map_err(nomem)?;
            v.resize(size, 0u8);
            read(at, &mut v)?;
            if valid_acl(&v).is_none() {
                return Err(NtStatus::INVALID_ACL);
            }
            Ok(Some(v))
        };
        let _ = bad;
        Ok(Descriptor {
            control: control & !SE_SELF_RELATIVE,
            owner: sid(addresses[0])?,
            group: sid(addresses[1])?,
            sacl: acl(addresses[2], control & SE_SACL_PRESENT != 0)?,
            dacl: acl(addresses[3], control & SE_DACL_PRESENT != 0)?,
        })
    }
}

/// OWNER RIGHTS (S-1-3-4): an ACE for it replaces the owner's implicit
/// READ_CONTROL | WRITE_DAC.
const OWNER_RIGHTS: Sid = Sid::new(3, &[4]);

const READ_CONTROL: u32 = 0x0002_0000;
const WRITE_DAC: u32 = 0x0004_0000;
const WRITE_OWNER: u32 = 0x0008_0000;
const DELETE: u32 = 0x0001_0000;
pub const ACCESS_SYSTEM_SECURITY: u32 = 0x0100_0000;
pub const MAXIMUM_ALLOWED: u32 = 0x0200_0000;

// Privilege LUIDs.
const SE_SECURITY: u64 = 8;
/// SeRelabelPrivilege's.
const SE_RELABEL: u64 = 32;
const SE_TAKE_OWNERSHIP: u64 = 9;
const SE_BACKUP: u64 = 17;
const SE_RESTORE: u64 = 18;

/// The privileges behind `Granted::by_privilege` without a backup intent.
pub fn privileges_for(access: u32) -> [Option<u64>; 2] {
    [
        (access & ACCESS_SYSTEM_SECURITY != 0).then_some(SE_SECURITY),
        (access & WRITE_OWNER != 0).then_some(SE_TAKE_OWNERSHIP),
    ]
}

fn enabled(token: &TokenData, luid: u64) -> bool {
    token.privileges.iter().any(|p| p.luid == luid && p.attributes & 2 != 0)
}

/// Whose SIDs a pass of the access check matches: the token's user and
/// groups, or (for a restricted token's second pass) its restricting SIDs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pass {
    Normal,
    Restricted,
}

/// Whether an ACE for `sid` applies in `pass`: allowing ACEs to the user
/// and enabled groups, denying ones also to deny-only groups.
fn matches(token: &TokenData, pass: Pass, sid: &Sid, deny: bool) -> bool {
    match pass {
        Pass::Restricted => token.restricted.iter().any(|g| g.sid == *sid),
        Pass::Normal => {
            let usable = |attributes: u32| {
                (attributes & super::token::SE_GROUP_ENABLED != 0
                    && attributes & super::token::SE_GROUP_USE_FOR_DENY_ONLY == 0)
                    || (deny && attributes & super::token::SE_GROUP_USE_FOR_DENY_ONLY != 0)
            };
            let user = token.user.sid == *sid
                && (token.user.attributes & super::token::SE_GROUP_USE_FOR_DENY_ONLY == 0 || deny);
            user || token.groups.iter().any(|g| g.sid == *sid && usable(g.attributes))
        }
    }
}

/// One pass over the DACL: the rights it grants (wanting `wanted`,
/// everything for MAXIMUM_ALLOWED), with the owner's implicit rights;
/// `entries` maps the generic rights its entries hold.
fn evaluate(
    d: &Descriptor,
    token: &TokenData,
    pass: Pass,
    wanted: u32,
    maximum: bool,
    mapping: &GenericMapping,
    entries: &GenericMapping,
) -> u32 {
    let Some(acl) = d.dacl.as_deref().filter(|_| d.control & SE_DACL_PRESENT != 0) else {
        // No DACL, or a NULL one: everything.
        return mapping.all | wanted;
    };
    let owner = d.owner.is_some_and(|o| matches(token, pass, &o, false));
    let has_owner_rights = aces(acl).any(|(kind, flags, ace)| {
        simple(kind)
            && flags & INHERIT_ONLY_ACE == 0
            && ace.len() >= 8
            && Sid::parse(&ace[8..]) == Some(OWNER_RIGHTS)
    });
    let mut granted = if owner && !has_owner_rights { READ_CONTROL | WRITE_DAC } else { 0 };
    let mut denied = 0u32;
    for (kind, flags, ace) in aces(acl) {
        if flags & INHERIT_ONLY_ACE != 0 || !matches!(kind, 0 | 1) || ace.len() < 8 {
            continue;
        }
        let Some(sid) = Sid::parse(&ace[8..]) else { continue };
        let deny = kind == 1;
        let applies = if sid == OWNER_RIGHTS { owner } else { matches(token, pass, &sid, deny) };
        if !applies {
            continue;
        }
        let mask = map_mask(u32_at(ace, 4).unwrap_or(0), entries);
        if deny {
            denied |= mask & !granted;
        } else {
            granted |= mask & !denied;
        }
        if !maximum && granted & wanted == wanted {
            break;
        }
    }
    granted
}

/// What the DACL grants an app container's program as such: the rights it
/// allows the package, every package or a capability of the token's.
/// Nothing denies them, being the owner gives none, and a descriptor
/// without a list, which is everyone's, is not a container's.
fn granted_to_container(d: &Descriptor, container: &Container, mapping: &GenericMapping) -> u32 {
    allowed(own_dacl(d))
        .filter(|(_, sid)| container.is(sid))
        .fold(0, |granted, (mask, _)| granted | map_mask(mask, mapping))
}

/// Whether the DACL lets a package in, with whatever little. What does is
/// kept from ordinary programs below Medium: the user's sandboxes are kept
/// apart, whatever kind they are.
fn is_for_a_package(d: &Descriptor) -> bool {
    allowed(own_dacl(d)).any(|(_, sid)| names_a_package(&sid))
}

/// The DACL, empty if there is none.
fn own_dacl(d: &Descriptor) -> &[u8] {
    d.dacl.as_deref().filter(|_| d.control & SE_DACL_PRESENT != 0).unwrap_or(&[])
}

/// SYSTEM_MANDATORY_LABEL_ACE_TYPE and its policy bits.
const MANDATORY_LABEL_ACE: u8 = 0x11;
pub const NO_WRITE_UP: u32 = 1;
const NO_READ_UP: u32 = 2;
const NO_EXECUTE_UP: u32 = 4;

/// The rights the mandatory label leaves `token`: all at or above the
/// object's level (`label`); below it only what the mapping reads and
/// executes with, as far as the label's policy lets it, never anything
/// else (whatever the policy says of writing). An app container counts as
/// Medium at least, for what it is granted is said by packages.
fn mandatory_allowed(d: &Descriptor, token: &TokenData, mapping: &GenericMapping) -> u32 {
    use super::object::SYNCHRONIZE;
    let (level, policy) = label(d);
    let least = if token.container.is_some() { super::token::MEDIUM_LEVEL } else { 0 };
    if token.integrity_level().max(least) >= level {
        return u32::MAX;
    }
    let mut allowed = 0;
    if policy & NO_EXECUTE_UP == 0 {
        allowed |= mapping.execute | SYNCHRONIZE;
    }
    let reading = mapping.read | READ_CONTROL;
    if policy & NO_READ_UP == 0 { allowed | reading } else { allowed & !(reading & !SYNCHRONIZE) }
}

/// Generic rights in a list's entries left as they are.
const AS_WRITTEN: GenericMapping = GenericMapping {
    read: 0x8000_0000,
    write: 0x4000_0000,
    execute: 0x2000_0000,
    all: 0x1000_0000,
};

/// What `access_check` granted, and which of it only a privilege did.
pub struct Granted {
    pub access: u32,
    pub by_privilege: u32,
}

/// The access check of a program's own descriptor (NtAccessCheck), whose
/// entries' generic rights stay generic: Windows maps those when a
/// descriptor is given to an object, not when it is asked, so an entry
/// with GENERIC_ALL alone does not grant reading.
pub fn check_as_written(
    d: &Descriptor,
    token: &TokenData,
    desired: u32,
    mapping: &GenericMapping,
) -> Result<Granted, NtStatus> {
    check(d, token, desired, mapping, &AS_WRITTEN, false)
}

/// The access check of an object's own descriptor (`check`), its entries'
/// generic rights mapped as the object's kind says.
pub fn access_check(
    d: &Descriptor,
    token: &TokenData,
    desired: u32,
    mapping: &GenericMapping,
    backup: bool,
) -> Result<u32, NtStatus> {
    check(d, token, desired, mapping, mapping, backup).map(|g| g.access)
}

/// AccessCheck (as documented): the rights `desired` (generic rights
/// mapped through `mapping`; MAXIMUM_ALLOWED: all that can be granted)
/// that the descriptor grants `token`. ACCESS_SYSTEM_SECURITY needs
/// SeSecurityPrivilege; with `backup` (a backup-intent open) SeBackup
/// grants reading and SeRestore writing; SeTakeOwnership grants
/// WRITE_OWNER; the owner gets READ_CONTROL and WRITE_DAC (unless an
/// OWNER RIGHTS ACE says otherwise); deny ACEs before an allowing one win;
/// a restricted token must also be granted by its restricting SIDs, and an
/// app container's as a container (`granted_to_container`).
fn check(
    d: &Descriptor,
    token: &TokenData,
    desired: u32,
    mapping: &GenericMapping,
    entries: &GenericMapping,
    backup: bool,
) -> Result<Granted, NtStatus> {
    let maximum = desired & MAXIMUM_ALLOWED != 0;
    let mut wanted = map_mask(desired & !MAXIMUM_ALLOWED, mapping);
    let mut privileged = 0;
    if wanted & ACCESS_SYSTEM_SECURITY != 0 {
        if !enabled(token, SE_SECURITY) {
            return Err(NtStatus::PRIVILEGE_NOT_HELD);
        }
        privileged |= ACCESS_SYSTEM_SECURITY;
        wanted &= !ACCESS_SYSTEM_SECURITY;
    }
    if backup && enabled(token, SE_BACKUP) {
        privileged |= mapping.read | mapping.execute;
    }
    if backup && enabled(token, SE_RESTORE) {
        privileged |= mapping.write | WRITE_DAC | WRITE_OWNER | DELETE;
    }
    if (wanted & WRITE_OWNER != 0 || maximum) && enabled(token, SE_TAKE_OWNERSHIP) {
        privileged |= WRITE_OWNER;
    }
    // The mandatory label: a token below the object's level may at most
    // read and execute it.
    let allowed = mandatory_allowed(d, token, mapping);
    if wanted & !allowed != 0 {
        return Err(NtStatus::ACCESS_DENIED);
    }
    let remaining = wanted & !privileged;
    let mut granted =
        evaluate(d, token, Pass::Normal, remaining, maximum, mapping, entries) & allowed;
    if !token.restricted.is_empty() {
        granted &= evaluate(d, token, Pass::Restricted, remaining, maximum, mapping, entries);
    }
    match &token.container {
        Some(container) => granted &= granted_to_container(d, container, entries),
        None if token.integrity_level() < super::token::MEDIUM_LEVEL && is_for_a_package(d) => {
            granted = 0;
        }
        None => {}
    }
    let known = mapping.all | entries.read | entries.write | entries.execute | entries.all;
    let total = (granted | privileged) & (known | ACCESS_SYSTEM_SECURITY);
    if total & wanted != wanted || (maximum && total == 0 && wanted == 0) {
        return Err(NtStatus::ACCESS_DENIED);
    }
    let access = if maximum {
        total | wanted
    } else {
        wanted | privileged & (desired & ACCESS_SYSTEM_SECURITY)
    };
    Ok(Granted { access, by_privilege: access & privileged & !granted })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nt::token::{Token, TokenData, USER};

    const FILE_MAPPING: GenericMapping = GenericMapping {
        read: 0x0012_0089,
        write: 0x0012_0116,
        execute: 0x0012_00a0,
        all: 0x001f_01ff,
    };
    const EVERYONE: Sid = Sid::new(1, &[0]);
    const SYSTEM: Sid = Sid::new(5, &[18]);

    fn ace_list(acl: &[u8]) -> Vec<(u8, u8, u32, Sid)> {
        aces(acl)
            .map(|(k, f, a)| (k, f, u32_at(a, 4).unwrap(), Sid::parse(&a[8..]).unwrap()))
            .collect()
    }

    fn parent(list: &[(u32, Sid, u8)]) -> Descriptor {
        Descriptor {
            control: SE_DACL_PRESENT | SE_DACL_PROTECTED | SE_DACL_AUTO_INHERITED,
            owner: Some(USER),
            group: Some(USER),
            dacl: Some(allow_acl(list).unwrap()),
            sacl: None,
        }
    }

    const KEY_MAPPING: GenericMapping = GenericMapping {
        read: 0x0002_0019,
        write: 0x0002_0006,
        execute: 0x0002_0019,
        all: 0x000f_003f,
    };
    const CI: u8 = CONTAINER_INHERIT_ACE;

    #[test]
    fn private_object_inherits_with_auto_inheritance() {
        let token = TokenData::boot_user().unwrap();
        // A key's parent: everyone reads (inheritable), SYSTEM all
        // (inheritable, generic), the owner of each child all.
        let p = parent(&[
            (0x0002_0019, EVERYONE, CI),
            (0x1000_0000, SYSTEM, CI),
            (0x1000_0000, CREATOR_OWNER, CI | INHERIT_ONLY_ACE),
            (0x000f_003f, USER, 0),
        ]);
        let flags = SEF_DACL_AUTO_INHERIT | SEF_SACL_AUTO_INHERIT;
        let d = new_private(Some(&p), None, true, flags, Some(&token), &KEY_MAPPING).unwrap();
        assert_eq!(d.owner, Some(token.owner));
        assert_eq!(
            d.control,
            SE_DACL_PRESENT | SE_DACL_AUTO_INHERITED | SE_OWNER_DEFAULTED | SE_GROUP_DEFAULTED
        );
        let i = INHERITED_ACE;
        assert_eq!(
            ace_list(d.dacl.as_ref().unwrap()),
            [
                (0, CI | i, 0x0002_0019, EVERYONE),
                // Mapped effective ACE, then the inherit-only original.
                (0, i, 0x000f_003f, SYSTEM),
                (0, CI | INHERIT_ONLY_ACE | i, 0x1000_0000, SYSTEM),
                (0, i, 0x000f_003f, token.owner),
                (0, CI | INHERIT_ONLY_ACE | i, 0x1000_0000, CREATOR_OWNER),
            ]
        );
        // A creator's explicit ACEs come first; its inherited ones are
        // dropped; a protected creator DACL is kept alone.
        let mut creator = parent(&[(0x0002_0006, USER, 0), (0x0002_0019, SYSTEM, INHERITED_ACE)]);
        creator.control = SE_DACL_PRESENT;
        creator.owner = None;
        creator.group = None;
        let d =
            new_private(Some(&p), Some(creator), true, flags, Some(&token), &KEY_MAPPING).unwrap();
        let list = ace_list(d.dacl.as_ref().unwrap());
        assert_eq!(list[0], (0, 0, 0x0002_0006, USER));
        assert_eq!(list[1], (0, CI | i, 0x0002_0019, EVERYONE));
        assert_eq!(list.len(), 6);
        // A non-container inherits only object-inheritable ACEs: none.
        let mut creator = parent(&[(0x0002_0006, USER, 0)]);
        creator.control = SE_DACL_PRESENT;
        let d =
            new_private(Some(&p), Some(creator), false, flags, Some(&token), &KEY_MAPPING).unwrap();
        assert_eq!(ace_list(d.dacl.as_ref().unwrap()), [(0, 0, 0x0002_0006, USER)]);
        let mut creator = parent(&[(0x0002_0006, USER, 0)]);
        creator.control = SE_DACL_PRESENT | SE_DACL_PROTECTED;
        let d =
            new_private(Some(&p), Some(creator), true, flags, Some(&token), &KEY_MAPPING).unwrap();
        assert_eq!(ace_list(d.dacl.as_ref().unwrap()), [(0, 0, 0x0002_0006, USER)]);
        assert_ne!(d.control & SE_DACL_PROTECTED, 0);
    }

    #[test]
    fn private_object_owner_and_token_rules() {
        let token = TokenData::boot_user().unwrap();
        let p = parent(&[(0x0002_0019, EVERYONE, CI)]);
        // No token: the owner and group come from the parent when asked,
        // else STATUS_NO_TOKEN; the owner check needs a token unless
        // avoided.
        let flags = SEF_DEFAULT_OWNER_FROM_PARENT | SEF_DEFAULT_GROUP_FROM_PARENT;
        assert_eq!(
            new_private(Some(&p), None, true, flags, None, &KEY_MAPPING),
            Err(NtStatus::NO_TOKEN)
        );
        let flags = flags | SEF_AVOID_OWNER_CHECK | SEF_AVOID_PRIVILEGE_CHECK;
        let d = new_private(Some(&p), None, true, flags, None, &KEY_MAPPING).unwrap();
        assert_eq!((d.owner, d.group), (Some(USER), Some(USER)));
        assert_eq!(new_private(None, None, true, 0, None, &KEY_MAPPING), Err(NtStatus::NO_TOKEN));
        // An owner the token may not name.
        let mut creator = parent(&[]);
        creator.owner = Some(SYSTEM);
        assert_eq!(
            new_private(None, Some(creator), true, 0, Some(&token), &KEY_MAPPING),
            Err(NtStatus::INVALID_OWNER)
        );
        // No parent, no creator: the token's default DACL.
        let d = new_private(None, None, true, 0, Some(&token), &KEY_MAPPING).unwrap();
        assert_eq!(
            d.control & (SE_DACL_PRESENT | SE_DACL_DEFAULTED),
            SE_DACL_PRESENT | SE_DACL_DEFAULTED
        );
    }

    #[test]
    fn private_object_set_keeps_inherited_aces() {
        let token = TokenData::boot_user().unwrap();
        let p = parent(&[(0x0002_0019, EVERYONE, CI)]);
        let flags = SEF_DACL_AUTO_INHERIT;
        let d = new_private(Some(&p), None, true, flags, Some(&token), &KEY_MAPPING).unwrap();
        let mut m = parent(&[(0x1000_0000, USER, 0)]);
        m.control = SE_DACL_PRESENT;
        let set = |d: Descriptor, m: Descriptor, flags| {
            set_private(d, DACL_SECURITY_INFORMATION, m, flags, Some(&token), &KEY_MAPPING)
        };
        let d2 = set(Descriptor { ..clone(&d) }, clone(&m), flags).unwrap();
        // The new explicit ACE (mapped), then the inherited one kept.
        assert_eq!(
            ace_list(d2.dacl.as_ref().unwrap()),
            [(0, 0, 0x000f_003f, USER), (0, CI | INHERITED_ACE, 0x0002_0019, EVERYONE)]
        );
        assert_ne!(d2.control & SE_DACL_AUTO_INHERITED, 0);
        // Without auto-inheritance the modification replaces the DACL.
        let d3 = set(clone(&d), clone(&m), 0).unwrap();
        assert_eq!(ace_list(d3.dacl.as_ref().unwrap()), [(0, 0, 0x000f_003f, USER)]);
        // A protected modification: its ACEs lose INHERITED_ACE.
        let mut m = parent(&[(0x0002_0019, EVERYONE, CI | INHERITED_ACE)]);
        m.control = SE_DACL_PRESENT | SE_DACL_PROTECTED;
        let d4 = set(clone(&d), m, flags).unwrap();
        assert_eq!(ace_list(d4.dacl.as_ref().unwrap()), [(0, CI, 0x0002_0019, EVERYONE)]);
        // An owner the token may not name, unless the check is avoided.
        let mut m = parent(&[]);
        m.owner = Some(SYSTEM);
        let owner = |m: Descriptor, flags| {
            set_private(clone(&d), OWNER_SECURITY_INFORMATION, m, flags, Some(&token), &KEY_MAPPING)
        };
        assert_eq!(owner(clone(&m), 0), Err(NtStatus::INVALID_OWNER));
        assert_eq!(owner(m, SEF_AVOID_PRIVILEGE_CHECK).unwrap().owner, Some(SYSTEM));
    }

    fn clone(d: &Descriptor) -> Descriptor {
        Descriptor {
            control: d.control,
            owner: d.owner,
            group: d.group,
            dacl: d.dacl.as_ref().map(|a| copy(a).unwrap()),
            sacl: d.sacl.as_ref().map(|a| copy(a).unwrap()),
        }
    }

    #[test]
    fn inheritance_from_a_dacl_not_auto_inherited() {
        let token = TokenData::boot_user().unwrap();
        let mut p = parent(&[(0x1f01ff, EVERYONE, OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE)]);
        p.control &= !SE_DACL_AUTO_INHERITED;
        let file = assign(Some(&p), None, false, &token, &FILE_MAPPING, true).unwrap();
        assert_eq!(file.control & SE_DACL_AUTO_INHERITED, 0);
        assert_eq!(ace_list(file.dacl.as_ref().unwrap()), [(0, 0, 0x1f01ff, EVERYONE)]);
        let dir = assign(Some(&p), None, true, &token, &FILE_MAPPING, true).unwrap();
        assert_eq!(ace_list(dir.dacl.as_ref().unwrap()), [(0, 3, 0x1f01ff, EVERYONE)]);
    }

    #[test]
    fn inheritance_into_files_and_directories() {
        let token = TokenData::boot_user().unwrap();
        let p = parent(&[
            (0x1f01ff, EVERYONE, OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE),
            (0x120089, SYSTEM, 0),
            (
                0x1000_0000,
                Sid::new(3, &[0]),
                OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE | INHERIT_ONLY_ACE,
            ),
            (0x120089, SYSTEM, CONTAINER_INHERIT_ACE | NO_PROPAGATE_INHERIT_ACE),
        ]);
        let file = assign(Some(&p), None, false, &token, &FILE_MAPPING, true).unwrap();
        assert_eq!(
            file.control,
            SE_DACL_PRESENT | SE_DACL_AUTO_INHERITED | SE_OWNER_DEFAULTED | SE_GROUP_DEFAULTED
        );
        assert_eq!(
            ace_list(file.dacl.as_ref().unwrap()),
            [(0, INHERITED_ACE, 0x1f01ff, EVERYONE), (0, INHERITED_ACE, 0x1f01ff, USER)]
        );
        let dir = assign(Some(&p), None, true, &token, &FILE_MAPPING, true).unwrap();
        assert_eq!(
            ace_list(dir.dacl.as_ref().unwrap()),
            [
                (0, 0x13, 0x1f01ff, EVERYONE),
                (0, INHERITED_ACE, 0x1f01ff, USER),
                (0, 0x1b, 0x1000_0000, Sid::new(3, &[0])),
                (0, INHERITED_ACE, 0x120089, SYSTEM),
            ]
        );
    }

    #[test]
    fn given_dacls_and_defaults() {
        let token = TokenData::boot_user().unwrap();
        let p = parent(&[(0x1f01ff, EVERYONE, OBJECT_INHERIT_ACE)]);
        let protected = parent(&[(0x120089, SYSTEM, 0)]);
        let d = assign(Some(&p), Some(protected), false, &token, &FILE_MAPPING, true).unwrap();
        assert_eq!(ace_list(d.dacl.as_ref().unwrap()), [(0, 0, 0x120089, SYSTEM)]);
        assert!(d.control & SE_DACL_PROTECTED != 0);
        let mut open = parent(&[(0x120089, SYSTEM, 0)]);
        open.control = SE_DACL_PRESENT;
        let d = assign(Some(&p), Some(open), false, &token, &FILE_MAPPING, true).unwrap();
        assert_eq!(ace_list(d.dacl.as_ref().unwrap()).len(), 2);
        // No parent: the token's default DACL, mapped.
        let d = assign(None, None, false, &token, &FILE_MAPPING, false).unwrap();
        let list = ace_list(d.dacl.as_ref().unwrap());
        assert_eq!(list[0], (0, 0, 0x1f01ff, USER));
        assert_eq!(list.len(), 3);
        // Another owner is refused.
        let mut other = parent(&[]);
        other.owner = Some(EVERYONE);
        assert_eq!(
            assign(None, Some(other), false, &token, &FILE_MAPPING, false),
            Err(NtStatus::INVALID_OWNER)
        );
    }

    #[test]
    fn bytes_round_trip_and_parts() {
        let d = parent(&[(0x1f01ff, EVERYONE, 0)]);
        let b = d.to_bytes(u32::MAX).unwrap();
        assert_eq!(Descriptor::parse(&b).unwrap(), d);
        let only = Descriptor::parse(&d.to_bytes(DACL_SECURITY_INFORMATION).unwrap()).unwrap();
        assert_eq!(only.owner, None);
        assert_eq!(only.dacl, d.dacl);
        // Captured from "user memory" at 0x1000.
        let read = |at: u64, out: &mut [u8]| {
            let at = at.checked_sub(0x1000).ok_or(NtStatus::ACCESS_VIOLATION)? as usize;
            out.copy_from_slice(b.get(at..at + out.len()).ok_or(NtStatus::ACCESS_VIOLATION)?);
            Ok(())
        };
        assert_eq!(Descriptor::capture(0x1000, read).unwrap(), d);
    }

    #[test]
    fn setting_parts() {
        let token = TokenData::boot_user().unwrap();
        let mut d = parent(&[(0x1f01ff, EVERYONE, 0)]);
        let mut new = parent(&[(0x120089, SYSTEM, 0)]);
        new.control = SE_DACL_PRESENT;
        set(&mut d, DACL_SECURITY_INFORMATION, new, &token, &FILE_MAPPING).unwrap();
        assert_eq!(d.control & SE_DACL_PROTECTED, 0);
        assert_eq!(ace_list(d.dacl.as_ref().unwrap()), [(0, 0, 0x120089, SYSTEM)]);
        let mut owner = parent(&[]);
        owner.owner = Some(EVERYONE);
        assert_eq!(
            set(&mut d, OWNER_SECURITY_INFORMATION, owner, &token, &FILE_MAPPING),
            Err(NtStatus::INVALID_OWNER)
        );
    }

    /// The labels of `d`: (flags, policy, level) each; None without a SACL.
    fn labels(d: &Descriptor) -> Option<Vec<(u8, u32, u32)>> {
        let label = |(kind, flags, ace): (u8, u8, &[u8])| {
            assert_eq!(kind, MANDATORY_LABEL_ACE);
            (flags, u32_at(ace, 4).unwrap(), ace_level(ace).unwrap())
        };
        d.sacl.as_deref().map(|acl| aces(acl).map(label).collect())
    }

    /// A descriptor giving a SACL of these ACEs (kind, flags, mask, SID).
    fn with_sacl(list: &[(u8, u8, u32, Sid)]) -> Descriptor {
        let mut b = Vec::new();
        for (kind, flags, mask, sid) in list {
            push_ace(&mut b, *kind, *flags, *mask, sid).unwrap();
        }
        let sacl = Some(build_acl(ACL_REVISION, &b, list.len()).unwrap());
        Descriptor { control: SE_SACL_PRESENT, owner: None, group: None, dacl: None, sacl }
    }

    #[test]
    fn labels_of_new_objects() {
        const LOW: Sid = Sid::new(16, &[0x1000]);
        const HIGH: Sid = Sid::new(16, &[0x3000]);
        let medium = TokenData::boot_user().unwrap();
        let mut low = TokenData::boot_user().unwrap();
        low.set_integrity(LOW).unwrap();
        let new = |parent: Option<&Descriptor>, given, container, token: &TokenData| {
            assign(parent, given, container, token, &FILE_MAPPING, true)
        };
        let ml = |flags, sid| with_sacl(&[(MANDATORY_LABEL_ACE, flags, NO_WRITE_UP, sid)]);
        let auto = SE_SACL_PRESENT | SE_SACL_AUTO_INHERITED;

        // Its maker's, below Medium.
        assert_eq!(labels(&new(None, None, false, &medium).unwrap()), None);
        let d = new(None, None, false, &low).unwrap();
        assert_eq!(labels(&d).unwrap(), [(0, NO_WRITE_UP, 0x1000)]);
        assert_eq!(d.control & SACL_BITS, SE_SACL_PRESENT);
        // The one given, up to the maker's own level; a container keeps
        // its inheritance flags.
        let d = new(None, Some(ml(3, LOW)), false, &medium).unwrap();
        assert_eq!((labels(&d).unwrap()[0], d.control & SACL_BITS), ((0, 1, 0x1000), auto));
        let d = new(None, Some(ml(3, LOW)), true, &medium).unwrap();
        assert_eq!(labels(&d).unwrap(), [(3, NO_WRITE_UP, 0x1000)]);
        let refused = Err(NtStatus::PRIVILEGE_NOT_HELD);
        assert_eq!(new(None, Some(ml(0, HIGH)), false, &medium), refused);
        assert_eq!(new(None, Some(with_sacl(&[])), false, &medium), refused);
        let audit = with_sacl(&[(MANDATORY_LABEL_ACE, 0, 1, LOW), (2, 0x40, 1, EVERYONE)]);
        assert_eq!(new(None, Some(audit), false, &medium), refused);
        // The parent's, passed on.
        let passed = |flags, container| {
            let d = new(Some(&ml(flags, LOW)), None, container, &medium).unwrap();
            labels(&d).map(|l| l[0].0)
        };
        assert_eq!((passed(3, false), passed(3, true)), (Some(0x10), Some(0x13)));
        assert_eq!((passed(1, false), passed(1, true)), (Some(0x10), Some(0x19)));
        assert_eq!((passed(7, false), passed(0, false)), (Some(0x10), None));
        // One that is only for what inherits it does not count here.
        let read_only = with_sacl(&[(MANDATORY_LABEL_ACE, 0x0b, 3, HIGH)]);
        assert_eq!(mandatory_allowed(&read_only, &medium, &FILE_MAPPING), u32::MAX);
    }

    #[test]
    fn setting_a_label() {
        const LOW: Sid = Sid::new(16, &[0x1000]);
        let token = TokenData::boot_user().unwrap();
        let mut d = with_sacl(&[(2, 0x40, 1, EVERYONE)]);
        let label = |sid| with_sacl(&[(MANDATORY_LABEL_ACE, 0, NO_WRITE_UP, sid)]);
        let kinds = |b: Vec<u8>| -> Vec<u8> {
            let sacl = Descriptor::parse(&b).unwrap().sacl;
            aces(sacl.as_deref().unwrap_or(&[])).map(|a| a.0).collect()
        };
        // Beside the audit list, which stays; each is read by itself.
        set(&mut d, LABEL_SECURITY_INFORMATION, label(LOW), &token, &FILE_MAPPING).unwrap();
        assert_eq!(kinds(d.to_bytes(LABEL_SECURITY_INFORMATION).unwrap()), [0x11]);
        assert_eq!(kinds(d.to_bytes(SACL_SECURITY_INFORMATION).unwrap()), [2]);
        assert_eq!(kinds(d.to_bytes(u32::MAX).unwrap()), [0x11, 2]);
        assert_eq!(kinds(d.to_bytes(DACL_SECURITY_INFORMATION).unwrap()), []);
        // Another list leaves the label; one above the setter's is none.
        set(&mut d, SACL_SECURITY_INFORMATION, with_sacl(&[]), &token, &FILE_MAPPING).unwrap();
        assert_eq!(labels(&d).unwrap(), [(0, NO_WRITE_UP, 0x1000)]);
        let above = label(Sid::new(16, &[0x3000]));
        assert_eq!(
            set(&mut d, LABEL_SECURITY_INFORMATION, above, &token, &FILE_MAPPING),
            Err(NtStatus::INVALID_LABEL)
        );
        // Without one in the list it is gone, and the list is not.
        set(&mut d, LABEL_SECURITY_INFORMATION, parent(&[]), &token, &FILE_MAPPING).unwrap();
        assert_eq!((labels(&d).unwrap().len(), d.control & SACL_BITS), (0, SE_SACL_PRESENT));
    }

    #[test]
    fn mandatory_labels() {
        let mut token = TokenData::boot_user().unwrap();
        // Everyone may do anything; no label: Medium, no-write-up.
        let d = parent(&[(0x1f01ff, EVERYONE, 0)]);
        assert!(access_check(&d, &token, 0x4000_0000, &FILE_MAPPING, false).is_ok());
        token.set_integrity(Sid::new(16, &[0x1000])).unwrap(); // Low
        assert_eq!(token.integrity_level(), 0x1000);
        assert_eq!(
            access_check(&d, &token, 0x4000_0000, &FILE_MAPPING, false),
            Err(NtStatus::ACCESS_DENIED)
        );
        assert_eq!(access_check(&d, &token, 0x8000_0000, &FILE_MAPPING, false), Ok(0x120089));
        // MAXIMUM_ALLOWED leaves out what the label bars.
        let max = access_check(&d, &token, MAXIMUM_ALLOWED, &FILE_MAPPING, false).unwrap();
        assert_eq!(max & 0x116, 0);
        assert_eq!(max & 0x120089, 0x120089);
        // A High label with no-read-up bars a Medium token from reading.
        token.set_integrity(Sid::new(16, &[0x2000])).unwrap();
        let mut label = Vec::new();
        push_ace(
            &mut label,
            MANDATORY_LABEL_ACE,
            0,
            NO_WRITE_UP | NO_READ_UP,
            &Sid::new(16, &[0x3000]),
        )
        .unwrap();
        let mut high = parent(&[(0x1f01ff, EVERYONE, 0)]);
        high.sacl = Some(build_acl(2, &label, 1).unwrap());
        assert!(access_check(&high, &token, 0x8000_0000, &FILE_MAPPING, false).is_err());
        assert!(access_check(&high, &token, 0x0010_0020, &FILE_MAPPING, false).is_ok());
    }

    /// What Windows 11's AccessCheck gives a Low token of a Medium object
    /// that lets everyone do everything, by the label's policy (none,
    /// writing, reading, executing, and two or all of them) and the
    /// mapping's read, write and execute rights.
    #[test]
    fn below_a_label() {
        let mut low = TokenData::boot_user().unwrap();
        low.set_integrity(Sid::new(16, &[0x1000])).unwrap();
        const POLICIES: [u32; 7] = [0, 1, 2, 4, 3, 5, 7];
        type Row = ([u32; 3], [u32; 7]);
        const ROWS: [Row; 7] = [
            ([1, 2, 4], [0x12_0005, 0x12_0005, 0x10_0004, 0x2_0001, 0x10_0004, 0x2_0001, 0]),
            (
                [0x2_0001, 0x2_0002, 0x2_0004],
                [0x12_0005, 0x12_0005, 0x10_0004, 0x2_0001, 0x10_0004, 0x2_0001, 0],
            ),
            (
                [0x12_0089, 0x12_0116, 0x12_00a0],
                [0x12_00a9, 0x12_00a9, 0x10_0020, 0x12_0089, 0x10_0020, 0x12_0089, 0],
            ),
            (
                [0x2_0019, 0x2_0006, 0x2_0019],
                [0x12_0019, 0x12_0019, 0x10_0000, 0x2_0019, 0x10_0000, 0x2_0019, 0],
            ),
            ([1, 3, 2], [0x12_0003, 0x12_0003, 0x10_0002, 0x2_0001, 0x10_0002, 0x2_0001, 0]),
            ([0, 0, 0], [0x12_0000, 0x12_0000, 0x10_0000, 0x2_0000, 0x10_0000, 0x2_0000, 0]),
            (
                [0x2_0410, 0x2_0bea, 0x12_1001],
                [0x12_1411, 0x12_1411, 0x10_1001, 0x2_0410, 0x10_1001, 0x2_0410, 0],
            ),
        ];
        for ([read, write, execute], want) in ROWS {
            let mapping = GenericMapping { read, write, execute, all: 0x1f_ffff };
            for (policy, want) in POLICIES.into_iter().zip(want) {
                let mut d = parent(&[(0x1f_ffff, EVERYONE, 0)]);
                d.sacl = Some(label_acl(0x2000, policy).unwrap());
                d.control |= SE_SACL_PRESENT;
                let most = access_check(&d, &low, MAXIMUM_ALLOWED, &mapping, false);
                assert_eq!(most.unwrap_or(0), want, "{mapping:x?} with policy {policy}");
                for bit in (0..21).map(|i| 1 << i) {
                    let one = access_check(&d, &low, bit, &mapping, false);
                    assert_eq!(one.is_ok(), want & bit != 0, "{bit:x}: {mapping:x?}, {policy}");
                }
            }
        }
    }

    #[test]
    fn checking_access() {
        let token = TokenData::boot_user().unwrap();
        let other = Sid::new(5, &[21, 1, 2, 3, 1002]);
        // The user may read, another user write; a deny ACE first.
        let mut d = parent(&[(0x120089, USER, 0), (0x1f01ff, other, 0)]);
        d.owner = Some(other);
        assert_eq!(access_check(&d, &token, 0x8000_0000, &FILE_MAPPING, false), Ok(0x120089));
        assert_eq!(
            access_check(&d, &token, 0x4000_0000, &FILE_MAPPING, false),
            Err(NtStatus::ACCESS_DENIED)
        );
        assert_eq!(access_check(&d, &token, MAXIMUM_ALLOWED, &FILE_MAPPING, false), Ok(0x120089));
        // Deny before allow.
        let mut deny = Vec::new();
        push_ace(&mut deny, 1, 0, 0x116, &USER).unwrap();
        push_ace(&mut deny, 0, 0, 0x1f01ff, &EVERYONE).unwrap();
        let mut d2 = parent(&[]);
        d2.dacl = Some(build_acl(2, &deny, 2).unwrap());
        d2.owner = Some(other);
        assert!(access_check(&d2, &token, 0x8000_0000, &FILE_MAPPING, false).is_ok());
        assert!(access_check(&d2, &token, 0x4000_0000, &FILE_MAPPING, false).is_err());
        // The owner's implicit rights; an empty DACL grants nothing else.
        let mut empty = parent(&[]);
        empty.owner = Some(USER);
        assert_eq!(
            access_check(&empty, &token, READ_CONTROL | WRITE_DAC, &FILE_MAPPING, false),
            Ok(READ_CONTROL | WRITE_DAC)
        );
        assert!(access_check(&empty, &token, 0x1, &FILE_MAPPING, false).is_err());
        // No privileges for a standard user, even with backup intent.
        assert!(access_check(&empty, &token, 0x8000_0000, &FILE_MAPPING, true).is_err());
        assert_eq!(
            access_check(&empty, &token, ACCESS_SYSTEM_SECURITY, &FILE_MAPPING, false),
            Err(NtStatus::PRIVILEGE_NOT_HELD)
        );
        // A NULL DACL grants all.
        let mut null = parent(&[]);
        null.dacl = None;
        assert_eq!(
            access_check(&null, &token, MAXIMUM_ALLOWED, &FILE_MAPPING, false),
            Ok(0x1f01ff)
        );
        // A restricted token: both passes must grant.
        let restricted =
            Token::new(token.try_clone().unwrap()).filter(0, &[], &[], &[EVERYONE]).unwrap();
        let r = restricted.data.lock();
        assert!(access_check(&d, &r, 0x8000_0000, &FILE_MAPPING, false).is_err());
        assert!(access_check(&d2, &r, 0x8000_0000, &FILE_MAPPING, false).is_ok());
    }

    /// (type, flags, rights, SID)
    type Entry = (u8, u8, u32, Sid);

    fn object(owner: Sid, dacl: Option<&[Entry]>, level: Option<u32>) -> Descriptor {
        let dacl = dacl.map(|entries| {
            let mut b = Vec::new();
            for (kind, flags, mask, sid) in entries {
                push_ace(&mut b, *kind, *flags, *mask, sid).unwrap();
            }
            build_acl(ACL_REVISION, &b, entries.len()).unwrap()
        });
        let sacl = level.map(|level| label_acl(level, NO_WRITE_UP).unwrap());
        let control = SE_DACL_PRESENT | if sacl.is_some() { SE_SACL_PRESENT } else { 0 };
        Descriptor { control, owner: Some(owner), group: Some(SYSTEM), dacl, sacl }
    }

    /// The most `token` may do with an object, which each request agrees
    /// with.
    fn most(d: &Descriptor, token: &Token) -> u32 {
        let t = token.data.lock();
        let ask = |rights| access_check(d, &t, rights, &FILE_MAPPING, false);
        let most = ask(MAXIMUM_ALLOWED).unwrap_or(0);
        for bit in (0..32).map(|i| 1 << i).filter(|bit| FILE_MAPPING.all & bit != 0) {
            assert_eq!(
                ask(bit),
                if most & bit != 0 { Ok(bit) } else { Err(NtStatus::ACCESS_DENIED) }
            );
        }
        most
    }

    /// A program's own descriptor keeps its generic rights as they are, an
    /// object's have been mapped (user/appcontainer_test's rows).
    #[test]
    fn a_descriptor_is_asked_as_written() {
        let token = Token::new(TokenData::boot_user().unwrap());
        let t = token.data.lock();
        let ask = |d: &Descriptor, wanted| {
            check_as_written(d, &t, wanted, &FILE_MAPPING).map(|g| (g.access, g.by_privilege))
        };
        let all = object(SYSTEM, Some(&[(0, 0, 0x1000_0000, EVERYONE)]), None);
        assert_eq!(ask(&all, 1), Err(NtStatus::ACCESS_DENIED));
        assert_eq!(access_check(&all, &t, 1, &FILE_MAPPING, false), Ok(1));
        let read = object(SYSTEM, Some(&[(0, 0, 0x8000_0000, EVERYONE)]), None);
        assert_eq!(ask(&read, MAXIMUM_ALLOWED), Ok((0x8000_0000, 0)));
        let plain = object(SYSTEM, Some(&[(0, 0, READ, EVERYONE)]), None);
        assert_eq!(ask(&plain, MAXIMUM_ALLOWED | 1), Ok((READ, 0)));
        assert_eq!(ask(&plain, ACCESS_SYSTEM_SECURITY), Err(NtStatus::PRIVILEGE_NOT_HELD));
        assert_eq!(privileges_for(ACCESS_SYSTEM_SECURITY), [Some(SE_SECURITY), None]);
        assert_eq!(privileges_for(WRITE_OWNER | READ), [None, Some(SE_TAKE_OWNERSHIP)]);
    }

    #[test]
    fn a_parents_entries_come_after_a_childs_own() {
        let parent = object(
            SYSTEM,
            Some(&[(0, 3, ALL, PACKAGE), (0, 0, READ, USER), (0, 1 | 8, READ, EVERYONE)]),
            None,
        );
        let mut child = object(USER, Some(&[(0, 0, WRITE, USER)]), None);
        assert_eq!(add_inherited(&mut child, &parent, false, &FILE_MAPPING), Ok(true));
        assert_eq!(
            ace_list(child.dacl.as_deref().unwrap()),
            [(0, 0, WRITE, USER), (0, 0, ALL, PACKAGE), (0, 0, READ, EVERYONE)]
        );
        // Nothing to pass on, or a child without a list: as it was.
        let quiet = object(SYSTEM, Some(&[(0, 0, READ, USER)]), None);
        assert_eq!(add_inherited(&mut child, &quiet, false, &FILE_MAPPING), Ok(false));
        let mut open = object(USER, None, None);
        assert_eq!(add_inherited(&mut open, &parent, false, &FILE_MAPPING), Ok(false));
        assert!(open.dacl.is_none());
    }

    const PACKAGE: Sid = Sid::new(15, &[2, 201, 2, 3, 4, 5, 6, 7]);
    const CLIENT: Sid = Sid::new(15, &[3, 1]);
    const ALL: u32 = FILE_MAPPING.all;
    const READ: u32 = FILE_MAPPING.read;
    const WRITE: u32 = FILE_MAPPING.write;

    fn contained(from: &Token, package: Sid, capability: Option<u32>) -> Token {
        let mut list = Vec::new();
        list.extend(
            capability.map(|attributes| super::super::token::Group { sid: CLIENT, attributes }),
        );
        from.contained(package, list, Vec::new()).unwrap()
    }

    /// The rows are Windows' answers (user/appcontainer_test has all of
    /// them): an ordinary token, a container's, one with a capability, one
    /// with the capability disabled, another package's, a restricted one
    /// and one whose user is for denying only.
    #[test]
    fn a_container_is_granted_what_its_package_is_too() {
        let base = Token::new(TokenData::boot_user().unwrap());
        let limited = base.filter(0, &[], &[], &[USER, EVERYONE]).unwrap();
        let without = base.filter(0, &[USER], &[], &[]).unwrap();
        let who = [
            base.duplicate(super::super::token::TokenType::Primary, false).unwrap(),
            contained(&base, PACKAGE, None),
            contained(&base, PACKAGE, Some(4)),
            contained(&base, PACKAGE, Some(0)),
            contained(&base, Sid::new(15, &[2, 202, 2, 3, 4, 5, 6, 7]), None),
            contained(&limited, PACKAGE, None),
            contained(&without, PACKAGE, None),
        ];
        let packages = super::super::container::ALL_PACKAGES;
        let allow = |rights, sid| (0, 0, rights, sid);
        let deny = |rights, sid| (1, 0, rights, sid);
        const NO_WRITE: u32 = 0xd_00e9;
        const OWNER: u32 = READ_CONTROL | WRITE_DAC;
        type Row<'a> = (Sid, Option<&'a [Entry]>, [u32; 7]);
        let rows: &[Row<'_>] = &[
            (SYSTEM, Some(&[allow(ALL, EVERYONE)]), [ALL, 0, 0, 0, 0, 0, 0]),
            (SYSTEM, Some(&[allow(ALL, PACKAGE)]), [0; 7]),
            (
                SYSTEM,
                Some(&[allow(ALL, USER), allow(READ, PACKAGE)]),
                [ALL, READ, READ, READ, 0, READ, 0],
            ),
            (
                SYSTEM,
                Some(&[allow(READ, USER), allow(ALL, PACKAGE)]),
                [READ, READ, READ, READ, 0, READ, 0],
            ),
            (
                SYSTEM,
                Some(&[allow(ALL, EVERYONE), allow(READ, packages), allow(WRITE, PACKAGE)]),
                [ALL, READ | WRITE, READ | WRITE, READ | WRITE, READ, READ | WRITE, READ | WRITE],
            ),
            (SYSTEM, Some(&[allow(ALL, USER), allow(READ, CLIENT)]), [ALL, 0, READ, 0, 0, 0, 0]),
            // Nothing denies a package; the user can be denied.
            (
                SYSTEM,
                Some(&[deny(WRITE, PACKAGE), allow(ALL, USER), allow(ALL, PACKAGE)]),
                [ALL, ALL, ALL, ALL, 0, ALL, 0],
            ),
            (
                SYSTEM,
                Some(&[deny(WRITE, EVERYONE), allow(ALL, USER), allow(ALL, PACKAGE)]),
                [NO_WRITE, NO_WRITE, NO_WRITE, NO_WRITE, 0, NO_WRITE, 0],
            ),
            // A list for everyone; the owner's rights.
            (SYSTEM, None, [ALL, 0, 0, 0, 0, 0, 0]),
            (USER, Some(&[]), [OWNER, 0, 0, 0, 0, 0, 0]),
            (
                USER,
                Some(&[allow(READ, PACKAGE)]),
                [OWNER, READ_CONTROL, READ_CONTROL, READ_CONTROL, 0, READ_CONTROL, 0],
            ),
        ];
        for (n, (owner, dacl, want)) in rows.iter().enumerate() {
            let d = object(*owner, *dacl, None);
            assert_eq!(who.each_ref().map(|t| most(&d, t)), *want, "row {n}");
        }
        // For all packages is not for a less privileged one; for all
        // restricted ones is.
        let less = contained(&base, PACKAGE, None);
        less.data.lock().container.as_mut().unwrap().less_privileged = true;
        let one = object(SYSTEM, Some(&[allow(ALL, USER), allow(READ, packages)]), None);
        assert_eq!((most(&one, &less), most(&one, &who[1])), (0, READ));
        let restricted = super::super::container::ALL_RESTRICTED_PACKAGES;
        let both = object(SYSTEM, Some(&[allow(ALL, USER), allow(READ, restricted)]), None);
        assert_eq!((most(&both, &less), most(&both, &who[1])), (READ, READ));
    }

    /// A medium token, a low one, a container's and an untrusted
    /// container's: labels are a container's as a medium program's, and
    /// what is for a package is not for ordinary programs below medium.
    #[test]
    fn labels_and_packages() {
        let base = Token::new(TokenData::boot_user().unwrap());
        let at = |t: Token, level| {
            t.data.lock().set_integrity(Sid::new(16, &[level])).unwrap();
            t
        };
        let copy = || base.duplicate(super::super::token::TokenType::Primary, false).unwrap();
        let who = [
            copy(),
            at(copy(), 0x1000),
            contained(&base, PACKAGE, None),
            at(contained(&base, PACKAGE, None), 0),
        ];
        const RX: u32 = FILE_MAPPING.read | FILE_MAPPING.execute;
        let everyone = (0, 0, ALL, EVERYONE);
        let odd = Sid::new(15, &[2, 1, 2, 3]);
        let rows: &[(&[Entry], Option<u32>, [u32; 4])] = &[
            (&[everyone, (0, 0, ALL, PACKAGE)], Some(0x1000), [ALL, 0, ALL, ALL]),
            (&[everyone, (0, 0, ALL, PACKAGE)], None, [ALL, 0, ALL, ALL]),
            (&[everyone, (0, 0, ALL, PACKAGE)], Some(0x3000), [RX, 0, RX, RX]),
            (&[everyone], Some(0x1000), [ALL, ALL, 0, 0]),
            (&[everyone, (0, 0, 0, PACKAGE)], None, [ALL, 0, 0, 0]),
            (&[everyone, (0, INHERIT_ONLY_ACE, 1, PACKAGE)], None, [ALL, RX, 0, 0]),
            (&[everyone, (1, 0, 1, PACKAGE)], None, [ALL, RX, 0, 0]),
            (&[everyone, (0, 0, 1, odd)], None, [ALL, 0, 0, 0]),
            (&[everyone, (0, 0, 1, super::super::container::ALL_PACKAGES)], None, [ALL, RX, 1, 1]),
            (&[everyone, (0, 0, 1, CLIENT)], None, [ALL, RX, 0, 0]),
        ];
        for (n, (dacl, level, want)) in rows.iter().enumerate() {
            let d = object(SYSTEM, Some(dacl), *level);
            assert_eq!(who.each_ref().map(|t| most(&d, t)), *want, "row {n}");
        }
    }

    #[test]
    fn a_label_above_its_maker_is_not_inherited() {
        let base = Token::new(TokenData::boot_user().unwrap());
        let inside = contained(&base, PACKAGE, None);
        let mut folder = object(USER, Some(&[(0, 3, ALL, USER), (0, 3, ALL, PACKAGE)]), None);
        let mut label = Vec::new();
        push_ace(&mut label, MANDATORY_LABEL_ACE, 3, NO_WRITE_UP, &Sid::new(16, &[0x1000]))
            .unwrap();
        folder.sacl = Some(build_acl(ACL_REVISION, &label, 1).unwrap());
        folder.control |= SE_SACL_PRESENT;
        let make = || {
            let t = inside.data.lock();
            assign(Some(&folder), None, false, &t, &FILE_MAPPING, true).map(|d| self::label(&d).0)
        };
        assert_eq!(make(), Ok(0x1000));
        inside.data.lock().set_integrity(Sid::new(16, &[0])).unwrap();
        assert_eq!(make(), Err(NtStatus::PRIVILEGE_NOT_HELD));
    }

    #[test]
    fn boot_nodes_inherit_a_protected_tree() {
        // Program Files' DACL (an anchor, owned by SYSTEM here):
        // Administrators and SYSTEM all, the creator owner all
        // (inherit-only), Users read and execute.
        let admins = Sid::new(5, &[32, 544]);
        let users = Sid::new(5, &[32, 545]);
        const OICI: u8 = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
        let mut anchor = parent(&[
            (0x001f_01ff, SYSTEM, OICI),
            (0x001f_01ff, admins, OICI),
            (0x1000_0000, CREATOR_OWNER, OICI | INHERIT_ONLY_ACE),
            (0x0012_00a9, users, OICI),
        ]);
        anchor.owner = Some(SYSTEM);
        anchor.group = Some(SYSTEM);
        let dir = inherit_from(&anchor, true, &FILE_MAPPING, &[]).unwrap();
        let file = inherit_from(&dir, false, &FILE_MAPPING, &[]).unwrap();
        assert_eq!(dir.control, SE_DACL_PRESENT | SE_DACL_AUTO_INHERITED);
        assert_eq!(dir.owner, Some(SYSTEM));
        let list = ace_list(file.dacl.as_ref().unwrap());
        assert!(list.iter().all(|a| a.1 & INHERITED_ACE != 0), "{list:?}");
        // CREATOR OWNER became the parent's owner.
        assert!(list.iter().all(|a| a.3 != CREATOR_OWNER), "{list:?}");
        let filtered = TokenData::boot_user().unwrap();
        let full = TokenData::boot_user_full().unwrap();
        let probe = |d: &Descriptor, t: &TokenData, want| {
            access_check(d, t, want, &FILE_MAPPING, false).is_ok()
        };
        // FILE_ADD_FILE in the directory, writing the file: refused to the
        // filtered token (Administrators deny-only), granted to the full
        // one; reading and executing granted to both.
        assert!(!probe(&dir, &filtered, 0x0000_0002));
        assert!(probe(&dir, &full, 0x0000_0002));
        assert!(!probe(&file, &filtered, 0x0000_0002));
        assert!(probe(&file, &filtered, 0x0012_00a9));
        // Nothing inheritable: the fallback.
        let bare = parent(&[(0x001f_01ff, SYSTEM, 0)]);
        let d = inherit_from(&bare, false, &FILE_MAPPING, &[(0x001f_01ff, admins, 0)]).unwrap();
        assert_eq!(ace_list(d.dacl.as_ref().unwrap()), [(0, 0, 0x001f_01ff, admins)]);
    }
}
