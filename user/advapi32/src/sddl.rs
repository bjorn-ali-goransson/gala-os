//! SDDL, the documented "Security Descriptor String Format": descriptors
//! read from text (ConvertStringSecurityDescriptorToSecurityDescriptor)
//! and written as text (ConvertSecurityDescriptorToStringSecurity-
//! Descriptor), and the SIDs in it (ConvertStringSidToSid).
//!
//! `O:<sid>G:<sid>D:<flags>(<ace>)...S:<flags>(<ace>)...`, an ACE being
//! `kind;flags;rights;object;inherited object;sid`. The errors, the
//! choice between names, letters and numbers, and the length given for a
//! text are Windows 11's (user/advapi32_test). More lenient: blanks may
//! stand anywhere in a text read. Not supported, and recorded: object
//! ACEs (OA, OD, OU), conditional ones (XA, XD, XU, ZA), and a SACL's
//! resource attributes, policies, trust labels and filters (RA, SP, TL,
//! FL).

use super::layout::{Part, part};
use super::security::{
    ERROR_INVALID_ACL, ERROR_INVALID_PARAMETER, ERROR_INVALID_SID, ERROR_NONE_MAPPED,
    ERROR_NOT_ENOUGH_MEMORY, LocalAlloc, LocalFree, SE_DACL_PRESENT, SE_SACL_PRESENT,
    SE_SELF_RELATIVE, SID_MAX_SUB_AUTHORITIES, USER_SUBS, control, read_sid, sid_len, sid_text,
    write_sid,
};
use super::{fail, missing_detail};

const ERROR_INVALID_FLAGS: u32 = 1004;
const ERROR_UNKNOWN_REVISION: u32 = 1305;
const ERROR_INVALID_DATATYPE: u32 = 1804;

/// SID abbreviations: (text, authority, sub-authorities). LA and LG, the
/// machine's administrator and guest, are in `Sid::named`; a domain's
/// (DA, DU, EA...) are ERROR_INVALID_SID, as on a machine that is in
/// none.
const SIDS: &[(&[u8; 2], u8, &[u32])] = &[
    (b"AA", 5, &[32, 579]),
    (b"AC", 15, &[2, 1]),
    (b"AN", 5, &[7]),
    (b"AO", 5, &[32, 548]),
    (b"AS", 18, &[1]),
    (b"AU", 5, &[11]),
    (b"BA", 5, &[32, 544]),
    (b"BG", 5, &[32, 546]),
    (b"BO", 5, &[32, 551]),
    (b"BU", 5, &[32, 545]),
    (b"CD", 5, &[32, 574]),
    (b"CG", 3, &[1]),
    (b"CO", 3, &[0]),
    (b"CY", 5, &[32, 569]),
    (b"ED", 5, &[9]),
    (b"ER", 5, &[32, 573]),
    (b"ES", 5, &[32, 576]),
    (b"HA", 5, &[32, 578]),
    (b"HI", 16, &[12288]),
    (b"HO", 5, &[32, 584]),
    (b"IS", 5, &[32, 568]),
    (b"IU", 5, &[4]),
    (b"LS", 5, &[19]),
    (b"LU", 5, &[32, 559]),
    (b"LW", 16, &[4096]),
    (b"ME", 16, &[8192]),
    (b"MP", 16, &[8448]),
    (b"MS", 5, &[32, 577]),
    (b"MU", 5, &[32, 558]),
    (b"NO", 5, &[32, 556]),
    (b"NS", 5, &[20]),
    (b"NU", 5, &[2]),
    (b"OW", 3, &[4]),
    (b"PO", 5, &[32, 550]),
    (b"PS", 5, &[10]),
    (b"PU", 5, &[32, 547]),
    (b"RA", 5, &[32, 575]),
    (b"RC", 5, &[12]),
    (b"RD", 5, &[32, 555]),
    (b"RE", 5, &[32, 552]),
    (b"RM", 5, &[32, 580]),
    (b"RU", 5, &[32, 554]),
    (b"SI", 16, &[16384]),
    (b"SO", 5, &[32, 549]),
    (b"SS", 18, &[2]),
    (b"SU", 5, &[6]),
    (b"SY", 5, &[18]),
    (b"UD", 5, &[84, 0, 0, 0, 0, 0]),
    (b"WD", 1, &[0]),
    (b"WR", 5, &[33]),
];

/// The RIDs of the machine's administrator and guest.
const MACHINE_SIDS: [(&[u8; 2], u32); 2] = [(b"LA", 500), (b"LG", 501)];
const AUTHORITY_LABEL: u64 = 16;

/// Names of whole access masks, which the writer prefers to letters.
const MASKS: [(&[u8; 2], u32); 8] = [
    (b"FA", 0x1f_01ff),
    (b"FR", 0x12_0089),
    (b"FW", 0x12_0116),
    (b"FX", 0x12_00a0),
    (b"KA", 0xf_003f),
    (b"KR", 0x2_0019),
    (b"KW", 0x2_0006),
    (b"KX", 0x2_0019),
];

/// Letters of single rights, from the lowest bit up, as they are written.
const LETTERS: [(&[u8; 2], u32); 17] = [
    (b"CC", 0x1),
    (b"DC", 0x2),
    (b"LC", 0x4),
    (b"SW", 0x8),
    (b"RP", 0x10),
    (b"WP", 0x20),
    (b"DT", 0x40),
    (b"LO", 0x80),
    (b"CR", 0x100),
    (b"SD", 0x1_0000),
    (b"RC", 0x2_0000),
    (b"WD", 0x4_0000),
    (b"WO", 0x8_0000),
    (b"GA", 0x1000_0000),
    (b"GX", 0x2000_0000),
    (b"GW", 0x4000_0000),
    (b"GR", 0x8000_0000),
];

/// What a mandatory label denies to lower levels
/// (SYSTEM_MANDATORY_LABEL_NO_WRITE_UP, _NO_READ_UP, _NO_EXECUTE_UP).
const LABEL_LETTERS: [(&[u8; 2], u32); 3] = [(b"NW", 1), (b"NR", 2), (b"NX", 4)];

/// ACE flags, as they are written; the last two a SACL's alone.
const FLAGS: [(&[u8; 2], u8); 8] = [
    (b"OI", 0x01),
    (b"CI", 0x02),
    (b"NP", 0x04),
    (b"IO", 0x08),
    (b"ID", 0x10),
    (b"CR", 0x20),
    (b"SA", 0x40),
    (b"FA", 0x80),
];
const AUDIT_FLAGS: u8 = 0xc0;

/// ACE kinds: (text, ACE_HEADER.AceType, whether a SACL's).
const KINDS: [(&[u8], u8, bool); 4] =
    [(b"A", 0, false), (b"D", 1, false), (b"AU", 2, true), (b"ML", LABEL, true)];
const LABEL: u8 = 0x11;
/// The kinds this module does not handle.
const OTHER_KINDS: [&[u8]; 11] =
    [b"OA", b"OD", b"OU", b"OL", b"XA", b"XD", b"XU", b"ZA", b"RA", b"SP", b"TL"];

/// A list's flags: (text, a DACL's control bit, a SACL's).
const LIST_FLAGS: [(&[u8], u16, u16); 3] =
    [(b"P", 0x1000, 0x2000), (b"AR", 0x100, 0x200), (b"AI", 0x400, 0x800)];
const NO_LIST: &[u8] = b"NO_ACCESS_CONTROL";

/// What went wrong, as the Win32 error to fail with.
type Outcome<T> = Result<T, u32>;

/// Bytes in local memory (LocalFree'd unless handed over).
struct Bytes {
    p: *mut u8,
    len: usize,
    room: usize,
}

impl Bytes {
    const fn new() -> Bytes {
        Bytes { p: core::ptr::null_mut(), len: 0, room: 0 }
    }

    fn push(&mut self, more: &[u8]) -> Outcome<()> {
        let need = self.len + more.len();
        if need > self.room {
            let room = need.max(2 * self.room).max(256);
            // SAFETY: a plain allocation; the bytes there are of the old
            // block, which it replaces.
            unsafe {
                let p = LocalAlloc(0, room);
                if p.is_null() {
                    return Err(ERROR_NOT_ENOUGH_MEMORY);
                }
                if !self.p.is_null() {
                    core::ptr::copy_nonoverlapping(self.p, p, self.len);
                    LocalFree(self.p.cast());
                }
                (self.p, self.room) = (p, room);
            }
        }
        // SAFETY: room for them, made above.
        unsafe { core::ptr::copy_nonoverlapping(more.as_ptr(), self.p.add(self.len), more.len()) };
        self.len = need;
        Ok(())
    }

    fn bytes(&self) -> &[u8] {
        if self.p.is_null() {
            return &[];
        }
        // SAFETY: `len` bytes written.
        unsafe { core::slice::from_raw_parts(self.p, self.len) }
    }
}

impl Drop for Bytes {
    fn drop(&mut self) {
        if !self.p.is_null() {
            // SAFETY: our block.
            unsafe { LocalFree(self.p.cast()) };
        }
    }
}

/// Zeroed local memory for the caller (LocalFree).
fn allocate(bytes: usize) -> Outcome<*mut u8> {
    const LMEM_ZEROINIT: u32 = 0x40;
    // SAFETY: a plain allocation.
    let p = unsafe { LocalAlloc(LMEM_ZEROINIT, bytes) };
    if p.is_null() { Err(ERROR_NOT_ENOUGH_MEMORY) } else { Ok(p) }
}

/// The BOOL and last error of `outcome`.
fn done(outcome: Outcome<()>) -> i32 {
    match outcome {
        Ok(()) => 1,
        Err(e) => fail(e, 0),
    }
}

// ---- Reading ---------------------------------------------------------------

/// A SID read.
struct Sid {
    bytes: [u8; 8 + 4 * SID_MAX_SUB_AUTHORITIES],
    len: usize,
    authority: u64,
}

impl Sid {
    fn new(authority: u64, subs: &[u32]) -> Sid {
        let mut s = Sid {
            bytes: [0; 8 + 4 * SID_MAX_SUB_AUTHORITIES],
            len: sid_len(subs.len()),
            authority,
        };
        let a = authority.to_be_bytes();
        write_sid(s.bytes.as_mut_ptr(), [a[2], a[3], a[4], a[5], a[6], a[7]], subs);
        s
    }

    fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// The SID an abbreviation stands for.
    fn named(code: &[u8]) -> Option<Sid> {
        if let Some(&(_, rid)) = MACHINE_SIDS.iter().find(|(n, _)| n.eq_ignore_ascii_case(code)) {
            let mut subs = USER_SUBS;
            subs[4] = rid;
            return Some(Sid::new(5, &subs));
        }
        let &(_, authority, subs) = SIDS.iter().find(|(n, ..)| n.eq_ignore_ascii_case(code))?;
        Some(Sid::new(u64::from(authority), subs))
    }

    /// Reads one at the start of `t`: an abbreviation or `S-1-...`; and
    /// what follows it.
    fn read(t: &[u8]) -> Outcome<(Sid, &[u8])> {
        if t.is_empty() {
            return Err(ERROR_NONE_MAPPED);
        }
        if !t.get(..2).is_some_and(|s| s.eq_ignore_ascii_case(b"S-")) {
            let code = t.get(..2).ok_or(ERROR_INVALID_SID)?;
            return Ok((Sid::named(code).ok_or(ERROR_INVALID_SID)?, &t[2..]));
        }
        let (revision, mut t) = number(&t[2..]).ok_or(ERROR_INVALID_SID)?;
        let mut authority = None;
        let mut subs = [0u32; SID_MAX_SUB_AUTHORITIES];
        let mut n = 0;
        while let Some(rest) = t.strip_prefix(b"-") {
            let (v, rest) = number(rest).ok_or(ERROR_INVALID_SID)?;
            t = rest;
            if authority.is_none() {
                authority = Some(v);
                continue;
            }
            *subs.get_mut(n).ok_or(ERROR_INVALID_SID)? =
                u32::try_from(v).map_err(|_| ERROR_INVALID_SID)?;
            n += 1;
        }
        match authority {
            Some(a) if revision == 1 && a < 1 << 48 && n > 0 => Ok((Sid::new(a, &subs[..n]), t)),
            _ => Err(ERROR_INVALID_SID),
        }
    }
}

/// The number at the start of `t`, hexadecimal after 0x, and what follows
/// it.
fn number(t: &[u8]) -> Option<(u64, &[u8])> {
    let hex = t.get(..2).is_some_and(|p| p.eq_ignore_ascii_case(b"0x"));
    let (radix, digits) = if hex { (16, &t[2..]) } else { (10, t) };
    let digit = |c: u8| char::from(c).to_digit(radix);
    let n = digits.iter().position(|&c| digit(c).is_none()).unwrap_or(digits.len());
    if n == 0 {
        return None;
    }
    let v = digits[..n]
        .iter()
        .try_fold(0u64, |v, &c| v.checked_mul(radix.into())?.checked_add(u64::from(digit(c)?)))?;
    Some((v, &digits[n..]))
}

/// A rights field that is a number, as C reads one: a leading 0 is
/// octal, a minus counts down from 2^32, too large is all ones.
fn mask_number(t: &[u8]) -> Option<u32> {
    let (negative, t) = match t.strip_prefix(b"-") {
        Some(rest) => (true, rest),
        None => (false, t),
    };
    let octal = t.len() > 1 && t[0] == b'0' && t.iter().all(|c| (b'0'..=b'7').contains(c));
    let v = if octal {
        t.iter().fold(0u64, |v, c| v.saturating_mul(8).saturating_add(u64::from(c - b'0')))
    } else {
        match number(t) {
            Some((v, [])) => v,
            // More digits than fit.
            None if !t.is_empty() && t.iter().all(u8::is_ascii_digit) => u64::MAX,
            _ => return None,
        }
    };
    let v = u32::try_from(v).unwrap_or(u32::MAX);
    Some(if negative { v.wrapping_neg() } else { v })
}

/// The access mask of an ACE's rights field.
fn mask(t: &[u8], label: bool) -> Outcome<u32> {
    if let Some(&c) = t.first()
        && (c.is_ascii_digit() || c == b'-')
    {
        let v = mask_number(t).ok_or(ERROR_INVALID_ACL)?;
        return if label && v > 7 { Err(ERROR_INVALID_PARAMETER) } else { Ok(v) };
    }
    let names = || MASKS.iter().chain(&LETTERS);
    t.chunks(2).try_fold(0, |mask, pair| {
        let found = |&&(n, _): &&(&[u8; 2], u32)| n.eq_ignore_ascii_case(pair);
        let one = if label { LABEL_LETTERS.iter().find(found) } else { names().find(found) };
        one.map(|(_, bits)| mask | bits).ok_or(ERROR_INVALID_ACL)
    })
}

/// One of a descriptor's lists being read.
struct List {
    /// Its ACEs, back to back.
    aces: Bytes,
    count: u16,
    /// NO_ACCESS_CONTROL: the descriptor says there is no list.
    null: bool,
}

/// Reads an ACE's text, what is between its parentheses, into `list`.
fn read_ace(t: &[u8], list: &mut List, sacl: bool) -> Outcome<()> {
    let mut fields = t.split(|&c| c == b';');
    let mut field = || fields.next().ok_or(ERROR_INVALID_PARAMETER);
    let (kind, flags, rights) = (field()?, field()?, field()?);
    let (object, inherited, sid) = (field()?, field()?, field()?);
    let kind = match KINDS.iter().find(|k| k.0.eq_ignore_ascii_case(kind)) {
        Some(&(_, kind, for_sacl)) if for_sacl == sacl => kind,
        Some((b"AU", ..)) => return Err(ERROR_INVALID_ACL),
        Some(_) => return Err(ERROR_INVALID_DATATYPE),
        None if OTHER_KINDS.iter().any(|k| k.eq_ignore_ascii_case(kind)) => {
            let at = |i: usize| u64::from(kind.get(i).copied().unwrap_or(0));
            missing_detail(b"advapi32.dll!SDDL ACE kind", at(0) << 8 | at(1));
            return Err(ERROR_INVALID_PARAMETER);
        }
        None if kind.eq_ignore_ascii_case(b"AL") => return Err(ERROR_INVALID_PARAMETER),
        None => return Err(ERROR_INVALID_DATATYPE),
    };
    if !object.is_empty() || !inherited.is_empty() || fields.next().is_some() {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let flags = flags.chunks(2).try_fold(0u8, |all, pair| {
        FLAGS
            .iter()
            .find(|(n, bit)| n.eq_ignore_ascii_case(pair) && (sacl || bit & AUDIT_FLAGS == 0))
            .map(|(_, bit)| all | bit)
            .ok_or(ERROR_INVALID_FLAGS)
    })?;
    let rights = mask(rights, kind == LABEL)?;
    let (sid, rest) = Sid::read(sid)?;
    if !rest.is_empty() {
        return Err(ERROR_INVALID_SID);
    }
    if kind == LABEL && sid.authority != AUTHORITY_LABEL {
        return Err(ERROR_INVALID_PARAMETER);
    }
    let size = 8 + sid.len as u16;
    list.aces.push(&[kind, flags])?;
    list.aces.push(&size.to_le_bytes())?;
    list.aces.push(&rights.to_le_bytes())?;
    list.aces.push(sid.bytes())?;
    list.count += 1;
    Ok(())
}

/// Reads a list, its flags and ACEs (after `D:` or `S:`): the control
/// bits, the list and what follows it.
fn read_list(mut t: &[u8], sacl: bool) -> Outcome<(u16, List, &[u8])> {
    let mut list = List { aces: Bytes::new(), count: 0, null: false };
    let mut control = 0;
    while let Some(&(text, dacl_bit, sacl_bit)) = LIST_FLAGS.iter().find(|f| t.starts_with(f.0)) {
        control |= if sacl { sacl_bit } else { dacl_bit };
        t = &t[text.len()..];
    }
    if let Some(rest) = t.strip_prefix(NO_LIST) {
        list.null = true;
        return Ok((control, list, rest));
    }
    while let Some(ace) = t.strip_prefix(b"(") {
        let end = ace.iter().position(|&c| c == b')').ok_or(ERROR_INVALID_ACL)?;
        read_ace(&ace[..end], &mut list, sacl)?;
        t = &ace[end + 1..];
    }
    // AclSize is a WORD.
    if 8 + list.aces.len > 0xffff {
        return Err(ERROR_INVALID_ACL);
    }
    Ok((control, list, t))
}

/// The self-relative descriptor `t` says (without blanks), and its size:
/// header, owner, group, SACL, DACL.
fn read(mut t: &[u8]) -> Outcome<(*mut u8, usize)> {
    let (mut owner, mut group) = (None, None);
    let (mut dacl, mut sacl) = (None, None);
    let mut control = SE_SELF_RELATIVE;
    while !t.is_empty() {
        let (tag, rest) = t.split_at(2.min(t.len()));
        t = match tag {
            b"O:" | b"G:" => {
                let (sid, rest) = Sid::read(rest)?;
                if !rest.is_empty() && rest.get(1) != Some(&b':') {
                    return Err(ERROR_INVALID_SID);
                }
                let part = if tag == b"O:" { &mut owner } else { &mut group };
                if part.replace(sid).is_some() {
                    return Err(ERROR_INVALID_PARAMETER);
                }
                rest
            }
            b"D:" | b"S:" => {
                let of_sacl = tag == b"S:";
                let (bits, list, rest) = read_list(rest, of_sacl)?;
                control |= bits | if of_sacl { SE_SACL_PRESENT } else { SE_DACL_PRESENT };
                let part = if of_sacl { &mut sacl } else { &mut dacl };
                if part.replace(list).is_some() {
                    return Err(ERROR_INVALID_PARAMETER);
                }
                rest
            }
            _ => return Err(ERROR_INVALID_PARAMETER),
        };
    }
    let mut parts = Bytes::new();
    let mut offsets = [0u32; 4];
    for (offset, sid) in offsets.iter_mut().zip([&owner, &group]) {
        if let Some(sid) = sid {
            *offset = 20 + parts.len as u32;
            parts.push(sid.bytes())?;
        }
    }
    for (offset, list) in offsets[2..].iter_mut().zip([&sacl, &dacl]) {
        if let Some(list) = list
            && !list.null
        {
            *offset = 20 + parts.len as u32;
            const ACL_REVISION: u8 = 2;
            parts.push(&[ACL_REVISION, 0])?;
            parts.push(&(8 + list.aces.len as u16).to_le_bytes())?;
            parts.push(&list.count.to_le_bytes())?;
            parts.push(&[0, 0])?;
            parts.push(list.aces.bytes())?;
        }
    }
    let size = 20 + parts.len;
    let p = allocate(size)?;
    // SAFETY: `size` bytes, the header's 20 and the parts'.
    unsafe {
        *p = 1;
        p.add(2).cast::<u16>().write_unaligned(control);
        for (i, offset) in offsets.iter().enumerate() {
            p.add(4 + 4 * i).cast::<u32>().write_unaligned(*offset);
        }
        let from = parts.bytes();
        core::ptr::copy_nonoverlapping(from.as_ptr(), p.add(20), from.len());
    }
    Ok((p, size))
}

/// Reads the descriptor `units` spell; `out` stays as it was and `size`
/// becomes 0 when they spell none.
fn read_into(
    units: impl Iterator<Item = u16>,
    revision: u32,
    out: *mut *mut u8,
    size: *mut u32,
) -> i32 {
    if revision != 1 {
        return fail(ERROR_UNKNOWN_REVISION, 0);
    }
    let mut text = Bytes::new();
    let read = units
        .filter(|&c| c != u16::from(b' '))
        .try_for_each(|c| {
            // What is not ASCII has no meaning in any place.
            text.push(&[u8::try_from(c).ok().filter(u8::is_ascii).unwrap_or(0)])
        })
        .and_then(|()| read(text.bytes()));
    // SAFETY: the caller's outputs.
    unsafe {
        if !size.is_null() {
            *size = read.map_or(0, |(_, n)| n as u32);
        }
        done(read.map(|(p, _)| *out = p))
    }
}

/// ConvertStringSecurityDescriptorToSecurityDescriptorW(text, revision,
/// *descriptor, *size): a self-relative descriptor in local memory.
#[unsafe(no_mangle)]
pub extern "system" fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
    text: *const u16,
    revision: u32,
    out: *mut *mut u8,
    size: *mut u32,
) -> i32 {
    if text.is_null() || out.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: the caller's NUL-terminated string.
    let units = (0..).map(|i| unsafe { *text.add(i) }).take_while(|&c| c != 0);
    read_into(units, revision, out, size)
}

#[unsafe(no_mangle)]
pub extern "system" fn ConvertStringSecurityDescriptorToSecurityDescriptorA(
    text: *const u8,
    revision: u32,
    out: *mut *mut u8,
    size: *mut u32,
) -> i32 {
    if text.is_null() || out.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    // SAFETY: the caller's NUL-terminated string.
    let bytes = (0..).map(|i| unsafe { *text.add(i) }).take_while(|&c| c != 0);
    read_into(bytes.map(u16::from), revision, out, size)
}

/// ConvertStringSidToSidW: the SID of `S-1-...` or of an abbreviation, in
/// local memory.
#[unsafe(no_mangle)]
pub extern "system" fn ConvertStringSidToSidW(text: *const u16, sid: *mut *mut u8) -> i32 {
    if text.is_null() || sid.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    let mut chars = [0u8; 200];
    let mut n = 0;
    // SAFETY: the caller's NUL-terminated string.
    unsafe {
        while *text.add(n) != 0 {
            if n == chars.len() {
                return fail(ERROR_INVALID_SID, 0);
            }
            chars[n] = u8::try_from(*text.add(n)).unwrap_or(0);
            n += 1;
        }
    }
    done(match Sid::read(&chars[..n]) {
        Ok((read, [])) => allocate(read.len).map(|p| {
            // SAFETY: a block of the SID's length; the caller's output.
            unsafe {
                core::ptr::copy_nonoverlapping(read.bytes.as_ptr(), p, read.len);
                *sid = p;
            }
        }),
        _ => Err(ERROR_INVALID_SID),
    })
}

// ---- Writing ---------------------------------------------------------------

/// OWNER_, GROUP_, DACL_, SACL_ and LABEL_SECURITY_INFORMATION, and all
/// that choose a part of the SACL.
const OWNER: u32 = 1;
const GROUP: u32 = 2;
const DACL: u32 = 4;
const SACL: u32 = 8;
const LABEL_PART: u32 = 0x10;
const OF_SACL: u32 = 0x1f8;

/// Writes the SID at `sid`.
fn write_sid_text(text: &mut Bytes, sid: *const u8) -> Outcome<()> {
    let (authority, subs, count) = read_sid(sid).ok_or(ERROR_INVALID_SID)?;
    let subs = &subs[..count];
    if let Some((name, ..)) = SIDS.iter().find(|s| u64::from(s.1) == authority && s.2 == subs) {
        return text.push(*name);
    }
    if authority == 5
        && subs.len() == 5
        && subs[..4] == USER_SUBS[..4]
        && let Some((name, _)) = MACHINE_SIDS.iter().find(|s| s.1 == subs[4])
    {
        return text.push(*name);
    }
    let mut wide = [0u16; 200];
    let n = sid_text(sid, &mut wide).ok_or(ERROR_INVALID_SID)?;
    wide[..n].iter().try_for_each(|&c| text.push(&[c as u8]))
}

/// Writes an access mask: the name of the whole, the letters of its
/// rights if each has some, else a number; how many of a number's eight
/// digits it does not show.
fn write_mask(text: &mut Bytes, mask: u32, label: bool) -> Outcome<u32> {
    let letters: &[(&[u8; 2], u32)] = if label { &LABEL_LETTERS } else { &LETTERS };
    if !label && let Some((name, _)) = MASKS.iter().find(|m| m.1 == mask) {
        text.push(*name)?;
        return Ok(0);
    }
    if letters.iter().fold(mask, |rest, l| rest & !l.1) == 0 {
        letters.iter().filter(|l| mask & l.1 != 0).try_for_each(|l| text.push(l.0))?;
        return Ok(0);
    }
    text.push(b"0x")?;
    let digits = (32 - mask.leading_zeros()).div_ceil(4);
    for d in (0..digits).rev() {
        let v = (mask >> (4 * d) & 0xf) as usize;
        text.push(&b"0123456789abcdef"[v..=v])?;
    }
    Ok(8 - digits)
}

/// Writes a list: its flags and those of its ACEs that `info` asks for;
/// what Windows adds to its length (see `write`).
fn write_list(
    text: &mut Bytes,
    control: u16,
    acl: *const u8,
    sacl: bool,
    info: u32,
) -> Outcome<u32> {
    for (flag, dacl_bit, sacl_bit) in LIST_FLAGS {
        if control & if sacl { sacl_bit } else { dacl_bit } != 0 {
            text.push(flag)?;
        }
    }
    if acl.is_null() {
        text.push(NO_LIST)?;
        return Ok(1);
    }
    // SAFETY: the caller's ACL, read within its AclSize.
    let acl = unsafe {
        let size = acl.add(2).cast::<u16>().read_unaligned();
        core::slice::from_raw_parts(acl, usize::from(size).max(8))
    };
    let (mut aces, count) = (&acl[8..], u16::from_le_bytes([acl[4], acl[5]]));
    let mut extra = 0;
    for _ in 0..count {
        let &[kind, flags, s0, s1, ..] = aces else { return Err(ERROR_INVALID_ACL) };
        let size = usize::from(u16::from_le_bytes([s0, s1]));
        let (ace, rest) = aces.split_at_checked(size).ok_or(ERROR_INVALID_ACL)?;
        aces = rest;
        let Some((name, ..)) = KINDS.iter().find(|k| k.1 == kind && k.2 == sacl) else {
            missing_detail(b"advapi32.dll!SDDL of ACE type", kind.into());
            return Err(ERROR_INVALID_ACL);
        };
        // Its mask and SID, whose length its own count says.
        if ace.len() < 16 || ace.len() < 8 + sid_len(ace[9].into()) {
            return Err(ERROR_INVALID_ACL);
        }
        if sacl && info & if kind == LABEL { LABEL_PART } else { SACL } == 0 {
            continue;
        }
        text.push(b"(")?;
        text.push(name)?;
        text.push(b";")?;
        for (letters, bit) in FLAGS {
            if flags & bit != 0 && (sacl || bit & AUDIT_FLAGS == 0) {
                text.push(letters)?;
            }
        }
        text.push(b";")?;
        let mask = u32::from_le_bytes([ace[4], ace[5], ace[6], ace[7]]);
        extra += 1 + write_mask(text, mask, kind == LABEL)?;
        text.push(b";;;")?;
        write_sid_text(text, ace[8..].as_ptr())?;
        text.push(b")")?;
    }
    Ok(extra)
}

/// The parts `info` asks for of the descriptor at `sd` (none: all are
/// absent), and the length Windows gives for the text: its characters,
/// one more for each ACE and each list that is not there, and a number's
/// leading zeros.
fn write(sd: *const u8, info: u32) -> Outcome<(Bytes, u32)> {
    let mut text = Bytes::new();
    let mut extra = 0;
    if sd.is_null() {
        return Ok((text, 0));
    }
    // SAFETY: the caller's descriptor.
    if unsafe { *sd } != 1 {
        return Err(ERROR_UNKNOWN_REVISION);
    }
    // SAFETY: the same, of revision 1.
    let part = |which| unsafe { part(sd, which) };
    for (bit, tag, which) in [(OWNER, b"O:", Part::Owner), (GROUP, b"G:", Part::Group)] {
        let sid = part(which);
        if info & bit != 0 && !sid.is_null() {
            text.push(tag)?;
            write_sid_text(&mut text, sid)?;
        }
    }
    let control = control(sd);
    if info & DACL != 0 && control & SE_DACL_PRESENT != 0 {
        text.push(b"D:")?;
        extra += write_list(&mut text, control, part(Part::Dacl), false, info)?;
    }
    if info & OF_SACL != 0 && control & SE_SACL_PRESENT != 0 {
        text.push(b"S:")?;
        extra += write_list(&mut text, control, part(Part::Sacl), true, info)?;
    }
    let length = text.len as u32 + extra;
    Ok((text, length))
}

/// Writes the parts `info` asks for of `sd` into local memory, `unit`
/// bytes a character, NULs after them; the length given is `more` than
/// `write`'s.
fn write_into(
    sd: *const u8,
    revision: u32,
    info: u32,
    out: *mut *mut u8,
    length: *mut u32,
    (unit, more): (usize, u32),
) -> i32 {
    if out.is_null() {
        return fail(ERROR_INVALID_PARAMETER, 0);
    }
    if revision != 1 {
        return fail(ERROR_UNKNOWN_REVISION, 0);
    }
    done(write(sd, info).and_then(|(text, n)| {
        let n = n + more;
        let p = allocate(unit * (n as usize + 1))?;
        // SAFETY: zeroed room for more units than the text's characters,
        // whose first byte each is; the caller's outputs.
        unsafe {
            for (i, &c) in text.bytes().iter().enumerate() {
                *p.add(unit * i) = c;
            }
            *out = p;
            if !length.is_null() {
                *length = n;
            }
        }
        Ok(())
    }))
}

/// ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor,
/// revision, information, *text, *length): the text of the parts asked
/// for, in local memory; "" for no descriptor.
#[unsafe(no_mangle)]
pub extern "system" fn ConvertSecurityDescriptorToStringSecurityDescriptorW(
    sd: *const u8,
    revision: u32,
    info: u32,
    out: *mut *mut u16,
    length: *mut u32,
) -> i32 {
    write_into(sd, revision, info, out.cast(), length, (2, 0))
}

/// ConvertSecurityDescriptorToStringSecurityDescriptorA: its length is
/// one more.
#[unsafe(no_mangle)]
pub extern "system" fn ConvertSecurityDescriptorToStringSecurityDescriptorA(
    sd: *const u8,
    revision: u32,
    info: u32,
    out: *mut *mut u8,
    length: *mut u32,
) -> i32 {
    write_into(sd, revision, info, out, length, (1, 1))
}
