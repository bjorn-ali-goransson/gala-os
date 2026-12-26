//! Local accounts and logons (docs/SECURITY.md, "Accounts and logon";
//! phase S3's minimal part): the boot user `gala` (RID 1001, empty
//! password) and the accounts under `\Registry\Machine\SAM\Gala\Users`
//! (one subkey per user name: `Rid` REG_DWORD, `NtHash` REG_BINARY, the
//! MD4 of the UTF-16LE password, the NT hash NTLM uses too; `Admin`
//! REG_DWORD 1 for a member of the local Administrators group). A logon
//! checks the password and makes a primary token in a new logon session
//! with the groups Windows gives that logon type (an administrator's
//! made elevated, `TokenData::administrator`).
//!
//! TODO: the account key is readable by programs (on Windows the SAM is
//! SYSTEM's); managing accounts (NetUserAdd); LsaLogonUser and S4U (S4).

use alloc::vec::Vec;

use super::registry;
use super::status::NtStatus;
use super::token::{self, Group, Sid, TokenData};
use crate::mm::heap::TryVec;

pub const LOGON_FAILURE: NtStatus = NtStatus(0xc000_006d);
/// STATUS_LOGON_TYPE_NOT_GRANTED: the account lacks the logon right.
pub const LOGON_TYPE_NOT_GRANTED: NtStatus = NtStatus(0xc000_015b);

// LOGON32_LOGON_* (LogonUserW's dwLogonType).
pub const INTERACTIVE: u32 = 2;
pub const NETWORK: u32 = 3;
pub const BATCH: u32 = 4;
pub const SERVICE: u32 = 5;
pub const NETWORK_CLEARTEXT: u32 = 8;

/// The machine GALA's domain sub-authorities (S-1-5-21-a-b-c).
const MACHINE: [u32; 4] = [21, 1_000_000_001, 1_000_000_002, 1_000_000_003];
const BOOT_USER_RID: u32 = 1001;

/// MD4 (RFC 1320).
pub fn md4(data: &[u8]) -> [u8; 16] {
    let mut h: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];
    let bits = (data.len() as u64).wrapping_mul(8);
    let mut block = [0u8; 64];
    let process = |block: &[u8; 64], h: &mut [u32; 4]| {
        let mut x = [0u32; 16];
        for (i, w) in x.iter_mut().enumerate() {
            *w = u32::from_le_bytes([
                block[4 * i],
                block[4 * i + 1],
                block[4 * i + 2],
                block[4 * i + 3],
            ]);
        }
        let [mut a, mut b, mut c, mut d] = *h;
        let f = |x: u32, y: u32, z: u32| (x & y) | (!x & z);
        let g = |x: u32, y: u32, z: u32| (x & y) | (x & z) | (y & z);
        let hh = |x: u32, y: u32, z: u32| x ^ y ^ z;
        for k in 0..16 {
            let s = [3, 7, 11, 19][k % 4];
            let t = a.wrapping_add(f(b, c, d)).wrapping_add(x[k]).rotate_left(s);
            (a, b, c, d) = (d, t, b, c);
        }
        const R2: [usize; 16] = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15];
        for k in 0..16 {
            let s = [3, 5, 9, 13][k % 4];
            let t = a
                .wrapping_add(g(b, c, d))
                .wrapping_add(x[R2[k]])
                .wrapping_add(0x5a82_7999)
                .rotate_left(s);
            (a, b, c, d) = (d, t, b, c);
        }
        const R3: [usize; 16] = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];
        for k in 0..16 {
            let s = [3, 9, 11, 15][k % 4];
            let t = a
                .wrapping_add(hh(b, c, d))
                .wrapping_add(x[R3[k]])
                .wrapping_add(0x6ed9_eba1)
                .rotate_left(s);
            (a, b, c, d) = (d, t, b, c);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
    };
    let mut chunks = data.chunks_exact(64);
    for chunk in &mut chunks {
        block.copy_from_slice(chunk);
        process(&block, &mut h);
    }
    let rest = chunks.remainder();
    block = [0; 64];
    block[..rest.len()].copy_from_slice(rest);
    block[rest.len()] = 0x80;
    if rest.len() >= 56 {
        process(&block, &mut h);
        block = [0; 64];
    }
    block[56..].copy_from_slice(&bits.to_le_bytes());
    process(&block, &mut h);
    let mut out = [0u8; 16];
    for (i, w) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// MD5 (RFC 1321), for NTLMv2's HMAC-MD5 (`ntlmv2_proof`).
struct Md5 {
    h: [u32; 4],
    block: [u8; 64],
    used: usize,
    bytes: u64,
}

impl Md5 {
    fn new() -> Md5 {
        Md5 {
            h: [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476],
            block: [0; 64],
            used: 0,
            bytes: 0,
        }
    }

    fn compress(h: &mut [u32; 4], block: &[u8; 64]) {
        const S: [u32; 16] = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes([
                block[4 * i],
                block[4 * i + 1],
                block[4 * i + 2],
                block[4 * i + 3],
            ]);
        }
        let [mut a, mut b, mut c, mut d] = *h;
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            // K[i] = floor(abs(sin(i + 1)) * 2^32), RFC 1321's table.
            let k = MD5_K[i];
            let s = S[(i / 16) * 4 + i % 4];
            let t = a.wrapping_add(f).wrapping_add(k).wrapping_add(m[g]).rotate_left(s);
            (a, b, c, d) = (d, b.wrapping_add(t), b, c);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
    }

    fn update(&mut self, mut data: &[u8]) {
        self.bytes = self.bytes.wrapping_add(data.len() as u64);
        while !data.is_empty() {
            let n = (64 - self.used).min(data.len());
            self.block[self.used..self.used + n].copy_from_slice(&data[..n]);
            self.used += n;
            data = &data[n..];
            if self.used == 64 {
                Md5::compress(&mut self.h, &self.block);
                self.used = 0;
            }
        }
    }

    fn finish(mut self) -> [u8; 16] {
        let bits = self.bytes.wrapping_mul(8);
        self.update(&[0x80]);
        while self.used != 56 {
            self.update(&[0]);
        }
        self.update(&bits.to_le_bytes());
        let mut out = [0u8; 16];
        for (i, w) in self.h.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
        }
        out
    }
}

const MD5_K: [u32; 64] = [
    0xd76a_a478,
    0xe8c7_b756,
    0x2420_70db,
    0xc1bd_ceee,
    0xf57c_0faf,
    0x4787_c62a,
    0xa830_4613,
    0xfd46_9501,
    0x6980_98d8,
    0x8b44_f7af,
    0xffff_5bb1,
    0x895c_d7be,
    0x6b90_1122,
    0xfd98_7193,
    0xa679_438e,
    0x49b4_0821,
    0xf61e_2562,
    0xc040_b340,
    0x265e_5a51,
    0xe9b6_c7aa,
    0xd62f_105d,
    0x0244_1453,
    0xd8a1_e681,
    0xe7d3_fbc8,
    0x21e1_cde6,
    0xc337_07d6,
    0xf4d5_0d87,
    0x455a_14ed,
    0xa9e3_e905,
    0xfcef_a3f8,
    0x676f_02d9,
    0x8d2a_4c8a,
    0xfffa_3942,
    0x8771_f681,
    0x6d9d_6122,
    0xfde5_380c,
    0xa4be_ea44,
    0x4bde_cfa9,
    0xf6bb_4b60,
    0xbebf_bc70,
    0x289b_7ec6,
    0xeaa1_27fa,
    0xd4ef_3085,
    0x0488_1d05,
    0xd9d4_d039,
    0xe6db_99e5,
    0x1fa2_7cf8,
    0xc4ac_5665,
    0xf429_2244,
    0x432a_ff97,
    0xab94_23a7,
    0xfc93_a039,
    0x655b_59c3,
    0x8f0c_cc92,
    0xffef_f47d,
    0x8584_5dd1,
    0x6fa8_7e4f,
    0xfe2c_e6e0,
    0xa301_4314,
    0x4e08_11a1,
    0xf753_7e82,
    0xbd3a_f235,
    0x2ad7_d2bb,
    0xeb86_d391,
];

/// HMAC-MD5 (RFC 2104) of the concatenated `parts`.
fn hmac_md5(key: &[u8; 16], parts: &[&[u8]]) -> [u8; 16] {
    let mut pad = [0u8; 64];
    pad[..16].copy_from_slice(key);
    let mut inner = Md5::new();
    inner.update(&pad.map(|b| b ^ 0x36));
    for p in parts {
        inner.update(p);
    }
    let digest = inner.finish();
    let mut outer = Md5::new();
    outer.update(&pad.map(|b| b ^ 0x5c));
    outer.update(&digest);
    outer.finish()
}

/// NTLMv2's check ([MS-NLMP] 3.3.2): the NTOWFv2 of `hash` (HMAC-MD5
/// keyed by the NT hash over the upper-cased user name and the domain as
/// the client wrote them, UTF-16LE), the NTProofStr over the server's
/// challenge and the client's blob, which must be the response's first
/// 16 bytes. The SessionBaseKey when it is; None otherwise.
fn ntlmv2_check(
    hash: &[u8; 16],
    user: &[u16],
    domain: &[u16],
    challenge: &[u8; 8],
    response: &[u8],
) -> Option<[u8; 16]> {
    // The blob: at least its fixed part (RespType, HiRespType, reserved,
    // TimeStamp, ChallengeFromClient, reserved; [MS-NLMP] 2.2.2.7).
    if response.len() < 16 + 28 {
        return None;
    }
    let mut name = [0u8; 2 * 256];
    let mut n = 0;
    for &c in user.iter().take(256) {
        let c = if (0x61..=0x7a).contains(&c) { c - 32 } else { c };
        name[n..n + 2].copy_from_slice(&c.to_le_bytes());
        n += 2;
    }
    let mut dom = [0u8; 2 * 256];
    let mut m = 0;
    for &c in domain.iter().take(256) {
        dom[m..m + 2].copy_from_slice(&c.to_le_bytes());
        m += 2;
    }
    let key = hmac_md5(hash, &[&name[..n], &dom[..m]]);
    let (proof, blob) = response.split_at(16);
    let expected = hmac_md5(&key, &[challenge, blob]);
    // Compared in full whatever differs first.
    let differ = expected.iter().zip(proof).fold(0u8, |acc, (a, b)| acc | (a ^ b));
    (differ == 0).then(|| hmac_md5(&key, &[&expected]))
}

/// A network logon with an NTLMv2 response (GalaLogonNetwork: secur32's
/// NTLM server, MSV1_0's role on Windows): the account `name` checked
/// against the response the client computed over `challenge` (the
/// server's), STATUS_LOGON_FAILURE for an unknown user, another domain or
/// a wrong response. A NETWORK logon's primary token and the session's
/// SessionBaseKey, from which the NTLM server derives its keys. The
/// hashes never leave the kernel.
pub fn network_logon(
    name: &[u16],
    domain: &[u16],
    challenge: &[u8; 8],
    response: &[u8],
) -> Result<(TokenData, [u8; 16]), NtStatus> {
    let local = domain.is_empty() || same_ascii(domain, ".") || same_ascii(domain, "GALA");
    if !local {
        return Err(LOGON_FAILURE);
    }
    let groups = logon_groups(NETWORK)?;
    let (rid, hash, admin) = account(name)?;
    let key = ntlmv2_check(&hash, name, domain, challenge, response).ok_or(LOGON_FAILURE)?;
    let data = TokenData::standard_user(user_sid(rid), token::next_luid(), &groups)?;
    Ok((if admin { data.administrator()? } else { data }, key))
}

/// The NT hash of a UTF-16 password.
pub fn nt_hash(password: &[u16]) -> Result<[u8; 16], NtStatus> {
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(2 * password.len()).map_err(|_| NtStatus::NO_MEMORY)?;
    for &c in password {
        bytes.try_extend_from_slice(&c.to_le_bytes()).map_err(|_| NtStatus::NO_MEMORY)?;
    }
    Ok(md4(&bytes))
}

fn same_ascii(a: &[u16], b: &str) -> bool {
    a.len() == b.len()
        && a.iter().zip(b.bytes()).all(|(&c, b)| c < 128 && (c as u8).eq_ignore_ascii_case(&b))
}

/// The account `name`: (RID, NT hash, whether it is an administrator).
fn account(name: &[u16]) -> Result<(u32, [u8; 16], bool), NtStatus> {
    if same_ascii(name, "gala") {
        return Ok((BOOT_USER_RID, nt_hash(&[])?, false));
    }
    if name.is_empty() || name.contains(&u16::from(b'\\')) {
        return Err(LOGON_FAILURE);
    }
    let mut path = Vec::new();
    for c in "\\Registry\\Machine\\SAM\\Gala\\Users\\".encode_utf16() {
        path.try_push(c).map_err(|_| NtStatus::NO_MEMORY)?;
    }
    path.try_extend_from_slice(name).map_err(|_| NtStatus::NO_MEMORY)?;
    let rid = [u16::from(b'R'), u16::from(b'i'), u16::from(b'd')];
    let hash = b"NtHash".map(u16::from);
    let admin = b"Admin".map(u16::from);
    registry::with(|r| {
        let relative = registry::Registry::absolute(&path)?;
        let id = r.lookup(registry::ROOT, relative).map_err(|_| LOGON_FAILURE)?;
        let rid = r.value(id, &rid).map_err(|_| LOGON_FAILURE)?;
        let hash = r.value(id, &hash).map_err(|_| LOGON_FAILURE)?;
        let rid = u32::from_le_bytes(
            rid.data.get(..4).and_then(|b| b.try_into().ok()).ok_or(LOGON_FAILURE)?,
        );
        let hash: [u8; 16] =
            hash.data.get(..16).and_then(|b| b.try_into().ok()).ok_or(LOGON_FAILURE)?;
        let admin = r.value(id, &admin).is_ok_and(|v| v.data.first().is_some_and(|&b| b == 1));
        Ok((rid, hash, admin))
    })
}

/// The RID of `sid` if it is a local account of this machine's.
pub fn local_rid(sid: &Sid) -> Option<u32> {
    let rid = sid.last_sub()?;
    (user_sid(rid) == *sid).then_some(rid)
}

/// The local user accounts: the boot user `gala` and those under
/// `SAM\Gala\Users`, as (name, RID), in RID order (an account with no
/// readable `Rid` is left out).
pub fn local_users() -> Result<Vec<(Vec<u16>, u32)>, NtStatus> {
    let mut users: Vec<(Vec<u16>, u32)> = Vec::new();
    let mut gala = Vec::new();
    gala.try_extend_from_slice(&b"gala".map(u16::from)).map_err(|_| NtStatus::NO_MEMORY)?;
    users.try_push((gala, BOOT_USER_RID)).map_err(|_| NtStatus::NO_MEMORY)?;
    let mut path = Vec::new();
    for c in "\\Registry\\Machine\\SAM\\Gala\\Users".encode_utf16() {
        path.try_push(c).map_err(|_| NtStatus::NO_MEMORY)?;
    }
    let rid_name = [u16::from(b'R'), u16::from(b'i'), u16::from(b'd')];
    registry::with(|r| {
        let relative = registry::Registry::absolute(&path)?;
        let Ok(id) = r.lookup(registry::ROOT, relative) else { return Ok(()) };
        for index in 0.. {
            let Ok(key) = r.subkey(id, index) else { break };
            let full = r.full_name(key)?;
            let name = full.rsplit(|&c| c == u16::from(b'\\')).next().unwrap_or(&[]);
            let Ok(v) = r.value(key, &rid_name) else { continue };
            let Some(rid) = v.data.get(..4).and_then(|b| b.try_into().ok()).map(u32::from_le_bytes)
            else {
                continue;
            };
            if same_ascii(name, "gala") || users.iter().any(|(_, r)| *r == rid) {
                continue;
            }
            let mut owned = Vec::new();
            owned.try_extend_from_slice(name).map_err(|_| NtStatus::NO_MEMORY)?;
            users.try_push((owned, rid)).map_err(|_| NtStatus::NO_MEMORY)?;
        }
        Ok(())
    })?;
    users.sort_unstable_by_key(|(_, rid)| *rid);
    Ok(users)
}

/// A SID-to-name mapping: (SID bytes, domain, account).
pub type NameMapping = (Vec<u8>, Vec<u16>, Vec<u16>);

/// The SID-to-name mappings LsaManageSidNameMapping made (sshd's virtual
/// accounts), under `SAM\Gala\Mappings\<domain>[\<account>]` (value
/// `Sid`): (SID bytes, domain, account; empty for the domain's own), in
/// the registry's order.
pub fn name_mappings() -> Result<Vec<NameMapping>, NtStatus> {
    let nomem = |_| NtStatus::NO_MEMORY;
    let mut out: Vec<NameMapping> = Vec::new();
    let mut path = Vec::new();
    push_ascii(&mut path, "\\Registry\\Machine\\SAM\\Gala\\Mappings")?;
    let sid_name = b"Sid".map(u16::from);
    let last = |full: &[u16]| -> Result<Vec<u16>, NtStatus> {
        let name = full.rsplit(|&c| c == u16::from(b'\\')).next().unwrap_or(&[]);
        let mut owned = Vec::new();
        owned.try_extend_from_slice(name).map_err(nomem)?;
        Ok(owned)
    };
    registry::with(|r| {
        let relative = registry::Registry::absolute(&path)?;
        let Ok(root) = r.lookup(registry::ROOT, relative) else { return Ok(()) };
        for d in 0.. {
            let Ok(domain) = r.subkey(root, d) else { break };
            let domain_name = last(&r.full_name(domain)?)?;
            if let Ok(v) = r.value(domain, &sid_name) {
                let mut sid = Vec::new();
                sid.try_extend_from_slice(&v.data).map_err(nomem)?;
                let mut d = Vec::new();
                d.try_extend_from_slice(&domain_name).map_err(nomem)?;
                out.try_push((sid, d, Vec::new())).map_err(nomem)?;
            }
            for a in 0.. {
                let Ok(account) = r.subkey(domain, a) else { break };
                let Ok(v) = r.value(account, &sid_name) else { continue };
                let mut sid = Vec::new();
                sid.try_extend_from_slice(&v.data).map_err(nomem)?;
                let mut d = Vec::new();
                d.try_extend_from_slice(&domain_name).map_err(nomem)?;
                out.try_push((sid, d, last(&r.full_name(account)?)?)).map_err(nomem)?;
            }
        }
        Ok(())
    })?;
    Ok(out)
}

/// The SID of local account RID `rid`.
pub fn user_sid(rid: u32) -> Sid {
    Sid::new(5, &[MACHINE[0], MACHINE[1], MACHINE[2], MACHINE[3], rid])
}

/// LogonUserW's logon: the password checked (STATUS_LOGON_FAILURE for an
/// unknown user, a wrong password or another domain), a primary token
/// in a new logon session. With no password: an S4U logon (the caller
/// checked SeTcbPrivilege).
pub fn logon(
    name: &[u16],
    domain: &[u16],
    password: Option<&[u16]>,
    kind: u32,
) -> Result<TokenData, NtStatus> {
    let local = domain.is_empty() || same_ascii(domain, ".") || same_ascii(domain, "GALA");
    if !local {
        return Err(LOGON_FAILURE);
    }
    // The logon type's groups (an unknown type is invalid).
    let groups = logon_groups(kind)?;
    let (rid, hash, admin) = account(name)?;
    if let Some(password) = password
        && nt_hash(password)? != hash
    {
        return Err(LOGON_FAILURE);
    }
    let data = TokenData::standard_user(user_sid(rid), token::next_luid(), &groups)?;
    if admin { data.administrator() } else { Ok(data) }
}

/// The standard user's groups, with the logon type's instead of
/// INTERACTIVE and without CONSOLE LOGON (not the console session's
/// logon); LOCAL only for logons on this machine's console or batch.
fn logon_groups(kind: u32) -> Result<Vec<Group>, NtStatus> {
    let type_sid = match kind {
        INTERACTIVE => Sid::new(5, &[4]),
        NETWORK | NETWORK_CLEARTEXT => Sid::new(5, &[2]),
        BATCH => Sid::new(5, &[3]),
        SERVICE => Sid::new(5, &[6]),
        _ => return Err(NtStatus::INVALID_PARAMETER),
    };
    let mut groups = Vec::new();
    for g in token::GROUPS {
        let console = g.sid == Sid::new(2, &[1]);
        let interactive = g.sid == Sid::new(5, &[4]);
        let local_group = g.sid == Sid::new(2, &[0]);
        if console || (local_group && matches!(kind, NETWORK | NETWORK_CLEARTEXT)) {
            continue;
        }
        let g = if interactive { Group { sid: type_sid, attributes: g.attributes } } else { g };
        groups.try_push(g).map_err(|_| NtStatus::NO_MEMORY)?;
    }
    Ok(groups)
}

/// Appends `text` (ASCII) to `out`.
fn push_ascii(out: &mut Vec<u16>, text: &str) -> Result<(), NtStatus> {
    for c in text.encode_utf16() {
        out.try_push(c).map_err(|_| NtStatus::NO_MEMORY)?;
    }
    Ok(())
}

/// Appends `v` in decimal to `out`.
fn push_decimal(out: &mut Vec<u16>, v: u64) -> Result<(), NtStatus> {
    let mut digits = [0u16; 20];
    let (mut n, mut v) = (0, v);
    loop {
        digits[n] = u16::from(b'0') + (v % 10) as u16;
        n += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    for &d in digits[..n].iter().rev() {
        out.try_push(d).map_err(|_| NtStatus::NO_MEMORY)?;
    }
    Ok(())
}

/// `sid` as text (S-1-5-...), appended to `out`.
fn push_sid(out: &mut Vec<u16>, sid: &Sid) -> Result<(), NtStatus> {
    let mut b = [0u8; 68];
    sid.write(&mut b);
    let authority = b[2..8].iter().fold(0u64, |a, &x| a << 8 | u64::from(x));
    push_ascii(out, "S-1-")?;
    push_decimal(out, authority)?;
    for i in 0..usize::from(b[1]) {
        let at = 8 + 4 * i;
        push_ascii(out, "-")?;
        push_decimal(out, u64::from(u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])))?;
    }
    Ok(())
}

/// A virtual account's service logon (LogonUserExExW with
/// LOGON32_PROVIDER_VIRTUAL): `domain\name` must be mapped
/// (LsaManageSidNameMapping keeps mappings under
/// `HKLM\SAM\Gala\Mappings`), and the mapped SID must hold
/// SeServiceLogonRight (`HKLM\SAM\Gala\Rights\<SID>`,
/// LsaAddAccountRights) or the logon is STATUS_LOGON_TYPE_NOT_GRANTED.
/// The token: the standard user's groups with SERVICE, no password.
pub fn virtual_logon(name: &[u16], domain: &[u16], kind: u32) -> Result<TokenData, NtStatus> {
    if kind != SERVICE {
        return Err(LOGON_TYPE_NOT_GRANTED);
    }
    let separator = u16::from(b'\\');
    if name.is_empty()
        || domain.is_empty()
        || name.contains(&separator)
        || domain.contains(&separator)
    {
        return Err(LOGON_FAILURE);
    }
    let mut path = Vec::new();
    push_ascii(&mut path, "\\Registry\\Machine\\SAM\\Gala\\Mappings\\")?;
    path.try_extend_from_slice(domain).map_err(|_| NtStatus::NO_MEMORY)?;
    path.try_push(separator).map_err(|_| NtStatus::NO_MEMORY)?;
    path.try_extend_from_slice(name).map_err(|_| NtStatus::NO_MEMORY)?;
    let sid_value = b"Sid".map(u16::from);
    let sid = registry::with(|r| {
        let relative = registry::Registry::absolute(&path)?;
        let id = r.lookup(registry::ROOT, relative).map_err(|_| LOGON_FAILURE)?;
        let v = r.value(id, &sid_value).map_err(|_| LOGON_FAILURE)?;
        Sid::parse(&v.data).ok_or(LOGON_FAILURE)
    })?;
    let mut rights = Vec::new();
    push_ascii(&mut rights, "\\Registry\\Machine\\SAM\\Gala\\Rights\\")?;
    push_sid(&mut rights, &sid)?;
    let right = b"SeServiceLogonRight".map(u16::from);
    registry::with(|r| {
        let relative = registry::Registry::absolute(&rights)?;
        let id = r.lookup(registry::ROOT, relative).map_err(|_| LOGON_TYPE_NOT_GRANTED)?;
        r.value(id, &right).map(|_| ()).map_err(|_| LOGON_TYPE_NOT_GRANTED)
    })?;
    let groups = logon_groups(SERVICE)?;
    TokenData::standard_user(sid, token::next_luid(), &groups)
}

/// A SID from its text (`S-1-<authority>-<sub>...`), for authorities
/// below 256 (all of NT's).
pub fn parse_sid_text(text: &[u16]) -> Option<Sid> {
    let head = b"S-1-".map(u16::from);
    let rest = text.strip_prefix(&head[..])?;
    let mut numbers = [0u32; 16];
    let mut n = 0;
    for part in rest.split(|&c| c == u16::from(b'-')) {
        if part.is_empty() || part.len() > 10 {
            return None;
        }
        let mut v = 0u64;
        for &c in part {
            let d = c.checked_sub(u16::from(b'0')).filter(|&d| d < 10)?;
            v = v * 10 + u64::from(d);
        }
        *numbers.get_mut(n)? = u32::try_from(v).ok()?;
        n += 1;
    }
    let authority = u8::try_from(*numbers.first()?).ok()?;
    (n >= 1).then(|| Sid::new(authority, &numbers[1..n]))
}

/// Profiles the boot put in place: every ProfileList entry whose
/// ProfileImagePath is a directory C:\Users\<name> that boot modules
/// made gets the descriptor a profile has on Windows (as
/// LoadUserProfileW makes it): owner the user, full control for the
/// user, SYSTEM and Administrators, inherited by everything in it, so
/// its files are the user's (sshd checks authorized_keys for that).
pub fn assign_boot_profiles() -> Result<(), NtStatus> {
    use super::security::{
        self, CONTAINER_INHERIT_ACE, Descriptor, INHERITED_ACE, OBJECT_INHERIT_ACE,
        SE_DACL_AUTO_INHERITED, SE_DACL_PRESENT,
    };
    use crate::fs::ramfs;
    const FILE_ALL_ACCESS: u32 = 0x001f_01ff;
    const ADMINISTRATORS: Sid = Sid::new(5, &[32, 544]);
    let mut profiles: Vec<(Sid, Vec<u16>)> = Vec::new();
    let mut list = Vec::new();
    push_ascii(
        &mut list,
        "\\Registry\\Machine\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList",
    )?;
    let image = b"ProfileImagePath".map(u16::from);
    let prefix = b"c:\\users\\".map(u16::from);
    let lower = |c: u16| if (0x41..=0x5a).contains(&c) { c + 0x20 } else { c };
    registry::with(|r| {
        let relative = registry::Registry::absolute(&list)?;
        let Ok(id) = r.lookup(registry::ROOT, relative) else { return Ok(()) };
        for index in 0.. {
            let Ok(key) = r.subkey(id, index) else { break };
            let name = r.full_name(key)?;
            let text = name.rsplit(|&c| c == u16::from(b'\\')).next().unwrap_or(&[]);
            let (Some(sid), Ok(v)) = (parse_sid_text(text), r.value(key, &image)) else {
                continue;
            };
            // REG_SZ / REG_EXPAND_SZ: UTF-16LE, NUL-terminated.
            let mut path = Vec::new();
            for c in v.data.chunks_exact(2).map(|b| u16::from_le_bytes([b[0], b[1]])) {
                if c == 0 {
                    break;
                }
                path.try_push(c).map_err(|_| NtStatus::NO_MEMORY)?;
            }
            let same = path.len() > prefix.len()
                && path[..prefix.len()].iter().zip(&prefix).all(|(&a, &b)| lower(a) == b);
            let rest = &path[prefix.len().min(path.len())..];
            if same && !rest.contains(&u16::from(b'\\')) {
                let mut dir = Vec::new();
                dir.try_extend_from_slice(rest).map_err(|_| NtStatus::NO_MEMORY)?;
                profiles.try_push((sid, dir)).map_err(|_| NtStatus::NO_MEMORY)?;
            }
        }
        Ok(())
    })?;
    let users = b"Users".map(u16::from);
    for (sid, dir) in profiles {
        let all = |flags: u8| {
            security::allow_acl(&[
                (FILE_ALL_ACCESS, sid, flags),
                (FILE_ALL_ACCESS, token::LOCAL_SYSTEM, flags),
                (FILE_ALL_ACCESS, ADMINISTRATORS, flags),
            ])
        };
        let descriptor = |control: u16, dacl: Vec<u8>| {
            Descriptor {
                control: SE_DACL_PRESENT | control,
                owner: Some(sid),
                group: Some(token::LOCAL_SYSTEM),
                dacl: Some(dacl),
                sacl: None,
            }
            .to_bytes(u32::MAX)
        };
        let inherit = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
        let top = descriptor(SE_DACL_AUTO_INHERITED, all(inherit)?)?;
        let sub_dir = descriptor(SE_DACL_AUTO_INHERITED, all(inherit | INHERITED_ACE)?)?;
        let sub_file = descriptor(SE_DACL_AUTO_INHERITED, all(INHERITED_ACE)?)?;
        super::file::with_fs(|fs| {
            let Ok(root) = fs.resolve(ramfs::ROOT, &[&users, &dir]) else { return Ok(()) };
            let mut pending = Vec::new();
            pending.try_push(root).map_err(|_| NtStatus::NO_MEMORY)?;
            while let Some(node) = pending.pop() {
                let is_dir = fs.node(node).is_some_and(ramfs::Node::is_dir);
                let bytes = if node == root {
                    &top
                } else if is_dir {
                    &sub_dir
                } else {
                    &sub_file
                };
                let mut copy = Vec::new();
                copy.try_extend_from_slice(bytes).map_err(|_| NtStatus::NO_MEMORY)?;
                let _ = fs.set_security(node, copy);
                if is_dir && let Ok(children) = fs.list(node) {
                    for c in children {
                        pending.try_push(c).map_err(|_| NtStatus::NO_MEMORY)?;
                    }
                }
            }
            Ok(())
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> alloc::string::String {
        let digits = b"0123456789abcdef";
        let mut s = alloc::string::String::new();
        for x in b {
            s.push(char::from(digits[usize::from(x >> 4)]));
            s.push(char::from(digits[usize::from(x & 15)]));
        }
        s
    }

    #[test]
    fn md5_and_ntlmv2_vectors() {
        // RFC 1321's test suite.
        let md5 = |d: &[u8]| {
            let mut h = Md5::new();
            h.update(d);
            h.finish()
        };
        assert_eq!(hex(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            hex(&md5(
                b"12345678901234567890123456789012345678901234567890123456789012345678901234567890"
            )),
            "57edf4a22be3c955ac49da2e2107b67a"
        );
        // RFC 2202's HMAC-MD5 case 2 is keyed by 4 bytes; ours take 16:
        // case 1 (key 0x0b x 16, "Hi There").
        assert_eq!(hex(&hmac_md5(&[0x0b; 16], &[b"Hi There"])), "9294727a3638bb1c13f48ef8158bfc9d");
        // [MS-NLMP] 4.2.4: user "User", domain "Domain", password
        // "Password", server challenge 0123456789abcdef, client challenge
        // aa x 8, time 0, the server's AV pairs (NetBIOS domain "Domain",
        // computer "Server").
        let units = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
        let hash = nt_hash(&units("Password")).unwrap();
        let mut blob = Vec::new();
        blob.extend_from_slice(&[1, 1, 0, 0, 0, 0, 0, 0]);
        blob.extend_from_slice(&[0; 8]);
        blob.extend_from_slice(&[0xaa; 8]);
        blob.extend_from_slice(&[0; 4]);
        for (id, value) in [(2u16, "Domain"), (1, "Server")] {
            blob.extend_from_slice(&id.to_le_bytes());
            blob.extend_from_slice(&12u16.to_le_bytes());
            for c in value.encode_utf16() {
                blob.extend_from_slice(&c.to_le_bytes());
            }
        }
        blob.extend_from_slice(&[0; 4]);
        blob.extend_from_slice(&[0; 4]);
        let challenge = [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef];
        let mut response = Vec::new();
        response.extend_from_slice(&[0; 16]);
        response.extend_from_slice(&blob);
        let (user, domain) = (units("User"), units("Domain"));
        // A wrong proof is refused...
        assert_eq!(ntlmv2_check(&hash, &user, &domain, &challenge, &response), None);
        // ...and [MS-NLMP]'s NTProofStr gives its SessionBaseKey.
        let proof = [
            0x68, 0xcd, 0x0a, 0xb8, 0x51, 0xe5, 0x1c, 0x96, 0xaa, 0xbc, 0x92, 0x7b, 0xeb, 0xef,
            0x6a, 0x1c,
        ];
        response[..16].copy_from_slice(&proof);
        let key = ntlmv2_check(&hash, &user, &domain, &challenge, &response).unwrap();
        assert_eq!(hex(&key), "8de40ccadbc14a82f15cb0ad0de95ca3");
        // The user's name is upper-cased; the domain is not.
        assert!(ntlmv2_check(&hash, &units("uSeR"), &domain, &challenge, &response).is_some());
        assert!(ntlmv2_check(&hash, &user, &units("DOMAIN"), &challenge, &response).is_none());
        // Too short to be an NTLMv2 response.
        assert!(ntlmv2_check(&hash, &user, &domain, &challenge, &response[..40]).is_none());
    }

    #[test]
    fn md4_vectors() {
        // RFC 1320's test suite.
        assert_eq!(hex(&md4(b"")), "31d6cfe0d16ae931b73c59d7e0c089c0");
        assert_eq!(hex(&md4(b"abc")), "a448017aaf21d8525fc10ae87aa6729d");
        assert_eq!(hex(&md4(b"message digest")), "d9130a8164549fe818874806e1c7014b");
        assert_eq!(
            hex(&md4(
                b"12345678901234567890123456789012345678901234567890123456789012345678901234567890"
            )),
            "e33b4ddc9c38f2199c3e7b164fcc0536"
        );
        let mut password = Vec::new();
        for c in "Gala-Test-1".encode_utf16() {
            password.try_push(c).unwrap();
        }
        assert_eq!(hex(&nt_hash(&password).unwrap()), "cf21ae340740f8506d56b0bfd82d7a8e");
    }
}
