//! Where the saved profiles live (ROADMAP WF layer 2; ARCHITECTURE
//! "Wireless interfaces and wlanapi"): the registry, so that with
//! `persist` they are kept on C: across boots like every other key
//! (ARCHITECTURE "The registry kept"), as the SCM keeps services and the
//! account database its users.
//!
//! ```text
//! \Registry\Machine\SOFTWARE\gala\Wlan               ProtectKey (REG_BINARY, 32)
//! \Registry\Machine\SOFTWARE\gala\Wlan\{interface}\0000  Flags (REG_DWORD), Profile (REG_SZ)
//! ```
//!
//! One subkey per profile, in preference order; `Profile` is the XML
//! WlanGetProfile gives without the plaintext flag (the key sealed with
//! `ProtectKey`, never in plaintext). Every key here gets a descriptor
//! granting SYSTEM and Administrators alone (enabled, so an elevated
//! token), as wlansvc's store is the service's: a program reads profiles
//! through wlanapi, which decides what it may see. The interface's key
//! existing is what says its profiles were set up: a fresh machine gets
//! the adapter's scripted ones, and a machine whose last profile was
//! deleted keeps none.

use alloc::vec::Vec;

use super::profile::Profile;
use crate::mm::heap::TryVec;
use crate::nt::registry::{self, KEY_ALL_ACCESS, KeyId, Registry};
use crate::nt::security::{self, CONTAINER_INHERIT_ACE, Descriptor, SE_DACL_PRESENT};
use crate::nt::status::NtStatus;
use crate::nt::token::{ADMINISTRATORS, LOCAL_SYSTEM};

const REG_SZ: u32 = 1;
const REG_BINARY: u32 = 3;
const REG_DWORD: u32 = 4;

/// The store's key, below `\Registry`.
const ROOT: [&str; 4] = ["Machine", "SOFTWARE", "gala", "Wlan"];

fn nomem<T>(_: T) -> NtStatus {
    NtStatus::NO_MEMORY
}

fn wide(text: &str) -> Result<Vec<u16>, NtStatus> {
    let mut v = Vec::new();
    v.try_reserve_exact(text.len()).map_err(nomem)?;
    for c in text.encode_utf16() {
        v.try_push(c).map_err(nomem)?;
    }
    Ok(v)
}

/// `{xxxxxxxx-...}` of an interface's GUID.
fn guid_name(guid: &[u8; 16]) -> Result<Vec<u16>, NtStatus> {
    struct Buf([u8; 38], usize);
    impl core::fmt::Write for Buf {
        fn write_str(&mut self, s: &str) -> core::fmt::Result {
            let end = self.1 + s.len();
            self.0.get_mut(self.1..end).ok_or(core::fmt::Error)?.copy_from_slice(s.as_bytes());
            self.1 = end;
            Ok(())
        }
    }
    let mut b = Buf([0; 38], 0);
    core::fmt::Write::write_fmt(&mut b, format_args!("{}", super::GuidText(guid)))
        .map_err(|_| NtStatus::INVALID_PARAMETER)?;
    wide(core::str::from_utf8(&b.0[..b.1]).unwrap_or(""))
}

/// The descriptor of every key of the store: SYSTEM and Administrators,
/// full access, inherited by subkeys; owner SYSTEM.
fn descriptor() -> Result<Vec<u8>, NtStatus> {
    let dacl = security::allow_acl(&[
        (KEY_ALL_ACCESS, LOCAL_SYSTEM, CONTAINER_INHERIT_ACE),
        (KEY_ALL_ACCESS, ADMINISTRATORS, CONTAINER_INHERIT_ACE),
    ])?;
    let d = Descriptor {
        control: SE_DACL_PRESENT,
        owner: Some(LOCAL_SYSTEM),
        group: Some(LOCAL_SYSTEM),
        dacl: Some(dacl),
        sacl: None,
    };
    d.to_bytes(u32::MAX)
}

/// The key `path` names below `\Registry`, made (with the store's
/// descriptor) where it is not there when `create`.
fn key(r: &mut Registry, path: &[&[u16]], create: bool, now: u64) -> Result<KeyId, NtStatus> {
    let mut at = registry::ROOT;
    for (i, component) in path.iter().enumerate() {
        at = match r.lookup(at, component) {
            Ok(k) => k,
            Err(NtStatus::OBJECT_NAME_NOT_FOUND) if create => {
                let (k, _) = r.create(at, component, 0, &[], now)?;
                // `Machine\SOFTWARE` is the boot's: only the store's own
                // keys get its descriptor.
                if i >= 2 {
                    r.set_security(k, descriptor()?)?;
                }
                k
            }
            Err(e) => return Err(e),
        };
    }
    Ok(at)
}

fn root_path() -> Result<[Vec<u16>; 4], NtStatus> {
    Ok([wide(ROOT[0])?, wide(ROOT[1])?, wide(ROOT[2])?, wide(ROOT[3])?])
}

/// The machine's wlan key (`ProtectKey`): the one stored, or `fresh`
/// stored now.
pub fn machine_key(r: &mut Registry, fresh: &[u8; 32], now: u64) -> Result<[u8; 32], NtStatus> {
    let p = root_path()?;
    let parts: [&[u16]; 4] = [&p[0], &p[1], &p[2], &p[3]];
    let id = key(r, &parts, true, now)?;
    let name = wide("ProtectKey")?;
    if let Ok(v) = r.value(id, &name)
        && let Ok(k) = <[u8; 32]>::try_from(v.data.as_slice())
    {
        return Ok(k);
    }
    r.set_value(id, &name, REG_BINARY, fresh, now)?;
    Ok(*fresh)
}

/// One stored profile: its flags and XML.
pub struct Stored {
    pub flags: u32,
    pub xml: Vec<u16>,
}

/// The interface's stored profiles in order; None if it has never had
/// any stored (a fresh machine).
pub fn load(r: &mut Registry, guid: &[u8; 16]) -> Result<Option<Vec<Stored>>, NtStatus> {
    let p = root_path()?;
    let g = guid_name(guid)?;
    let parts: [&[u16]; 5] = [&p[0], &p[1], &p[2], &p[3], &g];
    let id = match key(r, &parts, false, 0) {
        Ok(id) => id,
        Err(NtStatus::OBJECT_NAME_NOT_FOUND) => return Ok(None),
        Err(e) => return Err(e),
    };
    let (flags_name, xml_name) = (wide("Flags")?, wide("Profile")?);
    let mut out = Vec::new();
    // Subkeys come in name order: 0000, 0001, ...
    for index in 0.. {
        let Ok(sub) = r.subkey(id, index) else { break };
        let flags = r
            .value(sub, &flags_name)
            .ok()
            .and_then(|v| v.data.get(..4)?.try_into().ok())
            .map_or(0, u32::from_le_bytes);
        let Ok(v) = r.value(sub, &xml_name) else { continue };
        let mut xml = Vec::new();
        xml.try_reserve_exact(v.data.len() / 2).map_err(nomem)?;
        for pair in v.data.chunks_exact(2) {
            let c = u16::from_le_bytes([pair[0], pair[1]]);
            if c == 0 {
                break;
            }
            let _ = xml.try_push(c);
        }
        out.try_push(Stored { flags, xml }).map_err(nomem)?;
    }
    Ok(Some(out))
}

/// Stores the interface's profiles, in order, in place of what was.
pub fn save(
    r: &mut Registry,
    guid: &[u8; 16],
    profiles: &[Profile],
    now: u64,
) -> Result<(), NtStatus> {
    let p = root_path()?;
    let g = guid_name(guid)?;
    let parts: [&[u16]; 5] = [&p[0], &p[1], &p[2], &p[3], &g];
    let id = key(r, &parts, true, now)?;
    while let Ok(sub) = r.subkey(id, 0) {
        r.delete_key(sub, now)?;
    }
    let (flags_name, xml_name) = (wide("Flags")?, wide("Profile")?);
    for (i, profile) in profiles.iter().enumerate() {
        let digits = [
            u16::from(b'0' + (i / 1000 % 10) as u8),
            u16::from(b'0' + (i / 100 % 10) as u8),
            u16::from(b'0' + (i / 10 % 10) as u8),
            u16::from(b'0' + (i % 10) as u8),
        ];
        let (sub, _) = r.create(id, &digits, 0, &[], now)?;
        r.set_security(sub, descriptor()?)?;
        r.set_value(sub, &flags_name, REG_DWORD, &profile.flags.to_le_bytes(), now)?;
        let xml = profile.to_xml(None).map_err(|_| NtStatus::NO_MEMORY)?;
        let mut data = Vec::new();
        data.try_reserve_exact(2 * xml.len() + 2).map_err(nomem)?;
        for c in xml.iter().chain(&[0]) {
            let _ = data.try_extend_from_slice(&c.to_le_bytes());
        }
        r.set_value(sub, &xml_name, REG_SZ, &data, now)?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::disallowed_methods, clippy::disallowed_macros)]
mod tests {
    use super::super::profile::tests::profile_xml;
    use super::*;

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn tree() -> Registry {
        let mut r = Registry::new().unwrap();
        let machine = r.lookup(registry::ROOT, &w("MACHINE")).unwrap();
        r.create(machine, &w("SOFTWARE"), 0, &[], 0).unwrap();
        r
    }

    #[test]
    fn profiles_go_in_and_come_back_in_order() {
        let mut r = tree();
        let guid = [1u8; 16];
        assert!(load(&mut r, &guid).unwrap().is_none());
        let machine = machine_key(&mut r, &[3; 32], 1).unwrap();
        // The key stays the first one stored.
        assert_eq!(machine_key(&mut r, &[4; 32], 2).unwrap(), [3; 32]);
        let mk = |name: &str| {
            let xml = profile_xml(name, "net", "WPA2PSK", "AES", Some("pass-phrase"));
            Profile::from_xml(&w(&xml), 2, &machine, &[5; 16]).unwrap()
        };
        save(&mut r, &guid, &[mk("b"), mk("a")], 3).unwrap();
        let back = load(&mut r, &guid).unwrap().unwrap();
        assert_eq!(back.len(), 2);
        assert_eq!(back[1].flags, 2);
        let first = Profile::from_xml(&back[0].xml, back[0].flags, &machine, &[0; 16]).unwrap();
        assert_eq!(first.name, w("b"));
        let text = alloc::string::String::from_utf16(&back[0].xml).unwrap();
        assert!(!text.contains("pass-phrase"));
        // Saved again with fewer: the rest are gone; with none, the
        // interface's key stays (no profiles, not a fresh machine).
        save(&mut r, &guid, &[], 4).unwrap();
        assert_eq!(load(&mut r, &guid).unwrap().unwrap().len(), 0);
    }

    #[test]
    fn the_store_is_for_system_and_administrators() {
        let mut r = tree();
        machine_key(&mut r, &[3; 32], 1).unwrap();
        let p = root_path().unwrap();
        let parts: [&[u16]; 4] = [&p[0], &p[1], &p[2], &p[3]];
        let id = key(&mut r, &parts, false, 0).unwrap();
        let sd = Descriptor::parse(r.security(id).unwrap().0.unwrap()).unwrap();
        assert_eq!(sd.owner, Some(LOCAL_SYSTEM));
        // SOFTWARE itself is left as the boot made it.
        let software = key(&mut r, &parts[..2], false, 0).unwrap();
        assert!(r.security(software).unwrap().0.is_none());
    }
}
