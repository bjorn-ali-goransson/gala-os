//! App containers (docs/SECURITY.md, "App containers"): the sandbox
//! Windows 8 brought. A program in one is its package's as much as its
//! user's: what it opens has to be granted to its user and, once more, to
//! its package, to any package or to a capability it was started with
//! (`security::access_check`). Its token says so ([`Container`], made by
//! NtCreateLowBoxToken), and so do the tokens made from that one. What it
//! names, it names in directories of the package's own, which are there as
//! long as a token of the package is.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};

use super::object::NamePin;
use super::status::NtStatus;
use super::token::{Group, SE_GROUP_ENABLED, Sid, copy};
use crate::mm::heap::TryVec;
use crate::sync::IrqMutex;

/// ALL APPLICATION PACKAGES: every container's but a less privileged one's.
pub const ALL_PACKAGES: Sid = Sid::new(15, &[2, 1]);
/// ALL RESTRICTED APPLICATION PACKAGES: every container's.
pub const ALL_RESTRICTED_PACKAGES: Sid = Sid::new(15, &[2, 2]);

/// The most capabilities a token takes (Windows takes 2000 and more): each
/// entry of an ACL is looked up among them.
pub const MAX_CAPABILITIES: usize = 1024;
/// The most directories it keeps, as on Windows.
pub const MAX_DIRECTORIES: usize = 10;

/// Whether `sid` is a package's (S-1-15-2- and seven sub-authorities, a
/// child package's eleven) or something like it, not S-1-15-2-1.
pub fn names_a_package(sid: &Sid) -> bool {
    sid.packages().is_some_and(|rest| rest.len() > 1)
}

/// The packages there are tokens of: the SID, the number and how many
/// tokens have it.
static PACKAGES: IrqMutex<Vec<(Sid, u32, usize)>> = IrqMutex::named("nt.packages", Vec::new());

/// The package a token is of. All tokens of a package have one number
/// (TokenAppContainerNumber), which goes with the last of them.
pub struct Package {
    sid: Sid,
    number: u32,
}

impl Package {
    fn new(sid: Sid) -> Result<Package, NtStatus> {
        static LAST: AtomicU32 = AtomicU32::new(0);
        let mut all = PACKAGES.lock();
        if let Some((_, number, tokens)) = all.iter_mut().find(|p| p.0 == sid) {
            *tokens += 1;
            return Ok(Package { sid, number: *number });
        }
        let number = LAST.fetch_add(1, Ordering::Relaxed) + 1;
        all.try_push((sid, number, 1)).map_err(|_| NtStatus::NO_MEMORY)?;
        Ok(Package { sid, number })
    }

    pub fn sid(&self) -> &Sid {
        &self.sid
    }

    pub fn number(&self) -> u32 {
        self.number
    }
}

impl Drop for Package {
    fn drop(&mut self) {
        let mut all = PACKAGES.lock();
        if let Some(i) = all.iter().position(|p| p.0 == self.sid) {
            all[i].2 -= 1;
            if all[i].2 == 0 {
                all.swap_remove(i);
            }
        }
    }
}

/// A package's SID in an event, nothing for a program in no container.
pub struct Name<'a>(pub Option<&'a Sid>);

impl core::fmt::Display for Name<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.0.map_or(Ok(()), |sid| sid.fmt(f))
    }
}

/// What makes a token an app container's.
pub struct Container {
    pub package: Package,
    /// TokenCapabilities, with the attributes they were given with.
    pub capabilities: Vec<Group>,
    /// PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT: what is for ALL
    /// APPLICATION PACKAGES is not for it.
    pub less_privileged: bool,
    /// The package's directories of named objects, kept as a handle to each
    /// would.
    directories: Vec<NamePin>,
}

impl Container {
    /// `package`'s, with `capabilities`: STATUS_INVALID_PARAMETER unless
    /// they are SIDs of the kind, no capability there twice.
    pub fn new(
        package: Sid,
        capabilities: Vec<Group>,
        directories: Vec<NamePin>,
    ) -> Result<Container, NtStatus> {
        match package.packages() {
            Some(rest) if matches!(rest.len(), 7 | 11) => {}
            Some(_) => return Err(NtStatus::INVALID_PACKAGE_SID_LENGTH),
            None => return Err(NtStatus::INVALID_PARAMETER),
        }
        let mut sorted = copy(&capabilities)?;
        sorted.sort_unstable_by_key(|c| c.sid);
        if sorted.iter().any(|c| !c.sid.is_capability())
            || sorted.windows(2).any(|c| c[0].sid == c[1].sid)
        {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let package = Package::new(package)?;
        Ok(Container { package, capabilities, less_privileged: false, directories })
    }

    pub fn try_clone(&self) -> Result<Container, NtStatus> {
        let mut directories = Vec::new();
        for d in &self.directories {
            directories.try_push(NamePin::new((**d).clone())).map_err(|_| NtStatus::NO_MEMORY)?;
        }
        Ok(Container {
            package: Package::new(self.package.sid)?,
            capabilities: copy(&self.capabilities)?,
            less_privileged: self.less_privileged,
            directories,
        })
    }

    /// Whether what is granted to `sid` is granted to it.
    pub fn is(&self, sid: &Sid) -> bool {
        *sid == self.package.sid
            || *sid == ALL_RESTRICTED_PACKAGES
            || (*sid == ALL_PACKAGES && !self.less_privileged)
            || self
                .capabilities
                .iter()
                .any(|c| c.sid == *sid && c.attributes & SE_GROUP_ENABLED != 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A package of this test's own (they run at the same time).
    fn package(n: u32) -> Sid {
        Sid::new(15, &[2, n, 2, 3, 4, 5, 6, 7])
    }

    fn plain(sid: Sid) -> Result<Container, NtStatus> {
        Container::new(sid, Vec::new(), Vec::new())
    }

    #[test]
    fn a_package_has_one_number_while_it_has_tokens() {
        let a = plain(package(100)).unwrap();
        let b = plain(package(101)).unwrap();
        assert_ne!(a.package.number(), 0);
        assert_ne!(a.package.number(), b.package.number());
        let again = a.try_clone().unwrap();
        let number = a.package.number();
        assert_eq!(again.package.number(), number);
        drop(a);
        assert_eq!(plain(package(100)).unwrap().package.number(), number);
        drop(again);
        assert!(plain(package(100)).unwrap().package.number() > number);
    }

    #[test]
    fn the_sids_are_a_packages_and_capabilities() {
        assert!(plain(Sid::new(15, &[2, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11])).is_ok());
        for (subs, want) in [
            (&[2, 1][..], NtStatus::INVALID_PACKAGE_SID_LENGTH),
            (&[2, 1, 2, 3, 4, 5, 6], NtStatus::INVALID_PACKAGE_SID_LENGTH),
            (&[2, 1, 2, 3, 4, 5, 6, 7, 8], NtStatus::INVALID_PACKAGE_SID_LENGTH),
            (&[3, 1, 2, 3, 4, 5, 6, 7], NtStatus::INVALID_PARAMETER),
        ] {
            assert_eq!(plain(Sid::new(15, subs)).err(), Some(want), "{subs:?}");
        }
        assert_eq!(plain(Sid::new(1, &[0])).err(), Some(NtStatus::INVALID_PARAMETER));
        let of = |sids: &[Sid]| {
            let list: Vec<Group> = sids.iter().map(|&sid| Group { sid, attributes: 4 }).collect();
            Container::new(package(102), list, Vec::new()).err()
        };
        let (client, server) = (Sid::new(15, &[3, 1]), Sid::new(15, &[3, 2]));
        assert_eq!(of(&[server, client]), None);
        assert_eq!(of(&[client, server, client]), Some(NtStatus::INVALID_PARAMETER));
        for none in [Sid::new(1, &[0]), ALL_PACKAGES, Sid::new(15, &[3])] {
            assert_eq!(of(&[client, none]), Some(NtStatus::INVALID_PARAMETER), "{none}");
        }
    }
}
