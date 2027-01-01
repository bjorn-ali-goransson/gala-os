//! A release staged by gala's updater (ROADMAP R8 and R9, ARCHITECTURE
//! "Chain of trust" and "The updater"): the checks the kernel makes on a
//! new release's manifest and kernel before it holds them for a handover.
//! Pure and allocation-free (host tests below); `trust::stage` keeps what
//! passes.
//!
//! The update feed's TUF metadata has been checked by the updater in user
//! mode; this is the kernel's own check of the same release, by the key
//! built into the running kernel, so a feed signed with keys an attacker
//! holds still cannot hand the machine to a kernel the release key did not
//! sign.

use super::manifest::{self, Entry, Manifest, ManifestError};

/// The path a release's kernel has in its manifest.
pub const KERNEL_PATH: &str = "/boot/kernel";

/// Why a staged release is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StageError {
    /// The manifest itself: another key, a bad signature, damage, or a
    /// release below the rollback floor (`ManifestError::BelowFloor`).
    Manifest(ManifestError),
    /// Not newer than the release that runs.
    NotNewer { release: u64, running: u64 },
    /// The manifest lists no `KERNEL_PATH`.
    NoKernel { release: u64 },
    /// The kernel given is not the one the manifest lists (its size and
    /// the start of its SHA-256).
    KernelNotListed { release: u64, size: u64, sha256: [u8; 8] },
}

impl core::fmt::Display for StageError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            StageError::Manifest(e) => write!(f, "its manifest is refused: {e}"),
            StageError::NotNewer { release, running } => {
                write!(f, "release {release} is not newer than the running release {running}")
            }
            StageError::NoKernel { release } => {
                write!(f, "the manifest of release {release} lists no {KERNEL_PATH}")
            }
            StageError::KernelNotListed { release, size, sha256 } => {
                write!(
                    f,
                    "the kernel given is not the {KERNEL_PATH} of release {release} (SHA-256 "
                )?;
                for b in sha256 {
                    write!(f, "{b:02x}")?;
                }
                write!(f, "..., {size} bytes)")
            }
        }
    }
}

/// What the running machine holds to: the release that runs and the
/// rollback floor (the higher of the disk's and the running manifest's).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Running {
    pub release: u64,
    pub floor: u64,
}

/// Checks a staged release: `bytes` must be a manifest signed by `key`,
/// at or above `running.floor` and newer than `running.release`, whose
/// `KERNEL_PATH` is `kernel_size` bytes hashing to `kernel_sha256`.
/// Answers the verified manifest and its kernel's entry.
pub fn check<'a>(
    bytes: &'a [u8],
    key: &[u8; 32],
    running: Running,
    kernel_size: u64,
    kernel_sha256: &[u8; 32],
) -> Result<(Manifest<'a>, Entry<'a>), StageError> {
    let m = manifest::verify(bytes, key).map_err(StageError::Manifest)?;
    m.allowed_above(running.floor).map_err(StageError::Manifest)?;
    if m.release <= running.release {
        return Err(StageError::NotNewer { release: m.release, running: running.release });
    }
    let entry = m
        .entries()
        .find(|e| e.path == KERNEL_PATH)
        .ok_or(StageError::NoKernel { release: m.release })?;
    if entry.size != kernel_size || entry.sha256 != *kernel_sha256 {
        let mut start = [0u8; 8];
        start.copy_from_slice(&kernel_sha256[..8]);
        return Err(StageError::KernelNotListed {
            release: m.release,
            size: kernel_size,
            sha256: start,
        });
    }
    Ok((m, entry))
}

/// The rollback floor and highest release the disk keeps once a release
/// that came by a handover has passed its updater's self-check:
/// `running` (the release that runs now), and `installed` (the release
/// the boot volume's loader boots, which a cold boot runs: the new one
/// once the commit has switched the loader to it, the old one where only
/// a kernel came). The highest release seen is the running one; the
/// floor is the running manifest's, but never above the installed
/// release, or the next cold boot would be refused.
pub fn committed_floor(running: &Manifest<'_>, installed: u64) -> (u64, u64) {
    (running.floor.min(installed), running.release)
}

#[cfg(test)]
mod tests {
    use super::super::sha256;
    use super::*;
    use ed25519_compact::{KeyPair, Seed};
    use manifest::{Header, encode, encoded_len, key_id};
    use std::vec::Vec;

    fn keys(seed: u8) -> KeyPair {
        KeyPair::from_seed(Seed::new([seed; 32]))
    }

    const KERNEL: &[u8] = b"the next kernel";

    fn release(pair: &KeyPair, release: u64, floor: u64, path: &str) -> Vec<u8> {
        let entries = [Entry {
            path,
            size: KERNEL.len() as u64,
            sha256: sha256::digest(KERNEL),
            pages_sha256: Some([0; 32]),
        }];
        let header = Header { release, floor, key_id: key_id(&pair.pk) };
        let mut out = std::vec![0u8; encoded_len(&entries)];
        encode(&mut out, &header, &entries, |m| *pair.sk.sign(m, None)).unwrap();
        out
    }

    const RUNNING: Running = Running { release: 2, floor: 2 };

    fn staged(bytes: &[u8], key: &KeyPair, kernel: &[u8]) -> Result<(u64, u64), StageError> {
        check(bytes, &key.pk, RUNNING, kernel.len() as u64, &sha256::digest(kernel))
            .map(|(m, _)| (m.release, m.floor))
    }

    #[test]
    fn the_next_release_signed_by_the_release_key_is_taken() {
        let key = keys(1);
        let m = release(&key, 3, 3, KERNEL_PATH);
        assert_eq!(staged(&m, &key, KERNEL), Ok((3, 3)));
        // A release that names a lower floor (allowing a way back) too.
        let m = release(&key, 5, 2, KERNEL_PATH);
        assert_eq!(staged(&m, &key, KERNEL), Ok((5, 2)));
    }

    #[test]
    fn another_key_is_refused() {
        let (ours, theirs) = (keys(1), keys(2));
        let m = release(&theirs, 3, 3, KERNEL_PATH);
        assert_eq!(
            staged(&m, &ours, KERNEL),
            Err(StageError::Manifest(ManifestError::Key {
                found: key_id(&theirs.pk),
                trusted: key_id(&ours.pk)
            }))
        );
        // The key id of ours, the signature of another key.
        let mut forged = release(&theirs, 3, 3, KERNEL_PATH);
        forged[32..40].copy_from_slice(&key_id(&ours.pk).to_le_bytes());
        assert_eq!(
            staged(&forged, &ours, KERNEL),
            Err(StageError::Manifest(ManifestError::Signature))
        );
    }

    #[test]
    fn below_the_floor_and_not_newer_are_refused() {
        let key = keys(1);
        let m = release(&key, 1, 1, KERNEL_PATH);
        assert_eq!(
            staged(&m, &key, KERNEL),
            Err(StageError::Manifest(ManifestError::BelowFloor { release: 1, floor: 2 }))
        );
        let m = release(&key, 2, 2, KERNEL_PATH);
        assert_eq!(staged(&m, &key, KERNEL), Err(StageError::NotNewer { release: 2, running: 2 }));
    }

    #[test]
    fn the_kernel_must_be_the_manifests() {
        let key = keys(1);
        let m = release(&key, 3, 3, "/boot/hello.exe");
        assert_eq!(staged(&m, &key, KERNEL), Err(StageError::NoKernel { release: 3 }));
        let m = release(&key, 3, 3, KERNEL_PATH);
        let other = b"another kernel!";
        let mut start = [0u8; 8];
        start.copy_from_slice(&sha256::digest(other)[..8]);
        assert_eq!(
            staged(&m, &key, other),
            Err(StageError::KernelNotListed { release: 3, size: 15, sha256: start })
        );
    }

    #[test]
    fn the_floor_follows_the_installed_release() {
        let key = keys(1);
        let bytes = release(&key, 4, 4, KERNEL_PATH);
        let m = manifest::verify(&bytes, &key.pk).unwrap();
        // The kernel alone came by the handover (a disk whose boot files
        // are not in release directories): the loader still boots release
        // 2, so a cold boot must still be allowed to run it.
        assert_eq!(committed_floor(&m, 2), (2, 4));
        // The commit switched the loader to release 4: its floor holds.
        assert_eq!(committed_floor(&m, 4), (4, 4));
    }
}
