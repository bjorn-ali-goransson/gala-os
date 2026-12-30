//! The server's TLS identity: a P-256 key and a certificate it signs
//! itself, made on the first start and kept in a file, so that a client
//! that chose to trust it sees the same one next time. Nothing vouches
//! for it: whoever connects compares the fingerprint galavm logs.

use std::path::{Path, PathBuf};

use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

use super::der::{self, BIT_STRING, OCTETS, SEQUENCE, element};

pub struct Identity {
    /// The key, as PKCS #8.
    pub key: Vec<u8>,
    pub certificate: Vec<u8>,
    /// The certificate's subjectPublicKey, which CredSSP binds the login
    /// to.
    pub public: Vec<u8>,
}

/// Where the identity is kept unless the command line says.
pub fn default_path() -> Option<PathBuf> {
    let home = |v: &str| std::env::var_os(v).filter(|v| !v.is_empty()).map(PathBuf::from);
    let dir = if cfg!(windows) {
        home("LOCALAPPDATA")?
    } else {
        home("XDG_DATA_HOME").or_else(|| Some(home("HOME")?.join(".local/share")))?
    };
    Some(dir.join("galavm").join("rdp-identity"))
}

impl Identity {
    /// The identity in `path`, made there if the file is not; true: made.
    pub fn at(path: &Path) -> Result<(Identity, bool), String> {
        let failed = |what: &str, e: String| format!("{}: {what}: {e}", path.display());
        match std::fs::read(path) {
            Ok(kept) => {
                Ok((Identity::read(&kept).map_err(|e| failed("no RDP identity", e))?, false))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let made = Identity::make()?;
                if let Some(dir) = path.parent() {
                    std::fs::create_dir_all(dir)
                        .map_err(|e| failed("its folder", e.to_string()))?;
                }
                let kept = element(
                    SEQUENCE,
                    &[&element(OCTETS, &[&made.key]), &element(OCTETS, &[&made.certificate])],
                );
                write_private(path, &kept).map_err(|e| failed("writing it", e.to_string()))?;
                Ok((made, true))
            }
            Err(e) => Err(failed("reading it", e.to_string())),
        }
    }

    fn read(kept: &[u8]) -> Result<Identity, String> {
        let parts = |mut kept: &[u8]| {
            let mut s = der::take(&mut kept, SEQUENCE)?;
            Some((der::take(&mut s, OCTETS)?.to_vec(), der::take(&mut s, OCTETS)?.to_vec()))
        };
        let (key, certificate) = parts(kept).ok_or("not a file galavm wrote")?;
        let public = pair(&key)?.public_key().as_ref().to_vec();
        Ok(Identity { key, certificate, public })
    }

    pub fn make() -> Result<Identity, String> {
        let random = SystemRandom::new();
        let key = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &random)
            .map_err(|_| "making a key failed")?
            .as_ref()
            .to_vec();
        let pair = pair(&key)?;
        let public = pair.public_key().as_ref().to_vec();
        let mut serial = [0; 16];
        ring::rand::SecureRandom::fill(&random, &mut serial).map_err(|_| "no random numbers")?;
        serial[0] = serial[0] & 0x7f | 1; // positive, and no leading zero

        // RFC 5280's structure, from the inside out.
        const OID: u8 = 6;
        const BOOLEAN: u8 = 1;
        const UTF8: u8 = 0x0c;
        const SET: u8 = 0x31;
        const TIME: u8 = 0x17;
        let ecdsa_sha256 = element(OID, &[&[0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2]]);
        let algorithm = element(SEQUENCE, &[&ecdsa_sha256]);
        let common_name = element(OID, &[&[0x55, 4, 3]]);
        let name = element(
            SEQUENCE,
            &[&element(SET, &[&element(SEQUENCE, &[&common_name, &element(UTF8, &[b"galavm"])])])],
        );
        let validity = element(
            SEQUENCE,
            &[&element(TIME, &[b"250101000000Z"]), &element(TIME, &[b"491231235959Z"])],
        );
        let ec_key = element(OID, &[&[0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1]]);
        let p256 = element(OID, &[&[0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7]]);
        let key_info = element(
            SEQUENCE,
            &[&element(SEQUENCE, &[&ec_key, &p256]), &element(BIT_STRING, &[&[0], &public])],
        );
        // Signs handshakes (digitalSignature), for a server.
        let key_usage = element(
            SEQUENCE,
            &[
                &element(OID, &[&[0x55, 0x1d, 15]]),
                &element(BOOLEAN, &[&[0xff]]),
                &element(OCTETS, &[&element(BIT_STRING, &[&[7, 0x80]])]),
            ],
        );
        let server = element(OID, &[&[0x2b, 6, 1, 5, 5, 7, 3, 1]]);
        let extended = element(
            SEQUENCE,
            &[
                &element(OID, &[&[0x55, 0x1d, 37]]),
                &element(OCTETS, &[&element(SEQUENCE, &[&server])]),
            ],
        );
        let extensions = element(der::context(3), &[&element(SEQUENCE, &[&key_usage, &extended])]);
        let body = element(
            SEQUENCE,
            &[
                &element(der::context(0), &[&der::integer(2)]),
                &element(der::INTEGER, &[&serial]),
                &algorithm,
                &name,
                &validity,
                &name,
                &key_info,
                &extensions,
            ],
        );
        let signature = pair.sign(&random, &body).map_err(|_| "signing failed")?;
        let certificate = element(
            SEQUENCE,
            &[&body, &algorithm, &element(BIT_STRING, &[&[0], signature.as_ref()])],
        );
        Ok(Identity { key, certificate, public })
    }

    /// The certificate's SHA-1 fingerprint, the one Windows shows, and
    /// its SHA-256, the one the others do.
    pub fn fingerprints(&self) -> (String, String) {
        let hex = |algorithm| {
            let d = ring::digest::digest(algorithm, &self.certificate);
            d.as_ref().iter().map(|b| format!("{b:02x}")).collect()
        };
        (hex(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY), hex(&ring::digest::SHA256))
    }
}

fn pair(key: &[u8]) -> Result<EcdsaKeyPair, String> {
    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, key, &SystemRandom::new())
        .map_err(|e| format!("its key: {e}"))
}

/// A new file only its owner reads (on Windows, as its folder says: the
/// default one is in the user's profile).
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(path)?.write_all(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn made_once_then_kept() {
        let dir = std::env::temp_dir().join(format!("galavm-identity-{}", std::process::id()));
        let path = dir.join("sub").join("id");
        let (a, made) = Identity::at(&path).unwrap();
        assert!(made);
        let (b, made) = Identity::at(&path).unwrap();
        assert!(!made && a.certificate == b.certificate && a.public == b.public);
        assert_eq!(a.fingerprints().0.len(), 40);
        std::fs::write(&path, b"something else").unwrap();
        assert!(Identity::at(&path).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
