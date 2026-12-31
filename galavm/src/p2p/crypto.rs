//! The cryptography str0m (WebRTC) and dimpl (its DTLS) ask for, on ring,
//! which galavm's TLS uses already. DTLS 1.2 only: every browser has it,
//! and ring lacks what 1.3's AES suites need. No media, so no SRTP.
use std::fmt;
use std::sync::Arc;
use std::time::Instant;

use dimpl::crypto::{
    Aad, ActiveKeyExchange, Buf, Cipher, CryptoProvider as DtlsCrypto, Dtls12CipherSuite,
    Dtls13CipherSuite, HashAlgorithm, HashContext, HashProvider, HmacProvider, KeyProvider,
    NamedGroup, Nonce, SecureRandom, SignatureAlgorithm, SignatureVerifier, SigningKey,
    SupportedDtls12CipherSuite, SupportedDtls13CipherSuite, SupportedKxGroup, TmpBuf,
    check_verify_scheme,
};
use dimpl::{CryptoError, CryptoOperation};
use ring::rand::SecureRandom as _;
use ring::{aead, agreement, digest, hmac, rand, signature};
use str0m::crypto::dtls::{
    DtlsCert, DtlsImplError, DtlsInstance, DtlsOutput, DtlsProvider, DtlsVersion, ProtocolVersion,
};
use str0m::crypto::{
    CryptoProvider, Sha1HmacProvider, Sha1Provider, Sha256Provider, SrtpProvider,
    SupportedAeadAes128Gcm, SupportedAeadAes256Gcm, SupportedAes128CmSha1_80,
};

use crate::rdp::der::{BIT_STRING, INTEGER, SEQUENCE, context, take};

fn failed(what: CryptoOperation) -> CryptoError {
    CryptoError::OperationFailed(what)
}

// ---- records -------------------------------------------------------------

struct Aead(aead::LessSafeKey);

impl fmt::Debug for Aead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Aead")
    }
}

impl Aead {
    fn boxed(alg: &'static aead::Algorithm, key: &[u8]) -> Result<Box<dyn Cipher>, CryptoError> {
        let key =
            aead::UnboundKey::new(alg, key).map_err(|_| failed(CryptoOperation::CreateCipher))?;
        Ok(Box::new(Aead(aead::LessSafeKey::new(key))))
    }
}

impl Cipher for Aead {
    fn encrypt(&mut self, text: &mut Buf, aad: Aad, nonce: Nonce) -> Result<(), CryptoError> {
        let nonce = aead::Nonce::try_assume_unique_for_key(&nonce)
            .map_err(|_| CryptoError::InvalidNonce)?;
        self.0
            .seal_in_place_append_tag(nonce, aead::Aad::from(&aad[..]), text)
            .map_err(|_| failed(CryptoOperation::Encrypt))
    }

    fn decrypt(&mut self, text: &mut TmpBuf, aad: Aad, nonce: Nonce) -> Result<(), CryptoError> {
        let nonce = aead::Nonce::try_assume_unique_for_key(&nonce)
            .map_err(|_| CryptoError::InvalidNonce)?;
        let n = self
            .0
            .open_in_place(nonce, aead::Aad::from(&aad[..]), text.as_mut())
            .map_err(|_| failed(CryptoOperation::Decrypt))?
            .len();
        text.truncate(n);
        Ok(())
    }
}

#[derive(Debug)]
struct Suite12 {
    suite: Dtls12CipherSuite,
    hash: HashAlgorithm,
    key: usize,
    iv: usize,
    explicit: usize,
    alg: &'static aead::Algorithm,
}

impl SupportedDtls12CipherSuite for Suite12 {
    fn suite(&self) -> Dtls12CipherSuite {
        self.suite
    }
    fn hash_algorithm(&self) -> HashAlgorithm {
        self.hash
    }
    fn key_lengths(&self) -> (usize, usize, usize) {
        (0, self.key, self.iv)
    }
    fn explicit_nonce_len(&self) -> usize {
        self.explicit
    }
    fn tag_len(&self) -> usize {
        16
    }
    fn create_cipher(&self, key: &[u8]) -> Result<Box<dyn Cipher>, CryptoError> {
        Aead::boxed(self.alg, key)
    }
}

static AES128: Suite12 = Suite12 {
    suite: Dtls12CipherSuite::ECDHE_ECDSA_AES128_GCM_SHA256,
    hash: HashAlgorithm::SHA256,
    key: 16,
    iv: 4,
    explicit: 8,
    alg: &aead::AES_128_GCM,
};
static AES256: Suite12 = Suite12 {
    suite: Dtls12CipherSuite::ECDHE_ECDSA_AES256_GCM_SHA384,
    hash: HashAlgorithm::SHA384,
    key: 32,
    iv: 4,
    explicit: 8,
    alg: &aead::AES_256_GCM,
};
static CHACHA: Suite12 = Suite12 {
    suite: Dtls12CipherSuite::ECDHE_ECDSA_CHACHA20_POLY1305_SHA256,
    hash: HashAlgorithm::SHA256,
    key: 32,
    iv: 12,
    explicit: 0,
    alg: &aead::CHACHA20_POLY1305,
};

/// DTLS 1.3's one suite ring can serve (the AES ones need a plain AES block
/// for the record numbers). dimpl wants one named even where, as here, only
/// 1.2 is spoken.
#[derive(Debug)]
struct ChaCha13;

impl SupportedDtls13CipherSuite for ChaCha13 {
    fn suite(&self) -> Dtls13CipherSuite {
        Dtls13CipherSuite::CHACHA20_POLY1305_SHA256
    }
    fn hash_algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::SHA256
    }
    fn key_len(&self) -> usize {
        32
    }
    fn iv_len(&self) -> usize {
        12
    }
    fn tag_len(&self) -> usize {
        16
    }
    fn create_cipher(&self, key: &[u8]) -> Result<Box<dyn Cipher>, CryptoError> {
        Aead::boxed(&aead::CHACHA20_POLY1305, key)
    }
    fn encrypt_sn(&self, sn_key: &[u8], sample: &[u8; 16]) -> [u8; 16] {
        let mut out = [0u8; 16];
        if let Ok(key) = aead::quic::HeaderProtectionKey::new(&aead::quic::CHACHA20, sn_key)
            && let Ok(mask) = key.new_mask(sample)
        {
            out[..5].copy_from_slice(&mask);
        }
        out
    }
}

// ---- key exchange --------------------------------------------------------

#[derive(Debug)]
struct Group(NamedGroup, &'static agreement::Algorithm);

struct Exchange {
    group: &'static Group,
    private: agreement::EphemeralPrivateKey,
    public: Buf,
}

impl fmt::Debug for Exchange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Exchange({:?})", self.group.0)
    }
}

static X25519: Group = Group(NamedGroup::X25519, &agreement::X25519);
static P256: Group = Group(NamedGroup::Secp256r1, &agreement::ECDH_P256);
static P384: Group = Group(NamedGroup::Secp384r1, &agreement::ECDH_P384);

impl SupportedKxGroup for &'static Group {
    fn name(&self) -> NamedGroup {
        self.0
    }
    fn start_exchange(&self, mut buf: Buf) -> Result<Box<dyn ActiveKeyExchange>, CryptoError> {
        let private = agreement::EphemeralPrivateKey::generate(self.1, &rand::SystemRandom::new())
            .map_err(|_| failed(CryptoOperation::GenerateEphemeralKey))?;
        let public =
            private.compute_public_key().map_err(|_| failed(CryptoOperation::ComputePublicKey))?;
        buf.clear();
        buf.extend_from_slice(public.as_ref());
        Ok(Box::new(Exchange { group: self, private, public: buf }))
    }
}

impl ActiveKeyExchange for Exchange {
    fn pub_key(&self) -> &[u8] {
        &self.public
    }
    fn complete(self: Box<Self>, peer: &[u8], out: &mut Buf) -> Result<(), CryptoError> {
        let peer = agreement::UnparsedPublicKey::new(self.group.1, peer);
        agreement::agree_ephemeral(self.private, &peer, |secret| {
            out.clear();
            out.extend_from_slice(secret);
        })
        .map_err(|_| CryptoError::InvalidPublicKey(self.group.0))
    }
    fn group(&self) -> NamedGroup {
        self.group.0
    }
}

// ---- signatures ----------------------------------------------------------

struct Key(signature::EcdsaKeyPair);

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Key")
    }
}

impl SigningKey for Key {
    fn sign(&mut self, data: &[u8], hash: HashAlgorithm, out: &mut Buf) -> Result<(), CryptoError> {
        if hash != HashAlgorithm::SHA256 {
            return Err(CryptoError::SigningKeyHashMismatch {
                key_hash: HashAlgorithm::SHA256,
                requested: hash,
            });
        }
        let signature = self
            .0
            .sign(&rand::SystemRandom::new(), data)
            .map_err(|_| failed(CryptoOperation::Sign))?;
        out.clear();
        out.extend_from_slice(signature.as_ref());
        Ok(())
    }
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
    fn hash_algorithm(&self) -> HashAlgorithm {
        HashAlgorithm::SHA256
    }
    fn supported_hash_algorithms(&self) -> &[HashAlgorithm] {
        &[HashAlgorithm::SHA256]
    }
}

const OID: u8 = 6;
const EC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const CURVE_P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const CURVE_P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];

/// The curve and the public point of a certificate.
fn public_key(mut der: &[u8]) -> Option<(NamedGroup, &[u8])> {
    let mut certificate = take(&mut der, SEQUENCE)?;
    let mut body = take(&mut certificate, SEQUENCE)?;
    if body.first() == Some(&context(0)) {
        take(&mut body, context(0))?;
    }
    // Serial, signature algorithm, issuer, validity, subject.
    for tag in [INTEGER, SEQUENCE, SEQUENCE, SEQUENCE, SEQUENCE] {
        take(&mut body, tag)?;
    }
    let mut info = take(&mut body, SEQUENCE)?;
    let mut algorithm = take(&mut info, SEQUENCE)?;
    let kind = take(&mut algorithm, OID)?;
    let group = match take(&mut algorithm, OID)? {
        CURVE_P256 => NamedGroup::Secp256r1,
        CURVE_P384 => NamedGroup::Secp384r1,
        _ => return None,
    };
    let (&unused, point) = take(&mut info, BIT_STRING)?.split_first()?;
    (kind == EC_KEY && unused == 0).then_some((group, point))
}

/// Everything without a state of its own.
#[derive(Debug)]
struct Ring;

impl KeyProvider for Ring {
    fn load_private_key(&self, der: &[u8]) -> Result<Box<dyn SigningKey>, CryptoError> {
        signature::EcdsaKeyPair::from_pkcs8(
            &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            der,
            &rand::SystemRandom::new(),
        )
        .map(|k| Box::new(Key(k)) as Box<dyn SigningKey>)
        .map_err(|_| CryptoError::InvalidPrivateKey)
    }
}

impl SignatureVerifier for Ring {
    fn verify_signature(
        &self,
        cert: &[u8],
        data: &[u8],
        signed: &[u8],
        hash: HashAlgorithm,
        alg: SignatureAlgorithm,
    ) -> Result<(), CryptoError> {
        let (group, point) = public_key(cert).ok_or(CryptoError::CertificateParseFailed)?;
        check_verify_scheme(alg, hash, group)?;
        let how: &dyn signature::VerificationAlgorithm = match (group, hash) {
            (NamedGroup::Secp256r1, HashAlgorithm::SHA256) => &signature::ECDSA_P256_SHA256_ASN1,
            (NamedGroup::Secp256r1, _) => &signature::ECDSA_P256_SHA384_ASN1,
            (_, HashAlgorithm::SHA256) => &signature::ECDSA_P384_SHA256_ASN1,
            _ => &signature::ECDSA_P384_SHA384_ASN1,
        };
        signature::UnparsedPublicKey::new(how, point)
            .verify(data, signed)
            .map_err(|_| CryptoError::SignatureVerificationFailed { signature: alg, hash, group })
    }
}

impl SecureRandom for Ring {
    fn fill(&self, buf: &mut [u8]) -> Result<(), CryptoError> {
        rand::SystemRandom::new().fill(buf).map_err(|_| failed(CryptoOperation::FillRandom))
    }
}

struct Hash(digest::Context);

impl fmt::Debug for Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Hash")
    }
}

impl HashContext for Hash {
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
    fn clone_and_finalize(&self, out: &mut Buf) {
        out.clear();
        out.extend_from_slice(self.0.clone().finish().as_ref());
    }
}

impl HashProvider for Ring {
    fn create_hash(&self, alg: HashAlgorithm) -> Box<dyn HashContext> {
        Box::new(Hash(digest::Context::new(match alg {
            HashAlgorithm::SHA384 => &digest::SHA384,
            _ => &digest::SHA256,
        })))
    }
}

impl HmacProvider for Ring {
    fn hmac(
        &self,
        hash: HashAlgorithm,
        key: &[u8],
        data: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        let alg = match hash {
            HashAlgorithm::SHA256 => hmac::HMAC_SHA256,
            HashAlgorithm::SHA384 => hmac::HMAC_SHA384,
            _ => return Err(CryptoError::UnsupportedHmacHash(hash)),
        };
        let tag = hmac::sign(&hmac::Key::new(alg, key), data);
        out[..tag.as_ref().len()].copy_from_slice(tag.as_ref());
        Ok(tag.as_ref().len())
    }
}

static GROUPS: &[&dyn SupportedKxGroup] = &[&&X25519, &&P256, &&P384];
static SUITES: &[&dyn SupportedDtls12CipherSuite] = &[&AES128, &AES256, &CHACHA];

fn dtls_crypto() -> DtlsCrypto {
    DtlsCrypto {
        kx_groups: GROUPS,
        signature_verification: &Ring,
        key_provider: &Ring,
        secure_random: &Ring,
        hash_provider: &Ring,
        hmac_provider: &Ring,
        cipher_suites: SUITES,
        dtls13_cipher_suites: &[&ChaCha13],
    }
}

// ---- what str0m asks for -------------------------------------------------

impl Sha1HmacProvider for Ring {
    fn sha1_hmac(&self, key: &[u8], parts: &[&[u8]]) -> [u8; 20] {
        let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
        let mut context = hmac::Context::with_key(&key);
        for part in parts {
            context.update(part);
        }
        let mut out = [0; 20];
        out.copy_from_slice(context.sign().as_ref());
        out
    }
}

impl Sha1Provider for Ring {
    fn sha1(&self, data: &[u8]) -> [u8; 20] {
        let mut out = [0; 20];
        out.copy_from_slice(digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, data).as_ref());
        out
    }
}

impl Sha256Provider for Ring {
    fn sha256(&self, data: &[u8]) -> [u8; 32] {
        let mut out = [0; 32];
        out.copy_from_slice(digest::digest(&digest::SHA256, data).as_ref());
        out
    }
}

/// No media, so no SRTP: the DTLS wrapper below never hands out its keys.
impl SrtpProvider for Ring {
    fn aes_128_cm_sha1_80(&self) -> &'static dyn SupportedAes128CmSha1_80 {
        unreachable!("no SRTP")
    }
    fn aead_aes_128_gcm(&self) -> &'static dyn SupportedAeadAes128Gcm {
        unreachable!("no SRTP")
    }
    fn aead_aes_256_gcm(&self) -> &'static dyn SupportedAeadAes256Gcm {
        unreachable!("no SRTP")
    }
    fn srtp_aes_128_ecb_round(&self, _: &[u8], _: &[u8], _: &mut [u8]) {
        unreachable!("no SRTP")
    }
    fn srtp_aes_256_ecb_round(&self, _: &[u8], _: &[u8], _: &mut [u8]) {
        unreachable!("no SRTP")
    }
}

impl DtlsProvider for Ring {
    fn generate_certificate(&self) -> Option<DtlsCert> {
        None
    }
    fn new_dtls(
        &self,
        cert: &DtlsCert,
        now: Instant,
        _version: DtlsVersion,
        mtu: Option<usize>,
    ) -> Result<Box<dyn DtlsInstance>, str0m::crypto::CryptoError> {
        let mut builder =
            dimpl::Config::builder().use_server_cookie(false).with_crypto_provider(dtls_crypto());
        if let Some(mtu) = mtu {
            builder = builder.mtu(mtu);
        }
        let config = Arc::new(builder.build()?);
        let cert = cert.clone();
        let dtls = dimpl::Dtls::new_12(config, cert, now);
        Ok(Box::new(Instance { dtls, scratch: vec![0; 64 * 1024] }))
    }
}

struct Instance {
    dtls: dimpl::Dtls,
    scratch: Vec<u8>,
}

impl fmt::Debug for Instance {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Instance")
    }
}

impl DtlsInstance for Instance {
    fn set_active(&mut self, active: bool) {
        self.dtls.set_active(active);
    }
    fn handle_packet(&mut self, packet: &[u8]) -> Result<(), DtlsImplError> {
        self.dtls.handle_packet(packet)
    }
    fn poll_output<'a>(&mut self, buf: &'a mut [u8]) -> DtlsOutput<'a> {
        fn put<'a>(to: &'a mut [u8], from: &[u8]) -> &'a [u8] {
            let to = &mut to[..from.len()];
            to.copy_from_slice(from);
            to
        }
        let room = self.scratch.len().min(buf.len());
        loop {
            return match self.dtls.poll_output(&mut self.scratch[..room]) {
                // The keys for SRTP are not passed on: nothing here sends media.
                DtlsOutput::KeyingMaterial(..) => continue,
                DtlsOutput::Packet(p) => DtlsOutput::Packet(put(buf, p)),
                DtlsOutput::PeerCert(p) => DtlsOutput::PeerCert(put(buf, p)),
                DtlsOutput::ApplicationData(p) => DtlsOutput::ApplicationData(put(buf, p)),
                DtlsOutput::BufferTooSmall { needed } => DtlsOutput::BufferTooSmall { needed },
                DtlsOutput::Timeout(at) => DtlsOutput::Timeout(at),
                DtlsOutput::Connected => DtlsOutput::Connected,
                DtlsOutput::CloseNotify => DtlsOutput::CloseNotify,
                // The enum may grow; an unknown output is none of ours.
                _ => continue,
            };
        }
    }
    fn handle_timeout(&mut self, now: Instant) -> Result<(), DtlsImplError> {
        self.dtls.handle_timeout(now)
    }
    fn send_application_data(&mut self, data: &[u8]) -> Result<usize, DtlsImplError> {
        self.dtls.send_application_data(data)
    }
    fn is_active(&self) -> bool {
        self.dtls.is_active()
    }
    fn protocol_version(&self) -> Option<ProtocolVersion> {
        self.dtls.protocol_version()
    }
    fn is_closing(&self) -> bool {
        self.dtls.is_closing()
    }
    fn is_closed(&self) -> bool {
        self.dtls.is_closed()
    }
    fn close(&mut self) -> Result<(), DtlsImplError> {
        self.dtls.close()
    }
}

pub fn provider() -> CryptoProvider {
    CryptoProvider {
        srtp_provider: &Ring,
        sha1_hmac_provider: &Ring,
        sha1_provider: &Ring,
        sha256_provider: &Ring,
        dtls_provider: &Ring,
    }
}
