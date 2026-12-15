//! WPA3-Personal: SAE, Simultaneous Authentication of Equals (IEEE
//! 802.11-2020 12.4), on the station's side, group 19 (NIST P-256).
//!
//! - The password element (12.4.4.2): [`Pt::derive`] and [`Pwe::from_pt`]
//!   are hash-to-element (12.4.4.2.3): pwd-seed = HKDF-Extract(SSID,
//!   password [|| identifier]); u1, u2 = HKDF-Expand(pwd-seed, "SAE Hash
//!   to Element u1 P1" / "... u2 P2", 48) mod p; PT = SSWU(u1) + SSWU(u2)
//!   (the simplified SWU map of RFC 9380 6.6.2, Z = -10); val =
//!   HMAC-SHA256(0^32, MAX(addr) || MIN(addr)) mod (r - 1) + 1; PWE =
//!   val * PT. [`Pwe::hunting_and_pecking`] is 12.4.4.2.2, run in constant
//!   time: at least 40 rounds whatever round finds the element, every
//!   round the same work, the result kept with constant-time selects.
//! - The commit (12.4.5.3): [`Commit::new`] draws rand and mask in (1, r),
//!   scalar = (rand + mask) mod r, Element = -(mask * PWE);
//!   [`PeerCommit::parse`] checks the peer's: 1 < scalar < r, the element's
//!   coordinates below p, on the curve, not the identity (12.4.5.4).
//! - The keys (12.4.5.4): [`Commit::derive`] refuses a reflection (the
//!   peer's scalar and element are the station's own), K = rand *
//!   (peer-scalar * PWE + PEER-ELEMENT), refused if the identity; keyseed
//!   = HMAC-SHA256(0^32, x(K)); KCK || PMK = KDF-SHA256-512(keyseed, "SAE
//!   KCK and PMK", (scalar + peer-scalar) mod r); PMKID = the first 16
//!   octets of that sum.
//! - The confirm (12.4.5.5): HMAC-SHA256(KCK, send-confirm || scalar ||
//!   element || peer-scalar || peer-element), send-confirm 16 bits
//!   little-endian, scalars 32 octets and elements x || y, 64 octets,
//!   big-endian ([`SaeKeys::confirm`], [`SaeKeys::verify`]).
//! - [`Sae`]: the protocol instance (12.4.8.6) from Nothing through
//!   Committed and Confirmed to Accepted, over Authentication frame
//!   bodies (9.3.3.12: algorithm 3, the transaction sequence number, the
//!   status code, then 12.4.7.4's fields), with anti-clogging tokens
//!   (status 76, 12.4.6) and a bound on retransmissions (the Sync
//!   counter). Every refused frame is a [`SaeReject`] and changes nothing.
//!
//! The PMK it ends with feeds the 4-way handshake under
//! [`Akm::Sae`](crate::Akm::Sae).

use crate::Pmk;
use crate::crypto::{ct_eq, hmac_sha256, kdf_sha256};
use core::fmt;
use p256::elliptic_curve::bigint::{Limb, U256};
use p256::elliptic_curve::group::Group;
use p256::elliptic_curve::ops::Reduce;
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::elliptic_curve::subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use p256::elliptic_curve::{Field, PrimeField};
use p256::{AffinePoint, EncodedPoint, FieldBytes, FieldElement, ProjectivePoint, Scalar};

/// The Finite Cyclic Group: 19, the 256-bit random ECP group (NIST P-256,
/// 12.4.4.3, the IANA group registry).
pub const GROUP_P256: u16 = 19;
/// The Authentication Algorithm Number of SAE (9.4.1.1).
pub const ALGORITHM_SAE: u16 = 3;
/// The longest anti-clogging token kept (12.4.6 leaves its length to the
/// AP; a container element holds at most 254 octets).
pub const MAX_TOKEN: usize = 256;
/// How many times a frame is retransmitted, a token requested or a peer's
/// commit repeated before the instance gives up (dot11RSNASAESync).
pub const MAX_SYNC: u8 = 5;
/// The least number of hunting-and-pecking rounds (12.4.4.2.2's k).
const HUNT_ROUNDS: u8 = 40;
/// The largest Authentication frame body built here.
pub const MAX_AUTH_FRAME: usize = 6 + 2 + 96 + 3 + MAX_TOKEN;

/// Status codes SAE's frames carry (9.4.1.9, Table 9-50).
pub mod status {
    pub const SUCCESS: u16 = 0;
    pub const UNSPECIFIED_FAILURE: u16 = 1;
    pub const ANTI_CLOGGING_TOKEN_REQUIRED: u16 = 76;
    pub const FINITE_CYCLIC_GROUP_NOT_SUPPORTED: u16 = 77;
    pub const SAE_HASH_TO_ELEMENT: u16 = 126;
}

/// Element ID Extension (9.4.2.1) and the Anti-Clogging Token Container's
/// extension ID (Table 9-92).
const EID_EXTENSION: u8 = 255;
const EXT_ANTI_CLOGGING_TOKEN: u8 = 93;

// ---- The field and the group ----

/// p - the field's modulus, as octets (hunting-and-pecking's KDF context).
const P_BYTES: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];
/// The curve's b (FIPS 186-4 D.1.2.3); a is -3.
const B_HEX: &str = "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b";
/// r - 1, r the group's order.
const R_MINUS_1_HEX: &str = "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632550";

/// A field element from a constant below p (every caller's is).
fn fe_const(hex: &str) -> FieldElement {
    FieldElement::from_uint(U256::from_be_hex(hex)).unwrap_or(FieldElement::ZERO)
}

fn curve_a() -> FieldElement {
    FieldElement::from_u64(3).neg()
}

/// x^3 + a x + b.
fn curve_rhs(x: &FieldElement) -> FieldElement {
    x.square() * x + curve_a() * x + fe_const(B_HEX)
}

/// The point (x, y), which the caller knows is on the curve.
fn point(x: &FieldElement, y: &FieldElement) -> CtPoint {
    let ep = EncodedPoint::from_affine_coordinates(&x.to_bytes(), &y.to_bytes(), false);
    AffinePoint::from_encoded_point(&ep).map(ProjectivePoint::from).into()
}

type CtPoint = Option<ProjectivePoint>;

/// x || y, 64 octets big-endian (12.4.7.2.4); zeros for the identity.
fn encode(p: &ProjectivePoint) -> [u8; 64] {
    let mut out = [0u8; 64];
    let ep = p.to_affine().to_encoded_point(false);
    if let (Some(x), Some(y)) = (ep.x(), ep.y()) {
        out[..32].copy_from_slice(x);
        out[32..].copy_from_slice(y);
    }
    out
}

/// A 48-octet big-endian integer reduced mod p, in constant time: three
/// 128-bit limbs, each below p, combined as (c0 * 2^128 + c1) * 2^128 + c2.
fn reduce48(v: &[u8; 48]) -> FieldElement {
    let limb = |b: &[u8]| {
        let mut f = FieldBytes::default();
        f[16..].copy_from_slice(b);
        FieldElement::from_bytes(&f).unwrap_or(FieldElement::ZERO)
    };
    let two128 = FieldElement::from(u128::MAX) + FieldElement::ONE;
    (limb(&v[..16]) * two128 + limb(&v[16..32])) * two128 + limb(&v[32..])
}

/// The simplified SWU map (RFC 9380 6.6.2, the straight-line form of its
/// appendix F.2 written out; Z = -10 for P-256, 8.2), in constant time:
/// both candidate square roots are computed, the result selected.
fn sswu(u: &FieldElement) -> CtPoint {
    let z = FieldElement::from_u64(10).neg();
    let a = curve_a();
    let b = fe_const(B_HEX);
    let u2 = u.square();
    let zu2 = z * u2;
    // tv1 = 1 / (Z^2 u^4 + Z u^2), 0 when that is 0.
    let den = zu2.square() + zu2;
    let tv1 = den.invert().unwrap_or(FieldElement::ZERO);
    let a_inv = a.invert().unwrap_or(FieldElement::ZERO);
    let x1 = b.neg() * a_inv * (FieldElement::ONE + tv1);
    let exceptional = b * (z * a).invert().unwrap_or(FieldElement::ZERO);
    let x1 = FieldElement::conditional_select(&x1, &exceptional, den.is_zero());
    let gx1 = curve_rhs(&x1);
    let x2 = zu2 * x1;
    let gx2 = curve_rhs(&x2);
    let s1 = gx1.sqrt();
    let s2 = gx2.sqrt();
    let square = s1.is_some();
    let x = FieldElement::conditional_select(&x2, &x1, square);
    let y = FieldElement::conditional_select(
        &s2.unwrap_or(FieldElement::ZERO),
        &s1.unwrap_or(FieldElement::ZERO),
        square,
    );
    // sgn0(u) == sgn0(y) (RFC 9380 4.1: the parity, p being odd).
    let y = FieldElement::conditional_select(&y, &y.neg(), u.is_odd() ^ y.is_odd());
    point(&x, &y)
}

/// HKDF-Expand with SHA-256 (RFC 5869 2.3).
fn hkdf_expand(prk: &[u8; 32], info: &[u8], out: &mut [u8]) {
    let mut t = [0u8; 32];
    let mut t_len = 0;
    for (i, chunk) in out.chunks_mut(32).enumerate() {
        t = hmac_sha256(prk, &[&t[..t_len], info, &[i as u8 + 1]]);
        t_len = 32;
        chunk.copy_from_slice(&t[..chunk.len()]);
    }
}

/// MAX(a, b) || MIN(a, b), the addresses compared as big-endian integers.
fn max_min(a: &[u8; 6], b: &[u8; 6]) -> [u8; 12] {
    let (hi, lo) = if a >= b { (a, b) } else { (b, a) };
    let mut out = [0u8; 12];
    out[..6].copy_from_slice(hi);
    out[6..].copy_from_slice(lo);
    out
}

/// A big-endian 32-octet value mod (r - 1) + 1, in [1, r - 1]: the value
/// is below 2^256 < 2(r - 1), so one constant-time subtraction reduces it.
fn mod_r_minus_1_plus_1(v: &[u8; 32]) -> Scalar {
    let h = U256::from_be_slice(v);
    let (d, borrow) = h.sbb(&U256::from_be_hex(R_MINUS_1_HEX), Limb::ZERO);
    let below = Choice::from((borrow.0 & 1) as u8);
    let m = U256::conditional_select(&d, &h, below);
    <Scalar as Reduce<U256>>::reduce(m) + Scalar::ONE
}

// ---- The password element ----

/// Hash-to-element's password-derived element PT (12.4.4.2.3): it
/// depends on the SSID and password only, so it can be kept per network.
#[derive(Clone)]
pub struct Pt(ProjectivePoint);

impl fmt::Debug for Pt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Pt(..)")
    }
}

impl Pt {
    pub fn derive(ssid: &[u8], password: &[u8], identifier: Option<&[u8]>) -> Pt {
        let seed = hmac_sha256(ssid, &[password, identifier.unwrap_or(&[])]);
        let mut value = [0u8; 48];
        hkdf_expand(&seed, b"SAE Hash to Element u1 P1", &mut value);
        let p1 = sswu(&reduce48(&value));
        hkdf_expand(&seed, b"SAE Hash to Element u2 P2", &mut value);
        let p2 = sswu(&reduce48(&value));
        // SSWU always gives a point on the curve: the identity fallback is
        // never taken.
        let id = ProjectivePoint::IDENTITY;
        Pt(p1.unwrap_or(id) + p2.unwrap_or(id))
    }

    /// x || y.
    pub fn to_bytes(&self) -> [u8; 64] {
        encode(&self.0)
    }
}

/// How the password element is derived.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PweMethod {
    /// Hash-to-element (12.4.4.2.3): commit frames carry status 126.
    HashToElement,
    /// Hunting-and-pecking (12.4.4.2.2): commit frames carry status 0.
    HuntingAndPecking,
}

impl PweMethod {
    /// The status code a commit frame carries under the method.
    pub const fn commit_status(self) -> u16 {
        match self {
            PweMethod::HashToElement => status::SAE_HASH_TO_ELEMENT,
            PweMethod::HuntingAndPecking => status::SUCCESS,
        }
    }
}

/// The password element PWE, for one pair of addresses.
#[derive(Clone)]
pub struct Pwe(ProjectivePoint);

impl fmt::Debug for Pwe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Pwe(..)")
    }
}

impl Pwe {
    /// Hash-to-element's PWE = val * PT, val = HMAC-SHA256(0^32, MAX(a, b)
    /// || MIN(a, b)) mod (r - 1) + 1 (12.4.4.2.3).
    pub fn from_pt(pt: &Pt, a: &[u8; 6], b: &[u8; 6]) -> Pwe {
        let val = hmac_sha256(&[0u8; 32], &[&max_min(a, b)]);
        Pwe(pt.0 * mod_r_minus_1_plus_1(&val))
    }

    /// Hunting-and-pecking (12.4.4.2.2): for counter = 1, 2, ...:
    /// pwd-seed = HMAC-SHA256(MAX(a, b) || MIN(a, b), password [||
    /// identifier] || counter), pwd-value = KDF-SHA256-256(pwd-seed, "SAE
    /// Hunting and Pecking", p); the first pwd-value below p that is the x
    /// of a point is kept, with y of the parity of pwd-seed's last bit.
    /// Every round does the same work (both the range check and the square
    /// root are computed, the result kept by constant-time selects) and at
    /// least 40 rounds run, so the time says nothing of the round that
    /// found it.
    pub fn hunting_and_pecking(
        password: &[u8],
        identifier: Option<&[u8]>,
        a: &[u8; 6],
        b: &[u8; 6],
    ) -> Result<Pwe, SaeError> {
        let key = max_min(a, b);
        let mut found = Choice::from(0);
        let mut x = FieldElement::ZERO;
        let mut seed_lsb = Choice::from(0);
        for counter in 1..=u8::MAX {
            let seed = hmac_sha256(&key, &[password, identifier.unwrap_or(&[]), &[counter]]);
            let mut value = FieldBytes::default();
            kdf_sha256(&seed, b"SAE Hunting and Pecking", &P_BYTES, &mut value);
            let candidate = FieldElement::from_bytes(&value);
            let cx = candidate.unwrap_or(FieldElement::ZERO);
            let on_curve = candidate.is_some() & curve_rhs(&cx).sqrt().is_some();
            let take = on_curve & !found;
            x = FieldElement::conditional_select(&x, &cx, take);
            seed_lsb = Choice::conditional_select(&seed_lsb, &Choice::from(seed[31] & 1), take);
            found |= take;
            if counter >= HUNT_ROUNDS && bool::from(found) {
                break;
            }
        }
        if !bool::from(found) {
            return Err(SaeError::PweNotFound);
        }
        let y = curve_rhs(&x).sqrt().unwrap_or(FieldElement::ZERO);
        let y = FieldElement::conditional_select(&y.neg(), &y, seed_lsb.ct_eq(&y.is_odd()));
        point(&x, &y).map(Pwe).ok_or(SaeError::PweNotFound)
    }

    /// x || y.
    pub fn to_bytes(&self) -> [u8; 64] {
        encode(&self.0)
    }
}

// ---- Commit and confirm ----

/// A scalar in (1, r) from the random source, by rejection; `None` if
/// 32 draws gave none (a broken source).
fn random_scalar(random: &mut dyn FnMut(&mut [u8; 32])) -> Option<Scalar> {
    for _ in 0..32 {
        let mut b = [0u8; 32];
        random(&mut b);
        let s = Scalar::from_repr(b.into());
        if let Some(s) = Option::<Scalar>::from(s)
            && !bool::from(s.is_zero() | s.ct_eq(&Scalar::ONE))
        {
            return Some(s);
        }
    }
    None
}

/// The station's own commit (12.4.5.3): its private rand, the commit
/// scalar and element.
#[derive(Clone)]
pub struct Commit {
    rand: Scalar,
    scalar: Scalar,
    scalar_bytes: [u8; 32],
    element_bytes: [u8; 64],
}

impl fmt::Debug for Commit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Commit(..)")
    }
}

impl Commit {
    /// rand and mask in (1, r), scalar = (rand + mask) mod r (drawn again
    /// if not above 1), Element = -(mask * PWE). The mask is not kept.
    pub fn new(pwe: &Pwe, random: &mut dyn FnMut(&mut [u8; 32])) -> Result<Commit, SaeError> {
        for _ in 0..8 {
            let rand = random_scalar(random).ok_or(SaeError::Random)?;
            let mask = random_scalar(random).ok_or(SaeError::Random)?;
            let scalar = rand + mask;
            if bool::from(scalar.is_zero() | scalar.ct_eq(&Scalar::ONE)) {
                continue;
            }
            let element = -(pwe.0 * mask);
            let mut scalar_bytes = [0u8; 32];
            scalar_bytes.copy_from_slice(&scalar.to_repr());
            return Ok(Commit { rand, scalar, scalar_bytes, element_bytes: encode(&element) });
        }
        Err(SaeError::Random)
    }

    pub fn scalar_bytes(&self) -> [u8; 32] {
        self.scalar_bytes
    }

    pub fn element_bytes(&self) -> [u8; 64] {
        self.element_bytes
    }

    /// The keys from the peer's commit (12.4.5.4); refuses a reflection
    /// and a K that is the identity.
    pub fn derive(&self, pwe: &Pwe, peer: &PeerCommit) -> Result<SaeKeys, SaeReject> {
        if ct_eq(&self.scalar_bytes, &peer.scalar_bytes)
            && ct_eq(&self.element_bytes, &peer.element_bytes)
        {
            return Err(SaeReject::Reflection);
        }
        let k = (pwe.0 * peer.scalar + peer.element) * self.rand;
        if bool::from(k.is_identity()) {
            return Err(SaeReject::IdentityKey);
        }
        let k = encode(&k);
        let keyseed = hmac_sha256(&[0u8; 32], &[&k[..32]]);
        let context = (self.scalar + peer.scalar).to_repr();
        let mut out = [0u8; 64];
        kdf_sha256(&keyseed, b"SAE KCK and PMK", &context, &mut out);
        let mut keys = SaeKeys { kck: [0; 32], pmk: Pmk([0; 32]), pmkid: [0; 16] };
        keys.kck.copy_from_slice(&out[..32]);
        keys.pmk.0.copy_from_slice(&out[32..]);
        keys.pmkid.copy_from_slice(&context[..16]);
        Ok(keys)
    }
}

/// The peer's commit, checked (12.4.5.4).
#[derive(Clone)]
pub struct PeerCommit {
    scalar: Scalar,
    element: ProjectivePoint,
    scalar_bytes: [u8; 32],
    element_bytes: [u8; 64],
}

impl fmt::Debug for PeerCommit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("PeerCommit(..)")
    }
}

impl PeerCommit {
    /// A 32-octet scalar in (1, r) and a 64-octet element x || y, both
    /// coordinates below p, on the curve; the identity (which has no x and
    /// y: zeros stand for it) is refused by name.
    pub fn parse(scalar: &[u8], element: &[u8]) -> Result<PeerCommit, SaeReject> {
        let (Ok(scalar_bytes), Ok(element_bytes)) =
            (<[u8; 32]>::try_from(scalar), <[u8; 64]>::try_from(element))
        else {
            return Err(SaeReject::Malformed);
        };
        let s = Option::<Scalar>::from(Scalar::from_repr(scalar_bytes.into()))
            .ok_or(SaeReject::ScalarRange)?;
        if bool::from(s.is_zero() | s.ct_eq(&Scalar::ONE)) {
            return Err(SaeReject::ScalarRange);
        }
        if element_bytes.iter().all(|&b| b == 0) {
            return Err(SaeReject::ElementIdentity);
        }
        let coord = |b: &[u8]| {
            let mut f = FieldBytes::default();
            f.copy_from_slice(b);
            Option::<FieldElement>::from(FieldElement::from_bytes(&f))
        };
        let (Some(x), Some(y)) = (coord(&element_bytes[..32]), coord(&element_bytes[32..])) else {
            return Err(SaeReject::ElementInvalid);
        };
        if !bool::from(y.square().ct_eq(&curve_rhs(&x))) {
            return Err(SaeReject::ElementInvalid);
        }
        let element = point(&x, &y).ok_or(SaeReject::ElementInvalid)?;
        Ok(PeerCommit { scalar: s, element, scalar_bytes, element_bytes })
    }
}

/// What SAE ends with: the PMK and PMKID, and the KCK its confirms are
/// keyed with.
#[derive(Clone, PartialEq, Eq)]
pub struct SaeKeys {
    kck: [u8; 32],
    pub pmk: Pmk,
    /// L((scalar + peer-scalar) mod r, 0, 128) (12.4.5.4).
    pub pmkid: [u8; 16],
}

impl fmt::Debug for SaeKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SaeKeys(..)")
    }
}

impl SaeKeys {
    fn cn(
        &self,
        send_confirm: u16,
        a: (&[u8; 32], &[u8; 64]),
        b: (&[u8; 32], &[u8; 64]),
    ) -> [u8; 32] {
        hmac_sha256(&self.kck, &[&send_confirm.to_le_bytes(), a.0, a.1, b.0, b.1])
    }

    /// The confirm to send (12.4.5.5): CN(KCK, send-confirm, scalar,
    /// element, peer-scalar, peer-element).
    pub fn confirm(&self, send_confirm: u16, own: &Commit, peer: &PeerCommit) -> [u8; 32] {
        self.cn(
            send_confirm,
            (&own.scalar_bytes, &own.element_bytes),
            (&peer.scalar_bytes, &peer.element_bytes),
        )
    }

    /// Whether the peer's confirm is CN(KCK, its send-confirm,
    /// peer-scalar, peer-element, scalar, element), compared in constant
    /// time.
    pub fn verify(
        &self,
        send_confirm: u16,
        confirm: &[u8],
        own: &Commit,
        peer: &PeerCommit,
    ) -> bool {
        let want = self.cn(
            send_confirm,
            (&peer.scalar_bytes, &peer.element_bytes),
            (&own.scalar_bytes, &own.element_bytes),
        );
        ct_eq(&want, confirm)
    }
}

// ---- The protocol instance ----

/// Why the station refused an Authentication frame (each an `events=net`
/// reason). A refused frame changes no state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SaeReject {
    /// Too short, a field of the wrong length, an element running past the
    /// frame, a token request without a token.
    Malformed,
    /// Not algorithm 3 (SAE).
    Algorithm(u16),
    /// A transaction sequence number other than 1 (commit) or 2 (confirm).
    Transaction(u16),
    /// A group other than 19.
    Group(u16),
    /// Status 77: the AP does not support group 19, the only one here.
    GroupRefused,
    /// Another failure status.
    Status(u16),
    /// A commit of the other PWE method (status 0 against 126).
    MethodMismatch { got: u16, want: u16 },
    /// The peer's scalar is not in (1, r).
    ScalarRange,
    /// The peer's element has a coordinate not below p or is not on the
    /// curve.
    ElementInvalid,
    /// The peer's element is the identity.
    ElementIdentity,
    /// The peer's commit is the station's own (12.4.8.6.4).
    Reflection,
    /// K is the identity (12.4.5.4).
    IdentityKey,
    /// The peer's confirm does not verify: a wrong password, most likely.
    ConfirmMismatch,
    /// A frame the station does not take in its state.
    Unexpected,
    /// More token requests or repeated commits than [`MAX_SYNC`].
    TooManyRetries,
    /// A token longer than [`MAX_TOKEN`].
    TokenTooLong,
}

impl SaeReject {
    /// A short reason, as an `events=net` entry says it.
    pub fn reason(&self) -> &'static str {
        match self {
            SaeReject::Malformed => "malformed SAE frame",
            SaeReject::Algorithm(_) => "not an SAE authentication frame",
            SaeReject::Transaction(_) => "unknown SAE transaction",
            SaeReject::Group(_) => "group not 19",
            SaeReject::GroupRefused => "AP does not support group 19",
            SaeReject::Status(_) => "SAE failure status",
            SaeReject::MethodMismatch { .. } => "PWE method differs from the AP's",
            SaeReject::ScalarRange => "peer scalar out of range",
            SaeReject::ElementInvalid => "peer element not on the curve",
            SaeReject::ElementIdentity => "peer element is the identity",
            SaeReject::Reflection => "reflected commit",
            SaeReject::IdentityKey => "shared secret is the identity",
            SaeReject::ConfirmMismatch => "confirm mismatch (wrong password?)",
            SaeReject::Unexpected => "unexpected SAE frame",
            SaeReject::TooManyRetries => "too many SAE retries",
            SaeReject::TokenTooLong => "anti-clogging token too long",
        }
    }
}

/// Why the station could not act.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SaeError {
    /// Not in a state where that is done (started twice, a retransmission
    /// with nothing sent or after acceptance).
    State,
    /// The random source gave no private value in (1, r).
    Random,
    /// Hunting-and-pecking found no element in 255 rounds.
    PweNotFound,
    /// Retransmitted [`MAX_SYNC`] times already.
    TooManyRetries,
}

/// The protocol instance's state (12.4.8.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SaeState {
    Nothing,
    /// The commit sent; waiting for the peer's.
    Committed,
    /// The commit and the confirm sent; waiting for the peer's confirm.
    Confirmed,
    /// The peer's confirm verified: the PMK is the station's.
    Accepted,
}

/// An Authentication frame body to send.
#[derive(Clone)]
pub struct AuthFrame {
    buf: [u8; MAX_AUTH_FRAME],
    len: usize,
}

impl AuthFrame {
    fn new(seq: u16, status: u16) -> AuthFrame {
        let mut f = AuthFrame { buf: [0; MAX_AUTH_FRAME], len: 0 };
        f.push(&ALGORITHM_SAE.to_le_bytes());
        f.push(&seq.to_le_bytes());
        f.push(&status.to_le_bytes());
        f
    }

    /// Callers stay within MAX_AUTH_FRAME by construction.
    fn push(&mut self, b: &[u8]) {
        let end = (self.len + b.len()).min(MAX_AUTH_FRAME);
        self.buf[self.len..end].copy_from_slice(&b[..end - self.len]);
        self.len = end;
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl fmt::Debug for AuthFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AuthFrame({} octets)", self.len)
    }
}

/// What the station does with an accepted frame.
// The frame is held in the step, not boxed: nothing here allocates.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum SaeStep {
    /// Send this frame (the commit again with a token, or the confirm).
    Send(AuthFrame),
    /// SAE is done: the PMK for the 4-way handshake, under AKM
    /// 00-0F-AC:8.
    Accept(SaeKeys),
}

fn le16(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

/// Elements (ID, length, body) to the end of `b`; whether they are whole.
fn elements<'a>(mut b: &'a [u8], mut each: impl FnMut(u8, &'a [u8])) -> bool {
    while !b.is_empty() {
        let Some(&len) = b.get(1) else { return false };
        let Some(body) = b.get(2..2 + len as usize) else { return false };
        each(b[0], body);
        b = &b[2 + len as usize..];
    }
    true
}

/// The station's SAE protocol instance (12.4.8.6), group 19.
#[derive(Clone)]
pub struct Sae {
    pwe: Pwe,
    method: PweMethod,
    state: SaeState,
    commit: Option<Commit>,
    peer: Option<PeerCommit>,
    keys: Option<SaeKeys>,
    token: [u8; MAX_TOKEN],
    token_len: usize,
    /// Retransmissions, token requests and repeated peer commits so far.
    sync: u8,
    /// The last send-confirm sent.
    sc: u16,
}

impl fmt::Debug for Sae {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Sae")
            .field("method", &self.method)
            .field("state", &self.state)
            .field("sync", &self.sync)
            .field("sc", &self.sc)
            .finish_non_exhaustive()
    }
}

impl Sae {
    /// An instance in Nothing for the PWE of the station's and the AP's
    /// addresses, derived by `method`.
    pub fn new(pwe: Pwe, method: PweMethod) -> Sae {
        Sae {
            pwe,
            method,
            state: SaeState::Nothing,
            commit: None,
            peer: None,
            keys: None,
            token: [0; MAX_TOKEN],
            token_len: 0,
            sync: 0,
            sc: 0,
        }
    }

    pub fn state(&self) -> SaeState {
        self.state
    }

    /// Nothing to Committed: a new commit, sent.
    pub fn start(&mut self, random: &mut dyn FnMut(&mut [u8; 32])) -> Result<AuthFrame, SaeError> {
        if self.state != SaeState::Nothing {
            return Err(SaeError::State);
        }
        let commit = Commit::new(&self.pwe, random)?;
        let frame = self.commit_frame(&commit);
        self.commit = Some(commit);
        self.state = SaeState::Committed;
        Ok(frame)
    }

    /// The station's timer ran out (12.4.8.6): the commit again while
    /// Committed, the confirm with the next send-confirm while Confirmed.
    pub fn retransmit(&mut self) -> Result<AuthFrame, SaeError> {
        if !matches!(self.state, SaeState::Committed | SaeState::Confirmed) {
            return Err(SaeError::State);
        }
        if self.sync >= MAX_SYNC {
            return Err(SaeError::TooManyRetries);
        }
        let frame = match (self.state, &self.commit) {
            (SaeState::Committed, Some(c)) => self.commit_frame(c),
            (SaeState::Confirmed, _) => self.confirm_frame(self.sc + 1).ok_or(SaeError::State)?,
            _ => return Err(SaeError::State),
        };
        self.sync += 1;
        if self.state == SaeState::Confirmed {
            self.sc += 1;
        }
        Ok(frame)
    }

    /// Takes an Authentication frame body from the AP.
    pub fn receive(&mut self, body: &[u8]) -> Result<SaeStep, SaeReject> {
        if body.len() < 6 {
            return Err(SaeReject::Malformed);
        }
        let algorithm = le16(&body[0..]);
        if algorithm != ALGORITHM_SAE {
            return Err(SaeReject::Algorithm(algorithm));
        }
        let status = le16(&body[4..]);
        match le16(&body[2..]) {
            1 => self.peer_commit(status, &body[6..]),
            2 => self.peer_confirm(status, &body[6..]),
            seq => Err(SaeReject::Transaction(seq)),
        }
    }

    /// A commit frame (transaction 1).
    fn peer_commit(&mut self, status: u16, rest: &[u8]) -> Result<SaeStep, SaeReject> {
        if !matches!(self.state, SaeState::Committed | SaeState::Confirmed) {
            return Err(SaeReject::Unexpected);
        }
        let want = self.method.commit_status();
        match status {
            status::ANTI_CLOGGING_TOKEN_REQUIRED => return self.token_request(rest),
            status::FINITE_CYCLIC_GROUP_NOT_SUPPORTED => return Err(SaeReject::GroupRefused),
            s if s == want => {}
            s @ (status::SUCCESS | status::SAE_HASH_TO_ELEMENT) => {
                return Err(SaeReject::MethodMismatch { got: s, want });
            }
            s => return Err(SaeReject::Status(s)),
        }
        if rest.len() < 2 + 32 + 64 {
            return Err(SaeReject::Malformed);
        }
        let group = le16(rest);
        if group != GROUP_P256 {
            return Err(SaeReject::Group(group));
        }
        // Elements may follow (a Password Identifier, ...): whole ones
        // only, none acted on.
        if !elements(&rest[98..], |_, _| {}) {
            return Err(SaeReject::Malformed);
        }
        let (scalar, element) = (&rest[2..34], &rest[34..98]);
        if self.state == SaeState::Confirmed {
            // The AP's commit again: the confirm again (12.4.8.6.5).
            let same = self.peer.as_ref().is_some_and(|p| {
                ct_eq(&p.scalar_bytes, scalar) && ct_eq(&p.element_bytes, element)
            });
            if !same {
                return Err(SaeReject::Unexpected);
            }
            if self.sync >= MAX_SYNC {
                return Err(SaeReject::TooManyRetries);
            }
            let frame = self.confirm_frame(self.sc + 1).ok_or(SaeReject::Unexpected)?;
            self.sync += 1;
            self.sc += 1;
            return Ok(SaeStep::Send(frame));
        }
        let peer = PeerCommit::parse(scalar, element)?;
        let commit = self.commit.as_ref().ok_or(SaeReject::Unexpected)?;
        let keys = commit.derive(&self.pwe, &peer)?;
        let confirm = keys.confirm(1, commit, &peer);
        let mut frame = AuthFrame::new(2, status::SUCCESS);
        frame.push(&1u16.to_le_bytes());
        frame.push(&confirm);
        self.peer = Some(peer);
        self.keys = Some(keys);
        self.sc = 1;
        self.state = SaeState::Confirmed;
        Ok(SaeStep::Send(frame))
    }

    /// Status 76 (12.4.6): the group, then the token (in an Anti-Clogging
    /// Token Container element with hash-to-element); the commit again
    /// with it.
    fn token_request(&mut self, rest: &[u8]) -> Result<SaeStep, SaeReject> {
        if self.state != SaeState::Committed {
            return Err(SaeReject::Unexpected);
        }
        if rest.len() < 2 {
            return Err(SaeReject::Malformed);
        }
        let group = le16(rest);
        if group != GROUP_P256 {
            return Err(SaeReject::Group(group));
        }
        let token: &[u8] = match self.method {
            PweMethod::HuntingAndPecking => &rest[2..],
            PweMethod::HashToElement => {
                let mut found: Option<&[u8]> = None;
                let whole = elements(&rest[2..], |id, body| {
                    if id == EID_EXTENSION && body.first() == Some(&EXT_ANTI_CLOGGING_TOKEN) {
                        found.get_or_insert(&body[1..]);
                    }
                });
                if !whole {
                    return Err(SaeReject::Malformed);
                }
                found.ok_or(SaeReject::Malformed)?
            }
        };
        if token.is_empty() {
            return Err(SaeReject::Malformed);
        }
        if token.len() > MAX_TOKEN {
            return Err(SaeReject::TokenTooLong);
        }
        if self.sync >= MAX_SYNC {
            return Err(SaeReject::TooManyRetries);
        }
        let commit = self.commit.clone().ok_or(SaeReject::Unexpected)?;
        self.token[..token.len()].copy_from_slice(token);
        self.token_len = token.len();
        self.sync += 1;
        Ok(SaeStep::Send(self.commit_frame(&commit)))
    }

    /// A confirm frame (transaction 2).
    fn peer_confirm(&mut self, status: u16, rest: &[u8]) -> Result<SaeStep, SaeReject> {
        if self.state != SaeState::Confirmed {
            return Err(SaeReject::Unexpected);
        }
        if status != status::SUCCESS {
            return Err(SaeReject::Status(status));
        }
        if rest.len() != 2 + 32 {
            return Err(SaeReject::Malformed);
        }
        let (Some(keys), Some(commit), Some(peer)) = (&self.keys, &self.commit, &self.peer) else {
            return Err(SaeReject::Unexpected);
        };
        if !keys.verify(le16(rest), &rest[2..], commit, peer) {
            return Err(SaeReject::ConfirmMismatch);
        }
        let keys = keys.clone();
        self.state = SaeState::Accepted;
        Ok(SaeStep::Accept(keys))
    }

    /// The commit (12.4.7.4): the group, the token (hunting-and-pecking:
    /// bare, before the scalar), the scalar, the element, the token
    /// container (hash-to-element: last).
    fn commit_frame(&self, c: &Commit) -> AuthFrame {
        let mut f = AuthFrame::new(1, self.method.commit_status());
        f.push(&GROUP_P256.to_le_bytes());
        let token = &self.token[..self.token_len];
        if self.method == PweMethod::HuntingAndPecking {
            f.push(token);
        }
        f.push(&c.scalar_bytes);
        f.push(&c.element_bytes);
        if self.method == PweMethod::HashToElement && !token.is_empty() {
            // A container's token came in an element: it fits in one.
            f.push(&[EID_EXTENSION, token.len() as u8 + 1, EXT_ANTI_CLOGGING_TOKEN]);
            f.push(token);
        }
        f
    }

    /// A confirm with this send-confirm.
    fn confirm_frame(&self, sc: u16) -> Option<AuthFrame> {
        let (keys, commit, peer) =
            (self.keys.as_ref()?, self.commit.as_ref()?, self.peer.as_ref()?);
        let mut f = AuthFrame::new(2, status::SUCCESS);
        f.push(&sc.to_le_bytes());
        f.push(&keys.confirm(sc, commit, peer));
        Some(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fe(hex: &str) -> FieldElement {
        Option::from(FieldElement::from_uint(U256::from_be_hex(hex))).unwrap()
    }

    fn hex32(hex: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
        }
        out
    }

    struct Vector {
        u0: &'static str,
        u1: &'static str,
        q0_x: &'static str,
        q0_y: &'static str,
        q1_x: &'static str,
        q1_y: &'static str,
        p_x: &'static str,
        p_y: &'static str,
    }

    /// RFC 9380 J.1.1, P256_XMD:SHA-256_SSWU_RO_: for each message, the
    /// field elements u[0], u[1], their maps Q0, Q1 (the simplified SWU
    /// map, Z = -10) and P = Q0 + Q1. The hash-to-field step
    /// (expand_message_xmd) is not 802.11's and is not here; u[0] and u[1]
    /// are taken as published.
    const RFC9380_P256: [Vector; 5] = [
        // msg = ""
        Vector {
            u0: "ad5342c66a6dd0ff080df1da0ea1c04b96e0330dd89406465eeba11582515009",
            u1: "8c0f1d43204bd6f6ea70ae8013070a1518b43873bcd850aafa0a9e220e2eea5a",
            q0_x: "ab640a12220d3ff283510ff3f4b1953d09fad35795140b1c5d64f313967934d5",
            q0_y: "dccb558863804a881d4fff3455716c836cef230e5209594ddd33d85c565b19b1",
            q1_x: "51cce63c50d972a6e51c61334f0f4875c9ac1cd2d3238412f84e31da7d980ef5",
            q1_y: "b45d1a36d00ad90e5ec7840a60a4de411917fbe7c82c3949a6e699e5a1b66aac",
            p_x: "2c15230b26dbc6fc9a37051158c95b79656e17a1a920b11394ca91c44247d3e4",
            p_y: "8a7a74985cc5c776cdfe4b1f19884970453912e9d31528c060be9ab5c43e8415",
        },
        // msg = "abc"
        Vector {
            u0: "afe47f2ea2b10465cc26ac403194dfb68b7f5ee865cda61e9f3e07a537220af1",
            u1: "379a27833b0bfe6f7bdca08e1e83c760bf9a338ab335542704edcd69ce9e46e0",
            q0_x: "5219ad0ddef3cc49b714145e91b2f7de6ce0a7a7dc7406c7726c7e373c58cb48",
            q0_y: "7950144e52d30acbec7b624c203b1996c99617d0b61c2442354301b191d93ecf",
            q1_x: "019b7cb4efcfeaf39f738fe638e31d375ad6837f58a852d032ff60c69ee3875f",
            q1_y: "589a62d2b22357fed5449bc38065b760095ebe6aeac84b01156ee4252715446e",
            p_x: "0bb8b87485551aa43ed54f009230450b492fead5f1cc91658775dac4a3388a0f",
            p_y: "5c41b3d0731a27a7b14bc0bf0ccded2d8751f83493404c84a88e71ffd424212e",
        },
        // msg = "abcdef0123456789"
        Vector {
            u0: "0fad9d125a9477d55cf9357105b0eb3a5c4259809bf87180aa01d651f53d312c",
            u1: "b68597377392cd3419d8fcc7d7660948c8403b19ea78bbca4b133c9d2196c0fb",
            q0_x: "a17bdf2965eb88074bc01157e644ed409dac97cfcf0c61c998ed0fa45e79e4a2",
            q0_y: "4f1bc80c70d411a3cc1d67aeae6e726f0f311639fee560c7f5a664554e3c9c2e",
            q1_x: "7da48bb67225c1a17d452c983798113f47e438e4202219dd0715f8419b274d66",
            q1_y: "b765696b2913e36db3016c47edb99e24b1da30e761a8a3215dc0ec4d8f96e6f9",
            p_x: "65038ac8f2b1def042a5df0b33b1f4eca6bff7cb0f9c6c1526811864e544ed80",
            p_y: "cad44d40a656e7aff4002a8de287abc8ae0482b5ae825822bb870d6df9b56ca3",
        },
        // msg = "q128_" followed by 128 "q"
        Vector {
            u0: "3bbc30446f39a7befad080f4d5f32ed116b9534626993d2cc5033f6f8d805919",
            u1: "76bb02db019ca9d3c1e02f0c17f8baf617bbdae5c393a81d9ce11e3be1bf1d33",
            q0_x: "c76aaa823aeadeb3f356909cb08f97eee46ecb157c1f56699b5efebddf0e6398",
            q0_y: "776a6f45f528a0e8d289a4be12c4fab80762386ec644abf2bffb9b627e4352b1",
            q1_x: "418ac3d85a5ccc4ea8dec14f750a3a9ec8b85176c95a7022f391826794eb5a75",
            q1_y: "fd6604f69e9d9d2b74b072d14ea13050db72c932815523305cb9e807cc900aff",
            p_x: "4be61ee205094282ba8a2042bcb48d88dfbb609301c49aa8b078533dc65a0b5d",
            p_y: "98f8df449a072c4721d241a3b1236d3caccba603f916ca680f4539d2bfb3c29e",
        },
        // msg = "a512_" followed by 512 "a"
        Vector {
            u0: "4ebc95a6e839b1ae3c63b847798e85cb3c12d3817ec6ebc10af6ee51adb29fec",
            u1: "4e21af88e22ea80156aff790750121035b3eefaa96b425a8716e0d20b4e269ee",
            q0_x: "d88b989ee9d1295df413d4456c5c850b8b2fb0f5402cc5c4c7e815412e926db8",
            q0_y: "bb4a1edeff506cf16def96afff41b16fc74f6dbd55c2210e5b8f011ba32f4f40",
            q1_x: "a281e34e628f3a4d2a53fa87ff973537d68ad4fbc28d3be5e8d9f6a2571c5a4b",
            q1_y: "f6ed88a7aab56a488100e6f1174fa9810b47db13e86be999644922961206e184",
            p_x: "457ae2981f70ca85d8e24c308b14db22f3e3862c5ea0f652ca38b5e49cd64bc5",
            p_y: "ecb9f0eadc9aeed232dabc53235368c1394c78de05dd96893eefa62b0f4757dc",
        },
    ];

    fn xy(x: &str, y: &str) -> [u8; 64] {
        let mut out = [0u8; 64];
        out[..32].copy_from_slice(&hex32(x));
        out[32..].copy_from_slice(&hex32(y));
        out
    }

    #[test]
    fn rfc9380_p256_sswu() {
        for v in &RFC9380_P256 {
            let q0 = sswu(&fe(v.u0)).unwrap();
            let q1 = sswu(&fe(v.u1)).unwrap();
            assert_eq!(encode(&q0), xy(v.q0_x, v.q0_y), "Q0 of u0 {}", v.u0);
            assert_eq!(encode(&q1), xy(v.q1_x, v.q1_y), "Q1 of u1 {}", v.u1);
            assert_eq!(encode(&(q0 + q1)), xy(v.p_x, v.p_y), "P of u0 {}", v.u0);
        }
    }

    /// The 48-octet reduction against the integer arithmetic (the values
    /// are 2^384 - 1 and 2^376 mod p).
    #[test]
    fn reduce48_mod_p() {
        assert_eq!(
            reduce48(&[0xff; 48]),
            fe("fffffffe00000001000000000000000200000002fffffffffffffffefffffffd")
        );
        let mut v = [0u8; 48];
        v[0] = 1;
        assert_eq!(
            reduce48(&v),
            fe("feffffff00000000ff000000000000000200000100fffffffffffffffeffffff")
        );
        let mut small = [0u8; 48];
        small[47] = 7;
        assert_eq!(reduce48(&small), FieldElement::from_u64(7));
    }

    /// val mod (r - 1) + 1 at its edges.
    #[test]
    fn val_mod_r_minus_1() {
        let r1 = hex32(R_MINUS_1_HEX);
        assert_eq!(mod_r_minus_1_plus_1(&r1), Scalar::ONE);
        assert_eq!(mod_r_minus_1_plus_1(&[0; 32]), Scalar::ONE);
        let mut r2 = r1;
        r2[31] -= 1;
        assert_eq!(mod_r_minus_1_plus_1(&r2).to_repr().as_slice(), &r1[..]);
        assert_eq!(
            mod_r_minus_1_plus_1(&[0xff; 32]).to_repr().as_slice(),
            &hex32("00000000ffffffff00000000000000004319055258e8617b0c46353d039cdab0")[..]
        );
    }

    /// RFC 5869's HKDF-Expand against its test case 1 (A.1): PRK and OKM
    /// as published.
    #[test]
    fn rfc5869_hkdf_expand() {
        let prk = hex32("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5");
        let info: [u8; 10] = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
        let mut okm = [0u8; 42];
        hkdf_expand(&prk, &info, &mut okm);
        let want =
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865";
        for (i, b) in okm.iter().enumerate() {
            assert_eq!(*b, u8::from_str_radix(&want[2 * i..2 * i + 2], 16).unwrap(), "octet {i}");
        }
    }
}
