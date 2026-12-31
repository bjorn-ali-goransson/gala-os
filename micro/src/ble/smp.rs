//! Pairing (Core Specification Vol 3, Part H) as the initiator, which has
//! a display and no keys of its own: Secure Connections where both can,
//! legacy pairing else; six digits to type where the peer has keys, Just
//! Works else. The controller has all the arithmetic (`Calc`, `Want`).
//!
//! A key shorter than 16 bytes is refused, whatever the peer says of
//! itself. Numeric comparison never comes up: it takes a yes or no from a
//! person, for whom this has no button, and `DISPLAY_ONLY` says so.

use super::crypto::{Block, Calc, Goal, on_curve, reversed};
use super::l2cap::{self, Outbox};
use super::{Address, Code, Step};

const DISPLAY_ONLY: u8 = 0;
// AuthReq.
const BONDING: u8 = 0x01;
const MITM: u8 = 0x04;
const SECURE: u8 = 0x08;
// Key distribution.
const ENCRYPTION_KEY: u8 = 1;
const IDENTITY_KEY: u8 = 2;

// Pairing Failed's reasons.
const NO_OOB: Code = Code::Refusing(2);
const TOO_WEAK: Code = Code::Refusing(3);
const WRONG_CONFIRM: Code = Code::Refusing(4);
const SHORT_KEY: Code = Code::Refusing(6);
const INVALID: Code = Code::Refusing(0x0a);
const WRONG_CHECK: Code = Code::Refusing(0x0b);

/// Between two messages of the peer's (100 ns).
const PATIENCE: u64 = 30 * 10_000_000;

/// The passkey's rounds in Secure Connections, one a bit.
const ROUNDS: u8 = 20;

/// What is kept of a paired keyboard, so that it comes back without
/// pairing. Secret.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Bond {
    /// Its identity: a public or a static random address.
    pub address: Address,
    /// What resolves its private addresses; zeros: it has none.
    pub irk: Block,
    pub ltk: Block,
    pub ediv: u16,
    pub rand: [u8; 8],
    /// It was paired with a passkey, not Just Works.
    pub passkey: bool,
}

impl core::fmt::Debug for Bond {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Bond with {}", self.address)
    }
}

impl Bond {
    pub(super) const NONE: Self = Bond {
        address: Address::NONE,
        irk: [0; 16],
        ltk: [0; 16],
        ediv: 0,
        rand: [0; 8],
        passkey: false,
    };

    /// A record for the board's flash.
    pub const SIZE: usize = 53;
    const FORM: u8 = 1;

    fn sum(bytes: &[u8]) -> [u8; 2] {
        bytes.iter().fold(0u16, |n, &b| n.rotate_left(3) ^ u16::from(b)).to_le_bytes()
    }

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut out = [0; Self::SIZE];
        out[0] = Self::FORM;
        out[1] = self.address.kind | u8::from(self.passkey) << 1;
        out[2..8].copy_from_slice(&self.address.bytes);
        out[8..24].copy_from_slice(&self.irk);
        out[24..40].copy_from_slice(&self.ltk);
        out[40..42].copy_from_slice(&self.ediv.to_le_bytes());
        out[42..50].copy_from_slice(&self.rand);
        let sum = Self::sum(&out[..51]);
        out[51..].copy_from_slice(&sum);
        out
    }

    /// None: erased flash, half a record, or another form.
    pub fn from_bytes(from: &[u8; Self::SIZE]) -> Option<Self> {
        if from[0] != Self::FORM || Self::sum(&from[..51]) != from[51..] || from[1] > 3 {
            return None;
        }
        let mut bond = Self::NONE;
        bond.address.kind = from[1] & 1;
        bond.passkey = from[1] & 2 != 0;
        bond.address.bytes.copy_from_slice(&from[2..8]);
        bond.irk.copy_from_slice(&from[8..24]);
        bond.ltk.copy_from_slice(&from[24..40]);
        bond.ediv = u16::from_le_bytes([from[40], from[41]]);
        bond.rand.copy_from_slice(&from[42..50]);
        Some(bond)
    }
}

/// What the controller is to do next for a pairing.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Want {
    Nothing,
    /// A new key pair of ours.
    LocalKey,
    /// The DHKey with the peer's public key (`Smp::peer_key`).
    DhKey,
    /// Eight random bytes.
    Random,
    /// The link encrypted with `Smp::bond`'s key.
    Encrypt,
}

/// What happened that the outside must know.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum News {
    /// The digits to show.
    Type(u32),
    /// The link is encrypted and all keys are here; whether `bond` is new.
    Done { new: bool },
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Idle,
    LocalKey,
    Features,
    PublicKey,
    DhKey,
    /// Random bytes for the passkey, or for our nonce (its half).
    Digits,
    Nonce(u8),
    /// The controller calculates.
    Busy,
    Confirm,
    Random,
    Check,
    Encrypt,
    Keys,
}

/// What a step works with.
pub struct With<'a> {
    pub calc: &'a mut Calc,
    pub out: &'a mut Outbox,
    pub now: u64,
}

impl With<'_> {
    fn send(&mut self, code: u8, value: &[u8]) -> Result<(), Code> {
        self.out.put(l2cap::SMP, &[&[code], value])
    }

    /// A value of 16 bytes, which goes out low byte first.
    fn send_block(&mut self, code: u8, value: &Block) -> Result<(), Code> {
        self.send(code, &reversed(*value))
    }
}

pub struct Smp {
    state: State,
    pub want: Want,
    news: Option<News>,
    /// Until when the peer may stay silent.
    pub until: Option<u64>,
    secure: bool,
    /// Where a passkey is used; else zero, as the calculations take it.
    passkey: Option<u32>,
    /// Nothing less than a passkey will do.
    strict: bool,
    round: u8,
    /// The peer's confirm value has come already.
    confirmed: bool,
    /// The keys still to come.
    keys: u8,
    /// The pairing request and response as they were sent.
    request: [u8; 7],
    response: [u8; 7],
    /// The addresses, their type first, high byte first.
    a: [u8; 7],
    b: [u8; 7],
    /// The public keys, x then y; ours only as far as it is used again.
    ours: [u8; 32],
    theirs: [[u8; 32]; 2],
    dhkey: [u8; 32],
    na: Block,
    nb: Block,
    confirm: Block,
    mac: Block,
    pub bond: Bond,
}

fn block(value: &[u8]) -> Result<Block, Code> {
    value.try_into().map(reversed).map_err(|_| INVALID)
}

fn seven(address: &Address) -> [u8; 7] {
    let [a, b, c, d, e, f] = address.bytes;
    [address.kind, f, e, d, c, b, a]
}

impl Smp {
    pub const fn new() -> Self {
        Smp {
            state: State::Idle,
            want: Want::Nothing,
            news: None,
            until: None,
            secure: false,
            passkey: None,
            strict: false,
            round: 0,
            confirmed: false,
            keys: 0,
            request: [0; 7],
            response: [0; 7],
            a: [0; 7],
            b: [0; 7],
            ours: [0; 32],
            theirs: [[0; 32]; 2],
            dhkey: [0; 32],
            na: [0; 16],
            nb: [0; 16],
            confirm: [0; 16],
            mac: [0; 16],
            bond: Bond::NONE,
        }
    }

    pub fn step(&self) -> Step {
        match self.state {
            State::Idle | State::Features => Step::Features,
            State::LocalKey => Step::LocalKey,
            State::PublicKey => Step::PublicKey,
            State::DhKey => Step::DhKey,
            State::Digits | State::Nonce(_) => Step::Random,
            State::Busy | State::Confirm | State::Random => Step::Confirm,
            State::Check => Step::Check,
            State::Encrypt => Step::Encrypt,
            State::Keys => Step::KeyExchange,
        }
    }

    pub fn is_idle(&self) -> bool {
        self.state == State::Idle
    }

    pub fn is_encrypting(&self) -> bool {
        self.state == State::Encrypt
    }

    pub fn news(&mut self) -> Option<News> {
        self.news.take()
    }

    /// Whether it is secure, and with a passkey.
    pub fn kind(&self) -> (bool, bool) {
        (self.secure, self.passkey.is_some())
    }

    /// Pairs with the peer of a new connection. `curve`: the controller
    /// has elliptic curves; `strict`: only with a passkey.
    pub fn pair(&mut self, us: &Address, peer: &Address, curve: bool, strict: bool, now: u64) {
        *self = Smp::new();
        (self.a, self.b, self.strict) = (seven(us), seven(peer), strict);
        self.bond.address = *peer;
        self.until = Some(now + PATIENCE);
        self.secure = curve;
        (self.state, self.want) = (State::LocalKey, Want::LocalKey);
    }

    /// Encrypts with the key kept.
    pub fn resume(&mut self, bond: &Bond, now: u64) {
        *self = Smp::new();
        self.bond = *bond;
        self.until = Some(now + PATIENCE);
        (self.state, self.want) = (State::Encrypt, Want::Encrypt);
    }

    /// The first message, once the local key is there or cannot be.
    pub fn request(&mut self, with: &mut With<'_>) -> Result<(), Code> {
        if self.state != State::LocalKey {
            return Ok(());
        }
        self.want = Want::Nothing;
        let auth = BONDING | MITM | if self.secure { SECURE } else { 0 };
        let keys = ENCRYPTION_KEY | IDENTITY_KEY;
        self.request = [1, DISPLAY_ONLY, 0, auth, 16, 0, keys];
        self.state = State::Features;
        with.out.put(l2cap::SMP, &[&self.request])
    }

    /// The controller's key pair: the public key, or that it has none.
    pub fn local_key(&mut self, key: Option<&[u8; 64]>, with: &mut With<'_>) -> Result<(), Code> {
        if self.state != State::LocalKey {
            return Ok(());
        }
        self.secure = key.is_some();
        if let Some(key) = key {
            let [x, y] = halves(key);
            // y goes out once and is not needed again: it waits here.
            (self.ours, self.dhkey) = (reversed(x), reversed(y));
        }
        self.request(with)
    }

    /// What HCI_LE_Generate_DHKey takes.
    pub fn peer_key(&self) -> [u8; 64] {
        let mut key = [0; 64];
        key[..32].copy_from_slice(&reversed(self.theirs[0]));
        key[32..].copy_from_slice(&reversed(self.theirs[1]));
        key
    }

    pub fn dhkey(&mut self, key: &[u8; 32]) -> Result<(), Code> {
        if self.state != State::DhKey {
            return Ok(());
        }
        self.want = Want::Nothing;
        // The controller's word for a point that is not on the curve.
        if *key == [0xff; 32] {
            return Err(INVALID);
        }
        self.dhkey = reversed(*key);
        self.digits_or_nonce();
        Ok(())
    }

    fn has_keys(&self) -> bool {
        // KeyboardOnly, KeyboardDisplay.
        matches!(self.response[1], 2 | 4)
    }

    fn digits_or_nonce(&mut self) {
        self.want = Want::Random;
        self.state = if self.has_keys() { State::Digits } else { State::Nonce(0) };
    }

    /// Eight random bytes.
    pub fn random(&mut self, bytes: [u8; 8], with: &mut With<'_>) -> Result<(), Code> {
        match self.state {
            State::Digits => {
                let digits = (u64::from_le_bytes(bytes) % 1_000_000) as u32;
                self.passkey = Some(digits);
                self.news = Some(News::Type(digits));
                self.state = State::Nonce(0);
            }
            State::Nonce(0) => {
                self.na[..8].copy_from_slice(&bytes);
                self.state = State::Nonce(1);
            }
            State::Nonce(_) => {
                self.na[8..].copy_from_slice(&bytes);
                self.want = Want::Nothing;
                self.until = Some(with.now + PATIENCE);
                self.state = State::Busy;
                if !self.secure {
                    let tk = self.r();
                    with.calc.c1(
                        true,
                        &tk,
                        &self.na,
                        &self.request,
                        &self.response,
                        [&self.a, &self.b],
                    );
                } else if self.passkey.is_some() {
                    with.calc.f4(Goal::Ours, &self.ours, &self.theirs[0], &self.na, self.z());
                } else if self.confirmed {
                    return self.send_random(with);
                } else {
                    // Just Works: the peer commits itself first.
                    self.state = State::Confirm;
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// The passkey as f6's r and legacy pairing's TK.
    fn r(&self) -> Block {
        u128::from(self.passkey.unwrap_or(0)).to_be_bytes()
    }

    /// The passkey's bit of this round, as f4 takes it; 0 without one.
    fn z(&self) -> u8 {
        self.passkey.map_or(0, |p| 0x80 | (p >> self.round & 1) as u8)
    }

    fn send_random(&mut self, with: &mut With<'_>) -> Result<(), Code> {
        self.state = State::Random;
        with.send_block(4, &self.na)
    }

    /// A result of `Calc`'s.
    pub fn calculated(
        &mut self,
        goal: Goal,
        value: Block,
        with: &mut With<'_>,
    ) -> Result<(), Code> {
        if self.state != State::Busy {
            return Ok(());
        }
        let (a, b) = (&self.a, &self.b);
        match goal {
            Goal::Inner { ours } => with.calc.c1_outer(ours, &self.r(), value, [a, b]),
            // Our confirm value, or our check.
            Goal::Ours if self.mac == [0; 16] => {
                self.state = State::Confirm;
                return with.send_block(3, &value);
            }
            Goal::Ours => {
                self.state = State::Check;
                return with.send_block(0x0d, &value);
            }
            Goal::Theirs if self.mac == [0; 16] => {
                if value != self.confirm {
                    return Err(WRONG_CONFIRM);
                }
                self.confirmed = false;
                if !self.secure {
                    with.calc.s1(&self.r(), &self.nb, &self.na);
                } else if self.passkey.is_some() && self.round + 1 < ROUNDS {
                    self.round += 1;
                    (self.state, self.want) = (State::Nonce(0), Want::Random);
                } else {
                    with.calc.f5_salted(&self.dhkey);
                }
            }
            Goal::Theirs => {
                if value != self.confirm {
                    return Err(WRONG_CHECK);
                }
                self.encrypt();
            }
            Goal::Stk => {
                self.bond.ltk = value;
                self.encrypt();
            }
            // T waits where the LTK will be.
            Goal::Salted => {
                self.bond.ltk = value;
                with.calc.f5(Goal::Mac, &value, [&self.na, &self.nb], [a, b]);
            }
            Goal::Mac => {
                self.mac = value;
                let t = self.bond.ltk;
                with.calc.f5(Goal::Ltk, &t, [&self.na, &self.nb], [a, b]);
            }
            Goal::Ltk => {
                self.bond.ltk = value;
                let io = [self.request[3], self.request[2], self.request[1]];
                let r = self.r();
                with.calc.f6(Goal::Ours, &self.mac, [&self.na, &self.nb], &r, &io, [a, b]);
            }
            Goal::Address => {}
        }
        Ok(())
    }

    fn encrypt(&mut self) {
        (self.state, self.want) = (State::Encrypt, Want::Encrypt);
    }

    /// The link is encrypted.
    pub fn encrypted(&mut self) {
        if self.state != State::Encrypt {
            return;
        }
        self.want = Want::Nothing;
        self.state = State::Keys;
        self.all_here();
    }

    fn all_here(&mut self) {
        if self.keys == 0 {
            (self.state, self.until) = (State::Idle, None);
            self.news = Some(News::Done { new: self.request[0] != 0 });
        }
    }

    /// Whether the peer gave what it takes to come back.
    pub fn is_bond(&self) -> bool {
        self.response[3] & BONDING != 0 && (self.secure || self.response[6] & ENCRYPTION_KEY != 0)
    }

    /// A message of the peer's.
    pub fn received(&mut self, message: &[u8], with: &mut With<'_>) -> Result<(), Code> {
        let Some((&code, value)) = message.split_first() else { return Err(INVALID) };
        match (code, self.state) {
            // Pairing Failed, whatever is going on.
            (5, State::Idle) => return Ok(()),
            (5, _) => return Err(Code::Refused(value.first().copied().unwrap_or(0))),
            // A security request: it is what is going on already.
            (0x0b, _) => return Ok(()),
            // Keypress notifications, for a display that shows them.
            (0x0e, s) if s != State::Idle => {
                self.until = Some(with.now + PATIENCE);
                return Ok(());
            }
            (2, State::Features) => {
                self.response = message.try_into().map_err(|_| INVALID)?;
                self.features(with)?;
            }
            (0x0c, State::PublicKey) => {
                let key: &[u8; 64] = value.try_into().map_err(|_| INVALID)?;
                self.theirs = halves(key).map(reversed);
                // Our own back would let it through all the rest without
                // the passkey; off the curve, it would learn our secret.
                if self.theirs[0] == self.ours || !on_curve(&self.theirs[0], &self.theirs[1]) {
                    return Err(INVALID);
                }
                (self.state, self.want) = (State::DhKey, Want::DhKey);
            }
            (3, State::Confirm) => {
                self.confirm = block(value)?;
                self.send_random(with)?;
            }
            // Just Works: the peer does not wait for the DHKey.
            (3, State::DhKey | State::Nonce(_))
                if self.secure && !self.has_keys() && !self.confirmed =>
            {
                self.confirm = block(value)?;
                self.confirmed = true;
            }
            (4, State::Random) => {
                self.nb = block(value)?;
                // Our own back: no sign that it knows the passkey.
                if self.nb == self.na {
                    return Err(WRONG_CONFIRM);
                }
                self.state = State::Busy;
                if self.secure {
                    let (z, theirs) = (self.z(), &self.theirs[0]);
                    with.calc.f4(Goal::Theirs, theirs, &self.ours, &self.nb, z);
                } else {
                    let (tk, a, b) = (self.r(), &self.a, &self.b);
                    with.calc.c1(false, &tk, &self.nb, &self.request, &self.response, [a, b]);
                }
            }
            (0x0d, State::Check) => {
                self.confirm = block(value)?;
                self.state = State::Busy;
                let io = [self.response[3], self.response[2], self.response[1]];
                let (r, nonces) = (self.r(), [&self.nb, &self.na]);
                with.calc.f6(Goal::Theirs, &self.mac, nonces, &r, &io, [&self.b, &self.a]);
            }
            (6..=9, State::Keys) => self.key(code, value)?,
            // Its own pairing request is an initiator's: not its part.
            (1, _) => return Err(Code::Refusing(7)),
            _ => return Err(Code::Malformed),
        }
        if self.until.is_some() {
            self.until = Some(with.now + PATIENCE);
        }
        Ok(())
    }

    fn features(&mut self, with: &mut With<'_>) -> Result<(), Code> {
        let [_, io, oob, auth, size, ours, theirs] = self.response;
        if io > 4 || oob > 1 || !(7..=16).contains(&size) {
            return Err(INVALID);
        }
        if oob != 0 {
            return Err(NO_OOB);
        }
        if size < 16 {
            return Err(SHORT_KEY);
        }
        // It may leave out keys that were offered, not add any.
        if ours & !self.request[5] != 0 || theirs & !self.request[6] != 0 {
            return Err(INVALID);
        }
        if self.strict && !self.has_keys() {
            return Err(TOO_WEAK);
        }
        self.secure &= auth & SECURE != 0;
        self.keys = theirs & if self.secure { IDENTITY_KEY } else { !0 };
        self.bond.passkey = self.has_keys();
        if !self.secure {
            self.digits_or_nonce();
            return Ok(());
        }
        self.state = State::PublicKey;
        let (x, y) = (reversed(self.ours), reversed(self.dhkey));
        with.out.put(l2cap::SMP, &[&[0x0c], &x, &y])
    }

    /// The keys to keep, in the order the Specification gives them.
    fn key(&mut self, code: u8, value: &[u8]) -> Result<(), Code> {
        let encryption = self.keys & ENCRYPTION_KEY != 0;
        match (code, value.len()) {
            (6, 16) if encryption => self.bond.ltk = block(value)?,
            (7, 10) if encryption => {
                self.bond.ediv = u16::from_le_bytes([value[0], value[1]]);
                self.bond.rand.copy_from_slice(&value[2..]);
                self.keys &= !ENCRYPTION_KEY;
            }
            (8, 16) if !encryption => self.bond.irk = block(value)?,
            (9, 7) if !encryption => {
                // Public, or static random: the two that do not change.
                if value[0] > 1 || (value[0] == 1 && value[6] >> 6 != 3) {
                    return Err(INVALID);
                }
                self.bond.address.kind = value[0];
                self.bond.address.bytes.copy_from_slice(&value[1..]);
                self.keys &= !IDENTITY_KEY;
            }
            _ => return Err(INVALID),
        }
        self.all_here();
        Ok(())
    }
}

fn halves(key: &[u8; 64]) -> [[u8; 32]; 2] {
    let mut out = [[0; 32]; 2];
    out[0].copy_from_slice(&key[..32]);
    out[1].copy_from_slice(&key[32..]);
    out
}
