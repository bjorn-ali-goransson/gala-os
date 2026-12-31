//! A Bluetooth keyboard from the radio's packets to typed bytes, against
//! a controller and a keyboard made here (common/keyboard.rs).
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

#[path = "common/keyboard.rs"]
mod keyboard;
#[path = "common/term.rs"]
mod term;

use gala_micro::ble::crypto::{self, Calc, Goal, on_curve};
use gala_micro::ble::hci::Hci;
use gala_micro::ble::keys::US;
use gala_micro::ble::report::{Down, Light, Map};
use gala_micro::ble::say::{Code, Event, Show, Step};
use gala_micro::ble::{Ble, Bond};
use gala_micro::kernel::{KERNEL32, Kernel, Platform};
use gala_micro::linux::{self, Program};
use gala_micro::mem::{CodeCache, PAGE};
use gala_micro::store::{Files, ROOT, Store};
use keyboard::{
    Block, Fault, KEYS, Keyboard, LIGHT, MAP, MAP_AT, Radio, Rng, attributes, point, shared,
};

const MS: u64 = 10_000;
const SECOND: u64 = 1000 * MS;

/// The host, the radio, the clock and the person.
struct World {
    ble: Ble,
    radio: Radio,
    now: u64,
    /// The person types the digits that are shown, plus this.
    slip: u32,
    types: bool,
    log: Vec<Event>,
    shown: Vec<Show>,
    lines: Vec<String>,
}

impl World {
    fn new(keyboard: Keyboard) -> Self {
        World {
            ble: Ble::new(&US),
            radio: Radio::new(keyboard),
            now: 0,
            slip: 0,
            types: true,
            log: Vec::new(),
            shown: Vec::new(),
            lines: Vec::new(),
        }
    }

    fn poll(&mut self) -> u64 {
        let sent = self.radio.from_host.len();
        // One packet at a time, so that every line is seen.
        self.radio.given = 1;
        let next = self.ble.poll(self.now, &mut self.radio);
        assert!(next >= self.now, "a time that is over");
        assert!(self.radio.from_host.len() - sent < 120, "unbounded work");
        while let Some(event) = self.ble.event() {
            assert!(event.to_string().len() < 160);
            self.log.push(event);
        }
        let show = self.ble.caption().0.show;
        if self.shown.last() != Some(&show) {
            self.shown.push(show);
            self.lines.push(self.ble.caption().0.to_string());
            if let (Show::Type(digits), true) = (show, self.types) {
                self.radio.types((digits + self.slip) % 1_000_000);
            }
        }
        next
    }

    /// Runs for so long, or until `done`: whether it was.
    fn until(&mut self, long: u64, done: impl Fn(&World) -> bool) -> bool {
        let end = self.now + long;
        let mut advert = self.now;
        loop {
            let next = self.poll();
            if done(self) {
                return true;
            }
            if !self.radio.to_host.is_empty() {
                continue;
            }
            if self.now >= end {
                return false;
            }
            if self.now >= advert {
                self.radio.advertises();
                advert = self.now + 100 * MS;
            }
            if self.radio.to_host.is_empty() {
                self.now = next.max(self.now + 1).min(advert).min(end);
            }
        }
    }

    fn wait(&mut self, long: u64) {
        self.until(long, |_| false);
    }

    fn shows(&self, show: Show) -> bool {
        self.shown.last() == Some(&show)
    }

    #[track_caller]
    fn connects(&mut self) {
        let done = self.until(60 * SECOND, |w| w.shows(Show::Connected));
        assert!(done, "{:#?}\n{:#?}", self.log, self.lines);
        self.wait(100 * MS);
    }

    #[track_caller]
    fn fails(&mut self, step: Step, code: Code) {
        let done = self.until(60 * SECOND, |w| w.log.contains(&Event::Failed(step, code)));
        assert!(done, "{:#?}", self.log);
        self.wait(SECOND);
        assert!(!self.radio.linked, "it hangs up");
        assert!(!self.shown.contains(&Show::Connected));
    }

    fn report(&mut self, modifiers: u8, keys: &[u8]) {
        let mut report = [modifiers, 0, 0, 0, 0, 0, 0, 0];
        report[2..2 + keys.len()].copy_from_slice(keys);
        self.radio.report(KEYS, &report);
        self.wait(10 * MS);
    }

    fn press(&mut self, modifiers: u8, key: u8) {
        self.report(modifiers, &[key]);
        self.report(0, &[]);
    }

    fn read(&mut self) -> Vec<u8> {
        let mut buf = [0; 64];
        let n = self.ble.read(self.now, &mut buf);
        buf[..n].to_vec()
    }

    /// The bond the board would store, by way of its bytes.
    fn stored(&mut self) -> Option<Bond> {
        self.ble.bond().flatten().map(|b| Bond::from_bytes(&b.to_bytes()).expect("a bond"))
    }
}

fn paired(world: &World) -> Option<(bool, bool, bool)> {
    world.log.iter().find_map(|e| match *e {
        Event::Paired { secure, passkey, bonded } => Some((secure, passkey, bonded)),
        _ => None,
    })
}

// --- The Specification's sample data -----------------------------------------------

fn hex<const N: usize>(text: &str) -> [u8; N] {
    let digits: String = text.split_whitespace().collect();
    assert_eq!(digits.len(), 2 * N);
    std::array::from_fn(|n| u8::from_str_radix(&digits[2 * n..2 * n + 2], 16).unwrap())
}

/// Runs a calculation of gala's to its end with the test's AES.
fn run(calc: &mut Calc) -> (Goal, Block) {
    loop {
        let input = calc.input().expect("a block");
        calc.sent = true;
        let turned = |b: &[u8]| -> Block { std::array::from_fn(|n| b[15 - n]) };
        let out = keyboard::e(&turned(&input[..16]), &turned(&input[16..]));
        if let Some(done) = calc.output(turned(&out)) {
            assert!(calc.is_idle());
            return done;
        }
    }
}

/// RFC 4493, 4.
#[test]
fn cmac_of_the_rfc() {
    let key = hex("2b7e1516 28aed2a6 abf71588 09cf4f3c");
    let message: [u8; 64] = hex("6bc1bee2 2e409f96 e93d7e11 7393172a ae2d8a57 1e03ac9c 9eb76fac \
         45af8e51 30c81c46 a35ce411 e5fbc119 1a0a52ef f69f2445 df4f9b17 ad2b417b e66c3710");
    for (len, mac) in [
        (0, "bb1d6929 e9593728 7fa37d12 9b756746"),
        (16, "070a16b4 6b4d4144 f79bdd9d d04a287c"),
        (40, "dfa66747 de9ae630 30ca3261 1497c827"),
        (64, "51f0bebf 7e3b9d92 fc497417 79363cfe"),
    ] {
        assert_eq!(keyboard::cmac(&key, &message[..len]), hex(mac));
        let mut calc = Calc::new();
        calc.cmac(Goal::Ours, &key, &[&message[..len / 2], &message[len / 2..len]]);
        assert_eq!(run(&mut calc), (Goal::Ours, hex(mac)));
    }
}

/// Core Specification Vol 3, Part H, Appendix D, and 2.2.3 and 2.2.4's
/// examples: the test's functions and gala's.
#[test]
fn the_specifications_samples() {
    let u: [u8; 32] =
        hex("20b003d2 f297be2c 5e2c83a7 e9f9a5b9 eff49111 acf4fddb cc030148 0e359de6");
    let v: [u8; 32] =
        hex("55188b3d 32f6bb9a 900afcfb eed4e72a 59cb9ac2 f19d7cfb 6b4fdd49 f47fc5fd");
    let n1: Block = hex("d5cb8454 d177733e ffffb2ec 712baeab");
    let n2: Block = hex("a6e8e7cc 25a75f6e 216583f7 ff3dc4cf");
    let mut calc = Calc::new();

    let f4 = hex("f2c916f1 07a9bd1c f1eda1be a974872d");
    assert_eq!(keyboard::f4(&u, &v, &n1, 0), f4);
    calc.f4(Goal::Ours, &u, &v, &n1, 0);
    assert_eq!(run(&mut calc).1, f4);

    // gala has no numeric comparison: the test's alone.
    assert_eq!(keyboard::g2(&u, &v, &n1, &n2), 0x2f9e_d5ba);

    let w = hex("ec0234a3 57c8ad05 341010a6 0a397d9b 99796b13 b4f866f1 868d34f3 73bfa698");
    let a1: [u8; 7] = hex("00 56123737bfce");
    let a2: [u8; 7] = hex("00 a713702dcfc1");
    let mac: Block = hex("2965f176 a1084a02 fd3f6a20 ce636e20");
    let ltk: Block = hex("69867911 69d7cd23 980522b5 94750a38");
    assert_eq!(keyboard::f5(&w, &n1, &n2, &a1, &a2), (mac, ltk));
    calc.f5_salted(&w);
    let (_, t) = run(&mut calc);
    for (goal, out) in [(Goal::Mac, mac), (Goal::Ltk, ltk)] {
        calc.f5(goal, &t, [&n1, &n2], [&a1, &a2]);
        assert_eq!(run(&mut calc), (goal, out));
    }

    let r: Block = hex("12a3343b b453bb54 08da42d2 0c2d0fc8");
    let io = hex("010102");
    let f6 = hex("e3c47398 9cd0e8c5 d26c0b09 da958f61");
    assert_eq!(keyboard::f6(&mac, [&n1, &n2], &r, &io, &a1, &a2), f6);
    calc.f6(Goal::Ours, &mac, [&n1, &n2], &r, &io, [&a1, &a2]);
    assert_eq!(run(&mut calc).1, f6);

    let k = [0; 16];
    let r = hex("5783d521 56ad6f0e 6388274e c6702ee0");
    let (preq, pres): ([u8; 7], [u8; 7]) = (hex("07071000000101"), hex("05000800000302"));
    let (ia, ra): ([u8; 7], [u8; 7]) = (hex("01 a1a2a3a4a5a6"), hex("00 b1b2b3b4b5b6"));
    let c1 = hex("1e1e3fef 878988ea d2a74dc5 bef13b86");
    assert_eq!(keyboard::c1(&k, &r, &preq, &pres, &ia, &ra), c1);
    let turned = |b: [u8; 7]| crypto::reversed(b);
    calc.c1(true, &k, &r, &turned(preq), &turned(pres), [&ia, &ra]);
    let (goal, inner) = run(&mut calc);
    assert_eq!(goal, Goal::Inner { ours: true });
    calc.c1_outer(true, &k, inner, [&ia, &ra]);
    assert_eq!(run(&mut calc), (Goal::Ours, c1));

    let r1 = hex("000f0e0d 0c0b0a09 11223344 55667788");
    let r2 = hex("01020304 05060708 99aabbcc ddeeff00");
    let s1 = hex("9a1fe1f0 e8b0f49b 5b4216ae 796da062");
    assert_eq!(keyboard::s1(&k, &r1, &r2), s1);
    calc.s1(&k, &r1, &r2);
    assert_eq!(run(&mut calc).1, s1);

    let irk = hex("ec0234a3 57c8ad05 341010a6 0a397d9b");
    assert_eq!(keyboard::ah(&irk, &[0x70, 0x81, 0x94]), [0x0d, 0xfb, 0xaa]);
    let address = [0xaa, 0xfb, 0x0d, 0x94, 0x81, 0x70];
    calc.ah(&irk, &address);
    assert!(crypto::is_hash(&run(&mut calc).1, &address));
    assert!(!crypto::is_hash(&run_again(&irk, &address), &[0xab, 0xfb, 0x0d, 0x94, 0x81, 0x70]));
}

fn run_again(irk: &Block, address: &[u8; 6]) -> Block {
    let mut calc = Calc::new();
    calc.ah(irk, address);
    run(&mut calc).1
}

/// Vol 2, Part G, 7.1.2.1, and keys of RustCrypto's.
#[test]
fn points_on_the_curve() {
    let x: [u8; 32] =
        hex("20b003d2 f297be2c 5e2c83a7 e9f9a5b9 eff49111 acf4fddb cc030148 0e359de6");
    let y: [u8; 32] =
        hex("dc809c49 652aeb6d 63329abf 5a52155c 766345c2 8fed3024 741c8ed0 1589d28b");
    assert!(on_curve(&x, &y));
    assert!(!on_curve(&y, &x));
    // Zero, and numbers that are not below the prime.
    assert!(!on_curve(&[0; 32], &[0; 32]));
    assert!(!on_curve(&[0xff; 32], &[0xff; 32]));
    let mut rng = Rng(77);
    for _ in 0..50 {
        let (x, y) = point(&rng.key());
        let (x, mut y): ([u8; 32], [u8; 32]) = (x.try_into().unwrap(), y.try_into().unwrap());
        assert!(on_curve(&x, &y));
        y[rng.below(32)] ^= 1 << rng.below(8);
        assert!(!on_curve(&x, &y));
    }
    // The test's own arithmetic, on the Specification's sample.
    let a = p256::SecretKey::from_slice(&hex::<32>(
        "3f49f6d4 a3c55f38 74c9b3e3 d2103f50 4aff607b eb40b799 5899b8a6 cd3c1abd",
    ));
    let bx: [u8; 32] =
        hex("1ea1f0f0 1faf1d96 09592284 f19e4c00 47b58afd 8615a69f 559077b2 2faaa190");
    let by: [u8; 32] =
        hex("4c55f33e 429dad37 7356703a 9ab85160 472d1130 e28e3676 5f89aff9 15b1214a");
    let w: [u8; 32] =
        hex("ec0234a3 57c8ad05 341010a6 0a397d9b 99796b13 b4f866f1 868d34f3 73bfa698");
    assert_eq!(shared(&a.unwrap(), &bx, &by).unwrap(), w);
}

// --- Pairing ----------------------------------------------------------------------------

/// Every way to pair, in every shape packets come in; then a key, and the
/// keyboard comes back without pairing.
#[test]
fn pairs_and_comes_back() {
    for secure in [true, false] {
        for io in 0..5 {
            for (piece, acl, mtu) in [(27, 27, 23), (1, 27, 23), (251, 251, 185), (9, 30, 48)] {
                for private in [false, true] {
                    pair_and_come_back(secure, io, (piece, acl, mtu), private);
                }
            }
        }
    }
}

fn pair_and_come_back(secure: bool, io: u8, (piece, acl, mtu): (usize, usize, u16), private: bool) {
    let mut keyboard = Keyboard::new();
    (keyboard.secure, keyboard.io, keyboard.piece, keyboard.mtu) = (secure, io, piece, mtu);
    if private {
        keyboard.irk = Some(*b"a secret of ours");
        keyboard.new_address();
    }
    let mut w = World::new(keyboard);
    w.radio.acl_len = acl;
    w.radio.busy = private;
    w.connects();
    let passkey = matches!(io, 2 | 4);
    assert_eq!(paired(&w), Some((secure, passkey, true)));
    assert_eq!(w.shown.iter().any(|s| matches!(s, Show::Type(_))), passkey);
    let gaps: Vec<_> = w.log.iter().filter(|e| matches!(e, Event::Gap(..))).collect();
    assert!(gaps.is_empty(), "{gaps:?}");
    let bond = w.stored().expect("a bond");
    assert_eq!(bond.address.bytes, w.radio.keyboard.identity.1);
    assert_eq!(bond.passkey, passkey);
    w.press(0, 0x04);
    assert_eq!(w.read(), b"a");

    // Out of reach, and back: it types before anything is asked again.
    w.radio.hang_up(8);
    (w.radio.keyboard.pairing_mode, w.radio.keyboard.asleep) = (false, true);
    w.radio.keyboard.new_address();
    w.wait(20 * MS);
    assert!(w.shows(Show::Lost), "{:?}", w.shown);
    w.radio.keyboard.asleep = false;
    let requests = w.radio.keyboard.got.len();
    w.connects();
    assert!(w.log.contains(&Event::Returned));
    let asked = w.radio.keyboard.got[requests..].iter().map(|g| g.1[0]).collect::<Vec<_>>();
    assert_eq!(asked, [2, 0x12, 0x12], "the size, the keys, the light");
    w.press(2, 0x05);
    assert_eq!(w.read(), b"B");
    assert!(w.ble.bond().is_none(), "nothing new to store");

    // The board was off: the bond comes from its store.
    let keyboard = std::mem::replace(&mut w.radio.keyboard, Keyboard::new());
    let mut w = World::new(keyboard);
    w.radio.keyboard.new_address();
    w.ble.remember(bond);
    w.connects();
    assert_eq!(paired(&w), None);
    w.press(0, 0x06);
    assert_eq!(w.read(), b"c");
}

/// What it shows, in words.
#[test]
fn what_a_person_sees() {
    let mut keyboard = Keyboard::new();
    keyboard.io = 2;
    keyboard.name = b"Evil\x1b[2J\xc3\xa5 name that goes on and on";
    let mut w = World::new(keyboard);
    w.connects();
    w.radio.keyboard.asleep = true;
    w.radio.hang_up(0x13);
    w.wait(SECOND);
    let Some(Show::Type(digits)) = w.shown.iter().find(|s| matches!(s, Show::Type(_))) else {
        panic!("no digits: {:?}", w.shown);
    };
    let name = "Evil?[2J?? name that goe";
    assert_eq!(
        w.lines,
        [
            "Bluetooth starts".to_string(),
            "Put the Bluetooth keyboard into pairing mode".into(),
            format!("Found {name}"),
            format!("Type {digits:06} on {name}, then Enter"),
            format!("Connected: {name}"),
            format!("Lost {name}: press a key on it"),
        ]
    );
    assert!(w.lines.iter().all(|l| l.len() < 80));
    let digits = format!("{digits:06}");
    assert!(!w.log.iter().any(|e| e.to_string().contains(&digits)), "the log has the digits");
}

/// A controller without elliptic curves, whether it says so or not, and
/// one whose buffers are shared with Classic.
#[test]
fn a_lesser_controller() {
    for lies in [false, true] {
        for io in [2, 3] {
            let mut keyboard = Keyboard::new();
            keyboard.io = io;
            let mut w = World::new(keyboard);
            (w.radio.curve, w.radio.lies, w.radio.shared_buffers) = (false, lies, true);
            w.connects();
            assert_eq!(paired(&w), Some((false, io == 2, true)));
        }
    }
}

/// A keyboard that gives no key works, and pairs again next time.
#[test]
fn no_key_to_keep() {
    let mut keyboard = Keyboard::new();
    (keyboard.secure, keyboard.bonds) = (false, false);
    let mut w = World::new(keyboard);
    w.connects();
    assert_eq!(paired(&w), Some((false, false, false)));
    assert_eq!(w.ble.bond(), Some(None));
    w.press(0, 0x04);
    assert_eq!(w.read(), b"a");
    w.log.clear();
    w.radio.hang_up(8);
    w.wait(50 * MS);
    w.connects();
    assert!(paired(&w).is_some());
}

// --- What goes wrong ----------------------------------------------------------------------

#[test]
fn wrong_digits() {
    for secure in [true, false] {
        // One digit, and one bit: the last round's.
        for slip in [1, 1 << 19] {
            let mut keyboard = Keyboard::new();
            (keyboard.secure, keyboard.io) = (secure, 2);
            let mut w = World::new(keyboard);
            w.slip = slip;
            w.fails(Step::Confirm, Code::Refused(4));
            assert!(w.lines.contains(&"Wrong digits on Test Keys: again".into()), "{:?}", w.lines);
            assert!(w.ble.bond().is_none());
            // And again, with others.
            w.slip = 0;
            w.connects();
        }
    }
}

#[test]
fn a_keyboard_that_cheats() {
    let table = [
        (Fault::Confirm, Step::Confirm, 4),
        (Fault::Check, Step::Confirm, 0x0b),
        (Fault::OurKey, Step::PublicKey, 0x0a),
        (Fault::OurRandom, Step::Confirm, 4),
        (Fault::OffCurve, Step::PublicKey, 0x0a),
        (Fault::ShortKey, Step::Features, 6),
        (Fault::MoreKeys, Step::Features, 0x0a),
        (Fault::OutOfBand, Step::Features, 2),
    ];
    for (fault, step, code) in table {
        for (secure, io) in [(true, 2), (true, 3), (false, 2), (false, 3)] {
            if !secure && matches!(fault, Fault::Check | Fault::OurKey | Fault::OffCurve) {
                continue;
            }
            println!("{fault:?}, secure {secure}, io {io}");
            let mut keyboard = Keyboard::new();
            (keyboard.secure, keyboard.io, keyboard.fault) = (secure, io, fault);
            let mut w = World::new(keyboard);
            w.fails(step, Code::Refusing(code));
            assert!(w.radio.keyboard.got.contains(&(6, vec![5, code])), "it is told why");
            assert!(w.ble.bond().is_none());
        }
    }
}

/// Nothing counts as typed before the link is encrypted.
#[test]
fn keys_in_clear() {
    let mut keyboard = Keyboard::new();
    keyboard.fault = Fault::TypesInClear;
    let mut w = World::new(keyboard);
    w.connects();
    assert_eq!(w.read(), b"");
    assert!(w.log.contains(&Event::Gap("an ATT message before encryption", 0x1b)));
}

/// The connection breaks after every message there is, once; the next
/// time all is well.
#[test]
fn lost_at_every_step() {
    for (secure, io) in [(true, 2), (true, 3), (false, 2), (false, 3)] {
        let mut steps = std::collections::BTreeSet::new();
        for n in 0.. {
            let mut keyboard = Keyboard::new();
            (keyboard.secure, keyboard.io) = (secure, io);
            keyboard.irk = Some([7; 16]);
            let mut w = World::new(keyboard);
            w.radio.breaks_after = Some(n);
            w.connects();
            if w.radio.breaks_after.is_some() {
                assert!(n > 20, "only {n} messages");
                break;
            }
            let ended = w.log.iter().find_map(|e| match e {
                Event::Failed(step, Code::Ended(8)) => Some(*step),
                _ => None,
            });
            steps.insert(format!("{:?}", ended.unwrap_or_else(|| panic!("{:?}", w.log))));
            w.press(0, 0x04);
            assert_eq!(w.read(), b"a", "after {n}");
        }
        println!("{secure} {io}: {steps:?}");
        assert!(steps.len() >= 9, "{steps:?}");
    }
}

/// A keyboard that stops to answer, at every step.
#[test]
fn silent_at_every_step() {
    for (secure, io) in [(true, 2), (true, 3), (false, 3)] {
        for n in 0.. {
            let mut keyboard = Keyboard::new();
            (keyboard.secure, keyboard.io, keyboard.fault) = (secure, io, Fault::Silent(n));
            let mut w = World::new(keyboard);
            let silent =
                |w: &World| w.log.iter().any(|e| matches!(e, Event::Failed(_, Code::Silence)));
            let done = w.until(100 * SECOND, |w| silent(w));
            if !done {
                assert!(w.shown.contains(&Show::Connected), "after {n}: {:?}", w.log);
                break;
            }
            w.radio.keyboard.fault = Fault::None;
            w.connects();
        }
    }
}

/// A controller that answers nothing, or stops to, is started again.
#[test]
fn a_dead_controller() {
    let mut w = World::new(Keyboard::new());
    w.radio.dead = true;
    w.wait(10 * SECOND);
    assert!(w.shows(Show::Failed(Step::Start, Code::Silence)));
    assert_eq!(w.lines.last().unwrap(), "Bluetooth failed: see the log");
    let mut w = World::new(Keyboard::new());
    w.connects();
    // A hardware error, and all is as at the start.
    w.radio.event(0x10, &[0x42]);
    w.radio.linked = false;
    w.wait(100 * MS);
    assert!(w.log.contains(&Event::Failed(Step::Ready, Code::Status(3))), "{:?}", w.log);
    w.connects();
}

/// The program works for longer between two polls than the controller has to
/// answer (2 s): an answer that waits with the radio is no silence.
#[test]
fn a_busy_program_is_no_silence() {
    let mut w = World::new(Keyboard::new());
    let connected = (0..2000).any(|n| {
        // It answers after the poll, not within it.
        w.radio.given = w.radio.to_host.len();
        w.ble.poll(w.now, &mut w.radio);
        w.log.extend(std::iter::from_fn(|| w.ble.event()));
        w.radio.advertises();
        w.now += if n % 3 == 0 { 3 * SECOND } else { MS };
        w.ble.caption().0.show == Show::Connected
    });
    assert!(connected, "{:#?}", w.log);
    assert!(!w.log.iter().any(|e| matches!(e, Event::Failed(..))), "{:#?}", w.log);
}

/// The keyboard falls asleep just when it is called.
#[test]
fn it_does_not_answer() {
    let mut w = World::new(Keyboard::new());
    assert!(w.until(5 * SECOND, |w| w.radio.scanning));
    w.radio.advertises();
    w.radio.keyboard.asleep = true;
    assert!(
        w.until(20 * SECOND, |w| { w.log.contains(&Event::Failed(Step::Connect, Code::Silence)) })
    );
    w.radio.keyboard.asleep = false;
    w.connects();
}

// --- The bond ------------------------------------------------------------------------------

/// A keyboard that lost the bond pairs again once it is in pairing mode,
/// but not with less than before.
#[test]
fn a_keyboard_that_forgot() {
    for io in [2, 3] {
        let mut keyboard = Keyboard::new();
        keyboard.io = io;
        let mut w = World::new(keyboard);
        w.connects();
        let old = w.stored().unwrap();
        w.radio.keyboard.kept = None;
        w.radio.keyboard.pairing_mode = false;
        w.radio.hang_up(0x13);
        let forgotten = w.until(5 * SECOND, |w| w.shows(Show::Forgotten));
        assert!(forgotten, "{:?}", w.shown);
        assert!(w.log.contains(&Event::Failed(Step::Encrypt, Code::Status(6))));
        assert!(w.ble.bond().is_none(), "the bond stays until there is another");
        // It is not in pairing mode: nothing new comes of it.
        w.wait(20 * SECOND);
        assert!(w.ble.bond().is_none());
        w.radio.keyboard.pairing_mode = true;
        if io == 2 {
            // Somebody else with its address, and no digits.
            w.radio.keyboard.io = 3;
            assert!(w.until(20 * SECOND, |w| {
                w.log.contains(&Event::Failed(Step::Features, Code::Refusing(3)))
            }));
            assert!(w.ble.bond().is_none());
            w.radio.keyboard.io = 2;
        }
        w.connects();
        assert_ne!(w.stored().unwrap(), old);
        w.press(0, 0x04);
        assert_eq!(w.read(), b"a");
    }
}

/// A bond without a key for private addresses is no key of zeros, with
/// which anybody could make one.
#[test]
fn no_key_for_addresses() {
    let mut w = World::new(Keyboard::new());
    w.connects();
    w.radio.keyboard.asleep = true;
    w.radio.hang_up(8);
    assert!(w.until(5 * SECOND, |w| w.radio.scanning));
    let hash = keyboard::ah(&[0; 16], &[0x41, 2, 3]);
    let address = [hash[2], hash[1], hash[0], 3, 2, 0x41];
    w.log.clear();
    w.radio.hears_of(0, 1, &address, &[2, 1, 6, 3, 3, 0x12, 0x18], -20);
    // The keyboard itself, but nobody can connect to what it sends.
    let (kind, address) = w.radio.keyboard.address;
    w.radio.hears_of(3, kind, &address, &[2, 1, 4, 3, 3, 0x12, 0x18], -20);
    w.wait(10 * SECOND);
    assert!(w.log.is_empty() && w.radio.scanning, "{:?}", w.log);
}

/// Others in pairing mode are left alone while there is a bond, and
/// looked for once it is forgotten.
#[test]
fn another_keyboard() {
    let mut w = World::new(Keyboard::new());
    w.connects();
    w.radio.hang_up(8);
    w.radio.keyboard = Keyboard::new();
    w.radio.keyboard.address = (0, [9; 6]);
    w.wait(20 * SECOND);
    assert!(w.shows(Show::Lost) && !w.radio.linked);
    w.stored();
    w.ble.forget();
    assert_eq!(w.ble.bond(), Some(None));
    w.connects();
    assert_eq!(w.stored().unwrap().address.bytes, [9; 6]);
    // While it is connected.
    w.ble.forget();
    w.radio.keyboard.pairing_mode = false;
    w.wait(10 * SECOND);
    assert!(w.shows(Show::PairingMode) && !w.radio.linked, "{:?}", w.shown);
}

#[test]
fn a_bond_as_bytes() {
    let mut w = World::new(Keyboard::new());
    w.connects();
    let bond = w.ble.bond().flatten().unwrap();
    let bytes = bond.to_bytes();
    assert_eq!(Bond::from_bytes(&bytes), Some(bond));
    for n in 0..Bond::SIZE {
        let mut other = bytes;
        other[n] ^= 0x20;
        assert_eq!(Bond::from_bytes(&other), None, "byte {n}");
    }
    assert_eq!(Bond::from_bytes(&[0xff; Bond::SIZE]), None);
    assert_eq!(Bond::from_bytes(&[0; Bond::SIZE]), None);
    assert!(!format!("{bond:?}").contains("ltk"));
}

// --- Finding it --------------------------------------------------------------------------------

/// Mice, keyboards that are not in pairing mode, and advertisements that
/// are cut short are left alone.
#[test]
fn what_is_no_keyboard() {
    let mut w = World::new(Keyboard::new());
    w.radio.keyboard.asleep = true;
    assert!(w.until(SECOND, |w| w.radio.scanning));
    for said in [
        &[2, 1, 6, 3, 3, 0x12, 0x18, 3, 0x19, 0xc2, 0x03][..], // a mouse
        &[2, 1, 4, 3, 3, 0x12, 0x18, 3, 0x19, 0xc1, 0x03],     // not in pairing mode
        &[3, 3, 0x12, 0x18],                                   // no flags
        &[2, 1, 6, 3, 3, 0x0f, 0x18],                          // a battery
        &[2, 1, 6, 9, 3, 0x12, 0x18],                          // cut
        &[0, 0, 0],
        &[],
    ] {
        w.radio.hears_of(0, 0, &[8; 6], said, -30);
    }
    // One that nobody can connect to.
    w.radio.hears_of(3, 0, &[8; 6], &[2, 1, 6, 3, 3, 0x12, 0x18], -30);
    w.wait(10 * SECOND);
    assert!(w.shows(Show::PairingMode) && w.radio.scanning, "{:?}", w.log);
    assert_eq!(w.log.len(), 1, "{:?}", w.log);
}

/// The nearest of several.
#[test]
fn the_strongest() {
    let mut w = World::new(Keyboard::new());
    w.radio.keyboard.address = (0, [5; 6]);
    assert!(w.until(SECOND, |w| w.radio.scanning));
    let said = [2, 1, 6, 3, 3, 0x12, 0x18];
    w.radio.hears_of(0, 0, &[7; 6], &said, -80);
    w.radio.hears_of(0, 0, &[5; 6], &said, -40);
    w.radio.hears_of(0, 0, &[6; 6], &said, -60);
    w.connects();
    let wrong = |e: &Event| matches!(e, Event::Failed(..));
    assert!(!w.log.iter().any(wrong), "{:?}", w.log);
}

// --- The service --------------------------------------------------------------------------------

/// A device that says it is a keyboard and is none is let go, for good.
#[test]
fn no_keys_in_it() {
    let mouse: &[u8] =
        &[5, 1, 9, 2, 0xa1, 1, 5, 9, 0x19, 1, 0x29, 3, 0x75, 1, 0x95, 3, 0x81, 2, 0xc0];
    let mut keyboard = Keyboard::new();
    keyboard.attributes = attributes(mouse);
    keyboard.attributes.retain(|a| a.kind != [0x22, 0x2a]);
    let mut w = World::new(keyboard);
    w.fails(Step::ReportMap, Code::NoKeyboard);
    w.wait(5 * SECOND);
    assert_eq!(w.lines.last().unwrap(), "Put the Bluetooth keyboard into pairing mode");
    assert!(w.lines.contains(&"Test Keys has no keys: another one?".into()), "{:?}", w.lines);
    let count = |w: &World| w.log.iter().filter(|e| matches!(e, Event::Connected { .. })).count();
    w.wait(30 * SECOND);
    assert_eq!(count(&w), 1);
    // No HID service at all.
    let mut keyboard = Keyboard::new();
    keyboard.attributes.truncate(3);
    World::new(keyboard).fails(Step::Service, Code::NoKeyboard);
}

/// The boot protocol where the report map says nothing.
#[test]
fn the_boot_protocol() {
    let mut keyboard = Keyboard::new();
    keyboard.attributes = attributes(&[0x05, 0x01]);
    let mut w = World::new(keyboard);
    w.connects();
    assert!(w.log.contains(&Event::Ready { boot: true }));
    for _ in 0..2 {
        assert_eq!(w.radio.keyboard.written[..2], [(0x37, vec![0]), (0x2f, vec![1, 0])]);
        w.radio.report(keyboard::BOOT_KEYS, &[2, 0, 4, 0, 0, 0, 0, 0]);
        w.wait(10 * MS);
        assert_eq!(w.read(), b"A");
        // Every connection begins with the report protocol.
        w.radio.keyboard.written.clear();
        w.radio.hang_up(8);
        w.wait(50 * MS);
        w.connects();
    }
}

/// Two HID services, one right after the other, the keyboard in the
/// second one, up to the last handle there is.
#[test]
fn a_second_service() {
    let mut keyboard = Keyboard::new();
    let mouse = [5, 1, 9, 2, 0xa1, 1, 0xc0];
    let mut all = attributes(&mouse);
    all.retain(|a| a.kind != [0x22, 0x2a]);
    let apart = all.last().unwrap().handle - 0x1f;
    all.extend(attributes(MAP).into_iter().skip(3).map(|mut a| {
        a.handle += apart;
        a
    }));
    all.last_mut().unwrap().handle = 0xffff;
    keyboard.attributes = all;
    let mut w = World::new(keyboard);
    w.connects();
    w.radio.report(KEYS + apart, &[0, 0, 4, 0, 0, 0, 0, 0]);
    w.wait(10 * MS);
    assert_eq!(w.read(), b"a");
}

/// A map that fills its last response: what comes after is empty, or an
/// error.
#[test]
fn a_map_of_whole_responses() {
    for fault in [Fault::None, Fault::NotLong] {
        let mut keyboard = Keyboard::new();
        let mut map = MAP.to_vec();
        map.resize(110, 0xc0);
        (keyboard.attributes, keyboard.fault) = (attributes(&map), fault);
        let mut w = World::new(keyboard);
        w.connects();
        assert!(w.log.contains(&Event::Ready { boot: false }));
    }
}

/// A map without an end is read as far as an attribute can go.
#[test]
fn an_endless_map() {
    let mut keyboard = Keyboard::new();
    keyboard.fault = Fault::EndlessMap;
    let mut w = World::new(keyboard);
    w.connects();
    let reads = w.radio.keyboard.got.iter().filter(|g| g.1[..3] == [0x0c, 0x33, 0]).count();
    assert!((20..30).contains(&reads), "{reads}");
    assert!(w.log.contains(&Event::Ready { boot: true }));
}

/// A controller with one buffer, and a keyboard that asks something while
/// our public key is on its way: the answer does not get in between.
#[test]
fn one_buffer() {
    let mut keyboard = Keyboard::new();
    keyboard.fault = Fault::Asks;
    let mut w = World::new(keyboard);
    w.radio.buffers = 1;
    assert!(w.until(5 * SECOND, |w| w.radio.linked));
    // It gives back more than there are.
    w.radio.event(0x13, &[1, 0x42, 0, 50, 0]);
    w.connects();
    assert!(w.radio.keyboard.got.contains(&(4, vec![3, 65, 0])));
}

/// The controller's answer about elliptic curves for a connection that is
/// gone does no harm to the next one.
#[test]
fn a_late_answer() {
    let mut w = World::new(Keyboard::new());
    w.radio.holds = true;
    assert!(w.until(5 * SECOND, |w| w.radio.held.is_some()));
    w.radio.hang_up(8);
    w.wait(20 * MS);
    w.log.clear();
    assert!(w.until(20 * SECOND, |w| w.radio.linked));
    w.wait(SECOND);
    w.radio.holds = false;
    let mut late = w.radio.held.take().unwrap();
    late[1] = 0x1f;
    w.radio.event(0x3e, &late);
    w.connects();
    assert!(!w.log.iter().any(|e| matches!(e, Event::Failed(..))), "{:?}", w.log);
    // One that never comes: the controller starts again.
    let mut w = World::new(Keyboard::new());
    w.radio.holds = true;
    let late = Event::Failed(Step::LocalKey, Code::Silence);
    assert!(w.until(60 * SECOND, |w| w.log.contains(&late)));
    (w.radio.holds, w.radio.held) = (false, None);
    w.connects();
}

/// A keyboard that says for ever that somebody is typing the digits does
/// not keep others out for ever.
#[test]
fn endless_typing() {
    let mut keyboard = Keyboard::new();
    keyboard.io = 2;
    let mut w = World::new(keyboard);
    w.types = false;
    assert!(w.until(5 * SECOND, |w| matches!(w.shown.last(), Some(Show::Type(_)))));
    for _ in 0..11 {
        w.wait(10 * SECOND);
        assert!(w.radio.linked, "{:?}", w.log);
        w.radio.says(vec![(6, vec![0x0e, 1])]);
    }
    w.wait(15 * SECOND);
    assert!(w.log.contains(&Event::Failed(Step::Confirm, Code::Silence)), "{:?}", w.log);
}

/// What a keyboard may ask of us gets its answer.
#[test]
fn what_a_peer_asks() {
    let mut w = World::new(Keyboard::new());
    w.connects();
    let mut ask = |channel: u16, message: &[u8]| {
        w.radio.keyboard.got.clear();
        w.radio.says(vec![(channel, message.to_vec())]);
        w.wait(20 * MS);
        w.radio.keyboard.got.clone()
    };
    assert_eq!(ask(4, &[2, 0x17, 0]), [(4, vec![3, 65, 0])]);
    assert_eq!(ask(4, &[0x10, 1, 0, 0xff, 0xff, 0, 0x28]), [(4, vec![1, 0x10, 1, 0, 0x0a])]);
    assert_eq!(ask(4, &[0x0a, 3, 0]), [(4, vec![1, 0x0a, 3, 0, 1])]);
    assert_eq!(ask(4, &[0x18, 1]), [(4, vec![1, 0x18, 1, 0, 6])]);
    assert_eq!(ask(4, &[0x1d, 9, 0, 1]), [(4, vec![0x1e])]);
    assert_eq!(ask(4, &[0x52, 9, 0, 1]), []);
    assert_eq!(ask(5, &[0x14, 7, 10, 0, 1, 0]), [(5, vec![1, 7, 2, 0, 0, 0])]);
    assert_eq!(ask(5, &[0x01, 7, 2, 0, 0, 0]), []);
    // Times it can have, and times it cannot.
    let times = [6, 0, 12, 0, 30, 0, 0x90, 1];
    let asked = [&[0x12, 3, 8, 0][..], &times].concat();
    assert_eq!(ask(5, &asked), [(5, vec![0x13, 3, 2, 0, 0, 0])]);
    let asked = [0x12, 4, 8, 0, 6, 0, 12, 0, 30, 0, 9, 0];
    assert_eq!(ask(5, &asked), [(5, vec![0x13, 4, 2, 0, 1, 0])]);
    assert_eq!(w.radio.updates, [times.to_vec()]);
    // Over the link layer.
    let event = [&[6, 0x42, 0][..], &times].concat();
    w.radio.event(0x3e, &event);
    w.wait(20 * MS);
    assert_eq!(w.radio.updates.last().unwrap()[..8], times);
    let event = [6, 0x42, 0, 0, 0, 12, 0, 30, 0, 0x90, 1];
    w.radio.event(0x3e, &event);
    w.wait(20 * MS);
    assert_eq!(w.radio.updates.last().unwrap(), &[0x3b]);
    let gaps = w.log.iter().filter(|e| matches!(e, Event::Gap(..))).count();
    assert!(gaps >= 7, "{:?}", w.log);
    // It has asked: ours are not forced on it.
    let count = w.radio.updates.len();
    w.wait(20 * SECOND);
    assert_eq!(w.radio.updates.len(), count);
}

/// One that does not ask gets times it can sleep with.
#[test]
fn times_to_sleep_with() {
    let mut w = World::new(Keyboard::new());
    w.connects();
    w.wait(10 * SECOND);
    assert_eq!(w.radio.updates, [[12, 0, 24, 0, 20, 0, 0x58, 2]]);
}

// --- Report maps -----------------------------------------------------------------------------------

#[test]
fn report_maps() {
    let mut map = Map::new();
    MAP.chunks(3).for_each(|part| map.parse(part));
    assert!(map.is_keyboard() && map.has_keys(1) && !map.has_keys(2));
    assert_eq!(map.light(), Some(Light { report: 1, at: 1, len: 1 }));
    let down = |modifiers, keys| Some(Down { modifiers, keys });
    let two = [0x22, 0, 4, 0x1d, 0, 0, 0, 0];
    assert_eq!(map.decode(1, &two), down(0x22, [4, 0x1d, 0, 0, 0, 0]));
    assert_eq!(map.decode(1, &[1]), down(1, [0; 6]), "a short one");
    assert_eq!(map.decode(1, &[0, 0, 1, 1, 1, 1, 1, 1]), None, "more keys than it can say");

    // No report numbers; a bit for each key, after a long item, with the
    // usage page in the usages, between Push and Pop.
    let mut map = Map::new();
    map.parse(&[
        0xfe, 3, 0x10, 0x81, 0x02, 0x96, 0x05, 0x07, 0x19, 0xe0, 0x29, 0xe7, 0x75, 1, 0x95, 8,
        0x81, 2, 0xa4, 0x05, 0x0c, 0x95, 4, 0x81, 1, 0x1b, 0, 0, 7, 0, 0x2b, 0x67, 0, 7, 0, 0x95,
        0x68, 0x81, 2, 0xb4, 0x95, 1, 0x09, 0x90, 0x81, 2,
    ]);
    assert_eq!(map.gap, None);
    let mut report = [0; 16];
    report[0] = 0x40;
    for key in [4, 0x28, 0x67] {
        report[(12 + key) / 8] |= 1 << ((12 + key) % 8);
    }
    report[(12 + 0x68) / 8] |= 1 << ((12 + 0x68) % 8);
    assert_eq!(map.decode(0, &report), down(0x40, [4, 0x28, 0x67, 0x90, 0, 0]));

    // Lights named one by one, in an order of their own.
    let mut map = Map::new();
    map.parse(&[0x85, 9, 5, 8, 0x75, 1, 0x95, 3, 9, 1, 9, 3, 9, 2, 0x91, 2, 0x95, 13, 0x91, 1]);
    assert_eq!(map.light(), Some(Light { report: 9, at: 2, len: 2 }));

    let mut rng = Rng(5);
    for _ in 0..20_000 {
        let mut map = Map::new();
        for _ in 0..rng.below(40) {
            // Whole items more often than not.
            let kinds =
                [0x05, 0x19, 0x29, 0x15, 0x75, 0x95, 0x81, 0x91, 0x85, 0xa4, 0xb4, 0x2a, 0x96];
            let kind = if rng.below(8) == 0 { rng.next() as u8 } else { kinds[rng.below(13)] };
            map.parse(&[kind, if rng.below(2) == 0 { 7 } else { rng.next() as u8 }]);
        }
        map.light();
        map.decode(rng.next() as u8 & 1, &rng.bytes::<62>());
    }
}

// --- Keys ----------------------------------------------------------------------------------------

/// A connected keyboard.
fn typing() -> World {
    let mut w = World::new(Keyboard::new());
    w.connects();
    w
}

const CTRL: u8 = 0x01;
const SHIFT: u8 = 0x20;
const ALT: u8 = 0x04;

/// What each key sends. For Edit and vi they are the bytes that
/// tests/edit.rs and `demo` type.
#[test]
fn what_keys_send() {
    let mut w = typing();
    for (modifiers, key, bytes) in [
        (ALT, 0x09, &b"\x1bf"[..]), // Alt+F: Edit's File menu
        (CTRL, 0x16, b"\x13"),      // Ctrl+S
        (0x10, 0x14, b"\x11"),      // the right Ctrl+Q
        (CTRL, 0x1a, b"\x17"),
        (CTRL, 0x12, b"\x0f"),
        (0, 0x28, b"\r"),
        (0, 0x2a, b"\x7f"),
        (CTRL, 0x2a, b"\x08"),
        (0, 0x2b, b"\t"),
        (SHIFT, 0x2b, b"\x1b[Z"),
        (SHIFT, 0x33, b":"), // vi's
        (0x02, 0x1e, b"!"),
        (0, 0x38, b"/"),
        (0, 0x2c, b" "),
        (CTRL, 0x2c, b"\0"),
        (CTRL, 0x2f, b"\x1b"),
        (0, 0x4f, b"\x1b[C"),
        (0, 0x50, b"\x1b[D"),
        (0, 0x51, b"\x1b[B"),
        (0, 0x52, b"\x1b[A"),
        (SHIFT, 0x4f, b"\x1b[1;2C"),
        (CTRL, 0x50, b"\x1b[1;5D"),
        (CTRL | SHIFT | ALT, 0x4a, b"\x1b[1;8H"),
        (0, 0x4a, b"\x1b[H"),
        (0, 0x4d, b"\x1b[F"),
        (0, 0x49, b"\x1b[2~"),
        (0, 0x4c, b"\x1b[3~"),
        (CTRL, 0x4c, b"\x1b[3;5~"),
        (0, 0x4b, b"\x1b[5~"),
        (0, 0x4e, b"\x1b[6~"),
        (0, 0x3a, b"\x1bOP"),
        (0, 0x3d, b"\x1bOS"),
        (SHIFT, 0x3c, b"\x1b[1;2R"),
        (0, 0x3e, b"\x1b[15~"),
        (0, 0x3f, b"\x1b[17~"),
        (0, 0x43, b"\x1b[21~"),
        (0, 0x44, b"\x1b[23~"),
        (0, 0x45, b"\x1b[24~"),
        (SHIFT, 0x45, b"\x1b[24;2~"),
        (ALT | SHIFT, 0x04, b"\x1bA"),
        (0, 0x59, b"1"),
        (0, 0x62, b"0"),
        (0, 0x63, b"."),
        (0, 0x57, b"+"),
        (0, 0x58, b"\r"),
        (0, 0x64, b"\\"),
        (0x08, 0x04, b""), // the Windows key's
        (0, 0x65, b""),
        (CTRL, 0x33, b""),
        (0, 0x29, b"\x1b"),
    ] {
        w.press(modifiers, key);
        assert_eq!(
            w.read().escape_ascii().to_string(),
            bytes.escape_ascii().to_string(),
            "{key:#x}"
        );
        w.wait(200 * MS);
    }
    let mut all = Vec::new();
    for modifiers in [0, SHIFT] {
        for key in (0x04..=0x27).chain(0x2d..=0x38).filter(|&k| k != 0x32) {
            w.press(modifiers, key);
            all.extend(w.read());
        }
    }
    let plain = "abcdefghijklmnopqrstuvwxyz1234567890-=[]\\;'`,./";
    let shifted = "ABCDEFGHIJKLMNOPQRSTUVWXYZ!@#$%^&*()_+{}|:\"~<>?";
    assert_eq!(String::from_utf8(all).unwrap(), [plain, shifted].concat());
}

/// Programs tell the Escape key from a sequence by time.
#[test]
fn escape_stays_alone() {
    let mut w = typing();
    w.press(0, 0x04);
    w.press(0, 0x29);
    w.press(0, 0x16);
    assert_eq!(w.read(), b"a\x1b");
    assert_eq!(w.read(), b"");
    w.wait(50 * MS);
    assert_eq!(w.read(), b"");
    w.wait(50 * MS);
    assert_eq!(w.read(), b"s");
}

#[test]
fn a_held_key_repeats() {
    let mut w = typing();
    w.report(0, &[0x04]);
    assert_eq!(w.read(), b"a");
    w.wait(400 * MS);
    assert_eq!(w.read(), b"");
    let mut count = 0;
    for _ in 0..1000 {
        w.wait(MS);
        count += w.read().len();
    }
    assert!((25..=29).contains(&count), "{count} in the second after");
    // Nobody reads: one waits, not thirty.
    w.wait(SECOND);
    assert_eq!(w.read(), b"a");
    // Another key takes over; the first one up, it goes on.
    w.report(0, &[0x04, 0x05]);
    w.report(0, &[0x05]);
    assert_eq!(w.read(), b"b");
    w.wait(600 * MS);
    assert_eq!(w.read(), b"b");
    // Out of reach it is not held any more.
    w.radio.keyboard.asleep = true;
    w.radio.hang_up(8);
    w.wait(2 * SECOND);
    w.read();
    w.wait(2 * SECOND);
    assert_eq!(w.read(), b"");
}

/// A program works for longer than a key is held: the release, which waits
/// with the radio, counts before the time that has passed.
#[test]
fn a_busy_program_repeats_nothing() {
    let mut w = typing();
    w.report(0, &[0x04]);
    assert_eq!(w.read(), b"a");
    w.radio.report(KEYS, &[0; 8]);
    w.now += SECOND;
    w.poll();
    assert_eq!(w.read(), b"");
    w.wait(2 * SECOND);
    assert_eq!(w.read(), b"");
}

#[test]
fn caps_lock_and_its_light() {
    let mut w = typing();
    let lights = |w: &World| -> Vec<u8> {
        w.radio.keyboard.written.iter().filter(|w| w.0 == LIGHT).map(|w| w.1[0]).collect()
    };
    assert_eq!(lights(&w), [0]);
    w.press(0, 0x39);
    assert_eq!(lights(&w), [0, 2]);
    w.press(0, 0x04);
    w.press(SHIFT, 0x04);
    w.press(0, 0x1e);
    w.press(0, 0x33);
    assert_eq!(w.read(), b"Aa1;");
    // It is told again when it comes back.
    w.radio.hang_up(8);
    w.wait(50 * MS);
    w.connects();
    assert_eq!(lights(&w), [0, 2, 2]);
    w.press(0, 0x39);
    w.press(0, 0x04);
    assert_eq!((w.read(), lights(&w)), (b"a".to_vec(), vec![0, 2, 2, 0]));
}

/// A reader with little room gets all of a key, in pieces if it must.
#[test]
fn a_short_read() {
    let mut w = typing();
    for key in [0x04, 0x52, 0x05] {
        w.press(0, key);
    }
    let mut buf = [0; 3];
    assert_eq!(w.ble.read(w.now, &mut buf), 1);
    assert_eq!((w.ble.read(w.now, &mut buf), buf), (3, *b"\x1b[A"));
    w.press(0, 0x3e);
    let mut one = [0; 1];
    let got: Vec<u8> = (0..6).map(|_| (w.ble.read(w.now, &mut one), one[0]).1).collect();
    assert_eq!(got, b"b\x1b[15~");
    assert_eq!(w.ble.read(w.now, &mut one), 0);
    assert_eq!(w.ble.read(w.now, &mut []), 0);
    // More keys than anybody reads: the first ones stay, and it says so.
    for n in 0..20 {
        w.press(0, 0x04 + n);
    }
    assert_eq!(w.read(), b"abcdefghijklmnop");
    assert!(w.log.iter().any(|e| matches!(e, Event::Gap("keys nobody has read in time", _))));
}

// --- Into programs --------------------------------------------------------------------------------------

/// A terminal whose keys come over the radio: each one is pressed when the
/// program waits and has read the one before, half a second ago.
struct Typist<'a> {
    term: &'a mut term::Term,
    world: World,
    keys: &'a [(u8, u8)],
    read: bool,
    due: u64,
}

impl Platform for Typist<'_> {
    fn now(&mut self) -> u64 {
        self.term.now()
    }
    fn write(&mut self, bytes: &[u8]) {
        self.term.write(bytes);
    }
    fn idle(&mut self, until: Option<u64>) {
        let Some((&(modifiers, key), rest)) = self.keys.split_first() else {
            return self.term.idle(until);
        };
        self.term.now = until.map_or(self.due, |u| u.min(self.due)).max(self.term.now);
        self.world.wait(200 * MS);
        if self.read && self.term.now >= self.due {
            self.world.press(modifiers, key);
            (self.keys, self.read) = (rest, false);
        }
    }
    fn read(&mut self, buf: &mut [u8]) -> usize {
        let answers = self.term.read(buf);
        if answers > 0 {
            return answers;
        }
        let n = self.world.ble.read(self.world.now, buf);
        if n > 0 {
            (self.read, self.due) = (true, self.term.now + 500 * MS);
        }
        n
    }
    fn answers(&mut self) -> bool {
        true
    }
    fn memory(&mut self, name: &str, used: usize, total: usize) {
        self.term.memory(name, used, total);
    }
}

/// A program's file, or None and why.
fn program(name: &str, variable: &str) -> Option<Vec<u8>> {
    let here = concat!(env!("CARGO_MANIFEST_DIR"), "/");
    let path = std::env::var_os(variable).unwrap_or_else(|| format!("{here}{name}").into());
    let file = std::fs::read(&path).ok();
    if file.is_none() {
        eprintln!("skipped: there is no {path:?} ({variable})");
    }
    file
}

/// Typed on the keyboard, a line reaches Microsoft Edit; its menu opens
/// with Alt+F, Ctrl+S saves, Ctrl+Q leaves.
#[test]
fn it_types_into_edit() {
    let Some(exe) = program("programs/edit/edit.exe", "GALA_EDIT_EXE") else { return };
    let keys = [
        (SHIFT, 0x0b), // H
        (0, 0x0c),     // i
        (0, 0x28),     // Enter
        (0, 0x1b),     // x
        (0, 0x52),     // Up
        (0, 0x4d),     // End
        (SHIFT, 0x1e), // !
        (ALT, 0x09),   // the File menu
        (0, 0x29),     // Escape
        (0, 0x29),
        (CTRL, 0x16), // Ctrl+S
        (CTRL, 0x14), // Ctrl+Q
    ];
    let mut term = term::Term::new();
    let mut run = |keys: &[(u8, u8)]| {
        term = term::Term::new();
        let mut typist = Typist { term: &mut term, world: typing(), keys, read: true, due: 0 };
        let mut pool = vec![[0u8; PAGE]; 105];
        let mut kernel = Kernel::new(&mut pool, &mut typist).limit(400_000_000);
        kernel.dll(KERNEL32).args("notes.txt");
        let run = std::panic::AssertUnwindSafe(|| kernel.run("edit.exe", &exe));
        let outcome = match std::panic::catch_unwind(run) {
            Ok(outcome) => Some(outcome),
            Err(e) if e.is::<term::Waiting>() => None,
            Err(e) => std::panic::resume_unwind(e),
        };
        (outcome, term.screen())
    };
    let (_, screen) = run(&keys[..8]);
    assert!(screen.contains("Save        Ctrl+S"), "{screen}");
    let (_, screen) = run(&keys[..11]);
    assert!(screen.contains("1 │ Hi! ") && screen.contains("2 │ x "), "{screen}");
    assert!(!screen.contains('*'), "not saved: {screen}");
    let (outcome, screen) = run(&keys);
    assert_eq!(outcome.expect("it does not end").status, 0, "{screen}");
}

/// The same for BusyBox's vi: insert, Escape, arrows, `:wq`.
#[test]
fn it_types_into_vi() {
    let Some(file) = program("../target/micro/busybox", "GALA_MICRO_BUSYBOX") else { return };
    let keys = [
        (0, 0x12),     // o
        (SHIFT, 0x19), // V
        (0, 0x0c),     // i
        (0, 0x29),     // Escape
        (0, 0x52),     // Up
        (0, 0x1b),     // x
        (SHIFT, 0x33), // :
        (0, 0x1a),     // w
        (0, 0x14),     // q
        (0, 0x28),     // Enter
    ];
    let mut term = term::Term::new();
    let mut typist = Typist { term: &mut term, world: typing(), keys: &keys, read: true, due: 0 };
    let mut drive: Store<'static, 4096> = Store::new();
    drive.add("/hello.txt", b"one\n").unwrap();
    let mut pool = vec![[0u8; PAGE]; 100];
    let program =
        Program { args: &["vi", "hello.txt"], limit: 200_000_000, ..Program::new("vi", &file) };
    let cache = &mut CodeCache::new();
    let outcome = linux::run(
        &mut pool,
        gala_micro::jit::Code::cached(cache),
        &mut typist,
        &mut drive,
        &program,
    );
    assert_eq!(outcome.status, 0);
    let mut saved = [0; 32];
    let file = drive.child(ROOT, b"hello.txt", false).unwrap();
    let n = drive.read(file, 0, &mut saved);
    // Up from the end of "Vi" is the second letter of "one".
    assert_eq!(saved[..n].escape_ascii().to_string(), "oe\\nVi\\n");
}

// --- Hostile ------------------------------------------------------------------------------------------

/// A keyboard whose messages are changed on their way: nothing breaks,
/// and once it is itself again it connects.
#[test]
fn changed_messages() {
    for seed in 1..=300 {
        let mut keyboard = Keyboard::new();
        keyboard.secure = seed % 2 == 0;
        keyboard.io = 2 + (seed / 2 % 2) as u8;
        keyboard.irk = (seed % 3 == 0).then_some([9; 16]);
        let mut w = World::new(keyboard);
        w.radio.mutate = Some(Rng(u64::wrapping_mul(seed, 0x9e37_79b9_7f4a_7c15)));
        w.wait(40 * SECOND);
        w.radio.mutate = None;
        // What it made of it may be a bond, or a map, that is no good.
        w.ble.forget();
        w.wait(SECOND);
        w.radio.keyboard.pairing_mode = true;
        w.shown.clear();
        w.connects();
    }
}

/// A controller that says anything at all.
struct Noise {
    rng: Rng,
    packets: Vec<Vec<u8>>,
    sent: usize,
    given: usize,
}

impl Hci for Noise {
    fn send(&mut self, packet: &[u8]) -> bool {
        assert!(!packet.is_empty() && packet.len() <= 5 + 69);
        self.sent += 1;
        self.rng.below(8) != 0
    }
    fn receive(&mut self, buf: &mut [u8]) -> Option<usize> {
        self.given += 1;
        let rng = &mut self.rng;
        if rng.below(32) == 0 {
            return None;
        }
        let mut packet = self.packets[rng.below(self.packets.len())].clone();
        for _ in 0..rng.below(4) {
            let at = rng.below(packet.len().max(1));
            match rng.below(6) {
                0 => packet.truncate(at),
                1 => packet.extend(rng.bytes::<40>()),
                _ if at < packet.len() => packet[at] = rng.next() as u8,
                _ => {}
            }
        }
        packet.truncate(buf.len());
        buf[..packet.len()].copy_from_slice(&packet);
        // Longer than it was asked for: no reason to break.
        Some(if rng.below(64) == 0 { 1000 } else { packet.len() })
    }
}

/// Everything a whole session had, in any order and changed.
#[test]
fn noise() {
    struct Tap(Radio, Vec<Vec<u8>>);
    impl Hci for Tap {
        fn send(&mut self, packet: &[u8]) -> bool {
            self.0.send(packet)
        }
        fn receive(&mut self, buf: &mut [u8]) -> Option<usize> {
            let len = self.0.receive(buf)?;
            self.1.push(buf[..len].to_vec());
            Some(len)
        }
    }
    let mut packets = Vec::new();
    for (secure, io) in [(true, 3), (false, 3)] {
        let mut keyboard = Keyboard::new();
        (keyboard.secure, keyboard.io, keyboard.irk) = (secure, io, Some([3; 16]));
        let mut tap = Tap(Radio::new(keyboard), Vec::new());
        let (mut ble, mut now) = (Ble::new(&US), 0);
        while ble.caption().0.show != Show::Connected {
            tap.0.advertises();
            now = ble.poll(now, &mut tap).min(now + 100 * MS);
            assert!(now < 100 * SECOND);
        }
        tap.0.report(KEYS, &[2, 0, 4, 0, 0, 0, 0, 0]);
        ble.poll(now, &mut tap);
        packets.extend(tap.1);
    }
    for seed in 1..=200 {
        let rng = Rng(u64::wrapping_mul(seed, 0x9e37_79b9_7f4a_7c15));
        let mut noise = Noise { rng, packets: packets.clone(), sent: 0, given: 0 };
        let (mut ble, mut now) = (Ble::new(&US), 0);
        let mut buf = [0; 8];
        for _ in 0..3000 {
            (noise.sent, noise.given) = (0, 0);
            let next = ble.poll(now, &mut noise);
            assert!(next >= now && noise.given <= 16 && noise.sent <= 17 * 9);
            now += noise.rng.below(400) as u64 * MS;
            ble.read(now, &mut buf);
            while let Some(event) = ble.event() {
                assert!(event.to_string().is_ascii());
            }
            let line = ble.caption().0.to_string();
            assert!(line.is_ascii() && line.len() < 80, "{line}");
        }
    }
}

/// What it takes of the board's RAM.
#[test]
fn it_is_small() {
    let size = size_of::<Ble>();
    println!("Ble: {size} bytes on the host");
    assert!(size <= 2048);
}

#[test]
fn the_map_is_at_its_handle() {
    assert!(attributes(MAP).iter().any(|a| a.handle == MAP_AT && a.value == MAP));
}
