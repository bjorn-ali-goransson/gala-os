//! Hostile programs: random system calls from a program made here.
//! The kernel must not panic, must come back from every call, and must keep its books (a debug build
//! checks them after every turn: `Kernel::consistent`).
//! `SEEDS=<from>..<to> cargo test -p gala_micro --test hostile` runs a
//! longer campaign.
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

mod common;
use common::{
    BASE, CONTEXTS, Call, DATA, ME, NAMES, PROCESS, R, RW, RX, Rng, SCRIPTS, TABLE, TEBS, call, pe,
    program, run, run_with, shorten, testntdll,
};
use std::collections::BTreeSet;

/// The services gala micro has, their arguments by kind: h(andle),
/// p(rocess), t(hread handle), k (class, 0 mostly), b (0 or 1), s(mall
/// number), o(utput), in memory B(ase), S(ize), T(ime), H(andles),
/// l(ength), a(ddress), f(lags of memory), g (of freeing), m (protection),
/// x (access), c(ontext), i(nitial TEB), 0.
const SERVICES: &[(u64, &str)] = &[
    (0x04, "hbT"),
    (0x04, "tbT"),
    (0x5b, "sHbbT"),
    (0x5b, "sHbbT"),
    (0x34, "bT"),
    (0x46, ""),
    (0x08, "h000oal"),
    (0x0f, "h"),
    (0x0e, "ho"),
    (0x0e, "h0"),
    (0x3e, "h"),
    (0x48, "ox0bb"),
    (0x48, "ox0bb"),
    (0x56, "hkolo"),
    (0xd9, "ox0b"),
    (0x19e, "hT000so"),
    (0x3c, "phpoxbs"),
    (0x3c, "ptpoxbs"),
    (0x31, "oo"),
    (0x5a, "o"),
    (0x36, "solo"),
    (0x19, "pkolo"),
    (0x25, "tkolo"),
    (0x4e, "ox0pocib"),
    (0x4e, "ox0pocib"),
    (0x52, "to"),
    (0x53, "hs"),
    (0x18, "pB0Sfm"),
    (0x18, "pB0Sfm"),
    (0x18, "pB0Sfm"),
    (0x18, "pB0Sfm"),
    (0x1e, "pBSg"),
    (0x1e, "pBSg"),
    (0x50, "pBSmo"),
    (0x50, "pBSmo"),
    (0x23, "pakolo"),
    (0x7f2e, "pal"),
    (0xf8, ""),
    (0x0d, "tkol"),
];

/// More of them, which mean most next to an ntdll. n: a name's
/// OBJECT_ATTRIBUTES, none mostly; r: a routine; C: a CONTEXT.
const WITH_NTDLL: &[(u64, &str)] = &[
    (0x43, "Cb"),
    (0x18d, "tC"),
    (0xf2, "tC"),
    (0x1bc, "to"),
    (0x45, "trsss"),
    (0x45, "trsss"),
    (0x7f4e, "t0brsss"),
    (0xc3, "oxnb"),
    (0xc3, "oxnb"),
    (0x20, "ho"),
    (0x20, "ho"),
    (0x12c, "oxn"),
    (0x146, "hkolo"),
    (0xcf, "oxnss"),
    (0xcf, "oxnss"),
    (0x0a, "hso"),
    (0x12f, "oxn"),
    (0x15a, "hkolo"),
    (0xd9, "oxnb"),
    (0x13d, "oxn"),
    (0x19e, "hTrsbso"),
    (0x19e, "hTrsbso"),
    (0xbd, "ho"),
    (0x15f, "hkolo"),
    (0x23, "pa2olo"),
    (0x7f00, "alss"),
    (0x7f5c, "aaa"),
    (0x7f5d, "aas"),
    (0x7f76, "alsb"),
];

fn wild(r: &mut Rng) -> u64 {
    let any = r.next();
    match r.below(6) {
        0 => any,
        1 => any >> r.below(64),
        2 => u64::MAX - r.below(0x140),
        3 => r.pick(&[0x7fff_ffff_0000, 1 << 44, 1 << 47, 1 << 32, 1 << 63]) - r.below(0x20),
        4 => r.pick(&[DATA + 0x6000, DATA, TABLE, BASE, 0x7ffe_1000, 0x7ffe_0000]) - r.below(0x60),
        _ => r.below(0x200),
    }
}

fn argument(r: &mut Rng, kind: u8) -> u64 {
    let anywhere = [
        DATA + 0x3000 + r.below(0x2000),
        DATA + r.below(0x6000),
        0x30_0000 + r.below(0x4000),
        // The first stack and TEB, where the first fit puts them.
        0x1_0000 + r.below(0x1_2000),
        0x7ffd_0000 + r.below(0x1000),
        BASE + r.below(0x2_8000),
        0x7ffe_0000 + r.below(0x1000),
    ];
    match kind {
        b'h' if r.one_in(10) => 4 * r.below(60) + r.below(5),
        b'h' => 4 * (2 + r.below(8)),
        b't' if r.one_in(3) => ME,
        b't' => 4 * (2 + r.below(8)),
        b'p' => PROCESS,
        b'k' | b'b' if !r.one_in(12) => {
            if kind == b'b' {
                r.below(2)
            } else {
                0
            }
        }
        b's' | b'k' | b'b' => r.pick(&[0, 1, 0, 1, 2, 3, 5, 8, 9, 64, 65, u64::MAX, 0x8000_0000]),
        b'o' if r.one_in(8) => r.pick(&anywhere),
        b'o' if r.one_in(6) => 0,
        b'o' => DATA + 0x4000 + 8 * r.below(0x200),
        b'T' if r.one_in(4) => 0,
        b'B' | b'S' | b'T' | b'H' => {
            let group = b"BSTH".iter().position(|k| *k == kind).unwrap_or(0) as u64;
            DATA + 0x200 * r.below(8) + 0x80 * group + 8 * r.below(16)
        }
        b'l' => r.pick(&[0, 8, 48, 0x30, 64, 0x100, 0x400, 0x1000, 0x4000, u64::MAX]),
        b'a' => r.pick(&anywhere),
        b'f' => r.pick(&[0x1000, 0x2000, 0x3000, 0x3000, 0x3000, 0x1000, 0x8_0000]),
        b'g' => r.pick(&[0x4000, 0x4000, 0x8000, 0x8000, 0x8000, 0]),
        b'm' => r.pick(&[4, 4, 4, 1, 2, 0x104, 0x104, 0x40, 0x20, 0x102, 8]),
        b'x' => {
            r.pick(&[0x1f_0003, 0x1f_0003, 0x1f_ffff, 1, 2, 0x10_0000, 0x1000_0000, 0x200_0000])
        }
        b'n' if r.one_in(2) => 0,
        b'n' => NAMES + 0x80 * r.below(4),
        b'r' if r.one_in(3) => 0,
        b'r' => BASE + 0x1000,
        b'2' => 2,
        b'C' if r.one_in(4) => r.pick(&anywhere),
        b'C' | b'c' => CONTEXTS + 0x500 * r.below(SCRIPTS as u64 - 1),
        b'i' => TEBS + 0x40 * r.below(SCRIPTS as u64),
        _ => 0,
    }
}

fn random(r: &mut Rng, ntdll: bool) -> Call {
    let more = ntdll && r.one_in(2);
    let (number, kinds) = r.pick(if more { WITH_NTDLL } else { SERVICES });
    let kinds = kinds.as_bytes();
    let mut c = call(number, &[]);
    c.script = r.below(SCRIPTS as u64) as usize;
    let odd = r.pick(&[10, 200, 1000, 1000]);
    for (n, a) in c.args.iter_mut().enumerate() {
        *a = if r.one_in(odd) { wild(r) } else { argument(r, kinds.get(n).copied().unwrap_or(0)) };
    }
    if r.one_in(60) {
        c.number = if r.one_in(2) { r.below(0x200) } else { wild(r) };
    }
    if r.one_in(100) {
        c.rsp = Some(wild(r));
    }
    if r.one_in(60) {
        c.store = argument(r, b'a');
    }
    c
}

fn seeds(default: std::ops::Range<u64>) -> std::ops::Range<u64> {
    std::env::var("SEEDS").map_or(default, |s| {
        let (a, b) = s.split_once("..").expect("SEEDS=<from>..<to>");
        a.parse().unwrap()..b.parse().unwrap()
    })
}

#[test]
fn random_calls() {
    // 2, 163, 1272 and 1395 found overflows (a class, a stack, object
    // attributes and an INITIAL_TEB near the end of the numbers).
    campaign(seeds(0..1400), None);
}

#[test]
fn random_calls_with_an_ntdll() {
    campaign(seeds(0..1400), Some(&testntdll()));
}

fn campaign(seeds: std::ops::Range<u64>, ntdll: Option<&[u8]>) {
    let (mut made, mut asked) = (0, 0);
    let mut found = BTreeSet::new();
    for seed in seeds {
        let mut r = Rng::new(seed);
        let count = r.pick(&[30, 100, 250]);
        let mut calls: Vec<Call> = (0..count).map(|_| random(&mut r, ntdll.is_some())).collect();
        // Something for the handles to name, most times.
        for n in 0..r.below(6) {
            let out = DATA + 0x4000 + 8 * n;
            let c = match r.below(3) {
                0 => call(0x48, &[out, 0x1f_0003, 0, r.below(2), r.below(2)]),
                1 => call(0xd9, &[out, 0x1f_0003, 0, r.below(2)]),
                _ => {
                    let context = argument(&mut r, b'c');
                    call(0x4e, &[out, 0x1f_ffff, 0, PROCESS, out, context, TEBS, r.below(2)])
                }
            };
            calls.insert(0, c);
        }
        let pages = r.pick(&[24, 40, 112]);
        let limit = if ntdll.is_some() { 60_000 } else { 20_000 }; // it starts up first
        let go = |c: &[Call]| run_with(&program(c), ntdll, pages, limit);
        match go(&calls) {
            Ok((outcome, _)) => {
                made += outcome.map_or(0, |o| o.syscalls);
                asked += count;
            }
            Err(why) => {
                // The same defect, not another one a shorter list meets.
                let calls = shorten(calls, |c| go(c).is_err_and(|e| e == why));
                if found.insert(why.clone()) {
                    println!("seed {seed}: {why}\n{calls:#x?}");
                }
            }
        }
    }
    assert!(found.is_empty(), "{found:#?}");
    println!("{made} calls made of {asked}");
    assert!(made * 5 > asked, "most programs end too early: {made} calls of {asked}");
}

fn damage(r: &mut Rng, exe: &mut [u8]) {
    let pe = u32::from_le_bytes(exe[0x3c..0x40].try_into().unwrap()) as usize;
    let most = r.pick(&[1, 3, 30]);
    for _ in 0..=r.below(most) {
        let at = match r.below(4) {
            0 => pe + r.below(0x110) as usize,
            1 => pe + 0x108 + r.below(0xa0) as usize, // the section table
            _ => 0x400 + r.below(exe.len() as u64 - 0x400) as usize,
        };
        let edge = r.next();
        let edge = r.pick(&[0, 1, 0xfff, 0x1000, 0x7fff_ffff, 0x8000_0000, 0xffff_f000, edge]);
        if at < 0x400 && r.one_in(2) {
            exe[at & !3..][..4].copy_from_slice(&(edge as u32).to_le_bytes());
        } else {
            exe[at] = if r.one_in(2) { exe[at] ^ 1 << r.below(8) } else { edge as u8 };
        }
    }
}

/// Damaged copies of whole programs: their headers and their code.
#[test]
fn damaged_files() {
    let programs = ["hello", "abi_test", "vm_test", "wait_test", "isa_test", "thread_test"];
    let programs = programs.map(|n| {
        let dir = env!("CARGO_MANIFEST_DIR");
        std::fs::read(format!("{dir}/../user/bin/{n}.exe")).unwrap()
    });
    let mut found = BTreeSet::new();
    let mut started = 0;
    let all = seeds(0..300);
    let count = all.end - all.start;
    for seed in all {
        let mut r = Rng::new(seed);
        let mut exe = programs[r.below(programs.len() as u64) as usize].clone();
        damage(&mut r, &mut exe);
        match run(&exe, 40, 30_000) {
            Ok((o, _)) => started += u64::from(o.is_none_or(|o| o.instructions > 0)),
            Err(why) => {
                if found.insert(why.clone()) {
                    println!("seed {seed}: {why}");
                }
            }
        }
    }
    assert!(found.is_empty(), "{found:#?}");
    assert!(started * 2 > count, "most were refused: {started} of {count} started");
}

/// Programs of random bytes, with registers that point at memory.
#[test]
fn random_code() {
    let mut found = BTreeSet::new();
    for seed in seeds(0..3000) {
        let mut r = Rng::new(seed);
        let mut code = Vec::new();
        for reg in [0u8, 1, 2, 3, 5, 6, 7] {
            code.extend([0x48, 0xb8 + reg]); // mov reg, a value
            let v = if r.one_in(3) { wild(&mut r) } else { argument(&mut r, b'a') };
            code.extend(v.to_le_bytes());
        }
        while code.len() < 0xe00 {
            // Longer ones than single bytes give: prefixes, two-byte maps.
            let b = r.next();
            match r.below(6) {
                0 => code.push(0x0f),
                1 => code.push(0x48 | (b & 7) as u8),
                2 => code.extend([0x0f, 0x38 | (b & 2) as u8]),
                3 => code.push(r.pick(&[0x66, 0xf2, 0xf3, 0xf0, 0xd8 | (b & 7) as u8])),
                _ => code.push(b as u8),
            }
        }
        let exe = pe(&[(&code, 1, RX), (&[], 32, R), (&code, 6, RW)]);
        if let Err(why) = run(&exe, 40, 5_000)
            && found.insert(why.clone())
        {
            println!("seed {seed}: {why}");
        }
    }
    assert!(found.is_empty(), "{found:#?}");
}
