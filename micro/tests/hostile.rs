//! Hostile programs: random system calls from a program made here,. The kernel must not panic, must
//! come back from every call, and must keep its books (a debug build
//! checks them after every turn: `Kernel::consistent`).
//! `SEEDS=<from>..<to> cargo test -p gala_micro --test hostile` runs a
//! longer campaign.
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

mod common;
use common::{BASE, R, RW, RX, Rng, pe, run, shorten};
use std::collections::BTreeSet;

const TABLE: u64 = BASE + 0x2000;
const DATA: u64 = BASE + 0x2_2000;
const DATA_PAGES: u64 = 6;
const SCRIPTS: usize = 4;
/// Bytes of the table a script has: 256 calls.
const SCRIPT: u64 = 0x8000;
const CONTEXTS: u64 = DATA + 0x1000;
const TEBS: u64 = DATA + 0x2800;
const ME: u64 = u64::MAX - 1;
const PROCESS: u64 = u64::MAX;

/// One system call: rax, its arguments, its stack (None: where the fifth
/// argument and on are) and where rax goes afterwards (0: nowhere).
#[derive(Clone, Debug)]
struct Call {
    script: usize,
    number: u64,
    args: [u64; 11],
    rsp: Option<u64>,
    store: u64,
}

fn call(number: u64, args: &[u64]) -> Call {
    let mut a = [0; 11];
    a[..args.len()].copy_from_slice(args);
    Call { script: 0, number, args: a, rsp: None, store: 0 }
}

/// Makes each script's calls in order, then ends its thread. Script n > 0
/// is a thread's whose CONTEXT is `CONTEXTS + 0x500 * (n - 1)`.
fn program(calls: &[Call]) -> Vec<u8> {
    let mut code = vec![0x48, 0xbe]; // mov rsi, the table
    code.extend(TABLE.to_le_bytes());
    code.extend([0x48, 0xbf]); // mov rdi, how many
    let of = |s: usize| calls.iter().filter(move |c| c.script == s);
    code.extend((of(0).count() as u64).to_le_bytes());
    code.extend([0xeb, 0x3c]); // to the loop's test
    let next = code.len();
    let body: &[&[u8]] = &[
        &[0x48, 0x8b, 0x06],                // mov rax, [rsi]
        &[0x4c, 0x8b, 0x56, 0x08],          // mov r10, [rsi+8]
        &[0x48, 0x8b, 0x56, 0x10],          // mov rdx, [rsi+16]
        &[0x4c, 0x8b, 0x46, 0x18],          // mov r8, [rsi+24]
        &[0x4c, 0x8b, 0x4e, 0x20],          // mov r9, [rsi+32]
        &[0x48, 0x8b, 0x66, 0x28],          // mov rsp, [rsi+40]
        &[0x0f, 0x05],                      // syscall
        &[0x48, 0x8b, 0x4e, 0x68],          // mov rcx, [rsi+104]
        &[0xe3, 0x03],                      // jrcxz over
        &[0x48, 0x89, 0x01],                // mov [rcx], rax
        &[0x48, 0x81, 0xc6, 0x80, 0, 0, 0], // over: add rsi, 128
        &[0x48, 0xff, 0xcf],                // dec rdi
    ];
    body.iter().for_each(|b| code.extend_from_slice(b));
    code[next - 1] = (code.len() - next) as u8;
    let test = code.len();
    code.extend([0x48, 0x85, 0xff, 0x75, 0]); // test rdi, rdi; jnz next
    let end = code.len();
    code[end - 1] = (next as i64 - end as i64) as u8;
    code.extend([0xb8, 0x53, 0, 0, 0, 0x49, 0xc7, 0xc2, 0xfe, 0xff, 0xff, 0xff]);
    code.extend([0x31, 0xd2, 0x0f, 0x05, 0x0f, 0x0b]); // NtTerminateThread(-2, 0); ud2

    let mut table = vec![0u8; SCRIPT as usize * SCRIPTS];
    let mut data = vec![0u8; 0x3000];
    let put = |b: &mut Vec<u8>, at: u64, v: u64| {
        b[at as usize..at as usize + 8].copy_from_slice(&v.to_le_bytes());
    };
    for s in 0..SCRIPTS {
        for (n, c) in of(s).enumerate() {
            let at = s as u64 * SCRIPT + 128 * n as u64;
            put(&mut table, at, c.number);
            for (i, &a) in c.args.iter().enumerate() {
                put(&mut table, at + if i < 4 { 8 } else { 16 } + 8 * i as u64, a);
            }
            // The fifth argument is at rsp + 0x28.
            put(&mut table, at + 40, c.rsp.unwrap_or(TABLE + at + 48 - 0x28));
            put(&mut table, at + 104, c.store);
        }
        if s > 0 {
            let at = CONTEXTS - DATA + 0x500 * (s as u64 - 1);
            put(&mut data, at + 0x30, 0x1f80_0010_000b); // ContextFlags, MxCsr
            put(&mut data, at + 0x38, 0x33);
            put(&mut data, at + 0x40, 0x202 << 32); // EFlags
            put(&mut data, at + 0x98, DATA + 0x5000);
            put(&mut data, at + 0xa8, TABLE + s as u64 * SCRIPT);
            put(&mut data, at + 0xb0, of(s).count() as u64);
            put(&mut data, at + 0xf8, BASE + 0x1000 + test as u64);
        }
        for (n, v) in [0, 0, DATA + 0x5000, DATA + 0x4000, DATA + 0x3000].iter().enumerate() {
            put(&mut data, TEBS - DATA + 0x40 * s as u64 + 8 * n as u64, *v);
        }
    }
    // What pointers to a size, a base, a time or handles find.
    for (n, v) in VALUES.iter().cycle().take(0x200).enumerate() {
        put(&mut data, 8 * n as u64, *v);
    }
    pe(&[
        (&code, 1, RX),
        (&table, (SCRIPT * SCRIPTS as u64 / 0x1000) as u32, R),
        (&data, DATA_PAGES as u32, RW),
    ])
}

/// `DATA`'s first page, over and over.
const VALUES: [u64; 41] = [
    0,
    0x1000,
    0x30_0000,
    0x1_0000,
    0x31_0000,
    0x31_1000,
    1,
    0x1800,
    (-1i64) as u64,
    (-10_000i64) as u64,
    (-1_000_000i64) as u64,
    i64::MIN as u64,
    i64::MAX as u64,
    134_116_992_000_000_000,
    134_116_992_000_001_000,
    4,
    8,
    12,
    16,
    20,
    24,
    28,
    32,
    36,
    40,
    ME,
    DATA + 0x4000,
    DATA + 0x1000,
    BASE,
    TABLE,
    0x7ffe_0000,
    0x7ffd_0000,
    0x32_0000,
    0x5000,
    0x10_0000,
    1 << 32,
    1 << 44,
    (1 << 44) - 0x1000,
    0x7fff_fffe_ffff,
    u64::MAX - 0xfff,
    DATA + 0x5000,
];

/// The services gala micro has, their arguments by kind: h(andle),
/// p(rocess), t(hread handle), s(mall number), o(utput), v(alue in memory:
/// a size, a base, a time, handles), l(ength), a(ddress), f(lags of
/// memory), m (protection), x (access), c(ontext), i(nitial TEB), 0.
const SERVICES: &[(u64, &str)] = &[
    (0x04, "hsv"),
    (0x04, "tsv"),
    (0x5b, "svssv"),
    (0x34, "sv"),
    (0x46, ""),
    (0x08, "h000oal"),
    (0x0f, "h"),
    (0x0f, "h"),
    (0x0e, "ho"),
    (0x0e, "h0"),
    (0x3e, "h"),
    (0x48, "ox0ss"),
    (0x48, "ox0ss"),
    (0x56, "hsolo"),
    (0xd9, "ox0s"),
    (0x19e, "hv000so"),
    (0x3c, "phpoxss"),
    (0x3c, "phpoxss"),
    (0x3c, "ptpoxss"),
    (0x31, "oo"),
    (0x5a, "o"),
    (0x36, "solo"),
    (0x19, "psolo"),
    (0x25, "tsolo"),
    (0x4e, "ox0pocis"),
    (0x4e, "ox0pocis"),
    (0x52, "to"),
    (0x53, "hs"),
    (0x18, "pv0vfm"),
    (0x18, "pv0vfm"),
    (0x18, "pv0vfm"),
    (0x1e, "pvvf"),
    (0x50, "pvvmo"),
    (0x50, "pvvmo"),
    (0x23, "pasolo"),
    (0x7f2e, "pal"),
    (0xf8, ""),
    (0x0d, "tsol"),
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
        b'h' => 4 * (1 + r.below(12)),
        b't' if r.one_in(3) => ME,
        b't' => 4 * (1 + r.below(12)),
        b'p' => PROCESS,
        b's' => r.pick(&[0, 1, 0, 1, 2, 3, 5, 8, 9, 64, 65, u64::MAX, 0x8000_0000]),
        b'o' if r.one_in(8) => r.pick(&anywhere),
        b'o' if r.one_in(6) => 0,
        b'o' => DATA + 0x4000 + 8 * r.below(0x200),
        b'v' if r.one_in(10) => 0,
        b'v' => DATA + 8 * r.below(0x200),
        b'l' => r.pick(&[0, 8, 48, 0x30, 64, 0x100, 0x400, 0x1000, 0x4000, u64::MAX]),
        b'a' => r.pick(&anywhere),
        b'f' => r.pick(&[0x1000, 0x2000, 0x3000, 0x3000, 0x3000, 0x4000, 0x8000, 0x8000, 0x8_0000]),
        b'm' => r.pick(&[4, 4, 4, 1, 2, 0x104, 0x104, 0x40, 0x20, 0x102, 8]),
        b'x' => {
            r.pick(&[0x1f_0003, 0x1f_0003, 0x1f_ffff, 1, 2, 0x10_0000, 0x1000_0000, 0x200_0000])
        }
        b'c' => CONTEXTS + 0x500 * r.below(SCRIPTS as u64 - 1),
        b'i' => TEBS + 0x40 * r.below(SCRIPTS as u64),
        _ => 0,
    }
}

fn random(r: &mut Rng) -> Call {
    let (number, kinds) = r.pick(SERVICES);
    let kinds = kinds.as_bytes();
    let mut c = call(number, &[]);
    c.script = r.below(SCRIPTS as u64) as usize;
    let odd = r.pick(&[10, 40, 1000]);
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
    let (mut made, mut asked) = (0, 0);
    let mut found = BTreeSet::new();
    // 2, 163, 1272 and 1395 found overflows (a class, a stack, object
    // attributes and an INITIAL_TEB near the end of the numbers).
    for seed in seeds(0..1400) {
        let mut r = Rng::new(seed);
        let count = r.pick(&[30, 100, 250]);
        let calls: Vec<Call> = (0..count).map(|_| random(&mut r)).collect();
        let pages = r.pick(&[24, 40, 112]);
        let go = |c: &[Call]| run(&program(c), pages, 20_000);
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
