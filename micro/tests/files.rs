//! Files and sections for programs that pass the kernel whatever they like,
//! and images that are not what they say: each run ends, none ends the
//! kernel, and a debug build checks its books after every turn.
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

use gala_micro::jit::Code;
use gala_micro::kernel::{Kernel, Outcome, Platform};
use gala_micro::mem::{CodeCache, PAGE};

/// The time, what was written, and whether a key is down: somebody presses
/// one whenever a program waits for that alone.
struct Host(u64, Vec<u8>, bool);

impl Platform for Host {
    fn now(&mut self) -> u64 {
        self.0 += 10;
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        if self.1.len() < 0x10_0000 {
            self.1.extend_from_slice(bytes);
        }
    }
    fn idle(&mut self, until: Option<u64>) {
        self.2 = until.is_none();
        self.0 = until.unwrap_or(self.0).max(self.0);
    }
    fn read(&mut self, buffer: &mut [u8]) -> usize {
        buffer[0] = b'k';
        usize::from(core::mem::take(&mut self.2))
    }
}

/// A service's number and its arguments.
type Call = [u64; 12];

const BASE: u64 = 0x1_4000_0000;
/// Where the program's data is mapped.
const DATA: u64 = BASE + 0x10_0000;
const DATA_SIZE: usize = 0x8000;
/// Behind it, what each call answered.
const STATUSES: u64 = DATA + DATA_SIZE as u64;

/// A program that makes `calls` one after the other, and exits.
fn program(calls: &[Call], data: &[u8]) -> Vec<u8> {
    let mut code = vec![0x48, 0x81, 0xec, 0x88, 0, 0, 0]; // sub rsp, 0x88
    code.extend([0x48, 0x8d, 0x35, 0, 0, 0, 0]); // lea rsi, [rip + calls]
    code.extend([0x48, 0xbf]); // mov rdi, STATUSES
    code.extend(STATUSES.to_le_bytes());
    code.push(0xbb); // mov ebx, count
    code.extend((calls.len() as u32).to_le_bytes());
    let top = code.len();
    code.extend([0x48, 0x8b, 0x06]); // mov rax, [rsi]
    code.extend([0x4c, 0x8b, 0x56, 0x08]); // mov r10, [rsi + 8]
    code.extend([0x48, 0x8b, 0x56, 0x10]); // mov rdx, [rsi + 16]
    code.extend([0x4c, 0x8b, 0x46, 0x18]); // mov r8, [rsi + 24]
    code.extend([0x4c, 0x8b, 0x4e, 0x20]); // mov r9, [rsi + 32]
    for n in 0..7 {
        code.extend([0x48, 0x8b, 0x4e, 0x28 + 8 * n]); // mov rcx, [rsi + ..]
        code.extend([0x48, 0x89, 0x4c, 0x24, 0x28 + 8 * n]); // mov [rsp + ..], rcx
    }
    code.extend([0x0f, 0x05]); // syscall
    code.extend([0x89, 0x07, 0x48, 0x83, 0xc7, 0x04]); // mov [rdi], eax; add rdi, 4
    code.extend([0x48, 0x83, 0xc6, 96]); // add rsi, 96
    code.extend([0xff, 0xcb]); // dec ebx
    code.extend([0x0f, 0x85]); // jnz top
    code.extend((top as i32 - code.len() as i32 - 4).to_le_bytes());
    // NtTerminateProcess(-1, 0)
    code.extend([0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, 0x31, 0xd2]);
    code.extend([0xb8, 0x2c, 0, 0, 0, 0x0f, 0x05]);
    code.resize(code.len().next_multiple_of(16), 0xcc);
    let table = code.len() as u32 - 14;
    code[10..14].copy_from_slice(&table.to_le_bytes());
    code.extend(calls.iter().flatten().flat_map(|v| v.to_le_bytes()));
    code.resize(code.len().next_multiple_of(512), 0);
    assert!(code.len() < 0xf_0000);

    let mut f = vec![0u8; 0x400];
    let mut put = |at: usize, b: &[u8]| f[at..at + b.len()].copy_from_slice(b);
    put(0, b"MZ");
    put(0x3c, &0x80u32.to_le_bytes());
    put(0x80, b"PE\0\0");
    put(0x84, &0x8664u16.to_le_bytes());
    put(0x86, &2u16.to_le_bytes());
    put(0x94, &240u16.to_le_bytes());
    let o = 0x98;
    put(o, &0x20bu16.to_le_bytes());
    for (at, v) in [(16, 0x1000u32), (32, 0x1000), (36, 0x200), (56, 0x20_0000), (60, 0x400)] {
        put(o + at, &v.to_le_bytes());
    }
    put(o + 24, &BASE.to_le_bytes());
    put(o + 72, &0x1_0000u64.to_le_bytes());
    let raw = 0x400;
    for (n, (rva, len, raw, flags)) in [
        (0x1000, code.len(), raw, 0x6000_0020u32),
        (0x10_0000, data.len() + 0x1000, raw + code.len(), 0xc000_0040),
    ]
    .into_iter()
    .enumerate()
    {
        let at = o + 240 + 40 * n;
        for (field, v) in [(8, len), (12, rva), (16, len.min(DATA_SIZE)), (20, raw)] {
            put(at + field, &(v as u32).to_le_bytes());
        }
        put(at + 36, &flags.to_le_bytes());
    }
    f.extend(code);
    f.extend(data);
    f
}

fn run(exe: &[u8], pages: usize, files: &[(&str, &[u8])]) -> (Outcome, String) {
    let mut pool = vec![[0u8; PAGE]; pages];
    let mut host = Host(0, Vec::new(), false);
    let mut cache = Box::new(CodeCache::new());
    let mut kernel = Kernel::new(&mut pool, &mut host).limit(3_000_000);
    kernel.code(Code::cached(&mut cache));
    let outcome = kernel.files(files).run("hostile.exe", exe);
    (outcome, String::from_utf8_lossy(&host.1).into_owned())
}

/// xorshift64*.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 8
    }
    fn of<T: Copy>(&mut self, from: &[T]) -> T {
        from[self.next() as usize % from.len()]
    }
}

const NAMES: [&str; 16] = [
    "\\??\\C:\\Users\\Public\\a.dat",
    "\\??\\C:\\Users\\Public\\b",
    "\\??\\C:\\Users\\Public\\b\\c.txt",
    "\\??\\c:\\lib.dll",
    "\\??\\C:\\Users\\Public",
    "\\??\\C:\\hostile.exe",
    "\\Device\\HarddiskVolume1\\Users",
    "\\??\\C:\\",
    "b",
    "c.txt",
    "*",
    "",
    "\\BaseNamedObjects\\x",
    "\\BaseNamedObjects",
    "\\",
    "\\??\\C:\\Users\\\\Public\\",
];

/// Attributes, names, numbers and noise: what the calls point at.
fn data(r: &mut Random) -> Vec<u8> {
    let mut d: Vec<u8> = (0..DATA_SIZE).map(|_| r.next() as u8).collect();
    for (n, name) in NAMES.iter().enumerate() {
        let at = 0x100 * n;
        let mut put = |o: usize, b: &[u8]| d[at + o..at + o + b.len()].copy_from_slice(b);
        let units: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let root = if r.next().is_multiple_of(4) { 4 * (r.next() % 20) } else { 0 };
        for (o, v) in [(0, 48), (8, root), (16, DATA + at as u64 + 0x30)] {
            put(o, &u64::to_le_bytes(v));
        }
        put(24, &r.of(&[0x40u64, 0xc0, 0]).to_le_bytes());
        put(0x30, &(units.len() as u16).to_le_bytes());
        put(0x32, &(units.len() as u16).to_le_bytes());
        put(0x38, &(DATA + at as u64 + 0x40).to_le_bytes());
        put(0x40, &units);
    }
    for at in (0x1000..0x2000).step_by(8) {
        let v = number(r);
        d[at..at + 8].copy_from_slice(&v.to_le_bytes());
    }
    d
}

fn number(r: &mut Random) -> u64 {
    let big = r.next() << 8 | r.next();
    r.of(&[
        0,
        1,
        2,
        3,
        4,
        8,
        20,
        24,
        40,
        41,
        0xfff,
        0x1000,
        0x1001,
        0x4000,
        0x1_0000,
        0x2_0000,
        0x1000_0000,
        0x7fff_ffff,
        0x8000_0000,
        0xffff_ffff,
        0x1_0000_0000,
        1 << 43,
        1 << 47,
        i64::MAX as u64,
        1 << 63,
        u64::MAX - 1,
        u64::MAX,
        big,
        big % 64,
        big % 0x1_0000,
    ])
}

fn argument(r: &mut Random) -> u64 {
    match r.next() % 12 {
        0..=2 => 4 * (r.next() % 24),
        3 | 4 => DATA + 0x100 * (r.next() % 16),
        5 => DATA + 0x30 + 0x100 * (r.next() % 16),
        6 => DATA + 0x1000 + 8 * (r.next() % 512),
        7 => DATA + 0x2000 + r.next() % 0x6000,
        8 => r.of(&[0x1000_0000, 0x1001_0000, 0x7ffd_0000, 0x7ffe_0000, DATA + 0x7ffc]),
        9 => u64::MAX,
        _ => number(r),
    }
}

const SERVICES: [u64; 40] = [
    0x06, 0x08, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x18, 0x19, 0x1e, 0x23, 0x25, 0x27, 0x28, 0x2a, 0x31,
    0x33, 0x35, 0x36, 0x37, 0x3c, 0x3d, 0x3e, 0x40, 0x46, 0x48, 0x49, 0x4a, 0x4b, 0x50, 0x51, 0x52,
    0x55, 0x56, 0x58, 0x5a, 0xd9, 0x19e, 0x7f2e, 0x04,
];

/// Half the calls make sense but for some of their arguments: else most
/// would end at the first check.
fn call(r: &mut Random) -> Call {
    let mut c: Call = core::array::from_fn(|_| argument(r));
    c[0] = r.of(&SERVICES);
    let handle = 4 * (1 + r.next() % 16);
    let attributes = DATA + 0x100 * (r.next() % 16);
    let (out, iosb) = (DATA + 0x2000, DATA + 0x2010);
    let cell = DATA + 0x1000 + 8 * (r.next() % 512);
    let access = r.of(&[0x1000_0000, 0x8000_0000, 0xc000_0000, 0x1_0000, 0x0200_0000]);
    let protect = r.of(&[2, 4, 8, 0x20, 0x40, 0x80]);
    let buffer = DATA + 0x3000;
    let length = r.of(&[1, 24, 40, 64, 100, 0x1000, 0x5000]);
    let sane: Option<Call> = match r.next() % 32 {
        0..=3 => Some([
            0x55,
            out,
            access,
            attributes,
            iosb,
            0,
            0x80,
            r.next() % 8,
            r.next() % 6,
            r.of(&[0, 0x20, 0x21, 0x40, 0x60, 0x1020]),
            0,
            0,
        ]),
        4 | 5 => Some([0x08, handle, 0, 0, 0, iosb, buffer, length, r.of(&[0, cell]), 0, 0, 0]),
        6 => Some([0x06, handle, 0, 0, 0, iosb, buffer, length, r.of(&[0, cell]), 0, 0, 0]),
        7 | 8 => Some([
            0x35,
            handle,
            0,
            0,
            0,
            iosb,
            buffer,
            length,
            r.of(&[1, 2, 3, 12, 37, 38]),
            r.next() % 2,
            r.of(&[0, attributes + 0x30]),
            r.next() % 2,
        ]),
        9 | 10 => Some([
            0x4a,
            out,
            0xf_001f,
            r.of(&[0, attributes]),
            r.of(&[0, cell]),
            protect,
            r.of(&[0x800_0000, 0x100_0000]),
            r.of(&[0, handle]),
            0,
            0,
            0,
            0,
        ]),
        11..=13 => {
            Some([0x28, handle, u64::MAX, cell, 0, 0, r.of(&[0, cell]), cell + 8, 2, 0, protect, 0])
        }
        14 | 15 => Some([
            0x27,
            handle,
            iosb,
            cell,
            length,
            r.of(&[4, 10, 13, 14, 19, 20]),
            0,
            0,
            0,
            0,
            0,
            0,
        ]),
        16..=21 => {
            let service = r.of(&[0x0d, 0x10, 0x11, 0x25, 0x49, 0x51, 0x56]);
            let class = r.of(&[0, 1, 2, 3, 4, 5, 6, 9, 11, 14, 16, 17, 20, 24, 27, 35]);
            let length = r.of(&[0, 4, 8, 16, 24, 32, 48, 56, 200]);
            let handle = r.of(&[handle, handle, u64::MAX, u64::MAX - 1]);
            Some(match service {
                0x11 | 0x49 => [service, handle, iosb, buffer, length, class, 0, 0, 0, 0, 0, 0],
                _ => [service, handle, class, buffer, length, r.of(&[0, out]), 0, 0, 0, 0, 0, 0],
            })
        }
        22 => Some([0x3c, u64::MAX, handle, u64::MAX, out, 0, 0, r.next() % 4, 0, 0, 0, 0]),
        23 => Some([
            0x2a,
            u64::MAX,
            r.of(&[0x1000_0000, 0x1_0000, 0x2_0000, 0x3_0000]),
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ]),
        24 => Some([0x3d, attributes, buffer, 0, 0, 0, 0, 0, 0, 0, 0, 0]),
        25 => {
            Some([r.of(&[0x37, 0x40, 0x58]), out, 0x0200_0000, attributes, 0, 0, 0, 0, 0, 0, 0, 0])
        }
        26 => Some([0x50, u64::MAX, cell, cell + 8, protect, out, 0, 0, 0, 0, 0, 0]),
        _ => None,
    };
    let Some(sane) = sane else { return c };
    let noise = c;
    c = sane;
    if r.next().is_multiple_of(3) {
        let n = 1 + r.next() as usize % 11;
        c[n] = noise[n];
    }
    c
}

/// Something behind the first handles, for the random calls to find.
fn beginning() -> Vec<Call> {
    let (out, iosb, event) = (DATA + 0x2000, DATA + 0x2010, 0x48);
    let file = |name: u64, options, disposition| {
        let name = DATA + 0x100 * name;
        [0x55, out, 0x0200_0000, name, iosb, 0, 0, 7, disposition, options, 0, 0]
    };
    let size = DATA + 0x2ff8;
    let section =
        |size, protect, kind, file| [0x4a, out, 0xf_001f, 0, size, protect, kind, file, 0, 0, 0, 0];
    vec![
        file(0, 0x60, 2),
        file(0, 0, 1),
        file(1, 0x21, 3),
        file(2, 0x60, 2),
        file(3, 0x60, 1),
        [event, out, 0x1f_0003, DATA + 0xc00, 0, 1, 0, 0, 0, 0, 0, 0],
        section(size, 4, 0x800_0000, 0),
        section(size, 4, 0x800_0000, 8),
        section(0, 2, 0x100_0000, 24),
    ]
}

/// Reads the pages of `lib.dll` that a view has: relocations and all.
fn map_library() -> [Call; 5] {
    let cells = DATA + 0x7000;
    [
        [0x33, cells, 0xa000_0000, DATA + 0x300, cells + 16, 7, 0x60, 0, 0, 0, 0, 0],
        [0x4a, cells + 8, 0xf_001f, 0, 0, 2, 0x100_0000, 8, 0, 0, 0, 0],
        [0x28, 12, u64::MAX, cells + 32, 0, 0, 0, cells + 40, 2, 0, 2, 0],
        [0x08, 4, 0, 0, 0, cells + 16, 0x1000_0000, 0x1_0000, 0, 0, 0, 0],
        [0x28, 12, u64::MAX, cells + 48, 0, 0, 0, cells + 40, 2, 0, 2, 0],
    ]
}

fn library() -> Vec<u8> {
    std::fs::read(format!("{}/../user/bin/testdll.dll", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

#[test]
fn any_arguments_are_survived() {
    let dll = library();
    let rounds = if cfg!(debug_assertions) { 400 } else { 3000 };
    let mut done = 0;
    for seed in 1..=rounds {
        let mut r = Random(0x9e37_79b9_7f4a_7c15u64.wrapping_mul(seed));
        let mut calls = beginning();
        calls.extend((0..400).map(|_| call(&mut r)));
        let mut d = data(&mut r);
        for name in 0..4 {
            d[0x100 * name + 8..0x100 * name + 16].fill(0); // no root
        }
        d[0x2ff8..0x3000].copy_from_slice(&0x2_3000u64.to_le_bytes());
        let exe = program(&calls, &d);
        let (outcome, out) = run(&exe, r.of(&[24, 60, 112]), &[("lib.dll", &dll)]);
        done += outcome.syscalls;
        assert!(!out.contains("not started"), "{out}");
    }
    println!("{done} system calls");
    assert!(done > rounds * 100, "{done}: most runs end at once");
}

#[test]
fn a_damaged_library_is_refused_or_mapped() {
    let dll = library();
    let mut d = data(&mut Random(1));
    d[0x300 + 8..0x300 + 16].fill(0); // no root
    d[0x7020..0x7028].copy_from_slice(&0x1000_0000u64.to_le_bytes());
    d[0x7028..0x7040].fill(0);
    let exe = program(&map_library(), &d);
    let (outcome, out) = run(&exe, 60, &[("lib.dll", &dll)]);
    assert_eq!((outcome.status, outcome.syscalls), (0, 6), "{out}");
    assert!(out.contains("MZ"), "the view was not read: {out}");
    let pe = u32::from_le_bytes(dll[0x3c..0x40].try_into().unwrap()) as usize;
    let step = if cfg!(debug_assertions) { 5 } else { 1 };
    for at in (0x3c..0x40).chain((pe..pe + 0x300).step_by(step)) {
        for value in [0x00, 0x01, 0x7f, 0x80, 0xff] {
            let mut bad = dll.clone();
            bad[at] = value;
            run(&exe, 60, &[("lib.dll", &bad)]);
        }
    }
    // Its relocations, wherever they are.
    let mut r = Random(7);
    for _ in 0..2000 / step {
        let mut bad = dll.clone();
        for _ in 0..8 {
            let at = 0x400 + r.next() as usize % (bad.len() - 0x400);
            bad[at] = r.next() as u8;
        }
        run(&exe, r.of(&[12, 60]), &[("lib.dll", &bad)]);
    }
    for len in (0..dll.len()).step_by(7 * step) {
        run(&exe, 60, &[("lib.dll", &dll[..len])]);
    }
}

/// `calls`, and one more that writes what each answered.
fn checked(calls: &[Call]) -> Vec<u8> {
    checked_with(calls, &plain_data())
}

fn plain_data() -> Vec<u8> {
    let mut d = data(&mut Random(1));
    for name in 0..16 {
        d[0x100 * name + 8..0x100 * name + 16].fill(0); // no root
    }
    d
}

fn checked_with(calls: &[Call], d: &[u8]) -> Vec<u8> {
    let len = 4 * calls.len() as u64;
    let last = [0x08, 4, 0, 0, 0, DATA + 0x7ff0, STATUSES, len, 0, 0, 0, 0];
    program(&[calls, &[last]].concat(), d)
}

fn answers(out: &[u8], count: usize) -> (Vec<u32>, String) {
    let end = out.windows(7).rposition(|w| w == b"micro: ").unwrap();
    let words = out[end - 4 * count..end].chunks(4);
    let words = words.map(|w| u32::from_le_bytes(w.try_into().unwrap())).collect();
    (words, String::from_utf8_lossy(out).into_owned())
}

/// Runs `calls` and gives what each answered.
fn statuses(calls: &[Call], pages: usize) -> (Vec<u32>, String) {
    let mut pool = vec![[0u8; PAGE]; pages];
    let mut host = Host(0, Vec::new(), false);
    let outcome = Kernel::new(&mut pool, &mut host).run("hostile.exe", &checked(calls));
    let (got, out) = answers(&host.1, calls.len());
    assert_eq!(outcome.status, 0, "{out}");
    (got, out)
}

const OUT: u64 = DATA + 0x2000;
const IOSB: u64 = DATA + 0x2010;
const BUFFER: u64 = DATA + 0x3000;

fn create(name: u64, access: u64, disposition: u64, options: u64) -> Call {
    [0x55, OUT, access, DATA + 0x100 * name, IOSB, 0, 0, 7, disposition, options, 0, 0]
}

/// Without a host's log: the program's RAM at its most.
fn most_pages(out: &str) -> usize {
    out.split("ms, ").nth(1).unwrap().split(' ').next().unwrap().parse().unwrap()
}

/// The board's files are read where they are, and only what is written
/// takes RAM; what the program leaves can be kept.
#[test]
fn files_in_flash_take_ram_when_written() {
    let text = b"from flash\r\n".repeat(2000);
    let calls = [
        create(0, 0xc000_0000, 1, 0x60),
        [0x06, 8, 0, 0, 0, IOSB, BUFFER, 12, 0, 0, 0, 0],
        [0x08, 4, 0, 0, 0, IOSB, BUFFER, 12, 0, 0, 0, 0],
        [0x08, 8, 0, 0, 0, IOSB, BUFFER, 5, 0, 0, 0, 0], // at 12
        [0x11, 8, IOSB, BUFFER, 24, 59, 0, 0, 0, 0, 0, 0], // its number
        // The program's own file is not written to, nor deleted.
        create(5, 0x4000_0000, 1, 0x60),
        create(5, 0x4000_0000, 5, 0x60),
        create(5, 0x1_0000, 1, 0x60),
        [0x27, 12, IOSB, DATA, 1, 13, 0, 0, 0, 0, 0, 0],
        create(3, 0x8000_0000, 1, 0x60),
    ];
    let files: [(&str, &[u8]); 1] = [("Users\\Public\\a.dat", &text)];
    let mut pool = vec![[0u8; PAGE]; 60];
    let mut host = Host(0, Vec::new(), false);
    let mut kernel = Kernel::new(&mut pool, &mut host);
    let exe = checked(&calls);
    kernel.files(&files).run("hostile.exe", &exe);
    let mut kept = Vec::new();
    kernel.written(|path, size, read| {
        let mut contents = vec![0; size as usize];
        read(0, &mut contents);
        kept.push((path.to_owned(), contents));
    });
    let (got, out) = answers(&host.1, calls.len());
    let shared = 0xc000_0043;
    assert_eq!(got, [0, 0, 0, 0, 0, shared, shared, 0, 0xc000_0121, 0xc000_0034], "{out}");
    assert!(out.contains("from flash"), "{out}");
    assert!(most_pages(&out) < 12, "the file took RAM: {out}");
    let mut want = text.clone();
    want.copy_within(0..5, 12);
    assert!(kept == [("Users\\Public\\a.dat".to_owned(), want)]);
}

/// FILE_ALLOCATION_INFORMATION, as documented: a file is never longer than
/// what is allocated for it, and a larger allocation does not lengthen it.
/// (Rust's standard library empties a file with it.)
#[test]
fn an_allocation_cuts_a_file_short() {
    // The sizes to set are in the program's data, and the file's lengths
    // go behind them.
    const SIZES: u64 = DATA + 0x7f00;
    const LENGTHS: u64 = DATA + 0x7f40;
    let sizes = [100_000u64, 40, 0, 1 << 63];
    let mut d = plain_data();
    for (n, size) in sizes.iter().enumerate() {
        d[0x7f00 + 8 * n..0x7f08 + 8 * n].copy_from_slice(&size.to_le_bytes());
    }
    let mut calls = vec![create(0, 0xc001_0000, 2, 0x60)];
    calls.push([0x08, 8, 0, 0, 0, IOSB, DATA, 100, 0, 0, 0, 0]);
    for n in 0..4 {
        calls.push([0x27, 8, IOSB, SIZES + 8 * n, 8, 19, 0, 0, 0, 0, 0, 0]);
        calls.push([0x11, 8, IOSB, LENGTHS + 24 * n, 24, 5, 0, 0, 0, 0, 0, 0]);
    }
    calls.push([0x27, 8, IOSB, SIZES, 7, 19, 0, 0, 0, 0, 0, 0]);
    calls.push(create(4, 0x0010_0000, 1, 0x21)); // a directory
    calls.push([0x08, 4, 0, 0, 0, IOSB, LENGTHS, 96, 0, 0, 0, 0]);
    let mut pool = vec![[0u8; PAGE]; 40];
    let mut host = Host(0, Vec::new(), false);
    let outcome = Kernel::new(&mut pool, &mut host).run("hostile.exe", &checked_with(&calls, &d));
    let (got, out) = answers(&host.1, calls.len());
    let (short, bad) = (0xc000_0004, 0xc000_000d);
    assert_eq!(got, [0, 0, 0, 0, 0, 0, 0, 0, bad, 0, short, 0, 0], "{out}");
    // Written just before the statuses: FILE_STANDARD_INFORMATION, whose
    // EndOfFile is at 8.
    let log = host.1.windows(7).rposition(|w| w == b"micro: ").unwrap();
    let ends = &host.1[log - 4 * calls.len() - 96..][..96];
    let ends: Vec<_> = ends.chunks(24).map(|b| b[8]).collect();
    assert_eq!(ends, [100, 40, 0, 0]);
    assert_eq!((outcome.status, outcome.gaps), (0, 0), "{out}");
}

/// Files share the program's pages: a full disk fails the write, whole, and
/// neither the program nor the kernel ends.
#[test]
fn a_full_disk_fails_the_write() {
    let mut calls = vec![create(0, 0xc001_0000, 2, 0x60)];
    calls.extend([[0x08, 8, 0, 0, 0, IOSB, DATA, 0x8000, 0, 0, 0, 0]; 6]);
    calls.push([0x11, 8, IOSB, BUFFER, 24, 5, 0, 0, 0, 0, 0, 0]);
    // Deleting it gives the pages back.
    let delete = DATA; // its first byte is not zero
    calls.push([0x27, 8, IOSB, delete, 1, 13, 0, 0, 0, 0, 0, 0]);
    calls.push([0x0f, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    calls.push(create(0, 0xc001_0000, 2, 0x60));
    calls.push([0x08, 8, 0, 0, 0, IOSB, DATA, 0x8000, 0, 0, 0, 0]);
    let (got, out) = statuses(&calls, 40);
    let full = 0xc000_007f;
    assert_eq!(got, [0, 0, 0, 0, full, full, full, 0, 0, 0, 0, 0], "{out}");
}
