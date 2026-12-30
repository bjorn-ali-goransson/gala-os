//! `mem::Space` against a model of Windows' rules that keeps every page by
//! itself: random operations, the same results.
//! `SEEDS=<from>..<to> OPS=<n> cargo test -p gala_micro --test space_model`
//! runs a longer campaign.
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

mod common;
use common::{BASE, R, RW, RX, Rng, pe, quietly, shorten, text};
use gala_micro::kernel::status::*;
use gala_micro::mem::{PAGE, Space, USER_TOP, Use};
use std::collections::HashMap;

#[derive(Clone, Copy, Debug)]
enum Op {
    Allocate { base: u64, size: u64, kind: u32, protect: u32 },
    Free { base: u64, size: u64, kind: u32 },
    Protect { base: u64, size: u64, protect: u32 },
    Query(u64),
    Read { at: u64, len: usize },
    Fetch { at: u64, len: usize },
    Write { at: u64, len: usize, value: u8 },
    Guard(u64),
}

const COMMIT: u32 = 0x1000;
const RESERVE: u32 = 0x2000;
const DECOMMIT: u32 = 0x4000;
const RELEASE: u32 = 0x8000;
const RESET: u32 = 0x8_0000;
const KUSER: u64 = 0x7ffe0;
const MAX_SEGS: usize = 64;

struct Page {
    alloc: u64,
    alloc_protect: u32,
    /// 0: reserved.
    protect: u32,
    image: bool,
    /// As the program's file has them, and once written.
    file: &'static [u8],
    bytes: Option<Vec<u8>>,
}

#[derive(Default)]
struct Model {
    pages: HashMap<u64, Page>,
}

/// The protections Windows takes for private memory.
fn valid(p: u32) -> bool {
    let modifier = p & !0xff;
    [1, 2, 4, 0x10, 0x20, 0x40].contains(&(p & 0xff))
        && [0, 0x100, 0x200, 0x400].contains(&modifier)
        && (p & 0xff != 1 || modifier == 0)
}

fn round(base: u64, size: u64) -> Option<(u64, u64)> {
    let end = base.checked_add(size)?;
    (size != 0 && end <= USER_TOP).then_some((base >> 12, end.div_ceil(4096)))
}

impl Page {
    /// The protection a query tells: an image's copy-on-write page is an
    /// ordinary writable one once it was written (cow_test).
    fn shown(&self) -> u32 {
        let copied = self.image && self.bytes.is_some() && matches!(self.protect & 0xff, 8 | 0x80);
        if copied { self.protect & !0xff | (self.protect & 0xff) >> 1 } else { self.protect }
    }
    /// Its bytes in RAM.
    fn copy(&mut self) -> &mut Vec<u8> {
        let file = self.file;
        self.bytes.get_or_insert_with(|| {
            let mut b = file.to_vec();
            b.resize(PAGE, 0);
            b
        })
    }
    /// NtProtectVirtualMemory takes copy-on-write for an image, and no
    /// caching.
    fn takes(&self, p: u32) -> bool {
        let base =
            if self.image && matches!(p & 0xff, 8 | 0x80) { (p & 0xff) >> 1 } else { p & 0xff };
        valid(p & !0xff | base) && (!self.image || p & 0x600 == 0)
    }
}

impl Model {
    fn same(&self, a: u64, b: u64) -> bool {
        match (self.pages.get(&a), self.pages.get(&b)) {
            (Some(a), Some(b)) => (a.alloc, a.protect) == (b.alloc, b.protect),
            _ => false,
        }
    }
    /// The segments the kernel's table needs for this.
    fn runs(&self) -> usize {
        self.pages.keys().filter(|&&p| !self.same(p - 1, p)).count()
    }
    /// The boundaries a change of [start, end) adds.
    fn cuts(&self, start: u64, end: u64) -> usize {
        usize::from(self.same(start - 1, start)) + usize::from(self.same(end - 1, end))
    }
    fn one_allocation(&self, start: u64, end: u64) -> bool {
        let Some(first) = self.pages.get(&start) else { return false };
        (start..end).all(|p| self.pages.get(&p).is_some_and(|q| q.alloc == first.alloc))
    }
    /// Why the page refuses: whether it is there at all.
    fn refuses(&self, addr: u64, bits: u32) -> Option<bool> {
        match self.pages.get(&(addr >> 12)) {
            None => Some(false),
            Some(p) if p.protect == 0 => Some(false),
            Some(p) => (p.protect & 0x100 != 0 || p.protect & bits == 0).then_some(true),
        }
    }
    fn byte(&self, addr: u64) -> u8 {
        let p = &self.pages[&(addr >> 12)];
        let bytes = p.bytes.as_deref().unwrap_or(p.file);
        bytes.get(addr as usize % PAGE).copied().unwrap_or(0)
    }
    /// Reads or writes [at, at + len): the first page that refuses.
    fn refusal(&self, at: u64, len: usize, bits: u32) -> Option<(u64, bool)> {
        (0..len as u64)
            .map(|n| at.wrapping_add(n))
            .filter(|a| *a == at || a % 4096 == 0)
            .find_map(|a| self.refuses(a, bits).map(|present| (a, present)))
    }
}

fn expect<T: std::fmt::Debug>(ok: bool, what: &str, got: T) -> Result<(), String> {
    if ok { Ok(()) } else { Err(format!("{what}: {got:x?}")) }
}

fn image() -> &'static [u8] {
    static FILE: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    FILE.get_or_init(|| {
        let bytes: Vec<u8> = (0..0x1a00u32).map(|n| ((n * 7) >> 3) as u8 | 1).collect();
        pe(&[(&bytes, 3, RX), (&bytes, 2, R), (&bytes, 4, RW)])
    })
}

const FRAMES: usize = 48;

fn check(ops: &[Op]) -> Result<(), String> {
    match quietly(|| replay(ops)) {
        Ok(r) => r,
        Err(e) => Err(format!("panic: {}", text(&*e))),
    }
}

fn replay(ops: &[Op]) -> Result<(), String> {
    let mut pool = vec![[0xa5u8; PAGE]; FRAMES];
    let mut s = Space::new(&mut pool);
    let file = s.new_store(image(), image().len() as u32, Use::File).unwrap();
    let base = s.load(file).map_err(|e| format!("{e:#x}"))?.base;
    expect(base == BASE, "the image's base", base)?;
    let mut m = Model::default();
    let first = BASE >> 12;
    for n in 0..10u64 {
        let (protect, raw) = match n {
            0 => (2, (0, 0x400)),
            1..4 => (0x20, (0x400, 0x1a00)),
            4..6 => (2, (0x1e00, 0x1a00)),
            _ => (8, (0x3800, 0x1a00)),
        };
        let at = [0, 0, 1, 2, 0, 1, 0, 1, 2, 3][n as usize] * PAGE;
        let file = image()[raw.0..raw.0 + raw.1].get(at..).unwrap_or(&[]);
        let page = Page {
            alloc: first,
            alloc_protect: 0x80,
            protect,
            image: true,
            file: &file[..file.len().min(PAGE)],
            bytes: None,
        };
        m.pages.insert(first + n, page);
    }
    let kuser =
        Page { alloc: KUSER, alloc_protect: 2, protect: 2, image: false, file: &[], bytes: None };
    m.pages.insert(KUSER, kuser);
    for (n, op) in ops.iter().enumerate() {
        if step(&mut s, &mut m, *op).map_err(|e| format!("operation {n}, {op:x?}: {e}"))? {
            return Ok(()); // out of memory: the program ends here
        }
        s.consistent().map_err(|e| format!("after operation {n}, {op:x?}: {e}"))?;
    }
    // Everything given back, nothing is left of it.
    let mut allocations: Vec<u64> =
        m.pages.values().filter(|p| !p.image && p.alloc != KUSER).map(|p| p.alloc).collect();
    allocations.sort_unstable();
    allocations.dedup();
    for a in allocations {
        s.free(a << 12, 0, RELEASE).map_err(|e| format!("the end's free of {a:#x}: {e:#x}"))?;
    }
    s.consistent()?;
    let r = s.query(0x1_0000).map_err(|e| format!("query {e:#x}"))?;
    expect(r.state == 0x1_0000 && r.base + r.size == KUSER << 12, "left behind", r.size)
}

/// One operation on both. True: out of memory.
fn step(s: &mut Space, m: &mut Model, op: Op) -> Result<bool, String> {
    let full = Err(STATUS_INSUFFICIENT_RESOURCES);
    match op {
        Op::Allocate { base, size, kind, protect } => {
            let got = s.allocate(base, size, kind, protect);
            let range = round(base, size);
            let known = kind & !(COMMIT | RESERVE) == 0 && kind != 0 || kind == RESET;
            let Some((start, end)) = range.filter(|_| known && valid(protect)) else {
                return expect(got.is_err(), "taken", got).map(|()| false);
            };
            if kind == RESET {
                let fine = base % 4096 == 0 && m.one_allocation(start, end);
                return expect(got.is_ok() == fine, "reset", got).map(|()| false);
            }
            let committed = if kind & COMMIT != 0 { protect } else { 0 };
            if base == 0 || kind & RESERVE != 0 {
                if got == full {
                    return expect(m.runs() + 1 > MAX_SEGS, "room for it", got).map(|()| false);
                }
                if end >= 1 << 31 {
                    // Programs get addresses below 16 TiB.
                    return expect(got == Err(STATUS_NO_MEMORY), "taken", got).map(|()| false);
                }
                let wanted = base >> 16 << 4;
                let free = base == 0 || (wanted..end).all(|p| !m.pages.contains_key(&p));
                if !free || base != 0 && wanted < 16 {
                    return expect(got.is_err(), "not free", got).map(|()| false);
                }
                let (at, len) = got.map_err(|e| format!("refused: {e:#x}"))?;
                let at = at >> 12;
                let pages = if base == 0 { end } else { end - wanted };
                expect(len == pages << 12 && at % 16 == 0 && at >= 16, "its range", got)?;
                expect(base == 0 || at == wanted, "its place", got)?;
                for p in at..at + pages {
                    let page = Page {
                        alloc: at,
                        alloc_protect: protect,
                        protect: committed,
                        image: false,
                        file: &[],
                        bytes: None,
                    };
                    expect(m.pages.insert(p, page).is_none(), "over another", got)?;
                }
                return Ok(false);
            }
            let ours = m.one_allocation(start, end)
                && !m.pages[&start].image
                && m.pages[&start].alloc != KUSER;
            if !ours {
                return expect(got.is_err(), "not private memory", got).map(|()| false);
            }
            if got == full {
                let fits = m.runs() + m.cuts(start, end) <= MAX_SEGS;
                return expect(!fits, "room for it", got).map(|()| false);
            }
            expect(got == Ok((start << 12, (end - start) << 12)), "commit", got)?;
            (start..end).for_each(|p| m.pages.get_mut(&p).unwrap().protect = protect);
        }
        Op::Free { base, size, kind } => {
            let got = s.free(base, size, kind);
            let start = base >> 12;
            let ours = m.pages.get(&start).filter(|p| !p.image && p.alloc != KUSER);
            let Some(alloc) = ours.map(|p| p.alloc).filter(|_| [DECOMMIT, RELEASE].contains(&kind))
            else {
                return expect(got.is_err(), "freed", got).map(|()| false);
            };
            let end = if size == 0 {
                if start != alloc {
                    let not = Err(STATUS_FREE_VM_NOT_AT_BASE);
                    return expect(got == not, "not at the base", got).map(|()| false);
                }
                (start..).find(|p| m.pages.get(p).is_none_or(|q| q.alloc != alloc)).unwrap()
            } else {
                match round(base, size).filter(|&(a, b)| m.one_allocation(a, b)) {
                    Some((_, end)) => end,
                    None => return expect(got.is_err(), "past it", got).map(|()| false),
                }
            };
            if got == full {
                let fits = m.runs() + m.cuts(start, end) <= MAX_SEGS;
                return expect(!fits, "room for it", got).map(|()| false);
            }
            expect(got == Ok((start << 12, (end - start) << 12)), "free", got)?;
            for p in start..end {
                if kind == RELEASE {
                    m.pages.remove(&p);
                } else {
                    let p = m.pages.get_mut(&p).unwrap();
                    (p.protect, p.bytes) = (0, None);
                }
            }
            if kind == RELEASE {
                let rest = m.pages.iter_mut().filter(|(p, q)| **p >= end && q.alloc == alloc);
                rest.for_each(|(_, q)| q.alloc = end);
            }
        }
        Op::Protect { base, size, protect } => {
            let got = s.protect(base, size, protect);
            let range = round(base, size).filter(|&(a, b)| {
                m.one_allocation(a, b)
                    && m.pages[&a].takes(protect)
                    && m.pages[&a].alloc != KUSER
                    && (a..b).all(|p| m.pages[&p].protect != 0)
            });
            let Some((start, end)) = range else {
                return expect(got.is_err(), "taken", got).map(|()| false);
            };
            if got == Err(STATUS_INSUFFICIENT_RESOURCES) {
                let fits = m.runs() + m.cuts(start, end) <= MAX_SEGS;
                return expect(!fits, "room for it", got).map(|()| false);
            }
            let old = m.pages[&start].shown();
            expect(got == Ok((start << 12, (end - start) << 12, old)), "protect", got)?;
            for p in start..end {
                let p = m.pages.get_mut(&p).unwrap();
                let copies = p.image && matches!(protect & 0xff, 4 | 0x40);
                p.protect = if copies { protect & !0xff | (protect & 0xff) << 1 } else { protect };
            }
        }
        Op::Query(at) => {
            let Ok(r) = s.query(at) else {
                return expect(at >= USER_TOP, "query refused", at).map(|()| false);
            };
            expect(at < USER_TOP && r.base == at & !0xfff, "its base", r.base)?;
            let (start, end) = (r.base >> 12, (r.base + r.size) >> 12);
            match m.pages.get(&start) {
                None => {
                    let next = m.pages.keys().filter(|p| **p > start).min();
                    let next = next.map_or(USER_TOP >> 12, |p| *p);
                    expect(end == next, "a free range's end", end)?;
                    expect((r.state, r.alloc, r.protect) == (0x1_0000, 0, 1), "free", r.state)?;
                }
                Some(p) => {
                    let shown = |q: u64| m.pages.get(&q).map(Page::shown);
                    let next = (start..).find(|&q| !m.same(start, q) || shown(q) != shown(start));
                    let next = next.unwrap();
                    expect(end == next, "a range's end", end)?;
                    expect(r.alloc == p.alloc << 12, "its allocation", r.alloc)?;
                    expect(r.alloc_protect == p.alloc_protect, "allocated as", r.alloc_protect)?;
                    expect(r.protect == p.shown(), "its protection", r.protect)?;
                    let state = if p.protect == 0 { RESERVE } else { COMMIT };
                    let kind = if p.image { 0x100_0000 } else { 0x2_0000 };
                    expect((r.state, r.kind) == (state, kind), "its state", r.state)?;
                }
            }
        }
        Op::Read { at, len } | Op::Fetch { at, len } => {
            let code = matches!(op, Op::Fetch { .. });
            let mut b = vec![0xeeu8; len];
            let fault = if code { s.fetch(at, &mut b).1 } else { s.read(at, &mut b).err() };
            let refusal = m.refusal(at, len, if code { 0xf0 } else { 0xfe });
            let same = fault.map(|f| (f.addr, f.present)) == refusal;
            expect(same, "not as the model", (fault, refusal))?;
            if fault.is_none() && !(at >> 12..=(at + len as u64) >> 12).contains(&KUSER) {
                let wrong = (0..len).find(|&n| b[n] != m.byte(at + n as u64));
                expect(wrong.is_none(), "another byte", wrong.map(|n| (n, b[n])))?;
            }
        }
        Op::Write { at, len, value } => {
            let got = s.write(at, &vec![value; len]);
            if let Some(refusal) = m.refusal(at, len, 0xcc) {
                if s.out_of_memory {
                    return Ok(true);
                }
                let got = got.err().map(|f| (f.addr, f.present));
                expect(got == Some(refusal), "not as the model", (got, refusal))?;
                // The pages before it were copied, if not written.
                for p in (at >> 12)..(refusal.0 >> 12) {
                    m.pages.get_mut(&p).unwrap().copy();
                }
                return Ok(false);
            }
            let new = |p: u64| m.pages.get(&p).is_some_and(|p| p.bytes.is_none());
            let more = (at >> 12..=(at + len as u64 - 1) >> 12).filter(|&p| new(p)).count();
            let held = m.pages.values().filter(|p| p.bytes.is_some()).count();
            expect(s.out_of_memory == (held + more > FRAMES), "out of memory", held + more)?;
            if s.out_of_memory {
                return Ok(true);
            }
            expect(got.is_ok(), "refused", got)?;
            for n in 0..len as u64 {
                let p = m.pages.get_mut(&((at + n) >> 12)).unwrap();
                p.copy()[(at + n) as usize % PAGE] = value;
            }
        }
        Op::Guard(at) => {
            let page = at >> 12;
            let guard = m.pages.get(&page).is_some_and(|p| p.protect & 0x100 != 0);
            let got = s.take_guard(at);
            if guard && !got {
                let fits = m.runs() + m.cuts(page, page + 1) <= MAX_SEGS;
                return expect(!fits, "a guard left", got).map(|()| false);
            }
            expect(got == guard, "a guard", got)?;
            if guard {
                m.pages.get_mut(&page).unwrap().protect &= !0x100;
            }
        }
    }
    Ok(false)
}

/// Operations on a few dozen pages, so that they meet, and on the edges.
/// `crowded`: single pages of every protection, to fill the table.
fn random(r: &mut Rng, kinds: u64, crowded: bool) -> Op {
    let page = match r.below(24) {
        0 => KUSER - 1 + r.below(3),
        1 | 2 => (BASE >> 12) + r.below(11),
        3 => r.below(17),
        // Reservations next to each other, and one large.
        _ => 16 * (1 + r.below(12)) + r.below(16).min(r.below(16)),
    };
    let mut at = page << 12;
    if r.one_in(3) {
        at += r.pick(&[1, 7, 0xff8, 0xfff, 0x800]);
    }
    let sizes: &[u64] = if crowded { &[1, 1, 1, 1, 2, 16] } else { &[1, 1, 2, 3, 8, 16, 17, 40] };
    let mut size = r.pick(sizes) << 12;
    if r.one_in(4) {
        size = size - 0x1000 + r.pick(&[1, 0xfff]);
    }
    if r.one_in(40) {
        let any = r.next();
        at = r.pick(&[u64::MAX, u64::MAX - 0xfff, USER_TOP - 1, USER_TOP, 1 << 44, any]);
    }
    if r.one_in(40) {
        size = r.pick(&[u64::MAX, u64::MAX - at, 1 << 63, USER_TOP - 0x1000, USER_TOP + 1]);
    }
    let protect = match r.below(20) {
        0 => r.pick(&[0, 3, 8, 0x80, 0x101, 0x304, 0x1004, 0x1_0004, u32::MAX, 0x204, 0x410]),
        1 => 1,
        2..5 => r.pick(&[2, 0x10, 0x20, 0x40]),
        5 | 6 => r.pick(&[0x104, 0x102, 0x140]),
        _ if crowded => r.pick(&[1, 2, 4, 0x20, 0x40, 0x104]),
        _ => 4,
    };
    let len = r.pick(&[1usize, 2, 4, 8, 16, 512, 5000]);
    match r.below(kinds) {
        0 | 1 => {
            let kind = r.pick(&[COMMIT | RESERVE, RESERVE, COMMIT, COMMIT]);
            let odd = [0, RESET, RESET | COMMIT, 0x4000, 0x8000_0000 | COMMIT, RELEASE];
            let kind = if r.one_in(30) { r.pick(&odd) } else { kind };
            let base = if r.one_in(4) { 0 } else { at };
            Op::Allocate { base, size, kind, protect }
        }
        2 => {
            let size = if r.one_in(3) && !crowded || r.one_in(20) { 0 } else { size };
            let kind = r.pick(&[DECOMMIT, DECOMMIT, RELEASE, RELEASE, RELEASE, 0, 0xc000]);
            Op::Free { base: at, size, kind }
        }
        3 | 4 => Op::Protect { base: at, size, protect },
        5 => Op::Query(at),
        6 => Op::Read { at, len },
        7 => Op::Fetch { at, len },
        8 => Op::Guard(at),
        _ => Op::Write { at, len, value: r.next() as u8 },
    }
}

fn campaign(seeds: std::ops::Range<u64>, count: usize) {
    let var = |n: &str| std::env::var(n).ok();
    let seeds = var("SEEDS").map_or(seeds, |s| {
        let (a, b) = s.split_once("..").expect("SEEDS=<from>..<to>");
        a.parse().unwrap()..b.parse().unwrap()
    });
    let count = var("OPS").map_or(count, |n| n.parse().unwrap());
    for seed in seeds {
        let mut r = Rng::new(seed);
        // Some with fewer writes, which go on longer before the RAM ends.
        let kinds = r.pick(&[9, 10, 12]);
        let crowded = r.one_in(3);
        let ops: Vec<Op> = (0..count).map(|_| random(&mut r, kinds, crowded)).collect();
        if check(&ops).is_err() {
            let ops = shorten(ops, |o| check(o).is_err());
            panic!("seed {seed}: {}\n{ops:#x?}", check(&ops).unwrap_err());
        }
    }
}

#[test]
fn space_is_the_model() {
    // Seeds 1 (a store's fault address), 7 (KUSER_SHARED_DATA committed
    // over) and 680 (a full table refused to free) found defects.
    campaign(0..700, 300);
}
