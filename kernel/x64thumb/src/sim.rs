//! A simulator of the Cortex-M33 for tests on the host: the instructions
//! `t32` writes, decoded from their halfwords by the Armv8-M manual (not
//! through the encoder), with what the processor forbids: an unaligned
//! LDRD or LDM, a branch out of an IT block, a jump to an even address, an
//! access outside of what `Memory` has. Any of those panics.

// (Only tests have it.)
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

extern crate std;
use core::mem::{offset_of, size_of};
use std::vec::Vec;
use x64emu::Cpu;

/// What the processor sees at its addresses.
pub trait Memory {
    /// `size`: 1, 2 or 4 bytes.
    fn load(&mut self, addr: u32, size: u32) -> u32;
    fn store(&mut self, addr: u32, size: u32, v: u32);
    fn fetch(&mut self, addr: u32) -> u16;
}

/// Where a run ends: the address in LR it starts with.
pub const RETURN: u32 = 0xffff_fff0;
/// Where `Context::helpers` are, 4 bytes each.
pub const FUNCTIONS: u32 = 0x1f00_0000;

pub struct Sim<'a, M> {
    pub r: [u32; 16],
    n: bool,
    z: bool,
    c: bool,
    v: bool,
    /// The conditions of the IT block's instructions to come.
    it: Vec<u8>,
    pub mem: &'a mut M,
    /// As the RP2350's emulator counts: one, and one more for a load and
    /// for a branch taken.
    pub cycles: u64,
}

fn ror(v: u32, by: u32) -> u32 {
    v.rotate_right(by)
}

impl<'a, M: Memory> Sim<'a, M> {
    pub fn new(mem: &'a mut M) -> Self {
        let (n, z, c, v) = (false, true, false, true);
        Sim { r: [0; 16], n, z, c, v, it: Vec::new(), mem, cycles: 0 }
    }

    /// Calls the function at `at` (with bit 0 set) with `r0`, as a C
    /// caller would; checks what a callee must keep. `limit`: instructions.
    pub fn call(&mut self, at: u32, r0: u32, limit: u64) -> u32 {
        for i in 1..13 {
            self.r[i] = 0xdead_0000 + i as u32;
        }
        self.r[0] = r0;
        self.r[14] = RETURN | 1;
        let before = self.r;
        self.jump(at);
        let mut left = limit;
        while self.r[15] != RETURN {
            self.step();
            left -= 1;
            assert!(left > 0, "the code does not come back: at {:x}", self.r[15]);
        }
        assert_eq!(self.r[4..12], before[4..12], "a register the callee must keep");
        assert_eq!(self.r[13], before[13], "the stack pointer");
        self.r[0]
    }

    fn jump(&mut self, to: u32) {
        assert!(to & 1 != 0, "a jump to an even address: {to:x} from {:x}", self.r[15]);
        self.r[15] = to & !1;
    }

    fn go(&mut self, to: u32) {
        self.r[15] = to;
        self.cycles += 1;
    }

    fn cond(&self, c: u8) -> bool {
        let r = match c >> 1 {
            0 => self.z,
            1 => self.c,
            2 => self.n,
            3 => self.v,
            4 => self.c && !self.z,
            5 => self.n == self.v,
            6 => !self.z && self.n == self.v,
            _ => return true,
        };
        r != (c & 1 != 0)
    }

    fn nz(&mut self, v: u32) {
        self.n = v >> 31 != 0;
        self.z = v == 0;
    }

    fn add(&mut self, a: u32, b: u32, c: bool, s: bool) -> u32 {
        let wide = u64::from(a) + u64::from(b) + u64::from(c);
        let r = wide as u32;
        if s {
            self.nz(r);
            self.c = wide >> 32 != 0;
            self.v = (a ^ r) & (b ^ r) & 1 << 31 != 0;
        }
        r
    }

    /// A shift by 0 to 255: the result and the carry.
    fn shifted(&self, v: u32, how: u32, by: u32) -> (u32, bool) {
        if by == 0 {
            return (v, self.c);
        }
        let w = u64::from(v);
        match how {
            0 if by < 33 => ((w << by) as u32, w << by >> 32 & 1 != 0),
            0 => (0, false),
            1 if by < 33 => ((w >> by) as u32, w >> (by - 1) & 1 != 0),
            1 => (0, false),
            2 => {
                let w = i64::from(v as i32);
                let by = by.min(32);
                ((w >> by) as u32, w >> (by - 1) & 1 != 0)
            }
            _ => {
                let r = ror(v, by % 32);
                (r, r >> 31 != 0)
            }
        }
    }

    /// A data-processing operation by its number; None: no result kept.
    fn alu(&mut self, op: u32, s: bool, rn: usize, rd: usize, b: u32, carry: bool) {
        let a = if rn == 15 { 0 } else { self.r[rn] };
        let logic = |m: &mut Self, r: u32| {
            if s {
                m.nz(r);
                m.c = carry;
            }
            r
        };
        let r = match op {
            0 => logic(self, a & b),
            1 => logic(self, a & !b),
            2 => logic(self, a | b),
            3 => logic(self, if rn == 15 { !b } else { a | !b }),
            4 => logic(self, a ^ b),
            8 => self.add(a, b, false, s),
            10 => self.add(a, b, self.c, s),
            11 => self.add(a, !b, self.c, s),
            13 => self.add(a, !b, true, s),
            14 => self.add(!a, b, true, s),
            _ => panic!("data processing {op}"),
        };
        if rd == 15 {
            assert!(s && matches!(op, 0 | 4 | 8 | 13), "a result to PC");
        } else {
            assert_ne!(rd, 13, "a result to SP");
            self.r[rd] = r;
        }
    }

    fn aligned(addr: u32) {
        assert!(addr.is_multiple_of(4), "LDRD, STRD, LDM or STM at {addr:x}");
    }

    fn load(&mut self, addr: u32, size: u32) -> u32 {
        self.cycles += 1;
        self.mem.load(addr, size)
    }

    fn move_mem(&mut self, load: bool, signed: bool, size: u32, rt: usize, addr: u32) {
        if load {
            let v = self.load(addr, size);
            let v = match (signed, size) {
                (true, 1) => v as u8 as i8 as u32,
                (true, 2) => v as u16 as i16 as u32,
                _ => v,
            };
            if rt == 15 { self.jump(v) } else { self.r[rt] = v }
        } else {
            self.mem.store(addr, size, self.r[rt]);
        }
    }

    pub fn step(&mut self) {
        let function = self.r[15].wrapping_sub(FUNCTIONS) as usize / 4;
        if function < crate::HELPERS {
            // As a function may.
            assert_eq!(self.r[13] % 8, 0);
            let r = match crate::SINGLE.get(function) {
                Some(f) => f(self.r[0], self.r[1], self.r[2]),
                #[cfg(feature = "doubles")]
                None if function == crate::HELPERS - 1 => {
                    let [to, from] = [1, 2].map(|r| self.r[r]);
                    let mut lanes =
                        |at| core::array::from_fn(|n| self.mem.load(at + 4 * n as u32, 4).into());
                    let (a, b) = (lanes(to), lanes(from));
                    let known = crate::vector(self.r[0], &a, &b, self.r[3]);
                    for (n, a) in (0..).zip(&a) {
                        self.mem.store(to + 4 * n, 4, a.get());
                    }
                    u64::from(known) | 0xdead_0001 << 32
                }
                None => {
                    let pair = |i: usize| join(&self.r[i..]);
                    let mxcsr = self.mem.load(self.r[13], 4);
                    crate::DOUBLE[function - crate::SINGLE.len()](pair(0), pair(2), mxcsr)
                }
            };
            (self.r[0], self.r[1]) = (r as u32, (r >> 32) as u32);
            (self.r[2], self.r[3], self.r[12]) = (0xdead_0002, 0xdead_0003, 0xdead_000c);
            self.cycles += 80; // about
            let back = self.r[14];
            return self.jump(back);
        }
        self.cycles += 1;
        let at = self.r[15];
        let h = u32::from(self.mem.fetch(at));
        let wide = h >> 11 >= 0b11101;
        self.r[15] = at + if wide { 4 } else { 2 };
        if h & 0xff00 == 0xbf00 {
            return self.hint(h);
        }
        let in_it = !self.it.is_empty();
        if in_it {
            let c = self.it.remove(0);
            if !self.cond(c) {
                return;
            }
        }
        let last = self.it.is_empty();
        if wide {
            let l = u32::from(self.mem.fetch(at + 2));
            self.wide(at, h, l, last);
        } else {
            self.narrow(at, h, in_it, last);
        }
    }

    fn hint(&mut self, h: u32) {
        let mask = h & 15;
        if mask == 0 {
            return; // NOP and its like
        }
        assert!(self.it.is_empty(), "IT in an IT block");
        let first = (h >> 4 & 15) as u8;
        assert!(first < 14);
        let count = 4 - mask.trailing_zeros();
        self.it.push(first);
        for i in 1..count {
            self.it.push(first & 14 | (mask >> (4 - i) & 1) as u8);
        }
    }

    fn narrow(&mut self, at: u32, h: u32, in_it: bool, last: bool) {
        let s = !in_it;
        let f = |lsb: u32| (h >> lsb & 7) as usize;
        let (d, n, m) = (f(0), f(3), f(6));
        let imm8 = h & 0xff;
        match h >> 11 {
            0..=2 => {
                let (how, by) = (h >> 11, h >> 6 & 31);
                let by = if by == 0 && how != 0 { 32 } else { by };
                let (r, c) = self.shifted(self.r[n], how, by);
                self.r[d] = r;
                if s {
                    self.nz(r);
                    self.c = c;
                }
            }
            3 => {
                let b = if h >> 10 & 1 != 0 { m as u32 } else { self.r[m] };
                let sub = h >> 9 & 1 != 0;
                self.r[d] = self.add(self.r[n], if sub { !b } else { b }, sub, s);
            }
            4 => {
                self.r[f(8)] = imm8;
                if s {
                    self.nz(imm8);
                }
            }
            5 => {
                self.add(self.r[f(8)], !imm8, true, true);
            }
            6 => self.r[f(8)] = self.add(self.r[f(8)], imm8, false, s),
            7 => self.r[f(8)] = self.add(self.r[f(8)], !imm8, true, s),
            8 if h >> 10 & 1 == 0 => {
                let (a, b) = (self.r[d], self.r[n]);
                let c = self.c;
                match h >> 6 & 15 {
                    op @ (2 | 3 | 4 | 7) => {
                        let how = [0, 0, 0, 1, 2, 0, 0, 3][op as usize];
                        let (r, c) = self.shifted(a, how, b & 0xff);
                        self.r[d] = r;
                        if s {
                            self.nz(r);
                            self.c = c;
                        }
                    }
                    0 => self.alu(0, s, d, d, b, c),
                    1 => self.alu(4, s, d, d, b, c),
                    5 => self.alu(10, s, d, d, b, c),
                    6 => self.alu(11, s, d, d, b, c),
                    8 => self.alu(0, true, d, 15, b, c),
                    9 => self.alu(14, s, n, d, 0, c),
                    10 => self.alu(13, true, d, 15, b, c),
                    11 => self.alu(8, true, d, 15, b, c),
                    12 => self.alu(2, s, d, d, b, c),
                    14 => self.alu(1, s, d, d, b, c),
                    15 => self.alu(3, s, 15, d, b, c),
                    op => panic!("16-bit data processing {op} at {at:x}"),
                }
            }
            8 => {
                let (d, m) = ((h >> 4 & 8 | h & 7) as usize, (h >> 3 & 15) as usize);
                match h >> 8 & 3 {
                    0 => {
                        assert!(d != 13 && d != 15);
                        self.r[d] = self.r[d].wrapping_add(self.r[m]);
                    }
                    1 => {
                        assert!(d > 7 || m > 7, "CMP's unpredictable form");
                        self.add(self.r[d], !self.r[m], true, true);
                    }
                    2 => {
                        assert!(d != 13 && d != 15);
                        self.r[d] = self.r[m];
                    }
                    _ => {
                        assert!(last, "a branch inside an IT block");
                        self.cycles += 1;
                        let to = self.r[m];
                        if h >> 7 & 1 != 0 {
                            self.r[14] = (at + 2) | 1;
                        }
                        self.jump(to);
                    }
                }
            }
            10 | 11 => {
                let addr = self.r[n].wrapping_add(self.r[m]);
                let (load, signed, size) = [
                    (false, false, 4),
                    (false, false, 2),
                    (false, false, 1),
                    (true, true, 1),
                    (true, false, 4),
                    (true, false, 2),
                    (true, false, 1),
                    (true, true, 2),
                ][(h >> 9 & 7) as usize];
                self.move_mem(load, signed, size, d, addr);
            }
            12..=17 => {
                let size = [4, 1, 2][(h >> 12) as usize - 6];
                let addr = self.r[n].wrapping_add((h >> 6 & 31) * size);
                self.move_mem(h >> 11 & 1 != 0, false, size, d, addr);
            }
            22 if h >> 8 == 0xb2 => {
                let v = self.r[n];
                self.r[d] = match h >> 6 & 3 {
                    0 => v as i16 as u32,
                    1 => v as i8 as u32,
                    2 => v & 0xffff,
                    _ => v & 0xff,
                };
            }
            22 if h >> 7 == 0xb000 >> 7 => self.r[13] += (h & 0x7f) * 4,
            22 | 23 if h >> 9 & 3 == 2 => {
                // PUSH and POP.
                let load = h >> 11 & 1 != 0;
                let list = h & 0xff | (h >> 8 & 1) << if load { 15 } else { 14 };
                self.many(if load { 0xe8bd } else { 0xe92d }, list, last);
            }
            23 if h >> 6 == 0xba00 >> 6 => self.r[d] = self.r[n].swap_bytes(),
            26 | 27 => {
                assert!(!in_it, "a conditional branch in an IT block");
                let c = (h >> 8 & 15) as u8;
                assert!(c < 14, "UDF or SVC at {at:x}");
                if self.cond(c) {
                    self.go(at.wrapping_add(4).wrapping_add((imm8 as u8 as i8 as u32) << 1));
                }
            }
            28 => {
                assert!(last, "a branch inside an IT block");
                self.go(at.wrapping_add(4).wrapping_add(((h << 21) as i32 >> 20) as u32));
            }
            _ => panic!("{h:04x} at {at:x}"),
        }
    }

    #[allow(clippy::too_many_lines)]
    fn wide(&mut self, at: u32, h: u32, l: u32, last: bool) {
        let n = (h & 15) as usize;
        let (t, d, m) = ((l >> 12) as usize, (l >> 8 & 15) as usize, (l & 15) as usize);
        let s = h >> 4 & 1 != 0;
        if h >> 11 == 0b11110 && l >> 15 != 0 {
            return self.branch(at, h, l, last);
        }
        let shift = l >> 10 & 0x1c | l >> 6 & 3;
        match h >> 9 {
            // LDM, STM, and LDRD, STRD.
            0b111_0100 if h >> 6 & 1 == 0 => {
                assert!(l.count_ones() > 1);
                self.many(h, l, last);
            }
            0b111_0100 => {
                assert!(h >> 7 & 3 == 3 && h >> 5 & 1 == 0, "{h:04x} at {at:x}");
                let addr = self.r[n].wrapping_add((l & 0xff) * 4);
                Self::aligned(addr);
                assert!(t < 13 && (d < 13 || d == 14));
                if s {
                    assert_ne!(t, d);
                    let v = [self.load(addr, 4), self.mem.load(addr + 4, 4)];
                    (self.r[t], self.r[d]) = (v[0], v[1]);
                } else {
                    self.mem.store(addr, 4, self.r[t]);
                    self.mem.store(addr + 4, 4, self.r[d]);
                }
            }
            0b111_0101 => {
                let how = l >> 4 & 3;
                assert!(shift != 0 || how == 0, "a shift by 32 or RRX");
                assert!(m < 13 || m == 14);
                let (b, c) = self.shifted(self.r[m], how, shift);
                self.alu(h >> 5 & 15, s, n, d, b, c);
            }
            // Immediates; bit 9 of the first halfword: plain ones.
            0b111_1000 | 0b111_1010 => {
                let i = h << 1 & 0x800 | l >> 4 & 0x700 | l & 0xff;
                let (b, c) = match i >> 8 {
                    0 => (i, self.c),
                    1 => ((i & 0xff) * 0x1_0001, self.c),
                    2 => ((i & 0xff) * 0x100_0100, self.c),
                    3 => ((i & 0xff) * 0x101_0101, self.c),
                    _ => {
                        let v = ror(i & 0x7f | 0x80, i >> 7);
                        (v, v >> 31 != 0)
                    }
                };
                self.alu(h >> 5 & 15, s, n, d, b, c);
            }
            0b111_1001 | 0b111_1011 => {
                let i = h << 1 & 0x800 | l >> 4 & 0x700 | l & 0xff;
                match h >> 4 & 31 {
                    0 => self.r[d] = self.r[n].wrapping_add(i),
                    10 => self.r[d] = self.r[n].wrapping_sub(i),
                    4 => self.r[d] = (n as u32) << 12 | i,
                    12 => self.r[d] = self.r[d] & 0xffff | ((n as u32) << 12 | i) << 16,
                    op @ (20 | 28) => {
                        let width = (l & 31) + 1;
                        assert!(shift + width <= 32);
                        let v = self.r[n] << (32 - shift - width);
                        self.r[d] = if op == 20 {
                            (v as i32 >> (32 - width)) as u32
                        } else {
                            v >> (32 - width)
                        };
                    }
                    22 => {
                        let width = (l & 31) + 1 - shift;
                        let mask = (u32::MAX >> (32 - width)) << shift;
                        self.r[d] = self.r[d] & !mask | self.r[n] << shift & mask;
                    }
                    op => panic!("plain immediate {op} at {at:x}"),
                }
            }
            0b111_1100 => {
                let size = 1 << (h >> 5 & 3);
                let (load, signed) = (s, h >> 8 & 1 != 0);
                let offset = if h >> 7 & 1 != 0 {
                    l & 0xfff
                } else if l >> 8 & 15 == 0b1100 {
                    (l & 0xff).wrapping_neg()
                } else {
                    assert_eq!(l >> 6 & 0x3f, 0, "{h:04x} {l:04x} at {at:x}");
                    self.r[m] << (l >> 4 & 3)
                };
                assert!(n != 15 && (t != 15 || size == 4 && last));
                let addr = self.r[n].wrapping_add(offset);
                if n == 14 {
                    // The data behind a BL are code's.
                    assert!(load && size > 1 && t != 15);
                    self.cycles += 1;
                    let v = u32::from(self.mem.fetch(addr & !1));
                    self.r[t] = match (signed, size) {
                        (true, _) => v as i16 as u32,
                        (_, 2) => v,
                        _ => v | u32::from(self.mem.fetch((addr & !1) + 2)) << 16,
                    };
                    assert!(addr % 2 == 0, "{addr:x}");
                    return;
                }
                self.move_mem(load, signed, size, t, addr);
            }
            0b111_1101 => self.registers(at, h, l),
            _ => panic!("{h:04x} {l:04x} at {at:x}"),
        }
    }

    fn registers(&mut self, at: u32, h: u32, l: u32) {
        let n = (h & 15) as usize;
        let (a, d, m) = ((l >> 12) as usize, (l >> 8 & 15) as usize, (l & 15) as usize);
        let (x, y) = (self.r[n], self.r[m]);
        match h >> 4 & 31 {
            op @ 0..=7 if l & 0xf0 == 0 => {
                let (r, c) = self.shifted(x, op >> 1, y & 0xff);
                self.r[d] = r;
                if op & 1 != 0 {
                    self.nz(r);
                    self.c = c;
                }
            }
            op @ (0 | 1 | 4 | 5) if n == 15 && l & 0xf0 == 0x80 => {
                self.r[d] = match op {
                    0 => y as i16 as u32,
                    1 => y & 0xffff,
                    4 => y as i8 as u32,
                    _ => y & 0xff,
                };
            }
            9 if l & 0xf0 == 0x80 => self.r[d] = y.swap_bytes(),
            16 if l & 0xf0 == 0 => {
                let more = if a == 15 { 0 } else { self.r[a] };
                self.r[d] = x.wrapping_mul(y).wrapping_add(more);
            }
            16 if l & 0xf0 == 0x10 => {
                self.r[d] = self.r[a].wrapping_sub(x.wrapping_mul(y));
            }
            25 if l & 0xf0f0 == 0xf0f0 => {
                self.r[d] = (x as i32).checked_div(y as i32).unwrap_or(0) as u32;
                self.cycles += 5;
            }
            27 if l & 0xf0f0 == 0xf0f0 => {
                self.r[d] = x.checked_div(y).unwrap_or(0);
                self.cycles += 5; // 2 to 11
            }
            op @ (24 | 26 | 30) => {
                assert_ne!(a, d);
                let r = match (op, l >> 4 & 15) {
                    (24, 0) => (i64::from(x as i32) * i64::from(y as i32)) as u64,
                    (26, 0) => u64::from(x) * u64::from(y),
                    // UMAAL
                    (30, 6) => {
                        u64::from(x) * u64::from(y) + u64::from(self.r[a]) + u64::from(self.r[d])
                    }
                    _ => panic!("{h:04x} {l:04x} at {at:x}"),
                };
                (self.r[a], self.r[d]) = (r as u32, (r >> 32) as u32);
            }
            _ => panic!("{h:04x} {l:04x} at {at:x}"),
        }
    }

    fn many(&mut self, h: u32, l: u32, last: bool) {
        let n = (h & 15) as usize;
        let (load, back) = (h >> 4 & 1 != 0, h >> 5 & 1 != 0);
        let down = h >> 7 & 3 == 2;
        let size = 4 * l.count_ones();
        assert!(l >> 13 & 1 == 0 && (back || l >> n & 1 == 0));
        assert!(!back || n == 13);
        let mut at = if down { self.r[n].wrapping_sub(size) } else { self.r[n] };
        Self::aligned(at);
        if back {
            self.r[n] = if down { at } else { at + size };
        }
        for i in (0..16).filter(|i| l >> i & 1 != 0) {
            if !load {
                self.mem.store(at, 4, self.r[i]);
            } else if i == 15 {
                assert!(last);
                let to = self.load(at, 4);
                self.jump(to);
            } else {
                self.r[i] = self.load(at, 4);
            }
            at += 4;
        }
    }

    fn branch(&mut self, at: u32, h: u32, l: u32, last: bool) {
        let (s, j1, j2) = (h >> 10 & 1, l >> 13 & 1, l >> 11 & 1);
        if l >> 12 & 5 == 0 {
            // B<c>.W, or MRS and MSR in its place, or NOP.W.
            if (h, l) == (0xf3af, 0x8000) {
                return;
            }
            if h & 0xfff0 == 0xf380 {
                assert_eq!(l, 0x8800);
                let v = self.r[(h & 15) as usize];
                (self.n, self.z) = (v >> 31 != 0, v >> 30 & 1 != 0);
                (self.c, self.v) = (v >> 29 & 1 != 0, v >> 28 & 1 != 0);
                return;
            }
            if h == 0xf3ef {
                assert_eq!(l & 0xf0ff, 0x8000);
                let b = |f: bool, at: u32| u32::from(f) << at;
                self.r[(l >> 8 & 15) as usize] =
                    b(self.n, 31) | b(self.z, 30) | b(self.c, 29) | b(self.v, 28);
                return;
            }
            let c = (h >> 6 & 15) as u8;
            assert!(c < 14 && last, "{h:04x} {l:04x} at {at:x}");
            if self.cond(c) {
                let by = s << 20 | j2 << 19 | j1 << 18 | (h & 0x3f) << 12 | (l & 0x7ff) << 1;
                self.go(at.wrapping_add(4).wrapping_add(((by << 11) as i32 >> 11) as u32));
            }
            return;
        }
        assert!(last && l >> 12 & 1 != 0, "{h:04x} {l:04x} at {at:x}");
        let (i1, i2) = (!(j1 ^ s) & 1, !(j2 ^ s) & 1);
        let by = s << 24 | i1 << 23 | i2 << 22 | (h & 0x3ff) << 12 | (l & 0x7ff) << 1;
        if l >> 14 & 1 != 0 {
            self.r[14] = (at + 4) | 1;
        }
        self.go(at.wrapping_add(4).wrapping_add(((by << 7) as i32 >> 7) as u32));
    }
}

/// Where the simulated processor finds things.
pub const POOL: u32 = 0x2000_0000;
pub const JIT: u32 = 0x2008_0000;
const CPU_AT: u32 = 0x2009_0000;
const STACK: u32 = 0x200a_0000;
/// The program's memory outside of the frames is at this and above.
pub const GUEST: u32 = 0x6000_0000;

/// The memory of `run`: the frames, the thunks, the context and the parts
/// of the `Cpu` generated code may touch; the rest is the program's.
struct Whole<'a, G> {
    pool: &'a mut [crate::Page],
    /// Frames that hold code.
    code: Vec<bool>,
    thunks: Vec<u32>,
    ctx: Vec<u32>,
    cpu: Vec<u32>,
    stack: [u32; 16],
    guest: &'a mut G,
}

/// Bytes of the `Cpu`'s start that hold its registers.
const GPRS: usize = 128;

impl<G: Memory> Whole<'_, G> {
    /// The program's bytes in a frame.
    fn frame(&mut self, addr: u32, size: u32) -> Option<&mut [u8]> {
        let at = addr.wrapping_sub(POOL) as usize;
        let frame = at / crate::PAGE;
        let page = self.pool.get_mut(frame)?;
        assert!(!self.code[frame], "generated code reaches code at {addr:x}");
        Some(&mut page[at % crate::PAGE..][..size as usize])
    }

    /// The word an address is in, but for code and the program's memory.
    fn word(&mut self, addr: u32) -> &mut u32 {
        let ctx = JIT + core::mem::offset_of!(crate::Jit, ctx) as u32;
        let (part, at) = match addr {
            _ if addr.wrapping_sub(ctx) < 4 * self.ctx.len() as u32 => (&mut self.ctx, addr - ctx),
            _ if addr.wrapping_sub(CPU_AT) < size_of::<Cpu>() as u32 => {
                let at = (addr - CPU_AT) as usize;
                let gs = offset_of!(Cpu, gs_base);
                let known = at < GPRS
                    || at >= offset_of!(Cpu, xmm)
                    || (gs..gs + 8).contains(&at)
                    || at == offset_of!(Cpu, mxcsr);
                assert!(known, "generated code reaches into the Cpu at {at}");
                (&mut self.cpu, at as u32)
            }
            _ if STACK.wrapping_sub(addr) <= 64 => {
                return &mut self.stack[(16 - (STACK - addr).div_ceil(4)) as usize];
            }
            _ => panic!("generated code reaches {addr:x}"),
        };
        &mut part[at as usize / 4]
    }
}

impl<G: Memory> Memory for Whole<'_, G> {
    fn load(&mut self, addr: u32, size: u32) -> u32 {
        if addr >= GUEST {
            return self.guest.load(addr, size);
        }
        if let Some(bytes) = self.frame(addr, size) {
            return bytes.iter().rev().fold(0, |v, b| v << 8 | u32::from(*b));
        }
        let v = *self.word(addr) >> (addr % 4 * 8);
        if size == 4 { v } else { v & ((1 << (size * 8)) - 1) }
    }
    fn store(&mut self, addr: u32, size: u32, v: u32) {
        if addr >= GUEST {
            return self.guest.store(addr, size, v);
        }
        if let Some(bytes) = self.frame(addr, size) {
            return bytes.copy_from_slice(&v.to_le_bytes()[..size as usize]);
        }
        let shift = addr % 4 * 8;
        let mask = if size == 4 { u32::MAX } else { ((1 << (size * 8)) - 1) << shift };
        let word = self.word(addr);
        *word = *word & !mask | v << shift & mask;
    }
    fn fetch(&mut self, addr: u32) -> u16 {
        let thunks = JIT + crate::Jit::THUNKS as u32;
        if let Some(w) = self.thunks.get(addr.wrapping_sub(thunks) as usize / 4) {
            return (w >> (addr % 4 * 8)) as u16;
        }
        let at = addr.wrapping_sub(POOL) as usize;
        let frame = at / crate::PAGE;
        assert!(self.code.get(frame) == Some(&true), "a jump to {addr:x}");
        crate::half(&self.pool[frame], at % crate::PAGE)
    }
}

fn split(v: u64) -> [u32; 2] {
    [v as u32, (v >> 32) as u32]
}

fn join(v: &[u32]) -> u64 {
    u64::from(v[1]) << 32 | u64::from(v[0])
}

/// `Host::enter`: the cycles it took. (`Jit::reset` was given `POOL` and
/// `JIT`.)
pub fn enter(
    jit: &mut crate::Jit,
    pool: &mut [crate::Page],
    cpu: &mut Cpu,
    guest: &mut impl Memory,
) -> u64 {
    jit.ctx.set_cpu(CPU_AT);
    let entry = jit.entry();
    let mut code = std::vec![false; pool.len()];
    for i in 0..jit.count {
        code[jit.nth(i)] = true;
    }
    let mut words = std::vec![0u32; size_of::<Cpu>().div_ceil(4)];
    for (i, g) in cpu.gpr.iter().enumerate() {
        words[2 * i..2 * i + 2].copy_from_slice(&split(*g));
    }
    let gs = offset_of!(Cpu, gs_base) / 4;
    words[gs..gs + 2].copy_from_slice(&split(cpu.gs_base));
    let xmm = offset_of!(Cpu, xmm) / 4;
    for (i, x) in cpu.xmm.iter().enumerate() {
        words[xmm + 4 * i..xmm + 4 * i + 2].copy_from_slice(&split(*x as u64));
        words[xmm + 4 * i + 2..xmm + 4 * i + 4].copy_from_slice(&split((x >> 64) as u64));
    }
    let mxcsr = offset_of!(Cpu, mxcsr) / 4;
    words[mxcsr] = cpu.mxcsr;
    let mut whole = Whole {
        pool,
        code,
        thunks: jit
            .thunks()
            .chunks_exact(4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            .collect(),
        ctx: jit.ctx.words(),
        cpu: words,
        stack: [0; 16],
        guest,
    };
    let mut sim = Sim::new(&mut whole);
    sim.r[13] = STACK;
    let ctx = JIT + offset_of!(crate::Jit, ctx) as u32;
    sim.call(entry, ctx, 10_000_000);
    let cycles = sim.cycles;
    jit.ctx.set_words(&whole.ctx);
    cpu.mxcsr = whole.cpu[mxcsr];
    for (i, g) in cpu.gpr.iter_mut().enumerate() {
        *g = join(&whole.cpu[2 * i..]);
    }
    for (i, x) in cpu.xmm.iter_mut().enumerate() {
        let at = xmm + 4 * i;
        *x = u128::from(join(&whole.cpu[at + 2..])) << 64 | u128::from(join(&whole.cpu[at..]));
    }
    cycles
}

impl crate::Context {
    /// This as the words in memory.
    fn words(&self) -> Vec<u32> {
        let mut to = std::vec![0; size_of::<Self>() / 4];
        self.clone().each(|at, v| to[at / 4] = *v);
        to
    }

    fn set_words(&mut self, from: &[u32]) {
        self.each(|at, v| *v = from[at / 4]);
    }

    /// Every word with its place.
    fn each(&mut self, mut f: impl FnMut(usize, &mut u32)) {
        macro_rules! all {
            ($($field:ident)*) => {$(
                let at = offset_of!(crate::Context, $field);
                for (i, v) in self.$field.iter_mut().enumerate() {
                    f(at + 4 * i, v);
                }
            )*};
        }
        all!(regs a b m scratch helpers);
        f(offset_of!(crate::Context, high), &mut self.high);
        for (at, list) in [
            (offset_of!(crate::Context, reads), &mut self.reads[..]),
            (offset_of!(crate::Context, writes), &mut self.writes[..]),
        ] {
            for (i, n) in list.iter_mut().enumerate() {
                f(at + 16 * i, &mut n.low);
                f(at + 16 * i + 4, &mut n.high);
                f(at + 16 * i + 8, &mut n.host);
            }
        }
        for (i, v) in self.jumps.as_flattened_mut().iter_mut().enumerate() {
            f(offset_of!(crate::Context, jumps) + 4 * i, v);
        }
        f(offset_of!(crate::Context, pc), &mut self.pc);
        f(offset_of!(crate::Context, why), &mut self.why);
        f(offset_of!(crate::Context, op), &mut self.op);
    }
}
