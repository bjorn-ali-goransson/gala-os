//! The simulator's floating point: the instructions the translator
//! emits for SSE's (scalar and vector FADD/FSUB/FMUL/FDIV/FSQRT, the lane
//! compares, FCMP/FCMPE, FRINTX, FCVT, FCVTL/FCVTN, SCVTF, FCVTZS) with
//! FPCR and FPSR, from the Arm ARM's pseudocode (FPProcessNaNs, FPRound
//! with FPCR.FZ, FPUnpack's input flushing, FPCompare, FPToFixed,
//! FPRoundInt, FPConvertNaN).
//!
//! Only the FPCR the translator runs with is modelled: DN and AH clear
//! (anything else is outside the subset). An exact result is IEEE's,
//! one rounding of the exact value in FPCR's mode, which `x64emu::fp`
//! computes (its MXCSR all masked, DAZ and FTZ clear); everything Arm
//! decides apart from that is here: which NaN comes out, the default
//! NaN, FZ's flushing of a denormal source (IDC) and of a result tiny
//! before rounding (UFC, no IXC), the flags.

use x64emu::fp::{self, Env, Fmt};

pub const IOC: u64 = 1 << 0;
pub const DZC: u64 = 1 << 1;
pub const OFC: u64 = 1 << 2;
pub const UFC: u64 = 1 << 3;
pub const IXC: u64 = 1 << 4;
pub const IDC: u64 = 1 << 7;
pub const QC: u64 = 1 << 27;
pub const FZ: u64 = 1 << 24;
const DN: u64 = 1 << 25;
const AH: u64 = 1 << 1;
const FIZ: u64 = 1 << 0;

/// The FPCR forms modelled: FZ and RMode only.
pub fn supported(fpcr: u64) -> bool {
    fpcr & (DN | AH | FIZ) == 0
}

/// A format's facts (binary32 in a u64's low bits).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct F {
    pub fmt: Fmt,
    e: u32,
    m: u32,
}

pub const S: F = F { fmt: fp::S, e: 8, m: 23 };
pub const D: F = F { fmt: fp::D, e: 11, m: 52 };

impl F {
    fn sign_bit(self) -> u64 {
        1 << (self.e + self.m)
    }
    fn efield(self, v: u64) -> u64 {
        (v >> self.m) & ((1 << self.e) - 1)
    }
    fn frac(self, v: u64) -> u64 {
        v & ((1 << self.m) - 1)
    }
    fn quiet(self) -> u64 {
        1 << (self.m - 1)
    }
    pub fn is_nan(self, v: u64) -> bool {
        self.efield(v) == (1 << self.e) - 1 && self.frac(v) != 0
    }
    fn is_snan(self, v: u64) -> bool {
        self.is_nan(v) && v & self.quiet() == 0
    }
    fn is_inf(self, v: u64) -> bool {
        self.efield(v) == (1 << self.e) - 1 && self.frac(v) == 0
    }
    fn is_zero(self, v: u64) -> bool {
        v & !self.sign_bit() == 0
    }
    fn is_denormal(self, v: u64) -> bool {
        self.efield(v) == 0 && self.frac(v) != 0
    }
    /// Arm's default NaN (DN, or an invalid operation): positive, the
    /// quiet bit only.
    fn default_nan(self) -> u64 {
        (((1 << self.e) - 1) << self.m) | self.quiet()
    }
    fn mask(self) -> u64 {
        if self.e == 8 { 0xffff_ffff } else { u64::MAX }
    }
}

/// FPCR's rounding as MXCSR's RC (RN, RP, RM, RZ are x86's 0, 2, 1, 3).
fn mxcsr(fpcr: u64) -> u32 {
    let rc = match (fpcr >> 22) & 3 {
        0 => 0,
        1 => 2,
        2 => 1,
        _ => 3,
    };
    0x1f80 | rc << 13
}

/// A machine: FPCR in, FPSR's cumulative bits out.
pub struct Fpu<'a> {
    pub fpcr: u64,
    pub fpsr: &'a mut u64,
}

impl Fpu<'_> {
    /// FPUnpack's flushing: a denormal source is a zero of its sign with
    /// FZ (IDC).
    fn input(&mut self, f: F, v: u64) -> u64 {
        if self.fpcr & FZ != 0 && f.is_denormal(v) {
            *self.fpsr |= IDC;
            return v & f.sign_bit();
        }
        v
    }

    /// FPProcessNaNs (DN clear): an SNaN first (IOC, made quiet), then
    /// a QNaN, the first operand before the second.
    fn nans(&mut self, f: F, ops: &[u64]) -> Option<u64> {
        if let Some(&s) = ops.iter().find(|&&v| f.is_snan(v)) {
            *self.fpsr |= IOC;
            return Some(s | f.quiet());
        }
        ops.iter().copied().find(|&v| f.is_nan(v))
    }

    /// One rounding of an operation's exact value: `op` run under the
    /// rounding mode (and toward zero, for FZ's tininess before
    /// rounding); its flags as Arm's.
    fn rounded(&mut self, f: F, op: impl Fn(&mut Env) -> u64) -> u64 {
        let mut env = Env::new(mxcsr(self.fpcr));
        let r = op(&mut env);
        if env.flags & fp::IE != 0 {
            *self.fpsr |= IOC;
            return f.default_nan();
        }
        if env.flags & fp::ZE != 0 {
            *self.fpsr |= DZC;
            return r;
        }
        if self.fpcr & FZ != 0 && !f.is_inf(r) && !f.is_nan(r) {
            // Tiny before rounding: below the smallest normal as the
            // exact value is, which truncation keeps.
            let mut rz = Env::new(0x7f80);
            let t = op(&mut rz);
            let tiny = f.is_denormal(t) || (f.is_zero(t) && rz.flags & fp::PE != 0);
            if tiny {
                *self.fpsr |= UFC;
                return t & f.sign_bit();
            }
        }
        if env.flags & fp::OE != 0 {
            *self.fpsr |= OFC;
        }
        if env.flags & fp::PE != 0 {
            *self.fpsr |= IXC;
        }
        r
    }

    /// FADD, FSUB, FMUL, FDIV.
    pub fn arith(&mut self, f: F, op: u32, a: u64, b: u64) -> u64 {
        let (a, b) = (self.input(f, a), self.input(f, b));
        if let Some(n) = self.nans(f, &[a, b]) {
            return n;
        }
        let g = f.fmt;
        self.rounded(f, |env| match op {
            0 => env.mul(g, a, b),
            1 => env.div(g, a, b),
            2 => env.add(g, a, b, false),
            _ => env.add(g, a, b, true),
        })
    }

    pub fn sqrt(&mut self, f: F, a: u64) -> u64 {
        let a = self.input(f, a);
        if let Some(n) = self.nans(f, &[a]) {
            return n;
        }
        let g = f.fmt;
        self.rounded(f, |env| env.sqrt(g, a))
    }

    /// FPCompare: None when unordered; IOC for an SNaN, or for any NaN
    /// when `signaling`.
    pub fn compare(
        &mut self,
        f: F,
        a: u64,
        b: u64,
        signaling: bool,
    ) -> Option<core::cmp::Ordering> {
        let (a, b) = (self.input(f, a), self.input(f, b));
        if f.is_nan(a) || f.is_nan(b) {
            if signaling || f.is_snan(a) || f.is_snan(b) {
                *self.fpsr |= IOC;
            }
            return None;
        }
        let key = |v: u64| {
            if f.is_zero(v) {
                0i128
            } else if v & f.sign_bit() != 0 {
                -i128::from(v & !f.sign_bit())
            } else {
                i128::from(v)
            }
        };
        Some(key(a).cmp(&key(b)))
    }

    /// FRINTX: to an integral value in FPCR's mode, IXC if inexact.
    pub fn frintx(&mut self, f: F, a: u64) -> u64 {
        let a = self.input(f, a);
        if let Some(n) = self.nans(f, &[a]) {
            return n;
        }
        if f.is_inf(a) || f.is_zero(a) || f.efield(a) >= u64::from((1 << (f.e - 1)) - 1 + f.m) {
            return a;
        }
        let mut env = Env::new(mxcsr(self.fpcr));
        let i = env.float_to_int(f.fmt, a, 64, false) as i64;
        if env.flags & fp::PE != 0 {
            *self.fpsr |= IXC;
        }
        let mut exact = Env::new(0x1f80);
        exact.int_to_float(f.fmt, i) | (a & f.sign_bit())
    }

    /// FCVTZS to `bits` (32 or 64): saturated with IOC.
    pub fn fcvtzs(&mut self, f: F, a: u64, bits: u32) -> u64 {
        let a = self.input(f, a);
        if f.is_nan(a) {
            *self.fpsr |= IOC;
            return 0;
        }
        let mut env = Env::new(0x7f80);
        let r = env.float_to_int(f.fmt, a, bits, true);
        let m = if bits == 64 { u64::MAX } else { 0xffff_ffff };
        if env.flags & fp::IE != 0 {
            *self.fpsr |= IOC;
            let max = m >> 1;
            return if a & f.sign_bit() != 0 { (max + 1) & m } else { max };
        }
        if env.flags & fp::PE != 0 {
            *self.fpsr |= IXC;
        }
        r & m
    }

    /// SCVTF from a signed integer.
    pub fn scvtf(&mut self, f: F, v: i64) -> u64 {
        let g = f.fmt;
        self.rounded(f, |env| env.int_to_float(g, v))
    }

    /// FCVT between the formats (FPConvertNaN for a NaN: its sign and
    /// the top of its payload).
    pub fn convert(&mut self, from: F, to: F, a: u64) -> u64 {
        let a = self.input(from, a);
        if from.is_nan(a) {
            if from.is_snan(a) {
                *self.fpsr |= IOC;
            }
            let sign = u64::from(a & from.sign_bit() != 0);
            let payload = if to.m > from.m {
                from.frac(a) << (to.m - from.m)
            } else {
                from.frac(a) >> (from.m - to.m)
            };
            return (sign << (to.e + to.m)) | (((1 << to.e) - 1) << to.m) | payload | to.quiet();
        }
        let (g, h) = (from.fmt, to.fmt);
        self.rounded(to, |env| env.convert(g, h, a))
    }
}

/// Lane `k` of a vector in format `f`.
pub fn lane(v: u128, f: F, k: u32) -> u64 {
    let bits = if f.e == 8 { 32 } else { 64 };
    ((v >> (k * bits)) as u64) & f.mask()
}

pub fn with_lane(v: u128, f: F, k: u32, x: u64) -> u128 {
    let bits = if f.e == 8 { 32 } else { 64 };
    let m = u128::from(f.mask()) << (k * bits);
    (v & !m) | (u128::from(x & f.mask()) << (k * bits))
}

pub fn lanes(f: F) -> u32 {
    if f.e == 8 { 4 } else { 2 }
}
