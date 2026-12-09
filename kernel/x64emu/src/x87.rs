//! The x87 unit (SDM Vol. 1 ch. 8, Vol. 2 "FADD"... "FYL2XP1"): the
//! register stack as FXSAVE keeps it (eight 80-bit registers in physical
//! order, TOP in the status word, the abridged tag word), every D8-DF
//! instruction, the exceptions in the status word and #MF.
//!
//! Exceptions: each instruction collects IE (SF for a stack fault, C1
//! telling overflow from underflow), DE, ZE, OE, UE and PE in `fp80::Env`.
//! A masked one takes its default response (the indefinite, an infinity,
//! a denormal...); for an unmasked one the instruction does what the SDM's
//! "Exception Conditions" say (IE, DE, ZE: no result and the stack as it
//! was; OE and UE: a register result with its exponent adjusted, no store
//! to memory; PE: the result) and sets ES and B. The next waiting x87
//! instruction (all but FNINIT, FNCLEX, FNSTCW, FNSTSW, FNSTENV and
//! FNSAVE) or WAIT then raises #MF before it runs (SDM Vol. 1 8.6).
//!
//! Atomicity as elsewhere: an instruction reads its memory operand, works
//! on a copy of the unit, stores, and only then changes the processor.

use crate::cpu::{Bus, Cpu, MF, X87};
use crate::decode::{Insn, MAX_LEN};
use crate::exec::{R, Step, ea, fault, load, pf, set_reg, store, ud};
use crate::fp80::{B, C0, C1, C2, C3, Class, DE, ES, EXC, Env, Ext, IE, SF, ZE};

impl X87 {
    pub(crate) fn top(&self) -> usize {
        usize::from((self.fsw >> 11) & 7)
    }

    fn set_top(&mut self, t: usize) {
        self.fsw = (self.fsw & !0x3800) | ((t as u16 & 7) << 11);
    }

    fn phys(&self, i: usize) -> usize {
        (self.top() + i) & 7
    }

    pub(crate) fn empty(&self, i: usize) -> bool {
        self.ftw & (1 << self.phys(i)) == 0
    }

    pub(crate) fn st(&self, i: usize) -> Ext {
        Ext::from_bytes(&self.regs[self.phys(i)])
    }

    pub(crate) fn set(&mut self, i: usize, v: Ext) {
        let p = self.phys(i);
        self.regs[p] = v.to_bytes();
        self.ftw |= 1 << p;
    }

    pub(crate) fn push(&mut self, v: Ext) {
        self.set_top(self.top() + 7);
        self.set(0, v);
    }

    pub(crate) fn pop(&mut self) {
        let p = self.phys(0);
        self.ftw &= !(1 << p);
        self.set_top(self.top() + 1);
    }

    /// The full tag of physical register `p` (FSTENV, FSAVE): valid,
    /// zero, special or empty.
    fn tag(&self, p: usize) -> u16 {
        if self.ftw & (1 << p) == 0 {
            return 3;
        }
        match Ext::from_bytes(&self.regs[p]).class() {
            Class::Zero => 1,
            Class::Normal => 0,
            _ => 2,
        }
    }

    /// Whether an exception is pending (ES): the next waiting instruction
    /// raises #MF.
    pub(crate) fn pending(&self) -> bool {
        self.fsw & ES != 0
    }

    /// ES and B from the flags and the masks (after FLDCW, FLDENV...).
    fn summarize(&mut self) {
        if self.fsw & !self.fcw & EXC != 0 {
            self.fsw |= ES | B;
        } else {
            self.fsw &= !(ES | B);
        }
    }
}

/// An instruction's outcome on the unit's copy: its flags into the status
/// word, C1 from the rounding (or the stack fault), the condition codes
/// it sets.
fn finish(x: &mut X87, env: &Env, cc: Option<u16>) {
    x.fsw |= env.flags & (EXC | SF);
    if !env.keep_c1 || env.flags & SF != 0 {
        x.fsw = (x.fsw & !C1) | if env.up { C1 } else { 0 };
    }
    if let Some(cc) = cc {
        x.fsw = (x.fsw & !(C0 | C1 | C2 | C3)) | cc;
    }
    if x.fsw & !x.fcw & EXC != 0 {
        x.fsw |= ES | B;
    }
}

/// An unmasked IE, DE or ZE: the instruction leaves its destination and
/// the stack as they were.
pub(crate) fn blocked(env: &Env) -> bool {
    env.unmasked() & (IE | DE | ZE) != 0
}

/// A stack underflow (an empty source): IE and SF, C1 clear.
pub(crate) fn underflow(env: &mut Env) {
    env.flags |= IE | SF;
    env.up = false;
}

/// A stack overflow (a push onto a register in use): IE and SF, C1 set.
pub(crate) fn overflow(env: &mut Env) {
    env.flags |= IE | SF;
    env.up = true;
}

/// The x87 constants (FLDL2T...), 128 bits of each: exponent of the
/// leading bit and the significand (rounded to 64 bits by RC).
const CONSTS: [(i32, u128); 5] = [
    (1, 0xd49a_784b_cd1b_8afe_492b_f6ff_4daf_db4c), // log2(10)
    (0, 0xb8aa_3b29_5c17_f0bb_be87_fed0_691d_3e88), // log2(e)
    (1, 0xc90f_daa2_2168_c234_c4c6_628b_80dc_1cd1), // pi
    (-2, 0x9a20_9a84_fbcf_f798_8f89_59ac_0b7c_9178), // log10(2)
    (-1, 0xb172_17f7_d1cf_79ab_c9e3_b398_03f2_f6af), // ln(2)
];

/// A memory operand's format.
#[derive(Clone, Copy, PartialEq, Eq)]
enum MemFmt {
    F32,
    F64,
    I16,
    I32,
}

/// D8-DF, and WAIT's check (`wait`).
pub(crate) fn exec<B: Bus>(
    c: &mut Cpu,
    bus: &mut B,
    i: &Insn,
    next: u64,
    code: &[u8; MAX_LEN],
) -> R<Step> {
    let unimpl = || Err(crate::exec::unimplemented(code, i.len));
    let mem = i.mem.is_some();
    let ext = i.ext();
    let sti = usize::from(i.modrm & 7);
    // The instructions that do not wait.
    match (i.op, mem, ext, i.modrm) {
        // FNSTCW m16.
        (0xd9, true, 7, _) => {
            store(bus, ea(c, i, next), 2, u64::from(c.x87.fcw))?;
            return Ok(Step::Next);
        }
        // FNSTENV.
        (0xd9, true, 6, _) => {
            let mut img = [0u8; 28];
            let n = env_image(c, i, &mut img);
            bus.store(ea(c, i, next), &img[..n]).map_err(pf)?;
            c.x87.fcw |= EXC;
            c.x87.summarize();
            return Ok(Step::Next);
        }
        // FNSAVE.
        (0xdd, true, 6, _) => {
            let mut img = [0u8; 108];
            let n = env_image(c, i, &mut img);
            for k in 0..8 {
                img[n + 10 * k..n + 10 * k + 10].copy_from_slice(&c.x87.st(k).to_bytes());
            }
            bus.store(ea(c, i, next), &img[..n + 80]).map_err(pf)?;
            init(&mut c.x87);
            return Ok(Step::Next);
        }
        // FNSTSW m16.
        (0xdd, true, 7, _) => {
            store(bus, ea(c, i, next), 2, u64::from(c.x87.fsw))?;
            return Ok(Step::Next);
        }
        // FNSTSW AX.
        (0xdf, false, _, 0xe0) => {
            set_reg(c, 0, 2, u64::from(c.x87.fsw), true);
            return Ok(Step::Next);
        }
        // FNCLEX.
        (0xdb, false, _, 0xe2) => {
            c.x87.fsw &= 0x7f00;
            return Ok(Step::Next);
        }
        // FNINIT.
        (0xdb, false, _, 0xe3) => {
            init(&mut c.x87);
            return Ok(Step::Next);
        }
        _ => {}
    }
    if c.x87.pending() {
        return Err(fault(MF, 0));
    }
    let a = ea(c, i, next);
    let mut x = c.x87;
    let mut env = Env::new(x.fcw);
    // Bookkeeping of the last instruction (FOP, FIP, FDP), as FXSAVE
    // and FSTENV show it.
    let control = matches!((i.op, mem, ext), (0xd9, true, 4 | 5) | (0xdd, true, 4));
    if !control {
        x.fop = (u16::from(i.op & 7) << 8) | u16::from(i.modrm);
        x.fip = c.rip;
        if mem {
            x.fdp = a;
        }
    }
    let mut cc = None;
    match (i.op, mem) {
        // ---- arithmetic with a memory operand -------------------------
        (0xd8 | 0xda | 0xdc | 0xde, true) => {
            let f = match i.op {
                0xd8 => MemFmt::F32,
                0xdc => MemFmt::F64,
                0xda => MemFmt::I32,
                _ => MemFmt::I16,
            };
            let src = load_mem(bus, &mut env, a, f)?;
            match ext {
                2 | 3 => {
                    cc = compare(&mut x, &mut env, 0, Some(src), true, ext == 3);
                }
                _ => arith(&mut x, &mut env, ext, 0, None, Some(src), false),
            }
        }
        // ---- arithmetic between registers -----------------------------
        (0xd8, false) => match ext {
            2 | 3 => cc = compare(&mut x, &mut env, sti, None, true, ext == 3),
            _ => arith(&mut x, &mut env, ext, 0, Some(sti), None, false),
        },
        (0xdc, false) => match ext {
            2 | 3 => cc = compare(&mut x, &mut env, sti, None, true, ext == 3),
            // ST(i) = ST(i) op ST(0): /4 is FSUBR, /5 FSUB, /6 FDIVR, /7 FDIV.
            _ => arith(&mut x, &mut env, ext_rev(ext), sti, Some(0), None, false),
        },
        (0xde, false) => match (ext, sti) {
            (3, 1) => cc = compare_pp(&mut x, &mut env, true),
            (2 | 3, _) => cc = compare(&mut x, &mut env, sti, None, true, true),
            _ => arith(&mut x, &mut env, ext_rev(ext), sti, Some(0), None, true),
        },
        // ---- D9 ---------------------------------------------------------
        (0xd9, true) => match ext {
            0 => {
                let v = load(bus, a, 4)?;
                push(&mut x, &mut env, |_, e| Some(e.bin_in(v, false)));
            }
            2 | 3 => store_float(bus, &mut x, &mut env, a, false, ext == 3)?,
            4 => {
                let mut img = [0u8; 28];
                let n = env_size(i);
                bus.load(a, &mut img[..n]).map_err(pf)?;
                load_env(&mut x, &img, n == 14);
                c.x87 = x;
                return Ok(Step::Next);
            }
            5 => {
                x.fcw = load(bus, a, 2)? as u16;
                x.summarize();
                c.x87 = x;
                return Ok(Step::Next);
            }
            _ => return Err(ud()),
        },
        (0xd9, false) => match i.modrm {
            0xc0..=0xc7 => {
                // An empty source is an underflow before any overflow.
                if x.empty(sti) {
                    underflow(&mut env);
                    if env.masked(IE) {
                        x.push(Ext::INDEFINITE);
                    }
                } else {
                    push(&mut x, &mut env, |x, _| Some(x.st(sti)));
                }
            }
            0xc8..=0xcf => fxch(&mut x, &mut env, sti),
            // FNOP: not even C1 changes.
            0xd0 => {
                c.x87 = x;
                return Ok(Step::Next);
            }
            0xd8..=0xdf => fst_reg(&mut x, &mut env, sti, true),
            0xe0 | 0xe1 => {
                let v = match st0(&mut x, &mut env) {
                    Some(v) if i.modrm == 0xe0 => v.negate(),
                    Some(v) => v.abs(),
                    None => Ext::INDEFINITE,
                };
                if !blocked(&env) {
                    x.set(0, v);
                }
            }
            0xe4 => cc = ftst(&mut x, &mut env),
            0xe5 => cc = Some(fxam(&x)),
            0xe8..=0xee => {
                let m = i.modrm;
                // Rounded by RC, with no exception and C1 clear.
                push(&mut x, &mut env, |x, _| {
                    Some(match m {
                        0xe8 => Ext::ONE,
                        0xee => Ext::zero(false),
                        m => {
                            let (e, s) = CONSTS[usize::from(m - 0xe9)];
                            Env::new(x.fcw).round_ext(false, e - 127, s, true, 64)
                        }
                    })
                });
            }
            0xf4 => fxtract(&mut x, &mut env),
            0xf5 | 0xf8 => cc = fprem(&mut x, &mut env, i.modrm == 0xf5),
            0xf6 => {
                x.set_top(x.top() + 7);
            }
            0xf7 => {
                x.set_top(x.top() + 1);
            }
            0xfa => unary(&mut x, &mut env, |e, v| e.sqrt(v, e.pc())),
            0xfc => unary(&mut x, &mut env, |e, v| e.rndint(v)),
            0xfd => fscale(&mut x, &mut env),
            0xf0 | 0xf1 | 0xf2 | 0xf3 | 0xf9 | 0xfb | 0xfe | 0xff => {
                match crate::fp80t::exec(&mut x, &mut env, i.modrm) {
                    // C2: the argument's range; C1 the rounding; C0, C3
                    // kept.
                    Some(Some(c2)) => {
                        cc = Some((x.fsw & (C0 | C3)) | c2 | if env.up { C1 } else { 0 });
                    }
                    Some(None) => {}
                    None => return unimpl(),
                }
            }
            _ => return Err(ud()),
        },
        // ---- DA, DB: FCMOVcc, FUCOMPP, FCOMI, integer loads and stores ---
        (0xda, false) => match i.modrm {
            0xc0..=0xdf => fcmov(c, &mut x, &mut env, ext, false, sti),
            0xe9 => cc = compare_pp(&mut x, &mut env, false),
            _ => return Err(ud()),
        },
        (0xdb, true) => match ext {
            0 => {
                let v = load(bus, a, 4)? as u32 as i32;
                push(&mut x, &mut env, |_, e| Some(e.int_in(i64::from(v))));
            }
            1..=3 => store_int(bus, &mut x, &mut env, a, 32, ext)?,
            5 => {
                let mut b = [0u8; 10];
                bus.load(a, &mut b).map_err(pf)?;
                push(&mut x, &mut env, |_, _| Some(Ext::from_bytes(&b)));
            }
            7 => {
                let v = st0(&mut x, &mut env).unwrap_or(Ext::INDEFINITE);
                if !blocked(&env) {
                    bus.store(a, &v.to_bytes()).map_err(pf)?;
                    x.pop();
                }
            }
            _ => return Err(ud()),
        },
        (0xdb, false) => match i.modrm {
            0xc0..=0xdf => fcmov(c, &mut x, &mut env, ext, true, sti),
            // FENI, FDISI, FSETPM: the 8087's and 287's, no-ops since.
            0xe0 | 0xe1 | 0xe4 => {}
            0xe8..=0xef => fcomi(c, &mut x, &mut env, sti, false, false),
            0xf0..=0xf7 => fcomi(c, &mut x, &mut env, sti, true, false),
            _ => return Err(ud()),
        },
        // ---- DD -------------------------------------------------------------
        (0xdd, true) => match ext {
            0 => {
                let v = load(bus, a, 8)?;
                push(&mut x, &mut env, |_, e| Some(e.bin_in(v, true)));
            }
            1 => store_int(bus, &mut x, &mut env, a, 64, 1)?,
            2 | 3 => store_float(bus, &mut x, &mut env, a, true, ext == 3)?,
            4 => {
                let mut img = [0u8; 108];
                let n = env_size(i);
                bus.load(a, &mut img[..n + 80]).map_err(pf)?;
                load_env(&mut x, &img, n == 14);
                for k in 0..8 {
                    let mut r = [0u8; 10];
                    r.copy_from_slice(&img[n + 10 * k..n + 10 * k + 10]);
                    let p = x.phys(k);
                    x.regs[p] = r;
                }
                c.x87 = x;
                return Ok(Step::Next);
            }
            _ => return Err(ud()),
        },
        (0xdd, false) => match ext {
            0 => {
                let p = x.phys(sti);
                x.ftw &= !(1 << p);
            }
            1 => fxch(&mut x, &mut env, sti),
            2 | 3 => fst_reg(&mut x, &mut env, sti, ext == 3),
            4 | 5 => cc = compare(&mut x, &mut env, sti, None, false, ext == 5),
            _ => return Err(ud()),
        },
        // ---- DF -------------------------------------------------------------
        (0xdf, true) => match ext {
            0 => {
                let v = load(bus, a, 2)? as u16 as i16;
                push(&mut x, &mut env, |_, e| Some(e.int_in(i64::from(v))));
            }
            1..=3 => store_int(bus, &mut x, &mut env, a, 16, ext)?,
            4 => {
                let mut b = [0u8; 10];
                bus.load(a, &mut b).map_err(pf)?;
                push(&mut x, &mut env, |_, e| Some(e.bcd_in(&b)));
            }
            5 => {
                let v = load(bus, a, 8)? as i64;
                push(&mut x, &mut env, |_, e| Some(e.int_in(v)));
            }
            6 => {
                let v = st0(&mut x, &mut env);
                let out = match v {
                    Some(v) => env.bcd_out(v),
                    None => env
                        .bcd_out(Ext::INDEFINITE)
                        .map(|_| [0, 0, 0, 0, 0, 0, 0, 0xc0, 0xff, 0xff]),
                };
                if let Some(b) = out
                    && !blocked(&env)
                {
                    bus.store(a, &b).map_err(pf)?;
                    x.pop();
                }
            }
            7 => store_int(bus, &mut x, &mut env, a, 64, 3)?,
            _ => return Err(ud()),
        },
        (0xdf, false) => match ext {
            // FFREEP.
            0 => {
                let p = x.phys(sti);
                x.ftw &= !(1 << p);
                x.pop();
            }
            1 => fxch(&mut x, &mut env, sti),
            2 | 3 => fst_reg(&mut x, &mut env, sti, true),
            5 => fcomi(c, &mut x, &mut env, sti, false, true),
            6 => fcomi(c, &mut x, &mut env, sti, true, true),
            _ => return Err(ud()),
        },
        _ => return unimpl(),
    }
    finish(&mut x, &env, cc);
    c.x87 = x;
    Ok(Step::Next)
}

/// WAIT/FWAIT: #MF if an unmasked exception is pending.
pub(crate) fn wait(c: &Cpu) -> R<()> {
    if c.x87.pending() { Err(fault(MF, 0)) } else { Ok(()) }
}

/// FNINIT's state; the registers keep their contents.
fn init(x: &mut X87) {
    x.fcw = 0x37f;
    x.fsw = 0;
    x.ftw = 0;
    x.fop = 0;
    x.fip = 0;
    x.fdp = 0;
}

/// The DC and DE register forms' operation in D8's numbering (their
/// subtractions and divisions are the other way round).
fn ext_rev(ext: u8) -> u8 {
    if ext >= 4 { ext ^ 1 } else { ext }
}

fn load_mem<B: Bus>(bus: &mut B, env: &mut Env, a: u64, f: MemFmt) -> R<Ext> {
    Ok(match f {
        MemFmt::F32 => {
            let v = load(bus, a, 4)?;
            env.bin_operand_in(v, false)
        }
        MemFmt::F64 => {
            let v = load(bus, a, 8)?;
            env.bin_operand_in(v, true)
        }
        MemFmt::I32 => env.int_in(i64::from(load(bus, a, 4)? as u32 as i32)),
        MemFmt::I16 => env.int_in(i64::from(load(bus, a, 2)? as u16 as i16)),
    })
}

/// ST(0), or None after a stack underflow (an empty register).
fn st0(x: &mut X87, env: &mut Env) -> Option<Ext> {
    if x.empty(0) {
        underflow(env);
        None
    } else {
        Some(x.st(0))
    }
}

/// A push of what `v` makes (None: a value lost to a stack underflow,
/// the indefinite when masked). A stack overflow comes first: the value
/// is not made (no exception of its own), the indefinite pushed.
fn push(x: &mut X87, env: &mut Env, v: impl FnOnce(&mut X87, &mut Env) -> Option<Ext>) {
    if !x.empty(7) {
        overflow(env);
        if env.masked(IE) {
            x.push(Ext::INDEFINITE);
        }
        return;
    }
    let v = v(x, env);
    // A load's unmasked DE does not stop it (the processor's behaviour).
    if env.unmasked() & IE != 0 {
        return;
    }
    x.push(v.unwrap_or(Ext::INDEFINITE));
}

/// `dst = dst op src` (D8's numbering: 0 add, 1 mul, 4 sub, 5 subr, 6
/// div, 7 divr), the source a register or a value; `pop` afterwards.
fn arith(
    x: &mut X87,
    env: &mut Env,
    op: u8,
    dst: usize,
    src_reg: Option<usize>,
    src_val: Option<Ext>,
    pop: bool,
) {
    let a = if x.empty(dst) { None } else { Some(x.st(dst)) };
    let b = match src_reg {
        Some(r) if x.empty(r) => None,
        Some(r) => Some(x.st(r)),
        None => src_val,
    };
    let r = match (a, b) {
        (Some(a), Some(b)) => {
            let p = env.pc();
            match op {
                0 => env.add(a, b, false, p),
                1 => env.mul(a, b, p),
                4 => env.add(a, b, true, p),
                5 => env.add(b, a, true, p),
                6 => env.div(a, b, p),
                _ => env.div(b, a, p),
            }
        }
        _ => {
            underflow(env);
            Ext::INDEFINITE
        }
    };
    if blocked(env) {
        return;
    }
    x.set(dst, r);
    if pop {
        x.pop();
    }
}

/// ST(0) = f(ST(0)).
fn unary(x: &mut X87, env: &mut Env, f: impl FnOnce(&mut Env, Ext) -> Ext) {
    let r = match st0(x, env) {
        Some(v) => f(env, v),
        None => Ext::INDEFINITE,
    };
    if !blocked(env) {
        x.set(0, r);
    }
}

/// FST/FSTP ST(i): the register as it is (no conversion, no exception).
fn fst_reg(x: &mut X87, env: &mut Env, i: usize, pop: bool) {
    let v = st0(x, env).unwrap_or(Ext::INDEFINITE);
    if blocked(env) {
        return;
    }
    x.set(i, v);
    if pop {
        x.pop();
    }
}

fn fxch(x: &mut X87, env: &mut Env, i: usize) {
    let (e0, ei) = (x.empty(0), x.empty(i));
    if e0 || ei {
        underflow(env);
        if blocked(env) {
            return;
        }
    }
    let a = if e0 { Ext::INDEFINITE } else { x.st(0) };
    let b = if ei { Ext::INDEFINITE } else { x.st(i) };
    x.set(0, b);
    x.set(i, a);
}

/// FST/FSTP m32/m64.
fn store_float<B: Bus>(
    bus: &mut B,
    x: &mut X87,
    env: &mut Env,
    a: u64,
    double: bool,
    pop: bool,
) -> R<()> {
    let v = st0(x, env);
    let bits = match v {
        Some(v) => env.bin_out(v, double),
        None if env.masked(IE) => Some(if double { 0xfff8_0000_0000_0000 } else { 0xffc0_0000 }),
        None => None,
    };
    let Some(bits) = bits else { return Ok(()) };
    if blocked(env) {
        return Ok(());
    }
    store(bus, a, if double { 8 } else { 4 }, bits)?;
    if pop {
        x.pop();
    }
    Ok(())
}

/// FISTTP (/1), FIST (/2), FISTP (/3) to an integer of `bits`.
fn store_int<B: Bus>(bus: &mut B, x: &mut X87, env: &mut Env, a: u64, bits: u32, ext: u8) -> R<()> {
    let v = st0(x, env).unwrap_or(Ext::INDEFINITE);
    let Some(r) = env.int_out(v, bits, ext == 1) else { return Ok(()) };
    if blocked(env) {
        return Ok(());
    }
    store(bus, a, (bits / 8) as u8, r)?;
    if ext != 2 {
        x.pop();
    }
    Ok(())
}

/// The condition codes of a comparison (C3, C2, C0; C1 clear).
fn compare_cc(o: Option<core::cmp::Ordering>) -> u16 {
    use core::cmp::Ordering::*;
    match o {
        None => C3 | C2 | C0,
        Some(Greater) => 0,
        Some(Less) => C0,
        Some(Equal) => C3,
    }
}

/// FCOM/FUCOM ST(0) with ST(i) or a value; `pop` once.
fn compare(
    x: &mut X87,
    env: &mut Env,
    i: usize,
    val: Option<Ext>,
    signaling: bool,
    pop: bool,
) -> Option<u16> {
    let a = if x.empty(0) { None } else { Some(x.st(0)) };
    let b = match val {
        Some(v) => Some(v),
        None if x.empty(i) => None,
        None => Some(x.st(i)),
    };
    let o = match (a, b) {
        (Some(a), Some(b)) => env.compare(a, b, signaling),
        _ => {
            underflow(env);
            None
        }
    };
    // The condition codes even for an unmasked exception (the
    // processor's behaviour); the pop only without one.
    if pop && !blocked(env) {
        x.pop();
    }
    Some(compare_cc(o))
}

/// FCOMPP, FUCOMPP: ST(0) with ST(1), popped twice.
fn compare_pp(x: &mut X87, env: &mut Env, signaling: bool) -> Option<u16> {
    let cc = compare(x, env, 1, None, signaling, true)?;
    if !blocked(env) {
        x.pop();
    }
    Some(cc)
}

/// FCOMI/FUCOMI (`pop`: FCOMIP/FUCOMIP): ZF, PF and CF; OF, SF, AF clear.
fn fcomi(c: &mut Cpu, x: &mut X87, env: &mut Env, i: usize, signaling: bool, pop: bool) {
    use crate::flags::{CF, PF, STATUS, ZF};
    env.keep_c1 = true;
    let a = if x.empty(0) { None } else { Some(x.st(0)) };
    let b = if x.empty(i) { None } else { Some(x.st(i)) };
    let o = match (a, b) {
        (Some(a), Some(b)) => env.compare(a, b, signaling),
        _ => {
            underflow(env);
            None
        }
    };
    // The flags even for an unmasked exception (the processor's
    // behaviour); the pop only without one.
    let cc = compare_cc(o);
    let f = (if cc & C3 != 0 { ZF } else { 0 })
        | (if cc & C2 != 0 { PF } else { 0 })
        | (if cc & C0 != 0 { CF } else { 0 });
    c.flags.put_status(STATUS, f);
    if pop && !blocked(env) {
        x.pop();
    }
}

/// FCMOVcc (`not`: DB's, the negated conditions): B, E, BE, U. An empty
/// operand is an underflow whatever the condition (ST(0) the indefinite);
/// C1 is otherwise kept.
fn fcmov(c: &Cpu, x: &mut X87, env: &mut Env, ext: u8, not: bool, i: usize) {
    env.keep_c1 = true;
    let cond = match ext & 3 {
        0 => c.flags.cond(0x2),
        1 => c.flags.cond(0x4),
        2 => c.flags.cond(0x6),
        _ => c.flags.cond(0xa),
    } != not;
    if x.empty(i) || x.empty(0) {
        underflow(env);
        if !blocked(env) {
            x.set(0, Ext::INDEFINITE);
        }
        return;
    }
    if cond {
        let v = x.st(i);
        x.set(0, v);
    }
}

fn ftst(x: &mut X87, env: &mut Env) -> Option<u16> {
    let o = match st0(x, env) {
        Some(a) => env.compare(a, Ext::zero(false), true),
        None => None,
    };
    Some(compare_cc(o))
}

/// FXAM: the class of ST(0) in C3, C2, C0, its sign in C1.
fn fxam(x: &X87) -> u16 {
    let v = x.st(0);
    let sign = if v.sign() { C1 } else { 0 };
    if x.empty(0) {
        return C3 | C0 | sign;
    }
    sign | match v.class() {
        Class::Unsupported => 0,
        Class::QNan | Class::SNan => C0,
        Class::Normal => C2,
        Class::Inf => C2 | C0,
        Class::Zero => C3,
        Class::Denormal => C3 | C2,
    }
}

fn fxtract(x: &mut X87, env: &mut Env) {
    let Some(v) = st0(x, env) else {
        if env.masked(IE) {
            x.set(0, Ext::INDEFINITE);
            x.push(Ext::INDEFINITE);
        }
        return;
    };
    if !x.empty(7) {
        overflow(env);
        if env.masked(IE) {
            x.set(0, Ext::INDEFINITE);
            x.push(Ext::INDEFINITE);
        }
        return;
    }
    let (e, s) = env.extract(v);
    if blocked(env) {
        return;
    }
    x.set(0, e);
    x.push(s);
}

/// FPREM/FPREM1. Where no remainder is worked out (a stack underflow, a
/// NaN, an invalid operand) C2 and C1 are cleared and C0 and C3 kept.
fn fprem(x: &mut X87, env: &mut Env, nearest: bool) -> Option<u16> {
    let kept = x.fsw & (C0 | C3);
    let (a, b) = match (st0(x, env), if x.empty(1) { None } else { Some(x.st(1)) }) {
        (Some(a), Some(b)) => (a, b),
        _ => {
            underflow(env);
            if !blocked(env) {
                x.set(0, Ext::INDEFINITE);
            }
            return Some(kept);
        }
    };
    let (r, cc) = env.prem(a, b, nearest);
    if blocked(env) {
        return Some(kept);
    }
    x.set(0, r);
    Some(cc.unwrap_or(kept))
}

fn fscale(x: &mut X87, env: &mut Env) {
    let r = match (st0(x, env), if x.empty(1) { None } else { Some(x.st(1)) }) {
        (Some(a), Some(b)) => env.scale(a, b),
        _ => {
            underflow(env);
            Ext::INDEFINITE
        }
    };
    if !blocked(env) {
        x.set(0, r);
    }
}

/// The environment's size: 28 bytes (32-bit operand size) or 14 (16).
fn env_size(i: &Insn) -> usize {
    if i.pfx & crate::decode::OPSIZE != 0 { 14 } else { 28 }
}

/// FSTENV's image (protected mode's format) into `img`; its size.
fn env_image(c: &Cpu, i: &Insn, img: &mut [u8]) -> usize {
    let x = &c.x87;
    let mut ftw = 0u16;
    for p in 0..8 {
        ftw |= x.tag(p) << (2 * p);
    }
    let n = env_size(i);
    if n == 14 {
        let w = [x.fcw, x.fsw, ftw, x.fip as u16, 0, x.fdp as u16, 0];
        for (k, v) in w.iter().enumerate() {
            img[2 * k..2 * k + 2].copy_from_slice(&v.to_le_bytes());
        }
    } else {
        let d = [
            0xffff_0000 | u32::from(x.fcw),
            0xffff_0000 | u32::from(x.fsw),
            0xffff_0000 | u32::from(ftw),
            x.fip as u32,
            u32::from(x.fop & 0x7ff) << 16,
            x.fdp as u32,
            0xffff_0000,
        ];
        for (k, v) in d.iter().enumerate() {
            img[4 * k..4 * k + 4].copy_from_slice(&v.to_le_bytes());
        }
    }
    n
}

/// FLDENV (and FRSTOR's environment): the control and status words and
/// the tags (empty or not).
fn load_env(x: &mut X87, img: &[u8], small: bool) {
    let w = |k: usize| u16::from_le_bytes([img[k], img[k + 1]]);
    let (fcw, fsw, ftw) = if small { (w(0), w(2), w(4)) } else { (w(0), w(4), w(8)) };
    x.fcw = fcw;
    x.fsw = fsw;
    x.ftw = 0;
    for p in 0..8 {
        if (ftw >> (2 * p)) & 3 != 3 {
            x.ftw |= 1 << p;
        }
    }
    if small {
        x.fip = u64::from(w(6));
        x.fdp = u64::from(w(10));
    } else {
        let d = |k: usize| u32::from_le_bytes([img[k], img[k + 1], img[k + 2], img[k + 3]]);
        x.fip = u64::from(d(12));
        x.fop = ((d(16) >> 16) & 0x7ff) as u16;
        x.fdp = u64::from(d(20));
    }
    x.summarize();
}
