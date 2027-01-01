//! The RP2350's double-precision coprocessor (coprocessor 4; datasheet
//! 3.6.2, "Double-precision Coprocessor"): scalar arithmetic for generated
//! code (`x64thumb::double_by`), a tenth of what it takes in integers.
//!
//! It rounds to nearest, takes a denormal for zero and has no flags;
//! `x64emu::double::by` gives it none of the cases where that shows. What
//! it is in the middle of is its own state, which nobody saves: no
//! interrupt handler may use it, and each processor has its own.
//!
//! The sequences are the pico-sdk's `hardware/dcp_canned.inc.S`, its macros
//! written out (each line's instruction is named as in `dcp_instr.inc.S`;
//! THIRD_PARTY.md).

// SPDX-License-Identifier: BSD-3-Clause
//
// Copyright (c) 2020 Raspberry Pi (Trading) Ltd.
//
// Redistribution and use in source and binary forms, with or without modification, are permitted provided that the
// following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following
//    disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following
//    disclaimer in the documentation and/or other materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its contributors may be used to endorse or promote products
//    derived from this software without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES,
// INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
// DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
// SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
// WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
// THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

use super::super::{read, write};
use core::arch::asm;
use core::fmt::Write;
use x64emu::double::{ADD, DIV, MUL, SQRT, SUB};
use x64thumb::{Double, Jit, double_by};

/// The build is for any ARMv8-M; this Cortex-M33 has the instructions for
/// signal processing (SMMULR and the like), too. For one `asm!` alone.
macro_rules! CPU {
    () => {
        ".cpu cortex-m33"
    };
}

const CPACR: usize = 0xe000_ed88;

/// Lets this processor use it.
pub fn start() {
    write(CPACR, read(CPACR) | 3 << 8);
    // SAFETY: the barriers let the write take effect; then a comparison is
    // read for nobody, which leaves the coprocessor idle.
    unsafe {
        asm!("dsb", "isb", "mrc p4, #0, {r}, c0, c0, #1", r = out(reg) _, options(nomem, nostack));
    }
}

/// Whether `f` gives what `x64emu` does, bit by bit, for a few numbers.
fn agrees(op: u32, f: Double) -> bool {
    /// To nearest, all masked, PE raised: what `double_by` asks for.
    const MXCSR: u32 = 0x1fa0;
    let mut v = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        v ^= v << 13;
        v ^= v >> 7;
        v ^= v << 17;
        // Exponents near each other, both signs (a root has one).
        let sign = if op == SQRT { 0 } else { v & 1 << 63 };
        v & 0x003f_ffff_ffff_ffff | 0x3fc0 << 48 | sign
    };
    (0..32).all(|_| {
        let (a, b) = (next(), next());
        let expected = x64emu::double::run(op, a, b, MXCSR).map(|r| r.0);
        let r = f(a, b, MXCSR);
        if expected != Some(r) {
            log!("board: double coprocessor: {op} of {a:x} and {b:x} is {r:x}; left to Rust");
        }
        expected == Some(r)
    })
}

/// Generated code's operations are its from now on, but for one that is
/// not as it should be.
pub fn install(jit: &mut Jit) {
    let all: [(u32, Double); 5] =
        [(ADD, plus), (SUB, minus), (MUL, times), (DIV, over), (SQRT, root)];
    for (op, f) in all {
        if agrees(op, f) {
            jit.set_double(op, f);
        }
    }
}

extern "C" fn plus(a: u64, b: u64, mxcsr: u32) -> u64 {
    double_by::<ADD>(a, b, mxcsr, add)
}
extern "C" fn minus(a: u64, b: u64, mxcsr: u32) -> u64 {
    double_by::<SUB>(a, b, mxcsr, sub)
}
extern "C" fn times(a: u64, b: u64, mxcsr: u32) -> u64 {
    double_by::<MUL>(a, b, mxcsr, mul)
}
extern "C" fn over(a: u64, b: u64, mxcsr: u32) -> u64 {
    double_by::<DIV>(a, b, mxcsr, div)
}
extern "C" fn root(a: u64, b: u64, mxcsr: u32) -> u64 {
    double_by::<SQRT>(a, b, mxcsr, sqrt)
}

/// `a + b`.
#[inline(always)]
fn add(a: u64, b: u64) -> u64 {
    let (rl, rh): (u32, u32);
    // SAFETY: these change registers named here and the coprocessor's own
    // state, which each sequence starts anew.
    unsafe {
        asm!(
            "mcrr p4, #1, {al}, {ah}, c0", // WXUP
            "mcrr p4, #1, {bl}, {bh}, c1", // WYUP
            "cdp p4, #0, c0, c0, c1, #0", // ADD0
            "cdp p4, #1, c0, c0, c1, #0", // ADD1
            "cdp p4, #8, c0, c0, c0, #1", // NRDD
            "mrrc p4, #1, {al}, {ah}, c0", // RDDA
            al = inout(reg) a as u32 => rl,
            ah = inout(reg) (a >> 32) as u32 => rh,
            bl = in(reg) b as u32,
            bh = in(reg) (b >> 32) as u32,
            options(nomem, nostack),
        );
    }
    u64::from(rh) << 32 | u64::from(rl)
}

/// `a - b`.
#[inline(always)]
fn sub(a: u64, b: u64) -> u64 {
    let (rl, rh): (u32, u32);
    // SAFETY: these change registers named here and the coprocessor's own
    // state, which each sequence starts anew.
    unsafe {
        asm!(
            "mcrr p4, #1, {al}, {ah}, c0", // WXUP
            "mcrr p4, #1, {bl}, {bh}, c1", // WYUP
            "cdp p4, #0, c0, c0, c1, #0", // ADD0
            "cdp p4, #1, c0, c0, c1, #1", // SUB1
            "cdp p4, #8, c0, c0, c0, #1", // NRDD
            "mrrc p4, #3, {al}, {ah}, c0", // RDDS
            al = inout(reg) a as u32 => rl,
            ah = inout(reg) (a >> 32) as u32 => rh,
            bl = in(reg) b as u32,
            bh = in(reg) (b >> 32) as u32,
            options(nomem, nostack),
        );
    }
    u64::from(rh) << 32 | u64::from(rl)
}

/// `a * b`.
#[inline(always)]
fn mul(a: u64, b: u64) -> u64 {
    let (rl, rh): (u32, u32);
    // SAFETY: these change registers named here and the coprocessor's own
    // state, which each sequence starts anew.
    unsafe {
        asm!(
            "mcrr p4, #1, {al}, {ah}, c0", // WXUP
            "mcrr p4, #1, {bl}, {bh}, c1", // WYUP
            "mrrc p4, #0, {al}, {ah}, c4", // RXMS
            "mrrc p4, #0, {bl}, {bh}, c5", // RYMS
            "umull {t}, {u}, {al}, {bl}",
            "movs {v}, #0",
            "umlal {u}, {v}, {al}, {bh}",
            "umlal {u}, {v}, {ah}, {bl}",
            "mcrr p4, #2, {t}, {u}, c0", // WXMS
            "movs {t}, #0",
            "umlal {v}, {t}, {ah}, {bh}",
            "mcrr p4, #3, {v}, {t}, c0", // WXMO
            "cdp p4, #8, c0, c0, c0, #1", // NRDD
            "mrrc p4, #5, {al}, {ah}, c0", // RDDM
            al = inout(reg) a as u32 => rl,
            ah = inout(reg) (a >> 32) as u32 => rh,
            bl = inout(reg) b as u32 => _,
            bh = inout(reg) (b >> 32) as u32 => _,
            t = out(reg) _,
            u = out(reg) _,
            v = out(reg) _,
            options(nomem, nostack),
        );
    }
    u64::from(rh) << 32 | u64::from(rl)
}

/// `a / b`, correctly rounded.
#[inline(always)]
fn div(a: u64, b: u64) -> u64 {
    let (rl, rh): (u32, u32);
    // SAFETY: these change registers named here and the coprocessor's own
    // state, which each sequence starts anew.
    unsafe {
        asm!(
            CPU!(),
            "mcrr p4, #1, {al}, {ah}, c0", // WXUP
            "mcrr p4, #1, {bl}, {bh}, c1", // WYUP
            "mrrc p4, #2, {al}, {ah}, c1", // RYMR
            "umull {ah}, {bl}, {al}, {ah}",
            "mvn {bl}, {bl}, lsl #2",
            "smmlar {al}, {bl}, {al}, {al}",
            "smmulr {bl}, {bl}, {bl}",
            "smmlar {al}, {bl}, {al}, {al}",
            "sub {t}, {al}, {al}, lsr #31",
            "mrrc p4, #0, {bl}, {bh}, c4", // RXMS
            "smmulr {ah}, {t}, {bh}",
            "mrrc p4, #1, {bl}, {bh}, c5", // RYMS
            "umull {bl}, {al}, {ah}, {bl}",
            "mla {al}, {ah}, {bh}, {al}",
            "mrrc p4, #4, {bl}, {bh}, c4", // RXMS
            "sub {al}, {bl}, {al}",
            "smmulr {bl}, {al}, {t}",
            "mov {bh}, {ah}, lsr #4",
            "adds {al}, {bl}, {ah}, lsl #28",
            "adc {ah}, {bh}, {bl}, asr #31",
            "orr {al}, {al}, {ah}, lsr #21",
            "bic {al}, {al}, {ah}, lsr #22",
            "bic {al}, {al}, #7",
            "mrrc p4, #7, {bl}, {bh}, c5", // RYMS
            "umull {bh}, {t}, {al}, {bl}",
            "mrrc p4, #7, {bl}, {bh}, c5", // RYMS
            "mla {t}, {al}, {bh}, {t}",
            "mla {t}, {ah}, {bl}, {t}",
            "mrrc p4, #0, {bl}, {bh}, c4", // RXMS
            "sub {t}, {t}, {bl}, lsl #18",
            "orr {al}, {al}, {t}, lsr #29",
            "sub {al}, {al}, #1",
            "mcrr p4, #4, {al}, {ah}, c0", // WXDD
            "cdp p4, #8, c0, c0, c0, #1", // NRDD
            "mrrc p4, #7, {al}, {ah}, c0", // RDDD
            al = inout(reg) a as u32 => rl,
            ah = inout(reg) (a >> 32) as u32 => rh,
            bl = inout(reg) b as u32 => _,
            bh = inout(reg) (b >> 32) as u32 => _,
            t = out(reg) _,
            options(nomem, nostack),
        );
    }
    u64::from(rh) << 32 | u64::from(rl)
}

/// The root of `b`, correctly rounded; `a` is not looked at.
#[inline(always)]
fn sqrt(_: u64, b: u64) -> u64 {
    let (rl, rh): (u32, u32);
    // SAFETY: these change registers named here and the coprocessor's own
    // state, which each sequence starts anew.
    unsafe {
        asm!(
            CPU!(),
            "mcrr p4, #1, {bl}, {bh}, c0", // WXUP
            "cdp p4, #2, c0, c0, c1, #0", // SQR0
            "mrrc p4, #4, {t}, {u}, c1", // RXMQ
            "umull {al}, {ah}, {t}, {t}",
            "umull {al}, {ah}, {ah}, {u}",
            "mov {ah}, {ah}, lsl #3",
            "sub {ah}, {ah}, #2147483648",
            "smmlsr {t}, {t}, {ah}, {t}",
            "umull {al}, {ah}, {t}, {t}",
            "umull {al}, {ah}, {ah}, {u}",
            "movs {al}, {al}, lsr #28",
            "adc {ah}, {al}, {ah}, lsl #4",
            "smmulr {al}, {ah}, {t}",
            "sub {t}, {t}, {al}, asr #1",
            "umull {al}, {ah}, {t}, {u}",
            "mov {ah}, {ah}, lsr #1",
            "umull {u}, {al}, {ah}, {ah}",
            "mrrc p4, #6, {al}, {v}, c4", // RXMS
            "sub {u}, {al}, {u}",
            "smmulr {u}, {u}, {t}",
            "add {ah}, {ah}, {u}, asr #28",
            "mov {u}, {u}, lsl #4",
            "bic {u}, {u}, #255",
            "orr {u}, {u}, #128",
            "umull {v}, {t}, {u}, {u}",
            "mul {v}, {ah}, {ah}",
            "umlal {t}, {v}, {ah}, {u}",
            "umlal {t}, {v}, {ah}, {u}",
            "sub {v}, {v}, {al}",
            "orr {u}, {u}, {v}, lsr #24",
            "sub {u}, {u}, #11",
            "mcrr p4, #5, {u}, {ah}, c0", // WXDQ
            "cdp p4, #8, c0, c0, c0, #1", // NRDD
            "mrrc p4, #9, {bl}, {bh}, c0", // RDDQ
            al = out(reg) _,
            ah = out(reg) _,
            bl = inout(reg) b as u32 => rl,
            bh = inout(reg) (b >> 32) as u32 => rh,
            t = out(reg) _,
            u = out(reg) _,
            v = out(reg) _,
            options(nomem, nostack),
        );
    }
    u64::from(rh) << 32 | u64::from(rl)
}
