//! The x86-64 instruction set as user mode sees it, with the results a
//! real x86-64 processor gives (the checks were run natively, gala-um
//! without `--interp`, which is the processor itself): what the
//! interpreter (`um --interp`, the web platform; ARCHITECTURE "The x86-64
//! interpreter") must reproduce. The SSE/SSE2 floating-point corners
//! (`sse.rs`: every MXCSR rounding mode, DAZ, FTZ, the six exception
//! flags, NaN propagation, the conversions' integer indefinite, the
//! comparisons' flags), the string instructions with DF set and cleared,
//! the status flags of a few integer operations, CMPXCHG16B and CPUID's
//! basic leaves. Prints `isa_test: ok`, or each failing check (its name,
//! what it got and what real hardware gives) and exits with the number
//! of failures.

#![no_std]
#![no_main]

#[cfg(target_arch = "x86_64")]
mod sse;
#[cfg(target_arch = "x86_64")]
mod system;

use ntrt::*;

/// Prints a failing check: `isa_test: <name>: got <got> want <want>`.
pub fn fail(name: &str, what: &str, got: u128, want: u128) {
    print("isa_test: ");
    print(name);
    print(": ");
    print(what);
    print(" got ");
    hex128(got);
    print(" want ");
    hex128(want);
    print("\r\n");
}

fn hex128(v: u128) {
    let hi = (v >> 64) as u64;
    let lo = v as u64;
    print("0x");
    if hi != 0 {
        write_file(stdout(), &hex32((hi >> 32) as u32));
        write_file(stdout(), &hex32(hi as u32));
        print("_");
    }
    write_file(stdout(), &hex32((lo >> 32) as u32));
    write_file(stdout(), &hex32(lo as u32));
}

#[cfg(target_arch = "x86_64")]
fn main() -> u32 {
    let failures = sse::run() + system::run();
    if failures == 0 {
        print("isa_test: ok\r\n");
    }
    failures
}

#[cfg(not(target_arch = "x86_64"))]
fn main() -> u32 {
    print("isa_test: x86-64 only\r\n");
    1
}

entry!(main);
