//! Extended processor state (XSAVE; ARCHITECTURE "x87/SSE/AVX state").
//!
//! Which state components gala enables (XCR0: x87, SSE, AVX and, where
//! the CPU has them, the three AVX-512 components, as Windows 11 does),
//! their layout (the standard, non-compacted XSAVE format: the offsets
//! are architectural and checked against CPUID leaf 0xD), the user state
//! as a value (`XState`) and per thread (`XArea`, what a context switch
//! saves into), and saving and loading the current CPU's state.
//!
//! The kernel itself is soft-float: it never uses x87/SSE/AVX registers,
//! so in a trap or system call they still hold the user's state.

use core::alloc::Layout;
use core::arch::asm;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering};

use super::cpu;

use crate::arch::x64_frames::xstate::mxcsr_mask;
pub use crate::arch::x64_frames::xstate::{
    AVX, AVX512, COMPONENTS, HEADER_SIZE, HI16_ZMM, LEGACY, LEGACY_SIZE, MAX_SIZE, OPMASK, SSE,
    SUPPORTED, X87, XState, ZMM_HI256, size_of,
};

/// How a context switch saves state (read by `gala_context_switch`).
pub mod mode {
    /// No XSAVE: FXSAVE/FXRSTOR (x87 and SSE only).
    pub const FXSAVE: u8 = 0;
    pub const XSAVE: u8 = 1;
    /// XSAVEOPT (skips components in their initial state or unmodified
    /// since the XRSTOR from the same area).
    pub const XSAVEOPT: u8 = 2;
}

/// The save mode (`mode::*`), set once by the boot CPU.
#[unsafe(no_mangle)]
pub static GALA_XSAVE_MODE: AtomicU8 = AtomicU8::new(mode::FXSAVE);
/// The enabled components (XCR0); LEGACY without XSAVE. 0: not chosen yet.
static ENABLED: AtomicU64 = AtomicU64::new(0);
/// The MXCSR bits the CPU supports (FXSAVE's MXCSR_MASK).
static MXCSR_BITS: AtomicU32 = AtomicU32::new(0xffbf);

/// The components enabled (XCR0; x87 and SSE where there is no XSAVE).
pub fn enabled() -> u64 {
    match ENABLED.load(Ordering::Relaxed) {
        0 => LEGACY,
        m => m,
    }
}

/// Whether XSAVE is in use (CR4.OSXSAVE set).
pub fn uses_xsave() -> bool {
    GALA_XSAVE_MODE.load(Ordering::Relaxed) != mode::FXSAVE
}

/// The size of the enabled state (what CPUID.0xD.0:EBX reports for XCR0).
pub fn size() -> usize {
    size_of(enabled())
}

/// The components gala enables on this CPU: SUPPORTED ∩ what CPUID offers,
/// AVX-512 only whole and with AVX, each at its architectural offset.
fn choose() -> (u64, u8) {
    if cpu::cpuid(1, 0).ecx & (1 << 26) == 0 {
        return (LEGACY, mode::FXSAVE);
    }
    let leaf = cpu::cpuid(0xd, 0);
    if leaf.eax & 3 != 3 {
        return (LEGACY, mode::FXSAVE);
    }
    let mask = usable(u64::from(leaf.eax) | u64::from(leaf.edx) << 32);
    let optimized = cpu::cpuid(0xd, 1).eax & 1 != 0;
    (mask, if optimized { mode::XSAVEOPT } else { mode::XSAVE })
}

/// Of the components in `offered` (what CPUID offers, or a host's XCR0),
/// those gala can use: SUPPORTED ones at their architectural offsets
/// (CPUID leaf 0xD), AVX-512 only whole and with AVX. x87 and SSE always.
pub fn usable(offered: u64) -> u64 {
    let mut mask = (offered & SUPPORTED) | LEGACY;
    for (i, &(offset, len)) in COMPONENTS.iter().enumerate().skip(2) {
        if mask & (1 << i) == 0 {
            continue;
        }
        let sub = cpu::cpuid(0xd, i as u32);
        if sub.ebx as usize != offset || sub.eax as usize != len {
            mask &= !(1 << i);
        }
    }
    if mask & AVX == 0 || mask & AVX512 != AVX512 {
        mask &= !AVX512;
    }
    mask
}

/// Enables the extended state on this CPU (every CPU, in its own setup
/// path, after a kernel handover too): CR4.OSXSAVE and XCR0. The first
/// call (the boot CPU) chooses the components.
pub fn enable_here() {
    if ENABLED.load(Ordering::Acquire) == 0 {
        MXCSR_BITS.store(mxcsr_mask(&save_legacy_only()), Ordering::Relaxed);
        let (mask, how) = choose();
        GALA_XSAVE_MODE.store(how, Ordering::Relaxed);
        ENABLED.store(mask, Ordering::Release);
    }
    if !uses_xsave() {
        return;
    }
    let mask = enabled();
    // SAFETY: CPUID reports XSAVE, so CR4.OSXSAVE exists; XCR0 gets
    // components CPUID offers, x87 and SSE included, AVX-512 only whole
    // and with AVX (the architectural rules for XSETBV).
    unsafe {
        let cr4 = cpu::read_cr4() | (1 << 18);
        asm!("mov cr4, {}", in(reg) cr4, options(nostack, preserves_flags));
        asm!("xsetbv", in("ecx") 0, in("eax") mask as u32, in("edx") (mask >> 32) as u32,
             options(nomem, nostack, preserves_flags));
    }
    // Start from the initial state, and from an XRSTOR of a buffer that
    // is no thread's area (XSAVEOPT's "unmodified since the XRSTOR from
    // this address" must not match an area from before, a handover's).
    restore(&XState::initial());
}

/// The current CPU's user state (the kernel never uses these registers,
/// so in a trap or system call they hold the user's), with the bytes of
/// components in their initial state filled in (`normalize`).
pub fn save() -> XState {
    let mut state = XState::initial();
    let p = state.0.as_mut_ptr();
    if uses_xsave() {
        state.set_bv(0);
        // SAFETY: the buffer is 64-byte aligned and MAX_SIZE >= the size
        // of every enabled component (`choose`); EDX:EAX = all ones asks
        // for every enabled component.
        unsafe { asm!("xsave64 [{}]", in(reg) p, in("eax") -1, in("edx") -1, options(nostack)) };
    } else {
        // SAFETY: FXSAVE writes 512 bytes to a 16-byte aligned buffer.
        unsafe { asm!("fxsave64 [{}]", in(reg) p, options(nostack)) };
    }
    state.normalize(enabled());
    state
}

/// Loads `state` into this CPU's registers (as user code may have filled
/// it in: `sanitize`d first, since XRSTOR and FXRSTOR fault on reserved
/// bits).
pub fn restore(state: &XState) {
    let mut s = state.clone();
    // x87 and SSE always loaded from the bytes (MXCSR with them).
    s.normalize(LEGACY);
    s.set_bv(s.bv() | LEGACY);
    s.sanitize(enabled(), MXCSR_BITS.load(Ordering::Relaxed));
    let p = s.0.as_ptr();
    if uses_xsave() {
        // SAFETY: a 64-byte aligned standard-format area whose header has
        // only enabled components and zero reserved bytes, and whose MXCSR
        // has only supported bits.
        unsafe {
            asm!("xrstor64 [{}]", in(reg) p, in("eax") -1, in("edx") -1, options(nostack, readonly))
        };
    } else {
        // SAFETY: FXRSTOR reads 512 bytes from a 16-byte aligned buffer
        // whose MXCSR has only supported bits.
        unsafe { asm!("fxrstor64 [{}]", in(reg) p, options(nostack, readonly)) };
    }
}

/// FXSAVE alone (for MXCSR_MASK).
fn save_legacy_only() -> XState {
    let mut state = XState::initial();
    // SAFETY: FXSAVE writes 512 bytes to a 64-byte aligned buffer.
    unsafe { asm!("fxsave64 [{}]", in(reg) state.0.as_mut_ptr(), options(nostack)) };
    state
}

/// Sets MXCSR of the current state (reserved bits cleared).
pub fn set_mxcsr(value: u32) {
    let mut state = save();
    state.set_mxcsr(value);
    restore(&state);
}

/// A thread's save area for context switches: `size()` bytes, 64-byte
/// aligned, on the heap (allocated fallibly). `gala_context_switch`
/// saves into it and loads from it; `load` reads it as an `XState`.
#[repr(transparent)]
pub struct XArea(NonNull<u8>);

// SAFETY: the area is plain bytes owned by its thread's context; the
// scheduler serializes access (only the switch writes it, and `load` is
// only called for a thread on no CPU).
unsafe impl Send for XArea {}
// SAFETY: as above.
unsafe impl Sync for XArea {}

/// Allocation failed: no memory for a save area.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoMemory;

impl XArea {
    fn layout() -> Layout {
        // MAX_SIZE when the components are not chosen yet (before the boot
        // CPU's setup; nothing allocates areas that early).
        Layout::from_size_align(size().max(LEGACY_SIZE + HEADER_SIZE), 64)
            .unwrap_or(Layout::new::<XState>())
    }

    /// An area holding the initial state.
    pub fn new() -> Result<Self, NoMemory> {
        let layout = Self::layout();
        // SAFETY: the layout has a non-zero size.
        let p = NonNull::new(unsafe { alloc::alloc::alloc(layout) }).ok_or(NoMemory)?;
        let initial = XState::initial();
        // SAFETY: `p` is a fresh allocation of `layout.size()` bytes,
        // which is at most MAX_SIZE.
        unsafe { p.as_ptr().copy_from_nonoverlapping(initial.0.as_ptr(), layout.size()) };
        Ok(XArea(p))
    }

    /// The address `gala_context_switch` saves to and loads from.
    pub fn as_ptr(&self) -> *mut u8 {
        self.0.as_ptr()
    }

    /// The state saved in the area, readable as data (`normalize`d).
    ///
    /// # Safety
    /// Nothing may write the area meanwhile: its thread is on no CPU.
    pub unsafe fn load(&self) -> XState {
        let mut state = XState::initial();
        let len = Self::layout().size();
        // SAFETY: the area has `len` bytes; the caller excludes writers.
        unsafe { self.0.as_ptr().copy_to_nonoverlapping(state.0.as_mut_ptr(), len) };
        if !uses_xsave() {
            state.set_bv(LEGACY);
        }
        state.normalize(enabled());
        state
    }
}

impl Drop for XArea {
    fn drop(&mut self) {
        // SAFETY: allocated in `new` with this layout (the size does not
        // change once chosen, and areas are only made after that).
        unsafe { alloc::alloc::dealloc(self.0.as_ptr(), Self::layout()) };
    }
}
