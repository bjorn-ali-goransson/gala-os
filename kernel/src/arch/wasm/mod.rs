//! WebAssembly (the browser's platform, ROADMAP WA; docs/GALA_WEB.md):
//! the architecture interface for a build with no processor of its own to
//! drive. The kernel's machine paths (boot, paging, the scheduler, the
//! drivers) compile here and never run: the `web` platform
//! (kernel/src/web) is what the NT layer runs on, through `nt::platform`,
//! as gala-um's is. What they would call ends in `unported`, which never
//! returns.
//!
//! The guest is x86-64 (`guest_x64`): the register frames are x86-64's
//! (`arch::x64_frames`), so the NT layer's x86-64 ABI is the one built
//! here, and the user-mode interpreter (ROADMAP WA milestone 2) fills
//! them.

pub mod backtrace;
pub mod bootphase;
pub mod context;
pub mod cpu;
pub mod debugcon;
pub mod handover;
pub mod hotpatch;
pub mod interrupts;
pub mod msi;
pub mod paging;
pub mod pci_config;
pub mod percpu;
pub mod port;
pub mod ps2;
pub mod qemu;
pub mod serial;
pub mod smp;
pub mod syscall;
pub mod timer;
pub mod xstate;

/// What the machine paths would do here: stops with a panic that says so.
#[track_caller]
fn unported(what: &str) -> ! {
    panic!("wasm: {what} has no WebAssembly counterpart")
}

/// The boot CPU's own state (exception level, per-CPU block).
pub fn init_boot_cpu() {
    unported("init_boot_cpu")
}

/// The boot CPU's exception vectors, system calls and FP/SIMD state.
pub fn init_boot_traps() {
    unported("init_boot_traps")
}

pub const NAME: &str = "wasm32";

/// No hardware random instruction for programs (the guest's RDRAND).
pub const USER_HW_RANDOM: bool = false;

/// The guest's machine: x86-64 programs (`guest_x64`).
pub fn runs_machine(machine: u16) -> bool {
    machine == 0x8664
}
