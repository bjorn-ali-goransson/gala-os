//! The architecture layer: everything that depends on the processor
//! architecture lives here, behind one interface that each architecture
//! implements in its own module (x86_64, the one gala runs on; aarch64, a
//! stub that only compiles, so that `cargo check --target
//! aarch64-unknown-none-softfloat` fails on any x86 assumption outside this
//! directory). ARCHITECTURE.md "The architecture seam" lists what an
//! architecture provides.
//!
//! The modules here are shared by the architectures: types in
//! architecture-neutral terms (`trap`) and drivers that need `unsafe` but
//! no particular processor (`pci` over the architecture's `pci_config`,
//! `virtio`, and `dma` and `mmio`, which give the drivers outside `arch`
//! device memory and registers without `unsafe` of their own).

/// Program code read for the x86-64 interpreter's fetch: whole aligned
/// words, so another thread's patch of an instruction is seen whole.
#[cfg(any(test, all(guest_x64, host_std), emulates_x64))]
pub mod code_fetch;
pub mod dma;
/// PCI Express's ECAM window, the architectures' `pci_config` over it.
#[cfg(not(target_arch = "wasm32"))]
pub mod ecam;
/// UEFI's runtime services (the firmware's variables), on the
/// architectures booted by UEFI.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub mod efi;
/// The firmware's own memory and port accesses, for the AML interpreter.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub mod firmware_io;
pub mod mmio;
/// MSI-X tables of the PCI functions a driver owns.
pub mod msix;
pub mod pci;
/// User address spaces in software (gala-um, the browser).
#[cfg(any(test, host_std))]
pub mod soft_space;
pub mod trap;
/// The kernel's user address spaces over the architecture's page tables
/// (none in WebAssembly: its platform's are `soft_space`'s).
#[cfg(not(target_arch = "wasm32"))]
pub mod user_space;
pub mod virtio;
/// x86-64's register frames, shared by the x86-64 kernel, the
/// WebAssembly build (whose guest is x86-64: `guest_x64`) and the aarch64
/// kernel's x64 processes (`emulates_x64`).
pub mod x64_frames;
/// The x86-64 interpreter's platform side (gala-um's `--interp`, the
/// browser, the aarch64 kernel's x64 processes): program code run by
/// `x64emu` over the process's address space.
#[cfg(any(all(guest_x64, host_std), emulates_x64))]
pub mod x64_interp;

#[cfg(target_arch = "x86_64")]
mod x86_64;
#[cfg(target_arch = "x86_64")]
pub use self::x86_64::*;

#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "aarch64")]
pub use self::aarch64::*;

#[cfg(target_arch = "wasm32")]
mod wasm;
#[cfg(target_arch = "wasm32")]
pub use self::wasm::*;
