//! gala's ACPI Machine Language interpreter (ARCHITECTURE "ACPI: the
//! AML interpreter"), written from the ACPI 6.5 specification
//! (CLEAN_ROOM.md): chapter 5's namespace, 19's operators and 20's
//! encoding.
//!
//! - [`Interpreter`]: definition blocks loaded ([`Interpreter::load_table`],
//!   the DSDT then each SSDT), objects evaluated
//!   ([`Interpreter::evaluate`]), the devices initialized
//!   ([`Interpreter::initialize`]), PCI interrupt routing
//!   ([`Interpreter::pci_routing`], [`Interpreter::pci_irq`]).
//! - [`Platform`]: the operation regions' accesses and time, the
//!   kernel's own or a host test's model.
//! - [`osi`]: what gala answers as Windows 11 (_OSI, \_OS, \_REV).
//! - [`resource`]: interrupts in resource templates.
//! - [`power`]: batteries (`_BIX`/`_BIF`, `_BST`), AC adapters (`_PSR`),
//!   lids (`_LID`) and Generic Event Devices (`_CRS`, `_EVT`).
//! - [`ec`]: the embedded controller's protocol (chapter 12) over a
//!   transport, and a model of an EC's firmware to test it against.
//!
//! Invariants: nothing here panics on a table's bytes (every read is
//! bounds-checked, arithmetic wraps as AML's does); every allocation is
//! fallible; no `unsafe`; an evaluation ends within its step budget, its
//! call and nesting depths and its loop bound, with an error that names
//! where it stopped.
#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::disallowed_methods, clippy::disallowed_macros))]

extern crate alloc;

mod devices;
pub mod ec;
pub mod error;
pub mod ids;
mod interp;
mod mem;
pub mod name;
pub mod namespace;
pub mod osi;
pub mod platform;
pub mod power;
pub mod resource;
pub mod value;

#[cfg(test)]
mod tests;

pub use devices::{InitSummary, PciIrq, PciRoute, sta};
pub use error::{Error, ErrorKind};
pub use interp::{
    Interpreter, KEPT_ERRORS, Limits, LoadSummary, MAX_NOTIFICATIONS, Notification, OsiQuery, Table,
};
pub use namespace::{Namespace, NodeId, Object, ROOT};
pub use platform::{Platform, Refused};
pub use value::Value;
