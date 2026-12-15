//! The `gala` command's parts without system calls, so they run under
//! `cargo test` on the host (as Task Manager's do): the table of commands,
//! its parser and help ([`commands`]), and the MCP server's protocol
//! ([`mcp`]). The program (`src/main.rs`) runs the commands.
//!
//! `no_std` with `alloc`: `gala.exe` is freestanding (`gala_heap`).

#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod commands;
pub mod mcp;
pub mod wifi;
