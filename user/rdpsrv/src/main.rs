//! rdpsrv.exe: gala's RDP server (module `service`).

#![cfg_attr(windows, no_std)]
#![cfg_attr(windows, no_main)]

#[cfg(windows)]
extern crate alloc;

// The process heap as Rust's allocator.
#[cfg(windows)]
use gala_heap as _;

#[cfg(windows)]
mod service;

#[cfg(windows)]
#[unsafe(no_mangle)]
pub extern "C" fn mainCRTStartup() -> ! {
    let code = service::run();
    // SAFETY: ends the process.
    unsafe { service::exit(code) }
}

#[cfg(windows)]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    match info.location() {
        Some(at) => service::write_log(format_args!(
            "rdpsrv: internal error (a panic) at {}:{}: {}",
            at.file(),
            at.line(),
            info.message()
        )),
        None => {
            service::write_log(format_args!("rdpsrv: internal error (a panic): {}", info.message()))
        }
    }
    // SAFETY: ends the process.
    unsafe { service::exit(0xc000_0409) }
}

#[cfg(not(windows))]
fn main() {
    eprintln!(
        "rdpsrv.exe runs on gala (or Windows); the protocol's tests are `cargo test -p rdpsrv`"
    );
}
