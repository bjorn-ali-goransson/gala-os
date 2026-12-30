//! gala micro on a host: `gala-micro <pages> <program.exe>...` runs each
//! program with that many pages of RAM, next to the ntdll.dll that
//! `GALA_MICRO_NTDLL` names, if it is set.
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]
use gala_micro::kernel::{Kernel, Platform};
use std::io::Write;
use std::time::{Duration, Instant};

struct Host(Instant);

impl Platform for Host {
    fn now(&mut self) -> u64 {
        (self.0.elapsed().as_nanos() / 100) as u64
    }
    fn write(&mut self, bytes: &[u8]) {
        let _ = std::io::stdout().write_all(bytes);
    }
    fn idle(&mut self, until: Option<u64>) {
        let wait = until.unwrap_or(0).saturating_sub(self.now());
        std::thread::sleep(Duration::from_nanos(wait.min(10_000_000) * 100));
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let pages = args.next().and_then(|p| p.parse().ok()).expect("pages of RAM, then programs");
    let mut pool = vec![[0u8; gala_micro::mem::PAGE]; pages];
    let ntdll = std::env::var_os("GALA_MICRO_NTDLL");
    let ntdll = ntdll.map(|path| std::fs::read(path).expect("the ntdll's file"));
    let mut failed = false;
    for path in args {
        let file = std::fs::read(&path).expect("the program's file");
        let name = path.rsplit('/').next().unwrap_or(&path);
        let mut host = Host(Instant::now());
        let mut kernel = Kernel::new(&mut pool, &mut host).limit(300_000_000);
        if let Some(ntdll) = &ntdll {
            kernel = kernel.ntdll(ntdll);
        }
        failed |= kernel.run(name, &file).status != 0;
    }
    std::process::exit(failed.into());
}
