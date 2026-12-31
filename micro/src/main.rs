//! gala micro. On a board (`board`): the programs in its flash, one after
//! another. On a host: `gala-micro <pages> <program.exe>...` runs each
//! program with that many pages of RAM, next to the ntdll.dll that
//! `GALA_MICRO_NTDLL` names, if it is set, and with the arguments of
//! `GALA_MICRO_ARGS`. With graphics, the monitor's
//! picture is in the PNG file `GALA_MICRO_PNG` names whenever the program
//! waits, and `GALA_MICRO_KEYS` are typed one by one, as a terminal sends
//! them (`\\e` is ESC, `\\r` Enter); the program ends once it waits after
//! the last.
#![cfg_attr(target_os = "none", no_std, no_main)]
#![deny(clippy::undocumented_unsafe_blocks)]
#![cfg_attr(not(target_os = "none"), allow(clippy::disallowed_methods, clippy::disallowed_macros))]

#[cfg(target_os = "none")]
mod board;

#[cfg(not(target_os = "none"))]
#[path = "../tests/common/shot.rs"]
mod shot;

#[cfg(not(target_os = "none"))]
fn main() {
    host::main();
}

#[cfg(not(target_os = "none"))]
mod host {
    use crate::shot;
    use gala_micro::kernel::{KERNEL32, Kernel, Platform};
    use gala_micro::mem::{CodeCache, Page};
    use gala_micro::{gfx::TilePage, vt::Screen};
    use std::io::Write;
    use std::sync::atomic::AtomicU32;
    use std::time::{Duration, Instant};

    struct Host {
        start: Instant,
        screen: &'static Screen,
        tiles: shot::Tiles,
        png: Option<String>,
        keys: Vec<Vec<u8>>,
        /// How long the program waited since the last key, and the end.
        waited: u32,
        over: bool,
    }

    /// Keys as they are typed: a character, or a whole escape sequence.
    fn keys(text: &str) -> Vec<Vec<u8>> {
        let text = text.replace("\\e", "\x1b").replace("\\r", "\r");
        let mut keys: Vec<Vec<u8>> = Vec::new();
        let mut open = false;
        for b in text.bytes() {
            match keys.last_mut().filter(|_| open) {
                Some(key) => {
                    key.push(b);
                    open =
                        key.len() == 2 && b == b'[' || key.len() > 2 && !(0x40..0x7f).contains(&b);
                }
                None => {
                    keys.push(vec![b]);
                    open = b == 0x1b;
                }
            }
        }
        keys.reverse();
        keys
    }

    impl Platform for Host {
        fn now(&mut self) -> u64 {
            (self.start.elapsed().as_nanos() / 100) as u64
        }
        fn write(&mut self, bytes: &[u8]) {
            let _ = std::io::stdout().write_all(bytes);
        }
        fn idle(&mut self, until: Option<u64>) {
            let wait = until.unwrap_or(u64::MAX).saturating_sub(self.now());
            std::thread::sleep(Duration::from_nanos(wait.min(100_000) * 100));
            self.waited += 1;
            let Some(path) = &self.png else { return };
            if self.waited == 20 && self.screen.has_picture() {
                shot::png(&shot::shot(self.screen, &self.tiles.0), path);
                self.over = self.keys.is_empty();
            }
        }
        fn read(&mut self, buf: &mut [u8]) -> usize {
            if self.waited < 20 {
                return 0;
            }
            let Some(key) = self.keys.pop() else { return 0 };
            self.waited = 0;
            buf[..key.len()].copy_from_slice(&key);
            key.len()
        }
        fn stopped(&mut self) -> bool {
            self.over
        }
        fn screen(&mut self) -> Option<&'static Screen> {
            cfg!(feature = "graphics").then_some(self.screen)
        }
        fn tiles<'a>(&mut self, _: &'a mut Page) -> Option<&'a TilePage> {
            let page: &'static [AtomicU32; 1024] = self.tiles.page();
            Some(page)
        }
    }

    pub fn main() {
        let mut args = std::env::args().skip(1);
        let pages = args.next().and_then(|p| p.parse().ok()).expect("pages of RAM, then programs");
        let mut pool = vec![[0u8; gala_micro::mem::PAGE]; pages];
        let mut cache = Box::new(gala_micro::mem::CodeCache::new());
        let ntdll = std::env::var_os("GALA_MICRO_NTDLL");
        let ntdll = ntdll.map(|path| std::fs::read(path).expect("the ntdll's file"));
        let mut failed = false;
        for path in args {
            let file = std::fs::read(&path).expect("the program's file");
            let name = path.rsplit('/').next().unwrap_or(&path);
            let mut host = Host {
                start: Instant::now(),
                screen: Box::leak(Box::new(Screen::new())),
                tiles: Default::default(),
                png: std::env::var("GALA_MICRO_PNG").ok(),
                keys: keys(&std::env::var("GALA_MICRO_KEYS").unwrap_or_default()),
                waited: 0,
                over: false,
            };
            let screen = host.screen;
            // With a picture, as on the board: a monitor and its status bar.
            if host.png.is_some() {
                let mut monitor = gala_micro::vt::Vt::new(&mut host, screen);
                let mut bar = gala_micro::bar::Bar::new(&mut monitor, 520).log_apart();
                failed |= run(name, &file, &mut pool, &mut cache, ntdll.as_deref(), &mut bar);
            } else {
                failed |= run(name, &file, &mut pool, &mut cache, ntdll.as_deref(), &mut host);
            }
        }
        std::process::exit(failed.into());
    }

    /// Whether it failed.
    fn run(
        name: &str,
        file: &[u8],
        pool: &mut [Page],
        cache: &mut CodeCache,
        ntdll: Option<&[u8]>,
        platform: &mut impl Platform,
    ) -> bool {
        let args = std::env::var("GALA_MICRO_ARGS").unwrap_or_default();
        let mut kernel = Kernel::new(pool, platform).limit(300_000_000);
        kernel.code(gala_micro::jit::Code::cached(cache));
        kernel.dll(KERNEL32).args(&args);
        if let Some(ntdll) = ntdll {
            kernel.ntdll(ntdll);
        }
        kernel.run(name, file).status != 0
    }
}
