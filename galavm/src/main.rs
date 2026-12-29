//! `galavm --tree <image tree> [--memory <MiB>] [--events <file>] [--phases <file>]
//! [--screen <width>x<height>] [--window] [--monitor]`: boots
//! the tree's kernel (lib.rs), on KVM on Linux and on Windows Hypervisor
//! Platform on Windows; `galavm --probe` (Windows) says whether the
//! hypervisor can run it. The kernel's serial log and galavm's own
//! `galavm:` lines go to standard output; the exit status is the guest's
//! isa-debug-exit status (`(code << 1) | 1`, as QEMU's), or 2 when the
//! machine fails (its reason on standard output and standard error).
//!
//! `--screen` gives the machine a framebuffer, a keyboard and a mouse; `--window` (Windows) shows
//! it in a window (1280x800 unless `--screen` says otherwise), and closing
//! the window ends the machine with status 0; `--monitor` takes commands
//! on standard input (`monitor.rs`).

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use galavm::input::Input;
use galavm::screen::{Mode, Screen};

const USAGE: &str = "usage: galavm --tree <image tree> [--memory <MiB>] [--events <file>] \
     [--phases <file>] [--screen <width>x<height>] [--window] [--monitor]";
const DEFAULT_SCREEN: Mode = Mode { width: 1280, height: 800 };

/// What the command line asks for besides the tree.
#[derive(Default)]
struct Options {
    events: Option<PathBuf>,
    phases: Option<PathBuf>,
    screen: Option<Mode>,
    window: bool,
    monitor: bool,
}

fn main() -> ExitCode {
    let mut tree = None;
    let mut memory_mib: u64 = 2048;
    let mut o = Options::default();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--tree" => tree = args.next().map(PathBuf::from),
            "--memory" => match args.next().and_then(|m| m.parse().ok()) {
                Some(m) => memory_mib = m,
                None => return usage(),
            },
            "--events" => o.events = args.next().map(PathBuf::from),
            "--phases" => o.phases = args.next().map(PathBuf::from),
            "--screen" => match args.next().as_deref().map(Mode::parse) {
                Some(Ok(mode)) => o.screen = Some(mode),
                Some(Err(e)) => {
                    eprintln!("galavm: {e}");
                    return usage();
                }
                None => return usage(),
            },
            #[cfg(windows)]
            "--window" => o.window = true,
            "--monitor" => o.monitor = true,
            #[cfg(windows)]
            "--probe" => return probe(),
            _ => return usage(),
        }
    }
    let Some(tree) = tree else { return usage() };
    match run(&tree, memory_mib, o) {
        Ok(status) => ExitCode::from(u8::try_from(status).unwrap_or(2)),
        Err(e) => {
            println!("galavm: error: {e}");
            eprintln!("galavm: error: {e}");
            ExitCode::from(2)
        }
    }
}

/// `galavm --probe` (Windows): whether the Windows Hypervisor Platform
/// can run galavm here, or what to turn on.
#[cfg(windows)]
fn probe() -> ExitCode {
    match galavm::whp::probe() {
        Ok(found) => {
            println!("galavm: {found}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("galavm: {e}");
            ExitCode::from(2)
        }
    }
}

fn usage() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}

#[cfg(any(target_os = "linux", windows))]
fn run(tree: &std::path::Path, memory_mib: u64, o: Options) -> Result<i32, String> {
    #[cfg(target_os = "linux")]
    use galavm::kvm as backend;
    #[cfg(windows)]
    use galavm::whp as backend;
    use galavm::{boot, devices::Ports, memory::Ram};
    let mut out = std::io::stdout();
    let mut image = galavm::read_tree(tree)?;
    image.screen = o.screen.or(o.window.then_some(DEFAULT_SCREEN));
    let screen = match image.screen {
        Some(mode) => {
            let bytes = backend::Mapping::new(mode.bytes() as usize)?;
            Some(Arc::new(Screen::new(mode, Box::new(bytes))?))
        }
        None => None,
    };
    let size = memory_mib << 20;
    let mut ram = Ram::new(Box::new(backend::Mapping::new(size as usize)?), size);
    let report = boot::load(&mut ram, &image)?;
    let _ = writeln!(
        out,
        "galavm: {}: kernel at {:#x} (physical {:#x}), {} modules; answered {}",
        tree.display(),
        report.kernel_virt,
        report.kernel_phys,
        image.modules.len(),
        report.answered.join(", ")
    );
    for id in &report.unanswered {
        let _ = writeln!(
            out,
            "galavm: a request galavm does not answer: {:#018x} {:#018x}",
            id[0], id[1]
        );
    }
    let create = |p: &PathBuf| -> Result<Box<dyn Write + Send>, String> {
        Ok(Box::new(std::fs::File::create(p).map_err(|e| format!("{}: {e}", p.display()))?))
    };
    let events = o.events.as_ref().map(create).transpose()?;
    let mut ports = Ports::new(Box::new(std::io::stdout()), events);
    if let Some(p) = &o.phases {
        ports = ports.with_phases(create(p)?);
    }
    let console = screen.clone().map(|s| {
        let input = Arc::new(Input::new(s.mode()));
        (s, input)
    });
    if let Some((_, input)) = &console {
        ports = ports.with_input(input.clone());
    }
    if o.monitor {
        galavm::monitor::start(console.clone())?;
    }
    #[cfg(windows)]
    if let (true, Some((s, input))) = (o.window, console) {
        galavm::window::open(s, input)?;
    }
    backend::run(&mut ram, &report.entry, &mut ports, screen.as_deref(), &mut out)
}

#[cfg(not(any(target_os = "linux", windows)))]
fn run(_: &std::path::Path, _: u64, _: Options) -> Result<i32, String> {
    Err("galavm runs on Linux (KVM) and Windows (Windows Hypervisor Platform)".into())
}
