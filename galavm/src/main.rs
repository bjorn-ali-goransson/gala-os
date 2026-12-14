//! `galavm --tree <image tree> [--memory <MiB>] [--events <file>] [--phases <file>]`: boots
//! the tree's kernel (lib.rs). The kernel's serial log and galavm's own
//! `galavm:` lines go to standard output; the exit status is the guest's
//! isa-debug-exit status (`(code << 1) | 1`, as QEMU's), or 2 when the
//! machine fails (its reason on standard output and standard error).

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str =
    "usage: galavm --tree <image tree> [--memory <MiB>] [--events <file>] [--phases <file>]";

fn main() -> ExitCode {
    let mut tree = None;
    let mut memory_mib: u64 = 2048;
    let mut events = None;
    let mut phases = None;
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--tree" => tree = args.next().map(PathBuf::from),
            "--memory" => match args.next().and_then(|m| m.parse().ok()) {
                Some(m) => memory_mib = m,
                None => return usage(),
            },
            "--events" => events = args.next().map(PathBuf::from),
            "--phases" => phases = args.next().map(PathBuf::from),
            _ => return usage(),
        }
    }
    let Some(tree) = tree else { return usage() };
    match run(&tree, memory_mib, events, phases) {
        Ok(status) => ExitCode::from(u8::try_from(status).unwrap_or(2)),
        Err(e) => {
            println!("galavm: error: {e}");
            eprintln!("galavm: error: {e}");
            ExitCode::from(2)
        }
    }
}

fn usage() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}

#[cfg(target_os = "linux")]
fn run(
    tree: &std::path::Path,
    memory_mib: u64,
    events: Option<PathBuf>,
    phases: Option<PathBuf>,
) -> Result<i32, String> {
    use galavm::{boot, devices::Ports, kvm, memory::Ram};
    let mut out = std::io::stdout();
    let image = galavm::read_tree(tree)?;
    let size = memory_mib << 20;
    let mut ram = Ram::new(Box::new(kvm::Mapping::new(size as usize)?), size);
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
    let events = events.as_ref().map(create).transpose()?;
    let mut ports = Ports::new(Box::new(std::io::stdout()), events);
    if let Some(p) = &phases {
        ports = ports.with_phases(create(p)?);
    }
    kvm::run(&mut ram, &report.entry, &mut ports, &mut out)
}

#[cfg(not(target_os = "linux"))]
fn run(_: &std::path::Path, _: u64, _: Option<PathBuf>, _: Option<PathBuf>) -> Result<i32, String> {
    Err("galavm runs on Linux (KVM) for now; Windows Hypervisor Platform is ROADMAP HV step 2"
        .into())
}
