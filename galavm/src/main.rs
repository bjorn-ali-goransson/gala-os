//! `galavm --tree <image tree> [--memory <MiB>] [--cpus <n>] [--events <file>
//! [--samples <n>]] [--phases <file>] [--disk <file> [--disk-size <GiB>]]
//! [--net <reach>] [--append <options>] [--screen <width>x<height>] [--window]
//! [--monitor] [--rdp <address>] [--share]`: boots
//! the tree's kernel (lib.rs), on KVM on Linux and on Windows Hypervisor
//! Platform on Windows; `galavm --probe` (Windows) says whether the
//! hypervisor can run it. The kernel's serial log and galavm's own
//! `galavm:` lines go to standard output; the exit status is the guest's
//! isa-debug-exit status (`(code << 1) | 1`, as QEMU's), or 2 when the
//! machine fails (its reason on standard output and standard error).
//!
//! `--cpus` is how many processors the machine has (half of the computer's,
//! 8 at most, unless it says).
//!
//! `--disk` gives it a disk, kept in that file: a raw image, which is made if
//! it is not there (of 64 GiB unless `--disk-size` says; it takes only the
//! room that is written). Given several times, it has several. `--append`
//! adds options to the kernel's command line: with a disk, `persist` keeps
//! C: on it.
//!
//! `--net internet` gives it a network card and the way to the internet;
//! `--net lan` also to the networks this computer is on, and to its own
//! services, at 10.0.2.2. (`--net-network 10.0.3.0` for another network than
//! 10.0.2.0/24.) `--net-map <address:port>=<address:port>` has an address of
//! the machine's network be one of this computer's choosing; `--net-forward
//! <address:port>=<port>` has connections and datagrams to an address of this
//! computer's go to a port of the machine's.
//!
//! `--events` keeps the kernel's event stream (its command line's `events=`
//! says of what); `--samples` stops the processors that many times a second
//! and adds where they were, for `cargo xtask profile` (`samples`).
//!
//! `--screen` gives the machine a framebuffer, a keyboard and a mouse
//! (1280x800 with `--window` or `--rdp` unless it says otherwise);
//! `--window` (Windows) shows it in a window, and closing the window ends
//! the machine with status 0; `--monitor` takes commands on standard input
//! (`monitor.rs`).
//!
//! `--rdp <address>:<port>` serves it to Remote Desktop clients (`rdp`):
//! `127.0.0.1:3390` to this computer alone, `0.0.0.0:3390` to whoever can
//! reach it. The user is `gala` unless `--rdp-user` says; the password is
//! the first line of `--rdp-password-file`, else what the environment's
//! GALAVM_RDP_PASSWORD holds, else a new one, printed. (It is no argument:
//! others on the computer can read those.) `--rdp-identity <file>`: where
//! the TLS key and certificate are kept.
//!
//! `--share` lets one other person in from their browser, over a direct
//! connection between the two computers (`p2p`): it prints a link to send
//! them; the text their page answers with is pasted here, then each types
//! the code the other reads out. `share` on standard input makes a new
//! link once a visit is over. `--share-stun` (given again for more) names
//! the servers asked how this computer looks from outside, `none` for a
//! visitor on the same network; two public ones otherwise.

use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use galavm::input::Input;
use galavm::net::nat::{self, Reach};
use galavm::output;
use galavm::processors;
use galavm::screen::{Mode, Screen};
use galavm::{p2p, rdp};

const USAGE: &str = "usage: galavm --tree <image tree> [--memory <MiB>] [--cpus <n>] \
     [--disk <file> [--disk-size <GiB>]]... [--append <kernel options>] \
     [--net internet|lan [--net-network <a.b.c.0>] \
     [--net-map <address>:<port>=<address>:<port>]... \
     [--net-forward <address>:<port>=<port>]...] \
     [--events <file> [--samples <per second>]] [--phases <file>] \
     [--screen <width>x<height>] [--window] [--monitor] \
     [--rdp <address>:<port> [--rdp-user <name>] [--rdp-password-file <file>] \
     [--rdp-identity <file>]] \
     [--share [--share-stun <host>:<port>|none]...]";
const DEFAULT_SCREEN: Mode = Mode { width: 1280, height: 800 };

/// What the command line asks for besides the tree.
#[derive(Default)]
struct Options {
    cpus: Option<u32>,
    disks: Vec<PathBuf>,
    disk_size: Option<u64>,
    append: Option<String>,
    net: Option<Reach>,
    net_network: Option<Ipv4Addr>,
    net_maps: Vec<(SocketAddrV4, SocketAddr)>,
    net_forwards: Vec<(SocketAddr, u16)>,
    events: Option<PathBuf>,
    samples: Option<u32>,
    phases: Option<PathBuf>,
    screen: Option<Mode>,
    window: bool,
    monitor: bool,
    rdp: Option<SocketAddr>,
    rdp_user: Option<String>,
    rdp_password: Option<PathBuf>,
    rdp_identity: Option<PathBuf>,
    share: bool,
    share_stun: Vec<String>,
}

/// The RDP server's settings, for the address `listen`.
fn rdp_options(o: &Options, listen: SocketAddr) -> Result<rdp::Options, String> {
    let password = if let Some(file) = &o.rdp_password {
        let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
        text.lines().next().unwrap_or("").to_string()
    } else if let Ok(password) = std::env::var("GALAVM_RDP_PASSWORD") {
        password
    } else {
        let password = rdp::make_password()?;
        output::say(format_args!("galavm: rdp: the password, for this run: {password}"));
        password
    };
    let identity = o.rdp_identity.clone().or_else(rdp::identity::default_path);
    Ok(rdp::Options {
        listen,
        user: o.rdp_user.clone().unwrap_or_else(|| "gala".into()),
        password,
        identity: identity.ok_or("rdp: nowhere to keep the identity: name a --rdp-identity")?,
    })
}

/// `a=b`.
fn pair<A: std::str::FromStr, B: std::str::FromStr>(text: &str) -> Option<(A, B)> {
    let (a, b) = text.split_once('=')?;
    Some((a.parse().ok()?, b.parse().ok()?))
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
            "--cpus" => match args.next().and_then(|n| n.parse().ok()) {
                Some(n) if (1..=processors::MOST).contains(&n) => o.cpus = Some(n),
                _ => return usage(),
            },
            "--disk" => match args.next() {
                Some(file) => o.disks.push(file.into()),
                None => return usage(),
            },
            "--disk-size" => match args.next().and_then(|n| n.parse().ok()) {
                Some(n @ 1..=65536) => o.disk_size = Some(n << 30),
                _ => return usage(),
            },
            "--append" => o.append = args.next(),
            "--net" => match args.next().as_deref() {
                Some("internet") => o.net = Some(Reach::Internet),
                Some("lan") => o.net = Some(Reach::Lan),
                _ => return usage(),
            },
            "--net-network" => match args.next().and_then(|a| a.parse::<Ipv4Addr>().ok()) {
                Some(ip) if ip.octets()[3] == 0 => o.net_network = Some(ip),
                _ => return usage(),
            },
            "--net-map" => match args.next().as_deref().and_then(pair) {
                Some(map) => o.net_maps.push(map),
                None => return usage(),
            },
            "--net-forward" => match args.next().as_deref().and_then(pair) {
                Some(forward) => o.net_forwards.push(forward),
                None => return usage(),
            },
            "--events" => o.events = args.next().map(PathBuf::from),
            "--samples" => match args.next().and_then(|n| n.parse().ok()) {
                Some(n) if n > 0 => o.samples = Some(n),
                _ => return usage(),
            },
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
            "--rdp" => match args.next().map(|a| a.parse()) {
                Some(Ok(at)) => o.rdp = Some(at),
                _ => return usage(),
            },
            "--rdp-user" => o.rdp_user = args.next(),
            "--rdp-password-file" => o.rdp_password = args.next().map(PathBuf::from),
            "--rdp-identity" => o.rdp_identity = args.next().map(PathBuf::from),
            "--share" => o.share = true,
            "--share-stun" => match args.next() {
                Some(server) if server == "none" || server.contains(':') => {
                    o.share_stun.push(server)
                }
                _ => return usage(),
            },
            #[cfg(windows)]
            "--probe" => return probe(),
            _ => return usage(),
        }
    }
    let Some(tree) = tree else { return usage() };
    if o.samples.is_some() && o.events.is_none() {
        eprintln!("galavm: --samples writes into the event stream: name a file with --events");
        return usage();
    }
    let ended = run(&tree, memory_mib, o);
    output::flush();
    match ended {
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
    use galavm::pci::{Device, Interrupts, Pci};
    use galavm::virtio::{Backend, Virtio};
    #[cfg(windows)]
    use galavm::whp as backend;
    use galavm::{boot, devices::Ports, disk, memory::Ram, net};
    let started = std::time::Instant::now();
    let mut image = galavm::read_tree(tree)?;
    image.cpus = o.cpus.unwrap_or_else(processors::usual);
    if let Some(more) = &o.append {
        image.cmdline = format!("{} {more}", image.cmdline);
    }
    image.screen = o.screen.or((o.window || o.share || o.rdp.is_some()).then_some(DEFAULT_SCREEN));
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
    output::say(format_args!(
        "galavm: {}: kernel at {:#x} (physical {:#x}), {} modules; loaded in {} ms; answered {}",
        tree.display(),
        report.kernel_virt,
        report.kernel_phys,
        image.modules.len(),
        started.elapsed().as_millis(),
        report.answered.join(", ")
    ));
    for id in &report.unanswered {
        output::say(format_args!(
            "galavm: a request galavm does not answer: {:#018x} {:#018x}",
            id[0], id[1]
        ));
    }
    let create = |p: &PathBuf| -> Result<Box<dyn Write + Send>, String> {
        Ok(Box::new(std::fs::File::create(p).map_err(|e| format!("{}: {e}", p.display()))?))
    };
    let events = o.events.as_ref().map(create).transpose()?;
    let mut ports = Ports::new(Box::new(output::Writer), events);
    if let Some(p) = &o.phases {
        ports = ports.with_phases(create(p)?);
    }
    let console = screen.clone().map(|s| {
        let input = Arc::new(Input::new(s.mode()));
        (s, input)
    });
    if let Some((screen, input)) = &console {
        ports = ports
            .with_input(input.clone())
            .with_pointer(galavm::pointer::Port::new(screen.clone(), input.clone()));
    }
    let ram = Arc::new(ram);
    let mut backends: Vec<Arc<dyn Backend>> = Vec::new();
    for path in &o.disks {
        backends.push(Arc::new(disk::Disk::open(path, o.disk_size.unwrap_or(disk::USUAL))?));
    }
    if let Some(reach) = o.net {
        backends.push(Arc::new(net::Card::new(nat::Options {
            network: o.net_network.unwrap_or(nat::NETWORK),
            reach,
            maps: o.net_maps.clone(),
            forwards: o.net_forwards.clone(),
            servers: Box::new(net::servers),
        })));
    }
    let interrupts = Arc::new(Interrupts::default());
    let mut devices: Vec<Arc<dyn Device>> = Vec::new();
    for backend in backends {
        let len = Virtio::registers_len();
        let registers = Ram::new(Box::new(backend::Mapping::new(len as usize)?), len);
        devices.push(Arc::new(Virtio::new(ram.clone(), backend, registers, interrupts.clone())));
    }
    let pci = (!devices.is_empty()).then(|| Arc::new(Pci::new(devices, interrupts)));
    if let Some(pci) = &pci {
        ports = ports.with_pci(pci.clone());
    }
    let sharing = console.clone().map(|(screen, input)| {
        let mut stun = o.share_stun.clone();
        if stun.is_empty() {
            stun.extend(p2p::STUN.map(String::from));
        }
        stun.retain(|s| s != "none");
        Arc::new(p2p::Sharing::new(stun, screen, input))
    });
    if o.monitor {
        galavm::monitor::start(console.clone(), sharing.clone())?;
    }
    if let (true, Some(s)) = (o.share, &sharing) {
        s.invite()?;
        if !o.monitor {
            s.listen()?;
        }
    }
    if let (Some(at), Some((s, input))) = (o.rdp, &console) {
        rdp::start(rdp_options(&o, at)?, s.clone(), input.clone())?;
    }
    #[cfg(windows)]
    if let (true, Some((s, input))) = (o.window, console) {
        galavm::window::open(s, input)?;
    }
    backend::run(&ram, &report, &mut ports, pci.as_deref(), screen.as_deref(), o.samples)
}

#[cfg(not(any(target_os = "linux", windows)))]
fn run(_: &std::path::Path, _: u64, _: Options) -> Result<i32, String> {
    Err("galavm runs on Linux (KVM) and Windows (Windows Hypervisor Platform)".into())
}
