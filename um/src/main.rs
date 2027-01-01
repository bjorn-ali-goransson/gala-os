//! gala-um: runs a Windows x64 program inside this Linux process, with
//! gala's NT layer (the kernel library built with `--features hosted`) as
//! its "kernel". The platform is `kernel::hosted` (docs/GALA_UM.md).
//!
//! usage: um [--trace] [--interp] [--interp-cpuid] [--interp-check[=<n>]] [--interp-check-thread=<tid>] [--sim=<seed>] [--clock=<spec>] [--record=<file>] [--replay=<file>] [--dir=<directory on C:>] [--lxargs=<words>] [--lxenv=<words>] [--cpus=<n>] [--failpoint=<rules>] [--failseed=<n>] [--failtrace] [--quota=<limits>] [--wlan=<mode>] [--as=system] [--serial=<host serial line>]... [--card=<host TAP interface>] [--share=<interface>] [--module=<directory on C:>/<name>=<host file>]... <program.exe or Linux ELF program> [arguments]
//!
//! `--failpoint`, `--failseed`: fault injection while the program runs,
//! as the kernel's `failpoint=` and `failseed=` (kernel/src/failpoint.rs).
//!
//! `--sim=<seed>`: deterministic simulation (ROADMAP R5): one NT thread
//! runs at a time, the seed chooses which at every system call, wait and
//! yield, and time is virtual; the run ends with `sim: seed S trace H`,
//! the same for the same seed (docs/GALA_UM.md). Exit status 4: a
//! deadlock (every thread waits for ever), with the threads' waits.
//!
//! `--clock=<spec>`: clock control, as the kernel's `clock=`
//! (kernel/src/clockctl.rs): `control` allows the test-only
//! GalaClockControl call; `freeze`, `rate:<n>[/<d>]`, `advance:<secs>`,
//! `system:<UNIX secs>` set the clock when the program starts.
//!
//! `--record=<file>`: what the run reads from outside (the host's clock,
//! random numbers, the boot time) and its settings (seed, processors,
//! clock, fault injection, arguments) go to `file`; `--replay=<file>`
//! runs with them (kernel/src/replay.rs). Options given with `--replay`
//! override the recorded settings.
//!
//! `--quota=<limits>`: every process's pool and handle limits, as the
//! kernel's `quota=` (kernel/src/nt/quota.rs).
//! `--wlan=<mode>`: the wireless interfaces, as the kernel's `wlan=`
//! (`sim`: the simulated adapter; kernel/src/nt/wlan.rs).
//!
//! `--card=<interface>`: a network card whose cable ends at the host's TAP
//! interface (kernel/src/hosted/wire.rs); `--share=<interface>`: that
//! interface shares its address with what is behind the others, as the
//! kernel's `share=`.
//!
//! `--interp`: program code runs in the x86-64 interpreter
//! (kernel/x64emu, `arch::x64_interp`) instead of on the processor
//! (ROADMAP WA milestone 2); at exit, `x64emu: <image>: N instructions in
//! T ms (M/s)`. Not with `--sim`, whose scheduling points are the
//! processor's signals (a named limit).
//! `--interp-cpuid`: program code runs on the processor, its CPUID
//! answered with the interpreter's profile (CPUID faulting).
//! `--interp-check`: the same, single-stepped, each instruction compared
//! with the interpreter's run of it (kernel/src/hosted/check.rs);
//! `--interp-check=<n>` steps only after the program's nth system call
//! (all threads counted), to check the stretch before a late divergence;
//! `--interp-check-thread=<tid>` steps only that NT thread (the `tid` of
//! `--trace`'s lines), the others running at the processor's speed.
//!
//! `--cpus`: show at most n of the host's processors (um-test: 2, as the
//! QEMU boot tests).
//!
//! A Linux program (an ELF image; ROADMAP LX "Linux in gala-um") runs
//! as the kernel's `lxrun=` runs one: from `/<dir>/<name>` in the shared
//! tree, with argv `[that path, arguments...]`, or the whole argv from
//! `--lxargs=` and the environment from `--lxenv=` (the kernel's
//! `lxargs=` and `lxenv=`: percent-encoded shell words).
//!
//! Modules are what the kernel gets as boot modules (gala's ntdll.dll in
//! Windows/System32, test DLLs in gala, ...).

use std::process::ExitCode;

/// File pages must be memfd frames so sections can map them.
#[global_allocator]
static ALLOCATOR: kernel::hosted::memory::Allocator = kernel::hosted::memory::Allocator;

const USAGE: &str = "usage: um [--trace] [--interp] [--interp-cpuid] [--interp-check[=<n>]] [--interp-check-thread=<tid>] [--sim=<seed>] [--clock=<spec>] [--record=<file>] \
    [--replay=<file>] [--dir=<directory on C:>] [--lxargs=<words>] [--lxenv=<words>] [--cpus=<n>] [--failpoint=<rules>] [--failseed=<n>] [--failtrace] [--quota=<limits>] [--wlan=<mode>] [--as=system] [--serial=<host serial line>]... [--card=<host TAP interface>] [--share=<interface>] \
    [--module=<dir>/<name>=<host file>]... <program.exe or Linux ELF program> [arguments]";

/// The settings a recording keeps (`--record`) and a replay restores.
#[derive(Default)]
struct Settings {
    sim: Option<String>,
    cpus: Option<String>,
    clock: Option<String>,
    failpoint: Option<String>,
    failseed: Option<String>,
    quota: Option<String>,
    wlan: Option<String>,
    user: Option<String>,
}

fn main() -> ExitCode {
    kernel::hosted::fix_address_space();
    let mut args = std::env::args().skip(1).peekable();
    let mut modules = Vec::new();
    let mut interp = false;
    let mut interp_cpuid = false;
    let mut interp_check = false;
    let mut check_from = 0u64;
    let mut check_thread = 0u64;
    // The program's directory on C: (`--dir=jdk/bin`; default C:\gala).
    let mut directory = String::new();
    // A Linux program's argv and environment, as the kernel's `lxargs=`
    // and `lxenv=` (percent-encoded shell words).
    let (mut lxargs, mut lxenv) = (None, None);
    let mut settings = Settings::default();
    let (mut record, mut replay) = (None, None);
    let mut serial = Vec::new();
    let mut card = None;
    while let Some(option) = args.next_if(|a| a.starts_with("--")) {
        let value = |prefix: &str| option.strip_prefix(prefix).map(str::to_string);
        if let Some(spec) = value("--failpoint=") {
            // Fault injection, as the kernel's `failpoint=` and `failseed=`.
            settings.failpoint = Some(spec);
        } else if option == "--failtrace" {
            // Each injected failure with a backtrace.
            kernel::failpoint::set_trace(true);
        } else if let Some(seed) = value("--failseed=") {
            settings.failseed = Some(seed);
        } else if let Some(seed) = value("--sim=") {
            settings.sim = Some(seed);
        } else if let Some(spec) = value("--quota=") {
            // Pool and handle limits, as the kernel's `quota=`.
            settings.quota = Some(spec);
        } else if let Some(mode) = value("--wlan=") {
            // The wireless interfaces, as the kernel's `wlan=`.
            settings.wlan = Some(mode);
        } else if let Some(who) = value("--as=") {
            // Who a Linux program runs as, as the kernel's `as=`.
            settings.user = Some(who);
        } else if let Some(path) = value("--serial=") {
            // A serial line of the host's, as a USB serial adapter.
            serial.push(path);
        } else if let Some(name) = value("--card=") {
            // A network card, whose cable ends at the host's interface.
            card = Some(name);
        } else if let Some(name) = value("--share=") {
            // An interface that shares its address, as the kernel's
            // `share=`.
            kernel::hosted::configure_share(&name);
        } else if let Some(spec) = value("--clock=") {
            // Clock control, as the kernel's `clock=`.
            settings.clock = Some(spec);
        } else if let Some(path) = value("--record=") {
            record = Some(path);
        } else if let Some(path) = value("--replay=") {
            replay = Some(path);
        } else if option == "--interp" {
            interp = true;
        } else if option == "--interp-cpuid" {
            interp_cpuid = true;
        } else if option == "--interp-check" {
            interp_check = true;
        } else if let Some(n) = value("--interp-check=") {
            let Ok(n) = n.parse() else {
                eprintln!("um: --interp-check=<n>: n is a count of system calls, not {n}");
                return ExitCode::from(2);
            };
            interp_check = true;
            check_from = n;
        } else if let Some(t) = value("--interp-check-thread=") {
            let Ok(t) = t.parse() else {
                eprintln!("um: --interp-check-thread=<tid>: tid is an NT thread id, not {t}");
                return ExitCode::from(2);
            };
            interp_check = true;
            check_thread = t;
        } else if option == "--trace" {
            // Every system call on stderr, as the kernel's `trace` flag.
            kernel::nt::syscalls::set_trace(true);
        } else if let Some(words) = value("--lxargs=") {
            lxargs = Some(words);
        } else if let Some(words) = value("--lxenv=") {
            lxenv = Some(words);
        } else if let Some(d) = value("--dir=") {
            directory = d;
        } else if let Some(n) = value("--cpus=") {
            settings.cpus = Some(n);
        } else if let Some(spec) = value("--module=") {
            let Some((target, host)) = spec.split_once('=') else {
                eprintln!("um: --module=<directory>/<name>=<host file>, not {spec}");
                return ExitCode::from(2);
            };
            let (directory, name) = target.rsplit_once('/').unwrap_or(("", target));
            match std::fs::read(host) {
                Ok(data) => modules.push((directory.to_string(), name.to_string(), data)),
                Err(e) => {
                    eprintln!("um: reading {host}: {e}");
                    return ExitCode::from(2);
                }
            }
        } else {
            eprintln!("um: unknown option {option}");
            return ExitCode::from(2);
        }
    }
    let Some(path) = args.next() else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let name = std::path::Path::new(&path)
        .file_name()
        .map_or_else(|| path.clone(), |n| n.to_string_lossy().into_owned());
    // The rest of the command line: a Linux program's argv[1..] as they
    // are, a Windows program's as one string (the kernel's `args=`).
    let words = args.collect::<Vec<_>>();
    let mut arguments = words.join(" ");

    // A replay runs with the recorded settings unless given here.
    if let Some(file) = &replay {
        if record.is_some() {
            eprintln!("um: --record and --replay together");
            return ExitCode::from(2);
        }
        if let Err(e) = kernel::hosted::replay_from(file) {
            eprintln!("um: --replay={e}");
            return ExitCode::from(2);
        }
        let recorded = |key: &str| kernel::replay::replay_info(key).map(str::to_string);
        for (key, slot) in [
            ("sim", &mut settings.sim),
            ("cpus", &mut settings.cpus),
            ("clock", &mut settings.clock),
            ("failpoint", &mut settings.failpoint),
            ("failseed", &mut settings.failseed),
            ("quota", &mut settings.quota),
            ("wlan", &mut settings.wlan),
            ("as", &mut settings.user),
        ] {
            if slot.is_none() {
                *slot = recorded(key);
            }
        }
        if arguments.is_empty() {
            arguments = recorded("args").unwrap_or_default();
        }
        // A Linux program's argv and environment, as recorded.
        if lxargs.is_none() {
            lxargs = recorded("lxargs");
        }
        if lxenv.is_none() {
            lxenv = recorded("lxenv");
        }
        if let Some(program) = recorded("program")
            && program != name
        {
            eprintln!("um: warning: {file} recorded {program}, not {name}");
        }
    }

    if interp_cpuid || interp_check {
        // Both run program code on the processor; the simulation answers
        // CPUID and single-steps programs itself.
        if interp || settings.sim.is_some() {
            eprintln!("um: --interp-cpuid and --interp-check run without --interp and --sim");
            return ExitCode::from(2);
        }
        kernel::hosted::set_interp_cpuid(interp_cpuid);
        kernel::hosted::set_interp_check(interp_check, check_from, check_thread);
    }
    if interp {
        if settings.sim.is_some() {
            eprintln!("um: --interp does not run with --sim (not implemented)");
            return ExitCode::from(2);
        }
        kernel::hosted::set_interp(true);
    }
    if let Some(seed) = &settings.sim {
        match seed.parse() {
            Ok(seed) => kernel::hosted::sim::enable(seed),
            Err(_) => {
                eprintln!("um: --sim=<seed: a number>, not {seed}");
                return ExitCode::from(2);
            }
        }
    }
    if let Some(n) = &settings.cpus {
        match n.parse() {
            Ok(n) => kernel::hosted::threads::limit_cpus(n),
            Err(_) => {
                eprintln!("um: --cpus=<number>, not {n}");
                return ExitCode::from(2);
            }
        }
    }
    if let Some(spec) = &settings.clock
        && let Err(e) = kernel::hosted::configure_clock(spec)
    {
        eprintln!("um: {e}");
        return ExitCode::from(2);
    }
    if let Some(spec) = &settings.quota
        && let Err(e) = kernel::hosted::configure_quota(spec)
    {
        eprintln!("um: {e}");
        return ExitCode::from(2);
    }
    if let Some(mode) = &settings.wlan
        && let Err(e) = kernel::hosted::configure_wlan(mode)
    {
        eprintln!("um: {e}");
        return ExitCode::from(2);
    }
    if !serial.is_empty() {
        // What comes over a host's line is not in a recording.
        if record.is_some() || replay.is_some() {
            eprintln!("um: --serial runs without --record and --replay");
            return ExitCode::from(2);
        }
        if let Err(e) = kernel::hosted::serial::configure(&serial) {
            eprintln!("um: {e}");
            return ExitCode::from(2);
        }
    }
    if let Some(name) = &card {
        // Nor is what comes in by a card.
        if record.is_some() || replay.is_some() {
            eprintln!("um: --card runs without --record and --replay");
            return ExitCode::from(2);
        }
        if let Err(e) = kernel::hosted::wire::configure(name) {
            eprintln!("um: {e}");
            return ExitCode::from(2);
        }
    }
    if let Some(spec) = &settings.failpoint
        && let Err(e) = kernel::hosted::configure_failpoints(spec, settings.failseed.as_deref())
    {
        eprintln!("um: {e}");
        return ExitCode::from(2);
    }
    let image = match std::fs::read(&path) {
        Ok(data) => data,
        Err(e) => {
            eprintln!("um: reading {path}: {e}");
            return ExitCode::from(2);
        }
    };

    if let Some(file) = &record {
        if let Err(e) = kernel::hosted::record_to(file) {
            eprintln!("um: --record={e}");
            return ExitCode::from(2);
        }
        let cpus = kernel::hosted::threads::cpu_count().to_string();
        kernel::replay::info("program", &name);
        kernel::replay::info("args", &arguments);
        for (key, value) in [("lxargs", &lxargs), ("lxenv", &lxenv)] {
            if let Some(value) = value {
                kernel::replay::info(key, value);
            }
        }
        kernel::replay::info("cpus", &cpus);
        for (key, value) in [
            ("sim", &settings.sim),
            ("clock", &settings.clock),
            ("failpoint", &settings.failpoint),
            ("failseed", &settings.failseed),
            ("quota", &settings.quota),
            ("wlan", &settings.wlan),
            ("as", &settings.user),
        ] {
            if let Some(value) = value {
                kernel::replay::info(key, value);
            }
        }
    }
    // A Linux program (ELF): argv[0] its path in the shared tree unless
    // `--lxargs=` gives the whole argv, as the kernel's `lxrun=`.
    let run = if kernel::hosted::is_elf(&image) {
        if let Some(who) = &settings.user
            && let Err(e) = kernel::hosted::configure_as(who)
        {
            eprintln!("um: {e}");
            return ExitCode::from(2);
        }
        let words_of = |encoded: &Option<String>| match encoded {
            Some(e) => kernel::hosted::linux_words(e),
            None => Ok(Vec::new()),
        };
        let (argv, envp) = match (words_of(&lxargs), words_of(&lxenv)) {
            (Ok(mut argv), Ok(envp)) => {
                if lxargs.is_none() {
                    argv.push(kernel::hosted::linux_path(&directory, &name).into_bytes());
                    argv.extend(words.iter().map(|w| w.clone().into_bytes()));
                }
                (argv, envp)
            }
            (Err(e), _) | (_, Err(e)) => {
                eprintln!("um: --lxargs/--lxenv: {e}");
                return ExitCode::from(2);
            }
        };
        kernel::hosted::run_linux(&name, &directory, image, &argv, &envp, modules)
    } else {
        if lxargs.is_some() || lxenv.is_some() || settings.user.is_some() {
            eprintln!(
                "um: --lxargs, --lxenv and --as are for a Linux (ELF) program; {path} is not one"
            );
            return ExitCode::from(2);
        }
        kernel::hosted::run(&name, &directory, image, &arguments, modules)
    };
    match run {
        // The program's exit status decides: 0 for success.
        Ok(status) => ExitCode::from(if status == 0 { 0 } else { 1 }),
        Err(e) => {
            eprintln!("um: {e}");
            ExitCode::from(2)
        }
    }
}
