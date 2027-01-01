//! `cargo xtask lx-expect`: runs the Linux test programs (user/lx, ROADMAP
//! LX) on the host, which must be Linux x86_64, and compares each
//! transcript with the expected.txt next to its source: the expected
//! results are real Linux's, recorded with `--record`.
//!
//! - With musl-gcc on the PATH (or `MUSL_GCC`), `user/lx/build.sh`
//!   rebuilds the binaries into `user/lx/bin` first (the build is
//!   reproducible; CI then checks `git diff --exit-code user/lx/bin`).
//!   Without it, the checked-in binaries are run. `--no-build` skips the
//!   build.
//! - The glibc tests (build.sh's GLIBC_TESTS, dynamically linked) are
//!   built with the host's gcc in the same run; their shared libraries
//!   (`user/lx/bin/lib*.so`) are copied beside each binary run.
//! - Each `user/lx/<name>_test` has two binaries: `<name>_test` (static,
//!   ET_EXEC) and `<name>_test-pie` (static-pie, ET_DYN). Both must give
//!   the same transcript. Each is copied to
//!   `target/lx-expect/<binary>/<name>_test` and run there as
//!   `./<name>_test` (so argv[0] and AT_EXECFN are the same for both) with
//!   [`ARGS`] and only [`ENV`] in its environment.
//! - Every run names the host kernel (`/proc/sys/kernel/osrelease`) and
//!   each failure repeats it: the expected.txt files are what one Linux
//!   printed, so a mismatch has to say which kernel printed the other
//!   answer.
//! - The transcript is stdout, then `-- stderr:` and stderr's lines if
//!   any, then `-- exit status N` or `-- killed by signal N`. A mismatch
//!   prints a line diff, leaves `actual.txt` in the run directory and
//!   fails the command.
//! - The programs start with descriptors 0-2 only, in a fresh-size
//!   descriptor table: xtask first closes whatever it inherited (a CI
//!   runner leaves descriptors above 100 open), because fork sizes the
//!   child's table by the parent's highest open descriptor and Linux's
//!   answers depend on that size (select ignores descriptors beyond it).
//! - Tests named on the command line (`lx-expect llama_test`) are the
//!   only ones run (the build is still all of user/lx).
//! - `--runs N` runs each binary N times (default 1) and fails if the
//!   transcripts differ between runs: a check that a test is
//!   deterministic, made before recording (WORKFLOW "Linux test
//!   programs").

use std::fs;
use std::io::Read;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::{Result, root, target_dir};

/// The arguments every test program gets (after argv[0]); auxv_test
/// prints them and the kernel's stack-layout tests use the same ones.
pub const ARGS: &[&str] = &["first", "", "third arg"];

/// The whole environment every test program gets.
/// Sorted by name: Rust's `Command` passes it in that order whatever the
/// order here.
pub const ENV: &[(&str, &str)] = &[("A", "1"), ("EMPTY", ""), ("LONGER_NAME", "some value")];

/// The programs that talk to a Wayland compositor (ROADMAP LD step 2):
/// lx-expect starts weston's headless backend for them on a socket of
/// their own and adds `XDG_RUNTIME_DIR` (its directory) and
/// `WAYLAND_DISPLAY` (this name) to [`ENV`].
const WAYLAND_TESTS: &[&str] = &["wl_test", "wl_popup_test", "wl_maximize_test", "gtk_test"];
const WAYLAND_DISPLAY: &str = "wayland-gala";

/// The Wayland programs that need a seat (GTK 3 asks for the keyboard of
/// the seat it finds and warns when there is none, as weston's headless
/// backend has none): their weston runs on its X11 backend in an X
/// server of its own (Xvfb, apt package `xvfb`), whose keyboard and
/// pointer make weston's seat. Nothing gives it input: the programs
/// drive themselves here (gtk_test's header).
const SEATED_TESTS: &[&str] = &["gtk_test"];

/// The programs real Linux cannot record, with why: built and checked
/// like the others, not run here. Their expected.txt is written from the
/// specification (each says so in its header) and checked by their gala
/// scenarios only.
const NOT_RECORDED: &[(&str, &str)] = &[
    (
        "wl_input_test",
        "needs a compositor with input devices; weston's headless backend has none (lx_wl_input)",
    ),
    (
        "serial_test",
        "needs a serial port with xtask's peer at its far end (lx_serial, lx_usb_serial)",
    ),
    (
        "drm_test",
        "needs an amdgpu render node: its expected.txt is amdgpu's semantics (lx_drm on the sim backend)",
    ),
    (
        "urgent_test",
        "needs the real uid 0 (CAP_SYS_NICE); its expected.txt was recorded as root (lx_urgent)",
    ),
    (
        "tun_test",
        "needs the real uid 0 (CAP_NET_ADMIN); its expected.txt was recorded as root in a network namespace of its own (lx_tun)",
    ),
    (
        "forward_test",
        "needs the real uid 0 and netfilter's rules; its expected.txt was recorded as root in a network namespace of its own with them (main.c has the commands; lx_forward)",
    ),
];

/// The programs that run against Linux roots of pinned Ubuntu packages
/// (LINUX_ROOTS) rather than the host's libraries, with the environment
/// that points them at them: lx-expect assembles the roots and fetches
/// the other prebuilt files the program reads, then runs the program with
/// the roots' libraries first in the search path -- the same files the
/// gala scenario ships, so the transcript is those packages' on real
/// Linux whatever the host has installed. The roots' own
/// `/usr/share/vulkan` holds only Mesa's manifests and no layer; the
/// host's may hold more, hence VK_DRIVER_FILES and no implicit layers.
/// The rest is the gala scenario's own `lxenv` (`lx_radv`,
/// `lx_llama_vulkan`).
struct RootedTest {
    test: &'static str,
    /// The transcript it is compared with: `<name>.txt` beside the
    /// source, the one of the gala scenario that runs the same files; None:
    /// expected.txt. A test may have several entries (radv_test: Ubuntu's
    /// RADV and the one built from source), each run and compared.
    transcript: Option<&'static str>,
    /// The LINUX_ROOTS roots, each assembled into `target/prebuilt/<root>/`.
    roots: &'static [&'static str],
    /// Other prebuilt files it reads (`target/prebuilt/<name>/<file>`).
    files: &'static [&'static str],
    /// Added to [`ENV`]; `{prebuilt}` is the `target/prebuilt` directory.
    env: &'static [(&'static str, &'static str)],
    /// How long it may run, if not [`TIMEOUT`].
    timeout: Option<Duration>,
}

const ROOTED_TESTS: &[RootedTest] = &[
    RootedTest {
        test: "radv_test",
        transcript: None,
        roots: &["radv"],
        files: &[],
        env: &[
            ("LD_LIBRARY_PATH", "{prebuilt}/radv/usr/lib/x86_64-linux-gnu"),
            ("LD_PRELOAD", "{prebuilt}/radv/usr/lib/x86_64-linux-gnu/libamdgpu_noop_drm_shim.so"),
            ("VK_DRIVER_FILES", "{prebuilt}/radv/usr/share/vulkan/icd.d/radeon_icd.json"),
            ("VK_LOADER_LAYERS_DISABLE", "~implicit~"),
            ("AMDGPU_GPU_ID", "gfx1201"),
            ("MESA_SHADER_CACHE_DISABLE", "true"),
        ],
        timeout: None,
    },
    // RADV built from Mesa's pinned source (`cargo xtask mesa linux`,
    // staged into target/prebuilt/radv-src) in place of Ubuntu's, as
    // `lx_radv_src` runs it on gala; the rest of the root is "radv"'s.
    RootedTest {
        test: "radv_test",
        transcript: Some("lx_radv_src"),
        roots: &["radv", "radv-src"],
        files: &[],
        env: &[
            (
                "LD_LIBRARY_PATH",
                "{prebuilt}/radv-src/usr/local/lib/x86_64-linux-gnu:\
                 {prebuilt}/radv/usr/lib/x86_64-linux-gnu",
            ),
            ("LD_PRELOAD", "{prebuilt}/radv/usr/lib/x86_64-linux-gnu/libamdgpu_noop_drm_shim.so"),
            ("VK_DRIVER_FILES", "{prebuilt}/radv-src/usr/local/share/vulkan/icd.d/radeon_icd.json"),
            ("VK_LOADER_LAYERS_DISABLE", "~implicit~"),
            ("AMDGPU_GPU_ID", "gfx1201"),
            ("MESA_SHADER_CACHE_DISABLE", "true"),
        ],
        timeout: None,
    },
    RootedTest {
        test: "llama_test",
        transcript: None,
        roots: &["radv", "llama"],
        files: &["target/prebuilt/stories260k/stories260K.gguf"],
        env: &[
            (
                "LD_LIBRARY_PATH",
                "{prebuilt}/llama/usr/lib/x86_64-linux-gnu/llama:\
                 {prebuilt}/llama/usr/lib/x86_64-linux-gnu/ggml/backends0:\
                 {prebuilt}/llama/usr/lib/x86_64-linux-gnu:\
                 {prebuilt}/radv/usr/lib/x86_64-linux-gnu",
            ),
            ("VK_DRIVER_FILES", "{prebuilt}/llama/usr/share/vulkan/icd.d/lvp_icd.json"),
            ("VK_LOADER_LAYERS_DISABLE", "~implicit~"),
            ("GGML_VK_VISIBLE_DEVICES", "0"),
            ("LLAMA_MODEL", "{prebuilt}/stories260k/stories260K.gguf"),
            ("LP_NUM_THREADS", "2"),
            ("MESA_SHADER_CACHE_DISABLE", "true"),
        ],
        // lavapipe compiles ggml's pipelines with LLVM on one thread
        // before the first token: 15-19 s of the 16-22 s a run took on a
        // 4-CPU workstation (measured), so TIMEOUT is too short.
        timeout: Some(Duration::from_secs(120)),
    },
];

/// A line of a transcript that begins with this is a measurement (a
/// time, a rate: llama_test's tokens per second), which differs from run
/// to run and from machine to machine: lx-expect and the gala scenario
/// print it and leave it out of the comparison, so expected.txt holds
/// none ([`measured`]).
pub const MEASURED_PREFIX: &str = "measured: ";

/// `transcript` without its [`MEASURED_PREFIX`] lines, and those lines.
pub fn measured(transcript: &str) -> (String, Vec<String>) {
    let (mut kept, mut taken) = (String::new(), Vec::new());
    for line in transcript.split_inclusive('\n') {
        if line.starts_with(MEASURED_PREFIX) {
            taken.push(line.trim_end().to_string());
        } else {
            kept.push_str(line);
        }
    }
    (kept, taken)
}

/// How long one program may run.
const TIMEOUT: Duration = Duration::from_secs(20);

pub fn lx_expect(args: &[String]) -> Result {
    if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        return Err("lx-expect runs the Linux test programs natively: it needs Linux x86_64".into());
    }
    let record = args.iter().any(|a| a == "--record");
    let no_build = args.iter().any(|a| a == "--no-build");
    let runs = runs_arg(args)?;
    close_inherited();
    let lx = root().join("user/lx");
    if !no_build {
        build(&lx)?;
    }
    let mut tests = tests(&lx)?;
    let named = named_tests(args);
    if !named.is_empty() {
        if let Some(unknown) = named.iter().find(|n| !tests.contains(n)) {
            return Err(format!(
                "no test {unknown:?} in {} (a <name>_test with a main.c)",
                lx.display()
            ));
        }
        tests.retain(|t| named.contains(t));
    }
    if tests.is_empty() {
        return Err(format!("no tests in {}", lx.display()));
    }
    let kernel = host_kernel();
    eprintln!("lx-expect: host kernel {kernel}, {} programs", tests.len());
    let mut failed = Vec::new();
    let mut skipped = 0;
    let mut compared = 0;
    for test in &tests {
        if let Some((_, why)) = NOT_RECORDED.iter().find(|(t, _)| t == test) {
            eprintln!("lx-expect: {test}: not run on Linux: {why}");
            skipped += 1;
            continue;
        }
        // One run per transcript: a rooted test's entries, or expected.txt.
        let mut variants: Vec<Option<&RootedTest>> =
            ROOTED_TESTS.iter().filter(|r| r.test == test.as_str()).map(Some).collect();
        if variants.is_empty() {
            variants.push(None);
        }
        for variant in variants {
            let transcript = variant.and_then(|v| v.transcript);
            let expected_path = lx.join(test).join(
                transcript.map_or_else(|| "expected.txt".to_string(), |t| format!("{t}.txt")),
            );
            let mut expected = fs::read_to_string(&expected_path).ok();
            for binary in [test.clone(), format!("{test}-pie")] {
                let exe = lx.join("bin").join(&binary);
                if !exe.exists() {
                    failed
                        .push(format!("{binary}: no binary {} (user/lx/build.sh)", exe.display()));
                    continue;
                }
                let dir = target_dir()
                    .join("lx-expect")
                    .join(transcript.map_or_else(|| binary.clone(), |t| format!("{binary}.{t}")));
                let actual = run(&exe, &dir, test, variant)?;
                compared += 1;
                let mut varied = false;
                for i in 1..runs {
                    let again = run(&exe, &dir, test, variant)?;
                    if again != actual {
                        let path = dir.join("varied.txt");
                        let _ = fs::write(&path, &again);
                        eprintln!(
                            "lx-expect: {binary}: run {} differs from run 1 (- run 1, + run {}; all of it in {}):",
                            i + 1,
                            i + 1,
                            path.display()
                        );
                        eprint!("{}", diff(&actual, &again));
                        varied = true;
                        break;
                    }
                }
                if varied {
                    failed.push(format!(
                        "{binary}: not deterministic over {runs} runs (kernel {kernel})"
                    ));
                    continue;
                }
                if record && binary == *test {
                    fs::write(&expected_path, &actual)
                        .map_err(|e| format!("writing {}: {e}", expected_path.display()))?;
                    eprintln!("lx-expect: {binary}: recorded {}", expected_path.display());
                    expected = Some(actual);
                    continue;
                }
                let Some(want) = expected.as_deref() else {
                    failed.push(format!(
                        "{binary}: no {} (record it: --record)",
                        expected_path.display()
                    ));
                    continue;
                };
                if want == actual {
                    eprintln!(
                        "lx-expect: {binary}: ok with {} ({} lines)",
                        expected_path.display(),
                        actual.lines().count()
                    );
                } else {
                    let actual_path = dir.join("actual.txt");
                    let _ = fs::write(&actual_path, &actual);
                    eprintln!(
                        "lx-expect: {binary}: MISMATCH on kernel {kernel} with {} (- expected, + actual; all of it in {}):",
                        expected_path.display(),
                        actual_path.display()
                    );
                    eprint!("{}", diff(want, &actual));
                    failed.push(format!("{binary}: transcript differs (kernel {kernel})"));
                }
            }
        }
    }
    if failed.is_empty() {
        let run = tests.len() - skipped;
        eprintln!(
            "lx-expect: {run} programs, {compared} runs of their binaries: all match \
             ({skipped} not run on Linux)"
        );
        Ok(())
    } else {
        Err(format!("lx-expect: {} failed:\n  {}", failed.len(), failed.join("\n  ")))
    }
}

/// The kernel the expectations are being compared against: these are
/// real Linux's answers, and a run that disagrees has to name the Linux
/// that gave it.
fn host_kernel() -> String {
    fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|e| format!("unknown ({e})"))
}

/// The tests named on the command line (`lx-expect radv_test llama_test`):
/// the arguments that are not options or `--runs`' count. None: all.
fn named_tests(args: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--runs" {
            it.next();
        } else if !a.starts_with("--") {
            out.push(a.clone());
        }
    }
    out
}

/// `--runs N` (or `--runs=N`): how many times each binary runs.
fn runs_arg(args: &[String]) -> Result<usize> {
    let mut runs = 1;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let value = if a == "--runs" {
            it.next().map(String::as_str)
        } else if let Some(v) = a.strip_prefix("--runs=") {
            Some(v)
        } else {
            continue;
        };
        runs = value
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&n| n >= 1)
            .ok_or_else(|| format!("--runs takes a count >= 1, not {value:?}"))?;
    }
    Ok(runs)
}

/// Rebuilds user/lx/bin when musl-gcc is there.
fn build(lx: &Path) -> Result {
    let cc = std::env::var("MUSL_GCC").unwrap_or_else(|_| "musl-gcc".into());
    let found = Command::new(&cc)
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !found {
        eprintln!(
            "lx-expect: {cc} not found (apt install musl-tools): running the checked-in binaries"
        );
        return Ok(());
    }
    let status = Command::new(lx.join("build.sh"))
        .env("MUSL_GCC", &cc)
        .status()
        .map_err(|e| format!("running user/lx/build.sh: {e}"))?;
    if !status.success() {
        return Err(format!("user/lx/build.sh failed ({status})"));
    }
    eprintln!("lx-expect: rebuilt user/lx/bin with {cc}");
    Ok(())
}

/// The `<name>_test` directories with a main.c, sorted.
fn tests(lx: &Path) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let entries = fs::read_dir(lx).map_err(|e| format!("reading {}: {e}", lx.display()))?;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with("_test") && entry.path().join("main.c").exists() {
            out.push(name);
        }
    }
    out.sort();
    Ok(out)
}

/// Runs one binary as `./<name>` in `dir` and returns its transcript.
/// Closes every descriptor above 2, which at this point are only the ones
/// xtask inherited (none of its own is open yet), and says which: the
/// programs' fork then sizes their descriptor table from 0-2 and the pipes
/// of their standard streams, as a login shell's would.
fn close_inherited() {
    let fds: Vec<i32> = fs::read_dir("/proc/self/fd")
        .map(|d| {
            d.filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
                .filter(|&fd| fd > 2)
                .collect()
        })
        .unwrap_or_default();
    // The directory's own descriptor is closed by now; it was in the list.
    let inherited: Vec<i32> =
        fds.into_iter().filter(|&fd| Path::new(&format!("/proc/self/fd/{fd}")).exists()).collect();
    #[cfg(target_os = "linux")]
    // SAFETY: close_range only closes descriptors; none above 2 belongs to
    // anything xtask holds at this point (see the function's comment).
    unsafe {
        libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32);
    }
    if let Some(max) = inherited.iter().max() {
        eprintln!(
            "lx-expect: closed {} inherited descriptor(s) (highest {max}), so each program starts with 0-2 only",
            inherited.len()
        );
    }
}

fn run(exe: &Path, dir: &PathBuf, name: &str, rooted: Option<&RootedTest>) -> Result<String> {
    let _ = fs::remove_dir_all(dir);
    fs::create_dir_all(dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
    let copy = dir.join(name);
    fs::copy(exe, &copy)
        .map_err(|e| format!("copying {} to {}: {e}", exe.display(), copy.display()))?;
    // The glibc tests' shared libraries (user/lx/bin/lib*.so) beside it:
    // the programs find them through DT_RUNPATH $ORIGIN.
    if let Some(bin) = exe.parent() {
        for lib in shared_libraries(bin)? {
            let to = dir.join(lib.file_name().unwrap_or_default());
            fs::copy(&lib, &to)
                .map_err(|e| format!("copying {} to {}: {e}", lib.display(), to.display()))?;
        }
    }
    let compositor = if WAYLAND_TESTS.contains(&name) {
        Some(Weston::start(dir, SEATED_TESTS.contains(&name))?)
    } else {
        None
    };
    let mut command = Command::new(format!("./{name}"));
    command.current_dir(dir).args(ARGS).env_clear().envs(ENV.iter().copied());
    if let Some(w) = &compositor {
        command.env("XDG_RUNTIME_DIR", &w.runtime).env("WAYLAND_DISPLAY", WAYLAND_DISPLAY);
    }
    let mut limit = TIMEOUT;
    if let Some(RootedTest { roots, files, env, timeout, .. }) = rooted {
        limit = timeout.unwrap_or(TIMEOUT);
        for linux_root in roots.iter() {
            let tree = format!("target/prebuilt/{linux_root}/usr/");
            crate::fetch_prebuilt(&tree)
                .map_err(|e| format!("{name}: assembling the Linux root {linux_root:?}: {e}"))?;
        }
        for file in files.iter() {
            crate::fetch_prebuilt(file).map_err(|e| format!("{name}: fetching {file}: {e}"))?;
        }
        let at = root().join("target/prebuilt");
        for (key, value) in env.iter() {
            command.env(key, value.replace("{prebuilt}", &at.to_string_lossy()));
        }
    }
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("starting {}: {e}", copy.display()))?;
    // Small outputs: read them after the exit (a pipe holds 64 KiB).
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().map_err(|e| format!("waiting for {name}: {e}"))? {
            break status;
        }
        if start.elapsed() > limit {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("{}: still running after {limit:?}: killed", copy.display()));
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let mut stdout = String::new();
    let mut stderr = String::new();
    if let Some(mut out) = child.stdout.take() {
        out.read_to_string(&mut stdout).map_err(|e| format!("{name}'s stdout: {e}"))?;
    }
    if let Some(mut err) = child.stderr.take() {
        err.read_to_string(&mut stderr).map_err(|e| format!("{name}'s stderr: {e}"))?;
    }
    let (kept, taken) = measured(&transcript(&stdout, &stderr, status.code(), status.signal()));
    for line in taken {
        eprintln!("lx-expect: {name}: {line}");
    }
    Ok(kept)
}

/// weston serving one test, on its headless backend or, with a seat, on
/// its X11 backend in an Xvfb of its own: its runtime directory
/// (0700, as XDG_RUNTIME_DIR must be) holds the socket; the processes end
/// and the directory goes when this is dropped. Its log goes to
/// `weston.log` beside the test (Xvfb's to `xvfb.log`). The runtime
/// directory is a short one in the system's temporary directory, not the
/// run directory: a socket's path is at most 107 bytes (sun_path), which
/// a checkout deep in the file system (a worktree) passes.
struct Weston {
    runtime: PathBuf,
    process: std::process::Child,
    xvfb: Option<std::process::Child>,
}

impl Weston {
    fn start(dir: &Path, seat: bool) -> Result<Weston> {
        use std::os::unix::fs::PermissionsExt;
        let runtime = std::env::temp_dir().join(format!("gala-wl-{}", std::process::id()));
        // A directory left by a run of the same pid that was killed.
        let _ = fs::remove_dir_all(&runtime);
        fs::create_dir_all(&runtime).map_err(|e| format!("creating {}: {e}", runtime.display()))?;
        fs::set_permissions(&runtime, fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
        let xvfb = if seat { Some(xvfb(dir)?) } else { None };
        let log = fs::File::create(dir.join("weston.log")).map_err(|e| e.to_string())?;
        let mut command = Command::new("weston");
        command.env_clear();
        if let Some((_, display)) = &xvfb {
            // pixman: Xvfb has no GL.
            command.args(["--backend=x11", "--use-pixman"]).env("DISPLAY", display);
        } else {
            command.arg("--backend=headless");
        }
        let process = command
            .arg("--idle-time=0")
            .arg(format!("--socket={WAYLAND_DISPLAY}"))
            .env("XDG_RUNTIME_DIR", &runtime)
            .stdin(Stdio::null())
            .stdout(log.try_clone().map_err(|e| e.to_string())?)
            .stderr(log)
            .spawn()
            .map_err(|e| {
                format!("starting weston for the Wayland tests (apt install weston): {e}")
            })?;
        let mut w = Weston { runtime, process, xvfb: xvfb.map(|(x, _)| x) };
        // Ready when its socket exists (or it has exited: then its log
        // says why).
        let socket = w.runtime.join(WAYLAND_DISPLAY);
        let start = Instant::now();
        while !socket.exists() {
            if let Ok(Some(status)) = w.process.try_wait() {
                return Err(format!(
                    "weston exited ({status}) before listening; see {}",
                    dir.join("weston.log").display()
                ));
            }
            if start.elapsed() > TIMEOUT {
                return Err(format!("weston did not listen within {TIMEOUT:?}"));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(w)
    }
}

impl Drop for Weston {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        if let Some(x) = &mut self.xvfb {
            let _ = x.kill();
            let _ = x.wait();
        }
        let _ = fs::remove_dir_all(&self.runtime);
    }
}

/// Starts an X server for weston's X11 backend (a seat with a keyboard
/// and a pointer) and gives it with its display name. Xvfb chooses a free
/// display itself and writes its number to the descriptor `-displayfd`
/// names (its stdout) once it accepts clients. Its log is `xvfb.log`.
fn xvfb(dir: &Path) -> Result<(std::process::Child, String)> {
    let log = fs::File::create(dir.join("xvfb.log")).map_err(|e| e.to_string())?;
    let mut child = Command::new("Xvfb")
        .args(["-displayfd", "1", "-nolisten", "tcp", "-screen", "0", "1280x800x24"])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(log)
        .spawn()
        .map_err(|e| {
            format!("starting Xvfb for the seated Wayland tests (apt install xvfb): {e}")
        })?;
    let mut number = String::new();
    if let Some(out) = child.stdout.as_mut() {
        let mut byte = [0u8; 1];
        // The number and a newline; nothing if it failed.
        while out.read(&mut byte).map_err(|e| e.to_string())? == 1 && byte[0] != b'\n' {
            number.push(char::from(byte[0]));
        }
    }
    if number.trim().is_empty() {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!("Xvfb named no display; see {}", dir.join("xvfb.log").display()));
    }
    Ok((child, format!(":{}", number.trim())))
}

/// The shared libraries in `bin` (`lib*.so`), sorted.
fn shared_libraries(bin: &Path) -> Result<Vec<PathBuf>> {
    let entries = fs::read_dir(bin).map_err(|e| format!("reading {}: {e}", bin.display()))?;
    let mut libs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("lib") && n.ends_with(".so"))
        })
        .collect();
    libs.sort();
    Ok(libs)
}

/// stdout, stderr and how the program ended, as expected.txt holds them.
fn transcript(stdout: &str, stderr: &str, code: Option<i32>, signal: Option<i32>) -> String {
    let mut out = String::from(stdout);
    if !out.is_empty() && !out.ends_with('\n') {
        out.push_str("\n-- (no newline at the end)\n");
    }
    if !stderr.is_empty() {
        out.push_str("-- stderr:\n");
        out.push_str(stderr);
        if !stderr.ends_with('\n') {
            out.push('\n');
        }
    }
    match (code, signal) {
        (Some(code), _) => out.push_str(&format!("-- exit status {code}\n")),
        (None, Some(signal)) => out.push_str(&format!("-- killed by signal {signal}\n")),
        (None, None) => out.push_str("-- ended in an unknown way\n"),
    }
    out
}

/// The pid of the Linux program a boot ran, as the kernel named it
/// (`run: <path> is pid <p>`, the `lxrun=` loop in kernel/src/lib.rs).
///
/// The log's order is not an answer to this, and reading it from there
/// was a bug: taken as the first process started with the Linux
/// personality, a forked child won whenever its start line was logged
/// before its parent's, which two CPUs make possible (CI's lx_exec,
/// where the child's line came one line early and ended the transcript
/// with its own exit status 1 in place of the program's 0).
fn run_pid(serial: &str) -> Option<&str> {
    serial.lines().find_map(|line| {
        // The kernel's own line, not a program that wrote those words
        // to stdout (`lx: pid <p> stdout: run: ...`).
        let text = line.split_once("] ").map_or(line, |(_, t)| t);
        Some(text.strip_prefix("run: ")?.split_once(" is pid ")?.1.trim())
    })
}

/// The transcript of the Linux program a boot ran (`lxrun=`), from the
/// kernel's `lx: pid <p> stdout: <line>`, `.. stderr: ..` and `lx: pid <p>
/// -- exit status <n>` lines (kernel/src/lx/state.rs), in expected.txt's
/// format: every process's output (as on a terminal they share) and the
/// program's own ending (its shell's view: a child it leaves behind, such
/// as one its death kills, is not it); None if the log does not name the
/// program (`run: <path> is pid <p>`) or has no end line for it.
pub fn transcript_from_log(serial: &str) -> Option<String> {
    transcript_skipping(serial, &[])
}

/// [`transcript_from_log`] without the log's lines at `skip`.
fn transcript_skipping(serial: &str, skip: &[usize]) -> Option<String> {
    let run = run_pid(serial)?;
    let (mut stdout, mut stderr, mut end) = (String::new(), String::new(), None);
    for (i, line) in serial.lines().enumerate() {
        if skip.contains(&i) {
            continue;
        }
        let Some((_, rest)) = line.split_once("lx: pid ") else { continue };
        let Some((pid, rest)) = rest.split_once(' ') else { continue };
        if let Some(text) = rest.strip_prefix("stdout: ") {
            stdout += text;
            stdout.push('\n');
        } else if let Some(text) = rest.strip_prefix("stderr: ") {
            stderr += text;
            stderr.push('\n');
        } else if rest.starts_with("-- ") && pid == run {
            end = Some(rest.to_string());
        }
    }
    let end = end?;
    let mut out = stdout;
    if !stderr.is_empty() {
        out += "-- stderr:\n";
        out += &stderr;
    }
    out += &end;
    out.push('\n');
    Some(out)
}

/// Lines of stderr that real Linux prints in some runs and not in others,
/// by a race inside the program itself (not gala's): the scenario's
/// transcript is recorded without them, and [`check_boot`] accepts a run
/// that prints them, naming each one it accepted. Each entry is (the
/// scenario, the end of the line, why). A line is in this list only when
/// the race has been read in the program's source and seen on Linux.
const RACY_LINES: &[(&str, &str, &str)] = &[(
    "lx_gimp_batch",
    ": gimp_flush(): error: Broken pipe",
    "GIMP 3.2 closes a plug-in's pipes when the plug-in's procedure returns \
     (gimp_plug_in_handle_proc_return), while the plug-in still writes its \
     GP_QUIT after detaching its shared memory: when the close comes first \
     the write fails with EPIPE and libgimp warns. Ubuntu 26.04's GIMP 3.2.2 \
     printed it for file-png in 1 of 11 runs of batch.sh",
)];

/// The serial log's lines (indices into `serial.lines()`) that hold
/// stderr lines [`RACY_LINES`] lists for `scenario`, each with the blank
/// line its process wrote just before it (GLib starts a warning with a
/// newline), and the lines' text.
fn racy_lines(scenario: &str, serial: &str) -> (Vec<usize>, Vec<String>) {
    let racy =
        |text: &str| RACY_LINES.iter().any(|(s, end, _)| *s == scenario && text.ends_with(end));
    let (mut skip, mut taken) = (Vec::new(), Vec::new());
    // Each process's last stderr line so far: (its index, whether blank).
    let mut last: Vec<(&str, usize, bool)> = Vec::new();
    for (i, line) in serial.lines().enumerate() {
        let Some((_, rest)) = line.split_once("lx: pid ") else { continue };
        let Some((pid, rest)) = rest.split_once(' ') else { continue };
        let Some(text) = rest.strip_prefix("stderr: ") else { continue };
        let before = last.iter().position(|(p, _, _)| *p == pid);
        if racy(text) {
            skip.push(i);
            taken.push(text.to_string());
            if let Some(at) = before
                && last[at].2
            {
                skip.push(last[at].1);
            }
        }
        match before {
            Some(at) => last[at] = (pid, i, text.is_empty()),
            None => last.push((pid, i, text.is_empty())),
        }
    }
    (skip, taken)
}

/// For a boot scenario that runs a user/lx program (`lxrun=/lx/<binary>`):
/// whether the transcript in its serial log is the program's expected.txt
/// (what real Linux printed), exactly. A program that is not a user/lx
/// test (busybox) has one transcript per scenario:
/// `user/lx/<binary>/<scenario>.txt`. Ok for other scenarios.
/// An aarch64 twin (`base`: its x64 scenario) without a transcript of
/// its own takes its x64 scenario's where that has one.
pub fn check_boot(
    scenario: &str,
    base: Option<&str>,
    cmdline: &str,
    serial: &str,
) -> std::result::Result<(), String> {
    let Some(path) = cmdline.split_whitespace().find_map(|w| w.strip_prefix("lxrun=")) else {
        return Ok(());
    };
    let binary = path.rsplit('/').next().unwrap_or(path);
    let test = binary.strip_suffix("-pie").unwrap_or(binary);
    // A test run where Linux answers otherwise (gtk_test under X11:
    // `lx_gtk_x11`) has its own transcript beside expected.txt.
    let dir = root().join("user/lx").join(test);
    let scenario = match base {
        Some(b)
            if !dir.join(format!("{scenario}.txt")).exists()
                && dir.join(format!("{b}.txt")).exists() =>
        {
            b
        }
        _ => scenario,
    };
    let own = dir.join(format!("{scenario}.txt"));
    let expected_path = if test.ends_with("_test") && !own.exists() {
        root().join("user/lx").join(test).join("expected.txt")
    } else {
        root().join("user/lx").join(test).join(format!("{scenario}.txt"))
    };
    let want = fs::read_to_string(&expected_path)
        .map_err(|e| format!("reading {}: {e}", expected_path.display()))?;
    let Some(got) = transcript_from_log(serial) else {
        return Err(format!("{binary}: no `lx: pid N -- exit status` line in the log"));
    };
    let (got, taken) = measured(&got);
    for line in &taken {
        eprintln!("xtask: {scenario}: {line}");
    }
    if got == want {
        return Ok(());
    }
    let (skip, taken) = racy_lines(scenario, serial);
    if !skip.is_empty()
        && transcript_skipping(serial, &skip).is_some_and(|t| measured(&t).0 == want)
    {
        for line in &taken {
            eprintln!(
                "xtask: {scenario}: accepted a line real Linux prints in some runs only \
                 (lx_expect.rs RACY_LINES): {line}"
            );
        }
        return Ok(());
    }
    Err(format!(
        "{binary}'s transcript differs from {} (- expected, + actual):\n{}",
        expected_path.display(),
        diff(&want, &got)
    ))
}

/// A Windows scenario that runs a Linux test's source built for Windows
/// (user/llama_win_test: user/lx/llama_test/main.c with mingw-w64), and
/// the lines of that test's expected.txt (real Linux's) its output must
/// hold: from the first line that begins with `from` to the first after
/// it that begins with `to`, in order, with no other line of the
/// program's between them. What differs by nature is outside them (the
/// Windows driver's build on the device line; cmd's exit, not lx's
/// `-- exit status`).
struct WindowsTwin {
    scenario: &'static str,
    test: &'static str,
    from: &'static str,
    to: &'static str,
}

/// `llama_win_vulkan`: llama.cpp for Windows generating the tokens
/// `lx_llama_vulkan` generates -- the prompt's token IDs, each of the 32
/// tokens greedy decoding chose, the text.
const WINDOWS_TWINS: &[WindowsTwin] = &[WindowsTwin {
    scenario: "llama_win_vulkan",
    test: "llama_test",
    from: "prompt: ",
    to: "text: ",
}];

/// Whether `line` of the serial log is the kernel's or xtask's own (a
/// log line, `[info ] ...`; a gap ledger row, `ledger: {...}`, written
/// when the gap first happens, in the middle of a program's output;
/// xtask's notes) rather than a Windows program's output, which reaches
/// the log as the program wrote it.
fn is_kernel_line(line: &str) -> bool {
    ["[info ]", "[warn ]", "[error]", "[debug]", "[trace]", "ledger: ", "xtask: "]
        .iter()
        .any(|p| line.starts_with(p))
}

/// A [`WindowsTwin`]'s lines checked in `serial`; Ok for any other
/// scenario. Its `measured:` line is printed, as `check_boot` prints a
/// Linux program's.
pub fn check_windows_twin(scenario: &str, serial: &str) -> std::result::Result<(), String> {
    let Some(twin) = WINDOWS_TWINS.iter().find(|t| t.scenario == scenario) else {
        return Ok(());
    };
    let path = root().join("user/lx").join(twin.test).join("expected.txt");
    let expected =
        fs::read_to_string(&path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    windows_twin_lines(twin, &expected, serial)
        .map_err(|e| format!("{scenario}: {e} (the Linux lines are {})", path.display()))
}

fn windows_twin_lines(
    twin: &WindowsTwin,
    expected: &str,
    serial: &str,
) -> std::result::Result<(), String> {
    let lines: Vec<&str> = expected.lines().collect();
    let start = lines
        .iter()
        .position(|l| l.starts_with(twin.from))
        .ok_or_else(|| format!("{} has no line beginning {:?}", twin.test, twin.from))?;
    let end = lines[start..]
        .iter()
        .position(|l| l.starts_with(twin.to))
        .map(|i| start + i)
        .ok_or_else(|| format!("{} has no line beginning {:?}", twin.test, twin.to))?;
    let want = &lines[start..=end];
    let program: Vec<&str> =
        serial.lines().map(|l| l.trim_end_matches('\r')).filter(|l| !is_kernel_line(l)).collect();
    for line in program.iter().filter(|l| l.starts_with(MEASURED_PREFIX)) {
        eprintln!("xtask: {}: {line}", twin.scenario);
    }
    let Some(at) = program.iter().position(|l| *l == want[0]) else {
        return Err(format!(
            "the program printed no {:?} line (want {:?}, Linux's)",
            twin.from.trim_end(),
            want[0]
        ));
    };
    let got: Vec<&str> = program[at..].iter().take(want.len()).copied().collect();
    if got == want {
        return Ok(());
    }
    Err(format!(
        "its lines differ from Linux's (- Linux, + Windows):\n{}",
        diff(&(want.join("\n") + "\n"), &(got.join("\n") + "\n"))
    ))
}

/// A line diff (longest common subsequence): ` ` kept, `-` expected only,
/// `+` actual only.
fn diff(expected: &str, actual: &str) -> String {
    let a: Vec<&str> = expected.lines().collect();
    let b: Vec<&str> = actual.lines().collect();
    // lcs[i][j]: the common subsequence's length of a[i..] and b[j..].
    let mut lcs = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for i in (0..a.len()).rev() {
        for j in (0..b.len()).rev() {
            lcs[i][j] =
                if a[i] == b[j] { lcs[i + 1][j + 1] + 1 } else { lcs[i + 1][j].max(lcs[i][j + 1]) };
        }
    }
    let (mut i, mut j) = (0, 0);
    let mut out = String::new();
    while i < a.len() || j < b.len() {
        if i < a.len() && j < b.len() && a[i] == b[j] {
            out.push_str(&format!("  {}\n", a[i]));
            i += 1;
            j += 1;
        } else if i < a.len() && (j == b.len() || lcs[i + 1][j] >= lcs[i][j + 1]) {
            out.push_str(&format!("- {}\n", a[i]));
            i += 1;
        } else {
            out.push_str(&format!("+ {}\n", b[j]));
            j += 1;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const TWIN: WindowsTwin =
        WindowsTwin { scenario: "s", test: "t", from: "prompt: ", to: "text: " };
    const LINUX: &str =
        "head\nprompt: \"a\", 1 tokens: 1\ntoken 1: 2 \"b\"\ntext: \"ab\"\nllama_test: done\n";

    #[test]
    fn windows_twin_takes_the_lines_from_prompt_to_text() {
        let serial = "[info ] run: begin x.exe\r\nhead but other\nprompt: \"a\", 1 tokens: 1\n\
                      [info ] process: something\r\nledger: {\"service\":\"x\"}\n\
                      token 1: 2 \"b\"\r\ntext: \"ab\"\n\
                      measured: 1 ms\nllama_test: done\n";
        assert_eq!(windows_twin_lines(&TWIN, LINUX, serial), Ok(()));
    }

    #[test]
    fn windows_twin_says_what_differs() {
        let serial = "prompt: \"a\", 1 tokens: 1\ntoken 1: 3 \"c\"\ntext: \"ac\"\n";
        let e = windows_twin_lines(&TWIN, LINUX, serial).unwrap_err();
        assert!(e.contains("- token 1: 2 \"b\"") && e.contains("+ token 1: 3 \"c\""), "{e}");
        let e = windows_twin_lines(&TWIN, LINUX, "nothing\n").unwrap_err();
        assert!(e.contains("no \"prompt:\" line"), "{e}");
    }

    #[test]
    fn windows_twins_name_scenarios_and_linux_tests() {
        for t in WINDOWS_TWINS {
            let expected = root().join("user/lx").join(t.test).join("expected.txt");
            let text = fs::read_to_string(&expected).unwrap();
            assert!(text.lines().any(|l| l.starts_with(t.from)), "{}", t.test);
            assert!(text.lines().any(|l| l.starts_with(t.to)), "{}", t.test);
            assert!(crate::scenarios().iter().any(|s| s.name == t.scenario), "{}", t.scenario);
        }
    }

    #[test]
    fn transcript_from_a_boot_log() {
        let log = "[info ] run: /lx/hello_test is pid 4\n\
                   [info ] process hello_test (pid 4, session 1): starting at 0x401000\n\
                   [info ] lx: pid 4 stdout: hello\n\
                   [info ] lx: pid 4 stderr: oops\n\
                   [info ] lx: pid 4 stdout: \n\
                   [info ] lx: pid 4 -- exit status 44\n";
        assert_eq!(
            transcript_from_log(log).unwrap(),
            "hello\n\n-- stderr:\noops\n-- exit status 44\n"
        );
        assert_eq!(transcript_from_log("[info ] lx: pid 4 stdout: x\n"), None);
    }

    /// A child left behind ends after the program (its parent-death
    /// signal): the transcript has its output, not its ending.
    #[test]
    fn transcript_ends_with_the_programs_ending() {
        let log = "[info ] run: /lx/gtk_test is pid 4\n\
                   [info ] process gtk_test (pid 4, session 1): starting at 0x7ffe, personality linux\n\
                   [info ] lx: pid 4 fork: child pid 52 (1 pages shared)\n\
                   [info ] process gtk_test (pid 52, session 1): starting at 0x7ffd, personality linux\n\
                   [info ] lx: pid 52 stderr: from the child\n\
                   [info ] lx: pid 4 stdout: ok\n\
                   [info ] lx: pid 4 -- exit status 0\n\
                   [info ] lx: pid 52 -- killed by signal 9\n";
        assert_eq!(
            transcript_from_log(log).unwrap(),
            "ok\n-- stderr:\nfrom the child\n-- exit status 0\n"
        );
    }

    /// A child's start line can be logged before its parent's: it runs
    /// at once, on another CPU, and the two CPUs' lines interleave.
    /// Which process the run is comes from the kernel's `run:` line and
    /// not from that order, which is what CI's lx_exec read (the log of
    /// that run, shortened): the child's exit status 1 ended the
    /// transcript where the program's 0 belonged, and nothing else in
    /// the 92 lines differed.
    #[test]
    fn the_runs_pid_is_not_read_from_the_logs_order() {
        let log = "[info ] run: /lx/exec_test is pid 4\n\
                   [info ] lx: pid 4 stdout: -- process calls\n\
                   [info ] lx: pid 4 fork: child pid 12 (9 pages shared)\n\
                   [info ] process exec_test (pid 12, session 1): starting at 0x40123a, personality linux\n\
                   [info ] process exec_test (pid 4, session 1): starting at 0x4026a4, personality linux\n\
                   [info ] lx: pid 12 -- exit status 1\n\
                   [info ] lx: pid 4 stdout: exec_test: ok\n\
                   [info ] lx: pid 4 -- exit status 0\n";
        assert_eq!(run_pid(log), Some("4"));
        assert_eq!(
            transcript_from_log(log).unwrap(),
            "-- process calls\nexec_test: ok\n-- exit status 0\n"
        );
        // A program that writes the kernel's words is not the kernel.
        let stdout_says = "[info ] lx: pid 4 stdout: run: /lx/other is pid 9\n";
        assert_eq!(run_pid(stdout_says), None);
    }

    /// GIMP's own race (RACY_LINES): the plug-in's warning and the blank
    /// line its process wrote before it are taken out, for its scenario
    /// only, wherever the other processes' lines fall (the log of a CI
    /// run's arm_lx_gimp_batch, shortened).
    #[test]
    fn racy_lines_are_taken_out_for_their_scenario() {
        let log = "[info ] run: /lx/sh is pid 4\n\
                   [info ] process sh (pid 4, session 1): starting at 0x1000, personality linux\n\
                   [info ] lx: pid 36 stderr: GIMP-Warning: Welcome to GIMP 3.2.2!\n\
                   [info ] lx: pid 36 stderr: \n\
                   [info ] lx: pid 108 stderr: \n\
                   [info ] lx: pid 36 stderr: PNG image-Warning: Operation not supported\n\
                   [info ] lx: pid 108 stderr: (file-png:108): LibGimp-WARNING **: 13:38:12.259: file-png: gimp_flush(): error: Broken pipe\n\
                   [info ] lx: pid 36 stderr: \n\
                   [info ] lx: pid 4 stdout: done\n\
                   [info ] lx: pid 4 -- exit status 0\n";
        let want = "done\n-- stderr:\nGIMP-Warning: Welcome to GIMP 3.2.2!\n\n\
                    PNG image-Warning: Operation not supported\n\n-- exit status 0\n";
        let (skip, taken) = racy_lines("lx_gimp_batch", log);
        assert_eq!(skip, [6, 4]);
        assert_eq!(taken.len(), 1);
        assert!(taken[0].starts_with("(file-png:108)"), "{taken:?}");
        assert_eq!(transcript_skipping(log, &skip).unwrap(), want);
        assert_ne!(transcript_from_log(log).unwrap(), want);
        assert_eq!(racy_lines("lx_inkscape_batch", log), (vec![], vec![]));
    }

    #[test]
    fn measured_lines_are_taken_out_of_the_comparison() {
        let serial = "[info ] run: /lx/llama_test is pid 4\n\
                      [info ] lx: pid 4 stdout: token 1: 432 \",\"\n\
                      [info ] lx: pid 4 stdout: measured: prompt 5 tokens in 17.0 ms\n\
                      [info ] lx: pid 4 stdout: done\n\
                      [info ] lx: pid 4 -- exit status 0\n";
        let got = transcript_from_log(serial).unwrap();
        let (kept, taken) = measured(&got);
        assert_eq!(kept, "token 1: 432 \",\"\ndone\n-- exit status 0\n");
        assert_eq!(taken, ["measured: prompt 5 tokens in 17.0 ms"]);
        // Only a line that begins with it.
        assert!(measured("a measured: x\n").1.is_empty());
    }

    #[test]
    fn named_tests_are_the_arguments_that_are_not_options() {
        let args: Vec<String> =
            ["--record", "llama_test", "--runs", "3", "radv_test", "--no-build"]
                .iter()
                .map(|s| s.to_string())
                .collect();
        assert_eq!(named_tests(&args), ["llama_test", "radv_test"]);
        assert!(named_tests(&["--runs=2".to_string()]).is_empty());
    }

    #[test]
    fn diff_marks_changed_lines() {
        let d = diff("a\nb\nc\n", "a\nB\nc\nd\n");
        assert_eq!(d, "  a\n- b\n+ B\n  c\n+ d\n");
        assert_eq!(diff("x\n", "x\n"), "  x\n");
    }

    #[test]
    fn runs_argument() {
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(runs_arg(&args(&[])).unwrap(), 1);
        assert_eq!(runs_arg(&args(&["--record", "--runs", "5"])).unwrap(), 5);
        assert_eq!(runs_arg(&args(&["--runs=3"])).unwrap(), 3);
        assert!(runs_arg(&args(&["--runs", "0"])).is_err());
        assert!(runs_arg(&args(&["--runs"])).is_err());
    }

    #[test]
    fn transcript_records_how_it_ended() {
        assert_eq!(transcript("hi\n", "", Some(44), None), "hi\n-- exit status 44\n");
        assert_eq!(
            transcript("x", "oops", None, Some(11)),
            "x\n-- (no newline at the end)\n-- stderr:\noops\n-- killed by signal 11\n"
        );
    }

    /// Every test program has its expected transcript checked in.
    #[test]
    fn every_test_has_expected_output_and_binaries() {
        let lx = root().join("user/lx");
        let tests = tests(&lx).unwrap();
        assert!(tests.len() >= 15, "{tests:?}");
        for t in tests {
            assert!(lx.join(&t).join("expected.txt").exists(), "{t}: no expected.txt");
            assert!(lx.join("bin").join(&t).exists(), "{t}: no binary in user/lx/bin");
            assert!(lx.join("bin").join(format!("{t}-pie")).exists(), "{t}: no -pie binary");
        }
    }
}
