//! gala in WebAssembly (ROADMAP WA; docs/GALA_WEB.md): `cargo xtask wasm`
//! builds the kernel library's `web` platform for wasm32-unknown-unknown
//! (the top-level `wasm/` crate), `wasm-test` boots it in Node and checks
//! its scenarios (WASM_SCENARIOS) the way the QEMU boots are checked,
//! `wasm-serve` serves it to a browser, and `wasm-page` writes the page
//! bundle the website publishes (docs/GALA_WEB.md "The published page").
//!
//! wasm-test drives `wasm/js/node-run.mjs` over its standard input and
//! output: the kernel's log comes on its standard error (kept as
//! `target/wasm/<scenario>.log`), and each command xtask writes (a line)
//! gets one reply line:
//!
//! | command | reply |
//! |---|---|
//! | `pointer <x> <y> <buttons>` | `taken` once the kernel's input thread read it |
//! | `key <DOM code> <down\|up>` | `taken` |
//! | `wheel <notches>` | `taken` |
//! | `frame <file>` | `frame <w>x<h> flushes <n>`: the Test frame as a PPM in `<file>` |
//! | `dump` | `dumped`: the kernel wrote its state dump to the log |
//! | `end` | `ended`: the end-of-run report (the ledger, the clock) is in the log |
//! | `bridge <METHOD> <port> <path> [<file>]` | `bridged <status> <bytes> <title>` (or whether the body is `<file>`'s), or `not bridged <failure> <why>` |
//!
//! or `error <why>`. The log and the replies are two pipes, read by two
//! threads of xtask's, so a reply can reach xtask before the lines
//! written ahead of it do: for `dump` and `end`, whose replies promise
//! lines in the log, node-run first writes `web: page: command <n>
//! answered; the log is whole up to here` (n counting the command lines
//! from 1), and xtask reads the log up to that line before it goes on
//! (`NodeRun::ask_logged`).
//!
//! A screen check's QEMU monitor input (`mouse_move`, `mouse_button`,
//! `sendkey`) is translated into these by `web_input`, so
//! one ScreenCheck serves QEMU and WebAssembly alike: the input reaches the
//! desktop through SESSION_INPUT's path (`nt::desktop::inject`), as a
//! browser's DOM events do.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use super::{
    BOOT_OK_MARKER, PIXELS_WAIT, PixelCheck, Result, Scenario, ScreenCheck, ScreenStep,
    XTASK_STOPS, cargo, check_pixels, ppm_to_png, read_ppm, root, screen_check, target_dir,
};

pub const WASM_TARGET: &str = "wasm32-unknown-unknown";

/// The scenarios wasm-test runs: `cmdline` is the web boot's command line
/// (what `gala_boot` reads, as the kernel's), `expect` the lines its log
/// must have (with `xtask: screen ok` once its SCREEN_SCENARIOS check
/// passed). A scenario with `run=` gets the program's bundle (`bundle`:
/// the program and the modules its gala-um scenario has) and ends when
/// the program does: `exit_status` is node-run's, the program's status.
pub(crate) const WASM_SCENARIOS: &[Scenario] = &[
    Scenario {
        // ROADMAP WA milestone 1: the kernel's NT layer and its desktop built
        // for WebAssembly, booted in Node: the console session's desktop
        // shown by a Test frame in shared memory, and desktop_at_boot's
        // screen check (DESKTOP_AT_BOOT_SCREEN: the taskbar, the start menu
        // from the Windows key and from a click) with its input brought
        // through SESSION_INPUT's path, as a browser page brings its DOM
        // events.
        name: "wasm_desktop",
        cmdline: "presenter=test",
        exit_status: XTASK_STOPS,
        expect: &[
            BOOT_OK_MARKER,
            "presenter: test frame for session 1: 1280x800",
            "desktop: session 1 is live",
            "web: input thread reads the page's input",
            "xtask: screen ok",
            "desktop: clock: ",
        ],
    },
    Scenario {
        // ROADMAP WA milestone 2 step 10: a program's x86-64 code run by the
        // interpreter in WebAssembly, its file from the bundle.
        name: "wasm_hello",
        cmdline: "presenter=none run=hello.exe",
        exit_status: 0,
        expect: &[
            "web: bundle: 1 of 1 files added",
            "Hello from user mode!",
            "process hello.exe (pid 4) exited with status 0x00000000",
            "run: hello.exe finished with status 0x00000000",
            "x64emu: hello.exe: ",
        ],
    },
    Scenario {
        // ROADMAP WA milestone 4: programs started from the desktop on the
        // page, from its bundle (PAGE_PROGRAMS) and interpreted
        // (WASM_LAUNCH_SCREEN): the start menu's Hello window tile,
        // Win+E's File Explorer, the Task Manager tile.
        name: "wasm_launch",
        cmdline: "presenter=test",
        exit_status: XTASK_STOPS,
        expect: &[
            "desktop: start menu starts Hello window: C:\\gala\\gui_test.exe",
            // A console program waits for its console window (Windows
            // makes the console before the program runs).
            "desktop: C:\\gala\\gui_test.exe waits for its console window",
            "desktop: started C:\\gala\\gui_test.exe (pid",
            ") in its console window (console ",
            "desktop: shown window 'gala window' by gui_test.exe",
            "gui_test: painted",
            "desktop: start menu starts Task Manager: C:\\Windows\\System32\\Taskmgr.exe",
            "(Taskmgr.exe) lists the processes",
            "desktop: shown window 'Task Manager' by Taskmgr.exe",
            "desktop: Win+E: File Explorer",
            "desktop: shown window 'This PC' by explorer.exe",
            "xtask: screen ok",
        ],
    },
    Scenario {
        // ROADMAP WA milestone 4: Task Manager's refresh on the page
        // (WASM_TASKMGR_SCREEN): started from its start menu tile and
        // kept open for ten of its one-second refreshes, which the
        // kernel's `tasks:` line times (how often it lists the
        // processes, what its threads ran per listing, what a listing
        // took).
        name: "wasm_taskmgr",
        cmdline: "presenter=test",
        exit_status: XTASK_STOPS,
        expect: &[
            "desktop: start menu starts Task Manager: C:\\Windows\\System32\\Taskmgr.exe",
            "desktop: shown window 'Task Manager' by Taskmgr.exe",
            "(Taskmgr.exe) listed the processes 10 times: the last 9 every ",
            "xtask: screen ok",
        ],
    },
    Scenario {
        // ROADMAP WA milestone 5: busybox-w32's commands in the page's
        // Command Prompt (BUSYBOX_CMD_SCREEN; GALA_WEB "The page's Command
        // Prompt"): the page bundle's busybox.exe and its applets' hard
        // links in C:\Program Files\BusyBox, on the machine's Path, typed
        // at by name as on Windows after `busybox --install`.
        name: "wasm_busybox_cmd",
        cmdline: "presenter=test",
        exit_status: XTASK_STOPS,
        expect: &[
            "web: bundle: registry keys of busybox.regseed loaded",
            "web: bundle: 180 of 180 hard links to C:\\Program Files\\BusyBox\\busybox.exe in C:\\Program Files\\BusyBox",
            "process: the logon's Path=C:\\Windows\\system32;C:\\Windows;C:\\Program Files\\BusyBox (Session Manager\\Environment)",
            "desktop: start menu starts Command Prompt: C:\\Windows\\System32\\cmd.exe; command \
             line \"C:\\Windows\\System32\\cmd.exe\"; in C:\\Users\\gala\\",
            "ProgramData",
            "count=5",
            "1:galaxy",
            "sum=42",
            "applets=181",
            "'nosuch' is not recognized as an internal or external command,",
            "xtask: screen ok",
        ],
    },
    Scenario {
        // ROADMAP SM step 2 on the page: the start menu's Command Prompt,
        // gala's cmd.exe interpreted in its console window, typed at
        // (CMD_PROMPT_SCREEN, as `cmd_prompt` on QEMU): `ver`, `dir`, `cd
        // ..`, a program run from the prompt and its exit code, `exit 3`.
        name: "wasm_cmd",
        cmdline: "presenter=test",
        exit_status: XTASK_STOPS,
        expect: &[
            "desktop: typing goes to the start menu's search",
            "desktop: start menu starts Command Prompt: C:\\Windows\\System32\\cmd.exe; command \
             line \"C:\\Windows\\System32\\cmd.exe\"; in C:\\Users\\gala\\",
            "desktop: typing goes to window ",
            "Microsoft Windows [Version 10.0.26100.1]",
            "gala's own cmd.exe, written from Microsoft's documentation.",
            " Volume Serial Number is ",
            " Directory of C:\\Users\\gala",
            " Dir(s) ",
            "C:\\Users>",
            "level 5",
            "exited with status 0x00000005",
            "exited with status 0x00000003",
            "xtask: screen ok",
        ],
    },
    Scenario {
        // A start menu entry with arguments on the page, as QEMU's
        // `start_menu_args` (START_MENU_ARGS_SCREEN): the "Arguments
        // test" tile starts args_test.exe from the bundle (QEMU's
        // scenario's files: WASM_FILES_OF) with the tile's arguments in
        // its console window, interpreted.
        name: "wasm_start_menu_args",
        cmdline: "presenter=test",
        exit_status: XTASK_STOPS,
        expect: &[
            "desktop: start menu starts Arguments test: C:\\gala\\args\\args_test.exe; command \
             line \"C:\\gala\\args\\args_test.exe\" alpha \"beta gamma\"; in C:\\gala\\args\\",
            "args_test: ok",
            "xtask: screen ok",
        ],
    },
    Scenario {
        // ROADMAP WA milestone 4: a GUI program on the canvas: gui_test's
        // window on the console session's desktop, interpreted, with
        // gui_test_headless's screen check (GUI_TEST_SCREEN: its window,
        // the start menu, clicks, keys, menus, a combo box, a tooltip,
        // the window menu, the close button) through the page's input.
        name: "wasm_gui_test",
        cmdline: "presenter=test wallpaper=night run=gui_test.exe",
        exit_status: 0,
        expect: &[
            "desktop: session 1 is live (1280x800), shown by test",
            "presenter: test frame for session 1: 1280x800 at",
            "gui_test: painted",
            "gui_test: click",
            "gui_test: typed hi",
            "gui_test: keys typed while busy came in order",
            "gui_test: menu 202",
            "gui_test: combo picked Blue",
            "gui_test: window menu Mark",
            "xtask: screen ok",
            "gui_test: ok",
            "run: gui_test.exe finished with status 0x00000000",
            "x64emu: gui_test.exe: ",
        ],
    },
    Scenario {
        // ROADMAP WA milestone 4: a Linux program the bundle does not carry
        // fails to start and says why, and the page gets no status.
        name: "wasm_lxrun_missing",
        cmdline: "presenter=none lxrun=/lx/missing_test",
        exit_status: 255,
        expect: &[
            "run: begin /lx/missing_test",
            "run: cannot start /lx/missing_test: not in the bundle",
            "run: end /lx/missing_test",
            "web: end of run: the page's Linux program /lx/missing_test did not start",
            "web: page: run= ended with status 0xffffffff",
        ],
    },
    Scenario {
        // HTTP carried by the host (nt::hosthttp, wasm/js/http.mjs): WinHTTP
        // and WinINet requests made by the page's fetch, against
        // node-run's test server (`{http_port}`): a GET with its length, a
        // 404, a POST with a header and a body echoed, a redirect
        // followed, a HEAD, a port nobody listens on refused at the send,
        // and WinINet's InternetOpenUrlW. The server is named
        // `hosthttp.test`, which node-run's fetch reaches at 127.0.0.1: a
        // loopback host is gala's own machine, whose requests go to its
        // sockets instead (wasm_revocation_test). The platform's loopback
        // stack is up beside it (sockets on 127.0.0.1 and ::1, no route
        // off the machine).
        name: "wasm_hosthttp",
        cmdline: "presenter=none run=hosthttp_test.exe args={http_port}",
        exit_status: 0,
        expect: &[
            "web: network: the loopback stack is up (127.0.0.1/8, ::1); no network card, no route off the machine",
            "web: page: test server: GET /hello (0 body bytes)",
            "web: page: test server: POST /echo (4 body bytes)",
            "web: page: test server: GET /redirect (0 body bytes)",
            "web: page: test server: HEAD /hello (0 body bytes)",
            "web: page: http: http://hosthttp.test:",
            " is reached at 127.0.0.1:",
            "http: GET http://hosthttp.test:",
            "/hello (host): 200 OK, 20 body bytes",
            "/missing (host): 404 Not Found, 13 body bytes",
            "http: GET http://hosthttp.test:1/: the browser gave no answer this page may read",
            "web: page: http: GET http://hosthttp.test:1/ not carried (failure -1)",
            "hosthttp_test: ok",
            "run: hosthttp_test.exe finished with status 0x00000000",
        ],
    },
    Scenario {
        // QEMU's `imagetrim_always` on the page, where the livelock it
        // guards against was seen (conhost faulting on one gdi32 page for
        // ever while the page's low mark was all of its memory): every
        // fault trims image pages, and imagetrim_test's loads across its
        // DLL's page boundaries still complete (nt::section `FaultHolds`).
        name: "wasm_imagetrim_always",
        cmdline: "presenter=none image_trim=always run=imagetrim_test.exe",
        exit_status: 0,
        expect: &["section: image_trim=always", "section: dropped", "imagetrim_test: ok"],
    },
    Scenario {
        // ROADMAP WA "Networking": Nginx on the web, started as QEMU's
        // `nginx` scenario starts it (one process, its page on port 7),
        // beside nginx_client_test, whose WinHTTP requests to 127.0.0.1
        // go over gala's loopback stack (a loopback host is this
        // machine's: ARCHITECTURE "HTTP carried by the host"): the page,
        // the rewrite, a 404, a HEAD.
        name: "wasm_nginx",
        cmdline: "presenter=none cpus=2 start=nginx.exe \
                  start_args=-p%20C:/nginx/%20-c%20conf/nginx.conf \
                  run=nginx_client_test.exe args=7",
        exit_status: 0,
        expect: &[
            "start: nginx.exe (pid ",
            "using the \"select\" event method",
            "nginx/1.30.6",
            "http: http://127.0.0.1:7 is this machine (a loopback host)",
            "nginx_client_test: Nginx answered at try ",
            "nginx_client_test: Server: nginx/1.30.6",
            "nginx_client_test: GET / 200, ",
            "nginx_client_test: ok",
            "run: nginx_client_test.exe finished with status 0x00000000",
        ],
    },
    Scenario {
        // The bridge (ARCHITECTURE "The web platform", the bridge): Nginx
        // with the page's configuration (nginx-web.conf: its page on port
        // 80, the access log in C:\nginx\logs), and requests to it made as
        // the page's service worker makes them for a tab of the visitor's
        // browser (BRIDGE_CHECKS: node-run's `bridge`), over gala's
        // loopback TCP: the page, the rewrite, a HEAD, a 404, and three
        // the kernel refuses.
        name: "wasm_nginx_bridge",
        cmdline: "presenter=none cpus=2 start=nginx.exe \
                  start_args=-p%20C:/nginx/%20-c%20conf/nginx-web.conf",
        exit_status: XTASK_STOPS,
        expect: &[
            "web: bridge: up (4 requests at once",
            "start: nginx.exe (pid ",
            "web: bridge: GET 80 /: 200, 896 body bytes in ",
            "web: page: bridge: GET :80/: 200, 896 bytes in ",
            "web: bridge: HEAD 80 /: 200, 0 body bytes in ",
            "web: bridge: GET 80 /nope: 404, ",
            "web: bridge: GET 80 /nginx.exe: 200, 7480832 body bytes in ",
            " refused (only GET and HEAD are bridged): \"POST 80 /\"",
            " refused (the target is not a path): \"GET 80 http://example.org/\"",
            "web: bridge: GET 81 /: nothing listens on that port of 127.0.0.1",
            "xtask: bridge ok",
        ],
    },
    Scenario {
        // An extra package the page fetches when the visitor asks for it
        // (GALA_WEB "Packages"): the page boots with its own bundle and no
        // Nginx, offering the package (`packages=nginx`, node-run's
        // --packages, as page.mjs offers it); the start menu's "Web server
        // (Nginx)" tile asks the page for it through the web block, the
        // harness fetches it as the page does (package.mjs), checks its
        // SHA-256 and hands it over, the kernel installs it and the tile
        // starts Nginx with its arguments (nginx-web.conf: port 80); the
        // bridge then serves its page. The tile again starts a second
        // nginx.exe, as Windows' would, which cannot have port 80 and
        // ends saying so; the first still serves (PACKAGE_CHECKS).
        name: "wasm_nginx_package",
        cmdline: "presenter=test cpus=2",
        exit_status: XTASK_STOPS,
        expect: &[
            "web: the page offers packages: nginx",
            "desktop: start menu: Web server (Nginx) is not installed: the page's package nginx \
             is asked for",
            "web: package nginx: asked for by the start menu (session 1, its tile \"Web server \
             (Nginx)\"): request 1 to the page",
            "web: page: package nginx: asked for by gala (request 1)",
            "web: page: package nginx: fetching ",
            " bytes from http://127.0.0.1:",
            "web: package nginx: the page is fetching it (request 1)",
            "SHA-256 ok",
            "web: package nginx: the page checked it against its manifest and hands it over",
            " files added (",
            "web: package nginx: installed (",
            "web: package nginx: installed for the start menu's \"Web server (Nginx)\" \
             (request 1); it starts now",
            "desktop: start menu starts Web server (Nginx): C:\\nginx\\nginx.exe; command line \
             \"C:\\nginx\\nginx.exe\" -p C:/nginx/ -c conf/nginx-web.conf",
            "web: page: package nginx: installed ",
            "web: bridge: GET 80 /: 200, 896 body bytes in ",
            "desktop: start menu starts Web server (Nginx): C:\\nginx\\nginx.exe; command line",
            "bind() to 0.0.0.0:80 failed",
            "still could not bind()",
            "process nginx.exe (pid ",
            "exited with status 0x00000001",
            "xtask: package ok",
        ],
    },
    Scenario {
        // The same package with a SHA-256 in the manifest that is not its
        // own: the tile asks for it, the page refuses it, saying why, and
        // hands the kernel nothing; the kernel hears why and the tile's
        // bar turns red, the notification saying the download is not what
        // the manifest says (no Nginx: the bridge finds nothing on port
        // 80).
        name: "wasm_package_refused",
        cmdline: "presenter=test cpus=2",
        exit_status: XTASK_STOPS,
        expect: &[
            "web: package nginx: asked for by the start menu",
            "web: page: package nginx: fetching ",
            "web: page: package nginx: refused: its SHA-256 is ",
            ", the manifest says 0000",
            "web: package nginx: the page did not install it: the download is not what the \
             page's manifest says (request 1, failure 3",
            "web: bridge: GET 80 /: nothing listens on that port of 127.0.0.1",
            "xtask: package ok",
        ],
    },
    Scenario {
        // Nginx's normal mode on the web (QEMU's `nginx_master`): the
        // master starts a worker process (CreateProcess), which serves
        // the page.
        name: "wasm_nginx_master",
        cmdline: "presenter=none cpus=2 start=nginx.exe \
                  start_args=-p%20C:/nginx/%20-c%20conf/nginx-master.conf \
                  run=nginx_client_test.exe args=7",
        exit_status: 0,
        expect: &[
            "start worker process",
            "nginx_client_test: GET / 200, ",
            "nginx_client_test: ok",
            "run: nginx_client_test.exe finished with status 0x00000000",
        ],
    },
];

/// gala-um programs also run as wasm scenarios (`wasm_<name>`, ROADMAP WA
/// milestone 3's seed): their scenario's command line with
/// `presenter=none`, their expected lines (those a kernel's boot alone
/// prints left out, as for gala-um) and the interpreter's report line;
/// node-run's exit status is the one the scenario expects of the program
/// (`expected_exit`). Every one runs on two of gala's processors
/// (`cpus=2`, `program_scenario`). Add a program as it passes. Each costs about half a
/// second (a Node and a boot of its own). The socket programs
/// (afd_poll_test, ipv6_test, udp_test, sshfwd_test, noroute_test) run on
/// the platform's loopback stack, as in gala-um (ARCHITECTURE "The web
/// platform", the network), and so does revocation_test, whose CRLs its
/// own server serves on 127.0.0.1, which WinHTTP reaches over those
/// sockets (a loopback host is this machine, not the page's fetch:
/// ARCHITECTURE "HTTP carried by the host"). Left out: access_test (needs
/// the galatest account `um_command` makes), smpmem_test
/// (passes, in 11 s), cas16_test (fails: WebAssembly's atomics stop at 8
/// bytes, so the interpreter's CMPXCHG16B holds a striped lock that the
/// other thread's LOCK XADD and plain stores do not take; ARCHITECTURE
/// "The x86-64 interpreter", limits).
pub(crate) const WASM_PROGRAMS: &[&str] = &[
    "crash",
    "abi_test",
    "actctx_test",
    "advapi32_test",
    "afd_poll_test",
    "apc_test",
    "args_test",
    "chain_test",
    "async_test",
    "caps_test",
    "clusapi_test",
    "browser_api_test",
    "busybox",
    "combase_test",
    "comdlg32_test",
    "console_test",
    "context_test",
    "cow_test",
    "cpus_test",
    "cxx_throw",
    "d3dkmt_test",
    "dbghelp_test",
    "dir_test",
    "dpapi_test",
    "etw_test",
    "etwarm_test",
    "etwfields_test",
    "etwlock_test",
    "etwraw_test",
    "exception_test",
    "file_test",
    "filemap_test",
    "fpu_test",
    "gdi32_test",
    "gpu_stub_test",
    "guard_test",
    "hardlink_test",
    "iat_ret_test",
    "iat_unwind_test",
    "image_test",
    "import_cost_test",
    "import_strings_test",
    "import_test",
    "ioapc_test",
    "iocp_test",
    "iphlpapi_test",
    "ipv6_test",
    "isa_test",
    "kernel32_clr_test",
    "kernel32_env_test",
    "kernel32_file_test",
    "kernel32_locale_test",
    "kernel32_misc_test",
    "kernel32_pool_test",
    "kernel32_py_test",
    "kernel32_sys_test",
    "kernel32_sync_test",
    "kernel32_system_test",
    "kernel32_thread_test",
    "keyed_event_test",
    "kuser_test",
    "ledger_test",
    "loader_test",
    "lock_test",
    "manifest_test",
    "metrics_test",
    "missing_import_test",
    "moniker_test",
    "netapi32_test",
    "noroute_test",
    "object_test",
    "olelink_test",
    "oleload_test",
    "peb_test",
    "pipe_test",
    "prng_test",
    "process_test",
    "registry_test",
    "replay_test",
    "revocation_test",
    "rpcrt4_test",
    "rtl_test",
    "section_test",
    "security_test",
    "setupapi_test",
    "setupcab_test",
    "slc_test",
    "smc_test",
    "smp_test",
    "smpsched_test",
    "smpsem_test",
    "spi_test",
    "sshfwd_test",
    "sspi_test",
    "startup_test",
    "straddle_test",
    "symlink_test",
    "sync_test",
    "sysinfo_test",
    "thread_test",
    "threadchurn_test",
    "threadinfo_test",
    "threadinput_test",
    "threadpool_test",
    "timer_test",
    "tls_test",
    "token_test",
    "tso_test",
    "udp_test",
    "unimplemented_test",
    "vm_test",
    "wait_test",
    "wake_test",
    "webservices_test",
    "wofutil_test",
    "writeback_test",
    "xm_test",
    "xmllite_test",
    "xmodify_test",
];

/// Lines a program of WASM_PROGRAMS has on the web beside its
/// scenario's: revocation_test's CRL server is this machine's, which
/// WinHTTP reaches over gala's sockets, not the page's fetch;
/// threadchurn_test's ended threads gave their host stacks back
/// (threads.rs `reclaim`; the run's end says how many).
const WEB_LINES: &[(&str, &str)] = &[
    (
        "revocation_test",
        "http: http://127.0.0.1:8460 is this machine (a loopback host): its requests go to \
         gala's own sockets",
    ),
    ("threadchurn_test", " freed after their threads ended, "),
];

/// Programs of WASM_PROGRAMS that also run with `x64wasm=diff`
/// (`wasm_diff_<name>`; ARCHITECTURE "The translator to WebAssembly"):
/// each block the translator runs is run first by the interpreter on a
/// shadow and compared, expecting the comparison's line (the run fails
/// at any divergence: `FAILURE_LINES`). The translator's own test
/// programs (chain_test: chaining, indirect branches; smc_test: code
/// written under it; fpu_test: long loops) and programs whose code is
/// mostly gala's DLLs. Not here: tso_test and xmodify_test (their
/// threads leave nothing to compare: another thread could change memory
/// between the two runs).
pub(crate) const WASM_DIFF_TWINS: &[&str] = &[
    "chain_test",
    "smc_test",
    "fpu_test",
    "cxx_throw",
    "exception_test",
    "kernel32_py_test",
    "comdlg32_test",
    "registry_test",
    "rtl_test",
];

/// Programs of WASM_PROGRAMS that also run with `x64wasm=off`
/// (`wasm_interp_<name>`): the interpreter alone, which the translator
/// hands every instruction it leaves, keeps its own run of the programs
/// that test the translator's ground (chaining, code that changes,
/// memory ordering, floating point, the ISA's corners) now that the
/// default translates them.
pub(crate) const WASM_INTERP_TWINS: &[&str] =
    &["chain_test", "smc_test", "tso_test", "xmodify_test", "fpu_test", "isa_test"];

/// Programs of WASM_PROGRAMS that also run on one processor (`cpus=1`,
/// `wasm_cpu1_<name>`; ARCHITECTURE "Workers as CPUs"): every thread then
/// waits for the one processor, so a wait, a suspension
/// (kernel32_thread_test's), an APC and a thread's end all happen to
/// threads waiting for it, and with Workers as
/// CPUs every program thread shares one Worker. cpus_test's 3 spinning
/// threads arrive only by preemption.
pub(crate) const WASM_CPU1_TWINS: &[&str] =
    &["cpus_test", "thread_test", "apc_test", "wait_test", "smpsched_test", "kernel32_thread_test"];

/// Programs of WASM_PROGRAMS that also run with one Worker per thread
/// (`workers=thread`, `wasm_thread_<name>`): the fallback where the page
/// has no JSPI, kept tested on the programs of threads, waits, APCs,
/// suspension (kernel32_thread_test's), processors and HTTP's kin (the I/O completion port) while
/// the rest run with Workers as CPUs.
pub(crate) const WASM_THREAD_TWINS: &[&str] = &[
    "cpus_test",
    "thread_test",
    "threadchurn_test",
    "apc_test",
    "wait_test",
    "smp_test",
    "smpsched_test",
    "kernel32_sync_test",
    "kernel32_thread_test",
    "timer_test",
    "iocp_test",
    "threadpool_test",
    "tso_test",
    "chain_test",
    "wake_test",
];

/// The Workers cpus_test's run is to report (`web: workers:` at `run=`'s
/// end; ARCHITECTURE "Workers as CPUs"): its 2N + 2 program threads (N
/// the `cpus`) on N Workers with Workers as CPUs (`multiplexed`, which
/// its scenarios choose: `workers=cpu`), each on its own without. None
/// for other programs.
fn workers_lines(program: &str, cpus: u32, multiplexed: bool) -> Vec<String> {
    if program != "cpus_test" {
        return Vec::new();
    }
    let threads = 2 * cpus + 2;
    vec![if multiplexed {
        format!(
            "web: workers: one per processor (workers=cpu): {cpus} Workers ran {threads} program threads"
        )
    } else {
        format!("web: workers: one per thread (workers=thread): {threads} program threads and ")
    }]
}

/// Where programs whose `x64wasm:` line the scenarios check compile their
/// modules (ARCHITECTURE "The translator to WebAssembly", compiling off
/// the thread): with Workers as CPUs none on the thread (each in its
/// processor's compile Worker, the thread interpreting meanwhile), with
/// one Worker per thread none off it. The translator's own test programs
/// (chaining; long loops), whose scenarios choose Workers as CPUs
/// (`workers=cpu`, as cpus_test's). None for other programs.
const COMPILE_CHECKED: &[&str] = &["chain_test", "fpu_test"];

fn compile_lines(program: &str, multiplexed: bool) -> Vec<String> {
    if !COMPILE_CHECKED.contains(&program) {
        return Vec::new();
    }
    vec![
        format!("x64wasm: {program}.exe (pid "),
        String::from(if multiplexed {
            " bytes each), 0 compiled on the thread in 0.000 ms, "
        } else {
            " off it (a compile Worker; 0 installed 0.000 ms after their hand-off on average; 0 waits for arrivals, 0.000 ms; 0 dropped while compiling; 0 instructions interpreted while compiling)"
        }),
    ]
}

/// A wasm scenario of program `program` (its gala-um scenario's command
/// line with `presenter=none` and `extra`, its expected lines with the
/// interpreter's line and `more`): `wasm_<prefix><program>`.
fn program_scenario(program: &str, prefix: &str, extra: &str, more: &[String]) -> Result<Scenario> {
    let base = super::scenarios()
        .iter()
        .find(|s| s.name == program)
        .ok_or(format!("wasm scenarios: no scenario {program}"))?;
    let mut cmdline: Vec<&str> =
        base.cmdline.split_whitespace().filter(|w| *w != "qemu_exit").collect();
    cmdline.extend(extra.split_whitespace());
    let mut expect: Vec<&'static str> =
        base.expect.iter().copied().filter(|e| !super::kernel_only(e)).collect();
    expect.push(Box::leak(format!("x64emu: {program}.exe: ").into_boxed_str()));
    for line in more {
        expect.push(Box::leak(line.clone().into_boxed_str()));
    }
    Ok(Scenario {
        name: Box::leak(format!("wasm_{prefix}{program}").into_boxed_str()),
        // Two processors, as the QEMU boot tests' `-smp 2` and gala-um's
        // `--cpus=2` (ARCHITECTURE "The web platform", "Processors").
        cmdline: Box::leak(format!("presenter=none cpus=2 {}", cmdline.join(" ")).into_boxed_str()),
        exit_status: expected_exit(base.expect),
        expect: Box::leak(expect.into_boxed_slice()),
    })
}

/// Linux programs run as wasm scenarios (`wasm_<scenario>`, ROADMAP WA
/// milestone 4; GALA_WEB "Linux programs"): their scenario's `lxrun=`,
/// `lxargs=` and `lxenv=` with `presenter=none`, the program and its
/// libraries in the bundle where the kernel's boot modules put them
/// (`bundle`), the transcript checked against its expected.txt
/// (`lx_expect::check_boot`, as gala-um's and QEMU's runs are), the
/// run's lines and node-run's exit status the program's exit code
/// (`lx_exit`). Every Linux program `cargo xtask um-test` runs, static
/// and static-pie, glibc's dynamic ones (ld.so and libc from C:) among
/// them, and those that fork, which gala-um cannot run (LX_FORKS) and
/// the web platform can: it holds many processes' address spaces.
/// lx_epoll and lx_socket's TCP runs on the platform's loopback stack.
/// Left out: lx_statedump
/// (a scenario its state dump ends), lx_busybox, lx_httpd and the
/// GIMP and Inkscape batches (QEMU's: a network, minutes of work), the
/// Wayland and X11 programs (a compositor's window: LD's).
pub(crate) const WASM_LX_PROGRAMS: &[&str] = &[
    "lx_hello",
    "lx_hello_pie",
    "lx_write_exit",
    "lx_write_exit_pie",
    "lx_brk",
    "lx_brk_pie",
    "lx_arch_prctl",
    "lx_arch_prctl_pie",
    "lx_auxv",
    "lx_auxv_pie",
    "lx_fileio",
    "lx_fileio_pie",
    "lx_procfs",
    "lx_procfs_pie",
    "lx_inotify",
    "lx_inotify_pie",
    "lx_fsid",
    "lx_fsid_pie",
    "lx_fdbits",
    "lx_fdbits_pie",
    "lx_timerfd",
    "lx_timerfd_pie",
    "lx_caps",
    "lx_caps_pie",
    "lx_fdioctl",
    "lx_fdioctl_pie",
    "lx_sysinfo",
    "lx_sysinfo_pie",
    "lx_statfs",
    "lx_statfs_pie",
    "lx_fs",
    "lx_fs_pie",
    "lx_id",
    "lx_id_pie",
    "lx_run",
    "lx_run_pie",
    "lx_dyn",
    "lx_dyn_pie",
    "lx_altstack",
    "lx_altstack_pie",
    "lx_eventfd",
    "lx_eventfd_pie",
    "lx_exec",
    "lx_exec_pie",
    "lx_forkmem",
    "lx_forkmem_pie",
    "lx_memfd",
    "lx_memfd_pie",
    "lx_mmap",
    "lx_mmap_pie",
    "lx_pidfd",
    "lx_pidfd_pie",
    "lx_pipe",
    "lx_poll",
    "lx_poll_pie",
    "lx_prctl",
    "lx_prctl_pie",
    "lx_pty",
    "lx_pty_pie",
    "lx_seccomp",
    "lx_seccomp_pie",
    "lx_shm",
    "lx_shm_pie",
    "lx_thread",
    "lx_thread_pie",
    "lx_unix",
    "lx_unix_pie",
    "lx_epoll",
    "lx_epoll_pie",
    "lx_socket",
    "lx_socket_pie",
];

/// Linux programs of WASM_LX_PROGRAMS that also run with one Worker per
/// thread (`workers=thread`, `wasm_thread_<scenario>`), as
/// WASM_THREAD_TWINS: the fallback's own run of Linux programs (threads
/// with CLONE_SETTLS and futexes, fork, pidfd's waits, timers, ld.so).
pub(crate) const WASM_LX_THREAD_TWINS: &[&str] =
    &["lx_hello", "lx_write_exit", "lx_timerfd", "lx_thread", "lx_forkmem", "lx_pidfd", "lx_dyn"];

/// A wasm scenario of the Linux program scenario `base`
/// (`wasm_<prefix><base>`): its `lxrun=`, `lxargs=`, `lxenv=` (and any
/// other flag but `qemu_exit`) with `presenter=none`, two processors and
/// `extra`; its expected lines (those a kernel's boot alone prints left
/// out) with the run's own (`run: <path> is pid`, the interpreter's
/// report naming the program) and `more`.
fn lx_scenario(base: &str, prefix: &str, extra: &str, more: &[String]) -> Result<Scenario> {
    let s = super::scenarios()
        .iter()
        .find(|s| s.name == base)
        .ok_or(format!("wasm scenarios: no scenario {base}"))?;
    let path =
        super::lx_program(s).ok_or(format!("wasm scenarios: {base} runs no Linux program"))?;
    let binary = path.rsplit('/').next().unwrap_or(path);
    let mut cmdline: Vec<&str> =
        s.cmdline.split_whitespace().filter(|w| *w != "qemu_exit").collect();
    cmdline.extend(extra.split_whitespace());
    let mut expect: Vec<&'static str> =
        s.expect.iter().copied().filter(|e| !super::kernel_only(e)).collect();
    for line in [
        format!("run: {path} is pid "),
        format!("run: {binary} finished with status "),
        format!("x64emu: {binary}: "),
        format!("web: end of run: the page's Linux program {path} ended with status "),
    ]
    .iter()
    .chain(more)
    {
        expect.push(Box::leak(line.clone().into_boxed_str()));
    }
    Ok(Scenario {
        name: Box::leak(format!("wasm_{prefix}{base}").into_boxed_str()),
        cmdline: Box::leak(format!("presenter=none cpus=2 {}", cmdline.join(" ")).into_boxed_str()),
        exit_status: lx_exit(path)?,
        expect: Box::leak(expect.into_boxed_slice()),
    })
}

/// node-run's exit status for the Linux program `path`: the exit code its
/// expected.txt ends with (`-- exit status <n>`), as the web platform
/// reports a Linux process's status (its exit code).
fn lx_exit(path: &str) -> Result<i32> {
    let binary = path.rsplit('/').next().unwrap_or(path);
    let test = binary.strip_suffix("-pie").unwrap_or(binary);
    let file = root().join("user/lx").join(test).join("expected.txt");
    let text = std::fs::read_to_string(&file).map_err(|e| format!("{file:?}: {e}"))?;
    let code = text
        .lines()
        .last()
        .and_then(|l| l.strip_prefix("-- exit status "))
        .and_then(|n| n.parse::<i32>().ok())
        .ok_or(format!("{file:?}: does not end with `-- exit status <n>`"))?;
    Ok(code & 0xff)
}

/// The Linux program scenario a wasm scenario runs (`wasm_lx_hello`,
/// `wasm_thread_lx_hello`: `lx_hello`), for its transcript's check.
fn lx_base(name: &str) -> Option<&str> {
    let rest = name.strip_prefix("wasm_")?;
    rest.find("lx_").map(|at| &rest[at..])
}

/// WASM_SCENARIOS, the scenarios of WASM_PROGRAMS and their twins.
pub(crate) fn wasm_scenarios() -> Result<Vec<Scenario>> {
    let mut all = WASM_SCENARIOS.to_vec();
    for &program in WASM_PROGRAMS {
        // cpus_test checks Workers as CPUs' Workers, and
        // COMPILE_CHECKED's programs its compiles off the thread: they
        // choose that mode, which `--workers=thread` then leaves (their
        // twins are that mode's).
        let args = if program == "cpus_test" || COMPILE_CHECKED.contains(&program) {
            "workers=cpu"
        } else {
            ""
        };
        let mut more = workers_lines(program, 2, true);
        more.extend(compile_lines(program, true));
        more.extend(WEB_LINES.iter().filter(|l| l.0 == program).map(|l| l.1.to_string()));
        all.push(program_scenario(program, "", args, &more)?);
    }
    for &program in WASM_DIFF_TWINS {
        if !WASM_PROGRAMS.contains(&program) {
            return Err(format!("WASM_DIFF_TWINS: {program} is not in WASM_PROGRAMS"));
        }
        let more = [
            format!("x64wasm: {program}.exe (pid "),
            format!("x64wasm: {program}.exe: x64wasm=diff: "),
        ];
        all.push(program_scenario(program, "diff_", "x64wasm=diff", &more)?);
    }
    for &program in WASM_INTERP_TWINS {
        if !WASM_PROGRAMS.contains(&program) {
            return Err(format!("WASM_INTERP_TWINS: {program} is not in WASM_PROGRAMS"));
        }
        all.push(program_scenario(program, "interp_", "x64wasm=off", &[])?);
    }
    for &program in WASM_CPU1_TWINS {
        if !WASM_PROGRAMS.contains(&program) {
            return Err(format!("WASM_CPU1_TWINS: {program} is not in WASM_PROGRAMS"));
        }
        let mut more = vec![String::from("smp: 1 CPUs online (gala's processors")];
        more.extend(workers_lines(program, 1, true));
        let args = if program == "cpus_test" { "cpus=1 workers=cpu" } else { "cpus=1" };
        all.push(program_scenario(program, "cpu1_", args, &more)?);
    }
    for &program in WASM_THREAD_TWINS {
        if !WASM_PROGRAMS.contains(&program) {
            return Err(format!("WASM_THREAD_TWINS: {program} is not in WASM_PROGRAMS"));
        }
        let mut more = vec![String::from("web: workers: one per thread (workers=thread)")];
        more.extend(workers_lines(program, 2, false));
        more.extend(compile_lines(program, false));
        more.extend(WEB_LINES.iter().filter(|l| l.0 == program).map(|l| l.1.to_string()));
        all.push(program_scenario(program, "thread_", "workers=thread", &more)?);
    }
    for &base in WASM_LX_PROGRAMS {
        all.push(lx_scenario(base, "", "", &[])?);
    }
    for &base in WASM_LX_THREAD_TWINS {
        if !WASM_LX_PROGRAMS.contains(&base) {
            return Err(format!("WASM_LX_THREAD_TWINS: {base} is not in WASM_LX_PROGRAMS"));
        }
        let more = [String::from("web: workers: one per thread (workers=thread)")];
        all.push(lx_scenario(base, "thread_", "workers=thread", &more)?);
    }
    // `trace`: a Linux program's calls on the log as gala-um's `--trace`
    // and the kernel's flag show them (lx::dispatch's `trace:` lines).
    let more = [String::from("trace: pid "), String::from(" linux write(0x1, ")];
    all.push(lx_scenario("lx_hello", "trace_", "trace", &more)?);
    Ok(all)
}

/// node-run's exit status for a program scenario expecting `expect`: the
/// low byte (1 if that is 0) of the NT status its lines say the program
/// ends with (`exited with status`, `finished with status`, `unhandled
/// exception`), else 0.
fn expected_exit(expect: &[&str]) -> i32 {
    let status = expect.iter().find_map(|line| {
        ["exited with status 0x", "finished with status 0x", "unhandled exception 0x"]
            .iter()
            .find_map(|p| line.split_once(p))
            .and_then(|(_, hex)| u32::from_str_radix(hex.get(..8)?, 16).ok())
    });
    match status {
        None | Some(0) => 0,
        Some(s) if s & 0xff == 0 => 1,
        Some(s) => (s & 0xff) as i32,
    }
}

/// The program a scenario's `run=` names (without `.exe`), or the path
/// its `lxrun=` does (a Linux program's), if any: the run ends at its end.
fn run_program(s: &Scenario) -> Option<&'static str> {
    if let Some(path) = super::lx_program(s) {
        return Some(path);
    }
    let names = s.cmdline.split_whitespace().find_map(|w| w.strip_prefix("run="))?;
    names.split(',').next()?.strip_suffix(".exe")
}

/// The programs the browser page carries for its start menu (ROADMAP WA
/// milestone 4), where its tiles look for them (kernel
/// nt::desktop::PROGRAMS): (the file in user/bin, its directory on C:,
/// DLLs it loads at run time beside its import table's). The DLLs follow
/// from their import tables (`program_dlls`).
const PAGE_PROGRAMS: &[(&str, &str, &[&str])] = &[
    // "Command Prompt", in a console window (conhost).
    ("cmd.exe", "Windows/System32", &[]),
    ("conhost.exe", "Windows/System32", &[]),
    // "Hello window": gala's test window.
    ("gui_test.exe", "gala", &[]),
    // Task Manager and File Explorer (their tiles, Ctrl+Shift+Esc, Win+E);
    // the DLLs their gala scenarios list beside their import tables.
    ("taskmgr.exe", "Windows/System32", &["advapi32.dll"]),
    ("explorer.exe", "Windows", &["advapi32.dll", "comctl32.dll"]),
    // busybox-w32's commands in the Command Prompt (`ls`, `grep`, `sh`
    // ...: PAGE_BUSYBOX's links, its directory on the machine's Path), with
    // the DLLs its `busybox` scenario lists beside its import table's
    // (it loads them by name).
    (
        "busybox.exe",
        BUSYBOX_DIR,
        &["ws2_32.dll", "mswsock.dll", "advapi32.dll", "user32.dll", "bcryptprimitives.dll"],
    ),
];

/// Where the page installs busybox-w32 (PAGE_PROGRAMS), as a program
/// installed for the machine: `C:\Program Files\BusyBox`.
const BUSYBOX_DIR: &str = "Program Files/BusyBox";

/// busybox-w32 installed on the page as `busybox --install` installs it
/// (GALA_WEB "The page's Command Prompt"): its applets (`busybox
/// --list`'s, user/busybox/applets.txt), each `<applet>.exe` a hard link
/// of busybox.exe beside it (busybox-w32 runs the applet its own file
/// name names; a link costs the bundle a few bytes, a copy 700 KiB), and
/// the registry keys that put that directory on the machine's Path
/// (user/busybox/busybox.regseed; the logon reads it). (The list file,
/// the keys' file.)
const PAGE_BUSYBOX: (&str, &str) = ("user/busybox/applets.txt", "user/busybox/busybox.regseed");

/// busybox-w32's applets (user/busybox/applets.txt, `#` comments), less
/// `busybox` itself (the file the links name).
pub(crate) fn busybox_applets() -> Result<Vec<String>> {
    let path = root().join(PAGE_BUSYBOX.0);
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{path:?}: {e}"))?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && *l != "busybox")
        .map(String::from)
        .collect())
}

/// Scenarios whose bundle carries a QEMU scenario's boot modules (its
/// EXTRA_MODULES, where that scenario's image puts them, with the DLLs
/// their programs import): the same files, for the same check on the
/// web. (The wasm scenario, the QEMU one.)
const WASM_FILES_OF: &[(&str, &str)] = &[("wasm_start_menu_args", "start_menu_args")];

/// The scenarios whose bundle is the page's (PAGE_PROGRAMS beside what
/// `run=` names): those that check what the browser page offers.
const PAGE_SCENARIOS: &[&str] = &[
    "wasm_nginx_package",
    "wasm_package_refused",
    "wasm_gui_test",
    "wasm_launch",
    "wasm_taskmgr",
    "wasm_cmd",
    "wasm_busybox_cmd",
    "wasm_serve",
    "wasm_page",
];

/// PAGE_PROGRAMS's files and their DLLs, and busybox-w32's registry
/// keys (PAGE_BUSYBOX: a file in the bundle's `registry` directory).
fn page_files() -> Result<Vec<(String, String, PathBuf)>> {
    let keys = root().join(PAGE_BUSYBOX.1);
    let mut files = vec![("registry".to_string(), "busybox.regseed".to_string(), keys)];
    for &(file, dir, dynamic) in PAGE_PROGRAMS {
        let exe = root().join("user/bin").join(file);
        files.push((dir.to_string(), file.to_string(), exe.clone()));
        files.extend(super::program_dlls(&exe)?);
        for dll in dynamic {
            let host = super::shipped_dll(dll);
            files.extend(super::program_dlls(&host)?);
            files.push(("Windows/System32".into(), dll.to_string(), host));
        }
    }
    Ok(files)
}

/// Writes the bundle of scenario `s` (kernel/src/web/bundle.rs's format):
/// each program `run=` names, on C:\, and the modules its gala-um
/// scenario (the scenario of that name) has, from the same resolution
/// (`um_modules`); for PAGE_SCENARIOS, the page's programs too
/// (`page_files`). Returns its path.
pub(crate) fn bundle(s: &Scenario) -> Result<PathBuf> {
    let names = s.cmdline.split_whitespace().find_map(|w| w.strip_prefix("run=")).unwrap_or("");
    let mut files: Vec<(String, String, PathBuf)> = Vec::new();
    let add = |files: &mut Vec<(String, String, PathBuf)>, m: (String, String, PathBuf)| {
        if !files.iter().any(|f| f.0 == m.0 && f.1.eq_ignore_ascii_case(&m.1)) {
            files.push(m);
        }
    };
    for name in names.split(',').filter(|n| !n.is_empty()) {
        let program =
            name.strip_suffix(".exe").ok_or(format!("{}: run={name}: not an .exe", s.name))?;
        add(&mut files, (String::new(), name.to_string(), root().join("user/bin").join(name)));
        for m in super::um_modules(program, program)? {
            add(&mut files, m);
        }
    }
    // A `start=` program (a server the `run=` ones talk to, or the run's
    // whole: Nginx) where its own scenario's boot modules put it, with
    // those modules (`um_modules`).
    let started = s.cmdline.split_whitespace().find_map(|w| w.strip_prefix("start=")).unwrap_or("");
    for name in started.split(',').filter(|n| !n.is_empty()) {
        let program =
            name.strip_suffix(".exe").ok_or(format!("{}: start={name}: not an .exe", s.name))?;
        let exe = format!("user/bin/{name}");
        let dir = super::extra_modules(program)
            .into_iter()
            .find(|(file, _)| *file == exe)
            .map_or(String::new(), |(_, dir)| dir.to_string());
        add(&mut files, (dir, name.to_string(), root().join(&exe)));
        for m in super::um_modules(program, program)? {
            add(&mut files, m);
        }
    }
    // A Linux program (`lxrun=`) and its libraries where its scenario's
    // boot modules put them (`lx_files`, as gala-um's run gets them).
    // (A scenario of no Linux program's, `wasm_lxrun_missing`, carries
    // none.)
    let base = lx_base(s.name).and_then(|b| super::scenarios().iter().find(|s| s.name == b));
    if let (Some(path), Some(base)) = (super::lx_program(s), base) {
        let lx = super::lx_files(base, path)?;
        add(&mut files, (lx.directory, lx.binary, lx.host));
        for (dir, name, host) in lx.modules {
            add(&mut files, (dir.to_string(), name.to_string(), host));
        }
    }
    if let Some(&(_, base)) = WASM_FILES_OF.iter().find(|(w, _)| *w == s.name) {
        for m in super::um_modules(base, "")? {
            if m.1.ends_with(".exe") {
                for dll in super::program_dlls(&m.2)? {
                    add(&mut files, dll);
                }
            }
            add(&mut files, m);
        }
    }
    if PAGE_SCENARIOS.contains(&s.name) {
        // A program `run=` put on C:\ already is not carried twice.
        for m in page_files()? {
            if !names.split(',').any(|n| n.eq_ignore_ascii_case(&m.1)) {
                add(&mut files, m);
            }
        }
    }
    // The page's busybox-w32 applets (PAGE_BUSYBOX): hard links of its
    // busybox.exe, beside it.
    let mut links: Vec<(&str, String, usize)> = Vec::new();
    if PAGE_SCENARIOS.contains(&s.name) {
        let busybox = files
            .iter()
            .position(|f| f.0 == BUSYBOX_DIR && f.1 == "busybox.exe")
            .ok_or(format!("{}: no {BUSYBOX_DIR}/busybox.exe in the bundle", s.name))?;
        for applet in busybox_applets()? {
            links.push((BUSYBOX_DIR, format!("{applet}.exe"), busybox));
        }
    }
    let mut contents = Vec::new();
    for (dir, name, host) in files {
        let data = std::fs::read(&host).map_err(|e| format!("{}: {host:?}: {e}", s.name))?;
        contents.push((dir, name, data));
    }
    let count = contents.len();
    let out = encode(s.name, &contents, &links)?;
    let path = target_dir().join("wasm").join(format!("{}.bundle.bin", s.name));
    std::fs::create_dir_all(target_dir().join("wasm")).map_err(|e| e.to_string())?;
    std::fs::write(&path, &out).map_err(|e| format!("{path:?}: {e}"))?;
    eprintln!(
        "xtask: wasm: bundle {} ({} files, {} hard links, {} KiB)",
        path.display(),
        count,
        links.len(),
        out.len() / 1024
    );
    Ok(path)
}

/// A bundle's bytes (kernel/src/web/bundle.rs's format): the files
/// (directory on C:, name, contents), then the hard links (directory,
/// name, the index of the file they name). `what` names it in errors.
fn encode(
    what: &str,
    files: &[(String, String, Vec<u8>)],
    links: &[(&str, String, usize)],
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let field = |out: &mut Vec<u8>, bytes: &[u8]| -> Result {
        let n = u32::try_from(bytes.len()).map_err(|_| format!("{what}: over 4 GiB"))?;
        out.extend_from_slice(&n.to_le_bytes());
        out.extend_from_slice(bytes);
        Ok(())
    };
    let count = u32::try_from(files.len()).map_err(|_| "too many files")?;
    out.extend_from_slice(&count.to_le_bytes());
    for (dir, name, data) in files {
        for bytes in [dir.as_bytes(), name.as_bytes(), data] {
            field(&mut out, bytes)?;
        }
    }
    let count = u32::try_from(links.len()).map_err(|_| "too many links")?;
    out.extend_from_slice(&count.to_le_bytes());
    for (dir, name, file) in links {
        field(&mut out, dir.as_bytes())?;
        field(&mut out, name.as_bytes())?;
        out.extend_from_slice(&u32::try_from(*file).map_err(|_| "too many files")?.to_le_bytes());
    }
    Ok(out)
}

/// An extra package of the page (GALA_WEB "Packages"): a bundle of its
/// own that the page fetches only when the visitor asks for it (its tile
/// in gala's start menu: kernel nt::desktop::PROGRAMS, whose entry of it
/// names its program and that program's arguments), from beside its own
/// files, checked against the SHA-256 the page bundle's manifest lists
/// for it, then installed into the running gala; the tile then starts
/// its program.
pub(crate) struct PagePackage {
    /// Its name (`package <name>`, the manifest's `packages[].name`).
    pub name: &'static str,
    /// What the page calls it.
    pub title: &'static str,
    /// Its file beside the page bundle's.
    pub file: &'static str,
    /// Its files: (the file in the repository, its directory on C:).
    pub files: &'static [(&'static str, &'static str)],
    /// The DLLs its program loads at run time, beside its import table's
    /// (`program_dlls`): carried unless the page's bundle has them.
    pub dynamic: &'static [&'static str],
    /// Its program (its tile's target: `C:\nginx\nginx.exe` is
    /// `nginx.exe` in `nginx`), which it must carry.
    pub program: &'static str,
}

/// The page's packages. Nginx: the web server whose page the bridge opens
/// in a tab ("The bridge"), started with the page's configuration
/// (nginx-web.conf: port 80, its access log in C:\nginx\logs). Its 7 MiB
/// are not in `bundle.bin`: a visitor who does not ask for it does not
/// download it.
pub(crate) const PAGE_PACKAGES: &[PagePackage] = &[PagePackage {
    name: "nginx",
    title: "Web server (Nginx)",
    file: "nginx.bin",
    files: &[
        ("user/bin/nginx.exe", "nginx"),
        ("user/nginx/conf/nginx-web.conf", "nginx/conf"),
        ("user/nginx/html/index.html", "nginx/html"),
        ("user/nginx/logs/keep-logs.txt", "nginx/logs"),
        ("user/nginx/temp/keep-temp.txt", "nginx/temp"),
    ],
    // As the `nginx` scenario's modules: Winsock's provider and the
    // random numbers OpenSSL asks for.
    dynamic: &["mswsock.dll", "bcryptprimitives.dll"],
    program: "nginx.exe",
}];

/// A package's bytes: its files, the DLLs its programs need that the page
/// bundle does not carry (`page_files`: two files of one name in one
/// directory would be refused). (The bytes, how many files.)
fn package_bytes(p: &PagePackage) -> Result<(Vec<u8>, usize)> {
    let page = page_files()?;
    let carried =
        |dir: &str, name: &str| page.iter().any(|f| f.0 == dir && f.1.eq_ignore_ascii_case(name));
    let mut files: Vec<(String, String, PathBuf)> = Vec::new();
    let mut add = |m: (String, String, PathBuf)| {
        if !carried(&m.0, &m.1)
            && !files.iter().any(|f| f.0 == m.0 && f.1.eq_ignore_ascii_case(&m.1))
        {
            files.push(m);
        }
    };
    for &(file, dir) in p.files {
        let host = root().join(file);
        let name = file.rsplit('/').next().unwrap_or(file).to_string();
        if name.ends_with(".exe") {
            for m in super::program_dlls(&host)? {
                add(m);
            }
        }
        add((dir.to_string(), name, host));
    }
    for dll in p.dynamic {
        let host = super::shipped_dll(dll);
        for m in super::program_dlls(&host)? {
            add(m);
        }
        add(("Windows/System32".into(), dll.to_string(), host));
    }
    let mut contents = Vec::new();
    for (dir, name, host) in files {
        let data =
            std::fs::read(&host).map_err(|e| format!("package {}: {host:?}: {e}", p.name))?;
        contents.push((dir, name, data));
    }
    let count = contents.len();
    let program = p.program;
    if !contents.iter().any(|f| f.1.eq_ignore_ascii_case(program)) {
        return Err(format!("package {}: its program {program} is not among its files", p.name));
    }
    Ok((encode(p.name, &contents, &[])?, count))
}

/// A package as the manifest lists it (`packages`): its name, title, file,
/// size and SHA-256 (`sha256`: the file's own, or, for the test of a
/// refusal, one that is not) and how many files it has.
fn package_listing(p: &PagePackage, bytes: usize, sha256: &str, files: usize) -> String {
    format!(
        "    {{ \"name\": \"{}\", \"title\": \"{}\", \"file\": \"{}\", \"bytes\": {bytes}, \
         \"sha256\": \"{sha256}\", \"files\": {files} }}",
        p.name, p.title, p.file
    )
}

/// The page's packages written into `dir` (made if needed): each file and
/// (the manifest's) its `files` entry and its `packages` entry. With
/// `wrong_hash`, the listing's SHA-256 is not the file's (the refusal's
/// test). Returns (files entries, packages entries, bytes written).
fn write_packages(dir: &Path, wrong_hash: bool) -> Result<(Vec<String>, Vec<String>, u64)> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{dir:?}: {e}"))?;
    let (mut files, mut packages, mut total) = (Vec::new(), Vec::new(), 0u64);
    for p in PAGE_PACKAGES {
        let (bytes, count) = package_bytes(p)?;
        let sha256 = tuf::hex(&super::sha256::digest(&bytes));
        std::fs::write(dir.join(p.file), &bytes).map_err(|e| format!("{dir:?}/{}: {e}", p.file))?;
        files.push(format!(
            "    {{ \"name\": \"{}\", \"bytes\": {}, \"sha256\": \"{sha256}\" }}",
            p.file,
            bytes.len()
        ));
        let listed = if wrong_hash { "0".repeat(64) } else { sha256 };
        packages.push(package_listing(p, bytes.len(), &listed, count));
        total += bytes.len() as u64;
        eprintln!(
            "xtask: wasm: package {} ({}: {count} files, {} KiB)",
            p.name,
            dir.join(p.file).display(),
            bytes.len() / 1024
        );
    }
    Ok((files, packages, total))
}

/// The scenarios that ask for a package (node-run's `--packages=`: the
/// packages and a manifest that lists them, served over HTTP as the page
/// serves them and offered to gala as the page offers them): whether the
/// manifest's SHA-256 is wrong, then the steps: a log line to wait for
/// (`Wait`), a command and the start of its reply (`Ask`), or input and
/// pixels as a screen check's (`Screen`: the start menu's tile).
const PACKAGE_CHECKS: &[(&str, bool, &[PackageStep])] = &[
    (
        "wasm_nginx_package",
        false,
        &[
            PackageStep::Ask("bridge GET 80 /", "not bridged -1 "),
            PackageStep::Screen(NGINX_TILE_FIRST),
            PackageStep::Wait("web: bridge: 127.0.0.1:80 is served"),
            PackageStep::Ask("bridge GET 80 /", "bridged 200 896 Welcome to nginx!"),
            PackageStep::Screen(NGINX_TILE_AGAIN),
            // The second nginx.exe tries port 80 five times, half a
            // second apart, then ends (its own error in its console
            // window and the log, its exit status 1); the first still
            // serves.
            PackageStep::Wait("still could not bind()"),
            PackageStep::Wait("exited with status 0x00000001"),
            PackageStep::Ask("bridge GET 80 /", "bridged 200 896 Welcome to nginx!"),
        ],
    ),
    (
        "wasm_package_refused",
        true,
        &[
            PackageStep::Screen(NGINX_TILE_REFUSED),
            PackageStep::Ask("bridge GET 80 /", "not bridged -1 "),
        ],
    ),
];

/// The page's start menu (600 x 640 at (340, 100) on the 1280 x 800
/// frame) opened with the Windows key: its fifth tile, after Command
/// Prompt, Hello window, Task Manager and File Explorer, is "Web server
/// (Nginx)" (kernel nt::desktop::PROGRAMS), the cell (728, 216, 85, 80):
/// its icon from (756, 226), the download badge (the accent) at its
/// bottom right while it is not installed, its name below, its bar at
/// (740, 284), 61 x 4.
const NGINX_TILE_OPEN: ScreenStep = ScreenStep {
    after: "",
    // Esc first: a menu left open is closed, so that the key opens it.
    input: &["sendkey esc", "sendkey meta_l"],
    pixels: &[
        PixelCheck::AnyIn(590, 600, 20, 20, 0xf2f4f8), // the menu
        PixelCheck::AnyIn(728, 264, 85, 30, 0x1b1b1b), // "Web server (Nginx)"
    ],
};

/// A click on the tile (772, 242) from the middle, where a screen check's
/// pointer starts.
const NGINX_TILE_CLICK: ScreenStep = ScreenStep {
    after: "",
    input: &["mouse_move 132 -158", "mouse_button 1", "mouse_button 0"],
    pixels: &[],
};

/// The first click: the badge says it is not installed; the click asks
/// the page for it.
const NGINX_TILE_FIRST: &[ScreenStep] = &[
    ScreenStep {
        after: "",
        input: NGINX_TILE_OPEN.input,
        pixels: &[
            PixelCheck::AnyIn(590, 600, 20, 20, 0xf2f4f8),
            PixelCheck::AnyIn(776, 248, 12, 12, 0x005fb8), // the download badge
        ],
    },
    NGINX_TILE_CLICK,
    ScreenStep { after: "web: package nginx: the page is fetching it", input: &[], pixels: &[] },
];

/// The tile again, installed: a second nginx.exe.
const NGINX_TILE_AGAIN: &[ScreenStep] = &[NGINX_TILE_OPEN, NGINX_TILE_CLICK];

/// The tile when the page refuses the package: its bar red, in front of
/// the open menu.
const NGINX_TILE_REFUSED: &[ScreenStep] = &[
    NGINX_TILE_OPEN,
    NGINX_TILE_CLICK,
    ScreenStep {
        after: "web: package nginx: the page did not install it",
        input: &[],
        pixels: &[PixelCheck::AnyIn(740, 284, 61, 4, 0xc42b1c)],
    },
];

#[derive(Clone, Copy)]
enum PackageStep {
    Wait(&'static str),
    Ask(&'static str, &'static str),
    Screen(&'static [ScreenStep]),
}

/// The packages' directory of a scenario of PACKAGE_CHECKS (written now),
/// with its manifest.json.
fn scenario_packages(name: &str, wrong_hash: bool) -> Result<PathBuf> {
    let dir = target_dir().join("wasm").join(format!("{name}.packages"));
    let _ = std::fs::remove_dir_all(&dir);
    let (files, packages, _) = write_packages(&dir, wrong_hash)?;
    let manifest = format!(
        "{{\n  \"format\": 1,\n  \"files\": [\n{}\n  ],\n  \"packages\": [\n{}\n  ]\n}}\n",
        files.join(",\n"),
        packages.join(",\n")
    );
    std::fs::write(dir.join("manifest.json"), manifest).map_err(|e| format!("{dir:?}: {e}"))?;
    Ok(dir)
}

/// Runs scenario `s`'s PACKAGE_CHECKS steps, each reply checked, each
/// screen's pixels in frames kept in `dir`.
fn package_steps(run: &mut NodeRun, s: &Scenario, dir: &Path) -> Result {
    let Some((_, _, steps)) = PACKAGE_CHECKS.iter().find(|c| c.0 == s.name) else {
        return Ok(());
    };
    // Booted: the control thread answers.
    run.wait_for(BOOT_OK_MARKER)?;
    for step in *steps {
        match *step {
            PackageStep::Wait(line) => run.wait_for(line)?,
            PackageStep::Screen(steps) => {
                screen(run, s, &ScreenCheck { marker: "", steps }, dir, false)?;
            }
            PackageStep::Ask(command, want) => {
                let reply = run.ask(command, ANSWER_WAIT)?;
                run.note(&format!("xtask: {command}: {reply}"));
                if !reply.starts_with(want) {
                    return Err(format!("{command}: {reply:?}, not {want:?}..."));
                }
            }
        }
    }
    run.note("xtask: package ok");
    Ok(())
}

/// How long one wasm-test scenario may run, all of it (a boot takes a
/// second or two; the screen steps wait for pixels up to PIXELS_WAIT).
const WASM_TIMEOUT: Duration = Duration::from_secs(180);

/// How long the kernel has to answer `dump` and `end`.
const ANSWER_WAIT: Duration = Duration::from_secs(10);

/// The size of the frame the pointer moves in (the Test presenter's,
/// DEFAULT_SIZE) and where it starts: the middle, as QEMU's.
const FRAME: (i64, i64) = (1280, 800);

/// `cargo xtask wasm`: the `wasm/` crate for wasm32-unknown-unknown with
/// the standard library rebuilt with atomics (shared memory between Web
/// Workers), in a target directory of its own (`target/wasm`). Returns
/// the module's path.
///
/// Stopgap (ROADMAP "Known issues and stopgaps"): `-Zbuild-std` is not
/// stable, and the pinned stable toolchain takes it only with
/// `RUSTC_BOOTSTRAP=1`, which is set here and nowhere else; replaced when
/// build-std is stable.
pub fn build() -> Result<PathBuf> {
    let dir = target_dir().join("wasm");
    let mut build = cargo();
    build
        .args(["build", "--package", "gala_wasm", "--target", WASM_TARGET, "--profile", "wasm"])
        .args(["-Zbuild-std=std,panic_abort"])
        .env("CARGO_TARGET_DIR", &dir)
        .env("RUSTC_BOOTSTRAP", "1")
        .env("RUSTFLAGS", wasm_rustflags());
    eprintln!("xtask: wasm: building the kernel's web platform (target/wasm)");
    let started = Instant::now();
    let status = build.status().map_err(|e| format!("running cargo: {e}"))?;
    if !status.success() {
        return Err(format!("xtask: wasm: the build failed ({status})"));
    }
    let module = dir.join(WASM_TARGET).join("wasm").join("gala_wasm.wasm");
    let size = std::fs::metadata(&module).map_err(|e| format!("{module:?}: {e}"))?.len();
    eprintln!(
        "xtask: wasm: {} ({:.1} MiB) built in {:.1} s",
        module.display(),
        size as f64 / (1024.0 * 1024.0),
        started.elapsed().as_secs_f64()
    );
    Ok(module)
}

/// The code generation and link flags of the wasm build: threads
/// (atomics, one shared memory every Worker's instance imports),
/// memory.copy/fill, and the exports each Worker's instance needs to be a
/// thread of its own before running Rust (wasm/js/worker.mjs): the stack
/// pointer and the thread-local storage's size, alignment and
/// initializer.
fn wasm_rustflags() -> String {
    [
        "-C target-feature=+atomics,+bulk-memory,+mutable-globals",
        "-C link-arg=--import-memory",
        "-C link-arg=--shared-memory",
        "-C link-arg=--max-memory=1073741824",
        "-C link-arg=--export=__stack_pointer",
        "-C link-arg=--export=__wasm_init_tls",
        "-C link-arg=--export=__tls_size",
        "-C link-arg=--export=__tls_align",
        "-C link-arg=--export=__tls_base",
        // Translated x86-64 code (kernel/src/web/jit.rs): the function
        // table, exported to the Worker, which grows it by a slot for
        // each module's `run` (wasm/js/x64wasm.mjs).
        "-C link-arg=--export-table",
        "-C link-arg=--growable-table",
    ]
    .join(" ")
}

/// Where the pointer is and which buttons are held: QEMU's monitor input
/// is relative, SESSION_INPUT's absolute (`web_input`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WebPointer {
    x: i64,
    y: i64,
    buttons: u8,
}

impl Default for WebPointer {
    fn default() -> Self {
        WebPointer { x: FRAME.0 / 2, y: FRAME.1 / 2, buttons: 0 }
    }
}

/// The DOM's `KeyboardEvent.code` of a QEMU key name (a `sendkey`'s
/// qcode), the name wasm/js/gala.mjs maps to a virtual key and scan code
/// as for a page's keyboard.
fn dom_code(qcode: &str) -> Option<String> {
    let named = match qcode {
        "esc" => "Escape",
        "ret" => "Enter",
        "tab" => "Tab",
        "spc" => "Space",
        "backspace" => "Backspace",
        "shift" => "ShiftLeft",
        "shift_r" => "ShiftRight",
        "ctrl" => "ControlLeft",
        "ctrl_r" => "ControlRight",
        "alt" => "AltLeft",
        "alt_r" | "altgr" => "AltRight",
        "meta_l" => "MetaLeft",
        "meta_r" => "MetaRight",
        "menu" => "ContextMenu",
        "caps_lock" => "CapsLock",
        "up" => "ArrowUp",
        "down" => "ArrowDown",
        "left" => "ArrowLeft",
        "right" => "ArrowRight",
        "home" => "Home",
        "end" => "End",
        "pgup" => "PageUp",
        "pgdn" => "PageDown",
        "insert" => "Insert",
        "delete" => "Delete",
        "minus" => "Minus",
        "equal" => "Equal",
        "comma" => "Comma",
        "dot" => "Period",
        "slash" => "Slash",
        "semicolon" => "Semicolon",
        "apostrophe" => "Quote",
        "bracket_left" => "BracketLeft",
        "bracket_right" => "BracketRight",
        "backslash" => "Backslash",
        "grave_accent" => "Backquote",
        "kp_enter" => "NumpadEnter",
        _ => "",
    };
    if !named.is_empty() {
        return Some(named.into());
    }
    let mut chars = qcode.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) if c.is_ascii_lowercase() => Some(format!("Key{}", c.to_ascii_uppercase())),
        (Some(c), None) if c.is_ascii_digit() => Some(format!("Digit{c}")),
        _ => {
            let n: u32 = qcode.strip_prefix('f')?.parse().ok()?;
            (1..=12).contains(&n).then(|| format!("F{n}"))
        }
    }
}

/// The node-run.mjs commands for one QEMU monitor input command of a
/// screen check: a relative `mouse_move dx dy [dz]` moves the pointer
/// from where it is (clamped to the frame) and turns the wheel `dz`
/// notches (positive: away from the user, as QEMU's); `mouse_button b`
/// holds buttons `b`; `sendkey a-b` presses the keys in order and
/// releases them in reverse. Anything else is refused.
pub(crate) fn web_input(command: &str, at: &mut WebPointer) -> Result<Vec<String>> {
    let words: Vec<&str> = command.split_whitespace().collect();
    let number = |i: usize| -> Result<i64> {
        words
            .get(i)
            .and_then(|w| w.parse().ok())
            .ok_or_else(|| format!("unreadable input command {command:?}"))
    };
    match words.first().copied() {
        Some("mouse_move") if (3..=4).contains(&words.len()) => {
            at.x = (at.x + number(1)?).clamp(0, FRAME.0 - 1);
            at.y = (at.y + number(2)?).clamp(0, FRAME.1 - 1);
            let mut out = vec![format!("pointer {} {} {}", at.x, at.y, at.buttons)];
            let dz = if words.len() == 4 { number(3)? } else { 0 };
            if dz != 0 {
                out.push(format!("wheel {dz}"));
            }
            Ok(out)
        }
        Some("mouse_button") if words.len() == 2 => {
            at.buttons = u8::try_from(number(1)?)
                .map_err(|_| format!("unreadable input command {command:?}"))?;
            Ok(vec![format!("pointer {} {} {}", at.x, at.y, at.buttons)])
        }
        Some("sendkey") if words.len() == 2 => {
            let codes = words[1]
                .split('-')
                .map(|k| dom_code(k).ok_or_else(|| format!("{command:?}: no DOM code for {k:?}")))
                .collect::<Result<Vec<String>>>()?;
            let mut out: Vec<String> = codes.iter().map(|c| format!("key {c} down")).collect();
            out.extend(codes.iter().rev().map(|c| format!("key {c} up")));
            Ok(out)
        }
        _ => Err(format!("input command {command:?}: not one wasm-test can bring (web_input)")),
    }
}

/// What xtask has read of node-run's standard error (the log), with its
/// own lines (`NodeRun::note`) among them: the bytes as they came (a
/// character split between two reads stays whole), and whether the pipe
/// reached its end (node-run ended: nothing more will come).
#[derive(Default)]
struct LogRead {
    bytes: Vec<u8>,
    eof: bool,
}

/// The log as xtask reads it, and the signal of each read.
#[derive(Default)]
struct Log {
    read: Mutex<LogRead>,
    grew: Condvar,
}

/// Whether `haystack` holds `needle`.
fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    needle.is_empty() || haystack.windows(needle.len()).any(|w| w == needle)
}

/// A running node-run.mjs: its standard input, its replies, its log.
struct NodeRun {
    child: std::process::Child,
    stdin: std::process::ChildStdin,
    replies: Receiver<String>,
    log: Arc<Log>,
    log_file: PathBuf,
    started: Instant,
    /// Command lines sent, as node-run numbers them (from 1).
    commands: u64,
}

impl NodeRun {
    fn start(module: &Path, s: &Scenario, log_file: &Path) -> Result<NodeRun> {
        let mut cmd = Command::new(node()?);
        cmd.arg(root().join("wasm/js/node-run.mjs"));
        let starts = s.cmdline.split_whitespace().any(|w| w.starts_with("start="));
        let files_of = WASM_FILES_OF.iter().any(|(w, _)| *w == s.name);
        if run_program(s).is_some() || starts || files_of || PAGE_SCENARIOS.contains(&s.name) {
            cmd.arg(format!("--bundle={}", bundle(s)?.display()));
        }
        if let Some((_, wrong_hash, _)) = PACKAGE_CHECKS.iter().find(|c| c.0 == s.name) {
            cmd.arg(format!("--packages={}", scenario_packages(s.name, *wrong_hash)?.display()));
        }
        cmd.arg(module)
            .arg(s.cmdline)
            .current_dir(root())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        eprintln!("xtask: wasm-test: {}: {cmd:?}", s.name);
        let mut child = cmd.spawn().map_err(|e| format!("running node: {e}"))?;
        let stdin = child.stdin.take().ok_or("no pipe for node's standard input")?;
        let stdout = child.stdout.take().ok_or("no pipe for node's standard output")?;
        let mut stderr = child.stderr.take().ok_or("no pipe for node's standard error")?;
        let (send, replies) = std::sync::mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if send.send(line).is_err() {
                    break;
                }
            }
        });
        let log = Arc::new(Log::default());
        // Appending, as `note` does: a writer at its own offset would
        // write over xtask's lines.
        std::fs::File::create(log_file).map_err(|e| format!("{log_file:?}: {e}"))?;
        let file = std::fs::OpenOptions::new()
            .append(true)
            .open(log_file)
            .map_err(|e| format!("{log_file:?}: {e}"))?;
        let keep = log.clone();
        thread::spawn(move || {
            let mut file = file;
            let mut buf = [0u8; 8192];
            loop {
                let n = match stderr.read(&mut buf) {
                    Ok(n) => n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        let line = format!("xtask: reading node's standard error: {e}\n");
                        let _ = file.write_all(line.as_bytes());
                        if let Ok(mut log) = keep.read.lock() {
                            log.bytes.extend_from_slice(line.as_bytes());
                        }
                        0
                    }
                };
                if let Ok(mut log) = keep.read.lock() {
                    if n == 0 {
                        log.eof = true;
                    } else {
                        let _ = file.write_all(&buf[..n]);
                        log.bytes.extend_from_slice(&buf[..n]);
                    }
                }
                keep.grew.notify_all();
                if n == 0 {
                    break;
                }
            }
        });
        Ok(NodeRun {
            child,
            stdin,
            replies,
            log,
            log_file: log_file.to_path_buf(),
            started: Instant::now(),
            commands: 0,
        })
    }

    /// The log as read so far.
    fn log(&self) -> String {
        self.log
            .read
            .lock()
            .map(|l| String::from_utf8_lossy(&l.bytes).into_owned())
            .unwrap_or_default()
    }

    /// Waits until the log read so far holds `line` (a substring), or the
    /// log ended without it, or the run's deadline passed: whether it holds
    /// it, else why not.
    fn read_until(&self, line: &str) -> Result {
        let needle = line.as_bytes();
        let mut log = self.log.read.lock().map_err(|_| "the log's reader panicked")?;
        // Bytes before `from` were searched (each wake looks at what came).
        let mut from = 0;
        loop {
            if holds(&log.bytes[from..], needle) {
                return Ok(());
            }
            from = log.bytes.len().saturating_sub(needle.len().saturating_sub(1));
            if log.eof {
                return Err(format!("node's standard error ended without {line:?}"));
            }
            let left = self.left()?;
            log = self.log.grew.wait_timeout(log, left).map_err(|_| "the log's reader panicked")?.0;
        }
    }

    /// Waits until node-run's standard error ended (it exited) and xtask
    /// read all of it.
    fn read_to_end(&self) -> Result {
        let mut log = self.log.read.lock().map_err(|_| "the log's reader panicked")?;
        while !log.eof {
            let left = self.left().map_err(|_| {
                format!("the program did not end within {} s", WASM_TIMEOUT.as_secs())
            })?;
            log = self.log.grew.wait_timeout(log, left).map_err(|_| "the log's reader panicked")?.0;
        }
        Ok(())
    }

    /// Writes a line of xtask's own into the log (and its file).
    fn note(&self, line: &str) {
        if let Ok(mut log) = self.log.read.lock() {
            log.bytes.extend_from_slice(line.as_bytes());
            log.bytes.push(b'\n');
        }
        if let Ok(mut f) = std::fs::OpenOptions::new().append(true).open(&self.log_file) {
            let _ = writeln!(f, "{line}");
        }
    }

    fn left(&self) -> Result<Duration> {
        WASM_TIMEOUT
            .checked_sub(self.started.elapsed())
            .ok_or_else(|| format!("the run is past its deadline ({} s)", WASM_TIMEOUT.as_secs()))
    }

    /// Sends `command` and waits `wait` at most for its reply.
    fn ask(&mut self, command: &str, wait: Duration) -> Result<String> {
        self.commands += 1;
        writeln!(self.stdin, "{command}")
            .and_then(|()| self.stdin.flush())
            .map_err(|e| format!("{command:?}: node's standard input: {e}"))?;
        let wait = wait.min(self.left()?);
        match self.replies.recv_timeout(wait) {
            Ok(reply) if reply.starts_with("error") => Err(format!("{command:?}: {reply}")),
            Ok(reply) => Ok(reply),
            Err(RecvTimeoutError::Timeout) => {
                Err(format!("{command:?}: no reply in {:.1} s", wait.as_secs_f64()))
            }
            Err(RecvTimeoutError::Disconnected) => {
                Err(format!("{command:?}: node ended ({})", self.exit_status()))
            }
        }
    }

    /// `ask` for a command whose reply promises lines in the log (`dump`,
    /// `end`): returns once xtask read the log up to node-run's line that
    /// it answered, which node-run wrote after those lines and before the
    /// reply (the module's comment).
    fn ask_logged(&mut self, command: &str, wait: Duration) -> Result<String> {
        let reply = self.ask(command, wait)?;
        let marker = format!("web: page: command {} answered;", self.commands);
        self.read_until(&marker).map_err(|e| format!("{command:?} answered {reply:?}, but {e}"))?;
        Ok(reply)
    }

    fn exit_status(&mut self) -> String {
        match self.child.try_wait() {
            Ok(Some(status)) => status.to_string(),
            _ => "still running".into(),
        }
    }

    /// Waits for node-run to exit by itself (a `run=` scenario): its exit
    /// code, once its standard error is read to the end (its end is the
    /// process's, so every line it wrote is in the log).
    fn finished(&mut self) -> Result<i32> {
        self.read_to_end()?;
        let status = self.child.wait().map_err(|e| format!("waiting for node-run: {e}"))?;
        status.code().ok_or_else(|| format!("node-run ended by {status}"))
    }

    /// Waits for `line` (a substring) in the log.
    fn wait_for(&mut self, line: &str) -> Result {
        self.read_until(line)
            .map_err(|e| format!("waiting for {line:?}: {e} (node: {})", self.exit_status()))
    }
}

impl Drop for NodeRun {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Node, which runs the module: `XTASK_NODE`, else `node` on the PATH.
/// Node 24 or later: its V8 has JSPI's standard API unflagged
/// (`WebAssembly.Suspending`, `WebAssembly.promising`), which Workers as
/// CPUs need (the scenarios run with it, their `wasm_thread_` twins
/// without it); CI pins NODE_PINNED.
fn node() -> Result<PathBuf> {
    let node = std::env::var_os("XTASK_NODE").map_or_else(|| PathBuf::from("node"), PathBuf::from);
    let out = Command::new(&node).arg("--version").output().map_err(|e| {
        format!(
            "wasm-test needs Node {NODE_MAJOR} or later ({node:?}: {e}); install {NODE_PINNED} \
             or set XTASK_NODE (docs/WORKFLOW.md, \"gala in WebAssembly\")"
        )
    })?;
    let version = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let major: u32 =
        version.trim_start_matches('v').split('.').next().unwrap_or("").parse().unwrap_or(0);
    if major < NODE_MAJOR {
        return Err(format!(
            "wasm-test needs Node {NODE_MAJOR} or later (JSPI, for Workers as CPUs), {node:?} is \
             {version:?}; install {NODE_PINNED} or set XTASK_NODE"
        ));
    }
    Ok(node)
}

/// The oldest Node wasm-test takes, and the one CI pins (ci.yml's `wasm`
/// job; docs/WORKFLOW.md).
const NODE_MAJOR: u32 = 24;
const NODE_PINNED: &str = "Node 24.24.0";

/// `wasm_test_in` with no mode chosen (`cargo xtask test`'s).
pub fn wasm_test(filter: Option<&str>) -> Result {
    wasm_test_in(filter, None, None)
}

/// `cargo xtask wasm-test [filter] [--x64wasm=<off|on|diff>]`: builds the
/// module and runs each scenario of WASM_SCENARIOS (those whose name
/// contains `filter`) in Node. `--x64wasm=` runs them in that mode of the
/// translator to WebAssembly (`x64wasm=` added to each command line that
/// does not choose one itself: the twins); `--workers=` likewise with
/// `workers=` (one Worker per thread, or one per processor: Workers as
/// CPUs). Without a filter, the
/// translator's own tests run first (`translator_test`). A failure keeps
/// the log, the last frame and the state dump in `target/failed/`.
pub fn wasm_test_in(filter: Option<&str>, x64wasm: Option<&str>, workers: Option<&str>) -> Result {
    if let Some(mode) = x64wasm
        && !matches!(mode, "off" | "on" | "diff")
    {
        return Err(format!("wasm-test: --x64wasm={mode}: the modes are off, on and diff"));
    }
    if let Some(mode) = workers
        && !matches!(mode, "thread" | "cpu")
    {
        return Err(format!("wasm-test: --workers={mode}: the modes are thread and cpu"));
    }
    if filter.is_none() {
        translator_test()?;
        memory_check()?;
        compile_check()?;
    }
    let module = build()?;
    let mut failed = Vec::new();
    for s in wasm_scenarios()?.iter().filter(|s| filter.is_none_or(|f| s.name.contains(f))) {
        let mut s = *s;
        if let Some(mode) = x64wasm
            && !s.cmdline.split_whitespace().any(|w| w.starts_with("x64wasm="))
        {
            s.cmdline = Box::leak(format!("{} x64wasm={mode}", s.cmdline).into_boxed_str());
        }
        if let Some(mode) = workers
            && !s.cmdline.split_whitespace().any(|w| w.starts_with("workers="))
        {
            s.cmdline = Box::leak(format!("{} workers={mode}", s.cmdline).into_boxed_str());
        }
        let started = Instant::now();
        match run_scenario(&module, &s) {
            Ok(()) => eprintln!(
                "xtask: wasm-test: {} ok in {:.1} s",
                s.name,
                started.elapsed().as_secs_f64()
            ),
            Err(e) => {
                eprintln!("xtask: wasm-test: {} FAILED: {e}", s.name);
                failed.push(s.name);
            }
        }
    }
    if failed.is_empty() {
        Ok(())
    } else {
        Err(format!("wasm-test: failed: {}", failed.join(", ")))
    }
}

/// The translator to WebAssembly's own tests (kernel/x64wasm: every
/// module through `WebAssembly.validate`, translated code run in Node
/// against x64emu), with wasm-test's Node. Release: the differential
/// cases take minutes unoptimised.
pub fn translator_test() -> Result {
    let node = node()?;
    eprintln!("xtask: wasm-test: the translator's tests (cargo test -p x64wasm, in Node)");
    let status = cargo()
        .args(["test", "--package", "x64wasm", "--release"])
        .env("X64WASM_NODE", &node)
        .status()
        .map_err(|e| format!("running cargo: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("xtask: wasm-test: the translator's tests failed ({status})"))
    }
}

/// wasm/js/memory-check.mjs: Workers made while another grows the shared
/// memory see all of it once they joined it (`joinMemory`, which every
/// Worker of the page's does before it runs a thread); it prints how many
/// that did not join missed grows (the engine's gap the join closes).
pub fn memory_check() -> Result {
    let node = node()?;
    let script = root().join("wasm/js/memory-check.mjs");
    eprintln!("xtask: wasm-test: the shared memory as new Workers see it (memory-check.mjs)");
    let status =
        Command::new(&node).arg(&script).status().map_err(|e| format!("running {node:?}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("xtask: wasm-test: memory-check.mjs failed ({status})"))
    }
}

/// wasm/js/x64wasm-check.mjs: compiling off the thread, a Worker's side
/// driven as the kernel drives it with a real compile Worker (a module
/// installed only once it arrived and was asked for again; one dropped
/// while compiling never installed; one refused refused).
pub fn compile_check() -> Result {
    let node = node()?;
    let script = root().join("wasm/js/x64wasm-check.mjs");
    eprintln!("xtask: wasm-test: compiling off the thread (x64wasm-check.mjs)");
    let status =
        Command::new(&node).arg(&script).status().map_err(|e| format!("running {node:?}: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("xtask: wasm-test: x64wasm-check.mjs failed ({status})"))
    }
}

fn run_scenario(module: &Path, s: &Scenario) -> Result {
    let dir = target_dir().join("wasm");
    std::fs::create_dir_all(&dir).map_err(|e| format!("{dir:?}: {e}"))?;
    let log_file = dir.join(format!("{}.log", s.name));
    let mut run = NodeRun::start(module, s, &log_file)?;
    // The screen check first (a GUI program's window while it runs).
    let screen = match screen_check(s.name) {
        Some(_) => drive(&mut run, s, &dir),
        None => Ok(()),
    };
    // The bridge's requests (a scenario of BRIDGE_CHECKS), once its
    // server is up.
    let screen = screen.and_then(|()| bridge(&mut run, s));
    // The packages asked for (a scenario of PACKAGE_CHECKS).
    let screen = screen.and_then(|()| package_steps(&mut run, s, &dir));
    let result = if run_program(s).is_some() {
        // The program's end ends the run (node-run exits with its status).
        screen.and_then(|()| run.finished()).and_then(|code| {
            if code == s.exit_status {
                Ok(())
            } else {
                Err(format!("node-run exited with {code}, not {}", s.exit_status))
            }
        })
    } else {
        let result = screen.and_then(|()| match screen_check(s.name) {
            Some(_) => Ok(()),
            None => run.wait_for(BOOT_OK_MARKER),
        });
        // The end-of-run report (the ledger, the clock), passed or not.
        let ended = run.ask_logged("end", ANSWER_WAIT);
        result.and_then(|()| ended.map(drop))
    };
    let result = result.and_then(|()| check_log(&run.log(), s)).and_then(|()| {
        // A Linux program's transcript against its expected.txt, as its
        // QEMU and gala-um runs are checked.
        match (super::lx_program(s), lx_base(s.name)) {
            (Some(_), Some(base)) => {
                super::lx_expect::check_boot(base, super::twin_base(base), s.cmdline, &run.log())
            }
            _ => Ok(()),
        }
    });
    if let Err(e) = &result {
        // What explains it: the kernel's state dump, then the log and the
        // last frame kept.
        if let Err(e) = run.ask_logged("dump", ANSWER_WAIT) {
            run.note(&format!("xtask: no state dump: {e}"));
        }
        run.note(&format!("xtask: {} FAILED: {e}", s.name));
        let failed = target_dir().join("failed");
        let _ = std::fs::create_dir_all(&failed);
        let _ = std::fs::write(failed.join(format!("{}.log", s.name)), run.log());
        for n in 0..8 {
            let ppm = dir.join(format!("{}.screen{n}.ppm", s.name));
            if ppm.exists() {
                let _ = std::fs::copy(&ppm, failed.join(format!("{}.screen{n}.ppm", s.name)));
            }
        }
        eprintln!("xtask: wasm-test: the log is target/failed/{}.log; its last lines:", s.name);
        let log = run.log();
        let lines: Vec<&str> = log.lines().collect();
        for line in &lines[lines.len().saturating_sub(40)..] {
            eprintln!("  {line}");
        }
    }
    result
}

/// The scenario's screen check (it has one).
fn drive(run: &mut NodeRun, s: &Scenario, dir: &Path) -> Result {
    let check = screen_check(s.name).ok_or(format!("{}: no screen check", s.name))?;
    run.wait_for(check.marker)?;
    screen(run, s, check, dir, true)?;
    run.note("xtask: screen ok");
    Ok(())
}

/// Requests to a server inside gala that wasm-test makes as the page's
/// service worker does (node-run's `bridge`: bridge.mjs's `serveBridge`,
/// kernel/src/web/bridge.rs), per scenario: the log line to wait for,
/// then each request (`METHOD PORT PATH`) and the start of its reply.
const BRIDGE_CHECKS: &[(&str, &str, &[BridgeRequest])] = &[(
    "wasm_nginx_bridge",
    "web: bridge: 127.0.0.1:80 is served",
    &[
        ("GET 80 /", "bridged 200 896 Welcome to nginx!"),
        // PCRE2's rewrite.
        ("GET 80 /old", "bridged 200 896 Welcome to nginx!"),
        ("HEAD 80 /", "bridged 200 0 -"),
        ("GET 80 /nope", "bridged 404 "),
        // An answer of many windows (Nginx's own 7 MiB program).
        ("GET 80 /nginx.exe user/bin/nginx.exe", "bridged 200 7480832 the same as "),
        // Refused by the kernel: not GET or HEAD, not a path, a port
        // nothing listens on.
        ("POST 80 /", "not bridged -2 "),
        ("GET 80 http://example.org/", "not bridged -2 "),
        ("GET 81 /", "not bridged -1 "),
    ],
)];

/// A bridged request (`METHOD PORT PATH [FILE]`) and its reply's start.
type BridgeRequest = (&'static str, &'static str);

/// Makes scenario `s`'s BRIDGE_CHECKS requests, each reply checked.
fn bridge(run: &mut NodeRun, s: &Scenario) -> Result {
    let Some((_, ready, requests)) = BRIDGE_CHECKS.iter().find(|c| c.0 == s.name) else {
        return Ok(());
    };
    run.wait_for(ready)?;
    for (request, want) in *requests {
        let reply = run.ask(&format!("bridge {request}"), ANSWER_WAIT)?;
        run.note(&format!("xtask: bridge {request}: {reply}"));
        if !reply.starts_with(want) {
            return Err(format!("bridge {request}: {reply:?}, not {want:?}..."));
        }
    }
    run.note("xtask: bridge ok");
    Ok(())
}

/// Runs `check`'s steps: each step's input (QEMU's monitor commands,
/// translated by `web_input`) and then its pixels on the Test frame,
/// dumped as a PPM until they match or PIXELS_WAIT passes.
/// With `whole`, the check is the scenario's whole screen check, whose
/// frames' flush count must have moved (a few steps of one, a package's,
/// may see a single frame).
fn screen(run: &mut NodeRun, s: &Scenario, check: &ScreenCheck, dir: &Path, whole: bool) -> Result {
    let mut at = WebPointer::default();
    // The frame's flush counts, first and last: a browser page redraws
    // only when it moves, so it must have moved with the pixels. The
    // first is read before any step's input: a check whose only pixels
    // match the first frame it looks at (Task Manager's window, drawn
    // already) would otherwise compare that frame's count with itself.
    let mut flushes: Option<(u64, u64)> = None;
    if whole {
        let base = dir.join(format!("{}.screen-start.ppm", s.name));
        flushes = match run.ask(&format!("frame {}", base.display()), ANSWER_WAIT) {
            Ok(reply) => {
                let n = frame_flushes(&reply)?;
                run.note(&format!("xtask: the frame's flush count before the steps: {n}"));
                Some((n, n))
            }
            // Nothing presented yet: every frame after it is a flush.
            Err(e) if e.contains("no frame yet") => Some((0, 0)),
            Err(e) => return Err(e),
        };
        let _ = std::fs::remove_file(&base);
    }
    for (n, step) in check.steps.iter().enumerate() {
        if !step.after.is_empty() {
            run.wait_for(step.after).map_err(|e| format!("step {n}: {e}"))?;
            // How long the program took to get there (a window's time to
            // show, interpreted).
            let at = run.started.elapsed().as_secs_f64();
            run.note(&format!(
                "xtask: step {n}: {:?} in the log {at:.2} s after the start",
                step.after
            ));
        }
        for command in step.input {
            for line in web_input(command, &mut at).map_err(|e| format!("step {n}: {e}"))? {
                run.ask(&line, ANSWER_WAIT).map_err(|e| format!("step {n}: {e}"))?;
            }
        }
        if step.pixels.is_empty() {
            continue;
        }
        let ppm = dir.join(format!("{}.screen{n}.ppm", s.name));
        let began = Instant::now();
        loop {
            let _ = std::fs::remove_file(&ppm);
            let checked = run
                .ask(&format!("frame {}", ppm.display()), ANSWER_WAIT)
                .and_then(|reply| {
                    let n = frame_flushes(&reply)?;
                    flushes = Some(flushes.map_or((n, n), |(first, _)| (first, n)));
                    read_ppm(&ppm)
                })
                .and_then(|(w, h, rgb)| check_pixels(w, h, &rgb, step.pixels));
            match checked {
                Ok(()) => {
                    let at = run.started.elapsed().as_secs_f64();
                    run.note(&format!("xtask: step {n}: pixels ok {at:.2} s after the start"));
                    break;
                }
                Err(e) if began.elapsed() >= PIXELS_WAIT => {
                    return Err(format!(
                        "step {n}: {e} (for {} s; the frame is {})",
                        PIXELS_WAIT.as_secs(),
                        ppm.display()
                    ));
                }
                Err(_) => thread::sleep(Duration::from_millis(200)),
            }
        }
        let _ = ppm_to_png(&ppm, &ppm.with_extension("png"));
    }
    match flushes {
        Some((first, last)) if whole && last <= first => Err(format!(
            "the frame's flush count stayed at {first} while its pixels changed: a page \
             would never redraw (the block's flush address is stale?)"
        )),
        _ => Ok(()),
    }
}

/// The flush count in a `frame` reply (`frame <w>x<h> flushes <n>`).
fn frame_flushes(reply: &str) -> Result<u64> {
    reply
        .rsplit_once(" flushes ")
        .and_then(|(_, n)| n.trim().parse().ok())
        .ok_or_else(|| format!("{reply:?} is not a frame reply"))
}

/// Lines no scenario may have: a thread trapped or panicked, or the
/// translator to WebAssembly went wrong (a block diverged from the
/// interpreter under `x64wasm=diff`, a Worker refused a module, a module
/// returned what it cannot: kernel/src/web/jit.rs).
const FAILURE_LINES: &[&str] = &[
    " trapped: ",
    "panicked at",
    "x64wasm: diverged",
    "refused by this Worker",
    "x64wasm is off from now on",
];

/// The scenario's expected lines are in the log, and none of
/// FAILURE_LINES.
fn check_log(log: &str, s: &Scenario) -> Result {
    if let Some(line) = log.lines().find(|l| FAILURE_LINES.iter().any(|f| l.contains(f))) {
        return Err(format!("the log says {line:?}"));
    }
    let missing: Vec<&str> = s.expect.iter().copied().filter(|e| !log.contains(e)).collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!("expected lines missing from the log: {missing:?}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The archive the page publishes as busybox-w32's source is that of
    /// the commit build.sh builds, and the applets' list is busybox's.
    #[test]
    fn busybox_source_is_the_built_commit() {
        let (tag, commit) = busybox_pin().unwrap();
        assert!(tag.starts_with("FRP-") && commit.len() == 40, "{tag} {commit}");
        let (pin, path) = busybox_source().unwrap();
        assert!(pin.url.contains(&commit) && path.ends_with(&format!("{commit}.tar.gz")));
        let applets = busybox_applets().unwrap();
        assert_eq!(applets.len(), 180);
        assert!(
            ["ls", "grep", "sed", "sh", "vi", "wc", "find"]
                .iter()
                .all(|a| applets.iter().any(|x| x == a))
        );
    }

    /// The Nginx source pinned for the page's notice is the release
    /// user/nginx/build.sh builds nginx.exe from.
    #[test]
    fn nginx_source_is_the_built_release() {
        assert_eq!(nginx_library_licenses().unwrap().len(), 3);
        let (version, pin, path) = nginx_source().unwrap();
        assert!(pin.url.ends_with(&format!("nginx-{version}.tar.gz")), "{}", pin.url);
        assert!(path.ends_with(&format!("nginx-{version}.tar.gz")));
    }

    /// Each package carries its program, where the kernel's start menu
    /// tile of it looks for it (nt::desktop::PROGRAMS: its
    /// `Package::Page` entry's target), files alone (no command line: the
    /// tile has its arguments), and no file the page's bundle has
    /// already (the kernel would refuse the install); its file is one
    /// `served` serves and a plain name the website copies.
    #[test]
    fn page_packages_are_whole() {
        let page = page_files().unwrap();
        let desktop = std::fs::read_to_string(root().join("kernel/src/nt/desktop/mod.rs")).unwrap();
        for p in PAGE_PACKAGES {
            let (bytes, files) = package_bytes(p).unwrap();
            assert!(files >= p.files.len(), "{}: {files} files", p.name);
            let dir = p
                .files
                .iter()
                .find(|(f, _)| f.ends_with(&format!("/{}", p.program)))
                .map(|&(_, d)| d)
                .unwrap_or_else(|| panic!("{}: does not carry {}", p.name, p.program));
            // The tile: the entry before its `Package::Page("<name>")`
            // names the program where the package puts it.
            let at = desktop
                .find(&format!("Package::Page(\"{}\")", p.name))
                .unwrap_or_else(|| panic!("{}: no start menu tile asks for it", p.name));
            let entry = &desktop[desktop[..at].rfind("Program {").unwrap()..at];
            let target = format!("C:\\\\{}\\\\{}", dir.replace('/', "\\\\"), p.program);
            assert!(entry.contains(&target), "{}: its tile has no {target}: {entry}", p.name);
            // No `start` directory: the format's files are its own.
            let start = [&5u32.to_le_bytes()[..], b"start"].concat();
            assert!(!bytes.windows(start.len()).any(|w| w == start), "{}: a start entry", p.name);
            for &(file, dir) in p.files {
                let name = file.rsplit('/').next().unwrap();
                assert!(!page.iter().any(|f| f.0 == dir && f.1 == name), "{}: {file}", p.name);
            }
            assert!(p.file.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c)));
            let dir = Path::new("/nowhere");
            assert!(served(&format!("/{}", p.file), dir, None, dir).is_some());
        }
    }

    #[test]
    fn monitor_input_becomes_absolute() {
        let mut at = WebPointer::default();
        assert_eq!(web_input("mouse_move 0 255", &mut at).unwrap(), ["pointer 640 655 0"]);
        assert_eq!(web_input("mouse_move 0 121", &mut at).unwrap(), ["pointer 640 776 0"]);
        assert_eq!(web_input("mouse_button 1", &mut at).unwrap(), ["pointer 640 776 1"]);
        assert_eq!(web_input("mouse_button 0", &mut at).unwrap(), ["pointer 640 776 0"]);
        // Clamped to the frame, as a screen's edge stops a mouse.
        assert_eq!(web_input("mouse_move 900 900", &mut at).unwrap(), ["pointer 1279 799 0"]);
        assert_eq!(
            web_input("mouse_move -9 0 1", &mut at).unwrap(),
            ["pointer 1270 799 0", "wheel 1"]
        );
    }

    #[test]
    fn keys_press_in_order_and_release_in_reverse() {
        let mut at = WebPointer::default();
        assert_eq!(
            web_input("sendkey meta_l", &mut at).unwrap(),
            ["key MetaLeft down", "key MetaLeft up"]
        );
        assert_eq!(
            web_input("sendkey alt-f4", &mut at).unwrap(),
            ["key AltLeft down", "key F4 down", "key F4 up", "key AltLeft up"]
        );
        assert_eq!(web_input("sendkey esc", &mut at).unwrap()[0], "key Escape down");
        assert_eq!(web_input("sendkey a", &mut at).unwrap()[0], "key KeyA down");
        assert_eq!(web_input("sendkey 7", &mut at).unwrap()[0], "key Digit7 down");
        assert!(web_input("sendkey f13", &mut at).is_err());
        assert!(web_input("screendump x", &mut at).is_err());
        assert!(web_input("mouse_move 1", &mut at).is_err());
    }

    #[test]
    fn every_wasm_screen_check_can_be_brought() {
        for s in WASM_SCENARIOS {
            let Some(check) = screen_check(s.name) else { continue };
            let mut at = WebPointer::default();
            for step in check.steps {
                for command in step.input {
                    web_input(command, &mut at).unwrap_or_else(|e| panic!("{}: {e}", s.name));
                }
            }
        }
    }

    /// Every module the loader's scripts import (`from './x.mjs'`) is one
    /// the page bundle carries and wasm-serve serves: a Worker whose
    /// import is missing fails before it says why ("a Worker failed").
    #[test]
    fn the_loaders_imports_are_published_and_served() {
        let module = Path::new("gala_wasm.wasm");
        for &file in PAGE_LOADER {
            assert!(
                served(&format!("/{file}"), module, None, module).is_some(),
                "{file} is not served"
            );
            let text = std::fs::read_to_string(root().join("wasm/js").join(file)).unwrap();
            for import in text.split("from './").skip(1) {
                let name = import.split('\'').next().unwrap();
                assert!(
                    PAGE_LOADER.contains(&name),
                    "{file} imports {name}, which PAGE_LOADER does not carry"
                );
            }
        }
    }

    /// The translator's twins name programs the wasm scenarios run.
    #[test]
    fn wasm_diff_twins_are_wasm_programs() {
        let all = wasm_scenarios().unwrap();
        for program in WASM_DIFF_TWINS {
            assert!(all.iter().any(|s| s.name == format!("wasm_diff_{program}")));
        }
        for program in WASM_INTERP_TWINS {
            assert!(all.iter().any(|s| s.name == format!("wasm_interp_{program}")));
        }
    }
}

/// The files `wasm-serve` serves (and nothing else): the page, its
/// scripts, the module, the bundle (`/bundle.bin`; the page runs without
/// one when it is not there), and the page's packages with the manifest
/// that lists them (`packages`: PAGE_PACKAGES, which the page offers).
fn served(
    path: &str,
    module: &Path,
    bundle: Option<&Path>,
    packages: &Path,
) -> Option<(PathBuf, &'static str)> {
    let js = root().join("wasm").join("js");
    if path == "/manifest.json" {
        return Some((packages.join("manifest.json"), "application/json"));
    }
    if let Some(p) = PAGE_PACKAGES.iter().find(|p| path.strip_prefix('/') == Some(p.file)) {
        return Some((packages.join(p.file), "application/octet-stream"));
    }
    Some(match path {
        "/bundle.bin" => (bundle?.to_path_buf(), "application/octet-stream"),
        "/" | "/index.html" => (js.join("index.html"), "text/html; charset=utf-8"),
        "/gala.mjs" => (js.join("gala.mjs"), "text/javascript; charset=utf-8"),
        "/worker.mjs" => (js.join("worker.mjs"), "text/javascript; charset=utf-8"),
        "/page.mjs" => (js.join("page.mjs"), "text/javascript; charset=utf-8"),
        "/x64wasm.mjs" => (js.join("x64wasm.mjs"), "text/javascript; charset=utf-8"),
        "/x64wasm-compile.mjs" => {
            (js.join("x64wasm-compile.mjs"), "text/javascript; charset=utf-8")
        }
        "/http.mjs" => (js.join("http.mjs"), "text/javascript; charset=utf-8"),
        "/bridge.mjs" => (js.join("bridge.mjs"), "text/javascript; charset=utf-8"),
        "/package.mjs" => (js.join("package.mjs"), "text/javascript; charset=utf-8"),
        "/bridge-sw.js" => (js.join("bridge-sw.js"), "text/javascript; charset=utf-8"),
        "/gala_wasm.wasm" => (module.to_path_buf(), "application/wasm"),
        _ => return None,
    })
}

/// Answers one HTTP request: a GET of a `served` file, with the headers
/// that make the page cross-origin isolated (SharedArrayBuffer, which the
/// module's shared memory is, needs them).
fn answer(mut stream: std::net::TcpStream, module: &Path, bundle: Option<&Path>, packages: &Path) {
    let mut request = Vec::new();
    let mut buf = [0u8; 4096];
    while !request.windows(4).any(|w| w == b"\r\n\r\n") && request.len() < 65536 {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => request.extend_from_slice(&buf[..n]),
        }
    }
    let request = String::from_utf8_lossy(&request);
    let mut words = request.split_whitespace();
    let (method, target) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
    let path = target.split('?').next().unwrap_or("");
    let (status, kind, body) = match (method, served(path, module, bundle, packages)) {
        ("GET", Some((file, kind))) => match std::fs::read(&file) {
            Ok(body) => ("200 OK", kind, body),
            Err(e) => {
                ("500 Internal Server Error", "text/plain", format!("{file:?}: {e}\n").into_bytes())
            }
        },
        ("GET", None) => ("404 Not Found", "text/plain", b"not one of the page's files\n".to_vec()),
        _ => ("405 Method Not Allowed", "text/plain", b"GET only\n".to_vec()),
    };
    eprintln!("xtask: wasm-serve: {method} {target}: {status}");
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\
         Cross-Origin-Opener-Policy: same-origin\r\n\
         Cross-Origin-Embedder-Policy: require-corp\r\n\
         Cross-Origin-Resource-Policy: same-origin\r\n\
         Cache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).and_then(|()| stream.write_all(&body));
}

/// `cargo xtask wasm-serve [--port N] [--check]`: builds the module and
/// serves the page (wasm/js/index.html) on 127.0.0.1, with the page's
/// packages (PAGE_PACKAGES), which it offers. With `--check`, loads it in
/// Playwright's Chromium (wasm/js/browser-check.mjs: the desktop drawn on
/// the canvas, the start menu from the Windows key and from a click, a
/// package asked for and Nginx's page opened in a second tab), prints
/// what it measured and stops.
pub fn serve(args: &[String]) -> Result {
    let mut port = 8080u16;
    let mut check = false;
    let mut run = None;
    let mut it = args.iter();
    const USAGE: &str =
        "usage: cargo xtask wasm-serve [--port N] [--run=<program>.exe[,...]] [--check]";
    while let Some(a) = it.next() {
        match a.as_str() {
            "--port" => port = it.next().and_then(|p| p.parse().ok()).ok_or(USAGE)?,
            "--check" => check = true,
            other if other.starts_with("--run=") => run = Some(&other["--run=".len()..]),
            other => return Err(format!("wasm-serve: {other:?} is not an option; {USAGE}")),
        }
    }
    // The check runs hello.exe on the page too (the browser's user mode).
    if check {
        run = run.or(Some("hello.exe"));
    }
    let module = build()?;
    // The page's bundle: its start menu's programs (PAGE_PROGRAMS) and
    // --run='s, made as wasm-test's are; its packages beside it, as the
    // published page's are.
    let bundle = Some(bundle(&Scenario {
        name: "wasm_serve",
        cmdline: Box::leak(format!("run={}", run.unwrap_or("")).into_boxed_str()),
        exit_status: 0,
        expect: &[],
    })?);
    let packages = scenario_packages("wasm_serve", false)?;
    // --check: a free port of the system's choosing.
    let listener = std::net::TcpListener::bind(("127.0.0.1", if check { 0 } else { port }))
        .map_err(|e| format!("wasm-serve: 127.0.0.1:{port}: {e}"))?;
    let addr = listener.local_addr().map_err(|e| e.to_string())?;
    // The page's command line (the page's default, with run= and
    // start=), percent-encoded as a query's value.
    let mut cmdline = String::from("presenter=test");
    if let Some(names) = run {
        cmdline += &format!(" run={names}");
    }
    let query: String = cmdline
        .bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'.' | b'-' | b'_' | b',' => {
                char::from(b).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect();
    let url = if cmdline == "presenter=test" {
        format!("http://{addr}/")
    } else {
        format!("http://{addr}/?cmdline={query}")
    };
    let serving = module.clone();
    let bundle_served = bundle.clone();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let module = serving.clone();
            let bundle = bundle_served.clone();
            let packages = packages.clone();
            thread::spawn(move || answer(stream, &module, bundle.as_deref(), &packages));
        }
    });
    if !check {
        eprintln!("xtask: wasm-serve: open {url} (Ctrl-C stops)");
        loop {
            thread::park();
        }
    }
    let shot = target_dir().join("wasm").join("browser.png");
    let status = Command::new(node()?)
        .arg(root().join("wasm").join("js").join("browser-check.mjs"))
        .arg(&url)
        .arg(&shot)
        .status()
        .map_err(|e| format!("running node: {e}"))?;
    if status.success() {
        eprintln!("xtask: wasm-serve: the browser check passed (the page: {})", shot.display());
        Ok(())
    } else {
        Err(format!(
            "wasm-serve: the browser check failed ({status}); the page: {}",
            shot.display()
        ))
    }
}

/// The loader's files the page bundle carries beside the module and the
/// programs' bundle (`wasm-page`): the page's side, a thread's Worker,
/// the Worker's side of translated code (worker.mjs imports it), and
/// what a page calls to show the desktop. wasm-serve's own page
/// (index.html) is not among them: the website brings its own. Each is
/// also one of `served`'s.
const PAGE_LOADER: &[&str] = &[
    "gala.mjs",
    "worker.mjs",
    "x64wasm.mjs",
    "x64wasm-compile.mjs",
    "http.mjs",
    "bridge.mjs",
    "package.mjs",
    "page.mjs",
    // The service worker's side of the bridge (the website's coi-sw.js
    // imports it; wasm-serve's page registers it).
    "bridge-sw.js",
];

/// `cargo xtask wasm-page <dir>`: the page bundle, what the website
/// publishes at gala-os.com/try/ (docs/GALA_WEB.md "The published page";
/// WORKFLOW "The website"): the module (`gala_wasm.wasm`), the start
/// menu's programs (`bundle.bin`, PAGE_PROGRAMS, nothing run at boot),
/// the loader (PAGE_LOADER) and `manifest.json`, which names the commit
/// and the build's date and lists each file's size and SHA-256 (the
/// website's build checks every file against it). `<dir>` is made, or
/// replaced when it holds an earlier page bundle; anything else there
/// is refused.
pub fn page(args: &[String]) -> Result {
    const USAGE: &str = "usage: cargo xtask wasm-page <dir>";
    let [dir] = args else { return Err(USAGE.into()) };
    if dir.starts_with("--") {
        return Err(USAGE.into());
    }
    let dir = PathBuf::from(dir);
    fresh_dir(&dir, "wasm-page")?;
    let module = build()?;
    let bundle = bundle(&Scenario { name: "wasm_page", cmdline: "", exit_status: 0, expect: &[] })?;
    let js = root().join("wasm").join("js");
    let mut files: Vec<(String, PathBuf)> =
        vec![("gala_wasm.wasm".into(), module), ("bundle.bin".into(), bundle)];
    files.extend(PAGE_LOADER.iter().map(|f| (f.to_string(), js.join(f))));
    let mut lines = Vec::new();
    let mut total = 0u64;
    let download: u64 = files
        .iter()
        .take(2)
        .map(|(_, from)| std::fs::metadata(from).map(|m| m.len()).unwrap_or(0))
        .sum();
    for (name, from) in &files {
        let data = std::fs::read(from).map_err(|e| format!("{from:?}: {e}"))?;
        total += data.len() as u64;
        lines.push(listed(&dir, name, &data)?);
    }
    let (commit, dirty) = commit()?;
    // busybox-w32 is GPL-2.0: its corresponding source, its license and
    // the page's notice of both go beside the binary (`page_licenses`).
    for (name, from) in page_licenses(&commit)? {
        let data = std::fs::read(&from).map_err(|e| format!("{from:?}: {e}"))?;
        total += data.len() as u64;
        lines.push(listed(&dir, &name, &data)?);
        files.push((name, from));
    }
    // The packages a visitor can ask for (PAGE_PACKAGES): each file beside
    // the others, listed among them (so the website's build checks and
    // copies it as any) and in `packages`.
    let (package_files, packages, package_bytes) = write_packages(&dir, false)?;
    lines.extend(package_files);
    total += package_bytes;
    let programs = PAGE_PROGRAMS
        .iter()
        .map(|(file, dir, _)| format!("\"C:/{dir}/{file}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let manifest = format!(
        "{{\n  \"format\": 1,\n  \"commit\": \"{commit}\",\n  \"dirty\": {dirty},\n  \
         \"built\": \"{}\",\n  \"cmdline\": \"presenter=test\",\n  \"programs\": [{programs}],\n  \
         \"bytes\": {total},\n  \"files\": [\n{}\n  ],\n  \"packages\": [\n{}\n  ]\n}}\n",
        utc_now(),
        lines.join(",\n"),
        packages.join(",\n")
    );
    std::fs::write(dir.join("manifest.json"), manifest).map_err(|e| format!("{dir:?}: {e}"))?;
    eprintln!(
        "xtask: wasm-page: {} ({} files, {:.1} MiB; commit {commit}{}): the page downloads \
         {:.1} MiB at Start (the module and bundle.bin), the packages {:.1} MiB more when asked for",
        dir.display(),
        lines.len() + 1,
        total as f64 / (1024.0 * 1024.0),
        if dirty { ", with changes not committed" } else { "" },
        download as f64 / (1024.0 * 1024.0),
        package_bytes as f64 / (1024.0 * 1024.0),
    );
    Ok(())
}

/// Makes a bundle's directory, in the place of an earlier bundle; anything
/// else there is refused. `what`: the command.
pub(crate) fn fresh_dir(dir: &Path, what: &str) -> Result {
    if dir.exists() {
        if !dir.join("manifest.json").exists()
            && std::fs::read_dir(dir).map_err(|e| format!("{dir:?}: {e}"))?.next().is_some()
        {
            return Err(format!(
                "{what}: {dir:?} is not empty and holds no page bundle (manifest.json): not replaced"
            ));
        }
        std::fs::remove_dir_all(dir).map_err(|e| format!("{dir:?}: {e}"))?;
    }
    std::fs::create_dir_all(dir).map_err(|e| format!("{dir:?}: {e}"))
}

/// Writes a bundle's file: its line in the manifest's `files`.
pub(crate) fn listed(dir: &Path, name: &str, data: &[u8]) -> Result<String> {
    std::fs::write(dir.join(name), data).map_err(|e| format!("{dir:?}/{name}: {e}"))?;
    Ok(format!(
        "    {{ \"name\": \"{name}\", \"bytes\": {}, \"sha256\": \"{}\" }}",
        data.len(),
        tuf::hex(&super::sha256::digest(data))
    ))
}

/// The commit a bundle is built from, and whether there are changes not
/// committed, which make it something no commit names.
pub(crate) fn commit() -> Result<(String, bool)> {
    let git = |args: &[&str]| -> Result<String> {
        let out = Command::new("git")
            .args(args)
            .current_dir(root())
            .output()
            .map_err(|e| format!("git {args:?}: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "git {args:?} failed ({}): {}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
    };
    let commit = git(&["rev-parse", "HEAD"])?;
    let dirty = !git(&["status", "--porcelain", "--untracked-files=no"])?.is_empty();
    Ok((commit, dirty))
}

/// busybox-w32's pin as user/busybox/build.sh names it: (its tag, its
/// commit), from the script's `TAG=` and `COMMIT=` lines.
pub(crate) fn busybox_pin() -> Result<(String, String)> {
    let path = root().join("user/busybox/build.sh");
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{path:?}: {e}"))?;
    let value = |name: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(name))
            .map(|v| v.trim().to_string())
            .ok_or(format!("{path:?}: no {name} line"))
    };
    Ok((value("TAG=")?, value("COMMIT=")?))
}

/// The PREBUILT pin of busybox-w32's source archive (GitHub's archive of
/// build.sh's commit) and the path it is fetched to.
fn busybox_source() -> Result<(&'static super::Prebuilt, String)> {
    let (_, commit) = busybox_pin()?;
    let p = super::PREBUILT
        .iter()
        .find(|p| p.name == "busybox-w32-source")
        .ok_or("no PREBUILT busybox-w32-source")?;
    let file = format!("{commit}.tar.gz");
    if p.members != [file.as_str()] || !p.url.ends_with(&format!("/{file}")) {
        return Err(format!(
            "PREBUILT busybox-w32-source ({}) is not the archive of user/busybox/build.sh's \
             commit {commit}: re-pin it with the build",
            p.url
        ));
    }
    Ok((p, format!("target/prebuilt/{}/{file}", p.name)))
}

/// Nginx's pin as user/nginx/build.sh names it: (its version, the
/// release archive's SHA-256), from the script's `VERSION=` and
/// `SHA256=` lines, and the PREBUILT pin of that archive (checked to be
/// the same release) with the path it is fetched to.
fn nginx_source() -> Result<(String, &'static super::Prebuilt, String)> {
    let path = root().join("user/nginx/build.sh");
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{path:?}: {e}"))?;
    let value = |name: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(name))
            .map(|v| v.trim().to_string())
            .ok_or(format!("{path:?}: no {name} line"))
    };
    let (version, sha256) = (value("VERSION=")?, value("SHA256=")?);
    let p = super::PREBUILT
        .iter()
        .find(|p| p.name == "nginx-source")
        .ok_or("no PREBUILT nginx-source")?;
    let file = format!("nginx-{version}.tar.gz");
    if p.members != [file.as_str()] || !p.url.ends_with(&format!("/{file}")) || p.checksum != sha256
    {
        return Err(format!(
            "PREBUILT nginx-source ({}, {}) is not user/nginx/build.sh's release {version} \
             ({sha256}): re-pin it with the build",
            p.url, p.checksum
        ));
    }
    Ok((version, p, format!("target/prebuilt/{}/{file}", p.name)))
}

/// The license texts of the libraries built into nginx.exe, as
/// `(published name, path)`, from their PREBUILT pins; refused unless each
/// pin's URL names the release user/nginx/build.sh builds (its ZLIB, PCRE2
/// and OPENSSL), so a version bump there re-pins them too.
fn nginx_library_licenses() -> Result<Vec<(String, std::path::PathBuf)>> {
    let path = root().join("user/nginx/build.sh");
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{path:?}: {e}"))?;
    let value = |name: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(name))
            .map(|v| v.trim().to_string())
            .ok_or(format!("{path:?}: no {name} line"))
    };
    let mut out = Vec::new();
    for (pin, var, tag, published) in [
        ("nginx-zlib-license", "ZLIB=", "/v", "zlib-LICENSE.txt"),
        ("nginx-pcre2-license", "PCRE2=", "/pcre2-", "pcre2-LICENCE.txt"),
        ("nginx-openssl-license", "OPENSSL=", "/openssl-", "openssl-LICENSE.txt"),
    ] {
        let version = value(var)?;
        let p =
            super::PREBUILT.iter().find(|p| p.name == pin).ok_or(format!("no PREBUILT {pin}"))?;
        if !p.url.contains(&format!("{tag}{version}/")) {
            return Err(format!(
                "PREBUILT {pin} ({}) is not of user/nginx/build.sh's {var}{version}: \
                 re-pin it with the build",
                p.url
            ));
        }
        out.push((
            published.to_string(),
            root().join(format!("target/prebuilt/{pin}/{}", p.members[0])),
        ));
    }
    Ok(out)
}

/// What the page publishes beside its bundle because busybox-w32 is
/// GPL-2.0 (THIRD_PARTY.md; GALA_WEB "The page's Command Prompt"): the
/// corresponding source of the busybox.exe it carries (the archive of
/// the commit user/busybox/build.sh builds, `busybox-w32-<commit>.tar.gz`,
/// fetched once and checked against its pin), the license out of it
/// (`busybox-w32-LICENSE.txt`) and the notice the page links to
/// (`licenses.txt`: what the page runs, under which licenses, where
/// the source is). `commit` is gala's. (name in the page bundle, file.)
fn page_licenses(commit: &str) -> Result<Vec<(String, PathBuf)>> {
    let (tag, bb_commit) = busybox_pin()?;
    let (pin, archive) = busybox_source()?;
    super::fetch_prebuilt(&archive)?;
    let archive = root().join(archive);
    let out = target_dir().join("wasm");
    std::fs::create_dir_all(&out).map_err(|e| format!("{out:?}: {e}"))?;
    // The license, as the source tree has it.
    let license = Command::new("tar")
        .arg("-xzOf")
        .arg(&archive)
        .arg(format!("busybox-w32-{bb_commit}/LICENSE"))
        .output()
        .map_err(|e| format!("tar: {e}"))?;
    if !license.status.success() || license.stdout.is_empty() {
        return Err(format!("{archive:?}: no LICENSE in it ({})", license.status));
    }
    let license_file = out.join("busybox-w32-LICENSE.txt");
    std::fs::write(&license_file, &license.stdout).map_err(|e| format!("{license_file:?}: {e}"))?;
    let source_name = format!("busybox-w32-{bb_commit}.tar.gz");
    let notice = format!(
        "gala in your browser: what this page runs, and its licenses\n\
         \n\
         This page runs gala, built from commit {commit} of\n\
         https://github.com/bjorn-ali-goransson/gala-os. gala's own code is\n\
         not licensed for use (LICENSE in that repository); the third-party\n\
         code it carries is listed, with where it comes from and its license,\n\
         in THIRD_PARTY.md at that commit.\n\
         \n\
         BusyBox for Windows (busybox-w32)\n\
         \n\
         The Command Prompt's commands (ls, grep, sed, sh, vi and the rest)\n\
         are busybox-w32, C:\\Program Files\\BusyBox\\busybox.exe in this\n\
         page's bundle.bin, built unmodified from its {tag} release, commit\n\
         {bb_commit} of https://github.com/rmyorston/busybox-w32\n\
         (user/busybox/build.sh in gala's repository). It is licensed under\n\
         the GNU General Public License, version 2: busybox-w32-LICENSE.txt\n\
         beside this file.\n\
         \n\
         Its complete corresponding source is beside this file too:\n\
         {source_name}\n\
         (SHA-256 {}),\n\
         the archive of that commit (also at {}).\n",
        pin.checksum, pin.url
    );
    // Nginx (the `nginx` package): BSD-2-Clause, whose notice goes with
    // the binary: its LICENSE, out of the release archive build.sh builds.
    let (nginx_version, nginx_pin, nginx_archive) = nginx_source()?;
    super::fetch_prebuilt(&nginx_archive)?;
    let nginx_archive = root().join(nginx_archive);
    let nginx_license = Command::new("tar")
        .arg("-xzOf")
        .arg(&nginx_archive)
        .arg(format!("nginx-{nginx_version}/LICENSE"))
        .output()
        .map_err(|e| format!("tar: {e}"))?;
    if !nginx_license.status.success() || nginx_license.stdout.is_empty() {
        return Err(format!("{nginx_archive:?}: no LICENSE in it ({})", nginx_license.status));
    }
    let nginx_license_file = out.join("nginx-LICENSE.txt");
    std::fs::write(&nginx_license_file, &nginx_license.stdout)
        .map_err(|e| format!("{nginx_license_file:?}: {e}"))?;
    let notice = format!(
        "{notice}\n\
         Nginx\n\
         \n\
         The web server the page starts when asked (the start menu's \"Web\n\
         server (Nginx)\": the package nginx.bin beside this file, fetched\n\
         only then) is Nginx\n\
         {nginx_version}, C:\\nginx\\nginx.exe once installed, built unmodified from\n\
         its release {} (SHA-256 {})\n\
         by user/nginx/build.sh in gala's repository, with zlib, PCRE2 and\n\
         OpenSSL built into it (the versions and their sources are in that\n\
         script). Nginx is licensed under the 2-clause BSD license:\n\
         nginx-LICENSE.txt beside this file. zlib is under the zlib license\n\
         (zlib-LICENSE.txt), PCRE2 under the 3-clause BSD license with the\n\
         PCRE2 exception (pcre2-LICENCE.txt) and OpenSSL under the Apache\n\
         License 2.0 (openssl-LICENSE.txt), each beside this file, as the\n\
         releases built carry them.\n",
        nginx_pin.url, nginx_pin.checksum
    );
    let mut library_licenses = Vec::new();
    for (name, from) in nginx_library_licenses()? {
        let rel = from.strip_prefix(root()).map_err(|e| format!("{from:?}: {e}"))?;
        super::fetch_prebuilt(&rel.to_string_lossy())?;
        let to = out.join(&name);
        std::fs::copy(&from, &to).map_err(|e| format!("{from:?} to {to:?}: {e}"))?;
        library_licenses.push((name, to));
    }
    let notice_file = out.join("licenses.txt");
    std::fs::write(&notice_file, notice).map_err(|e| format!("{notice_file:?}: {e}"))?;
    Ok(vec![
        (source_name, archive),
        ("busybox-w32-LICENSE.txt".into(), license_file),
        ("nginx-LICENSE.txt".into(), nginx_license_file),
        ("licenses.txt".into(), notice_file),
    ]
    .into_iter()
    .chain(library_licenses)
    .collect())
}

/// Now, as RFC 3339 in UTC to the second (the manifest's `built`).
pub(crate) fn utc_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    tuf::Time(i64::try_from(secs).unwrap_or(0)).to_string()
}
