//! The `gala` command's commands, each described once (ROADMAP MCP step
//! 1): its words, summary, category, arguments and whether it only reads
//! or changes the machine. The command line's parser ([`parse`]), `gala
//! help` ([`help`], [`command_help`]) and the MCP server's tools
//! (`crate::mcp`: names, input schemas, hints) are all made from
//! [`COMMANDS`], so the four never disagree, and a new command (a new
//! shasha feature's, ROADMAP SD) is a tool with nothing more to write.
//!
//! The words are UTF-16, as the process's command line is; the parser
//! answers with indices into them, so the program reads the values where
//! they are.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write;

/// What a command is about: `gala help` groups by it and an AI client
/// loads tools by it (`gala_tools`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Category {
    Desktop,
    Network,
    Processes,
    Programs,
    Sessions,
    Machine,
    Diagnostics,
    /// `gala help` and `gala mcp`: this command itself, never a tool.
    Gala,
}

impl Category {
    pub const ALL: [Category; 8] = [
        Category::Desktop,
        Category::Network,
        Category::Processes,
        Category::Programs,
        Category::Sessions,
        Category::Machine,
        Category::Diagnostics,
        Category::Gala,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Category::Desktop => "desktop",
            Category::Network => "network",
            Category::Processes => "processes",
            Category::Programs => "programs",
            Category::Sessions => "sessions",
            Category::Machine => "machine",
            Category::Diagnostics => "diagnostics",
            Category::Gala => "gala",
        }
    }

    pub fn summary(self) -> &'static str {
        match self {
            Category::Desktop => {
                "the graphical shell: windows, the start menu, the notification area, the wallpaper"
            }
            Category::Network => "Wi-Fi: the adapter, the networks in range, connecting",
            Category::Processes => "the processes and threads, Windows and Linux",
            Category::Programs => {
                "installing, upgrading and removing software (winget packages, Linux distributions)"
            }
            Category::Sessions => "the sessions the console shows",
            Category::Machine => "the machine itself (installing gala onto a disk)",
            Category::Diagnostics => "what gala has kept about what it lacks (gap reports)",
            Category::Gala => "this command",
        }
    }

    pub fn from_name(name: &str) -> Option<Category> {
        Category::ALL.into_iter().find(|c| c.name() == name)
    }
}

/// What a command does to the machine: an MCP tool's hints, and which
/// tools the server offers without asking first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    /// Only reads.
    Reads,
    /// Changes something that can be changed back (a window's place, the
    /// wallpaper, a program started, a package installed).
    Changes,
    /// Ends, closes, removes or erases something.
    Destroys,
}

/// An argument's kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A word of text.
    Text,
    /// A number: decimal (with a sign) or 0x hexadecimal.
    Number,
    /// A window: its HWND, or its title (whole, or a part only one title
    /// has; any case).
    Window,
    /// One of these words (any case).
    Choice(&'static [&'static str]),
    /// `--name`, on or off.
    Flag,
    /// `--name <value>`.
    Value,
}

impl Kind {
    /// An option (`--name`) rather than a word in its place.
    pub fn is_option(self) -> bool {
        matches!(self, Kind::Flag | Kind::Value)
    }
}

/// One argument of a command.
#[derive(Clone, Copy, Debug)]
pub struct Arg {
    /// Its name: the option's (`copy` is `--copy`), the MCP property's
    /// (with `_` for `-`).
    pub name: &'static str,
    pub kind: Kind,
    pub required: bool,
    /// It takes several words: a window title given unquoted, a
    /// program's arguments.
    pub many: bool,
    /// From here on every word is this argument's, `--` words included
    /// (the arguments of a program `gala start` runs).
    pub pass: bool,
    /// What `gala help` shows in its place (empty: the name).
    pub shown: &'static str,
    pub about: &'static str,
}

const fn arg(name: &'static str, kind: Kind, about: &'static str) -> Arg {
    Arg { name, kind, required: true, many: false, pass: false, shown: "", about }
}

const fn opt(name: &'static str, kind: Kind, about: &'static str) -> Arg {
    Arg { name, kind, required: false, many: false, pass: false, shown: "", about }
}

const fn window() -> Arg {
    Arg {
        name: "window",
        kind: Kind::Window,
        required: true,
        many: true,
        pass: false,
        shown: "",
        about: "the window: its HWND (as `gala windows` prints it) or its title (whole, or a part only one title has; any case)",
    }
}

const fn shown(mut a: Arg, shown: &'static str) -> Arg {
    a.shown = shown;
    a
}

/// Which command, for the program's dispatch (an exhaustive match: a
/// command in the table with no code is a compile error there).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Id {
    Help,
    Start,
    Windows,
    Programs,
    Activate,
    Minimize,
    Maximize,
    Restore,
    Close,
    Snap,
    Move,
    Wallpaper,
    Display,
    DisplayScale,
    Tray,
    TrayClick,
    WifiStatus,
    WifiScan,
    WifiConnect,
    WifiDisconnect,
    WifiForget,
    WifiAgent,
    Ps,
    Stats,
    Gpu,
    Kill,
    ConsoleAttach,
    ConsoleDetach,
    Attach,
    Install,
    Search,
    List,
    Upgrade,
    Uninstall,
    LinuxInstall,
    Gaps,
    GapsShow,
    GapsRm,
    Setup,
    Kiosk,
    KioskOff,
    Update,
    RemoteAllow,
    Mcp,
}

/// One command.
#[derive(Debug)]
pub struct Command {
    pub id: Id,
    /// Its words (`gaps show` is two).
    pub words: &'static [&'static str],
    /// Other names of its first word (winget's: `add` for `install`).
    pub aliases: &'static [&'static str],
    pub summary: &'static str,
    /// More for `gala help <command>` and the tool's description.
    pub more: &'static str,
    pub category: Category,
    pub effect: Effect,
    /// It reaches outside the machine (downloads).
    pub open_world: bool,
    pub args: &'static [Arg],
    /// The start of its usage error ("snap where?"); empty: none.
    pub hint: &'static str,
    /// Its module reads its own arguments (the package commands keep
    /// winget's options and short forms; `gaps` and `setup` their own);
    /// [`Command::args`] then describes them for help and the tools.
    pub own: bool,
    /// An MCP tool (all but `help` and `mcp`).
    pub tool: bool,
}

const fn cmd(
    id: Id,
    words: &'static [&'static str],
    category: Category,
    effect: Effect,
) -> Command {
    Command {
        id,
        words,
        aliases: &[],
        summary: "",
        more: "",
        category,
        effect,
        open_world: false,
        args: &[],
        hint: "",
        own: false,
        tool: true,
    }
}

use Category as C;
use Effect as E;

const SIDES: &[&str] = &["left", "right", "up", "down"];

/// Every command, in `gala help`'s order.
pub static COMMANDS: &[Command] = &[
    Command {
        summary: "this text; with a command, that command's",
        aliases: &["-h", "--help", "/?"],
        args: &[Arg { many: true, ..opt("command", Kind::Text, "the command to describe") }],
        tool: false,
        ..cmd(Id::Help, &["help"], C::Gala, E::Reads)
    },
    Command {
        summary: "start a program (a path, a start menu name, a file name)",
        more: "The program runs as gala's caller (a copy of its token, as CreateProcess does); its process id is printed.",
        args: &[
            arg("program", Kind::Text, "a path, a start menu name or a file name"),
            Arg {
                many: true,
                pass: true,
                shown: "arguments",
                ..opt("arguments", Kind::Text, "the program's arguments, as they are")
            },
        ],
        hint: "start what?",
        ..cmd(Id::Start, &["start"], C::Desktop, E::Changes)
    },
    Command {
        summary: "list the windows (the taskbar's)",
        more: "Each window's HWND, process id, state (active, minimized, maximized, snapped or normal), rectangle and title.",
        ..cmd(Id::Windows, &["windows"], C::Desktop, E::Reads)
    },
    Command {
        summary: "list the start menu",
        ..cmd(Id::Programs, &["programs"], C::Desktop, E::Reads)
    },
    Command {
        summary: "bring a window to the front (restored)",
        args: &[window()],
        hint: "which window?",
        ..cmd(Id::Activate, &["activate"], C::Desktop, E::Changes)
    },
    Command {
        summary: "minimize a window",
        args: &[window()],
        hint: "which window?",
        ..cmd(Id::Minimize, &["minimize"], C::Desktop, E::Changes)
    },
    Command {
        summary: "maximize a window",
        args: &[window()],
        hint: "which window?",
        ..cmd(Id::Maximize, &["maximize"], C::Desktop, E::Changes)
    },
    Command {
        summary: "back from minimized, maximized or snapped",
        args: &[window()],
        hint: "which window?",
        ..cmd(Id::Restore, &["restore"], C::Desktop, E::Changes)
    },
    Command {
        summary: "ask a window's program to close it",
        more: "As the close button does: the program may ask to save first, or refuse.",
        args: &[window()],
        hint: "which window?",
        ..cmd(Id::Close, &["close"], C::Desktop, E::Destroys)
    },
    Command {
        summary: "snap a window to a side of the screen",
        args: &[arg("side", Kind::Choice(SIDES), "the side (up: maximized)"), window()],
        hint: "snap where?",
        ..cmd(Id::Snap, &["snap"], C::Desktop, E::Changes)
    },
    Command {
        summary: "move and size a window",
        args: &[
            window(),
            arg("x", Kind::Number, "the left edge, in pixels"),
            arg("y", Kind::Number, "the top edge, in pixels"),
            arg("width", Kind::Number, "the width, in pixels (more than 0)"),
            arg("height", Kind::Number, "the height, in pixels (more than 0)"),
        ],
        ..cmd(Id::Move, &["move"], C::Desktop, E::Changes)
    },
    Command {
        summary: "dunes, ribbons, najdi, night or drawn",
        args: &[arg("name", Kind::Text, "the wallpaper: dunes, ribbons, najdi, night or drawn")],
        hint: "which wallpaper?",
        ..cmd(Id::Wallpaper, &["wallpaper"], C::Desktop, E::Changes)
    },
    Command {
        summary: "the screen's scale: its DPI, the one recommended for the panel, and who chose it",
        more: "The recommendation is Windows' rule over the panel's size from its EDID: 100, 125, 150, 175 or 200% by pixels an inch, lowered while fewer than 720 lines would be left.",
        ..cmd(Id::Display, &["display"], C::Desktop, E::Reads)
    },
    Command {
        summary: "set the screen's scale (100, 125, 150, 175, 200, or recommended)",
        more: "Kept where Windows keeps it (HKCU\\Control Panel\\Desktop LogPixels, with Win8DpiScaling 1) and applied at once: DPI-unaware windows are stretched anew, per-monitor-aware programs get WM_DPICHANGED. `recommended` goes back to the panel's.",
        args: &[arg(
            "scale",
            Kind::Choice(&["100", "125", "150", "175", "200", "recommended"]),
            "the scale in percent, or recommended",
        )],
        hint: "which scale?",
        ..cmd(Id::DisplayScale, &["display", "scale"], C::Desktop, E::Changes)
    },
    Command {
        summary: "list the notification area's icons",
        ..cmd(Id::Tray, &["tray"], C::Desktop, E::Reads)
    },
    Command {
        summary: "click an icon (its program gets what a click with the mouse sends it)",
        args: &[
            arg("hwnd", Kind::Number, "the icon's window, as `gala tray` lists it"),
            arg("id", Kind::Number, "the icon's id, as `gala tray` lists it"),
            opt("button", Kind::Choice(&["right"]), "right: a right click (else a left one)"),
        ],
        ..cmd(Id::TrayClick, &["tray", "click"], C::Desktop, E::Changes)
    },
    Command {
        summary: "the Wi-Fi adapter: its state and connection (gala wifi status)",
        tool: false,
        ..cmd(Id::WifiStatus, &["wifi"], C::Network, E::Reads)
    },
    Command {
        summary: "the Wi-Fi adapter: its state, the network it is connected to, signal, security, channel and address",
        more: "Through wlanapi.dll, as a Windows program asks. With no wireless adapter it says so (exit 2).",
        ..cmd(Id::WifiStatus, &["wifi", "status"], C::Network, E::Reads)
    },
    Command {
        summary: "scan, then list the networks in range: signal bars, security, saved, connected",
        more: "The connected network first, then by signal: the order the taskbar's network flyout lists them in.",
        ..cmd(Id::WifiScan, &["wifi", "scan"], C::Network, E::Reads)
    },
    Command {
        summary: "connect to a network (a saved one by its profile; else its profile saved first)",
        more: "A secured network that is not saved needs its password: --password-stdin reads it from standard input; --password puts it on the command line, where other processes can read it. The password is never printed or logged. The command waits for the connection's outcome. With --trial <seconds> the change is a trial, for changing the network of a machine reached over that network: the kernel keeps the new network only if the management endpoint (--endpoint, an IPv4 address; else the network's gateway) answers an ICMP echo within that many seconds, and otherwise connects the network before it again, whatever becomes of this command (exit 0 kept, 1 rolled back).",
        args: &[
            Arg {
                many: true,
                ..arg("ssid", Kind::Text, "the network's name (SSID), as `gala wifi scan` lists it")
            },
            shown(
                opt(
                    "password",
                    Kind::Value,
                    "the password (visible to other processes: prefer --password-stdin)",
                ),
                "p",
            ),
            opt("password-stdin", Kind::Flag, "read the password from standard input's first line"),
            opt(
                "password-from-flyout",
                Kind::Flag,
                "the password typed in the taskbar's network flyout (the shell hands it to the gala it starts, and to no other process)",
            ),
            shown(
                opt(
                    "trial",
                    Kind::Value,
                    "keep the network only if the endpoint answers within these seconds, else go back",
                ),
                "seconds",
            ),
            shown(
                opt(
                    "endpoint",
                    Kind::Value,
                    "the IPv4 address a trial must reach (default: the network's gateway)",
                ),
                "ipv4",
            ),
        ],
        hint: "connect to what?",
        ..cmd(Id::WifiConnect, &["wifi", "connect"], C::Network, E::Changes)
    },
    Command {
        summary: "disconnect from the Wi-Fi network",
        ..cmd(Id::WifiDisconnect, &["wifi", "disconnect"], C::Network, E::Changes)
    },
    Command {
        summary: "forget a saved network (delete its profile, password and all)",
        args: &[Arg {
            many: true,
            ..arg("ssid", Kind::Text, "the network's name (SSID), or its profile's name")
        }],
        hint: "forget what?",
        ..cmd(Id::WifiForget, &["wifi", "forget"], C::Network, E::Destroys)
    },
    Command {
        summary: "serve the taskbar's network icon and flyout (the shell starts it)",
        more: "Follows wlanapi's ACM and MSM notifications and tells the shell what its icon and flyout show (GalaDesktopAction's WifiState); runs until the shell goes. The flyout's actions run `gala wifi` commands.",
        tool: false,
        ..cmd(Id::WifiAgent, &["wifi", "agent"], C::Network, E::Reads)
    },
    Command {
        summary: "list the processes, Windows and Linux",
        args: &[opt(
            "copy",
            Kind::Flag,
            "print Task Manager's Copy text (a Markdown table) instead",
        )],
        ..cmd(Id::Ps, &["ps"], C::Processes, E::Reads)
    },
    Command {
        summary: "the busiest threads over a second, with their p50/p95/p99 and what each waits on",
        args: &[opt(
            "copy",
            Kind::Flag,
            "print Task Manager's Copy text (Markdown tables) instead",
        )],
        ..cmd(Id::Stats, &["stats"], C::Processes, E::Reads)
    },
    Command {
        summary: "the GPU: its backend and PCI identity, and each open of it with its buffers, mappings and submissions",
        more: "What the kernel's amdgpu interface holds (ROADMAP AMD): the device made by the command line's amdgpu= (sim: a gfx1201 with no card), its buffer objects per heap, and per open of /dev/dri/renderD128 the process, its buffer objects and GPU mappings, contexts, sync objects, submissions and refused ioctls. \"no gpu\" without one.",
        ..cmd(Id::Gpu, &["gpu"], C::Processes, E::Reads)
    },
    Command {
        summary: "end a process (every one of that name; Linux: SIGTERM, then SIGKILL)",
        args: &[shown(
            arg("target", Kind::Text, "a process id, or a program's name (every process of it)"),
            "pid|name",
        )],
        hint: "kill what?",
        ..cmd(Id::Kill, &["kill"], C::Processes, E::Destroys)
    },
    Command {
        summary: "a console window for a running process: its standard input and output there from now on",
        more: "Without the program's help: the kernel swaps its standard handles onto the window's console between two of its system calls; other processes' handles to what it had keep working. A program that asked GetConsoleMode when it started and kept the answer still writes as to a file. Not for a process of a higher integrity level than gala's.",
        args: &[
            arg("pid", Kind::Number, "the process's id"),
            opt("children", Kind::Flag, "its running child processes come along"),
        ],
        hint: "attach which process?",
        ..cmd(Id::ConsoleAttach, &["console", "attach"], C::Processes, E::Changes)
    },
    Command {
        summary: "a process leaves its console window: its standard handles as they were before the attach",
        args: &[arg("pid", Kind::Number, "the process's id")],
        hint: "detach which process?",
        ..cmd(Id::ConsoleDetach, &["console", "detach"], C::Processes, E::Changes)
    },
    Command {
        summary: "the console shows that session (its desktop on the screen, the keyboard and mouse to it; SYSTEM only)",
        args: &[arg("session", Kind::Number, "the session's number")],
        hint: "which session?",
        ..cmd(Id::Attach, &["attach"], C::Sessions, E::Changes)
    },
    Command {
        summary: "install a winget package (zip, portable; Inno Setup, NSIS, exe: run silently)",
        aliases: &["add"],
        args: &[
            arg("id", Kind::Text, "the package's winget identifier"),
            shown(opt("version", Kind::Value, "a version (else the latest)"), "v"),
            shown(
                opt(
                    "source",
                    Kind::Value,
                    "a winget-pkgs tree (else %GALA_WINGET_SOURCE%, else winget's repository)",
                ),
                "dir",
            ),
            shown(opt("location", Kind::Value, "where to install"), "dir"),
            shown(opt("scope", Kind::Value, "user or machine"), "user|machine"),
        ],
        open_world: true,
        own: true,
        ..cmd(Id::Install, &["install"], C::Programs, E::Changes)
    },
    Command {
        summary: "find packages by id, name, moniker or tag",
        aliases: &["find"],
        args: &[
            arg("text", Kind::Text, "what to look for"),
            shown(
                opt(
                    "source",
                    Kind::Value,
                    "a winget-pkgs tree (else %GALA_WINGET_SOURCE%, else winget's repository)",
                ),
                "dir",
            ),
        ],
        open_world: true,
        own: true,
        ..cmd(Id::Search, &["search"], C::Programs, E::Reads)
    },
    Command {
        summary: "installed programs (the uninstall records)",
        aliases: &["ls"],
        args: &[opt("text", Kind::Text, "only those whose name or id has it")],
        own: true,
        ..cmd(Id::List, &["list"], C::Programs, E::Reads)
    },
    Command {
        summary: "list or install newer versions",
        aliases: &["update"],
        args: &[
            opt("id", Kind::Text, "the package to upgrade (else: list what has a newer version)"),
            opt("all", Kind::Flag, "upgrade every package that has a newer version"),
            shown(opt("version", Kind::Value, "a version (else the latest)"), "v"),
            shown(opt("source", Kind::Value, "a winget-pkgs tree"), "dir"),
        ],
        open_world: true,
        own: true,
        ..cmd(Id::Upgrade, &["upgrade"], C::Programs, E::Changes)
    },
    Command {
        summary: "remove a package (its files, commands, record; or run its uninstaller silently)",
        aliases: &["remove", "rm"],
        args: &[
            opt("id", Kind::Text, "the package's id or name"),
            shown(opt("product-code", Kind::Value, "the uninstall record's key"), "key"),
        ],
        own: true,
        ..cmd(Id::Uninstall, &["uninstall"], C::Programs, E::Destroys)
    },
    Command {
        summary: "fetch a Linux distribution's rootfs and import it (wsl --import), its progress on the start menu",
        args: &[
            arg("name", Kind::Text, "the distribution's name"),
            arg("url", Kind::Text, "the rootfs tar's URL"),
        ],
        open_world: true,
        ..cmd(Id::LinuxInstall, &["linux-install"], C::Programs, E::Changes)
    },
    Command {
        summary: "the gap reports this machine has kept",
        more: "What a program asked for that gala has not, kept when a program hits a gap or does not end well. Nothing is sent anywhere.",
        own: true,
        ..cmd(Id::Gaps, &["gaps"], C::Diagnostics, E::Reads)
    },
    Command {
        summary: "one gap report",
        args: &[
            arg("id", Kind::Number, "the report's number, as `gala gaps` lists it"),
            opt(
                "json",
                Kind::Flag,
                "the file as it is (what a sender would post; nothing is sent yet)",
            ),
        ],
        own: true,
        ..cmd(Id::GapsShow, &["gaps", "show"], C::Diagnostics, E::Reads)
    },
    Command {
        summary: "remove a gap report",
        args: &[
            opt("id", Kind::Number, "the report's number"),
            opt("all", Kind::Flag, "every report"),
        ],
        own: true,
        ..cmd(Id::GapsRm, &["gaps", "rm"], C::Diagnostics, E::Destroys)
    },
    Command {
        summary: "install gala onto a disk (all of it, or its free space)",
        more: "With --erase everything on the disk is lost. With --free-space gala goes into the disk's free space (a GPT disk) and every partition on it is kept: its EFI system partition is the disk's own if it has one, C: takes the rest. With no disk, in a console, it lists the disks and asks which, then for ERASE typed out, or FREE for the free space (the start menu's \"Install gala\"). With --answer (and no disk, --erase or --free-space) an answer file says which disk and how: an unattended install (gala-unattend.txt).",
        args: &[
            arg("disk", Kind::Number, "the disk's number"),
            opt("erase", Kind::Flag, "say that the whole disk may be erased"),
            opt(
                "free-space",
                Kind::Flag,
                "into the disk's free space, its partitions kept (the largest free run)",
            ),
            shown(
                opt(
                    "at",
                    Kind::Value,
                    "with --free-space: where gala starts, in MiB (inside a free run)",
                ),
                "<MiB>",
            ),
            shown(
                opt(
                    "answer",
                    Kind::Value,
                    "an answer file: which disk (by number, only-empty or first-at-least N GiB), erase = yes or free-space = yes, reboot",
                ),
                "<file>",
            ),
            shown(
                opt("from", Kind::Value, "the release tar (else C:\\gala\\release.tar)"),
                "<release.tar>",
            ),
        ],
        own: true,
        ..cmd(Id::Setup, &["setup"], C::Machine, E::Destroys)
    },
    Command {
        summary: "kiosk mode: the machine runs one program, full screen, restarted when it ends (with a program: an administrator only); its state",
        more: "With a program (a path, a start menu name or a file name), the boot user's desktop shows it alone, now and at every boot: no taskbar or start menu, the system keys (the Windows key, Alt+Tab, Ctrl+Esc, Alt+F4) held back. When it ends it is started again after a wait that doubles from 1 s to a minute; the watchdog ends it when its window stops answering for --watchdog seconds (default 30, 0: off). Only an administrator (over SSH, or elevated) starts or leaves it. Without a program: kiosk mode's state.",
        args: &[
            shown(
                opt(
                    "watchdog",
                    Kind::Value,
                    "seconds the program's window may stop answering before it is ended and restarted (5 to 3600; 0: no watchdog; default 30)",
                ),
                "seconds",
            ),
            opt("program", Kind::Text, "a path, a start menu name or a file name"),
            Arg {
                many: true,
                pass: true,
                shown: "arguments",
                ..opt("arguments", Kind::Text, "the program's arguments, as they are")
            },
        ],
        ..cmd(Id::Kiosk, &["kiosk"], C::Machine, E::Changes)
    },
    Command {
        summary: "leave kiosk mode: the shell comes back, the program keeps running (an administrator only)",
        more: "Over SSH as an administrator, or from an elevated prompt; the program at the screen cannot. Kept: the next boot starts with the shell too.",
        ..cmd(Id::KioskOff, &["kiosk", "off"], C::Machine, E::Changes)
    },
    Command {
        summary: "gala's own updates: the update feed checked and a newer release fetched (check, the default), handed over to and kept (apply; an administrator only), or what runs and is staged (status)",
        more: "The feed's signed metadata (TUF) is checked from the trusted root the image ships, and every file of a newer release against it before it is kept (C:\\ProgramData\\gala\\update). apply hands the release's manifest and kernel to the kernel, which checks them with the release key built into it, then hands the machine over to the new kernel with the programs running; once the new kernel runs, the updater checks it and the disk's rollback floor is kept for it. Where this boot takes no handover the release stays staged. A refusal (a frozen feed, a rollback, a changed file, a key root does not list, a manifest of another key or below the rollback floor) is printed and nothing is staged.",
        args: &[
            opt(
                "action",
                Kind::Choice(&["check", "apply", "status"]),
                "what to do (default: check)",
            ),
            shown(opt("feed", Kind::Value, "the feed's URL (else the image's)"), "<URL>"),
            shown(
                opt("store", Kind::Value, "where the updater keeps what it trusts and fetched"),
                "<dir>",
            ),
            shown(
                opt("root", Kind::Value, "the trusted root to start from (else the image's)"),
                "<root.json>",
            ),
        ],
        open_world: true,
        ..cmd(Id::Update, &["system", "update"], C::Machine, E::Changes)
    },
    Command {
        summary: "let someone see and control your screen from a browser: a QR code and a link to gala-os.com/connect, a pairing code, your approval, then they log on over RDP and a banner shows while they are connected",
        more: "Runs in this console until the session ends or the offer expires (Esc or Ctrl+C withdraws it). One UDP port is opened on the router (PCP or NAT-PMP; a public address needs none) and closed again at the end; the link carries the public address and port, the fingerprint of this machine's certificate (%ProgramData%\\gala\\remote) and a fresh secret, and goes to no server. The remote user types the code shown here, you press Y, and they log on with an account of this machine as an RDP client would (rdpsrv.exe must be running). Behind a router that maps no ports, or behind your provider's NAT, it says so and stops: there is no relay yet. An administrator only.",
        args: &[
            shown(opt("port", Kind::Value, "the UDP port to offer (default 3390)"), "<port>"),
            shown(
                opt(
                    "router",
                    Kind::Value,
                    "the router to ask for the port (default: the default gateway; port 5351)",
                ),
                "<address>[:<port>]",
            ),
            shown(
                opt(
                    "expires",
                    Kind::Value,
                    "seconds the offer stays open with nobody let in (10 to 3600; default 600)",
                ),
                "<seconds>",
            ),
            shown(
                opt("rdp", Kind::Value, "the RDP server's TCP port on this machine (default 3389)"),
                "<port>",
            ),
        ],
        open_world: true,
        own: true,
        tool: false,
        ..cmd(Id::RemoteAllow, &["remote", "allow"], C::Sessions, E::Changes)
    },
    Command {
        summary: "a Model Context Protocol server on standard input and output: these commands as tools",
        more: "JSON-RPC 2.0, one message a line. Only the commands that read are offered yet; gala_tools describes them all by category. Its log is on standard error.",
        tool: false,
        ..cmd(Id::Mcp, &["mcp"], C::Gala, E::Reads)
    },
];

/// What `gala help` ends with: what the table does not say per command.
pub const NOTES: &str = "\
Packages come from a winget-pkgs tree: --source <dir> (a local snapshot,
installers in its installers\\ directory) or %GALA_WINGET_SOURCE%; the
repository over HTTPS is not supported yet. The install log is
%LOCALAPPDATA%\\gala\\logs\\install.log (--verbose shows it as it runs).

--copy prints what Task Manager's Copy button puts on the clipboard: the
view, the build, the window, the sort and the rows as a Markdown table,
ready to paste to a person or an agent.

A window is its HWND (as `gala windows` prints it) or its title (whole,
or a part only one title has; any case).
";

/// The exit codes, for `gala help` and an MCP tool's error.
pub const EXIT_CODES: &[(u32, &str)] = &[
    (0, "done"),
    (1, "usage"),
    (2, "not found"),
    (
        3,
        "not supported here (no graphical shell; an installer type or source not supported yet; a network that accepts no incoming connections)",
    ),
    (4, "failed (an install rolled back)"),
    (5, "a download whose SHA-256 is not the manifest's"),
    (
        6,
        "needs administrator rights (--scope machine for a portable package; kiosk mode; a remote session)",
    ),
    (7, "cancelled (nothing was changed)"),
];

/// What exit code `code` means.
pub fn exit_meaning(code: u32) -> &'static str {
    EXIT_CODES.iter().find(|(c, _)| *c == code).map_or("an unexpected exit", |(_, m)| m)
}

// ---- Words -----------------------------------------------------------

fn lower(c: u16) -> u16 {
    if (u16::from(b'A')..=u16::from(b'Z')).contains(&c) { c + 32 } else { c }
}

/// Word `w` is `text` (ASCII, any case).
pub fn is(w: &[u16], text: &str) -> bool {
    w.len() == text.len()
        && w.iter().zip(text.bytes()).all(|(&x, y)| lower(x) == u16::from(y.to_ascii_lowercase()))
}

/// A number: decimal (with a sign) or 0x hexadecimal.
pub fn number(s: &[u16]) -> Option<i64> {
    let (neg, s) = match s.first() {
        Some(&c) if c == u16::from(b'-') => (true, &s[1..]),
        _ => (false, s),
    };
    let (radix, digits) =
        if s.len() > 2 && s[0] == u16::from(b'0') && lower(s[1]) == u16::from(b'x') {
            (16, &s[2..])
        } else {
            (10, s)
        };
    if digits.is_empty() || digits.len() > 16 {
        return None;
    }
    let mut v: i64 = 0;
    for &c in digits {
        let d = char::from_u32(u32::from(lower(c)))?.to_digit(radix)?;
        v = v.checked_mul(i64::from(radix))?.checked_add(i64::from(d))?;
    }
    Some(if neg { -v } else { v })
}

fn text(w: &[u16]) -> String {
    String::from_utf16_lossy(w)
}

// ---- The table's views -------------------------------------------------

impl Command {
    /// `gaps show`.
    pub fn name(&self) -> String {
        self.words.join(" ")
    }

    /// The command line it takes: `snap left|right|up|down <window>`.
    pub fn usage(&self) -> String {
        let mut u = self.name();
        for a in self.args {
            let shown = if a.shown.is_empty() { a.name } else { a.shown };
            let body = match a.kind {
                Kind::Flag => format!("--{}", a.name),
                Kind::Value => format!("--{} {shown}", a.name),
                Kind::Choice(words) if a.shown.is_empty() => words.join("|"),
                _ if a.pass => shown.to_string(),
                _ => format!("<{shown}>"),
            };
            u.push(' ');
            if a.required {
                u.push_str(&body);
            } else {
                let _ = write!(u, "[{body}]");
            }
        }
        u
    }

    /// The argument called `name`.
    pub fn arg(&self, name: &str) -> Option<(usize, &'static Arg)> {
        self.args.iter().enumerate().find(|(_, a)| a.name == name)
    }

    /// Its usage error: "snap where? (side is one of ...; gala snap ...)".
    pub fn usage_error(&self, detail: &str) -> String {
        let mut m = String::new();
        if !self.hint.is_empty() {
            m.push_str(self.hint);
            m.push(' ');
        }
        let _ = write!(m, "({detail}; gala {})", self.usage());
        m
    }
}

/// `gala help`: every command by category, then the notes and exit codes.
pub fn help() -> String {
    let mut t = String::from("usage: gala <command> [arguments]\n");
    for c in Category::ALL {
        let mut first = true;
        for k in COMMANDS.iter().filter(|k| k.category == c) {
            if first {
                let _ = write!(t, "\n{}:\n", c.name());
                first = false;
            }
            let u = k.usage();
            if u.len() <= 29 {
                let _ = writeln!(t, "  {u:<30}{}", k.summary);
            } else {
                let _ = writeln!(t, "  {u}\n{:32}{}", "", k.summary);
            }
        }
    }
    t.push('\n');
    t.push_str(NOTES);
    t.push_str("\nExit codes:");
    for (i, (code, what)) in EXIT_CODES.iter().enumerate() {
        let _ = write!(t, "{}{code} {what}", if i == 0 { " " } else { ", " });
    }
    t.push_str(".\n`gala help <command>` describes one command.\n");
    t
}

/// `gala help <command>`.
pub fn command_help(k: &Command) -> String {
    let mut t = format!("usage: gala {}\n\n{}.\n", k.usage(), capital(k.summary));
    if !k.more.is_empty() {
        let _ = writeln!(t, "{}", k.more);
    }
    if !k.args.is_empty() {
        t.push('\n');
        for a in k.args {
            let shown = match a.kind {
                Kind::Flag => format!("--{}", a.name),
                Kind::Value => {
                    format!("--{} {}", a.name, if a.shown.is_empty() { "value" } else { a.shown })
                }
                Kind::Choice(w) => w.join("|"),
                _ => format!("<{}>", if a.shown.is_empty() { a.name } else { a.shown }),
            };
            let req = if a.required { "" } else { " (optional)" };
            let _ = writeln!(t, "  {shown:<22}{}{req}", a.about);
        }
    }
    if !k.aliases.is_empty() && k.id != Id::Help {
        let _ = writeln!(t, "\nAlso: {}.", k.aliases.join(", "));
    }
    let effect = match k.effect {
        Effect::Reads => "it only reads",
        Effect::Changes => "it changes the machine",
        Effect::Destroys => "it ends, closes, removes or erases something",
    };
    let _ = writeln!(t, "\nCategory: {}; {effect}.", k.category.name());
    t
}

fn capital(s: &str) -> String {
    let mut c = s.chars();
    c.next().map_or_else(String::new, |f| f.to_uppercase().chain(c).collect())
}

// ---- The parser ------------------------------------------------------

/// The most arguments a command has.
pub const MAX_ARGS: usize = 8;

/// A command line read against the table.
#[derive(Debug)]
pub struct Parsed {
    pub command: &'static Command,
    /// The first word after the command's own.
    pub first: usize,
    /// Each argument's words, `from..to` (an option's: its value's; a
    /// flag's: the flag), by the argument's place in `command.args`.
    spans: [Option<(usize, usize)>; MAX_ARGS],
}

impl Parsed {
    /// The words of argument `name` (`from..to`).
    pub fn span(&self, name: &str) -> Option<(usize, usize)> {
        self.command.arg(name).and_then(|(i, _)| self.spans[i])
    }

    /// The first word of argument `name`.
    pub fn at(&self, name: &str) -> Option<usize> {
        self.span(name).map(|(from, _)| from)
    }

    /// Whether argument `name` was given (a flag: set).
    pub fn has(&self, name: &str) -> bool {
        self.span(name).is_some()
    }
}

/// Why a command line is not one.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// No command at all.
    Empty,
    /// No command of that name.
    Unknown(String),
    /// A command, its arguments wrong: the message.
    Usage(String),
}

/// The command `words` (argv[1..]) begin with, and how many words name it.
pub fn find(words: &[&[u16]]) -> Option<(&'static Command, usize)> {
    let mut best: Option<(&'static Command, usize)> = None;
    for k in COMMANDS {
        let n = k.words.len();
        if words.len() < n {
            continue;
        }
        let first = is(words[0], k.words[0]) || k.aliases.iter().any(|a| is(words[0], a));
        let named = first && k.words[1..].iter().zip(&words[1..n]).all(|(w, x)| is(x, w));
        if named && best.is_none_or(|(_, m)| n > m) {
            best = Some((k, n));
        }
    }
    best
}

/// Reads command line `words` (argv, the program's name first) against
/// the table.
pub fn parse(words: &[&[u16]]) -> Result<Parsed, Error> {
    if words.len() < 2 {
        return Err(Error::Empty);
    }
    let Some((k, used)) = find(&words[1..]) else {
        return Err(Error::Unknown(text(words[1])));
    };
    let first = 1 + used;
    let mut p = Parsed { command: k, first, spans: [None; MAX_ARGS] };
    if k.own {
        return Ok(p);
    }
    let usage = |detail: &str| Error::Usage(k.usage_error(detail));
    let positional: Vec<usize> =
        (0..k.args.len()).filter(|&i| !k.args[i].kind.is_option()).collect();
    let pass_at = positional.iter().position(|&i| k.args[i].pass);
    // Options anywhere before a pass-through argument; the rest are words
    // in their places.
    let mut words_at: Vec<usize> = Vec::new();
    let mut i = first;
    while i < words.len() {
        let w = words[i];
        let passing = pass_at.is_some_and(|at| words_at.len() >= at);
        let dashed = w.len() > 2 && w[0] == u16::from(b'-') && w[1] == u16::from(b'-');
        if dashed && !passing {
            let name = text(&w[2..]);
            let Some((at, a)) = k.arg(&name).filter(|(_, a)| a.kind.is_option()) else {
                return Err(usage(&format!("unknown option --{name}")));
            };
            if p.spans[at].is_some() {
                return Err(usage(&format!("--{name} given twice")));
            }
            if a.kind == Kind::Value {
                if i + 1 >= words.len() {
                    return Err(usage(&format!("--{name} needs a value")));
                }
                i += 1;
            }
            p.spans[at] = Some((i, i + 1));
        } else {
            words_at.push(i);
        }
        i += 1;
    }
    // The words in their places: one each, but the one that takes several
    // takes what the others leave.
    let many = positional.iter().position(|&i| k.args[i].many);
    let after = many.map_or(0, |m| positional.len() - m - 1);
    let mut next = 0;
    for (place, &ai) in positional.iter().enumerate() {
        let a = &k.args[ai];
        let left = words_at.len() - next;
        let take = if Some(place) == many { left.saturating_sub(after) } else { left.min(1) };
        if take == 0 {
            if a.required {
                return Err(usage(&format!("missing {}", shown_name(a))));
            }
            continue;
        }
        let (from, to) = (words_at[next], words_at[next + take - 1] + 1);
        if to - from != take {
            return Err(usage(&format!("options go before or after {}", shown_name(a))));
        }
        next += take;
        match a.kind {
            Kind::Number if number(words[from]).is_none() => {
                return Err(usage(&format!("{} is a number", shown_name(a))));
            }
            Kind::Choice(set) if !set.iter().any(|s| is(words[from], s)) => {
                return Err(usage(&format!("{} is one of {}", a.name, set.join(", "))));
            }
            _ => {}
        }
        p.spans[ai] = Some((from, to));
    }
    if next < words_at.len() {
        return Err(usage(&format!("too many arguments (\"{}\")", text(words[words_at[next]]))));
    }
    for (i, a) in k.args.iter().enumerate() {
        if a.required && a.kind.is_option() && p.spans[i].is_none() {
            return Err(usage(&format!("missing --{}", a.name)));
        }
    }
    Ok(p)
}

fn shown_name(a: &Arg) -> String {
    if a.shown.is_empty() || a.pass { format!("<{}>", a.name) } else { format!("<{}>", a.shown) }
}

/// The command whose words (`gaps show`) or first word's alias is `name`.
pub fn by_name(name: &str) -> Option<&'static Command> {
    let words: Vec<Vec<u16>> = name.split(' ').map(|w| w.encode_utf16().collect()).collect();
    let refs: Vec<&[u16]> = words.iter().map(|w| w.as_slice()).collect();
    find(&refs).filter(|(k, n)| *n == refs.len() && k.words.len() == *n).map(|(k, _)| k)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    fn w(line: &str) -> Vec<Vec<u16>> {
        core::iter::once("gala")
            .chain(line.split(' ').filter(|s| !s.is_empty()))
            .map(|s| s.encode_utf16().collect())
            .collect()
    }

    fn run(line: &str) -> Result<(Parsed, Vec<Vec<u16>>), Error> {
        let words = w(line);
        let refs: Vec<&[u16]> = words.iter().map(|w| w.as_slice()).collect();
        parse(&refs).map(|p| (p, words.clone()))
    }

    fn arg_text(p: &Parsed, words: &[Vec<u16>], name: &str) -> Option<String> {
        p.span(name).map(|(f, t)| {
            words[f..t].iter().map(|w| String::from_utf16_lossy(w)).collect::<Vec<_>>().join(" ")
        })
    }

    #[test]
    fn the_table_is_well_formed() {
        let mut names: Vec<String> = Vec::new();
        for k in COMMANDS {
            assert!(!k.summary.is_empty(), "{}: a summary", k.name());
            assert!(k.args.len() <= MAX_ARGS, "{}", k.name());
            let positional: Vec<&Arg> = k.args.iter().filter(|a| !a.kind.is_option()).collect();
            assert!(positional.iter().filter(|a| a.many).count() <= 1, "{}: one `many`", k.name());
            // A pass-through argument is the last word, and takes several.
            for (i, a) in positional.iter().enumerate() {
                if a.pass {
                    assert!(a.many && i == positional.len() - 1, "{}: {}", k.name(), a.name);
                }
                // An optional word is never followed by a required one,
                // nor by anything after a `many`.
                if !a.required {
                    assert!(positional[i..].iter().all(|b| !b.required), "{}", k.name());
                }
                if a.many && i + 1 < positional.len() {
                    assert!(
                        positional[i + 1..].iter().all(|b| b.required && !b.many),
                        "{}",
                        k.name()
                    );
                }
            }
            for a in k.args {
                assert!(!a.about.is_empty(), "{} {}: about", k.name(), a.name);
                assert!(a.name.bytes().all(|c| c.is_ascii_lowercase() || c == b'-'), "{}", a.name);
            }
            for n in core::iter::once(k.name()).chain(k.aliases.iter().map(|a| a.to_string())) {
                assert!(!names.contains(&n), "{n} twice");
                names.push(n);
            }
            assert!(by_name(&k.name()).is_some_and(|b| b.id == k.id), "{}", k.name());
        }
        assert!(Category::ALL.iter().all(|c| Category::from_name(c.name()) == Some(*c)));
    }

    #[test]
    fn usage_lines() {
        let u = |n: &str| by_name(n).unwrap().usage();
        assert_eq!(u("snap"), "snap left|right|up|down <window>");
        assert_eq!(u("move"), "move <window> <x> <y> <width> <height>");
        assert_eq!(u("start"), "start <program> [arguments]");
        assert_eq!(u("ps"), "ps [--copy]");
        assert_eq!(u("kill"), "kill <pid|name>");
        assert_eq!(u("tray click"), "tray click <hwnd> <id> [right]");
        assert_eq!(
            u("wifi connect"),
            "wifi connect <ssid> [--password p] [--password-stdin] [--password-from-flyout] \
             [--trial seconds] [--endpoint ipv4]"
        );
        assert_eq!(
            u("install"),
            "install <id> [--version v] [--source dir] [--location dir] [--scope user|machine]"
        );
        assert_eq!(
            u("setup"),
            "setup <disk> [--erase] [--free-space] [--at <MiB>] [--answer <file>] [--from <release.tar>]"
        );
    }

    #[test]
    fn windows_by_title_and_numbers() {
        let (p, words) = run("move CLI target 100 80 500 400").unwrap();
        assert_eq!(p.command.id, Id::Move);
        assert_eq!(arg_text(&p, &words, "window").unwrap(), "CLI target");
        assert_eq!(arg_text(&p, &words, "height").unwrap(), "400");
        let (p, words) = run("SNAP Left 0x20010").unwrap();
        assert_eq!(p.command.id, Id::Snap);
        assert_eq!(arg_text(&p, &words, "side").unwrap(), "Left");
        assert_eq!(arg_text(&p, &words, "window").unwrap(), "0x20010");
    }

    #[test]
    fn usage_errors_say_what_is_wrong() {
        let err = |line: &str| match run(line) {
            Err(Error::Usage(m)) => m,
            other => panic!("{line}: {other:?}"),
        };
        let m = err("snap sideways x");
        assert!(m.starts_with("snap where? (side is one of left, right, up, down"), "{m}");
        assert!(err("snap left").contains("missing <window>"));
        assert!(err("move x 1 2 3").contains("missing <window>"));
        assert!(err("move x 1 2 three 4").contains("<width> is a number"));
        assert!(err("stats --nonsense").contains("unknown option --nonsense"));
        assert!(err("ps --copy --copy").contains("given twice"));
        assert!(err("windows x").contains("too many arguments"));
        assert!(err("start").starts_with("start what?"));
        assert!(err("attach one").starts_with("which session?"));
        assert!(err("tray click 1 2 left").contains("button is one of right"));
        assert_eq!(run("frobnicate").unwrap_err(), Error::Unknown("frobnicate".into()));
        assert_eq!(run("").unwrap_err(), Error::Empty);
    }

    #[test]
    fn a_programs_arguments_pass_through() {
        let (p, words) = run("start app.exe --verbose -x a").unwrap();
        assert_eq!(arg_text(&p, &words, "program").unwrap(), "app.exe");
        assert_eq!(arg_text(&p, &words, "arguments").unwrap(), "--verbose -x a");
        let (p, _) = run("start app.exe").unwrap();
        assert!(!p.has("arguments"));
    }

    #[test]
    fn flags_and_longest_names() {
        assert!(run("ps --copy").unwrap().0.has("copy"));
        assert!(!run("ps").unwrap().0.has("copy"));
        assert_eq!(run("tray").unwrap().0.command.id, Id::Tray);
        let (p, words) = run("tray click 0x10 1 right").unwrap();
        assert_eq!(p.command.id, Id::TrayClick);
        assert_eq!(arg_text(&p, &words, "button").unwrap(), "right");
        // The modules that read their own arguments get them all.
        let (p, _) = run("gaps show 3 --json").unwrap();
        assert_eq!((p.command.id, p.first), (Id::GapsShow, 3));
        assert_eq!(run("add 7zip.7zip -v 1").unwrap().0.command.id, Id::Install);
        assert_eq!(run("--help").unwrap().0.command.id, Id::Help);
        let (p, words) = run("help gaps show").unwrap();
        assert_eq!(arg_text(&p, &words, "command").unwrap(), "gaps show");
    }

    #[test]
    fn help_names_every_command() {
        let h = help();
        assert!(h.starts_with("usage: gala <command> [arguments]"));
        for k in COMMANDS {
            assert!(h.contains(&k.usage()), "{}", k.name());
        }
        let one = command_help(by_name("snap").unwrap());
        assert!(one.contains("usage: gala snap left|right|up|down <window>"), "{one}");
        assert!(one.contains("Category: desktop"), "{one}");
        assert_eq!(
            vec![exit_meaning(2), exit_meaning(99)],
            vec!["not found", "an unexpected exit"]
        );
    }

    #[test]
    fn kiosk_takes_a_program_its_arguments_and_a_watchdog_or_nothing() {
        let (p, _) = run("kiosk").unwrap();
        assert_eq!(p.command.id, Id::Kiosk);
        assert!(!p.has("program"));
        let (p, words) = run("kiosk --watchdog 6 kiosk_test.exe watchdog --fast").unwrap();
        assert_eq!(p.command.id, Id::Kiosk);
        assert_eq!(arg_text(&p, &words, "watchdog").unwrap(), "6");
        assert_eq!(arg_text(&p, &words, "program").unwrap(), "kiosk_test.exe");
        // The program's own options are its own.
        assert_eq!(arg_text(&p, &words, "arguments").unwrap(), "watchdog --fast");
        assert_eq!(run("kiosk off").unwrap().0.command.id, Id::KioskOff);
        assert_eq!(run("KIOSK Off").unwrap().0.command.id, Id::KioskOff);
        assert!(matches!(run("kiosk off now"), Err(Error::Usage(_))));
    }

    #[test]
    fn wifi_subcommands() {
        assert_eq!(run("wifi").unwrap().0.command.id, Id::WifiStatus);
        assert_eq!(run("wifi status").unwrap().0.command.id, Id::WifiStatus);
        assert_eq!(run("WIFI Scan").unwrap().0.command.id, Id::WifiScan);
        let (p, words) = run("wifi connect My Home --password-stdin").unwrap();
        assert_eq!(p.command.id, Id::WifiConnect);
        assert_eq!(arg_text(&p, &words, "ssid").unwrap(), "My Home");
        assert!(p.has("password-stdin") && !p.has("password"));
        let (p, words) = run("wifi connect --password secret12 gala-wpa3").unwrap();
        assert_eq!(arg_text(&p, &words, "ssid").unwrap(), "gala-wpa3");
        assert_eq!(arg_text(&p, &words, "password").unwrap(), "secret12");
        let (p, words) = run("wifi connect gala-open --trial 5 --endpoint 10.0.2.2").unwrap();
        assert_eq!(arg_text(&p, &words, "ssid").unwrap(), "gala-open");
        assert_eq!(arg_text(&p, &words, "trial").unwrap(), "5");
        assert_eq!(arg_text(&p, &words, "endpoint").unwrap(), "10.0.2.2");
        assert_eq!(run("wifi disconnect").unwrap().0.command.id, Id::WifiDisconnect);
        let (p, words) = run("wifi forget gala-wpa2").unwrap();
        assert_eq!(
            (p.command.id, arg_text(&p, &words, "ssid").unwrap()),
            (Id::WifiForget, "gala-wpa2".into())
        );
        let err = |line: &str| match run(line) {
            Err(Error::Usage(m)) => m,
            other => panic!("{line}: {other:?}"),
        };
        assert!(err("wifi connect").starts_with("connect to what?"));
        assert!(err("wifi connect x --password").contains("--password needs a value"));
        assert!(err("wifi forget").starts_with("forget what?"));
        assert!(err("wifi disconnect now").contains("too many arguments"));
        assert!(err("wifi status x").contains("too many arguments"));
    }

    #[test]
    fn numbers() {
        let n = |s: &str| number(&s.encode_utf16().collect::<Vec<_>>());
        assert_eq!(n("0x20010"), Some(0x20010));
        assert_eq!(n("-5"), Some(-5));
        assert_eq!(n("x"), None);
        assert_eq!(n(""), None);
    }
}
