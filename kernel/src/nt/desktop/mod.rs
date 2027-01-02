//! The desktop of shasha, gala's graphical shell: top-level windows of
//! Win32 programs, composited on the screen, with the shell's taskbar and
//! start menu and the mouse.
//!
//! The kernel keeps each window's frame (rounded corners, a shaded caption
//! with the title and minimize/close buttons, drawn here) and a copy of its
//! client area, which the program's user32/gdi32 draw in their own memory
//! and present (`present`). Every pixel is composed in layers: the
//! wallpaper, the windows bottom to top (each with a soft shadow), the
//! taskbar (translucent), the start menu (with its shadow) and the pointer.
//! Changes collect damage rectangles which `with`/`pointer_event`/`tick`
//! compose and hand to the desktop's presenter (`present`: the screen, a
//! frame in memory, or nothing; the windows and their pixels are kept
//! either way). The window state itself (windows, Z order, focus,
//! capture, client pixels, input for programs) is `nt::winstate`'s, which
//! a bare desktop is alone; this module is the compositor on top.
//!
//! The mouse: a click raises and activates a window, its caption drags
//! it, the caption buttons minimize it or ask it to close (WM_CLOSE to the
//! program), the taskbar's buttons restore, activate or minimize windows,
//! the start button opens the start menu, whose items start programs.
//! Clicks and moves in a client area become input for its program.
//!
//! What the shell does to windows is a named [`Action`] (`act`): the
//! taskbar, the caption buttons and the Snap keys call it, and so does
//! GalaDesktopAction (`nt::action`, the `gala` command): everything shasha
//! does with the mouse can be done from a terminal.
//! Design: docs/ARCHITECTURE.md, "Windows on the screen", "Server and
//! desktop workloads" and "Presenters (B3a)".

mod assist;
pub mod battery;
mod consent;
pub mod dpi;
pub mod edid;
pub mod linux;
mod paint;
pub mod pkg;
mod present;
pub mod touch;
pub mod tray;
pub mod wifi;

use super::object::ObjectRef;
use super::platform;
use super::status::NtStatus;
use super::winstate::layers::{Level, Part, Place};
/// The window state's names, as the desktop's (the system calls, the
/// named actions use them).
pub use super::winstate::{
    Action, BORDER, Blend, CAPTION, GALA_WM_ACTIVE, GALA_WM_MINIMIZED, GALA_WM_PLACE,
    GALA_WM_POINTER_LEFT, HTCAPTION, ICON, InputEvent, LISTED_ACTIVE, LISTED_MAXIMIZED,
    LISTED_MINIMIZED, LISTED_SNAPPED, LISTED_TITLE, Listed, Listener, Rect, SC_CLOSE, SC_MAXIMIZE,
    SC_RESTORE, SMALL_ICON, STYLE_FRAMELESS, STYLE_POPUP, SnapTo, TASKBAR, WHEEL_DELTA, WM_CLOSE,
    WM_KEYDOWN, WM_KEYUP, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEMOVE, WM_MOUSEWHEEL, WM_MOVE,
    WM_NCRBUTTONDOWN, WM_NCRBUTTONUP, WM_RBUTTONDOWN, WM_RBUTTONUP, WM_SYSCOMMAND, WM_SYSKEYDOWN,
    WM_SYSKEYUP, scale_icon, scale_icon_to,
};
use super::winstate::{CAPTION_BUTTON, Shadow, State, VK_F4, VK_MENU, Window, layers};
use crate::mm::heap::TryVec;
use crate::sync::IrqMutex;
use alloc::vec::Vec;
pub use assist::Name as AssistName;
use core::sync::atomic::{AtomicBool, Ordering};
use paint::{Canvas, Font, Picture, Wallpaper, blend, over, round_coverage2, shadow_alpha};
pub use present::{DEFAULT_SIZE, Frame, Kind, MAX_SIDE as MAX_FRAME_SIDE, Presenter};

/// Corner radii of a window (Windows 11's 8 pixels): above and below.
const RADIUS: i64 = 8;
const RADIUS_BOTTOM: i64 = 8;
/// Soft shadows (Windows 11's are wide and light): reach, drop, darkness.
const SHADOW_REACH: i64 = 26;
const SHADOW_DROP: i64 = 6;
const SHADOW_ACTIVE: i64 = 80;
const SHADOW_INACTIVE: i64 = 45;
/// Without a known screen (host tests of the windows alone).
pub const DESKTOP_COLOR: u32 = 0x00_3a_6e_a5;

/// The light theme, after Windows 11's: the caption takes the window's
/// (Mica-like) background, the title is near-black on the active window
/// and grey on the others; hovered buttons darken a little, close turns
/// red.
const CAPTION_ACTIVE: u32 = 0x00_ee_f2_f7;
const CAPTION_INACTIVE: u32 = 0x00_f7_f8_fa;
const OUTLINE_ACTIVE: u32 = 0x00_9c_a3_ad;
const OUTLINE_INACTIVE: u32 = 0x00_cd_d1_d6;
const TITLE_ACTIVE: u32 = 0x00_1b_1b_1b;
const TITLE_INACTIVE: u32 = 0x00_8a_8a_8a;
const BUTTON_HOVER: u32 = 0x00_df_e3_e9;
const CLOSE_HOVER: u32 = 0x00_c4_2b_1c;
/// Windows' default accent (blue): the active app's indicator.
const ACCENT: u32 = 0x00_00_5f_b8;
const TEXT: u32 = 0x00_1b_1b_1b;
const TEXT_DIM: u32 = 0x00_5d_5d_5d;

/// The taskbar (TASKBAR rows at the bottom of the screen): translucent
/// light; the start button and the windows' buttons centred, the clock at
/// the right.
const TASKBAR_COLOR: u32 = 0x00_ee_f1_f6;
const TASKBAR_ALPHA: u32 = 236;
const TASKBAR_LINE: u32 = 0x00_d7_dc_e3;
/// A taskbar button (the start button too) and the gap between them.
const TASK_BUTTON: i64 = 44;
const TASK_GAP: i64 = 4;
/// The clock's room at the taskbar's right; the notification area ends
/// at its left.
const CLOCK_W: i64 = 96;
/// The balloon's width (Windows' notifications are about 360 px wide).
const BALLOON_W: i64 = 360;

/// The start menu: centred above the taskbar.
pub const MENU_W: u32 = 600;
pub const MENU_H: u32 = 640;
/// The pinned programs' grid.
const GRID_X: i64 = 32;
const GRID_Y: i64 = 116;
const TILE_W: i64 = 89;
const TILE_H: i64 = 84;
const GRID_COLUMNS: usize = 6;
const MENU_COLOR: u32 = 0x00_f2_f4_f8;
/// How dark the screen goes behind UAC's consent prompt (of 255).
const CONSENT_DIM: u8 = 128;
const MENU_BORDER: u32 = 0x00_d2_d6_dd;

/// The start button (where Windows has its logo) and the user's picture:
/// Gala's fortress (paint::FORTRESS24), in a blue like Windows' logo.
const LOGO_TOP: u32 = 0x00_2e_9b_f0;
const LOGO_BOTTOM: u32 = 0x00_00_67_c0;

/// The mouse pointer: '#' outline, '.' fill, ' ' transparent.
const CURSOR: [&[u8; 12]; 19] = [
    b"#           ",
    b"##          ",
    b"#.#         ",
    b"#..#        ",
    b"#...#       ",
    b"#....#      ",
    b"#.....#     ",
    b"#......#    ",
    b"#.......#   ",
    b"#........#  ",
    b"#.........# ",
    b"#..........#",
    b"#......#####",
    b"#...#..#    ",
    b"#..# #..#   ",
    b"#.#  #..#   ",
    b"##    #..#  ",
    b"      #..#  ",
    b"       ##   ",
];
/// The pointer with its shadow.
const CURSOR_SIZE: (i64, i64) = (14, 21);

/// The pointer's pixel (x, y) from its tip, 0xAARRGGBB: the arrow, its
/// faint shadow, else nothing.
fn cursor_pixel(x: i64, y: i64) -> u32 {
    let row = |yy: i64, xx: i64| -> u8 {
        CURSOR.get(yy as usize).and_then(|r| r.get(xx as usize)).copied().unwrap_or(b' ')
    };
    match row(y, x) {
        b'#' => 0xff10_1010,
        b'.' => 0xffff_ffff,
        _ if row(y - 1, x - 1) != b' ' || row(y - 2, x - 1) != b' ' => 70 << 24,
        _ => 0,
    }
}

/// A start menu entry: one of gala's own programs, or a catalog entry
/// (`package`) installed on a click (ROADMAP SM). An entry is what a
/// Windows start menu shortcut is: a target (the first of `paths` that
/// exists) and its Arguments, started with the command line `"<target>"
/// <arguments>` as Explorer starts a shortcut's target
/// (`nt::action::start_from_menu`), in its "Start in" directory
/// (`start_in`: the shortcut's working directory).
pub struct Program {
    pub name: &'static str,
    /// Where its program is, in order: Win32 paths whose `%NAME%`s are
    /// the boot user's environment variables
    /// (`process::expand_environment`). The first that exists is started.
    pub paths: &'static [&'static str],
    /// The shortcut's Arguments: what follows the quoted target on the
    /// program's command line ("" for none).
    pub arguments: &'static str,
    /// The shortcut's "Start in" (its working directory): a Win32 path
    /// whose `%NAME%`s are the boot user's environment variables, the
    /// user tiles start as (`process::expand_environment`, as `paths`);
    /// "" for the target's own directory (`start_directory`).
    pub start_in: &'static str,
    /// The icon's gradient.
    pub colors: (u32, u32),
    /// What installs it when it is not there; None for gala's own
    /// programs, listed only when present.
    pub package: Option<Package>,
}

/// Where a catalog entry's program comes from (`Program::package`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Package {
    /// The winget package that installs it (`gala install <id>`): listed
    /// installed or not.
    Winget(&'static str),
    /// A package the browser page offers (docs/GALA_WEB.md "Packages"),
    /// which the page fetches, checks and installs when the tile asks
    /// (`platform::package_ask`): listed only where the page offers it
    /// (`platform::package_offered`), so on no other machine.
    Page(&'static str),
}

/// The start menu's programs, in the order it shows them: gala's own
/// default programs first, then the catalog (installed or not). The
/// catalog's paths are where each package's installer puts the program,
/// as its winget-pkgs manifest says (Scope, InstallLocation,
/// DefaultInstallLocation) or, when the manifest names none, the
/// installer's documented default for that scope: the user scope's under
/// %LOCALAPPDATA% first (what `gala install` picks for the boot user, who
/// is no administrator), then the machine scope's. Each starts in the
/// directory its Windows shortcut names ("Start in", `start_in`): the
/// user's profile for Command Prompt and Git Bash, the program's own
/// directory for the others (what the shortcuts their installers make
/// have, or, for gala's own programs, a shortcut Explorer makes).
pub const PROGRAMS: &[Program] = &[
    // gala's cmd.exe (user/cmd): System32 as on Windows, C:\gala in
    // images that ship it as a boot module. Windows' Command Prompt
    // shortcut starts in the user's profile (%HOMEDRIVE%%HOMEPATH%), so
    // its prompt is there, not in System32, which the user may not write.
    Program {
        name: "Command Prompt",
        paths: &["%SystemRoot%\\System32\\cmd.exe", "C:\\gala\\cmd.exe"],
        arguments: "",
        start_in: "%HOMEDRIVE%%HOMEPATH%",
        colors: (0x00_4a_4a_4a, 0x00_1e_1e_1e),
        package: None,
    },
    // gala's test window (gui_test), when the image has it.
    Program {
        name: "Hello window",
        paths: &["C:\\gui_test.exe", "C:\\gala\\gui_test.exe"],
        arguments: "",
        start_in: "",
        colors: (0x00_5b_9b_ff, 0x00_2f_5f_d8),
        package: None,
    },
    // gala's test of a shortcut's Arguments (args_test, which checks
    // that its command line splits into its path, `alpha` and `beta
    // gamma`), when the image has it: scenario `start_menu_args` puts it
    // in C:\gala\args, where no other image has it (every QEMU image has
    // the test programs in C:\gala: their start menus stay as they were).
    Program {
        name: ARGUMENTS_TEST,
        paths: &["C:\\gala\\args\\args_test.exe"],
        arguments: "alpha \"beta gamma\"",
        start_in: "",
        colors: (0x00_7a_8a_9a, 0x00_4a_5a_6a),
        package: None,
    },
    // gala's wsl.exe (user/wsl) as the "Linux" tile (gala's UI says
    // Linux, never WSL: ARCHITECTURE "The WSL facade"): the default
    // distribution's login shell in a console window (ROADMAP CT).
    Program {
        name: "Linux",
        paths: &["%SystemRoot%\\System32\\wsl.exe"],
        arguments: "",
        start_in: "",
        colors: (0x00_f0_a0_30, 0x00_c0_60_10),
        package: None,
    },
    // gala's taskmgr.exe (user/taskmgr: ROADMAP TM), where Windows has
    // its Task Manager; also Ctrl+Shift+Esc and the taskbar's context
    // menu (`TASK_MANAGER`).
    Program {
        name: TASK_MANAGER,
        paths: &["%SystemRoot%\\System32\\Taskmgr.exe"],
        arguments: "",
        start_in: "",
        colors: (0x00_3b_9a_e1, 0x00_17_5c_b0),
        package: None,
    },
    // gala's explorer.exe (user/explorer: ROADMAP EX), where Windows has
    // it; also Win+E (`FILE_EXPLORER`). The shell itself (the taskbar,
    // the start menu) stays the desktop's.
    Program {
        name: FILE_EXPLORER,
        paths: &["%SystemRoot%\\explorer.exe"],
        arguments: "",
        start_in: "",
        colors: (0x00_f8_c8_4a, 0x00_e0_9b_1a),
        package: None,
    },
    // The browser page's Nginx (docs/GALA_WEB.md "Packages"), where the
    // page offers its package: fetched on the tile's first click, then
    // started as a shortcut to it would be, with the page's
    // configuration (nginx-web.conf: its page on port 80, which the
    // bridge opens in a tab of the visitor's browser).
    Program {
        name: WEB_SERVER,
        paths: &["C:\\nginx\\nginx.exe"],
        arguments: "-p C:/nginx/ -c conf/nginx-web.conf",
        start_in: "",
        colors: (0x00_2f_a8_4f, 0x00_0f_6e_2f),
        package: Some(Package::Page("nginx")),
    },
    // The installer (ROADMAP IN step 4b): on an image that carries the
    // release it installs, the graphical installer (installer.exe),
    // elevated through UAC's prompt (`action::install_gala`). Its path is
    // the release, so the tile is there only when there is one to install.
    Program {
        name: INSTALL_GALA,
        paths: &["C:\\gala\\release.tar"],
        arguments: "",
        start_in: "",
        colors: (0x00_3d_8b_5a, 0x00_1f_5e_3a),
        package: None,
    },
    // The Office Deployment Tool's setup.exe (machine scope): Click-to-Run
    // puts Word under root\Office16 (ROADMAP OF).
    Program {
        name: "Microsoft Office",
        paths: &["%ProgramFiles%\\Microsoft Office\\root\\Office16\\WINWORD.EXE"],
        arguments: "",
        start_in: "",
        colors: (0x00_e8_6a_3a, 0x00_b7_47_2a),
        package: Some(Package::Winget("Microsoft.Office")),
    },
    // FileZilla's NSIS installer's default directory, and the portable
    // placement of the `filezilla` scenarios. winget-pkgs has no
    // TimKosse.FileZilla.Client at present: `gala install` says so.
    Program {
        name: "FileZilla",
        paths: &[
            "%ProgramFiles%\\FileZilla FTP Client\\filezilla.exe",
            "C:\\filezilla\\filezilla.exe",
        ],
        arguments: "",
        start_in: "",
        colors: (0x00_e0_4f_3f, 0x00_a3_2a_20),
        package: Some(Package::Winget("TimKosse.FileZilla.Client")),
    },
    // The .NET SDK's bundle (burn, machine scope).
    Program {
        name: ".NET",
        paths: &["%ProgramFiles%\\dotnet\\dotnet.exe"],
        arguments: "",
        start_in: "",
        colors: (0x00_8a_5c_f5, 0x00_51_2b_d4),
        package: Some(Package::Winget("Microsoft.DotNet.SDK.9")),
    },
    // python.org's installer (burn): DefaultJustForMeTargetDir for the
    // user scope, DefaultAllUsersTargetDir for the machine's.
    Program {
        name: "Python",
        paths: &[
            "%LOCALAPPDATA%\\Programs\\Python\\Python313\\python.exe",
            "%ProgramFiles%\\Python313\\python.exe",
        ],
        arguments: "",
        start_in: "",
        colors: (0x00_3c_7d_c0, 0x00_f5_c5_18),
        package: Some(Package::Winget("Python.Python.3.13")),
    },
    // Chromium's mini_installer: per user under %LOCALAPPDATA%, with
    // --system-level (the machine scope) under Program Files.
    Program {
        name: "Chromium",
        paths: &[
            "%LOCALAPPDATA%\\Chromium\\Application\\chrome.exe",
            "%ProgramFiles%\\Chromium\\Application\\chrome.exe",
        ],
        arguments: "",
        start_in: "",
        colors: (0x00_5f_a8_f5, 0x00_1a_5f_c8),
        package: Some(Package::Winget("Hibbiki.Chromium")),
    },
    // Git for Windows' Inno Setup installer: {autopf}\Git, which is
    // %LOCALAPPDATA%\Programs for a user install. Its Git Bash shortcut
    // starts in the user's profile (%HOMEDRIVE%%HOMEPATH%), as Command
    // Prompt's does.
    Program {
        name: "Git",
        paths: &[
            "%LOCALAPPDATA%\\Programs\\Git\\git-bash.exe",
            "%ProgramFiles%\\Git\\git-bash.exe",
        ],
        arguments: "",
        start_in: "%HOMEDRIVE%%HOMEPATH%",
        colors: (0x00_f0_6a_3f, 0x00_c8_3a_1e),
        package: Some(Package::Winget("Git.Git")),
    },
    // 7-Zip's installer (machine scope; the manifest's
    // DefaultInstallLocation %ProgramFiles%\7-Zip).
    Program {
        name: "7-Zip",
        paths: &["%ProgramFiles%\\7-Zip\\7zFM.exe"],
        arguments: "",
        start_in: "",
        colors: (0x00_3a_3a_3a, 0x00_10_10_10),
        package: Some(Package::Winget("7zip.7zip")),
    },
];

/// The Task Manager's entry in PROGRAMS (Ctrl+Shift+Esc and the
/// taskbar's context menu start it as the start menu's tile does).
pub const TASK_MANAGER: &str = "Task Manager";

/// Its index in PROGRAMS.
fn task_manager() -> Option<usize> {
    PROGRAMS.iter().position(|p| p.name == TASK_MANAGER)
}

/// File Explorer's entry in PROGRAMS (Win+E starts it as the tile does).
pub const FILE_EXPLORER: &str = "File Explorer";

/// The start menu's installer tile (`PROGRAMS`, `action::install_gala`).
pub const INSTALL_GALA: &str = "Install gala";

/// The tile of gala's test of a shortcut's Arguments (`PROGRAMS`).
pub const ARGUMENTS_TEST: &str = "Arguments test";

/// The page's Nginx tile (`PROGRAMS`, `Package::Page`).
pub const WEB_SERVER: &str = "Web server (Nginx)";

fn file_explorer() -> Option<usize> {
    PROGRAMS.iter().position(|p| p.name == FILE_EXPLORER)
}

/// The taskbar's context menu: its width and its one item's height.
const BAR_MENU_W: i64 = 220;
const BAR_MENU_ITEM: i64 = 36;

/// A tile whose install went quiet is drawn in this grey instead of
/// the program's own colours (`pkg::Progress::Lost`).
const QUIET_TOP: u32 = 0x00_9a_a0_a6;
const QUIET_BOTTOM: u32 = 0x00_6e_74_7a;

/// How many tiles the start menu's grid holds (four rows).
pub const MAX_TILES: usize = GRID_COLUMNS * 4;

/// What the start menu asks to be started (`take_launch`): a program
/// of PROGRAMS, or something for a Linux distribution.
#[allow(clippy::large_enum_variant)] // one at a time, handed on at once
#[derive(Clone, Copy)]
pub enum Launch {
    Program(&'static Program),
    Linux(linux::Request),
    /// The network flyout's `gala wifi` command (`wifi::Request`).
    Wifi(wifi::Request),
}

impl Launch {
    /// The program, for a program's launch.
    pub fn program(self) -> Option<&'static Program> {
        match self {
            Launch::Program(p) => Some(p),
            Launch::Linux(_) | Launch::Wifi(_) => None,
        }
    }
}

/// Whose install an installer is running (`Desktop::installers`): a
/// catalog package's tile, or a Linux distribution's.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Installing {
    Package(usize),
    Linux(linux::Name),
}

/// How many installs are watched at once. The catalog has fewer
/// programs than this and the Linux section fewer tiles, so every
/// install a user can start is watched; one past it is not (logged),
/// and its tile waits for the next listing as it did before the watch.
const MAX_INSTALLERS: usize = 32;

/// Why a tile's install has no word left to come (`install_quiet`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Quiet {
    /// Its installer never started: no gala.exe, no memory for the
    /// command line, or the program is not on this machine and has no
    /// package to install.
    NeverStarted,
    /// Its installer is gone without a last word: killed outright, or
    /// it faulted before it could report.
    Gone,
}

/// An install that went quiet, as the log and the event tell it
/// (`Desktop::take_quiet`): whose it was, how far the bar got, and why
/// no word is coming. Whose, rather than the name: a distribution's
/// name is in its `Name`, not a static string.
struct Quieted {
    who: Installing,
    at: u8,
    why: Quiet,
}

impl Installing {
    /// The name on the tile, for what is told of it.
    fn name(&self) -> &str {
        match self {
            Installing::Package(p) => PROGRAMS.get(*p).map(|e| e.name).unwrap_or("A program"),
            Installing::Linux(n) => n.as_str(),
        }
    }
}

impl Quiet {
    /// What the log and the ledger say.
    fn as_str(self) -> &'static str {
        match self {
            Quiet::NeverStarted => "its installer never started",
            Quiet::Gone => "its installer is gone with no word",
        }
    }

    /// What the notification says under the program's name.
    fn told(self) -> &'static str {
        match self {
            Quiet::NeverStarted => "The install never started. A click tries again.",
            Quiet::Gone => {
                "The install went quiet: its installer is gone with no word. A click tries again."
            }
        }
    }
}

/// The "Linux distributions" section's rows: its heading, then a row of
/// tiles (TILE_H) when expanded.
const LINUX_HEADING: i64 = 28;
/// The pinned grid's rows while the section shows (it sits below them).
const PINNED_ROWS_WITH_LINUX: usize = 2;
/// A suggestion's dismiss button (top right of its tile).
const DISMISS: i64 = 18;

/// A start menu tile: a program (an index into its table) and whether it
/// is installed (one of its paths exists).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub program: usize,
    pub installed: bool,
}

impl Program {
    /// The first of its paths that exists (`exists` gets each expanded:
    /// `process::program_exists`), as its index and the expanded path in
    /// `buf`.
    pub fn find<'b>(
        &self,
        exists: &mut impl FnMut(&str) -> bool,
        buf: &'b mut [u8; 260],
    ) -> Option<(usize, &'b str)> {
        let mut found = None;
        for (i, raw) in self.paths.iter().enumerate() {
            let mut b = [0u8; 260];
            if let Some(path) = super::process::expand_environment(raw, &mut b)
                && exists(path)
            {
                found = Some((i, path.len()));
                buf[..path.len()].copy_from_slice(path.as_bytes());
                break;
            }
        }
        let (i, n) = found?;
        Some((i, core::str::from_utf8(&buf[..n]).ok()?))
    }

    /// The directory its target `target` (an expanded path of `paths`)
    /// starts in, with a trailing backslash as a process's parameters
    /// keep it, in `buf`: `start_in` expanded, or the target's own
    /// directory when it is empty. None when it does not fit.
    pub fn start_directory<'b>(&self, target: &str, buf: &'b mut [u8; 260]) -> Option<&'b str> {
        let n = if self.start_in.is_empty() {
            let file = target.rsplit('\\').next().unwrap_or(target);
            let dir = &target[..target.len() - file.len()];
            buf.get_mut(..dir.len())?.copy_from_slice(dir.as_bytes());
            dir.len()
        } else {
            super::process::expand_environment(self.start_in, &mut buf[..259])?.len()
        };
        let n = if n > 0 && buf[n - 1] != b'\\' {
            buf[n] = b'\\';
            n + 1
        } else {
            n
        };
        core::str::from_utf8(&buf[..n]).ok()
    }
}

/// The tiles for `programs`, one per name (the first entry of a name
/// wins): gala's own programs whose file exists, every winget catalog
/// entry, installed or not, and the page's packages that `offered` says
/// the page offers (`platform::package_offered`), installed or not; how
/// many. At most MAX_TILES. Reads the file system through `exists`: not
/// under the desktop's lock.
pub fn list_programs(
    programs: &[Program],
    exists: &mut impl FnMut(&str) -> bool,
    offered: &mut impl FnMut(&str) -> bool,
) -> ([Entry; MAX_TILES], usize) {
    let mut out = [Entry { program: 0, installed: false }; MAX_TILES];
    let mut n = 0;
    for (i, p) in programs.iter().enumerate() {
        if n == MAX_TILES || out[..n].iter().any(|e| programs[e.program].name == p.name) {
            continue;
        }
        if let Some(Package::Page(name)) = p.package
            && !offered(name)
        {
            continue;
        }
        let installed = p.find(exists, &mut [0; 260]).is_some();
        if installed || p.package.is_some() {
            out[n] = Entry { program: i, installed };
            n += 1;
        }
    }
    (out, n)
}

/// GalaWindowResize's edges (a program's own border: WM_NCHITTEST's
/// HTLEFT..HTBOTTOMRIGHT).
pub const RESIZE_LEFT: u32 = 0x1;
pub const RESIZE_TOP: u32 = 0x2;
pub const RESIZE_RIGHT: u32 = 0x4;
pub const RESIZE_BOTTOM: u32 = 0x8;
/// A resize by a program's own border (`begin_resize`).
#[derive(Clone, Copy)]
struct Resize {
    id: u32,
    /// RESIZE_* bits.
    edges: u32,
    /// The pointer where it began.
    start: (i64, i64),
    /// The rectangle then and now (x, y, w, h).
    from: [i64; 4],
    to: [i64; 4],
}

/// The smallest size a resize gives a window.
const RESIZE_MIN: (i64, i64) = (120, 60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CaptionButton {
    Minimize,
    Maximize,
    Close,
}

/// A `window` event `pointer` for each change of the buttons the
/// desktop takes (`pressed` and `released`: bit 0 left, bit 1 right) at
/// (x, y), with what got it (`to`: the capturing window, else what was
/// under the pointer): a screen check that finds the screen behind tells
/// from these whether the guest saw its click, and where (QEMU's PS/2
/// mouse merges a press it has no room for with the release after it:
/// WORKFLOW "Screen checks").
fn note_buttons(pressed: u8, released: u8, x: i64, y: i64, to: core::fmt::Arguments<'_>) {
    if pressed | released == 0 {
        return;
    }
    crate::events::emit(
        crate::events::Category::Window,
        "pointer",
        format_args!(r#""pressed":{pressed},"released":{released},"x":{x},"y":{y},"to":"{to}""#),
    );
}

/// What is under the pointer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Hit {
    Nothing,
    Start,
    Taskbar,
    Task(u32),
    Menu,
    MenuItem(usize),
    /// The "Linux distributions" heading (collapses and expands).
    LinuxHeading,
    /// Its "Hide" button.
    LinuxHide,
    /// A distribution's tile, and a suggestion's dismiss button.
    LinuxEntry(usize),
    LinuxDismiss(usize),
    /// An item of the start menu's context menu.
    ContextItem(usize),
    /// A notification-area icon (its window and id).
    Tray(u64, u32),
    /// The network icon (the shell's own, right of the programs'), and
    /// its open flyout.
    WifiIcon,
    /// The battery icon (the shell's own, next to the clock).
    BatteryIcon,
    WifiPanel,
    /// The balloon (NIF_INFO) on show.
    Balloon,
    /// The taskbar's context menu's item ("Task Manager"), and the rest
    /// of that menu.
    BarMenuItem,
    BarMenu,
    Caption(u32),
    Button(u32, CaptionButton),
    Client(u32),
    Frame(u32),
}

impl Hit {
    /// A part of the open start menu.
    fn in_menu(self) -> bool {
        matches!(
            self,
            Hit::Menu
                | Hit::MenuItem(_)
                | Hit::LinuxHeading
                | Hit::LinuxHide
                | Hit::LinuxEntry(_)
                | Hit::LinuxDismiss(_)
                | Hit::ContextItem(_)
        )
    }
}

/// The compositor's own per-window data (`Window::chrome`): its caption
/// bar's pixels and what they were drawn for (the window's `look`, active,
/// the button under the pointer, maximized).
#[derive(Default)]
pub struct Chrome {
    caption: Option<Canvas>,
    caption_state: Option<(u32, bool, Option<CaptionButton>, bool)>,
}

impl Window<Chrome> {
    /// How much of window point (lx, ly) (on the screen, from its
    /// top-left corner) its rounded shape covers. A stretched window's
    /// shape is its program's, stretched (`Window::scale`).
    fn coverage(&self, lx: i64, ly: i64) -> u8 {
        let square = self.square() || self.popup;
        let (top, bottom) = if square { (0, 0) } else { (RADIUS, RADIUS_BOTTOM) };
        let (lx, ly) = (self.down(lx), self.down(ly));
        round_coverage2(lx, ly, self.lw.into(), self.lh.into(), top, bottom)
    }

    /// Whether nothing behind it shows at window point (lx, ly) (on the
    /// screen, from its top-left corner).
    fn hides(&self, lx: i64, ly: i64) -> bool {
        let b = &self.blend;
        self.coverage(lx, ly) == 255
            && b.faint == 0
            && (!b.see_through && b.key.is_none() || self.body(lx, ly, false) >> 24 == 255)
    }

    /// The colour of window point (lx, ly) (on the screen, from its
    /// top-left corner) inside its shape, premultiplied 0xAARRGGBB (only
    /// client pixels may be see-through: `Window::blend`): a stretched window's frame and
    /// client pixels are its program's, each shown over as many screen
    /// pixels as its scale gives (the nearest: Windows stretches a
    /// DPI-unaware window's bitmap so).
    fn body(&self, lx: i64, ly: i64, active: bool) -> u32 {
        if self.popup || self.frameless {
            return self.client_at(lx, ly);
        }
        let (lx, ly) = (self.down(lx), self.down(ly));
        let (w, h) = (i64::from(self.lw), i64::from(self.lh));
        let b = i64::from(BORDER);
        let (rt, rb) = if self.square() { (0, 0) } else { (RADIUS - 1, RADIUS_BOTTOM - 1) };
        let inner = round_coverage2(lx - b, ly - b, w - 2 * b, h - 2 * b, rt, rb);
        let outline = if active { OUTLINE_ACTIVE } else { OUTLINE_INACTIVE };
        if inner == 0 {
            return 0xff00_0000 | outline;
        }
        let c = if ly < b + i64::from(CAPTION) {
            self.chrome
                .caption
                .as_ref()
                .map_or(CAPTION_INACTIVE, |c| c.get(lx, ly - b) & 0x00ff_ffff)
        } else {
            let (cw, _) = self.client_size();
            let (cx, cy) = (lx - b, ly - b - i64::from(CAPTION));
            let p = self
                .client
                .get((cy * i64::from(cw) + cx) as usize)
                .map_or(0xffff_ffff, |&p| self.shows(p));
            if inner == 255 {
                return p;
            }
            // The frame's own inner edge, over the outline.
            layers::over(p, outline) & 0x00ff_ffff
        };
        0xff00_0000 | blend(outline, c, inner)
    }

    /// Draws the caption bar for its state: the background, the title at
    /// the left, minimize, maximize (or restore) and close at the right
    /// with thin glyphs.
    fn render_caption(&mut self, active: bool, hover: Option<CaptionButton>) {
        let state = (self.look, active, hover, self.maximized);
        if self.chrome.caption_state == Some(state) && self.chrome.caption.is_some() {
            return;
        }
        // As its program draws it: a stretched window's is stretched.
        let (w, h) = (i64::from(self.lw), i64::from(CAPTION));
        let bg = if active { CAPTION_ACTIVE } else { CAPTION_INACTIVE };
        let Some(mut c) = Canvas::new(w, h, 0xff00_0000 | bg) else {
            // No caption bar (the plain caption colour shows) rather
            // than one of another size.
            self.chrome.caption = None;
            self.chrome.caption_state = None;
            return;
        };
        let close_x = w - CAPTION_BUTTON - 1;
        let max_x = close_x - CAPTION_BUTTON;
        let min_x = max_x - CAPTION_BUTTON;
        let glyph = if active { TITLE_ACTIVE } else { TITLE_INACTIVE };
        let fill = |c: &mut Canvas, x0: i64, color: u32| {
            for y in 0..h {
                for x in x0..x0 + CAPTION_BUTTON {
                    c.put(x, y, color, 255);
                }
            }
        };
        match hover {
            Some(CaptionButton::Close) => fill(&mut c, close_x, CLOSE_HOVER),
            Some(CaptionButton::Maximize) => fill(&mut c, max_x, BUTTON_HOVER),
            Some(CaptionButton::Minimize) => fill(&mut c, min_x, BUTTON_HOVER),
            None => {}
        }
        let cy = h / 2;
        // Close: an X of ten pixels, anti-aliased.
        let close_glyph = if hover == Some(CaptionButton::Close) { 0x00ff_ffff } else { glyph };
        let cx = close_x + CAPTION_BUTTON / 2;
        for t in -5..5 {
            c.put(cx + t, cy + t, close_glyph, 230);
            c.put(cx + t, cy - t - 1, close_glyph, 230);
            c.put(cx + t + 1, cy + t, close_glyph, 60);
            c.put(cx + t + 1, cy - t - 1, close_glyph, 60);
        }
        // Maximize: a ten-pixel square; restore: two overlapping ones.
        let mx = max_x + CAPTION_BUTTON / 2 - 5;
        if self.maximized {
            c.round_outline(mx + 2, cy - 5, 8, 8, 1, glyph, 255);
            for y in cy - 3..cy + 5 {
                for x in mx..mx + 8 {
                    c.put(x, y, bg, 255);
                }
            }
            c.round_outline(mx, cy - 3, 8, 8, 1, glyph, 255);
        } else {
            c.round_outline(mx, cy - 5, 10, 10, 1, glyph, 255);
        }
        // Minimize: a ten-pixel line.
        let nx = min_x + CAPTION_BUTTON / 2 - 5;
        for x in nx..nx + 10 {
            c.put(x, cy, glyph, 255);
        }
        // The small icon, then the title (12 pixels), at the left.
        let mut text_x = 12;
        if self.small_icon.len() == SMALL_ICON * SMALL_ICON {
            let top = (h - SMALL_ICON as i64) / 2;
            for (k, &p) in self.small_icon.iter().enumerate() {
                let (px, py) = ((k % SMALL_ICON) as i64, (k / SMALL_ICON) as i64);
                c.put(12 + px, top + py, p, p >> 24);
            }
            text_x += SMALL_ICON as i64 + 8;
        }
        let title = char::decode_utf16(self.title.iter().copied()).map(|c| c.unwrap_or('?'));
        c.text(text_x, (h - Font::Ui12.height()) / 2, title, glyph, Font::Ui12, min_x - 8);
        self.chrome.caption = Some(c);
        self.chrome.caption_state = Some(state);
    }
}

/// A session's desktop as shasha shows it: the window state
/// (`nt::winstate`: windows, Z order, focus, capture, client pixels,
/// input for programs) and, on top of it, the compositor's own: the
/// presenter, the wallpaper, the taskbar, the start menu, the pointer and
/// what the mouse and keys are doing.
pub struct Desktop {
    /// The window state (laid out at `s.screen` once live; the desktop
    /// keeps its windows and their pixels from then on, whether or not a
    /// presenter shows it).
    s: State<Chrome>,
    /// What shows it (ROADMAP RS B3a): composed rows go there.
    presenter: Presenter,
    /// Why nothing can ever show it, on a machine where nothing shows
    /// desktops (`bare`: the server profile, no screen and no
    /// `presenter=`): then it is the window state alone, as the server
    /// kernel's (no wallpaper, captions, taskbar or input), shown by none.
    bare: Option<&'static str>,
    wallpaper: Option<Wallpaper>,
    /// The taskbar's pixels (screen width x TASKBAR, ARGB).
    taskbar: Option<Canvas>,
    taskbar_dirty: bool,
    /// The start menu's pixels while it is open (ARGB) and the tiles it
    /// lists (PROGRAMS indices, installed or not).
    menu: Option<Canvas>,
    menu_dirty: bool,
    programs: Vec<Entry>,
    /// The mouse pointer's hot spot and the buttons held (bit 0 left,
    /// bit 1 right).
    pointer: (i64, i64),
    /// Whether the local mouse moved it last, and no program, touch or
    /// helper.
    pointer_by_mouse: bool,
    /// Where the screen's host was last told the pointer is, while it
    /// draws it (`tell_pointer`); None: it is drawn here.
    pointer_told: Option<(i64, i64)>,
    buttons: u8,
    /// The touch contacts down (`touch`).
    touches: touch::Touches,
    /// Buttons whose press ended a popup grab: their release goes
    /// nowhere either.
    swallowed: u8,
    hover: Hit,
    /// Where the left button went down.
    pressed: Hit,
    /// A window being dragged by its caption: (id, grab offset).
    drag: Option<(u32, i64, i64)>,
    /// A resize by a program's own border (sent as GALA_WM_PLACE when the
    /// button goes up).
    resize: Option<Resize>,
    /// The minute the clock shows.
    minute: u64,
    /// A program the start menu asked to start (index into PROGRAMS).
    launch: Option<usize>,
    /// The installs a tile asked for (`gala install <id>`, no window),
    /// each a PROGRAMS index and where its install is.
    installs: Vec<(usize, pkg::Progress)>,
    /// The installer each install is waiting for a word from, by pid
    /// (`install_started`), packages and distributions alike: a process
    /// that ends without a word (`installers_gone`) leaves its tile
    /// quiet instead of waiting for ever.
    installers: Vec<(Installing, u64)>,
    /// The installs that went quiet, for the log and the event the free
    /// functions write (`take_quiet`): a `Desktop` method must not log,
    /// since host unit tests build without the `hosted` feature, where
    /// the console writes to the serial port. Every caller drains it in
    /// the same breath, so it holds one call's worth.
    quieted: Vec<Quieted>,
    /// What the "Linux distributions" section lists (registered
    /// distributions and the user's choices), its tiles, the installs
    /// under way, the context menu open in the start menu, what it asked
    /// for, and whether the choices changed since they were saved.
    linux: linux::Listing,
    linux_tiles: Vec<linux::Distro>,
    progress: Vec<(linux::Name, linux::Progress)>,
    context: Option<linux::Context>,
    linux_launch: Option<linux::Request>,
    prefs_changed: bool,
    /// What was typed in the start menu (ASCII, filters the programs).
    search: [u8; 32],
    search_len: usize,
    /// The programs started from the menu, most recent first (PROGRAMS
    /// indices; usize::MAX: none).
    recent: [usize; 4],
    /// Alt is held (WM_SYSKEYDOWN); Ctrl and Shift (Ctrl+Shift+Esc).
    alt: bool,
    ctrl: bool,
    shift: bool,
    /// The taskbar's context menu is open, at this x (a right click on
    /// the taskbar's free space): "Task Manager", drawn as the card.
    bar_menu: Option<i64>,
    /// The Windows key is held, and whether a key went with it (then its
    /// release doesn't open the start menu).
    win_key: bool,
    win_used: bool,
    /// The notification area's icons and balloon (`tray`).
    tray: tray::Tray,
    /// The card above the notification area (the balloon, else the tip
    /// of the icon under the pointer) and where it is.
    card: Option<(Rect, Canvas)>,
    card_dirty: bool,
    /// UAC's consent prompt while it is up (`consent`): above everything,
    /// taking every key and click; and the answer it gave, for the free
    /// functions to hand to `nt::elevate` outside the lock.
    consent: Option<consent::Prompt>,
    consent_answer: Option<(u64, bool)>,
    /// Remote assistance while it lasts (`assist`): the helper's frame
    /// and the banner; and one that ended under the lock, with why, for
    /// the free functions to free and log outside it.
    assist: Option<assist::Assist>,
    assist_ended: Option<(assist::Assist, &'static str)>,
    /// The event SESSION_DAMAGE's caller waits on (`take_damage`): set
    /// when a Remote frame or an assistance's frame gets damage
    /// (`redraw`, under this lock: the dispatcher's lock comes after a
    /// desktop's, never before).
    damage_listener: Option<ObjectRef>,
    /// The session whose desktop this is (Shell::new's), and where typed
    /// text goes as last told to the platform (`note_typing`).
    session: u32,
    typing: Typing,
    /// The network icon and flyout (`wifi`).
    wifi: wifi::Wifi,
    /// The battery icon (`battery`): None without a battery.
    battery: Option<battery::Shown>,
    /// The system key combination kiosk mode last held back (`kiosk_key`)
    /// for the free functions to log (a `Desktop` method must not), and
    /// how many it held back.
    held_back: Option<&'static str>,
    pub held_back_count: u64,
}

/// Where typed text goes on a desktop: what decides whether a touch
/// screen's keyboard is wanted (the browser's page shows the device's
/// keyboard while it is not `Nothing`, `platform::text_input`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Typing {
    Nothing,
    /// The start menu is open: typing searches its programs.
    Search,
    /// The active window, whose focus takes text (`Window::text_focus`).
    Window(u32),
}

impl Default for Desktop {
    fn default() -> Self {
        Self::new()
    }
}

const EMPTY_PREFS: linux::Prefs = linux::Prefs { collapsed: false, hidden: false, dismissed: 0 };

/// What the compositor draws outside a window: its soft shadow.
const SHADOW: Shadow = Shadow { reach: SHADOW_REACH, drop: SHADOW_DROP };

impl Desktop {
    /// `new`'s desktop for session `session`.
    pub const fn for_session(session: u32) -> Self {
        let mut d = Self::new();
        d.session = session;
        d
    }

    pub const fn new() -> Self {
        Desktop {
            s: State::new(SHADOW),
            presenter: Presenter::None,
            bare: None,
            wallpaper: None,
            taskbar: None,
            taskbar_dirty: true,
            menu: None,
            menu_dirty: false,
            programs: Vec::new(),
            pointer: (0, 0),
            pointer_by_mouse: false,
            pointer_told: None,
            buttons: 0,
            touches: touch::Touches::NEW,
            swallowed: 0,
            hover: Hit::Nothing,
            pressed: Hit::Nothing,
            drag: None,
            resize: None,
            minute: 0,
            launch: None,
            linux: linux::Listing { installed: Vec::new(), prefs: EMPTY_PREFS },
            linux_tiles: Vec::new(),
            installs: Vec::new(),
            installers: Vec::new(),
            quieted: Vec::new(),
            progress: Vec::new(),
            context: None,
            linux_launch: None,
            prefs_changed: false,
            search: [0; 32],
            search_len: 0,
            recent: [usize::MAX; 4],
            alt: false,
            ctrl: false,
            shift: false,
            bar_menu: None,
            win_key: false,
            win_used: false,
            tray: tray::Tray::new(),
            card: None,
            card_dirty: false,
            consent: None,
            consent_answer: None,
            assist: None,
            damage_listener: None,
            assist_ended: None,
            session: 0,
            typing: Typing::Nothing,
            wifi: wifi::Wifi::new(),
            battery: None,
            held_back: None,
            held_back_count: 0,
        }
    }

    /// The screen is w x h: lays out the wallpaper and the taskbar and
    /// puts the pointer in the middle.
    pub fn set_screen(&mut self, w: u32, h: u32) -> Result<(), NtStatus> {
        let (w, h) = (i64::from(w), i64::from(h));
        if (w, h) != self.s.screen {
            self.end_assist("the screen's size changed");
        }
        let wallpaper = Wallpaper::new(w, h, PICTURE.lock().as_ref());
        self.wallpaper = Some(wallpaper.ok_or(NtStatus::NO_MEMORY)?);
        self.s.screen = (w, h);
        self.pointer = (w / 2, h / 2);
        self.taskbar_dirty = true;
        self.refresh();
        Ok(())
    }

    /// Shows the desktop by `presenter` from now on: the desktop takes
    /// its size (keeping its windows' places) and is drawn whole there.
    /// Returns the presenter it replaced.
    pub fn set_presenter(&mut self, presenter: Presenter) -> Result<Presenter, NtStatus> {
        if let Some((w, h)) = presenter.size()
            && (i64::from(w), i64::from(h)) != self.s.screen
        {
            self.set_screen(w, h)?;
        }
        if presenter.kind() != Kind::Console {
            self.end_assist("the console left this desktop");
        }
        let old = core::mem::replace(&mut self.presenter, presenter);
        self.s.damage.clear();
        let (w, h) = self.s.screen;
        redraw(self, Rect { x: 0, y: 0, w, h });
        Ok(old)
    }

    /// The console leaves this desktop (a console switch): buttons still
    /// held go up where the pointer is (a drag or resize ends, the window
    /// under it gets its WM_LBUTTONUP), the Alt and Windows keys count as
    /// released, an open start menu closes. The areas to redraw.
    pub fn leave_console(&mut self) -> Vec<Rect> {
        let mut damage = if self.buttons != 0 { self.pointer(0, 0, 0) } else { Vec::new() };
        (self.alt, self.win_key, self.win_used) = (false, false, false);
        if self.menu.is_some() {
            self.close_menu();
            self.refresh();
            for r in core::mem::take(&mut self.s.damage) {
                let _ = damage.try_push(r);
            }
        }
        damage
    }

    /// Moves the pointer to (x, y) (clamped to the desktop) with
    /// `buttons` held: injected input (GalaSession's SESSION_INPUT), in
    /// the same terms as the mouse's moves. The areas to redraw.
    pub fn pointer_at(&mut self, x: i64, y: i64, buttons: u8) -> Vec<Rect> {
        let (dx, dy) = (x - self.pointer.0, y - self.pointer.1);
        let damage = self.pointer(dx, dy, buttons);
        self.pointer_by_mouse = false;
        damage
    }

    // ---- What programs do (the window state's, then drawn) -------------

    /// A new hidden window (`State::create`).
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        &mut self,
        owner: u64,
        x: i32,
        y: i32,
        w: u32,
        h: u32,
        title: &[u16],
        style: u32,
    ) -> Result<u32, NtStatus> {
        self.s.create(owner, x, y, w, h, title, style)
    }

    /// Window `id`'s program name (`program_name`).
    pub fn set_program(&mut self, id: u32, owner: u64, name: &[u16]) -> Result<(), NtStatus> {
        self.s.set_program(id, owner, name)
    }

    /// Shows or hides a window (shown: on top and active).
    pub fn show(&mut self, id: u32, owner: u64, visible: bool) -> Result<Rect, NtStatus> {
        let r = self.s.show(id, owner, visible)?;
        self.refresh();
        Ok(r)
    }

    /// Makes a shown window the foreground one (`State::foreground`).
    pub fn foreground(&mut self, id: u32, owner: u64) -> Result<Rect, NtStatus> {
        let r = self.s.foreground(id, owner)?;
        self.refresh();
        Ok(r)
    }

    /// Puts a window above or below the others (`State::restack`).
    pub fn restack(&mut self, id: u32, owner: u64, top: bool) -> Result<Rect, NtStatus> {
        let r = self.s.restack(id, owner, top)?;
        self.refresh();
        Ok(r)
    }

    /// Shows a window without activating it (SW_SHOWNOACTIVATE).
    pub fn show_inactive(&mut self, id: u32, owner: u64) -> Result<Rect, NtStatus> {
        let r = self.s.show_inactive(id, owner)?;
        self.refresh();
        Ok(r)
    }

    /// Shows a window minimized: on the taskbar only.
    pub fn show_minimized(&mut self, id: u32, owner: u64) -> Result<Rect, NtStatus> {
        let r = self.s.show_minimized(id, owner)?;
        self.refresh();
        Ok(r)
    }

    /// Copies client pixels in (`State::present`); the screen area to
    /// redraw.
    pub fn present(
        &mut self,
        id: u32,
        r: Rect,
        pixels: &[u32],
        stride: usize,
    ) -> Result<Rect, NtStatus> {
        self.s.present(id, r, pixels, stride)
    }

    /// How window `id` lies over what is behind it (`State::set_blend`).
    pub fn set_blend(&mut self, id: u32, owner: u64, blend: Blend) -> Result<(), NtStatus> {
        self.s.set_blend(id, owner, blend)
    }

    /// The windows with a composition layer.
    pub fn layered(&self) -> Result<Vec<u64>, NtStatus> {
        let mut out: Vec<u64> = Vec::new();
        for hwnd in self.s.layered() {
            if !out.contains(&hwnd) {
                out.try_push(hwnd).map_err(|_| NtStatus::NO_MEMORY)?;
            }
        }
        Ok(out)
    }

    /// A part of a composition layer's picture (`State::compose`).
    pub fn compose_layer(
        &mut self,
        hwnd: u64,
        owner: u64,
        level: Level,
        part: &Part<'_>,
    ) -> Result<(), NtStatus> {
        self.s.compose(hwnd, owner, level, part)
    }

    /// Where a window's composition layers show (`State::place_layers`).
    pub fn place_layers(&mut self, hwnd: u64, place: Option<Place>) -> Result<(), NtStatus> {
        self.s.place_layers(hwnd, place)
    }

    /// Composition layers go (`State::drop_layers`).
    pub fn drop_layers(&mut self, gone: impl Fn(u64, u64, Level) -> bool) {
        self.s.drop_layers(gone);
    }

    /// Moves and resizes a window (outer rectangle). The area to redraw.
    pub fn place(
        &mut self,
        id: u32,
        owner: u64,
        x: i32,
        y: i32,
        w: u32,
        h: u32,
    ) -> Result<Rect, NtStatus> {
        let r = self.s.place(id, owner, x, y, w, h)?;
        self.refresh();
        Ok(r)
    }

    /// Gives `owner`'s window `id` the popup grab (0: ends `owner`'s):
    /// `State::set_popup_grab`.
    pub fn popup_grab(&mut self, id: u32, owner: u64) -> Result<(), NtStatus> {
        self.s.set_popup_grab(id, owner)
    }

    /// `owner`'s window `id`'s client area's screen position.
    pub fn client_origin(&self, id: u32, owner: u64) -> Option<(i64, i64)> {
        self.s.owned(id, owner).map(|w| w.client_origin())
    }

    /// `owner`'s window `id`'s outer rectangle (x, y, width, height).
    pub fn outer(&self, id: u32, owner: u64) -> Option<(i32, i32, u32, u32)> {
        self.s.owned(id, owner).map(|w| (w.x, w.y, w.w, w.h))
    }

    /// Where typed text goes now: the start menu's search while it is
    /// open, else the active window if its focus takes text.
    pub fn typing(&self) -> Typing {
        if self.menu.is_some() {
            return Typing::Search;
        }
        match self.s.active.and_then(|id| self.s.window(id)) {
            Some(w) if w.text_focus && w.shown() => Typing::Window(w.id),
            _ => Typing::Nothing,
        }
    }

    /// Whether `owner`'s window `id`'s focus takes typed text (its
    /// record's FLAG_TEXT_FOCUS, GalaWindowUpdate).
    pub fn set_text_focus(&mut self, id: u32, owner: u64, on: bool) -> Result<(), NtStatus> {
        self.s.set_text_focus(id, owner, on)
    }

    /// A window's new title (the caption and the taskbar show it).
    pub fn set_title(&mut self, id: u32, owner: u64, title: &[u16]) -> Result<Rect, NtStatus> {
        let r = self.s.set_title(id, owner, title)?;
        self.refresh();
        Ok(r)
    }

    /// A window's icon, shown on its taskbar button and caption.
    pub fn set_icon(
        &mut self,
        id: u32,
        owner: u64,
        pixels: &[u32],
        size: usize,
    ) -> Result<(), NtStatus> {
        self.s.set_icon(id, owner, pixels, size)?;
        self.refresh();
        Ok(())
    }

    /// Gives `owner`'s window `id` the mouse capture (0: releases the
    /// capture if one of `owner`'s windows has it).
    pub fn capture(&mut self, id: u32, owner: u64) -> Result<(), NtStatus> {
        self.s.capture(id, owner)?;
        if id != 0 {
            // No caption drag or press carries on underneath.
            self.drag = None;
            self.pressed = Hit::Nothing;
        }
        Ok(())
    }

    pub fn destroy(&mut self, id: u32, owner: u64) -> Result<Rect, NtStatus> {
        let r = self.s.destroy(id, owner)?;
        self.forget_gone();
        self.refresh();
        Ok(r)
    }

    /// Removes `owner`'s windows (a process's end).
    pub fn destroy_owned(&mut self, owner: u64) {
        self.s.destroy_owned(owner);
        if self.tray.drop_owned(owner) {
            self.tray_changed();
        }
        self.forget_gone();
        self.refresh();
    }

    // ---- The notification area -------------------------------------------

    /// Shell_NotifyIcon's message `op` (tray::NIM_*) from process `owner`
    /// with what its NOTIFYICONDATA carried (`tray::Tray` says how each
    /// fails).
    pub fn tray_op(&mut self, owner: u64, op: u32, d: &tray::Data) -> Result<(), NtStatus> {
        let key = tray::Key::of(d);
        match op {
            tray::NIM_ADD => self.tray.add(owner, d)?,
            tray::NIM_MODIFY => self.tray.modify(d)?,
            tray::NIM_DELETE => self.tray.delete(key)?,
            tray::NIM_SETFOCUS => self.tray.set_focus(key)?,
            tray::NIM_SETVERSION => self.tray.set_version(key, d.version)?,
            _ => return Err(NtStatus::INVALID_PARAMETER),
        }
        self.tray_changed();
        self.refresh();
        Ok(())
    }

    /// The taskbar and the card show the tray as it is now.
    fn tray_changed(&mut self) {
        self.taskbar_dirty = true;
        self.card_dirty = true;
    }

    /// The screen rectangle of icon `key` (Shell_NotifyIconGetRect):
    /// None when there is no such icon or it is hidden.
    pub fn tray_rect(&self, key: tray::Key) -> Option<Rect> {
        let i = self.tray.find(key)?;
        let icon = &self.tray.icons[i];
        self.tray_slots().into_iter().find(|(k, _)| *k == (icon.hwnd, icon.uid)).map(|(_, r)| r)
    }

    /// A click on icon `key` by `button` (GalaDesktopAction's TrayClick:
    /// the same messages as the mouse's press and release in its middle).
    pub fn tray_click(&mut self, key: tray::Key, button: tray::Button) -> Result<(), NtStatus> {
        let i = self.tray.find(key).ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
        let k = (self.tray.icons[i].hwnd, self.tray.icons[i].uid);
        let r = self.tray_rect(key).ok_or(NtStatus::INVALID_DEVICE_STATE)?;
        let (x, y) = (r.x + r.w / 2, r.y + r.h / 2);
        self.tray.button(k, button, true, x, y);
        self.tray.button(k, button, false, x, y);
        Ok(())
    }

    /// The tray's icons as the `gala tray` command lists them: window,
    /// id, version, hidden, the tip and the screen rectangle (zero when
    /// hidden).
    pub fn tray_list(&self) -> Vec<TrayListed> {
        let mut out = Vec::new();
        for icon in &self.tray.icons {
            let rect = self
                .tray_slots()
                .into_iter()
                .find(|(k, _)| *k == (icon.hwnd, icon.uid))
                .map_or(Rect { x: 0, y: 0, w: 0, h: 0 }, |(_, r)| r);
            let mut tip = [0u16; tray::TIP_LEN];
            let n = icon.tip.len().min(tray::TIP_LEN);
            tip[..n].copy_from_slice(&icon.tip[..n]);
            let _ = out.try_push(TrayListed {
                hwnd: icon.hwnd,
                uid: icon.uid,
                owner: icon.owner,
                version: icon.version,
                hidden: icon.hidden,
                rect,
                tip,
                tip_len: n,
            });
        }
        out
    }

    /// The callback messages the tray has for programs (posted by the
    /// caller once the desktop's lock is let go).
    fn take_tray_posts(&mut self) -> Vec<tray::Post> {
        core::mem::take(&mut self.tray.posts)
    }

    /// The icons of window `hwnd` go: it no longer exists.
    fn tray_window_gone(&mut self, hwnd: u64) {
        if self.tray.drop_window(hwnd) {
            crate::info!("desktop: notification-area icons of gone window {hwnd:#x} removed");
            self.tray_changed();
            self.refresh();
        }
    }

    /// A drag of a window that is gone ends.
    fn forget_gone(&mut self) {
        if self.drag.is_some_and(|d| self.s.window(d.0).is_none()) {
            self.drag = None;
        }
    }

    /// Input waiting for `owner`'s windows, oldest first, at most
    /// `out.len()`; how many.
    pub fn take_input(&mut self, owner: u64, out: &mut [InputEvent]) -> usize {
        self.s.take_input(owner, out)
    }

    pub fn has_input(&self, owner: u64) -> bool {
        self.s.has_input(owner)
    }

    pub fn input_since(&self, owner: u64) -> Option<u64> {
        self.s.input_since(owner)
    }

    /// Who to tell when input arrives for `owner`.
    pub fn listen(&mut self, owner: u64, listener: Listener) -> Result<(), NtStatus> {
        self.s.listen(owner, listener)
    }

    /// The windows the taskbar shows (in its order).
    pub fn list(&self) -> Vec<Listed> {
        self.s.list()
    }

    /// Does `action` to window `id` (`State::act`: the one path for the
    /// taskbar, the caption buttons, the Snap keys and
    /// GalaDesktopAction), then draws what changed.
    pub fn act(&mut self, id: u32, action: Action) -> Result<(), NtStatus> {
        self.s.act(id, action)?;
        self.refresh();
        Ok(())
    }

    /// A key went down or up: virtual key `vk`, `scan` code, `extended`
    /// (E0-prefixed). The shell's keys (the Windows key, Snap, the start
    /// menu's search) are the shell's; the others go to the active window
    /// (`State::key_to_active`).
    pub fn key(&mut self, vk: u8, scan: u8, extended: bool, down: bool) {
        if vk == VK_MENU {
            self.alt = down;
        }
        if vk == 0x11 {
            self.ctrl = down;
        }
        if vk == 0x10 {
            self.shift = down;
        }
        // The consent prompt takes every key while it is up (the secure
        // desktop's: no shortcut, no program).
        if let Some(p) = &mut self.consent {
            if let Some(yes) = p.key(vk, down) {
                self.answer_consent(yes);
            }
            self.refresh();
            return;
        }
        if self.s.kiosk.is_some() {
            if let Some(name) = self.kiosk_key(vk, down) {
                if down {
                    self.held_back = Some(name);
                    self.held_back_count += 1;
                }
                return;
            }
            self.s.key_to_active(vk, scan, extended, down, self.alt);
            return;
        }
        // Ctrl+Shift+Esc: Task Manager, whatever has the focus (no program
        // sees the Esc).
        if vk == 0x1b && self.ctrl && self.shift {
            if down {
                self.close_menu();
                self.bar_menu = None;
                self.card_dirty = true;
                self.launch = task_manager();
                self.refresh();
            }
            return;
        }
        // The Windows key, pressed and released alone, opens and closes
        // the start menu; with the arrows it snaps the active window.
        if vk == 0x5b || vk == 0x5c {
            if down {
                (self.win_key, self.win_used) = (true, false);
            } else if core::mem::take(&mut self.win_key) && !self.win_used {
                if self.menu.is_some() {
                    self.close_menu();
                } else {
                    self.open_menu();
                }
                self.refresh();
            }
            return;
        }
        // Win+E: File Explorer (no program sees the E).
        if self.win_key && vk == b'E' {
            self.win_used = true;
            if down {
                self.close_menu();
                self.launch = file_explorer();
                self.refresh();
            }
            return;
        }
        if self.win_key && (0x25..=0x28).contains(&vk) {
            self.win_used = true;
            let to = match vk {
                0x25 => SnapTo::Left,
                0x26 => SnapTo::Up,
                0x27 => SnapTo::Right,
                _ => SnapTo::Down,
            };
            if down && let Some(id) = self.s.active {
                let _ = self.act(id, Action::Snap(to));
            }
            return;
        }
        // The network flyout takes the keys while it is open.
        if self.wifi.flyout.is_some() {
            self.wifi_key(vk, down);
            self.refresh();
            return;
        }
        // With the menu open, typing searches its programs: Enter starts
        // the first, Escape closes it, Backspace deletes.
        if self.menu.is_some() {
            if down {
                match vk {
                    0x1b => self.close_menu(),
                    0x0d => self.tile_click(0),
                    0x08 => self.search_len = self.search_len.saturating_sub(1),
                    b'A'..=b'Z' | b'0'..=b'9' | b' ' if self.search_len < self.search.len() => {
                        self.search[self.search_len] = vk.to_ascii_lowercase();
                        self.search_len += 1;
                    }
                    0xbd if self.search_len < self.search.len() => {
                        self.search[self.search_len] = b'-';
                        self.search_len += 1;
                    }
                    _ => {}
                }
                self.menu_dirty = true;
                self.refresh();
            }
            return;
        }
        self.s.key_to_active(vk, scan, extended, down, self.alt);
        // Alt+F4 closes the active window, by the same route its close
        // button takes (`Action::Close`, a WM_SYSCOMMAND SC_CLOSE the
        // program answers as it likes). The close is the system's to
        // post and not the program's DefWindowProcW to invent: on
        // Windows a WM_SYSKEYDOWN VK_F4 handed to DefWindowProcW with
        // Alt held, and the same message posted and dispatched through
        // a program's own loop, both leave the window standing, while
        // the key pressed on the keyboard closes it. The program sees
        // the key first, as it does there.
        if self.alt
            && down
            && vk == VK_F4
            && let Some(id) = self.s.active
        {
            // Which window took it: a close that lands on a program's
            // 1x1 helper window and not the one on the screen leaves a
            // run saying the key was pressed and nothing happening.
            let (text, n) = self
                .s
                .window(id)
                .map_or(([0u8; 64], 0), |w| crate::nt::winstate::ascii_title(&w.title));
            crate::info!(
                "desktop: Alt+F4: close to window {id}, titled '{}'",
                core::str::from_utf8(&text[..n]).unwrap_or("?")
            );
            let _ = self.act(id, Action::Close);
        }
    }

    /// Kiosk mode: the system key combination `vk` makes with the keys
    /// held, if it is one kiosk mode holds back (as Assigned Access: the
    /// Windows key and all it starts, Ctrl+Esc, Ctrl+Shift+Esc, Alt+Tab,
    /// Alt+Esc, Alt+F4, Alt+Space); no program sees it.
    fn kiosk_key(&mut self, vk: u8, down: bool) -> Option<&'static str> {
        if vk == 0x5b || vk == 0x5c {
            self.win_key = down;
            self.win_used = false;
            return Some("Windows key");
        }
        if self.win_key {
            return Some("Windows key combination");
        }
        match vk {
            0x1b if self.ctrl && self.shift => Some("Ctrl+Shift+Esc"),
            0x1b if self.ctrl => Some("Ctrl+Esc"),
            0x09 if self.alt => Some("Alt+Tab"),
            0x1b if self.alt => Some("Alt+Esc"),
            0x73 if self.alt => Some("Alt+F4"),
            0x20 if self.alt => Some("Alt+Space"),
            _ => None,
        }
    }

    /// The key combination kiosk mode held back last (`kiosk_key`), for
    /// the log.
    pub fn take_held_back(&mut self) -> Option<&'static str> {
        self.held_back.take()
    }

    /// Kiosk mode starts (`Some(pid)`: the program's process, 0 while
    /// none runs), follows a new run of its program, or ends (None): the
    /// taskbar goes or comes back, the start menu and the taskbar's
    /// context menu close, and the whole screen is drawn again. The
    /// program's shown framed windows are maximized (to the new work
    /// area).
    pub fn set_kiosk(&mut self, kiosk: Option<u64>) {
        let was = self.s.kiosk;
        self.s.kiosk = kiosk;
        if was.is_some() != kiosk.is_some() {
            self.close_menu();
            self.bar_menu = None;
            self.card_dirty = true;
            self.taskbar_dirty = true;
            self.win_key = false;
            let (w, h) = self.s.screen;
            self.s.add_damage(Rect { x: 0, y: 0, w, h });
        }
        let ids: Vec<u32> = self.s.visible_windows();
        for id in ids {
            if self.s.kiosk_held(id) && !self.s.window(id).is_some_and(|w| w.maximized) {
                self.s.send(id, WM_SYSCOMMAND, SC_MAXIMIZE, 0);
            }
        }
        self.refresh();
    }

    /// The wheel turned `notches` (positive away from the user): a
    /// WM_MOUSEWHEEL to the window under the pointer (Windows' "scroll
    /// inactive windows when hovering"), else to the capture or the active
    /// one: wParam's high word the distance (WHEEL_DELTA a notch), lParam
    /// the client position (user32 makes it the screen position).
    pub fn wheel(&mut self, notches: i64) {
        let (x, y) = self.pointer;
        let id = match (self.s.captured, self.hit(x, y)) {
            (Some(id), _) => id,
            (None, Hit::Client(id)) => id,
            _ => match self.s.active {
                Some(id) => id,
                None => return,
            },
        };
        let delta = (notches * WHEEL_DELTA).clamp(-0x8000, 0x7fff) as i16 as u16;
        let lp = self.s.client_lparam(id, x, y);
        self.s.send(id, WM_MOUSEWHEEL, u64::from(delta) << 16, lp);
    }

    fn take_wakes(&mut self) -> Vec<Listener> {
        self.s.take_wakes()
    }

    // ---- The shell's layout --------------------------------------------

    fn taskbar_rect(&self) -> Rect {
        let h = i64::from(self.s.taskbar_rows());
        Rect { x: 0, y: self.s.screen.1 - h, w: self.s.screen.0, h }
    }

    /// The centred group of taskbar buttons: the start button and one per
    /// window the programs show; its left edge.
    fn group_x(&self, windows: usize) -> i64 {
        let n = 1 + windows as i64;
        (self.s.screen.0 - (n * TASK_BUTTON + (n - 1) * TASK_GAP)) / 2
    }

    /// The start button (the first of the centred group).
    fn start_rect(&self) -> Rect {
        let top = self.s.screen.1 - i64::from(TASKBAR) + 4;
        Rect { x: self.group_x(self.s.visible_windows().len()), y: top, w: TASK_BUTTON, h: 40 }
    }

    /// The taskbar's window buttons (in the order the windows were made)
    /// and their rectangles, after the start button.
    fn tasks(&self) -> Vec<(u32, Rect)> {
        let ids = self.s.visible_windows();
        let x0 = self.group_x(ids.len()) + TASK_BUTTON + TASK_GAP;
        let top = self.s.screen.1 - i64::from(TASKBAR) + 4;
        let mut out = Vec::new();
        for (i, id) in ids.into_iter().enumerate() {
            let _ = out.try_push((
                id,
                Rect { x: x0 + i as i64 * (TASK_BUTTON + TASK_GAP), y: top, w: TASK_BUTTON, h: 40 },
            ));
        }
        out
    }

    /// The notification area's shown icons and their slots, right to
    /// left from the clock (the first added furthest left).
    fn tray_slots(&self) -> Vec<((u64, u32), Rect)> {
        let n = self.tray.visible().count() as i64;
        let top = self.s.screen.1 - i64::from(TASKBAR) + 4;
        let own = i64::from(self.wifi_slot().is_some()) + i64::from(self.battery.is_some());
        let x0 = self.s.screen.0 - CLOCK_W - (n + own) * tray::SLOT;
        let mut out = Vec::new();
        for (i, icon) in self.tray.visible().enumerate() {
            let r = Rect { x: x0 + i as i64 * tray::SLOT, y: top, w: tray::SLOT, h: 40 };
            let _ = out.try_push(((icon.hwnd, icon.uid), r));
        }
        out
    }

    /// The network icon's slot, next to the clock (the programs' icons
    /// left of it), while there is a wireless adapter.
    fn wifi_slot(&self) -> Option<Rect> {
        self.wifi.shown()?;
        let top = self.s.screen.1 - i64::from(TASKBAR) + 4;
        let right = self.s.screen.0 - CLOCK_W - i64::from(self.battery.is_some()) * tray::SLOT;
        Some(Rect { x: right - tray::SLOT, y: top, w: tray::SLOT, h: 40 })
    }

    /// The battery icon's slot, next to the clock (the network icon left
    /// of it), while the machine has a battery.
    fn battery_slot(&self) -> Option<Rect> {
        self.battery?;
        let top = self.s.screen.1 - i64::from(TASKBAR) + 4;
        Some(Rect { x: self.s.screen.0 - CLOCK_W - tray::SLOT, y: top, w: tray::SLOT, h: 40 })
    }

    /// The machine's power status now: the battery icon follows it. The
    /// icon's words before and after when it changed.
    pub fn set_power(
        &mut self,
        status: &platform::PowerStatus,
    ) -> Option<(Option<battery::Shown>, Option<battery::Shown>)> {
        let now = battery::Shown::of(status);
        if now == self.battery {
            return None;
        }
        let before = core::mem::replace(&mut self.battery, now);
        if now.is_none() && self.hover == Hit::BatteryIcon {
            self.hover = Hit::Nothing;
        }
        self.taskbar_dirty = true;
        self.card_dirty = true;
        self.refresh();
        Some((before, now))
    }

    /// The open network flyout's rectangle: at the right, above the
    /// taskbar.
    fn wifi_rect(&self) -> Option<Rect> {
        let f = self.wifi.flyout.as_ref()?;
        let state = self.wifi.shown()?;
        let h = f.height(state);
        Some(Rect {
            x: self.s.screen.0 - wifi::W - 12,
            y: self.s.screen.1 - i64::from(TASKBAR) - 12 - h,
            w: wifi::W,
            h,
        })
    }

    /// Where the card above the notification area goes: the balloon at
    /// the right, a tip centred over its icon (kept on the screen).
    fn card_rect(&self, w: i64, h: i64, over: Option<Rect>) -> Rect {
        let bottom = self.s.screen.1 - i64::from(TASKBAR) - 12;
        let x = match over {
            Some(r) => (r.x + r.w / 2 - w / 2).clamp(8, (self.s.screen.0 - w - 8).max(8)),
            None => self.s.screen.0 - w - 12,
        };
        Rect { x, y: bottom - h, w, h }
    }

    fn menu_rect(&self) -> Rect {
        let w = i64::from(MENU_W).min(self.s.screen.0 - 24);
        let h = i64::from(MENU_H).min(self.s.screen.1 - i64::from(TASKBAR) - 24);
        Rect {
            x: (self.s.screen.0 - w) / 2,
            y: self.s.screen.1 - i64::from(TASKBAR) - 12 - h,
            w,
            h,
        }
    }

    fn menu_bounds(&self) -> Rect {
        let r = self.menu_rect();
        Rect {
            x: r.x - SHADOW_REACH,
            y: r.y - SHADOW_REACH,
            w: r.w + 2 * SHADOW_REACH,
            h: r.h + 2 * SHADOW_REACH + SHADOW_DROP,
        }
    }

    /// A pinned program's tile in the grid.
    fn menu_item_rect(&self, i: usize) -> Rect {
        let m = self.menu_rect();
        let (col, row) = ((i % GRID_COLUMNS) as i64, (i / GRID_COLUMNS) as i64);
        Rect {
            x: m.x + GRID_X + col * TILE_W,
            y: m.y + GRID_Y + row * TILE_H,
            w: TILE_W - 4,
            h: TILE_H - 4,
        }
    }

    /// Whether the "Linux distributions" section shows (not hidden; not
    /// while searching: the search lists programs only).
    fn linux_shown(&self) -> bool {
        !self.linux.prefs.hidden && self.search_len == 0
    }

    /// The pinned grid's rows: as many as its tiles take, at most two
    /// while the Linux section shows below them, else as many as fit.
    fn pinned_rows(&self) -> usize {
        let n = self.listed().len().max(1);
        let rows = n.div_ceil(GRID_COLUMNS);
        if self.linux_shown() { rows.min(PINNED_ROWS_WITH_LINUX) } else { rows }
    }

    /// The Linux section's heading (the whole row: a click on its left
    /// collapses or expands, "Hide" at its right).
    fn linux_heading_rect(&self) -> Rect {
        let m = self.menu_rect();
        let y = m.y + GRID_Y + self.pinned_rows() as i64 * TILE_H + 4;
        Rect { x: m.x + GRID_X, y, w: m.w - 2 * GRID_X, h: LINUX_HEADING - 4 }
    }

    /// Its "Hide" button, at the heading's right.
    fn linux_hide_rect(&self) -> Rect {
        let h = self.linux_heading_rect();
        Rect { x: h.x + h.w - 56, y: h.y, w: 56, h: h.h }
    }

    /// Distribution tile `k` (one row below the heading).
    fn linux_tile_rect(&self, k: usize) -> Rect {
        let h = self.linux_heading_rect();
        Rect { x: h.x + k as i64 * TILE_W, y: h.y + LINUX_HEADING, w: TILE_W - 4, h: TILE_H - 4 }
    }

    /// A suggestion's dismiss button on tile `k`.
    fn linux_dismiss_rect(&self, k: usize) -> Rect {
        let r = self.linux_tile_rect(k);
        Rect { x: r.x + r.w - DISMISS, y: r.y, w: DISMISS, h: DISMISS }
    }

    /// The taskbar's context menu's rectangle, when it is open: above
    /// the taskbar at the click.
    fn bar_menu_rect(&self) -> Option<Rect> {
        let x = self.bar_menu?;
        let at = Rect { x, y: self.s.screen.1 - i64::from(TASKBAR), w: 0, h: 0 };
        Some(self.card_rect(BAR_MENU_W, BAR_MENU_ITEM + 8, Some(at)))
    }

    /// The open context menu's rectangle on the screen.
    fn context_rect(&self) -> Option<Rect> {
        let c = self.context.as_ref()?;
        let m = self.menu_rect();
        Some(Rect { x: m.x + c.x, y: m.y + c.y, w: linux::CONTEXT_W, h: c.height() })
    }

    /// The pointer moved from `old`: what of the picture that changes,
    /// nothing while the screen's host draws it.
    fn pointer_moved(&mut self, old: Rect) {
        let now = self.cursor_rect();
        if old != now && self.pointer_told.is_none() {
            self.s.add_damage(old);
            self.s.add_damage(now);
        }
    }

    fn cursor_rect(&self) -> Rect {
        Rect { x: self.pointer.0, y: self.pointer.1, w: CURSOR_SIZE.0, h: CURSOR_SIZE.1 }
    }

    pub fn menu_open(&self) -> bool {
        self.menu.is_some()
    }

    /// The tiles the start menu lists (`list_programs` of PROGRAMS).
    pub fn set_programs(&mut self, programs: &[Entry]) {
        let was = self.installs.len();
        // Which of them the listing ends, before it ends them: a
        // `retain` closure must not allocate, since `Vec::retain` itself
        // is infallible either way (`cargo xtask alloc-audit`).
        let listed = |p: usize| programs.iter().any(|e| e.program == p && e.installed);
        let mut done: Vec<usize> = Vec::new();
        for (p, s) in self.installs.iter() {
            if listed(*p) && !matches!(s, pkg::Progress::Failed(_)) {
                let _ = done.try_push(*p);
            }
        }
        self.installs.retain(|(p, _)| !listed(*p));
        if self.installs.len() != was {
            self.menu_dirty = true;
        }
        if self.programs.as_slice() != programs {
            self.programs.clear();
            let _ = self.programs.try_extend_from_slice(programs);
            self.menu_dirty = true;
        }
        // This listing is what tells an install that worked, since it
        // comes before the install's own last word (`install_progress`).
        for p in done {
            if let Some(name) = PROGRAMS.get(p).map(|p| p.name) {
                self.install_done(name);
            }
        }
        self.watch_only_waiting();
    }

    fn hit(&self, x: i64, y: i64) -> Hit {
        if self.s.screen.0 == 0 {
            return Hit::Nothing;
        }
        if let Some(r) = self.bar_menu_rect()
            && r.contains(x, y)
        {
            let item = Rect { x: r.x + 4, y: r.y + 4, w: r.w - 8, h: BAR_MENU_ITEM };
            return if item.contains(x, y) { Hit::BarMenuItem } else { Hit::BarMenu };
        }
        if self.tray.balloon.is_some()
            && let Some((r, _)) = &self.card
            && r.contains(x, y)
        {
            return Hit::Balloon;
        }
        if let Some(r) = self.wifi_rect()
            && r.contains(x, y)
        {
            return Hit::WifiPanel;
        }
        if self.menu.is_some()
            && let Some(r) = self.context_rect()
            && r.contains(x, y)
        {
            let i = (y - r.y - 4).div_euclid(linux::ITEM_H);
            let count = self.context.map_or(0, |c| c.count()) as i64;
            return if (0..count).contains(&i) { Hit::ContextItem(i as usize) } else { Hit::Menu };
        }
        if self.menu.is_some() && self.menu_rect().contains(x, y) {
            let shown = self.pinned_rows() * GRID_COLUMNS;
            for (k, _) in self.listed().iter().enumerate().take(shown) {
                if self.menu_item_rect(k).contains(x, y) {
                    return Hit::MenuItem(k);
                }
            }
            if self.linux_shown() {
                if self.linux_hide_rect().contains(x, y) {
                    return Hit::LinuxHide;
                }
                if self.linux_heading_rect().contains(x, y) {
                    return Hit::LinuxHeading;
                }
                if !self.linux.prefs.collapsed {
                    for (k, d) in self.linux_tiles.iter().enumerate() {
                        if !d.installed
                            && d.suggestion.is_some()
                            && self.linux_dismiss_rect(k).contains(x, y)
                        {
                            return Hit::LinuxDismiss(k);
                        }
                        if self.linux_tile_rect(k).contains(x, y) {
                            return Hit::LinuxEntry(k);
                        }
                    }
                }
            }
            return Hit::Menu;
        }
        if self.taskbar_rect().contains(x, y) {
            if self.start_rect().contains(x, y) {
                return Hit::Start;
            }
            if self.wifi_slot().is_some_and(|r| r.contains(x, y)) {
                return Hit::WifiIcon;
            }
            if self.battery_slot().is_some_and(|r| r.contains(x, y)) {
                return Hit::BatteryIcon;
            }
            for (key, r) in self.tray_slots() {
                if r.contains(x, y) {
                    return Hit::Tray(key.0, key.1);
                }
            }
            for (id, r) in self.tasks() {
                if r.contains(x, y) {
                    return Hit::Task(id);
                }
            }
            return Hit::Taskbar;
        }
        for w in self.s.windows.iter().rev().filter(|w| w.shown()) {
            let (lx, ly) = (x - i64::from(w.x), y - i64::from(w.y));
            if !w.rect().contains(x, y) || w.coverage(lx, ly) < 128 {
                continue;
            }
            // What is not there is not there for the pointer either.
            let (b, top) = w.frame();
            let (cx, cy) = w.local(x, y);
            if w.lets_through(cx - i64::from(b), cy - i64::from(top)) {
                continue;
            }
            if w.popup || w.frameless {
                return Hit::Client(w.id);
            }
            // The frame as its program draws it (a stretched window's).
            let (lx, ly) = w.local(x, y);
            let ww = i64::from(w.lw);
            if ly < i64::from(BORDER + CAPTION) {
                let close_x = ww - CAPTION_BUTTON - 1;
                if ly >= 1 && lx >= close_x && lx < ww - 1 {
                    return Hit::Button(w.id, CaptionButton::Close);
                }
                if ly >= 1 && lx >= close_x - CAPTION_BUTTON && lx < close_x {
                    return Hit::Button(w.id, CaptionButton::Maximize);
                }
                if ly >= 1 && lx >= close_x - 2 * CAPTION_BUTTON && lx < close_x - CAPTION_BUTTON {
                    return Hit::Button(w.id, CaptionButton::Minimize);
                }
                return Hit::Caption(w.id);
            }
            let (cx, cy) = (lx - i64::from(BORDER), ly - i64::from(BORDER + CAPTION));
            let (cw, ch) = w.client_size();
            if cx >= 0 && cy >= 0 && cx < i64::from(cw) && cy < i64::from(ch) {
                return Hit::Client(w.id);
            }
            return Hit::Frame(w.id);
        }
        Hit::Nothing
    }

    // ---- The mouse -------------------------------------------------------

    /// The pointer moved by (dx, dy) (screen directions) with `buttons`
    /// held; the areas to redraw.
    pub fn pointer(&mut self, dx: i64, dy: i64, buttons: u8) -> Vec<Rect> {
        if self.s.screen.0 == 0 {
            return Vec::new();
        }
        let old_cursor = self.cursor_rect();
        self.pointer.0 = (self.pointer.0 + dx).clamp(0, self.s.screen.0 - 1);
        self.pointer.1 = (self.pointer.1 + dy).clamp(0, self.s.screen.1 - 1);
        let (x, y) = self.pointer;
        self.pointer_by_mouse = true;
        self.pointer_moved(old_cursor);
        // The consent prompt takes every click while it is up.
        if self.consent.is_some() {
            let pressed = buttons & !self.buttons;
            let released = self.buttons & !buttons;
            self.buttons = buttons;
            let r = self.consent_rect();
            let answer = self
                .consent
                .as_mut()
                .and_then(|p| p.pointer(x - r.x, y - r.y, pressed & 1 != 0, released & 1 != 0));
            if let Some(yes) = answer {
                self.answer_consent(yes);
            }
            self.refresh();
            return core::mem::take(&mut self.s.damage);
        }
        // The remote assistance's banner takes the presses on it (End
        // ends the assistance) and the release of a press on End.
        if let Some(a) = self.assist.as_mut() {
            let r = a.rect(self.s.screen.0);
            let pressed = buttons & !self.buttons;
            let released = self.buttons & !buttons;
            if (pressed & 1 != 0 && r.contains(x, y)) || (released & 1 != 0 && a.pressed) {
                self.buttons = buttons;
                if pressed != 0 {
                    self.swallowed |= pressed;
                }
                let sw = self.s.screen.0;
                if a.pointer(sw, x - r.x, y - r.y, pressed & 1 != 0, released & 1 != 0) {
                    self.end_assist("the owner ended it (End on the banner)");
                }
                self.refresh();
                return core::mem::take(&mut self.s.damage);
            }
        }
        // A press outside the windows of a popup grab's owner ends the
        // grab (the owner dismisses its popups) and goes nowhere else, as
        // a click outside the start menu closes it.
        let up = self.swallowed & !buttons;
        self.swallowed &= !up;
        self.buttons &= !up;
        let pressed = buttons & !self.buttons;
        if pressed != 0 && self.s.popup_grab.is_some() {
            let target = match self.s.captured.filter(|&c| self.s.window(c).is_some()) {
                Some(c) => Some(c),
                None => match self.hit(x, y) {
                    Hit::Client(id) => Some(id),
                    _ => None,
                },
            };
            if self.s.outside_popup_grab(target) {
                self.s.end_popup_grab(x, y);
                note_buttons(pressed, 0, x, y, format_args!("the end of a popup grab"));
                self.buttons |= pressed;
                self.swallowed |= pressed;
            }
        }
        // The capture gets every mouse message, in its client coordinates.
        if let Some(id) = self.s.captured
            && self.s.window(id).is_some()
        {
            let keys = u64::from(buttons & 1) | u64::from(buttons & 2);
            let lp = self.s.client_lparam(id, x, y);
            let pressed = buttons & !self.buttons;
            let released = self.buttons & !buttons;
            self.buttons = buttons;
            note_buttons(pressed, released, x, y, format_args!("capture {id}"));
            self.s.pointer_over(Some(id));
            if (dx, dy) != (0, 0) {
                self.s.send(id, WM_MOUSEMOVE, keys, lp);
            }
            for (bit, down, up) in
                [(1, WM_LBUTTONDOWN, WM_LBUTTONUP), (2, WM_RBUTTONDOWN, WM_RBUTTONUP)]
            {
                if pressed & bit != 0 {
                    self.s.note_button(id, down, x, y, true);
                    self.s.send(id, down, keys, lp);
                }
                if released & bit != 0 {
                    self.s.note_button(id, up, x, y, true);
                    self.s.send(id, up, keys, lp);
                }
            }
            self.refresh();
            return core::mem::take(&mut self.s.damage);
        }
        if let Some((id, gx, gy)) = self.drag {
            self.s.move_to(id, x - gx, y - gy);
        }
        self.resize_to(x, y);
        let hit = self.hit(x, y);
        self.set_hover(hit);
        let pressed = buttons & !self.buttons;
        let released = self.buttons & !buttons;
        self.buttons = buttons;
        note_buttons(pressed, released, x, y, format_args!("{hit:?}"));
        let keys = u64::from(buttons & 1) | (u64::from(buttons & 2));
        // The taskbar's context menu takes the next press: its item starts
        // Task Manager, anywhere else only closes it.
        if pressed != 0 && self.bar_menu.is_some() {
            if hit == Hit::BarMenuItem && pressed & 1 != 0 {
                self.launch = task_manager();
            }
            self.bar_menu = None;
            self.card_dirty = true;
            self.swallowed |= pressed;
            self.refresh();
            return core::mem::take(&mut self.s.damage);
        }
        if released & 2 != 0 && hit == Hit::Taskbar && self.menu.is_none() {
            self.bar_menu = Some(x);
            self.card_dirty = true;
        }
        // Moves go to the window under the pointer, or to the one a button
        // went down in while it is held (capture).
        let target = match (self.pressed, hit) {
            (Hit::Client(id), _) if buttons & 1 != 0 => Some(id),
            (_, Hit::Client(id)) => Some(id),
            _ => None,
        };
        // A window the pointer left is told so if served (the Wayland
        // server's pointer leave); a drag or resize leaves it too.
        let over = if self.drag.is_some() || self.resize.is_some() { None } else { target };
        self.s.pointer_over(over);
        if (dx, dy) != (0, 0)
            && self.drag.is_none()
            && self.resize.is_none()
            && let Some(id) = target
        {
            let lp = self.s.client_lparam(id, x, y);
            self.s.send(id, WM_MOUSEMOVE, keys, lp);
        }
        if (dx, dy) != (0, 0)
            && let Hit::Tray(h, u) = hit
        {
            self.tray.mouse_move((h, u), x, y);
        }
        if pressed & 1 != 0 {
            self.left_down(hit, x, y, keys);
        }
        if released & 1 != 0 {
            self.left_up(hit, x, y, keys);
        }
        if let Hit::Tray(h, u) = hit
            && self.menu.is_none()
        {
            if pressed & 2 != 0 {
                self.tray.button((h, u), tray::Button::Right, true, x, y);
            }
            if released & 2 != 0 {
                self.tray.button((h, u), tray::Button::Right, false, x, y);
            }
        }
        if released & 2 != 0 && self.menu.is_some() && hit.in_menu() {
            self.right_click(hit, x, y);
        }
        if pressed & 2 != 0
            && let Hit::Client(id) = hit
        {
            self.s.raise(id);
            if !self.s.window(id).is_some_and(|w| w.popup) {
                self.s.activate(Some(id));
            }
            let lp = self.s.client_lparam(id, x, y);
            self.s.note_button(id, WM_RBUTTONDOWN, x, y, false);
            self.s.send(id, WM_RBUTTONDOWN, keys, lp);
        }
        // A right click on a caption: WM_NCRBUTTONDOWN/UP (HTCAPTION, the
        // screen point) for the program's DefWindowProc, which shows the
        // window menu there (WM_CONTEXTMENU). Not for a window a kernel
        // thread serves (a Wayland client's has no window menu).
        if (pressed | released) & 2 != 0
            && let Hit::Caption(id) = hit
            && self.s.window(id).is_some_and(|w| !self.s.served(w.owner))
        {
            let pt = ((y as i16 as u16 as u64) << 16) | x as i16 as u16 as u64;
            if pressed & 2 != 0 {
                self.s.raise(id);
                self.s.activate(Some(id));
                self.s.send(id, WM_NCRBUTTONDOWN, HTCAPTION, pt);
            }
            if released & 2 != 0 {
                self.s.send(id, WM_NCRBUTTONUP, HTCAPTION, pt);
            }
        }
        if released & 2 != 0
            && let Hit::Client(id) = hit
        {
            let lp = self.s.client_lparam(id, x, y);
            self.s.note_button(id, WM_RBUTTONUP, x, y, false);
            self.s.send(id, WM_RBUTTONUP, keys, lp);
        }
        self.refresh();
        core::mem::take(&mut self.s.damage)
    }

    fn set_hover(&mut self, hit: Hit) {
        if hit == self.hover {
            return;
        }
        let old = self.hover;
        self.hover = hit;
        for h in [old, hit] {
            match h {
                Hit::Start | Hit::Task(_) | Hit::Taskbar => self.taskbar_dirty = true,
                Hit::Tray(..) | Hit::WifiIcon | Hit::BatteryIcon => {
                    self.taskbar_dirty = true;
                    self.card_dirty = true;
                }
                Hit::BarMenuItem | Hit::BarMenu => self.card_dirty = true,
                Hit::MenuItem(_)
                | Hit::Menu
                | Hit::LinuxHeading
                | Hit::LinuxHide
                | Hit::LinuxEntry(_)
                | Hit::LinuxDismiss(_)
                | Hit::ContextItem(_) => self.menu_dirty = true,
                _ => {}
            }
        }
    }

    fn left_down(&mut self, hit: Hit, x: i64, y: i64, keys: u64) {
        self.pressed = hit;
        // A click outside the open menu closes it and does nothing
        // else - except on a notification, which is drawn in front of
        // the menu and so is what the click was aimed at.
        if self.menu.is_some() && !hit.in_menu() && hit != Hit::Start {
            self.close_menu();
            if hit != Hit::Balloon && hit != Hit::WifiIcon {
                self.pressed = Hit::Nothing;
                return;
            }
        }
        // A click beside the open network flyout closes it (and does
        // nothing else); one on its icon closes it too, below.
        if self.wifi.flyout.is_some() && !matches!(hit, Hit::WifiPanel | Hit::WifiIcon) {
            self.close_wifi();
            self.pressed = Hit::Nothing;
            return;
        }
        // A click beside the open context menu closes it (and does nothing
        // else).
        if self.context.is_some() && !matches!(hit, Hit::ContextItem(_)) {
            self.context = None;
            self.menu_dirty = true;
            self.pressed = Hit::Nothing;
            return;
        }
        match hit {
            Hit::Start => {
                if self.menu.is_some() {
                    self.close_menu();
                } else {
                    self.open_menu();
                }
                self.taskbar_dirty = true;
            }
            Hit::Task(id) => {
                // A click minimizes the active window on top, else
                // activates (restores) it.
                let minimized = self.s.window(id).is_some_and(|w| w.minimized);
                let top = self.s.windows.iter().rev().find(|w| w.shown()).map(|w| w.id);
                let action = if !minimized && self.s.active == Some(id) && top == Some(id) {
                    Action::Minimize
                } else {
                    Action::Activate
                };
                let _ = self.act(id, action);
            }
            Hit::Caption(id) => {
                self.s.raise(id);
                self.s.activate(Some(id));
                if let Some(w) = self.s.window(id) {
                    self.drag = Some((id, x - i64::from(w.x), y - i64::from(w.y)));
                }
            }
            Hit::Button(id, _) | Hit::Frame(id) => {
                self.s.raise(id);
                self.s.activate(Some(id));
            }
            Hit::Client(id) => {
                self.s.raise(id);
                if !self.s.window(id).is_some_and(|w| w.popup) {
                    self.s.activate(Some(id));
                }
                let lp = self.s.client_lparam(id, x, y);
                self.s.note_button(id, WM_LBUTTONDOWN, x, y, false);
                self.s.send(id, WM_LBUTTONDOWN, keys, lp);
            }
            Hit::Menu
            | Hit::MenuItem(_)
            | Hit::LinuxHeading
            | Hit::LinuxHide
            | Hit::LinuxEntry(_)
            | Hit::LinuxDismiss(_)
            | Hit::ContextItem(_) => self.menu_dirty = true,
            Hit::Tray(h, u) => self.tray.button((h, u), tray::Button::Left, true, x, y),
            Hit::WifiIcon => {
                if self.wifi.flyout.is_some() {
                    self.close_wifi();
                } else {
                    self.open_wifi();
                }
            }
            Hit::WifiPanel => self.wifi_pointer(x, y, true, false),
            Hit::Nothing
            | Hit::Taskbar
            | Hit::Balloon
            | Hit::BarMenuItem
            | Hit::BarMenu
            | Hit::BatteryIcon => {}
        }
    }

    /// `owner`'s window `id` asks to be dragged by the pointer while the
    /// left button stays down (a program that draws its own caption:
    /// WM_NCHITTEST answered HTCAPTION). STATUS_INVALID_DEVICE_STATE when
    /// the button is up already.
    pub fn begin_drag(&mut self, id: u32, owner: u64) -> Result<(), NtStatus> {
        let (x, y) = self.pointer;
        let w = self.s.owned(id, owner).ok_or(NtStatus::INVALID_HANDLE)?;
        let (wx, wy) = (i64::from(w.x), i64::from(w.y));
        if self.buttons & 1 == 0 {
            return Err(NtStatus::INVALID_DEVICE_STATE);
        }
        self.s.raise(id);
        self.s.activate(Some(id));
        // As Windows' move loop: the drag takes the mouse capture.
        self.release_capture_for_loop(id);
        self.drag = Some((id, x - wx, y - wy));
        // (Host unit tests have no console to log to.)
        #[cfg(not(test))]
        crate::info!("desktop: dragging window {id} for its program (its own caption)");
        Ok(())
    }

    /// `owner`'s window `id` asks to be resized by the pointer from its
    /// `edges` (RESIZE_*) while the left button stays down (its
    /// WM_NCHITTEST answered a border); the program gets the rectangle
    /// (GALA_WM_PLACE) when the button goes up.
    pub fn begin_resize(&mut self, id: u32, owner: u64, edges: u32) -> Result<(), NtStatus> {
        let start = self.pointer;
        let w = self.s.owned(id, owner).ok_or(NtStatus::INVALID_HANDLE)?;
        let rect = [i64::from(w.x), i64::from(w.y), i64::from(w.w), i64::from(w.h)];
        if self.buttons & 1 == 0 {
            return Err(NtStatus::INVALID_DEVICE_STATE);
        }
        if edges == 0 || edges & !0xf != 0 {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        // Kiosk mode keeps the program's window covering the screen.
        if self.s.kiosk_held(id) {
            return Err(NtStatus::ACCESS_DENIED);
        }
        self.s.raise(id);
        self.s.activate(Some(id));
        self.release_capture_for_loop(id);
        self.resize = Some(Resize { id, edges, start, from: rect, to: rect });
        #[cfg(not(test))]
        crate::info!("desktop: resizing window {id} for its program (edges {edges:#x})");
        Ok(())
    }

    /// A drag or resize of `id` that starts takes the mouse capture from
    /// whichever window held it (otherwise every move would go to the
    /// capture and the window would not follow the pointer).
    fn release_capture_for_loop(&mut self, id: u32) {
        if let Some(c) = self.s.captured.take() {
            #[cfg(not(test))]
            crate::info!("desktop: window {c} loses the mouse capture to the move of {id}");
            #[cfg(test)]
            let _ = (c, id);
        }
    }

    /// A resize follows the pointer at (x, y).
    fn resize_to(&mut self, x: i64, y: i64) {
        let Some(Resize { id, edges, start: (sx, sy), from: [rx, ry, rw, rh], .. }) = self.resize
        else {
            return;
        };
        let (dx, dy) = (x - sx, y - sy);
        let (mut l, mut t, mut r, mut b) = (rx, ry, rx + rw, ry + rh);
        if edges & RESIZE_LEFT != 0 {
            l = (l + dx).min(r - RESIZE_MIN.0);
        }
        if edges & RESIZE_RIGHT != 0 {
            r = (r + dx).max(l + RESIZE_MIN.0);
        }
        if edges & RESIZE_TOP != 0 {
            t = (t + dy).min(b - RESIZE_MIN.1);
        }
        if edges & RESIZE_BOTTOM != 0 {
            b = (b + dy).max(t + RESIZE_MIN.1);
        }
        self.resize = Some(Resize {
            id,
            edges,
            start: (sx, sy),
            from: [rx, ry, rw, rh],
            to: [l, t, r - l, b - t],
        });
    }

    fn left_up(&mut self, hit: Hit, x: i64, y: i64, keys: u64) {
        // A resize that ends: the program places its window there.
        if let Some(Resize { id, to: [l, t, w, h], .. }) = self.resize.take() {
            self.s.send_place(id, (l as i32, t as i32, w as u32, h as u32));
        }
        let pressed = core::mem::replace(&mut self.pressed, Hit::Nothing);
        // A drag that ends tells the program where its client area went
        // (WM_MOVE: the client area's screen position).
        if let Some((id, _, _)) = self.drag.take()
            && let Some(w) = self.s.window(id)
        {
            let (cx, cy) = w.client_origin();
            let lp = u64::from(cy as i16 as u16) << 16 | u64::from(cx as i16 as u16);
            self.s.send(id, WM_MOVE, 0, lp);
        }
        match (pressed, hit) {
            // As Windows: the caption buttons are WM_SYSCOMMANDs to the
            // program (DefWindowProc closes, maximizes or restores).
            (Hit::Button(a, CaptionButton::Close), Hit::Button(b, CaptionButton::Close))
                if a == b =>
            {
                let _ = self.act(a, Action::Close);
            }
            (Hit::Button(a, CaptionButton::Maximize), Hit::Button(b, CaptionButton::Maximize))
                if a == b =>
            {
                let maximized = self.s.window(a).is_some_and(|w| w.maximized);
                let _ = self.act(a, if maximized { Action::Restore } else { Action::Maximize });
            }
            (Hit::Button(a, CaptionButton::Minimize), Hit::Button(b, CaptionButton::Minimize))
                if a == b =>
            {
                let _ = self.act(a, Action::Minimize);
            }
            (Hit::MenuItem(a), Hit::MenuItem(b)) if a == b => self.tile_click(a),
            (Hit::LinuxHeading, Hit::LinuxHeading) => {
                self.linux.prefs.collapsed = !self.linux.prefs.collapsed;
                self.prefs_changed = true;
                self.menu_dirty = true;
            }
            (Hit::LinuxHide, Hit::LinuxHide) => {
                self.linux.prefs.hidden = true;
                self.prefs_changed = true;
                self.menu_dirty = true;
            }
            (Hit::LinuxDismiss(a), Hit::LinuxDismiss(b)) if a == b => self.dismiss(a),
            (Hit::LinuxEntry(a), Hit::LinuxEntry(b)) if a == b => self.linux_click(a),
            (Hit::ContextItem(a), Hit::ContextItem(b)) if a == b => self.context_item(a),
            (Hit::Client(id), _) => {
                let lp = self.s.client_lparam(id, x, y);
                self.s.note_button(id, WM_LBUTTONUP, x, y, false);
                self.s.send(id, WM_LBUTTONUP, keys, lp);
            }
            (Hit::Tray(a, b), Hit::Tray(c, d)) if (a, b) == (c, d) => {
                self.tray.button((a, b), tray::Button::Left, false, x, y);
            }
            (Hit::Balloon, Hit::Balloon) => {
                self.tray.balloon_clicked();
                self.card_dirty = true;
            }
            (Hit::WifiPanel, _) => self.wifi_pointer(x, y, false, true),
            (h, _) if h.in_menu() => self.menu_dirty = true,
            _ => {}
        }
    }

    /// A right click (its release) at `hit`: an installed distribution's
    /// tile opens its context menu (a terminal, its applications); the
    /// menu's background, while the Linux section is hidden, one that
    /// shows it again.
    fn right_click(&mut self, hit: Hit, x: i64, y: i64) {
        let m = self.menu_rect();
        let mut items = [None; linux::MAX_APPS + 1];
        let distro = match hit {
            Hit::LinuxEntry(k) => {
                let Some(d) = self.linux_tiles.get(k).filter(|d| d.installed) else { return };
                items[0] = Some(linux::Item::Terminal);
                for (i, _) in d.apps().enumerate() {
                    items[i + 1] = Some(linux::Item::App(i));
                }
                Some(k)
            }
            Hit::Menu | Hit::MenuItem(_) if self.linux.prefs.hidden && self.search_len == 0 => {
                items[0] = Some(linux::Item::ShowSection);
                None
            }
            _ => return,
        };
        let mut c = linux::Context { distro, x: 0, y: 0, items };
        // At the pointer, kept inside the menu.
        c.x = (x - m.x).clamp(8, (m.w - linux::CONTEXT_W - 8).max(8));
        c.y = (y - m.y).clamp(8, (m.h - c.height() - 8).max(8));
        self.context = Some(c);
        self.menu_dirty = true;
    }

    /// Context menu item `i` clicked.
    fn context_item(&mut self, i: usize) {
        let Some(c) = self.context.take() else { return };
        self.menu_dirty = true;
        let Some(item) = c.items.iter().flatten().nth(i).copied() else { return };
        let distro = c.distro.and_then(|k| self.linux_tiles.get(k)).copied();
        match (item, distro) {
            (linux::Item::ShowSection, _) => {
                self.linux.prefs.hidden = false;
                self.prefs_changed = true;
            }
            (linux::Item::Terminal, Some(d)) => {
                self.linux_launch = Some(linux::Request::Terminal(d.name));
                self.close_menu();
            }
            (linux::Item::App(a), Some(d)) => {
                if let Some(app) = d.apps().nth(a) {
                    self.linux_launch = Some(linux::Request::App(d.name, *app));
                    self.close_menu();
                }
            }
            _ => {}
        }
    }

    /// Pinned tile `k` clicked: an installed program starts and the menu
    /// closes; one that is not installed asks for its package's install
    /// (`gala install <id>`, no window) and the menu stays, the tile
    /// showing where the install is; one installing does nothing more,
    /// and one whose install failed tries again.
    fn tile_click(&mut self, k: usize) {
        let Some(e) = self.listed().get(k).copied() else { return };
        if e.installed {
            self.launch = Some(e.program);
            self.close_menu();
            return;
        }
        let busy = self.installs.iter().any(|(p, s)| *p == e.program && !s.ended());
        if busy {
            return;
        }
        self.installs.retain(|(p, _)| *p != e.program);
        if self.installs.try_push((e.program, pkg::Progress::Resolving)).is_ok() {
            self.launch = Some(e.program);
        }
        self.menu_dirty = true;
    }

    /// Distribution tile `k` clicked: an installed one starts its desktop
    /// (the menu closes); a suggestion installs (the menu stays, the
    /// tile shows the progress); one installing does nothing more.
    fn linux_click(&mut self, k: usize) {
        let Some(d) = self.linux_tiles.get(k).copied() else { return };
        if d.installed {
            self.linux_launch = Some(linux::Request::Desktop(d.name));
            self.close_menu();
            return;
        }
        let busy = self.progress.iter().any(|(n, p)| *n == d.name && !p.ended());
        if busy {
            return;
        }
        let Some(s) = d.suggestion else { return };
        self.progress.retain(|(n, _)| *n != d.name);
        if self.progress.try_push((d.name, linux::Progress::Downloading(0))).is_ok() {
            self.linux_launch = Some(linux::Request::Install(d.name, s));
        }
        self.menu_dirty = true;
    }

    /// Suggestion tile `k`'s dismiss button clicked: it is not suggested
    /// again (kept in the user's choices).
    fn dismiss(&mut self, k: usize) {
        let Some(s) = self.linux_tiles.get(k).and_then(|d| d.suggestion) else { return };
        if s < 32 {
            self.linux.prefs.dismissed |= 1 << s;
        }
        self.prefs_changed = true;
        self.linux_tiles = linux::entries(&self.linux);
        self.menu_dirty = true;
    }

    /// What the Linux section lists now (read outside the lock); installs
    /// whose distribution is registered now are over. The menu's choices
    /// stay the desktop's while they wait to be saved.
    pub fn set_linux(&mut self, mut listing: linux::Listing) {
        if self.prefs_changed {
            listing.prefs = self.linux.prefs;
        }
        self.linux = listing;
        let installed = &self.linux.installed;
        // As `set_programs` does, and for the same reason: nothing is
        // allocated inside the `retain` closure.
        let listed = |n: &linux::Name| installed.iter().any(|d| d.name == *n);
        let mut done: Vec<linux::Name> = Vec::new();
        for (n, p) in self.progress.iter() {
            if listed(n) && *p != linux::Progress::Failed {
                let _ = done.try_push(*n);
            }
        }
        self.progress.retain(|(n, _)| !listed(n));
        let tiles = linux::entries(&self.linux);
        if tiles != self.linux_tiles {
            self.linux_tiles = tiles;
            self.menu_dirty = true;
        }
        // As a package's listing does, this tells an install that
        // worked (before `linux_progress`'s own last word).
        for n in done {
            self.install_done(n.as_str());
        }
        self.watch_only_waiting();
    }

    /// A notification above the notification area, on the card a
    /// program's balloon uses: `title` over `text`'s pieces, run
    /// together and wrapped. Nothing is told when the words do not fit
    /// in what can be allocated (the tile still shows where it is).
    fn announce(&mut self, title: &str, text: &[&str]) {
        fn push(out: &mut Vec<u16>, s: &str) -> bool {
            s.encode_utf16().all(|c| out.try_push(c).is_ok())
        }
        let (mut t, mut x) = (Vec::new(), Vec::new());
        if !push(&mut t, title) || !text.iter().all(|s| push(&mut x, s)) {
            return;
        }
        self.tray.announce(&t, &x);
        self.tray_changed();
    }

    /// An install that is over is told there: the tile it ran on is out
    /// of sight as soon as the menu is closed, and the notification is
    /// where Windows says the same.
    fn install_done(&mut self, name: &str) {
        self.announce(name, &["Installed. Its tile starts it now."]);
    }

    /// The same for one that failed, with what gala's exit code stands
    /// for when there is one (`pkg::install_failure`).
    fn announce_quiet(&mut self, name: &str, why: Quiet) {
        self.announce(name, &[why.told()]);
    }

    fn install_failed(&mut self, name: &str, why: Option<&str>) {
        match why {
            Some(why) => self.announce(name, &["The install failed: ", why, "."]),
            None => self.announce(name, &["The install failed."]),
        }
    }

    /// Where a tile's install is (`gala install <id>` through
    /// GalaDesktopAction): None when it is over (the program list that
    /// follows shows it installed). An install that ends, either way, is
    /// told above the notification area - once: a listing that already
    /// told it leaves nothing to tell, and a failure that repeats itself
    /// is not told again (a click that tries again and fails is).
    pub fn install_progress(&mut self, program: usize, progress: Option<pkg::Progress>) {
        let before = self.installs.iter().find(|(p, _)| *p == program).map(|&(_, s)| s);
        let failed = |s: Option<pkg::Progress>| matches!(s, Some(pkg::Progress::Failed(_)));
        self.installs.retain(|(p, _)| *p != program);
        if let Some(p) = progress {
            let _ = self.installs.try_push((program, p));
        }
        if let Some(entry) = PROGRAMS.get(program) {
            // A page's package is fetched for a click on its tile, which
            // then starts the program (`nt::action::page_package_done`);
            // a winget install's tile is clicked again.
            let page = matches!(entry.package, Some(Package::Page(_)));
            match progress {
                None if before.is_some() && !failed(before) => {
                    let done = if page {
                        "Installed. It starts now."
                    } else {
                        "Installed. Its tile starts it now."
                    };
                    self.announce(entry.name, &[done]);
                }
                Some(pkg::Progress::Failed(code)) if !failed(before) => {
                    let why =
                        if page { pkg::page_failure(code) } else { pkg::install_failure(code) };
                    self.install_failed(entry.name, why);
                }
                _ => {}
            }
        }
        self.watch_only_waiting();
        self.menu_dirty = true;
        self.refresh();
    }

    /// What became of the `gala install` a tile asked for, as
    /// `nt::action::start_from_menu` reports it: the pid to wait for a
    /// word from, or None when it never started. False when the pid is
    /// not watched (MAX_INSTALLERS, or no memory for it): the caller
    /// logs that, since a method may not.
    pub fn install_started(&mut self, program: usize, pid: Option<u64>) -> bool {
        self.installer_started(Installing::Package(program), pid)
    }

    /// The same for a distribution's `gala linux-install`.
    pub fn linux_install_started(&mut self, name: linux::Name, pid: Option<u64>) -> bool {
        self.installer_started(Installing::Linux(name), pid)
    }

    fn installer_started(&mut self, who: Installing, pid: Option<u64>) -> bool {
        self.installers.retain(|(w, _)| *w != who);
        let Some(pid) = pid else {
            self.install_quiet(who, Quiet::NeverStarted);
            return true;
        };
        self.installers.len() < MAX_INSTALLERS && self.installers.try_push((who, pid)).is_ok()
    }

    /// Those processes have ended (`process_ended`, for every process):
    /// an install waiting for a word from one of them will get none.
    pub fn installers_gone(&mut self, gone: &[u64]) {
        self.watch_only_waiting();
        // `install_quiet` takes the entry out, so this ends.
        while let Some(who) =
            self.installers.iter().find(|(_, pid)| gone.contains(pid)).map(|&(w, _)| w)
        {
            self.install_quiet(who, Quiet::Gone);
        }
    }

    /// A tile's install has no word left to come: its bar stays where
    /// it got to, in grey under a question mark, a click tries again,
    /// and it is told above the notification area as any end is. The
    /// tile of an install that already ended is left as it is.
    fn install_quiet(&mut self, who: Installing, why: Quiet) {
        self.installers.retain(|(w, _)| *w != who);
        let at = match who {
            Installing::Package(p) => {
                let at = self.installs.iter().find(|(q, _)| *q == p).map(|&(_, s)| s);
                let Some(at) = at.filter(|s| !s.ended()).map(pkg::Progress::percent) else {
                    return;
                };
                self.installs.retain(|(q, _)| *q != p);
                let _ = self.installs.try_push((p, pkg::Progress::Lost(at)));
                at
            }
            Installing::Linux(n) => {
                let at = self.progress.iter().find(|(m, _)| *m == n).map(|&(_, p)| p);
                let Some(at) = at.filter(|p| !p.ended()).map(linux::Progress::percent) else {
                    return;
                };
                self.progress.retain(|(m, _)| *m != n);
                let _ = self.progress.try_push((n, linux::Progress::Lost(at)));
                at
            }
        };
        if self.quieted.len() < MAX_INSTALLERS {
            let _ = self.quieted.try_push(Quieted { who, at, why });
        }
        self.announce_quiet(who.name(), why);
        self.menu_dirty = true;
        self.refresh();
    }

    /// The next install that went quiet and has not been told in the
    /// log yet (`Quieted`): the free functions drain this, since they
    /// may log and a method may not.
    fn take_quiet(&mut self) -> Option<Quieted> {
        (!self.quieted.is_empty()).then(|| self.quieted.remove(0))
    }

    /// The watch holds the installs that are still waiting for a word
    /// and no others: a pid kept past its install would turn a tile
    /// grey for a stranger's process ending.
    fn watch_only_waiting(&mut self) {
        let (installs, progress) = (&self.installs, &self.progress);
        self.installers.retain(|(w, _)| match w {
            Installing::Package(p) => installs.iter().any(|(q, s)| q == p && !s.ended()),
            Installing::Linux(n) => progress.iter().any(|(m, p)| m == n && !p.ended()),
        });
    }

    /// An install's progress (`gala linux-install` through
    /// GalaDesktopAction): None when it is over (the listing that follows
    /// shows the distribution installed).
    pub fn linux_progress(&mut self, name: linux::Name, progress: Option<linux::Progress>) {
        let before = self.progress.iter().find(|(n, _)| *n == name).map(|&(_, p)| p);
        self.progress.retain(|(n, _)| *n != name);
        if let Some(p) = progress {
            let _ = self.progress.try_push((name, p));
        }
        // Told as a package's install is, without a reason: `wsl
        // --import` says why in the log, not in a code.
        match progress {
            None if before.is_some_and(|p| p != linux::Progress::Failed) => {
                self.install_done(name.as_str());
            }
            Some(linux::Progress::Failed) if before != Some(linux::Progress::Failed) => {
                self.install_failed(name.as_str(), None);
            }
            _ => {}
        }
        self.watch_only_waiting();
        self.menu_dirty = true;
        self.refresh();
    }

    /// The user's choices once they changed (to be saved in the
    /// registry, outside the lock).
    pub fn take_prefs(&mut self) -> Option<linux::Prefs> {
        core::mem::take(&mut self.prefs_changed).then_some(self.linux.prefs)
    }

    /// The Linux section's tiles (host tests, the state dump).
    pub fn linux_tiles(&self) -> &[linux::Distro] {
        &self.linux_tiles
    }

    fn close_menu(&mut self) {
        self.search_len = 0;
        self.context = None;
        if self.menu.take().is_some() {
            let b = self.menu_bounds();
            self.s.add_damage(b);
            self.taskbar_dirty = true;
        }
    }

    /// What the start menu asked to start, once (a program becomes the
    /// most recent).
    pub fn take_launch(&mut self) -> Option<Launch> {
        if let Some(r) = self.wifi.launch.take() {
            return Some(Launch::Wifi(r));
        }
        if let Some(r) = self.linux_launch.take() {
            return Some(Launch::Linux(r));
        }
        let i = self.launch.take()?;
        if let Some(at) = self.recent.iter().position(|&r| r == i) {
            self.recent.copy_within(0..at, 1);
        } else {
            self.recent.copy_within(0..3, 1);
        }
        self.recent[0] = i;
        PROGRAMS.get(i).map(Launch::Program)
    }

    fn open_menu(&mut self) {
        self.close_wifi();
        self.search_len = 0;
        self.context = None;
        self.menu_dirty = true;
        self.menu = Canvas::new(1, 1, 0); // rendered by refresh
        let b = self.menu_bounds();
        self.s.add_damage(b);
        self.taskbar_dirty = true;
    }

    /// The tiles the menu shows: those matching what was typed
    /// (case-insensitively), at most MAX_TILES.
    fn listed(&self) -> Vec<Entry> {
        let q = &self.search[..self.search_len];
        let mut out = Vec::new();
        for &p in self.programs.iter().take(MAX_TILES) {
            let Some(prog) = PROGRAMS.get(p.program) else { continue };
            let name = prog.name.as_bytes();
            let matches = q.is_empty()
                || name
                    .windows(q.len())
                    .any(|w| w.iter().zip(q).all(|(a, b)| a.eq_ignore_ascii_case(b)));
            if matches {
                let _ = out.try_push(p);
            }
        }
        out
    }

    /// The clock shows `minute` (minutes since 1601, UTC).
    pub fn set_minute(&mut self, minute: u64) {
        if minute != self.minute {
            self.minute = minute;
            self.taskbar_dirty = true;
            self.refresh();
        }
    }

    // ---- Drawing -------------------------------------------------------

    /// Brings the captions, the taskbar and the menu up to date with the
    /// state, collecting damage.
    fn refresh(&mut self) {
        if self.bare.is_some() {
            // Nothing will ever draw it.
            return;
        }
        if self.s.screen.0 == 0 {
            // Windows alone (host tests): captions only.
            let active = self.s.active;
            for w in self.s.windows.iter_mut().filter(|w| !w.popup) {
                w.render_caption(active == Some(w.id), None);
            }
            return;
        }
        let active = self.s.active;
        let hover = self.hover;
        let mut changed = Vec::new();
        for w in self.s.windows.iter_mut() {
            let button = match hover {
                Hit::Button(id, b) if id == w.id => Some(b),
                _ => None,
            };
            if w.popup {
                continue;
            }
            let before = w.chrome.caption_state;
            w.render_caption(active == Some(w.id), button);
            if before != w.chrome.caption_state && w.shown() {
                let _ = changed.try_push(w.caption_rect());
            }
        }
        for r in changed {
            self.s.add_damage(r);
        }
        // The taskbar's own changes (hover, the menu, the clock) and the
        // window state's (what it lists).
        if self.taskbar_dirty || self.s.listing_changed || self.taskbar.is_none() {
            self.taskbar = self.render_taskbar();
            self.taskbar_dirty = false;
            self.s.listing_changed = false;
            let r = self.taskbar_rect();
            self.s.add_damage(r);
        }
        let sw = self.s.screen.0;
        if let Some(a) = self.assist.as_mut()
            && a.dirty
        {
            a.dirty = false;
            a.canvas = a.render(sw);
            let r = a.rect(sw);
            self.s.add_damage(r);
        }
        if self.card_dirty {
            self.card_dirty = false;
            if let Some((r, _)) = self.card.take() {
                self.s.add_damage(shadow_bounds(r));
            }
            self.card = self.render_card();
            if let Some((r, _)) = &self.card {
                let b = shadow_bounds(*r);
                self.s.add_damage(b);
            }
        }
        if self.menu.is_some() && self.menu_dirty {
            let before = self.menu.take();
            self.menu = self.render_menu();
            self.menu_dirty = false;
            // What changed in it: a tile lit under the pointer is not
            // the whole menu.
            let r = self.menu_rect();
            let part = match (&self.menu, &before) {
                (Some(now), Some(before)) => now.changed(before),
                _ => Some((0, 0, r.w, r.h)),
            };
            if let Some((x, y, w, h)) = part {
                self.s.add_damage(Rect { x: r.x + x, y: r.y + y, w, h });
            }
        }
        let flyout = self.wifi_rect();
        if let (Some(r), Some(state)) = (flyout, self.wifi.shown().copied())
            && let Some(f) = &mut self.wifi.flyout
            && (f.dirty || self.wifi.drawn != Some(r))
        {
            f.canvas = f.render(&state);
            f.dirty = false;
            if let Some(was) = self.wifi.drawn.replace(r) {
                self.s.add_damage(shadow_bounds(was));
            }
            self.s.add_damage(shadow_bounds(r));
        }
        let r = self.consent_rect();
        if let Some(p) = &mut self.consent
            && p.dirty
        {
            p.canvas = p.render();
            p.dirty = false;
            self.s.add_damage(shadow_bounds(r));
        }
    }

    // ---- The network icon and flyout (`wifi`) ---------------------------

    /// Opens the network flyout (closing the start menu and the
    /// taskbar's menu) and asks for a scan, as Windows does.
    fn open_wifi(&mut self) {
        let Some(state) = self.wifi.shown().copied() else { return };
        self.close_menu();
        self.bar_menu = None;
        self.wifi.flyout = Some(wifi::Flyout::new(&state));
        self.wifi.launch = Some(wifi::Request { op: wifi::Op::Scan, ssid: wifi::Ssid::EMPTY });
        self.wifi.note(wifi::Logged::Opened(state.count));
        self.taskbar_dirty = true;
        self.card_dirty = true;
    }

    /// Closes it (a password being typed is wiped with it).
    fn close_wifi(&mut self) {
        if self.wifi.flyout.take().is_some() {
            if let Some(r) = self.wifi.drawn.take() {
                self.s.add_damage(shadow_bounds(r));
            }
            self.wifi.note(wifi::Logged::Closed);
            self.taskbar_dirty = true;
        }
    }

    fn wifi_key(&mut self, vk: u8, down: bool) {
        let Some(state) = self.wifi.shown().copied() else { return };
        let shift = self.shift;
        let act = self.wifi.flyout.as_mut().and_then(|f| f.key(&state, vk, down, shift));
        if let Some(act) = act {
            self.wifi_act(act);
        }
    }

    fn wifi_pointer(&mut self, x: i64, y: i64, pressed: bool, released: bool) {
        let (Some(r), Some(state)) = (self.wifi_rect(), self.wifi.shown().copied()) else {
            return;
        };
        let act = self
            .wifi
            .flyout
            .as_mut()
            .and_then(|f| f.pointer(&state, x - r.x, y - r.y, pressed, released));
        if let Some(act) = act {
            self.wifi_act(act);
        }
    }

    /// Does what the flyout asked: a `gala wifi` command to run (the
    /// free functions start it), its word on the status line until the
    /// agent's.
    fn wifi_act(&mut self, act: wifi::Act) {
        use wifi::{Act, Op, Request};
        let (request, word) = match act {
            Act::Close => {
                self.close_wifi();
                return;
            }
            Act::Refused(why) => {
                if let Some(f) = &mut self.wifi.flyout {
                    f.local = Some(why);
                    f.dirty = true;
                }
                self.wifi.note(wifi::Logged::Refused(why));
                return;
            }
            Act::Connect { ssid, password: true } => {
                let Some(f) = &mut self.wifi.flyout else { return };
                // The one waiting before (its process never asked) goes.
                self.wifi.secret = Some(wifi::Secret::take_from(f, ssid));
                (Request { op: Op::ConnectWithPassword, ssid }, "Connecting...")
            }
            Act::Connect { ssid, password: false } => {
                (Request { op: Op::Connect, ssid }, "Connecting...")
            }
            Act::Disconnect { ssid } => (Request { op: Op::Disconnect, ssid }, "Disconnecting..."),
            Act::Forget { ssid } => (Request { op: Op::Forget, ssid }, "Forgetting..."),
        };
        self.wifi.launch = Some(request);
        self.wifi.note(wifi::Logged::Asked(request));
        if let Some(f) = &mut self.wifi.flyout {
            f.local = Some(word);
            f.dirty = true;
        }
    }

    /// What the agent says now: the icon, the tip and the open flyout
    /// follow it (no adapter: neither icon nor flyout).
    /// The agent's state shown; true when the flyout's password box took
    /// the focus back after a failed attempt (`Flyout::follow`).
    fn set_wifi_state(&mut self, state: wifi::State) -> bool {
        self.wifi.state = Some(state);
        let mut refocused = false;
        if !state.present {
            self.close_wifi();
        } else if let Some(f) = &mut self.wifi.flyout {
            refocused = f.follow(&state);
        }
        self.taskbar_dirty = true;
        self.card_dirty = true;
        self.refresh();
        refocused
    }

    /// The agent went: no icon until another says there is an adapter.
    fn wifi_agent_gone(&mut self) {
        self.close_wifi();
        self.wifi.agent = None;
        self.wifi.state = None;
        self.taskbar_dirty = true;
        self.card_dirty = true;
        self.refresh();
    }

    // ---- UAC's consent prompt (`consent`, `nt::elevate`) ---------------

    /// Where the consent prompt is: the middle of the screen.
    fn consent_rect(&self) -> Rect {
        consent::rect(self.s.screen.0, self.s.screen.1)
    }

    /// The whole screen, which the prompt's dimming covers.
    fn screen_rect(&self) -> Rect {
        Rect { x: 0, y: 0, w: self.s.screen.0, h: self.s.screen.1 }
    }

    /// Shows the consent prompt for request `id`, the program at `path`
    /// (the start menu, the taskbar's menu and a drag end: nothing but
    /// the prompt takes input now).
    pub fn open_consent(&mut self, id: u64, path: &str) {
        self.close_menu();
        self.bar_menu = None;
        self.card_dirty = true;
        self.drag = None;
        self.consent = Some(consent::Prompt::new(id, path));
        let r = self.screen_rect();
        self.s.add_damage(r);
        self.refresh();
    }

    /// Request `id`'s prompt goes, unanswered (its asker went away).
    pub fn close_consent(&mut self, id: u64) -> bool {
        if self.consent.as_ref().is_none_or(|p| p.id != id) {
            return false;
        }
        self.consent = None;
        let r = self.screen_rect();
        self.s.add_damage(r);
        true
    }

    /// Whether a consent prompt is up, and for which request.
    pub fn consent_shown(&self) -> Option<u64> {
        self.consent.as_ref().map(|p| p.id)
    }

    /// The prompt was answered: it goes, the answer kept for
    /// `take_consent_answer`.
    fn answer_consent(&mut self, yes: bool) {
        if let Some(p) = self.consent.take() {
            self.consent_answer = Some((p.id, yes));
            let r = self.screen_rect();
            self.s.add_damage(r);
        }
    }

    /// The answer the prompt gave since last asked: (request id, yes).
    pub fn take_consent_answer(&mut self) -> Option<(u64, bool)> {
        self.consent_answer.take()
    }

    /// The remote assistance ends (`why`): the banner goes; the frame is
    /// kept in `assist_ended` for `take_assist_ended` to free and log
    /// outside the lock.
    fn end_assist(&mut self, why: &'static str) {
        if let Some(a) = self.assist.take() {
            let r = a.rect(self.s.screen.0);
            self.s.add_damage(r);
            self.assist_ended = Some((a, why));
            // The frame's reader hears of it: its next read is refused
            // (the assistance ended), which is how it learns to end the
            // connection.
            if let Some(e) = &self.damage_listener {
                super::wait::set_signal(e, 1);
            }
        }
    }

    /// Remote assistance `a` begins (`start_assist`): the desktop the
    /// console shows, at the screen's size (its frame's), drawn whole on
    /// it, the banner included. Err with the status and, when someone is
    /// helping already, that helper's name (`a` goes).
    fn begin_assist(&mut self, a: assist::Assist) -> Result<(), (NtStatus, Option<assist::Name>)> {
        let (w, h) = a.frame.size();
        if self.presenter.kind() != Kind::Console || (i64::from(w), i64::from(h)) != self.s.screen {
            // The console moved, or the screen changed, meanwhile.
            return Err((NtStatus::INVALID_DEVICE_STATE, None));
        }
        if let Some(other) = &self.assist {
            return Err((NtStatus::DEVICE_BUSY, Some(other.name())));
        }
        self.assist = Some(a);
        self.refresh();
        // Whole: the helper's first frame is the screen.
        self.s.damage.clear();
        let whole = self.screen_rect();
        redraw(self, whole);
        Ok(())
    }

    /// An assistance that ended, and why.
    fn take_assist_ended(&mut self) -> Option<(assist::Assist, &'static str)> {
        self.assist_ended.take()
    }

    /// The taskbar: translucent light with a line on top; the start
    /// button (the camel) and the windows' buttons centred, each an icon
    /// with Windows' indicator under it (the active window: a long accent
    /// pill on a lit button; the others: a short grey one); the clock and
    /// date at the right.
    fn render_taskbar(&self) -> Option<Canvas> {
        let (w, h) = (self.s.screen.0, i64::from(TASKBAR));
        let mut c = Canvas::new(w, h, 0)?;
        for y in 0..h {
            let (row, a) =
                if y == 0 { (TASKBAR_LINE, 255) } else { (TASKBAR_COLOR, TASKBAR_ALPHA) };
            for x in 0..w {
                c.put(x, y, row, a);
            }
        }
        let top = self.s.screen.1 - h;
        let s = self.start_rect();
        let glow = if self.menu.is_some() {
            170
        } else if self.hover == Hit::Start {
            130
        } else {
            0
        };
        if glow > 0 {
            c.round_rect(s.x, s.y - top, s.w, s.h, 4, 0x00ff_ffff, 0x00ff_ffff, glow);
        }
        c.mask(
            s.x + (s.w - 24) / 2,
            s.y - top + 8,
            paint::FORTRESS24,
            24,
            LOGO_TOP,
            LOGO_BOTTOM,
            255,
        );
        for (id, r) in self.tasks() {
            let Some(win) = self.s.window(id) else { continue };
            let (x, y) = (r.x, r.y - top);
            let active = self.s.active == Some(id) && win.shown();
            let alpha = if active {
                190
            } else if self.hover == Hit::Task(id) {
                130
            } else {
                0
            };
            if alpha > 0 {
                c.round_rect(x, y, r.w, r.h, 4, 0x00ff_ffff, 0x00ff_ffff, alpha);
            }
            // The window's icon, or a tile with its initial.
            if win.icon.len() == ICON * ICON {
                let (ix, iy) = (x + 10, y + 8);
                for (k, &p) in win.icon.iter().enumerate() {
                    let (px, py) = ((k % ICON) as i64, (k / ICON) as i64);
                    c.put(ix + px, iy + py, p, p >> 24);
                }
                if active {
                    c.round_rect(x + r.w / 2 - 8, y + 36, 16, 3, 1, ACCENT, ACCENT, 255);
                } else if !win.minimized {
                    c.round_rect(
                        x + r.w / 2 - 3,
                        y + 36,
                        6,
                        3,
                        1,
                        0x00_8a_8a_8a,
                        0x00_8a_8a_8a,
                        255,
                    );
                }
                continue;
            }
            let (initial, from) = tile_initial(&win.title, &win.program);
            let (c0, c1) = tile_colors(from);
            c.round_rect(x + 10, y + 8, 24, 24, 5, c0, c1, 255);
            let iw = Font::Ui12Semibold.measure(core::iter::once(initial));
            c.text(
                x + 22 - iw / 2,
                y + 12,
                core::iter::once(initial),
                0x00ff_ffff,
                Font::Ui12Semibold,
                x + 34,
            );
            if active {
                c.round_rect(x + r.w / 2 - 8, y + 36, 16, 3, 1, ACCENT, ACCENT, 255);
            } else if !win.minimized {
                c.round_rect(x + r.w / 2 - 3, y + 36, 6, 3, 1, 0x00_8a_8a_8a, 0x00_8a_8a_8a, 255);
            }
        }
        // The notification area: each shown icon in its slot, lit under
        // the pointer or with the focus (NIM_SETFOCUS).
        for ((hwnd, uid), r) in self.tray_slots() {
            let Some(icon) = self.tray.icons.iter().find(|i| (i.hwnd, i.uid) == (hwnd, uid)) else {
                continue;
            };
            let (x, y) = (r.x, r.y - top);
            let lit = if self.hover == Hit::Tray(hwnd, uid) {
                130
            } else if self.tray.focus == Some((hwnd, uid)) {
                90
            } else {
                0
            };
            if lit > 0 {
                c.round_rect(x + 2, y + 4, r.w - 4, r.h - 8, 4, 0x00ff_ffff, 0x00ff_ffff, lit);
            }
            if icon.icon.len() == tray::ICON * tray::ICON {
                let side = tray::ICON as i64;
                let (ix, iy) = (x + (r.w - side) / 2, y + (r.h - side) / 2);
                for (k, &p) in icon.icon.iter().enumerate() {
                    let (px, py) = ((k % tray::ICON) as i64, (k / tray::ICON) as i64);
                    c.put(ix + px, iy + py, p, p >> 24);
                }
            }
        }
        // The network icon: its bars, lit under the pointer or while its
        // flyout is open.
        if let (Some(r), Some(state)) = (self.wifi_slot(), self.wifi.shown()) {
            let (x, y) = (r.x, r.y - top);
            let lit = if self.wifi.flyout.is_some() {
                170
            } else if self.hover == Hit::WifiIcon {
                130
            } else {
                0
            };
            if lit > 0 {
                c.round_rect(x + 2, y + 4, r.w - 4, r.h - 8, 4, 0x00ff_ffff, 0x00ff_ffff, lit);
            }
            let side = tray::ICON as i64;
            let (ix, iy) = (x + (r.w - side) / 2, y + (r.h - side) / 2);
            wifi::bars_icon(&mut c, ix, iy, state.bars, state.is_connected());
        }
        // The battery icon, lit under the pointer.
        if let (Some(r), Some(shown)) = (self.battery_slot(), self.battery) {
            let (x, y) = (r.x, r.y - top);
            if self.hover == Hit::BatteryIcon {
                c.round_rect(x + 2, y + 4, r.w - 4, r.h - 8, 4, 0x00ff_ffff, 0x00ff_ffff, 130);
            }
            let side = tray::ICON as i64;
            battery::icon(&mut c, x + (r.w - side) / 2, y + (r.h - side) / 2, &shown);
        }
        // The clock: the time over the date, right-aligned.
        let (time, tn, date, dn) = clock(self.minute);
        let tw = Font::Ui12.measure(time[..tn].iter().map(|&b| b as char));
        let dw = Font::Ui12.measure(date[..dn].iter().map(|&b| b as char));
        let right = w - 14;
        c.text(right - tw, 7, time[..tn].iter().map(|&b| b as char), TEXT, Font::Ui12, w);
        c.text(right - dw, 25, date[..dn].iter().map(|&b| b as char), TEXT, Font::Ui12, w);
        Some(c)
    }

    /// The card above the notification area: the balloon (its title over
    /// its text, wrapped, on a light card), else the tip of the icon
    /// under the pointer (one line; a version 4 icon shows its tip only
    /// with NIF_SHOWTIP, as Windows' shell). None: no card.
    fn render_card(&self) -> Option<(Rect, Canvas)> {
        if self.s.screen.0 == 0 {
            return None;
        }
        if let Some(r) = self.bar_menu_rect() {
            let mut c = Canvas::new(r.w, r.h, 0)?;
            c.round_rect(0, 0, r.w, r.h, 8, MENU_COLOR, MENU_COLOR, 255);
            c.round_outline(0, 0, r.w, r.h, 8, MENU_BORDER, 255);
            if self.hover == Hit::BarMenuItem {
                c.round_rect(4, 4, r.w - 8, BAR_MENU_ITEM, 4, 0x00_e0_e3_e8, 0x00_e0_e3_e8, 255);
            }
            c.text(16, 4 + 10, "Task Manager".chars(), TEXT, Font::Ui12, r.w - 16);
            return Some((r, c));
        }
        if let Some(b) = &self.tray.balloon {
            let lines = wrap(&b.text, Font::Ui12, BALLOON_W - 32, 4);
            let title_h = if b.title.is_empty() { 0 } else { 26 };
            let h = 16 + title_h + lines.len() as i64 * 18 + 14;
            let r = self.card_rect(BALLOON_W, h, None);
            let mut c = Canvas::new(r.w, r.h, 0)?;
            c.round_rect(0, 0, r.w, r.h, 8, MENU_COLOR, MENU_COLOR, 255);
            c.round_outline(0, 0, r.w, r.h, 8, MENU_BORDER, 255);
            let mut y = 16;
            if !b.title.is_empty() {
                c.text(16, y, utf16(&b.title), TEXT, Font::Ui14Semibold, r.w - 16);
                y += title_h;
            }
            for (from, to) in lines {
                c.text(16, y, utf16(&b.text[from..to]), TEXT_DIM, Font::Ui12, r.w - 16);
                y += 18;
            }
            return Some((r, c));
        }
        if self.hover == Hit::BatteryIcon {
            let shown = self.battery?;
            let slot = self.battery_slot()?;
            let mut tip = [0u8; 96];
            let n = battery::tip(&shown, &mut tip);
            let text = core::str::from_utf8(&tip[..n]).unwrap_or("Battery");
            let tw = Font::Ui12.measure(text.chars()).min(420);
            let r = self.card_rect(tw + 18, 30, Some(slot));
            let mut c = Canvas::new(r.w, r.h, 0)?;
            c.round_rect(0, 0, r.w, r.h, 4, MENU_COLOR, MENU_COLOR, 255);
            c.round_outline(0, 0, r.w, r.h, 4, MENU_BORDER, 255);
            c.text(9, 8, text.chars(), TEXT, Font::Ui12, r.w - 9);
            return Some((r, c));
        }
        if self.hover == Hit::WifiIcon && self.wifi.flyout.is_none() {
            let state = self.wifi.shown()?;
            let slot = self.wifi_slot()?;
            let mut tip = [0u8; 96];
            let n = wifi_tip(state, &mut tip);
            let text = core::str::from_utf8(&tip[..n]).unwrap_or("Wi-Fi");
            let tw = Font::Ui12.measure(text.chars()).min(420);
            let r = self.card_rect(tw + 18, 30, Some(slot));
            let mut c = Canvas::new(r.w, r.h, 0)?;
            c.round_rect(0, 0, r.w, r.h, 4, MENU_COLOR, MENU_COLOR, 255);
            c.round_outline(0, 0, r.w, r.h, 4, MENU_BORDER, 255);
            c.text(9, 8, text.chars(), TEXT, Font::Ui12, r.w - 9);
            return Some((r, c));
        }
        let Hit::Tray(hwnd, uid) = self.hover else { return None };
        let icon = self.tray.icons.iter().find(|i| (i.hwnd, i.uid) == (hwnd, uid))?;
        if icon.tip.is_empty() || (icon.version >= tray::VERSION_4 && !icon.show_tip) {
            return None;
        }
        let slot = self.tray_slots().into_iter().find(|(k, _)| *k == (hwnd, uid))?.1;
        let tw = Font::Ui12.measure(utf16(&icon.tip)).min(420);
        let r = self.card_rect(tw + 18, 30, Some(slot));
        let mut c = Canvas::new(r.w, r.h, 0)?;
        c.round_rect(0, 0, r.w, r.h, 4, MENU_COLOR, MENU_COLOR, 255);
        c.round_outline(0, 0, r.w, r.h, 4, MENU_BORDER, 255);
        c.text(9, 8, utf16(&icon.tip), TEXT, Font::Ui12, r.w - 9);
        Some((r, c))
    }

    /// The start menu, after Windows 11's: a search box at the top, the
    /// pinned programs in a grid, the recently started ones, the user at
    /// the bottom.
    fn render_menu(&self) -> Option<Canvas> {
        let m = self.menu_rect();
        let (w, h) = (m.w, m.h);
        let mut c = Canvas::new(w, h, 0)?;
        c.round_rect(0, 0, w, h, 8, MENU_COLOR, MENU_COLOR, 255);
        // The foot: a little darker, under a line.
        let foot = h - 64;
        for y in foot..h - 1 {
            for x in 1..w - 1 {
                if crate::nt::desktop::paint::round_coverage(x, y, w, h, 8) == 255 {
                    c.put(x, y, 0x00_e7_ea_ef, 255);
                }
            }
        }
        for x in 0..w {
            c.put(x, foot, MENU_BORDER, 255);
        }
        c.round_outline(0, 0, w, h, 8, MENU_BORDER, 255);
        // The search box.
        c.round_rect(32, 24, w - 64, 36, 18, 0x00ff_ffff, 0x00ff_ffff, 255);
        c.round_outline(32, 24, w - 64, 36, 18, 0x00_d9_dd_e3, 255);
        // A magnifier: a ring and a handle.
        for a in 0..64 {
            let (dx, dy) = (ring(a, 6), ring(a + 16, 6));
            c.put(54 + dx, 40 + dy, TEXT_DIM, 200);
        }
        for t in 0..5 {
            c.put(59 + t, 45 + t, TEXT_DIM, 230);
        }
        if self.search_len == 0 {
            c.text(72, 34, "Type to search programs".chars(), TEXT_DIM, Font::Ui12, w - 48);
        } else {
            let end = c.text(
                72,
                34,
                self.search[..self.search_len].iter().map(|&b| b as char),
                TEXT,
                Font::Ui12,
                w - 48,
            );
            for y in 33..49 {
                c.put(end + 1, y, TEXT, 255);
            }
        }
        // Pinned programs.
        c.text(52, 84, "Pinned".chars(), TEXT, Font::Ui14Semibold, w);
        let listed = self.listed();
        let shown = self.pinned_rows() * GRID_COLUMNS;
        for (k, &e) in listed.iter().enumerate().take(shown) {
            let Some(program) = PROGRAMS.get(e.program) else { continue };
            let r = self.menu_item_rect(k).offset(-m.x, -m.y);
            if r.y + r.h > foot - 120 {
                break;
            }
            let lit = match (self.hover, self.pressed) {
                (Hit::MenuItem(a), Hit::MenuItem(b)) if a == k && b == k => 210,
                (Hit::MenuItem(a), _) if a == k => 170,
                _ => 0,
            };
            if lit > 0 {
                c.round_rect(r.x, r.y, r.w, r.h, 4, 0x00ff_ffff, 0x00ff_ffff, lit);
            }
            // Not installed yet: the icon dimmed, with a download badge.
            // An install gone quiet: grey, with a question mark.
            let installing = self.installs.iter().find(|(p, _)| *p == e.program).map(|&(_, s)| s);
            let quiet = matches!(installing, Some(pkg::Progress::Lost(_)));
            let alpha = if e.installed { 255 } else { 120 };
            let (ix, iy) = (r.x + (r.w - 32) / 2, r.y + 10);
            let (top, bottom) = if quiet {
                (QUIET_TOP, QUIET_BOTTOM)
            } else {
                (program.colors.0, program.colors.1)
            };
            c.round_rect(ix, iy, 32, 32, 6, top, bottom, alpha);
            let letter = program.name.chars().find(|c| c.is_alphanumeric()).unwrap_or('?');
            let lw = Font::Ui14Semibold.measure(core::iter::once(letter));
            c.text(
                ix + 16 - lw / 2,
                iy + 7,
                core::iter::once(letter),
                0x00ff_ffff,
                Font::Ui14Semibold,
                ix + 32,
            );
            if !e.installed && installing.is_none() {
                download_badge(&mut c, ix + 20, iy + 20);
            }
            if quiet {
                question_badge(&mut c, ix + 20, iy + 20);
            }
            tile_name(&mut c, r, program.name, if installing.is_some() { 1 } else { 2 });
            if let Some(s) = installing {
                progress_bar(&mut c, r, s.percent(), bar_color(s));
            }
        }
        if listed.is_empty() {
            let text =
                if self.search_len == 0 { "No programs installed" } else { "No programs match" };
            c.text(52, GRID_Y + 10, text.chars(), TEXT_DIM, Font::Ui12, w - 32);
        }
        if self.linux_shown() {
            self.render_linux(&mut c);
        }
        // Recently started programs.
        let rec_y = foot - 112;
        c.text(52, rec_y, "Recommended".chars(), TEXT, Font::Ui14Semibold, w);
        let mut y = rec_y + 32;
        let mut any = false;
        for &p in self.recent.iter().filter(|&&p| p != usize::MAX).take(2) {
            let Some(program) = PROGRAMS.get(p) else { continue };
            any = true;
            c.round_rect(52, y, 32, 32, 6, program.colors.0, program.colors.1, 255);
            c.text(96, y, program.name.chars(), TEXT, Font::Ui12, w - 40);
            c.text(96, y + 16, "Recently started".chars(), TEXT_DIM, Font::Ui12, w - 40);
            y += 40;
        }
        if !any {
            c.text(
                52,
                y,
                "Programs you start will show up here.".chars(),
                TEXT_DIM,
                Font::Ui12,
                w - 40,
            );
        }
        // The user.
        c.round_rect(52, foot + 16, 32, 32, 16, LOGO_TOP, LOGO_BOTTOM, 255);
        c.mask(56, foot + 20, paint::FORTRESS24, 24, 0x00ff_ffff, 0x00ff_ffff, 255);
        c.text(96, foot + 24, "gala".chars(), TEXT, Font::Ui12, w - 40);
        self.render_context(&mut c);
        Some(c)
    }

    /// How lit a part of the menu is under the pointer (pressed: more).
    fn lit(&self, part: Hit) -> u32 {
        match (self.hover, self.pressed) {
            (a, b) if a == part && b == part => 210,
            (a, _) if a == part => 170,
            _ => 0,
        }
    }

    /// The "Linux distributions" section: its heading (a chevron down
    /// when expanded, right when collapsed; "Hide" at the right), then
    /// its tiles: dimmed with a download badge and a dismiss cross while
    /// not installed, a progress bar while installing (red when it
    /// failed).
    fn render_linux(&self, c: &mut Canvas) {
        let m = self.menu_rect();
        let hr = self.linux_heading_rect().offset(-m.x, -m.y);
        let lit = self.lit(Hit::LinuxHeading);
        if lit > 0 {
            c.round_rect(hr.x, hr.y, hr.w - 60, hr.h, 4, 0x00ff_ffff, 0x00ff_ffff, lit);
        }
        let end = c.text(
            hr.x + 20,
            hr.y + 2,
            "Linux distributions".chars(),
            TEXT,
            Font::Ui14Semibold,
            hr.x + hr.w,
        );
        let (cx, cy) = (end + 10, hr.y + 8);
        for t in 0..5 {
            if self.linux.prefs.collapsed {
                c.put(cx + 2 + t, cy - 1 + t, TEXT, 255);
                c.put(cx + 2 + t, cy + 7 - t, TEXT, 255);
            } else {
                c.put(cx + t, cy + 1 + t, TEXT, 255);
                c.put(cx + 8 - t, cy + 1 + t, TEXT, 255);
            }
        }
        let hide = self.linux_hide_rect().offset(-m.x, -m.y);
        let lit = self.lit(Hit::LinuxHide);
        if lit > 0 {
            c.round_rect(hide.x, hide.y, hide.w, hide.h, 4, 0x00ff_ffff, 0x00ff_ffff, lit);
        }
        let hw = Font::Ui12.measure("Hide".chars());
        c.text(
            hide.x + (hide.w - hw) / 2,
            hide.y + 4,
            "Hide".chars(),
            TEXT_DIM,
            Font::Ui12,
            hide.x + hide.w,
        );
        if self.linux.prefs.collapsed {
            return;
        }
        if self.linux_tiles.is_empty() {
            let r = self.linux_tile_rect(0).offset(-m.x, -m.y);
            c.text(
                r.x + 20,
                r.y + 10,
                "No distributions suggested".chars(),
                TEXT_DIM,
                Font::Ui12,
                m.w - 32,
            );
            return;
        }
        for (k, d) in self.linux_tiles.iter().enumerate() {
            let r = self.linux_tile_rect(k).offset(-m.x, -m.y);
            let lit = self.lit(Hit::LinuxEntry(k));
            if lit > 0 {
                c.round_rect(r.x, r.y, r.w, r.h, 4, 0x00ff_ffff, 0x00ff_ffff, lit);
            }
            let progress = self.progress.iter().find(|(n, _)| *n == d.name).map(|&(_, p)| p);
            let quiet = matches!(progress, Some(linux::Progress::Lost(_)));
            let alpha = if d.installed { 255 } else { 120 };
            let (colors_top, colors_bottom) =
                if quiet { (QUIET_TOP, QUIET_BOTTOM) } else { d.colors() };
            let (ix, iy) = (r.x + (r.w - 32) / 2, r.y + 10);
            c.round_rect(ix, iy, 32, 32, 6, colors_top, colors_bottom, alpha);
            let letter = d.name.as_str().chars().find(|c| c.is_alphanumeric()).unwrap_or('?');
            let lw = Font::Ui14Semibold.measure(core::iter::once(letter));
            c.text(
                ix + 16 - lw / 2,
                iy + 7,
                core::iter::once(letter),
                0x00ff_ffff,
                Font::Ui14Semibold,
                ix + 32,
            );
            tile_name(c, r, d.name.as_str(), if progress.is_some() { 1 } else { 2 });
            match progress {
                Some(p) => progress_bar(c, r, p.percent(), linux_bar_color(p)),
                None if !d.installed => download_badge(c, ix + 20, iy + 20),
                None => {}
            }
            if quiet {
                question_badge(c, ix + 20, iy + 20);
            }
            if !d.installed && d.suggestion.is_some() && progress.is_none() {
                let x = self.linux_dismiss_rect(k).offset(-m.x, -m.y);
                let lit = self.lit(Hit::LinuxDismiss(k));
                if lit > 0 {
                    c.round_rect(x.x, x.y, x.w, x.h, 9, 0x00_d0_d5_dc, 0x00_d0_d5_dc, lit);
                }
                let (ox, oy) = (x.x + 5, x.y + 5);
                for t in 0..8 {
                    c.put(ox + t, oy + t, TEXT_DIM, 230);
                    c.put(ox + 7 - t, oy + t, TEXT_DIM, 230);
                }
            }
        }
    }

    /// The context menu open in the start menu: a white card with its
    /// items (the one under the pointer lit).
    fn render_context(&self, c: &mut Canvas) {
        let Some(ctx) = &self.context else { return };
        let (x, y, w, h) = (ctx.x, ctx.y, linux::CONTEXT_W, ctx.height());
        for d in 1..4 {
            c.round_outline(x - d, y - d + 1, w + 2 * d, h + 2 * d, 8 + d, 0, 18);
        }
        c.round_rect(x, y, w, h, 8, 0x00ff_ffff, 0x00ff_ffff, 255);
        c.round_outline(x, y, w, h, 8, MENU_BORDER, 255);
        let distro = ctx.distro.and_then(|k| self.linux_tiles.get(k));
        for (i, item) in ctx.items.iter().flatten().enumerate() {
            let iy = y + 4 + i as i64 * linux::ITEM_H;
            let lit = self.lit(Hit::ContextItem(i));
            if lit > 0 {
                c.round_rect(x + 4, iy, w - 8, linux::ITEM_H, 4, 0x00_e6_ea_f0, 0x00_e6_ea_f0, lit);
            }
            let label = match item {
                linux::Item::Terminal => "Open terminal",
                linux::Item::ShowSection => "Show Linux distributions",
                linux::Item::App(a) => {
                    distro.and_then(|d| d.apps().nth(*a)).map_or("?", |app| app.name.as_str())
                }
            };
            c.text(x + 16, iy + 8, label.chars(), TEXT, Font::Ui12, x + w - 12);
        }
    }

    /// The colour of screen point (x, y), all layers composed.
    pub fn pixel(&self, x: i64, y: i64) -> u32 {
        self.compose(x, y, true)
    }

    /// Whether the open start menu covers point (x, y) whole.
    fn menu_covers(&self, x: i64, y: i64) -> bool {
        self.menu.as_ref().is_some_and(|menu| {
            let m = self.menu_rect();
            self.s.screen.0 != 0 && m.contains(x, y) && menu.get(x - m.x, y - m.y) >> 24 == 255
        })
    }

    /// Composes point (x, y) bottom up. With `from_opaque`, from the
    /// topmost window that hides what is behind it there (`hides`): what
    /// lies under it cannot show, and `blend` at 255 is that window's
    /// own colour whatever was under it, so the result is the same and
    /// a window's commit pays for the layers that show (the wallpaper's
    /// and every lower window's shape and shadow were most of a whole
    /// window's composition). The open start menu is such a layer too,
    /// over every window. Without, every layer (the tests' reference).
    fn compose(&self, x: i64, y: i64, from_opaque: bool) -> u32 {
        let windows = &self.s.windows;
        let under_menu = from_opaque && self.menu_covers(x, y);
        let opaque = (from_opaque && !under_menu)
            .then(|| {
                windows.iter().rposition(|w| {
                    w.shown()
                        && w.rect().contains(x, y)
                        && w.hides(x - i64::from(w.x), y - i64::from(w.y))
                })
            })
            .flatten();
        let mut c = match opaque {
            Some(_) => 0,
            None if under_menu => 0,
            None => self.wallpaper.as_ref().map_or(DESKTOP_COLOR, |w| w.pixel(x, y)),
        };
        let from = if under_menu { windows.len() } else { opaque.unwrap_or(0) };
        for w in windows[from..].iter().filter(|w| w.shown()) {
            if !w.bounds(SHADOW).contains(x, y) {
                continue;
            }
            let (lx, ly) = (x - i64::from(w.x), y - i64::from(w.y));
            let cov = w.coverage(lx, ly);
            let active = self.s.active == Some(w.id);
            if cov < 255 && !w.square() {
                let r = w.rect();
                let rect = (r.x + 3, r.y + SHADOW_DROP, r.x + r.w - 3, r.y + r.h + SHADOW_DROP - 2);
                let strength = if active { SHADOW_ACTIVE } else { SHADOW_INACTIVE };
                let a = shadow_alpha(x, y, rect, SHADOW_REACH, strength);
                c = blend(c, 0, faded(a, w.blend.faint));
            }
            if cov > 0 {
                c = lay(c, w.body(lx, ly, active), faded(cov, w.blend.faint));
            }
        }
        if self.s.screen.0 == 0 {
            return c;
        }
        let t = self.taskbar_rect();
        if t.contains(x, y)
            && let Some(bar) = &self.taskbar
        {
            c = over(c, bar.get(x - t.x, y - t.y));
        }
        if let Some(menu) = &self.menu
            && self.menu_bounds().contains(x, y)
        {
            let m = self.menu_rect();
            let layer = menu.get(x - m.x, y - m.y);
            if layer >> 24 < 255 {
                let rect = (m.x + 4, m.y + SHADOW_DROP, m.x + m.w - 4, m.y + m.h + SHADOW_DROP - 2);
                c = blend(c, 0, shadow_alpha(x, y, rect, SHADOW_REACH, SHADOW_ACTIVE));
            }
            c = over(c, layer);
        }
        if let Some(r) = self.wifi.drawn
            && let Some(Some(canvas)) = self.wifi.flyout.as_ref().map(|f| &f.canvas)
            && shadow_bounds(r).contains(x, y)
        {
            let layer = canvas.get(x - r.x, y - r.y);
            if layer >> 24 < 255 {
                let rect = (r.x + 4, r.y + SHADOW_DROP, r.x + r.w - 4, r.y + r.h + SHADOW_DROP - 2);
                c = blend(c, 0, shadow_alpha(x, y, rect, SHADOW_REACH, SHADOW_ACTIVE));
            }
            c = over(c, layer);
        }
        if let Some((r, card)) = &self.card
            && shadow_bounds(*r).contains(x, y)
        {
            let layer = card.get(x - r.x, y - r.y);
            if layer >> 24 < 255 {
                let rect = (r.x + 4, r.y + SHADOW_DROP, r.x + r.w - 4, r.y + r.h + SHADOW_DROP - 2);
                c = blend(c, 0, shadow_alpha(x, y, rect, SHADOW_REACH, SHADOW_INACTIVE));
            }
            c = over(c, layer);
        }
        // The remote assistance's banner.
        if let Some(a) = &self.assist
            && let Some(canvas) = &a.canvas
        {
            let r = a.rect(self.s.screen.0);
            if r.contains(x, y) {
                c = over(c, canvas.get(x - r.x, y - r.y));
            }
        }
        // The consent prompt over the dimmed screen.
        if let Some(p) = &self.consent {
            c = blend(c, 0, CONSENT_DIM);
            let r = self.consent_rect();
            if shadow_bounds(r).contains(x, y)
                && let Some(canvas) = &p.canvas
            {
                let layer = canvas.get(x - r.x, y - r.y);
                if layer >> 24 < 255 {
                    let rect =
                        (r.x + 4, r.y + SHADOW_DROP, r.x + r.w - 4, r.y + r.h + SHADOW_DROP - 2);
                    c = blend(c, 0, shadow_alpha(x, y, rect, SHADOW_REACH, SHADOW_ACTIVE));
                }
                c = over(c, layer);
            }
        }
        // The pointer, with a faint shadow.
        if self.pointer_told.is_none() && self.cursor_rect().contains(x, y) {
            let p = cursor_pixel(x - self.pointer.0, y - self.pointer.1);
            c = blend(c, p & 0x00ff_ffff, (p >> 24) as u8);
        }
        c
    }
}

/// A notification-area icon as `gala tray` lists it.
#[derive(Clone, Copy, Debug)]
pub struct TrayListed {
    pub hwnd: u64,
    pub uid: u32,
    pub owner: u64,
    pub version: u32,
    pub hidden: bool,
    pub rect: Rect,
    pub tip: [u16; tray::TIP_LEN],
    pub tip_len: usize,
}

/// `strength` of a window this `faint` (`Blend::faint`).
fn faded(strength: u8, faint: u8) -> u8 {
    (u32::from(strength) * (255 - u32::from(faint)) / 255) as u8
}

/// A premultiplied window pixel over `under`, at `strength`.
fn lay(under: u32, pixel: u32, strength: u8) -> u32 {
    if pixel >> 24 == 255 {
        return blend(under, pixel & 0x00ff_ffff, strength);
    }
    if strength == 255 {
        return layers::over(pixel, under) & 0x00ff_ffff;
    }
    let part = |shift: u32| (((pixel >> shift) & 0xff) * u32::from(strength) / 255) << shift;
    layers::over(part(24) | part(16) | part(8) | part(0), under) & 0x00ff_ffff
}

/// A layer's rectangle with the room its shadow takes.
fn shadow_bounds(r: Rect) -> Rect {
    Rect {
        x: r.x - SHADOW_REACH,
        y: r.y - SHADOW_REACH,
        w: r.w + 2 * SHADOW_REACH,
        h: r.h + 2 * SHADOW_REACH + SHADOW_DROP,
    }
}

/// UTF-16 text as characters (unpaired surrogates as '?').
fn utf16(t: &[u16]) -> impl Iterator<Item = char> + Clone + '_ {
    char::decode_utf16(t.iter().copied()).map(|c| c.unwrap_or('?'))
}

/// `t` broken into at most `max` lines of at most `width` pixels in
/// `font` (at spaces when it can, at line breaks always): each line's
/// range of units. The last line takes the rest (drawing ends it with
/// "...").
fn wrap(t: &[u16], font: Font, width: i64, max: usize) -> Vec<(usize, usize)> {
    const SPACE: u16 = b' ' as u16;
    const NL: u16 = b'\n' as u16;
    let mut out = Vec::new();
    let mut start = 0;
    while start < t.len() && out.len() < max {
        while start < t.len() && matches!(t[start], SPACE | 0x0d) {
            start += 1;
        }
        if start >= t.len() {
            break;
        }
        let line_end = t[start..].iter().position(|&c| c == NL).map_or(t.len(), |p| start + p);
        let stop = if out.len() + 1 == max {
            line_end
        } else {
            let mut end = start;
            let mut space = None;
            while end < line_end && font.measure(utf16(&t[start..=end])) <= width {
                if t[end] == SPACE {
                    space = Some(end);
                }
                end += 1;
            }
            match space {
                Some(sp) if end < line_end && sp > start => sp,
                _ => end.max(start + 1),
            }
        };
        if out.try_push((start, stop)).is_err() {
            break;
        }
        start = if stop < t.len() && t[stop] == NL { stop + 1 } else { stop };
    }
    out
}

/// A point on a circle of radius r at a 64th-of-a-turn step: its x (its y
/// is `ring(step + 16, r)`).
fn ring(step: i64, r: i64) -> i64 {
    // cos by a quarter-wave table of 17 points (x1024).
    const COS: [i64; 17] =
        [1024, 1019, 1004, 980, 946, 903, 851, 792, 724, 650, 569, 483, 392, 297, 200, 100, 0];
    let s = step.rem_euclid(64);
    let v = match s {
        0..=16 => COS[s as usize],
        17..=32 => -COS[(32 - s) as usize],
        33..=48 => -COS[(s - 32) as usize],
        _ => COS[(64 - s) as usize],
    };
    (v * r + 512).div_euclid(1024)
}

/// A program's tile colours from its title (a stable hue).
/// A taskbar tile's initial and the name it is from (its colours'
/// too), capitalized: the title's first character if a letter or digit
/// ("in.svg - Inkscape": "I"), else the program's first letter or digit ("[in] (imported)" is
/// GIMP's title with an image open: `gimp-3.2` gives "G"), else '?'.
pub fn tile_initial<'a>(title: &'a [u16], program: &'a [u16]) -> (char, &'a [u16]) {
    let first = char::decode_utf16(title.iter().copied()).next().and_then(|c| c.ok());
    if let Some(c) = first.filter(|c| c.is_alphanumeric()) {
        return (c.to_uppercase().next().unwrap_or(c), title);
    }
    let named = char::decode_utf16(program.iter().copied())
        .filter_map(|c| c.ok())
        .find(|c| c.is_alphanumeric())
        .and_then(|c| c.to_uppercase().next());
    match named {
        Some(c) => (c, program),
        None => (first.unwrap_or('?'), title),
    }
}

/// The name of process `pid`'s program, as a window's (`set_program`):
/// a Linux process's executable now (after its last execve), else the
/// NT image's file name; its length (at most 64 UTF-16 units). Not
/// called under the desktop's lock (it reads the file system).
pub fn program_name(pid: u64) -> ([u16; 64], usize) {
    let mut out = [0u16; 64];
    let mut n = 0;
    let mut put = |bytes: &[u8]| {
        let name = bytes.rsplit(|&b| b == b'/' || b == b'\\').next().unwrap_or(bytes);
        for (o, &b) in out.iter_mut().zip(name) {
            *o = u16::from(b);
            n += 1;
        }
    };
    if let Some(lx) = crate::lx::state::get(pid) {
        let node = *lx.exe.lock();
        if let Ok(path) = crate::lx::file::path_of(lx.root, node) {
            put(&path);
        }
    } else if let Some(p) = crate::nt::process::by_id(pid) {
        put(p.name.as_bytes());
    }
    (out, n)
}

fn tile_colors(title: &[u16]) -> (u32, u32) {
    const PALETTE: [(u32, u32); 6] = [
        (0x00_4c_9a_ff, 0x00_1f_6f_e0),
        (0x00_2e_b8_8a, 0x00_17_8a_63),
        (0x00_f0_8a_3c, 0x00_d0_63_1d),
        (0x00_a8_6a_f0, 0x00_7c_3f_d6),
        (0x00_e8_4c_6a, 0x00_c0_2a_4a),
        (0x00_3c_b4_d8, 0x00_1c_8a_b4),
    ];
    let h = title.iter().fold(7u32, |a, &c| a.wrapping_mul(31).wrapping_add(u32::from(c)));
    PALETTE[(h % PALETTE.len() as u32) as usize]
}

/// The clock as Windows shows it in the US: "10:52 PM" and "11/1/2026"
/// (and their lengths) for `minute` (minutes since 1601-01-01 UTC). The
/// date itself is `time::Civil`; what is here is the US order and the
/// twelve-hour clock, which is all that is particular to a taskbar.
fn clock(minute: u64) -> ([u8; 8], usize, [u8; 10], usize) {
    let hh = (minute / 60 % 24) as u8;
    let mm = (minute % 60) as u8;
    let at = crate::calendar::Civil::from_minutes(minute);
    let mut time = [0u8; 8];
    let mut tn = 0;
    let h12 = match hh % 12 {
        0 => 12,
        h => h,
    };
    let push = |buf: &mut [u8], n: &mut usize, b: u8| {
        buf[*n] = b;
        *n += 1;
    };
    if h12 >= 10 {
        push(&mut time, &mut tn, b'1');
    }
    push(&mut time, &mut tn, b'0' + h12 % 10);
    for b in [b':', b'0' + mm / 10, b'0' + mm % 10, b' ', if hh < 12 { b'A' } else { b'P' }, b'M'] {
        push(&mut time, &mut tn, b);
    }
    let mut date = [0u8; 10];
    let mut dn = 0;
    for v in [u32::from(at.month), u32::from(at.day)] {
        if v >= 10 {
            push(&mut date, &mut dn, b'0' + (v / 10) as u8);
        }
        push(&mut date, &mut dn, b'0' + (v % 10) as u8);
        push(&mut date, &mut dn, b'/');
    }
    for div in [1000, 100, 10, 1] {
        push(&mut date, &mut dn, b'0' + (at.year / div % 10) as u8);
    }
    (time, tn, date, dn)
}

/// One session's desktop as shasha keeps it (ROADMAP RS steps B2, B3a):
/// its windows, Z order, focus, capture, pixels and input queue, and the
/// presenter that shows it, behind its own lock (nt::session::Desk holds
/// it). Every session's desktop keeps its windows whether or not anything
/// shows it; the console session's is shown by the screen (or by what
/// `presenter=` names) and gets the keyboard and mouse.
pub struct Shell {
    session: u32,
    d: IrqMutex<Desktop>,
    /// A program has composed a layer here (never cleared): until then a
    /// window that changes has none to move with it.
    layered: AtomicBool,
}

/// Whether windows of `shell`'s desktop may have composition layers.
pub fn layered(shell: &Shell) -> bool {
    shell.layered.load(Ordering::Acquire)
}

/// A program is about to compose its first layer on `shell`'s desktop.
pub fn note_layers(shell: &Shell) {
    if !shell.layered.swap(true, Ordering::AcqRel) {
        crate::info!("desktop: session {}: composition layers in use", shell.session);
    }
}

impl Shell {
    pub const fn new(session: u32) -> Shell {
        Shell {
            session,
            d: IrqMutex::new(Desktop::for_session(session)),
            layered: AtomicBool::new(false),
        }
    }

    /// The session whose desktop this is.
    pub fn session(&self) -> u32 {
        self.session
    }

    /// (windows, live, what shows it, why nothing can): the state
    /// dump's figures.
    pub fn counts(&self) -> (usize, bool, Kind, Option<&'static str>) {
        let d = self.d.lock();
        (d.s.windows.len(), d.s.live, d.presenter.kind(), d.bare)
    }

    /// The touch contacts down on this desktop (the state dump).
    pub fn touches(&self) -> touch::Touches {
        self.d.lock().touches()
    }

    /// The last mouse buttons and keys the desktop delivered, oldest
    /// first, and how many inputs the full queue dropped (the state
    /// dump's lines).
    pub fn recent_input(
        &self,
    ) -> ([Option<crate::nt::winstate::InputNote>; crate::nt::winstate::RECENT_INPUT], u64, usize)
    {
        let d = self.d.lock();
        let mut out = [None; crate::nt::winstate::RECENT_INPUT];
        for (slot, b) in out.iter_mut().zip(d.s.recent_input()) {
            *slot = Some(*b);
        }
        (out, d.s.input_dropped, d.s.input.len())
    }

    /// The windows something shows through and how (the state dump), the
    /// topmost first.
    pub fn blended(&self) -> [Option<(u32, Blend)>; 8] {
        let d = self.d.lock();
        let mut out = [None; 8];
        let blended = d.s.windows.iter().rev().filter(|w| w.blend != Blend::default());
        for (slot, w) in out.iter_mut().zip(blended) {
            *slot = Some((w.id, w.blend));
        }
        out
    }

    /// The window holding the popup grab (the state dump).
    pub fn popup_grab(&self) -> Option<u32> {
        self.d.lock().s.popup_grab
    }
}

/// The desktop the console shows (the input thread's), if any: none
/// while a console switch is under way.
fn console() -> Option<crate::mm::heap::KArc<super::session::Desk>> {
    super::session::desk(super::session::active_console())
}

/// The wallpaper picture chosen at boot (`choose_wallpaper`).
static PICTURE: IrqMutex<Option<Picture>> = IrqMutex::new(None);
/// Its name ("drawn": the drawn one), which a kernel handover carries so
/// the next kernel shows the same one where it was chosen at random.
static PICTURE_NAME: IrqMutex<&'static str> = IrqMutex::new("drawn");

/// How many kernel handovers the desktops came through (DESKTOPS version
/// 2, `handover_next`: the stand-in for a changed state format).
static HANDOVERS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

pub fn handovers() -> u32 {
    HANDOVERS.load(core::sync::atomic::Ordering::Relaxed)
}

/// The desktops came through `n` handovers (the carried count).
pub fn note_handovers(n: u32) {
    HANDOVERS.fetch_max(n, core::sync::atomic::Ordering::Relaxed);
}

/// The wallpaper's name (`choose_wallpaper`): "drawn" for the drawn one.
pub fn wallpaper_name() -> &'static str {
    *PICTURE_NAME.lock()
}

/// The wallpapers gala ships and their files (THIRD_PARTY.md).
const WALLPAPERS: [(&str, &str); 4] = [
    ("dunes", "\\Windows\\Web\\Wallpaper\\dunes.qoi"),
    ("ribbons", "\\Windows\\Web\\Wallpaper\\ribbons.qoi"),
    ("najdi", "\\Windows\\Web\\Wallpaper\\najdi.qoi"),
    ("night", "\\Windows\\Web\\Wallpaper\\night.qoi"),
];

/// Chooses the desktop's wallpaper at boot: `choice` (the `wallpaper=`
/// boot option: one of WALLPAPERS, or "drawn" for the drawn light and
/// ribbons), else one of the shipped pictures present at random. Without
/// any, the drawn one.
pub fn choose_wallpaper(choice: Option<&str>) {
    if choice == Some("drawn") {
        *PICTURE.lock() = None;
        *PICTURE_NAME.lock() = "drawn";
        return;
    }
    let mut present = [("", ""); WALLPAPERS.len()];
    let mut count = 0;
    for (name, path) in WALLPAPERS {
        if choice.is_none_or(|c| c == name) && super::file::lookup(path).is_ok() {
            present[count] = (name, path);
            count += 1;
        }
    }
    if count == 0 {
        return;
    }
    // Random enough: the time's low bits (100 ns units).
    let (name, path) = present[(platform::system_time() / 10 % count as u64) as usize];
    let picture = super::file::lookup(path)
        .and_then(super::file::read_all)
        .ok()
        .and_then(|data| paint::decode_qoi(&data));
    match picture {
        Some(p) => {
            crate::info!("desktop: wallpaper {name} ({} x {})", p.w, p.h);
            *PICTURE.lock() = Some(p);
            *PICTURE_NAME.lock() = name;
        }
        None => crate::warn!("desktop: cannot load wallpaper {name}"),
    }
}

/// Composes area `r` of the desktop and hands it to its presenter
/// (nothing is composed when nothing shows it); the pixels it copied
/// straight from windows (`copy_uncovered`) rather than composed.
fn redraw(d: &mut Desktop, r: Rect) -> usize {
    // What changed the screen may have moved the typing (the start menu
    // opened, another window activated).
    note_typing(d);
    tell_pointer(d);
    if d.presenter.kind() == Kind::None {
        return 0;
    }
    let Some(r) = r.clip(d.s.screen.0, d.s.screen.1) else { return 0 };
    let mut row = Vec::new();
    if row.try_reserve_exact(r.w as usize).is_err() {
        return 0;
    }
    let plan = Uncovered::plan(d, r);
    let mut copied = 0;
    // Out of the desktop while it composes from it (a move, no copy).
    let mut presenter = core::mem::take(&mut d.presenter);
    for y in r.y..r.y + r.h {
        row.clear();
        row.resize(r.w as usize, NOT_YET);
        copied += plan.copy_row(d, r.x, y, &mut row);
        for (x, p) in (r.x..).zip(row.iter_mut()) {
            if *p == NOT_YET {
                *p = d.pixel(x, y);
            }
        }
        presenter.write_row(r.x as u32, y as u32, &row);
        // The helper's twin of the screen (remote assistance).
        if let Some(a) = d.assist.as_mut() {
            a.frame.write_row(r.x as u32, y as u32, &row);
        }
    }
    // A GPU shows the rows now (TRANSFER_TO_HOST_2D + RESOURCE_FLUSH).
    presenter.flush(r.x as u32, r.y as u32, r.w as u32, r.h as u32);
    if let Some(a) = d.assist.as_mut() {
        a.frame.shown(r.x as u32, r.y as u32, r.w as u32, r.h as u32);
    }
    // The frame's reader (rdpsrv) hears of the damage.
    if (presenter.kind() == Kind::Remote || d.assist.is_some())
        && let Some(e) = &d.damage_listener
    {
        super::wait::set_signal(e, 1);
    }
    d.presenter = presenter;
    COMPOSES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    COMPOSED.fetch_add((r.w * r.h) as u64, core::sync::atomic::Ordering::Relaxed);
    COPIED.fetch_add(copied as u64, core::sync::atomic::Ordering::Relaxed);
    copied
}

/// A row pixel `redraw` has not filled yet: no composed or copied pixel
/// has bits in the fourth byte.
const NOT_YET: u32 = 0xff00_0000;

/// The most layers `Uncovered` tracks; windows below that many layers
/// are composed pixel by pixel (correct, only slower).
const UNCOVERED_MAX: usize = 32;

/// Where, in an area `redraw` draws, a window's client pixels are the
/// screen's as they are: inside its client area away from its rounded
/// corners (coverage and the frame's inner coverage both 255, so
/// `pixel`'s blend gives the client pixel itself), and under no other
/// layer -- no higher window or its shadow, the taskbar, the start menu,
/// the card or the pointer's box. Of a see-through window only its opaque
/// pixels are; a faint or colour-keyed one's are all composed. `pixel` composes every layer at every
/// point, which under the desktop's lock with interrupts off is what
/// made a Wayland client's frame late (ROADMAP CI, arm_lx_gimp); this
/// copies those pixels instead and leaves only the rest to `pixel`.
struct Uncovered {
    /// The layers over something, topmost first: the shell's, then each
    /// shown window's bounds with its shadow.
    over: [Rect; UNCOVERED_MAX],
    /// Per window to copy from (topmost first): its index in the
    /// window list, the screen rectangle whose pixels are its client's,
    /// and how many of `over` lie above it.
    windows: [(usize, Rect, usize); UNCOVERED_MAX],
    n_over: usize,
    n_windows: usize,
}

impl Uncovered {
    fn plan(d: &Desktop, area: Rect) -> Uncovered {
        let none = Rect { x: 0, y: 0, w: 0, h: 0 };
        let whole = |w: &Window<Chrome>| w.blend.faint == 0 && w.blend.key.is_none();
        let mut u = Uncovered {
            over: [none; UNCOVERED_MAX],
            windows: [(0, none, 0); UNCOVERED_MAX],
            n_over: 0,
            n_windows: 0,
        };
        // The pointer's box with its shadow (`pixel`: 14 x 21 and one
        // pixel more each way), the taskbar, the menu, the card.
        let (px, py) = d.pointer;
        if d.pointer_told.is_none() {
            u.push_over(Rect { x: px, y: py, w: 16, h: 24 });
        }
        if d.taskbar.is_some() {
            u.push_over(d.taskbar_rect());
        }
        if d.menu.is_some() {
            u.push_over(d.menu_bounds());
        }
        if let Some((r, _)) = &d.card {
            u.push_over(shadow_bounds(*r));
        }
        if let Some(a) = &d.assist {
            u.push_over(a.rect(d.s.screen.0));
        }
        if let Some(r) = d.wifi.drawn
            && d.wifi.flyout.is_some()
        {
            u.push_over(shadow_bounds(r));
        }
        for (i, w) in d.s.windows.iter().enumerate().rev().filter(|(_, w)| w.shown()) {
            if let Some(direct) = Self::direct(w).intersect(area)
                && whole(w)
                && u.n_windows < UNCOVERED_MAX
            {
                u.windows[u.n_windows] = (i, direct, u.n_over);
                u.n_windows += 1;
            }
            if !u.push_over(w.bounds(SHADOW)) {
                break;
            }
        }
        u
    }

    /// Adds a layer; false when there is no room (nothing below it may
    /// then be copied).
    fn push_over(&mut self, r: Rect) -> bool {
        if self.n_over == UNCOVERED_MAX {
            return false;
        }
        self.over[self.n_over] = r;
        self.n_over += 1;
        true
    }

    /// The screen rectangle of window `w` whose points `pixel` shows as
    /// its client pixels when nothing is over them.
    fn direct(w: &Window<Chrome>) -> Rect {
        let (b, top) = w.frame();
        let (lb, ltop) = (i64::from(b), i64::from(top));
        // A stretched window's rows: one more each way, where its rows
        // and the screen's do not meet exactly (composed, not copied).
        let slack = i64::from(w.scaled());
        let (b, top) = (w.up(lb) + slack, w.up(ltop) + slack);
        let (ww, wh) = (i64::from(w.w), i64::from(w.h));
        // The rows of rounded corners (the window's, and its frame's
        // inner edge one border in) are composed.
        let rounded = !(w.square() || w.popup);
        let (above, below) = if rounded {
            (w.up(RADIUS + lb) + slack, w.up(RADIUS_BOTTOM + lb) + slack)
        } else {
            (0, 0)
        };
        let y0 = top.max(above);
        let y1 = (wh - b).min(wh - below);
        Rect {
            x: i64::from(w.x) + b,
            y: i64::from(w.y) + y0,
            w: (ww - 2 * b).max(0),
            h: (y1 - y0).max(0),
        }
    }

    /// Fills row `y`'s points from x0 that it can copy; how many.
    fn copy_row(&self, d: &Desktop, x0: i64, y: i64, row: &mut [u32]) -> usize {
        let mut copied = 0;
        for &(i, r, n_over) in &self.windows[..self.n_windows] {
            if y < r.y || y >= r.y + r.h {
                continue;
            }
            let w = &d.s.windows[i];
            let (ox, oy) = w.client_origin();
            let over = &self.over[..n_over];
            for x in r.x.max(x0)..(r.x + r.w).min(x0 + row.len() as i64) {
                if over.iter().any(|o| o.contains(x, y)) {
                    continue;
                }
                // As `Window::body`: missing pixels white, a stretched
                // window's nearest. One that something shows through is
                // composed.
                let p = w.client_at(x - ox, y - oy);
                if p >> 24 != 255 {
                    continue;
                }
                row[(x - x0) as usize] = p & 0x00ff_ffff;
                copied += 1;
            }
        }
        copied
    }
}

/// Areas composed (`redraw` calls that drew) and their pixels, since
/// boot, over every desktop: a caller that holds the desktop for long
/// tells from the difference how much composing it did meanwhile (the
/// Wayland server's late input notes).
static COMPOSES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static COMPOSED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Of COMPOSED, the pixels copied straight from windows (`Uncovered`).
static COPIED: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// (areas, pixels, of those copied straight from windows) composed
/// since boot (see COMPOSED).
pub fn composed() -> (u64, u64, u64) {
    use core::sync::atomic::Ordering::Relaxed;
    (COMPOSES.load(Relaxed), COMPOSED.load(Relaxed), COPIED.load(Relaxed))
}

/// Tells the screen's host where the pointer is, when it draws it
/// (`platform::pointer_taken`): only on the console's own screen, and not
/// while a helper sees the same picture (remote assistance), who has to see
/// the pointer in it. Called by whatever moves the pointer, and by `redraw`
/// before it composes, which every change of who shows the desktop goes
/// through.
fn tell_pointer(d: &mut Desktop) {
    if d.presenter.kind() != Kind::Console {
        // Another desktop's to say where its pointer is.
        d.pointer_told = None;
        return;
    }
    let hosted = platform::pointer_taken() && d.assist.is_none();
    let now = hosted.then_some(d.pointer);
    if d.pointer_told == now {
        return;
    }
    let was = core::mem::replace(&mut d.pointer_told, now);
    if was.is_none() {
        let (w, h) = CURSOR_SIZE;
        let size = (w as u32, h as u32);
        let pixels = (0..size.0 * size.1).map(i64::from).map(|i| cursor_pixel(i % w, i / w));
        platform::pointer_shape(size, (0, 0), pixels);
    }
    platform::pointer_place(now.map(|(x, y)| (x as u32, y as u32)), d.pointer_by_mouse);
    if was.is_some() != now.is_some() {
        // Out of the picture, or into it.
        let r = d.cursor_rect();
        redraw(d, r);
    }
}

fn redraw_damage(d: &mut Desktop) {
    let damage = core::mem::take(&mut d.s.damage);
    for r in damage {
        redraw(d, r);
    }
    note_typing(d);
}

/// Tells the platform where typed text goes when that changed (the
/// browser's page shows a touch screen's keyboard while something takes
/// text), with a log line that says what took it. Called by `redraw`,
/// which every change that shows on the screen goes through (the menu
/// opening or closing, an activation's captions), and by
/// `redraw_damage`, which every `with` ends in (a window's focus taking
/// text changes nothing on the screen).
fn note_typing(d: &mut Desktop) {
    let now = d.typing();
    if now == d.typing {
        return;
    }
    d.typing = now;
    match now {
        Typing::Nothing => crate::info!("desktop: typing goes nowhere (session {})", d.session),
        Typing::Search => {
            crate::info!("desktop: typing goes to the start menu's search (session {})", d.session)
        }
        Typing::Window(id) => {
            let mut name = [b'?'; 64];
            let mut n = 0;
            if let Some(w) = d.s.window(id) {
                for (slot, &c) in name.iter_mut().zip(w.title.iter()) {
                    *slot = if (0x20..0x7f).contains(&c) { c as u8 } else { b'?' };
                    n += 1;
                }
            }
            crate::info!(
                "desktop: typing goes to window {id} '{}' (session {})",
                core::str::from_utf8(&name[..n]).unwrap_or("?"),
                d.session
            );
        }
    }
    platform::text_input(d.session, now != Typing::Nothing);
}

/// `profile=server` (ROADMAP SD, ARCHITECTURE "Server and desktop
/// workloads"): nothing ever draws a desktop, even with a screen; each
/// session's desktop keeps its windows, shown by none (`bare`).
static SERVER: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Boots in the server profile (before any program runs).
pub fn set_server_profile() {
    SERVER.store(true, core::sync::atomic::Ordering::Relaxed);
}

pub fn server_profile() -> bool {
    SERVER.load(core::sync::atomic::Ordering::Relaxed)
}

/// The boot option `presenter=<test|none>` (before any program runs):
/// a headless desktop. False for another value.
pub fn set_local_presenter(name: &str) -> bool {
    present::set_local(name)
}

/// `presenter_size=WxH`: the size of the Test frame `presenter=test`
/// makes, so of the console session's desktop. Logs what it took or why
/// not; one place for both platforms that read it (metal and the web).
pub fn set_local_presenter_size(text: &str) {
    match present::set_local_size(text) {
        Some((w, h)) => crate::info!("desktop: a test frame is {w}x{h} (presenter_size=)"),
        None => crate::warn!(
            "desktop: presenter_size={text} is not WxH with sides 1 to {}; ignored",
            present::MAX_SIDE
        ),
    }
}

/// Why nothing can show this machine's desktops, if so: the server
/// profile (it never draws), or no screen and no `presenter=` (BIOS boots,
/// gala-um). Then every session's desktop is bare: the window state alone,
/// shown by none:
/// GUI programs work, GalaSession's query reports their windows, and
/// frames, injected input, the Test and Console presenters and the
/// shell's actions are refused. Fixed before any program runs.
fn bare() -> Option<&'static str> {
    if server_profile() {
        return Some("server profile");
    }
    if present::local().is_some() || platform::screen_size().is_some() {
        return None;
    }
    Some("no screen and no presenter=")
}

/// Whether desktops are bare (see `bare`): nothing shows them, and
/// shasha's shell does not run on them.
pub fn is_bare() -> bool {
    bare().is_some()
}

/// What shows the console session's desktop when it goes live: the
/// screen, or what `presenter=` names.
fn local_presenter() -> Result<Presenter, NtStatus> {
    Ok(match present::local() {
        None | Some(Kind::Console) => Presenter::Console,
        Some(Kind::None) => Presenter::None,
        Some(Kind::Test | Kind::Remote) => {
            let (w, h) = present::local_size().unwrap_or(DEFAULT_SIZE);
            Presenter::Test(Frame::new(w, h).ok_or(NtStatus::NO_MEMORY)?)
        }
    })
}

/// Logs a Test frame's place (xtask's screen checks read it there with
/// QEMU's `memsave`) and tells the platform (the browser's page shows the
/// console session's).
fn note_frame(session: u32, presenter: &Presenter) {
    if let Presenter::Remote(f) = presenter {
        let (w, h) = f.size();
        crate::info!(
            "presenter: remote frame for session {session}: {w}x{h} ({} bytes, read through GalaSession)",
            4 * w as usize * h as usize
        );
    }
    if let Presenter::Test(f) = presenter {
        let (w, h) = f.size();
        platform::frame_placed(session, f.address(), w, h, f.flush_counter());
        crate::info!(
            "presenter: test frame for session {session}: {w}x{h} at {:#x} ({} bytes, 0x00RRGGBB rows)",
            f.address(),
            4 * w as usize * h as usize
        );
    }
}

/// Makes `shell`'s desktop live if it is not: laid out at its presenter's
/// size (DEFAULT_SIZE without one), drawn whole there. The console
/// session's gets the local presenter and the keyboard and mouse;
/// another session's none. Where nothing shows desktops (`bare`) it is
/// the window state alone at DEFAULT_SIZE, shown by none, as the server
/// kernel's: nothing is laid out or drawn, no input is started.
fn ensure_live(shell: &Shell, d: &mut Desktop) -> Result<(), NtStatus> {
    if d.s.live {
        return Ok(());
    }
    if let Some(why) = bare() {
        let (w, h) = DEFAULT_SIZE;
        d.s.screen = (i64::from(w), i64::from(h));
        d.s.live = true;
        ANY_LIVE.store(true, core::sync::atomic::Ordering::Relaxed);
        d.bare = Some(why);
        crate::info!(
            "desktop: session {} keeps its windows ({w}x{h}), shown by none ({why})",
            shell.session
        );
        crate::events::emit(
            crate::events::Category::Window,
            "presenter",
            format_args!(
                r#""op":"live","session":{},"presenter":"none","w":{w},"h":{h},"bare":"{why}""#,
                shell.session
            ),
        );
        return Ok(());
    }
    let console = shell.session == super::session::active_console();
    let presenter = if console { local_presenter()? } else { Presenter::None };
    let (w, h) = presenter.size().unwrap_or(DEFAULT_SIZE);
    // The console's desktop is the screen's: its DPI, which is also the
    // session's system DPI (`dpi::choose`). Another session's is 96.
    if console {
        d.s.dpi = dpi::screen();
        d.s.system_dpi = d.s.dpi;
    }
    d.set_screen(w, h)?;
    d.set_minute(platform::system_time() / 600_000_000);
    d.s.live = true;
    ANY_LIVE.store(true, core::sync::atomic::Ordering::Relaxed);
    let kind = presenter.kind();
    note_frame(shell.session, &presenter);
    d.set_presenter(presenter)?;
    if console {
        crate::info!(
            "desktop: session {} is live ({w}x{h}), shown by {}",
            shell.session,
            kind.name()
        );
        platform::local_input();
        // A boot problem the user must know of: C: not kept although the
        // disk holds a volume (`persist::not_kept`), told once.
        if let Some((title, text)) = crate::nt::persist::boot_notice() {
            crate::info!("desktop: session {} told: {title}: {text}", shell.session);
            d.announce(title, &[text]);
        }
    } else {
        crate::info!(
            "desktop: session {} is live ({w}x{h}), shown by {} (the console shows {})",
            shell.session,
            kind.name(),
            super::session::ConsoleShows(super::session::active_console())
        );
    }
    crate::events::emit(
        crate::events::Category::Window,
        "presenter",
        format_args!(
            r#""op":"live","session":{},"presenter":"{}","w":{w},"h":{h}"#,
            shell.session,
            kind.name()
        ),
    );
    Ok(())
}

/// The size of `shell`'s desktop (made live if it was not; DEFAULT_SIZE
/// where nothing shows desktops); None only without the memory to lay it
/// out.
pub fn screen(shell: &Shell) -> Option<(u32, u32)> {
    let mut d = shell.d.lock();
    ensure_live(shell, &mut d).ok()?;
    Some((d.s.screen.0 as u32, d.s.screen.1 as u32))
}

/// Whether shasha's shell (taskbar, start menu, the named window
/// actions) runs on `shell`'s desktop (made live if it was not): not on a
/// bare one (the server profile, no screen and no `presenter=`).
pub fn has_shell(shell: &Shell) -> bool {
    let mut d = shell.d.lock();
    ensure_live(shell, &mut d).is_ok() && d.bare.is_none()
}

/// Whether a desktop session has gone live this boot (a desktop the
/// kernel handover cannot carry yet: ROADMAP R9 "Next" 2, which is why
/// the updater's release then waits for a live handover).
static ANY_LIVE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Whether a desktop session has gone live this boot.
pub fn any_live() -> bool {
    ANY_LIVE.load(core::sync::atomic::Ordering::Relaxed)
}

/// The end of a boot that keeps running (no `qemu_exit`: a machine, not
/// a test): the console session's desktop goes live if no program has
/// made it so, so the screen shows the desktop, its taskbar and start
/// menu answering the keyboard and mouse, instead of the boot splash (or,
/// on virtio-gpu, nothing). A desktop goes live otherwise only when a
/// program first uses it; a boot whose programs are console programs
/// left the splash up. Where nothing shows desktops (`bare`) it stays the
/// window state alone, as before. Says what it did.
pub fn show_console_at_boot_end() {
    let id = super::session::active_console();
    let Some(desk) = super::session::desk(id) else {
        crate::warn!("desktop: the boot ends with no console session ({id}): no desktop shown");
        return;
    };
    let mut d = desk.shell.d.lock();
    if d.s.live {
        crate::info!("desktop: the boot ends with session {id}'s desktop already live");
        return;
    }
    if let Err(e) = ensure_live(&desk.shell, &mut d) {
        crate::warn!("desktop: the boot ends: session {id}'s desktop not shown ({e:?})");
    }
}

/// Runs `f` on the desktop and redraws what it changed. Works the same
/// whatever shows the desktop, or nothing, bare or not.
pub fn with<R>(
    shell: &Shell,
    f: impl FnOnce(&mut Desktop) -> Result<(R, Option<Rect>), NtStatus>,
) -> Result<R, NtStatus> {
    let mut d = shell.d.lock();
    ensure_live(shell, &mut d)?;
    let result = f(&mut d);
    if let Ok((_, Some(area))) = &result {
        d.s.add_damage(*area);
    }
    redraw_damage(&mut d);
    // A window shown, hidden or gone moves the activation: its served
    // owners are told (GALA_WM_ACTIVE).
    let wakes = d.take_wakes();
    drop(d);
    signal(wakes);
    result.map(|(r, _)| r)
}

/// `shell`'s desktop's DPI and system DPI (made live if it was not).
pub fn dpi_of(shell: &Shell) -> Option<(u32, u32)> {
    let mut d = shell.d.lock();
    ensure_live(shell, &mut d).ok()?;
    Some((d.s.dpi, d.s.system_dpi))
}

/// `shell`'s desktop shows at `dpi` from now on (the console's: the
/// screen's, `dpi::set`): windows drawn at a fixed DPI are stretched by
/// the new scale, per-monitor-aware ones' programs told. How many of
/// each; STATUS_NOT_SUPPORTED for a desktop the screen does not show.
pub fn set_dpi(shell: &Shell, dpi: u32, source: u32) -> Result<(usize, usize), NtStatus> {
    if shell.session != super::session::active_console() {
        return Err(NtStatus::NOT_SUPPORTED);
    }
    dpi::set(dpi, source);
    with(shell, |d| Ok((d.s.set_dpi(dpi), None)))
}

/// Attaches a presenter of `kind` to `shell`'s desktop (GalaSession):
/// it goes live if it was not, a Test frame is `size` (else the
/// desktop's size; the desktop takes the presenter's size, keeping its
/// windows' places) and the desktop is drawn whole there. The old
/// presenter goes (a Test frame is freed). Returns the kind it replaced.
/// Console on another session than the one the console shows is a
/// console switch (`switch_console`). Where nothing shows desktops
/// (`bare`) only none is accepted (what shows it already; the desktop
/// goes live); STATUS_NOT_SUPPORTED for the
/// others there, for Console without a screen or on session 0;
/// STATUS_NO_MEMORY for a frame.
pub fn attach(shell: &Shell, kind: Kind, size: Option<(u32, u32)>) -> Result<Kind, NtStatus> {
    if let Some(why) = bare() {
        if kind != Kind::None {
            crate::warn!(
                "desktop: session {} cannot be shown by {}: {why}",
                shell.session,
                kind.name()
            );
            return Err(NtStatus::NOT_SUPPORTED);
        }
        let mut d = shell.d.lock();
        ensure_live(shell, &mut d)?;
        return Ok(Kind::None);
    }
    if kind == Kind::Console {
        if platform::screen_size().is_none() {
            return Err(NtStatus::NOT_SUPPORTED);
        }
        if shell.session != super::session::active_console() {
            return switch_console(shell);
        }
    }
    let current = {
        let mut d = shell.d.lock();
        ensure_live(shell, &mut d)?;
        (d.s.screen.0 as u32, d.s.screen.1 as u32)
    };
    // A frame (megabytes) is made outside the desktop's lock.
    let presenter = match kind {
        Kind::None => Presenter::None,
        Kind::Console => Presenter::Console,
        Kind::Test => {
            let (w, h) = size.unwrap_or(current);
            Presenter::Test(Frame::new(w, h).ok_or(NtStatus::NO_MEMORY)?)
        }
        Kind::Remote => {
            let (w, h) = size.unwrap_or(current);
            Presenter::Remote(Frame::new(w, h).ok_or(NtStatus::NO_MEMORY)?)
        }
    };
    note_frame(shell.session, &presenter);
    let mut d = shell.d.lock();
    let old = d.set_presenter(presenter)?;
    // The last frame's reader's, not the new one's (it registers again).
    let listener = d.damage_listener.take();
    let (w, h) = d.s.screen;
    let ended = d.take_assist_ended();
    drop(d);
    note_assist_ended(shell.session, ended);
    let was = old.kind();
    // The old frame is freed outside the lock.
    drop(old);
    drop(listener);
    crate::info!(
        "desktop: session {} is now shown by {} ({w}x{h}; was {})",
        shell.session,
        kind.name(),
        was.name()
    );
    crate::events::emit(
        crate::events::Category::Window,
        "presenter",
        format_args!(
            r#""op":"attach","session":{},"presenter":"{}","was":"{}","w":{w},"h":{h}"#,
            shell.session,
            kind.name(),
            was.name()
        ),
    );
    Ok(was)
}

/// A notification area icon as data (a kernel handover).
#[derive(Debug, PartialEq, Eq)]
pub struct CarriedIcon {
    pub owner: u64,
    pub hwnd: u64,
    pub uid: u32,
    pub guid: Option<[u8; 16]>,
    pub callback: u32,
    pub version: u32,
    pub hidden: bool,
    pub show_tip: bool,
    pub icon: Vec<u32>,
    pub tip: Vec<u16>,
}

/// A session's desktop as data, for a kernel handover (ARCHITECTURE
/// "Desktops across a handover"): its window state and what of shasha's
/// own the user would miss: the pointer's place, the programs started
/// from the start menu (by name: the next build's list may differ), the
/// notification area's icons, and what showed it when it was not the
/// console's (the console's is the local presenter, the next kernel's
/// `presenter=` or screen). Not carried: the start menu and the
/// taskbar's menu (closed), the card and a balloon (gone), the keys held
/// (released, `winstate::State::carry`), the Wi-Fi flyout.
#[derive(Debug, PartialEq, Eq)]
pub struct CarriedShell<O> {
    pub state: super::winstate::Carried<O>,
    pub pointer: (i64, i64),
    /// Their names (PROGRAMS' `name`), most recent first.
    pub recent: Vec<Vec<u8>>,
    pub tray: Vec<CarriedIcon>,
    pub tray_focus: Option<(u64, u32)>,
    /// What showed it (Kind's number) and its frame's size.
    pub presenter: (u32, u32, u32),
    /// The remote frame's reader's event (SESSION_DAMAGE's: rdpsrv's),
    /// set again for it after the handover.
    pub damage_listener: Option<O>,
}

impl<O> CarriedShell<O> {
    /// The same with every object turned into a `P`.
    pub fn map<P>(
        self,
        mut f: impl FnMut(O) -> Result<P, NtStatus>,
    ) -> Result<CarriedShell<P>, NtStatus> {
        Ok(CarriedShell {
            state: self.state.map(&mut f)?,
            pointer: self.pointer,
            recent: self.recent,
            tray: self.tray,
            tray_focus: self.tray_focus,
            presenter: self.presenter,
            damage_listener: self.damage_listener.map(f).transpose()?,
        })
    }
}

/// Why a desktop cannot be carried now: something under way that the
/// next kernel would not know how to finish (`Shell::carry`).
/// What a kernel handover would refuse now on the desktops, asked before
/// one is (the updater's status, `update_calls::wait_reason`): a busy
/// console window (`conhost::carry_refusal`), a desktop's state
/// (`carry_refusal`: a button held, an install under way). None when
/// nothing is; the handover checks again with everything stopped (what
/// programs hold, such as a job or a desktop a program made, only it can
/// tell).
pub fn handover_refusal() -> Option<&'static str> {
    if let Some(why) = super::conhost::carry_refusal() {
        return Some(why);
    }
    // Without the memory to list them the handover finds out itself.
    let desks = super::session::desks().ok()?;
    for desk in desks.iter() {
        let d = desk.shell.d.lock();
        if d.s.live
            && let Some(why) = carry_refusal(&d)
        {
            return Some(why);
        }
    }
    None
}

pub fn carry_refusal(d: &Desktop) -> Option<&'static str> {
    if d.buttons != 0 || d.drag.is_some() || d.resize.is_some() {
        return Some("a mouse button held down on the desktop");
    }
    if d.touches.down.iter().any(Option::is_some) {
        return Some("a finger on the touch screen");
    }
    if d.consent.is_some() || d.consent_answer.is_some() {
        return Some("UAC's consent prompt up");
    }
    if !d.installs.is_empty() || !d.installers.is_empty() || !d.progress.is_empty() {
        return Some("an install under way from the start menu");
    }
    if d.launch.is_some() || d.linux_launch.is_some() || d.wifi.launch.is_some() {
        return Some("a program the start menu is starting");
    }
    // The Wi-Fi agent and its icon are carried (`carry_wifi`); the
    // flyout open, or a password it holds for `gala wifi connect`, are
    // not (each is short-lived).
    if d.wifi.flyout.is_some() || d.wifi.secret.is_some() {
        return Some("the network flyout open on the taskbar");
    }
    // An agent that has not said what to show is still starting (its
    // first state comes within moments of its start).
    if d.wifi.agent.is_some() && d.wifi.state.is_none() {
        return Some("the Wi-Fi agent starting (its first state not shown yet)");
    }
    // An assistance under way is carried (`carry_assist`, ASSIST); one
    // that ended and whose end is not logged yet is not: its line would
    // be lost (the next poll logs it).
    if d.assist_ended.is_some() {
        return Some("a remote assistance that just ended (its end not logged yet)");
    }
    None
}

/// The remote assistance under way on `shell`'s desktop, as a handover
/// carries it (`handover::assist`): who helps, the frame's size and the
/// frames shown so far. Its pixels are the screen's, drawn again.
pub fn carry_assist(shell: &Shell) -> Option<(AssistName, (u32, u32), u64)> {
    let d = shell.d.lock();
    d.assist.as_ref().map(|a| (a.name(), a.frame.size(), a.frame.flushes()))
}

/// A carried remote assistance goes on (the next kernel, after the
/// desktop is made live): the helper's frame made again at the same size,
/// drawn whole with the banner, its count going on from `flushes`, so
/// the RDP server's next SESSION_DAMAGE is the whole screen. Err says why
/// it cannot (the assistance then ends, logged: the RDP server finds it
/// gone and closes the connection, as after the owner's End).
pub fn resume_assist(
    shell: &Shell,
    helper: &str,
    size: (u32, u32),
    flushes: u64,
) -> Result<(), &'static str> {
    {
        let d = shell.d.lock();
        if !d.s.live {
            return Err("the desktop is not live in this kernel");
        }
        if d.presenter.kind() != Kind::Console {
            return Err("the console's screen does not show the desktop in this kernel");
        }
        if (i64::from(size.0), i64::from(size.1)) != d.s.screen {
            return Err("the screen's size changed across the handover");
        }
    }
    let frame = Frame::new(size.0, size.1).ok_or("no memory for the helper's frame")?;
    frame.continue_flushes(flushes);
    let a = assist::Assist::new(frame, helper);
    let mut d = shell.d.lock();
    let begun = d.begin_assist(a);
    let wakes = d.take_wakes();
    drop(d);
    signal(wakes);
    match begun {
        Ok(()) => {
            crate::events::emit(
                crate::events::Category::Window,
                "assist",
                format_args!(
                    r#""op":"resume","session":{},"helper":"{helper}","w":{},"h":{}"#,
                    shell.session, size.0, size.1
                ),
            );
            Ok(())
        }
        Err((NtStatus::DEVICE_BUSY, _)) => Err("someone else is helping already"),
        Err(_) => Err("the console moved or the screen changed meanwhile"),
    }
}

/// Logs a carried assistance that could not go on (`resume_assist`'s
/// reason), as an ended one is.
pub fn note_assist_lost(session: u32, helper: &str, why: &str) {
    crate::warn!(
        "desktop: session {session}: remote assistance of {helper} ended: {why} (at the kernel \
         handover); the RDP server closes its connection"
    );
    crate::events::emit(
        crate::events::Category::Window,
        "assist",
        format_args!(r#""op":"end","session":{session},"helper":"{helper}","why":"{why}""#),
    );
}

impl Shell {
    /// The desktop as data (every program stopped): None when it is not
    /// live (it has no windows); Err with why it cannot be carried now.
    pub fn carry(&self) -> Result<Option<CarriedShell<ObjectRef>>, &'static str> {
        let nomem = "out of memory";
        let d = self.d.lock();
        if !d.s.live {
            return Ok(None);
        }
        if let Some(why) = carry_refusal(&d) {
            return Err(why);
        }
        let state = d.s.carry().map_err(|e| match e {
            super::winstate::NotCarried::Served(_) => {
                "a Linux program's windows (served by the Wayland server)"
            }
            super::winstate::NotCarried::NoMemory => nomem,
        })?;
        let mut recent = Vec::new();
        for &i in d.recent.iter().filter(|&&i| i != usize::MAX) {
            if let Some(p) = PROGRAMS.get(i) {
                let mut name = Vec::new();
                name.try_extend_from_slice(p.name.as_bytes()).map_err(|_| nomem)?;
                recent.try_push(name).map_err(|_| nomem)?;
            }
        }
        let mut tray = Vec::new();
        for i in &d.tray.icons {
            let mut icon = Vec::new();
            icon.try_extend_from_slice(&i.icon).map_err(|_| nomem)?;
            let mut tip = Vec::new();
            tip.try_extend_from_slice(&i.tip).map_err(|_| nomem)?;
            tray.try_push(CarriedIcon {
                owner: i.owner,
                hwnd: i.hwnd,
                uid: i.uid,
                guid: i.guid,
                callback: i.callback,
                version: i.version,
                hidden: i.hidden,
                show_tip: i.show_tip,
                icon,
                tip,
            })
            .map_err(|_| nomem)?;
        }
        let (w, h) = d.presenter.size().unwrap_or((0, 0));
        Ok(Some(CarriedShell {
            state,
            pointer: d.pointer,
            recent,
            tray,
            tray_focus: d.tray.focus,
            presenter: (d.presenter.kind() as u32, w, h),
            damage_listener: d.damage_listener.clone(),
        }))
    }
}

/// Takes a carried desktop (the next kernel, before the programs' threads
/// start): its windows, their pixels and input, then made live as
/// `ensure_live` makes a desktop live (the console's shown by the local
/// presenter, with the keyboard and mouse), shown whole, and, for another
/// session, given back a frame of the kind and size that showed it. The
/// owners with input waiting are woken. Returns how many windows it has.
pub fn adopt(shell: &Shell, c: CarriedShell<ObjectRef>) -> Result<usize, NtStatus> {
    let nomem = |_| NtStatus::NO_MEMORY;
    let (kind, fw, fh) = c.presenter;
    let windows = c.state.windows.len();
    let layers = c.state.layers.layers.len();
    let wakes = {
        let mut d = shell.d.lock();
        d.s.adopt(c.state)?;
        if layers > 0 {
            // What GalaWindowCompose and the window calls look at before
            // taking the desktop's lock.
            shell.layered.store(true, Ordering::Release);
        }
        // Made live here, at its presenter's size; the windows keep
        // their places (set_screen keeps them).
        d.s.live = false;
        ensure_live(shell, &mut d)?;
        let (sw, sh) = d.s.screen;
        d.pointer = (c.pointer.0.clamp(0, (sw - 1).max(0)), c.pointer.1.clamp(0, (sh - 1).max(0)));
        let mut recent = [usize::MAX; 4];
        for (slot, name) in recent.iter_mut().zip(&c.recent) {
            if let Some(i) = PROGRAMS.iter().position(|p| p.name.as_bytes() == name.as_slice()) {
                *slot = i;
            }
        }
        d.recent = recent;
        let mut icons = Vec::new();
        for i in c.tray {
            icons
                .try_push(tray::Icon {
                    owner: i.owner,
                    hwnd: i.hwnd,
                    uid: i.uid,
                    guid: i.guid,
                    callback: i.callback,
                    version: i.version,
                    hidden: i.hidden,
                    show_tip: i.show_tip,
                    icon: i.icon,
                    tip: i.tip,
                })
                .map_err(nomem)?;
        }
        d.tray.icons = icons;
        d.tray.focus = c.tray_focus;
        d.tray_changed();
        d.taskbar_dirty = true;
        d.refresh();
        let (w, h) = d.s.screen;
        d.s.damage.clear();
        redraw(&mut d, Rect { x: 0, y: 0, w, h });
        d.take_wakes()
    };
    signal(wakes);
    let other = shell.session != super::session::active_console();
    match Kind::from_number(u64::from(kind)) {
        Some(k @ (Kind::Test | Kind::Remote)) if other && fw > 0 && fh > 0 && !is_bare() => {
            attach(shell, k, Some((fw, fh)))?;
        }
        _ => {}
    }
    // The frame's reader (rdpsrv, carried too) is woken by its event as
    // before: given again after the attach (which forgets a reader's
    // event) and set, the frame being whole damage now. Without it the
    // reader would sleep on an event nothing sets.
    if let Some(listener) = c.damage_listener {
        super::wait::set_signal(&listener, 1);
        // The one it replaces (none but after a console attach) goes
        // outside the lock, as `attach`'s does.
        let _was = shell.d.lock().damage_listener.replace(listener);
        crate::info!(
            "desktop: session {}: the frame's reader's event (SESSION_DAMAGE) given back and set",
            shell.session
        );
    }
    Ok(windows)
}

/// Serializes console switches (lock order: before any desktop's lock).
static SWITCH: IrqMutex<()> = IrqMutex::new(());

/// The console switch (fast user switching; `gala attach`, GalaSession's
/// SESSION_PRESENT with Console): the screen, the keyboard and the mouse
/// go to `to`'s desktop, which goes live if it was not and is drawn whole
/// on the screen; the desktop the console showed is shown by nothing
/// from then on and keeps its windows. ActiveConsoleId
/// (WTSGetActiveConsoleSessionId) follows: 0xFFFFFFFF while the switch is
/// under way, then `to`'s id. Returns what showed `to` before.
/// STATUS_NOT_SUPPORTED for session 0 (never on the console: session 0
/// isolation) and where nothing shows desktops (`bare`); on a failure (no
/// memory to lay `to` out at the screen's size) the console stays where
/// it was.
pub fn switch_console(to: &Shell) -> Result<Kind, NtStatus> {
    use super::session;
    if to.session == session::SERVICES || bare().is_some() {
        return Err(NtStatus::NOT_SUPPORTED);
    }
    let _switching = SWITCH.lock();
    let from_id = session::active_console();
    // `to` goes live first, shown by nothing (not the console's yet): a
    // failure here leaves the console as it was.
    {
        let mut d = to.d.lock();
        ensure_live(to, &mut d)?;
    }
    let from = session::desk(from_id);
    // No session is on the console while it moves: input is dropped.
    session::set_active_console(session::NO_CONSOLE);
    let left = from.as_ref().map(|f| move_console(&f.shell, None));
    let result = move_console(to, Some(Presenter::Console));
    let was = match result {
        Ok(was) => was,
        Err(e) => {
            // Back where it was.
            if let (Some(f), Some(Ok(Kind::Console))) = (from.as_ref(), left) {
                let _ = move_console(&f.shell, Some(Presenter::Console));
            }
            session::set_active_console(from_id);
            crate::warn!(
                "desktop: the console could not move from {} to session {}: {:#010x}; it stays",
                session::ConsoleShows(from_id),
                to.session,
                e.0
            );
            return Err(e);
        }
    };
    session::set_active_console(to.session);
    let (w, h) = query(to).2;
    let kept = from.as_ref().map_or(0, |f| f.shell.counts().0);
    crate::info!(
        "desktop: the console now shows session {} ({w}x{h}; was {}, which keeps its {kept} windows shown by none)",
        to.session,
        session::ConsoleShows(from_id),
    );
    crate::events::emit(
        crate::events::Category::Window,
        "presenter",
        format_args!(
            r#""op":"console","session":{},"from":{},"was":"{}","kept":{kept},"w":{w},"h":{h}"#,
            to.session,
            if from_id == session::NO_CONSOLE { -1 } else { i64::from(from_id) },
            was.name()
        ),
    );
    Ok(was)
}

/// One half of a console switch, under `shell`'s lock alone: `to` Some,
/// the desktop is shown by it from now on (the console arrives); None,
/// the console leaves (held buttons and keys are let go, then nothing
/// shows it: a desktop shown by something else keeps that). Returns what
/// showed it before.
fn move_console(shell: &Shell, to: Option<Presenter>) -> Result<Kind, NtStatus> {
    let mut d = shell.d.lock();
    let was = d.presenter.kind();
    let old = match to {
        Some(p) => d.set_presenter(p)?,
        None => {
            if !d.s.live || was != Kind::Console {
                return Ok(was);
            }
            for r in d.leave_console() {
                redraw(&mut d, r);
            }
            d.set_presenter(Presenter::None)?
        }
    };
    let wakes = d.take_wakes();
    let ended = d.take_assist_ended();
    drop(d);
    note_assist_ended(shell.session, ended);
    // A Test frame it replaced is freed outside the lock.
    drop(old);
    signal(wakes);
    Ok(was)
}

/// What a session's desktop is (GalaSession's query): what shows it,
/// whether it is live, its size (0 x 0 before) and its windows; nothing
/// is made live.
pub fn query(shell: &Shell) -> (Kind, bool, (u32, u32), usize) {
    let d = shell.d.lock();
    (d.presenter.kind(), d.s.live, (d.s.screen.0 as u32, d.s.screen.1 as u32), d.s.windows.len())
}

/// The area of the Remote frame showing `shell`'s desktop that changed
/// since the last call (GalaSession's SESSION_DAMAGE; None: nothing), the
/// frame's size and its flush count; under remote assistance, the
/// helper's frame's (`start_assist`). STATUS_INVALID_DEVICE_STATE when
/// neither is there. `listener`, if given, is set from then on whenever
/// the frame gets damage (`redraw`), in place of any before; a desktop
/// keeps it until another comes or a presenter is attached.
pub fn take_damage(shell: &Shell, listener: Option<ObjectRef>) -> Result<Damage, NtStatus> {
    let (damage, ended) = {
        let mut guard = shell.d.lock();
        let d = &mut *guard;
        if listener.is_some() {
            d.damage_listener = listener;
        }
        let ended = d.take_assist_ended();
        let f = match (&mut d.presenter, d.assist.as_mut()) {
            (Presenter::Remote(f), _) => Some(f),
            (Presenter::Console, Some(a)) => Some(&mut a.frame),
            _ => None,
        };
        (f.map(|f| Damage { area: f.take_damage(), size: f.size(), flushes: f.flushes() }), ended)
    };
    note_assist_ended(shell.session, ended);
    damage.ok_or(NtStatus::INVALID_DEVICE_STATE)
}

/// Remote assistance (`assist`; GalaSession's SESSION_ASSIST) begins on
/// `shell`'s desktop, which the console shows: `helper` sees it (a frame
/// of the screen's size that SESSION_DAMAGE and SESSION_FRAME read, drawn
/// whole first) and controls it (SESSION_INPUT), and a banner on the
/// screen says so until the owner's End, `end_assist`, or the console
/// leaving the desktop ends it. The screen's size.
/// STATUS_INVALID_DEVICE_STATE unless the Console presenter shows the
/// desktop (a Remote one is a session of the helper's own),
/// STATUS_DEVICE_BUSY while someone else is helping already,
/// STATUS_NO_MEMORY for the frame.
pub fn start_assist(shell: &Shell, helper: &str) -> Result<(u32, u32), NtStatus> {
    let began = crate::nt::platform::monotonic_ns();
    let size = {
        let d = shell.d.lock();
        if !d.s.live || d.presenter.kind() != Kind::Console {
            return Err(NtStatus::INVALID_DEVICE_STATE);
        }
        (d.s.screen.0 as u32, d.s.screen.1 as u32)
    };
    // A frame (megabytes) is made outside the desktop's lock.
    let frame = Frame::new(size.0, size.1).ok_or(NtStatus::NO_MEMORY)?;
    let a = assist::Assist::new(frame, helper);
    let name = a.name();
    let helper = name.as_str();
    let mut d = shell.d.lock();
    let begun = d.begin_assist(a);
    let wakes = d.take_wakes();
    drop(d);
    signal(wakes);
    if let Err((e, a)) = begun {
        if let Some(other) = a {
            crate::warn!(
                "desktop: session {}: remote assistance for {helper} refused: {} is helping already",
                shell.session,
                other.as_str()
            );
        }
        return Err(e);
    }
    crate::info!(
        "desktop: session {}: remote assistance: {helper} sees and controls this desktop ({}x{}, its first frame \
         drawn in {} ms); the banner's End ends it",
        shell.session,
        size.0,
        size.1,
        crate::nt::platform::monotonic_ns().saturating_sub(began) / 1_000_000
    );
    crate::events::emit(
        crate::events::Category::Window,
        "assist",
        format_args!(
            r#""op":"start","session":{},"helper":"{helper}","w":{},"h":{}"#,
            shell.session, size.0, size.1
        ),
    );
    Ok(size)
}

/// The remote assistance on `shell`'s desktop ends (its RDP connection
/// closed: `why`); whether there was one.
pub fn end_assist(shell: &Shell, why: &'static str) -> bool {
    let mut d = shell.d.lock();
    d.end_assist(why);
    redraw_damage(&mut d);
    let ended = d.take_assist_ended();
    drop(d);
    let was = ended.is_some();
    note_assist_ended(shell.session, ended);
    was
}

/// Logs (and frees, outside the desktop's lock) an assistance that
/// ended.
fn note_assist_ended(session: u32, ended: Option<(assist::Assist, &'static str)>) {
    let Some((a, why)) = ended else { return };
    crate::info!(
        "desktop: session {session}: remote assistance of {} ended: {why} ({} frames shown)",
        a.helper(),
        a.frame.flushes()
    );
    crate::events::emit(
        crate::events::Category::Window,
        "assist",
        format_args!(r#""op":"end","session":{session},"helper":"{}","why":"{why}""#, a.helper()),
    );
}

/// What `take_damage` gives.
pub struct Damage {
    pub area: Option<Rect>,
    pub size: (u32, u32),
    pub flushes: u64,
}

/// Copies area `r` of the Test or Remote frame that shows `shell`'s
/// desktop into `out` (row after row; GalaSession): the frame's size and
/// flush count. STATUS_INVALID_DEVICE_STATE when no such frame shows it,
/// STATUS_INVALID_PARAMETER when `r` is not inside the frame.
pub fn read_frame(shell: &Shell, r: Rect, out: &mut [u32]) -> Result<((u32, u32), u64), NtStatus> {
    let d = shell.d.lock();
    let f = match (d.presenter.frame(), &d.assist) {
        (Some(f), _) => f,
        (None, Some(a)) if d.presenter.kind() == Kind::Console => &a.frame,
        _ => return Err(NtStatus::INVALID_DEVICE_STATE),
    };
    if !f.read(r, out) {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    Ok((f.size(), f.flushes()))
}

/// A process ended: its windows go (shown or not), and a tile waiting
/// for a word from it will get none (`installers_gone`: the install's
/// `gala install` was killed, or faulted before it could report).
pub fn process_ended(shell: &Shell, owner: u64) {
    let mut d = shell.d.lock();
    if !d.s.live {
        // No windows yet; an agent that ended is still no agent (a
        // handover would look for it among the programs).
        if d.wifi.agent == Some(owner) {
            d.wifi.agent = None;
            d.wifi.state = None;
            drop(d);
            crate::warn!(
                "desktop: session {}: the wifi agent (pid {owner}) ended before the desktop \
                 showed",
                shell.session
            );
        }
        return;
    }
    d.destroy_owned(owner);
    d.installers_gone(&[owner]);
    let agent = d.wifi.agent == Some(owner);
    if agent {
        d.wifi_agent_gone();
    }
    // A password whose process ended without asking for it goes.
    let secret = d.wifi.secret.as_ref().is_some_and(|s| s.pid == Some(owner));
    if secret {
        d.wifi.secret = None;
    }
    tell_quiet(&mut d);
    redraw_damage(&mut d);
    let wakes = d.take_wakes();
    drop(d);
    signal(wakes);
    if agent {
        crate::warn!(
            "desktop: session {}: the wifi agent (pid {owner}) ended: the network icon goes",
            shell.session
        );
    }
    if secret {
        crate::warn!(
            "desktop: wifi: pid {owner} ended without taking the flyout's password: wiped"
        );
    }
}

/// Mouse input: the pointer moved by (dx, dy) with `buttons` held (bit 0
/// left, 1 right, 2 middle), to the desktop the console shows. Nothing
/// before that desktop is live, nor during a console switch.
/// Returns the session and the program its start menu asked to start, if
/// any.
pub fn pointer_event(dx: i64, dy: i64, buttons: u8) -> Option<(u32, Launch)> {
    let desk = console()?;
    pointer_on(&desk.shell, buttons, |d| d.pointer(dx, dy, buttons))
        .map(|p| (desk.shell.session, p))
}

/// An absolute pointer (a tablet) at (x, y), each 0..=65535 over the
/// screen, with `buttons` held, to the desktop the console shows (as
/// `pointer_event`).
pub fn pointer_abs(x: u16, y: u16, buttons: u8) -> Option<(u32, Launch)> {
    let desk = console()?;
    pointer_on(&desk.shell, buttons, |d| {
        let (x, y) = d.to_screen(x, y);
        d.pointer_at(x, y, buttons)
    })
    .map(|p| (desk.shell.session, p))
}

/// A touch screen's contact `id` went down, moved or lifted at (x, y),
/// each 0..=65535 over the screen, on the desktop the console shows
/// (`touch`). Returns what its start menu asked to start, as
/// `pointer_event`.
pub fn touch_event(
    id: u32,
    x: u16,
    y: u16,
    phase: crate::usb::hid::Phase,
) -> Option<(u32, Launch)> {
    let desk = console()?;
    let opens = u8::from(phase == crate::usb::hid::Phase::Down);
    let mut first = None;
    let launch = pointer_on(&desk.shell, opens, |d| {
        let (x, y) = d.to_screen(x, y);
        let before = d.touches().downs;
        let damage = d.touch(id, x, y, phase);
        let t = d.touches();
        if before == 0 && t.downs == 1 {
            first = t.down.iter().flatten().find(|c| c.contact == id).copied();
        }
        damage
    });
    // The first contact down since boot, and where it went: what a touch
    // that reached nothing is read against (each contact's down and lift
    // are `events=window`'s `touch`).
    if let Some(c) = first {
        crate::info!(
            "desktop: first touch: contact {} down at ({}, {}) as pointer {}{}, to {:?}",
            c.contact,
            c.at.0,
            c.at.1,
            c.pointer,
            if c.primary { " (primary)" } else { "" },
            c.target
        );
    }
    launch.map(|p| (desk.shell.session, p))
}

/// Mouse input to `shell`'s desktop: `go` moves the pointer (relative,
/// the mouse's; absolute, injected) with `buttons` held. The program its
/// start menu asked to start, if any.
fn pointer_on(
    shell: &Shell,
    buttons: u8,
    go: impl FnOnce(&mut Desktop) -> Vec<Rect>,
) -> Option<Launch> {
    // Which programs exist and what the Linux section lists (outside the
    // desktop's lock: the file system, the registry), when a press may
    // open the menu.
    let opens = buttons & 1 != 0 && !shell.d.lock().menu_open();
    let (available, n) = if opens { available_programs() } else { NO_TILES };
    let listing = if opens { Some(linux_listing()) } else { None };
    let mut d = shell.d.lock();
    // No pointer moves on a bare desktop.
    if !d.s.live || d.bare.is_some() {
        return None;
    }
    if !d.menu_open() {
        if opens {
            d.set_programs(&available[..n]);
        }
        if let Some(listing) = listing {
            d.set_linux(listing);
        }
    }
    let bar_menu = d.bar_menu.is_some();
    let damage = go(&mut d);
    tell_pointer(&mut d);
    for r in damage {
        redraw(&mut d, r);
    }
    let launch = d.take_launch();
    if bar_menu && launch.and_then(Launch::program).is_some_and(|p| p.name == TASK_MANAGER) {
        crate::info!("desktop: taskbar menu: {TASK_MANAGER}");
    }
    let prefs = d.take_prefs();
    let wakes = d.take_wakes();
    let posts = d.take_tray_posts();
    let answer = d.take_consent_answer();
    let wifi_log = d.wifi.take_log();
    let ended = d.take_assist_ended();
    drop(d);
    note_assist_ended(shell.session, ended);
    signal(wakes);
    tell_wifi(shell.session, wifi_log);
    tell_tray(shell, posts);
    if let Some((id, yes)) = answer {
        super::elevate::answered(id, yes, "a click");
    }
    if let Some(p) = prefs {
        save_prefs(p);
    }
    launch
}

/// Shows UAC's consent prompt for request `id` (`nt::elevate`), the
/// program at `path`, on `shell`'s desktop, which goes live if it was
/// not. Only a desktop the console shows can show it: its keyboard and
/// mouse are what answer (STATUS_NOT_SUPPORTED where nothing shows
/// desktops, `bare`; STATUS_INVALID_DEVICE_STATE where a Test presenter
/// or nothing shows this one).
pub fn show_consent(shell: &Shell, id: u64, path: &str) -> Result<(), NtStatus> {
    let mut d = shell.d.lock();
    ensure_live(shell, &mut d)?;
    if d.bare.is_some() || d.s.screen.0 == 0 {
        return Err(NtStatus::NOT_SUPPORTED);
    }
    if d.presenter.kind() != Kind::Console {
        return Err(NtStatus::INVALID_DEVICE_STATE);
    }
    d.open_consent(id, path);
    redraw_damage(&mut d);
    let wakes = d.take_wakes();
    drop(d);
    signal(wakes);
    Ok(())
}

/// Takes request `id`'s consent prompt off `shell`'s desktop, unanswered
/// (whether it was up).
pub fn hide_consent(shell: &Shell, id: u64) -> bool {
    let mut d = shell.d.lock();
    let hidden = d.close_consent(id);
    if hidden {
        d.refresh();
        redraw_damage(&mut d);
    }
    hidden
}

/// Input a Test presenter brings to its desktop (GalaSession's
/// SESSION_INPUT: screen checks without the PS/2 devices).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Injected {
    /// The pointer to (x, y) with these buttons held (bit 0 left, 1 right).
    Pointer { x: i64, y: i64, buttons: u8 },
    /// A key down or up (virtual key, scan code, E0-prefixed).
    Key { vk: u8, scan: u8, extended: bool, down: bool },
    /// The wheel turned (positive away from the user).
    Wheel(i64),
}

/// Brings `input` to `shell`'s desktop as the keyboard and mouse would,
/// when a Test or Remote presenter shows it: STATUS_INVALID_DEVICE_STATE otherwise
/// (the console's desktop gets the PS/2 devices, one shown by nothing
/// gets nothing), STATUS_ACCESS_DENIED while UAC's consent prompt is up.
/// Returns the program its start menu asked to start.
pub fn inject(shell: &Shell, input: Injected) -> Result<Option<Launch>, NtStatus> {
    {
        let d = shell.d.lock();
        let assisted = d.assist.is_some() && d.presenter.kind() == Kind::Console;
        if !d.s.live || !(d.presenter.kind().has_frame() || assisted) {
            return Err(NtStatus::INVALID_DEVICE_STATE);
        }
        // Only the keyboard and mouse answer UAC's prompt: no program
        // may (Windows' secure desktop). STATUS_ACCESS_DENIED, logged.
        // A Remote presenter's input is its client's keyboard and mouse
        // (the RDP server brings them), which do; a helper's (remote
        // assistance) does not: the owner answers on their own screen.
        if let Some(id) = d.consent_shown().filter(|_| d.presenter.kind() != Kind::Remote) {
            drop(d);
            crate::warn!(
                "desktop: session {}: injected input refused: the elevation prompt (request {id}) is up",
                shell.session
            );
            return Err(NtStatus::ACCESS_DENIED);
        }
    }
    Ok(match input {
        Injected::Pointer { x, y, buttons } => {
            pointer_on(shell, buttons, |d| d.pointer_at(x, y, buttons))
        }
        Injected::Key { vk, scan, extended, down } => key_on(shell, vk, scan, extended, down),
        Injected::Wheel(notches) => {
            wheel_on(shell, notches);
            None
        }
    })
}

/// A tile's name under its icon, centred: on `lines` lines (2, broken
/// at a space, when it is wider than the tile, as Windows' start menu
/// does; 1 while a progress bar has the second line, which cuts a long
/// name short); what still does not fit ends with "...".
fn tile_name(c: &mut Canvas, r: Rect, name: &str, lines: usize) {
    let room = r.w - 8;
    let fits = |t: &str| Font::Ui12.measure(t.chars()) <= room;
    let (first, second) = match name.find(' ') {
        Some(space) if !fits(name) => {
            // The longest first line that fits, else the first word.
            let at = name.rmatch_indices(' ').map(|(i, _)| i).find(|&i| fits(&name[..i]));
            let at = at.unwrap_or(space);
            (&name[..at], name[at..].trim_start())
        }
        _ => (name, ""),
    };
    for &(line, y) in [(first, r.y + 48), (second, r.y + 63)].iter().take(lines) {
        if line.is_empty() {
            continue;
        }
        let w = Font::Ui12.measure(line.chars()).min(room);
        c.text(r.x + (r.w - w) / 2, y, line.chars(), TEXT, Font::Ui12, r.x + r.w - 4);
    }
}

/// A tile's progress bar, in the row under its name: the track, and
/// `percent` of it filled (red when the install failed, so that a tile
/// waiting for another click says so).
fn progress_bar(c: &mut Canvas, r: Rect, percent: u8, color: u32) {
    let (bx, by, bw) = (r.x + 12, r.y + 68, r.w - 24);
    c.round_rect(bx, by, bw, 4, 2, 0x00_d0_d5_dc, 0x00_d0_d5_dc, 255);
    let fill = bw * i64::from(percent) / 100;
    if fill > 0 {
        c.round_rect(bx, by, fill.max(4), 4, 2, color, color, 255);
    }
}

/// The colour of a tile's bar: the accent while the install is going
/// on, red when it failed, grey when it went quiet (the question-mark
/// badge on the icon says which of the two).
fn bar_color(s: pkg::Progress) -> u32 {
    match s {
        pkg::Progress::Failed(_) => CLOSE_HOVER,
        pkg::Progress::Lost(_) => TEXT_DIM,
        _ => ACCENT,
    }
}

/// The same for a distribution's install.
fn linux_bar_color(p: linux::Progress) -> u32 {
    match p {
        linux::Progress::Failed => CLOSE_HOVER,
        linux::Progress::Lost(_) => TEXT_DIM,
        _ => ACCENT,
    }
}

/// The mark of an install that went quiet (`pkg::Progress::Lost`): a
/// round grey badge with a white question mark, where the download
/// badge sits, over an icon drawn grey. Drawn by hand: no font is read
/// at this size.
fn question_badge(c: &mut Canvas, x: i64, y: i64) {
    c.round_rect(x - 1, y - 1, 18, 18, 9, MENU_COLOR, MENU_COLOR, 255);
    c.round_rect(x, y, 16, 16, 8, TEXT_DIM, TEXT_DIM, 255);
    let white = 0x00ff_ffff;
    // The hook over the stem, then the dot under it.
    for i in 5..11 {
        c.put(x + i, y + 4, white, 255);
    }
    for j in 5..7 {
        c.put(x + 9, y + j, white, 255);
        c.put(x + 10, y + j, white, 255);
    }
    c.put(x + 8, y + 7, white, 255);
    c.put(x + 9, y + 7, white, 255);
    for j in 8..10 {
        c.put(x + 7, y + j, white, 255);
        c.put(x + 8, y + j, white, 255);
    }
    c.put(x + 7, y + 11, white, 255);
    c.put(x + 8, y + 11, white, 255);
}

/// The mark of a catalog entry not installed yet: a round accent badge
/// with a white downward arrow, its top-left corner at (x, y) (over the
/// icon's bottom-right corner).
fn download_badge(c: &mut Canvas, x: i64, y: i64) {
    c.round_rect(x - 1, y - 1, 18, 18, 9, MENU_COLOR, MENU_COLOR, 255);
    c.round_rect(x, y, 16, 16, 8, ACCENT, ACCENT, 255);
    for j in 3..11 {
        c.put(x + 7, y + j, 0x00ff_ffff, 255);
        c.put(x + 8, y + j, 0x00ff_ffff, 255);
    }
    for t in 0..4 {
        c.put(x + 4 + t, y + 7 + t, 0x00ff_ffff, 255);
        c.put(x + 11 - t, y + 7 + t, 0x00ff_ffff, 255);
    }
    for i in 4..12 {
        c.put(x + i, y + 13, 0x00ff_ffff, 255);
    }
}

/// The start menu's tiles (`list_programs` of PROGRAMS). Reads the file
/// system: not under the desktop's lock.
fn available_programs() -> ([Entry; MAX_TILES], usize) {
    list_programs(PROGRAMS, &mut |path| super::process::program_exists(path), &mut |name| {
        super::platform::package_offered(name)
    })
}

/// The boot user's hive below `\REGISTRY` (the start menu's user:
/// `token::USER`, whose HKCU this is).
const USER_HIVE: &str = "USER\\S-1-5-21-1000000001-1000000002-1000000003-1001";
/// WSL's registrations (ARCHITECTURE "The WSL facade") and the start
/// menu's choices, in that hive.
const LXSS: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Lxss";
const START_MENU_KEY: &str = "Software\\gala\\StartMenu";
const REG_SZ: u32 = 1;
const REG_DWORD: u32 = 4;
const REG_MULTI_SZ: u32 = 7;

/// `parts` joined by backslashes, as UTF-16 (a registry path).
fn reg_path(parts: &[&str]) -> Option<Vec<u16>> {
    let mut out = Vec::new();
    for (i, p) in parts.iter().enumerate() {
        if i > 0 {
            out.try_push(u16::from(b'\\')).ok()?;
        }
        for u in p.encode_utf16() {
            out.try_push(u).ok()?;
        }
    }
    Some(out)
}

fn wide_name<const N: usize>(name: &str) -> ([u16; N], usize) {
    let mut w = [0u16; N];
    let mut n = 0;
    for u in name.encode_utf16().take(N) {
        w[n] = u;
        n += 1;
    }
    (w, n)
}

/// A REG_SZ's text (UTF-16, up to its NUL) as ASCII in `out`; None for
/// anything else.
fn reg_text<const N: usize>(v: &super::registry::Value) -> Option<linux::Text<N>> {
    if v.kind != REG_SZ {
        return None;
    }
    let mut b = [0u8; N];
    let mut n = 0;
    for c in v.data.chunks_exact(2) {
        let u = u16::from_le_bytes([c[0], c[1]]);
        if u == 0 {
            break;
        }
        *b.get_mut(n)? = u8::try_from(u).ok().filter(u8::is_ascii)?;
        n += 1;
    }
    linux::Text::new(&b[..n])
}

/// What the start menu's "Linux distributions" section lists: the
/// boot user's registered distributions (Lxss keys in State 1, each with
/// its applications) and their choices. Reads the registry and the
/// distributions' files: never under the desktop's lock.
fn linux_listing() -> linux::Listing {
    use super::registry::{self, ROOT};
    let mut listing = linux::Listing::default();
    // (name, base path) of each registration.
    let mut found: Vec<(linux::Name, linux::Text<260>)> = Vec::new();
    let _ = registry::with(|r| {
        let path = reg_path(&[USER_HIVE, START_MENU_KEY]).ok_or(NtStatus::NO_MEMORY)?;
        if let Ok(key) = r.lookup(ROOT, &path) {
            let dword = |r: &registry::Registry, name: &str| {
                let (w, n) = wide_name::<32>(name);
                r.value(key, &w[..n]).ok().and_then(|v| {
                    (v.kind == REG_DWORD && v.data.len() >= 4)
                        .then(|| u32::from_le_bytes([v.data[0], v.data[1], v.data[2], v.data[3]]))
                })
            };
            listing.prefs.collapsed = dword(r, "LinuxCollapsed").unwrap_or(0) != 0;
            listing.prefs.hidden = dword(r, "LinuxHidden").unwrap_or(0) != 0;
            let (w, n) = wide_name::<32>("LinuxDismissed");
            if let Ok(v) = r.value(key, &w[..n])
                && v.kind == REG_MULTI_SZ
            {
                listing.prefs.dismissed = linux::Prefs::read_dismissed(&v.data);
            }
        }
        let path = reg_path(&[USER_HIVE, LXSS]).ok_or(NtStatus::NO_MEMORY)?;
        let lxss = r.lookup(ROOT, &path)?;
        let mut i = 0;
        while let Ok(sub) = r.subkey(lxss, i) {
            i += 1;
            let value = |name: &str| {
                let (w, n) = wide_name::<32>(name);
                r.value(sub, &w[..n]).ok()
            };
            let state = value("State").and_then(|v| v.data.first().copied());
            let name = value("DistributionName").and_then(reg_text::<{ linux::NAME }>);
            let base = value("BasePath").and_then(reg_text::<260>);
            if let (Some(1), Some(name), Some(base)) = (state, name, base)
                && found.try_push((name, base)).is_err()
            {
                break;
            }
        }
        Ok(())
    });
    for (name, base) in found {
        let mut d = linux::Distro::new(name, true);
        distro_apps(base.as_bytes(), &mut d);
        if listing.installed.try_push(d).is_err() {
            break;
        }
    }
    listing
}

/// Registered distribution `name`'s tree (its Lxss key's BasePath).
pub fn distro_root_of(name: &[u8]) -> Option<crate::fs::ramfs::NodeId> {
    use super::registry::{self, ROOT};
    let mut base = None;
    let _ = registry::with(|r| {
        let path = reg_path(&[USER_HIVE, LXSS]).ok_or(NtStatus::NO_MEMORY)?;
        let lxss = r.lookup(ROOT, &path)?;
        let mut i = 0;
        while let Ok(sub) = r.subkey(lxss, i) {
            i += 1;
            let value = |name: &str| {
                let (w, n) = wide_name::<32>(name);
                r.value(sub, &w[..n]).ok()
            };
            let this = value("DistributionName").and_then(reg_text::<{ linux::NAME }>);
            if this.is_some_and(|t| t.as_bytes() == name) {
                base = value("BasePath").and_then(reg_text::<260>);
                break;
            }
        }
        Ok(())
    });
    distro_root(base?.as_bytes())
}

/// The boot user's registered distributions (Lxss keys in State 1) by
/// name, each with its tree's node (the task manager's "Linux" groups:
/// a Linux process belongs to the distribution its root is). Reads the
/// registry and the file system: not under the desktop's lock.
pub fn distro_roots() -> Vec<(linux::Name, crate::fs::ramfs::NodeId)> {
    distro_roots_in(USER_HIVE)
}

/// The registered distributions (Lxss keys in State 1) of the user whose
/// hive is `hive` below `\REGISTRY` (`USER\<SID>`), by name, each with
/// its tree's node (`\\wsl.localhost\<distro>`: nt::wslfs).
pub fn distro_roots_in(hive: &str) -> Vec<(linux::Name, crate::fs::ramfs::NodeId)> {
    use super::registry::{self, ROOT};
    let mut found = Vec::new();
    let _ = registry::with(|r| {
        let path = reg_path(&[hive]).ok_or(NtStatus::NO_MEMORY)?;
        registered_distros(r, r.lookup(ROOT, &path)?, &mut found)
    });
    trees_of(found)
}

/// Every user's (`distro_roots_in`).
pub fn every_distro_root() -> Vec<(linux::Name, crate::fs::ramfs::NodeId)> {
    use super::registry::{self, ROOT};
    let mut found = Vec::new();
    let _ = registry::with(|r| {
        let path = reg_path(&["USER"]).ok_or(NtStatus::NO_MEMORY)?;
        let users = r.lookup(ROOT, &path)?;
        let mut i = 0;
        while let Ok(user) = r.subkey(users, i) {
            i += 1;
            let _ = registered_distros(r, user, &mut found);
        }
        Ok(())
    });
    trees_of(found)
}

/// Adds the names and base paths of the distributions registered in
/// `user`, a user's hive, to `found`.
fn registered_distros(
    r: &super::registry::Registry,
    user: super::registry::KeyId,
    found: &mut Vec<(linux::Name, linux::Text<260>)>,
) -> Result<(), NtStatus> {
    let path = reg_path(&[LXSS]).ok_or(NtStatus::NO_MEMORY)?;
    let lxss = r.lookup(user, &path)?;
    let mut i = 0;
    while let Ok(sub) = r.subkey(lxss, i) {
        i += 1;
        let value = |name: &str| {
            let (w, n) = wide_name::<32>(name);
            r.value(sub, &w[..n]).ok()
        };
        let state = value("State").and_then(|v| v.data.first().copied());
        let name = value("DistributionName").and_then(reg_text::<{ linux::NAME }>);
        let base = value("BasePath").and_then(reg_text::<260>);
        if let (Some(1), Some(name), Some(base)) = (state, name, base) {
            found.try_push((name, base)).map_err(|_| NtStatus::NO_MEMORY)?;
        }
    }
    Ok(())
}

/// The trees of the distributions `found`, by their names.
fn trees_of(
    found: Vec<(linux::Name, linux::Text<260>)>,
) -> Vec<(linux::Name, crate::fs::ramfs::NodeId)> {
    let mut out = Vec::new();
    for (name, base) in found {
        if let Some(root) = distro_root(base.as_bytes())
            && out.try_push((name, root)).is_err()
        {
            break;
        }
    }
    out
}

/// A distribution's tree (`<BasePath>\rootfs`, a C: path) as a node.
fn distro_root(base: &[u8]) -> Option<crate::fs::ramfs::NodeId> {
    let rest = match base {
        [d, b':', rest @ ..] if d.eq_ignore_ascii_case(&b'c') => rest,
        _ => return None,
    };
    let mut path = Vec::new();
    for &b in rest.iter().chain(b"\\rootfs") {
        path.try_push(if b == b'\\' { b'/' } else { b }).ok()?;
    }
    crate::lx::file::resolve_in(crate::fs::ramfs::ROOT, &path, true).and_then(|f| f.existing()).ok()
}

/// A distribution's applications: its `/usr/share/applications/*.desktop`
/// files (in name order, as the file system lists them), those that
/// describe one (`linux::parse_desktop`), at most MAX_APPS.
fn distro_apps(base: &[u8], d: &mut linux::Distro) {
    const DIR: &[u8] = b"/usr/share/applications";
    let Some(root) = distro_root(base) else { return };
    let Ok(dir) = crate::lx::file::resolve_in(root, DIR, true).and_then(|f| f.existing()) else {
        return;
    };
    let mut names: Vec<linux::Text<128>> = Vec::new();
    super::file::with_fs(|fs| {
        let Ok(entries) = fs.entries(dir) else { return };
        for (_, name) in entries {
            let mut b = [0u8; 128];
            let ascii = name.len() <= b.len()
                && name.iter().zip(b.iter_mut()).all(|(&u, o)| {
                    *o = u as u8;
                    u < 0x80
                });
            let text = &b[..name.len().min(128)];
            if ascii
                && text.ends_with(b".desktop")
                && let Some(t) = linux::Text::new(text)
                && names.try_push(t).is_err()
            {
                break;
            }
        }
    });
    let mut n = 0;
    for name in names.iter().take(64) {
        let mut path = [0u8; 160];
        let len = DIR.len() + 1 + name.as_bytes().len();
        let Some(slot) = path.get_mut(..len) else { continue };
        slot[..DIR.len()].copy_from_slice(DIR);
        slot[DIR.len()] = b'/';
        slot[DIR.len() + 1..].copy_from_slice(name.as_bytes());
        let Ok(node) =
            crate::lx::file::resolve_in(root, &path[..len], true).and_then(|f| f.existing())
        else {
            continue;
        };
        let mut text = [0u8; 8192];
        let read = super::file::with_fs(|fs| fs.read(node, 0, &mut text).unwrap_or(0));
        if let Some(app) = linux::parse_desktop(&text[..read]) {
            d.apps[n] = Some(app);
            n += 1;
            if n == linux::MAX_APPS {
                break;
            }
        }
    }
}

/// Saves the start menu's Linux choices in the boot user's hive
/// (HKCU\Software\gala\StartMenu), kept across reboots as every key is
/// (`persist`); logged, with a `window` event.
fn save_prefs(p: linux::Prefs) {
    use super::registry::{self, ROOT};
    let now = platform::system_time();
    let saved = registry::with(|r| {
        let mut at = ROOT;
        for part in USER_HIVE.split('\\').chain(START_MENU_KEY.split('\\')) {
            let (w, n) = wide_name::<64>(part);
            at = r.create(at, &w[..n], 0, &[], now)?.0;
        }
        for (name, on) in [("LinuxCollapsed", p.collapsed), ("LinuxHidden", p.hidden)] {
            let (w, n) = wide_name::<32>(name);
            r.set_value(at, &w[..n], REG_DWORD, &u32::from(on).to_le_bytes(), now)?;
        }
        let data = p.write_dismissed().ok_or(NtStatus::NO_MEMORY)?;
        let (w, n) = wide_name::<32>("LinuxDismissed");
        r.set_value(at, &w[..n], REG_MULTI_SZ, &data, now)
    });
    let mut names = [0u8; 64];
    let mut len = 0;
    for (i, s) in linux::SUGGESTIONS.iter().enumerate() {
        if p.is_dismissed(i) && len + s.name.len() < names.len() {
            if len > 0 {
                names[len] = b',';
                len += 1;
            }
            names[len..len + s.name.len()].copy_from_slice(s.name.as_bytes());
            len += s.name.len();
        }
    }
    let dismissed = core::str::from_utf8(&names[..len]).unwrap_or("");
    match saved {
        Ok(()) => crate::info!(
            "desktop: start menu: Linux distributions {}{}, dismissed [{dismissed}] (saved in HKCU\\{START_MENU_KEY})",
            if p.hidden { "hidden" } else { "shown" },
            if p.collapsed { ", collapsed" } else { "" },
        ),
        Err(e) => crate::warn!("desktop: start menu: Linux choices not saved: {e:?}"),
    }
    crate::events::emit(
        crate::events::Category::Window,
        "start menu",
        format_args!(
            r#""op":"linux prefs","hidden":{},"collapsed":{},"dismissed":{},"status":{}"#,
            p.hidden,
            p.collapsed,
            crate::events::Str(dismissed),
            saved.err().map_or(0, |e| e.0)
        ),
    );
}

/// Where a tile's install is for `shell`'s start menu
/// (GalaDesktopAction's InstallProgress from `gala install <id>`):
/// `state` 0 resolving, 1 downloading (`percent`), 2 installing, 3 done
/// (the tile is installed now: its bar goes), 4 failed (`exit`: what
/// gala ended with).
/// STATUS_INVALID_PARAMETER when no tile's package is `id`, so that an
/// install of something the catalog does not list is told so and goes on.
pub fn install_progress(
    shell: &Shell,
    id: &[u8],
    state: i32,
    percent: i32,
    exit: i32,
) -> Result<(), NtStatus> {
    if !has_shell(shell) {
        return Err(NtStatus::NOT_SUPPORTED);
    }
    let program = program_with_package(id).ok_or(NtStatus::INVALID_PARAMETER)?;
    let progress = match state {
        3 => None,
        _ => Some(
            pkg::Progress::from_state(state, percent, exit).ok_or(NtStatus::INVALID_PARAMETER)?,
        ),
    };
    // The list again once it is installed (the disk is read outside the
    // lock), so that the tile is drawn installed and no longer dimmed.
    let listed = if progress.is_none() { Some(available_programs()) } else { None };
    let mut d = shell.d.lock();
    if let Some((tiles, n)) = &listed {
        d.set_programs(&tiles[..*n]);
    }
    d.install_progress(program, progress);
    redraw_damage(&mut d);
    Ok(())
}

/// Where the fetch of a page's package is, for the tile of `program`
/// on `session`'s start menu (the page's answers: `web::packages`;
/// `nt::action::start_from_menu` when it asked): None once it is
/// installed (the tile is listed installed again), a failure's code
/// `pkg::page_failure`'s. No pid to watch: the page is no process, and
/// a page that stops answering is the asker's to time out.
pub fn package_progress(session: u32, program: &'static Program, progress: Option<pkg::Progress>) {
    let Some(desk) = super::session::desk(session) else { return };
    let Some(k) = PROGRAMS.iter().position(|p| core::ptr::eq(p, program)) else { return };
    let listed = if progress.is_none() { Some(available_programs()) } else { None };
    let mut d = desk.shell.d.lock();
    if let Some((tiles, n)) = &listed {
        d.set_programs(&tiles[..*n]);
    }
    d.install_progress(k, progress);
    redraw_damage(&mut d);
}

/// What became of the `gala install` a tile asked for: its pid, or
/// None when it never started (`nt::action::start_from_menu`). A tile
/// whose installer never started, or whose installer later ends without
/// a word (`process_ended`), goes quiet instead of waiting for ever.
pub fn install_started(session: u32, program: &'static Program, pid: Option<u64>) {
    let Some(desk) = super::session::desk(session) else { return };
    let Some(k) = PROGRAMS.iter().position(|p| core::ptr::eq(p, program)) else { return };
    let mut d = desk.shell.d.lock();
    let watched = d.install_started(k, pid);
    tell_quiet(&mut d);
    not_watched(watched, pid);
    redraw_damage(&mut d);
    drop(d);
    gone_already(&desk.shell, pid);
}

/// An installer may end (a DLL it needs is missing, say) before its pid is
/// watched: `process_ended` then told nobody. Asked once it is watched, so
/// one of the two always sees it.
fn gone_already(shell: &Shell, pid: Option<u64>) {
    let Some(pid) = pid.filter(|&p| !super::process::is_running(p)) else { return };
    let mut d = shell.d.lock();
    d.installers_gone(&[pid]);
    tell_quiet(&mut d);
    redraw_damage(&mut d);
}

/// What an install that went quiet leaves behind: a log line and a
/// `window` event with the program, how far its bar got and why, and a
/// ledger entry (a tile left waiting for a word that never came is a
/// gap worth counting). Written here and not in `install_quiet`,
/// because a `Desktop` method may not log: host unit tests build
/// without the `hosted` feature, where `console::print` writes to COM1
/// with `out`, which faults in user mode.
/// An installer the desktop has no room to watch (more installs at
/// once than MAX_INSTALLERS, or no memory for the pid): its tile keeps
/// its bar until the menu lists the programs again, as every tile did
/// before the watch, and the log says which install that is.
fn not_watched(watched: bool, pid: Option<u64>) {
    if let (false, Some(pid)) = (watched, pid) {
        crate::warn!(
            "desktop: start menu: the install in pid {pid} is not watched (at most {MAX_INSTALLERS} are): its tile waits for the next listing"
        );
        super::ledger::record("start menu", "install not watched", 0);
    }
}

fn tell_quiet(d: &mut Desktop) {
    while let Some(q) = d.take_quiet() {
        let (name, at, why) = (q.who.name(), q.at, q.why);
        crate::warn!("desktop: start menu: {name}'s install went quiet at {at}%: {}", why.as_str());
        crate::events::emit(
            crate::events::Category::Window,
            "start menu",
            format_args!(
                r#""op":"install quiet","name":{},"percent":{at},"why":"{}""#,
                crate::events::Str(name),
                why.as_str()
            ),
        );
        super::ledger::record("start menu", "install gone quiet", 0);
    }
}

/// The same for a distribution's `gala linux-install`.
pub fn linux_install_started(session: u32, name: linux::Name, pid: Option<u64>) {
    let Some(desk) = super::session::desk(session) else { return };
    let mut d = desk.shell.d.lock();
    let watched = d.linux_install_started(name, pid);
    tell_quiet(&mut d);
    not_watched(watched, pid);
    redraw_damage(&mut d);
    drop(d);
    gone_already(&desk.shell, pid);
}

/// The catalog entry whose package is `id`: winget's ids, matched without
/// case as `gala install` matches them.
fn program_with_package(id: &[u8]) -> Option<usize> {
    let id = core::str::from_utf8(id).ok()?;
    PROGRAMS
        .iter()
        .position(|p| matches!(p.package, Some(Package::Winget(w)) if w.eq_ignore_ascii_case(id)))
}

/// An install's progress for `shell`'s start menu (GalaDesktopAction's
/// LinuxProgress from `gala linux-install`): `state` 0 downloading
/// (`percent`), 1 importing, 2 done (the section lists again: the
/// distribution is registered), 3 failed.
pub fn linux_progress(
    shell: &Shell,
    name: &[u8],
    state: i32,
    percent: i32,
) -> Result<(), NtStatus> {
    if !has_shell(shell) {
        return Err(NtStatus::NOT_SUPPORTED);
    }
    let name = linux::Name::new(name).filter(|n| linux::valid_name(n.as_bytes()));
    let name = name.ok_or(NtStatus::INVALID_PARAMETER)?;
    let progress = match state {
        2 => None,
        _ => Some(linux::Progress::from_state(state, percent).ok_or(NtStatus::INVALID_PARAMETER)?),
    };
    let listing = if progress.is_none() { Some(linux_listing()) } else { None };
    let mut d = shell.d.lock();
    if let Some(listing) = listing {
        d.set_linux(listing);
    }
    d.linux_progress(name, progress);
    redraw_damage(&mut d);
    Ok(())
}

/// The start menu's installed programs, each with the path that starts it
/// and its entry's arguments (GalaDesktopAction's program list and `gala
/// start <name>`).
pub fn start_menu() -> Vec<(&'static str, &'static str, &'static str)> {
    let (tiles, n) = available_programs();
    let mut out = Vec::new();
    for e in tiles[..n].iter().filter(|e| e.installed) {
        let Some(program) = PROGRAMS.get(e.program) else { continue };
        let mut buf = [0; 260];
        let Some((_, path)) =
            program.find(&mut |path| super::process::program_exists(path), &mut buf)
        else {
            continue;
        };
        let Ok(path) = super::process::intern(path) else { break };
        if out.try_push((program.name, path, program.arguments)).is_err() {
            break;
        }
    }
    out
}

/// GalaDesktopAction on window `id` of process `owner` (the desktop's
/// ids; the caller found it from the window's HWND):
/// STATUS_NOT_SUPPORTED without shasha's shell (`has_shell`: a bare
/// desktop), STATUS_INVALID_HANDLE when there is no such window.
pub fn window_action(shell: &Shell, owner: u64, id: u32, action: Action) -> Result<(), NtStatus> {
    if !has_shell(shell) {
        return Err(NtStatus::NOT_SUPPORTED);
    }
    let mut d = shell.d.lock();
    if d.s.window(id).is_none_or(|w| w.owner != owner) {
        return Err(NtStatus::INVALID_HANDLE);
    }
    let result = d.act(id, action);
    redraw_damage(&mut d);
    let wakes = d.take_wakes();
    drop(d);
    signal(wakes);
    result
}

/// The windows the taskbar shows (GalaDesktopAction): none before the
/// desktop is drawn; STATUS_NOT_SUPPORTED without shasha's shell.
pub fn list_windows(shell: &Shell) -> Result<Vec<Listed>, NtStatus> {
    if !has_shell(shell) {
        return Err(NtStatus::NOT_SUPPORTED);
    }
    Ok(shell.d.lock().list())
}

/// Shell_NotifyIcon's message `op` from process `owner` on `shell`'s
/// notification area (GalaTrayIcon). STATUS_NOT_SUPPORTED without
/// shasha's shell (a bare desktop has no taskbar, as Windows without
/// Explorer has no notification area); the tray's own failures otherwise.
/// Adding and deleting are logged; every message is a `window` event
/// `tray` (NIM_MODIFY can come many times a second: a progress tip).
pub fn tray_op(shell: &Shell, owner: u64, op: u32, data: &tray::Data) -> Result<(), NtStatus> {
    if !has_shell(shell) {
        return Err(NtStatus::NOT_SUPPORTED);
    }
    let mut d = shell.d.lock();
    let result = d.tray_op(owner, op, data);
    redraw_damage(&mut d);
    let posts = d.take_tray_posts();
    let shown = d.tray.visible().count();
    drop(d);
    let (hwnd, uid) = (data.hwnd, data.uid);
    let name = match op {
        tray::NIM_ADD => "added",
        tray::NIM_DELETE => "deleted",
        _ => "",
    };
    if !name.is_empty() {
        match result {
            Ok(()) => crate::info!(
                "desktop: notification-area icon {name}: window {hwnd:#x} id {uid}, pid {owner} ({shown} shown)"
            ),
            Err(e) => crate::info!(
                "desktop: notification-area icon not {name}: window {hwnd:#x} id {uid}, pid {owner}: {:#x}",
                e.0
            ),
        }
    }
    crate::events::emit(
        crate::events::Category::Window,
        "tray",
        format_args!(
            r#""op":{op},"session":{},"pid":{owner},"hwnd":{hwnd},"id":{uid},"flags":{},"status":{}"#,
            shell.session,
            data.flags,
            result.err().map_or(0, |e| e.0)
        ),
    );
    tell_tray(shell, posts);
    result
}

/// Icon `key`'s screen rectangle on `shell`'s taskbar
/// (Shell_NotifyIconGetRect): STATUS_NOT_SUPPORTED without shasha's
/// shell, STATUS_OBJECT_NAME_NOT_FOUND when there is no such icon shown.
pub fn tray_rect(shell: &Shell, key: tray::Key) -> Result<Rect, NtStatus> {
    if !has_shell(shell) {
        return Err(NtStatus::NOT_SUPPORTED);
    }
    shell.d.lock().tray_rect(key).ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)
}

/// A click on icon `key` (GalaDesktopAction's TrayClick): what the mouse
/// would tell its window.
pub fn tray_click(shell: &Shell, key: tray::Key, button: tray::Button) -> Result<(), NtStatus> {
    if !has_shell(shell) {
        return Err(NtStatus::NOT_SUPPORTED);
    }
    let mut d = shell.d.lock();
    let result = d.tray_click(key, button);
    let posts = d.take_tray_posts();
    drop(d);
    tell_tray(shell, posts);
    result
}

/// The notification area's icons (GalaDesktopAction's Tray).
pub fn tray_list(shell: &Shell) -> Result<Vec<TrayListed>, NtStatus> {
    if !has_shell(shell) {
        return Err(NtStatus::NOT_SUPPORTED);
    }
    Ok(shell.d.lock().tray_list())
}

/// Posts the tray's callback messages through the session's window
/// registry (outside the desktop's lock). An icon whose window is gone
/// goes, as Windows' shell drops it when the pointer passes over it.
fn tell_tray(shell: &Shell, posts: Vec<tray::Post>) {
    if posts.is_empty() {
        return;
    }
    let Some(desk) = super::session::desk(shell.session) else { return };
    let mut gone: Option<u64> = None;
    for p in posts {
        match desk.windows.post_from_system(p.hwnd, p.message, p.wparam, p.lparam) {
            Ok(event) => {
                if let Some(e) = event {
                    super::wait::set_signal(&e, 1);
                }
            }
            Err(NtStatus::INVALID_HANDLE) => gone = Some(p.hwnd),
            Err(e) => crate::warn!(
                "desktop: notification area: message {:#x} to window {:#x} not posted: {e:?}",
                p.message,
                p.hwnd
            ),
        }
    }
    if let Some(hwnd) = gone {
        let mut d = shell.d.lock();
        d.tray_window_gone(hwnd);
        redraw_damage(&mut d);
    }
}

/// Shows wallpaper `name` (one of WALLPAPERS, or "drawn") from now on
/// (GalaDesktopAction): STATUS_OBJECT_NAME_NOT_FOUND for another name or
/// a missing file, STATUS_NOT_SUPPORTED without shasha's shell.
pub fn set_wallpaper(shell: &Shell, name: &str) -> Result<(), NtStatus> {
    if !has_shell(shell) {
        return Err(NtStatus::NOT_SUPPORTED);
    }
    let picture = if name.eq_ignore_ascii_case("drawn") {
        None
    } else {
        let (_, path) = WALLPAPERS
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .ok_or(NtStatus::OBJECT_NAME_NOT_FOUND)?;
        let data = super::file::lookup(path)
            .and_then(super::file::read_all)
            .map_err(|_| NtStatus::OBJECT_NAME_NOT_FOUND)?;
        Some(paint::decode_qoi(&data).ok_or(NtStatus::INVALID_IMAGE_FORMAT)?)
    };
    // The new layout is made outside the desktop's lock (it scales the
    // picture to the screen), then swapped in.
    let screen = shell.d.lock().s.screen;
    let layout = if screen.0 > 0 {
        Some(Wallpaper::new(screen.0, screen.1, picture.as_ref()).ok_or(NtStatus::NO_MEMORY)?)
    } else {
        None
    };
    *PICTURE.lock() = picture;
    let mut d = shell.d.lock();
    if let Some(layout) = layout
        && d.s.live
        && d.s.screen == screen
    {
        d.wallpaper = Some(layout);
        d.s.add_damage(Rect { x: 0, y: 0, w: screen.0, h: screen.1 });
        redraw_damage(&mut d);
    }
    drop(d);
    crate::info!("desktop: wallpaper {name}");
    Ok(())
}

/// Tells the listeners of processes with new input (outside the
/// desktop's lock): an event is signalled, a server's thread woken.
fn signal(listeners: Vec<Listener>) {
    for l in listeners {
        match l {
            Listener::Event(e) => {
                super::wait::set_signal(&e, 1);
            }
            Listener::Server(thread) => platform::wake(thread),
        }
    }
}

/// Keyboard input: virtual key `vk` (scan code `scan`, E0-prefixed if
/// `extended`) went down or up.
/// The mouse wheel (from the input thread).
pub fn wheel_event(notches: i64) {
    if let Some(desk) = console() {
        wheel_on(&desk.shell, notches);
    }
}

fn wheel_on(shell: &Shell, notches: i64) {
    let mut d = shell.d.lock();
    if !d.s.live || d.bare.is_some() || d.consent.is_some() {
        return;
    }
    d.wheel(notches);
    let wakes = d.take_wakes();
    drop(d);
    signal(wakes);
}

/// A key to the desktop the console shows. Returns the session and the
/// program its start menu asked to start (Enter in the menu), if any.
pub fn key_event(vk: u8, scan: u8, extended: bool, down: bool) -> Option<(u32, Launch)> {
    let desk = console()?;
    key_on(&desk.shell, vk, scan, extended, down).map(|p| (desk.shell.session, p))
}

/// No tiles (input that cannot open the start menu).
const NO_TILES: ([Entry; MAX_TILES], usize) =
    ([Entry { program: 0, installed: false }; MAX_TILES], 0);

fn key_on(shell: &Shell, vk: u8, scan: u8, extended: bool, down: bool) -> Option<Launch> {
    // The Windows key's release may open the start menu: which programs
    // exist and what the Linux section lists (outside the desktop's lock:
    // the file system, the registry).
    let opens = (vk == 0x5b || vk == 0x5c) && !down;
    let (available, n) = if opens { available_programs() } else { NO_TILES };
    let listing = if opens { Some(linux_listing()) } else { None };
    let mut d = shell.d.lock();
    if !d.s.live || d.bare.is_some() {
        return None;
    }
    if opens && !d.menu_open() {
        d.set_programs(&available[..n]);
        if let Some(listing) = listing {
            d.set_linux(listing);
        }
    }
    d.key(vk, scan, extended, down);
    redraw_damage(&mut d);
    let launch = d.take_launch();
    let held = d.take_held_back();
    if vk == 0x1b && launch.and_then(Launch::program).is_some_and(|p| p.name == TASK_MANAGER) {
        crate::info!("desktop: Ctrl+Shift+Esc: {TASK_MANAGER}");
    }
    if vk == b'E' && launch.and_then(Launch::program).is_some_and(|p| p.name == FILE_EXPLORER) {
        crate::info!("desktop: Win+E: {FILE_EXPLORER}");
    }
    let wakes = d.take_wakes();
    let posts = d.take_tray_posts();
    let answer = d.take_consent_answer();
    let wifi_log = d.wifi.take_log();
    drop(d);
    if let Some(name) = held {
        crate::info!("kiosk: held back {name} (vk {vk:#x})");
        crate::events::emit(
            crate::events::Category::Kiosk,
            "kiosk key held back",
            format_args!(r#""keys":"{name}","vk":{vk}"#),
        );
    }
    signal(wakes);
    tell_wifi(shell.session, wifi_log);
    tell_tray(shell, posts);
    if let Some((id, yes)) = answer {
        super::elevate::answered(id, yes, "a key");
    }
    launch
}

/// The network icon's tip: "Wi-Fi: <SSID>, signal N%" or "Wi-Fi: not
/// connected", in `buf`; its length.
fn wifi_tip(state: &wifi::State, buf: &mut [u8]) -> usize {
    let mut w = Cut { buf, n: 0 };
    let _ = if state.is_connected() {
        core::fmt::Write::write_fmt(
            &mut w,
            format_args!("Wi-Fi: {}, signal {}%", state.connected, state.quality),
        )
    } else {
        core::fmt::Write::write_str(&mut w, "Wi-Fi: not connected")
    };
    w.n
}

/// A `fmt::Write` into a fixed buffer, cut at a whole character where it
/// is full.
struct Cut<'a> {
    buf: &'a mut [u8],
    n: usize,
}

impl core::fmt::Write for Cut<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        for ch in s.chars() {
            let len = ch.len_utf8();
            if self.n + len > self.buf.len() {
                break;
            }
            ch.encode_utf8(&mut self.buf[self.n..]);
            self.n += len;
        }
        Ok(())
    }
}

/// The flyout's doings in the log and as `window` events.
fn tell_wifi(session: u32, log: [Option<wifi::Logged>; 8]) {
    use wifi::{Logged, Op};
    for l in log.into_iter().flatten() {
        match l {
            Logged::Opened(n) => {
                crate::info!("desktop: wifi flyout open: {n} networks (a scan asked for)");
                crate::events::emit(
                    crate::events::Category::Window,
                    "wifi flyout",
                    format_args!(r#""session":{session},"op":"open","networks":{n}"#),
                );
            }
            Logged::Closed => {
                crate::info!("desktop: wifi flyout closed");
                crate::events::emit(
                    crate::events::Category::Window,
                    "wifi flyout",
                    format_args!(r#""session":{session},"op":"close""#),
                );
            }
            Logged::Asked(r) => {
                let op = match r.op {
                    Op::Scan => "scan",
                    Op::Connect => "connect",
                    Op::ConnectWithPassword => "connect with the password typed",
                    Op::Disconnect => "disconnect",
                    Op::Forget => "forget",
                };
                crate::info!("desktop: wifi flyout: {op} {}", r.ssid);
                let mut ssid = [0u8; 4 * wifi::SSID_UNITS];
                let n = {
                    let mut w = Cut { buf: &mut ssid, n: 0 };
                    let _ = core::fmt::Write::write_fmt(&mut w, format_args!("{}", r.ssid));
                    w.n
                };
                let ssid = core::str::from_utf8(&ssid[..n]).unwrap_or("");
                crate::events::emit(
                    crate::events::Category::Window,
                    "wifi flyout",
                    format_args!(
                        r#""session":{session},"op":"{op}","ssid":{}"#,
                        crate::events::Str(ssid)
                    ),
                );
            }
            Logged::Refused(why) => {
                crate::info!("desktop: wifi flyout: the password typed was refused: {why}");
            }
        }
    }
}

/// The icon's words for the log.
fn wifi_icon_words(state: Option<&wifi::State>, buf: &mut [u8]) -> usize {
    let mut w = Cut { buf, n: 0 };
    let _ = match state {
        None => core::fmt::Write::write_str(&mut w, "none (no wireless adapter)"),
        Some(s) if s.is_connected() => core::fmt::Write::write_fmt(
            &mut w,
            format_args!("connected to {} ({} bars)", s.connected, s.bars),
        ),
        Some(_) => core::fmt::Write::write_str(&mut w, "not connected"),
    };
    w.n
}

/// `pid` is the desktop's Wi-Fi agent (`gala wifi agent`, which the
/// kernel started): its WifiState is taken, no one else's.
pub fn set_wifi_agent(shell: &Shell, pid: u64) {
    shell.d.lock().wifi.agent = Some(pid);
}

/// The desktop's Wi-Fi agent and what its icon shows, as a kernel
/// handover carries them (`handover::wifi`): None when it has none.
pub fn carry_wifi(shell: &Shell) -> Option<(u64, Option<wifi::State>)> {
    let d = shell.d.lock();
    d.wifi.agent.map(|pid| (pid, d.wifi.state))
}

/// Takes a carried Wi-Fi agent and its icon (the next kernel, before the
/// programs' threads start): the icon shows what it showed, and the
/// agent is not started again (`wifi_agent_of`).
pub fn adopt_wifi(shell: &Shell, pid: u64, state: Option<wifi::State>) {
    let mut d = shell.d.lock();
    d.wifi.agent = Some(pid);
    d.wifi.state = state;
    d.taskbar_dirty = true;
    d.card_dirty = true;
    d.refresh();
}

/// The desktop's Wi-Fi agent, if it has one (after a handover, the one
/// that came across).
pub fn wifi_agent_of(shell: &Shell) -> Option<u64> {
    shell.d.lock().wifi.agent
}

/// What the icon shows, for the log.
pub fn wifi_words(state: Option<&wifi::State>, buf: &mut [u8]) -> usize {
    wifi_icon_words(state.filter(|s| s.present), buf)
}

/// GalaDesktopAction's WifiState from process `pid`: what the network
/// icon and flyout show. STATUS_NOT_SUPPORTED where nothing shows the
/// desktop (bare); STATUS_ACCESS_DENIED from a process other than the
/// agent; STATUS_INVALID_PARAMETER for a message that is not one. What
/// changed is logged (`desktop: wifi icon:`, `desktop: wifi status:`).
pub fn wifi_state(shell: &Shell, pid: u64, text: &[u16]) -> Result<(), NtStatus> {
    let state = wifi::State::parse(text)?;
    let mut d = shell.d.lock();
    if d.bare.is_some() {
        return Err(NtStatus::NOT_SUPPORTED);
    }
    if d.wifi.agent != Some(pid) {
        drop(d);
        crate::warn!("desktop: wifi: pid {pid} is not the agent: its state refused");
        return Err(NtStatus::ACCESS_DENIED);
    }
    let before = d.wifi.shown().copied();
    let refocused = d.set_wifi_state(state);
    redraw_damage(&mut d);
    let wakes = d.take_wakes();
    drop(d);
    signal(wakes);
    if refocused {
        // The flyout takes typing again only from here: the failed
        // attempt's status can come in an earlier message than the list
        // that says its network needs a password again.
        crate::info!(
            "desktop: wifi flyout: the password box has the focus again (the attempt failed)"
        );
    }
    let now = state.present.then_some(&state);
    let mut a = [0u8; 160];
    let mut b = [0u8; 160];
    let (na, nb) = (wifi_icon_words(before.as_ref(), &mut a), wifi_icon_words(now, &mut b));
    if a[..na] != b[..nb] {
        let words = core::str::from_utf8(&b[..nb]).unwrap_or("");
        crate::info!("desktop: wifi icon: {words}");
        crate::events::emit(
            crate::events::Category::Window,
            "wifi icon",
            format_args!(r#""session":{},"icon":{}"#, shell.session, crate::events::Str(words)),
        );
    }
    let was = before.as_ref().map_or(&[][..], |s| s.status());
    if state.status() != was && state.status_len > 0 {
        let mut t = [0u8; 300];
        let n = {
            let mut w = Cut { buf: &mut t, n: 0 };
            for c in char::decode_utf16(state.status().iter().copied()) {
                let _ = core::fmt::Write::write_char(&mut w, c.unwrap_or('?'));
            }
            w.n
        };
        let text = core::str::from_utf8(&t[..n]).unwrap_or("");
        crate::info!("desktop: wifi status: {text}");
        crate::events::emit(
            crate::events::Category::Window,
            "wifi status",
            format_args!(r#""session":{},"text":{}"#, shell.session, crate::events::Str(text)),
        );
    }
    Ok(())
}

/// GalaDesktopAction's WifiSecret from process `pid`: the flyout's
/// password for `ssid`, pushed onto `out` and wiped here, when `pid` is
/// the `gala wifi connect` the flyout started for it; else
/// STATUS_NOT_FOUND.
pub fn wifi_secret(
    shell: &Shell,
    pid: u64,
    ssid: &[u16],
    out: &mut Vec<u8>,
) -> Result<(), NtStatus> {
    let mut d = shell.d.lock();
    let given = d.wifi.secret.as_ref().and_then(|s| s.give(pid, ssid, out)).is_some();
    if given {
        d.wifi.secret = None;
    }
    drop(d);
    if !given {
        crate::warn!("desktop: wifi: pid {pid} asked for a password the flyout holds not for it");
        return Err(NtStatus::NOT_FOUND);
    }
    crate::info!("desktop: wifi: the flyout's password went to pid {pid} (and is wiped here)");
    Ok(())
}

/// The flyout's `gala wifi connect --password-from-flyout` started as
/// `pid` (its password is that process's alone), or did not start (None:
/// the password is wiped).
pub fn wifi_bind(shell: &Shell, pid: Option<u64>) {
    let mut d = shell.d.lock();
    match pid {
        Some(pid) => {
            if let Some(s) = &mut d.wifi.secret {
                s.pid = Some(pid);
            }
        }
        None => d.wifi.secret = None,
    }
}

/// GalaWindowListen: `owner`'s input event.
pub fn listen(shell: &Shell, owner: u64, event: ObjectRef) -> Result<(), NtStatus> {
    listen_with(shell, owner, Listener::Event(event))
}

/// `owner`'s windows are served by kernel thread `thread` (the Wayland
/// server, for a Linux client's windows): it is woken for their input,
/// which then includes GALA_WM_ACTIVE and GALA_WM_POINTER_LEFT.
pub fn listen_server(
    shell: &Shell,
    owner: u64,
    thread: platform::ThreadId,
) -> Result<(), NtStatus> {
    listen_with(shell, owner, Listener::Server(thread))
}

/// `thread` no longer serves `owner`'s windows.
pub fn unlisten_server(shell: &Shell, owner: u64, thread: platform::ThreadId) {
    shell.d.lock().s.unlisten_server(owner, thread);
}

fn listen_with(shell: &Shell, owner: u64, listener: Listener) -> Result<(), NtStatus> {
    let mut d = shell.d.lock();
    d.listen(owner, listener)?;
    let wakes = d.take_wakes();
    drop(d);
    signal(wakes);
    Ok(())
}

/// The clock thread has been started (`start_clock`), and how many times
/// it has ticked (the `desktop: clock:` line at the end of a run).
static CLOCK_STARTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static CLOCK_TICKS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// How long the clock thread sleeps between ticks.
const CLOCK_MS: u64 = 1000;

/// Starts the desktop's clock (once; later calls do nothing): [`tick`] at
/// once, then every second, on a thread of its own.
///
/// Its own, because the clock is not input: it used to run every two
/// hundred rounds of the input thread's poll loop, which meant that a
/// machine with no PS/2 mouse -- the input thread stopped at one -- had a
/// desktop whose taskbar minute never changed, whose tray never ticked
/// and which never noticed the host's window being resized.
pub fn start_clock() {
    if CLOCK_STARTED.swap(true, core::sync::atomic::Ordering::AcqRel) {
        return;
    }
    if platform::spawn("desktop clock", clock_thread, 0).is_err() {
        crate::warn!(
            "desktop: no clock thread: the taskbar's minute, the tray and a display change will not be noticed"
        );
    }
}

fn clock_thread(_: usize) {
    loop {
        tick();
        CLOCK_TICKS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        platform::sleep_ms(CLOCK_MS);
    }
}

/// The `desktop: clock:` line at the end of a run; nothing when no
/// desktop went live (the clock starts with the first one).
pub fn log_clock_stats() {
    let ticks = CLOCK_TICKS.load(core::sync::atomic::Ordering::Relaxed);
    if ticks == 0 {
        return;
    }
    crate::info!("desktop: clock: {ticks} ticks, one every {CLOCK_MS} ms on its own thread");
}

/// The clock: called by the clock thread (`start_clock`), for every live
/// desktop. Also notices a display change (virtio-gpu: the host's window
/// resized), which the desktop the screen shows follows.
pub fn tick() {
    let changed = platform::screen_changed();
    let minute = platform::system_time() / 600_000_000;
    let Ok(ids) = super::session::ids() else { return };
    // The batteries read again every POLL_TICKS (those that change
    // without a Notify), else the status last read (a Notify reads it).
    let n = CLOCK_TICKS.load(core::sync::atomic::Ordering::Relaxed);
    let power = if n.is_multiple_of(battery::POLL_TICKS) {
        platform::power_status()
    } else {
        platform::power_status_known()
    };
    for id in ids {
        let Some(desk) = super::session::desk(id) else { continue };
        let mut d = desk.shell.d.lock();
        if !d.s.live || d.bare.is_some() {
            continue;
        }
        if let Some((w, h)) = changed
            && d.presenter.kind() == Kind::Console
        {
            resize(&mut d, w, h);
        }
        d.set_minute(minute);
        let battery = d.set_power(&power);
        if d.tray.tick() {
            d.tray_changed();
            d.refresh();
        }
        redraw_damage(&mut d);
        let posts = d.take_tray_posts();
        drop(d);
        tell_tray(&desk.shell, posts);
        if let Some((_, now)) = battery {
            tell_battery(id, now.as_ref());
        }
    }
}

/// WM_POWERBROADCAST.
const WM_POWERBROADCAST: u32 = 0x0218;

/// WM_POWERBROADCAST with `event` (a PBT_ value: PBT_APMSUSPEND before a
/// sleep, PBT_APMRESUMEAUTOMATIC after it), posted to every top-level
/// window of every session, shown or not (not the message-only ones), as
/// Windows broadcasts it; how many windows it went to.
pub fn power_broadcast(event: u64) -> usize {
    let Ok(ids) = super::session::ids() else { return 0 };
    ids.into_iter()
        .filter_map(super::session::desk)
        .map(|desk| desk.windows.broadcast(WM_POWERBROADCAST, event, 0))
        .sum()
}

/// Whether a message of `power_broadcast`'s still waits for its program,
/// in any session.
pub fn broadcast_waiting() -> bool {
    let Ok(ids) = super::session::ids() else { return false };
    ids.into_iter()
        .filter_map(super::session::desk)
        .any(|desk| desk.windows.waiting(WM_POWERBROADCAST))
}

/// The battery icon's change in the log and as a `window` event.
fn tell_battery(session: u32, now: Option<&battery::Shown>) {
    let mut b = [0u8; 160];
    let n = battery::words(now, &mut b);
    let words = core::str::from_utf8(&b[..n]).unwrap_or("");
    crate::info!("desktop: battery icon: {words}");
    let mut t = [0u8; 96];
    let tn = now.map_or(0, |s| battery::tip(s, &mut t));
    crate::events::emit(
        crate::events::Category::Window,
        "battery icon",
        format_args!(
            r#""session":{session},"icon":{},"tip":{}"#,
            crate::events::Str(words),
            crate::events::Str(core::str::from_utf8(&t[..tn]).unwrap_or(""))
        ),
    );
}

/// The screen is now w x h: the shell is laid out again and everything
/// redrawn. Windows keep their places (a later step moves maximized and
/// docked ones and sends WM_DISPLAYCHANGE: ARCHITECTURE "Plan: graphics
/// and GPU").
fn resize(d: &mut Desktop, w: u32, h: u32) {
    if d.s.screen == (i64::from(w), i64::from(h)) {
        return;
    }
    crate::info!("desktop: the screen is now {w}x{h}");
    if d.set_screen(w, h).is_err() {
        crate::warn!("desktop: no memory to lay out a {w}x{h} screen");
        return;
    }
    d.s.damage.clear();
    redraw(d, Rect { x: 0, y: 0, w: w.into(), h: h.into() });
}

/// Whether `owner`'s windows are "Not responding" (input waiting
/// untaken for `winstate::HUNG_NS`: the task manager's Status).
pub fn not_responding(shell: &Shell, owner: u64) -> bool {
    let now = platform::monotonic_ns();
    shell.d.lock().s.not_responding(owner, now)
}

/// Takes input waiting for `owner`'s windows into `out`; how many.
pub fn take_input(shell: &Shell, owner: u64, out: &mut [InputEvent]) -> usize {
    shell.d.lock().take_input(owner, out)
}

/// `take_input`, and since when (monotonic ns) the oldest of what it took
/// had waited (under one hold of the desktop: nothing comes in between).
pub fn take_input_timed(shell: &Shell, owner: u64, out: &mut [InputEvent]) -> (usize, Option<u64>) {
    let mut d = shell.d.lock();
    let since = d.input_since(owner);
    (d.take_input(owner, out), since)
}

pub fn has_input(shell: &Shell, owner: u64) -> bool {
    shell.d.lock().has_input(owner)
}

/// Kiosk mode on `shell`'s desktop (`Desktop::set_kiosk`): Some(pid) the
/// program's process (0 while none runs), None: the shell is back.
/// Wakes the programs told to maximize their windows.
pub fn set_kiosk(shell: &Shell, kiosk: Option<u64>) {
    let mut d = shell.d.lock();
    d.set_kiosk(kiosk);
    redraw_damage(&mut d);
    let wakes = d.take_wakes();
    drop(d);
    signal(wakes);
}

/// The kiosk watchdog's probe of `owner`'s windows (nt::kiosk): when no
/// input waits for it, a WM_NULL to its first shown window, which a
/// program pumping its messages takes at once (as Windows' hung-window
/// check, SendMessageTimeout with WM_NULL). Since when its input has
/// waited untaken (monotonic ns), and whether it has a shown window.
pub fn kiosk_probe(shell: &Shell, owner: u64) -> (Option<u64>, bool) {
    let mut d = shell.d.lock();
    let window = d.s.windows.iter().find(|w| w.owner == owner && w.visible).map(|w| w.id);
    if let Some(id) = window
        && !d.s.has_input(owner)
    {
        d.s.send(id, 0, 0, 0);
    }
    let since = d.s.input_since(owner);
    let wakes = d.take_wakes();
    drop(d);
    signal(wakes);
    (since, window.is_some())
}

/// The screen's size and the work area's bottom (the screen without the
/// taskbar, which kiosk mode has none of): GalaScreenInfo.
pub fn screen_work(shell: &Shell) -> Option<(u32, u32, u32)> {
    let mut d = shell.d.lock();
    ensure_live(shell, &mut d).ok()?;
    let (w, h) = (d.s.screen.0 as u32, d.s.screen.1 as u32);
    Some((w, h, h.saturating_sub(d.s.taskbar_rows())))
}

/// How many system key combinations kiosk mode held back on `shell`'s
/// desktop (the state dump).
pub fn held_back(shell: &Shell) -> u64 {
    shell.d.lock().held_back_count
}

#[cfg(test)]
mod tests;
