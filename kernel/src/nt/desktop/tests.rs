use super::*;

fn title(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

#[test]
fn windows_composite_in_z_order_with_their_frames() {
    let mut d = Desktop::new();
    let t = title("Hi");
    let a = d.create(1, 10, 10, 200, 80, &t, 0).unwrap();
    // Hidden until shown.
    assert_eq!(d.pixel(50, 50), DESKTOP_COLOR);
    d.show(a, 1, true).unwrap();
    // The outline, the rounded corner (the desktop shows through, a
    // little darkened by the shadow), the caption.
    assert_eq!(d.pixel(100, 10), OUTLINE_ACTIVE);
    assert_ne!(d.pixel(10, 10), OUTLINE_ACTIVE);
    let client = (10 + BORDER as i64, 10 + (BORDER + CAPTION) as i64);
    assert_eq!(d.pixel(client.0, client.1 + 10), 0x00ff_ffff);
    // Present a 2 x 2 red square at client (3, 4).
    let red = [0x00ff_0000u32; 4];
    let area = d.present(a, Rect { x: 3, y: 4, w: 2, h: 2 }, &red, 2).unwrap();
    assert_eq!(area, Rect { x: client.0 + 3, y: client.1 + 4, w: 2, h: 2 });
    assert_eq!(d.pixel(client.0 + 4, client.1 + 5), 0x00ff_0000);
    // Another owner's window on top covers it; any process of the
    // desktop may present to the first (GetDC of another process's
    // window), not to a window that is gone.
    let b = d.create(2, 0, 0, 160, 80, &t, 0).unwrap();
    d.show(b, 2, true).unwrap();
    assert_eq!(d.pixel(30, 50), 0x00ff_ffff);
    assert!(d.present(a, Rect { x: 0, y: 0, w: 1, h: 1 }, &red, 1).is_ok());
    assert_eq!(
        d.present(a + b + 1, Rect { x: 0, y: 0, w: 1, h: 1 }, &red, 1).err(),
        Some(NtStatus::INVALID_HANDLE)
    );
    d.destroy_owned(2);
    assert_eq!(d.pixel(client.0 + 4, client.1 + 5), 0x00ff_0000);
    d.destroy(a, 1).unwrap();
    assert_eq!(d.pixel(client.0 + 4, client.1 + 5), DESKTOP_COLOR);
}

/// A window smaller than its own frame is drawn like any other: its
/// caption has no room for the buttons it would hold, and the drawing
/// clips (`Canvas::put`) instead of reaching outside the window. Office
/// makes such a window, hidden, before Word's first real one.
#[test]
fn a_window_smaller_than_its_frame_is_drawn_clipped() {
    let mut d = Desktop::new();
    let t = title("tiny");
    // What AdjustWindowRect gives for a 1 x 1 client area.
    let a = d.create(1, 100, 100, 2 * BORDER + 1, BORDER + CAPTION + BORDER + 1, &t, 0).unwrap();
    d.show(a, 1, true).unwrap();
    // The one pixel of client area is the window's to present to.
    d.present(a, Rect { x: 0, y: 0, w: 1, h: 1 }, &[0x00ff_0000], 1).unwrap();
    assert_eq!(d.s.window(a).unwrap().client, [0x00ff_0000]);
    // Drawn: the caption's own band, between the rounded corners, is
    // the window's (the corners take the rest of a window this narrow,
    // its one client pixel with them -- it is as wide as the rounding).
    assert_ne!(d.pixel(100 + i64::from(BORDER), 100 + i64::from(CAPTION) / 2), DESKTOP_COLOR);
    // One pixel in all, no client area at all: drawn too, and nothing
    // of it reaches the desktop around it.
    let b = d.create(1, 300, 300, 1, 1, &t, 0).unwrap();
    d.show(b, 1, true).unwrap();
    assert!(d.s.window(b).unwrap().client.is_empty());
    assert_eq!(d.pixel(600, 600), DESKTOP_COLOR);
}

/// A 1024 x 768 desktop with one shown window "Notes" at (300, 100).
fn desktop_with_window() -> (Desktop, u32) {
    let mut d = Desktop::new();
    d.set_screen(1024, 768).unwrap();
    let a = d.create(7, 300, 100, 400, 300, &title("Notes"), 0).unwrap();
    d.show(a, 7, true).unwrap();
    d.s.damage.clear();
    (d, a)
}

/// Moves the pointer to (x, y).
fn go(d: &mut Desktop, x: i64, y: i64, buttons: u8) -> Vec<Rect> {
    let (px, py) = d.pointer;
    d.pointer(x - px, y - py, buttons)
}

fn click(d: &mut Desktop, x: i64, y: i64) {
    go(d, x, y, 0);
    go(d, x, y, 1);
    go(d, x, y, 0);
}

#[test]
fn the_consent_prompt_takes_every_key_and_click_and_dims_the_screen() {
    let (mut d, a) = desktop_with_window();
    d.set_programs(&[Entry { program: 0, installed: true }]);
    let inside_window = (500, 300);
    let before = d.pixel(inside_window.0, inside_window.1);
    d.open_consent(9, "C:\\gala\\gala.exe");
    assert_eq!(d.consent_shown(), Some(9));
    // The screen behind it is dimmed; the dialog is in the middle.
    let dimmed = d.pixel(inside_window.0, inside_window.1);
    assert_ne!(dimmed, before);
    let r = d.consent_rect();
    assert_eq!((r.x, r.y), ((1024 - consent::W) / 2, (768 - consent::H) / 2));
    // The Windows key opens no menu, Ctrl+Shift+Esc starts nothing, and
    // no key reaches the window.
    d.key(0x5b, 0x5b, true, true);
    d.key(0x5b, 0x5b, true, false);
    assert!(!d.menu_open());
    d.key(0x11, 0x1d, false, true);
    d.key(0x10, 0x2a, false, true);
    d.key(0x1b, 1, false, true);
    d.key(0x11, 0x1d, false, false);
    d.key(0x10, 0x2a, false, false);
    assert!(d.take_launch().is_none());
    // That Esc was the answer: no.
    assert_eq!(d.take_consent_answer(), Some((9, false)));
    assert_eq!(d.consent_shown(), None);
    assert_eq!(d.pixel(inside_window.0, inside_window.1), before);
    assert!(d.s.window(a).is_some());
    // A click on the window behind the prompt goes nowhere; one on Yes
    // answers yes.
    d.open_consent(10, "C:\\gala\\gala.exe");
    click(&mut d, inside_window.0, inside_window.1);
    assert_eq!(d.take_consent_answer(), None);
    let r = d.consent_rect();
    click(&mut d, r.x + consent::YES.x + 10, r.y + consent::YES.y + 10);
    assert_eq!(d.take_consent_answer(), Some((10, true)));
    // Taken away unanswered.
    d.open_consent(11, "C:\\x.exe");
    assert!(!d.close_consent(12));
    assert!(d.close_consent(11));
    assert_eq!(d.take_consent_answer(), None);
}

#[test]
fn the_start_button_opens_and_closes_the_start_menu() {
    let (mut d, _) = desktop_with_window();
    let tile = Entry { program: 0, installed: true };
    d.set_programs(&[tile]);
    let start = d.start_rect();
    let inside = (d.menu_rect().x + 20, d.menu_rect().y + d.menu_rect().h - 20);
    let before = d.pixel(inside.0, inside.1);
    // The pointer starts in the middle (its tip is drawn there).
    assert_eq!(d.pointer, (512, 384));
    let (sx, sy) = (start.x + 10, start.y + 10);
    go(&mut d, sx, sy, 0);
    go(&mut d, sx, sy, 1);
    assert!(d.menu_open());
    assert_ne!(d.pixel(inside.0, inside.1), before);
    // Holding the button is not another click.
    go(&mut d, sx + 1, sy, 1);
    assert!(d.menu_open());
    go(&mut d, sx + 1, sy, 0);
    // A click elsewhere closes it, and does nothing else.
    click(&mut d, 1000, 100);
    assert!(!d.menu_open());
    assert_eq!(d.pixel(inside.0, inside.1), before);
    // Its tile starts the program once, which becomes recent.
    click(&mut d, sx, sy);
    let item = d.menu_item_rect(0);
    click(&mut d, item.x + 20, item.y + 10);
    assert!(!d.menu_open());
    assert_eq!(d.take_launch().and_then(Launch::program).map(|p| p.name), Some(PROGRAMS[0].name));
    assert!(d.take_launch().is_none());
    assert_eq!(d.recent[0], 0);
    // The Windows key opens it; typing filters; Escape closes.
    d.key(0x5b, 0x5b, true, true);
    assert!(!d.menu_open());
    d.key(0x5b, 0x5b, true, false);
    assert!(d.menu_open());
    for k in b"PROMP" {
        d.key(*k, 0, false, true);
    }
    assert_eq!(d.listed(), [tile]);
    d.key(b'Q', 0, false, true);
    assert!(d.listed().is_empty());
    d.key(0x1b, 1, false, true);
    assert!(!d.menu_open());
}

/// Whether a path exists, for the listing: these do.
fn on_disk(present: &'static [&'static str]) -> impl FnMut(&str) -> bool {
    move |path: &str| present.iter().any(|p| p.eq_ignore_ascii_case(path))
}

fn names(programs: &[Program], (tiles, n): ([Entry; MAX_TILES], usize)) -> Vec<(&str, bool)> {
    tiles[..n].iter().map(|e| (programs[e.program].name, e.installed)).collect()
}

#[test]
fn the_start_menu_lists_default_programs_and_the_catalog() {
    // gala's cmd.exe where every image has it (a boot module in C:\gala):
    // the Command Prompt; the catalog always, none of it installed.
    let tiles = list_programs(PROGRAMS, &mut on_disk(&["C:\\gala\\cmd.exe"]), &mut |_| false);
    assert_eq!(
        names(PROGRAMS, tiles),
        [
            ("Command Prompt", true),
            ("Microsoft Office", false),
            ("FileZilla", false),
            (".NET", false),
            ("Python", false),
            ("Chromium", false),
            ("Git", false),
            ("7-Zip", false),
        ]
    );
    // Installed: where each package's installer puts the program, the
    // per-user places under the boot user's %LOCALAPPDATA%; FileZilla
    // also in the scenarios' portable place. Command Prompt in System32.
    let present = &[
        "C:\\Windows\\System32\\cmd.exe",
        "C:\\gala\\gui_test.exe",
        "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
        "C:\\filezilla\\filezilla.exe",
        "C:\\Program Files\\dotnet\\dotnet.exe",
        "C:\\Users\\gala\\AppData\\Local\\Programs\\Python\\Python313\\python.exe",
        "C:\\Program Files\\Chromium\\Application\\chrome.exe",
        "C:\\Users\\gala\\AppData\\Local\\Programs\\Git\\git-bash.exe",
        "C:\\Program Files\\7-Zip\\7zFM.exe",
    ];
    let tiles = list_programs(PROGRAMS, &mut on_disk(present), &mut |_| false);
    let listed = names(PROGRAMS, tiles);
    assert_eq!(listed.len(), 9);
    assert!(listed.iter().all(|&(_, installed)| installed), "{listed:?}");
    assert_eq!(listed[1], ("Hello window", true));
    // Every tile fits the grid.
    assert!(PROGRAMS.len() <= MAX_TILES);
}

/// The page's Nginx tile is there only where the page offers its
/// package (no QEMU start menu has it), installed or not, after File
/// Explorer; the arguments test's only where its program is.
#[test]
fn a_page_package_is_listed_only_where_the_page_offers_it() {
    let present = &["C:\\Windows\\explorer.exe", "C:\\gala\\args\\args_test.exe"];
    let offers_nginx = &mut |name: &str| name == "nginx";
    let listed = names(PROGRAMS, list_programs(PROGRAMS, &mut on_disk(present), offers_nginx));
    assert_eq!(
        listed[..3],
        [("Arguments test", true), ("File Explorer", true), (WEB_SERVER, false)]
    );
    let installed = &["C:\\nginx\\nginx.exe"];
    let listed = names(PROGRAMS, list_programs(PROGRAMS, &mut on_disk(installed), offers_nginx));
    assert_eq!(listed[0], (WEB_SERVER, true));
    // Not offered: no tile, even with Nginx on C: (QEMU's nginx images).
    let listed = names(PROGRAMS, list_programs(PROGRAMS, &mut on_disk(installed), &mut |_| false));
    assert!(listed.iter().all(|&(n, _)| n != WEB_SERVER), "{listed:?}");
}

#[test]
fn the_listing_has_one_tile_per_name_and_finds_the_first_existing_path() {
    const TABLE: &[Program] = &[
        Program {
            name: "Tool",
            paths: &["C:\\a\\tool.exe"],
            arguments: "",
            start_in: "",
            colors: (0, 0),
            package: None,
        },
        Program {
            name: "Tool",
            paths: &["C:\\b\\tool.exe"],
            arguments: "",
            start_in: "",
            colors: (0, 0),
            package: None,
        },
        Program {
            name: "Gone",
            paths: &["C:\\gone.exe"],
            arguments: "",
            start_in: "",
            colors: (0, 0),
            package: None,
        },
        Program {
            name: "App",
            paths: &["%LOCALAPPDATA%\\App\\app.exe", "%ProgramFiles%\\App\\app.exe"],
            arguments: "",
            start_in: "",
            colors: (0, 0),
            package: Some(Package::Winget("Vendor.App")),
        },
        Program {
            name: "App",
            paths: &["C:\\app.exe"],
            arguments: "",
            start_in: "",
            colors: (0, 0),
            package: None,
        },
    ];
    // The first "Tool" is missing, the second is there: one tile, the
    // second's. "Gone" (no package) is not listed; "App" once, not
    // installed.
    let tiles =
        list_programs(TABLE, &mut on_disk(&["C:\\b\\tool.exe", "C:\\app.exe"]), &mut |_| false);
    assert_eq!(
        tiles.0[..tiles.1],
        [Entry { program: 1, installed: true }, Entry { program: 3, installed: false },]
    );
    // The machine scope's place when the user's is empty.
    let mut buf = [0; 260];
    let found = TABLE[3].find(&mut on_disk(&["C:\\Program Files\\App\\app.exe"]), &mut buf);
    assert_eq!(found, Some((1, "C:\\Program Files\\App\\app.exe")));
}

/// A tile starts where its Windows shortcut's "Start in" says: Command
/// Prompt (and Git Bash) in the user's profile, %HOMEDRIVE%%HOMEPATH%
/// as the boot user's environment has it; the others in their target's
/// own directory.
#[test]
fn a_tile_starts_in_its_shortcuts_start_in_directory() {
    let tile = |name: &str| PROGRAMS.iter().find(|p| p.name == name).unwrap();
    let mut buf = [0; 260];
    assert_eq!(
        tile("Command Prompt").start_directory("C:\\Windows\\System32\\cmd.exe", &mut buf),
        Some("C:\\Users\\gala\\")
    );
    let mut buf = [0; 260];
    assert_eq!(
        tile("Git").start_directory("C:\\Program Files\\Git\\git-bash.exe", &mut buf),
        Some("C:\\Users\\gala\\")
    );
    let mut buf = [0; 260];
    assert_eq!(
        tile(TASK_MANAGER).start_directory("C:\\Windows\\System32\\Taskmgr.exe", &mut buf),
        Some("C:\\Windows\\System32\\")
    );
    let mut buf = [0; 260];
    assert_eq!(
        tile(ARGUMENTS_TEST).start_directory("C:\\gala\\args\\args_test.exe", &mut buf),
        Some("C:\\gala\\args\\")
    );
    // A "Start in" with its own trailing backslash keeps one; one that
    // does not fit is None.
    let mut p = Program {
        name: "",
        paths: &[],
        arguments: "",
        start_in: "%SystemDrive%\\",
        colors: (0, 0),
        package: None,
    };
    let mut buf = [0; 260];
    assert_eq!(p.start_directory("C:\\x\\a.exe", &mut buf), Some("C:\\"));
    const LONG: &str = concat!(
        "%ProgramFiles%%ProgramFiles%%ProgramFiles%%ProgramFiles%%ProgramFiles%",
        "%ProgramFiles%%ProgramFiles%%ProgramFiles%%ProgramFiles%%ProgramFiles%",
        "%ProgramFiles%%ProgramFiles%%ProgramFiles%%ProgramFiles%%ProgramFiles%",
        "%ProgramFiles%%ProgramFiles%%ProgramFiles%%ProgramFiles%%ProgramFiles%"
    );
    p.start_in = LONG;
    let mut buf = [0; 260];
    assert_eq!(p.start_directory("C:\\x\\a.exe", &mut buf), None);
}

#[test]
fn a_tile_not_installed_shows_a_download_badge_and_a_click_asks_for_it() {
    let (mut d, _) = desktop_with_window();
    let office = PROGRAMS.iter().position(|p| p.name == "Microsoft Office").unwrap();
    d.set_programs(&[
        Entry { program: 0, installed: true },
        Entry { program: office, installed: false },
    ]);
    let start = d.start_rect();
    click(&mut d, start.x + 10, start.y + 10);
    assert!(d.menu_open());
    // The badge: the accent over the icon's bottom-right corner, on the
    // second tile only.
    let badge = |d: &Desktop, k: usize| {
        let r = d.menu_item_rect(k);
        let (ix, iy) = (r.x + (r.w - 32) / 2, r.y + 10);
        d.pixel(ix + 23, iy + 28)
    };
    assert_eq!(badge(&d, 1), ACCENT);
    assert_ne!(badge(&d, 0), ACCENT);
    // Its name on two lines: something drawn on the second.
    let r = d.menu_item_rect(1);
    let dark = |c: u32| (c & 0xff) < 0x80 && (c >> 8 & 0xff) < 0x80 && (c >> 16 & 0xff) < 0x80;
    let second = (r.x..r.x + r.w).any(|x| (r.y + 63..r.y + 78).any(|y| dark(d.pixel(x, y))));
    assert!(second);
    // A click hands the program to the caller, which installs it; the
    // menu stays open, the tile showing where the install is
    // (a_package_tile_installs_with_a_bar_on_the_tile).
    click(&mut d, r.x + 20, r.y + 10);
    assert!(d.menu_open());
    assert_eq!(d.take_launch().and_then(Launch::program).map(|p| p.name), Some("Microsoft Office"));
}

#[test]
fn a_package_tile_installs_with_a_bar_on_the_tile() {
    let (mut d, _) = desktop_with_window();
    let office = PROGRAMS.iter().position(|p| p.name == "Microsoft Office").unwrap();
    d.set_programs(&[
        Entry { program: 0, installed: true },
        Entry { program: office, installed: false },
    ]);
    let start = d.start_rect();
    click(&mut d, start.x + 10, start.y + 10);
    let r = d.menu_item_rect(1);
    // A click on a tile that is not installed asks for its install and
    // keeps the menu open: the tile shows where the install is, as a
    // distribution's does, instead of a console window.
    click(&mut d, r.x + 20, r.y + 10);
    assert!(d.menu_open());
    assert_eq!(d.take_launch().and_then(Launch::program).map(|p| p.name), Some("Microsoft Office"));
    let (bx, by) = (r.x + 13, r.y + 69);
    assert_eq!(d.pixel(bx, by), ACCENT);
    // A second click while it installs asks for nothing.
    click(&mut d, r.x + 20, r.y + 10);
    assert!(d.take_launch().is_none());
    // What the install reports moves the bar: half the download is 40%
    // of the bar (the download is its middle three fifths), so its right
    // half is still the track's grey.
    d.install_progress(office, Some(pkg::Progress::Downloading(50)));
    assert_eq!(d.pixel(bx + 20, by), ACCENT);
    assert_ne!(d.pixel(bx + 50, by), ACCENT);
    // A failure turns the bar red, and a click tries again.
    d.install_progress(office, Some(pkg::Progress::Failed(4)));
    assert_eq!(d.pixel(bx, by), CLOSE_HOVER);
    assert_eq!(d.pixel(bx + 50, by), CLOSE_HOVER);
    click(&mut d, r.x + 20, r.y + 10);
    assert!(d.menu_open());
    assert_eq!(d.take_launch().and_then(Launch::program).map(|p| p.name), Some("Microsoft Office"));
    // Installed: the list again and the install's last word (state 3),
    // as `install_progress` has it from gala; the bar goes with the
    // badge, and a click starts the program (the menu closes).
    d.set_programs(&[
        Entry { program: 0, installed: true },
        Entry { program: office, installed: true },
    ]);
    d.install_progress(office, None);
    assert!(d.installs.is_empty());
    assert_ne!(d.pixel(bx, by), ACCENT);
    assert_ne!(d.pixel(bx + 50, by), ACCENT);
    click(&mut d, r.x + 20, r.y + 10);
    assert!(!d.menu_open());
    assert_eq!(d.take_launch().and_then(Launch::program).map(|p| p.name), Some("Microsoft Office"));
}

/// A tile whose install went quiet: its `gala install` ended without
/// saying how it went (killed, or it faulted before it could report),
/// so no word is coming. The watch is on the installer's process, not
/// on a silence: an install may say nothing for half an hour (Office's
/// does), and `process_ended` is the word that it never will.
#[test]
fn an_installer_gone_without_a_word_leaves_the_tile_grey_with_a_question_mark() {
    let (mut d, _) = desktop_with_window();
    let office = PROGRAMS.iter().position(|p| p.name == "Microsoft Office").unwrap();
    d.set_programs(&[
        Entry { program: 0, installed: true },
        Entry { program: office, installed: false },
    ]);
    let start = d.start_rect();
    click(&mut d, start.x + 10, start.y + 10);
    let r = d.menu_item_rect(1);
    click(&mut d, r.x + 20, r.y + 10);
    assert_eq!(d.take_launch().and_then(Launch::program).map(|p| p.name), Some("Microsoft Office"));
    // The installer's pid, as `start_from_menu` reports it, and half a
    // download.
    d.install_started(office, Some(7));
    d.install_progress(office, Some(pkg::Progress::Downloading(50)));
    let (bx, by) = (r.x + 13, r.y + 69);
    let (ix, iy) = (r.x + (r.w - 32) / 2, r.y + 10);
    let icon = d.pixel(ix + 4, iy + 4);
    assert_eq!(d.pixel(bx, by), ACCENT);
    // Another process ending is not this install's.
    d.installers_gone(&[8]);
    assert_eq!(d.pixel(bx, by), ACCENT);
    assert!(d.tray.balloon.is_none());
    // Its own: the bar stays where it got to, in grey, the icon turns
    // grey under a question mark, and it is told above the notification
    // area as any install that ends is.
    d.installers_gone(&[7]);
    assert_eq!(d.pixel(bx, by), TEXT_DIM);
    assert_ne!(d.pixel(bx + 50, by), TEXT_DIM, "the bar says how far it got");
    assert_ne!(d.pixel(ix + 4, iy + 4), icon, "the icon is grey");
    let (qx, qy) = (ix + 20, iy + 20);
    assert_eq!(d.pixel(qx + 8, qy + 9), 0x00ff_ffff, "the question mark");
    assert_eq!(d.pixel(qx + 8, qy + 2), TEXT_DIM, "its badge");
    let said = d.tray.balloon.as_ref().map(|b| (b.title.clone(), b.text.clone()));
    assert_eq!(
        said,
        Some((
            title("Microsoft Office"),
            title(
                "The install went quiet: its installer is gone with no word. A click tries again."
            )
        ))
    );
    // Told once, however often the word comes.
    for _ in 0..tray::BALLOON_SECONDS {
        d.tray.tick();
    }
    d.tray_changed();
    d.refresh();
    d.installers_gone(&[7]);
    assert!(d.tray.balloon.is_none(), "told twice");
    // A click tries again, as it does on a tile whose install failed.
    click(&mut d, r.x + 20, r.y + 10);
    assert!(d.menu_open());
    assert_eq!(d.take_launch().and_then(Launch::program).map(|p| p.name), Some("Microsoft Office"));
    assert_eq!(d.pixel(bx, by), ACCENT);
    // An installer that never started leaves the tile the same way:
    // there is no word to wait for either, and it says so.
    d.install_started(office, None);
    assert_eq!(d.pixel(bx, by), TEXT_DIM);
    assert_eq!(d.pixel(qx + 8, qy + 9), 0x00ff_ffff);
    assert_eq!(
        d.tray.balloon.as_ref().map(|b| b.text.clone()),
        Some(title("The install never started. A click tries again."))
    );
    // Installed after all (the install got that far before its
    // installer died): the listing draws the tile installed and says so.
    d.set_programs(&[
        Entry { program: 0, installed: true },
        Entry { program: office, installed: true },
    ]);
    assert!(d.installs.is_empty());
    assert_eq!(
        d.tray.balloon.as_ref().map(|b| b.text.clone()),
        Some(title("Installed. Its tile starts it now."))
    );
}

/// A distribution's install is watched the same way: one watch list for
/// both (`installers`), one badge, one notification.
#[test]
fn a_distributions_installer_gone_without_a_word_is_told_the_same_way() {
    let mut d = menu_with_linux(linux::Listing::default());
    let tile = d.linux_tile_rect(0);
    click(&mut d, tile.x + 20, tile.y + 20);
    let ubuntu = linux::Name::new(b"Ubuntu").unwrap();
    assert!(matches!(d.take_launch(), Some(Launch::Linux(linux::Request::Install(..)))));
    d.linux_install_started(ubuntu, Some(11));
    d.linux_progress(ubuntu, Some(linux::Progress::Downloading(50)));
    let (bx, by) = (tile.x + 13, tile.y + 69);
    assert_eq!(d.pixel(bx, by), ACCENT);
    d.installers_gone(&[11]);
    assert_eq!(d.pixel(bx, by), TEXT_DIM);
    let (ix, iy) = (tile.x + (tile.w - 32) / 2, tile.y + 10);
    let (qx, qy) = (ix + 20, iy + 20);
    assert_eq!(d.pixel(qx + 8, qy + 9), 0x00ff_ffff, "the question mark");
    let said = d.tray.balloon.as_ref().map(|b| (b.title.clone(), b.text.clone()));
    assert_eq!(
        said,
        Some((
            title("Ubuntu"),
            title(
                "The install went quiet: its installer is gone with no word. A click tries again."
            )
        ))
    );
    // A click tries again: the tile stops being quiet at once, and its
    // bar starts over where `wsl --import` starts, at nothing
    // downloaded, so there is nothing to fill it with until the bytes
    // come in.
    click(&mut d, tile.x + 20, tile.y + 20);
    assert!(matches!(d.take_launch(), Some(Launch::Linux(linux::Request::Install(..)))));
    assert_ne!(d.pixel(qx + 8, qy + 9), 0x00ff_ffff, "the question mark is gone");
    assert_ne!(d.pixel(bx, by), TEXT_DIM, "and the grey bar with it");
    d.linux_progress(ubuntu, Some(linux::Progress::Downloading(50)));
    assert_eq!(d.pixel(bx, by), ACCENT);
}

/// The watch holds the installs that are still waiting for a word and
/// no others: a pid is known only once `start_from_menu` has reported
/// it, and it is forgotten with the install it belongs to (every
/// process that ends is asked about, so a stale pid would be a tile
/// turned grey for a stranger's process).
#[test]
fn the_watch_holds_only_the_installs_still_waiting_for_a_word() {
    let (mut d, _) = desktop_with_window();
    let office = PROGRAMS.iter().position(|p| p.name == "Microsoft Office").unwrap();
    let listed =
        |installed| [Entry { program: 0, installed: true }, Entry { program: office, installed }];
    d.set_programs(&listed(false));
    let start = d.start_rect();
    click(&mut d, start.x + 10, start.y + 10);
    let r = d.menu_item_rect(1);
    let watched = |d: &Desktop| d.installers.iter().map(|&(_, pid)| pid).collect::<Vec<u64>>();
    // Clicked, but `start_from_menu` has not run yet: no pid to watch.
    click(&mut d, r.x + 20, r.y + 10);
    assert!(watched(&d).is_empty());
    d.install_started(office, Some(7));
    assert_eq!(watched(&d), [7]);
    // An install that ended waits for nothing: a failure, a tile gone
    // quiet, the install's own last word, the listing that draws it
    // installed.
    d.install_progress(office, Some(pkg::Progress::Failed(4)));
    assert!(watched(&d).is_empty());
    click(&mut d, r.x + 20, r.y + 10);
    d.install_started(office, Some(8));
    d.installers_gone(&[8]);
    assert!(watched(&d).is_empty());
    click(&mut d, r.x + 20, r.y + 10);
    d.install_started(office, Some(9));
    d.install_progress(office, None);
    assert!(watched(&d).is_empty());
    click(&mut d, r.x + 20, r.y + 10);
    d.install_started(office, Some(10));
    assert_eq!(watched(&d), [10]);
    d.set_programs(&listed(true));
    assert!(watched(&d).is_empty());
}

/// An install that ends says so above the notification area, as
/// Windows does: the name on the balloon a program's icon would raise,
/// and whether it worked. The tile is out of sight as soon as the menu
/// is closed, so the tile's bar alone is not enough.
#[test]
fn an_install_that_ends_is_told_above_the_notification_area() {
    let (mut d, _) = desktop_with_window();
    let office = PROGRAMS.iter().position(|p| p.name == "Microsoft Office").unwrap();
    let listed =
        |installed| [Entry { program: 0, installed: true }, Entry { program: office, installed }];
    d.set_programs(&listed(false));
    // Nothing is told while it is going on: the tile shows that.
    d.install_progress(office, Some(pkg::Progress::Resolving));
    d.install_progress(office, Some(pkg::Progress::Downloading(50)));
    assert!(d.tray.balloon.is_none() && d.card.is_none());
    // It failed: the program's name, what gala's exit code stands for,
    // on a card above the notification area.
    d.install_progress(office, Some(pkg::Progress::Failed(2)));
    let said = d.tray.balloon.as_ref().map(|b| (b.title.clone(), b.text.clone()));
    assert_eq!(
        said,
        Some((
            title("Microsoft Office"),
            title("The install failed: the source has no such package or version.")
        ))
    );
    let card = d.card.as_ref().map(|(r, _)| *r).unwrap();
    assert_eq!(card.x + card.w, 1024 - 12);
    assert_eq!(card.y + card.h, 768 - i64::from(TASKBAR) - 12);
    // It goes when its time is up, as a program's balloon does, and the
    // same failure reported again does not tell it twice.
    for _ in 0..tray::BALLOON_SECONDS {
        d.tray.tick();
    }
    d.tray_changed();
    d.refresh();
    assert!(d.card.is_none());
    d.install_progress(office, Some(pkg::Progress::Failed(2)));
    assert!(d.tray.balloon.is_none(), "told twice");
    // A click tries again and it works: the listing that draws the tile
    // installed is what tells it, and the install's own last word then
    // has nothing to add.
    d.install_progress(office, Some(pkg::Progress::Resolving));
    d.set_programs(&listed(true));
    let said = d.tray.balloon.as_ref().map(|b| (b.title.clone(), b.text.clone()));
    assert_eq!(
        said,
        Some((title("Microsoft Office"), title("Installed. Its tile starts it now.")))
    );
    d.tray.balloon = None;
    d.install_progress(office, None);
    assert!(d.tray.balloon.is_none(), "told twice");
    // An install whose last word comes before the listing catches up is
    // told by that last word instead, so it is never missed.
    d.set_programs(&listed(false));
    d.install_progress(office, Some(pkg::Progress::Installing));
    d.install_progress(office, None);
    assert_eq!(
        d.tray.balloon.as_ref().map(|b| b.text.clone()),
        Some(title("Installed. Its tile starts it now."))
    );
    // It is the newest thing on the screen: in front of the start menu
    // where they meet, and it is what a click there takes away (the
    // menu's foot is under it, and keeps its click).
    let start = d.start_rect();
    click(&mut d, start.x + 10, start.y + 10);
    let card = d.card.as_ref().map(|(r, _)| *r).unwrap();
    let under = (card.x + 8, card.y + card.h - 4);
    assert!(d.menu_rect().contains(under.0, under.1), "nothing to be in front of");
    click(&mut d, under.0, under.1);
    assert!(d.card.is_none() && d.tray.balloon.is_none());
    assert!(!d.menu_open() && d.take_launch().is_none());
}

#[test]
fn enter_in_the_start_menu_starts_the_first_tile_at_once() {
    let (mut d, _) = desktop_with_window();
    d.set_programs(&[Entry { program: 0, installed: true }]);
    d.key(0x5b, 0x5b, true, true);
    d.key(0x5b, 0x5b, true, false);
    assert!(d.menu_open());
    d.key(0x0d, 0x1c, false, true);
    assert!(!d.menu_open());
    assert_eq!(d.take_launch().and_then(Launch::program).map(|p| p.name), Some("Command Prompt"));
}

#[test]
fn the_caption_drags_and_its_buttons_minimize_and_close() {
    let (mut d, a) = desktop_with_window();
    // Drag by the caption: (350, 110) to (450, 210).
    go(&mut d, 350, 110, 0);
    go(&mut d, 350, 110, 1);
    go(&mut d, 400, 160, 1);
    go(&mut d, 450, 210, 1);
    go(&mut d, 450, 210, 0);
    let w = d.s.window(a).unwrap();
    assert_eq!((w.x, w.y), (400, 200));
    // The drag's end: WM_MOVE with the client area's screen position.
    // Close: WM_SYSCOMMAND SC_CLOSE for the program (on release over the
    // button), as Windows sends.
    let close = (400 + 400 - 20, 200 + 15);
    click(&mut d, close.0, close.1);
    let mut out = [InputEvent::NONE; 4];
    let n = d.take_input(7, &mut out);
    assert_eq!(out[..n].iter().map(|e| e.message).collect::<Vec<_>>(), [WM_MOVE, WM_SYSCOMMAND]);
    assert_eq!(out[0].lparam, (200 + 33) << 16 | (400 + 1));
    assert_eq!((out[1].window, out[1].wparam), (a, SC_CLOSE));
    // Maximize: SC_MAXIMIZE (DefWindowProc places the window).
    click(&mut d, 400 + 400 - 46 - 20, 215);
    let n = d.take_input(7, &mut out);
    assert_eq!((out[..n].len(), out[0].message, out[0].wparam), (1, WM_SYSCOMMAND, SC_MAXIMIZE));
    // Minimize: gone from the screen, still on the taskbar; its taskbar
    // button brings it back.
    click(&mut d, 400 + 400 - 2 * 46 - 20, 215);
    assert!(d.s.window(a).unwrap().minimized);
    assert_eq!(d.hit(600, 300), Hit::Nothing);
    // The program is told (IsIconic), and again when it comes back.
    let n = d.take_input(7, &mut out);
    assert_eq!((n, out[0].window, out[0].message, out[0].wparam), (1, a, GALA_WM_MINIMIZED, 1));
    let (_, button) = d.tasks()[0];
    click(&mut d, button.x + 10, button.y + 10);
    assert!(!d.s.window(a).unwrap().minimized);
    assert_eq!(d.s.active, Some(a));
    let n = d.take_input(7, &mut out);
    assert_eq!((n, out[0].message, out[0].wparam), (1, GALA_WM_MINIMIZED, 0));
}

#[test]
fn a_right_click_on_the_caption_goes_to_the_program_for_its_window_menu() {
    let (mut d, a) = desktop_with_window();
    let b = d.create(7, 600, 400, 200, 150, &title("Other"), 0).unwrap();
    d.show(b, 7, true).unwrap();
    assert_eq!(d.s.active, Some(b));
    // On window a's caption: it comes forward and is active, and its
    // program gets WM_NCRBUTTONDOWN/UP with HTCAPTION and the screen
    // point (its DefWindowProc shows the window menu there).
    right_click(&mut d, 350, 110);
    assert_eq!(d.s.active, Some(a));
    let mut out = [InputEvent::NONE; 8];
    let n = d.take_input(7, &mut out);
    let got: Vec<(u32, u32, u64, u64)> =
        out[..n].iter().map(|e| (e.window, e.message, e.wparam, e.lparam)).collect();
    let pt = 110 << 16 | 350;
    assert!(got.contains(&(a, WM_NCRBUTTONDOWN, HTCAPTION, pt)), "{got:x?}");
    assert!(got.contains(&(a, WM_NCRBUTTONUP, HTCAPTION, pt)), "{got:x?}");
    assert!(!got.iter().any(|g| g.1 == WM_RBUTTONDOWN || g.1 == WM_RBUTTONUP));
}

#[test]
fn a_program_minimizes_and_restores_its_window() {
    let (mut d, a) = desktop_with_window();
    // GalaWindowShow 2 (user32's SC_MINIMIZE): on the taskbar only, not
    // active, and nothing is sent back.
    d.show_minimized(a, 7).unwrap();
    assert!(d.s.window(a).unwrap().minimized);
    assert_eq!(d.hit(600, 300), Hit::Nothing);
    assert_ne!(d.s.active, Some(a));
    assert_eq!(d.tasks().len(), 1);
    assert!(d.s.input.is_empty());
    // Another process may not.
    assert!(d.show_minimized(a, 8).is_err());
    // GalaWindowShow 1 (SC_RESTORE): back.
    d.show(a, 7, true).unwrap();
    assert!(!d.s.window(a).unwrap().minimized);
    assert_eq!(d.s.active, Some(a));
}

#[test]
fn clicks_in_a_client_area_go_to_its_program() {
    let (mut d, a) = desktop_with_window();
    let (ox, oy) = d.s.window(a).unwrap().client_origin();
    click(&mut d, ox + 10, oy + 20);
    let mut out = [InputEvent::NONE; 8];
    let n = d.take_input(7, &mut out);
    let msgs: Vec<u32> = out[..n].iter().map(|e| e.message).collect();
    assert_eq!(msgs, [WM_MOUSEMOVE, WM_LBUTTONDOWN, WM_LBUTTONUP]);
    assert_eq!(out[1].lparam, 20 << 16 | 10);
    assert_eq!(out[1].wparam, 1); // MK_LBUTTON
    assert!(!d.has_input(7));
}

#[test]
fn the_clock_shows_utc_time_and_date() {
    // 2026-11-01 18:52 UTC: minutes since 1601.
    let days = 134_774 + 20_758; // 1601 -> 1970 -> 2026-11-01
    let (time, tn, date, dn) = clock((days * 24 * 60 + 18 * 60 + 52) as u64);
    assert_eq!((&time[..tn], &date[..dn]), (&b"6:52 PM"[..], &b"11/1/2026"[..]));
    let (time, tn, _, _) = clock((days * 24 * 60 + 52) as u64);
    assert_eq!(&time[..tn], b"12:52 AM");
}

#[test]
fn place_resizes_keeping_the_client_pixels_and_set_title_renames() {
    let (mut d, a) = desktop_with_window();
    let red = [0x00ff_0000u32; 4];
    d.present(a, Rect { x: 0, y: 0, w: 2, h: 2 }, &red, 2).unwrap();
    d.place(a, 7, 100, 50, 500, 400).unwrap();
    let w = d.s.window(a).unwrap();
    assert_eq!((w.x, w.y, w.w, w.h), (100, 50, 500, 400));
    let (ox, oy) = w.client_origin();
    assert_eq!(d.pixel(ox + 1, oy + 1), 0x00ff_0000);
    assert_eq!(d.pixel(ox + 450, oy + 300), 0x00ff_ffff);
    assert_eq!(d.place(a, 8, 0, 0, 500, 400).err(), Some(NtStatus::INVALID_HANDLE));
    d.set_title(a, 7, &title("Renamed")).unwrap();
    assert_eq!(d.s.window(a).unwrap().title, title("Renamed"));
}

#[test]
fn qoi_pictures_decode_and_cover_the_screen() {
    // 2 x 2: red (RGB chunk), red (RUN 1), green (RGB), red (INDEX of
    // red: (255 * 3 + 255 * 11) % 64 = 50), then the end marker.
    let mut data = Vec::new();
    data.extend_from_slice(b"qoif");
    data.extend_from_slice(&2u32.to_be_bytes());
    data.extend_from_slice(&2u32.to_be_bytes());
    data.extend_from_slice(&[3, 0, 0xfe, 255, 0, 0, 0xc0, 0xfe, 0, 255, 0, 50]);
    data.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
    let p = paint::decode_qoi(&data).unwrap();
    assert_eq!((p.w, p.h), (2, 2));
    assert_eq!(p.pixels, [0xff0000, 0xff0000, 0x00ff00, 0xff0000]);
    // DIFF (+1, -2, 0 from green) and LUMA (dg +10, dr - dg = 0,
    // db - dg = -8 from that).
    let mut more = data[..14].to_vec();
    more.extend_from_slice(&[0xfe, 0, 255, 0, 0x40 | 3 << 4 | 2, 0x80 | 42, 0x80, 0xc0]);
    more.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
    let q = paint::decode_qoi(&more).unwrap();
    assert_eq!(q.pixels, [0x00ff00, 0x01fd00, 0x0b0702, 0x0b0702]);
    // Truncated: no picture.
    assert!(paint::decode_qoi(&data[..16]).is_none());
    // A 2 x 2 picture covers a 4 x 2 screen: scaled by 2, centred, the
    // overflow rows cropped.
    let w = Wallpaper::new(4, 2, Some(&p)).unwrap();
    assert_eq!(w.pixel(0, 0) & 0xffffff, 0xff0000);
}

#[test]
fn a_frameless_window_is_all_client_area_yet_an_application_window() {
    // A program that draws its own frame (Chromium's WM_NCCALCSIZE).
    let (mut d, a) = desktop_with_window();
    let f = d.create(7, 300, 120, 200, 100, &title("own frame"), STYLE_FRAMELESS).unwrap();
    let w = d.s.window(f).unwrap();
    assert_eq!((w.client_size(), w.client_origin()), ((200, 100), (300, 120)));
    let blue = [0x0000_00ffu32; 4];
    d.present(f, Rect { x: 100, y: 0, w: 2, h: 2 }, &blue, 2).unwrap();
    d.show(f, 7, true).unwrap();
    // Its top rows are its own (no caption), it is active and on the
    // taskbar.
    assert_eq!(d.pixel(400, 120), 0x0000_00ff);
    assert_eq!(d.s.active, Some(f));
    assert_eq!(d.tasks().len(), 2);
    // A click on its top row is the program's, in its coordinates.
    let mut out = [InputEvent::NONE; 16];
    d.take_input(7, &mut out);
    click(&mut d, 460, 121);
    let n = d.take_input(7, &mut out);
    let down = out[..n].iter().find(|e| e.message == WM_LBUTTONDOWN).unwrap();
    assert_eq!((down.window, down.lparam), (f, 1 << 16 | 160));
    // Another window raised above it stays above it.
    d.s.raise(a);
    assert_ne!(d.pixel(400, 120), 0x0000_00ff);
    // Popup and frameless together are refused.
    assert!(d.create(7, 0, 0, 10, 10, &[], STYLE_POPUP | STYLE_FRAMELESS).is_err());
}

#[test]
fn a_frameless_window_is_dragged_when_its_program_asks() {
    // A program that draws its own caption asks for the drag on a button
    // down in it (WM_NCHITTEST said HTCAPTION): the window follows the
    // pointer until the button goes up, then gets WM_MOVE.
    let (mut d, _) = desktop_with_window();
    let f = d.create(7, 300, 120, 200, 100, &title("own frame"), STYLE_FRAMELESS).unwrap();
    d.show(f, 7, true).unwrap();
    go(&mut d, 350, 125, 0);
    go(&mut d, 350, 125, 1);
    // Not the owner's window: refused; no button down: refused.
    assert_eq!(d.begin_drag(f, 8), Err(NtStatus::INVALID_HANDLE));
    d.begin_drag(f, 7).unwrap();
    go(&mut d, 400, 175, 1);
    assert_eq!(d.s.window(f).map(|w| (w.x, w.y)), Some((350, 170)));
    let mut out = [InputEvent::NONE; 16];
    d.take_input(7, &mut out);
    go(&mut d, 400, 175, 0);
    let n = d.take_input(7, &mut out);
    assert!(out[..n].iter().any(|e| e.message == WM_MOVE && e.window == f));
    assert_eq!(d.begin_drag(f, 7), Err(NtStatus::INVALID_DEVICE_STATE));
    // Its pixels go with it, to its new bottom-right corner.
    let blue = alloc::vec![0x0000_00ffu32; 200 * 100];
    d.present(f, Rect { x: 0, y: 0, w: 200, h: 100 }, &blue, 200).unwrap();
    assert_eq!(d.pixel(350 + 195, 170 + 95), 0x0000_00ff);
}

#[test]
fn a_frameless_window_is_resized_when_its_program_asks() {
    // A press on the program's own border (WM_NCHITTEST HTBOTTOMRIGHT,
    // then HTLEFT): the rectangle follows the pointer and goes to the
    // program as GALA_WM_PLACE when the button is released.
    let (mut d, _) = desktop_with_window();
    let f = d.create(7, 300, 120, 200, 100, &title("own frame"), STYLE_FRAMELESS).unwrap();
    d.show(f, 7, true).unwrap();
    let mut out = [InputEvent::NONE; 16];
    // MAKELONG pairs, as WM_MOVE and WM_SIZE (fits a 32-bit WPARAM).
    let place = |wparam: u64, lparam: u64| {
        (
            i32::from(wparam as u16 as i16),
            i32::from((wparam >> 16) as u16 as i16),
            u32::from(lparam as u16),
            u32::from((lparam >> 16) as u16),
        )
    };
    go(&mut d, 498, 218, 0);
    go(&mut d, 498, 218, 1);
    assert_eq!(d.begin_resize(f, 8, RESIZE_RIGHT | RESIZE_BOTTOM), Err(NtStatus::INVALID_HANDLE));
    d.begin_resize(f, 7, RESIZE_RIGHT | RESIZE_BOTTOM).unwrap();
    go(&mut d, 548, 248, 1);
    d.take_input(7, &mut out);
    go(&mut d, 548, 248, 0);
    let n = d.take_input(7, &mut out);
    let e = out[..n].iter().find(|e| e.message == GALA_WM_PLACE).unwrap();
    assert_eq!(place(e.wparam, e.lparam), (300, 120, 250, 130));
    // The left edge: x moves, the right edge stays.
    go(&mut d, 301, 150, 1);
    d.begin_resize(f, 7, RESIZE_LEFT).unwrap();
    go(&mut d, 281, 150, 1);
    d.take_input(7, &mut out);
    go(&mut d, 281, 150, 0);
    let n = d.take_input(7, &mut out);
    let e = out[..n].iter().find(|e| e.message == GALA_WM_PLACE).unwrap();
    assert_eq!(place(e.wparam, e.lparam), (280, 120, 220, 100));
    // No button down: refused.
    assert_eq!(d.begin_resize(f, 7, RESIZE_LEFT), Err(NtStatus::INVALID_DEVICE_STATE));
}

#[test]
fn a_popup_has_no_frame_stays_on_top_and_does_not_activate() {
    let (mut d, a) = desktop_with_window();
    let p = d.create(7, 320, 150, 100, 60, &title("menu"), STYLE_POPUP).unwrap();
    // The whole window is its client area.
    let w = d.s.window(p).unwrap();
    assert_eq!((w.client_size(), w.client_origin()), ((100, 60), (320, 150)));
    let green = [0x0000_ff00u32; 1];
    d.present(p, Rect { x: 0, y: 0, w: 1, h: 1 }, &green, 1).unwrap();
    d.show(p, 7, true).unwrap();
    assert_eq!(d.pixel(320, 150), 0x0000_ff00);
    // Not active, not on the taskbar.
    assert_eq!(d.s.active, Some(a));
    assert_eq!(d.tasks().len(), 1);
    // Raising the frame keeps the popup above it.
    let (ox, oy) = d.s.window(a).unwrap().client_origin();
    click(&mut d, ox + 5, oy + 200);
    assert_eq!(d.pixel(320, 150), 0x0000_ff00);
    // A click on it goes to it, in its coordinates.
    let mut out = [InputEvent::NONE; 16];
    d.take_input(7, &mut out);
    click(&mut d, 330, 160);
    let n = d.take_input(7, &mut out);
    let down = out[..n].iter().find(|e| e.message == WM_LBUTTONDOWN).unwrap();
    assert_eq!((down.window, down.lparam), (p, 10 << 16 | 10));
    assert_eq!(d.s.active, Some(a));
    // Smaller than a frame is a window all the same (framed or not);
    // wider than the desktop keeps, and unknown styles, are not.
    assert!(d.create(7, 0, 0, 2, 2, &title(""), STYLE_POPUP).is_ok());
    assert!(d.create(7, 0, 0, 2, 2, &title(""), 0).is_ok());
    assert!(d.create(7, 0, 0, crate::nt::winstate::MAX_SIDE + 1, 2, &title(""), 0).is_err());
    assert!(d.create(7, 0, 0, 200, 200, &title(""), 0x8).is_err());
}

#[test]
fn the_capture_gets_the_mouse_everywhere() {
    let (mut d, a) = desktop_with_window();
    let p = d.create(7, 320, 150, 100, 60, &title("menu"), STYLE_POPUP).unwrap();
    d.show(p, 7, true).unwrap();
    assert!(d.capture(p, 8).is_err());
    d.capture(p, 7).unwrap();
    let mut out = [InputEvent::NONE; 16];
    d.take_input(7, &mut out);
    // A click on the desktop, left of and above the popup: to the popup,
    // with negative coordinates; nothing else happens (no start menu).
    let start = d.start_rect();
    click(&mut d, 300, 140);
    let n = d.take_input(7, &mut out);
    let msgs: Vec<(u32, u32)> = out[..n].iter().map(|e| (e.window, e.message)).collect();
    assert_eq!(msgs, [(p, WM_MOUSEMOVE), (p, WM_LBUTTONDOWN), (p, WM_LBUTTONUP)]);
    assert_eq!(out[1].lparam, u64::from((-10i16) as u16) << 16 | u64::from((-20i16) as u16));
    click(&mut d, start.x + 5, start.y + 5);
    assert!(!d.menu_open());
    // Released: the frame's caption works again.
    d.capture(0, 7).unwrap();
    let (ox, oy) = d.s.window(a).unwrap().client_origin();
    click(&mut d, ox + 5, oy + 200);
    let n = d.take_input(7, &mut out);
    assert!(out[..n].iter().any(|e| e.window == a && e.message == WM_LBUTTONDOWN));
    // A destroyed window loses it.
    d.capture(p, 7).unwrap();
    d.destroy(p, 7).unwrap();
    assert_eq!(d.s.captured, None);
}

#[test]
fn icons_scale_by_area_and_show_on_the_taskbar_button() {
    // A 48 x 48 icon, left half opaque red, right half transparent: the
    // 24 x 24 result keeps the halves, colours unchanged at the edges.
    let mut src = [0u32; 48 * 48];
    for (k, p) in src.iter_mut().enumerate() {
        if k % 48 < 24 {
            *p = 0xffff_0000;
        }
    }
    let out = scale_icon(&src, 48).unwrap();
    assert_eq!(out.len(), ICON * ICON);
    assert_eq!(out[0], 0xffff_0000);
    assert_eq!(out[11], 0xffff_0000);
    assert_eq!(out[12], 0);
    // A 32 x 32 one: 4 source pixels for 3 (mixed coverage averaged).
    let opaque = [0xff00_80ffu32; 32 * 32];
    assert!(scale_icon(&opaque, 32).unwrap().iter().all(|&p| p == 0xff00_80ff));
    assert!(scale_icon(&opaque, 64).is_none());

    let (mut d, a) = desktop_with_window();
    let (_, r) = d.tasks()[0];
    let (ix, iy) = (r.x + 10 + 12, r.y + 8 + 12);
    let tile = d.pixel(ix, iy);
    let green = [0xff00_c000u32; 32 * 32];
    d.set_icon(a, 7, &green, 32).unwrap();
    assert_eq!(d.pixel(ix, iy), 0x0000_c000);
    // And at the caption's left, 16 x 16, before the title.
    let caption = d.s.window(a).unwrap().caption_rect();
    assert_eq!(d.pixel(caption.x + 12 + 8, caption.y + i64::from(CAPTION) / 2), 0x0000_c000);
    assert_eq!(d.set_icon(a, 8, &green, 32).err(), Some(NtStatus::INVALID_HANDLE));
    d.set_icon(a, 7, &[], 0).unwrap();
    assert_eq!(d.pixel(ix, iy), tile);
}

#[test]
fn the_windows_key_with_arrows_snaps_the_active_window() {
    let (mut d, a) = desktop_with_window();
    d.s.input.clear();
    let snap = |d: &mut Desktop, vk: u8| {
        d.key(0x5b, 0x5b, true, true);
        d.key(vk, 0, true, true);
        d.key(vk, 0, true, false);
        d.key(0x5b, 0x5b, true, false);
    };
    // Win+Left: a request to fill the left half of the work area; no
    // start menu, no keys for the program.
    snap(&mut d, 0x25);
    assert!(!d.menu_open());
    let work_h = 768 - u64::from(TASKBAR);
    let placed: Vec<_> =
        d.s.input.iter().map(|e| (e.window, e.message, e.wparam, e.lparam)).collect();
    assert_eq!(placed, [(a, GALA_WM_PLACE, 0, 512 | work_h << 16)]);
    // The program moves it; Win+Right: the right half.
    d.place(a, 7, 0, 0, 512, work_h as u32).unwrap();
    d.s.input.clear();
    snap(&mut d, 0x27);
    assert_eq!(d.s.input[0].wparam, 512);
    // Win+Down: back to where it was before the first snap.
    d.s.input.clear();
    snap(&mut d, 0x28);
    assert_eq!(d.s.input[0].message, GALA_WM_PLACE);
    assert_eq!(d.s.input[0].wparam, 300 | 100 << 16);
    assert_eq!(d.s.input[0].lparam, 400 | 300 << 16);
    // Win+Up maximizes; Win+Down on a window not snapped minimizes it.
    d.s.input.clear();
    snap(&mut d, 0x26);
    assert_eq!((d.s.input[0].message, d.s.input[0].wparam), (WM_SYSCOMMAND, SC_MAXIMIZE));
    d.s.input.clear();
    snap(&mut d, 0x28);
    assert!(d.s.window(a).unwrap().minimized);
}

#[test]
fn the_wheel_goes_to_the_window_under_the_pointer() {
    let (mut d, a) = desktop_with_window();
    go(&mut d, 500, 300, 0);
    d.s.input.clear();
    d.wheel(-2);
    let e = &d.s.input[0];
    assert_eq!((e.window, e.message), (a, WM_MOUSEWHEEL));
    assert_eq!((e.wparam >> 16) as u16 as i16, -240);
    let (ox, oy) = d.s.window(a).unwrap().client_origin();
    assert_eq!(e.lparam, d.s.client_lparam(a, 500, 300));
    assert_eq!(e.lparam & 0xffff, (500 - ox) as u64);
    assert_eq!((e.lparam >> 16) & 0xffff, (300 - oy) as u64);
}

#[test]
fn a_docked_window_has_square_corners_and_no_shadow() {
    let (mut d, a) = desktop_with_window();
    let work_h = 768 - TASKBAR;
    // The desktop alone at the points looked at.
    d.place(a, 7, 700, 450, 300, 200).unwrap();
    let (corner, beside, near) = (d.pixel(0, 0), d.pixel(515, 200), d.pixel(503, 200));
    // Floating: the shadow darkens the desktop just right of it.
    d.place(a, 7, 100, 0, 400, work_h).unwrap();
    assert_ne!(d.pixel(503, 200), near);
    // Docked left: the top-left corner is the window's outline, not the
    // desktop showing through a rounding, and no shadow beside it.
    d.place(a, 7, 0, 0, 512, work_h).unwrap();
    assert!(d.s.window(a).unwrap().docked);
    assert_ne!(d.pixel(0, 0), corner);
    assert_eq!(d.pixel(0, 0), d.pixel(0, 1));
    assert_eq!(d.pixel(515, 200), beside);
    // Docked right too; floating again rounds it.
    d.place(a, 7, 512, 0, 512, work_h).unwrap();
    assert!(d.s.window(a).unwrap().docked);
    d.place(a, 7, 100, 100, 400, 300).unwrap();
    assert!(!d.s.window(a).unwrap().docked);
}

/// What `act` sent the program: (window, message, wParam, lParam).
fn sent(d: &mut Desktop) -> Vec<(u32, u32, u64, u64)> {
    let mut out = [InputEvent::NONE; 8];
    let n = d.take_input(7, &mut out);
    out[..n].iter().map(|e| (e.window, e.message, e.wparam, e.lparam)).collect()
}

#[test]
fn named_actions_do_what_the_mouse_and_keys_do() {
    let (mut d, a) = desktop_with_window();
    let b = d.create(7, 50, 60, 300, 200, &title("Other"), 0).unwrap();
    d.show(b, 7, true).unwrap();
    d.s.input.clear();
    let work_h = 768 - u64::from(TASKBAR);
    // Snap left a window that is not active: placed, raised, active.
    assert_eq!(d.s.active, Some(b));
    d.act(a, Action::Snap(SnapTo::Left)).unwrap();
    assert_eq!(sent(&mut d), [(a, GALA_WM_PLACE, 0, 512 | work_h << 16)]);
    assert_eq!(d.s.active, Some(a));
    assert_eq!(d.s.windows.last().map(|w| w.id), Some(a));
    // The program moves it: the list shows it snapped.
    d.place(a, 7, 0, 0, 512, work_h as u32).unwrap();
    let listed = d.list();
    assert_eq!(listed.iter().map(|w| w.id).collect::<Vec<_>>(), [a, b]);
    assert_eq!(listed[0].flags, LISTED_ACTIVE | LISTED_SNAPPED);
    assert_eq!(listed[0].rect, [0, 0, 512, work_h as i32]);
    assert_eq!(&listed[0].title[..listed[0].title_len], &title("Notes")[..]);
    assert_eq!(listed[1].flags, 0);
    // Maximize: SC_MAXIMIZE; once the program filled the work area,
    // Restore is SC_RESTORE.
    d.act(a, Action::Maximize).unwrap();
    assert_eq!(sent(&mut d), [(a, WM_SYSCOMMAND, SC_MAXIMIZE, 0)]);
    d.place(a, 7, 0, 0, 1024, work_h as u32).unwrap();
    assert_eq!(d.list()[0].flags, LISTED_ACTIVE | LISTED_MAXIMIZED);
    d.act(a, Action::Maximize).unwrap();
    assert_eq!(sent(&mut d), []);
    d.act(a, Action::Restore).unwrap();
    assert_eq!(sent(&mut d), [(a, WM_SYSCOMMAND, SC_RESTORE, 0)]);
    // Back in its snapped place, Restore gives it its first rectangle.
    d.place(a, 7, 0, 0, 512, work_h as u32).unwrap();
    d.act(a, Action::Restore).unwrap();
    assert_eq!(sent(&mut d), [(a, GALA_WM_PLACE, 300 | 100 << 16, 400 | 300 << 16)]);
    d.place(a, 7, 300, 100, 400, 300).unwrap();
    // Minimize and Activate: as its taskbar button.
    d.act(a, Action::Minimize).unwrap();
    assert!(d.s.window(a).unwrap().minimized);
    assert_eq!(d.s.active, Some(b));
    assert_eq!(d.list()[0].flags, LISTED_MINIMIZED);
    assert_eq!(sent(&mut d), [(a, GALA_WM_MINIMIZED, 1, 0)]);
    d.act(a, Action::Activate).unwrap();
    assert!(!d.s.window(a).unwrap().minimized);
    assert_eq!(d.s.active, Some(a));
    assert_eq!(sent(&mut d), [(a, GALA_WM_MINIMIZED, 0, 0)]);
    // Move: the program places it; a size no window may have is refused.
    d.act(b, Action::Place { x: 10, y: 20, w: 300, h: 200 }).unwrap();
    assert_eq!(sent(&mut d), [(b, GALA_WM_PLACE, 10 | 20 << 16, 300 | 200 << 16)]);
    assert_eq!(
        d.act(b, Action::Place { x: 0, y: 0, w: 5, h: 5 }),
        Err(NtStatus::INVALID_PARAMETER)
    );
    // Close: SC_CLOSE, the program decides.
    d.act(b, Action::Close).unwrap();
    assert_eq!(sent(&mut d), [(b, WM_SYSCOMMAND, SC_CLOSE, 0)]);
    // No such window, a hidden one, a popup: not acted on.
    assert_eq!(d.act(99, Action::Close), Err(NtStatus::INVALID_HANDLE));
    d.show(b, 7, false).unwrap();
    assert_eq!(d.act(b, Action::Activate), Err(NtStatus::INVALID_HANDLE));
    let p = d.create(7, 0, 0, 50, 50, &[], STYLE_POPUP).unwrap();
    d.show(p, 7, true).unwrap();
    assert_eq!(d.act(p, Action::Maximize), Err(NtStatus::INVALID_HANDLE));
    assert_eq!(d.list().len(), 1);
}

#[test]
fn snap_down_leaves_a_minimized_window_and_up_brings_it_back() {
    let (mut d, a) = desktop_with_window();
    d.act(a, Action::Minimize).unwrap();
    d.s.input.clear();
    d.act(a, Action::Snap(SnapTo::Down)).unwrap();
    assert!(d.s.window(a).unwrap().minimized);
    assert_eq!(sent(&mut d), []);
    d.act(a, Action::Snap(SnapTo::Up)).unwrap();
    assert!(!d.s.window(a).unwrap().minimized);
    assert_eq!(sent(&mut d), [(a, GALA_WM_MINIMIZED, 0, 0), (a, WM_SYSCOMMAND, SC_MAXIMIZE, 0)]);
    assert_eq!(d.s.active, Some(a));
}

#[test]
fn snapping_a_minimized_window_below_another_remembers_its_own_rectangle() {
    let (mut d, a) = desktop_with_window();
    let b = d.create(7, 50, 60, 300, 200, &title("Other"), 0).unwrap();
    d.show(b, 7, true).unwrap();
    d.act(a, Action::Minimize).unwrap();
    // Restoring raises `a` above `b` (their places in the list change).
    d.act(a, Action::Snap(SnapTo::Left)).unwrap();
    assert_eq!(d.s.window(a).unwrap().unsnapped, Some((300, 100, 400, 300)));
    assert_eq!(d.s.window(b).unwrap().unsnapped, None);
}

#[test]
fn a_drag_takes_the_capture_from_its_window() {
    // As Windows' move and size loops: a window that holds the mouse
    // capture (a program that captures on every button down) and asks
    // for a drag or a resize loses the capture to it; the window follows
    // the pointer and its moves are redrawn.
    let (mut d, _) = desktop_with_window();
    let f = d.create(7, 300, 120, 200, 100, &title("own frame"), STYLE_FRAMELESS).unwrap();
    d.show(f, 7, true).unwrap();
    go(&mut d, 350, 125, 0);
    go(&mut d, 350, 125, 1);
    d.capture(f, 7).unwrap();
    d.begin_drag(f, 7).unwrap();
    let damage = go(&mut d, 400, 175, 1);
    assert_eq!(d.s.window(f).map(|w| (w.x, w.y)), Some((350, 170)));
    assert!(
        damage.iter().any(|r| r.x <= 350 && r.y <= 170 && r.x + r.w >= 550 && r.y + r.h >= 270)
    );
    go(&mut d, 400, 175, 0);
    // The same for a resize.
    go(&mut d, 548, 268, 1);
    d.capture(f, 7).unwrap();
    d.begin_resize(f, 7, RESIZE_RIGHT | RESIZE_BOTTOM).unwrap();
    go(&mut d, 578, 288, 1);
    let mut out = [InputEvent::NONE; 16];
    d.take_input(7, &mut out);
    go(&mut d, 578, 288, 0);
    let n = d.take_input(7, &mut out);
    assert!(out[..n].iter().any(|e| e.message == GALA_WM_PLACE && e.window == f));
}

/// A live 640 x 480 desktop shown by nothing, with window "Kept" at (40,
/// 30) whose client area (from (41, 63)) is red.
fn unshown_desktop_with_red_window() -> (Desktop, u32) {
    let mut d = Desktop::new();
    d.set_screen(640, 480).unwrap();
    d.s.live = true;
    let a = d.create(9, 40, 30, 300, 200, &title("Kept"), 0).unwrap();
    d.show(a, 9, true).unwrap();
    let red = [0x00ff_0000u32; 100 * 50];
    let area = d.present(a, Rect { x: 0, y: 0, w: 100, h: 50 }, &red, 100).unwrap();
    d.s.add_damage(area);
    redraw_damage(&mut d);
    (d, a)
}

fn test_frame(d: &Desktop) -> &Frame {
    match &d.presenter {
        Presenter::Test(f) => f,
        _ => panic!("not shown by a Test frame"),
    }
}

/// Every pixel of the frame is the desktop's composition.
fn frame_matches(d: &Desktop) {
    let f = test_frame(d);
    let (w, h) = f.size();
    assert_eq!((i64::from(w), i64::from(h)), d.s.screen);
    for y in 0..h {
        for x in 0..w {
            assert_eq!(f.pixel(x, y), Some(d.pixel(x.into(), y.into())), "at ({x}, {y})");
        }
    }
}

#[test]
fn a_desktop_shown_by_nothing_keeps_its_windows_and_pixels() {
    let (mut d, a) = unshown_desktop_with_red_window();
    // Nothing shows it: no damage left over, the window and its pixels
    // are the desktop's.
    assert_eq!(d.presenter.kind(), Kind::None);
    assert!(d.s.damage.is_empty());
    assert_eq!(d.pixel(41 + 10, 63 + 10), 0x00ff_0000);
    // A Test frame attached gets the whole desktop.
    let old = d.set_presenter(Presenter::Test(Frame::new(640, 480).unwrap())).unwrap();
    assert_eq!(old.kind(), Kind::None);
    frame_matches(&d);
    assert_eq!(test_frame(&d).pixel(41 + 10, 63 + 10), Some(0x00ff_0000));
    assert_eq!(test_frame(&d).flushes(), 1);
    // A change is damage, which reaches the frame.
    let green = [0x0000_c000u32; 4];
    let area = d.present(a, Rect { x: 10, y: 10, w: 2, h: 2 }, &green, 2).unwrap();
    d.s.add_damage(area);
    redraw_damage(&mut d);
    assert_eq!(test_frame(&d).pixel(41 + 10, 63 + 10), Some(0x0000_c000));
    assert_eq!(test_frame(&d).flushes(), 2);
    frame_matches(&d);
    // Detached: the old frame stays as it was, the desktop keeps the
    // change made meanwhile; a new frame shows it.
    let old = d.set_presenter(Presenter::None).unwrap();
    let blue = [0x0000_00ffu32; 4];
    let area = d.present(a, Rect { x: 10, y: 10, w: 2, h: 2 }, &blue, 2).unwrap();
    d.s.add_damage(area);
    redraw_damage(&mut d);
    match &old {
        Presenter::Test(f) => assert_eq!(f.pixel(41 + 10, 63 + 10), Some(0x0000_c000)),
        _ => panic!("the old presenter was the frame"),
    }
    d.set_presenter(Presenter::Test(Frame::new(640, 480).unwrap())).unwrap();
    assert_eq!(test_frame(&d).pixel(41 + 10, 63 + 10), Some(0x0000_00ff));
    frame_matches(&d);
    // The window's end shows on the frame.
    d.destroy_owned(9);
    redraw_damage(&mut d);
    assert_ne!(test_frame(&d).pixel(41 + 10, 63 + 10), Some(0x0000_00ff));
    frame_matches(&d);
}

#[test]
fn a_frame_of_another_size_lays_the_desktop_out_again() {
    let (mut d, _) = unshown_desktop_with_red_window();
    d.set_presenter(Presenter::Test(Frame::new(800, 600).unwrap())).unwrap();
    assert_eq!(d.s.screen, (800, 600));
    // The window keeps its place; the taskbar is at the new bottom.
    assert_eq!(test_frame(&d).pixel(41 + 10, 63 + 10), Some(0x00ff_0000));
    frame_matches(&d);
}

/// `n` client pixels of a pattern no two neighbours share, with a fourth
/// byte the window must not show.
fn pattern(n: usize, seed: u32) -> Vec<u32> {
    (0..n as u32)
        .map(|i| 0xab00_0000 | (i.wrapping_mul(2_654_435_761) ^ seed) & 0x00ff_ffff)
        .collect()
}

#[test]
fn windows_pixels_nothing_covers_are_copied_and_the_rest_composed() {
    let mut d = Desktop::new();
    d.set_screen(640, 480).unwrap();
    d.s.live = true;
    // Bottom to top: a maximized window, a framed (rounded) one, a
    // frameless one over its right half, a popup over the frameless
    // one's bottom, and the pointer over the framed one.
    let m = d.create(9, 0, 0, 640, 440, &title("Max"), 0).unwrap();
    let a = d.create(9, 40, 30, 300, 200, &title("Framed"), 0).unwrap();
    let f = d.create(9, 200, 100, 200, 150, &title("own frame"), STYLE_FRAMELESS).unwrap();
    let p = d.create(9, 260, 220, 120, 60, &[], STYLE_POPUP).unwrap();
    for (id, seed) in [(m, 1), (a, 2), (f, 3), (p, 4)] {
        d.show(id, 9, true).unwrap();
        let (cw, ch) = d.s.window(id).unwrap().client_size();
        let px = pattern((cw * ch) as usize, seed);
        d.present(id, Rect { x: 0, y: 0, w: cw.into(), h: ch.into() }, &px, cw as usize).unwrap();
    }
    d.s.windows.iter_mut().find(|w| w.id == m).unwrap().maximized = true;
    d.s.raise(a);
    d.s.raise(f);
    d.s.raise(p);
    d.pointer = (100, 150);
    d.set_presenter(Presenter::Test(Frame::new(640, 480).unwrap())).unwrap();
    // The whole screen again, now with every layer in place: what reaches
    // the frame is the composition, pixel for pixel ...
    let copied = redraw(&mut d, Rect { x: 0, y: 0, w: 640, h: 480 });
    frame_matches(&d);
    // ... and the popup (on top, square, nothing over it) was copied
    // whole, not composed, and so was much of the framed window's client
    // area (but not the pointer's box over it).
    let popup = 120 * 60;
    assert!(copied >= popup + 100 * 100, "copied {copied}");
    assert!(copied < 640 * 480, "copied {copied}");
}

#[test]
fn a_frame_reads_areas_inside_it_only() {
    assert!(Frame::new(0, 10).is_none());
    assert!(Frame::new(10, MAX_FRAME_SIDE + 1).is_none());
    let (mut d, _) = unshown_desktop_with_red_window();
    d.set_presenter(Presenter::Test(Frame::new(640, 480).unwrap())).unwrap();
    let f = test_frame(&d);
    let mut out = [0u32; 6];
    assert!(f.read(Rect { x: 41, y: 63, w: 3, h: 2 }, &mut out));
    assert_eq!(out, [0x00ff_0000; 6]);
    // Outside, empty, or more than `out` holds.
    assert!(!f.read(Rect { x: 639, y: 0, w: 2, h: 1 }, &mut out));
    assert!(!f.read(Rect { x: -1, y: 0, w: 1, h: 1 }, &mut out));
    assert!(!f.read(Rect { x: 0, y: 0, w: 0, h: 1 }, &mut out));
    assert!(!f.read(Rect { x: 0, y: 0, w: 7, h: 1 }, &mut out));
}

/// A live 640 x 480 session desktop (`Shell`) with owner `owner`'s window
/// at (40, 30) whose client area (from (41, 63)) is `colour`, shown by
/// nothing.
fn shell_with_window(session: u32, owner: u64, colour: u32) -> (Shell, u32) {
    let shell = Shell::new(session);
    let id = {
        let mut d = shell.d.lock();
        d.set_screen(640, 480).unwrap();
        d.s.live = true;
        let a = d.create(owner, 40, 30, 300, 200, &title("Kept"), 0).unwrap();
        d.show(a, owner, true).unwrap();
        let pixels = [colour; 100 * 50];
        let area = d.present(a, Rect { x: 0, y: 0, w: 100, h: 50 }, &pixels, 100).unwrap();
        d.s.add_damage(area);
        redraw_damage(&mut d);
        a
    };
    (shell, id)
}

fn messages(d: &mut Desktop, owner: u64) -> Vec<(u32, u64)> {
    let mut out = [InputEvent::NONE; 16];
    let n = d.take_input(owner, &mut out);
    out[..n].iter().map(|e| (e.message, e.lparam)).collect()
}

/// RS B3a's console switch, desktop by desktop (`move_console`, the two
/// halves of `switch_console`): the desktop the console leaves is shown
/// by nothing and keeps its windows and their pixels, a button held there
/// goes up; the one it arrives at is shown by it; and back.
#[test]
fn the_console_moves_between_desktops_keeping_their_windows() {
    let (one, a) = shell_with_window(1, 9, 0x00ff_ff00);
    let (two, b) = shell_with_window(2, 10, 0x0000_00ff);
    assert_eq!(move_console(&one, Some(Presenter::Console)), Ok(Kind::None));
    // The left button goes down in session 1's window and stays down.
    {
        let mut d = one.d.lock();
        let (ox, oy) = d.s.window(a).unwrap().client_origin();
        go(&mut d, ox + 5, oy + 6, 0);
        go(&mut d, ox + 5, oy + 6, 1);
        messages(&mut d, 9);
    }
    // The console leaves session 1: the button goes up there.
    assert_eq!(move_console(&one, None), Ok(Kind::Console));
    {
        let mut d = one.d.lock();
        assert_eq!(d.presenter.kind(), Kind::None);
        assert_eq!(d.buttons, 0);
        assert_eq!(messages(&mut d, 9), [(WM_LBUTTONUP, 6 << 16 | 5)]);
        assert_eq!(d.pixel(41 + 10, 63 + 10), 0x00ff_ff00);
        assert_eq!(d.s.windows.len(), 1);
    }
    // It arrives at session 2.
    assert_eq!(move_console(&two, Some(Presenter::Console)), Ok(Kind::None));
    assert_eq!(query(&two).0, Kind::Console);
    // Leaving a desktop the console does not show changes nothing there.
    assert_eq!(move_console(&one, None), Ok(Kind::None));
    assert_eq!(query(&two).0, Kind::Console);
    // And back: session 1's window was kept.
    assert_eq!(move_console(&two, None), Ok(Kind::Console));
    assert_eq!(move_console(&one, Some(Presenter::Console)), Ok(Kind::None));
    assert_eq!(query(&one), (Kind::Console, true, (640, 480), 1));
    assert_eq!(query(&two), (Kind::None, true, (640, 480), 1));
    assert_eq!(one.d.lock().pixel(41 + 10, 63 + 10), 0x00ff_ff00);
    assert_eq!(two.d.lock().pixel(41 + 10, 63 + 10), 0x0000_00ff);
    let _ = b;
}

/// A Test presenter's injected input (GalaSession's SESSION_INPUT): a
/// click reaches the window under it as the mouse's would (the right
/// button here: a left press also looks for the start menu's programs in
/// the file system, which host tests lack; presenter_test clicks left), a
/// key the active window, the wheel the window under the pointer; a
/// desktop no Test frame shows takes none.
#[test]
fn injected_input_reaches_a_desktop_a_test_frame_shows() {
    let (two, b) = shell_with_window(2, 10, 0x0000_00ff);
    let at = |buttons| Injected::Pointer { x: 41 + 30, y: 63 + 20, buttons };
    assert_eq!(inject(&two, at(2)).err(), Some(NtStatus::INVALID_DEVICE_STATE));
    move_console(&two, Some(Presenter::Test(Frame::new(640, 480).unwrap()))).unwrap();
    for buttons in [0, 2, 0] {
        assert!(matches!(inject(&two, at(buttons)), Ok(None)));
    }
    let key = Injected::Key { vk: b'H', scan: 0x23, extended: false, down: true };
    assert!(matches!(inject(&two, key), Ok(None)));
    assert!(matches!(inject(&two, Injected::Wheel(1)), Ok(None)));
    let mut d = two.d.lock();
    assert_eq!(d.s.active, Some(b));
    let lp = 20 << 16 | 30;
    assert_eq!(
        messages(&mut d, 10),
        [
            (WM_MOUSEMOVE, lp),
            (WM_RBUTTONDOWN, lp),
            (WM_RBUTTONUP, lp),
            (WM_KEYDOWN, 1 | 0x23 << 16),
            (WM_MOUSEWHEEL, lp)
        ]
    );
    drop(d);
    // Clamped to the desktop, as the mouse is.
    assert!(matches!(inject(&two, Injected::Pointer { x: -50, y: 9000, buttons: 0 }), Ok(None)));
    assert_eq!(two.d.lock().pointer, (0, 479));
    // Shown by nothing again: no input.
    move_console(&two, Some(Presenter::None)).unwrap();
    assert_eq!(inject(&two, at(0)).err(), Some(NtStatus::INVALID_DEVICE_STATE));
}

/// Remote assistance (`start_assist`, GalaSession's SESSION_ASSIST): the
/// desktop the console shows stays there, and the helper's frame is its
/// twin, drawn whole first (the banner on it) and then with the damage
/// alone; the helper's input reaches the windows as the console's does;
/// one helper at a time; the owner's End, the console leaving and the
/// helper's connection closing end it (the frame goes: SESSION_DAMAGE
/// refuses from then on); a desktop the console does not show takes
/// none. (The free functions that log are the boot scenarios'; host
/// tests have no serial port.)
#[test]
fn remote_assistance_mirrors_the_console_and_ends_on_the_owners_end() {
    let (one, a) = shell_with_window(1, 9, 0x00ff_ff00);
    let helper = |name| assist::Assist::new(Frame::new(640, 480).unwrap(), name);
    let begin = |name| {
        one.d
            .lock()
            .begin_assist(helper(name))
            .map_err(|(e, other)| (e, other.map(|o| alloc::string::String::from(o.as_str()))))
    };
    assert_eq!(begin("galatest"), Err((NtStatus::INVALID_DEVICE_STATE, None)));
    assert_eq!(take_damage(&one, None).err(), Some(NtStatus::INVALID_DEVICE_STATE));
    one.d.lock().set_presenter(Presenter::Console).unwrap();
    // A frame of another size than the screen's is not the screen.
    let small = assist::Assist::new(Frame::new(320, 200).unwrap(), "galatest");
    assert_eq!(
        one.d.lock().begin_assist(small).err().map(|e| e.0),
        Some(NtStatus::INVALID_DEVICE_STATE)
    );
    assert_eq!(begin("galatest"), Ok(()));
    assert_eq!(query(&one).0, Kind::Console, "the console keeps showing it");
    assert_eq!(begin("someone"), Err((NtStatus::DEVICE_BUSY, Some("galatest".into()))));
    // The first damage is the whole screen; the frame is what the
    // desktop composes, the banner included.
    let first = take_damage(&one, None).unwrap();
    assert_eq!(first.area, Some(Rect { x: 0, y: 0, w: 640, h: 480 }));
    assert_eq!(first.size, (640, 480));
    let mut px = [0u32; 1];
    read_frame(&one, Rect { x: 41 + 10, y: 63 + 10, w: 1, h: 1 }, &mut px).unwrap();
    assert_eq!(px[0], 0x00ff_ff00);
    let (banner, end) = {
        let d = one.d.lock();
        let assist = d.assist.as_ref().unwrap();
        (assist.rect(640), assist.end_button(640))
    };
    read_frame(&one, Rect { x: banner.x + 3, y: 3, w: 1, h: 1 }, &mut px).unwrap();
    assert_eq!(px[0], assist::BAND);
    assert_eq!(one.d.lock().pixel(banner.x + 3, 3), assist::BAND, "on the screen too");
    // The reader's event (rdpsrv's): it hears of the end too.
    use crate::nt::object::{Event, EventType, KObject, ObjectBody};
    let event = KObject::new(ObjectBody::Event(Event {
        kind: EventType::Synchronization,
        dispatcher: crate::nt::wait::Dispatcher::new(0),
    }))
    .unwrap();
    assert_eq!(take_damage(&one, Some(event.clone())).unwrap().area, None);
    // The helper's input: the right button (see the Test frame's test).
    let at = |buttons| Injected::Pointer { x: 41 + 30, y: 63 + 20, buttons };
    for buttons in [0, 2, 0] {
        assert!(matches!(inject(&one, at(buttons)), Ok(None)));
    }
    {
        let mut d = one.d.lock();
        let lp = 20 << 16 | 30;
        assert_eq!(
            messages(&mut d, 9),
            [(WM_MOUSEMOVE, lp), (WM_RBUTTONDOWN, lp), (WM_RBUTTONUP, lp)]
        );
        assert_eq!(d.s.active, Some(a));
    }
    // The pointer moved: damage, mirrored.
    assert!(take_damage(&one, None).unwrap().area.is_some());
    // The owner's End: a click released on it.
    {
        let mut d = one.d.lock();
        let (x, y) = (banner.x + end.x + 4, end.y + 4);
        for buttons in [0, 1, 0] {
            // What the release's redraw could not set (the console's
            // own, once the assistance ended): the end sets it.
            crate::nt::wait::set_signal(&event, 0);
            for r in go(&mut d, x, y, buttons) {
                redraw(&mut d, r);
            }
        }
        assert!(d.assist.is_none());
        assert_eq!(
            event.dispatcher().unwrap().signal_state(),
            1,
            "the reader hears that the assistance ended"
        );
        assert_eq!(
            d.take_assist_ended().map(|e| e.1),
            Some("the owner ended it (End on the banner)")
        );
        assert!(
            messages(&mut d, 9).iter().all(|m| m.0 != WM_LBUTTONDOWN),
            "End's click is the banner's"
        );
        assert_ne!(d.pixel(banner.x + 3, 3), assist::BAND, "the banner went");
    }
    assert_eq!(take_damage(&one, None).err(), Some(NtStatus::INVALID_DEVICE_STATE));
    assert_eq!(inject(&one, at(0)).err(), Some(NtStatus::INVALID_DEVICE_STATE));
    assert_eq!(
        read_frame(&one, Rect { x: 0, y: 0, w: 1, h: 1 }, &mut px).err(),
        Some(NtStatus::INVALID_DEVICE_STATE)
    );
    // Again; the console leaves: it ends.
    assert_eq!(begin("galatest"), Ok(()));
    {
        let mut d = one.d.lock();
        d.set_presenter(Presenter::None).unwrap();
        assert_eq!(d.take_assist_ended().map(|e| e.1), Some("the console left this desktop"));
    }
    // And the helper's connection closing ends it.
    one.d.lock().set_presenter(Presenter::Console).unwrap();
    assert_eq!(begin("galatest"), Ok(()));
    let mut d = one.d.lock();
    d.end_assist("its RDP connection closed");
    assert_eq!(d.take_assist_ended().map(|e| e.1), Some("its RDP connection closed"));
    assert!(d.assist.is_none());
}

/// Remote assistance under way on a desktop is carried (`carry_assist`:
/// the next kernel makes the helper's frame and banner again); one that
/// has just ended refuses (`carry_refusal`, which the updater's wait
/// reason asks too) until its end is logged (`take_assist_ended`).
#[test]
fn a_handover_carries_remote_assistance_under_way() {
    let (one, _) = shell_with_window(1, 9, 0x00ff_ff00);
    one.d.lock().set_presenter(Presenter::Console).unwrap();
    assert!(one.carry().unwrap().is_some());
    let a = assist::Assist::new(Frame::new(640, 480).unwrap(), "galatest");
    assert!(one.d.lock().begin_assist(a).is_ok());
    // Under way: carried (the helper, the frame's size and count).
    assert_eq!(carry_refusal(&one.d.lock()), None);
    assert!(one.carry().unwrap().is_some());
    let (name, size, _) = carry_assist(&one).unwrap();
    assert_eq!((name.as_str(), size), ("galatest", (640, 480)));
    // Ended, its line not yet written: refused until it is.
    one.d.lock().end_assist("its RDP connection closed");
    let why = Some("a remote assistance that just ended (its end not logged yet)");
    assert_eq!(carry_refusal(&one.d.lock()), why);
    assert_eq!(one.carry().err(), why);
    assert!(carry_assist(&one).is_none());
    assert!(one.d.lock().take_assist_ended().is_some());
    assert_eq!(carry_refusal(&one.d.lock()), None);
    assert!(one.carry().unwrap().is_some());
}

/// The network icon's agent and what it last showed are carried
/// (`carry_wifi`, `adopt_wifi`: the next kernel shows the same icon and
/// does not start another agent); an agent that has not shown its first
/// state yet refuses, and so does the flyout open.
#[test]
fn a_handover_carries_the_wifi_agent_and_its_icon() {
    let (one, _) = shell_with_window(1, 9, 0x00ff_ff00);
    assert_eq!(carry_wifi(&one), None);
    set_wifi_agent(&one, 40);
    let starting = Some("the Wi-Fi agent starting (its first state not shown yet)");
    assert_eq!(carry_refusal(&one.d.lock()), starting);
    let text: Vec<u16> = "wifi\t1\t1\t4\t90\tgala-wpa2\n".encode_utf16().collect();
    let state = wifi::State::parse(&text).unwrap();
    one.d.lock().set_wifi_state(state);
    assert_eq!(carry_refusal(&one.d.lock()), None);
    assert_eq!(carry_wifi(&one), Some((40, Some(state))));
    let (two, _) = shell_with_window(1, 9, 0x00ff_ff00);
    adopt_wifi(&two, 40, Some(state));
    assert_eq!(wifi_agent_of(&two), Some(40));
    assert_eq!(carry_wifi(&two), Some((40, Some(state))));
    let mut words = [0u8; 160];
    let n = wifi_words(Some(&state), &mut words);
    assert_eq!(&words[..n], b"connected to gala-wpa2 (4 bars)");
}

/// A window's composition layers (DirectComposition: Chromium's GPU
/// process) are carried: nothing on the desktop refuses them, and the
/// carried state holds the layer and the painted picture under it.
#[test]
fn a_handover_carries_a_windows_composition_layers() {
    use crate::nt::winstate::layers::{Level, Part};
    let (one, id) = shell_with_window(1, 9, 0x00ff_ff00);
    let px = [0xffu8; 4 * 4];
    let part = Part { w: 2, h: 2, r: Rect { x: 0, y: 0, w: 2, h: 2 }, bytes: &px, stride: 8 };
    one.d.lock().s.compose(0x10010, 9, Level::Above, &part).unwrap();
    let clip = Rect { x: 0, y: 0, w: 640, h: 480 };
    let place = crate::nt::winstate::layers::Place { window: id, x: 10, y: 40, clip };
    one.d.lock().s.place_layers(0x10010, Some(place)).unwrap();
    assert_eq!(carry_refusal(&one.d.lock()), None);
    let c = one.carry().unwrap().unwrap();
    let l = &c.state.layers;
    assert_eq!(l.layers.len(), 1);
    assert_eq!((l.layers[0].hwnd, l.layers[0].owner, l.layers[0].place), (0x10010, 9, Some(place)));
    assert_eq!(l.bases.len(), 1);
    assert_eq!(l.bases[0].0, id);
    // Under the layer, the painted picture; in the client, the blend.
    let w = c.state.windows.iter().find(|w| w.id == id).unwrap();
    use crate::nt::winstate::{BORDER, CAPTION, client_dims};
    let (b, top) = (BORDER, BORDER + CAPTION);
    let cw = client_dims(300, 200, b, top).0 as usize;
    let at = (40 - top) as usize * cw + (10 - b) as usize;
    assert_eq!(w.client[at] & 0x00ff_ffff, 0x00ff_ffff);
    assert_eq!(l.bases[0].1[at] & 0x00ff_ffff, 0x00ff_ff00);
}

/// A bare desktop (nothing can show it: the server profile, no screen and
/// no `presenter=`) is the window state alone:
/// windows are made, shown, placed, retitled and painted, the clock runs,
/// and nothing is laid out or drawn for them (no wallpaper, taskbar or
/// caption), so a machine nothing shows pays for no composition.
#[test]
fn a_bare_desktop_keeps_windows_and_draws_nothing() {
    let mut d = Desktop::new();
    d.bare = Some("no screen and no presenter=");
    d.s.screen = (1280, 800);
    d.s.live = true;
    let a = d.create(1, 10, 10, 200, 80, &title("Hi"), 0).unwrap();
    d.show(a, 1, true).unwrap();
    d.place(a, 1, 20, 30, 300, 100).unwrap();
    d.set_title(a, 1, &title("There")).unwrap();
    d.set_minute(12_345);
    let red = [0x00ff_0000u32; 4];
    d.present(a, Rect { x: 0, y: 0, w: 2, h: 2 }, &red, 2).unwrap();
    let w = d.s.window(a).unwrap();
    assert_eq!((w.x, w.y, w.w, w.h), (20, 30, 300, 100));
    assert!(w.client.first().is_some_and(|p| p & 0x00ff_ffff == 0x00ff_0000));
    assert!(w.chrome.caption.is_none());
    assert!(d.wallpaper.is_none() && d.taskbar.is_none());
    assert_eq!(d.list().len(), 1);
    assert_eq!(d.presenter.kind(), Kind::None);
    // Its program's own move loop finds no button down (no pointer moves
    // here).
    assert_eq!(d.begin_drag(a, 1).err(), Some(NtStatus::INVALID_DEVICE_STATE));
    d.destroy_owned(1);
    assert!(d.s.window(a).is_none() && d.list().is_empty());
}

#[test]
fn delivered_input_is_noted_until_its_program_takes_it() {
    let (mut d, a) = desktop_with_window();
    // A click in the client area: its press and release are noted, not
    // yet taken.
    click(&mut d, 500, 300);
    let fresh: Vec<_> = d.s.recent_input().copied().collect();
    let presses: Vec<_> = fresh
        .iter()
        .filter(|n| n.window == a && (n.message == WM_LBUTTONDOWN || n.message == WM_LBUTTONUP))
        .collect();
    assert_eq!(presses.len(), 2);
    assert!(presses.iter().all(|n| n.taken == 0 && !n.dropped));
    // The program takes its input: both are marked taken.
    let mut out = [InputEvent::NONE; 16];
    d.take_input(7, &mut out);
    let taken: Vec<_> =
        d.s.recent_input()
            .filter(|n| n.window == a && (n.message == WM_LBUTTONDOWN || n.message == WM_LBUTTONUP))
            .map(|n| n.taken != 0)
            .collect();
    assert_eq!(taken, [true, true]);
    // A second click stays "not taken" until the program asks again.
    click(&mut d, 500, 300);
    let waiting =
        d.s.recent_input()
            .filter(|n| n.window == a && n.message == WM_LBUTTONDOWN && n.taken == 0)
            .count();
    assert_eq!(waiting, 1);
    assert_eq!(d.s.input_dropped, 0);
}

#[test]
fn a_press_outside_a_popup_grab_s_owner_ends_it_and_goes_nowhere() {
    use crate::nt::winstate::GALA_WM_POPUP_DONE;
    let (mut d, a) = desktop_with_window();
    let p = d.create(7, 320, 150, 100, 60, &title(""), STYLE_POPUP).unwrap();
    d.show(p, 7, true).unwrap();
    let other = d.create(8, 800, 500, 200, 200, &title("Other"), 0).unwrap();
    d.show(other, 8, true).unwrap();
    d.s.activate(Some(a));
    // Only the owner's own window takes the grab.
    assert!(d.popup_grab(p, 8).is_err());
    d.popup_grab(p, 7).unwrap();
    let mut out = [InputEvent::NONE; 16];
    d.take_input(7, &mut out);
    d.take_input(8, &mut out);
    // Clicks on the owner's windows (the popup, the window under it) go
    // there as always; the grab stays.
    click(&mut d, 330, 160);
    let (ox, oy) = d.s.window(a).unwrap().client_origin();
    click(&mut d, ox + 5, oy + 250);
    let n = d.take_input(7, &mut out);
    let downs: Vec<u32> =
        out[..n].iter().filter(|e| e.message == WM_LBUTTONDOWN).map(|e| e.window).collect();
    assert_eq!(downs, [p, a]);
    assert_eq!(d.s.popup_grab, Some(p));
    // A press on another program's window: the grab ends (the owner is
    // told, on the popup), and the other window gets nothing of it.
    click(&mut d, 850, 600);
    let n = d.take_input(7, &mut out);
    assert_eq!(
        out[..n].iter().map(|e| (e.window, e.message)).collect::<Vec<_>>(),
        [(p, GALA_WM_POPUP_DONE)]
    );
    // (Its moves it gets, as ever: the pointer is over it.)
    let n = d.take_input(8, &mut out);
    assert!(out[..n].iter().all(|e| e.message == WM_MOUSEMOVE));
    assert_eq!(d.s.popup_grab, None);
    // On the desktop, with the right button too: the same; nor does a
    // right click's release reach the window under it.
    d.popup_grab(p, 7).unwrap();
    go(&mut d, 850, 600, 2);
    go(&mut d, 850, 600, 0);
    let n = d.take_input(8, &mut out);
    assert!(out[..n].iter().all(|e| e.message == WM_MOUSEMOVE));
    d.take_input(7, &mut out);
    // On the desktop: the same.
    d.popup_grab(p, 7).unwrap();
    go(&mut d, 20, 20, 0);
    go(&mut d, 20, 20, 2);
    go(&mut d, 20, 20, 0);
    let n = d.take_input(7, &mut out);
    assert_eq!(out[..n].iter().map(|e| e.message).collect::<Vec<_>>(), [GALA_WM_POPUP_DONE]);
    // The notice outlives its window (the owner's other popups go with
    // it); the window's other input does not.
    d.popup_grab(p, 7).unwrap();
    click(&mut d, 20, 20);
    d.s.send(p, WM_LBUTTONDOWN, 0, 0);
    d.destroy(p, 7).unwrap();
    let n = d.take_input(7, &mut out);
    assert_eq!(out[..n].iter().map(|e| e.message).collect::<Vec<_>>(), [GALA_WM_POPUP_DONE]);
    // A grab's window gone ends it without a notice; 0 releases one.
    let q = d.create(7, 320, 150, 100, 60, &title(""), STYLE_POPUP).unwrap();
    d.show(q, 7, true).unwrap();
    d.popup_grab(q, 7).unwrap();
    d.popup_grab(0, 8).unwrap();
    assert_eq!(d.s.popup_grab, Some(q));
    d.popup_grab(0, 7).unwrap();
    assert_eq!(d.s.popup_grab, None);
    d.popup_grab(q, 7).unwrap();
    d.destroy(q, 7).unwrap();
    assert_eq!(d.s.popup_grab, None);
    assert_eq!(d.take_input(7, &mut out), 0);
}

/// A notification-area icon: drawn left of the clock, its rectangle
/// known, a click and a right click are its window's callback messages
/// in version 4's layout, a balloon shows above the taskbar and a click
/// on it is NIN_BALLOONUSERCLICK; the icon goes with its process.
#[test]
fn notification_area_icons_are_drawn_clicked_and_dropped() {
    let (mut d, _) = desktop_with_window();
    let red = [0xffff_0000u32; tray::ICON * tray::ICON];
    let data = tray::Data {
        flags: tray::NIF_MESSAGE | tray::NIF_ICON | tray::NIF_TIP,
        hwnd: 0x20040,
        uid: 3,
        callback: 0x8001,
        tip: title("Syncing"),
        icon: red.to_vec(),
        ..tray::Data::default()
    };
    d.tray_op(7, tray::NIM_ADD, &data).unwrap();
    assert_eq!(d.tray_op(7, tray::NIM_ADD, &data), Err(NtStatus::OBJECT_NAME_COLLISION));
    let key = tray::Key::Id(0x20040, 3);
    let r = d.tray_rect(key).unwrap();
    assert_eq!(r, Rect { x: 1024 - CLOCK_W - tray::SLOT, y: 768 - 48 + 4, w: tray::SLOT, h: 40 });
    assert_eq!(d.pixel(r.x + r.w / 2, r.y + r.h / 2), 0x00ff_0000);
    d.tray_op(7, tray::NIM_SETVERSION, &tray::Data { version: 4, ..data.clone() }).unwrap();
    let (cx, cy) = (r.x + r.w / 2, r.y + r.h / 2);
    click(&mut d, cx, cy);
    go(&mut d, cx, cy, 2);
    go(&mut d, cx, cy, 0);
    let at = (cx as u64) | (cy as u64) << 16;
    let events: Vec<(u64, u64)> =
        d.take_tray_posts().iter().map(|p| (p.wparam, p.lparam)).collect();
    assert_eq!(
        events,
        [
            // The pointer arriving over it.
            (at, 0x200 | 3 << 16),
            (at, 0x201 | 3 << 16),
            (at, 0x202 | 3 << 16),
            (at, u64::from(tray::NIN_SELECT) | 3 << 16),
            (at, 0x204 | 3 << 16),
            (at, 0x205 | 3 << 16),
            (at, u64::from(tray::WM_CONTEXTMENU) | 3 << 16),
        ]
    );
    // The named action does the same as the mouse.
    d.tray_click(key, tray::Button::Left).unwrap();
    assert_eq!(d.take_tray_posts().len(), 3);
    // A balloon, clicked.
    let info = tray::Data {
        flags: tray::NIF_INFO,
        title: title("Installing"),
        info: title("Office is installing in the background"),
        ..data.clone()
    };
    d.tray_op(7, tray::NIM_MODIFY, &info).unwrap();
    let card = d.card.as_ref().map(|(r, _)| *r).unwrap();
    assert_eq!(card.x + card.w, 1024 - 12);
    assert_eq!(d.pixel(card.x + 8, card.y + card.h - 4), MENU_COLOR);
    click(&mut d, card.x + 20, card.y + 20);
    let events: Vec<u64> = d.take_tray_posts().iter().map(|p| p.lparam & 0xffff).collect();
    assert_eq!(events, [u64::from(tray::NIN_BALLOONSHOW), u64::from(tray::NIN_BALLOONUSERCLICK)]);
    assert!(d.card.is_none());
    d.destroy_owned(7);
    assert_eq!(d.tray_rect(key), None);
    assert_ne!(d.pixel(cx, cy), 0x00ff_0000);
}

/// The start menu open on a desktop with one window, listing the Command
/// Prompt and `listing`'s Linux section.
fn menu_with_linux(listing: linux::Listing) -> Desktop {
    let (mut d, _) = desktop_with_window();
    d.set_programs(&[Entry { program: 0, installed: true }]);
    d.set_linux(listing);
    let start = d.start_rect();
    click(&mut d, start.x + 10, start.y + 10);
    assert!(d.menu_open());
    d
}

fn installed(name: &str, apps: &[(&str, &str)]) -> linux::Distro {
    let mut d = linux::Distro::new(linux::Name::new(name.as_bytes()).unwrap(), true);
    for (i, (n, e)) in apps.iter().enumerate() {
        d.apps[i] = Some(linux::App {
            name: linux::Text::cut(n),
            exec: linux::Text::new(e.as_bytes()).unwrap(),
        });
    }
    d
}

fn centre(r: Rect) -> (i64, i64) {
    (r.x + r.w / 2, r.y + r.h / 2)
}

fn right_click(d: &mut Desktop, x: i64, y: i64) {
    go(d, x, y, 0);
    go(d, x, y, 2);
    go(d, x, y, 0);
}

#[test]
fn the_linux_section_collapses_hides_and_dismisses_its_suggestions() {
    let mut d = menu_with_linux(linux::Listing::default());
    // Two suggestions, not installed: dimmed, each with a download badge
    // and a dismiss button; the heading below the pinned row.
    let names: Vec<&str> = d.linux_tiles().iter().map(|t| t.name.as_str()).collect();
    assert_eq!(names, ["Ubuntu", "Alpine"]);
    let heading = d.linux_heading_rect();
    assert!(heading.y > d.menu_item_rect(0).y + TILE_H - 4);
    let tile = d.linux_tile_rect(0);
    let (ix, iy) = (tile.x + (tile.w - 32) / 2, tile.y + 10);
    assert_eq!(d.pixel(ix + 23, iy + 28), ACCENT);
    // The heading collapses the tiles away, and back.
    let (hx, hy) = (heading.x + 40, heading.y + 10);
    click(&mut d, hx, hy);
    assert!(d.linux.prefs.collapsed);
    assert_eq!(d.hit(ix + 5, iy + 5), Hit::Menu);
    assert_eq!(d.take_prefs(), Some(linux::Prefs { collapsed: true, ..Default::default() }));
    click(&mut d, hx, hy);
    assert!(!d.linux.prefs.collapsed);
    assert_eq!(d.hit(ix + 5, iy + 5), Hit::LinuxEntry(0));
    // Alpine's dismiss button: it is not suggested again; the menu stays.
    let (x, y) = centre(d.linux_dismiss_rect(1));
    click(&mut d, x, y);
    assert!(d.menu_open());
    let names: Vec<&str> = d.linux_tiles().iter().map(|t| t.name.as_str()).collect();
    assert_eq!(names, ["Ubuntu"]);
    assert_eq!(d.take_prefs().map(|p| p.dismissed), Some(0b10));
    // A listing read while the choices wait to be saved keeps them.
    d.prefs_changed = true;
    d.set_linux(linux::Listing::default());
    assert_eq!(d.linux.prefs.dismissed, 0b10);
    d.take_prefs();
    // "Hide": the section goes; the menu's context menu brings it back.
    let (x, y) = centre(d.linux_hide_rect());
    click(&mut d, x, y);
    assert!(d.linux.prefs.hidden);
    assert_eq!(d.take_prefs().map(|p| p.hidden), Some(true));
    let (bx, by) = (d.menu_rect().x + 300, d.menu_rect().y + 400);
    assert_eq!(d.hit(bx, by), Hit::Menu);
    right_click(&mut d, bx, by);
    let c = d.context.unwrap();
    assert_eq!(c.items[0], Some(linux::Item::ShowSection));
    let r = d.context_rect().unwrap();
    click(&mut d, r.x + 20, r.y + 10);
    assert!(!d.linux.prefs.hidden && d.context.is_none() && d.menu_open());
    assert_eq!(d.take_prefs().map(|p| (p.hidden, p.dismissed)), Some((false, 0b10)));
}

#[test]
fn a_suggestion_installs_with_progress_and_then_starts_its_desktop() {
    let mut d = menu_with_linux(linux::Listing::default());
    let tile = d.linux_tile_rect(0);
    click(&mut d, tile.x + 20, tile.y + 20);
    // The menu stays open, the tile shows its progress.
    assert!(d.menu_open());
    let ubuntu = linux::Name::new(b"Ubuntu").unwrap();
    match d.take_launch() {
        Some(Launch::Linux(linux::Request::Install(n, 0))) => assert_eq!(n, ubuntu),
        _ => panic!("no install"),
    }
    // A second click while it installs asks for nothing.
    click(&mut d, tile.x + 20, tile.y + 20);
    assert!(d.take_launch().is_none());
    d.linux_progress(ubuntu, Some(linux::Progress::Downloading(50)));
    let (bx, by) = (tile.x + 13, tile.y + 69);
    assert_eq!(d.pixel(bx, by), ACCENT);
    d.linux_progress(ubuntu, Some(linux::Progress::Failed));
    assert_eq!(d.pixel(bx, by), CLOSE_HOVER);
    // An install that ends is told above the notification area, as a
    // package's is (`an_install_that_ends_is_told_above_the_notification_area`);
    // `wsl --import` gives no code to say why, so it is not said.
    let said = d.tray.balloon.as_ref().map(|b| (b.title.clone(), b.text.clone()));
    assert_eq!(said, Some((title("Ubuntu"), title("The install failed."))));
    // A failed install may be tried again.
    click(&mut d, tile.x + 20, tile.y + 20);
    assert!(matches!(d.take_launch(), Some(Launch::Linux(linux::Request::Install(..)))));
    // Registered: its progress goes, it is drawn in full colour.
    let mut listing = linux::Listing::default();
    listing.installed.push(installed("Ubuntu", &[("XTerm", "xterm")]));
    d.set_linux(listing);
    assert!(d.progress.is_empty());
    assert_eq!(
        d.tray.balloon.as_ref().map(|b| b.text.clone()),
        Some(title("Installed. Its tile starts it now."))
    );
    assert_ne!(d.pixel(bx, by), ACCENT);
    assert!(d.linux_tiles()[0].installed);
    // A click starts its desktop; the menu closes.
    click(&mut d, tile.x + 20, tile.y + 20);
    assert!(!d.menu_open());
    assert!(
        matches!(d.take_launch(), Some(Launch::Linux(linux::Request::Desktop(n))) if n == ubuntu)
    );
}

#[test]
fn an_installed_distributions_context_menu_opens_a_terminal_or_an_application() {
    let mut listing = linux::Listing::default();
    listing.installed.push(installed("Ubuntu", &[("XTerm", "xterm"), ("Editor", "ed -s")]));
    let mut d = menu_with_linux(listing);
    let tile = d.linux_tile_rect(0);
    // A suggestion's tile has no context menu; an installed one has.
    let second = d.linux_tile_rect(1);
    right_click(&mut d, second.x + 20, second.y + 20);
    assert!(d.context.is_none());
    right_click(&mut d, tile.x + 20, tile.y + 20);
    let c = d.context.unwrap();
    assert_eq!(
        c.items[..4],
        [Some(linux::Item::Terminal), Some(linux::Item::App(0)), Some(linux::Item::App(1)), None]
    );
    let r = d.context_rect().unwrap();
    assert!(d.menu_rect().contains(r.x, r.y) && d.menu_rect().contains(r.x + r.w, r.y + r.h));
    // A click beside it closes it and does nothing else.
    let m = d.menu_rect();
    click(&mut d, m.x + 300, m.y + 30);
    assert!(d.context.is_none() && d.menu_open() && d.take_launch().is_none());
    // The second application.
    right_click(&mut d, tile.x + 20, tile.y + 20);
    let r = d.context_rect().unwrap();
    click(&mut d, r.x + 20, r.y + 4 + 2 * linux::ITEM_H + 10);
    assert!(!d.menu_open());
    match d.take_launch() {
        Some(Launch::Linux(linux::Request::App(n, app))) => {
            assert_eq!((n.as_str(), app.exec.as_str()), ("Ubuntu", "ed -s"));
        }
        _ => panic!("no application"),
    }
    // "Open terminal".
    let start = d.start_rect();
    click(&mut d, start.x + 10, start.y + 10);
    right_click(&mut d, tile.x + 20, tile.y + 20);
    let r = d.context_rect().unwrap();
    click(&mut d, r.x + 20, r.y + 14);
    assert!(matches!(d.take_launch(), Some(Launch::Linux(linux::Request::Terminal(_)))));
}

#[test]
fn ctrl_shift_esc_starts_task_manager_and_no_program_sees_the_esc() {
    let (mut d, _) = desktop_with_window();
    let _ = sent(&mut d);
    // Esc alone goes to the active window.
    d.key(0x1b, 1, false, true);
    d.key(0x1b, 1, false, false);
    assert!(d.take_launch().is_none());
    assert!(sent(&mut d).iter().any(|m| m.1 == WM_KEYDOWN && m.2 == 0x1b));
    // With Ctrl and Shift held: Task Manager, and the window gets the
    // modifiers only.
    d.key(0x11, 0x1d, false, true);
    d.key(0x10, 0x2a, false, true);
    d.key(0x1b, 1, false, true);
    d.key(0x1b, 1, false, false);
    d.key(0x10, 0x2a, false, false);
    d.key(0x11, 0x1d, false, false);
    assert_eq!(d.take_launch().and_then(Launch::program).map(|p| p.name), Some(TASK_MANAGER));
    assert!(!sent(&mut d).iter().any(|m| m.1 == WM_KEYDOWN && m.2 == 0x1b));
    // Once only, and not again with the modifiers released.
    d.key(0x1b, 1, false, true);
    assert!(d.take_launch().is_none());
}

#[test]
fn the_taskbars_context_menu_starts_task_manager() {
    let (mut d, _) = desktop_with_window();
    // A right click on the taskbar's free space (left of the centred
    // buttons) opens the menu above it; a press elsewhere closes it.
    let bar_y = 768 - i64::from(TASKBAR) / 2;
    right_click(&mut d, 100, bar_y);
    let r = d.bar_menu_rect().expect("the taskbar's menu is open");
    assert!(r.y + r.h <= 768 - i64::from(TASKBAR));
    click(&mut d, 600, 300);
    assert!(d.bar_menu_rect().is_none());
    assert!(d.take_launch().is_none());
    // Its item: Task Manager; the menu closes.
    right_click(&mut d, 100, bar_y);
    let r = d.bar_menu_rect().expect("open again");
    let (x, y) = centre(Rect { x: r.x + 4, y: r.y + 4, w: r.w - 8, h: BAR_MENU_ITEM });
    go(&mut d, x, y, 0);
    assert!(d.render_card().is_some());
    click(&mut d, x, y);
    assert!(d.bar_menu_rect().is_none());
    assert_eq!(d.take_launch().and_then(Launch::program).map(|p| p.name), Some(TASK_MANAGER));
}

#[test]
fn task_manager_is_listed_where_windows_has_it() {
    let tiles =
        list_programs(PROGRAMS, &mut on_disk(&["C:\\Windows\\System32\\Taskmgr.exe"]), &mut |_| {
            false
        });
    assert_eq!(
        names(PROGRAMS, tiles),
        [
            (TASK_MANAGER, true),
            ("Microsoft Office", false),
            ("FileZilla", false),
            (".NET", false),
            ("Python", false),
            ("Chromium", false),
            ("Git", false),
            ("7-Zip", false)
        ]
    );
}

#[test]
fn win_e_starts_file_explorer() {
    let (mut d, _) = desktop_with_window();
    d.key(0x5b, 0x5b, true, true);
    d.key(b'E', 0x12, false, true);
    d.key(b'E', 0x12, false, false);
    d.key(0x5b, 0x5b, true, false);
    assert_eq!(d.take_launch().and_then(Launch::program).map(|p| p.name), Some(FILE_EXPLORER));
    // The Windows key used with E opens no start menu, and no window saw
    // the E.
    assert!(!d.menu_open());
    assert!(!sent(&mut d).iter().any(|m| m.1 == WM_KEYDOWN && m.2 == u64::from(b'E')));
    // E alone is the window's.
    d.key(b'E', 0x12, false, true);
    assert!(d.take_launch().is_none());
}

#[test]
fn a_tile_initial_from_the_title_or_else_the_program() {
    let w = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
    let (gimp, program) = (w("[in] (imported)-1.0 - GIMP"), w("gimp-3.2"));
    assert_eq!(tile_initial(&gimp, &program), ('G', &program[..]));
    let notes = w("Notes");
    assert_eq!(tile_initial(&notes, &program), ('N', &notes[..]));
    let svg = w("in.svg - Inkscape");
    assert_eq!(tile_initial(&svg, &program), ('I', &svg[..]));
    let star = w("*untitled");
    assert_eq!(tile_initial(&star, &[]), ('*', &star[..]));
    assert_eq!(tile_initial(&[], &[]), ('?', &[][..]));
}

/// A point under a window that covers it whole is that window's colour
/// whatever lies under it, so composing from the topmost such window
/// (`pixel`) gives every point of the screen what composing every layer
/// gives: rounded corners and shadows over the drawn wallpaper, a window
/// partly over another, a popup, a frameless window, a maximized one,
/// active and inactive.
#[test]
fn composing_from_the_topmost_opaque_window_changes_no_point() {
    let mut d = Desktop::new();
    let (sw, sh) = (640u32, 480u32);
    d.set_screen(sw, sh).unwrap();
    let t = title("w");
    let shown = |d: &mut Desktop, owner, x, y, w, h, style| {
        let id = d.create(owner, x, y, w, h, &t, style).unwrap();
        d.show(id, owner, true).unwrap();
        id
    };
    let back = shown(&mut d, 1, 0, 0, 10, 10, 0);
    d.place(back, 1, 0, 0, sw, sh - TASKBAR).unwrap();
    assert!(d.s.window(back).unwrap().maximized);
    let a = shown(&mut d, 2, 40, 30, 300, 200, 0);
    d.present(a, Rect { x: 0, y: 0, w: 3, h: 3 }, &[0x00ab_cdef; 9], 3).unwrap();
    shown(&mut d, 2, 200, 120, 260, 220, 0);
    shown(&mut d, 3, 420, 60, 120, 90, STYLE_POPUP);
    shown(&mut d, 3, 500, 300, 100, 80, STYLE_FRAMELESS);
    // See-through ones, each way, over the others.
    let see = Blend { see_through: true, ..Default::default() };
    let p = shown(&mut d, 3, 60, 200, 80, 60, STYLE_POPUP);
    d.set_blend(p, 3, see).unwrap();
    d.present(p, Rect { x: 0, y: 0, w: 2, h: 1 }, &[0xff12_3456, 0x8000_0000], 2).unwrap();
    let p = shown(&mut d, 3, 250, 130, 120, 90, 0);
    d.set_blend(p, 3, Blend { faint: 100, ..see }).unwrap();
    let p = shown(&mut d, 3, 320, 30, 90, 90, STYLE_FRAMELESS);
    d.set_blend(p, 3, Blend { faint: 60, key: Some(0xff_ffff), ..Default::default() }).unwrap();
    let mut differ = 0;
    for y in 0..i64::from(sh) {
        for x in 0..i64::from(sw) {
            if d.compose(x, y, true) != d.compose(x, y, false) {
                differ += 1;
            }
        }
    }
    assert_eq!(differ, 0);
}

/// What is behind a window shows through it, and the pointer goes
/// through where a layered window shows nothing.
#[test]
fn what_is_behind_shows_through() {
    let (mut d, a) = desktop_with_window();
    let green = [0x0000_ff00; 100 * 50];
    d.present(a, Rect { x: 0, y: 0, w: 100, h: 50 }, &green, 100).unwrap();
    let (x, y) = (i64::from(300 + BORDER), i64::from(100 + BORDER + CAPTION));
    let p = d.create(9, x as i32, y as i32, 3, 1, &[], STYLE_POPUP).unwrap();
    let see = Blend { see_through: true, pointer_through: true, ..Default::default() };
    d.set_blend(p, 9, see).unwrap();
    d.show(p, 9, true).unwrap();
    let all = Rect { x: 0, y: 0, w: 3, h: 1 };
    d.present(p, all, &[0xff00_00ff, 0x8080_0000, 0], 3).unwrap();
    let row = |d: &Desktop| [d.pixel(x, y), d.pixel(x + 1, y), d.pixel(x + 2, y)];
    assert_eq!(row(&d), [0x0000_00ff, 0x0080_7f00, 0x0000_ff00]);
    let hit = |d: &Desktop| [d.hit(x, y), d.hit(x + 1, y), d.hit(x + 2, y)];
    assert_eq!(hit(&d), [Hit::Client(p), Hit::Client(p), Hit::Client(a)]);
    // Faded to nothing: neither there to see nor to click.
    d.set_blend(p, 9, Blend { faint: 255, ..see }).unwrap();
    assert_eq!(row(&d), [0x0000_ff00; 3]);
    assert_eq!(hit(&d), [Hit::Client(a); 3]);
    // Its fourth byte means nothing without `see_through`; its key does.
    d.set_blend(p, 9, Blend { key: Some(0x0012_3456), ..Default::default() }).unwrap();
    d.present(p, all, &[0x0000_00ff, 0xab12_3456, 0x0112_3457], 3).unwrap();
    assert_eq!(row(&d), [0x0000_00ff, 0x0000_ff00, 0x0012_3457]);
    assert_eq!(hit(&d), [Hit::Client(p), Hit::Client(a), Hit::Client(p)]);
}

/// Where typed text goes (`Desktop::typing`, which the browser's
/// on-screen keyboard follows): the active window while its focus takes
/// text, nowhere when it does not, when another window is active, or
/// when it is minimized; its owner alone says so.
#[test]
fn typing_follows() {
    let mut d = Desktop::new();
    let t = title("typing");
    let a = d.create(1, 10, 10, 200, 80, &t, 0).unwrap();
    d.show(a, 1, true).unwrap();
    assert_eq!(d.typing(), Typing::Nothing);
    d.set_text_focus(a, 1, true).unwrap();
    assert_eq!(d.typing(), Typing::Window(a));
    assert_eq!(d.set_text_focus(a, 2, false).err(), Some(NtStatus::INVALID_HANDLE));
    assert_eq!(d.typing(), Typing::Window(a));
    // Another window comes to the front: it takes the typing, and it
    // takes no text.
    let b = d.create(2, 40, 40, 200, 80, &t, 0).unwrap();
    d.show(b, 2, true).unwrap();
    assert_eq!(d.typing(), Typing::Nothing);
    d.destroy(b, 2).unwrap();
    assert_eq!(d.typing(), Typing::Window(a));
    d.set_text_focus(a, 1, false).unwrap();
    assert_eq!(d.typing(), Typing::Nothing);
}

#[test]
fn kiosk_mode_has_no_taskbar_and_holds_back_the_system_keys() {
    let (mut d, a) = desktop_with_window();
    d.set_programs(&[Entry { program: 0, installed: true }]);
    let bottom = (5, 768 - 2);
    let bar = d.pixel(bottom.0, bottom.1);
    d.set_kiosk(Some(7));
    // The program's window is told to maximize, over the whole screen.
    let mut out = [InputEvent::NONE; 8];
    let n = d.take_input(7, &mut out);
    assert_eq!(
        out[..n].iter().map(|e| (e.window, e.message, e.wparam)).collect::<Vec<_>>(),
        [(a, WM_SYSCOMMAND, SC_MAXIMIZE)]
    );
    // No taskbar: the bottom rows are the desktop's, a click there is
    // no start button's.
    assert_ne!(d.pixel(bottom.0, bottom.1), bar);
    let start = d.start_rect();
    click(&mut d, start.x + 10, start.y + 10);
    assert!(!d.menu_open());
    // The Windows key, Ctrl+Esc, Ctrl+Shift+Esc, Alt+Tab, Alt+F4 are held
    // back, counted, and reach no program; other keys do.
    d.key(0x5b, 0x5b, true, true);
    d.key(0x5b, 0x5b, true, false);
    assert!(!d.menu_open());
    d.key(0x11, 0x1d, false, true);
    d.key(0x10, 0x2a, false, true);
    d.key(0x1b, 1, false, true);
    d.key(0x10, 0x2a, false, false);
    d.key(0x1b, 1, false, true);
    d.key(0x11, 0x1d, false, false);
    assert!(d.take_launch().is_none());
    d.key(VK_MENU, 0x38, false, true);
    d.key(0x09, 0x0f, false, true);
    d.key(0x73, 0x3e, false, true);
    d.key(VK_MENU, 0x38, false, false);
    assert_eq!(d.held_back_count, 5);
    assert_eq!(d.take_held_back(), Some("Alt+F4"));
    let n = d.take_input(7, &mut out);
    let keys: Vec<u64> = out[..n].iter().filter(|e| e.message == 0x100).map(|e| e.wparam).collect();
    assert!(!keys.iter().any(|&k| k == 0x1b || k == 0x09 || k == 0x73 || k == 0x5b), "{keys:x?}");
    d.key(b'A', 0x1e, false, true);
    let n = d.take_input(7, &mut out);
    assert!(out[..n].iter().any(|e| e.message == 0x100 && e.wparam == u64::from(b'A')));
    // Leaving: the taskbar is back and the Windows key opens the menu.
    d.set_kiosk(None);
    assert_eq!(d.pixel(bottom.0, bottom.1), bar);
    d.key(0x5b, 0x5b, true, true);
    d.key(0x5b, 0x5b, true, false);
    assert!(d.menu_open());
}

#[test]
fn a_touch_in_a_client_area_is_pointer_messages() {
    use crate::nt::winstate::{
        WM_POINTERDOWN, WM_POINTERENTER, WM_POINTERLEAVE, WM_POINTERUP, WM_POINTERUPDATE,
    };
    use crate::usb::hid::Phase;
    let (mut d, a) = desktop_with_window();
    let (ox, oy) = d.s.window(a).unwrap().client_origin();
    let (x, y) = (ox + 10, oy + 20);
    d.touch(5, x, y, Phase::Down);
    d.touch(5, x + 3, y, Phase::Move);
    // A second contact while the first is down: not primary.
    d.touch(6, x + 50, y, Phase::Down);
    d.touch(6, x + 50, y, Phase::Up);
    d.touch(5, x + 3, y, Phase::Up);
    let mut out = [InputEvent::NONE; 16];
    let n = d.take_input(7, &mut out);
    let got: Vec<(u32, u64, u64)> =
        out[..n].iter().map(|e| (e.message, e.wparam >> 16, e.wparam & 0xffff)).collect();
    let (first, second) = (got[0].2, got[4].2);
    assert_ne!(first, second);
    let (p, down) = (touch::FLAG_PRIMARY | touch::FLAG_CONFIDENCE, 0x1 | 0x2 | 0x4 | 0x10);
    assert_eq!(
        got,
        [
            (WM_POINTERENTER, down | p, first),
            (WM_POINTERDOWN, down | p, first),
            (WM_POINTERUPDATE, 0x2 | 0x4 | 0x10 | p, first),
            (WM_POINTERENTER, down | touch::FLAG_CONFIDENCE, second),
            (WM_POINTERDOWN, down | touch::FLAG_CONFIDENCE, second),
            (WM_POINTERUP, touch::FLAG_CONFIDENCE, second),
            (WM_POINTERLEAVE, touch::FLAG_CONFIDENCE, second),
            (WM_POINTERUP, p, first),
            (WM_POINTERLEAVE, p, first),
        ]
    );
    // Screen points, the type and a frame beside them; the mouse pointer
    // followed the primary contact only.
    assert_eq!(out[1].lparam, (y as u64) << 16 | x as u64);
    assert_eq!(out[1].extra >> 32, touch::PT_TOUCH);
    assert_ne!(out[1].extra as u32, out[2].extra as u32);
    assert_eq!(d.pointer, (x + 3, y));
    assert_eq!(d.s.active, Some(a));
    assert!(d.touches().down.iter().all(Option::is_none));
}

#[test]
fn a_touch_outside_the_windows_is_the_left_button() {
    use crate::usb::hid::Phase;
    let (mut d, a) = desktop_with_window();
    let (ox, oy) = d.s.window(a).unwrap().client_origin();
    // Down on the caption, moved, lifted: the window is dragged.
    let (wx, wy) = (d.s.window(a).unwrap().x, d.s.window(a).unwrap().y);
    d.touch(1, ox + 50, oy - 10, Phase::Down);
    assert_eq!(d.buttons & 1, 1);
    d.touch(1, ox + 80, oy + 20, Phase::Move);
    d.touch(1, ox + 80, oy + 20, Phase::Up);
    assert_eq!(d.buttons & 1, 0);
    let w = d.s.window(a).unwrap();
    assert_eq!((w.x, w.y), (wx + 30, wy + 30));
    // No pointer message went to the window.
    let mut out = [InputEvent::NONE; 16];
    let n = d.take_input(7, &mut out);
    assert!(out[..n].iter().all(|e| !(0x0245..=0x024a).contains(&e.message)));
}

#[test]
fn device_extents_map_onto_the_screen() {
    let (d, _) = desktop_with_window();
    assert_eq!(d.to_screen(0, 0), (0, 0));
    assert_eq!(d.to_screen(65535, 65535), (1023, 767));
    // Screen (300, 250) as a device at 0..=0x7fff gives it (xtask's
    // QMP touches): back to the same pixel.
    let dev = |p: i64, n: i64| ((p * 0x7fff + (n - 1) / 2) / (n - 1)) as i32;
    let n = |v| crate::usb::hid::normalize(v, (0, 0x7fff));
    for (px, py) in [(300, 250), (0, 767), (1023, 1), (511, 383)] {
        assert_eq!(d.to_screen(n(dev(px, 1024)), n(dev(py, 768))), (px, py));
    }
}

/// The pointer going from one of the start menu's tiles to the next
/// redraws those tiles, not the menu (1280 x 800: about a million points
/// for each such move made the pointer jump over the open menu).
#[test]
fn hovering_a_tile_redraws_the_tiles() {
    let mut d = Desktop::new();
    d.set_screen(1280, 800).unwrap();
    d.set_programs(&[Entry { program: 0, installed: true }, Entry { program: 1, installed: true }]);
    d.open_menu();
    let to = |d: &mut Desktop, r: Rect| {
        let (x, y) = (r.x + r.w / 2, r.y + r.h / 2);
        d.pointer_at(x, y, 0)
    };
    let (a, b) = (d.menu_item_rect(0), d.menu_item_rect(1));
    to(&mut d, a);
    let area: i64 = to(&mut d, b).iter().map(|r| r.w * r.h).sum();
    assert_eq!(d.hover, Hit::MenuItem(1));
    assert!(area >= a.w * a.h, "the tiles are redrawn: {area}");
    assert!(area < 6 * a.w * a.h, "the tiles alone are redrawn: {area}");
}

/// A point under the open start menu is the menu's colour whatever lies
/// under it, as under a window that covers it.
#[test]
fn composing_from_the_opaque_menu_changes_no_point() {
    let mut d = Desktop::new();
    d.set_screen(1280, 800).unwrap();
    let id = d.create(1, 200, 60, 500, 300, &title("w"), 0).unwrap();
    d.show(id, 1, true).unwrap();
    d.open_menu();
    d.refresh();
    let point = |(x, y): &(i64, i64)| d.compose(*x, *y, true) != d.compose(*x, *y, false);
    let points = (0..800).flat_map(|y| (0..1280).map(move |x| (x, y)));
    assert_eq!(points.filter(point).count(), 0);
}

/// An outline is every point the rounded rectangle has and the one a
/// pixel inside it has not.
#[test]
fn an_outline_is_the_edge_alone() {
    for (w, h, r) in [(60, 40, 8), (30, 30, 15), (20, 9, 0), (2, 5, 1), (1, 1, 0), (3, 3, 1)] {
        let mut c = Canvas::new(w, h, 0).unwrap();
        c.round_outline(0, 0, w, h, r, 0x00ff_ffff, 255);
        for (x, y) in (0..h).flat_map(|y| (0..w).map(move |x| (x, y))) {
            let outer = i64::from(paint::round_coverage(x, y, w, h, r));
            let inner = paint::round_coverage(x - 1, y - 1, w - 2, h - 2, (r - 1).max(0));
            let want = (outer - i64::from(inner)).max(0);
            assert_eq!(i64::from(c.get(x, y) >> 24), want, "{x},{y} of {w}x{h} r {r}");
        }
    }
}

/// The drawn wallpaper is computed once, and each point is what the
/// formula gives.
#[test]
fn the_drawn_wallpaper_is_kept() {
    let w = Wallpaper::new(320, 200, None).unwrap();
    assert!(w.kept());
    for y in 0..200 {
        for x in 0..320 {
            assert_eq!(w.unmarked(x, y), w.drawn(x, y), "{x},{y}");
        }
    }
}

use crate::nt::winstate::{DPI_PER_MONITOR, GALA_WM_DPICHANGED, STYLE_DPI_SHIFT};

/// A DPI-unaware program's window on a 200% screen (ARCHITECTURE
/// "Display scaling (DPI)"): its program's coordinates and pixels are
/// 96 DPI's, the screen shows each of its pixels as 2 x 2, its frame
/// included, and what the mouse does comes back in its coordinates.
#[test]
fn a_dpi_unaware_window_is_stretched_and_an_aware_one_is_not() {
    let mut d = Desktop::new();
    d.s.dpi = 192;
    d.set_screen(1280, 800).unwrap();
    d.s.live = true;
    let unaware = 96 << STYLE_DPI_SHIFT;
    let a = d.create(1, 50, 40, 200, 150, &title("96"), unaware).unwrap();
    let w = d.s.window(a).unwrap();
    assert_eq!((w.x, w.y, w.w, w.h, w.lw, w.lh, w.scale), (100, 80, 400, 300, 200, 150, (2, 1)));
    // Its buffer is its program's size; its client area is twice that.
    assert_eq!(w.client_size(), (198, 116));
    assert_eq!(w.client_origin(), (100 + 2, 80 + 66));
    d.show(a, 1, true).unwrap();
    let red = [0x00ff_0000u32; 4];
    let area = d.present(a, Rect { x: 10, y: 10, w: 2, h: 2 }, &red, 2).unwrap();
    assert_eq!(area, Rect { x: 102 + 20, y: 146 + 20, w: 4, h: 4 });
    for (x, y, c) in [(122, 166, 0xff0000), (125, 169, 0xff0000), (126, 166, 0xffffff)] {
        assert_eq!(d.pixel(x, y), c, "({x}, {y})");
    }
    // The composition (copied where nothing covers it) is `pixel`'s.
    d.set_presenter(Presenter::Test(Frame::new(1280, 800).unwrap())).unwrap();
    redraw(&mut d, Rect { x: 0, y: 0, w: 1280, h: 800 });
    frame_matches(&d);
    // A click at screen (124, 168) is client (11, 11) to its program.
    click(&mut d, 124, 168);
    let mut out = [InputEvent::NONE; 8];
    let n = d.s.take_input(1, &mut out);
    let down = out[..n].iter().find(|e| e.message == WM_LBUTTONDOWN).unwrap();
    assert_eq!(down.lparam, 11 << 16 | 11);
    // Its caption's close button: the program's frame, stretched (the
    // top right 46 x 32 of its 200 are 92 x 64 on the screen).
    assert_eq!(d.hit(100 + 400 - 10, 80 + 20), Hit::Button(a, CaptionButton::Close));
    // Placed by its program at (0, 0) 300 x 200: (0, 0) 600 x 400.
    d.place(a, 1, 0, 0, 300, 200).unwrap();
    let w = d.s.window(a).unwrap();
    assert_eq!((w.x, w.y, w.w, w.h), (0, 0, 600, 400));
    // A per-monitor-aware window is the screen's: not stretched.
    let b =
        d.create(2, 700, 100, 300, 200, &title("pm"), DPI_PER_MONITOR << STYLE_DPI_SHIFT).unwrap();
    let w = d.s.window(b).unwrap();
    assert_eq!((w.x, w.w, w.scale, w.client_size()), (700, 300, (1, 1), (298, 166)));
    // The screen goes to 150%: the unaware one is 1.5 times its size,
    // the aware one's program told.
    assert_eq!(d.s.set_dpi(144), (1, 1));
    let w = d.s.window(a).unwrap();
    assert_eq!((w.w, w.h, w.scale), (450, 300, (3, 2)));
    let n = d.s.take_input(2, &mut out);
    assert!(
        out[..n]
            .iter()
            .any(|e| e.message == GALA_WM_DPICHANGED && e.wparam == 144 && e.lparam == 192)
    );
}

/// A desktop move of a stretched window reaches its program as its own
/// numbers: GALA_WM_PLACE and WM_MOVE over the scale.
#[test]
fn a_stretched_windows_moves_are_its_programs_numbers() {
    let mut s: State<()> = State::new(Shadow { reach: 0, drop: 0 });
    s.screen = (1280, 800);
    s.live = true;
    s.dpi = 192;
    let a = s.create(1, 10, 10, 200, 150, &title("96"), 96 << STYLE_DPI_SHIFT).unwrap();
    s.send_place(a, (200, 100, 640, 400));
    s.send(a, WM_MOVE, 0, 102 | 166 << 16);
    let mut out = [InputEvent::NONE; 4];
    let n = s.take_input(1, &mut out);
    assert_eq!(n, 2);
    assert_eq!((out[0].wparam, out[0].lparam), (100 | 50 << 16, 320 | 200 << 16));
    assert_eq!(out[1].lparam, 51 | 83 << 16);
}

/// SESSION_DAMAGE's event: set when a Remote frame gets damage, not
/// before; attaching another presenter forgets it.
#[test]
fn a_remote_frames_reader_hears_of_its_damage() {
    use crate::nt::object::{Event, EventType, KObject, ObjectBody};
    let (one, _) = shell_with_window(1, 9, 0x00ff_ff00);
    let event = KObject::new(ObjectBody::Event(Event {
        kind: EventType::Synchronization,
        dispatcher: crate::nt::wait::Dispatcher::new(0),
    }))
    .unwrap();
    let state = |e: &ObjectRef| e.dispatcher().unwrap().signal_state();
    one.d.lock().set_presenter(Presenter::Remote(Frame::new(640, 480).unwrap())).unwrap();
    // Drawn whole at attaching: the first call takes it all.
    assert!(take_damage(&one, Some(event.clone())).unwrap().area.is_some());
    assert_eq!(state(&event), 0, "nothing new yet");
    redraw(&mut one.d.lock(), Rect { x: 10, y: 10, w: 20, h: 20 });
    assert_eq!(state(&event), 1, "damage sets it");
    assert_eq!(
        take_damage(&one, None).unwrap().area,
        Some(Rect { x: 10, y: 10, w: 20, h: 20 }),
        "a call without an event keeps the one given"
    );
    crate::nt::wait::set_signal(&event, 0);
    redraw(&mut one.d.lock(), Rect { x: 0, y: 0, w: 5, h: 5 });
    assert_eq!(state(&event), 1);
    // A presenter attached (`attach` forgets the reader's event): no
    // more.
    let listener = {
        let mut d = one.d.lock();
        d.set_presenter(Presenter::Remote(Frame::new(640, 480).unwrap())).unwrap();
        d.damage_listener.take()
    };
    assert!(listener.is_some());
    crate::nt::wait::set_signal(&event, 0);
    redraw(&mut one.d.lock(), Rect { x: 0, y: 0, w: 5, h: 5 });
    assert_eq!(state(&event), 0);
}

/// acpi_battery's battery (kernel/aml/fixtures/power.asl): 30000 of
/// 40000 mWh, discharging at 10000 mW, AC off line.
fn discharging() -> platform::PowerStatus {
    platform::PowerStatus {
        ac_online: Some(false),
        battery_present: true,
        charging: false,
        discharging: true,
        max_mwh: 40000,
        remaining_mwh: 30000,
        rate_mw: -10000,
        estimated_s: Some(3 * 3600),
        alert_low: 2000,
        alert_warning: 4000,
    }
}

fn tip_of(s: &platform::PowerStatus) -> alloc::string::String {
    let mut b = [0u8; 96];
    let n = battery::tip(&battery::Shown::of(s).unwrap(), &mut b);
    alloc::string::String::from(core::str::from_utf8(&b[..n]).unwrap())
}

/// The battery's tip in Windows' words for each state, and the charge
/// rounded down as GetSystemPowerStatus rounds it.
#[test]
fn the_battery_tip_says_what_windows_says() {
    let s = discharging();
    assert_eq!(tip_of(&s), "Battery status: 3 hr 00 min (75%) remaining");
    let s2 = platform::PowerStatus { estimated_s: Some(5400 + 59), ..s };
    assert_eq!(tip_of(&s2), "Battery status: 1 hr 30 min (75%) remaining");
    let s3 = platform::PowerStatus { estimated_s: None, remaining_mwh: 39999, ..s };
    assert_eq!(tip_of(&s3), "Battery status: 99% remaining");
    let charging = platform::PowerStatus {
        ac_online: Some(true),
        charging: true,
        discharging: false,
        rate_mw: 20000,
        estimated_s: None,
        ..s
    };
    assert_eq!(tip_of(&charging), "Battery status: 75% available (plugged in, charging)");
    let held = platform::PowerStatus { charging: false, rate_mw: 0, ..charging };
    assert_eq!(tip_of(&held), "Battery status: 75% available (plugged in, not charging)");
    let full = platform::PowerStatus { remaining_mwh: 40000, ..held };
    assert_eq!(tip_of(&full), "Battery status: fully charged (100%)");
    // No battery: no icon.
    assert_eq!(battery::Shown::of(&platform::PowerStatus::default()), None);
    let mut b = [0u8; 160];
    let n = battery::words(battery::Shown::of(&s).as_ref(), &mut b);
    assert_eq!(&b[..n], b"75%, on battery, 3 hr 00 min left");
}

/// The battery icon: in the slot next to the clock while there is a
/// battery (the programs' icons left of it), its fill as far as the
/// charge goes, red when low, a bolt while charging, its tip under the
/// pointer; it follows the status and goes with the battery.
#[test]
fn the_battery_icon_follows_the_power_status() {
    let (mut d, _) = desktop_with_window();
    assert!(d.set_power(&platform::PowerStatus::default()).is_none(), "no battery, no change");
    let s = discharging();
    let (before, now) = d.set_power(&s).unwrap();
    assert_eq!(before, None);
    assert_eq!(now.and_then(|n| n.percent), Some(75));
    assert!(d.set_power(&s).is_none(), "the same status is no change");
    let r = d.battery_slot().unwrap();
    assert_eq!(r, Rect { x: 1024 - CLOCK_W - tray::SLOT, y: 768 - 48 + 4, w: tray::SLOT, h: 40 });
    // The icon's 16 x 16 square, centred: the body's outline at its
    // left, the fill up to 75 percent of the inside's 9 pixels (7).
    let (ix, iy) = (r.x + (r.w - 16) / 2, r.y + (r.h - 16) / 2);
    assert_eq!(d.pixel(ix, iy + 8), TEXT, "the outline");
    assert_eq!(d.pixel(ix + 2, iy + 8), TEXT, "the fill's start");
    assert_eq!(d.pixel(ix + 8, iy + 8), TEXT, "the fill at 7 of 9");
    assert_eq!(d.pixel(ix + 10, iy + 8), 0x00ff_ffff, "the empty part");
    assert_eq!(d.pixel(ix + 14, iy + 8), TEXT, "the nub");
    // A program's icon goes left of it.
    let data = tray::Data {
        flags: tray::NIF_MESSAGE | tray::NIF_ICON,
        hwnd: 0x20040,
        uid: 3,
        callback: 0x8001,
        icon: [0xffff_0000u32; tray::ICON * tray::ICON].to_vec(),
        ..tray::Data::default()
    };
    d.tray_op(7, tray::NIM_ADD, &data).unwrap();
    let t = d.tray_rect(tray::Key::Id(0x20040, 3)).unwrap();
    assert_eq!(t.x, r.x - tray::SLOT);
    // Its tip under the pointer.
    go(&mut d, r.x + r.w / 2, r.y + r.h / 2, 0);
    let card = d.card.as_ref().map(|(c, _)| *c).unwrap();
    assert!(card.y + card.h <= 768 - 48);
    assert_eq!(d.pixel(card.x + 4, card.y + card.h / 2), MENU_COLOR);
    // Low: red.
    let low = platform::PowerStatus { remaining_mwh: 4000, estimated_s: Some(1440), ..s };
    d.set_power(&low).unwrap();
    assert_eq!(d.pixel(ix + 2, iy + 8), battery::LOW);
    // Charging: the bolt.
    let charging = platform::PowerStatus {
        ac_online: Some(true),
        charging: true,
        discharging: false,
        estimated_s: None,
        ..s
    };
    let (_, now) = d.set_power(&charging).unwrap();
    assert!(now.is_some_and(|n| n.charging && n.plugged));
    let bolt = (0..16).flat_map(|y| (0..16).map(move |x| (x, y)));
    assert!(bolt.into_iter().any(|(x, y)| d.pixel(ix + x, iy + y) == battery::BOLT));
    // The battery taken out: no icon, no tip.
    let (_, now) = d.set_power(&platform::PowerStatus::default()).unwrap();
    assert_eq!(now, None);
    assert!(d.battery_slot().is_none());
    assert!(d.card.is_none());
    assert_eq!(d.tray_rect(tray::Key::Id(0x20040, 3)).unwrap().x, r.x);
}

/// SESSION_DAMAGE's event across a handover: the carried desktop names
/// it (DESKTOPS writes its object id; `adopt` gives it back after the
/// remote frame is attached again, and sets it, so the frame's reader,
/// rdpsrv, carried too, reads the new frame rather than sleep on an event
/// nothing sets).
#[test]
fn a_remote_frames_reader_is_carried_with_its_desktop() {
    use crate::nt::object::{Event, EventType, KObject, ObjectBody};
    let (one, _) = shell_with_window(7, 9, 0x00ff_ff00);
    let event = KObject::new(ObjectBody::Event(Event {
        kind: EventType::Synchronization,
        dispatcher: crate::nt::wait::Dispatcher::new(0),
    }))
    .unwrap();
    one.d.lock().set_presenter(Presenter::Remote(Frame::new(640, 480).unwrap())).unwrap();
    assert!(one.carry().unwrap().unwrap().damage_listener.is_none(), "none given yet");
    take_damage(&one, Some(event.clone())).unwrap();
    let carried = one.carry().unwrap().unwrap();
    assert!(
        carried.damage_listener.as_ref().is_some_and(|l| crate::mm::heap::KArc::ptr_eq(l, &event))
    );
    assert_eq!(carried.presenter.0, Kind::Remote as u32);
}

/// A pointer the screen's host draws (`tell_pointer`) is in no row, and
/// moving it changes no picture.
#[test]
fn a_pointer_the_host_draws_is_not_in_the_picture() {
    let mut d = Desktop::new();
    d.set_screen(200, 100).unwrap();
    d.s.damage.clear();
    let (x, y) = d.pointer;
    let (tip, fill) = (d.pixel(x, y), d.pixel(x + 1, y + 3));
    assert_eq!((tip, fill), (0x0010_1010, 0x00ff_ffff));
    assert_eq!(d.pointer(5, 0, 0).len(), 2);
    assert!(d.pointer_by_mouse);
    d.pointer_told = Some(d.pointer);
    assert!(d.pointer(-5, 0, 0).is_empty());
    assert_eq!(d.pointer, (x, y));
    let bare = d.pixel(x, y);
    assert_ne!(bare, tip);
    // Its shape is what was drawn: over the same picture, the same pixels.
    for (i, j) in (0..CURSOR_SIZE.1).flat_map(|j| (0..CURSOR_SIZE.0).map(move |i| (i, j))) {
        d.pointer_told = Some(d.pointer);
        let under = d.pixel(x + i, y + j);
        d.pointer_told = None;
        let p = cursor_pixel(i, j);
        let over = blend(under, p & 0x00ff_ffff, (p >> 24) as u8);
        assert_eq!(d.pixel(x + i, y + j), over);
    }
    // A program, a touch or a helper moving it is no mouse.
    d.pointer_at(3, 3, 0);
    assert!(!d.pointer_by_mouse);
}
