//! Microsoft Edit on gala micro, on the screen a person sees. Its program
//! is not in the repository: `GALA_EDIT_EXE` names one built from
//! github.com/microsoft/edit; without it these tests say so and pass.
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

#[path = "common/term.rs"]
mod term;

use gala_micro::ROWS;
use gala_micro::kernel::{Dll, Kernel, Outcome};
use gala_micro::mem::PAGE;
use gala_micro::script::{Script, Step};
use term::Term;

const NAMES: &[&str] = &[
    "kernel32.dll",
    "ntdll.dll",
    "api-ms-win-core-synch-l1-2-0.dll",
    "api-ms-win-crt-math-l1-1-0.dll",
];

fn run(pages: usize, args: &str, steps: &[Step]) -> Option<(Outcome, Term)> {
    run_with(pages, args, &[], steps)
}

fn run_with(
    pages: usize,
    args: &str,
    files: &[(&str, &[u8])],
    steps: &[Step],
) -> Option<(Outcome, Term)> {
    let Some(path) = std::env::var_os("GALA_EDIT_EXE") else {
        eprintln!("skipped: GALA_EDIT_EXE names no edit.exe");
        return None;
    };
    let exe = std::fs::read(path).unwrap();
    let file = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/dlls/kernel32.dll")).unwrap();
    let mut pool = vec![[0u8; PAGE]; pages];
    let mut term = Term::new();
    let mut script = Script::new(&mut term, steps);
    let outcome = Kernel::new(&mut pool, &mut script)
        .limit(400_000_000)
        .dll(Dll { names: NAMES, file: &file })
        .args(args)
        .files(files)
        .run("edit.exe", &exe);
    Some((outcome, term))
}

fn keys<'a>(keys: &[(&str, &'a [u8])]) -> Vec<Step<'a>> {
    keys.iter().map(|k| (500, k.1)).collect()
}

/// The board's pages once Bluetooth and the screen have taken theirs.
const PAGES: usize = 105;

#[test]
fn first_screen() {
    let Some((outcome, term)) = run(PAGES, "", &[]) else { return };
    let screen = term.screen();
    assert!(term.row(0).starts_with(" File  Edit  View  Help"), "{screen}");
    assert!(term.row(1).starts_with("1 │"), "{screen}");
    assert!(term.row(ROWS - 1).contains("[Untitled-1.txt]"), "{screen}");
    assert_eq!(term.title, "Untitled-1.txt - edit");
    assert_eq!(outcome.gaps, 0, "{}", term.log);
}

#[test]
fn a_file_of_the_disk() {
    let files: &[(&str, &[u8])] = &[("hello.txt", b"Hello from flash\nand a second line\n")];
    let Some((_, term)) = run_with(PAGES, "hello.txt", files, &[]) else { return };
    let screen = term.screen();
    assert!(term.row(1).starts_with("1 │ Hello from flash "), "{screen}");
    assert!(term.row(2).starts_with("2 │ and a second line "), "{screen}");
}

#[test]
fn a_line_and_the_menu() {
    let Some((_, term)) = run(PAGES, "notes.txt", &keys(&SESSION[..5])) else { return };
    let screen = term.screen();
    assert!(term.row(4).contains("Save        Ctrl+S"), "{screen}");
    let Some((_, term)) = run(PAGES, "notes.txt", &keys(&SESSION[..8])) else { return };
    let screen = term.screen();
    assert!(term.row(1).starts_with("1 │ hi "), "{screen}");
    assert!(term.row(2).starts_with("2 │ x "), "{screen}");
    assert!(term.row(ROWS - 1).contains("2:2  *"), "unsaved: {screen}");
}

/// Saved, closed, and opened again: what the file holds is on the screen.
#[test]
fn save_and_open_again() {
    let mut session = SESSION[..9].to_vec();
    session.extend([
        ("Ctrl+W", &b"\x17"[..]),
        ("Ctrl+O", b"\x0f"),
        ("its name", b"notes.txt"),
        ("Enter, which closes the suggestions", b"\r"),
        ("Enter", b"\r"),
    ]);
    let Some((outcome, term)) = run(PAGES, "notes.txt", &keys(&session[..10])) else { return };
    let closed = term.screen();
    assert!(!closed.contains("hi"), "{closed}");
    let before = outcome.instructions;
    let Some((outcome, term)) = run(PAGES, "notes.txt", &keys(&session)) else { return };
    let screen = term.screen();
    assert!(outcome.instructions > before);
    assert!(term.row(1).starts_with("1 │ hi "), "{}\n{screen}", term.log);
    assert!(term.row(2).starts_with("2 │ x "), "{screen}");
    assert!(!term.row(ROWS - 1).contains('*'), "{screen}");
}

#[test]
fn a_session_ends() {
    let Some((outcome, term)) = run(PAGES, "notes.txt", &keys(SESSION)) else { return };
    assert_eq!((outcome.status, outcome.gaps), (0, 0), "{}", term.log);
    assert!(outcome.pages <= 40, "{} pages", outcome.pages);
}

/// Too little memory: it ends, and the kernel stays whole.
#[test]
fn little_memory() {
    for pages in [8, 16, 24, 28, 30, 34] {
        let Some((outcome, _)) = run(pages, "notes.txt", &keys(SESSION)) else { return };
        println!("{pages} pages: {:#x}", outcome.status);
        assert!(outcome.pages <= pages);
    }
}

/// A person's session: a line, the File menu, save, and out.
const SESSION: &[(&str, &[u8])] = &[
    ("h", b"h"),
    ("i", b"i"),
    ("Enter", b"\r"),
    ("x", b"x"),
    ("Alt+F", b"\x1bf"),
    ("Down", b"\x1b[B"),
    ("Escape", b"\x1b"),
    ("Escape", b"\x1b"),
    ("Ctrl+S", b"\x13"),
    ("Ctrl+Q", b"\x11"),
];

/// What each key costs, for the record: `cargo test -- --nocapture`.
#[test]
fn costs() {
    let mut steps: Vec<Step> = Vec::new();
    let mut before = 0;
    for n in 0..=SESSION.len() {
        let what = if n == 0 { "start" } else { SESSION[n - 1].0 };
        if n > 0 {
            steps.push((500, SESSION[n - 1].1));
        }
        let Some((o, term)) = run(128, "notes.txt", &steps) else { return };
        let cost = o.instructions - before;
        println!("{what}: {cost} instructions, {} pages, {} bytes", o.pages, term.bytes);
        before = o.instructions;
    }
}
