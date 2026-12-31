//! Microsoft Edit on gala micro, on the screen a person sees. It is
//! Microsoft's own file, programs/edit/edit.exe; `GALA_EDIT_EXE` names
//! another one.
#![allow(clippy::disallowed_methods, clippy::disallowed_macros)]

#[path = "common/processor.rs"]
mod processor;
#[path = "common/term.rs"]
mod term;

use gala_micro::ROWS;
use gala_micro::jit::{Code, Jit, Translator};
use gala_micro::kernel::{KERNEL32, Kernel, Outcome};
use gala_micro::mem::{CodeCache, PAGE};
use gala_micro::script::{Script, Step};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use term::{Term, Waiting};

const HERE: &str = env!("CARGO_MANIFEST_DIR");

/// None for the outcome: the program waits for a key nobody types.
type Run = (Option<Outcome>, Term);

fn run(pages: usize, args: &str, steps: &[Step]) -> Option<Run> {
    run_with(pages, args, &[], steps)
}

fn run_with(pages: usize, args: &str, files: &[(&str, &[u8])], steps: &[Step]) -> Option<Run> {
    let named = std::env::var_os("GALA_EDIT_EXE");
    let path = named.unwrap_or_else(|| format!("{HERE}/programs/edit/edit.exe").into());
    let Ok(exe) = std::fs::read(&path) else {
        eprintln!("skipped: there is no {path:?} (GALA_EDIT_EXE)");
        return None;
    };
    let mut pool = vec![[0u8; PAGE]; pages];
    let mut term = Term::new();
    let mut script = Script::new(&mut term, steps);
    let mut kernel = Kernel::new(&mut pool, &mut script).limit(400_000_000);
    let (mut cache, mut jit) = (CodeCache::new(), Box::new(Jit::new()));
    let mut processor = processor::Simulated::default();
    let translator = Some(Translator { jit: &mut jit, processor: &mut processor });
    kernel.code(Code { cache: Some(&mut cache), translator });
    kernel.dll(KERNEL32).args(args).files(files);
    let outcome = catch_unwind(AssertUnwindSafe(|| kernel.run("edit.exe", &exe)));
    let outcome = match outcome {
        Ok(outcome) => Some(outcome),
        Err(e) if e.is::<Waiting>() => None,
        Err(e) => resume_unwind(e),
    };
    let times: Vec<u64> = script.times().map(|t| t.0).collect();
    println!("{times:?} {outcome:?}, {} cycles in generated code", processor.cycles);
    let report = term.log.lines().filter(|l| l.contains("translated"));
    report.for_each(|l| println!("{l}"));
    Some((outcome, term))
}

fn keys<'a>(keys: &[(&str, &'a [u8])]) -> Vec<Step<'a>> {
    keys.iter().map(|k| (500, k.1)).collect()
}

/// The board's pages once Bluetooth and the screen have taken theirs.
const PAGES: usize = 105;

#[test]
fn first_screen() {
    let Some((_, term)) = run(PAGES, "", &[]) else { return };
    let screen = term.screen();
    assert!(term.row(0).starts_with(" File  Edit  View  Help"), "{screen}");
    assert!(term.row(1).starts_with("1 │"), "{screen}");
    assert!(term.row(ROWS - 1).contains("[Untitled-1.txt]"), "{screen}");
    assert_eq!(term.title, "Untitled-1.txt - edit");
    assert!(!term.log.contains("gap"), "{}", term.log);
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
    let Some((_, term)) = run(PAGES, "notes.txt", &keys(&session[..10])) else { return };
    let closed = term.screen();
    assert!(!closed.contains("hi"), "{closed}");
    let Some((_, term)) = run(PAGES, "notes.txt", &keys(&session)) else { return };
    let screen = term.screen();
    assert!(term.row(1).starts_with("1 │ hi "), "{}\n{screen}", term.log);
    assert!(term.row(2).starts_with("2 │ x "), "{screen}");
    assert!(!term.row(ROWS - 1).contains('*'), "{screen}");
}

#[test]
fn a_session_ends() {
    let Some((outcome, term)) = run(PAGES, "notes.txt", &keys(SESSION)) else { return };
    let outcome = outcome.expect("it does not end");
    assert_eq!((outcome.status, outcome.gaps), (0, 0), "{}", term.log);
    assert!(outcome.pages <= 40, "{} pages", outcome.pages);
}

/// Too little memory: it ends, and the kernel stays whole.
#[test]
fn little_memory() {
    for pages in [8, 16, 24, 28, 30, 34] {
        let Some((outcome, _)) = run(pages, "notes.txt", &keys(SESSION)) else { return };
        let outcome = outcome.expect("it does not end");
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
