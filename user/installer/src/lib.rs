//! installer.exe's pages and what the keys and clicks do on them, without
//! system calls, so they run under `cargo test` on the host (as Task
//! Manager's and the explorer's do). The window (`src/main.rs`) draws a
//! [`Model`] and hands it what the user did; what the model answers
//! ([`Command`]) is what the window does next. The install itself is the
//! `setup` library's (`setup::install`), whose reports ([`Progress`])
//! the model takes as they come.
//!
//! The pages, in order:
//! - [`Page::Disks`]: the machine's disks, each with its size, model and
//!   what is on it; Up and Down move the choice among the disks offered
//!   (one holding gala's C: is listed and not offered), Enter or Next
//!   goes on, Esc or Cancel ends the program (exit 7, nothing written).
//! - [`Page::Confirm`]: the chosen disk named and said to be erased, all
//!   of it; the word ERASE typed (any case) enables "Erase and install",
//!   which Enter presses too; Esc or Back returns to the disks.
//! - [`Page::Progress`]: the install's steps, each pending, running, done
//!   or failed, with what it said; no input.
//! - [`Page::Done`] or [`Page::Failed`]: what the disk now is, or what
//!   failed and why; Enter, Esc or Close ends the program (exit 0, or the
//!   failure's exit code).

#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

use alloc::string::String;
use alloc::vec::Vec;

use setup::disks::Disk;
use setup::install::{EXIT_CANCELLED, EXIT_DONE, Failure, Progress, State, Step};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Page {
    Disks,
    Confirm,
    Progress,
    Done,
    Failed,
}

/// A key the window passes on (others are not the model's).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    Up,
    Down,
    Enter,
    Escape,
    Backspace,
    Char(char),
}

/// The buttons a page has, right to left: the primary, then the other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Button {
    Primary,
    Secondary,
}

/// What the window does after an input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    /// Nothing but drawing the page again.
    Redraw,
    /// The confirmation is up for this disk (the window says so to the
    /// system: Step::Confirm).
    Confirm(u32),
    /// Install onto this disk now.
    Install(u32),
    /// The user cancelled (the window says so: Step::Cancelled), then
    /// ends with EXIT_CANCELLED.
    Cancel,
    /// End the program with this exit code.
    Exit(u32),
}

/// Where a step of the install is, as the progress page draws it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepView {
    pub step: Step,
    pub state: Option<State>,
    /// What it last said.
    pub text: String,
}

/// The word typed to confirm.
pub const CONFIRM_WORD: &str = "ERASE";
/// The longest text the confirmation's field takes.
const TYPED_MAX: usize = 16;

pub struct Model {
    pub page: Page,
    pub disks: Vec<Disk>,
    /// The disk chosen (an index into `disks`), if any is offered.
    pub selected: Option<usize>,
    /// What was typed on the confirmation page.
    pub typed: String,
    pub steps: Vec<StepView>,
    /// The done page's words, or the failure's.
    pub outcome: String,
    /// The exit code the program ends with from the last page.
    pub exit: u32,
}

impl Model {
    /// The disks page for `disks` (the first offered one chosen). With
    /// `trouble` (the disks could not be listed: what to tell the user
    /// and the exit code) the failed page instead.
    pub fn new(disks: Vec<Disk>, trouble: Option<(String, u32)>) -> Model {
        let selected = disks.iter().position(Disk::offered);
        let steps = Step::INSTALL
            .iter()
            .map(|&step| StepView { step, state: None, text: String::new() })
            .collect();
        let mut m = Model {
            page: Page::Disks,
            disks,
            selected,
            typed: String::new(),
            steps,
            outcome: String::new(),
            exit: EXIT_DONE,
        };
        if let Some((why, exit)) = trouble {
            m.fail(why, exit);
        } else if m.disks.is_empty() {
            m.fail(
                String::from("this machine has no disk to install onto"),
                setup::install::EXIT_FAILED,
            );
        } else if m.selected.is_none() {
            m.fail(
                String::from("no disk to offer: each holds gala's C:"),
                setup::install::EXIT_FAILED,
            );
        }
        m
    }

    fn fail(&mut self, why: String, exit: u32) {
        self.page = Page::Failed;
        self.outcome = why;
        self.exit = exit;
    }

    /// The disk chosen.
    pub fn chosen(&self) -> Option<&Disk> {
        self.selected.and_then(|i| self.disks.get(i))
    }

    /// Whether the confirmation's word is typed (the primary button is
    /// enabled).
    pub fn confirmed(&self) -> bool {
        self.typed.trim().eq_ignore_ascii_case(CONFIRM_WORD)
    }

    /// The primary and the other button's labels on this page (None: the
    /// page has no such button).
    pub fn buttons(&self) -> (Option<&'static str>, Option<&'static str>) {
        match self.page {
            Page::Disks => (Some("Next"), Some("Cancel")),
            Page::Confirm => (Some("Erase and install"), Some("Back")),
            Page::Progress => (None, None),
            Page::Done | Page::Failed => (Some("Close"), None),
        }
    }

    /// Whether the primary button can be pressed.
    pub fn primary_enabled(&self) -> bool {
        match self.page {
            Page::Disks => self.selected.is_some(),
            Page::Confirm => self.confirmed(),
            Page::Progress => false,
            Page::Done | Page::Failed => true,
        }
    }

    /// The next offered disk from the chosen one, `down` or up.
    fn step_choice(&mut self, down: bool) {
        let Some(at) = self.selected else { return };
        let n = self.disks.len();
        let mut i = at;
        for _ in 0..n {
            i = if down { (i + 1).min(n - 1) } else { i.saturating_sub(1) };
            if self.disks[i].offered() {
                self.selected = Some(i);
                return;
            }
        }
    }

    pub fn key(&mut self, k: Key) -> Command {
        match (self.page, k) {
            (Page::Disks, Key::Up) => {
                self.step_choice(false);
                Command::Redraw
            }
            (Page::Disks, Key::Down) => {
                self.step_choice(true);
                Command::Redraw
            }
            (_, Key::Enter) => self.press(Button::Primary),
            (Page::Disks | Page::Confirm, Key::Escape) => self.press(Button::Secondary),
            (Page::Done | Page::Failed, Key::Escape) => self.press(Button::Primary),
            (Page::Confirm, Key::Backspace) => {
                self.typed.pop();
                Command::Redraw
            }
            (Page::Confirm, Key::Char(c)) if !c.is_control() && self.typed.len() < TYPED_MAX => {
                self.typed.push(c);
                Command::Redraw
            }
            _ => Command::Redraw,
        }
    }

    /// A button pressed (a click on it, or its key).
    pub fn press(&mut self, b: Button) -> Command {
        match (self.page, b) {
            (Page::Disks, Button::Primary) => match self.chosen() {
                Some(d) => {
                    let n = d.n;
                    self.page = Page::Confirm;
                    self.typed.clear();
                    Command::Confirm(n)
                }
                None => Command::Redraw,
            },
            (Page::Disks, Button::Secondary) => Command::Cancel,
            (Page::Confirm, Button::Primary) => match self.chosen() {
                Some(d) if self.confirmed() => {
                    let n = d.n;
                    self.page = Page::Progress;
                    Command::Install(n)
                }
                _ => Command::Redraw,
            },
            (Page::Confirm, Button::Secondary) => {
                self.page = Page::Disks;
                self.typed.clear();
                Command::Redraw
            }
            (Page::Done | Page::Failed, Button::Primary) => Command::Exit(self.exit),
            _ => Command::Redraw,
        }
    }

    /// A report of the install: its step's line on the progress page
    /// (Step::Done's words kept for the done page).
    pub fn progress(&mut self, p: &Progress<'_>) {
        if p.step == Step::Done {
            self.outcome = String::from(p.text);
            return;
        }
        if let Some(v) = self.steps.iter_mut().find(|v| v.step == p.step) {
            v.state = Some(p.state);
            v.text = String::from(p.text);
        }
    }

    /// The install ended: the done page, or the failed one with its
    /// failure.
    pub fn finished(&mut self, result: Result<(), Failure>) {
        match result {
            Ok(()) => {
                self.page = Page::Done;
                self.exit = EXIT_DONE;
            }
            Err(f) => self.fail(f.message, f.exit),
        }
    }

    /// The exit code a cancel ends with.
    pub fn cancelled() -> u32 {
        EXIT_CANCELLED
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setup::install::{EXIT_ADMIN, EXIT_FAILED};
    use std::vec;

    fn disk(n: u32, gala_c: bool) -> Disk {
        Disk {
            n,
            bytes: 512 << 20,
            partitions: 0,
            gala_c,
            model: String::from("Virtio Block Device"),
        }
    }

    fn typed(m: &mut Model, s: &str) {
        for c in s.chars() {
            assert_eq!(m.key(Key::Char(c)), Command::Redraw);
        }
    }

    #[test]
    fn a_disk_is_chosen_confirmed_and_installed() {
        let mut m = Model::new(vec![disk(0, false), disk(1, false)], None);
        assert_eq!((m.page, m.selected), (Page::Disks, Some(0)));
        assert_eq!(m.buttons(), (Some("Next"), Some("Cancel")));
        m.key(Key::Down);
        assert_eq!(m.selected, Some(1));
        m.key(Key::Down);
        assert_eq!(m.selected, Some(1), "the last stays chosen");
        assert_eq!(m.key(Key::Enter), Command::Confirm(1));
        assert_eq!(m.page, Page::Confirm);
        // Nothing until the word is typed, in any case.
        assert!(!m.primary_enabled());
        assert_eq!(m.key(Key::Enter), Command::Redraw);
        typed(&mut m, "erasf");
        assert!(!m.primary_enabled());
        m.key(Key::Backspace);
        typed(&mut m, "e");
        assert!(m.primary_enabled());
        assert_eq!(m.key(Key::Enter), Command::Install(1));
        assert_eq!((m.page, m.buttons()), (Page::Progress, (None, None)));
        // Keys do nothing while it installs.
        assert_eq!(m.key(Key::Escape), Command::Redraw);
        assert_eq!(m.page, Page::Progress);
    }

    #[test]
    fn back_and_cancel() {
        let mut m = Model::new(vec![disk(0, false)], None);
        m.key(Key::Enter);
        typed(&mut m, "ERASE");
        assert_eq!(m.key(Key::Escape), Command::Redraw);
        assert_eq!((m.page, m.typed.as_str()), (Page::Disks, ""), "back forgets the word");
        assert_eq!(m.press(Button::Secondary), Command::Cancel);
        assert_eq!(Model::cancelled(), 7);
    }

    #[test]
    fn a_disk_with_gala_on_it_is_never_chosen() {
        let mut m = Model::new(vec![disk(0, true), disk(1, false), disk(2, true)], None);
        assert_eq!(m.selected, Some(1));
        m.key(Key::Up);
        m.key(Key::Down);
        assert_eq!(m.selected, Some(1));
        let m = Model::new(vec![disk(0, true)], None);
        assert_eq!((m.page, m.exit), (Page::Failed, EXIT_FAILED));
        assert_eq!(m.outcome, "no disk to offer: each holds gala's C:");
        let m = Model::new(vec![], None);
        assert_eq!(m.outcome, "this machine has no disk to install onto");
        let m =
            Model::new(vec![], Some((String::from("the disks need an administrator"), EXIT_ADMIN)));
        assert_eq!((m.page, m.exit), (Page::Failed, EXIT_ADMIN));
    }

    #[test]
    fn the_progress_page_follows_the_reports() {
        let mut m = Model::new(vec![disk(0, false)], None);
        let report = |step, state, text| Progress { step, state, disk: Some(0), error: 0, text };
        m.progress(&report(Step::Release, State::Done, "release x: 2 files"));
        m.progress(&report(Step::Partition, State::Started, "partitioning"));
        let states: Vec<_> = m.steps.iter().map(|v| v.state).collect();
        assert_eq!(states, [Some(State::Done), Some(State::Started), None, None]);
        assert_eq!(m.steps[0].text, "release x: 2 files");
        m.progress(&report(Step::Done, State::Done, "done: disk 0 boots gala"));
        m.finished(Ok(()));
        assert_eq!(
            (m.page, m.exit, m.outcome.as_str()),
            (Page::Done, 0, "done: disk 0 boots gala")
        );
        assert_eq!(m.key(Key::Enter), Command::Exit(0));

        let mut m = Model::new(vec![disk(0, false)], None);
        m.progress(&report(Step::Esp, State::Failed, "writing failed (error 5)"));
        m.finished(Err(Failure {
            step: Step::Esp,
            exit: EXIT_FAILED,
            error: 5,
            message: String::from("writing failed (error 5)"),
        }));
        assert_eq!((m.page, m.exit), (Page::Failed, EXIT_FAILED));
        assert_eq!(m.steps[2].state, Some(State::Failed));
        assert_eq!(m.key(Key::Escape), Command::Exit(EXIT_FAILED));
    }
}
