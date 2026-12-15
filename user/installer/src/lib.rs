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
//! - [`Page::How`], for a disk with partitions: "Install into free
//!   space" (what goes where, and that its partitions are kept; offered
//!   only where gala fits, else why not) beside "Erase the disk"; Up and
//!   Down choose; Enter or the primary button ("Install into free space",
//!   which installs at once, or "Next" to the erasure's confirmation); Esc
//!   or Back returns to the disks. An empty disk skips it.
//! - [`Page::Confirm`]: the chosen disk named and said to be erased, all
//!   of it; the word ERASE typed (any case) enables "Erase and install",
//!   which Enter presses too; Esc or Back returns to the page before.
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
use setup::install::{EXIT_CANCELLED, EXIT_DONE, Failure, FreePlan, Mode, Progress, State, Step};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Page {
    Disks,
    How,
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
    /// The choice between its free space and erasing it is up for this
    /// disk (the window says so to the system: Step::Confirm).
    Choose(u32),
    /// The erasure's confirmation is up for this disk (the window says so
    /// to the system: Step::Confirm).
    Confirm(u32),
    /// Install onto this disk now, as `Mode` says.
    Install(u32, Mode),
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

/// The choices of the How page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum How {
    FreeSpace,
    Erase,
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
    /// The How page's choice, and the chosen disk's free-space plan (or
    /// why it has none).
    pub how: How,
    pub free: Option<Result<FreePlan, String>>,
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
        // The machine's firmware, which every disk listed carries: a BIOS
        // machine's install has a step more (its boot code).
        let firmware = disks.first().map_or(setup::install::Firmware::Uefi, |d| d.firmware);
        let steps = Step::install(firmware)
            .iter()
            .map(|&step| StepView { step, state: None, text: String::new() })
            .collect();
        let mut m = Model {
            page: Page::Disks,
            disks,
            selected,
            typed: String::new(),
            how: How::Erase,
            free: None,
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
            Page::How if self.how == How::FreeSpace => {
                (Some("Install into free space"), Some("Back"))
            }
            Page::How => (Some("Next"), Some("Back")),
            Page::Confirm => (Some("Erase and install"), Some("Back")),
            Page::Progress => (None, None),
            Page::Done | Page::Failed => (Some("Close"), None),
        }
    }

    /// Whether the primary button can be pressed.
    pub fn primary_enabled(&self) -> bool {
        match self.page {
            Page::Disks => self.selected.is_some(),
            Page::How => self.how == How::Erase || self.free_ok(),
            Page::Confirm => self.confirmed(),
            Page::Progress => false,
            Page::Done | Page::Failed => true,
        }
    }

    /// Whether gala fits the chosen disk's free space.
    pub fn free_ok(&self) -> bool {
        matches!(self.free, Some(Ok(_)))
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
            (Page::How, Key::Up) => {
                if self.free_ok() {
                    self.how = How::FreeSpace;
                }
                Command::Redraw
            }
            (Page::How, Key::Down) => {
                self.how = How::Erase;
                Command::Redraw
            }
            (_, Key::Enter) => self.press(Button::Primary),
            (Page::Disks | Page::How | Page::Confirm, Key::Escape) => self.press(Button::Secondary),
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
                // A disk with partitions: its free space, or erasing it.
                Some(d) if d.partitions > 0 => {
                    let n = d.n;
                    self.free = Some(d.free_plan(None));
                    self.how = if self.free_ok() { How::FreeSpace } else { How::Erase };
                    self.page = Page::How;
                    Command::Choose(n)
                }
                Some(d) => {
                    let n = d.n;
                    self.free = None;
                    self.page = Page::Confirm;
                    self.typed.clear();
                    Command::Confirm(n)
                }
                None => Command::Redraw,
            },
            (Page::Disks, Button::Secondary) => Command::Cancel,
            (Page::How, Button::Primary) => match (self.chosen().map(|d| d.n), self.how) {
                (Some(n), How::FreeSpace) if self.free_ok() => {
                    self.page = Page::Progress;
                    Command::Install(n, Mode::FreeSpace(None))
                }
                (Some(n), How::Erase) => {
                    self.page = Page::Confirm;
                    self.typed.clear();
                    Command::Confirm(n)
                }
                _ => Command::Redraw,
            },
            (Page::How, Button::Secondary) => {
                self.page = Page::Disks;
                Command::Redraw
            }
            (Page::Confirm, Button::Primary) => match self.chosen() {
                Some(d) if self.confirmed() => {
                    let n = d.n;
                    self.page = Page::Progress;
                    Command::Install(n, Mode::Erase)
                }
                _ => Command::Redraw,
            },
            (Page::Confirm, Button::Secondary) => {
                self.page = if self.free.is_some() { Page::How } else { Page::Disks };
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
            layout: None,
            firmware: setup::install::Firmware::Uefi,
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
        assert_eq!(m.key(Key::Enter), Command::Install(1, Mode::Erase));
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

    /// A BIOS machine's install lists its boot code's step before the
    /// flush.
    #[test]
    fn a_bios_machine_lists_the_boot_code_step() {
        let mut d = disk(0, false);
        d.firmware = setup::install::Firmware::Bios;
        let m = Model::new(vec![d], None);
        let steps: Vec<_> = m.steps.iter().map(|v| v.step).collect();
        assert_eq!(steps, Step::INSTALL_BIOS);
        assert_eq!(steps[3].title(), "Writing the BIOS boot code");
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

    /// A 512 MiB disk with a GPT of `parts` (type, first MiB, MiB).
    fn kept(n: u32, parts: &[([u8; 16], u64, u64)]) -> Disk {
        let mut l = vec![0u8; 48 + 144 * parts.len()];
        l[0..4].copy_from_slice(&1u32.to_le_bytes());
        l[4..8].copy_from_slice(&(parts.len() as u32).to_le_bytes());
        l[24..32].copy_from_slice(&(34u64 * 512).to_le_bytes());
        l[32..40].copy_from_slice(&((512u64 << 20) - 68 * 512).to_le_bytes());
        for (i, (kind, first, len)) in parts.iter().enumerate() {
            let at = 48 + 144 * i;
            l[at + 8..at + 16].copy_from_slice(&(first << 20).to_le_bytes());
            l[at + 16..at + 24].copy_from_slice(&(len << 20).to_le_bytes());
            l[at + 24..at + 28].copy_from_slice(&(i as u32 + 1).to_le_bytes());
            l[at + 32..at + 48].copy_from_slice(kind);
        }
        Disk {
            n,
            bytes: 512 << 20,
            partitions: parts.len() as u32,
            gala_c: false,
            model: String::new(),
            layout: setup::layout::Layout::parse(&l),
            firmware: setup::install::Firmware::Uefi,
        }
    }

    #[test]
    fn a_disk_with_partitions_offers_its_free_space_beside_erasing() {
        let mut m = Model::new(vec![kept(0, &[([0xa2; 16], 1, 32)])], None);
        assert_eq!(m.key(Key::Enter), Command::Choose(0));
        assert_eq!((m.page, m.how), (Page::How, How::FreeSpace));
        assert!(m.free_ok() && m.primary_enabled());
        assert_eq!(m.buttons(), (Some("Install into free space"), Some("Back")));
        // Down to erasing, Next to its confirmation, Back to here.
        m.key(Key::Down);
        assert_eq!(m.buttons(), (Some("Next"), Some("Back")));
        assert_eq!(m.key(Key::Enter), Command::Confirm(0));
        assert_eq!(m.page, Page::Confirm);
        m.key(Key::Escape);
        assert_eq!(m.page, Page::How);
        m.key(Key::Up);
        assert_eq!(m.key(Key::Enter), Command::Install(0, Mode::FreeSpace(None)));
        assert_eq!(m.page, Page::Progress);
    }

    #[test]
    fn free_space_gala_does_not_fit_is_not_offered_and_says_why() {
        // 300 MiB taken: 210 MiB free, gala needs 320.
        let mut m = Model::new(vec![kept(0, &[([0xa2; 16], 1, 300)])], None);
        m.key(Key::Enter);
        assert_eq!((m.page, m.how), (Page::How, How::Erase));
        let why = m.free.clone().unwrap().unwrap_err();
        assert!(why.starts_with("the free space (210 MiB at 301 MiB) is too small"), "{why}");
        m.key(Key::Up);
        assert_eq!(m.how, How::Erase, "not offered");
        assert_eq!(m.key(Key::Escape), Command::Redraw);
        assert_eq!(m.page, Page::Disks);
        // An empty disk goes straight to the erasure's confirmation.
        let mut m = Model::new(vec![disk(0, false)], None);
        assert_eq!(m.key(Key::Enter), Command::Confirm(0));
        m.key(Key::Escape);
        assert_eq!(m.page, Page::Disks);
    }
}
