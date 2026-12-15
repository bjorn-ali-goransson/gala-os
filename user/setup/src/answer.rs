//! Unattended installs: gala's answer file (ROADMAP IN step 4,
//! ARCHITECTURE "Installing gala onto a disk"). Windows' autounattend.xml
//! is the model, found on the install medium at boot; gala takes the
//! idea, not the format. Its file is `gala-unattend.txt`, lines of
//! `key = value`:
//!
//! ```text
//! # gala's answer file
//! disk = only-empty
//! erase = yes
//! reboot = yes
//! ```
//!
//! - `disk` (required): which disk, by a rule. `<n>` is disk n
//!   (`\\.\PhysicalDrive<n>`); `only-empty` is the one disk without
//!   partitions (refused when none is, or more than one); `first-at-least
//!   <N> GiB` is the lowest-numbered disk of at least N GiB.
//! - `erase`: `yes`, the erasure confirmed: gala takes the whole disk.
//! - `free-space`: `yes` (the disk's largest free run) or `at <N> MiB`
//!   (the free space from N MiB): gala goes into the disk's free space,
//!   every partition on it and its data kept (`install::Mode::FreeSpace`).
//!   One of `erase = yes` and `free-space` is required, not both: nothing
//!   is written without one.
//! - `reboot` (optional, `no` by default): `yes` restarts the machine
//!   once the install is done, so it boots from the disk.
//!
//! Blank lines and lines starting with `#` are skipped; keys are lower
//! case, values any case. A key not listed, a key twice or a line with no
//! `=` refuses the whole file (with its line): an answer file that
//! erases a disk is read strictly.
//!
//! With `erase = yes` the disk the rule picks must be empty: a disk
//! holding gala's C: (the machine may run from it) or any partition
//! (someone's data) is refused, never erased. With `free-space` a disk
//! with partitions is what is expected (they are kept); one holding
//! gala's C: is refused, and so is `only-empty` (an empty disk has
//! nothing to keep). A rule that matches no disk, or (`only-empty`) more
//! than one, is refused too. Refusals name the rule and the disks.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::disks::Disk;
use crate::install::{
    self, EXIT_ADMIN, EXIT_FAILED, Failure, Installed, MIB, Mode, Platform, Progress, State, Step,
};

/// The answer file's name: on the boot medium (a boot module of the
/// image, which the kernel finds at boot), or given to `gala setup
/// --answer <path>`.
pub const FILE_NAME: &str = "gala-unattend.txt";

/// The largest answer file read (a few lines are expected).
pub const MAX_BYTES: usize = 16 * 1024;

const GIB: u64 = 1 << 30;

/// Which disk the answer file picks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    /// `disk = <n>`.
    Number(u32),
    /// `disk = only-empty`: the one disk with no partitions.
    OnlyEmpty,
    /// `disk = first-at-least <N> GiB`: the lowest-numbered disk of at
    /// least N GiB.
    FirstAtLeast(u64),
}

impl core::fmt::Display for Rule {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Rule::Number(n) => write!(f, "disk = {n}"),
            Rule::OnlyEmpty => f.write_str("disk = only-empty"),
            Rule::FirstAtLeast(gib) => write!(f, "disk = first-at-least {gib} GiB"),
        }
    }
}

/// An answer file as read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer {
    pub rule: Rule,
    /// `erase = yes`, or `free-space`.
    pub mode: Mode,
    pub reboot: bool,
}

impl core::fmt::Display for Answer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let reboot = if self.reboot { "yes" } else { "no" };
        match self.mode {
            Mode::Erase => write!(f, "{}, erase = yes, reboot = {reboot}", self.rule),
            Mode::FreeSpace(None) => {
                write!(f, "{}, free-space = yes, reboot = {reboot}", self.rule)
            }
            Mode::FreeSpace(Some(at)) => {
                write!(f, "{}, free-space = at {} MiB, reboot = {reboot}", self.rule, at / MIB)
            }
        }
    }
}

/// `free-space`'s value: `yes`, or `at <N> MiB`.
fn parse_free(value: &str) -> Option<Option<u64>> {
    if value.eq_ignore_ascii_case("yes") {
        return Some(None);
    }
    let mut words = value.split_whitespace();
    if !words.next()?.eq_ignore_ascii_case("at") {
        return None;
    }
    let mib: u64 = words.next()?.parse().ok().filter(|&m| m < 1 << 40)?;
    let unit = words.next()?;
    (unit.eq_ignore_ascii_case("MiB") && words.next().is_none()).then_some(Some(mib * MIB))
}

/// Reads an answer file's text: the answer, or why it is refused.
pub fn parse(text: &str) -> Result<Answer, String> {
    let (mut rule, mut erase, mut reboot, mut free) = (None, None, None, None);
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        let n = i + 1;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(format!("line {n}: not `key = value`: {line}"));
        };
        let (key, value) = (key.trim(), value.trim());
        let twice = || format!("line {n}: `{key}` a second time");
        match key {
            "disk" => {
                if rule.is_some() {
                    return Err(twice());
                }
                rule = Some(parse_rule(value).ok_or_else(|| {
                    format!(
                        "line {n}: disk = {value}: not a disk number, `only-empty` or \
                         `first-at-least <N> GiB`"
                    )
                })?);
            }
            "erase" => {
                if erase.is_some() {
                    return Err(twice());
                }
                erase = Some(value.eq_ignore_ascii_case("yes"));
            }
            "free-space" => {
                if free.is_some() {
                    return Err(twice());
                }
                free = Some(parse_free(value).ok_or_else(|| {
                    format!("line {n}: free-space = {value}: not yes or `at <N> MiB`")
                })?);
            }
            "reboot" => {
                if reboot.is_some() {
                    return Err(twice());
                }
                reboot = Some(match yes_no(value) {
                    Some(b) => b,
                    None => return Err(format!("line {n}: reboot = {value}: not yes or no")),
                });
            }
            _ => return Err(format!("line {n}: `{key}` is not a key of gala's answer file")),
        }
    }
    let rule = rule.ok_or_else(|| String::from("no `disk =` line: which disk is not said"))?;
    let mode = match (erase, free) {
        (Some(true), Some(_)) => {
            return Err(String::from(
                "both `erase = yes` and `free-space`: say one (the whole disk, or its free space)",
            ));
        }
        (_, Some(at)) => Mode::FreeSpace(at),
        (Some(true), None) => Mode::Erase,
        _ => {
            return Err(String::from(
                "the erasure is not confirmed (`erase = yes`) and no `free-space` is given: \
                 nothing is written",
            ));
        }
    };
    if mode != Mode::Erase && rule == Rule::OnlyEmpty {
        return Err(String::from(
            "`free-space` with `disk = only-empty`: an empty disk has no partitions to keep \
             (say `erase = yes`)",
        ));
    }
    Ok(Answer { rule, mode, reboot: reboot.unwrap_or(false) })
}

fn yes_no(value: &str) -> Option<bool> {
    if value.eq_ignore_ascii_case("yes") {
        Some(true)
    } else if value.eq_ignore_ascii_case("no") {
        Some(false)
    } else {
        None
    }
}

fn parse_rule(value: &str) -> Option<Rule> {
    if value.eq_ignore_ascii_case("only-empty") {
        return Some(Rule::OnlyEmpty);
    }
    let mut words = value.split_whitespace();
    let first = words.next()?;
    if first.eq_ignore_ascii_case("first-at-least") {
        let gib: u64 = words.next()?.parse().ok().filter(|&g| (1..=1 << 20).contains(&g))?;
        let unit = words.next()?;
        return (unit.eq_ignore_ascii_case("GiB") && words.next().is_none())
            .then_some(Rule::FirstAtLeast(gib));
    }
    if words.next().is_some() || !first.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    first.parse().ok().filter(|&n| n < crate::disks::MAX_DISKS).map(Rule::Number)
}

/// The disks as a refusal names them: "disk 0 (512 MiB, empty), disk 1
/// (...)".
fn listed(disks: &[Disk]) -> String {
    if disks.is_empty() {
        return String::from("this machine has no disk");
    }
    let parts: Vec<String> = disks
        .iter()
        .map(|d| format!("disk {} ({}, {})", d.n, d.size_and_model(), what(d)))
        .collect();
    format!("the disks: {}", parts.join("; "))
}

fn what(d: &Disk) -> String {
    if d.gala_c {
        String::from("gala's C:")
    } else if d.partitions == 0 {
        String::from("empty")
    } else {
        format!("{} partitions", d.partitions)
    }
}

/// The disk `rule` picks among `disks` for an install of `mode`, or why
/// none is: it matches no disk, more than one, or one that holds gala's
/// C:, or (erasing) one that holds data.
pub fn choose(rule: Rule, mode: Mode, disks: &[Disk]) -> Result<u32, String> {
    let chosen = match rule {
        Rule::Number(n) => disks.iter().find(|d| d.n == n),
        Rule::FirstAtLeast(gib) => disks.iter().find(|d| d.bytes >= gib * GIB),
        Rule::OnlyEmpty => {
            let empty: Vec<&Disk> = disks.iter().filter(|d| d.partitions == 0).collect();
            if empty.len() > 1 {
                let numbers: Vec<String> = empty.iter().map(|d| format!("{}", d.n)).collect();
                return Err(format!(
                    "{rule} matches {} disks ({}): it must pick one; {}",
                    empty.len(),
                    numbers.join(", "),
                    listed(disks)
                ));
            }
            empty.first().copied()
        }
    };
    let Some(d) = chosen else {
        return Err(format!("{rule} matches no disk; {}", listed(disks)));
    };
    if d.gala_c {
        let not = if mode == Mode::Erase { "not erased" } else { "nothing written" };
        return Err(format!(
            "{rule} picks disk {}, which holds gala's C: (this machine may run from it): {not}",
            d.n
        ));
    }
    if d.partitions > 0 && mode == Mode::Erase {
        return Err(format!(
            "{rule} picks disk {}, which holds data ({} partition{}): an answer file installs \
             only onto an empty disk",
            d.n,
            d.partitions,
            if d.partitions == 1 { "" } else { "s" }
        ));
    }
    Ok(d.n)
}

/// What an unattended install did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unattended {
    pub answer: Answer,
    pub installed: Installed,
}

/// The unattended install: reads the answer file at `path`, lists the
/// disks, lets the answer file's rule pick one, reads the release at
/// `release`, installs onto the disk (all of it, or into its free space)
/// and, with `reboot = yes`, restarts the machine
/// ([`Platform::restart`]; on gala it does not come back). Every step is
/// reported to `front` and to the system, as a front end's questions
/// would be: `Step::Answer` for the file and for a refusal,
/// `Step::Confirm` for the erasure the file confirmed, `Step::Reboot`.
pub fn run<P: Platform>(
    p: &mut P,
    path: &str,
    release: &str,
    front: &mut dyn FnMut(&Progress<'_>),
) -> Result<Unattended, Failure> {
    let answer = read(p, path, front)?;
    // The disk is chosen before anything is read or written: a refusal
    // comes first, whatever else the machine lacks.
    let disks = crate::disks::list(p).map_err(|e| {
        let message = String::from("the disks need an administrator");
        say(p, front, Step::Disks, State::Failed, None, e, &message);
        Failure { step: Step::Disks, exit: EXIT_ADMIN, error: e, message }
    })?;
    for d in &disks {
        say(p, front, Step::Disks, State::Noted, Some(d.n), 0, &d.line());
    }
    let disk = match choose(answer.rule, answer.mode, &disks) {
        Ok(n) => n,
        Err(why) => {
            let message = format!("refused: {why}");
            say(p, front, Step::Answer, State::Failed, None, 0, &message);
            return Err(Failure { step: Step::Answer, exit: EXIT_FAILED, error: 0, message });
        }
    };
    if let Some(d) = disks.iter().find(|d| d.n == disk) {
        // Erasing, the rule alone (the erasure is what is confirmed);
        // into free space, the rule and where.
        let how = match answer.mode {
            Mode::Erase => String::new(),
            Mode::FreeSpace(None) => String::from(", free-space = yes"),
            Mode::FreeSpace(Some(at)) => format!(", free-space = at {} MiB", at / MIB),
        };
        let text = format!(
            "{}: confirmed by the answer file ({}{how})",
            install::confirm_text(d, answer.mode),
            answer.rule
        );
        say(p, front, Step::Confirm, State::Noted, Some(disk), 0, &text);
    }
    let tar = install::read_release(p, release, front)?;
    let installed = install::install(p, disk, &tar, answer.mode, front)?;
    if answer.reboot {
        let text = format!("restarting the machine to boot from disk {disk}");
        say(p, front, Step::Reboot, State::Started, Some(disk), 0, &text);
        if let Err(e) = p.restart() {
            let message = format!(
                "the machine cannot restart (error {e}): gala is on disk {disk}; restart it to \
                 boot from there"
            );
            say(p, front, Step::Reboot, State::Failed, Some(disk), e, &message);
            return Err(Failure { step: Step::Reboot, exit: EXIT_FAILED, error: e, message });
        }
    }
    Ok(Unattended { answer, installed })
}

/// Reads and checks the answer file (Step::Answer).
fn read<P: Platform>(
    p: &mut P,
    path: &str,
    front: &mut dyn FnMut(&Progress<'_>),
) -> Result<Answer, Failure> {
    say(p, front, Step::Answer, State::Started, None, 0, &format!("reading {path}"));
    let refuse = |p: &mut P, front: &mut dyn FnMut(&Progress<'_>), error: u32, message: String| {
        say(p, front, Step::Answer, State::Failed, None, error, &message);
        Failure { step: Step::Answer, exit: EXIT_FAILED, error, message }
    };
    let bytes = match p.read_file(path) {
        Ok(b) => b,
        Err(e) => return Err(refuse(p, front, e, format!("cannot read {path} (error {e})"))),
    };
    if bytes.len() > MAX_BYTES {
        let message = format!(
            "{path} is not an answer file: {} KiB, more than {} KiB",
            bytes.len().div_ceil(1024),
            MAX_BYTES / 1024
        );
        return Err(refuse(p, front, 0, message));
    }
    let text = match core::str::from_utf8(&bytes) {
        Ok(t) => t.strip_prefix('\u{feff}').unwrap_or(t),
        Err(_) => return Err(refuse(p, front, 0, format!("{path} is not UTF-8 text"))),
    };
    match parse(text) {
        Ok(answer) => {
            say(p, front, Step::Answer, State::Done, None, 0, &format!("{path}: {answer}"));
            Ok(answer)
        }
        Err(why) => Err(refuse(p, front, 0, format!("{path}: {why}"))),
    }
}

fn say<P: Platform>(
    p: &mut P,
    front: &mut dyn FnMut(&Progress<'_>),
    step: Step,
    state: State,
    disk: Option<u32>,
    error: u32,
    text: &str,
) {
    let progress = Progress { step, state, disk, error, text };
    p.note(&progress);
    front(&progress);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::install::tests::{Fake, layout_with, release};
    use crate::install::{DEFAULT_RELEASE, ESP_TYPE, GALA_C_TYPE, MIB, STYLE_GPT};
    use std::string::ToString;
    use std::vec;

    fn disk(n: u32, mib: u64, partitions: u32, gala_c: bool) -> Disk {
        Disk {
            n,
            bytes: mib * MIB,
            partitions,
            gala_c,
            model: String::new(),
            layout: None,
            firmware: crate::install::Firmware::Uefi,
        }
    }

    #[test]
    fn an_answer_file_is_read() {
        let text = "# gala\n\ndisk = only-empty\nerase = yes\nreboot = yes\n";
        assert_eq!(
            parse(text),
            Ok(Answer { rule: Rule::OnlyEmpty, mode: Mode::Erase, reboot: true })
        );
        // Values in any case, spaces around `=` or none, CRLF lines, no
        // reboot line (no restart).
        let text = "disk=2\r\nerase = YES\r\n";
        assert_eq!(
            parse(text),
            Ok(Answer { rule: Rule::Number(2), mode: Mode::Erase, reboot: false })
        );
        let text = "disk = first-at-least 64 GiB\nerase = yes\nreboot = no";
        assert_eq!(
            parse(text),
            Ok(Answer { rule: Rule::FirstAtLeast(64), mode: Mode::Erase, reboot: false })
        );
        assert_eq!(
            parse(text).unwrap().to_string(),
            "disk = first-at-least 64 GiB, erase = yes, reboot = no"
        );
    }

    #[test]
    fn a_wrong_answer_file_is_refused_with_its_line() {
        let refused = |text: &str| parse(text).unwrap_err();
        let unconfirmed = "the erasure is not confirmed (`erase = yes`) and no `free-space` is \
                           given: nothing is written";
        assert_eq!(refused("disk = 0\n"), unconfirmed);
        assert_eq!(refused("disk = 0\nerase = no\n"), unconfirmed);
        assert_eq!(refused("erase = yes\n"), "no `disk =` line: which disk is not said");
        assert_eq!(refused("disk = 0\ndisk = 1\nerase = yes"), "line 2: `disk` a second time");
        assert_eq!(
            refused("disc = 0\nerase = yes"),
            "line 1: `disc` is not a key of gala's answer file"
        );
        assert_eq!(refused("disk 0\nerase = yes"), "line 1: not `key = value`: disk 0");
        assert_eq!(
            refused("disk = 0\nerase = yes\nreboot = maybe"),
            "line 3: reboot = maybe: not yes or no"
        );
        for rule in [
            "",
            "-1",
            "16",
            "0x1",
            "1 2",
            "empty",
            "first-at-least 64",
            "first-at-least 0 GiB",
            "first-at-least 64 MiB",
            "first-at-least 64 GiB x",
        ] {
            let err = refused(&std::format!("disk = {rule}\nerase = yes"));
            assert!(err.starts_with("line 1: disk = "), "{rule:?}: {err}");
        }
    }

    #[test]
    fn a_number_picks_that_disk_if_it_is_empty() {
        let disks = [disk(0, 512, 0, false), disk(1, 1024, 2, false), disk(2, 1024, 2, true)];
        assert_eq!(choose(Rule::Number(0), Mode::Erase, &disks), Ok(0));
        assert_eq!(
            choose(Rule::Number(3), Mode::Erase, &disks).unwrap_err(),
            "disk = 3 matches no disk; the disks: disk 0 (512 MiB, empty); disk 1 (1024 MiB, 2 \
             partitions); disk 2 (1024 MiB, gala's C:)"
        );
        assert_eq!(
            choose(Rule::Number(1), Mode::Erase, &disks).unwrap_err(),
            "disk = 1 picks disk 1, which holds data (2 partitions): an answer file installs \
             only onto an empty disk"
        );
        assert_eq!(
            choose(Rule::Number(2), Mode::Erase, &disks).unwrap_err(),
            "disk = 2 picks disk 2, which holds gala's C: (this machine may run from it): not \
             erased"
        );
    }

    #[test]
    fn only_empty_needs_exactly_one_empty_disk() {
        let one = [disk(0, 4096, 1, false), disk(1, 512, 0, false)];
        assert_eq!(choose(Rule::OnlyEmpty, Mode::Erase, &one), Ok(1));
        let two = [disk(0, 512, 0, false), disk(1, 512, 0, false), disk(2, 512, 3, false)];
        assert_eq!(
            choose(Rule::OnlyEmpty, Mode::Erase, &two).unwrap_err(),
            "disk = only-empty matches 2 disks (0, 1): it must pick one; the disks: disk 0 (512 \
             MiB, empty); disk 1 (512 MiB, empty); disk 2 (512 MiB, 3 partitions)"
        );
        let none = [disk(0, 512, 2, true), disk(1, 512, 1, false)];
        assert!(
            choose(Rule::OnlyEmpty, Mode::Erase, &none)
                .unwrap_err()
                .starts_with("disk = only-empty matches no disk; ")
        );
        assert_eq!(
            choose(Rule::OnlyEmpty, Mode::Erase, &[]).unwrap_err(),
            "disk = only-empty matches no disk; this machine has no disk"
        );
    }

    #[test]
    fn first_at_least_takes_the_first_big_enough_and_never_skips_a_full_one() {
        let disks =
            [disk(0, 512, 0, false), disk(1, 64 << 10, 0, false), disk(2, 128 << 10, 0, false)];
        assert_eq!(choose(Rule::FirstAtLeast(64), Mode::Erase, &disks), Ok(1));
        assert_eq!(choose(Rule::FirstAtLeast(100), Mode::Erase, &disks), Ok(2));
        assert!(
            choose(Rule::FirstAtLeast(200), Mode::Erase, &disks)
                .unwrap_err()
                .starts_with("disk = first-at-least 200 GiB matches no disk; ")
        );
        // The first big enough holds data: refused, not the next one taken.
        let disks = [disk(0, 256 << 10, 3, false), disk(1, 256 << 10, 0, false)];
        assert_eq!(
            choose(Rule::FirstAtLeast(64), Mode::Erase, &disks).unwrap_err(),
            "disk = first-at-least 64 GiB picks disk 0, which holds data (3 partitions): an \
             answer file installs only onto an empty disk"
        );
    }

    fn machine(answer: &str) -> Fake {
        let mut f = Fake::default();
        f.disks.insert(0, 512 << 20);
        f.release = Some(release());
        f.files.insert("C:\\gala\\gala-unattend.txt".to_string(), answer.as_bytes().to_vec());
        f
    }

    fn unattended(f: &mut Fake) -> (Result<Unattended, Failure>, Vec<String>) {
        let mut heard = vec![];
        let mut front = |p: &Progress<'_>| heard.push(std::format!("{:?} {:?}", p.step, p.state));
        let r = run(f, "C:\\gala\\gala-unattend.txt", DEFAULT_RELEASE, &mut front);
        (r, heard)
    }

    #[test]
    fn an_unattended_install_runs_every_step_and_restarts() {
        let mut f = machine("disk = only-empty\nerase = yes\nreboot = yes\n");
        let (result, heard) = unattended(&mut f);
        let done = result.unwrap();
        assert_eq!(done.installed.disk, 0);
        assert_eq!(
            heard,
            [
                "Answer Started",
                "Answer Done",
                "Disks Noted",
                "Confirm Noted",
                "Release Started",
                "Release Done",
                "Partition Started",
                "Partition Done",
                "Esp Started",
                "Esp Done",
                "Flush Started",
                "Flush Done",
                "Done Done",
                "Reboot Started",
            ]
        );
        assert_eq!(
            f.notes[1],
            "Answer Done C:\\gala\\gala-unattend.txt: disk = only-empty, erase = yes, reboot = yes"
        );
        assert_eq!(
            f.notes[3],
            "Confirm Noted disk 0 (512 MiB) will be erased, all of it: confirmed by the answer \
             file (disk = only-empty)"
        );
        assert_eq!(f.restarts, 1);
        // Without `reboot = yes` the machine is not restarted.
        let mut f = machine("disk = 0\nerase = yes\n");
        let (result, heard) = unattended(&mut f);
        assert!(result.is_ok());
        assert_eq!(heard.last().unwrap(), "Done Done");
        assert_eq!(f.restarts, 0);
    }

    #[test]
    fn a_refusal_writes_nothing_and_says_why() {
        // The only disk holds gala's C:.
        let mut f = machine("disk = 0\nerase = yes\nreboot = yes\n");
        f.layouts.insert(0, layout_with(STYLE_GPT, &[ESP_TYPE, GALA_C_TYPE]));
        // (The release is not read before the disk is chosen: its absence
        // is not what is said.)
        f.release = None;
        let (result, heard) = unattended(&mut f);
        let failure = result.unwrap_err();
        assert_eq!((failure.step, failure.exit), (Step::Answer, EXIT_FAILED));
        assert_eq!(
            failure.message,
            "refused: disk = 0 picks disk 0, which holds gala's C: (this machine may run from \
             it): not erased"
        );
        assert_eq!(heard.last().unwrap(), "Answer Failed");
        assert_eq!(f.notes.last().unwrap(), &std::format!("Answer Failed {}", failure.message));
        assert!(
            f.layout_set.is_none() && f.written.is_empty() && f.restarts == 0,
            "nothing written"
        );
        assert!(!f.calls.contains(&crate::install::IOCTL_DISK_CREATE_DISK));

        // Two empty disks: ambiguous.
        let mut f = machine("disk = only-empty\nerase = yes\n");
        f.disks.insert(1, 512 << 20);
        let failure = unattended(&mut f).0.unwrap_err();
        assert!(failure.message.starts_with("refused: disk = only-empty matches 2 disks (0, 1)"));
        assert!(f.layout_set.is_none());

        // An answer file that does not confirm the erasure stops first.
        let mut f = machine("disk = 0\n");
        let (result, heard) = unattended(&mut f);
        assert_eq!(result.unwrap_err().step, Step::Answer);
        assert_eq!(heard, ["Answer Started", "Answer Failed"]);

        // No answer file.
        let mut f = machine("");
        f.files.clear();
        let failure = unattended(&mut f).0.unwrap_err();
        assert_eq!(failure.message, "cannot read C:\\gala\\gala-unattend.txt (error 2)");
    }

    #[test]
    fn a_restart_that_fails_is_said() {
        let mut f = machine("disk = 0\nerase = yes\nreboot = yes\n");
        f.restart_error = Some(50);
        let failure = unattended(&mut f).0.unwrap_err();
        assert_eq!((failure.step, failure.error), (Step::Reboot, 50));
        assert_eq!(
            failure.message,
            "the machine cannot restart (error 50): gala is on disk 0; restart it to boot from \
             there"
        );
        // The install itself was done.
        assert!(f.layout_set.is_some());
    }

    #[test]
    fn free_space_is_an_answer_too() {
        let text = "disk = 0\nfree-space = yes\nreboot = yes\n";
        let a = parse(text).unwrap();
        assert_eq!(a, Answer { rule: Rule::Number(0), mode: Mode::FreeSpace(None), reboot: true });
        assert_eq!(a.to_string(), "disk = 0, free-space = yes, reboot = yes");
        let a = parse("disk = first-at-least 1 GiB\nfree-space = at 300 MiB").unwrap();
        assert_eq!(a.mode, Mode::FreeSpace(Some(300 << 20)));
        assert_eq!(
            a.to_string(),
            "disk = first-at-least 1 GiB, free-space = at 300 MiB, reboot = no"
        );
        let refused = |text: &str| parse(text).unwrap_err();
        assert_eq!(
            refused("disk = 0\nerase = yes\nfree-space = yes"),
            "both `erase = yes` and `free-space`: say one (the whole disk, or its free space)"
        );
        assert_eq!(
            refused("disk = 0\nfree-space = no"),
            "line 2: free-space = no: not yes or `at <N> MiB`"
        );
        assert_eq!(
            refused("disk = 0\nfree-space = at 300"),
            "line 2: free-space = at 300: not yes or `at <N> MiB`"
        );
        assert_eq!(
            refused("disk = only-empty\nfree-space = yes"),
            "`free-space` with `disk = only-empty`: an empty disk has no partitions to keep (say \
             `erase = yes`)"
        );
        // A disk with partitions is what it takes; gala's C: never.
        let disks = [disk(0, 1024, 2, false), disk(1, 1024, 2, true)];
        assert_eq!(choose(Rule::Number(0), Mode::FreeSpace(None), &disks), Ok(0));
        assert_eq!(
            choose(Rule::Number(1), Mode::FreeSpace(None), &disks).unwrap_err(),
            "disk = 1 picks disk 1, which holds gala's C: (this machine may run from it): \
             nothing written"
        );
    }

    #[test]
    fn an_unattended_install_into_free_space_keeps_the_partitions() {
        let mut f = machine("disk = 0\nfree-space = yes\nreboot = yes\n");
        let data = [0xa2u8; 16];
        f.layouts.insert(0, crate::layout::tests::gpt(512, &[(data, 1, 32)]));
        let (result, heard) = unattended(&mut f);
        let done = result.unwrap();
        assert_eq!((done.installed.esp, done.installed.c, done.installed.boots), (2, 3, true));
        assert_eq!(heard.last().unwrap(), "Reboot Started");
        assert_eq!(
            f.notes[3],
            "Confirm Noted disk 0 (512 MiB): gala's EFI system partition (256 MiB) and C: (222 \
             MiB) into the free space at 33 MiB; the 1 partition there is kept: confirmed by the \
             answer file (disk = 0, free-space = yes)"
        );
        assert_eq!(f.restarts, 1);
        // An MBR disk: the install refuses, nothing written, no restart.
        let mut f = machine("disk = 0\nfree-space = yes\nreboot = yes\n");
        let mut mbr = crate::layout::tests::gpt(512, &[(data, 1, 32)]);
        mbr[0..4].copy_from_slice(&0u32.to_le_bytes());
        f.layouts.insert(0, mbr);
        let failure = unattended(&mut f).0.unwrap_err();
        assert_eq!(failure.step, Step::Partition);
        assert!(failure.message.starts_with("disk 0 has an MBR partition table"));
        assert!(f.layout_set.is_none() && f.written.is_empty() && f.restarts == 0);
    }
}
