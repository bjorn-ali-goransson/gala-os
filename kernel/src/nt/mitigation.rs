//! Process mitigation policies: what a program gives up for good, by
//! itself (SetProcessMitigationPolicy) or by how it is started
//! (CreateProcess's PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY and
//! _CHILD_PROCESS_POLICY). The rules are Windows 11's as measured
//! (`user/mitigation_test`).
//!
//! A policy is a word of flags, by its PROCESS_MITIGATION_POLICY number. A
//! flag that restricts stays once it is on, one that loosens a restriction
//! cannot be added to it later (`change`), and an audit flag goes when the
//! restriction itself comes. A child starts with some of what its creator
//! gave up, whatever the creator asks for, and with what it is given
//! (`for_child`).
//!
//! gala holds a program to: no new code (`may_make_code`), no file system
//! controls, no images from another machine or with a low label, no
//! programs of its own. It is the caller's policy that counts, in another
//! process too. ntdll looks in System32 first when a program was started
//! so. gala has nothing of what an extension point is, and no fonts from
//! outside. The rest is kept and shown, and a row in the ledger says that
//! a program counts on it (`NOT_HELD`).

use core::fmt;
use core::sync::atomic::{AtomicU32, Ordering};

use super::object::ObjectBody;
use super::process::Process;
use super::status::NtStatus;
use crate::fs::ramfs::NodeId;

/// PROCESS_MITIGATION_POLICY.
pub const ASLR: usize = 1;
pub const DYNAMIC_CODE: usize = 2;
pub const STRICT_HANDLES: usize = 3;
pub const SYSTEM_CALLS: usize = 4;
pub const EXTENSION_POINTS: usize = 6;
pub const CONTROL_FLOW: usize = 7;
pub const SIGNATURE: usize = 8;
pub const FONTS: usize = 9;
pub const IMAGE_LOAD: usize = 10;
pub const CHILD_PROCESS: usize = 13;
pub const SIDE_CHANNEL: usize = 14;
pub const SHADOW_STACK: usize = 15;
pub const REDIRECTION: usize = 16;
/// The policies with a word here: all below but the two of `no_word`.
pub const COUNT: usize = 17;

/// DYNAMIC_CODE: no new code; but in a thread that opts out of it.
pub const NO_NEW_CODE: u32 = 1;
const THREADS_MAY_OPT_OUT: u32 = 2;
/// SYSTEM_CALLS: no file system controls.
pub const NO_FILE_CONTROLS: u32 = 4;
/// IMAGE_LOAD: no images from another machine, none with a low label.
pub const NO_REMOTE_IMAGES: u32 = 1;
pub const NO_LOW_IMAGES: u32 = 2;
/// CHILD_PROCESS: it starts no programs.
pub const NO_CHILDREN: u32 = 1;

/// Each policy's flags, by its number.
pub type Words = [u32; COUNT];
pub const NONE: Words = [0; COUNT];

/// DEP (ProcessExecuteFlags says it) and the options' mask have no word.
const fn no_word(policy: usize) -> bool {
    matches!(policy, 0 | 5) || policy >= COUNT
}

fn name(policy: usize) -> &'static str {
    match policy {
        ASLR => "address randomisation",
        DYNAMIC_CODE => "new code",
        STRICT_HANDLES => "invalid handles",
        SYSTEM_CALLS => "system calls",
        EXTENSION_POINTS => "extension points",
        CONTROL_FLOW => "control flow",
        SIGNATURE => "image signatures",
        FONTS => "fonts",
        IMAGE_LOAD => "image loads",
        CHILD_PROCESS => "child processes",
        SIDE_CHANNEL => "side channels",
        SHADOW_STACK => "shadow stacks",
        REDIRECTION => "redirections",
        _ => "?",
    }
}

/// The flags gala keeps but does not hold a program to.
const NOT_HELD: [(usize, u32, &str); 13] = [
    (ASLR, 0b1010, "images moved about: not done"),
    (STRICT_HANDLES, 0b11, "an exception for an invalid handle: not raised"),
    (SYSTEM_CALLS, 0b1, "no window and drawing calls: not held to"),
    (CONTROL_FLOW, 0b111, "control flow guard: not done"),
    (SIGNATURE, 0b11, "only signed images: not held to"),
    (SIDE_CHANNEL, 0b1_1101, "processor side channels closed: not done"),
    (REDIRECTION, 0b1, "others' links not followed: not held to"),
    (DYNAMIC_CODE, 0b1000, "audited only: no audit is written"),
    (SYSTEM_CALLS, 0b1010, "audited only: no audit is written"),
    (SIGNATURE, 0b1_1000, "audited only: no audit is written"),
    (IMAGE_LOAD, 0b1_1000, "audited only: no audit is written"),
    (CHILD_PROCESS, 0b10, "audited only: no audit is written"),
    (REDIRECTION, 0b10, "audited only: no audit is written"),
];

/// The flags of a policy after `asked` is set over `old`, both made of
/// `sticky` flags and of (on, audit) `pairs`.
fn levels(old: u32, asked: u32, sticky: u32, pairs: &[(u32, u32)]) -> Result<u32, NtStatus> {
    let known = pairs.iter().fold(sticky, |all, (on, audit)| all | on | audit);
    if asked & !known != 0 {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    if old & sticky & !asked != 0 {
        return Err(NtStatus::ACCESS_DENIED);
    }
    let mut new = asked;
    for (on, audit) in pairs {
        if new & on != 0 {
            new &= !audit;
        } else if old & on != 0 || old & audit & !new != 0 {
            return Err(NtStatus::ACCESS_DENIED);
        }
    }
    Ok(new)
}

/// The same for a restriction (flag 1) with an `audit` flag and flags that
/// `loosen` it, which come with it and are never added to it.
fn restriction(old: u32, asked: u32, audit: u32, loosen: u32) -> Result<u32, NtStatus> {
    if asked & !(1 | audit | loosen) != 0 || asked & loosen != 0 && asked & 1 == 0 {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    if old & 1 != 0 && asked & loosen & !old != 0 {
        return Err(NtStatus::ACCESS_DENIED);
    }
    levels(old & !loosen, asked & !loosen, 0, &[(1, audit)]).map(|new| new | asked & loosen)
}

/// Which images must be signed: by Microsoft (1), by the store (2), each
/// also as an audit (8, 16); 4 comes with any of them.
fn signature(old: u32, asked: u32) -> Result<u32, NtStatus> {
    let kind = |flags: u32| if flags & 0b11 != 0 { flags & 0b11 } else { flags & 0b1_1000 };
    let (new, held) = (kind(asked), kind(old));
    if asked & !0b1_1111 != 0 || matches!(new, 0b11 | 0b1_1000) {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    let allowed = match new {
        0b01 => true,
        // The store's only stays: it is given at the start.
        0b10 | 0 => held == new,
        _ => held & 0b11 == 0,
    };
    match (allowed, new) {
        (false, _) => Err(NtStatus::ACCESS_DENIED),
        (true, 0) => Ok(old | asked),
        (true, _) => Ok(new | 0b100),
    }
}

/// What `policy`'s flags become when a program sets them to `asked`:
/// STATUS_INVALID_PARAMETER for flags there are not (or not together),
/// STATUS_ACCESS_DENIED for less than is on.
fn change(policy: usize, old: u32, asked: u32) -> Result<u32, NtStatus> {
    match policy {
        // Whether addresses are random is no program's to say; how
        // images are treated is (8 only with 2).
        ASLR if asked & !0b1111 != 0 || asked & 0b1010 == 0b1000 => {
            Err(NtStatus::INVALID_PARAMETER)
        }
        ASLR => levels(old, asked & 0b1010, 0b1010, &[]),
        DYNAMIC_CODE => restriction(old, asked, 0b1000, 0b110),
        STRICT_HANDLES if asked != 0 && asked != 0b11 => Err(NtStatus::INVALID_PARAMETER),
        STRICT_HANDLES => levels(old, asked, 0b11, &[]),
        SYSTEM_CALLS => levels(old, asked, 0, &[(0b1, 0b10), (0b100, 0b1000)]),
        EXTENSION_POINTS => levels(old, asked, 0b1, &[]),
        // Given at the start or never; then it can be made strict.
        CONTROL_FLOW if asked & !0b1_1111 != 0 => Err(NtStatus::INVALID_PARAMETER),
        CONTROL_FLOW if asked & 0b1_1000 != 0 => Err(NtStatus::NOT_SUPPORTED),
        CONTROL_FLOW if old & 1 == 0 || asked & 0b100 == 0 => Err(NtStatus::ACCESS_DENIED),
        CONTROL_FLOW => Ok(old | 0b100),
        SIGNATURE => signature(old, asked),
        FONTS | REDIRECTION => levels(old, asked, 0, &[(0b1, 0b10)]),
        IMAGE_LOAD => levels(old, asked, 0b100, &[(0b1, 0b1000), (0b10, 0b1_0000)]),
        CHILD_PROCESS => restriction(old, asked, 0b10, 0b100),
        SIDE_CHANNEL => levels(old, asked, 0b1_1111, &[]),
        // The processor's, where it has them: gala uses none.
        SHADOW_STACK if asked != 0 => Err(NtStatus::ACCESS_DENIED),
        SHADOW_STACK => Ok(old),
        _ => Err(NtStatus::INVALID_PARAMETER),
    }
}

/// A start-up option (PROCESS_CREATION_MITIGATION_POLICY_*): two bits at
/// `shift` of the 128, 1 always on, 2 always off, and 3 what the option
/// says, where it says something (`third`). `on` and `more` are the policy's
/// flags 1 and 3 turn on.
struct Choice {
    shift: u32,
    third: bool,
    policy: usize,
    on: u32,
    more: u32,
}

const fn choice(shift: u32, third: bool, policy: usize, on: u32, more: u32) -> Choice {
    Choice { shift, third, policy, on, more }
}

/// The options but the first word's low byte (DEP, its thunks and SEH
/// overwrite protection, a flag each: always on in gala).
const CHOICES: [Choice; 28] = [
    choice(8, true, ASLR, 0b10, 0b1010),
    // Heaps that end the program when they are corrupt; addresses from
    // below and all their bits random.
    choice(12, false, 0, 0, 0),
    choice(16, false, 0, 0, 0),
    choice(20, false, 0, 0, 0),
    choice(24, false, STRICT_HANDLES, 0b11, 0),
    choice(28, false, SYSTEM_CALLS, 0b1, 0),
    choice(32, false, EXTENSION_POINTS, 0b1, 0),
    choice(36, true, DYNAMIC_CODE, 0b1, 0b11),
    choice(40, true, CONTROL_FLOW, 0b1, 0b11),
    choice(44, true, SIGNATURE, 0b101, 0b110),
    choice(48, true, FONTS, 0b1, 0b10),
    choice(52, false, IMAGE_LOAD, 0b1, 0),
    choice(56, false, IMAGE_LOAD, 0b10, 0),
    choice(60, false, IMAGE_LOAD, 0b100, 0),
    // Loader integrity, strict control flow guard, tampered modules.
    choice(64 + 4, true, 0, 0, 0),
    choice(64 + 8, false, 0, 0, 0),
    choice(64 + 12, true, 0, 0, 0),
    choice(64 + 16, false, SIDE_CHANNEL, 0b1, 0),
    choice(64 + 20, false, DYNAMIC_CODE, 0b100, 0),
    choice(64 + 24, false, SIDE_CHANNEL, 0b1000, 0),
    // Shadow stacks and what goes with them, extended flow guard, signed
    // pointers: the processor's, and gala uses none.
    choice(64 + 28, true, 0, 0, 0),
    choice(64 + 32, true, 0, 0, 0),
    choice(64 + 36, true, 0, 0, 0),
    choice(64 + 40, true, 0, 0, 0),
    choice(64 + 44, false, 0, 0, 0),
    choice(64 + 48, false, 0, 0, 0),
    choice(64 + 52, false, SIDE_CHANNEL, 0b1_0000, 0),
    choice(64 + 56, false, SYSTEM_CALLS, 0b100, 0),
];

/// What a process gives up when it starts with `options` (the mitigation
/// policy attribute's two words) and `children` (the child process
/// policy's), over what it has from its creator (`inherited`), which no
/// option takes away.
fn given(inherited: Words, options: [u64; 2], children: u32) -> Result<Words, NtStatus> {
    let options = u128::from(options[0]) | u128::from(options[1]) << 64;
    let mut words = inherited;
    let mut known = 0b111;
    for c in &CHOICES {
        known |= 0b11 << c.shift;
        let flags = match options >> c.shift & 0b11 {
            1 => c.on,
            3 if c.third => c.more,
            3 => return Err(NtStatus::INVALID_PARAMETER),
            _ => 0,
        };
        words[c.policy] |= flags;
    }
    if options & !known != 0 {
        return Err(NtStatus::INVALID_PARAMETER);
    }
    if children & NO_CHILDREN != 0 {
        words[CHILD_PROCESS] |= children & 0b101;
    }
    Ok(words)
}

/// What a program's children start with of `words`: window calls and file
/// system controls, which images, whose links.
fn inherited(words: &Words) -> Words {
    let mut out = NONE;
    out[SYSTEM_CALLS] = words[SYSTEM_CALLS] & 0b101;
    out[IMAGE_LOAD] = words[IMAGE_LOAD] & 0b111;
    out[REDIRECTION] = words[REDIRECTION] & 0b11;
    out
}

/// A process's policies.
pub struct Policies {
    words: [AtomicU32; COUNT],
    /// What was refused because of them (the log tells of some).
    refused: AtomicU32,
}

impl Policies {
    pub fn new(words: Words) -> Policies {
        Policies { words: words.map(AtomicU32::new), refused: AtomicU32::new(0) }
    }

    pub fn words(&self) -> Words {
        core::array::from_fn(|i| self.words[i].load(Ordering::Relaxed))
    }

    /// Whether any is on.
    pub fn any(&self) -> bool {
        self.words() != NONE
    }

    /// Those a kernel handover carried.
    pub fn adopt(&self, words: &Words) {
        for (word, flags) in self.words.iter().zip(words) {
            word.store(*flags, Ordering::Relaxed);
        }
    }

    /// `policy`'s flags; STATUS_NOT_SUPPORTED for one without any here.
    pub fn get(&self, policy: usize) -> Result<u32, NtStatus> {
        match self.words.get(policy) {
            Some(word) if !no_word(policy) => Ok(word.load(Ordering::Relaxed)),
            _ => Err(NtStatus::NOT_SUPPORTED),
        }
    }

    /// Whether one of `flags` of `policy` is on.
    pub fn holds(&self, policy: usize, flags: u32) -> bool {
        self.words[policy].load(Ordering::Relaxed) & flags != 0
    }

    /// `process` (whose these are) sets `policy` to `asked`.
    pub fn set(&self, process: &Process, policy: usize, asked: u32) -> Result<(), NtStatus> {
        let mut old = self.get(policy)?;
        let new = loop {
            let new = change(policy, old, asked)?;
            let word = &self.words[policy];
            match word.compare_exchange(old, new, Ordering::AcqRel, Ordering::Relaxed) {
                Ok(_) => break new,
                Err(now) => old = now,
            }
        };
        if new != old {
            took(process, policy, new, new & !old, "itself");
        }
        Ok(())
    }

    /// Whether a thread of the process may make code, one that opted out
    /// of the ban or did not.
    fn code(&self, opted_out: bool) -> bool {
        !self.holds(DYNAMIC_CODE, NO_NEW_CODE) || opted_out && self.threads_may_opt_out()
    }

    /// Whether a thread may opt out of the ban on new code.
    pub fn threads_may_opt_out(&self) -> bool {
        let flags = self.words[DYNAMIC_CODE].load(Ordering::Relaxed);
        flags & (NO_NEW_CODE | THREADS_MAY_OPT_OUT) == NO_NEW_CODE | THREADS_MAY_OPT_OUT
    }
}

/// Whether the calling thread, of `process`, may make code: memory that
/// can run and could not before.
pub fn may_make_code(process: &Process) -> bool {
    if process.mitigation.code(false) {
        return true;
    }
    let me = super::thread::current();
    let opted_out =
        me.is_some_and(|me| matches!(&me.body, ObjectBody::Thread(t) if t.makes_code()));
    process.mitigation.code(opted_out)
}

/// The image load flags that bar the image in file `node`: it is another
/// machine's (a WSL distribution's, a network share for Windows), or its
/// label is so low that a program at low integrity may have written it.
pub fn bars_image(node: NodeId) -> Result<u32, NtStatus> {
    let remote = if super::wslfs::holds(node) { NO_REMOTE_IMAGES } else { 0 };
    let low = super::syscalls::file_level(node)? < super::token::MEDIUM_LEVEL;
    Ok(remote | if low { NO_LOW_IMAGES } else { 0 })
}

/// The policies `creator`'s child starts with (`given`).
pub fn for_child(creator: &Policies, options: [u64; 2], children: u32) -> Result<Words, NtStatus> {
    given(inherited(&creator.words()), options, children)
}

/// Tells of the policies `process` starts with.
pub fn started(process: &Process) {
    let words = process.mitigation.words();
    if words == NONE {
        return;
    }
    crate::info!(
        "mitigation: pid {} ({}) starts with {}",
        process.id,
        process.name,
        Described(&process.mitigation)
    );
    for (policy, &flags) in words.iter().enumerate().filter(|(_, flags)| **flags != 0) {
        took(process, policy, flags, flags, "start");
    }
}

/// `policy` of `process` is `flags` now, `new` of them since just now.
fn took(process: &Process, policy: usize, flags: u32, new: u32, how: &str) {
    crate::events::emit(
        crate::events::Category::Process,
        "mitigation",
        format_args!(
            r#""pid":{},"policy":{policy},"name":"{}","flags":{flags},"by":"{how}""#,
            process.id,
            name(policy)
        ),
    );
    for (_, held_not, what) in NOT_HELD.iter().filter(|(p, ..)| *p == policy) {
        if new & held_not != 0 {
            super::ledger::record("mitigation policy", what, u64::from(new & held_not));
        }
    }
}

/// Says that `policy` keeps `process` from `what`: the event stream each
/// time, the log the first eight times and then ever more rarely.
pub fn refused(process: &Process, policy: usize, what: fmt::Arguments<'_>) {
    let n = process.mitigation.refused.fetch_add(1, Ordering::Relaxed) + 1;
    let tid = super::thread::current_id().unwrap_or(0);
    crate::events::emit(
        crate::events::Category::Process,
        "mitigation",
        format_args!(
            r#""pid":{},"tid":{tid},"policy":{policy},"name":"{}","refused":"{what}""#,
            process.id,
            name(policy)
        ),
    );
    if n <= 8 || n.is_power_of_two() {
        crate::info!(
            "mitigation: pid {} ({}) tid {tid}: its policy about {} keeps it from {what} \
             (refusal {n})",
            process.id,
            process.name,
            name(policy)
        );
    }
}

/// The policies that are on, for the log.
pub struct Described<'a>(pub &'a Policies);

impl fmt::Display for Described<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut first = true;
        for (policy, flags) in self.0.words().into_iter().enumerate().filter(|(_, v)| *v != 0) {
            let comma = if core::mem::take(&mut first) { "" } else { ", " };
            write!(f, "{comma}{} {flags:#x}", name(policy))?;
        }
        match self.0.refused.load(Ordering::Relaxed) {
            0 => Ok(()),
            n => write!(f, "; {n} refusals"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DENIED: NtStatus = NtStatus::ACCESS_DENIED;
    const INVALID: NtStatus = NtStatus::INVALID_PARAMETER;

    /// `policy` from each of `values` to each of them: the value after,
    /// with DENIED where Windows denies it (measured on Windows 11).
    fn moves(policy: usize, values: &[u32], after: &[&[Option<u32>]]) {
        for (from, row) in values.iter().zip(after) {
            let old = change(policy, 0, *from).unwrap();
            for (to, want) in values.iter().zip(*row) {
                let want = want.ok_or(DENIED);
                assert_eq!(change(policy, old, *to), want, "policy {policy}: {from:#x} to {to:#x}");
            }
        }
    }

    const NO: Option<u32> = None;
    const fn y(flags: u32) -> Option<u32> {
        Some(flags)
    }

    #[test]
    fn what_is_on_stays_on() {
        moves(
            DYNAMIC_CODE,
            &[0, 1, 3, 5, 7, 8, 9],
            &[
                &[y(0), y(1), y(3), y(5), y(7), y(8), y(1)],
                &[NO, y(1), NO, NO, NO, NO, y(1)],
                &[NO, y(1), y(3), NO, NO, NO, y(1)],
                &[NO, y(1), NO, y(5), NO, NO, y(1)],
                &[NO, y(1), y(3), y(5), y(7), NO, y(1)],
                &[NO, y(1), y(3), y(5), y(7), y(8), y(1)],
                &[NO, y(1), NO, NO, NO, NO, y(1)],
            ],
        );
        moves(STRICT_HANDLES, &[0, 3], &[&[y(0), y(3)], &[NO, y(3)]]);
        moves(
            SYSTEM_CALLS,
            &[0, 1, 2, 3, 4, 5, 8, 15],
            &[
                &[y(0), y(1), y(2), y(1), y(4), y(5), y(8), y(5)],
                &[NO, y(1), NO, y(1), NO, y(5), NO, y(5)],
                &[NO, y(1), y(2), y(1), NO, y(5), NO, y(5)],
                &[NO, y(1), NO, y(1), NO, y(5), NO, y(5)],
                &[NO, NO, NO, NO, y(4), y(5), NO, y(5)],
                &[NO, NO, NO, NO, NO, y(5), NO, y(5)],
                &[NO, NO, NO, NO, y(4), y(5), y(8), y(5)],
                &[NO, NO, NO, NO, NO, y(5), NO, y(5)],
            ],
        );
        moves(
            SIGNATURE,
            &[0, 1, 4, 5, 8, 16],
            &[
                &[y(0), y(5), y(4), y(5), y(12), y(20)],
                &[NO, y(5), NO, y(5), NO, NO],
                &[y(4), y(5), y(4), y(5), y(12), y(20)],
                &[NO, y(5), NO, y(5), NO, NO],
                &[NO, y(5), NO, y(5), y(12), y(20)],
                &[NO, y(5), NO, y(5), y(12), y(20)],
            ],
        );
        for policy in [FONTS, REDIRECTION] {
            moves(
                policy,
                &[0, 1, 2, 3],
                &[
                    &[y(0), y(1), y(2), y(1)],
                    &[NO, y(1), NO, y(1)],
                    &[NO, y(1), y(2), y(1)],
                    &[NO, y(1), NO, y(1)],
                ],
            );
        }
        moves(
            IMAGE_LOAD,
            &[0, 1, 2, 3, 4, 7, 8, 9, 16],
            &[
                &[y(0), y(1), y(2), y(3), y(4), y(7), y(8), y(1), y(16)],
                &[NO, y(1), NO, y(3), NO, y(7), NO, y(1), NO],
                &[NO, NO, y(2), y(3), NO, y(7), NO, NO, NO],
                &[NO, NO, NO, y(3), NO, y(7), NO, NO, NO],
                &[NO, NO, NO, NO, y(4), y(7), NO, NO, NO],
                &[NO, NO, NO, NO, NO, y(7), NO, NO, NO],
                &[NO, y(1), NO, y(3), NO, y(7), y(8), y(1), NO],
                &[NO, y(1), NO, y(3), NO, y(7), NO, y(1), NO],
                &[NO, NO, y(2), y(3), NO, y(7), NO, NO, y(16)],
            ],
        );
        moves(
            CHILD_PROCESS,
            &[0, 1, 2, 3, 5, 7],
            &[
                &[y(0), y(1), y(2), y(1), y(5), y(5)],
                &[NO, y(1), NO, y(1), NO, NO],
                &[NO, y(1), y(2), y(1), y(5), y(5)],
                &[NO, y(1), NO, y(1), NO, NO],
                &[NO, y(1), NO, y(1), y(5), y(5)],
                &[NO, y(1), NO, y(1), y(5), y(5)],
            ],
        );
        moves(
            SIDE_CHANNEL,
            &[0, 1, 2, 3, 16, 31],
            &[
                &[y(0), y(1), y(2), y(3), y(16), y(31)],
                &[NO, y(1), NO, y(3), NO, y(31)],
                &[NO, NO, y(2), y(3), NO, y(31)],
                &[NO, NO, NO, y(3), NO, y(31)],
                &[NO, NO, NO, NO, y(16), y(31)],
                &[NO, NO, NO, NO, NO, y(31)],
            ],
        );
    }

    #[test]
    fn what_was_given_at_the_start_changes_too() {
        let after = |policy, old, values: &[u32]| -> Vec<_> {
            values.iter().map(|&v| change(policy, old, v)).collect()
        };
        assert_eq!(
            after(DYNAMIC_CODE, 4, &[0, 1, 2, 3, 4, 5, 6, 7, 8]),
            [Ok(0), Ok(1), Err(INVALID), Ok(3), Err(INVALID), Ok(5), Err(INVALID), Ok(7), Ok(8)]
        );
        assert_eq!(
            after(SIGNATURE, 6, &[0, 1, 2, 3, 4, 5, 6, 7, 8]),
            [
                Err(DENIED),
                Ok(5),
                Ok(6),
                Err(INVALID),
                Err(DENIED),
                Ok(5),
                Ok(6),
                Err(INVALID),
                Err(DENIED)
            ]
        );
        assert_eq!(after(SIGNATURE, 5, &[2, 6]), [Err(DENIED); 2]);
        assert_eq!(after(CONTROL_FLOW, 1, &[0, 1, 2, 3]), [Err(DENIED); 4]);
        assert_eq!(after(CONTROL_FLOW, 1, &[4, 5, 6, 7]), [Ok(5); 4]);
        assert_eq!(after(CONTROL_FLOW, 0, &[0, 1, 4]), [Err(DENIED); 3]);
        assert_eq!(after(CONTROL_FLOW, 1, &[8, 0x1f]), [Err(NtStatus::NOT_SUPPORTED); 2]);
    }

    #[test]
    fn flags_there_are_not() {
        for (policy, flags) in [
            (ASLR, &[8, 0x10][..]),
            (DYNAMIC_CODE, &[2, 4, 6, 10, 12, 14, 16]),
            (STRICT_HANDLES, &[1, 2, 4, 7]),
            (SYSTEM_CALLS, &[16]),
            (EXTENSION_POINTS, &[2]),
            (CONTROL_FLOW, &[32]),
            (SIGNATURE, &[3, 7, 0xb, 0xf, 0x13, 0x18, 0x1b, 0x1c, 0x1f, 0x20]),
            (FONTS, &[4]),
            (IMAGE_LOAD, &[32]),
            (11, &[1]),
            (12, &[1]),
            (CHILD_PROCESS, &[4, 6, 8, 9]),
            (SIDE_CHANNEL, &[32]),
            (REDIRECTION, &[4]),
        ] {
            for &f in flags {
                assert_eq!(change(policy, 0, f), Err(INVALID), "policy {policy}: {f:#x}");
            }
        }
    }

    #[test]
    fn options_at_the_start() {
        let none = NONE;
        let with = |policy: usize, flags: u32| {
            let mut w = none;
            w[policy] = flags;
            Ok(w)
        };
        assert_eq!(given(none, [0b111, 0], 0), Ok(none));
        assert_eq!(given(none, [3 << 8, 0], 0), with(ASLR, 10));
        assert_eq!(given(none, [1 << 28, 0], 0), with(SYSTEM_CALLS, 1));
        assert_eq!(given(none, [0, 1 << 56], 0), with(SYSTEM_CALLS, 4));
        assert_eq!(given(none, [3 << 36, 0], 0), with(DYNAMIC_CODE, 3));
        assert_eq!(given(none, [3 << 44, 0], 0), with(SIGNATURE, 6));
        assert_eq!(given(none, [0, 0], 7), with(CHILD_PROCESS, 5));
        assert_eq!(given(none, [0, 0], 6), Ok(none));
        // Every field takes 0 and 2; every option's fourth bit, and its
        // third, are none.
        for c in &CHOICES {
            let word = |v: u64| {
                let mut w = [0; 2];
                w[c.shift as usize / 64] = v << (c.shift % 64);
                w
            };
            assert_eq!(given(none, word(2), 0), Ok(none), "off at {}", c.shift);
            assert_eq!(given(none, word(3), 0).is_ok(), c.third, "3 at {}", c.shift);
            for v in 4..16 {
                assert_eq!(given(none, word(v), 0), Err(INVALID), "{v} at {}", c.shift);
            }
        }
        for bit in [3, 7] {
            assert_eq!(given(none, [1 << bit, 0], 0), Err(INVALID));
        }
        for bit in [0, 3, 60, 63] {
            assert_eq!(given(none, [0, 1 << bit], 0), Err(INVALID));
        }
    }

    #[test]
    fn what_children_inherit() {
        let all = Policies::new([0x1f; COUNT]);
        let mut want = NONE;
        want[SYSTEM_CALLS] = 5;
        want[IMAGE_LOAD] = 7;
        want[REDIRECTION] = 3;
        assert_eq!(for_child(&all, [0, 0], 0), Ok(want));
        // "Always off" takes nothing of it away.
        assert_eq!(for_child(&all, [2 << 28 | 2 << 52, 2 << 56], 0), Ok(want));
    }

    #[test]
    fn threads_that_opt_out() {
        let of = |flags| {
            let mut w = NONE;
            w[DYNAMIC_CODE] = flags;
            let p = Policies::new(w);
            (p.code(false), p.code(true), p.threads_may_opt_out())
        };
        assert_eq!(of(0), (true, true, false));
        assert_eq!(of(1), (false, false, false));
        assert_eq!(of(3), (false, true, true));
        assert_eq!(of(8), (true, true, false));
    }
}
