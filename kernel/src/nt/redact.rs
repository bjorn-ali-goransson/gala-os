//! Redaction for gap reports (ROADMAP GR, ARCHITECTURE "Gap reports"):
//! a report is written to be sent, so nothing in it may say which
//! machine it came from or whose it was.
//!
//! The datum is never a row of its own: it sits inside a string that is
//! useful -- the path a program opened, the window station a service
//! asked for, the font a text run wanted -- so redaction is a
//! transformation of the text and not a filter over whole rows. Two
//! engines do it, and every report runs both:
//!
//! - **By value** ([`Machine`]): what this machine knows about itself
//!   and what no shape can recognize -- an account's name, a machine or
//!   volume GUID, an adapter's or a network's name. A GUID goes only
//!   this way: a CLSID has the same shape and is among the most useful
//!   things a row can carry.
//! - **By shape** ([`Redactor::text`]): what identifies itself wherever
//!   it appears -- a path under a profile directory, a SID's machine
//!   part, an address, a pid, a handle, a locale. These need nothing of
//!   the machine, so they hold on a machine whose own values this kernel
//!   cannot yet read.
//!
//! What each kind becomes is in [`Kind`], one line each; why it is in
//! the list at all is in ARCHITECTURE "What a gap report must not
//! carry". A kind that is only a number to a reader (a pid, a thread, a
//! handle, an address) becomes a number of the report's own, counted
//! from one in the order the report first met it, so two rows about one
//! process still read as one process while nothing points back at the
//! machine.
//!
//! **Over-redaction costs a row some of its use; under-redaction is a
//! defect.** So a rule that cannot tell a machine-local datum from an
//! innocent string of the same shape takes both -- a version number
//! shaped like an address, a function named like the owner -- and every
//! report says how many of each kind it took out (`"redacted"`), so a
//! reader of a thin report knows why it is thin.

use alloc::vec::Vec;

use crate::mm::heap::{AllocError, TryVec};

/// What a report must not carry. One line each for what the kind is and
/// what it becomes; why it is in the list is in ARCHITECTURE.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// An account's name, and the component of a profile path that is
    /// one: `C:/Users/<user>`.
    User,
    /// This machine's own id: the machine GUID, the computer's name,
    /// and the three sub-authorities of a local SID.
    Machine,
    /// A volume's GUID or label.
    Volume,
    /// A network adapter's name, as the machine or its host gave it.
    Adapter,
    /// A MAC address.
    Mac,
    /// An IP address.
    Ip,
    /// A network's name (an SSID, a domain, a workgroup).
    Network,
    /// A font file or family name: the set of fonts a machine has is a
    /// fingerprint of it.
    Font,
    /// A handle value.
    Handle,
    /// A process id.
    Pid,
    /// A thread id.
    Thread,
    /// A session id.
    Session,
    /// A window station's name.
    Station,
    /// A desktop's name.
    Desktop,
    /// A credential's name (the target a credential is kept under).
    Credential,
    /// The screen's size.
    Screen,
    /// A locale name or id.
    Locale,
    /// A code page.
    CodePage,
    /// An address in a program's own memory.
    Address,
}

impl Kind {
    /// How many kinds there are.
    pub const COUNT: usize = 19;

    /// Every kind, in the order a report lists them.
    pub const ALL: [Kind; Kind::COUNT] = [
        Kind::User,
        Kind::Machine,
        Kind::Volume,
        Kind::Adapter,
        Kind::Mac,
        Kind::Ip,
        Kind::Network,
        Kind::Font,
        Kind::Handle,
        Kind::Pid,
        Kind::Thread,
        Kind::Session,
        Kind::Station,
        Kind::Desktop,
        Kind::Credential,
        Kind::Screen,
        Kind::Locale,
        Kind::CodePage,
        Kind::Address,
    ];

    /// The kind's name in a report's `"redacted"` list.
    pub fn name(self) -> &'static str {
        match self {
            Kind::User => "user name",
            Kind::Machine => "machine id",
            Kind::Volume => "volume",
            Kind::Adapter => "adapter name",
            Kind::Mac => "mac address",
            Kind::Ip => "ip address",
            Kind::Network => "network name",
            Kind::Font => "font",
            Kind::Handle => "handle",
            Kind::Pid => "pid",
            Kind::Thread => "thread id",
            Kind::Session => "session id",
            Kind::Station => "window station",
            Kind::Desktop => "desktop",
            Kind::Credential => "credential name",
            Kind::Screen => "screen metrics",
            Kind::Locale => "locale",
            Kind::CodePage => "code page",
            Kind::Address => "address",
        }
    }

    /// What the kind leaves in the datum's place. A numbered kind
    /// ([`Kind::number_slot`]) gets the report's own number and a `>`
    /// after this.
    pub fn placeholder(self) -> &'static str {
        match self {
            Kind::User => "<user>",
            Kind::Machine => "<machine>",
            Kind::Volume => "<volume>",
            Kind::Adapter => "<adapter>",
            Kind::Mac => "<mac>",
            Kind::Ip => "<ip>",
            Kind::Network => "<network>",
            Kind::Font => "<font>",
            Kind::Handle => "<handle ",
            Kind::Pid => "<pid ",
            Kind::Thread => "<thread ",
            Kind::Session => "<session ",
            Kind::Station => "<window station>",
            Kind::Desktop => "<desktop>",
            Kind::Credential => "<credential>",
            Kind::Screen => "<screen>",
            Kind::Locale => "<locale>",
            Kind::CodePage => "<code page>",
            Kind::Address => "<address ",
        }
    }

    /// Which table of the report's own numbers the kind uses, for the
    /// kinds whose value says nothing to a reader and whose only use is
    /// telling two rows apart.
    fn number_slot(self) -> Option<usize> {
        Some(match self {
            Kind::Handle => 0,
            Kind::Pid => 1,
            Kind::Thread => 2,
            Kind::Session => 3,
            Kind::Address => 4,
            _ => return None,
        })
    }
}

/// How many kinds keep numbers of the report's own.
const NUMBERED: usize = 5;
/// How many distinct values one numbered kind keeps. Past it the number
/// is `?`: the report then says the rows are of different values
/// without saying which, which is all a spent table can honestly say.
const NUMBERS: usize = 64;
/// The most values [`Machine`] holds.
const VALUES: usize = 64;
/// The longest value [`Machine`] holds (an account name, a GUID, an
/// adapter's name).
const VALUE_LEN: usize = 64;

/// The values this machine knows about itself that no report may carry,
/// each with the kind it is. They are matched by value because their
/// shape says nothing: an account may be named anything, and a GUID
/// that is this machine's id looks exactly like a CLSID, which a report
/// must keep.
///
/// Read from the machine by [`Machine::here`]. **A value the machine
/// gains must be added there**: a kind in [`Kind`] with nothing feeding
/// it is redacted only where a shape rule reaches it.
pub struct Machine {
    values: Vec<(Kind, Vec<u8>)>,
    /// Values that found no room (a machine with more accounts than
    /// `VALUES`, or a heap with nothing left): a report says so rather
    /// than quietly redacting less.
    left_out: usize,
}

impl Machine {
    /// No values: a report of a machine that knows nothing about itself
    /// is still redacted by every shape rule.
    pub fn empty() -> Self {
        Machine { values: Vec::new(), left_out: 0 }
    }

    /// What this machine knows about itself. Today that is the accounts
    /// it has, whose names a profile path and a logon both carry; gala
    /// has no machine GUID, no volume GUID and no adapter name of its
    /// own yet, and the computer name is a constant of the build
    /// (`kernel32`'s `HOST_NAME`), so nothing else is machine-local.
    /// **What the machine gains goes here**, or its kind is redacted
    /// only where a shape rule reaches it (ARCHITECTURE).
    pub fn here() -> Self {
        let mut machine = Machine::empty();
        match super::accounts::local_users() {
            Ok(users) => {
                for (name, _rid) in &users {
                    if machine.add_wide(Kind::User, name).is_err() {
                        machine.left_out += 1;
                    }
                }
            }
            // Without the account names a report is still redacted by
            // every shape rule, and says here that it knew fewer values.
            Err(_) => machine.left_out += 1,
        }
        machine
    }

    /// Adds `value` as a `kind`. A value of fewer than two characters is
    /// refused: it would match everywhere and leave the report
    /// unreadable without hiding anything a shape rule does not reach.
    pub fn add(&mut self, kind: Kind, value: &[u8]) -> Result<(), AllocError> {
        if value.len() < 2 || value.len() > VALUE_LEN {
            return Ok(());
        }
        if self.values.len() == VALUES {
            self.left_out += 1;
            return Ok(());
        }
        if self.values.iter().any(|(k, v)| *k == kind && v.eq_ignore_ascii_case(value)) {
            return Ok(());
        }
        let owned = crate::mm::heap::try_to_vec(value)?;
        self.values.try_push((kind, owned))?;
        // Longest first, so a value inside a longer one does not leave
        // the longer one half redacted. The new value walks up into its
        // place rather than the table being sorted: every sort in the
        // library allocates, and a kernel allocation must be fallible
        // (WORKFLOW "Fault injection", which `alloc-audit` enforces).
        let mut at = self.values.len() - 1;
        while at > 0 && self.values[at - 1].1.len() < self.values[at].1.len() {
            self.values.swap(at - 1, at);
            at -= 1;
        }
        Ok(())
    }

    /// Adds `value`, a UTF-16 name as the kernel keeps them, as its
    /// printable ASCII (anything else a dot, as a ledger name is kept).
    pub fn add_wide(&mut self, kind: Kind, value: &[u16]) -> Result<(), AllocError> {
        let mut ascii = [0u8; VALUE_LEN];
        let mut n = 0;
        for &c in value.iter().take(VALUE_LEN) {
            ascii[n] = match u8::try_from(c) {
                Ok(b) if (0x20..0x7f).contains(&b) => b,
                _ => b'.',
            };
            n += 1;
        }
        self.add(kind, &ascii[..n])
    }

    /// How many values found no room.
    pub fn left_out(&self) -> usize {
        self.left_out
    }

    /// The value at `at`, longest first: the kind and how many bytes it
    /// took.
    fn matched(&self, text: &[u8], at: usize) -> Option<(Kind, usize)> {
        self.values.iter().find_map(|(kind, value)| {
            let end = at + value.len();
            if end > text.len() || !text[at..end].eq_ignore_ascii_case(value) {
                return None;
            }
            // A value that reads as a word is a whole word: an account
            // named `ali` must not eat the `ali` of `aliases`. One that
            // starts or ends in punctuation (a braced GUID) has its own
            // boundary and needs no such check.
            let left = !word_byte(Some(value[0])) || !word_byte(before(text, at));
            let right = !word_byte(value.last().copied()) || !word_byte(text.get(end).copied());
            (left && right).then_some((*kind, value.len()))
        })
    }
}

/// The byte before `at`, if there is one.
fn before(text: &[u8], at: usize) -> Option<u8> {
    at.checked_sub(1).map(|i| text[i])
}

/// Whether `b` continues a word (so a value next to it is part of a
/// longer name and not that value).
fn word_byte(b: Option<u8>) -> bool {
    b.is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Whether `b` separates the components of a path.
fn separator(b: u8) -> bool {
    b == b'/' || b == b'\\'
}

/// One datum found in a text: `keep` bytes copied as they are (the
/// label or the directory that says what the datum was), then `take`
/// bytes replaced by the kind's placeholder.
struct Hit {
    keep: usize,
    take: usize,
    kind: Kind,
    /// The value, for a kind that gets a number of the report's own.
    number: Option<u64>,
}

/// One report's redaction: the machine's own values, the numbers the
/// report has handed out, and how many of each kind it took out.
pub struct Redactor {
    machine: Machine,
    counts: [u32; Kind::COUNT],
    numbers: [Numbers; NUMBERED],
    /// Whether the last datum written was a window station, whose next
    /// path component is a desktop (`WinSta0/Default`): a desktop's
    /// name has no shape of its own and is known only by its place.
    after_station: bool,
}

/// The values one numbered kind has been given numbers for, in the
/// order the report met them.
struct Numbers {
    seen: [u64; NUMBERS],
    held: usize,
}

impl Redactor {
    pub fn new(machine: Machine) -> Self {
        Redactor {
            machine,
            counts: [0; Kind::COUNT],
            numbers: [const { Numbers { seen: [0; NUMBERS], held: 0 } }; NUMBERED],
            after_station: false,
        }
    }

    /// How many of each kind this report took out; a reader of a thin
    /// report learns here why it is thin.
    pub fn counts(&self) -> impl Iterator<Item = (Kind, u32)> {
        Kind::ALL.into_iter().zip(self.counts).filter(|&(_, n)| n > 0)
    }

    /// How many values in all were taken out.
    pub fn total(&self) -> u32 {
        self.counts.iter().sum()
    }

    /// Values the machine knows about itself that found no room in its
    /// table: a report says so, since their kinds went unredacted
    /// except where a shape rule reached them.
    pub fn left_out(&self) -> usize {
        self.machine.left_out()
    }

    /// Writes `text` into `out` with every machine-local datum replaced.
    pub fn text(&mut self, text: &[u8], out: &mut Vec<u8>) -> Result<(), AllocError> {
        let mut i = 0;
        while i < text.len() {
            // The component after a window station is its desktop.
            let station_before = core::mem::take(&mut self.after_station);
            if station_before && separator(text[i]) {
                let end = component_end(text, i + 1);
                if end > i + 1 {
                    out.try_push(text[i])?;
                    self.put(Kind::Desktop, None, out)?;
                    i = end;
                    continue;
                }
            }
            match self.find(text, i) {
                Some(hit) => {
                    out.try_extend_from_slice(&text[i..i + hit.keep])?;
                    self.put(hit.kind, hit.number, out)?;
                    self.after_station = hit.kind == Kind::Station;
                    i += hit.keep + hit.take;
                }
                None => {
                    out.try_push(text[i])?;
                    i += 1;
                }
            }
        }
        Ok(())
    }

    /// Replaces a datum that is not inside a text: a number the report
    /// carries as a field of its own (a ledger row's detail that is an
    /// address).
    pub fn value(&mut self, kind: Kind, value: u64, out: &mut Vec<u8>) -> Result<(), AllocError> {
        self.put(kind, Some(value), out)
    }

    /// The datum at `at`: the machine's own values first, then the
    /// shapes. Their order is the order they overlap in -- a MAC
    /// address and an IPv6 address are both colons and hex digits, and
    /// the narrower shape is asked first.
    fn find(&self, text: &[u8], at: usize) -> Option<Hit> {
        if let Some((kind, take)) = self.machine.matched(text, at) {
            return Some(Hit { keep: 0, take, kind, number: None });
        }
        profile_path(text, at)
            .or_else(|| local_sid(text, at))
            .or_else(|| mac_address(text, at))
            .or_else(|| ipv6_address(text, at))
            .or_else(|| ipv4_address(text, at))
            .or_else(|| labelled_number(text, at))
            .or_else(|| named_component(text, at))
            .or_else(|| font_file(text, at))
            .or_else(|| credential_name(text, at))
            .or_else(|| screen_size(text, at))
            .or_else(|| locale_name(text, at))
            .or_else(|| code_page(text, at))
    }

    /// Writes `kind`'s placeholder, with the report's own number for the
    /// kinds that keep one, and counts it.
    fn put(
        &mut self,
        kind: Kind,
        number: Option<u64>,
        out: &mut Vec<u8>,
    ) -> Result<(), AllocError> {
        if let Some(i) = Kind::ALL.iter().position(|&k| k == kind) {
            self.counts[i] = self.counts[i].saturating_add(1);
        }
        out.try_extend_from_slice(kind.placeholder().as_bytes())?;
        if let Some(slot) = kind.number_slot() {
            match self.numbers[slot].number(number.unwrap_or(0)) {
                Some(n) => put_decimal(n as u64, out)?,
                // The table is spent: the rows are of different values,
                // and which one is what a spent table cannot say.
                None => out.try_push(b'?')?,
            }
            out.try_push(b'>')?;
        }
        Ok(())
    }
}

impl Numbers {
    /// The report's number for `value`, counted from one in the order
    /// the report met them; None when the table is spent.
    fn number(&mut self, value: u64) -> Option<usize> {
        if let Some(i) = self.seen[..self.held].iter().position(|&v| v == value) {
            return Some(i + 1);
        }
        if self.held == NUMBERS {
            return None;
        }
        self.seen[self.held] = value;
        self.held += 1;
        Some(self.held)
    }
}

/// `n` in decimal.
fn put_decimal(n: u64, out: &mut Vec<u8>) -> Result<(), AllocError> {
    let mut digits = [0u8; 20];
    let mut at = digits.len();
    let mut rest = n;
    loop {
        at -= 1;
        digits[at] = b'0' + u8::try_from(rest % 10).unwrap_or(0);
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    out.try_extend_from_slice(&digits[at..])
}

/// Where the path component at `at` ends: at a separator, or at
/// anything that cannot be inside a name a row carries (a row is a
/// sentence as often as a path, so a name in it ends in punctuation).
fn component_end(text: &[u8], at: usize) -> usize {
    let mut end = at;
    while end < text.len() && !separator(text[end]) && !delimiter(text[end]) {
        end += 1;
    }
    end
}

/// Whether `b` ends a name inside a row.
fn delimiter(b: u8) -> bool {
    matches!(
        b,
        b'(' | b')'
            | b','
            | b';'
            | b'"'
            | b'\''
            | b' '
            | b'\t'
            | b'<'
            | b'>'
            | b'['
            | b']'
            | b'='
            | b'|'
            | b'*'
            | b'!'
    )
}

/// Whether `at` begins a path component, so a rule that replaces a
/// whole component may fire here.
fn at_component(text: &[u8], at: usize) -> bool {
    match before(text, at) {
        None => true,
        Some(b) => separator(b) || delimiter(b) || b == b':',
    }
}

/// Whether the text at `at` is `word`, without regard to case.
fn word_at(text: &[u8], at: usize, word: &[u8]) -> bool {
    let end = at + word.len();
    end <= text.len() && text[at..end].eq_ignore_ascii_case(word)
}

/// How many decimal digits there are at `at`.
fn digit_run(text: &[u8], at: usize) -> usize {
    text[at.min(text.len())..].iter().take_while(|b| b.is_ascii_digit()).count()
}

/// How many hex digits there are at `at`.
fn hex_run(text: &[u8], at: usize) -> usize {
    text[at.min(text.len())..].iter().take_while(|b| b.is_ascii_hexdigit()).count()
}

/// The directories whose next component is the owner's own name:
/// Windows', the one Windows kept from before it, and the Linux
/// personality's.
const PROFILE_ROOTS: [&[u8]; 3] = [b"Users", b"Documents and Settings", b"home"];

/// A path under a profile directory: `C:/Users/<user>/...`. The
/// directory and everything after the name are kept, so the row still
/// says which file of which kind the program wanted.
fn profile_path(text: &[u8], at: usize) -> Option<Hit> {
    if !at_component(text, at) {
        return None;
    }
    let root = PROFILE_ROOTS.into_iter().find(|root| {
        word_at(text, at, root) && text.get(at + root.len()).copied().is_some_and(separator)
    })?;
    let name = at + root.len() + 1;
    let end = component_end(text, name);
    (end > name).then_some(Hit {
        keep: root.len() + 1,
        take: end - name,
        kind: Kind::User,
        number: None,
    })
}

/// A local SID (`S-1-5-21-a-b-c[-rid]`): the three sub-authorities are
/// this machine's own id, so they go; the RID says which account it is
/// (500 the administrator, 1001 the first user) and is kept, being the
/// only part of it a reader can use.
fn local_sid(text: &[u8], at: usize) -> Option<Hit> {
    const PREFIX: &[u8] = b"S-1-5-21-";
    if !at_component(text, at) || !word_at(text, at, PREFIX) {
        return None;
    }
    let mut end = at + PREFIX.len();
    for _ in 0..3 {
        let digits = digit_run(text, end);
        if digits == 0 {
            return None;
        }
        end += digits;
        if text.get(end) == Some(&b'-') && digit_run(text, end + 1) > 0 {
            end += 1;
        }
    }
    // The dash the last turn ate belongs to the RID, which is kept.
    let end = if text[end - 1] == b'-' { end - 1 } else { end };
    Some(Hit {
        keep: PREFIX.len(),
        take: end - at - PREFIX.len(),
        kind: Kind::Machine,
        number: None,
    })
}

/// A MAC address (`00:1a:2b:3c:4d:5e`, or with dashes): a permanent id
/// of the machine's own hardware. Asked before the IPv6 rule, whose
/// shape covers this one.
fn mac_address(text: &[u8], at: usize) -> Option<Hit> {
    if word_byte(before(text, at)) {
        return None;
    }
    for &sep in b":-" {
        let mut end = at;
        let mut groups = 0;
        while hex_run(text, end) == 2 {
            end += 2;
            groups += 1;
            if groups == 6 || text.get(end) != Some(&sep) {
                break;
            }
            end += 1;
        }
        if groups == 6 && !word_byte(text.get(end).copied()) {
            return Some(Hit { keep: 0, take: end - at, kind: Kind::Mac, number: None });
        }
    }
    None
}

/// An IPv6 address: hex groups and at least two colons, which is what
/// tells it from a drive letter's `C:` or a hex word.
fn ipv6_address(text: &[u8], at: usize) -> Option<Hit> {
    if word_byte(before(text, at)) || before(text, at) == Some(b':') {
        return None;
    }
    let mut end = at;
    let mut colons = 0;
    loop {
        let hex = hex_run(text, end);
        if hex > 4 {
            return None;
        }
        end += hex;
        if text.get(end) == Some(&b':') {
            colons += 1;
            end += 1;
            continue;
        }
        break;
    }
    // A trailing colon belongs to whatever follows, not to the address.
    if end > at && text[end - 1] == b':' {
        end -= 1;
        colons -= 1;
    }
    (colons >= 2 && end > at && !word_byte(text.get(end).copied())).then_some(Hit {
        keep: 0,
        take: end - at,
        kind: Kind::Ip,
        number: None,
    })
}

/// An IPv4 address: four groups of at most three digits, each at most
/// 255. A version number of that shape goes the same way, which is the
/// price of never leaving an address behind.
fn ipv4_address(text: &[u8], at: usize) -> Option<Hit> {
    if word_byte(before(text, at)) || before(text, at) == Some(b'.') {
        return None;
    }
    let mut end = at;
    for group in 0..4 {
        let digits = digit_run(text, end);
        if digits == 0 || digits > 3 {
            return None;
        }
        let value = text[end..end + digits].iter().fold(0u32, |v, b| v * 10 + u32::from(b - b'0'));
        if value > 255 {
            return None;
        }
        end += digits;
        if group < 3 {
            if text.get(end) != Some(&b'.') {
                return None;
            }
            end += 1;
        }
    }
    (!word_byte(text.get(end).copied()) && text.get(end) != Some(&b'.')).then_some(Hit {
        keep: 0,
        take: end - at,
        kind: Kind::Ip,
        number: None,
    })
}

/// The labels a number follows, longest first where one is the start of
/// another, with the kind the number then is.
const LABELS: [(&[u8], Kind); 11] = [
    (b"process id", Kind::Pid),
    (b"pid", Kind::Pid),
    (b"thread id", Kind::Thread),
    (b"thread", Kind::Thread),
    (b"tid", Kind::Thread),
    (b"handle", Kind::Handle),
    (b"session", Kind::Session),
    (b"code page", Kind::CodePage),
    (b"codepage", Kind::CodePage),
    (b"oemcp", Kind::CodePage),
    (b"acp", Kind::CodePage),
];

/// A number a label names (`pid 1704`, `handle 0x1a4`, `code page
/// 1256`). The label is kept, so the row still says what the number
/// was.
fn labelled_number(text: &[u8], at: usize) -> Option<Hit> {
    if word_byte(before(text, at)) {
        return None;
    }
    let (label, kind) = LABELS.into_iter().find(|(label, _)| word_at(text, at, label))?;
    let mut end = at + label.len();
    let gap = end;
    while matches!(text.get(end), Some(b' ' | b'=' | b':' | b'\t' | b'#')) {
        end += 1;
    }
    if end == gap {
        return None;
    }
    let start = end;
    let mut value = 0u64;
    if word_at(text, end, b"0x") {
        let hex = hex_run(text, end + 2);
        if hex == 0 {
            return None;
        }
        for &b in &text[end + 2..end + 2 + hex] {
            value = value
                .saturating_mul(16)
                .saturating_add(u64::from(char::from(b).to_digit(16).unwrap_or(0)));
        }
        end += 2 + hex;
    } else {
        let digits = digit_run(text, end);
        if digits == 0 {
            return None;
        }
        for &b in &text[end..end + digits] {
            value = value.saturating_mul(10).saturating_add(u64::from(b - b'0'));
        }
        end += digits;
    }
    (!word_byte(text.get(end).copied())).then_some(Hit {
        keep: start - at,
        take: end - start,
        kind,
        number: Some(value),
    })
}

/// The directories whose next component is a name whoever made the
/// object chose: a session's number, a window station's name.
const NAMED_COMPONENTS: [(&[u8], Kind); 3] = [
    (b"Sessions", Kind::Session),
    (b"WindowStations", Kind::Station),
    (b"Desktops", Kind::Desktop),
];

/// A component named by the directory before it (`/Sessions/2`,
/// `/WindowStations/Service-0x0-3e7$`), and the interactive station's
/// own name, whose desktop follows it (`WinSta0/Default`).
fn named_component(text: &[u8], at: usize) -> Option<Hit> {
    if !at_component(text, at) {
        return None;
    }
    const WINSTA0: &[u8] = b"WinSta0";
    if word_at(text, at, WINSTA0) && !word_byte(text.get(at + WINSTA0.len()).copied()) {
        return Some(Hit { keep: 0, take: WINSTA0.len(), kind: Kind::Station, number: None });
    }
    let (parent, kind) = NAMED_COMPONENTS.into_iter().find(|(parent, _)| {
        word_at(text, at, parent) && text.get(at + parent.len()).copied().is_some_and(separator)
    })?;
    let name = at + parent.len() + 1;
    let end = component_end(text, name);
    if end == name {
        return None;
    }
    // A session is a number, and two rows about one session must read
    // as one session.
    let number = (kind == Kind::Session && digit_run(text, name) == end - name)
        .then(|| text[name..end].iter().fold(0u64, |v, b| v * 10 + u64::from(b - b'0')));
    Some(Hit { keep: parent.len() + 1, take: end - name, kind, number })
}

/// The extensions a font file has.
const FONT_FILES: [&[u8]; 6] = [b".ttf", b".ttc", b".otf", b".otc", b".fon", b".pfb"];

/// A font file's name. Which call wanted a font is kept; which font it
/// was goes, the set of fonts a machine has being a fingerprint of it.
fn font_file(text: &[u8], at: usize) -> Option<Hit> {
    if !at_component(text, at) {
        return None;
    }
    let end = component_end(text, at);
    let name = &text[at..end];
    FONT_FILES
        .into_iter()
        .any(|ext| {
            name.len() > ext.len() && name[name.len() - ext.len()..].eq_ignore_ascii_case(ext)
        })
        .then_some(Hit { keep: 0, take: end - at, kind: Kind::Font, number: None })
}

/// The credential-manager calls whose argument is a credential's name.
/// The ones that only describe a case (`CredEnumerateW(no credential
/// store)`) are not here, and gala's own DLLs put no credential name in
/// a row to begin with (OBSERVABILITY): this is the second line, for a
/// row written by whoever comes next.
const CREDENTIAL_CALLS: [&[u8]; 3] = [b"read", b"write", b"delete"];

/// The argument of a call that names a credential.
fn credential_name(text: &[u8], at: usize) -> Option<Hit> {
    if word_byte(before(text, at)) || !word_at(text, at, b"Cred") {
        return None;
    }
    let name = at + 4;
    if !CREDENTIAL_CALLS.into_iter().any(|call| word_at(text, name, call)) {
        return None;
    }
    let open = name + text[name..].iter().take_while(|b| b.is_ascii_alphabetic()).count();
    if text.get(open) != Some(&b'(') {
        return None;
    }
    let argument = open + 1;
    let end = argument + text[argument..].iter().take_while(|&&b| b != b')').count();
    (end > argument).then_some(Hit {
        keep: argument - at,
        take: end - argument,
        kind: Kind::Credential,
        number: None,
    })
}

/// The smallest screen a size may name: below it a pair of numbers
/// around an `x` is something else.
const SMALLEST_SCREEN: u32 = 240;

/// A screen size (`3440x1440`).
fn screen_size(text: &[u8], at: usize) -> Option<Hit> {
    if word_byte(before(text, at)) {
        return None;
    }
    let (first, width) = number_at(text, at)?;
    if !matches!(text.get(at + first), Some(b'x' | b'X')) {
        return None;
    }
    let (second, height) = number_at(text, at + first + 1)?;
    let end = at + first + 1 + second;
    (width >= SMALLEST_SCREEN && height >= SMALLEST_SCREEN && !word_byte(text.get(end).copied()))
        .then_some(Hit { keep: 0, take: end - at, kind: Kind::Screen, number: None })
}

/// The decimal number at `at`: how many digits it has and its value.
fn number_at(text: &[u8], at: usize) -> Option<(usize, u32)> {
    let digits = digit_run(text, at);
    if digits == 0 || digits > 5 {
        return None;
    }
    Some((digits, text[at..at + digits].iter().fold(0u32, |v, b| v * 10 + u32::from(b - b'0'))))
}

/// A locale name (`ar-SA`, `pt-BR`, `sr-Latn-RS`): where the owner is
/// and which language they read.
fn locale_name(text: &[u8], at: usize) -> Option<Hit> {
    if word_byte(before(text, at)) {
        return None;
    }
    let language = text[at..].iter().take_while(|b| b.is_ascii_lowercase()).count();
    if !(2..=3).contains(&language) || text.get(at + language) != Some(&b'-') {
        return None;
    }
    let mut end = at + language + 1;
    // An optional script (`Latn`), capitalized, before the country.
    let script = script_at(text, end);
    if script > 0 && text.get(end + script) == Some(&b'-') {
        end += script + 1;
    }
    let country = text[end..].iter().take_while(|b| b.is_ascii_uppercase()).count();
    if country != 2 {
        return None;
    }
    let end = end + country;
    (!word_byte(text.get(end).copied())).then_some(Hit {
        keep: 0,
        take: end - at,
        kind: Kind::Locale,
        number: None,
    })
}

/// A four-letter script subtag (`Latn`) at `at`, or 0.
fn script_at(text: &[u8], at: usize) -> usize {
    let fits = at + 4 <= text.len()
        && text[at].is_ascii_uppercase()
        && text[at + 1..at + 4].iter().all(u8::is_ascii_lowercase);
    if fits { 4 } else { 0 }
}

/// A code page written as `cp1256`, the form a converter's row uses
/// (the labelled form is in [`LABELS`]).
fn code_page(text: &[u8], at: usize) -> Option<Hit> {
    if word_byte(before(text, at)) || !word_at(text, at, b"cp") {
        return None;
    }
    let digits = digit_run(text, at + 2);
    ((3..=5).contains(&digits) && !word_byte(text.get(at + 2 + digits).copied())).then_some(Hit {
        keep: 0,
        take: 2 + digits,
        kind: Kind::CodePage,
        number: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    /// The machine the tests redact against. Every value is invented:
    /// nothing here is read from the machine the tests run on, which is
    /// the rule the reports themselves follow.
    fn machine() -> Machine {
        let mut m = Machine::empty();
        m.add(Kind::User, b"fulanah").unwrap();
        m.add(Kind::User, b"muhandis").unwrap();
        m.add(Kind::Machine, b"MAJLIS-PC").unwrap();
        m.add(Kind::Machine, b"{2f1c9a44-7b31-4e62-9d05-8c7a1b3e4f60}").unwrap();
        m.add(Kind::Volume, b"{8d4e7f10-1c2b-4a39-b6e5-70f9a2c8d314}").unwrap();
        m.add(Kind::Adapter, b"Qasr PCIe GbE Family Controller").unwrap();
        m.add(Kind::Network, b"MAJLIS-WIFI").unwrap();
        m
    }

    fn redact(text: &str) -> alloc::string::String {
        let mut out = Vec::new();
        Redactor::new(machine()).text(text.as_bytes(), &mut out).unwrap();
        alloc::string::String::from_utf8(out).unwrap()
    }

    /// Every kind of machine-local datum, in the shape a ledger row
    /// carries it, and what the row says afterwards. This table is the
    /// written-down answer to "what does each kind become", and the
    /// test after it asserts that none of the data survives.
    const CASES: &[(&str, &str)] = &[
        // The owner's name, in the path a program asked for. The row
        // keeps which program, which call and which file.
        (
            "kernel32.dll!CreateFileW(C:/Users/fulanah/Documents/budget.xlsx)",
            "kernel32.dll!CreateFileW(C:/Users/<user>/Documents/budget.xlsx)",
        ),
        // The same path as the loader spells it.
        (
            "ntdll.dll!LdrLoadDll(//?/C:/Users/muhandis/AppData/Local/app.dll)",
            "ntdll.dll!LdrLoadDll(//?/C:/Users/<user>/AppData/Local/app.dll)",
        ),
        // The Linux personality's profile root.
        ("lx: open /home/fulanah/.config/gtk-3.0", "lx: open /home/<user>/.config/gtk-3.0"),
        // The computer's name and the owner's as names, which no path
        // rule reaches.
        ("advapi32.dll!LogonUserW(MAJLIS-PC/fulanah)", "advapi32.dll!LogonUserW(<machine>/<user>)"),
        // A SID: the three sub-authorities are the machine's id, the
        // RID says which account it is and is kept (1001 the first).
        (
            "registry:USER/S-1-5-21-1734926105-882431007-4095338211-1001/Software",
            "registry:USER/S-1-5-21-<machine>-1001/Software",
        ),
        // The machine's own GUID, which looks exactly like a CLSID.
        (
            "registry:MACHINE/SOFTWARE/Microsoft/Cryptography:{2f1c9a44-7b31-4e62-9d05-8c7a1b3e4f60}",
            "registry:MACHINE/SOFTWARE/Microsoft/Cryptography:<machine>",
        ),
        // A CLSID is not a machine id and must survive, or a report
        // cannot say which class a program could not activate.
        (
            "ole32.dll!RoGetActivationFactory({5d9c1e3a-0000-1000-8000-00805f9b34fb})",
            "ole32.dll!RoGetActivationFactory({5d9c1e3a-0000-1000-8000-00805f9b34fb})",
        ),
        // A volume's GUID.
        (
            "kernel32.dll!GetVolumePathNameW(//?/Volume{8d4e7f10-1c2b-4a39-b6e5-70f9a2c8d314}/)",
            "kernel32.dll!GetVolumePathNameW(//?/Volume<volume>/)",
        ),
        // The adapter the machine's host gave it, and the network.
        (
            "iphlpapi.dll!GetAdaptersAddresses(Qasr PCIe GbE Family Controller)",
            "iphlpapi.dll!GetAdaptersAddresses(<adapter>)",
        ),
        ("wlanapi.dll!WlanConnect(MAJLIS-WIFI)", "wlanapi.dll!WlanConnect(<network>)"),
        // Addresses, which place the machine and the owner's network.
        ("net: connect 192.168.7.42:445", "net: connect <ip>:445"),
        ("net: connect 2001:db8:fade:1::7 port 443", "net: connect <ip> port 443"),
        ("net: card mac 00:1a:2b:3c:4d:5e", "net: card mac <mac>"),
        // The report's own numbers: the value says nothing to a reader,
        // and what matters is that two rows name one process.
        ("crash report: pid 1704 thread 2208", "crash report: pid <pid 1> thread <thread 1>"),
        ("advapi32.dll!CredFree(handle 0x1a4)", "advapi32.dll!CredFree(handle <handle 1>)"),
        ("user32.dll!OpenDesktop(session 3)", "user32.dll!OpenDesktop(session <session 1>)"),
        // A window station and its desktop, whose names whoever made
        // them chose (a logon session's station is named by its LUID).
        (
            "user32.dll!SetProcessWindowStation(WinSta0/Default)",
            "user32.dll!SetProcessWindowStation(<window station>/<desktop>)",
        ),
        (
            "ObjectName /Sessions/2/Windows/WindowStations/Service-0x0-3e7$/Winlogon",
            "ObjectName /Sessions/<session 1>/Windows/WindowStations/<window station>/<desktop>",
        ),
        // The fonts a machine has are a fingerprint of it; which call
        // wanted one is kept.
        (
            "dwrite.dll!IDWriteFactory::CreateFontFace(Windows/Fonts/majlis-bold.ttf)",
            "dwrite.dll!IDWriteFactory::CreateFontFace(Windows/Fonts/<font>)",
        ),
        // A credential's name says which service and account the owner
        // has. The calls whose argument is one are named; the rows that
        // only describe a case are kept.
        (
            "advapi32.dll!CredReadW(git:https://majlis.example)",
            "advapi32.dll!CredReadW(<credential>)",
        ),
        (
            "advapi32.dll!CredEnumerateW(no credential store)",
            "advapi32.dll!CredEnumerateW(no credential store)",
        ),
        // The screen's size, the locale and the code page: where the
        // owner is and what their machine looks like.
        ("gdi32.dll!GetDeviceCaps(3440x1440)", "gdi32.dll!GetDeviceCaps(<screen>)"),
        (
            "kernel32.dll!GetUserDefaultLocaleName(ar-SA)",
            "kernel32.dll!GetUserDefaultLocaleName(<locale>)",
        ),
        (
            "kernel32.dll!MultiByteToWideChar(cp1256)",
            "kernel32.dll!MultiByteToWideChar(<code page>)",
        ),
        ("kernel32.dll!GetACP(code page 1256)", "kernel32.dll!GetACP(code page <code page>)"),
    ];

    /// Each kind becomes what the table above says, and the row stays a
    /// row: the DLL, the function and the case it names are still there.
    #[test]
    fn each_kind_becomes_what_the_table_says() {
        for (row, want) in CASES {
            assert_eq!(redact(row), *want, "{row}");
        }
    }

    /// The feature's guarantee: a report built from rows that
    /// deliberately carry every kind of machine-local datum carries
    /// none of them afterwards. Each datum is searched for in the whole
    /// redacted text, so a rule that merely moved one fails too.
    #[test]
    fn a_report_carries_no_machine_local_datum() {
        /// Every datum planted in `CASES`, as a reader of the report
        /// would search for it.
        const PLANTED: &[&str] = &[
            "fulanah",
            "muhandis",
            "MAJLIS-PC",
            "MAJLIS-WIFI",
            "2f1c9a44",
            "8d4e7f10",
            "Qasr PCIe",
            "1734926105",
            "882431007",
            "4095338211",
            "192.168.7.42",
            "2001:db8",
            "00:1a:2b",
            "1704",
            "2208",
            "0x1a4",
            "WinSta0",
            "Service-0x0-3e7$",
            "Winlogon",
            "majlis-bold.ttf",
            "majlis.example",
            "3440x1440",
            "ar-SA",
            "1256",
        ];
        let mut whole = alloc::string::String::new();
        for (row, _) in CASES {
            whole.push_str(&redact(row));
            whole.push('\n');
        }
        for datum in PLANTED {
            assert!(!whole.contains(datum), "{datum} survived redaction:\n{whole}");
        }
    }

    /// A number of the report's own is stable inside the report: the
    /// same pid reads as the same pid, a different one as a different
    /// one, and a thread's numbers are its own. That is the whole use a
    /// reader has for it.
    #[test]
    fn the_same_value_keeps_the_same_number() {
        let mut out = Vec::new();
        let mut r = Redactor::new(machine());
        r.text(b"pid 1704 pid 1812 pid 1704 thread 1704", &mut out).unwrap();
        assert_eq!(
            core::str::from_utf8(&out).unwrap(),
            "pid <pid 1> pid <pid 2> pid <pid 1> thread <thread 1>"
        );
    }

    /// Every report says how many of each kind it took out, so a reader
    /// of a thin report knows why it is thin.
    #[test]
    fn a_report_says_what_it_took_out() {
        let mut out = Vec::new();
        let mut r = Redactor::new(machine());
        r.text(b"C:/Users/fulanah/a pid 7 pid 8 fulanah", &mut out).unwrap();
        let counts: Vec<(Kind, u32)> = r.counts().collect();
        assert_eq!(counts, [(Kind::User, 2), (Kind::Pid, 2)]);
        assert_eq!(r.total(), 4);
    }

    /// A value of one or no characters is refused: it would match
    /// everywhere and hide nothing a shape rule does not already reach.
    #[test]
    fn a_value_too_short_to_be_a_name_is_refused() {
        let mut m = Machine::empty();
        m.add(Kind::User, b"a").unwrap();
        m.add(Kind::User, b"").unwrap();
        let mut out = Vec::new();
        Redactor::new(m).text(b"a path a/a", &mut out).unwrap();
        assert_eq!(core::str::from_utf8(&out).unwrap(), "a path a/a");
    }

    /// A value that reads as a word is matched as a whole word, so an
    /// account named `ali` does not eat the `ali` of `aliases`. Where
    /// the word does stand alone it goes, even though here it was a
    /// function's name and not the owner's: over-redaction costs a row
    /// some of its use, under-redaction is a defect.
    #[test]
    fn a_value_is_a_whole_word_and_over_redaction_is_its_price() {
        let mut m = Machine::empty();
        m.add(Kind::User, b"ali").unwrap();
        let mut out = Vec::new();
        Redactor::new(m).text(b"aliases.dll!Ali(C:/Users/ali/x)", &mut out).unwrap();
        assert_eq!(core::str::from_utf8(&out).unwrap(), "aliases.dll!<user>(C:/Users/<user>/x)");
    }

    /// A machine with more values than the table holds says so: the
    /// kinds left out went unredacted except where a shape rule reached
    /// them, which a report must not hide.
    #[test]
    fn values_that_find_no_room_are_counted() {
        let mut m = Machine::empty();
        for i in 0..VALUES + 3 {
            let text = alloc::format!("user{i:04}");
            m.add(Kind::User, text.as_bytes()).unwrap();
        }
        assert_eq!(m.left_out(), 3);
    }

    /// A detail that is an address is not a text, and gets a number of
    /// the report's own like any other.
    #[test]
    fn a_value_outside_a_text_is_numbered_too() {
        let mut out = Vec::new();
        let mut r = Redactor::new(Machine::empty());
        r.value(Kind::Address, 0x7ff6_1234_0000, &mut out).unwrap();
        r.value(Kind::Address, 0x7ff6_1234_0000, &mut out).unwrap();
        r.value(Kind::Address, 0x1000, &mut out).unwrap();
        assert_eq!(core::str::from_utf8(&out).unwrap(), "<address 1><address 1><address 2>");
    }
}
