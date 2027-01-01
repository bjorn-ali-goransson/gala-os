//! The taskbar's network icon and its flyout (ROADMAP WF layer 2, the
//! UI; ARCHITECTURE "The taskbar's network icon"). The shell draws them;
//! what they show comes from `gala wifi agent`, a user-mode program the
//! kernel starts at boot when there is a wireless adapter (it follows
//! wlanapi's ACM and MSM notifications and sends GalaDesktopAction's
//! WifiState), and what they do is `gala wifi` run as the boot user (a
//! `Launch::Wifi`): the flyout and the command go through the same code,
//! and the shell never talks to the wireless device itself.
//!
//! The icon: four rising bars, as many lit as the connected network's
//! signal has (`gala::wifi::bars`), all dim with a small cross when
//! nothing is connected; its tip names the network. A click opens the
//! flyout (and asks for a scan, as Windows does): the networks in range,
//! the connected one first, then by signal. The selected network shows
//! its actions: Connect (a password box first for a secured network
//! with no profile), Disconnect for the connected one, Forget for a
//! saved one. The status line says what the last notification said
//! ("Connecting to gala-wpa3...", "Couldn't connect to gala-wpa3: wrong
//! password").
//!
//! Keys: Up and Down select a network; Enter does the selected one's
//! first action (or moves to its password box), and in the box connects
//! with what was typed; Tab and Shift+Tab move between the list, the box
//! and the buttons, where Enter and Space press; Escape closes. A typed
//! password stays in the shell (`Secret`), is handed to the `gala wifi
//! connect` process the flyout started and to no other
//! (GalaDesktopAction's WifiSecret), and is wiped once taken, when the
//! flyout closes, and when another replaces it. It is never logged.
//!
//! This is the model and its pixels; `Desktop` lays it out, composes it
//! and routes input to it (as `consent`).

use super::paint::{Canvas, Font};
use super::{ACCENT, MENU_BORDER, MENU_COLOR, Rect, TEXT, TEXT_DIM};
use crate::mm::heap::TryVec;
use crate::nt::status::NtStatus;
use zeroize::Zeroize;

/// The flyout's width, and its rows.
pub const W: i64 = 360;
const HEAD: i64 = 52;
pub const ROW_H: i64 = 48;
const PASS_H: i64 = 40;
const BUTTONS_H: i64 = 44;
const FOOT: i64 = 40;
/// The most networks the flyout lists (the strongest; the agent sends
/// at most what fits in a request).
pub const MAX_NETS: usize = 10;
/// The longest SSID kept (UTF-16 units; an SSID is at most 32 octets).
pub const SSID_UNITS: usize = 32;
const STATUS_UNITS: usize = 96;
/// A WPA pass-phrase's longest (802.11 Annex J.4.1).
pub const PASS_MAX: usize = 63;

/// The selected row's highlight, the unlit bars, the password box.
const SELECTED: u32 = 0x00_e0_e3_e8;
pub const UNLIT: u32 = 0x00_b4_b9_c0;
const FIELD: u32 = 0x00ff_ffff;
const BUTTON_FILL: u32 = 0x00_fd_fd_fd;

/// An SSID as text (UTF-16 units).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ssid {
    pub units: [u16; SSID_UNITS],
    pub len: usize,
}

impl Ssid {
    pub const EMPTY: Ssid = Ssid { units: [0; SSID_UNITS], len: 0 };

    pub fn from_units(u: &[u16]) -> Ssid {
        let mut s = Ssid::EMPTY;
        s.len = u.len().min(SSID_UNITS);
        s.units[..s.len].copy_from_slice(&u[..s.len]);
        s
    }

    pub fn as_units(&self) -> &[u16] {
        &self.units[..self.len]
    }

    pub fn chars(&self) -> impl Iterator<Item = char> + Clone + '_ {
        char::decode_utf16(self.as_units().iter().copied())
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
    }
}

impl core::fmt::Display for Ssid {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for c in self.chars() {
            core::fmt::Write::write_char(f, c)?;
        }
        Ok(())
    }
}

/// A network as the agent listed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Net {
    pub ssid: Ssid,
    pub bars: u8,
    pub quality: u8,
    pub connected: bool,
    pub saved: bool,
    pub secured: bool,
}

impl Net {
    pub const NONE: Net = Net {
        ssid: Ssid::EMPTY,
        bars: 0,
        quality: 0,
        connected: false,
        saved: false,
        secured: false,
    };

    /// Connecting needs a password typed first.
    pub fn needs_password(&self) -> bool {
        self.secured && !self.saved && !self.connected
    }

    /// The line under its name.
    fn sub(&self) -> &'static str {
        match (self.connected, self.secured, self.saved) {
            (true, true, _) => "Connected, secured",
            (true, false, _) => "Connected, open",
            (false, true, true) => "Secured, saved",
            (false, true, false) => "Secured",
            (false, false, true) => "Open, saved",
            (false, false, false) => "Open",
        }
    }
}

/// What the agent said (GalaDesktopAction's WifiState: lines of tab-split
/// fields, `gala::wifi::message`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State {
    pub present: bool,
    pub bars: u8,
    pub quality: u8,
    /// The connected network's SSID (len 0: none).
    pub connected: Ssid,
    pub status: [u16; STATUS_UNITS],
    pub status_len: usize,
    pub nets: [Net; MAX_NETS],
    pub count: usize,
}

/// `text`'s fields split at `sep`.
fn split(text: &[u16], sep: u16) -> impl Iterator<Item = &[u16]> {
    text.split(move |&c| c == sep)
}

fn number(field: &[u16]) -> Option<u32> {
    if field.is_empty() || field.len() > 9 {
        return None;
    }
    let mut n = 0u32;
    for &c in field {
        let d = c.checked_sub(u16::from(b'0')).filter(|d| *d < 10)?;
        n = n * 10 + u32::from(d);
    }
    Some(n)
}

impl State {
    pub const NONE: State = State {
        present: false,
        bars: 0,
        quality: 0,
        connected: Ssid::EMPTY,
        status: [0; STATUS_UNITS],
        status_len: 0,
        nets: [Net::NONE; MAX_NETS],
        count: 0,
    };

    /// The agent's message; STATUS_INVALID_PARAMETER for one that is
    /// not (another version, a malformed line).
    pub fn parse(text: &[u16]) -> Result<State, NtStatus> {
        let bad = NtStatus::INVALID_PARAMETER;
        let mut s = State::NONE;
        let mut lines = split(text, u16::from(b'\n')).filter(|l| !l.is_empty());
        let head = lines.next().ok_or(bad)?;
        let mut f = split(head, u16::from(b'\t'));
        let word = |w: Option<&[u16]>, want: &str| {
            w.is_some_and(|w| {
                w.len() == want.len() && w.iter().zip(want.bytes()).all(|(&a, b)| a == u16::from(b))
            })
        };
        if !word(f.next(), "wifi") || !word(f.next(), "1") {
            return Err(bad);
        }
        s.present = number(f.next().ok_or(bad)?).ok_or(bad)? != 0;
        s.bars = number(f.next().ok_or(bad)?).ok_or(bad)?.min(4) as u8;
        s.quality = number(f.next().ok_or(bad)?).ok_or(bad)?.min(100) as u8;
        s.connected = Ssid::from_units(f.next().unwrap_or(&[]));
        for line in lines {
            let mut f = split(line, u16::from(b'\t'));
            let kind = f.next().ok_or(bad)?;
            if word(Some(kind), "status") {
                let t = &line[kind.len().saturating_add(1).min(line.len())..];
                s.status_len = t.len().min(STATUS_UNITS);
                s.status[..s.status_len].copy_from_slice(&t[..s.status_len]);
            } else if word(Some(kind), "net") {
                let bars = number(f.next().ok_or(bad)?).ok_or(bad)?.min(4) as u8;
                let quality = number(f.next().ok_or(bad)?).ok_or(bad)?.min(100) as u8;
                let flags = f.next().ok_or(bad)?;
                let has = |c: u8| flags.contains(&u16::from(c));
                let ssid = Ssid::from_units(f.next().ok_or(bad)?);
                if s.count < MAX_NETS && ssid.len > 0 {
                    s.nets[s.count] = Net {
                        ssid,
                        bars,
                        quality,
                        connected: has(b'c'),
                        saved: has(b's'),
                        secured: has(b'l'),
                    };
                    s.count += 1;
                }
            } else {
                return Err(bad);
            }
        }
        Ok(s)
    }

    pub fn nets(&self) -> &[Net] {
        &self.nets[..self.count]
    }

    pub fn status(&self) -> &[u16] {
        &self.status[..self.status_len]
    }

    /// The icon's words for the log: `connected to <ssid> (N bars)` or
    /// `not connected`.
    pub fn is_connected(&self) -> bool {
        self.connected.len > 0
    }
}

/// What has the keyboard in the flyout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Focus {
    List,
    Password,
    Primary,
    Forget,
}

/// A part of the flyout under a point.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    Row(usize),
    Password,
    Primary,
    Forget,
    Panel,
}

/// What a key or click asks of the desktop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    /// Connect to the network; with the password the flyout holds.
    Connect {
        ssid: Ssid,
        password: bool,
    },
    Disconnect {
        ssid: Ssid,
    },
    Forget {
        ssid: Ssid,
    },
    Close,
    /// The password typed is not one (said on the status line).
    Refused(&'static str),
}

/// The flyout while it is open: the selected network (followed by its
/// SSID when the list changes), the focus, the password being typed and
/// its pixels (rendered again when `dirty`).
pub struct Flyout {
    pub selected: usize,
    selected_ssid: Ssid,
    pub focus: Focus,
    pass: [u8; PASS_MAX],
    pass_len: usize,
    pressed: Option<Part>,
    /// The network a typed password was sent for, until its answer: when
    /// the attempt fails (its profile deleted, a password needed again),
    /// the focus goes back to the password box.
    sent: Option<Ssid>,
    /// A word of the shell's own on the status line (a password refused,
    /// a connect asked for) until the agent says something.
    pub local: Option<&'static str>,
    pub canvas: Option<Canvas>,
    pub dirty: bool,
}

impl Drop for Flyout {
    fn drop(&mut self) {
        self.pass.zeroize();
    }
}

impl Flyout {
    /// Opened on `state`: the first network (the connected one) selected.
    pub fn new(state: &State) -> Flyout {
        let mut f = Flyout {
            selected: 0,
            selected_ssid: Ssid::EMPTY,
            focus: Focus::List,
            pass: [0; PASS_MAX],
            pass_len: 0,
            pressed: None,
            sent: None,
            local: None,
            canvas: None,
            dirty: true,
        };
        f.select(state, 0);
        f
    }

    fn select(&mut self, state: &State, i: usize) {
        if state.count == 0 {
            self.selected = 0;
            self.selected_ssid = Ssid::EMPTY;
            return;
        }
        let i = i.min(state.count - 1);
        if i != self.selected || self.selected_ssid != state.nets[i].ssid {
            self.clear_password();
            self.focus = Focus::List;
            self.sent = None;
        }
        self.selected = i;
        self.selected_ssid = state.nets[i].ssid;
        self.dirty = true;
    }

    /// The agent's list changed: the selection follows its network (or
    /// stays where it was when that network is gone); a network that no
    /// longer needs a password gives the focus back to the list. True when
    /// an attempt with a typed password failed and the focus went back to
    /// the password box (from then on typing goes into it again).
    pub fn follow(&mut self, state: &State) -> bool {
        let mut refocused = false;
        let at = state.nets().iter().position(|n| n.ssid == self.selected_ssid);
        match at {
            Some(i) => self.selected = i,
            None => {
                let i = self.selected.min(state.count.saturating_sub(1));
                self.select(state, i);
            }
        }
        if let Some(n) = self.net(state) {
            if self.focus == Focus::Password && !n.needs_password() {
                self.clear_password();
                self.focus = Focus::List;
            }
            if self.focus == Focus::Forget && !n.saved {
                self.focus = Focus::List;
            }
            if self.sent == Some(n.ssid) {
                if n.connected {
                    self.sent = None;
                } else if n.needs_password() {
                    self.sent = None;
                    self.focus = Focus::Password;
                    refocused = true;
                }
            }
        }
        self.local = None;
        self.dirty = true;
        refocused
    }

    pub fn net<'a>(&self, state: &'a State) -> Option<&'a Net> {
        state.nets().get(self.selected)
    }

    fn clear_password(&mut self) {
        self.pass.zeroize();
        self.pass_len = 0;
    }

    /// The password typed, taken (the flyout's copy wiped).
    pub fn take_password(&mut self, into: &mut [u8; PASS_MAX]) -> usize {
        let n = self.pass_len;
        into[..n].copy_from_slice(&self.pass[..n]);
        self.clear_password();
        self.dirty = true;
        n
    }

    pub fn password_len(&self) -> usize {
        self.pass_len
    }

    /// The selected network's first action.
    fn primary(&mut self, state: &State) -> Option<Act> {
        let n = *self.net(state)?;
        if n.connected {
            return Some(Act::Disconnect { ssid: n.ssid });
        }
        if n.needs_password() {
            if self.focus != Focus::Password || self.pass_len == 0 {
                self.focus = Focus::Password;
                self.dirty = true;
                return None;
            }
            if !(8..=PASS_MAX).contains(&self.pass_len) {
                self.clear_password();
                self.dirty = true;
                return Some(Act::Refused("A Wi-Fi password is 8 to 63 characters"));
            }
            self.sent = Some(n.ssid);
            return Some(Act::Connect { ssid: n.ssid, password: true });
        }
        Some(Act::Connect { ssid: n.ssid, password: false })
    }

    /// The parts Tab moves between, in order, for the selected network.
    fn stops(&self, state: &State) -> ([Focus; 4], usize) {
        let mut out = [Focus::List; 4];
        let mut n = 1;
        if let Some(net) = self.net(state) {
            if net.needs_password() {
                out[n] = Focus::Password;
                n += 1;
            }
            out[n] = Focus::Primary;
            n += 1;
            if net.saved {
                out[n] = Focus::Forget;
                n += 1;
            }
        }
        (out, n)
    }

    /// A key (`shift` held): what it asks for, if anything.
    pub fn key(&mut self, state: &State, vk: u8, down: bool, shift: bool) -> Option<Act> {
        if !down {
            return None;
        }
        self.dirty = true;
        match vk {
            0x1b => return Some(Act::Close),
            0x26 if self.selected > 0 => self.select(state, self.selected - 1),
            0x28 => self.select(state, self.selected + 1),
            0x09 => {
                let (stops, n) = self.stops(state);
                let at = stops[..n].iter().position(|&f| f == self.focus).unwrap_or(0);
                let next = if shift { (at + n - 1) % n } else { (at + 1) % n };
                self.focus = stops[next];
            }
            0x0d => {
                return match self.focus {
                    Focus::Forget => self.forget(state),
                    _ => self.primary(state),
                };
            }
            0x20 if self.focus == Focus::Primary => return self.primary(state),
            0x20 if self.focus == Focus::Forget => return self.forget(state),
            0x08 if self.focus == Focus::Password => {
                if self.pass_len > 0 {
                    self.pass_len -= 1;
                    self.pass[self.pass_len] = 0;
                }
            }
            _ if self.focus == Focus::Password => {
                if let Some(c) = typed(vk, shift)
                    && self.pass_len < PASS_MAX
                {
                    self.pass[self.pass_len] = c;
                    self.pass_len += 1;
                }
            }
            _ => {}
        }
        None
    }

    fn forget(&mut self, state: &State) -> Option<Act> {
        let n = self.net(state)?;
        n.saved.then_some(Act::Forget { ssid: n.ssid })
    }

    /// The left button at (x, y) in the flyout went down (`pressed`) or
    /// up (`released`): what a click asks for (a press and a release on
    /// the same part).
    pub fn pointer(
        &mut self,
        state: &State,
        x: i64,
        y: i64,
        pressed: bool,
        released: bool,
    ) -> Option<Act> {
        let at = self.part_at(state, x, y);
        if pressed {
            self.pressed = Some(at);
            match at {
                Part::Row(i) => self.select(state, i),
                Part::Password => self.focus = Focus::Password,
                Part::Primary => self.focus = Focus::Primary,
                Part::Forget => self.focus = Focus::Forget,
                Part::Panel => {}
            }
            self.dirty = true;
        }
        if released {
            let was = self.pressed.take();
            self.dirty = true;
            if was == Some(at) {
                return match at {
                    Part::Primary => self.primary(state),
                    Part::Forget => self.forget(state),
                    _ => None,
                };
            }
        }
        None
    }

    /// The height of row `i` (the selected one opens).
    fn row_h(&self, state: &State, i: usize) -> i64 {
        if i != self.selected {
            return ROW_H;
        }
        let pass = self.net(state).is_some_and(Net::needs_password);
        ROW_H + if pass { PASS_H } else { 0 } + BUTTONS_H
    }

    /// Row `i`'s top.
    fn row_y(&self, state: &State, i: usize) -> i64 {
        HEAD + (0..i).map(|k| self.row_h(state, k)).sum::<i64>()
    }

    /// The flyout's height.
    pub fn height(&self, state: &State) -> i64 {
        self.row_y(state, state.count) + FOOT + 4
    }

    /// The selected row's password box and buttons, flyout-relative.
    fn password_rect(&self, state: &State) -> Option<Rect> {
        let n = self.net(state)?;
        n.needs_password().then(|| Rect {
            x: 46,
            y: self.row_y(state, self.selected) + ROW_H,
            w: W - 46 - 20,
            h: 32,
        })
    }

    fn buttons_y(&self, state: &State) -> i64 {
        let pass = self.password_rect(state).map_or(0, |_| PASS_H);
        self.row_y(state, self.selected) + ROW_H + pass
    }

    fn primary_rect(&self, state: &State) -> Option<Rect> {
        self.net(state)?;
        Some(Rect { x: 46, y: self.buttons_y(state), w: 128, h: 32 })
    }

    fn forget_rect(&self, state: &State) -> Option<Rect> {
        self.net(state).filter(|n| n.saved)?;
        Some(Rect { x: 46 + 128 + 10, y: self.buttons_y(state), w: 100, h: 32 })
    }

    pub fn part_at(&self, state: &State, x: i64, y: i64) -> Part {
        for (r, p) in [
            (self.password_rect(state), Part::Password),
            (self.primary_rect(state), Part::Primary),
            (self.forget_rect(state), Part::Forget),
        ] {
            if r.is_some_and(|r| r.contains(x, y)) {
                return p;
            }
        }
        for i in 0..state.count {
            let top = self.row_y(state, i);
            if (top..top + self.row_h(state, i)).contains(&y) && (0..W).contains(&x) {
                return Part::Row(i);
            }
        }
        Part::Panel
    }

    /// The flyout's pixels (ARGB; its rounded corners transparent).
    /// `status` is the line at its foot.
    pub fn render(&self, state: &State) -> Option<Canvas> {
        let h = self.height(state);
        let mut c = Canvas::new(W, h, 0)?;
        c.round_rect(0, 0, W, h, 8, MENU_COLOR, MENU_COLOR, 255);
        c.round_outline(0, 0, W, h, 8, MENU_BORDER, 255);
        let right = W - 16;
        c.text(16, 16, "Wi-Fi".chars(), TEXT, Font::Ui14Semibold, right);
        let word = if state.is_connected() { "Connected" } else { "Not connected" };
        let ww = Font::Ui12.measure(word.chars());
        c.text(right - ww, 19, word.chars(), TEXT_DIM, Font::Ui12, right);
        for (i, n) in state.nets().iter().enumerate() {
            let y = self.row_y(state, i);
            let selected = i == self.selected;
            if selected {
                let rh = self.row_h(state, i);
                c.round_rect(6, y + 2, W - 12, rh - 4, 6, SELECTED, SELECTED, 255);
                if self.focus == Focus::List {
                    c.round_outline(6, y + 2, W - 12, rh - 4, 6, TEXT, 255);
                }
            }
            bars_icon(&mut c, 16, y + 16, n.bars, true);
            c.text(46, y + 8, n.ssid.chars(), TEXT, Font::Ui12Semibold, right);
            c.text(46, y + 26, n.sub().chars(), TEXT_DIM, Font::Ui12, right);
            if !selected {
                continue;
            }
            if let Some(r) = self.password_rect(state) {
                let focused = self.focus == Focus::Password;
                c.round_rect(r.x, r.y, r.w, r.h, 4, FIELD, FIELD, 255);
                let edge = if focused { ACCENT } else { MENU_BORDER };
                c.round_outline(r.x, r.y, r.w, r.h, 4, edge, 255);
                if focused {
                    c.round_rect(r.x + 1, r.y + r.h - 2, r.w - 2, 2, 0, ACCENT, ACCENT, 255);
                }
                if self.pass_len == 0 {
                    let t = "Enter the network password";
                    c.text(r.x + 10, r.y + 9, t.chars(), TEXT_DIM, Font::Ui12, r.x + r.w - 8);
                } else {
                    for k in 0..self.pass_len as i64 {
                        let dx = r.x + 12 + k * 10;
                        if dx + 6 < r.x + r.w - 8 {
                            c.round_rect(dx, r.y + 13, 6, 6, 3, TEXT, TEXT, 255);
                        }
                    }
                }
            }
            if let Some(r) = self.primary_rect(state) {
                let label = if n.connected { "Disconnect" } else { "Connect" };
                button(&mut c, r, label, true, self.focus == Focus::Primary);
            }
            if let Some(r) = self.forget_rect(state) {
                button(&mut c, r, "Forget", false, self.focus == Focus::Forget);
            }
        }
        let foot = h - FOOT - 4;
        c.round_rect(1, foot, W - 2, 1, 0, MENU_BORDER, MENU_BORDER, 255);
        let y = foot + 13;
        match self.local {
            Some(t) => {
                c.text(16, y, t.chars(), TEXT_DIM, Font::Ui12, right);
            }
            None if state.status_len > 0 => {
                let t = char::decode_utf16(state.status().iter().copied())
                    .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER));
                c.text(16, y, t, TEXT_DIM, Font::Ui12, right);
            }
            None if state.count == 0 => {
                c.text(16, y, "No networks in range".chars(), TEXT_DIM, Font::Ui12, right);
            }
            None => {}
        }
        Some(c)
    }
}

/// A button: the accent's for the first action, else light and outlined;
/// the focus a dark ring outside it.
fn button(c: &mut Canvas, r: Rect, label: &str, primary: bool, focused: bool) {
    if focused {
        c.round_rect(r.x - 3, r.y - 3, r.w + 6, r.h + 6, 7, TEXT, TEXT, 255);
        c.round_rect(r.x - 1, r.y - 1, r.w + 2, r.h + 2, 5, SELECTED, SELECTED, 255);
    }
    let (fill, ink) = if primary { (ACCENT, 0x00ff_ffff) } else { (BUTTON_FILL, TEXT) };
    c.round_rect(r.x, r.y, r.w, r.h, 4, fill, fill, 255);
    if !primary {
        c.round_outline(r.x, r.y, r.w, r.h, 4, MENU_BORDER, 255);
    }
    let w = Font::Ui12.measure(label.chars());
    let y = r.y + (r.h - Font::Ui12.height()) / 2;
    c.text(r.x + (r.w - w) / 2, y, label.chars(), ink, Font::Ui12, r.x + r.w);
}

/// The bars, 16 x 16 at (x, y): four rising bars (3 pixels wide, 1
/// apart, 4 to 13 high), `bars` of them lit; with `present` false (no
/// connection) all dim and a small cross over the first two.
pub fn bars_icon(c: &mut Canvas, x: i64, y: i64, bars: u8, present: bool) {
    for k in 0..4i64 {
        let h = 4 + 3 * k;
        let lit = present && k < i64::from(bars);
        let color = if lit { TEXT } else { UNLIT };
        c.round_rect(x + 1 + 4 * k, y + 16 - h, 3, h, 0, color, color, 255);
    }
    if !present {
        // The cross: a 5 x 5 X at the top left.
        for i in 0..5 {
            c.put(x + 1 + i, y + 1 + i, TEXT, 255);
            c.put(x + 5 - i, y + 1 + i, TEXT, 255);
        }
    }
}

/// A key as a pass-phrase character (a US layout; `shift` held), if it
/// is one.
pub fn typed(vk: u8, shift: bool) -> Option<u8> {
    const SHIFTED_DIGITS: &[u8; 10] = b")!@#$%^&*(";
    Some(match vk {
        b'A'..=b'Z' => {
            if shift {
                vk
            } else {
                vk.to_ascii_lowercase()
            }
        }
        b'0'..=b'9' => {
            if shift {
                SHIFTED_DIGITS[usize::from(vk - b'0')]
            } else {
                vk
            }
        }
        0x20 => b' ',
        _ => {
            let (plain, shifted) = match vk {
                0xba => (b';', b':'),
                0xbb => (b'=', b'+'),
                0xbc => (b',', b'<'),
                0xbd => (b'-', b'_'),
                0xbe => (b'.', b'>'),
                0xbf => (b'/', b'?'),
                0xc0 => (b'`', b'~'),
                0xdb => (b'[', b'{'),
                0xdc => (b'\\', b'|'),
                0xdd => (b']', b'}'),
                0xde => (b'\'', b'"'),
                _ => return None,
            };
            if shift { shifted } else { plain }
        }
    })
}

/// The password the flyout took, waiting for (or given to) the `gala
/// wifi connect` process it started: that process's id once it is known.
pub struct Secret {
    pub ssid: Ssid,
    pass: [u8; PASS_MAX],
    len: usize,
    pub pid: Option<u64>,
}

impl Drop for Secret {
    fn drop(&mut self) {
        self.pass.zeroize();
    }
}

impl Secret {
    pub fn take_from(f: &mut Flyout, ssid: Ssid) -> Secret {
        let mut s = Secret { ssid, pass: [0; PASS_MAX], len: 0, pid: None };
        s.len = f.take_password(&mut s.pass);
        s
    }

    /// Hands the password to process `pid` asking for `ssid`: its UTF-16
    /// pushed onto `out`; None (and nothing pushed) for another process
    /// or network.
    pub fn give(&self, pid: u64, ssid: &[u16], out: &mut alloc::vec::Vec<u8>) -> Option<()> {
        if self.pid != Some(pid) || self.ssid.as_units() != ssid {
            return None;
        }
        for &b in &self.pass[..self.len] {
            out.try_extend_from_slice(&u16::from(b).to_le_bytes()).ok()?;
        }
        Some(())
    }
}

/// What the flyout asked to be run: `gala wifi <op> ...` as the boot
/// user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Scan,
    Connect,
    /// Connect with the password the flyout holds (`Secret`).
    ConnectWithPassword,
    Disconnect,
    Forget,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub op: Op,
    pub ssid: Ssid,
}

impl Request {
    /// `gala`'s arguments, in `buf`: the SSID quoted as
    /// CommandLineToArgvW reads it back. None when it does not fit.
    pub fn args<'a>(&self, buf: &'a mut [u8]) -> Option<&'a str> {
        let mut n = 0;
        let mut put = |bytes: &[u8], n: &mut usize| -> Option<()> {
            buf.get_mut(*n..*n + bytes.len())?.copy_from_slice(bytes);
            *n += bytes.len();
            Some(())
        };
        let verb: &[u8] = match self.op {
            Op::Scan => b"wifi scan",
            Op::Connect | Op::ConnectWithPassword => b"wifi connect ",
            Op::Disconnect => b"wifi disconnect",
            Op::Forget => b"wifi forget ",
        };
        put(verb, &mut n)?;
        if matches!(self.op, Op::Connect | Op::ConnectWithPassword | Op::Forget) {
            put(b"\"", &mut n)?;
            let mut slashes = 0;
            for ch in self.ssid.chars() {
                let mut tmp = [0u8; 4];
                match ch {
                    '\\' => slashes += 1,
                    '"' => {
                        for _ in 0..slashes + 1 {
                            put(b"\\", &mut n)?;
                        }
                        slashes = 0;
                    }
                    _ => slashes = 0,
                }
                put(ch.encode_utf8(&mut tmp).as_bytes(), &mut n)?;
            }
            for _ in 0..slashes {
                put(b"\\", &mut n)?;
            }
            put(b"\"", &mut n)?;
        }
        if self.op == Op::ConnectWithPassword {
            put(b" --password-from-flyout", &mut n)?;
        }
        core::str::from_utf8(&buf[..n]).ok()
    }
}

/// What the flyout did, for the log the free functions write (a
/// `Desktop` method must not log: host tests build without the console).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Logged {
    Opened(usize),
    Closed,
    Asked(Request),
    Refused(&'static str),
}

const LOG_MAX: usize = 8;

/// The desktop's Wi-Fi: the agent and what it said, the flyout, the
/// password waiting for its process, and what the flyout asked to run.
pub struct Wifi {
    log: [Option<Logged>; LOG_MAX],
    /// The agent's process id (the only one whose WifiState is taken).
    pub agent: Option<u64>,
    /// What it said; None (or not `present`): no icon.
    pub state: Option<State>,
    pub flyout: Option<Flyout>,
    /// The flyout's rectangle when last drawn (its damage when it
    /// changes size or goes).
    pub drawn: Option<Rect>,
    pub secret: Option<Secret>,
    pub launch: Option<Request>,
}

impl Wifi {
    pub const fn new() -> Wifi {
        Wifi {
            log: [None; LOG_MAX],
            agent: None,
            state: None,
            flyout: None,
            drawn: None,
            secret: None,
            launch: None,
        }
    }

    /// Notes `what` for the log (the oldest goes when it is full).
    pub fn note(&mut self, what: Logged) {
        if self.log[LOG_MAX - 1].is_some() {
            self.log.copy_within(1.., 0);
            self.log[LOG_MAX - 1] = None;
        }
        if let Some(slot) = self.log.iter_mut().find(|l| l.is_none()) {
            *slot = Some(what);
        }
    }

    /// What was noted since last asked, oldest first.
    pub fn take_log(&mut self) -> [Option<Logged>; LOG_MAX] {
        core::mem::replace(&mut self.log, [None; LOG_MAX])
    }

    /// The icon is shown: an agent said there is an adapter.
    pub fn shown(&self) -> Option<&State> {
        self.state.as_ref().filter(|s| s.present)
    }
}

impl Default for Wifi {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    const SIM: &str = "wifi\t1\t1\t4\t90\tgala-wpa2\nstatus\t\nnet\t4\t90\tcsl\tgala-wpa2\nnet\t3\t66\tl\tgala-wpa3\nnet\t2\t52\t\tgala-open\n";

    #[test]
    fn the_agent_s_message() {
        let s = State::parse(&w(SIM)).unwrap();
        assert!(s.present && s.is_connected());
        assert_eq!((s.bars, s.quality, s.count), (4, 90, 3));
        assert_eq!(s.connected.as_units(), w("gala-wpa2").as_slice());
        let n = s.nets();
        assert!(n[0].connected && n[0].saved && n[0].secured);
        assert!(n[1].needs_password() && !n[0].needs_password() && !n[2].needs_password());
        assert_eq!(n[2].sub(), "Open");
        assert_eq!(State::parse(&w("wifi\t2\t1\t0\t0\t\n")), Err(NtStatus::INVALID_PARAMETER));
        assert_eq!(State::parse(&w("nope")), Err(NtStatus::INVALID_PARAMETER));
        let none = State::parse(&w("wifi\t1\t0\t0\t0\t\nstatus\t\n")).unwrap();
        assert!(!none.present && none.count == 0);
        let st = State::parse(&w("wifi\t1\t1\t0\t0\t\nstatus\tConnecting to x...\n")).unwrap();
        assert_eq!(st.status(), w("Connecting to x...").as_slice());
    }

    #[test]
    fn keys_select_type_and_connect() {
        let s = State::parse(&w(SIM)).unwrap();
        let mut f = Flyout::new(&s);
        assert_eq!(f.selected, 0);
        // Enter on the connected network: Disconnect.
        let ssid = s.nets()[0].ssid;
        assert_eq!(f.key(&s, 0x0d, true, false), Some(Act::Disconnect { ssid }));
        // Down to gala-wpa3; Enter moves to its password box.
        assert_eq!(f.key(&s, 0x28, true, false), None);
        assert_eq!(f.selected, 1);
        assert_eq!(f.key(&s, 0x0d, true, false), None);
        assert_eq!(f.focus, Focus::Password);
        for vk in *b"SHORT" {
            f.key(&s, vk, true, false);
        }
        assert_eq!(
            f.key(&s, 0x0d, true, false),
            Some(Act::Refused("A Wi-Fi password is 8 to 63 characters"))
        );
        assert_eq!(f.password_len(), 0, "a refused password is wiped");
        for vk in *b"GALA" {
            f.key(&s, vk, true, false);
        }
        f.key(&s, 0xbd, true, false);
        for vk in *b"WPA3" {
            f.key(&s, vk, true, vk == b'W');
        }
        f.key(&s, 0x08, true, false);
        f.key(&s, b'3', true, false);
        let ssid = s.nets()[1].ssid;
        assert_eq!(f.key(&s, 0x0d, true, false), Some(Act::Connect { ssid, password: true }));
        let mut got = [0u8; PASS_MAX];
        let n = f.take_password(&mut got);
        assert_eq!(&got[..n], b"gala-Wpa3");
        assert_eq!(f.password_len(), 0);
        // An open network connects at once; Esc closes.
        f.key(&s, 0x28, true, false);
        let ssid = s.nets()[2].ssid;
        assert_eq!(f.key(&s, 0x0d, true, false), Some(Act::Connect { ssid, password: false }));
        assert_eq!(f.key(&s, 0x1b, true, false), Some(Act::Close));
        assert_eq!(f.key(&s, 0x0d, false, false), None, "a release does nothing");
    }

    #[test]
    fn tab_moves_between_the_list_and_the_buttons() {
        let s = State::parse(&w(SIM)).unwrap();
        let mut f = Flyout::new(&s);
        f.key(&s, 0x09, true, false);
        assert_eq!(f.focus, Focus::Primary);
        f.key(&s, 0x09, true, false);
        assert_eq!(f.focus, Focus::Forget, "gala-wpa2 is saved");
        let ssid = s.nets()[0].ssid;
        assert_eq!(f.key(&s, 0x20, true, false), Some(Act::Forget { ssid }));
        f.key(&s, 0x09, true, true);
        assert_eq!(f.focus, Focus::Primary, "Shift+Tab goes back");
        f.key(&s, 0x28, true, false);
        assert_eq!(f.focus, Focus::List, "another network: the list has it");
        f.key(&s, 0x09, true, false);
        assert_eq!(f.focus, Focus::Password);
    }

    #[test]
    fn the_selection_follows_its_network() {
        let s = State::parse(&w(SIM)).unwrap();
        let mut f = Flyout::new(&s);
        f.key(&s, 0x28, true, false);
        f.key(&s, 0x0d, true, false);
        assert_eq!(f.focus, Focus::Password);
        // gala-wpa3 connected: first, and no password box any more.
        let now = "wifi\t1\t1\t3\t66\tgala-wpa3\nstatus\tConnected to gala-wpa3\nnet\t3\t66\tcsl\tgala-wpa3\nnet\t4\t90\tsl\tgala-wpa2\nnet\t2\t52\t\tgala-open\n";
        let s2 = State::parse(&w(now)).unwrap();
        f.follow(&s2);
        assert_eq!((f.selected, f.focus), (0, Focus::List));
        let ssid = s2.nets()[0].ssid;
        assert_eq!(f.key(&s2, 0x0d, true, false), Some(Act::Disconnect { ssid }));
    }

    #[test]
    fn a_wrong_password_gives_the_box_back() {
        let s = State::parse(&w(SIM)).unwrap();
        let mut f = Flyout::new(&s);
        f.key(&s, 0x28, true, false);
        f.key(&s, 0x0d, true, false);
        for vk in *b"WRONGPASS" {
            f.key(&s, vk, true, false);
        }
        let ssid = s.nets()[1].ssid;
        assert_eq!(f.key(&s, 0x0d, true, false), Some(Act::Connect { ssid, password: true }));
        f.take_password(&mut [0u8; PASS_MAX]);
        // While gala connects, gala-wpa3 is saved (no box); the attempt
        // fails and its profile goes: the box again, with the focus.
        let saved = "wifi\t1\t0\t0\t0\t\nstatus\tConnecting to gala-wpa3...\nnet\t4\t90\tsl\tgala-wpa2\nnet\t3\t66\tsl\tgala-wpa3\nnet\t2\t52\t\tgala-open\n";
        let s2 = State::parse(&w(saved)).unwrap();
        f.follow(&s2);
        assert_eq!((f.selected, f.focus), (1, Focus::List));
        let failed = "wifi\t1\t0\t0\t0\t\nstatus\tCouldn't connect to gala-wpa3: wrong password\nnet\t4\t90\tsl\tgala-wpa2\nnet\t3\t66\tl\tgala-wpa3\nnet\t2\t52\t\tgala-open\n";
        let s3 = State::parse(&w(failed)).unwrap();
        f.follow(&s3);
        assert_eq!((f.selected, f.focus), (1, Focus::Password));
        for vk in *b"RIGHTPASS" {
            f.key(&s3, vk, true, false);
        }
        assert_eq!(f.key(&s3, 0x0d, true, false), Some(Act::Connect { ssid, password: true }));
    }

    #[test]
    fn clicks_on_rows_and_buttons() {
        let s = State::parse(&w(SIM)).unwrap();
        let mut f = Flyout::new(&s);
        // The second row, under the first (which is open: buttons).
        let y = HEAD + ROW_H + BUTTONS_H + 10;
        assert_eq!(f.part_at(&s, 100, y), Part::Row(1));
        assert_eq!(f.pointer(&s, 100, y, true, true), None);
        assert_eq!(f.selected, 1);
        let p = f.password_rect(&s).unwrap();
        assert_eq!(f.part_at(&s, p.x + 5, p.y + 5), Part::Password);
        let b = f.primary_rect(&s).unwrap();
        assert_eq!(f.pointer(&s, b.x + 5, b.y + 5, true, false), None);
        assert_eq!(f.pointer(&s, b.x + 5, b.y + 5, false, true), None, "the box is empty: to it");
        assert_eq!(f.focus, Focus::Password);
        assert!(f.forget_rect(&s).is_none(), "gala-wpa3 is not saved");
    }

    #[test]
    fn the_flyout_and_the_icon_are_drawn() {
        let s = State::parse(&w(SIM)).unwrap();
        let f = Flyout::new(&s);
        let c = f.render(&s).unwrap();
        assert_eq!(c.h, f.height(&s));
        assert_eq!(f.height(&s), HEAD + 3 * ROW_H + BUTTONS_H + FOOT + 4);
        assert_eq!(c.get(W - 3, HEAD + 2 * ROW_H + BUTTONS_H + 20) & 0x00ff_ffff, MENU_COLOR);
        assert_eq!(c.get(W - 10, HEAD + 20) & 0x00ff_ffff, SELECTED, "the selected row");
        let b = f.primary_rect(&s).unwrap();
        assert_eq!(c.get(b.x + 3, b.y + 3) & 0x00ff_ffff, ACCENT);
        // The first row's bars: all four lit.
        assert_eq!(c.get(16 + 14, HEAD + 16 + 5) & 0x00ff_ffff, TEXT);
        let mut icon = Canvas::new(16, 16, 0).unwrap();
        bars_icon(&mut icon, 0, 0, 3, true);
        assert_eq!(icon.get(14, 8) & 0x00ff_ffff, UNLIT, "the fourth bar is not lit");
        assert_eq!(icon.get(10, 8) & 0x00ff_ffff, TEXT, "the third is");
        assert_eq!(icon.get(2, 14) & 0x00ff_ffff, TEXT);
    }

    #[test]
    fn requests_quote_the_ssid() {
        let mut buf = [0u8; 160];
        let ssid = Ssid::from_units(&w("My \"Home\"\\"));
        let r = Request { op: Op::ConnectWithPassword, ssid };
        assert_eq!(
            r.args(&mut buf),
            Some("wifi connect \"My \\\"Home\\\"\\\\\" --password-from-flyout")
        );
        let r = Request { op: Op::Scan, ssid: Ssid::EMPTY };
        assert_eq!(r.args(&mut buf), Some("wifi scan"));
        let r = Request { op: Op::Forget, ssid: Ssid::from_units(&w("gala-wpa2")) };
        assert_eq!(r.args(&mut buf), Some("wifi forget \"gala-wpa2\""));
    }

    #[test]
    fn the_secret_goes_to_its_process_alone() {
        let s = State::parse(&w(SIM)).unwrap();
        let mut f = Flyout::new(&s);
        f.key(&s, 0x28, true, false);
        f.key(&s, 0x0d, true, false);
        for vk in *b"PASSWORD1" {
            f.key(&s, vk, true, false);
        }
        let ssid = s.nets()[1].ssid;
        let mut secret = Secret::take_from(&mut f, ssid);
        let mut out = Vec::new();
        assert!(secret.give(7, ssid.as_units(), &mut out).is_none(), "no process yet");
        secret.pid = Some(7);
        assert!(secret.give(8, ssid.as_units(), &mut out).is_none(), "another process");
        assert!(secret.give(7, &w("gala-wpa2"), &mut out).is_none(), "another network");
        assert!(secret.give(7, ssid.as_units(), &mut out).is_some());
        assert_eq!(out, w("password1").iter().flat_map(|u| u.to_le_bytes()).collect::<Vec<u8>>());
    }
}
