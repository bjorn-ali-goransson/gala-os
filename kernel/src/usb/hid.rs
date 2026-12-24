//! HID reports (Device Class Definition for HID 1.11, HID Usage Tables)
//! turned into key presses and pointer moves: a boot-protocol keyboard's
//! 8-byte report diffed against the one before, and a mouse's report laid
//! out by its report descriptor (buttons, X, Y, wheel), or the boot
//! layout when the descriptor gives none of them. A pointer whose X and
//! Y are absolute (a tablet: QEMU's `usb-tablet`) gives positions over
//! its logical extents instead of moves. Report descriptors are read by
//! `walk`, which `parse_mouse` and the touch screens' `touch::parse`
//! share.
//!
//! Pure logic, so that it runs on the host (`tests`).

/// What a report meant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// A key (a usage of the Keyboard/Keypad page; the modifiers are
    /// 0xe0..=0xe7) went down or up.
    Key { usage: u8, down: bool },
    /// The pointer moved (dy screen-down), the buttons now held (1 left,
    /// 2 right, 4 middle), wheel notches (positive away from the user).
    Pointer { dx: i32, dy: i32, buttons: u8, dz: i32 },
    /// An absolute pointer (a tablet) is at (x, y), each over its
    /// device's extent as 0..=65535 (`normalize`), with these buttons and
    /// wheel notches.
    Absolute { x: u16, y: u16, buttons: u8, dz: i32 },
    /// A touch screen's contact `id` (the device's Contact Identifier)
    /// went down, moved or lifted at (x, y), each 0..=65535 over the
    /// screen (`touch::Tracker`).
    Touch { id: u32, x: u16, y: u16, phase: Phase },
}

/// What a touch contact did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Down,
    Move,
    Up,
}

/// `v` over `min..=max` as 0..=65535, rounded (clamped to the extent:
/// Microsoft's touch screen requirements take a value outside it as the
/// nearest bound).
pub fn normalize(v: i32, (min, max): (i32, i32)) -> u16 {
    if max <= min {
        return 0;
    }
    let span = i64::from(max) - i64::from(min);
    let at = (i64::from(v.clamp(min, max)) - i64::from(min)) * 65535;
    ((at + span / 2) / span) as u16
}

/// A field of a report: its bit offset (after the report ID byte), its
/// size in bits, and whether it is signed (its logical minimum below 0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Field {
    pub offset: u16,
    pub size: u8,
    pub signed: bool,
}

impl Field {
    /// The field's value in `data` (0 where the report is too short).
    pub fn get(&self, data: &[u8]) -> i32 {
        let mut v: u32 = 0;
        for i in 0..usize::from(self.size.min(32)) {
            let bit = usize::from(self.offset) + i;
            let set = data.get(bit / 8).is_some_and(|b| b >> (bit % 8) & 1 != 0);
            v |= u32::from(set) << i;
        }
        let size = u32::from(self.size.clamp(1, 32));
        if self.signed && size < 32 && v >> (size - 1) & 1 != 0 {
            (v | !0u32 << size) as i32
        } else {
            v as i32
        }
    }

    /// Writes `v` into the field in `data` (bits past its end are not
    /// written): a feature report the host sends.
    pub fn put(&self, data: &mut [u8], v: i32) {
        for i in 0..usize::from(self.size.min(32)) {
            let bit = usize::from(self.offset) + i;
            if let Some(b) = data.get_mut(bit / 8) {
                if (v as u32) >> i & 1 != 0 {
                    *b |= 1 << (bit % 8);
                } else {
                    *b &= !(1 << (bit % 8));
                }
            }
        }
    }
}

/// Where a mouse report keeps its buttons, moves and wheel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MouseLayout {
    /// The report's ID (its first byte) when the descriptor declares IDs.
    pub report_id: Option<u8>,
    /// Buttons 1 (left), 2 (right), 3 (middle).
    pub buttons: [Option<Field>; 3],
    pub x: Option<Field>,
    pub y: Option<Field>,
    pub wheel: Option<Field>,
    /// X's and Y's logical extents when they are absolute (a tablet):
    /// the reports are positions, not moves.
    pub absolute: Option<[(i32, i32); 2]>,
}

impl MouseLayout {
    /// The boot protocol's report: buttons in byte 0, X and Y signed
    /// bytes 1 and 2 (a wheel in byte 3 where the device sends one).
    pub fn boot() -> Self {
        let bit = |n: u16| Some(Field { offset: n, size: 1, signed: false });
        let byte = |n: u16| Some(Field { offset: n * 8, size: 8, signed: true });
        Self {
            report_id: None,
            buttons: [bit(0), bit(1), bit(2)],
            x: byte(1),
            y: byte(2),
            wheel: None,
            absolute: None,
        }
    }

    /// A report as a pointer event; `None` for another report ID's.
    pub fn decode(&self, report: &[u8]) -> Option<Event> {
        let data = match self.report_id {
            Some(id) => {
                let (&first, rest) = report.split_first()?;
                if first != id {
                    return None;
                }
                rest
            }
            None => report,
        };
        let get = |f: &Option<Field>| f.map_or(0, |f| f.get(data));
        let mut buttons = 0u8;
        for (i, b) in self.buttons.iter().enumerate() {
            if get(b) != 0 {
                buttons |= 1 << i;
            }
        }
        let dz = get(&self.wheel);
        Some(match self.absolute {
            Some([xr, yr]) => Event::Absolute {
                x: normalize(get(&self.x), xr),
                y: normalize(get(&self.y), yr),
                buttons,
                dz,
            },
            None => Event::Pointer { dx: get(&self.x), dy: get(&self.y), buttons, dz },
        })
    }
}

/// Why a report descriptor gave no mouse layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// An item runs past the descriptor's end.
    Truncated,
    /// Push or collections nested deeper than the parser keeps.
    TooDeep,
    /// A report longer than `MAX_REPORT_BITS` (Report Size times Report
    /// Count past what a field's bit offset can address).
    TooLarge,
    /// No X and Y of the Generic Desktop page in any input report.
    NoPointer,
    /// No touch screen collection (Digitizers page, Touch Screen) with
    /// contacts that have a tip switch, X and Y.
    NoTouch,
}

/// Which report a main item adds to (HID 1.11 6.2.2.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Main {
    Input,
    Output,
    Feature,
}

/// One data field of a report, as the descriptor declares it (`walk`):
/// a variable main item's field with its usage, and the global and
/// collection state it was declared in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Item {
    pub main: Main,
    /// The report ID in force (0 where the descriptor declares none).
    pub report_id: u8,
    pub field: Field,
    /// The usage's page and ID.
    pub page: u16,
    pub usage: u16,
    pub logical: (i32, i32),
    pub physical: (i32, i32),
    pub unit: u32,
    pub unit_exponent: i8,
    /// The main item's Relative flag (bit 2): moves, not positions.
    pub relative: bool,
    /// The top-level (application) collection's usage, page << 16 | ID.
    pub application: u32,
    /// The innermost collection's number (collections numbered in the
    /// descriptor's order from 1; 0 outside any) and how deep it is (1:
    /// the application collection itself).
    pub collection: u16,
    pub depth: u8,
}

#[derive(Clone, Copy, Default)]
struct Globals {
    page: u16,
    logical_min: i32,
    logical_max: i32,
    physical_min: i32,
    physical_max: i32,
    unit: u32,
    exponent: i8,
    size: u32,
    count: u32,
    report_id: u8,
}

const USAGES: usize = 16;
/// Report IDs whose fields `walk` counts the bit offsets of (per main
/// item kind).
const IDS: usize = 16;
const COLLECTIONS: usize = 8;
pub const PAGE_DESKTOP: u16 = 0x01;
pub const PAGE_BUTTON: u16 = 0x09;
pub const PAGE_DIGITIZER: u16 = 0x0d;
/// The longest report the parser lays out, in bits: a field's offset is
/// a u16 (`Field::offset`), so 8 KiB. A descriptor declaring a longer
/// one is refused (`ParseError::TooLarge`), and the interface with it.
const MAX_REPORT_BITS: u64 = 1 << 16;
const USAGE_X: u16 = 0x30;
const USAGE_Y: u16 = 0x31;
const USAGE_WHEEL: u16 = 0x38;

/// Walks report descriptor `desc` (HID 1.11 section 6.2.2) and hands
/// each data field of a variable main item to `f`, with its bit offset
/// in its report (each report ID's fields of each kind counted from 0,
/// after the ID byte), and whether the descriptor declares report IDs at
/// all (the second value: when it does, every report starts with its ID).
pub fn walk(desc: &[u8], mut f: impl FnMut(&Item)) -> Result<bool, ParseError> {
    let mut g = Globals::default();
    let mut stack = [Globals::default(); 4];
    let mut depth = 0;
    // Local items, cleared by each main item: explicit usages (page <<
    // 16 | id when an item gives 4 bytes), or a minimum..maximum range.
    let mut usages = [0u32; USAGES];
    let mut n_usages = 0;
    let (mut usage_min, mut usage_max) = (None::<u32>, None::<u32>);
    // Bit offsets per (kind, report ID) seen.
    let mut offsets = [(Main::Input, 0u8, 0u32); IDS];
    let mut ids = 0;
    let mut any_id = false;
    // Open collections' numbers; the application's usage.
    let mut open = [0u16; COLLECTIONS];
    let mut opened = 0usize;
    let mut numbered = 0u16;
    let mut application = 0u32;
    let mut at = 0;
    let full = |page: u16, size: usize, value: u32| {
        if size == 4 { value } else { u32::from(page) << 16 | (value & 0xffff) }
    };
    while at < desc.len() {
        let prefix = desc[at];
        if prefix == 0xfe {
            // A long item: its data size is the next byte.
            let len = usize::from(*desc.get(at + 1).ok_or(ParseError::Truncated)?);
            at += 3 + len;
            continue;
        }
        let size = match prefix & 3 {
            3 => 4,
            n => usize::from(n),
        };
        let data = desc.get(at + 1..at + 1 + size).ok_or(ParseError::Truncated)?;
        at += 1 + size;
        let mut value = 0u32;
        for (i, b) in data.iter().enumerate() {
            value |= u32::from(*b) << (8 * i);
        }
        let signed = match size {
            1 => i32::from(value as u8 as i8),
            2 => i32::from(value as u16 as i16),
            _ => value as i32,
        };
        let (kind, tag) = (prefix >> 2 & 3, prefix >> 4);
        match (kind, tag) {
            // Main: Input, Output, Feature.
            (0, 8) | (0, 9) | (0, 11) => {
                let main = match tag {
                    8 => Main::Input,
                    9 => Main::Output,
                    _ => Main::Feature,
                };
                let id = g.report_id;
                let slot = match offsets[..ids].iter().position(|(m, i, _)| *m == main && *i == id)
                {
                    Some(s) => s,
                    None if ids < offsets.len() => {
                        offsets[ids] = (main, id, 0);
                        ids += 1;
                        ids - 1
                    }
                    None => offsets.len() - 1,
                };
                let variable = value & 2 != 0;
                let constant = value & 1 != 0;
                // A logical maximum below the minimum is a device's
                // unsigned maximum written in too few bytes (0x25 0xff).
                let logical_max = if g.logical_max < g.logical_min && g.logical_min >= 0 {
                    g.logical_max & mask(g.size)
                } else {
                    g.logical_max
                };
                // The item's bits, bounded before any is walked: Report
                // Size and Count are 32-bit globals a device sets freely.
                let start = offsets[slot].2;
                let bits = u64::from(g.size) * u64::from(g.count);
                if u64::from(start) + bits > MAX_REPORT_BITS {
                    return Err(ParseError::TooLarge);
                }
                offsets[slot].2 = start + bits as u32;
                let fields =
                    if constant || !variable || g.size == 0 || g.size > 32 { 0 } else { g.count };
                for i in 0..fields {
                    let offset = start + i * g.size;
                    let usage = if n_usages > 0 {
                        Some(usages[(i as usize).min(n_usages - 1)])
                    } else {
                        usage_min
                            .and_then(|min| min.checked_add(i))
                            .filter(|u| usage_max.is_none_or(|max| *u <= max))
                    };
                    let Some(usage) = usage else { continue };
                    let Ok(offset) = u16::try_from(offset) else { continue };
                    f(&Item {
                        main,
                        report_id: id,
                        field: Field { offset, size: g.size as u8, signed: g.logical_min < 0 },
                        page: (usage >> 16) as u16,
                        usage: usage as u16,
                        logical: (g.logical_min, logical_max),
                        physical: (g.physical_min, g.physical_max),
                        unit: g.unit,
                        unit_exponent: g.exponent,
                        relative: value & 4 != 0,
                        application,
                        collection: if opened > 0 { open[opened - 1] } else { 0 },
                        depth: opened as u8,
                    });
                }
                n_usages = 0;
                (usage_min, usage_max) = (None, None);
            }
            // Main: Collection.
            (0, 10) => {
                if opened == open.len() {
                    return Err(ParseError::TooDeep);
                }
                numbered += 1;
                open[opened] = numbered;
                if opened == 0 {
                    application = if n_usages > 0 { usages[0] } else { 0 };
                }
                opened += 1;
                n_usages = 0;
                (usage_min, usage_max) = (None, None);
            }
            // Main: End Collection.
            (0, _) => {
                opened = opened.saturating_sub(1);
                n_usages = 0;
                (usage_min, usage_max) = (None, None);
            }
            (1, 0) => g.page = value as u16,
            (1, 1) => g.logical_min = signed,
            (1, 2) => g.logical_max = signed,
            (1, 3) => g.physical_min = signed,
            (1, 4) => g.physical_max = signed,
            (1, 5) => g.exponent = ((value as i8) << 4) >> 4,
            (1, 6) => g.unit = value,
            (1, 7) => g.size = value,
            (1, 8) => {
                g.report_id = value as u8;
                any_id = true;
            }
            (1, 9) => g.count = value,
            (1, 10) => {
                if depth == stack.len() {
                    return Err(ParseError::TooDeep);
                }
                stack[depth] = g;
                depth += 1;
            }
            (1, 11) => {
                if depth > 0 {
                    depth -= 1;
                    g = stack[depth];
                }
            }
            (1, _) => {}
            (2, 0) => {
                if n_usages < USAGES {
                    usages[n_usages] = full(g.page, size, value);
                    n_usages += 1;
                }
            }
            (2, 1) => usage_min = Some(full(g.page, size, value)),
            (2, 2) => usage_max = Some(full(g.page, size, value)),
            _ => {}
        }
    }
    Ok(any_id)
}

/// The low `bits` bits set (all for 32 or more).
fn mask(bits: u32) -> i32 {
    if bits >= 32 || bits == 0 { -1 } else { ((1u32 << bits) - 1) as i32 }
}

/// Lays out a mouse's input report from its report descriptor (HID 1.11
/// section 6.2.2): the fields of the first report ID that has X and Y.
/// X and Y absolute (the Relative flag clear) make it a tablet's.
pub fn parse_mouse(desc: &[u8]) -> Result<MouseLayout, ParseError> {
    let mut layouts = [(0u8, MouseLayout::default()); 8];
    let mut ids = 0;
    let any_id = walk(desc, |item| {
        if item.main != Main::Input {
            return;
        }
        let slot = match layouts[..ids].iter().position(|(i, _)| *i == item.report_id) {
            Some(s) => s,
            None if ids < layouts.len() => {
                layouts[ids] = (item.report_id, MouseLayout::default());
                ids += 1;
                ids - 1
            }
            None => return,
        };
        let l = &mut layouts[slot].1;
        let field = Some(item.field);
        match (item.page, item.usage) {
            (PAGE_BUTTON, 1..=3) => {
                let b = &mut l.buttons[usize::from(item.usage - 1)];
                if b.is_none() {
                    *b = field;
                }
            }
            (PAGE_DESKTOP, USAGE_X) if l.x.is_none() => {
                l.x = field;
                if !item.relative {
                    l.absolute = Some([item.logical, (0, 0)]);
                }
            }
            (PAGE_DESKTOP, USAGE_Y) if l.y.is_none() => {
                l.y = field;
                if let Some(a) = l.absolute.as_mut() {
                    a[1] = item.logical;
                }
            }
            (PAGE_DESKTOP, USAGE_WHEEL) if l.wheel.is_none() => l.wheel = field,
            _ => {}
        }
    })?;
    for (id, l) in &layouts[..ids] {
        if l.x.is_some() && l.y.is_some() {
            return Ok(MouseLayout { report_id: any_id.then_some(*id), ..*l });
        }
    }
    Err(ParseError::NoPointer)
}

/// A boot-protocol keyboard: each report (modifier bits, a reserved
/// byte, up to six usages held) against the one before.
#[derive(Clone, Copy, Debug, Default)]
pub struct Keyboard {
    modifiers: u8,
    keys: [u8; 6],
}

impl Keyboard {
    /// The presses and releases a report makes, in the order a typist's
    /// would: modifiers down, keys up, keys down, modifiers up (so shift+a
    /// gives a capital whatever one report carries).
    pub fn report(&mut self, report: &[u8], mut f: impl FnMut(Event)) {
        let Some(&modifiers) = report.first() else { return };
        let mut keys = [0u8; 6];
        for (i, k) in report.iter().skip(2).take(6).enumerate() {
            keys[i] = *k;
        }
        // ErrorRollOver (1) in every slot: too many keys; the modifiers
        // are still right, the keys are kept as they were.
        let rollover = keys.iter().any(|&k| (1..=3).contains(&k));
        let pressed = modifiers & !self.modifiers;
        let released = self.modifiers & !modifiers;
        for bit in 0..8 {
            if pressed & 1 << bit != 0 {
                f(Event::Key { usage: 0xe0 + bit, down: true });
            }
        }
        if !rollover {
            for &k in self.keys.iter().filter(|&&k| k > 3) {
                if !keys.contains(&k) {
                    f(Event::Key { usage: k, down: false });
                }
            }
            for &k in keys.iter().filter(|&&k| k > 3) {
                if !self.keys.contains(&k) {
                    f(Event::Key { usage: k, down: true });
                }
            }
            self.keys = keys;
        }
        for bit in 0..8 {
            if released & 1 << bit != 0 {
                f(Event::Key { usage: 0xe0 + bit, down: false });
            }
        }
        self.modifiers = modifiers;
    }
}

/// Set 1 scan codes of the Keyboard/Keypad page's usages 0x04..=0x65
/// (0: none; 0x80 marks an E0-prefixed, extended, code).
const SCAN: [u8; 0x62] = [
    // 0x04 a..z
    0x1e,
    0x30,
    0x2e,
    0x20,
    0x12,
    0x21,
    0x22,
    0x23,
    0x17,
    0x24,
    0x25,
    0x26,
    0x32,
    0x31,
    0x18,
    0x19,
    0x10,
    0x13,
    0x1f,
    0x14,
    0x16,
    0x2f,
    0x11,
    0x2d,
    0x15,
    0x2c,
    // 0x1e 1..9, 0
    0x02,
    0x03,
    0x04,
    0x05,
    0x06,
    0x07,
    0x08,
    0x09,
    0x0a,
    0x0b,
    // 0x28 enter, escape, backspace, tab, space, - = [ ] \ (non-US #) ; ' ` , . / caps lock
    0x1c,
    0x01,
    0x0e,
    0x0f,
    0x39,
    0x0c,
    0x0d,
    0x1a,
    0x1b,
    0x2b,
    0x2b,
    0x27,
    0x28,
    0x29,
    0x33,
    0x34,
    0x35,
    0x3a,
    // 0x3a F1..F12
    0x3b,
    0x3c,
    0x3d,
    0x3e,
    0x3f,
    0x40,
    0x41,
    0x42,
    0x43,
    0x44,
    0x57,
    0x58,
    // 0x46 print screen, scroll lock, pause (none: an E1 sequence)
    0x80 | 0x37,
    0x46,
    0,
    // 0x49 insert, home, page up, delete, end, page down, right, left, down, up
    0x80 | 0x52,
    0x80 | 0x47,
    0x80 | 0x49,
    0x80 | 0x53,
    0x80 | 0x4f,
    0x80 | 0x51,
    0x80 | 0x4d,
    0x80 | 0x4b,
    0x80 | 0x50,
    0x80 | 0x48,
    // 0x53 num lock, keypad / * - + enter 1..9 0 .
    0x45,
    0x80 | 0x35,
    0x37,
    0x4a,
    0x4e,
    0x80 | 0x1c,
    0x4f,
    0x50,
    0x51,
    0x4b,
    0x4c,
    0x4d,
    0x47,
    0x48,
    0x49,
    0x52,
    0x53,
    // 0x64 non-US \, application
    0x56,
    0x80 | 0x5d,
];

/// Set 1 scan codes of the modifiers 0xe0..=0xe7: left control, shift,
/// alt, GUI, right control, shift, alt, GUI.
const MODIFIERS: [u8; 8] =
    [0x1d, 0x2a, 0x38, 0x80 | 0x5b, 0x80 | 0x1d, 0x36, 0x80 | 0x38, 0x80 | 0x5c];

/// A Keyboard/Keypad usage as its set 1 scan code and whether it is
/// extended (E0); `None` for one with no set 1 code here.
pub fn scan_code(usage: u8) -> Option<(u8, bool)> {
    let code = match usage {
        0x04..=0x65 => SCAN[usize::from(usage - 4)],
        0xe0..=0xe7 => MODIFIERS[usize::from(usage - 0xe0)],
        _ => 0,
    };
    (code != 0).then_some((code & 0x7f, code & 0x80 != 0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    fn events(k: &mut Keyboard, report: &[u8]) -> Vec<Event> {
        let mut out = Vec::new();
        k.report(report, |e| out.push(e));
        out
    }

    fn key(usage: u8, down: bool) -> Event {
        Event::Key { usage, down }
    }

    #[test]
    fn keyboard_reports_are_diffed() {
        let mut k = Keyboard::default();
        assert_eq!(events(&mut k, &[0, 0, 4, 0, 0, 0, 0, 0]), [key(4, true)]);
        assert_eq!(events(&mut k, &[0, 0, 4, 5, 0, 0, 0, 0]), [key(5, true)]);
        assert_eq!(events(&mut k, &[0, 0, 5, 0, 0, 0, 0, 0]), [key(4, false)]);
        assert_eq!(events(&mut k, &[0; 8]), [key(5, false)]);
        assert_eq!(events(&mut k, &[0; 8]), []);
    }

    #[test]
    fn modifiers_wrap_the_keys() {
        // Shift and a in one report, then both released in one.
        let mut k = Keyboard::default();
        assert_eq!(events(&mut k, &[2, 0, 4, 0, 0, 0, 0, 0]), [key(0xe1, true), key(4, true)]);
        assert_eq!(events(&mut k, &[0; 8]), [key(4, false), key(0xe1, false)]);
    }

    #[test]
    fn rollover_keeps_the_keys() {
        let mut k = Keyboard::default();
        events(&mut k, &[0, 0, 4, 0, 0, 0, 0, 0]);
        assert_eq!(events(&mut k, &[1, 0, 1, 1, 1, 1, 1, 1]), [key(0xe0, true)]);
        assert_eq!(events(&mut k, &[1, 0, 0, 0, 0, 0, 0, 0]), [key(4, false)]);
    }

    #[test]
    fn usages_become_scan_codes() {
        assert_eq!(scan_code(0x04), Some((0x1e, false))); // a
        assert_eq!(scan_code(0x1d), Some((0x2c, false))); // z
        assert_eq!(scan_code(0x27), Some((0x0b, false))); // 0
        assert_eq!(scan_code(0x28), Some((0x1c, false))); // enter
        assert_eq!(scan_code(0x39), Some((0x3a, false))); // caps lock
        assert_eq!(scan_code(0x45), Some((0x58, false))); // F12
        assert_eq!(scan_code(0x48), None); // pause
        assert_eq!(scan_code(0x4f), Some((0x4d, true))); // right
        assert_eq!(scan_code(0x52), Some((0x48, true))); // up
        assert_eq!(scan_code(0x58), Some((0x1c, true))); // keypad enter
        assert_eq!(scan_code(0x63), Some((0x53, false))); // keypad .
        assert_eq!(scan_code(0x65), Some((0x5d, true))); // application
        assert_eq!(scan_code(0xe1), Some((0x2a, false))); // left shift
        assert_eq!(scan_code(0xe6), Some((0x38, true))); // right alt
        assert_eq!(scan_code(0x66), None);
    }

    /// A wheel mouse's descriptor as devices commonly declare it: three
    /// buttons and 5 bits of padding, then X, Y and wheel signed bytes.
    const WHEEL_MOUSE: &[u8] = &[
        0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x09, 0x01, 0xa1, 0x00, 0x05, 0x09, 0x19, 0x01, 0x29,
        0x03, 0x15, 0x00, 0x25, 0x01, 0x95, 0x03, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x05,
        0x81, 0x01, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x09, 0x38, 0x15, 0x81, 0x25, 0x7f, 0x75,
        0x08, 0x95, 0x03, 0x81, 0x06, 0xc0, 0xc0,
    ];

    #[test]
    fn a_wheel_mouse_is_laid_out() {
        let l = parse_mouse(WHEEL_MOUSE).unwrap();
        let f = |offset, size, signed| Some(Field { offset, size, signed });
        assert_eq!(l.report_id, None);
        assert_eq!(l.buttons, [f(0, 1, false), f(1, 1, false), f(2, 1, false)]);
        assert_eq!((l.x, l.y, l.wheel), (f(8, 8, true), f(16, 8, true), f(24, 8, true)));
        assert_eq!(
            l.decode(&[0b101, 0xfe, 3, 0xff]),
            Some(Event::Pointer { dx: -2, dy: 3, buttons: 0b101, dz: -1 })
        );
    }

    #[test]
    fn report_ids_and_wide_fields() {
        // Report 2 a keyboard-ish constant, report 1 the pointer: buttons
        // 1..5 as a range, 12-bit X and Y, an 8-bit wheel.
        let desc: &[u8] = &[
            0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x85, 0x02, 0x75, 0x08, 0x95, 0x01, 0x81, 0x01,
            0x85, 0x01, 0x05, 0x09, 0x19, 0x01, 0x29, 0x05, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01,
            0x95, 0x05, 0x81, 0x02, 0x75, 0x03, 0x95, 0x01, 0x81, 0x03, 0x05, 0x01, 0x09, 0x30,
            0x09, 0x31, 0x16, 0x01, 0xf8, 0x26, 0xff, 0x07, 0x75, 0x0c, 0x95, 0x02, 0x81, 0x06,
            0x09, 0x38, 0x15, 0x81, 0x25, 0x7f, 0x75, 0x08, 0x95, 0x01, 0x81, 0x06, 0xc0,
        ];
        let l = parse_mouse(desc).unwrap();
        assert_eq!(l.report_id, Some(1));
        assert_eq!(l.x, Some(Field { offset: 8, size: 12, signed: true }));
        assert_eq!(l.y, Some(Field { offset: 20, size: 12, signed: true }));
        assert_eq!(l.wheel, Some(Field { offset: 32, size: 8, signed: true }));
        // X -5 (0xffb), Y 300 (0x12c), the right button, wheel +1.
        let report = [1, 0b10, 0xfb, 0xcf, 0x12, 1];
        assert_eq!(l.decode(&report), Some(Event::Pointer { dx: -5, dy: 300, buttons: 2, dz: 1 }));
        assert_eq!(l.decode(&[2, 0, 0, 0, 0, 0]), None);
    }

    /// Report Size and Report Count are 32-bit globals: a descriptor
    /// that declares a report larger than a field offset can address (u16
    /// bits) is refused rather than walked field by field.
    #[test]
    fn oversized_reports_are_refused() {
        // Report Size 0xffffffff, Report Count 2, Input (Constant).
        let desc = [0x77, 0xff, 0xff, 0xff, 0xff, 0x95, 0x02, 0x81, 0x01];
        assert_eq!(parse_mouse(&desc), Err(ParseError::TooLarge));
        // Report Size 1, Report Count 0xffffffff, Input (Data, Variable).
        let desc = [0x75, 0x01, 0x97, 0xff, 0xff, 0xff, 0xff, 0x81, 0x02];
        assert_eq!(parse_mouse(&desc), Err(ParseError::TooLarge));
        // Report Size 0 and a huge count: no bits, no fields.
        let desc = [0x75, 0x00, 0x97, 0xff, 0xff, 0xff, 0xff, 0x81, 0x02];
        assert_eq!(parse_mouse(&desc), Err(ParseError::NoPointer));
        // A usage range at the top of the 32-bit usage space.
        let desc = [0x1b, 0xfe, 0xff, 0xff, 0xff, 0x75, 0x08, 0x95, 0x04, 0x81, 0x02];
        assert_eq!(parse_mouse(&desc), Err(ParseError::NoPointer));
    }

    #[test]
    fn descriptors_without_a_pointer_are_refused() {
        assert_eq!(
            parse_mouse(&[0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0xc0]),
            Err(ParseError::NoPointer)
        );
        assert_eq!(parse_mouse(&[0x05, 0x01, 0x26, 0xff]), Err(ParseError::Truncated));
    }

    /// A tablet's descriptor, written for this test from HID 1.11's
    /// items: five buttons, X and Y absolute over 0..=4095 (16 bits each),
    /// a relative wheel.
    const TABLET: &[u8] = &[
        0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x09, 0x01, 0xa1, 0x00, 0x05, 0x09, 0x19, 0x01, 0x29,
        0x05, 0x15, 0x00, 0x25, 0x01, 0x95, 0x05, 0x75, 0x01, 0x81, 0x02, 0x95, 0x03, 0x81, 0x01,
        0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x00, 0x26, 0xff, 0x0f, 0x75, 0x10, 0x95, 0x02,
        0x81, 0x02, 0x09, 0x38, 0x15, 0x81, 0x25, 0x7f, 0x75, 0x08, 0x95, 0x01, 0x81, 0x06, 0xc0,
        0xc0,
    ];

    #[test]
    fn a_tablet_reports_positions() {
        let l = parse_mouse(TABLET).unwrap();
        assert_eq!(l.absolute, Some([(0, 4095), (0, 4095)]));
        assert_eq!(l.x, Some(Field { offset: 8, size: 16, signed: false }));
        // The left button at X 4095 (the right edge), Y 0x800 (just past
        // the middle), a notch towards the user.
        assert_eq!(
            l.decode(&[1, 0xff, 0x0f, 0x00, 0x08, 0xff]),
            Some(Event::Absolute { x: 65535, y: 32776, buttons: 1, dz: -1 })
        );
    }

    #[test]
    fn positions_are_normalized_and_clamped() {
        assert_eq!(normalize(0, (0, 0x7fff)), 0);
        assert_eq!(normalize(0x7fff, (0, 0x7fff)), 65535);
        assert_eq!(normalize(-5, (0, 100)), 0);
        assert_eq!(normalize(500, (0, 100)), 65535);
        assert_eq!(normalize(50, (0, 100)), 32768);
        assert_eq!(normalize(0, (-100, 100)), 32768);
        assert_eq!(normalize(3, (3, 3)), 0);
    }

    #[test]
    fn an_unsigned_maximum_in_one_byte() {
        // Logical 0..0xff written `0x25 0xff` (-1 as the item says).
        let desc: &[u8] = &[
            0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x00, 0x25, 0xff,
            0x75, 0x08, 0x95, 0x02, 0x81, 0x02, 0xc0,
        ];
        let mut seen = std::vec::Vec::new();
        walk(desc, |i| seen.push(i.logical)).unwrap();
        assert_eq!(seen, [(0, 255), (0, 255)]);
    }

    #[test]
    fn the_boot_layout() {
        let l = MouseLayout::boot();
        assert_eq!(
            l.decode(&[1, 5, 0xfb]),
            Some(Event::Pointer { dx: 5, dy: -5, buttons: 1, dz: 0 })
        );
    }
}
