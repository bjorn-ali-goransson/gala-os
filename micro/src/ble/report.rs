//! What a keyboard's reports look like: as much of USB HID 1.11's report
//! descriptor (over GATT: the Report Map) as it takes to find its keys and
//! its Caps Lock light. The map is read a piece at a time, so it is parsed
//! a byte at a time and never kept.

/// The keyboard's usage page, and the lights'.
const KEYS: u16 = 7;
const LIGHTS: u16 = 8;
const CAPS_LIGHT: u32 = 2;

const FIELDS: usize = 6;
const LENGTHS: usize = 8;
const DEPTH: usize = 2;

/// A row of equal items in an input report.
#[derive(Clone, Copy)]
struct Field {
    report: u8,
    /// Each item is the number of a key that is down; else a bit a key.
    array: bool,
    size: u8,
    count: u8,
    /// The first item's usage, and the value that means it.
    first: u8,
    low: u8,
    /// Its place in the report, in bits.
    at: u16,
}

/// How long the reports of one number are so far, in bits.
#[derive(Clone, Copy)]
struct Length {
    report: u8,
    input: u16,
    output: u16,
}

/// The Caps Lock light: its report, its bit, and the report's length in
/// bytes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Light {
    pub report: u8,
    pub at: u16,
    pub len: u8,
}

#[derive(Clone, Copy)]
struct Global {
    page: u16,
    size: u16,
    count: u16,
    report: u8,
    low: u32,
}

/// The usages before a main item.
#[derive(Clone, Copy)]
struct Local {
    first: Option<u32>,
    count: u16,
    /// Where among them the Caps Lock light is.
    caps: Option<u16>,
}

const GLOBAL: Global = Global { page: 0, size: 0, count: 0, report: 0, low: 0 };
const LOCAL: Local = Local { first: None, count: 0, caps: None };

pub struct Map {
    fields: [Field; FIELDS],
    used: usize,
    light: Option<(u8, u16)>,
    lengths: [Length; LENGTHS],
    reports: usize,
    // The parser's:
    /// The current item, and how much of its value is still to come.
    item: u8,
    left: u8,
    shift: u8,
    value: u32,
    /// Bytes of a long item to pass over; None: its length comes next.
    long: Option<u16>,
    global: Global,
    stack: [Global; DEPTH],
    depth: usize,
    local: Local,
    /// Something in it had no room, or is not understood.
    pub gap: Option<&'static str>,
}

/// The keys that are down, as a report says.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Down {
    /// Left Ctrl, Shift, Alt, GUI, then the right ones, from bit 0.
    pub modifiers: u8,
    pub keys: [u8; 6],
}

impl Down {
    fn add(&mut self, usage: u8) {
        if (0xe0..=0xe7).contains(&usage) {
            self.modifiers |= 1 << (usage - 0xe0);
        } else if usage != 0
            && !self.keys.contains(&usage)
            && let Some(free) = self.keys.iter_mut().find(|k| **k == 0)
        {
            *free = usage;
        }
    }
}

fn bits(data: &[u8], at: usize, size: usize) -> u32 {
    let bit = |n: usize| data.get(n / 8).map_or(0, |b| u32::from(b >> (n % 8) & 1));
    (0..size).fold(0, |v, n| v | bit(at + n) << n)
}

impl Default for Map {
    fn default() -> Self {
        Self::new()
    }
}

impl Map {
    pub const fn new() -> Self {
        const FIELD: Field =
            Field { report: 0, array: false, size: 0, count: 0, first: 0, low: 0, at: 0 };
        Map {
            fields: [FIELD; FIELDS],
            used: 0,
            light: None,
            lengths: [Length { report: 0, input: 0, output: 0 }; LENGTHS],
            reports: 0,
            item: 0,
            left: 0,
            shift: 0,
            value: 0,
            long: Some(0),
            global: GLOBAL,
            stack: [GLOBAL; DEPTH],
            depth: 0,
            local: LOCAL,
            gap: None,
        }
    }

    /// The boot protocol's reports (HID 1.11, B.1).
    pub fn boot() -> Self {
        let mut map = Map::new();
        let field =
            Field { report: 0, array: false, size: 1, count: 8, first: 0xe0, low: 0, at: 0 };
        map.fields[0] = field;
        map.fields[1] = Field { array: true, size: 8, count: 6, first: 0, at: 16, ..field };
        map.used = 2;
        map.light = Some((0, 1));
        map.lengths[0] = Length { report: 0, input: 64, output: 8 };
        map.reports = 1;
        map
    }

    /// Whether the input reports of this number have keys.
    pub fn has_keys(&self, report: u8) -> bool {
        self.fields[..self.used].iter().any(|f| f.report == report)
    }

    pub fn is_keyboard(&self) -> bool {
        // Modifiers alone are no keyboard.
        self.fields[..self.used].iter().any(|f| f.first < 0xe0)
    }

    pub fn light(&self) -> Option<Light> {
        let (report, at) = self.light?;
        let length = self.lengths[..self.reports].iter().find(|l| l.report == report)?;
        let len = u8::try_from(length.output.div_ceil(8)).ok().filter(|&l| l <= 8)?;
        Some(Light { report, at, len })
    }

    /// The keys of an input report, or None if there are more down than it
    /// can say.
    pub fn decode(&self, report: u8, data: &[u8]) -> Option<Down> {
        let mut down = Down::default();
        for f in self.fields[..self.used].iter().filter(|f| f.report == report) {
            for n in 0..f.count {
                let at = usize::from(f.at) + usize::from(n) * usize::from(f.size);
                let value = bits(data, at, f.size.into());
                if !f.array {
                    if value != 0 {
                        down.add(f.first.saturating_add(n));
                    }
                    continue;
                }
                let Some(n) = value.checked_sub(f.low.into()) else { continue };
                match u8::try_from(n + u32::from(f.first)) {
                    // ErrorRollOver, POSTFail, ErrorUndefined.
                    Ok(1..=3) => return None,
                    Ok(usage) => down.add(usage),
                    Err(_) => {}
                }
            }
        }
        Some(down)
    }

    // --- The parser -------------------------------------------------------

    pub fn parse(&mut self, bytes: &[u8]) {
        bytes.iter().for_each(|&b| self.byte(b));
    }

    fn byte(&mut self, b: u8) {
        match self.long {
            None => {
                // The long item's length; its tag comes before the data.
                self.long = Some(u16::from(b) + 1);
                return;
            }
            Some(n) if n > 0 => {
                self.long = Some(n - 1);
                return;
            }
            _ => {}
        }
        if self.left == 0 {
            if b == 0xfe {
                self.long = None;
                return;
            }
            self.item = b;
            self.left = [0, 1, 2, 4][usize::from(b & 3)];
            (self.shift, self.value) = (0, 0);
        } else {
            self.value |= u32::from(b) << self.shift;
            self.shift += 8;
            self.left -= 1;
        }
        if self.left == 0 {
            self.done();
        }
    }

    fn done(&mut self) {
        let (value, short) = (self.value, self.value.min(0xffff) as u16);
        match self.item & 0xfc {
            0x80 => self.main(true),
            0x90 => self.main(false),
            // Feature, Collection, End Collection.
            0xb0 | 0xa0 | 0xc0 => self.local = LOCAL,
            0x04 => self.global.page = short,
            0x14 => self.global.low = value,
            0x74 => self.global.size = short,
            0x84 => self.global.report = value as u8,
            0x94 => self.global.count = short,
            0xa4 => match self.stack.get_mut(self.depth) {
                Some(place) => {
                    *place = self.global;
                    self.depth += 1;
                }
                None => self.gap = Some("a report map with a deeper stack"),
            },
            0xb4 => {
                if let Some(at) = self.depth.checked_sub(1) {
                    (self.global, self.depth) = (self.stack[at], at);
                }
            }
            // Usage, Usage Minimum: a long one brings its page.
            0x08 | 0x18 => {
                let l = &mut self.local;
                if value & 0xffff == CAPS_LIGHT {
                    l.caps = l.caps.or(Some(l.count));
                }
                l.first = l.first.or(Some(value));
                l.count = l.count.saturating_add(1);
            }
            // Usage Maximum: the ones since the minimum.
            0x28 => {
                let l = &mut self.local;
                let first = l.first.unwrap_or(0) & 0xffff;
                if l.count == 1 && (first..=value & 0xffff).contains(&CAPS_LIGHT) {
                    l.caps = Some((CAPS_LIGHT - first) as u16);
                }
            }
            _ => {}
        }
    }

    /// Input or Output.
    fn main(&mut self, input: bool) {
        let Global { page, size, count, report, low } = self.global;
        let local = core::mem::replace(&mut self.local, LOCAL);
        let known = self.lengths[..self.reports].iter().position(|l| l.report == report);
        let n = known.unwrap_or(self.reports);
        let Some(length) = self.lengths.get_mut(n) else {
            self.gap = Some("a report map with more reports");
            return;
        };
        if known.is_none() {
            *length = Length { report, input: 0, output: 0 };
            self.reports += 1;
        }
        let place = if input { &mut length.input } else { &mut length.output };
        let at = *place;
        *place = at.saturating_add(size.saturating_mul(count));
        let first = local.first.unwrap_or(0);
        let page = if first >> 16 != 0 { (first >> 16) as u16 } else { page };
        let (constant, array) = (self.value & 1 != 0, self.value & 2 == 0);
        if constant || size == 0 {
            return;
        }
        if page == LIGHTS && !input {
            if let Some(n) = local.caps.filter(|&n| !array && size == 1 && n < count) {
                self.light = self.light.or(Some((report, at.saturating_add(n))));
            }
        } else if page == KEYS && input {
            let readable = if array { size <= 16 && low <= 0xff } else { size == 1 };
            let (Ok(first), true) = (u8::try_from(first & 0xffff), readable) else {
                self.gap = Some("keys in a form that is not read");
                return;
            };
            let Some(field) = self.fields.get_mut(self.used) else {
                self.gap = Some("a report map with more fields of keys");
                return;
            };
            let (size, count) = (size as u8, count.min(255) as u8);
            *field = Field { report, array, size, count, first, low: low as u8, at };
            self.used += 1;
        }
    }
}
