//! Touch screens: a HID digitizer's report descriptor laid out
//! (`parse`), its reports gathered into frames (`Frames`, the parallel
//! and hybrid reporting modes), and frames turned into contacts that go
//! down, move and lift (`Tracker`), which is also what a virtio-input
//! multi-touch device's slots become (`input::virtio`).
//!
//! Sources (CLEAN_ROOM.md, THIRD_PARTY.md): the USB-IF's *Device Class
//! Definition for HID 1.11* and *HID Usage Tables* (the Digitizers page:
//! Touch Screen 0x04, Finger 0x22, Tip Switch 0x42, In Range 0x32,
//! Confidence 0x47, Contact Identifier 0x51, Contact Count 0x54, Contact
//! Count Maximum 0x55, Device Configuration 0x0e, Device Mode 0x52,
//! Device Identifier 0x53); Microsoft's touch screen documentation on
//! learn.microsoft.com ("Required HID Top-Level Collections", "Touchscreen
//! packet reporting modes", "Using Report Descriptors to Support
//! Capability Discovery"): a frame's first report carries the Contact
//! Count of the whole frame and the reports after it 0 (hybrid), or one
//! report carries every contact (parallel); a lifted contact is reported
//! once with its tip switch clear and then no more; Device Mode 2 is
//! "multiple input". The host tests' descriptors are Microsoft's
//! published samples.
//!
//! Pure logic, so that it runs on the host (`tests`).

use super::hid::{Event, Field, Item, Main, PAGE_DESKTOP, PAGE_DIGITIZER, ParseError, Phase};

/// Contacts a touch screen's layout keeps (a descriptor with more finger
/// collections has the rest ignored) and the tracker follows at once.
pub const MAX_CONTACTS: usize = 10;

const USAGE_TOUCH_SCREEN: u32 = (PAGE_DIGITIZER as u32) << 16 | 0x04;
const USAGE_CONFIGURATION: u32 = (PAGE_DIGITIZER as u32) << 16 | 0x0e;
const TIP: u16 = 0x42;
const IN_RANGE: u16 = 0x32;
const CONFIDENCE: u16 = 0x47;
const CONTACT_ID: u16 = 0x51;
const CONTACT_COUNT: u16 = 0x54;
const CONTACT_COUNT_MAX: u16 = 0x55;
const DEVICE_MODE: u16 = 0x52;
const DEVICE_ID: u16 = 0x53;
/// Device Mode's "multiple input" (Microsoft: 0 mouse, 1 single input).
pub const MODE_MULTI_INPUT: i32 = 2;

/// Where one contact's fields are in the input report.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Finger {
    pub tip: Option<Field>,
    pub in_range: Option<Field>,
    pub confidence: Option<Field>,
    pub id: Option<Field>,
    pub x: Option<Field>,
    pub y: Option<Field>,
    /// The collection it was declared in (`Item::collection`).
    collection: u16,
}

/// A feature report: its ID (0 for none) and length in bytes, the ID
/// byte included when there is one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Feature {
    pub report_id: u8,
    pub len: usize,
    pub field: Field,
}

/// A touch screen's input report and feature reports, from its report
/// descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    /// The input report's ID when the descriptor declares IDs.
    pub report_id: Option<u8>,
    pub fingers: [Finger; MAX_CONTACTS],
    pub n_fingers: usize,
    /// Contact Count: the contacts of the frame this report begins
    /// (hybrid: 0 in the reports that continue it).
    pub count: Option<Field>,
    /// X's and Y's logical extents.
    pub x: (i32, i32),
    pub y: (i32, i32),
    /// X's and Y's physical extents with their unit and exponent, for
    /// the log (a device's size in centimetres or inches).
    pub physical: ((i32, i32), (i32, i32), u32, i8),
    /// Contact Count Maximum's feature report and its logical maximum
    /// (what the device may declare before it is asked).
    pub max: Option<Feature>,
    pub max_logical: i32,
    /// Device Mode's feature report (the Device Configuration
    /// collection) and the Device Identifier beside it.
    pub mode: Option<Feature>,
    pub mode_device: Option<Field>,
}

impl Default for Layout {
    fn default() -> Self {
        Self {
            report_id: None,
            fingers: [Finger::default(); MAX_CONTACTS],
            n_fingers: 0,
            count: None,
            x: (0, 0),
            y: (0, 0),
            physical: ((0, 0), (0, 0), 0, 0),
            max: None,
            max_logical: 0,
            mode: None,
            mode_device: None,
        }
    }
}

/// Lays out a touch screen from its report descriptor: the Touch Screen
/// application collection's input report (each logical collection in it
/// with a tip switch, X and Y a contact; Contact Count beside them), its
/// Contact Count Maximum feature, and a Device Configuration
/// collection's Device Mode. `NoTouch` for a descriptor with none.
pub fn parse(desc: &[u8]) -> Result<Layout, ParseError> {
    let mut l = Layout::default();
    let mut input_id = None::<u8>;
    // The bits of each feature report (by ID), for their lengths.
    const FEATURES: usize = 8;
    let mut features = [(0u8, 0u32); FEATURES];
    let mut n_features = 0;
    let mut max = None::<(u8, Field)>;
    let mut mode = None::<(u8, Field)>;
    let any_id = super::hid::walk(desc, |item: &Item| {
        if item.main == Main::Feature {
            let end = u32::from(item.field.offset) + u32::from(item.field.size);
            match features[..n_features].iter_mut().find(|(id, _)| *id == item.report_id) {
                Some((_, bits)) => *bits = (*bits).max(end),
                None if n_features < FEATURES => {
                    features[n_features] = (item.report_id, end);
                    n_features += 1;
                }
                None => {}
            }
        }
        match (item.main, item.application, item.page, item.usage) {
            (Main::Feature, USAGE_TOUCH_SCREEN, PAGE_DIGITIZER, CONTACT_COUNT_MAX)
                if max.is_none() =>
            {
                max = Some((item.report_id, item.field));
                l.max_logical = item.logical.1;
            }
            (Main::Feature, USAGE_CONFIGURATION, PAGE_DIGITIZER, DEVICE_MODE) if mode.is_none() => {
                mode = Some((item.report_id, item.field));
            }
            (Main::Feature, USAGE_CONFIGURATION, PAGE_DIGITIZER, DEVICE_ID)
                if l.mode_device.is_none() =>
            {
                l.mode_device = Some(item.field);
            }
            (Main::Input, USAGE_TOUCH_SCREEN, page, usage) => {
                // One input report: the first ID with touch fields.
                if *input_id.get_or_insert(item.report_id) != item.report_id {
                    return;
                }
                if item.depth <= 1 {
                    if (page, usage) == (PAGE_DIGITIZER, CONTACT_COUNT) && l.count.is_none() {
                        l.count = Some(item.field);
                    }
                    return;
                }
                // A contact: the collection it is declared in.
                let n = l.n_fingers;
                let at = match l.fingers[..n].iter().position(|f| f.collection == item.collection) {
                    Some(i) => i,
                    None if n < MAX_CONTACTS => {
                        l.fingers[n].collection = item.collection;
                        l.n_fingers += 1;
                        n
                    }
                    None => return,
                };
                let f = &mut l.fingers[at];
                let field = Some(item.field);
                match (page, usage) {
                    (PAGE_DIGITIZER, TIP) if f.tip.is_none() => f.tip = field,
                    (PAGE_DIGITIZER, IN_RANGE) if f.in_range.is_none() => f.in_range = field,
                    (PAGE_DIGITIZER, CONFIDENCE) if f.confidence.is_none() => f.confidence = field,
                    (PAGE_DIGITIZER, CONTACT_ID) if f.id.is_none() => f.id = field,
                    (PAGE_DESKTOP, 0x30) if f.x.is_none() => {
                        f.x = field;
                        l.x = item.logical;
                        l.physical.0 = item.physical;
                        l.physical.2 = item.unit;
                        l.physical.3 = item.unit_exponent;
                    }
                    (PAGE_DESKTOP, 0x31) if f.y.is_none() => {
                        f.y = field;
                        l.y = item.logical;
                        l.physical.1 = item.physical;
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    })?;
    // Only collections that are contacts (a tip, X and Y) count.
    let mut kept = 0;
    for i in 0..l.n_fingers {
        let f = l.fingers[i];
        if f.tip.is_some() && f.x.is_some() && f.y.is_some() {
            l.fingers[kept] = f;
            kept += 1;
        }
    }
    l.n_fingers = kept;
    if kept == 0 || l.x.1 <= l.x.0 || l.y.1 <= l.y.0 {
        return Err(ParseError::NoTouch);
    }
    l.report_id = if any_id { input_id } else { None };
    let feature = |(id, field): (u8, Field)| {
        let bits = features[..n_features].iter().find(|(i, _)| *i == id).map_or(0, |f| f.1);
        Feature { report_id: id, len: bits.div_ceil(8) as usize + usize::from(any_id), field }
    };
    l.max = max.map(feature);
    l.mode = mode.map(feature);
    Ok(l)
}

impl Layout {
    /// The most contacts at once: the device's answer to the Contact
    /// Count Maximum feature where it gave one, else the descriptor's
    /// logical maximum for it, else as many as one report carries.
    pub fn contacts(&self, answered: Option<i32>) -> usize {
        let n = match answered.filter(|&n| n > 0) {
            Some(n) => n,
            None if self.max_logical > 0 => self.max_logical,
            None => self.n_fingers as i32,
        };
        (n as usize).clamp(1, MAX_CONTACTS)
    }

    /// Device Mode's feature report set to multiple input (Device
    /// Identifier 0: every collection), ready to send; its length.
    pub fn mode_report(&self, out: &mut [u8]) -> Option<usize> {
        let m = self.mode?;
        let out = out.get_mut(..m.len)?;
        out.fill(0);
        let data = if self.report_id.is_some() {
            out[0] = m.report_id;
            &mut out[1..]
        } else {
            &mut out[..]
        };
        m.field.put(data, MODE_MULTI_INPUT);
        if let Some(d) = self.mode_device {
            d.put(data, 0);
        }
        Some(m.len)
    }

    /// The Contact Count Maximum in a GET_REPORT answer.
    pub fn read_max(&self, answer: &[u8]) -> Option<i32> {
        let m = self.max?;
        let data = if self.report_id.is_some() { answer.get(1..)? } else { answer };
        Some(m.field.get(data))
    }
}

/// One contact as a report gave it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Contact {
    pub id: u32,
    pub tip: bool,
    /// Over the device's extent, 0..=65535.
    pub x: u16,
    pub y: u16,
}

/// Reports gathered into frames: a report whose Contact Count is not 0
/// begins a frame of that many contacts, and its contacts and those of
/// the reports after it (Contact Count 0) fill it (hybrid mode; parallel
/// when one report holds them all). A device with no Contact Count gives
/// a frame per report.
#[derive(Clone, Copy, Debug, Default)]
pub struct Frames {
    frame: [Contact; MAX_CONTACTS],
    got: usize,
    expected: usize,
    /// Frames begun before the last one was whole (its reports lost),
    /// and reports that continued no frame: the state dump's.
    pub broken: u64,
    pub strays: u64,
}

impl Frames {
    /// A report (with its ID byte when there is one); `f` gets each
    /// whole frame.
    pub fn report(&mut self, l: &Layout, report: &[u8], mut f: impl FnMut(&[Contact])) {
        let data = match l.report_id {
            Some(id) => match report.split_first() {
                Some((&first, rest)) if first == id => rest,
                _ => return,
            },
            None => report,
        };
        match l.count.map(|c| c.get(data)) {
            Some(n) if n > 0 => {
                if self.got < self.expected {
                    self.broken += 1;
                }
                self.expected = (n as usize).min(MAX_CONTACTS);
                self.got = 0;
            }
            Some(_) if self.got >= self.expected => {
                self.strays += 1;
                return;
            }
            Some(_) => {}
            None => {
                self.expected = l.n_fingers;
                self.got = 0;
            }
        }
        for finger in &l.fingers[..l.n_fingers] {
            if self.got >= self.expected {
                break;
            }
            let get = |f: Option<Field>| f.map_or(0, |f| f.get(data));
            self.frame[self.got] = Contact {
                id: get(finger.id) as u32,
                tip: get(finger.tip) != 0,
                x: super::hid::normalize(get(finger.x), l.x),
                y: super::hid::normalize(get(finger.y), l.y),
            };
            self.got += 1;
        }
        if self.got == self.expected && self.expected > 0 {
            f(&self.frame[..self.got]);
            self.expected = 0;
            self.got = 0;
        }
    }
}

/// The contacts down, followed from frame to frame: each frame's
/// contacts against the last's, as `Event::Touch` downs, moves (only
/// where a contact moved) and lifts. A contact a frame no longer holds
/// has lifted (Microsoft: a device reports the lift once, then the
/// contact no more; one that skips the lift is taken as lifted where it
/// was). At most `MAX_CONTACTS`: another contact is ignored until one
/// lifts (Microsoft's advice for a device past its maximum).
#[derive(Clone, Copy, Debug, Default)]
pub struct Tracker {
    down: [Option<(u32, u16, u16)>; MAX_CONTACTS],
    /// Contacts ignored for want of room.
    pub ignored: u64,
}

impl Tracker {
    pub fn frame(&mut self, contacts: &[Contact], mut f: impl FnMut(Event)) {
        // Lifts first: the contacts the frame lifts or no longer holds.
        for slot in self.down.iter_mut() {
            let Some((id, x, y)) = *slot else { continue };
            let lifted = match contacts.iter().find(|c| c.id == id) {
                Some(c) if c.tip => continue,
                Some(c) => (c.x, c.y),
                None => (x, y),
            };
            *slot = None;
            f(Event::Touch { id, x: lifted.0, y: lifted.1, phase: Phase::Up });
        }
        for c in contacts.iter().filter(|c| c.tip) {
            if let Some(slot) = self.down.iter_mut().flatten().find(|d| d.0 == c.id) {
                if (slot.1, slot.2) != (c.x, c.y) {
                    *slot = (c.id, c.x, c.y);
                    f(Event::Touch { id: c.id, x: c.x, y: c.y, phase: Phase::Move });
                }
                continue;
            }
            match self.down.iter_mut().find(|s| s.is_none()) {
                Some(slot) => {
                    *slot = Some((c.id, c.x, c.y));
                    f(Event::Touch { id: c.id, x: c.x, y: c.y, phase: Phase::Down });
                }
                None => self.ignored += 1,
            }
        }
    }

    /// Every contact lifted where it was (the device went away).
    pub fn release(&mut self, mut f: impl FnMut(Event)) {
        for slot in self.down.iter_mut() {
            if let Some((id, x, y)) = slot.take() {
                f(Event::Touch { id, x, y, phase: Phase::Up });
            }
        }
    }

    /// How many contacts are down.
    pub fn active(&self) -> usize {
        self.down.iter().flatten().count()
    }
}

#[cfg(test)]
pub(crate) mod tests;
