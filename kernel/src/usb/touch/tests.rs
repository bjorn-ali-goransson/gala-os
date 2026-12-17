use super::*;
use std::vec::Vec;

/// Microsoft's "Single Finger Hybrid Mode Report Descriptor"
/// (learn.microsoft.com, component guidelines), its REPORTID_MAX_COUNT
/// given the value 2: one contact per report, X, Y, Width and Height as
/// usage arrays of two, Scan Time and Contact Count beside the contact,
/// Contact Count Maximum and the certification blob as features.
pub(crate) const SINGLE_FINGER_HYBRID: &[u8] = &[
    0x05, 0x0d, 0x09, 0x04, 0xa1, 0x01, 0x85, 0x01, 0x09, 0x22, 0xa1, 0x02, 0x09, 0x42, 0x15, 0x00,
    0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02, 0x95, 0x07, 0x81, 0x03, 0x75, 0x08, 0x09, 0x51,
    0x95, 0x01, 0x81, 0x02, 0x05, 0x01, 0x26, 0xff, 0x0f, 0x75, 0x10, 0x55, 0x0e, 0x65, 0x13, 0x09,
    0x30, 0x35, 0x00, 0x46, 0xb5, 0x04, 0x95, 0x02, 0x81, 0x02, 0x46, 0x8a, 0x03, 0x09, 0x31, 0x81,
    0x02, 0x05, 0x0d, 0x09, 0x48, 0x09, 0x49, 0x81, 0x02, 0x95, 0x01, 0x55, 0x0c, 0x65, 0x12, 0x35,
    0x00, 0x47, 0x6f, 0xf5, 0x00, 0x00, 0x15, 0x00, 0x27, 0x6f, 0xf5, 0x00, 0x00, 0x09, 0x3f, 0x81,
    0x02, 0xc0, 0x05, 0x0d, 0x55, 0x0c, 0x66, 0x01, 0x10, 0x47, 0xff, 0xff, 0x00, 0x00, 0x27, 0xff,
    0xff, 0x00, 0x00, 0x75, 0x10, 0x95, 0x01, 0x09, 0x56, 0x81, 0x02, 0x09, 0x54, 0x25, 0x7f, 0x95,
    0x01, 0x75, 0x08, 0x81, 0x02, 0x85, 0x02, 0x09, 0x55, 0x95, 0x01, 0x25, 0x02, 0xb1, 0x02, 0x85,
    0x44, 0x06, 0x00, 0xff, 0x09, 0xc5, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x96, 0x00, 0x01,
    0xb1, 0x02, 0xc0,
];

/// Microsoft's "Sample Report Descriptor - Parallel/Hybrid Mode (Windows
/// 7)", its REPORTID_PEN given the value 1: two contacts per report (the
/// second's logical collection with no Finger usage before it), Contact
/// Count after them, Contact Count Maximum a feature of the same ID.
pub(crate) const PARALLEL_HYBRID: &[u8] = &[
    0x05, 0x0d, 0x09, 0x04, 0xa1, 0x01, 0x85, 0x01, 0x09, 0x22, 0xa1, 0x02, 0x09, 0x42, 0x15, 0x00,
    0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02, 0x09, 0x32, 0x81, 0x02, 0x09, 0x47, 0x81, 0x02,
    0x95, 0x05, 0x81, 0x03, 0x75, 0x08, 0x09, 0x51, 0x95, 0x01, 0x81, 0x02, 0x05, 0x01, 0x26, 0xff,
    0x7f, 0x75, 0x10, 0x55, 0x00, 0x65, 0x00, 0x09, 0x30, 0x35, 0x00, 0x46, 0x00, 0x00, 0x81, 0x02,
    0x09, 0x31, 0x46, 0x00, 0x00, 0x81, 0x02, 0xc0, 0xa1, 0x02, 0x05, 0x0d, 0x09, 0x42, 0x15, 0x00,
    0x25, 0x01, 0x75, 0x01, 0x95, 0x01, 0x81, 0x02, 0x09, 0x32, 0x81, 0x02, 0x09, 0x47, 0x81, 0x02,
    0x95, 0x05, 0x81, 0x03, 0x75, 0x08, 0x09, 0x51, 0x95, 0x01, 0x81, 0x02, 0x05, 0x01, 0x26, 0xff,
    0x7f, 0x75, 0x10, 0x55, 0x00, 0x65, 0x00, 0x09, 0x30, 0x35, 0x00, 0x46, 0x00, 0x00, 0x81, 0x02,
    0x09, 0x31, 0x46, 0x00, 0x00, 0x81, 0x02, 0xc0, 0x05, 0x0d, 0x09, 0x54, 0x95, 0x01, 0x75, 0x08,
    0x15, 0x00, 0x25, 0x08, 0x81, 0x02, 0x09, 0x55, 0xb1, 0x02, 0xc0,
];

/// Microsoft's configuration collection (the Elotouch sample's feature
/// report, "Using Report Descriptors to Support Capability Discovery"),
/// its REPORTID_FEATURE given the value 3, after the usage page it needs.
pub(crate) const CONFIGURATION: &[u8] = &[
    0x05, 0x0d, 0x09, 0x0e, 0xa1, 0x01, 0x85, 0x03, 0x09, 0x23, 0xa1, 0x02, 0x09, 0x52, 0x09, 0x53,
    0x15, 0x00, 0x25, 0x0a, 0x75, 0x08, 0x95, 0x02, 0xb1, 0x02, 0xc0, 0xc0,
];

fn f(offset: u16, size: u8) -> Option<Field> {
    Some(Field { offset, size, signed: false })
}

/// A single-finger hybrid report: tip, contact ID, X (and C's X), Y (and
/// C's Y), contact count.
fn single(tip: bool, id: u8, x: u16, y: u16, count: u8) -> Vec<u8> {
    let mut r = std::vec![0u8; 20];
    r[0] = 1;
    r[1] = u8::from(tip);
    r[2] = id;
    for (at, v) in [(3, x), (5, x), (7, y), (9, y)] {
        r[at..at + 2].copy_from_slice(&v.to_le_bytes());
    }
    r[19] = count;
    r
}

fn frames(l: &Layout, fr: &mut Frames, reports: &[Vec<u8>]) -> Vec<Vec<Contact>> {
    let mut out = Vec::new();
    for r in reports {
        fr.report(l, r, |c| out.push(c.to_vec()));
    }
    out
}

#[test]
fn the_single_finger_hybrid_sample_is_laid_out() {
    let l = parse(SINGLE_FINGER_HYBRID).unwrap();
    assert_eq!(l.report_id, Some(1));
    assert_eq!(l.n_fingers, 1);
    let finger = l.fingers[0];
    assert_eq!((finger.tip, finger.id), (f(0, 1), f(8, 8)));
    // The first of each usage array: the point the user meant (T).
    assert_eq!((finger.x, finger.y), (f(16, 16), f(48, 16)));
    assert_eq!(l.count, f(144, 8));
    assert_eq!((l.x, l.y), ((0, 4095), (0, 4095)));
    // 12.05 by 9.06 inches.
    assert_eq!(l.physical, ((0, 1205), (0, 906), 0x13, -2));
    assert_eq!(l.max, Some(Feature { report_id: 2, len: 2, field: f(0, 8).unwrap() }));
    assert_eq!(l.contacts(None), 2);
    assert_eq!(l.contacts(Some(5)), 5);
    assert_eq!(l.mode, None);
}

#[test]
fn hybrid_reports_make_one_frame() {
    // Microsoft's sample frames: five contacts, the first report with
    // Contact Count 5, the next four with 0.
    let l = parse(SINGLE_FINGER_HYBRID).unwrap();
    let points = [(517, 350), (706, 217), (510, 640), (1113, 317), (866, 218)];
    let reports: Vec<Vec<u8>> = points
        .iter()
        .enumerate()
        .map(|(i, &(x, y))| single(true, i as u8, x, y, if i == 0 { 5 } else { 0 }))
        .collect();
    let mut fr = Frames::default();
    let got = frames(&l, &mut fr, &reports);
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].len(), 5);
    assert_eq!(got[0][3], Contact { id: 3, tip: true, x: normal(1113), y: normal(317) });
    // The same frame again: no events for contacts that stayed put.
    let mut t = Tracker::default();
    let mut events = Vec::new();
    t.frame(&got[0], |e| events.push(e));
    assert_eq!(events.len(), 5);
    assert!(events.iter().all(|e| matches!(e, Event::Touch { phase: Phase::Down, .. })));
    events.clear();
    let again = frames(&l, &mut fr, &reports);
    t.frame(&again[0], |e| events.push(e));
    assert_eq!(events, []);
    assert_eq!((fr.broken, fr.strays), (0, 0));
}

fn normal(v: i32) -> u16 {
    crate::usb::hid::normalize(v, (0, 4095))
}

#[test]
fn a_frame_cut_short_is_counted_and_dropped() {
    let l = parse(SINGLE_FINGER_HYBRID).unwrap();
    let mut fr = Frames::default();
    // A frame of three whose third report is lost, then a new frame.
    let got = frames(
        &l,
        &mut fr,
        &[
            single(true, 0, 1, 1, 3),
            single(true, 1, 2, 2, 0),
            single(true, 0, 1, 1, 1),
            single(true, 7, 9, 9, 0),
        ],
    );
    assert_eq!(got.len(), 1);
    assert_eq!(got[0][0].id, 0);
    assert_eq!((fr.broken, fr.strays), (1, 1));
}

#[test]
fn the_parallel_sample_carries_two_contacts() {
    let l = parse(PARALLEL_HYBRID).unwrap();
    assert_eq!(l.report_id, Some(1));
    assert_eq!(l.n_fingers, 2);
    let (a, b) = (l.fingers[0], l.fingers[1]);
    assert_eq!((a.tip, a.in_range, a.confidence, a.id), (f(0, 1), f(1, 1), f(2, 1), f(8, 8)));
    assert_eq!((a.x, a.y), (f(16, 16), f(32, 16)));
    assert_eq!((b.tip, b.id, b.x, b.y), (f(48, 1), f(56, 8), f(64, 16), f(80, 16)));
    assert_eq!(l.count, f(96, 8));
    assert_eq!((l.x, l.y), ((0, 32767), (0, 32767)));
    assert_eq!(l.max, Some(Feature { report_id: 1, len: 2, field: f(0, 8).unwrap() }));
    assert_eq!(l.max_logical, 8);
    assert_eq!(l.read_max(&[1, 6]), Some(6));
    // Both contacts down in one report, then the first lifted (its tip
    // clear once, Contact Count still 2), then the second alone.
    let report = |c: [(bool, u8, u16, u16); 2], count: u8| {
        let mut r = std::vec![1u8];
        for (tip, id, x, y) in c {
            r.push(u8::from(tip) | 0b110);
            r.push(id);
            r.extend(x.to_le_bytes());
            r.extend(y.to_le_bytes());
        }
        r.push(count);
        r
    };
    let mut fr = Frames::default();
    let mut t = Tracker::default();
    let mut events = Vec::new();
    for r in [
        report([(true, 4, 0, 32767), (true, 9, 32767, 0)], 2),
        report([(false, 4, 0, 32767), (true, 9, 32000, 0)], 2),
        report([(true, 9, 32000, 0), (false, 0, 0, 0)], 1),
    ] {
        fr.report(&l, &r, |c| t.frame(c, |e| events.push(e)));
    }
    let touch = |id, x, y, phase| Event::Touch { id, x, y, phase };
    assert_eq!(
        events,
        [
            touch(4, 0, 65535, Phase::Down),
            touch(9, 65535, 0, Phase::Down),
            touch(4, 0, 65535, Phase::Up),
            touch(9, crate::usb::hid::normalize(32000, (0, 32767)), 0, Phase::Move),
        ]
    );
    assert_eq!(t.active(), 1);
    // A frame without contact 9: lifted where it was.
    events.clear();
    t.frame(&[], |e| events.push(e));
    assert!(matches!(events[..], [Event::Touch { id: 9, phase: Phase::Up, .. }]));
}

#[test]
fn the_configuration_collection_sets_multiple_input() {
    let mut desc = PARALLEL_HYBRID.to_vec();
    desc.extend_from_slice(CONFIGURATION);
    let l = parse(&desc).unwrap();
    assert_eq!(l.mode, Some(Feature { report_id: 3, len: 3, field: f(0, 8).unwrap() }));
    assert_eq!(l.mode_device, f(8, 8));
    let mut out = [0xaau8; 8];
    assert_eq!(l.mode_report(&mut out), Some(3));
    // Report 3: Device Mode 2 (multiple input), Device Identifier 0 (all).
    assert_eq!(out[..3], [3, MODE_MULTI_INPUT as u8, 0]);
    // The touch screen is unchanged by the collection after it.
    assert_eq!(l.n_fingers, 2);
}

#[test]
fn a_mouse_is_no_touch_screen() {
    let mouse: &[u8] = &[
        0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x81, 0x25, 0x7f, 0x75,
        0x08, 0x95, 0x02, 0x81, 0x06, 0xc0,
    ];
    assert_eq!(parse(mouse), Err(ParseError::NoTouch));
    assert_eq!(parse(CONFIGURATION), Err(ParseError::NoTouch));
}

#[test]
fn contacts_past_the_maximum_are_ignored() {
    let mut t = Tracker::default();
    let many: Vec<Contact> =
        (0..12).map(|i| Contact { id: i, tip: true, x: i as u16, y: 0 }).collect();
    let mut downs = 0;
    t.frame(&many, |_| downs += 1);
    assert_eq!((downs, t.ignored, t.active()), (MAX_CONTACTS, 2, MAX_CONTACTS));
    let mut ups = 0;
    t.release(|e| {
        assert!(matches!(e, Event::Touch { phase: Phase::Up, .. }));
        ups += 1;
    });
    assert_eq!((ups, t.active()), (MAX_CONTACTS, 0));
}
