//! Client input ([MS-RDPBCGR] 2.2.8.1.1.3, 2.2.8.1.2): the fast-path
//! input PDU and the slow-path Input Event PDU, both read into the same
//! events: keys by scan code (set 1), Unicode characters, the pointer
//! (absolute desktop coordinates, buttons, the wheel) and the toggle keys'
//! state.

use alloc::vec::Vec;

use crate::wire::{Error, Reader, Result};

/// One input event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    /// A key by scan code; `extended` for E0-prefixed keys.
    Key { scan: u8, extended: bool, down: bool },
    /// A character typed through the Unicode keyboard event.
    Unicode { code: u16, down: bool },
    /// The pointer at (x, y); a button that went down or up, if any.
    Pointer { x: u16, y: u16, button: Option<(Button, bool)> },
    /// The wheel: rotation in WHEEL_DELTA units (120 a notch), positive
    /// away from the user; at (x, y).
    Wheel { x: u16, y: u16, delta: i16 },
    /// The horizontal wheel (not taken by gala's desktop yet).
    HorizontalWheel,
    /// The toggle keys (Scroll, Num, Caps, Kana lock: bits 0-3).
    Sync(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Button {
    Left,
    Right,
    Middle,
    X1,
    X2,
}

const PTRFLAGS_HWHEEL: u16 = 0x0400;
const PTRFLAGS_WHEEL: u16 = 0x0200;
const PTRFLAGS_WHEEL_NEGATIVE: u16 = 0x0100;
const PTRFLAGS_DOWN: u16 = 0x8000;
const PTRFLAGS_BUTTON1: u16 = 0x1000;
const PTRFLAGS_BUTTON2: u16 = 0x2000;
const PTRFLAGS_BUTTON3: u16 = 0x4000;
const PTRXFLAGS_DOWN: u16 = 0x8000;
const PTRXFLAGS_BUTTON1: u16 = 0x0001;
const PTRXFLAGS_BUTTON2: u16 = 0x0002;

fn mouse(flags: u16, x: u16, y: u16) -> Option<Event> {
    if flags & (PTRFLAGS_WHEEL | PTRFLAGS_HWHEEL) != 0 {
        if flags & PTRFLAGS_HWHEEL != 0 {
            return Some(Event::HorizontalWheel);
        }
        let rotation = flags & 0x01ff;
        let delta = if flags & PTRFLAGS_WHEEL_NEGATIVE != 0 {
            rotation as i16 - 0x200
        } else {
            rotation as i16
        };
        return Some(Event::Wheel { x, y, delta });
    }
    let down = flags & PTRFLAGS_DOWN != 0;
    let button = if flags & PTRFLAGS_BUTTON1 != 0 {
        Some((Button::Left, down))
    } else if flags & PTRFLAGS_BUTTON2 != 0 {
        Some((Button::Right, down))
    } else if flags & PTRFLAGS_BUTTON3 != 0 {
        Some((Button::Middle, down))
    } else {
        None
    };
    Some(Event::Pointer { x, y, button })
}

fn mouse_x(flags: u16, x: u16, y: u16) -> Event {
    let down = flags & PTRXFLAGS_DOWN != 0;
    let button = if flags & PTRXFLAGS_BUTTON1 != 0 {
        Some((Button::X1, down))
    } else if flags & PTRXFLAGS_BUTTON2 != 0 {
        Some((Button::X2, down))
    } else {
        None
    };
    Event::Pointer { x, y, button }
}

/// The events of a fast-path input PDU ([MS-RDPBCGR] 2.2.8.1.2: no
/// encryption, as TLS carries it).
pub fn parse_fastpath(pdu: &[u8]) -> Result<Vec<Event>> {
    let mut r = Reader::new(pdu);
    let header = r.u8()?;
    if header & 0x80 != 0 {
        return Err(Error("encrypted fast-path input"));
    }
    let len = r.u8()?;
    if len & 0x80 != 0 {
        r.skip(1)?;
    }
    let mut count = usize::from((header >> 2) & 0x0f);
    if count == 0 {
        count = usize::from(r.u8()?);
    }
    let mut events = Vec::new();
    for _ in 0..count {
        let h = r.u8()?;
        let (flags, code) = (h & 0x1f, h >> 5);
        match code {
            0 => {
                let scan = r.u8()?;
                events.push(Event::Key {
                    scan,
                    extended: flags & 0x02 != 0,
                    down: flags & 0x01 == 0,
                });
            }
            1 => {
                let (f, x, y) = (r.u16()?, r.u16()?, r.u16()?);
                events.extend(mouse(f, x, y));
            }
            2 => {
                let (f, x, y) = (r.u16()?, r.u16()?, r.u16()?);
                events.push(mouse_x(f, x, y));
            }
            3 => events.push(Event::Sync(u32::from(flags))),
            4 => {
                let code = r.u16()?;
                events.push(Event::Unicode { code, down: flags & 0x01 == 0 });
            }
            5 => {
                // Relative mouse (RDP 10.12): not offered.
                r.skip(6)?;
            }
            6 => {
                r.skip(4)?; // QoE timestamp
            }
            _ => return Err(Error("unknown fast-path input event")),
        }
    }
    Ok(events)
}

/// The events of a slow-path Input Event PDU's body ([MS-RDPBCGR]
/// 2.2.8.1.1.3.1).
pub fn parse_slowpath(body: &[u8]) -> Result<Vec<Event>> {
    let mut r = Reader::new(body);
    let count = r.u16()?;
    r.skip(2)?;
    let mut events = Vec::new();
    for _ in 0..count {
        r.skip(4)?; // eventTime
        let kind = r.u16()?;
        match kind {
            0x0000 => {
                r.skip(2)?;
                events.push(Event::Sync(r.u32()?));
            }
            0x0004 => {
                let flags = r.u16()?;
                let scan = r.u16()?;
                r.skip(2)?;
                events.push(Event::Key {
                    scan: scan as u8,
                    extended: flags & 0x0100 != 0,
                    down: flags & 0x8000 == 0,
                });
            }
            0x0005 => {
                let flags = r.u16()?;
                let code = r.u16()?;
                r.skip(2)?;
                events.push(Event::Unicode { code, down: flags & 0x8000 == 0 });
            }
            0x8001 => {
                let (f, x, y) = (r.u16()?, r.u16()?, r.u16()?);
                events.extend(mouse(f, x, y));
            }
            0x8002 => {
                let (f, x, y) = (r.u16()?, r.u16()?, r.u16()?);
                events.push(mouse_x(f, x, y));
            }
            0x0002 => r.skip(6)?, // unused (TS_UNUSED_EVENT)
            _ => return Err(Error("unknown slow-path input event")),
        }
    }
    Ok(events)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fastpath_events() {
        // Three events: key 0x1e down, left button down at (200, 100),
        // the wheel one notch towards the user.
        let pdu =
            [0x0c, 16, 0x00, 0x1e, 0x20, 0x00, 0x90, 200, 0, 100, 0, 0x20, 0x88, 0x03, 5, 0, 6, 0];
        let mut pdu = pdu.to_vec();
        pdu[1] = pdu.len() as u8;
        assert_eq!(
            parse_fastpath(&pdu).unwrap(),
            [
                Event::Key { scan: 0x1e, extended: false, down: true },
                Event::Pointer { x: 200, y: 100, button: Some((Button::Left, true)) },
                Event::Wheel { x: 5, y: 6, delta: -120 },
            ]
        );
        // A release of right Ctrl (E0 1D), with the count in its own byte.
        assert_eq!(
            parse_fastpath(&[0x00, 5, 1, 0x03, 0x1d]).unwrap(),
            [Event::Key { scan: 0x1d, extended: true, down: false }]
        );
        assert!(parse_fastpath(&[0x80, 2]).is_err());
    }

    #[test]
    fn slowpath_events() {
        let body = [
            2, 0, 0, 0, // two events
            0, 0, 0, 0, 0x04, 0x00, 0x00, 0x81, 0x1e, 0, 0, 0, // key up, extended
            0, 0, 0, 0, 0x01, 0x80, 0x00, 0x08, 10, 0, 20, 0, // move
        ];
        assert_eq!(
            parse_slowpath(&body).unwrap(),
            [
                Event::Key { scan: 0x1e, extended: true, down: false },
                Event::Pointer { x: 10, y: 20, button: None },
            ]
        );
    }
}
