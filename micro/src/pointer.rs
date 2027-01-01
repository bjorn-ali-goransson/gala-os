//! The pointer in what was typed: reports as a terminal sends them, in
//! pixels (xterm's modes 1006 and 1016), `ESC [ < button ; x ; y M` or `m`.
//!
//! The kernel follows them itself, so that the pointer moves however long a
//! program works, and keeps of a run of movements the last one, as Windows
//! does: a program that is late hears of one movement, to where the
//! pointer is now.

/// The bit of a button that says it is a movement, and the wheel's.
const MOVES: u16 = 32;
const WHEEL: u16 = 64;
/// No report is longer.
pub const LONGEST: usize = 24;

struct Report {
    button: u16,
    place: (u16, u16),
    end: usize,
}

/// The report `bytes` begins with, if one does and all of it is there.
fn report(bytes: &[u8]) -> Option<Report> {
    let rest = bytes.strip_prefix(b"\x1b[<")?;
    let (mut numbers, mut which) = ([0u16; 3], 0);
    for (n, &b) in rest.iter().enumerate() {
        match b {
            b'0'..=b'9' => {
                let v = numbers.get_mut(which)?;
                *v = v.saturating_mul(10).saturating_add((b - b'0').into());
            }
            b';' => which += 1,
            b'M' | b'm' if which == 2 => {
                let [button, x, y] = numbers;
                return Some(Report { button, place: (x, y), end: n + 4 });
            }
            _ => return None,
        }
    }
    None
}

/// Takes the movements out of `bytes[..*len]` that another one follows at
/// once. Where the pointer is now (from 1, as reported), if any report says.
pub fn follow(bytes: &mut [u8], len: &mut usize) -> Option<(u16, u16)> {
    let (mut at, mut place) = (0, None);
    while at < *len {
        let Some(r) = report(&bytes[at..*len]) else {
            at += 1;
            continue;
        };
        place = Some(r.place);
        let next = at + r.end;
        let replaced = r.button & (MOVES | WHEEL) == MOVES
            && report(&bytes[next..*len]).is_some_and(|n| n.button == r.button);
        if replaced {
            bytes.copy_within(next..*len, at);
            *len -= r.end;
        } else {
            at = next;
        }
    }
    place
}
