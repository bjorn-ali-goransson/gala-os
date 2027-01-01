//! Remote assistance's hand-over from galaremote to the RDP server
//! (ARCHITECTURE "Remote sessions from a browser"): a connection
//! galaremote bridges after the owner allowed it shows the owner's own
//! console session, not a session of the helper's. galaremote, run by an
//! administrator, writes a one-use ticket where only SYSTEM and
//! Administrators can (`TICKET`: a fresh secret and the console session's
//! id) and opens its TCP connection with one line before the RDP bytes,
//! `GALA-ASSIST <secret in hex>\r\n`. rdpsrv takes that line only from a
//! loopback peer, reads the ticket and deletes it, and the connection is
//! an assistance when the secrets match (compared in constant time). A
//! process that cannot write the ticket - any non-administrator - cannot
//! make one: its line matches no ticket and the connection is refused.
//! The helper still logs on (network level authentication, as every RDP
//! connection here): the name the owner's banner shows.

use alloc::string::String;

/// Where the ticket is: galaremote's own directory (SYSTEM and
/// Administrators alone; the file inherits that).
pub const TICKET: &str = "C:\\ProgramData\\gala\\remote\\assist.ticket";
/// The line's start, before the secret.
pub const PREAMBLE: &[u8] = b"GALA-ASSIST ";
/// The secret's length (bytes).
pub const SECRET: usize = 32;
/// The line at most (the prefix, 64 hex digits, CR LF).
const LINE: usize = 12 + 2 * SECRET + 2;

/// The ticket's text: a format line, the secret in hex, the session.
pub fn ticket(secret: &[u8; SECRET], session: u32) -> String {
    format!("gala-assist-ticket 1\n{}\n{session}\n", hex(secret))
}

/// The line galaremote sends first.
pub fn preamble(secret: &[u8; SECRET]) -> String {
    format!("GALA-ASSIST {}\r\n", hex(secret))
}

/// A ticket's secret and session, if it is one.
pub fn parse_ticket(text: &[u8]) -> Option<([u8; SECRET], u32)> {
    let text = core::str::from_utf8(text).ok()?;
    let mut lines = text.lines();
    if lines.next()? != "gala-assist-ticket 1" {
        return None;
    }
    let secret = unhex(lines.next()?)?;
    let session = lines.next()?.parse().ok()?;
    Some((secret, session))
}

/// What the start of a connection's bytes is.
#[derive(Debug, PartialEq, Eq)]
pub enum Start {
    /// Not the line: RDP (an X.224 request starts with TPKT's 3).
    Rdp,
    /// The line's start; more is needed.
    More,
    /// The line, with its length; its secret.
    Line(usize, [u8; SECRET]),
    /// It starts as the line and is not one.
    Bad,
}

pub fn start(bytes: &[u8]) -> Start {
    if bytes.is_empty() {
        return Start::More;
    }
    let n = bytes.len().min(PREAMBLE.len());
    if bytes[..n] != PREAMBLE[..n] {
        return Start::Rdp;
    }
    let Some(end) = bytes.windows(2).position(|w| w == b"\r\n") else {
        return if bytes.len() < LINE { Start::More } else { Start::Bad };
    };
    let Some(secret) =
        core::str::from_utf8(&bytes[PREAMBLE.len().min(end)..end]).ok().and_then(unhex)
    else {
        return Start::Bad;
    };
    Start::Line(end + 2, secret)
}

/// Whether two secrets are the same, in time that does not depend on
/// where they differ.
pub fn same(a: &[u8; SECRET], b: &[u8; SECRET]) -> bool {
    a.iter().zip(b).fold(0u8, |d, (x, y)| d | (x ^ y)) == 0
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<[u8; SECRET]> {
    if s.len() != 2 * SECRET {
        return None;
    }
    let mut out = [0u8; SECRET];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ticket_and_the_line_carry_the_secret_and_rdp_is_told_apart() {
        let secret: [u8; SECRET] = core::array::from_fn(|i| (i * 7) as u8);
        let t = ticket(&secret, 1);
        assert_eq!(parse_ticket(t.as_bytes()), Some((secret, 1)));
        assert_eq!(parse_ticket(b"gala-assist-ticket 2\n00\n1\n"), None);
        assert_eq!(parse_ticket(t.replace("\n1\n", "\nx\n").as_bytes()), None);
        let line = preamble(&secret);
        let mut bytes = line.clone().into_bytes();
        bytes.extend_from_slice(&[3, 0, 0, 19]);
        assert_eq!(start(&bytes), Start::Line(line.len(), secret));
        assert_eq!(start(&bytes[..5]), Start::More);
        assert_eq!(start(&bytes[..line.len() - 1]), Start::More);
        assert_eq!(start(&[3, 0, 0, 19, 14]), Start::Rdp);
        assert_eq!(start(b"GALA-ASSIST zz\r\n"), Start::Bad);
        let mut long = PREAMBLE.to_vec();
        long.extend_from_slice(&[b'0'; 100]);
        assert_eq!(start(&long), Start::Bad, "no end within a line's length");
        assert!(same(&secret, &secret));
        let mut other = secret;
        other[31] ^= 1;
        assert!(!same(&secret, &other));
    }
}
