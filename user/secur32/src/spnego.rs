//! SPNEGO, the Negotiate package's wrapping (RFC 4178 and [MS-SPNG]),
//! over NTLM (`ntlm`): the only mechanism gala has (no domain, so no
//! Kerberos).
//!
//! A client's first token is a GSS-API InitialContextToken (0x60, OID
//! 1.3.6.1.5.5.2) holding a NegTokenInit: the mechanisms it offers
//! (mechTypes, most preferred first) and an optimistic token for the
//! first. The acceptor answers NegTokenResp ([1]): negState, the
//! mechanism it chose (supportedMech, in its first answer), the
//! mechanism's token (responseToken) and, once the mechanism is done, a
//! mechListMIC: the mechanism's signature over the DER mechTypes exactly
//! as the client sent them, so that a downgrade (a mechanism list changed
//! on the way) is seen. Each side sends one and checks the other's.
//!
//! The server takes NTLM wherever the client lists it. When the client's
//! first choice is another mechanism (Kerberos, NEGOEX: what mstsc offers
//! first), its optimistic token is dropped and the answer is negState
//! accept-incomplete with supportedMech NTLM and no responseToken (as
//! Windows off a domain answers); the client then sends NTLM's NEGOTIATE,
//! and the mechListMIC is required (RFC 4178 section 5: the mechanism is
//! not the client's first choice). With NTLM first, its NEGOTIATE comes
//! in the NegTokenInit, and a mechListMIC is checked when sent and
//! answered with one.
//!
//! The client (gala's own programs) offers NTLM alone, always sends a
//! mechListMIC with its AUTHENTICATE, and completes on the server's last
//! token (accept-completed, with the server's mechListMIC checked when
//! there is one).

use super::ntlm::{self, Context, Credentials, Failure};

/// OID 1.3.6.1.5.5.2 (SPNEGO), its contents octets.
const SPNEGO: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];
/// 1.3.6.1.4.1.311.2.2.10 (NTLMSSP).
pub const NTLMSSP: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a];

/// Names of the mechanisms clients offer, for the ledger and logs.
const MECHS: [(&[u8], &str); 6] = [
    (NTLMSSP, "NTLM"),
    // 1.2.840.48018.1.2.2: Microsoft's Kerberos OID (what Windows lists
    // first).
    (&[0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 0x01, 0x02, 0x02], "MS-KRB5"),
    // 1.2.840.113554.1.2.2.
    (&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02], "KRB5"),
    // 1.2.840.113554.1.2.2.3 (user to user).
    (&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02, 0x03], "KRB5-U2U"),
    // 1.3.6.1.4.1.311.2.2.30 ([MS-NEGOEX]).
    (&[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x1e], "NEGOEX"),
    // 1.3.6.1.5.2.5.
    (&[0x2b, 0x06, 0x01, 0x05, 0x02, 0x05], "IAKERB"),
];

pub fn mech_name(oid: &[u8]) -> &'static str {
    MECHS.iter().find(|m| m.0 == oid).map_or("another mechanism", |m| m.1)
}

// negState (RFC 4178 4.2.2).
pub const ACCEPT_COMPLETED: u8 = 0;
pub const ACCEPT_INCOMPLETE: u8 = 1;
pub const REJECT: u8 = 2;

/// The longest mechanism list kept (for the mechListMIC).
const MAX_MECH_TYPES: usize = 256;

/// Where a Negotiate context is.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Server: NTLM was chosen in place of the client's first choice;
    /// its NEGOTIATE is due.
    AwaitNegotiate,
    /// NTLM's exchange is running (server: its AUTHENTICATE is due;
    /// client: the server's CHALLENGE).
    Ntlm,
    /// Client: AUTHENTICATE and mechListMIC sent; the server's last token
    /// is due.
    AwaitCompletion,
    Done,
}

/// The SPNEGO state of a Negotiate context.
#[derive(Clone)]
pub struct Negotiation {
    pub server: bool,
    pub phase: Phase,
    mech_types: [u8; MAX_MECH_TYPES],
    mech_types_len: usize,
    /// NTLM was not the client's first choice: mechListMICs must be
    /// exchanged.
    mic_required: bool,
}

impl Negotiation {
    fn new(server: bool, mech_types: &[u8], mic_required: bool) -> Option<Negotiation> {
        let mut n = Negotiation {
            server,
            phase: Phase::Ntlm,
            mech_types: [0; MAX_MECH_TYPES],
            mech_types_len: mech_types.len(),
            mic_required,
        };
        n.mech_types.get_mut(..mech_types.len())?.copy_from_slice(mech_types);
        Some(n)
    }

    fn mech_types(&self) -> &[u8] {
        &self.mech_types[..self.mech_types_len]
    }
}

/// A DER TLV at the start of `b`: tag, contents, what follows.
fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = b.split_first()?;
    let (&first, mut rest) = rest.split_first()?;
    let len = if first < 0x80 {
        usize::from(first)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 3 {
            return None;
        }
        let mut len = 0usize;
        for _ in 0..n {
            let (&x, r) = rest.split_first()?;
            len = (len << 8) | usize::from(x);
            rest = r;
        }
        len
    };
    (rest.len() >= len).then(|| (tag, &rest[..len], &rest[len..]))
}

/// The OIDs (contents octets) of a DER MechTypeList.
pub struct Mechs<'a>(&'a [u8]);

impl<'a> Iterator for Mechs<'a> {
    type Item = &'a [u8];
    fn next(&mut self) -> Option<&'a [u8]> {
        let (tag, oid, rest) = tlv(self.0)?;
        self.0 = rest;
        (tag == 0x06).then_some(oid)
    }
}

pub fn mechs(mech_types: &[u8]) -> Mechs<'_> {
    Mechs(tlv(mech_types).filter(|t| t.0 == 0x30).map_or(&[][..], |t| t.1))
}

/// A NegTokenInit's fields.
pub struct Init<'a> {
    /// The MechTypeList's whole DER encoding (what the MIC covers).
    pub mech_types: &'a [u8],
    pub token: Option<&'a [u8]>,
}

/// The NegTokenInit of an InitialContextToken.
pub fn parse_init(b: &[u8]) -> Option<Init<'_>> {
    let (tag, body, _) = tlv(b)?;
    let (oid_tag, oid, rest) = tlv(body)?;
    if tag != 0x60 || oid_tag != 0x06 || oid != SPNEGO {
        return None;
    }
    let (choice, init, _) = tlv(rest)?;
    let (seq_tag, mut seq, _) = tlv(init)?;
    if choice != 0xa0 || seq_tag != 0x30 {
        return None;
    }
    let mut out = Init { mech_types: &[], token: None };
    while !seq.is_empty() {
        let (field, value, rest) = tlv(seq)?;
        match field {
            0xa0 => {
                let (t, _, after) = tlv(value)?;
                if t != 0x30 {
                    return None;
                }
                out.mech_types = &value[..value.len() - after.len()];
            }
            0xa2 => {
                let (t, token, _) = tlv(value)?;
                if t != 0x04 {
                    return None;
                }
                out.token = Some(token);
            }
            // reqFlags [1]; mechListMIC [3] (a client's, before any
            // mechanism ran: nothing to check it with) or NegTokenInit2's
            // negHints.
            _ => {}
        }
        seq = rest;
    }
    (!out.mech_types.is_empty()).then_some(out)
}

/// A NegTokenResp's fields.
#[derive(Default)]
pub struct Resp<'a> {
    pub state: Option<u8>,
    pub supported: Option<&'a [u8]>,
    pub token: Option<&'a [u8]>,
    pub mic: Option<&'a [u8]>,
}

pub fn parse_resp(b: &[u8]) -> Option<Resp<'_>> {
    let (tag, body, _) = tlv(b)?;
    let (seq_tag, mut seq, _) = tlv(body)?;
    if tag != 0xa1 || seq_tag != 0x30 {
        return None;
    }
    let mut out = Resp::default();
    while !seq.is_empty() {
        let (field, value, rest) = tlv(seq)?;
        let (t, inner, _) = tlv(value)?;
        match (field, t) {
            (0xa0, 0x0a) if inner.len() == 1 => out.state = Some(inner[0]),
            (0xa1, 0x06) => out.supported = Some(inner),
            (0xa2, 0x04) => out.token = Some(inner),
            (0xa3, 0x04) => out.mic = Some(inner),
            _ => return None,
        }
        seq = rest;
    }
    Some(out)
}

/// The size of a TLV with `len` contents octets.
fn size(len: usize) -> usize {
    1 + match len {
        0..0x80 => 1,
        0x80..0x100 => 2,
        0x100..0x1_0000 => 3,
        _ => 4,
    } + len
}

/// A DER writer into a caller's buffer.
struct Writer<'a> {
    buf: &'a mut [u8],
    len: usize,
    fits: bool,
}

impl<'a> Writer<'a> {
    fn new(buf: &'a mut [u8]) -> Writer<'a> {
        Writer { buf, len: 0, fits: true }
    }

    fn bytes(&mut self, b: &[u8]) {
        match self.buf.get_mut(self.len..self.len + b.len()) {
            Some(d) => {
                d.copy_from_slice(b);
                self.len += b.len();
            }
            None => self.fits = false,
        }
    }

    /// A tag and the length of `len` contents octets (which follow).
    fn header(&mut self, tag: u8, len: usize) {
        self.bytes(&[tag]);
        match len {
            0..0x80 => self.bytes(&[len as u8]),
            0x80..0x100 => self.bytes(&[0x81, len as u8]),
            0x100..0x1_0000 => self.bytes(&[0x82, (len >> 8) as u8, len as u8]),
            _ => self.bytes(&[0x83, (len >> 16) as u8, (len >> 8) as u8, len as u8]),
        }
    }

    /// `[n] { OCTET STRING value }`.
    fn octets(&mut self, n: u8, value: &[u8]) {
        self.header(0xa0 | n, size(value.len()));
        self.header(0x04, value.len());
        self.bytes(value);
    }

    fn done(self) -> Result<usize, Failure> {
        if self.fits { Ok(self.len) } else { Err(Failure::BufferTooSmall) }
    }
}

/// An InitialContextToken with a NegTokenInit: `mech_types` (a DER
/// MechTypeList) and the first mechanism's token.
pub fn encode_init(mech_types: &[u8], token: &[u8], out: &mut [u8]) -> Result<usize, Failure> {
    let fields = size(mech_types.len()) + size(size(token.len()));
    let choice = size(fields);
    let body = size(SPNEGO.len()) + size(choice);
    let mut w = Writer::new(out);
    w.header(0x60, body);
    w.header(0x06, SPNEGO.len());
    w.bytes(SPNEGO);
    w.header(0xa0, choice);
    w.header(0x30, fields);
    w.header(0xa0, mech_types.len());
    w.bytes(mech_types);
    w.octets(2, token);
    w.done()
}

/// A NegTokenResp; `supported`: name NTLM as the chosen mechanism.
pub fn encode_resp(
    state: Option<u8>,
    supported: bool,
    token: Option<&[u8]>,
    mic: Option<&[u8]>,
    out: &mut [u8],
) -> Result<usize, Failure> {
    let fields = state.map_or(0, |_| 5)
        + if supported { size(size(NTLMSSP.len())) } else { 0 }
        + token.map_or(0, |t| size(size(t.len())))
        + mic.map_or(0, |m| size(size(m.len())));
    let mut w = Writer::new(out);
    w.header(0xa1, size(fields));
    w.header(0x30, fields);
    if let Some(s) = state {
        w.bytes(&[0xa0, 3, 0x0a, 1, s]);
    }
    if supported {
        w.header(0xa1, size(NTLMSSP.len()));
        w.header(0x06, NTLMSSP.len());
        w.bytes(NTLMSSP);
    }
    if let Some(t) = token {
        w.octets(2, t);
    }
    if let Some(m) = mic {
        w.octets(3, m);
    }
    w.done()
}

/// Records what gala's Negotiate does not have (`secur32.dll!Negotiate(
/// <what>)`, the ledger).
fn record(what: &str) {
    let mut text = [0u8; 96];
    let mut n = 0;
    for part in [b"secur32.dll!Negotiate(".as_slice(), what.as_bytes(), b")"] {
        let take = part.len().min(text.len() - n);
        text[n..n + take].copy_from_slice(&part[..take]);
        n += take;
    }
    let _ = super::missing(&text[..n]);
}

/// Server: a NegTokenInit, answered. The Negotiation, NTLM's context if
/// its NEGOTIATE came with it, and the length of the answer in `out`.
pub fn accept_init(
    token: &[u8],
    out: &mut [u8],
) -> Result<(Negotiation, Option<Context>, usize), Failure> {
    let init = parse_init(token).ok_or(Failure::InvalidToken)?;
    let first = mechs(init.mech_types).next().ok_or(Failure::InvalidToken)?;
    if !mechs(init.mech_types).any(|m| m == NTLMSSP) {
        // Only mechanisms gala has not (Kerberos without a domain): what
        // Windows answers is not measured.
        record("no NTLM among the client's mechanisms");
        return Err(Failure::InvalidToken);
    }
    let preferred = first == NTLMSSP;
    let mut neg = Negotiation::new(true, init.mech_types, !preferred).ok_or_else(|| {
        record("a mechanism list over 256 bytes");
        Failure::InvalidToken
    })?;
    match init.token.filter(|_| preferred) {
        Some(negotiate) => {
            let mut challenge = [0u8; ntlm::MAX_MESSAGE];
            let (ctx, n) = Context::challenge(negotiate, &mut challenge)?;
            let len = encode_resp(Some(ACCEPT_INCOMPLETE), true, Some(&challenge[..n]), None, out)?;
            Ok((neg, Some(ctx), len))
        }
        None => {
            if !preferred {
                // The client's first choice, and its optimistic token,
                // go unused (Kerberos: no domain controller; NEGOEX).
                record(mech_name(first));
            }
            neg.phase = Phase::AwaitNegotiate;
            let len = encode_resp(Some(ACCEPT_INCOMPLETE), true, None, None, out)?;
            Ok((neg, None, len))
        }
    }
}

/// Server: a later NegTokenResp, answered in `out`; whether the context
/// is now complete.
pub fn accept_next(
    neg: &mut Negotiation,
    ntlm: &mut Option<Context>,
    token: &[u8],
    out: &mut [u8],
) -> Result<(usize, bool), Failure> {
    let resp = parse_resp(token).ok_or(Failure::InvalidToken)?;
    if resp.state == Some(REJECT) {
        return Err(Failure::LogonDenied);
    }
    let inner = resp.token.ok_or(Failure::InvalidToken)?;
    match neg.phase {
        Phase::AwaitNegotiate => {
            let mut challenge = [0u8; ntlm::MAX_MESSAGE];
            let (ctx, n) = Context::challenge(inner, &mut challenge)?;
            *ntlm = Some(ctx);
            neg.phase = Phase::Ntlm;
            let len =
                encode_resp(Some(ACCEPT_INCOMPLETE), false, Some(&challenge[..n]), None, out)?;
            Ok((len, false))
        }
        Phase::Ntlm => {
            let ctx = ntlm.as_mut().ok_or(Failure::InvalidToken)?;
            ctx.accept(inner)?;
            let types = neg.mech_types();
            let mic = match resp.mic {
                Some(mic) => {
                    if ctx.verify_mic(types, mic) != Some(true) {
                        return Err(Failure::MessageAltered);
                    }
                    Some(ctx.mic(types).ok_or(Failure::InvalidToken)?)
                }
                // Required when NTLM was not the client's first choice.
                None if neg.mic_required => return Err(Failure::InvalidToken),
                None => None,
            };
            neg.phase = Phase::Done;
            let len = encode_resp(
                Some(ACCEPT_COMPLETED),
                false,
                None,
                mic.as_ref().map(|m| &m[..]),
                out,
            )?;
            Ok((len, true))
        }
        Phase::AwaitCompletion | Phase::Done => Err(Failure::InvalidToken),
    }
}

/// The MechTypeList gala's client offers: NTLM alone.
const CLIENT_MECHS: [u8; 14] =
    [0x30, 12, 0x06, 10, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a];

/// Client: a new context and its NegTokenInit (NTLM's NEGOTIATE) in
/// `out`.
pub fn initialize(
    credentials: Credentials,
    out: &mut [u8],
) -> Result<(Negotiation, Context, usize), Failure> {
    let mut negotiate = [0u8; ntlm::MAX_MESSAGE];
    let (ctx, n) = Context::negotiate(credentials, &mut negotiate)?;
    let neg = Negotiation::new(false, &CLIENT_MECHS, false).ok_or(Failure::InvalidToken)?;
    let len = encode_init(&CLIENT_MECHS, &negotiate[..n], out)?;
    Ok((neg, ctx, len))
}

/// Client: the server's NegTokenResp, answered in `out` (nothing once
/// complete); whether the context is now complete.
pub fn initialize_next(
    neg: &mut Negotiation,
    ctx: &mut Context,
    token: &[u8],
    out: &mut [u8],
) -> Result<(usize, bool), Failure> {
    let resp = parse_resp(token).ok_or(Failure::InvalidToken)?;
    if resp.state == Some(REJECT) {
        return Err(Failure::LogonDenied);
    }
    if resp.supported.is_some_and(|m| m != NTLMSSP) {
        return Err(Failure::InvalidToken);
    }
    match neg.phase {
        Phase::Ntlm => {
            let challenge = resp.token.ok_or(Failure::InvalidToken)?;
            let mut authenticate = [0u8; ntlm::MAX_MESSAGE];
            let n = ctx.authenticate(challenge, &mut authenticate)?;
            let mic = ctx.mic(neg.mech_types()).ok_or(Failure::InvalidToken)?;
            neg.phase = Phase::AwaitCompletion;
            let len = encode_resp(None, false, Some(&authenticate[..n]), Some(&mic), out)?;
            Ok((len, false))
        }
        Phase::AwaitCompletion => {
            if resp.state != Some(ACCEPT_COMPLETED) {
                return Err(Failure::InvalidToken);
            }
            // NTLM was the first choice of both: the server's MIC is
            // optional (RFC 4178 section 5), checked when there.
            if let Some(mic) = resp.mic
                && ctx.verify_mic(neg.mech_types(), mic) != Some(true)
            {
                return Err(Failure::MessageAltered);
            }
            neg.phase = Phase::Done;
            Ok((0, true))
        }
        Phase::AwaitNegotiate | Phase::Done => Err(Failure::InvalidToken),
    }
}
