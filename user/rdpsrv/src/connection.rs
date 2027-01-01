//! A connection after its security is in place (TLS, CredSSP): the rest
//! of [MS-RDPBCGR]'s connection sequence (1.3.1.1) and the active
//! session, as a state machine with no I/O. `receive` takes one PDU as
//! it came (TPKT or fast-path, decrypted) and gives what happened;
//! `take_output` the bytes to send. The service (`src/main.rs`) carries
//! them over TLS and does what the events ask: the session's desktop
//! shown by a Remote presenter, input brought to it.

use alloc::vec::Vec;

use crate::bitmap;
use crate::input::{self, Event as Input};
use crate::mcs::{self, ClientData, Domain};
use crate::share::{self, ClientCaps, ClientInfo, Slow};
use crate::wire::{Error, Result};
use crate::x224;

/// The largest desktop a client may ask for (gala's frame limit).
pub const MAX_SIDE: u16 = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    ConnectInitial,
    ErectDomain,
    AttachUser,
    ChannelJoin,
    ClientInfo,
    ConfirmActive,
    Finalization,
    Active,
    Closed,
}

/// What a received PDU meant.
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    /// The client's data blocks: its desktop size, depth, channels.
    Connected(ClientData),
    /// The Client Info PDU: who the client says it is.
    ClientInfo(ClientInfo),
    /// The capability exchange is done (what the client takes).
    Capabilities(ClientCaps),
    /// Finalization is done: updates may be sent (the session's whole
    /// desktop first).
    Active,
    Input(Vec<Input>),
    /// The client asks for these areas again.
    Refresh(Vec<share::Area>),
    /// The client wants updates (true) or none (minimized).
    Output(bool),
    /// The client ended the connection (Disconnect Provider Ultimatum's
    /// reason).
    Disconnected(u8),
}

pub struct Connection {
    state: State,
    requested: u32,
    selected: u32,
    client: ClientData,
    caps: ClientCaps,
    channels: Vec<u16>,
    joined: usize,
    out: Vec<u8>,
    /// Desktop size and depth (the client's, within MAX_SIDE).
    width: u16,
    height: u16,
    bpp: u16,
    /// The desktop's size whatever the client asks (`fix_desktop`).
    fixed: Option<(u16, u16)>,
}

impl Connection {
    /// A connection whose client asked for `requested` protocols and got
    /// `selected`.
    pub fn new(requested: u32, selected: u32) -> Connection {
        Connection {
            state: State::ConnectInitial,
            requested,
            selected,
            client: ClientData::default(),
            caps: ClientCaps::default(),
            channels: Vec::new(),
            joined: 0,
            out: Vec::new(),
            width: 0,
            height: 0,
            bpp: 32,
            fixed: None,
        }
    }

    /// The desktop is `w` x `h` whatever size the client asks for (remote
    /// assistance: the console's screen, which the helper's client shows
    /// as it is; [MS-RDPBCGR] 3.3.5.3.13, the Demand Active's Bitmap
    /// Capability Set gives the client the server's size).
    pub fn fix_desktop(&mut self, w: u16, h: u16) {
        self.fixed = Some((w.min(MAX_SIDE), h.min(MAX_SIDE)));
    }

    /// The bytes to send now.
    pub fn take_output(&mut self) -> Vec<u8> {
        core::mem::take(&mut self.out)
    }

    pub fn is_active(&self) -> bool {
        self.state == State::Active
    }

    /// The session's desktop size and colour depth (once connected).
    pub fn desktop(&self) -> (u16, u16, u16) {
        (self.width, self.height, self.bpp)
    }

    fn send_slow(&mut self, pdu: &[u8]) {
        let mcs = mcs::send_data_indication(mcs::IO_CHANNEL, pdu);
        self.out.extend_from_slice(&x224::data(&mcs));
    }

    fn send_mcs(&mut self, pdu: &[u8]) {
        self.out.extend_from_slice(&x224::data(pdu));
    }

    /// One PDU from the client.
    pub fn receive(&mut self, pdu: &[u8]) -> Result<Option<Event>> {
        if pdu.first() != Some(&3) {
            // Fast-path input, only once active.
            if self.state != State::Active {
                return Err(Error("fast-path input before the session is active"));
            }
            return Ok(Some(Event::Input(input::parse_fastpath(pdu)?)));
        }
        let payload = x224::parse_data(pdu)?;
        match self.state {
            State::ConnectInitial => {
                let data = mcs::parse_connect_initial(payload)?;
                if let Some(s) = data.selected_protocol
                    && s != self.selected
                {
                    return Err(Error("the client's serverSelectedProtocol differs"));
                }
                (self.width, self.height) =
                    self.fixed.unwrap_or((data.width.min(MAX_SIDE), data.height.min(MAX_SIDE)));
                self.bpp = data.bpp;
                self.channels = mcs::channel_ids(&data);
                let response = mcs::connect_response(&data, self.requested);
                self.send_mcs(&response);
                self.client = data.clone();
                self.state = State::ErectDomain;
                Ok(Some(Event::Connected(data)))
            }
            _ => self.domain(payload),
        }
    }

    fn domain(&mut self, payload: &[u8]) -> Result<Option<Event>> {
        let pdu = mcs::parse_domain(payload)?;
        if let Domain::Disconnect(reason) = pdu {
            self.state = State::Closed;
            return Ok(Some(Event::Disconnected(reason)));
        }
        match (self.state, pdu) {
            (State::ErectDomain, Domain::ErectDomain) => {
                self.state = State::AttachUser;
                Ok(None)
            }
            (State::AttachUser, Domain::AttachUser) => {
                self.send_mcs(&mcs::attach_user_confirm());
                self.state = State::ChannelJoin;
                Ok(None)
            }
            (State::ChannelJoin, Domain::ChannelJoin { channel, .. }) => {
                let known = channel == mcs::USER_CHANNEL
                    || channel == mcs::IO_CHANNEL
                    || self.channels.contains(&channel);
                if !known {
                    return Err(Error("join of an unknown channel"));
                }
                self.send_mcs(&mcs::channel_join_confirm(channel));
                self.joined += 1;
                if self.joined == self.channels.len() + 2 {
                    self.state = State::ClientInfo;
                }
                Ok(None)
            }
            // A client that skips the channel joins (or joins fewer)
            // goes straight to its Client Info.
            (State::ChannelJoin | State::ClientInfo, Domain::SendData { channel, data })
                if channel == mcs::IO_CHANNEL && data.len() >= 4 && data[0] & 0x40 != 0 =>
            {
                let info = share::parse_client_info(data)?;
                self.send_slow(&share::license_valid_client());
                let demand = share::demand_active(self.width, self.height, self.bpp);
                self.send_slow(&demand);
                self.state = State::ConfirmActive;
                Ok(Some(Event::ClientInfo(info)))
            }
            (_, Domain::SendData { channel, data }) if channel == mcs::IO_CHANNEL => {
                self.slow(data)
            }
            // Virtual channel data: no channel is served yet.
            (
                State::ConfirmActive | State::Finalization | State::Active,
                Domain::SendData { .. },
            ) => Ok(None),
            _ => Err(Error("MCS PDU out of sequence")),
        }
    }

    fn slow(&mut self, data: &[u8]) -> Result<Option<Event>> {
        match (self.state, share::parse_slow(data)?) {
            (State::ConfirmActive, Slow::ConfirmActive(caps)) => {
                self.caps = caps;
                self.state = State::Finalization;
                Ok(Some(Event::Capabilities(caps)))
            }
            (State::Finalization, Slow::Data(t, body)) => {
                if let Some(answer) = share::finalization_answer(t, body) {
                    self.send_slow(&answer);
                }
                if t == share::PDUTYPE2_FONTLIST {
                    self.state = State::Active;
                    return Ok(Some(Event::Active));
                }
                Ok(None)
            }
            (State::Active, Slow::Data(t, body)) => self.active(t, body),
            (_, Slow::Other(_)) => Ok(None),
            _ => Err(Error("share PDU out of sequence")),
        }
    }

    fn active(&mut self, pdu_type2: u8, body: &[u8]) -> Result<Option<Event>> {
        Ok(match pdu_type2 {
            share::PDUTYPE2_INPUT => Some(Event::Input(input::parse_slowpath(body)?)),
            share::PDUTYPE2_REFRESH_RECT => Some(Event::Refresh(share::parse_refresh(body)?)),
            share::PDUTYPE2_SUPPRESS_OUTPUT => Some(Event::Output(share::parse_suppress(body)?)),
            share::PDUTYPE2_SHUTDOWN_REQUEST => {
                // The session stays (a disconnect, not a logoff); the
                // client disconnects when it is denied.
                self.send_slow(&share::shutdown_denied());
                None
            }
            // Synchronize, control and the like again: answered as in
            // finalization.
            t => {
                if let Some(answer) = share::finalization_answer(t, body) {
                    self.send_slow(&answer);
                }
                None
            }
        })
    }

    /// How bitmaps go to this client: compressed if its Bitmap
    /// capability set takes them, with TS_CD_HEADER unless its General
    /// one says NO_BITMAP_COMPRESSION_HDR.
    pub fn compression(&self) -> bitmap::Compression {
        if self.caps.compression {
            bitmap::Compression::Compressed { header: !self.caps.no_compression_header }
        } else {
            bitmap::Compression::None
        }
    }

    /// Queues area (x, y, w, h) of the desktop, `pixels` (0x00RRGGBB, `w`
    /// a row), as bitmap updates: fast-path if the client takes it,
    /// compressed where the client takes that and it is smaller. The
    /// area's bitmap data, uncompressed and as sent (`raw`, `sent`; with
    /// `compressed` true if any tile was).
    pub fn send_area(&mut self, x: u32, y: u32, w: u32, h: u32, pixels: &[u32]) -> bitmap::Sent {
        let compression = self.compression();
        let mut total = bitmap::Sent::default();
        for (tx, ty, tw, th) in bitmap::tiles(x, y, w, h) {
            let mut tile = Vec::with_capacity((tw * th) as usize);
            for row in 0..th {
                let at = ((ty - y + row) * w + (tx - x)) as usize;
                tile.extend_from_slice(&pixels[at..at + tw as usize]);
            }
            let sent = if self.caps.fastpath_output {
                let (pdu, sent) =
                    bitmap::fastpath_tile((tx, ty, tw, th), &tile, self.bpp, compression);
                self.out.extend_from_slice(&pdu);
                sent
            } else {
                let (pdu, sent) =
                    bitmap::slowpath_tile((tx, ty, tw, th), &tile, self.bpp, compression);
                self.send_slow(&pdu);
                sent
            };
            total.raw += sent.raw;
            total.sent += sent.sent;
            total.compressed |= sent.compressed;
        }
        total
    }

    /// The server ends the connection: the reason (ERRINFO_*), then the
    /// Disconnect Provider Ultimatum.
    pub fn close(&mut self, error_info: Option<u32>) {
        if let Some(code) = error_info
            && matches!(self.state, State::ConfirmActive | State::Finalization | State::Active)
        {
            self.send_slow(&share::set_error_info(code));
        }
        if self.state != State::ConnectInitial {
            self.send_mcs(&mcs::disconnect_ultimatum());
        }
        self.state = State::Closed;
    }
}
