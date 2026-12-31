//! The gala-os.com/connect page's WebAssembly (ROADMAP RS; ARCHITECTURE
//! "Remote sessions from a browser"). JavaScript (web/src/connect.ts)
//! does the WebRTC part with the browser's RTCPeerConnection; this does
//! what needs gala's own formats and RDP:
//!
//! - [`Session::new`] reads the link (the URL's fragment, which never
//!   leaves the browser), [`Session::answer`] makes gala's SDP answer from
//!   it (remote_link::answer_sdp: an ICE-lite DTLS server at the link's
//!   address, the certificate's fingerprint the link's).
//! - The pairing: [`Session::pair_start`] with the code the remote user
//!   typed, [`Session::pair_message`] for gala's answers
//!   (remote_link::pair, SPAKE2 bound to both DTLS fingerprints).
//! - RDP once gala's owner approved: IronRDP's client connector and
//!   active stage (sans-IO), TLS by rustls with the RustCrypto provider,
//!   CredSSP with NTLM by sspi, driven by the bytes the data channel
//!   brings ([`Session::rdp_receive`]); the desktop is an RGBA image the
//!   page puts on a canvas ([`Session::frame_ptr`]); input as fast-path
//!   events ([`Session::mouse`], [`Session::key`]).
//!
//! gala's TLS certificate (rdpsrv's, self-signed) is not checked: the
//! bytes reach rdpsrv only through the data channel, whose DTLS
//! certificate the link pinned and whose pairing the owner approved.

use std::io::{Read, Write};
use std::sync::Arc;

use ironrdp_connector::credssp::{CredsspAuth, CredsspSequence};
use ironrdp_connector::sspi::generator::GeneratorState;
use ironrdp_connector::{
    ClientConnector, ConnectionOutcome, Credentials, DesktopSize, Sequence as _, ServerName,
};
use ironrdp_core::{MonotonicInstant, WriteBuf};
use ironrdp_pdu::gcc::KeyboardType;
use ironrdp_pdu::input::fast_path::{FastPathInputEvent, KeyboardFlags};
use ironrdp_pdu::input::mouse::{MousePdu, PointerFlags};
use ironrdp_pdu::rdp::capability_sets::MajorPlatformType;
use ironrdp_pdu::rdp::client_info::{PerformanceFlags, TimezoneInfo};
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{ActiveStage, ActiveStageBuilder, ActiveStageOutput};
use remote_link::pair::{self, ClientStep};
use remote_link::{Link, answer_sdp};
use wasm_bindgen::prelude::*;

/// gala's RDP certificate is not checked (module comment); the
/// handshake's signatures are.
#[derive(Debug)]
struct AnyCertificate(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// The certificate's SubjectPublicKey (what CredSSP binds to).
fn subject_public_key(cert: &[u8]) -> Option<Vec<u8>> {
    fn der(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
        let (&tag, rest) = b.split_first()?;
        let (&first, rest) = rest.split_first()?;
        let (n, rest) = match first {
            0..=0x7f => (usize::from(first), rest),
            0x81..=0x83 => {
                let k = usize::from(first & 0x7f);
                let len = rest.get(..k)?.iter().fold(0usize, |a, &x| a << 8 | usize::from(x));
                (len, &rest[k..])
            }
            _ => return None,
        };
        Some((tag, rest.get(..n)?, &rest[n..]))
    }
    let (_, certificate, _) = der(cert)?;
    let (_, tbs, _) = der(certificate)?;
    let (tag, _, mut rest) = der(tbs)?;
    if tag == 0xa0 {
        rest = der(rest)?.2;
    }
    for _ in 0..4 {
        rest = der(rest)?.2;
    }
    let (_, spki, _) = der(rest)?;
    let (_, _, rest) = der(spki)?;
    let (_, bits, _) = der(rest)?;
    Some(bits.get(1..)?.to_vec())
}

#[expect(deprecated, reason = "a `Config` literal must name every field, the deprecated one too")]
fn config(
    user: &str,
    password: &str,
    domain: &str,
    width: u16,
    height: u16,
) -> ironrdp_connector::Config {
    ironrdp_connector::Config {
        credentials: Credentials::UsernamePassword {
            username: user.into(),
            password: password.into(),
        },
        domain: (!domain.is_empty()).then(|| domain.into()),
        enable_tls: true,
        enable_credssp: true,
        enable_standard_rdp_security: false,
        keyboard_type: KeyboardType::IBM_ENHANCED,
        keyboard_subtype: 0,
        keyboard_layout: 0x409,
        keyboard_functional_keys_count: 12,
        connection_type: ironrdp_pdu::gcc::ConnectionType::Lan,
        ime_file_name: String::new(),
        dig_product_id: String::new(),
        desktop_size: DesktopSize { width, height },
        monitor_layout: None,
        bitmap: None,
        client_build: 0,
        client_name: "gala-os.com".into(),
        client_dir: "C:\\Windows\\System32\\mstscax.dll".into(),
        platform: MajorPlatformType::UNIX,
        enable_server_pointer: false,
        request_data: None,
        autologon: false,
        enable_audio_playback: false,
        enable_audio_capture: false,
        redirect_multiple_audio_devices: false,
        audio_playback_mode: None,
        compression_type: None,
        pointer_software_rendering: true,
        multitransport_flags: None,
        support_dyn_vc_gfx_protocol: false,
        rdp_version: ironrdp_pdu::gcc::RdpVersion::V5_PLUS,
        performance_flags: PerformanceFlags::default(),
        desktop_scale_factor: 0,
        desktop_physical_size: None,
        desktop_orientation: None,
        device_scale_factor: None,
        monitor_extended_layout: None,
        relative_mouse_input: false,
        hardware_id: None,
        license_cache: None,
        timezone_info: TimezoneInfo::default(),
        dynamic_time_zone: None,
        alternate_shell: String::new(),
        work_dir: String::new(),
        remote_application_mode: false,
        rail_support_level: ironrdp_pdu::rdp::capability_sets::RailSupportLevel::empty(),
    }
}

enum Stage {
    Idle,
    /// X.224 negotiation (before TLS).
    Negotiating(Box<ClientConnector>),
    /// The TLS handshake inside the channel.
    Tls(Box<ClientConnector>),
    /// CredSSP (network level authentication).
    Credssp(Box<ClientConnector>, Box<CredsspSequence>),
    /// The rest of the connection sequence.
    Finalizing(Box<ClientConnector>),
    Active(Box<ActiveStage>),
    Ended(String),
}

fn stage_name(s: &Stage) -> &'static str {
    match s {
        Stage::Idle => "idle",
        Stage::Negotiating(_) => "negotiating",
        Stage::Tls(_) => "tls",
        Stage::Credssp(..) => "credssp",
        Stage::Finalizing(_) => "finalizing",
        Stage::Active(_) => "active",
        Stage::Ended(_) => "ended",
    }
}

#[wasm_bindgen]
pub struct Session {
    link: Link,
    pairing: Option<pair::Client>,
    stage: Stage,
    tls: Option<rustls::ClientConnection>,
    /// Plaintext RDP bytes received and not yet used.
    input: Vec<u8>,
    /// Bytes to send on the channel.
    output: Vec<u8>,
    image: Option<DecodedImage>,
    dirty: bool,
    updates: u32,
    now: u64,
}

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = console, js_name = error)]
    fn console_error(s: &str);
}

#[wasm_bindgen(
    inline_js = "export function js_stack() { Error.stackTraceLimit = 60; return new Error().stack; }"
)]
extern "C" {
    fn js_stack() -> String;
}

/// A panic's message and place on the page's console before the abort
/// (which JavaScript sees only as "unreachable").
fn panic_hook() {
    static SET: std::sync::Once = std::sync::Once::new();
    SET.call_once(|| {
        std::panic::set_hook(Box::new(|info| {
            console_error(&format!("connect: gala_connect panicked: {info}; {}", js_stack()));
        }));
    });
}

fn js_err(e: impl std::fmt::Display) -> JsError {
    JsError::new(&e.to_string())
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("crypto.getRandomValues");
    b
}

fn unhex_fingerprint(s: &str) -> Option<[u8; 32]> {
    let digits: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
    if digits.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, p) in digits.chunks(2).enumerate() {
        out[i] = u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok()?;
    }
    Some(out)
}

/// Fields of a pairing step for the page.
#[wasm_bindgen]
pub struct Step {
    kind: String,
    data: Vec<u8>,
    left: u8,
    text: String,
}

#[wasm_bindgen]
impl Step {
    /// send, hello, paired, wrong, approved, denied, refused.
    #[wasm_bindgen(getter)]
    pub fn kind(&self) -> String {
        self.kind.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn data(&self) -> Vec<u8> {
        self.data.clone()
    }
    #[wasm_bindgen(getter)]
    pub fn left(&self) -> u8 {
        self.left
    }
    #[wasm_bindgen(getter)]
    pub fn text(&self) -> String {
        self.text.clone()
    }
}

fn step(kind: &str, data: Vec<u8>, left: u8, text: &str) -> Step {
    Step { kind: kind.into(), data, left, text: text.into() }
}

#[wasm_bindgen]
impl Session {
    /// The link from the URL's fragment; an error says what is wrong
    /// with it.
    #[wasm_bindgen(constructor)]
    pub fn new(fragment: &str) -> Result<Session, JsError> {
        panic_hook();
        let link = Link::decode(fragment).map_err(|e| JsError::new(e.describe()))?;
        Ok(Session {
            link,
            pairing: None,
            stage: Stage::Idle,
            tls: None,
            input: Vec::new(),
            output: Vec::new(),
            image: None,
            dirty: false,
            updates: 0,
            now: 0,
        })
    }

    /// gala's address and port, as the page shows them.
    pub fn address(&self) -> String {
        match self.link.address {
            remote_link::Address::V4(_) => format!("{}:{}", self.link.address, self.link.port),
            remote_link::Address::V6(_) => format!("[{}]:{}", self.link.address, self.link.port),
        }
    }

    /// The SDP answer for the offer's `mid`.
    pub fn answer(&self, mid: &str) -> String {
        answer_sdp(&self.link, mid)
    }

    /// gala's certificate fingerprint as the SDP writes it.
    pub fn fingerprint(&self) -> String {
        self.link.fingerprint_sdp()
    }

    /// Starts an exchange with the code typed (any spaces or dashes);
    /// `client_fingerprint` is the page's own (its local SDP's
    /// `a=fingerprint:sha-256`). The message to send.
    pub fn pair_start(&mut self, client_fingerprint: &str, code: &str) -> Result<Vec<u8>, JsError> {
        let code =
            pair::normalize_code(code).ok_or_else(|| JsError::new("the code is six digits"))?;
        let fp = unhex_fingerprint(client_fingerprint)
            .ok_or_else(|| JsError::new("the browser's certificate fingerprint is not SHA-256"))?;
        let p = self
            .pairing
            .get_or_insert_with(|| pair::Client::new(self.link.secret, fp, self.link.fingerprint));
        Ok(p.start(code, random::<64>()))
    }

    /// One of gala's pairing messages: what it means and what to send.
    pub fn pair_message(&mut self, msg: &[u8]) -> Step {
        let Some(p) = self.pairing.as_mut() else {
            // HELLO comes before any code is typed.
            let mut tmp = pair::Client::new(self.link.secret, [0; 32], self.link.fingerprint);
            return match tmp.handle(msg) {
                ClientStep::Hello { version, left, name } => {
                    step("hello", vec![version], left, &name)
                }
                _ => step("refused", Vec::new(), 0, "a message before the pairing started"),
            };
        };
        match p.handle(msg) {
            ClientStep::Send(m) => step("send", m, 0, ""),
            ClientStep::Paired => step("paired", Vec::new(), 0, ""),
            ClientStep::Wrong(left) => step("wrong", Vec::new(), left, ""),
            ClientStep::Approved => step("approved", Vec::new(), 0, ""),
            ClientStep::Denied(why) => {
                step("denied", Vec::new(), 0, why.map_or("ended", |w| w.describe()))
            }
            ClientStep::Hello { version, left, name } => step("hello", vec![version], left, &name),
            ClientStep::Refused(why) => step("refused", Vec::new(), 0, why),
        }
    }

    /// Starts RDP (after the owner's approval): the bytes to send first.
    pub fn rdp_start(
        &mut self,
        user: &str,
        password: &str,
        domain: &str,
        width: u16,
        height: u16,
        now_ms: f64,
    ) -> Result<Vec<u8>, JsError> {
        self.clock(now_ms);
        let local = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
        let connector = ClientConnector::new(config(user, password, domain, width, height), local);
        self.stage = Stage::Negotiating(Box::new(connector));
        self.drive().map_err(js_err)?;
        Ok(std::mem::take(&mut self.output))
    }

    /// Bytes from the channel; the bytes to send back.
    pub fn rdp_receive(&mut self, data: &[u8], now_ms: f64) -> Result<Vec<u8>, JsError> {
        self.clock(now_ms);
        if let Some(tls) = &mut self.tls {
            let mut rest = data;
            while !rest.is_empty() {
                tls.read_tls(&mut rest).map_err(js_err)?;
                tls.process_new_packets().map_err(|e| js_err(format!("TLS: {e}")))?;
                let mut buf = [0u8; 16384];
                loop {
                    match tls.reader().read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => self.input.extend_from_slice(&buf[..n]),
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                        Err(e) => return Err(js_err(e)),
                    }
                }
            }
        } else {
            self.input.extend_from_slice(data);
        }
        if let Err(e) = self.drive() {
            self.stage = Stage::Ended(e.clone());
            return Err(JsError::new(&e));
        }
        self.flush_tls();
        Ok(std::mem::take(&mut self.output))
    }

    /// negotiating, tls, credssp, finalizing, active, ended.
    pub fn rdp_stage(&self) -> String {
        stage_name(&self.stage).into()
    }

    /// Why the session ended, if it did.
    pub fn rdp_ended(&self) -> Option<String> {
        match &self.stage {
            Stage::Ended(why) => Some(why.clone()),
            _ => None,
        }
    }

    pub fn width(&self) -> u16 {
        self.image.as_ref().map_or(0, DecodedImage::width)
    }

    pub fn height(&self) -> u16 {
        self.image.as_ref().map_or(0, DecodedImage::height)
    }

    /// Graphics updates received.
    pub fn updates(&self) -> u32 {
        self.updates
    }

    /// Whether the image changed since the last call.
    pub fn take_dirty(&mut self) -> bool {
        std::mem::take(&mut self.dirty)
    }

    /// Where the desktop's RGBA pixels are in the module's memory.
    pub fn frame_ptr(&self) -> *const u8 {
        self.image.as_ref().map_or(std::ptr::null(), |i| i.data().as_ptr())
    }

    pub fn frame_len(&self) -> usize {
        self.image.as_ref().map_or(0, |i| i.data().len())
    }

    /// A pointer event: `buttons` as MouseEvent.buttons, `pressed` /
    /// `released` the button that changed (0 left, 2 right, -1 none),
    /// `wheel` notches. The bytes to send.
    pub fn mouse(&mut self, x: u16, y: u16, button: i32, down: bool, wheel: i16) -> Vec<u8> {
        let mut flags = PointerFlags::MOVE;
        match button {
            0 => {
                flags = PointerFlags::LEFT_BUTTON
                    | if down { PointerFlags::DOWN } else { PointerFlags::empty() }
            }
            2 => {
                flags = PointerFlags::RIGHT_BUTTON
                    | if down { PointerFlags::DOWN } else { PointerFlags::empty() }
            }
            _ => {}
        }
        let mut units = 0;
        if wheel != 0 {
            flags = PointerFlags::VERTICAL_WHEEL;
            if wheel < 0 {
                flags |= PointerFlags::WHEEL_NEGATIVE;
            }
            units = 120 * wheel;
        }
        let ev = FastPathInputEvent::MouseEvent(MousePdu {
            flags,
            number_of_wheel_rotation_units: units,
            x_position: x,
            y_position: y,
        });
        self.input_events(&[ev])
    }

    /// A key by set-1 scan code; `extended` for the E0 keys.
    pub fn key(&mut self, scan: u8, extended: bool, released: bool) -> Vec<u8> {
        let mut flags = KeyboardFlags::empty();
        if extended {
            flags |= KeyboardFlags::EXTENDED;
        }
        if released {
            flags |= KeyboardFlags::RELEASE;
        }
        self.input_events(&[FastPathInputEvent::KeyboardEvent(flags, scan)])
    }

    /// The client's end: the shutdown request (the session stays on gala,
    /// disconnected). The bytes to send.
    pub fn disconnect(&mut self) -> Vec<u8> {
        if let Stage::Active(stage) = &mut self.stage
            && let Ok(outputs) = stage.graceful_shutdown()
        {
            self.outputs(outputs);
        }
        self.flush_tls();
        std::mem::take(&mut self.output)
    }
}

impl Session {
    fn clock(&mut self, now_ms: f64) {
        self.now = now_ms as u64;
    }

    fn input_events(&mut self, events: &[FastPathInputEvent]) -> Vec<u8> {
        if let (Stage::Active(stage), Some(image)) = (&mut self.stage, &mut self.image)
            && let Ok(outputs) = stage.process_fastpath_input(image, events)
        {
            self.outputs(outputs);
        }
        self.flush_tls();
        std::mem::take(&mut self.output)
    }

    /// Plaintext out: through TLS once it is up.
    fn send(&mut self, bytes: &[u8]) {
        match &mut self.tls {
            Some(tls) => {
                let _ = tls.writer().write_all(bytes);
            }
            None => self.output.extend_from_slice(bytes),
        }
    }

    fn flush_tls(&mut self) {
        if let Some(tls) = &mut self.tls {
            while tls.wants_write() {
                if tls.write_tls(&mut self.output).is_err() {
                    break;
                }
            }
        }
    }

    fn outputs(&mut self, outputs: Vec<ActiveStageOutput>) {
        for out in outputs {
            match out {
                ActiveStageOutput::ResponseFrame(frame) => self.send(&frame),
                ActiveStageOutput::GraphicsUpdate(_) => {
                    self.updates += 1;
                    self.dirty = true;
                }
                ActiveStageOutput::Terminate(reason) => {
                    self.stage = Stage::Ended(format!("the server ended the session: {reason:?}"));
                }
                _ => {}
            }
        }
    }

    fn at(&self) -> Option<MonotonicInstant> {
        Some(MonotonicInstant::from_millis(self.now))
    }

    /// Runs the stages over what has arrived, as far as it goes.
    fn drive(&mut self) -> Result<(), String> {
        let mut buf = WriteBuf::new();
        loop {
            match std::mem::replace(&mut self.stage, Stage::Idle) {
                Stage::Negotiating(mut c) | Stage::Finalizing(mut c)
                    if c.should_perform_multitransport() =>
                {
                    buf.clear();
                    let w = c.skip_multitransport(&mut buf).map_err(|e| format!("{e}"))?;
                    if let Some(n) = w.size() {
                        let b = buf[..n].to_vec();
                        self.send(&b);
                    }
                    self.stage = Stage::Finalizing(c);
                }
                Stage::Negotiating(mut c) => {
                    if c.should_perform_security_upgrade() {
                        let provider = Arc::new(rustls_rustcrypto::provider());
                        let mut config =
                            rustls::ClientConfig::builder_with_provider(provider.clone())
                                .with_safe_default_protocol_versions()
                                .map_err(|e| format!("TLS versions: {e}"))?
                                .dangerous()
                                .with_custom_certificate_verifier(Arc::new(AnyCertificate(
                                    provider,
                                )))
                                .with_no_client_auth();
                        config.resumption = rustls::client::Resumption::disabled();
                        let name = rustls::pki_types::ServerName::try_from("gala")
                            .map_err(|e| e.to_string())?;
                        let mut tls = rustls::ClientConnection::new(Arc::new(config), name)
                            .map_err(|e| format!("TLS: {e}"))?;
                        // What arrived after the negotiation's answer is TLS.
                        let early = std::mem::take(&mut self.input);
                        if !early.is_empty() {
                            tls.read_tls(&mut &early[..]).map_err(|e| e.to_string())?;
                            tls.process_new_packets().map_err(|e| format!("TLS: {e}"))?;
                        }
                        self.tls = Some(tls);
                        self.flush_tls();
                        self.stage = Stage::Tls(c);
                        continue;
                    }
                    if !self.step(&mut c, &mut buf)? {
                        self.stage = Stage::Negotiating(c);
                        return Ok(());
                    }
                    self.stage = Stage::Negotiating(c);
                }
                Stage::Tls(mut c) => {
                    let tls = self.tls.as_ref().expect("TLS");
                    if tls.is_handshaking() {
                        self.stage = Stage::Tls(c);
                        return Ok(());
                    }
                    let cert = tls
                        .peer_certificates()
                        .and_then(|c| c.first())
                        .ok_or("gala sent no certificate")?;
                    let key = subject_public_key(cert).ok_or("gala's certificate has no key")?;
                    c.mark_security_upgrade_as_done();
                    if c.should_perform_credssp() {
                        let (mut seq, request) = CredsspSequence::init_for_connector(
                            &c,
                            ServerName::new("gala"),
                            key,
                            CredsspAuth::Ntlm,
                        )
                        .map_err(|e| format!("CredSSP: {e}"))?;
                        self.credssp_round(&mut seq, request, &mut buf)?;
                        self.stage = Stage::Credssp(c, Box::new(seq));
                    } else {
                        self.stage = Stage::Finalizing(c);
                    }
                }
                Stage::Credssp(mut c, mut seq) => {
                    let Some(hint) = seq.next_pdu_hint() else {
                        c.complete_credssp(*seq).map_err(|e| format!("CredSSP: {e}"))?;
                        self.stage = Stage::Finalizing(c);
                        continue;
                    };
                    // A hint's size is the PDU's once its header is in,
                    // whether or not the rest has arrived.
                    let Some((_, len)) = hint
                        .find_size(&self.input)
                        .map_err(|e| format!("{e}"))?
                        .filter(|&(_, len)| self.input.len() >= len)
                    else {
                        self.stage = Stage::Credssp(c, seq);
                        return Ok(());
                    };
                    let pdu: Vec<u8> = self.input.drain(..len).collect();
                    match seq
                        .decode_server_message(&pdu)
                        .map_err(|e| format!("logon refused: {e}"))?
                    {
                        Some(request) => {
                            self.credssp_round(&mut seq, request, &mut buf)?;
                            self.stage = Stage::Credssp(c, seq);
                        }
                        None => {
                            c.complete_credssp(*seq).map_err(|e| format!("CredSSP: {e}"))?;
                            self.stage = Stage::Finalizing(c);
                        }
                    }
                }
                Stage::Finalizing(mut c) => {
                    if let Some(outcome) = c.state.take_outcome() {
                        let ConnectionOutcome::Connected(result) = outcome else {
                            return Err("gala redirected the connection".into());
                        };
                        self.image = Some(DecodedImage::new(
                            ironrdp_graphics::image_processing::PixelFormat::RgbA32,
                            result.desktop_size.width,
                            result.desktop_size.height,
                        ));
                        let stage = ActiveStageBuilder {
                            static_channels: result.static_channels,
                            user_channel_id: result.user_channel_id,
                            io_channel_id: result.io_channel_id,
                            message_channel_id: result.message_channel_id,
                            share_id: result.share_id,
                            compression_type: result.compression_type,
                            enable_server_pointer: result.enable_server_pointer,
                            pointer_software_rendering: result.pointer_software_rendering,
                        }
                        .build();
                        self.stage = Stage::Active(Box::new(stage));
                        continue;
                    }
                    if !self.step(&mut c, &mut buf)? {
                        self.stage = Stage::Finalizing(c);
                        return Ok(());
                    }
                    self.stage = Stage::Finalizing(c);
                }
                Stage::Active(mut stage) => {
                    let Some(info) = ironrdp_pdu::find_size(&self.input)
                        .map_err(|e| format!("{e}"))?
                        .filter(|info| self.input.len() >= info.length)
                    else {
                        self.stage = Stage::Active(stage);
                        return Ok(());
                    };
                    let frame: Vec<u8> = self.input.drain(..info.length).collect();
                    let image = self.image.as_mut().expect("image");
                    let at = Some(MonotonicInstant::from_millis(self.now));
                    let outputs = stage
                        .process(image, info.action, &frame, at)
                        .map_err(|e| format!("decode: {e:?}"))?;
                    self.stage = Stage::Active(stage);
                    self.outputs(outputs);
                    if matches!(self.stage, Stage::Ended(_)) {
                        return Ok(());
                    }
                }
                s @ (Stage::Idle | Stage::Ended(_)) => {
                    self.stage = s;
                    return Ok(());
                }
            }
            self.flush_tls();
        }
    }

    /// One connector step if its PDU has arrived (or it needs none);
    /// false when it waits for more bytes.
    fn step(&mut self, c: &mut ClientConnector, buf: &mut WriteBuf) -> Result<bool, String> {
        buf.clear();
        let written = match c.next_pdu_hint() {
            Some(hint) => {
                let Some((matched, len)) = hint
                    .find_size(&self.input)
                    .map_err(|e| format!("{e}"))?
                    .filter(|&(_, len)| self.input.len() >= len)
                else {
                    return Ok(false);
                };
                let pdu: Vec<u8> = self.input.drain(..len).collect();
                if !matched {
                    return Ok(true);
                }
                c.step(&pdu, self.at(), buf).map_err(|e| format!("{e}"))?
            }
            None => c.step_no_input(buf).map_err(|e| format!("{e}"))?,
        };
        if let Some(n) = written.size() {
            let b = buf[..n].to_vec();
            self.send(&b);
        }
        Ok(true)
    }

    fn credssp_round(
        &mut self,
        seq: &mut CredsspSequence,
        request: ironrdp_connector::sspi::credssp::TsRequest,
        buf: &mut WriteBuf,
    ) -> Result<(), String> {
        let state = {
            let mut generator = seq.process_ts_request(request);
            match generator.start() {
                GeneratorState::Completed(state) => state.map_err(|e| format!("CredSSP: {e}"))?,
                GeneratorState::Suspended(_) => {
                    return Err("CredSSP asked for a network request".into());
                }
            }
        };
        buf.clear();
        let written = seq.handle_process_result(state, buf).map_err(|e| format!("CredSSP: {e}"))?;
        if let Some(n) = written.size() {
            let b = buf[..n].to_vec();
            self.send(&b);
        }
        Ok(())
    }
}
