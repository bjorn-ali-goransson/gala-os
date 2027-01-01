//! xtask's RDP client (ROADMAP RS step B3b): IronRDP's client connecting
//! to gala's RDP server through a forwarded port, with network level
//! authentication (CredSSP with NTLM's own tokens, or with Negotiate:
//! NTLM inside SPNEGO as mstsc sends it; IronRDP's sspi), over rustls with
//! the RustCrypto provider. It keeps the desktop it receives, so a check
//! can look at pixels, and sends the mouse and keys as fast-path input.
//! rdpsrv's host tests use it too (`Options::insecure_test`).

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ironrdp_connector::credssp::{CredsspAuth, CredsspSequence};
use ironrdp_connector::sspi::generator::GeneratorState;
use ironrdp_connector::{
    ClientConnector, ClientConnectorState, Credentials, DesktopSize, ServerName,
};
use ironrdp_pdu::gcc::KeyboardType;
use ironrdp_pdu::input::fast_path::{FastPathInputEvent, KeyboardFlags};
use ironrdp_pdu::input::mouse::{MousePdu, PointerFlags};
use ironrdp_pdu::rdp::capability_sets::MajorPlatformType;
use ironrdp_pdu::rdp::client_info::{PerformanceFlags, TimezoneInfo};
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{ActiveStage, ActiveStageBuilder, ActiveStageOutput};

pub type Result<T> = std::result::Result<T, String>;

/// How to connect.
#[derive(Clone)]
pub struct Options {
    pub addr: String,
    pub user: String,
    pub password: String,
    pub domain: Option<String>,
    pub width: u16,
    pub height: u16,
    /// Offer network level authentication (CredSSP); off asks for TLS
    /// alone, which gala's server refuses.
    pub credssp: bool,
    /// CredSSP with Negotiate (SPNEGO around NTLM: mstsc's and the
    /// Windows App's tokens) rather than NTLM's own tokens (FreeRDP's).
    pub spnego: bool,
    /// rdpsrv's host tests: the server selected TLS, but neither side
    /// runs it (the protocol after the security exchange is what they
    /// test).
    pub insecure_test: bool,
    /// The colour depth asked for (32, 24, 16; None: IronRDP's, 32).
    pub bpp: Option<u32>,
}

/// The connection's stream: TCP, or TLS over it.
enum Stream {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

impl Stream {
    fn tcp(&self) -> &TcpStream {
        match self {
            Stream::Plain(s) => s,
            Stream::Tls(s) => s.get_ref(),
        }
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Stream::Plain(s) => s.read(buf),
            Stream::Tls(s) => s.read(buf),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Stream::Plain(s) => s.write(buf),
            Stream::Tls(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Stream::Plain(s) => s.flush(),
            Stream::Tls(s) => s.flush(),
        }
    }
}

/// A server certificate is not checked (gala's is self-signed; mstsc
/// asks its user the same question); the handshake's signatures are.
#[derive(Debug)]
struct AnyCertificate(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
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
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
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

/// A DER element at the start of `b`: (tag, contents, rest).
fn der(b: &[u8]) -> Result<(u8, &[u8], &[u8])> {
    let bad = || "bad DER in the server's certificate".to_string();
    let (&tag, rest) = b.split_first().ok_or_else(bad)?;
    let (&first, rest) = rest.split_first().ok_or_else(bad)?;
    let (n, rest) = match first {
        0..=0x7f => (usize::from(first), rest),
        0x81..=0x83 => {
            let k = usize::from(first & 0x7f);
            let len =
                rest.get(..k).ok_or_else(bad)?.iter().fold(0usize, |a, &x| a << 8 | usize::from(x));
            (len, &rest[k..])
        }
        _ => return Err(bad()),
    };
    let body = rest.get(..n).ok_or_else(bad)?;
    Ok((tag, body, &rest[n..]))
}

/// The certificate's SubjectPublicKey (what CredSSP binds to).
pub fn subject_public_key(cert: &[u8]) -> Result<Vec<u8>> {
    let (_, certificate, _) = der(cert)?;
    let (_, tbs, _) = der(certificate)?;
    let (tag, _, mut rest) = der(tbs)?;
    if tag != 0xa0 {
        // No version field: the serial was first.
    } else {
        rest = der(rest)?.2; // serial
    }
    for _ in 0..4 {
        rest = der(rest)?.2; // signature, issuer, validity, subject
    }
    let (_, spki, _) = der(rest)?;
    let (_, _, rest) = der(spki)?;
    let (_, bits, _) = der(rest)?;
    Ok(bits.get(1..).ok_or("empty public key")?.to_vec())
}

fn tls_upgrade(tcp: TcpStream) -> Result<(Stream, Vec<u8>)> {
    let provider = Arc::new(rustls_rustcrypto::provider());
    let config = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS versions: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnyCertificate(provider)))
        .with_no_client_auth();
    let mut config = config;
    // CredSSP needs the TLS session's keys through the whole connection;
    // RDP servers do not resume sessions.
    config.resumption = rustls::client::Resumption::disabled();
    let name = rustls::pki_types::ServerName::try_from("gala").map_err(|e| e.to_string())?;
    let conn =
        rustls::ClientConnection::new(Arc::new(config), name).map_err(|e| format!("TLS: {e}"))?;
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    while tls.conn.is_handshaking() {
        tls.conn.complete_io(&mut tls.sock).map_err(|e| format!("TLS handshake: {e}"))?;
    }
    let cert = tls
        .conn
        .peer_certificates()
        .and_then(|c| c.first())
        .ok_or("the server sent no certificate")?;
    let key = subject_public_key(cert)?;
    Ok((Stream::Tls(Box::new(tls)), key))
}

#[expect(deprecated, reason = "a `Config` literal must name every field, the deprecated one too")]
fn config(o: &Options) -> ironrdp_connector::Config {
    ironrdp_connector::Config {
        credentials: Credentials::UsernamePassword {
            username: o.user.clone(),
            password: o.password.clone(),
        },
        domain: o.domain.clone(),
        enable_tls: true,
        enable_credssp: o.credssp,
        enable_standard_rdp_security: false,
        keyboard_type: KeyboardType::IBM_ENHANCED,
        keyboard_subtype: 0,
        keyboard_layout: 0x409,
        keyboard_functional_keys_count: 12,
        connection_type: ironrdp_pdu::gcc::ConnectionType::Lan,
        ime_file_name: String::new(),
        dig_product_id: String::new(),
        desktop_size: DesktopSize { width: o.width, height: o.height },
        monitor_layout: None,
        bitmap: o.bpp.map(|color_depth| ironrdp_connector::BitmapConfig {
            lossy_compression: false,
            color_depth,
            codecs: ironrdp_pdu::rdp::capability_sets::BitmapCodecs(Vec::new()),
            drawing_orders: false,
        }),
        client_build: 0,
        client_name: "xtask-rdp".to_owned(),
        client_dir: "C:\\Windows\\System32\\mstscax.dll".to_owned(),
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

/// The connection after the security upgrade: CredSSP with `auth`, then
/// the rest of the sequence. ironrdp_blocking's connect_finalize, but
/// with the package chosen here: connect_finalize runs Negotiate only
/// with a Kerberos configuration (Kerberos from the start, a KDC asked),
/// while `CredsspAuth::Negotiate(None)` starts SPNEGO with NTLM, which
/// is what a client without a domain (mstsc on a workgroup machine)
/// sends.
fn finalize<S: Read + Write>(
    mut connector: ClientConnector,
    framed: &mut ironrdp_blocking::Framed<S>,
    key: Vec<u8>,
    auth: CredsspAuth,
) -> ironrdp_connector::ConnectorResult<ironrdp_connector::ConnectionOutcome> {
    let mut buf = ironrdp_core::WriteBuf::new();
    if connector.should_perform_credssp() {
        let (mut sequence, mut request) =
            CredsspSequence::init_for_connector(&connector, ServerName::new("gala"), key, auth)?;
        loop {
            let state = {
                let mut generator = sequence.process_ts_request(request);
                match generator.start() {
                    GeneratorState::Completed(state) => state.map_err(|e| {
                        ironrdp_connector::ConnectorError::new(
                            "CredSSP",
                            ironrdp_connector::ConnectorErrorKind::Credssp(e),
                        )
                    })?,
                    // NTLM asks no network (no KDC).
                    GeneratorState::Suspended(_) => {
                        return Err(ironrdp_connector::general_err!(
                            "CredSSP asked for a network request"
                        ));
                    }
                }
            };
            buf.clear();
            let written = sequence.handle_process_result(state, &mut buf)?;
            if let Some(n) = written.size() {
                framed
                    .write_all(&buf[..n])
                    .map_err(|e| ironrdp_connector::custom_err!("write all", e))?;
            }
            let Some(hint) = sequence.next_pdu_hint() else { break };
            let pdu = framed
                .read_by_hint(hint)
                .map_err(|e| ironrdp_connector::custom_err!("read frame by hint", e))?;
            match sequence.decode_server_message(&pdu)? {
                Some(next) => request = next,
                None => break,
            }
        }
        connector.complete_credssp(sequence)?;
    }
    loop {
        if connector.should_perform_multitransport() {
            buf.clear();
            let written = connector.skip_multitransport(&mut buf)?;
            if written.size().is_some() {
                framed
                    .write_all(buf.filled())
                    .map_err(|e| ironrdp_connector::custom_err!("write all", e))?;
            }
            continue;
        }
        ironrdp_blocking::single_sequence_step(framed, &mut connector, &mut buf)?;
        if let Some(outcome) = connector.state.take_outcome() {
            return Ok(outcome);
        }
    }
}

/// A connected client and the desktop it has received.
pub struct Client {
    framed: ironrdp_blocking::Framed<Stream>,
    stage: ActiveStage,
    image: DecodedImage,
    /// Graphics updates received.
    pub updates: usize,
    /// The server ended the session (its reason, if it gave one).
    pub ended: Option<String>,
}

impl Client {
    /// Connects and logs on; Err says where it failed (the server's
    /// refusal, the logon).
    pub fn connect(o: &Options) -> Result<Client> {
        let tcp = TcpStream::connect(&o.addr).map_err(|e| format!("connect {}: {e}", o.addr))?;
        tcp.set_read_timeout(Some(Duration::from_secs(120))).map_err(|e| e.to_string())?;
        let local = tcp.local_addr().map_err(|e| e.to_string())?;
        let mut framed = ironrdp_blocking::Framed::new(tcp);
        let mut connector = ClientConnector::new(config(o), local);
        let should = ironrdp_blocking::connect_begin(&mut framed, &mut connector)
            .map_err(|e| format!("negotiation: {e}"))?;
        let tcp = framed.into_inner_no_leftover();
        if !matches!(connector.state, ClientConnectorState::EnhancedSecurityUpgrade { .. }) {
            return Err("no security upgrade after the negotiation".into());
        }
        let (stream, key) =
            if o.insecure_test { (Stream::Plain(tcp), Vec::new()) } else { tls_upgrade(tcp)? };
        let _upgraded = ironrdp_blocking::mark_as_upgraded(should, &mut connector);
        let mut framed = ironrdp_blocking::Framed::new(stream);
        let auth = if o.spnego { CredsspAuth::Negotiate(None) } else { CredsspAuth::Ntlm };
        let result = finalize(connector, &mut framed, key, auth)
            .and_then(ironrdp_connector::ConnectionOutcome::into_connected)
            .map_err(|e| format!("logon: {e:?}"))?;
        let image = DecodedImage::new(
            ironrdp_graphics::image_processing::PixelFormat::RgbA32,
            result.desktop_size.width,
            result.desktop_size.height,
        );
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
        Ok(Client { framed, stage, image, updates: 0, ended: None })
    }

    /// The desktop's size as the server gave it.
    pub fn size(&self) -> (u16, u16) {
        (self.image.width(), self.image.height())
    }

    /// The received desktop's pixel at (x, y), 0xRRGGBB.
    pub fn pixel(&self, x: u16, y: u16) -> u32 {
        let at = 4 * (usize::from(y) * usize::from(self.image.width()) + usize::from(x));
        let d = self.image.data();
        (u32::from(d[at]) << 16) | (u32::from(d[at + 1]) << 8) | u32::from(d[at + 2])
    }

    /// The whole received desktop as 0xRRGGBB rows.
    pub fn pixels(&self) -> Vec<u32> {
        self.image
            .data()
            .chunks_exact(4)
            .map(|p| (u32::from(p[0]) << 16) | (u32::from(p[1]) << 8) | u32::from(p[2]))
            .collect()
    }

    fn handle(&mut self, outputs: Vec<ActiveStageOutput>) -> Result<()> {
        for out in outputs {
            match out {
                ActiveStageOutput::ResponseFrame(frame) => {
                    self.framed.write_all(&frame).map_err(|e| format!("send: {e}"))?;
                    // Out now: rustls keeps written records until a flush,
                    // and its next read would send them and take the
                    // nothing it read as the peer's end.
                    self.framed.get_inner_mut().0.flush().map_err(|e| format!("send: {e}"))?;
                }
                ActiveStageOutput::GraphicsUpdate(_) => self.updates += 1,
                ActiveStageOutput::Terminate(reason) => self.ended = Some(format!("{reason:?}")),
                _ => {}
            }
        }
        Ok(())
    }

    /// Takes what the server sends until `done` holds of the desktop (true)
    /// or `timeout` passes (false), or the server ends the session.
    pub fn wait(
        &mut self,
        timeout: Duration,
        mut done: impl FnMut(&Client) -> bool,
    ) -> Result<bool> {
        let deadline = Instant::now() + timeout;
        while !done(self) {
            if self.ended.is_some() {
                return Ok(false);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(false);
            }
            let tcp = self.framed.get_inner().0.tcp();
            tcp.set_read_timeout(Some(left.min(Duration::from_millis(500))))
                .map_err(|e| e.to_string())?;
            let (action, payload) = match self.framed.read_pdu() {
                Ok(p) => p,
                Err(e)
                    if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) =>
                {
                    continue;
                }
                Err(e) => return Err(format!("receive: {e}")),
            };
            let outputs = self
                .stage
                .process(&mut self.image, action, &payload, None)
                .map_err(|e| format!("decode: {e:?}"))?;
            self.handle(outputs)?;
        }
        Ok(true)
    }

    fn input(&mut self, events: &[FastPathInputEvent]) -> Result<()> {
        let outputs = self
            .stage
            .process_fastpath_input(&mut self.image, events)
            .map_err(|e| format!("input: {e:?}"))?;
        self.handle(outputs)
    }

    /// Moves the pointer to (x, y) and clicks the left button there.
    pub fn click(&mut self, x: u16, y: u16) -> Result<()> {
        let at = |flags| {
            FastPathInputEvent::MouseEvent(MousePdu {
                flags,
                number_of_wheel_rotation_units: 0,
                x_position: x,
                y_position: y,
            })
        };
        self.input(&[
            at(PointerFlags::MOVE),
            at(PointerFlags::DOWN | PointerFlags::LEFT_BUTTON),
            at(PointerFlags::LEFT_BUTTON),
        ])
    }

    /// Moves the pointer to (x, y).
    pub fn move_to(&mut self, x: u16, y: u16) -> Result<()> {
        self.input(&[FastPathInputEvent::MouseEvent(MousePdu {
            flags: PointerFlags::MOVE,
            number_of_wheel_rotation_units: 0,
            x_position: x,
            y_position: y,
        })])
    }

    /// Presses and releases the key of scan code `scan` (set 1).
    pub fn key(&mut self, scan: u8) -> Result<()> {
        self.input(&[
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::empty(), scan),
            FastPathInputEvent::KeyboardEvent(KeyboardFlags::RELEASE, scan),
        ])
    }

    /// Ends the connection as a client closing its window does
    /// ([MS-RDPBCGR] 1.3.1.4.1: the Shutdown Request, the server's
    /// denial, the Disconnect Provider Ultimatum; the session stays,
    /// disconnected).
    pub fn disconnect(mut self) -> Result<()> {
        let outputs = self.stage.graceful_shutdown().map_err(|e| format!("shutdown: {e:?}"))?;
        self.handle(outputs)?;
        self.wait(Duration::from_secs(10), |_| false)?;
        if self.ended.is_none() {
            return Err("the server did not answer the shutdown request".into());
        }
        let _ = self.framed.get_inner().0.tcp().shutdown(std::net::Shutdown::Both);
        Ok(())
    }
}
