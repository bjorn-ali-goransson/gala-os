//! The whole server over a real connection, with a client that says what
//! [MS-RDPBCGR] 4's annotated example does and decodes the screen.

use super::*;
use credssp::{Request, proof};
use ntlm::client as ntlm_client;
use pdu::Reader;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, SignatureScheme, StreamOwned};

const MODE: Mode = Mode { width: 200, height: 100 };

/// Takes any certificate: CredSSP is what proves the key here.
#[derive(Debug)]
struct Any;

impl ServerCertVerifier for Any {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algorithms = rustls::crypto::ring::default_provider().signature_verification_algorithms;
        rustls::crypto::verify_tls13_signature(message, certificate, signed, &algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

struct Machine {
    at: SocketAddr,
    screen: Arc<Screen>,
    input: Arc<Input>,
    public: Vec<u8>,
    dir: PathBuf,
}

impl Drop for Machine {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Machine {
    fn new(name: &str) -> Machine {
        let screen = Screen::new(MODE, Box::new(vec![0u8; MODE.bytes() as usize])).unwrap();
        let screen = Arc::new(screen);
        // Every page may have been written: the comparison tells which
        // were. For as long as the screen is there.
        std::mem::forget(screen.attach(Box::new(|pages| {
            pages[0] |= (1 << MODE.bytes().div_ceil(4096)) - 1;
            Ok(())
        })));
        let input = Arc::new(Input::new(MODE));
        // The guest turned both devices on.
        input.write(0xf4);
        input.command(0xd4);
        input.write(0xf4);
        let dir = std::env::temp_dir().join(format!("galavm-rdp-{name}-{}", std::process::id()));
        let o = Options {
            listen: "127.0.0.1:0".parse().unwrap(),
            user: "gala".into(),
            password: "right".into(),
            identity: dir.join("id"),
        };
        let at = start(o, screen.clone(), input.clone()).unwrap();
        let public = Identity::at(&dir.join("id")).unwrap().0.public;
        Machine { at, screen, input, public, dir }
    }

    /// The bytes the guest reads, once `n` are there.
    fn read(&self, n: usize) -> Vec<u8> {
        let end = Instant::now() + Duration::from_secs(5);
        let mut got = Vec::new();
        while got.len() < n && Instant::now() < end {
            if self.input.status() & 1 != 0 {
                got.push(self.input.data());
            } else {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        got
    }
}

type Stream = StreamOwned<ClientConnection, TcpStream>;

fn tpkt(body: &[u8]) -> Vec<u8> {
    let mut m = vec![3, 0];
    m.extend((4 + body.len() as u16).to_be_bytes());
    m.extend(body);
    m
}

fn mcs_data(channel: u16, body: &[u8]) -> Vec<u8> {
    let mut m = vec![2, 0xf0, 0x80, 0x64, 0, 6];
    m.extend(channel.to_be_bytes());
    m.push(0x70);
    m.extend((body.len() as u16 | 0x8000).to_be_bytes());
    m.extend(body);
    tpkt(&m)
}

fn share_data(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut m = (18 + body.len() as u16).to_le_bytes().to_vec();
    m.extend([0x17, 0, 0xef, 3, 0xea, 3, 1, 0, 0, 1, 0, 0, kind, 0, 0, 0]);
    m.extend(body);
    mcs_data(1003, &m)
}

fn begin(m: &Machine, protocols: u8) -> (TcpStream, Vec<u8>) {
    let mut s = TcpStream::connect(m.at).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut ask = vec![0, 0xe0, 0, 0, 0, 0, 0];
    ask.extend(b"Cookie: mstshash=gala\r\n");
    ask.extend([1, 0, 8, 0, protocols, 0, 0, 0]);
    ask[0] = ask.len() as u8 - 1;
    s.write_all(&tpkt(&ask)).unwrap();
    let answer = message(&mut s).unwrap();
    (s, answer)
}

fn log_on(m: &Machine, password: &str, public: &[u8]) -> Result<Stream, Option<u32>> {
    let (s, answer) = begin(m, 3);
    assert_eq!(answer, tpkt(&[14, 0xd0, 0, 0, 0x12, 0x34, 0, 2, 1, 8, 0, 2, 0, 0, 0]));
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Any))
        .with_no_client_auth();
    let name = ServerName::try_from("galavm").unwrap();
    let conn = ClientConnection::new(Arc::new(config), name).unwrap();
    let mut s = StreamOwned::new(conn, s);
    let hello = |token| Request { version: 6, token: Some(token), ..Request::default() };
    s.write_all(&hello(ntlm_client::negotiate()).write()).unwrap();
    let challenge = Request::receive(&mut s).unwrap().token.unwrap();
    let (token, mut keys) = ntlm_client::authenticate(&challenge, "gala", password);
    let nonce = vec![9; 32];
    let sealed = keys.send.seal(&proof(false, &nonce, public));
    let r = Request { key_proof: Some(sealed), nonce: Some(nonce.clone()), ..hello(token) };
    s.write_all(&r.write()).unwrap();
    let answer = Request::receive(&mut s).map_err(|_| None)?;
    if answer.error.is_some() {
        return Err(answer.error);
    }
    let theirs = keys.receive.unseal(&answer.key_proof.unwrap()).unwrap();
    assert_eq!(theirs, proof(true, &nonce, public));
    let credentials = Some(keys.send.seal(b"credentials"));
    s.write_all(&Request { version: 6, credentials, ..Request::default() }.write()).unwrap();
    Ok(s)
}

/// MCS's connect message with the client's core and network blocks.
fn connect_initial() -> Vec<u8> {
    let mut core = vec![];
    core.extend(0x0008_0004u32.to_le_bytes());
    core.extend([0x20, 3, 0x58, 2, 1, 0xca, 3, 0xaa, 9, 4, 0, 0]);
    core.extend(2600u32.to_le_bytes());
    core.extend("tests".encode_utf16().flat_map(u16::to_le_bytes));
    core.resize(8 + 4 + 4 + 4 + 32, 0);
    core.resize(core.len() + 12 + 64 + 4 + 4 + 2 + 2, 0);
    core.extend([3, 0]);
    core.resize(core.len() + 64 + 2, 0);
    core.extend([2, 0, 0, 0]);
    let net = [&[2, 0, 0, 0][..], b"rdpdr\0\0\0\0\0\0\0", b"cliprdr\0\0\0\0\0"].concat();
    let mut blocks = Vec::new();
    for (kind, b) in [(0xc001u16, &core), (0xc003, &net)] {
        blocks.extend(kind.to_le_bytes());
        blocks.extend((4 + b.len() as u16).to_le_bytes());
        blocks.extend(b);
    }
    let mut gcc = vec![0, 5, 0, 0x14, 0x7c, 0, 1, 0x81, 0x20, 0, 8, 0, 0x10, 0, 1, 0xc0, 0];
    gcc.extend(b"Duca");
    gcc.extend((blocks.len() as u16 | 0x8000).to_be_bytes());
    gcc.extend(blocks);
    let octets = |b: &[u8]| der::element(der::OCTETS, &[b]);
    let limits = der::element(der::SEQUENCE, &[&der::integer(34)]);
    let parts =
        [octets(&[1]), octets(&[1]), vec![1, 1, 0xff], limits.repeat(3), octets(&gcc)].concat();
    tpkt(&[&[2, 0xf0, 0x80, 0x7f][..], &der::element(0x65, &[&parts])].concat())
}

struct Client {
    s: Stream,
    picture: Vec<u32>,
}

impl Client {
    fn new(m: &Machine) -> Client {
        let mut s = log_on(m, "right", &m.public).ok().unwrap();
        s.write_all(&connect_initial()).unwrap();
        let answer = message(&mut s).unwrap();
        assert_eq!(answer[7..9], [0x7f, 0x66]);
        // The network block: the global channel, two more, and the padding.
        let net = [3, 0xc, 12, 0, 0xeb, 3, 2, 0, 0xf2, 3, 0xf3, 3];
        assert!(answer.ends_with(&net), "{answer:x?}");
        s.write_all(&tpkt(&[2, 0xf0, 0x80, 4, 1, 0, 1, 0])).unwrap();
        s.write_all(&tpkt(&[2, 0xf0, 0x80, 0x28])).unwrap();
        assert_eq!(message(&mut s).unwrap(), tpkt(&[2, 0xf0, 0x80, 0x2e, 0, 0, 6]));
        for channel in [1007u16, 1003, 1010, 1011] {
            let [a, b] = channel.to_be_bytes();
            s.write_all(&tpkt(&[2, 0xf0, 0x80, 0x38, 0, 6, a, b])).unwrap();
            let confirm = tpkt(&[2, 0xf0, 0x80, 0x3e, 0, 0, 6, a, b, a, b]);
            assert_eq!(message(&mut s).unwrap(), confirm);
        }
        s.write_all(&mcs_data(1003, &[0x40, 0, 0, 0, 0, 0, 0, 0])).unwrap();
        let body = |m: Vec<u8>| {
            assert_eq!(m[7..13], [0x68, 0, 1, 3, 0xeb, 0x70]);
            m[if m[13] & 0x80 != 0 { 15 } else { 14 }..].to_vec()
        };
        let licence = body(message(&mut s).unwrap());
        assert_eq!(licence[..8], [0x80, 0, 0, 0, 0xff, 3, 16, 0]);
        let demand = body(message(&mut s).unwrap());
        let mut r = Reader(&demand);
        assert_eq!(usize::from(r.u16().unwrap()), demand.len());
        assert_eq!((r.u16(), r.u16(), r.u32()), (Some(0x11), Some(1002), Some(0x103ea)));
        assert_eq!(r.u16(), Some(4));
        let sets = usize::from(r.u16().unwrap());
        assert_eq!(r.take(4), Some(&b"RDP\0"[..]));
        assert_eq!(r.0.len(), sets + 4);
        let count = r.u16().unwrap();
        r.u16();
        // [MS-RDPBCGR] 2.2.7's fixed lengths.
        let mut size = None;
        for _ in 0..count {
            let (kind, len) = (r.u16().unwrap(), r.u16().unwrap());
            let b = r.take(usize::from(len) - 4).unwrap();
            let want = [(9, 8), (1, 24), (0x14, 12), (2, 28), (3, 88), (8, 10), (13, 88), (26, 8)];
            assert!(want.contains(&(kind, len)), "capability {kind} of {len} bytes");
            if kind == 2 {
                size = Some((u16::from_le_bytes([b[8], b[9]]), u16::from_le_bytes([b[10], b[11]])));
            }
        }
        assert_eq!(size, Some((200, 100)));
        assert_eq!(r.0.len(), 4);

        s.write_all(&mcs_data(1003, &[10, 0, 0x13, 0, 0xef, 3, 0, 0, 0, 0])).unwrap();
        s.write_all(&share_data(31, &[1, 0, 0xea, 3])).unwrap();
        s.write_all(&share_data(20, &[4, 0, 0, 0, 0, 0, 0, 0])).unwrap();
        s.write_all(&share_data(20, &[1, 0, 0, 0, 0, 0, 0, 0])).unwrap();
        s.write_all(&share_data(39, &[0, 0, 0, 0, 3, 0, 50, 0])).unwrap();
        for kind in [31, 20, 20, 40] {
            assert_eq!(body(message(&mut s).unwrap())[14], kind);
        }
        assert_eq!(message(&mut s).unwrap(), [0, 0x80, 6, 5, 0, 0]);
        Client { s, picture: vec![0xdead; 200 * 100] }
    }

    /// Takes tiles until the picture is `want`; how many it took.
    fn see(&mut self, want: &[u32]) -> usize {
        let mut tiles = 0;
        while self.picture != want {
            let m = message(&mut self.s).expect("the picture comes");
            let mut r = Reader(&m);
            r.take(3);
            assert_eq!(r.u8(), Some(1));
            assert_eq!(r.u16().map(usize::from), Some(r.0.len()));
            let v: [usize; 11] = std::array::from_fn(|_| r.u16().unwrap().into());
            let [1, 1, x, y, right, bottom, w, h, 32, 0x401, len] = v else { panic!("{v:x?}") };
            assert_eq!((right, bottom, len), (x + w - 1, y + h - 1, r.0.len()));
            assert_eq!(w % 4, 0);
            let tile = planar::expand(w, h, r.0).unwrap();
            for (j, row) in tile.chunks(w).enumerate() {
                self.picture[(y + j) * 200 + x..][..w].copy_from_slice(row);
            }
            tiles += 1;
        }
        tiles
    }
}

fn paint(screen: &Screen, x: usize, y: usize, colour: u32) {
    // SAFETY: inside the screen's 200 x 100 pixels, which live as long.
    unsafe { screen.host().cast::<u32>().add(y * 200 + x).write_volatile(colour) };
}

#[test]
fn a_client_sees_and_drives_the_machine() {
    let m = Machine::new("whole");
    let mut want = vec![0; 200 * 100];
    let mut dot = |x: usize, y: usize, colour: u32| {
        paint(&m.screen, x, y, colour);
        want[y * 200 + x] = colour;
        want.clone()
    };
    let now = dot(3, 4, 0x00ff_8001);
    let mut c = Client::new(&m);
    assert_eq!(c.see(&now), 8, "the whole screen: 4 x 2 tiles");
    // Then only what changes.
    let now = dot(199, 99, 0x0012_3456);
    assert_eq!(c.see(&now), 1);
    // Refused for a while, and all of it again when wanted.
    c.s.write_all(&share_data(35, &[0, 0, 0, 0])).unwrap();
    std::thread::sleep(Duration::from_millis(100));
    let now = dot(0, 50, 0x00aa_bbcc);
    c.s.write_all(&share_data(35, &[1, 0, 0, 0, 0, 0, 0, 0, 199, 0, 99, 0])).unwrap();
    assert_eq!(c.see(&now), 1);
    for _ in 1..8 {
        assert_eq!(message(&mut c.s).unwrap()[3], 1, "the tiles that did not change too");
    }

    // Keys, both ways they come: "h" down and up, the up arrow down.
    m.read(2); // what turning the devices on answered
    c.s.write_all(&[3 << 2, 8, 0, 0x23, 1, 0x23, 2, 0x48]).unwrap();
    assert_eq!(m.read(4), [0x23, 0xa3, 0xe0, 0x48]);
    let mut slow = vec![1, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0x81, 0x48, 0, 0, 0];
    c.s.write_all(&share_data(28, &slow)).unwrap();
    assert_eq!(m.read(2), [0xe0, 0xc8]);
    // The mouse to (10, 20), its left button, a notch of the wheel away.
    slow[8..].copy_from_slice(&[1, 0x80, 0, 0x90, 10, 0, 20, 0]);
    c.s.write_all(&share_data(28, &slow)).unwrap();
    // To the corner (-200, -100), out of it, the button (y goes up).
    assert_eq!(m.read(9), [0x18, 56, 100, 0x28, 10, 236, 9, 0, 0]);
    // Leaving lets go of the button.
    c.s.write_all(&tpkt(&[2, 0xf0, 0x80, 0x21, 0x80])).unwrap();
    assert_eq!(m.read(3), [8, 0, 0]);
    // And another may come.
    Client::new(&m).see(&now);
}

#[test]
fn nobody_gets_in_without_the_password() {
    let m = Machine::new("password");
    let began = Instant::now();
    assert_eq!(log_on(&m, "wrong", &m.public).err(), Some(Some(0xc000_006d)));
    assert_eq!(log_on(&m, "", &m.public).err(), Some(Some(0xc000_006d)));
    // Another key seen: the connection just ends.
    assert_eq!(log_on(&m, "right", &[4; 65]).err(), Some(None));
    assert!(began.elapsed() > Duration::from_millis(700), "guessing costs time");
    assert!(log_on(&m, "right", &m.public).is_ok());
    // No network level authentication: told that it is needed.
    for protocols in [0, 1] {
        let (_, answer) = begin(&m, protocols);
        assert_eq!(answer, tpkt(&[14, 0xd0, 0, 0, 0x12, 0x34, 0, 3, 0, 8, 0, 5, 0, 0, 0]));
    }
}

#[test]
fn nonsense_ends_the_connection() {
    let m = Machine::new("nonsense");
    for sent in [&b"GET / HTTP/1.1\r\n\r\n"[..], &[3, 0, 0, 0], &[3, 0, 0, 7, 2, 0xf0, 0x80]] {
        let mut s = TcpStream::connect(m.at).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(sent).unwrap();
        // The end, or a reset for what it never read.
        assert_eq!(s.read(&mut [0; 16]).unwrap_or(0), 0);
    }
    let whole = connect_initial();
    for n in 0..whole.len() {
        let _ = pdu::connect_initial(&whole[..n]);
        let _ = pdu::mcs(&whole[n..]);
        let _ = pdu::said(&whole[n..]);
        let _ = pdu::fast_input(&whole[n..]);
        let _ = pdu::connection_request(&whole[n..]);
    }
    assert_eq!(pdu::connect_initial(&whole).unwrap().channels, ["rdpdr", "cliprdr"]);
    assert_eq!(make_password().unwrap().len(), 23);
}
