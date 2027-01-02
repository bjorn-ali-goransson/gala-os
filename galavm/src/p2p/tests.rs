//! A session with a visitor in the same process: str0m again, as a browser
//! would answer, over this computer's own network. The real page in real
//! browsers is `tools/share_test`'s.

use super::*;
use crate::screen::Mode;

const MODE: Mode = Mode { width: 320, height: 320 };

struct Visitor {
    rtc: Rtc,
    socket: UdpSocket,
    here: SocketAddr,
    packets: Receiver<(SocketAddr, Vec<u8>)>,
    print: [u8; 32],
    invitation: Block,
    talk: ChannelId,
    pictures: ChannelId,
    open: bool,
    said: VecDeque<Vec<u8>>,
    /// The picture being received, and the screen as drawn.
    part: Vec<u8>,
    screen: Vec<u32>,
    drawn: u32,
    ended: Option<String>,
}

impl Visitor {
    /// Reads the invitation as the page does; its reply.
    fn new(link: &str, spoil: impl Fn(&mut Block)) -> (Visitor, String) {
        let mut invitation = Block::read(link, Kind::Invitation).unwrap();
        spoil(&mut invitation);
        let ip = invitation.addresses[0].at.ip();
        let socket = UdpSocket::bind((ip, 0)).unwrap();
        let here = socket.local_addr().unwrap();
        let me = Identity::make().unwrap();
        let name = IceCreds { ufrag: "visitor1".into(), pass: "abcdefghijklmnopqrstuvwx".into() };
        let mut rtc = Rtc::builder()
            .set_crypto_provider(Arc::new(crypto::provider()))
            .set_dtls_cert(DtlsCert { certificate: me.certificate, private_key: me.key })
            .set_local_ice_credentials(name.clone())
            .build(Instant::now());
        rtc.add_local_candidate(Candidate::host(here, "udp").unwrap());
        for a in &invitation.addresses {
            rtc.add_remote_candidate(Candidate::host(a.at, "udp").unwrap());
        }
        let mut api = rtc.direct_api();
        let print = api.local_dtls_fingerprint().bytes.clone().try_into().unwrap();
        api.set_ice_controlling(true);
        api.set_remote_ice_credentials(IceCreds {
            ufrag: invitation.name.clone(),
            pass: invitation.password.clone(),
        });
        api.set_remote_fingerprint(Fingerprint {
            hash_func: "sha-256".into(),
            bytes: invitation.fingerprint.to_vec(),
        });
        api.start_dtls(true).unwrap();
        api.start_sctp(true);
        let mut channel = |id, label: &str| {
            api.create_data_channel(ChannelConfig {
                label: label.into(),
                ordered: true,
                reliability: Reliability::Reliable,
                negotiated: Some(id),
                protocol: String::new(),
            })
        };
        let (talk, pictures) = (channel(0, "talk"), channel(1, "pictures"));
        let (tell, packets) = mpsc::channel();
        let reads = socket.try_clone().unwrap();
        std::thread::spawn(move || {
            let mut b = vec![0; 65536];
            loop {
                match reads.recv_from(&mut b) {
                    Ok((n, from)) if tell.send((from, b[..n].to_vec())).is_ok() => {}
                    Err(e) if e.kind() == ErrorKind::ConnectionReset => {}
                    _ => return,
                }
            }
        });
        let reply = Block {
            shifting: false,
            fingerprint: print,
            name: name.ufrag,
            password: name.pass,
            // As a browser that hides them: galavm finds the visitor by
            // the packets it gets.
            addresses: Vec::new(),
            until: None,
        };
        let visitor = Visitor {
            rtc,
            socket,
            here,
            packets,
            print,
            invitation,
            talk,
            pictures,
            open: false,
            said: VecDeque::new(),
            part: Vec::new(),
            screen: vec![0; (MODE.width * MODE.height) as usize],
            drawn: 0,
            ended: None,
        };
        (visitor, reply.text(Kind::Reply))
    }

    fn talk(&mut self, message: &[u8]) {
        assert!(self.rtc.channel(self.talk).unwrap().write(true, message).unwrap());
    }

    /// Messages in a packet each, which all leave at once: as they come
    /// from a line, or to a galavm, that stood still for a moment.
    fn burst(&mut self, messages: &[&[u8]]) -> usize {
        let mut packets = Vec::new();
        for m in messages {
            self.talk(m);
            loop {
                match self.rtc.poll_output().unwrap() {
                    Output::Transmit(t) => packets.push(t),
                    Output::Event(e) => self.event(e),
                    Output::Timeout(_) => break,
                }
            }
        }
        for t in &packets {
            self.socket.send_to(&t.contents, t.destination).unwrap();
        }
        packets.len()
    }

    fn event(&mut self, e: Event) {
        match e {
            Event::ChannelOpen(id, _) if id == self.talk => self.open = true,
            Event::ChannelData(d) if d.id == self.talk => self.said.push_back(d.data),
            Event::ChannelData(d) if d.id == self.pictures => {
                if d.data[0] & 1 != 0 {
                    self.part.clear();
                }
                self.part.extend(&d.data[1..]);
                if d.data[0] & 2 != 0 {
                    self.draw();
                }
            }
            _ => {}
        }
    }

    fn draw(&mut self) {
        fn take<'a>(b: &mut &'a [u8], n: usize) -> &'a [u8] {
            let (now, rest) = b.split_at(n);
            *b = rest;
            now
        }
        fn number(b: &mut &[u8], n: usize) -> usize {
            take(b, n).iter().fold(0, |n, b| n << 8 | usize::from(*b))
        }
        let picture = std::mem::take(&mut self.part);
        let b = &mut &picture[..];
        let (n, count) = (number(b, 4), number(b, 2));
        let mut parts = Vec::new();
        for _ in 0..count {
            let at: [usize; 4] = std::array::from_fn(|_| number(b, 2));
            let len = number(b, 4);
            parts.push((at, take(b, len)));
        }
        for ([x, y, w, h], png) in parts {
            let (wide, high, pixels) = picture::tests::read(png);
            assert_eq!((wide as usize, high as usize), (w, h));
            for (row, pixels) in pixels.chunks(w).enumerate() {
                let at = (y + row) * MODE.width as usize + x;
                self.screen[at..at + w].copy_from_slice(pixels);
            }
        }
        self.drawn += 1;
        self.talk(&[&[said::DRAWN], &(n as u32).to_be_bytes()[..]].concat());
    }

    /// Runs the visitor until `done` or 20 s; whether it was.
    fn until(&mut self, done: impl Fn(&Visitor) -> bool) -> bool {
        let end = Instant::now() + Duration::from_secs(20);
        while Instant::now() < end && self.ended.is_none() {
            let at = match self.rtc.poll_output() {
                Ok(Output::Transmit(t)) => {
                    let _ = self.socket.send_to(&t.contents, t.destination);
                    continue;
                }
                Ok(Output::Event(e)) => {
                    self.event(e);
                    continue;
                }
                Ok(Output::Timeout(at)) => at,
                Err(e) => {
                    self.ended = Some(e.to_string());
                    break;
                }
            };
            if done(self) {
                return true;
            }
            let wait = at.saturating_duration_since(Instant::now()).min(Duration::from_millis(50));
            let heard = match self.packets.recv_timeout(wait) {
                Ok((from, data)) => match Receive::new(Protocol::Udp, from, self.here, &data) {
                    Ok(r) => self.rtc.handle_input(Heard::Receive(Instant::now(), r)),
                    Err(_) => Ok(()),
                },
                Err(_) => self.rtc.handle_input(Heard::Timeout(Instant::now())),
            };
            if let Err(e) = heard {
                self.ended = Some(e.to_string());
            }
        }
        done(self)
    }

    fn next(&mut self) -> Vec<u8> {
        assert!(self.until(|v| !v.said.is_empty()), "nothing said: {:?}", self.ended);
        self.said.pop_front().unwrap()
    }

    /// Up to the codes: galavm's, as the visitor works it out, and its own.
    fn codes(&mut self) -> (String, String) {
        let promise = self.next();
        assert_eq!(promise[0], say::PROMISE);
        let mine = [7; 32];
        self.talk(&[&[said::RANDOM], &mine[..]].concat());
        let random = self.next();
        assert_eq!(random[0], say::RANDOM);
        assert_eq!(digest(&SHA256, &random[1..]).as_ref(), &promise[1..]);
        codes(&self.invitation.fingerprint, &self.print, &random[1..], &mine)
    }
}

fn machine() -> (Arc<Screen>, Arc<Input>) {
    let bytes = vec![0x11u8; MODE.bytes() as usize];
    let input = Input::new(MODE);
    input.write(0xf4); // the guest turns the keyboard on
    input.data();
    (Arc::new(Screen::new(MODE, Box::new(bytes)).unwrap()), Arc::new(input))
}

fn invite(stun: &[String]) -> (Arc<Share>, String, Arc<Input>) {
    let (share, link, input, _) = invite_to(stun);
    (share, link, input)
}

fn invite_to(stun: &[String]) -> (Arc<Share>, String, Arc<Input>, Arc<Screen>) {
    let (screen, input) = machine();
    let share = start(stun, screen.clone(), input.clone()).unwrap();
    let Stage::Invited { link } = share.stage() else { panic!("{:?}", share.stage()) };
    assert!(link.starts_with(PAGE));
    (share, link, input, screen)
}

/// Waits for `share` to be somewhere, while the visitor goes on.
fn stage(share: &Share, v: &mut Visitor, is: impl Fn(&Stage) -> bool) -> Stage {
    v.until(|_| is(&share.stage()));
    let now = share.stage();
    assert!(is(&now), "{now:?}");
    now
}

#[test]
fn a_visit() {
    let (share, link, input, screen) = invite_to(&[]);
    assert!(share.hear("123456").is_err());
    assert!(share.hear(&link).unwrap_err().contains("invitation"));
    let (mut v, reply) = Visitor::new(&link, |_| {});
    share.hear(&reply).unwrap();
    let (theirs, mine) = v.codes();
    let now = stage(&share, &mut v, |s| matches!(s, Stage::Codes { .. }));
    assert_eq!(now, Stage::Codes { ours: theirs, theirs_typed: false });
    // Not yet: neither a key nor a wish is taken before the codes.
    v.talk(&[said::KEY, 0x1e, 2]);
    v.talk(&[said::EVERYTHING]);
    v.talk(&[said::CODE_IS_RIGHT]);
    share.hear(if mine == "000000" { "000001" } else { "000000" }).unwrap();
    let since = Instant::now();
    v.until(|_| since.elapsed() > Duration::from_secs(1));
    assert!(matches!(share.stage(), Stage::Codes { theirs_typed: false, .. }));
    assert!(input.idle() && v.drawn == 0 && v.said.is_empty());
    assert_eq!(screen.remotes(), 0, "not let in yet");
    share.hear(&format!("{} {}", &mine[..3], &mine[3..])).unwrap();
    assert_eq!(v.next(), [say::SCREEN, 1, 64, 1, 64]);
    assert!(v.until(|v| v.drawn > 0));
    assert!(v.screen.iter().all(|p| *p == 0x11_1111));
    assert_eq!((share.stage(), screen.remotes()), (Stage::Open, 1));
    v.talk(&[said::KEY, 0x1e, 2]);
    v.until(|_| !input.idle());
    assert_eq!(input.data(), 0x1e);
    // More at once than the connection takes in one go.
    let up_and_down: Vec<&[u8]> = (0..100)
        .map(|i| if i % 2 == 0 { &[said::KEY, 0x30, 2][..] } else { &[said::KEY, 0x30, 0] })
        .collect();
    let packets = v.burst(&up_and_down);
    assert!(packets >= 60, "{packets} packets");
    let mut taken = 0;
    let since = Instant::now();
    while taken < 100 && since.elapsed() < Duration::from_secs(10) {
        v.until(|_| !input.idle() || since.elapsed() > Duration::from_secs(10));
        while !input.idle() {
            assert_eq!(input.data(), if taken % 2 == 0 { 0x30 } else { 0xb0 });
            taken += 1;
        }
    }
    assert_eq!((taken, share.stage()), (100, Stage::Open));
    // Gone, whatever it held is let go.
    v.talk(&[said::BYE]);
    let end = stage(&share, &mut v, |s| matches!(s, Stage::Ended { .. }));
    assert_eq!(end, Stage::Ended { why: "the visitor left".into() });
    assert_eq!(screen.remotes(), 0);
    assert_eq!(input.data(), 0x9e);
    assert!(share.hear(&reply).unwrap_err().contains("over"));
}

#[test]
fn wrong_codes_end_it() {
    let (share, link, _) = invite(&[]);
    let (mut v, reply) = Visitor::new(&link, |_| {});
    share.hear(&reply).unwrap();
    let (_, mine) = v.codes();
    stage(&share, &mut v, |s| matches!(s, Stage::Codes { .. }));
    for _ in 0..TRIES {
        share.hear(if mine == "111111" { "222222" } else { "111111" }).unwrap();
    }
    assert_eq!(v.next()[0], say::BYE);
    let end = stage(&share, &mut v, |s| matches!(s, Stage::Ended { .. }));
    assert!(matches!(&end, Stage::Ended { why } if why.contains("wrong codes")), "{end:?}");
}

/// Another certificate than the texts say, on either side: no connection.
#[test]
fn another_certificate_is_refused() {
    let (share, link, _) = invite(&[]);
    let (mut v, reply) = Visitor::new(&link, |_| {});
    let mut other = Block::read(&reply, Kind::Reply).unwrap();
    other.fingerprint[3] ^= 1;
    share.hear(&other.text(Kind::Reply)).unwrap();
    let end = stage(&share, &mut v, |s| matches!(s, Stage::Ended { .. }));
    assert!(matches!(&end, Stage::Ended { why } if why.contains("broke")), "{end:?}");

    let (share, link, _) = invite(&[]);
    let (mut v, reply) = Visitor::new(&link, |b| b.fingerprint[3] ^= 1);
    share.hear(&reply).unwrap();
    assert!(!v.until(|v| v.open), "it connected to the wrong certificate");
    share.stop();
}

/// Two STUN servers, the second of which sees another port.
#[test]
fn the_outside_as_servers_see_it() {
    let server = |port: u16| {
        let s = UdpSocket::bind("0.0.0.0:0").unwrap();
        let at = format!("{}:{}", here(), s.local_addr().unwrap().port());
        std::thread::spawn(move || {
            let mut b = [0; 100];
            while let Ok((20, from)) = s.recv_from(&mut b) {
                let port = (port ^ 0x2112).to_be_bytes();
                let mut a = [&[1, 1, 0, 12][..], &b[4..20], &[0, 0x20, 0, 8, 0, 1]].concat();
                a.extend(port);
                a.extend([52 ^ 0x21, 0x12, 0xa4, 0x42 ^ 1]);
                let _ = s.send_to(&a, from);
            }
        });
        at
    };
    let addresses = |servers: &[String]| {
        let (share, link, _) = invite(servers);
        share.stop();
        Block::read(&link, Kind::Invitation).unwrap()
    };
    let (one, other) = (server(4000), server(5000));
    let outside = Address { at: "52.0.0.1:4000".parse().unwrap(), outside: true };
    let b = addresses(&[one.clone(), server(4000)]);
    assert!(b.addresses.contains(&outside) && !b.shifting, "{b:?}");
    let b = addresses(&[one, other]);
    assert!(b.shifting, "{b:?}");
}

/// The address of this computer the sessions are at.
fn here() -> IpAddr {
    let (share, link, _) = invite(&[]);
    share.stop();
    Block::read(&link, Kind::Invitation).unwrap().addresses[0].at.ip()
}
