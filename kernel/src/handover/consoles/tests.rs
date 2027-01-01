use super::*;
use crate::handover::record::{self, REQUIRED, tag};

fn sample() -> Consoles {
    let mut sid = [0u8; 68];
    sid[..12].copy_from_slice(&[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]);
    Consoles {
        next_id: 3,
        sessions: alloc::vec![
            Carried {
                id: 1,
                pseudo: false,
                owner: 0,
                origin: 0,
                user: Some((sid, 0x4000)),
                output: b"C:\\Users\\gala>dir\r\n".to_vec(),
                input: alloc::vec![
                    Key {
                        down: true,
                        size: None,
                        repeat: 1,
                        vk: 0x41,
                        scan: 0x1e,
                        ch: 0x61,
                        control: 0
                    },
                    Key { size: Some((120, 30)), ..Key::default() },
                ],
                host: 20,
                event: Some(17),
                editing: "ve".encode_utf16().collect(),
                ready: b"ver\r\n".to_vec(),
                mode: 7,
                ctrl_count: 2,
                takers: alloc::vec![(28, 2, 1)],
                output_mode: 3,
                after_cr: true,
                size: (114, 33),
                closed: false,
                signals: 0b101,
                members: alloc::vec![20, 28],
            },
            Carried {
                id: 2,
                pseudo: true,
                owner: 40,
                origin: 1,
                user: None,
                output: alloc::vec![],
                input: alloc::vec![],
                host: 0,
                event: None,
                editing: alloc::vec![],
                ready: alloc::vec![],
                mode: 0,
                ctrl_count: 0,
                takers: alloc::vec![],
                output_mode: 1,
                after_cr: false,
                size: (80, 25),
                closed: true,
                signals: 0,
                members: alloc::vec![44],
            },
        ],
    }
}

#[test]
fn consoles_round_trip() {
    let c = sample();
    let mut w = record::Writer::new(1).unwrap();
    w.section(tag::CONSOLE_SESSIONS, 1, REQUIRED).unwrap();
    write(&mut w, &c).unwrap();
    let bytes = w.finish().unwrap();
    let rec = record::parse(&bytes).unwrap();
    assert_eq!(read(rec.section(tag::CONSOLE_SESSIONS).unwrap()).unwrap(), c);
}
