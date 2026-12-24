//! The Bulk-Only Transport and its SCSI commands against a model of a
//! stick (`Stick`): a disk in memory behind a BOT state machine, with
//! the faults a real stick shows (not ready after a reset, a stalled data
//! phase, a phase error, a status wrapper that is not one). The xHCI
//! driver's tests put the same model behind the controller's model.

use super::*;
use std::vec;
use std::vec::Vec;

/// What the model stick does wrong next.
#[derive(Default, Clone, Copy)]
pub struct Faults {
    /// TEST UNIT READY answers NOT READY this many times.
    pub not_ready: u32,
    /// The next data phase IN stalls (the command then fails).
    pub stall_data_in: bool,
    /// The next CSW says phase error.
    pub phase_error: bool,
    /// The next CSW's signature is wrong.
    pub bad_csw: bool,
    /// Blocks of this size instead of 512.
    pub block_size: Option<u32>,
}

enum State {
    Idle,
    DataIn(Vec<u8>, usize),
    DataOut { lba: u64, left: usize, residue: u32 },
    Status([u8; CSW_LEN]),
}

/// A stick: its blocks, its BOT state and its faults.
pub struct Stick {
    pub disk: Vec<u8>,
    state: State,
    tag: u32,
    expected: u32,
    status: u8,
    sense: [u8; 3],
    pub halted_in: bool,
    pub halted_out: bool,
    pub faults: Faults,
    /// Commands run (their operation codes), resets, halts cleared.
    pub ops: Vec<u8>,
    pub resets: u32,
    pub cleared: u32,
}

impl Stick {
    pub fn new(blocks: usize) -> Stick {
        Stick {
            disk: vec![0; blocks * BLOCK],
            state: State::Idle,
            tag: 0,
            expected: 0,
            status: 0,
            sense: [0; 3],
            halted_in: false,
            halted_out: false,
            faults: Faults::default(),
            ops: vec![],
            resets: 0,
            cleared: 0,
        }
    }

    fn csw(&mut self, residue: u32) {
        let mut b = [0u8; CSW_LEN];
        let sig =
            if core::mem::take(&mut self.faults.bad_csw) { 0x1234_5678 } else { CSW_SIGNATURE };
        b[0..4].copy_from_slice(&u32::to_le_bytes(sig));
        b[4..8].copy_from_slice(&self.tag.to_le_bytes());
        b[8..12].copy_from_slice(&residue.to_le_bytes());
        b[12] = if core::mem::take(&mut self.faults.phase_error) { 2 } else { self.status };
        self.state = State::Status(b);
    }

    fn fail(&mut self, key: u8, asc: u8, ascq: u8) {
        self.status = 1;
        self.sense = [key, asc, ascq];
    }

    fn answer(&mut self, data: Vec<u8>) {
        if self.expected == 0 || data.is_empty() {
            let residue = self.expected;
            self.csw(residue);
        } else {
            self.state = State::DataIn(data, 0);
        }
    }

    fn command(&mut self, cbw: &[u8]) {
        let u = |at: usize| u32::from_le_bytes([cbw[at], cbw[at + 1], cbw[at + 2], cbw[at + 3]]);
        assert_eq!(cbw.len(), CBW_LEN, "a CBW of {} bytes", cbw.len());
        assert_eq!(u(0), CBW_SIGNATURE);
        self.tag = u(4);
        self.expected = u(8);
        self.status = 0;
        let cdb = &cbw[15..15 + usize::from(cbw[14])];
        self.ops.push(cdb[0]);
        let lba = u64::from(u32::from_be_bytes([
            cdb.get(2).copied().unwrap_or(0),
            cdb.get(3).copied().unwrap_or(0),
            cdb.get(4).copied().unwrap_or(0),
            cdb.get(5).copied().unwrap_or(0),
        ]));
        let blocks = usize::from(u16::from_be_bytes([
            cdb.get(7).copied().unwrap_or(0),
            cdb.get(8).copied().unwrap_or(0),
        ]));
        let total = (self.disk.len() / BLOCK) as u64;
        match cdb[0] {
            0x12 => {
                let mut d = vec![0u8; 36];
                d[1] = 0x80;
                d[8..16].copy_from_slice(b"GALA    ");
                d[16..32].copy_from_slice(b"MODEL STICK     ");
                d[32..36].copy_from_slice(b"1.00");
                self.answer(d);
            }
            0x00 => {
                if self.faults.not_ready > 0 {
                    self.faults.not_ready -= 1;
                    self.fail(Sense::NOT_READY, 0x04, 0x01);
                }
                self.answer(vec![]);
            }
            0x03 => {
                let mut d = vec![0u8; 18];
                d[0] = 0x70;
                d[2] = self.sense[0];
                d[7] = 10;
                d[12] = self.sense[1];
                d[13] = self.sense[2];
                self.sense = [0; 3];
                self.answer(d);
            }
            0x25 => {
                let mut d = vec![0u8; 8];
                d[0..4].copy_from_slice(&((total - 1) as u32).to_be_bytes());
                d[4..8].copy_from_slice(&self.faults.block_size.unwrap_or(512).to_be_bytes());
                self.answer(d);
            }
            0x28 if lba + blocks as u64 <= total => {
                let at = lba as usize * BLOCK;
                let d = self.disk[at..at + blocks * BLOCK].to_vec();
                self.answer(d);
            }
            0x2a if lba + blocks as u64 <= total => {
                let residue = self.expected - (blocks * BLOCK) as u32;
                self.state = State::DataOut { lba, left: blocks * BLOCK, residue };
            }
            0x35 => self.answer(vec![]),
            _ => {
                self.fail(0x05, 0x20, 0);
                self.answer(vec![]);
            }
        }
    }

    /// A transfer on the bulk OUT endpoint.
    pub fn out(&mut self, data: &[u8]) -> Result<(), Fail> {
        if self.halted_out {
            return Err(Fail::Stall);
        }
        match core::mem::replace(&mut self.state, State::Idle) {
            State::Idle => self.command(data),
            State::DataOut { lba, left, residue } => {
                assert!(data.len() <= left, "more data out than the command said");
                let at = lba as usize * BLOCK;
                self.disk[at..at + data.len()].copy_from_slice(data);
                let left = left - data.len();
                if left == 0 {
                    self.csw(residue);
                } else {
                    let lba = lba + (data.len() / BLOCK) as u64;
                    self.state = State::DataOut { lba, left, residue };
                }
            }
            other => {
                self.state = other;
                panic!("a transfer out while the stick has data or a status to send");
            }
        }
        Ok(())
    }

    /// A transfer on the bulk IN endpoint of at most `max` bytes.
    pub fn input(&mut self, max: usize) -> Result<Vec<u8>, Fail> {
        if self.halted_in {
            return Err(Fail::Stall);
        }
        match core::mem::replace(&mut self.state, State::Idle) {
            State::DataIn(data, at) => {
                if core::mem::take(&mut self.faults.stall_data_in) {
                    self.halted_in = true;
                    self.fail(0x03, 0x11, 0);
                    let residue = self.expected;
                    self.csw(residue);
                    return Err(Fail::Stall);
                }
                let n = (data.len() - at).min(max);
                let out = data[at..at + n].to_vec();
                if at + n == data.len() {
                    let residue = self.expected - data.len() as u32;
                    self.csw(residue);
                } else {
                    self.state = State::DataIn(data, at + n);
                }
                Ok(out)
            }
            State::Status(b) => Ok(b.to_vec()),
            other => {
                self.state = other;
                panic!("a transfer in with nothing to send");
            }
        }
    }

    pub fn clear(&mut self, out: bool) {
        self.cleared += 1;
        if out {
            self.halted_out = false;
        } else {
            self.halted_in = false;
        }
    }

    pub fn reset(&mut self) {
        self.resets += 1;
        self.state = State::Idle;
    }
}

/// The stick straight behind the pipe (no controller).
struct Direct(Stick);

impl Pipe for Direct {
    fn max_transfer(&self) -> usize {
        4096
    }
    fn send(&mut self, data: &[u8]) -> Result<(), Fail> {
        self.0.out(data)
    }
    fn receive(&mut self, buf: &mut [u8]) -> Result<usize, Fail> {
        let got = self.0.input(buf.len())?;
        buf[..got.len()].copy_from_slice(&got);
        Ok(got.len())
    }
    fn clear_halt(&mut self, out: bool) -> Result<(), Fail> {
        self.0.clear(out);
        Ok(())
    }
    fn reset(&mut self) -> Result<(), Fail> {
        self.0.reset();
        Ok(())
    }
}

#[test]
fn a_stick_is_opened_read_and_written() {
    let mut p = Direct(Stick::new(1000));
    p.0.faults.not_ready = 3;
    let mut bot = Bot::default();
    let mut waited = vec![];
    let info = bot
        .open(&mut p, |n| {
            waited.push(n);
            true
        })
        .unwrap();
    assert_eq!(waited, [0, 1, 2]);
    assert_eq!(info.blocks, 1000);
    assert!(info.removable);
    assert_eq!(
        std::format!("{} {} {}", Ascii(&info.vendor), Ascii(&info.product), Ascii(&info.revision)),
        "GALA MODEL STICK 1.00"
    );
    // 20 blocks: five commands of the pipe's 4 KiB and a last of 2 KiB.
    let data: Vec<u8> = (0..20 * BLOCK).map(|i| (i * 7) as u8).collect();
    bot.write(&mut p, &info, 100, &data).unwrap();
    assert_eq!(p.0.disk[100 * BLOCK..120 * BLOCK], data[..]);
    let mut back = vec![0u8; 20 * BLOCK];
    bot.read(&mut p, &info, 100, &mut back).unwrap();
    assert_eq!(back, data);
    bot.sync(&mut p).unwrap();
    assert_eq!(bot.read(&mut p, &info, 999, &mut [0u8; 1024]), Err(Error::Range));
}

#[test]
fn a_stick_that_never_gets_ready_is_given_up_when_wait_says() {
    let mut p = Direct(Stick::new(10));
    p.0.faults.not_ready = 100;
    let err = Bot::default().open(&mut p, |n| n < 4).unwrap_err();
    assert_eq!(err, Error::Check(Some(Sense { key: Sense::NOT_READY, asc: 4, ascq: 1 })));
    let mut p = Direct(Stick::new(10));
    p.0.faults.block_size = Some(4096);
    assert_eq!(Bot::default().open(&mut p, |_| true), Err(Error::BlockSize(4096)));
}

#[test]
fn a_stalled_data_phase_is_cleared_and_the_failure_read() {
    let mut p = Direct(Stick::new(100));
    let mut bot = Bot::default();
    let info = bot.open(&mut p, |_| true).unwrap();
    p.0.faults.stall_data_in = true;
    let err = bot.read(&mut p, &info, 0, &mut [0u8; 512]).unwrap_err();
    assert_eq!(err, Error::Check(Some(Sense { key: 3, asc: 0x11, ascq: 0 })));
    assert_eq!(p.0.cleared, 1);
    assert_eq!(p.0.resets, 0);
    // The next command works.
    bot.read(&mut p, &info, 0, &mut [0u8; 512]).unwrap();
}

#[test]
fn a_phase_error_or_a_bad_status_wrapper_resets_the_stick() {
    let mut p = Direct(Stick::new(100));
    let mut bot = Bot::default();
    let info = bot.open(&mut p, |_| true).unwrap();
    p.0.faults.phase_error = true;
    assert_eq!(bot.read(&mut p, &info, 0, &mut [0u8; 512]), Err(Error::Phase));
    assert_eq!((p.0.resets, p.0.cleared), (1, 2));
    p.0.faults.bad_csw = true;
    assert_eq!(bot.write(&mut p, &info, 0, &[1u8; 512]), Err(Error::BadCsw));
    assert_eq!((p.0.resets, p.0.cleared), (2, 4));
    // Recovered: the stick answers again.
    bot.write(&mut p, &info, 0, &[1u8; 512]).unwrap();
    assert_eq!(p.0.disk[..512], [1u8; 512]);
}

#[test]
fn the_interface_is_found_among_others() {
    // A configuration with a HID interface first, then a UAS setting and
    // the Bulk-Only one of the stick's interface 1.
    let mut c = vec![9, 2, 0, 0, 2, 1, 0, 0x80, 50];
    c.extend_from_slice(&[9, 4, 0, 0, 1, 3, 0, 0, 0]);
    c.extend_from_slice(&[7, 5, 0x83, 3, 8, 0, 10]);
    c.extend_from_slice(&[9, 4, 1, 0, 2, 8, 6, 0x50, 0]);
    c.extend_from_slice(&[7, 5, 0x81, 2, 0, 2, 0]);
    c.extend_from_slice(&[7, 5, 0x02, 2, 0, 2, 0]);
    c.extend_from_slice(&[9, 4, 1, 1, 4, 8, 6, 0x62, 0]);
    c.extend_from_slice(&[7, 5, 0x83, 2, 0, 2, 0]);
    let total = c.len() as u16;
    c[2..4].copy_from_slice(&total.to_le_bytes());
    let f = find(&c).unwrap();
    assert_eq!((f.configuration, f.interface, f.alt), (1, 1, 0));
    assert_eq!(f.bulk_in, Bulk { address: 0x81, mps: 512 });
    assert_eq!(f.bulk_out, Bulk { address: 0x02, mps: 512 });
    // A UAS-only interface is not one this driver reads.
    let mut u = vec![9, 2, 0, 0, 1, 1, 0, 0x80, 50];
    u.extend_from_slice(&[9, 4, 0, 0, 2, 8, 6, 0x62, 0]);
    u.extend_from_slice(&[7, 5, 0x81, 2, 0, 2, 0, 7, 5, 0x02, 2, 0, 2, 0]);
    assert_eq!(find(&u), None);
}
