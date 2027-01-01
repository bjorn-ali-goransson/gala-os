//! The Wi-Fi state across a kernel handover (ROADMAP R9 "Next" 2;
//! ARCHITECTURE "The Wi-Fi agent across a handover"): the record's format
//! for the wireless interfaces' sessions (wlanapi's client handles), the
//! interface's connection and last trial, and each desktop's network icon
//! with its agent (`gala wifi agent`, a program carried as any other).
//! Plain data, host-tested; `carry` fills it and gives it back.
//!
//! WIFI is REQUIRED (a kernel that does not know it would drop the
//! sessions the programs hold) and written only when the device was
//! opened or a desktop has an agent.
//!
//! ```text
//! WIFI  an entry per thing, its kind (u32) first:
//!   SESSION    the file object's id u32, the session's id u32, its pid
//!              u64, the sources it is registered for u32, notifications
//!              dropped u64, the count of queued ones u32 and each: due
//!              tick u64, source u32, code u32, interface GUID (16
//!              bytes), data (blob)
//!   ICON       session u32, the agent's pid u64, 0 or 1 and the state
//!              it gave: present u32, bars u32, quality u32, the
//!              connected SSID (wide), the status (wide), the count of
//!              networks u32 and each: SSID (wide), bars u32, quality
//!              u32, flags u32 (1 connected, 2 saved, 4 secured)
//!   INTERFACE  last: loaded u32, sessions opened u32, 0 or 1 and the
//!              connection (mode u32, profile name (wide), BSS index
//!              u32, phy u32), trials u32, 0 or 1 and the last trial (id
//!              u32, GUID, state u32, profile (wide), 0 or 1 and the
//!              previous profile (wide), seconds u32, 0 or 1 and the
//!              endpoint (4 bytes), started u64, ended u64, probes u32,
//!              reason u32)
//! ```

use super::record::{Reader, Writer};
use crate::mm::heap::{AllocError, TryVec};
use crate::nt::desktop::wifi::{MAX_NETS, Net, Ssid, State};
use crate::nt::status::NtStatus;
use crate::nt::wlan::{CarriedLink, CarriedSession, CarriedWlan, NOTE_DATA_MAX, Note, Trial};
use alloc::vec::Vec;

pub const SESSION: u32 = 1;
pub const ICON: u32 = 2;
pub const INTERFACE: u32 = 3;

/// A desktop's network icon and its agent.
#[derive(Debug, PartialEq, Eq)]
pub struct Icon {
    pub session: u32,
    pub agent: u64,
    pub state: Option<State>,
}

/// What WIFI holds (sessions by their file objects' ids).
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Wifi {
    pub sessions: Vec<(u32, CarriedSession)>,
    pub icons: Vec<Icon>,
    pub wlan: Option<CarriedWlan>,
}

impl Wifi {
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty() && self.icons.is_empty() && self.wlan.is_none()
    }
}

fn wide_vec(r: &mut Reader<'_>) -> Result<Vec<u16>, AllocError> {
    r.wide().to_vec()
}

fn ssid_of(r: &mut Reader<'_>) -> Result<Ssid, AllocError> {
    Ok(Ssid::from_units(&wide_vec(r)?))
}

pub fn write(w: &mut Writer, d: &Wifi) -> Result<(), AllocError> {
    for (object, s) in &d.sessions {
        let e = w.begin_entry()?;
        w.u32(SESSION)?;
        w.u32(*object)?;
        w.u32(s.id)?;
        w.u64(s.pid)?;
        w.u32(s.sources)?;
        w.u64(s.dropped)?;
        w.u32(s.notes.len() as u32)?;
        for n in &s.notes {
            w.u64(n.due)?;
            w.u32(n.source)?;
            w.u32(n.code)?;
            w.bytes(&n.guid)?;
            let len = (n.data_len as usize).min(NOTE_DATA_MAX);
            w.blob(&n.data[..len])?;
        }
        w.end_entry(e)?;
    }
    for i in &d.icons {
        let e = w.begin_entry()?;
        w.u32(ICON)?;
        w.u32(i.session)?;
        w.u64(i.agent)?;
        match &i.state {
            None => w.u32(0)?,
            Some(s) => {
                w.u32(1)?;
                w.u32(u32::from(s.present))?;
                w.u32(s.bars.into())?;
                w.u32(s.quality.into())?;
                w.wide(s.connected.as_units())?;
                w.wide(s.status())?;
                let n = s.count.min(MAX_NETS);
                w.u32(n as u32)?;
                for net in &s.nets[..n] {
                    w.wide(net.ssid.as_units())?;
                    w.u32(net.bars.into())?;
                    w.u32(net.quality.into())?;
                    w.u32(
                        u32::from(net.connected)
                            | u32::from(net.saved) << 1
                            | u32::from(net.secured) << 2,
                    )?;
                }
            }
        }
        w.end_entry(e)?;
    }
    if let Some(c) = &d.wlan {
        let e = w.begin_entry()?;
        w.u32(INTERFACE)?;
        w.u32(u32::from(c.loaded))?;
        w.u32(c.opened)?;
        match &c.link {
            None => w.u32(0)?,
            Some(l) => {
                w.u32(1)?;
                w.u32(l.mode)?;
                w.wide(&l.profile)?;
                w.u32(l.bss)?;
                w.u32(l.phy)?;
            }
        }
        w.u32(c.trials)?;
        match &c.trial {
            None => w.u32(0)?,
            Some(t) => {
                w.u32(1)?;
                w.u32(t.id)?;
                w.bytes(&t.guid)?;
                w.u32(t.state)?;
                w.wide(&t.profile)?;
                match &t.previous {
                    None => w.u32(0)?,
                    Some(p) => {
                        w.u32(1)?;
                        w.wide(p)?;
                    }
                }
                w.u32(t.seconds)?;
                match t.endpoint {
                    None => w.u32(0)?,
                    Some(a) => {
                        w.u32(1)?;
                        w.bytes(&a)?;
                    }
                }
                w.u64(t.started)?;
                w.u64(t.ended)?;
                w.u32(t.probes)?;
                w.u32(t.reason)?;
            }
        }
        w.end_entry(e)?;
    }
    Ok(())
}

/// Reads WIFI: STATUS_INVALID_PARAMETER for an entry of a kind this
/// kernel does not know or a value out of range.
pub fn read(mut r: Reader<'_>) -> Result<Wifi, NtStatus> {
    let (nomem, bad) = (|_| NtStatus::NO_MEMORY, NtStatus::INVALID_PARAMETER);
    let mut d = Wifi::default();
    while let Some(mut e) = r.entry() {
        match e.u32() {
            SESSION => {
                let object = e.u32();
                let (id, pid, sources, dropped) = (e.u32(), e.u64(), e.u32(), e.u64());
                let mut notes = Vec::new();
                for _ in 0..e.u32() {
                    let (due, source, code) = (e.u64(), e.u32(), e.u32());
                    let guid = e.array::<16>();
                    let bytes = e.blob();
                    if bytes.len() > NOTE_DATA_MAX {
                        return Err(bad);
                    }
                    let mut data = [0u8; NOTE_DATA_MAX];
                    data[..bytes.len()].copy_from_slice(bytes);
                    let data_len = bytes.len() as u32;
                    notes
                        .try_push(Note { due, source, code, guid, data_len, data })
                        .map_err(nomem)?;
                }
                let s = CarriedSession { id, pid, sources, dropped, notes };
                d.sessions.try_push((object, s)).map_err(nomem)?;
            }
            ICON => {
                let (session, agent) = (e.u32(), e.u64());
                let state = match e.u32() {
                    0 => None,
                    _ => {
                        let present = e.u32() != 0;
                        let (bars, quality) = (e.u32() as u8, e.u32() as u8);
                        let connected = ssid_of(&mut e).map_err(nomem)?;
                        let status_units = wide_vec(&mut e).map_err(nomem)?;
                        let mut s = State {
                            present,
                            bars,
                            quality,
                            connected,
                            status: [0; _],
                            status_len: 0,
                            nets: [Net::NONE; MAX_NETS],
                            count: 0,
                        };
                        let n = status_units.len().min(s.status.len());
                        s.status[..n].copy_from_slice(&status_units[..n]);
                        s.status_len = n;
                        let count = e.u32() as usize;
                        if count > MAX_NETS {
                            return Err(bad);
                        }
                        for net in &mut s.nets[..count] {
                            let ssid = ssid_of(&mut e).map_err(nomem)?;
                            let (bars, quality, flags) = (e.u32() as u8, e.u32() as u8, e.u32());
                            *net = Net {
                                ssid,
                                bars,
                                quality,
                                connected: flags & 1 != 0,
                                saved: flags & 2 != 0,
                                secured: flags & 4 != 0,
                            };
                        }
                        s.count = count;
                        Some(s)
                    }
                };
                d.icons.try_push(Icon { session, agent, state }).map_err(nomem)?;
            }
            INTERFACE => {
                let loaded = e.u32() != 0;
                let opened = e.u32();
                let link = match e.u32() {
                    0 => None,
                    _ => {
                        let mode = e.u32();
                        let profile = wide_vec(&mut e).map_err(nomem)?;
                        Some(CarriedLink { mode, profile, bss: e.u32(), phy: e.u32() })
                    }
                };
                let trials = e.u32();
                let trial = match e.u32() {
                    0 => None,
                    _ => {
                        let id = e.u32();
                        let guid = e.array::<16>();
                        let state = e.u32();
                        let profile = wide_vec(&mut e).map_err(nomem)?;
                        let previous = match e.u32() {
                            0 => None,
                            _ => Some(wide_vec(&mut e).map_err(nomem)?),
                        };
                        let seconds = e.u32();
                        let endpoint = match e.u32() {
                            0 => None,
                            _ => Some(e.array::<4>()),
                        };
                        let (started, ended) = (e.u64(), e.u64());
                        let (probes, reason) = (e.u32(), e.u32());
                        Some(Trial {
                            id,
                            guid,
                            state,
                            profile,
                            previous,
                            seconds,
                            endpoint,
                            started,
                            ended,
                            probes,
                            reason,
                        })
                    }
                };
                d.wlan = Some(CarriedWlan { loaded, opened, link, trial, trials });
            }
            _ => return Err(bad),
        }
    }
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handover::record::{self, REQUIRED, tag};

    fn units(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn sample() -> Wifi {
        let mut data = [0u8; NOTE_DATA_MAX];
        data[..3].copy_from_slice(&[1, 2, 3]);
        let note = Note { due: 77, source: 8, code: 21, guid: [5; 16], data_len: 3, data };
        let mut state = State {
            present: true,
            bars: 4,
            quality: 90,
            connected: Ssid::from_units(&units("gala-open")),
            status: [0; _],
            status_len: 0,
            nets: [Net::NONE; MAX_NETS],
            count: 2,
        };
        let status = units("Connected");
        state.status[..status.len()].copy_from_slice(&status);
        state.status_len = status.len();
        state.nets[0] = Net {
            ssid: Ssid::from_units(&units("gala-open")),
            bars: 2,
            quality: 50,
            connected: true,
            saved: false,
            secured: false,
        };
        state.nets[1] = Net {
            ssid: Ssid::from_units(&units("gala-wpa2")),
            bars: 4,
            quality: 90,
            connected: false,
            saved: true,
            secured: true,
        };
        let trial = Trial {
            id: 2,
            guid: [9; 16],
            state: 2,
            profile: units("gala-wpa3"),
            previous: Some(units("gala-wpa2")),
            seconds: 30,
            endpoint: Some([10, 0, 2, 2]),
            started: 100,
            ended: 350,
            probes: 3,
            reason: 0,
        };
        Wifi {
            sessions: alloc::vec![
                (
                    4,
                    CarriedSession {
                        id: 1,
                        pid: 36,
                        sources: 8,
                        dropped: 2,
                        notes: alloc::vec![note]
                    }
                ),
                (9, CarriedSession { id: 3, pid: 40, sources: 0, dropped: 0, notes: Vec::new() }),
            ],
            icons: alloc::vec![
                Icon { session: 1, agent: 36, state: Some(state) },
                Icon { session: 2, agent: 50, state: None },
            ],
            wlan: Some(CarriedWlan {
                loaded: true,
                opened: 3,
                link: Some(CarriedLink { mode: 0, profile: units("gala-open"), bss: 2, phy: 1 }),
                trial: Some(trial),
                trials: 2,
            }),
        }
    }

    fn written(d: &Wifi) -> Vec<u8> {
        let mut w = record::Writer::new(1).unwrap();
        w.section(tag::WIFI, 1, REQUIRED).unwrap();
        write(&mut w, d).unwrap();
        w.finish().unwrap()
    }

    #[test]
    fn wifi_round_trip() {
        let d = sample();
        let bytes = written(&d);
        let rec = record::parse(&bytes).unwrap();
        assert_eq!(read(rec.section(tag::WIFI).unwrap()).unwrap(), d);
        let empty = Wifi::default();
        assert!(empty.is_empty());
        let bytes = written(&empty);
        let rec = record::parse(&bytes).unwrap();
        assert_eq!(read(rec.section(tag::WIFI).unwrap()).unwrap(), empty);
    }

    #[test]
    fn an_unknown_kind_or_too_many_networks_is_damage() {
        let mut w = record::Writer::new(1).unwrap();
        w.section(tag::WIFI, 1, REQUIRED).unwrap();
        let e = w.begin_entry().unwrap();
        w.u32(7).unwrap();
        w.end_entry(e).unwrap();
        let bytes = w.finish().unwrap();
        let rec = record::parse(&bytes).unwrap();
        assert_eq!(read(rec.section(tag::WIFI).unwrap()), Err(NtStatus::INVALID_PARAMETER));
        let mut w = record::Writer::new(1).unwrap();
        w.section(tag::WIFI, 1, REQUIRED).unwrap();
        let e = w.begin_entry().unwrap();
        for v in [ICON, 1, 0, 0, 1, 1, 4, 90, 0, 0, 11] {
            w.u32(v).unwrap();
        }
        w.end_entry(e).unwrap();
        let bytes = w.finish().unwrap();
        let rec = record::parse(&bytes).unwrap();
        assert_eq!(read(rec.section(tag::WIFI).unwrap()), Err(NtStatus::INVALID_PARAMETER));
    }
}
