use super::*;
use crate::handover::record::{self, tag};
use crate::nt::window::FLAG_VISIBLE;
use crate::nt::winstate::{WM_KEYDOWN, WM_KEYUP};

fn info(hwnd: u64, pid: u32) -> Info {
    let mut i =
        Info { hwnd, pid, tid: 7, style: 0x10cf_0000, flags: FLAG_VISIBLE, ..Info::default() };
    i.rect = [100, 100, 500, 400];
    i.class_len = 3;
    i.class[..3].copy_from_slice(&[0x41, 0x42, 0x43]);
    i.desktop = 1;
    i
}

/// A DPI-unaware program's window stretched 2x (a 200 x 150 window of
/// its program's, 400 x 300 on the screen): its pixels are its
/// program's size, which the record carries beside its place.
fn window(id: u32, owner: u64) -> CarriedWindow {
    let (cw, ch) =
        winstate::client_dims(200, 150, winstate::BORDER, winstate::BORDER + winstate::CAPTION);
    let mut client = Vec::new();
    for k in 0..cw * ch {
        client.push(0x00ff_0000 | k);
    }
    CarriedWindow {
        id,
        owner,
        x: 100,
        y: -20,
        w: 400,
        h: 300,
        visible: true,
        minimized: false,
        maximized: false,
        docked: true,
        client,
        title: "Hi".encode_utf16().collect(),
        program: "x.exe".encode_utf16().collect(),
        popup: false,
        frameless: false,
        icon: alloc::vec![0xff00_00ff; winstate::ICON * winstate::ICON],
        small_icon: Vec::new(),
        unsnapped: Some((-5, 6, 70, 80)),
        look: 9,
        text_focus: true,
        dpi: 96,
        lw: 200,
        lh: 150,
        blend: winstate::Blend {
            see_through: true,
            pointer_through: true,
            faint: 7,
            key: Some(0x0012_3456),
        },
    }
}

/// Every field set to something other than its default.
fn sample() -> Desktops<u32> {
    let windows = window::Carried {
        windows: alloc::vec![info(0x10010, 12), info(0x10020, 12)],
        posted: alloc::vec![Posted {
            pid: 12,
            tid: 0,
            hwnd: 0x10010,
            message: 0x8001,
            wparam: 42,
            lparam: 7
        }],
        listeners: alloc::vec![(12, 3)],
        idle: alloc::vec![(12, true, 4)],
        sent: alloc::vec![
            CarriedSent {
                id: 5,
                from_pid: 20,
                from_tid: 21,
                to_pid: 12,
                to_tid: 7,
                hwnd: 0x10010,
                message: 0x8002,
                wparam: 5,
                lparam: u64::MAX,
                data: alloc::vec![1, 2, 3],
                out_max: 16,
                flags: window::SEND_CALLBACK,
                queued_at: 12345,
                taken: true,
                reply: None,
                failed: false,
                abandoned: true,
                done: 6,
            },
            CarriedSent {
                id: 6,
                from_pid: 20,
                from_tid: 22,
                to_pid: 12,
                to_tid: 7,
                hwnd: 0x10020,
                message: 0x8003,
                wparam: 0,
                lparam: 0,
                data: Vec::new(),
                out_max: 0,
                flags: 0,
                queued_at: 1,
                taken: true,
                reply: Some((-10, alloc::vec![9, 9])),
                failed: true,
                abandoned: false,
                done: 7,
            },
        ],
        next_sent: 7,
        queues: alloc::vec![(12, 7), (20, 21)],
        filters: alloc::vec![(12, 0x10010, 0x4a)],
        surfaces: alloc::vec![CarriedSurface {
            pid: 12,
            hwnd: 0x10010,
            section: 8,
            offset: 4096,
            width: 398,
            height: 267
        }],
    };
    let hooks = winevent::Carried {
        hooks: alloc::vec![[1, 12, 7, 3, 0x8005, 0, 0, 2]],
        waiting: alloc::vec![winevent::Record {
            pid: 12,
            tid: 7,
            hook: 1,
            event: 0x8005,
            hwnd: 0x10010,
            object: -4,
            child: 0,
            thread: 21,
            time: 99
        }],
        next: 2,
    };
    let state = winstate::Carried {
        windows: alloc::vec![window(1, 12), window(2, 20)],
        next_id: 3,
        live: true,
        screen: (1280, 800),
        active: Some(1),
        captured: Some(2),
        popup_grab: None,
        input: alloc::vec![InputEvent {
            owner: 12,
            window: 1,
            message: WM_KEYDOWN,
            wparam: 0x42,
            lparam: 0x30_0001,
            extra: 3
        }],
        listeners: alloc::vec![(12, 3)],
        hovered: Some(1),
        input_dropped: 2,
        waiting: alloc::vec![(12, 555)],
        kiosk: Some(0),
        swallowed: alloc::vec![0x42],
        layers: Default::default(),
    };
    let shell = CarriedShell {
        state,
        pointer: (640, 400),
        recent: alloc::vec![b"Command Prompt".to_vec()],
        tray: alloc::vec![CarriedIcon {
            owner: 12,
            hwnd: 0x10010,
            uid: 1,
            guid: Some([7; 16]),
            callback: 0x8010,
            version: 4,
            hidden: false,
            show_tip: true,
            icon: alloc::vec![1, 2, 3],
            tip: "tip".encode_utf16().collect(),
        }],
        tray_focus: Some((0x10010, 1)),
        presenter: (2, 1280, 800),
        damage_listener: Some(15),
    };
    Desktops {
        next_hwnd: 77,
        console: 1,
        wallpaper: b"night".to_vec(),
        on_screen: true,
        desks: alloc::vec![
            Desk {
                session: 1,
                windows,
                hooks,
                shell: Some(shell),
                on: alloc::vec![(0x10010, 9)],
                handovers: if version::writes(tag::DESKTOPS) >= 2 { 3 } else { 0 },
            },
            Desk {
                session: 2,
                windows: window::Carried {
                    windows: Vec::new(),
                    posted: Vec::new(),
                    listeners: Vec::new(),
                    idle: Vec::new(),
                    sent: Vec::new(),
                    next_sent: 1,
                    queues: Vec::new(),
                    filters: Vec::new(),
                    surfaces: Vec::new(),
                },
                hooks: winevent::Carried::default(),
                shell: None,
                on: Vec::new(),
                handovers: 0,
            },
        ],
    }
}

fn written(d: &Desktops<u32>) -> Vec<u8> {
    let mut w = Writer::new(1).unwrap();
    write(&mut w, d, |&id| id).unwrap();
    w.finish().unwrap()
}

#[test]
fn desktops_round_trip() {
    let d = sample();
    let bytes = written(&d);
    let rec = record::parse(&bytes).unwrap();
    let back = read(rec.section(tag::DESKTOPS).unwrap()).unwrap();
    assert_eq!(back, d);
    assert!(on_screen(rec.section(tag::DESKTOPS).unwrap()));
}

/// Layers for `sample`'s first session: window 1's painted picture and
/// two layers, one placed in it, one nowhere.
fn layered() -> Desktops<u32> {
    use winstate::layers::{CarriedLayer, CarriedLayers, Level, Place};
    let mut d = sample();
    let shell = d.desks[0].shell.as_mut().unwrap();
    let base = alloc::vec![0x0012_3456; shell.state.windows[0].client.len()];
    let clip = winstate::Rect { x: 8, y: 30, w: 100, h: 60 };
    shell.state.layers = CarriedLayers {
        bases: alloc::vec![(1, base)],
        layers: alloc::vec![
            CarriedLayer {
                hwnd: 0x10010,
                owner: 12,
                level: Level::Above,
                w: 4,
                h: 3,
                pixels: alloc::vec![0x8040_2010; 12],
                place: Some(Place { window: 1, x: -2, y: 40, clip }),
            },
            CarriedLayer {
                hwnd: 0x10020,
                owner: 20,
                level: Level::Below,
                w: 1,
                h: 1,
                pixels: alloc::vec![0xff00_ff00],
                place: None,
            },
        ],
    };
    d
}

fn written_with_layers(d: &Desktops<u32>) -> Vec<u8> {
    let mut w = Writer::new(1).unwrap();
    write(&mut w, d, |&id| id).unwrap();
    if any_layers(d) {
        w.section(tag::LAYERS, version::writes(tag::LAYERS), record::REQUIRED).unwrap();
        write_layers(&mut w, d).unwrap();
    }
    w.finish().unwrap()
}

#[test]
fn composition_layers_round_trip() {
    let d = layered();
    assert!(any_layers(&d) && !any_layers(&sample()));
    let bytes = written_with_layers(&d);
    let rec = record::parse(&bytes).unwrap();
    let mut back = read(rec.section(tag::DESKTOPS).unwrap()).unwrap();
    // DESKTOPS alone has no layers: they are LAYERS'.
    assert!(!any_layers(&back));
    read_layers(rec.section(tag::LAYERS).unwrap(), &mut back).unwrap();
    assert_eq!(back, d);
    // Without layers there is no LAYERS section.
    let bytes = written_with_layers(&sample());
    assert!(record::parse(&bytes).unwrap().section(tag::LAYERS).is_none());
}

/// A LAYERS entry for a session DESKTOPS has no window state for, or
/// with a level that is not one, is damage.
#[test]
fn layers_of_no_desktop_are_refused() {
    let bytes = written_with_layers(&layered());
    let rec = record::parse(&bytes).unwrap();
    let mut other = sample();
    other.desks[0].shell = None;
    let r = read_layers(rec.section(tag::LAYERS).unwrap(), &mut other);
    assert_eq!(r, Err(NtStatus::INVALID_PARAMETER));
    let mut d = layered();
    let mut w = Writer::new(1).unwrap();
    w.section(tag::LAYERS, 1, record::REQUIRED).unwrap();
    let e = w.begin_entry().unwrap();
    for v in [1, 0, 1] {
        w.u32(v).unwrap();
    }
    let b = w.begin_entry().unwrap();
    w.u64(1).unwrap();
    w.u64(2).unwrap();
    w.u32(7).unwrap();
    w.end_entry(b).unwrap();
    w.end_entry(e).unwrap();
    let bytes = w.finish().unwrap();
    let rec = record::parse(&bytes).unwrap();
    assert_eq!(
        read_layers(rec.section(tag::LAYERS).unwrap(), &mut d),
        Err(NtStatus::INVALID_PARAMETER)
    );
}

/// The section's header says the version this build writes and the
/// oldest reader that may take it: version 1 for the default build;
/// `handover_next` writes 2 and needs a reader of 2 (the handovers
/// field stands in for a change a reader must understand).
#[test]
fn desktops_say_who_may_read_them() {
    let bytes = written(&sample());
    let rec = record::parse(&bytes).unwrap();
    let s = rec.sections().find_map(|s| s.ok().filter(|s| s.tag == tag::DESKTOPS)).unwrap();
    assert_eq!(s.flags & record::REQUIRED, record::REQUIRED);
    if version::NEXT {
        assert_eq!((s.version, s.must_read), (2, 2));
    } else {
        assert_eq!((s.version, s.must_read), (1, 0));
    }
}

/// A version 1 section (the default build's) is read by a version 2
/// reader with the handovers it came through 0; a reader stops before
/// fields it does not know (an entry's length says where the next one
/// starts).
#[test]
fn an_older_desktops_section_is_read_with_defaults() {
    let mut d = sample();
    for desk in &mut d.desks {
        desk.handovers = 0;
    }
    // Written as version 1 would be: no handovers field.
    let mut w = Writer::new(1).unwrap();
    w.section(tag::DESKTOPS, 1, record::REQUIRED).unwrap();
    let mut body = Writer::new(1).unwrap();
    write(&mut body, &d, |&id| id).unwrap();
    let full = body.finish().unwrap();
    let rec = record::parse(&full).unwrap();
    let mut r = rec.section(tag::DESKTOPS).unwrap();
    // Copy the entries, dropping a version 2 trailer if there is one.
    // The header entry (the first) is never cut: it has no trailer.
    let mut first = true;
    while let Some(e) = r.entry() {
        let data = e.rest();
        let keep = if version::writes(tag::DESKTOPS) >= 2 && !first {
            &data[..data.len() - 4]
        } else {
            data
        };
        first = false;
        w.u32(keep.len() as u32).unwrap();
        w.bytes(keep).unwrap();
    }
    let bytes = w.finish().unwrap();
    let rec = record::parse(&bytes).unwrap();
    let back = read(rec.section(tag::DESKTOPS).unwrap()).unwrap();
    assert_eq!(back, d);
}

/// A window whose pixels do not fill its client area is damage, not a
/// window drawn from the wrong rows.
#[test]
fn a_window_with_short_pixels_is_refused() {
    let mut d = sample();
    if let Some(s) = d.desks[0].shell.as_mut() {
        s.state.windows[0].client.pop();
    }
    let bytes = written(&d);
    let rec = record::parse(&bytes).unwrap();
    assert_eq!(read(rec.section(tag::DESKTOPS).unwrap()), Err(NtStatus::INVALID_PARAMETER));
}

#[test]
fn stations_and_connections_round_trip() {
    let named = Named {
        session: 1,
        station: "WinSta0".encode_utf16().collect(),
        desktop: Some("Default".encode_utf16().collect()),
        owner: None,
        made_station: false,
        made_desktop: false,
        heap: 20480,
    };
    // A logon session's station: its user goes with it.
    let logon = Named {
        session: 0,
        station: "Service-0x0-3e5$".encode_utf16().collect(),
        desktop: None,
        owner: Some(crate::nt::token::Sid::new(5, &[19])),
        made_station: false,
        made_desktop: false,
        heap: 0,
    };
    let c = CarriedConnection {
        origin: Origin::Parent(4),
        spec: "winsta0\\default".encode_utf16().collect(),
        inherited: Some((9, 0x37f)),
        resolved: Some(Ok(((10, 0x37f), (11, 0x1ff)))),
        station: Some(9),
        station_handle: 0x40,
        desktop_handle: 0x44,
        threads: alloc::vec![(21, 0x48, 11)],
    };
    let failed = CarriedConnection {
        origin: Origin::Set,
        spec: Vec::new(),
        inherited: None,
        resolved: Some(Err(NtStatus::ACCESS_DENIED)),
        station: None,
        station_handle: 0,
        desktop_handle: 0,
        threads: Vec::new(),
    };
    let mut w = Writer::new(1).unwrap();
    w.section(tag::WINDOW_STATIONS, 1, record::REQUIRED).unwrap();
    write_station(&mut w, 11, &named).unwrap();
    write_station(&mut w, 13, &logon).unwrap();
    w.section(tag::WINSTA_CONNECTIONS, 1, record::REQUIRED).unwrap();
    write_connection(&mut w, 12, &c, |&id| id).unwrap();
    write_connection(&mut w, 20, &failed, |&id| id).unwrap();
    let bytes = w.finish().unwrap();
    let rec = record::parse(&bytes).unwrap();
    let mut s = rec.section(tag::WINDOW_STATIONS).unwrap();
    let (id, back) = read_station(&mut s.entry().unwrap()).unwrap();
    assert_eq!(
        (id, back.session, &back.station, &back.desktop, back.owner),
        (11, 1, &named.station, &named.desktop, None)
    );
    let (id, back) = read_station(&mut s.entry().unwrap()).unwrap();
    assert_eq!(
        (id, &back.station, back.desktop, back.owner),
        (13, &logon.station, None, logon.owner)
    );
    let mut s = rec.section(tag::WINSTA_CONNECTIONS).unwrap();
    assert_eq!(read_connection(&mut s.entry().unwrap()).unwrap(), (12, c));
    assert_eq!(read_connection(&mut s.entry().unwrap()).unwrap(), (20, failed));
    assert!(s.entry().is_none());
}

/// A program's station and its desktop (a sandbox's) are carried as such,
/// with the desktop's heap size, and need a version-2 reader; the
/// system's alone do not. A version-1 entry reads as the system's.
#[test]
fn a_programs_station_and_desktop_are_marked() {
    let station = Named {
        session: 1,
        station: "GalaHandoverSta".encode_utf16().collect(),
        desktop: None,
        owner: Some(crate::nt::token::LOCAL_SYSTEM),
        made_station: true,
        made_desktop: false,
        heap: 0,
    };
    let desktop = Named {
        desktop: Some("sandbox".encode_utf16().collect()),
        made_desktop: true,
        heap: 768,
        station: station.station.clone(),
        ..station
    };
    let on_the_systems = Named {
        station: "WinSta0".encode_utf16().collect(),
        desktop: Some("handover-desk".encode_utf16().collect()),
        owner: None,
        made_station: false,
        made_desktop: true,
        heap: 768,
        session: 1,
    };
    let mut w = Writer::new(1).unwrap();
    w.section_needing(tag::WINDOW_STATIONS, 2, record::REQUIRED, stations_must_read(true)).unwrap();
    for (id, n) in [(3, &station), (4, &desktop), (5, &on_the_systems)] {
        write_station(&mut w, id, n).unwrap();
    }
    let bytes = w.finish().unwrap();
    let rec = record::parse(&bytes).unwrap();
    let section = rec.sections().find_map(|s| s.ok().filter(|s| s.tag == tag::WINDOW_STATIONS));
    assert_eq!(section.unwrap().must_read, 2);
    let mut s = rec.section(tag::WINDOW_STATIONS).unwrap();
    for (id, n) in [(3, &station), (4, &desktop), (5, &on_the_systems)] {
        assert_eq!(read_station(&mut s.entry().unwrap()).unwrap(), (id, clone(n)));
    }
    assert_eq!(
        stations_must_read(false),
        version::kind_of(tag::WINDOW_STATIONS).unwrap().must_read
    );
    // Version 1 (no flags, no heap): the system's.
    let mut w = Writer::new(1).unwrap();
    w.section(tag::WINDOW_STATIONS, 1, record::REQUIRED).unwrap();
    let e = w.begin_entry().unwrap();
    for v in [7, 1, 0] {
        w.u32(v).unwrap();
    }
    w.wide(&station.station).unwrap();
    w.wide(&[]).unwrap();
    w.u32(0).unwrap();
    w.end_entry(e).unwrap();
    let bytes = w.finish().unwrap();
    let rec = record::parse(&bytes).unwrap();
    let (_, old) =
        read_station(&mut rec.section(tag::WINDOW_STATIONS).unwrap().entry().unwrap()).unwrap();
    assert!(!old.made_station && !old.made_desktop && old.heap == 0);
}

fn clone(n: &Named) -> Named {
    Named {
        session: n.session,
        station: n.station.clone(),
        desktop: n.desktop.clone(),
        owner: n.owner,
        made_station: n.made_station,
        made_desktop: n.made_desktop,
        heap: n.heap,
    }
}

/// The desktop sections are written only when there is a desktop, and a
/// kernel whose note predates them still takes a record without them.
#[test]
fn desktop_sections_are_required_only_when_present() {
    for t in [tag::DESKTOPS, tag::WINDOW_STATIONS, tag::WINSTA_CONNECTIONS, tag::LAYERS] {
        let k = version::kind_of(t).unwrap();
        assert!(k.required && k.programs && k.when_present, "{}", k.name);
    }
}

/// A key held down when the programs stop gets its release queued for
/// the window it went down in, and the device's own release later goes
/// nowhere: the program sees exactly one WM_KEYUP. The live state is
/// left as it was (a refused handover changes nothing).
#[test]
fn a_held_key_is_released_once() {
    let mut s: winstate::State<()> = winstate::State::new(winstate::Shadow { reach: 0, drop: 0 });
    s.screen = (1280, 800);
    s.live = true;
    let id = s.create(5, 0, 0, 200, 100, &[], 0).unwrap();
    s.show(id, 5, true).unwrap();
    s.activate(Some(id));
    s.key_to_active(0x42, 0x30, false, true, false);
    let c = s.carry().unwrap();
    assert_eq!(s.held_keys().len(), 1, "the live state is not changed");
    let ups: Vec<_> = c.input.iter().filter(|e| e.message == WM_KEYUP).collect();
    assert_eq!(ups.len(), 1);
    assert_eq!((ups[0].window, ups[0].wparam, ups[0].lparam >> 30), (id, 0x42, 3));
    assert_eq!(c.swallowed, alloc::vec![0x42]);
    // The next kernel: the release from the device goes nowhere, the
    // next press and release are delivered.
    let mut next: winstate::State<()> =
        winstate::State::new(winstate::Shadow { reach: 0, drop: 0 });
    let c = c.map(Ok).unwrap();
    next.adopt(c).unwrap();
    let before = next.input.len();
    next.key_to_active(0x42, 0x30, false, false, false);
    assert_eq!(next.input.len(), before);
    next.key_to_active(0x42, 0x30, false, true, false);
    next.key_to_active(0x42, 0x30, false, false, false);
    let tail: Vec<u32> = next.input[before..].iter().map(|e| e.message).collect();
    assert_eq!(tail, alloc::vec![WM_KEYDOWN, WM_KEYUP]);
}
