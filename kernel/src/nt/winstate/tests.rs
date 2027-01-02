//! The window state on its own, as the server kernel keeps it (no
//! compositor: `State<()>`, no shadow): what programs and the named
//! actions do to it.

use super::*;

pub(super) const NONE: Shadow = Shadow { reach: 0, drop: 0 };

fn title(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

/// A 1280 x 800 desktop (DEFAULT_SIZE), as nothing shows it.
fn state() -> State<()> {
    let mut s = State::new(NONE);
    s.screen = (i64::from(DEFAULT_SIZE.0), i64::from(DEFAULT_SIZE.1));
    s.live = true;
    s
}

fn messages(s: &mut State<()>, owner: u64) -> Vec<(u32, u32, u64, u64)> {
    let mut out = [InputEvent::NONE; 16];
    let n = s.take_input(owner, &mut out);
    out[..n].iter().map(|e| (e.window, e.message, e.wparam, e.lparam)).collect()
}

#[test]
fn windows_keep_their_place_order_focus_and_last_pixels() {
    let mut s = state();
    let a = s.create(1, 10, 20, 300, 200, &title("A"), 0).unwrap();
    let b = s.create(2, 50, 60, 300, 200, &title("B"), 0).unwrap();
    assert_ne!(a, b);
    // Hidden until shown; shown: on top and active.
    assert_eq!(s.active, None);
    let area = s.show(a, 1, true).unwrap();
    // Without a compositor a window's damage is its own rectangle.
    assert_eq!(area, Rect { x: 10, y: 20, w: 300, h: 200 });
    s.show(b, 2, true).unwrap();
    assert_eq!(s.active, Some(b));
    assert_eq!(s.windows.iter().map(|w| w.id).collect::<Vec<_>>(), [a, b]);
    // Only the owner shows, places or destroys its window.
    assert_eq!(s.show(a, 2, true).err(), Some(NtStatus::INVALID_HANDLE));
    // Client pixels: the frame is 1 + 32 rows above, 1 at the sides.
    let w = s.window(a).unwrap();
    assert_eq!(w.client_size(), (298, 166));
    assert_eq!(w.client_origin(), (11, 53));
    let red = [0x00ff_0000u32; 6];
    // (Damage already covering an area takes none for it.)
    s.damage.clear();
    let area = s.present(a, Rect { x: 4, y: 5, w: 3, h: 2 }, &red, 3).unwrap();
    assert_eq!(area, Rect { x: 15, y: 58, w: 3, h: 2 });
    assert_eq!(s.window(a).unwrap().client[5 * 298 + 4], 0x00ff_0000);
    assert!(s.damage.contains(&area));
    // Outside the client area: refused; partly outside: clipped.
    assert_eq!(
        s.present(a, Rect { x: 400, y: 0, w: 1, h: 1 }, &red, 1).err(),
        Some(NtStatus::INVALID_PARAMETER)
    );
    // Placed bigger: the pixels that fit are kept, new ones white; the
    // frame's look moves on.
    let look = s.window(a).unwrap().look;
    s.place(a, 1, 0, 0, 400, 300).unwrap();
    let w = s.window(a).unwrap();
    assert_eq!((w.x, w.y, w.w, w.h), (0, 0, 400, 300));
    assert_eq!(w.client[5 * 398 + 4], 0x00ff_0000);
    assert_eq!(w.client_size(), (398, 266));
    assert_eq!(w.client[266 * 398 - 1], 0x00ff_ffff);
    assert_ne!(w.look, look);
    // A size no window may have (a small one is a window's to ask
    // for: a_window_smaller_than_its_frame_is_made_and_keeps_what_is_left).
    assert_eq!(s.place(a, 1, 0, 0, MAX_SIDE + 1, 10).err(), Some(NtStatus::INVALID_PARAMETER));
    // A title and an icon: the taskbar's listing changed.
    s.listing_changed = false;
    s.set_title(a, 1, &title("A2")).unwrap();
    assert!(s.listing_changed);
    s.set_icon(a, 1, &[0xff00_ff00; 4], 2).unwrap();
    assert_eq!(s.window(a).unwrap().icon.len(), ICON * ICON);
    assert_eq!(s.window(a).unwrap().small_icon.len(), SMALL_ICON * SMALL_ICON);
    // Destroyed: the next one down becomes active.
    s.destroy(b, 2).unwrap();
    assert_eq!(s.active, Some(a));
    assert!(s.window(b).is_none());
}

/// A window smaller than its own frame, which Windows makes and Office
/// does make: the size `AdjustWindowRect` gives for a one-pixel client
/// area, and one pixel in all. The window API's minimum is what the
/// state can represent (`size_fits`), not what a frame looks good at;
/// the desktop's own placement keeps its usable minimum (`DRAG_MIN`).
#[test]
fn a_window_smaller_than_its_frame_is_made_and_keeps_what_is_left() {
    let mut s = state();
    // What AdjustWindowRect gives for a 1 x 1 client area.
    let (w, h) = (2 * BORDER + 1, BORDER + CAPTION + BORDER + 1);
    let tiny = s.create(1, 0, 0, w, h, &title("tiny"), 0).unwrap();
    assert_eq!(s.window(tiny).unwrap().client_size(), (1, 1));
    assert_eq!(s.window(tiny).unwrap().client.len(), 1);
    // All frame and no client area: a window too, with no pixel to
    // present to (as an empty client area on Windows has none).
    let none = s.create(1, 0, 0, 1, 1, &title("none"), 0).unwrap();
    assert_eq!(s.window(none).unwrap().client_size(), (0, 0));
    assert!(s.window(none).unwrap().client.is_empty());
    assert_eq!(
        s.present(none, Rect { x: 0, y: 0, w: 1, h: 1 }, &[0], 1).err(),
        Some(NtStatus::INVALID_PARAMETER)
    );
    // The one pixel of the smallest window that has one is its own.
    s.present(tiny, Rect { x: 0, y: 0, w: 1, h: 1 }, &[0x00ff_0000], 1).unwrap();
    assert_eq!(s.window(tiny).unwrap().client[0], 0x00ff_0000);
    // A program places its window there and back.
    s.place(tiny, 1, 10, 20, 300, 200).unwrap();
    assert_eq!(s.window(tiny).unwrap().client_size(), (298, 166));
    s.place(tiny, 1, 10, 20, w, h).unwrap();
    assert_eq!(s.window(tiny).unwrap().client_size(), (1, 1));
    // The desktop's own placement keeps the minimum that leaves a
    // caption worth pointing at; wider than the screen is refused
    // whoever asks.
    s.show(tiny, 1, true).unwrap();
    assert_eq!(
        s.act(tiny, Action::Place { x: 0, y: 0, w, h }).err(),
        Some(NtStatus::INVALID_PARAMETER)
    );
    s.act(tiny, Action::Place { x: 0, y: 0, w: DRAG_MIN.0, h: DRAG_MIN.1 }).unwrap();
    assert_eq!(
        s.create(1, 0, 0, MAX_SIDE + 1, 100, &title("vast"), 0).err(),
        Some(NtStatus::INVALID_PARAMETER)
    );
    assert_eq!(s.place(tiny, 1, 0, 0, 100, MAX_SIDE + 1).err(), Some(NtStatus::INVALID_PARAMETER));
}

#[test]
fn popups_stay_above_and_never_activate() {
    let mut s = state();
    let a = s.create(1, 10, 10, 300, 200, &title("A"), 0).unwrap();
    s.show(a, 1, true).unwrap();
    let p = s.create(1, 20, 20, 50, 20, &title(""), STYLE_POPUP).unwrap();
    s.show(p, 1, true).unwrap();
    assert_eq!(s.active, Some(a));
    let b = s.create(1, 30, 30, 300, 200, &title("B"), 0).unwrap();
    s.show(b, 1, true).unwrap();
    // B on top of the framed windows, still under the popup.
    assert_eq!(s.windows.iter().map(|w| w.id).collect::<Vec<_>>(), [a, b, p]);
    // A popup is all client area, not on the taskbar.
    assert_eq!(s.window(p).unwrap().client_size(), (50, 20));
    assert_eq!(s.visible_windows(), [a, b]);
    // Bad styles.
    assert_eq!(
        s.create(1, 0, 0, 50, 20, &[], STYLE_POPUP | STYLE_FRAMELESS).err(),
        Some(NtStatus::INVALID_PARAMETER)
    );
    assert_eq!(s.create(1, 0, 0, 50, 20, &[], 4).err(), Some(NtStatus::INVALID_PARAMETER));
}

#[test]
fn named_actions_change_the_state_and_tell_the_program() {
    let mut s = state();
    let a = s.create(5, 100, 100, 400, 300, &title("Notes"), 0).unwrap();
    s.show(a, 5, true).unwrap();
    s.act(a, Action::Minimize).unwrap();
    assert!(s.window(a).unwrap().minimized);
    assert_eq!(s.active, None);
    s.act(a, Action::Activate).unwrap();
    assert!(!s.window(a).unwrap().minimized);
    assert_eq!(s.active, Some(a));
    s.act(a, Action::Close).unwrap();
    s.act(a, Action::Snap(SnapTo::Left)).unwrap();
    assert_eq!(
        messages(&mut s, 5),
        [
            (a, GALA_WM_MINIMIZED, 1, 0),
            (a, GALA_WM_MINIMIZED, 0, 0),
            (a, WM_SYSCOMMAND, SC_CLOSE, 0),
            // The left half of the work area (above the taskbar's rows).
            (a, GALA_WM_PLACE, 0, 640 | 752 << 16),
        ]
    );
    // The program places it there: docked, listed as snapped.
    s.place(a, 5, 0, 0, 640, 752).unwrap();
    let listed = s.list();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].flags, LISTED_ACTIVE | LISTED_SNAPPED);
    assert_eq!(listed[0].rect, [0, 0, 640, 752]);
    assert_eq!(&listed[0].title[..listed[0].title_len], title("Notes").as_slice());
    // Restore gives back the rectangle from before the snap.
    s.act(a, Action::Restore).unwrap();
    assert_eq!(messages(&mut s, 5), [(a, GALA_WM_PLACE, 100 | 100 << 16, 400 | 300 << 16)]);
    // Hidden windows and popups take no action; a desktop of no size
    // cannot snap.
    s.show(a, 5, false).unwrap();
    assert_eq!(s.act(a, Action::Activate).err(), Some(NtStatus::INVALID_HANDLE));
    let mut no_size = State::<()>::new(NONE);
    let b = no_size.create(5, 0, 0, 400, 300, &title("B"), 0).unwrap();
    no_size.show(b, 5, true).unwrap();
    assert_eq!(no_size.act(b, Action::Snap(SnapTo::Left)).err(), Some(NtStatus::NOT_SUPPORTED));
}

#[test]
fn a_popup_takes_the_keys_only_as_the_foreground_window() {
    let mut s = state();
    let p = s.create(1, 0, 0, 300, 200, &title("P"), STYLE_POPUP).unwrap();
    s.foreground(p, 1).unwrap();
    assert_eq!(s.active, None); // hidden
    s.show(p, 1, true).unwrap();
    s.key_to_active(b'H', 0x23, false, true, false);
    assert_eq!(messages(&mut s, 1), []);
    assert_eq!(s.recent_input().last().map(|n| (n.window, n.x)), Some((0, i64::from(b'H'))));
    assert_eq!(s.foreground(p, 2).err(), s.show(p, 2, true).err()); // not its owner
    s.foreground(p, 1).unwrap();
    s.key_to_active(b'H', 0x23, false, true, false);
    assert_eq!(messages(&mut s, 1), [(p, WM_KEYDOWN, u64::from(b'H'), 1 | 0x23 << 16)]);
    s.show(p, 1, false).unwrap();
    assert_eq!(s.active, None);
}

#[test]
fn input_waits_for_its_program_and_goes_with_it() {
    let mut s = state();
    let a = s.create(1, 0, 0, 300, 200, &title("A"), 0).unwrap();
    let b = s.create(2, 0, 0, 300, 200, &title("B"), 0).unwrap();
    s.show(a, 1, true).unwrap();
    s.show(b, 2, true).unwrap();
    // Keys go to the active window, lParam packed as Windows does.
    s.key_to_active(b'H', 0x23, false, true, false);
    s.key_to_active(b'H', 0x23, false, false, true);
    assert_eq!(
        messages(&mut s, 2),
        [
            (b, WM_KEYDOWN, u64::from(b'H'), 1 | 0x23 << 16),
            (b, WM_SYSKEYUP, u64::from(b'H'), 1 | 0x23 << 16 | 1 << 29 | 3 << 30),
        ]
    );
    // A move replaces the window's unread one.
    s.send(a, WM_MOUSEMOVE, 0, 1);
    s.send(a, WM_MOUSEMOVE, 0, 2);
    assert!(s.has_input(1));
    // Screen (21, 43) is client (20, 10) of A.
    assert_eq!(s.client_lparam(a, 21, 43), 10 << 16 | 20);
    // The capture: only its owner releases it.
    s.capture(b, 2).unwrap();
    s.capture(0, 1).unwrap();
    assert_eq!(s.captured, Some(b));
    assert_eq!(s.capture(a, 2).err(), Some(NtStatus::INVALID_HANDLE));
    // Process 2 ends: its window, capture and input go, A is active.
    s.send(b, WM_MOUSEMOVE, 0, 3);
    s.destroy_owned(2);
    assert_eq!(s.captured, None);
    assert_eq!(s.active, Some(a));
    assert!(!s.has_input(2));
    assert_eq!(messages(&mut s, 1), [(a, WM_MOUSEMOVE, 0, 2)]);
    assert_eq!(s.windows.len(), 1);
}

#[test]
fn damage_past_its_limit_becomes_the_whole_desktop() {
    let mut s = state();
    for k in 0..70 {
        s.add_damage(Rect { x: k * 10, y: 0, w: 5, h: 5 });
    }
    assert!(s.damage.contains(&Rect { x: 0, y: 0, w: 1280, h: 800 }));
    assert!(s.damage.len() <= 64);
}

#[test]
fn served_owners_hear_of_activation_and_the_pointer_leaving() {
    let mut s = state();
    let thread = crate::nt::platform::ThreadId::from_raw(7);
    // Owner 1 is served by a kernel thread (the Wayland server), owner 2
    // is a user32 program.
    s.listen(1, Listener::Server(thread)).unwrap();
    assert!(s.served(1) && !s.served(2));
    let a = s.create(1, 10, 20, 300, 200, &title("A"), 0).unwrap();
    let b = s.create(2, 50, 60, 300, 200, &title("B"), 0).unwrap();
    s.show(a, 1, true).unwrap();
    assert_eq!(messages(&mut s, 1), [(a, GALA_WM_ACTIVE, 1, 0)]);
    assert!(matches!(s.take_wakes().as_slice(), [Listener::Server(t)] if *t == thread));
    // Another window becomes active: A is told, B's program is not.
    s.show(b, 2, true).unwrap();
    assert_eq!(messages(&mut s, 1), [(a, GALA_WM_ACTIVE, 0, 0)]);
    assert!(messages(&mut s, 2).is_empty());
    // The pointer over A's client area, then over B's: A is told it left.
    s.pointer_over(Some(a));
    s.pointer_over(Some(a));
    s.pointer_over(Some(b));
    assert_eq!(messages(&mut s, 1), [(a, GALA_WM_POINTER_LEFT, 0, 0)]);
    s.pointer_over(None);
    assert!(messages(&mut s, 2).is_empty());
    // A destroyed while active: its owner hears nothing of a window that
    // is no more, and B is active again.
    s.activate(Some(a));
    messages(&mut s, 1);
    s.destroy(a, 1).unwrap();
    assert!(messages(&mut s, 1).is_empty());
    assert_eq!(s.active, Some(b));
    // No longer served.
    s.unlisten_server(1, thread);
    assert!(!s.served(1));
}

#[test]
fn input_left_untaken_for_five_seconds_is_not_responding() {
    let mut s = state();
    let a = s.create(1, 10, 20, 300, 200, &title("A"), 0).unwrap();
    s.show(a, 1, true).unwrap();
    // Nothing waiting: responding, however long.
    let t0 = crate::nt::platform::monotonic_ns();
    assert!(!s.not_responding(1, t0 + 60 * HUNG_NS));
    // A click waits: responding until 5 s have passed untaken.
    s.send(a, 0x201, 1, 0);
    let t1 = crate::nt::platform::monotonic_ns();
    assert!(!s.not_responding(1, t1));
    assert!(s.not_responding(1, t1 + HUNG_NS));
    // More input does not move the start.
    s.send(a, 0x202, 0, 0);
    assert!(s.not_responding(1, t1 + HUNG_NS));
    // Taken: responding again; another process is never concerned.
    assert_eq!(messages(&mut s, 1).len(), 2);
    assert!(!s.not_responding(1, t1 + 60 * HUNG_NS));
    assert!(!s.not_responding(2, t1 + 60 * HUNG_NS));
    // A program that takes part of its input waits from then on.
    s.send(a, 0x201, 1, 0);
    let mut one = [InputEvent::NONE; 1];
    s.send(a, 0x202, 0, 0);
    s.take_input(1, &mut one);
    let t2 = crate::nt::platform::monotonic_ns();
    assert!(!s.not_responding(1, t2 + HUNG_NS / 2));
    assert!(s.not_responding(1, t2 + HUNG_NS + 1));
    // Its windows gone, it is forgotten.
    s.destroy_owned(1);
    assert!(!s.not_responding(1, t2 + 60 * HUNG_NS));
}

#[test]
fn input_since_is_when_the_oldest_untaken_input_came() {
    let mut s = state();
    let a = s.create(1, 10, 20, 300, 200, &title("A"), 0).unwrap();
    assert_eq!(s.input_since(1), None);
    s.send(a, WM_KEYDOWN, 0x41, 0);
    let since = s.input_since(1).expect("input waits");
    s.send(a, WM_KEYUP, 0x41, 0);
    // More input does not move it: the oldest still waits.
    assert_eq!(s.input_since(1), Some(since));
    let none = InputEvent::NONE;
    let mut out = [none; 4];
    assert_eq!(s.take_input(1, &mut out), 2);
    // All taken: nothing waits.
    assert_eq!(s.input_since(1), None);
}

#[test]
fn kiosk_mode_maximizes_the_program_over_the_whole_screen_and_keeps_it_so() {
    let mut s = state();
    s.kiosk = Some(5);
    assert_eq!(s.work(), (1280, 800));
    let a = s.create(5, 100, 100, 400, 300, &title("Kiosk"), 0).unwrap();
    let other = s.create(6, 10, 10, 200, 100, &title("Other"), 0).unwrap();
    let popup = s.create(5, 0, 0, 50, 50, &[], STYLE_POPUP).unwrap();
    s.show(popup, 5, true).unwrap();
    s.show(a, 5, true).unwrap();
    s.show(other, 6, true).unwrap();
    // The program's framed window is told to maximize; its popup and
    // another program's window are not.
    assert_eq!(messages(&mut s, 5), [(a, WM_SYSCOMMAND, SC_MAXIMIZE, 0)]);
    assert!(messages(&mut s, 6).is_empty());
    // Its program places it over the whole screen (no taskbar): maximized.
    s.place(a, 5, 0, 0, 1280, 800).unwrap();
    assert!(s.window(a).unwrap().maximized);
    // Nothing is minimized; the program's window is not restored,
    // snapped, placed or dragged.
    for action in [
        Action::Minimize,
        Action::Restore,
        Action::Snap(SnapTo::Left),
        Action::Snap(SnapTo::Down),
        Action::Place { x: 0, y: 0, w: 300, h: 200 },
    ] {
        assert_eq!(s.act(a, action).err(), Some(NtStatus::ACCESS_DENIED), "{action:?}");
    }
    assert_eq!(s.act(other, Action::Minimize).err(), Some(NtStatus::ACCESS_DENIED));
    s.move_to(a, 50, 50);
    assert_eq!((s.window(a).unwrap().x, s.window(a).unwrap().y), (0, 0));
    // Activating and closing still work.
    s.act(a, Action::Activate).unwrap();
    s.act(a, Action::Close).unwrap();
    assert_eq!(messages(&mut s, 5), [(a, WM_SYSCOMMAND, SC_CLOSE, 0)]);
    // Between runs (pid 0) no window is held; out of kiosk mode the
    // taskbar's rows are back and the window may be restored.
    s.kiosk = Some(0);
    assert!(!s.kiosk_held(a));
    s.kiosk = None;
    assert_eq!(s.work(), (1280, 800 - i64::from(TASKBAR)));
    s.act(a, Action::Restore).unwrap();
    assert_eq!(messages(&mut s, 5), [(a, WM_SYSCOMMAND, SC_RESTORE, 0)]);
}

#[test]
fn a_window_shown_without_activation_leaves_the_keyboard_where_it_was() {
    // ShowWindow(SW_SHOWNOACTIVATE or SW_SHOWNA): GalaWindowShow 3. The
    // window is shown (and drawn on top) while the active window, which
    // the keyboard's keys go to, stays the other one; a click or a
    // plain show activates it as before.
    let mut s = state();
    let a = s.create(1, 10, 20, 300, 200, &title("A"), 0).unwrap();
    let b = s.create(2, 50, 60, 300, 200, &title("B"), 0).unwrap();
    s.show(a, 1, true).unwrap();
    assert_eq!(s.active, Some(a));
    let area = s.show_inactive(b, 2).unwrap();
    assert_eq!(area, Rect { x: 50, y: 60, w: 300, h: 200 });
    assert!(s.window(b).unwrap().visible);
    assert_eq!(s.active, Some(a));
    assert_eq!(s.windows.iter().map(|w| w.id).collect::<Vec<_>>(), [a, b]);
    // Only the owner shows it.
    assert_eq!(s.show_inactive(a, 2).err(), Some(NtStatus::INVALID_HANDLE));
    // With nothing active, nothing becomes active.
    let mut t = state();
    let c = t.create(3, 0, 0, 100, 100, &title("C"), 0).unwrap();
    t.show_inactive(c, 3).unwrap();
    assert_eq!(t.active, None);
}

#[test]
fn a_program_puts_its_window_above_and_below_the_others() {
    // SetWindowPos's HWND_TOP and HWND_BOTTOM: GalaWindowShow 5 and 6.
    // Popups stay above the rest, and the active window active.
    let mut s = state();
    let a = s.create(1, 0, 0, 100, 100, &title("A"), 0).unwrap();
    let b = s.create(1, 0, 0, 100, 100, &title("B"), 0).unwrap();
    let c = s.create(1, 0, 0, 100, 100, &[], STYLE_POPUP).unwrap();
    let d = s.create(1, 0, 0, 100, 100, &[], STYLE_POPUP).unwrap();
    for w in [a, b, c, d] {
        s.show(w, 1, true).unwrap();
    }
    let order = |s: &State<()>| s.windows.iter().map(|w| w.id).collect::<Vec<_>>();
    assert_eq!(order(&s), [a, b, c, d]);
    for (window, top, want) in [
        (a, true, [b, a, c, d]),
        (c, true, [b, a, d, c]),
        (a, false, [a, b, d, c]),
        (c, false, [a, b, c, d]),
        (c, false, [a, b, c, d]),
    ] {
        let area = s.restack(window, 1, top).unwrap();
        assert_eq!(area, Rect { x: 0, y: 0, w: 100, h: 100 });
        assert_eq!(order(&s), want);
        assert_eq!(s.active, Some(b));
    }
    assert_eq!(s.restack(a, 2, true).err(), Some(NtStatus::INVALID_HANDLE));
}
