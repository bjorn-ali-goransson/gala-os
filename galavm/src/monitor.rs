//! `--monitor`: commands on standard input, one a line, each answered by
//! one line on standard error (standard output is the kernel's serial
//! log): `ok ...` or `error: ...`. For tests (`cargo xtask galavm-test`)
//! and for looking at a machine without a window.
//!
//! - `screendump <file>`: the screen as a binary PPM, as QEMU's command of
//!   that name writes it. It is a viewer's picture, kept by updates like
//!   the window's, so a wrong picture is a wrong window.
//! - `changes`: what changed since the last `changes` or `screendump`:
//!   `ok pages <written> rects <n> <width>x<height>+<x>+<y>...`.
//! - `sendkey <key>[-<key>...]`, `mouse_move <dx> <dy> [<dz>]`,
//!   `mouse_button <mask>`: input, as QEMU's commands of those names. Each
//!   waits for the guest to listen and answers once it has read it all.
//! - `memsave <address> <size> <file>`: that much of the guest's memory at
//!   a virtual address, as QEMU's: a desktop that no screen shows
//!   (`presenter=test`) is read there.
//! - `share`: a new invitation (`p2p`), its link in the answer; `share
//!   <text>`: the reply or the code of whoever has it; `share?`: where the
//!   session is.
//! - `nmi`: an NMI to every processor, as QEMU's; the kernel answers with a
//!   state dump in its log.

use std::io::BufRead;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::input::{Input, key_named};
use crate::p2p::Sharing;
use crate::processors;
use crate::screen::{self, Screen, Viewer};

/// How long the guest may take to listen, or to read its input.
const GUEST: Duration = Duration::from_secs(8);

/// Reads commands until standard input ends, on a thread of its own.
pub fn start(
    console: Option<(Arc<Screen>, Arc<Input>)>,
    sharing: Option<Arc<Sharing>>,
) -> Result<(), String> {
    let run = move || {
        let mut viewer = console.as_ref().map(|c| c.0.viewer());
        for line in std::io::stdin().lock().lines() {
            let Ok(line) = line else { return };
            if let Some(rest) = line.trim().strip_prefix("share") {
                match share(rest, sharing.as_deref()) {
                    Ok(said) => eprintln!("ok {said}"),
                    Err(e) => eprintln!("error: {e}"),
                }
                continue;
            }
            let shown = console.as_ref().zip(viewer.as_mut());
            match command(line.trim(), shown.map(|((s, i), v)| (&**s, &**i, v))) {
                Ok(said) => eprintln!("ok {said}"),
                Err(e) => eprintln!("error: {e}"),
            }
        }
    };
    std::thread::Builder::new()
        .name("monitor".into())
        .spawn(run)
        .map(drop)
        .map_err(|e| format!("starting the monitor: {e}"))
}

fn share(rest: &str, sharing: Option<&Sharing>) -> Result<String, String> {
    let sharing = sharing.ok_or("the machine has no screen (--screen)")?;
    match rest {
        "" => sharing.invite(),
        "?" => Ok(format!("{:?}", sharing.stage())),
        text => sharing.hear(text).map(|()| "heard".into()),
    }
}

/// Waits for the guest; false: it did not in `GUEST`.
fn wait(done: impl Fn() -> bool) -> bool {
    let end = Instant::now() + GUEST;
    while !done() {
        if Instant::now() > end {
            return false;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    true
}

fn send(input: &Input, name: &str, argument: &str) -> Result<String, String> {
    let bad = || format!("{name} {argument}: unreadable");
    let listens = || if name == "sendkey" { input.listening().0 } else { input.listening().1 };
    if !wait(listens) {
        return Err("the guest does not listen to this device".into());
    }
    if name == "sendkey" {
        let keys: Vec<_> =
            argument.split('-').map(key_named).collect::<Option<_>>().ok_or_else(bad)?;
        keys.iter().for_each(|k| input.key(k.0, k.1, true));
        keys.iter().rev().for_each(|k| input.key(k.0, k.1, false));
    } else {
        let n: Vec<i32> =
            argument.split(' ').map(|n| n.parse().ok()).collect::<Option<_>>().ok_or_else(bad)?;
        match (name, n[..].len()) {
            ("mouse_move", 2 | 3) => input.mouse(n[0], n[1], n.get(2).copied().unwrap_or(0)),
            ("mouse_button", 1) => input.buttons(n[0] as u8 & 7),
            _ => return Err(bad()),
        }
    }
    if !wait(|| input.idle()) {
        return Err("the guest does not read its input".into());
    }
    Ok(format!("{name} {argument}"))
}

/// `memsave`'s `<address> <size> <file>`, the file with or without quotes.
fn save(argument: &str) -> Result<String, String> {
    let parse = || -> Option<(u64, usize, &str)> {
        let (address, rest) = argument.strip_prefix("0x")?.split_once(' ')?;
        let (size, file) = rest.split_once(' ')?;
        Some((u64::from_str_radix(address, 16).ok()?, size.parse().ok()?, file.trim_matches('"')))
    };
    let (address, size, file) = parse().ok_or(format!("memsave {argument}: unreadable"))?;
    let data = processors::guest_memory(address, size, GUEST)?;
    std::fs::write(file, data).map_err(|e| format!("{file}: {e}"))?;
    Ok(format!("memsave {file}"))
}

fn command(line: &str, shown: Option<(&Screen, &Input, &mut Viewer)>) -> Result<String, String> {
    let (name, argument) = line.split_once(' ').unwrap_or((line, ""));
    if name == "nmi" {
        processors::ask_nmi();
        return Ok("nmi".into());
    }
    if name == "memsave" {
        return save(argument);
    }
    if !matches!(name, "screendump" | "changes" | "sendkey" | "mouse_move" | "mouse_button") {
        return Err(format!("no command {name:?}"));
    }
    let (screen, input, viewer) = shown.ok_or("the machine has no screen (--screen)")?;
    if !matches!(name, "screendump" | "changes") {
        return send(input, name, argument);
    }
    let update = screen.update(viewer)?;
    if name == "screendump" {
        std::fs::write(argument, screen::ppm(screen.mode(), viewer))
            .map_err(|e| format!("{argument}: {e}"))?;
        return Ok(format!("screendump {argument}"));
    }
    let mut said = format!("pages {} rects {}", update.pages, update.rects.len());
    for r in &update.rects {
        said += &format!(" {}x{}+{}+{}", r.width, r.height, r.x, r.y);
    }
    Ok(said)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::screen::Mode;

    #[test]
    fn commands() {
        let mode = Mode { width: 320, height: 320 };
        let screen = Screen::new(mode, Box::new(vec![9u8; mode.bytes() as usize])).unwrap();
        let input = Input::new(mode);
        let mut v = screen.viewer();
        let first = command("changes", Some((&screen, &input, &mut v)));
        assert_eq!(first.as_deref(), Ok("pages 100 rects 1 320x320+0+0"));
        assert_eq!(
            command("changes", Some((&screen, &input, &mut v))).as_deref(),
            Ok("pages 0 rects 0")
        );
        assert!(command("changes", None).unwrap_err().contains("no screen"));
        assert!(command("dance", Some((&screen, &input, &mut v))).unwrap_err().contains("dance"));
        // A keyboard and mouse the guest turned on; nothing reads them, so
        // only what is refused is asked for.
        input.write(0xf4);
        input.command(0xd4);
        input.write(0xf4);
        for bad in ["sendkey nokey", "sendkey", "mouse_move 1", "mouse_button x"] {
            let e = command(bad, Some((&screen, &input, &mut v))).unwrap_err();
            assert!(e.contains("unreadable"), "{bad}: {e}");
        }
    }
}
