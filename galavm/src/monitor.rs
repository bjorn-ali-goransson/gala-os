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

use std::io::BufRead;
use std::sync::Arc;

use crate::screen::{self, Screen, Viewer};

/// Reads commands until standard input ends, on a thread of its own.
pub fn start(screen: Option<Arc<Screen>>) -> Result<(), String> {
    let run = move || {
        let mut viewer = screen.as_ref().map(|s| s.viewer());
        for line in std::io::stdin().lock().lines() {
            let Ok(line) = line else { return };
            let shown = screen.as_deref().zip(viewer.as_mut());
            match command(line.trim(), shown) {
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

fn command(line: &str, shown: Option<(&Screen, &mut Viewer)>) -> Result<String, String> {
    let (name, argument) = line.split_once(' ').unwrap_or((line, ""));
    if !matches!(name, "screendump" | "changes") {
        return Err(format!("no command {name:?}"));
    }
    let (screen, viewer) = shown.ok_or("the machine has no screen (--screen)")?;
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
        let mut v = screen.viewer();
        let first = command("changes", Some((&screen, &mut v)));
        assert_eq!(first.as_deref(), Ok("pages 100 rects 1 320x320+0+0"));
        assert_eq!(command("changes", Some((&screen, &mut v))).as_deref(), Ok("pages 0 rects 0"));
        assert!(command("changes", None).unwrap_err().contains("no screen"));
        assert!(command("dance", Some((&screen, &mut v))).unwrap_err().contains("dance"));
    }
}
