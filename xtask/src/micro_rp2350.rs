//! `cargo xtask micro-test --rp2350 [program...] [--no-run]`: gala micro for
//! the Raspberry Pi Pico 2 and Pico 2 W (micro/src/board/rp2350.rs).
//!
//! It builds the image, checks what the chip's boot ROM will ask of it,
//! writes it as a UF2 file (target/micro/gala-micro-rp2350.uf2: hold the
//! board's BOOTSEL button while plugging it in, and copy the file to the
//! drive that appears) and runs that file in rp2350sim, an emulator of the
//! chip. The run passes if every program in it says it is well and ends
//! with 0, the board stops by itself, and all of the console came over the
//! USB cable, which also gives a typed line back.
//!
//! The emulator is a Go program: `go` fetches the pinned commit (the
//! checksum database of Go's modules vouches for it) and builds it into
//! target/prebuilt, with the patches of xtask/rp2350sim (`EMULATOR_PATCH`).
//! RP2350SIM=<path> takes another one.
//!
//! What a pass does not show, because the emulator leaves it out: the boot
//! ROM's own code (the emulator starts an image whose boot block is
//! damaged, so `check_image` is all that stands for the ROM's judgement), the
//! flash chip and its bus, the crystal's and the PLLs' start (they are ready
//! at once) and the clocks made of them (clk_sys counts as 150 MHz whatever
//! is set), voltages, waits of one core for the other at the same bank of
//! RAM, and exact cycle counts. Of the radio: its processors do not run the
//! firmware they are given (it is stored, and must have its settings), and
//! the wire has no delay and no noise.

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::micro::{self, TARGET};
use crate::{Result, cargo, run_cmd, target_dir};

const EMULATOR: &str = "github.com/akhenakh/rp2350sim";
const EMULATOR_COMMIT: &str = "1587281e62e7fea244b7b2e253374d15c1f619c4";

/// What gala adds to it: HSTX's pace, and cores that wait apart.
/// The monitor's pace; the radio's model as the chip is; a Bluetooth
/// keyboard that types (`-cyw43439-ble-keys TEXT`); and what the flash and
/// core 0's loads and branches take.
const EMULATOR_PATCH: &str = concat!(
    include_str!("../rp2350sim/hstx-pace.patch"),
    include_str!("../rp2350sim/cyw43.patch"),
    include_str!("../rp2350sim/ble-keyboard.patch"),
    include_str!("../rp2350sim/flash.patch"),
);

const FLASH: u32 = 0x1000_0000;
const FLASH_SIZE: usize = 4 << 20;
const RAM: std::ops::RangeInclusive<u32> = 0x2000_0000..=0x2008_2000;

/// The last line of a good run (micro/src/board/rp2350.rs, `exit`), and
/// what it has in common with the one of a bad run.
const WELL: &str = "micro: board: stopped, all well";
const STOPPED: &str = "micro: board: stopped, ";

pub fn cli(args: &[String]) -> Result {
    let mut programs = Vec::new();
    let mut boot = true;
    for arg in args.iter().filter(|a| *a != "--rp2350") {
        if arg == "--no-run" {
            boot = false;
        } else if arg.starts_with('-') {
            return Err(format!(
                "micro-test: {arg}? usage: micro-test --rp2350 [program...] [--no-run]"
            ));
        } else {
            programs.push(arg.trim_end_matches(".exe").to_string());
        }
    }
    let programs = micro::programs(programs)?;
    let dir = target_dir().join("micro");
    fs::create_dir_all(&dir).map_err(|e| format!("making {dir:?}: {e}"))?;

    let file = dir.join("gala-micro-rp2350.uf2");
    let size = make(&programs, None, "rp2350", &file)?;
    println!(
        "micro-test: {}: {} programs, {size} of {FLASH_SIZE} bytes of flash",
        file.display(),
        programs.len()
    );
    if !boot {
        return Ok(());
    }

    let emulator = emulator()?;
    type_a_line(&emulator, &dir)?;
    radio(&emulator, &dir)?;
    for program in programs.iter().filter(|p| ["edit", "busybox"].contains(&p.as_str())) {
        by_keyboard(&emulator, &dir, program)?;
    }
    let run = run(&emulator, &file, STOPPED, 600, &[])?;
    if let Err(why) = verdict(&run, &programs) {
        let symbols = micro::Sizes::read(&file.with_extension("elf"))?.symbols;
        for line in micro::symbolize(&run.log, &symbols) {
            eprintln!("{line}");
        }
        return Err(format!("{why}; the boot's log: {}{}", run.path.display(), run.report));
    }
    report(&run.log, &programs);
    println!("micro-test: ok: {} programs passed on the RP2350's emulator", programs.len());
    Ok(())
}

/// What a demonstration's image holds.
struct Show {
    /// Its name behind `--only=`, and its file's.
    name: &'static str,
    programs: &'static [&'static str],
    /// With windows, and all that takes (micro/Cargo.toml, `graphics`).
    graphics: bool,
}

const ALL: Show =
    Show { name: "all", programs: &["edit", "busybox", micro::MINES], graphics: true };
const TEXT: Show = Show { name: "text", programs: &["edit", "busybox"], graphics: false };
const MINES: Show = Show { name: "mines", programs: &[micro::MINES], graphics: true };

/// `cargo xtask micro-demo [--only=text|mines] [--no-run]`: the image that
/// shows gala micro to people. Edit, vi and Mines, or with `--only` Edit and
/// vi (an image without graphics) or Mines, run by themselves, round after
/// round, on a monitor at GP12 to GP19 and on the terminal that has the
/// board's USB port open; the kernel's own lines go to UART0. With
/// --no-screen the monitor is left out.
///
/// In the emulator it must get through a round: every program ended
/// well, what it saved was on the next one's screen, and the USB port had
/// the screen alone, while the log had all of the kernel's lines. The
/// monitor's picture as the emulator decodes it is
/// target/micro/gala-micro-demo.png, for a look; that no line was late is
/// checked, and what HSTX's pins send is micro/tests/dvi.rs's.
pub fn demo(args: &[String]) -> Result {
    let (mut boot, mut screen, mut show) = (true, true, &ALL);
    for arg in args {
        match arg.as_str() {
            "--no-run" => boot = false,
            "--no-screen" => screen = false,
            "--only=text" => show = &TEXT,
            "--only=mines" => show = &MINES,
            _ => {
                return Err(format!(
                    "micro-demo: {arg}? usage: micro-demo [--only=text|--only=mines] [--no-screen] [--no-run]"
                ));
            }
        }
    }
    if !screen {
        show = &TEXT; // windows are on the monitor alone
    }
    let programs = micro::programs(show.programs.iter().map(|p| p.to_string()).collect())?;
    if show.programs.contains(&"edit") {
        micro::check_edit()?;
    }
    let dir = target_dir().join("micro");
    fs::create_dir_all(&dir).map_err(|e| format!("making {dir:?}: {e}"))?;
    let file = dir.join(match show.name {
        "all" => "gala-micro-demo.uf2".to_string(),
        name => format!("gala-micro-demo-{name}.uf2"),
    });
    let features = match (screen, show.graphics) {
        (true, true) => "graphics,bluetooth",
        (true, false) => "dvi,bluetooth",
        _ => "demo,bluetooth",
    };
    let size = make(&programs, None, features, &file)?;
    println!("micro-demo: {}: {size} of {FLASH_SIZE} bytes of flash", file.display());
    if screen {
        check_screen_code(&micro::Sizes::read(&file.with_extension("elf"))?.symbols)?;
    }
    if !boot {
        return Ok(());
    }
    let picture = file.with_extension("png");
    let _ = fs::remove_file(&picture);
    let name = picture.to_str().ok_or("the target directory's name is not UTF-8")?;
    let picture_to: &[&str] = if screen { &["-dvi-png", name] } else { &[] };
    // A keyboard pairs while the round goes on, and types nothing: a key
    // would end the script.
    let quiet = ["-cyw43439-ble-keys", "{wait 3000s}x"];
    let more = [WITH_RADIO, &quiet, picture_to].concat();
    let run = run(&emulator()?, &file, DEMO_END, 300, &more)?;
    let verdict = demo_verdict(&run, show)
        .and_then(|()| if screen { screen_verdict(&run.log, &picture) } else { Ok(()) });
    if let Err(why) = verdict {
        return Err(format!("{why}; the boot's log: {}{}", run.path.display(), run.report));
    }
    if show.graphics {
        // The last frame of a round is text: a boot that ends while Mines
        // shows its last move.
        let picture = file.with_extension("mines.png");
        let _ = fs::remove_file(&picture);
        let name = picture.to_str().ok_or("the target directory's name is not UTF-8")?;
        let more = [WITH_RADIO, &quiet, &["-dvi-png", name]].concat();
        let run = self::run(&emulator()?, &file, "micro: mines.exe: picture ", 300, &more)?;
        let png = fs::metadata(&picture).map(|m| m.len()).unwrap_or(0);
        if !run.ended || png == 0 {
            return Err(format!("no picture of Mines; the boot's log: {}", run.path.display()));
        }
        mines_colours(&picture)?;
        println!("micro-demo: {}: {png} bytes, Mines on the monitor", picture.display());
    }
    micro::print_steps(&run.log);
    // What is before it in a line is the screen's.
    let says = [
        ": exit ",
        ": picture ",
        ": translated: ",
        ": stack: ",
        "micro: screen: ",
        "micro: radio: ",
        "micro: ble: ",
    ];
    for line in run.log.lines().filter(|l| says.iter().any(|s| l.contains(s))) {
        println!("  {}", line.rsplit("micro: ").next().unwrap_or(line));
    }
    println!("micro-demo: ok: a round of the demonstration passed on the RP2350's emulator");
    Ok(())
}

/// The board's line after a whole round. (The first one may stay short: the
/// emulator's host opens the port just after the start, and it begins
/// again.)
const DEMO_END: &str = "micro: demo: the round is over";

/// What a person must see in a round, one after the other.
const DEMO_SHOWS: &[&str] = &[
    "the Saudi operating system", // the fort
    "Next: Microsoft Edit",
    "This file was in flash.",
    "program.",
    "Save",
    "Next: vi",
    "Typed in Edit, a Windows program.",
    "And this in vi, a Linux program.",
];

fn demo_verdict(run: &Run, show: &Show) -> Result {
    if !run.ended {
        return Err("the demonstration did not get through a round".into());
    }
    // A line of the log is whole in the console the emulator gives, and all
    // else is the screen.
    let (mut screen, mut log) = (String::new(), Vec::new());
    let mut rest = run.log.as_str();
    while let Some(at) = rest.find("micro: ") {
        screen.push_str(&rest[..at]);
        let line = rest[at..].split_inclusive('\n').next().unwrap_or("");
        log.push(line.trim_end());
        rest = &rest[at + line.len()..];
    }
    screen.push_str(rest);
    let [all, usb] = run.bytes;
    let logged: usize = log.iter().map(|l| l.len() + 2).sum();
    // The host may not have taken the last packet yet when the run ends.
    if all < usb + logged || all - usb - logged > 64 {
        return Err(format!(
            "{all} bytes of the console are not the screen's {usb} on USB and the log's {logged}"
        ));
    }
    // Programs step over spaces that are there already.
    let close = |text: &str| text.replace(' ', "");
    let screen = close(&screen);
    let mut left = screen.as_str();
    let text = show.programs.contains(&"edit");
    let shows = if text { DEMO_SHOWS } else { &[] };
    for text in shows.iter().chain(show.graphics.then_some(&"Next: Mines")) {
        left = left.split_once(&close(text)).ok_or(format!("the screen did not show `{text}`"))?.1;
    }
    for says in ["micro: radio: started", "micro: ble: ready"] {
        if !log.iter().any(|l| l.starts_with(says)) {
            return Err(format!("no Bluetooth keyboard: the log does not say `{says}`"));
        }
    }
    let names = [("edit.exe", text), ("vi", text), ("mines.exe", show.graphics)];
    for name in names.into_iter().filter(|n| n.1).map(|n| n.0) {
        let ends = log.iter().filter(|l| l.starts_with(&format!("micro: {name}: exit "))).count();
        let well = format!("micro: {name}: exit 0x0; ");
        if ends != 1 || !log.iter().any(|l| l.starts_with(&well) && l.contains(" 0 gaps")) {
            return Err(format!("{name} did not end well, once, without gaps"));
        }
    }
    micro::stack_room(&run.log)
}

/// The picture went on without a gap, and the emulator could decode it.
fn screen_verdict(log: &str, picture: &Path) -> Result {
    let line = log.lines().find_map(|l| l.strip_prefix("micro: screen: "));
    let line = line.ok_or("the board does not say how the monitor's picture went")?;
    if line.starts_with("0 frames") || !line.ends_with(" 0 lines late, begun again 0 times") {
        return Err(format!("the monitor's picture: {line}"));
    }
    let png = fs::read(picture).map_err(|e| format!("the monitor's picture, {picture:?}: {e}"))?;
    println!("micro-demo: {}: {} bytes, the monitor's last frame", picture.display(), png.len());
    Ok(())
}

/// Mines has its own colours: the blue of a 1, the green of a 2, and the red
/// of a 3 and a flag, not the nearest of what others left of the 16.
fn mines_colours(picture: &Path) -> Result {
    // The monitor gets four bits of each.
    let pixels = read_png(picture)?;
    for (what, colour) in [("blue", [0, 0, 15]), ("green", [0, 7, 0]), ("red", [15, 0, 0])] {
        // (The icon has a few of each.)
        let n = pixels.iter().filter(|p| p.map(|v| v >> 4) == colour).count();
        if n < 50 {
            return Err(format!("{picture:?}: {n} pixels of Mines' {what}, {colour:?}"));
        }
    }
    Ok(())
}

/// The pixels of a PNG file as the emulator writes them: 8 bits each of
/// red, green and blue, not interlaced.
fn read_png(path: &Path) -> Result<Vec<[u8; 3]>> {
    let bad = || format!("{path:?} is no PNG file of 24 bits a pixel");
    let png = fs::read(path).map_err(|e| format!("reading {path:?}: {e}"))?;
    let (mut width, mut packed) = (0, Vec::new());
    let mut rest = png.strip_prefix(b"\x89PNG\r\n\x1a\n").ok_or_else(bad)?;
    while let Some((head, more)) = rest.split_first_chunk::<8>() {
        let [a, b, c, d, kind @ ..] = *head;
        let (part, more) =
            more.split_at_checked(u32::from_be_bytes([a, b, c, d]) as usize).ok_or_else(bad)?;
        match &kind {
            b"IHDR" if part.get(8..) == Some(&[8, 2, 0, 0, 0]) => {
                width = u32::from_be_bytes([part[0], part[1], part[2], part[3]]) as usize;
            }
            b"IDAT" => packed.extend_from_slice(part),
            _ => {}
        }
        rest = more.get(4..).ok_or_else(bad)?;
    }
    if width == 0 {
        return Err(bad());
    }
    let mut lines = Vec::new();
    flate2::read::ZlibDecoder::new(&packed[..])
        .read_to_end(&mut lines)
        .map_err(|e| format!("{path:?}: {e}"))?;
    // Each line begins with how its bytes differ from those on the left, a
    // pixel before, and above.
    let (mut above, mut pixels) = (vec![0; 3 * width], Vec::new());
    for line in lines.chunks_exact(1 + 3 * width) {
        let mut now = line[1..].to_vec();
        for i in 0..now.len() {
            let (left, corner) = if i < 3 { (0, 0) } else { (now[i - 3], above[i - 3]) };
            let [a, b, c] = [left, above[i], corner].map(i32::from);
            let by = match line[0] {
                0 => 0,
                1 => a,
                2 => b,
                3 => (a + b) / 2,
                4 => [a, b, c].into_iter().min_by_key(|n| (a + b - c - n).abs()).unwrap_or(0),
                _ => return Err(bad()),
            };
            now[i] = now[i].wrapping_add(by as u8);
        }
        pixels.extend_from_slice(now.as_chunks().0);
        above = now;
    }
    Ok(pixels)
}

/// The console takes input: a line typed at it comes back.
fn type_a_line(emulator: &Path, dir: &Path) -> Result {
    let programs = ["hello".to_string()];
    let file = dir.join("gala-micro-rp2350-echo.uf2");
    make(&programs, Some("echo"), "rp2350", &file)?;
    let input = ["-input", "typed on the USB cable\r", "-input-at", "300ms"];
    let run = run(emulator, &file, STOPPED, 600, &input)?;
    verdict(&run, &programs)
        .and_then(|()| match run.log.contains("it was \"typed on the USB cable\"") {
            true => Ok(()),
            false => Err("a line typed at the USB console did not come back".into()),
        })
        .map_err(|why| format!("{why}; the boot's log: {}{}", run.path.display(), run.report))
}

/// The emulator's Pico 2 W: with the radio, and no network behind it.
const WITH_RADIO: &[&str] = &["-cyw43439", "-cyw43439-pins", "pico2w", "-cyw43439-no-net"];

/// The radio starts, resets, tells its address and hears the emulator's
/// peer. A board without one says so and goes on without.
fn radio(emulator: &Path, dir: &Path) -> Result {
    let programs = ["hello".to_string()];
    let file = dir.join("gala-micro-rp2350-radio.uf2");
    make(&programs, Some("bluetooth"), "rp2350,bluetooth", &file)?;
    let shows = |more: &[&str], says: &[&str]| -> Result {
        let run = run(emulator, &file, STOPPED, 600, more)?;
        verdict(&run, &programs)
            .and_then(|()| {
                let mut lines = run.log.lines();
                match says.iter().find(|s| !lines.any(|l| l.contains(**s))) {
                    Some(missing) => Err(format!("the board's radio: no line says `{missing}`")),
                    None => Ok(()),
                }
            })
            .map_err(|why| {
                format!("{why}; the boot's log: {}{}", run.path.display(), run.report)
            })?;
        for line in run.log.lines().filter(|l| l.starts_with("micro: radio: ")) {
            println!("  {}", line.trim_start_matches("micro: "));
        }
        Ok(())
    };
    shows(&[], &["micro: radio: none: its test register: 0x0, not 0xfeedbead"])?;
    let packets = file.with_extension("pcapng");
    let packets = packets.to_str().ok_or("the target directory's name is not UTF-8")?;
    let more = [WITH_RADIO, &["-cyw43439-ble-log", packets]].concat();
    shows(
        &more,
        &[
            "micro: radio: started",
            "micro: radio: reset; its address is c0:de:12:34:56:22",
            "micro: radio: AES: 200 of 200 answers right",
            "micro: radio: heard c0:de:12:34:56:78",
            " 0 dropped, 0 torn, 0 late",
        ],
    )
}

/// A line typed on a Bluetooth keyboard, which pairs first, goes through
/// Edit or vi into the file: the program's next run, or `cat`, shows it.
/// Nothing else types into the first run.
fn by_keyboard(emulator: &Path, dir: &Path, program: &str) -> Result {
    const LINE: &str = "Typed on a Bluetooth keyboard.";
    let programs = [program.to_string()];
    let file = dir.join(format!("gala-micro-rp2350-keyboard-{program}.uf2"));
    make(&programs, Some("keyboard"), "rp2350,bluetooth", &file)?;
    let (keys, end) = match program {
        "edit" => (format!("{LINE}{{enter}}{{ctrl+s}}{{ctrl+q}}"), "micro: edit.exe: exit 0x0;"),
        _ => (format!("o{LINE}{{esc}}:wq{{enter}}"), "micro: vi: exit 0x0;"),
    };
    let packets = file.with_extension("pcapng");
    let packets = packets.to_str().ok_or("the target directory's name is not UTF-8")?;
    let more = [WITH_RADIO, &["-cyw43439-ble-log", packets, "-cyw43439-ble-keys", &keys]].concat();
    let run = run(emulator, &file, STOPPED, 600, &more)?;
    let close = |text: &str| text.replace(' ', "");
    let checked = || -> Result {
        let mut rest = run.log.as_str();
        for text in ["micro: ble: paired: Secure Connections, no passkey", "micro: ble: ready", end]
        {
            rest = rest.split_once(text).ok_or(format!("the board does not say `{text}`"))?.1;
        }
        let after = run.log.split_once(end).map_or("", |r| r.1);
        if !close(after).contains(&close(LINE)) {
            return Err("the line that was typed is not in the file".into());
        }
        ended_well(&run)
    };
    checked().map_err(|why| {
        format!(
            "a Bluetooth keyboard at {program}: {why}; the boot's log: {}{}",
            run.path.display(),
            run.report
        )
    })?;
    println!("  {program}: a Bluetooth keyboard typed a line into its file");
    for line in run.log.lines().filter_map(|l| l.strip_prefix("micro: ")) {
        if ["ble: ", "radio: ", "gap: ble"].iter().any(|s| line.starts_with(s)) {
            println!("  {line}");
        }
    }
    Ok(())
}

/// Builds the image and writes it as a UF2 file: its size.
fn make(programs: &[String], fault: Option<&str>, features: &str, file: &Path) -> Result<usize> {
    let elf = build(programs, fault, features)?;
    let parts = segments(&elf)?;
    let image = flash_image(&parts)?;
    check_image(&image)?;
    fs::write(file, uf2(&image)).map_err(|e| format!("writing {file:?}: {e}"))?;
    // Beside it for a debugger, and for the addresses in a fault's report.
    let elf_file = file.with_extension("elf");
    fs::write(&elf_file, &elf).map_err(|e| format!("writing {elf_file:?}: {e}"))?;
    check_hot_code(&micro::Sizes::read(&elf_file)?.symbols)?;
    Ok(image.len())
}

/// What an image with the radio holds (micro/build.rs), of
/// target/prebuilt, and the notice that goes with it.
const RADIO_FIRMWARE: [&str; 4] = [
    "cyw43-firmware/43439A0.bin",
    "cyw43-btfw/43439A0_btfw.bin",
    "cyw43-nvram/nvram_rp2040.txt",
    "cyw43-licence/LICENSE-permissive-binary-license-1.0.txt",
];

fn build(programs: &[String], fault: Option<&str>, features: &str) -> Result<Vec<u8>> {
    let mut cargo = cargo();
    if features.contains("bluetooth") {
        for file in RADIO_FIRMWARE {
            crate::fetch_prebuilt(&format!("target/prebuilt/{file}"))?;
        }
    }
    cargo
        .args(["build", "--quiet", "--package=gala_micro", "--bin=gala-micro", "--profile=micro"])
        .args(["--features", features, "--target", TARGET, "--target-dir"])
        .arg(target_dir())
        .env("GALA_MICRO_PROGRAMS", programs.join(","))
        .env_remove("GALA_MICRO_FAULT");
    if let Some(fault) = fault {
        cargo.env("GALA_MICRO_FAULT", fault);
    }
    if !cargo.status().map_err(|e| format!("cargo: {e}"))?.success() {
        return Err("gala micro did not build for the RP2350 (above)".into());
    }
    let elf = target_dir().join(TARGET).join("micro/gala-micro");
    fs::read(&elf).map_err(|e| format!("reading {elf:?}: {e}"))
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at.checked_add(2)?)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

/// A part of a 32-bit ELF file that has bytes: where it is loaded, and the
/// bytes.
struct Segment<'a> {
    load: u32,
    bytes: &'a [u8],
}

fn segments(elf: &[u8]) -> Result<Vec<Segment<'_>>> {
    const BAD: &str = "gala micro's ELF file is damaged";
    if elf.get(..5) != Some(b"\x7fELF\x01") {
        return Err("gala micro's build is not a 32-bit ELF file".into());
    }
    let table = u32_at(elf, 28).ok_or(BAD)? as usize;
    let (size, count) = (u16_at(elf, 42).ok_or(BAD)?, u16_at(elf, 44).ok_or(BAD)?);
    let mut segments = Vec::new();
    for i in 0..usize::from(count) {
        let header = elf.get(table + i * usize::from(size)..).ok_or(BAD)?;
        let field = |at| u32_at(header, at).ok_or(BAD);
        let (kind, offset, length) = (field(0)?, field(4)? as usize, field(16)? as usize);
        if kind != 1 || length == 0 {
            continue; // not PT_LOAD, or memory that starts as zeros
        }
        let bytes = elf.get(offset..).and_then(|b| b.get(..length)).ok_or(BAD)?;
        segments.push(Segment { load: field(12)?, bytes });
    }
    Ok(segments)
}

/// The flash's contents from its start: each segment at its load address,
/// with 0xff (erased flash) between them.
fn flash_image(segments: &[Segment<'_>]) -> Result<Vec<u8>> {
    let mut image = Vec::new();
    for Segment { load, bytes, .. } in segments {
        let end = load
            .checked_sub(FLASH)
            .map(|at| at as usize + bytes.len())
            .filter(|&end| end <= FLASH_SIZE)
            .ok_or_else(|| format!("{} bytes at {load:#x} lie outside the flash", bytes.len()))?;
        if image.len() < end {
            image.resize(end, 0xff);
        }
        image[end - bytes.len()..end].copy_from_slice(bytes);
    }
    Ok(image)
}

/// Those that take most of the time (`check_hot_code`).
const HOT: [&str; 12] = [
    "gala_micro::jit::run",
    "::Processor>::enter",
    "x64emu::fast::decode_at",
    "x64emu::decode::decode_in",
    "x64thumb::decode",
    "x64thumb::translate::translate",
    "x64thumb::translate::T>::access",
    "x64thumb::translate::T>::shelter",
    "x64thumb::context::Context>::settle",
    "x64thumb::Jit>::find",
    "x64thumb::t32::Asm>::half",
    "gala_micro::mem::Space>::check",
];

/// What decodes, translates and leaves a program's code runs from RAM:
/// micro/rp2350/hot.ld picks its functions by name, and a name that no
/// longer matches costs only speed, which nothing else would notice.
fn check_hot_code(symbols: &[(u64, u64, String)]) -> Result {
    for name in HOT {
        // (Generic functions have their types after the name.)
        let at = symbols.iter().find(|s| {
            s.2.split_once(name).is_some_and(|(_, rest)| rest.is_empty() || rest.starts_with("::<"))
        });
        if !at.is_some_and(|s| RAM.contains(&(s.0 as u32))) {
            return Err(format!("{name} does not run from RAM (micro/rp2350/hot.ld): {at:x?}"));
        }
    }
    Ok(())
}

/// So does what draws the monitor's lines, which cannot wait for the flash:
/// micro/rp2350/hot.ld names it.
fn check_screen_code(symbols: &[(u64, u64, String)]) -> Result {
    let picture = "gala_micro::dvi::draw_picture"; // with graphics
    for name in ["gala_micro::dvi::draw", "::screen::scan", picture] {
        // (Not the linker's way to it from flash, which has a longer name.)
        let at = symbols.iter().find(|s| s.2.ends_with(name) && s.1 > 100).map(|s| s.0);
        if name == picture && at.is_none() {
            continue;
        }
        if !at.is_some_and(|at| RAM.contains(&(at as u32))) {
            return Err(format!("{name} does not run from RAM (micro/rp2350/hot.ld): {at:x?}"));
        }
    }
    Ok(())
}

/// What the RP2350's boot ROM asks of an image before it starts it: a block
/// loop in the first 4 KB with an IMAGE_DEF for a secure Arm program, and,
/// as the block names no others, the vector table at the image's start.
/// Field by field as in "Metadata Block Details" of the datasheet and the
/// ROM's published source (varm_blocks.c, varm_launch_image.c).
fn check_image(image: &[u8]) -> Result {
    const START: u32 = 0xffff_ded3;
    const END: u32 = 0xab12_3579;
    let word = |at: usize| u32_at(image, at).ok_or("the image ends within its boot block");
    let block = (0..image.len().min(4096))
        .step_by(4)
        .find(|&at| u32_at(image, at) == Some(START))
        .ok_or("no boot block in the first 4 KB of the flash")?;

    // Its first item: IMAGE_TYPE, one word long.
    let item = word(block + 4)?;
    if item & 0xffff != 0x0142 {
        return Err(format!("the boot block's first item, {item:#010x}, is not an IMAGE_TYPE"));
    }
    let flags = item >> 16;
    for (what, shift, mask, want) in [
        ("image type (executable)", 0, 0xf, 1),
        ("security (secure)", 4, 3, 2),
        ("reserved field", 6, 3, 0),
        ("processor (Arm)", 8, 7, 0),
        // It would make an entry point item mandatory.
        ("extra security (no)", 11, 1, 0),
        ("chip (RP2350)", 12, 7, 1),
        ("try before you buy (no)", 15, 1, 0),
    ] {
        let is = flags >> shift & mask;
        if is != want {
            return Err(format!("the boot block's {what} is {is}, not {want}"));
        }
    }
    // Its last item: type 0xff, the words of the items before it, a zero.
    let last = word(block + 8)?;
    if last != 1 << 8 | 0xff {
        return Err(format!("the boot block's LAST item is {last:#010x}"));
    }
    // The loop: one block, which is its own next one.
    if word(block + 12)? != 0 {
        return Err("the boot block's loop does not close on itself".into());
    }
    if word(block + 16)? != END {
        return Err("the boot block has no end marker".into());
    }

    let (stack, reset) = (word(0)?, word(4)?);
    if !RAM.contains(&stack) || stack % 8 != 0 {
        return Err(format!("the first stack pointer, {stack:#x}, is not in the SRAM"));
    }
    let code = FLASH..FLASH + image.len() as u32;
    if reset & 1 != 1 || !code.contains(&reset) {
        return Err(format!("the reset vector, {reset:#x}, is not Thumb code in the flash"));
    }
    Ok(())
}

/// The image as a UF2 file for the board's BOOTSEL drive ("UF2 Format
/// Details" in the datasheet; the ROM's usb_virtual_disk.c): 512-byte
/// blocks of 256 bytes each, for the family of secure Arm images.
fn uf2(image: &[u8]) -> Vec<u8> {
    const PAGE: usize = 256;
    const FAMILY_ID_PRESENT: u32 = 0x2000;
    const RP2350_ARM_S: u32 = 0xe48b_ff59;
    let pages = image.chunks(PAGE);
    let count = pages.len() as u32;
    let mut file = Vec::with_capacity(image.len() * 2 + 512);
    for (n, page) in pages.enumerate() {
        for field in [
            0x0a32_4655, // the two magic numbers of the start
            0x9e5d_5157,
            FAMILY_ID_PRESENT,
            FLASH + (n * PAGE) as u32,
            PAGE as u32,
            n as u32,
            count,
            RP2350_ARM_S,
        ] {
            file.extend_from_slice(&field.to_le_bytes());
        }
        let mut data = [0u8; 476];
        data[..PAGE].fill(0xff);
        data[..page.len()].copy_from_slice(page);
        file.extend_from_slice(&data);
        file.extend_from_slice(&0x0ab1_6f30_u32.to_le_bytes());
    }
    file
}

fn emulator() -> Result<PathBuf> {
    if let Some(path) = std::env::var_os("RP2350SIM") {
        return Ok(path.into());
    }
    let dir = target_dir().join("prebuilt").join(format!("rp2350sim-{EMULATOR_COMMIT}"));
    let (program, built_with) = (dir.join("rp2350sim"), dir.join("built.patch"));
    if program.is_file() && fs::read(&built_with).is_ok_and(|p| p == EMULATOR_PATCH.as_bytes()) {
        return Ok(program);
    }
    eprintln!("xtask: building the RP2350 emulator ({EMULATOR} at {EMULATOR_COMMIT}, patched)");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let dir = fs::canonicalize(&dir).map_err(|e| e.to_string())?;
    let go = || {
        let mut go = Command::new("go");
        go.env("GOFLAGS", "").env("GOWORK", "off").current_dir(&dir);
        go
    };
    let download = go()
        .args(["mod", "download", "-json", &format!("{EMULATOR}@{EMULATOR_COMMIT}")])
        .stderr(Stdio::inherit())
        .output()
        .map_err(|e| format!("go (it builds the RP2350 emulator): {e}"))?;
    let answer = String::from_utf8_lossy(&download.stdout);
    let module = answer
        .lines()
        .find_map(|l| l.trim().strip_prefix("\"Dir\": \"")?.strip_suffix("\","))
        .ok_or_else(|| format!("the RP2350 emulator's source did not come: {answer}"))?;
    let source = dir.join("src");
    run_cmd(Command::new("cp").args(["-r", "--no-preserve=mode", module]).arg(&source))?;
    let patch = dir.join("new.patch");
    fs::write(&patch, EMULATOR_PATCH).map_err(|e| e.to_string())?;
    run_cmd(Command::new("patch").args(["-p1", "-s", "-d"]).arg(&source).arg("-i").arg(&patch))?;
    let mut build = go();
    build.args(["build", "-p", "2", "-o"]).arg(dir.join("rp2350sim")).arg("./cmd/rp2350sim");
    run_cmd(build.current_dir(&source))?;
    fs::remove_dir_all(&source).map_err(|e| e.to_string())?;
    // Last: what is there now is whole.
    fs::rename(&patch, &built_with).map_err(|e| e.to_string())?;
    Ok(program)
}

struct Run {
    path: PathBuf,
    /// The console, without the status bar.
    log: String,
    ended: bool,
    /// The bytes of the console, and those that came over the USB cable.
    bytes: [usize; 2],
    /// The emulator's own words, if it did not end as asked.
    report: String,
}

/// Runs the UF2 file to the text that ends it, or that many seconds of the
/// board's time. The console stays beside it
/// (.log), and the emulator's own report with every USB packet (.emulator).
fn run(emulator: &Path, file: &Path, end: &str, seconds: u32, more: &[&str]) -> Result<Run> {
    let path = file.with_extension("log");
    let report = file.with_extension("emulator");
    let create = |path: &Path| fs::File::create(path).map_err(|e| format!("writing {path:?}: {e}"));
    let mut child = Command::new(emulator)
        .arg("-fw")
        .arg(file)
        .args(["-expect", end, "-stop-on-expect"])
        // Of the board's time and of the host's: far more than it takes.
        .args(["-seconds", &seconds.to_string(), "-wall-timeout", "3600s"])
        .args(more)
        .env("RP2350SIM_USB_LOG", "1")
        .stdout(Stdio::piped())
        .stderr(create(&report)?)
        .spawn()
        .map_err(|e| format!("{emulator:?}: {e}"))?;
    let mut text = Vec::new();
    let mut log = create(&path)?;
    let mut console = child.stdout.take().ok_or("the emulator has no console")?;
    let mut buffer = [0; 4096];
    loop {
        let n = console.read(&mut buffer).map_err(|e| format!("the emulator's console: {e}"))?;
        if n == 0 {
            break;
        }
        log.write_all(&buffer[..n]).map_err(|e| format!("writing {path:?}: {e}"))?;
        text.extend_from_slice(&buffer[..n]);
    }
    let status = child.wait().map_err(|e| format!("the emulator: {e}"))?;
    let ended = status.success();
    let words = fs::read_to_string(&report).map_err(|e| format!("reading {report:?}: {e}"))?;
    let bytes = [text.len(), usb_bytes(&words)];
    let report = if ended {
        String::new()
    } else {
        let words: Vec<_> = words.lines().filter(|l| !l.contains(PACKET_TAKEN)).collect();
        format!("\nthe emulator ended with {status}:\n{}", words.join("\n"))
    };
    Ok(Run { path, log: micro::plain(&String::from_utf8_lossy(&text)), ended, bytes, report })
}

/// The emulated host's word on a packet it took from the board.
const PACKET_TAKEN: &str = r#""msg":"usb in packet""#;

/// The bytes of the packets from the console's endpoint, 2.
fn usb_bytes(report: &str) -> usize {
    report
        .lines()
        .filter(|l| l.contains(PACKET_TAKEN))
        .filter_map(|l| {
            l.split_once(r#""ep":2,"bytes":"#)?.1.trim_end_matches('}').parse::<usize>().ok()
        })
        .sum()
}

fn verdict(run: &Run, programs: &[String]) -> Result {
    micro::check(&run.log, Some(if run.ended { 0 } else { 1 }), programs)?;
    ended_well(run)
}

/// Every program ended with 0, and all of the console came over USB.
fn ended_well(run: &Run) -> Result {
    if !run.log.lines().any(|l| l == WELL) {
        return Err(format!("the board's last line is not `{WELL}`"));
    }
    // UART0 has the console until the host has opened the port, which the
    // emulator's does within a millisecond.
    let [all, usb] = run.bytes;
    if usb != all {
        return Err(format!("only {usb} of the console's {all} bytes came over the USB cable"));
    }
    Ok(())
}

fn report(log: &str, programs: &[String]) {
    println!(
        "{:<16}{:>13}{:>9}{:>10}{:>7}{:>14}",
        "program", "instructions", "calls", "ms", "pages", "a second"
    );
    for (name, end) in micro::ends(log, programs) {
        let [instructions, calls, ms, pages] = end.numbers;
        let speed = (instructions * 1000).checked_div(ms).unwrap_or(0);
        println!("{name:<16}{instructions:>13}{calls:>9}{ms:>10}{pages:>7}{speed:>14}");
    }
    micro::print_steps(log);
    println!("(times by the emulator's count of cycles at 150 MHz: an estimate of the chip's)");
    if let Some((used, size)) = micro::stack(log) {
        println!("the kernel's stack: {used} of {size} bytes were used");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The smallest image the ROM starts: two vectors, then the block.
    fn image() -> Vec<u8> {
        [0x2000_0800, 0x1000_0009, 0xffff_ded3, 0x1021_0142, 0x0000_01ff, 0, 0xab12_3579_u32]
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect()
    }

    #[test]
    fn an_image_the_rom_starts_passes_and_no_other() {
        assert_eq!(check_image(&image()), Ok(()));
        // Any one byte of the block, the stack's or the entry's high byte.
        for at in (8..28).chain([3, 7]) {
            let mut bad = image();
            bad[at] ^= 0x40;
            assert!(check_image(&bad).is_err(), "byte {at}");
        }
        // The entry point without the Thumb bit; a file cut short.
        let mut even = image();
        even[4] = 8;
        assert!(check_image(&even).is_err());
        for len in 0..28 {
            assert!(check_image(&image()[..len]).is_err(), "{len} bytes");
        }
        // The block one word past the ROM's search.
        let mut far = image()[..8].to_vec();
        far.resize(4096, 0);
        far.extend_from_slice(&image()[8..]);
        assert!(check_image(&far).is_err());
    }

    #[test]
    fn uf2_blocks_byte_for_byte() {
        let image: Vec<u8> = (0..300).map(|i| i as u8).collect();
        let file = uf2(&image);
        assert_eq!(file.len(), 2 * 512);
        // The second block, for the address, the number and the padding.
        #[rustfmt::skip]
        let header = [
            0x55, 0x46, 0x32, 0x0a, // "UF2\n"
            0x57, 0x51, 0x5d, 0x9e,
            0x00, 0x20, 0x00, 0x00, // flags: a family ID
            0x00, 0x01, 0x00, 0x10, // address 0x10000100
            0x00, 0x01, 0x00, 0x00, // 256 bytes
            0x01, 0x00, 0x00, 0x00, // block 1
            0x02, 0x00, 0x00, 0x00, // of 2
            0x59, 0xff, 0x8b, 0xe4, // RP2350, Arm, secure
        ];
        assert_eq!(file[512..544], header);
        assert_eq!(file[544..588], image[256..]);
        assert!(file[588..800].iter().all(|&b| b == 0xff));
        assert!(file[800..1020].iter().all(|&b| b == 0));
        assert_eq!(file[1020..], [0x30, 0x6f, 0xb1, 0x0a]);
        assert_eq!(file[12..16], [0, 0, 0, 0x10]);
        assert_eq!(file[32..288], image[..256]);
    }

    #[test]
    fn segments_land_at_their_load_addresses() {
        let mut elf = vec![0u8; 52 + 3 * 32];
        elf[..5].copy_from_slice(b"\x7fELF\x01");
        elf[28] = 52;
        elf[42] = 32;
        elf[44] = 3;
        let data = elf.len() as u32;
        // (offset, virtual address, load address, size in the file): code,
        // data that lives in RAM, and RAM that holds nothing yet.
        let parts = [
            (data, FLASH, FLASH, 2),
            (data + 2, 0x2000_0000, FLASH + 4, 3),
            (0, 0x2000_0100, 0x2000_0100, 0),
        ];
        for (i, (offset, at, load, size)) in parts.into_iter().enumerate() {
            for (field, value) in [1, offset, at, load, size].into_iter().enumerate() {
                let to = 52 + i * 32 + field * 4;
                elf[to..to + 4].copy_from_slice(&u32::to_le_bytes(value));
            }
        }
        elf.extend_from_slice(&[1, 2, 3, 4, 5]);
        let image = |elf: &[u8]| flash_image(&segments(elf)?);
        assert_eq!(image(&elf), Ok(vec![1, 2, 0xff, 0xff, 3, 4, 5]));
        elf[52 + 12..52 + 16].copy_from_slice(&0x0fff_ffff_u32.to_le_bytes());
        assert!(image(&elf).is_err(), "below the flash");
        let at = |start: u64| HOT.map(|name| (start, 0x40, format!("<{name}::<u8>"))).to_vec();
        assert!(check_hot_code(&at(0x2000_0800)).is_ok(), "all in RAM");
        assert!(check_hot_code(&at(0x1000_0800)).is_err(), "in flash");
        assert!(check_hot_code(&at(0x2000_0800)[1..]).is_err(), "a name that is gone");
        assert!(image(b"MZ").is_err());
    }

    /// The console of `a_run_passes_only_whole` in two packets.
    const PACKETS: &str = r#"
{"level":"DEBUG","msg":"usb in packet","ep":0,"bytes":18}
{"level":"DEBUG","msg":"usb in packet","ep":2,"bytes":200}
{"level":"DEBUG","msg":"usb in packet","ep":2,"bytes":11}
"#;

    #[test]
    fn a_run_passes_only_whole() {
        let log = "Hello from user mode!\r\n\
             micro: hello.exe: exit 0x0; 36 instructions, 2 system calls, 1 ms, 3 of 110 pages, 0 gaps\r\n\
             micro: hello.exe: stack: 100 of 9000 bytes used at most so far\r\n\
             micro: board: stopped, all well\r\n";
        let programs = ["hello".to_string()];
        let of = |log: &str, ended| {
            let (path, report) = Default::default();
            let bytes = [log.len(), usb_bytes(PACKETS)];
            verdict(&Run { path, log: log.into(), ended, bytes, report }, &programs)
        };
        assert_eq!(of(log, true), Ok(()));
        assert!(of(log, false).is_err());
        assert!(of(&log.replace("all well", "FAILED"), true).is_err());
        assert!(of(&log.replace("exit 0x0", "exit 0x1"), true).is_err());
    }
}
