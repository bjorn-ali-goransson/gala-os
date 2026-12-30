//! `cargo xtask micro-test --rp2350 [<program>,...] [--no-run]`: gala micro
//! for the Raspberry Pi Pico 2 and Pico 2 W (micro/src/board/rp2350.rs).
//!
//! It builds the image, checks what the chip's boot ROM will ask of it,
//! writes it as a UF2 file (target/micro/gala-micro-rp2350.uf2: hold the
//! board's BOOTSEL button while plugging it in, and copy the file to the
//! drive that appears) and runs that file in rp2350sim, an emulator of the
//! chip. The run passes if every program in it says it is well and ends
//! with 0, and the board stops by itself.
//!
//! The emulator is a Go program: `go install` builds the pinned commit
//! into target/prebuilt (the checksum database of Go's modules vouches for
//! its source). RP2350SIM=<path> takes another one.
//!
//! What a pass does not show, because the emulator leaves it out: the boot
//! ROM's own code (the emulator starts an image whose boot block is
//! damaged, so `check_image` is all that stands for the ROM's judgement), the flash chip and its bus, the crystal's and the PLL's
//! start (they are ready at once), voltages, and exact cycle counts.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::{Result, cargo, target_dir};

const EMULATOR: &str = "github.com/akhenakh/rp2350sim/cmd/rp2350sim";
const EMULATOR_COMMIT: &str = "1587281e62e7fea244b7b2e253374d15c1f619c4";

const FLASH: u32 = 0x1000_0000;
const FLASH_SIZE: usize = 4 << 20;
const RAM: std::ops::RangeInclusive<u32> = 0x2000_0000..=0x2008_2000;

/// clk_sys cycles the emulator charges for 8 bytes the flash cache lacks.
/// The boot ROM leaves the flash in quad I/O mode (command 0xEB) at a third
/// of clk_sys: 8 clocks of command, 6 of address, 2 of mode, 4 of waiting
/// and 16 of data, 3 cycles each. The emulator's own default, 16, is a
/// faster flash than the board starts with.
const FLASH_MISS: u32 = (8 + 6 + 2 + 4 + 16) * 3;

/// The last line of a good run (micro/src/board/rp2350.rs, `exit`), and
/// what it has in common with the one of a bad run.
const WELL: &str = "micro: board: stopped, all well";
const STOPPED: &str = "micro: board: stopped, ";

pub fn micro_test(args: &[String]) -> Result {
    let list = match args.iter().find(|a| !a.starts_with("--")) {
        Some(names) => names.clone(),
        None => fs::read_to_string("micro/programs.txt").map_err(|e| e.to_string())?,
    };
    let programs: Vec<&str> =
        list.split([',', '\n']).map(str::trim).filter(|n| !n.is_empty()).collect();
    let dir = target_dir().join("micro");
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;

    let elf = build(&programs)?;
    let parts = segments(&elf)?;
    check_hot_code(&parts)?;
    let image = flash_image(&parts)?;
    check_image(&image)?;
    let file = dir.join("gala-micro-rp2350.uf2");
    fs::write(&file, uf2(&image)).map_err(|e| format!("{}: {e}", file.display()))?;
    // Beside it for a debugger, or for addresses in a fault's report.
    let _ = fs::write(file.with_extension("elf"), &elf);
    eprintln!(
        "xtask: {}: {} programs, {} of {FLASH_SIZE} bytes of flash",
        file.display(),
        programs.len(),
        image.len()
    );
    if args.iter().any(|a| a == "--no-run") {
        return Ok(());
    }
    let log = run(&emulator()?, &file, &dir)?;
    verdict(&programs, &log)?;
    eprintln!("xtask: micro-test --rp2350: {} programs passed", programs.len());
    if let Some((name, speed)) = speed(&log) {
        eprintln!(
            "xtask: {speed} x86 instructions a second in {name} (the emulator's cycles at 150 MHz: an estimate)"
        );
    }
    Ok(())
}

fn build(programs: &[&str]) -> Result<Vec<u8>> {
    const TARGET: &str = "thumbv8m.main-none-eabi";
    let status = cargo()
        .args(["build", "--package=gala_micro", "--bin=gala-micro", "--profile=micro"])
        .args(["--features=rp2350", "--target", TARGET, "--target-dir"])
        .arg(target_dir())
        .env("GALA_MICRO_PROGRAMS", programs.join(","))
        .status()
        .map_err(|e| format!("cargo: {e}"))?;
    if !status.success() {
        return Err("gala micro does not build for the RP2350".into());
    }
    let elf = target_dir().join(TARGET).join("micro/gala-micro");
    fs::read(&elf).map_err(|e| format!("{}: {e}", elf.display()))
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at.checked_add(2)?)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

/// A part of a 32-bit ELF file that has bytes: where it runs, where it is
/// loaded, and the bytes.
struct Segment<'a> {
    address: u32,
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
        segments.push(Segment { address: field(8)?, load: field(12)?, bytes });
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

/// The interpreter's inner loop runs from RAM: micro/sections.ld picks its
/// functions by name, and a name that no longer matches costs only speed,
/// which nothing else would notice.
fn check_hot_code(segments: &[Segment<'_>]) -> Result {
    const LEAST: usize = 32 << 10;
    let copied: usize =
        segments.iter().filter(|s| RAM.contains(&s.address)).map(|s| s.bytes.len()).sum();
    if copied < LEAST {
        return Err(format!(
            "only {copied} bytes are copied to RAM: the interpreter's inner loop is not among them \
             (its functions' names in micro/sections.ld)"
        ));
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
    let program = dir.join("rp2350sim");
    if !program.is_file() {
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let dir = fs::canonicalize(&dir).map_err(|e| e.to_string())?;
        eprintln!("xtask: building the RP2350 emulator ({EMULATOR} at {EMULATOR_COMMIT})");
        let status = Command::new("go")
            .args(["install", "-p", "2", &format!("{EMULATOR}@{EMULATOR_COMMIT}")])
            .env("GOBIN", dir)
            .env("GOFLAGS", "")
            .status()
            .map_err(|e| format!("go (it builds the RP2350 emulator): {e}"))?;
        if !status.success() {
            return Err("the RP2350 emulator does not build".into());
        }
    }
    Ok(program)
}

/// Runs the UF2 file to the board's last line; shows and returns the
/// console. The log and the emulator's own report stay in `dir`.
fn run(emulator: &Path, file: &Path, dir: &Path) -> Result<String> {
    let log = dir.join("rp2350.log");
    let report = dir.join("rp2350-emulator.log");
    let errors = fs::File::create(&report).map_err(|e| e.to_string())?;
    let mut child = Command::new(emulator)
        .arg("-fw")
        .arg(file)
        .args(["-expect", STOPPED, "-stop-on-expect"])
        .args(["-xip-latency", &FLASH_MISS.to_string()])
        // Of the board's time and of the host's: far more than it takes.
        .args(["-seconds", "600", "-wall-timeout", "3600s"])
        .stdout(Stdio::piped())
        .stderr(errors)
        .spawn()
        .map_err(|e| format!("{}: {e}", emulator.display()))?;
    let mut text = String::new();
    let mut out = fs::File::create(&log).map_err(|e| e.to_string())?;
    let mut console = BufReader::new(child.stdout.take().expect("piped"));
    let mut line = Vec::new();
    while console.read_until(b'\n', &mut line).map_err(|e| e.to_string())? != 0 {
        out.write_all(&line).map_err(|e| e.to_string())?;
        let part = String::from_utf8_lossy(&line);
        print!("{part}");
        text += &part;
        line.clear();
    }
    let status = child.wait().map_err(|e| e.to_string())?;
    if !status.success() {
        let report = fs::read_to_string(&report).unwrap_or_default();
        return Err(format!(
            "the emulator ended with {status} before the board stopped (console: {}); it says:\n{report}",
            log.display()
        ));
    }
    Ok(text)
}

/// Every program printed its line and ended with 0, and the board stopped.
fn verdict(programs: &[&str], log: &str) -> Result {
    let mut wrong = Vec::new();
    for name in programs {
        // hello has no more to say than this.
        let ok = match *name {
            "hello" => "Hello from user mode!".to_string(),
            name => format!("{name}: ok"),
        };
        if !log.lines().any(|l| l.trim_end() == ok) {
            wrong.push(format!("{name}: no line \"{ok}\""));
        }
        let exit = format!("micro: {name}.exe: exit ");
        match log.lines().find_map(|l| l.strip_prefix(&exit)) {
            Some(end) if end.starts_with("0x0;") => {}
            Some(end) => wrong.push(format!("{name}: exit {end}")),
            None => wrong.push(format!("{name}: it did not end")),
        }
    }
    if !log.lines().any(|l| l.trim_end() == WELL) {
        wrong.push("the board did not stop well".into());
    }
    if wrong.is_empty() { Ok(()) } else { Err(wrong.join("\n")) }
}

/// The program that ran the most instructions, and how many a second.
fn speed(log: &str) -> Option<(&str, u64)> {
    log.lines()
        .filter_map(|line| {
            let (name, end) = line.strip_prefix("micro: ")?.split_once(": exit ")?;
            let field = |unit: &str| -> Option<u64> {
                end.split([',', ';']).find_map(|f| f.trim().strip_suffix(unit)?.parse().ok())
            };
            let (instructions, ms) = (field(" instructions")?, field(" ms")?);
            Some((instructions, name, (instructions * 1000).checked_div(ms)?))
        })
        .max()
        .map(|(_, name, speed)| (name, speed))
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
        assert!(check_hot_code(&segments(&elf).unwrap()).is_err(), "3 bytes in RAM");
        assert!(image(b"MZ").is_err());
    }

    #[test]
    fn a_run_passes_only_whole() {
        let log = "Hello from user mode!\r\nmicro: hello.exe: exit 0x0; 36 instructions, 2 system calls, 1 ms, 3 of 110 pages, 0 gaps\r\n\
                   vm_test: ok\r\nmicro: vm_test.exe: exit 0x0; 43475 instructions, 33 system calls, 250 ms, 19 of 110 pages, 0 gaps\r\n\
                   micro: board: stopped, all well\r\n";
        assert_eq!(verdict(&["hello", "vm_test"], log), Ok(()));
        assert_eq!(speed(log), Some(("vm_test.exe", 173_900)));
        assert!(verdict(&["hello", "vm_test", "abi_test"], log).is_err());
        assert!(verdict(&["hello"], &log.replace("all well", "FAILED")).is_err());
        assert!(verdict(&["vm_test"], &log.replace("vm_test: ok", "vm_test: failed")).is_err());
        assert!(verdict(&["vm_test"], &log.replace("exit 0x0", "exit 0x1")).is_err());
    }
}
