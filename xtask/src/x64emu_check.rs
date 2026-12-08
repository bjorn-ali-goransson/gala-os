//! `cargo xtask x64emu-decode-check [file...]`: the interpreter's decoder
//! (kernel/x64emu) against GNU objdump, instruction by instruction: every
//! instruction objdump finds in the code sections of gala's own x64 and
//! x86 binaries in user/bin (built from this tree; never a Microsoft
//! binary, CLEAN_ROOM) must decode to the same length, an x86 image's in
//! compatibility mode (`decode32`, the WOW64 code the interpreter runs on
//! ARM64). A mismatch prints the bytes, objdump's reading and the
//! decoder's.

use crate::Result;
use std::path::{Path, PathBuf};
use std::process::Command;

/// objdump's reading of an instruction that is only a prefix (it shows a
/// prefix the processor ignores, a REX before a legacy prefix, or one in
/// front of an instruction it does not take, as an instruction of its
/// own); the decoder counts it as part of the next one.
fn bare_prefix(text: &str) -> bool {
    let t = text.trim();
    if t.contains(' ') {
        return false;
    }
    t.starts_with("rex")
        || matches!(
            t,
            "data16"
                | "addr16"
                | "addr32"
                | "cs"
                | "ds"
                | "es"
                | "ss"
                | "fs"
                | "gs"
                | "lock"
                | "rep"
                | "repz"
                | "repnz"
                | "notrack"
                | "bnd"
        )
}

/// One file's result.
#[derive(Default)]
struct Checked {
    instructions: u64,
    mismatches: Vec<String>,
}

/// Whether `path` is a PE image of x86 code: Some(false) for x64
/// (machine 0x8664), Some(true) for x86 (0x14c), None for anything else.
fn x86_pe(path: &Path) -> Option<bool> {
    let data = std::fs::read(path).ok()?;
    let pe = data.get(0x3c..0x40).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))? as usize;
    let h = data.get(pe..pe + 6)?;
    if h[..4] != *b"PE\0\0" {
        return None;
    }
    match [h[4], h[5]] {
        [0x64, 0x86] => Some(false),
        [0x4c, 0x01] => Some(true),
        _ => None,
    }
}

fn check_file(path: &Path) -> Result<Checked> {
    let m32 = x86_pe(path) == Some(true);
    let decode = |b: &[u8]| x64emu::decode::decode_in(b, m32);
    let out = Command::new("objdump")
        .args(["-d", "-z", "-w"])
        .arg(path)
        .output()
        .map_err(|e| format!("objdump: {e} (the check needs GNU binutils)"))?;
    if !out.status.success() {
        return Err(format!(
            "objdump {}: {}",
            path.display(),
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    // Per section: the bytes in order and each instruction's (offset,
    // objdump's length, its text).
    let mut checked = Checked::default();
    let mut bytes: Vec<u8> = Vec::new();
    let mut insns: Vec<(usize, usize, String)> = Vec::new();
    let mut flush = |bytes: &mut Vec<u8>, insns: &mut Vec<(usize, usize, String)>| {
        let mut pending: Option<(usize, usize)> = None;
        for (off, len, text) in insns.drain(..) {
            if bare_prefix(&text) {
                let (start, n) = pending.unwrap_or((off, 0));
                pending = Some((start, n + len));
                continue;
            }
            let (start, len) = match pending.take() {
                Some((start, n)) => (start, n + len),
                None => (off, len),
            };
            // Not instructions: what objdump could not decode, and a
            // section's trailing bytes too few for one.
            if text.contains("(bad)") || text.trim_start().starts_with(".byte") {
                continue;
            }
            checked.instructions += 1;
            let end = (start + x64emu::decode::MAX_LEN).min(bytes.len());
            let got = decode(&bytes[start..end]);
            let mut ok = matches!(got, Ok(i) if usize::from(i.len) == len);
            // objdump shows FWAIT and the x87 instruction after it as one
            // (FSTSW for 9B DF E0): two instructions to the processor.
            // VIA's PadLock instructions (0F A6/A7): invalid on the
            // processor the profile describes, as on Intel's and AMD's.
            let padlock = ["xcrypt", "xsha", "xstore", "montmul"];
            if !ok
                && padlock.iter().any(|p| text.contains(p))
                && matches!(got, Err(x64emu::decode::DecodeError::Invalid))
            {
                ok = true;
            }
            if !ok && bytes[start] == 0x9b && len > 1 && matches!(got, Ok(i) if i.len == 1) {
                let end = (start + 1 + x64emu::decode::MAX_LEN).min(bytes.len());
                ok = matches!(decode(&bytes[start + 1..end]),
                    Ok(i) if usize::from(i.len) == len - 1);
            }
            if !ok && checked.mismatches.len() < 20 {
                let hex: Vec<String> =
                    bytes[start..start + len].iter().map(|b| format!("{b:02x}")).collect();
                checked.mismatches.push(format!(
                    "{} +{start:#x}: {} ({text}): objdump {len} bytes, decoder {:?}",
                    path.file_name().map_or_else(String::new, |n| n.to_string_lossy().into()),
                    hex.join(" "),
                    got.map(|i| i.len)
                ));
            } else if !ok {
                checked.mismatches.push(String::new());
            }
        }
        bytes.clear();
    };
    for line in text.lines() {
        if line.starts_with("Disassembly of section") {
            flush(&mut bytes, &mut insns);
            continue;
        }
        let mut parts = line.splitn(3, '\t');
        let (Some(addr), Some(hex)) = (parts.next(), parts.next()) else { continue };
        let addr = addr.trim();
        if !addr.ends_with(':') || u64::from_str_radix(addr.trim_end_matches(':'), 16).is_err() {
            continue;
        }
        let code: Vec<u8> =
            hex.split_whitespace().filter_map(|h| u8::from_str_radix(h, 16).ok()).collect();
        if code.is_empty() {
            continue;
        }
        let mnemonic = parts.next().unwrap_or("").to_string();
        insns.push((bytes.len(), code.len(), mnemonic));
        bytes.extend_from_slice(&code);
    }
    flush(&mut bytes, &mut insns);
    Ok(checked)
}

/// The x64 and x86 PE images in user/bin (or the files named).
fn images(root: &Path, files: &[String]) -> Result<Vec<PathBuf>> {
    if !files.is_empty() {
        return Ok(files.iter().map(PathBuf::from).collect());
    }
    let mut out = Vec::new();
    let dir = root.join("user/bin");
    for entry in std::fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let path = entry.map_err(|e| e.to_string())?.path();
        let image = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| matches!(e, "exe" | "dll" | "drv"));
        if image && x86_pe(&path).is_some() {
            out.push(path);
        }
    }
    out.sort();
    Ok(out)
}

pub fn decode_check(root: &Path, files: &[String]) -> Result {
    let started = std::time::Instant::now();
    let images = images(root, files)?;
    let queue = std::sync::Mutex::new(images.clone());
    let results = std::sync::Mutex::new(Vec::new());
    let workers = std::thread::available_parallelism().map_or(4, |n| n.get());
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| {
                loop {
                    let Some(path) = queue.lock().unwrap().pop() else { break };
                    let r = check_file(&path);
                    results.lock().unwrap().push(r);
                }
            });
        }
    });
    let (mut total, mut bad, mut shown) = (0u64, 0usize, Vec::new());
    for r in results.into_inner().unwrap() {
        let r = r?;
        total += r.instructions;
        bad += r.mismatches.len();
        shown.extend(r.mismatches.into_iter().filter(|m| !m.is_empty()));
    }
    for m in shown.iter().take(60) {
        eprintln!("x64emu-decode-check: {m}");
    }
    eprintln!(
        "x64emu-decode-check: {} images, {total} instructions, {bad} length mismatches ({:.1} s)",
        images.len(),
        started.elapsed().as_secs_f64()
    );
    if bad == 0 { Ok(()) } else { Err(format!("{bad} instructions decode to another length")) }
}
