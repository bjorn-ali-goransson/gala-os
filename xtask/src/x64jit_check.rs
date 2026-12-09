//! `cargo xtask x64jit-check`: the x64 JIT's A64 encoder (kernel/x64jit)
//! against llvm-objdump. Every golden word (`x64jit::golden`, one per
//! encoder form) is written into the `.text` of a small AArch64 ELF
//! object and disassembled; each must read back as its golden text. The
//! unit tests check the same words against the Arm ARM's encodings, so
//! this is the independent second reading (ARCHITECTURE "The x64 JIT on
//! ARM64"). The disassembler is the toolchain's (`llvm-tools`,
//! rust-toolchain.toml), else `llvm-objdump` on PATH.

use crate::Result;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The toolchain's llvm-objdump (pinned with it), else PATH's.
fn objdump() -> PathBuf {
    let sysroot = Command::new("rustc").args(["--print", "sysroot"]).output().ok();
    let host = Command::new("rustc").args(["--print", "host-tuple"]).output().ok();
    if let (Some(s), Some(h)) = (sysroot, host) {
        let tool = Path::new(String::from_utf8_lossy(&s.stdout).trim())
            .join("lib/rustlib")
            .join(String::from_utf8_lossy(&h.stdout).trim())
            .join("bin/llvm-objdump");
        if tool.is_file() {
            return tool;
        }
    }
    PathBuf::from("llvm-objdump")
}

/// A relocatable AArch64 ELF64 object whose `.text` holds `words`.
fn elf_object(words: &[u32]) -> Vec<u8> {
    let text: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let shstrtab = b"\0.text\0.shstrtab\0";
    let text_off = 64u64;
    let str_off = text_off + text.len() as u64;
    let sh_off = (str_off + shstrtab.len() as u64).next_multiple_of(8);
    let mut out = Vec::new();
    out.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    out.extend_from_slice(&1u16.to_le_bytes()); // ET_REL
    out.extend_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes()); // entry
    out.extend_from_slice(&0u64.to_le_bytes()); // phoff
    out.extend_from_slice(&sh_off.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // flags
    for v in [64u16, 0, 0, 64, 3, 2] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.extend_from_slice(&text);
    out.extend_from_slice(shstrtab);
    out.resize(sh_off as usize, 0);
    let mut section = |name: u32, kind: u32, flags: u64, off: u64, size: u64, align: u64| {
        out.extend_from_slice(&name.to_le_bytes());
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes()); // addr
        out.extend_from_slice(&off.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // link
        out.extend_from_slice(&0u32.to_le_bytes()); // info
        out.extend_from_slice(&align.to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes()); // entsize
    };
    section(0, 0, 0, 0, 0, 0);
    section(1, 1, 6, text_off, text.len() as u64, 4); // .text: PROGBITS, AX
    section(7, 3, 0, str_off, shstrtab.len() as u64, 1); // .shstrtab
    out
}

/// objdump's text of an instruction as the golden table spells it:
/// spaces collapsed, its comment (`// =0x1000`) and symbol (`<.text+8>`)
/// dropped, and a branch's target (or ADR's address) as the offset from
/// the instruction (`0x10`, `0x-8`).
fn normalize(text: &str, at: u64) -> String {
    let text = text.split("//").next().unwrap_or("");
    let text = match text.find(" <") {
        Some(i) => &text[..i],
        None => text,
    };
    let words: Vec<&str> = text.split_whitespace().collect();
    let mut line = words.join(" ");
    let branch = matches!(
        words.first().copied(),
        Some("b" | "bl" | "cbz" | "cbnz" | "tbz" | "tbnz" | "adr")
    ) || words.first().is_some_and(|w| w.starts_with("b."));
    if branch
        && let Some(target) = words.last().and_then(|t| t.strip_prefix("0x"))
        && let Ok(target) = u64::from_str_radix(target, 16)
    {
        let off = target.wrapping_sub(at) as i64;
        let shown = if off < 0 { format!("0x-{:x}", -off) } else { format!("0x{off:x}") };
        let cut = line.rfind(' ').map_or(0, |i| i + 1);
        line.truncate(cut);
        line.push_str(&shown);
    }
    line
}

pub fn check(root: &Path) -> Result {
    let golden = x64jit::golden::GOLDEN;
    let words: Vec<u32> = golden.iter().map(|g| g.word).collect();
    let dir = root.join("target/x64jit-check");
    std::fs::create_dir_all(&dir).map_err(|e| format!("creating {dir:?}: {e}"))?;
    let object = dir.join("golden.o");
    std::fs::write(&object, elf_object(&words)).map_err(|e| format!("writing {object:?}: {e}"))?;
    let tool = objdump();
    let out = Command::new(&tool)
        .args(["-d", "--mattr=+v8.4a,+flagm"])
        .arg(&object)
        .output()
        .map_err(|e| format!("running {tool:?}: {e}"))?;
    if !out.status.success() {
        return Err(format!("{tool:?} failed: {}", String::from_utf8_lossy(&out.stderr)));
    }
    let listing = String::from_utf8_lossy(&out.stdout);
    let mut rows = Vec::new();
    for line in listing.lines() {
        // "      1c: 914005cd     \tadd\tx13, x14, #0x1, lsl #12 // =0x1000"
        let Some((addr, rest)) = line.trim_start().split_once(": ") else { continue };
        let Ok(addr) = u64::from_str_radix(addr, 16) else { continue };
        let rest = rest.trim_start();
        let Some((word, text)) = rest.split_once(char::is_whitespace) else { continue };
        let Ok(word) = u32::from_str_radix(word, 16) else { continue };
        rows.push((addr, word, normalize(text, addr)));
    }
    let mut bad = 0;
    if rows.len() != golden.len() {
        eprintln!(
            "x64jit-check: llvm-objdump listed {} instructions, the table has {}",
            rows.len(),
            golden.len()
        );
        bad += 1;
    }
    for (g, (addr, word, text)) in golden.iter().zip(&rows) {
        let want = normalize(g.text, 0);
        if *word != g.word || *text != want {
            eprintln!(
                "x64jit-check: at {addr:#x} {:#010x}: llvm-objdump reads `{text}`, the table says `{want}`",
                g.word
            );
            bad += 1;
        }
    }
    eprintln!(
        "x64jit-check: {} encoder forms read back by {} ({bad} mismatches)",
        golden.len(),
        tool.display()
    );
    let _ = std::fs::remove_dir_all(&dir);
    if bad == 0 { Ok(()) } else { Err(format!("{bad} encoder forms disassemble differently")) }
}

#[cfg(test)]
mod tests {
    use super::normalize;

    #[test]
    fn branch_targets_become_offsets() {
        assert_eq!(normalize("b\t0x1b4 <.text+0x1b4>", 0x1a4), "b 0x10");
        assert_eq!(normalize("b\t0x1a0 <.text+0x1a0>", 0x1a8), "b 0x-8");
        assert_eq!(normalize("tbz\tw2, #0x0, 0x1cc <.text+0x1cc>", 0x1c0), "tbz w2, #0x0, 0xc");
        assert_eq!(
            normalize("add\tx13, x14, #0x1, lsl #12 // =0x1000", 0),
            "add x13, x14, #0x1, lsl #12"
        );
        assert_eq!(normalize("tbz w2, #0x0, 0xc", 0), "tbz w2, #0x0, 0xc");
        assert_eq!(normalize("adr\tx25, 0x330 <.text+0x330>", 0x31c), "adr x25, 0x14");
    }
}
