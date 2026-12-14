//! The kernel's ELF64 file, as the Limine protocol loads it: the entry
//! point and the PT_LOAD segments (System V gABI, "ELF Header" and
//! "Program Header").

/// A loadable segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    pub vaddr: u64,
    /// Offset of its bytes in the file.
    pub offset: u64,
    pub filesz: u64,
    pub memsz: u64,
    pub writable: bool,
    pub executable: bool,
}

#[derive(Debug)]
pub struct Elf {
    pub entry: u64,
    pub segments: Vec<Segment>,
}

const PT_LOAD: u32 = 1;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const EM_X86_64: u16 = 62;

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// Parses an x86-64 ELF64 executable; the reason when it is not one.
pub fn parse(file: &[u8]) -> Result<Elf, String> {
    if file.get(..4) != Some(b"\x7fELF") {
        return Err("not an ELF file".into());
    }
    // ELFCLASS64, little-endian.
    if file.get(4) != Some(&2) || file.get(5) != Some(&1) {
        return Err("not a little-endian ELF64 file".into());
    }
    if u16_at(file, 18) != Some(EM_X86_64) {
        return Err("not an x86-64 executable".into());
    }
    let bad = || "a truncated ELF header".to_string();
    let entry = u64_at(file, 24).ok_or_else(bad)?;
    let phoff = u64_at(file, 32).ok_or_else(bad)? as usize;
    let phentsize = usize::from(u16_at(file, 54).ok_or_else(bad)?);
    let phnum = usize::from(u16_at(file, 56).ok_or_else(bad)?);
    if phentsize < 56 {
        return Err(format!("program headers of {phentsize} bytes"));
    }
    let mut segments = Vec::new();
    for i in 0..phnum {
        let at = phoff + i * phentsize;
        let header = file.get(at..at + 56).ok_or("a truncated program header")?;
        if u32_at(header, 0) != Some(PT_LOAD) {
            continue;
        }
        let flags = u32_at(header, 4).unwrap_or(0);
        let s = Segment {
            offset: u64_at(header, 8).unwrap_or(0),
            vaddr: u64_at(header, 16).unwrap_or(0),
            filesz: u64_at(header, 32).unwrap_or(0),
            memsz: u64_at(header, 40).unwrap_or(0),
            writable: flags & PF_W != 0,
            executable: flags & PF_X != 0,
        };
        if s.filesz > s.memsz
            || s.offset.checked_add(s.filesz).is_none_or(|e| e > file.len() as u64)
        {
            return Err(format!("segment at {:#x}: bytes outside the file", s.vaddr));
        }
        segments.push(s);
    }
    if segments.is_empty() {
        return Err("no loadable segments".into());
    }
    Ok(Elf { entry, segments })
}
