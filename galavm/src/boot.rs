//! galavm as gala's bootloader: the machine state the Limine boot
//! protocol hands an x86-64 kernel (`PROTOCOL.md` of
//! github.com/limine-bootloader/limine-protocol, base revision 6), built
//! straight into guest RAM, as Limine builds it from firmware.
//!
//! - The kernel's PT_LOAD segments at their virtual addresses (4 KiB
//!   pages, writable and executable as their flags say), from a
//!   2 MiB-aligned physical base; the whole ELF file loaded too (the
//!   executable file feature).
//! - The higher-half direct map at `HHDM` over all of physical memory
//!   up to the top of RAM (at least 4 GiB, so the hole's devices are in
//!   it), 2 MiB pages, not executable.
//! - Limine's GDT (64-bit code 0x28, data 0x30), a 64 KiB stack with a
//!   return address of 0, interrupts off. The other processors as the
//!   first, each with a stack of its own, parked until the kernel writes
//!   where they go on (the MP feature).
//! - Each request the kernel's image carries (found by its id, 8-byte
//!   aligned, as the protocol says) answered with a response in
//!   bootloader-reclaimable memory; every pointer in one is an HHDM
//!   address.
//!
//! The memory map: [0x1000, 0x9f000) usable (the kernel starts its APs
//! from a page there), the legacy area reserved, then the bootloader's
//! pages, the ACPI tables, the kernel and modules, the rest usable.

use std::sync::{Mutex, PoisonError};

use crate::acpi;
use crate::config;
use crate::elf::{self, Elf};
use crate::memory::{self, Ram};
use crate::screen::{self, Mode};
use crate::smbios;

pub const HHDM: u64 = 0xffff_8000_0000_0000;
pub const BASE_REVISION: u64 = 6;
const PAGE: u64 = 4096;
const HUGE: u64 = 2 << 20;
/// A processor's first stack.
const STACK: u64 = 64 << 10;

const COMMON_MAGIC: [u64; 2] = [0xc7b1dd30df4c8b88, 0x0a82e883a194f07b];
const BASE_REVISION_MAGIC: [u64; 2] = [0xf9562b2d5c95a6c8, 0x6a7b384944536bdc];

// Request ids (their last two words).
const BOOTLOADER_INFO: [u64; 2] = [0xf55038d8e2a1202f, 0x279426fcf5f59740];
const SMBIOS: [u64; 2] = [0x9e9046f11e095391, 0xaa4a520fefbde5ee];
const FIRMWARE_TYPE: [u64; 2] = [0x8c2f75d90bef28a8, 0x7045a4688eac00c3];
const CMDLINE: [u64; 2] = [0x4b161536e598651e, 0xb390ad4a2f1f303a];
const HHDM_REQ: [u64; 2] = [0x48dcf1cb8ad2b852, 0x63984e959a98244b];
const MEMMAP: [u64; 2] = [0x67cf3d9d378a806f, 0xe304acdfc50c3c62];
const EXECUTABLE_ADDRESS: [u64; 2] = [0x71ba76863cc55f63, 0xb2644a48c516a487];
const MODULES: [u64; 2] = [0x3e7e279702be32af, 0xca1c4f3bd1280cee];
const DATE_AT_BOOT: [u64; 2] = [0x502746e184c088aa, 0xfbc5ec83e6327893];
const MP: [u64; 2] = [0x95a67b819a1b857e, 0xa0b61b723b6a73e0];
const EXECUTABLE_FILE: [u64; 2] = [0xad97e90e83f1ed67, 0x31eb5d1c5ff23b69];
const RSDP: [u64; 2] = [0xc5e77b6b397e7b43, 0x27637845accdcf3c];
const FRAMEBUFFER: [u64; 2] = [0x9d5827dcd881dd75, 0xa3148604f6fab11b];

/// LIMINE_MEMMAP_* types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Usable = 0,
    Reserved = 1,
    AcpiReclaimable = 2,
    BootloaderReclaimable = 5,
    ExecutableAndModules = 6,
    Framebuffer = 7,
    /// The firmware's, and in the direct map all the same (SMBIOS).
    ReservedMapped = 8,
}

/// A file Limine loads besides the kernel.
pub struct Module {
    /// The path the kernel sees (`/boot/...`).
    pub path: String,
    pub string: String,
    pub data: Data,
}

/// A module's bytes, or the file they are read from.
pub enum Data {
    Bytes(Vec<u8>),
    File(config::Source),
}

impl Data {
    fn len(&self) -> u64 {
        match self {
            Data::Bytes(b) => b.len() as u64,
            Data::File(f) => f.len(),
        }
    }

    /// Writes the bytes into `out`, `len` bytes long.
    fn read(&self, out: &mut [u8]) -> Result<(), String> {
        match self {
            Data::Bytes(b) => {
                out.copy_from_slice(b);
                Ok(())
            }
            Data::File(f) => f.read(out),
        }
    }
}

/// Reads the modules into `space`, page after page in their order. Several
/// at a time, the largest first: what takes the time is checking them.
fn read_modules(modules: &[Module], mut space: &mut [u8]) -> Result<(), String> {
    let mut work = Vec::new();
    for m in modules {
        let len = m.data.len();
        let (place, rest) = std::mem::take(&mut space)
            .split_at_mut_checked(len.next_multiple_of(PAGE) as usize)
            .ok_or_else(|| format!("{}: no room", m.path))?;
        space = rest;
        work.push((m, &mut place[..len as usize]));
    }
    work.sort_by_key(|(m, _)| m.data.len());
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get()).min(work.len());
    let work = Mutex::new(work);
    let read = || {
        loop {
            // A statement of its own, so that the lock is not held for
            // the reading.
            let next = work.lock().unwrap_or_else(PoisonError::into_inner).pop();
            let Some((m, place)) = next else { return Ok(()) };
            m.data.read(place)?;
        }
    };
    std::thread::scope(|s| {
        let readers: Vec<_> = (1..threads).map(|_| s.spawn(read)).collect();
        let mine = read();
        readers.into_iter().fold(mine, |all, r| {
            all.and(r.join().unwrap_or_else(|_| Err("reading the modules failed".into())))
        })
    })
}

pub struct Image {
    pub kernel: Vec<u8>,
    pub kernel_path: String,
    pub cmdline: String,
    pub modules: Vec<Module>,
    /// Seconds since 1970 (the date-at-boot response).
    pub unix_time: i64,
    /// The screen at `screen::BASE`; None: no framebuffer.
    pub screen: Option<Mode>,
    /// The machine's processors: those the MADT and the MP response list.
    pub cpus: u32,
}

/// A processor's registers when it enters the kernel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Entry {
    pub rip: u64,
    pub rsp: u64,
    /// The first argument: a parked processor's MP structure.
    pub rdi: u64,
    pub cr0: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub efer: u64,
    pub gdt_base: u64,
    pub gdt_limit: u16,
    pub code_selector: u16,
    pub data_selector: u16,
}

/// A processor other than the first: it waits until the kernel writes where
/// it goes on into its MP structure.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Parked {
    /// Its registers from there on, all but RIP.
    entry: Entry,
    /// The guest-physical address of that word (`goto_address`).
    goes_to: u64,
}

impl Parked {
    /// One that enters with `entry` where the word at `goes_to` says.
    pub fn at(entry: Entry, goes_to: u64) -> Parked {
        Parked { entry, goes_to }
    }

    /// Its registers, once the kernel has written where to go.
    pub fn sent(&self, ram: &Ram) -> Option<Entry> {
        let rip = ram.read_u64(self.goes_to).filter(|&to| to != 0)?;
        Some(Entry { rip, ..self.entry })
    }
}

/// What the loader did.
#[derive(Debug, Default)]
pub struct Report {
    /// How the first processor enters the kernel.
    pub entry: Entry,
    /// The others, from processor 1 on.
    pub parked: Vec<Parked>,
    pub memmap: Vec<(u64, u64, Kind)>,
    pub kernel_phys: u64,
    pub kernel_virt: u64,
    pub answered: Vec<&'static str>,
    /// Requests the image has that galavm does not answer (ids).
    pub unanswered: Vec<[u64; 2]>,
}

/// A bump allocator over a physical range.
struct Bump {
    next: u64,
    end: u64,
}

impl Bump {
    fn take(&mut self, len: u64, align: u64) -> Result<u64, String> {
        let at = self.next.next_multiple_of(align);
        let end = at
            .checked_add(len)
            .filter(|&e| e <= self.end)
            .ok_or_else(|| format!("the bootloader's area is full ({len:#x} bytes more wanted)"))?;
        self.next = end;
        Ok(at)
    }
}

/// Page tables built in RAM from a bump area.
struct Tables<'a> {
    ram: &'a Ram,
    bump: &'a mut Bump,
    pml4: u64,
}

const P: u64 = 1;
const W: u64 = 2;
const PS: u64 = 1 << 7;
const NX: u64 = 1 << 63;
const ADDR: u64 = 0x000f_ffff_ffff_f000;

impl Tables<'_> {
    fn table(&mut self) -> Result<u64, String> {
        // RAM starts zeroed; the bump area is never reused.
        self.bump.take(PAGE, PAGE)
    }

    /// The entry for `va` at `level` (4 = PML4 ... 1 = PT), making the
    /// tables above it.
    fn slot(&mut self, va: u64, level: u32) -> Result<u64, String> {
        let mut table = self.pml4;
        for l in (level + 1..=4).rev() {
            let index = (va >> (12 + 9 * (l - 1))) & 511;
            let at = table + index * 8;
            let e = self.ram.read_u64(at).ok_or("page table outside RAM")?;
            table = if e & P != 0 {
                e & ADDR
            } else {
                let t = self.table()?;
                self.ram.write_u64(at, t | P | W)?;
                t
            };
        }
        Ok(table + ((va >> (12 + 9 * (level - 1))) & 511) * 8)
    }

    fn map_4k(&mut self, va: u64, pa: u64, flags: u64) -> Result<(), String> {
        let at = self.slot(va, 1)?;
        self.ram.write_u64(at, pa | P | flags)
    }

    fn map_2m(&mut self, va: u64, pa: u64, flags: u64) -> Result<(), String> {
        let at = self.slot(va, 2)?;
        self.ram.write_u64(at, pa | P | PS | flags)
    }
}

/// Software page walk (for tests and the loader's own checks): the
/// physical address and whether it is writable and executable.
pub fn translate(ram: &Ram, cr3: u64, va: u64) -> Option<(u64, bool, bool)> {
    let mut table = cr3 & ADDR;
    let (mut w, mut x) = (true, true);
    for level in (1..=4u32).rev() {
        let shift = 12 + 9 * (level - 1);
        let e = ram.read_u64(table + ((va >> shift) & 511) * 8)?;
        if e & P == 0 {
            return None;
        }
        w &= e & W != 0;
        x &= e & NX == 0;
        // A page of 2 MiB or 1 GiB.
        if (level == 2 || level == 3) && e & PS != 0 {
            let inside = (1 << shift) - 1;
            return Some(((e & ADDR & !inside) | (va & inside), w, x));
        }
        table = e & ADDR;
    }
    Some((table | (va & (PAGE - 1)), w, x))
}

/// The entries a walk for `va` meets, top level first, for an error: where
/// an address stops being mapped, and by what.
pub fn walk(ram: &Ram, cr3: u64, va: u64) -> String {
    let mut table = cr3 & ADDR;
    let mut said = format!("cr3 {cr3:#x}");
    for level in (1..=4u32).rev() {
        let at = table + ((va >> (12 + 9 * (level - 1))) & 511) * 8;
        let Some(e) = ram.read_u64(at) else {
            said += &format!(", level {level} at {at:#x}: not RAM");
            break;
        };
        said += &format!(", level {level} at {at:#x}: {e:#x}");
        if e & P == 0 || (level == 2 || level == 3) && e & PS != 0 {
            break;
        }
        table = e & ADDR;
    }
    said
}

/// Reads the bytes at guest virtual `va` into `out`, as far as they are
/// mapped RAM: how many.
pub fn read_virtual(ram: &Ram, cr3: u64, va: u64, out: &mut [u8]) -> usize {
    let mut done = 0;
    while done < out.len() {
        let at = va.wrapping_add(done as u64);
        let n = (out.len() - done).min((PAGE - at % PAGE) as usize);
        let read = translate(ram, cr3, at)
            .and_then(|(pa, ..)| ram.read_into(pa, &mut out[done..done + n]));
        if read.is_none() {
            break;
        }
        done += n;
    }
    done
}

fn put(ram: &Ram, bump: &mut Bump, bytes: &[u8], align: u64) -> Result<u64, String> {
    let at = bump.take(bytes.len().max(1) as u64, align)?;
    ram.write(at, bytes)?;
    Ok(at)
}

fn c_string(ram: &Ram, bump: &mut Bump, s: &str) -> Result<u64, String> {
    let mut b = s.as_bytes().to_vec();
    b.push(0);
    Ok(HHDM + put(ram, bump, &b, 1)?)
}

fn words(w: &[u64]) -> Vec<u8> {
    w.iter().flat_map(|v| v.to_le_bytes()).collect()
}

/// A `struct limine_file` (112 bytes): revision 0, the address and size,
/// path and string; the media fields zero.
fn limine_file(
    ram: &Ram,
    bump: &mut Bump,
    phys: u64,
    size: u64,
    path: &str,
    string: &str,
) -> Result<u64, String> {
    let path = c_string(ram, bump, path)?;
    let string = c_string(ram, bump, string)?;
    let mut f = words(&[0, HHDM + phys, size, path, string]);
    f.resize(112, 0);
    Ok(HHDM + put(ram, bump, &f, 8)?)
}

/// Loads `image` into `ram` and answers its requests.
pub fn load(ram: &mut Ram, image: &Image) -> Result<Report, String> {
    let elf: Elf = elf::parse(&image.kernel)?;
    let vmin = elf.segments.iter().map(|s| s.vaddr).min().unwrap_or(0) & !(PAGE - 1);
    let vmax = elf.segments.iter().map(|s| s.vaddr + s.memsz).max().unwrap_or(0);
    let kernel_len = (vmax - vmin).next_multiple_of(PAGE);
    let low_end = ram.size().min(memory::LOW_END);

    // The bootloader's area at 1 MiB: page tables, GDT, stack, responses.
    let modules_len: u64 = image.modules.iter().map(|m| m.data.len().next_multiple_of(PAGE)).sum();
    let cpus = u64::from(image.cpus.max(1));
    let boot_len = ((4 << 20)
        + (image.modules.len() as u64) * 512
        + (ram.top() >> 30) * PAGE * 2
        + cpus * (STACK + 64))
        .next_multiple_of(PAGE);
    let mut bump = Bump { next: 0x10_0000, end: 0x10_0000 + boot_len };
    let acpi_at = (bump.end).next_multiple_of(PAGE);
    let (tables, rsdp_off) = acpi::build(acpi_at, image.cpus.max(1));
    let acpi_end = (acpi_at + tables.len() as u64).next_multiple_of(PAGE);
    let kernel_phys = acpi_end.next_multiple_of(HUGE);
    let file_at = kernel_phys + kernel_len;
    let modules_at = (file_at + image.kernel.len() as u64).next_multiple_of(PAGE);
    let loaded_end = (modules_at + modules_len).next_multiple_of(PAGE);
    if loaded_end + (16 << 20) > low_end {
        return Err(format!(
            "the kernel and its modules need {} MiB below 3 GiB; the machine has {} MiB there",
            loaded_end >> 20,
            low_end >> 20
        ));
    }
    ram.write(acpi_at, &tables)?;
    ram.write(smbios::AT, &smbios::build(ram.size()))?;

    // The kernel's segments, then its file.
    for s in &elf.segments {
        let at = kernel_phys + (s.vaddr - vmin);
        ram.write(at, &image.kernel[s.offset as usize..(s.offset + s.filesz) as usize])?;
    }
    ram.write(file_at, &image.kernel)?;
    let mut placed = Vec::new();
    let mut next = modules_at;
    for m in &image.modules {
        placed.push(next);
        next = (next + m.data.len()).next_multiple_of(PAGE);
    }
    let space = ram.slice_mut(modules_at, modules_len).ok_or("the modules' place is not RAM")?;
    read_modules(&image.modules, space)?;

    // Page tables.
    let pml4 = bump.take(PAGE, PAGE)?;
    let mut t = Tables { ram, bump: &mut bump, pml4 };
    let direct_top = t.ram.top().max(memory::HIGH_START).next_multiple_of(1 << 30);
    let mut pa = 0;
    while pa < direct_top {
        t.map_2m(HHDM + pa, pa, W | NX)?;
        pa += HUGE;
    }
    for s in &elf.segments {
        let first = s.vaddr & !(PAGE - 1);
        let last = (s.vaddr + s.memsz).next_multiple_of(PAGE);
        let flags = (if s.writable { W } else { 0 }) | (if s.executable { 0 } else { NX });
        let mut va = first;
        while va < last {
            t.map_4k(va, kernel_phys + (va - vmin), flags)?;
            va += PAGE;
        }
    }

    // GDT: null, 16-bit code and data, 32-bit code and data, 64-bit code
    // (0x28) and data (0x30), as Limine's.
    let gdt = words(&[
        0,
        0x0000_9a00_0000_ffff,
        0x0000_9200_0000_ffff,
        0x00cf_9a00_0000_ffff,
        0x00cf_9200_0000_ffff,
        0x00af_9b00_0000_ffff,
        0x00cf_9300_0000_ffff,
    ]);
    let gdt_at = put(ram, &mut bump, &gdt, 16)?;
    // RSP on a new stack, at a return address of 0.
    let stack = |bump: &mut Bump| Ok::<_, String>(HHDM + bump.take(STACK, 16)? + STACK - 8);
    let rsp = stack(&mut bump)?;

    // The memory map.
    let mut memmap: Vec<(u64, u64, Kind)> = vec![
        (0x1000, 0x9f000 - 0x1000, Kind::Usable),
        (0x9f000, smbios::AT - 0x9f000, Kind::Reserved),
        (smbios::AT, 0x10_0000 - smbios::AT, Kind::ReservedMapped),
        (0x10_0000, bump.end - 0x10_0000, Kind::BootloaderReclaimable),
        (acpi_at, acpi_end - acpi_at, Kind::AcpiReclaimable),
    ];
    if kernel_phys > acpi_end {
        memmap.push((acpi_end, kernel_phys - acpi_end, Kind::Usable));
    }
    memmap.push((kernel_phys, kernel_len, Kind::ExecutableAndModules));
    // The files, as Limine has those whose hash it checked: the kernel
    // keeps the ones it uses and takes the rest back.
    memmap.push((file_at, loaded_end - file_at, Kind::BootloaderReclaimable));
    memmap.push((loaded_end, low_end - loaded_end, Kind::Usable));
    if let Some(mode) = image.screen {
        memmap.push((screen::BASE, mode.bytes(), Kind::Framebuffer));
    }
    if ram.size() > memory::LOW_END {
        memmap.push((memory::HIGH_START, ram.size() - memory::LOW_END, Kind::Usable));
    }

    // The requests: scan the loaded image, 8-byte aligned.
    let mut report =
        Report { kernel_phys, kernel_virt: vmin, memmap: memmap.clone(), ..Default::default() };
    report.entry = Entry {
        rip: elf.entry,
        rsp,
        rdi: 0,
        // PE, MP, ET, NE, WP, PG.
        cr0: 0x8001_0033,
        cr3: pml4,
        // PAE.
        cr4: 0x20,
        // LME, LMA, NXE.
        efer: 0xd00,
        gdt_base: HHDM + gdt_at,
        gdt_limit: (gdt.len() - 1) as u16,
        code_selector: 0x28,
        data_selector: 0x30,
    };
    let image_bytes = ram.read(kernel_phys, kernel_len).ok_or("kernel outside RAM")?;
    let word = |at: usize| u64::from_le_bytes(image_bytes[at..at + 8].try_into().unwrap_or([0; 8]));
    let mut at = 0;
    while at + 32 <= image_bytes.len() {
        let phys = kernel_phys + at as u64;
        if word(at) == BASE_REVISION_MAGIC[0] && word(at + 8) == BASE_REVISION_MAGIC[1] {
            let wanted = word(at + 16);
            if wanted <= BASE_REVISION {
                // Supported: the third word zeroed, the second the
                // revision the kernel is loaded with.
                ram.write_u64(phys + 8, BASE_REVISION)?;
                ram.write_u64(phys + 16, 0)?;
            }
            at += 24;
            continue;
        }
        if word(at) != COMMON_MAGIC[0] || word(at + 8) != COMMON_MAGIC[1] {
            at += 8;
            continue;
        }
        let id = [word(at + 16), word(at + 24)];
        let response_at = phys + 40;
        let response = |name: &'static str,
                        body: Vec<u8>,
                        ram: &Ram,
                        bump: &mut Bump|
         -> Result<(u64, &'static str), String> {
            Ok((HHDM + put(ram, bump, &body, 8)?, name))
        };
        let answer = match id {
            BOOTLOADER_INFO => {
                let name = c_string(ram, &mut bump, "galavm")?;
                let version = c_string(ram, &mut bump, env!("CARGO_PKG_VERSION"))?;
                Some(response("bootloader info", words(&[0, name, version]), ram, &mut bump)?)
            }
            // X86Bios: no UEFI runtime services, as with Limine's BIOS boot.
            FIRMWARE_TYPE => Some(response("firmware type", words(&[0, 0]), ram, &mut bump)?),
            CMDLINE => {
                let s = c_string(ram, &mut bump, &image.cmdline)?;
                Some(response("command line", words(&[0, s]), ram, &mut bump)?)
            }
            HHDM_REQ => Some(response("HHDM", words(&[0, HHDM]), ram, &mut bump)?),
            MEMMAP => {
                let mut ptrs = Vec::new();
                for &(base, len, kind) in &memmap {
                    let e = put(ram, &mut bump, &words(&[base, len, kind as u64]), 8)?;
                    ptrs.push(HHDM + e);
                }
                let list = HHDM + put(ram, &mut bump, &words(&ptrs), 8)?;
                Some(response("memory map", words(&[0, ptrs.len() as u64, list]), ram, &mut bump)?)
            }
            EXECUTABLE_ADDRESS => Some(response(
                "executable address",
                words(&[0, kernel_phys, vmin]),
                ram,
                &mut bump,
            )?),
            MODULES => {
                let mut ptrs = Vec::new();
                for (m, &phys) in image.modules.iter().zip(&placed) {
                    ptrs.push(limine_file(ram, &mut bump, phys, m.data.len(), &m.path, &m.string)?);
                }
                let list = HHDM + put(ram, &mut bump, &words(&ptrs), 8)?;
                Some(response("modules", words(&[0, ptrs.len() as u64, list]), ram, &mut bump)?)
            }
            DATE_AT_BOOT => {
                Some(response("date at boot", words(&[0, image.unix_time as u64]), ram, &mut bump)?)
            }
            MP => {
                let mut list = Vec::new();
                for id in 0..cpus {
                    // processor_id and lapic_id (u32 each), reserved,
                    // goto_address, extra_argument.
                    let info = put(ram, &mut bump, &words(&[id | id << 32, 0, 0, 0]), 8)?;
                    list.push(HHDM + info);
                    if id != 0 {
                        let (rsp, rdi) = (stack(&mut bump)?, HHDM + info);
                        let entry = Entry { rip: 0, rsp, rdi, ..report.entry };
                        report.parked.push(Parked::at(entry, info + 16));
                    }
                }
                let list = HHDM + put(ram, &mut bump, &words(&list), 8)?;
                // revision, flags (u32) and bsp_lapic_id (u32), cpu_count, cpus.
                Some(response("MP", words(&[0, 0, cpus, list]), ram, &mut bump)?)
            }
            EXECUTABLE_FILE => {
                let f = limine_file(
                    ram,
                    &mut bump,
                    file_at,
                    image.kernel.len() as u64,
                    &image.kernel_path,
                    &image.cmdline,
                )?;
                Some(response("executable file", words(&[0, f]), ram, &mut bump)?)
            }
            RSDP => Some(response(
                "RSDP",
                words(&[0, HHDM + acpi_at + rsdp_off as u64]),
                ram,
                &mut bump,
            )?),
            // No 32-bit entry point.
            SMBIOS => Some(response("SMBIOS", words(&[0, 0, HHDM + smbios::AT]), ram, &mut bump)?),
            FRAMEBUFFER => match image.screen {
                Some(mode) => {
                    // address, width, height, pitch; bpp 32 (u16), memory
                    // model 1 (RGB), red, green and blue as (size, shift):
                    // 0x00RRGGBB; no EDID.
                    let fb = words(&[
                        HHDM + screen::BASE,
                        u64::from(mode.width),
                        u64::from(mode.height),
                        mode.pitch(),
                        u64::from_le_bytes([32, 0, 1, 8, 16, 8, 8, 8]),
                        0,
                        0,
                        0,
                    ]);
                    let fb = HHDM + put(ram, &mut bump, &fb, 8)?;
                    let list = HHDM + put(ram, &mut bump, &words(&[fb]), 8)?;
                    Some(response("framebuffer", words(&[0, 1, list]), ram, &mut bump)?)
                }
                None => None,
            },
            _ => None,
        };
        match answer {
            Some((ptr, name)) => {
                ram.write_u64(response_at, ptr)?;
                report.answered.push(name);
            }
            None => report.unanswered.push(id),
        }
        at += 48;
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0xffff_ffff_8000_0000;

    /// An ELF64 executable of two segments at BASE: code (read/execute,
    /// one page) and data (read/write) holding a base revision tag and
    /// the requests named, each 48 bytes (the MP request 56).
    fn kernel(requests: &[[u64; 2]]) -> (Vec<u8>, Vec<u64>) {
        let mut data = words(&[BASE_REVISION_MAGIC[0], BASE_REVISION_MAGIC[1], BASE_REVISION]);
        let mut at = Vec::new();
        for id in requests {
            at.push(BASE + 0x1000 + data.len() as u64);
            data.extend(words(&[COMMON_MAGIC[0], COMMON_MAGIC[1], id[0], id[1], 0, 0]));
            if *id == MP {
                data.extend(words(&[0]));
            }
        }
        let code = vec![0xf4u8; 0x1000]; // hlt
        let mut f = vec![0u8; 0x1000];
        f[..4].copy_from_slice(b"\x7fELF");
        f[4] = 2;
        f[5] = 1;
        f[6] = 1;
        f[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        f[18..20].copy_from_slice(&62u16.to_le_bytes());
        f[24..32].copy_from_slice(&BASE.to_le_bytes());
        f[32..40].copy_from_slice(&64u64.to_le_bytes());
        f[54..56].copy_from_slice(&56u16.to_le_bytes());
        f[56..58].copy_from_slice(&2u16.to_le_bytes());
        let ph =
            |f: &mut Vec<u8>, i: usize, flags: u32, off: u64, va: u64, filesz: u64, memsz: u64| {
                let h = 64 + i * 56;
                f[h..h + 4].copy_from_slice(&1u32.to_le_bytes());
                f[h + 4..h + 8].copy_from_slice(&flags.to_le_bytes());
                f[h + 8..h + 16].copy_from_slice(&off.to_le_bytes());
                f[h + 16..h + 24].copy_from_slice(&va.to_le_bytes());
                f[h + 32..h + 40].copy_from_slice(&filesz.to_le_bytes());
                f[h + 40..h + 48].copy_from_slice(&memsz.to_le_bytes());
            };
        ph(&mut f, 0, 5, 0x1000, BASE, 0x1000, 0x1000);
        ph(&mut f, 1, 6, 0x2000, BASE + 0x1000, data.len() as u64, 0x3000);
        f.extend_from_slice(&code);
        f.extend_from_slice(&data);
        (f, at)
    }

    fn image(kernel: Vec<u8>) -> Image {
        Image {
            kernel,
            kernel_path: "/boot/kernel".into(),
            cmdline: "qemu_exit run=hello.exe noscreen".into(),
            modules: vec![
                Module {
                    path: "/boot/hello.exe".into(),
                    string: String::new(),
                    data: Data::Bytes(b"MZhello".to_vec()),
                },
                Module {
                    path: "/boot/gala.manifest".into(),
                    string: "manifest".into(),
                    data: Data::Bytes(vec![7; 5000]),
                },
            ],
            unix_time: 1_797_157_230,
            screen: None,
            cpus: 1,
        }
    }

    /// The response the request at `va` points to, as guest-physical.
    fn response(ram: &Ram, r: &Report, va: u64) -> u64 {
        let ptr = ram.read_u64(r.kernel_phys + (va - BASE) + 40).unwrap();
        assert!(ptr >= HHDM, "request at {va:#x} unanswered");
        ptr - HHDM
    }

    fn c_str(ram: &Ram, virt: u64) -> String {
        let b = ram.read(virt - HHDM, 256).unwrap();
        String::from_utf8(b[..b.iter().position(|&c| c == 0).unwrap()].to_vec()).unwrap()
    }

    #[test]
    fn answers_requests_and_maps_the_kernel() {
        let ids = [HHDM_REQ, MEMMAP, MODULES, CMDLINE, MP, RSDP, EXECUTABLE_ADDRESS, [1, 2]];
        let (elf, at) = kernel(&ids);
        let mut ram = Ram::zeroed(256 << 20);
        let r = load(&mut ram, &image(elf)).unwrap();
        assert_eq!(r.unanswered, vec![[1, 2]]);
        // The base revision: supported (third word 0), loaded with 6.
        let tag = r.kernel_phys + 0x1000;
        assert_eq!(ram.read_u64(tag + 8), Some(BASE_REVISION));
        assert_eq!(ram.read_u64(tag + 16), Some(0));

        let h = response(&ram, &r, at[0]);
        assert_eq!(ram.read_u64(h + 8), Some(HHDM));

        // The memory map: sorted, disjoint, page-aligned, the kernel's
        // region and the bootloader's as their kinds.
        let m = response(&ram, &r, at[1]);
        let count = ram.read_u64(m + 8).unwrap();
        let list = ram.read_u64(m + 16).unwrap() - HHDM;
        let mut last_end = 0;
        let mut kinds = Vec::new();
        for i in 0..count {
            let e = ram.read_u64(list + i * 8).unwrap() - HHDM;
            let (base, len, kind) = (
                ram.read_u64(e).unwrap(),
                ram.read_u64(e + 8).unwrap(),
                ram.read_u64(e + 16).unwrap(),
            );
            assert!(base >= last_end && base % PAGE == 0 && len % PAGE == 0, "{base:#x}+{len:#x}");
            last_end = base + len;
            kinds.push(kind);
            if kind == Kind::ExecutableAndModules as u64 {
                assert_eq!(base, r.kernel_phys);
            }
        }
        assert_eq!(last_end, 256 << 20);
        for k in [
            Kind::Usable,
            Kind::BootloaderReclaimable,
            Kind::AcpiReclaimable,
            Kind::ExecutableAndModules,
        ] {
            assert!(kinds.contains(&(k as u64)), "{k:?}");
        }

        // The modules: their bytes, paths and strings.
        let mods = response(&ram, &r, at[2]);
        assert_eq!(ram.read_u64(mods + 8), Some(2));
        let list = ram.read_u64(mods + 16).unwrap() - HHDM;
        let f = ram.read_u64(list + 8).unwrap() - HHDM;
        let (addr, size) = (ram.read_u64(f + 8).unwrap(), ram.read_u64(f + 16).unwrap());
        assert_eq!(ram.read(addr - HHDM, size).unwrap(), vec![7; 5000]);
        let (path, string) = (ram.read_u64(f + 24).unwrap(), ram.read_u64(f + 32).unwrap());
        assert_eq!(c_str(&ram, path), "/boot/gala.manifest");
        assert_eq!(c_str(&ram, string), "manifest");

        let c = response(&ram, &r, at[3]);
        let cmd = ram.read_u64(c + 8).unwrap();
        assert_eq!(c_str(&ram, cmd), "qemu_exit run=hello.exe noscreen");

        // MP: one processor, the BSP (APIC id 0).
        let mp = response(&ram, &r, at[4]);
        assert_eq!(ram.read_u64(mp + 8), Some(0)); // flags, bsp_lapic_id
        assert_eq!(ram.read_u64(mp + 16), Some(1));
        assert_eq!(r.parked, []);

        // The RSDP, HHDM-virtual, where the kernel's parser reads it.
        let rsdp = response(&ram, &r, at[5]);
        let rsdp = ram.read_u64(rsdp + 8).unwrap() - HHDM;
        assert_eq!(ram.read(rsdp, 8).unwrap(), b"RSD PTR ");
        #[cfg(target_os = "linux")]
        assert!(kernel::boot::acpi::parse_rsdp(&ram.read(rsdp, 36).unwrap()).is_ok());

        let ea = response(&ram, &r, at[6]);
        assert_eq!(ram.read_u64(ea + 8), Some(r.kernel_phys));
        assert_eq!(ram.read_u64(ea + 16), Some(BASE));

        // The page tables: the kernel's code executable and read-only,
        // its data writable and not executable, its bss mapped; the
        // direct map over RAM and the APIC's page; the stack and GDT.
        let cr3 = r.entry.cr3;
        assert_eq!(translate(&ram, cr3, BASE + 5), Some((r.kernel_phys + 5, false, true)));
        assert_eq!(
            translate(&ram, cr3, BASE + 0x1008),
            Some((r.kernel_phys + 0x1008, true, false))
        );
        assert!(translate(&ram, cr3, BASE + 0x3fff).is_some());
        assert!(translate(&ram, cr3, BASE + 0x4000).is_none());
        assert_eq!(translate(&ram, cr3, HHDM + 0x1234_5678), Some((0x1234_5678, true, false)));
        assert_eq!(translate(&ram, cr3, HHDM + 0xfee0_0000), Some((0xfee0_0000, true, false)));
        let stack = translate(&ram, cr3, r.entry.rsp).unwrap().0;
        assert_eq!(ram.read_u64(stack), Some(0));
        assert_eq!(r.entry.rsp % 16, 8);
        let gdt = translate(&ram, cr3, r.entry.gdt_base).unwrap().0;
        assert_eq!(ram.read_u64(gdt + 0x28), Some(0x00af_9b00_0000_ffff));
        assert_eq!(r.entry.rip, BASE);
    }

    /// Each further processor waits for its own word, then goes where the
    /// kernel wrote, with its structure as its argument, on its own stack.
    #[test]
    fn processors_are_parked() {
        let (elf, at) = kernel(&[MP]);
        let mut ram = Ram::zeroed(64 << 20);
        let r = load(&mut ram, &Image { cpus: 4, ..image(elf) }).unwrap();
        let mp = response(&ram, &r, at[0]);
        assert_eq!(ram.read_u64(mp + 16), Some(4));
        let list = ram.read_u64(mp + 24).unwrap() - HHDM;
        let infos: Vec<u64> = (0..4).map(|i| ram.read_u64(list + i * 8).unwrap()).collect();
        for (id, info) in (0..).zip(&infos) {
            let fields: Vec<_> = (0..4).map(|w| ram.read_u64(info - HHDM + w * 8)).collect();
            assert_eq!(fields, [id | id << 32, 0, 0, 0].map(Some), "processor {id}");
        }
        assert_eq!(r.parked.len(), 3);
        assert!(r.parked.iter().all(|p| p.sent(&ram).is_none()));
        ram.write_u64(infos[2] - HHDM + 16, BASE + 0x40).unwrap();
        assert!(r.parked[0].sent(&ram).is_none() && r.parked[2].sent(&ram).is_none());
        let e = r.parked[1].sent(&ram).unwrap();
        assert_eq!((e.rip, e.rdi), (BASE + 0x40, infos[2]));
        assert_eq!(Entry { rip: BASE, rsp: r.entry.rsp, rdi: 0, ..e }, r.entry);
        // 64 KiB of stack each, no two the same, a return address of 0.
        let mut stacks: Vec<u64> = r.parked.iter().map(|p| p.entry.rsp).collect();
        stacks.push(r.entry.rsp);
        stacks.sort();
        assert!(stacks.windows(2).all(|s| s[1] - s[0] >= STACK), "{stacks:x?}");
        for rsp in stacks {
            assert_eq!((rsp % 16, ram.read_u64(rsp - HHDM)), (8, Some(0)));
        }
    }

    /// Each module in its own pages, whatever order they are read in, and a
    /// file that is not the one the config names refused.
    #[test]
    fn modules_are_read_into_their_places() {
        let dir = std::env::temp_dir().join(format!("galavm-modules-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("boot")).unwrap();
        let sizes = [5000, 0, 1, 4096, 700_000, 12];
        let module = |i: usize, hash: Option<String>| {
            let bytes = vec![i as u8 + 1; sizes[i]];
            let path = format!("/boot/{i}");
            std::fs::write(dir.join(&path[1..]), &bytes).unwrap();
            let hash = Some(hash.unwrap_or(crate::blake2b::hex(&bytes)));
            let file = config::FileRef { path: path.clone(), hash };
            let data = Data::File(config::Source::new(&dir, &file, true).unwrap());
            Module { path, string: String::new(), data }
        };
        let mut modules: Vec<Module> = (0..sizes.len()).map(|i| module(i, None)).collect();
        let mut space = vec![0; 180 * PAGE as usize];
        read_modules(&modules, &mut space).unwrap();
        let mut at = 0;
        for (i, &len) in sizes.iter().enumerate() {
            let next = at + len.next_multiple_of(PAGE as usize);
            assert!(space[at..at + len].iter().all(|&b| b == i as u8 + 1), "module {i}");
            assert!(space[at + len..next].iter().all(|&b| b == 0), "after module {i}");
            at = next;
        }
        modules.push(module(2, Some("00".repeat(64))));
        assert!(read_modules(&modules, &mut space).unwrap_err().contains("/boot/2"));
        assert!(read_modules(&modules, &mut space[..4096]).unwrap_err().contains("no room"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn ram_above_the_hole() {
        let (elf, _) = kernel(&[MEMMAP]);
        let mut ram = Ram::zeroed(memory::LOW_END + (64 << 20));
        let r = load(&mut ram, &image(elf)).unwrap();
        let last = *r.memmap.last().unwrap();
        assert_eq!(last, (memory::HIGH_START, 64 << 20, Kind::Usable));
        assert_eq!(
            translate(&ram, r.entry.cr3, HHDM + memory::HIGH_START + 8),
            Some((memory::HIGH_START + 8, true, false))
        );
    }

    /// The framebuffer as the kernel reads it (`kernel::boot::limine`),
    /// its memory in the map and reached through the direct map.
    #[test]
    fn a_screen() {
        let (elf, at) = kernel(&[FRAMEBUFFER, MEMMAP]);
        let mut img = image(elf);
        img.screen = Some(Mode { width: 1280, height: 800 });
        let mut ram = Ram::zeroed(memory::LOW_END + (64 << 20));
        let r = load(&mut ram, &img).unwrap();
        assert!(r.unanswered.is_empty());
        let n = r.memmap.len();
        assert_eq!(r.memmap[n - 2], (screen::BASE, 4_096_000, Kind::Framebuffer));
        assert_eq!(r.memmap[n - 1].0, memory::HIGH_START);
        let f = response(&ram, &r, at[0]);
        assert_eq!(ram.read_u64(f + 8), Some(1));
        let list = ram.read_u64(f + 16).unwrap() - HHDM;
        let fb = ram.read_u64(list).unwrap() - HHDM;
        let field = |ram: &Ram, i: u64| ram.read_u64(fb + i * 8).unwrap();
        assert_eq!(field(&ram, 0), HHDM + screen::BASE);
        assert_eq!([1, 2, 3].map(|i| field(&ram, i)), [1280, 800, 5120]);
        // bpp, memory model, then (size, shift) of red, green and blue.
        assert_eq!(ram.read(fb + 32, 9).unwrap(), [32, 0, 1, 8, 16, 8, 8, 8, 0]);
        assert_eq!(
            translate(&ram, r.entry.cr3, HHDM + screen::BASE + 8),
            Some((screen::BASE + 8, true, false))
        );
    }

    #[test]
    fn refuses_a_machine_too_small() {
        let (elf, _) = kernel(&[]);
        let mut img = image(elf);
        img.modules.push(Module {
            path: "/boot/big".into(),
            string: String::new(),
            data: Data::Bytes(vec![0; 60 << 20]),
        });
        let mut ram = Ram::zeroed(64 << 20);
        assert!(load(&mut ram, &img).unwrap_err().contains("need"));
    }

    /// gala's own kernel, when it has been built: every request it makes
    /// but the framebuffer and UEFI's (its system table and memory
    /// map: galavm is no UEFI firmware) is answered.
    #[test]
    fn answers_the_kernels_requests() {
        let path =
            concat!(env!("CARGO_MANIFEST_DIR"), "/../target/x86_64-unknown-none/debug/kernel");
        let Ok(elf) = std::fs::read(path) else {
            eprintln!("skipped: no {path} (cargo xtask build makes it)");
            return;
        };
        let mut ram = Ram::zeroed(512 << 20);
        let r = load(&mut ram, &image(elf)).unwrap();
        assert_eq!(r.answered.len(), 12, "{:?}", r.answered);
        let efi_system_table = [0x5ceba5163eaaf6d6, 0x0a6981610cf65fcc];
        let efi_memmap = [0x7df62a431d6872d5, 0xa4fcdfb3e57306c8];
        assert_eq!(r.unanswered, vec![FRAMEBUFFER, efi_system_table, efi_memmap]);
    }
}
