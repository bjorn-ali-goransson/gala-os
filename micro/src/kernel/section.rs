//! Sections: memory with a handle, from the page file (here: the pool), a
//! file or an image. Their contents are `mem`'s stores.

use super::*;
use crate::mem::Use;

const SEC_FILE: u32 = 0x80_0000;
const SEC_IMAGE: u32 = 0x100_0000;
const SEC_COMMIT: u32 = 0x800_0000;

const SECTION_QUERY: u32 = 1;
const SECTION_MAP_WRITE: u32 = 2;
const SECTION_MAP_READ: u32 = 4;
const SECTION_MAP_EXECUTE: u32 = 8;

const MEM_TOP_DOWN: u32 = 0x10_0000;

#[derive(Clone, Copy)]
pub(super) struct Section {
    pub store: u8,
    protect: u8,
    /// SEC_FILE or SEC_IMAGE, or 0 for the page file's.
    kind: u32,
    size: u32,
}

pub(super) const ANY: Body = Body::Section(Section { store: 0, protect: 0, kind: 0, size: 0 });

impl Section {
    /// What it holds its store as.
    pub fn hold(&self) -> Use {
        if self.kind == SEC_IMAGE { Use::Image } else { Use::Data(self.size) }
    }
}

impl<P: Platform> Kernel<'_, P> {
    /// NtCreateSection(out, access, attributes, size, protection,
    /// allocation attributes, file).
    #[inline(never)]
    pub(super) fn create_section(&mut self, a: [u64; 4], rsp: u64) -> Call<()> {
        let [out, access, attributes, size_at] = a;
        let protect = self.arg(rsp, 4)? as u32;
        let kind = self.arg(rsp, 5)? as u32;
        let file = self.arg(rsp, 6)?;
        let size = if size_at == 0 { None } else { Some(self.get_u64(size_at)?) };
        if kind & (SEC_IMAGE | SEC_COMMIT) == 0 || kind & !(SEC_IMAGE | SEC_COMMIT | SEC_FILE) != 0
        {
            if kind & !SEC_FILE == 0 {
                return Err(STATUS_INVALID_PARAMETER_6);
            }
            self.gap("a section that is reserved, or of large or uncached pages");
            return Err(STATUS_NOT_SUPPORTED);
        }
        let section = if kind & SEC_IMAGE != 0 {
            self.image_section(file)?
        } else if file != 0 {
            self.file_section(file, size.unwrap_or(0), protect)?
        } else {
            let size =
                size.filter(|&s| s != 0 && s >> 63 == 0).ok_or(STATUS_INVALID_PARAMETER_4)?;
            let size = u32::try_from(size).map_err(|_| STATUS_SECTION_TOO_BIG)?;
            mem::view_allowed(protect, protect)?;
            let store = self.space.new_store(&[], size, Use::Data(size));
            let store = store.ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
            Section { store, protect: protect as u8, kind: 0, size }
        };
        self.create(out, access as u32, attributes, Body::Section(section))
    }

    /// A section of a file's bytes; one larger than the file makes the file
    /// larger.
    fn file_section(&mut self, file: u64, size: u64, protect: u32) -> Call<Section> {
        let (open, access) = self.open_of(file, 0)?;
        let store = self.files.store_of(open).ok_or(STATUS_INVALID_FILE_FOR_SECTION)?;
        mem::view_allowed(protect, protect)?;
        let mut need = file::READ_DATA;
        if protect & 0x44 != 0 {
            need |= file::WRITE_DATA;
        }
        if protect & 0xf0 != 0 {
            need |= file::EXECUTE;
        }
        if access & need != need {
            return Err(STATUS_ACCESS_DENIED);
        }
        let there = self.space.store_size(store);
        let size = if size == 0 { there.into() } else { size };
        if size == 0 {
            return Err(STATUS_MAPPED_FILE_SIZE_ZERO);
        }
        let size = u32::try_from(size).map_err(|_| STATUS_SECTION_TOO_BIG)?;
        if size > there {
            if access & file::WRITE_DATA == 0 {
                return Err(STATUS_SECTION_TOO_BIG);
            }
            self.resize(open, size.into())?;
        }
        let section = Section { store, protect: protect as u8, kind: SEC_FILE, size };
        self.space.hold(store, section.hold());
        Ok(section)
    }

    fn image_section(&mut self, file: u64) -> Call<Section> {
        if file == 0 {
            return Err(STATUS_INVALID_FILE_FOR_SECTION);
        }
        let (open, access) = self.open_of(file, 0)?;
        let store = self.files.store_of(open).ok_or(STATUS_INVALID_FILE_FOR_SECTION)?;
        if access & file::READ_DATA == 0 {
            return Err(STATUS_ACCESS_DENIED);
        }
        let size = self.space.check_image(store)?;
        self.space.hold(store, Use::Image);
        Ok(Section { store, protect: 0x80, kind: SEC_IMAGE, size })
    }

    /// NtMapViewOfSection(section, process, base, zero bits, commit,
    /// offset, size, inherit, allocation type, protection).
    #[inline(never)]
    pub(super) fn map_view(&mut self, a: [u64; 4], rsp: u64) -> Call<()> {
        let [section, process, base_at, _] = a;
        let (offset_at, size_at) = (self.arg(rsp, 5)?, self.arg(rsp, 6)?);
        let (kind, protect) = (self.arg(rsp, 8)? as u32, self.arg(rsp, 9)? as u32);
        self.own_process(process)?;
        if base_at == 0 || size_at == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        mem::view_allowed(protect, protect)?;
        // To map for writing takes no right to read, though the view can be
        // read; one with PAGE_NOACCESS takes it.
        let mut need = match protect & 0xff {
            0x04 | 0x40 => SECTION_MAP_WRITE,
            0x10 => 0,
            _ => SECTION_MAP_READ,
        };
        if protect & 0xf0 != 0 {
            need |= SECTION_MAP_EXECUTE;
        }
        let (_, Body::Section(s)) = self.body(section, need)? else {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        };
        if kind & !MEM_TOP_DOWN != 0 {
            self.gap("a view that is reserved or of large pages");
            return Err(STATUS_NOT_SUPPORTED);
        }
        let base = self.get_u64(base_at)?;
        let offset = if offset_at == 0 { 0 } else { self.get_u64(offset_at)? };
        let size = self.get_u64(size_at)?;
        let view = if s.kind == SEC_IMAGE {
            self.space.map_image(s.store, base)?
        } else {
            mem::view_allowed(protect, s.protect.into())?;
            if !offset.is_multiple_of(0x1_0000) {
                return Err(STATUS_MAPPED_ALIGNMENT);
            }
            // What is left of the section; a view may take all of its last
            // page.
            let left = u64::from(s.size).saturating_sub(offset);
            if left == 0 || size > left.next_multiple_of(PAGE as u64) {
                return Err(STATUS_INVALID_VIEW_SIZE);
            }
            let size = if size == 0 { left } else { size.min(left) };
            self.space.map_data(s.store, base, offset as u32, size as u32, protect)?
        };
        let written = self
            .put(base_at, &view.base.to_le_bytes())
            .and_then(|()| self.put(size_at, &view.size.to_le_bytes()));
        if let Err(e) = written {
            self.space.unmap_view(view.base)?;
            return Err(e);
        }
        if view.status == STATUS_SUCCESS { Ok(()) } else { Err(view.status) }
    }

    /// NtQuerySection(section, class, out, length, returned).
    #[inline(never)]
    pub(super) fn query_section(&mut self, a: [u64; 4], rsp: u64) -> Call<()> {
        let returned = self.arg(rsp, 4)?;
        let [section, class, out, room] = a;
        let (_, Body::Section(s)) = self.body(section, SECTION_QUERY)? else {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        };
        if class as u32 != 0 {
            return self.no_class(0x51, class as u32, "a section information class");
        }
        // SECTION_BASIC_INFORMATION.
        let kind = if s.kind == SEC_IMAGE { SEC_IMAGE } else { SEC_COMMIT | s.kind };
        let mut b = [0u8; 24];
        b[8..12].copy_from_slice(&kind.to_le_bytes());
        b[16..24].copy_from_slice(&u64::from(s.size).to_le_bytes());
        self.put_if(returned, &24u32.to_le_bytes())?;
        if room < 24 {
            return Err(STATUS_INFO_LENGTH_MISMATCH);
        }
        self.put(out, &b)
    }

    /// NtQueryVirtualMemory's other classes.
    pub(super) fn memory_info(&mut self, at: u64, class: u32, to: [u64; 3]) -> Call<()> {
        let [out, room, returned] = to;
        // MemoryMappedFilenameInformation.
        if class != 2 {
            return self.no_class(0x23, class, "a memory information class");
        }
        let mut text = names::Text::EMPTY;
        let store = self.space.mapped(at).ok_or(STATUS_INVALID_ADDRESS)?;
        self.files.path_of_store(store, &mut text).ok_or(STATUS_FILE_INVALID)??;
        let length = 18 + 2 * text.units().len() as u64;
        self.put_if(returned, &length.to_le_bytes())?;
        if room < length {
            return Err(STATUS_BUFFER_OVERFLOW);
        }
        self.string(out, room, &text)
    }

    /// The open file of a handle, and the handle's access.
    pub(super) fn open_of(&self, handle: u64, need: u32) -> Call<(u8, u32)> {
        let h = self.handle(handle)?;
        let Body::File(open) = self.objects[usize::from(h.object())].body else {
            return Err(STATUS_OBJECT_TYPE_MISMATCH);
        };
        if h.access() & need != need {
            return Err(STATUS_ACCESS_DENIED);
        }
        Ok((open, h.access()))
    }
}

const _: () = assert!(size_of::<Section>() <= 12);
