//! A DLL next to the program: the loader's part Windows does in ntdll.
//!
//! The one DLL stays in flash like the program and answers to every name
//! the program imports from that `Dll::names` lists. It has an address of
//! its own, so that nothing is relocated: only the program's import table
//! and thread-local block take RAM.
//!
//! As on Windows, a program that imports a DLL or a function that is not
//! there does not start. Everything missing is said first.

use super::*;

/// A DLL in flash and the names it answers to, in lower case.
#[derive(Clone, Copy)]
pub struct Dll<'a> {
    pub names: &'a [&'a str],
    pub file: &'a [u8],
}

/// The one gala micro comes with (user/micro_kernel32), and all it stands
/// for.
pub const KERNEL32: Dll<'static> = Dll {
    names: NAMES,
    #[cfg(not(feature = "graphics"))]
    file: include_bytes!("../../dlls/kernel32.dll"),
    // The same with windows.
    #[cfg(feature = "graphics")]
    file: include_bytes!("../../dlls/windows.dll"),
};
const NAMES: &[&str] = &[
    "kernel32.dll",
    "ntdll.dll",
    "api-ms-win-core-synch-l1-2-0.dll",
    "api-ms-win-crt-convert-l1-1-0.dll",
    "api-ms-win-crt-environment-l1-1-0.dll",
    "api-ms-win-crt-heap-l1-1-0.dll",
    "api-ms-win-crt-locale-l1-1-0.dll",
    "api-ms-win-crt-math-l1-1-0.dll",
    "api-ms-win-crt-private-l1-1-0.dll",
    "api-ms-win-crt-runtime-l1-1-0.dll",
    "api-ms-win-crt-stdio-l1-1-0.dll",
    "api-ms-win-crt-string-l1-1-0.dll",
    "api-ms-win-crt-time-l1-1-0.dll",
    "api-ms-win-crt-utility-l1-1-0.dll",
    #[cfg(feature = "graphics")]
    "vcruntime140.dll",
    #[cfg(feature = "graphics")]
    "user32.dll",
    #[cfg(feature = "graphics")]
    "gdi32.dll",
    #[cfg(feature = "graphics")]
    "comdlg32.dll",
    #[cfg(feature = "graphics")]
    "comctl32.dll",
];
/// comctl32.dll's functions that programs import by number: its import
/// library has no names for them.
const COMCTL32: &[(u64, &[u8])] =
    if cfg!(feature = "graphics") { &[(17, b"InitCommonControls")] } else { &[] };

const MAX_DLLS: u32 = 32;
const MAX_IMPORTS: u32 = 1024;
const DAMAGED: &str = "its import table is damaged";
const FULL: &str = "no memory for its imports";
/// Past the TEB's documented end: the thread's TLS array and block.
const TLS_ARRAY: u64 = 0x1900;
const TLS_BLOCK: u64 = 0x1910;

/// A name in the program's memory.
struct Name {
    bytes: [u8; 64],
    len: usize,
}

impl Name {
    fn text(&self) -> &str {
        core::str::from_utf8(&self.bytes[..self.len]).unwrap_or("?")
    }
}

impl<'a, P: Platform> Kernel<'a, P> {
    /// Gives the program a DLL to import from.
    pub fn dll(&mut self, dll: Dll<'a>) -> &mut Self {
        self.dll = Some(dll);
        self
    }

    fn read_name(&mut self, at: u64) -> Result<Name, &'static str> {
        let mut name = Name { bytes: [0; 64], len: 0 };
        for n in 0..name.bytes.len() {
            let [b] = self.get(at.wrapping_add(n as u64)).map_err(|_| DAMAGED)?;
            if b == 0 {
                name.len = n;
                return Ok(name);
            }
            name.bytes[n] = b;
        }
        Err("an import's name is too long")
    }

    /// Maps the DLL and fills the program's import table: where the first
    /// thread starts, if the DLL wants it first.
    pub(super) fn bind(&mut self, program: &Image<'a>) -> Result<Option<u64>, Refusal> {
        let Some(table) = program.directory(1) else { return Ok(None) };
        let no_dll = Refusal(STATUS_DLL_NOT_FOUND, "it imports DLLs, and there is none");
        let dll = self.dll.ok_or(no_dll)?;
        let mut image = Image::parse(dll.file)?;
        if image.directory(1).is_some() {
            return Err("the DLL has imports of its own".into());
        }
        let view = self.space.map_image(self.dll_store, 0);
        image.base = view.map_err(|_| "the DLL does not fit the address space")?.base;
        let base = program.base;
        let word = |k: &mut Self, at: u32| -> Result<u32, &'static str> {
            k.get(base + u64::from(at)).map(u32::from_le_bytes).map_err(|_| DAMAGED)
        };
        let (mut dlls, mut functions) = (0, 0);
        for n in 0..=MAX_DLLS {
            let at = table.checked_add(20 * n).ok_or(DAMAGED)?;
            let field = |k: &mut Self, f: u32| word(k, at.checked_add(f).ok_or(DAMAGED)?);
            let (names, name, slots) = (field(self, 0)?, field(self, 12)?, field(self, 16)?);
            if name == 0 || slots == 0 {
                break;
            }
            if n == MAX_DLLS {
                return Err("it imports too many DLLs".into());
            }
            let from = self.read_name(base + u64::from(name))?;
            if !dll.names.iter().any(|d| d.eq_ignore_ascii_case(from.text())) {
                log!(self, "gap: no {}", from.text());
                dlls += 1;
                continue;
            }
            let names = if names == 0 { slots } else { names };
            functions += self.bind_dll(base, [names, slots], &image, &from)?;
        }
        self.gaps += dlls + functions;
        if dlls > 0 {
            return Err(Refusal(STATUS_DLL_NOT_FOUND, "a DLL is missing"));
        }
        if functions > 0 {
            return Err(Refusal(STATUS_ENTRYPOINT_NOT_FOUND, "functions are missing"));
        }
        let thunk = image.export(b"BaseThreadInitThunk").filter(|&at| at < image.size);
        Ok(thunk.map(|at| image.base + u64::from(at)))
    }

    /// How many functions are missing.
    fn bind_dll(
        &mut self,
        base: u64,
        [names, slots]: [u32; 2],
        image: &Image<'a>,
        from: &Name,
    ) -> Result<u32, &'static str> {
        let thunk = |k: &mut Self, table: u32, n: u32| -> Result<u64, &'static str> {
            k.get_u64(base + u64::from(table) + 8 * u64::from(n)).map_err(|_| DAMAGED)
        };
        let mut count = 0;
        while thunk(self, names, count)? != 0 {
            count += 1;
            if count > MAX_IMPORTS {
                return Err("it imports too many functions");
            }
        }
        if count == 0 {
            return Ok(0);
        }
        let mut missing = 0;
        let (at, size) = (base + u64::from(slots), 8 * u64::from(count));
        let (start, whole, old) = self.space.protect(at, size, 4).map_err(|_| DAMAGED)?;
        for n in 0..count {
            let entry = thunk(self, names, n)?;
            // Bit 63: by ordinal.
            let name = match u32::try_from(entry) {
                Ok(rva) => Some(self.read_name(base + u64::from(rva) + 2)?),
                Err(_) => None,
            };
            let number = entry & 0xffff;
            let known = COMCTL32.iter().find(|(n, _)| *n == number);
            let known = known.filter(|_| from.text().eq_ignore_ascii_case("comctl32.dll"));
            let export = match &name {
                Some(name) => image.export(&name.bytes[..name.len]),
                None => known.and_then(|(_, name)| image.export(name)),
            };
            let Some(export) = export.filter(|&at| at < image.size) else {
                missing += 1;
                match &name {
                    Some(name) => {
                        log!(self, "gap: no {}!{}", from.text(), name.text());
                    }
                    None => {
                        log!(self, "gap: no {}!#{number}", from.text());
                    }
                }
                continue;
            };
            let value = image.base + u64::from(export);
            self.put(at + 8 * u64::from(n), &value.to_le_bytes()).map_err(|_| FULL)?;
        }
        let _ = self.space.protect(start, whole, old);
        Ok(missing)
    }

    /// The program's thread-local block for the thread of `teb` ("The .tls
    /// Section"), in the TEB's second page.
    pub(super) fn thread_locals(&mut self, program: &Image<'a>, teb: u64) -> Call<()> {
        const BAD: u32 = STATUS_INVALID_IMAGE_FORMAT;
        let Some(directory) = program.directory(9) else { return Ok(()) };
        let mut d = [0u64; 4];
        for (n, v) in (0..).zip(&mut d) {
            *v = self.get_u64(program.base + u64::from(directory) + 8 * n)?;
        }
        let zeros: [u8; 4] = self.get(program.base + u64::from(directory) + 32)?;
        let [start, end, index, _] = d;
        let length = end.checked_sub(start).ok_or(BAD)?;
        let whole = length.checked_add(u32::from_le_bytes(zeros).into()).ok_or(BAD)?;
        if whole > TEB_SIZE - TLS_BLOCK {
            self.gap("thread-local variables of more than a kilobyte");
            return Err(STATUS_NOT_SUPPORTED);
        }
        for n in 0..length {
            let b: [u8; 1] = self.get(start.wrapping_add(n))?;
            if b != [0] {
                self.put(teb + TLS_BLOCK + n, &b)?;
            }
        }
        self.put(teb + TLS_ARRAY, &(teb + TLS_BLOCK).to_le_bytes())?;
        self.put(teb + 0x58, &(teb + TLS_ARRAY).to_le_bytes())?;
        // The index is 0, which the program's memory mostly says already.
        if self.get::<4>(index)? != [0; 4] {
            self.put(index, &[0; 4])?;
        }
        Ok(())
    }
}
