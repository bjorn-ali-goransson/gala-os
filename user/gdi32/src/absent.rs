//! gdi32 functions gala has no use for yet, as real exports (Chromium's
//! chrome.dll resolves its gdi32 delay imports with GetProcAddress, which
//! does not return `gala_stubs` stubs). Each fails the way its
//! documentation gives for failure, sets ERROR_NOT_SUPPORTED and reports
//! itself to the ledger (`gdi32.dll!<name>`, "unsupported"):
//!
//! - Paths (BeginPath .. WidenPath, PolyBezierTo, SetMiterLimit,
//!   SetArcDirection): FALSE (0 for SetArcDirection). Drawing is direct;
//!   no path is recorded.
//! - Enhanced metafiles: creation and loading give NULL, playing and the
//!   queries FALSE or 0.
//! - Printing (StartDocW .. CancelDC, SetAbortProc): no DC is a printer
//!   DC: SP_ERROR (-1) for the documents and pages, FALSE for CancelDC.
//! - GetICMProfileW (no colour profiles): FALSE. EnumFontFamiliesExA:
//!   0 (no callback; the W version enumerates).
//! - ExtEscape: 0, "escape not implemented", as documented; GdiComment
//!   (no metafile DC to record it in): FALSE.
//! - GetGlyphOutlineA/W (no glyph outlines or bitmaps yet; Mesa's
//!   opengl32 imports the A form for wglUseFontOutlines): GDI_ERROR.
//! - The kernel-mode display driver's thunks gala does not answer
//!   (D3DKMT*): STATUS_NOT_SUPPORTED. DXVK's d3d11 and dxgi bind them in
//!   their import tables, which the loader resolves whatever they
//!   answer. They return NTSTATUS, so the ERROR_NOT_SUPPORTED set with
//!   it is for callers that look there anyway; the ledger is what names
//!   them. Six are here: the three that share an object by NT handle
//!   (D3DKMTOpenResourceFromNtHandle,
//!   D3DKMTQueryResourceInfoFromNtHandle,
//!   D3DKMTOpenSyncObjectFromNtHandle), the one that hands a set of
//!   objects to another process (D3DKMTShareObjects) and the pair that
//!   makes a device context over a caller's own memory
//!   (D3DKMTCreateDCFromMemory, D3DKMTDestroyDCFromMemory). The rest
//!   are answered elsewhere: the adapter gala's LUID names with the
//!   device on it, the three calls that carry a shared texture's
//!   description and the synchronization object a shared fence is held
//!   by (`d3dkmt`); the two the Vulkan loader looks up by name,
//!   D3DKMTEnumAdapters2 and D3DKMTQueryAdapterInfo, the way a Windows
//!   with no adapter answers them (`d3dkmt`); and the nine keyed-mutex
//!   calls, a real object of gala's own (`keyedmutex`).

use super::unsupported;

#[cfg_attr(
    target_arch = "x86",
    link(name = "kernel32", kind = "raw-dylib", import_name_type = "undecorated")
)]
#[cfg_attr(not(target_arch = "x86"), link(name = "kernel32", kind = "raw-dylib"))]
unsafe extern "system" {
    fn SetLastError(code: u32);
}

const ERROR_NOT_SUPPORTED: u32 = 50;

/// The NTSTATUS the D3DKMT* thunks fail with.
const STATUS_NOT_SUPPORTED: i32 = 0xc000_00bb_u32 as i32;

/// Reports `what` and sets ERROR_NOT_SUPPORTED.
fn absent(what: &str) {
    unsupported(what.as_bytes(), 0);
    // SAFETY: plain call.
    unsafe { SetLastError(ERROR_NOT_SUPPORTED) };
}

/// Exports that report themselves and return `value` (of type `ty`).
/// They take no parameters: under the x64 calling convention the caller
/// owns its arguments, so any call is safe to receive.
macro_rules! absent_exports {
    ($($ty:ty = $value:expr => $($name:ident)*;)*) => {
        $($(
            #[allow(non_snake_case)]
            #[unsafe(no_mangle)]
            pub extern "system" fn $name() -> $ty {
                absent(concat!("gdi32.dll!", stringify!($name)));
                $value
            }
        )*)*
    };
}

absent_exports! {
    i32 = 0 =>
        BeginPath EndPath CloseFigure AbortPath FillPath StrokePath StrokeAndFillPath
        SelectClipPath WidenPath FlattenPath PolyBezierTo SetMiterLimit SetArcDirection
        PlayEnhMetaFile EnumEnhMetaFile PlayEnhMetaFileRecord DeleteEnhMetaFile
        CancelDC GetICMProfileW GdiComment ExtEscape EnumFontFamiliesExA
        PlayMetaFile EnumMetaFile PlayMetaFileRecord DeleteMetaFile
        GetMetaFileBitsEx SetMetaFileBitsEx GetWinMetaFileBits SetWinMetaFileBits
        CopyEnhMetaFileW;
    u32 = 0 => GetEnhMetaFileHeader GetEnhMetaFileBits;
    u32 = 0xffff_ffff => GetGlyphOutlineA GetGlyphOutlineW;
    usize = 0 => CreateEnhMetaFileW CloseEnhMetaFile SetEnhMetaFileBits
        CreateMetaFileW CloseMetaFile CopyMetaFileW;
    i32 = -1 => StartDocW EndDoc StartPage EndPage SetAbortProc;
    i32 = STATUS_NOT_SUPPORTED =>
        D3DKMTCreateDCFromMemory D3DKMTDestroyDCFromMemory
        D3DKMTOpenResourceFromNtHandle D3DKMTOpenSyncObjectFromNtHandle
        D3DKMTQueryResourceInfoFromNtHandle D3DKMTShareObjects;
}
