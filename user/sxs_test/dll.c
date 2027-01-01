/* The libraries sxs_test loads: each says from which file it was loaded.
 * With NEXT its own import is another of them, whose place it passes on,
 * and it says whether its DllMain found that one (e.dll) by its name. */
#include <windows.h>

static HMODULE self;
static WCHAR path[MAX_PATH];

__declspec(dllexport) const WCHAR *where(void) {
    GetModuleFileNameW(self, path, MAX_PATH);
    return path;
}

#ifdef NEXT
__declspec(dllimport) const WCHAR *where_plain(void);
__declspec(dllexport) const WCHAR *where_next(void) { return where_plain(); }
static HMODULE found;
__declspec(dllexport) HMODULE in_main(void) { return found; }
#else
__declspec(dllexport) const WCHAR *where_plain(void) { return where(); }
#endif

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) {
        self = h;
#ifdef NEXT
        found = GetModuleHandleW(L"e.dll");
#endif
    }
    return TRUE;
}
