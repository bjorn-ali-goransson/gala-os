/* The library dllpath_test loads by one path after another, and its child
 * (child.c) imports. */
#include <windows.h>

static HMODULE self;

/* Where it was loaded from. */
__declspec(dllexport) void where(WCHAR *path) { GetModuleFileNameW(self, path, MAX_PATH); }

BOOL WINAPI DllMain(HINSTANCE h, DWORD reason, LPVOID reserved) {
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) self = h;
    return TRUE;
}
