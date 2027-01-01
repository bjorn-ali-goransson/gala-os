/* The program dllpath_test starts: its exit code says from which of the
 * test's directories its import came, and from which a library it loads
 * once it runs: the first letters of their names. */
#include <windows.h>

__declspec(dllimport) void where(WCHAR *path);

static UINT letter(WCHAR *path) {
    int n = lstrlenW(path);
    while (path[n] != L'\\') n--;
    for (n--; path[n] != L'\\';) n--;
    return path[n + 1];
}

void start(void) {
    WCHAR path[MAX_PATH];
    where(path);
    UINT code = letter(path) << 8 | L'-';
    HMODULE late = LoadLibraryW(L"late.dll");
    if (late) {
        GetModuleFileNameW(late, path, MAX_PATH);
        code = (code & 0xff00) | letter(path);
    }
    ExitProcess(code);
}
