/* The program sxs_test starts from the directory it made: its manifest
 * depends on the private assembly 1.2.3.4, as Chromium's chrome.exe does on
 * the one of its version. a.dll is one of that assembly's files, imported
 * statically; there is another a.dll beside this program, which must not be
 * the one. */
#include <stdio.h>
#include <windows.h>

__declspec(dllimport) const WCHAR *where(void);
__declspec(dllimport) const WCHAR *where_next(void);

static WCHAR dir[MAX_PATH];
static int checks;

/* The part of a module's path behind the test's directory. */
static const WCHAR *of(HMODULE m) {
    static WCHAR path[4][MAX_PATH];
    static int i;
    WCHAR *p = path[i = (i + 1) % 4];
    if (!m) return L"(none)";
    GetModuleFileNameW(m, p, MAX_PATH);
    return _wcsnicmp(p, dir, wcslen(dir)) == 0 ? p + wcslen(dir) : p;
}

static void is(const char *what, const WCHAR *got, const WCHAR *want) {
    checks++;
    if (_wcsicmp(got, want) != 0) {
        printf(NAME ": check %d (%s): got %ls, not %ls\n", checks, what, got, want);
        ExitProcess(checks);
    }
}

static void num(const char *what, unsigned long got, unsigned long want) {
    checks++;
    if (got != want) {
        printf(NAME ": check %d (%s): got %lu, not %lu\n", checks, what, got, want);
        ExitProcess(checks);
    }
}

/* LoadLibraryExW by bare name that must find nothing. */
static void not_there(const char *what, const WCHAR *name) {
    SetLastError(0);
    HMODULE m = LoadLibraryW(name);
    DWORD e = GetLastError();
    is(what, of(m), L"(none)");
    num(what, e, ERROR_MOD_NOT_FOUND);
}

static DWORD WINAPI load_f(void *p) {
    *(HMODULE *)p = LoadLibraryW(L"f.dll");
    return 0;
}

static HMODULE load_f_in_a_thread(void) {
    HMODULE m = NULL;
    HANDLE t = CreateThread(NULL, 0, load_f, &m, 0, NULL);
    WaitForSingleObject(t, INFINITE);
    CloseHandle(t);
    return m;
}

int main(void) {
    GetModuleFileNameW(NULL, dir, MAX_PATH);
    *(wcsrchr(dir, L'\\') + 1) = 0;
    setvbuf(stdout, NULL, _IONBF, 0);

    /* The static imports: this program's, and one library's of the other. */
    HMODULE a = GetModuleHandleW(L"a.dll");
    is("the program's import", of(a), L"1.2.3.4\\a.dll");
    is("it says so itself", where() + wcslen(dir), L"1.2.3.4\\a.dll");
    is("its own import", where_next() + wcslen(dir), L"1.2.3.4\\b.dll");
    /* Loaded by name while running, whatever the case and the search. */
    num("the same again", LoadLibraryW(L"A.DLL") == a, 1);
    is("another file", of(LoadLibraryW(L"c.dll")), L"1.2.3.4\\c.dll");
    is("without its extension", of(LoadLibraryW(L"g")), L"1.2.3.4\\g.dll");
    is("searched in System32 only", of(LoadLibraryExW(L"h.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32)), L"1.2.3.4\\h.dll");
    HMODULE data = LoadLibraryExW(L"c.dll", NULL, LOAD_LIBRARY_AS_DATAFILE);
    num("as a data file", data != NULL, 1);
    FreeLibrary(data);
    /* SearchPath too, unless told where to look; and it does not look
     * whether the file is there. */
    WCHAR path[MAX_PATH];
    WCHAR *part = NULL;
    DWORD n = SearchPathW(NULL, L"c", L".dll", MAX_PATH, path, &part);
    num("SearchPathW", n, wcslen(dir) + 13);
    is("what it found", path + wcslen(dir), L"1.2.3.4\\c.dll");
    num("its file part", part == path + wcslen(dir) + 8, 1);
    num("a file that is not there", SearchPathW(NULL, L"gone.dll", NULL, MAX_PATH, path, NULL), wcslen(dir) + 16);
    num("in a directory", SearchPathW(dir, L"c.dll", NULL, MAX_PATH, path, NULL), 0);
    /* A file the assembly has and its manifest does not name, and one it
     * names and does not have, though the program's directory does. */
    not_there("a file not named", L"d.dll");
    not_there("a file not there", L"gone.dll");
    /* A name with a directory is a path. */
    not_there("with a directory", L".\\c.dll");
    /* The one beside the program, by its path: a module of its own. */
    wcscpy(path, dir);
    wcscat(path, L"a.dll");
    num("not loaded yet", GetModuleHandleW(path) == NULL, 1);
    HMODULE beside = LoadLibraryW(path);
    is("by its path", of(beside), L"a.dll");
    num("which is another", beside != a, 1);
    num("known by its path", GetModuleHandleW(path) == beside, 1);
    num("the name is still the first's", GetModuleHandleW(L"a.dll") == a, 1);
    /* loadFrom: a directory, or the file itself. */
    is("from a directory", of(LoadLibraryW(L"from_dir.dll")), L"elsewhere\\from_dir.dll");
    HMODULE file = LoadLibraryW(L"from_file.dll");
    is("from a file", of(file), L"elsewhere\\other.dll");
    num("known by the name asked for", GetModuleHandleW(L"from_file.dll") == file, 1);
    /* What a context led to is found through a context only: not by the
     * file's own name, which none of them has. */
    is("not by the file's", of(GetModuleHandleW(L"other.dll")), L"(none)");
    not_there("nor loaded by it", L"other.dll");
    /* A file no context names, loaded by its path, is known by its name. */
    wcscpy(path, dir);
    wcscat(path, L"1.2.3.4\\d.dll");
    HMODULE d = LoadLibraryW(path);
    is("the file not named, by its path", of(d), L"1.2.3.4\\d.dll");
    num("and then by its name", GetModuleHandleW(L"d.dll") == d, 1);
    /* A library with a manifest of its own (resource 2): its imports. */
    HMODULE own = LoadLibraryW(L"own.dll");
    is("a library with a manifest", of(own), L"own.dll");
    const WCHAR *(*next)(void) = (const WCHAR *(*)(void))(void *)GetProcAddress(own, "where_next");
    is("its import", next() + wcslen(dir), L"owned\\e.dll");
    HMODULE (*in_main)(void) = (HMODULE (*)(void))(void *)GetProcAddress(own, "in_main");
    is("which its DllMain finds by name", of(in_main()), L"owned\\e.dll");
    is("and the program does not", of(GetModuleHandleW(L"e.dll")), L"(none)");
    /* The same library where its assembly is not: the program's directory
     * has one, but it is the library's that counts. */
    wcscpy(path, dir);
    wcscat(path, L"alone\\own.dll");
    SetLastError(0);
    is("a library without its assembly", of(LoadLibraryW(path)), L"(none)");
    num("its error", GetLastError(), ERROR_SXS_CANT_GEN_ACTCTX);
    /* A context made and activated while running. */
    not_there("without a context", L"f.dll");
    num("in a thread neither", load_f_in_a_thread() == NULL, 1);
    ACTCTXW c = {.cbSize = sizeof c};
    wcscpy(path, dir);
    wcscat(path, L"other\\other.manifest");
    c.lpSource = path;
    HANDLE h = CreateActCtxW(&c);
    num("CreateActCtxW", h != INVALID_HANDLE_VALUE, 1);
    ULONG_PTR cookie;
    num("ActivateActCtx", ActivateActCtx(h, &cookie), 1);
    HMODULE f = LoadLibraryW(L"f.dll");
    is("in a context", of(f), L"other\\f.dll");
    num("found in it", GetModuleHandleW(L"f.dll") == f, 1);
    num("in a thread made in it", load_f_in_a_thread() == f, 1);
    num("FreeLibrary", FreeLibrary(f), 1);
    is("the program's too", of(LoadLibraryW(L"i.dll")), L"1.2.3.4\\i.dll");
    num("DeactivateActCtx", DeactivateActCtx(0, cookie), 1);
    is("not found out of it", of(GetModuleHandleW(L"f.dll")), L"(none)");
    not_there("nor loaded", L"f.dll");
    num("FreeLibrary", FreeLibrary(f), 1);
    ReleaseActCtx(h);
    ExitProcess(0);
}
