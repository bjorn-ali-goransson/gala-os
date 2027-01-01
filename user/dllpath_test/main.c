/* Where LoadLibraryW looks for a library, and which module a path is: a
 * loaded module is its file, whatever the path that leads to it. Every
 * expected value is what Windows 11 does (build 26300, this program run
 * there).
 *
 * The library (dll.c, a resource of this program) is laid out in a
 * directory under %TEMP% as `a long directory name\mine.dll`, with a copy
 * and two hard links in other places, one of another name; then in the
 * directories a library is searched in, one after another. A child
 * (child.c) says where its import came from.
 *
 * Prints "dllpath_test: ok", or the check that failed, and exits with
 * its number. build.sh builds it with mingw, for x86 too
 * (wow64_dllpath_test). */
#include <stdio.h>
#include <windows.h>

static WCHAR root[MAX_PATH], home[MAX_PATH], text[2 * MAX_PATH];
static int checks;

static void is(const char *what, unsigned long got, unsigned long want) {
    checks++;
    if (got != want) {
        printf(NAME ": check %d (%s): got %lu, not %lu\n", checks, what, got, want);
        ExitProcess(checks);
    }
}

/* `name` in the test's directory. */
static const WCHAR *in(const WCHAR *name) {
    static WCHAR path[4][MAX_PATH];
    static int i;
    WCHAR *p = path[i = (i + 1) % 4];
    swprintf(p, MAX_PATH, L"%ls%ls", root, name);
    return p;
}

/* `m` is what GetModuleHandleW and LoadLibraryW find by `name`. */
static void finds(const char *what, const WCHAR *name, HMODULE m) {
    is(what, GetModuleHandleW(name) == m, 1);
    HMODULE loaded = LoadLibraryW(name);
    is(what, loaded == m, 1);
    is(what, FreeLibrary(loaded), 1);
}

/* No loaded module is found by `name`. */
static void unknown(const char *what, const WCHAR *name) {
    SetLastError(0);
    is(what, GetModuleHandleW(name) == NULL, 1);
    is(what, GetLastError(), ERROR_MOD_NOT_FOUND);
}

/* The library (1) or the child (2) as `path`. */
static void unpack_as(const WCHAR *path, int id) {
    HRSRC r = FindResourceW(NULL, MAKEINTRESOURCEW(id), (LPCWSTR)RT_RCDATA);
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD n = 0;
    is("a file", h != INVALID_HANDLE_VALUE, 1);
    WriteFile(h, LockResource(LoadResource(NULL, r)), SizeofResource(NULL, r), &n, NULL);
    is("its bytes", n, SizeofResource(NULL, r));
    CloseHandle(h);
}

static void unpack(const WCHAR *path) { unpack_as(path, 1); }

/* LoadLibraryW finds `name` in the test's directory `want` (NULL: nowhere,
 * "": somewhere else). */
static void found_in(const char *what, const WCHAR *name, const WCHAR *want) {
    WCHAR path[MAX_PATH] = L"";
    SetLastError(0);
    HMODULE m = LoadLibraryW(name);
    if (!m) is(what, GetLastError(), ERROR_MOD_NOT_FOUND);
    if (m) {
        GetModuleFileNameW(m, path, MAX_PATH);
        FreeLibrary(m);
    }
    const WCHAR *got = _wcsnicmp(path, root, wcslen(root)) == 0 ? path + wcslen(root) : L"";
    checks++;
    if (!m != !want || (m && _wcsnicmp(got, want, wcslen(want)) != 0) || (m && !*want && *got)) {
        printf(NAME ": check %d (%s): got %ls, not %ls\n", checks, what, m ? path : L"nothing", want ? want : L"nothing");
        ExitProcess(checks);
    }
}

/* PATH is `a;b`. */
static void path_is(const WCHAR *a, const WCHAR *b) {
    swprintf(text, 2 * MAX_PATH, L"%ls;%ls", a, b);
    is("SetEnvironmentVariableW", SetEnvironmentVariableW(L"PATH", text), 1);
}

/* The child's exit code. */
static DWORD child(void) {
    STARTUPINFOW si = {.cb = sizeof si};
    PROCESS_INFORMATION pi;
    DWORD code = 0;
    is("CreateProcessW", CreateProcessW(in(L"kid\\child.exe"), NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), 1);
    WaitForSingleObject(pi.hProcess, INFINITE);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return code;
}

/* Where a library is searched for: the program's directory (which has none
 * here), SetDllDirectory's, the system's, the current one, PATH's. */
static void search(void) {
    static const WCHAR *const dirs[] = {L"kid", L"now", L"now\\below", L"now\\sub", L"one", L"one\\sub", L"two", L"two\\sub", L"set"};
    static const WCHAR *const files[] = {L"kid\\child.exe", L"now\\lib.dll", L"now\\below\\lib.dll", L"now\\sub\\lib.dll",
                                         L"now\\version.dll", L"one\\lib.dll", L"one\\sub\\lib.dll", L"two\\lib.dll",
                                         L"two\\sub\\lib.dll", L"set\\lib.dll", L"set\\late.dll"};
    for (unsigned i = 0; i < sizeof dirs / sizeof *dirs; i++) CreateDirectoryW(in(dirs[i]), NULL);
    for (unsigned i = 0; i < sizeof files / sizeof *files; i++) DeleteFileW(in(files[i]));
    unpack_as(in(L"kid\\child.exe"), 2);
    is("SetCurrentDirectoryW", SetCurrentDirectoryW(in(L"now")), 1);
    path_is(in(L"one"), in(L"two"));
    found_in("nowhere", L"lib.dll", NULL);
    unpack(in(L"two\\lib.dll"));
    found_in("in PATH's second", L"lib.dll", L"two\\");
    is("an import from it", child(), L't' << 8 | L'-');
    unpack(in(L"one\\lib.dll"));
    found_in("in its first", L"lib.dll", L"one\\");
    unpack(in(L"now\\lib.dll"));
    found_in("in the current directory", L"lib.dll", L"now\\");
    is("an import from there", child(), L'n' << 8 | L'-');
    unpack(in(L"now\\version.dll"));
    found_in("a name the system has", L"version.dll", L"");
    /* SetDllDirectory: in place of the current directory, and for the
     * programs started from here; "" only takes that one out, here. */
    is("SetDllDirectoryW(\"\")", SetDllDirectoryW(L""), 1);
    found_in("without the current directory", L"lib.dll", L"one\\");
    is("a child has it", child(), L'n' << 8 | L'-');
    unpack(in(L"set\\late.dll"));
    is("SetDllDirectoryW", SetDllDirectoryW(in(L"set")), 1);
    found_in("not in SetDllDirectory's", L"lib.dll", L"one\\");
    unpack(in(L"set\\lib.dll"));
    found_in("in SetDllDirectory's", L"lib.dll", L"set\\");
    is("a child's", child(), L's' << 8 | L's');
    is("SetDllDirectoryW(NULL)", SetDllDirectoryW(NULL), 1);
    found_in("the current directory again", L"lib.dll", L"now\\");
    is("a child's again", child(), L'n' << 8 | L'-');
    /* What PATH may say. */
    DeleteFileW(in(L"now\\lib.dll"));
    path_is(L"", in(L"two\\"));
    found_in("an empty entry, a backslash", L"lib.dll", L"two\\");
    unpack(in(L"now\\below\\lib.dll"));
    path_is(L"below", in(L"two"));
    found_in("a relative entry", L"lib.dll", L"now\\below\\");
    unpack(in(L"now\\lib.dll"));
    SetDllDirectoryW(L"");
    path_is(L"", in(L"two"));
    found_in("an empty entry is not the current one", L"lib.dll", L"two\\");
    path_is(L".", in(L"two"));
    found_in("a dot is", L"lib.dll", L"now\\");
    WCHAR quoted[MAX_PATH];
    swprintf(quoted, MAX_PATH, L"\"%ls\"", in(L"one"));
    path_is(quoted, in(L"two"));
    found_in("an entry in quotes is none", L"lib.dll", L"two\\");
    SetDllDirectoryW(NULL);
    /* A relative path is searched for as a name is; for GetModuleHandle the
     * first file found decides, loaded or not. */
    path_is(in(L"one"), in(L"two"));
    unpack(in(L"one\\sub\\lib.dll"));
    unpack(in(L"two\\sub\\lib.dll"));
    found_in("a relative path", L"sub\\lib.dll", L"one\\sub\\");
    HMODULE m = LoadLibraryW(in(L"two\\sub\\lib.dll"));
    is("the second one, loaded", m != NULL, 1);
    unknown("the first is not", L"sub\\lib.dll");
    DeleteFileW(in(L"one\\sub\\lib.dll"));
    is("without the first", GetModuleHandleW(L"sub\\lib.dll") == m, 1);
    unpack(in(L"now\\sub\\lib.dll"));
    unknown("one before it again", L"sub\\lib.dll");
    is("it goes", FreeLibrary(m), 1);
    SetCurrentDirectoryW(L"C:\\");
    for (unsigned i = 0; i < sizeof files / sizeof *files; i++) DeleteFileW(in(files[i]));
    for (unsigned i = sizeof dirs / sizeof *dirs; i-- > 0;) RemoveDirectoryW(in(dirs[i]));
}

static void hard_link(const WCHAR *path, const WCHAR *to) {
    DeleteFileW(path);
    is("a hard link", CreateHardLinkW(path, to, NULL), 1);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    SetErrorMode(SEM_FAILCRITICALERRORS);
    GetTempPathW(MAX_PATH, root);
    wcscat(root, L"gala_" LNAME L"\\");
    CreateDirectoryW(root, NULL);
    CreateDirectoryW(in(L"a long directory name"), NULL);
    CreateDirectoryW(in(L"link"), NULL);
    wcscpy(home, in(L"a long directory name\\mine.dll"));
    unpack(home);
    unpack(in(L"mine.dll"));
    hard_link(in(L"link\\mine.dll"), home);
    hard_link(in(L"other.dll"), home);

    unknown("nothing is loaded yet", home);
    HMODULE m = LoadLibraryW(home);
    is("loaded by its path", m != NULL, 1);
    finds("the same path", home, m);
    finds("its bare name", L"mine.dll", m);
    /* Other spellings of its path. */
    finds("dots", in(L"link\\..\\a long directory name\\.\\mine.dll"), m);
    wcscpy(text, home);
    for (WCHAR *c = text; *c; c++)
        if (*c == L'\\') *c = L'/';
    finds("forward slashes", text, m);
    swprintf(text, 2 * MAX_PATH, L"\\\\?\\%ls", home);
    finds("\\\\?\\", text, m);
    is("a short name", GetShortPathNameW(home, text, MAX_PATH) != 0, 1);
    finds("the short name", text, m);
    CharLowerW(text);
    finds("the short name in lower case", text, m);
    wcscpy(text, home);
    CharUpperW(text);
    finds("upper case", text, m);
    finds("without its extension", in(L"a long directory name\\mine"), m);
    finds("a dot at its end", in(L"a long directory name\\mine.dll."), m);
    /* Its hard links; but a name of the file's is not one of the module's. */
    finds("a hard link", in(L"link\\mine.dll"), m);
    finds("a hard link of another name", in(L"other.dll"), m);
    unknown("the other name", L"other.dll");
    /* Relative paths, from the current directory. */
    is("SetCurrentDirectoryW", SetCurrentDirectoryW(root), 1);
    finds("a relative path", L"a long directory name\\mine.dll", m);
    finds("a relative path to a link", L".\\link\\mine.dll", m);
    unknown("one that leads nowhere", L"nowhere\\mine.dll");
    unknown("nor does this one", in(L"nowhere\\mine.dll"));
    /* A copy is another file, and another module. */
    unknown("a copy", in(L"mine.dll"));
    unknown("a copy, by a relative path", L".\\mine.dll");
    HMODULE copy = LoadLibraryW(in(L"mine.dll"));
    is("the copy, loaded", copy != NULL && copy != m, 1);
    finds("the copy", in(L"mine.dll"), copy);
    finds("the copy, by a relative path", L".\\mine.dll", copy);
    finds("the name is still the first's", L"mine.dll", m);
    is("the copy goes", FreeLibrary(copy), 1);
    unknown("the copy, gone", in(L"mine.dll"));
    is("the module goes", FreeLibrary(m), 1);
    unknown("the module, gone", home);
    unknown("and its name", L"mine.dll");
    /* Found by its name in a directory that is searched, it is the module
     * of its file too. */
    is("SetDllDirectoryW", SetDllDirectoryW(root), 1);
    m = LoadLibraryW(home);
    is("loaded again", m != NULL, 1);
    HMODULE found = LoadLibraryW(L"other.dll");
    is("its link's name, searched for", found == m, 1);
    unknown("which does not name it", L"other.dll");
    is("one reference goes", FreeLibrary(found), 1);
    is("the other", FreeLibrary(m), 1);
    unknown("gone again", home);
    m = LoadLibraryW(L"other.dll");
    is("first by its link's name", m != NULL, 1);
    finds("known by that", L"other.dll", m);
    finds("and by its file", home, m);
    is("goes", FreeLibrary(m), 1);
    unknown("gone", L"other.dll");

    /* The system's own, where each kind of program finds them. */
    WCHAR system[MAX_PATH], wow[MAX_PATH];
    GetWindowsDirectoryW(system, MAX_PATH);
    wcscpy(wow, system);
    wcscat(system, L"\\System32\\kernel32.dll");
    wcscat(wow, L"\\SysWOW64\\kernel32.dll");
    HMODULE k = GetModuleHandleW(L"kernel32.dll");
    is("kernel32.dll in System32", GetModuleHandleW(system) == k, 1);
    is("in SysWOW64", GetModuleHandleW(wow) == (sizeof(void *) == 4 ? k : NULL), 1);
    /* A 32-bit program knows its system's libraries by System32, which is
     * SysWOW64 for it: whichever way they were loaded, and also while it
     * has the redirection switched off. */
    if (sizeof(void *) == 4) {
        static const WCHAR *const from[] = {L"version.dll", L"C:\\Windows\\System32\\version.dll",
                                            L"C:\\Windows\\SysWOW64\\version.dll",
                                            L"c:\\windows\\syswow64\\VERSION.DLL"};
        PVOID on = NULL;
        for (int off = 0; off < 2; off++) {
            if (off) is("redirection off", Wow64DisableWow64FsRedirection(&on), 1);
            for (int i = 0; i < 4; i++) {
                WCHAR name[MAX_PATH] = L"";
                HMODULE v = LoadLibraryW(from[i]);
                is("a system library", v != NULL, 1);
                GetModuleFileNameW(v, name, MAX_PATH);
                is("its name", _wcsicmp(name, L"C:\\Windows\\System32\\version.dll"), 0);
                is("once", LoadLibraryW(from[(i + 1) % 4]) == v, 1);
                FreeLibrary(v);
                is("goes", FreeLibrary(v), 1);
                unknown("gone", L"version.dll");
            }
        }
        is("and on again", Wow64RevertWow64FsRedirection(on), 1);
    }
    WCHAR own[MAX_PATH];
    GetModuleFileNameW(NULL, own, MAX_PATH);
    is("this program", GetModuleHandleW(own) == GetModuleHandleW(NULL), 1);
    SetDllDirectoryW(NULL);
    search();

    SetCurrentDirectoryW(L"C:\\");
    DeleteFileW(in(L"link\\mine.dll"));
    DeleteFileW(in(L"other.dll"));
    DeleteFileW(in(L"mine.dll"));
    DeleteFileW(home);
    RemoveDirectoryW(in(L"a long directory name"));
    RemoveDirectoryW(in(L"link"));
    root[wcslen(root) - 1] = 0;
    is("cleaned up", RemoveDirectoryW(root), 1);
    puts(NAME ": ok");
    return 0;
}
