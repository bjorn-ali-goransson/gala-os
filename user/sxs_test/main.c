/* Side-by-side assemblies: the libraries a program's manifest says it
 * depends on are found where the manifest says (ROADMAP BR: Chromium's
 * chrome.exe imports chrome_elf.dll, which is in the directory of its
 * version and named by a manifest there). Every expected value is what
 * Windows 11 does (build 26300, this program run there).
 *
 * This program carries another (child.c) and its libraries (dll.c) as
 * resources; it lays them out in a directory of its own under %TEMP% and
 * starts the other, which does the checks. Then it starts one whose
 * assembly is not there: that program does not start.
 *
 * Prints "sxs_test: ok", or the check that failed, and exits with its
 * number. build.sh builds it with mingw, for x86 too (wow64_sxs_test). */
#include <stdio.h>
#include <windows.h>

static WCHAR root[MAX_PATH];

static void die(const char *what, unsigned long got) {
    printf(NAME ": %s: %lu\n", what, got);
    ExitProcess(200);
}

static void put(const WCHAR *name, const void *data, DWORD size) {
    WCHAR path[MAX_PATH];
    swprintf(path, MAX_PATH, L"%ls%ls", root, name);
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD n = 0;
    if (h == INVALID_HANDLE_VALUE || !WriteFile(h, data, size, &n, NULL) || n != size) die("a file", GetLastError());
    CloseHandle(h);
}

static void directory(const WCHAR *name) {
    WCHAR path[MAX_PATH];
    swprintf(path, MAX_PATH, L"%ls%ls", root, name);
    if (!CreateDirectoryW(path, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) die("a directory", GetLastError());
}

/* The resource `id` (a file this program carries) as `name`. */
static void unpack(int id, const WCHAR *name) {
    HRSRC r = FindResourceW(NULL, MAKEINTRESOURCEW(id), (LPCWSTR)RT_RCDATA);
    if (!r) die("a resource", id);
    put(name, LockResource(LoadResource(NULL, r)), SizeofResource(NULL, r));
}

static void text(const WCHAR *name, const char *s) { put(name, s, (DWORD)strlen(s)); }

#define ASSEMBLY(name, files)                                                                          \
    "<assembly\n  xmlns='urn:schemas-microsoft-com:asm.v1' manifestVersion='1.0'>\n"                   \
    "  <assemblyIdentity\n      name='" name "'\n      version='1.2.3.4'\n      type='win32'/>\n" files \
    "</assembly>\n"

/* Starts `name` in the test's directory: its exit code, or `error`. */
static DWORD run(const WCHAR *name, DWORD *error) {
    WCHAR path[MAX_PATH];
    STARTUPINFOW si = {.cb = sizeof si};
    PROCESS_INFORMATION pi;
    swprintf(path, MAX_PATH, L"%ls%ls", root, name);
    SetLastError(0);
    *error = 0;
    if (!CreateProcessW(path, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        *error = GetLastError();
        return 0;
    }
    DWORD code = 201;
    WaitForSingleObject(pi.hProcess, INFINITE);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return code;
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    GetTempPathW(MAX_PATH, root);
    wcscat(root, L"gala_sxs_test\\");
    directory(L"");
    directory(L"1.2.3.4");
    directory(L"owned");
    directory(L"other");
    directory(L"elsewhere");
    directory(L"alone");
    unpack(1, L"child.exe");
    unpack(1, L"alone\\child.exe");
    unpack(2, L"a.dll");
    unpack(2, L"1.2.3.4\\a.dll");
    unpack(2, L"alone\\a.dll");
    static const WCHAR *const plain[] = {
        L"1.2.3.4\\b.dll", L"1.2.3.4\\c.dll", L"1.2.3.4\\d.dll", L"1.2.3.4\\g.dll",
        L"1.2.3.4\\h.dll", L"1.2.3.4\\i.dll", L"other\\f.dll", L"elsewhere\\from_dir.dll",
        L"elsewhere\\other.dll", L"alone\\b.dll",
    };
    for (unsigned i = 0; i < sizeof plain / sizeof *plain; i++) unpack(3, plain[i]);
    unpack(4, L"owned\\e.dll");
    unpack(5, L"own.dll");
    unpack(5, L"alone\\own.dll");
    unpack(3, L"gone.dll");
    text(L"1.2.3.4\\1.2.3.4.manifest",
         ASSEMBLY("1.2.3.4", "  <file name='a.dll'/><file name='b.dll'/><file name='c.dll'/>\n"
                             "  <file name='g.dll'/><file name='h.dll'/><file name='i.dll'/>\n"
                             "  <file name='gone.dll'/>\n"));
    text(L"owned\\owned.manifest", ASSEMBLY("owned", "  <file name='e.dll'/>\n"));
    text(L"other\\other.manifest", ASSEMBLY("other", "  <file name='f.dll'/>\n"));
    SetEnvironmentVariableW(L"SXS_TEST", root);

    DWORD error, code = run(L"child.exe", &error);
    if (error) die("CreateProcessW", error);
    if (code) ExitProcess(code);
    code = run(L"alone\\child.exe", &error);
    if (error != ERROR_SXS_CANT_GEN_ACTCTX) {
        printf(NAME ": the program without its assembly: error %lu, exit code %#lx\n", error, code);
        ExitProcess(202);
    }
    puts(NAME ": ok");
    return 0;
}
