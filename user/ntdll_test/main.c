/* What programs look up in ntdll by name, as Chromium's sandbox does before
 * the C runtime of the child it patches is there: the C string functions,
 * RtlAnsiStringToUnicodeString, NtSignalAndWaitForSingleObject with
 * SignalObjectAndWait above it, and the rights to a file that NtCreateSection
 * takes (a program is mapped from a handle that may only execute it), and
 * NtQueryObject's names of files. The expected values are Windows 11's, the
 * same for x64 and x86.
 *
 * Prints every check that differs, then "ntdll_test: ok (N checks)" or how
 * many differ. build.sh builds it with mingw, for x86 too
 * (wow64_ntdll_test). */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <string.h>

#ifndef NAME
#define NAME "ntdll_test"
#endif

static int checks, differ;

static void is(const char *what, long long got, long long want) {
    checks++;
    if (got == want) return;
    differ++;
    printf(NAME ": check %d (%s): got %#llx, not %#llx\n", checks, what, got, want);
}

static void *function(const char *name) {
    void *f = (void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), name);
    is(name, f != NULL, 1);
    return f;
}

typedef int(__cdecl *Compare)(const void *, const void *);
typedef int(__cdecl *CompareSome)(const void *, const void *, size_t);
typedef size_t(__cdecl *Length)(const WCHAR *);

/* What a comparison gave: C promises its sign, and x86's ntdll differs from
 * x64's in which functions give more. */
static void compared(const char *what, int got, int want) {
    if (sizeof(void *) == 4) got = (got > 0) - (got < 0), want = (want > 0) - (want < 0);
    is(what, got, want);
}

static void comparisons(void) {
    /* Whole, and the first three characters; blind to case, and not. */
    static const struct { const char *a, *b; int blind, exact; } narrow[] = {
        { "abc", "ABD", -1, 1 }, { "a_", "aA", -2, 1 }, { "a[", "aZ", -31, 1 }, { "", "a", -97, -1 }, { "a", "", 97, 1 },
        { "\xe9", "\xc9", 32, 1 }, { "KERNEL32.dll", "kernel32.DLL", 0, -1 }, { "@", "`", -32, -1 }, { "same", "same", 0, 0 },
    };
    static const struct { const WCHAR *a, *b; int blind, exact, some; } wide[] = {
        { L"abc", L"ABD", -1, 1, 32 }, { L"a_", L"aA", -2, 1, 30 }, { L"", L"a", -97, -1, -97 }, { L"a", L"", 97, 1, 97 },
        { L"\xe9", L"\xc9", 32, 1, 32 }, { L"\x3b1", L"\x391", 32, 1, 32 }, { L"\xffff", L"\x1", 65534, 1, 65534 },
    };
    const Compare stricmp_ = function("_stricmp"), strcmpi_ = function("_strcmpi"), strcmp_ = function("strcmp");
    const Compare wcsicmp_ = function("_wcsicmp"), wcscmp_ = function("wcscmp");
    const CompareSome strnicmp_ = function("_strnicmp"), strncmp_ = function("strncmp");
    const CompareSome wcsnicmp_ = function("_wcsnicmp"), wcsncmp_ = function("wcsncmp");
    const Length wcslen_ = function("wcslen");
    if (!stricmp_ || !strcmpi_ || !strcmp_ || !wcsicmp_ || !wcscmp_ || !strnicmp_ || !strncmp_ || !wcsnicmp_ || !wcsncmp_ || !wcslen_) return;
    for (unsigned i = 0; i < ARRAYSIZE(narrow); i++) {
        const char *a = narrow[i].a, *b = narrow[i].b;
        compared("_stricmp", stricmp_(a, b), narrow[i].blind);
        compared("_strcmpi", strcmpi_(a, b), narrow[i].blind);
        compared("_strnicmp", strnicmp_(a, b, 3), narrow[i].blind);
        compared("_strnicmp of none", strnicmp_(a, b, 0), 0);
        compared("strcmp", strcmp_(a, b), narrow[i].exact);
        compared("strncmp", strncmp_(a, b, 3), narrow[i].exact);
    }
    compared("_strnicmp up to a difference", strnicmp_("abX", "ABy", 2), 0);
    for (unsigned i = 0; i < ARRAYSIZE(wide); i++) {
        const WCHAR *a = wide[i].a, *b = wide[i].b;
        compared("_wcsicmp", wcsicmp_(a, b), wide[i].blind);
        compared("_wcsnicmp", wcsnicmp_(a, b, 3), wide[i].blind);
        compared("_wcsnicmp of none", wcsnicmp_(a, b, 0), 0);
        compared("wcscmp", wcscmp_(a, b), wide[i].exact);
        compared("wcsncmp", wcsncmp_(a, b, 3), wide[i].some);
    }
    is("wcslen", wcslen_(L"kernel32"), 8);
    is("wcslen of nothing", wcslen_(L""), 0);
}

typedef NTSTATUS(NTAPI *ToWide)(UNICODE_STRING *, const ANSI_STRING *, BOOLEAN);
typedef void(NTAPI *FreeWide)(UNICODE_STRING *);

static void strings(void) {
    static char big[32768];
    const ToWide to_unicode = function("RtlAnsiStringToUnicodeString");
    const FreeWide release = function("RtlFreeUnicodeString");
    WCHAR room[8];
    char text[] = "ab.dll";
    ANSI_STRING a = { 5, 6, text };
    if (!to_unicode || !release) return;
    for (USHORT size = 0; size < 14; size++) {
        UNICODE_STRING u = { 0x77, size, room };
        const BOOL fits = size >= 12;
        memset(room, 0xcc, sizeof room);
        is("into some room", (DWORD)to_unicode(&u, &a, FALSE), fits ? 0 : 0x80000005);
        is("its length", u.Length, fits ? 10 : 0x77);
        is("its room", u.MaximumLength, size);
        is("its text", memcmp(room, L"ab.dl", 12) == 0, fits);
        is("untouched otherwise", room[fits ? 6 : 0], 0xcccc);
    }
    UNICODE_STRING u = { 7, 7, room };
    is("into new room", (DWORD)to_unicode(&u, &a, TRUE), 0);
    is("its length", u.Length, 10);
    is("its room", u.MaximumLength, 12);
    is("its text", u.Buffer != room && !memcmp(u.Buffer, L"ab.dl", 12), 1);
    release(&u);
    is("nothing", (DWORD)to_unicode(&u, &(ANSI_STRING){ 0, 0, NULL }, TRUE), 0);
    is("its length", u.Length, 0);
    is("its room", u.MaximumLength, 2);
    is("its text", u.Buffer && !u.Buffer[0], 1);
    release(&u);
    memset(big, 'a', sizeof big);
    is("the longest", (DWORD)to_unicode(&u, &(ANSI_STRING){ 32766, 32766, big }, TRUE), 0);
    is("its length", u.Length, 0xfffc);
    is("its room", u.MaximumLength, 0xfffe);
    release(&u);
    is("too long", (DWORD)to_unicode(&u, &(ANSI_STRING){ 32767, 32767, big }, TRUE), 0xc00000f0);
}

typedef NTSTATUS(NTAPI *SignalAndWait)(HANDLE, HANDLE, BOOLEAN, LARGE_INTEGER *);

static HANDLE limited(HANDLE h, DWORD access) {
    HANDLE r = NULL;
    DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &r, access, FALSE, 0);
    return r;
}

static int ran;
static void CALLBACK routine(ULONG_PTR unused) {
    (void)unused;
    ran++;
}

static void signals(void) {
    enum { NO_ACCESS = (int)0xc0000022, BAD = (int)0xc0000008, KIND = (int)0xc0000024, NOT_OWNED = (int)0xc0000046 };
    const SignalAndWait both = function("NtSignalAndWaitForSingleObject");
    const HANDLE e = CreateEventW(NULL, TRUE, FALSE, NULL), set = CreateEventW(NULL, TRUE, TRUE, NULL);
    const HANDLE unset = CreateEventW(NULL, TRUE, FALSE, NULL), none = (HANDLE)0x7ff4, me = GetCurrentThread();
    const HANDLE look = limited(e, SYNCHRONIZE), change = limited(set, EVENT_MODIFY_STATE);
    LARGE_INTEGER now = { .QuadPart = 0 }, *const bad = (LARGE_INTEGER *)1;
    if (!both) return;
    const struct { const char *what; HANDLE signal, wait; LARGE_INTEGER *time; int status, is_set; } events[] = {
        { "one that is set", e, set, &now, 0, 1 }, { "one that is not", e, unset, &now, 0x102, 1 },
        { "no object to wait for", e, none, &now, BAD, 0 }, { "one not to wait for", e, change, &now, NO_ACCESS, 0 },
        { "a bad time", e, set, bad, (int)0xc0000005, 0 }, { "a bad time first", e, none, bad, (int)0xc0000005, 0 },
        { "one not to set", look, set, &now, NO_ACCESS, 0 }, { "one not to set, and none", look, none, &now, BAD, 0 },
        { "a thread, and none", me, none, &now, BAD, 0 }, { "a thread, and one not to wait for", me, change, &now, NO_ACCESS, 0 },
        { "a thread", me, set, &now, KIND, 0 }, { "a process", GetCurrentProcess(), set, &now, KIND, 0 },
        { "a timer", CreateWaitableTimerW(NULL, TRUE, NULL), set, &now, KIND, 0 }, { "a process to wait for", e, GetCurrentProcess(), &now, 0x102, 1 },
    };
    for (unsigned i = 0; i < ARRAYSIZE(events); i++) {
        ResetEvent(e);
        is(events[i].what, both(events[i].signal, events[i].wait, FALSE, events[i].time), events[i].status);
        is(events[i].what, WaitForSingleObject(e, 0) == 0, events[i].is_set);
    }
    QueueUserAPC(routine, me, 0);
    is("with an APC", both(e, unset, FALSE, &now), 0x102);
    is("which waits", ran, 0);
    is("with an APC, alertable", both(e, unset, TRUE, &now), 0xc0);
    is("which ran", ran, 1);
    const HANDLE s = CreateSemaphoreW(NULL, 0, 1, NULL), m = CreateMutexW(NULL, TRUE, NULL);
    is("a semaphore not to release", both(limited(s, SYNCHRONIZE), set, FALSE, &now), NO_ACCESS);
    is("a semaphore", both(s, set, FALSE, &now), 0);
    is("a full one", both(s, set, FALSE, &now), (int)0xc0000047);
    is("released", WaitForSingleObject(s, 0), 0);
    is("once", WaitForSingleObject(s, 0), WAIT_TIMEOUT);
    is("a mutex, without a right to it", both(limited(m, READ_CONTROL), set, FALSE, &now), 0);
    is("a mutex that is not owned", both(m, set, FALSE, &now), NOT_OWNED);
    is("nor something to wait for", both(m, none, FALSE, &now), BAD);
    const HANDLE once = CreateEventW(NULL, FALSE, FALSE, NULL);
    is("the same event", both(once, once, FALSE, &now), 0);
    is("taken by it", WaitForSingleObject(once, 0), WAIT_TIMEOUT);

    const struct { HANDLE signal; DWORD error; } fails[] = { { look, 5 }, { me, 6 }, { m, 288 }, { none, 6 } };
    for (unsigned i = 0; i < ARRAYSIZE(fails); i++) {
        SetLastError(7);
        const DWORD result = SignalObjectAndWait(fails[i].signal, set, 0, FALSE), error = GetLastError();
        is("SignalObjectAndWait", result, WAIT_FAILED);
        is("its error", error, fails[i].error);
    }
    is("SignalObjectAndWait", SignalObjectAndWait(e, unset, 0, FALSE), WAIT_TIMEOUT);
    is("SignalObjectAndWait", SignalObjectAndWait(e, set, 0, FALSE), 0);
}

/* The rights to a file that a section of it takes, by its protection: to read
 * for all but PAGE_EXECUTE, which takes only FILE_EXECUTE. An image's are the
 * same as data's; an image that never runs (SEC_IMAGE_NO_EXECUTE) is made for
 * reading alone. */
static void section_rights(void) {
    typedef NTSTATUS(NTAPI *Create)(HANDLE *, ACCESS_MASK, void *, LARGE_INTEGER *, ULONG, ULONG, HANDLE);
    const Create create = function("NtCreateSection");
    static const DWORD protections[] = { PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY, PAGE_EXECUTE,
                                         PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY };
    /* A bit for each protection, the lowest for PAGE_NOACCESS. */
    static const struct { DWORD access; int makes; } files[] = {
        { FILE_READ_ATTRIBUTES, 0 },
        { FILE_READ_DATA, 0x0a },
        { FILE_WRITE_DATA, 0 },
        { FILE_EXECUTE, 0x10 },
        { FILE_READ_DATA | FILE_WRITE_DATA, 0x0e },
        { FILE_READ_DATA | FILE_EXECUTE, 0xba },
        { FILE_WRITE_DATA | FILE_EXECUTE, 0x10 },
        { FILE_READ_DATA | FILE_WRITE_DATA | FILE_EXECUTE, 0xfe },
    };
    WCHAR own[MAX_PATH], copy[MAX_PATH + 32];
    GetModuleFileNameW(NULL, own, MAX_PATH);
    const DWORD n = GetTempPathW(MAX_PATH, copy);
    swprintf(copy + n, 32, L"gala_ntdll_%lu.exe", GetCurrentProcessId());
    is("a copy", CopyFileW(own, copy, FALSE), TRUE);
    for (unsigned i = 0; i < ARRAYSIZE(files); i++) {
        const HANDLE file = CreateFileW(copy, files[i].access, 7, NULL, OPEN_EXISTING, 0, NULL);
        is("opened", file != INVALID_HANDLE_VALUE, 1);
        for (unsigned j = 0; j < ARRAYSIZE(protections); j++) {
            const int refused = (int)(j ? 0xc0000022 : 0xc0000045);
            HANDLE section;
            char what[80];
            for (DWORD kind = SEC_COMMIT;; kind = SEC_IMAGE) {
                sprintf(what, "file %#lx, protection %#lx, %#lx", files[i].access, protections[j], kind);
                const int status = create(&section, SECTION_QUERY, NULL, NULL, protections[j], kind, file);
                is(what, status, files[i].makes >> j & 1 ? 0 : refused);
                if (status >= 0) CloseHandle(section);
                if (kind == SEC_IMAGE) break;
            }
            sprintf(what, "file %#lx, protection %#lx, never run", files[i].access, protections[j]);
            const int status = create(&section, SECTION_QUERY, NULL, NULL, protections[j], 0x11000000, file);
            is(what, status, j != 1 ? (int)0xc0000045 : files[i].makes & 2 ? 0 : refused);
            if (status >= 0) CloseHandle(section);
        }
        CloseHandle(file);
    }
    is("its end", DeleteFileW(copy), TRUE);
}

typedef NTSTATUS(NTAPI *QueryName)(HANDLE, ULONG, void *, ULONG, ULONG *);
static QueryName query;

/* The object's name: `want` after the volume's device (its number is the
 * machine's), or whole where it is not on the volume. */
static void named(const char *what, HANDLE h, const WCHAR *want) {
    static BYTE room[2048];
    UNICODE_STRING *name = (UNICODE_STRING *)room;
    ULONG needs = 0;
    is(what, h != INVALID_HANDLE_VALUE, 1);
    is(what, query(h, 1, room, sizeof room, &needs), 0);
    is(what, name->Buffer == (WCHAR *)(name + 1), 1);
    if (name->Buffer != (WCHAR *)(name + 1)) return;
    static const WCHAR volume[] = L"\\Device\\HarddiskVolume";
    const WCHAR *got = name->Buffer;
    if (!wcsncmp(got, volume, ARRAYSIZE(volume) - 1))
        for (got += ARRAYSIZE(volume) - 1; *got >= '0' && *got <= '9'; got++) {}
    is(what, wcscmp(got, want), 0);
    if (wcscmp(got, want)) printf(NAME ":   it is '%ls', not '%ls'\n", name->Buffer, want);
    is("MaximumLength", name->MaximumLength, name->Length + 2);
    is("ReturnLength", needs, sizeof *name + name->Length + 2);
}

static void names(void) {
    query = function("NtQueryObject");
    WCHAR folder[MAX_PATH], file[MAX_PATH + 32], link[MAX_PATH + 32], lower[MAX_PATH + 32], moved[MAX_PATH + 32];
    /* As the disk has it: the temporary folder's own name may be short. */
    const DWORD n = GetTempPathW(MAX_PATH, file);
    swprintf(file + n, 32, L"Gala_Names_%lu", GetCurrentProcessId());
    is("a folder", CreateDirectoryW(file, NULL), TRUE);
    GetLongPathNameW(file, folder, MAX_PATH);
    swprintf(file, MAX_PATH + 32, L"%ls\\MiXed.txt", folder);
    swprintf(link, MAX_PATH + 32, L"%ls\\Link.txt", folder);
    swprintf(moved, MAX_PATH + 32, L"%ls\\Moved.txt", folder);
    int i = -1;
    do i++, lower[i] = file[i] >= 'A' && file[i] <= 'Z' ? file[i] + 32 : file[i];
    while (file[i]);
    const HANDLE f = CreateFileW(file, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    named("a file", f, file + 2);
    is("a link", CreateHardLinkW(link, file, NULL), TRUE);
    const HANDLE by_link = CreateFileW(link, FILE_EXECUTE, 7, NULL, OPEN_EXISTING, 0, NULL);
    named("by its link, to execute", by_link, link + 2);
    const HANDLE by_lower = CreateFileW(lower, 0, 7, NULL, OPEN_EXISTING, 0, NULL);
    named("in lower case", by_lower, file + 2);
    const HANDLE d = CreateFileW(folder, 0, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    named("a folder", d, folder + 2);
    named("the root", CreateFileW(L"C:\\", 0, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL), L"\\");
    named("the volume", CreateFileW(L"\\\\.\\C:", 0, 7, NULL, OPEN_EXISTING, 0, NULL), L"");
    named("NUL", CreateFileW(L"NUL", GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL), L"\\Device\\Null");
    named("a pipe", CreateNamedPipeW(L"\\\\.\\pipe\\gala_names", 3, 0, 1, 64, 64, 0, NULL), L"\\Device\\NamedPipe\\gala_names");

    /* Too little room, and what is left alone then. */
    BYTE room[1024];
    ULONG needs = 0, full = 0;
    query(f, 1, room, sizeof room, &full);
    const ULONG header = sizeof(UNICODE_STRING);
    const struct { HANDLE h; ULONG room, needs; int status; } tight[] = {
        { f, 0, full, (int)0xc0000004 }, { f, header - 1, full, (int)0xc0000004 }, { f, header, full, (int)0x80000005 },
        { f, full - 1, full, (int)0x80000005 }, { f, full, full, 0 },
    };
    for (unsigned i = 0; i < ARRAYSIZE(tight); i++) {
        needs = 0;
        is("room", query(tight[i].h, 1, room, tight[i].room, &needs), tight[i].status);
        is("needs", needs, tight[i].needs);
    }
    const HANDLE e = CreateEventW(NULL, FALSE, FALSE, NULL);
    is("nameless, no room", query(e, 1, room, header - 1, &needs), (int)0xc0000004);
    is("nameless, needs", needs, header);
    is("nameless", query(e, 1, room, header, &needs), 0);
    is("nameless, length", ((UNICODE_STRING *)room)->Length, 0);
    is("nameless, string", ((UNICODE_STRING *)room)->Buffer == NULL, 1);

    is("moved", MoveFileW(file, moved), TRUE);
    named("after a move", f, moved + 2);
    named("its link after that", by_link, link + 2);
    CloseHandle(f), CloseHandle(by_link), CloseHandle(by_lower), CloseHandle(d);
    is("the end", DeleteFileW(moved) && DeleteFileW(link) && RemoveDirectoryW(folder), 1);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    comparisons();
    strings();
    signals();
    section_rights();
    names();
    if (differ) printf(NAME ": %d of %d checks differ\n", differ, checks);
    else printf(NAME ": ok (%d checks)\n", checks);
    return differ != 0;
}
