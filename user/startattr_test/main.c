/* Start-up attributes (PROC_THREAD_ATTRIBUTE_LIST): how long a list is, the
 * sizes attributes have and the order of the errors, what CreateProcess
 * makes of a list and of the STARTUPINFOEX that holds it, and which handles
 * a child gets with PROC_THREAD_ATTRIBUTE_HANDLE_LIST. The expected values
 * are Windows 11's, the same for x64 and x86 programs but for the sizes.
 * What the mitigation policies among them do is mitigation_test's, the job
 * list's job_test's and the pseudo console's conpty_test's.
 *
 * Left out: attributes gala does not have, but for their sizes, and which
 * standard handles a child gets.
 *
 * Children are this program: `plain` ends with 5, `policy` with its
 * extension point policy, and `set <handle>...` sets those events and ends
 * with a bit for each it could set. Prints every check that differs, then
 * "startattr_test: ok (N checks)" or how many differ. build.sh builds it
 * with mingw, for x86 too (wow64_startattr_test). */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

#ifndef NAME
#define NAME "startattr_test"
#endif

#define X64 (sizeof(void *) == 8)
#define PARENT_PROCESS 0x20000
#define HANDLE_LIST 0x20002
#define PREFERRED_NODE 0x20004
#define MITIGATION_POLICY 0x20007
#define CAPABILITIES 0x20009
#define PROTECTION_LEVEL 0x2000b
#define JOB_LIST 0x2000d
#define CHILD_POLICY 0x2000e
#define ALL_PACKAGES_POLICY 0x2000f
#define WIN32K_FILTER 0x20010
#define DESKTOP_APP_POLICY 0x20012
#define PSEUDO_CONSOLE 0x20016
#define MITIGATION_AUDIT 0x20018
#define MACHINE_TYPE 0x20019
#define COMPONENT_FILTER 0x2001a
#define THREAD_AFFINITY 0x30003
#define THREAD_PROCESSOR 0x30005

/* What `start` answers for a child that ended with a code. */
#define ENDED 0x1000000
/* The child's extension point policy, on. */
#define NO_EXTENSION_POINTS (1ull << 32)

static WCHAR self[MAX_PATH];
static int checks, differ;

static void is(const char *what, long long got, long long want) {
    checks++;
    if (got == want) return;
    differ++;
    printf(NAME ": check %d (%s): got %#llx, not %#llx\n", checks, what, got, want);
}

/* An empty list with room for `room` attributes, always the same one. */
static LPPROC_THREAD_ATTRIBUTE_LIST list(DWORD room) {
    static DWORD64 memory[256];
    SIZE_T size = sizeof memory;
    return InitializeProcThreadAttributeList((void *)memory, room, 0, &size) ? (void *)memory : NULL;
}

/* UpdateProcThreadAttribute: 0, or the error. */
static DWORD add(LPPROC_THREAD_ATTRIBUTE_LIST l, DWORD_PTR attribute, void *value, SIZE_T size) {
    return UpdateProcThreadAttribute(l, 0, attribute, value, size, NULL, NULL) ? 0 : GetLastError();
}

/* Starts this program: the error, or ENDED and the code it ended with. */
static DWORD start(const WCHAR *what, STARTUPINFOEXW *si, BOOL inherit, DWORD flags) {
    WCHAR line[MAX_PATH + 200];
    PROCESS_INFORMATION pi;
    DWORD code = 0xffffff;
    _snwprintf(line, MAX_PATH + 200, L"\"%ls\" %ls", self, what);
    if (!CreateProcessW(self, line, NULL, NULL, inherit, flags, NULL, NULL, &si->StartupInfo, &pi))
        return GetLastError();
    if (WaitForSingleObject(pi.hProcess, 60000) == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return ENDED | code;
}

/* Starts it with `l`. */
static DWORD start_with(const WCHAR *what, LPPROC_THREAD_ATTRIBUTE_LIST l, BOOL inherit) {
    STARTUPINFOEXW si;
    ZeroMemory(&si, sizeof si);
    si.StartupInfo.cb = sizeof si;
    si.lpAttributeList = l;
    return start(what, &si, inherit, EXTENDED_STARTUPINFO_PRESENT);
}

static void how_long(void) {
    static DWORD64 memory[256];
    char name[60];
    for (DWORD room = 0; room <= 40; room++) {
        const SIZE_T needed = room > 37 ? 0 : X64 ? 24 + 24 * room : 20 + 12 * room;
        SIZE_T size = 0;
        _snprintf(name, 60, "room for %lu", room);
        is(name, InitializeProcThreadAttributeList(NULL, room, 0, &size), FALSE);
        is(name, GetLastError(), room > 37 ? 87 : 122);
        is(name, size, needed);
        if (room > 37) continue;
        size = needed - 1;
        is(name, InitializeProcThreadAttributeList((void *)memory, room, 0, &size), FALSE);
        is(name, GetLastError(), 122);
        is(name, size, needed);
        is(name, InitializeProcThreadAttributeList((void *)memory, room, 0, &size), TRUE);
        size += 100;
        is(name, InitializeProcThreadAttributeList((void *)memory, room, 0, &size), TRUE);
        is(name, InitializeProcThreadAttributeList((void *)memory, room, 1, &size), FALSE);
        is(name, GetLastError(), 87);
    }
}

static void sizes(void) {
    static const struct {
        DWORD attribute;
        /* The size it has (x64, x86), what others fail with, and whether
         * gala has it. */
        BYTE x64, x86, error;
        BOOL there;
    } attributes[] = {
        {PARENT_PROCESS, 8, 4, 24, FALSE},
        {PREFERRED_NODE, 2, 2, 24, TRUE},
        {CAPABILITIES, 24, 16, 87, FALSE},
        {PROTECTION_LEVEL, 4, 4, 24, FALSE},
        {CHILD_POLICY, 4, 4, 24, TRUE},
        {ALL_PACKAGES_POLICY, 4, 4, 24, TRUE},
        {WIN32K_FILTER, 8, 8, 24, FALSE},
        {DESKTOP_APP_POLICY, 4, 4, 24, TRUE},
        {PSEUDO_CONSOLE, 8, 4, 24, TRUE},
        {MACHINE_TYPE, 2, 2, 24, FALSE},
        {COMPONENT_FILTER, 4, 4, 24, TRUE},
        {THREAD_AFFINITY, 16, 12, 24, TRUE},
        {THREAD_PROCESSOR, 4, 4, 24, TRUE},
    };
    DWORD64 value[8] = {0};
    char name[60];
    for (unsigned i = 0; i < sizeof attributes / sizeof *attributes; i++) {
        const SIZE_T right = X64 ? attributes[i].x64 : attributes[i].x86;
        for (SIZE_T size = 0; size <= 40; size++) {
            if (size == right && !attributes[i].there) continue;
            _snprintf(name, 60, "%#lx, %lu bytes", attributes[i].attribute, (DWORD)size);
            is(name, add(list(1), attributes[i].attribute, value, size), size == right ? 0 : attributes[i].error);
        }
    }
    for (SIZE_T size = 0; size <= 40; size++) {
        const DWORD error = size == 4 || size == 8 || size == 16 ? 0 : 24;
        _snprintf(name, 60, "policies, %lu bytes", (DWORD)size);
        is(name, add(list(1), MITIGATION_POLICY, value, size), error);
        if (error) is(name, add(list(1), MITIGATION_AUDIT, value, size), error);
        _snprintf(name, 60, "handles, %lu bytes", (DWORD)size);
        is(name, add(list(1), HANDLE_LIST, value, size), size && size % sizeof(HANDLE) == 0 ? 0 : 24);
        is(name, add(list(1), JOB_LIST, value, size), size && size % sizeof(HANDLE) == 0 ? 0 : 24);
    }
}

static void order(void) {
    DWORD64 value[2] = {0};
    SIZE_T size;
    LPPROC_THREAD_ATTRIBUTE_LIST l = list(2);
    is("the first", add(l, HANDLE_LIST, value, sizeof(HANDLE)), 0);
    is("again", add(l, HANDLE_LIST, value, sizeof(HANDLE)), 698);
    is("again, a wrong size", add(l, HANDLE_LIST, value, 3), 698);
    is("another, a wrong size", add(l, MITIGATION_POLICY, value, 3), 24);
    is("none", add(l, 0x20001, value, 8), 50);
    is("none, a wrong size", add(l, 0x20001, value, 3), 50);
    is("flags", UpdateProcThreadAttribute(l, 1, MITIGATION_POLICY, value, 8, NULL, NULL), FALSE);
    is("flags", GetLastError(), 87);
    is("previous", UpdateProcThreadAttribute(l, 0, MITIGATION_POLICY, value, 8, value, NULL), FALSE);
    is("previous", GetLastError(), 87);
    is("a size", UpdateProcThreadAttribute(l, 0, MITIGATION_POLICY, value, 8, NULL, &size), FALSE);
    is("a size", GetLastError(), 87);
    is("the second", add(l, MITIGATION_POLICY, value, 8), 0);
    is("full, again", add(l, HANDLE_LIST, value, sizeof(HANDLE)), 31);
    is("full, another", add(l, CHILD_POLICY, value, 4), 31);
    is("full, a wrong size", add(l, CHILD_POLICY, value, 3), 31);
    is("full, none", add(l, 0x20001, value, 8), 31);
    is("no room", add(list(0), CHILD_POLICY, value, 4), 31);
    /* An attribute has all of its flags. */
    static const DWORD others[] = {0x7, 0x60007, 0x30007, 0xa0007, 0x3, 0x20003, 0x20005};
    for (unsigned i = 0; i < sizeof others / sizeof *others; i++)
        is("other flags", add(list(1), others[i], value, 8), 50);
    is("no value", add(list(1), HANDLE_LIST, NULL, sizeof(HANDLE)), 0);
    is("no value", add(list(1), MITIGATION_POLICY, NULL, 8), 0);
}

static void startup_info(void) {
    STARTUPINFOEXW si;
    DWORD64 value = NO_EXTENSION_POINTS;
    char name[60];
    ZeroMemory(&si, sizeof si);
    si.lpAttributeList = list(1);
    add(si.lpAttributeList, MITIGATION_POLICY, &value, 8);
    /* With the flag the size must be right; without it nobody asks. */
    static const int sizes[] = {-1000, -16, -8, -4, 0, 4, 8, 16};
    for (unsigned i = 0; i < sizeof sizes / sizeof *sizes; i++) {
        si.StartupInfo.cb = sizes[i] == -1000 ? 0 : sizeof si + sizes[i];
        _snprintf(name, 60, "cb %lu", si.StartupInfo.cb);
        is(name, start(L"policy", &si, FALSE, EXTENDED_STARTUPINFO_PRESENT), sizes[i] ? 87 : ENDED | 1);
        is(name, start(L"policy", &si, FALSE, 0), ENDED);
    }
    is("no list", start_with(L"policy", NULL, FALSE), ENDED);
    is("an empty list", start_with(L"policy", list(0), FALSE), ENDED);
    is("only room", start_with(L"policy", list(3), FALSE), ENDED);
    /* A value is read when the program starts. */
    value = 0;
    LPPROC_THREAD_ATTRIBUTE_LIST l = list(1);
    add(l, MITIGATION_POLICY, &value, 8);
    value = NO_EXTENSION_POINTS;
    is("a later value", start_with(L"policy", l, FALSE), ENDED | 1);
}

/* The handles: `a` and `b` are inheritable events, `c` is one that is not. */
static HANDLE a, b, c;

/* Which of the three a child gets that is started with `l`: a bit each, or
 * the error. */
static DWORD given(LPPROC_THREAD_ATTRIBUTE_LIST l, BOOL inherit) {
    WCHAR what[100];
    _snwprintf(what, 100, L"set %llu %llu %llu", (DWORD64)(ULONG_PTR)a, (DWORD64)(ULONG_PTR)b, (DWORD64)(ULONG_PTR)c);
    ResetEvent(a), ResetEvent(b), ResetEvent(c);
    const DWORD got = start_with(what, l, inherit);
    if (!(got & ENDED)) return got;
    DWORD set = 0;
    if (WaitForSingleObject(a, 0) == WAIT_OBJECT_0) set |= 1;
    if (WaitForSingleObject(b, 0) == WAIT_OBJECT_0) set |= 2;
    if (WaitForSingleObject(c, 0) == WAIT_OBJECT_0) set |= 4;
    is("what the child says it set", got & 0xffffff, set);
    return ENDED | set;
}

static void handles(void) {
    /* Values no child has handles of its own at. */
    for (int i = 0; i < 300; i++) CreateEventW(NULL, TRUE, FALSE, NULL);
    SECURITY_ATTRIBUTES yes = {sizeof yes, NULL, TRUE};
    a = CreateEventW(&yes, TRUE, FALSE, NULL);
    b = CreateEventW(&yes, TRUE, FALSE, NULL);
    c = CreateEventW(NULL, TRUE, FALSE, NULL);
    const HANDLE no_handle = (HANDLE)0x7ff4;
    const struct {
        const char *name;
        HANDLE list[3];
        int count;
        DWORD want;
    } lists[] = {
        {"{a}", {a}, 1, ENDED | 1},
        {"{b, a}", {b, a}, 2, ENDED | 3},
        {"{a, a}", {a, a}, 2, 87},
        {"{c}", {c}, 1, 87},
        {"{a, c}", {a, c}, 2, 87},
        {"{NULL}", {NULL}, 1, ENDED},
        {"{a, NULL}", {a, NULL}, 2, ENDED},
        {"{NULL, NULL}", {NULL, NULL}, 2, 87},
        {"{NULL, c}", {NULL, c}, 2, ENDED},
        {"{no handle}", {no_handle}, 1, 87},
        {"{no handle, NULL}", {no_handle, NULL}, 2, 87},
        {"{-1}", {(HANDLE)(LONG_PTR)-1}, 1, 87},
        {"{-2}", {(HANDLE)(LONG_PTR)-2}, 1, 87},
        {"{a, -1}", {a, (HANDLE)(LONG_PTR)-1}, 2, 87},
        {"{a | 1}", {(HANDLE)((ULONG_PTR)a | 1)}, 1, 87},
    };
    is("all", given(NULL, TRUE), ENDED | 3);
    is("none", given(NULL, FALSE), ENDED);
    for (unsigned i = 0; i < sizeof lists / sizeof *lists; i++) {
        LPPROC_THREAD_ATTRIBUTE_LIST l = list(1);
        add(l, HANDLE_LIST, (void *)lists[i].list, lists[i].count * sizeof(HANDLE));
        is(lists[i].name, given(l, TRUE), lists[i].want);
        is(lists[i].name, given(l, FALSE), 87);
    }
}

/* What else CreateProcess takes and refuses. */
static void others(void) {
    static const struct {
        DWORD attribute;
        BYTE size;
        DWORD value, error;
    } given[] = {
        {PREFERRED_NODE, 2, 0, 0},
        {PREFERRED_NODE, 2, 1, 87},
        {PREFERRED_NODE, 2, 0xffff, 87},
        {ALL_PACKAGES_POLICY, 4, 0, 0},
        {ALL_PACKAGES_POLICY, 4, 1, 0},
        {DESKTOP_APP_POLICY, 4, 0, 0},
        {DESKTOP_APP_POLICY, 4, 1, 0},
        {DESKTOP_APP_POLICY, 4, 2, 0},
        {DESKTOP_APP_POLICY, 4, 3, 87},
        {DESKTOP_APP_POLICY, 4, 4, 0},
        {DESKTOP_APP_POLICY, 4, 8, 1314},
        {COMPONENT_FILTER, 4, 0, 0},
        {COMPONENT_FILTER, 4, 1, 0},
        {COMPONENT_FILTER, 4, 2, 87},
        {THREAD_PROCESSOR, 4, 0, 87},
    };
    char name[60];
    for (unsigned i = 0; i < sizeof given / sizeof *given; i++) {
        DWORD value = given[i].value;
        LPPROC_THREAD_ATTRIBUTE_LIST l = list(1);
        add(l, given[i].attribute, &value, given[i].size);
        _snprintf(name, 60, "%#lx = %#lx", given[i].attribute, value);
        is(name, start_with(L"plain", l, FALSE), given[i].error ? given[i].error : ENDED | 5);
    }
    GROUP_AFFINITY affinity = {.Mask = 1};
    LPPROC_THREAD_ATTRIBUTE_LIST l = list(1);
    add(l, THREAD_AFFINITY, &affinity, sizeof affinity);
    is("a thread's affinity", start_with(L"plain", l, FALSE), 87);
    void *console = NULL;
    l = list(1);
    add(l, PSEUDO_CONSOLE, console, sizeof console);
    is("no pseudo console", start_with(L"plain", l, FALSE), 87);
}

static DWORD WINAPI nothing(LPVOID p) {
    return (DWORD)(ULONG_PTR)p;
}

/* CreateRemoteThreadEx takes a thread's attributes alone. */
static DWORD thread_with(DWORD_PTR attribute, void *value, SIZE_T size) {
    LPPROC_THREAD_ATTRIBUTE_LIST l = list(1);
    add(l, attribute, value, size);
    HANDLE t = CreateRemoteThreadEx(GetCurrentProcess(), NULL, 0, nothing, NULL, 0, l, NULL);
    if (!t) return GetLastError();
    WaitForSingleObject(t, 60000);
    CloseHandle(t);
    return 0;
}

static void threads(void) {
    GROUP_AFFINITY affinity = {.Mask = 1};
    PROCESSOR_NUMBER processor = {0};
    DWORD64 zero = 0;
    HANDLE one[1] = {a};
    is("a thread's affinity", thread_with(THREAD_AFFINITY, &affinity, sizeof affinity), 0);
    is("a thread's processor", thread_with(THREAD_PROCESSOR, &processor, sizeof processor), 0);
    is("a thread's policies", thread_with(MITIGATION_POLICY, &zero, 8), 87);
    is("a thread's handles", thread_with(HANDLE_LIST, one, sizeof one), 87);
}

static DWORD child(int argc, WCHAR **argv) {
    if (!wcscmp(argv[1], L"plain")) return 5;
    if (!wcscmp(argv[1], L"policy")) {
        typedef BOOL(WINAPI * Get)(HANDLE, int, PVOID, SIZE_T);
        const Get get =
            (Get)(void *)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "GetProcessMitigationPolicy");
        DWORD on = 0;
        return get(GetCurrentProcess(), 6, &on, 4) ? on : 77;
    }
    DWORD set = 0;
    for (int i = 2; i < argc; i++)
        if (SetEvent((HANDLE)(ULONG_PTR)_wcstoui64(argv[i], NULL, 10))) set |= 1u << (i - 2);
    return set;
}

int wmain(int argc, WCHAR **argv);
int wmain(int argc, WCHAR **argv) {
    if (argc > 1) return child(argc, argv);
    setvbuf(stdout, NULL, _IONBF, 0);
    GetModuleFileNameW(NULL, self, MAX_PATH);
    how_long();
    sizes();
    order();
    startup_info();
    handles();
    others();
    threads();
    if (differ) printf(NAME ": %d of %d checks differ\n", differ, checks);
    else printf(NAME ": ok (%d checks)\n", checks);
    return differ != 0;
}
