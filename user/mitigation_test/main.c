/* Process mitigation policies: what a program gives up for good, by itself
 * (SetProcessMitigationPolicy) or by how it was started
 * (PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY and _CHILD_PROCESS_POLICY), what
 * its children inherit of it, and what the policies block that a kernel can
 * hold by itself: making code, starting programs, file system controls,
 * images with a low label; and whose DLLs come first where System32's are
 * to be preferred. The expected values are Windows 11's, the same for x64
 * and x86 programs.
 *
 * Left out, for they depend on the program's flags or on the processor:
 * DEP, what randomises addresses from the start, shadow stacks.
 *
 * Each policy is tried in a child of its own, which answers with its exit
 * code. Prints every check that differs, then "mitigation_test: ok (N
 * checks)" or how many differ. build.sh builds it with mingw, for x86 too
 * (wow64_mitigation_test); it must not import user32.dll, which does not
 * load where window calls are given up. */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winioctl.h>
#include <aclapi.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

#ifndef NAME
#define NAME "mitigation_test"
#endif

#define MITIGATION 0x20007    /* PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY */
#define CHILD_POLICY 0x2000e  /* PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY */
#define DYNAMIC_CODE_BLOCKED 1655
#define CHILD_PROCESS_BLOCKED 367

/* PROCESS_MITIGATION_POLICY */
enum {
    DEP = 0,
    ASLR = 1,
    DYNAMIC_CODE = 2,
    STRICT_HANDLES = 3,
    SYSTEM_CALLS = 4,
    MASK = 5,
    EXTENSION_POINTS = 6,
    CONTROL_FLOW = 7,
    SIGNATURE = 8,
    FONTS = 9,
    IMAGE_LOAD = 10,
    CHILD_PROCESS = 13,
    SIDE_CHANNEL = 14,
    REDIRECTION = 16,
};

typedef BOOL(WINAPI *Get)(HANDLE, int, PVOID, SIZE_T);
typedef BOOL(WINAPI *Set)(int, PVOID, SIZE_T);
typedef BOOL(WINAPI *ThreadInformation)(HANDLE, int, LPVOID, DWORD);
typedef LONG(NTAPI *Query)(HANDLE, int, PVOID, ULONG, PULONG);
typedef LONG(NTAPI *Change)(HANDLE, int, PVOID, ULONG);

static Get get;
static Set set;
static ThreadInformation set_thread, get_thread;
static Query query;
static Change change;
static WCHAR self[MAX_PATH];
static int checks, differ;

static void is(const char *what, long long got, long long want) {
    checks++;
    if (got == want) return;
    differ++;
    printf(NAME ": check %d (%s): got %#llx, not %#llx\n", checks, what, got, want);
}

/* A call that must succeed (0) or fail with an error. */
#define CALL(call, want)                                                                           \
    do {                                                                                           \
        SetLastError(0);                                                                           \
        const BOOL it_worked = (call) != 0;                                                        \
        const DWORD its_error = it_worked ? 0 : GetLastError();                                    \
        is(#call, its_error, want);                                                                \
    } while (0)

static DWORD value(int policy) {
    DWORD v = 0;
    return get(GetCurrentProcess(), policy, &v, 4) ? v : 0xbad;
}

/* Runs `what` in a child with an attribute (0: none) of `size` bytes: its
 * exit code, or the error CreateProcess failed with and 0x80000000. */
static DWORD run(const WCHAR *what, DWORD_PTR attribute, void *given, SIZE_T size) {
    WCHAR line[MAX_PATH + 100];
    STARTUPINFOEXW si;
    PROCESS_INFORMATION pi;
    SIZE_T n = 0;
    ZeroMemory(&si, sizeof si);
    si.StartupInfo.cb = sizeof si;
    InitializeProcThreadAttributeList(NULL, 1, 0, &n);
    si.lpAttributeList = malloc(n);
    if (!InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &n)) return 0x80000001;
    if (attribute && !UpdateProcThreadAttribute(si.lpAttributeList, 0, attribute, given, size, NULL, NULL))
        return 0x90000000 | GetLastError();
    _snwprintf(line, MAX_PATH + 100, L"\"%ls\" %ls", self, what);
    const BOOL started = CreateProcessW(self, line, NULL, NULL, FALSE, EXTENDED_STARTUPINFO_PRESENT, NULL, NULL,
                                        &si.StartupInfo, &pi);
    const DWORD error = GetLastError();
    DeleteProcThreadAttributeList(si.lpAttributeList);
    free(si.lpAttributeList);
    if (!started) return 0x80000000 | error;
    DWORD code = 0xffffffff;
    if (WaitForSingleObject(pi.hProcess, 60000) == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return code;
}

/* ---- By itself ---- */

/* Sets `policy` to `flags`, then to nothing: the first error << 16, the
 * second << 8, and the flags that are on because of it. */
static DWORD set_twice(int policy, DWORD flags) {
    DWORD zero = 0;
    const DWORD before = value(policy);
    const DWORD error = set(policy, &flags, 4) ? 0 : GetLastError();
    const DWORD after = value(policy);
    const DWORD second = set(policy, &zero, 4) ? 0 : GetLastError();
    if (value(policy) != after) return 0xbad0000;
    return error << 16 | second << 8 | (after & ~before);
}

static void by_itself(void) {
    /* A policy that is on stays on (5); flags there are not are refused
     * (87); a policy's audit flag goes when the policy itself comes. */
    static const struct {
        int policy;
        DWORD flags, error, second, on;
    } sets[] = {
        {DYNAMIC_CODE, 0, 0, 0, 0},
        {DYNAMIC_CODE, 1, 0, 5, 1},
        {DYNAMIC_CODE, 2, 87, 0, 0},
        {DYNAMIC_CODE, 3, 0, 5, 3},
        {DYNAMIC_CODE, 4, 87, 0, 0},
        {DYNAMIC_CODE, 5, 0, 5, 5},
        {DYNAMIC_CODE, 6, 87, 0, 0},
        {DYNAMIC_CODE, 7, 0, 5, 7},
        {DYNAMIC_CODE, 8, 0, 5, 8},
        {DYNAMIC_CODE, 9, 0, 5, 1},
        {DYNAMIC_CODE, 12, 87, 0, 0},
        {DYNAMIC_CODE, 15, 0, 5, 7},
        {DYNAMIC_CODE, 16, 87, 0, 0},
        {STRICT_HANDLES, 0, 0, 0, 0},
        {STRICT_HANDLES, 1, 87, 0, 0},
        {STRICT_HANDLES, 2, 87, 0, 0},
        {STRICT_HANDLES, 3, 0, 5, 3},
        {STRICT_HANDLES, 7, 87, 0, 0},
        {SYSTEM_CALLS, 1, 0, 5, 1},
        {SYSTEM_CALLS, 2, 0, 5, 2},
        {SYSTEM_CALLS, 4, 0, 5, 4},
        {SYSTEM_CALLS, 5, 0, 5, 5},
        {SYSTEM_CALLS, 8, 0, 5, 8},
        {SYSTEM_CALLS, 15, 0, 5, 5},
        {SYSTEM_CALLS, 16, 87, 0, 0},
        {EXTENSION_POINTS, 1, 0, 5, 1},
        {EXTENSION_POINTS, 2, 87, 0, 0},
        {CONTROL_FLOW, 0, 5, 5, 0},
        {CONTROL_FLOW, 1, 5, 5, 0},
        {CONTROL_FLOW, 2, 5, 5, 0},
        {CONTROL_FLOW, 4, 5, 5, 0},
        {CONTROL_FLOW, 8, 50, 5, 0},
        {CONTROL_FLOW, 16, 50, 5, 0},
        {CONTROL_FLOW, 32, 87, 5, 0},
        {SIGNATURE, 1, 0, 5, 5},
        {SIGNATURE, 2, 5, 0, 0},
        {SIGNATURE, 3, 87, 0, 0},
        {SIGNATURE, 4, 0, 0, 4},
        {SIGNATURE, 5, 0, 5, 5},
        {SIGNATURE, 6, 5, 0, 0},
        {SIGNATURE, 8, 0, 5, 12},
        {SIGNATURE, 9, 0, 5, 5},
        {SIGNATURE, 16, 0, 5, 20},
        {SIGNATURE, 24, 87, 0, 0},
        {SIGNATURE, 32, 87, 0, 0},
        {FONTS, 1, 0, 5, 1},
        {FONTS, 2, 0, 5, 2},
        {FONTS, 3, 0, 5, 1},
        {FONTS, 4, 87, 0, 0},
        {IMAGE_LOAD, 1, 0, 5, 1},
        {IMAGE_LOAD, 2, 0, 5, 2},
        {IMAGE_LOAD, 4, 0, 5, 4},
        {IMAGE_LOAD, 7, 0, 5, 7},
        {IMAGE_LOAD, 8, 0, 5, 8},
        {IMAGE_LOAD, 16, 0, 5, 16},
        {IMAGE_LOAD, 31, 0, 5, 7},
        {IMAGE_LOAD, 32, 87, 0, 0},
        {CHILD_PROCESS, 1, 0, 5, 1},
        {CHILD_PROCESS, 2, 0, 5, 2},
        {CHILD_PROCESS, 3, 0, 5, 1},
        {CHILD_PROCESS, 4, 87, 0, 0},
        {CHILD_PROCESS, 5, 0, 5, 5},
        {CHILD_PROCESS, 8, 87, 0, 0},
        {SIDE_CHANNEL, 1, 0, 5, 1},
        {SIDE_CHANNEL, 31, 0, 5, 31},
        {SIDE_CHANNEL, 32, 87, 0, 0},
        {REDIRECTION, 1, 0, 5, 1},
        {REDIRECTION, 2, 0, 5, 2},
        {REDIRECTION, 3, 0, 5, 1},
        {REDIRECTION, 4, 87, 0, 0},
        /* None of these can be turned on by oneself. */
        {MASK, 1, 87, 87, 0},
        {11, 1, 87, 87, 0},
        {12, 1, 87, 87, 0},
        {17, 1, 87, 87, 0},
        {18, 1, 87, 87, 0},
        {19, 1, 87, 87, 0},
        {25, 1, 87, 87, 0},
    };
    WCHAR what[60];
    char name[60];
    for (unsigned i = 0; i < sizeof sets / sizeof *sets; i++) {
        _snwprintf(what, 60, L"set %d %lu", sets[i].policy, sets[i].flags);
        _snprintf(name, 60, "set policy %d to %#lx", sets[i].policy, sets[i].flags);
        is(name, run(what, 0, NULL, 0), sets[i].error << 16 | sets[i].second << 8 | sets[i].on);
    }

    /* Lengths, and the mask of what the start-up attribute takes. */
    BYTE b[64];
    for (SIZE_T size = 0; size <= 32; size++) {
        ZeroMemory(b, sizeof b);
        CALL(get(GetCurrentProcess(), EXTENSION_POINTS, b, size), size == 4 ? 0 : 87);
        CALL(set(EXTENSION_POINTS, b, size), size == 4 ? 0 : 87);
        CALL(get(GetCurrentProcess(), DEP, b, size), size == 8 ? 0 : 87);
    }
    ULONG64 mask[3] = {0, 0, 7};
    CALL(get(GetCurrentProcess(), MASK, mask, 8), 0);
    is("the first word's mask", mask[0], 0x3333333333333303);
    is("nothing more", mask[1], 0);
    CALL(get(GetCurrentProcess(), MASK, mask, 16), 0);
    is("the second word's mask", mask[1], 0x0333333333333330);
    CALL(get(GetCurrentProcess(), MASK, mask, 24), 0);
    is("a third word", mask[2], 0);
    CALL(get(GetCurrentProcess(), MASK, mask, 4), 87);
    CALL(get(GetCurrentProcess(), 17, b, 4), 50);
    CALL(get(GetCurrentProcess(), 19, b, 4), 87);

    /* The service below: { policy, flags }. */
    ULONG info[4] = {EXTENSION_POINTS, 7, 7, 7}, length = 7;
    is("the query", (ULONG)query(GetCurrentProcess(), 52, info, 8, &length), 0);
    is("its flags", info[1], 0);
    is("too long", (ULONG)query(GetCurrentProcess(), 52, info, 12, &length), 0xc0000004);
    is("too short", (ULONG)query(GetCurrentProcess(), 52, info, 4, &length), 0xc0000004);
    static const int not_there[] = {DEP, MASK, 17, 18, 19, 20};
    for (unsigned i = 0; i < sizeof not_there / sizeof *not_there; i++) {
        info[0] = not_there[i];
        is("not there", (ULONG)query(GetCurrentProcess(), 52, info, 8, &length), 0xc00000bb);
    }
    static const struct {
        ULONG info[2], size, status;
    } natives[] = {
        {{EXTENSION_POINTS, 0}, 8, 0},
        {{EXTENSION_POINTS, 0}, 4, 0xc0000004},
        {{EXTENSION_POINTS, 0}, 12, 0xc0000004},
        {{EXTENSION_POINTS, 2}, 8, 0xc000000d},
        {{CONTROL_FLOW, 1}, 8, 0xc0000022},
        {{MASK, 0}, 8, 0xc00000bb},
        {{25, 0}, 8, 0xc00000bb},
    };
    for (unsigned i = 0; i < sizeof natives / sizeof *natives; i++)
        is("the change", (ULONG)change(GetCurrentProcess(), 52, (void *)natives[i].info, natives[i].size),
           natives[i].status);
}

/* Another process's policies: with any right to ask, but DEP. */
static void of_another(void) {
    WCHAR line[MAX_PATH + 100];
    STARTUPINFOW si = {.cb = sizeof si};
    PROCESS_INFORMATION pi;
    HANDLE ready = CreateEventW(NULL, TRUE, FALSE, L"gala_mitigation_ready");
    HANDLE end = CreateEventW(NULL, TRUE, FALSE, L"gala_mitigation_end");
    _snwprintf(line, MAX_PATH + 100, L"\"%ls\" wait", self);
    CALL(CreateProcessW(self, line, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), 0);
    HANDLE any[2] = {ready, pi.hProcess};
    is("the other one is ready", WaitForMultipleObjects(2, any, FALSE, 60000), WAIT_OBJECT_0);
    static const struct {
        DWORD access, policy, dep;
    } rights[] = {
        {PROCESS_QUERY_INFORMATION, 0, 0},
        {PROCESS_QUERY_LIMITED_INFORMATION, 0, 5},
        {PROCESS_VM_READ, 5, 5},
        {PROCESS_SET_INFORMATION, 5, 5},
    };
    for (unsigned i = 0; i < sizeof rights / sizeof *rights; i++) {
        DWORD v = 7, d[2];
        HANDLE p = OpenProcess(rights[i].access, FALSE, pi.dwProcessId);
        CALL(p, 0);
        CALL(get(p, EXTENSION_POINTS, &v, 4), rights[i].policy);
        if (!rights[i].policy) is("its policy", v, 1);
        CALL(get(p, DEP, d, 8), rights[i].dep);
        CloseHandle(p);
    }
    /* Nobody changes another's. */
    ULONG info[2] = {FONTS, 1};
    is("change another's", (ULONG)change(pi.hProcess, 52, info, 8), 0xc000000d);
    SetEvent(end);
    WaitForSingleObject(pi.hProcess, 60000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(ready);
    CloseHandle(end);
}

/* ---- Given at the start ---- */

static void at_the_start(void) {
    /* Bit `shift` of word `word` to `on`: the child's `policy` is `own`,
     * its child's `inherited`. 1 is always on, 2 always off, and 3 what
     * the option says, or refused. */
    static const struct {
        int word, shift, on, policy;
        DWORD own, inherited;
    } given[] = {
        {0, 0, 1, FONTS, 0, 0},
        {0, 1, 1, FONTS, 0, 0},
        {0, 2, 1, FONTS, 0, 0},
        {0, 8, 1, ASLR, 2, 0},
        {0, 8, 2, ASLR, 0, 0},
        {0, 8, 3, ASLR, 10, 0},
        {0, 12, 1, FONTS, 0, 0},
        {0, 12, 2, FONTS, 0, 0},
        {0, 16, 1, FONTS, 0, 0},
        {0, 16, 2, FONTS, 0, 0},
        {0, 20, 1, FONTS, 0, 0},
        {0, 20, 2, FONTS, 0, 0},
        {0, 24, 1, STRICT_HANDLES, 3, 0},
        {0, 24, 2, STRICT_HANDLES, 0, 0},
        {0, 28, 1, SYSTEM_CALLS, 1, 1},
        {0, 28, 2, SYSTEM_CALLS, 0, 0},
        {0, 32, 1, EXTENSION_POINTS, 1, 0},
        {0, 32, 2, EXTENSION_POINTS, 0, 0},
        {0, 36, 1, DYNAMIC_CODE, 1, 0},
        {0, 36, 2, DYNAMIC_CODE, 0, 0},
        {0, 36, 3, DYNAMIC_CODE, 3, 0},
        {0, 40, 1, CONTROL_FLOW, 1, 0},
        {0, 40, 2, CONTROL_FLOW, 0, 0},
        {0, 40, 3, CONTROL_FLOW, 3, 0},
        {0, 44, 1, SIGNATURE, 5, 0},
        {0, 44, 2, SIGNATURE, 0, 0},
        {0, 44, 3, SIGNATURE, 6, 0},
        {0, 48, 1, FONTS, 1, 0},
        {0, 48, 2, FONTS, 0, 0},
        {0, 48, 3, FONTS, 2, 0},
        {0, 52, 1, IMAGE_LOAD, 1, 1},
        {0, 52, 2, IMAGE_LOAD, 0, 0},
        {0, 56, 1, IMAGE_LOAD, 2, 2},
        {0, 56, 2, IMAGE_LOAD, 0, 0},
        {0, 60, 1, IMAGE_LOAD, 4, 4},
        {0, 60, 2, IMAGE_LOAD, 0, 0},
        {1, 4, 1, FONTS, 0, 0},
        {1, 4, 3, FONTS, 0, 0},
        {1, 8, 1, FONTS, 0, 0},
        {1, 12, 1, FONTS, 0, 0},
        {1, 12, 3, FONTS, 0, 0},
        {1, 16, 1, SIDE_CHANNEL, 1, 0},
        {1, 16, 2, SIDE_CHANNEL, 0, 0},
        {1, 20, 1, DYNAMIC_CODE, 4, 0},
        {1, 20, 2, DYNAMIC_CODE, 0, 0},
        {1, 24, 1, SIDE_CHANNEL, 8, 0},
        {1, 28, 1, FONTS, 0, 0},
        {1, 28, 3, FONTS, 0, 0},
        {1, 32, 1, FONTS, 0, 0},
        {1, 32, 3, FONTS, 0, 0},
        {1, 36, 2, FONTS, 0, 0},
        {1, 40, 1, FONTS, 0, 0},
        {1, 40, 3, FONTS, 0, 0},
        {1, 44, 1, FONTS, 0, 0},
        {1, 48, 1, FONTS, 0, 0},
        {1, 48, 2, FONTS, 0, 0},
        {1, 52, 1, SIDE_CHANNEL, 16, 0},
        {1, 56, 1, SYSTEM_CALLS, 4, 4},
        {1, 56, 2, SYSTEM_CALLS, 0, 0},
    };
    WCHAR what[60];
    char name[60];
    for (unsigned i = 0; i < sizeof given / sizeof *given; i++) {
        DWORD64 words[2] = {0, 0};
        words[given[i].word] = (DWORD64)given[i].on << given[i].shift;
        _snwprintf(what, 60, L"show %d", given[i].policy);
        _snprintf(name, 60, "word %d, %d at bit %d", given[i].word, given[i].on, given[i].shift);
        DWORD got = run(what, MITIGATION, words, 8 + 8 * given[i].word);
        if (given[i].policy == ASLR) got &= 0xfafa;
        is(name, got, given[i].inherited << 8 | given[i].own);
    }
    /* What makes CreateProcess fail with 87. */
    static const char refused[2][16] = {
        /* The low byte has flags of one bit, of which there are three. */
        {0, 0, 1, 3, 3, 3, 3, 3, 3, 1, 1, 1, 1, 3, 3, 3},
        {0, 1, 3, 1, 3, 3, 3, 1, 1, 1, 1, 3, 3, 3, 3, 0},
    };
    for (int word = 0; word < 2; word++) {
        for (int field = 0; field < 16; field++) {
            for (int on = 1; on <= 8; on++) {
                const BOOL low = field < (word ? 1 : 2);
                BOOL bad = low ? (word || field || (on & 8)) : on > (refused[word][field] == 3 ? 2 : 3);
                if (word == 1 && field == 15) bad = TRUE;
                if (!bad) continue;
                DWORD64 words[2] = {0, 0};
                words[word] = (DWORD64)on << (4 * field);
                _snprintf(name, 60, "word %d, %d at bit %d is refused", word, on, 4 * field);
                is(name, run(L"value 9", MITIGATION, words, 8 + 8 * word), 0x80000000 | 87);
            }
        }
    }
    /* A DWORD does for the first options. */
    DWORD half = 1u << 28;
    is("four bytes", run(L"value 4", MITIGATION, &half, 4), 1);
}

/* ---- What they block ---- */

/* The child's own policy, and the error << 8 it cannot start a program
 * with. */
static DWORD may_start(void) {
    const DWORD code = run(L"value 9", 0, NULL, 0);
    return value(CHILD_PROCESS) | (code & 0x7fffffff) << 8;
}

static void programs(void) {
    static const struct {
        DWORD flags, own;
    } given[] = {{0, 0}, {1, 1}, {2, 0}, {3, 1}, {4, 0}, {5, 5}, {6, 0}, {7, 5}, {8, 0}, {9, 1}, {0x80000000, 0}};
    char name[60];
    for (unsigned i = 0; i < sizeof given / sizeof *given; i++) {
        DWORD flags = given[i].flags;
        _snprintf(name, 60, "child process policy %#lx", flags);
        is(name, run(L"may start", CHILD_POLICY, &flags, 4),
           given[i].own | (given[i].own ? CHILD_PROCESS_BLOCKED << 8 : 0));
    }
    is("set by itself", run(L"may not start", 0, NULL, 0), 1 | CHILD_PROCESS_BLOCKED << 8);
}

static DWORD WINAPI nothing(LPVOID p) {
    return (DWORD)(ULONG_PTR)p;
}

/* Making code, `error` being what it fails with (0: allowed). */
static void code_checks(DWORD error) {
    DWORD old;
    HANDLE section;
    void *data = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CALL(VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE), error);
    CALL(VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READ), error);
    CALL(VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE), error);
    CALL(VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_EXECUTE_READWRITE), error);
    CALL(VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_READWRITE), 0);
    CALL(VirtualProtect(data, 4096, PAGE_EXECUTE_READ, &old), error);
    CALL(VirtualProtect(data, 4096, PAGE_READONLY, &old), 0);
    /* An image's code (a DLL's nothing here runs) stays code, but is
     * neither made writable nor, once it was not executable, code again. */
    HMODULE image;
    CALL(image = LoadLibraryW(L"version.dll"), 0);
    ULONG_PTR first = (ULONG_PTR)GetProcAddress(image, "VerQueryValueW");
    void *code = (void *)(first & ~(ULONG_PTR)4095);
    CALL(VirtualProtect(code, 4096, PAGE_EXECUTE, &old), 0);
    CALL(VirtualProtect(code, 4096, PAGE_EXECUTE_READ, &old), 0);
    CALL(VirtualProtect(code, 4096, PAGE_EXECUTE_WRITECOPY, &old), error);
    CALL(VirtualProtect(code, 4096, PAGE_EXECUTE_READWRITE, &old), error);
    CALL(VirtualProtect(code, 4096, PAGE_READONLY, &old), 0);
    CALL(VirtualProtect(code, 4096, PAGE_EXECUTE_READ, &old), error);
    CALL(VirtualProtect(code, 4096, PAGE_READWRITE, &old), 0);
    CALL(VirtualProtect(code, 4096, PAGE_EXECUTE_READ, &old), error);
    FreeLibrary(image);
    CALL(section = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_EXECUTE_READWRITE, 0, 4096, NULL), 0);
    CALL(MapViewOfFile(section, FILE_MAP_READ | FILE_MAP_EXECUTE, 0, 0, 0), error);
    CALL(MapViewOfFile(section, FILE_MAP_WRITE | FILE_MAP_EXECUTE, 0, 0, 0), error);
    CALL(MapViewOfFile(section, FILE_MAP_READ, 0, 0, 0), 0);
    CloseHandle(section);
    HANDLE thread;
    CALL(thread = CreateThread(NULL, 0, nothing, NULL, 0, NULL), 0);
    WaitForSingleObject(thread, 60000);
    CloseHandle(thread);
}

static HANDLE there, go;

static DWORD WINAPI another_thread(LPVOID p) {
    SetEvent(there);
    WaitForSingleObject(go, 60000);
    CALL(VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READ), *(DWORD *)p);
    return 0;
}

/* A thread may opt out of the ban on making code where the policy says
 * so, by itself and for itself. */
static void opting_out(DWORD flags) {
    DWORD one = 1, zero = 0, two = 2, now = 7, blocked = flags & 1 ? DYNAMIC_CODE_BLOCKED : 0;
    const BOOL may = (flags & 3) == 3;
    CALL(set(DYNAMIC_CODE, &flags, 4), 0);
    there = CreateEventW(NULL, FALSE, FALSE, NULL);
    go = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE other = CreateThread(NULL, 0, another_thread, &blocked, 0, NULL);
    /* A thread that starts runs code of every DLL, also of the one whose
     * code is taken away below. */
    WaitForSingleObject(there, 60000);
    CALL(get_thread(GetCurrentThread(), 2, &now, 4), 0);
    is("a thread's policy", now, 0);
    CALL(set_thread(other, 2, &one, 4), 87);
    CALL(set_thread(GetCurrentThread(), 2, &two, 4), 87);
    CALL(set_thread(GetCurrentThread(), 2, &one, 8), 24);
    CALL(set_thread(GetCurrentThread(), 2, &one, 4), may ? 0 : 5);
    CALL(get_thread(GetCurrentThread(), 2, &now, 4), 0);
    is("opted out", now, may);
    code_checks(may ? 0 : blocked);
    SetEvent(go);
    WaitForSingleObject(other, 60000);
    CALL(set_thread(GetCurrentThread(), 2, &zero, 4), 0);
    CALL(get_thread(GetCurrentThread(), 2, &now, 4), 0);
    is("in again", now, 0);
    code_checks(blocked);
}

static void temporary(WCHAR *name, const WCHAR *what) {
    WCHAR folder[MAX_PATH];
    GetTempPathW(MAX_PATH, folder);
    _snwprintf(name, MAX_PATH, L"%lsgala_mitigation_%ls", folder, what);
}

/* File system controls are refused for files, not for pipes. */
static void control_checks(DWORD error) {
    WCHAR name[MAX_PATH], pipe[80];
    DWORD n, available;
    USHORT compression;
    temporary(name, L"controls");
    HANDLE f = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    is("a file", f != INVALID_HANDLE_VALUE, 1);
    CALL(DeviceIoControl(f, FSCTL_GET_COMPRESSION, NULL, 0, &compression, 2, &n, NULL), error);
    /* (Allowed, it depends on the file system.) */
    if (error) CALL(DeviceIoControl(f, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &n, NULL), error);
    BYTE reparse[1024];
    CALL(DeviceIoControl(f, FSCTL_GET_REPARSE_POINT, NULL, 0, reparse, 1024, &n, NULL), error ? error : 4390);
    CALL(FlushFileBuffers(f), 0);
    CALL(LockFile(f, 0, 0, 1, 0), 0);
    CALL(SetEndOfFile(f), 0);
    CloseHandle(f);
    _snwprintf(pipe, 80, L"\\\\.\\pipe\\gala_mitigation_%lu", GetCurrentProcessId());
    HANDLE server = CreateNamedPipeW(pipe, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE, 1, 512, 512, 0, NULL);
    is("a pipe", server != INVALID_HANDLE_VALUE, 1);
    CALL(WaitNamedPipeW(pipe, 100), 0);
    HANDLE client = CreateFileW(pipe, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    is("its client", client != INVALID_HANDLE_VALUE, 1);
    CALL(ConnectNamedPipe(server, NULL), ERROR_PIPE_CONNECTED);
    CALL(PeekNamedPipe(client, NULL, 0, NULL, &available, NULL), 0);
    CALL(DisconnectNamedPipe(server), 0);
    CloseHandle(client);
    CloseHandle(server);
}

/* A file with a low label is no image to run code from, but still data. */
static void image_checks(void) {
    WCHAR name[MAX_PATH], from[MAX_PATH];
    PSECURITY_DESCRIPTOR sd;
    PACL label;
    BOOL present, defaulted;
    DWORD low = 2;
    HMODULE data;
    HANDLE section;
    temporary(name, L"low.dll");
    GetSystemDirectoryW(from, MAX_PATH);
    wcscat(from, L"\\version.dll");
    CALL(CopyFileW(from, name, FALSE), 0);
    CALL(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"S:(ML;;NW;;;LW)", SDDL_REVISION_1, &sd, NULL), 0);
    CALL(GetSecurityDescriptorSacl(sd, &present, &label, &defaulted), 0);
    is("a low label",
       SetNamedSecurityInfoW(name, SE_FILE_OBJECT, LABEL_SECURITY_INFORMATION, NULL, NULL, NULL, label), 0);
    CALL(set(IMAGE_LOAD, &low, 4), 0);
    CALL(LoadLibraryW(name), ERROR_ACCESS_DENIED);
    CALL(data = LoadLibraryExW(name, NULL, LOAD_LIBRARY_AS_DATAFILE), 0);
    FreeLibrary(data);
    CALL(data = LoadLibraryExW(name, NULL, LOAD_LIBRARY_AS_IMAGE_RESOURCE), 0);
    FreeLibrary(data);
    CALL(LoadLibraryW(L"version.dll"), 0);
    HANDLE f = CreateFileW(name, GENERIC_READ | GENERIC_EXECUTE, 7, NULL, OPEN_EXISTING, 0, NULL);
    is("the file", f != INVALID_HANDLE_VALUE, 1);
    CALL(section = CreateFileMappingW(f, NULL, PAGE_EXECUTE_READ | SEC_IMAGE, 0, 0, NULL), 0);
    CALL(MapViewOfFile(section, FILE_MAP_READ | FILE_MAP_EXECUTE, 0, 0, 0), ERROR_ACCESS_DENIED);
    CloseHandle(section);
    CALL(section = CreateFileMappingW(f, NULL, PAGE_EXECUTE_READ, 0, 0, NULL), 0);
    void *view;
    CALL(view = MapViewOfFile(section, FILE_MAP_READ | FILE_MAP_EXECUTE, 0, 0, 0), 0);
    UnmapViewOfFile(view);
    CloseHandle(section);
    CloseHandle(f);
    CALL(DeleteFileW(name), 0);
}

/* An image that is to be looked at and never run: every page can only be
 * read, and be made anything but executable. */
static void looked_at(void) {
    WCHAR from[MAX_PATH];
    HANDLE section;
    BYTE *view;
    DWORD old;
    GetSystemDirectoryW(from, MAX_PATH);
    wcscat(from, L"\\version.dll");
    const HANDLE f = CreateFileW(from, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    is("a system DLL", f != INVALID_HANDLE_VALUE, 1);
    CALL(CreateFileMappingW(f, NULL, PAGE_EXECUTE_READ | SEC_IMAGE_NO_EXECUTE, 0, 0, NULL), 87);
    CALL(CreateFileMappingW(f, NULL, PAGE_READWRITE | SEC_IMAGE_NO_EXECUTE, 0, 0, NULL), 87);
    CALL(section = CreateFileMappingW(f, NULL, PAGE_READONLY | SEC_IMAGE_NO_EXECUTE, 0, 0, NULL), 0);
    CALL(MapViewOfFile(section, FILE_MAP_READ | FILE_MAP_EXECUTE, 0, 0, 0), ERROR_ACCESS_DENIED);
    CALL(view = MapViewOfFile(section, FILE_MAP_READ, 0, 0, 0), 0);
    MEMORY_BASIC_INFORMATION m = {0};
    const BYTE *at = view;
    for (; VirtualQuery(at, &m, sizeof m) && m.AllocationBase == view; at += m.RegionSize) {
        is("a page of it", m.Protect, PAGE_READONLY);
        is("what it is", m.Type, MEM_IMAGE);
        is("as it was mapped", m.AllocationProtect, PAGE_READONLY);
    }
    is("its size", at > view, 1);
    /* Its code. */
    const IMAGE_NT_HEADERS *nt = (const void *)(view + ((const IMAGE_DOS_HEADER *)view)->e_lfanew);
    BYTE *code = view + nt->OptionalHeader.BaseOfCode;
    CALL(VirtualProtect(code, 4096, PAGE_NOACCESS, &old), 0);
    is("it was", old, PAGE_READONLY);
    CALL(VirtualProtect(code, 4096, PAGE_EXECUTE, &old), 87);
    CALL(VirtualProtect(code, 4096, PAGE_EXECUTE_READ, &old), 87);
    CALL(VirtualProtect(code, 4096, PAGE_EXECUTE_READWRITE, &old), 87);
    CALL(VirtualProtect(code, 4096, PAGE_EXECUTE_WRITECOPY, &old), 87);
    CALL(VirtualProtect(code, 4096, PAGE_READWRITE, &old), 0);
    *code = 1;
    CALL(VirtualProtect(code, 4096, PAGE_READONLY, &old), 0);
    CALL(UnmapViewOfFile(view), 0);
    CloseHandle(section);
    CloseHandle(f);
}

/* Whose version.dll `LoadLibraryExW(L"version.dll", flags)` finds: 1 the
 * one beside the program, 2 the system's, and the error with 0x100. */
static DWORD whose(DWORD flags) {
    WCHAR path[MAX_PATH], system[MAX_PATH];
    const HMODULE m = LoadLibraryExW(L"version.dll", NULL, flags);
    if (!m) return 0x100 | GetLastError();
    GetModuleFileNameW(m, path, MAX_PATH);
    FreeLibrary(m);
    const UINT n = GetSystemDirectoryW(system, MAX_PATH);
    return _wcsnicmp(path, system, n) ? 1 : 2;
}

/* The one beside the program or the system's: by its name, with
 * LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, _APPLICATION_DIR and _SYSTEM32, a
 * digit each; first of all `by_itself` sets the policy. */
static DWORD whose_first(BOOL by_itself) {
    DWORD system_first = 4;
    if (by_itself && !set(IMAGE_LOAD, &system_first, 4)) return 0xbad;
    return whose(0) << 12 | whose(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS) << 8 |
           whose(LOAD_LIBRARY_SEARCH_APPLICATION_DIR) << 4 | whose(LOAD_LIBRARY_SEARCH_SYSTEM32);
}

/* The system's DLLs before the program's own, if it was started so. */
static void system_first(void) {
    WCHAR folder[MAX_PATH], program[MAX_PATH + 20], dll[MAX_PATH + 20], from[MAX_PATH], kept[MAX_PATH];
    DWORD64 first = 1ull << 60;
    temporary(folder, L"order");
    CreateDirectoryW(folder, NULL);
    _snwprintf(program, MAX_PATH + 20, L"%ls\\program.exe", folder);
    _snwprintf(dll, MAX_PATH + 20, L"%ls\\version.dll", folder);
    GetSystemDirectoryW(from, MAX_PATH);
    wcscat(from, L"\\version.dll");
    CALL(CopyFileW(self, program, FALSE), 0);
    CALL(CopyFileW(from, dll, FALSE), 0);
    wcscpy(kept, self);
    wcscpy(self, program);
    is("its own first", run(L"whose 0", 0, NULL, 0), 0x1112);
    is("the system's first", run(L"whose 0", MITIGATION, &first, 8), 0x2212);
    is("set by itself, it is late", run(L"whose 1", 0, NULL, 0), 0x1112);
    wcscpy(self, kept);
    DeleteFileW(program);
    DeleteFileW(dll);
    CALL(RemoveDirectoryW(folder), 0);
}

static void what_they_block(void) {
    DWORD64 words[2] = {1ull << 36, 0};
    programs();
    is("making code, forbidden at the start", run(L"code 1655", MITIGATION, words, 8), 0);
    is("making code, allowed", run(L"code 0", 0, NULL, 0), 0);
    is("opting out", run(L"opt 3", 0, NULL, 0), 0);
    is("opting out, not allowed", run(L"opt 1", 0, NULL, 0), 0);
    is("opting out of nothing", run(L"opt 0", 0, NULL, 0), 0);
    words[0] = 0;
    words[1] = 1ull << 56;
    is("controls, forbidden", run(L"controls 5", MITIGATION, words, 16), 0);
    is("controls, allowed", run(L"controls 0", 0, NULL, 0), 0);
    is("images with a low label", run(L"images", 0, NULL, 0), 0);
    looked_at();
    system_first();
}

static DWORD child(int argc, WCHAR **argv) {
    const WCHAR *what = argv[1];
    const DWORD first = argc > 2 ? wcstoul(argv[2], NULL, 10) : 0;
    DWORD one = 1;
    if (!wcscmp(what, L"value")) return value(first);
    if (!wcscmp(what, L"show")) {
        WCHAR again[40];
        _snwprintf(again, 40, L"value %lu", first);
        return value(first) | run(again, 0, NULL, 0) << 8;
    }
    if (!wcscmp(what, L"set")) return set_twice(first, wcstoul(argv[3], NULL, 10));
    if (!wcscmp(what, L"whose")) return whose_first(first);
    if (!wcscmp(what, L"may")) {
        if (!wcscmp(argv[2], L"not")) set(CHILD_PROCESS, &one, 4);
        return may_start();
    }
    if (!wcscmp(what, L"wait")) {
        set(EXTENSION_POINTS, &one, 4);
        HANDLE end = OpenEventW(SYNCHRONIZE, FALSE, L"gala_mitigation_end");
        SetEvent(OpenEventW(EVENT_MODIFY_STATE, FALSE, L"gala_mitigation_ready"));
        return WaitForSingleObject(end, 60000);
    }
    if (!wcscmp(what, L"code")) code_checks(first);
    if (!wcscmp(what, L"opt")) opting_out(first);
    if (!wcscmp(what, L"controls")) control_checks(first);
    if (!wcscmp(what, L"images")) image_checks();
    return checks ? differ : 0xbad;
}

int wmain(int argc, WCHAR **argv);
int wmain(int argc, WCHAR **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll"), ntdll = GetModuleHandleW(L"ntdll.dll");
    get = (Get)(void *)GetProcAddress(kernel32, "GetProcessMitigationPolicy");
    set = (Set)(void *)GetProcAddress(kernel32, "SetProcessMitigationPolicy");
    get_thread = (ThreadInformation)(void *)GetProcAddress(kernel32, "GetThreadInformation");
    set_thread = (ThreadInformation)(void *)GetProcAddress(kernel32, "SetThreadInformation");
    query = (Query)(void *)GetProcAddress(ntdll, "NtQueryInformationProcess");
    change = (Change)(void *)GetProcAddress(ntdll, "NtSetInformationProcess");
    GetModuleFileNameW(NULL, self, MAX_PATH);
    if (argc > 1) return child(argc, argv);
    by_itself();
    of_another();
    at_the_start();
    what_they_block();
    if (differ) printf(NAME ": %d of %d checks differ\n", differ, checks);
    else printf(NAME ": ok (%d checks)\n", checks);
    return differ != 0;
}
