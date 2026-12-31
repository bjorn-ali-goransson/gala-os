/* What a program tells the system about its processes and threads: memory
 * priorities, absolute priorities and what may be throttled to save power
 * (Set- and GetProcessInformation, Set- and GetThreadInformation), with the
 * services below, the rights they need, and what threads and children have
 * of it; and the list of a process's handles. The expected values are Windows 11's, the same for x64 and x86
 * programs, except that x86 ones cannot ask for a thread's throttling.
 *
 * The dynamic code policy of threads is mitigation_test's. Children are
 * this program: `wait` tells its parent it is there and waits to be ended,
 * `priority` ends with its memory priority, its first thread's and a new
 * thread's. Prints every check that differs, then "procinfo_test: ok (N
 * checks)" or how many differ. build.sh builds it with mingw, for x86 too
 * (wow64_procinfo_test). */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

#ifndef NAME
#define NAME "procinfo_test"
#endif

#define X64 (sizeof(void *) == 8)
/* THREAD_INFORMATION_CLASS */
enum { THREAD_MEMORY = 0, THREAD_ABSOLUTE = 1, THREAD_THROTTLING = 3 };
/* PROCESS_INFORMATION_CLASS */
enum { MEMORY = 0, THROTTLING = 4, PROTECTION = 7, MACHINE = 9 };
#define LENGTH_MISMATCH 0xc0000004
#define INVALID_PARAMETER 0xc000000d
#define PRIVILEGE_NOT_HELD 0xc0000061

typedef BOOL(WINAPI *Information)(HANDLE, int, LPVOID, DWORD);
typedef LONG(NTAPI *Query)(HANDLE, int, PVOID, ULONG, PULONG);
typedef LONG(NTAPI *Change)(HANDLE, int, PVOID, ULONG);

static Information get_thread, set_thread, get_process, set_process;
static Query query_thread, query_process;
static Change change_thread, change_process;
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

static DWORD number(Information get, HANDLE of, int class) {
    DWORD v = 0;
    return get(of, class, &v, 4) ? v : 0xbad;
}

/* The three words of a throttling state as one number, the first highest. */
static DWORD state(Information get, HANDLE of, int class) {
    DWORD v[3] = {1, 9, 9};
    return get(of, class, v, 12) ? v[0] << 16 | v[1] << 8 | v[2] : GetLastError() | 0x80000000;
}

static void threads(void) {
    const HANDLE me = GetCurrentThread();
    DWORD v[8] = {0};
    char name[60];
    for (int class = 0; class < 8; class++) {
        const DWORD needed = class < 3 ? 4 : 12;
        /* A 32-bit program cannot ask for the throttling. */
        const DWORD there = class < 3 || (class == 3 && X64) ? 0 : 87;
        for (DWORD size = 0; size <= 16; size++) {
            v[0] = 1;
            _snprintf(name, 60, "a thread's class %d, %lu bytes", class, size);
            const DWORD error = get_thread(me, class, v, size) ? 0 : GetLastError();
            is(name, error, size == needed || class > 3 ? there : 24);
        }
    }
    is("the memory priority at first", number(get_thread, me, THREAD_MEMORY), 5);
    for (DWORD p = 0; p <= 7; p++) {
        CALL(set_thread(me, THREAD_MEMORY, &p, 4), p >= 1 && p <= 5 ? 0 : 87);
        if (p >= 1 && p <= 5) is("the memory priority", number(get_thread, me, THREAD_MEMORY), p);
    }
    CALL(set_thread(me, THREAD_MEMORY, v, 8), 24);
    is("a normal thread's priority", number(get_thread, me, THREAD_ABSOLUTE), 8);
    for (int p = -2; p <= 34; p++) {
        const DWORD error = p < 1 || p > 31 ? 87 : p > 15 ? 1314 : 0;
        CALL(set_thread(me, THREAD_ABSOLUTE, &p, 4), error);
        if (error) continue;
        is("the priority", number(get_thread, me, THREAD_ABSOLUTE), p);
        is("as SetThreadPriority has it", GetThreadPriority(me), p - 8);
    }
    static const struct {
        int set, absolute;
    } priorities[] = {{2, 10}, {15, 15}, {-15, 1}, {0, 8}};
    for (int i = 0; i < 4; i++) {
        CALL(SetThreadPriority(me, priorities[i].set), 0);
        is("SetThreadPriority's", number(get_thread, me, THREAD_ABSOLUTE), priorities[i].absolute);
    }
    /* { version, control mask, state }: one bit there is. */
    DWORD was = 0;
    for (DWORD version = 0; version <= 2; version++) {
        for (DWORD control = 0; control <= 4; control++) {
            for (DWORD on = 0; on <= 2; on++) {
                DWORD t[4] = {version, control, on};
                const BOOL right = version < 2 && control < 2 && on <= control;
                _snprintf(name, 60, "throttling {%lu, %lu, %lu}", version, control, on);
                is(name, set_thread(me, THREAD_THROTTLING, t, 12) ? 0 : GetLastError(), right ? 0 : 87);
                if (right) was = control << 8 | on;
                if (X64) is(name, state(get_thread, me, THREAD_THROTTLING), 0x10000 | was);
            }
        }
    }
    DWORD none[4] = {1, 0, 0};
    CALL(set_thread(me, THREAD_THROTTLING, none, 8), 87);
    CALL(set_thread(me, THREAD_THROTTLING, none, 16), 0);
    DWORD old[3] = {0, 9, 9};
    CALL(get_thread(me, THREAD_THROTTLING, old, 12), 87);
}

/* A thread's rights: which classes they do for. */
static void rights_to_threads(void) {
    static const struct {
        DWORD access;
        /* Errors of get 0, get 1, get 3, set 0, set 1 and set 3. */
        BYTE errors[6];
    } rights[] = {
        {THREAD_QUERY_INFORMATION, {0, 0, 0, 5, 5, 5}},
        {THREAD_QUERY_LIMITED_INFORMATION, {0, 0, 5, 5, 5, 5}},
        {THREAD_SET_INFORMATION, {5, 5, 5, 0, 0, 0}},
        {THREAD_SET_LIMITED_INFORMATION, {5, 5, 5, 5, 0, 5}},
        {SYNCHRONIZE, {5, 5, 5, 5, 5, 5}},
    };
    for (unsigned i = 0; i < sizeof rights / sizeof *rights; i++) {
        const HANDLE t = OpenThread(rights[i].access, FALSE, GetCurrentThreadId());
        const BYTE *errors = rights[i].errors;
        DWORD v[3] = {5}, eight = 8, throttling[3] = {1};
        CALL(get_thread(t, THREAD_MEMORY, v, 4), errors[0]);
        CALL(get_thread(t, THREAD_ABSOLUTE, v, 4), errors[1]);
        v[0] = 1;
        CALL(get_thread(t, THREAD_THROTTLING, v, 12), X64 ? errors[2] : 87);
        v[0] = 5;
        CALL(set_thread(t, THREAD_MEMORY, v, 4), errors[3]);
        CALL(set_thread(t, THREAD_ABSOLUTE, &eight, 4), errors[4]);
        CALL(set_thread(t, THREAD_THROTTLING, throttling, 12), errors[5]);
        CloseHandle(t);
    }
    DWORD v = 5;
    CALL(get_thread((HANDLE)0x7ff4, THREAD_MEMORY, &v, 4), 6);
    CALL(set_thread((HANDLE)0x7ff4, THREAD_MEMORY, &v, 4), 6);
}

static DWORD WINAPI its_priority(LPVOID p) {
    (void)p;
    return number(get_thread, GetCurrentThread(), THREAD_MEMORY);
}

static DWORD a_new_thread(void) {
    DWORD code = 0;
    const HANDLE t = CreateThread(NULL, 0, its_priority, NULL, 0, NULL);
    WaitForSingleObject(t, 60000);
    GetExitCodeThread(t, &code);
    CloseHandle(t);
    return code;
}

/* Starts this program; its exit code if it is to be waited for. */
static DWORD start(const WCHAR *what, PROCESS_INFORMATION *pi) {
    WCHAR line[MAX_PATH + 100];
    STARTUPINFOW si = {.cb = sizeof si};
    PROCESS_INFORMATION own;
    DWORD code = 0xbad;
    _snwprintf(line, MAX_PATH + 100, L"\"%ls\" %ls", self, what);
    if (!CreateProcessW(self, line, NULL, NULL, FALSE, 0, NULL, NULL, &si, pi ? pi : &own)) return 0xbad00;
    if (pi) return 0;
    if (WaitForSingleObject(own.hProcess, 60000) == WAIT_OBJECT_0) GetExitCodeProcess(own.hProcess, &code);
    CloseHandle(own.hThread);
    CloseHandle(own.hProcess);
    return code;
}

static void processes(void) {
    const HANDLE me = GetCurrentProcess();
    DWORD v[8] = {0};
    char name[60];
    static const struct {
        int class;
        DWORD size;
    } sizes[] = {{MEMORY, 4}, {THROTTLING, 12}, {PROTECTION, 4}, {MACHINE, 8}};
    for (int i = 0; i < 4; i++) {
        for (DWORD size = 0; size <= 16; size++) {
            v[0] = 1;
            _snprintf(name, 60, "class %d, %lu bytes", sizes[i].class, size);
            const DWORD error = get_process(me, sizes[i].class, v, size) ? 0 : GetLastError();
            is(name, error, size == sizes[i].size ? 0 : 24);
        }
    }
    CALL(get_process(me, 1, v, 4), 87);
    CALL(get_process(me, 40, v, 4), 87);
    CALL(set_process(me, PROTECTION, v, 4), 87);
    is("no protection", number(get_process, me, PROTECTION), 0xfffffffe);
    /* { the machine, MACHINE_ATTRIBUTES }: x64 runs in both modes, x86 in
     * user mode, under WOW64. */
    CALL(get_process(me, MACHINE, v, 8), 0);
    is("the machine", v[0] & 0xffff, X64 ? 0x8664 : 0x14c);
    is("what it runs in", v[1], X64 ? 3 : 5);
    /* The memory priority: its threads' too, those there are and those to
     * come. */
    for (DWORD p = 0; p <= 7; p++) {
        const BOOL right = p >= 1 && p <= 5;
        CALL(set_process(me, MEMORY, &p, 4), right ? 0 : 87);
        if (!right) continue;
        is("the memory priority", number(get_process, me, MEMORY), p);
        is("this thread's", number(get_thread, GetCurrentThread(), THREAD_MEMORY), p);
        is("a new thread's", a_new_thread(), p);
        is("a child's", start(L"priority", NULL), p | p << 4 | p << 8);
    }
    DWORD two = 2, five = 5;
    CALL(set_process(me, MEMORY, &two, 4), 0);
    CALL(set_thread(GetCurrentThread(), THREAD_MEMORY, &five, 4), 0);
    is("not its thread's", number(get_process, me, MEMORY), 2);
    is("a new thread's, its process's", a_new_thread(), 2);
    CALL(set_process(me, MEMORY, &five, 4), 0);
    CALL(set_process(me, MEMORY, &five, 8), 24);
    /* The throttling: three bits there are. */
    DWORD was = 0;
    for (DWORD version = 0; version <= 2; version++) {
        for (DWORD control = 0; control <= 9; control++) {
            for (DWORD on = 0; on <= 9; on++) {
                DWORD t[3] = {version, control, on};
                const BOOL right = version == 1 && control < 8 && !(on & ~control);
                _snprintf(name, 60, "throttling {%lu, %lu, %lu}", version, control, on);
                is(name, set_process(me, THROTTLING, t, 12) ? 0 : GetLastError(), right ? 0 : 87);
                if (right) was = control << 8 | on;
                is(name, state(get_process, me, THROTTLING), 0x10000 | was);
            }
        }
    }
    CALL(set_process(me, THROTTLING, v, 8), 24);
    DWORD old[3] = {0, 9, 9};
    CALL(get_process(me, THROTTLING, old, 12), 87);
}

/* Another process: any right to ask, and two to set. */
static void another(void) {
    PROCESS_INFORMATION pi;
    const HANDLE ready = CreateEventW(NULL, TRUE, FALSE, L"gala_procinfo_ready");
    is("the other one", start(L"wait", &pi), 0);
    HANDLE any[2] = {ready, pi.hProcess};
    is("it is ready", WaitForMultipleObjects(2, any, FALSE, 60000), WAIT_OBJECT_0);
    static const struct {
        DWORD access;
        /* Errors of get and set, of the memory priority and throttling. */
        BYTE get, set_memory, set_throttling;
    } rights[] = {
        {PROCESS_QUERY_INFORMATION, 0, 5, 5},
        {PROCESS_QUERY_LIMITED_INFORMATION, 0, 5, 5},
        {PROCESS_SET_INFORMATION, 5, 0, 0},
        {PROCESS_SET_LIMITED_INFORMATION, 5, 5, 0},
        {SYNCHRONIZE, 5, 5, 5},
    };
    for (unsigned i = 0; i < sizeof rights / sizeof *rights; i++) {
        const HANDLE p = OpenProcess(rights[i].access, FALSE, pi.dwProcessId);
        DWORD v[3] = {1}, four = 4, throttling[3] = {1, 1, 1};
        CALL(get_process(p, MEMORY, v, 4), rights[i].get);
        v[0] = 1;
        CALL(get_process(p, THROTTLING, v, 12), rights[i].get);
        CALL(get_process(p, PROTECTION, v, 4), rights[i].get);
        CALL(get_process(p, MACHINE, v, 8), rights[i].get);
        CALL(set_process(p, MEMORY, &four, 4), rights[i].set_memory);
        CALL(set_process(p, THROTTLING, throttling, 12), rights[i].set_throttling);
        CloseHandle(p);
    }
    is("its memory priority", number(get_process, pi.hProcess, MEMORY), 4);
    is("its thread's", number(get_thread, pi.hThread, THREAD_MEMORY), 4);
    is("its throttling", state(get_process, pi.hProcess, THROTTLING), 0x10101);
    TerminateProcess(pi.hProcess, 0);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(ready);
}

/* The services below. */
static void natively(void) {
    const HANDLE me = GetCurrentProcess(), thread = GetCurrentThread();
    static const struct {
        BOOL thread;
        int class;
        ULONG size, length, value, status;
    } sets[] = {
        {TRUE, 24, 4, 0, 5, 0},
        {TRUE, 24, 8, 0, 5, LENGTH_MISMATCH},
        {TRUE, 24, 4, 0, 0, INVALID_PARAMETER},
        {TRUE, 24, 4, 0, 6, INVALID_PARAMETER},
        {TRUE, 25, 4, 0, 8, 0},
        {TRUE, 25, 4, 0, 0, INVALID_PARAMETER},
        {TRUE, 25, 4, 0, 16, PRIVILEGE_NOT_HELD},
        {TRUE, 25, 4, 0, 32, INVALID_PARAMETER},
        {TRUE, 49, 12, 0, 1, 0},
        {TRUE, 49, 8, 0, 1, LENGTH_MISMATCH},
        {TRUE, 49, 16, 0, 1, LENGTH_MISMATCH},
        {FALSE, 39, 4, 0, 5, 0},
        {FALSE, 39, 8, 0, 5, LENGTH_MISMATCH},
        {FALSE, 39, 4, 0, 0, INVALID_PARAMETER},
        {FALSE, 77, 12, 0, 1, 0},
        {FALSE, 77, 8, 0, 1, LENGTH_MISMATCH},
        {FALSE, 77, 12, 0, 0, INVALID_PARAMETER},
    };
    char name[60];
    for (unsigned i = 0; i < sizeof sets / sizeof *sets; i++) {
        ULONG v[4] = {sets[i].value};
        _snprintf(name, 60, "%s class %d = %lu", sets[i].thread ? "thread" : "process", sets[i].class, v[0]);
        is(name,
           (ULONG)(sets[i].thread ? change_thread(thread, sets[i].class, v, sets[i].size)
                                  : change_process(me, sets[i].class, v, sets[i].size)),
           sets[i].status);
    }
    static const struct {
        BOOL thread;
        int class;
        ULONG size, first;
    } queries[] = {
        {TRUE, 24, 4, 5}, {TRUE, 25, 4, 8}, {TRUE, 49, 12, 1}, {FALSE, 39, 4, 5}, {FALSE, 77, 12, 1},
    };
    for (unsigned i = 0; i < sizeof queries / sizeof *queries; i++) {
        const Query query = queries[i].thread ? query_thread : query_process;
        const HANDLE of = queries[i].thread ? thread : me;
        const BOOL there = X64 || queries[i].class != 49;
        for (ULONG size = 0; size <= 16; size += 2) {
            ULONG v[4] = {1}, got = 77;
            const BOOL right = size == queries[i].size;
            _snprintf(name, 60, "%s class %d, %lu bytes", queries[i].thread ? "thread" : "process",
                      queries[i].class, size);
            is(name, (ULONG)query(of, queries[i].class, v, size, &got),
               !there ? 0xc0000003 : right ? 0 : LENGTH_MISMATCH);
            if (!there || !right) continue;
            is(name, v[0], queries[i].first);
            is(name, got, size);
        }
    }
}

/* The values of a process's handles (ProcessHandleTable). */
static void handles(void) {
    enum { TABLE = 58, ROOM = 4096 };
    static DWORD table[ROOM];
    const HANDLE me = GetCurrentProcess();
    ULONG length = 0;
    DWORD count = 0;
    BOOL ordered = TRUE, found = FALSE;
    HANDLE h, mine = CreateEventW(NULL, FALSE, FALSE, NULL);
    is("the handles", (DWORD)query_process(me, TABLE, table, sizeof table, &length), 0);
    GetProcessHandleCount(me, &count);
    is("as many as counted", length, 4 * count);
    for (DWORD i = 0; i < length / 4; i++) {
        ordered = ordered && !(table[i] & 3) && (!i || table[i] > table[i - 1]);
        found = found || table[i] == (DWORD)(ULONG_PTR)mine;
    }
    is("ascending", ordered, TRUE);
    is("the new one among them", found, TRUE);
    static const struct { ULONG room; DWORD status; ULONG length; } rooms[] = {
        { 0, LENGTH_MISMATCH, 77 }, { 3, LENGTH_MISMATCH, 77 }, { 4, 0, 4 }, { 7, 0, 4 }, { 8, 0, 8 },
    };
    for (unsigned i = 0; i < ARRAYSIZE(rooms); i++) {
        length = 77;
        table[rooms[i].length / 4 % 16] = 0xcccccccc;
        is("little room", (DWORD)query_process(me, TABLE, table, rooms[i].room, &length), rooms[i].status);
        is("how much of it", length, rooms[i].length);
        if (!rooms[i].status) is("and no more", table[rooms[i].length / 4], 0xcccccccc);
    }
    is("nowhere to put them", (DWORD)query_process(me, TABLE, NULL, 400, NULL), 0xc0000005);
    static const struct { DWORD rights, status; } rights[] = {
        { PROCESS_QUERY_LIMITED_INFORMATION, 0xc0000022 }, { PROCESS_QUERY_INFORMATION, 0xc0000022 },
        { PROCESS_DUP_HANDLE, 0xc0000022 }, { PROCESS_QUERY_INFORMATION | PROCESS_DUP_HANDLE, 0 },
    };
    for (unsigned i = 0; i < ARRAYSIZE(rights); i++) {
        DuplicateHandle(me, me, me, &h, rights[i].rights, FALSE, 0);
        is("a right to them", (DWORD)query_process(h, TABLE, table, sizeof table, &length), rights[i].status);
        CloseHandle(h);
    }
    is("a thread's", (DWORD)query_process(GetCurrentThread(), TABLE, table, sizeof table, &length), 0xc0000024);
    CloseHandle(mine);
}

int wmain(int argc, WCHAR **argv);
int wmain(int argc, WCHAR **argv) {
    const HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll"), ntdll = GetModuleHandleW(L"ntdll.dll");
    get_thread = (Information)(void *)GetProcAddress(kernel32, "GetThreadInformation");
    set_thread = (Information)(void *)GetProcAddress(kernel32, "SetThreadInformation");
    get_process = (Information)(void *)GetProcAddress(kernel32, "GetProcessInformation");
    set_process = (Information)(void *)GetProcAddress(kernel32, "SetProcessInformation");
    query_thread = (Query)(void *)GetProcAddress(ntdll, "NtQueryInformationThread");
    query_process = (Query)(void *)GetProcAddress(ntdll, "NtQueryInformationProcess");
    change_thread = (Change)(void *)GetProcAddress(ntdll, "NtSetInformationThread");
    change_process = (Change)(void *)GetProcAddress(ntdll, "NtSetInformationProcess");
    if (argc > 1 && !wcscmp(argv[1], L"priority"))
        return number(get_process, GetCurrentProcess(), MEMORY) | its_priority(NULL) << 4 | a_new_thread() << 8;
    if (argc > 1) {
        SetEvent(OpenEventW(EVENT_MODIFY_STATE, FALSE, L"gala_procinfo_ready"));
        Sleep(60000);
        return 1;
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    GetModuleFileNameW(NULL, self, MAX_PATH);
    threads();
    rights_to_threads();
    processes();
    another();
    natively();
    handles();
    if (differ) printf(NAME ": %d of %d checks differ\n", differ, checks);
    else printf(NAME ": ok (%d checks)\n", checks);
    return differ != 0;
}
