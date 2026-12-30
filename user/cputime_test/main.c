/* Processor time as Windows reports it: to a thread, to a process, to the
 * whole machine, divided between the program and the kernel.
 *
 *   - a thread that computes gains user time, one that calls the kernel or
 *     touches new memory kernel time, one that sleeps neither;
 *   - a thread that has ended keeps its times, and its process has them;
 *   - neither time ever goes back, read from another thread while the
 *     thread goes in and out of the kernel;
 *   - an ended process keeps its times; the system's process list says the
 *     same of processes and threads;
 *   - the processors' times (SystemProcessorPerformanceInformation,
 *     GetSystemTimes): idle time is part of the kernel's, and together
 *     they are the time that passed.
 *
 * Windows adds time up at its clock's ticks (15.625 ms), so a time may be
 * a few ticks off, and loops run until the times say so, not for a time
 * of their own: the machine may be busy with something else.
 *
 * Prints "cputime_test: ok", or the check that failed, and exits with its
 * number. build.sh builds it with mingw, for x86 too
 * (wow64_cputime_test). */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef NAME
#define NAME "cputime_test"
#endif

typedef unsigned long long u64;

/* 100 ns units. */
#define MS 10000ull
/* What a loop runs for, and what a time may be off by. */
#define ENOUGH (200 * MS)
#define SLACK (50 * MS)

static int checks;
static WCHAR self[MAX_PATH];

static void is(const char *what, u64 got, u64 want) {
    checks++;
    if (got != want) {
        printf(NAME ": check %d (%s): got %#llx, not %#llx\n", checks, what, got, want);
        ExitProcess(checks);
    }
}

/* low <= got <= high, in milliseconds when it fails. */
static void within(const char *what, u64 got, u64 low, u64 high) {
    checks++;
    if (got < low || got > high) {
        printf(NAME ": check %d (%s): got %llu us, not %llu to %llu\n", checks, what, got / 10,
               low / 10, high / 10);
        ExitProcess(checks);
    }
}

struct times {
    u64 made, ended, kernel, user;
};

static struct times thread_times(HANDLE t) {
    struct times x = {1, 1, 1, 1};
    is("GetThreadTimes",
       GetThreadTimes(t, (FILETIME *)&x.made, (FILETIME *)&x.ended, (FILETIME *)&x.kernel,
                      (FILETIME *)&x.user),
       1);
    return x;
}

static struct times process_times(HANDLE p) {
    struct times x = {1, 1, 1, 1};
    is("GetProcessTimes",
       GetProcessTimes(p, (FILETIME *)&x.made, (FILETIME *)&x.ended, (FILETIME *)&x.kernel,
                       (FILETIME *)&x.user),
       1);
    return x;
}

static u64 now(void) {
    FILETIME t;
    GetSystemTimePreciseAsFileTime(&t);
    return (u64)t.dwHighDateTime << 32 | t.dwLowDateTime;
}

/* ---- What a thread does with its time ---- */

static volatile unsigned sink;

static void compute(void) {
    unsigned x = sink | 1;
    for (int i = 0; i < 1000000; i++) x = x * 1664525 + 1013904223;
    sink = x;
}

static void call_kernel(void) {
    for (int i = 0; i < 16; i++) {
        void *p = VirtualAlloc(NULL, 16 << 20, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        VirtualFree(p, 0, MEM_RELEASE);
    }
}

static void touch(void) {
    volatile char *p = VirtualAlloc(NULL, 16 << 20, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return;
    for (int i = 0; i < 4096; i++) p[4096 * i] = 1;
    VirtualFree((void *)p, 0, MEM_RELEASE);
}

/* Runs `f` until this thread's `which` time has grown by ENOUGH; what it
 * gained. */
static struct times spend(void (*f)(void), int kernel) {
    struct times a = thread_times(GetCurrentThread()), b;
    u64 from = now();
    do {
        f();
        b = thread_times(GetCurrentThread());
        within("a loop's end", now() - from, 0, 60000 * MS);
    } while ((kernel ? b.kernel - a.kernel : b.user - a.user) < ENOUGH);
    u64 passed = now() - from;
    b.kernel -= a.kernel;
    b.user -= a.user;
    within("no more than the time that passed", b.kernel + b.user, 0, passed + SLACK);
    return b;
}

static DWORD WINAPI spends(void *kernel) {
    spend(kernel ? touch : compute, kernel != NULL);
    return 0;
}

static volatile LONG stop;

/* In and out of the kernel until told to stop. */
static DWORD WINAPI both(void *unused) {
    (void)unused;
    while (!stop) {
        call_kernel();
        compute();
        SwitchToThread();
    }
    return 0;
}

/* ---- A thread's own times ---- */

static void own_times(void) {
    struct times t = thread_times(GetCurrentThread());
    within("made in the last minutes", now() - t.made, 0, 600000 * MS);
    is("not ended", t.ended, 0);

    struct times c = spend(compute, 0);
    within("computing is the program's time", c.kernel, 0, c.user / 2);
    struct times k = spend(call_kernel, 1);
    within("calls are the kernel's time", k.user, 0, k.kernel / 2);
    /* (Windows counts a good part of a loop of page faults as the
     * program's.) */
    struct times f = spend(touch, 1);
    within("so are page faults", f.user, 0, 3 * f.kernel);

    t = thread_times(GetCurrentThread());
    Sleep(400);
    struct times s = thread_times(GetCurrentThread());
    within("sleep is nobody's", s.kernel + s.user - t.kernel - t.user, 0, SLACK);

    /* The process has at least what its thread has. */
    struct times p = process_times(GetCurrentProcess());
    within("the process's user time", p.user, s.user, ~0ull);
    within("the process's kernel time", p.kernel, s.kernel, ~0ull);
}

/* ---- Other threads', ended ones' ---- */

static void other_threads(void) {
    struct times me = thread_times(GetCurrentThread());
    struct times p = process_times(GetCurrentProcess());
    for (int kernel = 0; kernel < 2; kernel++) {
        HANDLE t = CreateThread(NULL, 0, spends, kernel ? self : NULL, 0, NULL);
        is("CreateThread", t != NULL, 1);
        is("it ends", WaitForSingleObject(t, 120000), WAIT_OBJECT_0);
        struct times x = thread_times(t);
        within("an ended thread keeps its time", kernel ? x.kernel : x.user, ENOUGH, ~0ull);
        within("it ended after it was made", x.ended - x.made, ENOUGH - SLACK, 600000 * MS);
        Sleep(50);
        struct times y = thread_times(t);
        is("nothing is added to it", y.kernel + y.user, x.kernel + x.user);
        struct times q = process_times(GetCurrentProcess());
        within("its process has its user time", q.user - p.user, x.user, ~0ull);
        within("its process has its kernel time", q.kernel - p.kernel, x.kernel, ~0ull);
        p = q;
        CloseHandle(t);
        q = process_times(GetCurrentProcess());
        within("also with the last handle gone", q.user + q.kernel, p.user + p.kernel, ~0ull);
    }
    struct times s = thread_times(GetCurrentThread());
    within("none of it is mine", s.kernel + s.user - me.kernel - me.user, 0, 2 * SLACK);
}

static void never_back(void) {
    HANDLE t[2];
    stop = 0;
    for (int i = 0; i < 2; i++) t[i] = CreateThread(NULL, 0, both, NULL, 0, NULL);
    struct times a = {0}, pa = {0};
    u64 from = now();
    int looks = 0;
    while (now() - from < 500 * MS) {
        for (int i = 0; i < 200; i++, looks++) {
            struct times b, pb;
            GetThreadTimes(t[0], (FILETIME *)&b.made, (FILETIME *)&b.ended, (FILETIME *)&b.kernel,
                           (FILETIME *)&b.user);
            GetProcessTimes(GetCurrentProcess(), (FILETIME *)&pb.made, (FILETIME *)&pb.ended,
                            (FILETIME *)&pb.kernel, (FILETIME *)&pb.user);
            if (b.kernel < a.kernel || b.user < a.user || pb.kernel < pa.kernel
                || pb.user < pa.user) {
                printf(NAME ": look %d: thread %llu+%llu then %llu+%llu, process %llu+%llu then "
                            "%llu+%llu\n",
                       looks, a.kernel, a.user, b.kernel, b.user, pa.kernel, pa.user, pb.kernel,
                       pb.user);
                is("a time went back", 1, 0);
            }
            a = b;
            pa = pb;
        }
    }
    within("looks", looks * 10ull, 200 * 10, ~0ull);
    stop = 1;
    WaitForMultipleObjects(2, t, TRUE, 60000);
    for (int i = 0; i < 2; i++) CloseHandle(t[i]);
}

/* ---- Another process, and the system's list ---- */

/* SYSTEM_PROCESS_INFORMATION's and SYSTEM_THREAD_INFORMATION's parts used
 * here. */
struct entry {
    ULONG next, threads;
    LARGE_INTEGER working_set_private;
    ULONG hard_faults, threads_high;
    u64 cycles, made, user, kernel;
    UNICODE_STRING name;
    LONG priority;
    HANDLE id;
};

struct thread_entry {
    u64 kernel, user, made;
    ULONG waited;
    void *start;
    HANDLE process, thread;
};

/* The list; the entry of process `id` in it. */
static struct entry *listed(void **list, DWORD id) {
    ULONG size = 1 << 20;
    for (;;) {
        *list = malloc(size);
        LONG status = NtQuerySystemInformation(5, *list, size, &size);
        if (status == 0) break;
        is("SystemProcessInformation", (ULONG)status, 0xc0000004);
        free(*list);
        size += 65536;
    }
    for (struct entry *e = *list;; e = (void *)((char *)e + e->next)) {
        if ((DWORD)(ULONG_PTR)e->id == id) return e;
        is("the process is in the list", e->next != 0, 1);
    }
}

static void another_process(void) {
    WCHAR line[600];
    _snwprintf(line, 600, L"\"%ls\" compute", self);
    STARTUPINFOW si = {.cb = sizeof si};
    PROCESS_INFORMATION pi;
    is("CreateProcess",
       CreateProcessW(self, line, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), 1);
    is("it ends", WaitForSingleObject(pi.hProcess, 120000), WAIT_OBJECT_0);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    is("its code", code, 0);
    struct times p = process_times(pi.hProcess);
    within("an ended process keeps its time", p.user, ENOUGH, ~0ull);
    within("within its life", p.ended - p.made, ENOUGH - SLACK, 600000 * MS);
    struct times t = thread_times(pi.hThread);
    within("it is its thread's", t.user, ENOUGH, p.user);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

static void in_the_list(void) {
    void *list;
    struct times a = process_times(GetCurrentProcess()), ta = thread_times(GetCurrentThread());
    struct entry *e = listed(&list, GetCurrentProcessId());
    struct times b = process_times(GetCurrentProcess()), tb = thread_times(GetCurrentThread());
    is("made", e->made, a.made);
    within("the list's user time", e->user, a.user, b.user);
    within("the list's kernel time", e->kernel, a.kernel, b.kernel);
    within("cycles", e->cycles, 1000000, ~0ull);
    struct thread_entry *t = (void *)((char *)e + (sizeof(void *) == 8 ? 0x100 : 0xb8));
    int found = 0;
    for (ULONG i = 0; i < e->threads; i++) {
        if ((DWORD)(ULONG_PTR)t[i].thread != GetCurrentThreadId()) continue;
        found++;
        is("the thread's process", (ULONG_PTR)t[i].process, GetCurrentProcessId());
        is("the thread was made", t[i].made, ta.made);
        within("the thread's user time", t[i].user, ta.user, tb.user);
        within("the thread's kernel time", t[i].kernel, ta.kernel, tb.kernel);
    }
    is("its threads have this one", found, 1);
    free(list);
}

/* ---- The processors ---- */

/* SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION. */
struct processor {
    u64 idle, kernel, user, dpc, interrupt;
    ULONG interrupts;
};

struct load {
    u64 idle, kernel, user;
};

static struct load processors(void) {
    static struct processor p[256];
    SYSTEM_INFO info;
    GetSystemInfo(&info);
    ULONG n = info.dwNumberOfProcessors, size = 0;
    is("sizeof", sizeof *p, 48);
    is("SystemProcessorPerformanceInformation",
       (ULONG)NtQuerySystemInformation(8, p, sizeof p, &size), 0);
    is("one for each processor", size, 48 * n);
    struct load sum = {0};
    for (ULONG i = 0; i < n; i++) {
        within("idle time is part of the kernel's", p[i].kernel, p[i].idle, ~0ull);
        sum.idle += p[i].idle;
        sum.kernel += p[i].kernel;
        sum.user += p[i].user;
    }
    return sum;
}

static struct load system_times(void) {
    struct load x;
    is("GetSystemTimes",
       GetSystemTimes((FILETIME *)&x.idle, (FILETIME *)&x.kernel, (FILETIME *)&x.user), 1);
    return x;
}

static void the_machine(void) {
    SYSTEM_INFO info;
    GetSystemInfo(&info);
    u64 n = info.dwNumberOfProcessors;

    struct load a = system_times(), pa = processors();
    u64 from = now();
    struct times c = spend(compute, 0);
    struct load b = system_times(), pb = processors();
    u64 passed = now() - from;
    within("the computing is in GetSystemTimes", b.user - a.user, c.user - SLACK, ~0ull);
    within("and in the processors' times", pb.user - pa.user, c.user - SLACK, ~0ull);
    within("together they are the time that passed", b.kernel + b.user - a.kernel - a.user,
           n * passed / 2, n * (passed + SLACK));
    within("the kernel's has the idle time in it", b.kernel - a.kernel, b.idle - a.idle, ~0ull);

    a = system_times();
    from = now();
    Sleep(500);
    b = system_times();
    passed = now() - from;
    within("asleep, they go on", b.kernel + b.user - a.kernel - a.user, n * passed / 2,
           n * (passed + SLACK));

    /* A buffer too small for one, and one of no whole number of them. */
    static struct processor one[2];
    ULONG size = 0;
    is("too small", (ULONG)NtQuerySystemInformation(8, one, 40, &size), 0xc0000004);
    is("one processor's", (ULONG)NtQuerySystemInformation(8, one, 48, &size), n > 0 ? 0 : 1);
    is("its size", size, 48);
}

int wmain(int argc, WCHAR **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc == 2 && !wcscmp(argv[1], L"compute")) {
        spend(compute, 0);
        return 0;
    }
    GetModuleFileNameW(NULL, self, MAX_PATH);
    own_times();
    other_threads();
    never_back();
    another_process();
    in_the_list();
    the_machine();
    printf(NAME ": ok (%d checks)\n", checks);
    return 0;
}
