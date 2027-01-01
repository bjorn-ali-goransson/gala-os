/* Another process's threads: what a sandbox's broker and a crash handler
 * do to them (Chromium's: its broker gives the first thread of a child it
 * made suspended a token, its handler stops the browser's threads and
 * reads their registers). Every expected value is what Windows 11 does.
 *
 *   - a child made suspended: its first thread's suspend count, context
 *     and impersonation token, before it has run;
 *   - a running thread: stopped and gone on, its registers read while it
 *     is stopped, while it runs and while it waits, and changed;
 *   - a context set for a thread in a system call: it is what the thread
 *     shows from then on, and where it goes when the call returns;
 *   - a thread that calls the system all the time, stopped thousands of
 *     times: the registers are those of this moment (what a garbage
 *     collector finds a thread's stack with). For x86 threads Windows
 *     gives those of the call before, or some of each, now and then (up
 *     to a fifth of the stops here), which programs know
 *     (CONTEXT_EXCEPTION_REQUEST); gala never does, which its scenarios
 *     check: "0 stale";
 *   - an APC queued to one, one ended from outside;
 *   - what a handle without the right, and an ended thread, answer.
 *
 * The program starts itself as the child ("child <section>"); both share
 * a section. The x64 build given the x86 one's name starts that instead
 * and does the same through Wow64GetThreadContext and its fellows, as a
 * 64-bit debugger or crash handler does (scenario otherthread_wow64).
 * Prints "otherthread_test: ok", or the check that failed, and exits with
 * its number. build.sh builds it with mingw, for x86 too
 * (wow64_otherthread_test). */
#define UNICODE
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>

#ifndef NAME
#define NAME "otherthread_test"
#endif

/* What the two share: the same layout in both builds. */
struct shared {
    volatile LONG64 spins;    /* the spinning thread's count */
    volatile LONG64 base, size, moved_at, apc_at; /* the child's image, two of its functions */
    volatile LONG moved;      /* the thread that ran `moved_here` */
    volatile LONG apc;        /* what an APC was given */
    volatile LONG apc_thread; /* and the thread it ran on */
    volatile LONG level;      /* the child's first thread's own token */
    volatile LONG error;
    volatile LONG64 calls;    /* the calling thread's count */
    volatile LONG main, spinner, waiter, sleeper, caller; /* thread ids */
};

/* How many times the calling thread is stopped. */
#define STOPS 20000

static struct shared *shared;
static int checks;

static void is(const char *what, unsigned long long got, unsigned long long want) {
    checks++;
    if (got != want) {
        printf(NAME ": check %d (%s): got %#llx, not %#llx\n", checks, what, got, want);
        TerminateProcess(GetCurrentProcess(), checks);
    }
}

static void fails(const char *what, unsigned long long got, unsigned long long want, DWORD error) {
    DWORD e = GetLastError();
    is(what, got, want);
    is(what, e, error);
}

static DWORD WINAPI spin(void *unused) {
    (void)unused;
    for (;;) shared->spins++;
    return 0;
}

/* Where a thread goes on when its context is changed. */
static void moved_here(void) {
    shared->moved = GetCurrentThreadId();
    for (;;) Sleep(INFINITE);
}

static DWORD WINAPI wait(void *unused) {
    (void)unused;
    for (;;) SleepEx(INFINITE, TRUE);
    return 0;
}

static DWORD WINAPI doze(void *unused) {
    (void)unused;
    for (;;) SleepEx(200, FALSE);
    return 0;
}

/* Calls NtYieldExecution all the time, from two depths of its stack by
 * turns (both in `deep`): at each call its count is in `calls` and in rsi
 * (esi), its stack pointer in rbx (ebx). */
static DWORD WINAPI call(void *unused) {
    (void)unused;
    volatile char deep[16384];
    for (unsigned i = 0; i < sizeof deep; i += 1024) deep[i] = 0;
    FARPROC yield = GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtYieldExecution");
#ifdef _WIN64
    register volatile LONG64 *at __asm__("r12") = &shared->calls;
    __asm__ volatile(
        "xorl %%esi, %%esi\n"
        "1: addq $8192, %%rsp\n"
        "incq %%rsi\n movq %%rsi, (%%r12)\n movq %%rsp, %%rbx\n call *%%rdi\n"
        "subq $8192, %%rsp\n"
        "incq %%rsi\n movq %%rsi, (%%r12)\n movq %%rsp, %%rbx\n call *%%rdi\n"
        "jmp 1b\n"
        : : "D"(yield), "r"(at) : "memory");
#else
    __asm__ volatile(
        "movl %%eax, %%ebp\n xorl %%esi, %%esi\n"
        "1: addl $8192, %%esp\n"
        "incl %%esi\n movl %%esi, (%%ebp)\n movl %%esp, %%ebx\n call *%%edi\n"
        "subl $8192, %%esp\n"
        "incl %%esi\n movl %%esi, (%%ebp)\n movl %%esp, %%ebx\n call *%%edi\n"
        "jmp 1b\n"
        : : "D"(yield), "a"(&shared->calls) : "memory");
#endif
    return deep[0];
}

static void CALLBACK apc(ULONG_PTR value) {
    shared->apc_thread = GetCurrentThreadId();
    shared->apc = (LONG)value;
}

/* The integrity level of the token `thread` impersonates, 0 without one. */
static LONG level_of(HANDLE thread, DWORD access) {
    HANDLE token;
    BYTE b[128];
    DWORD n;
    if (!OpenThreadToken(thread, access, TRUE, &token)) {
        shared->error = GetLastError();
        return 0;
    }
    LONG level = -1;
    if (GetTokenInformation(token, TokenIntegrityLevel, b, sizeof b, &n)) {
        PSID sid = ((TOKEN_MANDATORY_LABEL *)b)->Label.Sid;
        level = *GetSidSubAuthority(sid, 0);
    }
    CloseHandle(token);
    return level;
}

static int child(const char *section, const char *parent) {
    HANDLE h = (HANDLE)(ULONG_PTR)strtoul(section, NULL, 16);
    HANDLE starter = OpenProcess(SYNCHRONIZE, FALSE, strtoul(parent, NULL, 16));
    shared = MapViewOfFile(h, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 0);
    if (shared == NULL) return 90;
    shared->level = level_of(GetCurrentThread(), TOKEN_QUERY);
    RevertToSelf();
    ULONG_PTR base = (ULONG_PTR)GetModuleHandleW(NULL);
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(base + ((IMAGE_DOS_HEADER *)base)->e_lfanew);
    shared->base = base;
    shared->size = nt->OptionalHeader.SizeOfImage;
    shared->moved_at = (ULONG_PTR)moved_here;
    shared->apc_at = (ULONG_PTR)apc;
    DWORD id;
    CreateThread(NULL, 0, spin, NULL, 0, &id);
    shared->spinner = id;
    CreateThread(NULL, 0, wait, NULL, 0, &id);
    shared->waiter = id;
    CreateThread(NULL, 0, doze, NULL, 0, &id);
    shared->sleeper = id;
    CreateThread(NULL, 0, call, NULL, 0, &id);
    shared->caller = id;
    shared->main = GetCurrentThreadId();
    WaitForSingleObject(starter, INFINITE);
    return 91;
}

/* A thread's program counter and stack pointer, by the calls that fit the
 * child: this build's own, or for an x86 child of the x64 build Wow64's. */
struct regs {
    ULONG_PTR pc, sp, other, count;
};
static int x86_child;

#ifdef _WIN64
typedef WOW64_CONTEXT CONTEXT32;
#define PC(c) ((c).Rip)
#define SP(c) ((c).Rsp)
#define OTHER(c) ((c).Rbx)
#define COUNT(c) ((c).Rsi)
#else
#define PC(c) ((c).Eip)
#define SP(c) ((c).Esp)
#define OTHER(c) ((c).Ebx)
#define COUNT(c) ((c).Esi)
#endif

/* Whether the child's code is x86. */
#define X86 (x86_child || sizeof(void *) == 4)

static BOOL get(HANDLE t, struct regs *r) {
#ifdef _WIN64
    if (x86_child) {
        WOW64_CONTEXT c = {0};
        c.ContextFlags = WOW64_CONTEXT_FULL;
        BOOL ok = Wow64GetThreadContext(t, &c);
        *r = (struct regs){c.Eip, c.Esp, c.Ebx, c.Esi};
        return ok;
    }
#endif
    CONTEXT c = {0};
    c.ContextFlags = CONTEXT_FULL;
    BOOL ok = GetThreadContext(t, &c);
    *r = (struct regs){PC(c), SP(c), OTHER(c), COUNT(c)};
    return ok;
}

static BOOL set(HANDLE t, const struct regs *r) {
#ifdef _WIN64
    if (x86_child) {
        WOW64_CONTEXT c = {0};
        c.ContextFlags = WOW64_CONTEXT_FULL;
        if (!Wow64GetThreadContext(t, &c)) return 0;
        c.Eip = r->pc, c.Esp = r->sp, c.Ebx = r->other;
        return Wow64SetThreadContext(t, &c);
    }
#endif
    CONTEXT c = {0};
    c.ContextFlags = CONTEXT_FULL;
    if (!GetThreadContext(t, &c)) return 0;
    PC(c) = r->pc, SP(c) = r->sp, OTHER(c) = r->other;
    return SetThreadContext(t, &c);
}

static DWORD stop(HANDLE t) {
#ifdef _WIN64
    if (x86_child) return Wow64SuspendThread(t);
#endif
    return SuspendThread(t);
}

/* Whether the spinning thread counts on. */
static int spinning(void) {
    LONG64 before = shared->spins;
    for (int i = 0; i < 10; i++) {
        Sleep(5);
        if (shared->spins != before) return 1;
    }
    return 0;
}

static HANDLE at_level(const WCHAR *sid) {
    HANDLE own, copy;
    TOKEN_MANDATORY_LABEL label = {{NULL, SE_GROUP_INTEGRITY}};
    is("OpenProcessToken", OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &own), 1);
    is("DuplicateTokenEx", DuplicateTokenEx(own, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &copy), 1);
    is("a level", ConvertStringSidToSidW(sid, &label.Label.Sid), 1);
    is("TokenIntegrityLevel", SetTokenInformation(copy, TokenIntegrityLevel, &label, sizeof label + GetLengthSid(label.Label.Sid)), 1);
    CloseHandle(own);
    return copy;
}

static HANDLE open(LONG id, DWORD access) {
    HANDLE t = OpenThread(access, FALSE, id);
    is("OpenThread", t != NULL, 1);
    return t;
}

static int in_image(ULONG_PTR pc) {
    return (LONG64)pc >= shared->base && (LONG64)pc < shared->base + shared->size;
}

/* Waits for `*what` to become `value`. */
static int comes(volatile LONG *what, LONG value) {
    for (int i = 0; i < 2000 && *what != value; i++) Sleep(5);
    return *what == value;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc == 4) return child(argv[2], argv[3]);

    SECURITY_ATTRIBUTES inherit = {sizeof inherit, NULL, TRUE};
    HANDLE section = CreateFileMappingW(INVALID_HANDLE_VALUE, &inherit, PAGE_READWRITE, 0, 4096, NULL);
    shared = MapViewOfFile(section, FILE_MAP_READ | FILE_MAP_WRITE, 0, 0, 0);
    WCHAR path[MAX_PATH], line[MAX_PATH + 40];
    GetModuleFileNameW(NULL, path, MAX_PATH);
    if (argc == 2) {
        MultiByteToWideChar(CP_ACP, 0, argv[1], -1, wcsrchr(path, L'\\') + 1, 40);
        x86_child = 1;
    }
    _snwprintf(line, sizeof line / sizeof *line, L"\"%ls\" child %x %x", path, (unsigned)(ULONG_PTR)section, GetCurrentProcessId());
    STARTUPINFOW si = {.cb = sizeof si};
    PROCESS_INFORMATION pi;
    is("CreateProcess", CreateProcessW(path, line, NULL, NULL, TRUE, CREATE_SUSPENDED, NULL, NULL, &si, &pi), 1);

    /* Its first thread, which has not run: the count, the context, a
     * token. */
    struct regs c = {0}, again = {0};
    is("SuspendThread", stop(pi.hThread), 1);
    is("ResumeThread", ResumeThread(pi.hThread), 2);
    is("a new thread's context", get(pi.hThread, &c), 1);
    is("its instruction pointer", c.pc != 0, 1);
    is("its stack pointer", c.sp != 0, 1);
    is("the same again", set(pi.hThread, &c), 1);
    is("no token yet", level_of(pi.hThread, TOKEN_QUERY), 0);
    is("the error", shared->error, ERROR_NO_TOKEN);
    HANDLE low = at_level(L"S-1-16-4096");
    is("SetThreadToken", SetThreadToken(&pi.hThread, low), 1);
    is("its token", level_of(pi.hThread, TOKEN_QUERY), 0x1000);
    is("it has not run", shared->main, 0);
    is("ResumeThread", ResumeThread(pi.hThread), 1);
    for (int i = 0; i < 4000 && !shared->main; i++) Sleep(5);
    is("the child runs", shared->main != 0, 1);
    is("with the token it was given", shared->level, 0x1000);
    is("until it reverts", level_of(pi.hThread, TOKEN_QUERY), 0);

    /* The spinning thread. */
    HANDLE t = open(shared->spinner, THREAD_ALL_ACCESS);
    is("it spins", spinning(), 1);
    is("SuspendThread", stop(t), 0);
    is("GetThreadContext", get(t, &c), 1);
    is("it is in the program", in_image(c.pc), 1);
    is("it stands", spinning(), 0);
    is("GetThreadContext again", get(t, &again), 1);
    is("at the same place", again.pc, c.pc);
    is("SuspendThread", stop(t), 1);
    is("ResumeThread", ResumeThread(t), 2);
    is("still stands", spinning(), 0);
    is("ResumeThread", ResumeThread(t), 1);
    is("it goes on", spinning(), 1);
    is("ResumeThread of a running one", ResumeThread(t), 0);
    for (int i = 0; i < 200; i++) {
        is("a running thread's context", get(t, &c), 1);
        is("is in the program", in_image(c.pc), 1);
    }
    is("and it runs on", spinning(), 1);

    /* Handles without the right. */
    HANDLE weak = open(shared->spinner, THREAD_QUERY_INFORMATION);
    SetLastError(0);
    fails("SuspendThread without the right", stop(weak), 0xffffffff, ERROR_ACCESS_DENIED);
    SetLastError(0);
    fails("ResumeThread without the right", ResumeThread(weak), 0xffffffff, ERROR_ACCESS_DENIED);
    SetLastError(0);
    fails("GetThreadContext without the right", get(weak, &again), 0, ERROR_ACCESS_DENIED);
    SetLastError(0);
    fails("QueueUserAPC without the right", QueueUserAPC(apc, weak, 1), 0, ERROR_ACCESS_DENIED);
    SetLastError(0);
    fails("TerminateThread without the right", TerminateThread(weak, 1), 0, ERROR_ACCESS_DENIED);
    SetLastError(0);
    fails("SetThreadToken without the right", SetThreadToken(&weak, low), 0, ERROR_ACCESS_DENIED);
    CloseHandle(weak);
    weak = open(shared->spinner, THREAD_GET_CONTEXT);
    is("with the one right it needs", get(weak, &again), 1);
    SetLastError(0);
    fails("SetThreadContext without the right", set(weak, &again), 0, ERROR_ACCESS_DENIED);
    CloseHandle(weak);

    /* Moved to another function of the child. */
    is("SuspendThread", stop(t), 0);
    is("GetThreadContext", get(t, &c), 1);
    c.pc = (ULONG_PTR)shared->moved_at;
    c.sp = (c.sp & ~(ULONG_PTR)15) - 0x108;
    is("SetThreadContext", set(t, &c), 1);
    is("ResumeThread", ResumeThread(t), 1);
    is("it went there", comes(&shared->moved, shared->spinner), 1);
    is("and spins no more", spinning(), 0);

    /* A thread in a system call: its context shows where it will return
     * to, and is what it returns with once it is set. */
    HANDLE s = open(shared->sleeper, THREAD_ALL_ACCESS);
    is("a waiting thread's context", get(s, &c), 1);
    is("its stack pointer", c.sp != 0, 1);
    is("it is outside the program", in_image(c.pc), 0);
    is("SuspendThread", stop(s), 0);
    is("GetThreadContext", get(s, &c), 1);
    c.pc = (ULONG_PTR)shared->moved_at;
    c.sp = (c.sp & ~(ULONG_PTR)15) - 0x108;
    c.other = 0x1234;
    is("SetThreadContext", set(s, &c), 1);
    is("GetThreadContext", get(s, &again), 1);
    is("shows it at once", again.pc, c.pc);
    is("shows it at once", again.other, 0x1234);
    is("ResumeThread", ResumeThread(s), 1);
    is("it went there", comes(&shared->moved, shared->sleeper), 1);

    /* The calling thread. */
    HANDLE calls = open(shared->caller, THREAD_ALL_ACCESS);
    int inside = 0, stale = 0;
    for (int i = 0; i < STOPS; i++) {
        stop(calls);
        is("GetThreadContext", get(calls, &c), 1);
        LONG64 now = shared->calls, below = c.other - c.sp;
        if (!in_image(c.pc)) {
            inside++;
            stale += (LONG64)c.count != now || below <= 0 || below > 64;
        }
        ResumeThread(calls);
        for (volatile int spin = 0; spin < i % 997; spin++) {}
    }
    printf(NAME ": stopped in its call %d times, %d stale\n", inside, stale);
    is("stops in its call", inside > STOPS / 10, 1);
    is("registers of an earlier moment", X86 ? 0 : stale, 0);

    HANDLE w = open(shared->waiter, THREAD_ALL_ACCESS);
    if (!x86_child) {
        is("QueueUserAPC", QueueUserAPC((PAPCFUNC)(ULONG_PTR)shared->apc_at, w, 1234) != 0, 1);
        is("it ran", comes(&shared->apc, 1234), 1);
        is("on that thread", shared->apc_thread, shared->waiter);
    }

    /* One ended from outside, and what an ended one answers. */
    is("TerminateThread", TerminateThread(t, 55), 1);
    is("it ends", WaitForSingleObject(t, 20000), WAIT_OBJECT_0);
    DWORD code;
    is("GetExitCodeThread", GetExitCodeThread(t, &code), 1);
    is("its code", code, 55);
    SetLastError(0);
    fails("SuspendThread of an ended one", stop(t), 0xffffffff, ERROR_ACCESS_DENIED);
    SetLastError(0);
    fails("ResumeThread of an ended one", ResumeThread(t), 0, 0);
    SetLastError(0);
    fails("GetThreadContext of an ended one", get(t, &again), 0, ERROR_GEN_FAILURE);
    SetLastError(0);
    fails("QueueUserAPC to an ended one", QueueUserAPC(apc, t, 1), 0, ERROR_GEN_FAILURE);
    SetLastError(0);
    fails("TerminateThread of an ended one", TerminateThread(t, 1), 1, 0);
    is("no token", level_of(t, TOKEN_QUERY), 0);
    is("the error", shared->error, ERROR_NO_TOKEN);
#ifdef _WIN64
    /* Wow64's calls on a thread that runs no 32-bit code. */
    WOW64_CONTEXT c32 = {0};
    c32.ContextFlags = WOW64_CONTEXT_FULL;
    SetLastError(0);
    fails("Wow64GetThreadContext of an x64 thread", Wow64GetThreadContext(GetCurrentThread(), &c32), 0, ERROR_INVALID_PARAMETER);
    SetLastError(0);
    fails("Wow64SetThreadContext of an x64 thread", Wow64SetThreadContext(GetCurrentThread(), &c32), 0, ERROR_INVALID_PARAMETER);
    if (x86_child) {
        is("Wow64GetThreadContext", Wow64GetThreadContext(w, &c32), 1);
        is("its code segment", c32.SegCs, 0x23);
        is("its stack segment", c32.SegSs, 0x2b);
        CONTEXT c64 = {0};
        c64.ContextFlags = CONTEXT_FULL;
        is("GetThreadContext", GetThreadContext(w, &c64), 1);
        is("the system call is made by 64-bit code", c64.SegCs, 0x33);
    }
#endif
    is("TerminateProcess", TerminateProcess(pi.hProcess, 3), 1);
    is("the child ends", WaitForSingleObject(pi.hProcess, 20000), WAIT_OBJECT_0);
    printf(NAME ": ok\n");
    return 0;
}
