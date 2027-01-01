/* Job objects: what a sandbox's broker does with them (Chromium puts each
 * child in one with every interface limit, one process, a memory limit and
 * KILL_ON_JOB_CLOSE, and learns from the job's completion port when it is
 * empty). Every expected value is what Windows 11 does; where that is not
 * what the documentation says, the check says so.
 *
 *   - limits: sizes, flags, which values are kept;
 *   - messages: who joins, ends, ends badly, and a job left empty;
 *   - ending a job, KILL_ON_JOB_CLOSE, what a wait on a job is for;
 *   - jobs within jobs: which assignments nest them and which are refused,
 *     who counts where;
 *   - the active-process and memory limits, and their messages;
 *   - leaving a job (CREATE_BREAKAWAY_FROM_JOB and the two limits that
 *     allow it), starting in jobs (PROC_THREAD_ATTRIBUTE_JOB_LIST);
 *   - names, rights, the job's label, the caller's own job;
 *   - interface limits: another's window, the clipboard, new desktops.
 *
 * The program may itself be in a job (it is where a build runs it).
 * It starts itself as the children; one that waits, waits for the parent's
 * end at most. Prints "job_test: ok", or the check that failed, and exits
 * with its number. build.sh builds it with mingw, for x86 too
 * (wow64_job_test). */
#define UNICODE
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef NAME
#define NAME "job_test"
#endif

#define UILIMIT_ALL 0xff
#ifndef PROC_THREAD_ATTRIBUTE_JOB_LIST
#define PROC_THREAD_ATTRIBUTE_JOB_LIST 0x2000D
#endif

typedef JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits;
typedef JOBOBJECT_BASIC_LIMIT_INFORMATION basic;

struct proc {
    HANDLE process, thread;
    DWORD id;
};

static int checks;
static WCHAR self[MAX_PATH];
/* Every child started, ended when a check fails: a suspended one would
 * stay for good. */
static HANDLE started[256];
static int count;

static void end_children(void) {
    while (count) TerminateProcess(started[--count], 1);
}

static void is(const char *what, unsigned long long got, unsigned long long want) {
    checks++;
    if (got != want) {
        printf(NAME ": check %d (%s): got %#llx, not %#llx\n", checks, what, got, want);
        end_children();
        ExitProcess(checks);
    }
}

/* A call that fails with `error`. */
static void fails(const char *what, BOOL got, DWORD error) {
    DWORD e = GetLastError();
    is(what, got, 0);
    is(what, e, error);
}

static void works(const char *what, BOOL got) {
    DWORD e = GetLastError();
    is(what, got ? 0 : e, 0);
    is(what, got, 1);
}

/* ---- Children ---- */

/* Starts this program with `args` (which `%lu`, if there, gives this
 * process's id), in the jobs of `list`; the error, 0 if it started. */
static DWORD try_start(struct proc *p, const WCHAR *args, DWORD flags, HANDLE *list, int n) {
    WCHAR line[600], filled[200];
    _snwprintf(filled, 200, args, GetCurrentProcessId());
    _snwprintf(line, 600, L"\"%ls\" %ls", self, filled);
    STARTUPINFOEXW si;
    ZeroMemory(&si, sizeof si);
    si.StartupInfo.cb = sizeof si.StartupInfo;
    if (n) {
        SIZE_T size = 0;
        InitializeProcThreadAttributeList(NULL, 1, 0, &size);
        si.StartupInfo.cb = sizeof si;
        si.lpAttributeList = malloc(size);
        works("InitializeProcThreadAttributeList",
              InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &size));
        works("UpdateProcThreadAttribute",
              UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST, list,
                                        n * sizeof *list, NULL, NULL));
        flags |= EXTENDED_STARTUPINFO_PRESENT;
    }
    PROCESS_INFORMATION pi;
    ZeroMemory(&pi, sizeof pi);
    SetLastError(0);
    BOOL ok = CreateProcessW(self, line, NULL, NULL, FALSE, flags, NULL, NULL, &si.StartupInfo, &pi);
    DWORD e = GetLastError();
    if (!ok) return e ? e : ~0u;
    p->process = pi.hProcess;
    p->thread = pi.hThread;
    p->id = pi.dwProcessId;
    if (count < 256) started[count++] = pi.hProcess;
    return 0;
}

static struct proc start(const WCHAR *args, DWORD flags) {
    struct proc p = {0};
    is("CreateProcess", try_start(&p, args, flags, NULL, 0), 0);
    return p;
}

/* One that has not run and only runs until this process ends. */
static struct proc idle(void) {
    return start(L"wait %lu", CREATE_SUSPENDED);
}

static DWORD ended(struct proc p) {
    DWORD code = 0xdead;
    is("the child ends", WaitForSingleObject(p.process, 60000), WAIT_OBJECT_0);
    GetExitCodeProcess(p.process, &code);
    return code;
}

static void end(struct proc p, DWORD code) {
    works("TerminateProcess", TerminateProcess(p.process, code));
    is("its code", ended(p), code);
}

static BOOL running(struct proc p) {
    return WaitForSingleObject(p.process, 0) == WAIT_TIMEOUT;
}

static BOOL in_job(struct proc p, HANDLE job) {
    BOOL in = 9;
    works("IsProcessInJob", IsProcessInJob(p.process, job, &in));
    return in;
}

/* ---- Jobs ---- */

static HANDLE job(void) {
    HANDLE j = CreateJobObjectW(NULL, NULL);
    works("CreateJobObject", j != NULL);
    return j;
}

/* A new job with the limits `flags`, and `value` for the ones that have
 * one (processes, or MiB). */
static HANDLE limited(DWORD flags, DWORD value) {
    HANDLE j = job();
    limits l;
    ZeroMemory(&l, sizeof l);
    l.BasicLimitInformation.LimitFlags = flags;
    l.BasicLimitInformation.ActiveProcessLimit = value;
    l.ProcessMemoryLimit = l.JobMemoryLimit = (SIZE_T)value << 20;
    works("set limits",
          SetInformationJobObject(j, JobObjectExtendedLimitInformation, &l, sizeof l));
    return j;
}

static BOOL set_ui(HANDLE j, DWORD mask) {
    JOBOBJECT_BASIC_UI_RESTRICTIONS u = {mask};
    SetLastError(0);
    return SetInformationJobObject(j, JobObjectBasicUIRestrictions, &u, sizeof u);
}

static BOOL assign(HANDLE j, struct proc p) {
    SetLastError(0);
    return AssignProcessToJobObject(j, p.process);
}

static JOBOBJECT_BASIC_ACCOUNTING_INFORMATION accounts(HANDLE j) {
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION a;
    DWORD n = 0;
    works("accounting", QueryInformationJobObject(j, JobObjectBasicAccountingInformation, &a,
                                                  sizeof a, &n));
    is("its size", n, 48);
    return a;
}

/* Processes ever in the job, in it now, and ended by a limit. */
static void counts(const char *what, HANDLE j, DWORD total, DWORD active) {
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION a = accounts(j);
    is(what, a.TotalProcesses, total);
    is(what, a.ActiveProcesses, active);
    /* Those that ended or were ended are none: only a time limit counts
     * here, whatever the documentation says. */
    is(what, a.TotalTerminatedProcesses, 0);
}

/* ---- Messages ---- */

static HANDLE port;
static DWORD first, second;

static BOOL associate(HANDLE j, HANDLE to, char key) {
    JOBOBJECT_ASSOCIATE_COMPLETION_PORT a = {(PVOID)(ULONG_PTR)key, to};
    SetLastError(0);
    return SetInformationJobObject(j, JobObjectAssociateCompletionPortInformation, &a, sizeof a);
}

static HANDLE watched(HANDLE j, char key) {
    works("a completion port", associate(j, port, key));
    return j;
}

/* The messages the port has had since: "6ap 4a-" is NEW_PROCESS of the
 * job with key `a` for the first process, then ACTIVE_PROCESS_ZERO. */
static void said(const char *what, const char *want) {
    char got[600] = "";
    int expected = want[0] != 0, n = 0;
    for (const char *c = want; *c; c++) expected += *c == ' ';
    for (;;) {
        DWORD id = 0;
        ULONG_PTR key = 0;
        LPOVERLAPPED o = NULL;
        if (!GetQueuedCompletionStatus(port, &id, &key, &o, n < expected ? 10000 : 30)) break;
        DWORD pid = (DWORD)(ULONG_PTR)o;
        char who = !pid ? '-' : pid == first ? 'p' : pid == second ? 'q' : '?';
        if (strlen(got) < 500) sprintf(got + strlen(got), "%s%lu%c%c", n ? " " : "", id, (char)key, who);
        n++;
    }
    checks++;
    if (strcmp(got, want)) {
        printf(NAME ": check %d (%s): messages \"%s\", not \"%s\"\n", checks, what, got, want);
        end_children();
        ExitProcess(checks);
    }
}

/* ---- The checks ---- */

/* Whether privilege `name` is enabled in this process's token. */
static BOOL has_enabled(const WCHAR *name) {
    union { TOKEN_PRIVILEGES p; BYTE room[4096]; } held;
    HANDLE token;
    LUID luid;
    DWORD size, i;
    works("the privilege", LookupPrivilegeValueW(NULL, name, &luid));
    works("the token", OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token));
    works("its privileges", GetTokenInformation(token, TokenPrivileges, &held, sizeof held, &size));
    CloseHandle(token);
    for (i = 0; i < held.p.PrivilegeCount; i++)
        if (!memcmp(&held.p.Privileges[i].Luid, &luid, sizeof luid))
            return (held.p.Privileges[i].Attributes & SE_PRIVILEGE_ENABLED) != 0;
    return FALSE;
}

static void limit_checks(void) {
    HANDLE j = job();
    limits l;
    basic b;
    DWORD n = 0xdead;
    works("a new job's limits",
          QueryInformationJobObject(j, JobObjectExtendedLimitInformation, &l, sizeof l, &n));
    is("their size", n, sizeof l);
    is("no flags", l.BasicLimitInformation.LimitFlags, 0);
    is("priority class", l.BasicLimitInformation.PriorityClass, NORMAL_PRIORITY_CLASS);
    is("scheduling class", l.BasicLimitInformation.SchedulingClass, 5);

    /* The class's size exactly, and nothing written otherwise. */
    BYTE buffer[200];
    static const struct { int class; DWORD size; } sizes[] = {
        {JobObjectBasicAccountingInformation, 48},
        {JobObjectBasicLimitInformation, sizeof(basic)},
        {JobObjectBasicUIRestrictions, 4},
        {JobObjectEndOfJobTimeInformation, 4},
        {JobObjectBasicAndIoAccountingInformation, 96},
        {JobObjectExtendedLimitInformation, sizeof(limits)},
        {JobObjectCpuRateControlInformation, 8},
    };
    for (unsigned i = 0; i < sizeof sizes / sizeof *sizes; i++)
        for (int d = -1; d <= 1; d++) {
            n = 0xdead;
            BOOL ok = QueryInformationJobObject(j, sizes[i].class, buffer, sizes[i].size + d, &n);
            if (d) {
                fails("a query of another size", ok, ERROR_BAD_LENGTH);
                /* (A 32-bit program gets 0 for some classes.) */
                is("no length", n == 0xdead || (n == 0 && sizeof(void *) == 4), 1);
            } else {
                works("a query", ok);
                is("its length", n, sizes[i].size);
            }
        }
    ZeroMemory(&l, sizeof l);
    fails("a set of another size",
          SetInformationJobObject(j, JobObjectExtendedLimitInformation, &l, sizeof l - 1),
          ERROR_BAD_LENGTH);
    fails("a set of a class that is none", SetInformationJobObject(j, 999, &l, 4),
          ERROR_INVALID_PARAMETER);
    fails("a query of a class that is none", QueryInformationJobObject(j, 999, &l, 4, &n),
          ERROR_INVALID_PARAMETER);
    fails("accounting cannot be set",
          SetInformationJobObject(j, JobObjectBasicAccountingInformation, &l, 48),
          ERROR_INVALID_PARAMETER);

    /* A value is kept if its flag is given; the others stay as in a new job. */
    ZeroMemory(&l, sizeof l);
    l.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_PROCESS_MEMORY;
    l.BasicLimitInformation.ActiveProcessLimit = 9;
    l.BasicLimitInformation.PriorityClass = BELOW_NORMAL_PRIORITY_CLASS;
    l.BasicLimitInformation.SchedulingClass = 3;
    l.BasicLimitInformation.Affinity = 2;
    l.ProcessMemoryLimit = l.JobMemoryLimit = 64 << 20;
    works("limits", SetInformationJobObject(j, JobObjectExtendedLimitInformation, &l, sizeof l));
    works("what was kept",
          QueryInformationJobObject(j, JobObjectExtendedLimitInformation, &l, sizeof l, NULL));
    is("flags", l.BasicLimitInformation.LimitFlags, 0x2108);
    is("processes", l.BasicLimitInformation.ActiveProcessLimit, 9);
    is("priority class without its flag", l.BasicLimitInformation.PriorityClass, NORMAL_PRIORITY_CLASS);
    is("scheduling class without its flag", l.BasicLimitInformation.SchedulingClass, 5);
    is("affinity without its flag", l.BasicLimitInformation.Affinity, 0);
    is("process memory", l.ProcessMemoryLimit, 64 << 20);
    is("job memory without its flag", l.JobMemoryLimit, 0);
    /* The basic class shows all flags and sets its own: the others stay. */
    works("the basic class", QueryInformationJobObject(j, JobObjectBasicLimitInformation, &b, sizeof b, NULL));
    is("its flags", b.LimitFlags, 0x2108);
    b.LimitFlags = 0;
    works("set none", SetInformationJobObject(j, JobObjectBasicLimitInformation, &b, sizeof b));
    works("what is left",
          QueryInformationJobObject(j, JobObjectExtendedLimitInformation, &l, sizeof l, NULL));
    is("the extended flags", l.BasicLimitInformation.LimitFlags, 0x2100);
    is("no limit of processes", l.BasicLimitInformation.ActiveProcessLimit, 0);
    is("process memory still", l.ProcessMemoryLimit, 64 << 20);
    b.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    fails("an extended flag in the basic class",
          SetInformationJobObject(j, JobObjectBasicLimitInformation, &b, sizeof b),
          ERROR_INVALID_PARAMETER);
    ZeroMemory(&l, sizeof l);
    l.BasicLimitInformation.LimitFlags = 0x8000;
    fails("a flag that is none",
          SetInformationJobObject(j, JobObjectExtendedLimitInformation, &l, sizeof l),
          ERROR_INVALID_PARAMETER);
    l.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_PRESERVE_JOB_TIME;
    works("PRESERVE_JOB_TIME", SetInformationJobObject(j, JobObjectExtendedLimitInformation, &l, sizeof l));
    works("what is left",
          QueryInformationJobObject(j, JobObjectExtendedLimitInformation, &l, sizeof l, NULL));
    is("which is not kept", l.BasicLimitInformation.LimitFlags, 0);

    /* Limits no job can have, and those that only a program that may raise
     * priorities sets (SeIncreaseBasePriorityPrivilege, enabled): working
     * sets are among them. */
    enum { ANY, NEVER, RAISE };
    SYSTEM_INFO system;
    GetSystemInfo(&system);
    const DWORD processors = system.dwNumberOfProcessors;
    const ULONG_PTR beyond = processors < 8 * sizeof(ULONG_PTR) ? (ULONG_PTR)1 << processors : 0;
    const struct {
        const char *what;
        DWORD flags;
        basic limits;
        int who;
    } rules[] = {
        {"no working set", 0x1, {.LimitFlags = 0}, NEVER},
        {"no least working set", 0x1, {.MaximumWorkingSetSize = 4 << 20}, NEVER},
        {"a least one above the most", 0x1,
         {.MinimumWorkingSetSize = 4 << 20, .MaximumWorkingSetSize = 1 << 20}, NEVER},
        {"a tiny one", 0x1, {.MinimumWorkingSetSize = 4096, .MaximumWorkingSetSize = 8192}, NEVER},
        {"a working set", 0x1,
         {.MinimumWorkingSetSize = 1 << 20, .MaximumWorkingSetSize = 4 << 20}, RAISE},
        {"no time for the job", 0x4, {.LimitFlags = 0}, NEVER},
        {"nor with its time preserved", 0x44, {.LimitFlags = 0}, NEVER},
        {"no process", 0x8, {.ActiveProcessLimit = 0}, ANY},
        {"no processor", 0x10, {.Affinity = 0}, NEVER},
        {"a processor there is not", 0x10, {.Affinity = beyond}, NEVER},
        {"the first processor", 0x10, {.Affinity = 1}, ANY},
        {"a high priority", 0x20, {.PriorityClass = HIGH_PRIORITY_CLASS}, RAISE},
        {"the highest", 0x20, {.PriorityClass = REALTIME_PRIORITY_CLASS}, RAISE},
        {"an idle one", 0x20, {.PriorityClass = IDLE_PRIORITY_CLASS}, ANY},
        {"scheduling class 5", 0x80, {.SchedulingClass = 5}, ANY},
        {"scheduling class 6", 0x80, {.SchedulingClass = 6}, RAISE},
        {"scheduling class 9", 0x80, {.SchedulingClass = 9}, RAISE},
        {"scheduling class 10", 0x80, {.SchedulingClass = 10}, NEVER},
    };
    const BOOL raises = has_enabled(SE_INC_BASE_PRIORITY_NAME);
    for (unsigned i = 0; i < sizeof rules / sizeof *rules; i++) {
        b = rules[i].limits;
        b.LimitFlags = rules[i].flags;
        const BOOL set = SetInformationJobObject(j, JobObjectBasicLimitInformation, &b, sizeof b);
        if (rules[i].who == ANY || (rules[i].who == RAISE && raises)) works(rules[i].what, set);
        else fails(rules[i].what, set,
                   rules[i].who == RAISE ? ERROR_PRIVILEGE_NOT_HELD : ERROR_INVALID_PARAMETER);
    }
    /* A priority class there is not is the normal one. */
    ZeroMemory(&b, sizeof b);
    b.LimitFlags = JOB_OBJECT_LIMIT_PRIORITY_CLASS;
    b.PriorityClass = 0x30;
    works("another", SetInformationJobObject(j, JobObjectBasicLimitInformation, &b, sizeof b));
    works("what was kept", QueryInformationJobObject(j, JobObjectBasicLimitInformation, &b, sizeof b, NULL));
    is("the flag", b.LimitFlags, JOB_OBJECT_LIMIT_PRIORITY_CLASS);
    is("the normal class", b.PriorityClass, NORMAL_PRIORITY_CLASS);

    /* Interface limits. */
    DWORD ui = 9;
    works("interface limits", QueryInformationJobObject(j, JobObjectBasicUIRestrictions, &ui, 4, &n));
    is("none", ui, 0);
    works("set all", set_ui(j, 0x3ff));
    works("interface limits", QueryInformationJobObject(j, JobObjectBasicUIRestrictions, &ui, 4, &n));
    is("all", ui, 0x3ff);
    fails("one that is none", set_ui(j, 0x400), ERROR_INVALID_PARAMETER);

    /* What happens at the end of the job's time. */
    DWORD end_of_time = 1;
    works("a message", SetInformationJobObject(j, JobObjectEndOfJobTimeInformation, &end_of_time, 4));
    end_of_time = 2;
    fails("neither", SetInformationJobObject(j, JobObjectEndOfJobTimeInformation, &end_of_time, 4),
          ERROR_INVALID_PARAMETER);
}

/* The ids of the processes in a job, as they came. */
static void list_checks(void) {
    struct { DWORD assigned, listed; ULONG_PTR id[4]; } l;
    const DWORD one = 8 + sizeof(ULONG_PTR);
    HANDLE j = job();
    DWORD n = 0xdead;
    fails("no room for one id", QueryInformationJobObject(j, JobObjectBasicProcessIdList, &l, one - 1, &n),
          ERROR_BAD_LENGTH);
    is("no length", n, 0xdead);
    works("an empty job", QueryInformationJobObject(j, JobObjectBasicProcessIdList, &l, one, &n));
    is("its length", n, 8);
    is("none", l.assigned + l.listed, 0);
    struct proc p = idle(), q = idle(), r = idle();
    works("r", assign(j, r));
    works("p", assign(j, p));
    works("q", assign(j, q));
    works("three", QueryInformationJobObject(j, JobObjectBasicProcessIdList, &l, sizeof l, &n));
    is("their length", n, 8 + 3 * sizeof(ULONG_PTR));
    is("in the job", l.assigned, 3);
    is("listed", l.listed, 3);
    is("the first", l.id[0], r.id);
    is("the second", l.id[1], p.id);
    is("the third", l.id[2], q.id);
    ZeroMemory(&l, sizeof l);
    fails("room for one", QueryInformationJobObject(j, JobObjectBasicProcessIdList, &l, one, &n),
          ERROR_MORE_DATA);
#ifdef _WIN64 /* (A 32-bit program gets the error alone.) */
    is("the length of all", n, 8 + 3 * sizeof(ULONG_PTR));
    is("in the job", l.assigned, 3);
    is("listed", l.listed, 1);
    is("the first", l.id[0], r.id);
#endif
    /* A port given to a job hears of the processes it has. */
    first = p.id;
    second = q.id;
    watched(j, 'j');
    said("a port for a job with processes", "6j? 6jp 6jq");
    works("TerminateJobObject", TerminateJobObject(j, 0));
    said("ended", "4j-");
    ended(p), ended(q), ended(r);
}

static void message_checks(void) {
    HANDLE j = watched(job(), 'j');
    struct proc p = idle();
    first = p.id;
    works("assign", assign(j, p));
    works("again", assign(j, p));
    said("a process joins once", "6jp");
    /* A second port is refused; none ends the first one's part. */
    fails("a second port", associate(j, port, 'k'), ERROR_INVALID_PARAMETER);
    works("no port", associate(j, NULL, 0));
    works("another", associate(j, port, 'k'));
    said("hears of it too", "6kp");
    end(p, 5);
    said("a process ends", "7kp 4k-");
    counts("one was there", j, 1, 0);
    fails("a handle that is none", associate(job(), (HANDLE)0x5554, 'j'), ERROR_INVALID_HANDLE);
    fails("a job for a port", associate(job(), j, 'j'), ERROR_INVALID_HANDLE);

    /* Which exit codes are abnormal: some errors, not all, and not
     * 0xc0000409 (a fast fail) or C++'s 0xe06d7363. */
    static const struct { DWORD code; const char *said; } codes[] = {
        {0, "6jp 7jp 4j-"},          {1, "6jp 7jp 4j-"},          {0xc0000005, "6jp 8jp 4j-"},
        {0x80000003, "6jp 8jp 4j-"}, {0xc00000fd, "6jp 8jp 4j-"}, {0xc000013a, "6jp 8jp 4j-"},
        {0xc0000409, "6jp 7jp 4j-"}, {0xe06d7363, "6jp 7jp 4j-"}, {0xc0000022, "6jp 7jp 4j-"},
    };
    j = watched(job(), 'j');
    for (unsigned i = 0; i < sizeof codes / sizeof *codes; i++) {
        p = idle();
        first = p.id;
        works("assign", assign(j, p));
        end(p, codes[i].code);
        said("its end", codes[i].said);
    }

    /* A process a member starts joins too. */
    p = start(L"start 0", CREATE_SUSPENDED);
    first = p.id;
    works("assign", assign(j, p));
    said("the member", "6jp");
    ResumeThread(p.thread);
    is("it starts one, which ends first", ended(p), 0);
    said("both", "6j? 7j? 7jp 4j-");
    counts("all of them", j, 11, 0);

    /* With its last handle a job loses its port; its process goes on. */
    p = idle();
    first = p.id;
    works("assign", assign(j, p));
    said("one more", "6jp");
    CloseHandle(j);
    is("it goes on", running(p), 1);
    end(p, 0);
    said("nobody hears of it", "");
}

/* A job signals when it is ended, and stays so; not when it is empty. */
static void end_checks(void) {
    HANDLE j = watched(job(), 'j');
    is("a new job", WaitForSingleObject(j, 0), WAIT_TIMEOUT);
    struct proc p = start(L"exit 3", CREATE_SUSPENDED);
    first = p.id;
    works("assign", assign(j, p));
    ResumeThread(p.thread);
    is("its code", ended(p), 3);
    said("came and went", "6jp 7jp 4j-");
    is("an empty one", WaitForSingleObject(j, 0), WAIT_TIMEOUT);
    p = idle();
    struct proc q = start(L"wait %lu", 0);
    first = p.id;
    second = q.id;
    works("assign", assign(j, p));
    works("assign", assign(j, q));
    works("TerminateJobObject", TerminateJobObject(j, 77));
    is("p's code", ended(p), 77);
    is("q's code", ended(q), 77);
    /* No word of each one's end. */
    said("ended", "6jp 6jq 4j-");
    is("an ended one", WaitForSingleObject(j, 0), WAIT_OBJECT_0);
    p = idle();
    first = p.id;
    works("it still takes processes", assign(j, p));
    is("and stays signaled", WaitForSingleObject(j, 0), WAIT_OBJECT_0);
    works("TerminateJobObject", TerminateJobObject(j, 78));
    is("p's code", ended(p), 78);
    said("ended again", "6jp 4j-");
    works("with nobody in it", TerminateJobObject(j, 79));
    said("nothing", "");
    fails("an ended process", assign(job(), p), ERROR_ACCESS_DENIED);

    j = limited(JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, 0);
    HANDLE other;
    works("a second handle", DuplicateHandle(GetCurrentProcess(), j, GetCurrentProcess(), &other, 0, FALSE,
                                              DUPLICATE_SAME_ACCESS));
    p = idle();
    q = start(L"wait %lu", 0);
    works("assign", assign(j, p));
    works("assign", assign(j, q));
    CloseHandle(j);
    is("one handle left", running(p) && running(q), 1);
    CloseHandle(other);
    is("p ends with 0", ended(p), 0);
    is("q ends with 0", ended(q), 0);
}

static void nesting_checks(void) {
    HANDLE a = watched(job(), 'a'), b = watched(job(), 'b'), c = watched(job(), 'c');
    struct proc p = idle(), q = idle(), r = idle();
    first = p.id;
    second = q.id;
    works("p to a", assign(a, p));
    works("p to b: b is now in a", assign(b, p));
    works("p to a again", assign(a, p));
    said("p joins both", "6ap 6bp");
    is("in a", in_job(p, a), 1);
    is("in b", in_job(p, b), 1);
    works("q to b", assign(b, q));
    said("q joins b, then a", "6bq 6aq");
    is("q in a", in_job(q, a), 1);
    counts("a", a, 2, 2);
    counts("b", b, 2, 2);
    /* r's job has no place with the others. */
    works("r to c", assign(c, r));
    fails("r to b", assign(b, r), ERROR_ACCESS_DENIED);
    fails("r to a", assign(a, r), ERROR_ACCESS_DENIED);
    fails("p to c, which has r", assign(c, p), ERROR_ACCESS_DENIED);
    is("p not in c", in_job(p, c), 0);
    said("r alone", "6c?");
    end(p, 0);
    said("p ends: the inner job hears first", "7bp 7ap");
    works("the outer job ends", TerminateJobObject(a, 3));
    is("q's code", ended(q), 3);
    said("both are empty", "4b- 4a-");
    is("the outer one was ended", WaitForSingleObject(a, 0), WAIT_OBJECT_0);
    is("the inner one was not", WaitForSingleObject(b, 0), WAIT_TIMEOUT);

    /* A job's place is settled with its first process, for good. */
    p = idle();
    first = p.id;
    works("p to b", assign(b, p));
    is("b is in a still", in_job(p, a), 1);
    said("p joins both", "6bp 6ap");
    fails("r (in c) to b", assign(b, r), ERROR_ACCESS_DENIED);
    end(p, 0);
    said("p ends", "7bp 7ap 4b- 4a-");
    end(r, 0);
    said("r ends", "7c? 4c-");
    q = idle();
    works("q to a", assign(a, q));
    fails("q to c, which was outside when it had r", assign(c, q), ERROR_ACCESS_DENIED);
    /* Two inner jobs of one: the one's process cannot join the other. */
    HANDLE d = job(), e = job();
    p = idle();
    works("p to a", assign(a, p));
    works("p to d", assign(d, p));
    works("q to e", assign(e, q));
    fails("p to e", assign(e, p), ERROR_ACCESS_DENIED);
    fails("q to d", assign(d, q), ERROR_ACCESS_DENIED);
    works("the inner job ends", TerminateJobObject(d, 4));
    is("p's code", ended(p), 4);
    is("q goes on", running(q), 1);
    end(q, 0);
    HANDLE f = limited(JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, 0);
    p = idle();
    first = p.id;
    said("p went without a word, q as ever", "6a? 6a? 7a? 4a-");
    works("p to a", assign(a, p));
    works("p to f", assign(f, p));
    CloseHandle(f);
    is("the inner job's last handle", ended(p), 0);
    said("the outer job hears it is empty", "6ap 4a-");

    /* Interface limits: one job of a chain has them. One that was ever
     * given some counts for good, also when they were taken back or it is
     * gone. */
    a = job(), b = job();
    p = idle();
    works("p to a", assign(a, p));
    works("p to b", assign(b, p));
    works("the inner one", set_ui(b, 1));
    fails("then not the outer one", set_ui(a, 1), ERROR_NOT_SUPPORTED);
    works("none for the inner one", set_ui(b, 0));
    fails("nor now", set_ui(a, 1), ERROR_NOT_SUPPORTED);
    CloseHandle(b);
    end(p, 0);
    fails("nor when it is gone", set_ui(a, 1), ERROR_NOT_SUPPORTED);
    a = job(), b = job();
    p = idle();
    works("p to a", assign(a, p));
    works("p to b", assign(b, p));
    works("none for the inner one counts for nothing", set_ui(b, 0));
    works("the outer one", set_ui(a, 1));
    works("others", set_ui(a, 2));
    fails("then not the inner one", set_ui(b, 1), ERROR_NOT_SUPPORTED);
    works("none for the outer one", set_ui(a, 0));
    fails("nor now", set_ui(b, 0), ERROR_NOT_SUPPORTED);
    end(p, 0);
    a = job(), b = job();
    works("limits before", set_ui(b, UILIMIT_ALL));
    p = idle();
    works("p to a", assign(a, p));
    works("p to b, which has them", assign(b, p));
    end(p, 0);
    a = job(), b = job();
    works("limits before", set_ui(a, 1));
    works("limits before", set_ui(b, 1));
    p = idle();
    works("p to a", assign(a, p));
    fails("p to b, both have them", assign(b, p), ERROR_NOT_SUPPORTED);
    is("p in b", in_job(p, b), 0);
    end(p, 0);
}

static void limit_of_processes(void) {
    HANDLE j = watched(limited(JOB_OBJECT_LIMIT_ACTIVE_PROCESS, 1), 'j');
    struct proc p = idle(), q = idle();
    first = p.id;
    second = q.id;
    works("one", assign(j, p));
    fails("two", assign(j, q), ERROR_NOT_ENOUGH_QUOTA);
    said("the limit", "6jp 3j-");
    /* The documentation has it that the process is ended. */
    is("q goes on", running(q), 1);
    is("outside", in_job(q, j), 0);
    counts("one was there", j, 1, 1);
    end(p, 0);
    said("p ends", "7jp 4j-");
    /* One that starts another. */
    p = start(L"start 0", CREATE_SUSPENDED);
    first = p.id;
    works("one", assign(j, p));
    ResumeThread(p.thread);
    is("it cannot start one", ended(p), ERROR_NOT_ENOUGH_QUOTA);
    said("the limit", "6jp 3j- 7jp 4j-");
    /* A limit set below what is there ends nobody. */
    p = idle();
    first = p.id;
    works("one", assign(j, p));
    limits l;
    ZeroMemory(&l, sizeof l);
    l.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    works("a limit of none", SetInformationJobObject(j, JobObjectExtendedLimitInformation, &l, sizeof l));
    said("nothing to say", "6jp");
    is("p goes on", running(p), 1);
    end(p, 0);
    said("p ends", "7jp 4j-");
    fails("another", assign(j, q), ERROR_NOT_ENOUGH_QUOTA);
    said("the limit", "3j-");
    /* The outer job's limit holds for the inner one. */
    HANDLE a = watched(limited(JOB_OBJECT_LIMIT_ACTIVE_PROCESS, 1), 'a'), b = watched(job(), 'b');
    p = idle();
    first = p.id;
    works("p to a", assign(a, p));
    works("p to b", assign(b, p));
    fails("q to b, for a is full", assign(b, q), ERROR_NOT_ENOUGH_QUOTA);
    said("a says so", "6ap 6bp 3a-");
    counts("a", a, 1, 1);
    counts("b", b, 1, 1);
    end(p, 0);
    end(q, 0);
    said("p ends", "7bp 7ap 4b- 4a-");
}

static void limit_of_memory(void) {
    HANDLE j = watched(limited(JOB_OBJECT_LIMIT_PROCESS_MEMORY, 64), 'j');
    struct proc p = start(L"take 100", CREATE_SUSPENDED);
    first = p.id;
    works("assign", assign(j, p));
    ResumeThread(p.thread);
    is("a process's memory", ended(p), ERROR_COMMITMENT_LIMIT);
    said("the limit", "6jp 9jp 7jp 4j-");
    HANDLE a = watched(limited(JOB_OBJECT_LIMIT_JOB_MEMORY, 64), 'a'), b = watched(job(), 'b');
    p = start(L"take 100", CREATE_SUSPENDED);
    first = p.id;
    works("p to a", assign(a, p));
    works("p to b", assign(b, p));
    ResumeThread(p.thread);
    is("the outer job's memory", ended(p), ERROR_COMMITMENT_LIMIT);
    said("the limit", "6ap 6bp 10ap 7bp 7ap 4b- 4a-");
    p = start(L"take 20", CREATE_SUSPENDED);
    first = p.id;
    works("p to b", assign(b, p));
    ResumeThread(p.thread);
    is("within it", ended(p), 0);
    said("no word", "6bp 6ap 7bp 7ap 4b- 4a-");
    /* The most a process and the whole job had. (A commit the job's limit
     * refused counts too on Windows, so this is another job.) */
    a = limited(JOB_OBJECT_LIMIT_JOB_MEMORY, 64);
    p = start(L"take 20", CREATE_SUSPENDED);
    works("p to a", assign(a, p));
    ResumeThread(p.thread);
    is("within the limit", ended(p), 0);
    limits l;
    works("peaks", QueryInformationJobObject(a, JobObjectExtendedLimitInformation, &l, sizeof l, NULL));
    is("the job's", l.PeakJobMemoryUsed >= 20 << 20 && l.PeakJobMemoryUsed <= 64 << 20, 1);
    is("a process's", l.PeakProcessMemoryUsed >= 20 << 20 && l.PeakProcessMemoryUsed <= 64 << 20, 1);
}

/* CREATE_BREAKAWAY_FROM_JOB, and jobs whose processes' children leave
 * without it. A child leaves the inner jobs that allow it, up to one that
 * does not. */
static void breakaway_checks(void) {
    static const struct {
        DWORD outer, inner, flags, code, in_outer, in_inner;
    } cases[] = {
        {0, 0, CREATE_BREAKAWAY_FROM_JOB, ERROR_ACCESS_DENIED, 1, 1},
        {JOB_OBJECT_LIMIT_BREAKAWAY_OK, 0, CREATE_BREAKAWAY_FROM_JOB, ERROR_ACCESS_DENIED, 1, 1},
        {0, JOB_OBJECT_LIMIT_BREAKAWAY_OK, CREATE_BREAKAWAY_FROM_JOB, 0, 2, 1},
        {0, JOB_OBJECT_LIMIT_BREAKAWAY_OK, 0, 0, 2, 2},
        {JOB_OBJECT_LIMIT_BREAKAWAY_OK, JOB_OBJECT_LIMIT_BREAKAWAY_OK, CREATE_BREAKAWAY_FROM_JOB, 0, 1, 1},
        {0, JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK, 0, 0, 2, 1},
        {0, JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK, CREATE_BREAKAWAY_FROM_JOB, 0, 2, 1},
        {JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK, 0, 0, 0, 2, 2},
        {JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK, JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK, 0, 0, 1, 1},
    };
    for (unsigned i = 0; i < sizeof cases / sizeof *cases; i++) {
        HANDLE a = limited(cases[i].outer, 0), b = limited(cases[i].inner, 0);
        struct proc p = start(cases[i].flags ? L"start 1000000" : L"start 0", CREATE_SUSPENDED);
        works("p to a", assign(a, p));
        works("p to b", assign(b, p));
        ResumeThread(p.thread);
        is("what it could start", ended(p), cases[i].code);
        is("in the outer job", accounts(a).TotalProcesses, cases[i].in_outer);
        is("in the inner job", accounts(b).TotalProcesses, cases[i].in_inner);
        CloseHandle(a);
        CloseHandle(b);
    }
}

/* PROC_THREAD_ATTRIBUTE_JOB_LIST: each inside the one before it. */
static void job_list_checks(void) {
    HANDLE list[2] = {watched(job(), 'a'), watched(job(), 'b')};
    struct proc p = {0};
    is("two jobs", try_start(&p, L"exit 3", 0, list, 2), 0);
    first = p.id;
    is("its code", ended(p), 3);
    said("it was in both", "6ap 6bp 7bp 7ap 4b- 4a-");
    p = idle();
    works("the first is the outer one", assign(list[1], p));
    is("in it too", in_job(p, list[0]), 1);
    end(p, 0);
    first = p.id;
    said("both", "6bp 6ap 7bp 7ap 4b- 4a-");
    list[0] = watched(limited(JOB_OBJECT_LIMIT_ACTIVE_PROCESS, 0), 'l');
    is("a full one", try_start(&p, L"exit 3", 0, list, 1), ERROR_NOT_ENOUGH_QUOTA);
    said("which says so", "3l-");
    HANDLE j = job();
    works("a handle without the right",
          DuplicateHandle(GetCurrentProcess(), j, GetCurrentProcess(), &list[0], JOB_OBJECT_QUERY, FALSE, 0));
    is("refused", try_start(&p, L"exit 3", 0, list, 1), ERROR_ACCESS_DENIED);
    list[0] = CreateEventW(NULL, FALSE, FALSE, NULL);
    is("no job", try_start(&p, L"exit 3", 0, list, 1), ERROR_INVALID_HANDLE);
    list[0] = (HANDLE)0x5554;
    is("no handle", try_start(&p, L"exit 3", 0, list, 1), ERROR_INVALID_HANDLE);
}

static void right_checks(void) {
    HANDLE j = job(), h;
    struct proc p = idle();
    DWORD ui;
    works("a job handle that may only ask", DuplicateHandle(GetCurrentProcess(), j, GetCurrentProcess(), &h,
                                                            JOB_OBJECT_QUERY, FALSE, 0));
    fails("end it", TerminateJobObject(h, 1), ERROR_ACCESS_DENIED);
    fails("set", set_ui(h, 0), ERROR_ACCESS_DENIED);
    fails("assign", assign(h, p), ERROR_ACCESS_DENIED);
    works("ask", QueryInformationJobObject(h, JobObjectBasicUIRestrictions, &ui, 4, NULL));
    works("one that may only end it", DuplicateHandle(GetCurrentProcess(), j, GetCurrentProcess(), &h,
                                                      JOB_OBJECT_TERMINATE, FALSE, 0));
    fails("ask", QueryInformationJobObject(h, JobObjectBasicUIRestrictions, &ui, 4, NULL), ERROR_ACCESS_DENIED);
    works("end it", TerminateJobObject(h, 1));
    struct proc weak = p;
    works("a process handle", DuplicateHandle(GetCurrentProcess(), p.process, GetCurrentProcess(), &weak.process,
                                              PROCESS_TERMINATE, FALSE, 0));
    fails("without PROCESS_SET_QUOTA", assign(j, weak), ERROR_ACCESS_DENIED);
    works("a process handle", DuplicateHandle(GetCurrentProcess(), p.process, GetCurrentProcess(), &weak.process,
                                              PROCESS_TERMINATE | PROCESS_SET_QUOTA, FALSE, 0));
    works("with it", assign(j, weak));
    end(p, 0);

    /* Names: gone with the last handle, whatever is in the job. */
    j = CreateJobObjectW(NULL, L"gala_job_test");
    works("a name", j != NULL);
    SetLastError(0);
    h = CreateJobObjectW(NULL, L"gala_job_test");
    is("made again", GetLastError(), ERROR_ALREADY_EXISTS);
    CloseHandle(h);
    p = idle();
    h = OpenJobObjectW(JOB_OBJECT_ASSIGN_PROCESS, FALSE, L"gala_job_test");
    works("opened", h != NULL);
    works("the same one", assign(h, p));
    is("in it", in_job(p, j), 1);
    CloseHandle(h);
    CloseHandle(j);
    h = OpenJobObjectW(JOB_OBJECT_ASSIGN_PROCESS, FALSE, L"gala_job_test");
    fails("no more", h != NULL, ERROR_FILE_NOT_FOUND);
    end(p, 0);

    /* A job is labelled with its maker's level, also where other objects
     * have no label. */
    HANDLE token;
    BYTE d[256], level[128];
    DWORD n;
    j = job();
    works("OpenProcessToken", OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token));
    works("the maker's level", GetTokenInformation(token, TokenIntegrityLevel, level, sizeof level, &n));
    works("the job's label", GetKernelObjectSecurity(j, LABEL_SECURITY_INFORMATION, d, sizeof d, &n));
    BOOL present = FALSE, defaulted;
    PACL sacl = NULL;
    SYSTEM_MANDATORY_LABEL_ACE *ace = NULL;
    works("GetSecurityDescriptorSacl", GetSecurityDescriptorSacl(d, &present, &sacl, &defaulted));
    is("there", present && sacl, 1);
    works("GetAce", GetAce(sacl, 0, (void **)&ace));
    is("a label", ace->Header.AceType, SYSTEM_MANDATORY_LABEL_ACE_TYPE);
    is("no write up", ace->Mask, SYSTEM_MANDATORY_LABEL_NO_WRITE_UP);
    is("the maker's level", EqualSid(&ace->SidStart, ((TOKEN_MANDATORY_LABEL *)level)->Label.Sid), 1);

    /* A process asks for its own job without a handle. */
    j = limited(JOB_OBJECT_LIMIT_ACTIVE_PROCESS, 5);
    p = start(L"own", CREATE_SUSPENDED);
    works("assign", assign(j, p));
    ResumeThread(p.thread);
    is("its own job", ended(p), 0);
}

/* What a member did, summed up. */
static void account_checks(void) {
    HANDLE j = job();
    struct proc p = start(L"work", CREATE_SUSPENDED);
    works("assign", assign(j, p));
    ResumeThread(p.thread);
    is("it worked", ended(p), 0);
    JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION a;
    works("accounting", QueryInformationJobObject(j, JobObjectBasicAndIoAccountingInformation, &a, sizeof a, NULL));
    is("one process", a.BasicInfo.TotalProcesses, 1);
    is("its time", a.BasicInfo.TotalUserTime.QuadPart >= 500000, 1);
    is("this period's", a.BasicInfo.ThisPeriodTotalUserTime.QuadPart == a.BasicInfo.TotalUserTime.QuadPart, 1);
}

/* ---- Interface limits, seen from a limited child ---- */

static LRESULT CALLBACK window_proc(HWND w, UINT m, WPARAM a, LPARAM b) {
    return m == WM_USER ? 4711 : DefWindowProcW(w, m, a, b);
}

static HWND window(const WCHAR *name) {
    WNDCLASSW c;
    ZeroMemory(&c, sizeof c);
    c.lpfnWndProc = window_proc;
    c.lpszClassName = L"gala_job_test";
    c.hInstance = GetModuleHandleW(NULL);
    RegisterClassW(&c);
    return CreateWindowExW(0, L"gala_job_test", name, WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL,
                           c.hInstance, NULL);
}

/* With the limits `mask`, `outside` being a window of the parent's. */
static int limited_child(DWORD mask, HWND outside) {
    DWORD_PTR answer = 0;
    DWORD pid = 0;
    RECT r;
    BOOL free_of = !(mask & JOB_OBJECT_UILIMIT_HANDLES);
    DWORD gone = free_of ? 0 : ERROR_INVALID_WINDOW_HANDLE;
#define SAME(what, call)                                                                                               \
    do {                                                                                                               \
        SetLastError(0);                                                                                               \
        BOOL ok = (call) != 0;                                                                                         \
        DWORD e = ok ? 0 : GetLastError();                                                                             \
        is(what, ok, free_of);                                                                                         \
        is(what, e, gone);                                                                                             \
    } while (0)
    is("IsWindow", IsWindow(outside), free_of);
    SAME("GetWindowThreadProcessId", GetWindowThreadProcessId(outside, &pid));
    SAME("SendMessageTimeout", SendMessageTimeoutW(outside, WM_USER, 0, 0, SMTO_ABORTIFHUNG, 5000, &answer));
    is("its answer", answer, free_of ? 4711 : 0);
    SAME("PostMessage", PostMessageW(outside, WM_NULL, 0, 0));
    SAME("GetWindowRect", GetWindowRect(outside, &r));
    SAME("SetWindowPos", SetWindowPos(outside, 0, 1, 1, 50, 50, SWP_NOACTIVATE | SWP_NOZORDER));
    /* It is still found, and one's own windows are as ever. */
    is("FindWindow", FindWindowW(L"gala_job_test", L"outside") == outside, 1);
    HWND mine = window(L"mine");
    is("a window of its own", IsWindow(mine), 1);
    is("GetWindowRect", GetWindowRect(mine, &r), 1);

    HGLOBAL text = GlobalAlloc(GMEM_MOVEABLE, 8);
    lstrcpyW(GlobalLock(text), L"abc");
    GlobalUnlock(text);
    /* Refused before anything else is looked at: the clipboard is not open. */
    SetLastError(0);
    fails("GetClipboardData", GetClipboardData(CF_UNICODETEXT) != NULL,
          mask & JOB_OBJECT_UILIMIT_READCLIPBOARD ? ERROR_ACCESS_DENIED : ERROR_CLIPBOARD_NOT_OPEN);
    SetLastError(0);
    fails("SetClipboardData", SetClipboardData(CF_UNICODETEXT, text) != NULL,
          mask & JOB_OBJECT_UILIMIT_WRITECLIPBOARD ? ERROR_ACCESS_DENIED : ERROR_CLIPBOARD_NOT_OPEN);

    BOOL desktops = !(mask & JOB_OBJECT_UILIMIT_DESKTOP);
    SetLastError(0);
    HDESK d = CreateDesktopW(L"another", NULL, NULL, 0, GENERIC_ALL, NULL);
    DWORD e = GetLastError();
    is("CreateDesktop", d != NULL, desktops);
    if (!desktops) is("its error", e, ERROR_ACCESS_DENIED);
    if (d) CloseDesktop(d);
    is("OpenDesktop", OpenDesktopW(L"jobs", 0, FALSE, GENERIC_READ) != NULL, 1);
    return 0;
}

static void interface_checks(void) {
    /* A window station of this logon's own, away from the user's desktop. */
    HWINSTA station = CreateWindowStationW(NULL, 0, WINSTA_ALL_ACCESS, NULL);
    works("CreateWindowStation", station != NULL);
    works("SetProcessWindowStation", SetProcessWindowStation(station));
    HDESK desktop = CreateDesktopW(L"jobs", NULL, NULL, 0, GENERIC_ALL, NULL);
    works("CreateDesktop", desktop != NULL);
    works("SetThreadDesktop", SetThreadDesktop(desktop));
    WCHAR name[100], place[120], line[600];
    DWORD n;
    works("its name", GetUserObjectInformationW(station, UOI_NAME, name, sizeof name, &n));
    _snwprintf(place, 120, L"%ls\\jobs", name);
    HWND outside = window(L"outside");
    works("a window", outside != NULL);
    static const DWORD masks[] = {
        0,
        JOB_OBJECT_UILIMIT_HANDLES,
        JOB_OBJECT_UILIMIT_READCLIPBOARD,
        JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
        JOB_OBJECT_UILIMIT_DESKTOP,
        UILIMIT_ALL,
    };
    for (unsigned i = 0; i < sizeof masks / sizeof *masks; i++) {
        HANDLE outer = job(), inner = job();
        works("the limits", set_ui(outer, masks[i]));
        _snwprintf(line, 600, L"\"%ls\" limited %lx %llx", self, masks[i], (unsigned long long)(ULONG_PTR)outside);
        STARTUPINFOW si;
        ZeroMemory(&si, sizeof si);
        si.cb = sizeof si;
        si.lpDesktop = place;
        PROCESS_INFORMATION pi;
        works("CreateProcess",
              CreateProcessW(self, line, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi));
        started[count++] = pi.hProcess;
        struct proc p = {pi.hProcess, pi.hThread, pi.dwProcessId};
        works("assign", assign(outer, p));
        works("into a job within, which has none", assign(inner, p));
        ResumeThread(p.thread);
        while (MsgWaitForMultipleObjects(1, &p.process, FALSE, 60000, QS_ALLINPUT) == WAIT_OBJECT_0 + 1) {
            MSG m;
            while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
        }
        is("what the limited child saw", ended(p), 0);
    }
}

static int child(int argc, char **argv) {
    const char *what = argv[1];
    unsigned long value = argc > 2 ? strtoul(argv[2], NULL, 10) : 0;
    if (!strcmp(what, "wait")) {
        HANDLE parent = OpenProcess(SYNCHRONIZE, FALSE, value);
        WaitForSingleObject(parent, 120000);
        return 0;
    }
    if (!strcmp(what, "exit")) return (int)value;
    /* Starts another, which ends at once, and waits for it: the error. */
    if (!strcmp(what, "start")) {
        struct proc p = {0};
        DWORD e = try_start(&p, L"exit 0", value ? CREATE_BREAKAWAY_FROM_JOB : 0, NULL, 0);
        if (!e) ended(p);
        return e;
    }
    /* Commits that many MiB: the error. */
    if (!strcmp(what, "take")) {
        SetLastError(0);
        return VirtualAlloc(NULL, value << 20, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) ? 0 : GetLastError();
    }
    if (!strcmp(what, "work")) {
        FILETIME made, gone, kernel, user;
        do {
            for (volatile int i = 0; i < 1000000; i++) {}
            GetProcessTimes(GetCurrentProcess(), &made, &gone, &kernel, &user);
        } while (user.dwLowDateTime < 1000000);
        return 0;
    }
    if (!strcmp(what, "own")) {
        limits l;
        struct { DWORD assigned, listed; ULONG_PTR id[4]; } ids;
        DWORD n = 0;
        works("its limits", QueryInformationJobObject(NULL, JobObjectExtendedLimitInformation, &l, sizeof l, &n));
        is("a limit of processes", l.BasicLimitInformation.ActiveProcessLimit, 5);
        works("its processes", QueryInformationJobObject(NULL, JobObjectBasicProcessIdList, &ids, sizeof ids, &n));
        is("itself", ids.listed == 1 && ids.id[0] == GetCurrentProcessId(), 1);
        fails("but sets nothing", set_ui(NULL, 1), ERROR_INVALID_HANDLE);
        return 0;
    }
    if (!strcmp(what, "limited"))
        return limited_child(strtoul(argv[2], NULL, 16), (HWND)(ULONG_PTR)strtoull(argv[3], NULL, 16));
    return 0xbad;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    GetModuleFileNameW(NULL, self, MAX_PATH);
    if (argc > 1) return child(argc, argv);
    port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    limit_checks();
    list_checks();
    message_checks();
    end_checks();
    nesting_checks();
    limit_of_processes();
    limit_of_memory();
    breakaway_checks();
    job_list_checks();
    right_checks();
    account_checks();
    interface_checks();
    end_children();
    printf(NAME ": ok (%d checks)\n", checks);
    return 0;
}
