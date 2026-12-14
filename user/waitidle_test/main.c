/* WaitForInputIdle as Windows answers it, measured on Windows 11 24H2,
 * build 26100. Two things it does are in no documentation:
 * learn.microsoft.com ("WaitForInputIdle") says a process with no message
 * queue "returns immediately", and what it does is fail with
 * ERROR_NOT_GUI_PROCESS; and what it calls a GUI process is decided by the
 * subsystem byte in the image's PE header, not by whether the process has
 * a message queue at all. This test is built from one source twice to show
 * that: `waitidle_test.exe` is CUI and `waitidle_child.exe` is GUI, the
 * same code, and they are answered differently for it.
 *
 * Each binary is its own subject, spawned again with one argument:
 *   gui       a top-level window, then GetMessage, so its queue runs dry
 *   slowgui   the same, but only once the parent lets it go (a named
 *             event), so a call has to wait for it
 *   busy      a top-level window, then a loop that never pumps
 *   idlebusy  a top-level window, a message loop that runs dry, and
 *             then, 300 ms in, a loop that never pumps again, which it
 *             tells the parent through a named event as it starts
 *   nowindow  no window and no message queue at all, just a wait
 *   cuigui    `gui`, run from the CUI binary
 * Each window is titled after its mode, and the parent waits for the
 * window to appear, owned by that child (FindWindow,
 * GetWindowThreadProcessId), before asking about that process, so what
 * the answers are about is a fact and not a guess about timing. None of
 * those waits has a limit of the clock: a child can stay unstarted for
 * any time on a starved machine (ARCHITECTURE "What a guest's clock
 * follows"), so each waits for the window, the event or the child's end,
 * printing what it has seen every 10 s, and a run that never gets there
 * ends at xtask's run-time limit.
 *
 * What the parent measures:
 *
 * 1. A GUI-subsystem child that reaches its message loop is
 *    WAIT_OBJECT_0 (0), and every later call on it is 0 at once. The
 *    first call waits as long as the child takes to get there (1157 ms
 *    for charmap.exe on Windows).
 * 2. The wait is a real wait, not a poll of a flag: `slowgui` asked with
 *    a 0 ms timeout is WAIT_TIMEOUT (0x102) and asked again with an
 *    INFINITE one is 0, having waited for the child (on Windows, a child
 *    that slept half a second first: 526 ms). The child makes its window
 *    only once a second thread of the parent lets it go, which it does
 *    only once it sees the calling thread Waiting
 *    (SystemProcessInformation): an answer of 0 is the end of a wait
 *    that began before the child could be idle.
 * 3. A GUI-subsystem child with a queue that never pumps (`busy`) is
 *    WAIT_TIMEOUT, and so is one that never makes a queue at all
 *    (`nowindow`) -- both wait the timeout out rather than failing. The
 *    wait overshoots what was asked (1521 ms for 1000, 2504 ms for 2000),
 *    so the test asks only that it waited at least as long as it was told.
 * 4. A CUI-subsystem process is WAIT_FAILED (0xffffffff) with
 *    ERROR_NOT_GUI_PROCESS (1471) at once, *even with its window up and
 *    its queue being pumped* -- which is what shows the subsystem is what
 *    decides. There is no settling time to wait out either: three fresh
 *    console children asked the instant they were spawned all answered
 *    1471 in 0 ms.
 * 5. NULL and a handle that is no handle are WAIT_FAILED with
 *    ERROR_INVALID_HANDLE (6).
 * 6. The pseudo handle for the current process (-1) is WAIT_FAILED and
 *    the pseudo handle for the current thread (-2) is WAIT_FAILED with
 *    ERROR_INVALID_PARAMETER (87), the one place this function tells the
 *    two pseudo handles apart. Which error the current process leaves is
 *    the caller's business and not the argument's -- 1471 asked from this
 *    program, nothing at all asked from a PowerShell host -- so the test
 *    asserts the failure and prints the error.
 * 7. The right the handle needs is a query right, not SYNCHRONIZE:
 *    PROCESS_QUERY_INFORMATION alone and PROCESS_QUERY_LIMITED_INFORMATION
 *    alone both answer 0, while SYNCHRONIZE alone and PROCESS_VM_READ
 *    alone are WAIT_FAILED with ERROR_INVALID_HANDLE -- a missing right
 *    reads as a bad handle, not as ERROR_ACCESS_DENIED.
 * 8. A child that has ended is WAIT_FAILED.
 * 9. The answer is a latch and not a reading: `idlebusy` reaches its
 *    message loop, goes idle there, and then spins for good without
 *    pumping, and it is still 0 -- asked with a 0 ms timeout, so no
 *    waiting can hide it. A process is "input idle" from the first time
 *    it waits on an empty queue and stays so, which is what
 *    learn.microsoft.com means by waiting only once for a process. (A
 *    `busy` child, which never pumped at all, is where the other side of
 *    that latch is measured: never set, so WAIT_TIMEOUT.)
 * 10. Which answers touch the last error, which a sentinel (12345, set
 *    before every call and read back after) is what proves: 0,
 *    WAIT_TIMEOUT, the ended child and the current-process pseudo handle
 *    all leave it exactly as it was, so a caller cannot tell those two
 *    failures apart by GetLastError at all; only the bad handle (6), the
 *    thread pseudo handle (87) and the CUI process (1471) set one.
 */

#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

/* The program's name in its output, and the GUI-subsystem binary built
 * from this same source (build.sh sets both for the x86 twins). */
#ifndef NAME
#define NAME "waitidle_test"
#endif
#ifndef CHILD
#define CHILD L"waitidle_child.exe"
#endif

static int check;
#define CHECK(cond) do { check++; if (!(cond)) { printf(NAME ": check %d (line %d) failed, error %lu\n", check, __LINE__, GetLastError()); fflush(stdout); ExitProcess(check); } } while (0)

/* Set before every call and read back after it: an answer that leaves it
 * there is one that touched no error (9). */
#define SENTINEL 12345u

#define WAIT_FAILED_U 0xffffffffu

static DWORD call(HANDLE p, DWORD ms, DWORD *err, DWORD *elapsed) {
    SetLastError(SENTINEL);
    ULONGLONG start = GetTickCount64();
    DWORD r = WaitForInputIdle(p, ms);
    DWORD e = GetLastError();
    if (elapsed)
        *elapsed = (DWORD)(GetTickCount64() - start);
    if (err)
        *err = e;
    return r;
}

static const wchar_t *CLASS_NAME = L"waitidle_test_child";

static LRESULT CALLBACK wndproc(HWND h, UINT m, WPARAM w, LPARAM l) {
    return DefWindowProcW(h, m, w, l);
}

/* The named event `what` of child `pid`, which the child and the parent
 * each open (or make: whichever comes first) by the same name. Manual
 * reset, so a set the other side has not looked at yet is not lost. */
static HANDLE child_event(const wchar_t *what, DWORD pid) {
    wchar_t name[96];
    _snwprintf(name, 95, L"waitidle_test_%s_%lu", what, pid);
    name[95] = 0;
    return CreateEventW(NULL, TRUE, FALSE, name);
}

/* A child with a message queue, titled after its mode so the parent can
 * see it is up. `slow` makes it only once the parent sets its "go"
 * event; `busy` never pumps, so the queue exists and the thread is never
 * waiting on it; `then_busy` pumps first and stops pumping when its own
 * timer arrives, so the process has been idle and is not any more, and
 * sets its "spinning" event as it stops. */
static int child_window(const wchar_t *title, int slow, int busy, int then_busy) {
    if (slow) {
        HANDLE go = child_event(L"go", GetCurrentProcessId());
        if (go == NULL)
            return 104;
        WaitForSingleObject(go, INFINITE);
    }
    WNDCLASSEXW wc;
    ZeroMemory(&wc, sizeof wc);
    wc.cbSize = sizeof wc;
    wc.lpfnWndProc = wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = CLASS_NAME;
    if (RegisterClassExW(&wc) == 0)
        return 101;
    HWND h = CreateWindowExW(0, CLASS_NAME, title, WS_OVERLAPPEDWINDOW,
                             40, 40, 200, 120, NULL, NULL, wc.hInstance, NULL);
    if (h == NULL)
        return 102;
    if (busy) {
        /* A queue, and a thread that is never waiting on it. */
        for (;;)
            Sleep(10);
    }
    if (then_busy && SetTimer(h, 1, 300, NULL) == 0)
        return 103;
    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        if (then_busy && msg.message == WM_TIMER) {
            /* Idle once (the wait for this timer), then never again. */
            KillTimer(h, 1);
            HANDLE spinning = child_event(L"spinning", GetCurrentProcessId());
            if (spinning == NULL || !SetEvent(spinning))
                return 105;
            for (;;)
                Sleep(10);
        }
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}

/* A child with a window whose pump only peeks and never blocks: `take`
 * peeks with PM_REMOVE (which Windows counts as input idle), otherwise
 * with PM_NOREMOVE (which it does not count, however long the thread
 * peeks that way). Each Sleep keeps the spin cheap; neither ever waits
 * on the queue. */
static int child_peek(const wchar_t *title, int take) {
    WNDCLASSEXW wc;
    ZeroMemory(&wc, sizeof wc);
    wc.cbSize = sizeof wc;
    wc.lpfnWndProc = wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = CLASS_NAME;
    if (RegisterClassExW(&wc) == 0)
        return 101;
    HWND h = CreateWindowExW(0, CLASS_NAME, title, WS_OVERLAPPEDWINDOW,
                             40, 40, 200, 120, NULL, NULL, wc.hInstance, NULL);
    if (h == NULL)
        return 102;
    MSG msg;
    for (;;) {
        if (take) {
            while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        } else {
            PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE);
        }
        Sleep(10);
    }
}

/* The path of a binary beside this one. */
static void beside(const wchar_t *name, wchar_t *out, size_t n) {
    wchar_t self[MAX_PATH];
    CHECK(GetModuleFileNameW(NULL, self, MAX_PATH) > 0);
    wchar_t *slash = wcsrchr(self, L'\\');
    CHECK(slash != NULL);
    slash[1] = 0;
    CHECK(wcslen(self) + wcslen(name) < n);
    wcscpy(out, self);
    wcscat(out, name);
}

/* Spawn `exe` (NULL for this binary) in `mode`. */
static HANDLE spawn(const wchar_t *exe, const wchar_t *mode, DWORD *pid) {
    wchar_t path[MAX_PATH];
    if (exe != NULL)
        beside(exe, path, MAX_PATH);
    else
        CHECK(GetModuleFileNameW(NULL, path, MAX_PATH) > 0);
    wchar_t cmd[MAX_PATH + 64];
    _snwprintf(cmd, MAX_PATH + 63, L"\"%s\" %s", path, mode);
    cmd[MAX_PATH + 63] = 0;
    STARTUPINFOW si;
    ZeroMemory(&si, sizeof si);
    si.cb = sizeof si;
    PROCESS_INFORMATION pi;
    ZeroMemory(&pi, sizeof pi);
    CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    CHECK(CloseHandle(pi.hThread));
    if (pid)
        *pid = pi.dwProcessId;
    return pi.hProcess;
}

/* What a wait with no limit of its own has seen so far: printed every
 * 10 s of it, and when it fails. */
static void progress(const char *what, HANDLE child, ULONGLONG since) {
    DWORD code = 0;
    if (!GetExitCodeProcess(child, &code))
        code = 0xdeadu;
    printf(NAME ": %s: %llu ms so far, the child %s (exit code %lu)\n", what,
           GetTickCount64() - since, code == STILL_ACTIVE ? "runs" : "has ended", code);
    fflush(stdout);
}

/* Wait for `child`'s window titled `title` to be there, so an answer
 * about that process is an answer about a process with a queue (4). No
 * limit: until the window is seen, or the child ends without one. */
static void window_is_up(HANDLE child, DWORD pid, const wchar_t *title) {
    ULONGLONG start = GetTickCount64(), next = start + 10000;
    for (;;) {
        HWND h = FindWindowW(CLASS_NAME, title);
        if (h != NULL) {
            DWORD owner = 0;
            GetWindowThreadProcessId(h, &owner);
            if (owner != pid) {
                printf(NAME ": the window \"%ls\" is process %lu's, not the child's (%lu)\n",
                       title, owner, pid);
                CHECK(owner == pid);
            }
            return;
        }
        /* The pause between looks, which the child's end cuts short. */
        if (WaitForSingleObject(child, 50) == WAIT_OBJECT_0) {
            progress("the child ended before its window appeared", child, start);
            CHECK(!"the child's window never appeared");
        }
        if (GetTickCount64() >= next) {
            progress("no window yet", child, start);
            next += 10000;
        }
    }
}

/* Wait for `child` to end, in 10 s steps. */
static void wait_end(HANDLE child) {
    ULONGLONG start = GetTickCount64();
    DWORD r;
    while ((r = WaitForSingleObject(child, 10000)) == WAIT_TIMEOUT)
        progress("not ended yet", child, start);
    CHECK(r == WAIT_OBJECT_0);
}

/* Wait for `event`, which `child` sets, in 10 s steps; the child's end
 * without it is a failure. */
static void wait_child_event(HANDLE event, HANDLE child, const char *what) {
    ULONGLONG start = GetTickCount64();
    HANDLE both[2] = {event, child};
    DWORD r;
    while ((r = WaitForMultipleObjects(2, both, FALSE, 10000)) == WAIT_TIMEOUT)
        progress(what, child, start);
    if (r != WAIT_OBJECT_0)
        progress(what, child, start);
    CHECK(r == WAIT_OBJECT_0);
}

/* WaitForInputIdle in 10 s steps until the child is idle or something
 * other than a time-out comes back: how long a child takes to reach its
 * message loop is no fact about WaitForInputIdle. `elapsed` is the
 * whole time. */
static DWORD idle_wait(HANDLE child, const char *what, DWORD *err, DWORD *elapsed) {
    ULONGLONG start = GetTickCount64();
    DWORD r;
    while ((r = call(child, 10000, err, NULL)) == WAIT_TIMEOUT && *err == SENTINEL)
        progress(what, child, start);
    if (elapsed)
        *elapsed = (DWORD)(GetTickCount64() - start);
    return r;
}

static void kill_child(HANDLE p) {
    TerminateProcess(p, 0);
    wait_end(p);
    CHECK(CloseHandle(p));
}

/* ThreadState and WaitReason of thread `tid` of this process, from
 * SystemProcessInformation; 0 when it is not there. */
static int thread_state(DWORD tid, ULONG *state, ULONG *reason) {
    typedef LONG(NTAPI * query_fn)(ULONG, PVOID, ULONG, PULONG);
    query_fn query = (query_fn)(void (*)(void))GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                                                              "NtQuerySystemInformation");
    if (query == NULL)
        return 0;
    ULONG size = 1 << 20;
    for (;;) {
        BYTE *buf = VirtualAlloc(NULL, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (buf == NULL)
            return 0;
        ULONG needed = 0;
        LONG st = query(5 /* SystemProcessInformation */, buf, size, &needed);
        int found = 0;
        for (ULONG at = 0; st == 0;) {
            SYSTEM_PROCESS_INFORMATION *p = (SYSTEM_PROCESS_INFORMATION *)(buf + at);
            if ((DWORD)(ULONG_PTR)p->UniqueProcessId == GetCurrentProcessId()) {
                SYSTEM_THREAD_INFORMATION *t = (SYSTEM_THREAD_INFORMATION *)(p + 1);
                for (ULONG i = 0; i < p->NumberOfThreads; i++) {
                    if ((DWORD)(ULONG_PTR)t[i].ClientId.UniqueThread == tid) {
                        *state = t[i].ThreadState;
                        *reason = t[i].WaitReason;
                        found = 1;
                    }
                }
                break;
            }
            if (p->NextEntryOffset == 0)
                break;
            at += p->NextEntryOffset;
        }
        VirtualFree(buf, 0, MEM_RELEASE);
        if (st == (LONG)0xC0000004 /* STATUS_INFO_LENGTH_MISMATCH */ && needed > size) {
            size = needed + (1 << 16);
            continue;
        }
        return found;
    }
}

/* KTHREAD_STATE Waiting. */
#define THREAD_WAITING 5

/* The second thread of (2): lets the `slowgui` child go once it sees the
 * calling thread Waiting, after it said it is about to call. */
struct release {
    DWORD tid;
    HANDLE go;
    volatile LONG calling;
    ULONGLONG start, at;
    ULONG state, reason;
};

static DWORD WINAPI release_when_waiting(void *arg) {
    struct release *r = arg;
    ULONGLONG next = GetTickCount64() + 10000;
    for (;;) {
        ULONG state = 0, reason = 0;
        int seen = thread_state(r->tid, &state, &reason);
        if (r->calling && seen && state == THREAD_WAITING) {
            r->state = state;
            r->reason = reason;
            break;
        }
        if (GetTickCount64() >= next) {
            printf(NAME ": slowgui: the caller not seen waiting yet (%s, state %lu, reason %lu)\n",
                   r->calling ? "calling" : "not calling yet", state, reason);
            fflush(stdout);
            next += 10000;
        }
        Sleep(1);
    }
    r->at = GetTickCount64();
    return SetEvent(r->go) ? 0 : 1;
}

/* WaitForInputIdle through a handle that carries `access` alone (7). */
static void with_access(DWORD pid, const char *what, DWORD access, DWORD want, DWORD want_err) {
    HANDLE h = OpenProcess(access, FALSE, pid);
    CHECK(h != NULL);
    DWORD err = 0;
    DWORD r = call(h, 2000, &err, NULL);
    printf(NAME ": %s: ret 0x%08lx, error %lu\n", what, r, err);
    CHECK(r == want);
    CHECK(err == want_err);
    CHECK(CloseHandle(h));
}

int main(int argc, char **argv) {
    if (argc > 1) {
        if (strcmp(argv[1], "gui") == 0)
            return child_window(L"gui", 0, 0, 0);
        if (strcmp(argv[1], "slowgui") == 0)
            return child_window(L"slowgui", 1, 0, 0);
        if (strcmp(argv[1], "busy") == 0)
            return child_window(L"busy", 0, 1, 0);
        if (strcmp(argv[1], "idlebusy") == 0)
            return child_window(L"idlebusy", 0, 0, 1);
        if (strcmp(argv[1], "peek") == 0)
            return child_peek(L"peek", 1);
        if (strcmp(argv[1], "peeknoremove") == 0)
            return child_peek(L"peeknoremove", 0);
        if (strcmp(argv[1], "cuigui") == 0)
            return child_window(L"cuigui", 0, 0, 0);
        if (strcmp(argv[1], "nowindow") == 0) {
            /* Until the parent ends it. */
            Sleep(INFINITE);
            return 0;
        }
        return 100;
    }

    DWORD err = 0, elapsed = 0, r = 0;

    /* 1. A GUI-subsystem child that reaches its message loop. */
    DWORD gui_pid = 0;
    HANDLE gui = spawn(CHILD, L"gui", &gui_pid);
    r = idle_wait(gui, "gui child not idle yet", &err, &elapsed);
    printf(NAME ": gui child: ret 0x%08lx, error %lu, %lu ms\n", r, err, elapsed);
    CHECK(r == 0);
    CHECK(err == SENTINEL);
    r = call(gui, 10000, &err, NULL);
    CHECK(r == 0 && err == SENTINEL);
    r = call(gui, 0, &err, NULL);
    CHECK(r == 0 && err == SENTINEL);

    /* 2. The wait is a wait: the child is not there at 0 ms (it waits to
     * be let go), and an INFINITE call that a second thread lets it go
     * during -- once it sees this thread Waiting -- ends in 0. */
    DWORD slow_pid = 0;
    HANDLE slow = spawn(CHILD, L"slowgui", &slow_pid);
    struct release rel;
    ZeroMemory(&rel, sizeof rel);
    rel.tid = GetCurrentThreadId();
    rel.go = child_event(L"go", slow_pid);
    CHECK(rel.go != NULL);
    r = call(slow, 0, &err, NULL);
    printf(NAME ": slowgui at 0 ms: ret 0x%08lx, error %lu\n", r, err);
    CHECK(r == WAIT_TIMEOUT);
    CHECK(err == SENTINEL);
    HANDLE helper = CreateThread(NULL, 0, release_when_waiting, &rel, 0, NULL);
    CHECK(helper != NULL);
    rel.start = GetTickCount64();
    InterlockedExchange(&rel.calling, 1);
    r = call(slow, INFINITE, &err, &elapsed);
    printf(NAME ": slowgui waited: ret 0x%08lx, error %lu, %lu ms; let go %llu ms in, "
           "seen in state %lu, reason %lu\n",
           r, err, elapsed, rel.at - rel.start, rel.state, rel.reason);
    CHECK(r == 0);
    CHECK(err == SENTINEL);
    wait_end(helper);
    DWORD helper_code = 1;
    CHECK(GetExitCodeThread(helper, &helper_code) && helper_code == 0);
    CHECK(rel.at != 0 && rel.state == THREAD_WAITING);
    CHECK(CloseHandle(helper));
    CHECK(CloseHandle(rel.go));
    kill_child(slow);

    /* 3. A queue nobody pumps, and no queue at all: both wait it out. */
    DWORD busy_pid = 0;
    HANDLE busy = spawn(CHILD, L"busy", &busy_pid);
    window_is_up(busy, busy_pid, L"busy");
    r = call(busy, 500, &err, &elapsed);
    printf(NAME ": busy child: ret 0x%08lx, error %lu, %lu ms\n", r, err, elapsed);
    CHECK(r == WAIT_TIMEOUT);
    CHECK(err == SENTINEL);
    CHECK(elapsed >= 500);
    kill_child(busy);

    HANDLE quiet = spawn(CHILD, L"nowindow", NULL);
    r = call(quiet, 500, &err, &elapsed);
    printf(NAME ": no window at all: ret 0x%08lx, error %lu, %lu ms\n", r, err, elapsed);
    CHECK(r == WAIT_TIMEOUT);
    CHECK(err == SENTINEL);
    CHECK(elapsed >= 500);
    kill_child(quiet);

    /* 4. A pump that never blocks: a peek that takes and finds nothing
     * is input idle all the same (Office's pumps are of this kind), and
     * a peek that only looks never is, however long it goes on. */
    DWORD peek_pid = 0;
    HANDLE peek = spawn(CHILD, L"peek", &peek_pid);
    window_is_up(peek, peek_pid, L"peek");
    r = idle_wait(peek, "the peeking child is not idle yet", &err, &elapsed);
    printf(NAME ": peeking child (PM_REMOVE): ret 0x%08lx, error %lu, %lu ms\n", r, err,
           elapsed);
    CHECK(r == 0);
    CHECK(err == SENTINEL);
    kill_child(peek);

    DWORD look_pid = 0;
    HANDLE look = spawn(CHILD, L"peeknoremove", &look_pid);
    window_is_up(look, look_pid, L"peeknoremove");
    r = call(look, 1500, &err, &elapsed);
    printf(NAME ": peeking child (PM_NOREMOVE): ret 0x%08lx, error %lu, %lu ms\n", r, err,
           elapsed);
    CHECK(r == WAIT_TIMEOUT);
    CHECK(err == SENTINEL);
    CHECK(elapsed >= 1500);
    kill_child(look);

    /* 9. The latch: idle once, then busy for good, and still 0 -- with a
     * 0 ms timeout, so the answer cannot be a wait that happened to end. */
    DWORD latch_pid = 0;
    HANDLE latch = spawn(CHILD, L"idlebusy", &latch_pid);
    HANDLE spinning = child_event(L"spinning", latch_pid);
    CHECK(spinning != NULL);
    window_is_up(latch, latch_pid, L"idlebusy");
    r = idle_wait(latch, "idlebusy not idle yet", &err, &elapsed);
    printf(NAME ": idlebusy, first call: ret 0x%08lx, error %lu, %lu ms\n", r, err, elapsed);
    CHECK(r == 0);
    CHECK(err == SENTINEL);
    /* Past its timer, so the child is spinning and pumping nothing: it
     * says so as it starts. */
    wait_child_event(spinning, latch, "idlebusy not spinning yet");
    CHECK(CloseHandle(spinning));
    r = call(latch, 0, &err, &elapsed);
    printf(NAME ": idlebusy, busy since: ret 0x%08lx, error %lu, %lu ms\n", r, err, elapsed);
    CHECK(r == 0);
    CHECK(err == SENTINEL);
    kill_child(latch);

    /* 4. The subsystem is what decides: this binary is CUI, and a CUI
     * process with its window up and its queue being pumped is still
     * ERROR_NOT_GUI_PROCESS. */
    DWORD cui_pid = 0;
    HANDLE cui = spawn(NULL, L"cuigui", &cui_pid);
    window_is_up(cui, cui_pid, L"cuigui");
    r = call(cui, 2000, &err, &elapsed);
    printf(NAME ": CUI child with a window up: ret 0x%08lx, error %lu, %lu ms\n", r, err, elapsed);
    CHECK(r == WAIT_FAILED_U);
    CHECK(err == ERROR_NOT_GUI_PROCESS);
    kill_child(cui);

    /* 5. Handles that are not handles. */
    r = call(NULL, 100, &err, NULL);
    CHECK(r == WAIT_FAILED_U);
    CHECK(err == ERROR_INVALID_HANDLE);
    r = call((HANDLE)(ULONG_PTR)0x1234, 100, &err, NULL);
    CHECK(r == WAIT_FAILED_U);
    CHECK(err == ERROR_INVALID_HANDLE);

    /* 6. The two pseudo handles, which this function tells apart. The
     * current process always fails, but which error it leaves depends on
     * the caller and not on the argument, so only the failure is asserted:
     * from this program (CUI, no queue of its own) it is 1471, and from a
     * PowerShell host it left the sentinel standing. */
    r = call(GetCurrentProcess(), 100, &err, NULL);
    printf(NAME ": current process: ret 0x%08lx, error %lu\n", r, err);
    CHECK(r == WAIT_FAILED_U);
    r = call(GetCurrentThread(), 100, &err, NULL);
    printf(NAME ": current thread: ret 0x%08lx, error %lu\n", r, err);
    CHECK(r == WAIT_FAILED_U);
    CHECK(err == ERROR_INVALID_PARAMETER);

    /* 7. A query right is what it wants. */
    with_access(gui_pid, "SYNCHRONIZE only", SYNCHRONIZE, WAIT_FAILED_U, ERROR_INVALID_HANDLE);
    with_access(gui_pid, "PROCESS_VM_READ only", PROCESS_VM_READ, WAIT_FAILED_U, ERROR_INVALID_HANDLE);
    with_access(gui_pid, "PROCESS_QUERY_INFORMATION only", PROCESS_QUERY_INFORMATION, 0, SENTINEL);
    with_access(gui_pid, "PROCESS_QUERY_LIMITED_INFORMATION only", PROCESS_QUERY_LIMITED_INFORMATION, 0, SENTINEL);

    /* 8 and 9. A child that has ended fails and says nothing about why. */
    kill_child(gui);
    HANDLE ended = spawn(CHILD, L"gui", NULL);
    /* Idle first, so this is the subject measured on Windows: a process
     * that had a queue and does not any more. */
    CHECK(idle_wait(ended, "the child to end not idle yet", &err, NULL) == 0);
    TerminateProcess(ended, 0);
    wait_end(ended);
    r = call(ended, 100, &err, NULL);
    printf(NAME ": ended child: ret 0x%08lx, error %lu\n", r, err);
    CHECK(r == WAIT_FAILED_U);
    CHECK(err == SENTINEL);
    CHECK(CloseHandle(ended));

    printf(NAME ": ok\n");
    return 0;
}
