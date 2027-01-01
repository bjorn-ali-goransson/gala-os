/* The standard handles a new process gets: a console program or a GUI one,
 * bInheritHandles, handles named in STARTUPINFO or the caller's own, handles
 * that may be inherited or not, and the flags that say which console the
 * child has. A pipe whose write end a child holds without being meant to
 * never reaches its end for the reader (an installer that starts the program
 * it installed, its output piped).
 *
 * The child is this program again, or a copy of it marked as a GUI program.
 * It says what it found as its standard output by its exit code, once the
 * parent has seen whether the pipe is still held. */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#ifndef NAME
#define NAME "stdhandles_test"
#endif

static HANDLE said;
static int checks, differ;

static void say(const char *text) {
    DWORD n;
    WriteFile(said, text, (DWORD)strlen(text), &n, NULL);
}

/* What the child has as its standard output. */
enum { NOTHING = 0, GIVEN = 1, OTHER = 2 };

static const char *const HAS[] = { "nothing", "the pipe's value", "another handle" };

static int leaf(wchar_t **v) {
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE given = (HANDLE)(ULONG_PTR)_wtoi(v[2]);
    int has = out == NULL ? NOTHING : out == given ? GIVEN : OTHER;
    DWORD type = GetFileType(out);
    HANDLE ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, L"Local\\stdhandles_ready");
    HANDLE go = OpenEventW(SYNCHRONIZE, FALSE, L"Local\\stdhandles_go");
    SetEvent(ready);
    WaitForSingleObject(go, 20000);
    return 0x100 | has << 4 | (int)type;
}

/* A copy of this program whose header says it is a GUI program. */
static int gui_copy(const wchar_t *from, const wchar_t *to) {
    if (!CopyFileW(from, to, FALSE))
        return 0;
    HANDLE f = CreateFileW(to, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    DWORD pe = 0, n = 0;
    WORD gui = IMAGE_SUBSYSTEM_WINDOWS_GUI;
    SetFilePointer(f, 0x3c, NULL, FILE_BEGIN);
    int ok = ReadFile(f, &pe, 4, &n, NULL) && n == 4;
    /* The signature, the file header, then Subsystem in the optional one
     * (at the same place in the 32-bit and the 64-bit header). */
    SetFilePointer(f, (LONG)(pe + 4 + sizeof(IMAGE_FILE_HEADER) + 68), NULL, FILE_BEGIN);
    ok = ok && WriteFile(f, &gui, 2, &n, NULL) && n == 2;
    CloseHandle(f);
    return ok;
}

struct row {
    int gui, inherit, named, inheritable;
    DWORD flags;
    /* What the child has, its type (GetFileType), whether it holds the pipe. */
    int has, type, held;
};

/* As Windows 11 answered, the x64 and the x86 build alike. */
static const struct row ROWS[] = {
    { 0, 0, 0, 0, 0x0, 2, 3, 1 },
    { 0, 0, 0, 1, 0x0, 2, 3, 1 },
    { 0, 0, 1, 0, 0x0, 0, 0, 0 },
    { 0, 0, 1, 1, 0x0, 0, 0, 0 },
    { 0, 1, 0, 0, 0x0, 1, 0, 0 },
    { 0, 1, 0, 1, 0x0, 1, 3, 1 },
    { 0, 1, 1, 0, 0x0, 1, 0, 0 },
    { 0, 1, 1, 1, 0x0, 1, 3, 1 },
    { 1, 0, 0, 0, 0x0, 0, 0, 0 },
    { 1, 0, 0, 1, 0x0, 0, 0, 0 },
    { 1, 0, 1, 0, 0x0, 0, 0, 0 },
    { 1, 0, 1, 1, 0x0, 0, 0, 0 },
    { 1, 1, 0, 0, 0x0, 1, 0, 0 },
    { 1, 1, 0, 1, 0x0, 1, 3, 1 },
    { 1, 1, 1, 0, 0x0, 1, 0, 0 },
    { 1, 1, 1, 1, 0x0, 1, 3, 1 },
    { 0, 0, 0, 1, 0x8000000, 2, 2, 0 },
    { 0, 0, 1, 1, 0x8000000, 2, 2, 0 },
    { 0, 1, 0, 1, 0x8000000, 2, 2, 1 },
    { 1, 0, 0, 1, 0x8000000, 0, 0, 0 },
    { 1, 0, 1, 1, 0x8000000, 0, 0, 0 },
    { 1, 1, 0, 1, 0x8000000, 0, 0, 1 },
    { 0, 0, 0, 1, 0x8, 0, 0, 0 },
    { 0, 0, 1, 1, 0x8, 0, 0, 0 },
    { 0, 1, 0, 1, 0x8, 0, 0, 1 },
    { 1, 0, 0, 1, 0x8, 0, 0, 0 },
    { 1, 0, 1, 1, 0x8, 0, 0, 0 },
    { 1, 1, 0, 1, 0x8, 0, 0, 1 },
};

static void row(const struct row *r, const wchar_t *exe) {
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, r->inheritable };
    HANDLE in, out, own = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE ready = CreateEventW(NULL, TRUE, FALSE, L"Local\\stdhandles_ready");
    HANDLE go = CreateEventW(NULL, TRUE, FALSE, L"Local\\stdhandles_go");
    CreatePipe(&in, &out, &sa, 0);
    SetHandleInformation(in, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOW si = { .cb = sizeof si };
    PROCESS_INFORMATION pi = { .hProcess = NULL };
    if (r->named) {
        si.dwFlags = STARTF_USESTDHANDLES;
        si.hStdOutput = out;
    } else {
        SetStdHandle(STD_OUTPUT_HANDLE, out);
    }
    wchar_t line[MAX_PATH + 40];
    swprintf(line, MAX_PATH + 40, L"\"%ls\" leaf %d", exe, (int)(ULONG_PTR)out);
    BOOL made = CreateProcessW(NULL, line, NULL, NULL, r->inherit, r->flags, NULL, NULL, &si, &pi);
    SetStdHandle(STD_OUTPUT_HANDLE, own);
    CloseHandle(out);
    DWORD code = 0;
    int held = -1;
    if (made) {
        HANDLE either[2] = { ready, pi.hProcess };
        WaitForMultipleObjects(2, either, FALSE, 20000);
        held = PeekNamedPipe(in, NULL, 0, NULL, NULL, NULL) != 0;
        SetEvent(go);
        WaitForSingleObject(pi.hProcess, 20000);
        GetExitCodeProcess(pi.hProcess, &code);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    CloseHandle(in);
    CloseHandle(ready);
    CloseHandle(go);
    int has = code >> 4 & 0xf, type = code & 0xf;
    checks++;
    if (!made || !(code & 0x100) || has != r->has || type != r->type || held != r->held) {
        char text[400];
        differ++;
        sprintf(text,
                NAME ": %s child, inherit %d, %s handle%s, flags 0x%lx: started %d, exit code 0x%lx: it has "
                     "%s of type %d, the pipe held %d; not %s of type %d, held %d\r\n",
                r->gui ? "GUI" : "console", r->inherit, r->named ? "a named" : "the caller's own",
                r->inheritable ? "" : " not to be inherited", r->flags, made, code, HAS[has < 3 ? has : 2], type, held,
                HAS[r->has], r->type, r->held);
        say(text);
    }
}

int wmain(int argc, wchar_t **v) {
    if (argc > 2 && !wcscmp(v[1], L"leaf"))
        return leaf(v);
    said = GetStdHandle(STD_OUTPUT_HANDLE);
    wchar_t self[MAX_PATH], gui[MAX_PATH];
    GetModuleFileNameW(NULL, self, MAX_PATH);
    GetTempPathW(MAX_PATH, gui);
    wcscat(gui, L"stdhandles_gui.exe");
    if (!gui_copy(self, gui)) {
        say(NAME ": cannot make the GUI copy\r\n");
        return 1;
    }
    for (size_t i = 0; i < sizeof ROWS / sizeof *ROWS; i++)
        row(&ROWS[i], ROWS[i].gui ? gui : self);
    DeleteFileW(gui);
    char text[100];
    if (differ)
        sprintf(text, NAME ": %d of %d checks differ\r\n", differ, checks);
    else
        sprintf(text, NAME ": ok (%d checks)\r\n", checks);
    say(text);
    return differ != 0;
}
