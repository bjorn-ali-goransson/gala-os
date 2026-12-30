/* Window stations and desktops a program makes for itself: the hidden
 * desktop on which a sandbox (Chromium's) starts its children, so that
 * they share no window with the user's programs. Every expected value is
 * what Windows 11 does (build 26300, this program run there).
 *
 *   - CreateWindowStationW and CreateDesktopW: names, flags, the access a
 *     new desktop needs, the errors; how long both live;
 *   - their descriptors: the default one, one given, a mandatory label
 *     set later, and what they refuse;
 *   - a thread on such a desktop: its windows are its desktop's;
 *   - a child started there, and one started where it may not be.
 *
 * Prints "altdesk_test: ok", or the check that failed, and exits with its
 * number. build.sh builds it with mingw, for x86 too
 * (wow64_altdesk_test). */
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>

#define DESK L"altdesk_Test"
#define HERE L"altdesk_here"
#define THERE L"altdesk_there"

static int checks;

static void is(const char *what, unsigned long got, unsigned long want) {
    checks++;
    if (got != want) {
        printf(NAME ": check %d (%s): got %lu (%#lx), not %lu (%#lx)\n", checks, what, got, got, want, want);
        ExitProcess(checks);
    }
}

/* `handle` is NULL and the error `error`. */
static void fails(const char *what, HANDLE handle, unsigned long error) {
    unsigned long e = GetLastError();
    is(what, handle != NULL, 0);
    is(what, e, error);
}

/* The access `handle` grants. */
static unsigned long granted(HANDLE handle) {
    typedef LONG(NTAPI * Query)(HANDLE, int, void *, ULONG, ULONG *);
    Query query = (Query)(void *)GetProcAddress(GetModuleHandleW(L"ntdll"), "NtQueryObject");
    ULONG basic[14] = {0}, n;
    LONG status = query(handle, 0, basic, sizeof basic, &n);
    return status ? (unsigned long)status : basic[1];
}

static const WCHAR *name_of(HANDLE object) {
    static WCHAR name[4][300];
    static int i;
    DWORD n;
    i = (i + 1) % 4;
    name[i][0] = 0;
    GetUserObjectInformationW(object, UOI_NAME, name[i], sizeof name[i], &n);
    return name[i];
}

static void named(const char *what, HANDLE object, const WCHAR *want) {
    const WCHAR *got = name_of(object);
    checks++;
    if (wcscmp(got, want) != 0) {
        printf(NAME ": check %d (%s): got %ls, not %ls\n", checks, what, got, want);
        ExitProcess(checks);
    }
}

/* The part `info` of `object`'s descriptor as text. */
static const WCHAR *text_of(HANDLE object, SECURITY_INFORMATION info) {
    static WCHAR text[1024];
    PSECURITY_DESCRIPTOR d = NULL;
    LPWSTR s = NULL;
    is("GetSecurityInfo", GetSecurityInfo(object, SE_WINDOW_OBJECT, info, NULL, NULL, NULL, NULL, &d), 0);
    is("its text", ConvertSecurityDescriptorToStringSecurityDescriptorW(d, 1, info, &s, NULL), 1);
    lstrcpynW(text, s, 1024);
    LocalFree(s);
    LocalFree(d);
    return text;
}

static void ends(const char *what, const WCHAR *text, const WCHAR *want) {
    size_t n = wcslen(text), m = wcslen(want);
    checks++;
    if (n < m || wcscmp(text + n - m, want) != 0) {
        printf(NAME ": check %d (%s): got %ls, not ...%ls\n", checks, what, text, want);
        ExitProcess(checks);
    }
}

static PSECURITY_DESCRIPTOR descriptor(const WCHAR *text) {
    PSECURITY_DESCRIPTOR d = NULL;
    is("a descriptor", ConvertStringSecurityDescriptorToSecurityDescriptorW(text, 1, &d, NULL), 1);
    return d;
}

static int elevated(void) {
    HANDLE token;
    DWORD up = 0, n;
    is("OpenProcessToken", OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token), 1);
    is("TokenElevation", GetTokenInformation(token, TokenElevation, &up, sizeof up, &n), 1);
    CloseHandle(token);
    return up != 0;
}

/* The names a list callback gets. */
static WCHAR list[32][300];
static int listed;

static BOOL CALLBACK each_name(LPWSTR name, LPARAM param) {
    (void)param;
    if (listed < 32) lstrcpynW(list[listed++], name, 300);
    return TRUE;
}

static int place(const WCHAR *name) {
    for (int i = 0; i < listed; i++) {
        if (wcscmp(list[i], name) == 0) return i;
    }
    return -1;
}

static HDESK make_as(const WCHAR *name, DWORD access) {
    SetLastError(77);
    return CreateDesktopW(name, NULL, NULL, 0, access, NULL);
}

static HDESK open_as(const WCHAR *name, DWORD access) {
    SetLastError(77);
    return OpenDesktopW(name, 0, FALSE, access);
}

/* ---- The objects ---- */

static HWINSTA user_station, station;

static void stations(void) {
    user_station = GetProcessWindowStation();
    named("the user's station", user_station, L"WinSta0");
    SetLastError(77);
    station = CreateWindowStationW(NULL, 0, GENERIC_READ | WINSTA_CREATEDESKTOP, NULL);
    is("CreateWindowStation sets the error on success", GetLastError(), 0);
    is("a station without a name", station != NULL, 1);
    const WCHAR *name = name_of(station);
    is("is the logon session's", wcsncmp(name, L"Service-0x", 10), 0);
    is("its name's end", name[wcslen(name) - 1], L'$');
    is("the access asked for", granted(station), 0x2030b);
    USEROBJECTFLAGS flags = {7, 7, 7};
    DWORD n;
    is("UOI_FLAGS", GetUserObjectInformationW(station, UOI_FLAGS, &flags, sizeof flags, &n), 1);
    is("not inheritable", flags.fInherit, 0);
    is("not visible", flags.dwFlags, 0);

    HWINSTA again = CreateWindowStationW(L"", 0, GENERIC_READ, NULL);
    is("the same station again", again != NULL && again != station, 1);
    named("by name", again, name);
    is("CloseWindowStation", CloseWindowStation(again), 1);
    SetLastError(77);
    fails("CWF_CREATE_ONLY", CreateWindowStationW(NULL, CWF_CREATE_ONLY, GENERIC_READ, NULL), ERROR_ALREADY_EXISTS);
    SetLastError(77);
    fails("no access asked for", CreateWindowStationW(NULL, 0, 0, NULL), ERROR_ACCESS_DENIED);
    if (!elevated()) {
        SetLastError(77);
        fails("a name of one's own", CreateWindowStationW(L"altdesk_station", 0, GENERIC_READ, NULL), ERROR_ACCESS_DENIED);
        SetLastError(77);
        fails("the user's station by name", CreateWindowStationW(L"WinSta0", 0, GENERIC_READ, NULL), ERROR_ACCESS_DENIED);
    }
    listed = 0;
    is("EnumWindowStations", EnumWindowStationsW(each_name, 0), 1);
    is("lists it", place(name) >= 0 && place(L"WinSta0") >= 0, 1);
}

static void desktops(void) {
    HDESK mine = GetThreadDesktop(GetCurrentThreadId());
    is("SetProcessWindowStation", SetProcessWindowStation(station), 1);
    named("the process's station", GetProcessWindowStation(), name_of(station));
    is("the thread's desktop stays", GetThreadDesktop(GetCurrentThreadId()) == mine, 1);
    named("in the other station", mine, L"Default");
    fails("a made station has no Default", open_as(L"Default", DESKTOP_READOBJECTS), ERROR_FILE_NOT_FOUND);

    DWORD access = DESKTOP_CREATEWINDOW | DESKTOP_READOBJECTS | READ_CONTROL | WRITE_DAC | WRITE_OWNER;
    HDESK desk = make_as(DESK, access);
    is("CreateDesktop leaves the error", GetLastError(), 77);
    is("a desktop", desk != NULL, 1);
    named("its name", desk, DESK);
    is("its access", granted(desk), access);
    HDESK same = make_as(L"ALTDESK_TEST", DESKTOP_READOBJECTS);
    is("an existing desktop is opened", same != NULL && same != desk, 1);
    named("whatever the case", same, DESK);
    is("with less access", granted(same), DESKTOP_READOBJECTS);
    HDESK found = open_as(L"altdesk_TEST", GENERIC_ALL);
    is("OpenDesktop", found != NULL, 1);
    is("with all access", granted(found), 0xf01ff);
    CloseDesktop(found);
    found = open_as(DESK, DESKTOP_ENUMERATE);
    is("OpenDesktop adds reading and writing objects", granted(found), 0xc1);
    CloseDesktop(found);

    BOOL io = 7;
    WCHAR type[16];
    DWORD n = 7, heap = 0;
    is("UOI_IO", GetUserObjectInformationW(desk, UOI_IO, &io, sizeof io, &n), 1);
    is("no input", io, 0);
    is("UOI_TYPE", GetUserObjectInformationW(desk, UOI_TYPE, type, sizeof type, &n), 1);
    is("its type", wcscmp(type, L"Desktop"), 0);
    is("UOI_HEAPSIZE", GetUserObjectInformationW(desk, UOI_HEAPSIZE, &heap, sizeof heap, &n), 1);
    is("a heap", heap > 0, 1);
    n = 7;
    is("UOI_USER_SID", GetUserObjectInformationW(desk, UOI_USER_SID, type, sizeof type, &n), 1);
    is("no user", n, 0);

    fails("a new one needs DESKTOP_CREATEWINDOW", make_as(L"altdesk_x", GENERIC_READ), ERROR_NOT_ENOUGH_MEMORY);
    fails("no access at all", make_as(L"altdesk_x", 0), ERROR_NOT_ENOUGH_MEMORY);
    fails("no name", make_as(NULL, GENERIC_ALL), ERROR_INVALID_HANDLE);
    fails("an empty name", make_as(L"", GENERIC_ALL), ERROR_INVALID_HANDLE);
    fails("a path", make_as(L"a\\b", GENERIC_ALL), ERROR_BAD_PATHNAME);
    SetLastError(77);
    fails("a device", CreateDesktopW(L"altdesk_x", L"x", NULL, 0, GENERIC_ALL, NULL), ERROR_INVALID_PARAMETER);
    DEVMODEW mode = {.dmSize = sizeof mode};
    SetLastError(77);
    fails("a mode", CreateDesktopW(L"altdesk_x", NULL, &mode, 0, GENERIC_ALL, NULL), ERROR_INVALID_PARAMETER);
    SetLastError(77);
    fails("a flag that is none", CreateDesktopW(L"altdesk_x", NULL, NULL, 2, GENERIC_ALL, NULL), ERROR_INVALID_PARAMETER);

    HDESK second = CreateDesktopA("altdesk_second", NULL, NULL, DF_ALLOWOTHERACCOUNTHOOK, GENERIC_ALL, NULL);
    named("CreateDesktopA", second, L"altdesk_second");
    HDESK third = CreateDesktopExW(L"altdesk_third", NULL, NULL, 0, GENERIC_ALL, NULL, 512, NULL);
    named("CreateDesktopEx", third, L"altdesk_third");
    is("its UOI_HEAPSIZE", GetUserObjectInformationW(third, UOI_HEAPSIZE, &heap, sizeof heap, &n), 1);
    is("the heap asked for", heap, 512);
    listed = 0;
    is("EnumDesktops", EnumDesktopsW(station, each_name, 0), 1);
    is("the newest first", place(L"altdesk_third") == 0 && place(L"altdesk_second") == 1 && place(DESK) == 2, 1);
    CloseDesktop(second);
    CloseDesktop(third);

    is("back", SetProcessWindowStation(user_station), 1);
    fails("a desktop is its station's", open_as(DESK, GENERIC_READ), ERROR_FILE_NOT_FOUND);
    is("again", SetProcessWindowStation(station), 1);

    /* It lives as long as a handle does. */
    HANDLE copy = NULL;
    is("a copy", DuplicateHandle(GetCurrentProcess(), desk, GetCurrentProcess(), &copy, 0, FALSE, DUPLICATE_SAME_ACCESS), 1);
    is("CloseDesktop", CloseDesktop(desk) && CloseDesktop(same), 1);
    found = open_as(DESK, GENERIC_READ);
    is("still there", found != NULL, 1);
    SetLastError(77);
    is("CloseHandle is not for desktops", CloseHandle(found), 0);
    is("its error", GetLastError(), ERROR_INVALID_HANDLE);
    is("CloseDesktop is", CloseDesktop(found), 1);
    is("a copy is any handle", CloseHandle(copy), 1);
    fails("gone with its last handle", open_as(DESK, GENERIC_READ), ERROR_FILE_NOT_FOUND);
    listed = 0;
    EnumDesktopsW(station, each_name, 0);
    is("listed no more", place(DESK), (unsigned long)-1);
    is("back again", SetProcessWindowStation(user_station), 1);
}

/* ---- Their descriptors ---- */

/* A copy of this process's token at integrity level `level`, to act as. */
static HANDLE at_level(const WCHAR *level) {
    HANDLE own, copy;
    TOKEN_MANDATORY_LABEL label = {{NULL, SE_GROUP_INTEGRITY}};
    is("OpenProcessToken", OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &own), 1);
    is("DuplicateTokenEx", DuplicateTokenEx(own, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &copy), 1);
    is("a level", ConvertStringSidToSidW(level, &label.Label.Sid), 1);
    is("TokenIntegrityLevel", SetTokenInformation(copy, TokenIntegrityLevel, &label, sizeof label + GetLengthSid(label.Label.Sid)), 1);
    LocalFree(label.Label.Sid);
    CloseHandle(own);
    return copy;
}

static void security(void) {
    is("in the made station", SetProcessWindowStation(station), 1);
    HDESK desk = make_as(DESK, GENERIC_ALL);
    is("GetSecurityInfo of a new desktop", wcsstr(text_of(desk, 7), L"D:(A;;CCDC") != NULL, 1);
    ends("no label", text_of(desk, LABEL_SECURITY_INFORMATION), L"");

    /* It is closed to a lower level until its label says otherwise (an
     * open always asks to write objects), and the station lets that
     * level make no desktop; reading the station is another matter. */
    HANDLE low = at_level(L"S-1-16-0");
    is("as untrusted", SetThreadToken(NULL, low), 1);
    HDESK use = open_as(DESK, DESKTOP_READOBJECTS), made = make_as(L"altdesk_low", GENERIC_ALL);
    DWORD error = GetLastError();
    HWINSTA read = OpenWindowStationW(name_of(station), FALSE, MAXIMUM_ALLOWED);
    is("as oneself", SetThreadToken(NULL, NULL), 1);
    is("may not open it", use != NULL, 0);
    fails("may not make one", (SetLastError(error), made), ERROR_ACCESS_DENIED);
    is("may read the station", granted(read), 0x20363);
    CloseWindowStation(read);
    PSECURITY_DESCRIPTOR d = descriptor(L"S:(ML;;NW;;;S-1-16-0)");
    PACL label;
    BOOL present, defaulted;
    is("the label's list", GetSecurityDescriptorSacl(d, &present, &label, &defaulted), 1);
    is("SetSecurityInfo", SetSecurityInfo(desk, SE_WINDOW_OBJECT, LABEL_SECURITY_INFORMATION, NULL, NULL, NULL, label), 0);
    ends("the label", text_of(desk, LABEL_SECURITY_INFORMATION), L"(ML;;NW;;;S-1-16-0)");
    is("as untrusted", SetThreadToken(NULL, low), 1);
    use = open_as(DESK, DESKTOP_CREATEWINDOW);
    is("as oneself", SetThreadToken(NULL, NULL), 1);
    is("may make windows now", use != NULL, 1);
    CloseDesktop(use);
    CloseHandle(low);
    is("a station opened to read keeps its label",
       SetSecurityInfo(station, SE_WINDOW_OBJECT, LABEL_SECURITY_INFORMATION, NULL, NULL, NULL, label), ERROR_ACCESS_DENIED);
    LocalFree(d);
    CloseDesktop(desk);

    /* One given. */
    SECURITY_ATTRIBUTES given = {sizeof given, descriptor(L"D:(D;;WDWOSDLCDCSWRPWPCR;;;RC)(A;;GA;;;WD)(A;;GA;;;AC)S:(ML;;NW;;;LW)"), TRUE};
    desk = CreateDesktopW(DESK, NULL, NULL, 0, GENERIC_ALL, &given);
    ends("a list given", text_of(desk, DACL_SECURITY_INFORMATION),
         L"(D;;DCLCSWRPWPCRSDWDWO;;;RC)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;AC)");
    ends("a label given", text_of(desk, LABEL_SECURITY_INFORMATION), L"(ML;;NW;;;LW)");
    USEROBJECTFLAGS flags = {7, 7, 7};
    DWORD n;
    is("UOI_FLAGS", GetUserObjectInformationW(desk, UOI_FLAGS, &flags, sizeof flags, &n), 1);
    is("inheritable", flags.fInherit, 1);
    CloseDesktop(desk);
    LocalFree(given.lpSecurityDescriptor);

    /* One that lets its maker in only once. */
    given.lpSecurityDescriptor = descriptor(L"D:(A;;GA;;;SY)");
    desk = CreateDesktopW(DESK, NULL, NULL, 0, GENERIC_ALL, &given);
    is("made with all access", granted(desk), 0xf01ff);
    if (!elevated()) {
        fails("made again", make_as(DESK, GENERIC_ALL), ERROR_ACCESS_DENIED);
        fails("opened", open_as(DESK, DESKTOP_READOBJECTS), ERROR_ACCESS_DENIED);
    }
    CloseDesktop(desk);
    LocalFree(given.lpSecurityDescriptor);

    given.lpSecurityDescriptor = (void *)16;
    SetLastError(77);
    desk = CreateDesktopW(DESK, NULL, NULL, 0, GENERIC_ALL, &given);
    error = GetLastError();
    is("a descriptor that is none", desk != NULL, 0);
    /* WOW64 leaves the error as it was. */
    is("its error", error == ERROR_NOACCESS || sizeof(void *) == 4, 1);

    /* user32's own functions for it. */
    desk = make_as(DESK, GENERIC_ALL);
    SECURITY_INFORMATION list = DACL_SECURITY_INFORMATION;
    BYTE bytes[1024];
    DWORD need = 0;
    SetLastError(77);
    is("GetUserObjectSecurity's size", GetUserObjectSecurity(desk, &list, bytes, 0, &need), 0);
    is("too small", GetLastError(), ERROR_INSUFFICIENT_BUFFER);
    is("GetUserObjectSecurity", GetUserObjectSecurity(desk, &list, bytes, need, &need), 1);
    is("SetUserObjectSecurity", SetUserObjectSecurity(desk, &list, bytes), 1);
    CloseDesktop(desk);
    is("back", SetProcessWindowStation(user_station), 1);
}

/* ---- Windows on it ---- */

static LRESULT CALLBACK procedure(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
    return message == WM_USER ? 1000 + (LRESULT)wparam : DefWindowProcW(window, message, wparam, lparam);
}

static HWND window(const WCHAR *title, DWORD style) {
    return CreateWindowExW(0, L"altdesk_class", title, WS_OVERLAPPEDWINDOW | style, 10, 10, 200, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
}

static BOOL CALLBACK count(HWND window, LPARAM param) {
    WCHAR name[32] = L"";
    GetClassNameW(window, name, 32);
    ((int *)param)[0]++;
    ((int *)param)[1] += wcscmp(name, L"altdesk_class") == 0;
    return TRUE;
}

static HDESK thread_desk;
static HWND thread_window;
static HANDLE ready;

static DWORD WINAPI on_it(void *unused) {
    (void)unused;
    is("SetThreadDesktop", SetThreadDesktop(thread_desk), 1);
    is("the thread's", GetThreadDesktop(GetCurrentThreadId()) == thread_desk, 1);
    thread_window = window(THERE, WS_VISIBLE);
    is("a window there", thread_window != NULL, 1);
    is("nobody sees it", IsWindowVisible(thread_window), 0);
    int found[2] = {0, 0};
    is("EnumWindows there", EnumWindows(count, (LPARAM)found), 1);
    is("the desktop's only one", found[0] == 1 && found[1] == 1, 1);
    is("FindWindow finds it", FindWindowW(NULL, THERE) == thread_window, 1);
    is("and none of the user's", FindWindowW(L"altdesk_class", HERE) != NULL, 0);
    is("no foreground window", GetForegroundWindow() != NULL, 0);
    is("no shell", GetShellWindow() != NULL, 0);
    SetLastError(77);
    is("a thread with a window stays", SetThreadDesktop(thread_desk), 0);
    is("ERROR_BUSY", GetLastError(), ERROR_BUSY);
    SetEvent(ready);
    MSG message;
    while (GetMessageW(&message, NULL, 0, 0) > 0 && message.message != WM_APP) DispatchMessageW(&message);
    is("DestroyWindow", DestroyWindow(thread_window), 1);
    return 9;
}

static void windows(void) {
    WNDCLASSW class = {.lpfnWndProc = procedure, .hInstance = GetModuleHandleW(NULL), .lpszClassName = L"altdesk_class"};
    is("a class", RegisterClassW(&class) != 0, 1);
    HWND here = window(HERE, 0);
    is("a window on the user's desktop", here != NULL, 1);
    is("SetProcessWindowStation", SetProcessWindowStation(station), 1);
    thread_desk = make_as(DESK, GENERIC_ALL);
    is("a desktop", thread_desk != NULL, 1);
    is("back", SetProcessWindowStation(user_station), 1);
    ready = CreateEventW(NULL, FALSE, FALSE, NULL);
    DWORD tid, code = 0;
    HANDLE thread = CreateThread(NULL, 0, on_it, NULL, 0, &tid);
    is("the thread is there", WaitForSingleObject(ready, 20000), WAIT_OBJECT_0);

    int found[2] = {0, 0};
    EnumWindows(count, (LPARAM)found);
    is("EnumWindows here", found[1], 1);
    is("FindWindow here", FindWindowW(L"altdesk_class", THERE) != NULL, 0);
    is("but it is a window", IsWindow(thread_window), 1);
    found[0] = found[1] = 0;
    is("EnumDesktopWindows of the other", EnumDesktopWindows(thread_desk, count, (LPARAM)found), 1);
    is("its one", found[0] == 1 && found[1] == 1, 1);
    found[0] = found[1] = 0;
    is("EnumDesktopWindows of one's own", EnumDesktopWindows(NULL, count, (LPARAM)found), 1);
    is("the one here", found[1], 1);
    found[0] = found[1] = 0;
    is("EnumThreadWindows", EnumThreadWindows(tid, count, (LPARAM)found), 1);
    is("the thread's", found[0], 1);
    is("a message to it", (unsigned long)SendMessageW(thread_window, WM_USER, 7, 0), 1007);
    WCHAR title[32] = L"";
    GetWindowTextW(thread_window, title, 32);
    is("its title", wcscmp(title, THERE), 0);
    SetLastError(77);
    is("SetParent across", SetParent(thread_window, here) != NULL, 0);
    is("is refused", GetLastError(), ERROR_INVALID_PARAMETER);
    is("SetForegroundWindow", SetForegroundWindow(thread_window), 0);
    SetLastError(77);
    is("a desktop in use is not closed", CloseDesktop(thread_desk), 0);
    is("CloseDesktop's error", GetLastError(), ERROR_BUSY);
    SetLastError(77);
    is("nor by CloseHandle", CloseHandle(thread_desk), 0);
    is("CloseHandle's error", GetLastError(), ERROR_INVALID_HANDLE);
    is("a message to the thread", PostThreadMessageW(tid, WM_APP, 0, 0), 1);
    is("the thread ends", WaitForSingleObject(thread, 20000), WAIT_OBJECT_0);
    GetExitCodeThread(thread, &code);
    is("as it should", code, 9);
    is("then it is", CloseDesktop(thread_desk), 1);
    DestroyWindow(here);
}

/* ---- A child on it ---- */

static WCHAR told[8][300];
static HANDLE box;

/* What the child finds, in a section the parent reads. */
static int child(void) {
    WCHAR(*out)[300];
    HANDLE section = OpenFileMappingW(FILE_MAP_WRITE, FALSE, L"Local\\altdesk_box");
    out = MapViewOfFile(section, FILE_MAP_WRITE, 0, 0, 0);
    if (!out) return 90;
    lstrcpynW(out[0], name_of(GetProcessWindowStation()), 300);
    lstrcpynW(out[1], name_of(GetThreadDesktop(GetCurrentThreadId())), 300);
    SetLastError(77);
    HDESK input = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
    wsprintfW(out[2], L"%d %lu", input != NULL, input ? 0 : GetLastError());
    int found[2] = {0, 0};
    SetLastError(77);
    BOOL any = EnumWindows(count, (LPARAM)found);
    wsprintfW(out[3], L"%d %lu %d", any, GetLastError(), found[0]);
    HANDLE up = OpenEventW(EVENT_MODIFY_STATE, FALSE, L"Local\\altdesk_up");
    HANDLE go = OpenEventW(SYNCHRONIZE, FALSE, L"Local\\altdesk_go");
    SetEvent(up);
    WaitForSingleObject(go, 20000);
    lstrcpynW(out[4], name_of(GetThreadDesktop(GetCurrentThreadId())), 300);
    return 42;
}

/* Starts this program as a child on `where` (NULL: its parent's). */
static HANDLE start(const WCHAR *where) {
    WCHAR command[MAX_PATH + 16], path[MAX_PATH], desktop[600];
    STARTUPINFOW si = {.cb = sizeof si};
    PROCESS_INFORMATION pi;
    GetModuleFileNameW(NULL, path, MAX_PATH);
    wsprintfW(command, L"\"%ls\" child", path);
    if (where) {
        lstrcpynW(desktop, where, 600);
        si.lpDesktop = desktop;
    }
    is("CreateProcess", CreateProcessW(NULL, command, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), 1);
    CloseHandle(pi.hThread);
    return pi.hProcess;
}

static DWORD ended(HANDLE process) {
    DWORD code = 0;
    is("the child ends", WaitForSingleObject(process, 20000), WAIT_OBJECT_0);
    GetExitCodeProcess(process, &code);
    CloseHandle(process);
    return code;
}

static void told_is(const char *what, int i, const WCHAR *want) {
    WCHAR(*in)[300] = MapViewOfFile(box, FILE_MAP_READ, 0, 0, 0);
    checks++;
    if (wcscmp(in[i], want) != 0) {
        printf(NAME ": check %d (%s): got %ls, not %ls\n", checks, what, in[i], want);
        ExitProcess(checks);
    }
    UnmapViewOfFile(in);
}

static void children(void) {
    WCHAR where[600];
    box = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, sizeof told, L"Local\\altdesk_box");
    HANDLE up = CreateEventW(NULL, FALSE, FALSE, L"Local\\altdesk_up");
    HANDLE go = CreateEventW(NULL, FALSE, FALSE, L"Local\\altdesk_go");
    is("SetProcessWindowStation", SetProcessWindowStation(station), 1);
    HDESK desk = make_as(DESK, GENERIC_ALL);

    /* Named nowhere, it goes where its parent started. */
    HANDLE process = start(NULL);
    is("it is up", WaitForSingleObject(up, 20000), WAIT_OBJECT_0);
    SetEvent(go);
    is("its code", ended(process), 42);
    told_is("the parent's first station", 0, L"WinSta0");
    told_is("and desktop", 1, L"Default");

    wsprintfW(where, L"%ls\\%ls", name_of(station), DESK);
    process = start(where);
    is("it is up", WaitForSingleObject(up, 20000), WAIT_OBJECT_0);
    told_is("its station", 0, name_of(station));
    told_is("its desktop", 1, DESK);
    told_is("no input desktop there", 2, L"0 1");
    told_is("no windows", 3, L"0 77 0");
    is("CloseDesktop", CloseDesktop(desk), 1);
    desk = open_as(DESK, GENERIC_READ);
    is("the child keeps it", desk != NULL, 1);
    CloseDesktop(desk);
    SetEvent(go);
    is("its code", ended(process), 42);
    told_is("still its desktop", 4, DESK);
    fails("gone with the child", open_as(DESK, GENERIC_READ), ERROR_FILE_NOT_FOUND);

    /* Where it cannot be, it does not start. */
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    is("no such desktop", ended(start(L"WinSta0\\altdesk_none")), 0xc0000142);
    is("no such station", ended(start(L"altdesk_none\\Default")), 0xc0000142);
    if (!elevated()) {
        SECURITY_ATTRIBUTES none = {sizeof none, descriptor(L"D:(A;;GA;;;SY)"), FALSE};
        desk = CreateDesktopW(DESK, NULL, NULL, 0, GENERIC_ALL, &none);
        is("a desktop that is closed to it", ended(start(where)), 0xc0000142);
        CloseDesktop(desk);
        LocalFree(none.lpSecurityDescriptor);
    }
    is("back", SetProcessWindowStation(user_station), 1);
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    (void)argv;
    if (argc > 1) return child();
    stations();
    desktops();
    security();
    windows();
    children();
    is("CloseWindowStation", CloseWindowStation(station), 1);
    printf(NAME ": ok\n");
    return 0;
}
