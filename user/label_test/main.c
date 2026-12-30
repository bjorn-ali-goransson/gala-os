/* Mandatory integrity labels: setting an object's, and the one a new
 * object gets. The expected results are Windows 11's (24H2 and later).
 *
 * - Setting (NtSetSecurityObject, LABEL_SECURITY_INFORMATION) replaces the
 *   labels in the object's SACL with the given list's; its audit ACEs are
 *   not looked at. A list without a label leaves an empty one. A level
 *   above the setter's own is STATUS_INVALID_LABEL.
 * - A new object takes the label its descriptor gives (the first; above
 *   the maker's own level, or with anything but labels in the list, the
 *   call fails with ERROR_PRIVILEGE_NOT_HELD), else the one its directory
 *   or parent key passes on, else, made by a token below Medium, one of
 *   that token's level.
 * - So a Low program can open again what it made, and cannot write what
 *   a Medium one made.
 */
#define UNICODE
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <stdio.h>

#ifndef NAME
#define NAME "label_test"
#endif
#define LABEL LABEL_SECURITY_INFORMATION
#define OPEN L"D:(A;;GA;;;WD)"

typedef LONG(WINAPI *Set)(HANDLE, ULONG, PSECURITY_DESCRIPTOR);

static int checks;

static void is(const char *what, long long got, long long want) {
    checks++;
    if (got != want) {
        printf(NAME ": check %d (%s): got %#llx, not %#llx\n", checks, what, got, want);
        ExitProcess(checks);
    }
}

static PSECURITY_DESCRIPTOR descriptor(const WCHAR *text) {
    PSECURITY_DESCRIPTOR d = NULL;
    is("a descriptor", ConvertStringSecurityDescriptorToSecurityDescriptorW(text, 1, &d, NULL), 1);
    return d;
}

/* `object`'s label is `want` as text. */
static void labelled(const char *what, HANDLE object, const WCHAR *want) {
    BYTE d[1024];
    DWORD n;
    LPWSTR text = NULL;
    is(what, GetKernelObjectSecurity(object, LABEL, d, sizeof d, &n), 1);
    is(what, ConvertSecurityDescriptorToStringSecurityDescriptorW(d, 1, LABEL, &text, NULL), 1);
    checks++;
    if (wcscmp(text, want) != 0) {
        printf(NAME ": check %d (%s): got %ls, not %ls\n", checks, what, text, want);
        ExitProcess(checks);
    }
    LocalFree(text);
}

/* An impersonation token of ours at integrity level `sid`. */
static HANDLE at_level(const WCHAR *sid) {
    HANDLE own, copy;
    TOKEN_MANDATORY_LABEL label = {{NULL, SE_GROUP_INTEGRITY}};
    is("OpenProcessToken", OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &own), 1);
    is("DuplicateTokenEx", DuplicateTokenEx(own, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &copy), 1);
    is("a level", ConvertStringSidToSidW(sid, &label.Label.Sid), 1);
    is("TokenIntegrityLevel", SetTokenInformation(copy, TokenIntegrityLevel, &label, sizeof label + GetLengthSid(label.Label.Sid)), 1);
    LocalFree(label.Label.Sid);
    CloseHandle(own);
    return copy;
}

static HANDLE low, untrusted;

static void as(HANDLE token) { is("SetThreadToken", SetThreadToken(NULL, token), 1); }

/* An event with descriptor `text` (NULL: none), or 0 and the error. */
static HANDLE made(const WCHAR *text, const WCHAR *name) {
    SECURITY_ATTRIBUTES sa = {sizeof sa, text ? descriptor(text) : NULL, FALSE};
    HANDLE event = CreateEventW(&sa, FALSE, FALSE, name);
    DWORD error = GetLastError();
    LocalFree(sa.lpSecurityDescriptor);
    SetLastError(error);
    return event;
}

static void setting(void) {
    static const struct {
        const WCHAR *given;
        LONG status;
        const WCHAR *after;
    } SETS[] = {
        {L"S:(ML;;NW;;;LW)", 0, L"S:(ML;;NW;;;LW)"},
        {L"S:(ML;OICI;NWNR;;;S-1-16-0)", 0, L"S:(ML;OICI;NWNR;;;S-1-16-0)"},
        {L"S:(ML;;NW;;;ME)", 0, L"S:(ML;;NW;;;ME)"},
        {L"S:(ML;;NW;;;S-1-16-20480)", (LONG)0xc0000446, L"S:(ML;;NW;;;ME)"},
        {L"S:(ML;;NW;;;LW)(ML;;NR;;;ME)", 0, L"S:(ML;;NW;;;LW)(ML;;NR;;;ME)"},
        {L"S:(ML;;NW;;;LW)(AU;SA;GA;;;WD)", 0, L"S:(ML;;NW;;;LW)"},
        {L"S:(AU;SA;GA;;;WD)", 0, L"S:"},
        {L"S:P(ML;;NW;;;LW)", 0, L"S:P(ML;;NW;;;LW)"},
        {L"S:AI(ML;;NW;;;LW)", 0, L"S:(ML;;NW;;;LW)"},
        {L"S:", 0, L"S:"},
        {L"S:(ML;;NW;;;LW)", 0, L"S:(ML;;NW;;;LW)"},
        {OPEN, 0, L"S:"},
    };
    Set set = (Set)(void *)GetProcAddress(GetModuleHandleW(L"ntdll"), "NtSetSecurityObject");
    HANDLE event = made(OPEN, NULL), other;
    labelled("a new event", event, L"");
    for (int i = 0; i < (int)(sizeof SETS / sizeof *SETS); i++) {
        PSECURITY_DESCRIPTOR d = descriptor(SETS[i].given);
        is("NtSetSecurityObject", set(event, LABEL, d), SETS[i].status);
        labelled("what is set", event, SETS[i].after);
        LocalFree(d);
    }
    /* It takes WRITE_OWNER, and READ_CONTROL to read. */
    PSECURITY_DESCRIPTOR d = descriptor(L"S:(ML;;NW;;;LW)");
    is("a handle with WRITE_DAC", DuplicateHandle(GetCurrentProcess(), event, GetCurrentProcess(), &other, WRITE_DAC | READ_CONTROL, FALSE, 0), 1);
    is("cannot set it", SetKernelObjectSecurity(other, LABEL, d), 0);
    is("the error", GetLastError(), ERROR_ACCESS_DENIED);
    CloseHandle(other);
    is("a handle with WRITE_OWNER", DuplicateHandle(GetCurrentProcess(), event, GetCurrentProcess(), &other, WRITE_OWNER, FALSE, 0), 1);
    is("sets it", SetKernelObjectSecurity(other, LABEL, d), 1);
    BYTE b[256];
    DWORD n;
    is("cannot read it", GetKernelObjectSecurity(other, LABEL, b, sizeof b, &n), 0);
    CloseHandle(other);
    labelled("what it set", event, L"S:(ML;;NW;;;LW)");
    CloseHandle(event);
    LocalFree(d);
}

static void making(void) {
    static const struct {
        const WCHAR *given, *label;
    } GIVEN[] = {
        {L"S:(ML;;NW;;;LW)", L"S:AI(ML;;NW;;;LW)"},
        {L"S:(ML;OICI;NWNR;;;ME)", L"S:AI(ML;;NWNR;;;ME)"},
        {L"S:AR(ML;;NW;;;S-1-16-0)", L"S:AI(ML;;NW;;;S-1-16-0)"},
        {L"S:(ML;;NW;;;LW)(ML;;NR;;;ME)", L"S:AI(ML;;NW;;;LW)"},
        {L"S:(ML;;NW;;;S-1-16-20480)", NULL},
        {L"S:P(ML;;NW;;;LW)", NULL},
        {L"S:", NULL},
        {L"S:NO_ACCESS_CONTROL", NULL},
        {L"S:(AU;SA;GA;;;WD)", NULL},
        {L"S:(ML;;NW;;;LW)(AU;SA;GA;;;WD)", NULL},
    };
    for (int i = 0; i < (int)(sizeof GIVEN / sizeof *GIVEN); i++) {
        HANDLE event = made(GIVEN[i].given, NULL);
        DWORD error = GetLastError();
        is("made with a label", event != NULL, GIVEN[i].label != NULL);
        if (event == NULL) {
            is("the error", error, ERROR_PRIVILEGE_NOT_HELD);
            continue;
        }
        labelled("the label given", event, GIVEN[i].label);
        CloseHandle(event);
    }

    /* By a Low token. */
    as(low);
    HANDLE event = made(OPEN, NULL), none = made(NULL, NULL), above = made(L"S:(ML;;NW;;;ME)", NULL);
    DWORD error = GetLastError();
    HANDLE named = made(NULL, L"label_test_low"), again = OpenEventW(EVENT_MODIFY_STATE, FALSE, L"label_test_low");
    as(NULL);
    labelled("made by Low", event, L"S:(ML;;NW;;;LW)");
    labelled("made by Low without a descriptor", none, L"");
    is("Low makes nothing Medium", above != NULL, 0);
    is("the error", error, ERROR_PRIVILEGE_NOT_HELD);
    labelled("a named one made by Low", named, L"S:(ML;;NW;;;LW)");
    is("Low opens it again", again != NULL, 1);
    CloseHandle(event);
    CloseHandle(none);
    CloseHandle(named);
    CloseHandle(again);
    as(untrusted);
    event = made(OPEN, NULL);
    as(NULL);
    labelled("made by Untrusted", event, L"S:(ML;;NW;;;S-1-16-0)");
    CloseHandle(event);

    /* A Medium one is closed to Low, until it is labelled Low. */
    named = made(OPEN, L"label_test_medium");
    as(low);
    HANDLE write = OpenEventW(EVENT_MODIFY_STATE, FALSE, L"label_test_medium"), read = OpenEventW(SYNCHRONIZE, FALSE, L"label_test_medium");
    as(NULL);
    is("Low may not write it", write != NULL, 0);
    is("but wait for it", read != NULL, 1);
    CloseHandle(read);
    PSECURITY_DESCRIPTOR d = descriptor(L"S:(ML;;NW;;;LW)");
    is("SetKernelObjectSecurity", SetKernelObjectSecurity(named, LABEL, d), 1);
    LocalFree(d);
    as(low);
    write = OpenEventW(EVENT_MODIFY_STATE, FALSE, L"label_test_medium");
    as(NULL);
    is("Low may write it now", write != NULL, 1);
    CloseHandle(write);
    CloseHandle(named);
}

static WCHAR folder[MAX_PATH + 32];

static HANDLE file(const WCHAR *name, DWORD how, DWORD flags) {
    WCHAR path[MAX_PATH + 64];
    lstrcpyW(path, folder);
    lstrcatW(path, name);
    if (flags == FILE_FLAG_BACKUP_SEMANTICS && how == CREATE_NEW) {
        is("CreateDirectory", CreateDirectoryW(path, NULL), 1);
        how = OPEN_EXISTING;
    }
    HANDLE f = CreateFileW(path, READ_CONTROL | WRITE_OWNER | DELETE, 7, NULL, how, flags, NULL);
    is("CreateFile", f != INVALID_HANDLE_VALUE, 1);
    return f;
}

static void gone(const WCHAR *name, HANDLE f) {
    WCHAR path[MAX_PATH + 64];
    CloseHandle(f);
    lstrcpyW(path, folder);
    lstrcatW(path, name);
    is("removed", GetFileAttributesW(path) & FILE_ATTRIBUTE_DIRECTORY ? RemoveDirectoryW(path) : DeleteFileW(path), 1);
}

static void inheriting(void) {
    /* What a directory's label (`given`) passes to a file and to a
     * directory in it, made by us and by Low; NULL: not tried. */
    static const struct {
        const WCHAR *given, *file, *directory, *low_file;
    } PASSED[] = {
        {L"S:(ML;OICI;NW;;;LW)", L"S:AI(ML;ID;NW;;;LW)", L"S:AI(ML;OICIID;NW;;;LW)", L"S:AI(ML;ID;NW;;;LW)"},
        {L"S:(ML;OI;NW;;;LW)", L"S:AI(ML;ID;NW;;;LW)", L"S:AI(ML;OIIOID;NW;;;LW)", L"S:AI(ML;ID;NW;;;LW)"},
        {L"S:(ML;OICINP;NW;;;LW)", L"S:AI(ML;ID;NW;;;LW)", NULL, L"S:AI(ML;ID;NW;;;LW)"},
        {L"S:(ML;OICI;NWNR;;;ME)", L"S:AI(ML;ID;NWNR;;;ME)", NULL, NULL},
        {L"S:(ML;;NW;;;LW)", L"", L"", L"S:(ML;;NW;;;LW)"},
    };
    GetTempPathW(MAX_PATH, folder);
    lstrcatW(folder, L"gala_label_test\\");
    RemoveDirectoryW(folder);
    is("CreateDirectory", CreateDirectoryW(folder, NULL), 1);
    HANDLE dir = file(L"", OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS);
    for (int i = 0; i < (int)(sizeof PASSED / sizeof *PASSED); i++) {
        PSECURITY_DESCRIPTOR d = descriptor(PASSED[i].given);
        is("the directory's label", SetKernelObjectSecurity(dir, LABEL, d), 1);
        LocalFree(d);
        labelled("the directory's label", dir, PASSED[i].given);
        HANDLE f = file(L"f.txt", CREATE_NEW, 0);
        labelled("a file in it", f, PASSED[i].file);
        gone(L"f.txt", f);
        if (PASSED[i].directory) {
            f = file(L"d", CREATE_NEW, FILE_FLAG_BACKUP_SEMANTICS);
            labelled("a directory in it", f, PASSED[i].directory);
            gone(L"d", f);
        }
        if (PASSED[i].low_file) {
            as(low);
            f = file(L"low.txt", CREATE_NEW, 0);
            as(NULL);
            labelled("a file Low made in it", f, PASSED[i].low_file);
            gone(L"low.txt", f);
        }
    }
    CloseHandle(dir);
    is("RemoveDirectory", RemoveDirectoryW(folder), 1);

    HKEY key, sub;
    is("RegCreateKeyEx", RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\gala_label_test", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &key, NULL), 0);
    PSECURITY_DESCRIPTOR d = descriptor(L"S:(ML;OICI;NW;;;LW)");
    is("RegSetKeySecurity", RegSetKeySecurity(key, LABEL, d), 0);
    LocalFree(d);
    as(low);
    LONG r = RegCreateKeyExW(key, L"sub", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &sub, NULL);
    as(NULL);
    is("a key Low makes in it", r, 0);
    labelled("a key's label", sub, L"S:AI(ML;OICIID;NW;;;LW)");
    RegDeleteKeyW(key, L"sub");
    RegCloseKey(sub);
    RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\gala_label_test");
    RegCloseKey(key);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    low = at_level(L"LW");
    untrusted = at_level(L"S-1-16-0");
    setting();
    making();
    inheriting();
    printf(NAME ": ok\n");
    return 0;
}
