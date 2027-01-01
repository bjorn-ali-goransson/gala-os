/* The Win32 functions Chromium's installer (mini_installer.exe, setup.exe)
 * calls that gala lacked, with the results of real Windows (measured on
 * Windows 11 with this program):
 *
 * - EnumResourceTypesW, EnumResourceNamesW, EnumResourceLanguagesW (and the
 *   Ex forms) over this program's own resources: named entries first, both
 *   kinds ascending; a name upper-case as the resource compiler wrote it, an
 *   id as MAKEINTRESOURCE; the callback's type is the caller's own pointer
 *   ("b7" for a type B7, "#10" for RT_RCDATA). TRUE at the end; a callback
 *   that returns FALSE ends it: FALSE, ERROR_RESOURCE_ENUM_USER_STOP. No
 *   such type: ERROR_RESOURCE_TYPE_NOT_FOUND. No callback: ERROR_NOACCESS.
 * - propsys: InitPropVariantFromCLSID (VT_CLSID, a copy of its own, the
 *   reserved words untouched), InitPropVariantFromStringVector (VT_VECTOR |
 *   VT_LPWSTR; an array for no strings too), PSCreateMemoryPropertyStore:
 *   empty at first, GetAt past the end E_INVALIDARG, an absent property
 *   VT_EMPTY, a set one read back as a copy, set to VT_EMPTY it still
 *   counts; IUnknown, IPropertyStore and IAgileObject answered.
 * - CreateProcessWithTokenW without SeImpersonatePrivilege is
 *   ERROR_PRIVILEGE_NOT_HELD.
 * - WaitNamedPipeW: ERROR_FILE_NOT_FOUND without such a pipe, at once with
 *   an instance that listens, ERROR_SEM_TIMEOUT when none came in time (its
 *   own default time for 0), and it returns when the busy instance listens
 *   again, or with ERROR_FILE_NOT_FOUND when it goes; a name that is no
 *   pipe's is ERROR_BAD_PATHNAME.
 * - GetNamedPipeInfo of both ends, of CreatePipe's and of a message pipe
 *   without a limit of instances: the sizes as asked for, 0 included.
 *   GetNamedPipeClientProcessId (ERROR_NOT_FOUND without a client) and
 *   GetNamedPipeServerProcessId.
 *
 * Prints "browser_setup_test: ok" or exits with the number of the failing
 * check. */
#define _WIN32_WINNT 0x0a00
#include <windows.h>
#include <initguid.h>
#include <propsys.h>
#include <propvarutil.h>
#include <propkey.h>
#include <stdio.h>
#include <string.h>

#ifndef ERROR_RESOURCE_ENUM_USER_STOP
#define ERROR_RESOURCE_ENUM_USER_STOP 15106
#endif

static int check;
#define CHECK(cond) do { check++; if (!(cond)) { printf("browser_setup_test: check %d (line %d) failed: error %lu, listed '%ls'\n", check, __LINE__, GetLastError(), listed); fflush(stdout); ExitProcess(check); } } while (0)

/* What a listing gave, "B7:ONE B7:#7 ...", and when to stop it. */
static WCHAR listed[512];
static int stop_at;
static const void *own_type;
static int same_type;

static int add(LPCWSTR a, LPCWSTR b) {
    WCHAR part[64];
    int n = 0;
    LPCWSTR both[2] = {a, b};
    for (int i = 0; i < 2; i++) {
        if (both[i] == (LPCWSTR)-1) continue;
        if (i) part[n++] = ':';
        if (IS_INTRESOURCE(both[i])) n += swprintf(part + n, 32, L"#%d", (int)(ULONG_PTR)both[i]);
        else n += swprintf(part + n, 32, L"%ls", both[i]);
    }
    part[n] = 0;
    if (listed[0]) wcscat(listed, L" ");
    wcscat(listed, part);
    return !(stop_at && --stop_at == 0);
}

static BOOL CALLBACK on_type(HMODULE m, LPWSTR t, LONG_PTR p) {
    return p == 5 && add(t, (LPCWSTR)-1);
}

static BOOL CALLBACK on_name(HMODULE m, LPCWSTR t, LPWSTR n, LONG_PTR p) {
    same_type &= (const void *)t == own_type;
    return p == 6 && add(t, n);
}

static BOOL CALLBACK on_language(HMODULE m, LPCWSTR t, LPCWSTR n, WORD l, LONG_PTR p) {
    return p == 7 && add((LPCWSTR)(ULONG_PTR)l, (LPCWSTR)-1);
}

/* A listing of the names of `type`: what it returned. */
static BOOL names(LPCWSTR type) {
    listed[0] = 0;
    own_type = type;
    same_type = 1;
    SetLastError(777);
    return EnumResourceNamesW(NULL, type, on_name, 6);
}

static void resources(void) {
    static const WCHAR all[] = L"B7:ALPHA B7:ONE B7:TWO B7:#7";
    CHECK(names(L"B7") && !wcscmp(listed, all) && same_type);
    CHECK(names(L"b7") && !wcscmp(listed, L"b7:ALPHA b7:ONE b7:TWO b7:#7") && same_type);
    CHECK(names((LPCWSTR)RT_RCDATA) && !wcscmp(listed, L"#10:#3 #10:#5") && same_type);
    CHECK(names(L"#10") && !wcscmp(listed, L"#10:#3 #10:#5") && same_type);
    CHECK(!names(L"NONE") && GetLastError() == ERROR_RESOURCE_TYPE_NOT_FOUND && !listed[0]);
    stop_at = 2;
    CHECK(!names(L"B7") && GetLastError() == ERROR_RESOURCE_ENUM_USER_STOP);
    CHECK(!wcscmp(listed, L"B7:ALPHA B7:ONE"));
    SetLastError(777);
    CHECK(!EnumResourceNamesW(NULL, L"B7", NULL, 0) && GetLastError() == ERROR_NOACCESS);
    listed[0] = 0;
    CHECK(EnumResourceNamesExW(NULL, L"B7", on_name, 6, RESOURCE_ENUM_LN, 0) && !wcscmp(listed, all));

    listed[0] = 0;
    CHECK(EnumResourceTypesW(NULL, on_type, 5) && !wcscmp(listed, L"B7 BL #10"));
    listed[0] = 0;
    CHECK(EnumResourceTypesExW(NULL, on_type, 5, RESOURCE_ENUM_LN, 0) && !wcscmp(listed, L"B7 BL #10"));
    listed[0] = 0;
    stop_at = 1;
    CHECK(!EnumResourceTypesW(NULL, on_type, 5) && GetLastError() == ERROR_RESOURCE_ENUM_USER_STOP);
    CHECK(!wcscmp(listed, L"B7"));

    listed[0] = 0;
    CHECK(EnumResourceLanguagesW(NULL, L"B7", L"TWO", on_language, 7) && !wcscmp(listed, L"#1033"));
    listed[0] = 0;
    stop_at = 1;
    CHECK(!EnumResourceLanguagesW(NULL, L"B7", L"TWO", on_language, 7));
    CHECK(GetLastError() == ERROR_RESOURCE_ENUM_USER_STOP);
    listed[0] = 0;

    /* The archive as mini_installer.exe takes it. */
    HRSRC found = FindResourceW(NULL, L"ONE", L"B7");
    CHECK(found && SizeofResource(NULL, found) == 3);
    CHECK(!memcmp(LockResource(LoadResource(NULL, found)), "one", 3));
}

static void properties(void) {
    HMODULE dll = LoadLibraryA("propsys.dll");
    CHECK(dll != NULL);
    HRESULT (WINAPI *from_clsid)(REFCLSID, PROPVARIANT *) = (void *)GetProcAddress(dll, "InitPropVariantFromCLSID");
    HRESULT (WINAPI *from_strings)(PCWSTR *, ULONG, PROPVARIANT *) =
        (void *)GetProcAddress(dll, "InitPropVariantFromStringVector");
    HRESULT (WINAPI *in_memory)(REFIID, void **) = (void *)GetProcAddress(dll, "PSCreateMemoryPropertyStore");
    CHECK(from_clsid && from_strings && in_memory);

    GUID id = {0x12345678, 1, 2, {3, 4, 5, 6, 7, 8, 9, 10}};
    PROPVARIANT v;
    memset(&v, 0xcc, sizeof v);
    CHECK(from_clsid(&id, &v) == S_OK && v.vt == VT_CLSID && v.wReserved1 == 0xcccc);
    CHECK(v.puuid != &id && !memcmp(v.puuid, &id, sizeof id));
    CHECK(PropVariantClear(&v) == S_OK && v.vt == VT_EMPTY);

    PCWSTR strings[] = {L"one", L"", L"three"};
    CHECK(from_strings(strings, 3, &v) == S_OK && v.vt == (VT_VECTOR | VT_LPWSTR) && v.calpwstr.cElems == 3);
    CHECK(!wcscmp(v.calpwstr.pElems[0], L"one") && !v.calpwstr.pElems[1][0] && !wcscmp(v.calpwstr.pElems[2], L"three"));
    CHECK(v.calpwstr.pElems[0] != strings[0]);
    PropVariantClear(&v);
    CHECK(from_strings(NULL, 0, &v) == S_OK && v.calpwstr.cElems == 0 && v.calpwstr.pElems != NULL);
    PropVariantClear(&v);

    IPropertyStore *s = NULL;
    PROPERTYKEY key;
    DWORD count = 9;
    CHECK(in_memory(&IID_IPropertyStore, (void **)&s) == S_OK && s);
    CHECK(s->lpVtbl->GetCount(s, &count) == S_OK && count == 0);
    CHECK(s->lpVtbl->GetAt(s, 0, &key) == E_INVALIDARG);
    memset(&v, 0xcc, sizeof v);
    CHECK(s->lpVtbl->GetValue(s, &PKEY_AppUserModel_ID, &v) == S_OK && v.vt == VT_EMPTY);
    WCHAR app[] = L"gala.test";
    v.vt = VT_LPWSTR;
    v.pwszVal = app;
    CHECK(s->lpVtbl->SetValue(s, &PKEY_AppUserModel_ID, &v) == S_OK);
    app[0] = 'G';
    CHECK(s->lpVtbl->GetValue(s, &PKEY_AppUserModel_ID, &v) == S_OK && v.vt == VT_LPWSTR);
    CHECK(!wcscmp(v.pwszVal, L"gala.test"));
    PropVariantClear(&v);
    CHECK(from_clsid(&id, &v) == S_OK);
    CHECK(s->lpVtbl->SetValue(s, &PKEY_AppUserModel_ToastActivatorCLSID, &v) == S_OK);
    PropVariantClear(&v);
    CHECK(s->lpVtbl->GetCount(s, &count) == S_OK && count == 2);
    /* Both, in an order the documentation does not give. */
    DWORD seen = 0;
    for (DWORD i = 0; i < 2; i++) {
        CHECK(s->lpVtbl->GetAt(s, i, &key) == S_OK && !memcmp(&key.fmtid, &PKEY_AppUserModel_ID.fmtid, 16));
        seen += key.pid;
    }
    CHECK(seen == PKEY_AppUserModel_ID.pid + PKEY_AppUserModel_ToastActivatorCLSID.pid);
    CHECK(s->lpVtbl->GetValue(s, &PKEY_AppUserModel_ToastActivatorCLSID, &v) == S_OK && v.vt == VT_CLSID);
    CHECK(!memcmp(v.puuid, &id, sizeof id));
    PropVariantClear(&v);
    CHECK(s->lpVtbl->SetValue(s, &PKEY_AppUserModel_ID, &v) == S_OK);
    CHECK(s->lpVtbl->GetValue(s, &PKEY_AppUserModel_ID, &v) == S_OK && v.vt == VT_EMPTY);
    CHECK(s->lpVtbl->GetCount(s, &count) == S_OK && count == 2);
    CHECK(s->lpVtbl->Commit(s) == S_OK);
    IUnknown *same = NULL, *agile = NULL;
    CHECK(s->lpVtbl->QueryInterface(s, &IID_IUnknown, (void **)&same) == S_OK && same);
    static const GUID iid_agile = {0x94ea2b94, 0xe9cc, 0x49e0, {0xc0, 0xff, 0xee, 0x64, 0xca, 0x8f, 0x5b, 0x90}};
    CHECK(s->lpVtbl->QueryInterface(s, &iid_agile, (void **)&agile) == S_OK && agile);
    same->lpVtbl->Release(same);
    agile->lpVtbl->Release(agile);
    CHECK(s->lpVtbl->Release(s) == 0);
}

/* Whether this process's token has SeImpersonatePrivilege (an
 * administrator's has). */
static int may_impersonate(HANDLE token) {
    static BYTE buffer[4096];
    DWORD n;
    LUID want;
    if (!LookupPrivilegeValueA(NULL, "SeImpersonatePrivilege", &want)) return 0;
    if (!GetTokenInformation(token, TokenPrivileges, buffer, sizeof buffer, &n)) return 0;
    TOKEN_PRIVILEGES *p = (void *)buffer;
    for (DWORD i = 0; i < p->PrivilegeCount; i++)
        if (p->Privileges[i].Luid.LowPart == want.LowPart) return 1;
    return 0;
}

static void with_token(void) {
    HANDLE token, copy;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY, &token));
    CHECK(DuplicateTokenEx(token, MAXIMUM_ALLOWED, NULL, SecurityImpersonation, TokenPrimary, &copy));
    if (!may_impersonate(token)) {
        STARTUPINFOW si = {sizeof si};
        PROCESS_INFORMATION pi = {0};
        WCHAR line[] = L"browser_setup_test.exe child";
        SetLastError(777);
        CHECK(!CreateProcessWithTokenW(copy, 0, NULL, line, 0, NULL, NULL, &si, &pi));
        CHECK(GetLastError() == ERROR_PRIVILEGE_NOT_HELD);
    }
    CloseHandle(copy);
    CloseHandle(token);
}

static HANDLE server;

/* Lets the waiting thread wait, then has the instance listen again. */
static DWORD WINAPI listen_again(void *unused) {
    Sleep(60);
    DisconnectNamedPipe(server);
    ConnectNamedPipe(server, NULL);
    return 0;
}

/* Closes the instance while someone waits for it. */
static DWORD WINAPI go(void *unused) {
    Sleep(60);
    CloseHandle(server);
    return 0;
}

/* GetNamedPipeInfo's four answers. */
static int info_is(HANDLE pipe, DWORD flags, DWORD out, DWORD in, DWORD most) {
    DWORD f = 99, o = 99, i = 99, m = 99;
    return GetNamedPipeInfo(pipe, &f, &o, &i, &m) && f == flags && o == out && i == in && m == most;
}

static void pipes(void) {
    static const WCHAR name[] = L"\\\\.\\pipe\\gala-browser-setup-test";
    SetLastError(777);
    CHECK(!WaitNamedPipeW(name, 1) && GetLastError() == ERROR_FILE_NOT_FOUND);
    CHECK(!WaitNamedPipeW(L"gala-browser-setup-test", 1) && GetLastError() == ERROR_BAD_PATHNAME);
    server = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 1, 512, 1024, 50, NULL);
    CHECK(server != INVALID_HANDLE_VALUE);
    CHECK(WaitNamedPipeW(name, 1));
    ULONG id = 5;
    CHECK(!GetNamedPipeClientProcessId(server, &id) && GetLastError() == ERROR_NOT_FOUND && id == 5);
    HANDLE client = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(client != INVALID_HANDLE_VALUE);
    CHECK(CreateFileW(name, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE);
    CHECK(GetLastError() == ERROR_PIPE_BUSY);

    DWORD flags;
    CHECK(info_is(server, PIPE_SERVER_END | PIPE_TYPE_BYTE, 512, 1024, 1));
    CHECK(info_is(client, PIPE_CLIENT_END | PIPE_TYPE_BYTE, 512, 1024, 1));
    CHECK(GetNamedPipeInfo(client, &flags, NULL, NULL, NULL) && flags == PIPE_CLIENT_END);
    id = 0;
    CHECK(GetNamedPipeClientProcessId(server, &id) && id == GetCurrentProcessId());
    id = 0;
    CHECK(GetNamedPipeServerProcessId(client, &id) && id == GetCurrentProcessId());

    ULONGLONG from = GetTickCount64();
    SetLastError(777);
    CHECK(!WaitNamedPipeW(name, 100) && GetLastError() == ERROR_SEM_TIMEOUT);
    CHECK(GetTickCount64() - from >= 80);
    from = GetTickCount64();
    CHECK(!WaitNamedPipeW(name, NMPWAIT_USE_DEFAULT_WAIT) && GetLastError() == ERROR_SEM_TIMEOUT);
    CHECK(GetTickCount64() - from >= 30);
    HANDLE thread = CreateThread(NULL, 0, listen_again, NULL, 0, NULL);
    CHECK(WaitNamedPipeW(name, NMPWAIT_WAIT_FOREVER));
    CloseHandle(client);
    client = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(client != INVALID_HANDLE_VALUE);
    CHECK(WaitForSingleObject(thread, 10000) == WAIT_OBJECT_0);
    CloseHandle(thread);
    CHECK(DisconnectNamedPipe(server));
    CHECK(!GetNamedPipeClientProcessId(server, &id) && GetLastError() == ERROR_NOT_FOUND);
    CloseHandle(client);
    thread = CreateThread(NULL, 0, go, NULL, 0, NULL);
    SetLastError(777);
    CHECK(!WaitNamedPipeW(name, 5000) && GetLastError() == ERROR_FILE_NOT_FOUND);
    CHECK(WaitForSingleObject(thread, 10000) == WAIT_OBJECT_0);
    CloseHandle(thread);

    server = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE,
                              PIPE_UNLIMITED_INSTANCES, 0, 70000, 0, NULL);
    CHECK(server != INVALID_HANDLE_VALUE);
    CHECK(info_is(server, PIPE_SERVER_END | PIPE_TYPE_MESSAGE, 0, 70000, PIPE_UNLIMITED_INSTANCES));
    CloseHandle(server);
    HANDLE read_end, write_end;
    CHECK(CreatePipe(&read_end, &write_end, NULL, 0));
    CHECK(info_is(read_end, PIPE_SERVER_END, 4096, 4096, 1));
    CHECK(info_is(write_end, PIPE_CLIENT_END, 4096, 4096, 1));
    CloseHandle(read_end);
    CloseHandle(write_end);

    /* Not a pipe. */
    WCHAR self[MAX_PATH];
    CHECK(GetModuleFileNameW(NULL, self, MAX_PATH) > 0);
    HANDLE file = CreateFileW(self, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(file != INVALID_HANDLE_VALUE);
    CHECK(!GetNamedPipeInfo(file, &flags, NULL, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!GetNamedPipeServerProcessId(file, &id) && GetLastError() == ERROR_INVALID_FUNCTION);
    CloseHandle(file);
}

int main(int argc, char **argv) {
    if (argc > 1) return 7;
    resources();
    properties();
    with_token();
    pipes();
    printf("browser_setup_test: ok\n");
    return 0;
}
