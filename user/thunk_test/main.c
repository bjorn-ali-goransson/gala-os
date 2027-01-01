/* ntdll's system call stubs, as a program that puts itself before them needs
 * them: Chromium's sandbox reads the stub of a service in the child it just
 * started, compares it with the layouts Windows has had (its published
 * source, sandbox/win/src/service_resolver_64.cc), keeps a copy that still
 * calls the service and writes a jump over the original. A stub that looks
 * different ends the start of the child. The expected values are Windows
 * 11's; x64 only, as an x86 program's stubs are other code.
 *
 * Prints every check that differs, then "thunk_test: ok (N checks)" or how
 * many differ. build.sh builds it with mingw. */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef LONG(NTAPI *CloseHandleOf)(HANDLE);

/* mov r10, rcx; mov eax, <number>; test byte [SharedUserData.SystemCall], 1;
 * jne to the interrupt; syscall; ret; int 2e; ret */
static const BYTE layout[24] = {
    0x4c, 0x8b, 0xd1, 0xb8, 0, 0, 0, 0, 0xf6, 0x04, 0x25, 0x08, 0x03, 0xfe, 0x7f, 0x01, 0x75, 0x03, 0x0f, 0x05, 0xc3, 0xcd, 0x2e, 0xc3,
};

/* What the sandbox puts itself before, and what the test calls. */
static const char *const services[] = {
    "NtCreateFile", "NtOpenFile", "NtQueryAttributesFile", "NtQueryFullAttributesFile", "NtSetInformationFile", "NtMapViewOfSection",
    "NtUnmapViewOfSection", "NtCreateSection", "NtOpenSection", "NtOpenThread", "NtOpenProcess", "NtOpenProcessToken", "NtOpenProcessTokenEx",
    "NtOpenThreadToken", "NtOpenThreadTokenEx", "NtSetInformationThread", "NtImpersonateAnonymousToken", "NtCreateKey", "NtOpenKey", "NtOpenKeyEx",
    "NtCreateEvent", "NtOpenEvent", "NtClose", "NtYieldExecution", "NtContinue", "NtTerminateProcess", "NtDuplicateObject", "NtProtectVirtualMemory",
    "NtQueryVirtualMemory", "NtAllocateVirtualMemory", "NtReadVirtualMemory", "NtWriteVirtualMemory", "NtQueryInformationProcess",
};

static int checks, differ;

static void is(const char *what, const char *which, unsigned long long got, unsigned long long want) {
    checks++;
    if (got == want) return;
    differ++;
    printf("thunk_test: check %d (%s %s): got %#llx, not %#llx\n", checks, what, which, got, want);
}

/* Whether the code is a stub, whatever its number. */
static BOOL is_stub(const BYTE *code) {
    return !memcmp(code, layout, 4) && !memcmp(code + 8, layout + 8, sizeof layout - 8);
}

static void *service(const char *name) {
    return (void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), name);
}

#define REPLACED 0x1234567

/* Started suspended, with NtClose's stub replaced meanwhile: 1 if it was,
 * and 2 more if the copy at the address given still closes. */
static int child(const char *copy) {
    CloseHandleOf replaced = (CloseHandleOf)service("NtClose"), kept = (CloseHandleOf)strtoull(copy, NULL, 16);
    HANDLE event = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD flags;
    int found = replaced(event) == REPLACED && GetHandleInformation(event, &flags);
    if (kept(event) == 0 && !GetHandleInformation(event, &flags)) found |= 2;
    return found;
}

static void in_a_child(void) {
    /* mov rax, <the replacement>; jmp rax, as the sandbox writes it; and
     * the replacement: mov eax, REPLACED; ret. */
    BYTE jump[12] = { 0x48, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xe0 }, code[24], instead[6] = { 0xb8, 0x67, 0x45, 0x23, 0x01, 0xc3 };
    char self[MAX_PATH], line[MAX_PATH + 40];
    STARTUPINFOA si = { .cb = sizeof si };
    PROCESS_INFORMATION p;
    SIZE_T n = 0;
    DWORD old, status = 0;
    BYTE *stub = service("NtClose");
    GetModuleFileNameA(NULL, self, MAX_PATH);
    /* The address of the copy is only known once there is a process: it is
     * asked for at one that is free in any. */
    BYTE *there = (BYTE *)0x510000000;
    snprintf(line, sizeof line, "\"%s\" %llx", self, (unsigned long long)(ULONG_PTR)there);
    BOOL started = CreateProcessA(self, line, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &p);
    is("a child", "", started, 1);
    if (!started) return;
    is("room in it", "", (ULONG_PTR)VirtualAllocEx(p.hProcess, there, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE), (ULONG_PTR)there);
    is("its stub", "NtClose", ReadProcessMemory(p.hProcess, stub, code, sizeof code, &n) && n == sizeof code && is_stub(code), 1);
    is("a copy", "NtClose", WriteProcessMemory(p.hProcess, there, code, sizeof code, &n), 1);
    is("the replacement", "", WriteProcessMemory(p.hProcess, there + 64, instead, sizeof instead, &n), 1);
    ULONG_PTR to = (ULONG_PTR)(there + 64);
    memcpy(jump + 2, &to, 8);
    is("writable", "", VirtualProtectEx(p.hProcess, stub, sizeof jump, PAGE_EXECUTE_WRITECOPY, &old), 1);
    is("as it was", "", old, PAGE_EXECUTE_READ);
    is("a jump over the stub", "NtClose", WriteProcessMemory(p.hProcess, stub, jump, sizeof jump, &n), 1);
    is("no longer writable", "", VirtualProtectEx(p.hProcess, stub, sizeof jump, old, &old), 1);
    ResumeThread(p.hThread);
    is("it ends", "", WaitForSingleObject(p.hProcess, 30000), WAIT_OBJECT_0);
    GetExitCodeProcess(p.hProcess, &status);
    is("what it found", "", status, 3);
    is("the stub here", "NtClose", is_stub(stub), 1);
    TerminateProcess(p.hProcess, 0);
    CloseHandle(p.hProcess);
    CloseHandle(p.hThread);
}

int main(int argc, char **argv) {
    if (argc > 1) return child(argv[1]);
    for (size_t i = 0; i < ARRAYSIZE(services); i++) {
        BYTE *code = service(services[i]);
        is("there is", services[i], code != NULL, 1);
        if (!code) continue;
        is("the stub of", services[i], is_stub(code), 1);
        is("where it starts,", services[i], (ULONG_PTR)code % 16, 0);
    }
    is("how services are called", "", *(volatile DWORD *)0x7ffe0308, 0);

    /* A copy elsewhere is as good as the stub. */
    BYTE *copy = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    memcpy(copy, service("NtClose"), sizeof layout);
    HANDLE event = CreateEventW(NULL, TRUE, FALSE, NULL);
    is("a copy closes", "", (DWORD)((CloseHandleOf)copy)(event), 0);
    is("and says what is closed", "", (DWORD)((CloseHandleOf)copy)(event), 0xc0000008);
    in_a_child();
    if (differ) printf("thunk_test: %d of %d checks differ\n", differ, checks);
    else printf("thunk_test: ok (%d checks)\n", checks);
    return differ != 0;
}
