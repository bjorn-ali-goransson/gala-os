/* msvcrt functions as real Windows' msvcrt.dll behaves (documented
 * behaviour only): sscanf, _vsnprintf measuring and truncating,
 * setjmp/longjmp (and what RtlVirtualUnwind reads of the frame that
 * called setjmp: its establisher frame, an XMM save's address),
 * _pipe/_read/_write/_close with end of file, _dup and _dup2 on fd 1,
 * strtok, atof, _stricmp/_strnicmp, mbstowcs, _isatty, _getcwd; __argc,
 * _controlfp, _snprintf, _strlwr and remove (TinyCC's startup code and
 * tcc.exe use them); strtod (tcc parses float constants with it); the
 * math functions, strcoll, _difftime64, and printf's %e/%g with msvcrt's
 * three-digit exponents and 17 significant digits (Lua prints numbers
 * with %.14g); a fopen'd FILE's lock (_FILEX);
 * _open taking the lowest free descriptor (0 after closing stdin);
 * what PostgreSQL's mingw-built DLLs (libintl, libiconv) use: wcschr,
 * _ultoa, __mb_cur_max (1 in the C locale), fputwc/fwprintf to a
 * narrow text stream, _beginthreadex/_endthreadex (the exit code) and
 * __dllonexit (appending to a DLL's exit table); what MinGit's git.exe
 * imports: the wide string and path functions (wcscat, wcsncat,
 * wcsncpy, wcsspn, _wcsdup, msvcrt's own swprintf without a count,
 * _wmkdir, _waccess, _wchdir, _wgetcwd, _wopen, _wchmod, _wunlink,
 * _wrmdir, _wmktemp, _wfreopen), __wgetmainargs and __winitenv, _commit,
 * atol, iswctype, rewind, fscanf, _flushall; and shell32's
 * CommandLineToArgvW (quotes and backslashes); what FileZilla's DLLs
 * import: the isw* classes and towupper/towlower, wcstol/wcstoul/_wtoi,
 * wcspbrk, wcscoll/wcsxfrm/strxfrm (the C locale), strncat, wcsftime,
 * _wputenv/_wgetenv, _wrename/_wstat64/_wutime64/_wremove, _wfullpath,
 * _wfindfirst64/_wfindnext64/_findclose, _filelengthi64,
 * _getmaxstdio/_setmaxstdio, fgetpos/fsetpos, the wide stream functions
 * on a narrow text stream (fputws, putwc, fgetwc, getwc, ungetwc),
 * _putws, _aligned_malloc/_aligned_free, _beginthread and
 * _getdrive/_chdrive; what FileZilla Server's GUI imports: iswlower,
 * iswupper (and iswcntrl, iswgraph, iswascii), _wtol and difftime; what
 * Git for Windows' curl imports: rand_s (two draws differ), _sys_nerr
 * (43) and _sys_errlist (strerror's texts); _snwprintf (what mingw's
 * inline swprintf calls) and wcsrchr, which waitidle_test needs; what
 * Nginx's OpenSSL imports: _stat (x64's 48-byte layout); what Mesa's
 * RADV for Windows imports: qsort_s (the comparator's context) and
 * _set_error_mode. Built against msvcrt
 * (not mingw's own stdio) by build.sh.
 * Prints "msvcrt_test: at <section>, after check N" as it enters each
 * section, with standard output unbuffered, so that a run which crashes
 * leaves the section it crashed in as its last line; then
 * "msvcrt_test: ok", or exits with the number of the failing check. */
#define _CRT_RAND_S /* rand_s */
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include <io.h>
#include <fcntl.h>
#include <direct.h>
#include <process.h>
#include <float.h>
#include <errno.h>
#include <math.h>
#include <windows.h>
#include <time.h>
#include <stdint.h>
#include <sys/utime.h>

/* TinyCC's own float.h (the tcc_self scenario compiles this file) does
 * not declare msvcrt's _controlfp. */
#ifndef _MCW_RC
#define _MCW_RC 0x300
#define _RC_NEAR 0
#define _RC_CHOP 0x300
unsigned int __cdecl _controlfp(unsigned int new_value, unsigned int mask);
#endif

#ifndef __TINYC__
#include <process.h>
#include <wchar.h>
#include <wctype.h>
#include <shellapi.h>
#include <sys/stat.h>
#include <mbctype.h>
typedef struct { int newmode; } startup_info;
int __cdecl __wgetmainargs(int *argc, wchar_t ***argv, wchar_t ***envp, int glob,
                           startup_info *si);
typedef void (__cdecl *exit_fn)(void);
_onexit_t __cdecl __dllonexit(_onexit_t func, exit_fn **begin, exit_fn **end);
static unsigned __stdcall thread_main(void *arg) {
    _endthreadex(*(unsigned *)arg);
    return 99; /* not reached */
}
static int __cdecl at_exit(void) { return 0; }
#endif

static int check;
/* Where the run is, printed before the section's calls are made. */
#define SECTION(name) printf("msvcrt_test: at %s, after check %d\n", name, check)
#define CHECK(cond) do { check++; if (!(cond)) { printf("msvcrt_test: check %d (line %d) failed\n", check, __LINE__); fflush(stdout); exit(check); } } while (0)

static int measure(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = _vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    return r;
}

static int format(char *buf, size_t n, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = _vsnprintf(buf, n, fmt, ap);
    va_end(ap);
    return r;
}

/* setjmp/longjmp. mingw-w64's setjmp.h makes x64's setjmp(buf)
 * _setjmp(buf, __builtin_frame_address(0)): the frame argument is stored
 * in the buffer's Frame, and msvcrt's longjmp of a buffer whose Frame is
 * not NULL unwinds to that frame with RtlUnwindEx ("longjmp uses the same
 * stack-unwinding semantics as exception-handling code", Microsoft's
 * longjmp documentation). The unwind reads the unwind data of every frame
 * up to and including the one that called setjmp, and GCC's unwind data
 * for a function that calls __builtin_frame_address(0) is wrong as soon
 * as that function saves an XMM register: GCC sets the frame pointer
 * right after `push rbp` (gcc/config/i386/i386.cc, "return the
 * establisher frame for __builtin_frame_address (0)", hard frame pointer
 * offset = the frame pointer's save slot) and then gives the SAVE_XMM128
 * offset from the stack pointer after the whole allocation
 * (config/i386/winnt.cc, seh_emit_save: sp_offset - cfa_offset), where
 * Microsoft's x64 unwind data defines it "from where RSP was located when
 * the FP register was established. It equals the FP register minus the
 * FP register offset" (learn.microsoft.com, "x64 exception handling",
 * "Unwind operation code"). The unwinder then reads the register from
 * above the frame by the size of everything the prologue pushed and
 * allocated after `mov rbp, rsp`. When main did the setjmp (xmm6 saved,
 * 1600 bytes pushed and allocated), that was 1520 bytes above main's
 * frame pointer, beyond the stack's top unless something else is mapped
 * there: on real Windows the program died with 0xc0000005 in most runs,
 * the unwinder faulting and every dispatch of that fault walking through
 * main and faulting again until the stack ran out. So the setjmp is in a
 * function of its own that keeps no floating-point value (no XMM save:
 * its unwind data is right), and unwind_checks below asks
 * RtlVirtualUnwind where it reads such a save from (Microsoft's base is
 * checked) and prints what the unwinder sees of each frame
 * ("msvcrt_test: unwind:" lines). */
#ifdef __TINYC__
#define NOINLINE
#else
#define NOINLINE __attribute__((noinline))
#endif
static jmp_buf jump;
static void jump_back(int value) { longjmp(jump, value); }

#ifndef __TINYC__
/* What the unwinder makes of a frame, from the documented calls alone
 * (RtlCaptureContext, RtlLookupFunctionEntry, RtlVirtualUnwind,
 * GetCurrentThreadStackLimits, VirtualQuery). Everything is printed
 * before anything that could fault, and RtlVirtualUnwind is only asked
 * to unwind a frame once every address its unwind data names lies inside
 * the stack. */
WINBASEAPI VOID WINAPI GetCurrentThreadStackLimits(PULONG_PTR low, PULONG_PTR high);
typedef struct {
    int found;             /* the frame has a function table entry */
    int frame_reg;         /* UNWIND_INFO's frame register (0: none) */
    unsigned frame_off;    /* its offset (16 * the scaled field) */
    int xmm6_off;          /* SAVE_XMM128 of xmm6: its offset, or -1 */
    DWORD64 rsp, fp;       /* the frame's rsp and frame register */
    DWORD64 doc_xmm6;      /* fp - frame_off + xmm6_off (Microsoft's base) */
    DWORD64 rsp_xmm6;      /* rsp + xmm6_off (what GCC's offset means) */
    int unwound;           /* RtlVirtualUnwind was called */
    DWORD64 establisher;   /* its EstablisherFrame */
    DWORD64 read_xmm6;     /* its ContextPointers->FloatingContext[6] */
    DWORD64 caller_rsp;    /* the caller's rsp it computed */
    DWORD64 top;           /* the stack's top (GetCurrentThreadStackLimits) */
} frame_facts;

/* The unwind data of the function `up` frames above the caller of
 * describe_frame (0: that caller), printed as `name`. */
static NOINLINE void describe_frame(const char *name, int up, frame_facts *out) {
    memset(out, 0, sizeof *out);
    out->xmm6_off = -1;
    ULONG_PTR low = 0, high = 0;
    GetCurrentThreadStackLimits(&low, &high);
    CONTEXT ctx;
    memset(&ctx, 0, sizeof ctx);
    RtlCaptureContext(&ctx);
    /* Up to the caller (one frame), then `up` more. */
    for (int i = 0; i <= up; i++) {
        DWORD64 base = 0;
        PRUNTIME_FUNCTION f = RtlLookupFunctionEntry(ctx.Rip, &base, NULL);
        if (!f) {
            printf("msvcrt_test: unwind: %s: no function entry at %p\n", name, (void *)ctx.Rip);
            return;
        }
        PVOID data = NULL;
        DWORD64 est = 0;
        RtlVirtualUnwind(UNW_FLAG_NHANDLER, base, ctx.Rip, f, &ctx, &data, &est, NULL);
    }
    DWORD64 base = 0;
    PRUNTIME_FUNCTION f = RtlLookupFunctionEntry(ctx.Rip, &base, NULL);
    if (!f) {
        printf("msvcrt_test: unwind: %s: no function entry at %p\n", name, (void *)ctx.Rip);
        return;
    }
    out->found = 1;
    out->top = high;
    const unsigned char *info = (const unsigned char *)(base + f->UnwindData);
    out->frame_reg = info[3] & 15;
    out->frame_off = (info[3] >> 4) * 16u;
    out->rsp = ctx.Rsp;
    DWORD64 regs[16] = {ctx.Rax, ctx.Rcx, ctx.Rdx, ctx.Rbx, ctx.Rsp, ctx.Rbp, ctx.Rsi, ctx.Rdi,
                        ctx.R8, ctx.R9, ctx.R10, ctx.R11, ctx.R12, ctx.R13, ctx.R14, ctx.R15};
    out->fp = out->frame_reg ? regs[out->frame_reg] : ctx.Rsp;
    DWORD64 frame_base = out->frame_reg ? out->fp - out->frame_off : ctx.Rsp;
    printf("msvcrt_test: unwind: %s: rva %#lx-%#lx pc +%#llx, stack %p-%p (top - rsp %#llx),"
           " rsp %p rbp %p, flags %u prolog %u codes %u frame reg %d offset %u\n",
           name, (unsigned long)f->BeginAddress, (unsigned long)f->EndAddress,
           (unsigned long long)(ctx.Rip - base - f->BeginAddress), (void *)low, (void *)high,
           (unsigned long long)(high - ctx.Rsp), (void *)ctx.Rsp, (void *)ctx.Rbp,
           info[0] >> 3, info[1], info[2], out->frame_reg, out->frame_off);
    /* The codes, and whether each offset's address (from the documented
     * base) is inside the stack. */
    int count = info[2], inside = 1;
    const unsigned char *code = info + 4;
    for (int i = 0; i < count;) {
        int op = code[2 * i + 1] & 15, op_info = code[2 * i + 1] >> 4;
        unsigned slot = code[2 * i + 2] | (unsigned)code[2 * i + 3] << 8;
        int slots = (op == 1) ? (op_info ? 3 : 2) : (op == 4 || op == 8) ? 2 : (op == 5 || op == 9) ? 3 : 1;
        DWORD64 off = 0, width = 0;
        if (op == 4) { off = slot * 8u; width = 8; }
        if (op == 8) { off = slot * 16u; width = 16; }
        if (op == 5 || op == 9) {
            off = slot | (DWORD64)(code[2 * i + 4] | (unsigned)code[2 * i + 5] << 8) << 16;
            width = op == 5 ? 8 : 16;
        }
        printf("msvcrt_test: unwind: %s:   code at +%u op %d info %d", name, code[2 * i], op, op_info);
        if (width) {
            DWORD64 at = frame_base + off;
            int in = at >= low && at + width <= high;
            inside &= in;
            printf(" offset %#llx: from the frame base %p (%s), from rsp %p", (unsigned long long)off,
                   (void *)at, in ? "in the stack" : "OUTSIDE the stack", (void *)(ctx.Rsp + off));
            if (op == 8 && op_info == 6) {
                out->xmm6_off = (int)off;
                out->doc_xmm6 = at;
                out->rsp_xmm6 = ctx.Rsp + off;
            }
        }
        printf("\n");
        i += slots;
    }
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof mbi);
    VirtualQuery((LPCVOID)high, &mbi, sizeof mbi);
    printf("msvcrt_test: unwind: %s: above the stack's top: state %#lx protect %#lx\n", name,
           (unsigned long)mbi.State, (unsigned long)mbi.Protect);
    if (!inside) {
        printf("msvcrt_test: unwind: %s: not unwound (it would read outside the stack)\n", name);
        return;
    }
    KNONVOLATILE_CONTEXT_POINTERS ptrs;
    memset(&ptrs, 0, sizeof ptrs);
    PVOID data = NULL;
    RtlVirtualUnwind(UNW_FLAG_NHANDLER, base, ctx.Rip, f, &ctx, &data, &out->establisher, &ptrs);
    out->unwound = 1;
    out->read_xmm6 = (DWORD64)ptrs.FloatingContext[6];
    out->caller_rsp = ctx.Rsp;
    printf("msvcrt_test: unwind: %s: establisher frame %p, xmm6 read from %p, caller's rsp %p\n",
           name, (void *)out->establisher, (void *)out->read_xmm6, (void *)ctx.Rsp);
}

/* A function laid out as main was when it called setjmp: the frame
 * pointer set by the setjmp macro's __builtin_frame_address(0), and a
 * double kept across a call, so in xmm6 (saved in the prologue). The
 * buffer is never jumped to. */
static volatile double xmm_seed = 1.5;
static NOINLINE double xmm_frame(frame_facts *facts, jmp_buf *buf) {
    double kept = xmm_seed * 3.0;
    describe_frame("setjmp caller with xmm6", 0, facts);
    kept += xmm_seed;
    setjmp(*buf);
    return kept;
}

/* Calls xmm_frame below a page of its own, so that its frame base plus
 * its offsets stays inside the stack whichever reading the unwinder
 * makes. */
static NOINLINE double below_a_page(frame_facts *facts, jmp_buf *buf) {
    volatile char pad[4096];
    pad[0] = 1;
    double r = xmm_frame(facts, buf);
    return r + pad[0];
}

static NOINLINE void unwind_checks(void) {
    frame_facts facts;
    /* Where main's xmm6 was read from when main called setjmp: its frame
     * pointer was its entry rsp less 8 (`push rbp; mov rbp, rsp`), that
     * is its caller's rsp less 16, and its SAVE_XMM128 offset 0x5f0. */
    describe_frame("main", 1, &facts);
    if (facts.unwound) {
        DWORD64 was = facts.caller_rsp - 16 + 0x5f0;
        printf("msvcrt_test: unwind: main with setjmp would read xmm6 from %p to %p, the stack's top %p (%s)\n",
               (void *)was, (void *)(was + 16), (void *)facts.top,
               was + 16 <= facts.top ? "inside" : "beyond it");
    }
    jmp_buf buf;
    memset(&buf, 0, sizeof buf);
    CHECK(below_a_page(&facts, &buf) == 6.0 + 1);
    _JUMP_BUFFER *jb = (_JUMP_BUFFER *)&buf;
    printf("msvcrt_test: unwind: setjmp caller with xmm6: jmp_buf Frame %p Rsp %p Rbp %p Rip %p\n",
           (void *)jb->Frame, (void *)jb->Rsp, (void *)jb->Rbp, (void *)jb->Rip);
    CHECK(facts.found && facts.unwound);
    /* The establisher frame is the frame register less its offset, the
     * value mingw's setjmp macro stores as Frame. */
    CHECK(facts.frame_reg == 5 && facts.establisher == facts.fp - facts.frame_off);
    CHECK(facts.establisher == jb->Frame);
    /* xmm6 is read from the documented base (frame register less its
     * offset) plus the code's offset, wherever the compiler stored it. */
    if (facts.xmm6_off >= 0) {
        printf("msvcrt_test: unwind: xmm6: documented base gives %p, gcc's offset means %p, read from %p\n",
               (void *)facts.doc_xmm6, (void *)facts.rsp_xmm6, (void *)facts.read_xmm6);
        CHECK(facts.read_xmm6 == facts.doc_xmm6);
    } else {
        printf("msvcrt_test: unwind: xmm6: not saved by this compiler's layout\n");
    }
}
#endif

/* setjmp/longjmp: the value, and 0 becomes 1; a run first prints what
 * the unwinder will make of this frame (describe_frame). */
static NOINLINE void jump_checks(void) {
    volatile int round = 0;
    int got = setjmp(jump);
#ifndef __TINYC__
    if (got == 0) {
        frame_facts facts;
        describe_frame("setjmp caller", 0, &facts);
        _JUMP_BUFFER *jb = (_JUMP_BUFFER *)&jump;
        printf("msvcrt_test: unwind: setjmp caller: jmp_buf Frame %p Rsp %p Rbp %p Rip %p\n",
               (void *)jb->Frame, (void *)jb->Rsp, (void *)jb->Rbp, (void *)jb->Rip);
        CHECK(facts.found && facts.unwound && facts.establisher == jb->Frame);
    }
#endif
    if (got == 0) { round = 1; jump_back(7); }
    if (round == 1) { CHECK(got == 7); round = 2; jump_back(0); }
    CHECK(round == 2 && got == 1);
}

#ifndef __TINYC__
static volatile LONG begun;
static void __cdecl begin_thread(void *arg) { InterlockedExchange(&begun, (LONG)(INT_PTR)arg); }

/* What FileZilla's DLLs (wxWidgets, libfilezilla, GnuTLS) import, as
 * msvcrt.dll documents it. */
#ifndef __TINYC__
/* Git for Windows' curl: rand_s, and _sys_errlist/_sys_nerr for its
 * error texts (the same texts as strerror's). */
static void curl_checks(void) {
    SECTION("rand_s, _sys_errlist");
    unsigned int a = 0, b = 0;
    CHECK(rand_s(&a) == 0 && rand_s(&b) == 0);
    unsigned int c2 = 0;
    CHECK(rand_s(&c2) == 0);
    CHECK(a != b || b != c2); /* three equal 32-bit draws: never */
    CHECK(_sys_nerr == 43);
    CHECK(strcmp(_sys_errlist[0], "No error") == 0);
    CHECK(strcmp(_sys_errlist[2], "No such file or directory") == 0);
    CHECK(strcmp(_sys_errlist[42], "Illegal byte sequence") == 0);
    for (int e = 0; e < _sys_nerr; e++)
        CHECK(strcmp(strerror(e), _sys_errlist[e]) == 0);
    CHECK(strcmp(strerror(_sys_nerr), "Unknown error") == 0);
}

/* Nginx's OpenSSL: _stat, which on x64 fills the 48-byte struct
 * _stat64i32 (mingw-w64's _mingw_stat64.h: 64-bit times, a 32-bit
 * size; the 64-bit msvcrt.dll's _stat) and writes nothing past it. */
static void nginx_checks(void) {
    SECTION("_stat");
    FILE *f = fopen("ng_stat.txt", "w");
    CHECK(f != NULL && fputs("abcdefg", f) >= 0);
    fclose(f);
    struct __utimbuf64 times = {1000000000, 1000000000};
    CHECK(_wutime64(L"ng_stat.txt", &times) == 0);
    union { struct _stat st; unsigned char bytes[64]; } u;
    CHECK(sizeof u.st == 48);
    memset(u.bytes, 0xaa, sizeof u.bytes);
    CHECK(_stat("ng_stat.txt", &u.st) == 0);
    CHECK(u.st.st_size == 7 && (u.st.st_mode & _S_IFMT) == _S_IFREG);
    CHECK(u.st.st_mtime == 1000000000);
    for (int i = 48; i < 64; i++) CHECK(u.bytes[i] == 0xaa);
    CHECK(_stat(".", &u.st) == 0 && (u.st.st_mode & _S_IFMT) == _S_IFDIR);
    CHECK(remove("ng_stat.txt") == 0);
    errno = 0;
    CHECK(_stat("ng_stat.txt", &u.st) == -1 && errno == ENOENT);
}
#endif

/* Mesa's util_qsort_r (RADV for Windows): qsort_s, whose comparator
 * takes the caller's context first. */
static int __cdecl by_key_desc(void *ctx, const void *a, const void *b) {
    (*(int *)ctx)++;
    int x = *(const int *)a, y = *(const int *)b;
    return (x < y) - (x > y);
}

static void mesa_checks(void) {
    SECTION("qsort_s, _set_error_mode");
    int v[9] = {5, 1, 9, 3, 7, 2, 8, 6, 4}, calls = 0;
    qsort_s(v, 9, sizeof v[0], by_key_desc, &calls);
    for (int i = 0; i < 9; i++) CHECK(v[i] == 9 - i);
    CHECK(calls > 0);
    int one = 42;
    calls = 0;
    qsort_s(&one, 1, sizeof one, by_key_desc, &calls);
    CHECK(one == 42 && calls == 0);
    /* _set_error_mode (mingw-w64's DLL startup): the mode before;
     * _REPORT_ERRMODE (3) asks without changing it. */
    CHECK(_set_error_mode(_REPORT_ERRMODE) == _OUT_TO_DEFAULT);
    CHECK(_set_error_mode(_OUT_TO_STDERR) == _OUT_TO_DEFAULT);
    CHECK(_set_error_mode(_REPORT_ERRMODE) == _OUT_TO_STDERR);
    CHECK(_set_error_mode(_OUT_TO_DEFAULT) == _OUT_TO_STDERR);
}

static void filezilla_checks(void) {
    SECTION("the isw* classes, wcstol and the C locale");
    CHECK(iswspace(L' ') && iswspace(L'\t') && iswspace(L'\n') && !iswspace(L'a'));
    CHECK(iswalpha(L'a') && iswalpha(L'Z') && iswalpha(0xe9) && !iswalpha(L'1'));
    CHECK(iswdigit(L'7') && !iswdigit(L'a'));
    CHECK(iswalnum(L'z') && iswalnum(L'0') && !iswalnum(L'-'));
    CHECK(iswxdigit(L'F') && iswxdigit(L'9') && !iswxdigit(L'g'));
    CHECK(iswpunct(L'!') && !iswpunct(L'a') && !iswpunct(L' '));
    CHECK(iswprint(L' ') && iswprint(L'x') && !iswprint(L'\n'));
    CHECK(towupper(L'a') == L'A' && towlower(L'Q') == L'q' && towupper(L'1') == L'1');

    wchar_t *end;
    CHECK(wcstol(L"  -123xyz", &end, 10) == -123 && *end == L'x');
    CHECK(wcstol(L"0x1f", NULL, 16) == 31 && wcstol(L"077", NULL, 0) == 63);
    CHECK(wcstol(L"0x1F", NULL, 0) == 31);
    errno = 0;
    CHECK(wcstol(L"99999999999", NULL, 10) == 2147483647L && errno == ERANGE);
    CHECK(wcstoul(L"4294967295", NULL, 10) == 4294967295UL);
    wchar_t *rest;
    CHECK(_wcstoui64(L"18446744073709551615 x", &rest, 10) == 18446744073709551615ull && *rest == L' ');
    CHECK(_wcstoui64(L"0xffffffff0", NULL, 0) == 0xffffffff0ull);
    CHECK(_wcstoi64(L"-9223372036854775807", NULL, 10) == -9223372036854775807ll);
    CHECK(wcstol(L"abc", &end, 10) == 0 && *end == L'a');
    CHECK(_wtoi(L" 42abc") == 42 && _wtoi(L"-7") == -7);

    const wchar_t *hello = L"hello";
    CHECK(wcspbrk(hello, L"ol") == hello + 2 && wcspbrk(hello, L"xyz") == NULL);
    CHECK(wcscoll(L"a", L"b") < 0 && wcscoll(L"b", L"a") > 0 && wcscoll(L"a", L"a") == 0);
    wchar_t wx[8];
    CHECK(wcsxfrm(wx, L"abc", 8) == 3 && wcscmp(wx, L"abc") == 0);
    char nx[8];
    CHECK(strxfrm(nx, "abc", 8) == 3 && strcmp(nx, "abc") == 0);
    char cat[16] = "abc";
    CHECK(strncat(cat, "defgh", 2) == cat && strcmp(cat, "abcde") == 0);
    /* FileZilla 3.71's startup (mingw's WinMain entry) skips the program
     * name with _ismbblead. A single-byte multibyte code page (msvcrt's
     * at startup is the ANSI one, 1252 on en-US Windows) has no lead
     * bytes. */
    for (unsigned c = 0; c < 256; c++)
        CHECK(_ismbblead(c) == 0);

    SECTION("wcsftime, _wputenv, the wide file functions");
    struct tm tm = {0};
    tm.tm_year = 126; tm.tm_mon = 10; tm.tm_mday = 1;
    tm.tm_hour = 12; tm.tm_min = 34; tm.tm_sec = 56;
    wchar_t when[64];
    CHECK(wcsftime(when, 64, L"%Y-%m-%d %H:%M:%S", &tm) == 19);
    /* %x and %X in the C locale: "%m/%d/%y" and "%H:%M:%S". */
    WCHAR xx[32];
    CHECK(wcsftime(xx, 32, L"%x|%X", &tm) == 17 && xx[2] == L'/' && xx[8] == L'|' && xx[11] == L':');
    CHECK(wcscmp(when, L"2026-11-01 12:34:56") == 0);

    CHECK(_wputenv(L"FZ_TEST=yes") == 0);
    CHECK(_wgetenv(L"FZ_TEST") != NULL && wcscmp(_wgetenv(L"FZ_TEST"), L"yes") == 0);
    CHECK(_wgetenv(L"FZ_NOT_SET") == NULL);

    FILE *f = fopen("fz_a.txt", "w");
    CHECK(f != NULL && fputs("abcdef", f) >= 0);
    fclose(f);
    CHECK(_wrename(L"fz_a.txt", L"fz_b.txt") == 0);
    struct _stat64 st;
    CHECK(_wstat64(L"fz_b.txt", &st) == 0 && st.st_size == 6 && (st.st_mode & _S_IFREG));
    struct __utimbuf64 times = {1000000000, 1000000000};
    CHECK(_wutime64(L"fz_b.txt", &times) == 0);
    CHECK(_wstat64(L"fz_b.txt", &st) == 0 && st.st_mtime == 1000000000);
    int fd = _open("fz_b.txt", _O_RDONLY);
    CHECK(fd >= 0 && _filelengthi64(fd) == 6);
    _close(fd);

    f = fopen("fz_b.txt", "r");
    CHECK(f != NULL && fgetc(f) == 'a' && fgetc(f) == 'b');
    fpos_t pos;
    CHECK(fgetpos(f, &pos) == 0 && fgetc(f) == 'c' && fgetc(f) == 'd');
    CHECK(fsetpos(f, &pos) == 0 && fgetc(f) == 'c');
    fclose(f);
    CHECK(_wremove(L"fz_b.txt") == 0);
    errno = 0;
    CHECK(_wstat64(L"fz_b.txt", &st) == -1 && errno == ENOENT);

    /* Wide characters through a narrow text stream: converted. */
    f = fopen("fz_w.txt", "w");
    CHECK(f != NULL && fputws(L"hi", f) >= 0 && putwc(L'!', f) == L'!');
    fclose(f);
    f = fopen("fz_w.txt", "r");
    CHECK(f != NULL && fgetwc(f) == L'h' && getwc(f) == L'i');
    CHECK(ungetwc(L'i', f) == L'i' && getwc(f) == L'i' && getwc(f) == L'!');
    CHECK(getwc(f) == WEOF);
    fclose(f);
    remove("fz_w.txt");

    wchar_t full[260], cwd[260];
    CHECK(_wfullpath(full, L"x\\..\\y.txt", 260) == full && _wgetcwd(cwd, 260) == cwd);
    size_t n = wcslen(cwd);
    CHECK(wcsncmp(full, cwd, n) == 0 && wcscmp(full + n, L"\\y.txt") == 0);

    SECTION("_wfindfirst64, _findfirst64, _spawnv");
    CHECK(_wmkdir(L"fz_dir") == 0);
    fclose(fopen("fz_dir\\one.txt", "w"));
    fclose(fopen("fz_dir\\two.txt", "w"));
    struct _wfinddata64_t found;
    intptr_t h = _wfindfirst64(L"fz_dir\\*.txt", &found);
    CHECK(h != -1);
    int files = 1;
    while (_wfindnext64(h, &found) == 0)
        files++;
    CHECK(files == 2 && errno == ENOENT);
    CHECK(_findclose(h) == 0);
    errno = 0;
    CHECK(_wfindfirst64(L"fz_dir\\*.none", &found) == -1 && errno == ENOENT);
    /* The ANSI forms. */
    struct __finddata64_t afound;
    h = _findfirst64("fz_dir\\t*.txt", &afound);
    CHECK(h != -1 && strcmp(afound.name, "two.txt") == 0 && afound.size == 0);
    CHECK(_findnext64(h, &afound) == -1 && errno == ENOENT && _findclose(h) == 0);
    /* _spawnv: a program that is not there. */
    const char *spawn_args[] = {"nothing-here.exe", NULL};
    errno = 0;
    CHECK(_spawnv(_P_WAIT, "C:\\nothing-here.exe", spawn_args) == -1 && errno == ENOENT);
    remove("fz_dir\\one.txt");
    remove("fz_dir\\two.txt");
    CHECK(_wrmdir(L"fz_dir") == 0);

    SECTION("_setmaxstdio, _putws, _aligned_malloc");
    CHECK(_getmaxstdio() == 512);
    CHECK(_setmaxstdio(1024) == 1024 && _getmaxstdio() == 1024);
    CHECK(_setmaxstdio(10) == -1 && _getmaxstdio() == 1024);
    CHECK(_setmaxstdio(512) == 512);

    CHECK(_putws(L"msvcrt_test: _putws") >= 0);
    void *aligned = _aligned_malloc(100, 64);
    CHECK(aligned != NULL && ((uintptr_t)aligned & 63) == 0);
    _aligned_free(aligned);
    SECTION("_beginthread, _getdrive, _chdrive");
    CHECK(_beginthread(begin_thread, 0, (void *)5) != (uintptr_t)-1);
    for (int i = 0; i < 1000 && begun == 0; i++)
        Sleep(10);
    CHECK(begun == 5);
    /* _getdrive: "the current (default) drive (1=A, 2=B, and so on)"
     * (learn.microsoft.com, _getdrive) -- the current directory's, which
     * is not always C: (CI's Windows runner checks out on D:, so this
     * expected 3 and failed there); _chdrive: 0 when it succeeds. */
    char drive_cwd[260];
    CHECK(_getcwd(drive_cwd, sizeof drive_cwd) != NULL && drive_cwd[1] == ':');
    int drive = (drive_cwd[0] | 0x20) - 'a' + 1;
    CHECK(drive >= 1 && drive <= 26 && _getdrive() == drive && _chdrive(drive) == 0);

    /* What FileZilla Server's GUI (and its wxbase DLL) imports by name:
     * iswlower/iswupper (and the other classes), _wtol (long is 32 bits)
     * and difftime (x64 msvcrt's time_t is 64 bits). Looked up, since
     * mingw's headers make some of them macros or inline functions. */
    SECTION("iswlower and the rest by name, _wtol, difftime");
    HMODULE crt = GetModuleHandleA("msvcrt.dll");
    typedef int (__cdecl *wclass)(wint_t);
    wclass w_lower = (wclass)GetProcAddress(crt, "iswlower");
    wclass w_upper = (wclass)GetProcAddress(crt, "iswupper");
    wclass w_cntrl = (wclass)GetProcAddress(crt, "iswcntrl");
    wclass w_graph = (wclass)GetProcAddress(crt, "iswgraph");
    wclass w_ascii = (wclass)GetProcAddress(crt, "iswascii");
    long (__cdecl *w_tol)(const wchar_t *) = (long (__cdecl *)(const wchar_t *))GetProcAddress(crt, "_wtol");
    double (__cdecl *diff)(__int64, __int64) = (double (__cdecl *)(__int64, __int64))GetProcAddress(crt, "difftime");
    CHECK(w_lower && w_upper && w_cntrl && w_graph && w_ascii && w_tol && diff);
    CHECK(w_lower(L'a') && w_lower(0xe9) && !w_lower(L'A') && !w_lower(L'1'));
    CHECK(w_upper(L'Z') && w_upper(0xc9) && !w_upper(L'z') && !w_upper(L' '));
    CHECK(w_cntrl(L'\n') && w_cntrl(0x7f) && !w_cntrl(L'a'));
    CHECK(w_graph(L'x') && w_graph(L'!') && !w_graph(L' ') && !w_graph(L'\t'));
    CHECK(w_ascii(L'~') && !w_ascii(0x80) && !w_ascii(0xe9));
    CHECK(w_tol(L"  -123xyz") == -123 && w_tol(L"+77") == 77 && w_tol(L"x") == 0);
    CHECK(diff(1700000010, 1700000000) == 10.0 && diff(0, 5) == -5.0);
}

/* What MinGit's git.exe uses (wide strings and paths, startup, a few
 * more), as msvcrt.dll documents them. */
static void wide_checks(void) {
    SECTION("wide strings, msvcrt's swprintf");
    wchar_t w[64] = L"ab";
    CHECK(wcscat(w, L"cd") == w && wcscmp(w, L"abcd") == 0);
    CHECK(wcsncat(w, L"efgh", 2) == w && wcscmp(w, L"abcdef") == 0);
    wchar_t pad[8];
    wmemset(pad, L'#', 8);
    CHECK(wcsncpy(pad, L"xy", 5) == pad && pad[0] == L'x' && pad[2] == 0 && pad[4] == 0
          && pad[5] == L'#');
    CHECK(wcsspn(L"aabbcz", L"abc") == 5);
    wchar_t *dup = _wcsdup(L"dup");
    CHECK(dup != NULL && wcscmp(dup, L"dup") == 0);
    free(dup);
    /* msvcrt.dll's swprintf takes no count (the old form). */
    HMODULE crt = GetModuleHandleA("msvcrt.dll");
    int (__cdecl *old_swprintf)(wchar_t *, const wchar_t *, ...) =
        (int (__cdecl *)(wchar_t *, const wchar_t *, ...))GetProcAddress(crt, "swprintf");
    CHECK(old_swprintf != NULL);
    CHECK(old_swprintf(w, L"%d:%ls", 42, L"ab") == 5 && wcscmp(w, L"42:ab") == 0);

    SECTION("_wmkdir, _wchdir, _wopen, _wchmod, _wmktemp, _wfreopen");
    CHECK(_wmkdir(L"mtw_dir") == 0);
    CHECK(_waccess(L"mtw_dir", 0) == 0);
    CHECK(_wchdir(L"mtw_dir") == 0);
    wchar_t cwd[260];
    CHECK(_wgetcwd(cwd, 260) == cwd);
    size_t len = wcslen(cwd);
    CHECK(len > 8 && wcscmp(cwd + len - 8, L"\\mtw_dir") == 0);
    wchar_t *heap_cwd = _wgetcwd(NULL, 0);
    CHECK(heap_cwd != NULL && wcscmp(heap_cwd, cwd) == 0);
    free(heap_cwd);
    CHECK(_wchdir(L"..") == 0);
    int fd = _wopen(L"mtw_dir\\f.txt", _O_CREAT | _O_WRONLY, _S_IREAD | _S_IWRITE);
    CHECK(fd >= 0);
    CHECK(_write(fd, "hi", 2) == 2);
    CHECK(_commit(fd) == 0);
    CHECK(_close(fd) == 0);
    CHECK(_wchmod(L"mtw_dir\\f.txt", _S_IREAD) == 0);
    CHECK(_waccess(L"mtw_dir\\f.txt", 2) == -1 && errno == EACCES);
    CHECK(_wchmod(L"mtw_dir\\f.txt", _S_IREAD | _S_IWRITE) == 0);
    CHECK(_waccess(L"mtw_dir\\f.txt", 2) == 0);
    CHECK(_wunlink(L"mtw_dir\\f.txt") == 0);
    CHECK(_wrmdir(L"mtw_dir") == 0);
    CHECK(_waccess(L"mtw_dir", 0) == -1 && errno == ENOENT);
    wchar_t tmpl[] = L"mtwXXXXXX";
    CHECK(_wmktemp(tmpl) == tmpl && wcsncmp(tmpl, L"mtw", 3) == 0 && tmpl[3] != L'X');

    FILE *f = fopen("mtw_a.txt", "w");
    CHECK(f != NULL);
    CHECK(_wfreopen(L"mtw_b.txt", L"w", f) == f);
    CHECK(fputs("re", f) >= 0);
    fclose(f);
    f = fopen("mtw_b.txt", "r");
    char got[8] = {0};
    CHECK(f != NULL && fread(got, 1, 7, f) == 2 && strcmp(got, "re") == 0);
    fclose(f);
    remove("mtw_a.txt");
    remove("mtw_b.txt");

    SECTION("__wgetmainargs, __winitenv, iswctype, fscanf, CommandLineToArgvW");
    int argc = 0;
    wchar_t **argv = NULL, **envp = NULL;
    startup_info si = {0};
    CHECK(__wgetmainargs(&argc, &argv, &envp, 0, &si) == 0);
    CHECK(argc >= 1 && argv != NULL && argv[argc] == NULL && envp != NULL);
    CHECK(wcsstr(argv[0], L"msvcrt_test") != NULL);
    wchar_t ***winitenv = (wchar_t ***)GetProcAddress(crt, "__winitenv");
    CHECK(winitenv != NULL && *winitenv == envp);
    CHECK(GetProcAddress(crt, "_wpgmptr") != NULL);

    CHECK(atol("  -123x") == -123);
    CHECK(iswctype(L'a', _ALPHA) && !iswctype(L'1', _ALPHA) && iswctype(L'1', _DIGIT));
    CHECK(iswctype(L' ', _SPACE) && iswctype(L'F', _HEX | _UPPER) && !iswctype(L'g', _HEX));

    f = fopen("mtw_scan.txt", "w+");
    CHECK(f != NULL && fputs("12 abc\n7\n", f) >= 0);
    rewind(f);
    CHECK(fgetc(f) == '1');
    rewind(f);
    int n = 0, m = 0;
    char word[8] = {0};
    CHECK(fscanf(f, "%d %7s", &n, word) == 2 && n == 12 && strcmp(word, "abc") == 0);
    CHECK(fscanf(f, "%d", &m) == 1 && m == 7);
    CHECK(fscanf(f, "%d", &m) == EOF);
    fclose(f);
    remove("mtw_scan.txt");
    CHECK(_flushall() >= 0);

    int count = 0;
    wchar_t **args = CommandLineToArgvW(L"prog.exe a \"b c\" x\\\"y \"\"", &count);
    CHECK(args != NULL && count == 5);
    CHECK(wcscmp(args[0], L"prog.exe") == 0 && wcscmp(args[1], L"a") == 0);
    CHECK(wcscmp(args[2], L"b c") == 0 && wcscmp(args[3], L"x\"y") == 0);
    CHECK(wcscmp(args[4], L"") == 0 && args[5] == NULL);
    LocalFree(args);
}
#endif

int main(void) {
    /* msvcrt buffers a standard output that is a pipe (run-all.ps1's, on
     * Windows) and a crash loses what the buffer held: unbuffered, every
     * line is written as it is printed. */
    setvbuf(stdout, NULL, _IONBF, 0);
    SECTION("sscanf, _vsnprintf, setjmp/longjmp");
    /* sscanf: conversions, %p round trip, scan sets. */
    int d = 0; unsigned x = 0; char word[16] = ""; double f = 0;
    CHECK(sscanf("12 0x1f abc 3.5", "%d %x %15s %lf", &d, &x, word, &f) == 4);
    CHECK(d == 12 && x == 31 && strcmp(word, "abc") == 0 && f == 3.5);
    void *p = (void *)0x12345678abcd, *q = NULL;
    char text[32];
    sprintf(text, "%p", p);
    CHECK(sscanf(text, "%p", &q) == 1 && q == p);
    char set[16] = "";
    CHECK(sscanf("key=value", "%15[^=]=", set) == 1 && strcmp(set, "key") == 0);
    CHECK(sscanf("", "%d", &d) == EOF);

    /* _vsnprintf: NULL, 0 measures; too small a buffer gives -1. */
    CHECK(measure("%d-%s", 12345, "abc") == 9);
    char small[4];
    CHECK(format(small, sizeof small, "%s", "12345") == -1 && memcmp(small, "1234", 4) == 0);
    CHECK(format(text, sizeof text, "%I64d|%5.2f|%x", (long long)-7, 2.5, 255) == 11
          && strcmp(text, "-7| 2.50|ff") == 0);

#ifndef __TINYC__
    unwind_checks();
#endif
    jump_checks();

    SECTION("_pipe, _dup2 onto fd 1, _open's lowest descriptor");
    /* _pipe: write, read, end of file once the write end is closed. */
    int fds[2];
    char buf[8];
    CHECK(_pipe(fds, 256, _O_BINARY) == 0);
    CHECK(_write(fds[1], "abc", 3) == 3);
    CHECK(_read(fds[0], buf, sizeof buf) == 3 && memcmp(buf, "abc", 3) == 0);
    CHECK(_isatty(fds[0]) == 0);

    /* _dup2 onto fd 1 sends standard output into the pipe; back after. */
    fflush(stdout);
    int saved = _dup(1);
    CHECK(saved > 2);
    CHECK(_dup2(fds[1], 1) == 0);
    CHECK(_write(1, "xyz", 3) == 3);
    CHECK(_dup2(saved, 1) == 0);
    _close(saved);
    CHECK(_read(fds[0], buf, sizeof buf) == 3 && memcmp(buf, "xyz", 3) == 0);
    CHECK(_close(fds[1]) == 0);
    CHECK(_read(fds[0], buf, sizeof buf) == 0);
    CHECK(_close(fds[0]) == 0);

    /* The lowest free descriptor: after closing fd 0, _open returns 0 (a
     * shell's background job reopens stdin from the null device so). */
    int saved_in = _dup(0);
    CHECK(saved_in > 2);
    CHECK(_close(0) == 0);
    CHECK(_open("nul", _O_RDONLY) == 0);
    CHECK(_read(0, buf, sizeof buf) == 0);
    CHECK(_dup2(saved_in, 0) == 0);
    _close(saved_in);

    SECTION("strings, _controlfp, _snprintf, _snwprintf, a FILE's lock");
    /* Strings and numbers. */
    char list[] = "a,b,,c";
    char *t1 = strtok(list, ","), *t2 = strtok(NULL, ","), *t3 = strtok(NULL, ",");
    CHECK(strcmp(t1, "a") == 0 && strcmp(t2, "b") == 0 && strcmp(t3, "c") == 0 && strtok(NULL, ",") == NULL);
    CHECK(atof("  -2.5e2") == -250.0);
    CHECK(_stricmp("Hello", "hELLO") == 0 && _strnicmp("abcX", "ABCy", 3) == 0 && _stricmp("a", "b") < 0);
    CHECK(mbstowcs(NULL, "h\xc3\xa9llo", 0) == 5 || mbstowcs(NULL, "h\xc3\xa9llo", 0) == 6);
    char cwd[260];
    CHECK(_getcwd(cwd, sizeof cwd) != NULL && cwd[1] == ':');

    /* What TinyCC's startup code and tcc.exe use. */
    CHECK(__argc == 1);
    /* x64: every exception masked, round to nearest (MXCSR 0x1f80). */
    CHECK(_controlfp(0, 0) == 0x8001f);
    CHECK(_controlfp(_RC_CHOP, _MCW_RC) == 0x8031f);
    CHECK((_controlfp(0, 0) & _MCW_RC) == _RC_CHOP);
    CHECK(_controlfp(_RC_NEAR, _MCW_RC) == 0x8001f);
    CHECK(_snprintf(small, sizeof small, "%d", 42) == 2 && strcmp(small, "42") == 0);
    CHECK(_snprintf(small, sizeof small, "%d", 123456) == -1);
    /* _snwprintf: _snprintf's shape counted in characters. Measured
     * here because the documented "returns -1 when truncated" is not the
     * whole rule: an output that fills the buffer exactly is not
     * terminated and still answers its length, and only a NULL buffer
     * with a count of 0 measures -- a count of 0 with a buffer of its own
     * is a truncation like any other. */
    wchar_t wsmall[5];
    CHECK(_snwprintf(wsmall, 5, L"%d", 42) == 2 && wcscmp(wsmall, L"42") == 0);
    /* Truncated: the characters that fit, no terminator, -1. */
    for (int i = 0; i < 5; i++) {
        wsmall[i] = L'#';
    }
    CHECK(_snwprintf(wsmall, 5, L"%ls", L"123456") == -1);
    CHECK(wsmall[0] == L'1' && wsmall[4] == L'5');
    for (int i = 0; i < 5; i++) {
        wsmall[i] = L'#';
    }
    CHECK(_snwprintf(wsmall, 1, L"%d", 42) == -1);
    CHECK(wsmall[0] == L'4' && wsmall[1] == L'#');
    /* Filled exactly: the characters, no terminator, and the length. */
    for (int i = 0; i < 5; i++) {
        wsmall[i] = L'#';
    }
    CHECK(_snwprintf(wsmall, 2, L"%d", 42) == 2);
    CHECK(wsmall[0] == L'4' && wsmall[1] == L'2' && wsmall[2] == L'#');
    /* A count of 0 with a buffer writes nothing and is a truncation. */
    for (int i = 0; i < 5; i++) {
        wsmall[i] = L'#';
    }
    CHECK(_snwprintf(wsmall, 0, L"%d", 42) == -1 && wsmall[0] == L'#');
    /* NULL with a count of 0 is the measurement, as _snprintf's is. */
    CHECK(_snwprintf(NULL, 0, L"%d", 42) == 2);
    CHECK(_snwprintf(NULL, 0, L"%ls", L"abcdef") == 6);
    CHECK(_snprintf(NULL, 0, "%d", 42) == 2);
    char mixed[] = "MiXeD 1";
    CHECK(_strlwr(mixed) == mixed && strcmp(mixed, "mixed 1") == 0);
    FILE *tmp = fopen("msvcrt_test.tmp", "w");
    CHECK(tmp != NULL && fputs("x", tmp) >= 0);
#ifndef __TINYC__
    /* mingw's _lock_file (its own: msvcrt.dll does not export one) enters
     * the CRITICAL_SECTION that follows a fopen'd FILE in msvcrt.dll
     * (_FILEX): it must be a real, free lock. TinyCC has no _lock_file. */
    _lock_file(tmp);
    _lock_file(tmp);
    CHECK(fputs("y", tmp) >= 0);
    _unlock_file(tmp);
    _unlock_file(tmp);
#endif
    CHECK(fclose(tmp) == 0);
    CHECK(remove("msvcrt_test.tmp") == 0 && remove("msvcrt_test.tmp") == -1);

    SECTION("strtod, the math functions, printf's floats");
    /* msvcrt's own strtod (mingw's headers send strtod to libmingwex):
     * the end, overflow, no number, values. */
    typedef double (*strtod_fn)(const char *, char **);
    strtod_fn msvcrt_strtod = (strtod_fn)GetProcAddress(GetModuleHandleA("msvcrt.dll"), "strtod");
    CHECK(msvcrt_strtod != NULL);
    char *end = NULL;
    CHECK(msvcrt_strtod(" 0.1x", &end) == 0.1 && *end == 'x');
    errno = 0;
    CHECK(msvcrt_strtod("1e400;", &end) == HUGE_VAL && errno == ERANGE && *end == ';');
    const char *none = "abc";
    CHECK(msvcrt_strtod(none, &end) == 0.0 && end == none);
    CHECK(msvcrt_strtod("1.7976931348623157e308", NULL) == DBL_MAX);
    CHECK(msvcrt_strtod("-2.5e-3", NULL) == -0.0025);

    /* msvcrt's math functions (looked up: gcc may inline or use
     * libmingwex's), exact results or within an ulp of them. */
    typedef double (*f1)(double);
    typedef double (*f2)(double, double);
    typedef int (*i1)(int);
    HMODULE crt = GetModuleHandleA("msvcrt.dll");
    f2 m_pow = (f2)GetProcAddress(crt, "pow"), m_fmod = (f2)GetProcAddress(crt, "fmod");
    f2 m_atan2 = (f2)GetProcAddress(crt, "atan2");
    f1 m_floor = (f1)GetProcAddress(crt, "floor"), m_ceil = (f1)GetProcAddress(crt, "ceil");
    f1 m_sqrt = (f1)GetProcAddress(crt, "sqrt"), m_sin = (f1)GetProcAddress(crt, "sin");
    f1 m_cos = (f1)GetProcAddress(crt, "cos"), m_exp = (f1)GetProcAddress(crt, "exp");
    f1 m_log = (f1)GetProcAddress(crt, "log"), m_log10 = (f1)GetProcAddress(crt, "log10");
    f1 m_tanh = (f1)GetProcAddress(crt, "tanh");
    i1 m_abs = (i1)GetProcAddress(crt, "abs");
    CHECK(m_pow && m_fmod && m_atan2 && m_floor && m_ceil && m_sqrt && m_sin && m_cos && m_exp
          && m_log && m_log10 && m_tanh && m_abs);
    CHECK(m_pow(2, 10) == 1024 && m_pow(9, 0.5) == 3 && m_pow(2, -1) == 0.5);
    CHECK(m_floor(-3.5) == -4 && m_ceil(3.2) == 4 && m_fmod(7.5, 2) == 1.5 && m_fmod(-7.5, 2) == -1.5);
    CHECK(m_sqrt(16) == 4 && m_sin(0) == 0 && m_cos(0) == 1 && m_exp(0) == 1 && m_log(1) == 0);
    CHECK(fabs(m_log10(1000) - 3) < 1e-15 && fabs(m_atan2(1, 1) * 4 - 3.141592653589793) < 1e-15);
    CHECK(fabs(m_sin(3.141592653589793 / 6) - 0.5) < 1e-15 && m_tanh(0) == 0 && m_abs(-4) == 4);
    CHECK(strcoll("apple", "banana") < 0 && strcoll("x", "x") == 0);
    CHECK(_difftime64(10, 4) == 6.0);

    /* printf's floating-point conversions as msvcrt.dll prints them. */
    static const struct { const char *fmt; double v; const char *want; } floats[] = {
        {"%.14g", 1.0 / 3, "0.33333333333333"},
        {"%.14g", 0.30000000000000004, "0.3"},
        {"%.14g", 1e100, "1e+100"},
        {"%.14g", 2.5e-5, "2.5e-005"},
        {"%.14g", 1024.0, "1024"},
        {"%e", 12345.678, "1.234568e+004"},
        {"%E", 0.000123, "1.230000E-004"},
        {"%g", 0.0001, "0.0001"},
        {"%g", 100000.0, "100000"},
        {"%g", 1e6, "1e+006"},
        {"%g", 123456789.0, "1.23457e+008"},
        {"%.3g", 99.96, "100"},
        {"%f", 1e20, "100000000000000000000.000000"},
        {"%.20f", 0.1, "0.10000000000000001000"},
        {"%08.3f", -3.14159, "-003.142"},
        {"%+.2e", 0.0, "+0.00e+000"},
        {"%.0f", 0.6, "1"},
        {"%#.0f", 2.0, "2."},
        {"%.1f", 0.96, "1.0"},
        {"%10.4f|", 3.14159265, "    3.1416|"},
    };
    for (size_t i = 0; i < sizeof floats / sizeof floats[0]; i++) {
        char got[64];
        sprintf(got, floats[i].fmt, floats[i].v);
        if (strcmp(got, floats[i].want) != 0) {
            printf("msvcrt_test: %s of %.17g gave \"%s\"\n", floats[i].fmt, floats[i].v, got);
        }
        CHECK(strcmp(got, floats[i].want) == 0);
    }

#ifndef __TINYC__
    {
        SECTION("wcschr, _ultoa, fwprintf to a narrow stream");
        const wchar_t *w = L"abc";
        CHECK(wcschr(w, L'b') == w + 1 && wcschr(w, L'z') == NULL && wcschr(w, 0) == w + 3);
        /* wcsrchr: the last one, the terminator for 0, NULL for absent. */
        const wchar_t *r = L"a.b.c";
        CHECK(wcsrchr(r, L'.') == r + 3 && wcsrchr(r, L'a') == r);
        CHECK(wcsrchr(r, L'z') == NULL && wcsrchr(r, 0) == r + 5);
        CHECK(wcsrchr(L"", L'a') == NULL);
        char num[40];
        CHECK(_ultoa(4000000000UL, num, 16) == num && strcmp(num, "ee6b2800") == 0);
        CHECK(__mb_cur_max == 1);
        FILE *wf = fopen("msvcrt_test_wide.txt", "w");
        CHECK(wf != NULL);
        CHECK(fwprintf(wf, L"%d-%ls", 5, L"x") == 3);
        CHECK(fputwc(L'z', wf) == L'z');
        fclose(wf);
        wf = fopen("msvcrt_test_wide.txt", "r");
        char back[16] = {0};
        CHECK(wf != NULL && fread(back, 1, sizeof back - 1, wf) == 4 && strcmp(back, "5-xz") == 0);
        fclose(wf);
        remove("msvcrt_test_wide.txt");
        SECTION("_beginthreadex, _endthreadex");
        unsigned code = 7, tid = 0;
        HANDLE t = (HANDLE)_beginthreadex(NULL, 0, thread_main, &code, 0, &tid);
        CHECK(t != NULL && tid != 0);
        CHECK(WaitForSingleObject(t, 10000) == WAIT_OBJECT_0);
        DWORD exit_code = 0;
        CHECK(GetExitCodeThread(t, &exit_code) && exit_code == 7);
        CloseHandle(t);
        SECTION("__dllonexit");
        exit_fn *table = malloc(32 * sizeof *table), *begin = table, *end = table;
        CHECK(__dllonexit(at_exit, &begin, &end) == at_exit);
        CHECK(end - begin == 1 && (void *)begin[0] == (void *)at_exit);
        free(begin);
        wide_checks();
        filezilla_checks();
        curl_checks();
        nginx_checks();
    }
    /* Defined in the block tcc does not build (tcc_self compiles this
     * file with tcc, whose headers declare neither function). */
    mesa_checks();
#endif

    printf("msvcrt_test: ok\n");
    return 0;
}
