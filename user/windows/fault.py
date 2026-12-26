#!/usr/bin/env python3
"""Where a program is: the fault of one that crashes, the threads of one that hangs.

run-all.ps1's `fault` field reads the Application log's Application Error
event (1000), which is never written for these programs: the runner sets
SEM_NOGPFAULTERRORBOX (so that crash.exe opens no dialog) and the error
mode is inherited, and a process with it set does not report its fault to
Windows Error Reporting. The log here holds no such event from any sweep,
while holding older ones, so the field reads "no Application Error event
found" for every program, crashes included.

This gets the same three facts by being the debugger instead, through
documented APIs (no disassembly, no decompilation: docs/CLEAN_ROOM.md):
CreateProcess with DEBUG_ONLY_THIS_PROCESS, then the second-chance
EXCEPTION_DEBUG_EVENT gives the code and address, VirtualQueryEx gives the
address's allocation base and GetModuleFileNameExW the module there, so
the offset is the address less that base. First-chance exceptions are
handed to the program, so one it handles itself is not reported.

    python fault.py user/bin/kernel32_sync_test.exe [...]
    python fault.py --report windows.json user/bin   # CI: each crashed one
    python fault.py --stacks <pid>                   # a running program

Prints one line per program: exception code, module+offset, and the
address; then, indented, the stack of every thread at the fault, the
faulting thread first. A program whose fault is intermittent is run
again until it faults, within a small budget, and the line says which
attempt it took; one that never faults in those runs says so, with how
many there were and the exit status it gave instead. The program is
started with _NO_DEBUG_HEAP=1, so the debugger does not give it the
debug heap (which Windows turns on for a process started under a
debugger) and its heap is the one it crashed with: msvcrt_test, which
crashed on every run of run-all.ps1 in three jobs, faulted under the
debug heap on the first re-run in one, the third in another and in none
of eight in the third.

--stacks is run-all.ps1's answer to a program that hangs: just before
it kills a program at its timeout it runs this on the process, which
suspends every thread, reads each one's context (GetThreadContext, or
Wow64GetThreadContext for a 32-bit program) and walks its stack with
dbghelp's StackWalk64, unwinding through each module's own unwind data
(.pdata on x64; frame pointers on x86). The first line is a one-line
summary (the report's `stacks` field), then every thread, the first
created first, each with its suspend count when the program had it
suspended. A frame reads `module+offset (symbol+displacement)`: the
symbol is the module's nearest export below the address when no PDB is
found (the System32 dbghelp loads none from a symbol server), so for a
function the module does not export it names a neighbour, and the
module+offset is the fact.
"""

import ctypes as C
import os
import sys
import time
from ctypes import wintypes as W

k32 = C.WinDLL("kernel32", use_last_error=True)
psapi = C.WinDLL("psapi", use_last_error=True)
dbghelp = C.WinDLL("dbghelp", use_last_error=True)

# The 64-bit handles and addresses ctypes would otherwise truncate to int.
for _f, _res, _args in [
    (k32.OpenProcess, C.c_void_p, [C.c_uint32, C.c_int, C.c_uint32]),
    (k32.OpenThread, C.c_void_p, [C.c_uint32, C.c_int, C.c_uint32]),
    (k32.CreateToolhelp32Snapshot, C.c_void_p, [C.c_uint32, C.c_uint32]),
    (k32.SuspendThread, C.c_uint32, [C.c_void_p]),
    (k32.ResumeThread, C.c_uint32, [C.c_void_p]),
    (k32.GetThreadContext, C.c_int, [C.c_void_p, C.c_void_p]),
    (k32.Wow64GetThreadContext, C.c_int, [C.c_void_p, C.c_void_p]),
    (k32.IsWow64Process, C.c_int, [C.c_void_p, C.POINTER(C.c_int)]),
    (k32.GetThreadTimes, C.c_int, [C.c_void_p] + [C.POINTER(C.c_uint64)] * 4),
    (k32.CloseHandle, C.c_int, [C.c_void_p]),
    (k32.TerminateProcess, C.c_int, [C.c_void_p, C.c_uint32]),
    (k32.VirtualQueryEx, C.c_size_t, [C.c_void_p, C.c_void_p, C.c_void_p, C.c_size_t]),
    (psapi.GetModuleFileNameExW, C.c_uint32, [C.c_void_p, C.c_void_p, C.c_wchar_p, C.c_uint32]),
    (psapi.GetMappedFileNameW, C.c_uint32, [C.c_void_p, C.c_void_p, C.c_wchar_p, C.c_uint32]),
    (dbghelp.SymSetOptions, C.c_uint32, [C.c_uint32]),
    (dbghelp.SymInitializeW, C.c_int, [C.c_void_p, C.c_wchar_p, C.c_int]),
    (dbghelp.SymCleanup, C.c_int, [C.c_void_p]),
    (dbghelp.SymFromAddrW, C.c_int, [C.c_void_p, C.c_uint64, C.POINTER(C.c_uint64), C.c_void_p]),
    (dbghelp.StackWalk64, C.c_int, [C.c_uint32, C.c_void_p, C.c_void_p, C.c_void_p,
                                    C.c_void_p, C.c_void_p, C.c_void_p, C.c_void_p,
                                    C.c_void_p]),
]:
    _f.restype, _f.argtypes = _res, _args

DEBUG_ONLY_THIS_PROCESS = 0x00000002
CREATE_NO_WINDOW = 0x08000000
EXCEPTION_DEBUG_EVENT = 1
EXIT_PROCESS_DEBUG_EVENT = 5
DBG_CONTINUE = 0x00010002
DBG_EXCEPTION_NOT_HANDLED = 0x80010001
STATUS_BREAKPOINT = 0x80000003
STATUS_WX86_BREAKPOINT = 0x4000001F
INFINITE = 0xFFFFFFFF

# The codes these programs are expected to produce, for the printout.
NAMES = {
    0xC0000005: "STATUS_ACCESS_VIOLATION",
    0xC000001D: "STATUS_ILLEGAL_INSTRUCTION",
    0xC0000025: "STATUS_NONCONTINUABLE_EXCEPTION",
    0xC0000026: "STATUS_INVALID_DISPOSITION",
    0xC000008C: "STATUS_ARRAY_BOUNDS_EXCEEDED",
    0xC0000094: "STATUS_INTEGER_DIVIDE_BY_ZERO",
    0xC0000096: "STATUS_PRIVILEGED_INSTRUCTION",
    0xC00000FD: "STATUS_STACK_OVERFLOW",
    0xC0000135: "STATUS_DLL_NOT_FOUND",
    0xC0000139: "STATUS_ENTRYPOINT_NOT_FOUND",
    0xC0000374: "STATUS_HEAP_CORRUPTION",
    0xC0000409: "STATUS_STACK_BUFFER_OVERRUN",
    0xC000041D: "STATUS_FATAL_USER_CALLBACK_EXCEPTION",
}


class EXCEPTION_RECORD(C.Structure):
    _fields_ = [
        ("ExceptionCode", C.c_uint32),
        ("ExceptionFlags", C.c_uint32),
        ("ExceptionRecord", C.c_void_p),
        ("ExceptionAddress", C.c_void_p),
        ("NumberParameters", C.c_uint32),
        ("ExceptionInformation", C.c_ulonglong * 15),
    ]


class EXCEPTION_DEBUG_INFO(C.Structure):
    _fields_ = [("ExceptionRecord", EXCEPTION_RECORD), ("dwFirstChance", C.c_uint32)]


class DEBUG_EVENT_U(C.Union):
    # EXIT_PROCESS_DEBUG_INFO is the exit status alone.
    _fields_ = [("Exception", EXCEPTION_DEBUG_INFO), ("ExitCode", C.c_uint32),
                ("raw", C.c_byte * 176)]


class DEBUG_EVENT(C.Structure):
    _fields_ = [
        ("dwDebugEventCode", C.c_uint32),
        ("dwProcessId", C.c_uint32),
        ("dwThreadId", C.c_uint32),
        ("u", DEBUG_EVENT_U),
    ]


class STARTUPINFOW(C.Structure):
    _fields_ = [
        ("cb", C.c_uint32), ("lpReserved", C.c_wchar_p), ("lpDesktop", C.c_wchar_p),
        ("lpTitle", C.c_wchar_p), ("dwX", C.c_uint32), ("dwY", C.c_uint32),
        ("dwXSize", C.c_uint32), ("dwYSize", C.c_uint32), ("dwXCountChars", C.c_uint32),
        ("dwYCountChars", C.c_uint32), ("dwFillAttribute", C.c_uint32),
        ("dwFlags", C.c_uint32), ("wShowWindow", C.c_uint16), ("cbReserved2", C.c_uint16),
        ("lpReserved2", C.c_void_p), ("hStdInput", C.c_void_p),
        ("hStdOutput", C.c_void_p), ("hStdError", C.c_void_p),
    ]


class PROCESS_INFORMATION(C.Structure):
    _fields_ = [("hProcess", C.c_void_p), ("hThread", C.c_void_p),
                ("dwProcessId", C.c_uint32), ("dwThreadId", C.c_uint32)]


class MEMORY_BASIC_INFORMATION(C.Structure):
    _fields_ = [
        ("BaseAddress", C.c_void_p), ("AllocationBase", C.c_void_p),
        ("AllocationProtect", C.c_uint32), ("__pad0", C.c_uint32),
        ("RegionSize", C.c_size_t), ("State", C.c_uint32),
        ("Protect", C.c_uint32), ("Type", C.c_uint32), ("__pad1", C.c_uint32),
    ]


def module_at(h_process, addr):
    """(module path, allocation base) holding `addr` in that process.

    GetModuleFileNameExW reads the loader's list, which in a 32-bit
    program seen from this 64-bit process holds the 64-bit modules only;
    GetMappedFileNameW names the image file mapped there, whichever."""
    mbi = MEMORY_BASIC_INFORMATION()
    if not k32.VirtualQueryEx(h_process, C.c_void_p(addr), C.byref(mbi), C.sizeof(mbi)):
        return None, None
    base = mbi.AllocationBase
    if not base:
        return None, None
    buf = C.create_unicode_buffer(32768)
    n = psapi.GetModuleFileNameExW(h_process, C.c_void_p(base), buf, len(buf))
    if not n and mbi.Type == MEM_IMAGE:
        n = psapi.GetMappedFileNameW(h_process, C.c_void_p(base), buf, len(buf))
    return (buf.value if n else None), base


# --- Stacks: every thread of a process, walked by dbghelp ---------------

MEM_IMAGE = 0x1000000
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
THREAD_SUSPEND_RESUME = 0x0002
THREAD_GET_CONTEXT = 0x0008
THREAD_QUERY_INFORMATION = 0x0040
TH32CS_SNAPTHREAD = 0x00000004
INVALID_HANDLE = C.c_void_p(-1).value
IMAGE_FILE_MACHINE_I386 = 0x014C
IMAGE_FILE_MACHINE_AMD64 = 0x8664
ADDR_MODE_FLAT = 3
# winnt.h: CONTEXT_AMD64 | CONTROL | INTEGER | FLOATING_POINT, and the
# x64 CONTEXT's size and register offsets; WOW64_CONTEXT's for x86.
CONTEXT_FULL_AMD64 = 0x0010000B
CONTEXT_SIZE_AMD64 = 0x4D0
AMD64_FLAGS, AMD64_RSP, AMD64_RBP, AMD64_RIP = 0x30, 0x98, 0xA0, 0xF8
WOW64_CONTEXT_FULL = 0x00010007
WOW64_CONTEXT_SIZE = 0x2CC
WOW64_EBP, WOW64_EIP, WOW64_ESP = 0xB4, 0xB8, 0xC4
# dbghelp's options: undecorated names, modules read when first needed,
# no dialogs and no prompts, and the 32-bit modules of a WOW64 process.
SYMOPT_UNDNAME = 0x2
SYMOPT_DEFERRED_LOADS = 0x4
SYMOPT_FAIL_CRITICAL_ERRORS = 0x200
SYMOPT_INCLUDE_32BIT_MODULES = 0x2000
SYMOPT_NO_PROMPTS = 0x80000
# A stack is walked to its end, or to WALK_LIMIT frames; the innermost
# HEAD_FRAMES and the outermost TAIL_FRAMES are shown. Both ends matter:
# a fault inside the exception dispatcher recurses until the stack runs
# out, and the fault that started it is then only at the outer end.
WALK_LIMIT = 8192
HEAD_FRAMES = 32
TAIL_FRAMES = 24


class THREADENTRY32(C.Structure):
    _fields_ = [("dwSize", C.c_uint32), ("cntUsage", C.c_uint32),
                ("th32ThreadID", C.c_uint32), ("th32OwnerProcessID", C.c_uint32),
                ("tpBasePri", C.c_int32), ("tpDeltaPri", C.c_int32), ("dwFlags", C.c_uint32)]


class ADDRESS64(C.Structure):
    _fields_ = [("Offset", C.c_uint64), ("Segment", C.c_uint16), ("Mode", C.c_uint32)]


class STACKFRAME64(C.Structure):
    # KDHELP64 last: kernel-mode help, unused here, so room is enough.
    _fields_ = [("AddrPC", ADDRESS64), ("AddrReturn", ADDRESS64), ("AddrFrame", ADDRESS64),
                ("AddrStack", ADDRESS64), ("AddrBStore", ADDRESS64),
                ("FuncTableEntry", C.c_void_p), ("Params", C.c_uint64 * 4),
                ("Far", C.c_int32), ("Virtual", C.c_int32), ("Reserved", C.c_uint64 * 3),
                ("KdHelp", C.c_byte * 192)]


class SYMBOL_INFOW(C.Structure):
    _fields_ = [("SizeOfStruct", C.c_uint32), ("TypeIndex", C.c_uint32),
                ("Reserved", C.c_uint64 * 2), ("Index", C.c_uint32), ("Size", C.c_uint32),
                ("ModBase", C.c_uint64), ("Flags", C.c_uint32), ("Value", C.c_uint64),
                ("Address", C.c_uint64), ("Register", C.c_uint32), ("Scope", C.c_uint32),
                ("Tag", C.c_uint32), ("NameLen", C.c_uint32), ("MaxNameLen", C.c_uint32),
                ("Name", C.c_wchar * 512)]


# sizeof(SYMBOL_INFOW) with its one-character Name, which dbghelp checks.
SYMBOL_INFOW_SIZE = 88


def is_wow64(h_process):
    flag = C.c_int(0)
    return bool(k32.IsWow64Process(h_process, C.byref(flag)) and flag.value)


def thread_ids(pid):
    """The process's threads, the first created first (the main thread
    leads, which is the order a reader looks for)."""
    snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
    if snap in (None, INVALID_HANDLE):
        return []
    ids = []
    te = THREADENTRY32()
    te.dwSize = C.sizeof(te)
    ok = k32.Thread32First(C.c_void_p(snap), C.byref(te))
    while ok:
        if te.th32OwnerProcessID == pid:
            ids.append(te.th32ThreadID)
        ok = k32.Thread32Next(C.c_void_p(snap), C.byref(te))
    k32.CloseHandle(snap)

    def created(tid):
        h = k32.OpenThread(THREAD_QUERY_INFORMATION, False, tid)
        if not h:
            return 0
        times = [C.c_uint64() for _ in range(4)]
        k32.GetThreadTimes(h, *[C.byref(t) for t in times])
        k32.CloseHandle(h)
        return times[0].value

    return sorted(ids, key=created)


def where(h_process, addr):
    """`module+0xoffset (symbol+0xdisp)`, or the bare address."""
    mod, base = module_at(h_process, addr)
    text = f"{os.path.basename(mod)}+0x{addr - base:x}" if mod else f"0x{addr:x}"
    sym = SYMBOL_INFOW()
    sym.SizeOfStruct = SYMBOL_INFOW_SIZE
    sym.MaxNameLen = len(sym.Name)
    disp = C.c_uint64(0)
    if dbghelp.SymFromAddrW(h_process, addr, C.byref(disp), C.byref(sym)):
        text += f" ({sym.Name}+0x{disp.value:x})"
    return text


def walk(h_process, h_thread, wow64):
    """The frames of a stopped thread, innermost first: (number, `where`
    text) pairs, with (None, note) where frames are left out."""
    raw = C.create_string_buffer(CONTEXT_SIZE_AMD64 + 16)
    ctx = (C.addressof(raw) + 15) & ~15  # CONTEXT is 16-byte aligned
    frame = STACKFRAME64()
    if wow64:
        machine = IMAGE_FILE_MACHINE_I386
        C.c_uint32.from_address(ctx).value = WOW64_CONTEXT_FULL
        if not k32.Wow64GetThreadContext(h_thread, ctx):
            return [(None, f"(Wow64GetThreadContext failed, error {C.get_last_error()})")]
        pc = C.c_uint32.from_address(ctx + WOW64_EIP).value
        fp = C.c_uint32.from_address(ctx + WOW64_EBP).value
        sp = C.c_uint32.from_address(ctx + WOW64_ESP).value
    else:
        machine = IMAGE_FILE_MACHINE_AMD64
        C.c_uint32.from_address(ctx + AMD64_FLAGS).value = CONTEXT_FULL_AMD64
        if not k32.GetThreadContext(h_thread, ctx):
            return [(None, f"(GetThreadContext failed, error {C.get_last_error()})")]
        pc = C.c_uint64.from_address(ctx + AMD64_RIP).value
        fp = C.c_uint64.from_address(ctx + AMD64_RBP).value
        sp = C.c_uint64.from_address(ctx + AMD64_RSP).value
    for field, value in (("AddrPC", pc), ("AddrFrame", fp), ("AddrStack", sp)):
        getattr(frame, field).Offset = value
        getattr(frame, field).Mode = ADDR_MODE_FLAT
    table = C.cast(dbghelp.SymFunctionTableAccess64, C.c_void_p)
    module_base = C.cast(dbghelp.SymGetModuleBase64, C.c_void_p)
    pcs, seen = [], set()
    while len(pcs) < WALK_LIMIT:
        if not dbghelp.StackWalk64(machine, h_process, h_thread, C.byref(frame), ctx,
                                   None, table, module_base, None):
            break
        pc = frame.AddrPC.Offset
        if not pc or (pc, frame.AddrStack.Offset) in seen:
            break
        seen.add((pc, frame.AddrStack.Offset))
        pcs.append(pc)
    if not pcs:
        return [(None, f"(no frame: pc 0x{pc:x}, sp 0x{sp:x})")]
    return shown_frames(pcs, len(pcs) == WALK_LIMIT, lambda a: where(h_process, a))


def shown_frames(pcs, cut, name):
    """The (number, text) lines for a walked stack: all of it, or its
    innermost HEAD_FRAMES and outermost TAIL_FRAMES with a note between;
    `cut` says the walk stopped at WALK_LIMIT, not at the stack's end."""
    keep = list(enumerate(pcs))
    if len(pcs) > HEAD_FRAMES + TAIL_FRAMES:
        hidden = len(pcs) - HEAD_FRAMES - TAIL_FRAMES
        out = [(i, name(a)) for i, a in keep[:HEAD_FRAMES]]
        out.append((None, f"({hidden} frames between are left out)"))
        out.extend((i, name(a)) for i, a in keep[-TAIL_FRAMES:])
    else:
        out = [(i, name(a)) for i, a in keep]
    if cut:
        out.append((None, f"(the walk stopped at {WALK_LIMIT} frames: the stack goes on)"))
    return out


def stacks(h_process, pid, first=None, frozen=False):
    """Every thread's stack, as (summary, lines).

    `first` is a thread to put first (the faulting one). `frozen`: the
    process is stopped at a debug event, so its threads' suspend counts
    say nothing about the program and are not printed."""
    dbghelp.SymSetOptions(SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS | SYMOPT_FAIL_CRITICAL_ERRORS
                          | SYMOPT_INCLUDE_32BIT_MODULES | SYMOPT_NO_PROMPTS)
    if not dbghelp.SymInitializeW(h_process, None, True):
        return (f"no stacks: SymInitialize failed, error {C.get_last_error()}", [])
    wow64 = is_wow64(h_process)
    ids = thread_ids(pid)
    if first in ids:
        ids.remove(first)
        ids.insert(0, first)
    lines, suspended, summary = [], 0, None
    access = THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_INFORMATION
    # Every thread is suspended before any is read, so that the stacks are
    # one moment's: a thread holding a lock and the one waiting for it are
    # seen together, not a walk apart.
    held = []
    for tid in ids:
        h = k32.OpenThread(access, False, tid)
        if not h:
            held.append((tid, None, f"OpenThread failed, error {C.get_last_error()}"))
            continue
        before = k32.SuspendThread(h)
        held.append((tid, h, before))
    for tid, h, before in held:
        if h is None:
            lines.append(f"thread {tid}: {before}")
            continue
        label = f"thread {tid}"
        if tid == first:
            label += " (the faulting thread)"
        if before == 0xFFFFFFFF:
            label += " (SuspendThread failed: read while it ran)"
        elif before and not frozen:
            suspended += 1
            label += f" (suspended before this capture: suspend count {before})"
        frames = walk(h_process, h, wow64)
        lines.append(label)
        lines.extend(f"  #{i:<2} {f}" if i is not None else f"  {f}" for i, f in frames)
        if summary is None:
            summary = f"thread {tid}: " + " < ".join(f for _, f in frames[:4])
    for tid, h, before in held:
        if h is not None:
            if before != 0xFFFFFFFF:
                k32.ResumeThread(h)
            k32.CloseHandle(h)
    dbghelp.SymCleanup(h_process)
    head = f"{len(ids)} thread(s)"
    if wow64:
        head += " (32-bit)"
    if suspended:
        head += f", {suspended} suspended by the program"
    return (f"{head}; {summary}" if summary else head, lines)


def stacks_of_pid(pid):
    """--stacks: the summary line, then every thread's stack."""
    hp = k32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
    if not hp:
        print(f"no stacks: OpenProcess({pid}) failed, error {C.get_last_error()}")
        return 1
    summary, lines = stacks(hp, pid)
    k32.CloseHandle(hp)
    print(summary)
    for line in lines:
        print(line)
    return 0


class Outcome:
    """What one run under the debugger ended with: `verdict` the line,
    `faulted` whether it was a fatal exception, `stack` the indented
    lines of every thread's stack at the fault or at the 60 s limit."""

    def __init__(self, verdict, faulted=False, stack=()):
        self.verdict, self.faulted, self.stack = verdict, faulted, list(stack)


def run(path):
    si, pi = STARTUPINFOW(), PROCESS_INFORMATION()
    si.cb = C.sizeof(si)
    # The heap the program crashed with, not the debug heap Windows gives
    # a process started under a debugger (the child inherits this).
    os.environ["_NO_DEBUG_HEAP"] = "1"
    ok = k32.CreateProcessW(
        C.c_wchar_p(path), None, None, None, False,
        C.c_uint32(DEBUG_ONLY_THIS_PROCESS | CREATE_NO_WINDOW),
        None, C.c_wchar_p(os.path.dirname(os.path.abspath(path))),
        C.byref(si), C.byref(pi))
    if not ok:
        return Outcome(f"CreateProcess failed, error {C.get_last_error()}")
    ev = DEBUG_EVENT()
    seen_initial_bp = False
    outcome = None
    # STATUS_FATAL_USER_CALLBACK_EXCEPTION is ntdll reporting that an
    # exception escaped a callback, always at the same dispatcher address:
    # the cause is the first-chance exception before it, so keep those.
    earlier = []
    while True:
        if not k32.WaitForDebugEvent(C.byref(ev), C.c_uint32(60000)):
            if outcome is None:
                # Running, not stopped at an event: where every thread is.
                summary, lines = stacks(pi.hProcess, pi.dwProcessId)
                outcome = Outcome(f"no debug event within 60 s; {summary}",
                                  stack=lines)
            k32.TerminateProcess(pi.hProcess, 1)
            break
        code = DBG_CONTINUE
        if ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT:
            rec = ev.u.Exception.ExceptionRecord
            first = ev.u.Exception.dwFirstChance
            exc, addr = rec.ExceptionCode, rec.ExceptionAddress or 0
            if exc in (STATUS_BREAKPOINT, STATUS_WX86_BREAKPOINT) and not seen_initial_bp:
                seen_initial_bp = True          # the loader's own breakpoint
                code = DBG_CONTINUE
            elif first:
                # Let the program's own handlers have it first, but remember
                # it: a handled one is invisible afterwards.
                mod, base = module_at(pi.hProcess, addr)
                where_ = f"{os.path.basename(mod)}+0x{addr - base:x}" if mod else f"0x{addr:x}"
                item = f"0x{exc:08x} {NAMES.get(exc, '')} at {where_}".rstrip()
                if not earlier or earlier[-1] != item:
                    earlier.append(item)
                code = DBG_EXCEPTION_NOT_HANDLED
            else:
                name = NAMES.get(exc, "")
                mod, base = module_at(pi.hProcess, addr)
                where_ = "unknown module"
                if mod:
                    where_ = f"{os.path.basename(mod)}+0x{addr - base:x}"
                extra = ""
                if exc == 0xC0000005 and rec.NumberParameters >= 2:
                    kind = {0: "read", 1: "write", 8: "execute"}.get(
                        rec.ExceptionInformation[0], str(rec.ExceptionInformation[0]))
                    extra = f", {kind} of 0x{rec.ExceptionInformation[1]:x}"
                verdict = (f"0x{exc:08x} {name} at {where_} "
                           f"(address 0x{addr:x}{extra})")
                if earlier:
                    verdict += "; first-chance before it: " + " then ".join(earlier[-3:])
                # The process is stopped at this event: every thread is
                # where the fault found it.
                _, lines = stacks(pi.hProcess, pi.dwProcessId, first=ev.dwThreadId,
                                  frozen=True)
                outcome = Outcome(verdict, faulted=True, stack=lines)
                k32.TerminateProcess(pi.hProcess, 1)
                code = DBG_CONTINUE
        elif ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT:
            if outcome is None:
                outcome = Outcome(f"exited 0x{ev.u.ExitCode:08x} with no fatal exception")
            k32.ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, C.c_uint32(DBG_CONTINUE))
            break
        k32.ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, C.c_uint32(code))
    k32.CloseHandle(pi.hThread)
    k32.CloseHandle(pi.hProcess)
    return outcome or Outcome("ended with no exit event")


# A crashed program is run again until it faults: at most this many times,
# and no longer than this in all. Both are sampling budgets, spent only on
# a program the report already shows crashing.
ATTEMPTS = 8
BUDGET_S = 30.0


def until_it_faults(path):
    """`run` the program until it faults, bounded by ATTEMPTS and BUDGET_S.

    The exit code in the report already says the program faulted, so a
    single re-run that does not fault is an under-sampled measurement and
    not a contradiction of it. Measured: loader_test exits 0xc0000005 on
    one run of the windows job and 0 on the next, on the same commit, and
    one re-run under the debugger left "exited with no fatal exception"
    and no address -- so neither occurrence said where it faulted, and the
    second was no better placed than the first. Repeating costs nothing on
    a run where nothing crashed, and the attempt it faults on is itself
    the measurement of how reproducible the fault is. A run that does not
    fault says how it ended instead (its exit status), which tells a
    program that went on to fail a check from one that passed.
    """
    start = time.monotonic()
    ends = []
    for attempt in range(1, ATTEMPTS + 1):
        outcome = run(path)
        if outcome.faulted:
            if attempt > 1:
                outcome.verdict += f" (on attempt {attempt} of up to {ATTEMPTS})"
            return outcome
        ends.append(outcome.verdict)
        if time.monotonic() - start > BUDGET_S:
            return Outcome(f"no fatal exception in {attempt} runs, the {BUDGET_S:.0f} s "
                           f"budget spent: {seen(ends)}", stack=outcome.stack)
    return Outcome(f"no fatal exception in {ATTEMPTS} runs: {seen(ends)}",
                   stack=outcome.stack)


def seen(ends):
    """How the runs that did not fault ended, each once with its count."""
    counts = {}
    for e in ends:
        counts[e] = counts.get(e, 0) + 1
    return "; ".join(e if n == 1 else f"{e} ({n} times)" for e, n in counts.items())


def crashed(report_path):
    """The programs run-all.ps1's report shows ending with a fatal
    exception status (0xC0000000-0xCFFFFFFF, or 0x80000001-0x8000FFFF such
    as STATUS_GUARD_PAGE_VIOLATION), with their executables beside it."""
    import json
    with open(report_path, encoding="utf-8-sig") as f:
        report = json.load(f)
    out = []
    for r in report["results"]:
        code = r.get("exit")
        if code is None:
            continue
        code &= 0xFFFFFFFF
        if code >> 28 == 0xC or 0x80000001 <= code <= 0x8000FFFF:
            out.append((r["program"], code))
    return out


def details(title, lines, indent="  "):
    """A collapsed Markdown block of `lines`, under a list item."""
    if not lines:
        return []
    out = [f"{indent}<details><summary>{title}</summary>", "", f"{indent}```"]
    out += [indent + line for line in lines]
    out += [f"{indent}```", "", f"{indent}</details>"]
    return out


def main(argv):
    if not argv:
        print(__doc__)
        return 2
    if argv[0] == "--stacks":
        return stacks_of_pid(int(argv[1]))
    if argv[0] == "--report":
        # CI: run each crashed program of a run-all.ps1 report again under
        # the debugger (without the arguments run-all may have given it)
        # and print a Markdown section, one line per program and its
        # threads' stacks at the fault. A fault that
        # does not happen on the first re-run is sampled a few more times
        # (until_it_faults), so an intermittent one still leaves an
        # address; the attempt it took separates "crashes every time on
        # this runner" from "crashes one run in eight".
        report, bin_dir = argv[1], argv[2]
        programs = crashed(report)
        print("### Fault signatures of the programs that crashed")
        print()
        if not programs:
            print("None crashed.")
        for name, code in programs:
            path = os.path.join(bin_dir, name + ".exe")
            if not os.path.exists(path):
                print(f"- `{name}` (exit 0x{code:08x}): no {name}.exe to run again")
                continue
            outcome = until_it_faults(path)
            print(f"- `{name}` (exit 0x{code:08x}), again under the debugger: "
                  f"{outcome.verdict}")
            title = ("every thread's stack at the fault" if outcome.faulted
                     else "every thread's stack at the 60 s limit")
            for line in details(title, outcome.stack):
                print(line)
        return 0
    for path in argv:
        outcome = run(path)
        print(f"{os.path.basename(path):24} {outcome.verdict}")
        for line in outcome.stack:
            print("    " + line)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
