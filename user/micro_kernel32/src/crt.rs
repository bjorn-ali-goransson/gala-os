//! What a program or the compiler takes from the C runtime.

use core::arch::global_asm;

#[unsafe(no_mangle)]
pub static _fltused: i32 = 0x9875;

#[unsafe(no_mangle)]
pub extern "C" fn pow(x: f64, y: f64) -> f64 {
    libm::pow(x, y)
}

#[unsafe(no_mangle)]
pub extern "C" fn powf(x: f32, y: f32) -> f32 {
    libm::powf(x, y)
}

// The memory functions the compiler calls. `rep` keeps them from being
// compiled into calls to themselves.
global_asm!(
    ".globl memcpy",
    ".globl memmove",
    "memcpy:",
    "memmove:",
    "mov rax, rcx",
    "mov r9, rdi",
    "mov r10, rsi",
    "mov rdi, rcx",
    "mov rsi, rdx",
    "mov rcx, r8",
    "mov r11, rdi",
    "sub r11, rsi",
    "cmp r11, r8",
    "jb 2f",
    "rep movsb",
    "jmp 3f",
    // The destination starts inside the source: from the end.
    "2:",
    "lea rsi, [rsi + rcx - 1]",
    "lea rdi, [rdi + rcx - 1]",
    "std",
    "rep movsb",
    "cld",
    "3:",
    "mov rdi, r9",
    "mov rsi, r10",
    "ret",
    ".globl memset",
    "memset:",
    "mov r9, rdi",
    "mov r10, rcx",
    "mov rdi, rcx",
    "mov eax, edx",
    "mov rcx, r8",
    "rep stosb",
    "mov rdi, r9",
    "mov rax, r10",
    "ret",
    ".globl memcmp",
    "memcmp:",
    "xor eax, eax",
    "2:",
    "test r8, r8",
    "je 3f",
    "movzx eax, byte ptr [rcx]",
    "movzx r9d, byte ptr [rdx]",
    "inc rcx",
    "inc rdx",
    "dec r8",
    "sub eax, r9d",
    "je 2b",
    "3:",
    "ret",
    ".globl strlen",
    "strlen:",
    "mov rax, rcx",
    "2:",
    "cmp byte ptr [rax], 0",
    "je 3f",
    "inc rax",
    "jmp 2b",
    "3:",
    "sub rax, rcx",
    "ret",
    // Never called: nothing here unwinds (panics end the process).
    ".globl __CxxFrameHandler3",
    "__CxxFrameHandler3:",
    "ud2",
    // Touches each page of a large frame (rax bytes) in turn, so that the
    // stack's guard page moves; every register is kept.
    ".globl __chkstk",
    "__chkstk:",
    "push rcx",
    "push rax",
    "lea rcx, [rsp + 24]",
    "2:",
    "cmp rax, 4096",
    "jb 3f",
    "sub rcx, 4096",
    "test byte ptr [rcx], 0",
    "sub rax, 4096",
    "jmp 2b",
    "3:",
    "sub rcx, rax",
    "test byte ptr [rcx], 0",
    "pop rax",
    "pop rcx",
    "ret",
);
