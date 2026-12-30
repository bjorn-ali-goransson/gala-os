/* What every board's image has where; the board's script gives FLASH and
 * RAM their real sizes, and a build that exceeds them does not link.
 *
 * RAM, from the bottom: the fault handlers' stack, .data with the code that
 * runs for every x86 instruction, .bss (the page pool is most of it), and
 * what is left is the kernel's stack. Both stacks end at a stack limit
 * register's address (board/mod.rs). */
ENTRY(reset)

/* The fault handlers' stack; the least the kernel's may be. */
HANDLER_STACK = 2K;
MIN_STACK = 20K;

SECTIONS
{
    .vectors ORIGIN(FLASH) : {
        KEEP(*(.vectors))
        /* The RP2350's boot block: in the first 4 KB. */
        KEEP(*(.boot_block))
    } > FLASH
    .handler_stack ORIGIN(RAM) (NOLOAD) : ALIGN(8) {
        __handler_stack_bottom = .;
        . += HANDLER_STACK;
        __handler_stack_top = .;
    } > RAM
    .data : ALIGN(8) {
        __data_start = .;
        /* The interpreter's inner loop, copied to RAM with the data. A
         * microcontroller's flash hangs on a serial bus behind a small
         * cache (the RP2350's: 16 KB): a miss costs it about a hundred
         * cycles, and one x86 instruction runs through more code than the
         * cache holds. Functions by their mangled names; this comes before
         * .text, which takes the rest. `cargo xtask micro-test --rp2350`
         * fails if the names no longer match. */
        *(.text.*5board4main)
        *(.text.*x64emu4exec4exec* .text.*x64emu4exec3aluI*)
        *(.text.*x64emu4exec4loadI* .text.*x64emu4exec5storeI*)
        *(.text.*x64emu4exec4readI* .text.*x64emu4exec5writeI*)
        *(.text.*x64emu4exec4pushI* .text.*x64emu4exec3popI*)
        *(.text.*x64emu4exec7get_reg .text.*x64emu4exec7set_reg)
        *(.text.*x64emu4exec2ea .text.*x64emu4exec6offset)
        *(.text.*x64emu4execINtB*_6Linear* .text.*x64emu5flags*)
        *(.text.*x64emu6decode*)
        *(.text.*gala_micro3mem*)
        *(.text.*compiler_builtins3mem* .text.__aeabi_mem*)
        . = ALIGN(8);
        *(.data .data.*)
        . = ALIGN(4);
        __data_end = .;
    } > RAM AT > FLASH
    __data_load = LOADADDR(.data);

    .text : { *(.text .text.*) } > FLASH
    .rodata : { *(.rodata .rodata.*) } > FLASH
    .programs : ALIGN(4) { *(.programs) } > FLASH

    __flash_start = ORIGIN(FLASH);
    __flash_end = LOADADDR(.programs) + SIZEOF(.programs);
    .bss (NOLOAD) : ALIGN(8) {
        __bss_start = .;
        *(.bss .bss.* COMMON)
        . = ALIGN(8);
        __bss_end = .;
    } > RAM
    __stack_bottom = __bss_end;
    __stack_top = ORIGIN(RAM) + LENGTH(RAM);

    /DISCARD/ : { *(.ARM.exidx .ARM.exidx.* .ARM.extab .ARM.extab.*) }
}

ASSERT(__flash_end <= ORIGIN(FLASH) + LENGTH(FLASH), "gala micro: the image does not fit the flash");
ASSERT(__bss_end + MIN_STACK <= __stack_top, "gala micro: too little RAM left for the kernel's stack (MIN_STACK in micro/sections.ld): lower BOARD_PAGES in micro/src/lib.rs");
