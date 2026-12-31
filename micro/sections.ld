/* What every board's image has where; the board's script gives FLASH and
 * RAM their real sizes, and a build that exceeds them does not link.
 *
 * RAM, from the bottom: the fault handlers' stack, .data with the board's code
 * that runs from RAM (<board>/hot.ld), .bss (the page pool is most of it), and
 * what is left is the kernel's stack. Both stacks end at a stack limit
 * register's address (board/mod.rs). */
ENTRY(reset)

/* The fault handlers' stack; the least the kernel's may be: `cargo xtask
 * micro-test` measures under 24 KB in use (a `Kernel` is 12 KB of it, made
 * from a 9 KB temporary) and fails when less than 2 KB are left over. */
HANDLER_STACK = 2K;
MIN_STACK = 25K;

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
        INCLUDE hot.ld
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
