/* What finds, decodes, translates and leaves a program's code (x64thumb),
 * copied to RAM with the data. The RP2350's flash hangs on a serial bus
 * behind a cache of 16 KB: a miss costs about a hundred cycles, and an
 * instruction's translation runs through more code than the cache holds. The
 * interpreter (x64emu) stays in flash but for its decoder: it runs what is
 * not worth a translation. Functions by their mangled names; this comes
 * before .text, which takes the rest. `cargo xtask micro-test --rp2350`
 * fails if the names no longer match. */
*(.text.*gala_micro3jit3run* .text.*3jit9Processor5enter)
*(.text.*8x64thumb6decode* .text.*8x64thumb6rip_of*)
*(.text.*8x64thumbNt*3Jit4find .text.*8x64thumbNt*3Jit5write .text.*8x64thumbNt*3Jit4link .text.*8x64thumbNt*3Jit5holds)
*(.text.*8x64thumb7context*7Context6settle .text.*8x64thumb7context*6Access4size)
*(.text.*8x64thumb3t32*)
*(.text.*8x64thumb9translate9translate .text.*8x64thumb9translate7is_wide .text.*8x64thumb9translate*4Pend*)
/* (Of `T` not `one`, `cond` and the shifts: they are large, each part of
 * them runs seldom.) */
*(.text.*8x64thumb9translate*1T2ea .text.*8x64thumb9translate*1T3[acfl]* .text.*8x64thumb9translate*1T3op2)
*(.text.*8x64thumb9translate*1T3set .text.*8x64thumb9translate*1T4both .text.*8x64thumb9translate*1T4call)
*(.text.*8x64thumb9translate*1T4[d-z]* .text.*8x64thumb9translate*1T5[a-r]*)
*(.text.*8x64thumb9translate*1T6access .text.*8x64thumb9translate*1T6loaded .text.*8x64thumb9translate*1T7shelter)
*(.text.*8x64thumb9translate*1T9moved_rsp)
*(.text.*x64emu4fast9decode_at* .text.*x64emu6decode*)
*(.text.*x64emu4fast9run_local* .text.*4fast5Local4code*)
*(.text.*gala_micro3memNt*5Space5check .text.*gala_micro3memNt*5Space3seg .text.*gala_micro3memNt*5Space4code*)
*(.text.*gala_micro3memNt*5Space7read_as .text.*gala_micro3memNt*5Space11first_after .text.*gala_micro3memNt*5Space5reach)
*(.text.*gala_micro3memNt*5Space13frame_at_hand .text.*gala_micro3elf*5Image4page .text.*gala_micro2pe*5Image4page)
/* The monitor's: its lines cannot wait for the flash at all. */
*(.text.*gala_micro3dvi4draw* .text.*gala_micro3dvi12draw_picture* .text.*rp23506screen4scan*)
*(.text.*compiler_builtins3mem* .text.__aeabi_mem*)
. = ALIGN(8);
