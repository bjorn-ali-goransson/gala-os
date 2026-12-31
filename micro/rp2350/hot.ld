/* The interpreter's inner loop, copied to RAM with the data. The RP2350's
 * flash hangs on a serial bus behind a cache of 16 KB: a miss costs about a
 * hundred cycles, and one x86 instruction runs through more code than the
 * cache holds. Functions by their mangled names; this comes before .text,
 * which takes the rest. `cargo xtask micro-test --rp2350` fails if the
 * names no longer match. */
*(.text.*x64emu4exec3runI*)
*(.text.*x64emu4exec4exec* .text.*x64emu4exec3aluI*)
*(.text.*x64emu4exec4loadI* .text.*x64emu4exec5storeI*)
*(.text.*x64emu4exec4readI* .text.*x64emu4exec5writeI*)
*(.text.*x64emu4exec4pushI* .text.*x64emu4exec3popI*)
*(.text.*x64emu4exec7get_reg .text.*x64emu4exec7set_reg)
*(.text.*x64emu4exec2ea .text.*x64emu4exec6offset)
*(.text.*x64emu4execINtB*_6Linear* .text.*x64emu5flags*)
*(.text.*x64emu6decode*)
*(.text.*gala_micro3memNt*5Space5check .text.*gala_micro3memNt*5Space3seg)
*(.text.*gala_micro3memNt*5Space7read_as .text.*gala_micro3memNt*5Space5write)
*(.text.*gala_micro3memNt*5Space15frame_for_write .text.*gala_micro3memNt*5Space11first_after)
*(.text.*compiler_builtins3mem* .text.__aeabi_mem*)
. = ALIGN(8);
