/* The interpreter's inner loop, copied to RAM with the data. The RP2350's
 * flash hangs on a serial bus behind a cache of 16 KB: a miss costs about a
 * hundred cycles, and one x86 instruction runs through more code than the
 * cache holds. Functions by their mangled names; this comes before .text,
 * which takes the rest. x64emu's `exec`, for the instructions `fast` leaves
 * to it, stays in flash. `cargo xtask micro-test --rp2350` fails if the
 * names no longer match. */
*(.text.*x64emu4fast4fastI* .text.*x64emu4fast4rareI*)
*(.text.*x64emu5flags*)
*(.text.*x64emu4fast9decode_at* .text.*x64emu6decode*)
*(.text.*gala_micro3memNt*5Space5check .text.*gala_micro3memNt*5Space3seg)
*(.text.*gala_micro3memNt*5Space7read_as .text.*gala_micro3memNt*5Space5write)
*(.text.*gala_micro3memNt*5Space15frame_for_write .text.*gala_micro3memNt*5Space11first_after)
*(.text.*gala_micro3memNt*5Space6at_far* .text.*gala_micro3memNt*5Space10at_mut_far*)
*(.text.*gala_micro3memNt*5Space4code* .text.*gala_micro3memNt*5Space4keep*)
/* The monitor's: its lines cannot wait for the flash at all. */
*(.text.*gala_micro3dvi4draw* .text.*rp23506screen4scan*)
*(.text.*compiler_builtins3mem* .text.__aeabi_mem*)
. = ALIGN(8);
