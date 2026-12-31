/* The RP2350 of a Raspberry Pi Pico 2 or Pico 2 W (its datasheet's "Address
 * map"): 4 MB of flash read in place (XIP), and all of the SRAM: eight
 * banks striped as 512 KB, then the two of 4 KB right behind them. */
MEMORY
{
    FLASH (rx)  : ORIGIN = 0x10000000, LENGTH = 4096K
    RAM   (rwx) : ORIGIN = 0x20000000, LENGTH = 520K
}
INCLUDE sections.ld
ASSERT(ADDR(.vectors) == 0x10000000 && ADDR(.vectors) + SIZEOF(.vectors) <= 0x10001000, "gala micro: the boot ROM looks for the boot block in the first 4 KB only")
