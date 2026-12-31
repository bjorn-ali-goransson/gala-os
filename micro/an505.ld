/* QEMU's mps2-an505 with the RP2350's memory: the board's code SSRAM
 * (secure alias, where it boots) stands for the flash, and 520 KB of its
 * 4 MB data SSRAM for the RAM. */
MEMORY
{
    FLASH (rx)  : ORIGIN = 0x10000000, LENGTH = 4096K
    RAM   (rwx) : ORIGIN = 0x38000000, LENGTH = 520K
}
INCLUDE sections.ld
