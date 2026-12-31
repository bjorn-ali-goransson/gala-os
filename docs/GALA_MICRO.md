# gala micro: Windows and Linux programs on a microcontroller

gala micro runs unmodified x64 Windows programs and static x86-64 Linux
programs on a Raspberry Pi Pico 2 W, a board of about $7: an RP2350 with
two Cortex-M33 cores, 520 KB of RAM and 4 MB of flash, no MMU and no
operating system under it. It is a kernel of its own (`micro/`), not a
build of gala's: that one needs page tables and megabytes. What the two
share is the x86-64 interpreter (`kernel/x64emu`), the Linux ABI's
constants (`kernel/lx_abi`), the pinned build's service numbers and the test programs,
whose expected results are real Windows'.

ROADMAP MI has its status and what is next. No real board has run it yet:
all below is as QEMU and an emulator of the chip show it.

## What it does

- **The demonstration** (`cargo xtask micro-demo`): Microsoft's own
  `edit.exe` 2.1.0 and BusyBox's `vi`, one after the other on the same
  file, typed into by a script, round after round. A person may type, on
  USB or on a Bluetooth Low Energy keyboard, and then has the program.
- **The screen** is a monitor on GP12 to GP19 (Adafruit's DVI Sock), or a
  terminal on the board's USB serial port. Its last row always shows the free RAM.
- **The tests** (`cargo xtask micro-test`): the programs of
  `micro/programs.txt` alone, and those of `micro/ntdll_programs.txt` next
  to an ntdll.

Limits: one program at a time, a console program without windows; Windows
programs may import one DLL, which gala brings (`user/micro_kernel32`);
Linux programs are static, without fork, exec or signal handlers; no
network and no sound. Files a program writes are in RAM and gone when the
demonstration's round ends. Each module's first lines name its own limits.

## How 520 KB are enough

A page takes RAM only once it is written (`micro/src/mem.rs`). Code,
constants and untouched data are read from the program's file, which stays
in the flash; private memory nobody wrote reads as zero. The program
cannot tell. Edit holds 40 pages (160 KB) at most, vi 10.

The pages for programs are `BOARD_PAGES` in `micro/src/lib.rs`; the linker
refuses an image where they, or the stack that is left, do not fit:

| RAM of the demonstration | |
|---|---|
| Pages for the program | 420 KB |
| Code that runs from RAM (`micro/rp2350/hot.ld`) | about 43 KB |
| Decoded instructions | 8 KB |
| The monitor: text, font, two lines | 15 KB |
| The kernel's stack; its `Kernel`, all of the kernel's tables, is on it | 28 KB |

Nothing is allocated: every table has its size when the image is built,
and a table that is full is an error the program gets.

## Why a program cannot reach the kernel

The chip has no MMU, and needs none: the program's instructions never run
on the processor. The interpreter carries each out on a register file in
the kernel's memory, and each access to memory goes through `Space`, which
finds the page and checks its protection. An address of the chip's own
means nothing to a program. The library (`gala_micro`) forbids `unsafe`;
only `micro/src/board/` has it. What a file claims about itself, a
program's or a DLL's, is read through checked readers and tested against
files made to deceive (`micro/tests/hostile.rs`).

## Speed

The interpreter's inner loop, the page lookup and the monitor's code run
from RAM. The rest runs from the flash, through a cache of 16 KB; a miss
costs 56 cycles (`micro/src/board/rp2350/flash.rs`: twice the speed the
boot ROM leaves). Decoded instructions are kept (`mem::CACHED`).

`<program>: worked <n> ms for <keys>` in the log is the time from a key of
the script to the program's next wait. In the chip's emulator Edit starts
in 2.0 s and shows typed text after 1.1 s: a key takes it some 420,000
instructions, because it draws its whole screen anew. Three quarters of that time go into
decoding instructions that the cache could not keep (ROADMAP MI "Speed").

## The parts

`micro/src/lib.rs` lists the modules, and each says what it does in its first lines.

- **The library** has no hardware in it. A board, or a host, is a
  `Platform`: time, idling, bytes out and in. Others wrap it: `Bar` (the
  last row), `Vt` (the monitor's terminal), `Script` (keys by the clock).
- **`kernel`** is the NT personality, `linux` the Linux one. Either has a
  loop that gives each ready thread a slice of instructions; a system call
  answers at once or leaves its thread waiting. So one stack is enough.
- **`board`** is start-up, faults and the run; `rp2350` the chip (clocks,
  flash, USB, the monitor by HSTX and the second core, the radio), `an505`
  QEMU's board.
- **The second core** draws the monitor's lines and nothing else.
- **Bluetooth**: `cyw43` moves packets, `ble` is the protocol above HCI,
  and works while the program waits for input.

## Commands

    sh micro/busybox.sh                     # builds BusyBox from its source
    cargo test -p gala_micro -p x64emu      # on the host
    cargo xtask micro-test [program...]     # in QEMU (mps2-an505)
    cargo xtask micro-test --rp2350 [...]   # the board's image, in the chip's emulator
    cargo xtask micro-demo [--no-screen] [--no-run]
    sh micro/package.sh                     # the image with its licences

`micro-demo` writes `target/micro/gala-micro-demo.uf2`: hold BOOTSEL while
the board is plugged in and copy the file to the drive that appears. On a
host, `gala-micro <pages> <program.exe>...` runs a program with that many
pages. Needed: `qemu-system-arm`, `musl-tools`, and Go, which builds the
emulator (rp2350sim, pinned and patched: `xtask/rp2350sim`).

The emulator's times count a cycle for an instruction, a second one for a
load or a taken branch, and a flash miss as the flash's registers have it.
A real board also waits where both cores want the same bank of RAM.
QEMU's times are instructions counted, and good only for comparing.

## What a failure leaves behind

The kernel's lines begin with `micro: `. In the demonstration they go to
UART0 (GP0, 115200 8N1), not to the screen; else to the console.

- `<program>: exit <status>; <n> instructions, ... pages, <n> gaps`: every
  program's last line. `gap: ` lines say, once each, what it asked for and
  gala micro does not have.
- `stack: <used> of <size>`: the most the kernel's stack ever held.
- `screen: <n> frames ..., <n> lines late, begun again <n> times`: whether
  the second core kept up, and the exception that stopped it if one did.
- `radio: ` and `ble: `: the start, each step of pairing, and the step and
  the reason where it ended. `board: `: a clock, the USB port, the flash or
  the monitor that did not come up, and why.
- A panic or a fault of the kernel's says what happened, its registers,
  the program that ran and the stack's use, on the screen too. A stack
  that overflows is a fault of its own, not damage.

`GALA_MICRO_FAULT=<panic|stack|fault>` in the build's environment makes an
image that fails so on purpose; `micro-test` checks these reports.
`micro-test` keeps each boot's console in `target/micro/*.log`, and the
emulator's report beside it (`.emulator`); `micro-demo` also the monitor's
last frame (`.png`). CI's job `micro` runs all of this and keeps the image.
