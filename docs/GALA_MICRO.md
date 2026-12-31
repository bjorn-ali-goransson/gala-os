# gala micro: Windows and Linux programs on a microcontroller

gala micro runs unmodified x64 Windows programs and static x86-64 Linux
programs on a Raspberry Pi Pico 2 W, a board of about $7: an RP2350 with
two Cortex-M33 cores, 520 KB of RAM and 4 MB of flash, no MMU and no
operating system under it. It is a kernel of its own (`micro/`), not a
build of gala's: that one needs page tables and megabytes. What the two
share is the x86-64 interpreter (`kernel/x64emu`; the translator beside it,
`kernel/x64thumb`, is gala micro's own), the Linux ABI's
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
| Pages for the program | 416 KB |
| Code that runs from RAM (`micro/rp2350/hot.ld`) | about 40 KB |
| The translator's tables and thunks | 13 KB |
| Decoded instructions | 2 KB |
| The monitor: text, font, two lines | 15 KB |
| The kernel's stack; its `Kernel`, all of the kernel's tables, is on it | 28 KB |

What a program runs often is translated (below), and the translations lie
in the pages the program does not use. They go as soon as it needs one:
the row that shows the free RAM counts them as free, and a program never
fails, or gets less memory, because of them.

Nothing is allocated: every table has its size when the image is built,
and a table that is full is an error the program gets.

## Why a program cannot reach the kernel

The chip has no MMU, and needs none: the program's own instructions never
run on the processor. Either the interpreter carries one out on a register
file in the kernel's memory, or the kernel's own translation of it does
(`x64thumb`; ARCHITECTURE "gala micro's translator"). In both each access
to memory finds its page and checks its protection: through `Space`, or
through a table of pages `Space` allowed that access for, with the offset
compared with the page's end. An address of the chip's own means nothing
to a program: a jump goes through the kernel's table of translated blocks,
and nothing leads from one into the program's data. The libraries
(`gala_micro`, `x64emu`, `x64thumb`) forbid `unsafe`; only
`micro/src/board/` has it, the jump into generated code included. That the
translator makes no mistake is therefore part of this protection, which is
what the comparison with the interpreter is for (WORKFLOW "gala micro's
translator"). What a file claims about itself, a
program's or a DLL's, is read through checked readers and tested against
files made to deceive (`micro/tests/hostile.rs`).

## Speed

What a program runs a third time is translated to the processor's own
instructions, a block at a time (`kernel/x64thumb`; ARCHITECTURE "gala
micro's translator"); generated code takes about 20 cycles for an x86
instruction, most of them for memory. The rest is interpreted. The
translator, the decoder, the page lookup and the monitor's code run from
RAM; the interpreter and the kernel run from the flash, through a cache of
16 KB, where a miss costs 56 cycles (`micro/src/board/rp2350/flash.rs`:
twice the speed the boot ROM leaves).

`<program>: worked <n> ms for <keys>` in the log is the time from the keys
of a step of the script to the program's next wait. In the chip's
emulator, with the interpreter alone and as it is:

| | interpreted | translated |
|---|---|---|
| Edit: start | 1983 ms | 536 ms |
| 26 letters at once, which Edit draws as one | 1097 ms | 123 ms |
| Enter | 1161 ms | 111 ms |
| Alt+F, the File menu | 1871 ms | 184 ms |
| s, save | 1482 ms | 147 ms |
| Ctrl+Q | 247 ms | 48 ms |
| vi: start | 215 ms | 142 ms |
| O, a new line | 87 ms | 31 ms |
| 35 letters, each drawn | 1949 ms | 350 ms |
| ESC | 60 ms | 11 ms |
| :wq, Enter | 104 ms | 33 ms |

Edit draws its whole screen anew for whatever it finds typed, one letter or
many: 80 to 125 ms each time, less the more often it did before.

More than half of what is left goes into code that runs for the first time:
decoding and translating it. Programs that end after a few thousand
instructions gain nothing, and take some milliseconds more than with the
interpreter in RAM (thread_test 205 instead of 182), whose place the
translator has now. Programs that write to their own code, or across
pages, all the time lose the most.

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
    cargo test -p gala_micro -p x64emu -p x64thumb --features x64thumb/sim   # on the host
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
- `<program>: translated: ...`, beside it: instructions, blocks and bytes of
  generated code; how many instructions `run so`; why code went (frames
  taken for pages, all of it as the mappings changed, blocks written to,
  pages given up for that); how often generated code was left: `to link`
  and `to jump` (a target not known yet), `for a page to read` and `to
  write` (not at hand; `refused`: never, so the interpreter did it), `for
  odd numbers` (single precision left to `x64emu::fp`), `to interpret` (an
  instruction without a translation), `for flags`. A slow program shows
  there: many of one kind beside few instructions `run so`.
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
