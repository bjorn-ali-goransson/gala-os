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

ROADMAP MI has its status and what is next. It runs on a real Pico 2 W;
the figures below are still as QEMU and an emulator of the chip show them.

## What it does

- **The demonstration** (`cargo xtask micro-demo`): Microsoft's own
  `edit.exe` 2.1.0 and BusyBox's `vi`, one after the other on the same
  file, then Mines, a game with a window ("Windows and pictures"), typed
  into by a script, round after round. gala's fort in characters opens it
  (`show::opening`, `kernel/assets/fort.txt`, the PC kernel's own) when the
  board is switched on, when a terminal opens the USB port and, in the
  browser, while the page loads and when it starts. A person may type, on
  USB or on a Bluetooth Low Energy keyboard, and then has the program.
- **The screen** is a monitor on GP12 to GP19 (Adafruit's DVI Sock), or a
  terminal on the board's USB serial port. Its last row always shows the free RAM.
- **The tests** (`cargo xtask micro-test`): the programs of
  `micro/programs.txt` alone, and those of `micro/ntdll_programs.txt` next
  to an ntdll.

Limits: one program at a time, with one window at most; Windows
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
| The translator's tables and thunks | 14 KB |
| Decoded instructions | 1 KB (2 KB without `graphics`) |
| The monitor: text, font, two lines | 15 KB |
| The kernel's stack; its `Kernel`, all of the kernel's tables, is on it | 26 KB, of which 20 in use at most |

What a program runs often is translated (below), and the translations lie
in the pages the program does not use. They go as soon as it needs one:
the row that shows the free RAM counts them as free, and a program never
fails, or gets less memory, because of them.

A program's picture takes its RAM from the same pages, and only while the
program runs ("Windows and pictures").

Nothing is allocated: every table has its size when the image is built,
and a table that is full is an error the program gets.

## Windows and pictures

The feature `graphics` (it includes `dvi`) is for programs with windows.
The one it was made for is Mines of Simon Tatham's Portable Puzzle
Collection, its x64 Windows build, unmodified (`micro/programs/mines`).

- **One window, always maximized**, or centred if the program does not let
  it be maximized. Above it are its title bar, with an X, and its menu
  bar. Menus, dialogs, message boxes, timers, the keyboard and a pointer
  work; there is no minimize button, and a program that minimizes itself
  stays where it is, which the log says. The X and Alt+F4 send
  WM_SYSCOMMAND with SC_CLOSE, whose default is WM_CLOSE, as on Windows.
- **Programs of text** have the same bar, above their 80 by 25 characters:
  the console's title, or the program's name. Its X does what closing a
  console window does (`micro/src/title.rs`): CTRL_CLOSE_EVENT to the
  program's handlers, then the program ends with STATUS_CONTROL_C_EXIT,
  after 5 seconds if a handler does not return. A Linux program gets
  SIGHUP.
- **No frame buffer** (`micro/src/gfx.rs`, `picture.rs`). 640 by 480 pixels
  in 4 bits would be 150 KB. The screen, and each bitmap of the program's,
  is a grid of tiles of 8 by 16 pixels. A tile of one colour or with a
  character of the monitor's font costs nothing but its entry of 2 bytes;
  any other costs 64 bytes, from the program's page pool, 63 to a page.
  Copying a bitmap to the screen where the tiles line up shares them, and
  before a page more is taken, tiles of equal content become one. The
  screen's entries lie where the terminal's text is otherwise.
- **16 colours**: the first a program uses, then the nearest of those. The
  title bar must not take them from the program: its icon is drawn in
  Windows' own 16, which most programs have anyway.
- **Fonts** are Spleen's in five sizes, in the flash; every font a program
  asks for is the one of the nearest height.
- **Who does what**: the kernel draws, behind one system call of gala
  micro's own (`micro/src/kernel/gui.rs`); windows, messages, menus and
  dialogs are DLL code in the flash (`user/micro_kernel32`, whose feature
  `graphics` makes one DLL of user32, gdi32, comctl32, comdlg32 and what
  else such programs import). The second core puts each line together as
  the monitor shows it.
- **The pointer** comes as a terminal sends it (xterm's SGR reports with
  pixels for places, `ESC [ < 0 ; x ; y M`), so far from the script or USB
  only. The kernel looks for it every 5 ms while a program works, and moves
  the arrow at once (`micro/src/pointer.rs`, `Platform::read_ahead`): the
  program is not asked. Movements that wait become the last of them, as
  WM_MOUSEMOVE does on Windows, unless a key or a button came between.

Tiles go before translated code: a page for one is taken from the
translations first. Eight pages stay the program's; when no others are
left a part of the picture is missing, which the log says, and the program
goes on.

| | pages at most | of them tiles | |
|---|---|---|---|
| Mines, 9x9 | 37 of 104 | 6 | the emulated board, as the script plays |
| Mines, 16x16 | 60 of 104 | 8 | on the host |
| Mines, 30x16 | 90 of 104 | 9 | the emulated board |

The heap (`user/micro_kernel32/src/heap.rs`) has 8 bytes before a block,
none before small ones once there are many of a size, and gives empty pages
back. A program that asks for more than there is gets NULL and
ERROR_NOT_ENOUGH_MEMORY, as on Windows, while some pages are left for its
stack and data; the log says so (`HeapAlloc: no RAM for`) and who holds the
pages.

In the chip's emulator, until the program waits again:

| Mines | 9x9 | 30x16 |
|---|---|---|
| Start | 3.7 s | 12.9 s |
| The first click or key that opens an area | 348 ms | 1967 ms |
| Each after it | 9 to 229 ms | 315 to 529 ms |
| The pointer moves, nothing pressed | 2 to 9 ms | 18 ms |

The start is the game making a board that can be solved without guessing,
in double precision. The RP2350's coprocessor does that arithmetic
(ARCHITECTURE "gala micro's translator"); in integers alone the two starts
were 5.4 and 24.2 s with fewer pages at hand and more left to the
interpreter. What is left: generated code, the calls to arithmetic and to
memory, translating (182,527 instructions for 30x16, many of them more
than once, as 673 times a page of code made room for newer code), and
some 170,000 instructions the interpreter does alone, SBB with live flags
and INC of two bytes in memory first.

**What an image has** is chosen when it is built:

| `micro-demo` | flash | pages for programs |
|---|---|---|
| `--only=text`: Edit and vi, no `graphics` | 1,306,569 bytes | 104 |
| `--only=mines` | 1,355,217 bytes | 104 |
| all three | 1,953,881 bytes | 104 |

`graphics` costs 3.6 KB of RAM (the drawing of lines runs from there, and
more pages are at hand), which half the decoded instructions and the
stack's reserve give, so Edit and vi have the same pages in every image. Windows' double precision arithmetic, which Mines uses, is
translated in images with it only (`doubles` of `x64emu` and `x64thumb`).

Limits: no printing, no file dialogs and no help (the program is told that
it was cancelled or failed; the log says what is missing); of user32 the
A functions only; what no such program has asked for yet is not there, and
an import the DLL does not have is in the log.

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

`<program>: worked <n> ms, <m> of them before it waited again, for <keys>`
in the log: what the program worked from the keys of a step of the script
until those of the next, its timers' work included, and the part of it a
person waits for. In the chip's
emulator, with the interpreter alone and as it is:

| | interpreted | translated |
|---|---|---|
| Edit: start | 1983 ms | 566 ms |
| 26 letters at once, which Edit draws as one | 1097 ms | 120 ms |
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
- **`gfx`, `picture`, `title`** (`graphics`): drawing, what the monitor
  shows of it, and the title bar of programs of text.
- **`show`** runs a program with the board's memory and the
  demonstration's scenes, for the board and the browser.
- **`board`** is start-up and faults; `rp2350` the chip (clocks,
  flash, USB, the monitor by HSTX and the second core, the radio), `an505`
  QEMU's board.
- **The second core** draws the monitor's lines and nothing else.
- **Bluetooth**: `cyw43` moves packets, `ble` is the protocol above HCI,
  and works while the program waits for input.

## In the browser

`gala-os.com/micro/` runs gala micro in the visitor's tab: Edit, vi and
Mines, by keyboard, mouse or fingers. `wasm/micro` is the library compiled
to WebAssembly, with a `Platform` of its own; the run of programs (`show`),
the terminal and the code that draws the monitor's lines (`dvi`) are the
board's. It has the features of the demonstration's image, so programs get
the same 104 pages and the last row is true for the board as well.

- **Not the same**: the time. Programs are interpreted, as the translator
  makes Thumb-2; in Chromium on a server a key in Edit shows after 20 to 40
  ms and a move in Mines after 15 to 25, less than on the board.
- **The Worker** (`wasm/js/micro-worker.mjs`) calls the module's `run`,
  which never returns. It sleeps with `Atomics.wait` on memory shared with
  the page (`micro.mjs`, `Wire`), where keys, the pointer and wishes come
  in; frames, their text and the log go out as messages. So nothing runs
  while a program waits, nor while the tab is hidden: the kernel's clock
  stands still then.
- **Shared memory** needs a cross-origin isolated page: the service worker
  of `/try/` in the page's own directory. A page opened as a file cannot
  have that. There the module's sleep is suspended (JSPI: Chrome, Edge),
  and a program that never sleeps can only be ended by Restart.
- **The pointer** is a report of xterm's, as programs get it: pixels for a
  window and for the title bar of a program of text, characters for one
  that asked for the mouse. A tap is a click, a long press the right button.
- **Full screen**: Start lays the stage over the window (`.full`), which any
  browser can, and asks for the browser's own full screen, which needs a
  press. Start reloads the page once for its isolation and loses its press
  by it, so then the next one asks. Escape is vi's and Edit's: a computer's
  browser is asked only if it lets the page keep that key (`keyboard.lock`:
  Chrome, Edge), elsewhere the window is all. A refusal is in the page's
  log. Ended by its button, by the browser's own way, and when the module
  stops, as the log is on the page.
- **The keyboard on the screen** (`web/src/keyboard.ts`) is there at once on
  a touch device, behind a link elsewhere, and is the only one there: a
  phone's own lacks Esc, Ctrl, Alt and the arrows, and does not open. Its
  keys go the way of a real one's (`press` in `micro.mjs`).
- **A button pressed or a key** takes the demonstration over; then no time
  limit ends the program. A chosen program keeps the files of the one
  before; Restart starts a new Worker, with new files.
- **What a failure leaves**: the kernel's log, in the console and on the
  page, with a button that copies it. A panic is shown with its message and
  place, a trap with the names of the functions in the log.
- **The page's text** (`#text`, unseen) is what the monitor shows, for
  screen readers and for the check, `web/check-micro.mjs`.

BusyBox is GPL-2.0 and is built when the bundle is, never checked in. The
page names it with its licence, musl's notice and a link to its source, the
branch `busybox-source`; a change to `micro/busybox.sh` goes to that branch
too. A bundle without BusyBox has no vi.

## Commands

    sh micro/busybox.sh                     # builds BusyBox from its source
    cargo test -p gala_micro -p x64emu -p x64thumb --features x64thumb/sim   # on the host
    cargo test -p gala_micro -p x64thumb --features gala_micro/graphics,x64thumb/sim
    cargo xtask micro-test [program...]     # in QEMU (mps2-an505)
    cargo xtask micro-test --rp2350 [...]   # the board's image, in the chip's emulator
    cargo xtask micro-demo [--only=text|mines] [--no-screen] [--no-run]
    sh micro/package.sh                     # the image with its licences
    cargo xtask micro-web <dir>             # for a browser (WORKFLOW "The website")

`micro-demo` writes `target/micro/gala-micro-demo.uf2`: hold BOOTSEL while
the board is plugged in and copy the file to the drive that appears. On a
host, `gala-micro <pages> <program.exe>...` runs a program with that many
pages. The DLL and the test programs are checked in; `sh
user/micro_kernel32/build.sh` makes them anew. Programs with windows are tested on
the host (`micro/tests/windows.rs`: `user/micro_gui_test`, whose results
are Windows', and Mines) and in the chip's emulator (`micro-demo`), not in
QEMU, whose board has no monitor. Needed: `qemu-system-arm`, `musl-tools`, and Go, which builds the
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
- `<program>: picture <digest>: <n> tiles at most in <n> pages, <n>
  refused, <n> equal to another`: what a program with a window drew with.
  The digest is that of the last picture; tiles refused are missing in it,
  and the first one has a line of its own that says who had the RAM. A tile
  equal to one there is takes no RAM of its own.
- `board: double coprocessor: ...`: an operation of the chip's that did not
  give what Rust does; Rust does it then, and Mines starts more slowly.
- `stack: <used> of <size>`: the most the kernel's stack ever held.
  `micro-demo` and `micro-test` fail when less than 5 KB were left.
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
