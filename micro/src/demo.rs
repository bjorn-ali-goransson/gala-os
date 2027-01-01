//! What the board does when nobody is there to type: Microsoft Edit,
//! BusyBox's programs and, with graphics, Mines one after another, and the
//! keys that go into them.
//! Data only.
//!
//! `EDIT` and `LINUX` are the tests' runs; `SCENES` is the demonstration
//! for people, which goes round for ever (`cargo xtask micro-demo`).

use crate::script::Step;

/// One run: its arguments (BusyBox's first picks the program), and what is
/// typed into it.
pub struct Run {
    pub args: &'static [&'static str],
    pub keys: &'static [Step<'static>],
}

/// Between two keys, in milliseconds.
pub const PACE: u32 = 80;

/// The files there are at first, in flash.
pub const FILES: &[(&str, &[u8])] = &[
    ("/etc/motd", b"Welcome to gala micro.\n"),
    ("/hello.txt", b"This file was in flash.\nEdit me.\n"),
];

/// The file Edit changes; BusyBox finds it changed.
pub const EDITED: &str = "hello.txt";

/// Edit's runs. A line comes at once: Edit draws the screen for every key.
pub const EDIT: &[Run] = &[
    Run {
        args: &[EDITED],
        keys: &[
            (1500, b"Hello from Microsoft Edit!"),
            (1000, b"\r"),
            (1500, b"\x1bf"), // Alt+F: the File menu
            (2000, b"s"),     // Save
            (2000, b"\x11"),  // Ctrl+Q
        ],
    },
    // Again, to show what was saved.
    Run { args: &[EDITED], keys: &[(3000, b"\x11")] },
];

pub const LINUX: &[Run] = &[
    Run { args: &["uname", "-a"], keys: &[] },
    Run { args: &["ls", "-l", "/"], keys: &[] },
    Run {
        args: &["vi", "hello.txt"],
        keys: &[
            (1500, b"O"),
            (300, b"Hello from vi on a microcontroller!"),
            (500, b"\x1b"),
            (1500, b":wq\r"),
        ],
    },
    Run { args: &["cat", "hello.txt"], keys: &[] },
];

/// A part of the demonstration: what the screen says before it, and the run.
pub struct Scene {
    /// Its rows, centred. Edit is our own build of Microsoft's source as
    /// long as Microsoft's file is not used: nothing here may call it the
    /// unmodified program.
    pub caption: &'static [&'static str],
    /// The program's name in flash.
    pub program: &'static str,
    pub run: Run,
}

/// How long the fort stays that opens it, in milliseconds.
pub const OPENING: u32 = 2500;
/// How long a caption stays, in milliseconds.
pub const CAPTION: u32 = 5000;
/// A program for which nobody types this long, script or person, ends (ms).
pub const PATIENCE: u32 = 30_000;

/// The second scene needs the file the first one saves.
pub const SCENES: &[Scene] = &[
    Scene {
        caption: &[
            "gala micro",
            "",
            "A small kernel that runs x64 programs on a microcontroller",
            "with 520 KB of RAM. The last row shows what is free.",
            "",
            "Next: Microsoft Edit, a Windows program, Microsoft's own file",
            "",
            "It types by itself. Press any key in it, and it is yours.",
        ],
        program: "edit.exe",
        run: Run {
            args: &[EDITED],
            keys: &[
                (2000, b"Typed "),
                (300, b"in Edit, "),
                (300, b"a Windows "),
                (300, b"program."),
                (1000, b"\r"),
                (2000, b"\x1bf"), // Alt+F: the File menu
                (2500, b"s"),     // Save
                (2500, b"\x11"),  // Ctrl+Q
            ],
        },
    },
    Scene {
        caption: &[
            "gala micro",
            "",
            "Next: vi, a Linux program (BusyBox)",
            "",
            "It opens the file that Edit has just saved.",
        ],
        program: "busybox",
        run: Run {
            args: &["vi", EDITED],
            keys: &[
                (3000, b"o"),
                (300, b"And this in vi, a Linux program."),
                (1000, b"\x1b"),
                (2000, b":wq\r"),
            ],
        },
    },
    #[cfg(feature = "graphics")]
    Scene {
        caption: &[
            "gala micro",
            "",
            "Next: Mines, a Windows program with a window",
            "(Simon Tatham's Portable Puzzle Collection)",
            "",
            "There is no frame buffer: the picture is made of tiles,",
            "line by line, while the monitor shows it.",
            "",
            "It plays by itself. Arrows, Enter and Space play it, too.",
        ],
        program: "mines.exe",
        run: MINES,
    },
];

/// Always the same game. Opens a square in the middle; then the numbers
/// say that a mine is on the right of the upper 2, which gets a flag, and
/// none on the right of the 3, which is opened. A pointer closes it (what a
/// terminal sends for one, in pixels: `user/micro_kernel32/src/input.rs`).
#[cfg(feature = "graphics")]
pub const MINES: Run = Run {
    args: &["9x9n10#gala"],
    keys: &[
        (1500, b"\x1b[C\x1b[C\x1b[B\x1b[B\x1b[B"),
        (500, b"\r"),
        (2000, b"\x1b[C\x1b[C\x1b[A"),
        (500, b" "),
        (1500, b"\x1b[B\x1b[B\x1b[B"),
        (500, b"\r"),
        // The pointer comes, and presses the X.
        (3000, b"\x1b[<35;400;200M"),
        (500, b"\x1b[<35;630;12M"),
        (1500, b"\x1b[<0;630;12M\x1b[<0;630;12m"),
    ],
};
