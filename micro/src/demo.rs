//! What the board does when nobody is there to type: Microsoft Edit and
//! BusyBox's programs one after another, and the keys that go into them.
//! Data only.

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
