//! What the board does when nobody is there to type: BusyBox's programs
//! one after another, and the keys that go into them. Data only.

use crate::script::Step;

/// One run of BusyBox: its arguments, the first of which picks the
/// program, and what is typed into it.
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
