//! What windows need of the kernel: one service, GalaMicroGui, that draws
//! (`gfx`). Windows, messages and menus are the DLL's (user/micro_kernel32);
//! keys and the pointer come through the console, as a terminal sends them.
//!
//! GalaMicroGui(what, block, data, count): `block` is 18 numbers of 32
//! bits: the surface, the four sides of its clip, and the figure's own
//! (`figure`); `data` is `count` characters or points. Colours are
//! COLORREFs, and `NONE` is no colour. The answer is a status: the numbers a
//! call gives come back in the block's first places.
//!
//! Tiles take pages from the end of the program's pool, and keep them until
//! it ends. `SPARE` of them stay the program's: a picture may lack a part,
//! which is counted and said, but it does not end the program.

use super::*;
use crate::font::FACES;
use crate::gfx::{Area, FAR, Gfx, POINTS, Painter, Rect, Style};
use crate::picture::{self, HEIGHT, Picture, WIDTH};
use crate::pointer;
use crate::title::Watch;

/// Pages drawing leaves to the program.
const SPARE: usize = 8;
const NONE: u32 = u32::MAX;
const BLOCK: usize = 18;
type Block = [i32; BLOCK];

/// What GalaMicroGui does.
const OPEN: u32 = 0;
const FILL: u32 = 1;
const RECTANGLE: u32 = 2;
const ELLIPSE: u32 = 3;
const POLYGON: u32 = 4;
const LINES: u32 = 5;
const TEXT: u32 = 6;
const BLIT: u32 = 7;
const BITMAP: u32 = 8;
const FREE: u32 = 9;
const PIXEL: u32 = 10;
/// The colour a COLORREF becomes (GetNearestColor).
const NEAREST: u32 = 12;
/// A thread starts at `data` when the console's window is closed, as
/// Windows' runs kernel32's CtrlRoutine, with this event for an argument.
const CLOSE_AT: u32 = 13;
const CTRL_CLOSE_EVENT: u64 = 2;
/// How often a program that works is asked whether the pointer moved (100
/// ns): 5 ms, a third of a picture's time.
const LOOK: u64 = 50_000;
/// How long the program may take for it (100 ns): Windows' 5 s.
const CLOSING: u64 = 50_000_000;
const STATUS_CONTROL_C_EXIT: u32 = 0xc000_013a;

pub(super) struct Gui<'a> {
    gfx: Gfx<'a>,
    /// The lack of RAM was said.
    said: bool,
    watch: Watch,
    /// `CLOSE_AT`'s (0: none).
    close_at: u64,
    /// The console is being closed: until then.
    closing: Option<u64>,
    /// `look_ahead`'s next time.
    look: u64,
}

impl Gui<'_> {
    pub const NONE: Self = Gui {
        gfx: Gfx::new(),
        said: false,
        watch: Watch::NEW,
        close_at: 0,
        closing: None,
        look: 0,
    };
}

impl<'a, P: Platform> Kernel<'a, P> {
    #[inline(never)]
    pub(super) fn gui(&mut self, what: u32, block: u64, data: u64, count: u32) -> Call<()> {
        let bytes: [u8; 4 * BLOCK] = self.probe(block)?;
        let mut b: Block = [0; BLOCK];
        for (to, from) in b.iter_mut().zip(bytes.as_chunks::<4>().0) {
            *to = i32::from_le_bytes(*from);
        }
        if what == CLOSE_AT {
            self.gui.close_at = data;
            return Ok(());
        }
        if what == OPEN {
            if !self.gui.gfx.is_open() {
                let Some(screen) = self.platform.screen() else {
                    self.gap("a window: this board has no monitor");
                    return Err(STATUS_NOT_SUPPORTED);
                };
                self.gui.gfx.open(screen);
            }
            return self.answer_gui(block, [WIDTH as u32, HEIGHT as u32]);
        }
        if !self.gui.gfx.is_open() {
            return Err(STATUS_INVALID_DEVICE_REQUEST);
        }
        match what {
            BITMAP => {
                let made = self.gui.gfx.bitmap(b[0], b[1]);
                if made.is_none() {
                    self.gap("a bitmap of that size, or one more than there may be");
                }
                let made = made.ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
                return self.answer_gui(block, [made as u32, 0]);
            }
            FREE => {
                let freed = self.gui.gfx.free(b[0] as usize);
                return if freed { Ok(()) } else { Err(STATUS_INVALID_HANDLE) };
            }
            PIXEL => {
                let there = self.gui.gfx.pixel(b[0] as usize, b[5], b[6]);
                let colour = there.map_or(NONE, |c| self.gui.gfx.colorref(c));
                return self.answer_gui(block, [colour, 0]);
            }
            NEAREST => {
                let colour = self.gui.gfx.colour(b[0] as u32);
                let colour = self.gui.gfx.colorref(colour);
                return self.answer_gui(block, [colour, 0]);
            }
            _ => {}
        }
        let clip = Rect::new(b[1], b[2], b[3], b[4]);
        let area = self.gui.gfx.area(b[0] as usize, clip).ok_or(STATUS_INVALID_HANDLE)?;
        self.figure(what, &area, &b, data, count)?;
        if self.gui.gfx.refused > 0 && !self.gui.said {
            self.gui.said = true;
            log!(
                self,
                "{}: no RAM for a part of the picture: {} pages hold tiles, {} are the program's",
                self.name,
                self.gui.gfx.held(),
                self.space.used()
            );
            self.say_memory();
        }
        Ok(())
    }

    fn answer_gui(&mut self, block: u64, [a, b]: [u32; 2]) -> Call<()> {
        self.put(block, &(u64::from(a) | u64::from(b) << 32).to_le_bytes())
    }

    /// Draws one figure. From the block's sixth number on: the figure's
    /// rectangle, its colours (inside, line) and the line's width; for text
    /// its place, the face, whether it is bold and two colours; for a blit
    /// the other surface and the place in it after the rectangle.
    fn figure(&mut self, what: u32, area: &Area, b: &Block, data: u64, count: u32) -> Call<()> {
        let numbers = if matches!(what, FILL | TEXT) { &b[5..9] } else { &b[5..12] };
        let colours = matches!(what, RECTANGLE | ELLIPSE | POLYGON | LINES);
        let far = |(n, v): (usize, &i32)| !(colours && n >= 4 || (-FAR..=FAR).contains(v));
        if numbers.iter().enumerate().any(far) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let mut colour = |c: i32| (c as u32 != NONE).then(|| self.gui.gfx.colour(c as u32));
        let (r, at) = (Rect::new(b[5], b[6], b[7], b[8]), (b[5], b[6]));
        let mut style = Style { fill: None, line: None, width: 0 };
        let mut inks = (0, None);
        match what {
            FILL => style.fill = colour(b[9]),
            TEXT => inks = (colour(b[9]).unwrap_or(0), colour(b[10])),
            BLIT => {}
            _ if colours => style = Style { fill: colour(b[9]), line: colour(b[10]), width: b[11] },
            _ => return Err(STATUS_INVALID_PARAMETER),
        }
        // Read before anything is drawn. (What is read is no secret of the
        // kernel's: `get` is the program's own memory.)
        let mut points = [(0, 0); POINTS];
        if matches!(what, POLYGON | LINES) {
            if count as usize > POINTS {
                self.gap("a figure of more than 64 points");
                return Err(STATUS_NOT_SUPPORTED);
            }
            for (n, p) in (0..u64::from(count)).zip(&mut points) {
                let v = self.get_u64(data.wrapping_add(8 * n))?;
                let near =
                    |v: u32| Some(v as i32).filter(|v| (-FAR..=FAR).contains(v)).map(|v| v as i16);
                *p = near(v as u32).zip(near((v >> 32) as u32)).ok_or(STATUS_INVALID_PARAMETER)?;
            }
        }
        let points = &points[..if matches!(what, POLYGON | LINES) { count as usize } else { 0 }];
        if what != TEXT {
            return self.paint(|p| match what {
                FILL => style.fill.into_iter().for_each(|c| p.fill(area, r, c)),
                RECTANGLE => p.rectangle(area, r, style),
                ELLIPSE => p.ellipse(area, r, style),
                POLYGON => p.polygon(area, points, style),
                LINES => {
                    if let Some(line) = style.line {
                        p.lines(area, points, false, line, style.width);
                    }
                }
                _ => p.blit(area, r, b[9] as usize, (b[10], b[11])),
            });
        }
        let face = usize::try_from(b[7]).ok().and_then(|n| FACES.get(n));
        let face = face.ok_or(STATUS_INVALID_PARAMETER)?;
        // A line of the monitor's width at most, however long the text.
        let mut left = u64::from(count).min(WIDTH as u64);
        let (mut from, mut x) = (data, at.0);
        while left > 0 {
            let mut text = [0u16; 16];
            let n = left.min(16) as usize;
            let mut bytes = [0u8; 32];
            self.get_into(from, &mut bytes[..2 * n])?;
            for (to, from) in text.iter_mut().zip(bytes.as_chunks::<2>().0) {
                *to = u16::from_le_bytes(*from);
            }
            self.paint(|p| p.text(area, (x, at.1), (face, b[8] != 0), inks, &text[..n]))?;
            (left, from) = (left - n as u64, from.wrapping_add(2 * n as u64));
            x += (n * face.width) as i32;
        }
        Ok(())
    }

    fn paint(&mut self, draw: impl FnOnce(&mut Painter<'_, 'a>)) -> Call<()> {
        let (space, platform) = (&mut self.space, &mut *self.platform);
        let mut more = || {
            if space.frames() < space.used() + 1 + SPARE {
                return None;
            }
            platform.tiles(space.give_frame()?)
        };
        draw(&mut Painter { gfx: &mut self.gui.gfx, more: &mut more });
        Ok(())
    }

    pub(super) fn begin_gui(&mut self) {
        if let Some(screen) = self.platform.screen() {
            screen.set_title(self.name);
        }
    }

    /// Looks for the end of the console's window in what was just typed. (A
    /// window of the program's own is the program's to close.)
    pub(super) fn watch_close(&mut self, from: usize) {
        for n in from..self.typed.bytes().len() {
            let b = self.typed.bytes()[n];
            let closes = self.gui.watch.closes(b);
            if closes && !self.gui.gfx.is_open() && self.platform.screen().is_some() {
                self.close_console();
            }
        }
        // A program with windows has the pointer, and the kernel moves it.
        if self.gui.gfx.is_open()
            && let Some((x, y)) = self.typed.follow()
            && let Some(p) = self.platform.screen().and_then(Picture::of)
        {
            let last = |v: u16, size: usize| v.saturating_sub(1).min(size as u16 - 1);
            p.point(Some((last(x, 8 * picture::COLUMNS), last(y, 16 * (picture::ROWS + 1)))));
        }
    }

    /// The pointer moves though the program does not look.
    pub(super) fn look_ahead(&mut self) {
        if self.gui.gfx.is_open() && self.space.now >= self.gui.look {
            self.gui.look = self.space.now + LOOK;
            while self.read_ahead(pointer::LONGEST) {}
        }
    }

    fn close_console(&mut self) {
        if self.gui.closing.is_some() {
            return;
        }
        log!(self, "{}: its console is closed (Alt+F4 or the X)", self.name);
        self.gui.closing = Some(self.platform.now().saturating_add(CLOSING));
        if self.gui.close_at == 0 || self.start_closing().is_err() {
            self.exit = Some(STATUS_CONTROL_C_EXIT);
        }
    }

    /// The thread that runs the program's handlers and ends it.
    fn start_closing(&mut self) -> Call<()> {
        const STACK: u64 = 0x1_0000;
        let (bottom, size) = self.space.allocate(0, STACK, MEM_RESERVE | MEM_COMMIT, 4)?;
        let top = bottom + size;
        let entry = self.gui.close_at;
        let begin = |cpu: &mut Cpu| {
            cpu.rip = entry;
            cpu.gpr[RSP] = top - 0x28;
            cpu.gpr[RCX] = CTRL_CLOSE_EVENT;
            cpu.gpr[RAX] = entry;
        };
        let object = self
            .new_object(Body::Thread { tid: 0, exit: None, life: Life::default() })
            .ok_or(STATUS_INSUFFICIENT_RESOURCES)?;
        let made = self.new_thread(&begin, object, [top, bottom, bottom], 0);
        if made.is_err() {
            self.release(object);
        }
        made.map(|_| ())
    }

    /// When the program has to be over, if its console was closed.
    pub(super) fn until_closed(&mut self, next: Option<u64>) -> Option<u64> {
        let Some(end) = self.gui.closing else { return next };
        if self.platform.now() >= end && self.exit.is_none() {
            log!(self, "{}: did not end in 5 s: ended", self.name);
            self.exit = Some(STATUS_CONTROL_C_EXIT);
        }
        Some(next.map_or(end, |n| n.min(end)))
    }

    /// The program is over: the monitor is the terminal's again, and nobody
    /// reads the tiles' pages any more.
    pub(super) fn end_gui(&mut self) {
        if let Some(screen) = self.platform.screen() {
            screen.set_title("");
        }
        if !self.gui.gfx.is_open() {
            return;
        }
        let gfx = &self.gui.gfx;
        let (pages, live, refused) = (gfx.held(), gfx.most, gfx.refused);
        let joined = gfx.joined;
        log!(
            self,
            "{}: picture {:08x}: {live} tiles at most in {pages} pages, {refused} refused, \
             {joined} equal to another",
            self.name,
            self.gui.gfx.digest()
        );
        self.gui.gfx.close();
        self.platform.untile();
    }

    /// The pages of RAM the program has cost at most, those of its picture
    /// among them, and those there are.
    pub(super) fn pages(&self) -> (usize, usize) {
        let held = self.gui.gfx.held();
        (self.space.used() + held, self.space.frames() + held)
    }
}
