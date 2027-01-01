// Runs gala micro's built page (dist/micro/) in Chromium the way a visitor
// does, from a server that sends no COOP/COEP headers, as GitHub Pages: a
// screenshot, or the reason it failed (`npm run check-micro -- <png>
// [--keep=<dir>]`, which keeps pictures of a phone and of Arabic, too).
//
// It reads what the monitor shows as text (#text). What it wants: the
// demonstration types into Edit and the page's figures are the board's;
// a chosen Edit takes keys, saves, and still has them when it runs again;
// vi has the same file, if the bundle has vi; Mines opens squares by key
// and by click, and puts a flag by a long press on a phone; a click takes
// the demonstration over; Start fills the window, and the next press the whole
// screen, with Escape still the program's; nothing runs while a program waits; the
// Arabic page mirrors all but the screen; BusyBox never without notice.
import { createServer } from "node:http";
import { mkdirSync, existsSync, readFileSync } from "node:fs";
import { readFile, stat } from "node:fs/promises";
import { createRequire } from "node:module";
import { dirname, extname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const { chromium, devices } = createRequire(import.meta.url)("playwright");
const here = dirname(fileURLToPath(import.meta.url));
const dist = resolve(here, "dist");
const args = process.argv.slice(2);
const keep = args.find((a) => a.startsWith("--keep="))?.slice(7);
const shot = args.find((a) => !a.startsWith("--")) ?? "check-micro.png";
if (keep) mkdirSync(keep, { recursive: true });

const say = (text) => console.error(`check-micro: ${text}`);
const fail = (why) => {
  say(`FAILED: ${why}`);
  process.exitCode = 1;
};
if (!existsSync(join(dist, "micro/index.html"))) {
  fail("dist/micro is not there: this build has no bundle of gala micro");
  process.exit();
}
const manifest = JSON.parse(readFileSync(join(dist, "micro/manifest.json"), "utf8"));
const vi = manifest.files.some((f) => f.name === "busybox");

const TYPES = {
  ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".mjs": "text/javascript", ".css": "text/css",
  ".json": "application/json", ".wasm": "application/wasm", ".svg": "image/svg+xml", ".txt": "text/plain",
};
const server = createServer(async (req, res) => {
  let file = join(dist, decodeURIComponent(new URL(req.url, "http://x").pathname));
  try {
    if ((await stat(file)).isDirectory()) file = join(file, "index.html");
    const body = await readFile(file);
    res.writeHead(200, { "Content-Type": TYPES[extname(file)] ?? "application/octet-stream" }).end(body);
  } catch {
    res.writeHead(404).end("not found\n");
  }
});
await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
const base = `http://127.0.0.1:${server.address().port}`;
const browser = await chromium.launch();

/** A page of it, started, in a browser of its own. */
async function open(path, options = {}, broken = null) {
  const context = await browser.newContext({ viewport: { width: 1280, height: 1000 }, deviceScaleFactor: 2, ...options });
  await context.route("https://analytics.ali-web-services.com/**", (route) =>
    route.fulfill({ contentType: "text/javascript", headers: { "Access-Control-Allow-Origin": "*" }, body: "" }),
  );
  if (broken) await broken(context);
  const page = await context.newPage();
  page.on("pageerror", (e) => fail(`${path}: ${e.message}`));
  page.on("console", (m) => m.type() === "error" && !broken && fail(`${path}: ${m.text()}`));
  await page.goto(base + path);
  if (await page.evaluate(() => crossOriginIsolated)) fail(`${path} is isolated before Start: the server is not Pages-like`);
  if (await page.locator("#screen").isVisible()) fail(`${path} started before Start was pressed`);
  await Promise.all([page.waitForEvent("load"), page.click("#start")]);
  await page.waitForFunction(() => window.micro?.state.frames > 0 || window.micro?.state.died);
  if (!broken) await fills(page);
  return page;
}
/** The stage is the window, with all of the screen and the way out in it. */
async function fills(page) {
  const seen = await page.evaluate(() => {
    const box = (id) => document.getElementById(id).getBoundingClientRect();
    const [stage, screen, out] = [box("whole"), box("screen"), box("fulltoggle")];
    return {
      stage: [stage.left, stage.top, stage.width - innerWidth, stage.height - innerHeight],
      shape: screen.width / screen.height,
      wide: screen.width / innerWidth,
      high: screen.height / innerHeight,
      out: [screen, out].every((r) => r.width > 0 && r.top >= 0 && r.left >= 0 && r.bottom <= innerHeight && r.right <= innerWidth),
    };
  });
  if (seen.stage.some((n) => Math.abs(n) > 1) || Math.abs(seen.shape - 4 / 3) > 0.01 || !seen.out) {
    throw new Error(`it does not fill the window: ${JSON.stringify(seen)}`);
  }
  return seen;
}
const isFull = (page) => page.evaluate(() => [!!document.fullscreenElement, document.getElementById("whole").classList.contains("full")].join());
async function becomes(page, what, why) {
  await page
    .waitForFunction(
      (w) => [!!document.fullscreenElement, document.getElementById("whole").classList.contains("full")].join() === w,
      what,
      { timeout: 5000 },
    )
    .catch(async () => {
      throw new Error(`${why}: full screen, window: ${await isFull(page)}, not ${what}`);
    });
}
const text = (page) => page.evaluate(() => window.micro.state.text);
async function shows(page, what, ms = 20000) {
  const pattern = what instanceof RegExp ? what : new RegExp(what.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"));
  try {
    await page.waitForFunction(([s, f]) => new RegExp(s, f).test(window.micro.state.text), [pattern.source, pattern.flags], {
      timeout: ms,
    });
  } catch {
    throw new Error(`the screen did not show ${pattern}:\n${await text(page)}`);
  }
}
/** Milliseconds from doing it to the first changed frame. */
async function answers(page, act) {
  await page.evaluate(() => {
    const { state } = window.micro;
    window.answer = new Promise((ok) => {
      let from = 0;
      const begin = () => {
        from = performance.now();
        const frames = state.frames;
        const look = () => (state.frames !== frames ? ok(performance.now() - from) : setTimeout(look, 1));
        look();
      };
      window.addEventListener("keydown", begin, { once: true, capture: true });
      window.addEventListener("pointerdown", begin, { once: true, capture: true });
    });
  });
  await act();
  return page.evaluate(() => window.answer);
}
const median = (all) => all.sort((a, b) => a - b)[all.length >> 1].toFixed(0);
/** The picture's pixels, to see that something changed in it. */
const picture = (page) => page.evaluate(() => document.getElementById("screen").toDataURL());
async function changes(page, act, what) {
  const before = await picture(page);
  const ms = await answers(page, act);
  await page.waitForFunction((b) => document.getElementById("screen").toDataURL() !== b, before, { timeout: 10000 }).catch(() => {
    throw new Error(`${what} changed nothing`);
  });
  return ms;
}
/** A place of the monitor's pixels, on the page. */
async function at(page, x, y) {
  const r = await page.locator("#screen").boundingBox();
  return [r.x + ((x + 0.5) * r.width) / 640, r.y + ((y + 0.5) * r.height) / 480];
}
/** The key of the on-screen keyboard. */
const key = (page, code) => page.locator(`#keyboard [data-code="${code}"]`).first();
const tap = (page, code) => key(page, code).tap();

/** The phone's page once started: the screen and the keyboard in sight,
 * the programs in one row (or `rows`), and nothing too small for a finger. */
async function one(page, rows = 1) {
  const seen = await page.evaluate(() => {
    const box = (id) => document.getElementById(id).getBoundingClientRect();
    const all = [...document.getElementById("choose").children].map((b) => b.getBoundingClientRect());
    const keys = [...document.querySelectorAll("#keyboard button")].map((b) => b.getBoundingClientRect());
    return {
      top: box("screen").top,
      bottom: box("choose").bottom - innerHeight,
      rows: new Set(all.map((r) => r.top)).size,
      least: Math.min(...all.flatMap((r) => [r.width, r.height])),
      wide: Math.min(...keys.map((r) => r.width)),
      high: Math.min(...keys.map((r) => r.height)),
      over: Math.max(...keys.concat(all).map((r) => Math.max(r.right - innerWidth, -r.left))),
    };
  });
  if (seen.top < 0 || seen.bottom > 0 || seen.rows > rows || seen.least < 44 || seen.wide < 34 || seen.high < 44 || seen.over > 0) {
    throw new Error(`the screen, the keyboard and the programs do not fit: ${JSON.stringify(seen)}`);
  }
}

/** A line in Edit by the on-screen keyboard, saved, and the File menu.
 * `press`: how its keys are pressed. */
async function types(page, press) {
  await page.click('[data-what="2"]');
  await page.click("#restart");
  await shows(page, "1 │ This file was in flash.");
  // Shift for one key, then locked, then let go.
  const line = ["ShiftLeft", "KeyO", "KeyN", "Space", "ShiftLeft", "ShiftLeft", "KeyA", "KeyB", "ShiftLeft", "KeyC", "Enter"];
  for (const code of line) await press(code);
  await shows(page, /1 │ On ABc +[^]*2 │ This file/);
  if (await key(page, "to-numbers").count()) await press("to-numbers");
  for (const code of ["Digit4", "ShiftLeft", "Digit4"]) await press(code);
  await shows(page, "4$This file");
  await press("Backspace");
  await shows(page, "4This file");
  if (await key(page, "to-letters").count()) await press("to-letters");
  await press("ArrowUp");
  for (const code of ["ControlLeft", "KeyS"]) await press(code);
  await shows(page, /^ hello\.txt - edit/);
  for (const code of ["AltLeft", "KeyF"]) await press(code);
  await shows(page, "New File");
  // From the menu to the menu bar, and from there to the text. Escape is
  // known from Alt and a key by the 100 ms after it, as in any terminal.
  await press("Escape");
  await page.waitForTimeout(250);
  await press("Escape");
  await shows(page, /^(?![^]*New File)/);
  if ((await page.evaluate(() => document.activeElement.id)) !== "screen") throw new Error("the keyboard took the focus");
}
const choose = (page, what) => page.click(`[data-what="${what}"]`);

async function part(name, run) {
  const from = performance.now();
  try {
    await run();
    say(`${name}: ${((performance.now() - from) / 1000).toFixed(1)} s`);
  } catch (e) {
    fail(`${name}: ${e.message}`);
  }
}

let page;
await part("the demonstration types into Edit, in the board's RAM", async () => {
  page = await open("/micro/", { reducedMotion: "reduce" });
  await shows(page, "runs x64 programs on a microcontroller");
  await shows(page, /FREE RAM 416 KB of 520 KB/);
  await shows(page, "Typed in Edit, a Windows program.");
  await shows(page, /FREE RAM \d+ KB of 520 KB .* edit\.exe uses \d+ KB/);
  await page.locator("#stage").scrollIntoViewIfNeeded();
  await page.screenshot({ path: shot });
});
await part("Edit takes keys and keeps the file", async () => {
  await choose(page, 2);
  await shows(page, /hello\.txt - edit[^]*This file was in flash/);
  // The demonstration's Edit may have saved the file: now it is new.
  await page.click("#restart");
  await shows(page, /^ hello\.txt - edit[^]*1 │ This file was in flash\./);
  const times = [];
  for (const key of "A visitor") times.push(await answers(page, () => page.keyboard.press(key)));
  await shows(page, "A visitorThis file was in flash.");
  say(`Edit shows a key after ${median(times)} ms (the median of ${times.length}), here`);
  await page.keyboard.press("Tab");
  await shows(page, /A visitor +This file/);
  if ((await page.evaluate(() => document.activeElement.id)) !== "screen") throw new Error("Tab left the screen");
  await page.keyboard.press("Control+s");
  await shows(page, /^ hello\.txt - edit/);
  await page.keyboard.press("Control+q");
  await shows(page, "The program has ended.");
  await choose(page, 2);
  await shows(page, /A visitor +This file was in flash\./);
  await page.keyboard.press("Shift+Escape");
  if (await page.evaluate(() => document.activeElement.id === "screen")) throw new Error("Shift+Esc did not leave the screen");
});
await part("Edit's title bar ends it by a click on X", async () => {
  await page.mouse.click(...(await at(page, 628, 46)));
  await shows(page, "The program has ended.");
});
if (vi) {
  await part("vi has the file Edit saved", async () => {
    await choose(page, 3);
    await shows(page, /A visitor +This file was in flash\./);
    await page.keyboard.type("ihere ");
    await shows(page, "here A visitor");
    await page.keyboard.press("Escape");
    // Keys right behind an Escape are Alt's, on any terminal.
    await shows(page, /^- hello\.txt/m);
    await page.keyboard.type(":wq");
    await page.keyboard.press("Enter");
    await shows(page, "The program has ended.");
  });
}
await part("Mines plays by key and by mouse", async () => {
  await choose(page, 4);
  await shows(page, /Game +Type +Help/);
  await shows(page, /mines\.exe uses \d+ KB/);
  await page.waitForTimeout(1000);
  await page.mouse.move(...(await at(page, 320, 200)));
  const times = [];
  times.push(await changes(page, () => page.keyboard.press("ArrowRight"), "an arrow key"));
  times.push(await changes(page, () => page.keyboard.press("Enter"), "opening a square by key"));
  await page.mouse.move(...(await at(page, 320, 240)));
  await page.waitForTimeout(500);
  times.push(await changes(page, async () => page.mouse.click(...(await at(page, 320, 240))), "a click"));
  say(`Mines answers after ${times.map((t) => t.toFixed(0)).join(", ")} ms: an arrow, opening, a click`);
  if (keep) await page.screenshot({ path: join(keep, "mines.png") });
});
/** Milliseconds of processor time of this process's browser. */
function spent() {
  const { readdirSync } = createRequire(import.meta.url)("node:fs");
  const all = new Map();
  for (const pid of readdirSync("/proc").filter((p) => /^\d+$/.test(p))) {
    try {
      const f = readFileSync(`/proc/${pid}/stat`, "utf8");
      const fields = f.slice(f.lastIndexOf(")") + 2).split(" ");
      all.set(Number(pid), { parent: Number(fields[1]), ticks: Number(fields[11]) + Number(fields[12]) });
    } catch {
      /* it ended */
    }
  }
  const ours = (pid) => pid === process.pid || (all.has(pid) && ours(all.get(pid).parent));
  let ticks = 0;
  for (const [pid, p] of all) if (pid !== process.pid && ours(pid)) ticks += p.ticks;
  return ticks * 10;
}
await part("the log is there, and Restart starts over", async () => {
  await page.click("#fulltoggle");
  await becomes(page, "false,false", "left by its button");
  await page.click("#logtoggle");
  const log = await page.textContent("#log");
  if (!/micro: edit\.exe: exit 0x0; .* 0 gaps/.test(log)) throw new Error(`no end of Edit's in the log:\n${log}`);
  await page.click('[data-what="2"]');
  await shows(page, "This file was in flash.");
  await page.click("#restart");
  await shows(page, /^ hello\.txt - edit[^]*1 │ This file was in flash\./);
});
await part("nothing runs while a program waits", async () => {
  // Edit, still: Mines has a clock.
  await page.waitForTimeout(1000);
  const before = await page.evaluate(() => window.micro.state.frames);
  const cpu = () => (process.platform === "linux" ? spent() : 0);
  const was = cpu();
  await page.waitForTimeout(3000);
  const used = cpu() - was;
  if ((await page.evaluate(() => window.micro.state.frames)) !== before) throw new Error("the picture changed by itself");
  if (used > 300) throw new Error(`the browser used ${used} ms of processor time in 3 s`);
  say(`the browser used ${used} ms of processor time in 3 s`);
  await page.context().close();
});
await part("a click takes the demonstration over", async () => {
  page = await open("/micro/");
  await shows(page, /Typed in/);
  await page.mouse.click(...(await at(page, 300, 300)));
  await page.waitForTimeout(6000);
  if (!/ edit\.exe uses/.test(await text(page))) throw new Error(`Edit is gone:\n${await text(page)}`);
  await page.context().close();
});
await part("full screen: the next press after Start, Escape stays vi's and Edit's, the button and the browser leave it", async () => {
  page = await open("/micro/", { reducedMotion: "reduce" });
  await becomes(page, "false,true", "Start");
  await page.mouse.click(...(await at(page, 300, 300)));
  await becomes(page, "true,true", "the next press");
  await choose(page, 2);
  await shows(page, "This file was in flash.");
  await page.keyboard.press("Alt+f");
  await shows(page, "New File");
  await page.keyboard.press("Escape");
  await page.waitForTimeout(250);
  await page.keyboard.press("Escape");
  await shows(page, /^(?![^]*New File)/);
  await becomes(page, "true,true", "Escape");
  if (keep) await page.screenshot({ path: join(keep, "full-desktop.png") });
  await page.click("#fulltoggle");
  await becomes(page, "false,false", "left by its button");
  if (await page.evaluate(() => document.querySelector("#main [inert]"))) throw new Error("the page stayed inert");
  await page.click("#fulltoggle");
  await becomes(page, "true,true", "entered by its button");
  await page.evaluate(() => document.exitFullscreen());
  await becomes(page, "false,false", "left by the browser");
  // Isolated by now: Start itself is the press.
  await page.reload();
  await page.click("#start");
  await becomes(page, "true,true", "Start, without a reload");
  await page.context().close();
});
await part("a phone without an element's full screen, and on its side", async () => {
  for (const [path, width, height] of [["/micro/", 390, 844], ["/micro/", 844, 390], ["/ar/micro/", 740, 360]]) {
    const viewport = { width, height };
    page = await open(path, { ...devices["Pixel 7"], viewport, screen: viewport }, null);
    await page.evaluate(() => Object.defineProperty(document, "fullscreenEnabled", { value: false }));
    await page.touchscreen.tap(...(await at(page, 300, 300)));
    await page.waitForTimeout(300);
    await becomes(page, "false,true", "a tap");
    // Another device's font is wider.
    if (width > height) await page.addStyleTag({ content: "#choose .btn, .micro-keys button { font-size: 0.9375rem !important }" });
    await fills(page);
    await one(page);
    if (keep) await page.screenshot({ path: join(keep, `full-${viewport.width}.png`) });
    await page.tap("#keystoggle");
    const { wide, high } = await fills(page);
    if (Math.max(wide, high) < 0.95) throw new Error(`without the keyboard the screen is ${wide} by ${high} of the window`);
    if (keep) await page.screenshot({ path: join(keep, `full-${viewport.width}-no-keys.png`) });
    await page.context().close();
  }
});
await part("on a phone: the page fits, a tap clicks, a long press puts a flag, the keyboard types", async () => {
  page = await open("/micro/", { ...devices["Pixel 7"] });
  const wide = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
  if (wide > 0) throw new Error(`the page is ${wide} pixels too wide`);
  const says = await page.evaluate(() => document.getElementById("main").innerText);
  if (/click it|Shift\+Esc/.test(says) || !/until you tap it/.test(says)) throw new Error("the texts are a mouse's");
  await one(page);
  await page.tap('[data-what="4"]');
  await shows(page, /mines\.exe uses \d+ KB/);
  await page.waitForTimeout(1000);
  await changes(page, async () => page.touchscreen.tap(...(await at(page, 320, 240))), "a tap");
  await page.waitForTimeout(500);
  const [x, y] = await at(page, 200, 160);
  const cdp = await page.context().newCDPSession(page);
  await changes(
    page,
    async () => {
      await cdp.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [{ x, y }] });
      await page.waitForTimeout(700);
      await cdp.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
    },
    "a long press",
  );
  if (keep) await page.screenshot({ path: join(keep, "phone.png") });
  await changes(page, () => tap(page, "ArrowRight"), "an arrow of the on-screen keyboard");
  await types(page, (code) => tap(page, code));
  if (keep) await page.screenshot({ path: join(keep, "keyboard-phone.png") });
  await page.context().close();
});
await part("at 360 and 390 pixels: the screen and the keyboard at once, every key there is", async () => {
  for (const viewport of [{ width: 390, height: 844 }, { width: 360, height: 740 }]) {
    page = await open("/ar/micro/", { ...devices["Pixel 7"], viewport, screen: viewport });
    // Arabic's words are longer.
    await one(page, 2);
    if (viewport.width === 390) await types(page, (code) => tap(page, code));
    const codes = new Set();
    for (const layer of [null, "to-numbers", "to-functions"]) {
      if (layer) await tap(page, layer);
      const cut = await page
        .locator("#keyboard button > span")
        .evaluateAll((all) => all.filter((s) => s.scrollWidth > s.clientWidth).map((s) => s.textContent));
      if (cut.length) throw new Error(`at ${viewport.width} pixels, wider than their keys: ${cut}`);
      if (keep) await page.screenshot({ path: join(keep, `phone-${viewport.width}-${layer ?? "to-letters"}.png`) });
      for (const c of await page.locator("#keyboard button").evaluateAll((all) => all.map((b) => b.dataset.code))) codes.add(c);
    }
    const all = [..."ABCDEFGHIJKLMNOPQRSTUVWXYZ"].map((c) => `Key${c}`).concat(
      [..."0123456789"].map((c) => `Digit${c}`),
      Array.from({ length: 12 }, (_, n) => `F${n + 1}`),
      "Backquote Minus Equal BracketLeft BracketRight Backslash Semicolon Quote Comma Period Slash Space Enter Tab Escape".split(" "),
      "Backspace Insert Delete Home End PageUp PageDown ArrowUp ArrowDown ArrowLeft ArrowRight ShiftLeft ControlLeft AltLeft".split(" "),
    );
    const missing = all.filter((c) => !codes.has(c));
    if (missing.length) throw new Error(`no key for ${missing}`);
    await page.context().close();
  }
});
await part("on a computer: the keyboard behind its button, held keys and two at once", async () => {
  page = await open("/micro/", { reducedMotion: "reduce" });
  if (await page.locator("#keyboard").isVisible()) throw new Error("the keyboard is there unasked");
  await page.click("#keystoggle");
  await types(page, (code) => key(page, code).click());
  // Shift held down is Shift, and does not stick; a key held repeats.
  const middle = async (code) => {
    const r = await key(page, code).boundingBox();
    return { x: r.x + r.width / 2, y: r.y + r.height / 2 };
  };
  const finger = async (type, pointerId, code) => {
    const { x, y } = await middle(code);
    await key(page, code).dispatchEvent(type, { pointerId, button: 0, bubbles: true, clientX: x, clientY: y, pointerType: "touch" });
  };
  await finger("pointerdown", 11, "ShiftLeft");
  await finger("pointerdown", 12, "KeyX");
  await finger("pointerup", 12, "KeyX");
  await finger("pointerup", 11, "ShiftLeft");
  await finger("pointerdown", 12, "KeyY");
  await page.waitForTimeout(800);
  await finger("pointerup", 12, "KeyY");
  await shows(page, /Xyyy+[^X]/);
  // By Tab and arrows, as without a mouse; and a real key lights up.
  await key(page, "KeyG").focus();
  await page.keyboard.press("ArrowRight");
  await page.keyboard.press("Enter");
  await shows(page, /Xy+h/);
  await page.focus("#screen");
  await page.keyboard.down("q");
  if (!(await key(page, "KeyQ").getAttribute("class"))?.includes("down")) throw new Error("a real key does not light up");
  await page.keyboard.up("q");
  if (keep) await page.screenshot({ path: join(keep, "keyboard-desktop.png") });
  await page.reload();
  await page.context().close();
});
await part("in Arabic: the page is mirrored, the screen is not", async () => {
  page = await open("/ar/micro/", { reducedMotion: "reduce" });
  const dirs = await page.evaluate(() => [document.documentElement.dir, getComputedStyle(document.getElementById("stage")).direction]);
  if (dirs.join() !== "rtl,ltr") throw new Error(`directions: ${dirs}`);
  await shows(page, "Typed in Edit, a Windows program.");
  if (keep) await page.screenshot({ path: join(keep, "arabic.png"), fullPage: true });
  await page.context().close();
});
await part("a module that does not start says so, in words and in the log", async () => {
  page = await open("/micro/", {}, async (context) => {
    const { bytes } = manifest.files.find((f) => f.name === "gala_micro_web.wasm");
    await context.route("**/gala_micro_web.wasm", (route) => route.fulfill({ body: Buffer.alloc(bytes) }));
  });
  await page.waitForFunction(() => /^gala micro stopped: .*magic/.test(document.getElementById("status").textContent));
  await page.click("#logtoggle");
  if (!/web: it stopped: /.test(await page.textContent("#log"))) throw new Error("not in the log");
  await page.context().close();
});
await part("the notices are what the bundle has", async () => {
  for (const path of ["micro/index.html", "ar/micro/index.html"]) {
    const html = readFileSync(join(dist, path), "utf8");
    const says =
      html.includes("BusyBox 1.36.1") &&
      html.includes("GPL-2.0") &&
      html.includes('href="/micro/licence-busybox.txt"') &&
      html.includes('href="/micro/licence-musl.txt"') &&
      html.includes('href="https://github.com/bjorn-ali-goransson/gala-os/tree/busybox-source"');
    if (vi !== says || vi !== html.includes('data-what="3"')) throw new Error(`${path}: vi ${vi}, its notice ${says}`);
    for (const [, name] of html.matchAll(/href="\/micro\/(licence-[a-z]+\.txt)"/g)) {
      if (!existsSync(join(dist, "micro", name))) throw new Error(`${path}: no ${name}`);
    }
  }
});

await browser.close();
server.close();
if (!process.exitCode) say(`passed (the page: ${shot})`);
