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
// the demonstration over; nothing runs while a program waits; the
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
  return page;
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
    const canvas = document.getElementById("screen");
    window.answer = new Promise((ok) => {
      let from = 0;
      const begin = () => {
        from = performance.now();
        const frames = state.frames;
        const look = () => (state.frames !== frames ? ok(performance.now() - from) : setTimeout(look, 1));
        look();
      };
      canvas.addEventListener("keydown", begin, { once: true, capture: true });
      canvas.addEventListener("pointerdown", begin, { once: true, capture: true });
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
await part("on a phone: the page fits, a tap clicks, a long press puts a flag, the keyboard types", async () => {
  page = await open("/micro/", { ...devices["Pixel 7"] });
  const wide = await page.evaluate(() => document.documentElement.scrollWidth - innerWidth);
  if (wide > 0) throw new Error(`the page is ${wide} pixels too wide`);
  const says = await page.evaluate(() => document.getElementById("main").innerText);
  if (/click it|Shift\+Esc/.test(says) || !/until you tap it/.test(says)) throw new Error("the texts are a mouse's");
  const rows = await page.evaluate(() =>
    ["touch", "choose"].map((id) => {
      const all = [...document.getElementById(id).children].map((b) => b.getBoundingClientRect());
      return { tops: new Set(all.map((r) => r.top)).size, least: Math.min(...all.flatMap((r) => [r.width, r.height])) };
    }),
  );
  for (const r of rows) if (r.tops !== 1 || r.least < 44) throw new Error(`rows of buttons: ${JSON.stringify(rows)}`);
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
  await page.tap('[data-what="2"]');
  await shows(page, "This file was in flash.");
  await page.tap("#keyboard");
  // What a phone's keyboard does: no keys, only a changed field.
  await cdp.send("Input.insertText", { text: "phone" });
  await shows(page, "phoneThis file");
  await page.tap('[data-key="Enter"]');
  await shows(page, /1 │ phone +[^]*2 │ This file/);
  if ((await page.evaluate(() => document.activeElement.id)) !== "field") throw new Error("a key's button closed the keyboard");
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
