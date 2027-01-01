// The remote session page (web/connect, gala-os.com/connect) driven in
// headless Chromium, for `cargo xtask remote-page` and the remote_*
// boot scenarios (xtask/src/webrtc.rs). Usage:
//
//   node xtask/webrtc/connect-check.mjs <page URL with the link's #fragment>
//
// It loads the page and prints every change of the page's state
// (`connect-check: state <state>: <status text>`, from <main
// data-state>) and the page's own console lines (`connect-check: page:
// ...`); xtask, which sees gala's side, answers with commands on
// standard input, one a line:
//
//   type <code>              the code typed into the page and submitted
//   logon <user> <password>  the logon form filled and submitted
//   desktop                  waits for the desktop on the canvas (not one
//                            colour, then Explorer's white window over a
//                            tenth of it): `connect-check: desktop ok ...`
//   frame <path>             waits for the desktop on the canvas and for
//                            its updates to stop for 1.5 s, then writes
//                            the canvas's pixels to <path> as a binary
//                            PPM: `connect-check: frame <w>x<h> ...`
//   click <x> <y>            the mouse moved to desktop pixel (x, y) of
//                            the canvas and its left button clicked
//   disconnect               the page's Disconnect button
//   quit                     closes the browser
//
// Playwright is not a dependency of the repository: it is taken from
// wherever Node finds it (NODE_PATH, a global install).
import { createRequire } from "node:module";
import { createInterface } from "node:readline";

const require = createRequire(import.meta.url);
let chromium;
try {
  ({ chromium } = require("playwright"));
} catch (e) {
  console.log(`connect-check: no Playwright (${e.message}); install it (npm i -g playwright) or set NODE_PATH`);
  process.exit(3);
}
const url = process.argv[2];
const say = (s) => console.log(`connect-check: ${s}`);

const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1100, height: 860 } });
page.on("console", (m) => say(`page: ${m.text()}`));
page.on("pageerror", (e) => say(`page error: ${e.message}`));
page.on("pageerror", (e) => say(`page error: ${e.message}`));
await page.goto(url);

let last = "";
const watcher = setInterval(async () => {
  try {
    const [s, text] = await page.evaluate(() => [
      document.getElementById("main")?.dataset.state ?? "",
      document.getElementById("status")?.textContent ?? "",
    ]);
    const now = `${s}: ${text}`;
    if (now !== last) {
      last = now;
      say(`state ${now}`);
    }
  } catch {
    /* the page is navigating or closed */
  }
}, 100);

async function desktop() {
  const limit = Date.now() + 180_000;
  let seen = "";
  while (Date.now() < limit) {
    const r = await page.evaluate(() => {
      const c = document.getElementById("screen");
      if (!c || c.closest("[hidden]")) return null;
      const d = c.getContext("2d").getImageData(0, 0, c.width, c.height).data;
      let varied = 0;
      let white = 0;
      const first = (d[0] << 16) | (d[1] << 8) | d[2];
      for (let i = 0; i < d.length; i += 4) {
        const p = (d[i] << 16) | (d[i + 1] << 8) | d[i + 2];
        if (p !== first) varied++;
        if (p === 0xffffff) white++;
      }
      const n = d.length / 4;
      return { w: c.width, h: c.height, varied: varied / n, white: white / n, updates: c.closest("main")?.dataset.updates };
    });
    if (r) {
      seen = `${r.w}x${r.h}, ${(100 * r.varied).toFixed(1)}% not the first pixel's colour, ${(100 * r.white).toFixed(1)}% white, ${r.updates} updates`;
      if (r.varied > 0.01 && r.white > 0.1) return say(`desktop ok: ${seen}`);
    }
    await new Promise((res) => setTimeout(res, 500));
  }
  say(`desktop FAILED: ${seen || "no desktop on the page"}`);
}

async function frame(path) {
  const limit = Date.now() + 180_000;
  let last = null;
  let since = Date.now();
  while (Date.now() < limit) {
    const u = await page.evaluate(() => {
      const c = document.getElementById("screen");
      if (!c || c.closest("[hidden]")) return null;
      return c.closest("main")?.dataset.updates ?? "0";
    });
    if (u === null || u !== last) {
      last = u;
      since = Date.now();
    } else if (Date.now() - since >= 1500) {
      const { w, h, rgb } = await page.evaluate(() => {
        const c = document.getElementById("screen");
        const d = c.getContext("2d").getImageData(0, 0, c.width, c.height).data;
        const out = new Array(c.width * c.height * 3);
        for (let i = 0, j = 0; i < d.length; i += 4) {
          out[j++] = d[i];
          out[j++] = d[i + 1];
          out[j++] = d[i + 2];
        }
        return { w: c.width, h: c.height, rgb: out };
      });
      const { writeFileSync } = await import("node:fs");
      writeFileSync(path, Buffer.concat([Buffer.from(`P6\n${w} ${h}\n255\n`), Buffer.from(rgb)]));
      return say(`frame ${w}x${h} written after ${last} updates`);
    }
    await new Promise((res) => setTimeout(res, 100));
  }
  say(`frame FAILED: ${last === null ? "no desktop on the page" : "its updates did not stop"}`);
}

async function click(x, y) {
  const at = await page.evaluate(([x, y]) => {
    const c = document.getElementById("screen");
    const r = c.getBoundingClientRect();
    return [r.left + (x * r.width) / c.width, r.top + (y * r.height) / c.height];
  }, [x, y]);
  await page.mouse.move(at[0], at[1]);
  await page.mouse.down();
  await page.mouse.up();
  say(`clicked at ${x}, ${y}`);
}

const lines = createInterface({ input: process.stdin });
for await (const line of lines) {
  const [cmd, ...rest] = line.trim().split(/\s+/);
  if (cmd === "type") {
    await page.fill("#code", rest.join(" "));
    await page.click("#code-form button[type=submit]");
    say(`typed ${rest.join(" ")}`);
  } else if (cmd === "logon") {
    await page.fill("#user", rest[0] ?? "");
    await page.fill("#password", rest[1] ?? "");
    await page.click("#logon-form button[type=submit]");
    say(`logging on as ${rest[0]}`);
  } else if (cmd === "desktop") {
    await desktop();
  } else if (cmd === "frame") {
    await frame(rest[0]);
  } else if (cmd === "click") {
    await click(Number(rest[0]), Number(rest[1]));
  } else if (cmd === "disconnect") {
    await page.click("#disconnect");
    say("disconnected");
  } else if (cmd === "quit") {
    break;
  }
}
clearInterval(watcher);
await browser.close();
say("closed");
