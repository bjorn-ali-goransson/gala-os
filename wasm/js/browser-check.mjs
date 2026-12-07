// gala in a browser, checked (ROADMAP WA; `cargo xtask wasm-serve --check`):
// loads the page in Playwright's Chromium and checks that the console
// session's desktop is drawn on the canvas, that the Windows key opens
// the start menu and that a click on the start button closes it again
// (the page's DOM input through SESSION_INPUT's path), that the start
// menu's "File Explorer" tile starts explorer.exe from the page's bundle
// and its window shows, and, when the URL's command line has run=, that the
// run ends with status 0. Prints what it
// measured; keeps a screenshot. Usage:
//
//   node wasm/js/browser-check.mjs <url> <screenshot.png>
//
// Playwright is not a dependency of the repository: it is taken from
// wherever Node finds it (NODE_PATH, a global install).

import { createRequire } from 'node:module';

const [url, shot] = process.argv.slice(2);
const require = createRequire(import.meta.url);
let chromium;
try {
  ({ chromium } = require('playwright'));
} catch (e) {
  console.error(`browser-check: no Playwright (${e.message}); install it (npm i -g playwright) or set NODE_PATH`);
  process.exit(3);
}

const fail = (why) => {
  console.error(`browser-check: FAILED: ${why}`);
  process.exitCode = 1;
};

const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1400, height: 1000 } });
const errors = [];
page.on('pageerror', (e) => errors.push(e.message));
page.on('console', (m) => {
  if (m.text().includes('trapped:')) errors.push(m.text());
});

// A pixel of the canvas (frame coordinates) as [r, g, b].
const pixel = (x, y) => page.evaluate(([x, y]) => {
  const c = document.getElementById('screen');
  return Array.from(c.getContext('2d').getImageData(x, y, 1, 1).data.slice(0, 3));
}, [x, y]);
// Waits until `test` holds for the pixel at (x, y).
async function waitPixel(x, y, test, what, ms = 15000) {
  const deadline = Date.now() + ms;
  let p;
  while (Date.now() < deadline) {
    p = await pixel(x, y);
    if (test(p)) return true;
    await page.waitForTimeout(100);
  }
  fail(`${what}: the pixel at (${x}, ${y}) is rgb(${p})`);
  return false;
}
const light = ([r, g, b]) => r > 0xd8 && g > 0xd8 && b > 0xd8;
const blue = ([r, g, b]) => b > r + 40;

try {
  await page.goto(url);
  const isolated = await page.evaluate(() => crossOriginIsolated);
  if (!isolated) throw new Error('the page is not cross-origin isolated (the COOP/COEP headers?)');
  await page.waitForFunction(() => window.gala?.stats.frames > 0, null, { timeout: 30000 });
  // The taskbar (light, along the bottom) under the wallpaper (blue).
  if (await waitPixel(20, 785, light, 'the taskbar') && await waitPixel(640, 300, blue, 'the wallpaper')) {
    // The Windows key: the start menu (light) over the middle.
    await page.focus('#screen');
    await page.keyboard.press('Meta');
    if (await waitPixel(640, 300, light, 'the start menu after the Windows key')) {
      // A click on the start button closes it.
      const box = await page.locator('#screen').boundingBox();
      const scale = box.width / 1280;
      await page.mouse.click(box.x + 640 * scale, box.y + 776 * scale);
      await waitPixel(640, 300, blue, 'the wallpaper after a click on the start button');
    }
  }
  // A GUI program from the start menu (ROADMAP WA milestone 4): its
  // "File Explorer" tile (the fourth, at 665..697 x 226..258 with the
  // page's bundle) starts explorer.exe from the bundle, interpreted; once
  // it is input idle (painted: the kernel's log says so) its This PC
  // shows: the navigation pane's selection and C:'s drive icon.
  let windowMs = null;
  {
    await page.keyboard.press('Meta');
    if (await waitPixel(640, 300, light, 'the start menu for the File Explorer tile')) {
      const box = await page.locator('#screen').boundingBox();
      const scale = box.width / 1280;
      const clicked = Date.now();
      await page.mouse.click(box.x + 681 * scale, box.y + 242 * scale);
      await page.waitForFunction(
        () => document.getElementById('log').textContent.includes('window: explorer.exe is input idle'),
        null, { timeout: 120000 });
      const selected = ([r, g, b]) => r === 0xe3 && g === 0xe3 && b === 0xe3;
      if (await waitPixel(201, 174, selected, 'File Explorer\'s This PC (its navigation pane)')) {
        windowMs = Date.now() - clicked;
      }
    }
  }
  // run= in the URL (wasm-serve --check: hello.exe): the program ran
  // interpreted and ended with status 0.
  if (new URL(url).searchParams.get('cmdline')?.includes('run=')) {
    await page.waitForFunction(() => window.gala.stats.runStatus !== null, null, { timeout: 30000 });
    const run = await page.evaluate(() => window.gala.stats.runStatus);
    if (run !== 0) fail(`run= ended with status 0x${run.toString(16)}`);
  }
  const s = await page.evaluate(() => ({ ...window.gala.stats, ...window.gala.gala.stats() }));
  console.error(`browser-check: live in ${s.liveMs.toFixed(0)} ms; File Explorer's window ${windowMs === null ? 'not seen' : `painted ${windowMs} ms after its tile's click`};${s.runStatus === null ? '' : ` run= ended with status ${s.runStatus}`}; ${s.frames} frames copied, ${(s.blitMs / s.frames).toFixed(2)} ms each on average; ${s.workers} threads' Workers, ${s.workersMade} made, ${s.poolTaken} threads started on the pool's; memory ${(s.memoryBytes / 1048576).toFixed(1)} MiB`);
} catch (e) {
  fail(e.message);
}
if (errors.length) fail(`the page reported: ${errors.join(' | ')}`);
await page.screenshot({ path: shot });
const log = await page.evaluate(() => document.getElementById('log').textContent).catch(() => '');
if (process.exitCode) console.error(`browser-check: the kernel's log:\n${log}`);
await browser.close();
