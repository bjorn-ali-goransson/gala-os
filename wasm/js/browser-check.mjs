// gala in a browser, checked (ROADMAP WA; `cargo xtask wasm-serve --check`):
// loads the page in Playwright's Chromium and checks that the console
// session's desktop is drawn on the canvas, that the Windows key opens
// the start menu and that a click on the start button closes it again
// (the page's DOM input through SESSION_INPUT's path), that the start
// menu's "File Explorer" tile starts explorer.exe from the page's bundle
// and its window shows, and, when the URL's command line has run=, that the
// run ends with status 0 (the checks are desktop-check.mjs's, which the
// website's check of the published page shares). Prints what it
// measured; keeps a screenshot. Usage:
//
//   node wasm/js/browser-check.mjs <url> <screenshot.png>
//
// Playwright is not a dependency of the repository: it is taken from
// wherever Node finds it (NODE_PATH, a global install).

import { createRequire } from 'node:module';
import { checkDesktop, measured } from './desktop-check.mjs';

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

try {
  await page.goto(url);
  const isolated = await page.evaluate(() => crossOriginIsolated);
  if (!isolated) throw new Error('the page is not cross-origin isolated (the COOP/COEP headers?)');
  const { windowMs } = await checkDesktop(page, fail);
  // run= in the URL (wasm-serve --check: hello.exe): the program ran
  // interpreted and ended with status 0.
  if (new URL(url).searchParams.get('cmdline')?.includes('run=')) {
    await page.waitForFunction(() => window.gala.stats.runStatus !== null, null, { timeout: 30000 });
    const run = await page.evaluate(() => window.gala.stats.runStatus);
    if (run !== 0) fail(`run= ended with status 0x${run.toString(16)}`);
  }
  console.error(`browser-check: ${await measured(page, windowMs)}`);
} catch (e) {
  fail(e.message);
}
if (errors.length) fail(`the page reported: ${errors.join(' | ')}`);
await page.screenshot({ path: shot });
const log = await page.evaluate(() => document.getElementById('log').textContent).catch(() => '');
if (process.exitCode) console.error(`browser-check: the kernel's log:\n${log}`);
await browser.close();
