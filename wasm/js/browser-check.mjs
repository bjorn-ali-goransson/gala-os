// gala in a browser, checked (ROADMAP WA; `cargo xtask wasm-serve --check`):
// loads the page in Playwright's Chromium and checks that the console
// session's desktop is drawn on the canvas, that the Windows key opens
// the start menu and that a click on the start button closes it again
// (the page's DOM input through SESSION_INPUT's path), that the start
// menu's "File Explorer" tile starts explorer.exe from the page's bundle
// and its window shows, and, when the URL's command line has run=, that the
// run ends with status 0 (the checks are desktop-check.mjs's, which the
// website's check of the published page shares); then, on the touch
// screen the page is given, that the device's keyboard follows where
// typed text goes (`checkTouchKeyboard`). Prints what it measured; keeps
// a screenshot. Usage:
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
// A touch screen beside the mouse: the mouse's clicks stay a mouse's,
// a tap is a finger's (checkTouchKeyboard).
const page = await browser.newPage({ viewport: { width: 1400, height: 1000 }, hasTouch: true });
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
  await checkTouchKeyboard(page, fail);
} catch (e) {
  fail(e.message);
}
if (errors.length) fail(`the page reported: ${errors.join(' | ')}`);
await page.screenshot({ path: shot });
const log = await page.evaluate(() => document.getElementById('log').textContent).catch(() => '');
if (process.exitCode) console.error(`browser-check: the kernel's log:\n${log}`);
await browser.close();

// The device's keyboard on a touch screen (page.mjs; docs/GALA_WEB.md
// "The device's keyboard"): a tap on the start button opens the start
// menu, whose search takes typed text, so the page's text field takes the
// focus (the keyboard comes up); text typed as a soft keyboard types it
// (an input event, no key codes: Playwright's insertText) searches the
// menu, and its Enter starts the first match, the Command Prompt, whose
// console window takes typed text too (the field keeps the focus); a
// command typed there runs, and `exit` ends cmd; a tap closes its window
// and the canvas takes the focus back (the keyboard goes).
async function checkTouchKeyboard(page, fail) {
  const field = () => page.evaluate(() => document.activeElement?.getAttribute('aria-label') ?? document.activeElement?.id ?? null);
  const logHas = (text, timeout) => page.waitForFunction(
    (t) => document.getElementById('log').textContent.includes(t), text, { timeout });
  const count = (text) => page.evaluate(
    (t) => document.getElementById('log').textContent.split(t).length - 1, text);
  // Waits for the log to have `text` more often than the `n` times it had.
  const more = (text, n, timeout) => page.waitForFunction(
    ([t, n]) => document.getElementById('log').textContent.split(t).length - 1 > n, [text, n], { timeout });
  const SEARCH = 'desktop: typing goes to the start menu\'s search';
  const NOWHERE = 'desktop: typing goes nowhere';
  // File Explorer's window (checkDesktop's) takes no text: the tap on
  // the start button is what brings the keyboard. Its taskbar button
  // beside the start button moves the centred pair left: the start
  // button's middle is at 616 (two 44-pixel buttons and a 4-pixel gap
  // centred in 1280, kernel/src/nt/desktop `group_x`).
  const box = await page.locator('#screen').boundingBox();
  const scale = box.width / 1280;
  const searches = await count(SEARCH);
  await page.touchscreen.tap(box.x + 616 * scale, box.y + 776 * scale);
  try {
    await more(SEARCH, searches, 15000);
    await page.waitForFunction(() => document.activeElement?.tagName === 'TEXTAREA', null, { timeout: 5000 });
  } catch {
    return fail(`a tap on the start button: the device's keyboard is not up (the focus is on ${await field()})`);
  }
  const banners = await count('Microsoft Windows [Version');
  await page.keyboard.insertText('command\n');
  try {
    await logHas('desktop: start menu starts Command Prompt', 15000);
    await logHas('desktop: typing goes to window ', 60000);
    await more('Microsoft Windows [Version', banners, 60000);
  } catch {
    return fail('"command" and Enter typed on the device\'s keyboard in the start menu did not start the Command Prompt');
  }
  if (await page.evaluate(() => document.activeElement?.tagName) !== 'TEXTAREA') {
    return fail(`the Command Prompt's window has the typing, but the focus is on ${await field()}`);
  }
  // Uppercase and shifted keys: "echo" of them, as typed.
  await page.keyboard.insertText('echo Tapped: A+B=C!\n');
  // What echo printed (the log has the console's output, not the line
  // typed at the prompt).
  try {
    await logHas('Tapped: A+B=C!', 30000);
  } catch {
    return fail('"echo Tapped: A+B=C!" typed on the device\'s keyboard printed nothing');
  }
  // A word taken back (Backspace from the field): `exit` ends cmd.
  const EXITED = /process cmd\.exe \(pid \d+\) exited with status 0x00000000/g;
  const before = await page.evaluate(
    (re) => (document.getElementById('log').textContent.match(new RegExp(re, 'g')) ?? []).length, EXITED.source);
  await page.keyboard.insertText('exiq');
  await page.keyboard.press('Backspace');
  await page.keyboard.insertText('t\n');
  try {
    await page.waitForFunction(
      ([re, n]) => (document.getElementById('log').textContent.match(new RegExp(re, 'g')) ?? []).length > n,
      [EXITED.source, before], { timeout: 30000 });
  } catch {
    return fail('"exiq", Backspace, "t" and Enter typed on the device\'s keyboard did not end cmd');
  }
  // The console window stays after its program; a tap on its close
  // button (the window at (60, 60), 914 wide: the button's middle at
  // 60 + 914 - 47 + 23, its caption's middle at 60 + 1 + 16) closes it,
  // and the typing goes nowhere once more (the log has that line from
  // before): the canvas has the focus back.
  const nowhere = await count(NOWHERE);
  await page.touchscreen.tap(box.x + 950 * scale, box.y + 77 * scale);
  try {
    await more(NOWHERE, nowhere, 30000);
    await page.waitForFunction(() => document.activeElement?.id === 'screen', null, { timeout: 5000 });
  } catch {
    return fail(`the Command Prompt's window closed by a tap: the focus is still on ${await field()}`);
  }
  console.error('browser-check: the device\'s keyboard came up for the start menu\'s search and the Command Prompt, typed into both, and went with the window');
}
