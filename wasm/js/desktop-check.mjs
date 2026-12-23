// The checks of a page that shows gala's desktop (ROADMAP WA), on a
// Playwright page already showing it (its canvas `#screen`, its log
// `#log`, `window.gala` from page.mjs's `mount`): the desktop drawn on the
// canvas, the Windows key opening the start menu and a click on the start
// button closing it (the page's DOM input through SESSION_INPUT's path),
// and the start menu's "File Explorer" tile starting explorer.exe from the
// page's bundle, its window painted. Used by browser-check.mjs
// (`cargo xtask wasm-serve --check`) and by the website's check of the
// published page (web/check-try.mjs). Returns what it measured; `fail`
// is told each failure.

export async function checkDesktop(page, fail) {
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
  return { windowMs };
}

// What the page measured, as one line: the live time, File Explorer's
// window (`windowMs`, from checkDesktop), the copy cost, Workers, memory.
export async function measured(page, windowMs) {
  const s = await page.evaluate(() => ({ ...window.gala.stats, ...window.gala.gala.stats() }));
  return `live in ${s.liveMs.toFixed(0)} ms; File Explorer's window ${windowMs === null ? 'not seen' : `painted ${windowMs} ms after its tile's click`}${s.runStatus === null ? '' : `; run= ended with status ${s.runStatus}`}; ${s.frames} frames copied, ${(s.blitMs / s.frames).toFixed(2)} ms each on average; ${s.workers} threads' Workers, ${s.workersMade} made, ${s.poolTaken} threads started on the pool's; memory ${(s.memoryBytes / 1048576).toFixed(1)} MiB`;
}

// The start menu's "Web server (Nginx)" tile (docs/GALA_WEB.md
// "Packages"), on a page whose manifest offers the package: Escape (a
// menu left open closes), the Windows key, then a click on the tile, the
// menu's fifth (its icon at 756..788 x 226..258, the download badge at
// its bottom right while it is not installed). Resolves once clicked;
// false (and `fail` told) if the tile did not show.
export async function chooseWebServerTile(page, fail) {
  // Whether any pixel of the badge's square (776..788 x 248..260) is the
  // accent (0x005fb8; its arrow is white).
  const badged = () => page.evaluate(() => {
    const c = document.getElementById('screen');
    const d = c.getContext('2d').getImageData(776, 248, 12, 12).data;
    for (let i = 0; i < d.length; i += 4) {
      const [r, g, b] = [d[i], d[i + 1], d[i + 2]];
      if (r < 0x30 && g > 0x40 && g < 0x80 && b > 0x98 && b < 0xd8) return true;
    }
    return false;
  });
  await page.focus('#screen');
  await page.keyboard.press('Escape');
  await page.keyboard.press('Meta');
  const deadline = Date.now() + 15000;
  while (Date.now() < deadline) {
    if (await badged()) {
      const box = await page.locator('#screen').boundingBox();
      const scale = box.width / 1280;
      await page.mouse.click(box.x + 772 * scale, box.y + 242 * scale);
      return true;
    }
    await page.waitForTimeout(100);
  }
  fail('the start menu shows no "Web server (Nginx)" tile not yet installed: no download badge in (776, 248, 12, 12)');
  return false;
}
