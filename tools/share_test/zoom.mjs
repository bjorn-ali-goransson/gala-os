// The shared screen's zoom, a phone's keyboard on it and links that are
// over, in a headless Chrome or Edge, without galavm: the
// page is shown a machine of 1280 x 800 and what it would send is recorded.
//
//   node tools/share_test/zoom.mjs <chrome> <a directory to write in>
//
// Exit status 0: every check held. Leaves phone.png and desk.png. With CI
// set the browser runs without its sandbox, which CI's machines refuse it.
import {spawn} from 'node:child_process'; import http from 'node:http'; import fs from 'node:fs'; import {createHash} from 'node:crypto'; import {fileURLToPath} from 'node:url';
const [exe, dir] = process.argv.slice(2);
if (!dir) { console.log('zoom.mjs <chrome> <a directory to write in>'); process.exit(2); }
const page = fileURLToPath(new URL('../../web/public/share/index.html', import.meta.url));
const sleep = ms => new Promise(r => setTimeout(r, ms));
const srv = http.createServer((q, r) => { r.setHeader('content-type', 'text/html'); r.end(fs.readFileSync(page)); }).listen(0, '127.0.0.1');
await new Promise(r => srv.once('listening', r));
const profile = fs.mkdtempSync(dir + '/zoom-'), port = 9335;
const c = spawn(exe, ['--headless=new', '--guest', '--disable-extensions', '--disable-sync', '--no-first-run', ...(process.env.CI ? ['--no-sandbox'] : []), `--remote-debugging-port=${port}`, '--user-data-dir=' + profile, 'about:blank'], {stdio: 'ignore'});
let ws, id = 0, bad = 0; const wait = {};
const send = (method, params = {}) => new Promise((ok, no) => { wait[++id] = j => j.error ? no(Error(method + ': ' + j.error.message)) : ok(j.result); ws.send(JSON.stringify({id, method, params})); });
const js = async e => { const r = await send('Runtime.evaluate', {expression: e, returnByValue: true, awaitPromise: true}); if (r.exceptionDetails) throw Error(e.slice(0, 80) + ': ' + (r.exceptionDetails.exception?.description ?? r.exceptionDetails.text)); return r.result.value; };
const check = (what, ok, saw) => { console.log(`${ok ? 'ok    ' : 'FAILED'} ${what}${ok ? '' : ': ' + JSON.stringify(saw)}`); if (!ok) bad++; };
const near = (a, b, by = 1) => Math.abs(a - b) <= by;

const frame = () => js('new Promise(r => requestAnimationFrame(() => requestAnimationFrame(() => r(0))))');
/** What was sent since the last call. */
const said = async () => { await frame(); return js('window.sent.splice(0)'); };
const where = m => [m[1] << 8 | m[2], m[3] << 8 | m[4]];
const rect = () => js(`(() => { const r = document.getElementById('screen').getBoundingClientRect(); return {x: r.left, y: r.top, w: r.width, h: r.height}; })()`);
/** The machine's pixel at a place of the page. */
const pixel = (r, x, y) => [Math.floor((x - r.x) / r.w * 1280), Math.floor((y - r.y) / r.h * 800)];
const touch = (type, ...at) => send('Input.dispatchTouchEvent', {type, touchPoints: at.map(([x, y], id) => ({x, y, id}))});
const mouse = (type, x, y, more = {}) => send('Input.dispatchMouseEvent', {type, x, y, ...more});
const click = async what => { const at = await js(`(() => { const r = document.getElementById('${what}').getBoundingClientRect(); return [r.left + r.width / 2, r.top + r.height / 2]; })()`); await touch('touchStart', at); await touch('touchEnd'); await frame(); };
/** Two fingers about a middle, from one distance to another, and off. */
const pinch = async ([x, y], from, to, [dx, dy] = [0, 0]) => {
  await touch('touchStart', [x - from / 2, y]); await touch('touchStart', [x - from / 2, y], [x + from / 2, y]);
  for (let i = 1; i <= 10; i++) { const d = from + (to - from) * i / 10, mx = x + dx * i / 10, my = y + dy * i / 10; await touch('touchMove', [mx - d / 2, my], [mx + d / 2, my]); }
  await touch('touchEnd'); await frame();
};
const size = (width, height, mobile) => send('Emulation.setDeviceMetricsOverride', {width, height, deviceScaleFactor: mobile ? 3 : 1, mobile});
const start = async () => {
  await send('Page.navigate', {url: `http://127.0.0.1:${srv.address().port}/`});
  for (let i = 0; i < 100 && !await js(`typeof open === 'function' && document.readyState === 'complete' && !!document.getElementById('leave').onclick`).catch(() => 0); i++) await sleep(50);
  await js(`window.sent = []; talk = {readyState: 'open', send: b => sent.push([...b])}; open(1280, 800);
    paper.fillStyle = '#24508c'; paper.fillRect(0, 0, 1280, 800); paper.fillStyle = '#fff'; paper.font = '20px sans-serif';
    for (let y = 40; y < 800; y += 80) for (let x = 20; x < 1280; x += 160) paper.fillText(x + ',' + y, x, y); 0`);
  await said();
};

async function phone() {
  await size(390, 844, true); await send('Emulation.setTouchEmulationEnabled', {enabled: true, maxTouchPoints: 5}); await start();
  let r = await rect(); check('a phone shows the whole screen', near(r.w, 390) && near(r.h, 243.75) && near(r.x, 0) && near(r.y, 300), r);
  await touch('touchStart', [100, 400]); await touch('touchEnd'); let s = await said(), at = pixel(r, 100, 400);
  check('a tap is a press and a release there', s.length >= 3 && s[0][0] === 17 && near(where(s[0])[0], at[0], 2) && near(where(s[0])[1], at[1], 2) && JSON.stringify(s.filter(m => m[0] === 18)) === '[[18,1,1],[18,1,0]]', s);

  await pinch([195, 420], 60, 180); s = await said(); let z = await rect();
  check('a pinch zooms', near(z.w, 1170, 60) && near(z.w / z.h, 1.6, 0.01), z);
  check('a pinch presses nothing', !s.some(m => m[0] === 18), s);
  check('what was between the fingers stays there', near(pixel(z, 195, 420)[0], pixel(r, 195, 420)[0], 30) && near(pixel(z, 195, 420)[1], pixel(r, 195, 420)[1], 30), [pixel(z, 195, 420), pixel(r, 195, 420)]);
  await touch('touchStart', [300, 500]); await touch('touchEnd'); s = await said(); at = pixel(z, 300, 500);
  check('a tap while zoomed is at the pixel under it', s.length && near(where(s[0])[0], at[0], 1) && near(where(s[0])[1], at[1], 1), [s[0] && where(s[0]), at]);

  await pinch([195, 420], 100, 100, [-120, 0]); s = await said(); let p = await rect();
  check('two fingers move the view', near(p.x - z.x, -120, 15) && near(p.w, z.w, 8) && !s.some(m => m[0] === 18), [z, p, s]);
  for (let i = 0; i < 8; i++) await pinch([195, 420], 100, 100, [180, 0]); p = await rect();
  check('the view stops at the screen\'s edge', near(p.x, 0), p);

  await said(); await touch('touchStart', [100, 400]); for (let i = 1; i <= 10; i++) await touch('touchMove', [100 + 10 * i, 400]); const mid = await said(); await touch('touchEnd'); s = [...mid, ...await said()];
  const down = s.findIndex(m => m[0] === 18 && m[2] === 1), up = s.findIndex(m => m[0] === 18 && m[2] === 0), from = pixel(p, 100, 400), to = pixel(p, 200, 400);
  check('one finger drags from where it was put', down > 0 && up > down && near(where(s[down - 1])[0], from[0], 2) && near(where(s.slice(0, up).findLast(m => m[0] === 17))[0], to[0], 2), [s, from, to]);
  check('and leaves the view alone', JSON.stringify(await rect()) === JSON.stringify(p), await rect());

  await touch('touchStart', [100, 400]); await sleep(400); s = await said(); check('a finger that rests presses', s.some(m => m[0] === 18 && m[2] === 1), s);
  await touch('touchStart', [100, 400], [250, 400]); s = await said(); check('a second finger lets go of it', s.some(m => m[0] === 18 && m[2] === 0), s);
  await touch('touchEnd'); s = await said(); check('once', !s.some(m => m[0] === 18), s);

  await click('pull'); await sleep(300); await js(`document.getElementById('fit')?.click()`); p = await rect(); check('a button shows the whole screen again', near(p.w, 390), p);
  await click('closer'); p = await rect(); check('a button zooms', p.w > 480, p); const was = p.w;
  await click('farther'); p = await rect(); check('a button zooms back', p.w < was, p);
  await pinch([195, 420], 200, 40); p = await rect(); check('never smaller than the whole screen', near(p.w, 390) && near(p.x, 0), p);
  await pinch([195, 420], 30, 330); await pinch([195, 420], 30, 330); p = await rect(); check('never closer than 8 times', p.w <= 390 * 8 + 1 && p.w > 390 * 7, p);
  await pinch([195, 420], 330, 130); fs.writeFileSync(dir + '/phone.png', Buffer.from((await send('Page.captureScreenshot')).data, 'base64'));
  await size(844, 390, true); await frame(); p = await rect(); check('turned, the view has no gap', p.x <= 0.5 && p.x + p.w >= 843.5 && p.y <= 0.5 && p.y + p.h >= 389.5, p);
  await frame(); await sleep(3300); const away = () => js(`getComputedStyle(document.getElementById('bar')).visibility === 'hidden'`);
  check('the buttons go away by themselves', await away());
  await said(); await click('pull'); s = await said(); check('a tap on the tab brings them back, and is not the machine\'s', !await away() && !s.some(m => m[0] === 18), s);
  await size(320, 640, true); await frame(); const bar = await js(`(() => { const r = document.getElementById('bar').getBoundingClientRect(); return [r.left, r.right, document.getElementById('bar').scrollWidth - document.getElementById('bar').clientWidth]; })()`);
  check('the buttons fit a small phone', bar[0] >= 0 && bar[1] <= 320 && bar[2] <= 0, bar);
}

/** What the machine makes of the keys sent: [scan, held with Shift]. */
const struck = s => { let shift = false; const all = []; for (const [kind, scan, how] of s) { if (kind !== 16) continue; if (scan === 0x2a) shift = !!(how & 2); else if (how & 2) all.push([scan, shift]); } return [JSON.stringify(all), shift]; };
const holds = s => { const down = new Set(); for (const [kind, scan, how] of s) if (kind === 16) how & 2 ? down.add(scan) : down.delete(scan); return down.size; };

async function keyboard() {
  await size(390, 844, true); await send('Emulation.setTouchEmulationEnabled', {enabled: true, maxTouchPoints: 5}); await start();
  const is = async (what, want) => { const s = await said(), [got] = struck(s); check(what, got === JSON.stringify(want) && !holds(s), s); };
  await js(`document.getElementById('pull').click()`); await sleep(300); await click('type');
  check('the button takes the keyboard to the machine', await js(`document.activeElement.id === 'keys'`)); await said();
  await send('Input.insertText', {text: 'aB 1!'}); await is('text is typed as keys', [[0x1e, false], [0x30, true], [0x39, false], [2, false], [2, true]]);
  // A phone's keyboard writes a word again with every letter.
  for (const text of ['h', 'hr', 'he']) await send('Input.imeSetComposition', {text, selectionStart: text.length, selectionEnd: text.length});
  await send('Input.insertText', {text: 'he'}); await is('a word still being written', [[0x23, false], [0x13, false], [0x0e, false], [0x12, false]]);
  const strike = async (key, windowsVirtualKeyCode, text) => { await send('Input.dispatchKeyEvent', {type: text ? 'keyDown' : 'rawKeyDown', key, windowsVirtualKeyCode, text}); await send('Input.dispatchKeyEvent', {type: 'keyUp', key, windowsVirtualKeyCode}); };
  await strike('Enter', 13, '\r'); await is('Enter', [[0x1c, false]]);
  for (let i = 0; i < 9; i++) await strike('Backspace', 8);
  await is('Backspace, past what was written here too', Array(9).fill([0x0e, false]));
  await send('Input.insertText', {text: '\u201cit\u2019s\u201d'}); await is('curly quotes as straight ones', [[0x28, true], [0x17, false], [0x14, false], [0x28, false], [0x1f, false], [0x28, true]]);
  await send('Input.insertText', {text: '\u0633'}); await is('a letter the machine\'s keys have not is not sent', []);
  check('and the page says so', await js(`!document.getElementById('latin').hidden`));
  const r = await rect(); await touch('touchStart', [100, 400]); await touch('touchEnd'); const s = await said();
  check('a tap on the screen leaves the keyboard up', await js(`document.activeElement.id === 'keys'`) && s.some(m => m[0] === 18), s);
  check('and the screen where it was', JSON.stringify(await rect()) === JSON.stringify(r));
  // The keyboard covers the lower half: where the finger was stays in sight.
  await js(`look(4, 195, 700, 195, 700); 0`); await touch('touchStart', [200, 800]); await touch('touchEnd'); const at = pixel(await rect(), 200, 800);
  await js(`Object.defineProperty(visualViewport, 'height', {value: 420, configurable: true}); visualViewport.dispatchEvent(new Event('resize')); 0`);
  const z = await rect(), y = z.y + (at[1] + .5) / 800 * z.h; check('what was tapped is above the keyboard', y > 0 && y < 420, [at, z, y]);
  await js(`delete visualViewport.height; visualViewport.dispatchEvent(new Event('resize')); 0`); await frame();
}

/** An invitation as galavm writes it (block.rs), good until `until`. */
const invitation = (until, seed) => {
  const b = [1, 0, ...Array(32).fill(seed), 4, ...Buffer.from('abcd'), 24, ...Buffer.from('a'.repeat(24)), 1, 4, 127, 0, 0, 1, 0, 9];
  if (until !== undefined) { const t = Buffer.alloc(4); t.writeUInt32BE(until); b.push(...t); }
  return Buffer.concat([Buffer.from(b), createHash('sha256').update(Buffer.from(b)).digest().subarray(0, 4)]).toString('base64url');
};
async function links() {
  let n = 0; const now = Math.floor(Date.now() / 1000);
  const visit = async text => { await send('Page.navigate', {url: `http://127.0.0.1:${srv.address().port}/?${++n}#${text}`}); let s; for (let i = 0; i < 120; i++) { await sleep(50); s = await js(`[!document.getElementById('end').hidden, document.getElementById('text').value.length > 0, document.getElementById('endTitle').textContent]`).catch(() => [false, false]); if (s[0] || s[1]) break; } return s; };
  let s = await visit(invitation(now + 3600, 1)); check('a link that is good gives a reply', !s[0] && s[1], s);
  s = await visit(invitation(undefined, 2)); check('so does one that does not say until when', !s[0] && s[1], s);
  s = await visit(invitation(now - 3600, 3)); check('a link that ran out gives none, and says so', s[0] && !s[1] && /over/.test(s[2]), s);
  s = await visit(invitation(now + 3600, 1)); check('a link not used yet may be opened again', !s[0] && s[1], s);
  await js(`talk.dispatchEvent(new Event('open')); 0`);
  s = await visit(invitation(now + 3600, 1)); check('one that was used gives none', s[0] && !s[1], s);
}

async function desk() {
  await size(1000, 700, false); await send('Emulation.setTouchEmulationEnabled', {enabled: false}); await start();
  const away = () => js(`getComputedStyle(document.getElementById('bar')).visibility === 'hidden'`);
  await mouse('mouseMoved', 400, 300); await said(); const r = await rect();
  await sleep(3400); check('a mouse at work does not keep the buttons', await away());
  await mouse('mouseMoved', 500, 5); await sleep(300); check('the mouse at the tab brings them back', !await away());
  await sleep(3400); check('and keeps them while it is there', !await away());
  await mouse('mouseMoved', 400, 300); await sleep(3600); check('and not after', await away()); await said();
  await mouse('mouseWheel', 400, 300, {deltaX: 0, deltaY: 100}); let s = await said(); check('the wheel is the machine\'s', s.some(m => m[0] === 19) && near((await rect()).w, r.w), s);
  await send('Input.dispatchKeyEvent', {type: 'rawKeyDown', code: 'ControlLeft', key: 'Control', windowsVirtualKeyCode: 17, modifiers: 2});
  await mouse('mouseWheel', 400, 300, {deltaX: 0, deltaY: -100, modifiers: 2}); s = await said(); check('with Ctrl held too', s.some(m => m[0] === 19) && near((await rect()).w, r.w), s);
  await send('Input.dispatchKeyEvent', {type: 'keyUp', code: 'ControlLeft', key: 'Control', windowsVirtualKeyCode: 17}); await said();
  // A trackpad's pinch: a wheel with Ctrl that no key pressed.
  for (let i = 0; i < 10; i++) await mouse('mouseWheel', 400, 300, {deltaX: 0, deltaY: -10, modifiers: 2}); s = await said(); const z = await rect();
  check('a trackpad\'s pinch zooms', z.w > r.w * 1.5 && !s.some(m => m[0] === 19), [z, s]);
  check('about the pointer', near(pixel(z, 400, 300)[0], pixel(r, 400, 300)[0], 4) && near(pixel(z, 400, 300)[1], pixel(r, 400, 300)[1], 4), [pixel(z, 400, 300), pixel(r, 400, 300)]);
  for (const [x, y, w] of [[0, 699, [0, 799]], [999, 699, [1279, 799]], [999, 60, null], [0, 60, null]]) {
    await mouse('mouseMoved', x, y); s = await said(); const p = s.findLast(m => m[0] === 17);
    if (w) check(`the pointer reaches ${w} while zoomed`, p && near(where(p)[0], w[0], 2) && near(where(p)[1], w[1], 2), p && where(p));
  }
  await mouse('mouseMoved', 500, 400); await mouse('mousePressed', 500, 400, {button: 'left', clickCount: 1}); await mouse('mouseReleased', 500, 400, {button: 'left', clickCount: 1}); s = await said(); const p = await rect(), at = pixel(p, 500, 400), last = where(s.findLast(m => m[0] === 17));
  check('a click while zoomed is at the pixel under it', near(last[0], at[0], 1) && near(last[1], at[1], 1) && s.filter(m => m[0] === 18).length === 2, [s, at]);
  fs.writeFileSync(dir + '/desk.png', Buffer.from((await send('Page.captureScreenshot')).data, 'base64'));
}

try {
  let t; for (let i = 0; i < 80 && !t; i++) { await sleep(250); try { t = (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).find(x => x.type === 'page'); } catch {} }
  if (!t) throw Error('the browser did not start');
  ws = new WebSocket(t.webSocketDebuggerUrl); ws.onmessage = m => { const j = JSON.parse(m.data); wait[j.id]?.(j); delete wait[j.id]; }; await new Promise(r => ws.onopen = r);
  await send('Page.enable'); await phone(); await keyboard(); await links(); await desk();
} catch (e) { console.log('FAILED ' + e.message); bad++; }
try { await Promise.race([send('Browser.close'), sleep(2000)]); } catch {}
await sleep(500); c.kill(); srv.close();
fs.rmSync(profile, {recursive: true, force: true, maxRetries: 10, retryDelay: 200});
console.log(bad ? `${bad} failed` : 'zoom: ok'); process.exit(bad ? 1 : 0);
