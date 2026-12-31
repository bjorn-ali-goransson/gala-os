// galavm --share visited by a headless Chrome on the same computer, Windows
// too (share_test.py needs Linux): over the public STUN servers, so with the
// internet, and over a line as slow as asked for.
//
//   node tools/share_test/visit.mjs <galavm> <image tree> <chrome> \
//     <a directory to write in> [<Mbit/s> <ms one way>]
//
// It types both codes, compares the page's picture with galavm's own, presses
// the Windows key, moves the mouse, and says how long each took to show.
// Exit status 0: the visit worked; the numbers are for whoever reads them.
import {spawn} from 'node:child_process'; import http from 'node:http'; import fs from 'node:fs'; import {fileURLToPath} from 'node:url';
const [gv, tree, exe, dir, mbit, trip] = process.argv.slice(2);
if (!dir) { console.log('visit.mjs <galavm> <image tree> <chrome> <a directory to write in> [<Mbit/s> <ms>]'); process.exit(2); }
const site = fileURLToPath(new URL('../../web/public', import.meta.url));
const sleep = ms => new Promise(r => setTimeout(r, ms)), t0 = () => performance.now();
const srv = http.createServer((q, r) => { const f = site + (q.url.endsWith('/') ? q.url + 'index.html' : q.url); try { r.setHeader('content-type', f.endsWith('html') ? 'text/html' : 'image/svg+xml'); r.end(fs.readFileSync(f)); } catch { r.statusCode = 404; r.end(); } }).listen(8123, '127.0.0.1');
const g = spawn(gv, ['--tree', tree, '--memory', '2048', '--cpus', '4', '--monitor', '--share']);
let out = '', errs = [], waiter; g.stdout.on('data', d => out += d);
let part = ''; g.stderr.on('data', d => { part += d; const l = part.split(/\r?\n/); part = l.pop(); for (const x of l) if (/^(ok|error)/.test(x) && waiter) { const w = waiter; waiter = null; w(x); } });
const mon = c => Promise.race([new Promise(r => { waiter = r; g.stdin.write(c + '\n'); }), sleep(20000).then(() => 'no answer to ' + c)]);
const c = spawn(exe, ['--headless=new', '--remote-debugging-port=9334', '--no-first-run', '--window-size=1400,900', '--user-data-dir=' + dir + '/profile', 'about:blank'], {stdio: 'ignore'});
const end = (code, why) => { console.log(why); console.log(out.split(/\r?\n/).filter(l => /galavm: share/.test(l)).slice(-9).map(l => l.replace(/https\S+/, '<link>').replace(/\d+\.\d+\.\d+\.\d+|\[[0-9a-f:]+\]/g, '<address>')).join('\n')); try { ws.send('{"id":99999,"method":"Browser.close"}'); } catch {} g.kill(); setTimeout(() => { c.kill(); process.exit(code); }, 500); };
let ws, id = 0; const wait = {};
let t; for (let i = 0; i < 60 && !t; i++) { await sleep(250); try { t = (await (await fetch('http://127.0.0.1:9334/json')).json()).find(x => x.type === 'page'); } catch {} }
ws = new WebSocket(t.webSocketDebuggerUrl); ws.onmessage = m => { const j = JSON.parse(m.data); if (wait[j.id]) { wait[j.id](j); delete wait[j.id]; } }; await new Promise(r => ws.onopen = r);
const send = (method, params = {}) => new Promise(r => { wait[++id] = r; ws.send(JSON.stringify({id, method, params})); });
const js = async e => { const r = (await send('Runtime.evaluate', {expression: e, returnByValue: true, awaitPromise: true})).result; if (r?.exceptionDetails) throw Error(JSON.stringify(r.exceptionDetails).slice(0, 300)); return r?.result?.value; };
const until = async (what, f, s = 20) => { const e = t0() + s * 1000; while (t0() < e) { const v = await f(); if (v) return v; await sleep(20); } end(1, 'FAILED: no ' + what + ': ' + await mon('share?')); await sleep(5000); };
const link = (await until('link', async () => /link: "([^"]+)"/.exec(await mon('share?'))))[1];
await send('Page.navigate', {url: 'http://127.0.0.1:8123/connect/'}); await sleep(800);
if (mbit) await send('Network.enable');
if (mbit) console.log('slow line', mbit, 'Mbit/s', trip, 'ms', JSON.stringify(await send('Network.emulateNetworkConditions', {offline: false, latency: +trip, downloadThroughput: mbit * 125000, uploadThroughput: 125000, packetQueueLength: 100})).slice(0, 120));
let a = t0(); await js(`document.getElementById('invitation').value = ${JSON.stringify(link)}; document.querySelector('#open button').click()`);
const reply = await until('reply', () => js(`document.getElementById('text').value`)); console.log(`reply after ${Math.round(t0() - a)} ms, ${reply.length} characters`);
await sleep(3000); a = t0(); await mon('share ' + reply);
const mine = await until('codes', () => js(`document.getElementById('mine').textContent`), 60); console.log(`codes after ${Math.round(t0() - a)} ms`);
const ours = (await until('ours', async () => /ours: "(\d+)"/.exec(await mon('share?'))))[1];
await js(`document.getElementById('code').value = '${ours}'; document.getElementById('checkIt').click()`); a = t0(); await mon('share ' + mine);
await until('picture', () => js('window.drawn > 0')); console.log(`first picture ${Math.round(t0() - a)} ms`); await sleep(5000);
const ppm = (dir + '/s.ppm');
const same = async () => { await mon('screendump ' + ppm); const d = fs.readFileSync(ppm); let at = 0; for (let n = 0; n < 3; at++) if (d[at] === 10) n++; const px = d.subarray(at);
  const got = Buffer.from(await js(`(() => { const c = document.getElementById('screen'), d = c.getContext('2d').getImageData(0, 0, c.width, c.height).data; let s = ''; for (let i = 0; i < d.length; i += 4) s += String.fromCharCode(d[i], d[i+1], d[i+2]); return btoa(s) })()`), 'base64');
  let bad = got.length === px.length ? 0 : 1e9; for (let i = 0; i < px.length; i += 3) if (px[i] !== got[i] || px[i+1] !== got[i+1] || px[i+2] !== got[i+2]) bad++; console.log(`${bad} pixels differ`); return px; };
const before = Buffer.from(await same());
await js(`window.at = 0; (() => { const n = window.drawn, s = performance.now(); addEventListener('keydown', () => { const s = performance.now(), n = window.drawn; const f = () => window.drawn > n ? window.at = performance.now() - s : requestAnimationFrame(f); f(); }, {capture: true, once: true}); })()`);
for (const type of ['rawKeyDown', 'keyUp']) await send('Input.dispatchKeyEvent', {type, code: 'MetaLeft', key: 'Meta', windowsVirtualKeyCode: 91});
const at = await until('start menu', () => js('window.at')); console.log(`the Windows key showed something after ${Math.round(at)} ms`); await sleep(5000);
const after = await same(); let ch = 0; for (let i = 0; i < after.length; i += 3) if (after[i] !== before[i] || after[i+1] !== before[i+1] || after[i+2] !== before[i+2]) ch++; console.log(`start menu changed ${ch} pixels`);
const n0 = await js('window.drawn'); a = t0(); for (let i = 0; i < 300; i++) await send('Input.dispatchMouseEvent', {type: 'mouseMoved', x: 200 + i * 2, y: 300 + i % 50}); const s = (t0() - a) / 1000; console.log(`300 moves in ${s.toFixed(1)} s, ${await js('window.drawn') - n0} pictures`);
fs.writeFileSync(dir + '/shot.png', Buffer.from((await send('Page.captureScreenshot')).result.data, 'base64'));
await send('Page.navigate', {url: 'about:blank'}); await sleep(1500);
end(0, 'ok');
