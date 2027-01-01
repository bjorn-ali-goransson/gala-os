// The WebRTC Direct endpoint's interoperability check (`cargo xtask
// webrtc-echo`, ROADMAP RS): headless Chromium makes an RTCPeerConnection
// whose remote description is the answer xtask synthesised for its
// endpoint (remote_link::answer_sdp, as the connect page does), opens a
// data channel, sends messages small and large, and checks the
// endpoint's echoes. Prints `echo-check: ok ...` or why not. Usage:
//
//   WEBRTC_ANSWER=<sdp> node xtask/webrtc/echo-check.mjs
//
// Playwright is not a dependency of the repository: it is taken from
// wherever Node finds it (NODE_PATH, a global install).

import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
let chromium;
try {
  ({ chromium } = require('playwright'));
} catch (e) {
  console.error(`echo-check: no Playwright (${e.message}); install it (npm i -g playwright) or set NODE_PATH`);
  process.exit(3);
}

const answer = process.env.WEBRTC_ANSWER;
const browser = await chromium.launch();
try {
  const page = await browser.newPage();
  page.on('console', (m) => console.error(`echo-check: page: ${m.text()}`));
  const result = await page.evaluate(async (answer) => {
    const pc = new RTCPeerConnection();
    const states = [];
    pc.oniceconnectionstatechange = () => states.push(`ice ${pc.iceConnectionState}`);
    pc.onconnectionstatechange = () => states.push(`pc ${pc.connectionState}`);
    const dc = pc.createDataChannel('gala', { ordered: true });
    dc.binaryType = 'arraybuffer';
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    const mid = /a=mid:(\S+)/.exec(pc.localDescription.sdp)[1];
    const fingerprint = /a=fingerprint:sha-256 (\S+)/.exec(pc.localDescription.sdp)[1];
    await pc.setRemoteDescription({ type: 'answer', sdp: answer.replaceAll('a=mid:0', `a=mid:${mid}`).replace('BUNDLE 0', `BUNDLE ${mid}`) });
    const opened = await new Promise((resolve) => {
      const t = setTimeout(() => resolve(false), 20000);
      dc.onopen = () => { clearTimeout(t); resolve(true); };
    });
    if (!opened) return { ok: false, why: `the channel did not open (${states.join(', ')})` };
    const got = [];
    dc.onmessage = (e) => got.push(new Uint8Array(e.data));
    const sent = [];
    for (const n of [1, 100, 1500, 20000, 65536]) {
      const m = new Uint8Array(n);
      for (let i = 0; i < n; i++) m[i] = (i * 7 + n) & 0xff;
      sent.push(m);
      dc.send(m);
    }
    const t0 = performance.now();
    while (got.length < sent.length && performance.now() - t0 < 20000) await new Promise((r) => setTimeout(r, 50));
    if (got.length < sent.length) return { ok: false, why: `${got.length} of ${sent.length} echoes (${states.join(', ')})` };
    for (let k = 0; k < sent.length; k++) {
      const a = sent[k], b = got[k];
      if (a.length !== b.length || a.some((x, i) => x !== b[i])) return { ok: false, why: `echo ${k} differs (${b.length} bytes for ${a.length})` };
    }
    const ms = Math.round(performance.now() - t0);
    dc.close();
    pc.close();
    return { ok: true, fingerprint, ms, states: states.join(', ') };
  }, answer);
  if (result.ok) {
    console.log(`echo-check: ok: 5 messages (up to 64 KiB) echoed in ${result.ms} ms; browser certificate ${result.fingerprint}; ${result.states}`);
  } else {
    console.log(`echo-check: FAILED: ${result.why}`);
    process.exitCode = 1;
  }
} finally {
  await browser.close();
}
