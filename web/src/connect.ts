// The remote session page's script (/connect/, /ar/connect/; Connect.tsx
// is its markup; ARCHITECTURE "Remote sessions from a browser"):
//
// 1. The link is the fragment (location.hash), which no request carries:
//    gala's address and port, its certificate's fingerprint, the offer's
//    secret. gala_connect (web/connect-wasm, Rust compiled to
//    WebAssembly) reads it.
// 2. WebRTC with no signalling server: this page's offer stays local,
//    gala's answer is made from the link (an ICE-lite DTLS server at its
//    address, the link's certificate), and the browser reaches gala
//    directly. A certificate other than the link's fails the DTLS
//    handshake, which the page reports as the wrong computer.
// 3. On the data channel: gala's HELLO, then the code the remote user
//    types, through SPAKE2 bound to both certificates; then the owner's
//    answer on gala's screen.
// 4. Allowed: an RDP client (IronRDP's, in the WebAssembly) logs on with
//    the user's account, its bytes on the same channel to gala's RDP
//    server, its desktop drawn on the canvas, mouse and keys sent back.
//
// `data-state` on <main> says where it is, for people (the styles) and
// for the remote_session scenarios' browser: start, nolink, badlink,
// connecting, code, checking, wrong, paired, logon, rdp, desktop, ended,
// failed.
import "./styles.css";
import type { ConnectTexts } from "./Connect";

// gala_connect's module (build-connect.mjs puts it there), the same for
// both languages' pages.
const MODULE = "/connect/pkg/gala_connect.js";
// Until the channel opens: ICE's checks give up after about 30 s, but a
// gala that answers at all answers within a second.
const OPEN_LIMIT_MS = 20_000;

type Step = { kind: string; data: Uint8Array; left: number; text: string };
type Session = {
  address(): string;
  answer(mid: string): string;
  pair_start(fingerprint: string, code: string): Uint8Array;
  pair_message(msg: Uint8Array): Step;
  rdp_start(user: string, password: string, domain: string, width: number, height: number, now: number): Uint8Array;
  rdp_receive(data: Uint8Array, now: number): Uint8Array;
  rdp_stage(): string;
  rdp_ended(): string | undefined;
  width(): number;
  height(): number;
  updates(): number;
  take_dirty(): boolean;
  frame_ptr(): number;
  frame_len(): number;
  mouse(x: number, y: number, button: number, down: boolean, wheel: number): Uint8Array;
  key(scan: number, extended: boolean, released: boolean): Uint8Array;
  disconnect(): Uint8Array;
};
type Module = {
  default: (o?: { module_or_path?: string }) => Promise<{ memory: WebAssembly.Memory }>;
  Session: new (fragment: string) => Session;
};

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const texts = JSON.parse($("connect-text").textContent ?? "{}") as ConnectTexts;
const m = texts.messages;
const fill = (s: string, values: Record<string, string | number>) =>
  s.replace(/\{(\w+)\}/g, (all, k: string) => String(values[k] ?? all));

const main = $("main");
const status = $("status");
const codeForm = $<HTMLFormElement>("code-form");
const codeInput = $<HTMLInputElement>("code");
const logonForm = $<HTMLFormElement>("logon-form");
const userInput = $<HTMLInputElement>("user");
const passwordInput = $<HTMLInputElement>("password");
const screenWrap = $("screen-wrap");
const canvas = $<HTMLCanvasElement>("screen");
const disconnectButton = $<HTMLButtonElement>("disconnect");

function state(s: string, text?: string) {
  main.dataset.state = s;
  if (text !== undefined) status.textContent = text;
  console.log(`connect: ${s}${text ? `: ${text}` : ""}`);
}

const fragment = location.hash.replace(/^#/, "");
// The other language's page keeps the link.
const otherLang = document.getElementById("other-lang") as HTMLAnchorElement | null;
if (otherLang && fragment) otherLang.href = otherLang.getAttribute("href") + location.hash;

if (!fragment) {
  state("nolink");
} else {
  run().catch((e) => state("failed", fill(m.failed, { why: String(e?.message ?? e) })));
}

async function run() {
  state("loading", m.loading);
  const mod = (await import(/* @vite-ignore */ MODULE)) as Module;
  const wasm = await mod.default();
  let session: Session;
  try {
    session = new mod.Session(fragment);
  } catch (e) {
    state("badlink", fill(m.badLink, { why: String((e as Error)?.message ?? e) }));
    return;
  }
  const address = session.address();
  state("connecting", fill(m.connecting, { address }));

  // No STUN or TURN servers: gala is reached at the link's address, and
  // this browser's own candidates (host and, where the network gives
  // one, its public address as gala sees it) are all ICE needs.
  const pc = new RTCPeerConnection({ iceServers: [] });
  const dc = pc.createDataChannel("gala", { ordered: true });
  dc.binaryType = "arraybuffer";
  let iceConnected = false;
  let opened = false;
  let over = false;
  pc.oniceconnectionstatechange = () => {
    console.log(`connect: ice ${pc.iceConnectionState}`);
    if (pc.iceConnectionState === "connected" || pc.iceConnectionState === "completed") iceConnected = true;
  };
  pc.onconnectionstatechange = () => {
    console.log(`connect: connection ${pc.connectionState}`);
    if (pc.connectionState === "failed" && !opened && !over) {
      over = true;
      // ICE reached gala but DTLS failed: its certificate is not the
      // link's (the browser checks the fingerprint).
      state("failed", fill(iceConnected ? m.wrongComputer : m.noAnswer, { address }));
    }
  };
  const offer = await pc.createOffer();
  await pc.setLocalDescription(offer);
  const local = pc.localDescription?.sdp ?? "";
  const mid = /^a=mid:(\S+)/m.exec(local)?.[1] ?? "0";
  const fingerprint = /^a=fingerprint:sha-256 (\S+)/im.exec(local)?.[1] ?? "";
  await pc.setRemoteDescription({ type: "answer", sdp: session.answer(mid) });

  setTimeout(() => {
    if (!opened && !over) {
      over = true;
      state("failed", fill(iceConnected ? m.wrongComputer : m.noAnswer, { address }));
      pc.close();
    }
  }, OPEN_LIMIT_MS);

  let name = "gala";
  let rdp = false;
  const send = (b: Uint8Array) => {
    if (b.length > 0 && dc.readyState === "open") dc.send(b as Uint8Array<ArrayBuffer>);
  };

  dc.onopen = () => {
    opened = true;
    console.log("connect: channel open");
  };
  dc.onclose = () => {
    if (over) return;
    over = true;
    const why = session.rdp_ended();
    state("ended", why ? fill(m.ended, { why }) : m.closed);
    screenWrap.hidden = rdp ? screenWrap.hidden : true;
    pc.close();
  };
  dc.onmessage = (e) => {
    const data = new Uint8Array(e.data as ArrayBuffer);
    if (rdp) {
      try {
        send(session.rdp_receive(data, Date.now()));
      } catch (err) {
        over = true;
        state("ended", fill(m.ended, { why: String((err as Error)?.message ?? err) }));
        dc.close();
        return;
      }
      frame();
      return;
    }
    const s = session.pair_message(data);
    switch (s.kind) {
      case "hello":
        name = s.text || name;
        state("code", fill(m.hello, { name }) + " " + fill(m.left, { left: s.left }));
        codeForm.hidden = false;
        codeInput.focus();
        break;
      case "send":
        send(s.data);
        break;
      case "wrong":
        state("wrong", fill(m.wrong, { left: s.left }));
        codeInput.value = "";
        codeInput.focus();
        break;
      case "paired":
        codeForm.hidden = true;
        state("paired", m.paired);
        break;
      case "approved":
        state("logon", fill(m.approved, { name }));
        logonForm.hidden = false;
        userInput.focus();
        break;
      case "denied":
        over = true;
        codeForm.hidden = true;
        state("ended", fill(m.denied, { why: deniedText(s.text) }));
        break;
      default:
        console.log(`connect: gala's message refused: ${s.text}`);
    }
  };

  codeForm.onsubmit = (e) => {
    e.preventDefault();
    try {
      send(session.pair_start(fingerprint, codeInput.value));
      state("checking", m.checking);
    } catch (err) {
      state("wrong", String((err as Error)?.message ?? err));
    }
  };

  logonForm.onsubmit = (e) => {
    e.preventDefault();
    logonForm.hidden = true;
    state("rdp", m.loggingOn);
    // The desktop's size: what fits this window, even (as RDP servers
    // want), 640x480 at least and 1920x1200 at most.
    const w = Math.max(640, Math.min(1920, Math.floor((window.innerWidth - 16) / 4) * 4));
    const h = Math.max(480, Math.min(1200, Math.floor((window.innerHeight - 64) / 4) * 4));
    rdp = true;
    try {
      send(session.rdp_start(userInput.value, passwordInput.value, "", w, h, Date.now()));
    } catch (err) {
      state("failed", fill(m.failed, { why: String((err as Error)?.message ?? err) }));
    }
    passwordInput.value = "";
  };

  disconnectButton.onclick = () => {
    send(session.disconnect());
    setTimeout(() => dc.close(), 500);
  };

  const ctx = canvas.getContext("2d", { alpha: false });
  let shown = false;
  function frame() {
    if (!session.take_dirty() || !ctx) return;
    const width = session.width();
    const height = session.height();
    if (width === 0) return;
    if (!shown) {
      shown = true;
      canvas.width = width;
      canvas.height = height;
      screenWrap.hidden = false;
      state("desktop");
      canvas.focus();
    }
    const pixels = new Uint8ClampedArray(wasm.memory.buffer, session.frame_ptr(), session.frame_len()).slice();
    // Opaque: the decoder keeps the bitmaps' alpha, which a canvas
    // would draw as transparent.
    for (let i = 3; i < pixels.length; i += 4) pixels[i] = 255;
    ctx.putImageData(new ImageData(pixels, width, height), 0, 0);
    main.dataset.updates = String(session.updates());
  }

  // Input: the pointer in the desktop's pixels, keys as set-1 scan codes.
  const at = (e: MouseEvent) => {
    const r = canvas.getBoundingClientRect();
    const x = Math.round(((e.clientX - r.left) * canvas.width) / r.width);
    const y = Math.round(((e.clientY - r.top) * canvas.height) / r.height);
    return [Math.max(0, Math.min(canvas.width - 1, x)), Math.max(0, Math.min(canvas.height - 1, y))];
  };
  canvas.addEventListener("mousemove", (e) => {
    const [x, y] = at(e);
    send(session.mouse(x, y, -1, false, 0));
  });
  canvas.addEventListener("mousedown", (e) => {
    canvas.focus();
    const [x, y] = at(e);
    send(session.mouse(x, y, e.button, true, 0));
    e.preventDefault();
  });
  canvas.addEventListener("mouseup", (e) => {
    const [x, y] = at(e);
    send(session.mouse(x, y, e.button, false, 0));
    e.preventDefault();
  });
  canvas.addEventListener("contextmenu", (e) => e.preventDefault());
  canvas.addEventListener(
    "wheel",
    (e) => {
      const [x, y] = at(e);
      send(session.mouse(x, y, -1, false, e.deltaY < 0 ? 1 : -1));
      e.preventDefault();
    },
    { passive: false },
  );
  const key = (e: KeyboardEvent, released: boolean) => {
    const k = SCAN[e.code];
    if (k === undefined) return;
    send(session.key(k & 0xff, k > 0xff, released));
    e.preventDefault();
  };
  canvas.addEventListener("keydown", (e) => key(e, false));
  canvas.addEventListener("keyup", (e) => key(e, true));
}

function deniedText(text: string): string {
  const d = texts.denied;
  switch (text) {
    case "the owner did not allow the session":
      return d.owner;
    case "too many wrong codes":
      return d.attempts;
    case "nobody answered in time":
      return d.timedOut;
    case "the owner withdrew the offer":
      return d.withdrawn;
    default:
      return text;
  }
}

// KeyboardEvent.code to the PC keyboard's set-1 scan code (0x100: the
// E0-prefixed, extended keys).
const SCAN: Record<string, number> = {
  Escape: 0x01, Digit1: 0x02, Digit2: 0x03, Digit3: 0x04, Digit4: 0x05, Digit5: 0x06, Digit6: 0x07,
  Digit7: 0x08, Digit8: 0x09, Digit9: 0x0a, Digit0: 0x0b, Minus: 0x0c, Equal: 0x0d, Backspace: 0x0e,
  Tab: 0x0f, KeyQ: 0x10, KeyW: 0x11, KeyE: 0x12, KeyR: 0x13, KeyT: 0x14, KeyY: 0x15, KeyU: 0x16,
  KeyI: 0x17, KeyO: 0x18, KeyP: 0x19, BracketLeft: 0x1a, BracketRight: 0x1b, Enter: 0x1c,
  ControlLeft: 0x1d, KeyA: 0x1e, KeyS: 0x1f, KeyD: 0x20, KeyF: 0x21, KeyG: 0x22, KeyH: 0x23,
  KeyJ: 0x24, KeyK: 0x25, KeyL: 0x26, Semicolon: 0x27, Quote: 0x28, Backquote: 0x29, ShiftLeft: 0x2a,
  Backslash: 0x2b, KeyZ: 0x2c, KeyX: 0x2d, KeyC: 0x2e, KeyV: 0x2f, KeyB: 0x30, KeyN: 0x31, KeyM: 0x32,
  Comma: 0x33, Period: 0x34, Slash: 0x35, ShiftRight: 0x36, NumpadMultiply: 0x37, AltLeft: 0x38,
  Space: 0x39, CapsLock: 0x3a, F1: 0x3b, F2: 0x3c, F3: 0x3d, F4: 0x3e, F5: 0x3f, F6: 0x40, F7: 0x41,
  F8: 0x42, F9: 0x43, F10: 0x44, NumLock: 0x45, ScrollLock: 0x46, Numpad7: 0x47, Numpad8: 0x48,
  Numpad9: 0x49, NumpadSubtract: 0x4a, Numpad4: 0x4b, Numpad5: 0x4c, Numpad6: 0x4d, NumpadAdd: 0x4e,
  Numpad1: 0x4f, Numpad2: 0x50, Numpad3: 0x51, Numpad0: 0x52, NumpadDecimal: 0x53, IntlBackslash: 0x56,
  F11: 0x57, F12: 0x58, NumpadEnter: 0x11c, ControlRight: 0x11d, NumpadDivide: 0x135, AltRight: 0x138,
  Home: 0x147, ArrowUp: 0x148, PageUp: 0x149, ArrowLeft: 0x14b, ArrowRight: 0x14d, End: 0x14f,
  ArrowDown: 0x150, PageDown: 0x151, Insert: 0x152, Delete: 0x153, MetaLeft: 0x15b, MetaRight: 0x15c,
  ContextMenu: 0x15d,
};
