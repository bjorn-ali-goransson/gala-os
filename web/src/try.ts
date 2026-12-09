// The "gala in your browser" page's script (/try/, /ar/try/; Try.tsx is
// its markup). It downloads nothing large until the visitor presses
// Start; then it makes the page cross-origin isolated (the service worker
// coi-sw.js, which adds the COOP/COEP headers GitHub Pages cannot send,
// then one reload), downloads the module and the programs with progress,
// and starts gala through the published page bundle's loader (page.mjs,
// wasm/js/page.mjs in the repository). Where the browser cannot run it,
// the page says which piece is missing instead of failing silently.
import "./styles.css";
import type { TryTexts } from "./Try";

// Where the published page bundle is (web/fetch-page.mjs puts it there),
// the same for both languages' pages.
const BUNDLE = "/try/";

// sessionStorage keys: Start was pressed and the page reloaded to become
// isolated (so it starts again on its own, once), and that reload
// happened (so a page still not isolated after it explains why instead
// of reloading again).
const START_AFTER_RELOAD = "gala-try-start";
const RELOADED = "gala-try-reloaded";

type Loader = {
  missingFeatures(): string[];
  fetchBytes(url: string, onProgress?: (got: number, total: number) => void, expected?: number): Promise<Uint8Array>;
  mount(o: {
    canvas: HTMLCanvasElement;
    bytes: Uint8Array;
    bundle: Uint8Array | null;
    cmdline?: string;
    log: (text: string) => void;
    onLive?: (ms: number) => void;
    onTrap?: (why: string) => void;
  }): { gala: { whenBlock(): Promise<void> }; press(code: string): Promise<void>; dump(): Promise<boolean> };
};

type Manifest = {
  format: number;
  commit: string;
  bytes: number;
  files: { name: string; bytes: number; sha256: string }[];
};

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const texts = JSON.parse($("try-text").textContent ?? "{}") as TryTexts;
const m = texts.messages;
const fill = (s: string, values: Record<string, string>) =>
  s.replace(/\{(\w+)\}/g, (all, k: string) => values[k] ?? all);

const startButton = $<HTMLButtonElement>("start");
const startPanel = $("start-panel");
const blocked = $("blocked");
const blockedText = $("blocked-text");
const progress = $<HTMLProgressElement>("progress");
const status = $("status");
const screenWrap = $("screen-wrap");
const canvas = $<HTMLCanvasElement>("screen");
const bar = $("bar");
const keyHint = $("keyhint");
const logToggle = $<HTMLButtonElement>("logtoggle");
const logPane = $("log");
const dumpButton = $<HTMLButtonElement>("dump");

function session(key: string, value?: string | null): string | null {
  // Storage can be refused (a browser's privacy settings): then the page
  // still works, it only forgets across its one reload.
  try {
    if (value === undefined) return sessionStorage.getItem(key);
    if (value === null) sessionStorage.removeItem(key);
    else sessionStorage.setItem(key, value);
  } catch {
    /* no storage */
  }
  return null;
}

// The kernel's log, kept whether or not the pane shows it (the checks
// read the pane's text).
const lines: string[] = [];
let unshown = false;
function log(text: string) {
  lines.push(text);
  if (lines.length > 4000) lines.splice(0, lines.length - 4000);
  if (logPane.hidden) {
    unshown = true;
    return;
  }
  const atEnd = logPane.scrollTop + logPane.clientHeight >= logPane.scrollHeight - 4;
  logPane.textContent = lines.join("");
  if (atEnd) logPane.scrollTop = logPane.scrollHeight;
}
// Hidden, the pane is still filled, less often: the checks wait on its
// text, and a visitor who opens it sees everything so far.
setInterval(() => {
  if (!unshown) return;
  unshown = false;
  logPane.textContent = lines.join("");
}, 500);

function cannot(why: string) {
  startPanel.hidden = true;
  progress.hidden = true;
  blocked.hidden = false;
  blockedText.textContent = `${m.cannot} ${why}`;
  status.textContent = "";
  log(`web: page: cannot run: ${why}\n`);
}

// Makes the page cross-origin isolated: true when it is; false when it is
// reloading to become so; a reason when it cannot.
async function isolate(): Promise<true | false | string> {
  if (globalThis.crossOriginIsolated) return true;
  if (session(RELOADED)) {
    session(RELOADED, null);
    return m.notIsolated;
  }
  if (!("serviceWorker" in navigator) || !window.isSecureContext) return m.noWorker;
  status.textContent = m.isolating;
  try {
    // Its scope is this page's directory (/try/ or /ar/try/): no other
    // page of the site is ever under it.
    await navigator.serviceWorker.register("coi-sw.js", { scope: "./" });
    // A browser that blocks service workers can take the registration
    // and never activate it: waiting for ever would look like a page
    // that hangs.
    const ready = await Promise.race([
      navigator.serviceWorker.ready.then(() => true),
      new Promise<false>((done) => setTimeout(() => done(false), 15000)),
    ]);
    if (!ready) return `${m.noWorker} (service worker not active after 15 s)`;
  } catch (e) {
    return `${m.noWorker} (${(e as Error).message})`;
  }
  session(START_AFTER_RELOAD, "1");
  session(RELOADED, "1");
  location.reload();
  return false;
}

function megabytes(bytes: number) {
  return `${(bytes / 1e6).toFixed(1)} MB`;
}

async function start() {
  startButton.disabled = true;
  const isolated = await isolate();
  if (isolated === false) return;
  if (isolated !== true) return cannot(isolated);
  session(RELOADED, null);

  let loader: Loader;
  try {
    loader = (await import(/* @vite-ignore */ `${BUNDLE}page.mjs`)) as Loader;
  } catch (e) {
    return cannot((e as Error).message);
  }
  const missing = loader.missingFeatures();
  if (missing.length) return cannot(fill(m.missing, { what: missing.join(", ") }));

  startPanel.hidden = true;
  progress.hidden = false;
  try {
    const manifest = (await (await fetch(`${BUNDLE}manifest.json`, { cache: "no-cache" })).json()) as Manifest;
    const size = (name: string) => manifest.files.find((f) => f.name === name)?.bytes ?? 0;
    const total = size("gala_wasm.wasm") + size("bundle.bin");
    const got: Record<string, number> = {};
    const show = () => {
      const sum = Object.values(got).reduce((a, b) => a + b, 0);
      progress.max = total;
      progress.value = Math.min(sum, total);
      status.textContent = fill(m.downloading, { got: megabytes(sum), total: megabytes(total) });
    };
    show();
    log(`web: page: the page bundle of commit ${manifest.commit}, ${total} bytes to download\n`);
    const [bytes, bundle] = await Promise.all(
      ["gala_wasm.wasm", "bundle.bin"].map((name) =>
        loader.fetchBytes(`${BUNDLE}${name}`, (n) => {
          got[name] = n;
          show();
        }, size(name)),
      ),
    );
    progress.hidden = true;
    status.textContent = m.booting;
    screenWrap.hidden = false;
    bar.hidden = false;
    const downloaded = performance.now();
    const page = loader.mount({
      canvas,
      bytes,
      bundle,
      log,
      onLive: () => {
        status.textContent = fill(m.live, { ms: `${((performance.now() - downloaded) / 1000).toFixed(1)} s` });
      },
      onTrap: (why) => {
        status.textContent = fill(m.failed, { why });
      },
    });
    canvas.focus();
    $<HTMLButtonElement>("winkey").onclick = () => {
      void page.press("MetaLeft");
      canvas.focus();
    };
    await page.gala.whenBlock();
    dumpButton.hidden = false;
    dumpButton.disabled = false;
    dumpButton.onclick = () => {
      void page.dump();
      if (logPane.hidden) logToggle.click();
    };
  } catch (e) {
    progress.hidden = true;
    status.textContent = fill(m.failed, { why: (e as Error).message });
    log(`web: page: ${(e as Error).stack ?? e}\n`);
  }
}

// The keyboard goes to gala only while the canvas has the focus; the
// hint says which, so a visitor is never left wondering where keys go.
canvas.addEventListener("focus", () => {
  keyHint.textContent = texts.keyboard.focused;
  screenWrap.classList.add("has-keys");
});
canvas.addEventListener("blur", () => {
  keyHint.textContent = texts.keyboard.blurred;
  screenWrap.classList.remove("has-keys");
});

logToggle.addEventListener("click", () => {
  const open = logPane.hidden;
  logPane.hidden = !open;
  logToggle.setAttribute("aria-expanded", String(open));
  logToggle.textContent = open ? texts.hideLog : texts.showLog;
  if (open) {
    logPane.textContent = lines.join("");
    logPane.scrollTop = logPane.scrollHeight;
  }
});

startButton.addEventListener("click", () => void start());

// Back from the reload that made the page isolated: carry on as if
// Start had been pressed again. Without that reload behind it, a page
// is never started on its own.
if (session(START_AFTER_RELOAD)) {
  session(START_AFTER_RELOAD, null);
  void start();
} else if (!("serviceWorker" in navigator) && !globalThis.crossOriginIsolated) {
  // Known before Start is pressed: say so now.
  cannot(m.noWorker);
}
