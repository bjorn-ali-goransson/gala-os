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
// The CORS proxy the visitor chose, kept for the tab's session (not in
// the URL: a link someone shares does not route their requests through
// a stranger's proxy).
const HTTP_PROXY = "gala-try-proxy";
// http.mjs's failure for plain http from a secure page (the other,
// REFUSED, is CORS or no answer: the browser does not tell them apart).
const INSECURE = -3;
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
    onFrame?: () => void;
    onHttpFailure?: (f: { method: string; url: string; failure: number }) => void;
    httpProxy?: string;
    // A server inside gala serves port 80 (the bridge): the URL that
    // opens it in a tab, or null (a page bundle older than the bridge
    // never calls it).
    onServing?: (url: string | null) => void;
    // The manifest, whose packages the page may ask for.
    manifest?: Manifest;
  }): {
    gala: { whenBlock(): Promise<void> };
    press(code: string): Promise<void>;
    dump(): Promise<boolean>;
    // Absent from a page bundle older than HTTP carried by the host
    // (the site can publish before the nightly bundle does).
    setHttpProxy?(prefix: string): void;
    // Absent from a page bundle older than packages: a package fetched
    // from beside the loader, checked against the manifest's SHA-256,
    // installed and its program started (once a visit; rejects saying
    // why not).
    requestPackage?(name: string, onProgress?: (got: number, total: number) => void): Promise<unknown>;
  };
};

type Manifest = {
  format: number;
  commit: string;
  bytes: number;
  files: { name: string; bytes: number; sha256: string }[];
  // The extra packages (absent from a bundle older than them).
  packages?: { name: string; title: string; file: string; bytes: number; sha256: string }[];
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
const center = $("center");
const logToggle = $<HTMLButtonElement>("logtoggle");
const logPane = $("log");
const dumpButton = $<HTMLButtonElement>("dump");
const net = $("net");
const netText = $("net-text");
const netForm = $<HTMLFormElement>("net-form");
const netProxy = $<HTMLInputElement>("net-proxy");
const webServer = $<HTMLButtonElement>("package-nginx");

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

// The desktop's size: the window's, as a monitor of that size would make
// it (the kernel's `presenter_size=`), never under 1024x640 (a small
// window gets the same shape, larger, scaled down to fit) nor over the
// kernel's largest frame side. The canvas keeps that shape when the
// window changes later (styles.css's --shape): gala's desktop is not
// resized while it runs.
const MIN_W = 1024;
const MIN_H = 640;
const MAX_SIDE = 4096;
function desktopSize(): [number, number] {
  const w = Math.max(1, Math.round(innerWidth));
  const h = Math.max(1, Math.round(innerHeight));
  const scale = Math.min(Math.max(1, MIN_W / w, MIN_H / h), MAX_SIDE / Math.max(w, h));
  return [Math.min(MAX_SIDE, Math.round(w * scale)), Math.min(MAX_SIDE, Math.round(h * scale))];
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
    const [w, h] = desktopSize();
    canvas.width = w;
    canvas.height = h;
    // The shape is the frame's (page.mjs sizes the canvas to it): a
    // kernel that does not take presenter_size= draws its own size.
    const shape = () => canvas.style.setProperty("--shape", String(canvas.width / canvas.height));
    shape();
    screenWrap.hidden = false;
    bar.hidden = false;
    const downloaded = performance.now();
    log(`web: page: the desktop is ${w}x${h} (a window of ${innerWidth}x${innerHeight})\n`);
    const page = loader.mount({
      canvas,
      bytes,
      bundle,
      cmdline: `presenter=test presenter_size=${w}x${h}`,
      log,
      onFrame: shape,
      onLive: () => {
        // The desktop is up and says so itself: nothing over it.
        status.textContent = "";
        center.classList.add("done");
        log(`web: page: the desktop is up ${(performance.now() - downloaded).toFixed(0)} ms after the download\n`);
      },
      onTrap: (why) => {
        status.textContent = fill(m.failed, { why });
        center.classList.remove("done");
      },
      onHttpFailure: ({ url, failure }) => {
        // Said to the person, who can act on it: the server's CORS is
        // theirs to change or route around, the page's is not.
        netText.textContent = fill(failure === INSECURE ? texts.net.insecure : texts.net.refused, { url });
        netForm.hidden = failure === INSECURE;
        net.hidden = false;
      },
      httpProxy: session(HTTP_PROXY) ?? "",
      onServing: (url) => {
        const link = $<HTMLAnchorElement>("serving");
        link.hidden = !url;
        if (url) link.href = url;
        // The server is up: its link takes the button's place.
        if (url) webServer.hidden = true;
      },
      manifest,
    });
    // Nginx, a package the page fetches only when asked for (GALA_WEB
    // "Packages"); a page bundle that does not offer it shows no button.
    const nginx = manifest.packages?.find((p) => p.name === "nginx");
    const request = page.requestPackage;
    if (nginx && request) {
      webServer.hidden = false;
      webServer.onclick = () => {
        webServer.disabled = true;
        webServer.textContent = fill(m.packageFetching, { got: megabytes(0), total: megabytes(nginx.bytes) });
        request("nginx", (got) => {
          webServer.textContent =
            got < nginx.bytes
              ? fill(m.packageFetching, { got: megabytes(got), total: megabytes(nginx.bytes) })
              : m.packageStarting;
        }).then(
          () => {
            webServer.textContent = m.packageStarting;
          },
          (e: Error) => {
            webServer.textContent = fill(m.packageFailed, { why: e.message });
            webServer.disabled = false;
          },
        );
        canvas.focus();
      };
    }
    netProxy.value = session(HTTP_PROXY) ?? "";
    netForm.onsubmit = (e) => {
      e.preventDefault();
      const proxy = netProxy.value.trim();
      session(HTTP_PROXY, proxy || null);
      page.setHttpProxy?.(proxy);
      netText.textContent = proxy ? fill(texts.net.using, { proxy }) : "";
      if (!proxy) net.hidden = true;
      canvas.focus();
    };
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

$("net-close").addEventListener("click", () => {
  net.hidden = true;
  canvas.focus();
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
