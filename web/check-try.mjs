// The check of the built site's "gala in your browser" page, as GitHub
// Pages will serve it: `dist/` from a plain static server that sends no
// COOP/COEP headers (Pages cannot), loaded in Playwright's Chromium.
// It proves what only the published page has to do itself:
//
// - the page is not cross-origin isolated before Start, and pressing
//   Start installs its service worker, reloads once and comes back
//   isolated, then starts on its own;
// - the desktop goes live and File Explorer starts from its tile (the
//   checks of wasm-serve --check: wasm/js/desktop-check.mjs);
// - the analytics tag still loads on the isolated page (its CORS load;
//   the analytics host is stood in for by a script that answers as the
//   real one does, with Access-Control-Allow-Origin: *), and the home
//   page is never under the service worker;
// - the Arabic page (/ar/try/) is isolated by its own copy and goes live;
// - where the page bundle offers the Nginx package (its manifest's
//   `packages`), the start menu's "Web server (Nginx)" tile fetches it,
//   installs it and starts Nginx, and "Open gala's web server" then opens
//   Nginx's page in a second tab through the page's service worker (a
//   bundle older than packages offers none, and the check says it
//   skipped this).
//
// Usage (after `npm run build`): npm run check-try [-- <screenshot.png>]
// Playwright is not a dependency of the site: it is taken from wherever
// Node finds it (NODE_PATH, a global install), as browser-check.mjs does.
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { createRequire } from "node:module";
import { readFile, stat } from "node:fs/promises";
import { dirname, extname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { checkDesktop, chooseWebServerTile, measured } from "../wasm/js/desktop-check.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const dist = resolve(here, "dist");
const shot = process.argv[2] ?? join(tmpdir(), "check-try.png");
const require = createRequire(import.meta.url);
let chromium;
try {
  ({ chromium } = require("playwright"));
} catch (e) {
  console.error(`check-try: no Playwright (${e.message}); install it (npm i -g playwright) or set NODE_PATH`);
  process.exit(3);
}

const fail = (why) => {
  console.error(`check-try: FAILED: ${why}`);
  process.exitCode = 1;
};

// GitHub Pages' types for what the site publishes; no other headers.
const TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".wasm": "application/wasm",
  ".bin": "application/octet-stream",
  ".svg": "image/svg+xml",
  ".txt": "text/plain; charset=utf-8",
  ".xml": "application/xml",
  ".webp": "image/webp",
  ".jpg": "image/jpeg",
};
const server = createServer(async (req, res) => {
  const path = decodeURIComponent(new URL(req.url, "http://x").pathname);
  let file = join(dist, path);
  if (!file.startsWith(dist)) return res.writeHead(403).end();
  try {
    if ((await stat(file)).isDirectory()) file = join(file, "index.html");
    const body = await readFile(file);
    res.writeHead(200, { "Content-Type": TYPES[extname(file)] ?? "application/octet-stream", "Cache-Control": "max-age=600" });
    res.end(body);
  } catch {
    res.writeHead(404, { "Content-Type": "text/plain" }).end("not found\n");
  }
});
await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
const base = `http://127.0.0.1:${server.address().port}`;

const browser = await chromium.launch();
// A window of the desktop's default size: the page makes gala's desktop
// the window's size, and desktop-check.mjs's places (the taskbar, the
// start menu's tiles) are those of a 1280x800 desktop.
const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
// The analytics host, answered as it answers (CORS for any origin).
await context.route("https://analytics.ali-web-services.com/**", (route) =>
  route.fulfill({
    status: 200,
    contentType: "application/javascript; charset=utf-8",
    headers: { "Access-Control-Allow-Origin": "*" },
    body: "window.aliweb = function () {};",
  }),
);
const errors = [];
const watch = (page, name) => {
  page.on("pageerror", (e) => errors.push(`${name}: ${e.message}`));
  page.on("console", (m) => {
    if (m.text().includes("trapped:") || (m.type() === "error" && !m.text().includes("favicon"))) errors.push(`${name}: ${m.text()}`);
  });
};

const page = await context.newPage();
watch(page, "/try/");
try {
  await page.goto(`${base}/try/`);
  if (await page.evaluate(() => crossOriginIsolated)) fail("/try/ is isolated before Start: the server is not Pages-like");
  if (await page.evaluate(() => typeof window.gala !== "undefined")) fail("/try/ started gala before Start was pressed");
  // Start: the service worker, one reload, then the page starts itself.
  await Promise.all([page.waitForEvent("load", { timeout: 30000 }), page.click("#start")]);
  await page.waitForFunction(() => crossOriginIsolated, null, { timeout: 30000 });
  const controlled = await page.evaluate(() => navigator.serviceWorker.controller?.scriptURL ?? null);
  if (!controlled?.endsWith("/try/coi-sw.js")) fail(`/try/ is not controlled by its service worker (${controlled})`);
  console.error(`check-try: /try/ is cross-origin isolated by ${controlled}`);
  await page.waitForFunction(() => typeof window.aliweb === "function", null, { timeout: 10000 }).catch(() =>
    fail("the analytics tag did not load on the isolated /try/"),
  );
  const { windowMs } = await checkDesktop(page, fail);
  console.error(`check-try: /try/: ${await measured(page, windowMs)}`);
  // Live, the page says nothing over the desktop.
  const status = await page.textContent("#status");
  if (status) fail(`/try/'s status line still says ${JSON.stringify(status)} over the live desktop`);
  await checkWebServer(page);
} catch (e) {
  fail(`/try/: ${e.message}`);
}
await page.screenshot({ path: shot, fullPage: true });
if (process.exitCode) {
  const log = await page.evaluate(() => document.getElementById("log").textContent).catch(() => "");
  console.error(`check-try: the kernel's log:\n${log}`);
}
await page.close();

// The Nginx package, asked for from its start menu tile: its page in a tab.
async function checkWebServer(page) {
  const offered = await page.evaluate(async () => {
    const manifest = await (await fetch("./manifest.json")).json();
    return (manifest.packages ?? []).some((p) => p.name === "nginx");
  });
  if (!offered) {
    console.error("check-try: /try/: the page bundle offers no Nginx package: its check skipped");
    return;
  }
  const asked = performance.now();
  if (!(await chooseWebServerTile(page, fail))) return;
  const link = page.locator("#serving");
  await link.waitFor({ state: "attached", timeout: 120000 });
  await page.waitForFunction(() => !document.getElementById("serving").hidden, null, { timeout: 120000 });
  const href = await link.getAttribute("href");
  const tab = await page.context().newPage();
  const response = await tab.goto(href);
  const title = await tab.title();
  await tab.close();
  if (response?.status() !== 200 || title !== "Welcome to nginx!") {
    fail(`${href}: status ${response?.status()}, title ${JSON.stringify(title)}, not Nginx's page`);
  }
  console.error(`check-try: /try/: Nginx asked for from its tile and its page open in a tab ${(performance.now() - asked).toFixed(0)} ms after the click`);
}

// The home page: never under the service worker, its tag loaded.
const home = await context.newPage();
watch(home, "/");
try {
  await home.goto(`${base}/`);
  const state = await home.evaluate(async () => ({
    controller: navigator.serviceWorker.controller?.scriptURL ?? null,
    registration: (await navigator.serviceWorker.getRegistration("/"))?.scope ?? null,
    isolated: crossOriginIsolated,
  }));
  if (state.controller || state.registration || state.isolated) {
    fail(`the home page is under the service worker: ${JSON.stringify(state)}`);
  }
  await home.waitForFunction(() => typeof window.aliweb === "function", null, { timeout: 10000 }).catch(() =>
    fail("the analytics tag did not load on the home page"),
  );
  if (!(await home.locator('a[href="/try/"]').count())) fail("the home page has no link to /try/");
  console.error("check-try: / is not under the service worker and links /try/");
} catch (e) {
  fail(`/: ${e.message}`);
}
await home.close();

// The Arabic page: its own service worker (its own scope), then live.
const ar = await context.newPage();
watch(ar, "/ar/try/");
try {
  await ar.goto(`${base}/ar/try/`);
  await Promise.all([ar.waitForEvent("load", { timeout: 30000 }), ar.click("#start")]);
  await ar.waitForFunction(() => crossOriginIsolated, null, { timeout: 30000 });
  await ar.waitForFunction(() => window.gala?.stats.liveMs > 0, null, { timeout: 60000 });
  const controlled = await ar.evaluate(() => navigator.serviceWorker.controller?.scriptURL ?? null);
  if (!controlled?.endsWith("/ar/try/coi-sw.js")) fail(`/ar/try/ is not controlled by its own service worker (${controlled})`);
  console.error(`check-try: /ar/try/ is isolated by ${controlled} and live`);
} catch (e) {
  fail(`/ar/try/: ${e.message}`);
}
await ar.close();

if (errors.length) fail(`the pages reported: ${errors.join(" | ")}`);
await browser.close();
server.close();
if (!process.exitCode) console.error(`check-try: passed (the page: ${shot})`);
