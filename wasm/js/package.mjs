// The page's extra packages (ROADMAP WA; docs/GALA_WEB.md "Packages"):
// bundles of their own (kernel/src/web/bundle.rs's format) that the page
// fetches only when the visitor asks for one, from beside the page
// bundle's files (`cargo xtask wasm-page`: the manifest's `packages`, each
// with its size and SHA-256). The visitor asks through gala's start menu:
// the page names what its manifest offers on the boot's command line
// (`packagesWord`), the start menu shows a tile for each, and a click on
// one asks the page for it through the web block (`servePackages`,
// Gala's `watchWants`; kernel/src/web/packages.rs). A package is checked
// against the manifest before the kernel sees a byte of it, and refused,
// saying why, when it is not what the manifest says; then it is handed to
// the kernel (Gala's `install`: the web block's package words), which
// adds its files to C:, and the tile starts its program with the tile's
// arguments (Nginx with the page's configuration). Where the page is, the
// tile shows (Gala's `answerWant`), a failure too.
//
// Fetched once a visit: a second request for a package gets the first
// one's answer (a request that failed may be made again). The browser's
// HTTP cache is the only cache; nothing is stored.

import { WANT_STATE } from './gala.mjs';

// Why a package was not installed, as the page tells the kernel (the
// tile shows it: kernel/src/nt/desktop/pkg.rs `page_failure`, PAGE_*).
export const WANT_FAILURE = { notListed: 1, notFetched: 2, refused: 3, notInstalled: 4 };

// `url`'s bytes, reporting each chunk's arrival as onProgress(bytes so
// far, the length the server announced or `expected`).
export async function fetchBytes(url, onProgress, expected) {
  const response = await fetch(url);
  if (!response.ok) throw new Error(`${url}: ${response.status} ${response.statusText}`);
  const announced = Number(response.headers.get('Content-Length')) || expected || 0;
  if (!response.body || !onProgress) return new Uint8Array(await response.arrayBuffer());
  const chunks = [];
  let got = 0;
  const reader = response.body.getReader();
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    got += value.length;
    onProgress(got, announced);
  }
  const out = new Uint8Array(got);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.length;
  }
  return out;
}

// The packages a manifest offers ([] for one older than packages).
export function packagesOf(manifest) {
  return Array.isArray(manifest?.packages) ? manifest.packages : [];
}

// The boot command line's word naming the packages `manifest` offers
// (`packages=nginx`), for the start menu's tiles; '' for none. Only names
// a package may have (as the kernel holds them to).
export function packagesWord(manifest) {
  const names = packagesOf(manifest).map((p) => p.name).filter((n) => /^[\w.-]{1,64}$/.test(n ?? ''));
  return names.length ? `packages=${names.join(',')}` : '';
}

// Serves the kernel's requests for packages (the start menu's tiles:
// Gala's `watchWants`) for as long as the page runs: each is fetched,
// checked and installed as `requestPackage` does, and the kernel hears
// where it is (`answerWant`: the download's percent as it goes, the
// handover, or the failure and its WANT_FAILURE), which the tile shows.
export function servePackages(gala, { manifest, base, log }) {
  gala.watchWants((name, serial) => {
    log(`web: page: package ${name}: asked for by gala (request ${serial})\n`);
    let shown = -1;
    const onProgress = (got, total) => {
      const percent = total > 0 ? Math.min(100, Math.floor((got * 100) / total)) : 0;
      // A step of 5%: enough for the tile's bar, few control requests.
      if (percent - shown < 5 && percent !== 100) return;
      shown = percent;
      gala.answerWant(serial, WANT_STATE.fetching, percent);
    };
    const onChecked = () => gala.answerWant(serial, WANT_STATE.handingOver, 0);
    gala.answerWant(serial, WANT_STATE.fetching, 0);
    requestPackage(gala, { manifest, base, name, log, onProgress, onChecked }).then(
      () => {},
      (e) => gala.answerWant(serial, WANT_STATE.failed, e.failure ?? WANT_FAILURE.notInstalled),
    );
  });
}

// `bytes`' SHA-256 in lower-case hex; null where the page has no
// WebCrypto (not a secure context).
export async function sha256Hex(bytes) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) return null;
  const digest = new Uint8Array(await subtle.digest('SHA-256', bytes));
  return Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join('');
}

// Fetches package `name` of `manifest` from `base` (the directory its
// files are in), checks it and installs it into `gala` (a started Gala),
// once a visit. onProgress(got, total) follows the download; onChecked()
// says it is what the manifest says and goes to the kernel. Resolves to
// { name, bytes, ms } once the kernel installed it; rejects with an Error
// saying why not (also in the log), its `failure` a WANT_FAILURE.
export function requestPackage(gala, { manifest, base, name, log, onProgress, onChecked }) {
  gala.packages ??= new Map();
  const had = gala.packages.get(name);
  if (had) {
    had.then(
      () => log(`web: page: package ${name}: installed already, this visit (not fetched again)\n`),
      () => {},
    );
    return had;
  }
  const request = fetchAndInstall(gala, { manifest, base, name, log, onProgress, onChecked });
  gala.packages.set(name, request);
  // A failed request may be made again.
  request.catch(() => gala.packages.delete(name));
  return request;
}

async function fetchAndInstall(gala, { manifest, base, name, log, onProgress, onChecked }) {
  const asked = performance.now();
  const fail = (how, why, failure) => {
    log(`web: page: package ${name}: ${how}: ${why}\n`);
    return Object.assign(new Error(`${how}: ${why}`), { failure });
  };
  const entry = packagesOf(manifest).find((p) => p.name === name);
  if (!entry) {
    const offered = packagesOf(manifest).map((p) => p.name).join(', ') || 'none';
    throw fail('refused', `the page bundle's manifest lists no such package (it lists ${offered})`, WANT_FAILURE.notListed);
  }
  if (!/^[\w.-]+$/.test(entry.file ?? '') || !Number.isSafeInteger(entry.bytes) || !/^[0-9a-f]{64}$/.test(entry.sha256 ?? '')) {
    throw fail('refused', `its manifest entry is not a file, a size and a SHA-256 (${JSON.stringify(entry)})`, WANT_FAILURE.refused);
  }
  const url = new URL(entry.file, base).href;
  log(`web: page: package ${name}: fetching ${entry.bytes} bytes from ${url}\n`);
  let bytes;
  try {
    bytes = await fetchBytes(url, onProgress, entry.bytes);
  } catch (e) {
    throw fail('failed', `not fetched (${e?.message ?? e})`, WANT_FAILURE.notFetched);
  }
  const fetchedMs = performance.now() - asked;
  if (bytes.length !== entry.bytes) {
    throw fail('refused', `${bytes.length} bytes arrived, the manifest says ${entry.bytes}`, WANT_FAILURE.refused);
  }
  const sha256 = await sha256Hex(bytes);
  if (sha256 === null) throw fail('refused', 'this page has no WebCrypto to check its SHA-256 with (not a secure context)', WANT_FAILURE.refused);
  if (sha256 !== entry.sha256) throw fail('refused', `its SHA-256 is ${sha256}, the manifest says ${entry.sha256}`, WANT_FAILURE.refused);
  log(`web: page: package ${name}: ${bytes.length} bytes in ${fetchedMs.toFixed(0)} ms, SHA-256 ok; handing it to the kernel\n`);
  onChecked?.();
  const r = await gala.install(name, bytes);
  if (!r.ok) throw fail('failed', `the kernel did not install it: ${r.why} (failure ${r.failure}; its log says more)`, WANT_FAILURE.notInstalled);
  const ms = performance.now() - asked;
  log(`web: page: package ${name}: installed ${ms.toFixed(0)} ms after the request\n`);
  return { name, bytes: bytes.length, ms };
}
