// Puts the published page bundle into dist/try/: what the "gala in your
// browser" page runs (the module, the start menu's programs, the loader,
// the packages it fetches when asked, Nginx's, and manifest.json). The bundle is not built here: the system's
// pipeline builds it (`cargo xtask wasm-page`, .github/workflows/
// images.yml) and publishes it beside the downloadable images, and the
// website takes it from there, so a website build never builds the
// kernel (WORKFLOW "The website", "The two pipelines stay apart").
//
// Where from, in this order:
//   GALA_PAGE_DIR  a local directory (`cargo xtask wasm-page <dir>`), or
//                  `none`: no bundle, to work on another page
//   GALA_PAGE_URL  a URL, default https://updates.gala-os.com/web/latest
//
// gala micro's page (/micro/) has a bundle of its own (`cargo xtask
// micro-web`), published under micro/ of the same address: GALA_MICRO_DIR,
// or GALA_PAGE_URL and /micro. While none is published yet, the site is
// built without that page and the links to it, and says so here; the
// website's pipeline refuses to take a page away that is live.
//
// Every file manifest.json lists is checked against its size and SHA-256
// and anything missing or different fails the build, naming it: the site
// never publishes a page whose files do not belong together, and never
// quietly publishes without them.
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const DEFAULT_URL = "https://updates.gala-os.com/web/latest";
const url = (process.env.GALA_PAGE_URL || DEFAULT_URL).replace(/\/$/, "");

function fail(why, command) {
  console.error(`fetch-page: ${why}`);
  console.error(
    "fetch-page: the page bundles are published by the Images workflow (WORKFLOW \"The website\"); " +
      `for a local build, ${command}`,
  );
  process.exit(1);
}

// A bundle, from a directory or an address, into dist/<to>. `needed`: the
// files the page itself needs, whatever else the manifest lists.
// `optional`: false comes back if the address has none.
async function take({ dir, url, to, needed, command, optional = false }) {
  const from = dir ? resolve(dir) : url;
  const out = resolve(here, "dist", to);
  let missing = false;
  const read = async (name) => {
    if (dir) return readFileSync(resolve(dir, name));
    const response = await fetch(`${url}/${name}`, { cache: "no-store" });
    missing = response.status === 404;
    if (!response.ok) throw new Error(`${url}/${name}: ${response.status} ${response.statusText}`);
    return Buffer.from(await response.arrayBuffer());
  };
  let manifestBytes;
  try {
    manifestBytes = await read("manifest.json");
  } catch (e) {
    if (missing && optional) return false;
    fail(`no page bundle at ${from}: ${e.message}`, command);
  }
  const manifest = JSON.parse(manifestBytes.toString("utf8"));
  if (manifest.format !== 1) fail(`${from}/manifest.json: format ${manifest.format}, this build reads 1`, command);
  for (const name of needed) {
    if (!manifest.files.some((f) => f.name === name)) fail(`${from}/manifest.json lists no ${name}`, command);
  }
  // The packages the page fetches on request (Nginx's): each one's file is
  // among the files, with the size and SHA-256 the page checks it against,
  // so it is copied and checked here like the rest.
  for (const p of manifest.packages ?? []) {
    const f = manifest.files.find((f) => f.name === p.file);
    if (!f || f.bytes !== p.bytes || f.sha256 !== p.sha256) {
      fail(
        `${from}/manifest.json: package ${p.name}'s ${p.file} is not among its files as the package says (${p.bytes} bytes, ${p.sha256})`,
        command,
      );
    }
  }
  mkdirSync(out, { recursive: true });
  let total = 0;
  for (const f of manifest.files) {
    if (!/^[\w.-]+$/.test(f.name)) fail(`${from}/manifest.json: ${JSON.stringify(f.name)} is not a plain file name`, command);
    let data;
    try {
      data = await read(f.name);
    } catch (e) {
      fail(`${f.name}: ${e.message}`, command);
    }
    const sha256 = createHash("sha256").update(data).digest("hex");
    if (data.length !== f.bytes || sha256 !== f.sha256) {
      fail(
        `${from}/${f.name}: ${data.length} bytes, SHA-256 ${sha256}; the manifest says ${f.bytes} bytes, ${f.sha256}`,
        command,
      );
    }
    writeFileSync(resolve(out, f.name), data);
    total += data.length;
  }
  writeFileSync(resolve(out, "manifest.json"), manifestBytes);
  console.log(
    `fetch-page: ${to}: ${manifest.files.length} files, ${total} bytes, from ${from}: commit ${manifest.commit}` +
      `${manifest.dirty ? " (with changes not committed)" : ""}, built ${manifest.built}`,
  );
  return true;
}

if (process.env.GALA_PAGE_DIR === "none") {
  console.warn("fetch-page: WARNING: GALA_PAGE_DIR=none: /try/ cannot run in this build, which is not to be published");
} else await take({
  dir: process.env.GALA_PAGE_DIR,
  url,
  to: "try",
  needed: ["gala_wasm.wasm", "bundle.bin", "gala.mjs", "worker.mjs", "page.mjs"],
  command: "GALA_PAGE_DIR=<dir> after `cargo xtask wasm-page <dir>`",
});
const micro = await take({
  dir: process.env.GALA_MICRO_DIR,
  url: `${url}/micro`,
  to: "micro",
  needed: ["gala_micro_web.wasm", "micro.mjs", "micro-worker.mjs", "edit.exe", "mines.exe"],
  command: "GALA_MICRO_DIR=<dir> after `cargo xtask micro-web <dir>`",
  optional: true,
});
if (!micro) {
  console.warn(
    `fetch-page: WARNING: no bundle of gala micro is published at ${url}/micro: the site is built WITHOUT /micro/ and the links to it`,
  );
}
