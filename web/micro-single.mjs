// gala micro's built page (dist/micro/) as one HTML file, to try it before
// it is published: `node micro-single.mjs <out.html>` after a build. It
// opens from a disk, in a browser with JSPI (Chrome and Edge from 137): a
// file cannot be cross-origin isolated (wasm/js/micro.mjs). The website
// does not publish it. The programs' licences are in it, too.
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";

const here = dirname(fileURLToPath(import.meta.url));
const bundle = resolve(here, "dist/micro");
const out = process.argv[2];
if (!out) throw new Error("usage: node micro-single.mjs <out.html>");

const script = async (entry, format = "esm") => {
  const { outputFiles } = await build({ entryPoints: [entry], bundle: true, logLevel: "error", minify: true, format, target: "es2022", write: false, outdir: "x", external: ["*.woff2"] });
  return outputFiles.find((f) => f.path.endsWith(".js")).text;
};
const once = (text, from, to) => {
  if (text.split(from).length !== 2) throw new Error(`micro-single: not one ${from}`);
  return text.replace(from, () => to);
};
// A page that is a file starts classic Workers alone.
const loader = once(
  once(await script(resolve(bundle, "micro.mjs")), 'new URL("./micro-worker.mjs",import.meta.url)', "globalThis.microWorker"),
  '{type:"module"}',
  "{}",
);
const manifest = JSON.parse(readFileSync(resolve(bundle, "manifest.json"), "utf8"));
const names = ["manifest.json", ...manifest.files.map((f) => f.name).filter((n) => !n.endsWith(".mjs"))];
const files = Object.fromEntries(names.map((n) => [n, readFileSync(resolve(bundle, n)).toString("base64")]));

// Before the page's own script: its files, from here.
const before = `
const files = ${JSON.stringify(files)};
const bytes = (name) => Uint8Array.from(atob(files[name]), (c) => c.charCodeAt(0));
const url = (data, type) => URL.createObjectURL(new Blob([data], { type }));
globalThis.fetch = async (what) => new Response(bytes(String(what).split("/").pop()));
Object.defineProperty(globalThis, "crossOriginIsolated", { value: true });
globalThis.microWorker = url(${JSON.stringify(await script(resolve(bundle, "micro-worker.mjs"), "iife"))}, "text/javascript");
const map = document.createElement("script");
map.type = "importmap";
map.textContent = JSON.stringify({ imports: { [new URL("micro.mjs", document.baseURI).href]: url(${JSON.stringify(loader)}, "text/javascript") } });
document.head.append(map);
for (const a of document.querySelectorAll('a[href^="/"]')) {
  const name = a.getAttribute("href").split("/").pop();
  a.href = files[name] ? url(bytes(name), "text/plain;charset=utf-8") : "https://gala-os.com" + a.getAttribute("href");
}`;
const inline = (text) => text.replaceAll("</script", "<\\/script");
let html = readFileSync(resolve(bundle, "index.html"), "utf8");
const css = [...html.matchAll(/<link rel="stylesheet"[^>]*href="([^"]+)"[^>]*>/g)];
if (!css.length) throw new Error("micro-single: the page has no style sheet");
html = html
  .replace(/<script[^>]*src="[^"]*"[^>]*><\/script>/g, "")
  .replace(/<link rel="(modulepreload|stylesheet|icon)"[^>]*>/g, "")
  .replace("</head>", () => `<style>${css.map((c) => readFileSync(resolve(here, "dist", c[1].slice(1)), "utf8")).join("")}</style></head>`);
const page = await script(resolve(here, "src/micro.ts"));
html = once(html, "</body>", `<script>${inline(before)}</script><script type="module">${inline(page)}</script></body>`);
writeFileSync(out, html);
console.log(`micro-single: ${out}: ${html.length} bytes, of commit ${manifest.commit}`);
