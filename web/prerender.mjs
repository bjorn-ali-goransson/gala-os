// Renders the React pages to static HTML, once per language: English into
// dist/index.html, Arabic into dist/ar/index.html (right to left), so the
// deployed site is real markup that needs no JavaScript to read; and the
// "gala in your browser" page the same way into dist/try/index.html and
// dist/ar/try/index.html, with its service worker beside each, and the
// remote session page into dist/connect/ and dist/ar/connect/. Also
// writes the two files crawlers read alongside them, sitemap.xml and
// llms.txt, both generated here so they cannot drift from the page.
// gala micro's page (/micro/, /ar/micro/) comes the same way, if its bundle
// is there; if not, nothing of the site says there is such a page.
// Run after `vite build` (client), `vite build --ssr` (server) and
// fetch-page.mjs (the page bundles in dist/try/ and dist/micro/).
//
// The build fails when the Arabic page looked up a text that src/ar.ts
// does not translate, naming each: the Arabic page never quietly shows
// English, nor falls behind a change to the English.
import { readFileSync, writeFileSync, rmSync, mkdirSync, copyFileSync, existsSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const templatePath = resolve(here, "dist/index.html");
const template = readFileSync(templatePath, "utf8");
const tryTemplatePath = resolve(here, "dist/try/index.html");
const tryTemplate = readFileSync(tryTemplatePath, "utf8");
const connectTemplatePath = resolve(here, "dist/connect/index.html");
const connectTemplate = readFileSync(connectTemplatePath, "utf8");

// pathToFileURL: a bare absolute path is not an importable URL on Windows.
const { render, renderTry, renderMicro, renderConnect, head, tryHead, microHead, connectHead, missing, llmsText } = await import(
  pathToFileURL(resolve(here, "dist-ssr/entry-server.js")).href
);

const escape = (s) =>
  s.replaceAll("&", "&amp;").replaceAll('"', "&quot;").replaceAll("<", "&lt;").replaceAll(">", "&gt;");

/** `html` with the one match of `pattern` replaced; anything else fails. */
function once(html, pattern, replacement, what) {
  const count = (html.match(new RegExp(pattern.source, "g")) ?? []).length;
  if (count !== 1) throw new Error(`index.html: expected one ${what}, found ${count}`);
  return html.replace(pattern, () => replacement);
}

function page(lang, template, h, body) {
  let html = template;
  html = once(html, /<html lang="en">/, `<html lang="${h.lang}" dir="${h.dir}">`, "<html lang>");
  html = once(html, /<title>[^<]*<\/title>/, `<title>${escape(h.title)}</title>`, "<title>");
  const meta = (attr, name, value) => {
    html = once(
      html,
      new RegExp(`<meta\\s+${attr}="${name}"\\s+content="[^"]*"\\s*/>`),
      `<meta ${attr}="${name}" content="${escape(value)}" />`,
      `meta ${name}`,
    );
  };
  meta("name", "description", h.description);
  meta("property", "og:title", h.title);
  meta("property", "og:description", h.shortDescription);
  meta("property", "og:url", h.url);
  meta("property", "og:locale", h.lang);
  meta("property", "og:image:alt", h.imageAlt);
  meta("name", "twitter:title", h.title);
  meta("name", "twitter:description", h.shortDescription);
  html = once(html, /<link rel="canonical" href="[^"]*" \/>/, `<link rel="canonical" href="${h.url}" />`, "canonical");
  const alternates = [
    ...h.alternates.map((a) => `<link rel="alternate" hreflang="${a.lang}" href="${a.url}" />`),
    `<link rel="alternate" hreflang="x-default" href="${h.alternates[0].url}" />`,
  ].join("\n    ");
  html = once(html, /<!--alternates-->/, alternates, "<!--alternates--> placeholder");
  return once(html, /<!--app-html-->/, body, "<!--app-html--> placeholder");
}

// What gala micro's page can run, by its bundle; null: there is no page.
const microManifest = resolve(here, "dist/micro/manifest.json");
const micro = existsSync(microManifest) ? JSON.parse(readFileSync(microManifest, "utf8")) : null;
if (micro) {
  // BusyBox is GPL-2.0, and musl's notice goes with it: never without.
  const has = (name) => micro.files.some((f) => f.name === name);
  if (has("busybox") && !(has("licence-busybox.txt") && has("licence-musl.txt"))) {
    throw new Error("dist/micro has BusyBox without its licence or musl's notice (cargo xtask micro-web)");
  }
}
// The home page's script finds it here, to make the same page.
const published = (html) => (micro ? once(html, /<html /, '<html data-micro="" ', "<html>") : html);

const english = published(page("en", template, head("en"), render("en", !!micro)));
const arabic = published(page("ar", template, head("ar"), render("ar", !!micro)));
const tryEnglish = page("en", tryTemplate, tryHead("en"), renderTry("en"));
const tryArabic = page("ar", tryTemplate, tryHead("ar"), renderTry("ar"));
const microTemplate = readFileSync(resolve(here, "dist/micro/index.html"), "utf8");
const microPages = micro
  ? ["en", "ar"].map((lang) => page(lang, microTemplate, microHead(lang), renderMicro(lang, micro)))
  : [];
const connectEnglish = page("en", connectTemplate, connectHead("en"), renderConnect("en"));
const connectArabic = page("ar", connectTemplate, connectHead("ar"), renderConnect("ar"));
const untranslated = missing();
if (untranslated.length > 0) {
  throw new Error(
    `src/ar.ts has no Arabic for ${untranslated.length} English text(s) the page shows:\n` +
      untranslated.map((s) => `  ${JSON.stringify(s)}`).join("\n"),
  );
}
writeFileSync(templatePath, english);
mkdirSync(resolve(here, "dist/ar"), { recursive: true });
writeFileSync(resolve(here, "dist/ar/index.html"), arabic);
writeFileSync(tryTemplatePath, tryEnglish);
mkdirSync(resolve(here, "dist/ar/try"), { recursive: true });
writeFileSync(resolve(here, "dist/ar/try/index.html"), tryArabic);
// A service worker's scope is at most its own directory, so the Arabic
// page has its own copy (public/try/coi-sw.js is the one source).
copyFileSync(resolve(here, "dist/try/coi-sw.js"), resolve(here, "dist/ar/try/coi-sw.js"));
// The remote session page: both languages load the one module in
// dist/connect/pkg/ (build-connect.mjs). Not in the sitemap: it is
// opened from a link gala makes, and asks not to be indexed.
writeFileSync(connectTemplatePath, connectEnglish);
mkdirSync(resolve(here, "dist/ar/connect"), { recursive: true });
writeFileSync(resolve(here, "dist/ar/connect/index.html"), connectArabic);

if (micro) {
  mkdirSync(resolve(here, "dist/ar/micro"), { recursive: true });
  writeFileSync(resolve(here, "dist/micro/index.html"), microPages[0]);
  writeFileSync(resolve(here, "dist/ar/micro/index.html"), microPages[1]);
  for (const to of ["dist/micro", "dist/ar/micro"]) {
    copyFileSync(resolve(here, "dist/try/coi-sw.js"), resolve(here, to, "coi-sw.js"));
  }
  // The scripts, too (src/micro.ts says why).
  for (const name of ["micro.mjs", "micro-worker.mjs"]) {
    copyFileSync(resolve(here, "dist/micro", name), resolve(here, "dist/ar/micro", name));
  }
} else {
  rmSync(resolve(here, "dist/micro"), { recursive: true });
}

// One URL per language, each naming the other. `lastmod` is the build
// date rather than a date written by hand, which would be wrong the
// moment the page changed.
const lastmod = new Date().toISOString().slice(0, 10);
const entries = (pages, priority) => {
  const links = pages
    .map((a) => `    <xhtml:link rel="alternate" hreflang="${a.lang}" href="${a.url}" />`)
    .join("\n");
  return pages.map(
    (p) => `  <url>
    <loc>${p.url}</loc>
${links}
    <lastmod>${lastmod}</lastmod>
    <changefreq>weekly</changefreq>
    <priority>${priority(p.lang)}</priority>
  </url>`,
  );
};
const urls = [
  ...entries(head("en").alternates, (lang) => (lang === "en" ? "1.0" : "0.9")),
  ...entries(tryHead("en").alternates, (lang) => (lang === "en" ? "0.8" : "0.7")),
  ...(micro ? entries(microHead("en").alternates, (lang) => (lang === "en" ? "0.8" : "0.7")) : []),
].join("\n");
writeFileSync(
  resolve(here, "dist/sitemap.xml"),
  `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">
${urls}
</urlset>
`,
);

const llms = llmsText(!!micro);
writeFileSync(resolve(here, "dist/llms.txt"), llms);

// The SSR bundle is a build artifact, not something to publish.
rmSync(resolve(here, "dist-ssr"), { recursive: true, force: true });

console.log(
  `prerendered ${english.length} bytes into dist/index.html and ${arabic.length} into dist/ar/index.html, ` +
    `${tryEnglish.length} into dist/try/index.html and ${tryArabic.length} into dist/ar/try/index.html, ` +
    `${micro ? `${microPages[0].length} into dist/micro/index.html, ` : "no dist/micro, "}` +
    `${connectEnglish.length} into dist/connect/index.html and ${connectArabic.length} into dist/ar/connect/index.html, ` +
    `${llms.length} bytes into dist/llms.txt, sitemap lastmod ${lastmod}`,
);
