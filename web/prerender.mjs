// Renders the React pages to static HTML, once per language: English into
// dist/index.html, Arabic into dist/ar/index.html (right to left), so the
// deployed site is real markup that needs no JavaScript to read; and the
// "gala in your browser" page the same way into dist/try/index.html and
// dist/ar/try/index.html, with its service worker beside each. Also
// writes the two files crawlers read alongside them, sitemap.xml and
// llms.txt, both generated here so they cannot drift from the page.
// Run after `vite build` (client), `vite build --ssr` (server) and
// fetch-page.mjs (the page bundle in dist/try/, whose manifest gives the
// page its size and commit).
//
// The build fails when the Arabic page looked up a text that src/ar.ts
// does not translate, naming each: the Arabic page never quietly shows
// English, nor falls behind a change to the English.
import { readFileSync, writeFileSync, rmSync, mkdirSync, copyFileSync } from "node:fs";
import { resolve, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const templatePath = resolve(here, "dist/index.html");
const template = readFileSync(templatePath, "utf8");
const tryTemplatePath = resolve(here, "dist/try/index.html");
const tryTemplate = readFileSync(tryTemplatePath, "utf8");

// pathToFileURL: a bare absolute path is not an importable URL on Windows.
const { render, renderTry, head, tryHead, missing, llmsText } = await import(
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

const english = page("en", template, head("en"), render("en"));
const arabic = page("ar", template, head("ar"), render("ar"));
// The page bundle fetch-page.mjs put in dist/try/: its size (what Start
// downloads) and where it came from.
const manifest = JSON.parse(readFileSync(resolve(here, "dist/try/manifest.json"), "utf8"));
const info = { bytes: manifest.bytes, commit: manifest.commit, built: manifest.built };
const tryEnglish = page("en", tryTemplate, tryHead("en"), renderTry("en", info));
const tryArabic = page("ar", tryTemplate, tryHead("ar"), renderTry("ar", info));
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
].join("\n");
writeFileSync(
  resolve(here, "dist/sitemap.xml"),
  `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">
${urls}
</urlset>
`,
);

const llms = llmsText();
writeFileSync(resolve(here, "dist/llms.txt"), llms);

// The SSR bundle is a build artifact, not something to publish.
rmSync(resolve(here, "dist-ssr"), { recursive: true, force: true });

console.log(
  `prerendered ${english.length} bytes into dist/index.html and ${arabic.length} into dist/ar/index.html, ` +
    `${tryEnglish.length} into dist/try/index.html and ${tryArabic.length} into dist/ar/try/index.html, ` +
    `${llms.length} bytes into dist/llms.txt, sitemap lastmod ${lastmod}`,
);
