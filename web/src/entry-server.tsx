import { renderToString } from "react-dom/server";
import { App } from "./App";
import { MicroPage } from "./Micro";
import type { MicroManifest } from "./micro-bundle";
import { TryPage } from "./Try";
import { ConnectPage } from "./Connect";
import { missing, type Lang } from "./i18n";

/** `micro`: gala micro's page is published, too. */
export function render(lang: Lang, micro: boolean): string {
  return renderToString(<App lang={lang} micro={micro} />);
}

/** The "gala in your browser" page. */
export function renderTry(lang: Lang): string {
  return renderToString(<TryPage lang={lang} />);
}

/** gala micro's page, with the programs its bundle has. */
export function renderMicro(lang: Lang, manifest: MicroManifest): string {
  return renderToString(<MicroPage lang={lang} manifest={manifest} />);
}

/** The remote session page. */
export function renderConnect(lang: Lang): string {
  return renderToString(<ConnectPage lang={lang} />);
}

// What the Arabic page looked up and ar.ts lacks, for prerender.mjs to
// refuse the build over.
export { missing };
export { head, microHead, tryHead, connectHead } from "./head";

// Re-exported so prerender.mjs can write dist/llms.txt from the same data
// the page is built from, without a second copy of the facts.
export { llmsText } from "./llms";
