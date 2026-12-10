import { renderToString } from "react-dom/server";
import { App } from "./App";
import { TryPage, type PageInfo } from "./Try";
import { missing, type Lang } from "./i18n";

export function render(lang: Lang): string {
  return renderToString(<App lang={lang} />);
}

/** The "gala in your browser" page, with what the build knows of its bundle. */
export function renderTry(lang: Lang, info: PageInfo): string {
  return renderToString(<TryPage lang={lang} info={info} />);
}

// What the Arabic page looked up and ar.ts lacks, for prerender.mjs to
// refuse the build over.
export { missing };
export { head, tryHead } from "./head";

// Re-exported so prerender.mjs can write dist/llms.txt from the same data
// the page is built from, without a second copy of the facts.
export { llmsText } from "./llms";
