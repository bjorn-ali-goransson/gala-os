// The "gala in your browser" page (/try/ and /ar/try/): prerendered
// like the home page, its words from content.ts's `browser`. Nothing here
// runs gala: the markup is static, and src/try.ts (the page's only
// script) starts the kernel when the visitor asks, through the loader the
// published page bundle carries (page.mjs). The ids below are try.ts's,
// and `screen` and `log` are also what the checks of the desktop read
// (wasm/js/desktop-check.mjs, web/check-try.mjs).
import { browser } from "./content";
import { Logo } from "./App";
import { LangProvider, pagePath, translate, tryPath, useLang, useT, type Lang } from "./i18n";

/** What the build knows of the page bundle it publishes (its manifest.json). */
export type PageInfo = { bytes: number; commit: string; built: string };

/** `bytes` as megabytes, one decimal: what a visitor will download. */
export function megabytes(bytes: number): string {
  return `${(bytes / 1e6).toFixed(1)} MB`;
}

/** The texts try.ts shows while it works, in the page's language. */
export function tryTexts(lang: Lang) {
  const t = (s: string) => translate(lang, s);
  const m = browser.messages;
  return {
    messages: Object.fromEntries(Object.entries(m).map(([k, v]) => [k, t(v)])) as typeof m,
    net: Object.fromEntries(Object.entries(browser.net).map(([k, v]) => [k, t(v)])) as typeof browser.net,
    showLog: t(browser.showLog),
    hideLog: t(browser.hideLog),
  };
}

export type TryTexts = ReturnType<typeof tryTexts>;

export function TryPage({ lang, info }: { lang: Lang; info: PageInfo }) {
  return (
    <LangProvider lang={lang}>
      <Try info={info} />
    </LangProvider>
  );
}

function Try({ info }: { info: PageInfo }) {
  const lang = useLang();
  const t = useT();
  const other: Lang = lang === "en" ? "ar" : "en";
  const texts = tryTexts(lang);
  return (
    <>
      <main id="main" className="try">
        <div className="try-screen" id="screen-wrap" hidden>
          <canvas
            id="screen"
            width={1280}
            height={800}
            tabIndex={0}
            aria-label={t("gala's desktop. Click it to give it the keyboard.")}
          ></canvas>
        </div>

        <div className="try-launch" id="start-panel">
          <a className="brand" href={pagePath[lang]}>
            <Logo />
            <span>gala</span>
          </a>
          <h1 className="sr-only">{t(browser.title)}</h1>
          <button className="btn try-go" id="start" type="button">
            {t(browser.start)}
          </button>
          <p className="try-note">
            {t(browser.download).replace("{size}", megabytes(info.bytes))}{" "}
            <span title={t(browser.built)
              .replace("{commit}", info.commit.slice(0, 12))
              .replace("{date}", info.built.slice(0, 10))}>
              {t(browser.short)}
            </span>
          </p>
          <p className="try-links">
            <a href={pagePath[lang]}>{t(browser.about)}</a>
            <a href={tryPath[other]} hrefLang={other} lang={other}>
              {other === "ar" ? "العربية" : "English"}
            </a>
          </p>
        </div>

        <div className="try-center" id="center">
          <div className="try-blocked" id="blocked" hidden>
            <p id="blocked-text"></p>
          </div>
          <progress id="progress" max={1} value={0} hidden></progress>
          <p className="try-status" id="status" role="status" aria-live="polite"></p>
        </div>

        <div className="try-bar" id="bar" hidden>
          <a className="brand" href={pagePath[lang]} aria-label={t(browser.about)}>
            <Logo />
          </a>
          <button className="btn btn-quiet" id="winkey" type="button">
            {t(browser.winKey)}
          </button>
          <button className="btn btn-quiet" id="logtoggle" type="button" aria-expanded="false" aria-controls="log">
            {texts.showLog}
          </button>
          <button className="btn btn-quiet" id="dump" type="button" disabled hidden>
            {t(browser.dump)}
          </button>
        </div>
        <div className="try-net" id="net" role="alert" hidden>
          <p id="net-text"></p>
          <form className="try-net-form" id="net-form">
            <label htmlFor="net-proxy">{t(browser.net.proxy)}</label>
            <input id="net-proxy" type="url" dir="ltr" placeholder="https://…/" />
            <button className="btn" type="submit">
              {t(browser.net.use)}
            </button>
            <button className="btn btn-quiet" id="net-close" type="button">
              {t(browser.net.close)}
            </button>
          </form>
        </div>
        <pre className="try-log" id="log" dir="ltr" hidden></pre>
      </main>
      <script
        type="application/json"
        id="try-text"
        dangerouslySetInnerHTML={{ __html: JSON.stringify(texts).replaceAll("<", "\\u003c") }}
      />
    </>
  );
}
