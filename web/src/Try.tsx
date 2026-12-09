// The "gala in your browser" page (/try/ and /ar/try/): prerendered
// like the home page, its words from content.ts's `browser`. Nothing here
// runs gala: the markup is static, and src/try.ts (the page's only
// script) starts the kernel when the visitor asks, through the loader the
// published page bundle carries (page.mjs). The ids below are try.ts's,
// and `screen` and `log` are also what the checks of the desktop read
// (wasm/js/desktop-check.mjs, web/check-try.mjs).
import { browser } from "./content";
import { Logo } from "./App";
import { Both, LangProvider, pagePath, translate, tryPath, useLang, useT, type Lang } from "./i18n";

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
    keyboard: { focused: t(browser.keyboard.focused), blurred: t(browser.keyboard.blurred) },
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
      <a className="skip" href="#main">
        {t("Skip to content")}
      </a>
      <header className="top">
        <div className="wrap top-in">
          <a className="brand" href={pagePath[lang]}>
            <Logo />
            <span>gala</span>
            <span className="brand-ar" lang="ar">
              قلعة
            </span>
          </a>
          <nav className="top-nav" aria-label={t("Sections")}>
            <a href={pagePath[lang]}>{t("Home")}</a>
            <a href={`${pagePath[lang]}#try`}>{t("Download")}</a>
          </nav>
          <a className="lang-switch" href={tryPath[other]} hrefLang={other} lang={other}>
            {other === "ar" ? "العربية" : "English"}
          </a>
        </div>
      </header>

      <main id="main" className="wrap try">
        <p className="eyebrow">{t("Try it")}</p>
        <h1>{t(browser.title)}</h1>
        <p className="lede">{t(browser.lede)}</p>
        <p className="try-slow">{t(browser.slow)}</p>

        <section className="try-stage" aria-label={t(browser.title)}>
          <div className="try-start" id="start-panel">
            <button className="btn" id="start" type="button">
              {t(browser.start)}
            </button>
            <p className="try-note">
              {t(browser.download).replace("{size}", megabytes(info.bytes))}{" "}
              <span>
                {t(browser.built)
                  .replace("{commit}", info.commit.slice(0, 12))
                  .replace("{date}", info.built.slice(0, 10))}
              </span>
            </p>
          </div>
          <div className="try-blocked" id="blocked" hidden>
            <p id="blocked-text"></p>
          </div>
          <progress id="progress" max={1} value={0} hidden></progress>
          <p className="try-status" id="status" role="status" aria-live="polite"></p>
          <div className="try-screen" id="screen-wrap" hidden>
            <canvas
              id="screen"
              width={1280}
              height={800}
              tabIndex={0}
              aria-label={t("gala's desktop. Click it to give it the keyboard.")}
            ></canvas>
          </div>
          <div className="try-bar" id="bar" hidden>
            <button className="btn btn-quiet" id="winkey" type="button">
              {t(browser.winKey)}
            </button>
            <span className="try-keys" id="keyhint">
              {texts.keyboard.blurred}
            </span>
            <button className="btn btn-quiet" id="logtoggle" type="button" aria-expanded="false" aria-controls="log">
              {texts.showLog}
            </button>
            <button className="btn btn-quiet" id="dump" type="button" disabled hidden>
              {t(browser.dump)}
            </button>
          </div>
          <pre className="try-log" id="log" dir="ltr" hidden></pre>
        </section>

        <div className="explain">
          <div>
            <h3>{t("What you can do")}</h3>
            <ul>
              {browser.what.map((w) => (
                <li key={w}>{t(w)}</li>
              ))}
            </ul>
          </div>
          <div>
            <h3>{t("What it needs")}</h3>
            <p>{t(browser.needs)}</p>
          </div>
          <div id="why">
            <h3>{t("Why a service worker")}</h3>
            <p>{t(browser.isolation)}</p>
          </div>
        </div>
        <p className="try-more">
          <Both
            en={
              <>
                The same kernel boots a PC or a virtual machine from the{" "}
                <a href={`${pagePath.en}#try`}>downloadable images</a>, at full speed.
              </>
            }
            ar={
              <>
                والنواة نفسها تُقلع حاسوبًا أو آلة افتراضية من{" "}
                <a href={`${pagePath.ar}#try`}>الصور القابلة للتنزيل</a>، بسرعتها الكاملة.
              </>
            }
          />
        </p>
      </main>

      <footer className="foot">
        <div className="wrap foot-in">
          <p className="brand">
            <Logo />
            <span>gala</span>
          </p>
          <a href={pagePath[lang]}>gala-os.com</a>
        </div>
      </footer>
      <script
        type="application/json"
        id="try-text"
        dangerouslySetInnerHTML={{ __html: JSON.stringify(texts).replaceAll("<", "\\u003c") }}
      />
    </>
  );
}
