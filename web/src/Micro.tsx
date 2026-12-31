// gala micro's page (/micro/ and /ar/micro/): prerendered like the home
// page, its words from content.ts's `microPage`. The markup is static;
// src/micro.ts (the page's only script, by the ids below) starts gala
// micro when the visitor asks, through the loader in its bundle
// (wasm/js/micro.mjs). What the bundle has decides what is offered:
// without BusyBox there is no vi, nor the notice that goes with it.
import { Logo } from "./App";
import { browser, busyboxSource, microPage } from "./content";
import { downloads, megabytes, programs, type MicroManifest } from "./micro-bundle";
import { LangProvider, microPath, pagePath, translate, useLang, useT, type Lang } from "./i18n";

/** The texts micro.ts shows, in the page's language. */
export function microTexts(lang: Lang) {
  const t = (s: string) => translate(lang, s);
  const m = { ...microPage.messages, isolating: browser.messages.isolating, missing: browser.messages.missing };
  const reasons = { noWorker: browser.messages.noWorker, notIsolated: browser.messages.notIsolated };
  const all = { ...m, ...reasons, cannot: browser.messages.cannot };
  return {
    messages: Object.fromEntries(Object.entries(all).map(([k, v]) => [k, t(v)])) as typeof all,
    demonstration: t(microPage.demonstration),
    showLog: t(microPage.showLog),
    hideLog: t(microPage.hideLog),
    copyLog: t(microPage.copyLog),
    copied: t(microPage.copied),
  };
}

export type MicroTexts = ReturnType<typeof microTexts>;

export function MicroPage({ lang, manifest }: { lang: Lang; manifest: MicroManifest }) {
  return (
    <LangProvider lang={lang}>
      <Micro manifest={manifest} />
    </LangProvider>
  );
}

/** A text for a mouse and keys, and one for fingers: the device shows its own. */
function ByHand({ mouse, touch }: { mouse: string; touch: string }) {
  const t = useT();
  return (
    <>
      <span className="by-mouse">{t(mouse)}</span>
      <span className="by-touch">{t(touch)}</span>
    </>
  );
}

function Micro({ manifest }: { manifest: MicroManifest }) {
  const lang = useLang();
  const t = useT();
  const other: Lang = lang === "en" ? "ar" : "en";
  const offered = programs
    .map((p, n) => ({ ...p, number: n + 2 }))
    .filter((p) => manifest.files.some((f) => f.name === p.file));
  const vi = offered.some((p) => p.file === "busybox");
  const size = megabytes(downloads(manifest).reduce((sum, f) => sum + f.bytes, 0));
  const licences = (["edit", "mines", "busybox", "musl", "spleen", "gala"] as const).filter(
    (l) => vi || (l !== "busybox" && l !== "musl"),
  );
  const spdx = { edit: "MIT", mines: "MIT", busybox: "GPL-2.0", musl: "MIT", spleen: "BSD-2-Clause", gala: "" };
  return (
    <>
      <main id="main" className="micro-page wrap">
        <header className="micro-head">
          <a className="brand" href={pagePath[lang]} aria-label={t(microPage.home)}>
            <Logo />
            <span>gala</span>
          </a>
          <a href={microPath[other]} hrefLang={other} lang={other}>
            {other === "ar" ? "العربية" : "English"}
          </a>
        </header>
        <h1>{t(microPage.title)}</h1>
        <p className="micro-lede">
          {t(microPage.lede)} <ByHand {...microPage.takeOver} />
        </p>

        <div className="micro-stage">
          <div className="micro-screen" id="stage">
            <canvas
              id="screen"
              width={640}
              height={480}
              role="application"
              aria-label={t(microPage.screen)}
              aria-describedby="keys-help"
              hidden
            ></canvas>
            <input
              id="field"
              type="text"
              tabIndex={-1}
              aria-hidden="true"
              autoComplete="off"
              autoCapitalize="off"
              autoCorrect="off"
              spellCheck={false}
              dir="ltr"
            />
            <div className="micro-start" id="start-panel">
              <button className="btn try-go" id="start" type="button">
                {t(microPage.start)}
              </button>
              <p id="size">{t(microPage.download).replace("{size}", size)}</p>
              <progress id="progress" max={1} value={0} hidden></progress>
            </div>
          </div>
          <p className="micro-status" id="status" role="status"></p>

          <div className="micro-touch" id="touch" role="group" aria-label={t(microPage.touchKeys)} dir="ltr" hidden>
            <button type="button" id="keyboard" className="btn" aria-label={t(microPage.keyboard)}>
              <svg viewBox="0 0 24 16" width="26" height="18" aria-hidden="true">
                <rect x="1" y="1" width="22" height="14" rx="2" fill="none" stroke="currentColor" strokeWidth="1.8" />
                <path d="M5 5.5h1m3 0h1m3 0h1m3 0h1M7 11h10" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" />
              </svg>
            </button>
            {[
              ["Escape", "Esc"],
              ["ArrowLeft", "←"],
              ["ArrowUp", "↑"],
              ["ArrowDown", "↓"],
              ["ArrowRight", "→"],
              ["Enter", "⏎"],
              ["Tab", "Tab"],
            ].map(([key, name]) => (
              <button type="button" key={key} data-key={key} className="btn btn-quiet" aria-label={key}>
                {name}
              </button>
            ))}
            {["Ctrl", "Alt"].map((name) => (
              <button type="button" key={name} data-held={name} className="btn btn-quiet" aria-pressed={false}>
                {name}
              </button>
            ))}
          </div>

          <div className="micro-choose" id="choose" role="group" aria-label={t(microPage.choose)}>
            <button type="button" className="btn btn-quiet" data-what={1} disabled>
              {t(microPage.demonstration)}
            </button>
            {offered.map((p) => (
              <button type="button" className="btn btn-quiet" key={p.file} data-what={p.number} disabled dir="ltr">
                {p.name}
              </button>
            ))}
            <button type="button" className="btn btn-quiet" id="restart" disabled>
              {t(microPage.restart)}
            </button>
          </div>
          <p className="micro-help" id="keys-help">
            <ByHand {...microPage.keysHelp} />
          </p>
          <pre className="sr-only" id="text" role="region" aria-label={t(microPage.screenText)} dir="ltr" lang="en"></pre>
        </div>

        <section>
          <h2>{t(microPage.howTitle)}</h2>
          <ul>
            {(["mouse", "touch"] as const).map((by) =>
              microPage.how[by].map((h) => (
                <li key={h} className={`by-${by}`}>
                  {t(h)}
                </li>
              )),
            )}
            {vi && <li>{t(microPage.viHow)}</li>}
          </ul>
        </section>
        <section>
          <h2>{t(microPage.aboutTitle)}</h2>
          {microPage.about.map((a) => (
            <p key={a}>{t(a)}</p>
          ))}
        </section>
        <section>
          <h2>{t(microPage.licencesTitle)}</h2>
          <ul id="licences">
            {licences.map((l) => (
              <li key={l} id={`licence-${l}`}>
                {t(microPage.licences[l])}
                {": "}
                <a href={`/micro/licence-${l}.txt`} hrefLang="en">
                  {spdx[l] && <bdi>{spdx[l]}</bdi>} {t(microPage.licence)}
                </a>
                {l === "busybox" && (
                  <>
                    {" · "}
                    <a href={busyboxSource}>{t(microPage.source)}</a>
                  </>
                )}
              </li>
            ))}
          </ul>
          <p>{t(microPage.notAffiliated)}</p>
        </section>
        <section className="micro-log">
          <button className="btn btn-quiet" id="logtoggle" type="button" aria-expanded="false" aria-controls="log">
            {t(microPage.showLog)}
          </button>{" "}
          <button className="btn btn-quiet" id="logcopy" type="button">
            {t(microPage.copyLog)}
          </button>
          <pre id="log" dir="ltr" lang="en" tabIndex={0} hidden></pre>
        </section>
      </main>
      <script
        type="application/json"
        id="micro-text"
        dangerouslySetInnerHTML={{ __html: JSON.stringify(microTexts(lang)).replaceAll("<", "\\u003c") }}
      />
    </>
  );
}
