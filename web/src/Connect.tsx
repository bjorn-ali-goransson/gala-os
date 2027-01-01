// The remote session page (/connect/, /ar/connect/; ARCHITECTURE "Remote
// sessions from a browser"): what the QR code of `gala remote allow`
// opens. Prerendered like the other pages; its words are content.ts's
// `connect`. src/connect.ts (its only script) does the work: the link
// from the fragment, WebRTC to gala, the pairing code, the logon and the
// desktop on the canvas, with gala_connect's WebAssembly (web/connect-wasm).
// The ids are connect.ts's, and `data-state` on <main> is what the
// remote_session scenarios' browser waits for.
import { connect } from "./content";
import { Logo } from "./App";
import { LangProvider, pagePath, translate, useLang, useT, type Lang } from "./i18n";

/** The texts connect.ts shows, in the page's language. */
export function connectTexts(lang: Lang) {
  const t = (s: string) => translate(lang, s);
  const m = connect.messages;
  return {
    messages: Object.fromEntries(Object.entries(m).map(([k, v]) => [k, t(v)])) as typeof m,
    denied: Object.fromEntries(Object.entries(connect.denied).map(([k, v]) => [k, t(v)])) as typeof connect.denied,
  };
}

export type ConnectTexts = ReturnType<typeof connectTexts>;

export function ConnectPage({ lang }: { lang: Lang }) {
  return (
    <LangProvider lang={lang}>
      <Connect />
    </LangProvider>
  );
}

function Connect() {
  const lang = useLang();
  const t = useT();
  const other: Lang = lang === "en" ? "ar" : "en";
  return (
    <>
      <main id="main" className="connect" data-state="start">
        <header className="connect-head">
          <a className="brand" href={pagePath[lang]}>
            <Logo />
            <span>gala</span>
          </a>
          <a id="other-lang" href={other === "ar" ? "/ar/connect/" : "/connect/"} hrefLang={other} lang={other}>
            {other === "ar" ? "العربية" : "English"}
          </a>
        </header>
        <section className="connect-panel" id="panel">
          <h1>{t(connect.title)}</h1>
          <p className="connect-lede">{t(connect.lede)}</p>
          <p className="connect-status" id="status" role="status" aria-live="polite">
            {t(connect.noLink)}
          </p>
          <form className="connect-form" id="code-form" hidden>
            <label htmlFor="code">{t(connect.code)}</label>
            <input
              id="code"
              inputMode="numeric"
              autoComplete="one-time-code"
              pattern="[0-9 ]*"
              maxLength={7}
              dir="ltr"
            />
            <button className="btn" type="submit">
              {t(connect.join)}
            </button>
          </form>
          <form className="connect-form" id="logon-form" hidden>
            <label htmlFor="user">{t(connect.user)}</label>
            <input id="user" autoComplete="username" dir="ltr" />
            <label htmlFor="password">{t(connect.password)}</label>
            <input id="password" type="password" autoComplete="current-password" dir="ltr" />
            <button className="btn" type="submit">
              {t(connect.logOn)}
            </button>
          </form>
          <p className="connect-needs">{t(connect.needs)}</p>
          <p className="connect-links">
            <a href={pagePath[lang]}>{t(connect.about)}</a>
          </p>
        </section>
        <div className="connect-screen" id="screen-wrap" hidden>
          <div className="connect-bar">
            <button className="btn btn-quiet" id="disconnect" type="button">
              {t(connect.disconnect)}
            </button>
          </div>
          <canvas id="screen" width={1280} height={800} tabIndex={0}></canvas>
        </div>
      </main>
      <script
        type="application/json"
        id="connect-text"
        dangerouslySetInnerHTML={{ __html: JSON.stringify(connectTexts(lang)).replaceAll("<", "\\u003c") }}
      />
    </>
  );
}
