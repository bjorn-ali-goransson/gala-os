// Cross-origin isolation, which GitHub Pages cannot give a page: its
// service worker does (public/try/coi-sw.js, a copy in each page's own
// directory), after one reload. "gala in your browser" (try.ts) and gala
// micro's page (micro.ts) need it for shared memory.

/** Why a page cannot be isolated, in its language. */
type Reasons = { notIsolated: string; noWorker: string };

// sessionStorage keys of a page's: Start was pressed and the page reloaded
// to become isolated (so it starts again on its own, once), and that
// reload happened (so a page still not isolated after it explains why
// instead of reloading again).
const start = (page: string) => `gala-${page}-start`;
const reloaded = (page: string) => `gala-${page}-reloaded`;

export function session(key: string, value?: string | null): string | null {
  // Storage can be refused (a browser's privacy settings): then the page
  // still works, it only forgets across its one reload.
  try {
    if (value === undefined) return sessionStorage.getItem(key);
    if (value === null) sessionStorage.removeItem(key);
    else sessionStorage.setItem(key, value);
  } catch {
    /* no storage */
  }
  return null;
}

// Makes the page cross-origin isolated: true when it is; false when it is
// reloading to become so; a reason when it cannot.
export async function isolate(page: string, m: Reasons, waiting: () => void): Promise<true | false | string> {
  if (globalThis.crossOriginIsolated) return true;
  if (session(reloaded(page))) {
    session(reloaded(page), null);
    return m.notIsolated;
  }
  if (!("serviceWorker" in navigator) || !window.isSecureContext) return m.noWorker;
  waiting();
  try {
    // Its scope is this page's directory (such as /ar/try/): no other
    // page of the site is ever under it.
    await navigator.serviceWorker.register("coi-sw.js", { scope: "./" });
    // A browser that blocks service workers can take the registration
    // and never activate it: waiting for ever would look like a page
    // that hangs.
    const ready = await Promise.race([
      navigator.serviceWorker.ready.then(() => true),
      new Promise<false>((done) => setTimeout(() => done(false), 15000)),
    ]);
    if (!ready) return `${m.noWorker} (service worker not active after 15 s)`;
  } catch (e) {
    return `${m.noWorker} (${(e as Error).message})`;
  }
  session(start(page), "1");
  session(reloaded(page), "1");
  location.reload();
  return false;
}

/** Start worked: a later one may reload again. */
export function forget(page: string) {
  session(reloaded(page), null);
}

/** Whether Start was pressed before the reload; said once. */
export function resumed(page: string): boolean {
  const was = session(start(page)) !== null;
  session(start(page), null);
  return was;
}
