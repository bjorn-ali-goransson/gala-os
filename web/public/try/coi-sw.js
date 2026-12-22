// The service worker of gala-os.com's "gala in your browser" page
// (/try/; prerender.mjs puts a copy at /ar/try/ for the Arabic page).
//
// gala's kernel threads share one WebAssembly memory, a
// SharedArrayBuffer, which browsers give only to a cross-origin isolated
// page: one whose response carries Cross-Origin-Opener-Policy:
// same-origin and Cross-Origin-Embedder-Policy: require-corp. GitHub
// Pages, which serves the site, sends neither and cannot be told to. A
// service worker can: it stands between the page and the network, and
// gives the page's own files (the page, its scripts, the Worker scripts,
// the module) those headers. The page registers it when the visitor
// presses Start and reloads once; from then on the page is isolated.
//
// This is the pattern of coi-serviceworker (github.com/gzuidhof/
// coi-serviceworker), written here for this page alone; no code is taken
// from it (THIRD_PARTY "The website"). What it does differently: it is
// registered with this page's directory as its scope, so no other page of
// the site is ever under it, and it leaves cross-origin requests alone
// (they go to the network unchanged and must satisfy COEP themselves: the
// analytics tag is loaded with CORS for that).

// The bridge to gala's own servers (the page bundle's bridge-sw.js,
// docs/GALA_WEB.md "The bridge"): `<this directory>localhost/<port>/...`
// is answered by a server running inside gala on this page, through the
// page; nothing else. A bundle older than the bridge has no such file.
try {
  importScripts("/try/bridge-sw.js");
} catch {
  self.galaBridgeFetch = () => false;
}

self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));

self.addEventListener("fetch", (event) => {
  const request = event.request;
  if (new URL(request.url).origin !== self.location.origin) return;
  if (self.galaBridgeFetch(event)) return;
  // A request only the cache may answer, from another origin's context,
  // cannot be refetched (fetch() throws on it).
  if (request.cache === "only-if-cached" && request.mode !== "same-origin") return;
  event.respondWith(
    fetch(request).then((response) => {
      // Opaque and redirect responses cannot be rewritten (and need not:
      // they are not this page's files).
      if (response.status === 0 || response.type === "opaqueredirect") return response;
      const headers = new Headers(response.headers);
      headers.set("Cross-Origin-Opener-Policy", "same-origin");
      headers.set("Cross-Origin-Embedder-Policy", "require-corp");
      headers.set("Cross-Origin-Resource-Policy", "same-origin");
      return new Response(response.body, {
        status: response.status,
        statusText: response.statusText,
        headers,
      });
    }),
  );
});
