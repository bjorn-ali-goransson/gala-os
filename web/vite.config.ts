import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";
import { parseRoadmap } from "./src/roadmap-parse";

const ROADMAP = fileURLToPath(new URL("../docs/ROADMAP.md", import.meta.url));

// `virtual:roadmap` (src/roadmap.ts): docs/ROADMAP.md's status tables,
// parsed here at build time, as JSON. The page's script then carries the
// rows the roadmap section shows and none of the roadmap's text; a
// table or state the parser does not know fails the build here.
function roadmap(): Plugin {
  const id = "virtual:roadmap";
  const resolved = "\0" + id;
  return {
    name: "gala-roadmap",
    resolveId: (source) => (source === id ? resolved : undefined),
    load(loading) {
      if (loading !== resolved) return undefined;
      // The dev server rebuilds the module when the roadmap changes.
      this.addWatchFile(ROADMAP);
      return `export default ${JSON.stringify(parseRoadmap(readFileSync(ROADMAP, "utf8")))};`;
    },
  };
}

// The site is served from GitHub Pages at the apex domain (public/CNAME),
// so assets live at the root.
export default defineConfig({
  plugins: [react(), roadmap()],
  base: "/",
  // Four pages: the home page, "gala in your browser" (try/index.html,
  // whose script is src/try.ts), gala micro's (micro/index.html,
  // src/micro.ts) and the remote session page (connect/index.html,
  // src/connect.ts); prerender.mjs fills them.
  build: {
    outDir: "dist",
    emptyOutDir: true,
    rollupOptions: {
      input: { main: "index.html", try: "try/index.html", micro: "micro/index.html", connect: "connect/index.html" },
    },
  },
});
