import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// The site is served from GitHub Pages at the apex domain (public/CNAME),
// so assets live at the root.
export default defineConfig({
  plugins: [react()],
  base: "/",
  // The roadmap section reads docs/ROADMAP.md (src/roadmap.ts).
  server: { fs: { allow: [".", "../docs/ROADMAP.md"] } },
  // Two pages: the home page and "gala in your browser" (try/index.html,
  // whose script is src/try.ts); prerender.mjs fills both.
  build: {
    outDir: "dist",
    emptyOutDir: true,
    rollupOptions: { input: { main: "index.html", try: "try/index.html" } },
  },
});
