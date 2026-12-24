// The module vite.config.ts's `roadmap` plugin provides: docs/ROADMAP.md's
// status tables, parsed at build time (roadmap-parse.ts).
declare module "virtual:roadmap" {
  const groups: import("./roadmap-parse").RoadmapGroup[];
  export default groups;
}
