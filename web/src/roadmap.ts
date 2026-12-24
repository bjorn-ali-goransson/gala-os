// The roadmap's headlines, read from docs/ROADMAP.md itself at build time
// (its "Status at a glance" tables, parsed by roadmap-parse.ts in
// vite.config.ts's `roadmap` plugin), so the site cannot fall behind the
// roadmap or disagree with it. What the page gets is the parsed rows
// (`virtual:roadmap`), not the roadmap's text.
import groups from "virtual:roadmap";
import type { RoadmapGroup, RoadmapState } from "./roadmap-parse";

export type { RoadmapGroup, RoadmapItem, RoadmapState } from "./roadmap-parse";

export const roadmapStateLabel: Record<RoadmapState, string> = {
  done: "Done",
  progress: "In progress",
  planned: "Planned",
  later: "Later",
  parked: "Parked",
};

export const roadmap: RoadmapGroup[] = groups;
