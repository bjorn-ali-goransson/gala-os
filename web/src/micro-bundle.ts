// What gala micro's bundle has (`cargo xtask micro-web`), for its page's
// markup (Micro.tsx) and its script (micro.ts), which carries no more.

export type MicroManifest = {
  format: number;
  commit: string;
  files: { name: string; bytes: number; sha256: string }[];
};

/** The programs by the module's numbers (micro.mjs's PROGRAMS). */
export const programs = [
  { file: "edit.exe", name: "Edit" },
  { file: "busybox", name: "vi" },
  { file: "mines.exe", name: "Mines" },
];

/** What a visitor downloads at Start. */
export const downloads = (manifest: MicroManifest) =>
  manifest.files.filter((f) => f.name === "gala_micro_web.wasm" || programs.some((p) => p.file === f.name));

export const megabytes = (bytes: number) => `${(bytes / 1e6).toFixed(1)} MB`;
