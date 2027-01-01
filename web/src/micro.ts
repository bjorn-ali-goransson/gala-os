// The script of gala micro's page (/micro/, /ar/micro/; Micro.tsx is its
// markup). It downloads nothing until the visitor presses Start; then it
// makes the page cross-origin isolated (isolate.ts), downloads the module
// and the programs, and starts gala micro through the loader of the
// published bundle (micro.mjs, wasm/js/micro.mjs in the repository).
// The kernel's log goes to the console and to the page's own pane.
import "./styles.css";
import { forget, isolate, resumed, session } from "./isolate";
import { Keyboard, type Press } from "./keyboard";
import type { MicroTexts } from "./Micro";
import { downloads, megabytes, programs, type MicroManifest } from "./micro-bundle";

// The bundle, the same for both languages' pages.
const BUNDLE = "/micro/";
// But for its scripts, which each page has a copy of: a Worker is under
// the service worker of its script's directory, not of its page's.
const LOADER = new URL("micro.mjs", document.baseURI).href;
const DEMONSTRATION = 1;

/** sessionStorage: whether the visitor wants the on-screen keyboard. */
const KEYBOARD = "gala-micro-keyboard";

type Machine = {
  state: { frames: number; text: string; running: number; died: string | null };
  press(press: Press): boolean;
  ask(what: number): void;
  stop(): void;
};
type Loader = {
  missingFeatures(): string[];
  download(
    base: string,
    files: { name: string; bytes: number }[],
    progress: (got: number, total: number) => void,
  ): Promise<Uint8Array[]>;
  mount(o: {
    canvas: HTMLCanvasElement;
    module: Uint8Array;
    programs: (Uint8Array | null)[];
    still: boolean;
    first: number;
    on: {
      log(text: string): void;
      text(screen: string): void;
      running(what: number): void;
      died(why: string): void;
      leave(): void;
    };
  }): Machine;
};

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;
const texts = JSON.parse($("micro-text").textContent ?? "{}") as MicroTexts;
const m = texts.messages;
const fill = (s: string, values: Record<string, string>) =>
  s.replace(/\{(\w+)\}/g, (all, k: string) => values[k] ?? all);

const startButton = $<HTMLButtonElement>("start");
const startPanel = $("start-panel");
const progress = $<HTMLProgressElement>("progress");
const status = $("status");
const canvas = $<HTMLCanvasElement>("screen");
const stage = $("whole");
const keyboardPlace = $("keyboard");
const fullToggle = $<HTMLButtonElement>("fulltoggle");
const keysToggle = $<HTMLButtonElement>("keystoggle");
const restart = $<HTMLButtonElement>("restart");
const logPane = $("log");
const logToggle = $<HTMLButtonElement>("logtoggle");
const logCopy = $<HTMLButtonElement>("logcopy");
const choices = [...document.querySelectorAll<HTMLButtonElement>("[data-what]")];

const lines: string[] = [];
function log(text: string) {
  lines.push(text);
  if (lines.length > 4000) lines.splice(0, lines.length - 4000);
  if (!logPane.hidden) showLog();
}
function showLog() {
  logPane.textContent = lines.join("");
  logPane.scrollTop = logPane.scrollHeight;
}
/** A line of the page's own. */
function note(text: string) {
  console.log(`web: ${text}`);
  log(`web: ${text}\n`);
}

function cannot(why: string) {
  startButton.hidden = progress.hidden = true;
  setFull(false);
  status.textContent = `${m.cannot} ${why}`;
  status.classList.add("bad");
  note(`cannot run: ${why}`);
}

let machine: Machine | null = null;
let again: ((what: number) => void) | null = null;
let chosen = DEMONSTRATION;

/** The program the visitor sees marked, and what the page says of it. */
function show(what: number) {
  if (what) chosen = what;
  for (const b of choices) b.setAttribute("aria-pressed", String(Number(b.dataset.what) === what));
  const name = what === DEMONSTRATION ? texts.demonstration : programs[what - 2]?.name;
  status.textContent = what ? fill(m.running, { program: name ?? "" }) : m.ended;
}

async function start() {
  startButton.disabled = true;
  const isolated = await isolate("micro", m, () => (status.textContent = m.isolating));
  if (isolated === false) return;
  if (isolated !== true) return cannot(isolated);
  forget("micro");
  setFull(true);
  try {
    const loader = (await import(/* @vite-ignore */ LOADER)) as Loader;
    const missing = loader.missingFeatures();
    if (missing.length) return cannot(fill(m.missing, { what: missing.join(", ") }));
    const answer = await fetch(`${BUNDLE}manifest.json`, { cache: "no-cache" });
    if (!answer.ok) throw new Error(`manifest.json: ${answer.status}`);
    const manifest = (await answer.json()) as MicroManifest;
    const files = downloads(manifest);
    progress.hidden = false;
    const got = await loader.download(BUNDLE, files, (bytes, total) => {
      progress.max = total;
      progress.value = bytes;
      status.textContent = fill(m.downloading, { got: megabytes(bytes), total: megabytes(total) });
    });
    const file = (name: string) => got[files.findIndex((f) => f.name === name)] ?? null;
    const module = file("gala_micro_web.wasm");
    if (!module) throw new Error("manifest.json lists no module");
    note(`gala micro of commit ${manifest.commit}, ${got.reduce((n, f) => n + f.length, 0)} bytes`);
    status.textContent = m.starting;
    again = (first) => {
      machine?.stop();
      status.classList.remove("bad");
      machine = loader.mount({
        canvas,
        module,
        programs: programs.map((p) => file(p.file)),
        still: matchMedia("(prefers-reduced-motion: reduce)").matches,
        first,
        on: {
          log,
          text: (screen) => ($("text").textContent = screen),
          running: show,
          died(why) {
            // The log and its button are on the page.
            setFull(false);
            status.textContent = fill(m.died, { why });
            status.classList.add("bad");
            log(`web: it stopped: ${why}\n`);
          },
          leave() {
            (choices.find((b) => Number(b.dataset.what) === chosen) ?? restart).focus();
          },
        },
      });
      // For the page's check (check-micro.mjs), and a person's console.
      Object.assign(window, { micro: machine });
    };
    startPanel.hidden = true;
    canvas.hidden = false;
    canvas.tabIndex = 0;
    keysToggle.hidden = false;
    const fingers = matchMedia("(hover: none) and (pointer: coarse)").matches;
    showKeyboard((session(KEYBOARD) ?? (fingers ? "1" : "0")) === "1");
    for (const b of [...choices, restart]) b.disabled = false;
    again(DEMONSTRATION);
    canvas.focus({ preventScroll: true });
  } catch (e) {
    const why = (e as Error).message;
    setFull(false);
    progress.hidden = true;
    startButton.disabled = false;
    status.textContent = fill(m.failed, { why });
    status.classList.add("bad");
    note(`could not start: ${(e as Error).stack ?? e}`);
  }
}

for (const b of choices) {
  b.addEventListener("click", () => {
    const what = Number(b.dataset.what);
    if (machine?.state.died) again?.(what);
    else machine?.ask(what);
    canvas.focus({ preventScroll: true });
  });
}
restart.addEventListener("click", () => {
  again?.(chosen);
  canvas.focus({ preventScroll: true });
});

// The on-screen keyboard: there at once where fingers are all there is, and
// behind a button elsewhere; what the visitor chose holds for the tab.
const keyboard = new Keyboard(keyboardPlace, texts.keys, (press) => machine?.press(press));
for (const [name, down] of [["keydown", true], ["keyup", false]] as const) {
  canvas.addEventListener(name, (e) => keyboard.light(e.code, down));
}
canvas.addEventListener("blur", () => keyboard.dark());
function showKeyboard(on: boolean) {
  keyboardPlace.hidden = !on;
  keyboard.fit();
  stage.classList.toggle("with-keys", on);
  keysToggle.setAttribute("aria-expanded", String(on));
  keysToggle.textContent = on ? texts.hideKeys : texts.showKeys;
}
keysToggle.addEventListener("click", () => {
  const on = keyboardPlace.hidden;
  showKeyboard(on);
  session(KEYBOARD, on ? "1" : "0");
  if (on) stage.scrollIntoView({ block: "nearest" });
});

logToggle.addEventListener("click", () => {
  const open = logPane.hidden;
  logPane.hidden = !open;
  logToggle.setAttribute("aria-expanded", String(open));
  logToggle.textContent = open ? texts.hideLog : texts.showLog;
  if (open) showLog();
});
logCopy.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(lines.join(""));
    logCopy.textContent = texts.copied;
    setTimeout(() => (logCopy.textContent = texts.copyLog), 2000);
  } catch {
    // The browser does not let a page copy: the log is there to select.
    if (logPane.hidden) logToggle.click();
    getSelection()?.selectAllChildren(logPane);
  }
});

// Full screen: the stage over the whole page (`full` in styles.css), which
// every browser can, and the browser's own full screen on top where it has
// one. That needs a press of the visitor's: Start's own, or the next one
// when the page was reloaded for its isolation in between.
function setFull(on: boolean) {
  stage.classList.toggle("full", on);
  document.documentElement.classList.toggle("micro-full", on);
  for (const e of stage.parentElement?.children ?? []) if (e !== stage) (e as HTMLElement).inert = on;
  fullToggle.hidden = !on && !machine;
  fullToggle.textContent = on ? texts.leaveFull : texts.fullScreen;
  if (!on && document.fullscreenElement) void document.exitFullscreen();
}
type Locks = { keyboard?: { lock?(codes: string[]): Promise<void> } };
async function wholeScreen() {
  // Escape is vi's and Edit's, and a browser leaves its full screen by it:
  // only where the page can keep it, or where fingers are all there is.
  const { keyboard: lock } = navigator as Locks;
  const fingers = matchMedia("(hover: none) and (pointer: coarse)").matches;
  if (!document.fullscreenEnabled || document.fullscreenElement || !(fingers || lock?.lock)) return;
  try {
    await stage.requestFullscreen({ navigationUI: "hide" });
    await lock?.lock?.(["Escape"]);
  } catch (e) {
    note(`full screen: ${(e as Error).message}: ${document.fullscreenElement ? "Escape leaves it" : "the window only"}`);
  }
}
// Left by the browser's own way (a phone's Back, Escape held down).
document.addEventListener("fullscreenchange", () => {
  if (!document.fullscreenElement) setFull(false);
});
fullToggle.addEventListener("click", () => {
  const on = !stage.classList.contains("full");
  setFull(on);
  if (on) void wholeScreen();
  if (machine) canvas.focus({ preventScroll: true });
});

startButton.addEventListener("click", () => {
  if (globalThis.crossOriginIsolated) void wholeScreen();
  void start();
});
if (resumed("micro")) {
  const press = (e: Event) => {
    if (e.target === fullToggle) return;
    stage.removeEventListener("pointerup", press);
    if (stage.classList.contains("full")) void wholeScreen();
  };
  stage.addEventListener("pointerup", press);
  void start();
}
else if (!("serviceWorker" in navigator) && !globalThis.crossOriginIsolated) cannot(m.noWorker);
