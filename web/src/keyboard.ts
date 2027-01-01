// The on-screen keyboard of gala micro's page (micro.ts): one that has every
// key of a US keyboard, which a phone's own has not. In a wide place it is a
// compact PC keyboard; in a narrow one, letters, with numbers and function
// keys on two more layers.
//
// It never takes the focus from the screen when a finger or the mouse
// presses it, so no other keyboard opens. Several fingers can press at
// once, and a key held repeats. Shift, Ctrl and Alt hold for the next key, a
// second press locks them, a third lets go; held down, they are what they
// are on any keyboard. Whoever comes by Tab moves between the keys by the
// arrows and presses with Enter or the space bar.

export type Press = { key: string; code: string; shiftKey: boolean; ctrlKey: boolean; altKey: boolean };

/** What the keys without a letter are called, in the page's language. */
export type KeyNames = Record<string, string>;

type Mod = "Shift" | "Control" | "Alt";
type Layer = "letters" | "numbers" | "functions";
type Key = {
  /** KeyboardEvent.code, which finds the key when a real one is pressed. */
  code: string;
  /** KeyboardEvent.key, and with Shift. */
  key: string;
  shift?: string;
  /** Width in quarters of a letter's. */
  w: number;
  mod?: Mod;
  layer?: Layer;
};

const SHIFTED: Record<string, string> = {
  "`": "~", "1": "!", "2": "@", "3": "#", "4": "$", "5": "%", "6": "^", "7": "&", "8": "*", "9": "(", "0": ")",
  "-": "_", "=": "+", "[": "{", "]": "}", "\\": "|", ";": ":", "'": '"', ",": "<", ".": ">", "/": "?",
};
const CODES: Record<string, string> = {
  "`": "Backquote", "-": "Minus", "=": "Equal", "[": "BracketLeft", "]": "BracketRight", "\\": "Backslash",
  ";": "Semicolon", "'": "Quote", ",": "Comma", ".": "Period", "/": "Slash",
};
const letters = (text: string): Key[] =>
  [...text].map((c) =>
    /[a-z]/.test(c)
      ? { code: `Key${c.toUpperCase()}`, key: c, shift: c.toUpperCase(), w: 4 }
      : { code: CODES[c] ?? `Digit${c}`, key: c, shift: SHIFTED[c], w: 4 },
  );
/** A key named as its code. */
const named = (key: string, w = 4): Key => ({ code: key, key, w });
const functions = (from: number, to: number, w = 4): Key[] =>
  Array.from({ length: to - from + 1 }, (_, n) => named(`F${from + n}`, w));
const mod = (code: string, mod: Mod, w: number): Key => ({ code, key: mod, mod, w });
const layer = (to: Layer, w = 6): Key => ({ code: `to-${to}`, key: "", layer: to, w });
const space = (w: number): Key => ({ code: "Space", key: " ", w });
const LEFT_DOWN_RIGHT = [named("ArrowLeft"), named("ArrowDown"), named("ArrowRight")];

/** Quarters in a row. */
const WIDE = 60;
const NARROW = 40;

const wide: Key[][] = [
  [named("Escape"), ...functions(1, 12), named("Insert"), named("Delete")],
  [...letters("`1234567890-="), named("Backspace", 8)],
  [named("Tab", 6), ...letters("qwertyuiop[]"), { ...letters("\\")[0], w: 6 }],
  [mod("ControlLeft", "Control", 7), ...letters("asdfghjkl;'"), named("Enter", 9)],
  [mod("ShiftLeft", "Shift", 8), ...letters("zxcvbnm,./"), mod("ShiftRight", "Shift", 4), named("ArrowUp"), named("PageUp")],
  [mod("AltLeft", "Alt", 8), space(28), named("Home"), named("End"), named("PageDown"), ...LEFT_DOWN_RIGHT],
];

/** Below every layer: what goes with other keys, and the arrows. */
const always = (to: Layer): Key[][] => [
  [named("Escape", 6), named("Tab", 6), mod("ControlLeft", "Control", 6), mod("AltLeft", "Alt", 6), named("Enter", 8), named("ArrowUp"), ...letters("/")],
  [layer(to), ...letters(","), space(14), ...letters("."), ...LEFT_DOWN_RIGHT],
];
const narrow: Record<Layer, Key[][]> = {
  letters: [
    letters("qwertyuiop"),
    letters("asdfghjkl"),
    [mod("ShiftLeft", "Shift", 6), ...letters("zxcvbnm"), named("Backspace", 6)],
    ...always("numbers"),
  ],
  numbers: [
    letters("1234567890"),
    letters("`-=[]\\;'"),
    [mod("ShiftLeft", "Shift", 6), layer("functions", 28), named("Backspace", 6)],
    ...always("letters"),
  ],
  functions: [
    functions(1, 8, 5),
    [...functions(9, 12, 5), named("Insert", 5), named("Delete", 5), layer("numbers", 10)],
    [mod("ShiftLeft", "Shift", 6), ...["Home", "End", "PageUp", "PageDown"].map((k) => named(k, 7)), named("Backspace", 6)],
    ...always("letters"),
  ],
};

const CAPS: Record<string, string> = {
  Escape: "Esc", Control: "Ctrl", Insert: "Ins", Delete: "Del", PageUp: "PgUp", PageDown: "PgDn", " ": "",
  "to-letters": "ABC", "to-numbers": "123", "to-functions": "F1–F12, Home, PgUp …",
};
/** Drawn, as the characters for them look different everywhere. */
const ICONS: Record<string, string> = {
  ArrowLeft: "M19 12H5m6-6-6 6 6 6",
  ArrowRight: "M5 12h14m-6-6 6 6-6 6",
  ArrowUp: "M12 19V5m-6 6 6-6 6 6",
  ArrowDown: "M12 5v14m-6-6 6 6 6-6",
  Backspace: "M9 6h11v12H9l-6-6zm3.5 3.5 4 5m0-5-4 5",
  Enter: "M19 6v7H5m5-5-5 5 5 5",
  Shift: "M12 4l8 8h-4v7H8v-7H4z",
  Tab: "M4 12h13m-5-5 5 5-5 5M20 6v12",
};

const HOLD = 450; // ms, then a key repeats
const REPEAT = 55;

export class Keyboard {
  private layer: Layer = "letters";
  private isWide = false;
  private keys = new Map<HTMLButtonElement, Key>();
  /** 0 off, 1 for the next key, 2 locked; how it was when pressed, if it is. */
  private mods: Record<Mod, { mode: number; down: number; used: boolean }> = {
    Shift: { mode: 0, down: 0, used: false },
    Control: { mode: 0, down: 0, used: false },
    Alt: { mode: 0, down: 0, used: false },
  };
  /** The fingers on it: which key, and what ends its repeating. */
  private fingers = new Map<number, { button: HTMLButtonElement; key: Key; timer: number }>();
  /** A press by pointer is followed by a click, which is no other press; it
   * may come to another key, if the press changed the layer. */
  private pressed = false;

  constructor(
    private place: HTMLElement,
    private names: KeyNames,
    private press: (press: Press) => void,
  ) {
    const button = (e: Event) => (e.target as HTMLElement).closest("button");
    // The focus stays where it is.
    place.addEventListener("mousedown", (e) => e.preventDefault());
    place.addEventListener("contextmenu", (e) => e.preventDefault());
    place.addEventListener("pointerdown", (e) => {
      const b = button(e);
      const key = b && this.keys.get(b);
      if (!b || !key || e.button !== 0) return;
      // Or the browser gives the pointer to this key until it is let go.
      if (b.hasPointerCapture(e.pointerId)) b.releasePointerCapture(e.pointerId);
      this.pressed = true;
      this.down(e.pointerId, b, key);
    });
    for (const end of ["pointerup", "pointercancel"]) {
      window.addEventListener(end, (e) => this.up((e as PointerEvent).pointerId));
    }
    // By Enter, the space bar, or a screen reader.
    place.addEventListener("click", (e) => {
      const b = button(e);
      const key = b && this.keys.get(b);
      const done = this.pressed;
      this.pressed = false;
      if (!b || !key || done) return;
      this.down(-1, b, key);
      this.up(-1);
    });
    place.addEventListener("keydown", (e) => {
      this.pressed = false;
      this.move(e);
    });
    place.addEventListener("focusin", (e) => this.only(button(e)));
    new ResizeObserver(() => requestAnimationFrame(() => this.fit())).observe(place);
  }

  /** A real key went down or up. */
  light(code: string, down: boolean) {
    for (const [b, key] of this.keys) if (key.code === code) b.classList.toggle("down", down);
  }
  /** None is down any more. */
  dark() {
    for (const b of this.keys.keys()) b.classList.remove("down");
  }

  /** Draws the layout that the place has the width for. */
  fit() {
    const wide = this.place.clientWidth >= 560;
    if (!this.place.clientWidth || (wide === this.isWide && this.keys.size)) return;
    this.isWide = wide;
    this.draw();
  }

  private draw() {
    const focused = this.keys.get(document.activeElement as HTMLButtonElement)?.code;
    this.keys.clear();
    const rows = (this.isWide ? wide : narrow[this.layer]).map((row) => {
      const div = document.createElement("div");
      div.className = "kb-row";
      div.style.setProperty("--quarters", String(this.isWide ? WIDE : NARROW));
      let first = true;
      for (const key of row) {
        const b = document.createElement("button");
        b.type = "button";
        b.tabIndex = -1;
        b.dataset.code = key.code;
        // Nine letters in a row for ten: from half a key on.
        const sum = row.reduce((n, k) => n + k.w, 0);
        const from = first ? `${1 + ((this.isWide ? WIDE : NARROW) - sum) / 2} / ` : "";
        b.style.gridColumn = `${from}span ${key.w}`;
        if (key.mod || key.layer || key.key.length > 1) b.className = "kb-other";
        b.append(document.createElement("span"));
        this.keys.set(b, key);
        div.append(b);
        first = false;
      }
      return div;
    });
    this.place.replaceChildren(...rows);
    this.place.classList.toggle("kb-wide", this.isWide);
    this.show();
    const again = [...this.keys].find(([, k]) => k.code === focused)?.[0];
    if (again) again.focus({ preventScroll: true });
    else if (focused) this.keys.keys().next().value?.focus({ preventScroll: true });
    this.only(again ?? null);
  }

  /** The caps, as Shift has them now, and which keys hold. */
  private show() {
    const shifted = this.on("Shift");
    for (const [b, key] of this.keys) {
      const cap = b.firstElementChild as HTMLElement;
      const name = key.layer ? key.code : key.key;
      const text = shifted && key.shift ? key.shift : (CAPS[name] ?? key.key);
      const icon = ICONS[name];
      if (icon) {
        if (!cap.firstElementChild) {
          cap.innerHTML = `<svg viewBox="0 0 24 24" aria-hidden="true"><path d="${icon}"/></svg>`;
        }
      } else if (this.isWide && key.shift && !/[a-z]/.test(key.key)) {
        // Both, the one above the other.
        cap.innerHTML = "<small></small><b></b>";
        cap.firstElementChild!.textContent = key.shift;
        cap.lastElementChild!.textContent = key.key;
        cap.classList.toggle("kb-shifted", shifted);
      } else {
        cap.textContent = text;
      }
      let label = this.names[name] ?? text;
      if (key.mod) {
        const { mode, down } = this.mods[key.mod];
        b.setAttribute("aria-pressed", String(mode > 0 || down > 0));
        b.classList.toggle("locked", mode === 2);
        if (mode === 2) label = `${label}, ${this.names.locked}`;
      }
      b.setAttribute("aria-label", label);
    }
  }

  private on(mod: Mod) {
    return this.mods[mod].mode > 0 || this.mods[mod].down > 0;
  }

  private down(finger: number, button: HTMLButtonElement, key: Key) {
    this.up(finger);
    button.classList.add("down");
    const hold = { button, key, timer: 0 };
    this.fingers.set(finger, hold);
    if (key.mod) {
      const mod = this.mods[key.mod];
      if (!mod.down++) mod.used = false;
      this.show();
    } else if (!key.layer) {
      this.send(key);
      const again = () => {
        this.send(key);
        hold.timer = window.setTimeout(again, REPEAT);
      };
      if (finger >= 0) hold.timer = window.setTimeout(again, HOLD);
    }
  }

  private up(finger: number) {
    const hold = this.fingers.get(finger);
    if (!hold) return;
    this.fingers.delete(finger);
    clearTimeout(hold.timer);
    hold.button.classList.remove("down");
    const { mod: name, layer } = hold.key;
    if (name) {
      const mod = this.mods[name];
      mod.down--;
      // Held down for other keys, it was no press of its own.
      if (!mod.used) mod.mode = (mod.mode + 1) % 3;
      else if (mod.mode === 1) mod.mode = 0;
      this.show();
    } else if (layer) {
      this.layer = layer;
      this.draw();
    }
  }

  private send(key: Key) {
    const [shiftKey, ctrlKey, altKey] = [this.on("Shift"), this.on("Control"), this.on("Alt")];
    this.press({ key: (shiftKey && key.shift) || key.key, code: key.code, shiftKey, ctrlKey, altKey });
    for (const mod of Object.values(this.mods)) {
      if (mod.down) mod.used = true;
      else if (mod.mode === 1) mod.mode = 0;
    }
    this.show();
  }

  /** One key alone is a stop of Tab's: this one, or the first. */
  private only(button: HTMLButtonElement | null) {
    const stop = button && this.keys.has(button) ? button : this.keys.keys().next().value;
    for (const b of this.keys.keys()) b.tabIndex = b === stop ? 0 : -1;
  }

  /** The arrows, for whoever came by Tab: to the key that lies there. */
  private move(e: KeyboardEvent) {
    const steps: Record<string, [number, number]> = {
      ArrowLeft: [-1, 0], ArrowRight: [1, 0], ArrowUp: [0, -1], ArrowDown: [0, 1],
    };
    const step = steps[e.key];
    const from = document.activeElement as HTMLButtonElement;
    if (!step || !this.keys.has(from)) return;
    e.preventDefault();
    const rows = [...this.place.children].map((r) => [...r.children] as HTMLButtonElement[]);
    const at = rows.findIndex((r) => r.includes(from));
    const row = rows[at + step[1]];
    if (!row) return;
    if (step[0]) return row[row.indexOf(from) + step[0]]?.focus();
    const { left, width } = from.getBoundingClientRect();
    const far = (b: HTMLButtonElement) => {
      const r = b.getBoundingClientRect();
      return Math.abs(r.left + r.width / 2 - left - width / 2);
    };
    row.reduce((a, b) => (far(b) < far(a) ? b : a)).focus();
  }
}
