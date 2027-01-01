// The page head's texts per language, written into each page's copy of
// index.html by prerender.mjs (title, descriptions, the address and its
// alternates). English is index.html's own; the Arabic comes from ar.ts
// like the page's.
import { connectPath, microPath, pagePath, translate, tryPath, type Lang } from "./i18n";
import { connect } from "./content";

const SITE = "https://gala-os.com";

export type Head = {
  lang: Lang;
  dir: "ltr" | "rtl";
  url: string;
  title: string;
  description: string;
  shortDescription: string;
  imageAlt: string;
  /** Every language's address, for hreflang. */
  alternates: { lang: Lang; url: string }[];
};

export function head(lang: Lang): Head {
  const t = (s: string) => translate(lang, s);
  return {
    lang,
    dir: lang === "ar" ? "rtl" : "ltr",
    url: SITE + pagePath[lang],
    title: t("gala — a Rust kernel that runs Windows programs"),
    description: t(
      "gala is a from-scratch x86_64 operating system kernel in Rust that runs unmodified Windows programs on its own clean-room system DLLs, with a Linux personality on the same core.",
    ),
    shortDescription: t(
      "A from-scratch x86_64 kernel in Rust. Unmodified Windows programs, clean-room system DLLs, a Linux personality on the same core.",
    ),
    imageAlt: t("gala's desktop with the start menu open: pinned Windows apps, and Ubuntu under Linux distributions."),
    alternates: (["en", "ar"] as Lang[]).map((l) => ({ lang: l, url: SITE + pagePath[l] })),
  };
}

/** The "gala in your browser" page's head (Try.tsx), per language. */
export function tryHead(lang: Lang): Head {
  const t = (s: string) => translate(lang, s);
  return {
    lang,
    dir: lang === "ar" ? "rtl" : "ltr",
    url: SITE + tryPath[lang],
    title: t("gala in your browser"),
    description: t(
      "The gala kernel compiled to WebAssembly, running in a browser tab: its desktop on a canvas and real 64-bit Windows programs on its start menu, interpreted. Nothing to install.",
    ),
    shortDescription: t(
      "The real gala kernel in a browser tab, compiled to WebAssembly, running real Windows programs.",
    ),
    imageAlt: t("gala's desktop with the start menu open: pinned Windows apps, and Ubuntu under Linux distributions."),
    alternates: (["en", "ar"] as Lang[]).map((l) => ({ lang: l, url: SITE + tryPath[l] })),
  };
}

/** The head of gala micro's page (Micro.tsx), per language. */
export function microHead(lang: Lang): Head {
  const t = (s: string) => translate(lang, s);
  return {
    lang,
    dir: lang === "ar" ? "rtl" : "ltr",
    url: SITE + microPath[lang],
    title: t("gala micro in your browser"),
    description: t(
      "gala micro, the kernel that runs Windows and Linux programs on a $7 chip, compiled for the browser: use Microsoft Edit and play Mines in the 416 KB of RAM the chip has for them.",
    ),
    shortDescription: t("The kernel for a $7 chip, in a browser tab: Microsoft Edit and Mines in 416 KB of RAM."),
    imageAlt: t("Microsoft Edit on gala micro's monitor, with the free RAM on the last row."),
    alternates: (["en", "ar"] as Lang[]).map((l) => ({ lang: l, url: SITE + microPath[l] })),
  };
}

/** The remote session page's head (Connect.tsx), per language. */
export function connectHead(lang: Lang): Head {
  const t = (s: string) => translate(lang, s);
  return {
    lang,
    dir: lang === "ar" ? "rtl" : "ltr",
    url: SITE + connectPath[lang],
    title: t(connect.title),
    description: t(connect.description),
    shortDescription: t(connect.description),
    imageAlt: t("gala's desktop with the start menu open: pinned Windows apps, and Ubuntu under Linux distributions."),
    alternates: (["en", "ar"] as Lang[]).map((l) => ({ lang: l, url: SITE + connectPath[l] })),
  };
}
