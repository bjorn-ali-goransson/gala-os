// The remote session page's WebAssembly (web/connect-wasm, the crate
// gala_connect): built for wasm32-unknown-unknown and bound to
// JavaScript by wasm-bindgen into dist/connect/pkg/ (gala_connect.js and
// gala_connect_bg.wasm), where src/connect.ts loads it from. Run by
// `npm run build` after `vite build`. It needs Rust with the
// wasm32-unknown-unknown target and wasm-bindgen's CLI of the crate's
// pinned version (`WASM_BINDGEN`, else `wasm-bindgen` on the PATH);
// website.yml installs both. A build without them fails here, naming
// what is missing: the page without its module would be a page that
// cannot connect.
import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, statSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const crate = resolve(here, "connect-wasm");
const targetDir = process.env.CONNECT_TARGET_DIR ?? resolve(crate, "target");
const out = resolve(here, "dist/connect/pkg");
const wanted = /wasm-bindgen = "=([0-9.]+)"/.exec(readFileSync(resolve(crate, "Cargo.toml"), "utf8"))?.[1];
const bindgen = process.env.WASM_BINDGEN ?? "wasm-bindgen";

function run(cmd, args, opts = {}) {
  try {
    return execFileSync(cmd, args, { stdio: ["ignore", "pipe", "inherit"], ...opts })?.toString() ?? "";
  } catch (e) {
    if (e.code === "ENOENT") throw new Error(`build-connect: ${cmd} is not installed (${hint(cmd)})`);
    throw new Error(`build-connect: ${cmd} ${args.join(" ")} failed`);
  }
}

function hint(cmd) {
  return cmd === "cargo"
    ? "Rust, with `rustup target add wasm32-unknown-unknown`"
    : `wasm-bindgen's CLI ${wanted}: its release from github.com/wasm-bindgen/wasm-bindgen, or set WASM_BINDGEN`;
}

const version = run(bindgen, ["--version"]).trim();
if (!version.endsWith(` ${wanted}`)) {
  throw new Error(`build-connect: ${bindgen} is ${version}; the crate pins wasm-bindgen ${wanted} and the two must match`);
}
run("cargo", ["build", "--release", "--locked", "--target", "wasm32-unknown-unknown", "--target-dir", targetDir], {
  cwd: crate,
  stdio: ["ignore", "inherit", "inherit"],
});
const wasm = resolve(targetDir, "wasm32-unknown-unknown/release/gala_connect.wasm");
if (!existsSync(wasm)) throw new Error(`build-connect: cargo made no ${wasm}`);
mkdirSync(out, { recursive: true });
run(bindgen, ["--target", "web", "--no-typescript", "--out-dir", out, "--out-name", "gala_connect", wasm]);
const bytes = statSync(resolve(out, "gala_connect_bg.wasm")).size;
console.log(`build-connect: dist/connect/pkg/gala_connect_bg.wasm (${bytes} bytes) and its bindings (${version})`);
