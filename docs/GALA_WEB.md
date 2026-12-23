# gala in WebAssembly

The kernel's NT layer and its desktop, built for WebAssembly and run in
Node or a browser tab (ROADMAP WA). The design is ARCHITECTURE "The web
platform"; this document is the working reference: the commands, the
files, the JavaScript side and what a failure leaves behind.

Status: milestones 1 and 3 done, 2 and 4 under way, 5 done on its
branch (live on gala-os.com/try/ once merged and published). The desktop
boots, is drawn on a canvas and takes the page's pointer, keys and wheel;
programs run, their hot x86-64 code translated to WebAssembly and the
rest in the interpreter (ARCHITECTURE "The translator to WebAssembly",
"The x86-64 interpreter"), their files from the page's bundle: hello.exe and
116 of gala-um's test programs pass as wasm scenarios
(`wasm_<program>`; busybox-w32's `busybox` among them); GUI programs show their windows on the canvas
(`wasm_gui_test`: gui_test_headless's screen check) and start from the
desktop (`wasm_launch`: the start menu's tiles, Win+E: gui_test, File
Explorer, Task Manager; `wasm_cmd`: the Command Prompt's tile and
commands typed at gala's cmd.exe in its console window;
`wasm_busybox_cmd`: busybox-w32's commands typed there, "The page's
Command Prompt"); Linux programs
run through the same interpreter ("Linux programs": 71 of them as
`wasm_lx_*` scenarios, forks included); the website publishes the page
("The published page").

## Commands

| Command | What it does |
|---|---|
| `cargo xtask wasm` | builds the module: `target/wasm/wasm32-unknown-unknown/wasm/gala_wasm.wasm` |
| `cargo xtask wasm-test [filter]` | builds it and runs `wasm::WASM_SCENARIOS` in Node (`cargo xtask test` runs it too, `--no-wasm` leaves it out); without a filter, the translator's own tests first (`cargo test -p x64wasm --release`, in Node), then `wasm/js/memory-check.mjs` ("Threads") and `wasm/js/x64wasm-check.mjs` (compiling off the thread) |
| `cargo xtask wasm-test --x64wasm=<off\|on\|diff> [filter]` | the same with the translator in that mode (`x64wasm=` added to each command line that names none) |
| `cargo xtask wasm-serve [--port N]` | builds it and serves the page on `http://127.0.0.1:8080/` (cross-origin isolated), with the page's packages and a `manifest.json` listing them, which the start menu offers as tiles ("Web server (Nginx)": "Packages") |
| `cargo xtask wasm-serve --run=<program>.exe[,...]` | the same with those programs in the page's bundle (`/bundle.bin`, always served: the start menu's programs); the URL it prints runs them (`run=` in `?cmdline=`) |
| `cargo xtask wasm-serve --check` | the same in Playwright's Chromium: the desktop drawn, the start menu from the Windows key, closed by a click, its File Explorer tile starting explorer.exe from the bundle and its window painted, `run=hello.exe` (or `--run=`) ending with status 0, then the start menu's "Web server (Nginx)" clicked on a page that booted without it ("Packages"), and once "Open gala's web server" shows, Nginx's page (and its rewrite, `/old`) opened in a second tab through the bridge; prints the live time, the window's time, the copy cost, Workers, memory, the package's time to serving and the bridged page's time |
| `cargo xtask wasm-page <dir>` | the page bundle the website publishes ("The published page"): the module, the start menu's programs (`bundle.bin`), the packages a visitor can ask for (`PAGE_PACKAGES`: `nginx.bin`), the loader (`PAGE_LOADER`: `gala.mjs`, `worker.mjs`, `x64wasm.mjs`, `x64wasm-compile.mjs`, `http.mjs`, `bridge.mjs`, `package.mjs`, `page.mjs`, and the service worker's `bridge-sw.js`) and `manifest.json` (commit, build date, each file's size and SHA-256, the packages); prints what the page downloads at Start and what the packages add |
| `node wasm/js/node-run.mjs --bundle=<file> <module> "run=<program>.exe"` | one program in Node (wasm-test's bundles are `target/wasm/<scenario>.bundle.bin`); exits with the program's status (its low byte, 1 when that is 0 and the status is not) |
| `node wasm/js/node-run.mjs --bundle=<file> <module> "lxrun=/lx/hello_test lxargs=... lxenv=..."` | one Linux program in Node ("Linux programs"); exits with its exit code |
| `node wasm/js/node-run.mjs --bundle=<file> <module> "start=nginx.exe start_args=..."` | programs started at boot, the boot user's, beside `run=` or alone (`start=a.exe,b.exe`, `start_args=` percent-encoded, the same for each; each found on C:\ first, then anywhere in the bundle); with stdin's commands (`bridge GET 80 /`: "The bridge") |
| `node wasm/js/node-run.mjs --bundle=<file> --packages=<dir> <module> ...` | with the packages of `<dir>` (`wasm-page`'s, or wasm-test's `target/wasm/<scenario>.packages`: the files and the `manifest.json` that lists them) served on 127.0.0.1 as the page's directory serves them and offered to gala as the page offers them (`packages=`), the kernel's requests served as the page serves them ("Packages") |

Needs Node 24 or later, for JSPI (`XTASK_NODE` names another binary;
CI pins 24.24.0) and, for
`--check`, Playwright where Node's `require` finds it (a global install,
`NODE_PATH`). The page's command line is `?cmdline=` (default
`presenter=test`); `wallpaper=`, `presenter=` and the kernel's other
options apply as at a kernel's boot where the platform has them;
`x64wasm=off|on|diff` is the web's own (the translator; `on` by
default), and so are `x64wasm_order=plain|atomic` (translated code's
memory accesses: the page adds `plain` on a host it knows is x86-64,
`atomic` elsewhere, and logs `web: page: the host is ...`; ARCHITECTURE
"The translator to WebAssembly", memory ordering),
`x64wasm_compile=worker|thread` (with Workers as CPUs, modules compiled
off the thread in a compile Worker, the default, or on it) and
`x64wasm_blocks=on` (a measurement: how many of the blocks translated
run); `cpus=N` (1 to 64)
sets gala's processors, the count programs see and the most program
threads that run at once (the host's count by default; the wasm
scenarios use 2: ARCHITECTURE "Processors"). `trace` puts every system
call on the log (`trace:` lines, NT's and Linux's), as the kernel's flag
and gala-um's `--trace`.

The build is xtask's alone (`wasm::build`): `cargo build -p gala_wasm
--target wasm32-unknown-unknown --profile wasm
-Zbuild-std=std,panic_abort`, in `target/wasm`, with the code
generation and link flags of `wasm::wasm_rustflags` (atomics, an
imported shared memory of at most 1 GiB, the stack pointer and the
thread-local storage's symbols exported, the function table exported
and growable for the translator's modules). `-Zbuild-std` takes
`RUSTC_BOOTSTRAP=1` on the pinned stable toolchain, set there and
nowhere else: a named stopgap (ROADMAP "Known issues and stopgaps").
The toolchain file lists the `wasm32-unknown-unknown` target and the
`rust-src` component it needs. A clean build takes about a minute and
`target/wasm` about 470 MB.

## Files

- `kernel/src/web/`: the platform (`--features web`, wasm32 only):
  `mod.rs` (`Web`, `nt::platform`'s traits, the boot), `threads.rs`,
  `memory.rs`, `block.rs` (the web block), `js.rs` (the imports),
  `entry.rs` (user mode through the interpreter), `jit.rs` (the
  translator's dispatcher, its caches and diff mode), `bundle.rs` (the
  page's files, `run=`, `lxrun=`, the packages installed while gala
  runs), `line.rs` (the console's line discipline).
- `kernel/src/arch/wasm/`: the architecture without a processor: what
  needs one panics naming it (`wasm: <what> has no WebAssembly
  counterpart`).
- `wasm/src/lib.rs`: the module's exports (`gala_boot`,
  `gala_thread_start`, `gala_boot_tls`, `gala_memory_end`) and its global allocator.
- `wasm/js/gala.mjs`: the page's side, for Node and the browser: the
  shared memory, the Workers (one per processor for program threads
  where the page has JSPI, else one per thread; one per helper
  thread), the web block (frame,
  input ring, control requests), DOM key codes to scan codes.
- `wasm/js/worker.mjs`: one kernel thread, or a processor's program
  threads (`cpuLoop`): the instance, the stacks and storage, the
  imports.
- `wasm/js/x64wasm.mjs`: the translator's Worker side: a module's
  bytes compiled, warmed (each function called once, which is when V8
  compiles it) and instantiated on the shared memory, its `run` put
  in the kernel's function table (`gala_jit_bind`), dropped modules'
  slots freed (`gala_jit_drop`); with Workers as CPUs the compile and
  the warming are a compile Worker's (`wasm/js/x64wasm-compile.mjs`,
  one per processor's Worker), the module posted back and taken while
  the thread suspends in `gala_jit_receive`.
- `wasm/js/x64wasm-check.mjs`: compiling off the thread, the Worker
  side driven as the kernel drives it with a real compile Worker
  (wasm-test runs it).
- `kernel/x64wasm/`: the translator (x86-64 region to a WebAssembly
  module), safe and `no_std`; its tests run modules in Node.
- `kernel/src/web/http.rs` and `wasm/js/http.mjs`: HTTP carried by
  the host ("HTTP"); `wasm/js/test-server.mjs` the test's HTTP server.
- `kernel/src/web/bridge.rs`, `kernel/src/net/http1.rs`,
  `wasm/js/bridge.mjs` and `wasm/js/bridge-sw.js`: the bridge from the
  visitor's browser to gala's own servers ("The bridge").
- `wasm/js/node-run.mjs`: wasm-test's driver (Node).
- `wasm/js/memory-check.mjs`: the shared memory as newly made Workers
  see it while another grows it, joined and not (wasm-test runs it;
  "Threads").
- `wasm/js/package.mjs`: the page's packages ("Packages"):
  `packagesWord` (what the manifest offers, on the boot's command
  line), `servePackages` (the kernel's requests, from the start menu's
  tiles: each fetched, its size and SHA-256 checked against the
  manifest, handed to the kernel, once a visit, the kernel told where
  it is), `fetchBytes` with progress, `sha256Hex`; node-run and both
  pages use it. `kernel/src/web/packages.rs` is the kernel's side.
- `wasm/js/page.mjs`: what a page that shows the desktop does
  (`mount`: the kernel started, the frame copied to the canvas, the
  canvas's input brought to the kernel, `window.gala`; `fetchBytes`
  with progress; `missingFeatures`), shared by wasm-serve's page and
  the published one.
- `wasm/js/index.html`: wasm-serve's page; `browser-check.mjs` its
  check, whose checks of the desktop are `desktop-check.mjs`'s (shared
  with the website's check of the published page).

## The published page

"gala in your browser", gala-os.com/try/ (and /ar/try/): the website's
page (`web/try/index.html`, `web/src/Try.tsx` its markup, `web/src/try.ts`
its script) around this directory's loader. How the two pipelines hand
it over (WORKFLOW "The website"):

1. `cargo xtask wasm-page <dir>` writes the page bundle: `gala_wasm.wasm`
   (4.5 MiB), `bundle.bin` (the start menu's programs and busybox-w32,
   PAGE_PROGRAMS, 5.5 MiB; nothing run at boot), `nginx.bin` (the Nginx
   package, 7.4 MiB, 2.9 MB gzipped, fetched only when the visitor asks
   for it: "Packages"), the loader (`gala.mjs`,
   `worker.mjs`, `page.mjs` and the rest of PAGE_LOADER), busybox-w32's
   corresponding source, its license, Nginx's license
   (`nginx-LICENSE.txt`, out of the release archive build.sh pins), the
   license texts of zlib, PCRE2 and OpenSSL built into nginx.exe
   (`zlib-LICENSE.txt`, `pcre2-LICENCE.txt`, `openssl-LICENSE.txt`) and
   `licenses.txt`, the notice the page links to ("The page's Command
   Prompt"; 3.6 MiB, not downloaded to run the page), and
   `manifest.json`: format 1, the commit, whether the tree had changes
   (`dirty`), the build's date, the boot's command line, the programs,
   each file's size and SHA-256, and `packages` (each package's name,
   title, file, size, SHA-256, file count and the program it starts;
   its file is among `files` too).
2. images.yml's `page` job builds it nightly from main's latest green
   commit (none when the published one is that commit's already) and
   uploads it to the R2 bucket's `web/latest/`
   (https://updates.gala-os.com/web/latest/), manifest.json last, then
   reads the public copy back as the website does.
3. The website's build (`web/fetch-page.mjs`, in `npm run build`) takes
   it from there (`GALA_PAGE_URL`), or from a local directory
   (`GALA_PAGE_DIR`), checks every file against the manifest (and that
   each package's file is among them, as the package lists it) and puts
   it in `dist/try/`; the page reads the manifest for the download's
   progress (its commit is in the log). website.yml's nightly schedule rebuilds the site when the
   published bundle's commit is not the live page's.

The page downloads nothing large until Start is pressed, and at Start
only the module and `bundle.bin` (10.0 MiB): a package waits until the
visitor asks for it. Start, on a
page that is not cross-origin isolated, registers `coi-sw.js` (scope:
the page's own directory) and reloads once; the service worker gives
the page's same-origin responses `Cross-Origin-Opener-Policy:
same-origin`, `Cross-Origin-Embedder-Policy: require-corp` and
`Cross-Origin-Resource-Policy: same-origin`, and leaves cross-origin
requests alone (the analytics tag is loaded with CORS, which
require-corp accepts). Back isolated, the page starts on its own,
downloads the module and the programs with progress (`fetchBytes`), and
calls `mount`. Where it cannot run, it says which piece is missing
(`missingFeatures`: SharedArrayBuffer, Atomics.wait, Workers, a shared
memory, isolation; no service workers; a page still not isolated after
the reload) instead of failing silently. The page is the whole window:
before Start, one button in its middle and a line of text; then gala's
desktop fills the window at the window's size (`presenter_size=WxH` on
the kernel's command line, no smaller than 1024x640: a smaller window
gets the same shape, scaled down), keeping the frame's shape if the
window changes later (the desktop is not resized while it runs; a
kernel that does not take `presenter_size=` draws 1280x800, and the
canvas takes that shape). Once the desktop is live the page says
nothing over it. Keys reach the kernel while the canvas has the focus
(no outline marks it) or the device's keyboard's field has it (below);
a bar that waits above the top edge, coming down under the pointer or
the keyboard's focus, sends the Windows key, which browsers and systems
tend to keep, and holds the kernel's log behind a toggle (the state
dump writes to it).

### The device's keyboard

A phone's or tablet's keyboard comes up only for a text field with the
focus, so `mount` keeps an invisible one (a textarea, 16 px so that
Safari does not zoom to it, in view so that no browser scrolls to it).
It takes the focus while the web block's text-input word (14) is 1 and
the last pointer on the canvas was a finger or a pen; the canvas takes
it back when the word is 0, which hides the keyboard. The word is the
desktop's: 1 while the start menu is open (its search takes typing) or
the active window's focus takes typed text (ARCHITECTURE "Where typed
text goes": an edit control, a console window). The frame loop follows
it; a tap's `pointerup` also does, inside the gesture, which is the only
moment Safari shows a keyboard for: on Safari a window that takes text
after a tap (the Command Prompt starting) brings the keyboard at the
next tap on it, where Chrome brings it at once. A tap while the
keyboard shows keeps the focus in the field. A field of the page's own
(the CORS proxy's address) keeps a focus the person gave it.

Soft keyboards send no key codes for text, and compose words as they
go, so what arrives is the field's text changing: each change is typed
as the keys of a US keyboard (`keyOf`: Shift for capitals and shifted
symbols, Enter for a new line), and what it took back as Backspace.
The field always holds one space, because a field with nothing in it
sends no change for Backspace. A key a keyboard does send as a key (a
hardware keyboard, a soft keyboard's Enter or arrows, by `code` or else
by `key`) goes as on the canvas, and not as text too. A character no
key of gala's keyboard makes is dropped, with a log line the first time.

Checks: `npm run check-try` in `web/` (website.yml runs it) serves the
built `dist/` without COOP/COEP, as Pages does, and in Playwright's
Chromium presses Start, sees the page come back isolated under its
service worker, the desktop go live and File Explorer start from its
tile (`desktop-check.mjs`, wasm-serve --check's checks), the analytics
tag load, the start menu's "Web server (Nginx)" tile fetch the package and
Nginx's page open in a second tab through the bridge (skipped, saying
so, for a page bundle that offers no package), the home page stay
outside the worker, and the Arabic page
isolated by its own copy and live, and that the page says nothing over
the live desktop. `cargo xtask wasm-serve --check` (browser-check.mjs)
runs the same desktop checks on the repository's own build, then the
device's keyboard on an emulated touch screen: a tap on the start button
brings the field the focus, text typed into it as a soft keyboard types
(Playwright's `insertText`) searches the menu and starts the Command
Prompt, whose window keeps the keyboard up; an `echo` with capitals and
shifted symbols prints as typed, a word with a Backspace ends cmd, and a
tap on the window's close button gives the canvas the focus back. The
published page is not checked for it: its bundle can be older than the
site.

## HTTP

WinHTTP's and WinINet's requests are the page's `fetch` (ARCHITECTURE
"HTTP carried by the host" has the kernel's side), except those to this
machine: a loopback host (127.0.0.0/8, `::1`, `localhost`) is gala's
own, so its requests go to gala's sockets, as on QEMU (the kernel says
so per origin: `http: http://127.0.0.1:8460 is this machine (a loopback
host): its requests go to gala's own sockets, not the host's`). A thread's
`gala_http(op, x, data, len, p, n)` posts the op to the page's main
thread (`{t: 'http'}`), where `HttpHost` (http.mjs) answers in the
exchange's two words at `x` (state, result) and notifies: start (the
request "METHOD URL\nname: value\n...\n\nbody"; the result is the
head's length, or a failure: -1 REFUSED, -3 INSECURE, -4 ABORTED),
head (the head, "status reason\nname: value..." copied to `p`), read
(the body's next bytes, at most `n`; 0 at its end), close (abort; no
answer). The fetch follows redirects, sends no credentials and skips
the cache. Under COEP require-corp a response without CORS headers is
no answer to the page, and the browser does not say whether it was
CORS or no answer at all: both are REFUSED.

The person can act on a refusal: `mount`'s `onHttpFailure({method,
url, failure})` is told each, and `httpProxy` / `setHttpProxy(prefix)`
put a prefix (a CORS proxy) before every URL from then on. The
published page shows a notice naming the URL and the reason, with a
field for the proxy (kept for the tab's session, never in the URL); a
plain http request from the https page is never made (INSECURE: the
program needs the https address).

Test: `wasm_hosthttp` runs `hosthttp_test` (GET, 404, POST with a
header both ways, a redirect, HEAD, a refused port, WinINet's
InternetOpenUrlW) against `test-server.mjs` on a free port
(`{http_port}` in the command line), under the name `hosthttp.test`,
not a loopback one (a loopback host would be gala's own): node-run
gives Gala `httpHosts: {'hosthttp.test': '127.0.0.1'}`, and http.mjs
sends a request for a host it names there to that address instead
(`web: page: http: http://hosthttp.test:<port> is reached at
127.0.0.1:<port> (the page's own name for it)`). Node's fetch has no
CORS, so the refusal is a closed port. `wasm_revocation_test` is the
loopback's: its WinHTTP requests reach its own HTTP server on gala's
127.0.0.1, and `wasm_nginx` WinHTTP's to Nginx.

## Sockets

The boot starts the kernel's TCP stack on its loopback interface alone,
as gala-um does (`web: network: the loopback stack is up (127.0.0.1/8,
::1); no network card, no route off the machine ...`): Winsock, AFD,
UDP and Linux sockets between a page's programs work; nothing leaves
the page through them (a browser page opens no sockets), so a program
sees one adapter, the software loopback, and a connect off the machine
fails with WSAENETUNREACH (ENETUNREACH). ARCHITECTURE "The web
platform", the network. Tests: `wasm_noroute_test` (the adapters, the
address table, connects off the machine, a loopback connection),
`wasm_afd_poll_test`, `wasm_ipv6_test`, `wasm_udp_test`,
`wasm_sshfwd_test`, `wasm_lx_epoll`, `wasm_lx_socket`,
`wasm_revocation_test` (WinHTTP to a loopback host: "HTTP"). Nginx
serves on these sockets: `wasm_nginx` (one process, as QEMU's `nginx`)
and `wasm_nginx_master` (a master and its worker, as `nginx_master`)
start it from the bundle (`start=nginx.exe`) and run
`nginx_client_test`, which fetches its page with WinHTTP over the
loopback (the page, the rewrite, a 404, a HEAD); its error log is on the
kernel's log (stderr), as on QEMU.

## The bridge

A tab of the visitor's own browser opens what a server inside gala
serves: the page's service worker answers
`<page's directory>localhost/<port>/<path>` with the answer of
`127.0.0.1:<port>` inside gala, so Nginx's page is a page of the
browser. No browser runs inside gala; nothing reaches beyond gala's own
loopback.

The path of a request, each piece the only one that can do its part:

1. The tab asks the page's service worker (`bridge-sw.js`: wasm-serve's
   page registers it; the website's `coi-sw.js` imports it and asks it
   first). `localhost/80` is redirected to `localhost/80/`; a URL
   naming no port is a 404, a method other than GET or HEAD a 405, no
   tab of this scope running gala a 503, all with a sentence saying why.
2. The worker cannot reach gala's memory: it posts `{t: 'gala-bridge',
   method, port, path, headers}` with a MessagePort to the window
   running gala (a client of its scope that is not itself a bridged
   page, the focused one first).
3. The page (`page.mjs` → `bridge.mjs` `serveBridge`) keeps the
   request headers the bridge carries (Accept, Accept-Language,
   If-None-Match, If-Modified-Since, Range, Cache-Control) and asks the
   kernel (`Gala.bridge`): it claims one of the bridge area's slots,
   writes `METHOD PORT PATH\nname: value...`, sets it ASKED and rings
   the doorbell.
4. The kernel's "web bridge" thread starts a "bridge" thread per asked
   slot, which parses the request again (`net::http1::Ask`: GET or HEAD,
   a port 1-65535, a path of visible ASCII starting with one `/`, at
   most 4 KiB, the carried headers alone, each at most 1 KiB), connects
   to 127.0.0.1:port over `net::tcp` (refused at once when nothing
   listens), sends `HTTP/1.1` with `Host: localhost:<port>` and
   `Connection: close`, and reads the answer: the head (at most 16 KiB,
   hop-by-hop headers dropped), then the body by its framing (length,
   chunked, or to the close), decoded.
5. The answer goes back through the slot a piece at a time: HEAD (the
   status line and headers), each PIECE (at most 64 KiB, the slot's
   window), each taken by the page (WANT) before the next, and END
   with the body's length or a failure. The page posts them on the
   port (`{t: 'head'}`, `{t: 'data'}`, `{t: 'end'}` or `{t: 'error',
   failure, why}`), and the worker's Response streams the body as it
   comes, with the page's COOP/COEP/CORP headers.

Bounds: 4 requests at once (a fifth waits for a free slot); 64 MiB of
body and 30 s per answer (a longer one ends TOO_BIG or TIMED_OUT); the
worker waits 35 s for the page. Failures (the slot's result): -1
REFUSED (nothing listens), -2 BAD_REQUEST, -3 TIMED_OUT, -4 TOO_BIG,
-5 BAD_RESPONSE (not HTTP/1.x), -6 NO_RESOURCES.

The area (`kernel/src/web/bridge.rs`, whose layout gala.mjs's
`BRIDGE` mirrors; the web block's word 15 has its address): magic
`BRDG` (0x47445242), version, slots, a slot's size, the request's
room, the window's, the doorbell, and `serving` (1 while something
listens on 127.0.0.1:80); then the slots: state, length, result,
serial, the request (8 KiB) and the window (64 KiB). States: 0 FREE,
1 CLAIMED, 2 ASKED, 3 TAKEN, 4 HEAD, 5 PIECE, 6 WANT, 7 END, 8 CANCEL
(the page's: the tab went away; the kernel closes the connection).

The page shows "Open gala's web server" (`mount`'s `onServing(url)`)
while `serving` is 1, linking `localhost/80/` under its directory.

Tests: `wasm_nginx_bridge` starts Nginx with `nginx-web.conf` (port
80) and makes requests as the service worker's reach the page
(node-run's `bridge METHOD PORT PATH [FILE]`: `serveBridge` on a
MessageChannel): its page, the rewrite, a HEAD, a 404, Nginx's own 7
MiB program (113 windows, compared with the file), and three the
kernel refuses (a POST, a target that is not a path, a port nothing
listens on). `wasm_nginx_package` reaches the same Nginx as a package
("Packages") and bridges its page. `wasm-serve --check` and the
website's `check-try` click the start menu's "Web server (Nginx)", then open
`localhost/80/` (and wasm-serve's `localhost/80/old`) in a second tab of
Chromium, through the real service worker.

## Packages

What the page does not download at Start, a visitor can ask for: an
extra package is a bundle of its own ("The bundle"'s format) published
beside the page bundle's files (`cargo xtask wasm-page`: `PAGE_PACKAGES`,
today one, `nginx.bin`), listed in the manifest's `packages` with its
size and SHA-256, and fetched, checked and installed into the running
gala when asked for. Nginx is the one there is: 7.4 MiB (2.9 MB
gzipped) that a visitor who does not ask for a web server never
downloads; the page's own download at Start stays the module and
`bundle.bin`.

What a visitor does: gala's start menu has a "Web server (Nginx)" tile,
with the download badge, where the page offers the package (and only
there: QEMU's start menus have no such tile). Clicked, its bar shows the
download, then the install; the notification says "Installed. It starts
now.", and the tile starts Nginx in its console window, as a shortcut
with arguments would. Once Nginx listens on port 80 the page shows
"Open gala's web server" ("The bridge"), whose page opens in a tab of
the visitor's own browser. A failure turns the bar red and the
notification says why ("The install failed: the download is not what
the page's manifest says."); a click asks again. Once installed, the
tile starts `C:\nginx\nginx.exe` as any other: a second Nginx cannot
have port 80, says so in its window (`bind() to 0.0.0.0:80 failed`,
five tries half a second apart) and ends with status 1, the first one
still serving.

The tile is a start-menu entry with arguments (kernel
`nt::desktop::PROGRAMS`: `WEB_SERVER`, its target `C:\nginx\nginx.exe`,
its arguments `-p C:/nginx/ -c conf/nginx-web.conf`, its package
`Package::Page("nginx")`); what is a page's package is the start menu's
to list and the page's to fetch.

The path, each step logged (Observability):

1. The page names the packages its manifest offers on the boot's
   command line (`packages=nginx`: `package.mjs` `packagesWord`); the
   kernel keeps that list (`web::packages::offer`) and the start menu
   lists a `Package::Page` tile only for a name in it
   (`platform::package_offered`).
2. A click on the tile whose program is not on C: (`nt::action`
   `MenuRequest::Fetch`) asks the page (`platform::package_ask` →
   `web::packages::ask`): only a name the page offered, not installed
   already, one request at a time (a request the page has not taken in
   10 s is dropped; one it took but did not answer in 120 s is
   failed). The kernel writes the name into the web block's want words
   (`want_name`, its length, a serial in `want`) and notifies.
3. The page (`servePackages`, Gala's `watchWants`) reads the name,
   takes it (`want_taken`) and fetches the package as the manifest
   lists it: only a name the manifest has (anything else is refused,
   failure 1), from beside the loader's files (`new URL('./',
   import.meta.url)`: `/try/` on the site, where fetch-page put it),
   with progress. It answers the kernel as it goes (`answerWant`: the
   answer words and the control request WANT_ANSWER, 4): fetching and
   the percent in steps of 5, the tile's bar.
4. It checks the bytes against the manifest: their count, then their
   SHA-256 (WebCrypto; a page without it refuses, never installs
   unchecked). A mismatch is refused, naming both hashes; nothing
   reaches the kernel, which hears failure 3. Checked, it answers
   "handing over" and hands the bytes over through the web block
   (`Gala.install`, words 16-20): the lengths, state ASKED and the
   control request PACKAGE (3); the kernel's control thread makes room
   in its own memory for the name and the bytes (ROOM, `package_at`),
   the page copies them there (WRITING, then WRITTEN; the kernel gives
   up after 30 s on a page that never began), and the kernel answers in
   `package_result` (DONE).
5. The kernel (`bundle::install_package`) installs it as the boot's
   bundle: its files on C: (`add_boot_file`: Nginx in `C:\nginx`, the
   DLL the page's bundle lacks, crypt32, in System32; xtask leaves out
   those the page has, whose names C: would refuse), its registry keys
   and links. A package is installed once. Then the tile that asked
   starts its program (`web::packages::installed` →
   `nt::action::start_from_menu`), with its arguments, in the session
   whose start menu asked; a package not wholly added starts nothing
   and its tile turns red.

A package holds files, not a command line: what starts it and how is
the tile's, as a shortcut's target and arguments are, and the package
has no `start` entries (an earlier package started its program itself;
two starts of one install would race for port 80). Once a visit: the
page fetches a package once (a second request gets the first's answer);
a failed one may be asked for again. The browser's HTTP cache is the
only cache; the page stores nothing.

What the tile shows on a failure (`pkg::page_failure`, the page's
`WANT_FAILURE` and the kernel's own): 1 the page lists no such package,
2 the page could not download it, 3 the download is not what the page's
manifest says, 4 gala could not install what the page downloaded, 5 the
page did not answer (the timeouts above), 6 gala could not ask the page
for it (not offered, installed already, a request still waiting, no
memory: the kernel's log says which).

The kernel's answers to a handover (`package_result`, gala.mjs
`PACKAGE_FAILURES`): 0 installed; -1 not a bundle, -2 no memory, -3
installed already, -4 not every file added, -6 the page did not write
it within 30 s, -7 a name or size no package has (a name of 1-64
letters, digits, `.`, `_`, `-`; at most 256 MiB).

Tests: `wasm_nginx_package` (on the page's bundle, offered by node-run's
`--packages`: nothing on port 80 before; the Windows key and a click on
the tile, whose badge shows; the package asked for, fetched over HTTP,
checked, installed and Nginx started with the tile's command line; the
bridge's GET / is its page; the tile again: a second nginx.exe that
cannot bind port 80 and ends with status 1, the first still serving)
and `wasm_package_refused` (a manifest whose SHA-256 is not the
package's: refused, saying both hashes; the tile's bar red; nothing on
port 80 after), in both Worker modes; `wasm-serve --check` and
`check-try` in Chromium (the tile clicked, its page in a second tab:
above). The start menu's arguments themselves: `start_menu_args` and
`wasm_start_menu_args` (ARCHITECTURE "Start menu").

## Threads

Every kernel thread is a Worker running the module on the one shared
memory. The kernel makes a thread (`web::threads::spawn`: its id, a 1
MiB stack, its thread-local storage) and calls `gala_spawn`, which
hands it to the page's **pool**: Workers that have instantiated the
module and wait for a thread (`poolTake` in gala.mjs, on a
SharedArrayBuffer of their own, `POOL`). An idle pool Worker takes it at
once (`gala_spawn` returns 1); when none is idle the Worker that asks
posts to the page's main thread, which makes a new Worker (returns 2; a
Worker's own Workers would end with it). Either sets `__stack_pointer`
to the stack's top, calls `__wasm_init_tls` with the storage, then
`gala_thread_start(id)`. The thread's stack and storage go back to the
heap once it ended and its Worker left them (the launch block's `live`
word, which a Worker of one thread clears after its `gala_thread_exit`
unwound: `gala_thread_live` gives its address).

Every Worker joins the shared memory right after it instantiated the
module, before it runs or waits for a thread (`joinMemory` in gala.mjs:
`memory.grow(0)`). An instance bounds-checks bulk memory operations
(`memory.copy`, `memory.fill`, `memory.init`: every `memcpy`,
`__wasm_init_tls`) against the memory's size as its own Worker has seen
it, which follows other Workers' grows through the engine; Node 22's V8
leaves a newly made Worker deaf to them for up to about 100 ms after it
instantiated. A Worker made while the kernel's heap grows the memory
(the boot, while the page makes its pool; a thread started while
others allocate) would otherwise trap with `memory access out of
bounds` on memory the heap handed out meanwhile: a thread's storage in
`__wasm_init_tls`, its stack in the first `memcpy` onto it. A grow of
its own, of nothing, brings its view to the memory's size and ends the
deafness; a settled Worker sees each grow before it can be handed what
the grow made room for. `wasm/js/memory-check.mjs` (wasm-test, before
the scenarios) makes Workers while another grows the memory: of those
that join none misses a grow, of those that do not, typically a few of
each 32 do. Invariant: a Worker runs no thread before it joined. The page keeps `poolSize` (4; `new Gala({
poolSize })`, at most 16) Workers idle or on their way: it makes one
for each taken, and a Worker whose thread ended goes back to the pool
while fewer than `poolSize` are idle (the module keeps no per-thread
state beyond the stack pointer and storage set at each start), else it
closes. A new Worker takes tens of milliseconds (it is made, then
instantiates the module); a pool Worker a millisecond or two. The boot
Worker runs on the module's stack and the static block `gala_boot_tls`
gives; after the boot it answers the page's control requests.

A thread that ends calls `gala_thread_exit`, which throws out of the
module; its Worker tells the page and goes back to the pool or closes. A thread that traps
(a panic aborts: `unreachable`) is logged as `web: thread N (name)
trapped: <message>`, after the panic hook's `web: thread N (name)
panicked at ...`; node-run.mjs then exits with status 2, the page
shows it in its status line.

The page's main thread never waits (`Atomics.wait` is not allowed
there): it polls or uses `Atomics.waitAsync`. Every wait of the kernel
is on a Worker.

A program thread runs only while it holds one of gala's processors
(`cpus=`; kernel/src/web/cpus.rs, ARCHITECTURE "Processors"). Where the
page has JSPI (`WebAssembly.Suspending`, `WebAssembly.promising`:
Chrome and Edge 137, Node 24), program threads do not get a Worker
each: the kernel asks for one per processor (`gala_cpu_workers`, the
page's `cpus` message), and each runs the threads its processor is
given, one turn at a time (worker.mjs `cpuLoop`, ARCHITECTURE "Workers
as CPUs"): a thread spawned there is admitted to a processor
(`cpus::admit`) instead of `gala_spawn`; one that gives its processor up
or waits suspends its stack in `gala_cpu_switch` (a parked one with its
deadline and watched word, which the Worker waits for while idle: a
timer, the word's `Atomics.waitAsync`, the last 1.5 ms in a blocking
`Atomics.wait`, since a `waitAsync` timeout is up to a millisecond
late); one that moves at a
user-mode boundary ends its stack (`gala_thread_move`) and is restarted
by whichever processor's Worker takes it (`gala_thread_resume`). The
pool then keeps one Worker ready, for helper threads. Without JSPI, or
with `workers=thread`, each program thread has its Worker, which blocks
on a condition variable of its own while it waits for a processor.
`web: processors: ...` at `run=`'s end and in the end-of-run report says
how they were shared (switches, preemptions, moves for an affinity,
yields, holders moved to a free processor for a thread bound to theirs,
the longest wait for one, how late timed wakes were); the state dump lists each processor's
thread and those waiting.

## The imports

Module `gala` (kernel/src/web/js.rs has each one's contract):
`gala_log`, `gala_out`, `gala_now_ns`, `gala_unix_ms`, `gala_random`,
`gala_cpus`, `gala_cmdline`, `gala_tls_size`, `gala_tls_align`,
`gala_spawn`, `gala_thread_exit`, `gala_wait`, `gala_notify`,
`gala_web_block`, `gala_bundle_size`, `gala_bundle_read` (the boot
Worker's bundle), `gala_run_done` (the page's `onDone`),
`gala_jit_bind` (a module's bytes to its slot in this Worker's table,
compiled on first use, on the thread or, given the processor's arrival
words, off it: pending until it arrived; 0 and a log line when the
Worker refuses it), `gala_jit_drop` (ids of dropped modules, their
slots freed; 1 for one still compiling, which is never installed),
`gala_jit_receive` (a `WebAssembly.Suspending` on a processor's
Worker: the thread's stack suspends while its Worker takes a module
that arrived from its compile Worker),
`gala_http` (an op of an HTTP exchange, posted to the page's main
thread: "HTTP"), and Workers as CPUs' `gala_jspi` (whether the page
has JSPI), `gala_cpu_workers` (make a Worker per processor, given the
processors' words), `gala_cpu_switch` (a `WebAssembly.Suspending`: the
thread's stack suspends until its processor's Worker resumes it) and
`gala_thread_move` (ends the stack for a move); the module exports
`gala_thread_resume` beside `gala_thread_start`; and
`env.memory`, the shared memory. Bytes read from
the shared memory are copied before `TextDecoder` or
`crypto.getRandomValues` see them (neither takes a shared buffer).

## The bundle

The files programs need, which a kernel gets as boot modules: a `u32`
count, then per file three fields of a `u32` length and its bytes: the
directory on C: (`Windows/System32`; empty for C:\gala, as a boot
module's), the name, the contents; then a `u32` count of hard links,
per link its directory and name as a file's and the `u32` index of the
file it is another name of (little-endian). A file in directory
`registry` is registry keys, not a file (`nt::registry::load_more`'s
format, as the kernel's `registry` boot modules and gala-um's
`--module=registry/<file>`), loaded before any program runs: `web:
bundle: registry keys of <file> loaded`. A bundle starts nothing
itself: the boot's `run=` and `start=` start programs, a package's tile
its own ("Packages"). xtask's `wasm::bundle` makes it
for a scenario's `run=` from `um_modules`, the resolution gala-um's runs
use (a program's DLLs, its data files). The page's bundle (`wasm-serve`,
and the scenarios of `PAGE_SCENARIOS`) also carries the start menu's
programs, `PAGE_PROGRAMS`, where its tiles look for them: cmd.exe and
conhost.exe (Command Prompt), gui_test.exe in C:\gala (Hello window),
taskmgr.exe (Task Manager) and explorer.exe (File Explorer), and
busybox-w32 ("The page's Command Prompt" below), with the DLLs their
import tables name, closed over the DLLs' own (`program_dlls`), and
those a program loads at run time, listed beside it: 21 files and 180
links, about 5.5 MiB (xtask prints it). The module itself is 4.5 MiB.
The page gives it to the boot Worker (`new Gala({ bundle })`); the
kernel copies it out with `gala_bundle_read` in 16 MiB pieces, adds its
files to C: and logs `web: bundle: N of M files added (K KiB)`, then its
links (`nt::file::add_boot_link`), one line per file and directory they
name: `web: bundle: 180 of 180 hard links to C:\Program
Files\BusyBox\busybox.exe in C:\Program Files\BusyBox`, and a warning
for each link not added and why. A program the start menu asks for (a
tile, Win+E, Ctrl+Shift+Esc) is started from it as on the kernel
(`action::start_from_menu`: `desktop: start menu starts ...`). `run=`
runs the programs from C:\ on a "run" thread, logging `run: <program> finished with status
...` and the interpreter's `x64emu: ...` line for each, and calls
`gala_run_done` with the last status.

### The page's Command Prompt

The page's cmd has busybox-w32's commands (ROADMAP WA milestone 5):
`ls`, `cat`, `grep`, `sed`, `vi`, `head`, `wc`, `find`, `sh` and the
rest of its 180 applets, typed by name, and pipelines between them and
cmd's own commands (`echo hi | wc -c`). It is installed the way a
busybox-w32 user installs it: busybox.exe in `C:\Program Files\BusyBox`
and, beside it, each applet's `<applet>.exe` a hard link of it, what
`busybox --install` makes there (busybox-w32 runs the applet its own
file name names). The bundle carries the links ready made
(`PAGE_BUSYBOX`: the list is user/busybox/applets.txt, `busybox
--list`'s), so they cost it a few bytes each where copies would cost
700 KiB each, and the page runs nothing at boot to make them; the QEMU
twin, `busybox_cmd`, runs the real `busybox --install`
(CreateHardLinkA). The directory is on the machine's Path as an
installer puts it there: the bundle's `registry/busybox.regseed` sets
`Session Manager\Environment`'s `Path`, which the logon environment
reads (`nt::process::logon_path`; `process: the logon's Path=...` once
per value), so cmd finds `ls` there through PATH and PATHEXT as on
Windows. cmd's own commands (`dir`, `echo`, `type`, `cd`, `set`...) stay
cmd's: it looks for them before PATH. A command that is nowhere gets
cmd's "'name' is not recognized ..." message.

busybox-w32 is GPL-2.0, so the page publishes its corresponding source
beside the binary: `cargo xtask wasm-page` puts the archive of the
commit user/busybox/build.sh builds
(`busybox-w32-<commit>.tar.gz`, GitHub's `git archive` of it, pinned
by SHA-256 as `busybox-w32-source` in PREBUILT and checked against
build.sh's `COMMIT=`), its license (`busybox-w32-LICENSE.txt`, out of
the archive) and `licenses.txt` (what the page runs, its licenses,
where the source is) into the page bundle, listed in the manifest like
every file; the try page links to `/try/licenses.txt` ("Licenses and
source code"). They are not part of what a visitor downloads to run the
page. busybox.exe adds 702 KiB to `bundle.bin` and its DLLs that the
page had not yet (msvcrt, ws2_32, mswsock) 250 KiB.

wasm-test's `wasm_busybox_cmd` types at the page's Command Prompt
(xtask BUSYBOX_CMD_SCREEN): `ls c:\`, `echo hi | wc -c | sed
"s/^/count=/"`, a file `grep` reads, `sh -c "echo sum=$((40+2))"`, the
count of `busybox --list` and a command that is nowhere, each output
checked in the log (the console's output is there, between the
kernel's lines); `wasm_busybox` is the QEMU `busybox` scenario's
pipelines inside busybox's own `sh`.

## Linux programs

`lxrun=/lx/a,/lx/b` with `lxargs=` and `lxenv=` (the kernel's flags, the
same encoding: percent-encoded shell words, argv[0] first, one list per
program, comma-separated; `lxenv=` for all) runs Linux programs from the
bundle, one after another on the "run" thread (`bundle::run_linux`), as
the kernel's `lxrun=` and gala-um's `run_linux`: the ELF is a bundle file
in the directory its Linux path names (`/lx/hello_test`: `lx`,
`hello_test`; the shared tree's `/a/b` is C:\a\b), the libraries a
dynamic program's ld.so opens where its scenario's boot modules put
them (glibc's in `lib64` and `lib/x86_64-linux-gnu`), and
`lx::exec::spawn` starts it. Its thread's SYSCALL goes to `lx::dispatch`
(the process's personality, `entry::dispatch_syscall`) and its FS and GS
bases are the thread's own (`entry::set_user_bases`, which arch_prctl,
CLONE_SETTLS and execve set; the interpreter takes them after each
call). Fork works: the web platform holds many processes' address
spaces (gala-um's `single_process` refusal does not apply). The page
gets the last program's exit code (`gala_run_done`). The boot publishes
the Linux view's user database (`lx::identity`), as the kernel's.

wasm-test runs them as `wasm_<scenario>` (`WASM_LX_PROGRAMS`, from the
Linux scenarios of the QEMU suite: the program and its libraries in the
bundle by `um_linux_command`'s resolution, `lx_files`), each transcript
checked against its expected.txt (`lx_expect::check_boot`) and node-run's
exit status its exit code; `wasm_thread_lx_*` in the fallback mode,
`wasm_trace_lx_hello` with `trace`, `wasm_lxrun_missing` a start that
fails. lx_dyn and lx_dyn_pie (glibc, ld.so from C:) take about a second
each in Node; lx_epoll and lx_socket's TCP runs on the loopback stack
("Sockets" above). Left out, named in `WASM_LX_PROGRAMS`: the scenarios
a state dump ends, the long QEMU ones (Linux busybox, httpd, GIMP, Inkscape)
and the Wayland and X11 programs. The published page carries no Linux
program yet (`PAGE_PROGRAMS`: ROADMAP WA milestone 4 has the plan).

## The web block

`kernel/src/web/block.rs` `Block`, whose word offsets are gala.mjs's
`BLOCK` and must match (its `VERSION` too; the page refuses another):

| Word | Field |
|---|---|
| 0, 1 | magic `GALA` (0x414c4147), version |
| 2-4 | the console session's Test frame: pixels' address (0: none), width, height |
| 5 | the address of the frame's flush count (a u64; it moves when pixels changed) |
| 6, 7 | the session it shows; a generation bumped when the frame is placed or goes |
| 8, 9 | a control request (1 state dump, 2 end-of-run report, 3 a package, 4 an answer to a want), requests answered |
| 10, 11 | input written, input read |
| 12, 13 | the ring's size (256), input the desktop refused |
| 14 | 1 while something on the console session's desktop takes typed text (`desktop::Typing`; version 2) |
| 15 | the bridge's area ("The bridge"; 0: none; version 3) |
| 16-20 | a package the page hands over ("Packages"; version 4): its state (0 FREE, 1 ASKED, 2 ROOM, 3 WRITING, 4 WRITTEN, 5 DONE), its length, its name's length, where the kernel made room for both, the kernel's answer |
| 21-23 | a package the kernel wants ("Packages"; version 5): its serial (bumped per request), the serial the page took, its name's length |
| 24-39 | its name (at most 64 bytes, little-endian in the words) |
| 40-42 | the page's answer: the serial it answers, its state (1 fetching, 2 handing over, 3 failed), its value (the percent fetched, or the failure) |
| 43... | the ring: 4 words an entry (kind, a, b, c) |

Input kinds: 1 pointer (x, y, buttons: 1 left, 2 right, 4 middle), 2
key (set 1 scan code, unused, bit 0 extended, bit 1 released), 3 wheel
(notches, positive away from the user). The page writes entry
`written % 256`, then bumps `written` and notifies; the "web input"
thread reads up to it, brings each event to the console session's
desktop through `desktop::inject` and bumps `read`.

## Observability

- The kernel's log: Node's standard error (wasm-test keeps it as
  `target/wasm/<scenario>.log`), the page's console and its log pane.
  Programs' console output goes with it (in Node each Worker writes both
  synchronously, waiting out a full pipe), a program's line kept whole
  by the line discipline (`web/line.rs`).
  The platform's lines start with `web:`; the page's own with `web:
  page:` (Node's version and whether it has JSPI, the memory at start,
  the Workers made at the end: for processors, on the pool, and the
  process's resident memory). The Worker mode chosen and why, and what
  each processor's Worker ran: `web: workers: ...` (ARCHITECTURE
  "Workers as CPUs", Observability).
- The bridge: `web: bridge: up (4 requests at once, ...)` at boot, `web:
  bridge: 127.0.0.1:80 is served: the page offers to open it` when a
  server starts listening there (and `... nothing listens on
  127.0.0.1:80 any more`), one
  line per request with its status, body bytes and time (`web: bridge:
  GET 80 /: 200, 896 body bytes in 15 ms`) or a warn line saying why it
  failed (`... nothing listens on that port of 127.0.0.1`), and each
  refusal with its reason and the request (`web: bridge: request 5
  refused (only GET and HEAD are bridged): "POST 80 /"`); the page's
  own line per request (`web: page: bridge: GET :80/: 200, 896 bytes in
  18 ms`, or `not carried (<why>; failure N)`), and `web: page: gala's
  web server is up: <url>`. Nginx's access log is
  `C:\nginx\logs\access.log` (nginx-web.conf), its error log the
  kernel's log.
- The bundle: `web: bundle: N of M files added (K KiB)`, `web: bundle:
  registry keys of <file> loaded` (or why not), one line per run of
  hard links (`web: bundle: 180 of 180 hard links to C:\Program
  Files\BusyBox\busybox.exe in C:\Program Files\BusyBox`) and a warn
  line for each link not added with its status; then the logon's
  `process: the logon's Path=... (Session Manager\Environment)`, the
  PATH cmd searches: a command it cannot find (cmd's "'name' is not
  recognized ...", `%ERRORLEVEL%` 9009) is read against these.
- A package ("Packages"): the kernel's `web: the page offers packages:
  nginx` at boot; a click on its tile, `desktop: start menu: Web server
  (Nginx) is not installed: the page's package nginx is asked for` and
  `web: package nginx: asked for by the start menu (session 1, its tile
  "Web server (Nginx)"): request 1 to the page` (or `... not asked for:
  <why>`, a warn line, a ledger row `web` / `page package not asked
  for` and the tile's failure 6; `... asked for again` while one is
  waiting); the page's `web: page: package nginx: asked for by gala
  (request 1)`, `... fetching 7722738 bytes from <url>`, then `...
  7722738 bytes in 30 ms, SHA-256 ok; handing it to the kernel` or `...
  refused: its SHA-256 is <hex>, the manifest says <hex>` (or a name
  the manifest does not list, a size that is not the manifest's, a
  fetch that failed: `... failed: not fetched (<why>)`), and `...
  installed 61 ms after the request` or `... failed: the kernel did not
  install it: <why> (failure N)`; the kernel's answers as they change,
  `web: package nginx: the page is fetching it (request 1)`, `... the
  page checked it against its manifest and hands it over (request 1)`
  or `... the page did not install it: <why> (request 1, failure N;
  ...)` (an error line, a ledger row `web` / `page package not
  installed`; `... the page did not take it` and `... the page did not
  answer` for the timeouts); the install's `web: package nginx: 7722738
  bytes from the page: 6 files, 0 hard links`, `... 6 of 6 files added
  (7541 KiB)` and each file not added with its status, then `web:
  package nginx: installed (6 files, 0 hard links, 7541 KiB)` or `...
  not installed: <why>` (an error line and a ledger row `web` / `a
  package not installed`), `web: package: ...` for a handover it
  refused (a size, no memory, a page that never wrote it); last `web:
  package nginx: installed for the start menu's "Web server (Nginx)"
  (request 1); it starts now` and the start menu's own `desktop: start
  menu starts Web server (Nginx): C:\nginx\nginx.exe; command line
  "C:\nginx\nginx.exe" -p C:/nginx/ -c conf/nginx-web.conf`.
- The loopback stack: `web: network: the loopback stack is up ...` at
  boot (or `... did not start (<why>)`), the stack's `net: ...` counters
  and the sockets still open in the end-of-run report, `statedump: net:
  loopback only; no card` and AFD's pending requests (`statedump: afd`)
  in the state dump.
- Each thread's start latency (from `spawn` to `start`): `web: thread
  N (name) started T ms after it was made, on a new Worker` when over
  10 ms (info: a new Worker is slow by nature, the boot's threads before
  the pool is ready), a warn line when a pool Worker was that slow; the
  totals by kind (`web: thread starts: on the pool's Workers G given, S
  started, mean M ms, longest L ms (thread N name), K over 10 ms; on new
  Workers ...`) at `run=`'s end, in the end-of-run report and in the
  state dump (`statedump: web: ...`). The page's `end` line counts its
  Workers: made, threads started on the pool's, idle, back to it.
- Threads' stacks: `web: thread stacks: M made, F freed after their
  threads ended, H held (K KiB with their storage), at most P at once,
  W of ended threads waiting for their Worker to leave them` at
  `run=`'s end, in the end-of-run report and in the state dump; `, L
  kept for good` and a warn line `web: thread N (name) ended with no
  memory to list its stack for freeing` when one could not be listed
  (ARCHITECTURE "The web platform", threads).
- **node-run's replies and its log are two pipes** (standard output and
  standard error), so a reply can reach a reader before the lines
  written ahead of it. A reply that promises lines in the log (`dump`,
  `end`) follows `web: page: command N answered; the log is whole up to
  here (<reply>)`, written after the kernel's lines for it, and wasm-test
  reads the log up to that line before it checks anything
  (`NodeRun::ask_logged`); a `run=` scenario's log is complete when
  standard error ends, which is the process's end (`NodeRun::finished`).
- A GUI program's `window: <image> is input idle T ms after its start`
  marks its first paint done; wasm-test's screen steps note when their
  line came and when their pixels matched (`xtask: step N: ... S s
  after the start`), which is the time to a window. Measured on 4
  processors (Node; Chromium about the same), translated (`x64wasm=off`
  in brackets): the console host's first paint 2.1 s (8.8 s), File
  Explorer 1.9 s (12 s; in Chromium 11.5 s interpreted from the tile's
  click), Task Manager 0.8 s (2.6 s; `wasm_taskmgr`, cpus=2), which then
  lists the processes and repaints every second (`tasks: pid N
  (Taskmgr.exe) listed the processes ...`: every 1006 ms, its threads
  running 166 ms of each second, 642 interpreted).
- `web: booted in N ms; T threads` and `gala: boot ok` end the boot;
  `web: end of run: ...` (threads made, frames free, input read and
  refused) ends a run, after the ledger and the clock's statistics.
- A failed wasm-test asks the kernel for its state dump (into the log),
  and keeps the log and the frames it compared in `target/failed/`.
- The page's state-dump button asks for the same.
- A thread that traps logs `web: thread N (name) trapped: ...` with the
  WebAssembly stack, then `web: thread N trapped on Worker W: ...`
  (`before it started on` for a trap in `__wasm_init_tls`): its stack
  pointer and stack's top, its storage's address and size, the shared
  memory's size as that Worker sees it and as the kernel's heap grew it
  (`web::memory::grown_to`, the export `gala_memory_end`). A view
  smaller than the heap's is a Worker that missed a grow (`joinMemory`).
- A Worker that instantiated the module behind the heap's growth logs
  `web: Worker W (name) instantiated the module behind the heap: ...;
  joined, ...` (its view before and after `joinMemory`: the engine's
  gap, closed). A thread whose Worker sees less than its stack, its
  storage or the heap reach when it starts logs `web: thread N (name)
  starts on Worker W behind the memory ...` before it runs (none is
  expected). Both come from worker.mjs, not the kernel: a Worker behind
  the heap traps in the kernel's own formatting (a `memcpy` onto its
  stack).
- A program's run ends with `process <name> (pid N) exited with status
  ...`, `run: <name> finished with status ...`, `x64emu: <name> (pid
  N): ...` (instructions interpreted; an unimplemented instruction: a
  warn line with its bytes, `module+offset` and the branches it came
  by, and a ledger row) and `x64wasm: <name> (pid N): ...`
  (instructions translated and interpreted, modules, compiles on the
  thread and their time, compiles off it with the thread's waits for
  their arrival, those dropped while compiling and the instructions
  interpreted meanwhile, exits, modules dropped: ARCHITECTURE "The translator to
  WebAssembly"; processes still running at the end of a run report
  theirs in the end-of-run report, `(pid N, running)`), then `web: end
  of run: the page's program <name> ended with status ...` (`the page's
  Linux program <path>` for `lxrun=`; `did not start or left no status`,
  or `still runs` in the page's `end` report), then `web: page: run=
  ended with status ...; S s since the start; exit status C`
  (node-run.mjs).
- A Linux program's run (`lxrun=`): `run: begin <path>`, `lx: exec
  <path> (...)` with its segments, `run: <path> is pid N`, its output as
  `lx: pid N stdout: ...` lines and `lx: pid N -- exit status S`, then the
  lines above and `run: end <path>`, as the kernel's and gala-um's. One
  that cannot start says why: `run: cannot start <path>: <why>` (`not in
  the bundle (...)`, or exec's reason after `lx: exec <path> failed:
  ...`), and the page gets status 0xffffffff.

## Pitfalls

- **A field of a moving value is not an address**: the page reads the
  kernel's memory by address, so whatever it reads must stay where it
  was published (the Test frame's flush count is boxed for that).
  wasm-test fails a run whose flush count did not move with the
  pixels.
- **32-bit `usize`**: code that packs into a `usize` or shifts it by 32
  breaks on wasm32 (`ThreadId` keeps 24 bits of slot there); a constant
  wider than 32 bits fails to build, which is how the rest shows.
- **An `Atomics.waitAsync` timeout is late**: by 0.2 ms on average and
  up to a millisecond or more (Node 24; `Atomics.wait` is late by 0.15
  ms, most under 0.25), and a 1 ms loop that looks at deadlines is late
  by its own millisecond besides. A processor's Worker times its idle
  wait to 1.5 ms before the earliest deadline and blocks the rest in
  `Atomics.wait`, where nothing else can wake it but its word.
- **Standard error is a non-blocking pipe** under wasm-test:
  `fs.writeSync` can fail with EAGAIN when the pipe is full, which in a
  Worker would trap the kernel thread; worker.mjs waits a millisecond
  and writes the rest.
- **A Worker's messages and another's race**: program output posted to
  the main thread can arrive after the run's end; in Node it is written
  by the Worker itself.
- **The kernel's own tests take the HHDM as the identity**: a host test
  that needs frames maps them at a fixed address
  (`mm::init_identity_for_tests`) rather than moving the HHDM under
  the other tests.
- **The published page runs the published bundle, not the checkout's
  loader**: a change to `wasm/js/` reaches gala-os.com only when images.yml
  publishes a commit with it and the website is rebuilt. A change to
  `page.mjs`'s `mount` (its options, what it returns) must keep the
  published page's `web/src/try.ts` working with the bundle live at the
  time, or land with a change to try.ts once the new bundle is out.
- **Translated code is the interpreter's twin**: a scenario that fails
  only with `x64wasm=on` is the translator's; run it with
  `--x64wasm=diff`, which names the first block that diverges, its
  registers and its bytes. One that fails in both is not.
- **A Worker sees the memory as it has seen it grow**: an instance's
  bulk memory operations are bounds-checked against its own Worker's
  view of the shared memory's size, which a new Worker's engine may not
  update for a while (V8: up to about 100 ms after it instantiated).
  Plain loads and stores reach the grown memory all the same, so the
  symptom is a `memory access out of bounds` trap in a `memcpy` or
  `__wasm_init_tls`, rare and only under load. A Worker made anywhere
  (the page's, a translator's) joins the memory (`joinMemory`) before
  it touches what others allocated.
- **The page's ids are the checks'**: `desktop-check.mjs` reads the
  canvas `#screen`, the log `#log` and `window.gala`; both pages keep
  them.
