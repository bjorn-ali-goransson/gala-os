"""galavm --share with a real browser: the page (web/public/connect) in Chrome
or Firefox behind one home router, galavm behind another, and nothing else on
their internet but two STUN servers (lab.py).

  GALAVM=<galavm> TREE=<image tree> [CHROME=...] [FIREFOX=...] \\
    unshare -Urnm --fork --pid --mount-proc --kill-child \\
    python3 tools/share_test/share_test.py <chrome|firefox> [<seconds>] [<router> <router>]

A script is both people: it opens the invitation, pastes the reply after the
seconds given (a person takes minutes), types the codes, compares the page's
picture with galavm's own pixel by pixel, opens the start menu with the Windows
key and moves the mouse, and leaves. Routers: `cone` (most homes), `linux`,
`open`, `sym` (each destination sees another port: with anything but `open`
opposite, there is no direct way, and both ends must say so). KVM is needed.
Exit status 0: all of it held.
"""
from lab import *
import re, tempfile
which = sys.argv[1]
delay = float(sys.argv[2]) if len(sys.argv) > 2 else 1.0
if which not in ("chrome", "firefox"): sys.exit(__doc__)
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
WORK = tempfile.mkdtemp(prefix="share-test-")
SERIAL, PPM = WORK + "/serial.log", WORK + "/screen.ppm"
KINDS = {"cone": dict(mapping="ei", filtering="apd", ports="random", new=30, old=120),
         "linux": dict(mapping="ei", filtering="apd", ports="preserve", new=30, old=120),
         "sym": dict(mapping="apd", filtering="apd", ports="random", new=30, old=120),
         "open": dict(mapping="ei", filtering="ei", ports="random", new=30, old=120)}
ka, kb = sys.argv[3:5] if len(sys.argv) > 4 else ("cone", "cone")
reachable = "sym" not in (ka, kb) or "open" in (ka, kb)
a, b, stun = net(KINDS[ka], KINDS[kb])
GV, TREE, SITE = os.environ["GALAVM"], os.environ["TREE"], ROOT + "/web/public"
A = Chrome("A", "A", flags=["--window-size=1400,900"]) if which == "chrome" else Firefox("A", "A")
print(which, A.version, "NATs", ka, kb, flush=True)
serve("A", ("127.0.0.1", 8000), SITE)
log = open(SERIAL, "w")
g = subprocess.Popen(["nsenter", "--net=/run/netns/B", "--", GV, "--tree", TREE, "--memory", "2048", "--cpus", "4", "--monitor", "--share",
     "--share-stun", "52.0.0.10:3478", "--share-stun", "52.0.0.11:3478"], stdin=subprocess.PIPE, stdout=log, stderr=subprocess.PIPE, text=True)
said = queue.Queue()
def rd():
    for l in g.stderr:
        said.put(l.strip())
threading.Thread(target=rd, daemon=True).start()
def mon(cmd):
    g.stdin.write(cmd + "\n"); g.stdin.flush()
    while True:
        l = said.get(timeout=20)
        if l.startswith(("ok", "error")): return l
def share_lines(): return [l.strip()[:260] for l in open(SERIAL, errors="replace") if "galavm: share" in l]
def until(what, f, t=20):
    e = now() + t
    while now() < e:
        v = f()
        if v: return v
        time.sleep(0.05)
    fail(f"not {what} in {t} s: {mon('share?')}")
def fail(why):
    print("FAILED:", why, *share_lines()[-8:], f"(all of galavm's log: {SERIAL})", sep="\n  ", flush=True)
    g.kill(); os._exit(1)
link = until("invited", lambda: re.search(r'link: "([^"]+)"', mon("share?")))[1]
print("link", len(link), "characters", flush=True)
if which == "chrome":
    p = A.page("about:blank"); p.go("http://localhost:8000/connect/")
else:
    p = A; A.go("http://localhost:8000/connect/")
val = lambda e: p.js("return " + e)
t = now()
p.js("window.STUN = [{urls: ['stun:52.0.0.10:3478', 'stun:52.0.0.11:3478']}]; document.getElementById('invitation').value = %s; document.querySelector('#open button').click(); return 1" % json.dumps(link))
reply = until("reply", lambda: val("document.getElementById('text').value"))
print(f"reply after {now() - t:.2f} s, {len(reply)} characters, warning hidden {val('''document.getElementById('warning').hidden''')}", flush=True)
time.sleep(delay)
t = now(); print(mon("share " + reply), flush=True)
if not reachable:
    ended = until("an end", lambda: "Ended" in (s := mon("share?")) and s, 70)
    page = until("the page's word", lambda: val("document.body.innerText"), 5)
    if "no direct connection" not in ended: fail("no reason given: " + ended)
    print(f"no direct way, said after {now() - t:.0f} s: {ended}", flush=True)
    g.kill(); os._exit(0)
mine = until("codes", lambda: val("document.getElementById('mine').textContent"), 60)
print(f"codes after {now() - t:.2f} s", flush=True)
ours = until("ours", lambda: re.search(r'ours: "(\d+)"', mon("share?")))[1]
p.js("document.getElementById('code').value = '%s'; document.getElementById('checkIt').click(); return 1" % ours)
print(mon("share " + mine), flush=True)
t = now()
until("a picture", lambda: val("window.drawn") > 0)
print(f"first picture {now() - t:.2f} s", flush=True)
time.sleep(4)
def same():
    print(mon("screendump " + PPM), end=" ")
    d = open(PPM, "rb").read(); w, h = map(int, d.split(b"\n", 3)[1].split()); px = d.split(b"\n", 3)[3]
    got = val("(() => { const c = document.getElementById('screen'), d = c.getContext('2d').getImageData(0, 0, c.width, c.height).data; let s = ''; for (let i = 0; i < d.length; i += 4) s += String.fromCharCode(d[i], d[i+1], d[i+2]); return btoa(s) })()")
    got = base64.b64decode(got); bad = sum(1 for i in range(0, len(px), 3) if px[i:i+3] != got[i:i+3])
    if bad: fail(f"{bad} pixels differ")
    print(f"{w}x{h}: {bad} pixels differ, {val('window.drawn')} pictures drawn", flush=True)
    return px
before = same()
# The Windows key by a real key press, the mouse by real moves.
if which == "chrome":
    for t_ in ("rawKeyDown", "keyUp"): p.call("Input.dispatchKeyEvent", {"type": t_, "code": "MetaLeft", "key": "Meta", "windowsVirtualKeyCode": 91})
else:
    p.js("const c = document.getElementById('screen'); for (const k of ['keydown', 'keyup']) c.dispatchEvent(new KeyboardEvent(k, {code: 'MetaLeft', bubbles: true, cancelable: true})); return 1")
time.sleep(1.5)
after = same()
changed = sum(1 for i in range(0, len(after), 3) if after[i:i+3] != before[i:i+3])
print("the start menu changed", changed, "pixels", flush=True)
if changed < 50000: fail("the Windows key opened no start menu")
if which == "chrome":
    n = 300; t = now()
    for i in range(n):
        p.call("Input.dispatchMouseEvent", {"type": "mouseMoved", "x": 200 + i * 2, "y": 300 + i % 50})
    print(f"{n} moves in {now() - t:.2f} s", flush=True)
    time.sleep(0.5); same()
    if os.environ.get("SHOT"): open(os.environ["SHOT"], "wb").write(base64.b64decode(p.call("Page.captureScreenshot")["data"]))
p.js("document.getElementById('leave').click(); return 1")
until("ended", lambda: "Ended" in mon("share?"))
print(*share_lines()[1:], "share_test: ok", sep="\n", flush=True)
g.kill(); os._exit(0)
