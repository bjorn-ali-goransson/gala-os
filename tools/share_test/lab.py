"""A private internet in user and network namespaces, with real browsers in
it, for share_test.py. Linux, no root:

  unshare -Urnm --fork --pid --mount-proc --kill-child python3 <test>.py
Nothing leaves the namespaces. Addresses are public-looking on purpose:
browsers treat private and public addresses differently.

  A 192.168.1.10 -- NAT A (52.0.0.1) -- "internet" -- NAT B (52.0.0.2) -- B 192.168.2.10
                                          STUN 52.0.0.10 and 52.0.0.11, port 3478
"""
import base64, collections, fcntl, json, os, queue, random, select, signal, socket, struct, subprocess, sys, threading, time

T0 = time.monotonic()
def now():
    return time.monotonic() - T0

# Where the browsers' profiles are made, and the browsers.
HOME = os.environ.get("LAB", "/tmp/share-test")
CHROME = os.environ.get("CHROME", "google-chrome")
FIREFOX = os.environ.get("FIREFOX", "firefox")

def sh(cmd, ns=None, ok=False):
    full = (["nsenter", "--net=/run/netns/" + ns, "--"] if ns else []) + ["bash", "-c", cmd]
    r = subprocess.run(full, capture_output=True, text=True)
    if r.returncode and not ok:
        raise SystemExit(f"{cmd!r} in {ns}: {r.stdout}{r.stderr}")
    return r.stdout

def in_ns(ns, fn):
    """fn() on a thread that is in the namespace; its sockets stay there."""
    out = {}
    def run():
        with open("/run/netns/" + ns) as f:
            os.setns(f.fileno(), os.CLONE_NEWNET)
        try:
            out["v"] = fn()
        except Exception as e:
            out["e"] = e
    t = threading.Thread(target=run); t.start(); t.join()
    if "e" in out:
        raise out["e"]
    return out["v"]

def tun(ns, name):
    def make():
        fd = os.open("/dev/net/tun", os.O_RDWR)
        fcntl.ioctl(fd, 0x400454CA, struct.pack("16sH22x", name.encode(), 0x0001 | 0x1000))  # TUNSETIFF, IFF_TUN|IFF_NO_PI
        return fd
    return in_ns(ns, make)

def ip4(b):
    return socket.inet_ntoa(b)

def checksum(b):
    if len(b) % 2: b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    s = (s >> 16) + (s & 0xffff); s += s >> 16
    return ~s & 0xffff

def kind(p):
    """What a UDP payload is."""
    if len(p) >= 20 and p[4:8] == b"\x21\x12\xa4\x42" and p[0] < 4:
        t = struct.unpack("!H", p[:2])[0]
        c = {0: "req", 0x100: "ok", 0x110: "err", 0x10: "ind"}.get(t & 0x110, "?")
        return "stun-" + c
    if p and 20 <= p[0] <= 63: return "dtls"
    return "other"

class Nat:
    """One home router. mapping: 'ei' (one outside port for every
    destination) or 'apd' (symmetric: a new one per destination); filtering:
    'ei', 'ad' or 'apd'; ports: 'preserve' or 'random'. An entry lives
    `new` seconds after the last packet out while nothing came back,
    `old` once something did (Linux: 30 and 120)."""
    def __init__(self, name, inside, outside, wan, mapping="ei", filtering="apd", ports="random", new=30, old=120, log=None):
        self.__dict__.update(name=name, inside=inside, outside=outside, wan=wan, mapping=mapping, filtering=filtering, ports=ports, new=new, old=old)
        self.maps = {}      # key -> dict(port, peers{(ip,port): [last, replied]}, src)
        self.byport = {}
        self.log = log if log is not None else []
        self.blocked = 0
        self.up = True
        threading.Thread(target=self.run, daemon=True).start()

    def expire(self, m, t):
        for p in [p for p, (last, rep) in m["peers"].items() if t - last > (self.old if rep else self.new)]:
            del m["peers"][p]
        return not m["peers"]

    def run(self):
        while True:
            for fd in select.select([self.inside, self.outside], [], [])[0]:
                b = os.read(fd, 65535)
                if not self.up or len(b) < 28 or b[0] >> 4 != 4 or b[9] != 17:
                    continue
                ihl = (b[0] & 15) * 4
                src, dst = ip4(b[12:16]), ip4(b[16:20])
                sp, dp = struct.unpack("!HH", b[ihl:ihl + 4])
                pay = b[ihl + 8:]
                t = now()
                if fd == self.inside:
                    self.out(t, src, sp, dst, dp, pay)
                else:
                    self.into(t, src, sp, dst, dp, pay)

    def packet(self, src, sp, dst, dp, pay):
        h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 28 + len(pay), 0, 0x4000, 64, 17, 0, socket.inet_aton(src), socket.inet_aton(dst))
        h = h[:10] + struct.pack("!H", checksum(h)) + h[12:]
        return h + struct.pack("!HHHH", sp, dp, 8 + len(pay), 0) + pay

    def out(self, t, src, sp, dst, dp, pay):
        key = (src, sp) if self.mapping == "ei" else (src, sp, dst, dp)
        m = self.maps.get(key)
        if m and self.expire(m, t):
            del self.byport[m["port"]]; del self.maps[key]; m = None
            self.log.append((t, "expired", key, None, ""))
        if not m:
            port = sp
            while self.ports == "random" or port in self.byport:
                port = random.randint(20000, 60000)
                if port not in self.byport: break
            m = self.maps[key] = self.byport[port] = dict(port=port, peers={}, src=(src, sp))
            self.log.append((t, "mapped", (src, sp), port, f"{dst}:{dp}"))
        e = m["peers"].setdefault((dst, dp), [t, False]); e[0] = t
        self.log.append((t, "out", (src, sp), (dst, dp), kind(pay)))
        os.write(self.outside, self.packet(self.wan, m["port"], dst, dp, pay))

    def into(self, t, src, sp, dst, dp, pay):
        m = self.byport.get(dp)
        if m and self.expire(m, t): m = None
        ok = m and (self.filtering == "ei" or (src, sp) in m["peers"] or (self.filtering == "ad" and any(p[0] == src for p in m["peers"])))
        if not ok:
            self.blocked += 1
            self.log.append((t, "blocked", (src, sp), dp, kind(pay)))
            return
        if (src, sp) in m["peers"]:
            e = m["peers"][(src, sp)]; e[1] = True; e[0] = t
        self.log.append((t, "in", (src, sp), m["src"], kind(pay)))
        os.write(self.inside, self.packet(src, sp, *m["src"], pay))

class Stun:
    """STUN binding on every address given; what asked and when."""
    def __init__(self, ns, addrs, silent=()):
        self.log = []; self.silent = set(silent)
        for a in addrs:
            s = in_ns(ns, lambda: self.bind(a))
            threading.Thread(target=self.run, args=(s, a), daemon=True).start()
    def bind(self, a):
        s = socket.socket(socket.AF_INET6 if ":" in a[0] else socket.AF_INET, socket.SOCK_DGRAM); s.bind(a); return s
    def run(self, s, a):
        while True:
            p, who = s.recvfrom(2048)
            if kind(p) != "stun-req": continue
            self.log.append((now(), a[0], who[0], who[1]))
            if a[0] in self.silent: continue
            if ":" in who[0]:
                x = bytes(i ^ j for i, j in zip(socket.inet_pton(socket.AF_INET6, who[0]), p[4:20]))
                v = struct.pack("!BBH", 0, 2, who[1] ^ 0x2112) + x
            else:
                x = bytes(i ^ j for i, j in zip(socket.inet_aton(who[0]), p[4:8]))
                v = struct.pack("!BBH", 0, 1, who[1] ^ 0x2112) + x
            s.sendto(struct.pack("!HH", 0x0101, 4 + len(v)) + p[4:20] + struct.pack("!HH", 0x0020, len(v)) + v, who)

def net(a={}, b={}, stun=True):
    """The network of the module's comment; NAT settings for each side."""
    subprocess.run("mount -t tmpfs tmpfs /run && mkdir -p /run/netns /run/user", shell=True, check=True)
    for n in ("pub", "A", "B"):
        sh(f"ip netns add {n}")
        sh("ip link set lo up", n)
    sh("sysctl -qw net.ipv4.ip_forward=1", "pub")
    sh("ip addr add 52.0.0.10/32 dev lo; ip addr add 52.0.0.11/32 dev lo; ip addr add 52.0.0.12/32 dev lo", "pub")
    nats = {}
    for n, wan, lan, o in (("A", "52.0.0.1", "192.168.1.10", a), ("B", "52.0.0.2", "192.168.2.10", b)):
        i, e = tun(n, "eth0"), tun("pub", "wan" + n)
        sh(f"ip addr add {lan}/24 dev eth0 && ip link set eth0 up mtu 1500 && ip route add default dev eth0", n)
        sh(f"ip link set wan{n} up mtu 1500 && ip route add {wan}/32 dev wan{n} src 52.0.0.10", "pub")
        nats[n] = Nat(n, i, e, wan, **o)
    s = Stun("pub", [("52.0.0.10", 3478), ("52.0.0.11", 3478)]) if stun else None
    return nats["A"], nats["B"], s

class Pipe:
    """The DevTools protocol over a pair of pipes."""
    def __init__(self, r, w):
        self.r, self.w, self.n, self.wait, self.events, self.lock = r, w, 0, {}, queue.Queue(), threading.Lock()
        threading.Thread(target=self.read, daemon=True).start()
    def read(self):
        buf = b""
        while True:
            try: b = os.read(self.r, 1 << 20)
            except OSError: b = b""
            if not b:
                for q in list(self.wait.values()): q.put({"error": {"message": "the browser is gone"}})
                return
            buf += b
            *ms, buf = buf.split(b"\0")
            for m in ms:
                m = json.loads(m)
                if m.get("id") in self.wait: self.wait.pop(m["id"]).put(m)
                else: self.events.put(m)
    def send(self, method, params=None, session=None):
        q = queue.Queue()
        with self.lock:
            self.n += 1; i = self.n; self.wait[i] = q
            m = {"id": i, "method": method, "params": params or {}}
            if session: m["sessionId"] = session
            b = json.dumps(m).encode() + b"\0"
            while b: b = b[os.write(self.w, b):]
        return q
    def call(self, method, params=None, session=None, timeout=900):
        m = self.send(method, params, session).get(timeout=timeout)
        if "error" in m: raise RuntimeError(f"{method}: {m['error']}")
        return m["result"]

QUIET = ["--no-sandbox", "--no-first-run", "--no-default-browser-check", "--disable-gpu", "--disable-background-networking",
         "--disable-component-update", "--disable-sync", "--metrics-recording-only", "--password-store=basic", "--mute-audio",
         "--autoplay-policy=no-user-gesture-required"]

class Chrome:
    def __init__(self, ns, name, flags=(), features_off=("MediaRouter", "OptimizationHints", "Translate"), exe=None, env=None):
        self.dir = f"{HOME}/profiles/{name}-{os.getpid()}-{random.randint(0, 1 << 30)}"
        os.makedirs(self.dir)
        ri, wi = os.pipe(); ro, wo = os.pipe()
        ri2, wo2 = fcntl.fcntl(ri, fcntl.F_DUPFD, 50), fcntl.fcntl(wo, fcntl.F_DUPFD, 50)
        def pre():
            os.dup2(ri2, 3); os.dup2(wo2, 4)
        cmd = (["nsenter", "--net=/run/netns/" + ns, "--"] if ns else []) + [exe or CHROME, "--headless=new", "--remote-debugging-pipe",
               "--user-data-dir=" + self.dir, "--disable-features=" + ",".join(features_off), *QUIET, *flags, "about:blank"]
        self.err = open(self.dir + ".log", "wb")
        self.p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=self.err, stderr=self.err, close_fds=False, preexec_fn=pre,
                                  env={**os.environ, "HOME": self.dir, **(env or {})})
        os.close(ri2); os.close(wo2); os.close(ri); os.close(wo)
        self.cdp = Pipe(ro, wi)
        self.version = self.cdp.call("Browser.getVersion", timeout=60)["product"]
    def page(self, url="about:blank", js=None):
        t = self.cdp.call("Target.createTarget", {"url": url})["targetId"]
        s = self.cdp.call("Target.attachToTarget", {"targetId": t, "flatten": True})["sessionId"]
        return Page(self.cdp, t, s)
    def close(self):
        try: self.cdp.call("Browser.close", timeout=10)
        except Exception: pass
        try: self.p.wait(10)
        except Exception: self.p.kill()

class Page:
    def __init__(self, cdp, target, session):
        self.cdp, self.target, self.session = cdp, target, session
    def call(self, m, p=None, **k):
        return self.cdp.call(m, p, self.session, **k)
    def js(self, code, timeout=900):
        """Runs `code` as the body of an async function; its value."""
        r = self.call("Runtime.evaluate", {"expression": "(async()=>{" + code + "\n})()", "awaitPromise": True, "returnByValue": True, "userGesture": True}, timeout=timeout)
        if "exceptionDetails" in r:
            raise RuntimeError(r["exceptionDetails"].get("exception", {}).get("description") or json.dumps(r["exceptionDetails"]))
        return r["result"].get("value")
    def go(self, url):
        self.call("Page.navigate", {"url": url})
        for _ in range(100):
            time.sleep(0.1)
            if self.js("return document.readyState + location.href").startswith("complete" + url.split("#")[0]): return

class Firefox:
    """Firefox by Marionette, its own remote protocol: <length>:<json>."""
    def __init__(self, ns, name, prefs={}, exe=None):
        self.dir = f"{HOME}/profiles/{name}-{os.getpid()}-{random.randint(0, 1 << 30)}"
        os.makedirs(self.dir + "/p")
        base = {"browser.shell.checkDefaultBrowser": False, "datareporting.policy.dataSubmissionEnabled": False, "app.update.enabled": False,
                "browser.startup.page": 0, "toolkit.telemetry.enabled": False, "browser.aboutwelcome.enabled": False, "network.captive-portal-service.enabled": False,
                "network.connectivity-service.enabled": False, "extensions.autoDisableScopes": 15, "dom.disable_open_during_load": False,
                "marionette.port": 2828, "app.normandy.enabled": False, "browser.safebrowsing.malware.enabled": False, "browser.safebrowsing.phishing.enabled": False,
                "services.settings.server": "http://127.0.0.1:1/", **prefs}
        with open(self.dir + "/p/user.js", "w") as f:
            for k, v in base.items(): f.write(f"user_pref({json.dumps(k)}, {json.dumps(v)});\n")
        self.err = open(self.dir + ".log", "wb")
        cmd = (["nsenter", "--net=/run/netns/" + ns, "--"] if ns else []) + [exe or FIREFOX, "--headless", "--marionette", "--profile", self.dir + "/p", "--no-remote"]
        self.p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=self.err, stderr=self.err,
                                  env={**os.environ, "HOME": self.dir, "MOZ_CRASHREPORTER_DISABLE": "1", "XDG_RUNTIME_DIR": self.dir, "DBUS_SESSION_BUS_ADDRESS": "disabled:"})
        def connect():
            for _ in range(300):
                try:
                    return socket.create_connection(("127.0.0.1", 2828), 1)
                except OSError: time.sleep(0.2)
            raise RuntimeError("Firefox does not answer")
        self.s = in_ns(ns, connect) if ns else connect()
        self.s.settimeout(900); self.buf = b""; self.n = 0; self.lock = threading.Lock()
        self.recv()
        self.caps = self.cmd("WebDriver:NewSession", {"capabilities": {"alwaysMatch": {"acceptInsecureCerts": True, "timeouts": {"script": 3600000}}}})
        self.version = "Firefox/" + self.caps["capabilities"]["browserVersion"]
    def recv(self):
        while b":" not in self.buf: self.fill()
        n, self.buf = self.buf.split(b":", 1); n = int(n)
        while len(self.buf) < n: self.fill()
        m, self.buf = self.buf[:n], self.buf[n:]
        return json.loads(m)
    def fill(self):
        b = self.s.recv(1 << 20)
        if not b: raise RuntimeError("Firefox is gone")
        self.buf += b
    def cmd(self, name, params={}):
        with self.lock:
            self.n += 1
            m = json.dumps([0, self.n, name, params]).encode()
            self.s.sendall(str(len(m)).encode() + b":" + m)
            while True:
                r = self.recv()
                if r[0] == 1 and r[1] == self.n: break
            if r[2]: raise RuntimeError(f"{name}: {r[2].get('error')}: {r[2].get('message')}")
            return r[3]
    def go(self, url): self.cmd("WebDriver:Navigate", {"url": url})
    def js(self, code, timeout=900):
        r = self.cmd("WebDriver:ExecuteAsyncScript", {"script": "const done = arguments[arguments.length-1]; (async()=>{" + code + "\n})().then(v=>done({v}), e=>done({e: String(e) + ' ' + (e && e.stack)}));", "args": [], "sandbox": None})
        r = r["value"]
        if "e" in r: raise RuntimeError(r["e"])
        return r.get("v")
    def page(self, url=None):
        if url: self.go(url)
        return self
    def close(self):
        try: self.cmd("Marionette:Quit", {"flags": ["eForceQuit"]})
        except Exception: pass
        try: self.p.wait(10)
        except Exception: self.p.kill()

def serve(ns, addr, root):
    """A static web server in the namespace."""
    import http.server, functools
    class H(http.server.SimpleHTTPRequestHandler):
        def log_message(self, *a): pass
        def end_headers(self):
            self.send_header("Cache-Control", "no-store"); super().end_headers()
    h = functools.partial(H, directory=root)
    srv = in_ns(ns, lambda: http.server.ThreadingHTTPServer(addr, h))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
