#!/usr/bin/env node
/**
 * bxh-browser: load one page of the target in a headless browser and say what happened.
 *
 * curl sees what the server sends. A page that builds itself with JavaScript, a redirect a
 * script performs, a request the page makes on its own, markup that a browser would run:
 * those need a browser. This is the smallest one that is safe to hand to an agent:
 *
 *   - one page, the URL it is given, and nothing typed or clicked;
 *   - the top frame may not leave that URL's origin (a navigation or redirect elsewhere is
 *     blocked and reported, which is also how a script-driven open redirect shows);
 *   - only GET and HEAD leave the browser, from the page, its frames and its workers (a
 *     page's own POSTs are blocked and reported), so loading a page changes nothing;
 *   - no WebSocket, WebTransport, WebRTC, service worker, shared worker, popup or download;
 *   - no request to an internal address other than the target itself;
 *   - a session, when given, goes with the top frame's own requests to the target only;
 *   - a dialog (alert, confirm, prompt) is dismissed and reported: one that carries a marker
 *     the tester supplied is proof that injected script ran.
 *
 * The page is hostile until shown otherwise, and a browser has more ways to reach the
 * network than a program driving it can watch (two independent reviews each found some). So
 * the rule about what may leave is not kept inside the browser. The browser is given one way
 * out, a proxy in this program, and the proxy lets through GET and HEAD to addresses that
 * are not internal, and nothing else: no other method, no socket upgrade, whatever frame,
 * worker or feature asked. When this program ends, the proxy ends, and the browser has no
 * network at all. On top of that the browser is killed when this program ends, everything
 * is read in a world the page's scripts cannot reach, and the report is printed whatever
 * the page does.
 *
 * It prints plain text and exits. No dependency beyond Node and a Chromium binary: it talks
 * to the browser over the DevTools protocol itself.
 *
 *   bxh-browser "<url>" [--cookies <jar>] [--headers <file>] [--wait <seconds>] [--show a,b,c]
 *   --show: any of requests, forms, links, text, console (default: requests,forms,console)
 */
import { execFileSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import dns from "node:dns";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import { fileURLToPath } from "node:url";

const SHOWABLE = ["requests", "forms", "links", "text", "console"];
const MAX_WAIT = 15;
const HARD_LIMIT_MS = 60_000;

/** Read the command line: one URL, and the few flags there are. */
export function readArgs(argv) {
  const out = { url: "", cookies: "", headers: "", wait: 4, show: ["requests", "forms", "console"] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--cookies" || a === "--headers" || a === "--wait" || a === "--show") {
      const v = argv[++i];
      if (v === undefined) throw new Error(`${a} needs a value`);
      if (a === "--cookies") out.cookies = v;
      else if (a === "--headers") out.headers = v;
      else if (a === "--wait") {
        if (!/^\d{1,2}$/.test(v) || Number(v) < 1 || Number(v) > MAX_WAIT) throw new Error(`--wait is 1 to ${MAX_WAIT} seconds`);
        out.wait = Number(v);
      } else {
        const list = v.split(",");
        if (!list.length || list.some((x) => !SHOWABLE.includes(x))) throw new Error(`--show takes any of: ${SHOWABLE.join(", ")}`);
        out.show = list;
      }
      continue;
    }
    if (a.startsWith("-")) throw new Error(`unknown flag ${a}`);
    if (out.url) throw new Error("one URL at a time");
    out.url = a;
  }
  let u;
  try { u = new URL(out.url); } catch { throw new Error("give one http(s) URL"); }
  if (u.protocol !== "http:" && u.protocol !== "https:") throw new Error("give one http(s) URL");
  if (u.username || u.password) throw new Error("no user name or password in the URL");
  return out;
}

/** A Netscape cookie jar (what curl reads) as DevTools cookies. Expired and malformed lines are left out. */
export function readJar(text, now = Date.now()) {
  const cookies = [];
  for (let line of text.split(/\r?\n/)) {
    let httpOnly = false;
    if (line.startsWith("#HttpOnly_")) { httpOnly = true; line = line.slice(10); }
    else if (!line || line.startsWith("#")) continue;
    const f = line.split("\t");
    if (f.length < 7) continue;
    const [domain, , cookiePath, secure, expires, name, value] = f;
    const exp = Number(expires);
    if (exp > 0 && exp * 1000 <= now) continue;
    cookies.push({ name, value, domain, path: cookiePath || "/", secure: secure === "TRUE", httpOnly, ...(exp > 0 ? { expires: exp } : {}) });
  }
  return cookies;
}

/** A header file (`Name: value` a line, what `curl -H @file` reads) as a list. */
export function readHeaders(text) {
  const out = [];
  for (const line of text.split(/\r?\n/)) {
    const c = line.indexOf(":");
    if (c > 0) out.push({ name: line.slice(0, c).trim(), value: line.slice(c + 1).trim() });
  }
  return out;
}

/** A host name that is this machine, a private network, or a bare name such as another container's. */
const INTERNAL = new net.BlockList();
for (const [range, bits] of [["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12],
  ["192.0.0.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["224.0.0.0", 4], ["240.0.0.0", 4]]) INTERNAL.addSubnet(range, bits, "ipv4");
// Loopback, unspecified, unique-local, link-local, the old site-local, multicast, and the ranges that carry an IPv4 address inside.
for (const [range, bits] of [["fc00::", 7], ["fe80::", 10], ["fec0::", 10], ["ff00::", 8], ["64:ff9b::", 96], ["2002::", 16]]) INTERNAL.addSubnet(range, bits, "ipv6");

/** An IPv6 address in its one canonical spelling (`0:0:0:0:0:0:0:1` is `::1`), or "" when it is not one. */
function canonicalV6(h) {
  try { return new URL(`http://[${h}]/`).hostname.replace(/^\[|\]$/g, ""); } catch { return ""; }
}

export function isInternalHost(hostname) {
  const h = String(hostname).toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, ""); // `localhost.` is localhost
  const family = net.isIP(h);
  if (family === 4) return INTERNAL.check(h, "ipv4"); // by range, however the address is spelled
  if (family === 6) {
    const c = canonicalV6(h);
    // Unspecified, loopback, an IPv4 address carried in the low bits (::7f00:1, ::ffff:127.0.0.1), then the listed ranges.
    return !c || c === "::" || /^::(?:ffff:)?[0-9a-f]{1,4}(?::[0-9a-f]{1,4})?$/.test(c) || INTERNAL.check(c, "ipv6");
  }
  if (h === "localhost" || /\.(?:localhost|internal|local|lan|corp|intranet|svc|home\.arpa)$/.test(h)) return true;
  // A number that is not a plain address (2130706433, 0x7f.1, 127.1): some resolvers read it as one. What it
  // resolves to is judged again at the proxy; the spelling is refused as well.
  if (/^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+))*$/.test(h)) return true;
  return !h.includes("."); // a single label: a name only this network resolves
}

/**
 * The rule at the network, for one request as the proxy sees it. Pure. `address` is what the
 * name resolved to: the test is on where the request would really go, so a public-looking
 * name that points at an internal address is refused like the address itself.
 */
export function proxyDecide(req, scope) {
  const s = new URL(scope);
  const scopePort = s.port || (s.protocol === "https:" ? "443" : "80");
  const bare = (h) => String(h).toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, ""); // an IPv6 literal with or without its brackets
  const inScope = `${req.scheme}:` === s.protocol && bare(req.host) === bare(s.hostname) && String(req.port) === scopePort;
  if (req.upgrade) return { allow: false, inScope, why: "a socket is not a read" };
  if (req.method !== "GET" && req.method !== "HEAD") return { allow: false, inScope, why: `${req.method} is not a read` };
  if (!inScope && (isInternalHost(req.host) || (req.address && isInternalHost(req.address)))) return { allow: false, inScope, why: "an internal address that is not the target" };
  return { allow: true, inScope };
}

/**
 * What to do with one request the page wants to make. Pure, so it can be tested without a
 * browser: `scope` is the origin of the URL the tool was given.
 */
export function decide(req, scope) {
  let u;
  try { u = new URL(req.url); } catch { return { action: "block", why: "not a URL" }; }
  if (u.protocol === "data:" || u.protocol === "blob:" || u.protocol === "about:") return { action: "continue", inScope: false };
  if (u.protocol !== "http:" && u.protocol !== "https:") return { action: "block", why: `scheme ${u.protocol}` };
  const inScope = u.origin === scope;
  if (req.method !== "GET" && req.method !== "HEAD") return { action: "block", why: `${req.method} is not a read` };
  if (req.topFrameDocument && !inScope) return { action: "block", why: "the top frame may not leave the target" };
  // The page runs inside the agent's network: it must not reach what only that network can.
  if (!inScope && isInternalHost(u.hostname)) return { action: "block", why: "an internal address that is not the target" };
  return { action: "continue", inScope };
}

/**
 * What a target the browser starts is allowed to be. A frame or a dedicated worker belongs
 * to the page and its requests pass the same test. Anything else that could send requests
 * of its own, out of reach of that test or after the page is gone, is never started.
 */
export function targetPolicy(type) {
  if (type === "iframe") return "frame";
  if (type === "worker") return "worker";
  return "refuse"; // service_worker, shared_worker, a second page (a popup), anything new
}

/**
 * Run in every document before its own scripts: the ways to talk to a server that are not
 * requests the tool can read. A page that needs one will be incomplete, and says so in its console.
 */
export const GUARD = `(() => {
  const gone = (name) => function () { try { console.warn("bxh-browser: " + name + " is not available in this browser"); } catch {} throw new DOMException(name + " is disabled", "NotSupportedError"); };
  for (const name of ["WebSocket", "WebSocketStream", "WebTransport", "RTCPeerConnection", "webkitRTCPeerConnection", "SharedWorker"]) {
    try { Object.defineProperty(self, name, { value: gone(name), configurable: false, writable: false }); } catch {}
  }
  try {
    const sw = self.navigator && self.navigator.serviceWorker;
    if (sw) Object.defineProperty(Object.getPrototypeOf(sw), "register", { value: () => Promise.reject(new DOMException("service workers are disabled", "SecurityError")), configurable: false, writable: false });
  } catch {}
})();`;

/** One line, whatever the page put in it: nothing page-written may start a line of the report. */
export const oneLine = (s, n = 300) => {
  let t;
  try { t = String(s); } catch { t = "(unreadable)"; }
  // Every kind of line break, every control character (a terminal acts on ESC), and the marks that reverse text.
  t = t.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]/g, " ").replace(/\s+/g, " ").trim();
  return t.length > n ? `${t.slice(0, n)}…` : t;
};

const blockedKey = (b) => {
  let where = String(b.url);
  try { const u = new URL(b.url); where = `${u.origin}${u.pathname}`; } catch { /* as written */ }
  return `${b.method} ${where} (${b.why})`;
};

/**
 * Keeps what was blocked, one entry a place with a count, so a page cannot fill the list with
 * noise until the request that matters no longer fits. Reads are capped; a write is always kept.
 */
export class BlockedLog {
  constructor(maxReads = 300, maxWrites = 2000) { this.map = new Map(); this.reads = 0; this.writes = 0; this.total = 0; this.writeTotal = 0; this.dropped = 0; this.maxReads = maxReads; this.maxWrites = maxWrites; }
  add(b) {
    if (b.own) { this.own = (this.own ?? 0) + 1; return; }
    if (b.note) { this.note = String(b.note); return; }
    const write = b.method !== "GET" && b.method !== "HEAD";
    this.total++;
    if (write) this.writeTotal++;
    const key = blockedKey(b), had = this.map.get(key);
    if (had) { had.n++; return; }
    if (write ? this.writes >= this.maxWrites : this.reads >= this.maxReads) { this.dropped++; return; }
    if (write) this.writes++; else this.reads++;
    this.map.set(key, { method: String(b.method), url: String(b.url).slice(0, 2000), why: String(b.why), n: 1 });
  }
  list() { return [...this.map.values()]; }
}

/**
 * The blocked requests for the report. Writes first, and one line for each distinct method
 * and place, with a count: a page cannot bury the one that matters under forty of another.
 */
export function summariseBlocked(blocked, max = 60) {
  const seen = new Map();
  for (const b of blocked) {
    const key = blockedKey(b);
    seen.set(key, (seen.get(key) ?? 0) + (b.n ?? 1));
  }
  const rows = [...seen.entries()].map(([text, n]) => ({ text: oneLine(text, 260), n, write: !/^(GET|HEAD) /.test(text) }));
  rows.sort((a, b) => Number(b.write) - Number(a.write));
  const lines = rows.slice(0, max).map((r) => `  ${r.text}${r.n > 1 ? ` ×${r.n}` : ""}`);
  if (rows.length > max) lines.push(`  … ${rows.length - max} more places`);
  return lines;
}

class Cdp {
  constructor(ws) {
    this.ws = ws; this.next = 1; this.waiting = new Map(); this.handlers = [];
    ws.addEventListener("message", (ev) => {
      let m;
      try { m = JSON.parse(typeof ev.data === "string" ? ev.data : Buffer.from(ev.data).toString("utf8")); } catch { return; }
      if (m.id && this.waiting.has(m.id)) {
        const { resolve, reject } = this.waiting.get(m.id);
        this.waiting.delete(m.id);
        if (m.error) reject(new Error(m.error.message)); else resolve(m.result);
      } else if (m.method) {
        for (const h of this.handlers) { try { h(m.method, m.params ?? {}, m.sessionId); } catch { /* one bad event must not end the run */ } }
      }
    });
  }
  send(method, params = {}, sessionId) {
    const id = this.next++;
    return new Promise((resolve, reject) => {
      this.waiting.set(id, { resolve, reject });
      try { this.ws.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) })); } catch (e) { this.waiting.delete(id); reject(e); }
    });
  }
  on(handler) { this.handlers.push(handler); }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** One key and one certificate for every host: the browser is told to trust that key and no check of the name is needed. */
function makeCertificate(dir) {
  const key = path.join(dir, "proxy-key.pem"), cert = path.join(dir, "proxy-cert.pem");
  execFileSync("/usr/bin/openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-keyout", key, "-out", cert, "-days", "2", "-subj", "/CN=bxh-browser"], { stdio: "ignore" });
  const certPem = fs.readFileSync(cert), keyPem = fs.readFileSync(key);
  const spki = crypto.createHash("sha256").update(crypto.createPublicKey(certPem).export({ type: "spki", format: "der" })).digest("base64");
  return { key: keyPem, cert: certPem, spki };
}

/** Hosts the browser calls on its own account (updates, safe browsing, sign-in). Refused outright, and not counted against the page. */
const BROWSER_OWN = new Set(["update.googleapis.com", "clients1.google.com", "clients2.google.com", "clients3.google.com", "clients4.google.com",
  "clientservices.googleapis.com", "optimizationguide-pa.googleapis.com", "safebrowsing.googleapis.com", "content-autofill.googleapis.com", "accounts.google.com"]);
export const isBrowserOwn = (host) => { const h = String(host).toLowerCase().replace(/\.+$/, ""); return BROWSER_OWN.has(h) || h.endsWith(".gvt1.com"); };

const HOP = new Set(["connection", "proxy-connection", "keep-alive", "transfer-encoding", "te", "trailer", "upgrade", "proxy-authorization", "proxy-authenticate"]);

/**
 * The browser's one way out. A plain request arrives whole; an https one arrives as a tunnel,
 * which is opened here with the proxy's own certificate so that each request inside it can be
 * read and judged like a plain one. The real server's certificate is checked on the way out,
 * except for the target itself (a staging copy with a self-signed one is still the target).
 */
export async function startProxy(scope, cert, onBlocked, lookup = (name) => dns.promises.lookup(name)) {
  const refuse = (res, why) => { try { res.writeHead(403, { "content-type": "text/plain", "x-bxh-blocked": "1" }); res.end(`blocked by bxh-browser: ${why}`); } catch { /* gone */ } };
  // The target is the address its name had when the run began. A name that answers differently
  // later (rebinding) would otherwise carry the run, and its session, to an internal address.
  let pinned = "";
  const forward = async (req, res, scheme, host, port, pathAndQuery) => {
    res.on("error", () => {}); // a page can make any response fail half-way; that must end the response, not the run
    const shown = `${scheme}://${host}${(scheme === "https" && port === "443") || (scheme === "http" && port === "80") ? "" : `:${port}`}${pathAndQuery}`;
    let address = net.isIP(host.replace(/^\[|\]$/g, "")) ? host.replace(/^\[|\]$/g, "") : "";
    if (isBrowserOwn(host)) { onBlocked({ own: true }); return refuse(res, "the browser's own call home"); }
    const first = proxyDecide({ method: req.method, scheme, host, port, upgrade: Boolean(req.headers.upgrade) }, scope);
    if (!first.allow) { onBlocked({ method: req.headers.upgrade ? "SOCKET" : req.method, url: shown, why: first.why }); return refuse(res, first.why); }
    if (!address && first.inScope && pinned) address = pinned;
    if (!address) {
      try { address = (await lookup(host.replace(/\.+$/, ""))).address; } catch { try { res.writeHead(502); res.end(); } catch { /* gone */ } return; }
      if (first.inScope) pinned ||= address; // the first answer, whichever request got it
    }
    const d = proxyDecide({ method: req.method, scheme, host, port, address }, scope);
    if (!d.allow) { onBlocked({ method: req.method, url: shown, why: d.why }); return refuse(res, d.why); }
    const headers = {};
    for (let i = 0; i < req.rawHeaders.length; i += 2) {
      const name = req.rawHeaders[i];
      if (!HOP.has(name.toLowerCase())) headers[name] = headers[name] === undefined ? req.rawHeaders[i + 1] : [].concat(headers[name], req.rawHeaders[i + 1]);
    }
    const up = (scheme === "https" ? https : http).request({
      host: address, port: Number(port), method: req.method, path: pathAndQuery, headers, agent: false, setHost: false,
      ...(scheme === "https" ? { servername: net.isIP(host) ? undefined : host.replace(/\.+$/, ""), rejectUnauthorized: !d.inScope } : {}),
    }, (ur) => {
      // The target's own certificate is accepted whatever it is (a staging copy has a self-signed one): note when it was not valid.
      if (d.inScope && scheme === "https" && ur.socket?.authorized === false) onBlocked({ note: `the target's certificate did not verify (${ur.socket.authorizationError})` });
      const raw = [];
      for (let i = 0; i < ur.rawHeaders.length; i += 2) if (!HOP.has(ur.rawHeaders[i].toLowerCase())) raw.push(ur.rawHeaders[i], ur.rawHeaders[i + 1]);
      try { res.writeHead(ur.statusCode ?? 502, raw); } catch { return ur.destroy(); }
      ur.on("error", () => res.destroy()); // a broken body upstream: cut the response, do not finish it
      ur.pipe(res);
    });
    up.setTimeout(30_000, () => up.destroy());
    up.on("error", () => { try { if (res.headersSent) res.destroy(); else { res.writeHead(502); res.end(); } } catch { /* gone */ } });
    res.on("close", () => up.destroy());
    up.end(); // a read has no body
  };
  const noSocket = (req, socket, where) => { onBlocked({ method: "SOCKET", url: where, why: "a socket is not a read" }); socket.destroy(); };

  // Requests read out of an opened tunnel.
  const inner = http.createServer((req, res) => {
    const t = req.socket.bxh ?? {};
    void forward(req, res, "https", String(t.host), String(t.port), req.url ?? "/").catch(() => { try { res.destroy(); } catch { /* gone */ } });
  });
  inner.on("upgrade", (req, socket) => noSocket(req, socket, `wss://${req.socket.bxh?.host}:${req.socket.bxh?.port}${req.url}`));
  // A request the parser will not read (a method it does not know, headers too large) is refused by being dropped: say so.
  const unread = (socket, where) => { onBlocked({ method: "REQUEST", url: where, why: "a request the proxy could not read, so it was dropped" }); socket.destroy(); };
  inner.on("clientError", (_e, socket) => unread(socket, `https://${socket.bxh?.host}:${socket.bxh?.port}/`));

  const outer = http.createServer((req, res) => {
    let u;
    try { u = new URL(req.url ?? ""); } catch { return refuse(res, "not a proxy request"); }
    if (u.protocol !== "http:") return refuse(res, `scheme ${u.protocol}`);
    void forward(req, res, "http", u.hostname, u.port || "80", `${u.pathname}${u.search}`).catch(() => { try { res.destroy(); } catch { /* gone */ } });
  });
  outer.on("upgrade", (req, socket) => noSocket(req, socket, String(req.url)));
  outer.on("clientError", (_e, socket) => unread(socket, "(a plain request)"));
  outer.on("connect", (req, socket) => {
    const m = /^(\[[0-9a-fA-F:.]+\]|[^:]+):(\d{1,5})$/.exec(req.url ?? "");
    if (!m) return socket.destroy();
    socket.on("error", () => {});
    socket.write("HTTP/1.1 200 Connection Established\r\n\r\n");
    // Whatever is spoken inside must be TLS, then HTTP/1.1: a plain-text socket handshake in a tunnel ends here.
    const secure = new tls.TLSSocket(socket, { isServer: true, key: cert.key, cert: cert.cert, ALPNProtocols: ["http/1.1"] });
    secure.bxh = { host: m[1].replace(/^\[|\]$/g, ""), port: m[2] };
    // Not TLS inside the tunnel: a plain ws:// socket, or some other protocol. It ends here; say that it was tried.
    let spoke = false;
    secure.once("secure", () => { spoke = true; });
    secure.on("error", () => { if (!spoke) { spoke = true; onBlocked({ method: "SOCKET", url: `${secure.bxh.host}:${secure.bxh.port}`, why: "a tunnel that is not https: a socket is not a read" }); } secure.destroy(); });
    inner.emit("connection", secure);
  });
  await new Promise((resolve, reject) => { outer.once("error", reject); outer.listen(0, "127.0.0.1", resolve); });
  return { port: outer.address().port, close: () => { try { outer.close(); outer.closeAllConnections?.(); inner.closeAllConnections?.(); } catch { /* closing */ } } };
}

/** Where Debian and its relatives put Chromium. Fixed places: the browser to run is not something the environment gets to choose. */
const BROWSERS = ["/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/lib/chromium/chromium"];
const findBinary = () => BROWSERS.find((b) => fs.existsSync(b)) ?? "";

async function main() {
  let args;
  try { args = readArgs(process.argv.slice(2)); } catch (e) { process.stderr.write(`bxh-browser: ${e.message}\n`); process.exit(2); }
  const scope = new URL(args.url).origin;
  let cookies = [], extra = [];
  try {
    if (args.cookies) cookies = readJar(fs.readFileSync(args.cookies, "utf8"));
    if (args.headers) extra = readHeaders(fs.readFileSync(args.headers, "utf8"));
  } catch (e) { process.stderr.write(`bxh-browser: could not read the session file: ${e.message}\n`); process.exit(2); }
  const bin = findBinary();
  if (!bin) { process.stderr.write("bxh-browser: this agent image has no browser (chromium was not found)\n"); process.exit(2); }

  const profile = fs.mkdtempSync(path.join(os.tmpdir(), "bxh-browser-"));
  const blocked = new BlockedLog();
  let proxy, cert;
  try {
    cert = makeCertificate(profile);
    proxy = await startProxy(scope, cert, (b) => blocked.add(b));
  } catch (e) {
    fs.rmSync(profile, { recursive: true, force: true });
    process.stderr.write(`bxh-browser: the proxy the browser must go through could not be started (${oneLine(e?.message)})\n`);
    process.exit(2);
  }
  const flags = [
    // The one way out. Loopback goes through it too, QUIC and WebRTC's own UDP are off: nothing has another road.
    `--proxy-server=http://127.0.0.1:${proxy.port}`, "--proxy-bypass-list=<-loopback>", `--ignore-certificate-errors-spki-list=${cert.spki}`,
    "--disable-quic", "--force-webrtc-ip-handling-policy=disable_non_proxied_udp", "--webrtc-ip-handling-policy=disable_non_proxied_udp",
    "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--no-first-run", "--no-default-browser-check",
    "--disable-background-networking", "--disable-component-update", "--disable-sync", "--disable-extensions", "--mute-audio",
    "--disable-domain-reliability", "--no-pings", "--disable-client-side-phishing-detection", "--disable-default-apps", "--disable-breakpad",
    // Chromium turns http://host into https://host on its own: the target is the URL that was given.
    "--disable-features=HttpsUpgrades,HttpsFirstBalancedModeAutoEnable,Translate,MediaRouter,OptimizationHints,OptimizationGuideModelDownloading,AutofillServerCommunication,CertificateTransparencyComponentUpdater",
    // The browser resolves no name itself: the proxy does that for every request. Without this, WebRTC (a TURN
    // server's name, an ICE candidate's) made Chromium send DNS queries of the page's choosing, outside the proxy.
    "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1",
    `--user-data-dir=${profile}`, "--remote-debugging-port=0", "about:blank",
  ];
  // The browser must not outlive this program: a page left running after the filter is gone
  // could send anything. A small shell holds it: when this program ends, however it ends,
  // its end of the pipe closes, `cat` returns, and the shell kills its whole process group.
  // It also removes the profile, which this program cannot do if it was killed outright.
  const child = spawn("sh", ["-c", '"$@" & cat >/dev/null 2>&1; kill -9 $! 2>/dev/null; for p in $(pgrep -g $$ 2>/dev/null); do [ "$p" != "$$" ] && kill -9 "$p" 2>/dev/null; done; sleep 0.3; rm -rf "$BXH_PROFILE" 2>/dev/null; kill -9 -- -$$ 2>/dev/null', "sh", bin, ...flags], {
    detached: true, // its own process group, so the kill takes the browser's children with it
    stdio: ["pipe", "ignore", "pipe"],
    // Everything the browser writes goes in the profile, and goes with it.
    env: { ...process.env, BXH_PROFILE: profile, HOME: profile, TMPDIR: profile, XDG_CONFIG_HOME: path.join(profile, "config"), XDG_CACHE_HOME: path.join(profile, "cache") },
  });
  const gone = new Promise((resolve) => child.on("exit", resolve));
  let cleaned = false;
  const cleanup = async () => {
    if (cleaned) return;
    cleaned = true;
    // Close the pipe: the shell kills the browser, removes the profile and then its own group.
    try { child.stdin.end(); } catch { /* closed */ }
    await Promise.race([gone, sleep(3000)]);
    try { process.kill(-child.pid, "SIGKILL"); } catch { /* already gone */ }
    proxy.close();
    for (let i = 0; i < 5; i++) {
      try { fs.rmSync(profile, { recursive: true, force: true }); break; } catch { await sleep(200); }
    }
  };

  // What is known so far. The report is printed from this whatever happens next.
  const requests = new Map(), order = [];
  const dialogs = [], logs = [], refused = [], sockets = [];
  const st = { status: 0, navError: "", finalUrl: args.url, title: "", forms: null, links: null, text: null, stopped: "" };
  let printed = false;
  const print = () => {
    if (printed) return;
    printed = true;
    const out = [];
    out.push(`PAGE ${oneLine(args.url, 2000)}`);
    out.push(`status: ${st.status || "none"}${st.navError ? ` (${oneLine(st.navError)})` : ""}`);
    out.push(`final URL: ${oneLine(st.finalUrl, 2000)}`);
    out.push(`title: ${oneLine(st.title, 200)}`);
    if (blocked.note) out.push(`note: ${oneLine(blocked.note, 200)}`);
    out.push(`sent as: ${cookies.length || extra.length ? `the captured session (${cookies.length} cookie${cookies.length === 1 ? "" : "s"}, ${extra.length} header${extra.length === 1 ? "" : "s"})` : "logged out"}`);
    if (st.stopped) out.push(`STOPPED: ${st.stopped}`);
    out.push("", `DIALOGS (${dialogs.length})${dialogs.length ? "" : ": none opened"}`, ...dialogs.map((d) => `  ${d}`));
    out.push("", `BLOCKED (${blocked.total}${blocked.writeTotal ? `, ${blocked.writeTotal} of them writes or sockets` : ""})${blocked.total ? ": the page tried these and they were not sent" : ": nothing"}`, ...summariseBlocked(blocked.list()));
    if (blocked.dropped) out.push(`  … and ${blocked.dropped} more places than the list holds`);
    if (blocked.own) out.push(`  (${blocked.own} background call${blocked.own === 1 ? "" : "s"} of the browser's own, to its maker's update hosts, were refused too)`);
    if (refused.length) out.push("", `NOT STARTED (${refused.length}): the page tried to start these and they were not`, ...refused.slice(0, 20).map((r) => `  ${r}`));
    if (sockets.length) out.push("", `NOT READ-ONLY (${sockets.length}): a socket was opened in spite of the guard, and the page was closed at once`, ...sockets.slice(0, 10).map((r) => `  ${r}`));
    if (args.show.includes("requests")) {
      const list = order.map((id) => requests.get(id)).filter((r) => r && !r.url.startsWith("data:"));
      out.push("", `REQUESTS (${list.length})`);
      for (const r of list.slice(0, 150)) out.push(`  ${r.status ?? "---"} ${oneLine(r.method, 10)} ${oneLine(r.url, 220)}`);
      if (list.length > 150) out.push(`  … ${list.length - 150} more`);
    }
    if (args.show.includes("forms")) {
      const list = Array.isArray(st.forms) ? st.forms : [];
      out.push("", `FORMS (${list.length})${st.forms === null ? ": not read" : ""}`);
      for (const f of list.slice(0, 20)) out.push(`  ${oneLine(f?.method, 10).toUpperCase()} ${oneLine(f?.action || "(this page)", 160)} [${oneLine(Array.isArray(f?.fields) ? f.fields.join(", ") : "", 400)}]`);
    }
    if (args.show.includes("links")) {
      const list = Array.isArray(st.links) ? st.links : [];
      out.push("", `LINKS on this origin (${list.length})${st.links === null ? ": not read" : ""}`, ...list.slice(0, 200).map((l) => `  ${oneLine(l, 220)}`));
    }
    if (args.show.includes("console")) out.push("", `CONSOLE (${logs.length})`, ...logs.map((l) => `  ${l}`));
    // The page's text last, every line of it indented: nothing in it can pass for a section above.
    if (args.show.includes("text")) out.push("", `TEXT${st.text === null ? ": not read" : ""}`, ...String(st.text ?? "").slice(0, 6000).split(/\r?\n/).map((l) => `  | ${l.replace(/\s+/g, " ")}`).filter((l) => l.trim() !== "|"));
    process.stdout.write(out.join("\n") + "\n");
  };
  let ending = false;
  const end = async (code, why) => {
    if (ending) return;
    ending = true;
    // Stop the browser first: once it is gone nothing more can leave it, and then say what was seen.
    await cleanup();
    if (why) st.stopped = why;
    try { print(); } catch (e) { process.stdout.write(`bxh-browser: the report could not be written (${oneLine(e?.message)})\n`); }
    process.exit(code);
  };
  for (const sig of ["SIGTERM", "SIGINT", "SIGHUP"]) process.on(sig, () => void end(1, `this program was told to stop (${sig})`));
  process.on("uncaughtException", (e) => void end(1, `an internal error (${oneLine(e?.message)})`));
  process.on("unhandledRejection", (e) => void end(1, `an internal error (${oneLine(e?.message ?? e)})`));
  setTimeout(() => void end(1, "the page did not finish within a minute"), HARD_LIMIT_MS);

  const wsUrl = await new Promise((resolve, reject) => {
    let buf = "";
    child.stderr.on("data", (d) => { if (buf.length < 65_536) buf += d; const m = /DevTools listening on (ws:\/\/\S+)/.exec(buf); if (m) resolve(m[1]); });
    child.on("error", () => reject(new Error("the browser could not be started")));
    child.on("exit", () => reject(new Error("the browser exited before it was ready")));
    setTimeout(() => reject(new Error("the browser did not start in 20 seconds")), 20_000);
  }).catch(async (e) => { await cleanup(); process.stderr.write(`bxh-browser: ${e.message}\n`); process.exit(2); });

  const ws = new WebSocket(wsUrl);
  await new Promise((resolve, reject) => { ws.addEventListener("open", resolve); ws.addEventListener("error", () => reject(new Error("could not reach the browser"))); })
    .catch(async (e) => { await cleanup(); process.stderr.write(`bxh-browser: ${e.message}\n`); process.exit(2); });
  ws.addEventListener("close", () => void end(1, "the browser went away"));
  const cdp = new Cdp(ws);

  let mainSession = "", mainFrame = "", loaded = false;
  const auto = { autoAttach: true, waitForDebuggerOnStart: true, flatten: true };
  const quiet = (p) => p.catch(() => {});

  /** A frame of the page, in a process of its own: the same filter, the same guard, then let it run. */
  const setUpFrame = async (sid) => {
    await quiet(cdp.send("Fetch.enable", { patterns: [{ urlPattern: "*" }] }, sid));
    await quiet(cdp.send("Network.enable", {}, sid));
    await quiet(cdp.send("Page.enable", {}, sid));
    await quiet(cdp.send("Page.addScriptToEvaluateOnNewDocument", { source: GUARD, runImmediately: true }, sid));
    await quiet(cdp.send("Target.setAutoAttach", auto, sid));
  };

  cdp.on((method, p, sid) => {
    if (method === "Target.attachedToTarget") {
      const info = p.targetInfo ?? {}, kid = p.sessionId;
      if (info.type === "page" && !mainSession) { mainSession = kid; return; }
      const policy = targetPolicy(info.type);
      if (policy === "frame") {
        void setUpFrame(kid).then(() => quiet(cdp.send("Runtime.runIfWaitingForDebugger", {}, kid)));
      } else if (policy === "worker") {
        // A worker has its own globals: take the sockets away before its first line runs. Its requests pass the page's filter.
        void quiet(cdp.send("Runtime.evaluate", { expression: GUARD }, kid))
          .then(() => quiet(cdp.send("Target.setAutoAttach", auto, kid)))
          .then(() => quiet(cdp.send("Runtime.runIfWaitingForDebugger", {}, kid)));
      } else {
        // Held where it started, waiting for a debugger that never lets it go, and closed.
        // The browser's own interface pieces (chrome://…) are held too, and not worth a line.
        if (!/^chrome(-untrusted)?:/.test(String(info.url ?? "")) && refused.length < 50) refused.push(`${oneLine(info.type, 30)} ${oneLine(info.url, 200)}`);
        void quiet(cdp.send("Target.closeTarget", { targetId: info.targetId }));
      }
      return;
    }
    if (method === "Fetch.requestPaused") {
      const top = sid === mainSession && p.frameId === mainFrame;
      const req = { url: p.request.url, method: p.request.method, topFrameDocument: top && p.resourceType === "Document" };
      const d = decide(req, scope);
      if (d.action === "block") {
        blocked.add({ method: String(req.method), url: String(req.url), why: d.why });
        void quiet(cdp.send("Fetch.failRequest", { requestId: p.requestId, errorReason: "BlockedByClient" }, sid));
        return;
      }
      // The session's headers go with the top frame's own requests to the target, and with nothing else:
      // not with a frame's, whatever site it is from. Cookies are the browser's business.
      const headers = d.inScope && top && extra.length
        ? [...Object.entries(p.request.headers).filter(([k]) => !extra.some((h) => h.name.toLowerCase() === k.toLowerCase())).map(([name, value]) => ({ name, value: String(value) })), ...extra]
        : undefined;
      void quiet(cdp.send("Fetch.continueRequest", { requestId: p.requestId, ...(headers ? { headers } : {}) }, sid));
      return;
    }
    if (method === "Network.webSocketCreated" || method === "Network.webTransportCreated") {
      // The guard should have made this impossible. If a page finds a way round it, stop everything.
      if (sockets.length < 20) sockets.push(oneLine(p.url, 200));
      void end(1, "the page opened a socket in spite of the guard");
      return;
    }
    if (method === "Network.requestWillBeSent") {
      const id = `${sid}:${p.requestId}`;
      if (!requests.has(id)) { if (order.length >= 2000) return; order.push(id); }
      requests.set(id, { method: p.request.method, url: String(p.request.url).slice(0, 2000) });
    } else if (method === "Network.responseReceived") {
      const r = requests.get(`${sid}:${p.requestId}`);
      if (r) r.status = p.response.status;
      if (sid === mainSession && p.type === "Document" && p.frameId === mainFrame) st.status = p.response.status;
    } else if (method === "Page.javascriptDialogOpening") {
      // Whose dialog it is matters: one from another site's frame says nothing about the target.
      let own = false;
      try { own = new URL(p.url).origin === scope; } catch { /* not a URL */ }
      if (dialogs.length < 20) dialogs.push(`${own ? "" : "other-site "}${oneLine(p.type, 12)}: ${oneLine(p.message ?? "", 300)}`);
      void quiet(cdp.send("Page.handleJavaScriptDialog", { accept: false }, sid));
    } else if (method === "Runtime.consoleAPICalled" && sid === mainSession) {
      if (logs.length < 40) logs.push(`${oneLine(p.type, 12)}: ${oneLine((p.args ?? []).map((a) => a.value ?? a.description ?? "").join(" "))}`);
    } else if (method === "Runtime.exceptionThrown" && sid === mainSession) {
      if (logs.length < 40) logs.push(`exception: ${oneLine(p.exceptionDetails?.exception?.description ?? p.exceptionDetails?.text ?? "")}`);
    } else if (method === "Page.loadEventFired" && sid === mainSession) loaded = true;
  });

  // Every target the browser has or starts comes to the handler above before it runs a line.
  await cdp.send("Browser.setDownloadBehavior", { behavior: "deny" }).catch(() => {});
  await cdp.send("Target.setAutoAttach", auto);
  for (let i = 0; i < 50 && !mainSession; i++) await sleep(100);
  if (!mainSession) return end(1, "the browser gave no page to work in");
  const S = (method, params) => cdp.send(method, params, mainSession);

  await S("Page.enable");
  await S("Runtime.enable");
  await S("Network.enable");
  mainFrame = (await S("Page.getFrameTree")).frameTree.frame.id;
  await S("Fetch.enable", { patterns: [{ urlPattern: "*" }] });
  await S("Page.addScriptToEvaluateOnNewDocument", { source: GUARD, runImmediately: true });
  await S("Target.setAutoAttach", auto);
  await quiet(S("Runtime.runIfWaitingForDebugger"));
  if (cookies.length) await S("Network.setCookies", { cookies }).catch((e) => end(2, `the cookie jar could not be loaded (${oneLine(e.message)})`));

  const nav = await S("Page.navigate", { url: args.url }).catch((e) => ({ errorText: e.message }));
  if (nav.errorText) st.navError = nav.errorText;
  for (let i = 0; i < 200 && !loaded && !nav.errorText; i++) await sleep(100);
  await sleep(args.wait * 1000);

  // Read the page from a world of its own: the page's scripts cannot change what `document.title`
  // or `JSON.stringify` mean here. Each read is on its own: one that fails leaves the rest.
  const world = await S("Page.createIsolatedWorld", { frameId: mainFrame, worldName: "bxh" }).then((r) => r.executionContextId).catch(() => undefined);
  const read = async (expression) => {
    if (world === undefined) return undefined;
    try {
      const r = await Promise.race([S("Runtime.evaluate", { expression, contextId: world, returnByValue: true }), sleep(4000).then(() => null)]);
      return r?.result?.value;
    } catch { return undefined; }
  };
  const asList = (v) => { try { const x = JSON.parse(String(v)); return Array.isArray(x) ? x : null; } catch { return null; } };
  st.finalUrl = (await read("String(location.href)")) ?? args.url;
  st.title = (await read("String(document.title)")) ?? "";
  if (args.show.includes("forms")) st.forms = asList(await read(`(() => { const attr = (el, n) => String(Element.prototype.getAttribute.call(el, n) || ''); const els = Object.getOwnPropertyDescriptor(HTMLFormElement.prototype, 'elements').get; return JSON.stringify([...document.querySelectorAll('form')].slice(0, 20).map(f => ({ action: attr(f, 'action'), method: attr(f, 'method') || 'get', fields: [...els.call(f)].filter(e => attr(e, 'name')).slice(0, 30).map(e => attr(e, 'name') + ':' + (attr(e, 'type') || String(e.localName))) }))); })()`));
  if (args.show.includes("links")) st.links = asList(await read(`JSON.stringify([...new Set([...document.querySelectorAll('a[href]')].map(a => String(a.href)).filter(h => h.startsWith(location.origin)))].slice(0, 200))`));
  if (args.show.includes("text")) st.text = (await read("String(document.body ? document.body.innerText : '')")) ?? null;
  await end(0);
}

// Run only as a program: the tests import the pure parts.
if (process.argv[1] && fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url))) {
  main().catch((e) => { process.stderr.write(`bxh-browser: ${e?.message ?? e}\n`); process.exit(2); });
}
