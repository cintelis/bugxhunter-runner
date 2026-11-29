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
 * The page is hostile until shown otherwise. So the browser cannot outlive this program
 * (it is killed when this program ends, however it ends), everything is read in a world the
 * page's scripts cannot reach, and the report is printed whatever the page does.
 *
 * It prints plain text and exits. No dependency beyond Node and a Chromium binary: it talks
 * to the browser over the DevTools protocol itself.
 *
 *   bxh-browser "<url>" [--cookies <jar>] [--headers <file>] [--wait <seconds>] [--show a,b,c]
 *   --show: any of requests, forms, links, text, console (default: requests,forms,console)
 */
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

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
export function isInternalHost(hostname) {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (h === "localhost" || h.endsWith(".localhost") || h.endsWith(".internal") || h.endsWith(".local")) return true;
  if (/^\d+\.\d+\.\d+\.\d+$/.test(h)) return /^(?:0\.|10\.|127\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(h);
  if (h.includes(":")) return h === "::1" || h === "::" || /^f[cd]/.test(h) || /^fe[89ab]/.test(h) || h.startsWith("::ffff:");
  return !h.includes("."); // a single label: a name only this network resolves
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
  for (const name of ["WebSocket", "WebTransport", "RTCPeerConnection", "webkitRTCPeerConnection", "SharedWorker"]) {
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
  t = t.replace(/\s+/g, " ").trim();
  return t.length > n ? `${t.slice(0, n)}…` : t;
};

/**
 * The blocked requests for the report. Writes first, and one line for each distinct method
 * and place, with a count: a page cannot bury the one that matters under forty of another.
 */
export function summariseBlocked(blocked, max = 60) {
  const seen = new Map();
  for (const b of blocked) {
    let where = b.url;
    try { const u = new URL(b.url); where = `${u.origin}${u.pathname}`; } catch { /* as written */ }
    const key = `${b.method} ${where} (${b.why})`;
    seen.set(key, (seen.get(key) ?? 0) + 1);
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

function findBinary(name) {
  if (name.includes("/")) return fs.existsSync(name) ? name : "";
  for (const dir of (process.env.PATH ?? "").split(path.delimiter)) {
    const full = path.join(dir, name);
    if (dir && fs.existsSync(full)) return full;
  }
  return "";
}

async function main() {
  let args;
  try { args = readArgs(process.argv.slice(2)); } catch (e) { process.stderr.write(`bxh-browser: ${e.message}\n`); process.exit(2); }
  const scope = new URL(args.url).origin;
  let cookies = [], extra = [];
  try {
    if (args.cookies) cookies = readJar(fs.readFileSync(args.cookies, "utf8"));
    if (args.headers) extra = readHeaders(fs.readFileSync(args.headers, "utf8"));
  } catch (e) { process.stderr.write(`bxh-browser: could not read the session file: ${e.message}\n`); process.exit(2); }
  const bin = findBinary(process.env.BXH_CHROMIUM || "chromium");
  if (!bin) { process.stderr.write("bxh-browser: this agent image has no browser (chromium was not found)\n"); process.exit(2); }

  const profile = fs.mkdtempSync(path.join(os.tmpdir(), "bxh-browser-"));
  const flags = [
    "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--no-first-run", "--no-default-browser-check",
    "--disable-background-networking", "--disable-component-update", "--disable-sync", "--disable-extensions", "--mute-audio",
    "--disable-domain-reliability", "--no-pings", "--disable-client-side-phishing-detection", "--disable-default-apps", "--disable-breakpad",
    // Chromium turns http://host into https://host on its own: the target is the URL that was given.
    "--disable-features=HttpsUpgrades,HttpsFirstBalancedModeAutoEnable,Translate,MediaRouter,OptimizationHints,OptimizationGuideModelDownloading,AutofillServerCommunication,CertificateTransparencyComponentUpdater",
    // The browser's own calls home, which no page asked for.
    "--host-resolver-rules=MAP clients1.google.com ~NOTFOUND,MAP clients2.google.com ~NOTFOUND,MAP clients3.google.com ~NOTFOUND,MAP clients4.google.com ~NOTFOUND,MAP update.googleapis.com ~NOTFOUND,MAP clientservices.googleapis.com ~NOTFOUND,MAP optimizationguide-pa.googleapis.com ~NOTFOUND,MAP safebrowsing.googleapis.com ~NOTFOUND,MAP content-autofill.googleapis.com ~NOTFOUND,MAP accounts.google.com ~NOTFOUND,MAP *.gvt1.com ~NOTFOUND",
    `--user-data-dir=${profile}`, "--remote-debugging-port=0", "about:blank",
  ];
  // The browser must not outlive this program: a page left running after the filter is gone
  // could send anything. A small shell holds it: when this program ends, however it ends,
  // its end of the pipe closes, `cat` returns, and the shell kills its whole process group.
  // It also removes the profile, which this program cannot do if it was killed outright.
  const child = spawn("sh", ["-c", '"$@" & cat >/dev/null 2>&1; kill -9 $! 2>/dev/null; sleep 0.3; rm -rf "$BXH_PROFILE" 2>/dev/null; kill -9 -- -$$ 2>/dev/null', "sh", bin, ...flags], {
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
    for (let i = 0; i < 5; i++) {
      try { fs.rmSync(profile, { recursive: true, force: true }); break; } catch { await sleep(200); }
    }
  };

  // What is known so far. The report is printed from this whatever happens next.
  const requests = new Map(), order = [];
  const blocked = [], dialogs = [], logs = [], refused = [], sockets = [];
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
    out.push(`sent as: ${cookies.length || extra.length ? `the captured session (${cookies.length} cookie${cookies.length === 1 ? "" : "s"}, ${extra.length} header${extra.length === 1 ? "" : "s"})` : "logged out"}`);
    if (st.stopped) out.push(`STOPPED: ${st.stopped}`);
    out.push("", `DIALOGS (${dialogs.length})${dialogs.length ? "" : ": none opened"}`, ...dialogs.map((d) => `  ${d}`));
    const writes = blocked.filter((b) => b.method !== "GET" && b.method !== "HEAD").length;
    out.push("", `BLOCKED (${blocked.length}${writes ? `, ${writes} of them writes` : ""})${blocked.length ? ": the page tried these and they were not sent" : ": nothing"}`, ...summariseBlocked(blocked));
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
    child.stderr.on("data", (d) => { buf += d; const m = /DevTools listening on (ws:\/\/\S+)/.exec(buf); if (m) resolve(m[1]); });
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
        if (blocked.length < 2000) blocked.push({ method: String(req.method), url: String(req.url), why: d.why });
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
      if (!requests.has(id) && order.length < 2000) order.push(id);
      requests.set(id, { method: p.request.method, url: p.request.url });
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
  if (args.show.includes("forms")) st.forms = asList(await read(`JSON.stringify([...document.forms].slice(0, 20).map(f => ({ action: String(f.getAttribute('action') || ''), method: String(f.getAttribute('method') || 'get'), fields: [...f.elements].filter(e => e.name).slice(0, 30).map(e => String(e.name) + ':' + String(e.type || e.tagName).toLowerCase()) })))`));
  if (args.show.includes("links")) st.links = asList(await read(`JSON.stringify([...new Set([...document.querySelectorAll('a[href]')].map(a => String(a.href)).filter(h => h.startsWith(location.origin)))].slice(0, 200))`));
  if (args.show.includes("text")) st.text = (await read("String(document.body ? document.body.innerText : '')")) ?? null;
  await end(0);
}

// Run only as a program: the tests import the pure parts.
if (process.argv[1] && fs.realpathSync(process.argv[1]) === fs.realpathSync(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1"))) {
  main().catch((e) => { process.stderr.write(`bxh-browser: ${e?.message ?? e}\n`); process.exit(2); });
}
