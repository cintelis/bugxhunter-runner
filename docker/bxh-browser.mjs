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
 *   - only GET and HEAD leave the browser, to any host (a page's own POSTs are blocked and
 *     reported), so loading a page changes nothing on the target;
 *   - a session, when given, goes to the target's origin only;
 *   - a dialog (alert, confirm, prompt) is dismissed and reported: one that carries a marker
 *     the tester supplied is proof that injected script ran.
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

function fail(message) {
  process.stderr.write(`bxh-browser: ${message}\n`);
  process.exit(2);
}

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
  return { action: "continue", inScope };
}

class Cdp {
  constructor(ws) {
    this.ws = ws; this.next = 1; this.waiting = new Map(); this.handlers = [];
    ws.addEventListener("message", (ev) => {
      const m = JSON.parse(typeof ev.data === "string" ? ev.data : Buffer.from(ev.data).toString("utf8"));
      if (m.id && this.waiting.has(m.id)) {
        const { resolve, reject } = this.waiting.get(m.id);
        this.waiting.delete(m.id);
        if (m.error) reject(new Error(m.error.message)); else resolve(m.result);
      } else if (m.method) for (const h of this.handlers) h(m.method, m.params ?? {}, m.sessionId);
    });
  }
  send(method, params = {}, sessionId) {
    const id = this.next++;
    return new Promise((resolve, reject) => {
      this.waiting.set(id, { resolve, reject });
      this.ws.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }));
    });
  }
  on(handler) { this.handlers.push(handler); }
}

const clip = (s, n) => (s.length > n ? `${s.slice(0, n)}…` : s);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function main() {
  let args;
  try { args = readArgs(process.argv.slice(2)); } catch (e) { fail(e.message); }
  const target = new URL(args.url);
  const scope = target.origin;
  const cookies = args.cookies ? readJar(fs.readFileSync(args.cookies, "utf8")) : [];
  const extra = args.headers ? readHeaders(fs.readFileSync(args.headers, "utf8")) : [];

  const profile = fs.mkdtempSync(path.join(os.tmpdir(), "bxh-browser-"));
  const bin = process.env.BXH_CHROMIUM || "chromium";
  // No sandbox: the agent container has no capabilities for Chromium to build one with. The
  // container is the boundary, as it is for every other tool the agent runs.
  const child = spawn(bin, [
    "--headless=new", "--no-sandbox", "--disable-gpu", "--disable-dev-shm-usage", "--no-first-run", "--no-default-browser-check",
    "--disable-background-networking", "--disable-component-update", "--disable-sync", "--disable-extensions", "--mute-audio",
    "--disable-features=Translate,MediaRouter,OptimizationHints,AutofillServerCommunication",
    `--user-data-dir=${profile}`, "--remote-debugging-port=0", "about:blank",
  ], { stdio: ["ignore", "ignore", "pipe"], env: { ...process.env, TMPDIR: profile } }); // its own temp files go in the profile, and go with it
  const gone = new Promise((resolve) => child.on("exit", resolve));
  let done = false;
  /** Stop the browser and remove everything it wrote. Waits for it to be gone first, or the folder is still in use. */
  const cleanup = async () => {
    if (done) return;
    done = true;
    try { child.kill("SIGKILL"); } catch { /* already gone */ }
    await Promise.race([gone, sleep(3000)]);
    for (let i = 0; i < 5; i++) {
      try { fs.rmSync(profile, { recursive: true, force: true }); break; } catch { await sleep(200); }
    }
  };
  const quit = async (code) => { await cleanup(); process.exit(code); };
  const hard = setTimeout(() => { process.stdout.write("\nSTOPPED: the page did not finish within a minute.\n"); void quit(1); }, HARD_LIMIT_MS);

  const wsUrl = await new Promise((resolve, reject) => {
    let buf = "";
    child.stderr.on("data", (d) => { buf += d; const m = /DevTools listening on (ws:\/\/\S+)/.exec(buf); if (m) resolve(m[1]); });
    child.on("error", () => reject(new Error(`could not start ${bin}: this agent image has no browser`)));
    child.on("exit", (code) => reject(new Error(`the browser exited (${code}) before it was ready`)));
    setTimeout(() => reject(new Error("the browser did not start in 20 seconds")), 20_000);
  }).catch(async (e) => { await cleanup(); fail(e.message); });

  const ws = new WebSocket(wsUrl);
  await new Promise((resolve, reject) => { ws.addEventListener("open", resolve); ws.addEventListener("error", () => reject(new Error("could not reach the browser"))); })
    .catch(async (e) => { await cleanup(); fail(e.message); });
  const cdp = new Cdp(ws);

  const { targetInfos } = await cdp.send("Target.getTargets");
  const page = targetInfos.find((t) => t.type === "page");
  const { sessionId } = await cdp.send("Target.attachToTarget", { targetId: page.targetId, flatten: true });
  const S = (method, params) => cdp.send(method, params, sessionId);

  const requests = new Map(); // network id -> { method, url, status, blocked }
  const order = [];
  const blocked = [], dialogs = [], logs = [];
  let mainFrame = "", status = 0, loaded = false;

  cdp.on((method, p, sid) => {
    if (sid !== sessionId) return;
    if (method === "Fetch.requestPaused") {
      const req = { url: p.request.url, method: p.request.method, topFrameDocument: p.resourceType === "Document" && p.frameId === mainFrame };
      const d = decide(req, scope);
      if (d.action === "block") {
        blocked.push(`${req.method} ${clip(req.url, 200)} (${d.why})`);
        S("Fetch.failRequest", { requestId: p.requestId, errorReason: "BlockedByClient" }).catch(() => {});
        return;
      }
      // The session's headers go to the target and nowhere else. Cookies are the browser's own business: it sends each where its domain allows.
      const headers = d.inScope && extra.length
        ? [...Object.entries(p.request.headers).filter(([k]) => !extra.some((h) => h.name.toLowerCase() === k.toLowerCase())).map(([name, value]) => ({ name, value: String(value) })), ...extra]
        : undefined;
      S("Fetch.continueRequest", { requestId: p.requestId, ...(headers ? { headers } : {}) }).catch(() => {});
    } else if (method === "Network.requestWillBeSent") {
      if (!requests.has(p.requestId)) order.push(p.requestId);
      requests.set(p.requestId, { method: p.request.method, url: p.request.url });
    } else if (method === "Network.responseReceived") {
      const r = requests.get(p.requestId);
      if (r) r.status = p.response.status;
      if (p.type === "Document" && p.frameId === mainFrame) status = p.response.status;
    } else if (method === "Page.javascriptDialogOpening") {
      dialogs.push(`${p.type}: ${clip(String(p.message ?? "").replace(/\s+/g, " "), 300)}`);
      S("Page.handleJavaScriptDialog", { accept: false }).catch(() => {});
    } else if (method === "Runtime.consoleAPICalled") {
      if (logs.length < 40) logs.push(`${p.type}: ${clip((p.args ?? []).map((a) => a.value ?? a.description ?? "").join(" "), 300)}`);
    } else if (method === "Runtime.exceptionThrown") {
      if (logs.length < 40) logs.push(`exception: ${clip(String(p.exceptionDetails?.exception?.description ?? p.exceptionDetails?.text ?? ""), 300)}`);
    } else if (method === "Page.loadEventFired") loaded = true;
  });

  await S("Page.enable");
  await S("Runtime.enable");
  await S("Network.enable");
  mainFrame = (await S("Page.getFrameTree")).frameTree.frame.id;
  await S("Fetch.enable", { patterns: [{ urlPattern: "*" }] });
  if (cookies.length) await S("Network.setCookies", { cookies }).catch(async (e) => { await cleanup(); fail(`could not load the cookie jar: ${e.message}`); });

  const nav = await S("Page.navigate", { url: args.url }).catch((e) => ({ errorText: e.message }));
  for (let i = 0; i < 200 && !loaded && !nav.errorText; i++) await sleep(100);
  await sleep(args.wait * 1000);

  const evaluate = async (expression) => {
    try { return (await S("Runtime.evaluate", { expression, returnByValue: true })).result?.value; } catch { return undefined; }
  };
  const finalUrl = (await evaluate("location.href")) ?? args.url;
  const title = (await evaluate("document.title")) ?? "";
  const out = [];
  out.push(`PAGE ${args.url}`);
  out.push(`status: ${status || "none"}${nav.errorText ? ` (${nav.errorText})` : ""}`);
  // One line each, whatever the page put in them: a title with a line break could otherwise imitate the sections below.
  const oneLine = (s) => String(s).replace(/\s+/g, " ");
  out.push(`final URL: ${oneLine(finalUrl)}`);
  out.push(`title: ${clip(oneLine(title), 200)}`);
  out.push(`sent as: ${cookies.length || extra.length ? `the captured session (${cookies.length} cookie${cookies.length === 1 ? "" : "s"}, ${extra.length} header${extra.length === 1 ? "" : "s"})` : "logged out"}`);
  out.push("", `DIALOGS (${dialogs.length})${dialogs.length ? "" : ": none opened"}`, ...dialogs.map((d) => `  ${d}`));
  out.push("", `BLOCKED (${blocked.length})${blocked.length ? ": the page tried these and they were not sent" : ": nothing"}`, ...blocked.slice(0, 40).map((b) => `  ${b}`));

  if (args.show.includes("requests")) {
    const list = order.map((id) => requests.get(id)).filter((r) => r && !r.url.startsWith("data:"));
    out.push("", `REQUESTS (${list.length})`);
    for (const r of list.slice(0, 150)) out.push(`  ${r.status ?? "---"} ${r.method} ${clip(r.url, 220)}`);
    if (list.length > 150) out.push(`  … ${list.length - 150} more`);
  }
  if (args.show.includes("forms")) {
    const forms = (await evaluate(`JSON.stringify([...document.forms].slice(0, 20).map(f => ({ action: f.getAttribute('action') || '', method: (f.getAttribute('method') || 'get').toLowerCase(), fields: [...f.elements].filter(e => e.name).slice(0, 30).map(e => e.name + ':' + (e.type || e.tagName.toLowerCase())) })))`)) ?? "[]";
    const list = JSON.parse(forms);
    out.push("", `FORMS (${list.length})`);
    for (const f of list) out.push(`  ${f.method.toUpperCase()} ${clip(f.action || "(this page)", 160)} [${clip(f.fields.join(", "), 400)}]`);
  }
  if (args.show.includes("links")) {
    const links = (await evaluate(`JSON.stringify([...new Set([...document.querySelectorAll('a[href]')].map(a => a.href).filter(h => h.startsWith(location.origin)))].slice(0, 200))`)) ?? "[]";
    const list = JSON.parse(links);
    out.push("", `LINKS on this origin (${list.length})`, ...list.map((l) => `  ${clip(l, 220)}`));
  }
  if (args.show.includes("console")) out.push("", `CONSOLE (${logs.length})`, ...logs.map((l) => `  ${l}`));
  if (args.show.includes("text")) {
    const text = (await evaluate("document.body ? document.body.innerText : ''")) ?? "";
    out.push("", "TEXT", clip(String(text).replace(/\n{3,}/g, "\n\n"), 6000));
  }
  process.stdout.write(out.join("\n") + "\n");
  clearTimeout(hard);
  await quit(0);
}

// Run only as a program: the tests import the pure parts.
if (process.argv[1] && fs.realpathSync(process.argv[1]) === fs.realpathSync(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1"))) {
  main().catch((e) => fail(e?.message ?? String(e)));
}
