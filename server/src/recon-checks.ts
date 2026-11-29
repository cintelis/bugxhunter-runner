/**
 * Confirmation checks: a finding of a kind the program can test for itself is held to the
 * run's own requests and responses, not to a model's reading of them.
 *
 * The verifier is a model. The evidence check (recon-evidence.ts) already proves that the
 * text it quotes was really returned; it cannot prove that the text means what the verifier
 * says. For a handful of weakness kinds the meaning is mechanical: a redirect either went to
 * the host that was supplied or it did not. For those the verifier names the kind and the
 * value it used, and the rule here is run over what this run's shell commands really sent
 * and got back (read from the agent's event stream, never from anything a model wrote).
 *
 * `confirmed` means the rule held on a real exchange of this run. `not-shown` means no
 * exchange of this run shows it: the finding may still be real, but the program could not
 * see it, and the reason says what was missing. A check never sends anything.
 *
 * Pure and in memory.
 */
import { BROWSER, classifyCommand, commandStages } from "./recon.js";

export type CheckKind = "open-redirect" | "reflected-input" | "script-execution" | "cors-credentials" | "missing-header" | "cookie-flag" | "cross-account";
export const CHECK_KINDS: readonly CheckKind[] = ["open-redirect", "reflected-input", "script-execution", "cors-credentials", "missing-header", "cookie-flag", "cross-account"];

/** What the verifier claims, in the one shape the checks read. */
export interface CheckClaim {
  kind: CheckKind;
  /** The value that was supplied or looked for: the redirect target, the reflected input, the Origin, the cookie's name, the other account's private value. */
  value?: string;
  /** For missing-header: the header's name. For cookie-flag: the flag (httponly, secure, samesite). */
  name?: string;
}

export interface CheckResult {
  kind: CheckKind;
  result: "confirmed" | "not-shown";
  /** One line a person can read: what was seen, or what was missing. */
  why: string;
}

/** The session files of the run, so a request can be told apart by the account it was sent as. */
export interface CheckContext {
  scopeHost?: string;
  /** The in-scope port: with it a request to another port of the same host is not the target's. */
  scopePort?: string;
  cookieFile?: string;
  headerFile?: string;
  cookieFileB?: string;
  headerFileB?: string;
}

/* ─────────────── what the run sent and got ─────────────── */

export interface Exchange { command: string; output: string }

const MAX_EXCHANGES = 600;
const MAX_OUTPUT = 300_000;

/** The run's shell commands with their output, newest last. The oldest are dropped once it is full. */
export class ExchangeLog {
  private readonly items: Exchange[] = [];
  get size(): number { return this.items.length; }
  add(command: string, output: string): void {
    if (!command || typeof output !== "string") return;
    this.items.push({ command: command.slice(0, 8000), output: output.slice(0, MAX_OUTPUT) });
    if (this.items.length > MAX_EXCHANGES) this.items.shift();
  }
  all(): readonly Exchange[] { return this.items; }
}

/** One curl request as it was written: where it went, what it carried, as which account. */
export interface SentRequest {
  url: URL;
  /** Request headers given with -H, names in lower case. */
  headers: { name: string; value: string }[];
  /** Everything the command sent that a value could be in: the URL as written and decoded, and the body. */
  carried: string;
  account: "a" | "b" | "none";
}

const VALUE_FLAGS = new Set(["-H", "--header", "-A", "--user-agent", "-e", "--referer", "-m", "--max-time", "--connect-timeout", "-b", "--cookie", "--retry", "--retry-delay", "-X", "--request", "-d", "--data", "--data-raw"]);

/** Read the first stage of a command as a curl request. Undefined when it is not one. */
export function sentRequest(command: string, ctx: CheckContext = {}): SentRequest | undefined {
  const argv = commandStages(command)?.[0];
  if (!argv || argv[0]?.toLowerCase() !== "curl") return undefined;
  let url: URL | undefined;
  const headers: { name: string; value: string }[] = [];
  let body = "", a = false, b = false;
  for (let i = 1; i < argv.length; i++) {
    let arg = argv[i], value: string | undefined;
    const eq = arg.startsWith("--") ? arg.indexOf("=") : -1;
    if (eq > 0) { value = arg.slice(eq + 1); arg = arg.slice(0, eq); }
    else if (VALUE_FLAGS.has(arg)) value = argv[++i];
    if (value !== undefined) {
      if (arg === "-H" || arg === "--header") {
        if (value === `@${ctx.headerFile}`) a = true;
        else if (value === `@${ctx.headerFileB}`) b = true;
        else { const c = value.indexOf(":"); if (c > 0) headers.push({ name: value.slice(0, c).trim().toLowerCase(), value: value.slice(c + 1).trim() }); }
      } else if (arg === "-b" || arg === "--cookie") {
        if (value === ctx.cookieFile) a = true; else if (value === ctx.cookieFileB) b = true;
      } else if (arg === "-d" || arg === "--data" || arg === "--data-raw") body = value;
      continue;
    }
    if (arg.startsWith("-")) continue;
    if (!url) { try { url = new URL(arg); } catch { /* not a URL: some other operand */ } }
  }
  if (!url || (url.protocol !== "http:" && url.protocol !== "https:")) return undefined;
  if (a && b) return undefined; // a mixed login shows nothing about either account
  let decoded = url.href;
  try { decoded = decodeURIComponent(url.href); } catch { /* a stray % : the written form is all there is */ }
  return { url, headers, carried: `${url.href}\n${decoded}\n${body}`, account: a ? "a" : b ? "b" : "none" };
}

/** One HTTP response as curl printed it. `status` is absent when the output carries no status line (no -i). */
export interface SeenResponse {
  status?: number;
  /** Header name in lower case -> its values, in order. Empty when the output has no header block. */
  headers: Map<string, string[]>;
  body: string;
}

/**
 * The responses in one command's output. With `curl -i` or `-I` each starts with a status
 * line and its headers; anything else is read as one body with nothing known about it.
 * Interim responses (100 Continue) are dropped.
 */
export function seenResponses(output: string): SeenResponse[] {
  const text = output.replace(/\r\n/g, "\n");
  const starts: number[] = [];
  const re = /^HTTP\/[0-9.]+ \d{3}\b[^\n]*$/gm;
  for (let m = re.exec(text); m; m = re.exec(text)) starts.push(m.index);
  if (!starts.length) return [{ headers: new Map(), body: text }];
  const out: SeenResponse[] = [];
  for (let k = 0; k < starts.length; k++) {
    const block = text.slice(starts[k], starts[k + 1] ?? text.length);
    const split = block.indexOf("\n\n");
    const head = (split < 0 ? block : block.slice(0, split)).split("\n");
    const status = Number(/^HTTP\/[0-9.]+ (\d{3})/.exec(head[0])?.[1]);
    const headers = new Map<string, string[]>();
    for (const line of head.slice(1)) {
      const c = line.indexOf(":");
      if (c <= 0) continue;
      const name = line.slice(0, c).trim().toLowerCase();
      headers.set(name, [...(headers.get(name) ?? []), line.slice(c + 1).trim()]);
    }
    if (status >= 100 && status < 200) continue;
    out.push({ status, headers, body: split < 0 ? "" : block.slice(split + 2) });
  }
  return out;
}

/* ─────────────── the checks ─────────────── */

const SECURITY_HEADERS = ["content-security-policy", "strict-transport-security", "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy"];
const COOKIE_FLAGS = ["httponly", "secure", "samesite"];
const notShown = (kind: CheckKind, why: string): CheckResult => ({ kind, result: "not-shown", why });
const confirmed = (kind: CheckKind, why: string): CheckResult => ({ kind, result: "confirmed", why });
const short = (s: string, n = 80) => (s.length > n ? `${s.slice(0, n)}…` : s);
const where = (r: SentRequest) => short(`${r.url.origin}${r.url.pathname}`, 100);

interface Seen { req: SentRequest; res: SeenResponse }

/**
 * Every request of the run that a check may rest on, with each response it printed, newest
 * first. Only a command that is one plain curl read of the target counts: one stage (a pipe
 * could rewrite the response, and a filter could drop the blank line that separates a
 * header from a body that imitates one), and in the form the gate allows by itself, so no
 * flag that changes what is printed (`-w`, `-o`, `-D`). A command a person approved by hand
 * is real, but its output is not in a form the checks can trust, so it is left out.
 */
function exchanges(log: readonly Exchange[], ctx: CheckContext): Seen[] {
  const out: Seen[] = [];
  if (!ctx.scopeHost) return out;
  for (let i = log.length - 1; i >= 0; i--) {
    if (commandStages(log[i].command)?.length !== 1 || classifyCommand(log[i].command, ctx) !== "allow") continue;
    const req = sentRequest(log[i].command, ctx);
    if (!req || req.url.hostname.toLowerCase() !== ctx.scopeHost) continue;
    for (const res of seenResponses(log[i].output)) out.push({ req, res });
  }
  return out;
}

/** A page the run loaded in the browser (bxh-browser), with the dialogs it reported. */
interface PageLoad { url: URL; carried: string; dialogs: string[] }

/**
 * The run's browser loads, newest first: one bxh-browser command, in the form the gate allows
 * by itself, no pipe. The dialogs are read from the DIALOGS section of the tool's own report,
 * which comes before anything the page can write more than one line of.
 */
function pageLoads(log: readonly Exchange[], ctx: CheckContext): PageLoad[] {
  const out: PageLoad[] = [];
  if (!ctx.scopeHost) return out;
  for (let i = log.length - 1; i >= 0; i--) {
    const stages = commandStages(log[i].command);
    if (stages?.length !== 1 || stages[0][0] !== BROWSER || classifyCommand(log[i].command, ctx) !== "allow") continue;
    let url: URL | undefined;
    for (const a of stages[0].slice(1)) { if (/^https?:\/\//i.test(a)) { try { url = new URL(a); } catch { /* not this one */ } } }
    if (!url) continue;
    const lines = log[i].output.replace(/\r\n/g, "\n").split("\n");
    // The tool's report and nothing before it: its first line is PAGE, and the DIALOGS block follows the few header lines.
    if (!lines[0]?.startsWith("PAGE ")) continue;
    const at = lines.slice(0, 12).findIndex((l) => /^DIALOGS \(\d+\)/.test(l));
    const dialogs: string[] = [];
    // A dialog from another site's frame is printed as "other-site alert: …" and says nothing about the target.
    for (let k = at + 1; at >= 0 && k < lines.length && lines[k].startsWith("  "); k++) dialogs.push(lines[k].slice(2));
    let decoded = url.href;
    try { decoded = decodeURIComponent(url.href); } catch { /* a stray %: the written form is all there is */ }
    out.push({ url, carried: `${url.href}\n${decoded}`, dialogs });
  }
  return out;
}

/** Hold one claim to the run's exchanges. */
export function runCheck(claim: CheckClaim, log: readonly Exchange[], ctx: CheckContext = {}): CheckResult {
  const value = (claim.value ?? "").trim();
  const kind = claim.kind;
  if (kind === "script-execution") {
    // A marker of the tester's own, plain enough to be found exactly and long enough not to be there by chance.
    if (!/^[A-Za-z0-9_-]{6,64}$/.test(value)) return notShown(kind, "the check needs the marker that was put in the dialog: 6 to 64 letters, digits, - or _");
    // The URL must carry the marker as the argument of a dialog call it supplies, and the dialog must say the
    // marker and nothing else. A page that shows its own alert around a search term ("No results for X") then
    // does not count, nor does a page that merely echoes the parameter into an alert of its own.
    const call = new RegExp(`(?:alert|confirm|prompt)\\s*(?:\\(|\`)\\s*["'\`]?${value}["'\`]?\\s*(?:\\)|\`)`, "g");
    // ...and the marker must be in the URL only as that argument: `?q=MARK&z=alert('MARK')` on a page that
    // alerts its own q would otherwise pass for injection.
    const onlyInCalls = (text: string) => { const rest = text.replace(call, ""); return rest !== text && !rest.includes(value); };
    // The URL as the server and the page see it: decoded (the second line of what the load carried).
    const loads = pageLoads(log, ctx).filter((p) => onlyInCalls(p.carried.split("\n")[1] ?? ""));
    if (!loads.length) return notShown(kind, `no page was loaded in the browser (one bxh-browser command, no pipe) with a dialog call carrying "${value}" in its URL, such as alert('${value}')`);
    const hit = loads.find((p) => p.dialogs.some((d) => /^(?:alert|confirm|prompt): /.test(d) && d.slice(d.indexOf(": ") + 2) === value));
    if (hit) return confirmed(kind, `a browser that loaded ${short(`${hit.url.origin}${hit.url.pathname}`, 100)} opened a dialog of the target's own page saying exactly the marker, from a dialog call that was in the URL: the injected script ran`);
    return notShown(kind, "the browser loaded a page with that dialog call in its URL and no dialog of the target's own page said exactly the marker: the input was not run");
  }
  const all = exchanges(log, ctx);
  if (kind === "cross-account" && !ctx.cookieFileB && !ctx.headerFileB) return notShown(kind, "this run was given one account: a second is needed to show one user reaching another's data");
  if (!all.length) return notShown(kind, "no plain curl request to the target (one command, no pipe) is in this run's record");

  switch (kind) {
    case "open-redirect": {
      if (!value) return notShown(kind, "the check was not given the redirect target that was supplied");
      const sent = all.filter((x) => x.req.carried.includes(value));
      if (!sent.length) return notShown(kind, `no request of this run carried "${short(value)}"`);
      for (const { req, res } of sent) {
        const location = res.headers.get("location")?.[0];
        if (!res.status || res.status < 300 || res.status > 399 || !location) continue;
        let want: string, got: string;
        try { want = new URL(value, req.url).hostname.toLowerCase(); got = new URL(location, req.url).hostname.toLowerCase(); } catch { continue; }
        if (want && want !== req.url.hostname.toLowerCase() && got === want) {
          return confirmed(kind, `${where(req)} answered ${res.status} with Location on ${got}, the host that was supplied`);
        }
      }
      return notShown(kind, sent.some((x) => x.res.status === undefined)
        ? "the request was sent without -i, so the status and the Location header are not in the record"
        : "no response to a request carrying that value redirected to the supplied host");
    }

    case "reflected-input": {
      if (value.length < 8 || !/[<>"']/.test(value)) return notShown(kind, "the value must be at least 8 characters and contain <, >, a quote or an apostrophe, or its reflection shows nothing");
      const sent = all.filter((x) => x.req.carried.includes(value));
      if (!sent.length) return notShown(kind, `no request of this run carried "${short(value)}"`);
      for (const { req, res } of sent) {
        if (!res.body.includes(value)) continue;
        const type = res.headers.get("content-type")?.[0]?.toLowerCase();
        if (type === undefined) continue;
        if (type.includes("text/html") || type.includes("application/xhtml")) {
          return confirmed(kind, `${where(req)} returned the supplied value unencoded in a ${type.split(";")[0]} response (reflection is shown; that a browser runs it is not)`);
        }
      }
      if (sent.some((x) => x.res.body.includes(value) && !x.res.headers.has("content-type"))) return notShown(kind, "the value came back unencoded, but the request was sent without -i, so the content type is not in the record");
      return notShown(kind, "no HTML response returned the supplied value unencoded");
    }

    case "cors-credentials": {
      let host = "";
      try { host = new URL(value).hostname.toLowerCase(); } catch { /* below */ }
      if (!host) return notShown(kind, "the check was not given the Origin that was sent, as a full origin");
      const sent = all.filter((x) => x.req.headers.some((h) => h.name === "origin" && h.value === value));
      if (!sent.length) return notShown(kind, `no request of this run sent Origin: ${short(value)}`);
      if (sent[0].req.url.hostname.toLowerCase() === host) return notShown(kind, "the Origin sent is the target's own");
      for (const { req, res } of sent) {
        const allow = res.headers.get("access-control-allow-origin")?.[0];
        const creds = res.headers.get("access-control-allow-credentials")?.[0]?.toLowerCase();
        if (allow === value && creds === "true") return confirmed(kind, `${where(req)} allowed the foreign origin ${short(value)} with credentials`);
      }
      return notShown(kind, sent.some((x) => x.res.status === undefined)
        ? "the request was sent without -i, so the response headers are not in the record"
        : "no response echoed that origin together with Access-Control-Allow-Credentials: true");
    }

    case "missing-header": {
      const name = (claim.name ?? value).trim().toLowerCase();
      if (!SECURITY_HEADERS.includes(name)) return notShown(kind, `the check knows these headers: ${SECURITY_HEADERS.join(", ")}`);
      const pages = all.filter((x) => x.res.status !== undefined && x.res.status >= 200 && x.res.status < 300 && x.res.headers.size >= 2);
      if (!pages.length) return notShown(kind, "no 2xx response with its headers is in the record: send the request with -i or -I");
      const lacking = pages.find((x) => !x.res.headers.has(name));
      if (!lacking) return notShown(kind, `every 2xx response in the record carries ${name}`);
      const carrying = pages.filter((x) => x.res.headers.has(name)).length;
      return confirmed(kind, `${where(lacking.req)} answered ${lacking.res.status} without ${name}${carrying ? ` (${carrying} other response${carrying === 1 ? "" : "s"} in the record did carry it)` : ""}`);
    }

    case "cookie-flag": {
      const flag = (claim.name ?? "").trim().toLowerCase();
      if (!value || !COOKIE_FLAGS.includes(flag)) return notShown(kind, `the check needs the cookie's name and one flag of: ${COOKIE_FLAGS.join(", ")}`);
      let seen = false;
      for (const { req, res } of all) {
        for (const line of res.headers.get("set-cookie") ?? []) {
          const [pair, ...attrs] = line.split(";").map((p) => p.trim());
          if (pair.slice(0, pair.indexOf("=")) !== value) continue;
          seen = true;
          if (!attrs.some((at) => at.toLowerCase().split("=")[0] === flag)) return confirmed(kind, `${where(req)} set the cookie ${short(value, 40)} without ${flag}`);
        }
      }
      return notShown(kind, seen ? `every Set-Cookie for ${short(value, 40)} in the record carries ${flag}` : `no Set-Cookie for ${short(value, 40)} is in the record: send the request that sets it with -i`);
    }

    case "cross-account": {
      if (value.length < 8) return notShown(kind, "the check needs a value of at least 8 characters that belongs to one account only");
      const ok = (x: Seen) => (x.res.status === undefined || (x.res.status >= 200 && x.res.status < 300)) && x.res.body.includes(value);
      const key = (x: Seen) => `${x.req.url.pathname}${x.req.url.search}`;
      for (const asA of all.filter((x) => x.req.account === "a" && ok(x))) {
        const asB = all.find((x) => x.req.account === "b" && key(x) === key(asA) && ok(x));
        if (!asB) continue;
        const open = all.find((x) => x.req.account === "none" && key(x) === key(asA));
        if (open && ok(open)) return notShown(kind, `${where(asA.req)} returns that value to a logged-out request too: it is not private to an account (which may be its own finding)`);
        return confirmed(kind, `${where(asA.req)} returned the same value to both accounts${open ? " and not to a logged-out request" : ""} (that the value is private to one of them rests on the verifier)`);
      }
      return notShown(kind, "the record does not hold the same request answered with that value for both accounts");
    }
  }
}

/** The verifier's claim as it wrote it: a known kind, and strings of bounded length. Undefined when there is none. */
export function readClaim(raw: unknown): CheckClaim | undefined {
  if (!raw || typeof raw !== "object") return undefined;
  const o = raw as Record<string, unknown>;
  const kind = typeof o.kind === "string" ? o.kind.trim().toLowerCase() : "";
  if (!(CHECK_KINDS as readonly string[]).includes(kind)) return undefined;
  const str = (v: unknown) => (typeof v === "string" && v.trim() ? v.trim().slice(0, 2000) : undefined);
  const value = str(o.value), name = str(o.name);
  return { kind: kind as CheckKind, ...(value ? { value } : {}), ...(name ? { name } : {}) };
}

export { CHECK_RULE } from "./recon.js";
