/**
 * Metasploit, through its own MCP server (msfmcpd), run by the person outside BugXHunter.
 *
 * The runner is the only thing that talks to it, with a token the agent never sees. Two uses:
 *
 *  - every run: the vulnerability lookup asks which Metasploit modules exist for each CVE it
 *    lists (read-only: a search of Metasploit's own catalogue, nothing sent to the target);
 *  - an owned-target run only: the agent may ask for a module's `check` or a module run, through
 *    the `bxh-msf` command in its image. The gate never lets that command run by itself, so the
 *    person approves each call, and the runner refuses anything not aimed at the run's own target.
 *
 * Whether Metasploit will run a module at all is also the person's: its server refuses the tools
 * that run modules unless it was started with dangerous actions on.
 */
import http from "node:http";
import https from "node:https";
import type { ReconMsfModule } from "../../shared/agent.js";

export interface MsfConfig { url: string; token: string }

/** Where the MCP server is and its token, from the runner's environment. Undefined when Metasploit is not set up. */
export function msfConfig(env: NodeJS.ProcessEnv = process.env): MsfConfig | undefined {
  const url = (env.MSF_MCP_URL ?? "").trim(), token = (env.MSF_MCP_TOKEN ?? "").trim();
  if (!url || !token) return undefined;
  try { const u = new URL(url); if (u.protocol !== "http:" && u.protocol !== "https:") return undefined; } catch { return undefined; }
  return { url: url.endsWith("/") ? url : `${url}/`, token };
}

type Fetch = (url: string, init: { method: string; headers: Record<string, string>; body?: string; signal?: AbortSignal }) =>
  Promise<{ ok: boolean; status: number; headers: { get(name: string): string | null }; text(): Promise<string> }>;

/**
 * The default transport. Metasploit's MCP server accepts a request only when its Host header is
 * a loopback name (its guard against DNS rebinding), and it has no setting to add another. The
 * runner reaches it under another name (host.docker.internal from a container), so over plain
 * http the request says `Host: localhost`. `fetch` will not send a Host of the caller's choosing;
 * node's own request does. Over https the real name is kept: a certificate is checked against it.
 */
const post: Fetch = (url, init) => new Promise((resolve, reject) => {
  const u = new URL(url);
  const tls = u.protocol === "https:";
  const req = (tls ? https : http).request(u, {
    method: init.method, signal: init.signal,
    headers: { ...init.headers, ...(tls ? {} : { Host: "localhost" }), ...(init.body ? { "Content-Length": String(Buffer.byteLength(init.body)) } : {}) },
  }, (res) => {
    const chunks: Buffer[] = [];
    let size = 0;
    res.on("data", (c: Buffer) => { size += c.length; if (size <= 2_000_000) chunks.push(c); });
    res.on("error", reject);
    res.on("end", () => {
      const status = res.statusCode ?? 0, text = Buffer.concat(chunks).toString("utf8");
      resolve({ ok: status >= 200 && status < 300, status, headers: { get: (n) => { const v = res.headers[n.toLowerCase()]; return v === undefined ? null : String(v); } }, text: async () => text });
    });
  });
  req.on("error", reject);
  req.end(init.body);
});

/** A JSON-RPC message out of an MCP response, which is either plain JSON or a stream of `data:` lines. */
export function readMcpBody(text: string, id: number): Record<string, any> | undefined {
  const candidates = text.trimStart().startsWith("{") ? [text] : text.split(/\r?\n/).filter((l) => l.startsWith("data:")).map((l) => l.slice(5).trim());
  for (const c of candidates) {
    try { const m = JSON.parse(c); if (m && m.id === id) return m; } catch { /* not this line */ }
  }
  return undefined;
}

/** The text a tool returned, parsed as JSON when it is JSON. */
export function toolResult(message: Record<string, any> | undefined): { ok: boolean; value: unknown; text: string } {
  if (!message) return { ok: false, value: undefined, text: "no answer from Metasploit" };
  if (message.error) return { ok: false, value: undefined, text: String(message.error.message ?? "error").slice(0, 2000) };
  const text = (Array.isArray(message.result?.content) ? message.result.content : [])
    .filter((c: any) => c?.type === "text").map((c: any) => String(c.text)).join("\n");
  let value: unknown = text;
  try { value = JSON.parse(text); } catch { /* plain text */ }
  return { ok: message.result?.isError !== true, value, text: text.slice(0, 20_000) };
}

/** A session with the MCP server, opened on first use and opened again when the server forgets it. */
export class MsfClient {
  private session: string | undefined;
  private next = 1;
  constructor(private readonly cfg: MsfConfig, private readonly fetchImpl: Fetch = post) {}

  private async post(body: unknown, timeoutMs: number): Promise<{ status: number; text: string; session?: string }> {
    const r = await this.fetchImpl(this.cfg.url, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${this.cfg.token}`, "Content-Type": "application/json", Accept: "application/json, text/event-stream",
        ...(this.session ? { "Mcp-Session-Id": this.session } : {}),
      },
      body: JSON.stringify(body), signal: AbortSignal.timeout(timeoutMs),
    });
    return { status: r.status, text: await r.text(), session: r.headers.get("mcp-session-id") ?? undefined };
  }

  private async open(): Promise<void> {
    const id = this.next++;
    this.session = undefined;
    const r = await this.post({ jsonrpc: "2.0", id, method: "initialize", params: { protocolVersion: "2025-03-26", capabilities: {}, clientInfo: { name: "bugxhunter", version: "1" } } }, 30_000);
    if (r.status === 401) throw new Error("Metasploit refused the token (MSF_MCP_TOKEN)");
    if (r.status !== 200 || !r.session) throw new Error(`Metasploit's MCP server did not open a session (HTTP ${r.status})`);
    this.session = r.session;
    await this.post({ jsonrpc: "2.0", method: "notifications/initialized" }, 15_000).catch(() => undefined);
  }

  /** Call one tool. Throws when the server cannot be reached or refuses the token; a tool's own error comes back as `ok: false`. */
  async call(tool: string, args: Record<string, unknown>, timeoutMs = 60_000): Promise<{ ok: boolean; value: unknown; text: string }> {
    for (let attempt = 0; attempt < 2; attempt++) {
      if (!this.session) await this.open();
      const id = this.next++;
      const r = await this.post({ jsonrpc: "2.0", id, method: "tools/call", params: { name: tool, arguments: args } }, timeoutMs);
      if ((r.status === 404 || r.status === 400) && attempt === 0) { this.session = undefined; continue; } // the server restarted: open again
      if (r.status === 401) throw new Error("Metasploit refused the token (MSF_MCP_TOKEN)");
      if (r.status !== 200) throw new Error(`Metasploit answered HTTP ${r.status}`);
      return toolResult(readMcpBody(r.text, id));
    }
    throw new Error("Metasploit's MCP server lost the session twice");
  }
}

let shared: { key: string; client: MsfClient } | undefined;
/** The runner's one client, for the configuration in its environment. */
export function msfClient(env: NodeJS.ProcessEnv = process.env): MsfClient | undefined {
  const cfg = msfConfig(env);
  if (!cfg) return undefined;
  const key = `${cfg.url}|${cfg.token}`;
  if (shared?.key !== key) shared = { key, client: new MsfClient(cfg) };
  return shared.client;
}

const MODULE_TYPES = new Set(["exploit", "auxiliary"]);
const RANKS = new Set(["manual", "low", "average", "normal", "good", "great", "excellent"]);

/** The modules a search returned, as the lookup keeps them: exploits and auxiliary modules only, three at most. */
export function readModules(value: unknown, max = 3): ReconMsfModule[] {
  const data = value && typeof value === "object" && Array.isArray((value as any).data) ? (value as any).data : [];
  const out: ReconMsfModule[] = [];
  for (const m of data) {
    const fullname = typeof m?.fullname === "string" ? m.fullname : "";
    const type = typeof m?.type === "string" ? m.type : "";
    if (!/^[a-z]+\/[A-Za-z0-9_./-]{1,200}$/.test(fullname) || !MODULE_TYPES.has(type)) continue;
    out.push({ fullname, type: type as ReconMsfModule["type"], name: String(m.name ?? "").replace(/\s+/g, " ").slice(0, 160), ...(RANKS.has(m.rank) ? { rank: m.rank } : {}) });
    if (out.length >= max) break;
  }
  return out;
}

/** Which Metasploit modules exist for each CVE: one search a CVE, ten CVEs at most. Never throws. */
export async function modulesForCves(ids: readonly string[], client: Pick<MsfClient, "call"> | undefined): Promise<{ found: Map<string, ReconMsfModule[]>; down: boolean }> {
  const found = new Map<string, ReconMsfModule[]>();
  if (!client) return { found, down: false };
  for (const id of ids.filter((x) => /^CVE-\d{4}-\d{4,}$/.test(x)).slice(0, 10)) {
    try {
      const r = await client.call("msf_search_modules", { query: `cve:${id.slice(4)}`, limit: 10 }, 30_000);
      if (!r.ok) continue;
      const mods = readModules(r.value);
      if (mods.length) found.set(id, mods);
    } catch {
      return { found, down: true }; // unreachable: say so once and stop asking
    }
  }
  return { found, down: false };
}

/* ─────────────── what the agent may ask for (bxh-msf) ─────────────── */

/*
 * An independent review of the first version of this found that a module request was not
 * tied to the command a person approved (anything holding the agent's proxy token could ask
 * while an owned-target run was going), that options other than the target's address went
 * through as written (a payload, a callback address, a file on Metasploit's machine), that
 * Metasploit chose a payload when none was named, and that some modules ignore RHOSTS. So:
 *
 *  - the agent sends the command line it ran, never a tool and arguments of its choosing;
 *  - a check or a run needs a grant, made when a person approves that exact command line in
 *    an owned-target run, good once, for a short time, for that run's target;
 *  - options are a short allowlist, and anything else is refused, not dropped: what the
 *    person saw on the card is what is sent, plus the target the runner adds;
 *  - a check may name an exploit or a scanner; a run may name a scanner only, so no exploit
 *    is ever run and no payload or session exists.
 */

export interface OwnedTarget { host: string; port: string; ssl: boolean }

export type MsfCommand =
  | { kind: "read"; tool: "msf_search_modules" | "msf_module_info" | "msf_module_results"; args: Record<string, unknown> }
  | { kind: "target"; tool: "msf_module_check" | "msf_module_execute"; type: "exploit" | "auxiliary"; module: string; options: Record<string, string> };

/** Options a check or a run may carry: what a web module needs to find and log in to the application, and nothing that points anywhere. */
const OPTIONS = new Map<string, string>(["TARGETURI", "TARGET", "ACTION", "USERNAME", "PASSWORD", "HttpUsername", "HttpPassword", "COOKIE", "VERBOSE",
  "HttpClientTimeout", "ConnectTimeout", "UserAgent"].map((n) => [n.toLowerCase(), n]));
/**
 * The extra options an exploit run may carry when the operator has turned exploits on for an
 * owned target: the payload and the address it calls back to. These do point somewhere — at the
 * operator's own listener — so they are offered only with `exploits`, and only on a command line
 * the operator approved word for word (payload and callback included).
 */
const EXPLOIT_OPTIONS = new Map<string, string>(["PAYLOAD", "LHOST", "LPORT", "LURI", "ReverseListenerBindPort"].map((n) => [n.toLowerCase(), n]));
/** Module families that listen, flood, spoof, need a session or write files: never offered. */
const NEVER = /^(?:server|dos|fuzzers|spoof|sniffer|bnat|client|voip|vsploit|analyze|fileformat|crawler|parser|pdf|docx)\/|(?:^|\/)(?:local|browser|fileformat)\/|^multi\/handler$/;

const refuse = (why: string): { ok: false; why: string } => ({ ok: false, why });

/**
 * Read the command line the agent ran (the words after `bxh-msf`) as a request. The runner
 * does this itself, from the same words the gate and the person saw.
 */
export function parseMsfCommand(argv: unknown, opts: { exploits?: boolean } = {}): { ok: true; cmd: MsfCommand } | { ok: false; why: string } {
  const exploits = opts.exploits === true;
  if (!Array.isArray(argv) || argv.length < 2 || argv.length > 40 || argv.some((a) => typeof a !== "string" || a.length > 2000)) return refuse("not a bxh-msf command line");
  const [verb, ...rest] = argv as string[];
  if (verb === "search") {
    if (rest.length !== 1 || !/^[A-Za-z0-9_.:\- ]{1,120}$/.test(rest[0])) return refuse('search takes one argument of letters, digits, spaces and : . _ -');
    return { ok: true, cmd: { kind: "read", tool: "msf_search_modules", args: { query: rest[0], limit: 20 } } };
  }
  if (verb === "result") {
    if (rest.length !== 1 || !/^[A-Za-z0-9]{8,64}$/.test(rest[0])) return refuse("result takes the id a run returned");
    return { ok: true, cmd: { kind: "read", tool: "msf_module_results", args: { uuid: rest[0] } } };
  }
  if (verb !== "info" && verb !== "check" && verb !== "run") return refuse("bxh-msf offers search, info, check, run and result");
  const [type, module, ...pairs] = rest;
  if (type !== "exploit" && type !== "auxiliary") return refuse("the module type is exploit or auxiliary");
  if (typeof module !== "string" || !/^[A-Za-z0-9_]+(?:\/[A-Za-z0-9_.-]+){1,8}$/.test(module) || module.includes("..") || /^(?:exploit|auxiliary|post|payload|evasion|encoder|nop)\//.test(module)) {
    return refuse("name the module as Metasploit does, without its type: multi/http/some_module");
  }
  if (verb === "info") {
    if (pairs.length) return refuse("info takes a type and a module");
    return { ok: true, cmd: { kind: "read", tool: "msf_module_info", args: { type, name: module } } };
  }
  if (NEVER.test(module)) return refuse(`${module} is in a family of modules that is not offered (it listens, floods, spoofs, needs a session or writes files)`);
  // A run names a scanner, unless the operator has turned exploits on for this owned target: then
  // `run exploit/…` runs the exploit itself. A check still names an exploit or a scanner.
  const exploitRun = verb === "run" && type === "exploit";
  if (verb === "run" && type === "auxiliary" && !module.startsWith("scanner/")) {
    return refuse("of the auxiliary modules, only scanners (scanner/…) can be run");
  }
  if (exploitRun && !exploits) {
    return refuse("only a scanner (auxiliary scanner/…) can be run: for an exploit, ask for its check, which tests without exploiting. Running the exploit itself is offered only when the operator turned exploits on for this owned target");
  }
  if (verb === "check" && type === "auxiliary" && !module.startsWith("scanner/")) return refuse("of the auxiliary modules, only scanners (scanner/…) are offered");
  // The payload options are offered only on an exploit run with exploits on; a check never carries them.
  const allowed = exploitRun ? new Map([...OPTIONS, ...EXPLOIT_OPTIONS]) : OPTIONS;
  const options: Record<string, string> = Object.create(null);
  for (const pair of pairs) {
    const eq = pair.indexOf("=");
    if (eq <= 0) return refuse(`options are NAME=value: ${pair.slice(0, 60)}`);
    const name = allowed.get(pair.slice(0, eq).toLowerCase()), value = pair.slice(eq + 1);
    if (!name) return refuse(`the option ${pair.slice(0, eq).slice(0, 60)} is not offered. The runner sets the target; a module may be given: ${[...allowed.values()].join(", ")}`);
    if (name in options) return refuse(`${name} is given twice`);
    // Metasploit reads `file:/path` in a text option from its own disk.
    if (value.length > 1000 || /^\s*file:/i.test(value) || /[\u0000-\u001f]/.test(value)) return refuse(`the value of ${name} is not a plain value`);
    options[name] = value;
  }
  return { ok: true, cmd: { kind: "target", tool: verb === "check" ? "msf_module_check" : "msf_module_execute", type, module, options: { ...options } } };
}

/** The arguments Metasploit gets for a check or a run: the person's options, and the target from the run. */
export function targetArgs(cmd: Extract<MsfCommand, { kind: "target" }>, target: OwnedTarget): Record<string, unknown> {
  // THREADS is a scanner option; an exploit run does not take it.
  const scannerRun = cmd.tool === "msf_module_execute" && cmd.type === "auxiliary";
  return { type: cmd.type, name: cmd.module, options: { ...cmd.options, RHOSTS: target.host, RPORT: Number(target.port), SSL: target.ssl, ...(scannerRun ? { THREADS: 1 } : {}) } };
}

/**
 * May an owned-target run be started at this host? Metasploit runs somewhere else and reads
 * the name for itself: `localhost` there is Metasploit's own machine, and a bare name may be
 * another container beside it. Returns why not, or undefined.
 */
export function ownedHostRefusal(host: string | undefined): string | undefined {
  const h = (host ?? "").toLowerCase().replace(/^\[|\]$/g, "");
  if (!h) return "owned-target mode needs one host";
  if (h === "localhost" || h.endsWith(".localhost") || h === "::1" || h === "::" || h === "0.0.0.0" || /^127\./.test(h) || /^0\./.test(h)) {
    return "owned-target mode cannot be aimed at localhost: Metasploit runs elsewhere, and localhost there is Metasploit's own machine. Give the target a name or an address Metasploit can reach";
  }
  if (!h.includes(".") && !h.includes(":")) return "owned-target mode needs a full host name or an address: a bare name may mean another machine where Metasploit runs";
  return undefined;
}

/* ─────────────── grants: an approval, for one command, once ─────────────── */

const GRANT_TTL_MS = 5 * 60_000;
/** A grant carries, besides the target, whether the run it was made in had exploits turned on. */
export interface Grant { target: OwnedTarget; exploits: boolean }
interface GrantEntry extends Grant { key: string; expiresAt: number }
const grants: GrantEntry[] = [];
const keyOf = (argv: readonly string[]) => argv.join("\u0000");

/**
 * A person approved this exact `bxh-msf check|run …` command line in an owned-target run.
 * `exploits` is that run's exploit setting: a grant made in a run without exploits on can never
 * carry an exploit run, so `takeGrant` would reject one even if it reached here.
 */
export function grantMsf(argv: readonly string[], target: OwnedTarget, exploits = false, now = Date.now()): void {
  for (let i = grants.length - 1; i >= 0; i--) if (grants[i].expiresAt <= now) grants.splice(i, 1);
  if (grants.length >= 50) grants.shift();
  grants.push({ key: keyOf(argv), target: { ...target, host: target.host.replace(/^\[|\]$/g, "") }, exploits, expiresAt: now + GRANT_TTL_MS });
}

/** The grant for this command line, if one has not expired, without using it up. */
export function peekGrant(argv: readonly string[], now = Date.now()): Grant | undefined {
  const g = grants.find((g) => g.key === keyOf(argv) && g.expiresAt > now);
  return g ? { target: g.target, exploits: g.exploits } : undefined;
}

/** Use up the grant for this command line, if there is one that has not expired. */
export function takeGrant(argv: readonly string[], now = Date.now()): Grant | undefined {
  const i = grants.findIndex((g) => g.key === keyOf(argv) && g.expiresAt > now);
  if (i < 0) return undefined;
  const g = grants.splice(i, 1)[0];
  return { target: g.target, exploits: g.exploits };
}

/** For tests. */
export function clearGrants(): void { grants.length = 0; }

/** The ids of runs this runner started: the only results the agent may read back. */
const started = new Set<string>();
export function noteStarted(value: unknown): void {
  // msfmcpd answers {"metadata":…, "data":{"job_id":0,"uuid":"…"}}; take a bare {"uuid"} too.
  const obj = (v: unknown) => (v && typeof v === "object" ? v as Record<string, unknown> : undefined);
  const id = obj(obj(value)?.data)?.uuid ?? obj(value)?.uuid;
  if (typeof id === "string" && /^[A-Za-z0-9]{8,64}$/.test(id)) { if (started.size > 500) started.clear(); started.add(id); }
}
export const startedHere = (uuid: unknown): boolean => typeof uuid === "string" && started.has(uuid);
