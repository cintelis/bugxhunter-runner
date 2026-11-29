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

/** Tools that read Metasploit's own catalogue or a run's result: nothing reaches a target. */
const READ_TOOLS = new Set(["msf_search_modules", "msf_module_info", "msf_module_results", "msf_running_stats"]);
/** Tools that send something to a target. Only in an owned-target run, at its own target. */
const TARGET_TOOLS = new Set(["msf_module_check", "msf_module_execute"]);
/** Options that would aim a module somewhere else, or send the target's answer somewhere else. */
const AIM_OPTIONS = new Set(["rhost", "rhosts", "rport", "vhost", "proxies", "sslversion"]);

export interface OwnedTarget { host: string; port: string; ssl: boolean }

/**
 * May the agent's request go to Metasploit, and with which arguments? `owned` is the run in
 * owned-target mode whose target is named, if there is one. The target is set here from the
 * run, never taken from the agent: whatever host it wrote, the module is aimed at the run's own.
 */
export function msfRequest(tool: unknown, args: unknown, owned: OwnedTarget | undefined):
  { ok: true; tool: string; args: Record<string, unknown> } | { ok: false; status: number; why: string } {
  const name = typeof tool === "string" ? tool : "";
  const a = args && typeof args === "object" && !Array.isArray(args) ? (args as Record<string, unknown>) : {};
  if (READ_TOOLS.has(name)) return { ok: true, tool: name, args: a };
  if (!TARGET_TOOLS.has(name)) return { ok: false, status: 403, why: `${name || "that"} is not offered: only search, module info, check and module runs are` };
  if (!owned) return { ok: false, status: 403, why: "a module check or run is only offered in a run started in owned-target mode, at that run's target" };
  const type = a.type, mod = a.name;
  if (typeof mod !== "string" || !/^[A-Za-z0-9_./-]{1,200}$/.test(mod)) return { ok: false, status: 400, why: "name the module as Metasploit does, e.g. multi/http/apache_normalize_path_rce" };
  if (type !== "exploit" && type !== "auxiliary") return { ok: false, status: 400, why: "only exploit and auxiliary modules are offered" };
  const given = a.options && typeof a.options === "object" && !Array.isArray(a.options) ? (a.options as Record<string, unknown>) : {};
  // No prototype, and names as Metasploit writes its options: a key such as __proto__ is a name, not a way in.
  const options: Record<string, unknown> = Object.create(null);
  for (const [k, v] of Object.entries(given)) {
    if (!/^[A-Za-z][A-Za-z0-9_:.-]{0,127}$/.test(k)) return { ok: false, status: 400, why: "an option's name is letters, digits and _ : . -" };
    if (AIM_OPTIONS.has(k.toLowerCase())) continue; // the run decides where a module points
    if (typeof v !== "string" && typeof v !== "number" && typeof v !== "boolean") return { ok: false, status: 400, why: `option ${k} must be a plain value` };
    options[k] = v;
  }
  Object.assign(options, { RHOSTS: owned.host, RPORT: Number(owned.port), SSL: owned.ssl });
  return { ok: true, tool: name, args: { type, name: mod, options: { ...options } } };
}
