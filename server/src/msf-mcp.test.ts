import { describe, expect, it } from "vitest";
import http from "node:http";
import { MsfClient, modulesForCves, msfConfig, msfRequest, readMcpBody, readModules, toolResult } from "./msf-mcp.js";
import { lookupKnownVulns } from "./recon-cve.js";
import { exploitNote } from "./recon-exploits.js";
import { classifyCommand } from "./recon.js";
import { buildReconKickoff } from "./recon-driver.js";
// @ts-expect-error -- a .mjs outside the server's sources, with no types of its own
import { readCommand } from "../../docker/bxh-msf.mjs";

const SEARCH = { metadata: { total_items: 3 }, data: [
  { name: "Log4Shell HTTP Scanner", type: "auxiliary", fullname: "auxiliary/scanner/http/log4shell_scanner", rank: "normal" },
  { name: "Log4Shell HTTP Header Injection", type: "exploit", fullname: "exploit/multi/http/log4shell_header_injection", rank: "excellent" },
  { name: "A payload", type: "payload", fullname: "payload/x/y" }, { name: "bad", type: "exploit", fullname: "exploit/a b; rm" }, null,
] };
const sse = (id: number, text: string, isError = false) => `event: message\ndata: ${JSON.stringify({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text }], ...(isError ? { isError: true } : {}) } })}\n\n`;

/** A stand-in for msfmcpd over HTTP: a token, a session id, and tools that answer from a table. */
function fakeServer(opts: { forgetAfter?: number } = {}) {
  const calls: { method: string; tool?: string; args?: unknown; session?: string }[] = [];
  let session = 0, served = 0;
  const fetchImpl = async (_url: string, init: { headers: Record<string, string>; body?: string }) => {
    const res = (status: number, text: string, sid?: string) => ({ ok: status === 200, status, headers: { get: (n: string) => (n === "mcp-session-id" ? sid ?? null : null) }, text: async () => text });
    if (init.headers.Authorization !== "Bearer good") return res(401, "");
    const m = JSON.parse(init.body ?? "{}");
    calls.push({ method: m.method, tool: m.params?.name, args: m.params?.arguments, session: init.headers["Mcp-Session-Id"] });
    if (m.method === "initialize") { session += 1; return res(200, JSON.stringify({ jsonrpc: "2.0", id: m.id, result: {} }), `s${session}`); }
    if (m.method === "notifications/initialized") return res(202, "");
    if (init.headers["Mcp-Session-Id"] !== `s${session}`) return res(404, "");
    served += 1;
    if (opts.forgetAfter && served === opts.forgetAfter) { session += 100; return res(404, ""); } // the server restarted
    if (m.params.name === "msf_search_modules") return res(200, sse(m.id, JSON.stringify(SEARCH)));
    if (m.params.name === "msf_module_check") return res(200, sse(m.id, "This tool requires dangerous actions mode to be enabled.", true));
    return res(200, sse(m.id, "ok"));
  };
  return { fetchImpl: fetchImpl as never, calls };
}

describe("talking to Metasploit's MCP server", () => {
  it("is set up only with a URL and a token", () => {
    expect(msfConfig({})).toBeUndefined();
    expect(msfConfig({ MSF_MCP_URL: "http://host.docker.internal:39300" })).toBeUndefined();
    expect(msfConfig({ MSF_MCP_URL: "ftp://x/", MSF_MCP_TOKEN: "t" })).toBeUndefined();
    expect(msfConfig({ MSF_MCP_URL: "http://host.docker.internal:39300", MSF_MCP_TOKEN: " t " })).toEqual({ url: "http://host.docker.internal:39300/", token: "t" });
  });

  it("reads an answer sent as JSON or as a stream, and a tool's own refusal as not ok", () => {
    expect(readMcpBody('{"jsonrpc":"2.0","id":3,"result":{}}', 3)).toMatchObject({ id: 3 });
    expect(readMcpBody(sse(4, "x"), 4)).toMatchObject({ id: 4 });
    expect(readMcpBody(sse(4, "x"), 5)).toBeUndefined();
    expect(toolResult(readMcpBody(sse(1, JSON.stringify({ a: 1 })), 1))).toEqual({ ok: true, value: { a: 1 }, text: '{"a":1}' });
    expect(toolResult(readMcpBody(sse(1, "needs dangerous actions", true), 1)).ok).toBe(false);
    expect(toolResult(undefined).ok).toBe(false);
  });

  it("opens a session once, opens it again when the server forgets it, and says when the token is refused", async () => {
    const s = fakeServer({ forgetAfter: 2 });
    const c = new MsfClient({ url: "http://m/", token: "good" }, s.fetchImpl);
    expect((await c.call("msf_search_modules", { query: "cve:2021-44228" })).ok).toBe(true);
    expect((await c.call("msf_search_modules", { query: "cve:2021-44228" })).ok).toBe(true);   // the second call met a restart and was sent again
    expect(s.calls.filter((x) => x.method === "initialize")).toHaveLength(2);
    await expect(new MsfClient({ url: "http://m/", token: "bad" }, s.fetchImpl).call("msf_search_modules", {})).rejects.toThrow(/refused the token/);
  });
});

describe("reaching a server that only answers to a loopback name", () => {
  it("says Host: localhost over plain http, whatever name it was reached by", async () => {
    const seen: (string | undefined)[] = [];
    const server = http.createServer((req, res) => {
      seen.push(req.headers.host);
      // Stricter than Metasploit's server, to show what is sent: only the bare name passes, so the address and port it was reached by would not.
      if (req.headers.host !== "localhost") { res.writeHead(403); return res.end(); }
      let body = ""; req.on("data", (d) => { body += d; }); req.on("end", () => {
        const m = JSON.parse(body);
        if (m.method === "initialize") { res.writeHead(200, { "mcp-session-id": "s1", "content-type": "application/json" }); return res.end(JSON.stringify({ jsonrpc: "2.0", id: m.id, result: {} })); }
        if (!m.id) { res.writeHead(202); return res.end(); }
        res.writeHead(200, { "content-type": "text/event-stream" }); res.end(sse(m.id, JSON.stringify(SEARCH)));
      });
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    const port = (server.address() as { port: number }).port;
    try {
      const r = await new MsfClient({ url: `http://127.0.0.1:${port}/`, token: "t" }).call("msf_search_modules", { query: "cve:2021-44228" });
      expect(r.ok).toBe(true);
      expect(readModules(r.value)).toHaveLength(2);
      expect(new Set(seen)).toEqual(new Set(["localhost"]));
    } finally { server.close(); }
  });
});

describe("which modules exist for a CVE", () => {
  it("keeps exploits and auxiliary modules by their own names, three at most", () => {
    expect(readModules(SEARCH)).toEqual([
      { fullname: "auxiliary/scanner/http/log4shell_scanner", type: "auxiliary", name: "Log4Shell HTTP Scanner", rank: "normal" },
      { fullname: "exploit/multi/http/log4shell_header_injection", type: "exploit", name: "Log4Shell HTTP Header Injection", rank: "excellent" },
    ]);
    expect(readModules("nonsense")).toEqual([]);
  });

  it("asks once a CVE, sends only the CVE id, and stops asking when Metasploit is unreachable", async () => {
    const s = fakeServer();
    const r = await modulesForCves(["CVE-2021-44228", "GHSA-xxxx", "CVE-2021-44228x"], new MsfClient({ url: "http://m/", token: "good" }, s.fetchImpl));
    expect([...r.found.keys()]).toEqual(["CVE-2021-44228"]);
    expect(s.calls.filter((x) => x.tool).map((x) => x.args)).toEqual([{ query: "cve:2021-44228", limit: 10 }]);
    expect(await modulesForCves(["CVE-2021-44228"], undefined)).toEqual({ found: new Map(), down: false });
    const down = await modulesForCves(["CVE-2021-44228", "CVE-2020-0001"], { call: async () => { throw new Error("offline"); } });
    expect(down).toEqual({ found: new Map(), down: true });
  });

  it("joins the lookup: the module is on the vulnerability, in the executor's line, and Metasploit down is said", async () => {
    const nvd = { vulnerabilities: [{ cve: { id: "CVE-2021-44228", descriptions: [{ lang: "en", value: "JNDI" }], metrics: {} } }] };
    const fetchImpl = async (url: string) => ({ ok: true, status: 200, json: async () => (new URL(url).hostname === "services.nvd.nist.gov" ? nvd : {}) });
    const s = fakeServer();
    const r = await lookupKnownVulns([{ name: "log4j", version: "2.14.1" }], { fetch: fetchImpl as never, wait: async () => {}, msf: new MsfClient({ url: "http://m/", token: "good" }, s.fetchImpl) });
    expect(r.vulns[0].exploit?.metasploit?.map((m) => m.fullname)).toEqual(["auxiliary/scanner/http/log4shell_scanner", "exploit/multi/http/log4shell_header_injection"]);
    expect(exploitNote(r.vulns[0])).toContain("Metasploit modules: auxiliary/scanner/http/log4shell_scanner (normal), exploit/multi/http/log4shell_header_injection (excellent)");
    const off = await lookupKnownVulns([{ name: "log4j", version: "2.14.1" }], { fetch: fetchImpl as never, wait: async () => {}, msf: { call: async () => { throw new Error("offline"); } } });
    expect(off.exploitSourcesDown).toContain("Metasploit");
    const none = await lookupKnownVulns([{ name: "log4j", version: "2.14.1" }], { fetch: fetchImpl as never, wait: async () => {}, msf: null });
    expect(none.vulns[0].exploit?.metasploit).toBeUndefined();
  });
});

describe("what the agent may ask Metasploit for", () => {
  const OWNED = { host: "app.staging.example.com", port: "8443", ssl: true };

  it("reads the catalogue in any run", () => {
    expect(msfRequest("msf_search_modules", { query: "cve:2021-44228" }, undefined)).toEqual({ ok: true, tool: "msf_search_modules", args: { query: "cve:2021-44228" } });
    expect(msfRequest("msf_module_info", { type: "exploit", name: "multi/http/x" }, undefined).ok).toBe(true);
  });

  it("offers a check or a run only in an owned-target run, and aims it at that run's target whatever was asked", () => {
    expect(msfRequest("msf_module_check", { type: "exploit", name: "multi/http/x", options: {} }, undefined)).toMatchObject({ ok: false, status: 403 });
    const r = msfRequest("msf_module_check", { type: "exploit", name: "multi/http/x", options: { RHOSTS: "victim.example.org", rport: 22, VHOST: "other", Proxies: "socks5:evil:1", TARGETURI: "/app" } }, OWNED);
    expect(r).toEqual({ ok: true, tool: "msf_module_check", args: { type: "exploit", name: "multi/http/x", options: { TARGETURI: "/app", RHOSTS: "app.staging.example.com", RPORT: 8443, SSL: true } } });
    expect(msfRequest("msf_module_execute", { type: "auxiliary", name: "scanner/http/http_version" }, OWNED)).toMatchObject({ ok: true, args: { options: { RHOSTS: "app.staging.example.com" } } });
  });

  it("refuses sessions, payloads, post modules, odd names and nested options", () => {
    for (const tool of ["msf_session_write", "msf_session_stop", "msf_session_read", "msf_credential_info", "msf_loot_info", "anything", ""]) expect(msfRequest(tool, {}, OWNED)).toMatchObject({ ok: false, status: 403 });
    expect(msfRequest("msf_module_execute", { type: "post", name: "multi/gather/env" }, OWNED)).toMatchObject({ ok: false, status: 400 });
    expect(msfRequest("msf_module_execute", { type: "payload", name: "x/y" }, OWNED)).toMatchObject({ ok: false, status: 400 });
    expect(msfRequest("msf_module_check", { type: "exploit", name: "a b; c" }, OWNED)).toMatchObject({ ok: false, status: 400 });
    expect(msfRequest("msf_module_check", { type: "exploit", name: "multi/http/x", options: { A: { b: 1 } } }, OWNED)).toMatchObject({ ok: false, status: 400 });
    const proto = msfRequest("msf_module_check", { type: "exploit", name: "multi/http/x", options: JSON.parse('{"__proto__":"x","constructor":"y","a b":"z"}') }, OWNED);
    expect(proto).toMatchObject({ ok: false, status: 400 });
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });
});

describe("the agent's command and the gate", () => {
  const G = { scopeHost: "app.staging.example.com", scopePort: "8443" };

  it("turns the command line into a request", () => {
    expect(readCommand(["search", "cve:2021-44228"])).toEqual({ tool: "msf_search_modules", arguments: { query: "cve:2021-44228", limit: 20 } });
    expect(readCommand(["check", "exploit", "multi/http/x", "TARGETURI=/app", "A=b=c"])).toEqual({ tool: "msf_module_check", arguments: { type: "exploit", name: "multi/http/x", options: { TARGETURI: "/app", A: "b=c" } } });
    expect(readCommand(["run", "auxiliary", "scanner/http/http_version"]).tool).toBe("msf_module_execute");
    for (const bad of [[], ["search"], ["check", "post", "x/y"], ["check", "exploit", "a b"], ["run", "exploit", "x/y", "novalue"], ["sessions"]]) expect(() => readCommand(bad)).toThrow();
  });

  it("lets reading the catalogue run, and makes a person approve every check and run", () => {
    expect(classifyCommand('bxh-msf search "cve:2021-44228"', G)).toBe("allow");
    expect(classifyCommand("bxh-msf info exploit multi/http/log4shell_header_injection", G)).toBe("allow");
    expect(classifyCommand("bxh-msf result 0123456789abcdef01234567", G)).toBe("allow");
    for (const c of ["bxh-msf check exploit multi/http/x", "bxh-msf run auxiliary scanner/http/http_version", "bxh-msf run exploit multi/http/x TARGETURI=/app",
      'bxh-msf search "a" "b"', "bxh-msf info post multi/gather/env", "bxh-msf sessions", "bxh-msf", 'curl -s "https://app.staging.example.com:8443/" | bxh-msf search x']) {
      expect(classifyCommand(c, G), c).toBe("ask");
    }
  });

  it("is in the kickoff only for an owned-target run", () => {
    const env = { kind: "staging" as const, divergences: "none" };
    expect(buildReconKickoff({ objective: "o", scope: "https://app.staging.example.com:8443", env, owned: true })).toContain("OWNED TARGET (Metasploit)");
    expect(buildReconKickoff({ objective: "o", scope: "https://app.staging.example.com:8443", env })).not.toContain("bxh-msf");
  });
});
