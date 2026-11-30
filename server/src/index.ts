/**
 * BugXHunter backend.
 *
 * A thin Express server in front of OpenCode (the coding agent) and the SCX
 * platform (the playground chat). The SCX API key stays server-side; the
 * browser only ever talks to this server. Streams are forwarded as
 * Server-Sent Events.
 */
import "./env.js"; // first: loads .env before the modules below read process.env
import express from "express";
import fs from "node:fs";
import path from "node:path";
import { SCXError, type ChatParams } from "./scx.js";
import {
  PROVIDERS, PROXY_TOKEN, PORT, OPENROUTER_MODELS, clients, clientFor, configured, isRetiredStatus, keySource, listModels,
  proxyBody, proxyHeaders, proxyPaths, proxyRefusal, proxyTokenOk,
} from "./providers.js";
import { REASONING_EFFORT as bedrockEffort, settings as bedrockSettings } from "./bedrock.js";
import { KnowledgeBase, buildContextBlock } from "./rag.js";
import {
  getClient, serverUrl, resolveDirectory, projectFile, listAgentModels, toUiEvent, toUiMessages, parseModelId, oc, query, httpError,
  SessionFamily, childSessions, markInterrupted,
  DEFAULT_DIRECTORY, DEFAULT_MODEL, REMOTE_URL, REPO_ROOT, ALLOWED_ROOTS,
} from "./opencode.js";
import type { PendingRequests, ReconBatchApproval, ReconState, SessionSummary, SlashCommand, StoredMessage, Todo } from "../../shared/agent.js";
import { mountAuth, authRequired, issueSession } from "./auth.js";
import { permissionGone } from "./errors.js";
import { cveLookupEnabled, lookupKnownVulns } from "./recon-cve.js";
import { grantMsf, msfClient, msfConfig, noteStarted, ownedHostRefusal, parseMsfCommand, peekGrant, startedHere, takeGrant, targetArgs } from "./msf-mcp.js";
import { audit, followOpencode, LOG_DIR } from "./audit.js";
import { saveAttachments, type Attachment } from "./attachments.js";
import * as vault from "./vault.js";
import * as playground from "./playground-store.js";
import * as reconMemory from "./recon-memory.js";
import * as reconSession from "./recon-session.js";
import { batchDirectory, batchState, parseTargets, startBatch, stopBatch, parseAreas, areaObjective } from "./recon-batch.js";
import { resolveHarness } from "./recon-driver.js";
import { zip } from "./zip.js";
import * as nvidiaHealth from "./nvidia-health.js";
import * as render from "./render.js";
import { VERSION } from "./version.js";
import { apiLimiter, fileLimiter, staticLimiter } from "./ratelimit.js";
import { createWorkspace, deleteWorkspace, listFiles, listWorkspaces, saveUpload, WORKSPACES_ROOT } from "./workspaces.js";
import * as github from "./github.js";
import * as githubPr from "./github-pr.js";
import { browserEnabled, parseReconHarness, parseWriteRules, scanEnabled, setAnthropicAvailable, commandStages, MSF, originOf } from "./recon.js";
import {
  EXECUTOR_AGENT, inRunningRecon, parseEnvFidelity, reconState, startRecon, stopRecon, type ReconBackend, ownedApproval } from "./recon-run.js";

// Keys, the proxy token and the provider clients live in providers.ts, which
// also scrubs every secret from the environment before OpenCode is spawned.
const scx = clients.scx;
const kb = new KnowledgeBase(scx); // in-memory RAG store (POC scope)
const app = express();
app.disable("x-powered-by");

// Behind a reverse proxy, trust its X-Forwarded-* headers so req.ip is the
// real client (the login rate limit is per IP) and req.secure sees HTTPS.
// Express accepts a hop count ("1"), "loopback", a CIDR list, or true/false.
const TRUST_PROXY = process.env.TRUST_PROXY;
if (TRUST_PROXY) {
  app.set("trust proxy", /^\d+$/.test(TRUST_PROXY) ? Number(TRUST_PROXY) : TRUST_PROXY === "true" ? true : TRUST_PROXY);
}

/**
 * Key-injecting proxy for the agent, one route per provider (/scx/v1,
 * /openrouter/v1, /nvidia/v1, /anthropic/v1). The agent's OpenCode talks to
 * these with the proxy token, and we forward model calls upstream with the real
 * key. So no provider key ever enters the container (or, locally, the process)
 * the agent's shell runs in. Mounted before the JSON parser so request bodies
 * pass through untouched. Anthropic's API takes its key in `x-api-key`, so the
 * proxy token arrives there too for that route (see proxyTokenOk).
 */
for (const p of Object.values(PROVIDERS)) {
  const prefix = `/${p.id}/v1`;
  app.all(`${prefix}/*path`, async (req, res) => { // Express 5: a wildcard needs a name
    const sub = req.path.slice(prefix.length);
    if (!proxyTokenOk(p, req.headers, PROXY_TOKEN)) return res.status(401).json({ error: { message: "bad proxy token" } });
    if (!proxyPaths(p).has(sub)) return res.status(404).json({ error: { message: `not proxied: ${sub}` } });
    try {
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(c as Buffer);
      const ctrl = new AbortController();
      res.on("close", () => ctrl.abort());
      const url = p.baseUrl + sub + (req.url.includes("?") ? req.url.slice(req.url.indexOf("?")) : "");
      const received = Buffer.concat(chunks);
      const refusal = req.method === "POST" ? proxyRefusal(p, received) : null;
      if (refusal) return res.status(403).json({ error: { message: refusal, type: "model_not_offered" } });
      const body = req.method === "GET" || req.method === "HEAD" ? undefined : proxyBody(p, received);
      const upstream = await fetch(url, {
        method: req.method,
        headers: await proxyHeaders(p, req.headers, { method: req.method, url, body }),
        body,
        signal: ctrl.signal,
      });
      res.status(upstream.status);
      const type = upstream.headers.get("content-type");
      if (type) res.setHeader("Content-Type", type);
      if (!upstream.body) return res.end();
      for await (const chunk of upstream.body as any) res.write(chunk);
      res.end();
    } catch (e) {
      if (!res.headersSent) res.status((e as { status?: number }).status ?? 502).json({ error: { message: String((e as Error).message ?? e) } });
      else res.end();
    }
  });
}

/**
 * Metasploit for the agent (docker/bxh-msf.mjs), next to the model proxy and with the same
 * token. The agent sends the command line it ran; the runner reads it (msf-mcp.ts) and is the
 * only thing that talks to Metasploit's MCP server, with a token the agent never holds.
 * Reading the catalogue needs nothing more. A check or a run needs a grant: a person approved
 * that exact command line, in a running owned-target run, moments ago. The proxy token alone
 * is not enough, so nothing else in the agent's container can start a module. Every call and
 * every refusal is in the audit log.
 */
app.post("/msf/v1/call", express.json({ limit: "64kb" }), async (req, res) => {
  if (!proxyTokenOk(PROVIDERS.scx, req.headers, PROXY_TOKEN)) return res.status(401).json({ error: { message: "bad proxy token" } });
  const client = msfClient();
  if (!client) return res.status(503).json({ error: { message: "Metasploit is not set up for this runner (MSF_MCP_URL and MSF_MCP_TOKEN)." } });
  const argv = (req.body as { argv?: unknown } | undefined)?.argv;
  const said = Array.isArray(argv) ? argv.map((a) => String(a).slice(0, 200)).slice(0, 20) : [];
  const no = (status: number, why: string) => { audit("msf.refused", { argv: said, why }); res.status(status).json({ error: { message: why } }); };
  // Whether an exploit run is allowed is a property of the approval, not of the agent: parse with
  // the capability the operator's grant carries, so a payload or an exploit run is read only when
  // a grant made in an exploits-on run backs this exact command line.
  const grant = Array.isArray(argv) ? peekGrant(argv as string[]) : undefined;
  const parsed = parseMsfCommand(argv, { exploits: grant?.exploits === true });
  if (!parsed.ok) return no(400, parsed.why);
  const cmd = parsed.cmd;
  const tool: string = cmd.tool;
  let args: Record<string, unknown>;
  if (cmd.kind === "read") {
    if (cmd.tool === "msf_module_results" && !startedHere(cmd.args.uuid)) return no(403, "that is not the id of a run started through this runner");
    args = cmd.args;
  } else {
    const taken = takeGrant(argv as string[]);
    if (!taken) return no(403, "a module check or run needs a person's approval of this exact command, in a run started in owned-target mode. Run it as a command and wait for the approval");
    args = targetArgs(cmd, taken.target);
  }
  audit("msf.call", { tool, args });
  try {
    const r = await client.call(tool, args, cmd.kind === "target" ? 600_000 : 60_000);
    // A check and a run both answer with a job and an id, read back with `bxh-msf result <id>`.
    if (cmd.kind === "target") noteStarted(r.value);
    audit("msf.result", { tool, ok: r.ok, text: r.text.slice(0, 2000) });
    res.json({ ok: r.ok, result: r.value });
  } catch (e) {
    audit("msf.error", { tool, error: String((e as Error).message ?? e) });
    res.status(502).json({ error: { message: String((e as Error).message ?? e) } });
  }
});

/**
 * DNS-rebinding guard. A malicious page can point a hostname it controls at
 * 127.0.0.1 and then call this API from the victim's browser; the Host header
 * still names the attacker's domain, so refuse anything but our own names.
 * Add the names a reverse proxy serves under via ALLOWED_HOSTS.
 */
const ALLOWED_HOSTS = new Set([
  "localhost", "127.0.0.1", "[::1]",
  ...(process.env.ALLOWED_HOSTS ?? "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean),
]);
app.use("/api", (req, res, next) => {
  const host = (req.headers.host ?? "").toLowerCase().replace(/:\d+$/, "");
  if (ALLOWED_HOSTS.has(host)) return next();
  res.status(403).json({ error: { message: `Host "${host}" is not allowed. Add it to ALLOWED_HOSTS.` } });
});

// Prompts can carry attachments (base64), so allow larger bodies there.
app.use("/api/agent/prompt", express.json({ limit: "40mb" }));
// Playground vision turns carry images inline as base64 data URLs (4 x 5 MB max in the UI).
app.use("/api/chat", express.json({ limit: "32mb" }));
// Saved Playground sessions carry the same images, sealed into the body.
app.use("/api/playground", express.json({ limit: "40mb" }));
app.use("/api/render", express.json({ limit: "4mb" })); // a .drawio file; specs are capped in render.ts
app.use(express.json({ limit: "4mb" }));
// Rate limits before anything else under /api, sign-in included (see ratelimit.ts).
app.use("/api", apiLimiter);
mountAuth(app, ALLOWED_HOSTS);
// Any authenticated write counts as activity for the vault's auto-lock (reads
// don't, so the sidebar's status polling can't keep it open).
app.use("/api", (req, _res, next) => {
  if (req.method !== "GET") vault.touch();
  next();
});

/** An error (or anything) as a single log line, newlines escaped. */
const oneLine = (e: unknown) => String(e instanceof Error ? e.stack ?? e.message : e).replace(/\r/g, "").replace(/\n/g, " | ");

const sendError = (res: express.Response, e: unknown) => {
  if (e instanceof SCXError) {
    // The provider rejecting our key is a configuration problem here, not the
    // browser's session: report it as an upstream failure with a pointer.
    if (e.status === 401 || e.status === 403) {
      return res.status(502).json({ error: { message: `SCX rejected the API key (${e.status}: ${e.message}). Check the SCX_API key in the vault.`, type: e.type } });
    }
    return res.status(e.status).json({ error: { message: e.message, type: e.type } });
  }
  const status = (e as { status?: number })?.status;
  if (status) return res.status(status).json({ error: { message: (e as Error).message } });
  // One line: an error message can carry request input, and a newline in it would forge log lines.
  console.error("[server error]", oneLine(e));
  return res.status(500).json({ error: { message: String((e as Error)?.message ?? e) } });
};

app.get("/api/health", (_req, res) => res.json({ ok: true, version: VERSION, baseUrl: PROVIDERS.scx.baseUrl }));

// --- Saved Playground sessions (see playground-store.ts) ---------------------
// Chats and canvases, sealed with the vault key into the runner-only data volume.

app.get("/api/playground/sessions/:kind", (req, res) => {
  try { res.json({ sessions: playground.list(req.params.kind as playground.SessionKind) }); } catch (e) { sendError(res, e); }
});
app.get("/api/playground/sessions/:kind/:id", (req, res) => {
  try { res.json(playground.get(req.params.kind as playground.SessionKind, req.params.id)); } catch (e) { sendError(res, e); }
});
app.put("/api/playground/sessions/:kind/:id", (req, res) => {
  try {
    const { title, body } = req.body ?? {};
    res.json(playground.put(req.params.kind as playground.SessionKind, req.params.id, String(title ?? ""), body));
  } catch (e) { sendError(res, e); }
});
app.delete("/api/playground/sessions/:kind/:id", (req, res) => {
  try { playground.remove(req.params.kind as playground.SessionKind, req.params.id); res.json({ ok: true }); } catch (e) { sendError(res, e); }
});
app.delete("/api/playground/sessions/:kind", (req, res) => {
  try { res.json({ deleted: playground.removeAll(req.params.kind as playground.SessionKind) }); } catch (e) { sendError(res, e); }
});

// --- Key vault (see shared/vault.d.ts) --------------------------------------
// The browser does the key derivation and wrapping; these routes only store
// ciphertext, accept an unseal key into memory, and manage sealed items.

app.get("/api/vault", (_req, res) => res.json(vault.status(keySource("scx"))));

app.post("/api/vault/init", (req, res) => {
  try {
    const { doc, dek } = req.body ?? {};
    if (!doc || typeof dek !== "string") return res.status(400).json({ error: { message: "doc and dek required" } });
    vault.initialise(doc, dek);
    // Creating the vault turns sign-in on; the browser that created it is signed in.
    issueSession(req, res);
    res.json(vault.status(keySource("scx")));
  } catch (e) {
    sendError(res, e);
  }
});

app.post("/api/vault/unseal", (req, res) => {
  try {
    if (typeof req.body?.dek !== "string") return res.status(400).json({ error: { message: "dek required" } });
    vault.unseal(req.body?.dek);
    res.json(vault.status(keySource("scx")));
  } catch (e) {
    sendError(res, e);
  }
});

app.post("/api/vault/seal", (_req, res) => {
  vault.sealVault();
  res.json(vault.status(keySource("scx")));
});

app.put("/api/vault/items/:name", (req, res) => {
  try {
    if (typeof req.body?.value !== "string") return res.status(400).json({ error: { message: "value required" } });
    vault.setItem(req.params.name, req.body?.value);
    res.json(vault.status(keySource("scx")));
  } catch (e) {
    sendError(res, e);
  }
});

app.delete("/api/vault/items/:name", (req, res) => {
  try {
    vault.deleteItem(req.params.name);
    res.json(vault.status(keySource("scx")));
  } catch (e) {
    sendError(res, e);
  }
});

/** Enrol another passkey. The browser must prove it holds the current key (it wrapped it for the new method). */
app.post("/api/vault/methods", (req, res) => {
  try {
    const { method, dek } = req.body ?? {};
    if (!method || typeof dek !== "string") return res.status(400).json({ error: { message: "method and dek required" } });
    vault.addMethod(method, dek);
    res.json(vault.status(keySource("scx")));
  } catch (e) {
    sendError(res, e);
  }
});

app.delete("/api/vault/methods/:id", (req, res) => {
  try {
    vault.removeMethod(req.params.id);
    res.json(vault.status(keySource("scx")));
  } catch (e) {
    sendError(res, e);
  }
});

/**
 * Delete the vault, to recreate it with new factors. Needs the current key as
 * proof, so it is a rotation tool for the owner, not a way around the lock.
 * Lost every factor? Reset from the server instead: `npm run vault:reset`.
 */
app.delete("/api/vault", (req, res) => {
  try {
    if (typeof req.body?.dek !== "string") return res.status(400).json({ error: { message: "dek required" } });
    vault.destroy(req.body?.dek);
    res.json(vault.status(keySource("scx")));
  } catch (e) {
    sendError(res, e);
  }
});

/** List models (with capabilities + pricing) for the playground's model picker. */
// --- GitHub: sign-in, repositories, clone (see shared/github.d.ts) ------------
app.get("/api/github", async (_req, res) => {
  try { res.json(await github.status()); } catch (e) { sendError(res, e); }
});
app.post("/api/github/connect/start", async (_req, res) => {
  try { res.json(await github.connectStart()); } catch (e) { sendError(res, e); }
});
app.post("/api/github/connect/poll", async (req, res) => {
  try {
    const r = await github.connectPoll(req.body?.id);
    if (r.status === "connected") audit("github.connected", { login: r.login, storage: r.storage });
    res.json(r);
  } catch (e) { sendError(res, e); }
});
app.delete("/api/github/connect", (_req, res) => {
  try { github.disconnect(); audit("github.disconnected"); res.json({ ok: true }); } catch (e) { sendError(res, e); }
});
app.get("/api/github/repos", async (_req, res) => {
  try { res.json({ repos: await github.listRepos() }); } catch (e) { sendError(res, e); }
});
app.get("/api/github/branches", async (req, res) => {
  try { res.json({ branches: await github.listBranches(req.query.repo) }); } catch (e) { sendError(res, e); }
});
/** Clone into the workspace, or fast-forward the clone already there. Slow: a big repository takes a while. */
app.post("/api/github/clone", async (req, res) => {
  try {
    const result = await github.cloneOrUpdate({ repo: req.body?.repo, branch: req.body?.branch });
    audit("github.clone", { repo: req.body?.repo, ...result });
    res.json(result);
  } catch (e) {
    audit("github.clone.failed", { repo: req.body?.repo, error: String((e as Error).message ?? e) });
    sendError(res, e);
  }
});
// --- GitHub, pull requests: off unless the write switch is on (server/src/github-pr.ts) ---
app.put("/api/github/write", (req, res) => {
  try {
    const write = github.setWrite(req.body?.enabled);
    audit(write.enabled ? "github.write.enabled" : "github.write.disabled");
    res.json(write);
  } catch (e) { sendError(res, e); }
});
/** What a pull request from a clone would contain. Pushes nothing. */
app.post("/api/github/pr/preview", async (req, res) => {
  try { res.json(await githubPr.previewPullRequest(req.body?.directory)); } catch (e) { sendError(res, e); }
});
/** Push the reviewed files as one commit on a new branch and open the pull request. */
app.post("/api/github/pr", async (req, res) => {
  const asked = { directory: req.body?.directory, branch: req.body?.branch, base: req.body?.base, files: Array.isArray(req.body?.files) ? req.body.files.length : 0 };
  try {
    const result = await githubPr.openPullRequest(req.body);
    audit("github.pr.opened", { ...asked, ...result });
    res.json(result);
  } catch (e) {
    audit("github.pr.failed", { ...asked, error: String((e as Error).message ?? e) });
    sendError(res, e);
  }
});

// --- Diagrams (drawgen, in the separate render service) ---------------------

app.get("/api/render/status", async (_req, res) => res.json(await render.status()));

app.post("/api/render/outline", async (req, res) => {
  try {
    res.json(await render.outline((req.body as { file?: unknown })?.file));
  } catch (e) {
    sendError(res, e);
  }
});

app.post("/api/render/drawio", async (req, res) => {
  try {
    res.json(await render.drawio((req.body as { spec?: unknown })?.spec));
  } catch (e) {
    sendError(res, e);
  }
});

/** Which NVIDIA models are hidden as retired, and when the catalogue was last probed. */
app.get("/api/models/nvidia-health", (_req, res) => res.json(nvidiaHealth.status()));

app.get("/api/models", async (_req, res) => {
  try {
    res.json({ data: await listModels() });
  } catch (e) {
    sendError(res, e);
  }
});

/**
 * Chat endpoint. If `stream: true`, forwards SCX's SSE stream to the client.
 * Otherwise returns the full completion JSON.
 */
app.post("/api/chat", async (req, res) => {
  // `turnContext` is the runner's own field (set below for Claude): one sent by the browser is dropped.
  const { rag, ragTopK, turnContext: _dropped, ...params } = req.body as ChatParams & { rag?: boolean; ragTopK?: number };
  let retrieved: { text: string; score: number; doc: string }[] = [];
  try {
    const { client, model, provider } = clientFor(String(params.model ?? ""));
    // RAG: retrieve context for the latest user turn. For Claude it rides at the end of that
    // turn (anthropic.ts), because a system prompt that changes every turn would throw away
    // the cached conversation; the other providers get it as a system preamble.
    let turnContext: string | undefined;
    if (rag && kb.size) {
      const lastUser = [...params.messages].reverse().find((m) => m.role === "user");
      const query = typeof lastUser?.content === "string" ? lastUser.content : "";
      if (query) {
        retrieved = await kb.search(query, ragTopK ?? 4);
        const block = buildContextBlock(retrieved);
        if (block && provider === "anthropic") turnContext = block;
        else if (block) {
          const sys = params.messages.find((m) => m.role === "system");
          if (sys && typeof sys.content === "string") sys.content = `${sys.content}\n\n${block}`;
          else params.messages.unshift({ role: "system", content: block });
        }
      }
    }
    const call = { ...params, model, ...(turnContext ? { turnContext } : {}) };
    // Keep the NVIDIA list honest: a 404 or 410 means the model was retired upstream.
    const track = <T>(p: Promise<T>) => provider !== "nvidia" ? p : p.then(
      (v) => { nvidiaHealth.markAlive(model); return v; },
      (e) => { if (e instanceof SCXError && isRetiredStatus(e.status)) nvidiaHealth.markRetired(model); throw e; },
    );
    if (params.stream) {
      const upstream = await track(client.chatStreamResponse(call));
      res.setHeader("Content-Type", "text/event-stream");
      res.setHeader("Cache-Control", "no-cache, no-transform");
      res.setHeader("Connection", "keep-alive");
      res.flushHeaders?.();

      // Surface RAG sources to the client before the model tokens stream in.
      if (retrieved.length) {
        const sources = retrieved.map((r) => ({ doc: r.doc, score: Number(r.score.toFixed(3)) }));
        res.write(`data: ${JSON.stringify({ scx_sources: sources })}\n\n`);
      }

      const reader = upstream.body!.getReader();
      const decoder = new TextDecoder();
      req.on("close", () => reader.cancel().catch(() => {}));
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        res.write(decoder.decode(value, { stream: true }));
      }
      res.end();
    } else {
      const completion = await track(client.chat(call));
      res.json(retrieved.length
        ? { ...completion, scx_sources: retrieved.map((r) => ({ doc: r.doc, score: Number(r.score.toFixed(3)) })) }
        : completion);
    }
  } catch (e) {
    // If headers already sent (mid-stream), emit an SSE error event instead.
    if (res.headersSent) {
      const msg = e instanceof SCXError ? e.message : String((e as Error)?.message ?? e);
      res.write(`data: ${JSON.stringify({ error: { message: msg } })}\n\n`);
      res.end();
    } else {
      sendError(res, e);
    }
  }
});

/** Embeddings passthrough. */
app.post("/api/embeddings", async (req, res) => {
  try {
    res.json(await scx.embeddings(req.body));
  } catch (e) {
    sendError(res, e);
  }
});

// --- Knowledge base (embeddings-backed RAG) -------------------------------

app.get("/api/kb", (_req, res) => res.json({ docs: kb.list() }));

app.post("/api/kb", async (req, res) => {
  try {
    const { name, text } = req.body as { name?: string; text?: string };
    if (!text?.trim()) return res.status(400).json({ error: { message: "text is required" } });
    const doc = await kb.addDocument(name ?? "", text);
    res.json({ id: doc.id, name: doc.name, chunks: doc.chunks.length, chars: doc.chars, docs: kb.list() });
  } catch (e) {
    sendError(res, e);
  }
});

app.delete("/api/kb/:id", (req, res) => {
  kb.remove(req.params.id);
  res.json({ docs: kb.list() });
});

app.delete("/api/kb", (_req, res) => {
  kb.clear();
  res.json({ docs: kb.list() });
});

// --- OpenCode agent --------------------------------------------------------
// The build agent reads/writes files and runs commands in the chosen project
// folder, so edits flow through the permission endpoints below.

/** hey-api style result -> data, throwing on error. */
function unwrap<T>(r: { data?: T; error?: unknown }): T {
  if (r?.error) throw httpError(400, typeof r.error === "string" ? r.error : JSON.stringify(r.error));
  return r.data as T;
}

/** Boot the agent server and report defaults + the models it can use. */
app.get("/api/agent/status", async (_req, res) => {
  try {
    const directory = await resolveDirectory(DEFAULT_DIRECTORY);
    const client = await getClient(directory);
    res.json({
      ready: true,
      url: await serverUrl(),
      directory,
      defaultModel: DEFAULT_MODEL,
      models: await listAgentModels(client),
    });
  } catch (e) {
    sendError(res, e);
  }
});

/** Check a project folder exists before the UI switches to it. */
app.get("/api/agent/directory", async (req, res) => {
  try {
    res.json({ directory: await resolveDirectory(req.query.directory) });
  } catch (e) {
    sendError(res, e);
  }
});

/**
 * Download a file the agent wrote (the UI links paths it prints). The file
 * must be inside the project folder; see projectFile.
 */
// --- workspaces (server/src/workspaces.ts) ------------------------------------
app.get("/api/workspaces", (_req, res) => {
  try { res.json({ root: WORKSPACES_ROOT, workspaces: listWorkspaces() }); } catch (e) { sendError(res, e); }
});
app.post("/api/workspaces", async (req, res) => {
  try {
    const ws = await createWorkspace(req.body?.name);
    audit("workspace.created", { directory: ws.directory });
    res.json(ws);
  } catch (e) { sendError(res, e); }
});
app.delete("/api/workspaces", (req, res) => {
  try {
    const ws = deleteWorkspace(req.query.directory);
    audit("workspace.deleted", { directory: ws.directory });
    res.json({ ok: true, deleted: ws });
  } catch (e) { sendError(res, e); }
});

/** One folder of the project, for the files dialog. */
app.get("/api/agent/files", async (req, res) => {
  try {
    const directory = await resolveDirectory(req.query.directory);
    res.json(listFiles(directory, req.query.path));
  } catch (e) { sendError(res, e); }
});

/**
 * Upload one file into a folder of the project: the raw bytes as the body,
 * name and folder in the query. Never replaces an existing file.
 */
app.post("/api/agent/upload", fileLimiter, express.raw({ type: () => true, limit: "200mb" }), async (req, res) => {
  try {
    const directory = await resolveDirectory(req.query.directory);
    const bytes = Buffer.isBuffer(req.body) ? req.body : Buffer.alloc(0);
    const saved = saveUpload(directory, req.query.path, req.query.name, bytes);
    audit("file.uploaded", { directory, file: saved.path, bytes: saved.bytes });
    res.json(saved);
  } catch (e) { sendError(res, e); }
});

app.get("/api/agent/file", fileLimiter, async (req, res) => {
  try {
    const directory = await resolveDirectory(req.query.directory);
    const file = projectFile(directory, req.query.path);
    audit("file.download", { directory, file });
    res.download(file, path.basename(file));
  } catch (e) {
    sendError(res, e);
  }
});

/** Create a fresh agent session in a project folder. */
app.post("/api/agent/session", async (req, res) => {
  try {
    const directory = await resolveDirectory(req.body?.directory);
    const client = await getClient(directory);
    const r = await client.session.create({
      // No title: OpenCode then names the session from its first prompt.
      body: req.body?.title ? { title: String(req.body.title) } : {},
      query: { directory },
    });
    const session = unwrap<any>(r);
    res.json({ id: session.id, directory });
  } catch (e) {
    sendError(res, e);
  }
});

/** Send a prompt to an agent (default: build). Output streams via /events. */
app.post("/api/agent/prompt", async (req, res) => {
  try {
    const { sessionID, text = "", agent = "build", model, directory: dir, files = [], inlineImages = true } = req.body as {
      sessionID?: string; text?: string; agent?: string; model?: string; directory?: string; files?: Attachment[];
      inlineImages?: boolean;
    };
    if (!sessionID || (!text.trim() && !files.length)) {
      return res.status(400).json({ error: { message: "sessionID and text (or files) are required" } });
    }
    const directory = await resolveDirectory(dir);
    const client = await getClient(directory);
    const attached = files.length ? saveAttachments(directory, files, inlineImages) : null;
    const prompt = (text.trim() || "See the attached file(s).") + (attached?.note ?? "");
    await client.session.promptAsync({
      path: { id: sessionID },
      query: { directory },
      body: {
        agent,
        model: parseModelId(model ?? DEFAULT_MODEL),
        parts: [{ type: "text", text: prompt }, ...((attached?.parts ?? []) as any[])],
      },
    });
    audit("prompt", { directory, session: sessionID, agent, model: model ?? DEFAULT_MODEL, text, attachments: attached?.saved });
    res.json({ ok: true, attachments: attached?.saved ?? [] });
  } catch (e) {
    sendError(res, e);
  }
});

/** Past sessions in a project folder, newest first. */
app.get("/api/agent/sessions", async (req, res) => {
  try {
    const directory = await resolveDirectory(req.query.directory);
    const raw = await oc<any[]>(`/session${query({ directory, roots: true, limit: 100 })}`);
    const sessions: SessionSummary[] = raw
      .filter((s) => !s.parentID && s.directory === directory)
      .map((s) => ({
        id: s.id, title: s.title, created: s.time?.created, updated: s.time?.updated ?? s.time?.created,
        files: s.summary?.files ?? 0, additions: s.summary?.additions ?? 0, deletions: s.summary?.deletions ?? 0,
      }))
      .sort((a, b) => (b.updated ?? 0) - (a.updated ?? 0));
    res.json({ sessions });
  } catch (e) {
    sendError(res, e);
  }
});

/** A session's full history, shaped like the live event stream. */
app.get("/api/agent/session/:id/messages", async (req, res) => {
  try {
    const directory = await resolveDirectory(req.query.directory);
    const client = await getClient(directory);
    const msgs = unwrap<any[]>(await client.session.messages({ path: { id: req.params.id }, query: { directory } })) ?? [];
    const todos = await oc<Todo[]>(`/session/${encodeURIComponent(req.params.id)}/todo${query({ directory })}`).catch(() => []);
    // Subagent sessions' messages are merged in by creation time and tagged
    // with the subagent's title, so a resumed chat shows what the live stream
    // did. Their user messages (the delegation prompt) are skipped: the parent's
    // task tool call already shows it.
    // Tool calls left "running" by an idle session were cut off: shown as
    // interrupted rather than spinning forever. /session/status lists the
    // non-idle sessions; one it doesn't mention is idle.
    const status = await oc<Record<string, { type?: string }>>(`/session/status${query({ directory })}`).catch(() => ({} as Record<string, { type?: string }>));
    const idle = (id: string) => (status?.[id]?.type ?? "idle") === "idle";
    const stamped: { at: number; msg: StoredMessage }[] = [];
    const stamp = (raw: any[], sessionID: string, subagent?: string) => {
      const ui = markInterrupted(toUiMessages(raw), idle(sessionID));
      raw.forEach((m, i) => {
        if (subagent && m?.info?.role === "user") return;
        stamped.push({ at: m?.info?.time?.created ?? 0, msg: subagent ? { ...ui[i], subagent } : ui[i] });
      });
    };
    stamp(msgs, req.params.id);
    for (const child of await childSessions(directory, req.params.id)) {
      try {
        stamp(unwrap<any[]>(await client.session.messages({ path: { id: child.id }, query: { directory } })) ?? [], child.id, child.title || "subagent");
      } catch { /* a vanished subagent session is not worth failing the resume */ }
    }
    const messages: StoredMessage[] = stamped.sort((a, b) => a.at - b.at).map((s) => s.msg);
    res.json({ messages, todos });
  } catch (e) {
    sendError(res, e);
  }
});

app.delete("/api/agent/session/:id", async (req, res) => {
  try {
    const directory = await resolveDirectory(req.query.directory);
    const client = await getClient(directory);
    unwrap(await client.session.delete({ path: { id: req.params.id }, query: { directory } }));
    audit("session.deleted", { directory, session: req.params.id });
    res.json({ ok: true });
  } catch (e) {
    sendError(res, e);
  }
});

/** OpenCode's slash commands (built-in + the project's own). */
app.get("/api/agent/commands", async (req, res) => {
  try {
    const directory = await resolveDirectory(req.query.directory);
    const list = await oc<any[]>(`/command${query({ directory })}`).catch(() => []);
    const commands: SlashCommand[] = list
      .filter((c) => c.source !== "skill")
      .map((c) => ({ name: c.name, description: c.description ?? "", hint: (c.hints ?? []).includes("$ARGUMENTS") ? "[arguments]" : "" }));
    res.json({ commands });
  } catch (e) {
    sendError(res, e);
  }
});

/** Run an OpenCode slash command (e.g. /init, /review). Output streams via /events. */
app.post("/api/agent/command", async (req, res) => {
  try {
    const { sessionID, command, arguments: args = "", agent = "build", model, directory: dir } = req.body as {
      sessionID?: string; command?: string; arguments?: string; agent?: string; model?: string; directory?: string;
    };
    if (!sessionID || !command) return res.status(400).json({ error: { message: "sessionID and command required" } });
    const directory = await resolveDirectory(dir);
    audit("command", { directory, session: sessionID, command, arguments: args, agent, model: model ?? DEFAULT_MODEL });
    // The command runs a full agent turn; don't hold the HTTP request open for it.
    oc(`/session/${encodeURIComponent(sessionID)}/command${query({ directory })}`, {
      method: "POST",
      json: { command, arguments: args, agent, model: model ?? DEFAULT_MODEL },
    }).catch((e) => audit("error", { directory, session: sessionID, command, error: String((e as Error).message ?? e) }));
    res.json({ ok: true });
  } catch (e) {
    sendError(res, e);
  }
});

/** Compact the conversation (summarise it to free up context). */
app.post("/api/agent/compact", async (req, res) => {
  try {
    const { sessionID, model, directory: dir } = req.body as { sessionID?: string; model?: string; directory?: string };
    if (!sessionID) return res.status(400).json({ error: { message: "sessionID required" } });
    const directory = await resolveDirectory(dir);
    const m = parseModelId(model ?? DEFAULT_MODEL)!;
    audit("compact", { directory, session: sessionID });
    oc(`/session/${encodeURIComponent(sessionID)}/summarize${query({ directory })}`, {
      method: "POST",
      json: { providerID: m.providerID, modelID: m.modelID },
    }).catch((e) => audit("error", { directory, session: sessionID, command: "compact", error: String((e as Error).message ?? e) }));
    res.json({ ok: true });
  } catch (e) {
    sendError(res, e);
  }
});

/**
 * Approvals and questions currently waiting on a session. The browser fetches
 * this when it (re)attaches to a session, so a prompt raised before the page
 * loaded — or while the event stream was briefly down — still shows up instead
 * of leaving the agent silently blocked.
 */
app.get("/api/agent/pending", async (req, res) => {
  try {
    const sessionID = String(req.query.sessionID || "");
    const directory = await resolveDirectory(req.query.directory);
    // A subagent's prompt blocks the chat just like the root session's own.
    const family = sessionID ? new SessionFamily(sessionID, await childSessions(directory, sessionID)) : null;
    const inScope = (sid: string) => !family || family.has(sid);

    const permsRaw = await oc<any[]>(`/permission${query({ directory })}`).catch(() => []);
    // GET /question lists every pending question request (same shape as the
    // question.asked event); filter to this session like the permissions.
    const qRaw = await oc<any[]>(`/question${query({ directory })}`).catch(() => []);

    const pending: PendingRequests = {
      permissions: permsRaw
        .filter((p) => inScope(p.sessionID))
        .map((p) => ({
          kind: "permission",
          sessionID: p.sessionID,
          permissionID: p.id,
          permType: p.permission ?? p.type,
          title: p.metadata?.command ?? p.title,
          pattern: p.patterns ?? p.pattern,
          callID: p.callID,
          subagent: family?.subagent(p.sessionID),
        })),
      questions: qRaw
        .filter((q) => inScope(q.sessionID))
        .map((q) => ({
          kind: "question",
          sessionID: q.sessionID,
          requestID: q.id,
          questions: q.questions ?? [],
          callID: q.tool?.callID,
          subagent: family?.subagent(q.sessionID),
        })),
    };
    res.json(pending);
  } catch (e) {
    sendError(res, e);
  }
});

/** Reply to a pending permission request (once | always | reject). */
app.post("/api/agent/permission", async (req, res) => {
  try {
    const { sessionID, permissionID, response, directory: dir } = req.body as {
      sessionID?: string; permissionID?: string; response?: "once" | "always" | "reject"; directory?: string;
    };
    if (!sessionID || !permissionID || !response) {
      return res.status(400).json({ error: { message: "sessionID, permissionID, response required" } });
    }
    const directory = await resolveDirectory(dir);
    const client = await getClient(directory);
    // During a recon run every approval is for one command: "always" would make
    // OpenCode stop asking for that command pattern, and the gate would never
    // see it again.
    const reply = response === "always" && inRunningRecon(sessionID) ? "once" : response;
    // An approved `bxh-msf check|run …` in an owned-target run: this approval, for this command line, once.
    // Made before the agent is told, so the command finds its grant when it runs.
    if (reply === "once") {
      const waiting = ownedApproval(sessionID, permissionID);
      const stages = waiting ? commandStages(waiting.command) : null;
      if (waiting && stages?.length === 1 && stages[0][0] === MSF && (stages[0][1] === "check" || stages[0][1] === "run")) {
        // The grant carries the run's exploit setting: a run without exploits on cannot back an
        // exploit run, so one approved there is refused when the command reaches /msf.
        grantMsf(stages[0].slice(1), waiting.target, waiting.exploits);
        audit("msf.granted", { session: sessionID, exploits: waiting.exploits, argv: stages[0].slice(1).map((a) => a.slice(0, 200)) });
      }
    }
    const r = await client.postSessionIdPermissionsPermissionId({
      path: { id: sessionID, permissionID },
      query: { directory },
      body: { response: reply },
    });
    // Already closed: OpenCode drops a session's other waiting requests when one is rejected,
    // and the card for a dropped one can still be on screen. There is nothing left to answer.
    if (permissionGone(r.error)) return res.json({ ok: true, gone: true });
    unwrap(r);
    res.json({ ok: true });
  } catch (e) {
    sendError(res, e);
  }
});

// --- Supervised recon (recon-run.ts) ---------------------------------------------

/** The recon runner's view of OpenCode for one project folder. */
async function reconBackend(directory: string): Promise<ReconBackend> {
  const client = await getClient(directory);
  return {
    async events() {
      const sub = await client.event.subscribe({ query: { directory } });
      return { stream: sub.stream, close: () => { void sub.stream.return?.(undefined); } };
    },
    async prompt({ sessionID, agent, model, text }) {
      unwrap(await client.session.promptAsync({
        path: { id: sessionID }, query: { directory },
        body: { agent, model: parseModelId(model), parts: [{ type: "text", text }] },
      }));
    },
    async replyPermission(sessionID, permissionID, response) {
      unwrap(await client.postSessionIdPermissionsPermissionId({ path: { id: sessionID, permissionID }, query: { directory }, body: { response } }));
    },
    async agents() {
      const list = unwrap(await client.app.agents({ query: { directory } })) as { name: string; prompt?: string }[];
      return list.map((a) => ({ name: a.name, prompt: a.prompt }));
    },
    async abort(sessionID) {
      await client.session.abort({ path: { id: sessionID }, query: { directory } });
    },
  };
}

/**
 * Start a supervised recon run on a session: the driver loop prompts the
 * `recon` agent round after round, answers the approvals the gate clears and
 * leaves the rest for the person. Needs the operator's statement that they are
 * authorised to test the scope.
 */
app.post("/api/agent/recon", async (req, res) => {
  try {
    const b = (req.body ?? {}) as {
      sessionID?: string; directory?: string; scope?: string; objective?: string; env?: unknown;
      authorised?: boolean; maxRounds?: number; budgetTokens?: number; chainPass?: unknown; useMemory?: boolean; useSession?: boolean; mode?: string;
      writes?: unknown; owned?: boolean; exploits?: boolean;
    };
    if (!b.sessionID) return res.status(400).json({ error: { message: "sessionID required" } });
    if (b.authorised !== true) return res.status(400).json({ error: { message: "Confirm that you are authorised to test this target." } });
    const directory = await resolveDirectory(b.directory);
    // The agents come from the agent's own config: an image or server from
    // before recon was wired in doesn't have them.
    const agents = await oc<{ name?: string }[]>(`/agent${query({ directory })}`).catch(() => []);
    if (!agents.some((a) => a?.name === EXECUTOR_AGENT)) {
      return res.status(409).json({ error: { message: REMOTE_URL
        ? "The agent container has no recon agent. Rebuild or pull the agent image for this version."
        : "OpenCode has no recon agent. Restart BugXHunter." } });
    }
    res.json({ recon: await launchRecon(directory, b.sessionID, b) });
  } catch (e) {
    sendError(res, e);
  }
});

interface ReconLaunch {
  scope?: string; objective?: string; env?: unknown; maxRounds?: number; budgetTokens?: number; chainPass?: unknown;
  useMemory?: boolean; useSession?: boolean; mode?: string;
  /** The write allowlist, one rule a line or an array of rules. */
  writes?: unknown;
  /** The person owns or runs the target: offer Metasploit checks and runs (each one approved). */
  owned?: boolean;
  /** On top of owned: also offer running exploit modules with a payload (a reverse shell), each one approved. */
  exploits?: boolean;
}

/**
 * Start one recon run on a session: what the start route does once the request is checked,
 * and what a batch does for each of its targets.
 */
async function launchRecon(directory: string, sessionID: string, b: ReconLaunch, onFinished?: (state: ReconState) => void, opts: { scan?: boolean } = {}): Promise<ReconState> {
  const scope = String(b.scope ?? "");
  // Retest mode re-checks what is remembered about the target; with nothing remembered there is nothing to do.
  const retest = b.mode === "retest" ? reconMemory.recall(scope)?.findings ?? [] : undefined;
  if (retest && !retest.length) throw httpError(400, "Nothing is remembered about this target to retest (or the vault is locked).");
  setAnthropicAvailable(configured("anthropic"));
  // The captured session becomes two files in the project folder for this run; startRecon removes them when it ends.
  // Checked before the session is written out, so a typo in a rule does not leave session files behind.
  const writes = parseWriteRules(b.writes);
  if (writes.bad.length) throw httpError(400, `Not a write rule: "${writes.bad[0]}". Write one a line as a method and a path, for example "POST /cart/check" or "PUT /api/profile/*".`);
  if (writes.rules.length && retest) throw httpError(400, "A retest sends only what earlier runs sent: leave the write allowlist empty.");
  const owned = b.owned === true;
  const exploits = owned && b.exploits === true;
  if (owned && retest) throw httpError(400, "A retest re-checks what earlier runs found: owned-target mode is for a run that explores.");
  if (owned && !msfConfig()) throw httpError(400, "Owned-target mode offers Metasploit, which is not set up for this runner (MSF_MCP_URL and MSF_MCP_TOKEN in its environment).");
  if (b.exploits === true && !owned) throw httpError(400, "Running exploit modules is offered only on top of owned-target mode: tick \"I own or run this target\" as well.");
  // The runner itself is never a target: with a write rule, a run aimed at it could post to its own routes.
  if (originOf(scope).host === "runner" || (originOf(scope).port === String(PORT) && /^(localhost|127\.0\.0\.1|host\.docker\.internal)$/.test(originOf(scope).host ?? ""))) {
    throw httpError(400, "That is this runner's own address. Give the target you want tested.");
  }
  const notThere = owned ? ownedHostRefusal(originOf(scope).host) : undefined;
  if (notThere) throw httpError(400, `${notThere}.`);
  const session = b.useSession === false ? undefined : reconSession.materialise(scope, directory);
  return startRecon({
    session,
    writes: writes.rules,
    browser: browserEnabled(),
    owned,
    exploits,
    // Known to be a POSIX shell only for the agent container: a remote agent (the Docker one) whose project
    // folder is a POSIX path. A local agent runs in this machine's own shell, which is not ours to know.
    posixShell: Boolean(REMOTE_URL) && directory.startsWith("/"),
    sessionID,
    scope,
    objective: String(b.objective ?? ""),
    env: parseEnvFidelity(b.env),
    harness: parseReconHarness({ maxRounds: b.maxRounds, budgetTokens: b.budgetTokens, chainPass: b.chainPass }),
    backend: await reconBackend(directory),
    log: (event, data) => audit(event, { directory, ...data }),
    // What earlier runs verified here, unless this run is to start cold. It is always kept for the next one.
    retest,
    prior: retest || b.useMemory === false ? undefined : reconMemory.recall(scope),
    remember: reconMemory.remember,
    onFinished,
    // What OSV and NVD list today for the components the run fingerprints. Only a name and a version leave the runner.
    lookupVulns: cveLookupEnabled() ? (components) => lookupKnownVulns(components) : undefined,
    // The scanner first pass, in the one read-only, rate-limited shape the gate allows.
    scan: scanEnabled() && opts.scan !== false,
  }).catch((e) => { session?.cleanup(); throw e; }); // the run never started: do not leave the session lying in the project
}

// --- Concurrency mode: several targets, one worker each (recon-batch.ts) ---

/** Start a batch: a recon run per target, a few at a time. */
app.post("/api/agent/recon/batch", async (req, res) => {
  try {
    const b = (req.body ?? {}) as ReconLaunch & { directory?: string; targets?: unknown; areas?: unknown; authorised?: boolean; maxWorkers?: number; totalBudgetTokens?: number };
    if (b.authorised !== true) return res.status(400).json({ error: { message: "Confirm that you are authorised to test every target listed." } });
    const targets = parseTargets(b.targets);
    const areas = parseAreas(b.areas);
    parseEnvFidelity(b.env); // refuse a bad environment now, not once per worker
    // ...and a bad write rule. Several targets take no list: a path that is harmless on one is not on the next.
    const writes = parseWriteRules(b.writes);
    if (writes.bad.length) return res.status(400).json({ error: { message: `Not a write rule: "${writes.bad[0]}".` } });
    if (writes.rules.length && !areas.length) return res.status(400).json({ error: { message: "A write allowlist is for one target: leave it empty for a batch of several." } });
    if (!String(b.objective ?? "").trim()) return res.status(400).json({ error: { message: "objective is required" } });
    const directory = await resolveDirectory(b.directory);
    const agents = await oc<{ name?: string }[]>(`/agent${query({ directory })}`).catch(() => []);
    if (!agents.some((a) => a?.name === EXECUTOR_AGENT)) {
      return res.status(409).json({ error: { message: "The agent has no recon agent. Rebuild or pull the agent image for this version, or restart BugXHunter." } });
    }
    const client = await getClient(directory);
    const total = Number(b.totalBudgetTokens);
    const batch = startBatch({
      targets, areas, directory, maxWorkers: b.maxWorkers,
      workerBudgetTokens: resolveHarness(parseReconHarness({ budgetTokens: b.budgetTokens })).budgetTokens!,
      ...(Number.isFinite(total) && total > 0 ? { totalBudgetTokens: Math.floor(total) } : {}),
      deps: {
        async startWorker(target, budgetTokens, onFinished, area) {
          const title = area ? `recon ${target} · area ${area.index + 1}` : `recon ${target}`;
          const session = unwrap<any>(await client.session.create({ body: { title: title.slice(0, 120) }, query: { directory } }));
          // A batch explores: retest stays a single-target choice. Of a split target's workers, the first one scans.
          await launchRecon(directory, session.id, {
            ...b, scope: target, budgetTokens, mode: undefined,
            ...(area ? { objective: areaObjective(String(b.objective ?? ""), area) } : {}),
          }, onFinished, { scan: !area || area.index === 0 });
          return { sessionID: session.id };
        },
        stopWorker: (sessionID) => stopRecon(sessionID),
        workerState: (sessionID) => reconState(sessionID),
        log: (event, data) => audit(event, { directory, ...data }),
      },
    });
    res.json({ batch });
  } catch (e) {
    sendError(res, e);
  }
});

/** A batch (by id, or the latest), and the approvals its workers are waiting on, each with its target. */
app.get("/api/agent/recon/batch", async (req, res) => {
  try {
    const batch = batchState(typeof req.query.id === "string" && req.query.id ? req.query.id : undefined);
    if (!batch) return res.json({ batch: null, approvals: [] });
    const directory = batchDirectory(batch.id)!;
    const running = batch.workers.filter((w) => (w.status === "running" || w.status === "starting") && w.sessionID);
    const approvals: ReconBatchApproval[] = [];
    if (running.length) {
      const permsRaw = await oc<any[]>(`/permission${query({ directory })}`).catch(() => []);
      for (const w of running) {
        const family = new SessionFamily(w.sessionID!, await childSessions(directory, w.sessionID!).catch(() => []));
        for (const p of permsRaw) {
          if (!family.has(p.sessionID)) continue;
          approvals.push({
            kind: "permission", sessionID: p.sessionID, permissionID: p.id, permType: p.permission ?? p.type,
            title: p.metadata?.command ?? p.title, pattern: p.patterns ?? p.pattern, callID: p.callID,
            subagent: family.subagent(p.sessionID), target: w.target,
          });
        }
      }
    }
    res.json({ batch, approvals, directory });
  } catch (e) {
    sendError(res, e);
  }
});

app.post("/api/agent/recon/batch/stop", async (req, res) => {
  try {
    const id = String(req.body?.id || "");
    const batch = await stopBatch(id);
    if (batch) audit("recon.batch.stop", { batch: id });
    res.json({ batch });
  } catch (e) {
    sendError(res, e);
  }
});

// --- A logged-in session for a recon target (recon-session.ts) ---

/** The session held for a target (counts and dates only). */
app.get("/api/agent/recon/session", (req, res) => {
  try {
    res.json({ session: reconSession.sessionInfo(typeof req.query.scope === "string" ? req.query.scope : "", reconSession.slotOf(req.query.account)) });
  } catch (e) {
    sendError(res, e);
  }
});

app.delete("/api/agent/recon/session", (req, res) => {
  try {
    res.json({ deleted: reconSession.forgetSession(typeof req.query.scope === "string" ? req.query.scope : "", reconSession.slotOf(req.query.account)) });
  } catch (e) {
    sendError(res, e);
  }
});

/** A single-use pairing code for the browser extension, good for this target for ten minutes. */
app.post("/api/agent/recon/session/pair", (req, res) => {
  try {
    res.json(reconSession.issuePairing(String(req.body?.scope ?? ""), Date.now(), reconSession.slotOf(req.body?.account)));
  } catch (e) {
    sendError(res, e);
  }
});

/**
 * The browser extension posts the session here with the pairing code as a bearer token.
 * This is the one route under /api that is reachable without a sign-in (see auth.ts): the
 * code is what authorises it, once.
 */
app.post("/api/capture/session", (req, res) => {
  try {
    const m = /^Bearer\s+(\S+)$/i.exec(String(req.headers.authorization ?? ""));
    res.json({ session: reconSession.redeem(m?.[1], req.body) });
  } catch (e) {
    sendError(res, e);
  }
});

/** The browser extension as a zip, to unpack and load (chrome://extensions → Load unpacked). */
app.get("/api/agent/recon/extension.zip", (_req, res) => {
  try {
    const dir = [path.join(REPO_ROOT, "web", "dist", "bxh-extension"), path.join(REPO_ROOT, "web", "public", "bxh-extension")].find((d) => fs.existsSync(d));
    if (!dir) return res.status(404).json({ error: { message: "The extension is not part of this build." } });
    const entries = fs.readdirSync(dir).filter((n) => /^[\w.-]+\.(?:json|js|html|css|png|md)$/.test(n)).sort()
      .map((name) => ({ name: `bugxhunter-extension/${name}`, data: fs.readFileSync(path.join(dir, name)) }));
    res.setHeader("Content-Type", "application/zip");
    res.setHeader("Content-Disposition", 'attachment; filename="bugxhunter-extension.zip"');
    res.send(zip(entries));
  } catch (e) {
    sendError(res, e);
  }
});

app.get("/api/agent/recon", (req, res) => {
  const sessionID = String(req.query.sessionID || "");
  // After a restart the run is gone from this process: show what was kept of it.
  res.json({ recon: reconState(sessionID) ?? reconMemory.lastForSession(sessionID) });
});

/** What is remembered: about one target (`?scope=`), or the list of targets. */
app.get("/api/agent/recon/memory", (req, res) => {
  try {
    const scope = typeof req.query.scope === "string" ? req.query.scope : "";
    const all = reconMemory.targets();
    if (!scope) return res.json({ targets: all });
    const key = reconMemory.targetKey(scope);
    res.json({ memory: all.find((t) => t.target === key) ?? null });
  } catch (e) {
    sendError(res, e);
  }
});

/** Forget every run on one target. */
app.delete("/api/agent/recon/memory", (req, res) => {
  try {
    const scope = typeof req.query.scope === "string" ? req.query.scope : "";
    if (!reconMemory.targetKey(scope)) return res.status(400).json({ error: { message: "scope must be one host or URL" } });
    res.json({ deleted: reconMemory.forget(scope) });
  } catch (e) {
    sendError(res, e);
  }
});

app.post("/api/agent/recon/stop", async (req, res) => {
  try {
    const sessionID = String(req.body?.sessionID || "");
    const state = await stopRecon(sessionID);
    if (state) audit("recon.stop", { session: sessionID });
    res.json({ recon: state });
  } catch (e) {
    sendError(res, e);
  }
});

// Audit log of agent activity (see audit.ts), fed by OpenCode's event stream.
if (LOG_DIR) serverUrl().then(followOpencode).catch((e) => console.error("[audit] not following OpenCode:", e));

/**
 * Answer (or dismiss) a question the agent asked with its `question` tool.
 * `answers` holds one array of chosen labels / typed text per question.
 */
app.post("/api/agent/question", async (req, res) => {
  try {
    const { requestID, answers, reject, directory: dir } = req.body as {
      requestID?: string; answers?: string[][]; reject?: boolean; directory?: string;
    };
    if (!requestID || (!reject && !Array.isArray(answers))) {
      return res.status(400).json({ error: { message: "requestID and answers (or reject) required" } });
    }
    const directory = await resolveDirectory(dir);
    const action = reject ? "reject" : "reply";
    await oc(`/question/${encodeURIComponent(requestID)}/${action}${query({ directory })}`, {
      method: "POST",
      json: reject ? {} : { answers },
    });
    res.json({ ok: true });
  } catch (e) {
    sendError(res, e);
  }
});

/** Abort the current agent turn. */
app.post("/api/agent/abort", async (req, res) => {
  try {
    const directory = await resolveDirectory(req.body?.directory);
    const client = await getClient(directory);
    await client.session.abort({ path: { id: req.body?.sessionID }, query: { directory } });
    res.json({ ok: true });
  } catch (e) {
    sendError(res, e);
  }
});

/**
 * Per-file changes the agent made in this session. OpenCode records them on
 * each user message (one entry per file per prompt, as a unified patch).
 */
app.get("/api/agent/diff", async (req, res) => {
  try {
    const directory = await resolveDirectory(req.query.directory);
    const client = await getClient(directory);
    const r = await client.session.messages({
      path: { id: String(req.query.sessionID) },
      query: { directory },
    });
    const messages = unwrap<any[]>(r) ?? [];
    const diff = messages
      .filter((m) => m?.info?.role === "user")
      .flatMap((m, turn) => (m.info.summary?.diffs ?? []).map((d: any) => ({ ...d, turn: turn + 1 })));
    res.json({ diff });
  } catch (e) {
    sendError(res, e);
  }
});

/** SSE stream of compact agent events for one session. */
app.get("/api/agent/events", async (req, res) => {
  const sessionID = String(req.query.sessionID || "");
  try {
    const directory = await resolveDirectory(req.query.directory);
    const client = await getClient(directory);
    res.setHeader("Content-Type", "text/event-stream");
    res.setHeader("Cache-Control", "no-cache, no-transform");
    res.setHeader("Connection", "keep-alive");
    res.flushHeaders?.();
    res.write(`data: ${JSON.stringify({ kind: "open" })}\n\n`);
    // Comment lines keep proxies (Vite, a TLS reverse proxy) from cutting an
    // idle stream during a long tool call.
    const keepAlive = setInterval(() => res.write(": ping\n\n"), 25_000);

    const sub = await client.event.subscribe({ query: { directory } });
    let closed = false;
    req.on("close", () => { closed = true; clearInterval(keepAlive); sub.stream.return?.(undefined); });

    // This session's events plus its subagents' (tagged), seeded with the
    // subagents that already exist; ones spawned later announce themselves on
    // the stream. Without a session id everything is forwarded.
    const family = sessionID ? new SessionFamily(sessionID, await childSessions(directory, sessionID)) : null;
    for await (const evt of sub.stream) {
      if (closed) break;
      const ui = family ? family.relay(evt) : toUiEvent(evt);
      if (ui) res.write(`data: ${JSON.stringify(ui)}\n\n`);
    }
    clearInterval(keepAlive);
    res.end();
  } catch (e) {
    if (res.headersSent) {
      res.write(`data: ${JSON.stringify({ kind: "error", message: String((e as Error)?.message ?? e) })}\n\n`);
      res.end();
    } else {
      sendError(res, e);
    }
  }
});

// Production (Docker): serve the built web app from the same origin.
const WEB_DIST = path.join(REPO_ROOT, "web", "dist");
if (process.env.NODE_ENV === "production" && fs.existsSync(WEB_DIST)) {
  app.use(staticLimiter);
  app.use(express.static(WEB_DIST, { index: false }));
  app.get(/^(?!\/api\/|\/scx\/).*/, staticLimiter, (_req, res) => res.sendFile(path.join(WEB_DIST, "index.html")));
}

// Body-parser failures (oversized attachment payloads, malformed JSON) and
// anything a route threw synchronously: answer in JSON like every other error.
app.use((err: any, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
  const status = Number(err?.status ?? err?.statusCode ?? 500);
  const message = err?.type === "entity.too.large"
    ? "Request too large: attachments are limited to 25 MB each and about 30 MB per message."
    : err?.type === "entity.parse.failed" ? "Malformed JSON body." : String(err?.message ?? err);
  if (status >= 500) console.error("[server error]", err);
  res.status(status).json({ error: { message } });
});

const server = app.listen(PORT, process.env.HOST ?? "127.0.0.1", () => {
  console.log(`\n  BugXHunter backend`);
  console.log(`  listening on http://${process.env.HOST ?? "127.0.0.1"}:${PORT}`);
  for (const p of Object.values(PROVIDERS)) {
    const src = keySource(p.id);
    const where = {
      vault: "vault",
      file: "a key file (not in the clear in the environment)",
      env: ".env — consider moving it into the vault",
      aws: `AWS credentials (${bedrockSettings.describe}), region ${bedrockSettings.region}`,
      "opencode-auth": "OpenCode's auth.json — consider moving it into the vault",
      none: p.id === "scx" ? "none yet — set up the vault in the sidebar" : "not configured (optional)",
    }[src];
    console.log(`  ${p.name} ${src === "aws" ? "sign-in" : "key"}: ${where}`);
  }
  if (vault.isInitialised()) console.log(`  vault: ${vault.VAULT_FILE} (${vault.isUnsealed() ? "unsealed" : "sealed — unlock it in the UI"})`);
  if (bedrockEffort && keySource("bedrock") !== "none") console.log(`  Amazon Bedrock reasoning effort: ${bedrockEffort} (unless a call sets its own)`);
  if (OPENROUTER_MODELS.length) console.log(`  OpenRouter models for the agent: ${OPENROUTER_MODELS.join(", ")}`);
  console.log(`  agent: ${REMOTE_URL ? `remote OpenCode at ${REMOTE_URL}` : "local OpenCode"}`);
  if (!REMOTE_URL) console.log(`  project roots: ${ALLOWED_ROOTS.length ? ALLOWED_ROOTS.join(", ") : "any folder (set OPEN_RUNNER_ALLOWED_ROOTS to restrict)"}`);
  console.log(`  sign-in: ${authRequired() ? "passkey (the vault's)" : "open — set up the vault in the sidebar to require a passkey"}`);
  if (TRUST_PROXY) console.log(`  trust proxy: ${TRUST_PROXY}`);
  console.log(`  audit log: ${LOG_DIR || "off (set OPEN_RUNNER_LOG_DIR)"}`);
  console.log(`  default project: ${DEFAULT_DIRECTORY}\n`);
});
server.on("error", (e: NodeJS.ErrnoException) => {
  console.error(e.code === "EADDRINUSE"
    ? `\n[fatal] Port ${PORT} is already in use (another backend running?). Set PORT to use a different one.\n`
    : `\n[fatal] Could not listen on port ${PORT}: ${e.message}\n`);
  process.exit(1);
});
