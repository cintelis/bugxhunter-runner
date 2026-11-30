/**
 * Client for the OpenCode agent (server routes under /api/agent/*).
 * The build agent reads/writes files and runs commands in the chosen project
 * folder, so the UI streams its work live and gates edits through the
 * permission flow.
 */

import type {
  AgentEvent, AgentModel, AgentQuestion, AgentStatus, FileDiff, PendingRequests, SessionSummary, SlashCommand,
  StoredMessage, Todo, Tokens, ProjectEntry, ProjectListing, UploadResult, Workspace, WorkspaceList, ReconEnv, ReconState,
  ReconMemoryTarget, ReconPairing, ReconSessionInfo, ReconBatchApproval, ReconBatchState,
} from "../../shared/agent";
export type { AgentEvent, AgentModel, AgentQuestion, AgentStatus, FileDiff, PendingRequests, SessionSummary, SlashCommand, StoredMessage, Todo, Tokens, ProjectEntry, ProjectListing, UploadResult, Workspace, WorkspaceList };

export interface FileUpload {
  name: string;
  mime: string;
  /** Base64 contents. */
  data: string;
  size: number;
  /** data: URL for image thumbnails. */
  preview?: string;
}

export async function agentSessions(directory: string): Promise<SessionSummary[]> {
  const r = await fetch(`/api/agent/sessions?directory=${encodeURIComponent(directory)}`);
  if (!r.ok) throw new Error((await errMsg(r)) || `Could not list sessions (${r.status})`);
  return (await r.json()).sessions;
}

export async function agentLoadSession(id: string, directory: string): Promise<{ messages: StoredMessage[]; todos: Todo[] }> {
  const r = await fetch(`/api/agent/session/${encodeURIComponent(id)}/messages?directory=${encodeURIComponent(directory)}`);
  if (!r.ok) throw new Error((await errMsg(r)) || `Could not load session (${r.status})`);
  return r.json();
}

export async function agentDeleteSession(id: string, directory: string): Promise<void> {
  const r = await fetch(`/api/agent/session/${encodeURIComponent(id)}?directory=${encodeURIComponent(directory)}`, { method: "DELETE" });
  if (!r.ok) throw new Error((await errMsg(r)) || `Could not delete session (${r.status})`);
}

export async function agentCommands(directory: string): Promise<SlashCommand[]> {
  const r = await fetch(`/api/agent/commands?directory=${encodeURIComponent(directory)}`);
  return r.ok ? (await r.json()).commands : [];
}

export async function agentRunCommand(body: {
  sessionID: string; command: string; arguments: string; agent: string; model?: string; directory: string;
}): Promise<void> {
  const r = await fetch("/api/agent/command", { method: "POST", headers: json(), body: JSON.stringify(body) });
  if (!r.ok) throw new Error((await errMsg(r)) || `Command failed (${r.status})`);
}

export async function agentCompact(sessionID: string, directory: string, model?: string): Promise<void> {
  const r = await fetch("/api/agent/compact", { method: "POST", headers: json(), body: JSON.stringify({ sessionID, directory, model }) });
  if (!r.ok) throw new Error((await errMsg(r)) || `Compact failed (${r.status})`);
}

export async function agentStatus(): Promise<AgentStatus> {
  const r = await fetch("/api/agent/status");
  if (!r.ok) throw new Error((await errMsg(r)) || `Agent server not ready (${r.status})`);
  return r.json();
}

/** Resolve a folder path on the server; throws if it doesn't exist. */
export async function agentCheckDirectory(directory: string): Promise<string> {
  const r = await fetch(`/api/agent/directory?directory=${encodeURIComponent(directory)}`);
  if (!r.ok) throw new Error((await errMsg(r)) || `Folder not found (${r.status})`);
  return (await r.json()).directory;
}

/** Approvals + questions already waiting on a session (so reloads restore them). */
export async function agentPending(
  sessionID: string,
  directory: string,
): Promise<PendingRequests> {
  const r = await fetch(`/api/agent/pending?sessionID=${encodeURIComponent(sessionID)}&directory=${encodeURIComponent(directory)}`);
  if (!r.ok) return { permissions: [], questions: [] };
  return r.json();
}

export async function agentCreateSession(directory: string): Promise<{ id: string; directory: string }> {
  const r = await fetch("/api/agent/session", { method: "POST", headers: json(), body: JSON.stringify({ directory }) });
  if (!r.ok) throw new Error((await errMsg(r)) || `Could not create session (${r.status})`);
  return r.json();
}

export async function agentPrompt(body: {
  sessionID: string;
  text: string;
  agent: string;
  model?: string;
  directory: string;
  files?: { name: string; mime: string; data: string }[];
  /** Send images to the model itself (only for models that accept images). */
  inlineImages?: boolean;
}): Promise<void> {
  const r = await fetch("/api/agent/prompt", { method: "POST", headers: json(), body: JSON.stringify(body) });
  if (!r.ok) throw new Error((await errMsg(r)) || `Prompt failed (${r.status})`);
}

export async function agentReplyPermission(body: {
  sessionID: string;
  permissionID: string;
  response: "once" | "always" | "reject";
  directory: string;
}): Promise<void> {
  const r = await fetch("/api/agent/permission", { method: "POST", headers: json(), body: JSON.stringify(body) });
  if (!r.ok) throw new Error((await errMsg(r)) || `Permission reply failed (${r.status})`);
}

/** Answer a question (one array of labels/text per question), or dismiss it. */
export async function agentAnswerQuestion(body: {
  requestID: string;
  directory: string;
  answers?: string[][];
  reject?: boolean;
}): Promise<void> {
  const r = await fetch("/api/agent/question", { method: "POST", headers: json(), body: JSON.stringify(body) });
  if (!r.ok) throw new Error((await errMsg(r)) || `Answer failed (${r.status})`);
}

export async function agentAbort(sessionID: string, directory: string): Promise<void> {
  await fetch("/api/agent/abort", { method: "POST", headers: json(), body: JSON.stringify({ sessionID, directory }) });
}

export async function agentDiff(sessionID: string, directory: string): Promise<unknown> {
  const r = await fetch(
    `/api/agent/diff?sessionID=${encodeURIComponent(sessionID)}&directory=${encodeURIComponent(directory)}`,
  );
  return r.ok ? (await r.json()).diff : null;
}

/**
 * Follow the SSE event stream for a session and dispatch parsed events until
 * the signal aborts. A dropped connection (proxy idle timeout, backend
 * restart) is reconnected with backoff; `onReconnect` fires after each
 * reconnect so the caller can catch up on anything missed meanwhile. An HTTP
 * error on connect (bad folder, signed out) is not retried: it throws.
 */
export async function openAgentEvents(
  sessionID: string,
  directory: string,
  onEvent: (e: AgentEvent) => void,
  signal: AbortSignal,
  onReconnect?: () => void,
): Promise<void> {
  let delay = 1000;
  let connected = false;
  while (!signal.aborted) {
    try {
      await readAgentEvents(sessionID, directory, onEvent, signal, () => {
        delay = 1000;
        if (connected) onReconnect?.();
        connected = true;
      });
    } catch (e) {
      if (signal.aborted) return;
      if ((e as { fatal?: boolean }).fatal) throw e;
      // network drop: fall through and retry
    }
    if (signal.aborted) return;
    await new Promise((r) => setTimeout(r, delay));
    delay = Math.min(delay * 2, 10_000);
  }
}

/** One connection: resolves when the server ends the stream, rejects on a drop. */
async function readAgentEvents(
  sessionID: string,
  directory: string,
  onEvent: (e: AgentEvent) => void,
  signal: AbortSignal,
  onOpen: () => void,
): Promise<void> {
  const r = await fetch(
    `/api/agent/events?sessionID=${encodeURIComponent(sessionID)}&directory=${encodeURIComponent(directory)}`,
    { signal },
  );
  if (!r.ok || !r.body) {
    throw Object.assign(new Error((await errMsg(r)) || `Event stream failed (${r.status})`), { fatal: true });
  }
  onOpen();
  const reader = r.body.getReader();
  const dec = new TextDecoder();
  let buf = "";
  while (true) {
    const { value, done } = await reader.read();
    if (done) break;
    buf += dec.decode(value, { stream: true });
    let nl: number;
    while ((nl = buf.indexOf("\n")) !== -1) {
      const line = buf.slice(0, nl).replace(/\r$/, "");
      buf = buf.slice(nl + 1);
      if (!line.startsWith("data:")) continue;
      try {
        onEvent(JSON.parse(line.slice(5).trim()) as AgentEvent);
      } catch {
        /* ignore keep-alives / partials */
      }
    }
  }
}

// --- supervised recon -------------------------------------------------------------

/** Start a supervised recon run on a session (server/src/recon-run.ts). */
export async function reconStart(body: {
  sessionID: string; directory: string; scope: string; objective: string; env: ReconEnv; authorised: true;
  /** Whether to look for attack paths once the main loop ends (on unless turned off). */
  chainPass?: { enabled: boolean };
  /** Whether to start from what earlier runs verified on this target (on unless turned off). */
  useMemory?: boolean;
  /** Whether to give the run the logged-in session captured for this target (on unless turned off). */
  useSession?: boolean;
  /** The write allowlist, one rule a line: state-changing requests the run may send without asking. */
  writes?: string;
  /** The person owns or runs the target: offer Metasploit checks and runs, each one approved. */
  owned?: boolean;
  /** On top of owned: also offer running exploit modules with a payload (a reverse shell), each one approved. */
  exploits?: boolean;
  /** "retest": re-check what is remembered about the target instead of exploring it. */
  mode?: "retest";
}): Promise<ReconState> {
  const r = await fetch("/api/agent/recon", { method: "POST", headers: json(), body: JSON.stringify(body) });
  if (!r.ok) throw new Error((await errMsg(r)) || `Could not start recon (${r.status})`);
  return (await r.json()).recon;
}

// --- concurrency mode: several targets at once (server/src/recon-batch.ts) ---

/** Start a batch: one recon run per target, a few at a time. */
export async function reconBatchStart(body: {
  directory: string; targets: string[]; objective: string; env: ReconEnv; authorised: true;
  maxWorkers?: number; totalBudgetTokens?: number; chainPass?: { enabled: boolean };
  /** Split the one target given into areas, one worker each: `true` for the built-in areas. */
  areas?: true | string[];
  /** For a split target only: the write allowlist, and whether to use what is remembered and captured. */
  writes?: string; useMemory?: boolean; useSession?: boolean;
}): Promise<ReconBatchState> {
  const r = await fetch("/api/agent/recon/batch", { method: "POST", headers: json(), body: JSON.stringify(body) });
  if (!r.ok) throw new Error((await errMsg(r)) || `Could not start the batch (${r.status})`);
  return (await r.json()).batch;
}

/** A batch (the latest when no id is given) and the approvals its workers are waiting on. */
export async function reconBatchGet(id?: string): Promise<{ batch: ReconBatchState | null; approvals: ReconBatchApproval[]; directory?: string }> {
  const r = await fetch(`/api/agent/recon/batch${id ? `?id=${encodeURIComponent(id)}` : ""}`);
  return r.ok ? r.json() : { batch: null, approvals: [] };
}

export async function reconBatchStop(id: string): Promise<ReconBatchState | null> {
  const r = await fetch("/api/agent/recon/batch/stop", { method: "POST", headers: json(), body: JSON.stringify({ id }) });
  return r.ok ? (await r.json()).batch : null;
}

/** The logged-in session held for a target (counts and dates only), or null. */
export async function reconSessionGet(scope: string, account: "a" | "b" = "a"): Promise<ReconSessionInfo | null> {
  const r = await fetch(`/api/agent/recon/session?scope=${encodeURIComponent(scope)}&account=${account}`);
  return r.ok ? ((await r.json()).session ?? null) : null;
}

export async function reconSessionForget(scope: string, account: "a" | "b" = "a"): Promise<void> {
  const r = await fetch(`/api/agent/recon/session?scope=${encodeURIComponent(scope)}&account=${account}`, { method: "DELETE", headers: json() });
  if (!r.ok) throw new Error((await errMsg(r)) || `Could not forget the session (${r.status})`);
}

/** A single-use pairing code for the browser extension, good for this target for ten minutes. */
export async function reconSessionPair(scope: string, account: "a" | "b" = "a"): Promise<ReconPairing> {
  const r = await fetch("/api/agent/recon/session/pair", { method: "POST", headers: json(), body: JSON.stringify({ scope, account }) });
  if (!r.ok) throw new Error((await errMsg(r)) || `Could not make a pairing code (${r.status})`);
  return r.json();
}

/** What earlier runs left behind for a target, or null (nothing, a locked vault, or not a host yet). */
export async function reconMemoryGet(scope: string): Promise<ReconMemoryTarget | null> {
  const r = await fetch(`/api/agent/recon/memory?scope=${encodeURIComponent(scope)}`);
  return r.ok ? ((await r.json()).memory ?? null) : null;
}

/** Forget every earlier run on a target. */
export async function reconMemoryForget(scope: string): Promise<void> {
  const r = await fetch(`/api/agent/recon/memory?scope=${encodeURIComponent(scope)}`, { method: "DELETE", headers: json() });
  if (!r.ok) throw new Error((await errMsg(r)) || `Could not forget this target (${r.status})`);
}

/** The recon run on a session, if there is one (running or finished). */
export async function reconGet(sessionID: string): Promise<ReconState | null> {
  const r = await fetch(`/api/agent/recon?sessionID=${encodeURIComponent(sessionID)}`);
  return r.ok ? (await r.json()).recon : null;
}

export async function reconStop(sessionID: string): Promise<ReconState | null> {
  const r = await fetch("/api/agent/recon/stop", { method: "POST", headers: json(), body: JSON.stringify({ sessionID }) });
  return r.ok ? (await r.json()).recon : null;
}

const json = () => ({ "Content-Type": "application/json" });
async function errMsg(r: Response): Promise<string> {
  try {
    return (await r.json())?.error?.message ?? "";
  } catch {
    return "";
  }
}

// --- workspaces and project files ---------------------------------------------------


async function ok<T>(r: Response, what: string): Promise<T> {
  if (!r.ok) throw new Error((await errMsg(r)) || `${what} failed (${r.status})`);
  return r.json();
}

export const listWorkspaces = () => fetch("/api/workspaces").then((r) => ok<WorkspaceList>(r, "Listing workspaces"));
export const createWorkspace = (name: string) =>
  fetch("/api/workspaces", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ name }) }).then((r) => ok<Workspace>(r, "Creating the workspace"));
export const deleteWorkspace = (directory: string) =>
  fetch(`/api/workspaces?directory=${encodeURIComponent(directory)}`, { method: "DELETE" }).then((r) => ok<{ ok: true }>(r, "Deleting the workspace"));

export const listProjectFiles = (directory: string, path: string) =>
  fetch(`/api/agent/files?directory=${encodeURIComponent(directory)}&path=${encodeURIComponent(path)}`).then((r) => ok<ProjectListing>(r, "Listing files"));
/** Upload one file into a folder of the project; the raw bytes are the body. */
export const uploadProjectFile = (directory: string, path: string, file: File) =>
  fetch(`/api/agent/upload?directory=${encodeURIComponent(directory)}&path=${encodeURIComponent(path)}&name=${encodeURIComponent(file.name)}`, {
    method: "POST", headers: { "Content-Type": "application/octet-stream" }, body: file,
  }).then((r) => ok<UploadResult>(r, `Uploading ${file.name}`));
/** A download link for a file of the project (relative path). */
export const projectFileUrl = (directory: string, path: string) =>
  `/api/agent/file?directory=${encodeURIComponent(directory)}&path=${encodeURIComponent(path)}`;
