/**
 * Concurrency mode: one supervised recon run per target, several at a time.
 *
 * A batch is a queue of targets and a cap on how many are tested at once. Each worker is
 * an ordinary recon run on a session of its own (recon-run.ts): its own gate bound to its
 * own target, its own rounds, budget, evidence, leads, memory and logged-in session. The
 * workers do not talk to each other. All this file adds is the queue, a token ceiling
 * across the workers, and one place to see and stop them.
 *
 * The coordinator is plain code. It starts a worker, waits to be told it finished, and
 * starts the next; how a worker is started and stopped is injected, so the queue can be
 * tested without OpenCode. A batch lives in the runner's memory, like a run that is still
 * going: what each worker found is kept by the worker itself, per target.
 */
import crypto from "node:crypto";
import type { ReconBatchState, ReconBatchWorker, ReconState } from "../../shared/agent.js";
import { httpError } from "./errors.js";
import { originOf } from "./recon.js";

export const BATCH_DEFAULTS = { maxWorkers: 3 } as const;
export const BATCH_LIMITS = { maxWorkers: 5, targets: 50 } as const;
/** A worker is not started on less than this: it could not finish a round. */
export const MIN_WORKER_BUDGET = 20_000;

export interface BatchDeps {
  /**
   * Open a session for `target` and start a recon run on it with this token budget. Resolves
   * with the session once the run has started; `onFinished` is called when the run ends.
   */
  startWorker(target: string, budgetTokens: number, onFinished: (state: ReconState) => void, area?: WorkerArea): Promise<{ sessionID: string }>;
  stopWorker(sessionID: string): Promise<unknown>;
  /** The live state of a worker's run. */
  workerState(sessionID: string): ReconState | null;
  log?(event: string, data: Record<string, unknown>): void;
}

/** One worker's share of a target that several workers test at once. */
export interface WorkerArea { text: string; index: number; of: number }

/**
 * The areas one target is split into when nothing else is given. The first is the one that
 * runs the scanner first pass: what it finds belongs to exposure and configuration.
 */
export const DEFAULT_AREAS: readonly string[] = [
  "Exposure and configuration: files, backups, debug and admin endpoints, API documentation, client-side bundles and source maps, security headers, and known vulnerabilities of what the target runs.",
  "Access control: what one user, or a logged-out visitor, can reach of another user's or a higher role's objects and functions. Follow every identifier in a path, a query or a body.",
  "Authentication and session handling: login, logout, registration, password reset, tokens and cookies, how a session starts, is kept and ends.",
  "Input handling: redirects, reflected and stored input, injection through parameters, headers and file names, CORS, and anything that fetches a URL it is given.",
];
export const MAX_AREAS = 6;

/**
 * The areas for a split run: `true` for the defaults, or a list (or text, one a line) of
 * the person's own. Empty when the run is not split.
 */
export function parseAreas(raw: unknown): string[] {
  if (raw === true) return [...DEFAULT_AREAS];
  const lines = (Array.isArray(raw) ? raw : typeof raw === "string" ? raw.split(/\r?\n/) : [])
    .filter((x): x is string => typeof x === "string").map((x) => x.replace(/\s+/g, " ").trim().slice(0, 400)).filter(Boolean);
  const out = [...new Set(lines)];
  if (out.length === 1) throw httpError(400, "A split needs at least two areas. For one area, write it into the objective and start a single run.");
  if (out.length > MAX_AREAS) throw httpError(400, `Up to ${MAX_AREAS} areas for one target.`);
  return out;
}

/** The objective a worker of a split run is given: the run's objective and its own area. */
export function areaObjective(objective: string, area: WorkerArea): string {
  return [
    objective.trim(),
    `YOUR AREA: this target is being tested by ${area.of} workers at once, each with an area of its own. Yours (${area.index + 1} of ${area.of}): ${area.text}`,
    "Stay inside it. When you notice something that belongs to another area, write it as a RECON-LEAD line and go on without following it. The other workers cannot see your notes and you cannot see theirs, and each of you sends requests to the same target: keep to one request at a time and do not repeat a request to see whether it still works.",
  ].join("\n\n");
}

export interface BatchStart {
  targets: readonly string[];
  /** Split one target into these areas, one worker each. Then `targets` must be that one target. */
  areas?: readonly string[];
  /** The project folder the workers' sessions live in. */
  directory: string;
  maxWorkers?: number;
  /** Each worker's own token budget. */
  workerBudgetTokens: number;
  /** A ceiling across all workers. Absent: each worker has its own budget and that is all. */
  totalBudgetTokens?: number;
  deps: BatchDeps;
}

interface Batch { state: ReconBatchState; directory: string; deps: BatchDeps; workerBudget: number; reserved: Map<string, number>; stopping: boolean }
const batches = new Map<string, Batch>();

/**
 * The targets of a batch, from a list or from text with one per line (commas work too):
 * each one host or URL, repeats of the same host and port dropped, order kept.
 */
export function parseTargets(raw: unknown): string[] {
  const items = Array.isArray(raw) ? raw : typeof raw === "string" ? raw.split(/[\r\n,]+/) : [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of items) {
    const scope = typeof item === "string" ? item.trim() : "";
    if (!scope) continue;
    const { host, port } = originOf(scope);
    if (!host) throw httpError(400, `Not a host or URL: ${scope.slice(0, 80)}`);
    const key = `${host}:${port}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(scope);
  }
  if (!out.length) throw httpError(400, "Give at least one target, one host or URL per line.");
  if (out.length > BATCH_LIMITS.targets) throw httpError(400, `Up to ${BATCH_LIMITS.targets} targets in one batch.`);
  return out;
}

/** How many workers at once: the default, or what was asked for within the limit. */
export function resolveWorkers(raw: unknown): number {
  const n = Number(raw);
  return Number.isInteger(n) && n >= 1 ? Math.min(n, BATCH_LIMITS.maxWorkers) : BATCH_DEFAULTS.maxWorkers;
}

const active = (w: ReconBatchWorker) => w.status === "starting" || w.status === "running";

/** Tokens the batch has spent: what finished workers used, and what running ones have used so far. */
function spent(b: Batch): number {
  let n = 0;
  for (const w of b.state.workers) {
    const live = w.status === "running" && w.sessionID ? b.deps.workerState(w.sessionID) : null;
    n += (live ?? w.recon)?.tokens ?? 0;
  }
  return n;
}

/**
 * What a new worker may be given: its own budget, or less if the total ceiling leaves
 * less. Running workers count for their whole budget, not what they have used so far, so
 * the ceiling holds whatever they go on to spend.
 */
function budgetForNext(b: Batch): number {
  const total = b.state.budgetTokens;
  if (total === undefined) return b.workerBudget;
  let committed = 0;
  for (const w of b.state.workers) {
    if (active(w)) committed += b.reserved.get(keyOf(w)) ?? 0;
    else committed += w.recon?.tokens ?? 0;
  }
  return Math.min(b.workerBudget, total - committed);
}

function finishIfDone(b: Batch): void {
  if (b.state.status !== "running" || b.state.workers.some((w) => w.status === "queued" || active(w))) return;
  b.state.status = "finished";
  b.state.finishedAt = Date.now();
  b.state.tokens = spent(b);
  const count = (s: ReconBatchWorker["status"]) => b.state.workers.filter((w) => w.status === s).length;
  b.deps.log?.("recon.batch.finished", {
    batch: b.state.id, finished: count("finished"), failed: count("failed"), skipped: count("skipped"), tokens: b.state.tokens, stopped: Boolean(b.state.stopped),
  });
}

/** Start queued targets until the cap on workers is reached, the queue is empty or the ceiling is. */
function pump(b: Batch): void {
  if (b.state.status !== "running") return;
  while (!b.stopping) {
    const next = b.state.workers.find((w) => w.status === "queued");
    if (!next || b.state.workers.filter(active).length >= b.state.maxWorkers) break;
    const budget = budgetForNext(b);
    if (budget < MIN_WORKER_BUDGET) {
      // Tokens reserved for running workers may come back when they finish under budget: wait for them.
      if (b.state.workers.some(active)) break;
      for (const w of b.state.workers) if (w.status === "queued") { w.status = "skipped"; w.reason = "the batch's token budget was spent"; }
      break;
    }
    start(b, next, budget);
  }
  finishIfDone(b);
}

/** What tells one worker from another: its target, and its area when one target has several workers. */
const keyOf = (w: ReconBatchWorker): string => (w.area ? `${w.target}\n${w.area}` : w.target);

function start(b: Batch, w: ReconBatchWorker, budget: number): void {
  w.status = "starting";
  b.reserved.set(keyOf(w), budget);
  const onFinished = (state: ReconState) => {
    w.status = "finished";
    w.recon = state;
    b.reserved.delete(keyOf(w));
    pump(b);
  };
  const areas = b.state.workers.filter((x) => x.area);
  const area = w.area ? { text: w.area, index: areas.indexOf(w), of: areas.length } : undefined;
  b.deps.startWorker(w.target, budget, onFinished, area).then(({ sessionID }) => {
    w.sessionID = sessionID;
    if (w.status === "starting") w.status = "running"; // it may have finished already
    if (b.stopping && w.status === "running") void b.deps.stopWorker(sessionID).catch(() => {});
  }).catch((e: unknown) => {
    w.status = "failed";
    w.reason = String((e as Error)?.message ?? e).slice(0, 300);
    b.reserved.delete(keyOf(w));
    pump(b);
  });
}

function snapshot(b: Batch): ReconBatchState {
  for (const w of b.state.workers) {
    if (w.status === "running" && w.sessionID) w.recon = b.deps.workerState(w.sessionID) ?? w.recon;
  }
  if (b.state.status === "running") b.state.tokens = spent(b);
  return b.state;
}

/** Start a batch. One at a time: the workers share one agent, and its memory and CPU. */
export function startBatch(o: BatchStart): ReconBatchState {
  for (const b of batches.values()) if (b.state.status === "running") throw httpError(409, "A batch is already running. Stop it, or wait for it to finish.");
  const targets = parseTargets([...o.targets]);
  const areas = [...(o.areas ?? [])];
  if (areas.length && targets.length !== 1) throw httpError(400, "A split by area is for one target. Give one target, or leave the areas out.");
  if (o.totalBudgetTokens !== undefined && o.totalBudgetTokens < MIN_WORKER_BUDGET) {
    throw httpError(400, `The batch's token budget must be at least ${MIN_WORKER_BUDGET}.`);
  }
  const state: ReconBatchState = {
    id: crypto.randomBytes(8).toString("hex"), status: "running", maxWorkers: resolveWorkers(o.maxWorkers),
    ...(o.totalBudgetTokens !== undefined ? { budgetTokens: o.totalBudgetTokens } : {}),
    tokens: 0, startedAt: Date.now(),
    workers: areas.length
      ? areas.map((area) => ({ target: targets[0], area, status: "queued" as const }))
      : targets.map((target) => ({ target, status: "queued" as const })),
  };
  const b: Batch = { state, directory: o.directory, deps: o.deps, workerBudget: o.workerBudgetTokens, reserved: new Map(), stopping: false };
  batches.set(state.id, b);
  o.deps.log?.("recon.batch.started", { batch: state.id, targets: targets.length, areas: areas.length, maxWorkers: state.maxWorkers, budgetTokens: state.budgetTokens });
  pump(b);
  return snapshot(b);
}

/** A batch by id, or the most recent one when no id is given. */
export function batchState(id?: string): ReconBatchState | null {
  const b = id ? batches.get(id) : [...batches.values()].pop();
  return b ? snapshot(b) : null;
}

/** The project folder a batch's sessions live in. */
export function batchDirectory(id: string): string | undefined {
  return batches.get(id)?.directory;
}

/** Stop a batch: nothing queued is started, and every running worker is stopped. */
export async function stopBatch(id: string): Promise<ReconBatchState | null> {
  const b = batches.get(id);
  if (!b) return null;
  if (b.state.status === "running") {
    b.stopping = true;
    b.state.stopped = true;
    for (const w of b.state.workers) if (w.status === "queued") { w.status = "skipped"; w.reason = "the batch was stopped"; }
    await Promise.all(b.state.workers.filter((w) => w.status === "running" && w.sessionID).map((w) => b.deps.stopWorker(w.sessionID!).catch(() => {})));
    finishIfDone(b); // workers still starting are stopped as they come up, and end the batch then
  }
  return snapshot(b);
}

/** Forget finished batches (tests, and a tidy map). */
export function clearBatches(): void {
  for (const [id, b] of batches) if (b.state.status === "finished") batches.delete(id);
}
