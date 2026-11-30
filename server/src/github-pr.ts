/**
 * Pull requests: the one place the runner writes to GitHub.
 *
 * Off unless the write switch is on (github.ts, `requireWrite`). A person asks
 * for it in the UI after reviewing the changes; the agent cannot, because it
 * has neither the token nor a route to this code.
 *
 * The clone belongs to the agent: it can write anything there, `.git`
 * included, and a hook, an fsmonitor command or a filter in `.git/config` runs
 * in whichever process runs git in that folder. So git is never run inside the
 * clone here. The runner makes a scratch repository of its own (in its temp
 * folder, which the agent cannot see), fetches the one commit the changes sit
 * on, and stages the clone's working files into the scratch index with
 * `--work-tree`: git then reads the clone's files (and its .gitignore) but
 * takes its configuration and hooks from the scratch repository only. Links in
 * the working copy are committed as links, never followed. From the clone's
 * `.git` only two plain facts are read, as files: which branch is checked out
 * and which commit it is at.
 *
 * What is pushed is one new commit on one new branch. An existing branch is
 * never moved (the push is create-only) and the default branch is refused
 * outright. Every file comes with the id of the content that was reviewed, and
 * a file that changed since is refused.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import type { GitHubClone, PullRequestFile, PullRequestPreview, PullRequestRequest, PullRequestResult } from "../../shared/github.js";
import { httpError } from "./errors.js";
import { api, git, listClones, remoteUrl, requireWrite, token, validBranch } from "./github.js";
import { CLONE_ROOT } from "./opencode.js";

const WEB_BASE = process.env.GITHUB_OAUTH_BASE ?? "https://github.com";
const SHA = /^[0-9a-f]{40}$/;
/** A patch longer than this is left out of the preview (the file can still be included). */
const MAX_PATCH_CHARS = 200_000;
const MAX_FILES = 5000;

// --- the clone, read as files ---------------------------------------------------------

const fold = (p: string) => (process.platform === "win32" ? p.toLowerCase() : p);

/**
 * The clone the browser named: one of the workspace's own (`listClones`), and a
 * real folder all the way down. A clone swapped for a link to somewhere else
 * would have the runner stage that place instead.
 */
export function workspaceClone(directory: unknown): GitHubClone {
  const want = typeof directory === "string" ? directory.trim() : "";
  const clone = want ? listClones().find((c) => fold(path.resolve(c.directory)) === fold(path.resolve(want))) : undefined;
  if (!clone) throw httpError(400, "Pull requests are for repositories cloned from GitHub into the workspace (sidebar → clone from GitHub).");
  let real: string, root: string;
  try {
    real = fs.realpathSync(clone.directory);
    root = fs.realpathSync(CLONE_ROOT);
    if (!fs.lstatSync(path.join(clone.directory, ".git")).isDirectory()) throw new Error("not a directory");
  } catch {
    throw httpError(409, `${clone.directory} cannot be read as a clone.`);
  }
  const where = path.relative(path.resolve(CLONE_ROOT), path.resolve(clone.directory));
  if (fold(path.relative(root, real)) !== fold(where)) {
    throw httpError(409, `${clone.directory} is a link to another folder. Pull requests are made from real folders only.`);
  }
  // Which repository a clone belongs to is read from its .git/config, which
  // the agent can rewrite. The folder's place in the workspace is not the
  // agent's to choose, so the two must agree: a clone of owner/name can only
  // ever send a pull request to owner/name.
  if (where.split(path.sep).join("/").toLowerCase() !== clone.fullName.toLowerCase()) {
    throw httpError(409, `${clone.directory} says it is a clone of ${clone.fullName}, which is not where it sits in the workspace. Clone the repository again from the GitHub dialog.`);
  }
  return clone;
}

/**
 * A small regular file under the clone's .git, or null. The file is opened
 * once (without following a link in the last step, where the platform can say
 * so) and checked through that handle, so it cannot be swapped between the
 * check and the read.
 */
function gitFile(dir: string, rel: string): string | null {
  const root = path.resolve(dir, ".git");
  const p = path.resolve(root, ...rel.split("/"));
  if (!p.startsWith(root + path.sep)) return null;
  let fd: number | undefined;
  try {
    fd = fs.openSync(p, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0));
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.size > 32 * 1024 * 1024) return null;
    return fs.readFileSync(fd, "utf8");
  } catch {
    return null;
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

/** The commit a ref points at, from the loose file or packed-refs. Anything that is not a commit id is ignored. */
export function resolveRef(dir: string, ref: string): string | null {
  const loose = gitFile(dir, ref)?.trim();
  if (loose && SHA.test(loose)) return loose;
  for (const line of (gitFile(dir, "packed-refs") ?? "").split("\n")) {
    const m = /^([0-9a-f]{40}) (\S+)$/.exec(line.trim());
    if (m && m[2] === ref) return m[1];
  }
  return null;
}

/** The checked-out branch and its commit. */
export function headOf(dir: string): { branch: string | null; commit: string | null } {
  const head = gitFile(dir, "HEAD")?.trim() ?? "";
  if (SHA.test(head)) return { branch: null, commit: head };
  const m = /^ref: refs\/heads\/(.+)$/.exec(head);
  if (!m) return { branch: null, commit: null };
  try { validBranch(m[1]); } catch { return { branch: null, commit: null }; } // also keeps ".." out of the path below
  return { branch: m[1], commit: resolveRef(dir, `refs/heads/${m[1]}`) };
}

// --- the scratch repository -------------------------------------------------------------

async function withScratch<T>(fn: (scratch: string) => Promise<T>): Promise<T> {
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), "bxh-pr-"));
  try {
    await git(["init", "-q", scratch], null);
    return await fn(scratch);
  } finally {
    fs.rmSync(scratch, { recursive: true, force: true, maxRetries: 3 });
  }
}

/** git in the scratch repository. With `workTree`, file paths are read from the clone. */
function scratchGit(scratch: string, args: string[], opts: { token?: string; workTree?: string; env?: Record<string, string>; maxBuffer?: number } = {}): Promise<string> {
  const head = ["--git-dir", path.join(scratch, ".git"), ...(opts.workTree ? ["--work-tree", opts.workTree] : [])];
  return git([...head, ...args], opts.token ?? null, scratch, { env: opts.env, maxBuffer: opts.maxBuffer });
}

const branchRoute = (fullName: string, branch: string) => `/repos/${fullName}/branches/${branch.split("/").map(encodeURIComponent).join("/")}`;

async function branchExists(tok: string, fullName: string, branch: string): Promise<boolean> {
  try {
    await api(tok, branchRoute(fullName, branch));
    return true;
  } catch (e) {
    if ((e as { status?: number }).status === 404) return false;
    throw e;
  }
}

/**
 * Decide the base branch and bring the commit the changes sit on into the
 * scratch repository. That commit is the clone's HEAD when GitHub has it (the
 * usual case: the agent edited files and committed nothing), else the clone's
 * last-fetched copy of the base branch (the agent committed locally, and those
 * commits become part of the one commit that is pushed).
 */
async function prepare(scratch: string, clone: GitHubClone, tok: string, wantBase: string | undefined) {
  const { default_branch: defaultBranch } = await api<{ default_branch: string }>(tok, `/repos/${clone.fullName}`);
  const head = headOf(clone.directory);
  let base: string;
  if (wantBase !== undefined) {
    base = validBranch(wantBase);
    if (!(await branchExists(tok, clone.fullName, base))) throw httpError(400, `${clone.fullName} has no branch named ${base}.`);
  } else {
    base = head.branch && head.branch !== defaultBranch && (await branchExists(tok, clone.fullName, head.branch)) ? head.branch : defaultBranch;
  }
  const candidates = [head.commit, resolveRef(clone.directory, `refs/remotes/origin/${base}`)].filter((c): c is string => Boolean(c));
  let refused: unknown;
  for (const commit of new Set(candidates)) {
    try {
      await scratchGit(scratch, ["fetch", "-q", "--depth", "1", "--no-tags", remoteUrl(clone.fullName), commit], { token: tok });
      return { base, defaultBranch, baseCommit: commit };
    } catch (e) {
      // "GitHub does not have this commit" is expected for the first candidate; try the next.
      if ((e as { status?: number }).status === 403) refused = e;
    }
  }
  if (refused) throw refused; // nothing could be fetched and GitHub said why: the token was refused
  throw httpError(409, "Cannot tell which commit on GitHub these changes sit on. Update the clone (clone from GitHub → update & open) and try again.");
}

/**
 * Stage the clone's working files over `base` and return the resulting tree.
 * `paths` limits it to those files (taken literally, never as patterns); null
 * means every change.
 */
async function stage(scratch: string, workTree: string, base: string, paths: string[] | null): Promise<string> {
  await scratchGit(scratch, ["read-tree", base]);
  if (paths === null) {
    await scratchGit(scratch, ["add", "-A"], { workTree });
  } else {
    const list = path.join(scratch, "paths");
    fs.writeFileSync(list, paths.join("\0"));
    try {
      await scratchGit(scratch, ["--literal-pathspecs", "add", "-A", `--pathspec-from-file=${list}`, "--pathspec-file-nul"], { workTree });
    } catch (e) {
      if (/did not match/i.test((e as Error).message)) throw httpError(409, "A file changed after you reviewed it. Review the changes again.");
      throw e;
    }
  }
  return (await scratchGit(scratch, ["write-tree"])).trim();
}

const STATUS: Record<string, PullRequestFile["status"]> = { A: "added", D: "deleted" };

/** What differs between the base commit and the staged tree, one entry per file. */
async function changes(scratch: string, base: string, tree: string, withPatches: boolean): Promise<PullRequestFile[]> {
  const diff = ["diff-tree", "-r", "--no-renames", "--no-ext-diff", "--no-textconv", "--no-color"];
  const raw = (await scratchGit(scratch, [...diff, "--raw", "-z", base, tree], { maxBuffer: 64 * 1024 * 1024 })).split("\0");
  const files: PullRequestFile[] = [];
  for (let i = 0; i + 1 < raw.length; i += 2) {
    const m = /^:\d+ \d+ [0-9a-f]+ ([0-9a-f]+) ([A-Z])/.exec(raw[i]);
    if (!m) continue;
    const status = STATUS[m[2]] ?? "modified";
    files.push({ file: raw[i + 1], status, additions: null, deletions: null, blob: status === "deleted" ? null : m[1] });
  }
  if (!withPatches || files.length === 0) return files;
  if (files.length > MAX_FILES) throw httpError(413, `${files.length} files differ. That is usually a build or dependency folder that is not in .gitignore.`);

  const byPath = new Map(files.map((f) => [f.file, f]));
  for (const row of (await scratchGit(scratch, [...diff, "--numstat", "-z", base, tree], { maxBuffer: 64 * 1024 * 1024 })).split("\0")) {
    const m = /^(\d+|-)\t(\d+|-)\t([\s\S]+)$/.exec(row);
    const f = m && byPath.get(m[3]);
    if (f && m[1] !== "-") { f.additions = Number(m[1]); f.deletions = Number(m[2]); }
  }
  let patch = "";
  try {
    patch = await scratchGit(scratch, [...diff, "-p", base, tree], { maxBuffer: 64 * 1024 * 1024 });
  } catch (e) {
    if ((e as { status?: number }).status !== 413) throw e; // too much to show: the list and the counts still stand
  }
  // One section per file, in the same order as the list above.
  const sections = patch.split(/^(?=diff --git )/m).filter((s) => s.startsWith("diff --git "));
  if (sections.length === files.length) {
    files.forEach((f, i) => {
      if (f.additions !== null && sections[i].length <= MAX_PATCH_CHARS) f.patch = sections[i];
    });
  }
  return files;
}

// --- preview and open -------------------------------------------------------------------

/** What a pull request from this clone would contain. Pushes nothing. */
export async function previewPullRequest(directory: unknown): Promise<PullRequestPreview> {
  requireWrite();
  const clone = workspaceClone(directory);
  const tok = await token();
  return withScratch(async (scratch) => {
    const { base, defaultBranch, baseCommit } = await prepare(scratch, clone, tok, undefined);
    const tree = await stage(scratch, clone.directory, baseCommit, null);
    return { repo: clone.fullName, directory: clone.directory, base, baseCommit, defaultBranch, files: await changes(scratch, baseCommit, tree, true) };
  });
}

function validRequest(req: PullRequestRequest) {
  const title = typeof req?.title === "string" ? req.title.trim() : "";
  if (!title || title.length > 256 || /[\r\n]/.test(title)) throw httpError(400, "A pull request needs a title: one line, up to 256 characters.");
  const body = req.body === undefined || req.body === null ? "" : req.body;
  if (typeof body !== "string" || body.length > 60_000) throw httpError(400, "The description is too long (60,000 characters at most).");
  if (!Array.isArray(req.files) || req.files.length === 0) throw httpError(400, "Choose at least one file.");
  if (req.files.length > MAX_FILES) throw httpError(413, "Too many files for one pull request.");
  const files = new Map<string, string | null>();
  for (const f of req.files) {
    const name = f?.file;
    const okName = typeof name === "string" && name !== "" && !name.includes("\0") && !name.startsWith("/") && !/^[A-Za-z]:/.test(name)
      && !name.split("/").some((part) => part === "" || part === "." || part === ".." || part.toLowerCase() === ".git");
    if (!okName || !(f.blob === null || (typeof f.blob === "string" && SHA.test(f.blob)))) throw httpError(400, "Malformed file list.");
    files.set(name, f.blob);
  }
  return { title, body, branch: validBranch(req.branch), base: req.base === undefined || req.base === "" ? undefined : validBranch(req.base), draft: req.draft === true, files };
}

const inFlight = new Set<string>();

/**
 * Commit the reviewed files as one commit on a new branch, push it, and open
 * the pull request. If GitHub takes the branch but refuses the pull request,
 * the result says so and carries the page for opening it by hand.
 */
export async function openPullRequest(request: PullRequestRequest): Promise<PullRequestResult> {
  requireWrite();
  const clone = workspaceClone(request?.directory);
  const req = validRequest(request);
  const key = fold(clone.directory);
  if (inFlight.has(key)) throw httpError(409, `A pull request for ${clone.fullName} is already being opened.`);
  inFlight.add(key);
  try {
    const tok = await token();
    const me = await api<{ login: string; id: number; name?: string | null }>(tok, "/user");
    return await withScratch(async (scratch) => {
      const { base, defaultBranch, baseCommit } = await prepare(scratch, clone, tok, req.base);
      if (req.branch === defaultBranch || req.branch === base) throw httpError(400, `Choose a new branch name. The runner never pushes to ${req.branch}.`);

      const tree = await stage(scratch, clone.directory, baseCommit, [...req.files.keys()]);
      const staged = await changes(scratch, baseCommit, tree, false);
      if (staged.length === 0) throw httpError(409, "Nothing to send: the chosen files no longer differ from GitHub.");
      const stagedBlob = new Map(staged.map((f) => [f.file, f.blob]));
      for (const [file, blob] of req.files) {
        if (!stagedBlob.has(file) || stagedBlob.get(file) !== blob) throw httpError(409, `${file} changed after you reviewed it. Review the changes again.`);
      }
      if (staged.length !== req.files.size) throw httpError(409, "The changes differ from what you reviewed. Review them again.");

      const identity = { name: me.name?.trim() || me.login, email: `${me.id}+${me.login}@users.noreply.github.com` };
      const commit = (await scratchGit(scratch, ["commit-tree", "--no-gpg-sign", tree, "-p", baseCommit, "-m", req.title], {
        env: { GIT_AUTHOR_NAME: identity.name, GIT_AUTHOR_EMAIL: identity.email, GIT_COMMITTER_NAME: identity.name, GIT_COMMITTER_EMAIL: identity.email },
      })).trim();

      try {
        // A lease that expects no such branch: the push creates it or fails. It can never move one that exists.
        await scratchGit(scratch, ["push", "-q", `--force-with-lease=refs/heads/${req.branch}:`, remoteUrl(clone.fullName), `${commit}:refs/heads/${req.branch}`], { token: tok });
      } catch (e) {
        const err = e as { status?: number; message: string };
        if (/stale info|already exists|\[rejected\]/i.test(err.message)) throw httpError(409, `${clone.fullName} already has a branch named ${req.branch}. Choose another name.`);
        if (/returned error: 403|Permission to \S+ denied|Authentication failed|Repository not found/i.test(err.message)) {
          throw httpError(403, `GitHub refused the push to ${clone.fullName}. The BugXHunter app needs write access to this repository: accept its updated permissions on GitHub (choose repositories on GitHub), and check that your account may push there.`);
        }
        throw e;
      }

      const result: PullRequestResult = {
        repo: clone.fullName, branch: req.branch, base, commit, number: null, url: null,
        compareUrl: `${WEB_BASE}/${clone.fullName}/compare/${base}...${req.branch}?expand=1`,
      };
      try {
        const pr = await api<{ number: number; html_url: string }>(tok, `/repos/${clone.fullName}/pulls`, {
          method: "POST", body: { title: req.title, head: req.branch, base, body: req.body, draft: req.draft },
        });
        return { ...result, number: pr.number, url: pr.html_url };
      } catch (e) {
        return { ...result, warning: `The branch was pushed, but GitHub did not open the pull request (${(e as Error).message}). Open it from the branch's page.` };
      }
    });
  } finally {
    inFlight.delete(key);
  }
}
