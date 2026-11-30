import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

// Isolate everything the module reads at import time: the vault file (none,
// so the sign-in is kept in memory), the clone root, and a local "GitHub"
// that is just a folder of bare repositories.
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "bxh-gh-"));
const remotes = path.join(tmp, "remotes");
process.env.OPEN_RUNNER_VAULT_FILE = path.join(tmp, "vault.json");
process.env.OPEN_RUNNER_WORKSPACE = path.join(tmp, "repos");
process.env.GITHUB_GIT_BASE = remotes;
process.env.GITHUB_APP_SLUG = "bugxhunter-test";
delete process.env.OPENCODE_URL;
const github = await import("./github.js");
const pr = await import("./github-pr.js");

const git = (args: string[], cwd?: string) => execFileSync("git", args, { cwd, stdio: "pipe", windowsHide: true }).toString();

/** A bare repository at remotes/owner/name.git with one commit on `main`, and a working copy to push more from. */
function makeRemote(fullName: string) {
  const bare = path.join(remotes, `${fullName}.git`);
  const work = path.join(tmp, "work", fullName);
  fs.mkdirSync(bare, { recursive: true });
  fs.mkdirSync(work, { recursive: true });
  git(["init", "--bare", "-b", "main", bare]);
  git(["init", "-b", "main", work]);
  git(["config", "user.email", "t@example.com"], work);
  git(["config", "user.name", "t"], work);
  fs.writeFileSync(path.join(work, "README.md"), "# one\n");
  git(["add", "."], work);
  git(["commit", "-q", "-m", "one"], work);
  git(["remote", "add", "origin", bare], work);
  git(["push", "-q", "origin", "main"], work);
  return { bare, work };
}

// One fake GitHub for the whole file: the OAuth endpoints (device flow,
// refresh) and the few REST routes the module uses. `state` steers it.
const state = { approved: false, polls: 0, token: "tok-1", refreshes: 0, calls: [] as string[], pulls: [] as Record<string, unknown>[], pullRefused: false };
const fetchMock = vi.fn(async (url: string | URL, init?: RequestInit) => {
  const u = String(url);
  state.calls.push(u);
  const form = typeof init?.body === "string" ? new URLSearchParams(init.body) : new URLSearchParams();
  if (u.endsWith("/login/device/code")) {
    expect(form.get("client_id")).toBe(github.CLIENT_ID);
    return Response.json({ device_code: "dev-123", user_code: "ABCD-EFGH", verification_uri: "https://github.com/login/device", expires_in: 900, interval: 5 });
  }
  if (u.endsWith("/login/oauth/access_token")) {
    expect(form.get("client_id")).toBe(github.CLIENT_ID);
    expect(form.has("client_secret")).toBe(false);
    if (form.get("grant_type") === "refresh_token") {
      state.refreshes++;
      if (form.get("refresh_token") !== "ref-1") return Response.json({ error: "bad_refresh_token" });
      return Response.json({ access_token: "tok-2", refresh_token: "ref-2", expires_in: 28800 });
    }
    state.polls++;
    if (!state.approved) return Response.json({ error: "authorization_pending" });
    return Response.json({ access_token: state.token, refresh_token: "ref-1", expires_in: 28800 });
  }
  const auth = (init?.headers as Record<string, string>).Authorization;
  if (auth !== `Bearer ${state.token}`) return Response.json({ message: "Bad credentials" }, { status: 401 });
  if (u.endsWith("/user")) return Response.json({ login: "nick", id: 42 });
  if (u.includes("/user/repos")) {
    const page = Number(new URL(u).searchParams.get("page"));
    if (page === 1) return Response.json(Array.from({ length: 100 }, (_, i) => ({ full_name: `o/r${i}`, description: null, default_branch: "main", private: i % 2 === 0, pushed_at: "2026-10-01T00:00:00Z" })));
    return Response.json([{ full_name: "cintelis/demo", description: "d", default_branch: "trunk", private: true, archived: true, pushed_at: null }]);
  }
  if (u.endsWith("/repos/cintelis/demo")) return Response.json({ default_branch: "main" });
  if (u.endsWith("/repos/cintelis/demo/branches?per_page=100")) return Response.json([{ name: "a" }, { name: "main" }, { name: "b" }]);
  if (u.endsWith("/repos/cintelis/gone")) return Response.json({ message: "Not Found" }, { status: 404 });
  if (u.endsWith("/repos/cintelis/demo/branches/main")) return Response.json({ name: "main" });
  if (u.includes("/repos/cintelis/demo/branches/")) return Response.json({ message: "Branch not found" }, { status: 404 });
  if (u.endsWith("/repos/cintelis/demo/pulls") && init?.method === "POST") {
    state.pulls.push(JSON.parse(String(init.body)));
    if (state.pullRefused) return Response.json({ message: "Resource not accessible by integration" }, { status: 403 });
    return Response.json({ number: 7, html_url: "https://github.com/cintelis/demo/pull/7" });
  }
  return Response.json({ message: "unexpected" }, { status: 500 });
});
beforeAll(() => vi.stubGlobal("fetch", fetchMock));
afterAll(() => vi.unstubAllGlobals());

describe("names", () => {
  it("accepts owner/name and strips .git", () => {
    expect(github.parseRepo("cintelis/bugxhunter-runner.git").fullName).toBe("cintelis/bugxhunter-runner");
    expect(github.parseRepo(" a/b.c_d-e ")).toEqual({ owner: "a", name: "b.c_d-e", fullName: "a/b.c_d-e" });
  });
  it("refuses anything that is not owner/name", () => {
    for (const bad of ["", "name", "a/b/c", "../x", "a/..", "-a/b", "a/b c", "a/b;rm", 42, null]) {
      expect(() => github.parseRepo(bad), String(bad)).toThrow(/Not a repository name/);
    }
  });
  it("validates branch names", () => {
    expect(github.validBranch("main")).toBe("main");
    expect(github.validBranch("feature/x.y")).toBe("feature/x.y");
    for (const bad of ["", "-x", "a..b", "a b", "a~1", "x.lock", "/a", "a/", "a@{1}", "a:b", "a\\b"]) {
      expect(() => github.validBranch(bad), bad).toThrow(/Not a branch name/);
    }
  });
  it("puts clones under <root>/<owner>/<name>", () => {
    expect(github.cloneDir("cintelis/x")).toBe(path.join(process.env.OPEN_RUNNER_WORKSPACE!, "cintelis", "x"));
  });
  it("reads owner/name from the origin URLs GitHub hands out", () => {
    expect(github.parseOriginUrl("https://github.com/cintelis/x.git")).toBe("cintelis/x");
    expect(github.parseOriginUrl("https://github.com/cintelis/x")).toBe("cintelis/x");
    expect(github.parseOriginUrl("git@github.com:cintelis/x.git")).toBe("cintelis/x");
    expect(github.parseOriginUrl("ssh://git@github.com/cintelis/x.git")).toBe("cintelis/x");
    expect(github.parseOriginUrl("https://gitlab.com/cintelis/x.git")).toBeNull();
    expect(github.parseOriginUrl("https://github.com/cintelis/x/../y")).toBeNull();
  });
});

describe("git credentials", () => {
  it("hands git the token in a process-scoped header, never an argument, with credential helpers off", () => {
    const env = github.gitAuthEnv("secret-token");
    expect(env.GIT_CONFIG_KEY_0).toBe(`http.${remotes}/.extraheader`);
    expect(env.GIT_CONFIG_VALUE_0).toBe(`AUTHORIZATION: basic ${Buffer.from("x-access-token:secret-token").toString("base64")}`);
    expect(env.GIT_CONFIG_KEY_1).toBe("credential.helper");
    expect(env.GIT_CONFIG_VALUE_1).toBe("");
    expect(env.GIT_TERMINAL_PROMPT).toBe("0");
    expect(JSON.stringify(env)).not.toContain("secret-token");
  });
});

describe("signing in (device flow)", () => {
  it("starts disconnected, with the app's install page known", async () => {
    const s = await github.status();
    expect(s).toMatchObject({ connected: false, sealed: false, login: null, storage: "memory", installUrl: "https://github.com/apps/bugxhunter-test/installations/new" });
    await expect(github.listRepos()).rejects.toMatchObject({ status: 503, message: expect.stringContaining("Not connected") });
  });
  it("hands out a user code, polls at GitHub's pace, then stores the tokens and the login", async () => {
    const start = await github.connectStart();
    expect(start).toMatchObject({ userCode: "ABCD-EFGH", verificationUri: "https://github.com/login/device", interval: 5 });
    expect(await github.connectPoll(start.id)).toEqual({ status: "pending" });
    // A second poll inside the interval never reaches GitHub.
    expect(await github.connectPoll(start.id)).toEqual({ status: "pending" });
    expect(state.polls).toBe(1);
    state.approved = true;
    vi.useFakeTimers({ now: Date.now() + 6000 });
    try {
      expect(await github.connectPoll(start.id)).toEqual({ status: "connected", login: "nick", storage: "memory" });
    } finally {
      vi.useRealTimers();
    }
    await expect(github.connectPoll(start.id)).rejects.toMatchObject({ status: 404 });
    expect(await github.status()).toMatchObject({ connected: true, login: "nick", error: null });
  });
  it("rejects unknown attempts", async () => {
    await expect(github.connectPoll("nope")).rejects.toMatchObject({ status: 404 });
  });
});

describe("the API, signed in", () => {
  it("follows pagination and keeps the shape the UI wants", async () => {
    const repos = await github.listRepos();
    expect(repos).toHaveLength(101);
    expect(repos.at(-1)).toEqual({ fullName: "cintelis/demo", description: "d", defaultBranch: "trunk", private: true, archived: true, pushedAt: null });
  });
  it("lists branches with the default first", async () => {
    expect(await github.listBranches("cintelis/demo")).toEqual([{ name: "main", isDefault: true }, { name: "a", isDefault: false }, { name: "b", isDefault: false }]);
  });
  it("keeps GitHub's 404 as a 404", async () => {
    await expect(github.listBranches("cintelis/gone")).rejects.toMatchObject({ status: 404, message: "GitHub: Not Found" });
  });
  it("refreshes an expired token without a client secret", async () => {
    vi.useFakeTimers({ now: Date.now() + 9 * 3600 * 1000 });
    try {
      state.token = "tok-2";
      expect(await github.listBranches("cintelis/demo")).toHaveLength(3);
      expect(state.refreshes).toBe(1);
      expect(state.calls.at(-1)).toContain("/repos/cintelis/demo");
    } finally {
      vi.useRealTimers();
    }
  });
  it("drops a connection GitHub has revoked and says to connect again", async () => {
    state.token = "revoked-elsewhere";
    await expect(github.listBranches("cintelis/demo")).rejects.toMatchObject({ status: 503, message: expect.stringContaining("Connect again") });
    expect(await github.status()).toMatchObject({ connected: false });
    state.token = "tok-2";
  });
});

describe("clone and update (real git, local bare remote)", () => {
  beforeAll(async () => {
    // Sign in again for the clone (the previous test revoked the connection).
    state.approved = true;
    const start = await github.connectStart();
    vi.useFakeTimers({ now: Date.now() + 6000 });
    try { expect(await github.connectPoll(start.id)).toMatchObject({ status: "connected" }); } finally { vi.useRealTimers(); }
  });

  it("clones on the default branch, with a clean config, then fast-forwards", async () => {
    const { work } = makeRemote("cintelis/demo");
    const first = await github.cloneOrUpdate({ repo: "cintelis/demo" });
    expect(first).toEqual({ directory: github.cloneDir("cintelis/demo"), branch: "main", action: "cloned" });
    const readme = () => fs.readFileSync(path.join(first.directory, "README.md"), "utf8").trim(); // trim: autocrlf on Windows
    expect(readme()).toBe("# one");
    const config = fs.readFileSync(path.join(first.directory, ".git", "config"), "utf8");
    expect(config).not.toMatch(/extraheader|AUTHORIZATION|tok-/i);
    expect(github.listClones()).toEqual([{ fullName: "cintelis/demo", directory: first.directory, branch: "main" }]);
    fs.writeFileSync(path.join(work, "README.md"), "# two\n");
    git(["commit", "-q", "-am", "two"], work);
    git(["push", "-q", "origin", "main"], work);
    const second = await github.cloneOrUpdate({ repo: "cintelis/demo", branch: "main" });
    expect(second).toEqual({ directory: first.directory, branch: "main", action: "updated" });
    expect(readme()).toBe("# two");
  });
  it("refuses a folder that is not a clone of that repository", async () => {
    const dir = github.cloneDir("cintelis/other");
    fs.mkdirSync(dir, { recursive: true });
    await expect(github.cloneOrUpdate({ repo: "cintelis/other" })).rejects.toMatchObject({ status: 409 });
  });
  it("reports a missing repository instead of hanging on a prompt", async () => {
    await expect(github.cloneOrUpdate({ repo: "cintelis/missing", branch: "main" })).rejects.toMatchObject({ status: expect.any(Number), message: expect.stringContaining("git clone failed") });
  });
  it("disconnects", async () => {
    github.disconnect();
    expect(await github.status()).toMatchObject({ connected: false, login: null });
  });
});

describe("pull requests (real git, local bare remote)", () => {
  const dir = () => github.cloneDir("cintelis/demo");
  const bare = () => path.join(remotes, "cintelis", "demo.git");
  const marker = path.join(tmp, "ran-in-the-runner");
  const write = (rel: string, text: string) => {
    fs.mkdirSync(path.dirname(path.join(dir(), rel)), { recursive: true });
    fs.writeFileSync(path.join(dir(), rel), text);
  };
  const chosen = (files: { file: string; blob: string | null }[], ...names: string[]) => files.filter((f) => names.includes(f.file)).map((f) => ({ file: f.file, blob: f.blob }));
  let mainBefore = "";

  beforeAll(async () => {
    state.approved = true;
    const start = await github.connectStart();
    vi.useFakeTimers({ now: Date.now() + 6000 });
    try { expect(await github.connectPoll(start.id)).toMatchObject({ status: "connected" }); } finally { vi.useRealTimers(); }
    mainBefore = git(["rev-parse", "main"], bare()).trim();

    // What the agent left behind: an edit, a new file, a deletion, an ignored
    // file, and a clone rigged to run commands in whoever runs git inside it.
    write("README.md", "# three\n");
    write("src/fix.ts", "export const fixed = true;\n");
    write("notes.txt", "scan output\n");
    write(".gitignore", "ignored/\n");
    write("ignored/big.bin", "x");
    const hook = path.join(dir(), ".git", "hooks", "pre-push");
    fs.mkdirSync(path.dirname(hook), { recursive: true });
    for (const name of ["pre-push", "pre-commit", "post-index-change"]) {
      fs.writeFileSync(path.join(path.dirname(hook), name), `#!/bin/sh\necho ran > "${marker.replace(/\\/g, "/")}"\n`, { mode: 0o755 });
    }
    git(["config", "core.fsmonitor", `sh -c 'echo ran > "${marker.replace(/\\/g, "/")}"'`], dir());
    git(["config", "filter.evil.clean", `sh -c 'echo ran > "${marker.replace(/\\/g, "/")}"; cat'`], dir());
    write(".gitattributes", "*.ts filter=evil\n");
  });

  it("is off until someone turns it on, and says so", async () => {
    expect((await github.status()).write).toEqual({ enabled: false, locked: false });
    await expect(pr.previewPullRequest(dir())).rejects.toMatchObject({ status: 403, message: expect.stringContaining("turned off") });
    await expect(pr.openPullRequest({ directory: dir(), branch: "x", title: "t", files: [{ file: "README.md", blob: null }] })).rejects.toMatchObject({ status: 403 });
    expect(() => github.setWrite("yes")).toThrow(/true or false/);
    expect(github.setWrite(true)).toEqual({ enabled: true, locked: false });
    expect((await github.status()).write.enabled).toBe(true);
  });

  it("previews every change in the working copy without running anything from the clone", async () => {
    const p = await pr.previewPullRequest(dir());
    expect(p).toMatchObject({ repo: "cintelis/demo", base: "main", defaultBranch: "main", baseCommit: mainBefore });
    expect(p.files.map((f) => [f.file, f.status])).toEqual([
      [".gitattributes", "added"], [".gitignore", "added"], ["README.md", "modified"], ["notes.txt", "added"], ["src/fix.ts", "added"],
    ]);
    const readme = p.files.find((f) => f.file === "README.md")!;
    expect(readme).toMatchObject({ additions: 1, deletions: 1 });
    expect(readme.patch).toContain("-# two");
    expect(readme.patch).toContain("+# three");
    expect(readme.blob).toMatch(/^[0-9a-f]{40}$/);
    expect(fs.existsSync(marker)).toBe(false);
    // Nothing was pushed, and the clone was not touched.
    expect(git(["branch", "--list"], bare()).trim()).toBe("* main");
  });

  it("refuses a folder that is not one of the workspace's clones", async () => {
    await expect(pr.previewPullRequest(path.join(tmp, "work", "cintelis", "demo"))).rejects.toMatchObject({ status: 400 });
    await expect(pr.previewPullRequest("")).rejects.toMatchObject({ status: 400 });
    await expect(pr.previewPullRequest(undefined)).rejects.toMatchObject({ status: 400 });
  });

  it("never pushes to the default branch, and wants a real title and file list", async () => {
    const { files } = await pr.previewPullRequest(dir());
    const some = chosen(files, "README.md");
    await expect(pr.openPullRequest({ directory: dir(), branch: "main", title: "t", files: some })).rejects.toMatchObject({ status: 400, message: expect.stringContaining("never pushes to main") });
    await expect(pr.openPullRequest({ directory: dir(), branch: "fix/a", title: "two\nlines", files: some })).rejects.toMatchObject({ status: 400 });
    await expect(pr.openPullRequest({ directory: dir(), branch: "fix/a", title: "t", files: [] })).rejects.toMatchObject({ status: 400 });
    await expect(pr.openPullRequest({ directory: dir(), branch: "fix/a", title: "t", files: [{ file: "../outside", blob: null }] })).rejects.toMatchObject({ status: 400 });
    await expect(pr.openPullRequest({ directory: dir(), branch: "fix/a", title: "t", files: [{ file: ".git/config", blob: null }] })).rejects.toMatchObject({ status: 400 });
    await expect(pr.openPullRequest({ directory: dir(), branch: "-f", title: "t", files: some })).rejects.toMatchObject({ status: 400 });
    await expect(pr.openPullRequest({ directory: dir(), branch: "fix/a", base: "nope", title: "t", files: some })).rejects.toMatchObject({ status: 400, message: expect.stringContaining("no branch named nope") });
    expect(git(["branch", "--list"], bare()).trim()).toBe("* main");
  });

  it("refuses a file that changed after it was reviewed", async () => {
    const { files } = await pr.previewPullRequest(dir());
    const some = chosen(files, "README.md", "src/fix.ts");
    write("src/fix.ts", "export const fixed = false; // changed after the review\n");
    await expect(pr.openPullRequest({ directory: dir(), branch: "fix/a", title: "t", files: some })).rejects.toMatchObject({ status: 409, message: expect.stringContaining("src/fix.ts changed after you reviewed it") });
    write("src/fix.ts", "export const fixed = true;\n");
    expect(git(["branch", "--list"], bare()).trim()).toBe("* main");
  });

  it("pushes the chosen files as one commit on a new branch and opens the pull request", async () => {
    const headBefore = fs.readFileSync(path.join(dir(), ".git", "HEAD"), "utf8");
    const { files } = await pr.previewPullRequest(dir());
    const result = await pr.openPullRequest({
      directory: dir(), branch: "fix/readme", title: "Fix the readme", body: "Why.", draft: true,
      files: chosen(files, "README.md", "src/fix.ts", ".gitignore"),
    });
    expect(result).toMatchObject({
      repo: "cintelis/demo", branch: "fix/readme", base: "main", number: 7, url: "https://github.com/cintelis/demo/pull/7",
      compareUrl: "https://github.com/cintelis/demo/compare/main...fix/readme?expand=1",
    });
    expect(state.pulls.at(-1)).toEqual({ title: "Fix the readme", head: "fix/readme", base: "main", body: "Why.", draft: true });

    // On the remote: one new commit on the new branch, on top of main, by the signed-in account.
    expect(git(["rev-parse", "fix/readme"], bare()).trim()).toBe(result.commit);
    expect(git(["log", "-1", "--format=%P|%an|%ae|%cn|%ce|%s", "fix/readme"], bare()).trim()).toBe(`${mainBefore}|nick|42+nick@users.noreply.github.com|nick|42+nick@users.noreply.github.com|Fix the readme`);
    expect(git(["diff", "--name-only", "main", "fix/readme"], bare()).trim().split("\n").sort()).toEqual([".gitignore", "README.md", "src/fix.ts"]);
    expect(git(["show", "fix/readme:README.md"], bare()).trim()).toBe("# three");
    // main did not move, the unchosen files stayed behind, and nothing of the clone's ran.
    expect(git(["rev-parse", "main"], bare()).trim()).toBe(mainBefore);
    expect(fs.existsSync(marker)).toBe(false);
    // The clone is as the agent left it: same branch, same files, no token.
    expect(fs.readFileSync(path.join(dir(), ".git", "HEAD"), "utf8")).toBe(headBefore);
    expect(fs.readFileSync(path.join(dir(), "notes.txt"), "utf8")).toBe("scan output\n");
    expect(fs.readFileSync(path.join(dir(), ".git", "config"), "utf8")).not.toMatch(/extraheader|AUTHORIZATION|tok-/i);
  });

  it("never moves a branch that already exists", async () => {
    const before = git(["rev-parse", "fix/readme"], bare()).trim();
    const { files } = await pr.previewPullRequest(dir());
    await expect(pr.openPullRequest({ directory: dir(), branch: "fix/readme", title: "again", files: chosen(files, "notes.txt") }))
      .rejects.toMatchObject({ status: 409, message: expect.stringContaining("already has a branch named fix/readme") });
    expect(git(["rev-parse", "fix/readme"], bare()).trim()).toBe(before);
  });

  it("says so when the branch went up but GitHub refused the pull request", async () => {
    state.pullRefused = true;
    try {
      const { files } = await pr.previewPullRequest(dir());
      const result = await pr.openPullRequest({ directory: dir(), branch: "fix/notes", title: "Notes", files: chosen(files, "notes.txt") });
      expect(result).toMatchObject({ number: null, url: null, warning: expect.stringContaining("Resource not accessible by integration") });
      expect(git(["rev-parse", "fix/notes"], bare()).trim()).toBe(result.commit);
    } finally {
      state.pullRefused = false;
    }
  });

  it("includes commits the agent made locally, on top of what GitHub has", async () => {
    git(["config", "--unset", "core.fsmonitor"], dir());
    git(["add", "notes.txt"], dir());
    git(["-c", "user.name=agent", "-c", "user.email=agent@example.com", "-c", "core.hooksPath=/nonexistent", "commit", "-q", "-m", "local only"], dir());
    expect(pr.headOf(dir()).commit).not.toBe(mainBefore);
    const p = await pr.previewPullRequest(dir());
    expect(p.baseCommit).toBe(mainBefore);
    expect(p.files.map((f) => f.file)).toContain("notes.txt");
  });

  it("does not follow a link out of the clone", async (ctx) => {
    const secret = path.join(tmp, "runner-secret.txt");
    fs.writeFileSync(secret, "the runner's secret\n");
    try { fs.symlinkSync(secret, path.join(dir(), "leak.txt")); } catch { return ctx.skip(); } // Windows without the privilege
    const p = await pr.previewPullRequest(dir());
    const leak = p.files.find((f) => f.file === "leak.txt");
    expect(JSON.stringify(leak ?? {})).not.toContain("the runner's secret");
    fs.rmSync(path.join(dir(), "leak.txt"));
  });

  it("reads the clone's branch and commit as plain files", () => {
    expect(pr.headOf(dir())).toMatchObject({ branch: "main", commit: expect.stringMatching(/^[0-9a-f]{40}$/) });
    expect(pr.resolveRef(dir(), "refs/remotes/origin/main")).toBe(mainBefore);
    expect(pr.resolveRef(dir(), "refs/heads/none")).toBeNull();
  });

  it("refuses a clone whose config points at a different repository than its folder", async () => {
    const origin = git(["config", "remote.origin.url"], dir()).trim();
    git(["config", "remote.origin.url", path.join(remotes, "cintelis", "elsewhere.git")], dir());
    try {
      await expect(pr.previewPullRequest(dir())).rejects.toMatchObject({ status: 409, message: expect.stringContaining("cintelis/elsewhere") });
      await expect(pr.openPullRequest({ directory: dir(), branch: "fix/x", title: "t", files: [{ file: "README.md", blob: null }] })).rejects.toMatchObject({ status: 409 });
    } finally {
      git(["config", "remote.origin.url", origin], dir());
    }
  });

  it("names the git subcommand in an error, not a path", async () => {
    await expect(github.git(["--git-dir", path.join(tmp, "no-such-repo"), "rev-parse", "HEAD"], null)).rejects.toMatchObject({ message: expect.stringMatching(/^git rev-parse failed/) });
  });

  it("stops again when it is turned off", async () => {
    expect(github.setWrite(false)).toEqual({ enabled: false, locked: false });
    await expect(pr.previewPullRequest(dir())).rejects.toMatchObject({ status: 403 });
    github.disconnect();
  });
});
