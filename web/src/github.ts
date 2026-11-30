/** Client for the GitHub integration (server routes under /api/github). */
import type {
  CloneRequest, CloneResult, DevicePoll, DeviceStart, GitHubBranch, GitHubRepo, GitHubStatus, GitHubWrite,
  PullRequestFile, PullRequestPreview, PullRequestRequest, PullRequestResult,
} from "../../shared/github";

export type { CloneResult, DevicePoll, DeviceStart, GitHubBranch, GitHubRepo, GitHubStatus, GitHubWrite, PullRequestFile, PullRequestPreview, PullRequestResult };

async function call<T>(url: string, init?: RequestInit): Promise<T> {
  const r = await fetch(url, { headers: { "Content-Type": "application/json" }, ...init });
  if (!r.ok) {
    let msg = `${r.status}`;
    try { msg = (await r.json())?.error?.message ?? msg; } catch { /* keep status */ }
    throw new Error(msg);
  }
  return r.json();
}

export const githubStatus = () => call<GitHubStatus>("/api/github");
export const githubRepos = () => call<{ repos: GitHubRepo[] }>("/api/github/repos").then((r) => r.repos);
export const githubBranches = (repo: string) => call<{ branches: GitHubBranch[] }>(`/api/github/branches?repo=${encodeURIComponent(repo)}`).then((r) => r.branches);
export const githubClone = (req: CloneRequest) => call<CloneResult>("/api/github/clone", { method: "POST", body: JSON.stringify(req) });
export const githubConnectStart = () => call<DeviceStart>("/api/github/connect/start", { method: "POST" });
export const githubConnectPoll = (id: string) => call<DevicePoll>("/api/github/connect/poll", { method: "POST", body: JSON.stringify({ id }) });
export const githubDisconnect = () => call<{ ok: true }>("/api/github/connect", { method: "DELETE" });
/** Turn pull requests on or off. The runner keeps the setting; it is off by default. */
export const githubSetWrite = (enabled: boolean) => call<GitHubWrite>("/api/github/write", { method: "PUT", body: JSON.stringify({ enabled }) });
export const githubPrPreview = (directory: string) => call<PullRequestPreview>("/api/github/pr/preview", { method: "POST", body: JSON.stringify({ directory }) });
export const githubPrOpen = (req: PullRequestRequest) => call<PullRequestResult>("/api/github/pr", { method: "POST", body: JSON.stringify(req) });

/** Is this project folder one of the workspace's GitHub clones? Slashes and case are compared loosely: Windows paths. */
export function cloneFor(status: GitHubStatus | null, directory: string) {
  const norm = (p: string) => p.replace(/\\/g, "/").replace(/\/+$/, "").toLowerCase();
  return status?.clones.find((c) => norm(c.directory) === norm(directory)) ?? null;
}

/**
 * A branch name to offer for a pull request: `bugxhunter/<the title, as a slug>`,
 * or a dated one while there is no title. The server has the last word on what is valid.
 */
export function suggestBranch(title: string, now = new Date()): string {
  const slug = title.toLowerCase().normalize("NFKD").replace(/[̀-ͯ]/g, "").replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 48).replace(/-+$/, "");
  const stamp = now.toISOString().slice(0, 16).replace(/[-:]/g, "").replace("T", "-");
  return `bugxhunter/${slug || `changes-${stamp}`}`;
}

/** "3 days ago" for a list; coarse on purpose. */
export function ago(iso: string | null): string {
  if (!iso) return "";
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 3600) return `${Math.max(1, Math.round(s / 60))} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} h ago`;
  if (s < 86400 * 30) return `${Math.round(s / 86400)} d ago`;
  if (s < 86400 * 365) return `${Math.round(s / (86400 * 30))} mo ago`;
  return `${Math.round(s / (86400 * 365))} y ago`;
}
