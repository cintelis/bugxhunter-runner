/**
 * GitHub integration: scoped by the user, and read-only unless they turn pull
 * requests on.
 *
 * The runner signs in to the public BugXHunter GitHub App (device flow; it
 * reaches only the repositories it is installed on) and uses the token to list
 * those repositories and to clone or fast-forward them into the workspace.
 * With the write switch on (`GitHubStatus.write`, off by default) a person can
 * also have the runner push the changes they reviewed as one new branch and
 * open a pull request for it. The agent never sees the token (clones carry no
 * credentials), so nothing in the sandbox can push, open issues or read
 * anything else, whatever the switch says.
 */

export interface GitHubStatus {
  /** Signed in to the GitHub App. */
  connected: boolean;
  /** The sign-in is in the vault, which is locked, so it cannot be used right now. */
  sealed: boolean;
  /** Where the person picks which repositories the app may read (GitHub's install screen). */
  installUrl: string;
  /** Where a sign-in would be kept: sealed in the vault, or in memory until the runner restarts (no vault yet). */
  storage: "vault" | "memory" | null;
  /** The token's account, once it has been looked up; null while unknown. */
  login: string | null;
  /** Why the token could not be checked (network, or GitHub rejected it); null when fine. */
  error: string | null;
  /** Where clones land: `<cloneRoot>/<owner>/<repo>`. */
  cloneRoot: string;
  /** Repositories already in the workspace. */
  clones: GitHubClone[];
  /** Whether the runner may push a branch and open a pull request. */
  write: GitHubWrite;
}

/** The write switch. Kept on the runner (beside the sign-in), never in the browser. */
export interface GitHubWrite {
  /** Pull requests are turned on. Off by default, and off while the vault is locked. */
  enabled: boolean;
  /** The operator pinned it off (`GITHUB_WRITE=0`): it cannot be turned on from the UI. */
  locked: boolean;
}

/** One file that would be in the pull request. */
export interface PullRequestFile {
  /** Path in the repository, with forward slashes. */
  file: string;
  status: "added" | "modified" | "deleted";
  /** Lines added and removed; null for a binary file. */
  additions: number | null;
  deletions: number | null;
  /** Unified patch. Absent for a binary file, or when the patch is too large to send. */
  patch?: string;
  /**
   * What the runner would commit for this file: git's id of the content, null
   * for a deletion. Sent back with the request, so a file that changed after it
   * was reviewed is refused, not pushed.
   */
  blob: string | null;
}

/** What a pull request from a clone would contain, for review before anything is pushed. */
export interface PullRequestPreview {
  /** `owner/name` */
  repo: string;
  directory: string;
  /** The branch the pull request would be opened against. */
  base: string;
  /** The commit the changes sit on. */
  baseCommit: string;
  defaultBranch: string;
  /** Every change in the working copy, committed by the agent or not. Empty when there is nothing to send. */
  files: PullRequestFile[];
}

export interface PullRequestRequest {
  /** A clone in the workspace (one of `GitHubStatus.clones`). */
  directory: string;
  /** The new branch. It must not exist on GitHub yet, and is never the default branch. */
  branch: string;
  /** Defaults to the preview's base. */
  base?: string;
  /** The pull request's title, and the commit's message. */
  title: string;
  body?: string;
  draft?: boolean;
  /** The files to include, as the preview listed them. */
  files: { file: string; blob: string | null }[];
}

export interface PullRequestResult {
  repo: string;
  branch: string;
  base: string;
  /** The commit that was pushed. */
  commit: string;
  /** Null when the branch was pushed but GitHub refused the pull request (see `warning`). */
  number: number | null;
  url: string | null;
  /** GitHub's page for opening the pull request by hand. */
  compareUrl: string;
  warning?: string;
}

/** Step 1 of signing in: the code to type at github.com/login/device. */
export interface DeviceStart {
  id: string;
  userCode: string;
  verificationUri: string;
  expiresIn: number;
  /** Seconds between polls, GitHub's rule. */
  interval: number;
}

export type DevicePoll =
  | { status: "pending" }
  | { status: "expired" }
  | { status: "denied" }
  | { status: "connected"; login: string; storage: "vault" | "memory" };

export interface GitHubRepo {
  /** `owner/name` */
  fullName: string;
  description: string | null;
  defaultBranch: string;
  private: boolean;
  archived: boolean;
  /** ISO timestamp of the last push, for ordering. */
  pushedAt: string | null;
  /** Set when the repository is already in the workspace. */
  directory?: string;
}

export interface GitHubClone {
  /** `owner/name`, from the clone's origin URL. */
  fullName: string;
  directory: string;
  /** The checked-out branch, or null for a detached head. */
  branch: string | null;
}

export interface GitHubBranch {
  name: string;
  /** This is the repository's default branch. */
  isDefault: boolean;
}

export interface CloneRequest {
  /** `owner/name` */
  repo: string;
  /** Defaults to the repository's default branch. */
  branch?: string;
}

export interface CloneResult {
  directory: string;
  branch: string;
  /** `cloned` on a fresh clone, `updated` when the existing clone was fast-forwarded. */
  action: "cloned" | "updated";
}
