import { describe, expect, it } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

// The operator's off switch is read when the module loads, so it gets its own file.
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "bxh-gh-locked-"));
process.env.OPEN_RUNNER_VAULT_FILE = path.join(tmp, "vault.json");
process.env.OPEN_RUNNER_WORKSPACE = path.join(tmp, "repos");
process.env.GITHUB_WRITE = "0";
delete process.env.OPENCODE_URL;
const github = await import("./github.js");
const pr = await import("./github-pr.js");

describe("GITHUB_WRITE=0", () => {
  it("pins pull requests off: the UI cannot turn them on", async () => {
    expect(github.writeState()).toEqual({ enabled: false, locked: true });
    expect(() => github.setWrite(true)).toThrow(/GITHUB_WRITE=0/);
    expect(github.setWrite(false)).toEqual({ enabled: false, locked: true });
    expect(github.writeState()).toEqual({ enabled: false, locked: true });
    await expect(pr.previewPullRequest(path.join(tmp, "repos", "a", "b"))).rejects.toMatchObject({ status: 403, message: expect.stringContaining("GITHUB_WRITE=0") });
    await expect(pr.openPullRequest({ directory: "x", branch: "b", title: "t", files: [] })).rejects.toMatchObject({ status: 403 });
  });
});
