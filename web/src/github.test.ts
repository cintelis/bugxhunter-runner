import { describe, expect, it } from "vitest";
import type { GitHubStatus } from "../../shared/github";
import { cloneFor, suggestBranch } from "./github";

describe("suggestBranch", () => {
  it("makes a branch name out of the title", () => {
    expect(suggestBranch("Fix the SQL injection in /api/users!")).toBe("bugxhunter/fix-the-sql-injection-in-api-users");
    expect(suggestBranch("  Émigré café  ")).toBe("bugxhunter/emigre-cafe");
  });
  it("keeps it short and never ends on a dash", () => {
    const name = suggestBranch("a".repeat(47) + " b c d e f");
    expect(name).toBe("bugxhunter/" + "a".repeat(47));
  });
  it("falls back to a dated name while there is no title", () => {
    const at = new Date("2026-11-30T03:22:07Z");
    expect(suggestBranch("", at)).toBe("bugxhunter/changes-20261130-0322");
    expect(suggestBranch("!!!", at)).toBe("bugxhunter/changes-20261130-0322");
  });
});

describe("cloneFor", () => {
  const windows = "C:\\Users\\n\\bugxhunter\\repos\\cintelis\\demo";
  const status = { clones: [{ fullName: "cintelis/demo", directory: windows, branch: "main" }] } as GitHubStatus;
  it("finds the clone a project folder is, however the path is written", () => {
    expect(cloneFor(status, "c:/users/n/bugxhunter/repos/cintelis/demo/")?.fullName).toBe("cintelis/demo");
    expect(cloneFor(status, windows)?.fullName).toBe("cintelis/demo");
  });
  it("answers null for any other folder, and before the status has loaded", () => {
    expect(cloneFor(status, "C:\\Users\\n\\bugxhunter\\repos\\cintelis")).toBeNull();
    expect(cloneFor(null, "x")).toBeNull();
  });
});
