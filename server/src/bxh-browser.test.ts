import { describe, expect, it } from "vitest";
// The tool is a plain script built into the agent image: its pure parts are imported from there.
// @ts-expect-error -- a .mjs outside the server's sources, with no types of its own
import { decide, readArgs, readHeaders, readJar } from "../../docker/bxh-browser.mjs";

describe("bxh-browser: what a page's request is allowed to do", () => {
  const scope = "https://app.example.com";
  const d = (url: string, method = "GET", topFrameDocument = false) => decide({ url, method, topFrameDocument }, scope);

  it("lets reads through, to the target and to the sites its pages load from", () => {
    expect(d("https://app.example.com/api/me")).toEqual({ action: "continue", inScope: true });
    expect(d("https://cdn.example.net/lib.js")).toEqual({ action: "continue", inScope: false });
    expect(d("https://app.example.com/", "HEAD")).toMatchObject({ action: "continue" });
    expect(d("data:text/plain,hi")).toMatchObject({ action: "continue", inScope: false });
  });

  it("blocks every write, wherever it goes, and the top frame leaving the target", () => {
    for (const m of ["POST", "PUT", "PATCH", "DELETE", "OPTIONS"]) expect(d("https://app.example.com/api/save", m).action).toBe("block");
    expect(d("https://tracker.example.net/collect", "POST").action).toBe("block");
    expect(d("https://evil.example/landed", "GET", true)).toMatchObject({ action: "block", why: "the top frame may not leave the target" });
    expect(d("http://app.example.com/", "GET", true).action).toBe("block");          // another scheme is another origin
    expect(d("https://app.example.com:8443/", "GET", true).action).toBe("block");
    expect(d("https://app.example.com/next", "GET", true).action).toBe("continue");
    expect(d("ftp://app.example.com/x").action).toBe("block");
    expect(d("not a url").action).toBe("block");
  });

  it("the session's headers are only for the target", () => {
    expect(d("https://cdn.example.net/lib.js").inScope).toBe(false);
    expect(d("https://app.example.com.evil.example/x").inScope).toBe(false);
  });
});

describe("bxh-browser: its command line and the session files", () => {
  it("takes one http(s) URL and the few flags there are", () => {
    expect(readArgs(["https://app.example.com/x", "--wait", "6", "--show", "text,links"])).toMatchObject({ url: "https://app.example.com/x", wait: 6, show: ["text", "links"] });
    for (const bad of [[], ["a", "b"], ["file:///etc/passwd"], ["https://u:p@app.example.com/"], ["https://app.example.com/", "--evil"],
      ["https://app.example.com/", "--wait", "99"], ["https://app.example.com/", "--show", "storage"], ["https://app.example.com/", "--cookies"]]) {
      expect(() => readArgs(bad)).toThrow();
    }
  });

  it("reads the cookie jar and the header file the run wrote for curl", () => {
    const now = Date.UTC(2026, 10, 29);
    const jar = ["# Netscape HTTP Cookie File", "#HttpOnly_.example.com\tTRUE\t/\tTRUE\t0\tsid\tabc", "app.example.com\tFALSE\t/api\tFALSE\t" + (now / 1000 + 60) + "\tt\tv",
      "app.example.com\tFALSE\t/\tFALSE\t" + (now / 1000 - 60) + "\told\tx", "broken line"].join("\n");
    expect(readJar(jar, now)).toEqual([
      { name: "sid", value: "abc", domain: ".example.com", path: "/", secure: true, httpOnly: true },
      { name: "t", value: "v", domain: "app.example.com", path: "/api", secure: false, httpOnly: false, expires: now / 1000 + 60 },
    ]);
    expect(readHeaders("Authorization: Bearer a:b\nx-csrf-token: t\n\nnonsense")).toEqual([{ name: "Authorization", value: "Bearer a:b" }, { name: "x-csrf-token", value: "t" }]);
  });
});
