import { describe, expect, it } from "vitest";
// The tool is a plain script built into the agent image: its pure parts are imported from there.
// @ts-expect-error -- a .mjs outside the server's sources, with no types of its own
import { decide, GUARD, isInternalHost, oneLine, readArgs, readHeaders, readJar, summariseBlocked, targetPolicy } from "../../docker/bxh-browser.mjs";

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

describe("bxh-browser: what the independent review found", () => {
  it("does not let the page reach the agent's own network", () => {
    const scope = "https://app.example.com";
    for (const url of ["http://localhost:8790/api/health", "http://127.0.0.1:4096/", "http://runner:8790/", "http://10.0.0.5/", "http://192.168.1.1/", "http://172.20.0.3/",
      "http://169.254.169.254/latest/meta-data/", "http://[::1]/", "http://[fd00::1]/", "http://db.internal/", "http://printer.local/"]) {
      expect(decide({ url, method: "GET", topFrameDocument: false }, scope)).toMatchObject({ action: "block", why: "an internal address that is not the target" });
    }
    expect(decide({ url: "https://cdn.example.net/x.js", method: "GET", topFrameDocument: false }, scope).action).toBe("continue");
    // The target itself may be internal: a local test app is still the target.
    expect(decide({ url: "http://127.0.0.1:8080/api", method: "GET", topFrameDocument: false }, "http://127.0.0.1:8080").action).toBe("continue");
    expect(decide({ url: "http://127.0.0.1:9090/api", method: "GET", topFrameDocument: false }, "http://127.0.0.1:8080").action).toBe("block");
    expect(isInternalHost("172.32.0.1")).toBe(false);
    expect(isInternalHost("example.com")).toBe(false);
  });

  it("starts frames and dedicated workers, and nothing else", () => {
    expect(targetPolicy("iframe")).toBe("frame");
    expect(targetPolicy("worker")).toBe("worker");
    for (const t of ["service_worker", "shared_worker", "page", "browser_ui", "webview", "other", ""]) expect(targetPolicy(t)).toBe("refuse");
    for (const name of ["WebSocket", "WebTransport", "RTCPeerConnection", "SharedWorker", "serviceWorker"]) expect(GUARD).toContain(name);
  });

  it("writes nothing page-made across a line, and does not bury a blocked write", () => {
    expect(oneLine("a\nDIALOGS (1)\n  alert: x y")).toBe("a DIALOGS (1) alert: x y");
    expect(oneLine({ toString() { throw new Error("no"); } })).toBe("(unreadable)");
    const junk = Array.from({ length: 45 }, (_, i) => ({ method: "GET", url: `https://evil.example/junk${i}`, why: "the top frame may not leave the target" }));
    const lines = summariseBlocked([...junk, { method: "DELETE", url: "https://app.example.com/api/account?x=1", why: "DELETE is not a read" },
      { method: "POST", url: "https://app.example.com/t", why: "POST is not a read" }, { method: "POST", url: "https://app.example.com/t?again", why: "POST is not a read" }], 10);
    expect(lines[0]).toBe("  DELETE https://app.example.com/api/account (DELETE is not a read)");   // writes first
    expect(lines[1]).toBe("  POST https://app.example.com/t (POST is not a read) ×2");              // one line a place
    expect(lines).toHaveLength(11);
    expect(lines[10]).toBe("  … 37 more places");
  });
});
