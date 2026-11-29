import { describe, expect, it } from "vitest";
// The tool is a plain script built into the agent image: its pure parts are imported from there.
// @ts-expect-error -- a .mjs outside the server's sources, with no types of its own
import { BlockedLog, decide, GUARD, isBrowserOwn, isInternalHost, oneLine, proxyDecide, readArgs, readHeaders, readJar, startProxy, summariseBlocked, targetPolicy } from "../../docker/bxh-browser.mjs";
import http from "node:http";
import net from "node:net";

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

describe("bxh-browser: the proxy, the browser's one way out (second independent review)", () => {
  const scope = "https://app.example.com";
  const p = (over: Record<string, unknown>) => proxyDecide({ method: "GET", scheme: "https", host: "app.example.com", port: "443", ...over }, scope);

  it("lets a read through and nothing else, whoever in the browser asked", () => {
    expect(p({})).toEqual({ allow: true, inScope: true });
    expect(p({ method: "HEAD" }).allow).toBe(true);
    for (const method of ["POST", "PUT", "PATCH", "DELETE", "OPTIONS", "CONNECT", "TRACE"]) expect(p({ method })).toMatchObject({ allow: false, why: `${method} is not a read` });
    expect(p({ upgrade: true })).toMatchObject({ allow: false, why: "a socket is not a read" });   // WebSocket, WebSocketStream: whatever the API
    expect(p({ host: "cdn.example.net", address: "93.184.216.34" })).toEqual({ allow: true, inScope: false });
  });

  it("judges where a request would really go, not what it is called", () => {
    const why = "an internal address that is not the target";
    expect(p({ host: "public.example.net", address: "127.0.0.1" })).toMatchObject({ allow: false, why });       // a public name pointing inwards
    expect(p({ host: "public.example.net", address: "10.1.2.3" })).toMatchObject({ allow: false, why });
    expect(p({ host: "public.example.net", address: "::1" })).toMatchObject({ allow: false, why });
    expect(p({ host: "localhost." })).toMatchObject({ allow: false, why });                                      // a trailing dot is the same name
    for (const host of ["db.internal.", "printer.local.", "intranet.", "router.home.arpa", "kubernetes.default.svc", "db.corp", "nas.lan", "198.18.0.1", "192.0.0.8"]) expect(isInternalHost(host)).toBe(true);
    expect(isInternalHost("example.com.")).toBe(false);
    // The target is the target even when it is internal, on its own port and scheme only.
    const local = (over: Record<string, unknown>) => proxyDecide({ method: "GET", scheme: "http", host: "127.0.0.1", port: "8080", address: "127.0.0.1", ...over }, "http://127.0.0.1:8080");
    expect(local({})).toEqual({ allow: true, inScope: true });
    expect(local({ port: "9090" }).allow).toBe(false);
    expect(local({ scheme: "https" }).allow).toBe(false);
  });

  it("keeps a write in the list however much noise comes first, and does not blame the page for the browser's own calls", () => {
    const log = new BlockedLog(300, 2000);
    for (let i = 0; i < 2100; i++) log.add({ method: "GET", url: `http://127.0.0.1:8082/noise-${i}`, why: "an internal address that is not the target" });
    log.add({ method: "POST", url: "https://app.example.com/THE-WRITE-THAT-MATTERS", why: "POST is not a read" });
    log.add({ own: true });
    expect(log.total).toBe(2101);
    expect(log.writeTotal).toBe(1);
    expect(log.dropped).toBe(1800);
    expect(log.own).toBe(1);
    expect(summariseBlocked(log.list())[0]).toBe("  POST https://app.example.com/THE-WRITE-THAT-MATTERS (POST is not a read)");
    expect(isBrowserOwn("update.googleapis.com")).toBe(true);
    expect(isBrowserOwn("redirector.gvt1.com.")).toBe(true);
    expect(isBrowserOwn("fonts.googleapis.com")).toBe(false);
    expect(oneLine("a\u0085b\u001b[2Kc‮d\u0000e")).toBe("a b [2Kc d e");                                    // NEL, ESC, a direction override, NUL
    expect(GUARD).toContain("WebSocketStream");
  });

  it("enforces it on real connections: a read is forwarded, a write, a socket and another internal port are not", async () => {
    const seen: string[] = [];
    const target = http.createServer((req, res) => { seen.push(`${req.method} ${req.url}`); res.setHeader("Set-Cookie", ["a=1", "b=2"]); res.end("hello"); });
    const other = http.createServer((req, res) => { seen.push(`OTHER ${req.method} ${req.url}`); res.end("x"); });
    await new Promise<void>((r) => target.listen(0, "127.0.0.1", r));
    await new Promise<void>((r) => other.listen(0, "127.0.0.1", r));
    const tp = (target.address() as net.AddressInfo).port, op = (other.address() as net.AddressInfo).port;
    const blocked: { method?: string; url?: string; why?: string }[] = [];
    const proxy = await startProxy(`http://127.0.0.1:${tp}`, { key: "", cert: "" }, (b: { method?: string; url?: string; why?: string }) => blocked.push(b));
    const via = (method: string, url: string, headers: Record<string, string> = {}) => new Promise<{ status: number; body: string; cookies?: string[] }>((resolve, reject) => {
      const r = http.request({ host: "127.0.0.1", port: proxy.port, method, path: url, headers: { host: new URL(url).host, ...headers } }, (res) => {
        let body = ""; res.on("data", (d) => { body += d; }); res.on("end", () => resolve({ status: res.statusCode ?? 0, body, cookies: res.headers["set-cookie"] }));
      });
      r.on("error", reject); r.end();
    });
    try {
      expect(await via("GET", `http://127.0.0.1:${tp}/page?x=1`)).toEqual({ status: 200, body: "hello", cookies: ["a=1", "b=2"] });
      expect((await via("POST", `http://127.0.0.1:${tp}/save`)).status).toBe(403);
      expect((await via("DELETE", `http://127.0.0.1:${tp}/account`)).status).toBe(403);
      expect((await via("GET", `http://127.0.0.1:${op}/internal`)).status).toBe(403);
      expect((await via("GET", `http://localhost.:${op}/internal`)).status).toBe(403);
      await expect(via("GET", `http://127.0.0.1:${tp}/ws`, { Connection: "Upgrade", Upgrade: "websocket" })).rejects.toThrow();   // the socket is closed, not answered
      expect(seen).toEqual(["GET /page?x=1"]);
      expect(blocked.map((b) => `${b.method} ${b.why}`)).toEqual(["POST POST is not a read", "DELETE DELETE is not a read",
        "GET an internal address that is not the target", "GET an internal address that is not the target", "SOCKET a socket is not a read"]);
    } finally {
      proxy.close(); target.close(); other.close();
    }
  });
});

describe("bxh-browser: third independent review", () => {
  it("judges an address by its range, however it is written", () => {
    for (const h of ["::1", "0:0:0:0:0:0:0:1", "::", "::ffff:127.0.0.1", "::ffff:7f00:1", "::7f00:1", "2002:7f00::", "fec0::1", "ff02::1", "64:ff9b::1", "[::1]",
      "2130706433", "0x7f.1", "127.1", "0177.0.0.1", "169.254.169.254", "100.64.0.1", "198.18.0.1", "224.0.0.251"]) expect(isInternalHost(h), h).toBe(true);
    for (const h of ["172.32.0.1", "8.8.8.8", "203.0.113.10", "2001:db8::1", "example.com", "bbc.de", "cafe.de", "1e100.net"]) expect(isInternalHost(h), h).toBe(false);
  });

  it("knows an IPv6 target with or without its brackets", () => {
    const scope = "https://[2001:db8::7]:8443";
    expect(proxyDecide({ method: "GET", scheme: "https", host: "2001:db8::7", port: "8443" }, scope)).toEqual({ allow: true, inScope: true });
    expect(proxyDecide({ method: "GET", scheme: "https", host: "[2001:db8::7]", port: "8443" }, scope).inScope).toBe(true);
    expect(proxyDecide({ method: "GET", scheme: "https", host: "::1", port: "8443" }, "https://[::1]:8443")).toEqual({ allow: true, inScope: true });
  });

  it("holds the target to the address it first had, survives a response that breaks half-way, and reports what it dropped unread", async () => {
    const seen: string[] = [];
    const target = http.createServer((req, res) => {
      seen.push(`${req.method} ${req.url}`);
      if (req.url === "/broken") { res.socket?.write("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\nZZZ\r\n"); res.socket?.destroy(); return; }
      res.end("hello");
    });
    await new Promise<void>((r) => target.listen(0, "127.0.0.1", r));
    const tp = (target.address() as net.AddressInfo).port;
    // The target's name answers with its real address once, then with another: a rebinding name.
    const answers = ["127.0.0.1", "10.9.9.9", "10.9.9.9"];
    let lookups = 0;
    const blocked: { method?: string; why?: string }[] = [];
    const proxy = await startProxy(`http://rebind.example.com:${tp}`, { key: "", cert: "" }, (b: { method?: string; why?: string }) => blocked.push(b),
      async () => ({ address: answers[Math.min(lookups++, answers.length - 1)] }));
    const via = (path: string) => new Promise<{ status: number; body: string }>((resolve, reject) => {
      const r = http.request({ host: "127.0.0.1", port: proxy.port, method: "GET", path: `http://rebind.example.com:${tp}${path}`, headers: { host: `rebind.example.com:${tp}` } }, (res) => {
        let body = ""; res.on("data", (d) => { body += d; }); res.on("end", () => resolve({ status: res.statusCode ?? 0, body })); res.on("error", reject); res.on("aborted", () => reject(new Error("aborted")));
      });
      r.on("error", reject); r.end();
    });
    try {
      expect(await via("/one")).toEqual({ status: 200, body: "hello" });
      expect(await via("/two")).toEqual({ status: 200, body: "hello" });          // still the first address: the name was asked once
      expect(lookups).toBe(1);
      await expect(via("/broken")).rejects.toThrow();                              // the response is cut; nothing is thrown in the proxy
      expect(await via("/after")).toEqual({ status: 200, body: "hello" });        // and the proxy is still serving
      // A request the parser will not read.
      await new Promise<void>((resolve) => { const s = net.connect(proxy.port, "127.0.0.1", () => { s.write(`FOO BAR BAZ QUX\r\n\r\n`); }); s.on("close", () => resolve()); s.on("error", () => resolve()); });
      expect(seen).toEqual(["GET /one", "GET /two", "GET /broken", "GET /after"]);
      expect(blocked.map((b) => b.method)).toEqual(["REQUEST"]);
    } finally {
      proxy.close(); target.close();
    }
  });
});
