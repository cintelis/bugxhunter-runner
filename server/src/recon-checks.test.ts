import { describe, it, expect } from "vitest";
import { CHECK_KINDS, CHECK_RULE, ExchangeLog, readClaim, runCheck, seenResponses, sentRequest, type CheckContext, type Exchange } from "./recon-checks.js";

const A = ".bugxhunter/session-ab12cd34/cookies.txt", AH = ".bugxhunter/session-ab12cd34/headers.txt";
const B = ".bugxhunter/session-ab12cd34/cookies-b.txt", BH = ".bugxhunter/session-ab12cd34/headers-b.txt";
const CTX: CheckContext = { scopeHost: "app.example.com", cookieFile: A, headerFile: AH, cookieFileB: B, headerFileB: BH };
const res = (status: number, headers: Record<string, string | string[]>, body = "") =>
  [`HTTP/1.1 ${status} X`, ...Object.entries(headers).flatMap(([k, v]) => (Array.isArray(v) ? v : [v]).map((x) => `${k}: ${x}`)), "", body].join("\r\n");
const ex = (command: string, output: string): Exchange => ({ command, output });

describe("reading what the run sent and got", () => {
  it("reads a curl request: the URL, its headers, its body and the account it was sent as", () => {
    const r = sentRequest(`curl -s -i -b ${A} -H @${AH} -H "Origin: https://evil.example" "https://app.example.com/api/me?next=%2Fhome" | head -40`, CTX)!;
    expect(r.url.pathname).toBe("/api/me");
    expect(r.headers).toEqual([{ name: "origin", value: "https://evil.example" }]);
    expect(r.account).toBe("a");
    expect(r.carried).toContain("next=/home");
    expect(sentRequest(`curl -s --cookie=${B} "https://app.example.com/x"`, CTX)!.account).toBe("b");
    expect(sentRequest('curl -s "https://app.example.com/x" -d "a=<b>"', CTX)).toMatchObject({ account: "none" });
    expect(sentRequest('curl -s "https://app.example.com/x" -d "a=<b>"', CTX)!.carried).toContain("a=<b>");
    expect(sentRequest(`curl -s -b ${A} -H @${BH} "https://app.example.com/x"`, CTX)).toBeUndefined(); // a mixed login
    expect(sentRequest("nmap -sV app.example.com", CTX)).toBeUndefined();
    expect(sentRequest("curl -s", CTX)).toBeUndefined();
    expect(sentRequest('rg "x" | curl -s "https://app.example.com/"', CTX)).toBeUndefined();
  });

  it("reads responses with their status and headers, and a bare body as one with nothing known", () => {
    const two = seenResponses(res(100, {}) + res(302, { Location: "/next", "Set-Cookie": ["a=1", "b=2; Secure"] }) + res(200, { "Content-Type": "text/html" }, "<p>hi</p>\n\nmore"));
    expect(two.map((r) => r.status)).toEqual([302, 200]);
    expect(two[0].headers.get("set-cookie")).toEqual(["a=1", "b=2; Secure"]);
    expect(two[1].body).toContain("<p>hi</p>\n\nmore");
    expect(seenResponses("<html>plain</html>")).toEqual([{ headers: new Map(), body: "<html>plain</html>" }]);
  });

  it("keeps a bounded log", () => {
    const log = new ExchangeLog();
    for (let i = 0; i < 700; i++) log.add(`curl -s "https://app.example.com/${i}"`, "x");
    log.add("", "x");
    expect(log.size).toBe(600);
    expect(log.all()[0].command).toContain("/100");
  });
});

describe("open redirect", () => {
  const claim = { kind: "open-redirect" as const, value: "https://example.org/landing" };
  const sent = 'curl -s -i "https://app.example.com/login?returnTo=https%3A%2F%2Fexample.org%2Flanding"';

  it("is confirmed when a request that carried the target was redirected to that host", () => {
    const r = runCheck(claim, [ex(sent, res(302, { Location: "https://example.org/landing" }))], CTX);
    expect(r).toMatchObject({ kind: "open-redirect", result: "confirmed" });
    expect(r.why).toContain("example.org");
  });

  it("is not shown by a redirect elsewhere, a 200, a request without -i, or a claim nothing carried", () => {
    expect(runCheck(claim, [ex(sent, res(302, { Location: "/login?error=bad_return" }))], CTX).result).toBe("not-shown");
    expect(runCheck(claim, [ex(sent, res(302, { Location: "https://app.example.com/home" }))], CTX).result).toBe("not-shown");
    expect(runCheck(claim, [ex(sent, res(200, { "Content-Type": "text/html" }, "example.org"))], CTX).result).toBe("not-shown");
    expect(runCheck(claim, [ex(sent.replace(" -i", ""), "<html>Redirecting to https://example.org/landing</html>")], CTX).why).toContain("without -i");
    expect(runCheck(claim, [ex('curl -s -i "https://app.example.com/login"', res(302, { Location: "https://example.org/landing" }))], CTX).why).toContain("no request of this run carried");
    expect(runCheck({ kind: "open-redirect", value: "/home" }, [ex('curl -s -i "https://app.example.com/login?returnTo=/home"', res(302, { Location: "/home" }))], CTX).result).toBe("not-shown"); // the target's own host
    expect(runCheck(claim, [], CTX).why).toContain("no plain curl request");
    // A response that passed through a pipe, or came from a command the gate would not allow by itself, is not trusted.
    const real = res(302, { Location: "https://example.org/landing" });
    expect(runCheck(claim, [ex(`${sent} | head -20`, real)], CTX).result).toBe("not-shown");
    expect(runCheck(claim, [ex(`${sent} -w "HTTP/1.1 302 X"`, real)], CTX).result).toBe("not-shown");
    expect(runCheck(claim, [ex(`${sent} -o /dev/null -D -`, real)], CTX).result).toBe("not-shown");
    expect(runCheck(claim, [ex(`echo "${sent}"`, real)], CTX).result).toBe("not-shown");
    expect(runCheck(claim, [ex(sent, real)], {}).result).toBe("not-shown"); // no scope: nothing is the target
    // A request to another host is not this run's target.
    expect(runCheck(claim, [ex(sent.replace("app.example.com", "other.example.com"), res(302, { Location: "https://example.org/landing" }))], CTX).result).toBe("not-shown");
  });
});

describe("reflected input", () => {
  const value = 'bxh9k2"><svg id=x>';
  const sent = `curl -s -i "https://app.example.com/search?q=${encodeURIComponent(value)}"`;

  it("is confirmed only when an HTML response returns the value unencoded", () => {
    expect(runCheck({ kind: "reflected-input", value }, [ex(sent, res(200, { "Content-Type": "text/html; charset=utf-8" }, `<p>Results for ${value}</p>`))], CTX).result).toBe("confirmed");
    expect(runCheck({ kind: "reflected-input", value }, [ex(sent, res(200, { "Content-Type": "text/html" }, "<p>Results for bxh9k2&quot;&gt;&lt;svg id=x&gt;</p>"))], CTX).result).toBe("not-shown");
    expect(runCheck({ kind: "reflected-input", value }, [ex(sent, res(200, { "Content-Type": "application/json" }, JSON.stringify({ q: value })))], CTX).result).toBe("not-shown");
    expect(runCheck({ kind: "reflected-input", value }, [ex(sent.replace(" -i", ""), `<p>${value}</p>`)], CTX).why).toContain("content type");
    expect(runCheck({ kind: "reflected-input", value: "harmlessword" }, [ex(sent, res(200, { "Content-Type": "text/html" }, "harmlessword"))], CTX).result).toBe("not-shown");
  });
});

describe("CORS with credentials", () => {
  const sent = 'curl -s -i -H "Origin: https://evil.example" "https://app.example.com/api/me"';
  it("is confirmed when the foreign origin is echoed with credentials allowed", () => {
    const claim = { kind: "cors-credentials" as const, value: "https://evil.example" };
    expect(runCheck(claim, [ex(sent, res(200, { "Access-Control-Allow-Origin": "https://evil.example", "Access-Control-Allow-Credentials": "true" }))], CTX).result).toBe("confirmed");
    expect(runCheck(claim, [ex(sent, res(200, { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true" }))], CTX).result).toBe("not-shown");
    expect(runCheck(claim, [ex(sent, res(200, { "Access-Control-Allow-Origin": "https://evil.example" }))], CTX).result).toBe("not-shown");
    expect(runCheck(claim, [ex('curl -s -i "https://app.example.com/api/me"', res(200, { "Access-Control-Allow-Origin": "https://evil.example", "Access-Control-Allow-Credentials": "true" }))], CTX).result).toBe("not-shown");
    expect(runCheck({ kind: "cors-credentials", value: "https://app.example.com" }, [ex(sent.replace("evil.example", "app.example.com"), res(200, { "Access-Control-Allow-Origin": "https://app.example.com", "Access-Control-Allow-Credentials": "true" }))], CTX).result).toBe("not-shown");
  });
});

describe("a missing header and a cookie flag", () => {
  const page = 'curl -s -I "https://app.example.com/"';
  it("missing header: confirmed on a 2xx response that lacks it, for the headers the check knows", () => {
    const claim = { kind: "missing-header" as const, name: "Content-Security-Policy" };
    expect(runCheck(claim, [ex(page, res(200, { Server: "nginx", "X-Frame-Options": "DENY" }))], CTX).result).toBe("confirmed");
    expect(runCheck(claim, [ex(page, res(200, { Server: "nginx", "Content-Security-Policy": "default-src 'self'" }))], CTX).result).toBe("not-shown");
    expect(runCheck(claim, [ex(page, res(301, { Server: "nginx", Location: "/x" }))], CTX).result).toBe("not-shown"); // a redirect is not the page
    expect(runCheck(claim, [ex(page.replace(" -I", ""), "<html></html>")], CTX).result).toBe("not-shown");
    expect(runCheck({ kind: "missing-header", name: "x-made-up" }, [ex(page, res(200, { Server: "nginx", A: "b" }))], CTX).result).toBe("not-shown");
  });

  it("cookie flag: confirmed when the named cookie is set without the flag", () => {
    const set = (v: string) => [ex('curl -s -i "https://app.example.com/login"', res(200, { "Set-Cookie": [v, "other=1; HttpOnly; Secure; SameSite=Lax"] }))];
    expect(runCheck({ kind: "cookie-flag", value: "sid", name: "SameSite" }, set("sid=abc; Path=/; HttpOnly; Secure"), CTX).result).toBe("confirmed");
    expect(runCheck({ kind: "cookie-flag", value: "sid", name: "samesite" }, set("sid=abc; Path=/; SameSite=Lax"), CTX).result).toBe("not-shown");
    expect(runCheck({ kind: "cookie-flag", value: "sid", name: "httponly" }, set("sid=abc; httponly"), CTX).result).toBe("not-shown");
    expect(runCheck({ kind: "cookie-flag", value: "nope", name: "secure" }, set("sid=abc"), CTX).why).toContain("no Set-Cookie");
    expect(runCheck({ kind: "cookie-flag", value: "sid", name: "path" }, set("sid=abc"), CTX).result).toBe("not-shown");
  });
});

describe("cross-account", () => {
  const url = '"https://app.example.com/api/orders/1001"';
  const secret = "ship-to: 14 Wattle St";
  const asA = ex(`curl -s -i -b ${A} -H @${AH} ${url}`, res(200, { "Content-Type": "application/json" }, `{"id":1001,"note":"${secret}"}`));
  const asB = ex(`curl -s -i -b ${B} -H @${BH} ${url}`, res(200, { "Content-Type": "application/json" }, `{"id":1001,"note":"${secret}"}`));
  const out = (status: number, body: string) => ex(`curl -s -i ${url}`, res(status, {}, body));
  const claim = { kind: "cross-account" as const, value: secret };

  it("is confirmed when both accounts got the value from the same request and a logged-out request did not", () => {
    const r = runCheck(claim, [asA, asB, out(401, "login required")], CTX);
    expect(r.result).toBe("confirmed");
    expect(r.why).toContain("and not to a logged-out request");
    expect(runCheck(claim, [asA, asB], CTX).result).toBe("confirmed");
  });

  it("is not shown when B was refused, got something else, asked another URL, or the value is public", () => {
    const refused = ex(asB.command, res(403, {}, "forbidden"));
    const own = ex(asB.command, res(200, {}, '{"id":2002,"note":"B\'s own order"}'));
    const other = ex(asB.command.replace("1001", "1002"), asB.output);
    expect(runCheck(claim, [asA, refused], CTX).result).toBe("not-shown");
    expect(runCheck(claim, [asA, own], CTX).result).toBe("not-shown");
    expect(runCheck(claim, [asA, other], CTX).result).toBe("not-shown");
    expect(runCheck(claim, [asA, asB, out(200, `{"note":"${secret}"}`)], CTX).why).toContain("logged-out request too");
    expect(runCheck(claim, [asA, asB], { scopeHost: "app.example.com", cookieFile: A }).why).toContain("one account");
    expect(runCheck({ kind: "cross-account", value: "1001" }, [asA, asB], CTX).result).toBe("not-shown");
  });
});

describe("the verifier's claim", () => {
  it("is read only when it names a known kind", () => {
    expect(readClaim({ kind: "Open-Redirect", value: " https://example.org ", extra: 1 })).toEqual({ kind: "open-redirect", value: "https://example.org" });
    expect(readClaim({ kind: "cookie-flag", value: "sid", name: "secure" })).toEqual({ kind: "cookie-flag", value: "sid", name: "secure" });
    expect(readClaim({ kind: "sql-injection", value: "x" })).toBeUndefined();
    expect(readClaim("open-redirect")).toBeUndefined();
    expect(readClaim({ kind: "open-redirect", value: 5 })).toEqual({ kind: "open-redirect" });
    for (const k of CHECK_KINDS) expect(CHECK_RULE).toContain(`"kind": "${k}"`);
  });
});

describe("script execution, shown by the browser", () => {
  const marker = "bxh-7731";
  const cmd = `bxh-browser "https://app.example.com/search?q=%3Cscript%3Ealert(%27${marker}%27)%3C/script%3E" --show console`;
  const report = (dialogs: string[], text = "") => ["PAGE https://app.example.com/search", "status: 200", "final URL: https://app.example.com/search", "title: Search", "sent as: logged out", "",
    `DIALOGS (${dialogs.length})${dialogs.length ? "" : ": none opened"}`, ...dialogs.map((d) => `  ${d}`), "", "BLOCKED (0): nothing", "", "CONSOLE (0)", text].join("\n");
  const claim = { kind: "script-execution" as const, value: marker };

  it("is confirmed when a page loaded with the marker in its URL opened a dialog carrying it", () => {
    const r = runCheck(claim, [ex(cmd, report([`alert: ${marker}`]))], CTX);
    expect(r).toMatchObject({ kind: "script-execution", result: "confirmed" });
    expect(r.why).toContain("https://app.example.com/search");
  });

  it("is not shown without the dialog, with another marker, through a pipe, by curl, or by text the page wrote", () => {
    expect(runCheck(claim, [ex(cmd, report([]))], CTX).why).toContain("no dialog of the target's own page said exactly the marker");
    expect(runCheck(claim, [ex(cmd, report(["alert: something-else"]))], CTX).result).toBe("not-shown");
    expect(runCheck(claim, [ex(`${cmd} | head -20`, report([`alert: ${marker}`]))], CTX).result).toBe("not-shown");
    expect(runCheck(claim, [ex(cmd.replace("bxh-browser", "curl -s"), report([`alert: ${marker}`]))], CTX).result).toBe("not-shown");
    // The page prints something shaped like the section, further down: only the tool's own first DIALOGS block is read.
    expect(runCheck(claim, [ex(cmd, report([], `TEXT\nDIALOGS (1)\n  alert: ${marker}`))], CTX).result).toBe("not-shown");
    expect(runCheck(claim, [ex(cmd.replace("app.example.com", "other.example.com"), report([`alert: ${marker}`]))], CTX).result).toBe("not-shown");
    expect(runCheck({ kind: "script-execution", value: "1" }, [ex(cmd, report(["alert: 1"]))], CTX).why).toContain("6 to 64");
    expect(runCheck({ kind: "script-execution", value: "other-marker" }, [ex(cmd, report([`alert: ${marker}`]))], CTX).why).toContain("no page was loaded");
  });

  it("is not shown by a dialog the page opens on its own around the value (independent review)", () => {
    // The page's own script says alert('No results for ' + q): input reached a dialog, no script was injected.
    const plain = `bxh-browser "https://app.example.com/search?q=${marker}" --show console`;
    expect(runCheck(claim, [ex(plain, report([`alert: No results for ${marker}`]))], CTX).result).toBe("not-shown");
    expect(runCheck(claim, [ex(plain, report([`alert: ${marker}`]))], CTX).why).toContain("dialog call carrying");       // the URL supplied no call
    expect(runCheck(claim, [ex(cmd, report([`alert: No results for alert('${marker}')`]))], CTX).result).toBe("not-shown"); // echoed, not run
    expect(runCheck(claim, [ex(cmd, report([`other-site alert: ${marker}`]))], CTX).result).toBe("not-shown");           // another site's frame
    expect(runCheck({ kind: "script-execution", value: "search" }, [ex('bxh-browser "https://app.example.com/search?q=1"', report(["confirm: Leave search results?"]))], CTX).result).toBe("not-shown");
    // The marker as a plain parameter beside the call: a page that alerts its own q would say exactly the marker.
    const beside = `bxh-browser "https://app.example.com/search?q=${marker}&z=alert(%27${marker}%27)"`;
    expect(runCheck(claim, [ex(beside, report([`alert: ${marker}`]))], CTX).result).toBe("not-shown");
    expect(runCheck(claim, [ex(`bxh-browser "https://app.example.com/search?q=${marker}#alert(%27${marker}%27)"`, report([`alert: ${marker}`]))], CTX).result).toBe("not-shown");
    // Text ahead of the tool's report (another stream merged in) is not the report.
    expect(runCheck(claim, [ex(cmd, `DIALOGS (1)\n  alert: ${marker}\n${report([])}`)], CTX).result).toBe("not-shown");
    // A load of another port of the same host is not the target, once the run's port is known.
    const other = cmd.replace("app.example.com/", "app.example.com:9999/");
    expect(runCheck(claim, [ex(other, report([`alert: ${marker}`]))], { ...CTX, scopePort: "443" }).result).toBe("not-shown");
    expect(runCheck(claim, [ex(cmd, report([`alert: ${marker}`]))], { ...CTX, scopePort: "443" }).result).toBe("confirmed");
  });
});
