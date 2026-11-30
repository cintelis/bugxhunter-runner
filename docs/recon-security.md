# Supervised recon — security architecture

This documents the security model for the supervised-recon feature (`server/src/recon.ts`,
`server/src/recon-driver.ts`). It is a **pentest** agent — fed by an adversarial target,
deliberately running attack commands — so its threat model is *not* a coding agent's, and it is
configured differently.

## Principle: a classifier beneath a sandbox

Two independent reviews (Claude Mythos 5.2) proved the obvious thing empirically: **you cannot make
a sound security boundary by statically classifying arbitrary shell strings.** A shell re-parses the
string (chaining, substitution, redirection, globbing, `$VAR` expansion), so predicting what it will
run is a losing game — every "parse-then-allowlist" pass had more bypasses.

So the command gate is *not* the boundary. It is a **supervision / convenience layer**. The real
boundary is structural isolation. Three layers, strongest last:

### 1. The gate (supervision) — `classifyCommand` + `reconGateDecision`

Default **ASK**. A command is auto-**allowed** only if it is *shell-neutral* (contains no shell
metacharacters — so running it via a shell or via `argv` is identical) **and** every stage
positively validates against a tiny allowlist. The one exception to "no metacharacters" is
text inside quotes that a shell reads as plain text, in a POSIX shell and in cmd.exe both:

- `?` inside quotes of either kind (a query string);
- inside **double** quotes, what a URL or a search pattern is made of: `& < > ( ) { } [ ] * | ; ~`,
  and a backslash before an ordinary character (`\.`, `\d`).

Without it every request with a query string, and every search of a response for a pattern,
waited for a person: in live runs that was most of what was asked. Still refused inside
quotes: `$`, a backtick and `!` (a shell expands them there too), a backslash before a quote,
another backslash, `$` or a backtick (it would move where the string ends), and all of the
above inside single quotes, which cmd.exe does not treat as quotes. A double quote inside
single quotes is refused for the same reason, as is a space inside single quotes (cmd.exe
would split the string into several arguments) and `^` outside double quotes (its escape
character). `%` is allowed only as URL encoding, because cmd.exe expands `%NAME%` even inside
double quotes. Only printable ASCII, space and tab are accepted, so the gate and the shell
split words in the same places. Pipe stages are split outside quotes only. A curl command
names one URL; one with `{}` or `[]` asks (curl would expand it into many requests), as does
one with a backslash or `@` (where URL parsers have disagreed about the host), a `Host`
header, or more than three retries. An independent review of these rules found no way past
them under bash or sh; the cmd.exe cases above are what it found. The allowlist:

- a **`curl` GET/HEAD to exactly the in-scope origin** — host **and** port checked with the WHATWG
  `URL` parser, no userinfo, no redirects (`-L`), flags from a positive allowlist (unknown flag → ask).
  The scheme goes with the port (`http://` to port 443 asks: it would send a session in the
  clear). A header asks when it names the host, reframes the request or overrides its method
  (`Host`, `Transfer-Encoding`, `Content-Length`, `Connection`, `Upgrade`, `X-Forwarded-Host`,
  the method-override headers), in either of curl's spellings, `Name: value` and `Name;`.
  Under cmd.exe a name between two `%` is a variable even when it begins with two hex digits
  (`%CD%`, `%DATE%`), so that asks too; side-by-side URL-encoded bytes (`%C3%A9`) do not;
- **a `curl` write on the run's allowlist.** A run starts with a list of `METHOD /path` rules
  the person typed (none by default; then no write is ever auto-allowed). `-X` with `POST`,
  `PUT`, `PATCH` or `DELETE` is allowed only when the list is not empty and a rule has that
  method and that path: exact, or by prefix when the rule ends in `/*`. The path compared is
  the one typed, which is what curl sends, and it must equal the WHATWG parser's `pathname`:
  a `%`, a `;`, a backslash, `//` or a dot segment asks. (The parser resolves
  `/x/%2e%2e/a` to `/a`; curl 7.88 in the agent image sends it as typed. An independent
  review found the first version comparing the resolved form.) A `_method` parameter in the
  URL or the body asks, and so does a method-override header, on any request: frameworks
  read those as the real method. `-X` must be in upper case (curl sends it as typed), and
  `--retry` with a write asks.
  A JSON body is the one place the gate reads a single-quoted word with quotes and spaces in
  it, and only when the agent's shell is known to be a POSIX one (`posixShell`: a remote agent
  whose project folder is a POSIX path, which is the Docker agent; never a local agent, whose
  shell is the machine's own), where such a word is literal to its last character.
  The gate finds it with its own scanner: a single-quoted word that starts outside every
  double-quoted string, is the value of `-d` or `--data-raw` in a first-stage `curl`, and ends
  at a space or the end of the command. It replaces the word with a plain token, reads the
  rest of the command by the usual rules, and judges the body as data: valid JSON, printable
  ASCII, at most 4,096 characters, no method-override key at any depth of the parsed value
  (so `"_method"` is caught), and sent with exactly one `Content-Type: application/json`
  (as a form, a server would split it on `&` and decode `%5Fmethod` out of a string). An
  independent review ran 64,000 allowed commands through bash and dash and found the argv
  the gate believed in every one; what it found were these body rules, a method override
  written percent-encoded or as `.method` in a form or a URL (now read decoded), routing
  headers on a write, and a word starting with `#`, which the shell reads as a comment and
  the gate read as an argument (now asks). Commands over 16,000 characters ask unread. On Windows without Docker it still asks:
  cmd.exe does not treat `'` as a quote. One body at most,
  through `-d`/`--data` (a leading `@`, which reads a file, asks) or `--data-raw`, up to 4,096
  characters; `--data-binary`, `--data-urlencode`, `-F`, `-T` and `--json` are on no list.
  `-I` with a write asks, and so does `-X` given twice. A rule is a path on the in-scope
  origin only: the URL check is unchanged. Limits: a prefix rule allows every path under it,
  and a rule says nothing about the body, so what a listed write changes is the person's
  judgement when they list it; the executor's instructions (one write per hypothesis,
  harmless values, never delete) are a prompt, not a control;
- **`bxh-msf`** (docker/bxh-msf.mjs) as a first stage: `search` with one quoted argument of
  letters, digits, spaces and `: . _ -`, `info` with a type and a module name, `result` with an
  id. Those read Metasploit's catalogue and reach nothing else. `check` and `run` always ask.
  The command holds no Metasploit token and decides nothing: it posts the words it was run
  with to the runner (`/msf/v1/call`, the model proxy's token), and the runner (msf-mcp.ts)
  reads them with `parseMsfCommand` and is the only thing that talks to Metasploit.
  - **A grant, not a token, starts a module.** When a person approves a waiting permission
    that a running owned-target run raised, and its command is one `bxh-msf check|run …`
    stage, the approval route records that argv with the run's target for five minutes
    (`grantMsf`). The route sends a check or a run only by taking a grant with the same argv
    (`takeGrant`), once. A request from any other process, session or run finds no grant.
  - **What can be asked.** `check`: `exploit/*` and `auxiliary/scanner/*`. `run`:
    `auxiliary/scanner/*` only — unless the run was started with exploits on (below), when
    `run exploit/*` is also allowed. Refused by family in either mode: server, dos, fuzzers,
    spoof, sniffer, analyze, fileformat, `*/local/*`, `*/browser/*`, `multi/handler` and the
    like. Options are a twelve-name allowlist (plus `PAYLOAD`, `LHOST`, `LPORT`, `LURI` and
    `ReverseListenerBindPort` on an exploit run with exploits on); any other name, a repeated
    name or a `file:` value is refused with the reason, never dropped. The runner then adds
    `RHOSTS`, `RPORT`, `SSL` (and `THREADS=1` for a scan, not for an exploit) from the run's
    scope. A check and a run both answer with a job id and a uuid; `result` reads only uuids of
    checks and runs this runner started (it read the wrong field until v0.18.3, so no result
    could be read back).
  - **Exploits: an opt-in on top of owned-target mode.** The start dialog's *Also allow exploit
    modules* (only with *I own or run this target*) sets `exploits` on the run. `parseMsfCommand`
    takes it as a capability, and the capability travels on the grant (`grantMsf(argv, target,
    exploits)`): the `/msf/v1/call` route reads the exact command line's grant with `peekGrant`
    and parses with *its* `exploits`, so an exploit run or a payload option is read only when a
    grant made in an exploits-on run backs that exact line. A run without exploits on can never
    back an exploit run, whatever the agent sends. The operator approves the exact command,
    payload and `LHOST`/`LPORT` included; a landed exploit opens a session the agent is told to
    report and not drive. Metasploit's own `MSF_MCP_DANGEROUS_ACTIONS=true` is still required.
  - **Where.** Owned-target mode is refused for `localhost`, loopback and bare host names:
    Metasploit resolves the name itself, on its own machine. The runner's own address is
    refused as a scope in any mode.
  An independent review of the first version confirmed: the route accepted a module run from
  anything holding the proxy token while an owned-target run was going; `PAYLOAD`, `LHOST`,
  `AutoRunScript`, `SRVHOST`, `*_FILE`, `DB_ALL_CREDS` and module-specific target options
  went through; Metasploit picked a payload by default; modules that ignore `RHOSTS` and
  listener families were accepted; a `localhost` scope aimed at Metasploit's own container.
  Limits now: a scanner's allowed options still shape what it sends to the owned target, and
  the person's approval is the control on that; the approval card shows the command, not the
  target the runner adds (it is the run's own); a grant made by an approval is usable for
  five minutes by any process in the agent container that sends the same words;
- **`bxh-browser`** as a first stage: one URL that passes the same test as a `curl` read (the
  in-scope origin with its port and scheme, no userinfo, nothing a parser could read two
  ways), `--cookies` and `--headers` only on the run's session files and one account at a
  time, `--wait` up to 15 seconds, `--show` from a fixed list, any other flag asks. The rest
  of the promise is the tool's (docker/bxh-browser.mjs, root-owned in the image), and the
  page it loads is treated as hostile:
  - **the rule is enforced outside the browser.** Chromium runs with `--proxy-server` set to a
    proxy inside the tool (loopback included, QUIC and WebRTC's own UDP off), so every byte
    it sends goes through `proxyDecide`: `GET` and `HEAD` only, no `Upgrade`, and no address
    that is internal unless it is the target's own origin. The proxy resolves each name
    itself and connects to the address it judged. An `https` tunnel is terminated at the
    proxy with a key generated for the run (the browser is told to trust that one key with
    `--ignore-certificate-errors-spki-list`), so the requests inside it are judged too;
    upstream certificates are verified, except the target's own. If the tool dies, the proxy
    dies with it and the browser has no route at all;
  - inside the browser, as a second layer and to say what happened: the DevTools `Fetch`
    filter (which also keeps the top frame on the target and adds the session's headers to
    the top frame's own requests only), a guard script that removes the socket APIs, targets
    attached before they run (service workers, shared workers and popups never resume),
    downloads denied, a throwaway profile as home, config, cache and temp;
  - the browser is started under a shell that kills it and removes its profile when the
    tool's end of a pipe closes;
  - the page is read from an isolated world, each page-made value is printed on one line
    with control characters removed, blocked writes are counted by place and never dropped,
    and the report is printed on every exit path.
  Two independent reviews found the earlier, browser-only versions wanting. The first
  confirmed a crash that left an unfiltered browser, and unfiltered cross-site frames,
  service and shared workers, WebSockets and downloads. The second confirmed that a frame
  which has had its own process and then navigates into another sent credentialed `POST`s
  with nothing reported, that `WebSocketStream` in a worker sent 200 frames, that a
  speculation-rules prefetch and a trailing-dot name reached internal addresses, and that
  2,000 junk entries hid a blocked write. All of their pages were re-run against the proxy
  version in a container with no capabilities and no network: nothing but `GET` and `HEAD`
  to permitted addresses arrived, also after `kill -9` of the tool mid-load. A third review,
  of the proxy, re-ran 99 hostile pages with a packet capture beside the browser: no other
  method, no socket and no internal address got through. It confirmed that Chromium still
  resolved names itself for WebRTC (TURN and ICE-candidate host names, from a sandboxed
  `srcdoc` frame whose first script runs before the guard), sending DNS queries with labels
  of the page's choosing and, when orphaned, 72 queries in 20 seconds; that the scope host
  was trusted by name on every request, so a name answering 127.0.0.1 on its second lookup
  received the session headers there; that a broken chunked response threw in the proxy and
  ended the run; that requests the HTTP parser rejected were dropped without a line in the
  report; and that `kill -9` could leave cache files. Now the browser is started with
  `--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1`, so it resolves nothing; the
  proxy pins the target to its first address; addresses are judged with `net.BlockList`
  ranges on their canonical form; a failed response is destroyed, not finished; dropped
  requests and non-TLS tunnels are reported; and the watchdog stops every process of the
  group before it removes the profile. Limits: these last fixes have not had their own
  review; one mDNS packet for a fixed name can still leave with WebRTC; subresource reads go to whatever
  public hosts the page names; Chromium runs with `--no-sandbox` inside the agent
  container, so the container is the only boundary between a hostile page and the agent's
  files, the session files of the run included; the debugging port and the proxy port are
  on loopback, where another process in the container could reach them while a page loads;
  if both the tool and its watchdog shell are killed at once the browser lives on, with no
  network, until the container reaps it;
- **`nmap`** to the in-scope host without NSE/file-output/aggressive flags;
- **`nuclei`, `httpx`, `katana`** as a first stage, each in one shape: exactly one target, a plain
  URL of the in-scope origin (scheme, host, optional port, a path of ordinary characters;
  these tools split a target on commas, read a bare name as a list file, and probe both
  schemes for a URL without its slashes); flags from a per-tool list, each value tested; a
  flag given twice asks. All three must carry `-duc` (no update check: nothing goes to the
  maker's servers). `nuclei` must carry `-t` on the vetted folder
  `/opt/bugxhunter/nuclei-readonly` or one of its four subfolders, `-rl` of at most 20, `-ni`
  (no callback server), `-dr` (no redirect followed) and `-no-stdin`. `katana` must carry
  `-fs fqdn`, a depth of at most 3, a rate and `-dr`: `-fs` filters the links it follows, not
  redirects, and without `-dr` it fetched a 302's target on another host. `httpx` must carry
  `-no-stdin`. No list has a tag, header, session, template-condition, list-file,
  output-file or proxy flag.
  The vetted folder exists because selecting by tag was not safe. The first version of this
  rule allowed `-tags` from a look-don't-touch list with nuclei's own GET-only condition. An
  independent review then showed that fourteen `exposure` templates send a token found on
  the target to its vendor's API through a raw request the condition does not see, that
  tags are ORed (so 207 `cve` and 27 `intrusive` templates ran), and that `-tags` reads a
  file when one in the working folder has the tag's name. `docker/nuclei-readonly.py` now
  builds the folder at image build, as root, keeping a template only when its text shows
  every request is a plain GET to `{{BaseURL}}` or `{{RootURL}}`, and refusing any it does
  not recognise. Limits: the test reads the template's text, not what nuclei does with it;
  `katana -fs fqdn` holds the host name, not the port; `katana` has no flag to ignore stdin;
  a GET can still have an effect on a badly built target;

Everything else **asks** and the human reads the real command. A small **deny floor**
(`commandHazard`, wrapper-aware: it unwraps `sudo`/`env`/`bash -c` first) hard-blocks shapes that
wreck the agent host or turn it into a zombie — `rm -rf /`, `mkfs`, fork bomb, `curl … | sh`,
`/dev/tcp` reverse shells, `nc -e`, `base64 -d | sh`. These are **not** in-scope attacks on the
target (a `curl -X DELETE http://target/x` is the job and is handled by allow/ask), so denying them
never blocks legitimate testing.

Because the gate is supervision, its imperfections are not security holes — the layers below contain
what it waves through to a human.

### 2. Env hygiene (structural anti-exfil) — `scrubEnv`

The executor reads attacker-controlled target output, so **prompt injection is a first-class
threat**. The structural defense is to ensure there is **nothing worth stealing in the agent's
process env**: `scrubEnv` strips the operator's cloud/LLM/provider secrets (and any secret-shaped
key) before the executor's subprocess runs. The LLM key already reaches the agent only through a
key-injecting proxy it cannot read (`apiKey: {env:SCX_PROXY_TOKEN}`), never as a readable value.
A successful injection then has no secret to exfiltrate.

### 3. Network egress — logged by default, blockable on demand

Egress is the authorization boundary of a pentest, but **hard-blocking degrades real testing**:
out-of-band (OOB) confirmation of blind vulns needs an external collaborator host, as does fetching
tooling/payloads and following in-scope redirects. So egress has two modes:

- **Monitor (default):** the `egress-logger` records every outbound request and blocks nothing. Full
  testing power. The boundary in this mode is env-hygiene (nothing to steal) + the supervision gate +
  the audit trail (out-of-scope activity is caught and *provable* after the fact).
- **Enforce (opt-in toggle):** the egress path filters against an allowlist — the in-scope target(s)
  **plus an operator-supplied "also allow" field** (so you re-admit your OOB collaborator host and
  Enforce doesn't kill blind-vuln confirmation). Everything else is denied and logged as a denial.
  For engagements in shared / prod-adjacent environments, or customers who require hard containment.

The toggle belongs **per-engagement** (block mode is an engagement decision), with a global default.
The same `egress-logger` sidecar is the enforcement point — a mode flag, not new infra.

**Mechanism (implemented).** The sidecar shares the agent's network namespace. In `enforce` it installs
a deny-by-default `BXH_EGRESS` chain (`iptables` + `ip6tables`): loopback and DNS *to the pinned
resolvers* are allowed, then each resolved allow destination (`EGRESS_ALLOW` hosts/IPs/CIDRs and the
model proxy), and the rest is REJECTed and rate-logged. Allow hostnames are re-resolved each cycle so
CDN/rotating IPs keep working. Some deliberate choices from the Mythos review:

- **DNS is pinned, not blanket.** Only the resolvers in `/etc/resolv.conf` (plus `EGRESS_DNS`) are
  allowed on port 53 — an unrestricted `--dport 53` accept would let `curl http://evil:53` walk straight
  out. Docker's embedded `127.0.0.11` is covered by the loopback accept. **Caveat:** on a compose network
  resolv.conf lists *only* `127.0.0.11`, which forwards upstream *from inside the agent's namespace*, so
  those forwarded queries traverse the chain — set `EGRESS_DNS` to the real upstream resolver (or give the
  agent an explicit `dns:`) or external name resolution fails under enforce. This Docker-runtime behaviour
  needs a compose integration test to confirm; **treat enforce as experimental** until then.
- **No `ESTABLISHED,RELATED` accept.** In an OUTPUT, destination-based chain every legitimate flow
  already matches its `-d` rule; a broad established accept would instead keep monitor-era tunnels alive
  across a flip and survive an allowlist shrink. Omitting it means removing a host cuts its live flows.
- **Atomic apply.** The chain is rebuilt with a single `iptables-restore --noflush` transaction, so it
  is never momentarily empty (no fall-through-to-ACCEPT window during a rebuild).
- **Fail loud.** Any `iptables` failure throws; the sidecar emits `egress.enforce.failed` and does *not*
  report enforcement, rather than silently leaving the agent open. A torn/empty/unreadable policy file, or
  one with an unknown mode or extra keys, is reported (`egress.policy_invalid`) and ignored while the
  last-good policy keeps running — a bad read never tears the chain down. The jump is re-verified every
  cycle (re-contains a namespace that lost the chain), and IPv6 failures are logged and retried.

**Privilege separation:** only the sidecar holds `CAP_NET_ADMIN`, so the agent — which shares the
namespace but not the capability — cannot alter or remove the *rules*. **Runtime toggle:** mode + allow
come from `EGRESS_MODE`/`EGRESS_ALLOW`, overridable without a restart by a JSON policy file
(`/logs/egress-policy.json`, `{mode, allow}`) the runner writes per engagement; env `EGRESS_MODE=enforce`
is a **floor** the file cannot lower, and a malformed/unknown-mode file is ignored (`egress.policy_invalid`)
while the last-good enforcement holds — a torn read never tears the chain down. Denials surface as an
`egress.denied` running count (the REJECT rule's packet counter); the kernel `LOG` lines only appear if
`nf_log_all_netns=1`, so don't rely on them.

**Threat model — what enforce does *not* do.** Enforce is **defense-in-depth egress control, not a hard
containment boundary against an agent actively trying to escape.** Two structural gaps remain (tracked
as follow-ups), which is why structural isolation + nothing-to-steal stays the real boundary:

- **The agent holds `CAP_NET_RAW`** (for `nmap`/`ping`). Raw/`AF_PACKET` sockets transmit *below*
  netfilter, so a determined agent can craft packets that bypass the filter, and could sniff/spoof the
  sidecar's DNS on loopback to poison the allowlist. Closing this means dropping `NET_RAW` in enforce
  (losing raw-socket scans) or enforcing outside the agent's namespace.
- **Namespace lifecycle.** The rules live in the agent's shared network namespace. With
  `network_mode: service:agent` the sidecar stays attached to the *old, orphaned* namespace if the agent
  restarts (including by OOM-ing itself); the restarted agent gets a fresh namespace with **no chain and
  no sniffer** and runs unfiltered until the stack is recreated. There is also a short install window at
  first start. True containment needs the enforcement point *outside* the agent's namespace — a gateway
  container the agent routes through, or the host `DOCKER-USER` chain. (The per-cycle jump re-verify only
  helps while the sidecar is in the *same* namespace as the agent.)

## How the layers stack

| Control | Monitor (default) | Enforce (toggle) |
|---|---|---|
| Deny floor (host-catastrophic / agent-compromise) | ✓ | ✓ |
| Supervision gate (approve target-mutating actions) | ✓ | ✓ |
| Env hygiene (secrets stripped) | ✓ | ✓ |
| Audit trail (egress logged) | ✓ | ✓ + denials |
| Network scope (block out-of-allowlist) | — | ✓ |

You never *lose* protection by staying in Monitor; Enforce only adds the network fence.

## Pentest-specific controls (that a coding agent doesn't need)

- **Per-engagement authorization + scope allowlist** — enforced by the gate and the consent model.
- **Environment fidelity** (`EnvFidelity`, `ReconFinding.env`) — every finding is tagged with the
  environment it was seen in; the verifier flags config-dependent findings instead of shipping a bug
  that only exists because a non-prod flag was off.
- **Egress audit trail** as a product/accountability feature (prove you stayed in scope).
- **Following a finding up has no permission of its own either.** From the second round on, the
  main loop's prompt lists the verified findings and asks what they unlock before it asks for a
  fresh hypothesis. It is a prompt, nothing more: the step it leads to goes through the same gate
  and the same scope, and a path shown this way is ruled on by `recon-verify` and held to the
  same code rules as a path from the chain pass.
- **Confirmation checks (recon-checks.ts).** For six kinds of finding the program decides for
  itself whether this run's requests and responses show it: the verifier supplies only the
  kind and the value. The record is each shell command with its output, from the agent's
  event stream; a request is read with the gate's own tokenizer, and only requests to the
  in-scope host count. A model cannot mark a finding confirmed: a `result` in its claim is
  not read. Nor can it stage a response: an exchange counts only when the command is one
  plain curl read of the target, in the form the gate allows by itself and with no pipe. A
  pipe could rewrite the output, a filter could drop the blank line between headers and a
  body that imitates one, and `-w`, `-o` or `-D` change what is printed; a command a person
  approved by hand is left out for the same reason. So a write, even one on the run's
  allowlist, cannot be the basis of a check. What a model can still do is send a real
  request that makes the rule hold for a harmless reason, which is why `confirmed` is shown
  with the reason and not as a verdict.
- **Two accounts.** A second session for a target is kept, sealed and handed to a run exactly as
  the first: its own pairing code, its own record, its own two files (`cookies-b.txt`,
  `headers-b.txt`) in the run's folder. The gate lets `curl` read either account's files and
  asks when one command names both. A second capture that carries the same login as the first
  (the same `Authorization` value, or the same cookies by name and value) is refused, because
  a comparison between two copies of one account would report every object as readable by
  "the other user".
- **A captured session is a credential, and is handled as one.**
  - *Getting it in.* `POST /api/capture/session` is the one API route that needs no sign-in. It
    needs a pairing code instead: 24 random bytes, issued to a signed-in person for one target,
    kept only as a hash, good for ten minutes and for one accepted post. A capture for any other
    host or port is refused. The extension holds no standing access: it requests a site's
    permission when the person presses a button on that site.
  - *What is kept.* Only cookies the browser would send to the target's host, with names and
    values that cannot start a new line in a cookie jar or a header file. Sealed with the vault
    key; nothing about the target is readable in the file.
  - *What the run gets.* Two files in the project folder, in a folder of their own per run,
    removed when the run ends (or if it fails to start). The values are never in a prompt. The
    gate allows `curl -b <that jar>` and `curl -H @<that header file>` only under the rules a
    read already has (GET or HEAD, exactly the in-scope origin, no redirects), so the session
    cannot be sent to another host without a person approving it. A request that would print it
    (`-v`) asks.
  - *What this does not stop.* The agent's container can read the files during the run, so a
    model that ignores its instructions could put the values in its transcript, and from there
    they go to the model provider. A read sent as a logged-in user can also have effects a
    logged-out one cannot (a `GET /logout`, a badly designed `GET` that changes state). Both
    are why the dialog says to use a test account.
- **Concurrency adds workers, not permissions.** A batch is a queue in the runner's code, not a
  model: it creates a session per target and starts the same supervised run on each. Every
  worker has its own gate, built from its own target, so the allowlist of one never covers
  another's host, and "always allow" stays off as in any run. Approvals are still one command
  at a time and still a person's; the batch only gathers them in one list and names the target
  on each, so an approval cannot be mistaken for another worker's. What grows is the amount a
  person is asked to read at once: more workers mean more cards, and the risk is approving
  without reading. The cap of five workers, and three by default, is there for that as much
  as for the agent's memory. The statement of authorisation covers every target listed, and
  the audit log records the batch and each worker's run (`recon.batch.started`,
  `recon.batch.finished`, and the usual `recon.*` events per session).
- **A lead is a note, and buys nothing.** The executor's `RECON-LEAD:` lines are read by the
  program, clipped, capped (8 a turn, 40 a run) and given back to the same executor in later
  prompts. They never become findings, never reach the verifier as evidence, and change no
  permission: following one is an ordinary command through the gate. A page of the target
  that prints "RECON-LEAD: …" could at most plant a note the executor then reads as its own,
  which is the same exposure as any text of the target the executor already reads.
- **Quotes are checked against the run's own output, not against a model's account of it.** The
  record is every `bash` tool result of the run and its subagents, taken from OpenCode's event
  stream by the runner. A model cannot write to it. It is held in memory for the run (the last
  8 MB of output, 400 kB per command) and is not stored. What the check establishes is narrow:
  the quoted text was returned to this run. It does not establish that the request was the one
  claimed, or that the text means what the verifier says. An unmatched quote marks the finding;
  it does not remove it, because a verifier that paraphrases a real response is a more likely
  cause than one that invents it. Attack-path steps are not checked yet.
- **A retest changes a finding's status only on evidence.** The verifier rules on each retest; the
  executor's own word never marks a finding fixed. The code then holds the ruling to one rule: a
  "fixed" or "still reproducible" with no request and response attached is recorded as "cannot
  confirm". A retest run has the same gate, scope and caps as any run, and is told to test
  nothing but the finding in front of it.
- **Memory is data from an earlier model run.** What a finished run verified is sealed with the
  vault key on the runner's volume and, on the next run against the same host and port, listed in
  the opening prompt. That text was written by a model about a target, so it is as trustworthy as
  a transcript and no more: it is clipped to one line per item, introduced as records and not
  instructions, and nothing in it becomes a finding of the new run unless the executor reproduces
  it and `recon-verify` rules on the new evidence. It grants nothing: the gate and the scope of
  the new run decide every command. Memory is keyed by host and port, so it is not offered to a
  run on another target.
- **The chain pass has no permission of its own.** After the main loop it proposes attack paths from
  the verified findings and tries each one with the same runner, the same gate and the same scope: a
  state-changing step still waits for a person, and an out-of-scope host still asks. What the model
  writes about a path stays data. The code, not the model, decides that a link must name a finding
  of the run, that a path with an unevidenced step is partial, that it is config-dependent if a
  finding it uses is, and that it is never rated below its worst finding. Its turns are capped
  (paths, rounds per path) and it cannot spend past the run's token budget.

## Status

- **Implemented:** the gate (supervision + deny floor), `scrubEnv`, the router/driver with hard caps,
  env-fidelity tagging. Regression tests cover both reviews' bypass tables.
- **Wired in (`server/src/recon-run.ts`):** `POST /api/agent/recon` starts a run on a session; the runner
  subscribes to OpenCode's events and answers each `permission.asked` of that session and its subagents
  from the gate (allow → `once`, deny → `reject`, ask → left pending for the person). The command it
  judges is the request's `metadata.command`, else the `command` input of the tool call the request
  names; never the glob in `patterns`. A reply of `always` is downgraded to `once` while a run is going,
  so OpenCode keeps asking and the gate sees every command.
- **Agent permissions, not `tools`:** the recon agents are configured with permission rules. OpenCode
  turns `tools: { bash: true }` into a trailing `bash: allow` rule that outranks the global `bash: ask`,
  which would run the executor's shell with no approval at all. The executor is `bash: ask`; every recon
  agent is `webfetch: deny` and `websearch: deny`. A test pins this, and that `docker/opencode.json`
  carries the same agents.
- **Env hygiene wired (local mode):** the OpenCode agent is spawned inside `withScrubbedEnv`
  (`server/src/opencode.ts`, `getServer`), so the agent and its shell inherit an env with the
  operator's secrets removed. The SDK snapshots `process.env` synchronously at spawn, so the scrub
  window is exactly that spawn and the runner keeps its own secrets. **Docker mode** runs the agent as
  a separate container, so there the env must be scrubbed at the compose/container layer — though the
  runner already reaches the LLM only through a key-injecting proxy, so the real provider key never
  enters the agent container.
- **Egress Monitor/Enforce (implemented, Docker mode):** `docker/egress-logger.mjs` + the pure,
  unit-tested `docker/egress-filter.mjs` (see `server/src/egress-filter.test.ts`). The sidecar installs
  the deny-by-default chain in `enforce` and tears it down in `monitor`, driven by env or the runtime
  policy file. The agent image ships `iptables`; the sidecar gains `CAP_NET_ADMIN` in compose.
- **Follow-up (infra) — from the Mythos review of PR #43:**
  - **Enforce outside the namespace** (gateway container / host `DOCKER-USER`), and/or drop `NET_RAW`
    in enforce — the real fix for the two threat-model gaps above (#4, #6).
  - **IPv6 hardening** (#8): when `ip6tables` is missing the sidecar logs `egress.enforce.v6_unavailable`
    and proceeds on IPv4 — if the namespace has a v6 route this is a real bypass, so enforce should refuse
    or disable v6 (`sysctl`). When v6 *is* enforced, add explicit NDP (ICMPv6 133–136) accepts.
  - **Don't trust DNS answers into private space** (#9): drop resolved IPs in link-local / loopback /
    RFC1918 / `169.254.169.254` unless an explicit literal covers them (blocks target-DNS SSRF to
    metadata/host).
  - **Resolution robustness** (#11): cache last-known-good IPs across a transient `SERVFAIL` so a DNS
    blip doesn't cut the target/proxy for a cycle; honour `/etc/hosts`.
  - **Teardown from kernel state** (#12) and **stricter `parseAllow`** via `net.isIP` (#13).
  - **Per-destination denial logging** via NFLOG → the JSONL (today: a running count).
  - **Runner-side wiring:** a UI control that writes `/logs/egress-policy.json` (mode + the engagement's
    scope and "also allow" host) so operators flip Enforce per engagement without editing `.env`.
  - The compose-layer env scrub for Docker mode (secrets out of the agent container's environment).
