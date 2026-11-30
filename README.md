# BugXHunter

[![CI](https://github.com/cintelis/bugxhunter-runner/actions/workflows/ci.yml/badge.svg)](https://github.com/cintelis/bugxhunter-runner/actions/workflows/ci.yml)
[![CodeQL](https://github.com/cintelis/bugxhunter-runner/actions/workflows/codeql.yml/badge.svg)](https://github.com/cintelis/bugxhunter-runner/actions/workflows/codeql.yml)
[![Built with Claude Code](https://img.shields.io/badge/built_with-Claude_Code-0a0e14?logo=anthropic&logoColor=00e5ff)](https://claude.com/claude-code)
[![Reviewed by Claude Mythos 5.2](https://img.shields.io/badge/reviewed_by-Claude_Mythos_5.2-0a0e14?logo=anthropic&logoColor=faf9f5)](https://www.anthropic.com/claude/mythos)

The [BugXHunter](https://bugxhunter.com) security-testing agent runner: a web UI for the
[OpenCode](https://opencode.ai) coding agent, on the model you choose. The default is the
open-weight GLM-5.3 through [SCX.ai](https://platform.scx.ai); Claude through the Anthropic API,
OpenRouter and Amazon Bedrock models work too, and the Playground adds NVIDIA's. It runs on your own machine, with the
agent in a sandboxed container if you use the Docker install, and your keys in an encrypted
vault.

The UI follows bugxhunter.com's design system — a macOS-style terminal window, the red-team
palette (GitHub-dark surfaces with red, amber, cyan and green accents) and Fira Code throughout.
Started from the `sovgov-poc` chatbot designer.

It has three parts:

- **Runner** — point it at a project folder and drive OpenCode's `build` (edits + shell) or
  `plan` (read-only) agent. Every file edit and shell command waits for your approval.
  Markdown replies, collapsible tool calls and reasoning, per-turn token counts, and a
  **Changes** view of what the agent edited (git repos only — OpenCode tracks changes via git).
- **[Supervised recon](#supervised-recon)** — in the Runner, a test of a target you are
  authorised to test, driven round after round by the runner's code:
  - Read-only requests to the target run on their own; everything else waits for you.
  - A separate verifier rules on every finding, and its quotes are checked against what the
    target really returned.
  - Findings are followed up and combined into **attack paths**, shown end to end.
  - Finished runs are **remembered** per target, encrypted: the next run starts from them, and
    a **retest** says what has been fixed.
  - A browser extension captures a session you logged in with, so a run can test **behind a
    login**, 2FA included.
  - **Concurrency mode** tests several targets at once, one worker each, with one list of
    approvals.
- **Playground** — chat with any SCX, Anthropic (Claude), NVIDIA, OpenRouter or Amazon Bedrock model directly (no agent), with
  tool-calling, JSON mode, an embeddings-backed knowledge base and browser voice. Also:
  - **Security presets** (code review, threat modelling, AI system review, pentest planning,
    diagram review, diagram drawing, tabletop exercises, CTF coaching, phishing, log triage,
    vulnerability explaining) and **compare mode** (2–3 models side by side, with speed and tokens).
    Every preset, the canvas and the agent work from one catalogue (`web/src/intel`): OWASP Top
    10:2025, API Security Top 10:2023, Top 10 for LLM Applications 2025, Top 10 for Agentic
    Applications 2026, Mobile Top 10 2024, ASVS 5.0, WSTG 4.2, STRIDE, and MITRE ATLAS tactics,
    techniques and mitigations for attacks on AI systems, so findings cite the same ids everywhere.
  - **Flag highlighting** for CTFs and labs: anything matching the flag format (a regular expression
    in the sidebar, default `flag{...}` and the like) is marked in replies and tool output, in both modes.
  - **Images** for vision models, and **draw.io files** (`.drawio`, compressed or not, and
    `.drawio.svg`) for any model: the file becomes an exact text outline of its zones, boxes,
    legend colours and arrows, so labels are never misread.
  - **Text files** (`.md`, `.markdown`, `.txt`) for any model, in chat, compare mode and the
    canvas: a design note, a written description of a system or a log excerpt is read in the
    browser and sent in full. Up to 5 files of 512 KB each per message.
  - **Diagrams in replies**: a model writes a ```` ```drawio ```` spec and the app draws it as an
    editable `.drawio.svg` ([drawgen](https://github.com/cintelis/drawio-tools)), checks it, and
    can send the problems back for a fix.
  - **Threat-model canvas**: build a model from a diagram or description, track findings,
    scope and coverage, zoom and pan, export JSON, `findings.md`, SVG or draw.io.
  - **Saved sessions**: chats and canvases are sealed with the vault key on the runner
    (Docker: the `runner-data` volume), never in browser storage.
  - Retired NVIDIA models (their endpoints answer 404) are found and hidden automatically.

## Contents

- Getting it running: [Install](#install) · [Run from source](#run-from-source) ·
  [Docker](#docker-sandboxed-agent--login) · [Key vault](#key-vault)
- Models: [OpenRouter](#other-models-via-openrouter) · [Amazon Bedrock](#glm-53-on-amazon-bedrock) ·
  [Claude](#claude-via-the-anthropic-api)
- Testing: [GitHub repositories](#github-repositories) ·
  [Security-testing tools](#security-testing-tools-authorised-use-only) ·
  [Supervised recon](#supervised-recon) · [Sigilant](#through-sigilant-governed-runs)
- Reference: [Configuration](#configuration-environment-variables) · [Releases](#releases) ·
  [Development](#development) · [Releasing](#releasing) · [Layout](#layout)

## Screenshots

The agent working in a project — live tool calls, reasoning, and a markdown summary:

![BugXHunter — the agent reading a project and summarising it](docs/images/runner.jpg)

Point it at any folder; resume past sessions; approve edits and commands as they happen. The key
vault's state and lock live in the sidebar footer:

![BugXHunter — Runner landing view](docs/images/landing.jpg)

Playground — compare models side by side, with full generation controls:

![BugXHunter — Playground](docs/images/playground.jpg)

## Install

The quickest way, with Node 22+ installed, is the npm package (OpenCode comes with it):

```bash
npx bugxhunter            # runs the agent on this machine; UI opens at http://localhost:8790
npx bugxhunter docker     # the sandboxed stack instead (needs Docker Desktop): pulls the signed
                          # images for this version into ~/.config/bugxhunter/docker and starts them
```

`npm i -g bugxhunter` makes it a plain `bugxhunter` command; `bugxhunter --help` lists the
options (`--port`, `--dir`, `--no-open`; `docker --slim|--full`, `docker down|logs|ps`,
`docker export <path> [dest]`; `vault reset`). The current
folder becomes the default project. Then, in the sidebar: set up the [vault](#key-vault) with a
passkey, add a model key (an SCX.ai key as `SCX_API` for the default models; an Anthropic,
OpenRouter or Bedrock key works too), and [connect GitHub](#github-repositories-read-only).
The package is published by the release workflow with npm provenance: `npm audit signatures`
confirms it was built from this repository.

## Requirements (from source)

- Node 22+
- OpenCode on `PATH`: `npm install` here provides it, or `npm i -g opencode-ai`
- A model key. For the default models, an SCX.ai key: in the [vault](#key-vault) (preferred),
  else `opencode auth login` (choose **Other**, provider id `scx`) or `SCX_API` in a `.env`
  here. For Claude, OpenRouter or Bedrock models instead, see their sections below.

## Run from source

```bash
npm install
npm run dev          # backend :8790 + web :5190, with hot reload
npm start            # or: the compiled app, the same way `npx bugxhunter` runs it (npm run build first)
```

Open **http://localhost:5190** (dev) or **http://localhost:8790** (`npm start`).

The backend starts its own OpenCode server on `127.0.0.1:8791` (it stops a stale one left on
that port by a previous run). Everything listens on localhost only. There are no passwords:
until you set up the [vault](#key-vault) the app is open, and from then on you sign in with the
vault's passkey.

## Docker (sandboxed agent + login)

`npx bugxhunter docker` does all of this (any OS). By hand, from a checkout:

```powershell
powershell -File docker/setup.ps1     # once: writes .env — the secrets the two containers share
docker compose up -d --build          # build locally, or `docker compose pull && docker compose up -d`
                                      # for the published images (set BXH_VERSION in .env to pin a signed release)
```

The images are multi-arch (linux/amd64 and linux/arm64, so Apple Silicon and Graviton run them
natively) with zstd-compressed layers (Docker 23+). The agent image comes in two flavours: the
default carries the scan toolchain (nuclei, nmap, httpx, katana, ffuf, gitleaks, testssl and
wordlists) and a headless browser; **`-slim`** leaves all of it out for code review only, about a third of
the size (`npx bugxhunter docker --slim`, or `BXH_AGENT_FLAVOR=-slim` in `.env`). Open
**http://localhost:8790** and set up the [vault](#key-vault) in the sidebar: it seals your SCX
key and turns on passkey sign-in. (`setup.ps1 -CopyScxKey` copies
the key into `.env` instead, in the clear.)

Three containers (plus the egress logger):

| Container | Holds | Network |
|---|---|---|
| `runner` | Web UI, login, SCX key, `/scx/v1` key proxy | shared bridge, published on 127.0.0.1 |
| `agent` | OpenCode, the agent's shell + scan tools, `/workspace` volume | shared bridge — **direct internet** |
| `render` | drawgen: model-written diagram specs → `.drawio.svg`, and `.drawio` files → outlines | internal network shared only with `runner` — **no internet** |

- Model output and uploaded diagram files are parsed in `render`, not in the `runner` that holds
  the keys: no volumes, no secrets, read-only, non-root, 512 MB and 1 CPU, each job in its own
  process with a 10 s limit. drawgen is installed from a release wheel pinned by SHA-256.

- The agent's model calls go to `runner`'s proxy with a proxy token; the proxy swaps in the real
  key and only allows `/chat/completions` and `/models`. **The SCX key never enters the agent
  container** — this holds even though the agent has direct internet.
- Projects live in the `workspace` Docker volume (`/workspace`, a git repo so Changes work). No
  host folders are mounted.
- **Workspaces and files in the UI**: the sidebar's **workspaces** button lists the folders under
  `/workspace` (locally `~/bugxhunter/repos`, or `OPEN_RUNNER_WORKSPACE`), including GitHub
  clones, and creates a new one (an empty git repository) or deletes one. A delete asks for the
  name typed back, the open project can't be deleted, and only a listed workspace can be. The
  **files** button browses the open project: click a file to download it, and upload with the
  button or by dropping files on the list (up to 200 MB each). An upload never replaces a file;
  a clash is saved as `name-1.ext`.
- From the command line, copy a repo in as a snapshot, and results back out:

  ```powershell
  powershell -File docker/copy-in.ps1 C:\code\my-repo          # -> /workspace/my-repo (skips node_modules, .env, …)
  powershell -File docker/copy-out.ps1 my-repo C:\temp\my-repo-out
  ```

  (Plain `docker compose cp` also copies in, but leaves files owned by root, so neither the agent nor uploads can
  write there. To fix a folder copied that way: `docker run --rm -u root -v bugxhunter_workspace:/workspace
  --entrypoint chown ghcr.io/cintelis/bugxhunter-agent -R node:node /workspace/<folder>`.)
- **Getting files out**: `/workspace` is a Docker volume, so there is no host folder to open. Any
  file path the agent prints under the project (for example "Saved as
  `/workspace/acme/app/analysis.md`") is a download link in the UI, served only for files inside
  the project folder. From a terminal, `npx bugxhunter@latest docker export acme/app/analysis.md`
  (or an absolute `/workspace/...` path; optional destination as the second argument) copies a file
  or folder out.
- **The agent has direct internet** so scan tools run at full speed (`nmap`/`ping`/raw DNS work
  via `NET_RAW`). Outbound connections are logged, not restricted — **only point the agent at targets you are authorised to test, and run this on a
  trusted machine/VM.**
- Both containers run as non-root with `no-new-privileges`; the agent drops all capabilities except
  `NET_RAW` and is limited to 2 CPUs, 4 GB RAM, 512 processes. Shell commands and file edits are
  approved in the UI — that, plus the container/VM boundary and the isolated SCX key, is what
  contains the agent.
- **Logs** (the audit log of prompts, tool calls and approvals, plus the egress log of hosts the
  agent connected to) live in the `logs` volume, which the agent container can't see. Read them with
  `docker compose cp runner:/logs ./logs`.
- Port 8790 is published on localhost only. Put TLS (a reverse proxy) in front and set
  `COOKIE_SECURE=1`, `TRUST_PROXY=1` and `ALLOWED_HOSTS=<your domain>` before exposing it to anyone else.

## Key vault

The SCX key (and any other secret the agent needs) lives in a vault that is **sealed at rest**: on
disk there is only ciphertext and wrapped keys, so a copied `.env`, volume or container yields
nothing. Set it up from the sidebar after the first start; it takes a minute:

1. **Passkey** — Windows Hello, Touch ID, Android, or a security key. One touch unlocks the vault
   and signs you in; the authenticator's own biometric or PIN is the second factor. It derives a
   secret (WebAuthn PRF) that never leaves the device. Chrome, Edge and Safari 18+; Firefox can't
   do this yet. Open the app as `http://localhost:…`, not by IP.
2. **Recovery code** — shown once, stored nowhere. Keep it offline. It opens the vault if the
   passkey is lost.
3. **Backup passphrase** (optional) — a way in on a device without the passkey.

The decryption key lives only in the backend's memory, so after every restart, and after
**2 hours without activity** (`OPEN_RUNNER_VAULT_IDLE_MINUTES`), someone has to unlock it before the
agent can call a model. **Ctrl+Shift+L** locks it at once. The crypto is symmetric only
(AES-256-GCM, HKDF-SHA-256, PBKDF2-SHA-256), which keeps it out of reach of a quantum attacker;
see [SECURITY.md](SECURITY.md#the-key-vault).

While the vault is locked, model calls fail with a clear "vault is sealed" message. Without a vault
the app takes the key from a key file (`SCX_API_FILE`), else falls back to `SCX_API` in `.env` or
OpenCode's `auth.json`, in the clear. A key file is for a runner nobody unlocks, such as one behind
Sigilant: mount it as a secret; it is re-read on every call, so replacing it rotates the key, and if
it cannot be read the call fails rather than falling back to a key in the clear.

**Sign-in is the same passkey.** Once a vault exists the API needs a session, and the ways in are
a WebAuthn assertion with one of the vault's passkeys (verified server-side), the backup
passphrase, or the recovery code. One touch at the sign-in screen signs in and unlocks the vault.
Keep two passkeys on different devices (keys dialog → add passkey). Lost every factor? Someone with
access to the server's files runs `npm run vault:reset` (Docker: `docker compose exec runner rm
/data/vault.json`): the vault and its secrets are gone and the app reopens for a fresh setup.
Nothing on the network can do that, which is what keeps the lock meaningful.

## Other models via OpenRouter

SCX.ai is the default provider. To use anything from [OpenRouter's catalogue](https://openrouter.ai/models)
as well:

1. Add your OpenRouter key to the vault as `OPENROUTER_API_KEY` (keys dialog in the sidebar). The
   **Playground** then lists OpenRouter's models under their own heading, addressed as
   `openrouter/<id>`.
2. For the **agent**, list the ids it may use in `OPENROUTER_MODELS` (comma-separated, e.g.
   `anthropic/claude-sonnet-4.5,openai/gpt-6.1-sol`), in `.env`. Only those appear in the Runner's model
   picker, as `openrouter/…`. In Docker, both containers read the same variable.

The agent never holds the key: its calls go to the runner's `/openrouter/v1` proxy with the proxy
token, exactly like SCX, in both local and Docker modes. Pricing is OpenRouter's; the Playground
shows each model's per-token rates.

## GLM 5.3 on Amazon Bedrock

The runner can call models on [Amazon Bedrock](https://aws.amazon.com/bedrock/) directly, in your
own AWS account: GLM 5.3 by default, through Bedrock's OpenAI-compatible endpoint
(`bedrock-runtime.<region>.amazonaws.com/openai/v1`). The **Playground** lists them under an
**Amazon Bedrock** heading as `bedrock/<id>`; the **agent** gets them as `bedrock/<id>` too.

Set the region with `BEDROCK_REGION` (else `AWS_REGION`), then sign in one of these ways. The first
that is set up is used, and a Bedrock API key wins over all of them:

| Sign-in | Set | Use it when |
|---|---|---|
| **OIDC role** (web identity) | `AWS_ROLE_ARN` and `AWS_WEB_IDENTITY_TOKEN_FILE` | The runner runs where an identity provider issues it a token: GitHub Actions, Kubernetes (EKS IRSA), another OIDC issuer the role trusts. Nothing long-lived exists: the runner trades the token for role credentials through STS and renews them itself |
| **AWS profile** | `BEDROCK_AWS_PROFILE` (else `AWS_PROFILE`) | The runner is on your own machine. An IAM Identity Center (SSO) profile gives short-lived credentials that `aws sso login` renews; a profile with `role_arn` narrows them to a role that may only invoke the model |
| **The compute's role** | nothing on ECS; `BEDROCK_AUTH=aws` on EC2 or with a default profile | The runner is deployed in AWS: a task role, pod identity or instance profile |
| **Access keys** | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` (and `AWS_SESSION_TOKEN`) | Temporary keys pasted for a session. Avoid an IAM user's long-lived keys |
| **Bedrock API key** | vault item `AWS_BEARER_TOKEN_BEDROCK` (keys dialog), or `AWS_BEARER_TOKEN_BEDROCK_FILE` | You cannot give the runner an AWS identity. Sealed in the vault like the other keys. Short-term keys last 12 hours at most; a long-term key is an IAM user's standing credential, which AWS recommends for exploration only |

**Which to choose:** a role the runner is given beats anything it has to hold. Deployed in AWS, use
the compute's role; in CI or Kubernetes, the OIDC role; on your own machine, an SSO profile. Keep
the API key and access keys for when none of those is possible.

In Docker the profile needs your AWS config: uncomment the `~/.aws` volume on the `runner` service
in `docker-compose.yml` (read-only, and only the runner gets it), set `BEDROCK_AWS_PROFILE` and
`BEDROCK_REGION` in `.env`, and set `BEDROCK_MODELS=global.zai.glm-5.3` so the agent's picker shows
the model. When the SSO session lapses, model calls answer with a 503 that says so: run
`aws sso login` on the host and carry on, no restart needed. On Linux the files under `~/.aws` must
be readable by the container's user (uid 1000).

As with every provider, the agent holds nothing: its calls go to the runner's `/bedrock/v1` proxy
with the proxy token, and the runner signs them (SigV4) or adds the key. AWS credentials are
removed from the runner's environment at start-up, so the agent's shell does not inherit them in
local mode either.

Things to know:

- **Locking the vault stops Bedrock too.** AWS credentials are not vault items, so once a vault
  exists the runner refuses to sign while it is sealed (model calls answer 503) and drops the
  credentials it holds in memory. The first call after an unlock loads them afresh from the
  profile or role. This is a gate in the runner, not encryption: a mounted `~/.aws` stays readable
  to the runner's container, so give it a profile that can do no more than invoke the model.
- **Reasoning effort.** GLM 5.3 on Bedrock reasons at `max` effort unless told otherwise, and
  reasoning counts against the output limit: at a 4,096-token limit a request can spend all of it
  thinking and write nothing (the chat says so when that happens). The Playground's **Reasoning
  effort** setting picks `low`, `medium`, `high`, `xhigh` or `max` per chat.
  `BEDROCK_REASONING_EFFORT` sets the runner's default for every Bedrock call that names none,
  the agent's included.
- **OpenAI's GPT models.** `global.openai.gpt-6.2-astra` and `global.openai.gpt-6-astra` are known
  to the runner: add one to `BEDROCK_MODELS` to use it. They read images, so the threat-model
  canvas can build from a screenshot. They take the output limit as `max_completion_tokens` and
  refuse `stop` and any temperature or top-p but the default, so the runner renames the one and
  drops the others. **They are for the Playground only**: Bedrock's Chat Completions route
  refuses function tools for them (its Responses route takes them, which the runner does not
  speak), so they are left out of the agent's model picker and the Playground sends them no tools.
  They are not open-weight, and cost far more per token than GLM 5.3.
- **Only the models you list.** The agent can call a Bedrock model only if it is in
  `BEDROCK_MODELS`; the proxy answers 403 for any other. The runner's AWS identity can usually
  invoke more than that, and the agent runs untrusted input.
- **GLM 5.3 has no single-region form.** It is called through a cross-region inference profile:
  `global.zai.glm-5.3` from most regions (inference may then run in any commercial AWS region), or
  `us.zai.glm-5.3` from US regions only. Prompts, code and tool output go where the profile sends
  them, so check that against where your engagement's data may be processed.
- **Access is per account.** AWS offers GLM 5.3 to eligible accounts only; one without it answers
  `403 … is not available for this account` even though the model is listed.
- **Other ids.** `BEDROCK_MODELS` takes any model or inference-profile id the endpoint serves,
  including the ARN of your own application inference profile (which puts the spend under that
  profile's cost-allocation tags). Ids the runner has no metadata for get conservative limits.
- **Permissions.** The role needs `bedrock:InvokeModel` and `bedrock:InvokeModelWithResponseStream`
  on the inference profile and on the model behind it, and nothing else. A starting point:

  ```json
  {
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
      "Resource": [
        "arn:aws:bedrock:ap-southeast-2:111122223333:inference-profile/global.zai.glm-5.3",
        "arn:aws:bedrock:*::foundation-model/zai.glm-5.3"
      ]
    }]
  }
  ```

  An API key also needs `bedrock:CallWithBearerToken`, which some organisations deny by policy.

## Claude via the Anthropic API

1. Add your Anthropic key to the vault as `ANTHROPIC_API_KEY` (keys dialog). The **Playground**
   then lists every Claude model the key can use under an **Anthropic** heading, addressed as
   `anthropic/<id>` (for example `anthropic/claude-opus-5-5`).
2. The **agent** gets Claude Opus 5.5, Sonnet 5.5 and Haiku 5.5 in the Runner's model picker.
   Locally, `ANTHROPIC_MODELS` (comma-separated model ids) changes that list; in Docker the list
   is in `docker/opencode.json`.

As with the other providers, the agent never holds the key: OpenCode's own Anthropic client calls
the runner's `/anthropic/v1` proxy with the proxy token, and the runner adds the key.

Things that differ from the OpenAI-style providers:

- **Sampling settings are not sent.** Current Claude models reject temperature and top-p, so the
  Playground's sliders don't apply to them. Forced tool use is sent as "auto" for the same reason.
- **Safety classifiers.** Claude's classifiers can decline some security requests. On models that
  support it, the Playground asks for Anthropic's server-side fallback, so a declined request is
  retried on the model Anthropic recommends for that category. A decline that still stands shows
  as an error naming the category. For authorised security work, Anthropic's
  [Cyber Verification Program](https://support.claude.com/en/articles/14604842-real-time-cyber-safeguards-on-claude-opus-and-sonnet)
  can lift cyber-category declines.
- **Prompt caching** is on, so repeated history in a long chat is billed at the cached rate, and
  chats that share a preset share its cached system prompt. Each reply's token line shows it:
  `9340 in (9000 cached, 300 written)`. Entries last an hour from their last use, so a pause to read a
  long reply does not lose them (`ANTHROPIC_CACHE_TTL=5m` for five minutes, which is cheaper to write:
  1.25 times the input price against 2). Knowledge-base
  passages are sent with the question, not in the system prompt, so they do not reset the cache.
  Changing the system prompt, the tools or JSON mode mid-chat does.

## GitHub repositories

To review a repository, clone it into the workspace from the sidebar (**clone from GitHub** under
the project folder). The first time, click **Connect GitHub**: a short code appears, you enter it
at github.com/login/device, and the runner is signed in. Then **Choose repositories on GitHub**
opens the app's install screen, where you pick which repositories it may read; the list in the
dialog refreshes when you come back. Nothing to register, no token to paste.

The sign-in is to the public **BugXHunter** GitHub App. It reaches only the repositories you
install it on, and you can change that list or revoke the app on GitHub at any time. Its tokens
expire after eight hours and are refreshed by the runner; the pair is sealed in the vault (or,
before a vault exists, kept in memory until the runner restarts). The runner only reads with
them unless you turn on [pull requests](#pull-requests-off-by-default).

A clone lands in `<workspace>/<owner>/<repo>` (Docker: the shared `workspace` volume; locally
`~/bugxhunter/repos`, or `OPEN_RUNNER_WORKSPACE`) and becomes the project folder. Cloning again
fast-forwards it and never resets local edits.

**The runner does the cloning, the agent gets a working copy.** The token is passed to git as a
process-scoped header, so it is in neither the command line nor the clone's `.git/config`. The
agent can read, grep and scan the code (gitleaks over the history included) and edit it locally,
but nothing in the sandbox can fetch, push, open issues or see any other repository. Recon
findings leave through the UI, not through your GitHub account.

A fork that wants its own app registers one (device flow on, installable on any account;
*Contents: read-only*, or *Contents* and *Pull requests: read and write* to offer pull requests)
and sets `GITHUB_CLIENT_ID` and `GITHUB_APP_SLUG`.

### Pull requests (off by default)

The agent can fix code in a clone; a pull request sends the fix back. Turn on **Allow pull
requests** in the GitHub dialog (sidebar → **clone from GitHub**). The runner keeps the switch,
sealed in the vault beside the sign-in (in memory until restart when there is no vault), so it is
not a browser setting. `GITHUB_WRITE=0` in the runner's environment pins it off.

With it on, the **changes** view of a GitHub clone has a **pull request…** button:

1. The runner compares the working copy with GitHub and lists every file that differs, with its
   diff. This is the whole working copy, not only the current session's edits.
2. You untick what should stay behind (scan output, notes), and give a title, a description and
   a new branch name.
3. The runner pushes the ticked files as **one commit on a new branch** and opens the pull
   request (a draft unless you untick that) under your GitHub account.

What it will not do:

- **The agent cannot push.** It has no token and no route to this; only a person at the UI
  starts a pull request.
- **Only a new branch.** The push cannot move a branch that exists, and the default branch is
  refused.
- **Only what you reviewed.** Each file goes back with the id of the content you were shown; a
  file that changed since is refused.
- **Nothing from the clone runs in the runner.** The agent can write anything into the clone,
  including git hooks and `.git/config`, so the runner never runs git inside it: it stages the
  files into a scratch repository of its own. The clone itself is left exactly as it was.

The app needs *Contents* and *Pull requests: read and write* on the repository. If you installed
it before pull requests existed, GitHub asks you (or the organisation's owner) to accept the new
permissions; until then a push is refused and the dialog says so.

## Security-testing tools (authorised use only)

The agent image ships a standard pentest toolchain for **authorised** testing (your own sites,
labs, CTFs). Build with `--build-arg SECTOOLS=0` to leave them out.

- **Vuln / web:** `nuclei` (templates baked in offline), `httpx`, `katana` (SPA/JS crawler),
  `ffuf` (+ SecLists wordlists in `/opt/wordlists`), `testssl`, `curl`, `openssl`, `subfinder`
  (passive).
- **Secrets (local, no network):** `gitleaks` — scan copied-in repos and JS bundles for leaked keys.
- **CTF and forensics (full image):** `file`, `binutils`, `binwalk`, `exiftool`, `exiv2`, `pngcheck`,
  `steghide`, `foremost`, `7z`, `tshark`, `john`, `sqlmap`, `gdb`, `strace` (`ltrace` on amd64), and Python's
  `pwntools`, `pycryptodome`, `z3` and `yara`, for labs and CTFs the user owns or is registered for.
  `--build-arg CTFTOOLS=0` leaves them out; `CTFTOOLS=1` adds them to a slim build. gef, RsaCtfTool,
  Volatility 3, radare2 and rockyou install on demand into `/workspace/.tools` (recipes in
  `docker/agent-AGENTS.md`), and the agent's instructions carry a first-look playbook per category.
- **Rust and Go, when you build them in:** `cargo` (with `clippy`, `rustfmt` and `cargo audit` for
  RustSec advisories) and `go` (with `govulncheck`), to build, test and audit Rust and Go
  repositories. They are no longer in the published images: together about 900 MB, the largest
  part of the old image, and only such an audit uses them. From a checkout,
  `docker compose build --build-arg RUST=1 --build-arg GO=1 agent` builds an agent image with
  both (either argument alone works), and `docker compose up -d` then runs it. An upgrade
  through `npx bugxhunter docker` pulls the published image again, so rebuild after it.
- **Raw-socket:** `nmap`, `ping`, `traceroute`, `dig`/`host` (incl. zone transfer).
- **Not included — LLM red-teaming:** `promptfoo` (~1.4 GB installed) and `garak` (~2 GB with
  CPU-only PyTorch, 5 GB+ if pip is left to pull the CUDA build) would more than double the image,
  so the agent installs them on demand into the persistent `/workspace/.tools` volume. The recipe,
  including pointing them at the runner's model proxy for grading, is in `docker/agent-AGENTS.md`.

All tools run directly against targets. The agent's `AGENTS.md` tells it to confirm authorisation
before scanning and to scan only hosts you name.

**Making scans fast** (they're slow if done naively):
- **Scope nuclei templates** — the biggest lever. `-tags cve,exposure` or `-severity
  critical,high,medium` instead of all ~14k templates. Fingerprint with httpx first and target the
  detected stack.
- **Pre-filter** with katana/httpx and feed only live URLs into nuclei/ffuf.
- **Tune to the target:** `-c 50 -rl 300 -bulk-size 50 -timeout 5` on a tolerant host; *lower* on a
  CDN/WAF target, where aggression trips rate-limits and is slower.
- **Run long scans detached**, writing to `/workspace` (`-o result.txt`), and poll the file so an
  aborted turn doesn't lose progress.

To fence the agent to a specific lab/target range, add firewall rules on the Docker host or the VM
you run this in — Docker's bridge NAT doesn't restrict outbound on its own.

## Supervised recon

The Runner's **recon** button starts a supervised test of a target you are authorised to test.
The agent does the probing; the runner's code decides what runs without you, what waits for you,
and what counts as a finding. The security model is in
[docs/recon-security.md](docs/recon-security.md).

> Memory, retest, the evidence check, leads, logged-in targets and concurrency mode are new.
> They are covered by tests against scripted agents and have had little use against real
> targets and models yet: expect rough edges, and read a finding's reproduction before you
> rely on it.

| You want to | Use |
|---|---|
| Test one target | [A run](#a-run) |
| Know a finding rests on a real response | [The evidence check](#the-evidence-check) |
| Have the program itself confirm the kinds of finding it can test | [Confirmation checks](#confirmation-checks) |
| See how findings combine | [Attack paths](#attack-paths) |
| Start from what scanners see before the model spends a token on guessing | [Scanner first pass](#scanner-first-pass) |
| See what a browser does with a page, and whether injected script runs | [The browser](#the-browser) |
| Check what the target runs against today's known vulnerabilities | [Known vulnerabilities](#known-vulnerabilities) |
| Know whether Metasploit has a module for it, and run one against a target you own | [Metasploit](#metasploit) |
| Not lose what was noticed along the way | [Leads](#leads) |
| Build on earlier runs, and keep results across restarts | [Memory](#memory) |
| Check what has been fixed | [Retest](#retest) |
| Test behind a login, 2FA included | [Logged-in targets](#logged-in-targets) |
| Test whether one user can reach another user's data | [Two accounts](#two-accounts) |
| Let a run send the few writes a programme allows, without asking each time | [Write allowlist](#write-allowlist) |
| Test several targets at once | [Concurrency mode](#concurrency-mode) |
| Test one target faster and more broadly, with several workers | [One target, several workers](#one-target-several-workers) |
| Choose the models | [Recon models](#recon-models) |

### A run

You give the target (one host or URL), an objective, the environment (local, staging or
production) and how it differs from production, and confirm you are authorised to test it. The
runner then drives the session round after round:

1. **Route.** Each round the executor runs on the model its profile gives it. After two stuck
   rounds, or a High or Critical finding or attack path, the next round runs on the escalation
   model. A model that answers "rate limited" is routed around for a minute.
2. **Probe, under the gate.** Every shell command the executor or a subagent wants to run raises
   an approval. The gate answers the ones it can prove safe: a `curl` GET or HEAD to exactly the
   in-scope origin (with the URL in double quotes if it has a query string), an `nmap` version
   scan of the in-scope host, piped into read filters with allow-listed flags. A handful of shapes that would wreck or hijack the agent's own machine
   are rejected. Everything else waits for you, as an approval card. "Always allow" is off
   during a run, and the recon agents cannot use webfetch or websearch. The executor is told to
   write each request as one plain `curl`, and that a rejected command is a no to that command,
   not to the probe: it should send the probe again in the plain form. A run will not start if
   the agent server holds a recon agent without instructions (an `opencode.json` older than
   the runner, usually mounted by a leftover compose override).
3. **Verify.** The executor hands each candidate to the `recon-verify` subagent, which rejects
   it without reproduction evidence and marks it *config-dependent* when it relies on a setting
   that differs from production. The verifier sends the candidate's own request again when it
   is a read, under the same gate as the executor, and rules on the response it got itself;
   when it cannot, it rules on what it was shown and says it did not reproduce it. Only its verdicts become findings, and its quotes of the
   response are [checked](#the-evidence-check) against what the run's commands really returned.
4. **Follow up.** Once something is verified, each round starts from what the findings so far
   unlock (a credential, a token, an identifier, a level of access), then from the open
   [leads](#leads), and only then moves to a fresh hypothesis. A sequence that reaches something
   worse than the finding it builds on goes to `recon-verify` as an
   [attack path](#attack-paths).
5. **Stop.** The run ends when the executor reports the surface exhausted, a round finds nothing
   new, the round or token cap is reached, it stays stuck after escalating, every model is
   rate-limited, a round fails, or you press stop.
6. **Chain.** A run that ends with two or more findings gets a [chain pass](#attack-paths).

A strip above the composer shows the round (or the chain pass's turn), tokens, model and how
many approvals the gate answered. The results appear in the transcript, in this order: attack
paths, the findings (each numbered `F1`, `F2`, … and marked with the paths it is part of and
how its evidence fared), unproven paths with the step each stopped at, and the leads.

Gate decisions and the run's start and end go to the audit log (`recon.gate`, `recon.started`,
`recon.finished`). A run that is still going lives in the runner's memory: restarting the runner
ends it. The session and its transcript stay, and so does a finished run (see
[Memory](#memory)).

### The evidence check

The verifier is a model, and it only sees the executor's account of a response. So it must
quote the response, and the runner looks each quote up in what the run's own shell commands
really returned. It reads that from the agent's event stream, not from anything a model wrote.
Each finding then carries one of three marks:

- *evidence matched*: every quote was found in this run's output.
- *evidence not matched*: a quote was not found there. It was paraphrased or made up; check
  the reproduction yourself.
- *no quotes*: nothing was quoted that could be checked.

A match shows the text was really returned to this run. It does not show the finding is right:
that is still the verifier's judgement and yours. Whitespace is ignored in the comparison, case
is not, and a quote shorter than 12 characters counts for nothing. An unmatched finding is
marked, not removed. Attack-path steps are not checked yet.

### Attack paths

An attack path is a sequence in which what one step returns is what the next step needs, and
which reaches something worse than any single finding. Paths are recorded two ways:

- **During the run.** When following a finding up reaches something worse, the executor hands
  the whole sequence to `recon-verify`, and the path is recorded as soon as it is ruled on.
- **In the chain pass.** When the loop ends with two or more findings, one turn on the
  escalation model proposes up to three paths the loop did not already record, each naming the
  findings it builds on. The executor then has up to three rounds per path to show it end to
  end, under the same gate and scope.

`recon-verify` rejects a path unless every step has its evidence and each step used what the
one before returned. A path that holds is *demonstrated*, rated on what the attacker ends up
with and never below the worst finding it uses; it is config-dependent if any of those is. A
path that stops (a write you declined, a step that did not work, the rounds running out) is
*partial*, with the step and the reason: a lead, not a finding.

The chain pass does not run after an error, rate limits or a stop. It spends what is left of
the token budget and no more: once a run has two findings, the main loop leaves 15% of the
budget for it. The start dialog has a checkbox to leave the chain pass out of a run.

### Confirmation checks

The verifier is a model. The [evidence check](#the-evidence-check) proves that the text it
quotes was really returned; it cannot prove the text means what the verifier says. For seven
kinds of weakness the meaning is mechanical, so the program tests them itself, on what this
run's shell commands really sent and received (read from the agent's event stream, never
from anything a model wrote):

| Kind | Confirmed when |
|---|---|
| Open redirect | a request that carried the supplied URL got a 3xx whose `Location` is on that URL's host, and that host is not the target |
| Reflected input | a request that carried the supplied string (it must contain `<`, `>` or a quote) got an HTML response with the string in it unencoded |
| Script execution | a page loaded with [the browser](#the-browser) had the tester's marker in its URL and opened a dialog carrying that marker |
| CORS with credentials | a request that sent a foreign `Origin` got that origin back in `Access-Control-Allow-Origin` with `Access-Control-Allow-Credentials: true` |
| Missing header | a 2xx response with its headers in the record lacks the named security header |
| Cookie flag | a `Set-Cookie` for the named cookie lacks `HttpOnly`, `Secure` or `SameSite` |
| Cross-account access | the same request, sent as each of the [two accounts](#two-accounts), returned the same private value to both, and a logged-out request did not get it |

The verifier names the kind and the value it used; it does not decide the outcome, and a
verdict that says "confirmed" is ignored. A finding then carries one of two badges:
**confirmed by check** (the rule held on a real exchange of this run) or **check not shown**
(no exchange shows it, with the reason: usually a request sent without `-i`, so the status
and headers are not in the record). *Not shown* does not reject the finding. It tells you it
rests on the verifier's reading alone. A finding of any other kind has no check badge.

What a check does not prove: that a browser would run reflected input, that the value in a
cross-account finding is private to one of the accounts (the program sees both got it; whose
it is rests on the verifier), or that a missing header matters on that page. A check sends
nothing: it reads the record, and counts only requests sent as one plain `curl` read with no
pipe, in the form the gate allows by itself. A response that went through a filter, or came
from a command you approved by hand, or from a write, is not counted.

### Scanner first pass

A run starts with three scans, before the model forms a hypothesis of its own: `httpx` for
what the target runs, `katana` for what it links to (two levels deep, two minutes at most),
and `nuclei` for what it exposes. The kickoff gives the executor each command written out,
and the gate answers for exactly that shape, so they run without an approval:

- one target, the in-scope origin, written as a plain URL;
- a request rate of at most 20 a second (the kickoff asks for 10, and 15 for `nuclei`);
- `nuclei` only with the vetted template folder built into the agent image
  (`/opt/bugxhunter/nuclei-readonly`), no callback server, no redirects followed;
- `katana` held to the target's own host name, with redirects off;
- no update check, so nothing is sent to the tools' makers;
- no session: a scan is always logged out.

Anything else waits for you as an approval card: the stock template folders, a tag, a
template of the agent's own, a list of targets, an output file, a header. What the scans
report is where to look, not a finding: products and versions go to the
[known vulnerabilities](#known-vulnerabilities) lookup, endpoints and exposures become
[leads](#leads), and only what the executor then confirms with a request of its own goes to
the verifier.

**Why a folder and not tags.** A tag is not a promise. Among the templates tagged `exposure`
are fourteen that take a token found on the target and try it against its vendor's API
(GitHub, Slack, Stripe and others), and tags are ORed, so `-tags exposure` also runs
templates that are tagged `cve` or `default-login` as well. An independent review found
both. So `docker/nuclei-readonly.py` builds the folder at image build, as root, from the
`exposures`, `misconfiguration`, `technologies` and `exposed-panels` templates, and keeps one
only when its text shows that every request is a plain `GET` to a path on the target: no raw
request, body or payload, no other host, no login or host header, no attack tag. It refuses
what it does not recognise. On templates v10.5.3 it keeps 3,863 and leaves out 615. The
kickoff runs those of low severity and above: 662 at medium and above sent 782 requests,
every one a `GET`, in 50 seconds in a measured run.

A retest does not scan. Set `RECON_SCAN=off` to start runs without the first pass. An agent
image from before this version has no vetted folder: `nuclei` then finds no templates and
the executor moves on. The lean image has no scanners at all.

### The browser

`curl` shows what the server sends, not what a browser does with it. A page that builds
itself with JavaScript, a redirect a script performs, the API calls a page makes on its own,
markup that would run: those need a browser. The agent image carries Chromium and one small
tool over it, `bxh-browser` (`docker/bxh-browser.mjs`, no dependency beyond Node), and a run
is told about it:

```
bxh-browser "https://target/app?q=…" --show requests,forms,console
```

It loads that one page and prints what happened: the status and final URL, every request
the page made, its forms and their fields, console output, links and text on request, any
dialog that opened, and anything it blocked. The gate answers for it without a person when
the URL is the in-scope origin, in the same way as a `curl` read. What makes that safe is
built into the tool:

- **It clicks and types nothing.** One page, loaded, read, closed.
- **The browser has one way out, and the rule is kept there.** A browser has more ways to reach
  the network than a program driving it can watch, so the rule about what may leave is not
  kept inside it. Chromium is started with a proxy that is part of the tool and nothing else:
  the proxy lets through `GET` and `HEAD` and refuses every other method and every socket
  upgrade, whichever frame, worker or browser feature asked. `https` is opened at the proxy
  with a key made for that one run, so requests inside it are read the same way; the real
  server's certificate is still checked on the way out, except for the target's own. When
  the tool ends, the proxy ends, and the browser has no network at all.
- **Nothing internal.** The proxy looks up each name itself and refuses an address on the
  agent's own network (loopback, private ranges, other containers), unless it is the target
  on its own port. A public-looking name that points inwards is refused like the address.
- **The top frame stays on the target.** A navigation or redirect to another site is blocked
  and listed, which is also how a script-driven open redirect shows.
- **A session goes with the top frame's own requests to the target, and nothing else.** Not
  with a frame's, whatever site it is from. Cookies go where their domain allows. One account
  a page.
- **A dialog is dismissed and reported**, with a note when it came from another site's frame.
  An `alert` of the target's own page that says exactly a marker the executor put in a
  dialog call in the URL is proof that injected script ran; `curl` can only show that it
  was reflected.
- **No service worker, shared worker, popup or download**, and the browser is killed and its
  profile removed when the tool ends, however it ends.
- **The page cannot write the report.** Everything is read from a world the page's scripts
  cannot reach, every page-made value is printed on one line with control characters
  removed, blocked writes are listed first and never dropped, and the report is printed even
  when the page hangs.

Two independent reviews shaped this. The first found that a hostile page could crash the
tool and leave the browser running unfiltered, and that frames from other sites, service
workers, shared workers and WebSockets were not filtered. The second found that the fix,
still a filter inside the browser, missed a frame that changes process, `WebSocketStream`
in a worker, and prefetches. That is why the rule moved to the proxy. All of the reviewers'
test pages were then re-run in a container with no capabilities and no network: no write,
socket or internal request reached the test servers, including after `kill -9` of the tool
while a page sent a `POST` every five milliseconds, and no browser or profile was left.

A third review, of the proxy itself, found that it held for every method, socket and
internal address, and that the browser still looked names up on its own (WebRTC, from a
sandboxed frame the guard reaches late), that a target's own name could be re-pointed at an
internal address mid-run, and that one malformed response could end a run early. So the
browser now resolves no name at all (the proxy does), the target is held to the address its
name had when the run began, and those two faults are fixed with tests.

Limits. The fixes from the third review have not themselves been reviewed. One multicast
DNS packet can still leave when a page uses WebRTC with a `.local` candidate; it carries a
fixed name, not the page's data. Subresources
(scripts, styles, images) are read from whatever public hosts the page names, as any
visitor's browser would. A page that needs a `POST` or a socket to draw itself (a GraphQL
app, a live feed) will be incomplete. Chromium runs without its own sandbox, because the
agent container has no capabilities to build one with: the container is the boundary, as
for every tool the agent runs, so a browser exploit served by a hostile target would land in
the agent container. It adds about 350 MB to the agent image; the lean image has no browser,
and the tool says so. Set `RECON_BROWSER=off` to leave it out of a run.

### Known vulnerabilities

A run starts by fingerprinting what the target runs: the web server, framework, CMS and
client-side libraries, each with its version where one shows. The executor names each one
(`RECON-COMPONENT: nginx 1.18.0`, or `RECON-COMPONENT: jquery 3.4.1 npm` for a package), and
the runner looks it up, as the databases stand that day:

- a package in an ecosystem goes to [OSV](https://osv.dev) (npm, PyPI, Packagist, RubyGems,
  Go, Maven, NuGet and others);
- anything else goes to [NVD](https://nvd.nist.gov), matched on product and version.

What is listed comes back to the executor at the top of its next turn, worst first, and
shows in the panel under **Known vulnerabilities**. A listing is about a version, not about
the target: the executor checks whether it can apply and probes read-only where a probe can
settle it, and only what the verifier confirms becomes a finding. It is told never to run a
public exploit.

The runner makes these calls, not the agent: the recon agents have no web access, and a
model's own memory of CVEs ends at its training date. Only a product name and a version
leave the runner, never the target's address or a response. NVD allows five requests in 30
seconds without a key, so one lookup asks it about five components at most and spaces the
requests; the rest are shown as not checked. Set `RECON_CVE_LOOKUP=off` to turn the lookup
off, for a runner with no outside access.

**Is it being exploited?** A CVE on a version says a weakness exists, not whether anyone can
use it. For each CVE the lookup lists, the runner also asks, as the sources stand that day:

- [CISA's Known Exploited Vulnerabilities catalogue](https://www.cisa.gov/known-exploited-vulnerabilities-catalog):
  is it being used in real attacks, and by ransomware?
- [EPSS](https://www.first.org/epss/) from FIRST: the estimated chance it is exploited
  somewhere in the next thirty days;
- the references OSV and NVD already mark as an exploit or a proof of concept.

What is being exploited goes to the top of the list, for the executor and in the panel, with
badges: *exploited in the wild*, *public exploit*, the EPSS figure. The executor is told to
take those first and look harder, read-only, and to say so in what it hands over. The links
to an exploit are shown to you in the panel and are not given to the agent: nothing fetches
an exploit, and nothing runs one. Only CVE ids are sent to these sources. CISA's catalogue
(about 2 MB) is fetched once in twelve hours; a source that is down leaves its part out.

No badge means none of these sources knows of exploitation. It does not mean the weakness
cannot be exploited: EPSS is a forecast, CISA lists what has been seen, and an exploit can
exist without a database linking to it.

### Metasploit

BugXHunter does not ship Metasploit: it is a gigabyte, and it is yours to run and keep up to
date. If you run it, with its MCP server, a run can use it in two ways.

**Set-up.** Run Metasploit's MCP server in HTTP mode somewhere only this machine can reach,
with a token. The official image has it:

```yaml
services:
  metasploit:
    image: metasploitframework/metasploit-framework:latest
    command: ["./msfmcpd", "--mcp-transport", "http"]
    environment:
      MSF_MCP_AUTH_TOKEN: ${MSF_MCP_AUTH_TOKEN:?}
      MSF_MCP_HOST: 0.0.0.0
      MSF_MCP_PORT: "3000"
      MSF_MCP_DANGEROUS_ACTIONS: ${MSF_MCP_DANGEROUS_ACTIONS:-false}
    ports: ["127.0.0.1:39300:3000"]
```

Then give the runner `MSF_MCP_URL=http://host.docker.internal:39300/` and `MSF_MCP_TOKEN` (the
same token) in its `.env`. The token stays in the runner. The agent never gets it and never
talks to Metasploit: it asks the runner, with the proxy token it already has for model calls.

**Every run: is there a module?** For each CVE the [lookup](#known-vulnerabilities) lists, the
runner searches Metasploit's own catalogue and adds what it finds: a *Metasploit module*
badge in the panel, and the module's name and Metasploit's reliability rank on the
executor's line. That is a search of your Metasploit, nothing is sent to the target, and it
works with Metasploit's dangerous actions off. A maintained module is the strongest sign a
weakness is practical to exploit.

**Owned-target mode: run a check.** The start dialog has *I own or run this target: offer
Metasploit*. In such a run the executor is told about a command, `bxh-msf`:

| Command | What it does | Who approves |
|---|---|---|
| `bxh-msf search "…"`, `bxh-msf info <type> <module>`, `bxh-msf result <id>` | reads Metasploit's catalogue, or the result of a check or scan this runner started | runs by itself, in any run |
| `bxh-msf check exploit\|auxiliary <module> [NAME=value …]` | asks the module whether the target is vulnerable, without exploiting it | you, each time |
| `bxh-msf run auxiliary scanner/<module> [NAME=value …]` | runs a scanner | you, each time |

What holds whatever the agent writes:

- **Your approval is for one command line, once.** When you approve a `check` or a `run` in an
  owned-target run, the runner notes that exact command line for five minutes. The command
  then hands the runner the words it was run with, and the runner sends a module to
  Metasploit only when they match an approval that has not been used. Nothing else in the
  agent's container can start a module, with or without the proxy token.
- **By default no exploit is ever run.** A `check` may name an exploit or a scanner. A `run`
  may name a scanner only. So there is no payload, no callback and no session (but see *Allow
  exploit modules* below). Modules that listen, flood, spoof, need a session or write files
  are refused by family in either mode.
- **The target is the run's own.** The runner adds the host, port and SSL from the run's scope.
- **Options are a short list, and the rest are refused, not dropped:** `TARGETURI`, `TARGET`,
  `ACTION`, `USERNAME`, `PASSWORD`, `HttpUsername`, `HttpPassword`, `COOKIE`, `VERBOSE`,
  `HttpClientTimeout`, `ConnectTimeout`, `UserAgent`. Anything else (another host, a payload,
  a callback address, a file) stops the command with a line saying which, so what you
  approved is what is sent. A value starting with `file:` is refused: Metasploit would read
  it from its own disk.
- **Not `localhost`.** Metasploit runs somewhere else and reads the target's name for itself,
  so a run at `localhost`, a loopback address or a bare name cannot be started in this mode.

**Allow exploit modules (opt-in on top of owned-target mode).** The start dialog has a second
checkbox, under *I own or run this target*, that only appears when the first is ticked: *Also
allow exploit modules*. With it on, the executor may also ask to run the exploit itself:

| Command | What it does | Who approves |
|---|---|---|
| `bxh-msf run exploit <module> PAYLOAD=… LHOST=… LPORT=… [NAME=value …]` | runs the exploit; if it lands, opens a session (a reverse shell) from the target to your Metasploit's listener | you, each time |

The same controls hold, with these differences:

- **The payload and callback are in the command line you approve.** With exploits on, the
  option list also accepts `PAYLOAD`, `LHOST`, `LPORT`, `LURI` and `ReverseListenerBindPort`,
  and only on a `run exploit`; a `check` still carries none of them. You see and approve the
  exact payload and callback address before anything is sent.
- **The capability rides on the approval, not the agent.** The grant your approval creates
  records that this run allows exploits. A command approved in a run *without* exploits on can
  never carry an exploit run — the runner refuses it even if it reaches Metasploit with the
  proxy token.
- **The agent proposes, you set the callback.** The executor is told to use this only to prove
  a finding a `check` already called *Vulnerable*, one exploit at a time, and to leave `LHOST`
  and `LPORT` for you to fill or confirm — a reverse shell needs an address the target can
  reach that routes back to your Metasploit, and a port you have published. If a session
  opens, the agent reports it and stops; it does not drive the shell.
- **Still only this target, still your own system.** The runner pins the host from the run's
  scope, `localhost` is still refused, and this is for a system you own — never a bug bounty
  target or anyone else's.

Metasploit has its own switch on top: its server refuses checks and runs unless it was
started with `MSF_MCP_DANGEROUS_ACTIONS=true`. Turn that on for a test of a target you own
and off again afterwards. Every call the runner makes for the agent, every approval it noted
and every refusal is in the audit log (`msf.granted`, `msf.call`, `msf.result`, `msf.refused`).

An independent review of the first version (v0.18.0 and v0.18.1) found it unsafe: a module
request was not tied to an approval, options such as a payload and a callback address went
through as written, Metasploit chose a payload when none was named, and a `localhost` target
aimed modules at Metasploit's own machine. The rules above are the answer to it. Use
owned-target mode from v0.18.2 on.

Not for a bug bounty target or anyone else's system: running Metasploit modules is outside
what programmes allow. A check that says *Vulnerable* or *Appears* is evidence. *Safe* or
*Unknown* is not proof of safety, and many modules have no check at all.

### Leads

The executor keeps a list of what it noticed and did not get to: an identifier, a hidden
parameter, an error that leaks something. It writes a `RECON-LEAD:` line, the run numbers it
(`L1`, `L2`, …), and each later round is given the open ones back, oldest first, to follow
before anything new or to close with a reason. If the executor reports the surface exhausted
while leads are open, it is sent back to them once.

The panel lists the leads. They are the executor's notes: nothing in the list is a finding.
What the newest run left open is handed to the next run on that target.

### Memory

A finished run is kept, encrypted with the vault key, in `recon/` beside the vault (Docker: the
`runner-data` volume, which the agent container cannot read). Only an id and the finish time
are in the clear. Two things use it:

- **The next run on the same host and port starts from it.** The opening prompt lists what
  earlier runs verified there, the attack paths they recorded and the leads the last one left
  open. They are leads for this run: the executor re-tests each with one probe, and one counts
  again only after `recon-verify` has ruled on the new evidence. The start dialog shows what
  is remembered about the target you typed, with a checkbox to start cold and a link to forget
  that target.
- **A session shows its last finished run again** after the runner restarts.

Nothing is kept without a vault. If the vault is locked when a run finishes, the run waits in
the runner's memory and is written at the next unlock; a restart before that loses it. The
newest 300 runs are kept.

### Retest

When something is remembered about the target, the start dialog offers *Retest only*. That run
explores nothing. It takes the remembered findings one at a time, worst first, sends the
original request again, and hands the old evidence and the new response to `recon-verify`,
which rules:

- *still reproducible*: it is a finding of the retest run, with the new evidence.
- *fixed*: the same request now gets an answer that shows the weakness is gone. The finding is
  no longer offered to later runs, unless a later run finds it again.
- *cannot confirm*: anything else. An error, a timeout or a logged-out answer is not a fix.

A ruling with no evidence, or one whose quotes are not in the run's output, is recorded as
*cannot confirm*. The executor's own word never marks a finding fixed.

### Logged-in targets

By default a run tests what answers without an account. To test behind a login, capture the
session of a browser you logged in with yourself, so a captcha, an emailed code or 2FA is no
obstacle:

1. In the start dialog, type the target and choose *capture one from your browser*. It shows a
   pairing code and a link to download the extension (`web/public/bxh-extension`). Install it
   once: unzip, open `chrome://extensions` in Chrome or Edge, turn on Developer mode, *Load
   unpacked*.
2. Open the target in a tab, log in, and open a page that needs the login.
3. Paste the code into the extension and press *Send session to BugXHunter*. It reloads the
   tab once, so that it sees the login headers the app sends with a request (`Authorization`,
   and custom ones by name: `X-Auth-Token`, `X-CSRF-Token`, `X-Api-Key` and the like), and
   sends them with the cookies. The code works once, for that target, for ten minutes. If the
   app sends its token only on a step a reload does not repeat, press *Start watching this
   site* first, do that step, then send.

The extension asks for access to a site only when you press a button on it, and sends that
site's cookies (and the header, if seen) to your runner and nowhere else. The runner keeps the
session encrypted with the vault key in `sessions/` beside the vault, one per target.

For a run, the session is written into the project folder as a cookie jar and a header file
(`.bugxhunter/session-…/`) and removed when the run ends. The executor is told the file names,
not the values. The gate lets `curl` read exactly those two files on a read to the target, and
asks if the request would print them (`-v`) or goes anywhere else. Untick the box to run
logged out, or forget the session, in the same dialog.

Use a test account. The agent's container can read those files while a run is going, and a
`GET` sent as a logged-in user can do more than one sent as a stranger.

### Two accounts

Most of what a bounty programme pays for is one user reaching another user's things, and
that cannot be shown with one login. Once a session is held for a target, the start dialog
offers *capture a second account*. It works as the first capture does, with its own pairing
code:

1. Log in to the target as a **different** account in another browser profile, so the first
   account stays logged in (logging out in the same profile ends the first session on most
   sites). Install the extension in that profile too.
2. Paste the second code there and send.

A second capture of the same login is refused: with two copies of one account every
comparison would say "B can read A's data". The check is on the `Authorization` value, or
the cookies by name and value, so two separate logins of the *same* user in two profiles
are not told apart: use two users.

With two accounts held, the run is given both and told how to test access control: find a
request that returns or changes something of account A's, send the same request as B with
A's identifier unchanged, send it once logged out, and compare. It is a candidate only when
B's response carries A's own data; a 200 with an empty list or B's own record is the control
working. The verifier gets all three requests and responses.

The second session is stored and handed over exactly as the first is: sealed with the vault,
written as its own two files for one run, removed when it ends. The gate lets `curl` read
either account's files, never both in one command.

### Write allowlist

A run sends reads. Anything that changes state waits for you as an approval card. That is
right for a target you know nothing about, and it is also why a run could not test what
needs a write: adding to a cart, saving a profile, the second half of most access-control
bugs.

The start dialog has a box for the writes this run may send without asking, one a line:

```
POST /cart/check
PUT /api/profile/*
```

A line is a method (`POST`, `PUT`, `PATCH`, `DELETE`) and a path. A `*` after a slash at the
end covers every path under it (`/api/profile/*`; `/api/pro*` is refused, because it would
also cover `/api/protected`). Up to 20 lines; a line that is not a rule stops the run from starting
and is named. The gate then answers for a `curl` with that method to that path on the
in-scope origin, with at most one body (`-d` or `--data-raw`, 4,096 characters, never read
from a file). Everything else that changes state still asks, and so does:

- a path with an encoded character, a `;`, a doubled slash or a dot segment, which a server
  may read as a different path from the one the rule names;
- a request that asks the server to treat it as another method: a `_method` parameter in the
  URL or the body, or an `X-HTTP-Method-Override` header. Without this a `POST /cart` rule
  would also have been a `DELETE /cart` on Rails, Laravel and others;
- a write with `--retry`: a write is sent once;
- a JSON body outside Docker. With the Docker agent, whose shell is known, a listed write may
  carry one, written in single quotes and sent as JSON:
  `-H "Content-Type: application/json" -d '{"name":"value"}'`. It must parse as JSON, hold no
  apostrophe and no `_method` key at any depth (as the server will read the key, so
  `"_method"` counts), and be the request's only body. A runner started without Docker
  runs commands in your machine's own shell, which the gate cannot know, so there a JSON body
  still goes to an approval card. Form bodies (`name=value&name=value`) run at once
  everywhere;
- a write that carries a header a proxy routes on (`X-Original-URL`, `X-Rewrite-URL`), which
  would send it to another path than the rule's.

The executor is told the list, and told that being allowed is not a reason to send: one
write per hypothesis, the smallest harmless value, and a line afterwards saying what it
changed. The run panel shows the list. A retest and a batch take no list.

Put a path on the list only where the programme's rules allow the request and the change is
harmless on your own test accounts. `POST /*` allows every POST to the target: that is for a
staging copy you own, not for someone's production site.

### Concurrency mode

Type several targets in the start dialog, one per line, and the run becomes a batch: one
worker per target, up to three at a time by default (five at most, fifty targets), the next
target starting as each one finishes. It is off unless you give more than one target.

- **A worker is an ordinary recon run** on a session of its own, named `recon <target>` in the
  session list. Its gate is bound to its own target: a request to another target of the same
  batch is not auto-approved, it waits for you.
- **One approval list.** Every approval any worker is waiting on comes to one list, each marked
  with its target.
- **Budgets.** Each worker has its own token budget and round limit. A budget for the whole
  batch is optional; a running worker counts against it for its whole budget, so the ceiling
  holds, and a target that cannot be afforded is skipped with the reason.
- **Memory and sessions per target.** Each worker starts from what is remembered about its
  target and uses the logged-in session captured for it, if there is one. Workers do not share
  what they find with each other.
- **Stop.** *stop all* stops every worker and starts nothing more.

One batch runs at a time. A batch lives in the runner's memory: a restart ends it, and what
each finished worker found is kept per target as for any run. All workers share the one agent
(in Docker, one container with 4 GB and 2 CPUs), which is the practical limit on how many are
worth running at once. The audit log records `recon.batch.started` and `recon.batch.finished`
beside each worker's own events.

#### One target, several workers

One executor works one hypothesis at a time, so on a large application a run's rounds and
budget go on whatever it looked at first. For a single target, the start dialog has *Test in
parallel*: the target is split into four areas, and one worker takes each.

| Area | What its worker looks at |
|---|---|
| Exposure and configuration | files, backups, debug and admin endpoints, API docs, bundles and source maps, headers, known vulnerabilities |
| Access control | what one user, or a visitor, can reach of another user's or a higher role's objects and functions |
| Authentication and sessions | login, logout, registration, password reset, tokens and cookies |
| Input handling | redirects, reflected and stored input, injection, CORS, anything that fetches a URL it is given |

It is a batch of workers on one target, so everything above holds: one approval list, a
budget each, *stop all*. What differs:

- **Each worker is told its area**, that the others have theirs, and to note what belongs to
  another area as a lead without following it.
- **Only the first worker runs the [scanner first pass](#scanner-first-pass)**, so the target
  is scanned once.
- **They share the target's logged-in sessions, memory and [write allowlist](#write-allowlist).**
  A write on the list can be sent by any of the four.
- **Load on the target.** Each worker sends one request at a time, so the target sees up to
  four at once, plus the scan at its fixed rate. There is no shared rate limit across workers
  beyond that.
- **Cost.** Four budgets, not one: up to four times the tokens of a single run.
- **The same thing can be found twice.** Workers do not see each other's findings during the
  run, so two may report one weakness from different sides. Memory merges the two only when
  their title and standard id are the same, so expect to read some findings twice.

The API takes your own areas: `POST /api/agent/recon/batch` with one target and
`areas: ["…", "…"]` (two to six), or `areas: true` for the four above.

### Recon models

`RECON_PROFILE` picks a profile: `recon-open` (SCX models only), `recon-nvidia` (the same
open-weight GLM/Nemotron models served on NVIDIA NIM — needs an NVIDIA NIM key, keeps every
role off Claude), `recon-balanced` (GLM executor, Claude for triage, verification and
escalation) or `recon-quality`. With no Anthropic key the default is `recon-open`, otherwise
`recon-balanced` (`recon-nvidia` is opt-in). `RECON_EXECUTOR_MODEL`,
`RECON_TRIAGE_MODEL`, `RECON_VERIFY_MODEL` and `RECON_ESCALATE_MODEL` (`provider/model`)
override one role.

In Docker the subagents are defined in `docker/opencode.json` on SCX models; the per-role
variables in `.env` reach both containers, so set them there to put a role on Claude. The
verifier's prompt lives in the agent image, so a release that changes how it rules needs the
new agent image, not only the runner.

## Through Sigilant (governed runs)

The runner can run under [Sigilant](https://sigilant.io), Cintelis's agent governance platform: it is a
registered agent there, every call it makes is decided by a gateway against the scope the customer signed,
risky ones wait for a person, and each is written to a signed audit chain. Sigilant's side of that (the
runner's tools behind the gateway, the MCP bridge its agent calls through, the GitHub App, the webhooks and
the scheduler) lives in Sigilant's repository, which is private. This repository needs nothing for it beyond
what it already has: the runner's API, the agent's `OPENCODE_CONFIG` merge, and `SCX_API_FILE` for a runner
nobody is there to unlock.

## Configuration (environment variables)

| Variable | Default | Purpose |
|---|---|---|
| `OPEN_RUNNER_MODEL` | `scx/GLM-5.3` | Default model for both agents |
| `OPEN_RUNNER_DIR` | this folder | Default project folder |
| `OPEN_RUNNER_AGENT_PORT` | `8791` | Port for the OpenCode server |
| `PORT` | `8790` | Backend port |
| `SCX_API_FILE` | unset | A file holding the SCX key, re-read on every call; for a runner with no one to unlock the vault. Ignored once a vault exists |
| `SCX_API` | the vault, else `opencode auth login` | SCX key in the clear; ignored once a vault or key file exists (prefer either) |
| `OPENROUTER_API_KEY_FILE` | unset | A file holding the OpenRouter key, as `SCX_API_FILE` |
| `OPENROUTER_API_KEY` | the vault, else unset | OpenRouter key in the clear; prefer the vault item of the same name |
| `OPENROUTER_MODELS` | unset | Comma list of OpenRouter model ids the agent may use; becomes an OpenCode provider through the proxy |
| `OPENROUTER_BASE_URL` | `https://openrouter.ai/api/v1` | OpenRouter endpoint |
| `ANTHROPIC_API_KEY_FILE` | unset | A file holding the Anthropic key, as `SCX_API_FILE` |
| `ANTHROPIC_API_KEY` | the vault, else unset | Anthropic key in the clear; prefer the vault item of the same name |
| `ANTHROPIC_MODELS` | `claude-opus-5-5,claude-sonnet-5-5,claude-haiku-5-5` | Claude model ids in the agent's picker (local mode; Docker: `docker/opencode.json`) |
| `ANTHROPIC_CACHE_TTL` | `1h` | `1h` or `5m`: how long a Playground chat's cached Claude prompt lasts after its last use. An hour costs 2 times the input price to write, five minutes 1.25 times |
| `ANTHROPIC_BASE_URL` | `https://api.anthropic.com/v1` | Anthropic endpoint |
| `BEDROCK_REGION` | `AWS_REGION`, else `us-east-1` | AWS region whose Bedrock endpoint is called |
| `BEDROCK_MODELS` | `global.zai.glm-5.3` | Comma list of Bedrock model or inference-profile ids (Docker: set it to show them in the agent's picker) |
| `BEDROCK_REASONING_EFFORT` | unset (the model's default, `max` for GLM 5.3) | `low`, `medium`, `high`, `xhigh` or `max`: the effort for Bedrock calls that name none, from the Playground and the agent |
| `BEDROCK_AWS_PROFILE` | `AWS_PROFILE`, else unset | AWS profile (SSO, assumed role) the runner signs Bedrock calls with |
| `AWS_ROLE_ARN`, `AWS_WEB_IDENTITY_TOKEN_FILE` | unset | An OIDC role and the file holding the identity token; `AWS_ROLE_SESSION_NAME` names the session |
| `BEDROCK_AUTH` | unset | `aws` uses the compute's own role or the default profile (automatic on ECS) |
| `AWS_BEARER_TOKEN_BEDROCK_FILE` | unset | A file holding a Bedrock API key, as `SCX_API_FILE` |
| `AWS_BEARER_TOKEN_BEDROCK` | the vault, else unset | Bedrock API key in the clear; prefer the vault item of the same name. Wins over AWS credentials |
| `BEDROCK_BASE_URL` | the region's `bedrock-runtime` endpoint | Bedrock's OpenAI-compatible endpoint (for a VPC endpoint) |
| `GITHUB_CLIENT_ID` | the BugXHunter app | A fork's own GitHub App (device flow); `GITHUB_APP_SLUG` names its install page |
| `GITHUB_WRITE` | unset | `0` pins [pull requests](#pull-requests-off-by-default) off: the switch in the UI cannot be turned on |
| `OPEN_RUNNER_VAULT_FILE` | `~/.config/bugxhunter/vault.json` | The sealed vault (Docker: `/data/vault.json` on the `runner-data` volume) |
| `OPEN_RUNNER_VAULT_IDLE_MINUTES` | `120` | Auto-lock after this long without a model call or API write; `0` = never |
| `OPEN_RUNNER_SECRET` | random per start | Signs session cookies; set it to keep sign-ins across restarts |
| `COOKIE_SECURE` | unset | `1` marks the session cookie `Secure` (behind TLS) |
| `TRUST_PROXY` | unset | Behind a reverse proxy: `1` (hop count), `loopback`, or a CIDR list — so the cookie's `Secure` flag and client IPs are right |
| `OPEN_RUNNER_LOG_DIR` | unset (off) | Folder for the JSONL audit log (Docker sets `/logs`) |
| `ALLOWED_HOSTS` | localhost only | Extra `Host` header values to accept (comma list), e.g. the domain a reverse proxy serves. Everything else gets 403, which blocks DNS-rebinding attacks |
| `OPEN_RUNNER_ALLOWED_ROOTS` | any folder | Local mode: folders the UI may open, PATH-style list (`;` on Windows, `:` elsewhere). Set it before sharing the app |
| `OPENCODE_URL` | unset (spawn locally) | Use a remote OpenCode server (Docker sets `http://agent:4096`) |
| `OPEN_RUNNER_RENDER_URL` | unset (diagrams off) | The render service for diagrams and `.drawio` files (Docker sets `http://render:8080`) |
| `OPEN_RUNNER_PLAYGROUND_DIR` | `playground/` beside the vault | Saved Playground chats and canvases, sealed with the vault key |
| `OPEN_RUNNER_SESSION_DIR` | `sessions/` beside the vault | Captured logged-in sessions for recon targets, sealed with the vault key |
| `OPEN_RUNNER_RECON_DIR` | `recon/` beside the vault | Finished recon runs (what later runs on the same target start from), sealed with the vault key |
| `OPEN_RUNNER_WORKSPACE` | `/workspace` (local: `~/bugxhunter/repos`) | Remote mode: projects must live under this folder. Both modes: where GitHub clones land |
| `SCX_PROXY_TOKEN` | unset | Enables the `/scx/v1` key proxy for the sandboxed agent |
| `RECON_CVE_LOOKUP` | on | `off` stops a run from looking up [known vulnerabilities](#known-vulnerabilities) in OSV and NVD |
| `RECON_SCAN` | on | `off` stops a run from starting with the [scanner first pass](#scanner-first-pass) |
| `RECON_BROWSER` | on | `off` stops a run from being told about [the browser](#the-browser) |
| `MSF_MCP_URL`, `MSF_MCP_TOKEN` | unset | Your own [Metasploit](#metasploit)'s MCP server and its token. Unset: no Metasploit |
| `RECON_PROFILE` | `recon-balanced` (`recon-open` without an Anthropic key) | Model profile for [supervised recon](#supervised-recon): `recon-open`, `recon-nvidia` (NVIDIA NIM, opt-in), `recon-balanced`, `recon-quality`; `RECON_PROFILES_FILE` adds your own (JSON) |
| `RECON_EXECUTOR_MODEL`, `RECON_TRIAGE_MODEL`, `RECON_VERIFY_MODEL`, `RECON_ESCALATE_MODEL` | from the profile | One recon role's model, as `provider/model` |
| `RECON_ESCALATE_AFTER` | `2` | Stuck rounds before the executor moves to the escalation model |

Releases are on the [releases page](https://github.com/cintelis/bugxhunter-runner/releases).
See [SECURITY.md](SECURITY.md) to verify one by hand, or to report a vulnerability.

## Releases

Every published release, newest first. Each is signed with the Cintelis release key;
`scripts/verify-release.sh` refuses anything that isn't. A release ships an **app** archive (the
compiled server and web app, runnable with Node and no Docker), a **deploy** archive
(`docker-compose.yml` and the setup scripts, pinned to that version's images), `images.txt` (both
GHCR images by digest) and the signed `checksums.txt` that covers them all.

<!-- releases:start -->
| Release | Published | Checksums | Signature | Signature check | Build |
| --- | --- | --- | --- | --- | --- |
| [v0.21.0](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.21.0) | 2026-11-30 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.21.0/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.21.0/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/46416679230) |
| [v0.20.0](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.20.0) | 2026-11-30 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.20.0/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.20.0/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/46396900409) |
| [v0.19.0](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.19.0) | 2026-11-30 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.19.0/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.19.0/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/46377177058) |
| [v0.18.4](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.18.4) | 2026-11-30 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.18.4/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.18.4/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/46346632402) |
| [v0.18.3](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.18.3) | 2026-11-30 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.18.3/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.18.3/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/46332267984) |
| [v0.18.2](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.18.2) | 2026-11-29 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.18.2/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.18.2/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/46318014616) |
| [v0.18.1](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.18.1) | 2026-11-29 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.18.1/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.18.1/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/46274266086) |
| [v0.18.0](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.18.0) | 2026-11-29 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.18.0/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.18.0/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/46268874442) |
| [v0.17.0](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.17.0) | 2026-11-29 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.17.0/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.17.0/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/46239563152) |
| [v0.16.0](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.16.0) | 2026-11-28 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.16.0/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.16.0/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/46203623294) |
| [v0.15.0](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.15.0) | 2026-11-28 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.15.0/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.15.0/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/46149894002) |
| [v0.14.2](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.14.2) | 2026-11-28 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.14.2/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.14.2/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/46143980639) |
| [v0.14.1](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.14.1) | 2026-11-28 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.14.1/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.14.1/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/46133759150) |
| [v0.14.0](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.14.0) | 2026-11-28 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.14.0/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.14.0/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/46114310511) |
| [v0.13.0](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.13.0) | 2026-11-27 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.13.0/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.13.0/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/45992894056) |
| [v0.12.0](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.12.0) | 2026-11-27 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.12.0/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.12.0/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/45961143760) |
| [v0.11.1](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.11.1) | 2026-11-27 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.11.1/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.11.1/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/45953964866) |
| [v0.11.0](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.11.0) | 2026-11-26 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.11.0/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.11.0/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/45788161293) |
| [v0.10.0](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.10.0) | 2026-11-21 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.10.0/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.10.0/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/44896163152) |
| [v0.9.7](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.9.7) | 2026-11-19 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.9.7/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.9.7/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/44437259098) |
| [v0.9.6](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.9.6) | 2026-11-18 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.9.6/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.9.6/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/44381703840) |
| [v0.9.5](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.9.5) | 2026-10-29 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.9.5/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.9.5/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/40882124130) |
| [v0.9.4](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.9.4) | 2026-10-29 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.9.4/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.9.4/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/40877466861) |
| [v0.9.3](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.9.3) | 2026-10-29 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.9.3/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.9.3/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/40817756725) |
| [v0.9.2](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.9.2) | 2026-10-28 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.9.2/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.9.2/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/40789797062) |
| [v0.9.1](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.9.1) | 2026-10-28 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.9.1/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.9.1/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/40783886380) |
| [v0.9.0](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.9.0) | 2026-10-28 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.9.0/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.9.0/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/40700626754) |
| [v0.8.7](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.8.7) | 2026-10-28 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.8.7/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.8.7/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/40622263442) |
| [v0.8.6](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.8.6) | 2026-10-27 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.8.6/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.8.6/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/40601789047) |
| [v0.8.5](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.8.5) | 2026-10-21 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.8.5/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.8.5/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/39618294874) |
| [v0.8.4](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.8.4) | 2026-10-21 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.8.4/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.8.4/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/39600671629) |
| [v0.8.3](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.8.3) | 2026-10-21 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.8.3/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.8.3/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/39593447575) |
| [v0.8.2](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.8.2) | 2026-10-21 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.8.2/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.8.2/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/39570620468) |
| [v0.8.1](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.8.1) | 2026-10-09 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.8.1/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.8.1/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/37888271992) |
| [v0.8.0](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.8.0) | 2026-10-09 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.8.0/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.8.0/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/37885369502) |
| [v0.7.0](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.7.0) | 2026-10-08 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.7.0/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.7.0/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/37718565914) |
| [v0.6.0](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.6.0) | 2026-10-08 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.6.0/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.6.0/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/37705423314) |
| [v0.5.0](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.5.0) | 2026-10-07 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.5.0/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.5.0/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/37702342512) |
| [v0.4.0](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.4.0) | 2026-10-07 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.4.0/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.4.0/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/37640130325) |
| [v0.3.0](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.3.0) | 2026-10-07 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.3.0/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.3.0/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/37636400569) |
| [v0.2.0](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.2.0) | 2026-10-07 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.2.0/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.2.0/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/37618237000) |
| [v0.1.0](https://github.com/cintelis/bugxhunter-runner/releases/tag/v0.1.0) | 2026-10-07 | [checksums.txt](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.1.0/checksums.txt) | [checksums.txt.sig](https://github.com/cintelis/bugxhunter-runner/releases/download/v0.1.0/checksums.txt.sig) | ✅ release key | [workflow run](https://github.com/cintelis/bugxhunter-runner/actions/runs/37597898761) |

Signature check: `checksums.txt.sig` verified against the release key (`SHA256:RY9yd61LBZCa5WrzSkEet+1Dnt2zVu9zpMRbZMWIV+I`)
when this table was generated by `scripts/release-table.sh`. To check a download
yourself, see [SECURITY.md](SECURITY.md#verifying-a-release-yourself).
<!-- releases:end -->

To use a release, verify it first (`scripts/verify-release.sh vX.Y.Z`, see
[SECURITY.md](SECURITY.md)), then either unpack the deploy archive and run `docker compose pull
&& docker compose up -d` (its `VERSION` file pins the images), or unpack the app archive and run
`npm ci --omit=dev && NODE_ENV=production node server/dist/index.js`.

## Development

To contribute, read [CONTRIBUTING.md](CONTRIBUTING.md) first: it covers setup, what a pull
request needs and which changes get a closer look.

```bash
npm run check        # typecheck + lint + unit tests (what CI runs)
npm run typecheck    # tsc, both workspaces
npm run lint         # eslint (typescript-eslint + react-hooks), warnings fail
npm test             # vitest: the pure logic in server/src and web/src
npm run build        # web -> web/dist, server -> server/dist (what the Docker image ships)
```

GitHub Actions: `ci.yml` runs the checks (including the render service's Python tests) and builds the Docker images on every push and PR,
`codeql.yml` scans for security issues weekly and on PRs, `docker-publish.yml` pushes the images to
GHCR (`ghcr.io/cintelis/bugxhunter-runner`, `bugxhunter-agent` and `bugxhunter-render`) on `master` and on `v*` tags, and Dependabot
keeps npm, Actions and base images current.

Server and browser share one type contract in `shared/` (`agent.d.ts`, `scx.d.ts`): the server's
event mapping must produce those shapes and the client consumes them, so a change on either side
fails the other's type-check.

## Releasing

Bump `version` in `package.json`, then tag and push; the release workflow checks, builds the
archives and the versioned images with provenance attestations, and creates a **draft**. Then sign
it with the offline release key, which verifies the draft's attestations and checksums first and
publishes it:

```sh
git tag -a v1.0.0 -m "BugXHunter v1.0.0"
git push origin v1.0.0
# once the workflow finishes (10-15 minutes, the agent image is large):
scripts/sign-release.sh v1.0.0
```

On Windows, run the signing script from PowerShell through Git Bash:
`& 'C:\Program Files\Git\bin\bash.exe' scripts/sign-release.sh v1.0.0`.
It asks for the key's passphrase once. Only admins can push `v*` tags.

After publishing, the script regenerates the release table above (`scripts/release-table.sh`)
and opens a pull request for it that merges itself once CI passes.

Publishing the release (the signing script's last step) also publishes the npm package:
the workflow's `npm` job runs on the *release published* event, so npm never carries an
unsigned release (`npm run pack:npm` assembles it from the same build, with provenance). That needs the package's **trusted
publisher** on npmjs.com set to this repository and `release.yml`, once; no npm token is stored.

## Layout

| Path | Role |
|---|---|
| `server/src/opencode.ts` | Starts/stops the OpenCode server, one SDK client per project folder, event mapping |
| `server/src/index.ts` | Express: `/api/agent/*` (OpenCode, recon), `/api/chat`, `/api/models`, `/api/kb` (the Playground), `/api/vault`, and `/api/capture/session` (the browser extension's post) |
| `server/src/recon.ts`, `recon-driver.ts`, `recon-run.ts` | Supervised recon: the model router, the approval gate and the agents' prompts; the driver loop (main loop, chain pass, retest, leads) and its parsers; the OpenCode side of a turn |
| `server/src/recon-evidence.ts` | What a run's commands really returned, and the check of the verifier's quotes against it |
| `server/src/recon-memory.ts`, `recon-session.ts` | Finished runs per target, and captured logged-in sessions with their pairing codes: both sealed with the vault key |
| `server/src/recon-batch.ts` | Concurrency mode: the queue of targets, the cap on workers and the batch's token ceiling |
| `web/src/ReconPanel.tsx`, `BatchPanel.tsx`, `reconView.ts` | Recon's start dialog and results, the batch panel, and the wording both show (kept apart so it can be tested) |
| `web/public/bxh-extension/` | The browser extension that sends a logged-in session to the runner; served as a zip (`server/src/zip.ts`) |
| `server/src/scx.ts`, `rag.ts` | SCX client and in-memory knowledge base (Playground) |
| `server/src/providers.ts`, `anthropic.ts`, `nvidia-health.ts` | Anthropic / NVIDIA / OpenRouter providers (Claude via the official SDK); hides NVIDIA models whose endpoints are retired |
| `server/src/bedrock.ts` | Amazon Bedrock: which AWS credentials the runner uses (OIDC role, profile, compute role) and the SigV4 signing of each call |
| `server/src/vault.ts`, `auth.ts` | The key vault (passkey-wrapped, sealed at rest) and sign-in |
| `server/src/github.ts`, `github-pr.ts` | GitHub: the sign-in, cloning and the write switch; pull requests, staged in a scratch repository so git never runs inside the agent's clone |
| `server/src/playground-store.ts` | Saved Playground sessions, sealed with the vault key |
| `server/src/render.ts`, `docker/render-server.py`, `docker/drawio_outline.py` | The render service (diagrams, `.drawio` outlines) and the runner's client for it |
| `web/src/Canvas.tsx`, `web/src/canvas/` | The threat-model canvas |
| `web/src/imageAttach.tsx`, `textAttach.ts`, `wire.ts` | Attachments in the Playground's composers (images, draw.io files, Markdown and plain text) and how they are written into the message sent to the model |
| `web/src/intel/`, `web/src/presets.ts`, `docker/agent-AGENTS.md` | The security catalogue (OWASP, ASVS, WSTG, STRIDE, MITRE ATLAS) as data, the prompts built from it, and the agent's methodology, which a test keeps in step with the catalogue |
| `web/src/DrawioBlock.tsx`, `diagrams.ts` | Diagrams in replies |
| `shared/` | Type contract between server and browser |
| `scripts/` | `sign-release.sh` (maintainer, offline key), `verify-release.sh` (users), `release-table.sh`, the release public key |
| `web/src/AgentPanel.tsx` | Runner transcript, approvals and session flow; `DiffModal.tsx` and `QuestionCard.tsx` hold the Changes view and agent questions |
| `web/src/Sidebar.tsx` | Project folder picker (Runner) and model/prompt settings (Playground) |
| `web/src/styles.css`, `brand.tsx`, `Terminal.tsx` | bugxhunter.com theme tokens, the `>_ BugXHunter` wordmark, terminal title bar and typed boot sequence |

## AI assistance

BugXHunter was built with [Claude Code](https://claude.com/claude-code), and the codebase was
reviewed and hardened by [Claude Mythos 5.2](https://www.anthropic.com/claude/mythos) (bug fixes,
the security hardening, tests and CI). The app shows this with Anthropic's Claude wordmark, used
as published. It is a model credit, not an endorsement by Anthropic; the maintainers are
responsible for the code.

## License

[MIT](LICENSE) © Cintelis.

> BugXHunter ships a security-testing toolchain for **authorised** testing only (your own
> systems, labs, CTFs). You are responsible for how you use it.
