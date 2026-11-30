# Security

## Reporting a vulnerability

Please report privately through GitHub:
**[Report a vulnerability](https://github.com/cintelis/bugxhunter-runner/security/advisories/new)**.
Don't open a public issue for security problems.

## How releases are protected

- **Signed.** Every release's `checksums.txt` is signed with the Cintelis
  release key, an Ed25519 key kept offline by the maintainer and never
  stored on GitHub. It covers the release archives and `images.txt`, which
  pins the container images (runner, agent, agent-slim and render) by digest. `scripts/verify-release.sh` refuses
  any release whose signature doesn't verify.
- **Built by CI, with provenance.** Release archives and images are built by
  this repository's release workflow and carry a signed build-provenance
  attestation. The workflow produces a *draft*; the maintainer checks the
  attestations and checksums before signing and publishing it
  (`scripts/sign-release.sh`).
- **Protected tags.** Only repository admins can create, move or delete
  `v*` tags.
- **Pinned dependencies.** npm packages are pinned by hash in the lockfile;
  the release workflow's GitHub Actions are pinned to commits; the agent
  image's security tools are pinned to specific versions. CodeQL scans every
  change and weekly, and Dependabot tracks updates.

## The key vault

API keys and other secrets the app holds are sealed at rest in `vault.json`
(`shared/vault.d.ts` is the format). What an attacker who copies the file, the
`runner-data` volume or the whole container gets is ciphertext and wrapped keys.

- **One touch, two factors.** The passkey's key-encryption key is HKDF-SHA-256
  over its WebAuthn PRF output (an HMAC computed inside the authenticator; the
  seed never leaves it), and every PRF evaluation requires user verification
  (biometric or PIN) on the device: possession plus something you know or are.
  A recovery code (128 random bits, shown once) and an optional backup
  passphrase (PBKDF2-SHA-256, 600k iterations) are separate ways in, each
  wrapping the same data key.
- **Symmetric only.** AES-256-GCM, HKDF-SHA-256, PBKDF2-SHA-256 (600k iterations)
  and the PRF. No RSA or elliptic-curve step protects the data, so the design does
  not depend on anything a quantum computer is expected to break; 256-bit
  symmetric keys keep their margin against Grover's algorithm.
- **The server never sees a factor.** The browser derives the key-encryption key,
  unwraps the data key and hands only that to the backend, which keeps it in memory
  until the vault is locked, the process exits, or `OPEN_RUNNER_VAULT_IDLE_MINUTES`
  (default 120) pass without a model call or an API write. Items are bound to their
  names (AES-GCM additional data), so a ciphertext can't be moved between names.
- **The agent never sees the key.** In Docker it talks to a key-injecting proxy.
  In local mode the backend removes every secret from its environment before
  OpenCode is spawned, since the agent's shell inherits that environment.
- **Sign-in is the passkey.** No passwords exist. With a vault present, every API
  call needs a session issued for a WebAuthn assertion the server verified:
  single-use challenge, allowed origin, relying-party hash, user-presence and
  user-verification flags, signature against the public key captured at
  enrolment, and a monotonic counter where the authenticator keeps one. The
  backup passphrase and the recovery code sign in by proving possession of the
  vault key. Without a vault the app is open, on localhost only, behind the
  Host-header guard.
- **Break-glass is on the server only.** Losing the passkey and the recovery
  code means the secrets are gone; `npm run vault:reset` deletes the vault from
  the server's files and reopens the app for a new setup. No network request
  can do that.
- **Not covered.** A compromise of the running backend while unlocked exposes
  what it holds in memory; that is inherent to a server that uses the key. Model
  inputs and tool output go to the model provider in plaintext; the vault seals
  secrets, not engagements.

## The GitHub sign-in

The runner signs in to the public BugXHunter GitHub App with the device flow (no client secret
exists, so there is nothing to leak from an open-source build). A user token reaches only the
repositories the app was installed on. Revoke it any time under *Settings → Applications*.

The token pair lives in the vault like the model keys (in memory until a vault exists), is handed
to git through a process-scoped config entry (`GIT_CONFIG_*`, so it is not on a command line and
not in the clone's `.git/config`; credential helpers are disabled so nothing caches it), and never
reaches the agent. The agent container receives a plain working copy in the shared workspace with
an `https://github.com/...` origin and no credentials: it can read and scan the code, and cannot
fetch, push or reach any other repository.

**Writing is off by default.** The app can be granted *Contents* and *Pull requests: read and
write*, so the token may be able to write; what stops it is the runner. Every write goes through
one switch ("Allow pull requests"), which is off until a signed-in person turns it on, is kept on
the runner (sealed in the vault, or in memory when there is none) and can be pinned off with
`GITHUB_WRITE=0`. Turning it on or off, and every pull request opened or refused, is in the audit
log. An installation made before the app asked for write access stays read-only on GitHub's side
until its owner accepts the new permissions.

With the switch on, the runner does one thing: on a person's request in the UI, it pushes the
files they chose as one commit on a new branch and opens a pull request.

- The push is create-only, so it cannot move an existing branch, and the default branch is
  refused before anything is sent.
- Each file is sent back with the id of the content that was shown for review, and a file that
  changed since is refused.
- The clone is the agent's to write, `.git` included, and a hook, an `fsmonitor` command or a
  filter in a repository's configuration runs in whichever process runs git there. The runner
  therefore never runs git inside the clone for a pull request. It stages the working files into
  a scratch repository in its own temp folder, which the agent cannot see, and reads only the
  checked-out branch and commit from the clone's `.git`, as plain files. Links in the working
  copy are committed as links, never followed, and a clone that has been replaced by a link is
  refused.

The agent still decides what the files say, and it reads content from targets and repositories
that may be written to mislead it. The review before the push is the control for that: read the
diff as you would a stranger's pull request.

## Verifying a release yourself

The release public key:

```
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOCB3IaMc3Lc4JvPv6rWCVLpTjmvvPrhFFPST0NSsypP cintelis-release
```

Fingerprint: `SHA256:RY9yd61LBZCa5WrzSkEet+1Dnt2zVu9zpMRbZMWIV+I`

It is also published on our domain, so you can cross-check it through a
second channel: <https://cintelis.ai/.well-known/cintelis-release.pub>

The quick way, from a folder holding whatever you downloaded:

```sh
scripts/verify-release.sh v1.2.3
```

By hand:

```sh
# 1. the checksums are signed by the release key
echo 'bugxhunter-release namespaces="bugxhunter-release" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOCB3IaMc3Lc4JvPv6rWCVLpTjmvvPrhFFPST0NSsypP' > allowed_signers
ssh-keygen -Y verify -f allowed_signers -I bugxhunter-release -n bugxhunter-release \
  -s checksums.txt.sig < checksums.txt

# 2. your archives (and images.txt) match the signed checksums
sha256sum --ignore-missing -c checksums.txt

# 3. pull the images by the digests in the signed images.txt, not by tag
while read -r ref; do docker pull "$ref"; done < images.txt

# 4. optionally, they were built by this repository's release workflow
gh attestation verify bugxhunter-runner_<version>_app.tar.gz --repo cintelis/bugxhunter-runner
gh attestation verify oci://ghcr.io/cintelis/bugxhunter-runner:v<version> --repo cintelis/bugxhunter-runner
```
