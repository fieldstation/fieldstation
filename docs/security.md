# Security

Written for engineers and security reviewers evaluating Fieldstation (`fst`) for their repositories.

Fieldstation is open-source (MIT), runs locally or inside your own GitHub Actions runners, and has no Fieldstation cloud server, account, or telemetry. Each section below states what Fieldstation protects and where its boundaries stop. For a full list of every outbound request, see [What Leaves Your Machine](what-leaves-your-machine.md).

---

## Trust boundaries at a glance

1. **Zero secrets and zero PII in committed config, ledgers, or evidence bundles.**
   `.fieldstation.json`, append-only ledger entries, `fieldstation-evidence/1` bundles, and PR comments reject secrets (GitHub/OpenAI/Anthropic/AWS/JWT/Basic/Bearer tokens, private keys, embedded URL credentials) and personal data (`@`-mentions and email addresses).
2. **Models propose; humans decide.**
   Agent runs and local CLI statuses never emit `sufficiency: "human-confirmed-in-scope"`. Human judgments require explicit `--run-by person`, independence from the PR author and established prompters, and binding to an exact 40-character head commit SHA. Platform commit signature status (`commit.verification.{verified, reason}`) is collected as a strictly non-PII informational signal (never storing signer emails, keys, or raw signature payloads, and never overriding human sufficiency).
3. **Unknown is first-class.**
   Incomplete, inferred, `own-tools`, unserved-head, same-build retest, or no-assertion retest runs never coerce into passes.
4. **Honest provenance.**
   Local laptop runs stay permanently `claimed` / `poster-stated`. Only platform-authenticated CI / GitHub App / OIDC runs may earn `established`.
5. **Human-gated publishing.**
   Nothing publishes to GitHub under a developer's token without explicit interactive human confirmation: `fst publish --run-by person --confirm` fails closed on non-TTY `stdin` and prompts on an interactive TTY after showing a 3-part approval summary (who/what produced the run, exact target + 40-char head SHA + GitHub surfaces, and exact data leaving the machine). `fst triage` renders the same 3-part summary in its localhost confirmation modal. Headless `--ci` publishing works only inside GitHub Actions.

---

## Credential handling & OS keyring

- Staging credentials (`basicAuth`, custom `headers`, `cookies`, `storage`, and `formLogin`) are stored only in macOS Keychain (`/usr/bin/security -i`), Linux `libsecret` (`secret-tool`), Windows DPAPI (`CurrentUser`, piped over PowerShell `stdin`/`stdout`), or a pluggable external user-presence helper configured via `FIELDSTATION_SECRET_HELPER` (e.g., Touch ID / biometric keychain wrapper or 1Password `op`), piped over `stdin` so values never appear in process `argv` or shell history.
- Optional GitHub publish token retrieval can also be gated behind a user-presence helper via `FIELDSTATION_GITHUB_TOKEN_HELPER` (absolute path, `shell: false`, fails closed without falling back to ambient tokens).
- Every credential slot is bound to explicit allowed origin(s). `fst verify` and `fst retest` verify every target origin against the slot's allowlist before launching Chrome or injecting credentials.
- Inside Chrome, `AccessController` intercepts requests via CDP `Fetch` on every hop (including redirects and auto-attached OOPIFs): credentials are injected only on allowlisted origins, and `Cookie` headers are stripped on every cross-origin hop (preventing even same-host different-port RFC 6265 cookie leaks).
- Session values, basic-auth tokens, header values, URL tokens, and common secret patterns are scrubbed (`[redacted]`) from snapshots, console logs, network summaries, `replay.json`, and `notes.json`.
- Before returning or saving a screenshot, Fieldstation scans rendered page text; if any configured secret or baseline secret pattern is visible on screen, the screenshot is **withheld** from the agent and blocked from GitHub uploads.

**What this does not cover:**
- If your app renders real customer PII (names, addresses, account records) that does not match a configured credential or secret pattern, Fieldstation does not redact customer business data — test against staging/test data.
- Local run directories (`.fieldstation/runs/`) are written with `0o700`/`0o600` permissions and rely on your OS disk encryption (FileVault on macOS, LUKS on Linux, BitLocker on Windows).

---

## Agent confinement & prompt injection

Any untrusted text an agent reads — a PR body, a staging page, or user-submitted content on staging — can attempt prompt injection. No LLM is immune to prompt injection, so Fieldstation limits what a steered agent can reach:

- **Host-fenced (`--restricted`):** Strips `GITHUB_TOKEN`, `GH_TOKEN`, `GITHUB_PAT`, `NPM_TOKEN`, `NODE_AUTH_TOKEN`, `AWS_*`, and `XDG_RUNTIME_DIR`; runs in a fresh empty working directory so untrusted repo hooks or configs do not auto-load; configures only Fieldstation's narrow MCP server; and enables each CLI's restriction flags (`claude --restricted --strict-mcp-config --tools ""`, `codex exec --sandbox read-only` with only `mcp_servers.fieldstation` pre-approved, `gemini --sandbox --allowed-mcp-server-names fieldstation` excluding shell/write/web tools).
  - *Limit:* Because the agent still runs as your OS user, enforcement rests on the agent CLI's own sandbox/permission checks. A bug in the agent CLI could let it reach files or keyrings accessible to your user account. Fieldstation labels these runs `confinement: "agent-settings"` (`confined: false`).
- **Container-confined (`--container`):** Adds an OS-level Docker or Podman boundary (`--rm`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--read-only`, bounded `--tmpfs /tmp`, `--pids-limit`, `--memory`, strict non-root numeric `UID:GID`, `--userns=keep-id` on Podman). Never mounts host `$HOME`, `~/.ssh`, OS keyrings, or container sockets. Only the selected adapter's model API env keys are forwarded via value-less `-e KEY` flags (never on argv). Chrome, cookies, and OS Keychain stay 100% on the host.
  - *Limit:* Containers share the host kernel and have outbound network access to reach the model provider API. A kernel/container escape or an agent exfiltrating visible page text through its model API prompt is outside container scope. Fieldstation labels these runs `confinement: "container"` (`confined: true`).
- **Unconfined (`--executor own-agent` or without `--restricted`/`--container`):** Runs with the agent's full user permissions. Fieldstation still keeps credentials out of its prompts and captures, but cannot stop the agent from reading your keyring directly. `passwords_hidden_count` is honestly recorded as `0`.

Across all three layers, Fieldstation's MCP bridge exposes **no GitHub publishing, judgment, or sufficiency tools** to the agent. Under `--restricted` and `--container`, a steered agent also has no shell or GitHub token access to invoke `fst publish` or `fst judge` directly. (An unconfined agent still runs with your full shell and user permissions — including any local CLI or token your user can invoke — which is why `--restricted` or `--container` should be used for untrusted pages and why local runs remain `claimed` rather than `established`.)

---

## Ephemeral localhost triage server (`fst triage`)

`fst triage <run-id>` serves an ephemeral review page on `127.0.0.1` (random port) using Node's built-in `node:http`:

- Protected by a per-session 256-bit random token, constant-time token comparison, `Origin` CSRF validation, strict Content-Security-Policy, and symlink-escape checks on capture/run files.
- Withheld captures are never served or uploaded.
- One-click **Post to GitHub** verifies bundle SHA-256 integrity, head SHA match, explicit modal confirmation, and `--run-by person` semantics before calling the publisher.
- Exits automatically when you click **Finish** (or press `Ctrl+C`).

---

## GitHub Actions & fork PR safety (`action.yml`)

- **Zero browser binaries in CI:** `packages/core` has zero runtime dependencies and `packages/github` + CI CLI paths never import `@fieldstationsh/verifier` (enforced by automated DAG tests on compiled `dist/`).
- **Fork-safe checkout:** Both `fst init --with-workflow` and [README.md](../README.md) check out `ref: ${{ github.event.pull_request.base.ref }}` with `persist-credentials: false`, never `pull_request_target` with untrusted head code.
- **No shell interpolation of inputs:** All `action.yml` and `release.yml` steps pass GitHub expressions through `env:` variables rather than inline `${{ ... }}` inside `run:` scripts.
- **Same-repo publish guard:** `action.yml` skips publishing on fork PRs (`head.repo.full_name == github.repository`).

---

## Ledger integrity & limitations

- Ledgers are append-only JSONL files where each entry carries a SHA-256 hash chain over canonical JCS JSON, and `fieldstation-evidence/1` bundles carry a SHA-256 integrity digest verified on read and ingestion.
- Local-only `notes.json` titles and summaries are cross-checked against the hashes sealed in `bundle.json`; tampered or mismatched notes are rejected and never displayed as verified.
- **Optional SSH/hardware signing (`--sign`):** `fst judge`, `fst accept-risk`, and `fst triage` can sign canonical JCS payloads (`fieldstation-judgment/1` / `fieldstation-evidence/1`, bound to the exact 40-char `head_sha` and `bundle_sha256`) using standard `ssh-keygen -Y sign` via `SSH_AUTH_SOCK` / `user.signingkey` (compatible with YubiKey `ed25519-sk`, 1Password SSH Agent, macOS Secure Enclave / Secretive, and on-disk keys). `fst collect --bundle --allowed-signers <file>` verifies detached `bundle.sig.json` signatures at the boundary via `ssh-keygen -Y verify`, storing only non-PII `SHA256:...` fingerprints and governed principal slugs (never raw signatures or emails). Unsigned and locally verified runs stay `claimed`; author-signed judgments still fail independence; only CI verification against a governed `allowed_signers` list upgrades bundle provenance to `established` (while `sufficiency` still requires an independent human).
- *Limit:* On a developer laptop without CI-verified SSH signing, a local hash chain detects accidental corruption and casual edits, not a malicious user with full write access to their own disk rewriting an unanchored local file. That is why unsigned and locally verified runs stay permanently `claimed` rather than `established`.

---

## Reporting a vulnerability

See [SECURITY.md](../SECURITY.md) for how to report a security issue privately.
