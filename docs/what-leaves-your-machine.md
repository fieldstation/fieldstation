# What Leaves Your Machine

Fieldstation is a local CLI (`fst`) and a single-repo GitHub Action. It has no Fieldstation server, no account, no license check-in, and no telemetry, analytics, or crash reports.

Everything it records — ledgers, evidence bundles, redacted notes, replay steps, and screenshots — stays on your machine (or inside your own GitHub Actions runner during a CI run). Deterministic retests (`fst retest`) replay locally in Chrome/Chromium with zero model calls; nothing leaves your machine to an AI provider during a deterministic replay.

Here is everything that does leave your machine, and where it goes.

---

## In short

- **No Fieldstation server and no telemetry.** Fieldstation never phones home to a Fieldstation backend and never collects usage metrics.
- **Headless CI mode (`fst collect`, `fst brief`, `fst publish`, `action.yml`) talks only to GitHub.** It uses zero browser binaries and sends nothing to any AI model provider.
- **Deterministic retests (`fst retest`) send nothing to a model provider.** Steps replay locally in Chromium against your target URL.
- **Local verification (`fst verify`) sends what the agent sees to your chosen model provider.** What the agent reads of your preview goes to Anthropic (Claude Code), OpenAI (Codex), Google (Gemini CLI), or whichever provider your `--executor own-agent` uses, under your own account or API key. If the app is your company's, use your company's plan or key.
- **Fieldstation never hands the agent your staging credentials.** Basic Auth, custom headers, session cookies, origin-scoped web storage, and form login secrets stay in your OS Keychain (`security`), Linux `libsecret` (`secret-tool`), Windows DPAPI (`CurrentUser`), or a pluggable user-presence helper (`FIELDSTATION_SECRET_HELPER`), are injected by Fieldstation's browser harness only on allowlisted origins, and are replaced with `[redacted]` in logs, snapshots, replay manifests, and notes. Screenshots displaying a detected secret are withheld from both the agent and GitHub uploads.
- **Nothing publishes to GitHub under your token without explicit interactive confirmation.** Local `fst publish --run-by person --confirm` refuses non-TTY `stdin` and requires typing `y`/`yes` after reviewing the 3-part approval summary (source/confinement, target PR + 40-char commit SHA + surfaces, and exact attached/withheld data). `fst triage` renders the same 3-part summary in its confirmation modal. In CI, `action.yml` publishes only on same-repo PRs when `--ci` is explicitly passed.

---

## To your AI model provider (during `fst verify` only)

When you run `fst verify`, Fieldstation launches your chosen coding agent (`claude-code`, `codex`, `gemini-cli`, or `own-agent`) connected to Fieldstation's local MCP bridge. What the agent reads goes to that agent's provider under your own sign-in or API key:

- The verification prompt (target origin, review depth, matched high-risk policy guidance from `.fieldstation.json`).
- Redacted page snapshots (`snapshot` text and interactive controls), redacted console logs, and redacted network status summaries (zero cookies, zero `Authorization` headers, zero configured secret headers).
- Non-withheld PNG screenshots captured by Fieldstation's browser harness. If a screenshot is found to display a configured credential, session token, or baseline secret pattern, its pixels are withheld from the agent.

Fieldstation does **not** proxy or inspect your agent's API traffic to Anthropic, OpenAI, or Google. Your agent talks to its provider directly using the API key or local sign-in you already configured.

> **Test data warning:** A signed-in page that displays real customer data sends that rendered text and non-withheld screenshot to your model provider, just as pasting it into your coding agent would. Always verify against test data.

---

## To your application / staging preview (during `fst verify` and `fst retest`)

Fieldstation launches your locally installed Chrome or Chromium in a fresh temporary profile (no Playwright download, no reuse of your personal browser profile) and navigates only to allowlisted `http(s)` origins:

- Configured `basicAuth`, `headers`, `cookies`, and origin-scoped web `storage` from your OS keyring slot are injected strictly on allowlisted origins.
- On any cross-origin redirect, subframe, or navigation outside the allowlist, Fieldstation injects nothing and strips `Cookie` headers so session cookies cannot leak across origins or ports.
- Interactions (`click`, `type`, `press`) execute inside your target environment just as a human tester would. Point Fieldstation at a preview or staging environment, not production with destructive test flows.

---

## To GitHub (via `GITHUB_TOKEN` or `gh`)

- **Reading (`fst collect`):** Reads PR metadata, commits (including non-PII `commit.verification.{verified, reason}` signature status — never signer emails or signature payloads), reviews, changed files, commit statuses, check runs, and compare diffs (for `git patch-id` reconciliation) over GitHub's REST API (`GET` only).
- **Writing (`fst publish` or confirmed Post to GitHub in `fst triage`):** Writes only when explicitly triggered with `--run-by person --confirm` (local) or `--ci` (GitHub Actions on same-repo PRs):
  - One SHA-bound commit status (`Fieldstation`) on the PR head SHA.
  - One upserted concise PR comment (sanitized — zero raw secrets, zero emails, backticked logins instead of `@`-mentions).
  - Optionally, one additive Markdown PR Artifact (`gh pr-artifact publish --type generic --commit <sha>`) with any non-withheld screenshots you explicitly attach. Withheld screenshots are never uploaded.

---

## What stays on your machine

- **Ledger and run store (`.fieldstation/` by default, or `--tenant <dir>`):** Append-only hash-chained PR ledgers (`*.jsonl`), local `identity-map.json`, verification runs (`bundle.json`, `replay.json`, local-only redacted `notes.json`, and `captures/*.png` written with `0o600` permissions). Add `.fieldstation/` to `.gitignore` (`fst init --gitignore`).
- **Credentials & signing keys:** Staging credentials are stored exclusively in macOS Keychain (`/usr/bin/security`), Linux `libsecret` (`secret-tool`), Windows DPAPI (`CurrentUser`), or an external user-presence helper (`FIELDSTATION_SECRET_HELPER`), piped over `stdin` and never written to `.fieldstation.json`, ledgers, or evidence bundles. Optional SSH signing (`--sign`) delegates directly to your local `ssh-keygen` / `SSH_AUTH_SOCK` (private keys never leave your hardware key or SSH agent), and ledgers record only non-PII `SHA256:...` fingerprints and governed principal slugs. Optional GitHub token retrieval can also use `FIELDSTATION_GITHUB_TOKEN_HELPER`.
- **Ephemeral agent config:** Temporary `0o600` MCP config directories (and, for host-run `codex` without an API key, an ephemeral `0o600` copy of `auth.json`) are created per run and recursively deleted when the agent exits.

---

## What the agent can reach — and what it cannot

Fieldstation supports three isolation layers and records honestly in every `bundle.json` which one ran:

| Layer | How you run it | `confinement` in bundle | What holds the line |
| --- | --- | --- | --- |
| **1. Unconfined own agent** | `--executor own-agent` (or first-class adapter without `--restricted`/`--container`) | `"none"` (`own_agent: true` for `own-agent`) | Fieldstation still injects credentials and withholds secret screenshots, so passwords never enter prompts or captures — **but** the agent runs with your shell and files and could read anything you can read (including your OS keyring). `passwords_hidden_count` is honestly reported as `0`. |
| **2. Host-fenced first-class agent** | `--executor claude-code\|codex\|gemini-cli --restricted` | `"agent-settings"` (`fenced: true`, `confined: false`) | Runs in an isolated empty working directory with stripped `GITHUB_TOKEN`/`GH_TOKEN`/`NPM_TOKEN`/`AWS_*`/`XDG_RUNTIME_DIR` env vars, a strict Fieldstation-only MCP config, and each CLI's own restriction flags (`claude --restricted --strict-mcp-config --tools ""`, `codex exec --sandbox read-only` with only `fieldstation` MCP pre-approved, `gemini --sandbox --allowed-mcp-server-names fieldstation` excluding shell/write/web tools). Enforced by the agent CLI's own permission checks — a bug in the agent CLI could still bypass host fencing. |
| **3. Container-confined agent** | `--executor claude-code\|codex\|gemini-cli --container` | `"container"` (`confined: true`) | Runs the agent inside an ephemeral non-root Docker/Podman container (`--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--read-only`, `--pids-limit`, `--memory`, zero host `$HOME`, zero Docker socket, zero OS keyring access). Chrome, staging cookies, and OS Keychain remain 100% on the host and connect over an authenticated per-run `0o600` Unix socket (Linux) or loopback Bearer bridge (macOS). Fails closed if Docker/Podman or the image is unavailable — never silently falls back to host execution. |

For the full threat model and prompt-injection analysis, see [Security](security.md).
