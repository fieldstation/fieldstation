# Fieldstation (`fst`)

**Proof-before-review for every pull request.**

Fieldstation combines two complementary capabilities behind one CLI (`fst`) and one repo config (`.fieldstation.json`):

1. **Headless PR Referee & Brief (100% of PRs — CI or local CLI, zero browser dependencies):**
   Collects commits, checks, reviews, and governed path policies into an append-only, hash-chained ledger. Answers in one screen whether checks ran on the **exact head SHA**, whether an **independent human** (not the PR author or an AI bot) verified and approved, and reconciles squash/rebase merges via `git patch-id`.
2. **Local Credential-Blind Behavioral Verifier (UI & high-risk PRs — optional, lazy-loaded locally only):**
   Drives a local Chromium instance over zero-dependency raw CDP with per-origin `Fetch` auth/header injection, CDP-free cookie isolation, OS Keychain / `libsecret` / Windows DPAPI credential storage, screenshot secret-withholding, build meta-tag verification, 0-token deterministic retests, and an ephemeral `localhost` human triage page — using your own coding agent (Claude Code `--restricted`, Codex, Gemini CLI, or any MCP-capable agent).

### Separation of Execution and Authority

Fieldstation keeps agent execution, staging credentials, and PR approval in separate lanes (see [What Leaves Your Machine](docs/what-leaves-your-machine.md) and [Security](docs/security.md)):

1. **Your agent drives the browser** — runs locally (`none`, host-fenced `agent-settings` via `--restricted`, or OS-isolated `container` via `--container`), never seeing staging credentials or GitHub tokens.
2. **Fieldstation holds the credentials** — stores secrets in your OS keyring, injects origin-bound auth/headers over raw CDP, strips cross-origin cookies, and withholds screenshots that expose secrets.
3. **An independent human holds the gavel** — visually triages captures on `localhost`, binds evidence to an exact 40-char commit SHA, and gates GitHub publishing behind explicit human confirmation.

---

## Quick Start

Requires **Node.js 24+**.

```bash
# Install globally (exposes both `fieldstation` and `fst`)
npm install -g fieldstation
fst --help

# Or run directly without installing
npx fieldstation init --yes --with-workflow --gitignore
npx fieldstation doctor

# Scoped CLI package also works directly
npx @fieldstationsh/cli --help
```

Developing from a source checkout (requires **pnpm 12+**, `packageManager: pnpm@12.14.0`):

```bash
pnpm install
pnpm build && pnpm check
pnpm fst --help
```

### 1. Headless CI Ledger Mode (100% of PRs)

Scaffold `.fieldstation.json` and a fork-safe GitHub Actions workflow in one command:

```bash
fst init --yes --with-workflow --gitignore
fst doctor --ci
```

Or add the bundled headless GitHub Action ([`action.yml`](action.yml) — zero Chromium/Playwright dependencies) manually. Always check out the **trusted base branch** (`ref: ${{ github.event.pull_request.base.ref }}`) so untrusted fork PRs cannot modify `.fieldstation.json`:

```yaml
name: Fieldstation PR Brief

on:
  pull_request:
  pull_request_review:
    types: [submitted, dismissed]

jobs:
  verify-brief:
    runs-on: ubuntu-latest
    permissions:
      actions: read
      checks: read
      contents: read
      issues: read
      pull-requests: write
      statuses: write
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.base.ref }}
          persist-credentials: false

      - uses: fieldstation/fieldstation@v0.4.0
        with:
          github-token: ${{ secrets.GITHUB_TOKEN }}
```

Or run directly from the CLI:

```bash
# Collect PR state & render <= 1 screen human brief
fst collect owner/repo#42 --tenant .fieldstation --tenant-id my-org

# Agent-friendly deterministic JSON (fieldstation-brief/1)
fst brief owner/repo#42 --tenant .fieldstation --json

# Full SOC 2 CC8.1 auditor/handoff record
fst brief owner/repo#42 --tenant .fieldstation --full
```

### 2. Local Credential-Blind Verification, Triage & Retest

Credentials stay in your **OS Keychain** (macOS `security`), **`libsecret`** (Linux `secret-tool`), or **Windows DPAPI** (`CurrentUser`) — never in `.fieldstation.json`, never on CLI argv, and never exposed to the agent.

```bash
# 1. Store origin-bound staging credentials in OS keyring via stdin (never argv)
fst creds set staging-qa --origin https://staging.example.com <<'EOF'
{
  "basicAuth": { "username": "qa", "password": "replace-me" },
  "headers": { "X-Preview-Bypass": "replace-me" }
}
EOF

# Verify slot metadata without printing secrets
fst creds check staging-qa --origin https://staging.example.com

# 2. Run a credential-blind verification against a PR / preview URL
fst verify owner/repo#42 \
  --url https://staging.example.com/checkout \
  --credential-slot staging-qa \
  --restricted

# 3. Visually review non-withheld screenshots, record finding decisions, and optionally
#    sign (`--sign` via ssh-keygen / YubiKey / 1Password / Secretive) or confirm one-click
#    human-gated "Post to GitHub" locally (ephemeral 127.0.0.1 node:http page — zero Electron)
fst triage <run-id> [--sign]

# 4. Ingest the triaged local run into the PR ledger (or pass --ingest on verify/retest when skipping triage)
fst collect owner/repo#42 --bundle .fieldstation/runs/<run-id>/bundle.json

# 5. After pushing a fix commit, replay the recorded steps at 0 LLM tokens
#    (add --expect-text / --forbid-text to verify prior findings automatically, or review fresh captures in `fst triage`)
fst retest <run-id> --head-sha <new-40-char-sha> --credential-slot staging-qa --ingest

# 6. Human-gated publish (interactive TTY 3-part approval prompt; fails closed on non-TTY stdin)
fst publish owner/repo#42 --run-by person --confirm --run <run-id>
```

### 3. First-Class Agent Executors & Optional `--container` Confinement

`fst verify` ships first-class host-fenced (`--restricted`) adapters for **Claude Code** (`claude-code`), **OpenAI Codex CLI** (`codex`), and **Google Gemini CLI** (`gemini-cli`), plus generic **`own-agent`** for any MCP-capable agent:

```bash
# OpenAI Codex CLI (isolated CODEX_HOME + --sandbox read-only)
fst verify owner/repo#42 --url https://staging.example.com/checkout \
  --executor codex --restricted --credential-slot staging-qa

# Google Gemini CLI (strict fieldstation MCP allowlist + --sandbox)
fst verify owner/repo#42 --url https://staging.example.com/checkout \
  --executor gemini-cli --restricted --credential-slot staging-qa

# Any other MCP-capable agent (unconfined, own_agent: true)
fst verify https://staging.example.com/checkout \
  --executor own-agent --agent-cmd my-agent --agent-arg --full-auto
```

For OS/container isolation (`confinement: "container"` → `guarantees.confined: true`), build the reference non-root image ([`docker/verifier-agent.Dockerfile`](docker/verifier-agent.Dockerfile)) and pass `--container` (Chromium, staging cookies, and OS Keychain stay 100% on the host and connect over a per-run `0o600` Unix domain socket with a 256-bit Bearer token):

```bash
# Build reference non-root agent image (opt into the agent CLI you use)
docker build -f docker/verifier-agent.Dockerfile \
  --build-arg INSTALL_CLAUDE=true \
  -t fieldstation/verifier-agent:v0.4.0 .

# Run agent inside a hardened read-only container (--cap-drop=ALL, non-root, zero host $HOME)
fst verify owner/repo#42 --url https://staging.example.com/checkout \
  --executor claude-code --container --credential-slot staging-qa
```

If Docker/Podman or the target image is unavailable, `--container` fails closed with a diagnostic pointing to `fst doctor` (never silently downgrading to host execution).

---

## Configuration (`.fieldstation.json`)

Place a single `.fieldstation.json` at your repository root (zero secrets, zero personal roster PII, zero `@`-mentions):

```json
{
  "version": "1",
  "profiles": {
    "staging": {
      "origin": "https://staging.example.com",
      "depth": "standard",
      "buildMetaTag": "fieldstation-build"
    }
  },
  "policies": [
    {
      "id": "checkout-verification",
      "version": "1",
      "risk": "high",
      "paths": ["src/checkout/**"],
      "depth": "deep",
      "text": "Checkout changes require behavioral verification on the exact PR head commit.",
      "guidance": "Verify discount clamping, tax calculation, and idempotency."
    }
  ]
}
```

External governed rosters/rules can be merged out-of-band via `--governed <file>` so personal usernames never enter repo-committed config.

---

## CLI Commands & Three Output Tiers

Brief, collection, verification, and retest commands support three output tiers (onboarding, diagnostics, export, and action commands `init`, `doctor`, `export`, `publish`, `creds`, and `triage` support human default and `--json`):
- **Default (human):** ≤ 1 screen at a glance, `<details>` for raw hashes/timelines, backticked logins (zero `@`-mention spam).
- **`--json` (agent):** Compact, bounded, deterministic structured JSON (`fieldstation-init/1`, `fieldstation-doctor/1`, `fieldstation-brief/1`, `fieldstation-status/1`, `fieldstation-export/1`, `fieldstation-export-verify/1`, `fieldstation-export-window/1`, `fieldstation-export-window-verify/1`, `fieldstation-verify/1`, `fieldstation-retest/1`, `fieldstation-triage/1`, `fieldstation-creds/1`).
- **`--full` (auditor):** Complete hash-chained ledger report and replay metadata for SOC 2 CC8.1 archival.

| Command | Mode | Output Tiers | Purpose |
| --- | --- | --- | --- |
| `fst init` | Local / Repo setup | default, `--json` | Scaffold `.fieldstation.json`, fork-safe GitHub Actions workflow (`--with-workflow`), `claims-table-1` PR template (`--with-pr-template`), and `.gitignore` |
| `fst doctor` | CI (`--ci`) / Local | default, `--json` | Non-destructive environment diagnostics (Core/CI + lazy-loaded Local Verifier checks) |
| `fst collect <pr>` | CI / Local | default, `--json`, `--full` | Collect PR state (and optional `--bundle <file>`) into append-only ledger |
| `fst brief <pr>` | CI / Local | default, `--json`, `--full` | Render 3-tier verification brief from local ledger |
| `fst status` | CI / Local | default, `--json`, `--full` | Repo-wide ledger overview across tracked PRs (`--repo`, `--state`, freshness, obligations, export readiness) |
| `fst export <pr \| --all> --out <dir>` / `--verify <dir>` | CI / Local | default, `--json` | Export single-PR or multi-PR release-window zero-PII SOC 2 CC8.1 audit pack (`--repo`, `--state`, `--since`, `--until`, `actions/attest` ready) or verify offline |
| `fst link \| judge \| accept-risk \| retract` | Local / Operator | default, `--json`, `--full` | Record explicit `--run-by person\|agent` judgments & links |
| `fst publish <pr>` | Human-gated or `--ci` | default, `--json` | Publish commit status, single upserted PR comment, and additive Markdown PR Artifact |
| `fst creds <set\|check\|delete\|login> <slot>` | Local only | default, `--json` | Manage origin-bound credentials or capture interactive SSO/MFA/Cloudflare sessions in OS Keychain / `libsecret` / Windows DPAPI |
| `fst verify <pr-or-url>` | Local only | default, `--json`, `--full` | Run credential-blind browser verification over raw CDP + MCP |
| `fst retest <run-id>` | Local only | default, `--json`, `--full` | Replay recorded steps at 0 LLM tokens with same-build / unserved-head demotion |
| `fst triage <run-id>` | Local only | default, `--json` | Open ephemeral `localhost` review UI for screenshots, finding decisions, and confirmation-gated GitHub publishing |
| `fst mcp` | Local only | stdio JSON-RPC | Stdio MCP proxy launched by agent subprocesses for an active `fst verify` bridge |

---

## Documentation

- [Getting Started](docs/getting-started.md) — 2-minute headless CI setup and optional local verification workflow
- [Configuration Reference](docs/configuration.md) — `.fieldstation.json`, `--governed` rosters, credential slots, build meta tags, and `claims-table-1`
- [What Leaves Your Machine](docs/what-leaves-your-machine.md) — every outbound destination and local file
- [Security](docs/security.md) & [SECURITY.md](SECURITY.md) — threat model, confinement layers, prompt-injection limits, and vulnerability reporting
- [Architecture](docs/architecture.md) & [AGENTS.md](AGENTS.md) — package DAG, evidence contract, and trust invariants

---

## Architecture & Trust Invariants

See [docs/architecture.md](docs/architecture.md) and [AGENTS.md](AGENTS.md) for the full design specification.

```
packages/core         (zero runtime deps, pure ES2024, no node:* / DOM / clock / crypto)
  ├── packages/github       (GitHub API, patch-id, commit statuses, additive Markdown PR Artifacts)
  ├── packages/verifier     (local-only raw-CDP harness, OS keyring, MCP bridge, retest, localhost triage)
  └── packages/cli          (unified `fst` CLI; lazy-loads `verifier` only on local verify/retest/triage/creds/mcp/doctor)
        └── packages/fieldstation (unscoped `fieldstation` / `fst` wrapper for npm / npx)
```

Hard invariants enforced in code and tests:
1. **Models propose; humans decide.** Agents and local runs never auto-emit `sufficiency: "human-confirmed-in-scope"`; human judgments require `--run-by person` and independence from the PR author/prompters.
2. **Unknown is first-class.** Incomplete, inferred, blocked, unserved-head, or same-build retest runs never coerce into passes.
3. **Revision-bound staleness.** Evidence and approvals bind to exact 40-char commit SHAs; pushing a new commit marks prior evidence stale (`mismatch-established`), while squash/rebase merges reconcile via `patch-id`.
4. **Honest provenance (SOC 2 CC8.1 aligned).** Local laptop runs stay `claimed` / `poster-stated`; only platform-authenticated CI / GitHub App / OIDC runs earn `established`.
5. **Zero secrets & zero PII in ledgers or evidence bundles.** Credentials live only in the OS keyring; screenshots displaying secrets are withheld from both agents and GitHub uploads.
6. **Human-gated publishing.** Nothing publishes under a developer's token without explicit `--run-by person --confirm`.
