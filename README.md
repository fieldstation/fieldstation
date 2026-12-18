# Fieldstation (`fst`)

**Proof-before-review for every pull request.**

Fieldstation combines two complementary capabilities behind one CLI (`fst`) and one repo config (`.fieldstation.json`):

1. **Headless PR Referee & Brief (100% of PRs — CI or local CLI, zero browser dependencies):**
   Collects commits, checks, reviews, and governed path policies into an append-only, hash-chained ledger. Answers in one screen whether checks ran on the **exact head SHA**, whether an **independent human** (not the PR author or an AI bot) verified and approved, and reconciles squash/rebase merges via `git patch-id`.
2. **Local Credential-Blind Behavioral Verifier (UI & high-risk PRs — optional, lazy-loaded locally only):**
   Drives a local Chromium instance over zero-dependency raw CDP with per-origin `Fetch` auth/header injection, CDP-free cookie isolation, OS Keychain/`libsecret` credential storage, screenshot secret-withholding, build meta-tag verification, 0-token deterministic retests, and an ephemeral `localhost` human triage page — using your own coding agent (Claude Code `--restricted`, Codex, Gemini CLI, or any MCP-capable agent).

---

## Quick Start

Requires **Node.js 24+** and **pnpm 10+**.

```bash
pnpm install
pnpm check
pnpm fst --help
```

### 1. Headless CI Ledger Mode (100% of PRs)

Add Fieldstation to any GitHub repository using the bundled headless GitHub Action ([`action.yml`](action.yml) — zero Chromium/Playwright dependencies):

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

      - uses: fieldstation/fieldstation@v0.1.0
        with:
          github-token: ${{ secrets.GITHUB_TOKEN }}
```

Or run directly from the CLI:

```bash
# Collect PR state & render <= 1 screen human brief
pnpm fst collect owner/repo#42 --tenant .fieldstation --tenant-id my-org

# Agent-friendly deterministic JSON (fieldstation-brief/1)
pnpm fst brief owner/repo#42 --tenant .fieldstation --json

# Full SOC 2 CC8.1 auditor/handoff record
pnpm fst brief owner/repo#42 --tenant .fieldstation --full
```

### 2. Local Credential-Blind Verification, Triage & Retest

Credentials stay in your **OS Keychain** (macOS `security`) or **`libsecret`** (Linux `secret-tool`) — never in `.fieldstation.json`, never on CLI argv, and never exposed to the agent.

```bash
# 1. Store origin-bound staging credentials in OS keyring via stdin (never argv)
pnpm fst creds set staging-qa --origin https://staging.example.com <<'EOF'
{
  "basicAuth": { "username": "qa", "password": "replace-me" },
  "headers": { "X-Preview-Bypass": "replace-me" }
}
EOF

# Verify slot metadata without printing secrets
pnpm fst creds check staging-qa --origin https://staging.example.com

# 2. Run a credential-blind verification against a PR / preview URL
pnpm fst verify owner/repo#42 \
  --url https://staging.example.com/checkout \
  --credential-slot staging-qa \
  --restricted \
  --ingest

# 3. Visually review non-withheld screenshots & record finding decisions locally
#    (ephemeral 127.0.0.1 node:http page — zero Electron, auto-exits on Finish)
pnpm fst triage <run-id>

# 4. After pushing a fix commit, replay the recorded steps at 0 LLM tokens
pnpm fst retest <run-id> --head-sha <new-40-char-sha> --credential-slot staging-qa --ingest

# 5. Human-gated publish (SHA-bound commit status, sanitized comment, additive Markdown PR Artifact)
pnpm fst publish owner/repo#42 --run-by person --confirm --run <run-id>
```

### 3. Bring Your Own Agent (Agent-Agnostic MCP)

`fst verify` defaults to Claude Code with `--restricted` / `--strict-mcp-config` fencing, and supports **any MCP-capable agent** via `--executor own-agent`:

```bash
pnpm fst verify https://staging.example.com/checkout \
  --executor own-agent \
  --agent-cmd codex \
  --agent-arg exec \
  --agent-arg --full-auto
```

---

## Configuration (`.fieldstation.json`)

Place a single `.fieldstation.json` at your repository root (zero secrets, zero personal roster PII, zero `@`-mentions):

```json
{
  "schema": "fieldstation-config/1",
  "profiles": {
    "staging": {
      "url": "https://staging.example.com",
      "buildMetaTag": "fieldstation-build"
    }
  },
  "risk": {
    "default_depth": "standard",
    "high_risk_depth": "deep",
    "low_risk_depth": "quick",
    "areas": [
      {
        "name": "Checkout",
        "risk": "high",
        "description": "Cart totals, payment capture, and coupon discounts",
        "paths": ["src/checkout/**"],
        "guidance": "Verify discount clamping, tax calculation, and idempotency."
      }
    ]
  },
  "policies": [
    {
      "id": "checkout-verification",
      "version": "1",
      "selector": { "paths": ["src/checkout/**"] },
      "text": "Checkout changes require behavioral verification on the exact PR head commit."
    }
  ]
}
```

External governed rosters/rules can be merged out-of-band via `--governed <file>` so personal usernames never enter repo-committed config.

---

## CLI Commands & Three Output Tiers

Every inspection command supports three output tiers:
- **Default (human):** ≤ 1 screen at a glance, `<details>` for raw hashes/timelines, backticked logins (zero `@`-mention spam).
- **`--json` (agent):** Compact, bounded, deterministic structured JSON (`fieldstation-brief/1`, `fieldstation-verify/1`, `fieldstation-retest/1`, `fieldstation-triage/1`, `fieldstation-creds/1`).
- **`--full` (auditor):** Complete hash-chained ledger report and replay metadata for SOC 2 CC8.1 archival.

| Command | Mode | Purpose |
| --- | --- | --- |
| `fst collect <pr>` | CI / Local | Collect PR state (and optional `--bundle <file>`) into append-only ledger |
| `fst brief <pr>` | CI / Local | Render 3-tier verification brief from local ledger |
| `fst link \| judge \| accept-risk \| retract` | Local / Operator | Record explicit `--run-by person\|agent` judgments & links |
| `fst publish <pr>` | Human-gated or `--ci` | Publish commit status, single upserted PR comment, and additive Markdown PR Artifact |
| `fst creds <set\|check\|delete> <slot>` | Local only | Manage origin-bound credentials in OS Keychain / `libsecret` |
| `fst verify <pr-or-url>` | Local only | Run credential-blind browser verification over raw CDP + MCP |
| `fst retest <run-id>` | Local only | Replay recorded steps at 0 LLM tokens with same-build demotion |
| `fst triage <run-id>` | Local only | Open ephemeral `localhost` review UI for screenshots & finding decisions |

---

## Architecture & Trust Invariants

See [docs/architecture.md](docs/architecture.md) and [AGENTS.md](AGENTS.md) for the full design specification.

```
packages/core     (zero runtime deps, pure ES2024, no node:* / DOM / clock / crypto)
  ├── packages/github   (GitHub API, patch-id, commit statuses, additive Markdown PR Artifacts)
  ├── packages/verifier (local-only raw-CDP harness, OS keyring, MCP bridge, retest, localhost triage)
  └── packages/cli      (unified `fst` CLI; lazy-loads `verifier` only on local verify/retest/triage/creds/mcp)
```

Hard invariants enforced in code and tests:
1. **Models propose; humans decide.** Agents and local runs never auto-emit `sufficiency: "human-confirmed-in-scope"`; human judgments require `--run-by person` and independence from the PR author/prompters.
2. **Unknown is first-class.** Incomplete, inferred, blocked, unserved-head, or same-build retest runs never coerce into passes.
3. **Revision-bound staleness.** Evidence and approvals bind to exact 40-char commit SHAs; pushing a new commit marks prior evidence stale (`mismatch-established`), while squash/rebase merges reconcile via `patch-id`.
4. **Honest provenance (SOC 2 CC8.1 aligned).** Local laptop runs stay `claimed` / `poster-stated`; only platform-authenticated CI / GitHub App / OIDC runs earn `established`.
5. **Zero secrets & zero PII in ledgers or evidence bundles.** Credentials live only in the OS keyring; screenshots displaying secrets are withheld from both agents and GitHub uploads.
6. **Human-gated publishing.** Nothing publishes under a developer's token without explicit `--run-by person --confirm`.
