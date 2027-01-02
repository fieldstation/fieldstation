# Getting Started

Fieldstation (`fst`) has two parts behind one CLI and one config file (`.fieldstation.json`):

1. **Headless PR Referee & Brief (every PR — CI or local CLI, zero browser dependencies):**
   Collects commits, checks, reviews, and governed path policies into a hash-chained ledger and renders a one-screen brief answering whether checks ran on the exact head SHA, whether an independent human approved, and how a squash or rebase merge relates to what was approved.
2. **Local Credential-Blind Verifier (optional — UI and high-risk PRs on your machine):**
   Runs your own coding agent (Claude Code, Codex, Gemini CLI, or any MCP-capable agent) against your local preview or staging environment through a local Chrome/Chromium instance over raw CDP, keeping staging credentials in your OS keyring and out of the agent's prompt and captures.

Start with Part 1 on every repository. Add Part 2 whenever a PR changes UI or high-risk flows and you want behavioral proof before review.

---

## Requirements

- **Node.js 24+** (`node --version`)
- **Git 2.x** with `git patch-id --stable`
- **GitHub access** via `GITHUB_TOKEN` or an authenticated `gh` CLI (`gh auth login`)
- **Optional (for Local Verifier only):**
  - Local Google Chrome or Chromium (no Playwright download required)
  - macOS Keychain (`/usr/bin/security`), Linux `libsecret` (`secret-tool`), or Windows DPAPI (`CurrentUser`, built-in PowerShell)
  - At least one coding agent CLI on `PATH` (`claude`, `codex`, `gemini`, or `--executor own-agent`)
  - Optional: Docker or Podman for `--container` confinement
  - Optional: `gh extension install github/gh-pr-artifact` for additive Markdown PR Artifacts

---

## 1. Install

```bash
# Install globally (exposes both `fieldstation` and `fst`)
npm install -g fieldstation
fst --help

# Or run directly without installing
npx fieldstation --help
```

---

## 2. Add the Headless PR Brief to a Repository (2 minutes)

From the root of your repository:

```bash
# Scaffold .fieldstation.json, fork-safe GitHub Actions workflow, claims-table-1 PR template, and .gitignore entry
fst init --yes --with-workflow --with-pr-template --gitignore

# Verify your local and CI prerequisites without modifying anything
fst doctor --ci
```

`fst init` scans your repo for common high-risk directories (auth, billing/checkout, database migrations, CI/workflows) and writes starter policies to `.fieldstation.json` with zero secrets and zero personal data.

Commit `.fieldstation.json`, `.github/workflows/fieldstation.yml`, `.github/pull_request_template.md`, and `.gitignore` to your default branch. On every pull request and review update, the workflow:

1. Checks out the **trusted base branch** (`ref: ${{ github.event.pull_request.base.ref }}`) so untrusted fork PRs cannot rewrite `.fieldstation.json`.
2. Runs Fieldstation's headless GitHub Action (`action.yml` — zero Chromium/Playwright dependencies).
3. Posts a SHA-bound commit status (`Fieldstation`), a single upserted one-screen PR brief comment (with backticked logins and collapsible hashes), and — when available — an additive Markdown PR Artifact.

You can also inspect any PR directly from your terminal:

```bash
# Collect PR state and render the <= 1 screen human brief
fst collect owner/repo#42 --tenant .fieldstation --tenant-id my-org

# Agent-friendly deterministic JSON (fieldstation-brief/1)
fst brief owner/repo#42 --tenant .fieldstation --json

# Full auditor/handoff record (SOC 2 CC8.1)
fst brief owner/repo#42 --tenant .fieldstation --full
```

#### Optional: CI Verification with Governed Rosters & Signed Bundles (`v0.4.0+`)

To verify signed local `fieldstation-evidence/1` bundles against a governed `allowed_signers` list and external roster in GitHub Actions (upgrading CI-verified bundle provenance to `established` while keeping personal roster data out of git):

```yaml
      - name: Materialize governed roster and allowed_signers from secrets
        if: github.event.pull_request.head.repo.full_name == github.repository
        env:
          GOVERNED_JSON: ${{ secrets.FIELDSTATION_GOVERNED_JSON }}
          ALLOWED_SIGNERS: ${{ secrets.FIELDSTATION_ALLOWED_SIGNERS }}
        run: |
          install -m 600 /dev/null "${RUNNER_TEMP}/governed.json"
          printf '%s\n' "${GOVERNED_JSON}" > "${RUNNER_TEMP}/governed.json"
          install -m 600 /dev/null "${RUNNER_TEMP}/allowed_signers"
          printf '%s\n' "${ALLOWED_SIGNERS}" > "${RUNNER_TEMP}/allowed_signers"

      - id: fst
        uses: fieldstation/fieldstation@v0.4.0
        with:
          github-token: ${{ secrets.GITHUB_TOKEN }}
          governed: ${{ runner.temp }}/governed.json
          allowed-signers: ${{ runner.temp }}/allowed_signers
          bundle: ${{ runner.temp }}/evidence-bundles # single bundle.json or directory of run dirs
```

Always check out the trusted base branch (`ref: ${{ github.event.pull_request.base.ref }}`) and never load `governed` or `allowed_signers` from untrusted fork PR code. The action also exports `brief-path`, `json-brief-path`, `full-brief-path`, `ledger-path`, and `tenant-dir` outputs for downstream steps.

#### Optional: Durable Ledger Handoff & SOC 2 CC8.1 Audit Packs (`fst export` + `actions/attest`, `v0.4.0+`)

To preserve cross-commit history for post-merge `git patch-id` reconciliation and emit a keyless Sigstore/OIDC-attested SOC 2 CC8.1 audit pack on merge (`pull_request: [opened, synchronize, reopened, closed]`):

- **Permissions:** Add `id-token: write`, `attestations: write`, and `contents: read` to the job running `actions/attest@v4`.
- **Zero-PII persistence:** Never upload `identity-map.json` into shared CI caches or public artifacts (it maps pseudonyms to logins and commit trailer emails). Persist only the zero-PII ledger files (`tenant.json`, `collection-log.jsonl`, and `ledgers/**`).

```yaml
    permissions:
      actions: read
      attestations: write
      checks: read
      contents: read
      id-token: write
      issues: read
      pull-requests: write
      statuses: write
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.base.ref }}
          persist-credentials: false

      - name: Restore prior PR tenant ledger (zero-PII files only)
        uses: actions/cache/restore@v4
        with:
          path: |
            ${{ runner.temp }}/fst-tenant/tenant.json
            ${{ runner.temp }}/fst-tenant/collection-log.jsonl
            ${{ runner.temp }}/fst-tenant/ledgers
          key: fst-ledger-pr-${{ github.event.pull_request.number }}-${{ github.run_id }}
          restore-keys: |
            fst-ledger-pr-${{ github.event.pull_request.number }}-

      - id: fst
        uses: fieldstation/fieldstation@v0.4.0
        with:
          github-token: ${{ secrets.GITHUB_TOKEN }}
          tenant-dir: ${{ runner.temp }}/fst-tenant

      - name: Save updated PR tenant ledger (excludes identity-map.json)
        uses: actions/cache/save@v4
        with:
          path: |
            ${{ steps.fst.outputs.tenant-dir }}/tenant.json
            ${{ steps.fst.outputs.tenant-dir }}/collection-log.jsonl
            ${{ steps.fst.outputs.tenant-dir }}/ledgers
          key: fst-ledger-pr-${{ github.event.pull_request.number }}-${{ github.run_id }}

      - name: Export SOC 2 CC8.1 audit pack
        if: github.event.pull_request.merged == true
        env:
          PR_NUM: ${{ github.event.pull_request.number }}
          TENANT_DIR: ${{ steps.fst.outputs.tenant-dir }}
        run: |
          npx fieldstation export "${GITHUB_REPOSITORY}#${PR_NUM}" \
            --tenant "${TENANT_DIR}" \
            --out "${RUNNER_TEMP}/audit-pack"

      - name: Attest audit pack via GitHub Artifact Attestations (Sigstore/OIDC)
        if: github.event.pull_request.merged == true
        uses: actions/attest@v4
        with:
          subject-path: ${{ runner.temp }}/audit-pack/manifest.json
          predicate-type: https://fieldstation.sh/attestations/audit-pack/v1
          predicate-path: ${{ runner.temp }}/audit-pack/attestation-predicate.json

      - name: Upload zero-PII SOC 2 CC8.1 audit pack
        if: github.event.pull_request.merged == true
        uses: actions/upload-artifact@v4
        with:
          name: fieldstation-audit-pack-pr-${{ github.event.pull_request.number }}
          path: ${{ runner.temp }}/audit-pack
```

Verify an exported audit pack completely offline (checking file SHA-256 digests, ledger hash chain, semantic predicate/report re-derivation, zero-secret/zero-PII invariants, and optional `--sign` SSH signature) or verify its GitHub OIDC attestation:

```bash
fst export --verify ./audit-pack [--allowed-signers ./allowed_signers]

gh attestation verify ./audit-pack/manifest.json \
  --repo owner/repo \
  --predicate-type https://fieldstation.sh/attestations/audit-pack/v1
```

#### Optional: Multi-PR / Release-Window SOC 2 CC8.1 Audit Packs (`fst export --all`)

Export a deterministic, zero-PII audit window covering multiple PRs across a release window or quarterly audit period (nesting each verified PR pack under `prs/<host>/<owner>/<repo>/<number>/` alongside `summary.json`, `summary.md`, `attestation-predicate.json`, and sealed `manifest.json`):

```bash
# Export all merged PRs for a repo in Q4 2026 (with optional SSH signing)
fst export --repo owner/repo --state merged --since 2026-10-01 --until 2026-12-31 \
  --tenant .fieldstation \
  --out ./q4-audit-window [--sign]

# Or export every PR tracked across the tenant directory
fst export --all --tenant .fieldstation --out ./all-audit-window

# Offline verification auto-detects single-PR and multi-PR window packs
fst export --verify ./q4-audit-window [--allowed-signers ./allowed_signers]
```

Multi-PR windows emit `https://fieldstation.sh/attestations/audit-window/v1` predicates ready for `actions/attest@v4` (`subject-path: ./q4-audit-window/manifest.json`, `predicate-path: ./q4-audit-window/attestation-predicate.json`).

---

## 3. Run Local Credential-Blind Verification (Optional)

Local verification follows a strict **separation of execution and authority**: your coding agent drives the browser (`none`, `--restricted` host-fenced `agent-settings`, or `--container` OS isolation) without seeing credentials or GitHub tokens, Fieldstation injects origin-bound credentials from your OS keyring and withholds secret-bearing captures, and an independent human triages captures on `localhost` before anything leaves your machine. See [What Leaves Your Machine](what-leaves-your-machine.md) and [Security](security.md) for the exact boundaries and confinement limits.

Run `fst doctor` (without `--ci`) to confirm Chrome/Chromium, your OS keyring, your agent CLIs, and optional Docker/Podman are ready:

```bash
fst doctor
```

### Step 1: Store staging credentials in your OS keyring

Credentials are piped over `stdin` (never passed on CLI argv, never stored in `.fieldstation.json`) and bound to explicit origin URLs:

```bash
fst creds set staging-qa --origin https://staging.example.com <<'EOF'
{
  "basicAuth": { "username": "qa", "password": "replace-me" },
  "headers": { "X-Preview-Bypass": "replace-me" }
}
EOF

# Or capture an interactive SSO / MFA / Cloudflare Access session via a visible browser window
fst creds login staging-sso --origin https://staging.example.com --ttl 4h

# Confirm metadata (origins, counts, expiry) without printing secret values
fst creds check staging-qa --origin https://staging.example.com
```

> **Auth scope:** `fst creds` supports HTTP Basic Auth (`basicAuth`), custom request headers (`headers`), session cookies (`cookies`), interactive human SSO/MFA/Cloudflare session capture (`fst creds login`, `fst verify --interactive-login`, or opt-in `--refresh-on-expiry` on interactive TTYs for `fst verify` / `fst retest`), and declarative credential-blind HTML form sign-in (`profiles.<name>.formLogin` in `.fieldstation.json` paired with `formLogin` secrets in `fst creds set`).

### Step 2: Verify the PR or preview URL

```bash
# Host-fenced Claude Code (default executor)
fst verify owner/repo#42 \
  --url https://staging.example.com/checkout \
  --credential-slot staging-qa \
  --restricted

# Or auto-discover the SHA-bound preview URL from GitHub Deployments / preview statuses
# (requires `profiles.<name>.allowedPreviewHosts` in `.fieldstation.json`, e.g. `["*.vercel.app", "*.pages.dev"]`)
fst verify owner/repo#42 --auto-url --profile staging --environment Preview --restricted
```

> **Preview Deployment Protection (e.g., Vercel):** Store your bypass header in an OS keyring slot (`{"headers": {"x-vercel-protection-bypass": "<secret>"}}`) bound to the preview origin via `fst creds set`, and pass `--credential-slot` alongside `--auto-url` or `--url`. Fieldstation checks the discovered preview origin against the keyring slot's allowlist before injecting any header.

```bash
# Or use OpenAI Codex CLI or Google Gemini CLI
fst verify owner/repo#42 \
  --url https://staging.example.com/checkout \
  --executor codex --restricted --credential-slot staging-qa

fst verify owner/repo#42 \
  --url https://staging.example.com/checkout \
  --executor gemini-cli --restricted --credential-slot staging-qa
```

If your preview exposes `<meta name="fieldstation-build" content="<40-char-sha>">`, Fieldstation verifies that the page actually serves the PR's head commit. If the served build doesn't match or is missing, Fieldstation never coerces the run into a pass.

For OS-level isolation (`confinement: "container"`), build [docker/verifier-agent.Dockerfile](../docker/verifier-agent.Dockerfile) and pass `--container` instead of `--restricted`.

### Step 3: Triage locally and decide

Open the ephemeral `localhost` review page to inspect non-withheld screenshots, read plain-English findings, and record human decisions (`fix` or `dismiss`):

```bash
fst triage <run-id>
```

From the triage page you can either:
- Click **Post to GitHub** and confirm inside the modal to ingest the re-sealed bundle and publish the SHA-bound commit status, sanitized comment, and optional Markdown PR Artifact, or
- Click **Finish** and publish from the CLI later:

```bash
fst collect owner/repo#42 --bundle .fieldstation/runs/<run-id>/bundle.json
fst publish owner/repo#42 --run-by person --confirm --run <run-id>
```

Nothing publishes to GitHub under your token without explicit human confirmation.

### Step 4: Replay at 0 LLM tokens after a fix push

After pushing a fix commit, replay the recorded browser steps at 0 tokens:

```bash
# Capture fresh screenshots on the new build SHA (0 tokens)
fst retest <run-id> --head-sha <new-40-char-sha> --credential-slot staging-qa

# Or supply deterministic assertions to verify a fix automatically (0 tokens)
fst retest <run-id> \
  --head-sha <new-40-char-sha> \
  --credential-slot staging-qa \
  --refresh-on-expiry \
  --expect-text "$90.00" \
  --forbid-text "$99.90" \
  --expect-selector "#receipt-ready" \
  --forbid-selector ".error-banner" \
  --expect-url "/checkout/complete" \
  --expect-status 200 \
  --ingest
```

If the prior run had open findings and no deterministic assertions (`--expect-text`, `--forbid-text`, `--expect-selector`, `--forbid-selector`, `--expect-url`, `--expect-status`) are provided, `fst retest` captures fresh screenshots on the new build and honestly reports `Inconclusive (steps replayed; no automated assertions to verify fix)` so you can inspect them in `fst triage <retest-run-id>` rather than guessing a pass.

---

## Next Steps

- [Configuration Reference](configuration.md) — `.fieldstation.json`, `--governed`, credential slots, and PR `claims-table-1`.
- [What Leaves Your Machine](what-leaves-your-machine.md) — every network destination and local file.
- [Security](security.md) — threat model, confinement layers, prompt-injection limits, and honest provenance.
