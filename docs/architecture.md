# Fieldstation (`fst`) — Unified Product Direction & Architecture Blueprint

**Status:** Architecture specification  
**Product Name & CLI:** **Fieldstation** (`fst`) — `fieldstation.sh`  
**Core Thesis:** One unified **"Proof-Before-Review"** PR verification product combining a deterministic, revision-bound ledger engine across 100% of PRs with a local-first, BYO-agent, credential-blind behavioral browser verifier.

---

## 1. Product Positioning & Market Grounding

### Market Forces (Dec 2026 Developer & Leadership Sentiment)
1. **The "AI PR Slop" Review Bottleneck:** AI coding agents made generating large PRs nearly free while human verification stayed bounded by human reading speed. Senior engineers resent rubber-stamping opaque AI diffs and want the **burden of proof moved back onto the PR before a human spends 30 minutes reviewing it**.
2. **"AI Browser QA" Commoditization vs. Hard-Wall Failure:** Low-end cloud browser QA is commoditizing against Claude Code verification loops, Playwright MCP, and bundled diff-reviewer add-ons. Practitioners remain deeply skeptical of autonomous cloud QA because it breaks on **real staging auth (SSO/OAuth/MFA/VPN/Cloudflare)**, hallucinates passes via accessibility trees, and lets agents grade their own homework.
3. **SOC 2 CC8.1 Accountability vs. Compliance Theater:** Engineering leaders face real audit and incident accountability pressure (*"the AI said it passed"* holds zero weight; CC8.1 requires traceable authorization, testing, and independent approval), while developers viscerally reject tools marketed as "compliance theater."

### Unified Product Wedge
- **External Positioning:** **"Stop reviewing unverified AI PRs."** One product, one repo config, one CLI (`fst`) — neither "AI QA SaaS" nor "compliance bureaucracy."
- **Front Door (100% of PRs — CI / CLI):** Produces a commit-bound **Verification Brief** answering in 10 seconds:
  - Did independent checks run on **this exact commit SHA** (not stale from earlier pushes)?
  - Did an **independent human** (not the PR author, prompter, or an AI bot) verify and approve?
  - What governed risk areas or obligations are proven vs. **unknown / blocked / stale**?
- **Signature Superpower (UI / High-Risk PRs — Local Verifier):** Runs the engineer's or QA's **own agent locally, credential-blind, behind real staging auth/VPN**, refuses inferred/hallucinated passes, and attaches human-confirmed visual proof directly to that exact commit SHA.
- **Quiet Buyer Monetization:** Developers adopt it to cut review fatigue and eliminate manual screenshot copy-pasting; engineering leads pay for the squash-aware, revision-bound, SOC 2 CC8.1-ready verification trail across every merged PR.

---

## 2. Clean-Slate 4-Package Architecture

```mermaid
flowchart LR
  subgraph Local["Local Machine (Optional Browser Witness)"]
    V["packages/verifier\n(Browser Harness + Keyring + MCP Fence)"]
    H["Human Triage & Confirmation\n(CLI / Ephemeral localhost Page)"]
    V --> H
  end

  subgraph Repo["GitHub PR Surface"]
    ART["GitHub PR Artifacts Tab\n(Additive Markdown + --attach Media)"]
    GH["GitHub Checks, Statuses,\nReviews & Commits"]
  end

  subgraph Referee["CI or Local CLI (100% of PRs, Zero Browser)"]
    COL["packages/github\n(Collector + patch-id + Artifact Publisher)"]
    CORE["packages/core\n(Zero-Dep Pure Ledger & 6-Dim Grader)"]
    COL --> CORE
  end

  H -- "fieldstation-evidence/1 JSON\n(Zero Secrets / SHA-Bound)" --> COL
  H -- "Human-Confirmed Media\n(Markdown + --attach)" --> ART
  GH --> COL
  CORE -- "Human Brief + Status" --> ART
```

### Package DAG

| Package | Runtime & Purity | Responsibility |
| --- | --- | --- |
| **`packages/core`** (`@fieldstationsh/core`) | Pure ES2024 TS, **zero runtime deps**, injected clock & SHA-256 | Append-only hash-chained ledger, unified policy/risk rules, 6-dimension grading, `summaryLabel`, `fieldstation-evidence/1` ingestion, `HandoffBrief` computation |
| **`packages/github`** (`@fieldstationsh/github`) | Node 24 TS (no browser) | GitHub REST/GraphQL collection, `patch-id` squash/rebase merge verification, commit status posting, additive Markdown + `--attach` PR Artifacts publishing |
| **`packages/verifier`** (`@fieldstationsh/verifier`) | Node 24 TS *(lazy-loaded locally only, never in CI)* | Credential-blind Chromium `Fetch` header/auth injection, CDP-free cookie isolation, session redaction, screenshot withholding, build meta-tag check, OS Keychain/`libsecret`/Windows DPAPI, host-fenced Claude Code / Codex / Gemini CLI adapters + optional Docker/Podman `--container` confinement, 0-token deterministic retest, ephemeral `localhost` triage UI, `fieldstation-evidence/1` schema |
| **`packages/cli`** (`@fieldstationsh/cli`, bin `fst`) | Node 24 TS | Single unified CLI + single repo config. Two modes: headless **CI Ledger Mode** (100% of PRs) and interactive **Local Verify/Triage Mode** (CLI + ephemeral on-demand `localhost` screenshot triage page) |
| **`packages/fieldstation`** (`fieldstation`, bins `fieldstation` & `fst`) | Node 24 TS | Unscoped npm/npx wrapper package forwarding directly to `@fieldstationsh/cli` |

### Tech Stack
- **Runtime:** Node 24+ with native ESM TypeScript stripping (`erasableSyntaxOnly: true`).
- **Package Manager & Supply Chain:** `pnpm` workspaces with strict supply-chain guardrails (`minimumReleaseAge: 20160`, `trustPolicy: no-downgrade`, `blockExoticSubdeps: true`, `strictDepBuilds: true`).
- **Testing:** Built-in `node --test` (zero test-framework dependency weight in `core`).

---

## 3. Internal Evidence Contract: `fieldstation-evidence/1`

The Witness (`packages/verifier`) and Referee (`packages/core`) communicate strictly through a deterministic, zero-secret, allowlisted JSON document (`packages/verifier/src/evidence-bundle.ts`), mapped onto `@fieldstationsh/core`'s 6 evidence dimensions:

| Dimension | Mapping Rule | Invariant Protected |
| --- | --- | --- |
| **`Authority`** | Computed exclusively by `packages/core` from governed policies (`selector.paths`) + authorized requirements. | Verifier never self-authorizes requirements. |
| **`Claim`** | Any confirmed `fix` finding or failed check → `reported-failure`. `change_verified === null`, `build_state !== "known"`, `basis === "inferred" \| "own-tools"`, or unresolved `limits[]` → `blocked-or-not-assessed`. Only `change_verified === true` with all `seen` checks passed → `reported-pass`. | *Unknown is first-class*; inferred/partial runs never become passes. |
| **`EvidenceBasis`** | Local CLI / `commit-status` / bundle artifact → `artifact-with-claim` (or `assertion-only` / `none` if no capture hashes). Upgrades to `approved-trusted-check-result` **only** via platform-authenticated GitHub App / CI Sigstore-OIDC matching a governed `TrustRule`. | Local laptop runs are never overstated as platform-isolated proof. |
| **`Provenance`** | Local laptop CLI runs stay permanently `claimed` / `poster-stated` (SOC 2 CC8.1 aligned). Platform-authenticated CI / GitHub App / Sigstore-OIDC runs earn `established`. | Honest trust boundary between developer laptop and controlled CI. |
| **`RevisionApplicability`** | `checked_sha !== head_sha` or `build_state === "changed"` → `mismatch-established` (`stale`). `pr_head_served !== true` or `checked_sha === null` → `unknown`. Squash/rebase merges reconcile via `patch-id`. | Strict revision-bound stale invalidation. |
| **`Sufficiency`** | Confirming a finding or posting a status never auto-emits `human-confirmed-in-scope`. Requires explicit human operator judgment (`--run-by person`, independent of PR author/prompters, governed `SufficiencyRule`, `coversWholeCriterion: true`, exact head SHA). | *Models propose, humans decide*; author cannot sign off on own PR. |

---

## 4. Key Design Decisions

1. **Brand, Domain & CLI:** **Fieldstation** (`fst`), `fieldstation.sh`.
2. **GitHub PR Artifacts Role (Additive Markdown + `--attach` Only):**
   - Markdown + `--attach` uploads screenshots natively to `github.com/user-attachments/assets/<uuid>` with zero warning banners and native commit-bound staleness (`--commit current`).
   - **Never emit `embedded_html`** to GitHub PR Artifacts (shows a scary external-code warning while blocking inline JS anyway).
   - Keep commit status + concise PR comment first-class because PR Artifacts remain opt-in preview and lack an intuitive web version-switcher.
   - Fall back gracefully when `gh-pr-artifact` is not installed or PR Artifacts preview is unavailable: skip artifact upload with a clear notice while still publishing the commit status and concise PR comment.
3. **Three-Tier Output Discipline:**
   - **Human-Friendly Brief (default for PRs/terminals):** ≤ 1 screen at a glance, `<details>` for raw hashes/glossary, backticked logins (`` `login` ``) to avoid `@`-mention notification spam.
   - **Agent-Friendly (`--json`):** Compact, bounded, deterministic structured JSON/Markdown with stable IDs and zero narrative fluff.
   - **Full Auditor Record (`--full` / JSONL):** Complete hash-chained ledger + compliance report generated on demand for SOC 2 CC8.1 / archival.
4. **Local Human-Gating UX (No Electron for v1):**
   - Pure CLI (`fst brief`, `fst judge`, `fst verify`) for 100% of text/CI/agent workflows.
   - Ephemeral on-demand `localhost` web page (`fst triage <run>`, plain `node:http`) for reviewing screenshots before human-gated publish, exiting automatically when done.
5. **Platform-Clocked Linkage & Direct Ingestion:**
   - Ingest `fieldstation-evidence/1` directly rather than depending on Markdown PR-body scraping.
   - Anchor evidence links on GitHub-clocked artifacts/statuses or CI collection to prevent local-vs-platform clock skew at merge time.

---

## 5. Open-Core & OSS Boundary

`fieldstation/fieldstation` is maintained with public-ready OSS hygiene from commit 1 (zero secrets, zero personal machine paths, zero private customer data):

- **Open Source (`fieldstation/fieldstation`):** The full local-first CLI (`fst`), zero-dependency `@fieldstationsh/core` ledger engine, `@fieldstationsh/github` collector and PR Artifacts publisher, `@fieldstationsh/verifier` credential-blind browser harness, ephemeral `localhost` triage UI, and single-repo GitHub Action. Free for individuals and single-repo teams.
- **Commercial Control Plane (separate repository when team pull warrants it):** Starts with a hosted GitHub App emitting platform-authenticated `established` check runs, alongside an org-wide multi-repo release dashboard, Sigstore/OIDC-anchored tamper-proof ledger storage, centralized org policies, SSO, and one-click SOC 2 CC8.1 audit-pack exports.
  - **Verifier stays local / customer-side:** Browsers, staging credentials, VPNs, and AI agents never move to a Fieldstation cloud; the control plane only receives GitHub metadata and zero-secret, zero-PII `fieldstation-evidence/1` records.
  - **Deployment model (hosted-first, optional self-hosted / on-prem later):** Start hosted SaaS for fast team adoption, with an optional self-hosted / VPC deployment path later for GitHub Enterprise Server (GHES) or strict data-residency enterprises (operated by the customer's platform/security team with its own GitHub App and immutable storage so `established` provenance remains outside the PR author's control).
