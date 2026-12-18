# AGENTS.md

Architectural and trust invariants for **Fieldstation (`fst`)**. Read [docs/architecture.md](docs/architecture.md) for full context.

## Package Dependency DAG

```
packages/core (zero runtime deps, pure ES2024, NO node:* / DOM / clock / crypto)
  ├── packages/github   (GitHub API, patch-id, commit statuses, Markdown PR Artifacts)
  ├── packages/verifier (local-only browser harness, keyring, MCP fence, evidence/1 schema)
  └── packages/cli      (unified `fst` CLI; lazy-loads `verifier` only for local verify/triage)
```

Never import `packages/verifier` from `packages/core`, `packages/github`, or CI-only code paths in `packages/cli`.

## Hard Invariants

1. **Models propose; humans decide.** Agent runs, findings, and local statuses never auto-emit `sufficiency: "human-confirmed-in-scope"`. Human judgments require `--run-by person` and non-author/non-prompter independence.
2. **Unknown is first-class.** Incomplete, `inferred`, `own-tools`, blocked, or unserved-head runs never coerce into passes.
3. **Revision-bound staleness.** Evidence and approvals bind to exact 40-char commit SHAs; pushing a new commit marks older evidence `stale` (`mismatch-established`). Squash/rebase merges reconcile via `patch-id`.
4. **Honest provenance (SOC 2 CC8.1 aligned).** Local laptop runs stay `claimed` / `poster-stated`. Only platform-authenticated CI / GitHub App / Sigstore-OIDC runs may earn `established`.
5. **Zero secrets & zero PII in ledgers or evidence bundles.** Never write credentials, cookies, raw URLs with tokens, emails, or `@`-mentions into immutable ledger entries or `fieldstation-evidence/1` bundles.
6. **Human-gated publishing.** Nothing publishes to GitHub PR comments, statuses, or PR Artifacts autonomously under a developer's token.
7. **Three output tiers.** Keep default human output ≤ 1 screen (`<details>` for hashes, backticked logins), agent `--json` compact/bounded/deterministic, and full compliance ledgers behind `--full`.
8. **GitHub PR Artifacts are additive Markdown + `--attach` only.** Never emit `embedded_html` to GitHub PR Artifacts, and never make PR Artifacts a hard dependency over commit statuses / PR comments.

## Verification

```bash
pnpm check   # runs typecheck and all package tests (including core purity test)
```
