# Fieldstation (`fst`)

**Proof-before-review for every pull request.**

Fieldstation combines a deterministic, revision-bound PR verification ledger across 100% of pull requests with an optional, local-first, BYO-agent, credential-blind behavioral browser verifier.

## Architecture

Four strict packages (see [docs/architecture.md](docs/architecture.md)):

- `packages/core` (`@fieldstation/core`) — Zero-dependency pure ES2024 ledger, 6-dimension evidence grading, revision staleness, human-vs-AI independence, and `HandoffBrief` computation.
- `packages/github` (`@fieldstation/github`) — GitHub PR collection, `patch-id` squash/rebase merge matching, commit statuses, and additive Markdown + `--attach` Pull Request Artifacts publishing.
- `packages/verifier` (`@fieldstation/verifier`) — Optional local-only behavioral verifier and typed `fieldstation-evidence/1` bundle contract (never imported in CI mode).
- `packages/cli` (`@fieldstation/cli`, bin `fst`) — Unified CLI with headless CI mode (100% of PRs) and interactive local mode.

## Quick Start

```bash
pnpm install
pnpm check
pnpm fst --help
```
