# Changelog

All notable changes to Fieldstation (`fst`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) (`0.x` minor releases may introduce schema or CLI adjustments before `1.0.0`).

## [Unreleased] — `0.2.0`

### Added
- **Zero-friction onboarding & diagnostics:** `fst init` (scaffolds validated `.fieldstation.json`, fork-safe `.github/workflows/fieldstation.yml`, and `.gitignore`) and `fst doctor` (Core/CI checks + lazy-loaded Local Verifier diagnostics).
- **Compiled Node 24+ distribution & npm packaging:** Compiled `dist/` builds with `.d.ts` declarations across `@fieldstationsh/core`, `@fieldstationsh/github`, `@fieldstationsh/verifier`, `@fieldstationsh/cli`, and the unscoped `fieldstation` wrapper (exposing both `fieldstation` and `fst`), plus OIDC Trusted Publishing workflow (`.github/workflows/release.yml`).
- **Local-only redacted `notes.json` & redesigned `fst triage` UI:** Plain-English finding/check summaries cross-verified against sealed `bundle.json` hashes, screenshot lightbox, conditional dismissal notes, and confirmation-gated one-click **Post to GitHub** directly inside `fst triage`.
- **Multi-agent executor adapters & `--container` confinement:** First-class host-fenced adapters for OpenAI Codex CLI (`codex`) and Google Gemini CLI (`gemini-cli`) alongside Claude Code (`claude-code`) and `own-agent`, plus optional hardened non-root Docker/Podman `--container` confinement and reference `docker/verifier-agent.Dockerfile`.
- **Deterministic text assertions on `fst retest`:** Repeatable `--expect-text` and `--forbid-text` flags evaluated across replay snapshots, plus honest `no-assertions` demotion so step-only replays against open prior findings never falsely claim `Fixed`.
- **Public documentation:** `docs/getting-started.md`, `docs/configuration.md`, `docs/what-leaves-your-machine.md`, `docs/security.md`, `SECURITY.md`, and `CHANGELOG.md`.

### Fixed
- Scoped `fst doctor`'s `gh auth status` probe to `--hostname github.com --active` so offline VPN-only GitHub Enterprise hosts do not trigger false auth warnings.
- Carried over host-only `auth.json` (`0o600`) for ChatGPT-logged-in (`codex login`) runs and configured `[mcp_servers.fieldstation]` `default_tools_approval_mode = "approve"` with `approval_policy = "never"` so non-interactive `codex exec` runs can invoke Fieldstation MCP tools cleanly.
- Surfaced bounded, redacted executor `stderr` diagnostics when an agent subprocess exits non-zero with empty `stdout`.

## [0.1.0] - 2026-12-18

### Added
- **Headless PR Referee & Brief (`@fieldstationsh/core`, `@fieldstationsh/github`, `@fieldstationsh/cli`):** Zero-dependency pure ES2024 hash-chained ledger, 6-dimension grading, `git patch-id` squash/rebase reconciliation, unified `.fieldstation.json`, operator commands (`link`, `judge`, `accept-risk`, `retract`), 3-tier output (`default`, `--json`, `--full`), SHA-bound commit statuses, sanitized PR comments, additive Markdown PR Artifacts, and headless `action.yml`.
- **Local Credential-Blind Verifier (`@fieldstationsh/verifier`):** Zero-dependency raw-CDP browser harness with per-origin `Fetch` auth/header injection, cross-origin cookie stripping, session redaction, screenshot secret-withholding, build meta-tag verification, OS Keychain/`libsecret` (`fst creds`), credential-blind MCP bridge, Claude Code `--restricted` adapter, 0-token `fst retest`, and ephemeral `localhost` `fst triage` server.
