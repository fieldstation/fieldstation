# Changelog

All notable changes to Fieldstation (`fst`) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html) (`0.x` minor releases may introduce schema or CLI adjustments before `1.0.0`).

## [0.4.0] - 2026-12-29

### Added
- **CI authority & governed verification in `action.yml` (#38):** Wired `governed`, `allowed-signers`, `bundle` (file or directory of run directories), and `tenant-dir` inputs alongside `full-brief-path`, `ledger-path`, and `tenant-dir` outputs into the composite GitHub Action, with hardened `PR_NUM` / `tenant-dir` validation and guarded output writing.
- **SOC 2 CC8.1 audit-pack export & offline verification (`fst export` / `fst export --verify`, #39):** Exports a deterministic, zero-PII, zero-secret bundle (`manifest.json`, `ledger.jsonl`, `collection-log.jsonl`, `report.md`, `report.json`, and `attestation-predicate.json` for GitHub `actions/attest@v4` under `https://fieldstation.sh/attestations/audit-pack/v1`), with optional SSH detached signing (`--sign`), offline SHA-256 & ledger hash-chain verification, semantic report/predicate re-derivation, and `FIELDSTATION_ALLOWED_SIGNERS` fail-closed signature verification.
- **SHA-bound preview URL auto-discovery (`fst verify --auto-url`, #40):** Resolves active HTTPS preview URLs bound to the exact 40-char live PR head commit from GitHub Deployments (`environment_url`), with an `allowedPreviewHosts`-gated fallback to head-SHA commit statuses and latest completed check runs (zero PR comment/body scraping), `--environment <name>` disambiguation, and mandatory explicit keyring origin binding for wildcard preview hosts.
- **Richer deterministic 0-token `fst retest` assertions & `--refresh-on-expiry` (#41):** Added repeatable `--expect-selector`, `--forbid-selector`, `--expect-url` (segment-boundary matched in pure `@fieldstationsh/core`), and `--expect-status` (set-membership) assertions surfaced across human, `--json`, `--full`, `notes.json`, and a dedicated **Deterministic Assertions** section in `fst triage`, plus interactive-TTY-only single-retry `--refresh-on-expiry` session refresh on `fst verify` and `fst retest` that non-destructively merges refreshed cookies/storage onto existing keyring slot headers and origins.
- **Windows DPAPI (`CurrentUser`) secret store & `fst init --with-pr-template` (#42):** Added zero-native-dependency `WindowsDpapiSecretStore` using .NET `ProtectedData` (`CurrentUser`) piped strictly over `stdin`/`stdout` (zero secrets on `argv`, full 128 KB payload support under `%LOCALAPPDATA%\Fieldstation\keyring`), Windows Chrome/Edge/Brave and DPAPI diagnostics in `fst doctor`, and `fst init --with-pr-template` scaffolding for a zero-PII `claims-table-1`-compliant `.github/pull_request_template.md`.

## [0.3.0] - 2026-12-28

### Added
- **Interactive SSO / MFA / Cloudflare Access session capture (`fst creds login` & `fst verify --interactive-login`):** Opens a visible local Chromium window in a fresh temporary profile so the operator completes SSO/MFA/WebAuthn/Cloudflare challenges directly, then captures strictly origin-scoped cookies and bounded `localStorage`/`sessionStorage` with explicit expiry metadata into the OS keyring while closing the browser cleanly.
- **Declarative credential-blind HTML form sign-in (`profiles.<name>.formLogin`):** Executes non-secret form selectors from `.fieldstation.json` paired with OS keyring credentials (including RFC 6238 TOTP and extra fields) over raw CDP `Input.insertText` before agents attach or retests replay — supporting both single-step forms and multi-step flows (username -> password, credentials -> TOTP 2FA) while suppressing all login-step replay frames, logs, and captures.
- **Hardened local publish confirmation & pluggable user-presence secret helpers:** Structured 3-part pre-publish approval summary (source, action/surfaces, data leaving) enforced interactively on TTY stdin (failing closed on non-TTY) and in `fst triage`, plus `FIELDSTATION_SECRET_HELPER` and `FIELDSTATION_GITHUB_TOKEN_HELPER` (`fieldstation-secret-helper/1`) for Touch ID / biometric / 1Password / hardware-key gated retrieval.
- **GitHub commit signature verification metadata:** Collects GitHub commit signature verification state (`verified`, `reason`, `signed`) as a strictly informational signal surfaced across human, `--json`, and `--full` briefs without altering authority or sufficiency rules.
- **Optional OpenSSH / hardware-key attestation (`--sign`, `--signing-key`, `--allowed-signers`):** Signs operator judgments (`fst judge`, `fst accept-risk`) and triaged `fieldstation-evidence/1` bundles (`fst triage --sign`) using standard `ssh-keygen -Y sign` (compatible with YubiKey `ed25519-sk`, 1Password SSH Agent, Secretive, and standard SSH keys) and verifies detached signatures against `allowed_signers` without persisting raw signatures or PII into ledgers.

### Fixed
- **Real-Chromium same-host cross-port cookie isolation:** Explicitly passes `{ name: "Cookie", value: "" }` in CDP `Fetch.continueRequest` for non-allowlisted same-host different-port requests and cookie-bearing cross-origin hops so Chromium's network service cannot re-attach cookie-jar values across ports on `127.0.0.1` / `localhost` or staging hosts.
- **Path-scoped cookie capture & restoration (WordPress/WooCommerce `/wp-admin`, `/admin`):** Queries `Storage.getCookies` on the CDP browser target (not a flattened page session) during interactive session capture and runtime secret refresh, filters strictly by `sourcePort` and `sourceScheme` to exclude sibling-port IdP cookies, and passes explicit `path` to `Network.setCookie` so path-scoped cookies (such as WordPress `wordpress_<hash>` on `Path=/wp-admin` and `Path=/wp-content/plugins`) survive capture and headless replay.
- **Segment-boundary `--post-login-url` matching in `fst creds login`:** Uses `matchesPostLoginUrl` instead of raw prefix matching so `--post-login-url http://host/` no longer false-matches `/login` or `/wp-login.php`.
- **Same-origin sign-in wall session rejection:** Detects credentialed navigations redirected to a same-origin login page (such as WordPress `/wp-admin/` -> `/wp-login.php` or `/dashboard` -> `/login` returning HTTP 200) and fails closed as `blocked-or-not-assessed` with an actionable `fst creds login` refresh hint.
- **Nested storage secret harvesting precision & dynamic MCP version:** Aligned `sessionSecrets` nested-object traversal so non-credential metadata inside credential-named storage objects is not over-redacted while direct and nested credentials remain fully scrubbed, and derived `MCP_SERVER_VERSION` dynamically from `@fieldstationsh/verifier`'s `package.json`.

## [0.2.0] - 2026-12-22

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
