# Configuration Reference

Fieldstation uses one repository-committed configuration file (`.fieldstation.json`), an optional out-of-band governance file (`--governed <file>`) for personal rosters, and OS keyring slots (`fst creds`) for staging credentials.

---

## `.fieldstation.json`

Place `.fieldstation.json` at the root of your repository (or scaffold one with `fst init --yes`).

**Hard rules enforced on parse:**
- **Zero secrets:** Tokens, API keys, passwords, cookies, private keys, and URL credentials are rejected.
- **Zero personal data:** `@`-mentions, email addresses, and personal `roster` entries are rejected in `.fieldstation.json` (pass personal rosters out-of-band via `--governed`).

### Example

```json
{
  "version": "1",
  "profiles": {
    "local": {
      "origin": "http://127.0.0.1:5173",
      "depth": "standard",
      "buildMetaTag": "fieldstation-build"
    },
    "staging": {
      "origin": "https://staging.example.com",
      "depth": "deep",
      "buildMetaTag": "fieldstation-build",
      "allowedPreviewHosts": ["*.vercel.app", "*.pages.dev"],
      "environment": "Preview",
      "formLogin": {
        "url": "/login",
        "usernameSelector": "input[name=\"email\"]",
        "passwordSelector": "input[type=\"password\"]",
        "submitSelector": "button[type=\"submit\"]",
        "postLoginUrl": "/dashboard",
        "postLoginSelector": "#app-shell"
      }
    }
  },
  "policies": [
    {
      "id": "auth-and-access",
      "version": "1",
      "risk": "high",
      "paths": ["src/auth/**", "app/api/auth/**"],
      "depth": "deep",
      "text": "Authentication and session changes require verification on the exact PR head commit.",
      "guidance": "Verify login, logout, cookie isolation, and unauthorized access denial."
    }
  ],
  "claims": {
    "places": ["pr-body"],
    "grammar": "claims-table-1",
    "checkboxes": []
  }
}
```

### Fields

| Field | Required | Description |
| --- | --- | --- |
| `version` | Yes | Schema version (`"1"`). |
| `policies` | No (default `[]`) | Path-based risk & verification policies. Each entry has `id`, `risk` (`"low" \| "standard" \| "high"`), `paths` (glob array), `text`, and optional `version`, `depth` (`"quick" \| "standard" \| "deep" \| "break-glass"`), and `guidance`. |
| `profiles` | No | Named local verification targets for `fst verify --profile <name>` / `fst retest --profile <name>`. Each profile has `origin` (`http(s)://...`, no credentials), optional `depth`, optional `buildMetaTag` (defaults to `"fieldstation-build"`), optional `allowedPreviewHosts` (explicit non-loopback hostnames or `*.suffix.tld` patterns with ≥2 suffix labels for HTTPS-only `fst verify --auto-url`; pairing wildcard hosts with `--credential-slot` requires explicit `--origin` bindings on the keyring slot), optional `environment` (default GitHub Deployment environment filter for `--auto-url`), and optional non-secret `formLogin` (`url`, `usernameSelector`, `passwordSelector`, `submitSelector`, `postLoginUrl`/`postLoginSelector`, optional `totpSelector`, `extraFieldSelectors`). |
| `claims` | No | Configures structured PR claims extraction (`claims-table-1`). Set `places` (e.g. `["pr-body"]`) and optional exact-match `checkboxes`. |
| `sufficiencyRules`, `authorizationRules`, `trustRules`, `ciConfig`, `aiApps`, `automationApps`, `prompterSources` | No | Advanced governance rules compiled directly into `@fieldstationsh/core`'s `Governance` model. |

---

## External Governance & Rosters (`--governed <file>`)

Because `.fieldstation.json` is committed to git, Fieldstation refuses personal roster data (`roster`) inside it. When you need to declare human/AI account identities or role-based sufficiency rules, keep them in a private JSON file outside the repository and pass `--governed <file>` to `fst collect`, `fst verify`, `fst retest`, or operator commands (`fst judge`, `fst link`, `fst accept-risk`, `fst retract`).

When both `.fieldstation.json` and `--governed <file>` are supplied, Fieldstation merges them cleanly: repo policies and rules combine with the external roster without writing personal data into git.

---

## Build Verification Meta Tag (`buildMetaTag`)

To let `fst verify` and `fst retest` prove that a staging/preview URL actually serves the exact PR head commit, emit a single `<meta>` tag in your preview HTML `<head>`:

```html
<meta name="fieldstation-build" content="a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2" />
```

You can customize the tag name per profile (`buildMetaTag`) or per command (`--build-meta <name>`).

- Exact match against the PR's head SHA → `build_state: "known"`, `pr_head_served: true`.
- Different SHA or mid-run deploy change → `pr_head_served: false` / `build_state: "changed"` (never coerces into a pass).
- Missing tag → `build_state: "unverified"` (retests cannot claim `fixed`).

---

## OS Keyring Credential Slots (`fst creds`)

Staging credentials live only in macOS Keychain, Linux `libsecret`, or Windows DPAPI (`CurrentUser`) and are bound to explicit origin URLs:

```bash
fst creds set staging-qa --origin https://staging.example.com <<'EOF'
{
  "basicAuth": { "username": "qa", "password": "replace-me" },
  "headers": { "X-Preview-Bypass": "replace-me" },
  "cookies": [
    {
      "name": "session_id",
      "value": "replace-me",
      "url": "https://staging.example.com",
      "httpOnly": true,
      "secure": true,
      "sameSite": "Lax"
    }
  ],
  "formLogin": {
    "username": "qa-bot",
    "password": "replace-me",
    "totpSecret": "OPTIONALBASE32SEED"
  }
}
EOF
```

Commands:
- `fst creds set <slot> --origin <url>...` — reads JSON from `stdin` and writes to the OS keyring.
- `fst creds login <slot> --origin <url>... [--url <start-url>] [--post-login-url <url>] [--post-login-selector <css>] [--ttl <duration>] [--timeout <duration>]` — opens a visible local Chromium window so you can complete SSO/MFA/Cloudflare sign-in directly, captures strictly origin-scoped cookies and web storage into the OS keyring with explicit expiry metadata, and closes the window.
- `fst creds check <slot> [--origin <url>...]` — verifies slot presence, origin binding, and session expiry without printing any secret value.
- `fst creds delete <slot>` — removes the slot from the OS keyring.

### Pluggable User-Presence Secret & Token Helpers

To require biometric / hardware user presence (for example Touch ID, 1Password CLI `op`, or a custom vault wrapper) before releasing staging credentials or a GitHub publish token:

- **`FIELDSTATION_SECRET_HELPER=/abs/path/to/helper`** — overrides the OS keyring backend with an external executable (`shell: false`, zero arguments, 60 s timeout). Fieldstation sends a single JSON line on `stdin`:
  `{"schema":"fieldstation-secret-helper/1","action":"get"|"set"|"delete","scope":"<scope>","key":"<key>","value":"..."}`
  On `get`, exit `44` or empty `stdout` means not found; exit `0` returns either `{"schema":"fieldstation-secret-helper/1","found":true,"value":"..."}` or plain text on `stdout`. Relative paths or helper errors fail closed without falling back to the OS keyring.
- **`FIELDSTATION_GITHUB_TOKEN_HELPER=/abs/path/to/helper`** — gates local GitHub token resolution (`fst collect`, `fst publish --run-by person`, `fst triage`) behind an external executable (`shell: false`, zero arguments, 60 s timeout) that receives `{"schema":"fieldstation-token-helper/1","action":"get-github-token"}` on `stdin` and prints either a raw token or `{"schema":"fieldstation-token-helper/1","token":"..."}` on `stdout`. Relative paths or failures fail closed without falling back to `GITHUB_TOKEN` or `gh auth token`. (`--ci` always reads `GITHUB_TOKEN` directly.)

### Optional SSH / Hardware Signing (`--sign` & `allowed_signers`)

Fieldstation speaks standard OpenSSH signing (`ssh-keygen -Y sign` / `-Y verify`), working with YubiKey `ed25519-sk`, 1Password SSH Agent, macOS Secure Enclave (Secretive), and on-disk SSH keys via `SSH_AUTH_SOCK` or Git's `user.signingkey`:

- **`FIELDSTATION_SIGNING_KEY`** (or `--signing-key <path-or-pubkey>`) — SSH public/private key file path or literal `key::ssh-ed25519 ...` string used by `fst judge --sign`, `fst accept-risk --sign`, `fst triage --sign`, and `fst export --sign`. Falls back to `git config user.signingkey` when `gpg.format = ssh`.
- **`FIELDSTATION_ALLOWED_SIGNERS`** (or `--allowed-signers <file>`) — governed OpenSSH `allowed_signers` file checked at the boundary by `fst collect --bundle`, `fst judge --sign`, `fst accept-risk --sign`, and `fst export --verify` (failing closed if `manifest.sig.json` is missing). Use non-PII principal slugs (no emails or `@`-mentions) so verified ledger entries stay zero-PII. Detached signatures are stored as `0o600` JSON files (`bundle.sig.json`, `manifest.sig.json`, or `<tenant>/attestations/<id>.sig.json`).
- **`fst collect --bundle <file-or-dir>`** accepts either an individual `bundle.json` file or a directory containing `<dir>/bundle.json` and/or `<dir>/<run-id>/bundle.json` (automatically picking up each bundle's sibling `bundle.sig.json` while rejecting symlinks that escape the bundle directory).

---

## GitHub Action (`action.yml`) Inputs & Outputs

| Input | Default | Description |
| --- | --- | --- |
| `github-token` | *(required)* | GitHub token (`checks/actions/contents/issues: read`, plus `statuses/pull-requests: write` when publishing) |
| `pr-number` | event PR number | Pull request number to collect and evaluate |
| `tenant-id` | repo owner (or existing `tenant.json`) | Tenant ID recorded on first ledger creation |
| `config` | auto-detected `.fieldstation.json` | Trusted base-branch `.fieldstation.json` path |
| `governed` | `""` | Optional out-of-band governed governance/roster JSON file (pass via Actions secret or private checkout; never from untrusted fork PR code) |
| `allowed-signers` | `""` | Optional governed OpenSSH `allowed_signers` file (non-PII principal slugs) for CI boundary signature verification |
| `bundle` | `""` | Optional `fieldstation-evidence/1` `bundle.json` file or directory of run directories |
| `tenant-dir` | ephemeral `${RUNNER_TEMP}` dir | Optional caller-managed directory for the Fieldstation tenant ledger |
| `publish` | `"true"` | Publish commit status, PR comment, and additive Markdown PR Artifact on same-repo PRs |
| `publish-artifact` | `"true"` | Attempt additive Markdown PR Artifact upload when publishing |

**Outputs:** `brief-path` (human Markdown), `json-brief-path` (`fieldstation-brief/1`), `full-brief-path` (`--full` auditor Markdown), `ledger-path` (PR append-only hash-chained ledger `.jsonl`), and `tenant-dir` (resolved tenant directory path for durable artifact persistence or `fst export`).

---

## PR Claims Table (`claims-table-1`)

When `claims.places` includes `"pr-body"` in `.fieldstation.json` (or `--governed`) — scaffolded automatically with `fst init --with-pr-template` — `fst collect` parses an optional structured `## Claims` table from the PR description and grades each claim against recorded evidence on the PR head SHA.

```markdown
## Claims
| Claim | Outcome | How shown | Revision | Basis |
| --- | --- | --- | --- | --- |
| CI passes | pass | [CI run](https://github.com/acme/shop/actions/runs/123) | a1b2c3d | artifact-with-claim |
| Retry path is idempotent | not assessed | No test covers retry yet | - | none |
```

Rules enforced by `@fieldstationsh/core`:
- **Columns:** `Claim`, `Outcome`, `How shown`, `Revision`, plus optional `Basis` (case-insensitive).
- **Outcome:** strictly `pass`, `fail`, or `not assessed` (never guessed from emojis or prose).
- **Revision:** 7–40 hex characters, `uncommitted`, `unknown`, or `-`.
- **Fenced code blocks and HTML comments** inside the PR body are ignored so template instructions are never mistaken for claims.
- A claim **never creates or waives an obligation** and **never counts as human sufficiency**; it only records what the PR claimed alongside what the ledger observed.
