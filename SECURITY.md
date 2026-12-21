# Security Policy

Fieldstation (`fst`) is built around strict credential-isolation, honest-provenance, and human-gated publishing invariants. Security reports covering credential leakage, sandbox/confinement escapes, secret/PII persistence, GitHub Actions injection, or provenance-downgrade bugs are treated as top priority.

## Supported Versions

Security fixes are released on the latest `0.x` minor version of the `fieldstation` and `@fieldstationsh/*` packages.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for a security vulnerability.

Instead, report it privately using **GitHub Private Vulnerability Reporting** (`Security` → `Advisories` → `Report a vulnerability`) on `fieldstation/fieldstation`.

Include:
- Affected package(s), CLI command, and version (`fst --version`).
- Minimal reproduction steps or proof of concept.
- Which trust boundary or invariant is affected (see [docs/security.md](docs/security.md) and [AGENTS.md](AGENTS.md)).

We aim to acknowledge reports within 72 hours and coordinate disclosure once a fix is released.

## Scope & Threat Model

See [docs/security.md](docs/security.md) and [docs/what-leaves-your-machine.md](docs/what-leaves-your-machine.md) for what Fieldstation protects (and what falls outside each isolation layer, such as host-fenced `--restricted` vs. container-confined `--container` vs. unconfined `--executor own-agent`).
