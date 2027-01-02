// Implementation of `fst export` (single-PR and multi-PR / release-window
// SOC 2 CC8.1 audit-pack export and offline verification).
// Stays 100% headless / verifier-free (AGENTS.md DAG).

import { resolve } from "node:path";

import {
  normalizeWindowBound,
  utcSeconds,
  type AuditWindowScope,
  type AuditWindowStateFilter,
  type ChangeId,
} from "@fieldstationsh/core";
import {
  ALLOWED_SIGNERS_ENV_VAR,
  detectAuditPackKind,
  exportAuditPack,
  exportAuditWindowPack,
  openTenant,
  parsePrRef,
  utcNow,
  verifyAuditPack,
  verifyAuditWindowPack,
  type ExportAuditPackResult,
  type ExportAuditWindowPackResult,
  type VerifyAuditPackResult,
  type VerifyAuditWindowPackResult,
} from "@fieldstationsh/github";

import { buildAgentBrief } from "./brief-format.ts";
import type { CliResult, CliRuntime } from "./commands.ts";

export const AGENT_EXPORT_SCHEMA = "fieldstation-export/1" as const;
export const AGENT_EXPORT_VERIFY_SCHEMA = "fieldstation-export-verify/1" as const;
export const AGENT_EXPORT_WINDOW_SCHEMA = "fieldstation-export-window/1" as const;
export const AGENT_EXPORT_WINDOW_VERIFY_SCHEMA = "fieldstation-export-window-verify/1" as const;

const DEFAULT_TENANT_DIR = ".fieldstation";
const REPO_SPEC_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}\/[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;

export type ExportCommandArgs =
  | {
      readonly mode: "export";
      readonly change: ChangeId;
      readonly outDir: string;
      readonly tenantDir: string | undefined;
      readonly sign: boolean;
      readonly signingKey: string | undefined;
      readonly force: boolean;
      readonly json: boolean;
    }
  | {
      readonly mode: "export-window";
      readonly scope: AuditWindowScope;
      readonly outDir: string;
      readonly tenantDir: string | undefined;
      readonly sign: boolean;
      readonly signingKey: string | undefined;
      readonly force: boolean;
      readonly json: boolean;
    }
  | {
      readonly mode: "verify";
      readonly dir: string;
      readonly allowedSigners: string | undefined;
      readonly json: boolean;
    };

function errMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function defaultTenantDir(flag: string | undefined, env: Readonly<Record<string, string | undefined>>): string {
  if (flag !== undefined) return flag;
  const fromEnv = env.FIELDSTATION_TENANT?.trim();
  return fromEnv !== undefined && fromEnv.length > 0 ? fromEnv : DEFAULT_TENANT_DIR;
}

export function parseExportCommand(argv: readonly string[]): ExportCommandArgs | { readonly error: string } {
  if (argv.length === 0) {
    return {
      error:
        "Usage: fst export <owner>/<repo>#<pr> --out <dir> [options] OR fst export --all [--repo <owner/repo>] [--state all|open|merged] [--since <date>] [--until <date>] --out <dir> [options] OR fst export --verify <dir> [--allowed-signers <file>] [--json]",
    };
  }

  // Detect verify mode (`--verify <dir>`)
  const verifyIdx = argv.indexOf("--verify");
  if (verifyIdx !== -1) {
    let dir: string | undefined;
    let allowedSigners: string | undefined;
    let json = false;
    for (let i = 0; i < argv.length; i++) {
      const arg = argv[i]!;
      if (arg === "--verify") {
        if (dir !== undefined) return { error: "Duplicate flag: --verify" };
        const val = argv[++i];
        if (val === undefined || val.startsWith("--") || val.trim().length === 0) {
          return { error: "Flag --verify requires a non-empty audit-pack directory path" };
        }
        dir = val;
      } else if (arg === "--allowed-signers") {
        if (allowedSigners !== undefined) return { error: "Duplicate flag: --allowed-signers" };
        const val = argv[++i];
        if (val === undefined || val.startsWith("--") || val.trim().length === 0) {
          return { error: "Flag --allowed-signers requires a non-empty file path" };
        }
        allowedSigners = val;
      } else if (arg === "--json") {
        if (json) return { error: "Duplicate flag: --json" };
        json = true;
      } else {
        return { error: `Unknown or disallowed argument with --verify: ${arg}` };
      }
    }
    if (dir === undefined) {
      return { error: "Flag --verify requires a non-empty audit-pack directory path" };
    }
    return { mode: "verify", dir, allowedSigners, json };
  }

  // Detect window-mode flags (`--all`, `--repo`, `--state`, `--since`, `--until`)
  const hasWindowFlag = argv.some(
    (a) => a === "--all" || a === "--repo" || a === "--state" || a === "--since" || a === "--until",
  );
  const firstArg = argv[0];
  const hasPositionalPr = firstArg !== undefined && !firstArg.startsWith("-");

  if (hasPositionalPr && hasWindowFlag) {
    return {
      error: "Cannot combine a single PR reference (<owner>/<repo>#<pr>) with multi-PR window flags (--all, --repo, --state, --since, --until)",
    };
  }

  if (hasWindowFlag) {
    let all = false;
    let repo: string | undefined;
    let state: AuditWindowStateFilter | undefined;
    let sinceRaw: string | undefined;
    let untilRaw: string | undefined;
    let outDir: string | undefined;
    let tenantDir: string | undefined;
    let sign = false;
    let signingKey: string | undefined;
    let force = false;
    let json = false;

    for (let i = 0; i < argv.length; i++) {
      const arg = argv[i]!;
      if (arg === "--all") {
        if (all) return { error: "Duplicate flag: --all" };
        all = true;
      } else if (arg === "--repo") {
        if (repo !== undefined) return { error: "Duplicate flag: --repo" };
        const val = argv[++i];
        if (val === undefined || val.startsWith("--") || !REPO_SPEC_RE.test(val.trim())) {
          return { error: "Flag --repo requires an <owner>/<repo> value" };
        }
        repo = val.trim();
      } else if (arg === "--state") {
        if (state !== undefined) return { error: "Duplicate flag: --state" };
        const val = argv[++i];
        if (val !== "all" && val !== "open" && val !== "merged") {
          return { error: "Flag --state must be one of: all, open, merged" };
        }
        state = val;
      } else if (arg === "--since") {
        if (sinceRaw !== undefined) return { error: "Duplicate flag: --since" };
        const val = argv[++i];
        if (val === undefined || val.startsWith("--") || val.trim().length === 0) {
          return { error: "Flag --since requires a date (YYYY-MM-DD) or UTC ISO-8601 timestamp" };
        }
        sinceRaw = val.trim();
      } else if (arg === "--until") {
        if (untilRaw !== undefined) return { error: "Duplicate flag: --until" };
        const val = argv[++i];
        if (val === undefined || val.startsWith("--") || val.trim().length === 0) {
          return { error: "Flag --until requires a date (YYYY-MM-DD) or UTC ISO-8601 timestamp" };
        }
        untilRaw = val.trim();
      } else if (arg === "--out") {
        if (outDir !== undefined) return { error: "Duplicate flag: --out" };
        const val = argv[++i];
        if (val === undefined || val.startsWith("--") || val.trim().length === 0) {
          return { error: "Flag --out requires a non-empty directory path" };
        }
        outDir = val;
      } else if (arg === "--tenant") {
        if (tenantDir !== undefined) return { error: "Duplicate flag: --tenant" };
        const val = argv[++i];
        if (val === undefined || val.startsWith("--") || val.trim().length === 0) {
          return { error: "Flag --tenant requires a non-empty directory path" };
        }
        tenantDir = val;
      } else if (arg === "--sign") {
        if (sign) return { error: "Duplicate flag: --sign" };
        sign = true;
      } else if (arg === "--signing-key") {
        if (signingKey !== undefined) return { error: "Duplicate flag: --signing-key" };
        const val = argv[++i];
        if (val === undefined || val.startsWith("--") || val.trim().length === 0) {
          return { error: "Flag --signing-key requires a non-empty value" };
        }
        signingKey = val;
      } else if (arg === "--force") {
        if (force) return { error: "Duplicate flag: --force" };
        force = true;
      } else if (arg === "--json") {
        if (json) return { error: "Duplicate flag: --json" };
        json = true;
      } else if (arg === "--allowed-signers") {
        return { error: "--allowed-signers is only valid with `fst export --verify <dir>`" };
      } else {
        return { error: `Unknown argument for fst export: ${arg}` };
      }
    }

    if (outDir === undefined) {
      return { error: "fst export requires --out <dir>" };
    }
    if (signingKey !== undefined && !sign) {
      return { error: "--signing-key requires --sign" };
    }

    const since = sinceRaw !== undefined ? normalizeWindowBound(sinceRaw, "since") : null;
    if (sinceRaw !== undefined && since === null) {
      return { error: `Invalid --since value ${JSON.stringify(sinceRaw)}; expected YYYY-MM-DD or UTC ISO-8601 (e.g. 2026-10-01T00:00:00Z)` };
    }
    const until = untilRaw !== undefined ? normalizeWindowBound(untilRaw, "until") : null;
    if (untilRaw !== undefined && until === null) {
      return { error: `Invalid --until value ${JSON.stringify(untilRaw)}; expected YYYY-MM-DD or UTC ISO-8601 (e.g. 2026-12-31T23:59:59Z)` };
    }
    if (since !== null && until !== null) {
      const sSec = utcSeconds(since);
      const uSec = utcSeconds(until);
      if (sSec === null || uSec === null || sSec > uSec) {
        return { error: `Invalid date window: --since (${since}) must not be after --until (${until})` };
      }
    }

    return {
      mode: "export-window",
      scope: {
        repo: repo ?? null,
        state: state ?? "all",
        since,
        until,
      },
      outDir,
      tenantDir,
      sign,
      signingKey,
      force,
      json,
    };
  }

  // Single-PR export mode: first positional is `<owner>/<repo>#<pr>`
  const [spec, ...rest] = argv;
  if (spec === undefined || spec.startsWith("-")) {
    return {
      error: "Missing PR reference; expected <owner>/<repo>#<pr>, --all (multi-PR window), or --verify <dir>",
    };
  }
  let change: ChangeId;
  try {
    change = parsePrRef(spec);
  } catch (e) {
    return { error: errMessage(e) };
  }

  let outDir: string | undefined;
  let tenantDir: string | undefined;
  let sign = false;
  let signingKey: string | undefined;
  let force = false;
  let json = false;

  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i]!;
    if (arg === "--out") {
      if (outDir !== undefined) return { error: "Duplicate flag: --out" };
      const val = rest[++i];
      if (val === undefined || val.startsWith("--") || val.trim().length === 0) {
        return { error: "Flag --out requires a non-empty directory path" };
      }
      outDir = val;
    } else if (arg === "--tenant") {
      if (tenantDir !== undefined) return { error: "Duplicate flag: --tenant" };
      const val = rest[++i];
      if (val === undefined || val.startsWith("--") || val.trim().length === 0) {
        return { error: "Flag --tenant requires a non-empty directory path" };
      }
      tenantDir = val;
    } else if (arg === "--sign") {
      if (sign) return { error: "Duplicate flag: --sign" };
      sign = true;
    } else if (arg === "--signing-key") {
      if (signingKey !== undefined) return { error: "Duplicate flag: --signing-key" };
      const val = rest[++i];
      if (val === undefined || val.startsWith("--") || val.trim().length === 0) {
        return { error: "Flag --signing-key requires a non-empty value" };
      }
      signingKey = val;
    } else if (arg === "--force") {
      if (force) return { error: "Duplicate flag: --force" };
      force = true;
    } else if (arg === "--json") {
      if (json) return { error: "Duplicate flag: --json" };
      json = true;
    } else if (arg === "--allowed-signers") {
      return { error: "--allowed-signers is only valid with `fst export --verify <dir>`" };
    } else {
      return { error: `Unknown argument for fst export: ${arg}` };
    }
  }

  if (outDir === undefined) {
    return { error: "fst export requires --out <dir>" };
  }
  if (signingKey !== undefined && !sign) {
    return { error: "--signing-key requires --sign" };
  }

  return { mode: "export", change, outDir, tenantDir, sign, signingKey, force, json };
}

function formatExportHuman(res: ExportAuditPackResult): string {
  const pr = `${res.manifest.change.owner}/${res.manifest.change.repo}#${res.manifest.change.number}`;
  const head = res.manifest.head_sha ? res.manifest.head_sha.slice(0, 7) : "unknown";
  const lines: string[] = [
    `Exported SOC 2 CC8.1 audit pack for ${pr} (${res.manifest.state}, head ${head})`,
    `  Directory:   ${res.outDir}`,
    `  Manifest:    ${res.manifestPath} (sha256: ${res.manifest.integrity.manifest_sha256.slice(0, 12)})`,
    `  Predicate:   ${res.predicatePath} (${res.manifest.predicate_type})`,
    `  Ledger head: #${res.manifest.ledger_head.seq} (${res.manifest.ledger_head.hash.slice(0, 12)})`,
  ];
  if (res.signaturePath !== null && res.signatureFingerprint !== null) {
    lines.push(`  Signature:   ${res.signaturePath} (${res.signatureFingerprint})`);
  }
  lines.push("");
  lines.push(`Verify offline: fst export --verify ${res.outDir}`);
  return `${lines.join("\n")}\n`;
}

function formatExportWindowHuman(res: ExportAuditWindowPackResult): string {
  const r = res.summary.rollup;
  const scopeDesc = [
    `repo=${res.manifest.scope.repo ?? "all"}`,
    `state=${res.manifest.scope.state}`,
    ...(res.manifest.scope.since !== null ? [`since=${res.manifest.scope.since}`] : []),
    ...(res.manifest.scope.until !== null ? [`until=${res.manifest.scope.until}`] : []),
  ].join(", ");
  const lines: string[] = [
    `Exported SOC 2 CC8.1 audit window (${r.total_prs} PRs: ${r.merged_prs} merged, ${r.open_prs} open)`,
    `  Scope:       ${scopeDesc}`,
    `  Directory:   ${res.outDir}`,
    `  Manifest:    ${res.manifestPath} (sha256: ${res.manifest.integrity.manifest_sha256.slice(0, 12)})`,
    `  Predicate:   ${res.predicatePath} (${res.manifest.predicate_type})`,
    `  Summary:     ${res.summaryMdPath}`,
    `  Rollup:      ${r.independent_human_approved_prs}/${r.total_prs} indep. human approved · ${r.ci_all_passed_prs}/${r.total_prs} CI all passed · ${r.obligations_resolved}/${r.obligations_total} obligations resolved`,
  ];
  if (res.signaturePath !== null && res.signatureFingerprint !== null) {
    lines.push(`  Signature:   ${res.signaturePath} (${res.signatureFingerprint})`);
  }
  lines.push("");
  lines.push(`Verify offline: fst export --verify ${res.outDir}`);
  return `${lines.join("\n")}\n`;
}

function formatVerifyHuman(res: VerifyAuditPackResult): string {
  const status = res.ok ? "VALID" : "INVALID";
  const pr =
    res.manifest !== null
      ? `${res.manifest.change.owner}/${res.manifest.change.repo}#${res.manifest.change.number}`
      : "unknown PR";
  const lines: string[] = [
    `Audit pack ${status}: ${pr} (${res.dir})`,
    `  Manifest & digest:   ${res.checks.manifestValid ? "ok" : "failed"}`,
    `  File SHA-256 checks: ${res.checks.filesIntact ? "ok" : "failed"}`,
    `  Ledger hash chain:   ${res.checks.ledgerChainValid ? "ok" : "failed"}`,
    `  Predicate & brief:   ${res.checks.predicateValid && res.checks.briefConsistent ? "ok" : "failed"}`,
    `  Zero secrets / PII:  ${res.checks.zeroSecretsAndPii ? "ok" : "failed"}`,
    `  SSH signature:       ${res.signature.status}${res.signature.principal ? ` (principal: ${res.signature.principal}, ${res.signature.verifiedBy})` : res.signature.keyFingerprint ? ` (${res.signature.keyFingerprint})` : ""}`,
  ];
  if (res.problems.length > 0) {
    lines.push("");
    lines.push("Problems:");
    for (const p of res.problems) {
      lines.push(`  - ${p}`);
    }
  }
  return `${lines.join("\n")}\n`;
}

function formatVerifyWindowHuman(res: VerifyAuditWindowPackResult): string {
  const status = res.ok ? "VALID" : "INVALID";
  const countLabel =
    res.manifest !== null ? `${res.manifest.pr_count} PRs (tenant: ${res.manifest.tenant_id})` : "unknown window";
  const lines: string[] = [
    `Audit window ${status}: ${countLabel} (${res.dir})`,
    `  Manifest & digest:   ${res.checks.manifestValid ? "ok" : "failed"}`,
    `  File SHA-256 checks: ${res.checks.filesIntact ? "ok" : "failed"}`,
    `  Child PR packs:      ${res.checks.childPacksValid ? "ok" : "failed"}`,
    `  Rollup & predicate:  ${res.checks.rollupConsistent ? "ok" : "failed"}`,
    `  Zero secrets / PII:  ${res.checks.zeroSecretsAndPii ? "ok" : "failed"}`,
    `  SSH signature:       ${res.signature.status}${res.signature.principal ? ` (principal: ${res.signature.principal}, ${res.signature.verifiedBy})` : res.signature.keyFingerprint ? ` (${res.signature.keyFingerprint})` : ""}`,
  ];
  if (res.problems.length > 0) {
    lines.push("");
    lines.push("Problems:");
    for (const p of res.problems) {
      lines.push(`  - ${p}`);
    }
  }
  return `${lines.join("\n")}\n`;
}

export async function runExportCommand(
  args: ExportCommandArgs,
  runtime: CliRuntime = {},
): Promise<CliResult> {
  const env = runtime.env ?? process.env;
  const cwd = runtime.cwd ?? process.cwd();

  if (args.mode === "verify") {
    const targetDir = resolve(cwd, args.dir);
    // Fail closed when either `--allowed-signers` or `FIELDSTATION_ALLOWED_SIGNERS` is set
    // so stripping `manifest.sig.json` can never bypass signature enforcement.
    const rawAllowed = args.allowedSigners ?? env[ALLOWED_SIGNERS_ENV_VAR]?.trim();
    const allowedSignersPath =
      rawAllowed !== undefined && rawAllowed.length > 0 ? resolve(cwd, rawAllowed) : undefined;

    const kind = detectAuditPackKind(targetDir);
    if (kind === "window") {
      const result = verifyAuditWindowPack(targetDir, {
        ...(allowedSignersPath !== undefined ? { allowedSignersPath } : {}),
        env,
        ...(runtime.runSshKeygen !== undefined ? { runSshKeygen: runtime.runSshKeygen } : {}),
      });

      if (args.json) {
        const payload = {
          schema: AGENT_EXPORT_WINDOW_VERIFY_SCHEMA,
          ok: result.ok,
          dir: result.dir,
          tenantId: result.manifest?.tenant_id ?? null,
          scope: result.manifest?.scope ?? null,
          prCount: result.manifest?.pr_count ?? 0,
          manifestSha256: result.manifest?.integrity.manifest_sha256 ?? null,
          rollup: result.summary?.rollup ?? null,
          checks: result.checks,
          signature: result.signature,
          problems: result.problems,
        };
        return {
          code: result.ok ? 0 : 1,
          stdout: `${JSON.stringify(payload, null, 2)}\n`,
          stderr: "",
        };
      }

      return {
        code: result.ok ? 0 : 1,
        stdout: formatVerifyWindowHuman(result),
        stderr: "",
      };
    }

    const result = verifyAuditPack(targetDir, {
      ...(allowedSignersPath !== undefined ? { allowedSignersPath } : {}),
      env,
      ...(runtime.runSshKeygen !== undefined ? { runSshKeygen: runtime.runSshKeygen } : {}),
    });

    if (args.json) {
      const payload = {
        schema: AGENT_EXPORT_VERIFY_SCHEMA,
        ok: result.ok,
        dir: result.dir,
        pr:
          result.manifest !== null
            ? `${result.manifest.change.owner}/${result.manifest.change.repo}#${result.manifest.change.number}`
            : null,
        state: result.manifest?.state ?? null,
        headSha: result.manifest?.head_sha ?? null,
        landedSha: result.manifest?.landed_sha ?? null,
        manifestSha256: result.manifest?.integrity.manifest_sha256 ?? null,
        ledgerHead: result.manifest?.ledger_head ?? null,
        checks: result.checks,
        signature: result.signature,
        problems: result.problems,
      };
      return {
        code: result.ok ? 0 : 1,
        stdout: `${JSON.stringify(payload, null, 2)}\n`,
        stderr: "",
      };
    }

    return {
      code: result.ok ? 0 : 1,
      stdout: formatVerifyHuman(result),
      stderr: "",
    };
  }

  // Export mode (single PR or multi-PR release window)
  const root = resolve(cwd, defaultTenantDir(args.tenantDir, env));
  let tenant;
  try {
    tenant = openTenant(root, undefined);
  } catch (e) {
    return { code: 1, stdout: "", stderr: `${errMessage(e)}\n` };
  }

  const exportedAt = (runtime.collectDeps?.now ?? utcNow)();

  if (args.mode === "export-window") {
    try {
      const res = exportAuditWindowPack({
        tenant,
        outDir: args.outDir,
        scope: args.scope,
        renderBriefJson: (ledger) => `${JSON.stringify(buildAgentBrief(ledger), null, 2)}\n`,
        exportedAt,
        force: args.force,
        sign: args.sign,
        ...(args.signingKey !== undefined ? { signingKey: args.signingKey } : {}),
        cwd,
        env,
        ...(runtime.runSshKeygen !== undefined ? { runSshKeygen: runtime.runSshKeygen } : {}),
        ...(runtime.readGitConfig !== undefined ? { readGitConfig: runtime.readGitConfig } : {}),
      });

      if (args.json) {
        const payload = {
          schema: AGENT_EXPORT_WINDOW_SCHEMA,
          tenantId: res.manifest.tenant_id,
          scope: res.manifest.scope,
          prCount: res.manifest.pr_count,
          outDir: res.outDir,
          manifestPath: res.manifestPath,
          predicatePath: res.predicatePath,
          predicateType: res.manifest.predicate_type,
          summaryJsonPath: res.summaryJsonPath,
          summaryMdPath: res.summaryMdPath,
          manifestSha256: res.manifest.integrity.manifest_sha256,
          rollup: res.summary.rollup,
          prs: res.manifest.prs.map((p) => ({
            pr: `${p.change.owner}/${p.change.repo}#${p.change.number}`,
            path: p.path,
            state: p.state,
            windowTimestamp: p.window_timestamp,
            headSha: p.head_sha,
            landedSha: p.landed_sha,
            packManifestSha256: p.pack_manifest_sha256,
          })),
          files: res.manifest.files,
          signaturePath: res.signaturePath,
          signatureFingerprint: res.signatureFingerprint,
        };
        return { code: 0, stdout: `${JSON.stringify(payload, null, 2)}\n`, stderr: "" };
      }

      return { code: 0, stdout: formatExportWindowHuman(res), stderr: "" };
    } catch (e) {
      return { code: 1, stdout: "", stderr: `${errMessage(e)}\n` };
    }
  }

  try {
    const res = exportAuditPack({
      change: args.change,
      tenant,
      outDir: args.outDir,
      renderBriefJson: (ledger) => `${JSON.stringify(buildAgentBrief(ledger), null, 2)}\n`,
      exportedAt,
      force: args.force,
      sign: args.sign,
      ...(args.signingKey !== undefined ? { signingKey: args.signingKey } : {}),
      cwd,
      env,
      ...(runtime.runSshKeygen !== undefined ? { runSshKeygen: runtime.runSshKeygen } : {}),
      ...(runtime.readGitConfig !== undefined ? { readGitConfig: runtime.readGitConfig } : {}),
    });

    if (args.json) {
      const payload = {
        schema: AGENT_EXPORT_SCHEMA,
        pr: `${res.manifest.change.owner}/${res.manifest.change.repo}#${res.manifest.change.number}`,
        state: res.manifest.state,
        outDir: res.outDir,
        manifestPath: res.manifestPath,
        predicatePath: res.predicatePath,
        predicateType: res.manifest.predicate_type,
        manifestSha256: res.manifest.integrity.manifest_sha256,
        ledgerHead: res.manifest.ledger_head,
        files: res.manifest.files,
        signaturePath: res.signaturePath,
        signatureFingerprint: res.signatureFingerprint,
      };
      return { code: 0, stdout: `${JSON.stringify(payload, null, 2)}\n`, stderr: "" };
    }

    return { code: 0, stdout: formatExportHuman(res), stderr: "" };
  } catch (e) {
    return { code: 1, stdout: "", stderr: `${errMessage(e)}\n` };
  }
}
