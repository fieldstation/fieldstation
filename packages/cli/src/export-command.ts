// Implementation of `fst export` (SOC 2 CC8.1 audit-pack export and offline
// verification). Stays 100% headless / verifier-free (AGENTS.md DAG).

import { resolve } from "node:path";

import type { ChangeId } from "@fieldstationsh/core";
import {
  ALLOWED_SIGNERS_ENV_VAR,
  exportAuditPack,
  openTenant,
  parsePrRef,
  utcNow,
  verifyAuditPack,
  type ExportAuditPackResult,
  type VerifyAuditPackResult,
} from "@fieldstationsh/github";

import { buildAgentBrief } from "./brief-format.ts";
import type { CliResult, CliRuntime } from "./commands.ts";

export const AGENT_EXPORT_SCHEMA = "fieldstation-export/1" as const;
export const AGENT_EXPORT_VERIFY_SCHEMA = "fieldstation-export-verify/1" as const;

const DEFAULT_TENANT_DIR = ".fieldstation";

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
      error: "Usage: fst export <owner>/<repo>#<pr> --out <dir> [options] OR fst export --verify <dir> [--allowed-signers <file>] [--json]",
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

  // Export mode: first positional is `<owner>/<repo>#<pr>`
  const [spec, ...rest] = argv;
  if (spec === undefined || spec.startsWith("-")) {
    return { error: "Missing PR reference; expected <owner>/<repo>#<pr> (or pass --verify <dir>)" };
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

  // Export mode
  const root = resolve(cwd, defaultTenantDir(args.tenantDir, env));
  let tenant;
  try {
    tenant = openTenant(root, undefined);
  } catch (e) {
    return { code: 1, stdout: "", stderr: `${errMessage(e)}\n` };
  }

  try {
    const exportedAt = (runtime.collectDeps?.now ?? utcNow)();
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
