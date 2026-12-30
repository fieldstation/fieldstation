// Non-destructive environment diagnostics (`fst doctor`).
//
// Core / CI checks run without importing `@fieldstationsh/verifier`.
// Local Verifier checks are lazy-loaded via `./doctor-verifier.ts` ONLY when
// `--ci` is NOT passed (AGENTS.md DAG).
//
// Security invariants:
// - Never reads, logs, or prints token values, env secrets, or keyring contents.
// - Never executes destructive commands or downloads browser binaries.

import { execFileSync } from "node:child_process";
import { existsSync } from "node:fs";
import { isAbsolute, join, resolve } from "node:path";

import {
  ALLOWED_SIGNERS_ENV_VAR,
  containsPersonalData,
  containsSecret,
  GITHUB_TOKEN_HELPER_ENV_VAR,
  readFieldstationConfig,
} from "@fieldstationsh/github";

import type { CliResult, CliRuntime } from "./commands.ts";

export const AGENT_DOCTOR_SCHEMA = "fieldstation-doctor/1" as const;

export type DoctorStatus = "pass" | "warn" | "fail";
export type DoctorGroup = "core" | "verifier";

export interface DoctorCheck {
  readonly group: DoctorGroup;
  readonly id: string;
  readonly status: DoctorStatus;
  readonly required: boolean;
  readonly detail: string;
  readonly fix?: string;
}

export interface DoctorExecResult {
  readonly status: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly errorCode?: string;
}

export type DoctorExec = (
  command: string,
  args: readonly string[],
  options?: {
    readonly stdin?: string;
    readonly env?: Readonly<Record<string, string | undefined>>;
    readonly timeoutMs?: number;
  },
) => DoctorExecResult;

export interface DoctorRuntime {
  readonly nodeVersion?: string;
  readonly platform?: string;
  readonly exec?: DoctorExec;
  readonly fileExists?: (path: string) => boolean;
  readonly findChromium?: (env: Readonly<Record<string, string | undefined>>) => string | null;
}

export interface DoctorCommandArgs {
  readonly ci: boolean;
  readonly config: string | undefined;
  readonly json: boolean;
}

export interface DoctorJsonOutput {
  readonly schema: typeof AGENT_DOCTOR_SCHEMA;
  readonly mode: "ci" | "local";
  readonly ok: boolean;
  readonly summary: {
    readonly pass: number;
    readonly warn: number;
    readonly fail: number;
  };
  readonly checks: readonly DoctorCheck[];
}

const SYNTHETIC_DIFF = [
  "diff --git a/a b/a",
  "--- a/a",
  "+++ b/a",
  "@@ -1 +1 @@",
  "-a",
  "+b",
  "",
].join("\n");

export function parseDoctorCommand(argv: readonly string[]): DoctorCommandArgs | { readonly error: string } {
  let ci = false;
  let json = false;
  let config: string | undefined;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--ci") {
      if (ci) return { error: "Duplicate flag: --ci" };
      ci = true;
    } else if (arg === "--json") {
      if (json) return { error: "Duplicate flag: --json" };
      json = true;
    } else if (arg === "--config") {
      if (config !== undefined) return { error: "Duplicate flag: --config" };
      const val = argv[++i];
      if (val === undefined || val.startsWith("--")) {
        return { error: "Flag --config requires a file path" };
      }
      config = val;
    } else {
      const safeArg = containsSecret(arg) || containsPersonalData(arg) ? "<redacted>" : arg;
      return { error: `Unknown argument for fst doctor: ${safeArg}` };
    }
  }

  return { ci, config, json };
}

function defaultDoctorExec(
  command: string,
  args: readonly string[],
  options?: {
    readonly stdin?: string;
    readonly env?: Readonly<Record<string, string | undefined>>;
    readonly timeoutMs?: number;
  },
): DoctorExecResult {
  try {
    const stdout = execFileSync(command, [...args], {
      encoding: "utf8",
      input: options?.stdin,
      env: options?.env ?? process.env,
      stdio: ["pipe", "pipe", "pipe"],
      timeout: options?.timeoutMs ?? 5_000,
    });
    return { status: 0, stdout, stderr: "" };
  } catch (e) {
    const err = e as {
      status?: number;
      stdout?: string | Buffer;
      stderr?: string | Buffer;
      code?: string;
      message?: string;
    };
    return {
      status: typeof err.status === "number" ? err.status : 1,
      stdout: typeof err.stdout === "string" ? err.stdout : Buffer.isBuffer(err.stdout) ? err.stdout.toString("utf8") : "",
      stderr:
        typeof err.stderr === "string"
          ? err.stderr
          : Buffer.isBuffer(err.stderr)
            ? err.stderr.toString("utf8")
            : (err.message ?? ""),
      ...(err.code !== undefined ? { errorCode: err.code } : {}),
    };
  }
}

function parseNodeMajor(version: string): { readonly clean: string; readonly major: number | null } {
  const clean = version.trim().replace(/^v/, "");
  const match = /^(\d+)\./.exec(clean);
  return { clean, major: match !== null ? Number(match[1]) : null };
}

function sanitizeConfigError(message: string): string {
  const lines = message
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l.length > 0);
  const summary = lines.slice(0, 2).join("; ");
  if (summary === "" || containsSecret(summary) || containsPersonalData(summary)) {
    return "Invalid .fieldstation.json (schema, secret, or personal-data validation failed)";
  }
  return summary.length > 140 ? `${summary.slice(0, 137)}...` : summary;
}

function runCoreDoctorChecks(options: {
  readonly ci: boolean;
  readonly cwd: string;
  readonly configFlag: string | undefined;
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly nodeVersion: string;
  readonly exec: DoctorExec;
  readonly fileExists: (path: string) => boolean;
}): readonly DoctorCheck[] {
  const checks: DoctorCheck[] = [];

  // 1. Node >= 24
  const { clean: nodeClean, major: nodeMajor } = parseNodeMajor(options.nodeVersion);
  if (nodeMajor !== null && nodeMajor >= 24) {
    checks.push({
      group: "core",
      id: "node",
      status: "pass",
      required: true,
      detail: `Node.js v${nodeClean} (>= 24 required)`,
    });
  } else {
    checks.push({
      group: "core",
      id: "node",
      status: "fail",
      required: true,
      detail: `Node.js v${nodeClean || "unknown"} detected; Node.js >= 24 is required`,
      fix: "Install Node.js 24+ (https://nodejs.org)",
    });
  }

  // 2. git + git patch-id --stable
  const gitVer = options.exec("git", ["--version"], { env: options.env });
  if (gitVer.errorCode === "ENOENT" || gitVer.status !== 0) {
    checks.push({
      group: "core",
      id: "git",
      status: "fail",
      required: true,
      detail: "git is not installed or failed to run",
      fix: "Install git (>= 2.x) so patch-id reconciliation is available",
    });
  } else {
    const versionLine = gitVer.stdout.trim().split(/\r?\n/)[0]?.trim() || "git";
    const patchRes = options.exec("git", ["patch-id", "--stable"], {
      stdin: SYNTHETIC_DIFF,
      env: options.env,
    });
    if (patchRes.status === 0 && /^[0-9a-f]{40}\b/.test(patchRes.stdout.trim())) {
      checks.push({
        group: "core",
        id: "git",
        status: "pass",
        required: true,
        detail: `${versionLine} (patch-id ok)`,
      });
    } else {
      checks.push({
        group: "core",
        id: "git",
        status: "fail",
        required: true,
        detail: `${versionLine} found, but \`git patch-id --stable\` failed`,
        fix: "Upgrade git to a version supporting `git patch-id --stable`",
      });
    }
  }

  // 3. .fieldstation.json validation
  const configPath =
    options.configFlag !== undefined
      ? resolve(options.cwd, options.configFlag)
      : join(options.cwd, ".fieldstation.json");
  const rawConfigLabel = options.configFlag ?? ".fieldstation.json";
  const configLabel =
    containsSecret(rawConfigLabel) || containsPersonalData(rawConfigLabel) ? "<redacted-path>" : rawConfigLabel;

  if (!options.fileExists(configPath)) {
    if (options.configFlag !== undefined) {
      checks.push({
        group: "core",
        id: "config",
        status: "fail",
        required: true,
        detail: `Config file not found: ${configLabel}`,
        fix: "Verify the --config path or run `fst init --yes`",
      });
    } else {
      checks.push({
        group: "core",
        id: "config",
        status: "warn",
        required: false,
        detail: ".fieldstation.json not found in repository root",
        fix: "fst init --yes",
      });
    }
  } else {
    try {
      const parsed = readFieldstationConfig(configPath);
      const count = parsed.policies.length;
      checks.push({
        group: "core",
        id: "config",
        status: "pass",
        required: true,
        detail: `${configLabel} valid (${count} ${count === 1 ? "policy" : "policies"})`,
      });
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      checks.push({
        group: "core",
        id: "config",
        status: "fail",
        required: true,
        detail: sanitizeConfigError(msg),
        fix: "Fix .fieldstation.json schema errors (zero secrets, zero emails/@-mentions)",
      });
    }
  }

  // 4. GitHub token / helper / `gh auth` presence (NEVER reads or prints token values or account PII,
  // and never invokes external user-presence token helpers during `fst doctor`).
  const rawTokenHelper = options.env[GITHUB_TOKEN_HELPER_ENV_VAR];
  const hasEnvToken = typeof options.env.GITHUB_TOKEN === "string" && options.env.GITHUB_TOKEN.trim().length > 0;
  if (!options.ci && rawTokenHelper !== undefined && rawTokenHelper.trim().length > 0) {
    const helperPath = rawTokenHelper.trim();
    if (/[\x00-\x1f\x7f]/.test(helperPath) || !isAbsolute(helperPath)) {
      checks.push({
        group: "core",
        id: "github-auth",
        status: "warn",
        required: false,
        detail: `${GITHUB_TOKEN_HELPER_ENV_VAR} is invalid (must be an absolute executable path)`,
        fix: `Set ${GITHUB_TOKEN_HELPER_ENV_VAR} to an absolute executable path or unset it to use GITHUB_TOKEN / gh auth`,
      });
    } else if (options.fileExists(helperPath)) {
      checks.push({
        group: "core",
        id: "github-auth",
        status: "pass",
        required: false,
        detail: `${GITHUB_TOKEN_HELPER_ENV_VAR} is configured (${containsSecret(helperPath) || containsPersonalData(helperPath) ? "<redacted-path>" : helperPath})`,
      });
    } else {
      checks.push({
        group: "core",
        id: "github-auth",
        status: "warn",
        required: false,
        detail: `${GITHUB_TOKEN_HELPER_ENV_VAR} target not found`,
        fix: `Install the executable configured in ${GITHUB_TOKEN_HELPER_ENV_VAR} or unset it`,
      });
    }
  } else if (hasEnvToken) {
    checks.push({
      group: "core",
      id: "github-auth",
      status: "pass",
      required: false,
      detail: "GITHUB_TOKEN is set in environment",
    });
  } else {
    const ghAuth = options.exec("gh", ["auth", "status", "--hostname", "github.com", "--active"], { env: options.env });
    if (ghAuth.errorCode !== "ENOENT" && ghAuth.status === 0) {
      checks.push({
        group: "core",
        id: "github-auth",
        status: "pass",
        required: false,
        detail: "GitHub CLI (`gh auth`) is authenticated",
      });
    } else if (ghAuth.errorCode === "ENOENT") {
      checks.push({
        group: "core",
        id: "github-auth",
        status: "warn",
        required: false,
        detail: "GITHUB_TOKEN is not set and `gh` CLI is not installed",
        fix: "Set GITHUB_TOKEN or install `gh` and run `gh auth login`",
      });
    } else {
      checks.push({
        group: "core",
        id: "github-auth",
        status: "warn",
        required: false,
        detail: "GITHUB_TOKEN is not set and `gh` CLI is not authenticated",
        fix: "Set GITHUB_TOKEN or run `gh auth login`",
      });
    }
  }

  // 5. `gh pr-artifact` extension (optional; commit status and PR comments still work without it)
  const ghExt = options.exec("gh", ["extension", "list"], { env: options.env });
  if (ghExt.errorCode === "ENOENT") {
    checks.push({
      group: "core",
      id: "gh-pr-artifact",
      status: "warn",
      required: false,
      detail: "`gh` CLI not installed (optional for additive Markdown PR Artifacts)",
      fix: "Install `gh` CLI, then run `gh extension install github/gh-pr-artifact`",
    });
  } else if (ghExt.status === 0 && /\bpr-artifact\b/i.test(ghExt.stdout)) {
    checks.push({
      group: "core",
      id: "gh-pr-artifact",
      status: "pass",
      required: false,
      detail: "gh-pr-artifact extension installed",
    });
  } else {
    checks.push({
      group: "core",
      id: "gh-pr-artifact",
      status: "warn",
      required: false,
      detail: "gh-pr-artifact extension not installed (optional; commit statuses still publish)",
      fix: "gh extension install github/gh-pr-artifact",
    });
  }

  // 6. Optional SSH signing / verification (`ssh-keygen` + `FIELDSTATION_ALLOWED_SIGNERS`)
  const sshKeygen = options.exec("ssh-keygen", ["-?"], { env: options.env });
  const rawAllowedSigners = options.env[ALLOWED_SIGNERS_ENV_VAR]?.trim();
  if (sshKeygen.errorCode !== undefined) {
    checks.push({
      group: "core",
      id: "ssh-signing",
      status: "warn",
      required: false,
      detail:
        sshKeygen.errorCode === "ENOENT"
          ? "`ssh-keygen` not found on PATH (optional for --sign and allowed_signers verification)"
          : `\`ssh-keygen\` could not be executed (${sshKeygen.errorCode})`,
      fix: "Install or fix OpenSSH permissions if you plan to sign or verify operator judgments and bundles",
    });
  } else if (rawAllowedSigners !== undefined && rawAllowedSigners.length > 0) {
    const resolvedSigners = resolve(options.cwd, rawAllowedSigners);
    if (options.fileExists(resolvedSigners)) {
      checks.push({
        group: "core",
        id: "ssh-signing",
        status: "pass",
        required: false,
        detail: `ssh-keygen available and ${ALLOWED_SIGNERS_ENV_VAR} configured`,
      });
    } else {
      checks.push({
        group: "core",
        id: "ssh-signing",
        status: "warn",
        required: false,
        detail: `${ALLOWED_SIGNERS_ENV_VAR} target not found`,
        fix: `Create or fix the path in ${ALLOWED_SIGNERS_ENV_VAR}`,
      });
    }
  } else {
    checks.push({
      group: "core",
      id: "ssh-signing",
      status: "pass",
      required: false,
      detail: "ssh-keygen available (optional --sign / allowed_signers ready)",
    });
  }

  return checks;
}

function formatDoctorHuman(output: DoctorJsonOutput): string {
  const { pass, warn, fail } = output.summary;
  const lines: string[] = [
    `Fieldstation Doctor (${output.mode}) — ${pass} passed, ${warn} ${warn === 1 ? "warning" : "warnings"}, ${fail} failed`,
    "",
    "Core / CI",
  ];

  const renderRows = (rows: readonly DoctorCheck[]): void => {
    for (const check of rows) {
      const badge = check.status.toUpperCase().padEnd(4);
      const id = check.id.padEnd(15);
      const suffix = check.fix !== undefined ? ` -> ${check.fix}` : "";
      lines.push(`  ${badge}  ${id} ${check.detail}${suffix}`);
    }
  };

  renderRows(output.checks.filter((c) => c.group === "core"));

  if (output.mode === "local") {
    lines.push("");
    lines.push("Local Verifier");
    renderRows(output.checks.filter((c) => c.group === "verifier"));
  } else {
    lines.push("");
    lines.push("Local Verifier: skipped (--ci)");
  }

  return `${lines.join("\n")}\n`;
}

export async function runDoctorCommand(args: DoctorCommandArgs, runtime: CliRuntime = {}): Promise<CliResult> {
  const env = runtime.env ?? process.env;
  const cwd = runtime.cwd ?? process.cwd();
  const doctorRuntime = (runtime.doctorRuntime ?? {}) as DoctorRuntime;
  const exec = doctorRuntime.exec ?? defaultDoctorExec;
  const fileExists = doctorRuntime.fileExists ?? existsSync;
  const nodeVersion = doctorRuntime.nodeVersion ?? process.versions.node;
  const platform = doctorRuntime.platform ?? process.platform;

  const checks: DoctorCheck[] = [
    ...runCoreDoctorChecks({
      ci: args.ci,
      cwd,
      configFlag: args.config,
      env,
      nodeVersion,
      exec,
      fileExists,
    }),
  ];

  if (!args.ci) {
    // Lazy-load local verifier diagnostics ONLY in non-CI mode (AGENTS.md DAG).
    const { runVerifierDoctorChecks } = await import("./doctor-verifier.ts");
    checks.push(
      ...runVerifierDoctorChecks({
        env,
        platform,
        exec,
        fileExists,
        ...(doctorRuntime.findChromium !== undefined ? { findChromium: doctorRuntime.findChromium } : {}),
      }),
    );
  }

  const summary = {
    pass: checks.filter((c) => c.status === "pass").length,
    warn: checks.filter((c) => c.status === "warn").length,
    fail: checks.filter((c) => c.status === "fail").length,
  };
  const ok = summary.fail === 0;
  const output: DoctorJsonOutput = {
    schema: AGENT_DOCTOR_SCHEMA,
    mode: args.ci ? "ci" : "local",
    ok,
    summary,
    checks,
  };

  return {
    code: ok ? 0 : 1,
    stdout: args.json ? `${JSON.stringify(output, null, 2)}\n` : formatDoctorHuman(output),
    stderr: "",
  };
}
