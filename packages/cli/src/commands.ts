// Implementation of `fst collect`, `fst brief`, `fst publish`, and operator commands
// (`fst link`, `fst judge`, `fst accept-risk`, `fst retract`) wired to
// `@fieldstationsh/github` and `@fieldstationsh/core`. Never imports browser/verifier packages.

import { existsSync, realpathSync } from "node:fs";
import { isAbsolute, join, relative, resolve } from "node:path";
import { createInterface } from "node:readline";

import { gradeEvidenceBundle, runByValues, type BriefNames, type ChangeId, type Governance, type RunBy } from "@fieldstationsh/core";
import {
  ALLOWED_SIGNERS_ENV_VAR,
  acceptRisk,
  act,
  apiRoot,
  apiVersion,
  assertBundleMatchesChange,
  briefNames,
  buildPublishApprovalSummary,
  bundleMatchesPublishHead,
  collect,
  compileConfigToGovernance,
  computeCommitStatus,
  deletionOf,
  formatPublishApprovalSummary,
  formatRunVerificationSection,
  headsNotInLedger,
  judge,
  ledgerFile,
  link,
  lockPath,
  lockTenant,
  logEntryId,
  logLine,
  mergeGovernedWithConfig,
  openTenant,
  parsePrRef,
  publishPrBrief,
  randomHex12,
  readCollectionLogFile,
  readEvidenceBundleFile,
  readFieldstationConfig,
  readGovernedFile,
  readIdentityMap,
  readLedgerFile,
  readLocalRun,
  resolveBundlePaths,
  resolveGitHubToken,
  retract,
  sameChange,
  sendGet,
  utcNow,
  type ActSigningOptions,
  type ArtifactAttachment,
  type CollectDeps,
  type Command,
  type CommentAuthorMatch,
  type GhExec,
  type LogError,
  type PublishApprovalSourceInput,
  type PublishApprovalSummary,
  type PublishFetch,
  type PublishGate,
  type RunEntry,
  type SshKeygenRunner,
} from "@fieldstationsh/github";

import { AGENT_BRIEF_SCHEMA, formatLedgerOutput } from "./brief-format.ts";
import type { OutputTier } from "./output.ts";

export interface CliResult {
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
}

export interface CliRuntime {
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly cwd?: string;
  readonly collectDeps?: CollectDeps;
  readonly resolveToken?: (env: Readonly<Record<string, string | undefined>>) => string;
  readonly publishFetch?: PublishFetch;
  readonly execGh?: GhExec;
  /** Optional interactive input stream (defaults to `process.stdin`) used for TTY publish confirmation. */
  readonly stdin?: NodeJS.ReadableStream & { readonly isTTY?: boolean };
  /** Optional prompt output stream (defaults to `process.stderr`) used for interactive TTY prompts. */
  readonly promptOutput?: NodeJS.WritableStream;
  /**
   * Optional in-process human confirmation callback for already-gated UIs
   * (e.g., `fst triage`'s localhost confirmation modal) and deterministic tests.
   * Never exposed via CLI flags or environment variables.
   */
  readonly publishConfirm?: (summary: PublishApprovalSummary) => Promise<boolean> | boolean;
  /** Optional in-process ssh-keygen override for deterministic tests. */
  readonly runSshKeygen?: SshKeygenRunner;
  /** Optional in-process git config reader override for deterministic tests. */
  readonly readGitConfig?: (key: string, cwd: string, env: Readonly<Record<string, string | undefined>>) => string | null;
  /** Opaque runtime overrides forwarded exclusively to the lazy-loaded `verify-command.ts`. */
  readonly verifyRuntime?: unknown;
  /** Opaque runtime overrides forwarded to `init-command.ts`. */
  readonly initRuntime?: unknown;
  /** Opaque runtime overrides forwarded to `doctor-command.ts`. */
  readonly doctorRuntime?: unknown;
}

export interface CollectCommandArgs {
  readonly change: ChangeId;
  readonly tenantDir: string | undefined;
  readonly tenantId: string | undefined;
  readonly config: string | undefined;
  readonly governed: string | undefined;
  readonly bundles: readonly string[];
  readonly allowedSigners?: string | undefined;
  readonly tier: OutputTier;
}

export interface BriefCommandArgs {
  readonly change: ChangeId;
  readonly tenantDir: string | undefined;
  readonly tier: OutputTier;
}

export interface ActionCommandArgs {
  readonly change: ChangeId;
  readonly tenantDir: string | undefined;
  readonly config: string | undefined;
  readonly governed: string | undefined;
  readonly runBy: RunBy;
  readonly tier: OutputTier;
  readonly command: Command;
  readonly sign?: boolean;
  readonly signingKey?: string | undefined;
  readonly allowedSigners?: string | undefined;
  readonly bundle?: string | undefined;
}

export interface PublishCommandArgs {
  readonly change: ChangeId;
  readonly tenantDir: string | undefined;
  readonly ci: boolean;
  readonly runBy: RunBy | undefined;
  readonly confirmed: boolean;
  readonly runId: string | undefined;
  readonly artifactName: string | undefined;
  readonly attachments: readonly ArtifactAttachment[];
  readonly skipArtifact: boolean;
  readonly skipComment: boolean;
  readonly skipStatus: boolean;
  readonly json: boolean;
}

const TENANT_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const DEFAULT_TENANT_DIR = ".fieldstation";
const DEFAULT_CONFIG_FILE = ".fieldstation.json";
const FROM_LOG = "From the collection log, not the ledger:";
const SUFFICIENCY_VALUES = ["human-confirmed-in-scope", "needs-review", "insufficient"] as const;

type FlagKind = "one" | "many" | "switch";

function errMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function defaultTenantDir(flag: string | undefined, env: Readonly<Record<string, string | undefined>>): string {
  if (flag !== undefined) return flag;
  const fromEnv = env.FIELDSTATION_TENANT?.trim();
  return fromEnv !== undefined && fromEnv.length > 0 ? fromEnv : DEFAULT_TENANT_DIR;
}

function defaultTenantId(change: ChangeId): string {
  return TENANT_ID_PATTERN.test(change.owner) ? change.owner : "default";
}

function resolveGovernanceInput(
  configFlag: string | undefined,
  governedFlag: string | undefined,
  cwd: string,
): string | Governance | undefined {
  const autoConfig =
    configFlag === undefined && existsSync(join(cwd, DEFAULT_CONFIG_FILE))
      ? join(cwd, DEFAULT_CONFIG_FILE)
      : undefined;
  const configPath = configFlag !== undefined ? resolve(cwd, configFlag) : autoConfig;
  const resolvedGoverned = governedFlag !== undefined ? resolve(cwd, governedFlag) : undefined;
  if (configPath !== undefined) {
    const config = readFieldstationConfig(configPath);
    if (resolvedGoverned !== undefined) {
      const external = readGovernedFile(resolvedGoverned);
      return mergeGovernedWithConfig(config, external);
    }
    return compileConfigToGovernance(config);
  }
  return resolvedGoverned;
}

function parseFlagsWithTier(
  argv: readonly string[],
  kinds: Readonly<Record<string, FlagKind>>,
): { readonly change: ChangeId; readonly one: (f: string) => string | undefined; readonly many: (f: string) => readonly string[]; readonly has: (f: string) => boolean; readonly tier: OutputTier } | { readonly error: string } {
  const [spec, ...rest] = argv;
  if (spec === undefined || spec.startsWith("-")) {
    return { error: "Missing PR reference; expected <owner>/<repo>#<pr>" };
  }
  let change: ChangeId;
  try {
    change = parsePrRef(spec);
  } catch (e) {
    return { error: errMessage(e) };
  }

  const values = new Map<string, string[]>();
  let hasJson = false;
  let hasFull = false;

  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i]!;
    if (arg === "--json") {
      if (hasJson) return { error: "Duplicate flag: --json" };
      hasJson = true;
      continue;
    }
    if (arg === "--full") {
      if (hasFull) return { error: "Duplicate flag: --full" };
      hasFull = true;
      continue;
    }
    const kind = kinds[arg];
    if (kind === undefined) {
      return { error: `Unknown argument: ${arg}` };
    }
    if (kind === "switch") {
      if (values.has(arg)) return { error: `Duplicate flag: ${arg}` };
      values.set(arg, []);
      continue;
    }
    const val = rest[++i];
    if (val === undefined || val.startsWith("--")) {
      return { error: `Flag ${arg} requires a value` };
    }
    if (kind === "one" && values.has(arg)) {
      return { error: `Duplicate flag: ${arg}` };
    }
    values.set(arg, [...(values.get(arg) ?? []), val]);
  }

  if (hasJson && hasFull) {
    return { error: "Cannot combine --json and --full; choose one output tier" };
  }
  const tier: OutputTier = hasJson ? "agent" : hasFull ? "full" : "human";
  return {
    change,
    one: (f) => values.get(f)?.[0],
    many: (f) => values.get(f) ?? [],
    has: (f) => values.has(f),
    tier,
  };
}

export function parseCollectCommand(argv: readonly string[]): CollectCommandArgs | { readonly error: string } {
  const parsed = parseFlagsWithTier(argv, {
    "--tenant": "one",
    "--tenant-id": "one",
    "--config": "one",
    "--governed": "one",
    "--bundle": "many",
    "--allowed-signers": "one",
  });
  if ("error" in parsed) return parsed;
  const allowedSigners = parsed.one("--allowed-signers");
  if (allowedSigners !== undefined && allowedSigners.trim().length === 0) {
    return { error: "Flag --allowed-signers requires a non-empty file path" };
  }
  const bundles = parsed.many("--bundle");
  if (bundles.some((b) => b.trim().length === 0)) {
    return { error: "Flag --bundle requires a non-empty file or directory path" };
  }
  return {
    change: parsed.change,
    tenantDir: parsed.one("--tenant"),
    tenantId: parsed.one("--tenant-id"),
    config: parsed.one("--config"),
    governed: parsed.one("--governed"),
    bundles,
    allowedSigners,
    tier: parsed.tier,
  };
}

export function parseBriefCommand(argv: readonly string[]): BriefCommandArgs | { readonly error: string } {
  const parsed = parseFlagsWithTier(argv, { "--tenant": "one" });
  if ("error" in parsed) return parsed;
  return {
    change: parsed.change,
    tenantDir: parsed.one("--tenant"),
    tier: parsed.tier,
  };
}

export function parsePublishCommand(argv: readonly string[]): PublishCommandArgs | { readonly error: string } {
  const parsed = parseFlagsWithTier(argv, {
    "--tenant": "one",
    "--run-by": "one",
    "--confirm": "switch",
    "--ci": "switch",
    "--run": "one",
    "--artifact-name": "one",
    "--attach": "many",
    "--no-artifact": "switch",
    "--no-comment": "switch",
    "--no-status": "switch",
  });
  if ("error" in parsed) return parsed;
  if (parsed.tier === "full") {
    return { error: "fst publish supports default or --json output (not --full)" };
  }
  const ci = parsed.has("--ci");
  const confirmed = parsed.has("--confirm");
  const rawRunBy = parsed.one("--run-by");
  let runBy: RunBy | undefined;
  if (rawRunBy !== undefined) {
    const checked = parseRunBy(rawRunBy);
    if (typeof checked !== "string") return checked;
    runBy = checked;
  }

  if (ci) {
    if (rawRunBy !== undefined || confirmed) {
      return {
        error: "Cannot combine --ci with --run-by or --confirm; use --ci alone in GitHub Actions or --run-by person --confirm locally",
      };
    }
    if (parsed.one("--run") !== undefined) {
      return {
        error: "Cannot combine --ci with --run: attaching local verification runs is strictly human-gated (--run-by person --confirm)",
      };
    }
  } else {
    if (runBy === "agent") {
      return { error: "Publishing to GitHub is strictly human-gated: --run-by agent is refused" };
    }
    if (runBy !== "person" || !confirmed) {
      return { error: "Local publishing is human-gated: pass both --run-by person and --confirm (or run in GitHub Actions with --ci)" };
    }
  }

  const attachments: ArtifactAttachment[] = parsed.many("--attach").map((spec) => {
    const hashIdx = spec.indexOf("#");
    if (hashIdx === -1) return { filePath: spec };
    return { filePath: spec.slice(0, hashIdx), altText: spec.slice(hashIdx + 1) };
  });

  return {
    change: parsed.change,
    tenantDir: parsed.one("--tenant"),
    ci,
    runBy,
    confirmed,
    runId: parsed.one("--run"),
    artifactName: parsed.one("--artifact-name"),
    attachments,
    skipArtifact: parsed.has("--no-artifact"),
    skipComment: parsed.has("--no-comment"),
    skipStatus: parsed.has("--no-status"),
    json: parsed.tier === "agent",
  };
}

function parseRunBy(raw: string | undefined): RunBy | { readonly error: string } {
  if (raw === undefined) {
    return { error: "--run-by person|agent is required and never defaulted" };
  }
  if (!(runByValues as readonly string[]).includes(raw)) {
    return { error: `Invalid --run-by value ${JSON.stringify(raw)}; expected person or agent` };
  }
  return raw as RunBy;
}

export function parseActionCommand(command: string, argv: readonly string[]): ActionCommandArgs | { readonly error: string } {
  const shared: Record<string, FlagKind> = {
    "--tenant": "one",
    "--config": "one",
    "--governed": "one",
    "--run-by": "one",
  };

  if (command === "link") {
    const parsed = parseFlagsWithTier(argv, { ...shared, "--evidence": "one", "--obligation": "one" });
    if ("error" in parsed) return parsed;
    const runBy = parseRunBy(parsed.one("--run-by"));
    if (typeof runBy !== "string") return runBy;
    const evidence = parsed.one("--evidence");
    const obligation = parsed.one("--obligation");
    if (evidence === undefined || obligation === undefined) {
      return { error: "fst link requires --evidence <id> and --obligation <id>" };
    }
    return {
      change: parsed.change,
      tenantDir: parsed.one("--tenant"),
      config: parsed.one("--config"),
      governed: parsed.one("--governed"),
      runBy,
      tier: parsed.tier,
      command: link(evidence, obligation),
    };
  }

  if (command === "judge") {
    const parsed = parseFlagsWithTier(argv, {
      ...shared,
      "--obligation": "one",
      "--value": "one",
      "--scope": "one",
      "--reason": "one",
      "--evidence": "many",
      "--covers-whole-criterion": "switch",
      "--sign": "switch",
      "--signing-key": "one",
      "--allowed-signers": "one",
      "--bundle": "one",
    });
    if ("error" in parsed) return parsed;
    const runBy = parseRunBy(parsed.one("--run-by"));
    if (typeof runBy !== "string") return runBy;
    const sign = parsed.has("--sign");
    const signingKey = parsed.one("--signing-key");
    const allowedSigners = parsed.one("--allowed-signers");
    const bundle = parsed.one("--bundle");
    if (signingKey !== undefined && !sign) {
      return { error: "--signing-key requires --sign" };
    }
    if (allowedSigners !== undefined && !sign) {
      return { error: "--allowed-signers requires --sign" };
    }
    if (allowedSigners !== undefined && allowedSigners.trim().length === 0) {
      return { error: "Flag --allowed-signers requires a non-empty file path" };
    }
    if (bundle !== undefined && !sign) {
      return { error: "--bundle requires --sign" };
    }
    if (sign && runBy !== "person") {
      return { error: "SSH operator signing (--sign) requires --run-by person" };
    }
    const obligation = parsed.one("--obligation");
    const value = parsed.one("--value");
    const scope = parsed.one("--scope");
    const reason = parsed.one("--reason");
    if (obligation === undefined || value === undefined || scope === undefined || reason === undefined) {
      return { error: "fst judge requires --obligation <id>, --value <value>, --scope <text>, and --reason <text>" };
    }
    if (!(SUFFICIENCY_VALUES as readonly string[]).includes(value)) {
      return { error: `Invalid --value ${JSON.stringify(value)}; expected one of ${SUFFICIENCY_VALUES.join(", ")}` };
    }
    return {
      change: parsed.change,
      tenantDir: parsed.one("--tenant"),
      config: parsed.one("--config"),
      governed: parsed.one("--governed"),
      runBy,
      tier: parsed.tier,
      sign,
      signingKey,
      allowedSigners,
      bundle,
      command: judge({
        obligation,
        value: value as (typeof SUFFICIENCY_VALUES)[number],
        scope,
        reason,
        evidence: parsed.many("--evidence"),
        coversWholeCriterion: parsed.has("--covers-whole-criterion"),
      }),
    };
  }

  if (command === "accept-risk") {
    const parsed = parseFlagsWithTier(argv, {
      ...shared,
      "--obligation": "one",
      "--scope": "one",
      "--reason": "one",
      "--sign": "switch",
      "--signing-key": "one",
      "--allowed-signers": "one",
      "--bundle": "one",
    });
    if ("error" in parsed) return parsed;
    const runBy = parseRunBy(parsed.one("--run-by"));
    if (typeof runBy !== "string") return runBy;
    const sign = parsed.has("--sign");
    const signingKey = parsed.one("--signing-key");
    const allowedSigners = parsed.one("--allowed-signers");
    const bundle = parsed.one("--bundle");
    if (signingKey !== undefined && !sign) {
      return { error: "--signing-key requires --sign" };
    }
    if (allowedSigners !== undefined && !sign) {
      return { error: "--allowed-signers requires --sign" };
    }
    if (allowedSigners !== undefined && allowedSigners.trim().length === 0) {
      return { error: "Flag --allowed-signers requires a non-empty file path" };
    }
    if (bundle !== undefined && !sign) {
      return { error: "--bundle requires --sign" };
    }
    if (sign && runBy !== "person") {
      return { error: "SSH operator signing (--sign) requires --run-by person" };
    }
    const obligation = parsed.one("--obligation");
    const scope = parsed.one("--scope");
    const reason = parsed.one("--reason");
    if (obligation === undefined || scope === undefined || reason === undefined) {
      return { error: "fst accept-risk requires --obligation <id>, --scope <text>, and --reason <text>" };
    }
    return {
      change: parsed.change,
      tenantDir: parsed.one("--tenant"),
      config: parsed.one("--config"),
      governed: parsed.one("--governed"),
      runBy,
      tier: parsed.tier,
      sign,
      signingKey,
      allowedSigners,
      bundle,
      command: acceptRisk({ obligation, scope, reason }),
    };
  }

  if (command === "retract") {
    const [spec, itemId, ...rest] = argv;
    if (spec === undefined || itemId === undefined || itemId.startsWith("-")) {
      return { error: "fst retract requires <owner>/<repo>#<pr> <item-id> --run-by person|agent --reason <text>" };
    }
    const parsed = parseFlagsWithTier([spec, ...rest], { ...shared, "--reason": "one" });
    if ("error" in parsed) return parsed;
    const runBy = parseRunBy(parsed.one("--run-by"));
    if (typeof runBy !== "string") return runBy;
    const reason = parsed.one("--reason");
    if (reason === undefined) {
      return { error: "fst retract requires --reason <text>" };
    }
    return {
      change: parsed.change,
      tenantDir: parsed.one("--tenant"),
      config: parsed.one("--config"),
      governed: parsed.one("--governed"),
      runBy,
      tier: parsed.tier,
      command: retract(itemId, reason),
    };
  }

  return { error: `Unknown operator command: ${command}` };
}

function readNamesSafe(mapPath: string, ledger: ReturnType<typeof readLedgerFile>, warn: (line: string) => void): BriefNames {
  try {
    return briefNames(ledger, readIdentityMap(mapPath));
  } catch (e) {
    warn(`${mapPath} can't be read, so the brief uses pseudonyms: ${errMessage(e)}`);
    return new Map();
  }
}

export async function runCollectCommand(args: CollectCommandArgs, runtime: CliRuntime = {}): Promise<CliResult> {
  const env = runtime.env ?? process.env;
  const cwd = runtime.cwd ?? process.cwd();
  const errLines: string[] = [];
  const warn = (line: string) => errLines.push(line);

  let governedInput: string | Governance | undefined;
  let bundlePaths: readonly string[];
  try {
    governedInput = resolveGovernanceInput(args.config, args.governed, cwd);
    bundlePaths = resolveBundlePaths(args.bundles, cwd);
  } catch (e) {
    return { code: 1, stdout: "", stderr: `${errMessage(e)}\n` };
  }

  let token: string;
  try {
    token = (runtime.resolveToken ?? resolveGitHubToken)(env);
  } catch (e) {
    return { code: 2, stdout: "", stderr: `${errMessage(e)}\n` };
  }

  const root = defaultTenantDir(args.tenantDir, env);
  const effectiveTenantId = existsSync(join(root, "tenant.json")) ? args.tenantId : (args.tenantId ?? defaultTenantId(args.change));

  let tenant;
  let release: () => void;
  try {
    tenant = openTenant(root, effectiveTenantId);
    release = lockTenant(tenant);
  } catch (e) {
    return { code: 1, stdout: "", stderr: `${errMessage(e)}\n` };
  }

  try {
    const deps: CollectDeps = runtime.collectDeps ?? { now: utcNow, random: randomHex12 };
    const rawAllowedSigners = args.allowedSigners ?? env[ALLOWED_SIGNERS_ENV_VAR]?.trim();
    const allowedSignersPath =
      rawAllowedSigners !== undefined && rawAllowedSigners.length > 0
        ? resolve(cwd, rawAllowedSigners)
        : undefined;
    const r = await collect(
      args.change,
      tenant,
      governedInput,
      token,
      deps,
      args.tier === "full",
      true,
      bundlePaths,
      {
        ...(allowedSignersPath !== undefined ? { allowedSignersPath } : {}),
        env,
        ...(runtime.runSshKeygen !== undefined ? { runSshKeygen: runtime.runSshKeygen } : {}),
      },
    );
    const { outcome, entries, reason } = r.ledger;
    warn(
      `${r.ledgerPath}: ${outcome}, ${entries} entr${entries === 1 ? "y" : "ies"} written (${r.runId})${reason === null ? "" : `: ${reason}`}`,
    );
    if (r.note !== null) warn(r.note);
    for (const p of r.problems) if (p !== reason) warn(p);

    if (outcome === "refused") {
      return { code: 1, stdout: "", stderr: `${errLines.join("\n")}\n` };
    }
    if (r.note !== null) {
      const stdout =
        args.tier === "agent"
          ? `${JSON.stringify(
              {
                schema: AGENT_BRIEF_SCHEMA,
                pr: `${args.change.owner}/${args.change.repo}#${args.change.number}`,
                state: "awaiting-merge",
                note: r.note,
                ledger: r.ledger,
              },
              null,
              2,
            )}\n`
          : "";
      return { code: r.problems.length > 0 ? 1 : 0, stdout, stderr: `${errLines.join("\n")}\n` };
    }

    const ledger = readLedgerFile(r.ledgerPath);
    const names = args.tier === "human" ? readNamesSafe(tenant.identityMap, ledger, warn) : new Map();
    const formatted = formatLedgerOutput(ledger, { tier: args.tier, names, logLine: r.logLine });
    return {
      code: r.problems.length > 0 ? 1 : 0,
      stdout: formatted.text,
      stderr: `${errLines.join("\n")}\n`,
    };
  } catch (e) {
    warn(errMessage(e));
    return { code: 1, stdout: "", stderr: `${errLines.join("\n")}\n` };
  } finally {
    release();
  }
}

export async function runActionCommand(args: ActionCommandArgs, runtime: CliRuntime = {}): Promise<CliResult> {
  const env = runtime.env ?? process.env;
  const cwd = runtime.cwd ?? process.cwd();
  const errLines: string[] = [];
  const warn = (line: string) => errLines.push(line);

  let governedInput: string | Governance | undefined;
  try {
    governedInput = resolveGovernanceInput(args.config, args.governed, cwd);
  } catch (e) {
    return { code: 1, stdout: "", stderr: `${errMessage(e)}\n` };
  }

  let token: string;
  try {
    token = (runtime.resolveToken ?? resolveGitHubToken)(env);
  } catch (e) {
    return { code: 2, stdout: "", stderr: `${errMessage(e)}\n` };
  }

  const root = defaultTenantDir(args.tenantDir, env);
  let tenant;
  let release: () => void;
  try {
    // An operator action never creates a brand-new tenant directory: collect does.
    tenant = openTenant(root, undefined);
    release = lockTenant(tenant);
  } catch (e) {
    return { code: 1, stdout: "", stderr: `${errMessage(e)}\n` };
  }

  try {
    const deps: CollectDeps = runtime.collectDeps ?? { now: utcNow, random: randomHex12 };
    let signing: ActSigningOptions | undefined;
    if (args.sign) {
      let bundleBinding: ActSigningOptions["bundleBinding"] = null;
      if (args.bundle !== undefined) {
        const bundle = readEvidenceBundleFile(resolve(cwd, args.bundle));
        assertBundleMatchesChange(bundle, args.change);
        bundleBinding = {
          runId: bundle.run.id,
          sha256: bundle.integrity.bundle_sha256,
          headSha: bundle.change.head_sha,
          checkedSha: bundle.change.checked_sha,
          buildState: bundle.change.build_state,
          prHeadServed: bundle.change.pr_head_served,
        };
      }
      const rawAllowedSigners = args.allowedSigners ?? env[ALLOWED_SIGNERS_ENV_VAR]?.trim();
      const allowedSignersPath =
        rawAllowedSigners !== undefined && rawAllowedSigners.length > 0
          ? resolve(cwd, rawAllowedSigners)
          : undefined;
      signing = {
        sign: true,
        ...(args.signingKey !== undefined ? { signingKey: args.signingKey } : {}),
        ...(allowedSignersPath !== undefined ? { allowedSignersPath } : {}),
        bundleBinding,
        cwd,
        env,
        ...(runtime.runSshKeygen !== undefined ? { runSshKeygen: runtime.runSshKeygen } : {}),
        ...(runtime.readGitConfig !== undefined ? { readGitConfig: runtime.readGitConfig } : {}),
      };
    }
    const r = await act(args.command, args.runBy, args.change, tenant, governedInput, token, deps, args.tier === "full", true, signing);
    const { outcome, entries, reason } = r.ledger;
    warn(
      `${r.ledgerPath}: ${args.command.name} ${outcome}, ${entries} entr${entries === 1 ? "y" : "ies"} written (${r.actionId})${reason === null ? `: recorded ${r.items.join(", ")}` : `: ${reason}`}`,
    );
    if (r.attestation !== undefined && r.attestation !== null) {
      warn(
        `SSH attestation: ${r.attestation.status} (${r.attestation.verifiedBy}, ${r.attestation.keyFingerprint}${r.attestation.principal !== null ? `, principal ${r.attestation.principal}` : ""})${r.attestationPath ? ` -> ${r.attestationPath}` : ""}`,
      );
    }
    for (const p of r.problems) if (p !== reason) warn(p);
    for (const n of r.notes) warn(n);

    if (outcome === "refused") {
      return { code: 1, stdout: "", stderr: `${errLines.join("\n")}\n` };
    }

    const ledger = readLedgerFile(r.ledgerPath);
    const names = args.tier === "human" ? readNamesSafe(tenant.identityMap, ledger, warn) : new Map();
    const formatted = formatLedgerOutput(ledger, { tier: args.tier, names, logLine: r.logLine });
    return {
      code: r.problems.length > 0 ? 1 : 0,
      stdout: formatted.text,
      stderr: `${errLines.join("\n")}\n`,
    };
  } catch (e) {
    warn(errMessage(e));
    return { code: 1, stdout: "", stderr: `${errLines.join("\n")}\n` };
  } finally {
    release();
  }
}

const formatLogErrors = (errors: readonly LogError[]) =>
  `reports ${errors.length} read error${errors.length === 1 ? "" : "s"}, the first at line ${errors[0]!.line} (${errors[0]!.kind})`;

export function runBriefCommand(args: BriefCommandArgs, runtime: CliRuntime = {}): CliResult {
  const env = runtime.env ?? process.env;
  const root = defaultTenantDir(args.tenantDir, env);
  const pr = `${args.change.owner}/${args.change.repo}#${args.change.number}`;
  const errLines: string[] = [];
  const warn = (line: string) => errLines.push(line);

  if (!existsSync(join(root, "tenant.json"))) {
    return {
      code: 1,
      stdout: "",
      stderr: `${root} has no tenant.json; run \`fst collect ${pr}\` first.\n`,
    };
  }

  try {
    const tenant = openTenant(root, undefined);
    const path = ledgerFile(tenant, args.change);
    const log = existsSync(tenant.collectionLog) ? readCollectionLogFile(tenant.collectionLog) : { entries: [], errors: [] };
    const deleted = deletionOf(log.entries, args.change);
    if (deleted !== undefined) {
      return {
        code: 1,
        stdout: "",
        stderr: `The ledger for ${pr} in tenant ${tenant.id} was deleted by ${deleted.action.id} at ${deleted.action.at} (${deleted.reason}).\n`,
      };
    }
    if (!existsSync(path)) {
      return {
        code: 1,
        stdout: "",
        stderr: `No ledger for ${pr} in tenant ${tenant.id} (${path}); run \`fst collect ${pr}\` first.\n`,
      };
    }

    if (existsSync(lockPath(tenant))) {
      warn(`${lockPath(tenant)} exists: a collection run may be writing to the tenant directory.`);
    }

    const read = readLedgerFile(path);
    let latestLine: string;
    if (log.errors.length > 0) {
      warn(`${tenant.collectionLog} ${formatLogErrors(log.errors)}, so ledger truncation check was skipped.`);
      latestLine = `${FROM_LOG} the log ${formatLogErrors(log.errors)}, so its latest run for this PR can't be stated.`;
    } else {
      const cut = headsNotInLedger(log.entries, args.change, read.entries)[0];
      if (cut !== undefined) {
        return {
          code: 1,
          stdout: "",
          stderr: `${path} doesn't hold entry ${cut.ledger.head!.seq} as ${cut.kind} ${logEntryId(cut)} left it: it was cut or changed since, so no brief is printed.\n`,
        };
      }
      const latestRun = log.entries.findLast((e): e is RunEntry => e.kind === "run" && sameChange(e.change, args.change)) ?? null;
      latestLine = logLine(latestRun);
    }

    const names = args.tier === "human" ? readNamesSafe(tenant.identityMap, read, warn) : new Map();
    const formatted = formatLedgerOutput(read, { tier: args.tier, names, logLine: latestLine });
    return {
      code: 0,
      stdout: formatted.text,
      stderr: errLines.length > 0 ? `${errLines.join("\n")}\n` : "",
    };
  } catch (e) {
    return { code: 1, stdout: "", stderr: `${errMessage(e)}\n` };
  }
}

async function publishApiGet(
  path: string,
  token: string,
  runtime: CliRuntime,
): Promise<{ readonly status: number | null; readonly body: unknown }> {
  if (runtime.collectDeps?.fetchFn !== undefined) {
    return sendGet(`GET ${path}`, token, runtime.collectDeps.fetchFn);
  }
  if (runtime.publishFetch !== undefined) {
    try {
      const res = await runtime.publishFetch(`${apiRoot}${path}`, {
        method: "GET",
        headers: {
          Accept: "application/vnd.github+json",
          Authorization: `Bearer ${token}`,
          "X-GitHub-Api-Version": apiVersion,
          "User-Agent": "fieldstation-github",
        },
        redirect: "manual",
      });
      const text = (await res.text()).trim();
      if (text === "") return { status: res.status, body: null };
      try {
        return { status: res.status, body: JSON.parse(text) as unknown };
      } catch {
        return { status: res.status, body: text };
      }
    } catch {
      return { status: null, body: null };
    }
  }
  return sendGet(`GET ${path}`, token);
}

async function promptPublishConfirmation(
  summary: PublishApprovalSummary,
  stdin: NodeJS.ReadableStream & {
    readonly isTTY?: boolean;
    readonly readableEnded?: boolean;
    readonly destroyed?: boolean;
  },
  output: NodeJS.WritableStream,
): Promise<boolean> {
  if (stdin.readableEnded === true || stdin.destroyed === true) {
    return false;
  }
  output.write(`${formatPublishApprovalSummary(summary)}\nConfirm publish to GitHub? [y/N]: `);
  return new Promise((resolvePromise) => {
    const rl = createInterface({ input: stdin, terminal: false });
    let settled = false;
    const onSigint = () => finish(false);
    const onError = () => finish(false);
    const finish = (answer: boolean) => {
      if (settled) return;
      settled = true;
      stdin.off("error", onError);
      if (stdin === process.stdin) {
        process.off("SIGINT", onSigint);
      }
      rl.close();
      resolvePromise(answer);
    };
    stdin.once("error", onError);
    if (stdin === process.stdin) {
      process.once("SIGINT", onSigint);
    }
    rl.once("line", (line) => {
      const normalized = line.trim().toLowerCase();
      finish(normalized === "y" || normalized === "yes");
    });
    rl.once("close", () => finish(false));
  });
}

export async function runPublishCommand(args: PublishCommandArgs, runtime: CliRuntime = {}): Promise<CliResult> {
  const env = runtime.env ?? process.env;
  const cwd = runtime.cwd ?? process.cwd();
  const stdin = runtime.stdin ?? process.stdin;
  const promptOutput = runtime.promptOutput ?? process.stderr;
  const errLines: string[] = [];
  const warn = (line: string) => errLines.push(line);

  let gate: PublishGate;
  let token: string | undefined;
  if (args.ci && args.runId !== undefined) {
    return {
      code: 2,
      stdout: "",
      stderr: "Cannot combine --ci with --run: attaching local verification runs requires --run-by person --confirm.\n",
    };
  }
  if (args.ci) {
    if (args.runBy !== undefined || args.confirmed) {
      return {
        code: 2,
        stdout: "",
        stderr: "Cannot combine --ci with --run-by or --confirm; use --ci alone in GitHub Actions or --run-by person --confirm locally.\n",
      };
    }
    const expectedRepo = `${args.change.owner}/${args.change.repo}`;
    if (
      env.GITHUB_ACTIONS !== "true" ||
      !env.GITHUB_RUN_ID?.trim() ||
      env.GITHUB_REPOSITORY?.trim() !== expectedRepo
    ) {
      return {
        code: 2,
        stdout: "",
        stderr: `--ci publishing requires GitHub Actions context (GITHUB_ACTIONS=true, GITHUB_RUN_ID, and GITHUB_REPOSITORY=${expectedRepo}); locally pass --run-by person --confirm.\n`,
      };
    }
    const ciToken = env.GITHUB_TOKEN?.trim();
    if (!ciToken) {
      return {
        code: 2,
        stdout: "",
        stderr: "--ci publishing requires GITHUB_TOKEN in the environment (never falls back to personal gh auth token).\n",
      };
    }
    token = ciToken;
    gate = { kind: "ci", workflow: env.GITHUB_WORKFLOW?.trim() || "github-actions" };
  } else {
    if (args.runBy !== "person" || !args.confirmed) {
      return {
        code: 2,
        stdout: "",
        stderr: "Local publishing is strictly human-gated: pass --run-by person --confirm.\n",
      };
    }
    if (runtime.publishConfirm === undefined && stdin.isTTY !== true) {
      return {
        code: 2,
        stdout: "",
        stderr:
          "Local publishing requires an interactive TTY confirmation prompt (non-TTY stdin refused even with --confirm). Run `fst publish` in an interactive terminal, use `fst triage <run-id>`, or run in GitHub Actions with --ci.\n",
      };
    }
    gate = { kind: "human", runBy: "person", confirmed: true };
  }

  const root = defaultTenantDir(args.tenantDir, env);
  const pr = `${args.change.owner}/${args.change.repo}#${args.change.number}`;
  if (!existsSync(join(root, "tenant.json"))) {
    return { code: 1, stdout: "", stderr: `${root} has no tenant.json; run \`fst collect ${pr}\` first.\n` };
  }

  try {
    const tenant = openTenant(root, undefined);
    if (existsSync(lockPath(tenant))) {
      return {
        code: 1,
        stdout: "",
        stderr: `${lockPath(tenant)} exists: a collection or operator run is writing to the tenant directory; refusing to publish.\n`,
      };
    }

    const path = ledgerFile(tenant, args.change);
    const log = existsSync(tenant.collectionLog) ? readCollectionLogFile(tenant.collectionLog) : { entries: [], errors: [] };
    const deleted = deletionOf(log.entries, args.change);
    if (deleted !== undefined) {
      return {
        code: 1,
        stdout: "",
        stderr: `The ledger for ${pr} in tenant ${tenant.id} was deleted by ${deleted.action.id} at ${deleted.action.at} (${deleted.reason}); refusing to publish.\n`,
      };
    }
    if (!existsSync(path)) {
      return { code: 1, stdout: "", stderr: `No ledger for ${pr} in tenant ${tenant.id} (${path}); run \`fst collect ${pr}\` first.\n` };
    }
    if (log.errors.length > 0) {
      return {
        code: 1,
        stdout: "",
        stderr: `${tenant.collectionLog} ${formatLogErrors(log.errors)}; refusing to publish without integrity verification.\n`,
      };
    }

    const read = readLedgerFile(path);
    if (read.errors.length > 0) {
      return {
        code: 1,
        stdout: "",
        stderr: `${path} reports ${read.errors.length} integrity error(s); refusing to publish from a corrupted ledger.\n`,
      };
    }
    const cut = headsNotInLedger(log.entries, args.change, read.entries)[0];
    if (cut !== undefined) {
      return {
        code: 1,
        stdout: "",
        stderr: `${path} doesn't hold entry ${cut.ledger.head!.seq} as ${cut.kind} ${logEntryId(cut)} left it: refusing to publish from a modified ledger.\n`,
      };
    }
    const latestRun = log.entries.findLast((e): e is RunEntry => e.kind === "run" && sameChange(e.change, args.change)) ?? null;
    const latestLine = logLine(latestRun);

    // Block attaching any file inside the tenant directory (contains identity-map.json PII).
    const tenantRootResolved = existsSync(tenant.root) ? realpathSync(tenant.root) : resolve(tenant.root);
    for (const att of args.attachments) {
      const resolved = resolve(cwd, att.filePath);
      const target = existsSync(resolved) ? realpathSync(resolved) : resolved;
      const rel = relative(tenantRootResolved, target);
      if (rel === "" || (!rel.startsWith("..") && !isAbsolute(rel))) {
        return {
          code: 1,
          stdout: "",
          stderr: `Refusing to attach file inside tenant directory (${att.filePath}): tenant directories contain private identity maps.\n`,
        };
      }
    }

    const computed = computeCommitStatus(read);
    const names = readNamesSafe(tenant.identityMap, read, warn);
    const brief = formatLedgerOutput(read, { tier: "human", names, logLine: latestLine });

    // Optional local verification run handoff (`--run <run-id>`): verify integrity,
    // PR match, and exact head SHA match before prompting or touching GitHub.
    let briefMarkdown = brief.text;
    const allAttachments: ArtifactAttachment[] = [...args.attachments];
    let localRunSource: PublishApprovalSourceInput | null = null;
    let attachedCaptureCount = 0;
    let withheldCaptureCount = 0;
    if (args.runId !== undefined) {
      const localRun = readLocalRun(tenant, args.runId);
      assertBundleMatchesChange(localRun.bundle, args.change);
      const staleReason = bundleMatchesPublishHead(localRun.bundle, computed.sha);
      if (staleReason !== null) {
        return { code: 1, stdout: "", stderr: `${staleReason}\n` };
      }
      // Verify consistency with any already-ingested ledger entry for this run ID,
      // and never publish a mismatched commit status alongside a failing/incomplete local run.
      const ledgerBundleEntry = read.entries.find(
        (e) => e.kind === "evidence" && (e as { id?: string }).id === `bundle-${localRun.bundle.run.id}`,
      ) as { contentHash?: string } | undefined;
      if (
        ledgerBundleEntry !== undefined &&
        ledgerBundleEntry.contentHash !== localRun.bundle.integrity.bundle_sha256
      ) {
        return {
          code: 1,
          stdout: "",
          stderr: `Local run ${args.runId} digest differs from the ledger's recorded bundle-${args.runId}; refusing to publish mismatched evidence.\n`,
        };
      }
      const runGrade = gradeEvidenceBundle(localRun.bundle, computed.sha);
      if (
        (computed.state === "success" && runGrade.claim !== "reported-pass") ||
        (computed.state !== "failure" && runGrade.claim === "reported-failure")
      ) {
        return {
          code: 1,
          stdout: "",
          stderr: `Run ${args.runId} graded ${runGrade.claim} (while ledger status is ${computed.state}); ingest it into the ledger (\`fst collect --bundle ...\`) before publishing so commit status matches the run verdict.\n`,
        };
      }
      localRunSource = {
        runId: localRun.bundle.run.id,
        executorKind: localRun.bundle.execution.executor_kind,
        model: localRun.bundle.execution.model,
        confinement: localRun.bundle.execution.confinement,
      };
      attachedCaptureCount = localRun.captures.length;
      withheldCaptureCount = localRun.withheldCount;
      briefMarkdown = `${brief.text.trimEnd()}\n\n${formatRunVerificationSection(localRun.bundle)}\n`;
      for (const cap of localRun.captures) {
        allAttachments.push({
          filePath: cap.filePath,
          altText: `Fieldstation capture ${cap.sha256.slice(0, 8)}`,
        });
      }
    }

    // Require explicit human confirmation of the 3-part summary BEFORE resolving a
    // user-presence GitHub token or making any GitHub network request.
    if (!args.ci) {
      const approvalSummary = buildPublishApprovalSummary({
        change: args.change,
        commitSha: computed.sha,
        status: { state: computed.state, description: computed.description },
        source: localRunSource,
        ...(args.artifactName !== undefined ? { artifactName: args.artifactName } : {}),
        attachedCaptureCount,
        extraAttachmentCount: args.attachments.length,
        withheldCaptureCount,
        skipStatus: args.skipStatus,
        skipComment: args.skipComment,
        skipArtifact: args.skipArtifact,
      });
      const approved =
        runtime.publishConfirm !== undefined
          ? await runtime.publishConfirm(approvalSummary)
          : await promptPublishConfirmation(approvalSummary, stdin, promptOutput);
      if (!approved) {
        return {
          code: 1,
          stdout: "",
          stderr: "Publish cancelled; nothing was sent to GitHub.\n",
        };
      }
      try {
        token = (runtime.resolveToken ?? resolveGitHubToken)(env);
      } catch (e) {
        return { code: 2, stdout: "", stderr: `${errMessage(e)}\n` };
      }
    }

    const activeToken = token!;

    // For open PRs, verify the live GitHub PR is still open and its head still matches the ledger head.
    const isMerged = read.entries.some((e) => e.kind === "merge");
    if (!isMerged) {
      const prRes = await publishApiGet(
        `/repos/${args.change.owner}/${args.change.repo}/pulls/${args.change.number}`,
        activeToken,
        runtime,
      );
      const prBody = prRes.body as { head?: { sha?: unknown }; merged?: unknown } | null;
      const liveSha = prBody?.head?.sha;
      if (
        prRes.status === null ||
        prRes.status < 200 ||
        prRes.status > 299 ||
        typeof liveSha !== "string" ||
        !/^[0-9a-f]{40}$/.test(liveSha)
      ) {
        return {
          code: 1,
          stdout: "",
          stderr: `Could not verify live PR head for ${pr} (${prRes.status === null ? "no response" : `HTTP ${prRes.status}`}): refusing to publish.\n`,
        };
      }
      if (prBody?.merged === true) {
        return {
          code: 1,
          stdout: "",
          stderr: `PR ${pr} is now merged on GitHub, while the local ledger is still open: run \`fst collect ${pr}\` before publishing.\n`,
        };
      }
      if (liveSha !== computed.sha) {
        return {
          code: 1,
          stdout: "",
          stderr: `Live PR head ${liveSha} differs from ledger head ${computed.sha}: run \`fst collect ${pr}\` before publishing.\n`,
        };
      }
    }

    // Scope comment upsert per actor (CI vs GitHub numeric user ID) with zero login PII in marker.
    let commentKey = "ci";
    let expectedCommentAuthor: CommentAuthorMatch | undefined;
    if (!args.skipComment) {
      if (args.ci) {
        const userRes = await publishApiGet("/user", activeToken, runtime);
        const id = (userRes.body as { id?: unknown } | null)?.id;
        if (
          userRes.status !== null &&
          userRes.status >= 200 &&
          userRes.status <= 299 &&
          typeof id === "number" &&
          Number.isSafeInteger(id)
        ) {
          expectedCommentAuthor = { id };
        } else {
          // Standard GitHub Actions GITHUB_TOKEN / App installation tokens return 403 on GET /user.
          expectedCommentAuthor = { login: env.FIELDSTATION_CI_BOT_LOGIN?.trim() || "github-actions[bot]" };
        }
      } else {
        const userRes = await publishApiGet("/user", activeToken, runtime);
        const id = (userRes.body as { id?: unknown } | null)?.id;
        if (
          userRes.status === null ||
          userRes.status < 200 ||
          userRes.status > 299 ||
          typeof id !== "number" ||
          !Number.isSafeInteger(id)
        ) {
          return {
            code: 1,
            stdout: "",
            stderr: `Could not identify the GitHub account behind the token (GET /user returned ${userRes.status === null ? "no response" : `HTTP ${userRes.status}`}): refusing to publish a local PR comment.\n`,
          };
        }
        commentKey = `user-${id}`;
        expectedCommentAuthor = { id };
      }
    }

    const published = await publishPrBrief({
      change: args.change,
      commitSha: computed.sha,
      status: { state: computed.state, description: computed.description },
      briefMarkdown,
      gate,
      token: activeToken,
      commentKey,
      ...(expectedCommentAuthor !== undefined ? { expectedCommentAuthor } : {}),
      ...(args.artifactName !== undefined ? { artifactName: args.artifactName } : {}),
      ...(allAttachments.length > 0 ? { attachments: allAttachments } : {}),
      skipArtifact: args.skipArtifact,
      skipComment: args.skipComment,
      skipStatus: args.skipStatus,
      ...(runtime.publishFetch !== undefined ? { fetchFn: runtime.publishFetch } : {}),
      ...(runtime.execGh !== undefined ? { execGh: runtime.execGh } : {}),
    });

    for (const notice of published.notices) warn(`Notice: ${notice}`);

    if (args.json) {
      return {
        code: 0,
        stdout: `${JSON.stringify(published, null, 2)}\n`,
        stderr: errLines.length > 0 ? `${errLines.join("\n")}\n` : "",
      };
    }

    const lines = [
      `Published ${pr} at ${computed.sha.slice(0, 7)}:`,
      `- Commit status: ${published.commitStatus.status === "disabled" ? "disabled" : `${published.commitStatus.context} = ${published.commitStatus.state} (${published.commitStatus.description})`}`,
      `- PR comment: ${published.comment.status === "disabled" ? "disabled" : `${published.comment.status} (${published.comment.url})`}`,
      `- PR Artifact: ${published.artifact.status === "published" ? `published${published.artifact.url ? ` (${published.artifact.url})` : ""}` : published.artifact.status === "skipped" ? `skipped (${published.artifact.reason})` : "disabled"}`,
    ];
    return {
      code: 0,
      stdout: `${lines.join("\n")}\n`,
      stderr: errLines.length > 0 ? `${errLines.join("\n")}\n` : "",
    };
  } catch (e) {
    warn(errMessage(e));
    return { code: 1, stdout: "", stderr: `${errLines.join("\n")}\n` };
  }
}
