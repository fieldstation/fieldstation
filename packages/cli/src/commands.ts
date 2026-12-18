// Implementation of `fst collect`, `fst brief`, and operator commands (`fst link`,
// `fst judge`, `fst accept-risk`, `fst retract`) wired to `@fieldstation/github`
// and `@fieldstation/core`. Never imports browser/verifier packages.

import { existsSync } from "node:fs";
import { join } from "node:path";

import { runByValues, type BriefNames, type ChangeId, type Governance, type RunBy } from "@fieldstation/core";
import {
  acceptRisk,
  act,
  briefNames,
  collect,
  compileConfigToGovernance,
  computeCommitStatus,
  deletionOf,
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
  readFieldstationConfig,
  readGovernedFile,
  readIdentityMap,
  readLedgerFile,
  resolveGitHubToken,
  retract,
  sameChange,
  sendGet,
  tokenUser,
  utcNow,
  type ArtifactAttachment,
  type CollectDeps,
  type Command,
  type GhExec,
  type LogError,
  type PublishFetch,
  type PublishGate,
  type RunEntry,
} from "@fieldstation/github";

import { formatLedgerOutput } from "./brief-format.ts";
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
}

export interface CollectCommandArgs {
  readonly change: ChangeId;
  readonly tenantDir: string | undefined;
  readonly tenantId: string | undefined;
  readonly config: string | undefined;
  readonly governed: string | undefined;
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
}

export interface PublishCommandArgs {
  readonly change: ChangeId;
  readonly tenantDir: string | undefined;
  readonly ci: boolean;
  readonly runBy: RunBy | undefined;
  readonly confirmed: boolean;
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
    configFlag === undefined && governedFlag === undefined && existsSync(join(cwd, DEFAULT_CONFIG_FILE))
      ? join(cwd, DEFAULT_CONFIG_FILE)
      : undefined;
  const configPath = configFlag ?? autoConfig;
  if (configPath !== undefined) {
    const config = readFieldstationConfig(configPath);
    if (governedFlag !== undefined) {
      const external = readGovernedFile(governedFlag);
      return mergeGovernedWithConfig(config, external);
    }
    return compileConfigToGovernance(config);
  }
  return governedFlag;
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
  });
  if ("error" in parsed) return parsed;
  return {
    change: parsed.change,
    tenantDir: parsed.one("--tenant"),
    tenantId: parsed.one("--tenant-id"),
    config: parsed.one("--config"),
    governed: parsed.one("--governed"),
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

  if (!ci) {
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
    });
    if ("error" in parsed) return parsed;
    const runBy = parseRunBy(parsed.one("--run-by"));
    if (typeof runBy !== "string") return runBy;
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
    });
    if ("error" in parsed) return parsed;
    const runBy = parseRunBy(parsed.one("--run-by"));
    if (typeof runBy !== "string") return runBy;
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
    const r = await collect(args.change, tenant, governedInput, token, deps, args.tier === "full");
    const { outcome, entries, reason } = r.ledger;
    warn(
      `${r.ledgerPath}: ${outcome}, ${entries} entr${entries === 1 ? "y" : "ies"} written (${r.runId})${reason === null ? "" : `: ${reason}`}`,
    );
    if (r.note !== null) warn(r.note);
    for (const p of r.problems) if (p !== reason) warn(p);

    if (outcome === "refused") {
      return { code: 1, stdout: "", stderr: `${errLines.join("\n")}\n` };
    }
    if (r.markdown === null) {
      return { code: r.problems.length > 0 ? 1 : 0, stdout: "", stderr: `${errLines.join("\n")}\n` };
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
    const r = await act(args.command, args.runBy, args.change, tenant, governedInput, token, deps, args.tier === "full");
    const { outcome, entries, reason } = r.ledger;
    warn(
      `${r.ledgerPath}: ${args.command.name} ${outcome}, ${entries} entr${entries === 1 ? "y" : "ies"} written (${r.actionId})${reason === null ? `: recorded ${r.items.join(", ")}` : `: ${reason}`}`,
    );
    for (const p of r.problems) if (p !== reason) warn(p);
    for (const n of r.notes) warn(n);

    if (outcome === "refused") {
      return { code: 1, stdout: "", stderr: `${errLines.join("\n")}\n` };
    }
    if (r.markdown === null) {
      return { code: r.problems.length > 0 ? 1 : 0, stdout: "", stderr: `${errLines.join("\n")}\n` };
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
    if (!existsSync(path)) {
      const log = existsSync(tenant.collectionLog) ? readCollectionLogFile(tenant.collectionLog) : null;
      const d = log === null ? undefined : deletionOf(log.entries, args.change);
      if (d !== undefined) {
        return {
          code: 1,
          stdout: "",
          stderr: `The ledger for ${pr} in tenant ${tenant.id} was deleted by ${d.action.id} at ${d.action.at} (${d.reason}).\n`,
        };
      }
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
    const log = existsSync(tenant.collectionLog) ? readCollectionLogFile(tenant.collectionLog) : { entries: [], errors: [] };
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

export async function runPublishCommand(args: PublishCommandArgs, runtime: CliRuntime = {}): Promise<CliResult> {
  const env = runtime.env ?? process.env;
  const errLines: string[] = [];
  const warn = (line: string) => errLines.push(line);

  let gate: PublishGate;
  if (args.ci) {
    if (env.GITHUB_ACTIONS !== "true") {
      return {
        code: 2,
        stdout: "",
        stderr: "--ci publishing is only permitted inside GitHub Actions (GITHUB_ACTIONS=true); locally pass --run-by person --confirm.\n",
      };
    }
    gate = { kind: "ci", workflow: env.GITHUB_WORKFLOW?.trim() || "github-actions" };
  } else {
    if (args.runBy !== "person" || !args.confirmed) {
      return {
        code: 2,
        stdout: "",
        stderr: "Local publishing is strictly human-gated: pass --run-by person --confirm.\n",
      };
    }
    gate = { kind: "human", runBy: "person", confirmed: true };
  }

  const root = defaultTenantDir(args.tenantDir, env);
  const pr = `${args.change.owner}/${args.change.repo}#${args.change.number}`;
  if (!existsSync(join(root, "tenant.json"))) {
    return { code: 1, stdout: "", stderr: `${root} has no tenant.json; run \`fst collect ${pr}\` first.\n` };
  }

  let token: string;
  try {
    token = (runtime.resolveToken ?? resolveGitHubToken)(env);
  } catch (e) {
    return { code: 2, stdout: "", stderr: `${errMessage(e)}\n` };
  }

  try {
    const tenant = openTenant(root, undefined);
    const path = ledgerFile(tenant, args.change);
    if (!existsSync(path)) {
      return { code: 1, stdout: "", stderr: `No ledger for ${pr} in tenant ${tenant.id} (${path}); run \`fst collect ${pr}\` first.\n` };
    }

    const read = readLedgerFile(path);
    const log = existsSync(tenant.collectionLog) ? readCollectionLogFile(tenant.collectionLog) : { entries: [], errors: [] };
    let latestLine: string | null = null;
    if (log.errors.length === 0) {
      const cut = headsNotInLedger(log.entries, args.change, read.entries)[0];
      if (cut !== undefined) {
        return {
          code: 1,
          stdout: "",
          stderr: `${path} doesn't hold entry ${cut.ledger.head!.seq} as ${cut.kind} ${logEntryId(cut)} left it: refusing to publish from a modified ledger.\n`,
        };
      }
      const latestRun = log.entries.findLast((e): e is RunEntry => e.kind === "run" && sameChange(e.change, args.change)) ?? null;
      latestLine = logLine(latestRun);
    }

    const computed = computeCommitStatus(read);
    const names = readNamesSafe(tenant.identityMap, read, warn);
    const brief = formatLedgerOutput(read, { tier: "human", names, logLine: latestLine });

    // Scope comment upsert per actor (CI vs GitHub numeric user ID) with zero login PII in marker.
    let commentKey = args.ci ? "ci" : "local";
    if (!args.ci && !args.skipComment) {
      const userRes = await sendGet(tokenUser, token, runtime.collectDeps?.fetchFn);
      const id = (userRes.body as { id?: unknown } | null)?.id;
      if (userRes.status !== null && userRes.status >= 200 && userRes.status <= 299 && typeof id === "number" && Number.isSafeInteger(id)) {
        commentKey = `user-${id}`;
      }
    }

    const published = await publishPrBrief({
      change: args.change,
      commitSha: computed.sha,
      status: { state: computed.state, description: computed.description },
      briefMarkdown: brief.text,
      gate,
      token,
      commentKey,
      ...(args.artifactName !== undefined ? { artifactName: args.artifactName } : {}),
      ...(args.attachments.length > 0 ? { attachments: args.attachments } : {}),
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
