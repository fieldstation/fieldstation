// Implementation of `fst collect` and `fst brief` wired to `@fieldstation/github`
// and `@fieldstation/core`. Never imports `@fieldstation/verifier`.

import { existsSync } from "node:fs";
import { join } from "node:path";

import type { BriefNames, ChangeId } from "@fieldstation/core";
import {
  briefNames,
  collect,
  deletionOf,
  headsNotInLedger,
  ledgerFile,
  lockPath,
  lockTenant,
  logEntryId,
  logLine,
  openTenant,
  parsePrRef,
  randomHex12,
  readCollectionLogFile,
  readIdentityMap,
  readLedgerFile,
  resolveGitHubToken,
  sameChange,
  utcNow,
  type CollectDeps,
  type LogError,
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
  readonly collectDeps?: CollectDeps;
  readonly resolveToken?: (env: Readonly<Record<string, string | undefined>>) => string;
}

export interface CollectCommandArgs {
  readonly change: ChangeId;
  readonly tenantDir: string | undefined;
  readonly tenantId: string | undefined;
  readonly governed: string | undefined;
  readonly tier: OutputTier;
}

export interface BriefCommandArgs {
  readonly change: ChangeId;
  readonly tenantDir: string | undefined;
  readonly tier: OutputTier;
}

const TENANT_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const DEFAULT_TENANT_DIR = ".fieldstation";
const FROM_LOG = "From the collection log, not the ledger:";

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

function parseTierAndFlags(
  argv: readonly string[],
  valueFlags: ReadonlySet<string>,
): { readonly change: ChangeId; readonly values: ReadonlyMap<string, string>; readonly tier: OutputTier } | { readonly error: string } {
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

  const values = new Map<string, string>();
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
    if (valueFlags.has(arg)) {
      if (values.has(arg)) return { error: `Duplicate flag: ${arg}` };
      const val = rest[++i];
      if (val === undefined || val.startsWith("--")) {
        return { error: `Flag ${arg} requires a value` };
      }
      values.set(arg, val);
      continue;
    }
    return { error: `Unknown argument: ${arg}` };
  }

  if (hasJson && hasFull) {
    return { error: "Cannot combine --json and --full; choose one output tier" };
  }
  const tier: OutputTier = hasJson ? "agent" : hasFull ? "full" : "human";
  return { change, values, tier };
}

export function parseCollectCommand(argv: readonly string[]): CollectCommandArgs | { readonly error: string } {
  const parsed = parseTierAndFlags(argv, new Set(["--tenant", "--tenant-id", "--governed"]));
  if ("error" in parsed) return parsed;
  return {
    change: parsed.change,
    tenantDir: parsed.values.get("--tenant"),
    tenantId: parsed.values.get("--tenant-id"),
    governed: parsed.values.get("--governed"),
    tier: parsed.tier,
  };
}

export function parseBriefCommand(argv: readonly string[]): BriefCommandArgs | { readonly error: string } {
  const parsed = parseTierAndFlags(argv, new Set(["--tenant"]));
  if ("error" in parsed) return parsed;
  return {
    change: parsed.change,
    tenantDir: parsed.values.get("--tenant"),
    tier: parsed.tier,
  };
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
  const errLines: string[] = [];
  const warn = (line: string) => errLines.push(line);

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
    const r = await collect(args.change, tenant, args.governed, token, deps, args.tier === "full");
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
