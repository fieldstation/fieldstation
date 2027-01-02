// Implementation of `fst status` — repo-wide, 3-tier (`default`, `--json`, `--full`)
// summary across all PR ledgers stored in a tenant directory.
// Stays 100% headless / verifier-free (AGENTS.md DAG).

import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

import {
  buildAuditPackPredicate,
  readLedger,
  type AuditWindowStateFilter,
  type ChangeId,
  type LandedRelation,
} from "@fieldstationsh/core";
import {
  deletionOf,
  headsNotInLedger,
  ledgerFile,
  listTenantLedgers,
  openTenant,
  readCollectionLogFile,
  sameChange,
  sha256Hex,
  utcNow,
} from "@fieldstationsh/github";

import { buildAgentBrief } from "./brief-format.ts";
import type { CliResult, CliRuntime } from "./commands.ts";
import { sanitizeGitHubMentions, type OutputTier } from "./output.ts";

export const AGENT_STATUS_SCHEMA = "fieldstation-status/1" as const;

const DEFAULT_TENANT_DIR = ".fieldstation";
const REPO_SPEC_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}\/[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;
const MAX_HUMAN_ROWS = 20;

export type StatusFreshness = "current" | "stale" | "unknown";

export interface StatusPrEntry {
  readonly pr: string;
  readonly change: {
    readonly host: string;
    readonly owner: string;
    readonly repo: string;
    readonly number: number;
  };
  readonly state: "open" | "merged" | "error";
  readonly headSha: string | null;
  readonly landedSha: string | null;
  readonly landedRelation: LandedRelation | null;
  readonly freshness: StatusFreshness;
  readonly independentHumanApproval: "yes" | "no" | "unknown";
  readonly ci: {
    readonly status: "stated" | "unknown";
    readonly total: number;
    readonly passed: number;
    readonly failed: number;
    readonly pending: number;
    readonly other: number;
  };
  readonly obligations: {
    readonly status: "stated" | "none" | "unknown";
    readonly total: number;
    readonly resolved: number;
    readonly unresolved: number;
  };
  readonly behavioralBundles: {
    readonly total: number;
    readonly ciVerified: number;
  };
  readonly notKnownCount: number;
  readonly attentionIds: readonly string[];
  readonly ledgerHead: { readonly seq: number; readonly hash: string } | null;
  readonly exportReady: boolean;
  readonly problems: readonly string[];
}

export interface StatusSummaryCounts {
  readonly total: number;
  readonly open: number;
  readonly merged: number;
  readonly errors: number;
  readonly current: number;
  readonly stale: number;
  readonly unknownFreshness: number;
  readonly ciAllPassed: number;
  readonly ciFailed: number;
  readonly ciIncompleteOrUnknown: number;
  readonly independentHumanApproved: number;
  readonly prsWithUnresolvedObligations: number;
  readonly exportReady: number;
}

export interface StatusJsonOutput {
  readonly schema: typeof AGENT_STATUS_SCHEMA;
  readonly tenantId: string;
  readonly tenantDir: string;
  readonly filter: {
    readonly repo: string | null;
    readonly state: AuditWindowStateFilter;
  };
  readonly summary: StatusSummaryCounts;
  readonly collectionLogErrors: number;
  readonly prs: readonly StatusPrEntry[];
}

export interface StatusCommandArgs {
  readonly tenantDir: string | undefined;
  readonly repo: string | null;
  readonly state: AuditWindowStateFilter;
  readonly tier: OutputTier;
}

function errMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function defaultTenantDir(flag: string | undefined, env: Readonly<Record<string, string | undefined>>): string {
  if (flag !== undefined) return flag;
  const fromEnv = env.FIELDSTATION_TENANT?.trim();
  return fromEnv !== undefined && fromEnv.length > 0 ? fromEnv : DEFAULT_TENANT_DIR;
}

export function parseStatusCommand(argv: readonly string[]): StatusCommandArgs | { readonly error: string } {
  let tenantDir: string | undefined;
  let repo: string | null = null;
  let state: AuditWindowStateFilter | undefined;
  let json = false;
  let full = false;

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--tenant") {
      if (tenantDir !== undefined) return { error: "Duplicate flag: --tenant" };
      const val = argv[++i];
      if (val === undefined || val.startsWith("--") || val.trim().length === 0) {
        return { error: "Flag --tenant requires a non-empty directory path" };
      }
      tenantDir = val;
    } else if (arg === "--repo") {
      if (repo !== null) return { error: "Duplicate flag: --repo" };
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
    } else if (arg === "--json") {
      if (json) return { error: "Duplicate flag: --json" };
      json = true;
    } else if (arg === "--full") {
      if (full) return { error: "Duplicate flag: --full" };
      full = true;
    } else {
      return { error: `Unknown argument for fst status: ${arg}` };
    }
  }

  if (json && full) {
    return { error: "Cannot combine --json and --full" };
  }

  return {
    tenantDir,
    repo,
    state: state ?? "all",
    tier: json ? "agent" : full ? "full" : "human",
  };
}

function summarizeStatus(prs: readonly StatusPrEntry[]): StatusSummaryCounts {
  let open = 0;
  let merged = 0;
  let errors = 0;
  let current = 0;
  let stale = 0;
  let unknownFreshness = 0;
  let ciAllPassed = 0;
  let ciFailed = 0;
  let ciIncompleteOrUnknown = 0;
  let independentHumanApproved = 0;
  let prsWithUnresolvedObligations = 0;
  let exportReady = 0;

  for (const pr of prs) {
    if (pr.state === "open") open++;
    else if (pr.state === "merged") merged++;
    else errors++;

    if (pr.freshness === "current") current++;
    else if (pr.freshness === "stale") stale++;
    else unknownFreshness++;

    if (pr.ci.failed > 0) {
      ciFailed++;
    } else if (
      pr.ci.status === "stated" &&
      pr.ci.total > 0 &&
      pr.ci.passed === pr.ci.total &&
      pr.ci.pending === 0 &&
      pr.ci.other === 0
    ) {
      ciAllPassed++;
    } else {
      ciIncompleteOrUnknown++;
    }

    if (pr.independentHumanApproval === "yes") independentHumanApproved++;
    if (pr.state === "error" || pr.obligations.unresolved > 0 || pr.obligations.status === "unknown") {
      prsWithUnresolvedObligations++;
    }
    if (pr.exportReady) exportReady++;
  }

  return {
    total: prs.length,
    open,
    merged,
    errors,
    current,
    stale,
    unknownFreshness,
    ciAllPassed,
    ciFailed,
    ciIncompleteOrUnknown,
    independentHumanApproved,
    prsWithUnresolvedObligations,
    exportReady,
  };
}

function formatCiShort(ci: StatusPrEntry["ci"]): string {
  if (ci.status === "unknown") return "unknown";
  if (ci.total === 0) return "none";
  const parts = [`${ci.passed}/${ci.total} pass`];
  if (ci.failed > 0) parts.push(`${ci.failed} fail`);
  if (ci.pending > 0) parts.push(`${ci.pending} pend`);
  return parts.join(", ");
}

function formatObligationsShort(ob: StatusPrEntry["obligations"]): string {
  if (ob.status === "unknown") return "unknown";
  if (ob.total === 0) return "0/0";
  return `${ob.resolved}/${ob.total}`;
}

function formatHumanStatus(out: StatusJsonOutput): string {
  const s = out.summary;
  const scopeBits = [
    `tenant: \`${out.tenantId}\``,
    ...(out.filter.repo !== null ? [`repo: \`${out.filter.repo}\``] : []),
    ...(out.filter.state !== "all" ? [`state: \`${out.filter.state}\``] : []),
  ];

  const lines: string[] = [
    `# Fieldstation Status (${scopeBits.join(" · ")})`,
    "",
  ];

  if (out.collectionLogErrors > 0) {
    lines.push(
      `> **Warning:** \`collection-log.jsonl\` reported ${out.collectionLogErrors} integrity error(s); audit-pack exports are blocked until resolved.`,
      "",
    );
  }

  if (s.total === 0) {
    lines.push("No PR ledgers tracked matching this filter.");
    lines.push("");
    lines.push("_Collect a PR with `fst collect <owner>/<repo>#<pr>`._");
    return sanitizeGitHubMentions(`${lines.join("\n")}\n`);
  }

  lines.push(
    `**PRs:** ${s.total} (${s.open} open · ${s.merged} merged${s.errors > 0 ? ` · ${s.errors} error` : ""}) · ` +
      `**Freshness:** ${s.current} current, ${s.stale} stale, ${s.unknownFreshness} unknown · ` +
      `**Indep. Approval:** ${s.independentHumanApproved}/${s.total} · ` +
      `**Export Ready:** ${s.exportReady}/${s.total}`,
    "",
    "| PR | State | Head | Freshness | CI | Obligations | Indep. Approval | Export |",
    "| --- | --- | --- | --- | --- | --- | --- | --- |",
  );

  const visible = out.prs.slice(0, MAX_HUMAN_ROWS);
  for (const pr of visible) {
    const head = pr.headSha !== null ? `\`${pr.headSha.slice(0, 7)}\`` : "unknown";
    const exportCell = pr.exportReady ? "ready" : "blocked";
    lines.push(
      `| \`${pr.pr}\` | ${pr.state} | ${head} | ${pr.freshness} | ${formatCiShort(pr.ci)} | ${formatObligationsShort(pr.obligations)} | ${pr.independentHumanApproval} | ${exportCell} |`,
    );
  }

  if (out.prs.length > MAX_HUMAN_ROWS) {
    lines.push("");
    lines.push(`_…and ${out.prs.length - MAX_HUMAN_ROWS} more PR(s); run \`fst status --full\` or \`fst status --json\` for the complete list._`);
  } else {
    lines.push("");
    lines.push("_Full auditor detail: `fst status --full` · Agent JSON: `fst status --json`_");
  }

  return sanitizeGitHubMentions(`${lines.join("\n")}\n`);
}

function formatFullStatus(out: StatusJsonOutput): string {
  const s = out.summary;
  const lines: string[] = [
    `# Fieldstation Full Ledger Status`,
    "",
    `- **Tenant:** \`${out.tenantId}\` (\`${out.tenantDir}\`)`,
    `- **Filter:** repo \`${out.filter.repo ?? "all"}\` · state \`${out.filter.state}\``,
    `- **Collection log errors:** ${out.collectionLogErrors}`,
    `- **Totals:** ${s.total} PRs (${s.open} open, ${s.merged} merged, ${s.errors} errors)`,
    `- **Freshness:** ${s.current} current · ${s.stale} stale · ${s.unknownFreshness} unknown`,
    `- **CI:** ${s.ciAllPassed} all passed · ${s.ciFailed} with failures · ${s.ciIncompleteOrUnknown} incomplete/unknown`,
    `- **Independent human approval:** ${s.independentHumanApproved}/${s.total}`,
    `- **PRs with unresolved/unknown obligations:** ${s.prsWithUnresolvedObligations}`,
    `- **Export ready:** ${s.exportReady}/${s.total}`,
  ];

  if (out.prs.length === 0) {
    lines.push("", "No PR ledgers matched.");
    return sanitizeGitHubMentions(`${lines.join("\n")}\n`);
  }

  for (const pr of out.prs) {
    lines.push("", `## \`${pr.pr}\` (${pr.state})`);
    lines.push(`- **Head SHA:** ${pr.headSha !== null ? `\`${pr.headSha}\`` : "unknown"}`);
    if (pr.state === "merged") {
      lines.push(
        `- **Landed SHA:** ${pr.landedSha !== null ? `\`${pr.landedSha}\`` : "unknown"} (${pr.landedRelation ?? "unknown"})`,
      );
    }
    lines.push(`- **Freshness:** ${pr.freshness}`);
    lines.push(
      `- **Ledger head:** ${pr.ledgerHead !== null ? `seq ${pr.ledgerHead.seq} (\`${pr.ledgerHead.hash}\`)` : "unavailable"}`,
    );
    lines.push(`- **CI gates:** ${formatCiShort(pr.ci)}`);
    lines.push(
      `- **Obligations:** ${formatObligationsShort(pr.obligations)} (status: ${pr.obligations.status}, unresolved: ${pr.obligations.unresolved})`,
    );
    lines.push(`- **Independent human approval:** ${pr.independentHumanApproval}`);
    lines.push(
      `- **Behavioral verification bundles:** ${pr.behavioralBundles.total} total (${pr.behavioralBundles.ciVerified} CI-verified)`,
    );
    lines.push(`- **Unknowns:** ${pr.notKnownCount}`);
    lines.push(`- **Attention:** ${pr.attentionIds.length === 0 ? "none" : pr.attentionIds.map((id) => `\`${id}\``).join(", ")}`);
    lines.push(`- **Export ready:** ${pr.exportReady ? "yes" : "no"}`);
    if (pr.problems.length > 0) {
      lines.push(`- **Integrity problems:**`);
      for (const p of pr.problems) {
        lines.push(`  - ${p}`);
      }
    }
  }

  return sanitizeGitHubMentions(`${lines.join("\n")}\n`);
}

function inspectChange(
  change: ChangeId,
  sourcePath: string,
  logEntries: ReturnType<typeof readCollectionLogFile>["entries"],
  collectionLogHasErrors: boolean,
  nowIso: string,
): StatusPrEntry {
  const pr = `${change.owner}/${change.repo}#${change.number}`;
  const problems: string[] = [];

  const deleted = deletionOf(logEntries, change);
  if (deleted !== undefined) {
    problems.push(`Collection log records deletion (${deleted.reason}), yet ledger file exists`);
  }

  let rawText: string;
  try {
    rawText = readFileSync(sourcePath, "utf8");
  } catch (e) {
    return {
      pr,
      change,
      state: "error",
      headSha: null,
      landedSha: null,
      landedRelation: null,
      freshness: "unknown",
      independentHumanApproval: "unknown",
      ci: { status: "unknown", total: 0, passed: 0, failed: 0, pending: 0, other: 0 },
      obligations: { status: "unknown", total: 0, resolved: 0, unresolved: 0 },
      behavioralBundles: { total: 0, ciVerified: 0 },
      notKnownCount: 1,
      attentionIds: ["ledger-read-error"],
      ledgerHead: null,
      exportReady: false,
      problems: [...problems, `Could not read ledger file: ${errMessage(e)}`],
    };
  }

  const read = readLedger(rawText, { sha256Hex });
  if (read.errors.length > 0 || read.entries.length === 0) {
    if (read.errors.length > 0) {
      problems.push(
        `Ledger hash-chain/schema error (${read.errors.length} error(s), first at line ${read.errors[0]!.line}: ${read.errors[0]!.kind})`,
      );
    } else {
      problems.push("Ledger file is empty");
    }
    return {
      pr,
      change,
      state: "error",
      headSha: null,
      landedSha: null,
      landedRelation: null,
      freshness: "unknown",
      independentHumanApproval: "unknown",
      ci: { status: "unknown", total: 0, passed: 0, failed: 0, pending: 0, other: 0 },
      obligations: { status: "unknown", total: 0, resolved: 0, unresolved: 0 },
      behavioralBundles: { total: 0, ciVerified: 0 },
      notKnownCount: 1,
      attentionIds: ["ledger-integrity-error"],
      ledgerHead: null,
      exportReady: false,
      problems,
    };
  }

  const missingHeads = headsNotInLedger(logEntries, change, read.entries);
  if (missingHeads.length > 0) {
    problems.push(`Missing ${missingHeads.length} ledger head(s) recorded in collection-log.jsonl (possible truncation)`);
  }

  const ledgerSha256 = sha256Hex(rawText);
  const predicate = buildAuditPackPredicate(read, { ledgerSha256, generatedAt: nowIso });
  if (!sameChange(predicate.change, change)) {
    problems.push(
      `Ledger change (${predicate.change.owner}/${predicate.change.repo}#${predicate.change.number}) disagrees with path (${pr})`,
    );
  }
  const brief = buildAgentBrief(read);

  let freshness: StatusFreshness;
  if (
    predicate.revision.head_sha === null ||
    (predicate.state === "merged" && predicate.revision.landed?.relation === "unknown")
  ) {
    freshness = "unknown";
  } else if (brief.stale.hasStale) {
    freshness = "stale";
  } else {
    freshness = "current";
  }

  return {
    pr,
    change: predicate.change,
    state: predicate.state,
    headSha: predicate.revision.head_sha,
    landedSha: predicate.revision.landed?.sha ?? null,
    landedRelation: predicate.revision.landed?.relation ?? null,
    freshness,
    independentHumanApproval: predicate.segregation_of_duties.independent_human_approval,
    ci: predicate.ci_gates,
    obligations: {
      status: predicate.obligations.status,
      total: predicate.obligations.total,
      resolved: predicate.obligations.resolved,
      unresolved: predicate.obligations.unresolved,
    },
    behavioralBundles: {
      total: predicate.behavioral_verification.bundles_recorded,
      ciVerified: predicate.behavioral_verification.ci_verified_bundles,
    },
    notKnownCount: predicate.not_known_count,
    attentionIds: predicate.attention_ids,
    ledgerHead: {
      seq: predicate.ledger.head_seq,
      hash: predicate.ledger.head_hash,
    },
    exportReady: problems.length === 0 && !collectionLogHasErrors,
    problems,
  };
}

export async function runStatusCommand(
  args: StatusCommandArgs,
  runtime: CliRuntime = {},
): Promise<CliResult> {
  const env = runtime.env ?? process.env;
  const cwd = runtime.cwd ?? process.cwd();
  const root = resolve(cwd, defaultTenantDir(args.tenantDir, env));

  let tenant;
  try {
    tenant = openTenant(root, undefined);
  } catch (e) {
    return { code: 1, stdout: "", stderr: `${errMessage(e)}\n` };
  }

  let logRead: ReturnType<typeof readCollectionLogFile> = { entries: [], errors: [] };
  if (existsSync(tenant.collectionLog)) {
    try {
      logRead = readCollectionLogFile(tenant.collectionLog);
    } catch (e) {
      return { code: 1, stdout: "", stderr: `Could not read ${tenant.collectionLog}: ${errMessage(e)}\n` };
    }
  }

  let allChanges: ChangeId[];
  try {
    allChanges = listTenantLedgers(tenant);
  } catch (e) {
    return { code: 1, stdout: "", stderr: `${errMessage(e)}\n` };
  }

  const repoFiltered =
    args.repo === null ? allChanges : allChanges.filter((c) => `${c.owner}/${c.repo}` === args.repo);

  const nowIso = (runtime.collectDeps?.now ?? utcNow)();
  const inspected = repoFiltered.map((ch) =>
    inspectChange(ch, ledgerFile(tenant, ch), logRead.entries, logRead.errors.length > 0, nowIso),
  );

  const filtered =
    args.state === "all"
      ? inspected
      : inspected.filter((entry) => entry.state === args.state);

  const payload: StatusJsonOutput = {
    schema: AGENT_STATUS_SCHEMA,
    tenantId: tenant.id,
    tenantDir: tenant.root,
    filter: {
      repo: args.repo,
      state: args.state,
    },
    summary: summarizeStatus(filtered),
    collectionLogErrors: logRead.errors.length,
    prs: filtered,
  };

  if (args.tier === "agent") {
    return { code: 0, stdout: `${JSON.stringify(payload, null, 2)}\n`, stderr: "" };
  }
  if (args.tier === "full") {
    return { code: 0, stdout: formatFullStatus(payload), stderr: "" };
  }
  return { code: 0, stdout: formatHumanStatus(payload), stderr: "" };
}
