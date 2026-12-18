// Three-tier output formatting for `fst brief` and `fst collect`:
//   1. `human` (default): <= 1 screen at a glance, `<details>` for raw hashes/refs/timeline,
//      backticked logins (`login`) with zero bare `@username` mentions.
//   2. `agent` (`--json`): compact, bounded, deterministic structured JSON with zero prose bloat.
//   3. `full` (`--full`): complete HandoffReport or post-merge AuditorReport with ledger head hash
//      and derivation support.

import {
  assertNever,
  auditorReport,
  handoffBrief,
  handoffReport,
  renderAuditorReport,
  renderHandoffReport,
  type AttentionItem,
  type AuditorReport,
  type BriefNames,
  type CheckOnCommit,
  type CheckOutcome,
  type DimensionName,
  type HandoffBrief,
  type HandoffReport,
  type LandedRelation,
  type Ledger,
  type LedgerError,
  type MergeMethod,
  type NotKnown,
  type SourceTime,
  type TypedEntry,
} from "@fieldstation/core";

import { sanitizeGitHubMentions, type OutputTier } from "./output.ts";

export const AGENT_BRIEF_SCHEMA = "fieldstation-brief/1" as const;

export const DEFAULT_AGENT_BOUNDS = {
  maxChecks: 50,
  maxObligations: 50,
  maxNotKnown: 50,
  maxStaleApprovals: 25,
  maxSupersededCommits: 25,
} as const;

export interface AgentBounds {
  readonly maxChecks?: number;
  readonly maxObligations?: number;
  readonly maxNotKnown?: number;
  readonly maxStaleApprovals?: number;
  readonly maxSupersededCommits?: number;
}

export interface AgentAttention {
  readonly id: string;
  readonly state?: "raised" | "undetermined";
  readonly count?: number;
  readonly review?: string | null;
}

export interface AgentCheck {
  readonly name: string;
  readonly source: string;
  readonly latest: CheckOutcome;
  readonly failed: boolean;
  readonly attempts: number;
}

export interface AgentObligation {
  readonly id: string;
  readonly policy: string | null;
  readonly unresolved: readonly DimensionName[] | "unknown";
}

export interface AgentNotKnown {
  readonly kind: string;
  readonly detail: string;
}

export interface AgentStaleApproval {
  readonly review: string;
  readonly commit: string;
  readonly stands: boolean;
  readonly forHead: "yes" | "no" | "unknown";
}

export interface AgentTruncated {
  readonly checks?: number;
  readonly obligations?: number;
  readonly notKnown?: number;
  readonly staleApprovals?: number;
  readonly supersededCommits?: number;
}

export interface AgentBrief {
  readonly schema: typeof AGENT_BRIEF_SCHEMA;
  readonly pr: string;
  readonly state: "open" | "merged";
  readonly head: string | null;
  readonly landed: { readonly sha: string; readonly method: MergeMethod; readonly relation: LandedRelation } | null;
  readonly ledgerHead: { readonly seq: number; readonly hash: string };
  readonly attention: readonly AgentAttention[];
  readonly ci: {
    readonly status: "stated" | "unknown";
    readonly total: number;
    readonly passed: number;
    readonly failed: number;
    readonly pending: number;
    readonly other: number;
    readonly checks: readonly AgentCheck[];
  };
  readonly required: {
    readonly status: "stated" | "none" | "unknown";
    readonly count: number;
    readonly unresolvedCount: number;
    readonly obligations: readonly AgentObligation[];
  };
  readonly notKnown: readonly AgentNotKnown[];
  readonly stale: {
    readonly hasStale: boolean;
    readonly approvals: readonly AgentStaleApproval[];
    readonly evidenceOnEarlierCommits: number;
    readonly supersededCommits: readonly string[];
  };
  readonly truncated?: AgentTruncated;
}

export interface FormatOptions {
  readonly tier: OutputTier;
  readonly names?: BriefNames;
  readonly logLine?: string | null;
  readonly bounds?: AgentBounds;
}

export interface FormattedOutput {
  readonly kind: "auditor" | "handoff";
  readonly tier: OutputTier;
  readonly text: string;
}

const typed = (ledger: Ledger) => ledger.entries as unknown as readonly TypedEntry[];
const isMerged = (ledger: Ledger) => typed(ledger).some((e) => e.kind === "merge");
const shortSha = (sha: string) => sha.slice(0, 7);
const code = (s: string) => (s.includes("`") ? `\`\` ${s} \`\`` : `\`${s}\``);

type EvidenceRanOn =
  | { readonly basis: "platform-reported" | "poster-stated"; readonly sha: string }
  | { readonly basis: "merge-of-head"; readonly head: string }
  | { readonly basis: "unknown" };

function ranOnSha(ranOn: EvidenceRanOn): string | null {
  switch (ranOn.basis) {
    case "platform-reported":
    case "poster-stated":
      return ranOn.sha;
    case "merge-of-head":
      return ranOn.head;
    case "unknown":
      return null;
    default:
      return assertNever(ranOn);
  }
}

function formatActor(actor: string | null, names: BriefNames): string {
  if (actor === null) return "unnamed account";
  const mapped = names.get(actor);
  if (mapped === undefined) return code(actor);
  if (mapped === "erased") return `${code(actor)} (erased)`;
  return code(mapped.login);
}

function formatUtcMinute(iso: string): string {
  return `${iso.slice(0, 10)} ${iso.slice(11, 16)} UTC`;
}

function formatSourceTime(at: SourceTime): string {
  switch (at.basis) {
    case "platform-recorded":
      return `${formatUtcMinute(at.time)} (${at.clock})`;
    case "pilotbook-recorded":
    case "pilotbook-seen":
      return `${formatUtcMinute(at.time)} (collector)`;
    case "producer-reported":
      return `${formatUtcMinute(at.time)} (author clock)`;
    case "unknown":
      return "time unknown";
    default:
      return assertNever(at);
  }
}

function cap<T>(items: readonly T[], max: number): { readonly items: readonly T[]; readonly omitted: number } {
  if (items.length <= max) return { items, omitted: 0 };
  return { items: items.slice(0, max), omitted: items.length - max };
}

function compactNotKnown(n: NotKnown): AgentNotKnown {
  switch (n.kind) {
    case "head":
      return { kind: "head", detail: n.head ?? "null" };
    case "answer":
      return { kind: "answer", detail: n.question };
    case "condition":
      return { kind: "condition", detail: n.condition };
    case "head-fact":
      return { kind: "head-fact", detail: n.fact };
    case "approval-for-head":
      return { kind: "approval-for-head", detail: n.review };
    case "approver-fact":
      return { kind: "approver-fact", detail: `${n.review}:${n.facts.join(",")}` };
    case "policy":
      return { kind: "policy", detail: n.policy };
    case "ci-config-edit":
      return { kind: "ci-config-edit", detail: n.evidence };
    case "status-poster":
      return { kind: "status-poster", detail: n.evidence };
    case "evidence-revision":
      return { kind: "evidence-revision", detail: `${n.evidence}:${n.obligation}` };
    case "act-independence":
      return { kind: "act-independence", detail: `${n.actor}:${n.act}` };
    default:
      return assertNever(n);
  }
}

function compactAttentionItem(a: AttentionItem): AgentAttention {
  switch (a.id) {
    case "head-unknown":
      return { id: a.id };
    case "unread-sources":
      return { id: a.id, count: a.gaps.length };
    case "no-approval-for-head":
      return { id: a.id, count: a.approvals.length };
    case "no-independent-person":
      return { id: a.id, count: a.approvers.length };
    case "all-ai":
      return { id: a.id, count: a.approvals.length };
    case "changes-requested":
      return { id: a.id, count: a.reviews.length };
    case "failure-on-head":
      return { id: a.id, count: a.checks.length };
    case "ci-config-edit":
      return { id: a.id, count: a.evidence.length };
    case "requirement-unresolved":
      return { id: a.id, count: a.obligations.length };
    case "acts-not-independent":
      return { id: a.id, count: a.actors.length };
    default:
      return assertNever(a);
  }
}

function tallyChecks(checks: readonly AgentCheck[]) {
  let passed = 0;
  let failed = 0;
  let pending = 0;
  let other = 0;
  for (const c of checks) {
    if (c.latest === "success") passed++;
    else if (c.latest === "failure") failed++;
    else if (c.latest === "pending") pending++;
    else other++;
  }
  return { total: checks.length, passed, failed, pending, other };
}

function buildOpenAgentBrief(report: HandoffReport, brief: HandoffBrief, bounds: Required<AgentBounds>): AgentBrief {
  const pr = `${brief.change.owner}/${brief.change.repo}#${brief.change.number}`;
  const head = brief.head;

  const allChecks: AgentCheck[] =
    brief.ci.status === "stated"
      ? [...brief.ci.checks]
          .map((c): AgentCheck => ({
            name: c.name,
            source: c.source,
            latest: c.latest,
            failed: c.failed,
            attempts: c.attempts.length,
          }))
          .sort((a, b) => a.name.localeCompare(b.name) || a.source.localeCompare(b.source))
      : [];
  const ciTally = tallyChecks(allChecks);
  const cappedChecks = cap(allChecks, bounds.maxChecks);

  const allObligations: AgentObligation[] =
    brief.required.status === "stated"
      ? [...brief.required.obligations]
          .map((o): AgentObligation => ({
            id: o.obligation,
            policy: o.policy,
            unresolved: o.unresolved,
          }))
          .sort((a, b) => a.id.localeCompare(b.id))
      : [];
  const unresolvedCount = allObligations.filter((o) => o.unresolved === "unknown" || o.unresolved.length > 0).length;
  const cappedObligations = cap(allObligations, bounds.maxObligations);

  const allNotKnown = brief.notKnown.map(compactNotKnown);
  const cappedNotKnown = cap(allNotKnown, bounds.maxNotKnown);

  // Staleness: approvals not standing for current head + evidence/commits superseded by current head.
  const approvals = report.answers.approvals.status === "stated" ? report.answers.approvals.facts.approvals : [];
  const staleApprovals: AgentStaleApproval[] = approvals
    .filter((a) => a.forHead.value !== "yes")
    .map((a) => ({
      review: a.review,
      commit: a.revision,
      stands: a.stands,
      forHead: a.forHead.value,
    }))
    .sort((a, b) => a.review.localeCompare(b.review));
  const cappedStaleApprovals = cap(staleApprovals, bounds.maxStaleApprovals);

  const evidence = report.answers.evidenceAtHead.status === "stated" ? report.answers.evidenceAtHead.facts.evidence : [];
  let evidenceOnEarlierCommits = 0;
  const supersededSet = new Set<string>();
  if (head !== null) {
    for (const a of approvals) {
      if (a.revision !== head) supersededSet.add(a.revision);
    }
    for (const ev of evidence) {
      const evSha = ranOnSha(ev.ranOn);
      if (evSha !== null && evSha !== head) {
        evidenceOnEarlierCommits++;
        supersededSet.add(evSha);
      }
    }
  }
  const supersededCommits = [...supersededSet].sort();
  const cappedSuperseded = cap(supersededCommits, bounds.maxSupersededCommits);

  const truncated: Record<string, number> = {};
  if (cappedChecks.omitted > 0) truncated.checks = cappedChecks.omitted;
  if (cappedObligations.omitted > 0) truncated.obligations = cappedObligations.omitted;
  if (cappedNotKnown.omitted > 0) truncated.notKnown = cappedNotKnown.omitted;
  if (cappedStaleApprovals.omitted > 0) truncated.staleApprovals = cappedStaleApprovals.omitted;
  if (cappedSuperseded.omitted > 0) truncated.supersededCommits = cappedSuperseded.omitted;

  return {
    schema: AGENT_BRIEF_SCHEMA,
    pr,
    state: "open",
    head,
    landed: null,
    ledgerHead: brief.ledgerHead,
    attention: brief.attention.map(compactAttentionItem),
    ci: {
      status: brief.ci.status,
      ...ciTally,
      checks: cappedChecks.items,
    },
    required: {
      status: brief.required.status,
      count: allObligations.length,
      unresolvedCount,
      obligations: cappedObligations.items,
    },
    notKnown: cappedNotKnown.items,
    stale: {
      hasStale: staleApprovals.length > 0 || evidenceOnEarlierCommits > 0 || supersededCommits.length > 0,
      approvals: cappedStaleApprovals.items,
      evidenceOnEarlierCommits,
      supersededCommits: cappedSuperseded.items,
    },
    ...(Object.keys(truncated).length > 0 ? { truncated: truncated as AgentTruncated } : {}),
  };
}

function buildMergedAgentBrief(report: AuditorReport, bounds: Required<AgentBounds>): AgentBrief {
  const pr = `${report.change.owner}/${report.change.repo}#${report.change.number}`;
  const changed = report.answers.changed.status === "stated" ? report.answers.changed.facts : null;
  const head = changed?.mergedHead ?? null;
  const landed =
    changed === null
      ? null
      : { sha: changed.landed.sha, method: changed.landed.method, relation: changed.landed.relation };

  const allGaps = new Map<string, string>();
  for (const list of Object.values(report.gaps)) {
    for (const g of list) allGaps.set(g.request, g.result);
  }

  const attention: AgentAttention[] = [
    ...report.flags.map((f): AgentAttention => ({ id: f.id, state: f.state, review: f.review })),
    ...(allGaps.size > 0 ? [{ id: "unread-sources", count: allGaps.size }] : []),
    ...(landed?.relation === "differs-established" ? [{ id: "landed-differs", state: "raised" as const }] : []),
  ];

  // Checks on mergedHead
  const evFacts = report.answers.evidenceAtApproval.status === "stated" ? report.answers.evidenceAtApproval.facts : null;
  const checkMap = new Map<string, { name: string; source: string; latest: CheckOutcome; failed: boolean; attempts: number }>();
  if (evFacts !== null && head !== null) {
    for (const ev of evFacts.evidence) {
      const evSha = ranOnSha(ev.ranOn);
      if (evSha === null || evSha !== head) continue;
      const key = `${ev.run.source}\0${ev.name}`;
      const outcome: CheckOutcome = ev.run.source === "status" && ev.run.state === "pending" ? "pending" : ev.outcome;
      const prev = checkMap.get(key);
      if (prev === undefined) {
        checkMap.set(key, { name: ev.name, source: ev.run.source, latest: outcome, failed: outcome === "failure", attempts: 1 });
      } else {
        checkMap.set(key, {
          name: prev.name,
          source: prev.source,
          latest: outcome,
          failed: prev.failed || outcome === "failure",
          attempts: prev.attempts + 1,
        });
      }
    }
  }
  const allChecks: AgentCheck[] = [...checkMap.values()].sort(
    (a, b) => a.name.localeCompare(b.name) || a.source.localeCompare(b.source),
  );
  const ciTally = tallyChecks(allChecks);
  const cappedChecks = cap(allChecks, bounds.maxChecks);

  const reqStatus = report.answers.required.status;
  const unresolvedFacts = report.answers.unresolved.status === "stated" ? report.answers.unresolved.facts : null;
  const allObligations: AgentObligation[] =
    reqStatus === "stated"
      ? report.answers.required.facts.obligations
          .map((o): AgentObligation => {
            const state = unresolvedFacts?.obligations.find((u) => u.obligation === o.id);
            return {
              id: o.id,
              policy: o.policy?.id ?? null,
              unresolved: state === undefined ? "unknown" : state.unresolved,
            };
          })
          .sort((a, b) => a.id.localeCompare(b.id))
      : [];
  const unresolvedCount = allObligations.filter((o) => o.unresolved === "unknown" || o.unresolved.length > 0).length;
  const cappedObligations = cap(allObligations, bounds.maxObligations);

  const notKnownList: AgentNotKnown[] = [];
  for (const [q, ans] of Object.entries(report.answers)) {
    if (ans.status === "unknown") notKnownList.push({ kind: "answer", detail: q });
  }
  for (const f of report.flags) {
    if (f.state === "undetermined") notKnownList.push({ kind: "flag", detail: f.id });
  }
  if (landed !== null && landed.relation === "unknown") {
    notKnownList.push({ kind: "landed-relation", detail: landed.sha });
  }
  for (const p of report.policies) {
    if (p.applies.value === "unknown") notKnownList.push({ kind: "policy", detail: p.id });
  }
  for (const req of [...allGaps.keys()].sort()) {
    notKnownList.push({ kind: "gap", detail: req });
  }
  const cappedNotKnown = cap(notKnownList, bounds.maxNotKnown);

  const approvals = report.answers.approvals.status === "stated" ? report.answers.approvals.facts.approvals : [];
  const staleApprovals: AgentStaleApproval[] = approvals
    .filter((a) => !a.stands || (head !== null && a.revision !== head))
    .map((a) => ({
      review: a.review,
      commit: a.revision,
      stands: a.stands,
      forHead: head === null ? ("unknown" as const) : a.revision === head && a.stands ? ("yes" as const) : ("no" as const),
    }))
    .sort((a, b) => a.review.localeCompare(b.review));
  const cappedStaleApprovals = cap(staleApprovals, bounds.maxStaleApprovals);

  let evidenceOnEarlierCommits = 0;
  const supersededSet = new Set<string>();
  const currentShas = new Set([head, landed?.sha].filter((s): s is string => s !== null && s !== undefined));
  if (currentShas.size > 0) {
    for (const a of approvals) {
      if (!currentShas.has(a.revision)) supersededSet.add(a.revision);
    }
    for (const ev of evFacts?.evidence ?? []) {
      const evSha = ranOnSha(ev.ranOn);
      if (evSha !== null && !currentShas.has(evSha)) {
        evidenceOnEarlierCommits++;
        supersededSet.add(evSha);
      }
    }
  }
  const supersededCommits = [...supersededSet].sort();
  const cappedSuperseded = cap(supersededCommits, bounds.maxSupersededCommits);

  const truncated: Record<string, number> = {};
  if (cappedChecks.omitted > 0) truncated.checks = cappedChecks.omitted;
  if (cappedObligations.omitted > 0) truncated.obligations = cappedObligations.omitted;
  if (cappedNotKnown.omitted > 0) truncated.notKnown = cappedNotKnown.omitted;
  if (cappedStaleApprovals.omitted > 0) truncated.staleApprovals = cappedStaleApprovals.omitted;
  if (cappedSuperseded.omitted > 0) truncated.supersededCommits = cappedSuperseded.omitted;

  return {
    schema: AGENT_BRIEF_SCHEMA,
    pr,
    state: "merged",
    head,
    landed,
    ledgerHead: report.ledgerHead,
    attention,
    ci: {
      status: evFacts !== null && head !== null ? "stated" : "unknown",
      ...ciTally,
      checks: cappedChecks.items,
    },
    required: {
      status: reqStatus,
      count: allObligations.length,
      unresolvedCount,
      obligations: cappedObligations.items,
    },
    notKnown: cappedNotKnown.items,
    stale: {
      hasStale:
        staleApprovals.length > 0 ||
        evidenceOnEarlierCommits > 0 ||
        supersededCommits.length > 0 ||
        landed?.relation === "differs-established",
      approvals: cappedStaleApprovals.items,
      evidenceOnEarlierCommits,
      supersededCommits: cappedSuperseded.items,
    },
    ...(Object.keys(truncated).length > 0 ? { truncated: truncated as AgentTruncated } : {}),
  };
}

/** Builds the compact, bounded, deterministic agent JSON brief (`--json`). */
export function buildAgentBrief(ledger: Ledger & { readonly errors?: readonly LedgerError[] }, bounds?: AgentBounds): AgentBrief {
  const effective: Required<AgentBounds> = {
    maxChecks: bounds?.maxChecks ?? DEFAULT_AGENT_BOUNDS.maxChecks,
    maxObligations: bounds?.maxObligations ?? DEFAULT_AGENT_BOUNDS.maxObligations,
    maxNotKnown: bounds?.maxNotKnown ?? DEFAULT_AGENT_BOUNDS.maxNotKnown,
    maxStaleApprovals: bounds?.maxStaleApprovals ?? DEFAULT_AGENT_BOUNDS.maxStaleApprovals,
    maxSupersededCommits: bounds?.maxSupersededCommits ?? DEFAULT_AGENT_BOUNDS.maxSupersededCommits,
  };
  if (isMerged(ledger)) {
    return buildMergedAgentBrief(auditorReport(ledger), effective);
  }
  const report = handoffReport(ledger);
  return buildOpenAgentBrief(report, handoffBrief(report), effective);
}

function summarizeAttentionLine(a: AttentionItem, head: string | null, names: BriefNames): string {
  const headLabel = head === null ? "latest commit" : code(shortSha(head));
  switch (a.id) {
    case "head-unknown":
      return a.head === null
        ? "**Latest commit unknown** — PR head could not be established."
        : `**Head commit ${code(shortSha(a.head))} unrecorded** — contents cannot be verified.`;
    case "unread-sources":
      return `**Incomplete collection** — ${a.gaps.length} GitHub source${a.gaps.length === 1 ? "" : "s"} could not be read.`;
    case "no-approval-for-head": {
      if (a.approvals.length === 0) return `**No approval for ${headLabel}** — no approvals recorded.`;
      const stale = a.approvals.map((x) => `${formatActor(x.actor, names)} on ${code(shortSha(x.commit))}`).slice(0, 3);
      return `**No standing approval for ${headLabel}** — earlier approval${a.approvals.length === 1 ? "" : "s"} stale (${stale.join(", ")}${a.approvals.length > 3 ? ", …" : ""}).`;
    }
    case "no-independent-person": {
      const actors = a.approvers.map((x) => formatActor(x.actor, names)).slice(0, 3);
      return a.canTell
        ? `**No independent human approver for ${headLabel}** (${actors.join(", ")}).`
        : `**Approver independence unknown** — ${actors.join(", ")} not on governed roster.`;
    }
    case "all-ai":
      return `**AI-only approval** — every approval for ${headLabel} is from an AI actor.`;
    case "changes-requested": {
      const reviewers = a.reviews.map((r) => formatActor(r.actor, names)).slice(0, 3);
      return `**Changes requested** — standing request from ${reviewers.join(", ")}.`;
    }
    case "failure-on-head": {
      const namesList = a.checks.map((c) => code(c.name)).slice(0, 3);
      return `**Check failure on ${headLabel}** — ${namesList.join(", ")}${a.checks.length > 3 ? ` (+${a.checks.length - 3} more)` : ""}.`;
    }
    case "ci-config-edit":
      return `**CI configuration edited or unknown** — checks on ${headLabel} may reflect modified CI rules.`;
    case "requirement-unresolved":
      return `**${a.obligations.length} unresolved requirement${a.obligations.length === 1 ? "" : "s"}** at ${headLabel}.`;
    case "acts-not-independent":
      return `**Non-independent operator act** — ${a.actors.length} actor${a.actors.length === 1 ? "" : "s"} acted on a requirement without independence.`;
    default:
      return assertNever(a);
  }
}

function summarizeCiLine(checks: readonly CheckOnCommit[]): string {
  if (checks.length === 0) return "No checks recorded";
  const passed = checks.filter((c) => c.latest === "success").length;
  const failed = checks.filter((c) => c.latest === "failure").length;
  const rerunFailures = checks.filter((c) => c.failed && c.latest !== "failure").length;
  const pending = checks.filter((c) => c.latest === "pending").length;
  const parts = [`${passed}/${checks.length} passed`];
  if (failed > 0) parts.push(`${failed} failed`);
  if (rerunFailures > 0) parts.push(`${rerunFailures} passed on rerun after failure`);
  if (pending > 0) parts.push(`${pending} pending`);
  return parts.join(" · ");
}

function renderHumanOpenBrief(report: HandoffReport, brief: HandoffBrief, names: BriefNames, logLine: string | null): string {
  const repo = `${brief.change.owner}/${brief.change.repo}#${brief.change.number}`;
  const headShort = brief.head === null ? "unknown" : code(shortSha(brief.head));
  const readAt = brief.read === null ? "unread" : formatUtcMinute(brief.read.end);

  const out: string[] = [];
  out.push(`# Verification brief: ${repo}`);
  out.push("");
  out.push(`**Status:** Open · **Head:** ${headShort} · **Read:** ${readAt}`);
  out.push("");
  out.push("## Needs attention");
  if (brief.attention.length === 0) {
    out.push(`- None of the 10 attention conditions triggered at ${headShort}.`);
  } else {
    const visible = brief.attention.slice(0, 6);
    for (const a of visible) out.push(`- ${summarizeAttentionLine(a, brief.head, names)}`);
    if (brief.attention.length > visible.length) {
      out.push(`- …and ${brief.attention.length - visible.length} more item(s) in Details below.`);
    }
  }
  out.push("");
  out.push("## At a glance");
  const ciText = brief.ci.status === "stated" ? summarizeCiLine(brief.ci.checks) : `Unknown (${brief.ci.reason})`;
  out.push(`- **CI (${headShort}):** ${ciText}`);

  const approvals = report.answers.approvals.status === "stated" ? report.answers.approvals.facts.approvals : [];
  const standingForHead = approvals.filter((a) => a.forHead.value === "yes");
  const staleApprovals = approvals.filter((a) => a.forHead.value === "no");
  const unknownApprovals = approvals.filter((a) => a.forHead.value === "unknown");
  const approvalParts = [`${standingForHead.length} standing for ${headShort}`];
  if (staleApprovals.length > 0) approvalParts.push(`${staleApprovals.length} stale on earlier commit(s)`);
  if (unknownApprovals.length > 0) approvalParts.push(`${unknownApprovals.length} commit timing unknown`);
  out.push(`- **Approvals:** ${approvalParts.join(" · ")}`);

  const reqText =
    brief.required.status === "stated"
      ? `${brief.required.obligations.length} requirement(s) (${brief.required.obligations.filter((o) => o.unresolved === "unknown" || o.unresolved.length > 0).length} unresolved)`
      : brief.required.status === "none"
        ? `None on record (${brief.required.policies.length} governed polic${brief.required.policies.length === 1 ? "y" : "ies"} checked)`
        : "Unknown";
  out.push(`- **Required:** ${reqText}`);
  out.push(`- **Not known:** ${brief.notKnown.length === 0 ? "None" : `${brief.notKnown.length} item${brief.notKnown.length === 1 ? "" : "s"} (see details)`}`);
  out.push("");

  // Collapsible details section for raw SHAs, hashes, timeline, and unknowns.
  out.push("<details>");
  out.push(`<summary>Details: SHAs, timeline & unknowns (ledger seq ${brief.ledgerHead.seq})</summary>`);
  out.push("");
  out.push(`- **Head SHA:** ${brief.head === null ? "unknown" : code(brief.head)}`);
  out.push(`- **Ledger head:** seq ${brief.ledgerHead.seq} (${code(brief.ledgerHead.hash)})`);
  if (brief.attention.length > 6) {
    out.push("");
    out.push("### Additional attention items");
    for (const a of brief.attention.slice(6)) out.push(`- ${summarizeAttentionLine(a, brief.head, names)}`);
  }
  if (brief.timeline.events.length > 0) {
    out.push("");
    out.push("### Timeline (GitHub clock)");
    for (const e of brief.timeline.events) {
      if (e.kind === "commit") {
        out.push(`- ${formatSourceTime(e.firstSeen.at)} · commit ${code(shortSha(e.sha))} (${summarizeCiLine(e.checks)})`);
      } else {
        const who = formatActor(e.review.actor, names);
        const on = e.review.commit === null ? "" : ` on ${code(shortSha(e.review.commit))}`;
        out.push(`- ${formatSourceTime(e.review.at)} · ${who} ${e.review.state}${on}`);
      }
    }
  }
  if (brief.notKnown.length > 0) {
    out.push("");
    out.push("### Not known");
    for (const n of brief.notKnown) {
      const compact = compactNotKnown(n);
      out.push(`- ${code(compact.kind)}: ${compact.detail}`);
    }
  }
  if (logLine !== null) {
    out.push("");
    out.push(logLine);
  }
  out.push("");
  out.push("</details>");
  out.push("");
  out.push(`_Full record: \`fst brief ${repo} --full\` · Agent JSON: \`fst brief ${repo} --json\`_`);

  return sanitizeGitHubMentions(out.join("\n") + "\n");
}

function renderHumanMergedBrief(report: AuditorReport, names: BriefNames): string {
  const repo = `${report.change.owner}/${report.change.repo}#${report.change.number}`;
  const changed = report.answers.changed.status === "stated" ? report.answers.changed.facts : null;
  const headShort = changed === null ? "unknown" : code(shortSha(changed.mergedHead));
  const landedShort = changed === null ? "unknown" : code(shortSha(changed.landed.sha));
  const relation = changed === null ? "unknown" : code(changed.landed.relation);

  const out: string[] = [];
  out.push(`# Verification brief: ${repo}`);
  out.push("");
  out.push(`**Status:** Merged · **Head:** ${headShort} → **Landed:** ${landedShort} (${relation})`);
  out.push("");
  out.push("## Flags");
  if (report.flags.length === 0) {
    out.push("- No merge flags raised.");
  } else {
    const visible = report.flags.slice(0, 6);
    for (const f of visible) {
      out.push(`- **${code(f.id)}** (${f.state}): ${f.why.replace(/\s*\n\s*/g, " ")}`);
    }
    if (report.flags.length > visible.length) {
      out.push(`- …and ${report.flags.length - visible.length} more flag(s) in Details below.`);
    }
  }
  out.push("");
  out.push("## At a glance");
  if (changed !== null) {
    out.push(`- **Merged by:** ${formatActor(changed.mergedBy, names)} · ${formatSourceTime(changed.mergedAt)}`);
  }
  const evFacts = report.answers.evidenceAtApproval.status === "stated" ? report.answers.evidenceAtApproval.facts : null;
  const headEvidence =
    evFacts === null || changed === null
      ? []
      : evFacts.evidence.filter((e) => ranOnSha(e.ranOn) === changed.mergedHead);
  const evPassed = headEvidence.filter((e) => e.outcome === "success").length;
  const evFailed = headEvidence.filter((e) => e.outcome === "failure").length;
  out.push(
    `- **Checks (${headShort}):** ${headEvidence.length === 0 ? "None recorded" : `${evPassed}/${headEvidence.length} passed${evFailed > 0 ? ` · ${evFailed} failed` : ""}`}`,
  );
  const approvals = report.answers.approvals.status === "stated" ? report.answers.approvals.facts.approvals : [];
  const standing = approvals.filter((a) => a.stands);
  out.push(`- **Approvals at merge:** ${standing.length} standing (${approvals.length} total recorded)`);
  const reqCount = report.answers.required.status === "stated" ? report.answers.required.facts.obligations.length : 0;
  out.push(`- **Required:** ${report.answers.required.status === "stated" ? `${reqCount} obligation(s)` : report.answers.required.status}`);
  out.push("");

  out.push("<details>");
  out.push(`<summary>Details: SHAs, merge equivalence & ledger head (ledger seq ${report.ledgerHead.seq})</summary>`);
  out.push("");
  if (changed !== null) {
    out.push(`- **Merged head SHA:** ${code(changed.mergedHead)}`);
    out.push(`- **Landed commit SHA:** ${code(changed.landed.sha)} (method: ${code(changed.landed.method)}, relation: ${code(changed.landed.relation)})`);
    out.push(`- **Revisions recorded:** ${changed.revisions.map((r) => code(shortSha(r.sha))).join(", ")}`);
  }
  out.push(`- **Ledger head:** seq ${report.ledgerHead.seq} (${code(report.ledgerHead.hash)})`);
  out.push(`- **Notices:** ${report.notices.map((n) => code(n.id)).join(", ") || "none"}`);
  if (report.flags.length > 6) {
    out.push("");
    out.push("### Additional flags");
    for (const f of report.flags.slice(6)) {
      out.push(`- **${code(f.id)}** (${f.state}): ${f.why.replace(/\s*\n\s*/g, " ")}`);
    }
  }
  out.push("");
  out.push("</details>");
  out.push("");
  out.push(`_Full auditor record: \`fst brief ${repo} --full\` · Agent JSON: \`fst brief ${repo} --json\`_`);

  return sanitizeGitHubMentions(out.join("\n") + "\n");
}

/** Formats a stored ledger in the requested output tier (`human`, `agent`, or `full`). */
export function formatLedgerOutput(
  ledger: Ledger & { readonly errors?: readonly LedgerError[] },
  options: FormatOptions,
): FormattedOutput {
  const merged = isMerged(ledger);
  const kind = merged ? "auditor" : "handoff";
  const names = options.names ?? new Map();
  const logLine = options.logLine ?? null;

  if (options.tier === "agent") {
    const payload = buildAgentBrief(ledger, options.bounds);
    return { kind, tier: "agent", text: `${JSON.stringify(payload, null, 2)}\n` };
  }

  if (options.tier === "full") {
    if (merged) {
      return { kind: "auditor", tier: "full", text: renderAuditorReport(auditorReport(ledger)) };
    }
    const base = renderHandoffReport(handoffReport(ledger));
    return {
      kind: "handoff",
      tier: "full",
      text: logLine === null ? base : `${base}\n${logLine}\n`,
    };
  }

  // Default: `human` tier
  if (merged) {
    return { kind: "auditor", tier: "human", text: renderHumanMergedBrief(auditorReport(ledger), names) };
  }
  const report = handoffReport(ledger);
  return { kind: "handoff", tier: "human", text: renderHumanOpenBrief(report, handoffBrief(report), names, logLine) };
}
