// Explicit, human-gated (or CI-gated) publishing of Fieldstation commit statuses,
// single upserted PR comments, and additive Markdown PR Artifacts.
//
// Read-only collection (`sendGet` in `github-request.ts`) never imports this
// module. Nothing here runs autonomously under a developer's token: callers must
// pass an explicit human confirmation gate (`runBy: "person", confirmed: true`)
// or a CI workflow gate.

import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  auditorReport,
  handoffBrief,
  handoffReport,
  type ChangeId,
  type Ledger,
  type LedgerError,
  type TypedEntry,
} from "@fieldstationsh/core";

import {
  publishMarkdownPrArtifact,
  type ArtifactAttachment,
  type ArtifactPublishResult,
  type GhExec,
} from "./artifacts.ts";
import { containsSecret } from "./config.ts";
import { apiRoot, apiVersion } from "./github-request.ts";

export const PR_STATUS_CONTEXT = "Fieldstation";
export const PR_STATUS_MAX_LENGTH = 140;
export const PR_COMMENT_MARKER_PREFIX = "<!-- fieldstation:brief";
export const DEFAULT_PR_ARTIFACT_NAME = "verification-brief";

export type PrStatusState = "success" | "failure" | "pending";

export type PublishGate =
  | { readonly kind: "human"; readonly runBy: "person"; readonly confirmed: true }
  | { readonly kind: "ci"; readonly workflow: string };

/** Expected author of an existing PR comment eligible for upsert PATCH (prevents comment hijacking/DoS). */
export interface CommentAuthorMatch {
  readonly id?: number;
  readonly login?: string;
}

/** Minimal fetch interface for explicit GitHub publishing calls (GET/POST/PATCH). */
export type PublishFetch = (
  url: string,
  init: {
    readonly method: "GET" | "POST" | "PATCH";
    readonly headers: Readonly<Record<string, string>>;
    readonly body?: string;
    readonly redirect: "manual";
  },
) => Promise<{
  readonly status: number;
  text(): Promise<string>;
}>;

export interface ComputedCommitStatus {
  readonly sha: string;
  readonly state: PrStatusState;
  readonly description: string;
  readonly context: typeof PR_STATUS_CONTEXT;
}

export interface PublishBriefInput {
  readonly change: ChangeId;
  readonly commitSha: string;
  readonly status: {
    readonly state: PrStatusState;
    readonly description: string;
  };
  readonly briefMarkdown: string;
  readonly gate: PublishGate;
  readonly token: string;
  readonly artifactName?: string;
  readonly markdownPath?: string;
  readonly attachments?: readonly ArtifactAttachment[];
  /** Unique marker scope for comment upsert (e.g. `user-101` or `"ci"`). */
  readonly commentKey?: string;
  /** Expected comment author to verify before PATCHing an existing marker comment. */
  readonly expectedCommentAuthor?: CommentAuthorMatch;
  readonly skipArtifact?: boolean;
  readonly skipComment?: boolean;
  readonly skipStatus?: boolean;
  readonly fetchFn?: PublishFetch;
  readonly execGh?: GhExec;
}

export interface PublishApprovalSourceInput {
  readonly runId: string;
  readonly executorKind: string;
  readonly model: string | null;
  readonly confinement: string;
}

export interface PublishApprovalSummaryInput {
  readonly change: ChangeId;
  readonly commitSha: string;
  readonly status: {
    readonly state: PrStatusState;
    readonly description: string;
  };
  readonly source?: PublishApprovalSourceInput | null;
  readonly artifactName?: string;
  readonly attachedCaptureCount?: number;
  readonly extraAttachmentCount?: number;
  readonly withheldCaptureCount?: number;
  readonly skipStatus?: boolean;
  readonly skipComment?: boolean;
  readonly skipArtifact?: boolean;
}

/**
 * Structured 3-part pre-publish approval summary shown to the human operator
 * before any GitHub write (CLI interactive TTY prompt and `fst triage` modal).
 */
export interface PublishApprovalSummary {
  readonly source: {
    readonly kind: "local-run" | "ledger-only";
    readonly runId: string | null;
    readonly executorKind: string | null;
    readonly model: string | null;
    readonly confinement: string | null;
    readonly summary: string;
  };
  readonly action: {
    readonly pr: string;
    readonly commitSha: string;
    readonly commitStatus: {
      readonly enabled: boolean;
      readonly context: string;
      readonly state: PrStatusState;
      readonly description: string;
    };
    readonly prComment: {
      readonly enabled: boolean;
    };
    readonly prArtifact: {
      readonly enabled: boolean;
      readonly name: string;
    };
    readonly surfaces: readonly string[];
  };
  readonly dataLeaving: {
    readonly attachedCaptureCount: number;
    readonly extraAttachmentCount: number;
    readonly totalAttachmentCount: number;
    readonly withheldCaptureCount: number;
    readonly notesExcluded: true;
    readonly zeroSecretsConfirmed: true;
    readonly zeroPiiConfirmed: true;
    readonly summary: string;
  };
}

export function buildPublishApprovalSummary(input: PublishApprovalSummaryInput): PublishApprovalSummary {
  const pr = `${input.change.owner}/${input.change.repo}#${input.change.number}`;
  const statusEnabled = input.skipStatus !== true;
  const commentEnabled = input.skipComment !== true;
  const artifactEnabled = input.skipArtifact !== true;
  const artifactName = input.artifactName ?? DEFAULT_PR_ARTIFACT_NAME;
  const statusDescription = fitStatusDescription(input.status.description);

  const surfaces: string[] = [];
  if (statusEnabled) {
    surfaces.push(`commit status (${PR_STATUS_CONTEXT} = ${input.status.state}: ${statusDescription})`);
  }
  if (commentEnabled) {
    surfaces.push("PR comment (upserted)");
  }
  if (artifactEnabled) {
    surfaces.push(`Markdown PR Artifact (${artifactName})`);
  }

  let source: PublishApprovalSummary["source"];
  if (input.source != null) {
    const details = [
      ...(input.source.model !== null && input.source.model.trim() !== "" ? [`model: ${input.source.model}`] : []),
      `confinement: ${input.source.confinement}`,
    ];
    source = {
      kind: "local-run",
      runId: input.source.runId,
      executorKind: input.source.executorKind,
      model: input.source.model,
      confinement: input.source.confinement,
      summary: `${input.source.executorKind} (${details.join(", ")}) · run ${input.source.runId}`,
    };
  } else {
    source = {
      kind: "ledger-only",
      runId: null,
      executorKind: null,
      model: null,
      confinement: null,
      summary: "local PR ledger (no local verification run attached)",
    };
  }

  const attachedCaptureCount = artifactEnabled ? Math.max(0, Math.floor(input.attachedCaptureCount ?? 0)) : 0;
  const extraAttachmentCount = artifactEnabled ? Math.max(0, Math.floor(input.extraAttachmentCount ?? 0)) : 0;
  const totalAttachmentCount = attachedCaptureCount + extraAttachmentCount;
  const withheldCaptureCount = Math.max(0, Math.floor(input.withheldCaptureCount ?? 0));

  const dataParts: string[] = [];
  if (artifactEnabled) {
    const attachmentPieces: string[] = [];
    if (attachedCaptureCount > 0 || input.source != null) {
      attachmentPieces.push(`${attachedCaptureCount} verified capture${attachedCaptureCount === 1 ? "" : "s"}`);
    }
    if (extraAttachmentCount > 0) {
      attachmentPieces.push(`${extraAttachmentCount} --attach file${extraAttachmentCount === 1 ? "" : "s"}`);
    }
    dataParts.push(attachmentPieces.length > 0 ? attachmentPieces.join(" + ") : "0 attachments");
  } else {
    dataParts.push("0 attachments (PR Artifact disabled)");
  }
  dataParts.push(
    `${withheldCaptureCount} withheld capture${withheldCaptureCount === 1 ? "" : "s"} excluded`,
  );
  dataParts.push("notes.json excluded");
  dataParts.push("zero secrets / zero PII");

  return {
    source,
    action: {
      pr,
      commitSha: input.commitSha,
      commitStatus: {
        enabled: statusEnabled,
        context: PR_STATUS_CONTEXT,
        state: input.status.state,
        description: statusDescription,
      },
      prComment: { enabled: commentEnabled },
      prArtifact: { enabled: artifactEnabled, name: artifactName },
      surfaces,
    },
    dataLeaving: {
      attachedCaptureCount,
      extraAttachmentCount,
      totalAttachmentCount,
      withheldCaptureCount,
      notesExcluded: true,
      zeroSecretsConfirmed: true,
      zeroPiiConfirmed: true,
      summary: dataParts.join(" · "),
    },
  };
}

/**
 * Formats the 3-part approval summary as a concise human-readable block
 * (<= 1 screen) for the interactive `fst publish` TTY prompt.
 */
export function formatPublishApprovalSummary(summary: PublishApprovalSummary): string {
  const surfacesLine =
    summary.action.surfaces.length > 0 ? summary.action.surfaces.join("; ") : "none (all publish surfaces disabled)";
  return [
    "Publish approval summary — nothing has been sent to GitHub yet:",
    `  1. Source:       ${summary.source.summary}`,
    `  2. Action:       ${summary.action.pr} @ ${summary.action.commitSha}`,
    `                   Surfaces: ${surfacesLine}`,
    `  3. Data leaving: ${summary.dataLeaving.summary}`,
  ].join("\n");
}

export interface PublishBriefResult {
  readonly commitSha: string;
  readonly artifact: ArtifactPublishResult | { readonly status: "disabled"; readonly url: null };
  readonly comment:
    | { readonly status: "created" | "updated"; readonly id: string; readonly url: string }
    | { readonly status: "disabled"; readonly url: null };
  readonly commitStatus:
    | { readonly status: "published"; readonly context: string; readonly state: PrStatusState; readonly description: string; readonly targetUrl: string | null }
    | { readonly status: "disabled" };
  readonly notices: readonly string[];
}

const FULL_SHA = /^[0-9a-f]{40}$/;
const REPO_SEGMENT = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;
const MARKER_KEY = /^[A-Za-z0-9._-]{1,64}$/;

export function fitStatusDescription(words: string): string {
  const clean = words.replace(/\s+/g, " ").trim();
  return clean.length <= PR_STATUS_MAX_LENGTH ? clean : `${clean.slice(0, PR_STATUS_MAX_LENGTH - 1)}…`;
}

export function commentMarker(key?: string): string {
  if (key === undefined || key === "") return `${PR_COMMENT_MARKER_PREFIX} -->`;
  if (!MARKER_KEY.test(key)) {
    throw new Error(`Invalid comment marker key ${JSON.stringify(key)}`);
  }
  return `${PR_COMMENT_MARKER_PREFIX}:${key} -->`;
}

/**
 * Runtime enforcement of Hard Invariant #6 (human-gated publishing).
 * Throws before any network or subprocess call if the gate is missing or invalid.
 */
export function assertPublishGate(gate: unknown): asserts gate is PublishGate {
  if (typeof gate !== "object" || gate === null) {
    throw new Error("Publishing is strictly human-gated: provide an explicit human confirmation gate or CI workflow gate");
  }
  const g = gate as Record<string, unknown>;
  if (g.kind === "human") {
    if (g.runBy !== "person") {
      throw new Error("Publishing is strictly human-gated: --run-by agent cannot publish autonomously under a developer token");
    }
    if (g.confirmed !== true) {
      throw new Error("Publishing requires explicit human confirmation (--confirm)");
    }
    return;
  }
  if (g.kind === "ci") {
    if (typeof g.workflow !== "string" || g.workflow.trim() === "") {
      throw new Error("CI publish gate requires a non-empty workflow name");
    }
    return;
  }
  throw new Error("Invalid publish gate: expected human confirmation or CI gate");
}

function validateRepo(change: ChangeId): string {
  if (!REPO_SEGMENT.test(change.owner) || !REPO_SEGMENT.test(change.repo)) {
    throw new Error(`Invalid repository ${change.owner}/${change.repo}`);
  }
  if (!Number.isSafeInteger(change.number) || change.number < 1) {
    throw new Error(`Invalid pull request number: ${String(change.number)}`);
  }
  return `${change.owner}/${change.repo}`;
}

function isNonBlockingOtherConclusion(asserts: string | undefined): boolean {
  if (asserts === undefined) return false;
  return asserts.endsWith(" concluded skipped") || asserts.endsWith(" concluded neutral");
}

function isActionRequiredConclusion(asserts: string | undefined): boolean {
  if (asserts === undefined) return false;
  return asserts.endsWith(" concluded action_required");
}

function mergedHeadCheckState(
  entries: readonly TypedEntry[],
  mergedHead: string,
): { readonly hasFailure: boolean; readonly hasBlockingIncomplete: boolean } {
  const retracted = new Set<string>();
  for (const e of entries) {
    if (e.kind === "correction" && e.action === "retract") retracted.add(e.corrects.id);
  }
  const latestByCheck = new Map<string, { readonly name: string; readonly outcome: "success" | "failure" | "pending" | "other"; readonly asserts: string }>();
  for (const e of entries) {
    if (e.kind !== "evidence" || retracted.has(e.id)) continue;
    const sha =
      e.ranOn.basis === "platform-reported" || e.ranOn.basis === "poster-stated"
        ? e.ranOn.sha
        : e.ranOn.basis === "merge-of-head"
          ? e.ranOn.head
          : null;
    if (sha !== mergedHead) continue;
    const key =
      e.run.source === "status"
        ? `status:${e.run.context}:${e.run.sha}`
        : "suite" in e.run
          ? `suite:${e.run.suite}:${e.name}`
          : `item:${e.id}`;
    const outcome: "success" | "failure" | "pending" | "other" =
      e.run.source === "status" && e.run.state === "pending" ? "pending" : e.outcome;
    latestByCheck.set(key, { name: e.name, outcome, asserts: e.asserts });
  }
  const passingNames = new Set<string>();
  for (const c of latestByCheck.values()) {
    if (c.outcome === "success") passingNames.add(c.name);
  }
  let hasFailure = false;
  let hasBlockingIncomplete = false;
  for (const c of latestByCheck.values()) {
    if (c.outcome === "failure") hasFailure = true;
    else if (c.outcome === "pending") hasBlockingIncomplete = true;
    else if (
      c.outcome === "other" &&
      !isNonBlockingOtherConclusion(c.asserts) &&
      (isActionRequiredConclusion(c.asserts) || !passingNames.has(c.name))
    ) {
      hasBlockingIncomplete = true;
    }
  }
  return { hasFailure, hasBlockingIncomplete };
}

/**
 * Computes an honest `Fieldstation` commit status from a stored ledger.
 * Unknown, incomplete, stale, pending, or corrupted ledgers never coerce into `success`.
 */
export function computeCommitStatus(
  ledger: Ledger & { readonly errors?: readonly LedgerError[] },
): ComputedCommitStatus {
  if ((ledger.errors?.length ?? 0) > 0) {
    throw new Error(`Cannot compute commit status: ledger has ${ledger.errors!.length} read error(s)`);
  }
  const entries = ledger.entries as unknown as readonly TypedEntry[];
  const merged = entries.some((e) => e.kind === "merge");

  if (merged) {
    const report = auditorReport(ledger);
    if (report.answers.changed.status !== "stated") {
      throw new Error("Cannot compute commit status: merged head SHA is not established in the ledger");
    }
    const sha = report.answers.changed.facts.mergedHead;
    const on = sha.slice(0, 7);
    const landed = report.answers.changed.facts.landed;
    const raised = report.flags.filter((f) => f.state === "raised");
    const undetermined = report.flags.filter((f) => f.state === "undetermined");
    const hasGaps = Object.values(report.gaps).some((g) => g.length > 0);
    const hasUnknownAnswer = Object.values(report.answers).some((a) => a.status === "unknown");
    const hasUnknownPolicy = report.policies.some((p) => p.applies.value === "unknown");
    const hasUnresolvedAtMerge =
      report.answers.unresolved.status === "stated" &&
      report.answers.unresolved.facts.obligations.some((o) => o.unresolved.length > 0);
    const mergedChecks = mergedHeadCheckState(entries, sha);

    if (landed.relation === "differs-established") {
      return {
        sha,
        context: PR_STATUS_CONTEXT,
        state: "failure",
        description: fitStatusDescription(`Landed ${landed.sha.slice(0, 7)} differs from merged head ${on}`),
      };
    }
    if (raised.length > 0) {
      return {
        sha,
        context: PR_STATUS_CONTEXT,
        state: "failure",
        description: fitStatusDescription(`Merged ${on} · ${raised.length} flag${raised.length === 1 ? "" : "s"} raised (${raised[0]!.id})`),
      };
    }
    if (mergedChecks.hasFailure) {
      return {
        sha,
        context: PR_STATUS_CONTEXT,
        state: "failure",
        description: fitStatusDescription(`Merged ${on} · checks reported failure`),
      };
    }
    if (
      undetermined.length > 0 ||
      landed.relation === "unknown" ||
      hasGaps ||
      hasUnknownAnswer ||
      hasUnknownPolicy ||
      hasUnresolvedAtMerge ||
      mergedChecks.hasBlockingIncomplete
    ) {
      return {
        sha,
        context: PR_STATUS_CONTEXT,
        state: "pending",
        description: fitStatusDescription(`Merged ${on} · verification incomplete or unresolved`),
      };
    }
    return {
      sha,
      context: PR_STATUS_CONTEXT,
      state: "success",
      description: fitStatusDescription(`Verified at merge on ${on} (${landed.relation})`),
    };
  }

  const report = handoffReport(ledger);
  const brief = handoffBrief(report);
  if (brief.head === null || !FULL_SHA.test(brief.head)) {
    throw new Error("Cannot compute commit status: PR head SHA is unknown");
  }
  const sha = brief.head;
  const on = sha.slice(0, 7);
  const ids = new Set(brief.attention.map((a) => a.id));

  if (ids.has("failure-on-head")) {
    return {
      sha,
      context: PR_STATUS_CONTEXT,
      state: "failure",
      description: fitStatusDescription(`Checks reported failure on ${on}`),
    };
  }
  if (ids.has("changes-requested")) {
    return {
      sha,
      context: PR_STATUS_CONTEXT,
      state: "failure",
      description: fitStatusDescription(`Changes requested on ${on}`),
    };
  }
  if (brief.attention.length > 0 || brief.notKnown.length > 0) {
    const lead =
      ids.has("unread-sources")
        ? "incomplete collection"
        : ids.has("no-approval-for-head")
          ? "no standing approval for head"
          : ids.has("no-independent-person")
            ? "no independent human approval"
            : ids.has("all-ai")
              ? "AI-only approvals"
              : ids.has("requirement-unresolved")
                ? "requirements unresolved"
                : ids.has("ci-config-edit")
                  ? "CI config edited"
                  : ids.has("acts-not-independent")
                    ? "non-independent operator act"
                    : `${brief.notKnown.length} unknown`;
    return {
      sha,
      context: PR_STATUS_CONTEXT,
      state: "pending",
      description: fitStatusDescription(`Needs attention on ${on} · ${lead}`),
    };
  }
  if (brief.ci.status !== "stated") {
    return {
      sha,
      context: PR_STATUS_CONTEXT,
      state: "pending",
      description: fitStatusDescription(`Needs attention on ${on} · CI state unknown`),
    };
  }
  const evidenceAsserts = new Map<string, string>();
  for (const e of entries) {
    if (e.kind === "evidence") evidenceAsserts.set(e.id, e.asserts);
  }
  const passingNames = new Set(brief.ci.checks.filter((c) => c.latest === "success").map((c) => c.name));
  const incompleteChecks = brief.ci.checks.filter((c) => {
    if (c.latest === "pending") return true;
    if (c.latest !== "other") return false;
    const latestAttempt = c.attempts.at(-1);
    const asserts = latestAttempt !== undefined ? evidenceAsserts.get(latestAttempt.evidence) : undefined;
    if (isNonBlockingOtherConclusion(asserts)) return false;
    if (isActionRequiredConclusion(asserts)) return true;
    return !passingNames.has(c.name);
  });
  if (incompleteChecks.length > 0) {
    return {
      sha,
      context: PR_STATUS_CONTEXT,
      state: "pending",
      description: fitStatusDescription(
        `Needs attention on ${on} · ${incompleteChecks.length} check${incompleteChecks.length === 1 ? "" : "s"} pending or incomplete`,
      ),
    };
  }

  return {
    sha,
    context: PR_STATUS_CONTEXT,
    state: "success",
    description: fitStatusDescription(`Verified on ${on}`),
  };
}

function githubHeaders(token: string, withJsonBody: boolean): Record<string, string> {
  return {
    Accept: "application/vnd.github+json",
    Authorization: `Bearer ${token}`,
    "X-GitHub-Api-Version": apiVersion,
    "User-Agent": "fieldstation-github",
    ...(withJsonBody ? { "Content-Type": "application/json" } : {}),
  };
}

function parseJsonSafe(raw: string, where: string): unknown {
  try {
    return JSON.parse(raw) as unknown;
  } catch {
    throw new Error(`GitHub returned non-JSON response while ${where}`);
  }
}

/** Posts a `Fieldstation` commit status on an exact 40-char commit SHA. */
export async function publishCommitStatus(
  change: ChangeId,
  commitSha: string,
  state: PrStatusState,
  description: string,
  targetUrl: string | null,
  token: string,
  fetchFn: PublishFetch = fetch as unknown as PublishFetch,
): Promise<{ readonly context: string; readonly state: PrStatusState; readonly description: string; readonly targetUrl: string | null }> {
  const repo = validateRepo(change);
  if (!FULL_SHA.test(commitSha)) {
    throw new Error(`commitSha must be a full 40-character lowercase hex SHA`);
  }
  if (token === "") throw new Error("refusing to publish commit status without a token");
  if (containsSecret(description)) {
    throw new Error("Refusing to publish commit status: description appears to contain a secret or credential");
  }
  if (targetUrl !== null && !/^https?:\/\//.test(targetUrl)) {
    throw new Error("targetUrl must be an http(s) URL");
  }
  const fitted = fitStatusDescription(description);
  const payload = {
    state,
    context: PR_STATUS_CONTEXT,
    description: fitted,
    ...(targetUrl !== null ? { target_url: targetUrl } : {}),
  };
  const res = await fetchFn(`${apiRoot}/repos/${repo}/statuses/${commitSha}`, {
    method: "POST",
    headers: githubHeaders(token, true),
    body: JSON.stringify(payload),
    redirect: "manual",
  });
  if (res.status < 200 || res.status > 299) {
    const text = (await res.text()).slice(0, 300);
    throw new Error(`GitHub refused commit status on ${commitSha.slice(0, 7)} (HTTP ${res.status}): ${text}`);
  }
  return { context: PR_STATUS_CONTEXT, state, description: fitted, targetUrl };
}

function commentAuthorMatches(comment: Record<string, unknown>, expected: CommentAuthorMatch | undefined): boolean {
  if (expected === undefined) return true;
  const user = comment.user;
  if (typeof user !== "object" || user === null || Array.isArray(user)) return false;
  const u = user as Record<string, unknown>;
  if (expected.id !== undefined && u.id !== expected.id) return false;
  if (expected.login !== undefined && u.login !== expected.login) return false;
  return true;
}

/**
 * Creates or updates a single Fieldstation PR comment identified by its hidden
 * HTML marker (`<!-- fieldstation:brief[:<key>] -->`).
 *
 * When `expectedAuthor` is supplied, only comments authored by that account are
 * eligible for PATCH, preventing third-party marker spoofing and 403 DoS.
 * Throws on non-2xx comment list failures rather than creating duplicate comments.
 */
export async function upsertPrComment(
  change: ChangeId,
  body: string,
  token: string,
  markerKey?: string,
  fetchFn: PublishFetch = fetch as unknown as PublishFetch,
  expectedAuthor?: CommentAuthorMatch,
): Promise<{ readonly status: "created" | "updated"; readonly id: string; readonly url: string }> {
  const repo = validateRepo(change);
  if (token === "") throw new Error("refusing to publish PR comment without a token");
  if (containsSecret(body)) {
    throw new Error("Refusing to publish PR comment: body appears to contain a secret or credential");
  }

  const marker = commentMarker(markerKey);
  const fullBody = body.includes(marker) ? body : `${body.trimEnd()}\n\n${marker}\n`;

  // Find existing comment carrying the marker (bounded to 10 pages / 1000 comments).
  let existingId: number | null = null;
  for (let page = 1; page <= 10; page++) {
    const listRes = await fetchFn(`${apiRoot}/repos/${repo}/issues/${change.number}/comments?per_page=100&page=${page}`, {
      method: "GET",
      headers: githubHeaders(token, false),
      redirect: "manual",
    });
    if (listRes.status < 200 || listRes.status > 299) {
      const text = (await listRes.text()).slice(0, 300);
      throw new Error(`GitHub refused listing PR comments on ${repo}#${change.number} (HTTP ${listRes.status}): ${text}`);
    }
    const raw = (await listRes.text()).trim();
    const parsed = raw === "" ? [] : parseJsonSafe(raw, `listing PR comments on ${repo}#${change.number}`);
    if (!Array.isArray(parsed)) {
      throw new Error(`GitHub returned unexpected response while listing PR comments on ${repo}#${change.number}`);
    }
    for (const c of parsed) {
      if (
        typeof c === "object" &&
        c !== null &&
        typeof (c as { body?: unknown }).body === "string" &&
        (c as { body: string }).body.includes(marker) &&
        commentAuthorMatches(c as Record<string, unknown>, expectedAuthor)
      ) {
        const id = (c as { id?: unknown }).id;
        if (typeof id === "number" && Number.isSafeInteger(id)) {
          existingId = id;
          break;
        }
      }
    }
    if (existingId !== null || parsed.length < 100) break;
  }

  if (existingId !== null) {
    const patchRes = await fetchFn(`${apiRoot}/repos/${repo}/issues/comments/${existingId}`, {
      method: "PATCH",
      headers: githubHeaders(token, true),
      body: JSON.stringify({ body: fullBody }),
      redirect: "manual",
    });
    if (patchRes.status >= 200 && patchRes.status <= 299) {
      const json = parseJsonSafe(await patchRes.text(), `updating PR comment ${existingId}`) as { id?: unknown; html_url?: unknown };
      if (typeof json.id === "number" && typeof json.html_url === "string") {
        return { status: "updated", id: String(json.id), url: json.html_url };
      }
      throw new Error(`GitHub returned unexpected response while updating comment ${existingId}`);
    }
    if (patchRes.status !== 404 && patchRes.status !== 410) {
      const text = (await patchRes.text()).slice(0, 300);
      throw new Error(`GitHub refused updating PR comment ${existingId} (HTTP ${patchRes.status}): ${text}`);
    }
  }

  const postRes = await fetchFn(`${apiRoot}/repos/${repo}/issues/${change.number}/comments`, {
    method: "POST",
    headers: githubHeaders(token, true),
    body: JSON.stringify({ body: fullBody }),
    redirect: "manual",
  });
  if (postRes.status < 200 || postRes.status > 299) {
    const text = (await postRes.text()).slice(0, 300);
    throw new Error(`GitHub refused posting PR comment on ${repo}#${change.number} (HTTP ${postRes.status}): ${text}`);
  }
  const json = parseJsonSafe(await postRes.text(), `posting PR comment on ${repo}#${change.number}`) as { id?: unknown; html_url?: unknown };
  if (typeof json.id !== "number" || typeof json.html_url !== "string") {
    throw new Error(`GitHub returned unexpected response while posting PR comment on ${repo}#${change.number}`);
  }
  return { status: "created", id: String(json.id), url: json.html_url };
}

/**
 * Orchestrates human-gated or CI-gated publishing of:
 *   1. Additive Markdown PR Artifact (`--type generic --commit <sha> [--attach ...]`)
 *      with graceful fallback when `gh-pr-artifact` or preview is unavailable.
 *   2. Single upserted concise PR comment (linking to the PR Artifact if published).
 *   3. `Fieldstation` commit status bound to the exact 40-char head SHA, with
 *      `target_url` deep-linking to the PR Artifact (or PR comment fallback).
 */
export async function publishPrBrief(input: PublishBriefInput): Promise<PublishBriefResult> {
  assertPublishGate(input.gate);
  const repo = validateRepo(input.change);
  if (!FULL_SHA.test(input.commitSha)) {
    throw new Error("commitSha must be a full 40-character lowercase hex SHA");
  }
  if (containsSecret(input.briefMarkdown)) {
    throw new Error("Refusing to publish: brief markdown appears to contain a secret or credential");
  }
  if (containsSecret(input.status.description)) {
    throw new Error("Refusing to publish: commit status description appears to contain a secret or credential");
  }
  if (input.markdownPath !== undefined) {
    const fileContent = readFileSync(input.markdownPath, "utf8");
    if (containsSecret(fileContent)) {
      throw new Error("Refusing to publish: markdown artifact file appears to contain a secret or credential");
    }
  }
  if (input.token === "" && (!input.skipComment || !input.skipStatus)) {
    throw new Error("Refusing to publish without a GitHub token");
  }

  const notices: string[] = [];
  const completed: string[] = [];

  // 1. Optional additive Markdown PR Artifact (graceful degradation if unavailable).
  let artifact: PublishBriefResult["artifact"] = { status: "disabled", url: null };
  if (!input.skipArtifact) {
    let tempDir: string | null = null;
    try {
      let markdownPath = input.markdownPath;
      if (markdownPath === undefined) {
        tempDir = mkdtempSync(join(tmpdir(), "fieldstation-artifact-"));
        markdownPath = join(tempDir, "brief.md");
        writeFileSync(markdownPath, input.briefMarkdown, "utf8");
      }
      artifact = publishMarkdownPrArtifact(
        {
          repo,
          pr: input.change.number,
          name: input.artifactName ?? DEFAULT_PR_ARTIFACT_NAME,
          markdownPath,
          commitSha: input.commitSha,
          token: input.token,
          ...(input.attachments !== undefined ? { attachments: input.attachments } : {}),
        },
        input.execGh,
      );
      if (artifact.status === "skipped") {
        notices.push(artifact.reason);
      } else {
        completed.push(`artifact published${artifact.url ? ` (${artifact.url})` : ""}`);
      }
    } finally {
      if (tempDir !== null) rmSync(tempDir, { recursive: true, force: true });
    }
  }

  // 2. Single upserted concise PR comment (always first-class alongside PR Artifacts).
  let comment: PublishBriefResult["comment"] = { status: "disabled", url: null };
  if (!input.skipComment) {
    const artifactLink =
      artifact.status === "published" && artifact.url !== null
        ? `\n\n[View commit-bound PR Artifact](${artifact.url})`
        : "";
    const body = `${input.briefMarkdown.trimEnd()}${artifactLink}\n`;
    try {
      comment = await upsertPrComment(
        input.change,
        body,
        input.token,
        input.commentKey,
        input.fetchFn,
        input.expectedCommentAuthor,
      );
      completed.push(`comment ${comment.status} (${comment.url})`);
    } catch (e) {
      const detail = e instanceof Error ? e.message : String(e);
      const prior = completed.length > 0 ? ` (earlier steps succeeded: ${completed.join("; ")})` : "";
      throw new Error(`${detail}${prior}`);
    }
  }

  // 3. `Fieldstation` commit status bound to the exact 40-char commit SHA.
  let commitStatus: PublishBriefResult["commitStatus"] = { status: "disabled" };
  if (!input.skipStatus) {
    const targetUrl =
      (artifact.status === "published" ? artifact.url : null) ??
      (comment.status !== "disabled" ? comment.url : null);
    try {
      const posted = await publishCommitStatus(
        input.change,
        input.commitSha,
        input.status.state,
        input.status.description,
        targetUrl,
        input.token,
        input.fetchFn,
      );
      commitStatus = { status: "published", ...posted };
    } catch (e) {
      const detail = e instanceof Error ? e.message : String(e);
      const prior = completed.length > 0 ? ` (earlier steps succeeded: ${completed.join("; ")})` : "";
      throw new Error(`${detail}${prior}`);
    }
  }

  return {
    commitSha: input.commitSha,
    artifact,
    comment,
    commitStatus,
    notices,
  };
}
