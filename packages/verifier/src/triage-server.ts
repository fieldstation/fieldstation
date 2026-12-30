// Ephemeral `localhost` human triage server (`fst triage <run-id>`).
//
// Zero Electron, zero external runtime deps — plain `node:http` bound strictly
// to `127.0.0.1:0` with per-session random auth/CSRF token, strict CSP, and
// automatic shutdown when the human finishes.
//
// Hard invariants enforced here:
// - Never serves withheld screenshot bytes (even by direct hash request).
// - Never auto-emits `sufficiency: "human-confirmed-in-scope"`.
// - Never publishes to GitHub autonomously (requires explicit human confirmation
//   in a modal `<dialog>` + `--run-by person` + CSRF/session token, or copyable CLI).
// - Rejects secrets, emails, and `@`-mentions in any human triage note before re-sealing.

import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { existsSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { extname, isAbsolute, join, relative } from "node:path";

import {
  gradeEvidenceBundle,
  guaranteesLine,
  sealEvidenceBundle,
  validateEvidenceBundle,
  type VerificationEvidenceBundle,
  type VerificationEvidenceBundleBody,
} from "@fieldstationsh/core";

import type { ReplayFrame, ReplayManifest } from "./harness/replay.ts";
import { Redactor } from "./harness/secrets.ts";
import { resolveRunNotes, type RunNotesManifest } from "./run-notes.ts";

const MAX_BODY_BYTES = 128 * 1024;
const SHA256_RE = /^[0-9a-f]{64}$/;
// Strict parity with `@fieldstationsh/github` `personalDataPattern` + `containsSecret`
const PERSONAL_DATA_RE = /@[A-Za-z0-9]/;
const EXTRA_SECRET_PATTERNS: readonly RegExp[] = [
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
  /[?&#](?:token|access_token|api_key|apikey|secret|password|passwd|session|session_id|jwt|auth)=[^&#\s]+/i,
  /\b(?:password|passwd|api[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token|session[_-]?token)\s*[:=]\s*["']?[^\s"']{6,}/i,
];
const ALLOWED_IMAGE_MIME = new Set(["image/png", "image/jpeg", "image/webp"]);

const VALID_VALIDITY = new Set(["confirmed", "disputed", "dismissed"]);
const VALID_PLAN = new Set(["fix", "later", "accept-risk", "wont-fix"]);
const VALID_SEVERITY = new Set(["critical", "high", "medium", "low"]);

export interface TriageCaptureItem {
  readonly sha256: string;
  readonly filePath: string;
  readonly mediaType: string;
}

export interface TriageDecisionInput {
  readonly findingId: string;
  readonly validity: "confirmed" | "disputed" | "dismissed" | null;
  readonly severity: "critical" | "high" | "medium" | "low" | null;
  readonly plan: "fix" | "later" | "accept-risk" | "wont-fix" | null;
  readonly dismissalReason: string | null;
}

export interface TriagePublishPreview {
  readonly eligible: boolean;
  readonly blockedReason: string | null;
  readonly pr: string;
  readonly targetSha: string | null;
  readonly statusState: "success" | "failure" | "pending";
  readonly statusSummary: string;
  readonly attachmentCount: number;
  readonly withheldCount: number;
  readonly willIngest: boolean;
  readonly ingested: boolean;
  /** Optional 3-part summary metadata (defaults derived from bundle execution when omitted). */
  readonly sourceSummary?: string;
  readonly surfaces?: readonly string[];
}

export interface TriagePublishRequest {
  readonly bundle: VerificationEvidenceBundle;
  readonly confirmed: true;
  readonly runBy: "person";
  readonly expectedBundleSha256: string;
}

export interface TriagePublishOutcome {
  readonly ok: true;
  readonly ingested: boolean;
  readonly commitSha: string;
  readonly commitStatus:
    | {
        readonly status: "published";
        readonly context: string;
        readonly state: "success" | "failure" | "pending";
        readonly description: string;
        readonly targetUrl: string | null;
      }
    | { readonly status: "disabled" };
  readonly comment:
    | { readonly status: "created" | "updated"; readonly id: string; readonly url: string }
    | { readonly status: "disabled"; readonly url: null };
  readonly artifact:
    | { readonly status: "published"; readonly url: string | null }
    | { readonly status: "skipped"; readonly reason: string; readonly url: null }
    | { readonly status: "disabled"; readonly url: null };
  readonly notices: readonly string[];
}

export interface TriagePublishHandler {
  preview(bundle: VerificationEvidenceBundle): TriagePublishPreview;
  publish(req: TriagePublishRequest): Promise<TriagePublishOutcome>;
}

export interface TriageServerOptions {
  readonly runDir: string;
  readonly bundlePath: string;
  /** Optional display path (e.g. relative to cwd) for the copyable `fst collect --bundle` command. */
  readonly bundleDisplayPath?: string;
  /** Optional SHA-256 of this run if already ingested in the PR ledger (`bundle-<run-id>`). */
  readonly ingestedBundleSha256?: string | null;
  /** Optional human-gated direct publish handler for PR-bound runs. */
  readonly publishHandler?: TriagePublishHandler;
  readonly bundle: VerificationEvidenceBundle;
  readonly replay: ReplayManifest | null;
  readonly notes?: RunNotesManifest | null;
  readonly notesWarning?: string | null;
  readonly captures: readonly TriageCaptureItem[];
  readonly actorId: string;
  readonly now?: () => string;
}

export interface TriageResult {
  readonly bundle: VerificationEvidenceBundle;
  readonly decisionsUpdated: number;
  readonly finishedBy: "user" | "closed";
  readonly published: TriagePublishOutcome | null;
}

export interface TriageServerHandle {
  readonly url: string;
  readonly origin: string;
  readonly token: string;
  readonly done: Promise<TriageResult>;
  close(): Promise<TriageResult>;
}

function sha256Hex(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function sha256Bytes(buf: Uint8Array): string {
  return createHash("sha256").update(buf).digest("hex");
}

function escapeHtml(raw: string): string {
  return raw
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function constantTimeEquals(a: string | undefined, b: string): boolean {
  if (a === undefined) return false;
  const ab = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  return ab.length === bb.length && timingSafeEqual(ab, bb);
}

function mediaTypeFor(path: string): string {
  const ext = extname(path).toLowerCase();
  if (ext === ".jpg" || ext === ".jpeg") return "image/jpeg";
  if (ext === ".webp") return "image/webp";
  return "image/png";
}

function applySecurityHeaders(res: ServerResponse, nonce: string): void {
  res.setHeader(
    "Content-Security-Policy",
    `default-src 'none'; img-src 'self'; style-src 'nonce-${nonce}'; script-src 'nonce-${nonce}'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'`,
  );
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("Cache-Control", "no-store");
}

async function readJsonBody(req: IncomingMessage): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        req.destroy();
        reject(new Error("Request body too large"));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString("utf8")) as unknown);
      } catch {
        reject(new Error("Invalid JSON body"));
      }
    });
    req.on("error", reject);
  });
}

function frameCaption(frame: ReplayFrame, prevFrame: ReplayFrame | undefined): string {
  const parts: string[] = [`#${frame.seq}`];
  if (frame.at !== "") parts.push(frame.at.slice(11, 19) + " UTC");
  if (prevFrame !== undefined && prevFrame.action !== "screenshot") {
    const targetSuffix = prevFrame.target ? ` ${prevFrame.target}` : "";
    parts.push(`after ${prevFrame.action}${targetSuffix}`);
  }
  if (frame.detail !== null && frame.detail.trim() !== "") {
    parts.push(frame.detail);
  }
  return parts.join(" · ");
}

function safeJsonScript(value: unknown): string {
  return JSON.stringify(value).replaceAll("<", "\\u003c").replaceAll("\u2028", "\\u2028").replaceAll("\u2029", "\\u2029");
}

function shellQuotePath(path: string): string {
  return /^[A-Za-z0-9._/@:-]+$/.test(path) ? path : `'${path.replaceAll("'", "'\\''")}'`;
}

function computeHandoffCommand(
  bundle: VerificationEvidenceBundle,
  bundleDisplayPath: string,
  ingestedBundleSha256: string | null | undefined,
): { readonly cmd: string; readonly ingested: boolean } | null {
  if (bundle.change.host === "local") return null;
  const prRef = `${bundle.change.repo}#${bundle.change.pr}`;
  const publishOnly = `fst publish ${prRef} --run-by person --confirm --run ${bundle.run.id}`;
  const ingested =
    ingestedBundleSha256 !== null &&
    ingestedBundleSha256 !== undefined &&
    ingestedBundleSha256 === bundle.integrity.bundle_sha256;
  if (ingested) {
    return { cmd: publishOnly, ingested: true };
  }
  return {
    cmd: `fst collect ${prRef} --bundle ${shellQuotePath(bundleDisplayPath)} && ${publishOnly}`,
    ingested: false,
  };
}

function humanBasisLabel(basis: string): string {
  if (basis === "seen") return "Observed in browser";
  if (basis === "inferred") return "Inferred";
  if (basis === "own-tools") return "External tool";
  return basis;
}

interface HumanVerdict {
  readonly tone: "ok" | "warn" | "danger";
  readonly badge: string;
  readonly detail: string;
}

function humanVerdict(bundle: VerificationEvidenceBundle): HumanVerdict {
  const grade = gradeEvidenceBundle(bundle, bundle.change.head_sha);
  const checkedShort = bundle.change.checked_sha ? bundle.change.checked_sha.slice(0, 7) : null;
  const headShort = bundle.change.head_sha ? bundle.change.head_sha.slice(0, 7) : null;
  const undecidedCount = bundle.findings.filter((f) => f.human_decision === null).length;
  const findingCount = bundle.findings.length;

  if (bundle.change.build_state === "changed") {
    return {
      tone: "warn",
      badge: "Build changed mid-run",
      detail: "The app redeployed during this run. Re-verify on the latest commit before posting to the PR.",
    };
  }
  if (
    bundle.change.pr_head_served === false ||
    (headShort !== null && checkedShort !== null && checkedShort !== headShort)
  ) {
    return {
      tone: "warn",
      badge: "Older commit tested",
      detail:
        checkedShort !== null && headShort !== null
          ? `Tested commit ${checkedShort}, which does not match PR head ${headShort}.`
          : "Could not confirm that the latest PR commit was served.",
    };
  }
  if (grade.claim === "reported-failure") {
    const commitNote = checkedShort !== null ? ` on ${checkedShort}` : "";
    const undecidedNote = undecidedCount > 0 ? ` (${undecidedCount} undecided)` : "";
    return {
      tone: "danger",
      badge: "Issues found",
      detail:
        findingCount > 0
          ? `${findingCount} finding${findingCount === 1 ? "" : "s"} to review${undecidedNote}${commitNote}.`
          : `One or more checks failed${commitNote}.`,
    };
  }
  if (grade.claim === "reported-pass") {
    const commitNote = checkedShort !== null ? ` on PR head ${checkedShort}` : "";
    if (undecidedCount > 0) {
      return {
        tone: "warn",
        badge: "Review needed",
        detail: `${undecidedCount} finding${undecidedCount === 1 ? "" : "s"} still need your decision${commitNote}.`,
      };
    }
    return {
      tone: "ok",
      badge: "Ready to review",
      detail: `Observed checks passed${commitNote}. Review the screenshots below before posting.`,
    };
  }
  const limitNote =
    bundle.limits.length > 0
      ? `${bundle.limits.length} unresolved limit${bundle.limits.length === 1 ? "" : "s"}`
      : bundle.change.build_state === "unverified"
        ? "Served build commit could not be verified"
        : "Some checks could not be confirmed";
  return {
    tone: "warn",
    badge: "Incomplete run",
    detail: `${limitNote}. Review screenshots and findings below before sharing.`,
  };
}

class TriageDecisionValidationError extends Error {
  readonly findingId: string;
  constructor(findingId: string, message: string) {
    super(message);
    this.findingId = findingId;
  }
}

/**
 * Applies validated human triage decisions to `bundle`, re-seals canonical SHA-256,
 * and ensures zero secrets/PII and full `fieldstation-evidence/1` validity.
 */
export function applyTriageDecisions(
  bundle: VerificationEvidenceBundle,
  decisions: readonly TriageDecisionInput[],
  actorId: string,
  decidedAt: string,
): { readonly bundle: VerificationEvidenceBundle; readonly updatedCount: number } {
  const redactor = new Redactor();
  const byId = new Map<string, TriageDecisionInput>();
  for (const d of decisions) {
    if (d.validity !== null && !VALID_VALIDITY.has(d.validity)) {
      throw new TriageDecisionValidationError(d.findingId, `Invalid decision ${String(d.validity)} for finding ${d.findingId}`);
    }
    if (d.plan !== null && !VALID_PLAN.has(d.plan)) {
      throw new TriageDecisionValidationError(d.findingId, `Invalid next step ${String(d.plan)} for finding ${d.findingId}`);
    }
    if (d.severity !== null && !VALID_SEVERITY.has(d.severity)) {
      throw new TriageDecisionValidationError(d.findingId, `Invalid impact ${String(d.severity)} for finding ${d.findingId}`);
    }
    if (d.validity === null && (d.plan !== null || d.severity !== null)) {
      throw new TriageDecisionValidationError(
        d.findingId,
        `Choose a decision before setting impact or next step`,
      );
    }
    if (d.validity === "dismissed" && d.plan === "fix") {
      throw new TriageDecisionValidationError(
        d.findingId,
        `A dismissed finding cannot use "Fix before merge"`,
      );
    }
    if (d.dismissalReason !== null && d.dismissalReason.trim() !== "") {
      if (d.validity !== "dismissed") {
        throw new TriageDecisionValidationError(
          d.findingId,
          `Dismissal reason is only allowed when Decision is "Dismiss"`,
        );
      }
      const reason = d.dismissalReason.trim();
      if (reason.length > 240) {
        throw new TriageDecisionValidationError(d.findingId, "Dismissal reason must be 240 characters or fewer");
      }
      if (
        PERSONAL_DATA_RE.test(reason) ||
        redactor.holds(reason) ||
        EXTRA_SECRET_PATTERNS.some((p) => p.test(reason))
      ) {
        throw new TriageDecisionValidationError(
          d.findingId,
          "Dismissal reason must not contain @-mentions, emails, or secrets",
        );
      }
    }
    byId.set(d.findingId, d);
  }

  let updatedCount = 0;
  const nextFindings = bundle.findings.map((f) => {
    const d = byId.get(f.id);
    if (d === undefined) return f;
    const cleanReason =
      d.validity === "dismissed" && d.dismissalReason !== null && d.dismissalReason.trim() !== ""
        ? d.dismissalReason.trim()
        : null;
    const clearing = d.validity === null && d.plan === null && d.severity === null;
    const prev = f.human_decision;
    const unchanged = clearing
      ? prev === null
      : prev !== null &&
        prev.validity === d.validity &&
        prev.severity === d.severity &&
        prev.plan === d.plan &&
        prev.dismissal_reason === cleanReason;
    if (unchanged) return f;
    updatedCount++;
    return {
      ...f,
      human_decision: clearing
        ? null
        : {
            validity: d.validity,
            dismissal_reason: cleanReason,
            severity: d.severity,
            plan: d.plan,
            decided_by_actor: actorId,
            decided_at: decidedAt,
          },
    };
  });

  if (updatedCount === 0) {
    return { bundle, updatedCount: 0 };
  }

  const { integrity: _oldIntegrity, ...restBody } = bundle;
  const body: VerificationEvidenceBundleBody = {
    ...restBody,
    findings: nextFindings,
  };
  const resealed = sealEvidenceBundle(body, sha256Hex, bundle.integrity.redaction_enforced);
  const errors = validateEvidenceBundle(resealed, sha256Hex);
  if (errors.length > 0) {
    throw new Error(`Re-sealed bundle failed validation: ${errors.join("; ")}`);
  }
  return { bundle: resealed, updatedCount };
}

interface LightboxCaptureItem {
  readonly hash: string;
  readonly shortHash: string;
  readonly url: string;
  readonly caption: string;
}

function redactServerError(raw: string): string {
  const redactor = new Redactor();
  let safe = redactor.redact(raw);
  for (const pat of EXTRA_SECRET_PATTERNS) {
    safe = safe.replace(new RegExp(pat.source, pat.flags.includes("g") ? pat.flags : `${pat.flags}g`), "[REDACTED]");
  }
  return safe;
}

class TriagePublishHttpError extends Error {
  readonly statusCode: number;
  constructor(statusCode: number, message: string) {
    super(message);
    this.statusCode = statusCode;
  }
}

function renderTriageHtml(
  bundle: VerificationEvidenceBundle,
  replay: ReplayManifest | null,
  notes: RunNotesManifest | null | undefined,
  notesWarning: string | null | undefined,
  bundleDisplayPath: string,
  ingestedBundleSha256: string | null | undefined,
  publishPreview: TriagePublishPreview | null,
  lastPublished: TriagePublishOutcome | null,
  allowedCaptureHashes: ReadonlySet<string>,
  token: string,
  nonce: string,
): string {
  const grade = gradeEvidenceBundle(bundle, bundle.change.head_sha);
  const verdict = humanVerdict(bundle);
  const resolvedNotes = resolveRunNotes(bundle, notes);
  const prLabel =
    bundle.change.host === "local"
      ? "Local URL run"
      : `${bundle.change.repo}#${bundle.change.pr}`;
  const handoff = computeHandoffCommand(bundle, bundleDisplayPath, ingestedBundleSha256);

  const frames = replay?.frames ?? [];
  const screenshotFrames = frames
    .map((frame, idx) => ({ frame, prev: idx > 0 ? frames[idx - 1] : undefined }))
    .filter(({ frame }) => frame.action === "screenshot" || frame.capture_sha256 !== null);

  // Build ordered list of viewable (non-withheld) captures for the lightbox.
  const lightboxCaptures: LightboxCaptureItem[] = [];
  const lightboxIndexByHash = new Map<string, number>();
  const registerLightboxCapture = (hash: string, caption: string): number => {
    const existing = lightboxIndexByHash.get(hash);
    if (existing !== undefined) return existing;
    const idx = lightboxCaptures.length;
    lightboxCaptures.push({
      hash,
      shortHash: hash.slice(0, 12),
      url: `/captures/${encodeURIComponent(hash)}?token=${encodeURIComponent(token)}`,
      caption,
    });
    lightboxIndexByHash.set(hash, idx);
    return idx;
  };

  let withheldCount = 0;
  const captureCardsHtml =
    screenshotFrames.length > 0
      ? screenshotFrames
          .map(({ frame, prev }) => {
            const capText = frameCaption(frame, prev);
            const cap = escapeHtml(capText);
            const hash = frame.capture_sha256;
            if (frame.withheld_reason !== null || hash === null || !allowedCaptureHashes.has(hash)) {
              withheldCount++;
              const why = escapeHtml(frame.withheld_reason ?? "capture unavailable");
              return `<figure class="card withheld">
                <div class="withheld-box">Screenshot withheld<br><span>Hidden automatically: ${why}</span></div>
                <figcaption>${cap}</figcaption>
              </figure>`;
            }
            const lbIdx = registerLightboxCapture(hash, capText);
            const imgUrl = `/captures/${encodeURIComponent(hash)}?token=${encodeURIComponent(token)}`;
            return `<figure class="card">
              <button type="button" class="capture-trigger" data-capture-index="${lbIdx}" aria-label="Zoom screenshot: ${cap}">
                <img src="${imgUrl}" alt="Screenshot: ${cap}" loading="lazy">
                <span class="zoom-hint" aria-hidden="true">Click to zoom</span>
              </button>
              <figcaption>${cap} · <code class="hash-code">${escapeHtml(hash.slice(0, 12))}</code></figcaption>
            </figure>`;
          })
          .join("\n")
      : allowedCaptureHashes.size > 0
        ? [...allowedCaptureHashes]
            .map((hash, idx) => {
              const capText = `Screenshot #${idx + 1}`;
              const lbIdx = registerLightboxCapture(hash, capText);
              const imgUrl = `/captures/${encodeURIComponent(hash)}?token=${encodeURIComponent(token)}`;
              return `<figure class="card">
                <button type="button" class="capture-trigger" data-capture-index="${lbIdx}" aria-label="Zoom ${escapeHtml(capText)}">
                  <img src="${imgUrl}" alt="${escapeHtml(capText)}" loading="lazy">
                  <span class="zoom-hint" aria-hidden="true">Click to zoom</span>
                </button>
                <figcaption>${escapeHtml(capText)} · <code class="hash-code">${escapeHtml(hash.slice(0, 12))}</code></figcaption>
              </figure>`;
            })
            .join("\n")
        : `<p class="muted">No screenshots recorded in this run.</p>`;

  // Ensure any non-withheld capture linked from a finding (even if absent from replay) is lightboxable.
  for (const f of bundle.findings) {
    for (const h of f.evidence_hashes) {
      if (allowedCaptureHashes.has(h) && !lightboxIndexByHash.has(h)) {
        registerLightboxCapture(h, `Screenshot ${h.slice(0, 12)}`);
      }
    }
  }

  const notesBannerParts: string[] = [];
  if (notesWarning) notesBannerParts.push(notesWarning);
  if (resolvedNotes.runMismatch) {
    notesBannerParts.push("Local notes.json run ID does not match this bundle; showing hash-only fallback.");
  }
  const notesBannerHtml =
    notesBannerParts.length > 0
      ? `<p class="note-warn" role="status">${escapeHtml(notesBannerParts.join(" "))}</p>`
      : "";

  const limitsHtml =
    bundle.limits.length === 0
      ? ""
      : `<section class="section">
          <h2>What couldn't be verified</h2>
          <ul class="limits-list">
            ${bundle.limits
              .map((l) => {
                const resolved = resolvedNotes.limits.get(l.id);
                if (resolved?.status === "verified") {
                  return `<li>${escapeHtml(resolved.note.summary)} <code class="muted">${escapeHtml(l.id)}</code></li>`;
                }
                const mismatchBadge =
                  resolved?.status === "mismatch"
                    ? ` <span class="pill warn">note hash mismatch</span>`
                    : "";
                return `<li><strong><code>${escapeHtml(l.id)}</code></strong>${mismatchBadge} <span class="muted">(sealed hash <code>${escapeHtml(l.summary_hash.slice(0, 12))}</code>)</span></li>`;
              })
              .join("\n")}
          </ul>
        </section>`;

  const findingsHtml =
    bundle.findings.length === 0
      ? `<div class="empty-state">No issues reported in this run. Inspect the screenshots above, then copy the command below when you're ready to post to GitHub.</div>`
      : bundle.findings
          .map((f) => {
            const hd = f.human_decision;
            const resolved = resolvedNotes.findings.get(f.id);
            const isDismissed = hd?.validity === "dismissed";
            const selOpt = (val: string, current: string | null, label: string) =>
              `<option value="${escapeHtml(val)}"${current === val ? " selected" : ""}>${escapeHtml(label)}</option>`;
            const retestsHtml =
              f.retests.length === 0
                ? ""
                : `<div class="muted retest-line">Retests: ${f.retests.map((r) => `<code>${escapeHtml(r.run_id)}</code>: ${escapeHtml(r.outcome)}`).join(", ")}</div>`;
            const titleHtml =
              resolved?.status === "verified"
                ? `<strong class="finding-title">${escapeHtml(resolved.note.title)}</strong> <code class="finding-id">${escapeHtml(f.id)}</code>`
                : `<strong class="finding-title">Finding <code>${escapeHtml(f.id)}</code></strong>`;
            const noteStatusHtml =
              resolved?.status === "mismatch"
                ? `<span class="pill warn">note hash mismatch</span>`
                : "";
            const summaryHtml =
              resolved?.status === "verified" && resolved.note.summary !== ""
                ? `<p class="finding-summary">${escapeHtml(resolved.note.summary)}</p>`
                : "";
            const linkedHashes = f.evidence_hashes.filter((h) => allowedCaptureHashes.has(h));
            const linkedCapturesHtml =
              linkedHashes.length === 0
                ? ""
                : `<div class="finding-thumbs">
                    ${linkedHashes
                      .map((hash) => {
                        const lbIdx = lightboxIndexByHash.get(hash) ?? 0;
                        const item = lightboxCaptures[lbIdx];
                        const imgUrl = `/captures/${encodeURIComponent(hash)}?token=${encodeURIComponent(token)}`;
                        const caption = item?.caption ?? `Screenshot ${hash.slice(0, 12)}`;
                        return `<figure class="thumb-card">
                          <button type="button" class="capture-trigger" data-capture-index="${lbIdx}" aria-label="Zoom linked screenshot: ${escapeHtml(caption)}">
                            <img src="${imgUrl}" alt="${escapeHtml(caption)}" loading="lazy">
                          </button>
                          <figcaption>${escapeHtml(caption)}</figcaption>
                        </figure>`;
                      })
                      .join("\n")}
                  </div>`;
            return `<article class="finding" data-finding-id="${escapeHtml(f.id)}">
              <div class="finding-head">
                ${titleHtml}
                <span class="pill">${escapeHtml(humanBasisLabel(f.basis))}</span>
                ${f.withdrawn_by_agent ? '<span class="pill warn">Withdrawn by agent</span>' : ""}
                ${noteStatusHtml}
              </div>
              ${summaryHtml}
              ${linkedCapturesHtml}
              ${retestsHtml}
              <div class="controls">
                <label>Decision
                  <select name="validity" aria-expanded="${isDismissed ? "true" : "false"}">
                    ${selOpt("", hd?.validity ?? null, "Undecided")}
                    ${selOpt("confirmed", hd?.validity ?? null, "Confirm bug")}
                    ${selOpt("disputed", hd?.validity ?? null, "Needs discussion")}
                    ${selOpt("dismissed", hd?.validity ?? null, "Dismiss")}
                  </select>
                </label>
                <label>Impact
                  <select name="severity">
                    ${selOpt("", hd?.severity ?? null, "None")}
                    ${selOpt("critical", hd?.severity ?? null, "Critical")}
                    ${selOpt("high", hd?.severity ?? null, "High")}
                    ${selOpt("medium", hd?.severity ?? null, "Medium")}
                    ${selOpt("low", hd?.severity ?? null, "Low")}
                  </select>
                </label>
                <label>Next step
                  <select name="plan">
                    ${selOpt("", hd?.plan ?? null, "None")}
                    ${selOpt("fix", hd?.plan ?? null, "Fix before merge")}
                    ${selOpt("later", hd?.plan ?? null, "Follow up later")}
                    ${selOpt("accept-risk", hd?.plan ?? null, "Accept risk")}
                    ${selOpt("wont-fix", hd?.plan ?? null, "Won't fix")}
                  </select>
                </label>
              </div>
              <div class="dismissal-wrap"${isDismissed ? "" : " hidden"}>
                <label>Why dismiss this? <span class="muted">(optional — no emails, @-mentions, or secrets)</span>
                  <input type="text" name="dismissalReason" maxlength="240" value="${escapeHtml(hd?.dismissal_reason ?? "")}" placeholder="e.g. Expected behavior for feature flag">
                </label>
              </div>
              <p class="finding-error" role="alert" hidden></p>
            </article>`;
          })
          .join("\n");

  const checkedShort = bundle.change.checked_sha ? bundle.change.checked_sha.slice(0, 7) : null;
  const headShort = bundle.change.head_sha ? bundle.change.head_sha.slice(0, 7) : null;
  const commitPill =
    bundle.change.build_state === "changed"
      ? `Build changed mid-run`
      : checkedShort !== null && headShort !== null && checkedShort === headShort && bundle.change.pr_head_served === true
        ? `Matches PR head ${checkedShort}`
        : checkedShort !== null
          ? `Commit ${checkedShort}`
          : `Build unverified`;

  const screenshotSummaryPill =
    withheldCount > 0
      ? `${lightboxCaptures.length} screenshot${lightboxCaptures.length === 1 ? "" : "s"} · ${withheldCount} hidden for privacy`
      : `${lightboxCaptures.length} screenshot${lightboxCaptures.length === 1 ? "" : "s"}`;

  const assertionChecks = bundle.checks.filter((c) => c.id.startsWith("chk-assert-"));
  const assertionsPassedCount = assertionChecks.filter((c) => c.outcome === "passed").length;
  const assertionsHtml =
    assertionChecks.length === 0
      ? ""
      : `<section class="section" aria-label="Deterministic assertions">
          <h2>Deterministic Assertions (${assertionsPassedCount}/${assertionChecks.length} passed)</h2>
          <ul class="limits-list">
            ${assertionChecks
              .map((c) => {
                const resolved = resolvedNotes.checks.get(c.id);
                const tone =
                  c.outcome === "passed" ? "ok" : c.outcome === "failed" ? "danger" : "warn";
                const label =
                  c.outcome === "passed" ? "PASS" : c.outcome === "failed" ? "FAIL" : "UNKNOWN";
                const mismatchBadge =
                  resolved?.status === "mismatch"
                    ? ' <span class="pill warn">note hash mismatch</span>'
                    : "";
                const desc =
                  resolved?.status === "verified"
                    ? `${escapeHtml(resolved.note.text)} — ${escapeHtml(resolved.note.reason)}`
                    : `Assertion <code>${escapeHtml(c.id)}</code> (hash <code>${escapeHtml(c.text_hash.slice(0, 12))}</code>)${mismatchBadge}`;
                return `<li><span class="pill ${tone}">${label}</span> ${desc}</li>`;
              })
              .join("\n")}
          </ul>
        </section>`;

  const checksAuditHtml =
    bundle.checks.length === 0
      ? ""
      : `<h3>Checks (${bundle.checks.length})</h3>
         <ul>
           ${bundle.checks
             .map((c) => {
               const resolved = resolvedNotes.checks.get(c.id);
               const desc =
                 resolved?.status === "verified"
                   ? `${escapeHtml(resolved.note.text)} — ${escapeHtml(resolved.note.reason)}`
                   : `hash <code>${escapeHtml(c.text_hash.slice(0, 12))}</code>`;
               return `<li><code>${escapeHtml(c.id)}</code> · <code>${escapeHtml(c.outcome ?? "unknown")}</code> (${escapeHtml(c.basis ?? "unknown")}): ${desc}</li>`;
             })
             .join("\n")}
         </ul>`;

  const findingHashesAuditHtml =
    bundle.findings.length === 0
      ? ""
      : `<h3>Finding Hashes</h3>
         <ul>
           ${bundle.findings
             .map(
               (f) =>
                 `<li><code>${escapeHtml(f.id)}</code> · basis <code>${escapeHtml(f.basis)}</code> · title_hash <code>${escapeHtml(f.title_hash.slice(0, 12))}</code></li>`,
             )
             .join("\n")}
         </ul>`;

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <title>Fieldstation Triage · ${escapeHtml(prLabel)}</title>
  <style nonce="${nonce}">
    :root {
      color-scheme: light dark;
      --bg-light: #ffffff;
      --bg-dark: #0f1117;
      --surface-light: #f6f8fa;
      --surface-dark: #161b22;
      --border-light: #d0d7de;
      --border-dark: #30363d;
      --text-light: #1f2328;
      --text-dark: #e6edf3;
      --muted-light: #59636e;
      --muted-dark: #8b949e;
      --accent-light: #1d4ed8;
      --accent-dark: #3b82f6;
      --ok-light: #15803d;
      --ok-dark: #4ade80;
      --warn-light: #b45309;
      --warn-dark: #fbbf24;
      --danger-light: #b91c1c;
      --danger-dark: #f87171;

      --bg: var(--bg-light);
      --surface: var(--surface-light);
      --border: var(--border-light);
      --text: var(--text-light);
      --muted: var(--muted-light);
      --accent: var(--accent-light);
      --ok: var(--ok-light);
      --warn: var(--warn-light);
      --danger: var(--danger-light);

      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", system-ui, sans-serif;
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: var(--bg-dark);
        --surface: var(--surface-dark);
        --border: var(--border-dark);
        --text: var(--text-dark);
        --muted: var(--muted-dark);
        --accent: var(--accent-dark);
        --ok: var(--ok-dark);
        --warn: var(--warn-dark);
        --danger: var(--danger-dark);
      }
    }
    @supports (color: light-dark(white, black)) {
      :root {
        --bg: light-dark(var(--bg-light), var(--bg-dark));
        --surface: light-dark(var(--surface-light), var(--surface-dark));
        --border: light-dark(var(--border-light), var(--border-dark));
        --text: light-dark(var(--text-light), var(--text-dark));
        --muted: light-dark(var(--muted-light), var(--muted-dark));
        --accent: light-dark(var(--accent-light), var(--accent-dark));
        --ok: light-dark(var(--ok-light), var(--ok-dark));
        --warn: light-dark(var(--warn-light), var(--warn-dark));
        --danger: light-dark(var(--danger-light), var(--danger-dark));
      }
    }

    *, *::before, *::after { box-sizing: border-box; }
    [hidden] { display: none !important; }
    body {
      margin: 0 auto;
      max-width: 1080px;
      padding: 20px 18px 64px;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }
    header {
      border-bottom: 1px solid var(--border);
      padding-bottom: 16px;
      margin-bottom: 22px;
    }
    .title-row {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 10px 12px;
      margin-bottom: 6px;
    }
    h1 { margin: 0; font-size: 1.35rem; font-weight: 700; }
    h2 { margin: 0 0 12px; font-size: 1.08rem; font-weight: 650; }
    h3 { margin: 14px 0 6px; font-size: 0.92rem; }
    .section { margin-top: 26px; }
    .verdict-detail { margin: 0 0 12px; font-size: 0.96rem; color: var(--text); }
    .meta { display: flex; flex-wrap: wrap; gap: 8px; font-size: 0.85rem; }
    .pill {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      padding: 2px 10px;
      border-radius: 999px;
      font-size: 0.8rem;
      font-weight: 500;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text);
    }
    .pill.ok { border-color: var(--ok); color: var(--ok); }
    .pill.warn { border-color: var(--warn); color: var(--warn); }
    .pill.danger { border-color: var(--danger); color: var(--danger); }
    .muted { color: var(--muted); font-size: 0.88rem; }
    .sr-only {
      position: absolute;
      width: 1px;
      height: 1px;
      padding: 0;
      margin: -1px;
      overflow: hidden;
      clip: rect(0, 0, 0, 0);
      white-space: nowrap;
      border: 0;
    }

    .note-warn {
      margin: 12px 0 0;
      padding: 10px 12px;
      border-radius: 8px;
      border: 1px solid var(--warn);
      background: var(--surface);
      font-size: 0.88rem;
    }
    .limits-list { margin: 0; padding-left: 20px; }
    .limits-list li { margin-bottom: 6px; }

    .grid {
      display: grid;
      grid-template-columns: repeat(auto-fill, minmax(260px, 1fr));
      gap: 14px;
    }
    .card {
      margin: 0;
      border: 1px solid var(--border);
      border-radius: 10px;
      overflow: hidden;
      background: var(--surface);
      display: flex;
      flex-direction: column;
    }
    .capture-trigger {
      position: relative;
      display: block;
      width: 100%;
      padding: 0;
      border: 0;
      background: #111;
      cursor: zoom-in;
      text-align: left;
    }
    .capture-trigger img { width: 100%; display: block; aspect-ratio: 16 / 10; object-fit: cover; }
    .zoom-hint {
      position: absolute;
      right: 8px;
      bottom: 8px;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 0.74rem;
      background: rgba(0, 0, 0, 0.72);
      color: #fff;
      opacity: 0;
      transition: opacity 0.15s ease;
    }
    .capture-trigger:hover .zoom-hint,
    .capture-trigger:focus-visible .zoom-hint { opacity: 1; }
    .card figcaption { padding: 10px 12px; font-size: 0.83rem; color: var(--muted); }
    .hash-code { font-size: 0.78rem; }
    .withheld-box {
      aspect-ratio: 16 / 10;
      display: flex;
      flex-direction: column;
      align-items: center;
      justify-content: center;
      padding: 16px;
      text-align: center;
      font-weight: 600;
      color: var(--warn);
      background: color-mix(in srgb, var(--warn) 10%, var(--surface));
    }
    .withheld-box span { display: inline-block; margin-top: 4px; font-weight: 400; font-size: 0.84rem; color: var(--text); }

    .empty-state {
      padding: 16px;
      border-radius: 10px;
      border: 1px dashed var(--border);
      background: var(--surface);
      color: var(--muted);
      font-size: 0.92rem;
    }
    .finding {
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px;
      margin-bottom: 14px;
      background: var(--surface);
    }
    .finding-head {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
      margin-bottom: 8px;
    }
    .finding-title { font-size: 1.02rem; }
    .finding-id { font-size: 0.82rem; color: var(--muted); }
    .finding-summary { margin: 0 0 12px; font-size: 0.94rem; }
    .finding-thumbs { display: flex; flex-wrap: wrap; gap: 10px; margin: 0 0 12px; }
    .thumb-card {
      margin: 0;
      width: 176px;
      border: 1px solid var(--border);
      border-radius: 8px;
      overflow: hidden;
      background: var(--bg);
    }
    .thumb-card .capture-trigger img { aspect-ratio: 16 / 10; height: 96px; }
    .thumb-card figcaption { padding: 6px 8px; font-size: 0.76rem; color: var(--muted); }
    .retest-line { margin-bottom: 10px; }

    .controls {
      display: grid;
      grid-template-columns: repeat(3, minmax(0, 1fr));
      gap: 10px;
    }
    .controls label,
    .dismissal-wrap label {
      display: flex;
      flex-direction: column;
      gap: 4px;
      font-size: 0.84rem;
      font-weight: 500;
    }
    .dismissal-wrap { margin-top: 10px; }
    select, input[type=text] {
      width: 100%;
      padding: 8px 10px;
      border-radius: 6px;
      border: 1px solid var(--border);
      background: var(--bg);
      color: var(--text);
      font: inherit;
      font-size: 0.9rem;
    }
    .finding-error {
      margin: 10px 0 0;
      padding: 8px 10px;
      border-radius: 6px;
      border: 1px solid var(--danger);
      color: var(--danger);
      background: var(--bg);
      font-size: 0.86rem;
      font-weight: 500;
    }

    .actions {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      margin-top: 18px;
      align-items: center;
    }
    button {
      padding: 8px 14px;
      border-radius: 7px;
      border: 1px solid var(--border);
      cursor: pointer;
      font: inherit;
      font-size: 0.9rem;
      font-weight: 600;
      background: var(--surface);
      color: var(--text);
    }
    button.primary {
      background: var(--accent);
      color: #fff;
      border-color: var(--accent);
    }
    button:hover { filter: brightness(0.96); }
    button:focus-visible,
    select:focus-visible,
    input:focus-visible,
    summary:focus-visible {
      outline: 2px solid var(--accent);
      outline-offset: 2px;
    }
    #status { font-size: 0.9rem; font-weight: 500; }

    .handoff-box {
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px;
      background: var(--surface);
    }
    .publish-row {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 10px 12px;
      margin-bottom: 12px;
    }
    .publish-blocked {
      margin: 0 0 12px;
      padding: 9px 12px;
      border-radius: 8px;
      border: 1px solid var(--warn);
      background: var(--bg);
      color: var(--text);
      font-size: 0.88rem;
    }
    .publish-error {
      margin: 0 0 12px;
      padding: 9px 12px;
      border-radius: 8px;
      border: 1px solid var(--danger);
      background: var(--bg);
      color: var(--danger);
      font-size: 0.88rem;
      font-weight: 500;
    }
    .publish-result {
      margin: 0 0 14px;
      padding: 12px 14px;
      border-radius: 8px;
      border: 1px solid var(--ok);
      background: var(--bg);
      font-size: 0.88rem;
    }
    .publish-result h3 { margin: 0 0 8px; font-size: 0.94rem; color: var(--ok); }
    .publish-result ul { margin: 0; padding-left: 18px; }
    .publish-result li { margin-bottom: 4px; }
    .publish-result a { color: var(--accent); font-weight: 500; }
    .handoff-divider {
      border: 0;
      border-top: 1px solid var(--border);
      margin: 14px 0 12px;
    }
    .handoff-note { margin: 0 0 10px; font-size: 0.9rem; color: var(--muted); }
    .cmd-row {
      display: flex;
      align-items: stretch;
      gap: 10px;
    }
    pre.cmd {
      margin: 0;
      flex: 1;
      padding: 10px 12px;
      border-radius: 7px;
      border: 1px solid var(--border);
      background: var(--bg);
      overflow-x: auto;
      font-size: 0.85rem;
      line-height: 1.45;
    }
    button:disabled {
      opacity: 0.55;
      cursor: not-allowed;
    }

    details.audit-details {
      margin-top: 26px;
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 10px 14px;
      background: var(--surface);
    }
    details.audit-details summary {
      cursor: pointer;
      font-weight: 600;
      font-size: 0.9rem;
      color: var(--muted);
    }
    .audit-body {
      margin-top: 12px;
      padding-top: 10px;
      border-top: 1px solid var(--border);
      font-size: 0.85rem;
    }
    .audit-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
      gap: 8px 16px;
      margin: 0 0 8px;
    }
    .audit-grid > div { min-width: 0; }
    .audit-full { grid-column: 1 / -1; }
    .audit-body code { overflow-wrap: anywhere; }
    .audit-body ul { margin: 4px 0 0; padding-left: 18px; }

    dialog:modal {
      overscroll-behavior: contain;
    }
    dialog::backdrop {
      background-color: rgba(0, 0, 0, 0.72);
      backdrop-filter: blur(2px);
      overflow: hidden;
      overscroll-behavior: contain;
    }
    dialog.lightbox {
      width: min(94vw, 1180px);
      max-height: 92vh;
      padding: 0;
      border: 1px solid var(--border);
      border-radius: 12px;
      background: var(--bg);
      color: var(--text);
      overflow: hidden;
    }
    dialog.confirm-dialog {
      width: min(92vw, 540px);
      max-height: 90vh;
      padding: 0;
      border: 1px solid var(--border);
      border-radius: 12px;
      background: var(--bg);
      color: var(--text);
      overflow: auto;
    }
    .confirm-body {
      padding: 20px;
    }
    .confirm-body h1 {
      margin: 0 0 8px;
      font-size: 1.15rem;
      font-weight: 700;
    }
    .confirm-lead {
      margin: 0 0 14px;
      font-size: 0.9rem;
      color: var(--muted);
    }
    .confirm-summary {
      margin: 0 0 14px;
      padding: 12px 14px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--surface);
      display: grid;
      grid-template-columns: auto 1fr;
      gap: 8px 14px;
      font-size: 0.88rem;
    }
    .confirm-summary dt {
      font-weight: 600;
      color: var(--muted);
    }
    .confirm-summary dd {
      margin: 0;
      min-width: 0;
      overflow-wrap: anywhere;
    }
    .confirm-guardrail {
      margin: 0 0 16px;
      font-size: 0.83rem;
      color: var(--muted);
    }
    .confirm-actions {
      display: flex;
      flex-wrap: wrap;
      justify-content: flex-end;
      gap: 10px;
    }
    .lightbox-bar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px 12px;
      padding: 10px 14px;
      border-bottom: 1px solid var(--border);
      background: var(--surface);
    }
    .lightbox-meta {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 8px;
      font-size: 0.88rem;
      min-width: 0;
    }
    .lightbox-controls { display: flex; flex-wrap: wrap; gap: 6px; }
    .lightbox-controls button { padding: 5px 10px; font-size: 0.84rem; }
    .lightbox-stage {
      max-height: calc(92vh - 60px);
      overflow: auto;
      padding: 14px;
      background: #0b0d12;
      text-align: center;
    }
    .lightbox-stage img {
      max-width: 100%;
      max-height: calc(92vh - 96px);
      width: auto;
      height: auto;
      border-radius: 4px;
      cursor: zoom-in;
    }
    .lightbox-stage.zoomed img {
      max-width: none;
      max-height: none;
      cursor: zoom-out;
    }

    @media (max-width: 640px) {
      body { padding: 14px 12px 48px; }
      .controls { grid-template-columns: 1fr; }
      .grid { grid-template-columns: 1fr; }
      .cmd-row { flex-direction: column; }
      .actions { flex-direction: column; align-items: stretch; }
      .thumb-card { width: 140px; }
    }
  </style>
</head>
<body>
  <header>
    <div class="title-row">
      <h1>Review · ${escapeHtml(prLabel)}</h1>
      <span id="verdict-badge" class="pill ${verdict.tone}">${escapeHtml(verdict.badge)}</span>
    </div>
    <p id="verdict-detail" class="verdict-detail">${escapeHtml(verdict.detail)}</p>
    <div class="meta">
      <span class="pill">${escapeHtml(commitPill)}</span>
      <span class="pill">${escapeHtml(screenshotSummaryPill)}</span>
      <span class="pill">${bundle.findings.length === 0 ? "No findings" : `${bundle.findings.length} finding${bundle.findings.length === 1 ? "" : "s"}`}</span>
      <span class="pill">Run <code>${escapeHtml(bundle.run.id)}</code></span>
    </div>
    ${notesBannerHtml}
  </header>

  ${limitsHtml}

  ${assertionsHtml}

  <section class="section">
    <h2>Screenshots</h2>
    <div class="grid">${captureCardsHtml}</div>
  </section>

  <section class="section">
    <h2>Findings</h2>
    ${findingsHtml}
    <div class="actions">
      ${bundle.findings.length > 0 ? '<button id="save-btn" class="primary" type="button">Save decisions</button>' : ""}
      <button id="finish-btn" type="button">Finish &amp; close</button>
      <span id="dirty-pill" class="pill warn" hidden>Unsaved changes</span>
      <span id="status" role="status" aria-live="polite"></span>
    </div>
  </section>

  ${
    handoff !== null
      ? `<section class="section">
          <h2>Post to GitHub (human-gated)</h2>
          <div class="handoff-box">
            ${
              publishPreview !== null
                ? `<div class="publish-row">
                    <button id="publish-open-btn" class="primary" type="button"${publishPreview.eligible ? "" : ' disabled aria-describedby="publish-blocked-reason"'}>Post to GitHub…</button>
                    <span id="publish-inline-status" class="muted" role="status" aria-live="polite"></span>
                  </div>
                  <p id="publish-blocked-reason" class="publish-blocked" role="status"${publishPreview.eligible || publishPreview.blockedReason === null ? " hidden" : ""}>${escapeHtml(publishPreview.blockedReason ?? "")}</p>
                  <p id="publish-error" class="publish-error" role="alert" hidden></p>
                  <div id="publish-result" class="publish-result" role="status" aria-live="polite"${lastPublished === null ? " hidden" : ""}></div>
                  <hr class="handoff-divider">`
                : ""
            }
            <p id="handoff-note" class="handoff-note">${
              handoff.ingested
                ? "Fieldstation never posts automatically. Copy and run this command when you're ready:"
                : "Fieldstation never posts automatically. Copy and run this command to record this run and publish to the PR:"
            }</p>
            <div class="cmd-row">
              <pre id="handoff-cmd" class="cmd">${escapeHtml(handoff.cmd)}</pre>
              <button id="copy-cmd-btn" type="button">Copy command</button>
            </div>
            <span id="copy-status" class="sr-only" aria-live="polite"></span>
          </div>
        </section>`
      : ""
  }

  <details class="audit-details">
    <summary>Technical &amp; audit details</summary>
    <div class="audit-body">
      <div class="audit-grid">
        <div><strong>Claim:</strong> <code id="audit-claim">${escapeHtml(grade.claim)}</code></div>
        <div><strong>Provenance:</strong> <code id="audit-provenance">${escapeHtml(grade.provenance)}</code></div>
        <div><strong>Sufficiency:</strong> <code id="audit-sufficiency">${escapeHtml(grade.sufficiency)}</code></div>
        <div><strong>Build state:</strong> <code>${escapeHtml(bundle.change.build_state)}</code> (served: <code>${escapeHtml(String(bundle.change.pr_head_served))}</code>)</div>
        <div><strong>Run kind:</strong> <code>${escapeHtml(bundle.run.kind)}</code></div>
        <div><strong>Executor:</strong> <code>${escapeHtml(bundle.execution.executor_kind)}</code> (${escapeHtml(bundle.execution.confinement)})</div>
        <div class="audit-full"><strong>Head SHA:</strong> <code>${escapeHtml(bundle.change.head_sha ?? "unknown")}</code></div>
        <div class="audit-full"><strong>Checked SHA:</strong> <code>${escapeHtml(bundle.change.checked_sha ?? "unknown")}</code></div>
        <div class="audit-full"><strong>Bundle SHA-256:</strong> <code id="audit-bundle-sha">${escapeHtml(bundle.integrity.bundle_sha256)}</code></div>
      </div>
      <p><strong>Guarantees:</strong> ${escapeHtml(guaranteesLine(bundle.execution.guarantees))}</p>
      ${checksAuditHtml}
      ${findingHashesAuditHtml}
    </div>
  </details>

  ${
    publishPreview !== null
      ? (() => {
          const defaultSourceDetails = [
            ...(bundle.execution.model !== null && bundle.execution.model.trim() !== ""
              ? [`model: ${bundle.execution.model}`]
              : []),
            `confinement: ${bundle.execution.confinement}`,
          ];
          const sourceSummaryText =
            publishPreview.sourceSummary ??
            `${bundle.execution.executor_kind} (${defaultSourceDetails.join(", ")}) · run ${bundle.run.id}`;
          const surfacesText =
            publishPreview.surfaces !== undefined && publishPreview.surfaces.length > 0
              ? publishPreview.surfaces.join(" · ")
              : "Commit status (Fieldstation) · PR comment (upserted) · Markdown PR Artifact (verification-brief)";
          const attachmentsText = `${publishPreview.attachmentCount} verified screenshot${publishPreview.attachmentCount === 1 ? "" : "s"} · ${publishPreview.withheldCount} withheld excluded · notes.json excluded · zero secrets / zero PII`;
          return `<dialog id="publish-dialog" class="confirm-dialog" aria-labelledby="publish-dialog-title">
          <div class="confirm-body">
            <h1 id="publish-dialog-title">Post verification to GitHub?</h1>
            <p class="confirm-lead">Nothing is sent until you confirm below. Review the 3-part approval summary:</p>
            <dl class="confirm-summary">
              <dt>1. Produced by</dt>
              <dd><code id="pub-dlg-source">${escapeHtml(sourceSummaryText)}</code></dd>
              <dt>2. Pull request</dt>
              <dd><code id="pub-dlg-pr">${escapeHtml(publishPreview.pr)}</code></dd>
              <dt>Target commit</dt>
              <dd><code id="pub-dlg-sha">${escapeHtml(publishPreview.targetSha ?? "unknown")}</code></dd>
              <dt>GitHub surfaces</dt>
              <dd id="pub-dlg-surfaces">${escapeHtml(surfacesText)}</dd>
              <dt>Commit status</dt>
              <dd><span id="pub-dlg-status-pill" class="pill ${publishPreview.statusState === "success" ? "ok" : publishPreview.statusState === "failure" ? "danger" : "warn"}">${escapeHtml(publishPreview.statusState)}</span> <span id="pub-dlg-status-summary">${escapeHtml(publishPreview.statusSummary)}</span></dd>
              <dt>3. Data leaving</dt>
              <dd id="pub-dlg-attachments">${escapeHtml(attachmentsText)}</dd>
              <dt>Local ledger</dt>
              <dd id="pub-dlg-ledger">${escapeHtml(
                publishPreview.willIngest
                  ? "Will record this run in the local PR ledger first, then publish"
                  : "Already recorded in the local PR ledger",
              )}</dd>
            </dl>
            <p class="confirm-guardrail">Published locally as <code>claimed</code> verification by a human operator. Never marks human sign-off automatically, and never uploads withheld screenshots, <code>notes.json</code>, secrets, or PII.</p>
            <p id="pub-dlg-error" class="publish-error" role="alert" hidden></p>
            <div class="confirm-actions">
              <button id="pub-dlg-cancel" type="button" autofocus>Cancel</button>
              <button id="pub-dlg-confirm" class="primary" type="button">Confirm &amp; post to GitHub</button>
            </div>
          </div>
        </dialog>`;
        })()
      : ""
  }

  <dialog id="lightbox" class="lightbox" closedby="any" aria-labelledby="lightbox-caption">
    <div class="lightbox-bar">
      <div class="lightbox-meta">
        <strong id="lightbox-counter"></strong>
        <span id="lightbox-caption"></span>
        <code id="lightbox-hash" class="hash-code"></code>
      </div>
      <div class="lightbox-controls">
        <button id="lb-prev" type="button" aria-label="Previous screenshot">← Prev</button>
        <button id="lb-next" type="button" aria-label="Next screenshot">Next →</button>
        <button id="lb-zoom" type="button" aria-pressed="false">100% zoom</button>
        <button id="lb-close" type="button" aria-label="Close screenshot preview">Close ×</button>
      </div>
    </div>
    <div id="lightbox-stage" class="lightbox-stage">
      <img id="lightbox-img" alt="">
    </div>
  </dialog>

  <script nonce="${nonce}">
    const TOKEN = ${safeJsonScript(token)};
    const CAPTURES = ${safeJsonScript(lightboxCaptures)};
    let currentBundleSha = ${safeJsonScript(bundle.integrity.bundle_sha256)};
    let currentPublishPreview = ${safeJsonScript(publishPreview)};
    let currentPublished = ${safeJsonScript(lastPublished)};
    const statusEl = document.getElementById("status");
    const dirtyPill = document.getElementById("dirty-pill");
    const saveBtn = document.getElementById("save-btn");
    const finishBtn = document.getElementById("finish-btn");
    const copyBtn = document.getElementById("copy-cmd-btn");
    const handoffCmdEl = document.getElementById("handoff-cmd");
    const handoffNoteEl = document.getElementById("handoff-note");
    const copyStatusEl = document.getElementById("copy-status");
    const verdictBadgeEl = document.getElementById("verdict-badge");
    const verdictDetailEl = document.getElementById("verdict-detail");
    const auditClaimEl = document.getElementById("audit-claim");
    const auditBundleShaEl = document.getElementById("audit-bundle-sha");
    const publishOpenBtn = document.getElementById("publish-open-btn");
    const publishInlineStatusEl = document.getElementById("publish-inline-status");
    const publishBlockedEl = document.getElementById("publish-blocked-reason");
    const publishErrorEl = document.getElementById("publish-error");
    const publishResultEl = document.getElementById("publish-result");
    const publishDialog = document.getElementById("publish-dialog");
    const pubDlgSourceEl = document.getElementById("pub-dlg-source");
    const pubDlgPrEl = document.getElementById("pub-dlg-pr");
    const pubDlgShaEl = document.getElementById("pub-dlg-sha");
    const pubDlgSurfacesEl = document.getElementById("pub-dlg-surfaces");
    const pubDlgStatusPillEl = document.getElementById("pub-dlg-status-pill");
    const pubDlgStatusSummaryEl = document.getElementById("pub-dlg-status-summary");
    const pubDlgAttachmentsEl = document.getElementById("pub-dlg-attachments");
    const pubDlgLedgerEl = document.getElementById("pub-dlg-ledger");
    const pubDlgErrorEl = document.getElementById("pub-dlg-error");
    const pubDlgCancelBtn = document.getElementById("pub-dlg-cancel");
    const pubDlgConfirmBtn = document.getElementById("pub-dlg-confirm");

    const cards = Array.from(document.querySelectorAll(".finding"));
    let finishWarnedDirty = false;

    function readCardDecision(card) {
      const val = (name) => {
        const el = card.querySelector('[name="' + name + '"]');
        const v = el ? el.value.trim() : "";
        return v === "" ? null : v;
      };
      const validity = val("validity");
      return {
        findingId: card.getAttribute("data-finding-id"),
        validity,
        severity: val("severity"),
        plan: val("plan"),
        dismissalReason: validity === "dismissed" ? val("dismissalReason") : null,
      };
    }

    function snapshotDecisions() {
      return JSON.stringify(cards.map(readCardDecision));
    }

    let savedSnapshot = snapshotDecisions();
    function updateDirtyState() {
      const dirty = snapshotDecisions() !== savedSnapshot;
      if (dirtyPill) dirtyPill.hidden = !dirty;
      if (!dirty) finishWarnedDirty = false;
      return dirty;
    }

    function clearCardError(card) {
      const errEl = card.querySelector(".finding-error");
      if (errEl) {
        errEl.textContent = "";
        errEl.hidden = true;
      }
    }

    function showCardError(findingId, msg) {
      const card = cards.find((c) => c.getAttribute("data-finding-id") === findingId);
      if (!card) return;
      const errEl = card.querySelector(".finding-error");
      if (errEl) {
        errEl.textContent = msg;
        errEl.hidden = false;
      }
    }

    // Conditional dismissal note visibility + dirty tracking
    for (const card of cards) {
      const validityEl = card.querySelector('select[name="validity"]');
      const dismissWrap = card.querySelector(".dismissal-wrap");
      const syncDismissal = () => {
        const isDismissed = validityEl && validityEl.value === "dismissed";
        if (dismissWrap) dismissWrap.hidden = !isDismissed;
        if (validityEl) validityEl.setAttribute("aria-expanded", isDismissed ? "true" : "false");
      };
      syncDismissal();
      card.addEventListener("change", () => {
        syncDismissal();
        clearCardError(card);
        updateDirtyState();
      });
      card.addEventListener("input", () => {
        clearCardError(card);
        updateDirtyState();
      });
    }

    if (saveBtn) {
      saveBtn.addEventListener("click", async () => {
        for (const c of cards) clearCardError(c);
        statusEl.textContent = "Saving...";
        const decisions = cards.map(readCardDecision);
        try {
          const res = await fetch("/api/decision", {
            method: "POST",
            headers: { "content-type": "application/json", "x-fieldstation-token": TOKEN },
            body: JSON.stringify({ decisions }),
          });
          const data = await res.json();
          if (!res.ok) {
            const msg = data.error || res.statusText;
            if (data.findingId) showCardError(data.findingId, msg);
            statusEl.textContent = "Could not save: " + msg;
            return;
          }
          savedSnapshot = snapshotDecisions();
          updateDirtyState();
          if (data.handoffCmd && handoffCmdEl) {
            handoffCmdEl.textContent = data.handoffCmd;
          }
          if (handoffNoteEl && typeof data.ingested === "boolean") {
            handoffNoteEl.textContent = data.ingested
              ? "Fieldstation never posts automatically. Copy and run this command when you're ready:"
              : "Fieldstation never posts automatically. Copy and run this command to record this run and publish to the PR:";
          }
          if (data.verdict && verdictBadgeEl && verdictDetailEl) {
            verdictBadgeEl.className = "pill " + data.verdict.tone;
            verdictBadgeEl.textContent = data.verdict.badge;
            verdictDetailEl.textContent = data.verdict.detail;
          }
          if (data.claim && auditClaimEl) auditClaimEl.textContent = data.claim;
          if (data.bundleSha256) {
            currentBundleSha = data.bundleSha256;
            if (auditBundleShaEl) auditBundleShaEl.textContent = data.bundleSha256;
          }
          if (data.publishPreview) {
            applyPublishPreview(data.publishPreview);
          }
          statusEl.textContent =
            data.updatedCount === 0
              ? "No changes to save."
              : "Saved " + data.updatedCount + " decision" + (data.updatedCount === 1 ? "" : "s") + ".";
        } catch (err) {
          statusEl.textContent = "Request failed: " + String(err);
        }
      });
    }

    if (finishBtn) {
      finishBtn.addEventListener("click", async () => {
        if (updateDirtyState() && !finishWarnedDirty) {
          finishWarnedDirty = true;
          statusEl.textContent = "You have unsaved changes. Click Save decisions first, or click Finish & close again to discard.";
          return;
        }
        statusEl.textContent = "Closing triage server...";
        try {
          await fetch("/api/finish", {
            method: "POST",
            headers: { "content-type": "application/json", "x-fieldstation-token": TOKEN },
            body: "{}",
          });
          statusEl.textContent = "Done. You may close this tab.";
        } catch {
          statusEl.textContent = "Closed.";
        }
      });
    }

    // Human-gated one-click Post to GitHub via native <dialog> confirmation
    function isSafeHttpUrl(raw) {
      return typeof raw === "string" && /^https?:\/\//.test(raw);
    }

    function appendLinkOrText(parent, label, url) {
      if (isSafeHttpUrl(url)) {
        const a = document.createElement("a");
        a.href = url;
        a.target = "_blank";
        a.rel = "noopener noreferrer";
        a.textContent = label;
        parent.appendChild(a);
      } else {
        parent.appendChild(document.createTextNode(label));
      }
    }

    function renderPublishResult(outcome) {
      if (!publishResultEl) return;
      if (!outcome) {
        publishResultEl.hidden = true;
        publishResultEl.textContent = "";
        return;
      }
      publishResultEl.textContent = "";
      const heading = document.createElement("h3");
      heading.textContent =
        "Published to GitHub on " +
        String(outcome.commitSha || "").slice(0, 7) +
        (outcome.ingested ? " (recorded in local PR ledger)" : "");
      publishResultEl.appendChild(heading);

      const list = document.createElement("ul");

      const statusLi = document.createElement("li");
      const statusStrong = document.createElement("strong");
      statusStrong.textContent = "Commit status: ";
      statusLi.appendChild(statusStrong);
      if (outcome.commitStatus && outcome.commitStatus.status === "published") {
        statusLi.appendChild(
          document.createTextNode(
            outcome.commitStatus.context +
              " = " +
              outcome.commitStatus.state +
              " (" +
              outcome.commitStatus.description +
              ")",
          ),
        );
      } else {
        statusLi.appendChild(document.createTextNode("disabled"));
      }
      list.appendChild(statusLi);

      const commentLi = document.createElement("li");
      const commentStrong = document.createElement("strong");
      commentStrong.textContent = "PR comment: ";
      commentLi.appendChild(commentStrong);
      if (outcome.comment && outcome.comment.status !== "disabled") {
        commentLi.appendChild(document.createTextNode(outcome.comment.status + " — "));
        appendLinkOrText(commentLi, outcome.comment.url, outcome.comment.url);
      } else {
        commentLi.appendChild(document.createTextNode("disabled"));
      }
      list.appendChild(commentLi);

      const artLi = document.createElement("li");
      const artStrong = document.createElement("strong");
      artStrong.textContent = "PR Artifact: ";
      artLi.appendChild(artStrong);
      if (outcome.artifact && outcome.artifact.status === "published") {
        if (outcome.artifact.url) {
          artLi.appendChild(document.createTextNode("published — "));
          appendLinkOrText(artLi, outcome.artifact.url, outcome.artifact.url);
        } else {
          artLi.appendChild(document.createTextNode("published"));
        }
      } else if (outcome.artifact && outcome.artifact.status === "skipped") {
        artLi.appendChild(document.createTextNode("skipped (" + outcome.artifact.reason + ")"));
      } else {
        artLi.appendChild(document.createTextNode("disabled"));
      }
      list.appendChild(artLi);

      if (Array.isArray(outcome.notices)) {
        for (const notice of outcome.notices) {
          const nLi = document.createElement("li");
          nLi.textContent = "Notice: " + String(notice);
          list.appendChild(nLi);
        }
      }

      publishResultEl.appendChild(list);
      publishResultEl.hidden = false;
    }

    function applyPublishPreview(preview) {
      currentPublishPreview = preview;
      if (!preview) return;
      if (publishOpenBtn) {
        publishOpenBtn.disabled = !preview.eligible;
        if (preview.eligible) {
          publishOpenBtn.removeAttribute("aria-describedby");
        } else {
          publishOpenBtn.setAttribute("aria-describedby", "publish-blocked-reason");
        }
      }
      if (publishBlockedEl) {
        publishBlockedEl.textContent = preview.blockedReason || "";
        publishBlockedEl.hidden = preview.eligible || !preview.blockedReason;
      }
      if (pubDlgSourceEl && preview.sourceSummary) pubDlgSourceEl.textContent = preview.sourceSummary;
      if (pubDlgPrEl) pubDlgPrEl.textContent = preview.pr;
      if (pubDlgShaEl) pubDlgShaEl.textContent = preview.targetSha || "unknown";
      if (pubDlgSurfacesEl && Array.isArray(preview.surfaces) && preview.surfaces.length > 0) {
        pubDlgSurfacesEl.textContent = preview.surfaces.join(" · ");
      }
      if (pubDlgStatusPillEl) {
        const tone =
          preview.statusState === "success" ? "ok" : preview.statusState === "failure" ? "danger" : "warn";
        pubDlgStatusPillEl.className = "pill " + tone;
        pubDlgStatusPillEl.textContent = preview.statusState;
      }
      if (pubDlgStatusSummaryEl) pubDlgStatusSummaryEl.textContent = preview.statusSummary;
      if (pubDlgAttachmentsEl) {
        const countWord = preview.attachmentCount + " verified screenshot" + (preview.attachmentCount === 1 ? "" : "s");
        pubDlgAttachmentsEl.textContent =
          countWord +
          " · " +
          preview.withheldCount +
          " withheld excluded · notes.json excluded · zero secrets / zero PII";
      }
      if (pubDlgLedgerEl) {
        pubDlgLedgerEl.textContent = preview.willIngest
          ? "Will record this run in the local PR ledger first, then publish"
          : "Already recorded in the local PR ledger";
      }
    }

    if (currentPublished) {
      renderPublishResult(currentPublished);
    }

    if (publishOpenBtn && publishDialog) {
      let publishInFlight = false;

      publishDialog.addEventListener("cancel", (event) => {
        if (publishInFlight) event.preventDefault();
      });

      publishDialog.addEventListener("close", () => {
        publishDialog.returnValue = "";
      });

      publishOpenBtn.addEventListener("click", () => {
        if (publishErrorEl) {
          publishErrorEl.textContent = "";
          publishErrorEl.hidden = true;
        }
        if (updateDirtyState()) {
          if (publishInlineStatusEl) {
            publishInlineStatusEl.textContent =
              "Save your decision changes first before posting to GitHub.";
          }
          return;
        }
        if (publishInlineStatusEl) publishInlineStatusEl.textContent = "";
        if (pubDlgErrorEl) {
          pubDlgErrorEl.textContent = "";
          pubDlgErrorEl.hidden = true;
        }
        if (currentPublishPreview) applyPublishPreview(currentPublishPreview);
        if (!publishDialog.open) publishDialog.showModal();
      });

      if (pubDlgCancelBtn) {
        pubDlgCancelBtn.addEventListener("click", () => {
          if (!publishInFlight) publishDialog.close("cancel");
        });
      }

      if (pubDlgConfirmBtn) {
        pubDlgConfirmBtn.addEventListener("click", async () => {
          if (publishInFlight) return;
          publishInFlight = true;
          pubDlgConfirmBtn.disabled = true;
          if (pubDlgCancelBtn) pubDlgCancelBtn.disabled = true;
          pubDlgConfirmBtn.textContent = "Posting to GitHub…";
          if (pubDlgErrorEl) {
            pubDlgErrorEl.textContent = "";
            pubDlgErrorEl.hidden = true;
          }
          if (publishErrorEl) {
            publishErrorEl.textContent = "";
            publishErrorEl.hidden = true;
          }
          try {
            const res = await fetch("/api/publish", {
              method: "POST",
              headers: { "content-type": "application/json", "x-fieldstation-token": TOKEN },
              body: JSON.stringify({
                confirmed: true,
                runBy: "person",
                bundleSha256: currentBundleSha,
              }),
            });
            const data = await res.json();
            if (!res.ok) {
              const msg = data.error || res.statusText || "Failed to publish to GitHub";
              if (pubDlgErrorEl) {
                pubDlgErrorEl.textContent = msg;
                pubDlgErrorEl.hidden = false;
              }
              if (publishErrorEl) {
                publishErrorEl.textContent = "Could not post to GitHub: " + msg;
                publishErrorEl.hidden = false;
              }
              if (data.publishPreview) applyPublishPreview(data.publishPreview);
              return;
            }
            currentPublished = data.published || null;
            renderPublishResult(currentPublished);
            if (data.publishPreview) applyPublishPreview(data.publishPreview);
            if (data.handoffCmd && handoffCmdEl) handoffCmdEl.textContent = data.handoffCmd;
            if (handoffNoteEl && typeof data.ingested === "boolean") {
              handoffNoteEl.textContent = data.ingested
                ? "Fieldstation never posts automatically. Copy and run this command when you're ready:"
                : "Fieldstation never posts automatically. Copy and run this command to record this run and publish to the PR:";
            }
            if (publishInlineStatusEl) publishInlineStatusEl.textContent = "Posted to GitHub.";
            publishDialog.close("confirm");
          } catch (err) {
            const msg = "Request failed: " + String(err);
            if (pubDlgErrorEl) {
              pubDlgErrorEl.textContent = msg;
              pubDlgErrorEl.hidden = false;
            }
          } finally {
            publishInFlight = false;
            pubDlgConfirmBtn.disabled = false;
            if (pubDlgCancelBtn) pubDlgCancelBtn.disabled = false;
            pubDlgConfirmBtn.textContent = "Confirm & post to GitHub";
          }
        });
      }
    }

    // One-click copy for human-gated publish command
    if (copyBtn && handoffCmdEl) {
      let copyTimer = null;
      copyBtn.addEventListener("click", async () => {
        const text = handoffCmdEl.textContent || "";
        let copied = false;
        if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
          try {
            await navigator.clipboard.writeText(text);
            copied = true;
          } catch {}
        }
        if (!copied) {
          try {
            const ta = document.createElement("textarea");
            ta.value = text;
            ta.setAttribute("readonly", "");
            ta.style.position = "fixed";
            ta.style.opacity = "0";
            document.body.appendChild(ta);
            ta.select();
            copied = document.execCommand("copy");
            document.body.removeChild(ta);
          } catch {}
        }
        copyBtn.textContent = copied ? "Copied!" : "Select & copy";
        if (copyStatusEl) copyStatusEl.textContent = copied ? "Publish command copied to clipboard." : "Could not access clipboard automatically.";
        if (copyTimer) clearTimeout(copyTimer);
        copyTimer = setTimeout(() => {
          copyBtn.textContent = "Copy command";
        }, 2000);
      });
    }

    // Accessible native <dialog> screenshot lightbox with Safari light-dismiss fallback
    const lightbox = document.getElementById("lightbox");
    const lbImg = document.getElementById("lightbox-img");
    const lbCaption = document.getElementById("lightbox-caption");
    const lbCounter = document.getElementById("lightbox-counter");
    const lbHash = document.getElementById("lightbox-hash");
    const lbStage = document.getElementById("lightbox-stage");
    const lbPrev = document.getElementById("lb-prev");
    const lbNext = document.getElementById("lb-next");
    const lbZoom = document.getElementById("lb-zoom");
    const lbClose = document.getElementById("lb-close");
    let currentCaptureIdx = 0;

    function setZoom(zoomed) {
      if (!lbStage || !lbZoom) return;
      lbStage.classList.toggle("zoomed", zoomed);
      lbZoom.setAttribute("aria-pressed", zoomed ? "true" : "false");
      lbZoom.textContent = zoomed ? "Fit to screen" : "100% zoom";
    }

    function showCapture(idx) {
      if (!CAPTURES.length || !lbImg) return;
      currentCaptureIdx = ((idx % CAPTURES.length) + CAPTURES.length) % CAPTURES.length;
      const item = CAPTURES[currentCaptureIdx];
      lbImg.src = item.url;
      lbImg.alt = item.caption;
      if (lbCaption) lbCaption.textContent = item.caption;
      if (lbCounter) lbCounter.textContent = (currentCaptureIdx + 1) + " / " + CAPTURES.length;
      if (lbHash) lbHash.textContent = item.shortHash;
      if (lbPrev) lbPrev.disabled = CAPTURES.length <= 1;
      if (lbNext) lbNext.disabled = CAPTURES.length <= 1;
      setZoom(false);
    }

    if (lightbox && CAPTURES.length > 0) {
      document.addEventListener("click", (event) => {
        const trigger = event.target instanceof Element ? event.target.closest(".capture-trigger") : null;
        if (!trigger) return;
        const idx = Number(trigger.getAttribute("data-capture-index") || "0");
        showCapture(Number.isFinite(idx) ? idx : 0);
        if (!lightbox.open) lightbox.showModal();
      });

      if (lbPrev) lbPrev.addEventListener("click", () => showCapture(currentCaptureIdx - 1));
      if (lbNext) lbNext.addEventListener("click", () => showCapture(currentCaptureIdx + 1));
      if (lbZoom) lbZoom.addEventListener("click", () => setZoom(!lbStage.classList.contains("zoomed")));
      if (lbImg) lbImg.addEventListener("click", () => setZoom(!lbStage.classList.contains("zoomed")));
      if (lbClose) lbClose.addEventListener("click", () => lightbox.close());

      lightbox.addEventListener("keydown", (event) => {
        if (event.key === "ArrowLeft") {
          event.preventDefault();
          showCapture(currentCaptureIdx - 1);
        } else if (event.key === "ArrowRight") {
          event.preventDefault();
          showCapture(currentCaptureIdx + 1);
        }
      });

      // Fallback for browsers without <dialog closedby="any"> support (e.g. Safari)
      if (!("closedBy" in HTMLDialogElement.prototype)) {
        lightbox.addEventListener("click", (event) => {
          if (event.target !== lightbox) return;
          const rect = lightbox.getBoundingClientRect();
          const inside =
            rect.top <= event.clientY &&
            event.clientY <= rect.top + rect.height &&
            rect.left <= event.clientX &&
            event.clientX <= rect.left + rect.width;
          if (!inside) lightbox.close();
        });
      }
    }
  </script>
</body>
</html>`;
}

/**
 * Starts the ephemeral localhost triage HTTP server for a single local run.
 * Resolves `done` automatically when the human clicks Finish or `close()` is called.
 */
export async function startTriageServer(options: TriageServerOptions): Promise<TriageServerHandle> {
  const token = randomBytes(32).toString("hex");
  const now = options.now ?? (() => new Date().toISOString().replace(/\.\d{3}Z$/, "Z"));
  const runDirReal = realpathSync(options.runDir);
  if (!existsSync(options.bundlePath)) {
    throw new Error(`Bundle path does not exist: ${options.bundlePath}`);
  }
  const bundlePathReal = realpathSync(options.bundlePath);
  const relBundle = relative(runDirReal, bundlePathReal);
  if (relBundle === "" || relBundle.startsWith("..") || isAbsolute(relBundle)) {
    throw new Error(`Bundle path ${options.bundlePath} escapes run directory ${runDirReal}`);
  }

  // Build strict allowlist of non-withheld captures inside `captures/` only.
  const withheldHashes = new Set<string>();
  for (const f of options.replay?.frames ?? []) {
    if (f.capture_sha256 !== null && f.withheld_reason !== null) {
      withheldHashes.add(f.capture_sha256);
    }
  }
  const capturesRoot = join(runDirReal, "captures");
  const capturesRootReal = existsSync(capturesRoot) ? realpathSync(capturesRoot) : null;
  const captureMap = new Map<string, TriageCaptureItem>();
  if (capturesRootReal !== null) {
    const relCapturesRoot = relative(runDirReal, capturesRootReal);
    if (relCapturesRoot !== "" && !relCapturesRoot.startsWith("..") && !isAbsolute(relCapturesRoot)) {
      for (const cap of options.captures) {
        if (!SHA256_RE.test(cap.sha256) || withheldHashes.has(cap.sha256)) continue;
        if (!existsSync(cap.filePath)) continue;
        const real = realpathSync(cap.filePath);
        const rel = relative(capturesRootReal, real);
        if (rel === "" || rel.startsWith("..") || isAbsolute(rel)) continue;
        const candidateMime = cap.mediaType !== "" && ALLOWED_IMAGE_MIME.has(cap.mediaType)
          ? cap.mediaType
          : mediaTypeFor(real);
        if (!ALLOWED_IMAGE_MIME.has(candidateMime)) continue;
        captureMap.set(cap.sha256, {
          sha256: cap.sha256,
          filePath: real,
          mediaType: candidateMime,
        });
      }
    }
  }

  let currentBundle = options.bundle;
  let currentIngestedBundleSha256 = options.ingestedBundleSha256 ?? null;
  let lastPublished: TriagePublishOutcome | null = null;
  let decisionsUpdated = 0;
  let mutationChain: Promise<void> = Promise.resolve();
  let expectedHost = "";
  let origin = "";
  let settled = false;
  let resolveDone!: (result: TriageResult) => void;
  const done = new Promise<TriageResult>((resolve) => {
    resolveDone = resolve;
  });

  const safePublishPreview = (): TriagePublishPreview | null => {
    if (options.publishHandler === undefined || currentBundle.change.host === "local") {
      return null;
    }
    try {
      return options.publishHandler.preview(currentBundle);
    } catch (e) {
      const msg = redactServerError(e instanceof Error ? e.message : String(e));
      const prRef = `${currentBundle.change.repo}#${currentBundle.change.pr}`;
      return {
        eligible: false,
        blockedReason: msg,
        pr: prRef,
        targetSha: currentBundle.change.head_sha,
        statusState: "pending",
        statusSummary: "Unavailable",
        attachmentCount: captureMap.size,
        withheldCount: withheldHashes.size,
        willIngest: currentIngestedBundleSha256 !== currentBundle.integrity.bundle_sha256,
        ingested: currentIngestedBundleSha256 === currentBundle.integrity.bundle_sha256,
      };
    }
  };

  const server: Server = createServer((req, res) => {
    const nonce = randomBytes(16).toString("hex");
    applySecurityHeaders(res, nonce);

    // Prevent DNS rebinding: require exact loopback Host header matching bound port.
    if (expectedHost !== "" && req.headers.host !== expectedHost) {
      res.writeHead(403, { "content-type": "text/plain; charset=utf-8" }).end("Forbidden Host");
      return;
    }

    let parsedUrl: URL;
    try {
      parsedUrl = new URL(req.url ?? "/", origin || "http://127.0.0.1");
    } catch {
      res.writeHead(400, { "content-type": "text/plain; charset=utf-8" }).end("Malformed URL");
      return;
    }
    const pathname = parsedUrl.pathname;

    if (req.method === "GET") {
      const qToken = parsedUrl.searchParams.get("token") ?? undefined;
      if (!constantTimeEquals(qToken, token)) {
        res.writeHead(401, { "content-type": "text/plain; charset=utf-8" }).end("Unauthorized");
        return;
      }

      if (pathname === "/") {
        const html = renderTriageHtml(
          currentBundle,
          options.replay,
          options.notes,
          options.notesWarning,
          options.bundleDisplayPath ?? options.bundlePath,
          currentIngestedBundleSha256,
          safePublishPreview(),
          lastPublished,
          new Set(captureMap.keys()),
          token,
          nonce,
        );
        res.writeHead(200, { "content-type": "text/html; charset=utf-8" }).end(html);
        return;
      }

      if (pathname.startsWith("/captures/")) {
        const hash = pathname.slice("/captures/".length);
        const cap = SHA256_RE.test(hash) ? captureMap.get(hash) : undefined;
        if (cap === undefined) {
          res.writeHead(404, { "content-type": "text/plain; charset=utf-8" }).end("Not found");
          return;
        }
        try {
          const bytes = readFileSync(cap.filePath);
          if (sha256Bytes(bytes) !== cap.sha256) {
            res.writeHead(404, { "content-type": "text/plain; charset=utf-8" }).end("Digest mismatch");
            return;
          }
          res.writeHead(200, { "content-type": cap.mediaType }).end(bytes);
        } catch {
          res.writeHead(404, { "content-type": "text/plain; charset=utf-8" }).end("Not found");
        }
        return;
      }

      res.writeHead(404, { "content-type": "text/plain; charset=utf-8" }).end("Not found");
      return;
    }

    if (req.method === "POST") {
      const headerToken =
        typeof req.headers["x-fieldstation-token"] === "string"
          ? req.headers["x-fieldstation-token"]
          : undefined;
      if (!constantTimeEquals(headerToken, token)) {
        res.writeHead(401, { "content-type": "application/json" }).end(JSON.stringify({ error: "Unauthorized" }));
        return;
      }
      const reqOrigin = req.headers.origin;
      if (reqOrigin !== undefined && reqOrigin !== origin) {
        res.writeHead(403, { "content-type": "application/json" }).end(JSON.stringify({ error: "Cross-origin request refused" }));
        return;
      }
      const fetchSite = req.headers["sec-fetch-site"];
      if (fetchSite !== undefined && fetchSite !== "same-origin" && fetchSite !== "none") {
        res.writeHead(403, { "content-type": "application/json" }).end(JSON.stringify({ error: "Cross-site request refused" }));
        return;
      }

      if (pathname === "/api/decision") {
        const runMutation = async () => {
          const body = await readJsonBody(req);
          const rawDecisions =
            typeof body === "object" && body !== null && Array.isArray((body as { decisions?: unknown }).decisions)
              ? ((body as { decisions: unknown[] }).decisions)
              : null;
          if (rawDecisions === null) {
            throw new Error("Expected decisions array");
          }
          const strOrNull = (val: unknown, field: string): string | null => {
            if (val === null || val === undefined) return null;
            if (typeof val !== "string") throw new Error(`Field ${field} must be a string or null`);
            return val;
          };
          const parsed: TriageDecisionInput[] = rawDecisions.map((item) => {
            if (typeof item !== "object" || item === null || Array.isArray(item)) {
              throw new Error("Malformed decision object");
            }
            const o = item as Record<string, unknown>;
            if (typeof o.findingId !== "string" || o.findingId.trim() === "") {
              throw new Error("Decision missing findingId");
            }
            return {
              findingId: o.findingId,
              validity: strOrNull(o.validity, "validity") as TriageDecisionInput["validity"],
              severity: strOrNull(o.severity, "severity") as TriageDecisionInput["severity"],
              plan: strOrNull(o.plan, "plan") as TriageDecisionInput["plan"],
              dismissalReason: strOrNull(o.dismissalReason, "dismissalReason"),
            };
          });
          const applied = applyTriageDecisions(currentBundle, parsed, options.actorId, now());
          if (applied.updatedCount > 0) {
            const tmpPath = join(runDirReal, `.bundle.${randomBytes(6).toString("hex")}.tmp`);
            try {
              writeFileSync(tmpPath, `${JSON.stringify(applied.bundle, null, 2)}\n`, {
                flag: "wx",
                mode: 0o600,
              });
              renameSync(tmpPath, bundlePathReal);
            } catch (writeErr) {
              rmSync(tmpPath, { force: true });
              throw writeErr;
            }
            // Invalidate any prior sibling detached SSH signature because `bundle_sha256` changed.
            // `rmSync` unlinks the directory entry itself (never following symlinks).
            rmSync(join(runDirReal, "bundle.sig.json"), { force: true });
            currentBundle = applied.bundle;
            decisionsUpdated += applied.updatedCount;
          }
          if (!res.destroyed && !res.writableEnded) {
            const nextHandoff = computeHandoffCommand(
              currentBundle,
              options.bundleDisplayPath ?? options.bundlePath,
              currentIngestedBundleSha256,
            );
            const nextGrade = gradeEvidenceBundle(currentBundle, currentBundle.change.head_sha);
            res.writeHead(200, { "content-type": "application/json" }).end(
              JSON.stringify({
                ok: true,
                updatedCount: applied.updatedCount,
                bundleSha256: currentBundle.integrity.bundle_sha256,
                handoffCmd: nextHandoff?.cmd ?? null,
                ingested: nextHandoff?.ingested ?? false,
                verdict: humanVerdict(currentBundle),
                claim: nextGrade.claim,
                publishPreview: safePublishPreview(),
              }),
            );
          }
        };
        mutationChain = mutationChain.then(runMutation).catch((e) => {
          if (!res.destroyed && !res.writableEnded) {
            const msg = redactServerError(e instanceof Error ? e.message : String(e));
            const findingId = e instanceof TriageDecisionValidationError ? e.findingId : undefined;
            res.writeHead(400, { "content-type": "application/json" }).end(
              JSON.stringify({ error: msg, ...(findingId !== undefined ? { findingId } : {}) }),
            );
          }
        });
        return;
      }

      if (pathname === "/api/publish") {
        const runPublish = async () => {
          if (options.publishHandler === undefined || currentBundle.change.host === "local") {
            throw new TriagePublishHttpError(400, "Direct GitHub publishing is unavailable for this run.");
          }
          const body = await readJsonBody(req);
          if (typeof body !== "object" || body === null || Array.isArray(body)) {
            throw new TriagePublishHttpError(400, "Expected JSON object body for publish confirmation.");
          }
          const o = body as Record<string, unknown>;
          if (o.runBy !== "person") {
            throw new TriagePublishHttpError(
              400,
              "Publishing to GitHub is strictly human-gated: runBy must be \"person\".",
            );
          }
          if (o.confirmed !== true) {
            throw new TriagePublishHttpError(
              400,
              "Explicit human confirmation (confirmed: true) is required before publishing to GitHub.",
            );
          }
          if (typeof o.bundleSha256 !== "string" || o.bundleSha256 !== currentBundle.integrity.bundle_sha256) {
            throw new TriagePublishHttpError(
              409,
              "This run changed since the confirmation dialog opened. Refresh and confirm again before posting.",
            );
          }
          const preview = options.publishHandler.preview(currentBundle);
          if (!preview.eligible) {
            throw new TriagePublishHttpError(
              400,
              preview.blockedReason ?? "This run is not eligible to publish to GitHub.",
            );
          }
          const outcome = await options.publishHandler.publish({
            bundle: currentBundle,
            confirmed: true,
            runBy: "person",
            expectedBundleSha256: currentBundle.integrity.bundle_sha256,
          });
          lastPublished = outcome;
          currentIngestedBundleSha256 = currentBundle.integrity.bundle_sha256;
          if (!res.destroyed && !res.writableEnded) {
            const nextHandoff = computeHandoffCommand(
              currentBundle,
              options.bundleDisplayPath ?? options.bundlePath,
              currentIngestedBundleSha256,
            );
            res.writeHead(200, { "content-type": "application/json" }).end(
              JSON.stringify({
                ok: true,
                published: outcome,
                handoffCmd: nextHandoff?.cmd ?? null,
                ingested: nextHandoff?.ingested ?? true,
                publishPreview: safePublishPreview(),
              }),
            );
          }
        };
        mutationChain = mutationChain.then(runPublish).catch((e) => {
          if (!res.destroyed && !res.writableEnded) {
            const status = e instanceof TriagePublishHttpError ? e.statusCode : 400;
            const msg = redactServerError(e instanceof Error ? e.message : String(e));
            res.writeHead(status, { "content-type": "application/json" }).end(
              JSON.stringify({ error: msg, publishPreview: safePublishPreview() }),
            );
          }
        });
        return;
      }

      if (pathname === "/api/finish") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ ok: true }), () => {
          void shutdown("user");
        });
        return;
      }

      res.writeHead(404, { "content-type": "application/json" }).end(JSON.stringify({ error: "Not found" }));
      return;
    }

    res.writeHead(405).end();
  });

  const shutdown = async (finishedBy: "user" | "closed"): Promise<TriageResult> => {
    if (!settled) {
      settled = true;
      await mutationChain.catch(() => {});
      await new Promise<void>((resolve) => {
        server.closeAllConnections?.();
        server.close(() => resolve());
      });
      resolveDone({
        bundle: currentBundle,
        decisionsUpdated,
        finishedBy,
        published: lastPublished,
      });
    }
    return done;
  };

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => resolve());
  });
  const addr = server.address();
  if (addr === null || typeof addr === "string") {
    server.close();
    throw new Error("Could not bind ephemeral localhost triage server");
  }
  expectedHost = `127.0.0.1:${addr.port}`;
  origin = `http://${expectedHost}`;

  return {
    origin,
    url: `${origin}/?token=${token}`,
    token,
    done,
    close: () => shutdown("closed"),
  };
}
