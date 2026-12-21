// Local-only redacted run notes (`fieldstation-notes/1`).
//
// `fieldstation-evidence/1` (`bundle.json`) intentionally stores only SHA-256
// hashes for finding titles, check text, and limit summaries so ledgers and
// shared artifacts remain strictly zero-PII and zero-secret (Hard Invariant #5).
//
// `notes.json` is a strictly local `0o600` sidecar written alongside `bundle.json`
// inside `<tenant>/runs/<run-id>/` so `fst triage` can display plain-English
// titles, summaries, checks, and limits after verifying each text's SHA-256
// against the sealed `bundle.json`. It is NEVER ingested into ledgers and NEVER
// uploaded to GitHub.

import { createHash, randomBytes } from "node:crypto";
import { existsSync, readFileSync, realpathSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { isAbsolute, join, relative } from "node:path";

import type { VerificationEvidenceBundle } from "@fieldstationsh/core";

import { REDACTED, Redactor } from "./harness/secrets.ts";

export const RUN_NOTES_SCHEMA = "fieldstation-notes/1" as const;

const SHA256_RE = /^[0-9a-f]{64}$/;
const SAFE_ID_SLUG = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const MAX_TITLE_CHARS = 300;
const MAX_BODY_CHARS = 2_000;

// Parity with `@fieldstationsh/github` personalDataPattern + secret patterns.
const PERSONAL_DATA_RE = /@[A-Za-z0-9]/;
const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+/g;
const MENTION_RE = /@[A-Za-z0-9][A-Za-z0-9._-]*/g;
const URL_IN_TEXT_RE = /https?:\/\/[^\s<>"')]+/gi;
const EXTRA_SECRET_PATTERNS: readonly RegExp[] = [
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g,
  /([?&#](?:token|access_token|id_token|refresh_token|api_key|apikey|secret|password|passwd|session|session_id|sid|jwt|auth)=)(?!\[REDACTED\]|%5BREDACTED%5D)[^&#\s]+/gi,
  /(\b(?:password|passwd|api[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token|session[_-]?token)\s*[:=]\s*["']?)(?!\[REDACTED\]|%5BREDACTED%5D)[^\s"']{6,}/gi,
];

export interface RunNoteCheck {
  readonly id: string;
  readonly text: string;
  readonly reason: string;
  readonly text_hash: string;
}

export interface RunNoteLimit {
  readonly id: string;
  readonly summary: string;
  readonly summary_hash: string;
}

export interface RunNoteFinding {
  readonly id: string;
  readonly title: string;
  readonly summary: string;
  readonly title_hash: string;
  readonly check_id: string | null;
  readonly evidence_hashes: readonly string[];
}

export interface RunNotesManifest {
  readonly schema: typeof RUN_NOTES_SCHEMA;
  readonly run_id: string;
  readonly redaction_enforced: true;
  readonly checks: readonly RunNoteCheck[];
  readonly limits: readonly RunNoteLimit[];
  readonly findings: readonly RunNoteFinding[];
}

export type ResolvedNote<T> =
  | { readonly status: "verified"; readonly note: T }
  | { readonly status: "mismatch"; readonly reason: string }
  | { readonly status: "missing" };

export interface ResolvedRunNotes {
  readonly runMismatch: boolean;
  readonly checks: ReadonlyMap<string, ResolvedNote<RunNoteCheck>>;
  readonly limits: ReadonlyMap<string, ResolvedNote<RunNoteLimit>>;
  readonly findings: ReadonlyMap<string, ResolvedNote<RunNoteFinding>>;
}

function sha256Hex(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function clipText(text: string, maxChars: number): string {
  const trimmed = text.trim();
  if (trimmed.length <= maxChars) return trimmed;
  return `${trimmed.slice(0, maxChars - 1)}…`;
}

/**
 * Redacts session secrets, baseline credentials/tokens, sensitive URL params,
 * email addresses, and `@`-mentions from local note text.
 */
export function sanitizeNoteText(
  raw: string,
  options: { readonly redactText?: ((text: string) => string) | undefined; readonly maxChars?: number } = {},
): string {
  const baseline = new Redactor();
  let out = options.redactText ? options.redactText(raw) : raw;
  out = out.replace(URL_IN_TEXT_RE, (matchedUrl) => baseline.redactUrl(matchedUrl));
  out = baseline.redact(out);
  for (const re of EXTRA_SECRET_PATTERNS) {
    re.lastIndex = 0;
    out = out.replace(re, (_match, prefix?: unknown) =>
      typeof prefix === "string" ? `${prefix}${REDACTED}` : REDACTED,
    );
  }
  out = out.replace(EMAIL_RE, REDACTED);
  out = out.replace(MENTION_RE, REDACTED);
  return clipText(out, options.maxChars ?? MAX_BODY_CHARS);
}

/** Returns true if `text` still appears to contain a secret, email, or `@`-mention. */
export function noteContainsSecretOrPii(text: string): boolean {
  if (PERSONAL_DATA_RE.test(text)) return true;
  const withoutRedactedPlaceholders = text.replace(/\b(?:Set-)?Cookie:\s*\[REDACTED\]/gi, "");
  const baseline = new Redactor();
  if (baseline.holds(withoutRedactedPlaceholders)) return true;
  for (const re of EXTRA_SECRET_PATTERNS) {
    re.lastIndex = 0;
    if (re.test(withoutRedactedPlaceholders)) return true;
  }
  return false;
}

export interface BuildRunNotesInput {
  readonly runId: string;
  readonly checks: readonly {
    readonly id: string;
    readonly text: string;
    readonly reason: string;
  }[];
  readonly limits: readonly {
    readonly id: string;
    readonly summary: string;
  }[];
  readonly findings: readonly {
    readonly id: string;
    readonly title: string;
    readonly summary: string;
    readonly check_id: string | null;
    readonly evidence_hashes: readonly string[];
  }[];
  readonly redactText?: ((text: string) => string) | undefined;
}

/** Builds a redacted local-only `fieldstation-notes/1` manifest. */
export function buildRunNotes(input: BuildRunNotesInput): RunNotesManifest {
  const cleanTitle = (s: string) =>
    sanitizeNoteText(s, { redactText: input.redactText, maxChars: MAX_TITLE_CHARS });
  const cleanBody = (s: string) =>
    sanitizeNoteText(s, { redactText: input.redactText, maxChars: MAX_BODY_CHARS });

  return {
    schema: RUN_NOTES_SCHEMA,
    run_id: input.runId,
    redaction_enforced: true,
    checks: input.checks.map((c) => {
      const text = cleanTitle(c.text);
      return {
        id: c.id,
        text,
        reason: cleanBody(c.reason),
        text_hash: sha256Hex(text),
      };
    }),
    limits: input.limits.map((l) => {
      const summary = cleanBody(l.summary);
      return {
        id: l.id,
        summary,
        summary_hash: sha256Hex(summary),
      };
    }),
    findings: input.findings.map((f) => {
      const title = cleanTitle(f.title);
      return {
        id: f.id,
        title,
        summary: cleanBody(f.summary),
        title_hash: sha256Hex(title),
        check_id: f.check_id,
        evidence_hashes: [...new Set(f.evidence_hashes.filter((h) => SHA256_RE.test(h)))],
      };
    }),
  };
}

function assertObject(val: unknown, label: string): Record<string, unknown> {
  if (typeof val !== "object" || val === null || Array.isArray(val)) {
    throw new Error(`${label} must be a JSON object`);
  }
  return val as Record<string, unknown>;
}

function assertString(val: unknown, label: string): string {
  if (typeof val !== "string") {
    throw new Error(`${label} must be a string`);
  }
  return val;
}

function assertSafeId(val: unknown, label: string): string {
  const s = assertString(val, label);
  if (!SAFE_ID_SLUG.test(s)) {
    throw new Error(`${label} has invalid identifier`);
  }
  return s;
}

function assertHash(val: unknown, label: string): string {
  const s = assertString(val, label);
  if (!SHA256_RE.test(s)) {
    throw new Error(`${label} must be a 64-character hex SHA-256`);
  }
  return s;
}

/** Validates an untrusted `notes.json` manifest read from disk. */
export function validateRunNotes(raw: unknown): RunNotesManifest {
  const obj = assertObject(raw, "Run notes");
  if (obj.schema !== RUN_NOTES_SCHEMA) {
    throw new Error(`Unsupported run notes schema: ${String(obj.schema)}`);
  }
  const runId = assertSafeId(obj.run_id, "run_id");
  if (obj.redaction_enforced !== true) {
    throw new Error("Run notes must have redaction_enforced: true");
  }
  if (!Array.isArray(obj.checks) || !Array.isArray(obj.limits) || !Array.isArray(obj.findings)) {
    throw new Error("Run notes must contain checks, limits, and findings arrays");
  }

  const checks: RunNoteCheck[] = obj.checks.map((item, i) => {
    const c = assertObject(item, `checks[${i}]`);
    return {
      id: assertSafeId(c.id, `checks[${i}].id`),
      text: assertString(c.text, `checks[${i}].text`),
      reason: assertString(c.reason, `checks[${i}].reason`),
      text_hash: assertHash(c.text_hash, `checks[${i}].text_hash`),
    };
  });

  const limits: RunNoteLimit[] = obj.limits.map((item, i) => {
    const l = assertObject(item, `limits[${i}]`);
    return {
      id: assertSafeId(l.id, `limits[${i}].id`),
      summary: assertString(l.summary, `limits[${i}].summary`),
      summary_hash: assertHash(l.summary_hash, `limits[${i}].summary_hash`),
    };
  });

  const findings: RunNoteFinding[] = obj.findings.map((item, i) => {
    const f = assertObject(item, `findings[${i}]`);
    const checkId =
      f.check_id === null || f.check_id === undefined
        ? null
        : assertSafeId(f.check_id, `findings[${i}].check_id`);
    if (!Array.isArray(f.evidence_hashes)) {
      throw new Error(`findings[${i}].evidence_hashes must be an array`);
    }
    const evidenceHashes = f.evidence_hashes.map((h, hi) =>
      assertHash(h, `findings[${i}].evidence_hashes[${hi}]`),
    );
    return {
      id: assertSafeId(f.id, `findings[${i}].id`),
      title: assertString(f.title, `findings[${i}].title`),
      summary: assertString(f.summary, `findings[${i}].summary`),
      title_hash: assertHash(f.title_hash, `findings[${i}].title_hash`),
      check_id: checkId,
      evidence_hashes: evidenceHashes,
    };
  });

  return {
    schema: RUN_NOTES_SCHEMA,
    run_id: runId,
    redaction_enforced: true,
    checks,
    limits,
    findings,
  };
}

/**
 * Cross-checks local `notes.json` entries against the sealed `bundle.json`
 * SHA-256 hashes and secret/PII guardrails. Tampered or unsafe entries are never
 * exposed as verified text.
 */
export function resolveRunNotes(
  bundle: VerificationEvidenceBundle,
  notes: RunNotesManifest | null | undefined,
): ResolvedRunNotes {
  const checks = new Map<string, ResolvedNote<RunNoteCheck>>();
  const limits = new Map<string, ResolvedNote<RunNoteLimit>>();
  const findings = new Map<string, ResolvedNote<RunNoteFinding>>();

  if (notes === null || notes === undefined) {
    for (const c of bundle.checks) checks.set(c.id, { status: "missing" });
    for (const l of bundle.limits) limits.set(l.id, { status: "missing" });
    for (const f of bundle.findings) findings.set(f.id, { status: "missing" });
    return { runMismatch: false, checks, limits, findings };
  }

  if (notes.run_id !== bundle.run.id) {
    const reason = `Local notes run_id (${notes.run_id}) does not match bundle (${bundle.run.id})`;
    for (const c of bundle.checks) checks.set(c.id, { status: "mismatch", reason });
    for (const l of bundle.limits) limits.set(l.id, { status: "mismatch", reason });
    for (const f of bundle.findings) findings.set(f.id, { status: "mismatch", reason });
    return { runMismatch: true, checks, limits, findings };
  }

  const noteChecks = new Map(notes.checks.map((c) => [c.id, c]));
  for (const c of bundle.checks) {
    const note = noteChecks.get(c.id);
    if (note === undefined) {
      checks.set(c.id, { status: "missing" });
    } else if (sha256Hex(note.text) !== c.text_hash || note.text_hash !== c.text_hash) {
      checks.set(c.id, { status: "mismatch", reason: "Local check note hash does not match sealed bundle" });
    } else if (noteContainsSecretOrPii(note.text) || noteContainsSecretOrPii(note.reason)) {
      checks.set(c.id, { status: "mismatch", reason: "Local check note withheld due to unredacted secret or personal data" });
    } else {
      checks.set(c.id, { status: "verified", note });
    }
  }

  const noteLimits = new Map(notes.limits.map((l) => [l.id, l]));
  for (const l of bundle.limits) {
    const note = noteLimits.get(l.id);
    if (note === undefined) {
      limits.set(l.id, { status: "missing" });
    } else if (sha256Hex(note.summary) !== l.summary_hash || note.summary_hash !== l.summary_hash) {
      limits.set(l.id, { status: "mismatch", reason: "Local limit note hash does not match sealed bundle" });
    } else if (noteContainsSecretOrPii(note.summary)) {
      limits.set(l.id, { status: "mismatch", reason: "Local limit note withheld due to unredacted secret or personal data" });
    } else {
      limits.set(l.id, { status: "verified", note });
    }
  }

  const noteFindings = new Map(notes.findings.map((f) => [f.id, f]));
  for (const f of bundle.findings) {
    const note = noteFindings.get(f.id);
    if (note === undefined) {
      findings.set(f.id, { status: "missing" });
    } else if (sha256Hex(note.title) !== f.title_hash || note.title_hash !== f.title_hash) {
      findings.set(f.id, { status: "mismatch", reason: "Local finding note hash does not match sealed bundle" });
    } else if (noteContainsSecretOrPii(note.title) || noteContainsSecretOrPii(note.summary)) {
      findings.set(f.id, { status: "mismatch", reason: "Local finding note withheld due to unredacted secret or personal data" });
    } else {
      findings.set(f.id, { status: "verified", note });
    }
  }

  return { runMismatch: false, checks, limits, findings };
}

/**
 * Atomically writes `notes.json` inside `runDir` with restrictive `0o600` permissions.
 * Refuses to write if `notes.json` contains any unredacted secret or personal data.
 */
export function writeRunNotesAtomic(runDir: string, notes: RunNotesManifest): string {
  const runDirReal = realpathSync(runDir);
  const serialized = `${JSON.stringify(notes, null, 2)}\n`;
  if (noteContainsSecretOrPii(serialized)) {
    throw new Error("Refusing to write notes.json: detected potential secret, email, or @-mention");
  }
  const targetPath = join(runDirReal, "notes.json");
  const tmpPath = join(runDirReal, `.notes.${randomBytes(6).toString("hex")}.tmp`);
  try {
    writeFileSync(tmpPath, serialized, { flag: "wx", mode: 0o600, encoding: "utf8" });
    renameSync(tmpPath, targetPath);
  } catch (err) {
    rmSync(tmpPath, { force: true });
    throw err;
  }
  return targetPath;
}

/**
 * Safely reads optional `notes.json` from `runDir`.
 * Always throws on symlink/path traversal escapes; returns `{ notes: null, warning }`
 * on malformed JSON/schema so triage can fall back gracefully to hash-only display.
 */
export function readOptionalRunNotes(
  runDir: string,
): { readonly notes: RunNotesManifest | null; readonly warning: string | null } {
  const runDirReal = realpathSync(runDir);
  const notesPath = join(runDirReal, "notes.json");
  if (!existsSync(notesPath)) {
    return { notes: null, warning: null };
  }
  const notesReal = realpathSync(notesPath);
  const rel = relative(runDirReal, notesReal);
  if (rel === "" || rel.startsWith("..") || isAbsolute(rel)) {
    throw new Error(`Run notes ${notesPath} escapes run directory ${runDirReal}`);
  }
  try {
    const parsed = JSON.parse(readFileSync(notesReal, "utf8")) as unknown;
    return { notes: validateRunNotes(parsed), warning: null };
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    return { notes: null, warning: `Local notes.json could not be loaded (${msg}); showing hash-only fallback.` };
  }
}
