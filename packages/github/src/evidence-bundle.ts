// Reading, validating, and handing off `fieldstation-evidence/1` bundles using
// only `@fieldstationsh/core` and Node built-ins (zero browser harness coupling).
//
// Invariants:
// - Rejects tampered digests, invalid schemas, secrets, and @-mentions/emails.
// - Resolves local run captures strictly inside `<tenant>/runs/<run-id>/captures/`
//   and only when each capture file's SHA-256 matches an `evidence_hashes` entry
//   in the sealed bundle.
// - Refuses to attach stale/changed/unserved runs as current head proof.

import { createHash } from 'node:crypto';
import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync, statSync } from 'node:fs';
import { extname, isAbsolute, join, relative, resolve } from 'node:path';

import {
  checksReached,
  gradeEvidenceBundle,
  guaranteesLine,
  validateEvidenceBundle,
  type ChangeId,
  type VerificationEvidenceBundle,
} from '@fieldstationsh/core';

import { containsPersonalData, containsSecret } from './config.ts';
import { sha256Hex } from './hash.ts';
import type { TenantDir } from './tenant.ts';

const RUN_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const ALLOWED_CAPTURE_EXTS = new Set(['.png', '.jpg', '.jpeg', '.webp']);
const MAX_DISCOVERED_BUNDLES = 100;

export interface VerifiedLocalCapture {
  readonly filePath: string;
  readonly filename: string;
  readonly sha256: string;
}

export interface LocalVerificationRun {
  readonly runId: string;
  readonly runDir: string;
  readonly bundlePath: string;
  readonly bundle: VerificationEvidenceBundle;
  readonly captures: readonly VerifiedLocalCapture[];
  readonly withheldCount: number;
}

function sha256Bytes(buf: Uint8Array): string {
  return createHash('sha256').update(buf).digest('hex');
}

function scanBundleForSecretsAndPii(value: unknown, path: string, problems: string[]): void {
  if (typeof value === 'string') {
    if (containsSecret(value)) {
      problems.push(`${path}: appears to contain a secret or credential`);
    }
    if (containsPersonalData(value)) {
      problems.push(`${path}: contains an @-mention or email address`);
    }
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((v, i) => scanBundleForSecretsAndPii(v, `${path}[${i}]`, problems));
    return;
  }
  if (typeof value === 'object' && value !== null) {
    for (const [k, v] of Object.entries(value)) {
      scanBundleForSecretsAndPii(v, `${path}.${k}`, problems);
    }
  }
}

/** Reads and strictly validates a `fieldstation-evidence/1` JSON bundle file from disk. */
export function readEvidenceBundleFile(filePath: string): VerificationEvidenceBundle {
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(filePath, 'utf8')) as unknown;
  } catch (e) {
    const detail = e instanceof Error ? e.message : String(e);
    throw new Error(`${filePath}: could not parse evidence bundle JSON: ${detail}`);
  }
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    throw new Error(`${filePath}: invalid evidence bundle (expected a JSON object)`);
  }

  const secretProblems: string[] = [];
  scanBundleForSecretsAndPii(raw, 'bundle', secretProblems);
  if (secretProblems.length > 0) {
    throw new Error(`${filePath}: refusing evidence bundle with secrets or personal data:\n${secretProblems.join('\n')}`);
  }

  const bundle = raw as VerificationEvidenceBundle;
  let errors: readonly string[];
  try {
    errors = validateEvidenceBundle(bundle, sha256Hex);
  } catch (e) {
    const detail = e instanceof Error ? e.message : String(e);
    throw new Error(`${filePath}: invalid evidence bundle structure: ${detail}`);
  }
  if (errors.length > 0) {
    throw new Error(`${filePath}: invalid fieldstation-evidence/1 bundle:\n${errors.join('\n')}`);
  }
  return bundle;
}

/**
 * Resolves `--bundle` inputs that may be either individual `bundle.json` files
 * or directories containing `<dir>/bundle.json` and/or `<dir>/<run-id>/bundle.json`.
 * Rejects missing paths, empty directories, and symlinks escaping the bundle root.
 */
export function resolveBundlePaths(inputs: readonly string[], cwd: string): readonly string[] {
  const resolved: string[] = [];
  const seen = new Set<string>();

  const addUnique = (realFilePath: string): void => {
    if (seen.has(realFilePath)) return;
    if (resolved.length >= MAX_DISCOVERED_BUNDLES) {
      throw new Error(`Too many evidence bundles discovered (maximum ${MAX_DISCOVERED_BUNDLES})`);
    }
    seen.add(realFilePath);
    resolved.push(realFilePath);
  };

  for (const raw of inputs) {
    if (raw.trim().length === 0) {
      throw new Error('Evidence bundle path must not be empty');
    }
    const abs = resolve(cwd, raw);
    if (!existsSync(abs)) {
      throw new Error(`Evidence bundle path not found: ${raw}`);
    }
    const st = statSync(abs);
    if (st.isFile()) {
      addUnique(realpathSync(abs));
      continue;
    }
    if (!st.isDirectory()) {
      throw new Error(`Evidence bundle path must be a file or directory: ${raw}`);
    }

    const rootReal = realpathSync(abs);
    const assertInsideRoot = (candidatePath: string, label: string): string => {
      let candidateReal: string;
      try {
        candidateReal = realpathSync(candidatePath);
      } catch {
        throw new Error(`${label} ${candidatePath} is a broken symlink inside bundle directory ${raw}`);
      }
      const rel = relative(rootReal, candidateReal);
      if (rel === '' || rel.startsWith('..') || isAbsolute(rel)) {
        throw new Error(`${label} ${candidatePath} escapes bundle directory ${raw}`);
      }
      return candidateReal;
    };

    const inspectBundleCandidate = (bundlePath: string): string | null => {
      try {
        lstatSync(bundlePath);
      } catch {
        return null;
      }
      const real = assertInsideRoot(bundlePath, 'Evidence bundle');
      return statSync(real).isFile() ? real : null;
    };

    let foundCount = 0;
    const directReal = inspectBundleCandidate(join(rootReal, 'bundle.json'));
    if (directReal !== null) {
      addUnique(directReal);
      foundCount++;
    }

    const entries = readdirSync(rootReal, { withFileTypes: true }).sort((a, b) =>
      a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
    );
    for (const entry of entries) {
      if (entry.name.startsWith('.')) continue;
      const entryPath = join(rootReal, entry.name);
      const entryLstat = lstatSync(entryPath);
      if (entryLstat.isSymbolicLink()) {
        const targetReal = assertInsideRoot(entryPath, 'Evidence bundle entry');
        if (!statSync(targetReal).isDirectory()) continue;
        const nestedReal = inspectBundleCandidate(join(targetReal, 'bundle.json'));
        if (nestedReal !== null) {
          addUnique(nestedReal);
          foundCount++;
        }
        continue;
      }
      if (!entry.isDirectory()) continue;
      const nestedReal = inspectBundleCandidate(join(entryPath, 'bundle.json'));
      if (nestedReal !== null) {
        addUnique(nestedReal);
        foundCount++;
      }
    }

    if (foundCount === 0) {
      throw new Error(
        `No bundle.json files found in bundle directory: ${raw} (expected <dir>/bundle.json or <dir>/<run-id>/bundle.json)`,
      );
    }
  }

  return resolved;
}

/** Verifies that a bundle belongs to the expected PR (`host`, `owner/repo`, `pr`). */
export function assertBundleMatchesChange(bundle: VerificationEvidenceBundle, change: ChangeId): void {
  const expectedRepo = `${change.owner}/${change.repo}`;
  if (
    bundle.change.host !== change.host ||
    bundle.change.repo !== expectedRepo ||
    bundle.change.pr !== change.number
  ) {
    throw new Error(
      `Evidence bundle run ${bundle.run.id} is for ${bundle.change.host}/${bundle.change.repo}#${bundle.change.pr}, not ${change.host}/${expectedRepo}#${change.number}`,
    );
  }
}

/**
 * Checks whether a local bundle is eligible to be attached as current verification
 * proof on `headSha`. Returns `null` when eligible, or an explanation when refused.
 */
export function bundleMatchesPublishHead(
  bundle: VerificationEvidenceBundle,
  headSha: string,
): string | null {
  if (bundle.change.build_state === 'changed') {
    return `Run ${bundle.run.id} observed a mid-run build change (build_state="changed"): refusing to attach stale proof to ${headSha.slice(0, 7)}.`;
  }
  if (bundle.change.build_state !== 'known') {
    return `Run ${bundle.run.id} has build_state="${bundle.change.build_state}": refusing to attach unverified build proof as current for ${headSha.slice(0, 7)}.`;
  }
  if (bundle.change.pr_head_served !== true) {
    return `Run ${bundle.run.id} did not confirm that PR head ${headSha.slice(0, 7)} was served (pr_head_served=${String(bundle.change.pr_head_served)}).`;
  }
  if (bundle.change.checked_sha !== headSha) {
    return `Run ${bundle.run.id} checked ${bundle.change.checked_sha?.slice(0, 7) ?? 'unknown'}, not current head ${headSha.slice(0, 7)}: re-verify on the latest commit before attaching.`;
  }
  if (bundle.change.head_sha !== null && bundle.change.head_sha !== headSha) {
    return `Run ${bundle.run.id} declared head ${bundle.change.head_sha.slice(0, 7)}, not current head ${headSha.slice(0, 7)}.`;
  }
  return null;
}

/**
 * Reads a sealed local verification run from `<tenant>/runs/<run-id>/`, verifying
 * bundle integrity and returning only capture files whose SHA-256 hashes are
 * referenced by the bundle.
 */
export function readLocalRun(tenant: TenantDir | string, runId: string): LocalVerificationRun {
  const tenantRoot = typeof tenant === 'string' ? tenant : tenant.root;
  if (!RUN_ID_PATTERN.test(runId)) {
    throw new Error(
      `Invalid run ID ${JSON.stringify(runId)}: expected letters, digits, '.', '_', or '-', starting with a letter or digit (max 64 chars)`,
    );
  }
  const runsRoot = resolve(tenantRoot, 'runs');
  const runDir = resolve(runsRoot, runId);
  const bundlePath = join(runDir, 'bundle.json');
  if (!existsSync(bundlePath)) {
    throw new Error(`No local verification run ${runId} found at ${bundlePath}`);
  }
  const tenantReal = realpathSync(tenantRoot);
  const runsReal = realpathSync(runsRoot);
  const relRunsRoot = relative(tenantReal, runsReal);
  if (relRunsRoot === '' || relRunsRoot.startsWith('..') || isAbsolute(relRunsRoot)) {
    throw new Error(`Runs directory ${runsRoot} escapes tenant directory ${tenantRoot}`);
  }
  const runReal = realpathSync(runDir);
  const relRun = relative(runsReal, runReal);
  if (relRun === '' || relRun.startsWith('..') || isAbsolute(relRun)) {
    throw new Error(`Run directory ${runDir} escapes tenant runs store`);
  }
  const bundleReal = realpathSync(bundlePath);
  const relBundle = relative(runReal, bundleReal);
  if (relBundle === '' || relBundle.startsWith('..') || isAbsolute(relBundle)) {
    throw new Error(`Bundle path ${bundlePath} escapes run directory ${runReal}`);
  }

  const bundle = readEvidenceBundleFile(bundleReal);
  if (bundle.run.id !== runId) {
    throw new Error(`${bundlePath}: bundle run.id (${bundle.run.id}) does not match run directory (${runId})`);
  }

  // Exclude any capture marked withheld in `replay.json` so secret-bearing
  // screenshots can never be uploaded to GitHub PR Artifacts (Hard Invariant #5).
  const withheldHashes = new Set<string>();
  let withheldCount = 0;
  const replayPath = join(runReal, 'replay.json');
  if (existsSync(replayPath)) {
    const replayReal = realpathSync(replayPath);
    const relReplay = relative(runReal, replayReal);
    if (relReplay === '' || relReplay.startsWith('..') || isAbsolute(relReplay)) {
      throw new Error(`Replay manifest ${replayPath} escapes run directory ${runReal}`);
    }
    let replayParsed: unknown;
    try {
      replayParsed = JSON.parse(readFileSync(replayReal, 'utf8')) as unknown;
    } catch (e) {
      const detail = e instanceof Error ? e.message : String(e);
      throw new Error(`${replayPath}: could not parse replay manifest: ${detail}`);
    }
    const frames =
      typeof replayParsed === 'object' &&
      replayParsed !== null &&
      Array.isArray((replayParsed as { frames?: unknown }).frames)
        ? ((replayParsed as { frames: unknown[] }).frames)
        : [];
    for (const frame of frames) {
      if (typeof frame !== 'object' || frame === null) continue;
      const f = frame as { capture_sha256?: unknown; withheld_reason?: unknown };
      if (typeof f.withheld_reason === 'string' && f.withheld_reason.length > 0) {
        withheldCount++;
        if (typeof f.capture_sha256 === 'string') {
          withheldHashes.add(f.capture_sha256);
        }
      }
    }
  }

  const allowedHashes = new Set<string>();
  for (const c of bundle.checks) for (const h of c.evidence_hashes) allowedHashes.add(h);
  for (const f of bundle.findings) for (const h of f.evidence_hashes) allowedHashes.add(h);

  const captures: VerifiedLocalCapture[] = [];
  const capturesDir = join(runReal, 'captures');
  if (existsSync(capturesDir) && allowedHashes.size > 0) {
    const capturesReal = realpathSync(capturesDir);
    const relCap = relative(runReal, capturesReal);
    if (!relCap.startsWith('..') && !isAbsolute(relCap)) {
      const entries = readdirSync(capturesReal, { withFileTypes: true }).sort((a, b) =>
        a.name < b.name ? -1 : a.name > b.name ? 1 : 0,
      );
      for (const entry of entries) {
        if (!entry.isFile()) continue;
        if (!ALLOWED_CAPTURE_EXTS.has(extname(entry.name).toLowerCase())) continue;
        const candidatePath = join(capturesReal, entry.name);
        const candidateReal = realpathSync(candidatePath);
        const relFile = relative(capturesReal, candidateReal);
        if (relFile === '' || relFile.startsWith('..') || isAbsolute(relFile)) continue;
        const digest = sha256Bytes(readFileSync(candidateReal));
        if (allowedHashes.has(digest) && !withheldHashes.has(digest)) {
          captures.push({ filePath: candidateReal, filename: entry.name, sha256: digest });
        }
      }
    }
  }

  return { runId, runDir: runReal, bundlePath: bundleReal, bundle, captures, withheldCount };
}

/**
 * Formats a concise, zero-secret Markdown summary block for a local verification
 * run to append to a human-gated PR brief / PR Artifact.
 */
export function formatRunVerificationSection(bundle: VerificationEvidenceBundle): string {
  const grade = gradeEvidenceBundle(bundle);
  const { reached, of } = checksReached(bundle.checks);
  const passed = bundle.checks.filter((c) => c.outcome === 'passed' && c.basis === 'seen').length;
  const failed = bundle.checks.filter((c) => c.outcome === 'failed').length;
  const depth = bundle.risk_and_scope.depth ?? 'standard';
  const checked = bundle.change.checked_sha ? `\`${bundle.change.checked_sha.slice(0, 7)}\`` : 'unknown';
  const verdict =
    grade.claim === 'reported-failure'
      ? `Failure reported (${failed} failed check(s), ${reached}/${of} reached)`
      : grade.claim === 'reported-pass'
        ? `Verified change (${passed}/${of} seen passed)`
        : `Not fully verified (${reached}/${of} checks reached; ${grade.reasons[0] ?? 'incomplete'})`;

  return [
    '### Local behavioral verification (`claimed`)',
    `- **Run:** \`${bundle.run.id}\` · **Depth:** \`${depth}\` · **Build:** ${checked} (\`${bundle.change.build_state}\`)`,
    `- **Verdict:** ${verdict} · **Guarantees:** ${guaranteesLine(bundle.execution.guarantees)}`,
    `- **Bundle SHA-256:** \`${bundle.integrity.bundle_sha256.slice(0, 12)}\``,
  ].join('\n');
}
