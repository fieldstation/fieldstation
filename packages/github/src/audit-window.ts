// Multi-PR / release-window SOC 2 CC8.1 audit-pack export and offline
// verification (`fst export --all / --repo / --since / --until`).
//
// Writes a deterministic, zero-secret, zero-PII audit window directory:
//   - prs/<host>/<owner>/<repo>/<number>/*  (verified standalone fieldstation-audit-pack/1 per PR)
//   - summary.json                          (deterministic fieldstation-audit-window-summary/1 rollup)
//   - summary.md                            (zero-PII auditor rollup Markdown table)
//   - attestation-predicate.json            (`actions/attest@v4` in-toto custom predicate)
//   - manifest.json                         (sealed `fieldstation-audit-window/1` with SHA-256 digests)
//   - manifest.sig.json                     (optional detached OpenSSH signature via `--sign`)

import { createHash, randomBytes } from 'node:crypto';
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';

import {
  AUDIT_PACK_FILES,
  AUDIT_PACK_MANIFEST_SCHEMA,
  AUDIT_PACK_PREDICATE_TYPE,
  AUDIT_WINDOW_MANIFEST_SCHEMA,
  AUDIT_WINDOW_PREDICATE_TYPE,
  AUDIT_WINDOW_TOP_FILES,
  SSH_AUDIT_WINDOW_NAMESPACE,
  auditWindowPrRelDir,
  buildAuditPackPredicate,
  buildAuditWindowPrSummary,
  buildAuditWindowPredicate,
  buildAuditWindowSignaturePayload,
  buildAuditWindowSummary,
  canonicalize,
  compareChangeIds,
  readLedger,
  renderAuditWindowSummaryMarkdown,
  sealAuditPackManifest,
  sealAuditWindowManifest,
  timestampWithinWindow,
  validateAuditWindowManifest,
  validateAuditWindowPredicate,
  validateAuditWindowSummary,
  type AuditPackFileDigest,
  type AuditPackFileName,
  type AuditPackManifest,
  type AuditPackPredicate,
  type AuditWindowFileDigest,
  type AuditWindowManifest,
  type AuditWindowPrSummary,
  type AuditWindowPredicate,
  type AuditWindowScope,
  type AuditWindowSignaturePayload,
  type AuditWindowSummary,
  type ChangeId,
  type Ledger,
  type TypedEntry,
} from '@fieldstationsh/core';

import { verifyAuditPack, type VerifyAuditPackOptions } from './audit-pack.ts';
import { deletionOf, headsNotInLedger, readCollectionLogFile, sameChange } from './collection-log.ts';
import { containsSecret } from './config.ts';
import { sha256Hex } from './hash.ts';
import { renderReport } from './report.ts';
import {
  isVerifiedCiContext,
  readDetachedSignatureFile,
  signPayloadWithSsh,
  verifyDetachedSshSignature,
  writeDetachedSignatureFile,
  type SshKeygenRunner,
} from './ssh-signing.ts';
import { ledgerFile, listTenantLedgers, lockTenant, type TenantDir } from './tenant.ts';

const MAX_WINDOW_FILE_BYTES = 32 * 1024 * 1024;
const EMAIL_PATTERN = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/;
const MENTION_PATTERN = /(?:^|[\s([{"'`,:;])@[A-Za-z0-9][A-Za-z0-9._-]*(?:\[bot\])?(?![A-Za-z0-9._-]*\/)/;
const TOP_LEVEL_ENTRIES = new Set<string>([
  ...AUDIT_WINDOW_TOP_FILES,
  'manifest.json',
  'manifest.sig.json',
  'prs',
]);

function sha256Bytes(buf: Uint8Array): string {
  return createHash('sha256').update(buf).digest('hex');
}

function scanTextClean(text: string, label: string, problems: string[]): void {
  if (containsSecret(text)) {
    problems.push(`${label}: contains secret or credential material`);
  }
  if (EMAIL_PATTERN.test(text)) {
    problems.push(`${label}: contains email address PII`);
  }
  if (MENTION_PATTERN.test(text)) {
    problems.push(`${label}: contains bare GitHub @-mention PII`);
  }
}

function isInsideRoot(rootReal: string, candidateReal: string): boolean {
  const rel = relative(rootReal, candidateReal);
  return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel));
}

function assertRegularFileInsideDir(rootReal: string, targetPath: string, label: string): string {
  const lst = lstatSync(targetPath);
  if (lst.isSymbolicLink()) {
    throw new Error(`${label}: refusing symlink`);
  }
  if (!lst.isFile()) {
    throw new Error(`${label}: expected regular file`);
  }
  if (lst.size > MAX_WINDOW_FILE_BYTES) {
    throw new Error(`${label}: exceeds maximum file size (${MAX_WINDOW_FILE_BYTES} bytes)`);
  }
  const real = realpathSync(targetPath);
  if (!isInsideRoot(rootReal, real)) {
    throw new Error(`${label}: path escapes audit-pack directory`);
  }
  return real;
}

function writeAtomicRegularFile(rootReal: string, relPosixPath: string, content: string): string {
  const target = join(rootReal, ...relPosixPath.split('/'));
  mkdirSync(dirname(target), { recursive: true });
  try {
    const lst = lstatSync(target);
    if (lst.isSymbolicLink()) {
      throw new Error(`Refusing to overwrite symlink ${relPosixPath} (${target})`);
    }
    if (!lst.isFile()) {
      throw new Error(`${relPosixPath} (${target}) exists and is not a regular file`);
    }
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e;
  }

  const tmpPath = join(dirname(target), `.fst-export-${randomBytes(6).toString('hex')}.tmp`);
  try {
    writeFileSync(tmpPath, content, { encoding: 'utf8', flag: 'wx', mode: 0o644 });
    renameSync(tmpPath, target);
  } catch (e) {
    rmSync(tmpPath, { force: true });
    throw e;
  }
  return target;
}

/**
 * Derives the canonical UTC window timestamp for a verified PR ledger:
 * - Merged PRs: the `merge` entry's GitHub timestamp when known (`at.kind === 'known'`),
 *   falling back to the `merge` entry's `recordedAt`.
 * - Open PRs: the latest entry's `recordedAt`.
 */
export function derivePrWindowTimestamp(ledger: Ledger): string {
  const typed = ledger.entries as unknown as readonly TypedEntry[];
  let mergeTs: string | null = null;
  for (const e of typed) {
    if (e.kind === 'merge') {
      mergeTs = e.at.basis !== 'unknown' ? e.at.time : e.recordedAt;
    }
  }
  if (mergeTs !== null) return mergeTs;
  const last = typed[typed.length - 1];
  if (last === undefined) {
    throw new Error('Cannot derive window timestamp from an empty ledger');
  }
  return last.recordedAt;
}

export interface ExportAuditWindowPackOptions {
  readonly tenant: TenantDir;
  readonly outDir: string;
  readonly scope: AuditWindowScope;
  readonly renderBriefJson: (ledger: Ledger) => string;
  readonly exportedAt: string;
  readonly force?: boolean;
  readonly sign?: boolean;
  readonly signingKey?: string;
  readonly cwd?: string;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly runSshKeygen?: SshKeygenRunner;
  readonly readGitConfig?: (key: string, cwd: string, env: Readonly<Record<string, string | undefined>>) => string | null;
}

export interface ExportAuditWindowPackResult {
  readonly outDir: string;
  readonly manifestPath: string;
  readonly predicatePath: string;
  readonly summaryJsonPath: string;
  readonly summaryMdPath: string;
  readonly signaturePath: string | null;
  readonly manifest: AuditWindowManifest;
  readonly predicate: AuditWindowPredicate;
  readonly summary: AuditWindowSummary;
  readonly signatureFingerprint: string | null;
}

interface PreparedPrPack {
  readonly change: ChangeId;
  readonly relDir: string;
  readonly windowTimestamp: string;
  readonly manifest: AuditPackManifest;
  readonly predicate: AuditPackPredicate;
  readonly prSummary: AuditWindowPrSummary;
  readonly files: Readonly<Record<AuditPackFileName | 'manifest.json', string>>;
}

/**
 * Exports a deterministic, zero-secret, zero-PII multi-PR / release-window
 * SOC 2 CC8.1 audit pack from a local tenant ledger directory into `outDir`.
 */
export function exportAuditWindowPack(options: ExportAuditWindowPackOptions): ExportAuditWindowPackResult {
  const { scope } = options;
  const release = lockTenant(options.tenant);
  const snapshots: { readonly change: ChangeId; readonly rawLedgerText: string; readonly read: ReturnType<typeof readLedger> }[] = [];

  try {
    const log = existsSync(options.tenant.collectionLog)
      ? readCollectionLogFile(options.tenant.collectionLog)
      : { entries: [], errors: [] };
    if (log.errors.length > 0) {
      throw new Error(
        `${options.tenant.collectionLog} reports ${log.errors.length} read error(s) (first at line ${log.errors[0]!.line}: ${log.errors[0]!.kind}); refusing audit-window export`,
      );
    }

    const allChanges = listTenantLedgers(options.tenant);
    const repoFiltered =
      scope.repo === null
        ? allChanges
        : allChanges.filter((ch) => `${ch.owner}/${ch.repo}` === scope.repo);

    for (const change of repoFiltered) {
      const deleted = deletionOf(log.entries, change);
      if (deleted !== undefined) {
        throw new Error(
          `Collection log records deletion of ${change.owner}/${change.repo}#${change.number} (${deleted.reason}), yet ledger file still exists; refusing audit-window export`,
        );
      }

      const sourcePath = ledgerFile(options.tenant, change);
      const rawLedgerText = readFileSync(sourcePath, 'utf8');
      const read = readLedger(rawLedgerText, { sha256Hex });
      if (read.errors.length > 0) {
        throw new Error(
          `Ledger ${sourcePath} failed integrity verification (${read.errors.length} error(s), first at line ${read.errors[0]!.line}: ${read.errors[0]!.kind})`,
        );
      }
      if (read.entries.length === 0) {
        throw new Error(`Ledger ${sourcePath} is empty`);
      }
      const missingHeads = headsNotInLedger(log.entries, change, read.entries);
      if (missingHeads.length > 0) {
        throw new Error(
          `Ledger ${sourcePath} is missing ${missingHeads.length} head(s) recorded in collection-log.jsonl (possible truncation or rollback); refusing audit-window export`,
        );
      }
      snapshots.push({ change, rawLedgerText, read });
    }
  } finally {
    release();
  }

  const prepared: PreparedPrPack[] = [];
  for (const snap of snapshots) {
    const ledgerBytes = Buffer.from(snap.rawLedgerText, 'utf8');
    const ledgerSha256 = sha256Bytes(ledgerBytes);
    const predicate = buildAuditPackPredicate(snap.read, {
      ledgerSha256,
      generatedAt: options.exportedAt,
    });
    if (!sameChange(predicate.change, snap.change)) {
      throw new Error(
        `Ledger change (${predicate.change.host}/${predicate.change.owner}/${predicate.change.repo}#${predicate.change.number}) does not match path (${snap.change.host}/${snap.change.owner}/${snap.change.repo}#${snap.change.number})`,
      );
    }

    if (scope.state !== 'all' && predicate.state !== scope.state) {
      continue;
    }
    const windowTimestamp = derivePrWindowTimestamp(snap.read);
    if (!timestampWithinWindow(windowTimestamp, scope.since, scope.until)) {
      continue;
    }

    const rendered = renderReport(snap.read, { full: true, names: () => new Map() });
    const auditorMarkdown = `${rendered.markdown.trimEnd()}\n`;
    const briefParsed = JSON.parse(options.renderBriefJson(snap.read)) as Record<string, unknown>;
    const briefJsonNormalized = `${JSON.stringify(briefParsed, null, 2)}\n`;
    const predicateJson = `${JSON.stringify(predicate, null, 2)}\n`;

    const prFilePayloads: Readonly<Record<AuditPackFileName, string>> = {
      'ledger.jsonl': snap.rawLedgerText,
      'brief.json': briefJsonNormalized,
      'auditor-report.md': auditorMarkdown,
      'attestation-predicate.json': predicateJson,
    };

    const prRelDir = auditWindowPrRelDir(predicate.change);
    const safetyProblems: string[] = [];
    for (const name of AUDIT_PACK_FILES) {
      scanTextClean(prFilePayloads[name], `${prRelDir}/${name}`, safetyProblems);
    }
    if (safetyProblems.length > 0) {
      throw new Error(`Refusing to export audit window containing secrets or personal data:\n${safetyProblems.join('\n')}`);
    }

    const prFileDigests: AuditPackFileDigest[] = AUDIT_PACK_FILES.map((path) => {
      const bytes = Buffer.from(prFilePayloads[path], 'utf8');
      return { path, sha256: sha256Bytes(bytes), bytes: bytes.byteLength };
    });

    const prManifest = sealAuditPackManifest(
      {
        schema: AUDIT_PACK_MANIFEST_SCHEMA,
        exported_at: options.exportedAt,
        predicate_type: AUDIT_PACK_PREDICATE_TYPE,
        change: predicate.change,
        state: predicate.state,
        head_sha: predicate.revision.head_sha,
        landed_sha: predicate.revision.landed?.sha ?? null,
        ledger_head: {
          seq: predicate.ledger.head_seq,
          hash: predicate.ledger.head_hash,
        },
        files: prFileDigests,
      },
      sha256Hex,
    );
    const prManifestJson = `${JSON.stringify(prManifest, null, 2)}\n`;
    const prManifestProblems: string[] = [];
    scanTextClean(prManifestJson, `${prRelDir}/manifest.json`, prManifestProblems);
    if (prManifestProblems.length > 0) {
      throw new Error(`Refusing to export audit window containing secrets or personal data:\n${prManifestProblems.join('\n')}`);
    }

    prepared.push({
      change: predicate.change,
      relDir: prRelDir,
      windowTimestamp,
      manifest: prManifest,
      predicate,
      prSummary: buildAuditWindowPrSummary({
        manifest: prManifest,
        predicate,
        windowTimestamp,
      }),
      files: {
        ...prFilePayloads,
        'manifest.json': prManifestJson,
      },
    });
  }

  prepared.sort((a, b) => compareChangeIds(a.change, b.change));

  if (prepared.length === 0) {
    const filters = [
      scope.repo !== null ? `repo=${scope.repo}` : null,
      scope.state !== 'all' ? `state=${scope.state}` : null,
      scope.since !== null ? `since=${scope.since}` : null,
      scope.until !== null ? `until=${scope.until}` : null,
    ].filter((x): x is string => x !== null);
    throw new Error(
      `No matching PR ledgers found in ${options.tenant.root}${filters.length > 0 ? ` (${filters.join(', ')})` : ''}; refusing to export an empty audit window`,
    );
  }

  const prSummaries = prepared.map((p) => p.prSummary);
  const summary = buildAuditWindowSummary({
    generatedAt: options.exportedAt,
    tenantId: options.tenant.id,
    scope,
    prs: prSummaries,
  });
  const predicate = buildAuditWindowPredicate({
    generatedAt: options.exportedAt,
    tenantId: options.tenant.id,
    scope,
    prs: prSummaries,
  });
  const summaryJson = `${JSON.stringify(summary, null, 2)}\n`;
  const summaryMd = renderAuditWindowSummaryMarkdown(summary);
  const predicateJson = `${JSON.stringify(predicate, null, 2)}\n`;

  const topPayloads: Readonly<Record<'summary.json' | 'summary.md' | 'attestation-predicate.json', string>> = {
    'summary.json': summaryJson,
    'summary.md': summaryMd,
    'attestation-predicate.json': predicateJson,
  };

  const topSafetyProblems: string[] = [];
  for (const name of AUDIT_WINDOW_TOP_FILES) {
    scanTextClean(topPayloads[name], name, topSafetyProblems);
  }
  if (topSafetyProblems.length > 0) {
    throw new Error(`Refusing to export audit window containing secrets or personal data:\n${topSafetyProblems.join('\n')}`);
  }

  const allFiles: AuditWindowFileDigest[] = [];
  for (const name of AUDIT_WINDOW_TOP_FILES) {
    const bytes = Buffer.from(topPayloads[name], 'utf8');
    allFiles.push({ path: name, sha256: sha256Bytes(bytes), bytes: bytes.byteLength });
  }
  for (const p of prepared) {
    for (const fileName of [...AUDIT_PACK_FILES, 'manifest.json' as const]) {
      const relPath = `${p.relDir}/${fileName}`;
      const bytes = Buffer.from(p.files[fileName], 'utf8');
      allFiles.push({ path: relPath, sha256: sha256Bytes(bytes), bytes: bytes.byteLength });
    }
  }
  allFiles.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));

  const manifest = sealAuditWindowManifest(
    {
      schema: AUDIT_WINDOW_MANIFEST_SCHEMA,
      exported_at: options.exportedAt,
      predicate_type: AUDIT_WINDOW_PREDICATE_TYPE,
      tenant_id: options.tenant.id,
      scope: {
        repo: scope.repo,
        state: scope.state,
        since: scope.since,
        until: scope.until,
      },
      pr_count: prepared.length,
      prs: prepared.map((p) => ({
        change: p.manifest.change,
        path: p.relDir,
        state: p.manifest.state,
        window_timestamp: p.windowTimestamp,
        head_sha: p.manifest.head_sha,
        landed_sha: p.manifest.landed_sha,
        ledger_head: p.manifest.ledger_head,
        pack_manifest_sha256: p.manifest.integrity.manifest_sha256,
      })),
      files: allFiles,
    },
    sha256Hex,
  );
  const manifestJson = `${JSON.stringify(manifest, null, 2)}\n`;
  const manifestProblems: string[] = [];
  scanTextClean(manifestJson, 'manifest.json', manifestProblems);
  if (manifestProblems.length > 0) {
    throw new Error(`Refusing to export audit window manifest containing secrets or personal data:\n${manifestProblems.join('\n')}`);
  }

  // Validate target directory BEFORE signing or writing so failures leave zero partial files.
  const absOutDir = resolve(options.cwd ?? process.cwd(), options.outDir);
  let outDirExists = false;
  try {
    const lst = lstatSync(absOutDir);
    if (lst.isSymbolicLink() && !statSync(absOutDir).isDirectory()) {
      throw new Error(`Audit-window output path exists and is not a directory: ${options.outDir}`);
    }
    if (!statSync(absOutDir).isDirectory()) {
      throw new Error(`Audit-window output path exists and is not a directory: ${options.outDir}`);
    }
    outDirExists = true;
    const existingEntries = readdirSync(absOutDir);
    const hasPackEntry = existingEntries.some((entry) => TOP_LEVEL_ENTRIES.has(entry));
    if (hasPackEntry && !options.force) {
      throw new Error(`Audit pack files already exist at ${options.outDir}; pass --force to overwrite`);
    }
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e;
  }

  // Perform optional SSH signing BEFORE writing anything to disk.
  let detachedSig: ReturnType<typeof signPayloadWithSsh> | null = null;
  if (options.sign) {
    const predicateDigest = allFiles.find((f) => f.path === 'attestation-predicate.json')!.sha256;
    const sigPayload = buildAuditWindowSignaturePayload({
      tenantId: options.tenant.id,
      scope,
      prCount: prepared.length,
      manifestSha256: manifest.integrity.manifest_sha256,
      predicateSha256: predicateDigest,
      signedAt: options.exportedAt,
    });
    detachedSig = signPayloadWithSsh(sigPayload, {
      ...(options.signingKey !== undefined ? { signingKey: options.signingKey } : {}),
      ...(options.cwd !== undefined ? { cwd: options.cwd } : {}),
      ...(options.env !== undefined ? { env: options.env } : {}),
      ...(options.runSshKeygen !== undefined ? { runSshKeygen: options.runSshKeygen } : {}),
      ...(options.readGitConfig !== undefined ? { readGitConfig: options.readGitConfig } : {}),
    });
  }

  if (!outDirExists) {
    mkdirSync(absOutDir, { recursive: true });
  }
  const outReal = realpathSync(absOutDir);

  // On `--force`, clean existing `prs/` directory so stale PR packs from an earlier export never linger.
  const prsRoot = join(outReal, 'prs');
  if (existsSync(prsRoot)) {
    const prsLst = lstatSync(prsRoot);
    if (prsLst.isSymbolicLink()) {
      throw new Error(`Refusing to overwrite symlink ${prsRoot}`);
    }
    rmSync(prsRoot, { recursive: true, force: true });
  }

  for (const p of prepared) {
    for (const fileName of [...AUDIT_PACK_FILES, 'manifest.json' as const]) {
      writeAtomicRegularFile(outReal, `${p.relDir}/${fileName}`, p.files[fileName]);
    }
  }
  for (const name of AUDIT_WINDOW_TOP_FILES) {
    writeAtomicRegularFile(outReal, name, topPayloads[name]);
  }
  const manifestPath = writeAtomicRegularFile(outReal, 'manifest.json', manifestJson);
  const predicatePath = join(outReal, 'attestation-predicate.json');
  const summaryJsonPath = join(outReal, 'summary.json');
  const summaryMdPath = join(outReal, 'summary.md');

  const sigTarget = join(outReal, 'manifest.sig.json');
  let signaturePath: string | null = null;
  let signatureFingerprint: string | null = null;
  if (detachedSig !== null) {
    try {
      const lst = lstatSync(sigTarget);
      if (lst.isSymbolicLink() || !lst.isFile()) {
        throw new Error(`manifest.sig.json (${sigTarget}) must be a regular file`);
      }
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e;
    }
    writeDetachedSignatureFile(sigTarget, detachedSig);
    signaturePath = sigTarget;
    signatureFingerprint = detachedSig.key_fingerprint;
  } else if (options.force) {
    try {
      const lst = lstatSync(sigTarget);
      if (lst.isSymbolicLink()) {
        throw new Error(`Refusing to remove symlink ${sigTarget}`);
      }
      rmSync(sigTarget, { force: true });
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e;
    }
  }

  return {
    outDir: outReal,
    manifestPath,
    predicatePath,
    summaryJsonPath,
    summaryMdPath,
    signaturePath,
    manifest,
    predicate,
    summary,
    signatureFingerprint,
  };
}

/**
 * Peeks `manifest.json` in `dir` to classify an audit pack as single-PR (`fieldstation-audit-pack/1`),
 * multi-PR window (`fieldstation-audit-window/1`), or unknown. Never follows symlinks.
 */
export function detectAuditPackKind(dir: string): 'single' | 'window' | 'unknown' {
  try {
    const absDir = resolve(dir);
    const lst = lstatSync(absDir);
    if (lst.isSymbolicLink() || !lst.isDirectory()) return 'unknown';
    const manifestPath = join(absDir, 'manifest.json');
    const mLst = lstatSync(manifestPath);
    if (mLst.isSymbolicLink() || !mLst.isFile() || mLst.size > MAX_WINDOW_FILE_BYTES) return 'unknown';
    const parsed = JSON.parse(readFileSync(manifestPath, 'utf8')) as { schema?: unknown };
    if (parsed.schema === AUDIT_WINDOW_MANIFEST_SCHEMA) return 'window';
    if (parsed.schema === AUDIT_PACK_MANIFEST_SCHEMA) return 'single';
    return 'unknown';
  } catch {
    return 'unknown';
  }
}

export interface VerifyAuditWindowPackResult {
  readonly ok: boolean;
  readonly dir: string;
  readonly manifest: AuditWindowManifest | null;
  readonly predicate: AuditWindowPredicate | null;
  readonly summary: AuditWindowSummary | null;
  readonly checks: {
    readonly manifestValid: boolean;
    readonly filesIntact: boolean;
    readonly childPacksValid: boolean;
    readonly rollupConsistent: boolean;
    readonly zeroSecretsAndPii: boolean;
  };
  readonly signature: {
    readonly present: boolean;
    readonly status: 'none' | 'verified' | 'unverified' | 'invalid';
    readonly keyFingerprint: string | null;
    readonly principal: string | null;
    readonly verifiedBy: 'local' | 'ci' | null;
  };
  readonly problems: readonly string[];
}

function collectAllFilesRecursively(
  rootReal: string,
  curDir: string,
  relPrefix: string,
  foundFiles: Set<string>,
  problems: string[],
): void {
  const entries = readdirSync(curDir).sort();
  for (const entry of entries) {
    const fullPath = join(curDir, entry);
    const relPath = relPrefix === '' ? entry : `${relPrefix}/${entry}`;
    const lst = lstatSync(fullPath);
    if (lst.isSymbolicLink()) {
      problems.push(`${relPath}: refusing symlink inside audit-window directory`);
      continue;
    }
    if (lst.isDirectory()) {
      const real = realpathSync(fullPath);
      if (!isInsideRoot(rootReal, real)) {
        problems.push(`${relPath}: directory escapes audit-window root`);
        continue;
      }
      collectAllFilesRecursively(rootReal, fullPath, relPath, foundFiles, problems);
    } else if (lst.isFile()) {
      foundFiles.add(relPath);
    } else {
      problems.push(`${relPath}: unexpected non-regular filesystem entry`);
    }
  }
}

/**
 * Verifies a multi-PR / release-window SOC 2 CC8.1 audit pack completely offline:
 * directory hygiene, manifest SHA-256, every file digest, full single-PR verification
 * of every child PR pack, semantic re-derivation of predicate/summary.json/summary.md,
 * zero secrets & zero PII, and optional SSH detached signature verification.
 */
export function verifyAuditWindowPack(
  dir: string,
  options: VerifyAuditPackOptions = {},
): VerifyAuditWindowPackResult {
  const problems: string[] = [];
  const checks = {
    manifestValid: false,
    filesIntact: false,
    childPacksValid: false,
    rollupConsistent: false,
    zeroSecretsAndPii: true,
  };
  let signature: VerifyAuditWindowPackResult['signature'] = {
    present: false,
    status: 'none',
    keyFingerprint: null,
    principal: null,
    verifiedBy: null,
  };

  const absDir = resolve(dir);
  if (!existsSync(absDir)) {
    return {
      ok: false,
      dir: absDir,
      manifest: null,
      predicate: null,
      summary: null,
      checks,
      signature,
      problems: [`Audit-window directory does not exist: ${absDir}`],
    };
  }

  let rootReal: string;
  try {
    const dirLst = lstatSync(absDir);
    if (dirLst.isSymbolicLink() || !dirLst.isDirectory()) {
      throw new Error(`Audit-window path must be a regular directory: ${absDir}`);
    }
    rootReal = realpathSync(absDir);
  } catch (e) {
    return {
      ok: false,
      dir: absDir,
      manifest: null,
      predicate: null,
      summary: null,
      checks,
      signature,
      problems: [e instanceof Error ? e.message : String(e)],
    };
  }

  const checkClean = (text: string, label: string): void => {
    const before = problems.length;
    scanTextClean(text, label, problems);
    if (problems.length > before) checks.zeroSecretsAndPii = false;
  };

  // 1. Walk entire directory tree (no symlinks, no extra files)
  const diskFiles = new Set<string>();
  collectAllFilesRecursively(rootReal, rootReal, '', diskFiles, problems);

  // 2. Read and validate manifest.json
  const manifestPath = join(rootReal, 'manifest.json');
  let manifest: AuditWindowManifest | null = null;
  try {
    const manifestReal = assertRegularFileInsideDir(rootReal, manifestPath, 'manifest.json');
    const manifestText = readFileSync(manifestReal, 'utf8');
    checkClean(manifestText, 'manifest.json');
    const parsedManifest = JSON.parse(manifestText) as unknown;
    const manifestProblems = validateAuditWindowManifest(parsedManifest, sha256Hex);
    if (manifestProblems.length > 0) {
      problems.push(...manifestProblems);
    } else {
      manifest = parsedManifest as AuditWindowManifest;
      checks.manifestValid = true;
    }
  } catch (e) {
    problems.push(`manifest.json: ${e instanceof Error ? e.message : String(e)}`);
  }

  if (manifest === null) {
    return {
      ok: false,
      dir: rootReal,
      manifest: null,
      predicate: null,
      summary: null,
      checks,
      signature,
      problems,
    };
  }

  // 3. Verify exact expected file set + every file's byte length & SHA-256 digest
  const expectedFiles = new Set<string>(['manifest.json']);
  for (const f of manifest.files) expectedFiles.add(f.path);
  for (const actual of diskFiles) {
    if (actual === 'manifest.sig.json') continue;
    if (!expectedFiles.has(actual)) {
      problems.push(`Unexpected extra file in audit-window directory: ${actual}`);
    }
  }

  const fileTexts = new Map<string, string>();
  const fileDigests = new Map<string, string>();
  let allFilesIntact = problems.length === 0;

  for (const entry of manifest.files) {
    const fullPath = join(rootReal, ...entry.path.split('/'));
    try {
      const fileReal = assertRegularFileInsideDir(rootReal, fullPath, entry.path);
      const rawBuf = readFileSync(fileReal);
      const digest = sha256Bytes(rawBuf);
      if (rawBuf.byteLength !== entry.bytes) {
        problems.push(`${entry.path}: byte length mismatch (expected ${entry.bytes}, got ${rawBuf.byteLength})`);
        allFilesIntact = false;
      }
      if (digest !== entry.sha256) {
        problems.push(`${entry.path}: SHA-256 digest mismatch (expected ${entry.sha256}, got ${digest})`);
        allFilesIntact = false;
      }
      fileDigests.set(entry.path, digest);
      if ((AUDIT_WINDOW_TOP_FILES as readonly string[]).includes(entry.path)) {
        const text = rawBuf.toString('utf8');
        fileTexts.set(entry.path, text);
        checkClean(text, entry.path);
      }
    } catch (e) {
      problems.push(`${entry.path}: ${e instanceof Error ? e.message : String(e)}`);
      allFilesIntact = false;
    }
  }

  // Ensure every PR declared in manifest.prs has all 5 required pack files listed in manifest.files
  for (const prEntry of manifest.prs) {
    for (const fileName of [...AUDIT_PACK_FILES, 'manifest.json' as const]) {
      const expectedRel = `${prEntry.path}/${fileName}`;
      if (!fileDigests.has(expectedRel)) {
        problems.push(`manifest.files: missing required child pack file ${expectedRel}`);
        allFilesIntact = false;
      }
    }
  }
  checks.filesIntact = allFilesIntact;

  // 4. Independently verify EVERY child PR pack offline using verifyAuditPack
  let allChildrenValid = true;
  const derivedPrSummaries: AuditWindowPrSummary[] = [];
  for (const prEntry of manifest.prs) {
    const childDir = join(rootReal, ...prEntry.path.split('/'));
    const childRes = verifyAuditPack(
      childDir,
      options.env !== undefined ? { env: options.env } : {},
    );
    if (!childRes.ok || childRes.manifest === null || childRes.predicate === null) {
      allChildrenValid = false;
      for (const p of childRes.problems) {
        problems.push(`${prEntry.path}: ${p}`);
      }
      if (!childRes.checks.zeroSecretsAndPii) {
        checks.zeroSecretsAndPii = false;
      }
      continue;
    }

    if (!sameChange(childRes.manifest.change, prEntry.change)) {
      allChildrenValid = false;
      problems.push(`${prEntry.path}: child pack change does not match window manifest entry`);
      continue;
    }
    if (childRes.manifest.integrity.manifest_sha256 !== prEntry.pack_manifest_sha256) {
      allChildrenValid = false;
      problems.push(`${prEntry.path}: child pack manifest_sha256 does not match window manifest`);
      continue;
    }
    if (
      childRes.manifest.state !== prEntry.state ||
      childRes.manifest.head_sha !== prEntry.head_sha ||
      childRes.manifest.landed_sha !== prEntry.landed_sha ||
      childRes.manifest.ledger_head.seq !== prEntry.ledger_head.seq ||
      childRes.manifest.ledger_head.hash !== prEntry.ledger_head.hash
    ) {
      allChildrenValid = false;
      problems.push(`${prEntry.path}: child pack metadata does not match window manifest entry`);
      continue;
    }

    // Re-derive windowTimestamp directly from child ledger.jsonl and verify scope compliance
    const childLedgerText = readFileSync(join(childDir, 'ledger.jsonl'), 'utf8');
    const childLedger = readLedger(childLedgerText, { sha256Hex });
    const derivedWindowTs = derivePrWindowTimestamp(childLedger);
    if (derivedWindowTs !== prEntry.window_timestamp) {
      allChildrenValid = false;
      problems.push(`${prEntry.path}: window_timestamp (${prEntry.window_timestamp}) does not match ledger (${derivedWindowTs})`);
      continue;
    }
    if (manifest.scope.repo !== null && `${prEntry.change.owner}/${prEntry.change.repo}` !== manifest.scope.repo) {
      allChildrenValid = false;
      problems.push(`${prEntry.path}: PR repo does not match declared scope.repo (${manifest.scope.repo})`);
      continue;
    }
    if (manifest.scope.state !== 'all' && prEntry.state !== manifest.scope.state) {
      allChildrenValid = false;
      problems.push(`${prEntry.path}: PR state (${prEntry.state}) does not match declared scope.state (${manifest.scope.state})`);
      continue;
    }
    if (!timestampWithinWindow(derivedWindowTs, manifest.scope.since, manifest.scope.until)) {
      allChildrenValid = false;
      problems.push(`${prEntry.path}: window_timestamp (${derivedWindowTs}) falls outside declared scope window`);
      continue;
    }

    derivedPrSummaries.push(
      buildAuditWindowPrSummary({
        manifest: childRes.manifest,
        predicate: childRes.predicate,
        windowTimestamp: derivedWindowTs,
      }),
    );
  }
  checks.childPacksValid = allChildrenValid && derivedPrSummaries.length === manifest.pr_count;

  // 5. Semantically re-derive attestation-predicate.json, summary.json, and summary.md from verified child packs
  let parsedPredicate: AuditWindowPredicate | null = null;
  let parsedSummary: AuditWindowSummary | null = null;
  if (checks.childPacksValid) {
    const expectedPredicate = buildAuditWindowPredicate({
      generatedAt: manifest.exported_at,
      tenantId: manifest.tenant_id,
      scope: manifest.scope,
      prs: derivedPrSummaries,
    });
    const expectedSummary = buildAuditWindowSummary({
      generatedAt: manifest.exported_at,
      tenantId: manifest.tenant_id,
      scope: manifest.scope,
      prs: derivedPrSummaries,
    });
    const expectedMd = renderAuditWindowSummaryMarkdown(expectedSummary);

    let predOk = false;
    let sumJsonOk = false;
    let sumMdOk = false;

    const predText = fileTexts.get('attestation-predicate.json');
    if (predText !== undefined) {
      try {
        const rawPred = JSON.parse(predText) as unknown;
        const predProblems = validateAuditWindowPredicate(rawPred);
        if (predProblems.length > 0) {
          problems.push(...predProblems);
        } else if (canonicalize(rawPred) !== canonicalize(expectedPredicate)) {
          problems.push('attestation-predicate.json: derived rollup or PR summaries do not match child packs (possible predicate forgery)');
        } else {
          parsedPredicate = rawPred as AuditWindowPredicate;
          predOk = true;
        }
      } catch (e) {
        problems.push(`attestation-predicate.json: invalid JSON (${e instanceof Error ? e.message : String(e)})`);
      }
    }

    const sumText = fileTexts.get('summary.json');
    if (sumText !== undefined) {
      try {
        const rawSum = JSON.parse(sumText) as unknown;
        const sumProblems = validateAuditWindowSummary(rawSum);
        if (sumProblems.length > 0) {
          problems.push(...sumProblems);
        } else if (canonicalize(rawSum) !== canonicalize(expectedSummary)) {
          problems.push('summary.json: derived rollup or PR summaries do not match child packs');
        } else {
          parsedSummary = rawSum as AuditWindowSummary;
          sumJsonOk = true;
        }
      } catch (e) {
        problems.push(`summary.json: invalid JSON (${e instanceof Error ? e.message : String(e)})`);
      }
    }

    const mdText = fileTexts.get('summary.md');
    if (mdText !== undefined) {
      if (mdText !== expectedMd) {
        problems.push('summary.md: content does not match deterministic summary derived from child packs');
      } else {
        sumMdOk = true;
      }
    }

    checks.rollupConsistent = predOk && sumJsonOk && sumMdOk;
  }

  // 6. Optional detached SSH signature (`manifest.sig.json`)
  const sigPath = join(rootReal, 'manifest.sig.json');
  let sigPresent = false;
  try {
    lstatSync(sigPath);
    sigPresent = true;
  } catch {
    sigPresent = false;
  }

  if (sigPresent) {
    try {
      const sigReal = assertRegularFileInsideDir(rootReal, sigPath, 'manifest.sig.json');
      const sigText = readFileSync(sigReal, 'utf8');
      checkClean(sigText, 'manifest.sig.json');
      const sig = readDetachedSignatureFile(sigReal);
      if (sig.namespace !== SSH_AUDIT_WINDOW_NAMESPACE || sig.payload.schema !== SSH_AUDIT_WINDOW_NAMESPACE) {
        problems.push(`manifest.sig.json: unexpected namespace ${sig.namespace}, expected ${SSH_AUDIT_WINDOW_NAMESPACE}`);
        signature = {
          present: true,
          status: 'invalid',
          keyFingerprint: sig.key_fingerprint,
          principal: null,
          verifiedBy: null,
        };
      } else {
        const payload = sig.payload as AuditWindowSignaturePayload;
        const predDigest = fileDigests.get('attestation-predicate.json');
        const payloadMatches =
          payload.tenant_id === manifest.tenant_id &&
          payload.pr_count === manifest.pr_count &&
          canonicalize(payload.scope) === canonicalize(manifest.scope) &&
          payload.manifest_sha256 === manifest.integrity.manifest_sha256 &&
          predDigest !== undefined &&
          payload.predicate_sha256 === predDigest;

        if (!payloadMatches) {
          problems.push('manifest.sig.json: signed payload does not match manifest.json or attestation-predicate.json');
          signature = {
            present: true,
            status: 'invalid',
            keyFingerprint: sig.key_fingerprint,
            principal: null,
            verifiedBy: null,
          };
        } else if (options.allowedSignersPath !== undefined) {
          const verifiedBy =
            manifest.prs.length > 0 && isVerifiedCiContext(manifest.prs[0]!.change, options.env) ? 'ci' : 'local';
          const att = verifyDetachedSshSignature(sig, {
            expectedNamespace: SSH_AUDIT_WINDOW_NAMESPACE,
            expectedHeadSha: '0'.repeat(40),
            allowedSignersPath: options.allowedSignersPath,
            verifiedBy,
            ...(options.env !== undefined ? { env: options.env } : {}),
            ...(options.runSshKeygen !== undefined ? { runSshKeygen: options.runSshKeygen } : {}),
          });
          signature = {
            present: true,
            status: att.status,
            keyFingerprint: att.keyFingerprint,
            principal: att.principal,
            verifiedBy: att.status === 'verified' ? att.verifiedBy : null,
          };
          if (att.status !== 'verified') {
            problems.push(`manifest.sig.json: SSH signature (${att.keyFingerprint}) failed verification against allowed_signers`);
          }
        } else {
          signature = {
            present: true,
            status: 'unverified',
            keyFingerprint: sig.key_fingerprint,
            principal: null,
            verifiedBy: null,
          };
        }
      }
    } catch (e) {
      problems.push(`manifest.sig.json: ${e instanceof Error ? e.message : String(e)}`);
      signature = {
        present: true,
        status: 'invalid',
        keyFingerprint: null,
        principal: null,
        verifiedBy: null,
      };
    }
  } else if (options.allowedSignersPath !== undefined) {
    problems.push('manifest.sig.json: missing required detached SSH signature (--allowed-signers was specified)');
    signature = {
      present: false,
      status: 'invalid',
      keyFingerprint: null,
      principal: null,
      verifiedBy: null,
    };
  }

  const sigOk = options.allowedSignersPath !== undefined ? signature.status === 'verified' : signature.status !== 'invalid';
  const ok =
    checks.manifestValid &&
    checks.filesIntact &&
    checks.childPacksValid &&
    checks.rollupConsistent &&
    checks.zeroSecretsAndPii &&
    sigOk &&
    problems.length === 0;

  return {
    ok,
    dir: rootReal,
    manifest,
    predicate: parsedPredicate,
    summary: parsedSummary,
    checks,
    signature,
    problems,
  };
}
