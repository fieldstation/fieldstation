// SOC 2 CC8.1 audit-pack export and offline verification (`fst export`).
//
// Writes a deterministic, zero-secret, zero-PII audit pack directory:
//   - ledger.jsonl                (append-only hash-chained PR ledger)
//   - brief.json                  (deterministic fieldstation-brief/1 JSON)
//   - auditor-report.md           (full pseudonymized auditor/handoff Markdown)
//   - attestation-predicate.json  (`actions/attest@v4` in-toto custom predicate)
//   - manifest.json               (sealed `fieldstation-audit-pack/1` with SHA-256 digests)
//   - manifest.sig.json           (optional detached OpenSSH signature via `--sign`)
//
// Offline verification (`verifyAuditPack`) checks directory hygiene (no extra files,
// symlinks, or non-regular files), all file byte lengths & SHA-256 digests, zero-secret
// & zero-PII invariants, ledger hash chain integrity, full semantic re-derivation of
// `attestation-predicate.json` and `auditor-report.md` from `ledger.jsonl`, `brief.json`
// consistency, and optional detached OpenSSH signature verification.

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
import { isAbsolute, join, relative, resolve } from 'node:path';

import {
  AUDIT_PACK_FILES,
  AUDIT_PACK_MANIFEST_SCHEMA,
  AUDIT_PACK_PREDICATE_TYPE,
  SSH_AUDIT_PACK_NAMESPACE,
  buildAuditPackPredicate,
  buildAuditPackSignaturePayload,
  canonicalize,
  readLedger,
  sealAuditPackManifest,
  validateAuditPackManifest,
  validateAuditPackPredicate,
  type AuditPackFileDigest,
  type AuditPackFileName,
  type AuditPackManifest,
  type AuditPackPredicate,
  type AuditPackSignaturePayload,
  type ChangeId,
  type Ledger,
  type OperatorAttestation,
} from '@fieldstationsh/core';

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
import { ledgerFile, lockTenant, type TenantDir } from './tenant.ts';

const MAX_AUDIT_PACK_FILE_BYTES = 32 * 1024 * 1024;
const ALLOWED_PACK_ENTRIES = new Set<string>([
  ...AUDIT_PACK_FILES,
  'manifest.json',
  'manifest.sig.json',
]);

/** Matches email addresses anywhere in text (never permitted in exported audit packs). */
const EMAIL_PATTERN = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/;
/**
 * Matches standalone GitHub `@`-mentions (`@login`, `(@login)`, `@app[bot]`) while
 * permitting legitimate repo scoped paths (`packages/@scope/pkg`, `app/@modal/page.tsx`, `(@scope/pkg)`).
 */
const MENTION_PATTERN = /(?:^|[\s([{"'`,:;])@[A-Za-z0-9][A-Za-z0-9._-]*(?:\[bot\])?(?![A-Za-z0-9._-]*\/)/;

function sha256Bytes(buf: Uint8Array): string {
  return createHash('sha256').update(buf).digest('hex');
}

export interface ExportAuditPackOptions {
  readonly change: ChangeId;
  readonly tenant: TenantDir;
  readonly outDir: string;
  /**
   * Builds the deterministic `fieldstation-brief/1` JSON string from the single
   * lock-verified `Ledger` snapshot read during export (eliminates TOCTOU double reads).
   */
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

export interface ExportAuditPackResult {
  readonly outDir: string;
  readonly manifestPath: string;
  readonly predicatePath: string;
  readonly signaturePath: string | null;
  readonly manifest: AuditPackManifest;
  readonly predicate: AuditPackPredicate;
  readonly signatureFingerprint: string | null;
}

export interface VerifyAuditPackOptions {
  readonly allowedSignersPath?: string;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly runSshKeygen?: SshKeygenRunner;
}

export interface VerifyAuditPackResult {
  readonly ok: boolean;
  readonly dir: string;
  readonly manifest: AuditPackManifest | null;
  readonly predicate: AuditPackPredicate | null;
  readonly signature: {
    readonly present: boolean;
    readonly status: 'none' | 'unverified' | 'verified' | 'invalid';
    readonly keyFingerprint: string | null;
    readonly principal: string | null;
    readonly verifiedBy: 'local' | 'ci' | null;
  };
  readonly checks: {
    readonly manifestValid: boolean;
    readonly filesIntact: boolean;
    readonly ledgerChainValid: boolean;
    readonly predicateValid: boolean;
    readonly briefConsistent: boolean;
    readonly zeroSecretsAndPii: boolean;
  };
  readonly problems: readonly string[];
}

function scanAuditPackTextForSecretsAndPii(text: string, label: string, problems: string[]): void {
  if (containsSecret(text)) {
    problems.push(`${label}: appears to contain a secret or credential`);
  }
  if (EMAIL_PATTERN.test(text) || MENTION_PATTERN.test(text)) {
    problems.push(`${label}: contains an @-mention or email address`);
  }
}

function assertRegularFileInsideDir(rootReal: string, candidatePath: string, label: string): string {
  const lst = lstatSync(candidatePath);
  if (lst.isSymbolicLink()) {
    throw new Error(`${label} (${candidatePath}) must not be a symlink inside audit-pack directory ${rootReal}`);
  }
  if (!lst.isFile()) {
    throw new Error(`${label} (${candidatePath}) must be a regular file`);
  }
  if (lst.size > MAX_AUDIT_PACK_FILE_BYTES) {
    throw new Error(`${label} (${candidatePath}) exceeds maximum audit-pack file size (${MAX_AUDIT_PACK_FILE_BYTES} bytes)`);
  }
  const candidateReal = realpathSync(candidatePath);
  const rel = relative(rootReal, candidateReal);
  if (rel === '' || rel.startsWith('..') || isAbsolute(rel)) {
    throw new Error(`${label} (${candidatePath}) escapes audit-pack directory ${rootReal}`);
  }
  return candidateReal;
}

function writeAtomicRegularFile(outReal: string, filename: string, content: string): string {
  const target = join(outReal, filename);
  try {
    const lst = lstatSync(target);
    if (lst.isSymbolicLink()) {
      throw new Error(`${filename} (${target}) is a symlink; refusing to overwrite`);
    }
    if (!lst.isFile()) {
      throw new Error(`${filename} (${target}) exists and is not a regular file`);
    }
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e;
  }

  const tmpPath = join(outReal, `.fst-export-${randomBytes(6).toString('hex')}.tmp`);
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
 * Exports a deterministic, zero-secret, zero-PII SOC 2 CC8.1 audit pack for `change`
 * from the local tenant ledger into `outDir`.
 */
export function exportAuditPack(options: ExportAuditPackOptions): ExportAuditPackResult {
  const release = lockTenant(options.tenant);
  let rawLedgerText: string;
  let read: ReturnType<typeof readLedger>;
  try {
    // Enforce collection-log deletion and truncation (`headsNotInLedger`) invariants identically to `fst brief` / `fst publish`.
    const log = existsSync(options.tenant.collectionLog)
      ? readCollectionLogFile(options.tenant.collectionLog)
      : { entries: [], errors: [] };
    if (log.errors.length > 0) {
      throw new Error(
        `${options.tenant.collectionLog} reports ${log.errors.length} read error(s) (first at line ${log.errors[0]!.line}: ${log.errors[0]!.kind}); refusing audit-pack export`,
      );
    }
    const deleted = deletionOf(log.entries, options.change);
    if (deleted !== undefined) {
      throw new Error(
        `Collection log records deletion of ${options.change.owner}/${options.change.repo}#${options.change.number} (${deleted.reason}); refusing audit-pack export`,
      );
    }

    const sourceLedgerPath = ledgerFile(options.tenant, options.change);
    if (!existsSync(sourceLedgerPath)) {
      throw new Error(
        `No ledger found for ${options.change.owner}/${options.change.repo}#${options.change.number} at ${sourceLedgerPath}`,
      );
    }

    rawLedgerText = readFileSync(sourceLedgerPath, 'utf8');
    read = readLedger(rawLedgerText, { sha256Hex });
    if (read.errors.length > 0) {
      throw new Error(
        `Ledger ${sourceLedgerPath} failed integrity verification (${read.errors.length} error(s), first at line ${read.errors[0]!.line}: ${read.errors[0]!.kind})`,
      );
    }
    if (read.entries.length === 0) {
      throw new Error(`Ledger ${sourceLedgerPath} is empty`);
    }

    const missingHeads = headsNotInLedger(log.entries, options.change, read.entries);
    if (missingHeads.length > 0) {
      throw new Error(
        `Ledger ${sourceLedgerPath} is missing ${missingHeads.length} head(s) recorded in collection-log.jsonl (possible truncation or rollback); refusing audit-pack export`,
      );
    }
  } finally {
    release();
  }

  const ledgerBytes = Buffer.from(rawLedgerText, 'utf8');
  const ledgerSha256 = sha256Bytes(ledgerBytes);

  // Render full auditor/handoff report with zero-PII pseudonymized identities (never read identity-map logins into exported packs).
  const rendered = renderReport(read, { full: true, names: () => new Map() });
  const auditorMarkdown = `${rendered.markdown.trimEnd()}\n`;

  // Build deterministic brief.json from the exact same verified ledger snapshot.
  const briefParsed = JSON.parse(options.renderBriefJson(read)) as Record<string, unknown>;
  const briefJsonNormalized = `${JSON.stringify(briefParsed, null, 2)}\n`;

  const predicate = buildAuditPackPredicate(read, {
    ledgerSha256,
    generatedAt: options.exportedAt,
  });
  if (!sameChange(predicate.change, options.change)) {
    throw new Error(
      `Ledger change (${predicate.change.host}/${predicate.change.owner}/${predicate.change.repo}#${predicate.change.number}) does not match requested PR (${options.change.host}/${options.change.owner}/${options.change.repo}#${options.change.number})`,
    );
  }
  const predicateJson = `${JSON.stringify(predicate, null, 2)}\n`;

  const filePayloads: Readonly<Record<AuditPackFileName, string>> = {
    'ledger.jsonl': rawLedgerText,
    'brief.json': briefJsonNormalized,
    'auditor-report.md': auditorMarkdown,
    'attestation-predicate.json': predicateJson,
  };

  // Hard Invariant #5: zero secrets and zero PII across every exported artifact.
  const safetyProblems: string[] = [];
  for (const name of AUDIT_PACK_FILES) {
    scanAuditPackTextForSecretsAndPii(filePayloads[name], name, safetyProblems);
  }
  if (safetyProblems.length > 0) {
    throw new Error(`Refusing to export audit pack containing secrets or personal data:\n${safetyProblems.join('\n')}`);
  }

  const files: AuditPackFileDigest[] = AUDIT_PACK_FILES.map((path) => {
    const bytes = Buffer.from(filePayloads[path], 'utf8');
    return {
      path,
      sha256: sha256Bytes(bytes),
      bytes: bytes.byteLength,
    };
  });

  const manifest = sealAuditPackManifest(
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
      files,
    },
    sha256Hex,
  );
  const manifestJson = `${JSON.stringify(manifest, null, 2)}\n`;
  const manifestProblems: string[] = [];
  scanAuditPackTextForSecretsAndPii(manifestJson, 'manifest.json', manifestProblems);
  if (manifestProblems.length > 0) {
    throw new Error(`Refusing to export manifest containing secrets or personal data:\n${manifestProblems.join('\n')}`);
  }

  // Validate target directory BEFORE signing or writing.
  const absOutDir = resolve(options.cwd ?? process.cwd(), options.outDir);
  let outDirExists = false;
  try {
    const lst = lstatSync(absOutDir);
    if (lst.isSymbolicLink() && !statSync(absOutDir).isDirectory()) {
      throw new Error(`Audit-pack output path exists and is not a directory: ${options.outDir}`);
    }
    if (!statSync(absOutDir).isDirectory()) {
      throw new Error(`Audit-pack output path exists and is not a directory: ${options.outDir}`);
    }
    outDirExists = true;
    const existingEntries = readdirSync(absOutDir);
    const hasPackFile = existingEntries.some((entry) => ALLOWED_PACK_ENTRIES.has(entry));
    if (hasPackFile && !options.force) {
      throw new Error(
        `Audit pack files already exist at ${options.outDir}; pass --force to overwrite`,
      );
    }
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e;
  }

  // Perform SSH signing BEFORE creating or modifying any files on disk so a signing failure leaves zero partial files.
  let detachedSig: ReturnType<typeof signPayloadWithSsh> | null = null;
  if (options.sign) {
    if (manifest.head_sha === null) {
      throw new Error('Cannot --sign audit pack without a recorded 40-char PR head SHA');
    }
    const predicateDigest = files.find((f) => f.path === 'attestation-predicate.json')!.sha256;
    const sigPayload = buildAuditPackSignaturePayload({
      change: predicate.change,
      headSha: manifest.head_sha,
      landedSha: manifest.landed_sha,
      ledgerHeadSeq: manifest.ledger_head.seq,
      ledgerHeadHash: manifest.ledger_head.hash,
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

  for (const name of AUDIT_PACK_FILES) {
    writeAtomicRegularFile(outReal, name, filePayloads[name]);
  }
  const manifestPath = writeAtomicRegularFile(outReal, 'manifest.json', manifestJson);
  const predicatePath = join(outReal, 'attestation-predicate.json');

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
  } else {
    // On unsigned `--force` overwrite, remove any stale `manifest.sig.json` from a prior signed export.
    try {
      const lst = lstatSync(sigTarget);
      if (lst.isSymbolicLink()) {
        throw new Error(`manifest.sig.json (${sigTarget}) is a symlink; refusing to remove`);
      }
      if (lst.isFile()) {
        rmSync(sigTarget);
      }
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e;
    }
  }

  return {
    outDir: outReal,
    manifestPath,
    predicatePath,
    signaturePath,
    manifest,
    predicate,
    signatureFingerprint,
  };
}

/**
 * Offline verification of an exported SOC 2 CC8.1 audit-pack directory.
 * Never makes network calls; verifies directory hygiene, manifest digests, ledger hash chain,
 * full semantic re-derivation of predicate and auditor report from `ledger.jsonl`,
 * brief consistency, zero-secret/zero-PII invariants, and optional SSH signature.
 */
export function verifyAuditPack(
  dirPath: string,
  options: VerifyAuditPackOptions = {},
): VerifyAuditPackResult {
  const problems: string[] = [];
  const checks = {
    manifestValid: false,
    filesIntact: false,
    ledgerChainValid: false,
    predicateValid: false,
    briefConsistent: false,
    zeroSecretsAndPii: false,
  };
  let signature: VerifyAuditPackResult['signature'] = {
    present: false,
    status: 'none',
    keyFingerprint: null,
    principal: null,
    verifiedBy: null,
  };

  const absDir = resolve(dirPath);
  if (!existsSync(absDir) || !statSync(absDir).isDirectory()) {
    return {
      ok: false,
      dir: absDir,
      manifest: null,
      predicate: null,
      signature,
      checks,
      problems: [`Audit-pack directory not found: ${dirPath}`],
    };
  }
  const rootReal = realpathSync(absDir);

  // 0. Enforce directory hygiene: reject unexpected unlisted files or subdirectories.
  const dirEntries = readdirSync(rootReal).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  for (const entry of dirEntries) {
    if (!ALLOWED_PACK_ENTRIES.has(entry)) {
      problems.push(`${entry}: unexpected unlisted entry in audit-pack directory`);
    }
  }

  // 1. Read and validate manifest.json
  const manifestPath = join(rootReal, 'manifest.json');
  try {
    lstatSync(manifestPath);
  } catch {
    return {
      ok: false,
      dir: rootReal,
      manifest: null,
      predicate: null,
      signature,
      checks,
      problems: [...problems, 'manifest.json is missing from audit-pack directory'],
    };
  }

  let manifestText: string;
  let manifestRaw: unknown;
  try {
    const manifestReal = assertRegularFileInsideDir(rootReal, manifestPath, 'manifest.json');
    manifestText = readFileSync(manifestReal, 'utf8');
    manifestRaw = JSON.parse(manifestText) as unknown;
  } catch (e) {
    return {
      ok: false,
      dir: rootReal,
      manifest: null,
      predicate: null,
      signature,
      checks,
      problems: [...problems, `manifest.json could not be read: ${e instanceof Error ? e.message : String(e)}`],
    };
  }

  let anySecretOrPii = false;
  const checkClean = (text: string, label: string): void => {
    const before = problems.length;
    scanAuditPackTextForSecretsAndPii(text, label, problems);
    if (problems.length > before) anySecretOrPii = true;
  };
  checkClean(manifestText, 'manifest.json');

  const manifestErrors = validateAuditPackManifest(manifestRaw, sha256Hex);
  if (manifestErrors.length > 0) {
    problems.push(...manifestErrors);
    return {
      ok: false,
      dir: rootReal,
      manifest: null,
      predicate: null,
      signature,
      checks,
      problems,
    };
  }
  checks.manifestValid = true;
  const manifest = manifestRaw as AuditPackManifest;

  // 2. Verify all 4 files exist as regular files inside rootReal, match exact byte length and SHA-256, and contain zero secrets/PII
  const fileTexts = new Map<AuditPackFileName, string>();
  const fileDigests = new Map<AuditPackFileName, string>();
  let allFilesOk = true;
  for (const entry of manifest.files) {
    const candidate = join(rootReal, entry.path);
    try {
      lstatSync(candidate);
    } catch {
      problems.push(`${entry.path}: missing file listed in manifest.json`);
      allFilesOk = false;
      continue;
    }
    try {
      const real = assertRegularFileInsideDir(rootReal, candidate, entry.path);
      const buf = readFileSync(real);
      const digest = sha256Bytes(buf);
      if (buf.byteLength !== entry.bytes) {
        problems.push(`${entry.path}: byte length mismatch (expected ${entry.bytes}, got ${buf.byteLength})`);
        allFilesOk = false;
      }
      if (digest !== entry.sha256) {
        problems.push(`${entry.path}: SHA-256 mismatch (expected ${entry.sha256}, got ${digest})`);
        allFilesOk = false;
      }
      const text = buf.toString('utf8');
      fileTexts.set(entry.path, text);
      fileDigests.set(entry.path, digest);
      checkClean(text, entry.path);
    } catch (e) {
      problems.push(`${entry.path}: ${e instanceof Error ? e.message : String(e)}`);
      allFilesOk = false;
    }
  }
  checks.filesIntact = allFilesOk && dirEntries.every((e) => ALLOWED_PACK_ENTRIES.has(e));

  // 3. Verify ledger.jsonl hash chain and head binding
  const ledgerText = fileTexts.get('ledger.jsonl');
  const ledgerDigest = fileDigests.get('ledger.jsonl');
  let parsedLedger: ReturnType<typeof readLedger> | null = null;
  if (ledgerText !== undefined) {
    const parsed = readLedger(ledgerText, { sha256Hex });
    if (parsed.errors.length > 0) {
      problems.push(
        `ledger.jsonl: hash-chain verification failed (${parsed.errors.length} error(s), first at line ${parsed.errors[0]!.line}: ${parsed.errors[0]!.kind})`,
      );
    } else if (parsed.entries.length === 0) {
      problems.push('ledger.jsonl: ledger is empty');
    } else {
      const last = parsed.entries[parsed.entries.length - 1]!;
      if (last.seq !== manifest.ledger_head.seq || last.hash !== manifest.ledger_head.hash) {
        problems.push(
          `ledger.jsonl: ledger head (${last.seq}:${last.hash}) does not match manifest.ledger_head (${manifest.ledger_head.seq}:${manifest.ledger_head.hash})`,
        );
      } else {
        checks.ledgerChainValid = true;
        parsedLedger = parsed;
      }
    }
  }

  // 4. Validate attestation-predicate.json AND semantically re-derive both predicate and auditor-report.md from ledger.jsonl
  let predicate: AuditPackPredicate | null = null;
  let expectedPredicate: AuditPackPredicate | null = null;
  const predicateText = fileTexts.get('attestation-predicate.json');
  if (predicateText !== undefined) {
    try {
      const predRaw = JSON.parse(predicateText) as unknown;
      const predErrors = validateAuditPackPredicate(predRaw);
      if (predErrors.length > 0) {
        problems.push(...predErrors);
      } else {
        const pred = predRaw as AuditPackPredicate;
        predicate = pred;
        const manifestMatchesPred =
          pred.change.host === manifest.change.host &&
          pred.change.owner === manifest.change.owner &&
          pred.change.repo === manifest.change.repo &&
          pred.change.number === manifest.change.number &&
          pred.state === manifest.state &&
          pred.revision.head_sha === manifest.head_sha &&
          (pred.revision.landed?.sha ?? null) === manifest.landed_sha &&
          pred.ledger.head_seq === manifest.ledger_head.seq &&
          pred.ledger.head_hash === manifest.ledger_head.hash &&
          (ledgerDigest !== undefined && pred.ledger.sha256 === ledgerDigest);

        if (!manifestMatchesPred) {
          problems.push('attestation-predicate.json: metadata or ledger bindings do not match manifest.json');
        } else if (parsedLedger !== null && ledgerDigest !== undefined) {
          expectedPredicate = buildAuditPackPredicate(parsedLedger, {
            ledgerSha256: ledgerDigest,
            generatedAt: pred.generated_at,
          });
          if (canonicalize(pred) !== canonicalize(expectedPredicate)) {
            problems.push(
              'attestation-predicate.json: derived audit facts do not match ledger.jsonl (possible predicate forgery)',
            );
          } else {
            checks.predicateValid = true;
          }
        }
      }
    } catch (e) {
      problems.push(`attestation-predicate.json: invalid JSON (${e instanceof Error ? e.message : String(e)})`);
    }
  }

  // Re-derive auditor-report.md from ledger.jsonl so a forged Markdown report cannot pass verification
  const auditorMdText = fileTexts.get('auditor-report.md');
  if (parsedLedger !== null && auditorMdText !== undefined) {
    const expectedMd = `${renderReport(parsedLedger, { full: true, names: () => new Map() }).markdown.trimEnd()}\n`;
    if (auditorMdText !== expectedMd) {
      problems.push('auditor-report.md: content does not match deterministic report derived from ledger.jsonl');
      checks.filesIntact = false;
    }
  }

  // 5. Cross-check brief.json structurally and semantically against manifest + ledger-derived predicate
  const briefText = fileTexts.get('brief.json');
  if (briefText !== undefined) {
    try {
      const parsedBrief = JSON.parse(briefText) as unknown;
      if (typeof parsedBrief !== 'object' || parsedBrief === null || Array.isArray(parsedBrief)) {
        problems.push('brief.json: expected a JSON object');
      } else {
        const brief = parsedBrief as Record<string, unknown>;
        const expectedPr = `${manifest.change.owner}/${manifest.change.repo}#${manifest.change.number}`;
        const briefHead = brief.ledgerHead as { seq?: unknown; hash?: unknown } | undefined;
        const briefLanded = brief.landed as { sha?: unknown } | null | undefined;
        const briefCi = brief.ci as
          | { status?: unknown; total?: unknown; passed?: unknown; failed?: unknown; pending?: unknown; other?: unknown }
          | undefined;
        const briefReq = brief.required as
          | { status?: unknown; count?: unknown; unresolvedCount?: unknown }
          | undefined;

        const baseMatches =
          brief.schema === 'fieldstation-brief/1' &&
          brief.pr === expectedPr &&
          brief.state === manifest.state &&
          brief.head === manifest.head_sha &&
          ((briefLanded === null || briefLanded === undefined) ? null : briefLanded.sha) === manifest.landed_sha &&
          briefHead?.seq === manifest.ledger_head.seq &&
          briefHead?.hash === manifest.ledger_head.hash;

        const semanticMatches =
          expectedPredicate === null ||
          (briefCi?.status === expectedPredicate.ci_gates.status &&
            briefCi?.total === expectedPredicate.ci_gates.total &&
            briefCi?.passed === expectedPredicate.ci_gates.passed &&
            briefCi?.failed === expectedPredicate.ci_gates.failed &&
            briefCi?.pending === expectedPredicate.ci_gates.pending &&
            briefCi?.other === expectedPredicate.ci_gates.other &&
            briefReq?.status === expectedPredicate.obligations.status &&
            briefReq?.count === expectedPredicate.obligations.total &&
            briefReq?.unresolvedCount === expectedPredicate.obligations.unresolved);

        if (!baseMatches || !semanticMatches) {
          problems.push('brief.json: schema, PR/revision bindings, or summary counts do not match ledger.jsonl');
        } else {
          checks.briefConsistent = true;
        }
      }
    } catch (e) {
      problems.push(`brief.json: invalid JSON (${e instanceof Error ? e.message : String(e)})`);
    }
  }

  // 6. Optional detached SSH signature (`manifest.sig.json`) — detected via lstatSync so dangling symlinks are caught!
  const sigPath = join(rootReal, 'manifest.sig.json');
  let sigEntryPresent = false;
  try {
    lstatSync(sigPath);
    sigEntryPresent = true;
  } catch {
    sigEntryPresent = false;
  }

  if (sigEntryPresent) {
    try {
      const sigReal = assertRegularFileInsideDir(rootReal, sigPath, 'manifest.sig.json');
      const sigText = readFileSync(sigReal, 'utf8');
      checkClean(sigText, 'manifest.sig.json');
      const sig = readDetachedSignatureFile(sigReal);
      if (sig.namespace !== SSH_AUDIT_PACK_NAMESPACE) {
        problems.push(`manifest.sig.json: unexpected namespace ${sig.namespace}, expected ${SSH_AUDIT_PACK_NAMESPACE}`);
        signature = {
          present: true,
          status: 'invalid',
          keyFingerprint: sig.key_fingerprint,
          principal: null,
          verifiedBy: null,
        };
      } else {
        const p = sig.payload as AuditPackSignaturePayload;
        const predDigest = fileDigests.get('attestation-predicate.json');
        const bindingsMatch =
          p.change.host === manifest.change.host &&
          p.change.owner === manifest.change.owner &&
          p.change.repo === manifest.change.repo &&
          p.change.number === manifest.change.number &&
          p.head_sha === manifest.head_sha &&
          p.landed_sha === manifest.landed_sha &&
          p.ledger_head_seq === manifest.ledger_head.seq &&
          p.ledger_head_hash === manifest.ledger_head.hash &&
          p.manifest_sha256 === manifest.integrity.manifest_sha256 &&
          predDigest !== undefined &&
          p.predicate_sha256 === predDigest;
        if (!bindingsMatch) {
          problems.push('manifest.sig.json: signed payload does not match manifest.json or attestation-predicate.json');
          signature = {
            present: true,
            status: 'invalid',
            keyFingerprint: sig.key_fingerprint,
            principal: null,
            verifiedBy: null,
          };
        } else if (options.allowedSignersPath !== undefined) {
          const verifiedBy = isVerifiedCiContext(manifest.change, options.env) ? 'ci' : 'local';
          const verified: OperatorAttestation = verifyDetachedSshSignature(sig, {
            expectedNamespace: SSH_AUDIT_PACK_NAMESPACE,
            expectedHeadSha: p.head_sha,
            allowedSignersPath: options.allowedSignersPath,
            verifiedBy,
            ...(options.env !== undefined ? { env: options.env } : {}),
            ...(options.runSshKeygen !== undefined ? { runSshKeygen: options.runSshKeygen } : {}),
          });
          if (verified.status !== 'verified') {
            problems.push(`manifest.sig.json: SSH signature (${sig.key_fingerprint}) failed verification against allowed_signers`);
            signature = {
              present: true,
              status: 'invalid',
              keyFingerprint: sig.key_fingerprint,
              principal: null,
              verifiedBy,
            };
          } else {
            signature = {
              present: true,
              status: 'verified',
              keyFingerprint: verified.keyFingerprint,
              principal: verified.principal,
              verifiedBy: verified.verifiedBy,
            };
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
    problems.push('allowed_signers was provided, but manifest.sig.json is missing from the audit pack');
  }

  checks.zeroSecretsAndPii = fileTexts.size === AUDIT_PACK_FILES.length && !anySecretOrPii;

  const ok =
    problems.length === 0 &&
    checks.manifestValid &&
    checks.filesIntact &&
    checks.ledgerChainValid &&
    checks.predicateValid &&
    checks.briefConsistent &&
    checks.zeroSecretsAndPii &&
    (options.allowedSignersPath === undefined || signature.status === 'verified');

  return {
    ok,
    dir: rootReal,
    manifest,
    predicate,
    signature,
    checks,
    problems,
  };
}
