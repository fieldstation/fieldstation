import { SSH_EVIDENCE_NAMESPACE, SSH_JUDGMENT_NAMESPACE, validateOperatorAttestation } from '../attestation/signature.ts';
import { claims, evidenceBases, obligationAuthorities, provenances, revisionApplicabilities, sufficiencies } from '../evidence/dimensions.ts';
import { COMMIT_VERIFICATION_REASON_RE, runByValues } from '../input/collected.ts';
import { utcSeconds } from '../time/utc.ts';
import type { SupportedDimensions } from './entries.ts';
import { canonicalize } from './jcs.ts';
import { entryKinds, formatVersion, type EntryKind, type Ledger, type LedgerEntry } from './ledger.ts';
import { runByKinds } from './run-by.ts';
import { supportProblems } from './support.ts';

// The ledger file (ADR 0003, Files): UTF-8, one entry per line, each line the
// entry's JCS form, each line ending in LF. Reading never rewrites anything: it
// returns the entries that check out and an explicit error for every line that
// doesn't (ADR 0003, Versioning and validation). The format is
// docs/ledger-format.md.

export const ledgerErrorKinds = [
  'invalid-json',
  'partial-line',
  'not-canonical',
  'missing-field',
  'unexpected-field',
  'unsupported-version',
  'unknown-kind',
  'hash-mismatch',
  'broken-chain',
  'inconsistent',
  'missing-support',
] as const;
export type LedgerErrorKind = (typeof ledgerErrorKinds)[number];

/** One problem with one line. `line` counts from 1; `seq` is the entry's own, when readable. */
export type LedgerError = { readonly line: number; readonly seq: number | null; readonly kind: LedgerErrorKind; readonly message: string };

export type ReadResult = { readonly entries: readonly LedgerEntry[]; readonly errors: readonly LedgerError[] };

const envelopeFields = ['v', 'seq', 'prev', 'hash', 'tenant', 'mode', 'kind', 'recordedAt', 'recordedBy'] as const;

/**
 * Each kind's fields beyond the envelope. docs/ledger-format.md lists the same, and a test checks the writer against this.
 * An operator step's items may also carry `runBy` (`runByKinds`), and one written before it existed doesn't.
 */
export const bodyFields: Readonly<Record<EntryKind, readonly string[]>> = {
  opened: ['change'],
  governance: ['version', 'approval', 'sections', 'step', 'policies'],
  collection: ['run', 'head', 'unreached'],
  actor: ['id', 'account', 'app', 'human', 'ai', 'roles', 'governance', 'foundIn'],
  participant: ['id', 'role', 'actor', 'source', 'detail', 'at', 'knownBy', 'governance', 'foundIn'],
  revision: ['sha', 'tree', 'parents', 'at', 'foundIn'],
  'changed-paths': ['id', 'revision', 'mergeBase', 'source', 'complete', 'paths', 'at', 'foundIn'],
  'policy-match': ['id', 'policy', 'revision', 'changedPaths', 'paths', 'governance', 'foundIn'],
  obligation: ['id', 'source', 'text', 'link', 'match', 'supersedes', 'parent', 'splitBy', 'at', 'foundIn'],
  link: ['id', 'subject', 'via', 'actor', 'at', 'foundIn'],
  authorization: ['id', 'obligation', 'actor', 'via', 'contentHash', 'at', 'rule', 'governance', 'contentHashMatches', 'foundIn'],
  evidence: ['id', 'evidenceKind', 'name', 'outcome', 'asserts', 'run', 'ranOn', 'producer', 'poster', 'locator', 'contentHash', 'at', 'trustRule', 'ciConfig', 'governance', 'foundIn'],
  claim: ['id', 'obligation', 'actor', 'value', 'where', 'statement', 'declared', 'pointers', 'revision', 'at', 'foundIn'],
  'claims-read': ['place', 'grammar', 'table', 'checkboxes', 'foundIn'],
  sufficiency: ['id', 'obligation', 'actor', 'value', 'scope', 'revision', 'reason', 'evidence', 'coversWholeCriterion', 'at', 'rule', 'governance', 'foundIn'],
  assessment: ['obligation', 'revision', 'dimensions'],
  review: ['id', 'reviewer', 'state', 'commit', 'dismisses', 'dismissedBy', 'at', 'independence', 'snapshot', 'foundIn'],
  'snapshot-revised': ['of', 'reason', 'snapshot'],
  'risk-accepted': ['id', 'obligation', 'actor', 'scope', 'reason', 'at', 'foundIn'],
  merge: ['id', 'by', 'headAtMerge', 'landed', 'method', 'relation', 'at', 'snapshot', 'foundIn'],
  correction: ['id', 'corrects', 'action', 'actor', 'reason', 'at', 'foundIn'],
};

/** The ledger as file text: each entry's canonical form on its own line. */
export function serializeLedger(ledger: Ledger): string {
  return ledger.entries.map((e) => `${canonicalize(e)}\n`).join('');
}

type Problem = { kind: LedgerErrorKind; message: string };

/** Reads ledger file text. Entries with any error are left out of `entries` and reported in `errors`. */
export function readLedger(text: string, deps: { readonly sha256Hex: (text: string) => string }): ReadResult {
  const errors: LedgerError[] = [];
  const entries: LedgerEntry[] = [];
  /** Entries whose own content checks out, by seq: the only ones support may cite. */
  const usable: LedgerEntry[] = [];
  const lines = text === '' ? [] : text.split('\n');
  const terminated = text.endsWith('\n');
  if (terminated) lines.pop();

  let previous: { seq: number; hash: string } | 'unreadable' | null = null;
  let tenant: string | null = null;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const problems: Problem[] = [];
    const fail = (kind: LedgerErrorKind, message: string) => problems.push({ kind, message });
    const report = (seq: number | null) => {
      for (const p of problems) errors.push({ line: i + 1, seq, ...p });
    };

    if (!terminated && i === lines.length - 1) {
      fail('partial-line', 'the last line has no line ending, so it may be partly written');
      report(null);
      break;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      fail('invalid-json', 'not valid JSON');
    }
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      if (problems.length === 0) fail('missing-field', 'not a JSON object');
      report(null);
      previous = 'unreadable';
      continue;
    }
    const o = parsed as Record<string, unknown>;
    const seq = Number.isSafeInteger(o.seq) && (o.seq as number) >= 0 ? (o.seq as number) : null;

    // A newer version than this reader knows: unreadable from here on (ADR 0003). Never guess.
    if (typeof o.v === 'number' && Number.isInteger(o.v) && o.v > formatVersion) {
      fail('unsupported-version', `format version ${o.v} is newer than this reader (${formatVersion}); the ledger is unreadable from this entry on`);
      report(seq);
      break;
    }
    if (o.v !== formatVersion) fail('unsupported-version', `format version ${JSON.stringify(o.v) ?? 'missing'} is not supported`);

    for (const k of envelopeFields) if (!(k in o)) fail('missing-field', `the envelope has no ${k}`);
    if (seq === null && 'seq' in o) fail('missing-field', 'seq is not a non-negative integer');
    if (o.prev !== null && typeof o.prev !== 'string') fail('missing-field', 'prev is neither a hash nor null');
    if (typeof o.hash !== 'string' || !/^[0-9a-f]{64}$/.test(o.hash)) fail('missing-field', 'hash is not 64 lowercase hex digits');
    if (typeof o.tenant !== 'string' || o.tenant === '') fail('missing-field', 'tenant is not a non-empty string');
    if (o.mode !== 'shadow') fail('missing-field', `mode ${JSON.stringify(o.mode)} is not shadow`);
    if (typeof o.recordedAt !== 'string' || utcSeconds(o.recordedAt) === null) fail('missing-field', 'recordedAt is not a UTC time');
    if (typeof o.recordedBy !== 'string' || o.recordedBy === '') fail('missing-field', 'recordedBy is not a non-empty string');

    const kind = (entryKinds as readonly unknown[]).includes(o.kind) ? (o.kind as EntryKind) : null;
    if (kind === null) fail('unknown-kind', `kind ${JSON.stringify(o.kind)} is not one this reader knows`);
    else {
      for (const k of bodyFields[kind]) if (!(k in o)) fail('missing-field', `a ${kind} entry has no ${k}`);
      // ADR 0011, 2026-10-20 amendment: runBy, only on the entries of an operator step's items, other than its actor.
      const declares = (runByKinds as readonly string[]).includes(kind) && (o.foundIn as { step?: unknown } | undefined)?.step === 'operator';
      const allowsVerification = kind === 'revision';
      const allowsAttestation = kind === 'evidence' || kind === 'sufficiency' || kind === 'risk-accepted';
      for (const k of Object.keys(o)) {
        if (
          !(envelopeFields as readonly string[]).includes(k) &&
          !bodyFields[kind].includes(k) &&
          !(k === 'runBy' && declares) &&
          !(k === 'verification' && allowsVerification) &&
          !(k === 'attestation' && allowsAttestation)
        ) {
          fail('unexpected-field', `a ${kind} entry has no field ${k}`);
        }
      }
      if (declares && 'runBy' in o && !(runByValues as readonly unknown[]).includes(o.runBy)) fail('missing-field', `runBy ${JSON.stringify(o.runBy)} is neither ${runByValues.join(' nor ')}`);
      if (allowsAttestation && 'attestation' in o) {
        const expectedNs = kind === 'evidence' ? SSH_EVIDENCE_NAMESPACE : SSH_JUDGMENT_NAMESPACE;
        const attProblems = validateOperatorAttestation(o.attestation, 'attestation', expectedNs);
        for (const msg of attProblems) {
          fail(msg.includes('unexpected field') ? 'unexpected-field' : 'missing-field', msg);
        }
        if (
          kind === 'sufficiency' &&
          typeof o.attestation === 'object' &&
          o.attestation !== null &&
          typeof (o.attestation as { headSha?: unknown }).headSha === 'string' &&
          typeof o.revision === 'string' &&
          (o.attestation as { headSha: string }).headSha !== o.revision
        ) {
          fail('missing-field', 'attestation.headSha must match sufficiency revision');
        }
      }
      if (allowsVerification && 'verification' in o) {
        const v = o.verification;
        if (typeof v !== 'object' || v === null || Array.isArray(v)) {
          fail('missing-field', 'revision verification is not an object');
        } else {
          const rec = v as Record<string, unknown>;
          const keys = Object.keys(rec);
          for (const k of keys) {
            if (k !== 'verified' && k !== 'reason') fail('unexpected-field', `revision verification has no field ${k}`);
          }
          if (!('verified' in rec) || (typeof rec.verified !== 'boolean' && rec.verified !== 'unknown')) {
            fail('missing-field', 'revision verification.verified must be true, false, or "unknown"');
          }
          if (!('reason' in rec) || typeof rec.reason !== 'string' || !COMMIT_VERIFICATION_REASON_RE.test(rec.reason)) {
            fail('missing-field', 'revision verification.reason must be a lowercase non-PII reason slug');
          } else if (rec.verified === 'unknown' && rec.reason !== 'unknown') {
            fail('missing-field', 'revision verification.reason must be "unknown" when verified is "unknown"');
          }
        }
      }
    }

    let canonical: string | null = null;
    try {
      canonical = canonicalize(o);
    } catch (e) {
      fail('invalid-json', `can't be canonicalized: ${(e as Error).message}`);
    }
    if (canonical !== null) {
      if (canonical !== line) fail('not-canonical', "the line isn't the entry's JCS form");
      const { hash: _, ...unhashed } = o;
      if (typeof o.hash === 'string' && deps.sha256Hex(canonicalize(unhashed)) !== o.hash) fail('hash-mismatch', 'the hash is not SHA-256 of the entry without its hash; the entry was changed after it was written');
    }
    // A line that isn't canonical but whose hash checks is still the entry as written, so later entries may cite it.
    const ownContentOk = problems.every((p) => p.kind === 'not-canonical');

    // The chain: each entry follows the previous line's, by seq and hash.
    if (previous === 'unreadable') fail('broken-chain', "the previous line is unreadable, so this entry's place in the chain can't be checked");
    else {
      const wantSeq: number = previous === null ? 0 : previous.seq + 1;
      const wantPrev: string | null = previous === null ? null : previous.hash;
      if (seq !== wantSeq || o.prev !== wantPrev) {
        fail('broken-chain', `expected seq ${wantSeq} after ${wantPrev ?? 'the start'}, found seq ${String(o.seq)} after ${String(o.prev)}; an entry was removed, inserted, reordered, or copied from another ledger`);
      }
    }
    if (seq === 0 && o.kind !== 'opened') fail('inconsistent', 'the first entry is not opened');
    if (seq !== 0 && o.kind === 'opened') fail('inconsistent', 'only the first entry is opened');
    if (tenant === null && typeof o.tenant === 'string') tenant = o.tenant;
    else if (o.tenant !== tenant) fail('inconsistent', `tenant ${String(o.tenant)} differs from ${String(tenant)}`);

    if (ownContentOk && kind !== null && seq !== null) {
      for (const p of supportOf(kind, o, usable.slice(0, seq))) fail(p.kind, p.message);
    }

    previous = typeof o.hash === 'string' && seq !== null ? { seq, hash: o.hash } : 'unreadable';
    if (ownContentOk && seq !== null) usable[seq] = o as LedgerEntry;
    if (problems.length === 0) entries.push(o as LedgerEntry);
    else report(seq);
  }
  return { entries, errors };
}

const dimensionValues: Readonly<Record<keyof SupportedDimensions, readonly string[]>> = {
  authority: obligationAuthorities,
  claim: claims,
  basis: evidenceBases,
  provenance: provenances,
  revision: revisionApplicabilities,
  sufficiency: sufficiencies,
};

/** The support check for each set of dimension values an entry carries, after checking their shape. */
function supportOf(kind: EntryKind, o: Record<string, unknown>, earlier: readonly LedgerEntry[]): Problem[] {
  const sets: { where: string; sha: unknown; dims: unknown }[] = [];
  if (kind === 'assessment') sets.push({ where: 'dimensions', sha: o.revision, dims: o.dimensions });
  if ((kind === 'review' && o.snapshot !== null) || kind === 'snapshot-revised' || kind === 'merge') {
    const snapshot = o.snapshot as { revision?: unknown; obligations?: unknown } | null;
    if (typeof snapshot !== 'object' || snapshot === null || !Array.isArray(snapshot.obligations)) return [{ kind: 'missing-field', message: 'the snapshot has no obligations list' }];
    snapshot.obligations.forEach((ob: { dimensions?: unknown }, i) => sets.push({ where: `snapshot.obligations[${i}]`, sha: snapshot.revision, dims: ob?.dimensions }));
  }
  const out: Problem[] = [];
  for (const { where, sha, dims } of sets) {
    const shape = dimensionShape(dims);
    if (shape !== null || typeof sha !== 'string') {
      out.push({ kind: 'missing-field', message: `${where}: ${shape ?? 'no revision to assess at'}` });
      continue;
    }
    for (const p of supportProblems(dims as SupportedDimensions, sha, earlier)) out.push({ kind: 'missing-support', message: `${where}: ${p}` });
  }
  return out;
}

function dimensionShape(dims: unknown): string | null {
  if (typeof dims !== 'object' || dims === null) return 'dimensions are missing';
  const d = dims as Record<string, unknown>;
  for (const [name, values] of Object.entries(dimensionValues)) {
    const v = d[name] as { value?: unknown; support?: unknown } | undefined;
    if (typeof v !== 'object' || v === null || !values.includes(v.value as string)) return `${name} has no value from its closed set`;
    if (!Array.isArray(v.support) || !v.support.every((r: { seq?: unknown; hash?: unknown }) => Number.isSafeInteger(r?.seq) && typeof r?.hash === 'string')) {
      return `${name}'s support is not a list of entry references`;
    }
  }
  if (Object.keys(d).length !== 6) return 'dimensions have fields other than the six';
  return null;
}
