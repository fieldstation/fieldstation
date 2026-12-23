// One collection run for a PR: reads from GitHub (GET only), appends what's new
// to the PR's ledger in the tenant directory, writes the identity map, then
// appends the run to the collection log. A run that stops before the ledger's
// write is logged as `refused` and leaves the ledger and the map untouched.
//
// The log holds no personal data, and an error's message can (a login, a map
// key, or a recorded item). So a stopped run logs a sanitized reason, and the
// error's own message goes only to the operator in `problems`.

import { existsSync, realpathSync } from 'node:fs';
import { dirname, isAbsolute, join, relative } from 'node:path';

import {
  SSH_ATTESTATION_SCHEME,
  SSH_EVIDENCE_NAMESPACE,
  appendToLedger,
  buildLedger,
  evidenceBundleToCollectedItem,
  type ChangeId,
  type CollectedInput,
  type CollectionStep,
  type EvidenceItem,
  type EvidenceSignaturePayload,
  type Governance,
  type LedgerEntry,
  type OperatorAttestation,
  type ReadResult,
} from '@fieldstationsh/core';

import { actorDiffersUnrecorded, appendRunToLog, readCollectionLogFile, type LedgerOutcome, type RunRecord, type Source, type Unrecorded } from './collection-log.ts';
import { assertBundleMatchesChange, readEvidenceBundleFile } from './evidence-bundle.ts';
import { mapResponses, requestsNeeded, resultOf, type ActorFor, type GitHubResponse } from './github-mapping.ts';
import { sendGet, type Fetch } from './github-request.ts';
import { lookupSource, noGovernedInputs, resolveRoster, rosterLookups } from './governed-file.ts';
import { sha256Hex } from './hash.ts';
import { namedActorsOnly, resolver, updatedMap, writeIdentityMap, type IdentityMap } from './identity-map.ts';
import { appendEntriesToLedgerFile, readLedgerFile, writeNewLedgerFile } from './ledger-file.ts';
import { newSteps, type ActorDiffers } from './new-steps.ts';
import { awaitsMerge, logLine, renderReport, tenantView } from './report.ts';
import { beforeRequests, headOf, inForce, isOk, loggedReason, message, pins, readPrLedger, Stop } from './run-frame.ts';
import {
  isVerifiedCiContext,
  readDetachedSignatureFile,
  verifyDetachedSshSignature,
  type SshKeygenRunner,
} from './ssh-signing.ts';
import { ledgerPath, type TenantDir } from './tenant.ts';

export const recordedBy = 'fieldstation-github/0.0.0 collect';

/** The run's clock, random source, and network. Tests stand in for all three. */
export type CollectDeps = { readonly now: () => string; readonly random: () => string; readonly fetchFn?: Fetch };

/** UTC to the second, the one time format `@fieldstationsh/core` reads. */
export const utcNow = (): string => new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');

export type CollectResult = {
  readonly ledgerPath: string;
  readonly runId: string;
  readonly ledger: LedgerOutcome;
  /** The report the ledger file gets: for a ledger with no merge, the brief, or the handoff report when `full`. Null when refused. */
  readonly markdown: string | null;
  /** After the brief or the handoff report, the collection log's line for this run; otherwise null. */
  readonly logLine: string | null;
  /** Why a run that wasn't refused prints no report, or null. Not a failure. */
  readonly note: string | null;
  /** For the operator only, never logged: why the run stopped, or what failed after the ledger's write. */
  readonly problems: readonly string[];
};

export type CollectSigningOptions = {
  readonly allowedSignersPath?: string;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly runSshKeygen?: SshKeygenRunner;
};

/**
 * One collection run for `change`, with the tenant directory's lock already held.
 * Returns what the run did. Throws only when the run can't be logged at all.
 */
export async function collect(
  change: ChangeId,
  tenant: TenantDir,
  governedInput: string | Governance | undefined,
  token: string,
  deps: CollectDeps,
  full = false,
  skipReport = false,
  bundlePaths: readonly string[] = [],
  signing?: CollectSigningOptions,
): Promise<CollectResult> {
  const log = existsSync(tenant.collectionLog) ? readCollectionLogFile(tenant.collectionLog) : { entries: [], errors: [] };
  if (log.errors.length > 0) {
    throw new Error(`${tenant.collectionLog} reports ${log.errors.length} read error(s), the first at line ${log.errors[0]!.line} (${log.errors[0]!.kind}), so no run can be logged. Nothing was sent.`);
  }
  const path = ledgerPath(tenant, change);
  const runId = `run-${deps.random()}`;
  const start = deps.now();
  const lookups = new Map<string, GitHubResponse>();
  const responses = new Map<string, GitHubResponse>();
  let read: ReadResult | null = null;
  let actorFor: ActorFor | null = null;

  /** Logs the run, and returns what was logged, or null when it couldn't be. */
  const logRun = (sources: readonly Source[], unrecorded: readonly Unrecorded[], ledger: LedgerOutcome, problems: string[]): RunRecord | null => {
    const record: RunRecord = { run: { id: runId, start, end: deps.now() }, change, sources, unrecorded, ledger };
    try {
      appendRunToLog(tenant.collectionLog, tenant.id, record, recordedBy);
      return record;
    } catch (e) {
      problems.push(`the run wasn't logged: ${message(e)}`);
      return null;
    }
  };

  let found: { governed: Governance; step: CollectionStep; sources: Source[]; unrecorded: Unrecorded[]; seen: ReturnType<typeof resolver>; map: IdentityMap };
  try {
    read = readPrLedger(change, tenant).read;
    const { map, governed } = beforeRequests(change, { path, read }, tenant, governedInput, log.entries);
    const seen = resolver(map, deps.random);
    actorFor = seen.actorFor;
    const bundleEvidence: EvidenceItem[] = [];
    const seenBundleHashes = new Map<string, string>();
    for (const bundlePath of bundlePaths) {
      const bundle = readEvidenceBundleFile(bundlePath);
      assertBundleMatchesChange(bundle, change);

      // Optional sibling `bundle.sig.json` boundary verification (never escapes bundle directory).
      let attestation: OperatorAttestation | undefined;
      const bundleReal = realpathSync(bundlePath);
      const bundleDirReal = realpathSync(dirname(bundleReal));
      const candidateSigPath = join(bundleDirReal, 'bundle.sig.json');
      if (existsSync(candidateSigPath)) {
        const sigReal = realpathSync(candidateSigPath);
        const relSig = relative(bundleDirReal, sigReal);
        if (relSig === '' || relSig.startsWith('..') || isAbsolute(relSig)) {
          throw new Stop(
            `Detached signature for bundle ${bundle.run.id} escapes bundle directory`,
            `Detached signature ${candidateSigPath} escapes bundle directory`,
          );
        }
        let sig: ReturnType<typeof readDetachedSignatureFile>;
        try {
          sig = readDetachedSignatureFile(sigReal);
        } catch (e) {
          throw new Stop(`Detached signature for bundle ${bundle.run.id} is malformed`, message(e));
        }
        if (sig.namespace !== SSH_EVIDENCE_NAMESPACE) {
          throw new Stop(
            `Detached signature for bundle ${bundle.run.id} has namespace ${sig.namespace}, expected ${SSH_EVIDENCE_NAMESPACE}`,
            `Detached signature ${candidateSigPath} has namespace ${sig.namespace}, expected ${SSH_EVIDENCE_NAMESPACE}`,
          );
        }
        const p = sig.payload as EvidenceSignaturePayload;
        if (
          p.run_id !== bundle.run.id ||
          p.bundle_sha256 !== bundle.integrity.bundle_sha256 ||
          p.head_sha !== bundle.change.head_sha ||
          p.checked_sha !== bundle.change.checked_sha ||
          p.change.host !== bundle.change.host ||
          p.change.repo !== bundle.change.repo ||
          p.change.pr !== bundle.change.pr
        ) {
          throw new Stop(
            `Detached signature for bundle ${bundle.run.id} does not match bundle digest or commit bindings`,
            `Detached signature ${candidateSigPath} does not match bundle ${bundle.run.id} digest or commit bindings`,
          );
        }
        if (signing?.allowedSignersPath !== undefined) {
          const verified = verifyDetachedSshSignature(sig, {
            expectedNamespace: SSH_EVIDENCE_NAMESPACE,
            expectedHeadSha: p.head_sha,
            allowedSignersPath: signing.allowedSignersPath,
            verifiedBy: isVerifiedCiContext(change, signing.env) ? 'ci' : 'local',
            ...(signing.env !== undefined ? { env: signing.env } : {}),
            ...(signing.runSshKeygen !== undefined ? { runSshKeygen: signing.runSshKeygen } : {}),
          });
          if (verified.status !== 'verified') {
            throw new Stop(
              `Detached SSH signature for bundle ${bundle.run.id} (${sig.key_fingerprint}) failed verification against allowed_signers`,
            );
          }
          attestation = verified;
        } else {
          attestation = {
            scheme: SSH_ATTESTATION_SCHEME,
            namespace: SSH_EVIDENCE_NAMESPACE,
            status: 'unverified',
            verifiedBy: 'local',
            keyFingerprint: sig.key_fingerprint,
            principal: null,
            payloadSha256: sig.payload_sha256,
            headSha: p.head_sha,
          };
        }
      }

      const item = evidenceBundleToCollectedItem(bundle, attestation !== undefined ? { attestation } : {});
      const prevHash = seenBundleHashes.get(item.id);
      if (prevHash !== undefined) {
        if (prevHash !== item.contentHash) {
          throw new Stop(`conflicting evidence bundles share run ID ${bundle.run.id}`);
        }
        continue;
      }
      seenBundleHashes.set(item.id, item.contentHash);
      bundleEvidence.push(item);
    }
    for (const request of rosterLookups(governed).values()) lookups.set(request, await sendGet(request, token, deps.fetchFn));
    const roster = resolveRoster(governed, lookups, seen.actorFor);
    if (roster.problems.length > 0) throw new Stop(`the roster doesn't resolve: ${roster.problems.join('; ')}`);
    for (let next = requestsNeeded(change, responses); next.length > 0; next = requestsNeeded(change, responses)) {
      for (const request of next) responses.set(request, await sendGet(request, token, deps.fetchFn));
    }
    const claimPlaces = roster.governed.claims?.places ?? [];
    const findings = mapResponses(change, responses, seen.actorFor, claimPlaces);
    const step: CollectionStep = {
      kind: 'collection',
      id: runId,
      start,
      end: deps.now(),
      head: findings.head,
      found: [...findings.found, ...bundleEvidence],
      unreached: findings.unreached,
      ...(findings.places.length > 0 ? { places: findings.places } : {}),
    };
    found = { governed: roster.governed, step, sources: [...roster.sources, ...findings.sources], unrecorded: [...findings.unrecorded], seen, map };
  } catch (e) {
    return refused(e);
  }

  // The ledger: new, or what's new appended, with a governance step first when the governed inputs changed.
  const { governed, step, seen, map } = found;
  const ledgerDeps = { sha256Hex, recordedBy };
  let written: readonly LedgerEntry[];
  let actorDiffers: ActorDiffers[] = [];
  let named: ReadonlySet<string>;
  try {
    let input: CollectedInput = { change, tenant: { id: tenant.id, governed }, steps: [step] };
    if (read !== null) {
      const currentGov = inForce(read.entries);
      const changed = !pins(currentGov, governed);
      if (changed) {
        const priorGoverned: Governance = {
          ...noGovernedInputs,
          version: currentGov.version,
          approval: currentGov.approval,
          policies: currentGov.policies,
        };
        input = {
          change,
          tenant: { id: tenant.id, governed: priorGoverned },
          steps: [{ kind: 'governance', id: `gov-${runId.slice('run-'.length)}`, at: start, governed }, step],
        };
      }
      try {
        ({ input, actorDiffers } = newSteps(read.entries, input, sha256Hex));
      } catch (e) {
        throw new Stop('ledger refused the append: an item offered again differs from what the ledger records', message(e));
      }
    }
    ({ input, named } = namedActorsOnly(input));
    try {
      written = read === null ? buildLedger(input, ledgerDeps).entries : appendToLedger(read, input, ledgerDeps);
    } catch (e) {
      throw new Stop('core refused the collected input', message(e));
    }
    if (read === null) writeNewLedgerFile(path, { entries: written });
    else appendEntriesToLedgerFile(path, written);
  } catch (e) {
    return refused(e);
  }

  const problems: string[] = [];
  // The map, only now: the ledger names every new pseudonym it keeps, and the roster is always kept.
  const keep = new Set([...named, ...governed.roster.map((r) => r.actor)]);
  try {
    writeIdentityMap(tenant.identityMap, updatedMap(map, seen.seen, keep));
  } catch (e) {
    const unmapped = [...seen.seen].filter(([key, m]) => !(key in map.entries) && keep.has(m.actor)).map(([, m]) => m.actor);
    problems.push(`the ledger was written, but the identity map wasn't: ${message(e)}. These new pseudonyms aren't in the map, so they read as identity erased: ${unmapped.join(', ') || 'none'}`);
  }

  const outcome: LedgerOutcome = {
    outcome: read === null ? 'created' : written.length > 0 ? 'appended' : 'nothing-new',
    entries: written.length,
    reason: null,
    head: headOf([...(read?.entries ?? []), ...written]),
  };
  const logged = logRun(found.sources, [...found.unrecorded, ...actorDiffers.map(actorDiffersUnrecorded)], outcome, problems);
  const after = readLedgerFile(path);
  const done = { ledgerPath: path, runId, ledger: outcome, problems };
  const latestLogLine = logged !== null ? logLine(logged) : null;
  if (skipReport) {
    if (awaitsMerge(after)) {
      return { ...done, markdown: null, logLine: null, note: `No report. The latest run (${runId}) found the PR merged but couldn't read what the merge is built from.` };
    }
    return { ...done, markdown: null, logLine: latestLogLine, note: null };
  }
  try {
    const rendered = renderReport(after, tenantView(tenant.identityMap, after, full, (p) => problems.push(p)));
    return { ...done, markdown: rendered.markdown, logLine: rendered.kind === 'handoff' ? latestLogLine : null, note: null };
  } catch (e) {
    if (awaitsMerge(after)) return { ...done, markdown: null, logLine: null, note: `No report. ${message(e)}` };
    problems.push(`the ledger was written, but no report can be made from it: ${message(e)}`);
    return { ...done, markdown: null, logLine: null, note: null };
  }

  /** Logs a run that stopped before writing the ledger: each request it sent, with what that request alone returned. */
  function refused(e: unknown): CollectResult {
    const sources: Source[] = [
      // Lookups are sent only once the resolver exists.
      ...[...lookups.values()].map((r) => lookupSource(r, actorFor!)),
      ...[...responses].map(([request, r]) => ({ request, result: isOk(r.status) ? ('ok' as const) : resultOf(r.status), status: r.status, actor: null })),
    ];
    const head = read === null || read.errors.length > 0 ? null : headOf(read.entries);
    const ledger: LedgerOutcome = { outcome: 'refused', entries: 0, reason: loggedReason(e), head };
    const problems = [message(e)];
    logRun(sources, [], ledger, problems);
    return { ledgerPath: path, runId, ledger, markdown: null, logLine: null, note: null, problems };
  }
}
