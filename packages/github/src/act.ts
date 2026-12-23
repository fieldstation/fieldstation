// One operator action: an explicit act on a PR's ledger, recorded as an operator
// step through appendToLedger. Each command reads the account behind the token
// (`GET /user`) and verifies the PR's head matches the ledger's current head.
// Writes the ledger, the identity map, and the collection log, in that order.
//
// The operator declares `--run-by person|agent` (never defaulted). Every item
// carries the declaration, and `--run-by agent` confirmations are recorded and
// visibly rejected from counting toward `human-confirmed-in-scope`. Free text is
// checked for `@`-mentions/emails and secrets before any network call.

import { existsSync } from 'node:fs';
import { join } from 'node:path';

import {
  SSH_ATTESTATION_SCHEME,
  SSH_JUDGMENT_NAMESPACE,
  appendToLedger,
  buildJudgmentSignaturePayload,
  type ChangeId,
  type CollectedItem,
  type CollectionStep,
  type Governance,
  type OperatorAttestation,
  type ReadResult,
  type RunBy,
  type SourceTime,
  type TypedEntry,
} from '@fieldstationsh/core';

import type { CollectDeps } from './collect.ts';
import { appendActionToLog, readCollectionLogFile, sameChange, tokenUser, type LedgerOutcome, type OperatorCommand, type RunEntry, type Source } from './collection-log.ts';
import { freeTextProblem, personalDataPattern } from './config.ts';
import { accountItem, resultOf, type ActorFor, type GitHubResponse } from './github-mapping.ts';
import { sendGet } from './github-request.ts';
import { resolveRoster, rosterLookups } from './governed-file.ts';
import { sha256Hex } from './hash.ts';
import { resolver, updatedMap, writeIdentityMap, type IdentityMap } from './identity-map.ts';
import { appendEntriesToLedgerFile, readLedgerFile } from './ledger-file.ts';
import { logLine, renderReport, tenantView } from './report.ts';
import { beforeRequests, headOf, inForce, isOk, loggedReason, message, pins, readPrLedger, refuseDeleted, Stop } from './run-frame.ts';
import {
  isVerifiedCiContext,
  signPayloadWithSsh,
  verifyDetachedSshSignature,
  writeDetachedSignatureFile,
  type SshKeygenRunner,
} from './ssh-signing.ts';
import type { TenantDir } from './tenant.ts';

export { personalDataPattern };

export const recordedByFor = (command: OperatorCommand) => `fieldstation-github/0.0.0 ${command}`;

/** What a command records from: the ledger, the operator's pseudonym, and the action's hex digits, time, and head. */
export type ActionContext = {
  readonly entries: readonly TypedEntry[];
  readonly operator: string;
  /** The action's 12 hex digits, which its item IDs are made from. */
  readonly hex: string;
  /** The action's time, as each item it records carries it. */
  readonly at: SourceTime;
  /** The ledger's current head, which the action applies to. */
  readonly head: string;
  /** Who ran the command, as the operator declared it (`person` or `agent`). */
  readonly runBy: RunBy;
};

/** A command: its name, the free text it takes, and the items it records. `record` throws Stop to refuse. */
export type Command = { readonly name: OperatorCommand; readonly freeText: readonly string[]; readonly record: (ctx: ActionContext) => CollectedItem[] };

export type ActBundleBinding = {
  readonly runId: string;
  readonly sha256: string;
  readonly headSha: string | null;
  readonly checkedSha: string | null;
  readonly buildState: 'known' | 'changed' | 'unverified';
  readonly prHeadServed: boolean | null;
};

export type ActSigningOptions = {
  readonly sign: boolean;
  readonly signingKey?: string;
  readonly allowedSignersPath?: string;
  readonly bundleSha256?: string | null;
  readonly bundleBinding?: ActBundleBinding | null;
  readonly cwd?: string;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly runSshKeygen?: SshKeygenRunner;
  readonly readGitConfig?: (key: string, cwd: string, env: Readonly<Record<string, string | undefined>>) => string | null;
};

export type ActionResult = {
  readonly ledgerPath: string;
  readonly actionId: string;
  readonly ledger: LedgerOutcome;
  /** The IDs of the items recorded, as the log lists them. */
  readonly items: readonly string[];
  /** The report the ledger file gets after the action, or null when refused. */
  readonly markdown: string | null;
  /** After the brief or the handoff report, the log's line for the PR's latest run; otherwise null. */
  readonly logLine: string | null;
  /** For the operator only, never logged: why the action stopped, or what failed after the ledger's write. */
  readonly problems: readonly string[];
  /** For the operator only: confirmations or authorizations recorded that will not count (e.g. `--run-by agent` or non-independent author/prompter). */
  readonly notes: readonly string[];
  /** Optional detached SSH signature path written under `<tenant>/attestations/` when `--sign` was used. */
  readonly attestationPath?: string | null;
  /** Optional structured attestation recorded on the judgment/risk-acceptance when `--sign` was used. */
  readonly attestation?: OperatorAttestation | null;
};

const typed = (read: ReadResult) => read.entries as unknown as readonly TypedEntry[];

/** One action for `change`, with the tenant directory's lock already held. Throws only when it can't be logged at all. */
export async function act(
  command: Command,
  runBy: RunBy,
  change: ChangeId,
  tenant: TenantDir,
  governedInput: string | Governance | undefined,
  token: string,
  deps: CollectDeps,
  full = false,
  skipReport = false,
  signing?: ActSigningOptions,
): Promise<ActionResult> {
  const log = existsSync(tenant.collectionLog) ? readCollectionLogFile(tenant.collectionLog) : { entries: [], errors: [] };
  if (log.errors.length > 0) {
    throw new Error(`${tenant.collectionLog} reports ${log.errors.length} read error(s), the first at line ${log.errors[0]!.line} (${log.errors[0]!.kind}), so no action can be logged. Nothing was sent.`);
  }
  const recordedBy = recordedByFor(command.name);
  const hex = deps.random();
  const actionId = `op-${hex}`;
  const at = deps.now();
  const ledger = readPrLedger(change, tenant);
  const sources: Source[] = [];

  let done: {
    read: ReadResult;
    found: readonly CollectedItem[];
    governed: Governance;
    map: IdentityMap;
    seen: ReturnType<typeof resolver>;
    operator: string;
    written: number;
    detachedSignature?: { readonly path: string; readonly sig: ReturnType<typeof signPayloadWithSsh>; readonly attestation: OperatorAttestation };
  };
  try {
    if (signing?.sign) {
      if (runBy !== 'person') {
        throw new Stop('SSH operator signing requires --run-by person');
      }
      if (command.name !== 'judge' && command.name !== 'accept-risk') {
        throw new Stop(`SSH operator signing is supported for fst judge and fst accept-risk (not fst ${command.name})`);
      }
    }
    if (command.name === 'split' && runBy === 'agent') {
      throw new Stop('only a person splits a criterion, and this split is declared run by an agent; an agent can draft the parts for a person to run');
    }
    for (const text of command.freeText) {
      const problem = freeTextProblem(text);
      if (problem !== null) throw new Stop(problem);
    }
    refuseDeleted(change, log.entries);
    const read = ledger.read;
    if (read === null) throw new Stop("there's no ledger for this PR: run fst collect first");
    const { map, governed: file } = beforeRequests(change, ledger, tenant, governedInput, log.entries);
    const seen = resolver(map, deps.random);

    // The roster, resolved as a run resolves it, must match the governance set in force.
    const lookups = new Map<string, GitHubResponse>();
    for (const request of rosterLookups(file).values()) lookups.set(request, await sendGet(request, token, deps.fetchFn));
    const roster = resolveRoster(file, lookups, seen.actorFor);
    sources.push(...roster.sources);
    if (roster.problems.length > 0) throw new Stop(`the roster doesn't resolve: ${roster.problems.join('; ')}`);
    if (!pins(inForce(read.entries), roster.governed)) {
      throw new Stop('the governed inputs given differ from the set in force: run fst collect with this config/governed file first');
    }

    const { operator, item } = await whoHoldsTheToken(token, deps, seen.actorFor, sources);
    const head = await headCheck(change, read, token, deps, sources);

    const entries = typed(read);
    const context: ActionContext = { entries, operator, hex, at: { basis: 'pilotbook-recorded', time: at }, head, runBy };
    const own = entries.some((e) => e.kind === 'actor' && e.id === operator) ? [] : [item];
    const recordedItems = command.record(context);
    let detachedSignature: { readonly path: string; readonly sig: ReturnType<typeof signPayloadWithSsh>; readonly attestation: OperatorAttestation } | undefined;
    const finalItems: CollectedItem[] = [];
    for (const rec of recordedItems) {
      if (signing?.sign && (rec.type === 'sufficiency' || rec.type === 'risk-accepted')) {
        if (signing.bundleBinding !== undefined && signing.bundleBinding !== null) {
          const b = signing.bundleBinding;
          if (b.headSha !== head || b.checkedSha !== head || b.buildState !== 'known' || b.prHeadServed !== true) {
            throw new Stop(
              `Bundle ${b.runId} does not match judged PR head ${head.slice(0, 7)} (checked ${b.checkedSha?.slice(0, 7) ?? 'unknown'}, buildState=${b.buildState}, prHeadServed=${String(b.prHeadServed)})`,
            );
          }
        }
        const boundBundleSha256 = signing.bundleBinding?.sha256 ?? signing.bundleSha256 ?? null;
        const payload = buildJudgmentSignaturePayload(
          {
            kind: rec.type,
            change,
            headSha: head,
            itemId: rec.id,
            obligationId: rec.obligation,
            actorId: rec.actor,
            runBy,
            value: rec.type === 'sufficiency' ? rec.value : null,
            coversWholeCriterion: rec.type === 'sufficiency' ? rec.coversWholeCriterion : null,
            scope: rec.scope,
            reason: rec.reason,
            evidenceIds: rec.type === 'sufficiency' ? rec.evidence : [],
            bundleSha256: boundBundleSha256,
            signedAt: at,
          },
          sha256Hex,
        );
        const sig = signPayloadWithSsh(payload, {
          ...(signing.signingKey !== undefined ? { signingKey: signing.signingKey } : {}),
          ...(signing.cwd !== undefined ? { cwd: signing.cwd } : {}),
          ...(signing.env !== undefined ? { env: signing.env } : {}),
          ...(signing.runSshKeygen !== undefined ? { runSshKeygen: signing.runSshKeygen } : {}),
          ...(signing.readGitConfig !== undefined ? { readGitConfig: signing.readGitConfig } : {}),
        });
        let attestation: OperatorAttestation;
        if (signing.allowedSignersPath !== undefined) {
          attestation = verifyDetachedSshSignature(sig, {
            expectedNamespace: SSH_JUDGMENT_NAMESPACE,
            expectedHeadSha: head,
            allowedSignersPath: signing.allowedSignersPath,
            verifiedBy: isVerifiedCiContext(change, signing.env) ? 'ci' : 'local',
            ...(signing.env !== undefined ? { env: signing.env } : {}),
            ...(signing.runSshKeygen !== undefined ? { runSshKeygen: signing.runSshKeygen } : {}),
          });
          if (attestation.status !== 'verified') {
            throw new Stop(
              `SSH signature (${sig.key_fingerprint}) did not verify against governed allowed_signers`,
              `SSH signature (${sig.key_fingerprint}) did not verify against governed allowed_signers (${signing.allowedSignersPath})`,
            );
          }
        } else {
          attestation = {
            scheme: SSH_ATTESTATION_SCHEME,
            namespace: SSH_JUDGMENT_NAMESPACE,
            status: 'unverified',
            verifiedBy: 'local',
            keyFingerprint: sig.key_fingerprint,
            principal: null,
            payloadSha256: sig.payload_sha256,
            headSha: head,
          };
        }
        detachedSignature = {
          path: join(tenant.root, 'attestations', `${rec.id}.sig.json`),
          sig,
          attestation,
        };
        finalItems.push({ ...rec, attestation });
      } else {
        finalItems.push(rec);
      }
    }
    const found = [...own, ...finalItems];
    const step: CollectionStep = { kind: 'operator', id: actionId, at, runBy, found };
    let written;
    try {
      written = appendToLedger(read, { change, tenant: { id: tenant.id, governed: roster.governed }, steps: [step] }, { sha256Hex, recordedBy });
    } catch (e) {
      throw new Stop('core refused the action', message(e));
    }
    appendEntriesToLedgerFile(ledger.path, written);
    done = { read, found, governed: roster.governed, map, seen, operator, written: written.length, ...(detachedSignature !== undefined ? { detachedSignature } : {}) };
  } catch (e) {
    const outcome: LedgerOutcome = { outcome: 'refused', entries: 0, reason: loggedReason(e), head: ledger.read === null || ledger.read.errors.length > 0 ? null : headOf(ledger.read.entries) };
    const problems = [message(e)];
    logAction(outcome, [], problems);
    return { ledgerPath: ledger.path, actionId, ledger: outcome, items: [], markdown: null, logLine: null, problems, notes: [] };
  }

  const problems: string[] = [];
  let attestationPath: string | null = null;
  if (done.detachedSignature !== undefined) {
    try {
      writeDetachedSignatureFile(done.detachedSignature.path, done.detachedSignature.sig);
      attestationPath = done.detachedSignature.path;
    } catch (e) {
      problems.push(`the ledger was written, but the detached SSH signature wasn't saved: ${message(e)}`);
    }
  }
  const keep = new Set([done.operator, ...done.governed.roster.map((r) => r.actor)]);
  try {
    writeIdentityMap(tenant.identityMap, updatedMap(done.map, done.seen.seen, keep));
  } catch (e) {
    problems.push(`the ledger was written, but the identity map wasn't: ${message(e)}. If ${done.operator} is new, it reads as identity erased`);
  }
  const after = readLedgerFile(ledger.path);
  const items = done.found.map((i) => (i.type === 'commit' ? i.sha : i.id));
  const outcome: LedgerOutcome = { outcome: 'appended', entries: done.written, reason: null, head: headOf(after.entries) };
  logAction(outcome, items, problems);
  const notes = collectNotes(done.found, runBy, typed(done.read), done.operator);
  const result = {
    ledgerPath: ledger.path,
    actionId,
    ledger: outcome,
    items,
    problems,
    notes,
    ...(done.detachedSignature !== undefined ? { attestationPath, attestation: done.detachedSignature.attestation } : {}),
  };
  const latestRun = log.entries.findLast((e): e is RunEntry => e.kind === 'run' && sameChange(e.change, change)) ?? null;
  if (skipReport) {
    return { ...result, markdown: null, logLine: logLine(latestRun) };
  }
  try {
    const rendered = renderReport(after, tenantView(tenant.identityMap, after, full, (p) => problems.push(p)));
    return { ...result, markdown: rendered.markdown, logLine: rendered.kind === 'handoff' ? logLine(latestRun) : null };
  } catch (e) {
    problems.push(`the action was recorded, but no report can be made from the ledger: ${message(e)}`);
    return { ...result, markdown: null, logLine: null };
  }

  function logAction(outcome: LedgerOutcome, items: readonly string[], problems: string[]): void {
    try {
      appendActionToLog(tenant.collectionLog, tenant.id, { action: { id: actionId, at, command: command.name, runBy }, change, sources, items, ledger: outcome }, recordedBy);
    } catch (e) {
      problems.push(`the action wasn't logged: ${message(e)}`);
    }
  }
}

/** Operator-facing notes for recorded confirmations/authorizations that core will not count. */
function collectNotes(found: readonly CollectedItem[], runBy: RunBy, entries: readonly TypedEntry[], operator: string): string[] {
  const notes: string[] = [];
  const latestParticipants = new Map<string, TypedEntry<'participant'>>();
  for (const e of entries) {
    if (e.kind === 'participant') latestParticipants.set(e.id, e);
  }
  const dependent = [...latestParticipants.values()].some(
    (e) =>
      e.actor === operator &&
      (e.role === 'author' || (e.role === 'prompter' && e.knownBy === 'governed-source')),
  );
  for (const item of found) {
    if (item.type === 'sufficiency' && item.value === 'human-confirmed-in-scope') {
      if (runBy === 'agent') {
        notes.push(`${item.id} is recorded as run by an agent, so it does not count toward human-confirmed-in-scope: confirmations require --run-by person`);
      }
      if (dependent) {
        notes.push(`${item.id} is recorded by the PR author or an established prompter, so it does not count toward human-confirmed-in-scope: confirmations require an independent human`);
      }
      if (!item.coversWholeCriterion) {
        notes.push(`${item.id} does not state --covers-whole-criterion, so it does not count toward human-confirmed-in-scope`);
      }
    }
    if (item.type === 'authorization' && runBy === 'agent') {
      notes.push(`${item.id} is recorded as run by an agent, so it does not count: an operator authorization counts only when --run-by person`);
    }
  }
  return notes;
}

/** The account behind the token: its pseudonym and actor item. A token that can't read `GET /user` is refused. */
export async function whoHoldsTheToken(token: string, deps: CollectDeps, actorFor: ActorFor, sources: Source[]): Promise<{ operator: string; item: CollectedItem }> {
  const r = await sendGet(tokenUser, token, deps.fetchFn);
  const u = r.body as { id?: unknown; login?: unknown; type?: unknown } | null;
  const account = isOk(r.status) && typeof u === 'object' && u !== null && Number.isSafeInteger(u.id) && typeof u.login === 'string' && typeof u.type === 'string';
  if (!account) {
    sources.push({ request: tokenUser, result: isOk(r.status) ? 'error' : resultOf(r.status), status: r.status, actor: null });
    throw new Stop("the token can't read the account behind it (GET /user), as an installation token can't: an action is attributed to a person's account");
  }
  const operator = actorFor({ kind: 'account', id: u.id as number, login: u.login as string, type: u.type as string });
  sources.push({ request: tokenUser, result: 'ok', status: r.status, actor: operator });
  return { operator, item: accountItem(operator, u.type as string, u.login as string) };
}

/** The PR's live head on GitHub must match the ledger's current head, whose commit the ledger records. */
async function headCheck(change: ChangeId, read: ReadResult, token: string, deps: CollectDeps, sources: Source[]): Promise<string> {
  const request = `GET /repos/${change.owner}/${change.repo}/pulls/${change.number}`;
  const r = await sendGet(request, token, deps.fetchFn);
  sources.push({ request, result: isOk(r.status) ? 'ok' : resultOf(r.status), status: r.status, actor: null });
  if (!isOk(r.status)) throw new Stop(`the PR couldn't be read (${r.status === null ? 'no response' : `HTTP ${r.status}`}), so its head can't be checked`);
  const live = (r.body as { head?: { sha?: unknown } } | null)?.head?.sha;
  if (typeof live !== 'string' || !/^[0-9a-f]{40}$/.test(live)) throw new Error('unexpected GitHub response shape: the PR has no head.sha');
  const entries = typed(read);
  const current = entries.findLast((e): e is TypedEntry<'collection'> => e.kind === 'collection')?.head ?? null;
  if (current === null) throw new Stop('the ledger has no current head: run fst collect first');
  if (!entries.some((e) => e.kind === 'revision' && e.sha === current)) throw new Stop(`the ledger doesn't record the current head's commit, ${current}: run fst collect first`);
  if (live !== current) throw new Stop(`the PR's head is ${live}, and the ledger's is ${current}: run fst collect first`);
  return current;
}
