// What in a collected input a ledger doesn't record yet. The collector offers core
// only new steps and new items: a step whose ID the ledger records is skipped whole,
// and an item it records is skipped. Either way, what is offered again must match
// what was recorded. A reused ID with other content is refused, never dropped: a
// change at the source comes in as a new item with a new ID.
//
// Except for the actors an item names. No item changes its actor at the source, so
// a different actor comes only from resolving identities again: after an erasure,
// a deleted account, or a lost identity map. The recorded actor stands, and the
// difference is reported, by field name only.

import { isDeepStrictEqual } from 'node:util';

import { canonicalize, type CollectedInput, type CollectedItem, type CollectionStep, type Governance, type LedgerEntry, type TypedEntry } from '@fieldstationsh/core';

const GOVERNANCE_SECTIONS = [
  'roster',
  'aiApps',
  'automationApps',
  'prompterSources',
  'authorizationRules',
  'sufficiencyRules',
  'policies',
  'trustRules',
  'ciConfig',
] as const;

/** SHA-256 of each governed section's JCS form, pinning optional `claims` only when present. */
export function governanceSectionHashes(governed: Governance, sha256Hex: (text: string) => string): Record<string, string> {
  const sections: Record<string, string> = Object.fromEntries(GOVERNANCE_SECTIONS.map((k) => [k, sha256Hex(canonicalize(governed[k]))]));
  if (governed.claims !== undefined) {
    sections.claims = sha256Hex(canonicalize(governed.claims));
  }
  return sections;
}

/** The fields that name an actor, by item type. */
export const actorFields: { readonly [T in CollectedItem['type']]: readonly string[] } = {
  actor: [],
  participant: ['actor'],
  commit: [],
  'changed-paths': [],
  obligation: ['splitBy'],
  link: ['actor'],
  authorization: ['actor'],
  claim: ['actor'],
  evidence: ['poster'],
  sufficiency: ['actor'],
  review: ['reviewer', 'dismissedBy'],
  'risk-accepted': ['actor'],
  correction: ['actor'],
  merge: ['by'],
};

/** A recorded item offered again with other actors: its ID, and the fields that differ. Never the actors themselves, which would link an erased pseudonym to a new one. */
export type ActorDiffers = { readonly id: string; readonly fields: readonly string[] };

/**
 * The steps and items of `input` that `entries` doesn't record, with the governed
 * inputs in force after the recorded steps. Throws when something offered again
 * differs from what the ledger records.
 */
export function newStepsOnly(entries: readonly LedgerEntry[], input: CollectedInput, sha256Hex: (text: string) => string): CollectedInput {
  return newSteps(entries, input, sha256Hex).input;
}

/** As `newStepsOnly`, and also the recorded items offered again with other actors, which are skipped. */
export function newSteps(entries: readonly LedgerEntry[], input: CollectedInput, sha256Hex: (text: string) => string): { input: CollectedInput; actorDiffers: ActorDiffers[] } {
  const typed = entries as unknown as readonly TypedEntry[];
  const recorded = new Map<string, CollectedItem>();
  for (const e of typed) {
    const item = asCollected(e);
    // An actor or participant re-recorded by a governance change keeps its first record's collected fields.
    if (item !== null && !recorded.has(keyOf(item))) recorded.set(keyOf(item), item);
  }
  const stepIds = new Set([
    ...typed.flatMap((e) => (e.kind === 'collection' ? [e.run.id] : [])),
    ...typed.flatMap((e) => ('foundIn' in e ? [e.foundIn.id] : [])),
    ...typed.flatMap((e) => (e.kind === 'governance' && e.step !== null ? [e.step] : [])),
  ]);

  const actorDiffers: ActorDiffers[] = [];
  const sameAsRecorded = (item: CollectedItem, where: string, replayed: boolean): boolean => {
    const was = recorded.get(keyOf(item));
    if (was === undefined) return false;
    const [now, then] = [JSON.parse(canonicalize(item)) as Record<string, unknown>, JSON.parse(canonicalize(was)) as Record<string, unknown>];
    if (isDeepStrictEqual(now, then)) return true;
    // On a NEW step (not a replayed step), commit signature verification is mutable
    // platform-computed metadata (keys can be uploaded/revoked later, and legacy ledgers
    // predate it); keep the recorded commit entry as long as the commit's cryptographic
    // identity (sha, tree, parents, at) matches. Replayed steps still enforce exact equality.
    if (!replayed && item.type === 'commit') {
      const { verification: _nowV, ...nowCore } = now;
      const { verification: _thenV, ...thenCore } = then;
      if (isDeepStrictEqual(nowCore, thenCore)) return true;
    }
    // Similarly, on a NEW step, re-collecting an already-ingested evidence bundle
    // with toggled `--allowed-signers` / attestation metadata keeps the recorded entry
    // as long as the bundle's content hash and non-attestation fields match.
    if (!replayed && item.type === 'evidence') {
      const { attestation: _nowA, ...nowCore } = now;
      const { attestation: _thenA, ...thenCore } = then;
      if (isDeepStrictEqual(nowCore, thenCore)) return true;
    }
    const fields = actorFields[item.type].filter((f) => !isDeepStrictEqual(now[f], then[f]));
    if (fields.length > 0 && isDeepStrictEqual({ ...now, ...Object.fromEntries(fields.map((f) => [f, then[f]])) }, then)) {
      actorDiffers.push({ id: keyOf(item), fields });
      return true;
    }
    throw new Error(`${where}: ${keyOf(item)} is already recorded with other content. A change at the source is a new item with a new ID.\nrecorded: ${canonicalize(was)}\noffered:  ${canonicalize(item)}`);
  };

  let governed: Governance = input.tenant.governed;
  const steps: CollectionStep[] = [];
  input.steps.forEach((step, i) => {
    const where = `steps[${i}] (${step.id})`;
    if (!stepIds.has(step.id)) {
      if (step.kind === 'governance') steps.push(step);
      else steps.push({ ...step, found: step.found.filter((item, j) => !sameAsRecorded(item, `${where}.found[${j}]`, false)) });
      return;
    }
    // A replayed step: everything in it must be recorded as it is offered.
    if (step.kind === 'governance') {
      const entry = typed.find((e): e is TypedEntry<'governance'> => e.kind === 'governance' && e.step === step.id)!;
      const sections = governanceSectionHashes(step.governed, sha256Hex);
      if (entry.version !== step.governed.version || entry.approval !== step.governed.approval || !isDeepStrictEqual(sections, entry.sections)) {
        throw new Error(`${where}: the governance change is already recorded (entry ${entry.seq}) with other governed inputs`);
      }
      governed = step.governed;
      return;
    }
    step.found.forEach((item, j) => {
      if (!sameAsRecorded(item, `${where}.found[${j}]`, true)) throw new Error(`${where}: the step is already recorded, but ${keyOf(item)} isn't; the step offered differs from the one recorded`);
    });
    const run = typed.find((e): e is TypedEntry<'collection'> => e.kind === 'collection' && e.run.id === step.id);
    if (step.kind === 'collection' && run !== undefined && canonicalize(step.unreached) !== canonicalize(run.unreached)) {
      throw new Error(`${where}: the run is already recorded (entry ${run.seq}) with other sources it couldn't read\nrecorded: ${canonicalize(run.unreached)}\noffered:  ${canonicalize(step.unreached)}`);
    }
    if (step.kind === 'collection' && run !== undefined && step.head !== run.head) {
      throw new Error(`${where}: the run is already recorded (entry ${run.seq}) with another head\nrecorded: ${String(run.head)}\noffered:  ${String(step.head)}`);
    }
  });
  return { input: { change: input.change, tenant: { id: input.tenant.id, governed }, steps }, actorDiffers };
}

function keyOf(item: CollectedItem): string {
  return item.type === 'commit' ? `commit ${item.sha}` : item.id;
}

/** The collected item an entry records, as handed to core, or null for an entry core derived. */
function asCollected(e: TypedEntry): CollectedItem | null {
  const id = (r: { readonly id: string } | null) => (r === null ? null : r.id);
  switch (e.kind) {
    case 'actor':
      return { type: 'actor', id: e.id, account: e.account, app: e.app };
    case 'participant':
      return { type: 'participant', id: e.id, role: e.role, actor: e.actor, source: e.source, detail: e.detail, at: e.at };
    case 'revision':
      return {
        type: 'commit',
        sha: e.sha,
        tree: e.tree,
        parents: e.parents,
        at: e.at,
        ...(e.verification !== undefined ? { verification: e.verification } : {}),
      };
    case 'changed-paths':
      return { type: 'changed-paths', id: e.id, revision: e.revision, mergeBase: e.mergeBase, source: e.source, complete: e.complete, paths: e.paths, at: e.at };
    case 'obligation':
      // A policy's obligation is derived by core, never collected.
      if (e.match !== null) return null;
      return { type: 'obligation', id: e.id, source: e.source, text: e.text, link: id(e.link), supersedes: id(e.supersedes), parent: id(e.parent), splitBy: e.splitBy, at: e.at };
    case 'link':
      return {
        type: 'link',
        id: e.id,
        subject: e.subject.kind === 'ticket' ? e.subject : { kind: 'evidence', evidence: e.subject.evidence.id, obligation: e.subject.obligation.id },
        via: e.via,
        actor: e.actor,
        at: e.at,
      };
    case 'authorization':
      return { type: 'authorization', id: e.id, obligation: e.obligation, actor: e.actor, via: e.via, contentHash: e.contentHash, at: e.at };
    case 'claim':
      // A claim from a governed place is derived by core from the place's text, never collected; it alone has no actor.
      if (e.actor === null) return null;
      return { type: 'claim', id: e.id, obligation: e.obligation, actor: e.actor, value: e.value, where: e.where, at: e.at };
    case 'evidence':
      return {
        type: 'evidence',
        id: e.id,
        kind: e.evidenceKind,
        name: e.name,
        outcome: e.outcome,
        asserts: e.asserts,
        run: e.run,
        producer: e.producer,
        poster: e.poster,
        locator: e.locator,
        contentHash: e.contentHash,
        at: e.at,
        ...(e.attestation !== undefined ? { attestation: e.attestation } : {}),
      };
    case 'sufficiency':
      return {
        type: 'sufficiency',
        id: e.id,
        obligation: e.obligation,
        actor: e.actor,
        value: e.value,
        scope: e.scope,
        revision: e.revision,
        reason: e.reason,
        evidence: e.evidence.map((r) => r.id),
        coversWholeCriterion: e.coversWholeCriterion,
        at: e.at,
        ...(e.attestation !== undefined ? { attestation: e.attestation } : {}),
      };
    case 'review':
      return { type: 'review', id: e.id, reviewer: e.reviewer, state: e.state, commit: e.commit, dismisses: e.dismisses, dismissedBy: e.dismissedBy, at: e.at };
    case 'risk-accepted':
      return {
        type: 'risk-accepted',
        id: e.id,
        obligation: e.obligation,
        actor: e.actor,
        scope: e.scope,
        reason: e.reason,
        at: e.at,
        ...(e.attestation !== undefined ? { attestation: e.attestation } : {}),
      };
    case 'correction':
      // A retraction of a derived claim has no actor.
      if (e.actor === null) return null;
      return { type: 'correction', id: e.id, corrects: e.corrects.id, action: e.action, actor: e.actor, reason: e.reason, at: e.at };
    case 'merge':
      return { type: 'merge', id: e.id, by: e.by, headAtMerge: e.headAtMerge, landed: e.landed, method: e.method, relation: e.relation, at: e.at };
    default:
      return null;
  }
}
