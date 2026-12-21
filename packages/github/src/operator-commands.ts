// The operator commands: what each records given the ledger, the operator, and
// the action's ID, time, and head. A command refuses an act that names something
// the ledger doesn't record, or that would record nothing new. Core's validator
// checks the rest when the step is appended.

import { declaredRunBy, type ObligationItem, type RunBy, type SufficiencyItem, type TypedEntry } from '@fieldstationsh/core';

import type { Command } from './act.ts';
import { sha256Hex } from './hash.ts';
import { Stop } from './run-frame.ts';

/** Whether a correction retracts the item. */
const retracted = (entries: readonly TypedEntry[], id: string) => entries.some((e) => e.kind === 'correction' && e.corrects.id === id && e.action === 'retract');
/** Whether a recorded act was declared as this one is. */
const declaredAs = (e: TypedEntry, runBy: RunBy) => declaredRunBy(e) === runBy;

/** `link --evidence <id> --obligation <id>`: offers recorded evidence for a recorded obligation, by the operator. */
export function link(evidence: string, obligation: string): Command {
  return {
    name: 'link',
    freeText: [],
    record: ({ entries, operator, hex, at }) => {
      if (!entries.some((e) => e.kind === 'evidence' && e.id === evidence)) throw new Stop('the named evidence is not recorded in the ledger', `no evidence ${evidence} is recorded`);
      if (!entries.some((e) => e.kind === 'obligation' && e.id === obligation)) throw new Stop('the named obligation is not recorded in the ledger', `no obligation ${obligation} is recorded`);
      const already = entries.find(
        (e): e is TypedEntry<'link'> => e.kind === 'link' && e.subject.kind === 'evidence' && e.subject.evidence.id === evidence && e.subject.obligation.id === obligation && !retracted(entries, e.id),
      );
      if (already !== undefined) throw new Stop(`${already.id} already offers ${evidence} for ${obligation}, so the link would record nothing new`);
      return [{ type: 'link', id: `lk-${hex}`, subject: { kind: 'evidence', evidence, obligation }, via: 'operator', actor: operator, at }];
    },
  };
}

/**
 * `judge`: a sufficiency judgment of an obligation at the ledger's current head,
 * naming recorded evidence. Whether it counts toward `human-confirmed-in-scope`
 * is strictly derived by `@fieldstationsh/core` (requiring `--run-by person`,
 * independence from author/prompters, governed sufficiency rule, offered evidence,
 * and `coversWholeCriterion: true`).
 */
export function judge(j: Pick<SufficiencyItem, 'obligation' | 'value' | 'scope' | 'reason' | 'evidence' | 'coversWholeCriterion'>): Command {
  return {
    name: 'judge',
    freeText: [j.scope, j.reason],
    record: ({ entries, operator, hex, at, head, runBy }) => {
      if (!entries.some((e) => e.kind === 'obligation' && e.id === j.obligation)) throw new Stop('the named obligation is not recorded in the ledger', `no obligation ${j.obligation} is recorded`);
      for (const ev of j.evidence) if (!entries.some((e) => e.kind === 'evidence' && e.id === ev)) throw new Stop('the named evidence is not recorded in the ledger', `no evidence ${ev} is recorded`);
      const latest = entries.findLast(
        (e): e is TypedEntry<'sufficiency'> => e.kind === 'sufficiency' && e.actor === operator && e.obligation === j.obligation && e.revision === head && !retracted(entries, e.id),
      );
      const sorted = (xs: readonly string[]) => [...xs].sort().join(' ');
      if (
        latest !== undefined &&
        declaredAs(latest, runBy) &&
        latest.value === j.value &&
        latest.scope === j.scope &&
        latest.reason === j.reason &&
        latest.coversWholeCriterion === j.coversWholeCriterion &&
        sorted(latest.evidence.map((e) => e.id)) === sorted(j.evidence)
      ) {
        throw new Stop(`${latest.id} already records this judgment of ${j.obligation} at the head, so it would record nothing new`);
      }
      return [{ type: 'sufficiency', id: `su-${hex}`, ...j, actor: operator, revision: head, at }];
    },
  };
}

/** `accept-risk`: the operator accepts an obligation's risk, resolved at the head or not. */
export function acceptRisk(r: { readonly obligation: string; readonly scope: string; readonly reason: string }): Command {
  return {
    name: 'accept-risk',
    freeText: [r.scope, r.reason],
    record: ({ entries, operator, hex, at, runBy }) => {
      if (!entries.some((e) => e.kind === 'obligation' && e.id === r.obligation)) throw new Stop('the named obligation is not recorded in the ledger', `no obligation ${r.obligation} is recorded`);
      const latest = entries.findLast((e): e is TypedEntry<'risk-accepted'> => e.kind === 'risk-accepted' && e.actor === operator && e.obligation === r.obligation && !retracted(entries, e.id));
      if (latest !== undefined && declaredAs(latest, runBy) && latest.scope === r.scope && latest.reason === r.reason) {
        throw new Stop(`${latest.id} already records this acceptance of ${r.obligation}'s risk, so it would record nothing new`);
      }
      return [{ type: 'risk-accepted', id: `ra-${hex}`, obligation: r.obligation, actor: operator, scope: r.scope, reason: r.reason, at }];
    },
  };
}

/** `retract <item id>`: retracts an evidence link, evidence item, sufficiency judgment, risk acceptance, or operator authorization. */
export function retract(target: string, reason: string): Command {
  return {
    name: 'retract',
    freeText: [reason],
    record: ({ entries, operator, hex, at }) => {
      const item = entries.find((e) => 'id' in e && e.id === target);
      if (item === undefined) throw new Stop('the named item is not recorded in the ledger', `no item ${target} is recorded`);
      const takes =
        (item.kind === 'link' && item.subject.kind === 'evidence') ||
        item.kind === 'evidence' ||
        item.kind === 'sufficiency' ||
        item.kind === 'risk-accepted' ||
        (item.kind === 'authorization' && item.via === 'operator');
      if (!takes) {
        throw new Stop(
          `${target} is ${item.kind === 'link' ? 'a ticket link' : item.kind === 'authorization' ? 'an authorization from a collection run' : `${/^[aeio]/.test(item.kind) ? 'an' : 'a'} ${item.kind}`}, which retract doesn't take: only evidence links, evidence, judgments, risk acceptances, and authorizations an operator recorded`,
        );
      }
      const by = entries.find((e): e is TypedEntry<'correction'> => e.kind === 'correction' && e.corrects.id === target && e.action === 'retract');
      if (by !== undefined) throw new Stop(`${target} is already retracted by ${by.id}, so the retraction would record nothing new`);
      return [{ type: 'correction', id: `co-${hex}`, corrects: target, action: 'retract', actor: operator, reason, at }];
    },
  };
}

function inForce(entries: readonly TypedEntry[], id: string): TypedEntry<'obligation'> {
  const o = entries.find((e): e is TypedEntry<'obligation'> => e.kind === 'obligation' && e.id === id);
  if (o === undefined) throw new Stop('the named obligation is not recorded in the ledger', `no obligation ${id} is recorded`);
  const supersededBy = (of: string) => entries.find((e): e is TypedEntry<'obligation'> => e.kind === 'obligation' && e.supersedes?.id === of);
  const later = supersededBy(o.parent?.id ?? id);
  if (later !== undefined) throw new Stop(`${o.parent === null ? id : `${id}'s parent ${o.parent.id}`} is superseded by ${later.id}, so ${id} doesn't apply at the head`);
  return o;
}

const partsOf = (entries: readonly TypedEntry[], id: string) => entries.filter((e): e is TypedEntry<'obligation'> => e.kind === 'obligation' && e.parent?.id === id);

/** `split`: splits a criterion into at least two parts (person only). */
export function split(obligation: string, parts: readonly string[]): Command {
  return {
    name: 'split',
    freeText: parts,
    record: ({ entries, operator, hex, at }) => {
      const o = inForce(entries, obligation);
      if (o.parent !== null) throw new Stop(`${obligation} is itself a part of ${o.parent.id}, and a part isn't split again`);
      const already = partsOf(entries, obligation);
      if (already.length > 0) throw new Stop(`${obligation} is already split into ${already.map((x) => x.id).join(', ')}; correcting a split is a follow-up`);
      if (parts.length < 2) throw new Stop('a split has at least two parts');
      if (parts.some((t) => t.trim() === '')) throw new Stop('a part has no text');
      if (new Set(parts).size < parts.length) throw new Stop('two parts have the same text');
      return parts.map((text, i): ObligationItem => ({
        type: 'obligation',
        id: `pt-${hex}-${i + 1}`,
        source: { system: o.source.system, key: o.source.key, part: `${o.source.part}.${i + 1}`, contentHash: sha256Hex(text) },
        text,
        link: null,
        supersedes: null,
        parent: obligation,
        splitBy: operator,
        at,
      }));
    },
  };
}

/** `authorize`: authorizes an obligation version through the `operator` route. */
export function authorize(obligation: string): Command {
  return {
    name: 'authorize',
    freeText: [],
    record: ({ entries, operator, hex, at, runBy }) => {
      const o = inForce(entries, obligation);
      const parts = partsOf(entries, obligation);
      if (parts.length > 0) throw new Stop(`${obligation} is split, so it applies through its parts (${parts.map((x) => x.id).join(', ')}): authorize those`);
      if (o.match !== null) throw new Stop(`${obligation} is a policy's obligation, approved through the governed inputs, and no authorization bears on it: split it to authorize its parts`);
      const standing = entries.find(
        (e): e is TypedEntry<'authorization'> =>
          e.kind === 'authorization' && e.actor === operator && e.obligation === obligation && e.via === 'operator' && declaredAs(e, runBy) && !retracted(entries, e.id),
      );
      if (standing !== undefined) throw new Stop(`${standing.id} already records this authorization of ${obligation}, so it would record nothing new`);
      return [{ type: 'authorization', id: `au-${hex}`, obligation, actor: operator, via: 'operator', contentHash: o.source.contentHash, at }];
    },
  };
}
