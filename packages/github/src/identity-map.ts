// The tenant's identity map: holds the personal data the ledger leaves out —
// which account or commit trailer each pseudonym stands for. It's the one tenant
// file rewritten in place, never appended, since erasure deletes from it.
//
// A run resolves identities through it, and new pseudonyms are only proposals until
// the run's ledger append succeeds. Then the map keeps those an appended entry names,
// and those of the roster, which the ledger records only as a hash. So a refused run,
// or one that met an erased person only on items already recorded, adds no one.

import { randomBytes } from 'node:crypto';
import { existsSync, readFileSync, renameSync, writeFileSync } from 'node:fs';

import type { CollectedInput } from '@fieldstationsh/core';

import type { ActorFor, Identity } from './github-mapping.ts';
import { actorFields } from './new-steps.ts';

export const mapFormatVersion = 1;

/** What the map holds for a key, as last seen: an account's login and type, or a trailer's name and email. */
export type MapEntry =
  | { readonly actor: string; readonly login: string; readonly type: string }
  | { readonly actor: string; readonly name: string; readonly email: string | null };
export type IdentityMap = { readonly v: 1; readonly entries: Readonly<Record<string, MapEntry>> };

export const emptyMap: IdentityMap = { v: 1, entries: {} };
const pseudonym = /^act-[0-9a-f]{12}$/;

/** The key an identity is mapped under: the host and account ID, which survive a renamed login, or the trailer's email, else its name. */
export function identityKey(who: Identity): string {
  if (who.kind === 'account') return `github.com:${who.id}`;
  return who.email === null ? `trailer:name:${who.name}` : `trailer:email:${who.email.toLowerCase()}`;
}

/** What's wrong with a map, as values. */
export function mapProblems(x: unknown): string[] {
  const isObject = (o: unknown): o is Record<string, unknown> => typeof o === 'object' && o !== null && !Array.isArray(o);
  if (!isObject(x) || Object.keys(x).length !== 2 || x.v !== mapFormatVersion || !isObject(x.entries)) return [`not { v: ${mapFormatVersion}, entries }`];
  const out: string[] = [];
  const actors = new Set<string>();
  for (const [key, e] of Object.entries(x.entries)) {
    const account = /^github\.com:[1-9]\d*$/.test(key);
    const trailer = /^trailer:(?:email|name):./.test(key);
    if (!account && !trailer) out.push(`${key}: not github.com:<account id>, trailer:email:<email>, or trailer:name:<name>`);
    const fields = account ? ['actor', 'login', 'type'] : ['actor', 'name', 'email'];
    if (!isObject(e) || Object.keys(e).length !== 3 || !fields.every((f) => f in e)) {
      out.push(`${key}: not { ${fields.join(', ')} }`);
      continue;
    }
    if (typeof e.actor !== 'string' || !pseudonym.test(e.actor)) out.push(`${key}: actor is not act- and 12 hex digits`);
    else if (actors.has(e.actor)) out.push(`${key}: actor ${e.actor} is mapped twice`);
    else actors.add(e.actor);
    if (account && !(typeof e.login === 'string' && e.login !== '' && typeof e.type === 'string' && e.type !== '')) out.push(`${key}: login and type must be non-empty strings`);
    if (trailer && !(typeof e.name === 'string' && (e.email === null || typeof e.email === 'string'))) out.push(`${key}: name must be a string, and email a string or null`);
  }
  return out;
}

/** Reads the map, or the empty map when the file doesn't exist. Throws when it isn't a well-formed map. */
export function readIdentityMap(path: string): IdentityMap {
  if (!existsSync(path)) return emptyMap;
  const x = JSON.parse(readFileSync(path, 'utf8')) as unknown;
  const problems = mapProblems(x);
  if (problems.length > 0) throw new Error(`${path} is not a well-formed identity map:\n${problems.join('\n')}`);
  return x as IdentityMap;
}

/** Writes the map whole, through a temporary file and a rename, so a failed write leaves the old map. Keys are sorted. */
export function writeIdentityMap(path: string, map: IdentityMap): void {
  const problems = mapProblems(map);
  if (problems.length > 0) throw new Error(`refusing to write an identity map that isn't well formed:\n${problems.join('\n')}`);
  const sorted = { v: map.v, entries: Object.fromEntries(Object.keys(map.entries).sort().map((k) => [k, map.entries[k]!])) };
  const tmp = `${path}.tmp`;
  writeFileSync(tmp, `${JSON.stringify(sorted, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
  renameSync(tmp, path);
}

/** A run's resolver: `actorFor` gives the mapped pseudonym, or proposes a new random one. `seen` holds every identity it was asked for, as seen now. */
export type Resolver = { readonly actorFor: ActorFor; readonly seen: ReadonlyMap<string, MapEntry> };

/** 12 random hex digits, from Node's cryptographic source. */
export const randomHex12 = (): string => randomBytes(6).toString('hex');

export function resolver(map: IdentityMap, random: () => string = randomHex12): Resolver {
  const taken = new Set(Object.values(map.entries).map((e) => e.actor));
  const seen = new Map<string, MapEntry>();
  const actorFor: ActorFor = (who) => {
    const key = identityKey(who);
    let actor = seen.get(key)?.actor ?? map.entries[key]?.actor;
    while (actor === undefined) {
      const id = `act-${random()}`;
      if (!pseudonym.test(id)) throw new Error(`the random source gave ${JSON.stringify(id)}, not act- and 12 hex digits`);
      if (!taken.has(id)) actor = id;
    }
    taken.add(actor);
    seen.set(key, who.kind === 'account' ? { actor, login: who.login, type: who.type } : { actor, name: who.name, email: who.email });
    return actor;
  };
  return { actorFor, seen };
}

/**
 * The map after a run's append succeeded: each mapped identity the run saw, as last
 * seen, and each new one whose pseudonym is in `keep`. Others are dropped, so the map
 * holds no one the ledger doesn't name, except the roster.
 */
export function updatedMap(map: IdentityMap, seen: ReadonlyMap<string, MapEntry>, keep: ReadonlySet<string>): IdentityMap {
  const entries: Record<string, MapEntry> = { ...map.entries };
  for (const [key, e] of seen) if (key in entries || keep.has(e.actor)) entries[key] = e;
  return { v: 1, entries };
}

/**
 * Drops the actor items no other item in `input` names, and returns the pseudonyms
 * the rest name. Run on what a ledger doesn't record yet: an item it already records,
 * skipped, then can't bring a new pseudonym in.
 */
export function namedActorsOnly(input: CollectedInput): { input: CollectedInput; named: ReadonlySet<string> } {
  const named = new Set<string>();
  for (const step of input.steps) {
    if (step.kind === 'governance') continue;
    for (const item of step.found) {
      for (const f of actorFields[item.type]) {
        const actor = (item as unknown as Record<string, unknown>)[f];
        if (typeof actor === 'string') named.add(actor);
      }
    }
  }
  const steps = input.steps.map((step) => (step.kind === 'governance' ? step : { ...step, found: step.found.filter((i) => i.type !== 'actor' || named.has(i.id)) }));
  return { input: { ...input, steps }, named };
}
