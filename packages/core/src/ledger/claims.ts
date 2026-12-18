import { readCheckboxes, readClaimsTable, type CheckboxRead, type TableRead } from '../claims/read.ts';
import type { ClaimsPlace, GovernedClaims, SourceTime } from '../input/collected.ts';
import type { Writer } from './build.ts';
import type { EntryBodies, FoundIn, ItemEntryRef, TypedEntry } from './entries.ts';
import { canonicalize } from './jcs.ts';

// What claims in a governed place derive (ADR 0016), as policies derive matches.
// Each run that reads a place parses it with the governed grammar and checkboxes.
// When what it holds differs from the last read, the claims no longer there are
// retracted by a correction no one made, the new ones are recorded with IDs core
// derives, and a `claims-read` entry records the whole read. A claim is the same
// item while its position and hash (or its checkbox and state) are unchanged.
// Links and a declared revision resolve against what is recorded when the claim
// is, and never again. No text reaches the ledger: a row is its hash and position.

/** The prefix of the IDs of the claims, and their retractions, that core derives. An input item can't use it. */
export const derivedClaimPrefix = 'claim:';

const placeNames: { readonly [P in ClaimsPlace]: string } = { 'pr-body': 'the PR body' };

/** Why core retracts a claim it derived: the reason its correction records. */
export const retractionReason = (place: ClaimsPlace, changed: boolean): string => (changed ? `changed in ${placeNames[place]}` : `no longer a claim in ${placeNames[place]}`);

/** One place's text, parsed under the claims section in force, with each row's hash. */
export type PlaceParse = {
  readonly place: ClaimsPlace;
  readonly grammar: GovernedClaims['grammar'];
  readonly table: TableRead;
  readonly hashes: readonly string[];
  readonly checkboxes: readonly CheckboxRead[];
  /** What the read holds, to tell it from the place's last: everything but the claims it cites. */
  readonly key: string;
};

export function parsePlace(place: ClaimsPlace, text: string, governed: GovernedClaims, sha256Hex: (text: string) => string): PlaceParse {
  const table = readClaimsTable(text, governed.grammar);
  const hashes = table.kind === 'read' ? table.rows.map((r) => sha256Hex(r.text)) : [];
  const checkboxes = readCheckboxes(text, governed.checkboxes);
  return { place, grammar: governed.grammar, table, hashes, checkboxes, key: readKey(governed.grammar, tableBody(table, hashes, () => null), checkboxes) };
}

type ReadBody = EntryBodies['claims-read'];

function tableBody(table: TableRead, hashes: readonly string[], claimAt: (position: number) => ItemEntryRef | null): ReadBody['table'] {
  switch (table.kind) {
    case 'not-found':
      return { result: 'not-found' };
    case 'refused':
      return { result: 'refused', reason: table.reason };
    case 'read':
      return {
        result: 'read',
        rows: table.rows.map((r, i) => ({ position: r.position, hash: hashes[i]!, claim: r.kind === 'claim' ? claimAt(r.position) : null, refused: r.kind === 'refused' ? r.reason : null })),
      };
  }
}

function readKey(grammar: string, table: ReadBody['table'], checkboxes: readonly { readonly id: string; readonly state: string }[]): string {
  const rows = table.result === 'read' ? table.rows.map(({ claim: _, ...r }) => r) : null;
  return canonicalize({ grammar, table: { ...table, ...(rows === null ? {} : { rows }) }, checkboxes: checkboxes.map(({ id, state }) => ({ id, state })) });
}

/** A claim's identity in its place: a row by position and hash, a checkbox by ID and state. Its slot is where it sits. */
const identity = (s: NonNullable<EntryBodies['claim']['statement']>, value: string) =>
  s.kind === 'table-row' ? { slot: `row:${s.position}`, key: `row:${s.position}:${s.hash}` } : { slot: `box:${s.id}`, key: `box:${s.id}:${value}` };

/** The claims each place holds now, the number derived so far, and its last read. An append rebuilds it from the entries. */
export class ClaimTracker {
  private readonly places = new Map<ClaimsPlace, { live: Map<string, TypedEntry<'claim'>>; count: number; lastRead: string | null }>();

  private of(place: ClaimsPlace) {
    let p = this.places.get(place);
    if (p === undefined) this.places.set(place, (p = { live: new Map(), count: 0, lastRead: null }));
    return p;
  }

  /** Whether a parse holds anything the place's last read didn't. */
  changed(parse: PlaceParse): boolean {
    return this.of(parse.place).lastRead !== parse.key;
  }

  /** A derived claim recorded: from a run, or from the ledger when resuming. */
  claimRecorded(e: TypedEntry<'claim'>): void {
    if (e.statement === null) return;
    const p = this.of(e.where as ClaimsPlace);
    p.count++;
    p.live.set(identity(e.statement, e.value).key, e);
  }

  /** A retraction recorded, by any correction: the claim is no longer live. */
  retracted(id: string): void {
    for (const p of this.places.values()) for (const [key, e] of p.live) if (e.id === id) p.live.delete(key);
  }

  readRecorded(e: TypedEntry<'claims-read'>): void {
    this.of(e.place).lastRead = readKey(e.grammar, e.table, e.checkboxes);
  }

  live(place: ClaimsPlace): ReadonlyMap<string, TypedEntry<'claim'>> {
    return this.of(place).live;
  }

  nextId(place: ClaimsPlace): string {
    return `${derivedClaimPrefix}${place}:${this.of(place).count + 1}`;
  }
}

/** What resolution reads: the evidence and commits recorded so far, in recording order. */
export type Recorded = { readonly evidence: readonly TypedEntry<'evidence'>[]; readonly revisions: readonly TypedEntry<'revision'>[] };

/**
 * Records one changed read of a place (ADR 0016): retractions of the claims it no longer holds, then its new
 * claims, then the `claims-read` entry. Returns the claims and corrections, which are snapshot items.
 */
export function recordPlace(
  w: Writer,
  tracker: ClaimTracker,
  parse: PlaceParse,
  recorded: Recorded,
  recordedAt: string,
  foundIn: FoundIn,
): (TypedEntry<'claim'> | TypedEntry<'correction'>)[] {
  const { place, table, hashes } = parse;
  const at: SourceTime = { basis: 'pilotbook-seen', time: recordedAt };
  type Body = Omit<EntryBodies['claim'], 'id'>;
  const base = { obligation: null, actor: null, where: place, at, foundIn } as const;
  const desired: Body[] = [
    ...(table.kind === 'read'
      ? table.rows.flatMap((r, i): Body[] =>
          r.kind === 'claim'
            ? [
                {
                  ...base,
                  value: r.value,
                  statement: { kind: 'table-row', grammar: parse.grammar, position: r.position, hash: hashes[i]! },
                  declared: { basis: r.basis, revision: r.revision },
                  pointers: resolveLinks(r.urls, recorded.evidence),
                  revision: resolveRevision(r.revision, recorded.revisions),
                },
              ]
            : [],
        )
      : []),
    ...parse.checkboxes.flatMap((b): Body[] =>
      b.state === 'checked' || b.state === 'unchecked'
        ? [{ ...base, value: b.state === 'checked' ? 'reported-pass' : 'unaddressed', statement: { kind: 'checkbox', id: b.id }, declared: null, pointers: null, revision: null }]
        : [],
    ),
  ];
  const keyed = desired.map((body) => ({ body, ...identity(body.statement!, body.value) }));
  const keys = new Set(keyed.map((d) => d.key));
  const slots = new Set(keyed.map((d) => d.slot));

  const out: (TypedEntry<'claim'> | TypedEntry<'correction'>)[] = [];
  for (const [key, claim] of [...tracker.live(place)]) {
    if (keys.has(key)) continue;
    const changed = slots.has(identity(claim.statement!, claim.value).slot);
    const e = w.append('correction', recordedAt, { id: `${claim.id}:retracted`, corrects: itemRef(claim), action: 'retract', actor: null, reason: retractionReason(place, changed), at, foundIn });
    tracker.retracted(claim.id);
    out.push(e);
  }
  const live = tracker.live(place);
  for (const { body, key } of keyed) {
    if (live.has(key)) continue;
    const e = w.append('claim', recordedAt, { id: tracker.nextId(place), ...body });
    tracker.claimRecorded(e);
    out.push(e);
  }

  const claimOf = (slot: string) => [...live.values()].find((c) => identity(c.statement!, c.value).slot === slot);
  const read = w.append('claims-read', recordedAt, {
    place,
    grammar: parse.grammar,
    table: tableBody(table, hashes, (position) => refOf(claimOf(`row:${position}`))),
    checkboxes: parse.checkboxes.map((b) => ({ id: b.id, state: b.state, claim: b.state === 'checked' || b.state === 'unchecked' ? refOf(claimOf(`box:${b.id}`)) : null })),
    foundIn,
  });
  tracker.readRecorded(read);
  return out;
}

const itemRef = (e: { readonly id: string; readonly seq: number; readonly hash: string }): ItemEntryRef => ({ id: e.id, ref: { seq: e.seq, hash: e.hash } });
const refOf = (e: TypedEntry<'claim'> | undefined) => (e === undefined ? null : itemRef(e));

/** A link that names a GitHub Actions workflow run, whose jobs are its check runs. */
const workflowRun = /^https:\/\/github\.com\/[^/]+\/[^/]+\/actions\/runs\/\d+$/;

/**
 * Each link resolves to the recorded evidence whose locator it is, or, for a workflow run, to each recorded
 * check run that is one of its jobs (ADR 0016, Resolution). A link that resolves to nothing is counted, never evidence.
 */
function resolveLinks(urls: readonly string[], evidence: readonly TypedEntry<'evidence'>[]): NonNullable<EntryBodies['claim']['pointers']> {
  const found: TypedEntry<'evidence'>[] = [];
  let unresolved = 0;
  for (const url of urls) {
    const hits = evidence.filter((e) => e.locator === url || (workflowRun.test(url) && e.locator.startsWith(`${url}/job/`)));
    if (hits.length === 0) unresolved++;
    for (const e of hits) if (!found.includes(e)) found.push(e);
  }
  return { evidence: found.map(itemRef), unresolved };
}

/** A declared SHA, or a prefix of exactly one recorded commit, resolves to it. Anything else is `unknown`. */
function resolveRevision(declared: string, revisions: readonly TypedEntry<'revision'>[]): NonNullable<EntryBodies['claim']['revision']> {
  if (!/^[0-9a-f]{7,40}$/.test(declared)) return 'unknown';
  const hits = revisions.filter((r) => r.sha.startsWith(declared));
  return hits.length === 1 ? { sha: hits[0]!.sha, ref: { seq: hits[0]!.seq, hash: hits[0]!.hash } } : 'unknown';
}
