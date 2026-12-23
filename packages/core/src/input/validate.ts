import { SSH_EVIDENCE_NAMESPACE, SSH_JUDGMENT_NAMESPACE, validateOperatorAttestation } from '../attestation/signature.ts';
import { claimsGrammars } from '../claims/read.ts';
import { claims } from '../evidence/dimensions.ts';
import { utcSeconds } from '../time/utc.ts';
import { globProblem } from '../ledger/glob.ts';
import { derivedClaimPrefix } from '../ledger/claims.ts';
import { derivedIdPrefix, PolicyTracker, type PolicyList } from '../ledger/policy.ts';
import { COMMIT_VERIFICATION_REASON_RE, affectsKinds, claimsPlaces, runByValues, statusOutcome, statusStates, unreachedResults, type ClaimsPlace, type CollectedInput, type Policy, type StatusState } from './collected.ts';

// Checks the CLI's collected input before core builds a ledger from it. The input
// is untrusted data: this checks shapes and closed values, that every reference
// points at something recorded earlier, and the recording rules buildLedger
// relies on (ADR 0003, ADR 0005, ADR 0006). Problems are `path: message` strings.
// packages/cli/tests/fixture-shape.ts is a separate implementation of these
// rules for the fixtures; a cli test checks that the two agree.

export type InputCheck = { readonly ok: true; readonly input: CollectedInput } | { readonly ok: false; readonly problems: readonly string[] };

/** A criterion version as the validator tracks it. */
export type RecordedObligation = { readonly system: string; readonly key: string; readonly part: string; readonly contentHash: string; readonly isPart: boolean };

/**
 * What a ledger already records, for checking steps appended to it (ADR 0008). A
 * reference may point at an item recorded there, a recorded ID or step ID can't be
 * reused, and the new steps come after the last recorded one.
 */
export type RecordedBefore = {
  readonly ids: ReadonlySet<string>;
  readonly actors: ReadonlySet<string>;
  readonly obligations: ReadonlyMap<string, RecordedObligation>;
  /** Versions a later version replaced, and versions split into parts. */
  readonly superseded: ReadonlySet<string>;
  readonly split: ReadonlySet<string>;
  readonly evidence: ReadonlySet<string>;
  /** The commit each recorded check suite is on. */
  readonly suites: ReadonlyMap<string, string>;
  /** Ticket links, by `system key`. */
  readonly tickets: ReadonlyMap<string, readonly string[]>;
  readonly links: ReadonlySet<string>;
  readonly commits: ReadonlySet<string>;
  readonly approvals: ReadonlySet<string>;
  readonly stepIds: ReadonlySet<string>;
  /** A tracker holding what policies have derived so far, fresh on each call. */
  readonly policies: () => PolicyTracker;
  /** When the last recorded step ended: a UTC time. */
  readonly lastStepEnd: string;
  readonly merged: boolean;
};

const sha = /^[0-9a-f]{40}$/;
const hash64 = /^[0-9a-f]{64}$/;

const itemFields: Readonly<Record<string, readonly string[]>> = {
  actor: ['type', 'id', 'account', 'app'],
  participant: ['type', 'id', 'role', 'actor', 'source', 'detail', 'at'],
  commit: ['type', 'sha', 'tree', 'parents', 'at'],
  'changed-paths': ['type', 'id', 'revision', 'mergeBase', 'source', 'complete', 'paths', 'at'],
  obligation: ['type', 'id', 'source', 'text', 'link', 'supersedes', 'parent', 'splitBy', 'at'],
  link: ['type', 'id', 'subject', 'via', 'actor', 'at'],
  authorization: ['type', 'id', 'obligation', 'actor', 'via', 'contentHash', 'at'],
  claim: ['type', 'id', 'obligation', 'actor', 'value', 'where', 'at'],
  evidence: ['type', 'id', 'kind', 'name', 'outcome', 'asserts', 'run', 'producer', 'poster', 'locator', 'contentHash', 'at'],
  sufficiency: ['type', 'id', 'obligation', 'actor', 'value', 'scope', 'revision', 'reason', 'evidence', 'coversWholeCriterion', 'at'],
  review: ['type', 'id', 'reviewer', 'state', 'commit', 'dismisses', 'dismissedBy', 'at'],
  'risk-accepted': ['type', 'id', 'obligation', 'actor', 'scope', 'reason', 'at'],
  correction: ['type', 'id', 'corrects', 'action', 'actor', 'reason', 'at'],
  merge: ['type', 'id', 'by', 'headAtMerge', 'landed', 'method', 'relation', 'at'],
};

const itemOptionalFields: Readonly<Record<string, readonly string[]>> = {
  commit: ['verification'],
  evidence: ['attestation'],
  sufficiency: ['attestation'],
  'risk-accepted': ['attestation'],
};

/**
 * Human judgments come from operator actions through the CLI. So do splits of a
 * criterion (an obligation with a parent), links and authorizations an operator
 * makes, and the operator's own actor (ADR 0011); those types also come from
 * collection runs. Everything else comes only from runs.
 */
const operatorOnly: readonly string[] = ['sufficiency', 'risk-accepted', 'correction'];
const operatorAlso: readonly string[] = ['obligation', 'link', 'authorization', 'actor'];

/** The route an operator authorizes by. Only an operator action records it, and records no other (ADR 0011). */
const operatorRoute = 'operator';

class Problems {
  readonly list: string[] = [];
  add(path: string, message: string): void {
    this.list.push(`${path}: ${message}`);
  }
  object(v: unknown, path: string): Record<string, unknown> | null {
    if (typeof v === 'object' && v !== null && !Array.isArray(v)) return v as Record<string, unknown>;
    this.add(path, 'expected an object');
    return null;
  }
  array(v: unknown, path: string): unknown[] {
    if (Array.isArray(v)) return v;
    this.add(path, 'expected an array');
    return [];
  }
  string(v: unknown, path: string): string {
    if (typeof v !== 'string' || v.length === 0) {
      this.add(path, 'expected a non-empty string');
      return '';
    }
    return v;
  }
  nullableString(v: unknown, path: string): string | null {
    return v === null ? null : this.string(v, path);
  }
  /** A reason must say something: one that is empty or only whitespace isn't a reason (ADR 0006). */
  reason(v: unknown, path: string): void {
    const s = this.string(v, path);
    if (s !== '' && s.trim() === '') this.add(path, "a reason made only of whitespace isn't a reason");
  }
  sha(v: unknown, path: string): string {
    const s = this.string(v, path);
    if (s !== '' && !sha.test(s)) this.add(path, `"${s}" isn't a full 40-character SHA`);
    return s;
  }
  /** A path as the platform lists a changed file: relative to the repository root. */
  repoPath(v: unknown, path: string): string {
    if (typeof v !== 'string' || v === '' || v.startsWith('/')) {
      this.add(path, `${JSON.stringify(v) ?? String(v)} isn't a path relative to the repository root`);
      return '';
    }
    return v;
  }
  hash(v: unknown, path: string): void {
    const s = this.string(v, path);
    if (s !== '' && !hash64.test(s)) this.add(path, `"${s}" isn't a 64-character lowercase hex hash`);
  }
  utc(v: unknown, path: string): number | null {
    const s = this.string(v, path);
    const seconds = utcSeconds(s);
    if (s !== '' && seconds === null) this.add(path, `"${s}" isn't a UTC time (YYYY-MM-DDTHH:MM:SSZ)`);
    return seconds;
  }
  oneOf(v: unknown, values: readonly string[], path: string): string {
    if (typeof v !== 'string' || !values.includes(v)) {
      this.add(path, `${JSON.stringify(v) ?? String(v)} is not one of ${values.join(', ')}`);
      return '';
    }
    return v;
  }
  keys(o: Record<string, unknown>, required: readonly string[], path: string, optional: readonly string[] = []): void {
    for (const k of Object.keys(o)) if (!required.includes(k) && !optional.includes(k)) this.add(`${path}.${k}`, 'unexpected field');
    for (const k of required) if (!(k in o)) this.add(`${path}.${k}`, 'missing');
  }
}

/** The sources a collection run needed and couldn't read (ADR 0009). The collector sends only GET requests. */
function unreached(p: Problems, v: unknown, path: string): void {
  const requests = new Set<string>();
  p.array(v, path).forEach((u, i) => {
    const up = `${path}[${i}]`;
    const o = p.object(u, up);
    if (o === null) return;
    p.keys(o, ['request', 'result', 'status', 'affects'], up);
    const request = p.string(o.request, `${up}.request`);
    if (request !== '' && !/^GET \/\S*$/.test(request)) p.add(`${up}.request`, `${JSON.stringify(request)} isn't a GET request and its path: the collector sends nothing else`);
    if (requests.has(request)) p.add(`${up}.request`, `${request} is listed twice`);
    requests.add(request);
    p.oneOf(o.result, unreachedResults, `${up}.result`);
    if (o.status !== null && !(typeof o.status === 'number' && Number.isInteger(o.status) && o.status >= 100 && o.status <= 599)) p.add(`${up}.status`, 'expected an HTTP status (100 to 599) or null');
    const affects = p.object(o.affects, `${up}.affects`);
    if (affects === null) return;
    const kind = p.oneOf(affects.kind, affectsKinds, `${up}.affects.kind`);
    if (kind === '') return;
    const withSha = kind === 'evidence' || kind === 'changed-paths' || kind === 'commit';
    p.keys(affects, withSha ? ['kind', 'sha'] : ['kind'], `${up}.affects`);
    if (withSha) p.sha(affects.sha, `${up}.affects.sha`);
  });
}

function sourceTime(p: Problems, v: unknown, path: string): void {
  const o = p.object(v, path);
  if (o === null) return;
  const basis = p.oneOf(o.basis, ['platform-recorded', 'pilotbook-recorded', 'producer-reported', 'unknown'], `${path}.basis`);
  if (basis === 'unknown') {
    p.keys(o, ['basis'], path);
    return;
  }
  if (basis === 'platform-recorded') {
    p.keys(o, ['basis', 'clock', 'time'], path);
    p.oneOf(o.clock, ['github', 'jira'], `${path}.clock`);
  } else {
    p.keys(o, ['basis', 'time'], path);
  }
  p.utc(o.time, `${path}.time`);
}

/** What the steps after a set of governed inputs are checked against: its policies when well formed, and its claims places. */
type InForce = { readonly policies: readonly Policy[]; readonly places: readonly ClaimsPlace[] };

/** The governed inputs (ADR 0006), as the tenant's initial set or a governance change. */
function governance(p: Problems, v: unknown, path: string): InForce {
  const governed = p.object(v, path);
  if (governed === null) return { policies: [], places: [] };
  // ADR 0016: the claims section is optional, and a set without one reads no claims.
  p.keys(governed, ['version', 'approval', 'roster', 'aiApps', 'automationApps', 'prompterSources', 'authorizationRules', 'sufficiencyRules', 'policies', 'trustRules', 'ciConfig', ...('claims' in governed ? ['claims'] : [])], path);
  p.string(governed.version, `${path}.version`);
  p.oneOf(governed.approval, ['operator-supplied'], `${path}.approval`);
  const rostered = new Set<string>();
  p.array(governed.roster, `${path}.roster`).forEach((r, i) => {
    const rp = `${path}.roster[${i}]`;
    const o = p.object(r, rp);
    if (o === null) return;
    p.keys(o, ['actor', 'human', 'ai', 'roles'], rp);
    const actor = p.string(o.actor, `${rp}.actor`);
    if (rostered.has(actor)) p.add(`${rp}.actor`, `${actor} is on the roster twice`);
    rostered.add(actor);
    p.oneOf(o.human, ['yes', 'no'], `${rp}.human`);
    p.oneOf(o.ai, ['yes', 'no'], `${rp}.ai`);
    p.array(o.roles, `${rp}.roles`).forEach((x, j) => p.string(x, `${rp}.roles[${j}]`));
  });
  for (const k of ['aiApps', 'automationApps', 'prompterSources']) {
    p.array(governed[k], `${path}.${k}`).forEach((s, i) => p.string(s, `${path}.${k}[${i}]`));
  }
  const ruleIds = new Set<string>();
  p.array(governed.authorizationRules, `${path}.authorizationRules`).forEach((r, i) => {
    const rp = `${path}.authorizationRules[${i}]`;
    const o = p.object(r, rp);
    if (o === null) return;
    p.keys(o, ['id', 'via', 'role'], rp);
    const id = p.string(o.id, `${rp}.id`);
    if (ruleIds.has(id)) p.add(`${rp}.id`, `duplicate rule ${id}`);
    ruleIds.add(id);
    p.string(o.via, `${rp}.via`);
    p.nullableString(o.role, `${rp}.role`);
  });
  const sufficiencyIds = new Set<string>();
  p.array(governed.sufficiencyRules, `${path}.sufficiencyRules`).forEach((r, i) => {
    const rp = `${path}.sufficiencyRules[${i}]`;
    const o = p.object(r, rp);
    if (o === null) return;
    p.keys(o, ['id', 'role'], rp);
    const id = p.string(o.id, `${rp}.id`);
    if (sufficiencyIds.has(id)) p.add(`${rp}.id`, `duplicate rule ${id}`);
    sufficiencyIds.add(id);
    p.nullableString(o.role, `${rp}.role`);
  });
  const policyIds = new Set<string>();
  const before = p.list.length;
  p.array(governed.policies, `${path}.policies`).forEach((r, i) => {
    const rp = `${path}.policies[${i}]`;
    const o = p.object(r, rp);
    if (o === null) return;
    p.keys(o, ['id', 'version', 'selector', 'text'], rp);
    const id = p.string(o.id, `${rp}.id`);
    if (id !== '' && !/^[A-Za-z0-9._-]+$/.test(id)) p.add(`${rp}.id`, `${JSON.stringify(id)} has characters other than letters, digits, ".", "_", and "-"`);
    if (policyIds.has(id)) p.add(`${rp}.id`, `duplicate policy ${id}`);
    policyIds.add(id);
    p.string(o.version, `${rp}.version`);
    const selector = p.object(o.selector, `${rp}.selector`);
    if (selector !== null) {
      p.keys(selector, ['paths'], `${rp}.selector`);
      const globs = p.array(selector.paths, `${rp}.selector.paths`);
      if (Array.isArray(selector.paths) && globs.length === 0) p.add(`${rp}.selector.paths`, 'a selector needs at least one glob');
      globs.forEach((g, j) => {
        const problem = typeof g === 'string' ? globProblem(g) : 'expected a glob';
        if (problem !== null) p.add(`${rp}.selector.paths[${j}]`, `${JSON.stringify(g)}: ${problem}`);
      });
    }
    p.reason(o.text, `${rp}.text`);
  });
  const policies = p.list.length === before ? (governed.policies as readonly Policy[]) : [];
  const trustIds = new Set<string>();
  p.array(governed.trustRules, `${path}.trustRules`).forEach((r, i) => {
    const rp = `${path}.trustRules[${i}]`;
    const o = p.object(r, rp);
    if (o === null) return;
    p.keys(o, ['id', 'app', 'check', 'statement'], rp);
    const id = p.string(o.id, `${rp}.id`);
    if (trustIds.has(id)) p.add(`${rp}.id`, `duplicate rule ${id}`);
    trustIds.add(id);
    p.string(o.app, `${rp}.app`);
    p.string(o.check, `${rp}.check`);
    p.reason(o.statement, `${rp}.statement`);
  });
  const ciConfigIds = new Set<string>();
  p.array(governed.ciConfig, `${path}.ciConfig`).forEach((r, i) => {
    const rp = `${path}.ciConfig[${i}]`;
    const o = p.object(r, rp);
    if (o === null) return;
    p.keys(o, ['id', 'covers', 'paths'], rp);
    const id = p.string(o.id, `${rp}.id`);
    if (ciConfigIds.has(id)) p.add(`${rp}.id`, `duplicate entry ${id}`);
    ciConfigIds.add(id);
    const covers = p.object(o.covers, `${rp}.covers`);
    if (covers !== null) {
      const source = p.oneOf(covers.source, ['actions', 'status'], `${rp}.covers.source`);
      p.keys(covers, source === 'status' ? ['source', 'contextPrefix'] : ['source'], `${rp}.covers`);
      // An empty prefix would cover every status, whoever posts it: an entry names the CI it covers.
      if (source === 'status') p.string(covers.contextPrefix, `${rp}.covers.contextPrefix`);
    }
    const globs = p.array(o.paths, `${rp}.paths`);
    if (Array.isArray(o.paths) && globs.length === 0) p.add(`${rp}.paths`, 'an entry needs at least one glob');
    globs.forEach((g, j) => {
      const problem = typeof g === 'string' ? globProblem(g) : 'expected a glob';
      if (problem !== null) p.add(`${rp}.paths[${j}]`, `${JSON.stringify(g)}: ${problem}`);
    });
  });
  return { policies, places: 'claims' in governed ? governedClaims(p, governed.claims, `${path}.claims`) : [] };
}

/** The claims section (ADR 0016): where to read, which checkboxes count by their exact text, and the table's grammar. Returns its places. */
function governedClaims(p: Problems, v: unknown, path: string): readonly ClaimsPlace[] {
  const o = p.object(v, path);
  if (o === null) return [];
  p.keys(o, ['places', 'checkboxes', 'grammar'], path);
  const places: ClaimsPlace[] = [];
  p.array(o.places, `${path}.places`).forEach((x, i) => {
    const place = p.oneOf(x, claimsPlaces, `${path}.places[${i}]`) as ClaimsPlace | '';
    if (place === '') return;
    if (places.includes(place)) p.add(`${path}.places[${i}]`, `${place} is listed twice`);
    places.push(place);
  });
  const ids = new Set<string>();
  const texts = new Set<string>();
  p.array(o.checkboxes, `${path}.checkboxes`).forEach((x, i) => {
    const cp = `${path}.checkboxes[${i}]`;
    const box = p.object(x, cp);
    if (box === null) return;
    p.keys(box, ['id', 'text'], cp);
    const id = p.string(box.id, `${cp}.id`);
    if (id !== '' && !/^[A-Za-z0-9._-]+$/.test(id)) p.add(`${cp}.id`, `${JSON.stringify(id)} has characters other than letters, digits, ".", "_", and "-"`);
    if (ids.has(id)) p.add(`${cp}.id`, `duplicate checkbox ${id}`);
    ids.add(id);
    // A checkbox matches a list item's text, trimmed, exactly: a padded text would match nothing.
    const text = p.string(box.text, `${cp}.text`);
    if (text !== '' && text.trim() !== text) p.add(`${cp}.text`, 'a checkbox text must be trimmed, since it is matched against trimmed text');
    if (texts.has(text)) p.add(`${cp}.text`, 'two checkboxes have the same text, so neither could be told apart');
    texts.add(text);
  });
  p.oneOf(o.grammar, claimsGrammars, `${path}.grammar`);
  return places;
}

/**
 * An operator action is one person's act (ADR 0011). Every item names its operator, as `actor` or, for a part,
 * `splitBy`, and the one `actor` item it may record is the operator's own. A step with nothing but an actor
 * records no act.
 */
function oneActor(p: Problems, found: unknown, path: string): void {
  if (!Array.isArray(found)) return;
  const items = found.map((it, i) => ({ i, item: typeof it === 'object' && it !== null ? (it as Record<string, unknown>) : {} }));
  const named = items.filter(({ item }) => item.type !== 'actor').map(({ i, item }) => ({ i, field: item.type === 'obligation' ? 'splitBy' : 'actor', v: item.type === 'obligation' ? item.splitBy : item.actor }));
  for (const { i, field, v } of named) if (v === null) p.add(`${path}.found[${i}].${field}`, 'an operator action names its operator');
  const operators = [...new Set(named.flatMap(({ v }) => (typeof v === 'string' && v !== '' ? [v] : [])))];
  if (operators.length > 1) p.add(path, `an operator action is one person's act, but its items name ${operators.join(', ')}`);
  const actorItems = items.filter(({ item }) => item.type === 'actor');
  if (actorItems.length > 1) p.add(path, "an operator action records at most one actor, its operator's");
  for (const { i, item } of actorItems) {
    if (operators.length === 0) p.add(`${path}.found[${i}]`, 'an operator action with nothing but an actor records no act');
    else if (operators.length === 1 && item.id !== operators[0]) p.add(`${path}.found[${i}].id`, `an operator action records only its operator's actor, ${operators[0]}`);
  }
}

/**
 * Checks collected input. On success the value is returned typed; otherwise every
 * problem found. With `recorded`, the steps are checked as an append to a ledger
 * that records those items and steps (ADR 0008).
 */
export function validateCollectedInput(value: unknown, recorded?: RecordedBefore): InputCheck {
  const p = new Problems();
  const root = p.object(value, 'input');
  if (root === null) return { ok: false, problems: p.list };
  p.keys(root, ['change', 'tenant', 'steps'], 'input');

  const change = p.object(root.change, 'change');
  if (change !== null) {
    p.keys(change, ['host', 'owner', 'repo', 'number'], 'change');
    for (const k of ['host', 'owner', 'repo']) p.string(change[k], `change.${k}`);
    if (!Number.isSafeInteger(change.number) || (change.number as number) < 1) p.add('change.number', 'expected a positive integer');
  }

  const tenant = p.object(root.tenant, 'tenant');
  if (tenant !== null) {
    p.keys(tenant, ['id', 'governed'], 'tenant');
    p.string(tenant.id, 'tenant.id');
  }
  let inForce: InForce = tenant === null ? { policies: [], places: [] } : governance(p, tenant.governed, 'tenant.governed');

  // Items, in the order Pilotbook recorded them. A reference must point at something recorded earlier.
  const seen = {
    ids: new Set(recorded?.ids),
    actors: new Set(recorded?.actors),
    obligations: new Map<string, RecordedObligation>(recorded?.obligations),
    /** Obligation versions a later version replaced, and versions split into parts. */
    superseded: new Set(recorded?.superseded),
    split: new Set(recorded?.split),
    evidence: new Set(recorded?.evidence),
    suites: new Map(recorded?.suites),
    /** Ticket links, by `system key`. */
    tickets: new Map<string, readonly string[]>(recorded?.tickets),
    links: new Set(recorded?.links),
    commits: new Set(recorded?.commits),
    approvals: new Set(recorded?.approvals),
  };
  // What policies derive (ADR 0006): claims, links, and judgments may name a policy obligation once it exists.
  const tracker = recorded?.policies() ?? new PolicyTracker();
  const derive = (matches: ReturnType<PolicyTracker['listRecorded']>) => {
    for (const m of matches) {
      seen.ids.add(m.id);
      if (m.obligation === null) continue;
      seen.ids.add(m.obligation.id);
      seen.obligations.set(m.obligation.id, { system: 'policy', key: m.policy.id, part: 'text', contentHash: '', isPart: false });
      if (m.obligation.supersedes !== null) seen.superseded.add(m.obligation.supersedes);
    }
  };
  const stepIds = new Set(recorded?.stepIds);
  let lastEnd: number | null = recorded === undefined ? null : utcSeconds(recorded.lastStepEnd);
  let merged = recorded?.merged ?? false;

  p.array(root.steps, 'steps').forEach((s, si) => {
    const path = `steps[${si}]`;
    const step = p.object(s, path);
    if (step === null) return;
    const kind = p.oneOf(step.kind, ['collection', 'operator', 'governance'], `${path}.kind`);
    if (kind === '') return;
    p.keys(
      step,
      kind === 'collection' ? ['kind', 'id', 'start', 'end', 'head', 'found', 'unreached', ...('places' in step ? ['places'] : [])] : kind === 'operator' ? ['kind', 'id', 'at', 'runBy', 'found'] : ['kind', 'id', 'at', 'governed'],
      path,
    );
    const id = p.string(step.id, `${path}.id`);
    if (stepIds.has(id)) p.add(`${path}.id`, `duplicate step ${id}`);
    stepIds.add(id);
    const startText = kind === 'collection' ? step.start : step.at;
    const start = p.utc(startText, `${path}.${kind === 'collection' ? 'start' : 'at'}`);
    const end = kind === 'collection' ? p.utc(step.end, `${path}.end`) : start;
    if (start !== null && end !== null && start > end) p.add(path, 'starts after it ends');
    if (start !== null && lastEnd !== null && start < lastEnd) p.add(path, 'recorded before the previous step');
    if (end !== null) lastEnd = end;
    if (kind === 'governance') {
      const now = governance(p, step.governed, `${path}.governed`);
      derive(tracker.governanceChanged(inForce.policies, now.policies));
      inForce = now;
      return;
    }
    // ADR 0016: a run reads claims only in the places the claims section in force names, each once.
    if (kind === 'collection' && 'places' in step) {
      const read = new Set<string>();
      p.array(step.places, `${path}.places`).forEach((x, i) => {
        const rp = `${path}.places[${i}]`;
        const o = p.object(x, rp);
        if (o === null) return;
        p.keys(o, ['place', 'text'], rp);
        const place = p.oneOf(o.place, claimsPlaces, `${rp}.place`) as ClaimsPlace | '';
        if (place !== '' && !inForce.places.includes(place)) p.add(`${rp}.place`, `${place} isn't a place the governed claims section names`);
        if (read.has(place)) p.add(`${rp}.place`, `${place} is read twice`);
        read.add(place);
        // A place may be empty: a PR body can be.
        if (typeof o.text !== 'string') p.add(`${rp}.text`, 'expected a string');
      });
    }
    // ADR 0010: the head SHA the run read, or null when it couldn't read the PR. It needn't be a recorded commit.
    const head = kind === 'collection' && step.head !== null && 'head' in step ? p.sha(step.head, `${path}.head`) : null;
    if (kind === 'collection') unreached(p, step.unreached, `${path}.unreached`);

    p.array(step.found, `${path}.found`).forEach((it, ii) => {
      const ip = `${path}.found[${ii}]`;
      const item = p.object(it, ip);
      if (item === null) return;
      const type = p.oneOf(item.type, Object.keys(itemFields), `${ip}.type`);
      const fields = itemFields[type];
      if (fields === undefined) return;
      p.keys(item, fields, ip, itemOptionalFields[type] ?? []);
      if ('attestation' in item && (itemOptionalFields[type] ?? []).includes('attestation')) {
        const expectedNs = type === 'evidence' ? SSH_EVIDENCE_NAMESPACE : SSH_JUDGMENT_NAMESPACE;
        for (const msg of validateOperatorAttestation(item.attestation, `${ip}.attestation`, expectedNs)) {
          p.list.push(msg);
        }
        if (
          type === 'sufficiency' &&
          typeof item.attestation === 'object' &&
          item.attestation !== null &&
          typeof (item.attestation as { headSha?: unknown }).headSha === 'string' &&
          typeof item.revision === 'string' &&
          (item.attestation as { headSha: string }).headSha !== item.revision
        ) {
          p.add(`${ip}.attestation.headSha`, 'must match the judged revision SHA');
        }
      }
      if (kind === 'operator' && !operatorOnly.includes(type) && !operatorAlso.includes(type)) p.add(ip, `an operator action can't record a ${type}`);
      if (kind === 'collection' && operatorOnly.includes(type)) p.add(ip, `a ${type} comes from an operator action, not a collection run`);
      if ('at' in item) sourceTime(p, item.at, `${ip}.at`);
      const at = item.at as { basis?: unknown; time?: unknown; clock?: unknown } | undefined;
      // An actor item has no time of its own.
      if (kind === 'operator' && fields.includes('at') && (at?.basis !== 'pilotbook-recorded' || at.time !== startText)) {
        p.add(`${ip}.at`, `an operator action is pilotbook-recorded at the action's time (${String(startText)})`);
      }
      if (kind === 'collection' && at?.basis === 'pilotbook-recorded') p.add(`${ip}.at`, 'a collected item has a source time, not a pilotbook-recorded one');

      const actorRef = (k: string, nullable = false) => {
        const v = nullable ? p.nullableString(item[k], `${ip}.${k}`) : p.string(item[k], `${ip}.${k}`);
        if (v !== null && v !== '' && !seen.actors.has(v)) p.add(`${ip}.${k}`, `unknown actor ${v}`);
      };
      const obligationRef = (v: unknown, where: string) => {
        const o = p.string(v, where);
        if (o !== '' && !seen.obligations.has(o)) p.add(where, `unknown obligation ${o}`);
        return o;
      };
      const commitRef = (v: unknown, where: string) => {
        const c = p.sha(v, where);
        if (sha.test(c) && !seen.commits.has(c)) p.add(where, `commit ${c} isn't recorded on the PR`);
      };

      if (type === 'commit') {
        const c = p.sha(item.sha, `${ip}.sha`);
        p.sha(item.tree, `${ip}.tree`);
        p.array(item.parents, `${ip}.parents`).forEach((x, i) => p.sha(x, `${ip}.parents[${i}]`));
        if ('verification' in item) {
          const vp = `${ip}.verification`;
          const v = p.object(item.verification, vp);
          if (v !== null) {
            p.keys(v, ['verified', 'reason'], vp);
            if (typeof v.verified !== 'boolean' && v.verified !== 'unknown') {
              p.add(`${vp}.verified`, 'expected true, false, or "unknown"');
            }
            if (typeof v.reason !== 'string' || !COMMIT_VERIFICATION_REASON_RE.test(v.reason)) {
              p.add(`${vp}.reason`, 'expected a lowercase non-PII verification reason slug');
            } else if (v.verified === 'unknown' && v.reason !== 'unknown') {
              p.add(`${vp}.reason`, 'reason must be "unknown" when verified is "unknown"');
            }
          }
        }
        if (seen.commits.has(c)) p.add(`${ip}.sha`, `duplicate commit ${c}`);
        seen.commits.add(c);
        return;
      }
      const itemId = p.string(item.id, `${ip}.id`);
      if (seen.ids.has(itemId)) p.add(`${ip}.id`, `duplicate item ${itemId}`);
      if (itemId.startsWith(derivedIdPrefix)) p.add(`${ip}.id`, `${derivedIdPrefix} is the prefix of IDs core derives (ADR 0006, Policies)`);
      if (itemId.startsWith(derivedClaimPrefix)) p.add(`${ip}.id`, `${derivedClaimPrefix} is the prefix of IDs core derives (ADR 0016)`);

      switch (type) {
        case 'actor':
          p.oneOf(item.account, ['user', 'bot', 'unknown'], `${ip}.account`);
          if (item.account === 'bot') p.string(item.app, `${ip}.app`);
          else if (item.app !== null) p.add(`${ip}.app`, 'only a bot account has an app');
          seen.actors.add(itemId);
          break;
        case 'participant':
          p.oneOf(item.role, ['author', 'prompter', 'co-author'], `${ip}.role`);
          actorRef('actor', true);
          p.string(item.source, `${ip}.source`);
          p.string(item.detail, `${ip}.detail`);
          if (item.role === 'author' && item.source !== 'platform') p.add(`${ip}.source`, 'the PR author comes from the platform');
          break;
        case 'changed-paths': {
          const problemsBefore = p.list.length;
          commitRef(item.revision, `${ip}.revision`);
          p.sha(item.mergeBase, `${ip}.mergeBase`);
          p.oneOf(item.source, ['platform-api', 'git'], `${ip}.source`);
          if (typeof item.complete !== 'boolean') p.add(`${ip}.complete`, 'expected true or false');
          const listed = new Set<string>();
          p.array(item.paths, `${ip}.paths`).forEach((x, j) => {
            const at = `${ip}.paths[${j}]`;
            const entry = p.object(x, at);
            if (entry === null) return;
            p.keys(entry, ['path', 'previous'], at);
            const path = p.repoPath(entry.path, `${at}.path`);
            if ('previous' in entry && entry.previous !== null) p.repoPath(entry.previous, `${at}.previous`);
            if (path !== '' && listed.has(path)) p.add(`${at}.path`, `${path} is listed twice`);
            listed.add(path);
          });
          if (p.list.length === problemsBefore) {
            derive(tracker.listRecorded(item as unknown as PolicyList, inForce.policies));
          }
          break;
        }
        case 'obligation': {
          const src = p.object(item.source, `${ip}.source`);
          const source = { system: '', key: '', part: '', contentHash: '' };
          if (src !== null) {
            p.keys(src, ['system', 'key', 'part', 'contentHash'], `${ip}.source`);
            source.system = p.string(src.system, `${ip}.source.system`);
            source.key = p.string(src.key, `${ip}.source.key`);
            source.part = p.string(src.part, `${ip}.source.part`);
            p.hash(src.contentHash, `${ip}.source.contentHash`);
            source.contentHash = typeof src.contentHash === 'string' ? src.contentHash : '';
          }
          p.string(item.text, `${ip}.text`);
          const sameCriterion = (o: { system: string; key: string }) => o.system === source.system && o.key === source.key;
          if (item.parent !== null) {
            // A part of a split criterion: an operator action, applying through its parent (ADR 0006, Compound criteria).
            if (kind !== 'operator') p.add(`${ip}.parent`, 'a split is an operator action by a person, not a collection run');
            const parent = p.string(item.parent, `${ip}.parent`);
            const target = seen.obligations.get(parent);
            if (target === undefined) p.add(`${ip}.parent`, `unknown obligation ${parent}`);
            else {
              if (target.isPart) p.add(`${ip}.parent`, `${parent} is itself a part`);
              if (seen.superseded.has(parent)) p.add(`${ip}.parent`, `${parent} has been superseded; split its latest version`);
              if (!sameCriterion(target) || target.part === source.part) p.add(`${ip}.source`, `a part has its parent's system and key and a part name of its own`);
            }
            if (item.link !== null) p.add(`${ip}.link`, 'a part applies through its parent, so it has no link of its own');
            if (item.supersedes !== null) p.add(`${ip}.supersedes`, 'a part has no versions; split the new version again');
            // ADR 0011: who split it, the operator the step's other items name.
            actorRef('splitBy');
            if (target !== undefined) seen.split.add(parent);
          } else {
            if (kind === 'operator') p.add(ip, 'an operator action records an obligation only as a part of a split criterion');
            if (item.splitBy !== null) p.add(`${ip}.splitBy`, 'only a part of a split criterion has splitBy');
            const link = p.string(item.link, `${ip}.link`);
            if (link !== '' && !(seen.tickets.get(`${source.system} ${source.key}`) ?? []).includes(link)) {
              p.add(`${ip}.link`, `${link} isn't an earlier link to ${source.system} ${source.key}`);
            }
            if (item.supersedes !== null) {
              const prev = p.string(item.supersedes, `${ip}.supersedes`);
              const target = seen.obligations.get(prev);
              if (target === undefined || target.isPart) p.add(`${ip}.supersedes`, `no earlier criterion version ${prev}`);
              else {
                if (seen.superseded.has(prev)) p.add(`${ip}.supersedes`, `${prev} was already superseded`);
                if (!sameCriterion(target) || target.part !== source.part) p.add(`${ip}.supersedes`, `${prev} is a different criterion`);
                if (target.contentHash === source.contentHash) p.add(`${ip}.supersedes`, `the text hasn't changed since ${prev}, so this isn't a new version`);
                seen.superseded.add(prev);
              }
            }
          }
          seen.obligations.set(itemId, { ...source, isPart: item.parent !== null });
          break;
        }
        case 'link': {
          const subject = p.object(item.subject, `${ip}.subject`);
          const subjectKind = subject === null ? '' : p.oneOf(subject.kind, ['ticket', 'evidence'], `${ip}.subject.kind`);
          if (subject !== null && subjectKind === 'ticket') {
            p.keys(subject, ['kind', 'system', 'key'], `${ip}.subject`);
            const ticket = `${p.string(subject.system, `${ip}.subject.system`)} ${p.string(subject.key, `${ip}.subject.key`)}`;
            // Tickets are linked on the platform; an operator links evidence.
            if (kind === 'operator') p.add(`${ip}.subject`, "a ticket is linked on the platform, not by an operator action");
            seen.tickets.set(ticket, [...(seen.tickets.get(ticket) ?? []), itemId]);
          } else if (subject !== null && subjectKind === 'evidence') {
            p.keys(subject, ['kind', 'evidence', 'obligation'], `${ip}.subject`);
            const ev = p.string(subject.evidence, `${ip}.subject.evidence`);
            if (ev !== '' && !seen.evidence.has(ev)) p.add(`${ip}.subject.evidence`, `unknown evidence ${ev}`);
            obligationRef(subject.obligation, `${ip}.subject.obligation`);
          }
          p.string(item.via, `${ip}.via`);
          actorRef('actor', true);
          seen.links.add(itemId);
          break;
        }
        case 'authorization': {
          obligationRef(item.obligation, `${ip}.obligation`);
          actorRef('actor');
          const via = p.string(item.via, `${ip}.via`);
          if (kind === 'operator' && via !== '' && via !== operatorRoute) p.add(`${ip}.via`, `an operator action authorizes by the operator route, not ${via}`);
          if (kind === 'collection' && via === operatorRoute) p.add(`${ip}.via`, 'only an operator action authorizes by the operator route');
          p.hash(item.contentHash, `${ip}.contentHash`);
          break;
        }
        case 'claim':
          // A claim no obligation covers names none (ADR 0006).
          if (item.obligation !== null) obligationRef(item.obligation, `${ip}.obligation`);
          actorRef('actor');
          p.oneOf(item.value, claims, `${ip}.value`);
          p.string(item.where, `${ip}.where`);
          break;
        case 'evidence': {
          const evidenceKind = p.oneOf(item.kind, ['check-run', 'artifact', 'commit-status'], `${ip}.kind`);
          const name = p.string(item.name, `${ip}.name`);
          const outcome = p.oneOf(item.outcome, ['success', 'failure', 'other'], `${ip}.outcome`);
          p.string(item.asserts, `${ip}.asserts`);
          const run = p.object(item.run, `${ip}.run`);
          const source = run === null ? '' : p.oneOf(run.source, ['actions', 'app-check-run', 'status', 'evidence-bundle', 'none'], `${ip}.run.source`);
          if (run !== null) {
            p.keys(
              run,
              source === 'actions'
                ? ['source', 'event', 'sha', 'suite']
                : source === 'app-check-run'
                  ? ['source', 'sha', 'suite']
                  : source === 'status'
                    ? ['source', 'context', 'state', 'sha']
                    : source === 'evidence-bundle'
                      ? ['source', 'sha', 'buildState', 'prHeadServed', 'bundleSchema']
                      : ['source'],
              `${ip}.run`,
            );
            if (source === 'actions') p.nullableString(run.event, `${ip}.run.event`);
            // Evidence may run on a commit the PR never had (ADR 0003), and a poster may attach a status to any commit.
            const runSha =
              source === 'actions' || source === 'app-check-run' || source === 'status'
                ? p.sha(run.sha, `${ip}.run.sha`)
                : source === 'evidence-bundle' && run.sha !== null
                  ? p.sha(run.sha, `${ip}.run.sha`)
                  : '';
            if (source === 'evidence-bundle') {
              p.oneOf(run.buildState, ['known', 'changed', 'unverified'], `${ip}.run.buildState`);
              if (run.prHeadServed !== null && typeof run.prHeadServed !== 'boolean') {
                p.add(`${ip}.run.prHeadServed`, 'expected true, false, or null');
              }
              p.oneOf(run.bundleSchema, ['fieldstation-evidence/1'], `${ip}.run.bundleSchema`);
              if (
                outcome === 'success' &&
                (run.buildState !== 'known' || run.prHeadServed !== true || typeof run.sha !== 'string')
              ) {
                p.add(
                  `${ip}.outcome`,
                  'an evidence-bundle item cannot report success unless buildState is known, prHeadServed is true, and sha is set',
                );
              }
            }
            // A check suite belongs to one commit (ADR 0007, 2026-10-15 amendment, reruns).
            const suite = source === 'actions' || source === 'app-check-run' ? p.nullableString(run.suite, `${ip}.run.suite`) : null;
            if (suite !== null && suite !== '' && sha.test(runSha)) {
              const on = seen.suites.get(suite);
              if (on !== undefined && on !== runSha) p.add(`${ip}.run.suite`, `check suite ${suite} is on ${on}, so a check run in it can't be on ${runSha}`);
              else seen.suites.set(suite, runSha);
            }
          }
          // ADR 0007, 2026-10-15 amendment: a commit status's fields follow from its post, and nothing else is a commit status.
          const isStatus = source === 'status';
          const isBundle = source === 'evidence-bundle';
          if (isStatus && evidenceKind !== '' && evidenceKind !== 'commit-status') p.add(`${ip}.kind`, `evidence from a commit status is a commit-status, not ${evidenceKind}`);
          if (!isStatus && source !== '' && evidenceKind === 'commit-status') p.add(`${ip}.kind`, 'only a commit status is a commit-status');
          if (isBundle && evidenceKind !== '' && evidenceKind !== 'artifact') p.add(`${ip}.kind`, `evidence from an evidence-bundle is an artifact, not ${evidenceKind}`);
          let context = '';
          if (isStatus && run !== null) {
            context = p.string(run.context, `${ip}.run.context`);
            const state = p.oneOf(run.state, statusStates, `${ip}.run.state`) as StatusState | '';
            if (state !== '' && outcome !== '' && outcome !== statusOutcome[state]) p.add(`${ip}.outcome`, `the ${state} state gives ${statusOutcome[state]}, not ${outcome}`);
            if (context !== '' && name !== context) p.add(`${ip}.name`, `a commit status is named by its context, ${JSON.stringify(context)}`);
          }
          const producer = p.object(item.producer, `${ip}.producer`);
          if (producer !== null) {
            p.keys(producer, ['identifiedBy', 'name', 'runner'], `${ip}.producer`);
            const identifiedBy = p.oneOf(producer.identifiedBy, ['platform', 'uploader', 'unknown'], `${ip}.producer.identifiedBy`);
            const producerName = p.string(producer.name, `${ip}.producer.name`);
            const runner = p.oneOf(producer.runner, ['repo-workflow', 'external', 'unknown'], `${ip}.producer.runner`);
            // A GitHub Actions run is a repo workflow, including one the repository doesn't define, until a collector can tell them apart (ADR 0007).
            if (run !== null && run.source === 'actions' && runner !== '' && runner !== 'repo-workflow') {
              p.add(`${ip}.producer.runner`, `a GitHub Actions run's runner is repo-workflow, not ${runner}`);
            }
            // The platform identifies the account that posted a status, not what produced it, and nothing in it says what ran it.
            if (isStatus) {
              if (identifiedBy !== '' && identifiedBy !== 'uploader') p.add(`${ip}.producer.identifiedBy`, `a commit status's producer is identified by its uploader, not ${identifiedBy}`);
              if (context !== '' && producerName !== context) p.add(`${ip}.producer.name`, `a commit status's producer is named by its context, ${JSON.stringify(context)}`);
              if (runner !== '' && runner !== 'unknown') p.add(`${ip}.producer.runner`, `a commit status's runner is unknown, not ${runner}`);
            }
            // Local evidence bundles stay claimed (uploader-identified), never self-promoting to platform-established.
            if (isBundle && identifiedBy !== '' && identifiedBy !== 'uploader') {
              p.add(`${ip}.producer.identifiedBy`, `a local evidence bundle's producer is identified by its uploader, not ${identifiedBy}`);
            }
          }
          if ('poster' in item) {
            actorRef('poster', true);
            if (!isStatus && source !== '' && item.poster !== null) p.add(`${ip}.poster`, 'only a commit status has a poster');
          }
          p.string(item.locator, `${ip}.locator`);
          p.hash(item.contentHash, `${ip}.contentHash`);
          seen.evidence.add(itemId);
          break;
        }
        case 'sufficiency':
          obligationRef(item.obligation, `${ip}.obligation`);
          actorRef('actor');
          p.oneOf(item.value, ['human-confirmed-in-scope', 'needs-review', 'insufficient'], `${ip}.value`);
          p.string(item.scope, `${ip}.scope`);
          commitRef(item.revision, `${ip}.revision`);
          p.reason(item.reason, `${ip}.reason`);
          {
            // The evidence judged (ADR 0007). An empty list is recorded; the confirmation then counts for nothing.
            const named = new Set<string>();
            p.array(item.evidence, `${ip}.evidence`).forEach((x, j) => {
              const ev = p.string(x, `${ip}.evidence[${j}]`);
              if (ev !== '' && !seen.evidence.has(ev)) p.add(`${ip}.evidence[${j}]`, `unknown evidence ${ev}`);
              if (named.has(ev)) p.add(`${ip}.evidence[${j}]`, `${ev} is named twice`);
              named.add(ev);
            });
          }
          if (typeof item.coversWholeCriterion !== 'boolean') p.add(`${ip}.coversWholeCriterion`, 'expected true or false');
          break;
        case 'review': {
          actorRef('reviewer', true);
          const state = p.oneOf(item.state, ['approved', 'changes-requested', 'commented', 'dismissed'], `${ip}.state`);
          // Replacement is ordered by source time, so reviews need GitHub's clock (ADR 0005).
          if (at?.basis !== 'platform-recorded' || at.clock !== 'github') p.add(`${ip}.at`, "a review is platform-recorded on GitHub's clock");
          if (state === 'dismissed') {
            if (item.commit !== null) p.add(`${ip}.commit`, 'a dismissal has no commit');
            const target = p.string(item.dismisses, `${ip}.dismisses`);
            if (!seen.approvals.has(target)) p.add(`${ip}.dismisses`, `no earlier approval ${target}`);
            actorRef('dismissedBy');
          } else {
            commitRef(item.commit, `${ip}.commit`);
            if (item.dismisses !== null || item.dismissedBy !== null) p.add(ip, 'only a dismissal has dismisses and dismissedBy');
          }
          if (state === 'approved') seen.approvals.add(itemId);
          break;
        }
        case 'risk-accepted':
          obligationRef(item.obligation, `${ip}.obligation`);
          actorRef('actor');
          p.string(item.scope, `${ip}.scope`);
          p.reason(item.reason, `${ip}.reason`);
          break;
        case 'correction': {
          const target = p.string(item.corrects, `${ip}.corrects`);
          if (target === itemId || !seen.ids.has(target)) p.add(`${ip}.corrects`, `no earlier item ${target}`);
          p.oneOf(item.action, ['retract'], `${ip}.action`);
          actorRef('actor');
          p.reason(item.reason, `${ip}.reason`);
          break;
        }
        case 'merge':
          // Anything may be recorded after the merge, marked as such in the report (ADR 0008). A PR merges once.
          if (merged) p.add(ip, 'a second merge: a PR merges once (ADR 0008)');
          actorRef('by');
          commitRef(item.headAtMerge, `${ip}.headAtMerge`);
          if (kind === 'collection' && 'head' in step && item.headAtMerge !== head) p.add(`${path}.head`, 'a run that finds the merge reads the head merged (ADR 0010)');
          p.sha(item.landed, `${ip}.landed`);
          p.oneOf(item.method, ['fast-forward', 'merge', 'squash', 'rebase', 'unknown'], `${ip}.method`);
          p.oneOf(item.relation, ['same-commit', 'patch-equivalent-established', 'differs-established', 'unknown'], `${ip}.relation`);
          if ((item.relation === 'same-commit') !== (item.headAtMerge === item.landed)) {
            p.add(`${ip}.relation`, 'same-commit exactly when the landed commit is the head at merge');
          }
          merged = true;
          break;
      }
      seen.ids.add(itemId);
    });
    if (kind === 'operator') {
      oneActor(p, step.found, path);
      // ADR 0011, 2026-10-20 amendment: the operator declares who ran the command, and only a person splits a criterion (ADR 0006).
      const runBy = p.oneOf(step.runBy, runByValues, `${path}.runBy`);
      const splits = Array.isArray(step.found) && step.found.some((it) => typeof it === 'object' && it !== null && it.type === 'obligation' && it.parent !== null);
      if (runBy === 'agent' && splits) p.add(`${path}.runBy`, 'only a person splits a criterion, so a step that records a part is declared person, not agent');
    }
  });
  return p.list.length === 0 ? { ok: true, input: value as CollectedInput } : { ok: false, problems: p.list };
}
