// The governed file the operator passes with --governed: the tenant's Governance
// JSON, with roster entries naming GitHub accounts by login. Each login resolves
// to its account (`GET /users/{login}`) and then to a pseudonym through the
// identity map, so the ledger holds only pseudonyms. A login that doesn't resolve
// stops the run: a roster resolved in part would change the governed set silently.

import { readFileSync } from 'node:fs';

import { validateCollectedInput, type Governance } from '@fieldstationsh/core';

import { userLookup, type Source } from './collection-log.ts';
import { containsPersonalData, containsSecret } from './config.ts';
import { resultOf, type ActorFor, type GitHubResponse } from './github-mapping.ts';

/** A GitHub login: letters, digits, and hyphens, up to 39, or an app's bot account (`name[bot]`). */
const loginPattern = /^[A-Za-z0-9][A-Za-z0-9-]{0,38}(?:\[bot\])?$/;

/** The governed inputs used without --governed: the empty set, so facts that need them stay unknown. */
export const noGovernedInputs: Governance = {
  version: 'none',
  approval: 'operator-supplied',
  roster: [],
  aiApps: [],
  automationApps: [],
  prompterSources: [],
  authorizationRules: [],
  sufficiencyRules: [],
  policies: [],
  trustRules: [],
  ciConfig: [],
};

/** Validates governed inputs (its roster still naming logins). Throws when invalid. */
export function validateGovernedInputs(governed: unknown, label = 'governed inputs'): Governance {
  const checked = validateCollectedInput({ change: { host: 'github.com', owner: 'o', repo: 'r', number: 1 }, tenant: { id: 't', governed }, steps: [] });
  const problems = checked.ok ? [] : checked.problems.map((p) => p.replace(/^tenant\.governed\.?/, ''));
  // Core's problems already cover a roster that isn't well formed; only its string actors are checked as logins.
  const obj = (typeof governed === 'object' && governed !== null && !Array.isArray(governed)) ? (governed as Record<string, unknown>) : null;
  const roster = obj?.roster;
  for (const [i, r] of (Array.isArray(roster) ? roster : []).entries()) {
    const actor = (r as { actor?: unknown } | null)?.actor;
    if (typeof actor === 'string' && !loginPattern.test(actor)) problems.push(`roster[${i}].actor ${JSON.stringify(actor)} is not a GitHub login`);
  }
  // Scan non-roster text fields that reach immutable ledgers for secrets and @-mentions/emails.
  const checkField = (value: unknown, fieldPath: string, allowAt = false): void => {
    if (typeof value !== 'string') return;
    if (containsSecret(value) || (!allowAt && containsPersonalData(value))) {
      problems.push(`${fieldPath}: must not contain ${allowAt ? 'secrets' : 'secrets, @-mentions, or emails'}`);
    }
  };
  if (obj !== null) {
    checkField(obj.version, 'version');
    if (Array.isArray(obj.policies)) {
      obj.policies.forEach((p, i) => {
        const rec = (typeof p === 'object' && p !== null ? p : null) as Record<string, unknown> | null;
        if (rec === null) return;
        checkField(rec.id, `policies[${i}].id`);
        checkField(rec.version, `policies[${i}].version`);
        checkField(rec.text, `policies[${i}].text`);
        const selector = (typeof rec.selector === 'object' && rec.selector !== null ? rec.selector : null) as { paths?: unknown } | null;
        if (Array.isArray(selector?.paths)) {
          selector.paths.forEach((glob, j) => checkField(glob, `policies[${i}].selector.paths[${j}]`, true));
        }
      });
    }
    if (Array.isArray(obj.trustRules)) {
      obj.trustRules.forEach((r, i) => {
        const rec = (typeof r === 'object' && r !== null ? r : null) as Record<string, unknown> | null;
        if (rec === null) return;
        checkField(rec.id, `trustRules[${i}].id`);
        checkField(rec.statement, `trustRules[${i}].statement`);
      });
    }
    if (Array.isArray(obj.ciConfig)) {
      obj.ciConfig.forEach((c, i) => {
        const rec = (typeof c === 'object' && c !== null ? c : null) as Record<string, unknown> | null;
        if (rec === null) return;
        checkField(rec.id, `ciConfig[${i}].id`);
        const covers = (typeof rec.covers === 'object' && rec.covers !== null ? rec.covers : null) as { contextPrefix?: unknown } | null;
        checkField(covers?.contextPrefix, `ciConfig[${i}].covers.contextPrefix`);
        if (Array.isArray(rec.paths)) {
          rec.paths.forEach((glob, j) => checkField(glob, `ciConfig[${i}].paths[${j}]`, true));
        }
      });
    }
    if (Array.isArray(obj.authorizationRules)) {
      obj.authorizationRules.forEach((r, i) => checkField((r as { id?: unknown } | null)?.id, `authorizationRules[${i}].id`));
    }
    if (Array.isArray(obj.sufficiencyRules)) {
      obj.sufficiencyRules.forEach((r, i) => checkField((r as { id?: unknown } | null)?.id, `sufficiencyRules[${i}].id`));
    }
  }
  if (problems.length > 0) throw new Error(`${label} is not a governed file:\n${problems.join('\n')}`);
  return governed as Governance;
}

/** Reads a governed file, its roster still naming logins. Throws when it isn't well-formed governed inputs. */
export function readGovernedFile(path: string): Governance {
  const governed = JSON.parse(readFileSync(path, 'utf8')) as unknown;
  return validateGovernedInputs(governed, path);
}

/** The request that looks up each login on the roster, by login. */
export function rosterLookups(governed: Governance): Map<string, string> {
  return new Map(governed.roster.map((r) => [r.actor, `GET /users/${encodeURIComponent(r.actor)}`]));
}

/**
 * The governed inputs with each roster login replaced by its account's pseudonym, the
 * log's record of each lookup (with the login left out), and what stops the run. A
 * problem names a roster entry by position, never by login, since the log keeps it.
 */
export function resolveRoster(governed: Governance, responses: ReadonlyMap<string, GitHubResponse>, actorFor: ActorFor): { governed: Governance; sources: Source[]; problems: string[] } {
  const sources: Source[] = [];
  const problems: string[] = [];
  const pseudonyms = new Map<string, string | null>();
  for (const [login, request] of rosterLookups(governed)) {
    const r = responses.get(request);
    if (r === undefined) throw new Error(`no response to the lookup of roster login ${login}`);
    const source = lookupSource(r, actorFor);
    pseudonyms.set(login, source.actor);
    sources.push(source);
  }
  const first = new Map<string, number>();
  const roster = governed.roster.map((r, i) => {
    const actor = pseudonyms.get(r.actor)!;
    if (actor === null) problems.push(`roster entry ${i + 1} doesn't resolve to a GitHub account`);
    else if (first.has(actor)) problems.push(`roster entries ${first.get(actor)! + 1} and ${i + 1} are the same GitHub account`);
    else first.set(actor, i);
    return { ...r, actor: actor ?? r.actor };
  });
  return { governed: { ...governed, roster }, sources, problems };
}

/** The log's record of one roster lookup, with the account's pseudonym when it resolves. */
export function lookupSource(r: GitHubResponse, actorFor: ActorFor): Source {
  const u = r.body as { id?: unknown; login?: unknown; type?: unknown } | null;
  const ok = r.status !== null && r.status >= 200 && r.status <= 299;
  const account = ok && typeof u === 'object' && u !== null && Number.isSafeInteger(u.id) && typeof u.login === 'string' && typeof u.type === 'string';
  const actor = account ? actorFor({ kind: 'account', id: u.id as number, login: u.login as string, type: u.type as string }) : null;
  // A 2xx that isn't an account was read but resolves nothing, so it's an error, like a failed lookup.
  return { request: userLookup, result: account ? 'ok' : ok ? 'error' : resultOf(r.status), status: r.status, actor };
}
