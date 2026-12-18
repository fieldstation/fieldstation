import type { Independence, Ref, TypedEntry } from './entries.ts';

// ADR 0003, Actors: an approver who is the PR author is not independent.
// Otherwise the approver is compared with every prompter that a governed source
// establishes; without one, independence is unknown. Independent needs every
// comparison to be possible: a PR author or a governed prompter with no account
// could be the approver, so either leaves independence unknown. The writer
// records this with each approval, from the participants recorded by then, and
// the flags use that value; the report shows the value from every participant in
// the ledger beside it when they differ (ADR 0006).

const ref = (e: { readonly seq: number; readonly hash: string }): Ref => ({ seq: e.seq, hash: e.hash });

/** The prompters a governed source establishes, in recording order, with or without an account (ADR 0003). */
export function establishedPrompters(participants: readonly TypedEntry<'participant'>[]): TypedEntry<'participant'>[] {
  return participants.filter((p) => p.role === 'prompter' && p.knownBy === 'governed-source');
}

/** `who` names the actor in the reasons: the approver by default, or e.g. the authorizer (ADR 0006). */
export function independenceOf(participants: readonly TypedEntry<'participant'>[], reviewer: string | null, who = 'approver'): Independence {
  const The = `The ${who}`;
  const author = participants.filter((p) => p.role === 'author' && p.knownBy === 'platform').at(-1);
  const prompters = establishedPrompters(participants);
  const claims = participants.filter((p) => p.knownBy === 'producer-claim');
  const authorRefs = author === undefined ? [] : [ref(author)];
  // The platform's word for the account is reviewer; ledgers written before ADR 0006 record this sentence.
  if (reviewer === null) return { value: 'unknown', why: `The platform reports no account for the ${who === 'approver' ? 'reviewer' : who}.`, support: [] };
  if (author !== undefined && author.actor === reviewer) return { value: 'not-independent', why: `${The} is the PR author.`, support: [ref(author)] };
  const named = prompters.filter((p) => p.actor === reviewer);
  if (named.length > 0) {
    const which = prompters.length === 1 ? 'the prompter' : 'one of the prompters';
    return { value: 'not-independent', why: `${The} is ${which}, as a governed source establishes.`, support: named.map(ref) };
  }
  if (prompters.length === 0) {
    return {
      value: 'unknown',
      why: author === undefined ? 'No PR author is recorded, and no governed source establishes a prompter.' : 'Not the PR author, and no governed source establishes a prompter.',
      support: [...authorRefs, ...claims.map(ref)],
    };
  }
  const nameless = prompters.filter((p) => p.actor === null);
  if (nameless.length > 0) {
    return {
      value: 'unknown',
      why: `Not the PR author or a prompter a governed source names, but a governed source establishes a prompter with no account (${nameless.map((p) => p.id).join(', ')}), who may be the ${who}.`,
      support: [...authorRefs, ...prompters.map(ref)],
    };
  }
  if (author === undefined || author.actor === null) {
    return {
      value: 'unknown',
      why: `Not a prompter a governed source establishes, but ${author === undefined ? 'no PR author is recorded' : 'the platform reports no account for the PR author'}, who may be the ${who}.`,
      support: [...authorRefs, ...prompters.map(ref)],
    };
  }
  return {
    value: 'independent',
    why: `${The} is neither the PR author nor ${prompters.length === 1 ? 'the prompter' : 'any of the prompters'} that a governed source establishes.`,
    support: [...authorRefs, ...prompters.map(ref)],
  };
}
