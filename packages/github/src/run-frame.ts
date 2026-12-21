// What a collection run and an operator action share: the checks before any
// request is sent, and how a stop is logged. Each stops with a reason written
// here, which the log keeps; the error's own message can name people, so it goes
// only to the operator.

import { existsSync } from 'node:fs';

import { canonicalize, type ChangeId, type Governance, type LedgerEntry, type ReadResult, type TypedEntry } from '@fieldstationsh/core';

import { deletionOf, headsNotInLedger, logEntryId, userLookup, type LogEntry } from './collection-log.ts';
import { RateLimited } from './github-request.ts';
import { noGovernedInputs, readGovernedFile, validateGovernedInputs } from './governed-file.ts';
import { sha256Hex } from './hash.ts';
import { readIdentityMap, type IdentityMap } from './identity-map.ts';
import { readLedgerFile } from './ledger-file.ts';
import { governanceSectionHashes } from './new-steps.ts';
import { ledgerPath, type TenantDir } from './tenant.ts';

/** Stops a run or action before the ledger's write. `logged` goes to the log, and holds no personal data. */
export class Stop extends Error {
  readonly logged: string;
  constructor(logged: string, detail: string = logged) {
    super(detail);
    this.logged = logged;
  }
}

export const message = (e: unknown): string => (e instanceof Error ? e.message : String(e));
export const isOk = (status: number | null) => status !== null && status >= 200 && status <= 299;

/** What the log says about why a run or action stopped. */
export function loggedReason(e: unknown): string {
  if (e instanceof Stop) return e.logged;
  if (e instanceof RateLimited) return `GitHub's rate limit stopped the run at ${e.request.startsWith('GET /users/') ? userLookup : e.request} (HTTP ${e.status})`;
  if (e instanceof Error && e.message.startsWith('unexpected GitHub response shape')) return 'a GitHub response had an unexpected shape';
  return 'the run stopped on an error, shown to the operator and not logged, since it may name people';
}

/** Whether a governance entry pins exactly these governed inputs (including optional `claims`). */
export function pins(entry: TypedEntry<'governance'>, governed: Governance): boolean {
  const sections = governanceSectionHashes(governed, sha256Hex);
  return entry.version === governed.version && entry.approval === governed.approval && canonicalize(sections) === canonicalize(entry.sections);
}

export const inForce = (entries: readonly LedgerEntry[]) => (entries as unknown as readonly TypedEntry[]).filter((e): e is TypedEntry<'governance'> => e.kind === 'governance').at(-1)!;
export const headOf = (entries: readonly LedgerEntry[]) => {
  const last = entries.at(-1);
  return last === undefined ? null : { seq: last.seq, hash: last.hash };
};

/** The PR's ledger file and what it reads as, or null when there's none yet. */
export function readPrLedger(change: ChangeId, tenant: TenantDir): { path: string; read: ReadResult | null } {
  const path = ledgerPath(tenant, change);
  return { path, read: existsSync(path) ? readLedgerFile(path) : null };
}

/** A PR whose ledger the log records as deleted stays deleted: no run or action starts a new one. Throws Stop. */
export function refuseDeleted(change: ChangeId, log: readonly LogEntry[]): void {
  const d = deletionOf(log, change);
  if (d !== undefined) throw new Stop(`the PR's ledger was deleted by ${d.action.id} at ${d.action.at} (${d.reason}), and a deleted PR isn't collected or acted on again`);
}

/**
 * The checks before any request, in order: the PR's ledger wasn't deleted; the PR's ledger, if there is one, reads without errors and holds every
 * head the log pinned for it; the identity map is well formed; and the governed file, if given, is well formed. With
 * no file, a ledger with governed inputs in force stops the run. Throws Stop. The roster still names logins.
 */
export function beforeRequests(
  change: ChangeId,
  ledger: { path: string; read: ReadResult | null },
  tenant: TenantDir,
  governedInput: string | Governance | undefined,
  log: readonly LogEntry[],
): { map: IdentityMap; governed: Governance } {
  refuseDeleted(change, log);
  const { path, read } = ledger;
  if (read !== null && read.errors.length > 0) throw new Stop('the ledger has read errors', `${path} reports ${read.errors.length} read error(s), the first at line ${read.errors[0]!.line} (${read.errors[0]!.kind})`);
  const cut = headsNotInLedger(log, change, read?.entries ?? []);
  if (cut.length > 0) {
    const e = cut[0]!;
    throw new Stop(`the ledger doesn't hold entry ${e.ledger.head!.seq} as ${e.kind} ${logEntryId(e)} left it: it was cut or changed since`);
  }
  let map;
  try {
    map = readIdentityMap(tenant.identityMap);
  } catch (e) {
    throw new Stop("the identity map isn't well formed", message(e));
  }
  let governed = noGovernedInputs;
  if (governedInput !== undefined) {
    try {
      governed = typeof governedInput === 'string' ? readGovernedFile(governedInput) : validateGovernedInputs(governedInput);
    } catch (e) {
      throw new Stop("the governed file isn't well-formed governed inputs", message(e));
    }
  } else if (read !== null && !pins(inForce(read.entries), noGovernedInputs)) {
    throw new Stop(`the ledger has governed inputs in force (${inForce(read.entries).version}), and the run was given none: pass --governed or --config`);
  }
  return { map, governed };
}
