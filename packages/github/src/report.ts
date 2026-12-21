// Rendering a stored ledger into the auditor report (once merged), the handoff
// brief (default for open PRs, naming people by login from the identity map),
// or the full handoff report (pseudonyms).

import {
  auditorReport,
  handoffBrief,
  handoffReport,
  renderAuditorReport,
  renderHandoffBrief,
  renderHandoffReport,
  type BriefName,
  type BriefNames,
  type Ledger,
  type LedgerError,
  type TypedEntry,
} from '@fieldstationsh/core';

import type { RunRecord } from './collection-log.ts';
import { readIdentityMap, type IdentityMap } from './identity-map.ts';

export type Rendered = { readonly kind: 'auditor' | 'handoff'; readonly markdown: string };

const typed = (ledger: Ledger) => ledger.entries as unknown as readonly TypedEntry[];
const message = (e: unknown): string => (e instanceof Error ? e.message : String(e));

/**
 * How a ledger with no merge is shown: the brief, with the names `names` gives,
 * or with `full` the handoff report. `names` is called only for the brief, so
 * the full report and the auditor report never read the identity map.
 */
export type View = { readonly full: boolean; readonly names: () => BriefNames };

/** The brief with pseudonyms, when no identity map is available. */
export const pseudonyms: View = { full: false, names: () => new Map() };

/** The report the ledger gets, rendered. Throws core's reason when it refuses one. */
export function renderReport(ledger: Ledger & { readonly errors?: readonly LedgerError[] }, view: View = pseudonyms): Rendered {
  if (typed(ledger).some((e) => e.kind === 'merge')) return { kind: 'auditor', markdown: renderAuditorReport(auditorReport(ledger)) };
  const handoff = handoffReport(ledger);
  return { kind: 'handoff', markdown: view.full ? renderHandoffReport(handoff) : renderHandoffBrief(handoffBrief(handoff), view.names()) };
}

/**
 * Each pseudonym the ledger records an actor for, by the login the identity map holds
 * for it. Every pseudonym a ledger names was in the map when it was written, so one
 * the map doesn't hold was erased. A commit trailer has no login, so its pseudonym stands.
 */
export function briefNames(ledger: Ledger, map: IdentityMap): BriefNames {
  const held = new Map(Object.values(map.entries).map((e) => [e.actor, e]));
  const names = new Map<string, BriefName>();
  for (const e of typed(ledger)) {
    if (e.kind !== 'actor' || names.has(e.id)) continue;
    const m = held.get(e.id);
    if (m === undefined) names.set(e.id, 'erased');
    else if ('login' in m) names.set(e.id, { login: m.login });
  }
  return names;
}

/** The view a tenant's ledger gets. A map that can't be read gives no names, so no one reads as erased, and `note` says why. */
export function tenantView(mapPath: string, ledger: Ledger, full: boolean, note: (text: string) => void): View {
  return {
    full,
    names: () => {
      try {
        return briefNames(ledger, readIdentityMap(mapPath));
      } catch (e) {
        note(`${mapPath} can't be read, so the brief names people by pseudonym and none as erased: ${message(e)}`);
        return new Map();
      }
    },
  };
}

/** Whether the latest run found the PR merged and couldn't read what the merge is built from: a later run records it. */
export function awaitsMerge(ledger: Ledger & { readonly errors: readonly LedgerError[] }): boolean {
  const latest = typed(ledger).findLast((e): e is TypedEntry<'collection'> => e.kind === 'collection');
  return ledger.errors.length === 0 && !typed(ledger).some((e) => e.kind === 'merge') && latest !== undefined && latest.unreached.some((u) => u.affects.kind === 'merge');
}

const fromLog = 'From the collection log, not the ledger:';
const entries = (n: number) => `${n} entr${n === 1 ? 'y' : 'ies'}`;

/** The line after the brief or the handoff report: the PR's latest logged run, or that none is logged. */
export function logLine(latest: Pick<RunRecord, 'run' | 'ledger'> | null): string {
  if (latest === null) return `${fromLog} no run for this PR is logged.`;
  const { run, ledger } = latest;
  const did =
    ledger.outcome === 'created'
      ? `created the ledger, writing ${entries(ledger.entries)}`
      : ledger.outcome === 'appended'
        ? `found something new, appending ${entries(ledger.entries)} to the ledger`
        : ledger.outcome === 'nothing-new'
          ? 'found nothing new to record'
          : `was refused, so it recorded nothing: ${(ledger.reason ?? 'no reason logged').replace(/\.$/, '')}`;
  return `${fromLog} the latest run for this PR, ${run.id}, ran from ${run.start} to ${run.end} and ${did}.`;
}
