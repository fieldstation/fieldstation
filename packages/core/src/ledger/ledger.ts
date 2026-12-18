// The ledger envelope from ADR 0003. Each kind's body is in entries.ts, and the
// format, independent of TypeScript, is docs/ledger-format.md. `authorization`
// and `sufficiency` were added by ADR 0003's 2026-10-13 amendment, `governance`
// and `link` by ADR 0006, `changed-paths` by ADR 0007's 2026-10-14 amendment, `policy-match` by
// ADR 0006's 2026-10-15 amendment, `claims-read` by ADR 0016.

export const entryKinds = [
  'opened',
  'governance',
  'collection',
  'actor',
  'participant',
  'revision',
  'changed-paths',
  'policy-match',
  'obligation',
  'link',
  'authorization',
  'evidence',
  'claim',
  'claims-read',
  'sufficiency',
  'assessment',
  'review',
  'snapshot-revised',
  'risk-accepted',
  'merge',
  'correction',
] as const;
export type EntryKind = (typeof entryKinds)[number];

export type LedgerEntry = {
  readonly v: 1;
  readonly seq: number;
  readonly prev: string | null;
  readonly hash: string;
  readonly tenant: string;
  readonly mode: 'shadow';
  readonly kind: EntryKind;
  readonly recordedAt: string;
  readonly recordedBy: string;
} & { readonly [field: string]: unknown };

export type Ledger = { readonly entries: readonly LedgerEntry[] };

/** What core needs from its caller, since it can't import `crypto` or read the clock (ADR 0002). */
export type LedgerDeps = {
  /** SHA-256 of a UTF-8 string, as lowercase hex. */
  readonly sha256Hex: (text: string) => string;
  /** The Pilotbook component and version that writes the entries. */
  readonly recordedBy: string;
};

/** The current format version. Writers always write it (ADR 0003, Versioning). */
export const formatVersion = 1;

/** ADR 0003, Time: the clock-skew tolerance, set by the format and recorded in each snapshot. */
export const skewToleranceSeconds = 300;
