// Ledger files on disk. Core turns a ledger into text and back; this is the I/O
// around it. A new ledger file is created, never overwritten, and an existing one
// is only appended to.

import { appendFileSync, readFileSync, writeFileSync } from 'node:fs';

import { appendToLedger, readLedger, serializeLedger, type CollectedInput, type Ledger, type LedgerEntry, type ReadResult } from '@fieldstationsh/core';

import { sha256Hex } from './hash.ts';
import { newStepsOnly } from './new-steps.ts';

const defaultRecordedBy = 'fieldstation-github/0.0.0';

/** Writes a new ledger file. Fails if the file exists, so no ledger is replaced. */
export function writeNewLedgerFile(path: string, ledger: Ledger): void {
  writeFileSync(path, serializeLedger(ledger), { encoding: 'utf8', flag: 'wx' });
}

export function readLedgerFile(path: string): ReadResult {
  return readLedger(readFileSync(path, 'utf8'), { sha256Hex });
}

/**
 * Extends a ledger file with what `input` holds that the file doesn't record yet:
 * new steps, and new items in them. Returns the entries appended. Throws, writing
 * nothing, if the file has read errors or core refuses the append.
 */
export function appendToLedgerFile(path: string, input: CollectedInput, recordedBy = defaultRecordedBy): readonly LedgerEntry[] {
  const read = readLedgerFile(path);
  if (read.errors.length > 0) {
    throw new Error(`refusing to append to ${path}: reading it reported ${read.errors.length} error(s), the first at line ${read.errors[0]!.line} (${read.errors[0]!.kind})`);
  }
  const appended = appendToLedger(read, newStepsOnly(read.entries, input, sha256Hex), { sha256Hex, recordedBy });
  appendEntriesToLedgerFile(path, appended);
  return appended;
}

/** Appends entries core has already checked against the file's ledger (`appendToLedger`). Writes nothing for none. */
export function appendEntriesToLedgerFile(path: string, entries: readonly LedgerEntry[]): void {
  if (entries.length > 0) appendFileSync(path, serializeLedger({ entries }), 'utf8');
}
