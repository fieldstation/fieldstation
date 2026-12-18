import assert from 'node:assert/strict';
import { test } from 'node:test';

import { utcSeconds } from '../src/time/utc.ts';

// Core can't use Date (ADR 0002), so it parses the one time format the input and
// the ledger use: ISO 8601 UTC to the second, `YYYY-MM-DDTHH:MM:SSZ`. Tests may
// use Date, so Date.parse is the independent check.

test('utcSeconds agrees with Date.parse across years, months, and leap days', () => {
  const samples = [
    '1970-01-01T00:00:00Z',
    '1999-12-31T23:59:59Z',
    '2000-02-29T12:00:00Z',
    '2024-02-29T00:00:01Z',
    '2026-10-12T09:55:00Z',
    '2100-03-01T00:00:00Z',
    '0001-01-01T00:00:00Z',
    '9999-12-31T23:59:59Z',
  ];
  for (let day = 0; day < 1500; day += 7) samples.push(new Date(Date.UTC(2023, 0, 1) + day * 86_400_000 + day * 1_001_000).toISOString().replace('.000Z', 'Z'));
  for (const s of samples) assert.equal(utcSeconds(s), Date.parse(s) / 1000, s);
});

test('utcSeconds refuses anything but YYYY-MM-DDTHH:MM:SSZ, and impossible dates', () => {
  for (const bad of [
    '2026-10-12T09:55:00',
    '2026-10-12T09:55:00.000Z',
    '2026-10-12T09:55:00+00:00',
    '2026-10-12 09:55:00Z',
    '2026-13-01T00:00:00Z',
    '2026-00-01T00:00:00Z',
    '2026-02-29T00:00:00Z',
    '1900-02-29T00:00:00Z',
    '2026-04-31T00:00:00Z',
    '2026-10-12T24:00:00Z',
    '2026-10-12T23:60:00Z',
    '2026-10-12T23:59:60Z',
    '',
  ]) {
    assert.equal(utcSeconds(bad), null, bad);
  }
});
