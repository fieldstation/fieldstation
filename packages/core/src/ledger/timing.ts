import type { SourceTime } from '../input/collected.ts';
import { utcSeconds } from '../time/utc.ts';
import { skewToleranceSeconds } from './ledger.ts';

export type Timing = 'existed' | 'timing-unknown' | 'after';

function clockOf(at: SourceTime): string | null {
  switch (at.basis) {
    case 'platform-recorded':
      return at.clock;
    case 'pilotbook-recorded':
    case 'pilotbook-seen':
      return 'pilotbook';
    default:
      return null;
  }
}

/**
 * ADR 0003, Time: an item existed at an approval only if both times are platform-
 * or pilotbook-recorded, the item's is strictly earlier, and across different
 * clocks the gap exceeds the skew tolerance. It is `after` under the mirror-image
 * rule. Anything else is timing unknown, never available. A `pilotbook-seen` item existed no later
 * than its time, so it can exist at an approval, but is never after one (ADR 0016, 2026-10-20 amendment).
 */
export function timing(item: SourceTime, approval: SourceTime): Timing {
  const a = clockOf(item);
  const b = clockOf(approval);
  if (a === null || b === null || item.basis === 'unknown' || approval.basis === 'unknown') return 'timing-unknown';
  const itemSeconds = utcSeconds(item.time);
  const approvalSeconds = utcSeconds(approval.time);
  if (itemSeconds === null || approvalSeconds === null) return 'timing-unknown';
  const gap = approvalSeconds - itemSeconds;
  const margin = a === b ? 0 : skewToleranceSeconds;
  if (gap > margin) return 'existed';
  if (-gap > margin && item.basis !== 'pilotbook-seen') return 'after';
  return 'timing-unknown';
}
