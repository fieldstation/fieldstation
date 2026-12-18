// The policy selector's globs (ADR 0006, Policies, and its 2026-10-15 amendment).
// A glob is matched against a path relative to the repository root, segment by
// segment: `*` matches any run of characters within one segment, `**` (only as a
// whole segment) matches any number of segments, including none, and every other
// character is literal and case-sensitive. Anything that would read as more, such
// as negation, braces, `?`, or character classes, is refused rather than taken
// literally.

const unsupported = ['!', '{', '}', '?', '[', ']', '\\'];

/** Why a glob can't be used, or null. */
export function globProblem(glob: string): string | null {
  if (glob === '') return 'a glob is empty';
  if (glob.startsWith('/')) return 'a glob is relative to the repository root';
  const used = unsupported.find((c) => glob.includes(c));
  if (used !== undefined) return `${used} isn't supported: a glob has only * and **`;
  const segments = glob.split('/');
  if (segments.some((s) => s === '')) return 'a glob has an empty segment';
  if (segments.some((s) => s.includes('**') && s !== '**')) return '** must be a whole segment';
  return null;
}

/** Whether a supported glob matches a path. */
export function globMatches(glob: string, path: string): boolean {
  return matchSegments(glob.split('/'), path.split('/'));
}

function matchSegments(glob: readonly string[], path: readonly string[]): boolean {
  if (glob.length === 0) return path.length === 0;
  const [head, ...rest] = glob as [string, ...string[]];
  if (head === '**') {
    for (let skip = 0; skip <= path.length; skip++) if (matchSegments(rest, path.slice(skip))) return true;
    return false;
  }
  return path.length > 0 && matchSegment(head, path[0]!) && matchSegments(rest, path.slice(1));
}

/** One segment: `*` matches any run of characters, everything else itself. */
function matchSegment(glob: string, segment: string): boolean {
  const parts = glob.split('*');
  if (parts.length === 1) return glob === segment;
  const first = parts[0]!;
  const last = parts.at(-1)!;
  if (!segment.startsWith(first) || segment.length < first.length + last.length || !segment.endsWith(last)) return false;
  let at = first.length;
  const end = segment.length - last.length;
  for (const middle of parts.slice(1, -1)) {
    const found = segment.indexOf(middle, at);
    if (found < 0 || found + middle.length > end) return false;
    at = found + middle.length;
  }
  return true;
}
