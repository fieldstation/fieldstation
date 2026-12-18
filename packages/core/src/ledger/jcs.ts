// JSON Canonicalization Scheme, RFC 8785 (ADR 0003, Tamper evidence). A ledger
// entry's hash is SHA-256 over this form, so another implementation can check the
// chain without Pilotbook. Primitives serialize exactly as ECMAScript's
// JSON.stringify does (RFC 8785, 3.2.2); object properties sort by UTF-16 code
// units (3.2.3). Anything RFC 8785 or JSON doesn't permit throws.

export function canonicalize(value: unknown): string {
  if (value === null) return 'null';
  switch (typeof value) {
    case 'boolean':
      return value ? 'true' : 'false';
    case 'number':
      if (!Number.isFinite(value)) throw new Error(`JCS: ${String(value)} is not permitted (RFC 8785, 3.2.2.3)`);
      return JSON.stringify(value);
    case 'string':
      return string(value);
    case 'object':
      return Array.isArray(value) ? array(value) : object(value);
    default:
      throw new Error(`JCS: a ${typeof value} is not JSON`);
  }
}

function string(s: string): string {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const next = s.charCodeAt(i + 1);
      if (next >= 0xdc00 && next <= 0xdfff) {
        i++;
        continue;
      }
    }
    if (c >= 0xd800 && c <= 0xdfff) throw new Error(`JCS: a lone surrogate (U+${c.toString(16)}) is not permitted (RFC 8785, 3.2.2.2)`);
  }
  return JSON.stringify(s);
}

function array(xs: readonly unknown[]): string {
  const parts: string[] = [];
  for (let i = 0; i < xs.length; i++) {
    if (!(i in xs)) throw new Error('JCS: an array hole is not JSON');
    parts.push(canonicalize(xs[i]));
  }
  return `[${parts.join(',')}]`;
}

function object(o: object): string {
  const proto = Object.getPrototypeOf(o) as unknown;
  if (proto !== Object.prototype && proto !== null) throw new Error('JCS: only a plain object can be canonicalized');
  const record = o as Record<string, unknown>;
  // The default sort compares UTF-16 code units, which is what RFC 8785, 3.2.3 requires.
  const keys = Object.keys(record).sort();
  return `{${keys.map((k) => `${string(k)}:${canonicalize(record[k])}`).join(',')}}`;
}
