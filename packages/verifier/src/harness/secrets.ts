// Session & credential secret extraction and redaction (lifted from legacy secrets.ts).
//
// Invariant (Hard Invariant #5): Zero secrets & zero PII in agent outputs,
// ledgers, replay logs, or `fieldstation-evidence/1` bundles.

export const REDACTED = "[REDACTED]" as const;

/** Stored values shorter than this aren't harvested heuristically so plain words aren't blanked. */
export const MIN_SECRET = 8;

const CREDENTIAL_WORDS = new Set([
  "token",
  "secret",
  "password",
  "passwd",
  "pwd",
  "passcode",
  "auth",
  "authorization",
  "session",
  "sid",
  "credential",
  "jwt",
  "bearer",
  "cookie",
  "csrf",
  "xsrf",
  "otp",
  "apikey",
  "verifier",
  "nonce",
  "refresh",
  "ticket",
  "clearance",
]);

const CREDENTIAL_PAIRS = new Set([
  "api key",
  "private key",
  "access key",
  "secret key",
  "client secret",
]);

const RUN_TOGETHER =
  /(?:token|secret|password|passwd|passcode|credential|apikey)s?$|^session/;

const SENSITIVE_QUERY_KEYS = new Set([
  "token",
  "access_token",
  "id_token",
  "refresh_token",
  "api_key",
  "apikey",
  "key",
  "secret",
  "password",
  "passwd",
  "auth",
  "session",
  "session_id",
  "sid",
  "code",
  "signature",
  "sig",
  "jwt",
  "login_hint",
  "email",
  "user",
  "username",
  "account",
]);

/** Patterns for baseline scrubbing of unregistered tokens/credentials. */
const BASELINE_SECRET_PATTERNS: readonly RegExp[] = [
  /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g,
  /\bsk-(?:live|test|proj|ant-api\d+)?-[A-Za-z0-9_-]{16,}\b/g,
  /\bsk-[A-Za-z0-9]{20,}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\bAIza[0-9A-Za-z_-]{35}\b/g,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  /\b(Bearer\s+)[A-Za-z0-9._~+/-]{12,}=*/gi,
  /\b(Basic\s+)[A-Za-z0-9+/]{12,}={0,2}/gi,
  /\b((?:Set-)?Cookie:\s*)[^\r\n]+/gi,
];

/** Extracts token-shaped pieces from an arbitrary string value (e.g. localStorage JSON). */
export function tokenPieces(text: string): string[] {
  const found = new Set<string>();
  const patterns = [
    /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    /\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g,
    /\bsk-(?:live|test|proj|ant-api\d+)?-[A-Za-z0-9_-]{16,}\b/g,
    /\bBearer\s+([A-Za-z0-9._~+/-]{16,}=*)/gi,
    /\bBasic\s+([A-Za-z0-9+/]{16,}={0,2})/gi,
    /\b[0-9a-f]{32,}\b/gi,
  ];
  for (const re of patterns) {
    re.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = re.exec(text)) !== null) {
      const val = m[1] ?? m[0];
      if (val.length >= MIN_SECRET) found.add(val);
    }
  }
  return [...found];
}

/** Whether a storage key names a credential, split at case and punctuation. */
export function credentialNamed(key: string): boolean {
  const words = key
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .toLowerCase()
    .split(/[\s_\-.:]+/)
    .filter((w) => w !== "")
    .map((w) =>
      w.endsWith("s") && CREDENTIAL_WORDS.has(w.slice(0, -1))
        ? w.slice(0, -1)
        : w,
    );
  if (words.some((w) => CREDENTIAL_WORDS.has(w) || RUN_TOGETHER.test(w))) {
    return true;
  }
  return words.some((w, i) => CREDENTIAL_PAIRS.has(`${w} ${words[i + 1]}`));
}

/** Browser storage snapshot used to harvest session secrets. */
export interface StoredState {
  readonly cookies: readonly { readonly value: string }[];
  readonly origins: readonly {
    readonly localStorage: readonly {
      readonly name: string;
      readonly value: string;
    }[];
    readonly indexedDB?: readonly {
      readonly stores: readonly {
        readonly records: readonly {
          readonly key?: unknown;
          readonly value?: unknown;
        }[];
      }[];
    }[];
  }[];
}

/** Extracts session secrets from cookies, localStorage, and IndexedDB. */
export function sessionSecrets(state: StoredState): Set<string> {
  const secrets = new Set<string>();
  const add = (value: string) => {
    if (value.length >= MIN_SECRET) secrets.add(value);
  };
  for (const cookie of state.cookies) add(cookie.value);
  for (const origin of state.origins) {
    for (const { name, value } of origin.localStorage) {
      walk(value, credentialNamed(name), add);
    }
    for (const db of origin.indexedDB ?? []) {
      for (const store of db.stores) {
        for (const record of store.records) walk(record.value, false, add);
      }
    }
  }
  return secrets;
}

function walk(
  value: unknown,
  named: boolean,
  add: (secret: string) => void,
  depth = 0,
): void {
  if (depth > 32) return;
  if (typeof value === "string") {
    const parsed = jsonIn(value);
    if (parsed !== undefined) {
      walk(parsed, named, add, depth + 1);
      if (!named) return;
    }
    if (named) {
      if (!(/^[A-Za-z]+$/.test(value) && value.length < 16)) add(value);
      return;
    }
    for (const piece of tokenPieces(value)) add(piece);
    return;
  }
  if (Array.isArray(value)) {
    for (const item of value) walk(item, named, add, depth + 1);
    return;
  }
  if (typeof value === "object" && value !== null) {
    for (const [key, item] of Object.entries(value)) {
      const keyNamed = credentialNamed(key);
      // A named object's direct primitive values are taken whole; deeper nested objects
      // are walked by key name and token shape so non-secret metadata isn't over-redacted.
      const direct = named && (typeof item !== "object" || item === null);
      walk(item, keyNamed || direct, add, depth + 1);
    }
  }
}

function jsonIn(value: string): unknown {
  const trimmed = value.trim();
  if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) return undefined;
  try {
    return JSON.parse(trimmed) as unknown;
  } catch {
    return undefined;
  }
}

/**
 * Replaces registered secrets (raw, URL-encoded, form-encoded) plus baseline
 * credential/token patterns across strings, URLs, Buffers, and JSON values.
 */
export class Redactor {
  readonly #secrets = new Set<string>();
  #pattern: RegExp | null = null;
  #bytesPattern: RegExp | null = null;

  constructor(secrets: Iterable<string> = []) {
    this.add(secrets);
  }

  get size(): number {
    return this.#secrets.size;
  }

  add(secrets: Iterable<string>): void {
    let changed = false;
    for (const secret of secrets) {
      for (const form of spellings(secret)) {
        if (form !== "" && !this.#secrets.has(form)) {
          this.#secrets.add(form);
          changed = true;
        }
      }
    }
    if (changed) {
      this.#pattern = null;
      this.#bytesPattern = null;
    }
  }

  /**
   * Whether `text` holds any registered secret OR baseline credential/token pattern
   * (used for screenshot withholding so newly rendered API keys/JWTs are withheld too).
   */
  holds(text: string): boolean {
    const pattern = this.#compiled();
    if (pattern !== null) {
      pattern.lastIndex = 0;
      if (pattern.test(text)) return true;
    }
    if (/(https?:\/\/)[^/\s:@]+:[^/\s@]+@/i.test(text)) return true;
    for (const re of BASELINE_SECRET_PATTERNS) {
      re.lastIndex = 0;
      if (re.test(text)) return true;
    }
    return false;
  }

  /** Redacts registered secrets and baseline token/credential patterns in text. */
  redact(text: string): string {
    let out = text;
    const pattern = this.#compiled();
    if (pattern !== null) {
      pattern.lastIndex = 0;
      out = out.replace(pattern, REDACTED);
    }
    out = out.replace(/(https?:\/\/)[^/\s:@]+:[^/\s@]+@/gi, `$1${REDACTED}@`);
    for (const re of BASELINE_SECRET_PATTERNS) {
      re.lastIndex = 0;
      out = out.replace(re, (_match, prefix?: unknown) =>
        typeof prefix === "string" ? `${prefix}${REDACTED}` : REDACTED,
      );
    }
    return out;
  }

  /** Redacts userinfo, sensitive query params (all repeated keys), hash fragments, and registered secrets in a URL. */
  redactUrl(rawUrl: string): string {
    try {
      const u = new URL(rawUrl);
      if (u.username !== "" || u.password !== "") {
        u.username = "";
        u.password = "";
      }
      const scrubParams = (params: URLSearchParams): { next: URLSearchParams; mutated: boolean } => {
        const next = new URLSearchParams();
        let mutated = false;
        for (const [key, v] of params.entries()) {
          const lower = key.toLowerCase();
          const keySensitive = SENSITIVE_QUERY_KEYS.has(lower) || credentialNamed(key);
          const looksLikeEmail = /@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/.test(v);
          if (keySensitive || looksLikeEmail || this.holds(v)) {
            mutated = true;
            next.append(key, REDACTED);
          } else {
            next.append(key, v);
          }
        }
        return { next, mutated };
      };
      const scrubbedQuery = scrubParams(u.searchParams);
      if (scrubbedQuery.mutated) {
        u.search = scrubbedQuery.next.toString();
      }
      if (u.hash.length > 1) {
        const frag = u.hash.slice(1);
        if (frag.includes("=")) {
          const scrubbedFrag = scrubParams(new URLSearchParams(frag));
          if (scrubbedFrag.mutated) u.hash = `#${scrubbedFrag.next.toString()}`;
        }
        if (this.holds(u.hash)) {
          u.hash = `#${REDACTED}`;
        }
      }
      return this.redact(u.toString());
    } catch {
      return this.redact(rawUrl);
    }
  }

  /** Replaces registered secrets in raw UTF-8 bytes without parsing structure. */
  redactBytes(data: Buffer): Buffer {
    const pattern = this.#compiledBytes();
    if (pattern === null) return data;
    pattern.lastIndex = 0;
    const read = data.toString("latin1");
    const out = read.replace(pattern, REDACTED);
    return out === read ? data : Buffer.from(out, "latin1");
  }

  /** Redacts every string recursively in a JSON value. */
  redactValue<T>(value: T): T {
    const each = (v: unknown): unknown => {
      if (typeof v === "string") return this.redact(v);
      if (Array.isArray(v)) return v.map(each);
      if (typeof v === "object" && v !== null) {
        return Object.fromEntries(
          Object.entries(v).map(([k, item]) => [k, each(item)]),
        );
      }
      return v;
    };
    return each(value) as T;
  }

  #compiled(): RegExp | null {
    if (this.#secrets.size === 0) return null;
    this.#pattern ??= alternation(this.#secrets);
    return this.#pattern;
  }

  #compiledBytes(): RegExp | null {
    if (this.#secrets.size === 0) return null;
    this.#bytesPattern ??= alternation(
      [...this.#secrets].map((s) => Buffer.from(s, "utf8").toString("latin1")),
    );
    return this.#bytesPattern;
  }
}

function alternation(values: Iterable<string>): RegExp {
  return new RegExp(
    [...values]
      .sort((a, b) => b.length - a.length)
      .map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))
      .join("|"),
    "g",
  );
}

/** Returns raw, percent-encoded, and form-encoded spellings of a secret. */
export function spellings(secret: string): string[] {
  let url: string;
  try {
    url = encodeURIComponent(secret);
  } catch {
    return [secret];
  }
  const form = url.replace(
    /[!'()~]/g,
    (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`,
  );
  return [...new Set([secret, url, form, form.replaceAll("%20", "+")])];
}
