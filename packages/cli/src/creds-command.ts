// Local-only `fst creds <set|check|delete> <slot>` OS keyring management CLI.
//
// Lazy-loaded by `main.ts` only when `fst creds` is invoked (AGENTS.md DAG).
// Security invariants:
// - Never accepts raw secrets, passwords, cookies, headers, or URL credentials on argv.
// - Reads JSON credential payloads strictly from stdin (never plaintext config files).
// - Never echoes secret values to stdout or stderr.

import { resolve } from "node:path";
import type { Readable } from "node:stream";

import { containsSecret } from "@fieldstationsh/github";
import {
  countHiddenCredentials,
  createSecretStore,
  deleteAccessFromKeyring,
  inspectAccessInKeyring,
  normalizeOrigin,
  saveAccessToKeyring,
  validateCredentialSlotName,
  validateKeyringAccessSettings,
  type KeyringAccessSettings,
  type SecretStore,
} from "@fieldstationsh/verifier";

import type { CliResult, CliRuntime } from "./commands.ts";

export const AGENT_CREDS_SCHEMA = "fieldstation-creds/1" as const;

const DEFAULT_TENANT_DIR = ".fieldstation";
const MAX_STDIN_BYTES = 256 * 1024;

const FORBIDDEN_SECRET_FLAGS = new Set([
  "--password",
  "--pass",
  "--cookie",
  "--cookies",
  "--header",
  "--headers",
  "--token",
  "--secret",
  "--basic-auth",
  "--auth",
]);

export interface CredsCommandArgs {
  readonly action: "set" | "check" | "delete";
  readonly slot: string;
  readonly origins: readonly string[];
  readonly tenantDir: string | undefined;
  readonly json: boolean;
}

export interface CredsRuntime {
  readonly secretStore?: SecretStore;
  readonly stdinText?: string;
  readonly stdin?: Readable;
}

function errMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function hasEmbeddedUrlCredentials(raw: string): boolean {
  try {
    const u = new URL(raw);
    if (u.username !== "" || u.password !== "") return true;
    if (u.hash.length > 1 && /[?&#=](?:token|access_token|secret|password|api_key|apikey)=/i.test(u.hash)) {
      return true;
    }
    return false;
  } catch {
    return /https?:\/\/[^/\s@]+@/.test(raw);
  }
}

export function parseCredsCommand(argv: readonly string[]): CredsCommandArgs | { readonly error: string } {
  const [action, ...rest] = argv;
  if (action !== "set" && action !== "check" && action !== "delete") {
    return {
      error: "Usage: fst creds <set|check|delete> <slot> [--origin <url>]... [--tenant <dir>] [--json]",
    };
  }

  // Pre-scan EVERY argv token (including flag values) for forbidden flags or raw secrets before echoing anything.
  for (const rawArg of rest) {
    const flagName = rawArg.includes("=") ? rawArg.slice(0, rawArg.indexOf("=")) : rawArg;
    if (FORBIDDEN_SECRET_FLAGS.has(flagName)) {
      return {
        error: `Refusing ${flagName} on the command line: pipe credential JSON via stdin to \`fst creds set <slot>\` so secrets never appear in shell history or argv`,
      };
    }
    if (hasEmbeddedUrlCredentials(rawArg) || containsSecret(rawArg)) {
      return {
        error: "Refusing raw secret or embedded URL credentials on the command line; pipe credential JSON via stdin to `fst creds set <slot>`",
      };
    }
  }

  let slot: string | undefined;
  const origins: string[] = [];
  let tenantDir: string | undefined;
  let json = false;

  const takeValue = (i: number, flag: string): { value: string; next: number } | { error: string } => {
    const val = rest[i + 1];
    if (val === undefined || val.startsWith("--")) {
      return { error: `Flag ${flag} requires a value` };
    }
    return { value: val, next: i + 1 };
  };

  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i]!;
    if (arg === "--json") {
      json = true;
    } else if (arg === "--tenant") {
      if (tenantDir !== undefined) return { error: "Duplicate flag: --tenant" };
      const r = takeValue(i, arg);
      if ("error" in r) return r;
      tenantDir = r.value;
      i = r.next;
    } else if (arg === "--origin") {
      const r = takeValue(i, arg);
      if ("error" in r) return r;
      const normalized = normalizeOrigin(r.value);
      if (normalized === "null") {
        return { error: "Invalid --origin: expected http:// or https:// URL" };
      }
      if (!origins.includes(normalized)) origins.push(normalized);
      i = r.next;
    } else if (arg.startsWith("-")) {
      return { error: "Unknown flag for fst creds (run `fst --help` for usage)" };
    } else if (slot === undefined) {
      slot = arg;
    } else {
      return { error: "Unexpected positional argument for fst creds (pipe secrets via stdin, never argv)" };
    }
  }

  if (slot === undefined) {
    return { error: `fst creds ${action} requires a <slot> name` };
  }
  try {
    validateCredentialSlotName(slot);
  } catch (e) {
    return { error: errMessage(e) };
  }
  if (action === "delete" && origins.length > 0) {
    return { error: "--origin is not supported on `fst creds delete`" };
  }
  if (action === "check" && origins.length > 1) {
    return { error: "`fst creds check` accepts at most one --origin" };
  }

  return { action, slot, origins, tenantDir, json };
}

async function readStdinPayload(credsRuntime: CredsRuntime): Promise<string> {
  if (credsRuntime.stdinText !== undefined) {
    if (Buffer.byteLength(credsRuntime.stdinText, "utf8") > MAX_STDIN_BYTES) {
      throw new Error(`Credential payload exceeds ${MAX_STDIN_BYTES} bytes`);
    }
    return credsRuntime.stdinText;
  }
  const stream = credsRuntime.stdin ?? process.stdin;
  if ("isTTY" in stream && (stream as NodeJS.ReadStream).isTTY === true) {
    throw new Error(
      [
        "Refusing interactive unmasked stdin; pipe JSON via stdin instead:",
        '  fst creds set <slot> --origin https://staging.example.com <<\'EOF\'',
        '  { "basicAuth": { "username": "qa", "password": "..." }, "headers": { "X-Preview-Key": "..." } }',
        "  EOF",
      ].join("\n"),
    );
  }
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of stream) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), "utf8");
    total += buf.length;
    if (total > MAX_STDIN_BYTES) {
      throw new Error(`Credential payload exceeds ${MAX_STDIN_BYTES} bytes`);
    }
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString("utf8");
}

export async function runCredsCommand(
  args: CredsCommandArgs,
  runtime: CliRuntime = {},
): Promise<CliResult> {
  const env = runtime.env ?? process.env;
  const cwd = runtime.cwd ?? process.cwd();
  const rawRoot = args.tenantDir ?? (env.FIELDSTATION_TENANT?.trim() || DEFAULT_TENANT_DIR);
  const tenantRoot = resolve(cwd, rawRoot);
  const credsRuntime = (runtime.verifyRuntime ?? {}) as CredsRuntime;
  const store = credsRuntime.secretStore ?? createSecretStore(tenantRoot, { env });

  if (args.action === "delete") {
    try {
      await deleteAccessFromKeyring(store, args.slot);
    } catch (e) {
      return { code: 1, stdout: "", stderr: `${errMessage(e)}\n` };
    }
    if (args.json) {
      return {
        code: 0,
        stdout: `${JSON.stringify({ schema: AGENT_CREDS_SCHEMA, action: "delete", slot: args.slot, backend: store.backend, deleted: true }, null, 2)}\n`,
        stderr: "",
      };
    }
    return {
      code: 0,
      stdout: `Deleted credential slot \`${args.slot}\` from ${store.backend}.\n`,
      stderr: "",
    };
  }

  if (args.action === "check") {
    try {
      const summary = await inspectAccessInKeyring(store, args.slot, args.origins[0]);
      if (summary === null) {
        if (args.json) {
          return {
            code: 1,
            stdout: `${JSON.stringify({ schema: AGENT_CREDS_SCHEMA, action: "check", slot: args.slot, backend: store.backend, present: false }, null, 2)}\n`,
            stderr: "",
          };
        }
        return {
          code: 1,
          stdout: "",
          stderr: `Credential slot ${JSON.stringify(args.slot)} was not found in ${store.backend}.\n`,
        };
      }
      if (args.json) {
        return {
          code: 0,
          stdout: `${JSON.stringify({ schema: AGENT_CREDS_SCHEMA, action: "check", present: true, ...summary }, null, 2)}\n`,
          stderr: "",
        };
      }
      const originsLine =
        summary.allowedOrigins !== null && summary.allowedOrigins.length > 0
          ? summary.allowedOrigins.join(", ")
          : "unrestricted (bind with --origin recommended)";
      const parts = [
        summary.hasBasicAuth ? "basicAuth" : null,
        summary.headerNames.length > 0 ? `headers: ${summary.headerNames.join(", ")}` : null,
        summary.cookieCount > 0 ? `${summary.cookieCount} cookie(s)` : null,
      ].filter((x): x is string => x !== null);
      return {
        code: 0,
        stdout: [
          `Credential slot \`${summary.slot}\` present in ${summary.backend}.`,
          `- **Origins:** ${originsLine}`,
          `- **Contents:** ${parts.join(" · ") || "none"} (${summary.hiddenCredentialCount} hidden credential(s))`,
        ].join("\n") + "\n",
        stderr: "",
      };
    } catch (e) {
      return { code: 1, stdout: "", stderr: `${errMessage(e)}\n` };
    }
  }

  // `set`
  let rawText: string;
  try {
    rawText = (await readStdinPayload(credsRuntime)).trim();
  } catch (e) {
    return { code: 2, stdout: "", stderr: `${errMessage(e)}\n` };
  }
  if (rawText === "") {
    return { code: 2, stdout: "", stderr: "Empty stdin: expected a JSON credential object.\n" };
  }

  let parsedJson: unknown;
  try {
    parsedJson = JSON.parse(rawText) as unknown;
  } catch {
    return { code: 2, stdout: "", stderr: "Invalid JSON on stdin (secret contents suppressed).\n" };
  }

  let validated: KeyringAccessSettings;
  try {
    const baseObj =
      typeof parsedJson === "object" && parsedJson !== null && !Array.isArray(parsedJson)
        ? (parsedJson as Record<string, unknown>)
        : null;
    if (baseObj === null) {
      return { code: 2, stdout: "", stderr: "Credential payload must be a JSON object.\n" };
    }
    if (baseObj.allowedOrigins !== undefined) {
      if (!Array.isArray(baseObj.allowedOrigins) || !baseObj.allowedOrigins.every((x) => typeof x === "string")) {
        return { code: 1, stdout: "", stderr: "allowedOrigins must be an array of http(s) origin URLs\n" };
      }
      if (baseObj.allowedOrigins.length === 0 && args.origins.length === 0) {
        return {
          code: 1,
          stdout: "",
          stderr: "allowedOrigins cannot be empty (omit allowedOrigins or pass --origin <url>)\n",
        };
      }
    }
    const mergedOrigins = [
      ...args.origins,
      ...((baseObj.allowedOrigins as string[] | undefined) ?? []),
    ];
    const candidate =
      mergedOrigins.length > 0
        ? { ...baseObj, allowedOrigins: mergedOrigins }
        : baseObj;
    validated = validateKeyringAccessSettings(candidate);
    await saveAccessToKeyring(store, args.slot, validated);
  } catch (e) {
    return { code: 1, stdout: "", stderr: `${errMessage(e)}\n` };
  }

  const summary = {
    slot: args.slot,
    backend: store.backend,
    allowedOrigins: validated.allowedOrigins ?? null,
    hasBasicAuth: validated.basicAuth !== undefined,
    headerNames: Object.keys(validated.headers ?? {}).sort(),
    cookieCount: validated.cookies?.length ?? 0,
    hiddenCredentialCount: countHiddenCredentials(validated),
  };
  if (args.json) {
    return {
      code: 0,
      stdout: `${JSON.stringify({ schema: AGENT_CREDS_SCHEMA, action: "set", saved: true, ...summary }, null, 2)}\n`,
      stderr: "",
    };
  }
  const originsLine =
    summary.allowedOrigins !== null && summary.allowedOrigins.length > 0
      ? summary.allowedOrigins.join(", ")
      : "unrestricted (bind with --origin recommended)";
  return {
    code: 0,
    stdout: [
      `Saved credential slot \`${args.slot}\` in ${store.backend} (never written to plaintext config).`,
      `- **Origins:** ${originsLine}`,
      `- **Hidden credentials:** ${summary.hiddenCredentialCount}`,
      `- **Use with:** \`fst verify <pr-or-url> --credential-slot ${args.slot} --restricted\``,
    ].join("\n") + "\n",
    stderr: "",
  };
}
