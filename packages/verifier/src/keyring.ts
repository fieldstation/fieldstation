// OS keyring secret storage (lifted from legacy store/secrets.ts).
//
// Secrets (basic auth, custom auth headers, session cookies) are kept exclusively
// in the OS secret store — never in `.fieldstation.json`, ledgers, or bundles:
// - macOS: `/usr/bin/security -i` with base64-encoded values piped over stdin (never argv).
// - Linux: `secret-tool` (libsecret) with values piped over stdin (never argv).
// - Tests / ephemeral runs: `MemorySecretStore` or injectable `CommandRunner`.

import { spawn } from "node:child_process";
import type { AccessSettings } from "./harness/access.ts";

const SLOT_NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const KEYCHAIN_NOT_FOUND = 44;

export class SecretStoreError extends Error {
  readonly hint: string | undefined;
  constructor(message: string, hint?: string) {
    super(message);
    this.name = "SecretStoreError";
    this.hint = hint;
  }
}

export interface SecretStore {
  readonly backend: string;
  set(key: string, value: string): Promise<void>;
  get(key: string): Promise<string | null>;
  delete(key: string): Promise<void>;
}

export interface CommandResult {
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
}

export type CommandRunner = (
  command: string,
  args: readonly string[],
  options?: { readonly stdin?: string },
) => Promise<CommandResult>;

function defaultRunner(
  command: string,
  args: readonly string[],
  options: { readonly stdin?: string } = {},
): Promise<CommandResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      stdio: ["pipe", "pipe", "pipe"],
      env: process.env,
    });
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8").on("data", (d: string) => (stdout += d));
    child.stderr.setEncoding("utf8").on("data", (d: string) => (stderr += d));
    child.on("error", reject);
    child.on("close", (code) => resolve({ code: code ?? 1, stdout, stderr }));
    child.stdin.on("error", () => {});
    child.stdin.end(options.stdin ?? "");
  });
}

function firstLine(text: string): string {
  return text.trim().split("\n")[0] || "no reason given";
}

function quoteSecurityField(field: string): string {
  if (/["\\\n\r]/.test(field)) {
    throw new SecretStoreError(
      `${JSON.stringify(field)} contains a quote, backslash, or line break, which Keychain items cannot use`,
    );
  }
  return `"${field}"`;
}

/** macOS Keychain via `/usr/bin/security -i` (secrets piped via stdin, base64-encoded). */
export class KeychainSecretStore implements SecretStore {
  readonly backend = "macOS Keychain";
  readonly #service: string;
  readonly #run: CommandRunner;

  constructor(scope: string, runner: CommandRunner = defaultRunner) {
    this.#service = `Fieldstation (${scope})`;
    this.#run = runner;
  }

  async set(key: string, value: string): Promise<void> {
    const encoded = Buffer.from(value, "utf8").toString("base64");
    const cmd = `add-generic-password -U -s ${quoteSecurityField(this.#service)} -a ${quoteSecurityField(key)} -l ${quoteSecurityField(`Fieldstation: ${key}`)} -w ${quoteSecurityField(encoded)}\n`;
    const { code, stderr } = await this.#run("/usr/bin/security", ["-i"], { stdin: cmd });
    if (code !== 0) {
      throw new SecretStoreError(
        `macOS Keychain refused storing ${key} (${firstLine(stderr)})`,
        "Unlock your login keychain and try again.",
      );
    }
  }

  async get(key: string): Promise<string | null> {
    const { code, stdout, stderr } = await this.#run("/usr/bin/security", [
      "find-generic-password",
      "-s",
      this.#service,
      "-a",
      key,
      "-w",
    ]);
    if (code === KEYCHAIN_NOT_FOUND) return null;
    if (code !== 0) {
      throw new SecretStoreError(
        `macOS Keychain refused reading ${key} (${firstLine(stderr)})`,
        "Unlock your login keychain and try again.",
      );
    }
    return Buffer.from(stdout.trim(), "base64").toString("utf8");
  }

  async delete(key: string): Promise<void> {
    const { code, stderr } = await this.#run("/usr/bin/security", [
      "delete-generic-password",
      "-s",
      this.#service,
      "-a",
      key,
    ]);
    if (code !== 0 && code !== KEYCHAIN_NOT_FOUND) {
      throw new SecretStoreError(
        `macOS Keychain refused deleting ${key} (${firstLine(stderr)})`,
      );
    }
  }
}

/** Linux Secret Service via `secret-tool` (libsecret; secrets piped over stdin). */
export class LibsecretStore implements SecretStore {
  readonly backend: string;
  readonly #scope: string;
  readonly #tool: string;
  readonly #run: CommandRunner;

  constructor(
    scope: string,
    tool = "secret-tool",
    runner: CommandRunner = defaultRunner,
  ) {
    this.#scope = scope;
    this.#tool = tool;
    this.#run = runner;
    this.backend = tool === "secret-tool" ? "Linux libsecret (secret-tool)" : `secret-tool (${tool})`;
  }

  #attrs(key: string): string[] {
    return ["fieldstation-scope", this.#scope, "fieldstation-key", key];
  }

  async set(key: string, value: string): Promise<void> {
    const { code, stderr } = await this.#exec(
      ["store", `--label=Fieldstation: ${key}`, ...this.#attrs(key)],
      value,
    );
    if (code !== 0) {
      throw new SecretStoreError(
        `secret-tool refused storing ${key} (${firstLine(stderr)})`,
        "Start or unlock GNOME Keyring or KWallet and try again.",
      );
    }
  }

  async get(key: string): Promise<string | null> {
    const { code, stdout, stderr } = await this.#exec(["lookup", ...this.#attrs(key)]);
    if (code === 1 && stderr.trim() === "") return null;
    if (code !== 0) {
      throw new SecretStoreError(
        `secret-tool refused reading ${key} (${firstLine(stderr)})`,
        "Start or unlock GNOME Keyring or KWallet and try again.",
      );
    }
    return stdout;
  }

  async delete(key: string): Promise<void> {
    const { code, stderr } = await this.#exec(["clear", ...this.#attrs(key)]);
    if (code !== 0 && !(code === 1 && stderr.trim() === "")) {
      throw new SecretStoreError(
        `secret-tool refused deleting ${key} (${firstLine(stderr)})`,
      );
    }
  }

  async #exec(args: readonly string[], stdin?: string): Promise<CommandResult> {
    try {
      return await this.#run(this.#tool, args, stdin === undefined ? {} : { stdin });
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        throw new SecretStoreError(
          `${this.#tool} is not installed`,
          "Install libsecret-tools (Debian/Ubuntu) or libsecret (Fedora) and try again.",
        );
      }
      throw err;
    }
  }
}

/** Unsupported platform store: fails closed without writing plaintext to disk. */
class UnsupportedSecretStore implements SecretStore {
  readonly backend: string;
  readonly #platform: string;

  constructor(platform: string) {
    this.#platform = platform;
    this.backend = `unsupported (${platform})`;
  }

  #refuse(): never {
    throw new SecretStoreError(
      `Fieldstation has no OS keyring adapter for platform ${this.#platform}`,
      "Secrets are kept only in macOS Keychain or Linux libsecret (never written to plaintext config).",
    );
  }

  async set(): Promise<void> {
    this.#refuse();
  }
  async get(): Promise<string | null> {
    this.#refuse();
  }
  async delete(): Promise<void> {
    this.#refuse();
  }
}

/** In-memory secret store for deterministic unit/integration tests. */
export class MemorySecretStore implements SecretStore {
  readonly backend = "memory";
  readonly #values = new Map<string, string>();

  async set(key: string, value: string): Promise<void> {
    this.#values.set(key, value);
  }

  async get(key: string): Promise<string | null> {
    return this.#values.get(key) ?? null;
  }

  async delete(key: string): Promise<void> {
    this.#values.delete(key);
  }
}

/** Selects the appropriate OS keyring backend for the current platform. */
export function createSecretStore(
  scope: string,
  options: {
    readonly env?: Readonly<Record<string, string | undefined>>;
    readonly platform?: string;
    readonly runner?: CommandRunner;
  } = {},
): SecretStore {
  const env = options.env ?? process.env;
  const platform = options.platform ?? process.platform;
  const customTool = env.FIELDSTATION_SECRET_TOOL?.trim();
  if (customTool) {
    return new LibsecretStore(scope, customTool, options.runner);
  }
  if (platform === "darwin") {
    return new KeychainSecretStore(scope, options.runner);
  }
  if (platform === "linux") {
    return new LibsecretStore(scope, "secret-tool", options.runner);
  }
  return new UnsupportedSecretStore(platform);
}

export function validateCredentialSlotName(slot: string): string {
  if (!SLOT_NAME_PATTERN.test(slot)) {
    throw new SecretStoreError(
      `Invalid credential slot ${JSON.stringify(slot)}: expected letters, digits, '.', '_', or '-' (max 64 chars)`,
    );
  }
  return slot;
}

/** Saves per-profile `AccessSettings` into the OS keyring under `slot:<name>`. */
export async function saveAccessToKeyring(
  store: SecretStore,
  slot: string,
  access: AccessSettings,
): Promise<void> {
  const safe = validateCredentialSlotName(slot);
  await store.set(`slot:${safe}`, JSON.stringify(access));
}

/** Loads per-profile `AccessSettings` from the OS keyring under `slot:<name>`, or null if absent. */
export async function loadAccessFromKeyring(
  store: SecretStore,
  slot: string,
): Promise<AccessSettings | null> {
  const safe = validateCredentialSlotName(slot);
  const raw = await store.get(`slot:${safe}`);
  if (raw === null) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw) as unknown;
  } catch {
    throw new SecretStoreError(`Keyring slot ${safe} does not hold valid JSON access settings`);
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new SecretStoreError(`Keyring slot ${safe} must hold a JSON object`);
  }
  return parsed as AccessSettings;
}
