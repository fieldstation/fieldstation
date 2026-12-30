// OS keyring secret storage (lifted from legacy store/secrets.ts).
//
// Secrets (basic auth, custom auth headers, session cookies) are kept exclusively
// in the OS secret store — never in `.fieldstation.json`, ledgers, or bundles:
// - macOS: `/usr/bin/security -i` with base64-encoded values piped over stdin (never argv).
// - Linux: `secret-tool` (libsecret) with values piped over stdin (never argv).
// - Tests / ephemeral runs: `MemorySecretStore` or injectable `CommandRunner`.

import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import {
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, isAbsolute, join, posix, relative, sep, win32 } from "node:path";
import {
  countHiddenCredentials,
  normalizeOrigin,
  type AccessSettings,
  type FormLoginCredentials,
  type OriginStorageEntry,
} from "./harness/access.ts";
import { REDACTED, Redactor } from "./harness/secrets.ts";

const SLOT_NAME_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const KEYCHAIN_NOT_FOUND = 44;
const KEYRING_TIMEOUT_MS = 15_000;
const HELPER_TIMEOUT_MS = 60_000;
export const SECRET_HELPER_ENV_VAR = "FIELDSTATION_SECRET_HELPER" as const;
export const SECRET_HELPER_SCHEMA = "fieldstation-secret-helper/1" as const;
/** Hard payload cap keeping JSON well inside OS Keychain / libsecret / DPAPI limits. */
export const MAX_KEYRING_PAYLOAD_BYTES = 128 * 1024;
const DPAPI_BLOB_HEADER = "fieldstation-dpapi/1";
const MAX_DPAPI_FILE_BYTES = 512 * 1024;

/**
 * Constant PowerShell script using .NET DPAPI (`DataProtectionScope::CurrentUser`).
 * Never interpolates keys, scopes, paths, or secrets into process `argv` — all inputs
 * arrive as a single JSON payload over `stdin`, and only base64 output is written to `stdout`.
 */
const WINDOWS_DPAPI_PS_SCRIPT = [
  "$ErrorActionPreference = 'Stop';",
  "Add-Type -AssemblyName System.Security;",
  "$raw = [Console]::In.ReadToEnd();",
  "if ([string]::IsNullOrWhiteSpace($raw)) { throw 'Empty stdin payload' }",
  "$req = $raw | ConvertFrom-Json;",
  "[byte[]]$bytes = [Convert]::FromBase64String([string]$req.data);",
  "[byte[]]$entropy = [Convert]::FromBase64String([string]$req.entropy);",
  "$scope = [System.Security.Cryptography.DataProtectionScope]::CurrentUser;",
  "if ($req.action -eq 'protect') { $out = [System.Security.Cryptography.ProtectedData]::Protect($bytes, $entropy, $scope) }",
  "elseif ($req.action -eq 'unprotect') { $out = [System.Security.Cryptography.ProtectedData]::Unprotect($bytes, $entropy, $scope) }",
  "else { throw 'Unsupported DPAPI action' }",
  "[Console]::Out.Write('ok:' + [Convert]::ToBase64String($out))",
].join(" ");

const WINDOWS_DRIVE_ROOT_RE = /^[A-Za-z]:[\\/]/;

function getEnvCaseInsensitive(
  env: Readonly<Record<string, string | undefined>>,
  ...names: readonly string[]
): string | undefined {
  for (const name of names) {
    const direct = env[name]?.trim();
    if (direct !== undefined && direct.length > 0) return direct;
  }
  const wanted = new Set(names.map((n) => n.toLowerCase()));
  for (const [k, v] of Object.entries(env)) {
    if (!wanted.has(k.toLowerCase())) continue;
    const trimmed = v?.trim();
    if (trimmed !== undefined && trimmed.length > 0) return trimmed;
  }
  return undefined;
}

function isSafeAbsolutePathForPlatform(rawPath: string, platform: string): boolean {
  if (rawPath.length === 0 || /[\x00-\x1f\x7f]/.test(rawPath)) return false;
  if (platform === "win32") {
    // Require a local drive-rooted path (e.g. C:\...), rejecting relative, drive-relative (\foo), and remote UNC (\\server\share) paths.
    return WINDOWS_DRIVE_ROOT_RE.test(rawPath);
  }
  return posix.isAbsolute(rawPath);
}

function basenameForPlatform(rawPath: string, platform: string): string {
  return platform === "win32" ? win32.basename(rawPath) : posix.basename(rawPath);
}

/** Validates `%LOCALAPPDATA%` on Windows (non-empty, drive-rooted, no control characters). */
export function validateWindowsLocalAppData(
  env: Readonly<Record<string, string | undefined>>,
  platform = "win32",
): string | null {
  const raw = getEnvCaseInsensitive(env, "LOCALAPPDATA", "LocalAppData");
  if (raw === undefined) return null;
  const unquoted = raw.replace(/^"(.*)"$/, "$1");
  return isSafeAbsolutePathForPlatform(unquoted, platform) ? unquoted : null;
}

/**
 * Resolves an explicit absolute path to Windows PowerShell (`powershell.exe`) without ever
 * falling back to a bare CWD-searchable `"powershell.exe"` relative binary name.
 */
export function resolveWindowsPowerShellExecutable(
  env: Readonly<Record<string, string | undefined>> = process.env,
  fileExists: (path: string) => boolean = existsSync,
): string | null {
  const sysRoot = getEnvCaseInsensitive(env, "SystemRoot", "SYSTEMROOT", "windir");
  const candidates: string[] = [];
  if (sysRoot !== undefined) {
    const cleanRoot = sysRoot.replace(/^"(.*)"$/, "$1").replace(/[\\/]+$/, "");
    if (WINDOWS_DRIVE_ROOT_RE.test(cleanRoot)) {
      candidates.push(`${cleanRoot}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe`);
    }
  }
  candidates.push("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");

  const pathEnv = getEnvCaseInsensitive(env, "PATH", "Path");
  if (pathEnv !== undefined) {
    for (const rawDir of pathEnv.split(";")) {
      const cleanDir = rawDir.trim().replace(/^"(.*)"$/, "$1").replace(/[\\/]+$/, "");
      // Never search relative or CWD entries (`.`) on Windows.
      if (!WINDOWS_DRIVE_ROOT_RE.test(cleanDir)) continue;
      candidates.push(`${cleanDir}\\powershell.exe`);
    }
  }

  const seen = new Set<string>();
  for (const candidate of candidates) {
    const key = candidate.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    if (fileExists(candidate)) return candidate;
  }
  return null;
}

export class SecretStoreError extends Error {
  readonly hint: string | undefined;
  constructor(message: string, hint?: string) {
    super(message);
    this.name = "SecretStoreError";
    this.hint = hint;
  }
}

/** Raised when a keyring session slot has passed its recorded expiry time. */
export class SessionExpiredError extends SecretStoreError {
  readonly slot: string;
  readonly expiredAt: string;
  readonly allowedOrigins: readonly string[] | null;

  constructor(slot: string, expiredAt: string, allowedOrigins: readonly string[] | null) {
    const originArg =
      allowedOrigins !== null && allowedOrigins.length > 0
        ? ` --origin ${allowedOrigins[0]}`
        : " --origin <url>";
    super(
      `Session in credential slot ${JSON.stringify(slot)} expired at ${expiredAt}`,
      `Re-run \`fst creds login ${slot}${originArg}\` to capture a fresh session.`,
    );
    this.name = "SessionExpiredError";
    this.slot = slot;
    this.expiredAt = expiredAt;
    this.allowedOrigins = allowedOrigins;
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
  options?: { readonly stdin?: string; readonly timeoutMs?: number },
) => Promise<CommandResult>;

function defaultRunner(
  command: string,
  args: readonly string[],
  options: { readonly stdin?: string; readonly timeoutMs?: number } = {},
): Promise<CommandResult> {
  const timeoutMs = options.timeoutMs ?? KEYRING_TIMEOUT_MS;
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      stdio: ["pipe", "pipe", "pipe"],
      shell: false,
      env: process.env,
    });
    let stdout = "";
    let stderr = "";
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try {
        child.kill("SIGKILL");
      } catch {
        // ignore
      }
      reject(new SecretStoreError(`Keyring command ${basename(command)} timed out after ${timeoutMs}ms`));
    }, timeoutMs);
    child.stdout.setEncoding("utf8").on("data", (d: string) => (stdout += d));
    child.stderr.setEncoding("utf8").on("data", (d: string) => (stderr += d));
    child.on("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });
    child.on("close", (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ code: code ?? 1, stdout, stderr });
    });
    child.stdin.on("error", () => {});
    child.stdin.end(options.stdin ?? "");
  });
}

function firstLine(text: string): string {
  return text.trim().split("\n")[0] || "no reason given";
}

function quoteSecurityField(field: string): string {
  if (/[\x00-\x1f\x7f"\\]/.test(field)) {
    throw new SecretStoreError(
      `${JSON.stringify(field)} contains a quote, backslash, or control character, which Keychain items cannot use`,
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
      const safeErr = firstLine(stderr).replaceAll(encoded, "[REDACTED]");
      throw new SecretStoreError(
        `macOS Keychain refused storing ${key} (${safeErr})`,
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
      ["store", `--label=Fieldstation: ${key}`, "--", ...this.#attrs(key)],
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
    const { code, stdout, stderr } = await this.#exec(["lookup", "--", ...this.#attrs(key)]);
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
    const { code, stderr } = await this.#exec(["clear", "--", ...this.#attrs(key)]);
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

function collectStringValues(raw: unknown, out: string[]): void {
  if (typeof raw === "string") {
    if (raw.length >= 4) out.push(raw);
    return;
  }
  if (Array.isArray(raw)) {
    for (const item of raw) collectStringValues(item, out);
    return;
  }
  if (typeof raw === "object" && raw !== null) {
    for (const v of Object.values(raw as Record<string, unknown>)) {
      collectStringValues(v, out);
    }
  }
}

function redactHelperError(stderr: string, secretValue?: string): string {
  const line = firstLine(stderr);
  const secretsToRedact: string[] = [];
  if (secretValue !== undefined && secretValue.length > 0) {
    secretsToRedact.push(secretValue);
    const b64 = Buffer.from(secretValue, "utf8").toString("base64");
    if (b64.length > 0) secretsToRedact.push(b64);
    try {
      const parsed = JSON.parse(secretValue) as unknown;
      collectStringValues(parsed, secretsToRedact);
    } catch {
      // Not JSON; raw and base64 values are already registered above.
    }
  }
  const redactor = new Redactor(secretsToRedact);
  return redactor.redact(line);
}

/** Validates an external secret helper executable path (must be absolute and local, no control chars). */
export function validateHelperExecutablePath(
  rawPath: string,
  envVarName = SECRET_HELPER_ENV_VAR,
  platform: string = process.platform,
): string {
  const trimmed = rawPath.trim();
  if (!isSafeAbsolutePathForPlatform(trimmed, platform)) {
    const example =
      platform === "win32" ? "C:\\tools\\fst-secret-helper.exe" : "/usr/local/bin/fst-secret-helper";
    throw new SecretStoreError(
      `${envVarName} must be an absolute path to a local executable helper (got ${JSON.stringify(rawPath)})`,
      `Set ${envVarName} to an absolute executable path (for example ${example}) or unset it to use the default OS keyring.`,
    );
  }
  return trimmed;
}

/**
 * Pluggable external-command SecretStore for user-presence-gated secret retrieval
 * (e.g., Touch ID / biometric keychain helper, 1Password CLI `op` wrapper, or hardware-key prompt).
 *
 * Protocol:
 * - Invokes the configured absolute executable directly (`shell: false`, zero arguments).
 * - Never passes secrets or keys over process `argv`; writes a single JSON request to `stdin`:
 *   `{ "schema": "fieldstation-secret-helper/1", "action": "get"|"set"|"delete", "scope": "...", "key": "...", "value"?: "..." }`
 * - On `get`, exit 44 or empty stdout means not found (`null`). Exit 0 may return either
 *   `{ "schema": "fieldstation-secret-helper/1", "found": boolean, "value"?: string }`
 *   or raw secret text on stdout (single trailing newline stripped).
 */
export class CommandSecretStore implements SecretStore {
  readonly backend: string;
  readonly #scope: string;
  readonly #helperPath: string;
  readonly #helperName: string;
  readonly #run: CommandRunner;
  readonly #timeoutMs: number;

  constructor(
    scope: string,
    helperPath: string,
    options: {
      readonly platform?: string;
      readonly runner?: CommandRunner;
      readonly timeoutMs?: number;
    } = {},
  ) {
    const platform = options.platform ?? process.platform;
    this.#scope = scope;
    this.#helperPath = validateHelperExecutablePath(helperPath, SECRET_HELPER_ENV_VAR, platform);
    this.#helperName = basenameForPlatform(this.#helperPath, platform);
    this.#run = options.runner ?? defaultRunner;
    this.#timeoutMs = options.timeoutMs ?? HELPER_TIMEOUT_MS;
    this.backend = `external helper (${this.#helperName})`;
  }

  async set(key: string, value: string): Promise<void> {
    const payload = `${JSON.stringify({
      schema: SECRET_HELPER_SCHEMA,
      action: "set",
      scope: this.#scope,
      key,
      value,
    })}\n`;
    const { code, stderr } = await this.#exec(payload, value);
    if (code !== 0) {
      throw new SecretStoreError(
        `Secret helper ${this.#helperName} refused storing ${key} (${redactHelperError(stderr, value)})`,
        `Approve the user-presence prompt or verify ${SECRET_HELPER_ENV_VAR} supports action "set".`,
      );
    }
  }

  async get(key: string): Promise<string | null> {
    const payload = `${JSON.stringify({
      schema: SECRET_HELPER_SCHEMA,
      action: "get",
      scope: this.#scope,
      key,
    })}\n`;
    const { code, stdout, stderr } = await this.#exec(payload);
    if (code === KEYCHAIN_NOT_FOUND) return null;
    if (code !== 0) {
      throw new SecretStoreError(
        `Secret helper ${this.#helperName} refused reading ${key} (${redactHelperError(stderr)})`,
        `Approve the user-presence prompt in your secret helper or verify ${SECRET_HELPER_ENV_VAR}.`,
      );
    }
    if (stdout.length === 0) return null;
    const trimmed = stdout.trim();
    if (trimmed.startsWith("{")) {
      let parsed: unknown;
      try {
        parsed = JSON.parse(trimmed) as unknown;
      } catch {
        parsed = null;
      }
      if (
        typeof parsed === "object" &&
        parsed !== null &&
        !Array.isArray(parsed) &&
        (parsed as { schema?: unknown }).schema === SECRET_HELPER_SCHEMA
      ) {
        const envObj = parsed as { found?: unknown; value?: unknown };
        if (envObj.found === false) return null;
        if (envObj.found === true && typeof envObj.value === "string") {
          return envObj.value;
        }
        throw new SecretStoreError(
          `Secret helper ${this.#helperName} returned a malformed ${SECRET_HELPER_SCHEMA} response for ${key}`,
          `Return {"schema":"${SECRET_HELPER_SCHEMA}","found":true,"value":"..."} or {"schema":"${SECRET_HELPER_SCHEMA}","found":false}.`,
        );
      }
    }
    const plain = stdout.replace(/\r?\n$/, "");
    return plain.length === 0 ? null : plain;
  }

  async delete(key: string): Promise<void> {
    const payload = `${JSON.stringify({
      schema: SECRET_HELPER_SCHEMA,
      action: "delete",
      scope: this.#scope,
      key,
    })}\n`;
    const { code, stderr } = await this.#exec(payload);
    if (code !== 0 && code !== KEYCHAIN_NOT_FOUND) {
      throw new SecretStoreError(
        `Secret helper ${this.#helperName} refused deleting ${key} (${redactHelperError(stderr)})`,
        `Approve the user-presence prompt or verify ${SECRET_HELPER_ENV_VAR} supports action "delete".`,
      );
    }
  }

  async #exec(stdin: string, secretValue?: string): Promise<CommandResult> {
    try {
      return await this.#run(this.#helperPath, [], { stdin, timeoutMs: this.#timeoutMs });
    } catch (err) {
      if (err instanceof SecretStoreError) throw err;
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "ENOENT" || code === "EACCES") {
        throw new SecretStoreError(
          `Secret helper ${this.#helperName} could not be executed (${code})`,
          `Ensure the executable configured in ${SECRET_HELPER_ENV_VAR} exists and is executable (chmod +x).`,
        );
      }
      const msg = err instanceof Error ? err.message : String(err);
      throw new SecretStoreError(
        `Secret helper ${this.#helperName} failed (${redactHelperError(msg, secretValue)})`,
        `Check ${SECRET_HELPER_ENV_VAR} and try again.`,
      );
    }
  }
}

/**
 * Windows DPAPI (`DataProtectionScope::CurrentUser`) secret store.
 *
 * Uses .NET `[System.Security.Cryptography.ProtectedData]::Protect/Unprotect` via
 * `powershell.exe -NoProfile -NonInteractive`, piping all plaintext, ciphertext, and
 * per-scope/key entropy strictly over `stdin`/`stdout` (zero secrets on `argv`).
 * Supports the full 128 KB `MAX_KEYRING_PAYLOAD_BYTES` limit (avoiding Windows
 * Credential Manager's 2,560-byte `CRED_MAX_CREDENTIAL_BLOB_SIZE` cap).
 */
export class WindowsDpapiSecretStore implements SecretStore {
  readonly backend = "Windows DPAPI (CurrentUser)";
  readonly #scope: string;
  readonly #localAppData: string | null;
  readonly #baseDir: string | null;
  readonly #powershellPath: string | null;
  readonly #run: CommandRunner;
  readonly #timeoutMs: number;
  readonly #platform: string;

  constructor(
    scope: string,
    options: {
      readonly env?: Readonly<Record<string, string | undefined>>;
      readonly baseDir?: string;
      readonly powershellPath?: string;
      readonly runner?: CommandRunner;
      readonly timeoutMs?: number;
      readonly fileExists?: (path: string) => boolean;
      readonly platform?: string;
    } = {},
  ) {
    this.#platform = options.platform ?? process.platform;
    // Canonicalize Windows drive-letter casing so C:\repo and c:\repo derive the same scope/entropy.
    this.#scope = WINDOWS_DRIVE_ROOT_RE.test(scope)
      ? `${scope[0]!.toUpperCase()}${scope.slice(1)}`
      : scope;
    const env = options.env ?? process.env;
    if (options.baseDir !== undefined && options.baseDir.trim().length > 0) {
      const trimmedBase = options.baseDir.trim();
      this.#localAppData = null;
      this.#baseDir = isSafeAbsolutePathForPlatform(trimmedBase, this.#platform)
        ? trimmedBase
        : null;
    } else {
      const validLocalAppData = validateWindowsLocalAppData(env, this.#platform);
      this.#localAppData = validLocalAppData;
      this.#baseDir =
        validLocalAppData !== null ? join(validLocalAppData, "Fieldstation", "keyring") : null;
    }
    if (options.powershellPath !== undefined && options.powershellPath.trim().length > 0) {
      this.#powershellPath = options.powershellPath.trim();
    } else {
      this.#powershellPath = resolveWindowsPowerShellExecutable(env, options.fileExists ?? existsSync);
    }
    this.#run = options.runner ?? defaultRunner;
    this.#timeoutMs = options.timeoutMs ?? KEYRING_TIMEOUT_MS;
  }

  #requireBaseDir(): string {
    if (this.#baseDir === null) {
      throw new SecretStoreError(
        "LOCALAPPDATA environment variable is missing or not a valid local absolute path; cannot locate Windows DPAPI keyring directory",
        "Ensure %LOCALAPPDATA% is set to a local drive path in your Windows session or configure FIELDSTATION_SECRET_HELPER.",
      );
    }
    return this.#baseDir;
  }

  #requirePowerShell(): string {
    if (this.#powershellPath === null) {
      throw new SecretStoreError(
        "Windows PowerShell executable (powershell.exe) was not found in SystemRoot or PATH",
        "Ensure Windows PowerShell (C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe) is installed or configure FIELDSTATION_SECRET_HELPER.",
      );
    }
    return this.#powershellPath;
  }

  #scopeHash(): string {
    return createHash("sha256")
      .update(`fieldstation-dpapi-scope-v1:${this.#scope}`, "utf8")
      .digest("hex")
      .slice(0, 32);
  }

  #slotHash(key: string): string {
    return createHash("sha256")
      .update(`fieldstation-dpapi-key-v1:${key}`, "utf8")
      .digest("hex")
      .slice(0, 32);
  }

  #entropyBase64(key: string): string {
    return createHash("sha256")
      .update(`fieldstation-dpapi-entropy-v1:${this.#scope}\0${key}`, "utf8")
      .digest("base64");
  }

  #assertNoSymlinkEscape(baseDir: string, scopeDir: string, blobPath: string): void {
    const checkNotSymlink = (p: string) => {
      try {
        if (lstatSync(p).isSymbolicLink()) {
          throw new SecretStoreError(`Refusing symlink in Windows DPAPI keyring path (${basename(p)})`);
        }
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "ENOENT") return;
        throw err;
      }
    };
    const appDir = dirname(baseDir);
    if (this.#localAppData !== null) {
      checkNotSymlink(this.#localAppData);
      checkNotSymlink(appDir);
    }
    checkNotSymlink(baseDir);
    checkNotSymlink(scopeDir);
    checkNotSymlink(blobPath);

    const assertInside = (root: string, child: string, label: string) => {
      if (!existsSync(root) || !existsSync(child)) return;
      const realRoot = realpathSync(root);
      const realChild = realpathSync(child);
      const rel = relative(realRoot, realChild);
      if (rel === "" || rel.startsWith("..") || rel.includes(`${sep}..${sep}`) || isAbsolute(rel)) {
        throw new SecretStoreError(`Windows DPAPI ${label} escapes keyring root`);
      }
    };
    if (this.#localAppData !== null) {
      assertInside(this.#localAppData, appDir, "app directory");
      assertInside(this.#localAppData, baseDir, "keyring directory");
    }
    assertInside(baseDir, scopeDir, "scope directory");
  }

  async #invokeDpapi(
    action: "protect" | "unprotect",
    dataBase64: string,
    key: string,
    secretValue?: string,
  ): Promise<string> {
    const psBin = this.#requirePowerShell();
    const psName = basenameForPlatform(psBin, "win32");
    const payload = JSON.stringify({
      action,
      data: dataBase64,
      entropy: this.#entropyBase64(key),
    });
    let res: CommandResult;
    try {
      res = await this.#run(
        psBin,
        ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", WINDOWS_DPAPI_PS_SCRIPT],
        { stdin: payload, timeoutMs: this.#timeoutMs },
      );
    } catch (err) {
      if (err instanceof SecretStoreError) throw err;
      if ((err as NodeJS.ErrnoException).code === "ENOENT") {
        throw new SecretStoreError(
          `Windows PowerShell executable (${psName}) was not found`,
          "Ensure Windows PowerShell (powershell.exe) is installed or configure FIELDSTATION_SECRET_HELPER.",
        );
      }
      const msg = err instanceof Error ? err.message : String(err);
      throw new SecretStoreError(
        `Windows DPAPI ${action} failed for ${key} (${redactHelperError(msg, secretValue)})`,
        "Verify you are signed into the same Windows user account or re-save the slot with `fst creds set`.",
      );
    }
    if (res.code !== 0) {
      throw new SecretStoreError(
        `Windows DPAPI ${action} refused ${key} (${redactHelperError(res.stderr, secretValue)})`,
        action === "unprotect"
          ? "The DPAPI blob may be corrupted or encrypted by a different Windows user; re-save with `fst creds set` or `fst creds login`."
          : "Verify your Windows user profile DPAPI keys are accessible and try again.",
      );
    }
    const rawOut = res.stdout.trim();
    const out = rawOut.startsWith("ok:") ? rawOut.slice(3) : rawOut;
    if (action === "protect" && out.length === 0) {
      throw new SecretStoreError(
        `Windows DPAPI ${action} returned empty ciphertext for ${key}`,
      );
    }
    if (out.length > 0 && !/^[A-Za-z0-9+/]+=*$/.test(out)) {
      throw new SecretStoreError(
        `Windows DPAPI ${action} returned malformed base64 output for ${key}`,
      );
    }
    if (action === "unprotect" && out.length === 0 && !rawOut.startsWith("ok:")) {
      throw new SecretStoreError(
        `Windows DPAPI ${action} returned empty output for ${key}`,
      );
    }
    return out;
  }

  async set(key: string, value: string): Promise<void> {
    const bytes = Buffer.byteLength(value, "utf8");
    if (bytes > MAX_KEYRING_PAYLOAD_BYTES) {
      throw new SecretStoreError(
        `Keyring payload for ${key} exceeds the ${MAX_KEYRING_PAYLOAD_BYTES}-byte limit (${bytes} bytes)`,
      );
    }
    const baseDir = this.#requireBaseDir();
    const scopeDir = join(baseDir, this.#scopeHash());
    const blobPath = join(scopeDir, `${this.#slotHash(key)}.dpapi`);
    this.#assertNoSymlinkEscape(baseDir, scopeDir, blobPath);

    const plaintextBase64 = Buffer.from(value, "utf8").toString("base64");
    const protectedBase64 = await this.#invokeDpapi("protect", plaintextBase64, key, value);

    mkdirSync(baseDir, { recursive: true, mode: 0o700 });
    mkdirSync(scopeDir, { recursive: true, mode: 0o700 });
    this.#assertNoSymlinkEscape(baseDir, scopeDir, blobPath);

    const tmpPath = `${blobPath}.${randomBytes(6).toString("hex")}.tmp`;
    try {
      writeFileSync(tmpPath, `${DPAPI_BLOB_HEADER}\n${protectedBase64}\n`, {
        encoding: "utf8",
        mode: 0o600,
        flag: "wx",
      });
      renameSync(tmpPath, blobPath);
    } catch (err) {
      try {
        unlinkSync(tmpPath);
      } catch {
        // ignore cleanup failure
      }
      throw new SecretStoreError(
        `Could not write Windows DPAPI blob for ${key} (${redactHelperError(err instanceof Error ? err.message : String(err), value)})`,
      );
    }
  }

  async get(key: string): Promise<string | null> {
    const baseDir = this.#requireBaseDir();
    const scopeDir = join(baseDir, this.#scopeHash());
    const blobPath = join(scopeDir, `${this.#slotHash(key)}.dpapi`);
    this.#assertNoSymlinkEscape(baseDir, scopeDir, blobPath);

    let stat;
    try {
      stat = lstatSync(blobPath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
      const code = (err as NodeJS.ErrnoException).code ?? "IO_ERROR";
      throw new SecretStoreError(`Could not inspect Windows DPAPI blob for ${key} (${code})`);
    }
    if (!stat.isFile()) {
      throw new SecretStoreError(`Windows DPAPI slot ${key} is not a regular file`);
    }
    if (stat.size > MAX_DPAPI_FILE_BYTES) {
      throw new SecretStoreError(`Windows DPAPI slot ${key} exceeds maximum safe blob size`);
    }

    let raw: string;
    try {
      raw = readFileSync(blobPath, "utf8");
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code ?? "IO_ERROR";
      throw new SecretStoreError(`Could not read Windows DPAPI blob for ${key} (${code})`);
    }
    const lines = raw.replace(/\r\n/g, "\n").split("\n").map((l) => l.trim()).filter((l) => l.length > 0);
    if (lines.length !== 2 || lines[0] !== DPAPI_BLOB_HEADER || !/^[A-Za-z0-9+/]+=*$/.test(lines[1]!)) {
      throw new SecretStoreError(
        `Windows DPAPI blob for ${key} is corrupted or has an unsupported format`,
        "Delete and re-create the slot with `fst creds delete` and `fst creds set` / `fst creds login`.",
      );
    }

    const plaintextBase64 = await this.#invokeDpapi("unprotect", lines[1]!, key);
    return Buffer.from(plaintextBase64, "base64").toString("utf8");
  }

  async delete(key: string): Promise<void> {
    const baseDir = this.#requireBaseDir();
    const scopeDir = join(baseDir, this.#scopeHash());
    const blobPath = join(scopeDir, `${this.#slotHash(key)}.dpapi`);
    this.#assertNoSymlinkEscape(baseDir, scopeDir, blobPath);
    try {
      unlinkSync(blobPath);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return;
      const code = (err as NodeJS.ErrnoException).code ?? "IO_ERROR";
      throw new SecretStoreError(`Could not delete Windows DPAPI blob for ${key} (${code})`);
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
      "Secrets are kept only in macOS Keychain, Linux libsecret, Windows DPAPI, or FIELDSTATION_SECRET_HELPER (never written to plaintext config).",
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

/** Selects the appropriate secret store backend (pluggable helper or OS keyring). */
export function createSecretStore(
  scope: string,
  options: {
    readonly env?: Readonly<Record<string, string | undefined>>;
    readonly platform?: string;
    readonly runner?: CommandRunner;
    readonly timeoutMs?: number;
  } = {},
): SecretStore {
  const env = options.env ?? process.env;
  const platform = options.platform ?? process.platform;
  const helperPath = env[SECRET_HELPER_ENV_VAR];
  if (helperPath !== undefined && helperPath.trim().length > 0) {
    return new CommandSecretStore(scope, helperPath, {
      platform,
      ...(options.runner !== undefined ? { runner: options.runner } : {}),
      ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
    });
  }
  if (platform === "darwin") {
    return new KeychainSecretStore(scope, options.runner);
  }
  if (platform === "linux") {
    const customTool = env.FIELDSTATION_SECRET_TOOL?.trim();
    const tool = customTool && customTool.startsWith("/") ? customTool : "secret-tool";
    return new LibsecretStore(scope, tool, options.runner);
  }
  if (platform === "win32") {
    return new WindowsDpapiSecretStore(scope, {
      env,
      platform,
      ...(options.runner !== undefined ? { runner: options.runner } : {}),
      ...(options.timeoutMs !== undefined ? { timeoutMs: options.timeoutMs } : {}),
    });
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

/** Non-secret capture and expiry metadata for an interactive or manual session slot. */
export interface KeyringSessionMetadata {
  readonly capturedAt: string;
  readonly expiresAt: string | null;
  readonly source: "interactive-login" | "manual";
}

/** Optional origin-bound access settings stored in the OS keyring. */
export interface KeyringAccessSettings extends AccessSettings {
  readonly allowedOrigins?: readonly string[];
  readonly session?: KeyringSessionMetadata;
}

/** Non-secret metadata summary for an OS keyring credential slot. */
export interface KeyringSlotSummary {
  readonly slot: string;
  readonly backend: string;
  readonly allowedOrigins: readonly string[] | null;
  readonly hasBasicAuth: boolean;
  readonly hasFormLogin: boolean;
  readonly headerNames: readonly string[];
  readonly cookieCount: number;
  readonly storageOriginCount: number;
  readonly storageKeyCount: number;
  readonly hiddenCredentialCount: number;
  readonly session: {
    readonly capturedAt: string;
    readonly expiresAt: string | null;
    readonly expired: boolean;
    readonly source: "interactive-login" | "manual";
  } | null;
  readonly expiresAt: string | null;
  readonly expired: boolean;
}

function toUtcIsoSeconds(ms: number): string {
  return new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
}

function parseIsoTimestampMs(raw: unknown, fieldName: string): number {
  if (typeof raw !== "string" || raw.trim() === "") {
    throw new SecretStoreError(`${fieldName} must be an ISO-8601 timestamp string`);
  }
  const ms = Date.parse(raw);
  if (!Number.isFinite(ms)) {
    throw new SecretStoreError(`${fieldName} must be a valid ISO-8601 timestamp string`);
  }
  return ms;
}

function validateStorageMap(raw: unknown, label: string): Record<string, string> {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new SecretStoreError(`${label} must be a string-to-string object`);
  }
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw as Record<string, unknown>)) {
    if (typeof v !== "string") {
      throw new SecretStoreError(`${label}[${JSON.stringify(k)}] must be a string`);
    }
    out[k] = v;
  }
  return out;
}

/** Validates untrusted `KeyringAccessSettings` before storing in OS keyring. */
export function validateKeyringAccessSettings(raw: unknown): KeyringAccessSettings {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new SecretStoreError("Credential payload must be a JSON object");
  }
  const rec = raw as Record<string, unknown>;
  const allowedKeys = new Set(["basicAuth", "headers", "cookies", "storage", "formLogin", "allowedOrigins", "session"]);
  for (const k of Object.keys(rec)) {
    if (!allowedKeys.has(k)) {
      throw new SecretStoreError(`Unknown credential field ${JSON.stringify(k)}`);
    }
  }

  let basicAuth: AccessSettings["basicAuth"];
  if (rec.basicAuth !== undefined) {
    if (typeof rec.basicAuth !== "object" || rec.basicAuth === null || Array.isArray(rec.basicAuth)) {
      throw new SecretStoreError("basicAuth must be an object with username and password");
    }
    const ba = rec.basicAuth as Record<string, unknown>;
    if (typeof ba.username !== "string" || ba.username === "" || typeof ba.password !== "string" || ba.password === "") {
      throw new SecretStoreError("basicAuth requires non-empty username and password strings");
    }
    basicAuth = { username: ba.username, password: ba.password };
  }

  let headers: Record<string, string> | undefined;
  if (rec.headers !== undefined) {
    if (typeof rec.headers !== "object" || rec.headers === null || Array.isArray(rec.headers)) {
      throw new SecretStoreError("headers must be a string-to-string object");
    }
    headers = {};
    for (const [k, v] of Object.entries(rec.headers as Record<string, unknown>)) {
      if (k.trim() === "" || typeof v !== "string" || v === "") {
        throw new SecretStoreError(`Header ${JSON.stringify(k)} must map to a non-empty string`);
      }
      if (/[\r\n]/.test(k) || /[\r\n]/.test(v)) {
        throw new SecretStoreError(`Header ${JSON.stringify(k)} must not contain line breaks`);
      }
      headers[k] = v;
    }
  }

  let allowedOrigins: string[] | undefined;
  if (rec.allowedOrigins !== undefined) {
    if (!Array.isArray(rec.allowedOrigins) || !rec.allowedOrigins.every((x) => typeof x === "string")) {
      throw new SecretStoreError("allowedOrigins must be an array of http(s) origin URLs");
    }
    if (rec.allowedOrigins.length === 0) {
      throw new SecretStoreError(
        "allowedOrigins cannot be empty (omit allowedOrigins only if intentionally unrestricted, or specify at least one http(s) origin)",
      );
    }
    allowedOrigins = [];
    for (const rawOrigin of rec.allowedOrigins) {
      let parsedOrigin: URL;
      try {
        parsedOrigin = new URL(rawOrigin);
      } catch {
        throw new SecretStoreError("Invalid allowedOrigin entry: expected http:// or https:// URL");
      }
      if (parsedOrigin.protocol !== "http:" && parsedOrigin.protocol !== "https:") {
        throw new SecretStoreError("Invalid allowedOrigin entry: expected http:// or https:// URL");
      }
      if (parsedOrigin.username !== "" || parsedOrigin.password !== "") {
        throw new SecretStoreError("allowedOrigins must not contain embedded URL credentials");
      }
      const norm = parsedOrigin.origin;
      if (!allowedOrigins.includes(norm)) allowedOrigins.push(norm);
    }
  }

  const allowedSet = allowedOrigins !== undefined && allowedOrigins.length > 0 ? new Set(allowedOrigins) : null;

  let cookies: AccessSettings["cookies"];
  if (rec.cookies !== undefined) {
    if (!Array.isArray(rec.cookies)) {
      throw new SecretStoreError("cookies must be an array");
    }
    const validatedCookies: NonNullable<AccessSettings["cookies"]>[number][] = [];
    for (const item of rec.cookies) {
      if (typeof item !== "object" || item === null || Array.isArray(item)) {
        throw new SecretStoreError("Each cookie entry must be an object");
      }
      const c = item as Record<string, unknown>;
      if (typeof c.name !== "string" || c.name === "" || typeof c.value !== "string" || c.value === "") {
        throw new SecretStoreError("Each cookie requires non-empty name and value strings");
      }
      if (/[\x00-\x1f\x7f;]/.test(c.name)) {
        throw new SecretStoreError(`Cookie ${JSON.stringify(c.name)} contains invalid control characters or ';'`);
      }
      if (/[\x00-\x1f\x7f]/.test(c.value)) {
        throw new SecretStoreError(`Cookie ${JSON.stringify(c.name)} value contains invalid control characters`);
      }
      if (typeof c.url !== "string" || normalizeOrigin(c.url) === "null") {
        throw new SecretStoreError(`Cookie ${JSON.stringify(c.name)} requires a valid http(s) url`);
      }
      const parsedCookieUrl = new URL(c.url);
      if (parsedCookieUrl.username !== "" || parsedCookieUrl.password !== "" || parsedCookieUrl.search !== "" || parsedCookieUrl.hash !== "") {
        throw new SecretStoreError(
          `Cookie ${JSON.stringify(c.name)} url must not contain embedded credentials, query strings, or hash fragments`,
        );
      }
      if (allowedSet !== null && !allowedSet.has(parsedCookieUrl.origin)) {
        throw new SecretStoreError(
          `Cookie ${JSON.stringify(c.name)} origin ${parsedCookieUrl.origin} is not in allowedOrigins`,
        );
      }
      if (c.sameSite !== undefined && c.sameSite !== "Strict" && c.sameSite !== "Lax" && c.sameSite !== "None") {
        throw new SecretStoreError(`Cookie ${JSON.stringify(c.name)} has invalid sameSite`);
      }
      const effectiveSecure = typeof c.secure === "boolean" ? c.secure : parsedCookieUrl.protocol === "https:";
      if (c.sameSite === "None" && !effectiveSecure) {
        throw new SecretStoreError(`Cookie ${JSON.stringify(c.name)} with sameSite="None" requires secure: true`);
      }
      if (c.expires !== undefined && (typeof c.expires !== "number" || !Number.isFinite(c.expires) || c.expires <= 0)) {
        throw new SecretStoreError(`Cookie ${JSON.stringify(c.name)} expires must be a positive Unix timestamp in seconds`);
      }
      validatedCookies.push({
        name: c.name,
        value: c.value,
        url: c.url,
        ...(typeof c.httpOnly === "boolean" ? { httpOnly: c.httpOnly } : {}),
        ...(typeof c.secure === "boolean" ? { secure: c.secure } : {}),
        ...(c.sameSite !== undefined ? { sameSite: c.sameSite } : {}),
        ...(typeof c.expires === "number" ? { expires: c.expires } : {}),
      });
    }
    cookies = validatedCookies;
  }

  let storage: OriginStorageEntry[] | undefined;
  if (rec.storage !== undefined) {
    if (!Array.isArray(rec.storage)) {
      throw new SecretStoreError("storage must be an array of origin-scoped storage entries");
    }
    const validatedStorage: OriginStorageEntry[] = [];
    const seenStorageOrigins = new Set<string>();
    for (const item of rec.storage) {
      if (typeof item !== "object" || item === null || Array.isArray(item)) {
        throw new SecretStoreError("Each storage entry must be an object");
      }
      const s = item as Record<string, unknown>;
      if (typeof s.origin !== "string" || normalizeOrigin(s.origin) === "null") {
        throw new SecretStoreError("Each storage entry requires a valid http(s) origin");
      }
      const parsedStorageOrigin = new URL(s.origin);
      if (parsedStorageOrigin.username !== "" || parsedStorageOrigin.password !== "") {
        throw new SecretStoreError("Storage origin must not contain embedded URL credentials");
      }
      const normOrigin = parsedStorageOrigin.origin;
      if (allowedSet !== null && !allowedSet.has(normOrigin)) {
        throw new SecretStoreError(`Storage origin ${normOrigin} is not in allowedOrigins`);
      }
      if (seenStorageOrigins.has(normOrigin)) {
        throw new SecretStoreError(`Duplicate storage entry for origin ${normOrigin}`);
      }
      seenStorageOrigins.add(normOrigin);

      const localStorage =
        s.localStorage !== undefined ? validateStorageMap(s.localStorage, `storage[${normOrigin}].localStorage`) : undefined;
      const sessionStorage =
        s.sessionStorage !== undefined ? validateStorageMap(s.sessionStorage, `storage[${normOrigin}].sessionStorage`) : undefined;
      const hasLocal = localStorage !== undefined && Object.keys(localStorage).length > 0;
      const hasSession = sessionStorage !== undefined && Object.keys(sessionStorage).length > 0;
      if (!hasLocal && !hasSession) {
        throw new SecretStoreError(`Storage entry for ${normOrigin} must include non-empty localStorage or sessionStorage`);
      }
      validatedStorage.push({
        origin: normOrigin,
        ...(hasLocal ? { localStorage } : {}),
        ...(hasSession ? { sessionStorage } : {}),
      });
    }
    storage = validatedStorage;
  }

  let formLogin: FormLoginCredentials | undefined;
  if (rec.formLogin !== undefined) {
    if (typeof rec.formLogin !== "object" || rec.formLogin === null || Array.isArray(rec.formLogin)) {
      throw new SecretStoreError("formLogin must be an object with username and password");
    }
    const fl = rec.formLogin as Record<string, unknown>;
    const allowedFormKeys = new Set(["username", "password", "totpSecret", "extraFields"]);
    for (const k of Object.keys(fl)) {
      if (!allowedFormKeys.has(k)) {
        throw new SecretStoreError(`Unknown formLogin field ${JSON.stringify(k)}`);
      }
    }
    if (typeof fl.username !== "string" || fl.username === "" || typeof fl.password !== "string" || fl.password === "") {
      throw new SecretStoreError("formLogin requires non-empty username and password strings");
    }
    if (/[\x00-\x1f\x7f]/.test(fl.username) || /[\x00-\x1f\x7f]/.test(fl.password)) {
      throw new SecretStoreError("formLogin username and password must not contain control characters");
    }
    let totpSecret: string | undefined;
    if (fl.totpSecret !== undefined) {
      if (typeof fl.totpSecret !== "string") {
        throw new SecretStoreError("formLogin.totpSecret must be a Base32 string");
      }
      const cleaned = fl.totpSecret.replace(/[\s-]+/g, "").toUpperCase();
      const unpadded = cleaned.replace(/=+$/, "");
      if (unpadded.length < 16 || !/^[A-Z2-7]+=*$/.test(cleaned)) {
        throw new SecretStoreError("formLogin.totpSecret must be a valid Base32 secret (at least 16 unpadded characters)");
      }
      totpSecret = cleaned;
    }
    let extraFields: Record<string, string> | undefined;
    if (fl.extraFields !== undefined) {
      if (typeof fl.extraFields !== "object" || fl.extraFields === null || Array.isArray(fl.extraFields)) {
        throw new SecretStoreError("formLogin.extraFields must be a string-to-string object");
      }
      extraFields = {};
      for (const [k, v] of Object.entries(fl.extraFields as Record<string, unknown>)) {
        if (!SLOT_NAME_PATTERN.test(k) || typeof v !== "string" || v === "" || /[\x00-\x1f\x7f]/.test(v)) {
          throw new SecretStoreError(`formLogin.extraFields[${JSON.stringify(k)}] must be a non-empty string without control characters`);
        }
        extraFields[k] = v;
      }
      if (Object.keys(extraFields).length === 0) extraFields = undefined;
    }
    formLogin = {
      username: fl.username,
      password: fl.password,
      ...(totpSecret !== undefined ? { totpSecret } : {}),
      ...(extraFields !== undefined ? { extraFields } : {}),
    };
  }

  let session: KeyringSessionMetadata | undefined;
  if (rec.session !== undefined) {
    if (typeof rec.session !== "object" || rec.session === null || Array.isArray(rec.session)) {
      throw new SecretStoreError("session metadata must be an object");
    }
    const sm = rec.session as Record<string, unknown>;
    const capturedMs = parseIsoTimestampMs(sm.capturedAt, "session.capturedAt");
    let expiresAt: string | null = null;
    if (sm.expiresAt !== null && sm.expiresAt !== undefined) {
      const expMs = parseIsoTimestampMs(sm.expiresAt, "session.expiresAt");
      expiresAt = toUtcIsoSeconds(expMs);
    }
    if (sm.source !== "interactive-login" && sm.source !== "manual") {
      throw new SecretStoreError('session.source must be "interactive-login" or "manual"');
    }
    session = {
      capturedAt: toUtcIsoSeconds(capturedMs),
      expiresAt,
      source: sm.source,
    };
  }

  if (
    basicAuth === undefined &&
    (headers === undefined || Object.keys(headers).length === 0) &&
    (cookies === undefined || cookies.length === 0) &&
    (storage === undefined || storage.length === 0) &&
    formLogin === undefined
  ) {
    throw new SecretStoreError("Credential payload must include at least one of basicAuth, headers, cookies, storage, or formLogin");
  }

  const result: KeyringAccessSettings = {
    ...(basicAuth !== undefined ? { basicAuth } : {}),
    ...(headers !== undefined ? { headers } : {}),
    ...(cookies !== undefined ? { cookies } : {}),
    ...(storage !== undefined && storage.length > 0 ? { storage } : {}),
    ...(formLogin !== undefined ? { formLogin } : {}),
    ...(allowedOrigins !== undefined && allowedOrigins.length > 0 ? { allowedOrigins } : {}),
    ...(session !== undefined ? { session } : {}),
  };
  if (Buffer.byteLength(JSON.stringify(result), "utf8") > MAX_KEYRING_PAYLOAD_BYTES) {
    throw new SecretStoreError(
      `Credential payload exceeds OS keyring limit (${MAX_KEYRING_PAYLOAD_BYTES} bytes)`,
    );
  }
  return result;
}

/** Saves per-profile/origin `AccessSettings` into the OS keyring under `slot:<name>`. */
export async function saveAccessToKeyring(
  store: SecretStore,
  slot: string,
  access: KeyringAccessSettings,
): Promise<void> {
  const safe = validateCredentialSlotName(slot);
  const validated = validateKeyringAccessSettings(access);
  await store.set(`slot:${safe}`, JSON.stringify(validated));
}

/** Removes a credential slot from the OS keyring. */
export async function deleteAccessFromKeyring(store: SecretStore, slot: string): Promise<void> {
  const safe = validateCredentialSlotName(slot);
  await store.delete(`slot:${safe}`);
}

function evaluateSlotExpiry(
  access: AccessSettings,
  session: KeyringSessionMetadata | null,
  nowMs: number,
): { readonly expiresAt: string | null; readonly expired: boolean; readonly expiredAt: string | null } {
  const finiteCookieExpiriesMs = (access.cookies ?? [])
    .map((c) => c.expires)
    .filter((e): e is number => typeof e === "number" && Number.isFinite(e) && e > 0)
    .map((sec) => Math.floor(sec * 1000));
  const earliestCookieMs = finiteCookieExpiriesMs.length > 0 ? Math.min(...finiteCookieExpiriesMs) : null;
  const sessionExpiryMs =
    session !== null && session.expiresAt !== null ? parseIsoTimestampMs(session.expiresAt, "session.expiresAt") : null;
  const hasNonCookieAuth =
    access.basicAuth !== undefined ||
    Object.keys(access.headers ?? {}).length > 0 ||
    (access.storage?.length ?? 0) > 0 ||
    access.formLogin !== undefined;

  if (sessionExpiryMs !== null && sessionExpiryMs <= nowMs) {
    const expiredIso = toUtcIsoSeconds(sessionExpiryMs);
    return { expiresAt: expiredIso, expired: true, expiredAt: expiredIso };
  }
  if (session?.source === "interactive-login" && earliestCookieMs !== null && earliestCookieMs <= nowMs) {
    const expiredIso = toUtcIsoSeconds(earliestCookieMs);
    return { expiresAt: expiredIso, expired: true, expiredAt: expiredIso };
  }
  if (
    !hasNonCookieAuth &&
    access.cookies !== undefined &&
    access.cookies.length > 0 &&
    finiteCookieExpiriesMs.length === access.cookies.length &&
    finiteCookieExpiriesMs.every((ms) => ms <= nowMs)
  ) {
    const latestMs = Math.max(...finiteCookieExpiriesMs);
    const expiredIso = toUtcIsoSeconds(latestMs);
    return { expiresAt: expiredIso, expired: true, expiredAt: expiredIso };
  }

  // Slot is currently live: compute the next relevant expiry timestamp consistently.
  let effectiveExpiryMs: number | null = sessionExpiryMs;
  if (session?.source === "interactive-login" && earliestCookieMs !== null) {
    effectiveExpiryMs = effectiveExpiryMs !== null ? Math.min(effectiveExpiryMs, earliestCookieMs) : earliestCookieMs;
  } else if (
    !hasNonCookieAuth &&
    access.cookies !== undefined &&
    access.cookies.length > 0 &&
    finiteCookieExpiriesMs.length === access.cookies.length
  ) {
    const latestLiveMs = Math.max(...finiteCookieExpiriesMs);
    effectiveExpiryMs = effectiveExpiryMs !== null ? Math.min(effectiveExpiryMs, latestLiveMs) : latestLiveMs;
  }

  return {
    expiresAt: effectiveExpiryMs !== null ? toUtcIsoSeconds(effectiveExpiryMs) : null,
    expired: false,
    expiredAt: null,
  };
}

function countStorageKeys(storage: readonly OriginStorageEntry[] | undefined): number {
  let count = 0;
  for (const entry of storage ?? []) {
    count += Object.keys(entry.localStorage ?? {}).length;
    count += Object.keys(entry.sessionStorage ?? {}).length;
  }
  return count;
}

/**
 * Inspects a stored keyring slot and returns non-secret metadata only (or null if absent).
 * Enforces `expectedOrigin` binding if provided.
 */
export async function inspectAccessInKeyring(
  store: SecretStore,
  slot: string,
  expectedOrigin?: string,
  options: { readonly now?: () => string } = {},
): Promise<KeyringSlotSummary | null> {
  const safe = validateCredentialSlotName(slot);
  const raw = await store.get(`slot:${safe}`);
  if (raw === null) return null;
  const loaded = parseKeyringSlotPayload(safe, raw, expectedOrigin);
  const nowMs = options.now !== undefined ? Date.parse(options.now()) : Date.now();
  const expiry = evaluateSlotExpiry(loaded.access, loaded.session, nowMs);
  return {
    slot: safe,
    backend: store.backend,
    allowedOrigins: loaded.allowedOrigins,
    hasBasicAuth: loaded.access.basicAuth !== undefined,
    hasFormLogin: loaded.access.formLogin !== undefined,
    headerNames: Object.keys(loaded.access.headers ?? {}).sort(),
    cookieCount: loaded.access.cookies?.length ?? 0,
    storageOriginCount: loaded.access.storage?.length ?? 0,
    storageKeyCount: countStorageKeys(loaded.access.storage),
    hiddenCredentialCount: countHiddenCredentials(loaded.access),
    session:
      loaded.session !== null
        ? {
            capturedAt: loaded.session.capturedAt,
            expiresAt: expiry.expiresAt,
            expired: expiry.expired,
            source: loaded.session.source,
          }
        : null,
    expiresAt: expiry.expiresAt,
    expired: expiry.expired,
  };
}

function parseKeyringSlotPayload(
  safeSlot: string,
  raw: string,
  expectedOrigins?: string | readonly string[],
): {
  readonly access: AccessSettings;
  readonly allowedOrigins: readonly string[] | null;
  readonly session: KeyringSessionMetadata | null;
} {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw) as unknown;
  } catch {
    throw new SecretStoreError(`Keyring slot ${safeSlot} does not hold valid JSON access settings`);
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new SecretStoreError(`Keyring slot ${safeSlot} must hold a JSON object`);
  }
  const rec = parsed as Record<string, unknown>;
  let allowedOrigins: readonly string[] | null = null;
  if (rec.allowedOrigins !== undefined) {
    if (!Array.isArray(rec.allowedOrigins) || !rec.allowedOrigins.every((x) => typeof x === "string")) {
      throw new SecretStoreError(`Keyring slot ${safeSlot} has invalid allowedOrigins`);
    }
    allowedOrigins = rec.allowedOrigins.map(normalizeOrigin).filter((o) => o !== "null");
    if (allowedOrigins.length === 0) {
      throw new SecretStoreError(`Keyring slot ${safeSlot} has empty allowedOrigins`);
    }
    if (expectedOrigins !== undefined) {
      const targets = typeof expectedOrigins === "string" ? [expectedOrigins] : expectedOrigins;
      const allowed = new Set(allowedOrigins);
      for (const rawTarget of targets) {
        const target = normalizeOrigin(rawTarget);
        if (target === "null" || !allowed.has(target)) {
          throw new SecretStoreError(
            `Keyring slot ${safeSlot} is bound to ${allowedOrigins.join(", ")} and cannot be used for ${target}`,
          );
        }
      }
    }
  }
  const { allowedOrigins: _origins, session: rawSession, ...access } = rec;
  let session: KeyringSessionMetadata | null = null;
  if (rawSession !== undefined && rawSession !== null) {
    if (typeof rawSession !== "object" || Array.isArray(rawSession)) {
      throw new SecretStoreError(`Keyring slot ${safeSlot} has invalid session metadata`);
    }
    const sm = rawSession as Record<string, unknown>;
    const capturedMs = parseIsoTimestampMs(sm.capturedAt, `Keyring slot ${safeSlot} session.capturedAt`);
    let expiresAt: string | null = null;
    if (sm.expiresAt !== null && sm.expiresAt !== undefined) {
      const expMs = parseIsoTimestampMs(sm.expiresAt, `Keyring slot ${safeSlot} session.expiresAt`);
      expiresAt = toUtcIsoSeconds(expMs);
    }
    if (sm.source !== "interactive-login" && sm.source !== "manual") {
      throw new SecretStoreError(`Keyring slot ${safeSlot} has invalid session.source`);
    }
    session = {
      capturedAt: toUtcIsoSeconds(capturedMs),
      expiresAt,
      source: sm.source,
    };
  }
  return { access: access as AccessSettings, allowedOrigins, session };
}

/**
 * Loads per-profile `AccessSettings` from the OS keyring under `slot:<name>`, or null if absent.
 * When `expectedOrigins` is passed and the stored slot binds `allowedOrigins`, refuses any mismatch.
 * Fails closed with `SessionExpiredError` when the stored session has expired (unless `allowExpired: true`).
 */
export async function loadAccessFromKeyring(
  store: SecretStore,
  slot: string,
  expectedOrigins?: string | readonly string[],
  options: {
    readonly now?: () => string;
    readonly allowExpired?: boolean;
    /** When true, refuse slots that do not carry an explicit `allowedOrigins` binding. */
    readonly requireExplicitOriginBinding?: boolean;
  } = {},
): Promise<AccessSettings | null> {
  const safe = validateCredentialSlotName(slot);
  const raw = await store.get(`slot:${safe}`);
  if (raw === null) return null;
  const loaded = parseKeyringSlotPayload(safe, raw, expectedOrigins);
  if (options.requireExplicitOriginBinding === true && loaded.allowedOrigins === null) {
    throw new SecretStoreError(
      `Keyring slot ${safe} has no explicit allowedOrigins binding and cannot be used with wildcard --auto-url discovery (re-save the slot with --origin <exact-preview-origin>)`,
    );
  }
  if (options.allowExpired !== true) {
    const nowMs = options.now !== undefined ? Date.parse(options.now()) : Date.now();
    const expiry = evaluateSlotExpiry(loaded.access, loaded.session, nowMs);
    if (expiry.expired) {
      throw new SessionExpiredError(safe, expiry.expiredAt ?? expiry.expiresAt ?? "unknown time", loaded.allowedOrigins);
    }
    if (loaded.access.cookies !== undefined) {
      const liveCookies = loaded.access.cookies.filter(
        (c) => c.expires === undefined || Math.floor(c.expires * 1000) > nowMs,
      );
      if (liveCookies.length !== loaded.access.cookies.length) {
        const { cookies: _dropped, ...rest } = loaded.access;
        return liveCookies.length > 0 ? { ...rest, cookies: liveCookies } : rest;
      }
    }
  }
  return loaded.access;
}

/**
 * Returns true when an existing keyring slot carries interactive/cookie/storage session
 * state eligible for `--refresh-on-expiry` (never true for static-only basicAuth, headers,
 * or formLogin slots).
 */
export async function isRefreshableSessionSlot(
  store: SecretStore,
  slot: string,
  expectedOrigins?: string | readonly string[],
): Promise<boolean> {
  const safe = validateCredentialSlotName(slot);
  const raw = await store.get(`slot:${safe}`);
  if (raw === null) return false;
  const loaded = parseKeyringSlotPayload(safe, raw, expectedOrigins);
  return (
    loaded.session !== null ||
    (loaded.access.cookies !== undefined && loaded.access.cookies.length > 0) ||
    (loaded.access.storage !== undefined && loaded.access.storage.length > 0)
  );
}

/**
 * Merges a freshly captured interactive login session (`cookies`, `storage`, `session`)
 * into an existing keyring slot without destroying static credentials (`headers`,
 * `basicAuth`, `formLogin`) or existing `allowedOrigins` bindings.
 */
export async function saveRefreshedSessionToKeyring(
  store: SecretStore,
  slot: string,
  capturedAccess: KeyringAccessSettings,
  expectedOrigins?: string | readonly string[],
): Promise<void> {
  const safe = validateCredentialSlotName(slot);
  const existingRaw = await store.get(`slot:${safe}`);
  if (existingRaw === null) {
    await saveAccessToKeyring(store, safe, capturedAccess);
    return;
  }
  const existing = parseKeyringSlotPayload(safe, existingRaw, expectedOrigins);
  const mergedAllowedOrigins =
    existing.allowedOrigins !== null && existing.allowedOrigins.length > 0
      ? [...existing.allowedOrigins]
      : capturedAccess.allowedOrigins;
  const merged: KeyringAccessSettings = {
    ...(existing.access.basicAuth !== undefined ? { basicAuth: existing.access.basicAuth } : {}),
    ...(existing.access.headers !== undefined ? { headers: existing.access.headers } : {}),
    ...(existing.access.formLogin !== undefined ? { formLogin: existing.access.formLogin } : {}),
    ...(capturedAccess.cookies !== undefined ? { cookies: capturedAccess.cookies } : {}),
    ...(capturedAccess.storage !== undefined ? { storage: capturedAccess.storage } : {}),
    ...(capturedAccess.session !== undefined ? { session: capturedAccess.session } : {}),
    ...(mergedAllowedOrigins !== undefined ? { allowedOrigins: mergedAllowedOrigins } : {}),
  };
  await saveAccessToKeyring(store, safe, merged);
}
