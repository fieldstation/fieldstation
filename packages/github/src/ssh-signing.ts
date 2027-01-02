// Standard OpenSSH signing (`ssh-keygen -Y sign`) and boundary verification
// (`ssh-keygen -Y verify`) for operator judgments and `fieldstation-evidence/1`
// bundles.
//
// Works out of the box with hardware-backed and agent-backed SSH signers
// (YubiKey `ed25519-sk`, 1Password SSH Agent, macOS Secure Enclave / Secretive,
// and standard SSH keys) via `SSH_AUTH_SOCK` / `user.signingkey`.
//
// Security invariants:
// - Always invokes `ssh-keygen` directly (`shell: false`), piping payloads via stdin.
// - Never persists raw signature blobs, private keys, or emails into ledgers.
// - Validates non-PII `SHA256:...` fingerprints and non-PII principal slugs.

import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { dirname, isAbsolute, join, resolve } from 'node:path';

import {
  ATTESTATION_NAMESPACES,
  ATTESTATION_PRINCIPAL_RE,
  DETACHED_SSH_SIGNATURE_SCHEMA,
  SSH_ATTESTATION_SCHEME,
  SSH_AUDIT_PACK_NAMESPACE,
  SSH_AUDIT_WINDOW_NAMESPACE,
  SSH_EVIDENCE_NAMESPACE,
  SSH_JUDGMENT_NAMESPACE,
  SSH_KEY_FINGERPRINT_RE,
  SAFE_CHANGE_SEGMENT_RE,
  canonicalSignaturePayload,
  canonicalize,
  utcSeconds,
  type AttestationNamespace,
  type AttestationVerifier,
  type AuditPackSignaturePayload,
  type AuditWindowSignaturePayload,
  type ChangeId,
  type DetachedSshSignature,
  type EvidenceSignaturePayload,
  type JudgmentSignaturePayload,
  type OperatorAttestation,
  type SignablePayload,
} from '@fieldstationsh/core';

import { containsSecret } from './config.ts';
import { sha256Hex } from './hash.ts';

export const SIGNING_KEY_ENV_VAR = 'FIELDSTATION_SIGNING_KEY' as const;
export const ALLOWED_SIGNERS_ENV_VAR = 'FIELDSTATION_ALLOWED_SIGNERS' as const;

const SSH_KEYGEN_TIMEOUT_MS = 60_000;
const MAX_SSH_SIGNATURE_BYTES = 16 * 1024;
const CONTROL_CHARS_RE = /[\x00-\x1f\x7f]/;
const LITERAL_PUBKEY_RE = /^(?:key::)?((?:ssh-|sk-ssh-|ecdsa-sha2-|sk-ecdsa-sha2-)\S+\s+[A-Za-z0-9+/=]+(?:\s+[^\r\n]*)?)$/;
const FINGERPRINT_IN_OUTPUT_RE = /(?:^|\s)(SHA256:[A-Za-z0-9+/]{43})(?:$|\s)/;
const SSH_SIG_BEGIN = '-----BEGIN SSH SIGNATURE-----';
const SSH_SIG_END = '-----END SSH SIGNATURE-----';

const ENVELOPE_KEYS = ['schema', 'namespace', 'payload', 'payload_sha256', 'key_fingerprint', 'ssh_signature'] as const;
const JUDGMENT_PAYLOAD_KEYS = [
  'schema',
  'kind',
  'change',
  'head_sha',
  'item_id',
  'obligation_id',
  'actor_id',
  'run_by',
  'value',
  'covers_whole_criterion',
  'scope_sha256',
  'reason_sha256',
  'evidence_ids',
  'bundle_sha256',
  'signed_at',
] as const;
const JUDGMENT_CHANGE_KEYS = ['host', 'owner', 'repo', 'number'] as const;
const EVIDENCE_PAYLOAD_KEYS = [
  'schema',
  'change',
  'head_sha',
  'checked_sha',
  'run_id',
  'bundle_sha256',
  'signed_by_actor',
  'signed_at',
] as const;
const EVIDENCE_CHANGE_KEYS = ['host', 'repo', 'pr'] as const;
const AUDIT_PACK_PAYLOAD_KEYS = [
  'schema',
  'change',
  'head_sha',
  'landed_sha',
  'ledger_head_seq',
  'ledger_head_hash',
  'manifest_sha256',
  'predicate_sha256',
  'signed_at',
] as const;

function hasExactKeys(obj: Record<string, unknown>, allowed: readonly string[]): boolean {
  const keys = Object.keys(obj);
  if (keys.length !== allowed.length) return false;
  return allowed.every((k) => Object.prototype.hasOwnProperty.call(obj, k));
}

export interface SshKeygenExecResult {
  readonly status: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly errorCode?: string;
}

export type SshKeygenRunner = (
  args: readonly string[],
  options?: { readonly stdin?: string; readonly env?: Readonly<Record<string, string | undefined>> },
) => SshKeygenExecResult;

export interface SshSignOptions {
  readonly signingKey?: string;
  readonly cwd?: string;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly runSshKeygen?: SshKeygenRunner;
  readonly readGitConfig?: (key: string, cwd: string, env: Readonly<Record<string, string | undefined>>) => string | null;
}

export interface SshVerifyOptions {
  readonly expectedNamespace: AttestationNamespace;
  readonly expectedHeadSha: string;
  readonly allowedSignersPath: string;
  readonly verifiedBy: AttestationVerifier;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly runSshKeygen?: SshKeygenRunner;
}

const WIN32_OS_ENV_KEYS = [
  'SystemRoot',
  'SystemDrive',
  'WINDIR',
  'ComSpec',
  'PATHEXT',
  'TEMP',
  'TMP',
  'USERPROFILE',
  'HOMEDRIVE',
  'HOMEPATH',
  'USERNAME',
  'USERDOMAIN',
  'APPDATA',
  'LOCALAPPDATA',
  'ProgramData',
  'ALLUSERSPROFILE',
  'OS',
] as const;

function resolveSubprocessEnv(
  env?: Readonly<Record<string, string | undefined>>,
): NodeJS.ProcessEnv {
  if (env === undefined) return process.env;
  const merged: NodeJS.ProcessEnv = { ...env };
  const hasPath = Object.keys(merged).some((k) => k.toLowerCase() === 'path' && merged[k] !== undefined);
  if (!hasPath) {
    const hostPath = process.env.PATH ?? process.env.Path;
    if (hostPath !== undefined) merged.PATH = hostPath;
  }
  if (process.platform === 'win32') {
    for (const key of WIN32_OS_ENV_KEYS) {
      const hasKey = Object.keys(merged).some((k) => k.toLowerCase() === key.toLowerCase() && merged[k] !== undefined);
      if (!hasKey && process.env[key] !== undefined) {
        merged[key] = process.env[key];
      }
    }
  }
  return merged;
}

export function defaultRunSshKeygen(
  args: readonly string[],
  options: { readonly stdin?: string; readonly env?: Readonly<Record<string, string | undefined>> } = {},
): SshKeygenExecResult {
  try {
    const stdout = execFileSync('ssh-keygen', args, {
      input: options.stdin,
      encoding: 'utf8',
      stdio: ['pipe', 'pipe', 'pipe'],
      timeout: SSH_KEYGEN_TIMEOUT_MS,
      env: resolveSubprocessEnv(options.env),
    });
    return { status: 0, stdout, stderr: '' };
  } catch (e) {
    const err = e as { status?: number | null; stdout?: Buffer | string; stderr?: Buffer | string; code?: string };
    return {
      status: typeof err.status === 'number' ? err.status : 1,
      stdout: typeof err.stdout === 'string' ? err.stdout : Buffer.isBuffer(err.stdout) ? err.stdout.toString('utf8') : '',
      stderr: typeof err.stderr === 'string' ? err.stderr : Buffer.isBuffer(err.stderr) ? err.stderr.toString('utf8') : '',
      ...(typeof err.code === 'string' ? { errorCode: err.code } : {}),
    };
  }
}

function defaultReadGitConfig(
  key: string,
  cwd: string,
  env: Readonly<Record<string, string | undefined>>,
): string | null {
  try {
    const out = execFileSync('git', ['config', '--get', key], {
      cwd,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 5_000,
      env: resolveSubprocessEnv(env),
    }).trim();
    return out.length > 0 ? out : null;
  } catch {
    return null;
  }
}

/** True only when running inside an authenticated GitHub Actions workflow for `change`. */
export function isVerifiedCiContext(
  change: ChangeId,
  env: Readonly<Record<string, string | undefined>> = process.env,
): boolean {
  const expectedRepo = `${change.owner}/${change.repo}`;
  if (
    env.GITHUB_ACTIONS !== 'true' ||
    !env.GITHUB_RUN_ID?.trim() ||
    env.GITHUB_REPOSITORY?.trim() !== expectedRepo
  ) {
    return false;
  }
  const rawServerUrl = env.GITHUB_SERVER_URL?.trim();
  if (rawServerUrl !== undefined && rawServerUrl.length > 0) {
    try {
      const parsed = new URL(rawServerUrl);
      if (parsed.host.toLowerCase() !== change.host.toLowerCase()) {
        return false;
      }
    } catch {
      return false;
    }
  } else if (change.host.toLowerCase() !== 'github.com') {
    return false;
  }
  return true;
}

function expandHome(rawPath: string, env: Readonly<Record<string, string | undefined>>): string {
  if (rawPath === '~') return env.HOME?.trim() || homedir();
  if (rawPath.startsWith('~/')) {
    const home = env.HOME?.trim() || homedir();
    return join(home, rawPath.slice(2));
  }
  return rawPath;
}

/**
 * Resolves the SSH signing key specification from explicit option,
 * `FIELDSTATION_SIGNING_KEY`, or Git `user.signingkey` (when `gpg.format=ssh`
 * or the configured key is an SSH key).
 */
export function resolveSshSigningKey(options: SshSignOptions = {}): string {
  const env = options.env ?? process.env;
  const cwd = options.cwd ?? process.cwd();
  const readGit = options.readGitConfig ?? defaultReadGitConfig;

  const explicit = options.signingKey?.trim();
  if (explicit !== undefined && explicit.length > 0) return explicit;

  const fromEnv = env[SIGNING_KEY_ENV_VAR]?.trim();
  if (fromEnv !== undefined && fromEnv.length > 0) return fromEnv;

  const gitKey = readGit('user.signingkey', cwd, env);
  if (gitKey !== null) {
    const gpgFormat = readGit('gpg.format', cwd, env)?.toLowerCase();
    if (gpgFormat === 'ssh' || LITERAL_PUBKEY_RE.test(gitKey) || gitKey.endsWith('.pub')) {
      return gitKey;
    }
  }

  throw new Error(
    `No SSH signing key configured. Pass --signing-key <path-or-pubkey>, set ${SIGNING_KEY_ENV_VAR}, or configure git \`gpg.format = ssh\` and \`user.signingkey\`.`,
  );
}

function extractFingerprint(output: string): string {
  const match = FINGERPRINT_IN_OUTPUT_RE.exec(output);
  if (match === null || !SSH_KEY_FINGERPRINT_RE.test(match[1]!)) {
    throw new Error('Could not parse OpenSSH SHA-256 key fingerprint from ssh-keygen output.');
  }
  return match[1]!;
}

function validateArmoredSignature(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length === 0 || Buffer.byteLength(trimmed, 'utf8') > MAX_SSH_SIGNATURE_BYTES) {
    throw new Error('Invalid OpenSSH signature block: empty or exceeds size limit.');
  }
  if (trimmed.includes('\x00')) {
    throw new Error('Invalid OpenSSH signature block: contains NUL bytes.');
  }
  if (!trimmed.startsWith(SSH_SIG_BEGIN) || !trimmed.endsWith(SSH_SIG_END)) {
    throw new Error('Invalid OpenSSH signature block: missing SSH SIGNATURE armor headers.');
  }
  return `${trimmed}\n`;
}

/**
 * Signs a canonical JCS payload using `ssh-keygen -Y sign -f <key> -n <namespace>`.
 * Supports both file-based keys (including `*.pub` for `SSH_AUTH_SOCK`, 1Password,
 * Secretive, YubiKey `ed25519-sk`) and literal public keys (`key::ssh-ed25519 ...`).
 */
export function signPayloadWithSsh(
  payload: SignablePayload,
  options: SshSignOptions = {},
): DetachedSshSignature {
  const env = options.env ?? process.env;
  const cwd = options.cwd ?? process.cwd();
  const run = options.runSshKeygen ?? defaultRunSshKeygen;
  const namespace = payload.schema;
  const canonical = canonicalSignaturePayload(payload);
  const payloadSha256 = sha256Hex(canonical);
  const keySpec = resolveSshSigningKey(options);

  let tempDir: string | null = null;
  let keyFilePath: string;
  try {
    if (CONTROL_CHARS_RE.test(keySpec)) {
      throw new Error('SSH signing key specification must not contain control characters.');
    }
    const literalMatch = LITERAL_PUBKEY_RE.exec(keySpec);
    if (literalMatch !== null) {
      tempDir = mkdtempSync(join(tmpdir(), 'fieldstation-ssh-sign-'));
      keyFilePath = join(tempDir, 'signing-key.pub');
      writeFileSync(keyFilePath, `${literalMatch[1]!}\n`, { encoding: 'utf8', mode: 0o600 });
    } else {
      const expanded = expandHome(keySpec, env);
      keyFilePath = isAbsolute(expanded) ? expanded : resolve(cwd, expanded);
      if (!existsSync(keyFilePath)) {
        throw new Error(`SSH signing key file not found: ${keySpec}`);
      }
    }

    const fpRes = run(['-lf', keyFilePath, '-E', 'sha256'], { env });
    if (fpRes.errorCode === 'ENOENT') {
      throw new Error('`ssh-keygen` is not installed or not on PATH; install OpenSSH to use --sign.');
    }
    if (fpRes.status !== 0) {
      const fallback = `ssh-keygen failed (status=${fpRes.status}${fpRes.errorCode ? `, code=${fpRes.errorCode}` : ''})`;
      throw new Error(`Could not read SSH signing key fingerprint (${fpRes.stderr.trim().split('\n')[0] || fallback}).`);
    }
    const keyFingerprint = extractFingerprint(fpRes.stdout);

    const signRes = run(['-Y', 'sign', '-f', keyFilePath, '-n', namespace], {
      stdin: canonical,
      env,
    });
    if (signRes.errorCode === 'ENOENT') {
      throw new Error('`ssh-keygen` is not installed or not on PATH; install OpenSSH to use --sign.');
    }
    if (signRes.status !== 0) {
      const codeHint = signRes.errorCode === 'ETIMEDOUT' ? ' (timed out waiting for signer presence)' : '';
      const fallback = `ssh-keygen signing failed (status=${signRes.status}${signRes.errorCode ? `, code=${signRes.errorCode}` : ''})`;
      const detail = signRes.stderr.trim().split('\n')[0] || fallback;
      throw new Error(`SSH signing failed${codeHint}: ${detail}`);
    }

    const sshSignature = validateArmoredSignature(signRes.stdout);
    return {
      schema: DETACHED_SSH_SIGNATURE_SCHEMA,
      namespace,
      payload,
      payload_sha256: payloadSha256,
      key_fingerprint: keyFingerprint,
      ssh_signature: sshSignature,
    };
  } finally {
    if (tempDir !== null) {
      rmSync(tempDir, { recursive: true, force: true });
    }
  }
}

/** Persists a detached SSH signature envelope atomically with `0o600` permissions (never follows symlinks). */
export function writeDetachedSignatureFile(filePath: string, sig: DetachedSshSignature): void {
  const dir = dirname(filePath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmpPath = join(dir, `.sig.${randomBytes(6).toString('hex')}.tmp`);
  try {
    writeFileSync(tmpPath, `${canonicalize(sig)}\n`, { encoding: 'utf8', flag: 'wx', mode: 0o600 });
    renameSync(tmpPath, filePath);
  } catch (e) {
    rmSync(tmpPath, { force: true });
    throw e;
  }
}

function isJudgmentPayload(raw: Record<string, unknown>): raw is Record<string, unknown> & JudgmentSignaturePayload {
  if (!hasExactKeys(raw, JUDGMENT_PAYLOAD_KEYS)) return false;
  const ch = raw.change as Record<string, unknown> | null | undefined;
  const validChange =
    typeof ch === 'object' &&
    ch !== null &&
    !Array.isArray(ch) &&
    hasExactKeys(ch, JUDGMENT_CHANGE_KEYS) &&
    typeof ch.host === 'string' &&
    SAFE_CHANGE_SEGMENT_RE.test(ch.host) &&
    typeof ch.owner === 'string' &&
    SAFE_CHANGE_SEGMENT_RE.test(ch.owner) &&
    typeof ch.repo === 'string' &&
    SAFE_CHANGE_SEGMENT_RE.test(ch.repo) &&
    typeof ch.number === 'number' &&
    Number.isInteger(ch.number) &&
    ch.number > 0;
  const validValue =
    raw.kind === 'sufficiency'
      ? raw.value === 'human-confirmed-in-scope' || raw.value === 'needs-review' || raw.value === 'insufficient'
      : raw.value === null;
  const validCovers =
    raw.kind === 'sufficiency'
      ? typeof raw.covers_whole_criterion === 'boolean'
      : raw.covers_whole_criterion === null;
  const validEvidenceIds =
    Array.isArray(raw.evidence_ids) && raw.evidence_ids.every((id) => typeof id === 'string');
  const validBundleHash =
    raw.bundle_sha256 === null || (typeof raw.bundle_sha256 === 'string' && /^[0-9a-f]{64}$/.test(raw.bundle_sha256));
  return (
    raw.schema === SSH_JUDGMENT_NAMESPACE &&
    (raw.kind === 'sufficiency' || raw.kind === 'risk-accepted') &&
    validChange &&
    typeof raw.head_sha === 'string' &&
    /^[0-9a-f]{40}$/.test(raw.head_sha) &&
    typeof raw.item_id === 'string' &&
    typeof raw.obligation_id === 'string' &&
    typeof raw.actor_id === 'string' &&
    raw.run_by === 'person' &&
    validValue &&
    validCovers &&
    typeof raw.scope_sha256 === 'string' &&
    /^[0-9a-f]{64}$/.test(raw.scope_sha256) &&
    typeof raw.reason_sha256 === 'string' &&
    /^[0-9a-f]{64}$/.test(raw.reason_sha256) &&
    validEvidenceIds &&
    validBundleHash &&
    typeof raw.signed_at === 'string' &&
    utcSeconds(raw.signed_at) !== null
  );
}

function isEvidencePayload(raw: Record<string, unknown>): raw is Record<string, unknown> & EvidenceSignaturePayload {
  if (!hasExactKeys(raw, EVIDENCE_PAYLOAD_KEYS)) return false;
  const ch = raw.change as Record<string, unknown> | null | undefined;
  const validChange =
    typeof ch === 'object' &&
    ch !== null &&
    !Array.isArray(ch) &&
    hasExactKeys(ch, EVIDENCE_CHANGE_KEYS) &&
    typeof ch.host === 'string' &&
    ch.host.length > 0 &&
    typeof ch.repo === 'string' &&
    ch.repo.length > 0 &&
    typeof ch.pr === 'number' &&
    Number.isInteger(ch.pr) &&
    ch.pr >= 0;
  return (
    raw.schema === SSH_EVIDENCE_NAMESPACE &&
    validChange &&
    typeof raw.head_sha === 'string' &&
    /^[0-9a-f]{40}$/.test(raw.head_sha) &&
    typeof raw.checked_sha === 'string' &&
    /^[0-9a-f]{40}$/.test(raw.checked_sha) &&
    typeof raw.run_id === 'string' &&
    typeof raw.bundle_sha256 === 'string' &&
    /^[0-9a-f]{64}$/.test(raw.bundle_sha256) &&
    typeof raw.signed_by_actor === 'string' &&
    ATTESTATION_PRINCIPAL_RE.test(raw.signed_by_actor) &&
    typeof raw.signed_at === 'string' &&
    utcSeconds(raw.signed_at) !== null
  );
}

function isAuditPackPayload(raw: Record<string, unknown>): raw is Record<string, unknown> & AuditPackSignaturePayload {
  if (!hasExactKeys(raw, AUDIT_PACK_PAYLOAD_KEYS)) return false;
  const ch = raw.change as Record<string, unknown> | null | undefined;
  const validChange =
    typeof ch === 'object' &&
    ch !== null &&
    !Array.isArray(ch) &&
    hasExactKeys(ch, JUDGMENT_CHANGE_KEYS) &&
    typeof ch.host === 'string' &&
    SAFE_CHANGE_SEGMENT_RE.test(ch.host) &&
    typeof ch.owner === 'string' &&
    SAFE_CHANGE_SEGMENT_RE.test(ch.owner) &&
    typeof ch.repo === 'string' &&
    SAFE_CHANGE_SEGMENT_RE.test(ch.repo) &&
    typeof ch.number === 'number' &&
    Number.isInteger(ch.number) &&
    ch.number > 0;
  const validLanded =
    raw.landed_sha === null || (typeof raw.landed_sha === 'string' && /^[0-9a-f]{40}$/.test(raw.landed_sha));
  return (
    raw.schema === SSH_AUDIT_PACK_NAMESPACE &&
    validChange &&
    typeof raw.head_sha === 'string' &&
    /^[0-9a-f]{40}$/.test(raw.head_sha) &&
    validLanded &&
    typeof raw.ledger_head_seq === 'number' &&
    Number.isInteger(raw.ledger_head_seq) &&
    raw.ledger_head_seq >= 1 &&
    typeof raw.ledger_head_hash === 'string' &&
    /^[0-9a-f]{64}$/.test(raw.ledger_head_hash) &&
    typeof raw.manifest_sha256 === 'string' &&
    /^[0-9a-f]{64}$/.test(raw.manifest_sha256) &&
    typeof raw.predicate_sha256 === 'string' &&
    /^[0-9a-f]{64}$/.test(raw.predicate_sha256) &&
    typeof raw.signed_at === 'string' &&
    utcSeconds(raw.signed_at) !== null
  );
}

const AUDIT_WINDOW_PAYLOAD_KEYS = [
  'schema',
  'tenant_id',
  'scope',
  'pr_count',
  'manifest_sha256',
  'predicate_sha256',
  'signed_at',
] as const;
const AUDIT_WINDOW_SCOPE_KEYS = ['repo', 'state', 'since', 'until'] as const;

function isAuditWindowPayload(raw: Record<string, unknown>): raw is Record<string, unknown> & AuditWindowSignaturePayload {
  if (!hasExactKeys(raw, AUDIT_WINDOW_PAYLOAD_KEYS)) return false;
  const scope = raw.scope as Record<string, unknown> | null | undefined;
  const validScope =
    typeof scope === 'object' &&
    scope !== null &&
    !Array.isArray(scope) &&
    hasExactKeys(scope, AUDIT_WINDOW_SCOPE_KEYS) &&
    (scope.repo === null || (typeof scope.repo === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}\/[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/.test(scope.repo))) &&
    (scope.state === 'all' || scope.state === 'open' || scope.state === 'merged') &&
    (scope.since === null || (typeof scope.since === 'string' && utcSeconds(scope.since) !== null)) &&
    (scope.until === null || (typeof scope.until === 'string' && utcSeconds(scope.until) !== null));
  return (
    raw.schema === SSH_AUDIT_WINDOW_NAMESPACE &&
    typeof raw.tenant_id === 'string' &&
    /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(raw.tenant_id) &&
    validScope &&
    typeof raw.pr_count === 'number' &&
    Number.isInteger(raw.pr_count) &&
    raw.pr_count >= 1 &&
    typeof raw.manifest_sha256 === 'string' &&
    /^[0-9a-f]{64}$/.test(raw.manifest_sha256) &&
    typeof raw.predicate_sha256 === 'string' &&
    /^[0-9a-f]{64}$/.test(raw.predicate_sha256) &&
    typeof raw.signed_at === 'string' &&
    utcSeconds(raw.signed_at) !== null
  );
}

/** Reads and structurally validates a detached `fieldstation-ssh-sig/1` file from disk. */
export function readDetachedSignatureFile(filePath: string): DetachedSshSignature {
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(filePath, 'utf8')) as unknown;
  } catch (e) {
    throw new Error(`${filePath}: could not parse detached signature JSON: ${e instanceof Error ? e.message : String(e)}`);
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error(`${filePath}: detached signature must be a JSON object`);
  }
  const o = parsed as Record<string, unknown>;
  if (!hasExactKeys(o, ENVELOPE_KEYS)) {
    throw new Error(`${filePath}: detached signature envelope has unexpected or missing fields`);
  }
  if (o.schema !== DETACHED_SSH_SIGNATURE_SCHEMA) {
    throw new Error(`${filePath}: unsupported signature schema ${JSON.stringify(o.schema)}`);
  }
  if (!(ATTESTATION_NAMESPACES as readonly unknown[]).includes(o.namespace)) {
    throw new Error(`${filePath}: unsupported signature namespace ${JSON.stringify(o.namespace)}`);
  }
  if (typeof o.key_fingerprint !== 'string' || !SSH_KEY_FINGERPRINT_RE.test(o.key_fingerprint)) {
    throw new Error(`${filePath}: invalid key_fingerprint`);
  }
  if (typeof o.payload_sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(o.payload_sha256)) {
    throw new Error(`${filePath}: invalid payload_sha256`);
  }
  if (typeof o.ssh_signature !== 'string') {
    throw new Error(`${filePath}: missing ssh_signature`);
  }
  const sshSignature = validateArmoredSignature(o.ssh_signature);
  if (typeof o.payload !== 'object' || o.payload === null || Array.isArray(o.payload)) {
    throw new Error(`${filePath}: missing signed payload object`);
  }
  const payloadObj = o.payload as Record<string, unknown>;
  if (o.namespace === SSH_JUDGMENT_NAMESPACE && !isJudgmentPayload(payloadObj)) {
    throw new Error(`${filePath}: malformed ${SSH_JUDGMENT_NAMESPACE} payload`);
  }
  if (o.namespace === SSH_EVIDENCE_NAMESPACE && !isEvidencePayload(payloadObj)) {
    throw new Error(`${filePath}: malformed ${SSH_EVIDENCE_NAMESPACE} payload`);
  }
  if (o.namespace === SSH_AUDIT_PACK_NAMESPACE && !isAuditPackPayload(payloadObj)) {
    throw new Error(`${filePath}: malformed ${SSH_AUDIT_PACK_NAMESPACE} payload`);
  }
  if (o.namespace === SSH_AUDIT_WINDOW_NAMESPACE && !isAuditWindowPayload(payloadObj)) {
    throw new Error(`${filePath}: malformed ${SSH_AUDIT_WINDOW_NAMESPACE} payload`);
  }
  const payload = payloadObj as unknown as SignablePayload;
  const computedDigest = sha256Hex(canonicalSignaturePayload(payload));
  if (computedDigest !== o.payload_sha256) {
    throw new Error(`${filePath}: payload_sha256 mismatch (detached signature payload was modified)`);
  }
  return {
    schema: DETACHED_SSH_SIGNATURE_SCHEMA,
    namespace: o.namespace as AttestationNamespace,
    payload,
    payload_sha256: o.payload_sha256,
    key_fingerprint: o.key_fingerprint,
    ssh_signature: sshSignature,
  };
}

/**
 * Verifies a detached SSH signature at the boundary using `ssh-keygen -Y verify`
 * against a governed `allowed_signers` file.
 *
 * Returns structured, zero-PII `OperatorAttestation` metadata (`status: 'verified'`
 * or `status: 'invalid'`). Never accepts email/`@`-mention principals into ledger
 * metadata (Hard Invariant #5).
 */
export function verifyDetachedSshSignature(
  sig: DetachedSshSignature,
  options: SshVerifyOptions,
): OperatorAttestation {
  const env = options.env ?? process.env;
  const run = options.runSshKeygen ?? defaultRunSshKeygen;
  const payloadHeadSha = 'head_sha' in sig.payload ? sig.payload.head_sha : options.expectedHeadSha;
  const invalidResult = (headSha = payloadHeadSha): OperatorAttestation => ({
    scheme: SSH_ATTESTATION_SCHEME,
    namespace: options.expectedNamespace,
    status: 'invalid',
    verifiedBy: options.verifiedBy,
    keyFingerprint: sig.key_fingerprint,
    principal: null,
    payloadSha256: sig.payload_sha256,
    headSha,
  });

  if (!(ATTESTATION_NAMESPACES as readonly unknown[]).includes(options.expectedNamespace)) {
    throw new Error(`Unsupported SSH attestation namespace: ${String(options.expectedNamespace)}`);
  }
  if (
    sig.namespace !== options.expectedNamespace ||
    sig.payload.schema !== options.expectedNamespace ||
    ('head_sha' in sig.payload && sig.payload.head_sha !== options.expectedHeadSha)
  ) {
    return invalidResult(options.expectedHeadSha);
  }

  const canonical = canonicalSignaturePayload(sig.payload);
  if (sha256Hex(canonical) !== sig.payload_sha256) {
    return invalidResult();
  }

  if (CONTROL_CHARS_RE.test(options.allowedSignersPath)) {
    throw new Error(`Governed allowed_signers path must not contain control characters.`);
  }
  const allowedSignersFile = resolve(options.allowedSignersPath);
  if (!existsSync(allowedSignersFile)) {
    throw new Error(`Governed allowed_signers file not found: ${options.allowedSignersPath}`);
  }
  const allowedText = readFileSync(allowedSignersFile, 'utf8');
  if (containsSecret(allowedText)) {
    throw new Error(`Refusing allowed_signers file containing secret or private key material: ${options.allowedSignersPath}`);
  }

  let armored: string;
  try {
    armored = validateArmoredSignature(sig.ssh_signature);
  } catch {
    return invalidResult();
  }

  let tempDir: string | null = null;
  try {
    tempDir = mkdtempSync(join(tmpdir(), 'fieldstation-ssh-verify-'));
    const sigFile = join(tempDir, 'payload.sig');
    writeFileSync(sigFile, armored, { encoding: 'utf8', mode: 0o600 });

    const findRes = run(['-Y', 'find-principals', '-f', allowedSignersFile, '-s', sigFile], { env });
    if (findRes.errorCode === 'ENOENT') {
      throw new Error('`ssh-keygen` is not installed or not on PATH; install OpenSSH to verify SSH signatures.');
    }
    if (findRes.status !== 0) {
      return invalidResult();
    }

    const principals = findRes.stdout
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0 && !CONTROL_CHARS_RE.test(line));

    for (const principal of principals) {
      // Enforce zero PII in ledger principals (no emails / @-mentions).
      if (!ATTESTATION_PRINCIPAL_RE.test(principal)) {
        continue;
      }
      const verifyRes = run(
        [
          '-Y',
          'verify',
          '-f',
          allowedSignersFile,
          '-I',
          principal,
          '-n',
          options.expectedNamespace,
          '-s',
          sigFile,
        ],
        { stdin: canonical, env },
      );
      if (verifyRes.status !== 0) continue;
      const fpMatch = FINGERPRINT_IN_OUTPUT_RE.exec(verifyRes.stdout);
      if (fpMatch === null || fpMatch[1] !== sig.key_fingerprint) {
        continue;
      }
      return {
        scheme: SSH_ATTESTATION_SCHEME,
        namespace: options.expectedNamespace,
        status: 'verified',
        verifiedBy: options.verifiedBy,
        keyFingerprint: sig.key_fingerprint,
        principal,
        payloadSha256: sig.payload_sha256,
        headSha: payloadHeadSha,
      };
    }

    return invalidResult();
  } finally {
    if (tempDir !== null) {
      rmSync(tempDir, { recursive: true, force: true });
    }
  }
}
