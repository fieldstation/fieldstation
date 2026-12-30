// Local-only `fst verify <pr-or-url>` and `fst mcp` bridge commands.
//
// Lazy-loaded by `main.ts` (`await import(...)`) only when `fst verify` or `fst mcp`
// is invoked, keeping `packages/core`, `packages/github`, and all CI/brief/publish
// code paths 100% free of browser/verifier code.
//
// Hard invariants enforced here:
// - Never accepts raw secrets/credentials on CLI flags (keyring `--credential-slot` only).
// - Never publishes to GitHub autonomously.
// - Never emits `sufficiency: "human-confirmed-in-scope"`.
// - Allocates `<tenant>/runs/<run-id>/` exclusively with restrictive permissions.

import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { isAbsolute, join, relative, resolve } from "node:path";
import type { Readable } from "node:stream";
import { fileURLToPath } from "node:url";

import {
  EVIDENCE_BUNDLE_SCHEMA,
  checksReached,
  computeGuarantees,
  depthRunOverrides,
  gradeEvidenceBundle,
  guaranteesLine,
  handoffBrief,
  handoffReport,
  isReviewDepth,
  resolveReviewDepth,
  riskGuidancePrompt,
  sealEvidenceBundle,
  unverifiedOf,
  validateEvidenceBundle,
  type ChangeId,
  type Governance,
  type ReviewDepth,
  type ReviewDepthPlan,
  type RiskPolicy,
  type VerificationEvidenceBundle,
  type VerificationEvidenceBundleBody,
} from "@fieldstationsh/core";
import {
  PreviewUrlDiscoveryError,
  collect,
  compileConfigToGovernance,
  containsPersonalData,
  containsSecret,
  discoverPreviewUrl,
  ledgerFile,
  lockTenant,
  mergeGovernedWithConfig,
  openTenant,
  parsePrRef,
  randomHex12,
  readFieldstationConfig,
  readGovernedFile,
  readLedgerFile,
  resolveGitHubToken,
  sha256Hex,
  utcNow,
  validatePreviewHostPattern,
  type CollectDeps,
  type Fetch,
  type FieldstationConfig,
} from "@fieldstationsh/github";
import {
  ChromeCdpTransport,
  CredentialBlindHarness,
  DEFAULT_BUILD_META_TAG,
  FieldstationMcpServer,
  FormLoginError,
  REPLAY_MANIFEST_SCHEMA,
  Redactor,
  SAFE_MODEL_SLUG,
  SessionExpiredError,
  buildRunNotes,
  captureInteractiveLoginSession,
  createDefaultExecutorRegistry,
  createSecretStore,
  detectSessionRejection,
  isContainerRuntimeKind,
  isRefreshableSessionSlot,
  loadAccessFromKeyring,
  normalizeOrigin,
  probeContainerEnvironment,
  runContainerizedExecutor,
  runExecutorAdapter,
  runMcpStdioProxy,
  sanitizeNoteText,
  saveAccessToKeyring,
  saveRefreshedSessionToKeyring,
  startMcpLoopbackBridge,
  startMcpUnixSocketBridge,
  validateContainerImageRef,
  validateCredentialSlotName,
  waitForInteractiveLine,
  writeRunNotesAtomic,
  type AccessSettings,
  type AgentOutcome,
  type BuildStateSummary,
  type CdpTransport,
  type ContainerBridgeInfo,
  type ContainerCleanupFn,
  type ContainerProbeExec,
  type ContainerRuntimeKind,
  type ExecutorRegistry,
  type ProcessLauncher,
  type ReplayManifest,
  type SecretStore,
} from "@fieldstationsh/verifier";

import type { CliResult, CliRuntime } from "./commands.ts";
import { sanitizeGitHubMentions, type OutputTier } from "./output.ts";

export const AGENT_VERIFY_SCHEMA = "fieldstation-verify/1" as const;

const FULL_SHA = /^[0-9a-f]{40}$/;
const DEFAULT_TENANT_DIR = ".fieldstation";
const DEFAULT_CONFIG_FILE = ".fieldstation.json";

export interface VerifyCommandArgs {
  readonly targetKind: "pr" | "url";
  readonly change: ChangeId | null;
  readonly targetUrl: string | undefined;
  readonly autoUrl: boolean;
  readonly environment: string | undefined;
  readonly profile: string | undefined;
  readonly tenantDir: string | undefined;
  readonly tenantId: string | undefined;
  readonly config: string | undefined;
  readonly governed: string | undefined;
  readonly headSha: string | undefined;
  readonly depth: ReviewDepth | undefined;
  readonly executor: string;
  readonly agentCmd: string | undefined;
  readonly agentArgs: readonly string[];
  readonly model: string | undefined;
  readonly restricted: boolean;
  readonly container: boolean;
  readonly containerRuntime: ContainerRuntimeKind | undefined;
  readonly containerImage: string | undefined;
  readonly buildMeta: string | undefined;
  readonly credentialSlot: string | undefined;
  readonly interactiveLogin: boolean;
  readonly refreshOnExpiry: boolean;
  readonly ingest: boolean;
  readonly tier: OutputTier;
}

export interface VerifyRuntime {
  readonly transport?: CdpTransport;
  readonly createTransport?: () => Promise<CdpTransport>;
  readonly loginTransport?: CdpTransport;
  readonly createLoginTransport?: () => Promise<CdpTransport>;
  readonly waitForUserReady?: (signal: AbortSignal) => Promise<void>;
  readonly stdin?: Readable;
  readonly onPrompt?: (message: string) => void;
  readonly formLoginTimeoutMs?: number;
  readonly secretStore?: SecretStore;
  readonly executorRegistry?: ExecutorRegistry;
  readonly processLauncher?: ProcessLauncher;
  readonly containerProbe?: ContainerProbeExec;
  readonly containerCleanup?: ContainerCleanupFn;
  readonly containerUser?: string;
  readonly containerBridgeMode?: "unix-socket" | "host-loopback";
  /** Optional programmatic agent session driver (used in deterministic tests). */
  readonly sessionDriver?: (ctx: {
    readonly mcp: FieldstationMcpServer;
    readonly harness: CredentialBlindHarness;
    readonly plan: ReviewDepthPlan;
    readonly prompt: string;
  }) => Promise<AgentOutcome>;
  readonly now?: () => string;
  readonly runId?: string;
  /** Optional read-only GitHub fetch override for `--auto-url` tests. */
  readonly fetchFn?: Fetch;
}

type FlagKind = "one" | "many" | "switch";

function errMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function rejectRawCliSecret(arg: string, label: string): string | null {
  if (containsSecret(arg)) {
    return `Refusing raw secret or credential in ${label}; store credentials in the OS keyring and pass --credential-slot <name>`;
  }
  return null;
}

function validateTargetUrl(raw: string): string | { readonly error: string } {
  const secretErr = rejectRawCliSecret(raw, "--url");
  if (secretErr !== null) return { error: secretErr };
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return { error: "Invalid target URL" };
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    return { error: `Target URL must use http: or https:, got ${parsed.protocol}` };
  }
  if (parsed.username !== "" || parsed.password !== "") {
    return {
      error:
        "Refusing embedded username/password in URL; store credentials in the OS keyring and pass --credential-slot <name>",
    };
  }
  if (parsed.hash.length > 1 && /(?:token|secret|key|password|auth|session)=/i.test(parsed.hash)) {
    return {
      error:
        "Refusing credential-like URL fragment; store credentials in the OS keyring and pass --credential-slot <name>",
    };
  }
  return parsed.href;
}

export function parseVerifyCommand(
  argv: readonly string[],
): VerifyCommandArgs | { readonly error: string } {
  const [target, ...rest] = argv;
  if (target === undefined || target.startsWith("-")) {
    return { error: "Missing target; expected <owner>/<repo>#<pr> or http(s)://<url>" };
  }

  let targetKind: "pr" | "url";
  let change: ChangeId | null = null;
  let positionalUrl: string | undefined;

  if (/^https?:\/\//i.test(target)) {
    const checked = validateTargetUrl(target);
    if (typeof checked !== "string") return checked;
    targetKind = "url";
    positionalUrl = checked;
  } else {
    const secretErr = rejectRawCliSecret(target, "target");
    if (secretErr !== null) return { error: secretErr };
    try {
      change = parsePrRef(target);
      targetKind = "pr";
    } catch (e) {
      return { error: errMessage(e) };
    }
  }

  const kinds: Readonly<Record<string, FlagKind>> = {
    "--url": "one",
    "--auto-url": "switch",
    "--environment": "one",
    "--pr": "one",
    "--profile": "one",
    "--tenant": "one",
    "--tenant-id": "one",
    "--config": "one",
    "--governed": "one",
    "--head-sha": "one",
    "--depth": "one",
    "--executor": "one",
    "--agent-cmd": "one",
    "--agent-arg": "many",
    "--model": "one",
    "--restricted": "switch",
    "--container": "switch",
    "--container-runtime": "one",
    "--container-image": "one",
    "--build-meta": "one",
    "--credential-slot": "one",
    "--interactive-login": "switch",
    "--refresh-on-expiry": "switch",
    "--ingest": "switch",
  };

  const values = new Map<string, string[]>();
  let hasJson = false;
  let hasFull = false;

  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i]!;
    const argSecretErr = rejectRawCliSecret(arg, "CLI argument");
    if (argSecretErr !== null) return { error: argSecretErr };
    if (arg === "--json") {
      if (hasJson) return { error: "Duplicate flag: --json" };
      hasJson = true;
      continue;
    }
    if (arg === "--full") {
      if (hasFull) return { error: "Duplicate flag: --full" };
      hasFull = true;
      continue;
    }
    const kind = kinds[arg];
    if (kind === undefined) {
      const flagName = arg.includes("=") ? arg.slice(0, arg.indexOf("=")) : arg;
      return {
        error: flagName.startsWith("-")
          ? `Unknown flag for fst verify: ${flagName} (run \`fst --help\` for usage)`
          : "Unexpected positional argument for fst verify (run `fst --help` for usage)",
      };
    }
    if (kind === "switch") {
      if (values.has(arg)) return { error: `Duplicate flag: ${arg}` };
      values.set(arg, []);
      continue;
    }
    const val = rest[++i];
    if (val === undefined || (arg !== "--agent-arg" && val.startsWith("--"))) {
      return { error: `Flag ${arg} requires a value` };
    }
    const secretErr = rejectRawCliSecret(val, arg);
    if (secretErr !== null) return { error: secretErr };
    if (kind === "one" && values.has(arg)) {
      return { error: `Duplicate flag: ${arg}` };
    }
    values.set(arg, [...(values.get(arg) ?? []), val]);
  }

  if (hasJson && hasFull) {
    return { error: "Cannot combine --json and --full; choose one output tier" };
  }

  const one = (f: string) => values.get(f)?.[0];
  const many = (f: string) => values.get(f) ?? [];
  const has = (f: string) => values.has(f);

  const prFlag = one("--pr");
  if (prFlag !== undefined) {
    if (change !== null) return { error: "PR reference already given positionally; do not also pass --pr" };
    try {
      change = parsePrRef(prFlag);
    } catch (e) {
      return { error: errMessage(e) };
    }
  }

  const urlFlag = one("--url");
  let targetUrl = positionalUrl;
  if (urlFlag !== undefined) {
    if (positionalUrl !== undefined) {
      return { error: "Target URL already given positionally; do not also pass --url" };
    }
    const checked = validateTargetUrl(urlFlag);
    if (typeof checked !== "string") return checked;
    targetUrl = checked;
  }

  const autoUrl = has("--auto-url");
  const rawEnvironment = one("--environment");
  if (rawEnvironment !== undefined && !autoUrl) {
    return { error: "--environment requires --auto-url" };
  }
  const environment = rawEnvironment?.trim();
  if (rawEnvironment !== undefined && (environment === undefined || environment.length === 0 || /[\x00-\x1f\x7f]/.test(rawEnvironment))) {
    return { error: "Flag --environment requires a non-empty environment name" };
  }
  if (autoUrl) {
    if (change === null) {
      return { error: "--auto-url requires a PR reference (<owner>/<repo>#<pr> or --pr <owner>/<repo>#<pr>)" };
    }
    if (targetUrl !== undefined) {
      return { error: "Cannot combine --auto-url with an explicit URL; choose one" };
    }
  }

  const headSha = one("--head-sha");
  if (headSha !== undefined && !FULL_SHA.test(headSha)) {
    return { error: "--head-sha must be a full 40-character lowercase hex SHA" };
  }

  const rawDepth = one("--depth");
  let depth: ReviewDepth | undefined;
  if (rawDepth !== undefined) {
    if (!isReviewDepth(rawDepth)) {
      return { error: `Invalid --depth ${JSON.stringify(rawDepth)}; expected quick, standard, deep, or break-glass` };
    }
    depth = rawDepth;
  }

  const container = has("--container");
  const rawContainerRuntime = one("--container-runtime");
  let containerRuntime: ContainerRuntimeKind | undefined;
  if (rawContainerRuntime !== undefined) {
    if (!container) {
      return { error: "--container-runtime requires --container" };
    }
    if (!isContainerRuntimeKind(rawContainerRuntime)) {
      return {
        error: `Invalid --container-runtime ${JSON.stringify(rawContainerRuntime)}; expected docker or podman`,
      };
    }
    containerRuntime = rawContainerRuntime;
  }

  const rawContainerImage = one("--container-image");
  let containerImage: string | undefined;
  if (rawContainerImage !== undefined) {
    if (!container) {
      return { error: "--container-image requires --container" };
    }
    try {
      containerImage = validateContainerImageRef(rawContainerImage);
    } catch (e) {
      return { error: errMessage(e) };
    }
  }

  const rawModel = one("--model");
  if (rawModel !== undefined && !SAFE_MODEL_SLUG.test(rawModel)) {
    return { error: `Invalid --model value; expected a safe model slug (letters, digits, '.', '_', ':', '/', '-')` };
  }

  const interactiveLogin = has("--interactive-login");
  const refreshOnExpiry = has("--refresh-on-expiry");
  const credentialSlot = one("--credential-slot");
  if (credentialSlot !== undefined) {
    try {
      validateCredentialSlotName(credentialSlot);
    } catch (e) {
      return { error: errMessage(e) };
    }
  }
  if (interactiveLogin && credentialSlot === undefined) {
    return {
      error: "--interactive-login requires --credential-slot <name> so captured session state is stored in your OS keyring",
    };
  }
  if (refreshOnExpiry && credentialSlot === undefined) {
    return {
      error: "--refresh-on-expiry requires --credential-slot <name> so refreshed session state is stored in your OS keyring",
    };
  }
  if (interactiveLogin && refreshOnExpiry) {
    return {
      error: "Cannot combine --interactive-login with --refresh-on-expiry; choose one",
    };
  }

  const tier: OutputTier = hasJson ? "agent" : hasFull ? "full" : "human";
  return {
    targetKind,
    change,
    targetUrl,
    autoUrl,
    environment,
    profile: one("--profile"),
    tenantDir: one("--tenant"),
    tenantId: one("--tenant-id"),
    config: one("--config"),
    governed: one("--governed"),
    headSha,
    depth,
    executor: one("--executor") ?? "claude-code",
    agentCmd: one("--agent-cmd"),
    agentArgs: many("--agent-arg"),
    model: rawModel,
    restricted: has("--restricted"),
    container,
    containerRuntime,
    containerImage,
    buildMeta: one("--build-meta"),
    credentialSlot,
    interactiveLogin,
    refreshOnExpiry,
    ingest: has("--ingest"),
    tier,
  };
}

function configToRiskPolicy(config: FieldstationConfig | null): RiskPolicy | null {
  if (config === null || config.policies.length === 0) return null;
  return {
    areas: config.policies.map((p) => ({
      name: p.id,
      risk: p.risk,
      description: p.text,
      paths: p.paths,
      ...(p.depth !== undefined ? { depth: p.depth } : {}),
      ...(p.guidance !== undefined ? { guidance: p.guidance } : {}),
    })),
  };
}

function resolveGovernanceForVerify(
  config: FieldstationConfig | null,
  governedFlag: string | undefined,
  cwd: string,
): string | Governance | undefined {
  const governedPath = governedFlag !== undefined ? resolve(cwd, governedFlag) : undefined;
  if (config !== null) {
    if (governedPath !== undefined) {
      return mergeGovernedWithConfig(config, readGovernedFile(governedPath));
    }
    return compileConfigToGovernance(config);
  }
  return governedPath;
}

function readChangedFilesAndHead(
  tenantRoot: string,
  change: ChangeId | null,
  explicitHeadSha: string | undefined,
): { readonly headSha: string | null; readonly files: readonly string[] } {
  if (change === null || !existsSync(join(tenantRoot, "tenant.json"))) {
    return { headSha: explicitHeadSha ?? null, files: [] };
  }
  try {
    const tenant = openTenant(tenantRoot, undefined);
    const path = ledgerFile(tenant, change);
    if (!existsSync(path)) return { headSha: explicitHeadSha ?? null, files: [] };
    const read = readLedgerFile(path);
    if (read.errors.length > 0) return { headSha: explicitHeadSha ?? null, files: [] };

    let headSha: string | null = explicitHeadSha ?? null;
    if (headSha === null && !read.entries.some((e) => e.kind === "merge")) {
      const brief = handoffBrief(handoffReport(read));
      headSha = brief.head;
    }

    // Read only the changed-paths entry matching the assessed head revision (including rename `previous` paths).
    const changedEntries = read.entries.filter(
      (e) =>
        e.kind === "changed-paths" &&
        (headSha === null || (e as { revision?: string }).revision === headSha),
    );
    const latest = changedEntries.at(-1) as
      | { paths?: readonly { path: string; previous: string | null }[] }
      | undefined;
    const files = new Set<string>();
    for (const p of latest?.paths ?? []) {
      files.add(p.path);
      if (p.previous !== null) files.add(p.previous);
    }
    return { headSha, files: [...files] };
  } catch {
    return { headSha: explicitHeadSha ?? null, files: [] };
  }
}

function scanObjectForSecretsAndPii(value: unknown, path: string, problems: string[]): void {
  if (typeof value === "string") {
    if (containsSecret(value)) problems.push(`${path}: appears to contain a secret or credential`);
    if (containsPersonalData(value)) problems.push(`${path}: contains an @-mention or email address`);
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((v, i) => scanObjectForSecretsAndPii(v, `${path}[${i}]`, problems));
    return;
  }
  if (typeof value === "object" && value !== null) {
    for (const [k, v] of Object.entries(value)) {
      scanObjectForSecretsAndPii(v, `${path}.${k}`, problems);
    }
  }
}

function formatVerifyHuman(
  bundle: VerificationEvidenceBundle,
  runDir: string,
  bundlePath: string,
  capturesCount: number,
  withheldCount: number,
  ingested: boolean,
  sessionHint: string | null = null,
): string {
  const grade = gradeEvidenceBundle(bundle);
  const { reached, of } = checksReached(bundle.checks);
  const unverified = unverifiedOf({
    change_verified: bundle.run.change_verified,
    checks: bundle.checks.map((c) => ({ outcome: c.outcome, basis: c.basis })),
  });
  const targetLabel =
    bundle.change.repo === "local/url"
      ? "Local URL verification"
      : `${bundle.change.repo}#${bundle.change.pr}`;
  const headShort = bundle.change.head_sha ? `\`${bundle.change.head_sha.slice(0, 7)}\`` : "unknown";
  const checkedShort = bundle.change.checked_sha ? `\`${bundle.change.checked_sha.slice(0, 7)}\`` : "unknown";

  const verdictText =
    grade.claim === "reported-failure"
      ? `Failure reported (${reached}/${of} seen checks reached; claim \`${grade.claim}\`)`
      : grade.claim === "reported-pass"
        ? `Verified (${reached}/${of} seen checks passed; claim \`${grade.claim}\`)`
        : `${unverified ?? "Not fully verified"} (${reached}/${of} checks reached; claim \`${grade.claim}\`)`;

  const lines = [
    `# Local verification: ${targetLabel}`,
    "",
    `**Run:** \`${bundle.run.id}\` · **Depth:** \`${bundle.risk_and_scope.depth ?? "standard"}\` · **Provenance:** \`claimed\` · **Sufficiency:** \`unknown\``,
    `**Head:** ${headShort} · **Observed build:** ${checkedShort} (\`${bundle.change.build_state}\`, served=\`${String(bundle.change.pr_head_served)}\`)`,
    `**Verdict:** ${verdictText}`,
    `**Guarantees:** ${guaranteesLine(bundle.execution.guarantees)}`,
    `**Captures:** ${capturesCount} saved (${withheldCount} withheld from agent) · **Findings:** ${bundle.findings.length} · **Limits:** ${bundle.limits.length}`,
    ...(ingested ? ["**Ledger:** Ingested as `claimed` evidence (never auto-confirmed)."] : []),
    "",
    sessionHint !== null
      ? `Next: ${sessionHint}`
      : bundle.change.repo !== "local/url"
        ? `Next: review captures in \`${runDir}\`, confirm with \`fst judge\`, then publish via \`fst publish ${bundle.change.repo}#${bundle.change.pr} --run ${bundle.run.id} --run-by person --confirm\`.`
        : `Run saved to \`${runDir}\`.`,
    "",
    "<details>",
    "<summary>Hashes & metadata</summary>",
    "",
    `- Bundle: \`${bundlePath}\``,
    `- Bundle SHA-256: \`${bundle.integrity.bundle_sha256}\``,
    `- Executor: \`${bundle.execution.executor_kind}\` (confinement \`${bundle.execution.confinement}\`, model \`${bundle.execution.model ?? "unknown"}\`)`,
    ...(bundle.change.head_sha ? [`- Head SHA: \`${bundle.change.head_sha}\``] : []),
    ...(bundle.change.checked_sha ? [`- Checked SHA: \`${bundle.change.checked_sha}\``] : []),
    "</details>",
  ];
  return `${sanitizeGitHubMentions(lines.join("\n"))}\n`;
}

/** Runs the `fst mcp` stdio proxy forwarding to the live `fst verify` loopback MCP bridge. */
export async function runMcpProxyCommand(runtime: CliRuntime = {}): Promise<CliResult> {
  const env = runtime.env ?? process.env;
  const bridgeUrl = env.FIELDSTATION_MCP_URL?.trim();
  const bridgeToken = env.FIELDSTATION_MCP_TOKEN?.trim();
  if (!bridgeUrl || !bridgeToken) {
    return {
      code: 2,
      stdout: "",
      stderr:
        "fst mcp requires FIELDSTATION_MCP_URL and FIELDSTATION_MCP_TOKEN (started automatically by `fst verify`).\n",
    };
  }
  try {
    await runMcpStdioProxy(bridgeUrl, bridgeToken, process.stdin, process.stdout);
    return { code: 0, stdout: "", stderr: "" };
  } catch (e) {
    return { code: 1, stdout: "", stderr: `${errMessage(e)}\n` };
  }
}

export async function runVerifyCommand(
  args: VerifyCommandArgs,
  runtime: CliRuntime = {},
): Promise<CliResult> {
  const env = runtime.env ?? process.env;
  const cwd = runtime.cwd ?? process.cwd();
  const verifyRuntime = (runtime.verifyRuntime ?? {}) as VerifyRuntime;
  const now = verifyRuntime.now ?? utcNow;
  const errLines: string[] = [];
  const warn = (line: string) => errLines.push(line);

  // 1. Optional `.fieldstation.json` config (non-secret policies & profile)
  let config: FieldstationConfig | null = null;
  try {
    const configPath =
      args.config !== undefined
        ? resolve(cwd, args.config)
        : existsSync(join(cwd, DEFAULT_CONFIG_FILE))
          ? join(cwd, DEFAULT_CONFIG_FILE)
          : undefined;
    if (configPath !== undefined) {
      config = readFieldstationConfig(configPath);
    }
  } catch (e) {
    return { code: 1, stdout: "", stderr: `${errMessage(e)}\n` };
  }

  const selectedProfile =
    args.profile !== undefined ? config?.profiles?.[args.profile] : undefined;
  if (args.profile !== undefined && selectedProfile === undefined) {
    return {
      code: 2,
      stdout: "",
      stderr: `Profile ${JSON.stringify(args.profile)} not found in .fieldstation.json\n`,
    };
  }

  // Resolve tenant root ONCE relative to `cwd` and use consistently everywhere.
  const rawRoot =
    args.tenantDir ??
    (env.FIELDSTATION_TENANT?.trim() ? env.FIELDSTATION_TENANT.trim() : DEFAULT_TENANT_DIR);
  const tenantRoot = resolve(cwd, rawRoot);

  const ledgerContext = readChangedFilesAndHead(tenantRoot, args.change, args.headSha);
  let expectedHeadSha = ledgerContext.headSha;
  let discoveredViaWildcard = false;

  let targetUrl = args.targetUrl ?? (!args.autoUrl ? selectedProfile?.origin : undefined);
  if (args.autoUrl) {
    if (args.change === null) {
      return {
        code: 2,
        stdout: "",
        stderr: "--auto-url requires a PR reference (<owner>/<repo>#<pr>)\n",
      };
    }
    const allowedHosts: string[] = [];
    const addHost = (h: string) => {
      if (!allowedHosts.includes(h)) allowedHosts.push(h);
    };
    const profilesToConsider =
      selectedProfile !== undefined
        ? [selectedProfile]
        : Object.values(config?.profiles ?? {});
    for (const prof of profilesToConsider) {
      if (prof.allowedPreviewHosts !== undefined && prof.allowedPreviewHosts.length > 0) {
        for (const pattern of prof.allowedPreviewHosts) addHost(pattern);
        continue;
      }
      // Fallback to profile origin ONLY when it is a valid remote HTTPS default-port host
      // (never widens --auto-url to local dev origins like http://127.0.0.1:5173 or [::1]).
      try {
        const parsedOrigin = new URL(prof.origin);
        if (parsedOrigin.protocol === "https:" && parsedOrigin.port === "") {
          const validHost = validatePreviewHostPattern(parsedOrigin.hostname);
          if (validHost !== null) addHost(validHost);
        }
      } catch {
        // ignore invalid origin
      }
    }
    if (allowedHosts.length === 0) {
      return {
        code: 2,
        stdout: "",
        stderr:
          "--auto-url requires an allowlisted preview host in .fieldstation.json (configure profiles.<name>.allowedPreviewHosts or a remote HTTPS profile origin), or pass --url <http(s)://...> explicitly\n",
      };
    }

    let token: string;
    try {
      token = (runtime.resolveToken ?? resolveGitHubToken)(env);
    } catch (e) {
      return { code: 2, stdout: "", stderr: `${errMessage(e)}\n` };
    }

    try {
      const effectiveEnv = args.environment ?? selectedProfile?.environment;
      const effectiveFetch = verifyRuntime.fetchFn ?? runtime.collectDeps?.fetchFn;
      const discovered = await discoverPreviewUrl({
        change: args.change,
        // Prefer an explicit --head-sha when provided; otherwise always resolve the live PR head
        // from GitHub so a stale local ledger never hijacks preview URL discovery.
        headSha: args.headSha ?? null,
        allowedHosts,
        ...(effectiveEnv !== undefined ? { environment: effectiveEnv } : {}),
        token,
        ...(effectiveFetch !== undefined ? { fetchFn: effectiveFetch } : {}),
      });
      targetUrl = discovered.url;
      discoveredViaWildcard = discovered.matchedByWildcard;
      if (ledgerContext.headSha !== null && ledgerContext.headSha !== discovered.headSha) {
        warn(
          `Local ledger head ${ledgerContext.headSha.slice(0, 7)} differs from live PR head ${discovered.headSha.slice(0, 7)}; verifying live PR head.`,
        );
      }
      expectedHeadSha = discovered.headSha;
      warn(
        `Auto-discovered preview URL (${discovered.source}${discovered.environment ? `:${discovered.environment}` : ""}): ${discovered.origin} for ${discovered.headSha.slice(0, 7)}`,
      );
    } catch (e) {
      const code = e instanceof PreviewUrlDiscoveryError && e.code === "invalid-config" ? 2 : 1;
      return { code, stdout: "", stderr: `${errMessage(e)}\n` };
    }
  }

  if (targetUrl === undefined) {
    return {
      code: 2,
      stdout: "",
      stderr:
        "Missing target URL: pass --url <http(s)://...>, pass --auto-url, or configure --profile <name> in .fieldstation.json\n",
    };
  }

  const origin = normalizeOrigin(targetUrl);
  if (origin === "null") {
    return { code: 2, stdout: "", stderr: "Invalid target origin for URL\n" };
  }

  const matchedOriginProfiles =
    selectedProfile !== undefined
      ? [selectedProfile]
      : Object.values(config?.profiles ?? {}).filter(
          (p) => p.origin === origin && p.formLogin !== undefined,
        );
  if (selectedProfile?.formLogin !== undefined && selectedProfile.origin !== origin) {
    warn(
      `Skipping profile ${JSON.stringify(args.profile)} formLogin: configured for ${selectedProfile.origin}, but target origin is ${origin}.`,
    );
  }
  const formLoginConfig =
    selectedProfile !== undefined
      ? selectedProfile.origin === origin
        ? selectedProfile.formLogin
        : undefined
      : matchedOriginProfiles.length === 1
        ? matchedOriginProfiles[0]!.formLogin
        : undefined;

  const buildMetaTag = args.buildMeta ?? selectedProfile?.buildMetaTag ?? DEFAULT_BUILD_META_TAG;

  // 2. Risk & depth plan (with concrete depth timeout overrides)
  const riskPolicy = configToRiskPolicy(config);
  const requestedDepth = args.depth ?? selectedProfile?.depth;
  const changedFiles =
    expectedHeadSha !== null && ledgerContext.headSha === expectedHeadSha
      ? ledgerContext.files
      : ledgerContext.headSha === null
        ? ledgerContext.files
        : [];
  const plan = resolveReviewDepth(riskPolicy, {
    files: changedFiles,
    ...(requestedDepth !== undefined ? { requested: requestedDepth } : {}),
  });
  const depthOverrides = depthRunOverrides(plan.depth);

  // 3. Validate executor before allocating run storage or launching Chrome
  const registry = verifyRuntime.executorRegistry ?? createDefaultExecutorRegistry();
  const adapter = registry.get(args.executor);
  if (adapter === undefined && verifyRuntime.sessionDriver === undefined) {
    return {
      code: 2,
      stdout: "",
      stderr: `Unknown executor ${JSON.stringify(args.executor)}; available: ${registry.list().map((a) => a.id).join(", ")}\n`,
    };
  }

  const sealBlockedSessionResult = async (opts: {
    readonly existingRunId?: string;
    readonly existingRunDir?: string;
    readonly limitId: string;
    readonly limitSummary: string;
    readonly sessionHint: string;
    readonly buildSummary: BuildStateSummary;
    readonly replayManifest: ReplayManifest;
    readonly hiddenCredentialCount?: number;
    readonly startedAt: string;
  }): Promise<CliResult> => {
    const blockedRunId = opts.existingRunId ?? verifyRuntime.runId ?? `verify-${randomHex12()}`;
    const blockedRunsRoot = join(tenantRoot, "runs");
    const blockedRunDir = opts.existingRunDir ?? join(blockedRunsRoot, blockedRunId);
    const blockedCapturesDir = join(blockedRunDir, "captures");
    const createdRunDir = opts.existingRunDir === undefined;
    if (createdRunDir) {
      try {
        mkdirSync(tenantRoot, { recursive: true, mode: 0o700 });
        mkdirSync(blockedRunsRoot, { recursive: true, mode: 0o700 });
        const tenantReal = realpathSync(tenantRoot);
        const runsReal = realpathSync(blockedRunsRoot);
        const relRuns = relative(tenantReal, runsReal);
        if (relRuns === "" || relRuns.startsWith("..") || isAbsolute(relRuns)) {
          throw new Error(`Runs directory ${blockedRunsRoot} escapes tenant directory ${tenantRoot}`);
        }
        mkdirSync(blockedRunDir, { mode: 0o700 });
        mkdirSync(blockedCapturesDir, { mode: 0o700 });
      } catch (e) {
        return {
          code: 1,
          stdout: "",
          stderr: `Could not exclusively create run directory ${blockedRunDir}: ${errMessage(e)}\n`,
        };
      }
    }
    const endedAt = now();
    const actorSeed = env.USER ?? env.LOGNAME ?? "local-operator";
    const actorId = `act-${createHash("sha256").update(actorSeed).digest("hex").slice(0, 12)}`;
    const redactor = new Redactor();
    const cleanSummary = sanitizeNoteText(opts.limitSummary, { redactText: (t) => redactor.redact(t) });
    const body: VerificationEvidenceBundleBody = {
      schema: EVIDENCE_BUNDLE_SCHEMA,
      exported_at: endedAt,
      change:
        args.change !== null
          ? {
              host: args.change.host,
              repo: `${args.change.owner}/${args.change.repo}`,
              pr: args.change.number,
              head_sha: expectedHeadSha,
              checked_sha: opts.buildSummary.checked_sha,
              build_state: opts.buildSummary.build_state,
              pr_head_served: opts.buildSummary.pr_head_served,
            }
          : {
              host: "local",
              repo: "local/url",
              pr: 1,
              head_sha: expectedHeadSha,
              checked_sha: opts.buildSummary.checked_sha,
              build_state: opts.buildSummary.build_state,
              pr_head_served: opts.buildSummary.pr_head_served,
            },
      run: {
        id: blockedRunId,
        kind: "review",
        follows: null,
        started_at: opts.startedAt,
        ended_at: endedAt,
        end: "blocked",
        change_verified: null,
      },
      execution: {
        executor_kind: args.executor,
        model: null,
        confinement: "none",
        guarantees: computeGuarantees({
          confinement: "none",
          ownAgent: args.executor === "own-agent",
          harnessCaptures: 0,
          hiddenCredentialCount: opts.hiddenCredentialCount ?? 0,
        }),
        initiated_by: {
          actor_id: actorId,
          github_login_hash: null,
          is_pr_author: null,
        },
      },
      risk_and_scope: {
        depth: plan.depth,
        tier: plan.tier,
        matched_areas: plan.matched.map((a) => ({ name: a.name, risk: a.risk })),
        skipped_reason: null,
      },
      checks: [],
      limits: [{ id: opts.limitId, summary_hash: sha256Hex(cleanSummary) }],
      findings: [],
      human_post: null,
    };

    const bundle = sealEvidenceBundle(body, sha256Hex, true);
    const validationErrors = validateEvidenceBundle(bundle, sha256Hex);
    const secretProblems: string[] = [];
    scanObjectForSecretsAndPii(bundle, "bundle", secretProblems);
    scanObjectForSecretsAndPii(opts.replayManifest, "replay", secretProblems);
    if (validationErrors.length > 0 || secretProblems.length > 0) {
      if (createdRunDir) rmSync(blockedRunDir, { recursive: true, force: true });
      return {
        code: 1,
        stdout: "",
        stderr: `Refusing to write invalid evidence bundle:\n${[...validationErrors, ...secretProblems].join("\n")}\n`,
      };
    }

    const replayPath = join(blockedRunDir, "replay.json");
    const bundlePath = join(blockedRunDir, "bundle.json");
    writeFileSync(replayPath, `${JSON.stringify(opts.replayManifest, null, 2)}\n`, {
      encoding: "utf8",
      mode: 0o600,
    });
    const notes = buildRunNotes({
      runId: blockedRunId,
      checks: [],
      limits: [{ id: opts.limitId, summary: cleanSummary }],
      findings: [],
      redactText: (t) => redactor.redact(t),
    });
    writeRunNotesAtomic(blockedRunDir, notes);
    writeFileSync(bundlePath, `${JSON.stringify(bundle, null, 2)}\n`, {
      encoding: "utf8",
      mode: 0o600,
    });

    let ingested = false;
    if (args.ingest) {
      if (args.change === null) {
        warn("Skipped --ingest: target is a direct URL without a PR reference.");
      } else {
        try {
          const governedInput = resolveGovernanceForVerify(config, args.governed, cwd);
          const token = (runtime.resolveToken ?? resolveGitHubToken)(env);
          const tenantId = existsSync(join(tenantRoot, "tenant.json"))
            ? args.tenantId
            : (args.tenantId ?? (/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(args.change.owner) ? args.change.owner : "default"));
          const tenant = openTenant(tenantRoot, tenantId);
          const release = lockTenant(tenant);
          try {
            const deps: CollectDeps = runtime.collectDeps ?? { now, random: randomHex12 };
            const collected = await collect(
              args.change,
              tenant,
              governedInput,
              token,
              deps,
              false,
              true,
              [bundlePath],
            );
            for (const p of collected.problems) warn(p);
            if (collected.note !== null) warn(collected.note);
            if (collected.ledger.outcome === "refused") {
              return {
                code: 1,
                stdout: "",
                stderr: `Run saved at ${bundlePath}, but ledger ingestion was refused: ${collected.problems.join("; ")}\n`,
              };
            }
            ingested = true;
          } finally {
            release();
          }
        } catch (ingestErr) {
          return {
            code: 1,
            stdout: "",
            stderr: `Run saved at ${bundlePath}, but ledger ingestion failed: ${errMessage(ingestErr)}\n`,
          };
        }
      }
    }

    warn(`${cleanSummary}`);
    const grade = gradeEvidenceBundle(bundle);
    if (args.tier === "agent") {
      return {
        code: 1,
        stdout: `${JSON.stringify({
          schema: AGENT_VERIFY_SCHEMA,
          runId: bundle.run.id,
          runDir: blockedRunDir,
          bundlePath,
          replayPath,
          ingested,
          grade,
          change: bundle.change,
          run: bundle.run,
          guarantees: bundle.execution.guarantees,
          checks: checksReached(bundle.checks),
          captures: [],
          sessionBlocked: true,
          sessionHint: opts.sessionHint,
          bundleSha256: bundle.integrity.bundle_sha256,
        }, null, 2)}\n`,
        stderr: `${errLines.join("\n")}\n`,
      };
    }
    if (args.tier === "full") {
      return {
        code: 1,
        stdout: `${JSON.stringify({
          bundle,
          grade,
          replay: opts.replayManifest,
          sessionBlocked: true,
          sessionHint: opts.sessionHint,
        }, null, 2)}\n`,
        stderr: `${errLines.join("\n")}\n`,
      };
    }
    return {
      code: 1,
      stdout: formatVerifyHuman(bundle, blockedRunDir, bundlePath, 0, 0, ingested, opts.sessionHint),
      stderr: `${errLines.join("\n")}\n`,
    };
  };

  // 4. Optional interactive human login (`--interactive-login`), `--refresh-on-expiry` TTY preflight, & OS keyring load
  const stdinStream = verifyRuntime.stdin ?? process.stdin;
  const isTty = "isTTY" in stdinStream && (stdinStream as NodeJS.ReadStream).isTTY === true;
  if (args.refreshOnExpiry && verifyRuntime.waitForUserReady === undefined && !isTty) {
    return {
      code: 2,
      stdout: "",
      stderr:
        "--refresh-on-expiry requires an interactive TTY to confirm sign-in completion (or run `fst creds login` manually first).\n",
    };
  }
  const waitForUserReady =
    verifyRuntime.waitForUserReady ??
    ((signal: AbortSignal) => waitForInteractiveLine(stdinStream, signal));

  const runInteractiveSessionCapture = async (
    store: SecretStore,
    slot: string,
    opts: { readonly reason?: string; readonly mergeExisting?: boolean } = {},
  ): Promise<void> => {
    const loginTransport =
      verifyRuntime.loginTransport ??
      (verifyRuntime.createLoginTransport !== undefined
        ? await verifyRuntime.createLoginTransport()
        : await ChromeCdpTransport.launch({ headless: false }));
    let captureStarted = false;
    try {
      const prefix = opts.reason !== undefined ? `${opts.reason}\n` : "";
      const promptMsg = `${prefix}Opened visible browser window for ${new Redactor().redactUrl(targetUrl)}. Complete SSO/MFA sign-in, then press Enter here to capture the session into slot \`${slot}\` (Ctrl+C to cancel)...\n`;
      if (verifyRuntime.onPrompt !== undefined) {
        verifyRuntime.onPrompt(promptMsg);
      } else {
        process.stderr.write(promptMsg);
      }
      captureStarted = true;
      const captured = await captureInteractiveLoginSession({
        transport: loginTransport,
        allowedOrigins: [origin],
        startUrl: targetUrl,
        waitForUserReady,
        now,
      });
      if (opts.mergeExisting === true) {
        await saveRefreshedSessionToKeyring(store, slot, captured.access, origin);
      } else {
        await saveAccessToKeyring(store, slot, captured.access);
      }
    } catch (e) {
      if (!captureStarted) {
        await loginTransport.close().catch(() => {});
      }
      throw e;
    }
  };

  let access: AccessSettings | undefined;
  let secretStoreRef: SecretStore | undefined;
  let sessionRefreshed = false;
  if (args.credentialSlot !== undefined) {
    const store = verifyRuntime.secretStore ?? createSecretStore(tenantRoot, { env });
    secretStoreRef = store;
    if (args.interactiveLogin) {
      if (verifyRuntime.waitForUserReady === undefined && !isTty) {
        return {
          code: 2,
          stdout: "",
          stderr:
            "--interactive-login requires an interactive TTY to confirm sign-in completion (or run `fst creds login` with --post-login-url first).\n",
        };
      }
      try {
        await runInteractiveSessionCapture(store, args.credentialSlot);
      } catch (e) {
        return { code: 1, stdout: "", stderr: `${errMessage(e)}\n` };
      }
    }

    const loadKeyringAccess = () =>
      loadAccessFromKeyring(store, args.credentialSlot!, origin, {
        now,
        ...(discoveredViaWildcard ? { requireExplicitOriginBinding: true } : {}),
      });

    try {
      const loaded = await loadKeyringAccess();
      if (loaded === null) {
        return {
          code: 1,
          stdout: "",
          stderr: `Credential slot ${JSON.stringify(args.credentialSlot)} was not found in ${store.backend}\n`,
        };
      }
      access = loaded;
    } catch (e) {
      if (e instanceof SessionExpiredError && args.refreshOnExpiry && !sessionRefreshed) {
        sessionRefreshed = true;
        try {
          await runInteractiveSessionCapture(store, args.credentialSlot, {
            reason: e.message,
            mergeExisting: true,
          });
          const reloaded = await loadKeyringAccess();
          if (reloaded === null) {
            return {
              code: 1,
              stdout: "",
              stderr: `Credential slot ${JSON.stringify(args.credentialSlot)} could not be loaded after interactive refresh\n`,
            };
          }
          access = reloaded;
          warn(`Refreshed expired session in slot ${JSON.stringify(args.credentialSlot)} for ${origin}.`);
        } catch (refreshErr) {
          return { code: 1, stdout: "", stderr: `${errMessage(refreshErr)}\n` };
        }
      } else if (e instanceof SessionExpiredError) {
        const hint =
          e.hint ?? `Re-run \`fst creds login ${args.credentialSlot} --origin ${origin}\` to capture a fresh session.`;
        const preflightRunId = verifyRuntime.runId ?? `verify-${randomHex12()}`;
        return sealBlockedSessionResult({
          existingRunId: preflightRunId,
          limitId: "lim-session-expired",
          limitSummary: `${e.message}. ${hint}`,
          sessionHint: hint,
          buildSummary: {
            build_state: "unverified",
            checked_sha: null,
            pr_head_served: null,
            observed_values: [],
            last_reason: e.message,
          },
          replayManifest: {
            schema: REPLAY_MANIFEST_SCHEMA,
            run_id: preflightRunId,
            redaction_enforced: true,
            frames: [],
          },
          startedAt: now(),
        });
      } else {
        return { code: 1, stdout: "", stderr: `${errMessage(e)}\n` };
      }
    }
  }

  // 4a. Fail closed on formLogin config/credential mismatches:
  //   - Profile configures formLogin without formLogin creds (and no other explicit auth), OR
  //   - Keyring slot provides formLogin creds without a resolved formLogin profile config.
  const hasOtherExplicitAuth =
    args.interactiveLogin ||
    access?.cookies !== undefined ||
    access?.storage !== undefined ||
    access?.basicAuth !== undefined ||
    access?.headers !== undefined;

  if (access?.formLogin !== undefined && formLoginConfig === undefined && !hasOtherExplicitAuth) {
    const hint =
      matchedOriginProfiles.length > 1
        ? `Multiple profiles in .fieldstation.json match ${origin}; pass --profile <name> to select the formLogin profile.`
        : `Configure \`profiles.<name>.formLogin\` in .fieldstation.json (and pass \`--profile <name>\`) for ${origin}.`;
    const preflightRunId = verifyRuntime.runId ?? `verify-${randomHex12()}`;
    return sealBlockedSessionResult({
      existingRunId: preflightRunId,
      limitId: "lim-form-login-failed",
      limitSummary: `Credential slot ${JSON.stringify(args.credentialSlot ?? "")} contains formLogin credentials, but no matching formLogin profile was resolved. ${hint}`,
      sessionHint: hint,
      buildSummary: {
        build_state: "unverified",
        checked_sha: null,
        pr_head_served: null,
        observed_values: [],
        last_reason: "missing or ambiguous formLogin profile in .fieldstation.json",
      },
      replayManifest: {
        schema: REPLAY_MANIFEST_SCHEMA,
        run_id: preflightRunId,
        redaction_enforced: true,
        frames: [],
      },
      startedAt: now(),
    });
  }

  const shouldRunFormLogin =
    formLoginConfig !== undefined &&
    (access?.formLogin !== undefined || !hasOtherExplicitAuth);

  if (shouldRunFormLogin && access?.formLogin === undefined) {
    const slotArg = args.credentialSlot ?? "<slot>";
    const hint = `Store formLogin credentials via \`fst creds set ${slotArg} --origin ${origin}\` and pass \`--credential-slot ${slotArg}\`.`;
    const preflightRunId = verifyRuntime.runId ?? `verify-${randomHex12()}`;
    return sealBlockedSessionResult({
      existingRunId: preflightRunId,
      limitId: "lim-form-login-failed",
      limitSummary: `Profile requires HTML form sign-in, but no formLogin credentials were found in slot ${JSON.stringify(slotArg)}. ${hint}`,
      sessionHint: hint,
      buildSummary: {
        build_state: "unverified",
        checked_sha: null,
        pr_head_served: null,
        observed_values: [],
        last_reason: "missing formLogin credentials in OS keyring",
      },
      replayManifest: {
        schema: REPLAY_MANIFEST_SCHEMA,
        run_id: preflightRunId,
        redaction_enforced: true,
        frames: [],
      },
      startedAt: now(),
    });
  }

  // 4b. Fail-closed container runtime & image preflight before launching Chromium or creating a run dir.
  let resolvedContainerEnv: { readonly runtime: ContainerRuntimeKind; readonly image: string } | undefined;
  if (args.container && verifyRuntime.sessionDriver === undefined) {
    if (adapter !== undefined && adapter.supportsHostFencing && args.agentCmd !== undefined && args.agentCmd.trim() !== "") {
      return {
        code: 1,
        stdout: "",
        stderr: `Refusing --container with --agent-cmd on ${adapter.id}: a custom binary cannot guarantee first-class confinement (use --executor own-agent instead)\n`,
      };
    }
    try {
      resolvedContainerEnv = probeContainerEnvironment({
        ...(args.containerRuntime !== undefined ? { runtime: args.containerRuntime } : {}),
        ...(args.containerImage !== undefined ? { image: args.containerImage } : {}),
        executorId: args.executor,
        env,
        ...(verifyRuntime.containerProbe !== undefined ? { probeExec: verifyRuntime.containerProbe } : {}),
      });
    } catch (e) {
      const hint = e instanceof Error && "hint" in e && typeof e.hint === "string" ? `\n${e.hint}` : "";
      return { code: 1, stdout: "", stderr: `${errMessage(e)}${hint}\n` };
    }
  }

  // 5. Launch credential-blind browser harness before creating run folder
  let transport: CdpTransport;
  try {
    transport =
      verifyRuntime.transport ??
      (verifyRuntime.createTransport !== undefined
        ? await verifyRuntime.createTransport()
        : await ChromeCdpTransport.launch());
  } catch (e) {
    return { code: 1, stdout: "", stderr: `${errMessage(e)}\n` };
  }

  // 6. Exclusively allocate `<tenant>/runs/<run-id>/` with restrictive permissions (0o700)
  const runId = verifyRuntime.runId ?? `verify-${randomHex12()}`;
  const runsRoot = join(tenantRoot, "runs");
  const runDir = join(runsRoot, runId);
  const capturesDir = join(runDir, "captures");
  try {
    mkdirSync(runsRoot, { recursive: true, mode: 0o700 });
    mkdirSync(runDir, { mode: 0o700 });
    mkdirSync(capturesDir, { mode: 0o700 });
  } catch (e) {
    await transport.close().catch(() => {});
    return {
      code: 1,
      stdout: "",
      stderr: `Could not exclusively create run directory ${runDir}: ${errMessage(e)}\n`,
    };
  }

  const startedAt = now();
  let activeHarness = new CredentialBlindHarness({
    runId,
    transport,
    allowedOrigins: [origin],
    ...(access !== undefined ? { access } : {}),
    expectedHeadSha,
    buildMetaTag,
    capturesDir,
    now,
  });

  let outcome: AgentOutcome;
  let confinement: "container" | "agent-settings" | "none" = "none";
  let ownAgent = false;
  let executorKind = args.executor;

  const urlRedactor = new Redactor();
  const safeTargetUrl = urlRedactor.redactUrl(targetUrl);
  const guidance = riskGuidancePrompt(plan);
  const prompt = [
    `Verify ${args.change ? `${args.change.owner}/${args.change.repo}#${args.change.number}` : safeTargetUrl} at ${safeTargetUrl}.`,
    ...(guidance ? [guidance] : []),
    "Use Fieldstation's MCP tools exclusively, cite harness capture hashes for seen checks, and report any unresolved limits.",
  ].join("\n\n");

  const tempCfgBase = mkdtempSync(join(tmpdir(), "fieldstation-mcp-cfg-"));
  let bridge: { close(): Promise<void> } | null = null;
  let runPersisted = false;

  try {
    await activeHarness.start();
    if (shouldRunFormLogin && formLoginConfig !== undefined && access?.formLogin !== undefined) {
      try {
        await activeHarness.performFormLogin(
          formLoginConfig,
          access.formLogin,
          verifyRuntime.formLoginTimeoutMs !== undefined
            ? { timeoutMs: verifyRuntime.formLoginTimeoutMs }
            : {},
        );
      } catch (loginErr) {
        const slotArg = args.credentialSlot ?? "<slot>";
        const reason =
          loginErr instanceof FormLoginError
            ? loginErr.message
            : activeHarness.redactText(errMessage(loginErr));
        const hint = `Verify formLogin selectors in .fieldstation.json and credentials in slot \`${slotArg}\` (\`fst creds set ${slotArg} --origin ${origin}\`).`;
        runPersisted = true;
        return await sealBlockedSessionResult({
          existingRunId: runId,
          existingRunDir: runDir,
          limitId: "lim-form-login-failed",
          limitSummary: `Form sign-in failed: ${reason}. ${hint}`,
          sessionHint: hint,
          buildSummary: activeHarness.buildSummary(),
          replayManifest: activeHarness.replayManifest(),
          hiddenCredentialCount: activeHarness.hiddenCredentialCount,
          startedAt,
        });
      }
    }
    let initialNav = await activeHarness.navigate(targetUrl);
    if (args.credentialSlot !== undefined) {
      let rejection = detectSessionRejection(initialNav);
      if (
        rejection.rejected &&
        args.refreshOnExpiry &&
        !sessionRefreshed &&
        !shouldRunFormLogin &&
        secretStoreRef !== undefined &&
        (await isRefreshableSessionSlot(secretStoreRef, args.credentialSlot, origin))
      ) {
        sessionRefreshed = true;
        await activeHarness.close().catch(() => {});
        await runInteractiveSessionCapture(secretStoreRef, args.credentialSlot, {
          reason: rejection.reason ?? "Session was rejected by target origin",
          mergeExisting: true,
        });
        const reloaded = await loadAccessFromKeyring(secretStoreRef, args.credentialSlot, origin, {
          now,
          ...(discoveredViaWildcard ? { requireExplicitOriginBinding: true } : {}),
        });
        if (reloaded === null) {
          throw new Error(`Credential slot ${JSON.stringify(args.credentialSlot)} could not be loaded after interactive refresh`);
        }
        access = reloaded;
        rmSync(capturesDir, { recursive: true, force: true });
        mkdirSync(capturesDir, { mode: 0o700 });
        const retryTransport =
          verifyRuntime.createTransport !== undefined
            ? await verifyRuntime.createTransport()
            : await ChromeCdpTransport.launch();
        activeHarness = new CredentialBlindHarness({
          runId,
          transport: retryTransport,
          allowedOrigins: [origin],
          access,
          expectedHeadSha,
          buildMetaTag,
          capturesDir,
          now,
        });
        await activeHarness.start();
        initialNav = await activeHarness.navigate(targetUrl);
        rejection = detectSessionRejection(initialNav);
        if (!rejection.rejected) {
          warn(`Refreshed rejected session in slot ${JSON.stringify(args.credentialSlot)} for ${origin} and retried cleanly.`);
        }
      }
      if (rejection.rejected) {
        const hint = `Re-run \`fst creds login ${args.credentialSlot} --origin ${origin}\` to capture a fresh session.`;
        runPersisted = true;
        return await sealBlockedSessionResult({
          existingRunId: runId,
          existingRunDir: runDir,
          limitId: "lim-session-rejected",
          limitSummary: `${rejection.reason}. ${hint}`,
          sessionHint: hint,
          buildSummary: activeHarness.buildSummary(),
          replayManifest: activeHarness.replayManifest(),
          hiddenCredentialCount: activeHarness.hiddenCredentialCount,
          startedAt,
        });
      }
    }
    const mcp = new FieldstationMcpServer(activeHarness);

    if (verifyRuntime.sessionDriver !== undefined) {
      const isFenced = args.restricted && (adapter?.supportsHostFencing ?? args.executor === "claude-code");
      ownAgent = args.executor === "own-agent";
      confinement =
        args.container && !ownAgent && (adapter?.supportsHostFencing ?? false)
          ? "container"
          : isFenced && !ownAgent
            ? "agent-settings"
            : "none";
      outcome = await verifyRuntime.sessionDriver({ mcp, harness: activeHarness, plan, prompt });
    } else if (args.container) {
      // Host-owned MCP bridge -> hardened Docker/Podman container.
      // Linux uses a 0o600 Unix socket file mount; macOS/VM runtimes use authenticated host loopback.
      const bridgeMode =
        verifyRuntime.containerBridgeMode ?? (process.platform === "linux" ? "unix-socket" : "host-loopback");
      let containerBridge: ContainerBridgeInfo;
      if (bridgeMode === "unix-socket") {
        const unixBridge = await startMcpUnixSocketBridge(mcp);
        bridge = unixBridge;
        containerBridge = {
          kind: "unix-socket",
          socketPath: unixBridge.socketPath,
          socketName: "mcp.sock",
          token: unixBridge.token,
        };
      } else {
        const loopbackBridge = await startMcpLoopbackBridge(mcp);
        bridge = loopbackBridge;
        const port = Number(new URL(loopbackBridge.url).port);
        containerBridge = {
          kind: "host-loopback",
          port,
          token: loopbackBridge.token,
        };
      }
      const execResult = await runContainerizedExecutor({
        adapter: adapter!,
        spec: {
          runId,
          prompt,
          mcpServerCommand: "fst",
          mcpServerArgs: ["mcp"],
          configDir: tempCfgBase,
          workDir: cwd,
          restricted: args.restricted,
          container: true,
          ...(args.model !== undefined ? { model: args.model } : {}),
          ...(args.agentCmd !== undefined ? { customCommand: args.agentCmd } : {}),
          ...(args.agentArgs.length > 0 ? { customArgs: args.agentArgs } : {}),
          ...(depthOverrides.minutes !== undefined ? { timeoutMs: depthOverrides.minutes * 60_000 } : {}),
          env,
        },
        bridge: containerBridge,
        containerOptions: {
          ...(args.containerRuntime !== undefined ? { runtime: args.containerRuntime } : {}),
          ...(args.containerImage !== undefined ? { image: args.containerImage } : {}),
          ...(resolvedContainerEnv !== undefined ? { resolvedEnvironment: resolvedContainerEnv } : {}),
          env,
          ...(verifyRuntime.containerProbe !== undefined ? { probeExec: verifyRuntime.containerProbe } : {}),
          ...(verifyRuntime.containerCleanup !== undefined ? { cleanupContainer: verifyRuntime.containerCleanup } : {}),
          ...(verifyRuntime.containerUser !== undefined ? { containerUser: verifyRuntime.containerUser } : {}),
        },
        ...(verifyRuntime.processLauncher !== undefined ? { launcher: verifyRuntime.processLauncher } : {}),
      });
      outcome = execResult.outcome;
      confinement = execResult.invocation.confinement;
      ownAgent = execResult.invocation.ownAgent;
      executorKind = execResult.invocation.executorKind;
    } else {
      // Live loopback MCP bridge connecting the spawned agent (`fst mcp`) to our in-process harness.
      const loopbackBridge = await startMcpLoopbackBridge(mcp);
      bridge = loopbackBridge;
      const isTsSource = import.meta.url.endsWith(".ts");
      const cliEntry = fileURLToPath(new URL(isTsSource ? "./main.ts" : "./main.js", import.meta.url));
      const mcpServerArgs = isTsSource
        ? ["--conditions=@fieldstationsh/source", cliEntry, "mcp"]
        : [cliEntry, "mcp"];
      const execResult = await runExecutorAdapter(
        adapter!,
        {
          runId,
          prompt,
          mcpServerCommand: process.execPath,
          mcpServerArgs,
          mcpServerEnv: {
            FIELDSTATION_MCP_URL: loopbackBridge.url,
            FIELDSTATION_MCP_TOKEN: loopbackBridge.token,
          },
          configDir: tempCfgBase,
          workDir: cwd,
          restricted: args.restricted,
          ...(args.model !== undefined ? { model: args.model } : {}),
          ...(args.agentCmd !== undefined ? { customCommand: args.agentCmd } : {}),
          ...(args.agentArgs.length > 0 ? { customArgs: args.agentArgs } : {}),
          ...(depthOverrides.minutes !== undefined ? { timeoutMs: depthOverrides.minutes * 60_000 } : {}),
          env,
        },
        verifyRuntime.processLauncher,
      );
      outcome = execResult.outcome;
      confinement = execResult.invocation.confinement;
      ownAgent = execResult.invocation.ownAgent;
      executorKind = execResult.invocation.executorKind;
    }

    const endedAt = now();
    const actorSeed = env.USER ?? env.LOGNAME ?? "local-operator";
    const actorId = `act-${createHash("sha256").update(actorSeed).digest("hex").slice(0, 12)}`;

    const bundle = mcp.sealBundle({
      change:
        args.change !== null
          ? {
              host: args.change.host,
              repo: `${args.change.owner}/${args.change.repo}`,
              pr: args.change.number,
              head_sha: expectedHeadSha,
            }
          : {
              host: "local",
              repo: "local/url",
              pr: 1,
              head_sha: expectedHeadSha,
            },
      startedAt,
      endedAt,
      end: outcome.end,
      executorKind,
      model: outcome.model,
      confinement,
      ownAgent,
      initiatedBy: {
        actor_id: actorId,
        github_login_hash: null,
        is_pr_author: null,
      },
      riskAndScope: {
        depth: plan.depth,
        tier: plan.tier,
        matched_areas: plan.matched.map((a) => ({ name: a.name, risk: a.risk })),
        skipped_reason: null,
      },
    });

    const replayManifest = activeHarness.replayManifest();
    const validationErrors = validateEvidenceBundle(bundle, sha256Hex);
    const secretProblems: string[] = [];
    scanObjectForSecretsAndPii(bundle, "bundle", secretProblems);
    scanObjectForSecretsAndPii(replayManifest, "replay", secretProblems);
    if (validationErrors.length > 0 || secretProblems.length > 0) {
      return {
        code: 1,
        stdout: "",
        stderr: `Refusing to write invalid evidence bundle:\n${[...validationErrors, ...secretProblems].join("\n")}\n`,
      };
    }

    // Write `replay.json` and local-only redacted `notes.json` BEFORE `bundle.json`
    // so `bundle.json` only exists after the complete run is persisted.
    const replayPath = join(runDir, "replay.json");
    const bundlePath = join(runDir, "bundle.json");
    writeFileSync(replayPath, `${JSON.stringify(replayManifest, null, 2)}\n`, {
      encoding: "utf8",
      mode: 0o600,
    });
    writeRunNotesAtomic(runDir, mcp.buildNotes());
    writeFileSync(bundlePath, `${JSON.stringify(bundle, null, 2)}\n`, {
      encoding: "utf8",
      mode: 0o600,
    });
    runPersisted = true;

    // Optional ledger ingestion (`--ingest`) for PR targets (preserves `.fieldstation.json` governance!)
    let ingested = false;
    let ingestHadProblems = false;
    if (args.ingest) {
      if (args.change === null) {
        warn("Skipped --ingest: target is a direct URL without a PR reference.");
      } else {
        const governedInput = resolveGovernanceForVerify(config, args.governed, cwd);
        const token = (runtime.resolveToken ?? resolveGitHubToken)(env);
        const tenantId = existsSync(join(tenantRoot, "tenant.json"))
          ? args.tenantId
          : (args.tenantId ?? (/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(args.change.owner) ? args.change.owner : "default"));
        const tenant = openTenant(tenantRoot, tenantId);
        const release = lockTenant(tenant);
        try {
          const deps: CollectDeps = runtime.collectDeps ?? { now, random: randomHex12 };
          const collected = await collect(
            args.change,
            tenant,
            governedInput,
            token,
            deps,
            false,
            true,
            [bundlePath],
          );
          for (const p of collected.problems) warn(p);
          if (collected.note !== null) warn(collected.note);
          if (collected.ledger.outcome === "refused") {
            return {
              code: 1,
              stdout: "",
              stderr: `Run saved at ${bundlePath}, but ledger ingestion was refused: ${collected.problems.join("; ")}\n`,
            };
          }
          ingested = true;
          if (collected.problems.length > 0) ingestHadProblems = true;
        } finally {
          release();
        }
      }
    }

    const captures = activeHarness.captures();
    const withheldCount = captures.filter((c) => c.withheldReason !== null).length;
    const exitCode = outcome.end === "completed" && !ingestHadProblems ? 0 : 1;
    if (outcome.end !== "completed") {
      const safeSummary =
        outcome.summary !== null
          ? (() => {
              const redacted = urlRedactor.redact(outcome.summary);
              return containsSecret(redacted) || containsPersonalData(redacted)
                ? "<redacted agent output>"
                : redacted;
            })()
          : null;
      warn(`Verification executor ended with status ${outcome.end}${safeSummary ? `: ${safeSummary}` : ""}.`);
    }

    if (args.tier === "agent") {
      const payload = {
        schema: AGENT_VERIFY_SCHEMA,
        runId: bundle.run.id,
        runDir,
        bundlePath,
        replayPath,
        ingested,
        ...(sessionRefreshed ? { sessionRefreshed: true } : {}),
        grade: gradeEvidenceBundle(bundle),
        change: bundle.change,
        run: bundle.run,
        guarantees: bundle.execution.guarantees,
        checks: checksReached(bundle.checks),
        captures: captures.map((c) => ({
          filename: c.filename,
          sha256: c.sha256,
          withheld: c.withheldReason !== null,
        })),
        bundleSha256: bundle.integrity.bundle_sha256,
      };
      return {
        code: exitCode,
        stdout: `${JSON.stringify(payload, null, 2)}\n`,
        stderr: errLines.length > 0 ? `${errLines.join("\n")}\n` : "",
      };
    }

    if (args.tier === "full") {
      const fullPayload = {
        bundle,
        grade: gradeEvidenceBundle(bundle),
        replay: activeHarness.replayManifest(),
        ...(sessionRefreshed ? { sessionRefreshed: true } : {}),
      };
      return {
        code: exitCode,
        stdout: `${JSON.stringify(fullPayload, null, 2)}\n`,
        stderr: errLines.length > 0 ? `${errLines.join("\n")}\n` : "",
      };
    }

    return {
      code: exitCode,
      stdout: formatVerifyHuman(bundle, runDir, bundlePath, captures.length, withheldCount, ingested),
      stderr: errLines.length > 0 ? `${errLines.join("\n")}\n` : "",
    };
  } catch (e) {
    if (!runPersisted) {
      rmSync(runDir, { recursive: true, force: true });
    }
    return { code: 1, stdout: "", stderr: `${errMessage(e)}\n` };
  } finally {
    if (bridge !== null) await bridge.close().catch(() => {});
    rmSync(tempCfgBase, { recursive: true, force: true });
    await activeHarness.close().catch(() => {});
  }
}
