// Local-only `fst retest <run-id>` 0-token deterministic retest command.
//
// Lazy-loaded by `main.ts` only when `fst retest` is invoked (AGENTS.md DAG).
// Replays a prior local run's `replay.json` through `CredentialBlindHarness` at
// 0 LLM tokens, enforces core retest demotion rules (same-build / unverified-build /
// incomplete), writes `<tenant>/runs/<new-run-id>/`, and optionally ingests into
// the PR ledger.

import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { isAbsolute, join, relative, resolve } from "node:path";
import type { Readable } from "node:stream";

import {
  EVIDENCE_BUNDLE_SCHEMA,
  computeGuarantees,
  gradeEvidenceBundle,
  guaranteesLine,
  handoffBrief,
  handoffReport,
  retestWords,
  sealEvidenceBundle,
  validateEvidenceBundle,
  validateExpectUrlPattern,
  type ChangeId,
  type Governance,
  type VerificationEvidenceBundleBody,
} from "@fieldstationsh/core";
import {
  collect,
  compileConfigToGovernance,
  containsPersonalData,
  containsSecret,
  ledgerFile,
  lockTenant,
  mergeGovernedWithConfig,
  openTenant,
  randomHex12,
  readFieldstationConfig,
  readGovernedFile,
  readLedgerFile,
  readLocalRun,
  resolveGitHubToken,
  sha256Hex,
  utcNow,
  type CollectDeps,
  type FieldstationConfig,
} from "@fieldstationsh/github";
import {
  ChromeCdpTransport,
  DEFAULT_BUILD_META_TAG,
  REPLAY_MANIFEST_SCHEMA,
  Redactor,
  SessionExpiredError,
  assertSafeDomSelector,
  buildRunNotes,
  captureInteractiveLoginSession,
  createSecretStore,
  isRefreshableSessionSlot,
  loadAccessFromKeyring,
  normalizeOrigin,
  readOptionalRunNotes,
  replayManifestOrigins,
  resolveRunNotes,
  runDeterministicRetest,
  sanitizeNoteText,
  saveRefreshedSessionToKeyring,
  validateCredentialSlotName,
  validateReplayManifest,
  waitForInteractiveLine,
  writeRunNotesAtomic,
  type AccessSettings,
  type CdpTransport,
  type ReplayManifest,
  type RunNotesManifest,
  type SecretStore,
} from "@fieldstationsh/verifier";

import type { CliResult, CliRuntime } from "./commands.ts";
import { sanitizeGitHubMentions, type OutputTier } from "./output.ts";

export const AGENT_RETEST_SCHEMA = "fieldstation-retest/1" as const;

const FULL_SHA = /^[0-9a-f]{40}$/;
const RUN_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const DEFAULT_TENANT_DIR = ".fieldstation";
const DEFAULT_CONFIG_FILE = ".fieldstation.json";

export interface RetestCommandArgs {
  readonly priorRunId: string;
  readonly targetUrl: string | undefined;
  readonly profile: string | undefined;
  readonly headSha: string | undefined;
  readonly buildMetaTag: string | undefined;
  readonly credentialSlot: string | undefined;
  readonly refreshOnExpiry: boolean;
  readonly tenantDir: string | undefined;
  readonly tenantId: string | undefined;
  readonly config: string | undefined;
  readonly governed: string | undefined;
  readonly expectText: readonly string[];
  readonly forbidText: readonly string[];
  readonly expectSelector: readonly string[];
  readonly forbidSelector: readonly string[];
  readonly expectUrl: readonly string[];
  readonly expectStatus: readonly number[];
  readonly ingest: boolean;
  readonly tier: OutputTier;
}

export interface RetestRuntime {
  readonly transport?: CdpTransport;
  readonly createTransport?: () => Promise<CdpTransport>;
  readonly loginTransport?: CdpTransport;
  readonly createLoginTransport?: () => Promise<CdpTransport>;
  readonly waitForUserReady?: (signal: AbortSignal) => Promise<void>;
  readonly stdin?: Readable;
  readonly onPrompt?: (message: string) => void;
  readonly secretStore?: SecretStore;
  readonly formLoginTimeoutMs?: number;
  readonly runId?: string;
  readonly now?: () => string;
}

function errMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function hasEmbeddedUrlCredentials(raw: string): boolean {
  const secretParam = /(?:^|[?&#])(?:token|access_token|id_token|refresh_token|secret|password|passwd|api_key|apikey|session_id|sid|code|sig|signature|jwt)=/i;
  try {
    const u = new URL(raw);
    if (u.username !== "" || u.password !== "") return true;
    if (u.search.length > 1 && secretParam.test(u.search)) return true;
    if (u.hash.length > 1 && secretParam.test(u.hash)) return true;
    return false;
  } catch {
    return /https?:\/\/[^/\s@]+@/.test(raw);
  }
}

export function parseRetestCommand(argv: readonly string[]): RetestCommandArgs | { readonly error: string } {
  for (const rawArg of argv) {
    if (hasEmbeddedUrlCredentials(rawArg) || containsSecret(rawArg)) {
      return {
        error: "Refusing raw secret or embedded URL credentials on the command line; use --credential-slot with `fst creds set`",
      };
    }
  }

  let priorRunId: string | undefined;
  let targetUrl: string | undefined;
  let profile: string | undefined;
  let headSha: string | undefined;
  let buildMetaTag: string | undefined;
  let credentialSlot: string | undefined;
  let refreshOnExpiry = false;
  let tenantDir: string | undefined;
  let tenantId: string | undefined;
  let config: string | undefined;
  let governed: string | undefined;
  const expectText: string[] = [];
  const forbidText: string[] = [];
  const expectSelector: string[] = [];
  const forbidSelector: string[] = [];
  const expectUrl: string[] = [];
  const expectStatus: number[] = [];
  let ingest = false;
  let json = false;
  let full = false;

  const takeValue = (i: number, flag: string): { value: string; next: number } | { error: string } => {
    const val = argv[i + 1];
    if (val === undefined || val.startsWith("--")) {
      return { error: `Flag ${flag} requires a value` };
    }
    return { value: val, next: i + 1 };
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--json") {
      json = true;
    } else if (arg === "--full") {
      full = true;
    } else if (arg === "--ingest") {
      ingest = true;
    } else if (arg === "--url") {
      if (targetUrl !== undefined) return { error: "Duplicate flag: --url" };
      const r = takeValue(i, arg);
      if ("error" in r) return r;
      if (normalizeOrigin(r.value) === "null") {
        return { error: "Invalid --url: expected http:// or https:// URL" };
      }
      targetUrl = r.value;
      i = r.next;
    } else if (arg === "--profile") {
      if (profile !== undefined) return { error: "Duplicate flag: --profile" };
      const r = takeValue(i, arg);
      if ("error" in r) return r;
      profile = r.value;
      i = r.next;
    } else if (arg === "--head-sha") {
      if (headSha !== undefined) return { error: "Duplicate flag: --head-sha" };
      const r = takeValue(i, arg);
      if ("error" in r) return r;
      if (!FULL_SHA.test(r.value)) {
        return { error: `Invalid --head-sha ${JSON.stringify(r.value)}: expected 40-character lowercase hex SHA` };
      }
      headSha = r.value;
      i = r.next;
    } else if (arg === "--build-meta") {
      if (buildMetaTag !== undefined) return { error: "Duplicate flag: --build-meta" };
      const r = takeValue(i, arg);
      if ("error" in r) return r;
      if (r.value.trim() === "") return { error: "--build-meta must not be empty" };
      buildMetaTag = r.value;
      i = r.next;
    } else if (arg === "--credential-slot") {
      if (credentialSlot !== undefined) return { error: "Duplicate flag: --credential-slot" };
      const r = takeValue(i, arg);
      if ("error" in r) return r;
      try {
        validateCredentialSlotName(r.value);
      } catch (e) {
        return { error: errMessage(e) };
      }
      credentialSlot = r.value;
      i = r.next;
    } else if (arg === "--refresh-on-expiry") {
      refreshOnExpiry = true;
    } else if (arg === "--tenant") {
      if (tenantDir !== undefined) return { error: "Duplicate flag: --tenant" };
      const r = takeValue(i, arg);
      if ("error" in r) return r;
      tenantDir = r.value;
      i = r.next;
    } else if (arg === "--tenant-id") {
      if (tenantId !== undefined) return { error: "Duplicate flag: --tenant-id" };
      const r = takeValue(i, arg);
      if ("error" in r) return r;
      tenantId = r.value;
      i = r.next;
    } else if (arg === "--config") {
      if (config !== undefined) return { error: "Duplicate flag: --config" };
      const r = takeValue(i, arg);
      if ("error" in r) return r;
      config = r.value;
      i = r.next;
    } else if (arg === "--governed") {
      if (governed !== undefined) return { error: "Duplicate flag: --governed" };
      const r = takeValue(i, arg);
      if ("error" in r) return r;
      governed = r.value;
      i = r.next;
    } else if (arg === "--expect-text") {
      const r = takeValue(i, arg);
      if ("error" in r) return r;
      if (r.value.trim() === "") return { error: "--expect-text must not be empty" };
      if (containsPersonalData(r.value)) {
        return { error: "--expect-text must not contain personal data (@-mentions or emails)" };
      }
      expectText.push(r.value);
      i = r.next;
    } else if (arg === "--forbid-text") {
      const r = takeValue(i, arg);
      if ("error" in r) return r;
      if (r.value.trim() === "") return { error: "--forbid-text must not be empty" };
      if (containsPersonalData(r.value)) {
        return { error: "--forbid-text must not contain personal data (@-mentions or emails)" };
      }
      forbidText.push(r.value);
      i = r.next;
    } else if (arg === "--expect-selector") {
      const r = takeValue(i, arg);
      if ("error" in r) return r;
      if (containsPersonalData(r.value)) {
        return { error: "--expect-selector must not contain personal data (@-mentions or emails)" };
      }
      try {
        assertSafeDomSelector(r.value);
      } catch (e) {
        return { error: `Invalid --expect-selector: ${errMessage(e)}` };
      }
      expectSelector.push(r.value);
      i = r.next;
    } else if (arg === "--forbid-selector") {
      const r = takeValue(i, arg);
      if ("error" in r) return r;
      if (containsPersonalData(r.value)) {
        return { error: "--forbid-selector must not contain personal data (@-mentions or emails)" };
      }
      try {
        assertSafeDomSelector(r.value);
      } catch (e) {
        return { error: `Invalid --forbid-selector: ${errMessage(e)}` };
      }
      forbidSelector.push(r.value);
      i = r.next;
    } else if (arg === "--expect-url") {
      const r = takeValue(i, arg);
      if ("error" in r) return r;
      if (containsPersonalData(r.value)) {
        return { error: "--expect-url must not contain personal data (@-mentions or emails)" };
      }
      const normalized = validateExpectUrlPattern(r.value);
      if (normalized === null) {
        return {
          error: `Invalid --expect-url ${JSON.stringify(r.value)}: expected a path prefix starting with / or an http(s):// URL without query/hash or dot segments`,
        };
      }
      expectUrl.push(normalized);
      i = r.next;
    } else if (arg === "--expect-status") {
      const r = takeValue(i, arg);
      if ("error" in r) return r;
      if (!/^[1-5]\d\d$/.test(r.value.trim())) {
        return { error: `Invalid --expect-status ${JSON.stringify(r.value)}: expected an HTTP status code (100-599)` };
      }
      expectStatus.push(Number(r.value.trim()));
      i = r.next;
    } else if (arg.startsWith("-")) {
      const flagName = arg.includes("=") ? arg.slice(0, arg.indexOf("=")) : arg;
      return { error: `Unknown flag for fst retest: ${flagName} (run \`fst --help\` for usage)` };
    } else if (priorRunId === undefined) {
      priorRunId = arg;
    } else {
      return { error: `Unexpected positional argument: ${arg}` };
    }
  }

  if (json && full) {
    return { error: "Cannot pass both --json and --full" };
  }
  if (refreshOnExpiry && credentialSlot === undefined) {
    return {
      error: "--refresh-on-expiry requires --credential-slot <name> so refreshed session state is stored in your OS keyring",
    };
  }
  if (priorRunId === undefined) {
    return { error: "Usage: fst retest <run-id> [--url <url>] [--head-sha <sha>] [--credential-slot <slot>] [--refresh-on-expiry] [--ingest] [--json | --full]" };
  }

  return {
    priorRunId,
    targetUrl,
    profile,
    headSha,
    buildMetaTag,
    credentialSlot,
    refreshOnExpiry,
    tenantDir,
    tenantId,
    config,
    governed,
    expectText,
    forbidText,
    expectSelector,
    forbidSelector,
    expectUrl,
    expectStatus,
    ingest,
    tier: full ? "full" : json ? "agent" : "human",
  };
}

function loadConfigOptional(configArg: string | undefined, cwd: string): FieldstationConfig | null {
  if (configArg !== undefined) {
    return readFieldstationConfig(resolve(cwd, configArg));
  }
  const defaultPath = resolve(cwd, DEFAULT_CONFIG_FILE);
  if (existsSync(defaultPath)) {
    return readFieldstationConfig(defaultPath);
  }
  return null;
}

function readPriorReplaySafe(runDirReal: string): ReplayManifest {
  const replayPath = join(runDirReal, "replay.json");
  if (!existsSync(replayPath)) {
    throw new Error(`Prior run has no replay.json at ${replayPath}`);
  }
  const replayReal = realpathSync(replayPath);
  const rel = relative(runDirReal, replayReal);
  if (rel === "" || rel.startsWith("..") || isAbsolute(rel)) {
    throw new Error(`Replay manifest ${replayPath} escapes run directory ${runDirReal}`);
  }
  const parsed = JSON.parse(readFileSync(replayReal, "utf8")) as unknown;
  return validateReplayManifest(parsed);
}

export async function runRetestCommand(
  args: RetestCommandArgs,
  runtime: CliRuntime = {},
): Promise<CliResult> {
  const env = runtime.env ?? process.env;
  const cwd = runtime.cwd ?? process.cwd();
  const retestRuntime = (runtime.verifyRuntime ?? {}) as RetestRuntime;
  const now = retestRuntime.now ?? utcNow;

  const rawRoot = args.tenantDir ?? (env.FIELDSTATION_TENANT?.trim() || DEFAULT_TENANT_DIR);
  const tenantRoot = resolve(cwd, rawRoot);

  // 1. Load optional config & prior local run (does not require tenant.json when verify ran without --ingest)
  let config: FieldstationConfig | null = null;
  try {
    config = loadConfigOptional(args.config, cwd);
  } catch (e) {
    return { code: 2, stdout: "", stderr: `${errMessage(e)}\n` };
  }

  let priorRun: ReturnType<typeof readLocalRun>;
  let priorReplay: ReplayManifest;
  let priorNotes: RunNotesManifest | null = null;
  try {
    priorRun = readLocalRun(tenantRoot, args.priorRunId);
    priorReplay = readPriorReplaySafe(priorRun.runDir);
    if (priorReplay.run_id !== priorRun.bundle.run.id) {
      throw new Error(
        `Replay manifest run_id (${priorReplay.run_id}) does not match prior bundle run.id (${priorRun.bundle.run.id})`,
      );
    }
    priorNotes = readOptionalRunNotes(priorRun.runDir).notes;
  } catch (e) {
    return { code: 1, stdout: "", stderr: `${errMessage(e)}\n` };
  }

  // 2. Validate ALL target origins against OS keyring binding (prevents multi-origin credential exfiltration)
  const targetOrigins =
    args.targetUrl !== undefined
      ? [normalizeOrigin(args.targetUrl)].filter((o) => o !== "null")
      : [...replayManifestOrigins(priorReplay)];
  if (targetOrigins.length === 0) {
    return { code: 1, stdout: "", stderr: "Could not determine valid http(s) origin from prior replay manifest.\n" };
  }
  const firstOrigin = targetOrigins[0]!;

  // Resolve optional formLogin profile config from `.fieldstation.json` (explicit --profile or unique origin match).
  const selectedProfile =
    args.profile !== undefined ? config?.profiles?.[args.profile] : undefined;
  if (args.profile !== undefined && selectedProfile === undefined) {
    return {
      code: 2,
      stdout: "",
      stderr: `Profile ${JSON.stringify(args.profile)} not found in .fieldstation.json\n`,
    };
  }
  const matchedFormProfiles =
    selectedProfile !== undefined
      ? [selectedProfile]
      : Object.values(config?.profiles ?? {}).filter(
          (p) => targetOrigins.includes(p.origin) && p.formLogin !== undefined,
        );
  const formLoginConfig =
    selectedProfile !== undefined
      ? selectedProfile.formLogin
      : matchedFormProfiles.length === 1
        ? matchedFormProfiles[0]!.formLogin
        : undefined;

  // Pre-validate --ingest preconditions BEFORE launching Chromium so we never waste a run or leak files.
  let ingestChange: ChangeId | null = null;
  let ingestToken: string | null = null;
  let ingestGoverned: Governance | undefined;
  if (args.ingest) {
    const repoParts = priorRun.bundle.change.repo.split("/");
    if (priorRun.bundle.change.host === "local" || repoParts.length !== 2) {
      return {
        code: 2,
        stdout: "",
        stderr: "--ingest requires a prior run bound to a GitHub PR (<owner>/<repo>#<pr>).\n",
      };
    }
    ingestChange = {
      host: priorRun.bundle.change.host,
      owner: repoParts[0]!,
      repo: repoParts[1]!,
      number: priorRun.bundle.change.pr,
    };
    try {
      ingestToken = (runtime.resolveToken ?? resolveGitHubToken)(env);
      const rawGov = args.governed !== undefined ? readGovernedFile(resolve(cwd, args.governed)) : undefined;
      if (config !== null && rawGov !== undefined) {
        ingestGoverned = mergeGovernedWithConfig(config, rawGov);
      } else if (config !== null) {
        ingestGoverned = compileConfigToGovernance(config);
      } else {
        ingestGoverned = rawGov;
      }
    } catch (e) {
      return { code: 2, stdout: "", stderr: `${errMessage(e)}\n` };
    }
  }

  // Resolve expectedHeadSha: explicit --head-sha > current PR ledger head > prior bundle head_sha.
  let expectedHeadSha: string | null = args.headSha ?? null;
  if (expectedHeadSha === null && priorRun.bundle.change.host !== "local") {
    const repoParts = priorRun.bundle.change.repo.split("/");
    if (repoParts.length === 2 && existsSync(join(tenantRoot, "tenant.json"))) {
      try {
        const tenant = openTenant(tenantRoot, undefined);
        const lPath = ledgerFile(tenant, {
          host: priorRun.bundle.change.host,
          owner: repoParts[0]!,
          repo: repoParts[1]!,
          number: priorRun.bundle.change.pr,
        });
        if (existsSync(lPath)) {
          const read = readLedgerFile(lPath);
          if (read.errors.length === 0) {
            expectedHeadSha = handoffBrief(handoffReport(read)).head;
          }
        }
      } catch {
        // Fall through to prior bundle head_sha
      }
    }
  }
  if (expectedHeadSha === null) {
    expectedHeadSha = priorRun.bundle.change.head_sha;
  }

  // Validate newRunId BEFORE launching Chrome or sealing any blocked bundle.
  const newRunId = retestRuntime.runId ?? `retest-${randomHex12()}`;
  if (!RUN_ID_PATTERN.test(newRunId)) {
    return { code: 2, stdout: "", stderr: `Invalid retest run ID ${JSON.stringify(newRunId)}\n` };
  }

  // 3. Preflight TTY check for --refresh-on-expiry + load optional credentials from OS keyring
  const stdinStream = retestRuntime.stdin ?? process.stdin;
  const isTty = "isTTY" in stdinStream && (stdinStream as NodeJS.ReadStream).isTTY === true;
  if (args.refreshOnExpiry && retestRuntime.waitForUserReady === undefined && !isTty) {
    return {
      code: 2,
      stdout: "",
      stderr:
        "--refresh-on-expiry requires an interactive TTY to confirm sign-in completion (or run `fst creds login` manually first).\n",
    };
  }
  const waitForUserReady =
    retestRuntime.waitForUserReady ??
    ((signal: AbortSignal) => waitForInteractiveLine(stdinStream, signal));

  const runInteractiveSessionRefresh = async (
    store: SecretStore,
    slot: string,
    reason?: string,
  ): Promise<AccessSettings> => {
    const loginTransport =
      retestRuntime.loginTransport ??
      (retestRuntime.createLoginTransport !== undefined
        ? await retestRuntime.createLoginTransport()
        : await ChromeCdpTransport.launch({ headless: false }));
    let captureStarted = false;
    try {
      const startUrl = args.targetUrl ?? firstOrigin;
      const prefix = reason !== undefined ? `${reason}\n` : "";
      const promptMsg = `${prefix}Opened visible browser window for ${new Redactor().redactUrl(startUrl)}. Complete SSO/MFA sign-in, then press Enter here to capture the refreshed session into slot \`${slot}\` (Ctrl+C to cancel)...\n`;
      if (retestRuntime.onPrompt !== undefined) {
        retestRuntime.onPrompt(promptMsg);
      } else {
        process.stderr.write(promptMsg);
      }
      captureStarted = true;
      const captured = await captureInteractiveLoginSession({
        transport: loginTransport,
        allowedOrigins: targetOrigins,
        startUrl,
        waitForUserReady,
        now,
      });
      await saveRefreshedSessionToKeyring(store, slot, captured.access, targetOrigins);
      const reloaded = await loadAccessFromKeyring(store, slot, targetOrigins, { now });
      if (reloaded === null) {
        throw new Error(`Credential slot ${JSON.stringify(slot)} could not be loaded after interactive refresh`);
      }
      return reloaded;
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
    const store = retestRuntime.secretStore ?? createSecretStore(tenantRoot, { env });
    secretStoreRef = store;
    try {
      const loaded = await loadAccessFromKeyring(store, args.credentialSlot, targetOrigins, { now });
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
          access = await runInteractiveSessionRefresh(store, args.credentialSlot, e.message);
        } catch (refreshErr) {
          return { code: 1, stdout: "", stderr: `${errMessage(refreshErr)}\n` };
        }
      } else if (e instanceof SessionExpiredError) {
        const hint =
          e.hint ?? `Re-run \`fst creds login ${args.credentialSlot} --origin ${firstOrigin}\` to capture a fresh session.`;
        const runsRoot = join(tenantRoot, "runs");
        const runDir = join(runsRoot, newRunId);
        const capturesDir = join(runDir, "captures");
        try {
          mkdirSync(tenantRoot, { recursive: true, mode: 0o700 });
          mkdirSync(runsRoot, { recursive: true, mode: 0o700 });
          const tenantReal = realpathSync(tenantRoot);
          const runsReal = realpathSync(runsRoot);
          const relRuns = relative(tenantReal, runsReal);
          if (relRuns === "" || relRuns.startsWith("..") || isAbsolute(relRuns)) {
            throw new Error(`Runs directory ${runsRoot} escapes tenant directory ${tenantRoot}`);
          }
          mkdirSync(runDir, { mode: 0o700 });
          mkdirSync(capturesDir, { mode: 0o700 });
        } catch (dirErr) {
          return {
            code: 1,
            stdout: "",
            stderr: `Could not exclusively create retest directory ${runDir}: ${errMessage(dirErr)}\n`,
          };
        }

        const startedAt = now();
        const endedAt = now();
        const actorSeed = env.USER ?? env.LOGNAME ?? "local-operator";
        const actorId = `act-${createHash("sha256").update(actorSeed).digest("hex").slice(0, 12)}`;
        const replayCheckText = `Deterministic 0-token replay of ${priorRun.bundle.run.id}`;
        const redactor = new Redactor();
        const limitMsg = sanitizeNoteText(`${e.message}. ${hint}`, { redactText: (t) => redactor.redact(t) });
        const carriedFindings = priorRun.bundle.findings.map((f) => ({
          ...f,
          evidence_hashes: [] as readonly string[],
          human_decision: null,
          retests: [
            ...f.retests,
            {
              run_id: newRunId,
              kind: "verify" as const,
              outcome: "inconclusive",
              checked_sha: null,
            },
          ],
        }));
        const body: VerificationEvidenceBundleBody = {
          schema: EVIDENCE_BUNDLE_SCHEMA,
          exported_at: endedAt,
          change: {
            host: priorRun.bundle.change.host,
            repo: priorRun.bundle.change.repo,
            pr: priorRun.bundle.change.pr,
            head_sha: expectedHeadSha,
            checked_sha: null,
            build_state: "unverified",
            pr_head_served: null,
          },
          run: {
            id: newRunId,
            kind: "retest",
            follows: priorRun.bundle.run.id,
            started_at: startedAt,
            ended_at: endedAt,
            end: "blocked",
            change_verified: null,
          },
          execution: {
            executor_kind: "deterministic-retest",
            model: null,
            confinement: "none",
            guarantees: computeGuarantees({
              confinement: "none",
              ownAgent: false,
              harnessCaptures: 0,
              hiddenCredentialCount: 0,
            }),
            initiated_by: {
              actor_id: actorId,
              github_login_hash: null,
              is_pr_author: null,
            },
          },
          risk_and_scope: priorRun.bundle.risk_and_scope,
          checks: [
            {
              id: "chk-retest-replay",
              text_hash: sha256Hex(replayCheckText),
              source: "ticket",
              outcome: "blocked",
              basis: "seen",
              evidence_hashes: [],
            },
          ],
          limits: [{ id: "lim-session-expired", summary_hash: sha256Hex(limitMsg) }],
          findings: carriedFindings,
          human_post: null,
        };
        const bundle = sealEvidenceBundle(body, sha256Hex, true);
        const replay: ReplayManifest = {
          schema: REPLAY_MANIFEST_SCHEMA,
          run_id: newRunId,
          redaction_enforced: true,
          frames: [],
        };
        const bundleErrors = validateEvidenceBundle(bundle, sha256Hex);
        const bundleJson = JSON.stringify(bundle, null, 2);
        const replayJson = JSON.stringify(replay, null, 2);
        if (
          bundleErrors.length > 0 ||
          containsSecret(bundleJson) ||
          containsPersonalData(bundleJson)
        ) {
          rmSync(runDir, { recursive: true, force: true });
          return {
            code: 1,
            stdout: "",
            stderr: `Refusing to write invalid blocked retest bundle: ${bundleErrors.join("; ")}\n`,
          };
        }
        const resolvedPriorNotes = resolveRunNotes(priorRun.bundle, priorNotes);
        const carriedFindingNotes: {
          id: string;
          title: string;
          summary: string;
          check_id: string | null;
          evidence_hashes: readonly string[];
        }[] = [];
        for (const f of carriedFindings) {
          const priorResolved = resolvedPriorNotes.findings.get(f.id);
          if (priorResolved?.status === "verified") {
            carriedFindingNotes.push({
              id: f.id,
              title: priorResolved.note.title,
              summary: priorResolved.note.summary,
              check_id: f.check_id,
              evidence_hashes: f.evidence_hashes,
            });
          }
        }
        const replayPath = join(runDir, "replay.json");
        const bundlePath = join(runDir, "bundle.json");
        writeFileSync(replayPath, `${replayJson}\n`, { mode: 0o600 });
        try {
          writeRunNotesAtomic(
            runDir,
            buildRunNotes({
              runId: newRunId,
              checks: [{ id: "chk-retest-replay", text: replayCheckText, reason: limitMsg }],
              limits: [{ id: "lim-session-expired", summary: limitMsg }],
              findings: carriedFindingNotes,
              redactText: (t) => redactor.redact(t),
            }),
          );
        } catch (notesErr) {
          rmSync(runDir, { recursive: true, force: true });
          return { code: 1, stdout: "", stderr: `${errMessage(notesErr)}\n` };
        }
        writeFileSync(bundlePath, `${bundleJson}\n`, { mode: 0o600 });

        let ingested = false;
        if (args.ingest && ingestChange !== null && ingestToken !== null) {
          try {
            const tenant = openTenant(tenantRoot, args.tenantId);
            const release = lockTenant(tenant);
            try {
              const collectDeps: CollectDeps = runtime.collectDeps ?? {
                now,
                random: randomHex12,
                fetchFn: async (url, init) => {
                  const res = await fetch(url, { method: init.method, headers: init.headers, redirect: init.redirect });
                  return { status: res.status, headers: res.headers, text: () => res.text() };
                },
              };
              const collected = await collect(
                ingestChange,
                tenant,
                ingestGoverned,
                ingestToken,
                collectDeps,
                false,
                true,
                [bundlePath],
              );
              if (collected.ledger.outcome === "refused" || collected.problems.length > 0) {
                const reason =
                  collected.problems.length > 0
                    ? collected.problems.join("; ")
                    : (collected.ledger.reason ?? "ledger refused the collection");
                return {
                  code: 1,
                  stdout: "",
                  stderr: `Retest saved to ${runDir}, but ledger ingestion had errors: ${reason}\n`,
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
              stderr: `Retest saved to ${runDir}, but ledger ingestion failed: ${errMessage(ingestErr)}\n`,
            };
          }
        }

        const grade = gradeEvidenceBundle(bundle, bundle.change.head_sha);
        if (args.tier === "full") {
          return {
            code: 1,
            stdout: `${JSON.stringify({ bundle, replay, grade, steps: [], retestOutcome: "inconclusive", demotion: "not-completed", sessionBlocked: true, sessionRejected: true, sessionHint: hint, ingested }, null, 2)}\n`,
            stderr: `${limitMsg}\n`,
          };
        }
        if (args.tier === "agent") {
          return {
            code: 1,
            stdout: `${JSON.stringify({
              schema: AGENT_RETEST_SCHEMA,
              runId: newRunId,
              follows: args.priorRunId,
              retestOutcome: "inconclusive",
              demotion: "not-completed",
              tokensUsed: 0,
              build: {
                headSha: bundle.change.head_sha,
                checkedSha: null,
                state: "unverified",
                prHeadServed: null,
              },
              grade,
              stepsExecuted: 0,
              captureCount: 0,
              withheldCaptureCount: 0,
              sessionBlocked: true,
              sessionRejected: true,
              sessionHint: hint,
              ingested,
              bundlePath,
            }, null, 2)}\n`,
            stderr: `${limitMsg}\n`,
          };
        }
        const prLabel =
          bundle.change.host === "local"
            ? firstOrigin
            : `${bundle.change.repo}#${bundle.change.pr}`;
        const lines = [
          `# Deterministic retest (0 tokens): ${prLabel}`,
          "",
          `**Run:** \`${newRunId}\` (follows \`${args.priorRunId}\`) · **Outcome:** ${retestWords("inconclusive", "not-completed")}`,
          `**Build:** unknown (\`unverified\`) · **Provenance:** \`${grade.provenance}\` · **Sufficiency:** \`${grade.sufficiency}\` · **Claim:** \`${grade.claim}\``,
          "",
          `- **Blocked:** ${limitMsg}`,
          `- **Next:** ${hint}`,
          "",
          "<details>",
          "<summary>Details: bundle hash & handoff</summary>",
          "",
          `- **Bundle SHA-256:** \`${bundle.integrity.bundle_sha256}\``,
          `- **Saved run:** \`${runDir}\``,
          "",
          "</details>",
          "",
        ];
        return {
          code: 1,
          stdout: sanitizeGitHubMentions(lines.join("\n")),
          stderr: `${limitMsg}\n`,
        };
      } else {
        return { code: 1, stdout: "", stderr: `${errMessage(e)}\n` };
      }
    }
  }

  const hasOtherRetestAuth =
    access?.cookies !== undefined ||
    access?.storage !== undefined ||
    access?.basicAuth !== undefined ||
    access?.headers !== undefined;

  if (access?.formLogin !== undefined && formLoginConfig === undefined && !hasOtherRetestAuth) {
    const hint =
      matchedFormProfiles.length > 1
        ? `Multiple profiles in .fieldstation.json match target origins; pass --profile <name> to select the formLogin profile.`
        : `Configure \`profiles.<name>.formLogin\` in .fieldstation.json (and pass \`--profile <name>\`) for ${firstOrigin}.`;
    const blockedRunId = newRunId;
    const runsRoot = join(tenantRoot, "runs");
    const runDir = join(runsRoot, blockedRunId);
    const capturesDir = join(runDir, "captures");
    mkdirSync(tenantRoot, { recursive: true, mode: 0o700 });
    mkdirSync(runsRoot, { recursive: true, mode: 0o700 });
    mkdirSync(runDir, { mode: 0o700 });
    mkdirSync(capturesDir, { mode: 0o700 });
    const startedAt = now();
    const endedAt = now();
    const actorSeed = env.USER ?? env.LOGNAME ?? "local-operator";
    const actorId = `act-${createHash("sha256").update(actorSeed).digest("hex").slice(0, 12)}`;
    const replayCheckText = `Deterministic 0-token replay of ${priorRun.bundle.run.id}`;
    const limitMsg = sanitizeNoteText(
      `Credential slot ${JSON.stringify(args.credentialSlot ?? "")} contains formLogin credentials, but no matching formLogin profile was resolved. ${hint}`,
    );
    const body: VerificationEvidenceBundleBody = {
      schema: EVIDENCE_BUNDLE_SCHEMA,
      exported_at: endedAt,
      change: {
        host: priorRun.bundle.change.host,
        repo: priorRun.bundle.change.repo,
        pr: priorRun.bundle.change.pr,
        head_sha: expectedHeadSha,
        checked_sha: null,
        build_state: "unverified",
        pr_head_served: null,
      },
      run: {
        id: blockedRunId,
        kind: "retest",
        follows: priorRun.bundle.run.id,
        started_at: startedAt,
        ended_at: endedAt,
        end: "blocked",
        change_verified: null,
      },
      execution: {
        executor_kind: "deterministic-retest",
        model: null,
        confinement: "none",
        guarantees: computeGuarantees({
          confinement: "none",
          ownAgent: false,
          harnessCaptures: 0,
          hiddenCredentialCount: 0,
        }),
        initiated_by: { actor_id: actorId, github_login_hash: null, is_pr_author: null },
      },
      risk_and_scope: priorRun.bundle.risk_and_scope,
      checks: [
        {
          id: "chk-retest-replay",
          text_hash: sha256Hex(replayCheckText),
          source: "ticket",
          outcome: "blocked",
          basis: "seen",
          evidence_hashes: [],
        },
      ],
      limits: [{ id: "lim-form-login-failed", summary_hash: sha256Hex(limitMsg) }],
      findings: priorRun.bundle.findings.map((f) => ({
        ...f,
        evidence_hashes: [] as readonly string[],
        human_decision: null,
        retests: [...f.retests, { run_id: blockedRunId, kind: "verify" as const, outcome: "inconclusive", checked_sha: null }],
      })),
      human_post: null,
    };
    const bundle = sealEvidenceBundle(body, sha256Hex, true);
    const replay: ReplayManifest = { schema: REPLAY_MANIFEST_SCHEMA, run_id: blockedRunId, redaction_enforced: true, frames: [] };
    writeFileSync(join(runDir, "replay.json"), `${JSON.stringify(replay, null, 2)}\n`, { mode: 0o600 });
    writeRunNotesAtomic(
      runDir,
      buildRunNotes({
        runId: blockedRunId,
        checks: [{ id: "chk-retest-replay", text: replayCheckText, reason: limitMsg }],
        limits: [{ id: "lim-form-login-failed", summary: limitMsg }],
        findings: [],
      }),
    );
    const bundlePath = join(runDir, "bundle.json");
    writeFileSync(bundlePath, `${JSON.stringify(bundle, null, 2)}\n`, { mode: 0o600 });
    const grade = gradeEvidenceBundle(bundle, bundle.change.head_sha);
    if (args.tier === "agent") {
      return {
        code: 1,
        stdout: `${JSON.stringify({
          schema: AGENT_RETEST_SCHEMA,
          runId: blockedRunId,
          follows: args.priorRunId,
          retestOutcome: "inconclusive",
          demotion: "not-completed",
          tokensUsed: 0,
          build: { headSha: bundle.change.head_sha, checkedSha: null, state: "unverified", prHeadServed: null },
          grade,
          stepsExecuted: 0,
          captureCount: 0,
          withheldCaptureCount: 0,
          sessionBlocked: true,
          sessionRejected: true,
          sessionHint: hint,
          ingested: false,
          bundlePath,
        }, null, 2)}\n`,
        stderr: `${limitMsg}\n`,
      };
    }
    return { code: 1, stdout: "", stderr: `${limitMsg}\n` };
  }

  // 4. Launch CDP transport
  let transport: CdpTransport;
  try {
    transport =
      retestRuntime.transport ??
      (retestRuntime.createTransport !== undefined
        ? await retestRuntime.createTransport()
        : await ChromeCdpTransport.launch());
  } catch (e) {
    return { code: 1, stdout: "", stderr: `${errMessage(e)}\n` };
  }

  // 5. Exclusively create new run directory inside tenantRoot (rejecting runs symlink escape)
  const runsRoot = join(tenantRoot, "runs");
  const runDir = join(runsRoot, newRunId);
  const capturesDir = join(runDir, "captures");
  try {
    mkdirSync(tenantRoot, { recursive: true, mode: 0o700 });
    mkdirSync(runsRoot, { recursive: true, mode: 0o700 });
    const tenantReal = realpathSync(tenantRoot);
    const runsReal = realpathSync(runsRoot);
    const relRuns = relative(tenantReal, runsReal);
    if (relRuns === "" || relRuns.startsWith("..") || isAbsolute(relRuns)) {
      throw new Error(`Runs directory ${runsRoot} escapes tenant directory ${tenantRoot}`);
    }
    mkdirSync(runDir, { mode: 0o700 });
    mkdirSync(capturesDir, { mode: 0o700 });
  } catch (e) {
    await transport.close().catch(() => {});
    return {
      code: 1,
      stdout: "",
      stderr: `Could not exclusively create retest directory ${runDir}: ${errMessage(e)}\n`,
    };
  }

  const actorSeed = env.USER ?? env.LOGNAME ?? "local-operator";
  const actorId = `act-${createHash("sha256").update(actorSeed).digest("hex").slice(0, 12)}`;

  const hasNonFormAuth = (currentAccess: AccessSettings | undefined): boolean =>
    currentAccess?.cookies !== undefined ||
    currentAccess?.storage !== undefined ||
    currentAccess?.basicAuth !== undefined ||
    currentAccess?.headers !== undefined;

  const executeRetestOnce = (retestTransport: CdpTransport, currentAccess: AccessSettings | undefined) =>
    runDeterministicRetest({
      newRunId,
      priorBundle: priorRun.bundle,
      priorReplay,
      priorNotes,
      transport: retestTransport,
      targetUrlOverride: args.targetUrl,
      expectedHeadSha,
      buildMetaTag: args.buildMetaTag ?? selectedProfile?.buildMetaTag ?? DEFAULT_BUILD_META_TAG,
      access: currentAccess,
      credentialSlot: args.credentialSlot,
      ...(formLoginConfig !== undefined && (currentAccess?.formLogin !== undefined || !hasNonFormAuth(currentAccess))
        ? { formLogin: formLoginConfig }
        : {}),
      ...(retestRuntime.formLoginTimeoutMs !== undefined
        ? { formLoginTimeoutMs: retestRuntime.formLoginTimeoutMs }
        : {}),
      capturesDir,
      actorId,
      ...(args.expectText.length > 0 ? { expectText: args.expectText } : {}),
      ...(args.forbidText.length > 0 ? { forbidText: args.forbidText } : {}),
      ...(args.expectSelector.length > 0 ? { expectSelector: args.expectSelector } : {}),
      ...(args.forbidSelector.length > 0 ? { forbidSelector: args.forbidSelector } : {}),
      ...(args.expectUrl.length > 0 ? { expectUrl: args.expectUrl } : {}),
      ...(args.expectStatus.length > 0 ? { expectStatus: args.expectStatus } : {}),
      now,
    });

  let result: Awaited<ReturnType<typeof runDeterministicRetest>>;
  try {
    result = await executeRetestOnce(transport, access);
    if (
      result.sessionRejected &&
      result.canRefreshSession &&
      args.refreshOnExpiry &&
      !sessionRefreshed &&
      args.credentialSlot !== undefined &&
      secretStoreRef !== undefined &&
      (await isRefreshableSessionSlot(secretStoreRef, args.credentialSlot, targetOrigins))
    ) {
      sessionRefreshed = true;
      access = await runInteractiveSessionRefresh(
        secretStoreRef,
        args.credentialSlot,
        result.sessionRejectionReason ?? "Session was rejected by target origin",
      );
      rmSync(capturesDir, { recursive: true, force: true });
      mkdirSync(capturesDir, { mode: 0o700 });
      const retryTransport =
        retestRuntime.createTransport !== undefined
          ? await retestRuntime.createTransport()
          : await ChromeCdpTransport.launch();
      result = await executeRetestOnce(retryTransport, access);
    }
  } catch (e) {
    rmSync(runDir, { recursive: true, force: true });
    return { code: 1, stdout: "", stderr: `${errMessage(e)}\n` };
  }

  const bundleErrors = validateEvidenceBundle(result.bundle, sha256Hex);
  if (bundleErrors.length > 0) {
    rmSync(runDir, { recursive: true, force: true });
    return {
      code: 1,
      stdout: "",
      stderr: `Refusing to write invalid retest bundle:\n${bundleErrors.join("\n")}\n`,
    };
  }
  const replayJson = JSON.stringify(result.replay, null, 2);
  const bundleJson = JSON.stringify(result.bundle, null, 2);
  if (
    containsSecret(bundleJson) ||
    containsPersonalData(bundleJson) ||
    containsSecret(replayJson) ||
    containsPersonalData(replayJson)
  ) {
    rmSync(runDir, { recursive: true, force: true });
    return {
      code: 1,
      stdout: "",
      stderr: "Refusing to write retest artifacts: detected potential secret or PII\n",
    };
  }

  const replayPath = join(runDir, "replay.json");
  const bundlePath = join(runDir, "bundle.json");
  writeFileSync(replayPath, `${replayJson}\n`, { mode: 0o600 });
  try {
    writeRunNotesAtomic(runDir, result.notes);
  } catch (e) {
    rmSync(runDir, { recursive: true, force: true });
    return { code: 1, stdout: "", stderr: `${errMessage(e)}\n` };
  }
  writeFileSync(bundlePath, `${bundleJson}\n`, { mode: 0o600 });

  // 6. Optional ledger ingestion (acquires exclusive tenant lock cleanly)
  let ingested = false;
  if (args.ingest && ingestChange !== null && ingestToken !== null) {
    try {
      const tenant = openTenant(tenantRoot, args.tenantId);
      const release = lockTenant(tenant);
      try {
        const collectDeps: CollectDeps = runtime.collectDeps ?? {
          now: utcNow,
          random: randomHex12,
          fetchFn: async (url, init) => {
            const res = await fetch(url, { method: init.method, headers: init.headers, redirect: init.redirect });
            return { status: res.status, headers: res.headers, text: () => res.text() };
          },
        };
        const collected = await collect(
          ingestChange,
          tenant,
          ingestGoverned,
          ingestToken,
          collectDeps,
          false,
          true,
          [bundlePath],
        );
        if (collected.ledger.outcome === "refused" || collected.problems.length > 0) {
          const reason =
            collected.problems.length > 0
              ? collected.problems.join("; ")
              : (collected.ledger.reason ?? "ledger refused the collection");
          return {
            code: 1,
            stdout: "",
            stderr: `Retest saved to ${runDir}, but ledger ingestion had errors: ${reason}\n`,
          };
        }
        ingested = true;
      } finally {
        release();
      }
    } catch (e) {
      return {
        code: 1,
        stdout: "",
        stderr: `Retest saved to ${runDir}, but ledger ingestion failed: ${errMessage(e)}\n`,
      };
    }
  }

  const grade = gradeEvidenceBundle(result.bundle, result.bundle.change.head_sha);
  const exitCode =
    result.sessionRejected ||
    result.retestOutcome === "still-reproduces" ||
    result.retestOutcome === "partly-fixed"
      ? 1
      : 0;
  const sessionStderr = result.sessionRejected && result.sessionHint !== null ? `${result.sessionHint}\n` : "";

  if (args.tier === "full") {
    return {
      code: exitCode,
      stdout: `${JSON.stringify({
        bundle: result.bundle,
        replay: result.replay,
        grade,
        steps: result.steps,
        assertions: result.assertions,
        retestOutcome: result.retestOutcome,
        demotion: result.demotion,
        ...(result.sessionRejected ? { sessionBlocked: true, sessionRejected: true, sessionHint: result.sessionHint } : {}),
        ...(sessionRefreshed ? { sessionRefreshed: true } : {}),
        ingested,
      }, null, 2)}\n`,
      stderr: sessionStderr,
    };
  }

  if (args.tier === "agent") {
    return {
      code: exitCode,
      stdout: `${JSON.stringify({
        schema: AGENT_RETEST_SCHEMA,
        runId: newRunId,
        follows: args.priorRunId,
        retestOutcome: result.retestOutcome,
        demotion: result.demotion,
        tokensUsed: 0,
        build: {
          headSha: result.bundle.change.head_sha,
          checkedSha: result.bundle.change.checked_sha,
          state: result.bundle.change.build_state,
          prHeadServed: result.bundle.change.pr_head_served,
        },
        grade,
        assertions: result.assertions,
        stepsExecuted: result.steps.length,
        captureCount: result.captureCount,
        withheldCaptureCount: result.withheldCaptureCount,
        ...(result.sessionRejected ? { sessionBlocked: true, sessionRejected: true, sessionHint: result.sessionHint } : {}),
        ...(sessionRefreshed ? { sessionRefreshed: true } : {}),
        ingested,
        bundlePath,
      }, null, 2)}\n`,
      stderr: sessionStderr,
    };
  }

  const prLabel =
    result.bundle.change.host === "local"
      ? firstOrigin
      : `${result.bundle.change.repo}#${result.bundle.change.pr}`;
  const checkedShort = result.bundle.change.checked_sha ? `\`${result.bundle.change.checked_sha.slice(0, 7)}\`` : "unknown";
  const failedAssertions = result.assertions.results.filter((r) => !r.passed).slice(0, 5);
  const lines = [
    `# Deterministic retest (0 tokens): ${prLabel}`,
    "",
    `**Run:** \`${newRunId}\` (follows \`${args.priorRunId}\`) · **Outcome:** ${retestWords(result.retestOutcome, result.demotion)}`,
    `**Build:** ${checkedShort} (\`${result.bundle.change.build_state}\`) · **Provenance:** \`${grade.provenance}\` · **Sufficiency:** \`${grade.sufficiency}\``,
    "",
    `- **Steps replayed:** ${result.steps.length} · **Captures:** ${result.captureCount} (${result.withheldCaptureCount} withheld)`,
    ...(result.assertions.total > 0
      ? [
          `- **Assertions:** ${result.assertions.passed}/${result.assertions.total} passed${result.assertions.failed > 0 ? ` (${result.assertions.failed} failed)` : ""}`,
          ...failedAssertions.map((r) => `  - Failed (${r.kind}): ${r.reason}`),
        ]
      : []),
    `- **Guarantees:** ${guaranteesLine(result.bundle.execution.guarantees)}`,
    ...(result.sessionRejected && result.sessionHint !== null
      ? [`- **Next:** ${result.sessionHint}`]
      : result.demotion === "no-assertions"
        ? [
            `- **Next:** inspect fresh captures in \`fst triage ${newRunId}\` or re-run with \`--expect-text\`, \`--forbid-text\`, \`--expect-selector\`, \`--forbid-selector\`, \`--expect-url\`, or \`--expect-status\` to verify the fix automatically.`,
          ]
        : []),
    "",
    "<details>",
    "<summary>Details: bundle hash, steps & handoff</summary>",
    "",
    `- **Bundle SHA-256:** \`${result.bundle.integrity.bundle_sha256}\``,
    `- **Saved run:** \`${runDir}\``,
    ...(result.bundle.change.host !== "local"
      ? [`- **Human-gated publish:** \`fst publish ${prLabel} --run-by person --confirm --run ${newRunId}\``]
      : []),
    "",
    "</details>",
    "",
  ];
  return {
    code: exitCode,
    stdout: sanitizeGitHubMentions(lines.join("\n")),
    stderr: sessionStderr,
  };
}
