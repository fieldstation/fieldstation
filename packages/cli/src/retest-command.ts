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

import {
  gradeEvidenceBundle,
  guaranteesLine,
  retestWords,
  validateEvidenceBundle,
  type ChangeId,
  type Governance,
} from "@fieldstation/core";
import {
  collect,
  compileConfigToGovernance,
  containsPersonalData,
  containsSecret,
  mergeGovernedWithConfig,
  openTenant,
  randomHex12,
  readFieldstationConfig,
  readGovernedFile,
  readLocalRun,
  resolveGitHubToken,
  sha256Hex,
  utcNow,
  type CollectDeps,
  type FieldstationConfig,
} from "@fieldstation/github";
import {
  ChromeCdpTransport,
  DEFAULT_BUILD_META_TAG,
  createSecretStore,
  loadAccessFromKeyring,
  normalizeOrigin,
  runDeterministicRetest,
  validateReplayManifest,
  type AccessSettings,
  type CdpTransport,
  type ReplayManifest,
  type SecretStore,
} from "@fieldstation/verifier";

import type { CliResult, CliRuntime } from "./commands.ts";
import { sanitizeGitHubMentions, type OutputTier } from "./output.ts";

export const AGENT_RETEST_SCHEMA = "fieldstation-retest/1" as const;

const FULL_SHA = /^[0-9a-f]{40}$/;
const DEFAULT_TENANT_DIR = ".fieldstation";
const DEFAULT_CONFIG_FILE = ".fieldstation.json";

export interface RetestCommandArgs {
  readonly priorRunId: string;
  readonly targetUrl: string | undefined;
  readonly headSha: string | undefined;
  readonly buildMetaTag: string | undefined;
  readonly credentialSlot: string | undefined;
  readonly tenantDir: string | undefined;
  readonly tenantId: string | undefined;
  readonly config: string | undefined;
  readonly governed: string | undefined;
  readonly ingest: boolean;
  readonly tier: OutputTier;
}

export interface RetestRuntime {
  readonly transport?: CdpTransport;
  readonly createTransport?: () => Promise<CdpTransport>;
  readonly secretStore?: SecretStore;
  readonly runId?: string;
  readonly now?: () => string;
}

function errMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function hasEmbeddedUrlCredentials(raw: string): boolean {
  try {
    const u = new URL(raw);
    return u.username !== "" || u.password !== "";
  } catch {
    return /https?:\/\/[^/\s@]+:[^/\s@]+@/.test(raw);
  }
}

export function parseRetestCommand(argv: readonly string[]): RetestCommandArgs | { readonly error: string } {
  let priorRunId: string | undefined;
  let targetUrl: string | undefined;
  let headSha: string | undefined;
  let buildMetaTag: string | undefined;
  let credentialSlot: string | undefined;
  let tenantDir: string | undefined;
  let tenantId: string | undefined;
  let config: string | undefined;
  let governed: string | undefined;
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
    if (hasEmbeddedUrlCredentials(arg) || containsSecret(arg)) {
      return {
        error: "Refusing raw secret or embedded URL credentials on the command line; use --credential-slot with `fst creds set`",
      };
    }
    if (arg === "--json") {
      json = true;
    } else if (arg === "--full") {
      full = true;
    } else if (arg === "--ingest") {
      ingest = true;
    } else if (arg === "--url") {
      const r = takeValue(i, arg);
      if ("error" in r) return r;
      if (hasEmbeddedUrlCredentials(r.value) || containsSecret(r.value)) {
        return { error: "Refusing credentials embedded in --url" };
      }
      if (normalizeOrigin(r.value) === "null") {
        return { error: `Invalid --url ${JSON.stringify(r.value)}: expected http:// or https:// URL` };
      }
      targetUrl = r.value;
      i = r.next;
    } else if (arg === "--head-sha") {
      const r = takeValue(i, arg);
      if ("error" in r) return r;
      if (!FULL_SHA.test(r.value)) {
        return { error: `Invalid --head-sha ${JSON.stringify(r.value)}: expected 40-character lowercase hex SHA` };
      }
      headSha = r.value;
      i = r.next;
    } else if (arg === "--build-meta") {
      const r = takeValue(i, arg);
      if ("error" in r) return r;
      buildMetaTag = r.value;
      i = r.next;
    } else if (arg === "--credential-slot") {
      const r = takeValue(i, arg);
      if ("error" in r) return r;
      credentialSlot = r.value;
      i = r.next;
    } else if (arg === "--tenant") {
      const r = takeValue(i, arg);
      if ("error" in r) return r;
      tenantDir = r.value;
      i = r.next;
    } else if (arg === "--tenant-id") {
      const r = takeValue(i, arg);
      if ("error" in r) return r;
      tenantId = r.value;
      i = r.next;
    } else if (arg === "--config") {
      const r = takeValue(i, arg);
      if ("error" in r) return r;
      config = r.value;
      i = r.next;
    } else if (arg === "--governed") {
      const r = takeValue(i, arg);
      if ("error" in r) return r;
      governed = r.value;
      i = r.next;
    } else if (arg.startsWith("-")) {
      return { error: `Unknown flag for fst retest: ${arg}` };
    } else if (priorRunId === undefined) {
      priorRunId = arg;
    } else {
      return { error: `Unexpected positional argument: ${arg}` };
    }
  }

  if (json && full) {
    return { error: "Cannot pass both --json and --full" };
  }
  if (priorRunId === undefined) {
    return { error: "Usage: fst retest <run-id> [--url <url>] [--head-sha <sha>] [--credential-slot <slot>] [--ingest] [--json | --full]" };
  }

  return {
    priorRunId,
    targetUrl,
    headSha,
    buildMetaTag,
    credentialSlot,
    tenantDir,
    tenantId,
    config,
    governed,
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

  const rawRoot = args.tenantDir ?? env.FIELDSTATION_TENANT_DIR ?? DEFAULT_TENANT_DIR;
  const tenantRoot = resolve(cwd, rawRoot);

  // 1. Load optional config & prior local run
  let config: FieldstationConfig | null = null;
  try {
    config = loadConfigOptional(args.config, cwd);
  } catch (e) {
    return { code: 2, stdout: "", stderr: `${errMessage(e)}\n` };
  }

  let priorRun: ReturnType<typeof readLocalRun>;
  let priorReplay: ReplayManifest;
  try {
    const tenant = openTenant(tenantRoot, args.tenantId);
    priorRun = readLocalRun(tenant, args.priorRunId);
    priorReplay = readPriorReplaySafe(priorRun.runDir);
  } catch (e) {
    return { code: 1, stdout: "", stderr: `${errMessage(e)}\n` };
  }

  // 2. Determine target origin for keyring binding
  const firstOrigin =
    args.targetUrl !== undefined
      ? normalizeOrigin(args.targetUrl)
      : (() => {
          for (const f of priorReplay.frames) {
            const o = normalizeOrigin(f.url);
            if (o !== "null") return o;
          }
          return "null";
        })();
  if (firstOrigin === "null") {
    return { code: 1, stdout: "", stderr: "Could not determine valid http(s) origin from prior replay manifest.\n" };
  }

  // 3. Load optional credentials from OS keyring
  let access: AccessSettings | undefined;
  if (args.credentialSlot !== undefined) {
    try {
      const store = retestRuntime.secretStore ?? createSecretStore(tenantRoot, { env });
      const loaded = await loadAccessFromKeyring(store, args.credentialSlot, firstOrigin);
      if (loaded === null) {
        return {
          code: 1,
          stdout: "",
          stderr: `Credential slot ${JSON.stringify(args.credentialSlot)} was not found in ${store.backend}\n`,
        };
      }
      access = loaded;
    } catch (e) {
      return { code: 1, stdout: "", stderr: `${errMessage(e)}\n` };
    }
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

  // 5. Exclusively create new run directory
  const newRunId = retestRuntime.runId ?? `retest-${randomHex12()}`;
  const runsRoot = join(tenantRoot, "runs");
  const runDir = join(runsRoot, newRunId);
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
      stderr: `Could not exclusively create retest directory ${runDir}: ${errMessage(e)}\n`,
    };
  }

  const actorSeed = env.USER ?? env.LOGNAME ?? "local-operator";
  const actorId = `act-${createHash("sha256").update(actorSeed).digest("hex").slice(0, 12)}`;

  let result: Awaited<ReturnType<typeof runDeterministicRetest>>;
  try {
    result = await runDeterministicRetest({
      newRunId,
      priorBundle: priorRun.bundle,
      priorReplay,
      transport,
      targetUrlOverride: args.targetUrl,
      expectedHeadSha: args.headSha ?? priorRun.bundle.change.head_sha,
      buildMetaTag: args.buildMetaTag ?? DEFAULT_BUILD_META_TAG,
      access,
      capturesDir,
      actorId,
      now,
    });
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
  const bundleJson = JSON.stringify(result.bundle, null, 2);
  if (containsSecret(bundleJson) || containsPersonalData(bundleJson)) {
    rmSync(runDir, { recursive: true, force: true });
    return {
      code: 1,
      stdout: "",
      stderr: "Refusing to write retest bundle: detected potential secret or PII\n",
    };
  }

  const replayPath = join(runDir, "replay.json");
  const bundlePath = join(runDir, "bundle.json");
  writeFileSync(replayPath, `${JSON.stringify(result.replay, null, 2)}\n`, { mode: 0o600 });
  writeFileSync(bundlePath, `${bundleJson}\n`, { mode: 0o600 });

  // 6. Optional ledger ingestion
  let ingested = false;
  if (args.ingest) {
    const repoParts = result.bundle.change.repo.split("/");
    if (result.bundle.change.host === "local" || repoParts.length !== 2) {
      return {
        code: 2,
        stdout: "",
        stderr: "--ingest requires a prior run bound to a GitHub PR (<owner>/<repo>#<pr>).\n",
      };
    }
    const change: ChangeId = {
      host: result.bundle.change.host,
      owner: repoParts[0]!,
      repo: repoParts[1]!,
      number: result.bundle.change.pr,
    };
    let token: string;
    try {
      token = (runtime.resolveToken ?? resolveGitHubToken)(env);
    } catch (e) {
      return { code: 2, stdout: "", stderr: `${errMessage(e)}\n` };
    }
    let governedInput: Governance | undefined;
    try {
      const rawGov = args.governed !== undefined ? readGovernedFile(resolve(cwd, args.governed)) : undefined;
      if (config !== null && rawGov !== undefined) {
        governedInput = mergeGovernedWithConfig(config, rawGov);
      } else if (config !== null) {
        governedInput = compileConfigToGovernance(config);
      } else {
        governedInput = rawGov;
      }
    } catch (e) {
      return { code: 2, stdout: "", stderr: `${errMessage(e)}\n` };
    }
    const tenant = openTenant(tenantRoot, args.tenantId);
    const collectDeps: CollectDeps = runtime.collectDeps ?? {
      now: utcNow,
      random: randomHex12,
      fetchFn: async (url, init) => {
        const res = await fetch(url, { method: init.method, headers: init.headers, redirect: init.redirect });
        return { status: res.status, headers: res.headers, text: () => res.text() };
      },
    };
    const collected = await collect(
      change,
      tenant,
      governedInput,
      token,
      collectDeps,
      false,
      true,
      [bundlePath],
    );
    if (collected.ledger.outcome === "refused" || collected.problems.length > 0) {
      return {
        code: 1,
        stdout: "",
        stderr: `Retest saved to ${runDir}, but ledger ingestion had errors: ${collected.problems.join("; ")}\n`,
      };
    }
    ingested = true;
  }

  const grade = gradeEvidenceBundle(result.bundle, result.bundle.change.head_sha);
  const exitCode = result.retestOutcome === "still-reproduces" || result.retestOutcome === "partly-fixed" ? 1 : 0;

  if (args.tier === "full") {
    return {
      code: exitCode,
      stdout: `${JSON.stringify({ bundle: result.bundle, replay: result.replay, grade, steps: result.steps, retestOutcome: result.retestOutcome, demotion: result.demotion, ingested }, null, 2)}\n`,
      stderr: "",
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
        stepsExecuted: result.steps.length,
        captureCount: result.captureCount,
        withheldCaptureCount: result.withheldCaptureCount,
        ingested,
        bundlePath,
      }, null, 2)}\n`,
      stderr: "",
    };
  }

  const prLabel =
    result.bundle.change.host === "local"
      ? firstOrigin
      : `${result.bundle.change.repo}#${result.bundle.change.pr}`;
  const checkedShort = result.bundle.change.checked_sha ? `\`${result.bundle.change.checked_sha.slice(0, 7)}\`` : "unknown";
  const lines = [
    `# Deterministic retest (0 tokens): ${prLabel}`,
    "",
    `**Run:** \`${newRunId}\` (follows \`${args.priorRunId}\`) · **Outcome:** ${retestWords(result.retestOutcome, result.demotion)}`,
    `**Build:** ${checkedShort} (\`${result.bundle.change.build_state}\`) · **Provenance:** \`${grade.provenance}\` · **Sufficiency:** \`${grade.sufficiency}\``,
    "",
    `- **Steps replayed:** ${result.steps.length} · **Captures:** ${result.captureCount} (${result.withheldCaptureCount} withheld)`,
    `- **Guarantees:** ${guaranteesLine(result.bundle.execution.guarantees)}`,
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
    stderr: "",
  };
}
