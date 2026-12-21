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
  handoffBrief,
  handoffReport,
  retestWords,
  validateEvidenceBundle,
  type ChangeId,
  type Governance,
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
  createSecretStore,
  loadAccessFromKeyring,
  normalizeOrigin,
  readOptionalRunNotes,
  replayManifestOrigins,
  runDeterministicRetest,
  validateReplayManifest,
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
  readonly headSha: string | undefined;
  readonly buildMetaTag: string | undefined;
  readonly credentialSlot: string | undefined;
  readonly tenantDir: string | undefined;
  readonly tenantId: string | undefined;
  readonly config: string | undefined;
  readonly governed: string | undefined;
  readonly expectText: readonly string[];
  readonly forbidText: readonly string[];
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
    if (u.username !== "" || u.password !== "") return true;
    if (u.hash.length > 1 && /[?&#=](?:token|access_token|secret|password|api_key|apikey)=/i.test(u.hash)) {
      return true;
    }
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
  let headSha: string | undefined;
  let buildMetaTag: string | undefined;
  let credentialSlot: string | undefined;
  let tenantDir: string | undefined;
  let tenantId: string | undefined;
  let config: string | undefined;
  let governed: string | undefined;
  const expectText: string[] = [];
  const forbidText: string[] = [];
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
      credentialSlot = r.value;
      i = r.next;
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
    expectText,
    forbidText,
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

  // 3. Load optional credentials from OS keyring (verifying EVERY origin in targetOrigins!)
  let access: AccessSettings | undefined;
  if (args.credentialSlot !== undefined) {
    try {
      const store = retestRuntime.secretStore ?? createSecretStore(tenantRoot, { env });
      const loaded = await loadAccessFromKeyring(store, args.credentialSlot, targetOrigins);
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

  // Validate newRunId and verify runsRoot containment BEFORE launching Chrome.
  const newRunId = retestRuntime.runId ?? `retest-${randomHex12()}`;
  if (!RUN_ID_PATTERN.test(newRunId)) {
    return { code: 2, stdout: "", stderr: `Invalid retest run ID ${JSON.stringify(newRunId)}\n` };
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

  let result: Awaited<ReturnType<typeof runDeterministicRetest>>;
  try {
    result = await runDeterministicRetest({
      newRunId,
      priorBundle: priorRun.bundle,
      priorReplay,
      priorNotes,
      transport,
      targetUrlOverride: args.targetUrl,
      expectedHeadSha,
      buildMetaTag: args.buildMetaTag ?? DEFAULT_BUILD_META_TAG,
      access,
      capturesDir,
      actorId,
      ...(args.expectText.length > 0 ? { expectText: args.expectText } : {}),
      ...(args.forbidText.length > 0 ? { forbidText: args.forbidText } : {}),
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
    ...(result.demotion === "no-assertions"
      ? [
          `- **Next:** inspect fresh captures in \`fst triage ${newRunId}\` or re-run with \`--expect-text\` / \`--forbid-text\` to verify the fix automatically.`,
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
    stderr: "",
  };
}
