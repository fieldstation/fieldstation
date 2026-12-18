// Local-only `fst verify <pr-or-url>` command.
//
// This module is the ONLY file in `@fieldstation/cli` that imports
// `@fieldstation/verifier`. `main.ts` loads it dynamically (`await import(...)`)
// only when the user runs `fst verify`, keeping `packages/core`, `packages/github`,
// and all CI/brief/publish code paths 100% free of browser/verifier code.
//
// Hard invariants enforced here:
// - Never accepts raw secrets/credentials on CLI flags (keyring `--credential-slot` only).
// - Never publishes to GitHub autonomously.
// - Never emits `sufficiency: "human-confirmed-in-scope"`.
// - Writes immutable `<tenant>/runs/<run-id>/{bundle.json,replay.json,captures/}`.

import { createHash } from "node:crypto";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

import {
  checksReached,
  gradeEvidenceBundle,
  guaranteesLine,
  handoffBrief,
  handoffReport,
  isReviewDepth,
  resolveReviewDepth,
  riskGuidancePrompt,
  unverifiedOf,
  validateEvidenceBundle,
  type ChangeId,
  type ReviewDepth,
  type ReviewDepthPlan,
  type RiskPolicy,
  type VerificationEvidenceBundle,
} from "@fieldstation/core";
import {
  collect,
  containsSecret,
  ledgerFile,
  lockTenant,
  openTenant,
  parsePrRef,
  randomHex12,
  readFieldstationConfig,
  readLedgerFile,
  resolveGitHubToken,
  sha256Hex,
  utcNow,
  type CollectDeps,
  type FieldstationConfig,
} from "@fieldstation/github";
import {
  ChromeCdpTransport,
  CredentialBlindHarness,
  DEFAULT_BUILD_META_TAG,
  FieldstationMcpServer,
  createDefaultExecutorRegistry,
  createSecretStore,
  loadAccessFromKeyring,
  normalizeOrigin,
  runExecutorAdapter,
  type AccessSettings,
  type AgentOutcome,
  type CdpTransport,
  type ExecutorRegistry,
  type ProcessLauncher,
  type SecretStore,
} from "@fieldstation/verifier";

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
  readonly buildMeta: string | undefined;
  readonly credentialSlot: string | undefined;
  readonly ingest: boolean;
  readonly tier: OutputTier;
}

export interface VerifyRuntime {
  readonly transport?: CdpTransport;
  readonly createTransport?: () => Promise<CdpTransport>;
  readonly secretStore?: SecretStore;
  readonly executorRegistry?: ExecutorRegistry;
  readonly processLauncher?: ProcessLauncher;
  /** Optional programmatic agent session driver (used in deterministic tests). */
  readonly sessionDriver?: (ctx: {
    readonly mcp: FieldstationMcpServer;
    readonly harness: CredentialBlindHarness;
    readonly plan: ReviewDepthPlan;
    readonly prompt: string;
  }) => Promise<AgentOutcome>;
  readonly now?: () => string;
  readonly runId?: string;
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
    return { error: `Invalid target URL: ${raw}` };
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
    "--build-meta": "one",
    "--credential-slot": "one",
    "--ingest": "switch",
  };

  const values = new Map<string, string[]>();
  let hasJson = false;
  let hasFull = false;

  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i]!;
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
      return { error: `Unknown argument: ${arg}` };
    }
    if (kind === "switch") {
      if (values.has(arg)) return { error: `Duplicate flag: ${arg}` };
      values.set(arg, []);
      continue;
    }
    const val = rest[++i];
    if (val === undefined || val.startsWith("--")) {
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

  const tier: OutputTier = hasJson ? "agent" : hasFull ? "full" : "human";
  return {
    targetKind,
    change,
    targetUrl,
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
    model: one("--model"),
    restricted: has("--restricted"),
    buildMeta: one("--build-meta"),
    credentialSlot: one("--credential-slot"),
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

function readChangedFilesAndHead(
  tenantRoot: string,
  change: ChangeId | null,
): { readonly headSha: string | null; readonly files: readonly string[] } {
  if (change === null || !existsSync(join(tenantRoot, "tenant.json"))) {
    return { headSha: null, files: [] };
  }
  try {
    const tenant = openTenant(tenantRoot, undefined);
    const path = ledgerFile(tenant, change);
    if (!existsSync(path)) return { headSha: null, files: [] };
    const read = readLedgerFile(path);
    if (read.errors.length > 0) return { headSha: null, files: [] };
    let headSha: string | null = null;
    if (!read.entries.some((e) => e.kind === "merge")) {
      const brief = handoffBrief(handoffReport(read));
      headSha = brief.head;
    }
    const files = new Set<string>();
    for (const entry of read.entries) {
      if (entry.kind === "changed-paths") {
        const paths = (entry as { paths?: readonly { path: string }[] }).paths ?? [];
        for (const p of paths) files.add(p.path);
      }
    }
    return { headSha, files: [...files] };
  } catch {
    return { headSha: null, files: [] };
  }
}

function formatVerifyHuman(
  bundle: VerificationEvidenceBundle,
  runDir: string,
  bundlePath: string,
  capturesCount: number,
  withheldCount: number,
  ingested: boolean,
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
    unverified !== null
      ? unverified
      : bundle.run.change_verified === true
        ? `Verified (${reached}/${of} seen checks reached; claim \`${grade.claim}\`)`
        : `Incomplete (${reached}/${of} checks reached; claim \`${grade.claim}\`)`;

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
    bundle.change.repo !== "local/url"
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

  const targetUrl = args.targetUrl ?? selectedProfile?.origin;
  if (targetUrl === undefined) {
    return {
      code: 2,
      stdout: "",
      stderr: "Missing target URL: pass --url <http(s)://...> or configure --profile <name> in .fieldstation.json\n",
    };
  }

  const origin = normalizeOrigin(targetUrl);
  if (origin === "null") {
    return { code: 2, stdout: "", stderr: `Invalid target origin for URL: ${targetUrl}\n` };
  }

  const root =
    args.tenantDir ??
    (env.FIELDSTATION_TENANT?.trim() ? env.FIELDSTATION_TENANT.trim() : DEFAULT_TENANT_DIR);
  const ledgerContext = readChangedFilesAndHead(root, args.change);
  const expectedHeadSha = args.headSha ?? ledgerContext.headSha;
  const buildMetaTag = args.buildMeta ?? selectedProfile?.buildMetaTag ?? DEFAULT_BUILD_META_TAG;

  // 2. Risk & depth plan
  const riskPolicy = configToRiskPolicy(config);
  const requestedDepth = args.depth ?? selectedProfile?.depth;
  const plan = resolveReviewDepth(riskPolicy, {
    files: ledgerContext.files,
    ...(requestedDepth !== undefined ? { requested: requestedDepth } : {}),
  });

  // 3. Load optional credentials strictly from OS keyring (never from CLI args or repo config)
  let access: AccessSettings | undefined;
  if (args.credentialSlot !== undefined) {
    try {
      const store = verifyRuntime.secretStore ?? createSecretStore(resolve(cwd, root), { env });
      const loaded = await loadAccessFromKeyring(store, args.credentialSlot);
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

  // 4. Prepare local run directory `<tenant>/runs/<run-id>/`
  const runId = verifyRuntime.runId ?? `verify-${randomHex12()}`;
  const runDir = resolve(cwd, root, "runs", runId);
  const capturesDir = join(runDir, "captures");
  mkdirSync(capturesDir, { recursive: true });
  const startedAt = now();

  const registry = verifyRuntime.executorRegistry ?? createDefaultExecutorRegistry();
  const adapter = registry.get(args.executor);
  if (adapter === undefined && verifyRuntime.sessionDriver === undefined) {
    return {
      code: 2,
      stdout: "",
      stderr: `Unknown executor ${JSON.stringify(args.executor)}; available: ${registry.list().map((a) => a.id).join(", ")}\n`,
    };
  }

  // 5. Launch credential-blind browser harness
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

  const harness = new CredentialBlindHarness({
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

  const guidance = riskGuidancePrompt(plan);
  const prompt = [
    `Verify ${args.change ? `${args.change.owner}/${args.change.repo}#${args.change.number}` : targetUrl} at ${targetUrl}.`,
    ...(guidance ? [guidance] : []),
    "Use Fieldstation's MCP tools exclusively, cite harness capture hashes for seen checks, and report any unresolved limits.",
  ].join("\n\n");

  try {
    await harness.start();
    await harness.navigate(targetUrl);
    const mcp = new FieldstationMcpServer(harness);

    if (verifyRuntime.sessionDriver !== undefined) {
      const isFenced = args.restricted && (adapter?.supportsHostFencing ?? args.executor === "claude-code");
      ownAgent = args.executor === "own-agent";
      confinement = isFenced && !ownAgent ? "agent-settings" : "none";
      outcome = await verifyRuntime.sessionDriver({ mcp, harness, plan, prompt });
    } else {
      const configDir = join(tmpdir(), "fieldstation-mcp-cfg");
      const execResult = await runExecutorAdapter(
        adapter!,
        {
          runId,
          prompt,
          mcpServerCommand: process.execPath,
          mcpServerArgs: [resolve(cwd, "packages/cli/src/main.ts"), "mcp"],
          configDir,
          workDir: cwd,
          restricted: args.restricted,
          ...(args.model !== undefined ? { model: args.model } : {}),
          ...(args.agentCmd !== undefined ? { customCommand: args.agentCmd } : {}),
          ...(args.agentArgs.length > 0 ? { customArgs: args.agentArgs } : {}),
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
      model: outcome.model ?? args.model ?? null,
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

    const validationErrors = validateEvidenceBundle(bundle, sha256Hex);
    if (validationErrors.length > 0) {
      return {
        code: 1,
        stdout: "",
        stderr: `Refusing to write invalid evidence bundle:\n${validationErrors.join("\n")}\n`,
      };
    }

    const bundlePath = join(runDir, "bundle.json");
    const replayPath = join(runDir, "replay.json");
    writeFileSync(bundlePath, `${JSON.stringify(bundle, null, 2)}\n`, "utf8");
    writeFileSync(replayPath, `${JSON.stringify(harness.replayManifest(), null, 2)}\n`, "utf8");

    // Optional ledger ingestion (`--ingest`) for PR targets (stays `claimed`, never publishes)
    let ingested = false;
    if (args.ingest) {
      if (args.change === null) {
        warn("Skipped --ingest: target is a direct URL without a PR reference.");
      } else {
        const token = (runtime.resolveToken ?? resolveGitHubToken)(env);
        const tenantId = existsSync(join(root, "tenant.json"))
          ? args.tenantId
          : (args.tenantId ?? (/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(args.change.owner) ? args.change.owner : "default"));
        const tenant = openTenant(root, tenantId);
        const release = lockTenant(tenant);
        try {
          const deps: CollectDeps = runtime.collectDeps ?? { now, random: randomHex12 };
          const collected = await collect(
            args.change,
            tenant,
            args.governed,
            token,
            deps,
            false,
            true,
            [bundlePath],
          );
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
      }
    }

    const captures = harness.captures();
    const withheldCount = captures.filter((c) => c.withheldReason !== null).length;

    if (args.tier === "agent") {
      const payload = {
        schema: AGENT_VERIFY_SCHEMA,
        runId: bundle.run.id,
        runDir,
        bundlePath,
        replayPath,
        ingested,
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
        code: 0,
        stdout: `${JSON.stringify(payload, null, 2)}\n`,
        stderr: errLines.length > 0 ? `${errLines.join("\n")}\n` : "",
      };
    }

    if (args.tier === "full") {
      const fullPayload = {
        bundle,
        grade: gradeEvidenceBundle(bundle),
        replay: harness.replayManifest(),
      };
      return {
        code: 0,
        stdout: `${JSON.stringify(fullPayload, null, 2)}\n`,
        stderr: errLines.length > 0 ? `${errLines.join("\n")}\n` : "",
      };
    }

    return {
      code: 0,
      stdout: formatVerifyHuman(bundle, runDir, bundlePath, captures.length, withheldCount, ingested),
      stderr: errLines.length > 0 ? `${errLines.join("\n")}\n` : "",
    };
  } catch (e) {
    return { code: 1, stdout: "", stderr: `${errMessage(e)}\n` };
  } finally {
    await harness.close().catch(() => {});
  }
}
