// Local-only `fst triage <run-id>` ephemeral localhost review page CLI.
//
// Lazy-loaded by `main.ts` only when `fst triage` is invoked (AGENTS.md DAG).
// Opens a plain `node:http` review UI on `127.0.0.1:0` with a per-session random
// token, lets the human inspect non-withheld screenshots and record finding
// decisions (re-sealing the bundle cleanly), and exits automatically when done.

import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readFileSync, realpathSync } from "node:fs";
import { isAbsolute, join, relative, resolve } from "node:path";

import { buildEvidenceSignaturePayload, gradeEvidenceBundle } from "@fieldstationsh/core";
import {
  assertBundleMatchesChange,
  buildPublishApprovalSummary,
  bundleMatchesPublishHead,
  computeCommitStatus,
  GITHUB_TOKEN_HELPER_ENV_VAR,
  ledgerFile,
  openTenant,
  parsePrRef,
  readLedgerFile,
  readLocalRun,
  resolveGitHubToken,
  signPayloadWithSsh,
  utcNow,
  writeDetachedSignatureFile,
  type PublishBriefResult,
} from "@fieldstationsh/github";
import {
  readOptionalRunNotes,
  startTriageServer,
  validateReplayManifest,
  type ReplayManifest,
  type RunNotesManifest,
  type TriagePublishHandler,
  type TriagePublishOutcome,
  type TriagePublishPreview,
  type TriageServerHandle,
} from "@fieldstationsh/verifier";

import { runCollectCommand, runPublishCommand, type CliResult, type CliRuntime } from "./commands.ts";

export const AGENT_TRIAGE_SCHEMA = "fieldstation-triage/1" as const;

const DEFAULT_TENANT_DIR = ".fieldstation";

export interface TriageCommandArgs {
  readonly runId: string;
  readonly tenantDir: string | undefined;
  readonly tenantId: string | undefined;
  readonly openBrowser: boolean;
  readonly json: boolean;
  readonly sign?: boolean;
  readonly signingKey?: string | undefined;
}

export interface TriageRuntime {
  readonly onServerReady?: (handle: TriageServerHandle) => Promise<void> | void;
  readonly openUrl?: (url: string) => void;
  readonly now?: () => string;
}

function errMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

export function parseTriageCommand(argv: readonly string[]): TriageCommandArgs | { readonly error: string } {
  let runId: string | undefined;
  let tenantDir: string | undefined;
  let tenantId: string | undefined;
  let openBrowser = true;
  let json = false;
  let sign = false;
  let signingKey: string | undefined;

  const takeValue = (i: number, flag: string): { value: string; next: number } | { error: string } => {
    const val = argv[i + 1];
    if (val === undefined || val.startsWith("--")) {
      return { error: `Flag ${flag} requires a value` };
    }
    return { value: val, next: i + 1 };
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === "--no-open") {
      openBrowser = false;
    } else if (arg === "--json") {
      json = true;
    } else if (arg === "--sign") {
      sign = true;
    } else if (arg === "--signing-key") {
      if (signingKey !== undefined) return { error: "Duplicate flag: --signing-key" };
      const r = takeValue(i, arg);
      if ("error" in r) return r;
      signingKey = r.value;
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
    } else if (arg.startsWith("-")) {
      return { error: `Unknown flag for fst triage: ${arg}` };
    } else if (runId === undefined) {
      runId = arg;
    } else {
      return { error: `Unexpected positional argument: ${arg}` };
    }
  }

  if (signingKey !== undefined && !sign) {
    return { error: "--signing-key requires --sign" };
  }

  if (runId === undefined) {
    return { error: "Usage: fst triage <run-id> [--tenant <dir>] [--tenant-id <id>] [--sign] [--signing-key <key>] [--no-open] [--json]" };
  }

  return { runId, tenantDir, tenantId, openBrowser, json, sign, signingKey };
}

function openSystemBrowser(url: string): void {
  const cmd =
    process.platform === "darwin"
      ? "open"
      : process.platform === "win32"
        ? "cmd"
        : "xdg-open";
  const args = process.platform === "win32" ? ["/c", "start", "", url] : [url];
  try {
    const child = spawn(cmd, args, { stdio: "ignore", detached: true });
    child.on("error", () => {});
    child.unref();
  } catch {
    // Best-effort browser launch; user can always open the printed localhost URL directly.
  }
}

function readOptionalReplay(runDirReal: string): ReplayManifest | null {
  const replayPath = join(runDirReal, "replay.json");
  if (!existsSync(replayPath)) return null;
  const replayReal = realpathSync(replayPath);
  const rel = relative(runDirReal, replayReal);
  if (rel === "" || rel.startsWith("..") || isAbsolute(rel)) {
    throw new Error(`Replay manifest ${replayPath} escapes run directory ${runDirReal}`);
  }
  return validateReplayManifest(JSON.parse(readFileSync(replayReal, "utf8")) as unknown, {
    allowEmptyFrames: true,
  });
}

function readIngestedBundleSha(
  tenantRoot: string,
  bundle: ReturnType<typeof readLocalRun>["bundle"],
): string | null {
  if (bundle.change.host === "local") return null;
  const repoParts = bundle.change.repo.split("/");
  if (repoParts.length !== 2 || !existsSync(join(tenantRoot, "tenant.json"))) return null;
  try {
    const tenant = openTenant(tenantRoot, undefined);
    const lPath = ledgerFile(tenant, {
      host: bundle.change.host,
      owner: repoParts[0]!,
      repo: repoParts[1]!,
      number: bundle.change.pr,
    });
    if (!existsSync(lPath)) return null;
    const read = readLedgerFile(lPath);
    if (read.errors.length > 0) return null;
    const entry = read.entries.find(
      (e) => e.kind === "evidence" && (e as { id?: string }).id === `bundle-${bundle.run.id}`,
    ) as { contentHash?: string } | undefined;
    return typeof entry?.contentHash === "string" ? entry.contentHash : null;
  } catch {
    return null;
  }
}

function checkGitHubAuthForPreview(
  env: Readonly<Record<string, string | undefined>>,
  runtime: CliRuntime,
): string | null {
  // Never invoke a user-presence token helper (`FIELDSTATION_GITHUB_TOKEN_HELPER`)
  // just to render preview eligibility — validate its path non-destructively instead.
  const rawHelper = env[GITHUB_TOKEN_HELPER_ENV_VAR];
  if (rawHelper !== undefined && rawHelper.trim().length > 0) {
    const helperPath = rawHelper.trim();
    if (/[\x00-\x1f\x7f]/.test(helperPath) || !isAbsolute(helperPath)) {
      return `${GITHUB_TOKEN_HELPER_ENV_VAR} is invalid (must be an absolute executable path).`;
    }
    if (!existsSync(helperPath)) {
      return `${GITHUB_TOKEN_HELPER_ENV_VAR} target not found; fix the path or use the copyable CLI command below.`;
    }
    return null;
  }
  try {
    const token = (runtime.resolveToken ?? resolveGitHubToken)(env);
    return typeof token === "string" && token.trim().length > 0
      ? null
      : "GitHub authentication not found. Set GITHUB_TOKEN or run `gh auth login`, or use the copyable CLI command below.";
  } catch {
    return "GitHub authentication not found. Set GITHUB_TOKEN or run `gh auth login`, or use the copyable CLI command below.";
  }
}

type SignedBundleSummary = {
  readonly path: string;
  readonly keyFingerprint: string;
  readonly payloadSha256: string;
  readonly bundleSha256: string;
};

function createTriagePublishHandler(
  args: TriageCommandArgs,
  tenantRoot: string,
  attachmentCount: number,
  withheldCount: number,
  env: Readonly<Record<string, string | undefined>>,
  runtime: CliRuntime,
  signBundle?: (bundle: ReturnType<typeof readLocalRun>["bundle"]) => SignedBundleSummary,
): TriagePublishHandler {
  const preview = (bundle: ReturnType<typeof readLocalRun>["bundle"]): TriagePublishPreview => {
    const pr = `${bundle.change.repo}#${bundle.change.pr}`;
    const targetSha = bundle.change.head_sha;
    const ingestedSha = readIngestedBundleSha(tenantRoot, bundle);
    const ingested = ingestedSha !== null && ingestedSha === bundle.integrity.bundle_sha256;
    const willIngest = !ingested;
    const grade = gradeEvidenceBundle(bundle, targetSha);

    let blockedReason: string | null = null;
    if (targetSha === null) {
      blockedReason = "This run has no PR head SHA; re-verify against the PR before posting.";
    } else {
      const staleReason = bundleMatchesPublishHead(bundle, targetSha);
      if (staleReason !== null) {
        blockedReason = staleReason;
      }
    }

    if (blockedReason === null && ingestedSha !== null && ingestedSha !== bundle.integrity.bundle_sha256) {
      blockedReason = `Local run ${bundle.run.id} digest differs from the PR ledger's recorded bundle-${bundle.run.id}. Retract bundle-${bundle.run.id} or re-verify before posting.`;
    }

    let computedLedger: ReturnType<typeof computeCommitStatus> | null = null;
    if (existsSync(join(tenantRoot, "tenant.json"))) {
      try {
        const change = parsePrRef(pr, bundle.change.host);
        const tenant = openTenant(tenantRoot, undefined);
        const lPath = ledgerFile(tenant, change);
        if (existsSync(lPath)) {
          const read = readLedgerFile(lPath);
          if (read.errors.length > 0) {
            if (blockedReason === null) {
              blockedReason = `Local PR ledger has ${read.errors.length} integrity error(s); refusing to publish.`;
            }
          } else {
            computedLedger = computeCommitStatus(read);
            if (blockedReason === null && bundle.change.checked_sha !== computedLedger.sha) {
              blockedReason = `Run ${bundle.run.id} checked ${bundle.change.checked_sha?.slice(0, 7) ?? "unknown"}, not local PR ledger head ${computedLedger.sha.slice(0, 7)}: re-verify on the latest commit before posting.`;
            }
          }
        }
      } catch (e) {
        if (blockedReason === null) {
          blockedReason = errMessage(e);
        }
      }
    }

    if (blockedReason === null) {
      blockedReason = checkGitHubAuthForPreview(env, runtime);
    }

    const shortSha = (computedLedger?.sha ?? targetSha)?.slice(0, 7) ?? "head";
    let statusState: "success" | "failure" | "pending";
    let statusSummary: string;
    if (computedLedger !== null) {
      if (ingested) {
        statusState = computedLedger.state;
        statusSummary = computedLedger.description;
      } else if (grade.claim === "reported-failure") {
        statusState = "failure";
        statusSummary = `Issues reported in this run on ${shortSha}`;
      } else if (computedLedger.state === "failure") {
        statusState = "failure";
        statusSummary = computedLedger.description;
      } else if (grade.claim !== "reported-pass") {
        statusState = "pending";
        statusSummary = `Needs attention on ${shortSha} · verification incomplete`;
      } else {
        statusState = computedLedger.state;
        statusSummary = computedLedger.description;
      }
    } else if (grade.claim === "reported-failure") {
      statusState = "failure";
      statusSummary = "Issues reported in this run (full PR status computed on collect)";
    } else if (grade.claim === "reported-pass") {
      statusState = "pending";
      statusSummary = "Computed from PR checks and approvals on collect (this run passed, claimed)";
    } else {
      statusState = "pending";
      statusSummary = "Incomplete run (full PR status computed on collect)";
    }

    const effectiveSha = computedLedger?.sha ?? targetSha;
    let approvalSummary: ReturnType<typeof buildPublishApprovalSummary> | null = null;
    try {
      const summaryChange = parsePrRef(pr, bundle.change.host);
      approvalSummary = buildPublishApprovalSummary({
        change: summaryChange,
        commitSha: effectiveSha ?? "unknown",
        status: { state: statusState, description: statusSummary },
        source: {
          runId: bundle.run.id,
          executorKind: bundle.execution.executor_kind,
          model: bundle.execution.model,
          confinement: bundle.execution.confinement,
        },
        attachedCaptureCount: attachmentCount,
        withheldCaptureCount: withheldCount,
      });
    } catch {
      approvalSummary = null;
    }

    return {
      eligible: blockedReason === null,
      blockedReason,
      pr,
      targetSha: effectiveSha,
      statusState,
      statusSummary,
      attachmentCount,
      withheldCount,
      willIngest,
      ingested,
      ...(approvalSummary !== null
        ? {
            sourceSummary: approvalSummary.source.summary,
            surfaces: approvalSummary.action.surfaces,
          }
        : {}),
    };
  };

  const publish = async (req: {
    readonly bundle: ReturnType<typeof readLocalRun>["bundle"];
    readonly confirmed: true;
    readonly runBy: "person";
    readonly expectedBundleSha256: string;
  }): Promise<TriagePublishOutcome> => {
    if (req.confirmed !== true || req.runBy !== "person") {
      throw new Error("Publishing is strictly human-gated (--run-by person and explicit confirmation required).");
    }
    const freshRun = readLocalRun(tenantRoot, args.runId);
    if (freshRun.bundle.integrity.bundle_sha256 !== req.expectedBundleSha256) {
      throw new Error("Local run bundle changed on disk before publishing; refresh triage and confirm again.");
    }
    const prRef = `${freshRun.bundle.change.repo}#${freshRun.bundle.change.pr}`;
    const change = parsePrRef(prRef, freshRun.bundle.change.host);
    assertBundleMatchesChange(freshRun.bundle, change);

    if (freshRun.bundle.change.head_sha === null) {
      throw new Error("This run has no PR head SHA; re-verify against the PR before publishing.");
    }
    const staleReason = bundleMatchesPublishHead(freshRun.bundle, freshRun.bundle.change.head_sha);
    if (staleReason !== null) {
      throw new Error(staleReason);
    }

    const ingestedSha = readIngestedBundleSha(tenantRoot, freshRun.bundle);
    if (ingestedSha !== null && ingestedSha !== freshRun.bundle.integrity.bundle_sha256) {
      throw new Error(
        `Local run ${args.runId} digest differs from the ledger's recorded bundle-${args.runId}; refusing to publish mismatched evidence.`,
      );
    }

    if (args.sign && signBundle !== undefined) {
      signBundle(freshRun.bundle);
    }

    // Resolve the GitHub token ONCE after the human clicked Confirm so a user-presence
    // token helper (Touch ID / 1Password) prompts only once across ingest + publish.
    const resolvedToken = (runtime.resolveToken ?? resolveGitHubToken)(env);
    const publishRuntime: CliRuntime = {
      ...runtime,
      resolveToken: () => resolvedToken,
    };

    let didIngest = false;
    if (ingestedSha === null) {
      const collectRes = await runCollectCommand(
        {
          change,
          tenantDir: tenantRoot,
          tenantId: args.tenantId,
          config: undefined,
          governed: undefined,
          bundles: [freshRun.bundlePath],
          tier: "agent",
        },
        publishRuntime,
      );
      if (collectRes.code !== 0) {
        throw new Error(collectRes.stderr.trim() || "Failed to ingest run into local PR ledger before publishing.");
      }
      didIngest = true;
    }

    const publishRes = await runPublishCommand(
      {
        change,
        tenantDir: tenantRoot,
        ci: false,
        runBy: "person",
        confirmed: true,
        runId: args.runId,
        artifactName: undefined,
        attachments: [],
        skipArtifact: false,
        skipComment: false,
        skipStatus: false,
        json: true,
      },
      // Human already confirmed the 3-part approval summary in the localhost triage modal
      // (authenticated with per-session 256-bit CSRF token + exact bundleSha256).
      { ...publishRuntime, publishConfirm: async () => true },
    );
    if (publishRes.code !== 0) {
      throw new Error(publishRes.stderr.trim() || "Failed to publish to GitHub.");
    }

    const parsed = JSON.parse(publishRes.stdout) as PublishBriefResult;
    const artifact: TriagePublishOutcome["artifact"] =
      parsed.artifact.status === "published"
        ? { status: "published", url: parsed.artifact.url }
        : parsed.artifact.status === "skipped"
          ? { status: "skipped", reason: parsed.artifact.reason, url: null }
          : { status: "disabled", url: null };
    return {
      ok: true,
      ingested: didIngest,
      commitSha: parsed.commitSha,
      commitStatus: parsed.commitStatus,
      comment: parsed.comment,
      artifact,
      notices: parsed.notices,
    };
  };

  return { preview, publish };
}

function displayBundlePath(cwd: string, bundlePath: string): string {
  try {
    const cwdReal = realpathSync(cwd);
    const rel = relative(cwdReal, bundlePath);
    if (rel !== "" && !rel.startsWith("..") && !isAbsolute(rel)) {
      return rel;
    }
  } catch {
    // Fall back to absolute path
  }
  return bundlePath;
}

export async function runTriageCommand(
  args: TriageCommandArgs,
  runtime: CliRuntime = {},
): Promise<CliResult> {
  const env = runtime.env ?? process.env;
  const cwd = runtime.cwd ?? process.cwd();
  const triageRuntime = (runtime.verifyRuntime ?? {}) as TriageRuntime;
  const now = triageRuntime.now ?? utcNow;

  const rawRoot = args.tenantDir ?? (env.FIELDSTATION_TENANT?.trim() || DEFAULT_TENANT_DIR);
  const tenantRoot = resolve(cwd, rawRoot);

  let localRun: ReturnType<typeof readLocalRun>;
  let replay: ReplayManifest | null;
  let notesResult: { readonly notes: RunNotesManifest | null; readonly warning: string | null };
  try {
    localRun = readLocalRun(tenantRoot, args.runId);
    replay = readOptionalReplay(localRun.runDir);
    notesResult = readOptionalRunNotes(localRun.runDir);
  } catch (e) {
    return { code: 1, stdout: "", stderr: `${errMessage(e)}\n` };
  }

  const actorSeed = env.USER ?? env.LOGNAME ?? "local-operator";
  const actorId = `act-${createHash("sha256").update(actorSeed).digest("hex").slice(0, 12)}`;
  const ingestedBundleSha256 = readIngestedBundleSha(tenantRoot, localRun.bundle);
  const bundleDisplayPath = displayBundlePath(cwd, localRun.bundlePath);
  const withheldCount = localRun.withheldCount;
  let lastSigned: SignedBundleSummary | null = null;
  const signBundleOnce = (bundle: ReturnType<typeof readLocalRun>["bundle"]): SignedBundleSummary => {
    if (lastSigned !== null && lastSigned.bundleSha256 === bundle.integrity.bundle_sha256) {
      return lastSigned;
    }
    const sigPayload = buildEvidenceSignaturePayload(bundle, actorId, now());
    const detached = signPayloadWithSsh(sigPayload, {
      ...(args.signingKey !== undefined ? { signingKey: args.signingKey } : {}),
      cwd,
      env,
      ...(runtime.runSshKeygen !== undefined ? { runSshKeygen: runtime.runSshKeygen } : {}),
      ...(runtime.readGitConfig !== undefined ? { readGitConfig: runtime.readGitConfig } : {}),
    });
    const sigPath = join(localRun.runDir, "bundle.sig.json");
    writeDetachedSignatureFile(sigPath, detached);
    lastSigned = {
      path: sigPath,
      keyFingerprint: detached.key_fingerprint,
      payloadSha256: detached.payload_sha256,
      bundleSha256: bundle.integrity.bundle_sha256,
    };
    return lastSigned;
  };

  const publishHandler =
    localRun.bundle.change.host === "local"
      ? undefined
      : createTriagePublishHandler(args, tenantRoot, localRun.captures.length, withheldCount, env, runtime, signBundleOnce);

  let handle: TriageServerHandle;
  try {
    handle = await startTriageServer({
      runDir: localRun.runDir,
      bundlePath: localRun.bundlePath,
      bundleDisplayPath,
      ingestedBundleSha256,
      ...(publishHandler !== undefined ? { publishHandler } : {}),
      bundle: localRun.bundle,
      replay,
      notes: notesResult.notes,
      notesWarning: notesResult.warning,
      captures: localRun.captures.map((c) => ({
        sha256: c.sha256,
        filePath: c.filePath,
        mediaType: "",
      })),
      actorId,
      now,
    });
  } catch (e) {
    return { code: 1, stdout: "", stderr: `${errMessage(e)}\n` };
  }

  const onSigint = () => {
    void handle.close();
  };
  process.once("SIGINT", onSigint);
  process.once("SIGTERM", onSigint);

  try {
    // Always print URL to stderr (stdout stays clean JSON under --json) when running interactively.
    if (triageRuntime.onServerReady === undefined) {
      process.stderr.write(`Fieldstation triage ready at ${handle.url}\nPress Finish in the page (or Ctrl+C) to exit.\n`);
    }
    if (args.openBrowser && triageRuntime.onServerReady === undefined) {
      (triageRuntime.openUrl ?? openSystemBrowser)(handle.url);
    }
    if (triageRuntime.onServerReady !== undefined) {
      await triageRuntime.onServerReady(handle);
    }
    const result = await handle.done;
    const grade = gradeEvidenceBundle(result.bundle, result.bundle.change.head_sha);

    let signedBundle: { readonly path: string; readonly keyFingerprint: string; readonly payloadSha256: string } | null = null;
    // Never sign an aborted triage session (Ctrl+C / SIGTERM closes with `finishedBy: "closed"`).
    if (args.sign && result.finishedBy === "user") {
      try {
        const s = signBundleOnce(result.bundle);
        signedBundle = {
          path: s.path,
          keyFingerprint: s.keyFingerprint,
          payloadSha256: s.payloadSha256,
        };
      } catch (e) {
        return { code: 1, stdout: "", stderr: `${errMessage(e)}\n` };
      }
    }

    if (args.json) {
      return {
        code: 0,
        stdout: `${JSON.stringify({
          schema: AGENT_TRIAGE_SCHEMA,
          runId: args.runId,
          decisionsUpdated: result.decisionsUpdated,
          finishedBy: result.finishedBy,
          bundleSha256: result.bundle.integrity.bundle_sha256,
          grade,
          bundlePath: localRun.bundlePath,
          published: result.published,
          ...(signedBundle !== null ? { signature: signedBundle } : {}),
        }, null, 2)}\n`,
        stderr: "",
      };
    }

    const prRef =
      result.bundle.change.host === "local"
        ? null
        : `${result.bundle.change.repo}#${result.bundle.change.pr}`;
    const alreadyIngested =
      result.published !== null ||
      (ingestedBundleSha256 !== null &&
        ingestedBundleSha256 === result.bundle.integrity.bundle_sha256);
    const quotedBundlePath = /^[A-Za-z0-9._/@:-]+$/.test(bundleDisplayPath)
      ? bundleDisplayPath
      : `'${bundleDisplayPath.replaceAll("'", "'\\''")}'`;
    const nextCmd =
      prRef === null || result.published !== null
        ? null
        : alreadyIngested
          ? `fst publish ${prRef} --run-by person --confirm --run ${args.runId}`
          : `fst collect ${prRef} --bundle ${quotedBundlePath} && fst publish ${prRef} --run-by person --confirm --run ${args.runId}`;
    const publishedLines =
      result.published === null
        ? []
        : [
            `- **Published to GitHub:** \`${result.published.commitSha.slice(0, 7)}\`${
              result.published.commitStatus.status === "published"
                ? ` · status \`${result.published.commitStatus.state}\``
                : ""
            }${
              result.published.comment.status !== "disabled"
                ? ` · comment ${result.published.comment.url}`
                : ""
            }${
              result.published.artifact.status === "published" && result.published.artifact.url !== null
                ? ` · artifact ${result.published.artifact.url}`
                : result.published.artifact.status === "skipped"
                  ? ` · artifact skipped (${result.published.artifact.reason})`
                  : ""
            }`,
          ];
    return {
      code: 0,
      stdout: [
        `Triage finished for \`${args.runId}\` (${result.decisionsUpdated} decision(s) recorded).`,
        `- **Claim:** \`${grade.claim}\` · **Provenance:** \`${grade.provenance}\` · **Sufficiency:** \`${grade.sufficiency}\``,
        `- **Bundle SHA-256:** \`${result.bundle.integrity.bundle_sha256.slice(0, 12)}\``,
        ...(signedBundle !== null ? [`- **SSH signature:** \`${signedBundle.keyFingerprint}\` (\`${displayBundlePath(cwd, signedBundle.path)}\`)`] : []),
        ...publishedLines,
        ...(nextCmd !== null ? [`- **Next (human-gated):** \`${nextCmd}\``] : []),
      ].join("\n") + "\n",
      stderr: "",
    };
  } finally {
    process.removeListener("SIGINT", onSigint);
    process.removeListener("SIGTERM", onSigint);
    await handle.close().catch(() => {});
  }
}
