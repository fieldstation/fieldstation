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

import { gradeEvidenceBundle } from "@fieldstation/core";
import { ledgerFile, openTenant, readLedgerFile, readLocalRun, utcNow } from "@fieldstation/github";
import {
  readOptionalRunNotes,
  startTriageServer,
  validateReplayManifest,
  type ReplayManifest,
  type RunNotesManifest,
  type TriageServerHandle,
} from "@fieldstation/verifier";

import type { CliResult, CliRuntime } from "./commands.ts";

export const AGENT_TRIAGE_SCHEMA = "fieldstation-triage/1" as const;

const DEFAULT_TENANT_DIR = ".fieldstation";

export interface TriageCommandArgs {
  readonly runId: string;
  readonly tenantDir: string | undefined;
  readonly tenantId: string | undefined;
  readonly openBrowser: boolean;
  readonly json: boolean;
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

  if (runId === undefined) {
    return { error: "Usage: fst triage <run-id> [--tenant <dir>] [--tenant-id <id>] [--no-open] [--json]" };
  }

  return { runId, tenantDir, tenantId, openBrowser, json };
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

  let handle: TriageServerHandle;
  try {
    handle = await startTriageServer({
      runDir: localRun.runDir,
      bundlePath: localRun.bundlePath,
      bundleDisplayPath,
      ingestedBundleSha256,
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
        }, null, 2)}\n`,
        stderr: "",
      };
    }

    const prRef =
      result.bundle.change.host === "local"
        ? null
        : `${result.bundle.change.repo}#${result.bundle.change.pr}`;
    const alreadyIngested =
      ingestedBundleSha256 !== null &&
      ingestedBundleSha256 === result.bundle.integrity.bundle_sha256;
    const quotedBundlePath = /^[A-Za-z0-9._/@:-]+$/.test(bundleDisplayPath)
      ? bundleDisplayPath
      : `'${bundleDisplayPath.replaceAll("'", "'\\''")}'`;
    const nextCmd =
      prRef === null
        ? null
        : alreadyIngested
          ? `fst publish ${prRef} --run-by person --confirm --run ${args.runId}`
          : `fst collect ${prRef} --bundle ${quotedBundlePath} && fst publish ${prRef} --run-by person --confirm --run ${args.runId}`;
    return {
      code: 0,
      stdout: [
        `Triage finished for \`${args.runId}\` (${result.decisionsUpdated} decision(s) recorded).`,
        `- **Claim:** \`${grade.claim}\` · **Provenance:** \`${grade.provenance}\` · **Sufficiency:** \`${grade.sufficiency}\``,
        `- **Bundle SHA-256:** \`${result.bundle.integrity.bundle_sha256.slice(0, 12)}\``,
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
