// Hardened Docker / Podman container confinement wrapper for `fst verify --container`.
//
// Security invariants:
// - Keeps Chromium, staging cookies, and OS Keychain 100% on the host.
// - Runs the agent inside an ephemeral `--rm` container with:
//     --cap-drop=ALL, --security-opt=no-new-privileges, --read-only,
//     bounded --tmpfs /tmp, --pids-limit, --memory, non-root --user.
// - Never mounts host $HOME, ~/.ssh, OS keyrings, or docker/podman sockets.
// - Mounts `sourceDir` read-only (`:ro`) ONLY when explicitly provided.
// - Forwards ONLY the selected first-class adapter's model API env vars via
//   value-less `-e KEY` flags (never printing API keys on container CLI argv,
//   never forwarding GITHUB_TOKEN, GH_TOKEN, AWS_*, or staging credentials).
// - Fails closed if Docker/Podman or the target image is unavailable (zero
//   silent host fallback).
// - Emits `confinement: "container"` ONLY when a first-class adapter executes
//   inside the container; `own-agent` stays `ownAgent: true` and `confinement: "none"`
//   so `guarantees.confined` is never overclaimed.

import { execFileSync } from "node:child_process";
import { rmSync } from "node:fs";
import { dirname, relative, resolve } from "node:path";

import { EXECUTOR_API_ENV_ALLOWLIST, isAlwaysStrippedEnvKey } from "./env-policy.ts";
import { runExecutorAdapter, type ProcessLauncher } from "./registry.ts";
import type {
  AgentExecutionSpec,
  AgentExecutorAdapter,
  AgentInvocation,
  AgentOutcome,
} from "./types.ts";

export const CONTAINER_RUNTIMES = ["docker", "podman"] as const;
export type ContainerRuntimeKind = (typeof CONTAINER_RUNTIMES)[number];

export const DEFAULT_CONTAINER_IMAGE = "fieldstation/verifier-agent:v0.2.0" as const;

const SAFE_IMAGE_REF = /^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,255}$/;
const SAFE_RUN_ID = /[^A-Za-z0-9_.-]/g;

const CONTAINER_CFG_MOUNT = "/run/fieldstation/cfg";
const CONTAINER_SOCK_MOUNT = "/run/fieldstation/sock";
const CONTAINER_WORK_DIR = "/work";
const CONTAINER_MCP_CMD = "fst";
const CONTAINER_MCP_ARGS = ["mcp"] as const;

/** API-only env vars forwarded into containers (excluding host-path config vars). */
const CONTAINER_API_ENV_KEYS: Readonly<Record<string, readonly string[]>> = {
  "claude-code": ["ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL"],
  codex: ["OPENAI_API_KEY", "OPENAI_BASE_URL"],
  "gemini-cli": ["GEMINI_API_KEY", "GOOGLE_API_KEY"],
};

export interface ContainerExecResult {
  readonly status: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly errorCode?: string;
}

export type ContainerProbeExec = (
  command: string,
  args: readonly string[],
) => ContainerExecResult;

export type ContainerCleanupFn = (runtime: ContainerRuntimeKind, containerName: string) => void;

export interface ContainerOptions {
  readonly runtime?: ContainerRuntimeKind;
  readonly image?: string;
  readonly sourceDir?: string;
  readonly pidsLimit?: number;
  readonly tmpfsSizeMb?: number;
  readonly memoryMb?: number;
  readonly containerUser?: string;
  readonly probeExec?: ContainerProbeExec;
  readonly cleanupContainer?: ContainerCleanupFn;
}

export interface ContainerBridgeInfo {
  readonly socketDir: string;
  readonly socketName: string;
  readonly token: string;
}

export class ContainerUnavailableError extends Error {
  readonly hint: string;
  constructor(message: string, hint: string) {
    super(message);
    this.name = "ContainerUnavailableError";
    this.hint = hint;
  }
}

export function isContainerRuntimeKind(raw: string): raw is ContainerRuntimeKind {
  return (CONTAINER_RUNTIMES as readonly string[]).includes(raw);
}

export function validateContainerImageRef(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed === "" || trimmed.startsWith("-") || !SAFE_IMAGE_REF.test(trimmed) || trimmed.includes("..")) {
    throw new Error(`Invalid --container-image reference ${JSON.stringify(raw)}`);
  }
  return trimmed;
}

function defaultProbeExec(command: string, args: readonly string[]): ContainerExecResult {
  try {
    const stdout = execFileSync(command, [...args], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 10_000,
    });
    return { status: 0, stdout, stderr: "" };
  } catch (e) {
    const err = e as {
      status?: number;
      stdout?: string | Buffer;
      stderr?: string | Buffer;
      code?: string;
      message?: string;
    };
    return {
      status: typeof err.status === "number" ? err.status : 1,
      stdout: typeof err.stdout === "string" ? err.stdout : Buffer.isBuffer(err.stdout) ? err.stdout.toString("utf8") : "",
      stderr:
        typeof err.stderr === "string"
          ? err.stderr
          : Buffer.isBuffer(err.stderr)
            ? err.stderr.toString("utf8")
            : (err.message ?? ""),
      ...(err.code !== undefined ? { errorCode: err.code } : {}),
    };
  }
}

function defaultCleanupContainer(runtime: ContainerRuntimeKind, containerName: string): void {
  try {
    execFileSync(runtime, ["rm", "-f", containerName], {
      stdio: ["ignore", "ignore", "ignore"],
      timeout: 5_000,
    });
  } catch {
    // Container may already have exited and been removed via --rm.
  }
}

function resolveNonRootUser(explicit?: string): string {
  if (explicit !== undefined && explicit.trim() !== "") {
    const trimmed = explicit.trim();
    if (trimmed === "0" || trimmed === "root" || trimmed.startsWith("0:") || trimmed.startsWith("root:")) {
      throw new Error("Container confinement refuses running as root user (UID 0)");
    }
    return trimmed;
  }
  const uid = typeof process.getuid === "function" ? process.getuid() : 1000;
  const gid = typeof process.getgid === "function" ? process.getgid() : 1000;
  if (uid === 0 || gid === 0) {
    return "65532:65532";
  }
  return `${uid}:${gid}`;
}

/**
 * Verifies container runtime availability and target image presence.
 * Fails closed with an actionable error pointing to `fst doctor` — never falls
 * back silently to host execution.
 */
export function probeContainerEnvironment(options: {
  readonly runtime?: ContainerRuntimeKind;
  readonly image?: string;
  readonly probeExec?: ContainerProbeExec;
}): { readonly runtime: ContainerRuntimeKind; readonly image: string } {
  const exec = options.probeExec ?? defaultProbeExec;
  const image = validateContainerImageRef(options.image ?? DEFAULT_CONTAINER_IMAGE);
  const candidates: readonly ContainerRuntimeKind[] =
    options.runtime !== undefined ? [options.runtime] : CONTAINER_RUNTIMES;

  let resolvedRuntime: ContainerRuntimeKind | null = null;
  let lastFailure = "";

  for (const candidate of candidates) {
    const ver = exec(candidate, ["--version"]);
    if (ver.errorCode === "ENOENT" || ver.status !== 0) {
      lastFailure = `${candidate} binary not found`;
      continue;
    }
    const info = exec(candidate, ["info", "--format", "{{.OSType}}"]);
    if (info.status !== 0) {
      lastFailure = `${candidate} daemon is not running or inaccessible`;
      continue;
    }
    resolvedRuntime = candidate;
    break;
  }

  if (resolvedRuntime === null) {
    const requested = options.runtime ?? "docker or podman";
    throw new ContainerUnavailableError(
      `--container confinement requires a working ${requested} runtime (${lastFailure}); refusing silent host fallback.`,
      "Start Docker/Podman and run `fst doctor` to verify container runtime availability.",
    );
  }

  const inspect = exec(resolvedRuntime, ["image", "inspect", image]);
  if (inspect.status !== 0) {
    throw new ContainerUnavailableError(
      `Container image ${image} is not available in ${resolvedRuntime}; refusing silent host fallback.`,
      `Build the reference image with \`${resolvedRuntime} build -f docker/verifier-agent.Dockerfile -t ${image} .\` or pass --container-image <ref>, then run \`fst doctor\`.`,
    );
  }

  return { runtime: resolvedRuntime, image };
}

function rewriteHostConfigPath(value: string, hostCfgDir: string): string {
  const rel = relative(hostCfgDir, value);
  if (rel === "") return CONTAINER_CFG_MOUNT;
  if (!rel.startsWith("..") && !rel.startsWith("/")) {
    return `${CONTAINER_CFG_MOUNT}/${rel.replace(/\\/g, "/")}`;
  }
  return value;
}

/**
 * Wraps an adapter's `AgentInvocation` into a hardened Docker/Podman `run`
 * invocation connected to the host's `0o600` Unix domain socket MCP bridge.
 */
export function buildContainerizedInvocation(options: {
  readonly adapter: AgentExecutorAdapter;
  readonly spec: AgentExecutionSpec;
  readonly runtime: ContainerRuntimeKind;
  readonly image: string;
  readonly bridge: ContainerBridgeInfo;
  readonly containerOptions?: ContainerOptions;
}): { readonly invocation: AgentInvocation; readonly containerName: string } {
  const { adapter, spec, runtime, image, bridge, containerOptions } = options;
  const containerSocketUrl = `unix://${CONTAINER_SOCK_MOUNT}/${bridge.socketName}`;

  // Ask the adapter to build its ephemeral 0o600 MCP config using the container-side `fst mcp` + socket URL.
  const innerSpec: AgentExecutionSpec = {
    ...spec,
    mcpServerCommand: CONTAINER_MCP_CMD,
    mcpServerArgs: [...CONTAINER_MCP_ARGS],
    mcpServerEnv: {
      FIELDSTATION_MCP_URL: containerSocketUrl,
      FIELDSTATION_MCP_TOKEN: bridge.token,
    },
    container: true,
    // Keep sourceDir container-mapped when explicitly mounted read-only.
    ...(containerOptions?.sourceDir !== undefined ? { sourceDir: CONTAINER_WORK_DIR } : {}),
  };

  const inner = adapter.buildInvocation(innerSpec);
  const hostCfgDir = inner.cleanupPaths[0] ?? dirname(inner.mcpConfigPath);
  const containerCfgPath = rewriteHostConfigPath(inner.mcpConfigPath, hostCfgDir);

  const safeId = spec.runId.replace(SAFE_RUN_ID, "-").slice(0, 48) || "run";
  const containerName = `fst-verify-${safeId}`;

  const pidsLimit = containerOptions?.pidsLimit ?? 256;
  const tmpfsSizeMb = containerOptions?.tmpfsSizeMb ?? 128;
  const memoryMb = containerOptions?.memoryMb ?? 2048;
  const containerUser = resolveNonRootUser(containerOptions?.containerUser);

  const dockerArgs: string[] = [
    "run",
    "--rm",
    "--init",
    "--name",
    containerName,
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
    "--read-only",
    `--tmpfs=/tmp:rw,noexec,nosuid,size=${tmpfsSizeMb}m`,
    `--pids-limit=${pidsLimit}`,
    `--memory=${memoryMb}m`,
    "--user",
    containerUser,
    "-w",
    CONTAINER_WORK_DIR,
    "-v",
    `${hostCfgDir}:${CONTAINER_CFG_MOUNT}:ro`,
    "-v",
    `${bridge.socketDir}:${CONTAINER_SOCK_MOUNT}:rw`,
  ];

  if (containerOptions?.sourceDir !== undefined) {
    dockerArgs.push("-v", `${resolve(containerOptions.sourceDir)}:${CONTAINER_WORK_DIR}:ro`);
  } else {
    dockerArgs.push("--tmpfs=/work:ro,size=1m");
  }

  // Forward ONLY the adapter's model API keys via value-less `-e KEY` flags (never on argv!).
  const hostEnv = spec.env ?? process.env;
  const childEnv: Record<string, string> = {};
  if (hostEnv.PATH !== undefined) childEnv.PATH = hostEnv.PATH;
  if (hostEnv.DOCKER_HOST !== undefined) childEnv.DOCKER_HOST = hostEnv.DOCKER_HOST;
  if (hostEnv.CONTAINER_HOST !== undefined) childEnv.CONTAINER_HOST = hostEnv.CONTAINER_HOST;
  if (hostEnv.XDG_RUNTIME_DIR !== undefined) childEnv.XDG_RUNTIME_DIR = hostEnv.XDG_RUNTIME_DIR;

  const containerEnvEntries: Record<string, string> = {
    HOME: "/tmp",
    TMPDIR: "/tmp",
  };

  if (adapter.id === "codex") {
    containerEnvEntries.CODEX_HOME = CONTAINER_CFG_MOUNT;
  } else if (adapter.id === "gemini-cli") {
    containerEnvEntries.GEMINI_CLI_SYSTEM_SETTINGS_PATH = containerCfgPath;
  } else if (adapter.id === "own-agent") {
    containerEnvEntries.FIELDSTATION_MCP_CONFIG = containerCfgPath;
    containerEnvEntries.FIELDSTATION_RUN_ID = spec.runId;
    containerEnvEntries.FIELDSTATION_PROMPT = spec.prompt;
  }

  for (const [k, v] of Object.entries(containerEnvEntries)) {
    dockerArgs.push("-e", `${k}=${v}`);
  }

  // Model API keys are strictly allowlisted for first-class adapters and passed via childEnv (never argv values).
  const apiAllowlist = CONTAINER_API_ENV_KEYS[adapter.id] ?? [];
  const allowedByAdapter = new Set(EXECUTOR_API_ENV_ALLOWLIST[adapter.id] ?? []);
  for (const key of apiAllowlist) {
    if (!allowedByAdapter.has(key) || isAlwaysStrippedEnvKey(key)) continue;
    const val = hostEnv[key];
    if (val !== undefined && val !== "") {
      childEnv[key] = val;
      dockerArgs.push("-e", key);
    }
  }

  // Rewrite any host config path references in inner adapter args to the read-only container mount path.
  const rewrittenInnerArgs = inner.args.map((arg) => rewriteHostConfigPath(arg, hostCfgDir));

  dockerArgs.push(image, inner.command, ...rewrittenInnerArgs);

  // Honest provenance (Hard Invariant #4): emit confinement: "container" ONLY for first-class adapters.
  // `own-agent` stays `ownAgent: true` and `confinement: "none"` so `guarantees.confined` is never overclaimed.
  const isFirstClass = !inner.ownAgent && adapter.supportsHostFencing;

  const invocation: AgentInvocation = {
    executorKind: inner.executorKind,
    command: runtime,
    args: dockerArgs,
    env: childEnv,
    confinement: isFirstClass ? "container" : "none",
    fenced: false,
    ownAgent: inner.ownAgent,
    mcpConfigPath: inner.mcpConfigPath,
    cleanupPaths: inner.cleanupPaths,
  };

  return { invocation, containerName };
}

/**
 * Runs an executor inside a hardened Docker/Podman container with fail-closed
 * preflight, SIGINT/SIGTERM and timeout container teardown, and guaranteed
 * ephemeral config cleanup.
 */
export async function runContainerizedExecutor(options: {
  readonly adapter: AgentExecutorAdapter;
  readonly spec: AgentExecutionSpec;
  readonly bridge: ContainerBridgeInfo;
  readonly containerOptions?: ContainerOptions;
  readonly launcher?: ProcessLauncher;
}): Promise<{
  readonly invocation: AgentInvocation;
  readonly outcome: AgentOutcome;
  readonly runtime: ContainerRuntimeKind;
  readonly image: string;
  readonly containerName: string;
}> {
  const { runtime, image } = probeContainerEnvironment({
    ...(options.containerOptions?.runtime !== undefined ? { runtime: options.containerOptions.runtime } : {}),
    ...(options.containerOptions?.image !== undefined ? { image: options.containerOptions.image } : {}),
    ...(options.containerOptions?.probeExec !== undefined ? { probeExec: options.containerOptions.probeExec } : {}),
  });

  const { invocation, containerName } = buildContainerizedInvocation({
    adapter: options.adapter,
    spec: options.spec,
    runtime,
    image,
    bridge: options.bridge,
    ...(options.containerOptions !== undefined ? { containerOptions: options.containerOptions } : {}),
  });

  const cleanupContainer = options.containerOptions?.cleanupContainer ?? defaultCleanupContainer;
  let cleanedUpContainer = false;
  const forceStopContainer = () => {
    if (cleanedUpContainer) return;
    cleanedUpContainer = true;
    cleanupContainer(runtime, containerName);
  };

  const onSignal = () => {
    forceStopContainer();
  };
  process.once("SIGINT", onSignal);
  process.once("SIGTERM", onSignal);

  // Use a lightweight adapter proxy so `runExecutorAdapter` handles launcher timeout & cleanup uniformly.
  const containerAdapter: AgentExecutorAdapter = {
    id: options.adapter.id,
    displayName: `${options.adapter.displayName} (container)`,
    supportsHostFencing: options.adapter.supportsHostFencing,
    buildInvocation: () => invocation,
    parseOutcome: (raw) => options.adapter.parseOutcome(raw),
  };

  try {
    const result = await runExecutorAdapter(containerAdapter, options.spec, options.launcher);
    if (result.outcome.end === "timed_out") {
      forceStopContainer();
    }
    return {
      invocation: result.invocation,
      outcome: result.outcome,
      runtime,
      image,
      containerName,
    };
  } catch (err) {
    forceStopContainer();
    throw err;
  } finally {
    process.off("SIGINT", onSignal);
    process.off("SIGTERM", onSignal);
    for (const p of invocation.cleanupPaths) {
      rmSync(p, { recursive: true, force: true });
    }
  }
}
