// Hardened Docker / Podman container confinement wrapper for `fst verify --container`.
//
// Security invariants:
// - Keeps Chromium, staging cookies, and OS Keychain 100% on the host.
// - Runs the agent inside an ephemeral `--rm` container with:
//     --cap-drop=ALL, --security-opt=no-new-privileges, --read-only,
//     bounded --tmpfs /tmp, --pids-limit, --memory, non-root --user,
//     and --userns=keep-id on Podman.
// - Never mounts host $HOME, ~/.ssh, OS keyrings, or docker/podman sockets.
// - On Linux Unix-socket mode, bind-mounts ONLY the 0o600 socket file (never
//   a writable host temp directory, preserving --read-only & noexec).
// - On macOS/VM host-loopback mode, connects via host.docker.internal /
//   host.containers.internal with a per-run 256-bit Bearer token.
// - Mounts `sourceDir` read-only (`:ro`) ONLY when explicitly provided.
// - Forwards ONLY the selected first-class adapter's model API env vars via
//   value-less `-e KEY` flags (never printing API keys on container CLI argv,
//   never forwarding GITHUB_TOKEN, GH_TOKEN, AWS_*, or staging credentials).
// - Forces `restricted: true` on first-class adapters inside containers and
//   refuses `--agent-cmd` override.
// - Fails closed if Docker/Podman or the target image is unavailable (zero
//   silent host fallback).
// - Emits `confinement: "container"` ONLY when a first-class adapter executes
//   inside the container; `own-agent` stays `ownAgent: true` and `confinement: "none"`
//   so `guarantees.confined` is never overclaimed.

import { execFileSync } from "node:child_process";
import { readFileSync, rmSync } from "node:fs";
import { dirname, isAbsolute, relative, resolve } from "node:path";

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

function readDefaultContainerImage(): string {
  try {
    const pkg = JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8")) as {
      version?: unknown;
    };
    if (typeof pkg.version === "string" && /^\d+\.\d+\.\d+/.test(pkg.version)) {
      return `fieldstation/verifier-agent:v${pkg.version}`;
    }
  } catch {
    // Fall back below.
  }
  return "fieldstation/verifier-agent:v0.4.0";
}

export const DEFAULT_CONTAINER_IMAGE: string = readDefaultContainerImage();

const SAFE_IMAGE_REF = /^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,255}$/;
const SAFE_RUN_ID = /[^A-Za-z0-9_.-]/g;
const STRICT_NON_ROOT_USER = /^[1-9][0-9]*:[1-9][0-9]*$/;
const SAFE_SOCKET_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;

const CONTAINER_CFG_MOUNT = "/run/fieldstation/cfg";
const CONTAINER_SOCK_MOUNT = "/run/fieldstation/sock";
const CONTAINER_WORK_DIR = "/work";
const CONTAINER_MCP_CMD = "fst";
const CONTAINER_MCP_ARGS = ["mcp"] as const;

/** API-only env vars forwarded into containers (excluding host-path config vars). */
const CONTAINER_API_ENV_KEYS: Readonly<Record<string, readonly string[]>> = {
  "claude-code": ["ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL", "CLAUDE_CODE_OAUTH_TOKEN"],
  codex: ["OPENAI_API_KEY", "OPENAI_BASE_URL", "CODEX_API_KEY"],
  "gemini-cli": ["GEMINI_API_KEY", "GOOGLE_API_KEY"],
};

/** Build arg name in docker/verifier-agent.Dockerfile per first-class executor. */
const ADAPTER_DOCKER_BUILD_ARG: Readonly<Record<string, string>> = {
  "claude-code": "INSTALL_CLAUDE=true",
  codex: "INSTALL_CODEX=true",
  "gemini-cli": "INSTALL_GEMINI=true",
};

/** Host CLI env keys needed by `docker` / `podman` itself (NEVER passed into container unless `-e`-listed). */
const HOST_CLIENT_ENV_KEYS: readonly string[] = [
  "PATH",
  "HOME",
  "USER",
  "DOCKER_HOST",
  "DOCKER_CONFIG",
  "DOCKER_CONTEXT",
  "DOCKER_CERT_PATH",
  "DOCKER_TLS_VERIFY",
  "CONTAINER_HOST",
  "XDG_RUNTIME_DIR",
  "XDG_CONFIG_HOME",
  "XDG_DATA_HOME",
];

export interface ContainerExecResult {
  readonly status: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly errorCode?: string;
}

export type ContainerProbeExec = (
  command: string,
  args: readonly string[],
  options?: { readonly env?: Readonly<Record<string, string | undefined>> },
) => ContainerExecResult;

export type ContainerCleanupFn = (
  runtime: ContainerRuntimeKind,
  containerName: string,
  options?: { readonly env?: Readonly<Record<string, string | undefined>> },
) => void;

export interface ContainerOptions {
  readonly runtime?: ContainerRuntimeKind;
  readonly image?: string;
  readonly executorId?: string;
  readonly sourceDir?: string;
  readonly pidsLimit?: number;
  readonly tmpfsSizeMb?: number;
  readonly memoryMb?: number;
  readonly containerUser?: string;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly resolvedEnvironment?: { readonly runtime: ContainerRuntimeKind; readonly image: string };
  readonly probeExec?: ContainerProbeExec;
  readonly cleanupContainer?: ContainerCleanupFn;
}

export type ContainerBridgeInfo =
  | {
      readonly kind: "unix-socket";
      readonly socketPath: string;
      readonly socketName: string;
      readonly token: string;
    }
  | {
      readonly kind: "host-loopback";
      readonly port: number;
      readonly token: string;
    };

export class ContainerUnavailableError extends Error {
  readonly hint: string;
  constructor(message: string, hint: string) {
    super(message);
    this.name = "ContainerUnavailableError";
    this.hint = hint;
  }
}

export class ContainerInterruptedError extends Error {
  readonly signal: NodeJS.Signals;
  constructor(signal: NodeJS.Signals) {
    super(`Containerized verification aborted by ${signal}`);
    this.name = "ContainerInterruptedError";
    this.signal = signal;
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

function assertMountPathSafe(hostPath: string, label: string): string {
  const withoutDrive =
    process.platform === "win32" && /^[A-Za-z]:[\\/]/.test(hostPath) ? hostPath.slice(2) : hostPath;
  if (hostPath === "" || withoutDrive.includes(":") || hostPath.includes("\0")) {
    throw new Error(`Refusing unsafe host mount path for ${label} (contains ':' or NUL)`);
  }
  return hostPath;
}

function defaultProbeExec(
  command: string,
  args: readonly string[],
  options?: { readonly env?: Readonly<Record<string, string | undefined>> },
): ContainerExecResult {
  try {
    const stdout = execFileSync(command, [...args], {
      encoding: "utf8",
      env: options?.env ?? process.env,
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

function defaultCleanupContainer(
  runtime: ContainerRuntimeKind,
  containerName: string,
  options?: { readonly env?: Readonly<Record<string, string | undefined>> },
): void {
  try {
    execFileSync(runtime, ["rm", "-f", containerName], {
      env: options?.env ?? process.env,
      stdio: ["ignore", "ignore", "ignore"],
      timeout: 5_000,
    });
  } catch {
    // Container may already have exited and been removed via --rm.
  }
}

function resolveNonRootUser(explicit?: string): string {
  if (explicit !== undefined) {
    const trimmed = explicit.trim();
    if (!STRICT_NON_ROOT_USER.test(trimmed)) {
      throw new Error(
        `Container confinement requires a numeric non-root UID:GID (e.g. "1000:1000"); refused ${JSON.stringify(explicit)}`,
      );
    }
    return trimmed;
  }
  const uid = typeof process.getuid === "function" ? process.getuid() : 1000;
  const gid = typeof process.getgid === "function" ? process.getgid() : 1000;
  if (uid <= 0 || gid <= 0) {
    return "65532:65532";
  }
  return `${uid}:${gid}`;
}

/**
 * Verifies container runtime availability and target image presence.
 * Uses plain `<runtime> info` so both Docker and Podman are probed accurately.
 * Fails closed with an actionable error pointing to `fst doctor` — never falls
 * back silently to host execution.
 */
export function probeContainerEnvironment(options: {
  readonly runtime?: ContainerRuntimeKind;
  readonly image?: string;
  readonly executorId?: string;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly probeExec?: ContainerProbeExec;
}): { readonly runtime: ContainerRuntimeKind; readonly image: string } {
  const exec = options.probeExec ?? defaultProbeExec;
  const image = validateContainerImageRef(options.image ?? DEFAULT_CONTAINER_IMAGE);
  const candidates: readonly ContainerRuntimeKind[] =
    options.runtime !== undefined ? [options.runtime] : CONTAINER_RUNTIMES;
  const execOpts = options.env !== undefined ? { env: options.env } : undefined;

  let resolvedRuntime: ContainerRuntimeKind | null = null;
  let lastFailure = "";

  for (const candidate of candidates) {
    const ver = exec(candidate, ["--version"], execOpts);
    if (ver.errorCode === "ENOENT" || ver.status !== 0) {
      lastFailure = `${candidate} binary not found`;
      continue;
    }
    const info = exec(candidate, ["info"], execOpts);
    if (info.errorCode !== undefined || info.status !== 0) {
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

  const inspect = exec(resolvedRuntime, ["image", "inspect", image], execOpts);
  if (inspect.status !== 0) {
    const buildArg = ADAPTER_DOCKER_BUILD_ARG[options.executorId ?? "claude-code"] ?? "INSTALL_CLAUDE=true";
    throw new ContainerUnavailableError(
      `Container image ${image} is not available in ${resolvedRuntime}; refusing silent host fallback.`,
      `Build the reference image with \`${resolvedRuntime} build -f docker/verifier-agent.Dockerfile --build-arg ${buildArg} -t ${image} .\` or pass --container-image <ref>, then run \`fst doctor\`.`,
    );
  }

  return { runtime: resolvedRuntime, image };
}

function rewriteHostConfigPath(value: string, hostCfgDir: string): string {
  if (!isAbsolute(value)) return value;
  const rel = relative(hostCfgDir, value);
  if (rel === "") return CONTAINER_CFG_MOUNT;
  if (!rel.startsWith("..") && !rel.startsWith("/")) {
    return `${CONTAINER_CFG_MOUNT}/${rel.replace(/\\/g, "/")}`;
  }
  return value;
}

/**
 * Wraps an adapter's `AgentInvocation` into a hardened Docker/Podman `run`
 * invocation connected to the host's authenticated MCP bridge.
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

  // Validate containerUser, image, and mount paths BEFORE creating any ephemeral files on disk.
  const containerUser = resolveNonRootUser(containerOptions?.containerUser);
  const validatedImage = validateContainerImageRef(image);
  const resolvedSourceDir =
    containerOptions?.sourceDir !== undefined
      ? assertMountPathSafe(resolve(containerOptions.sourceDir), "sourceDir")
      : undefined;

  let containerBridgeUrl: string;
  let socketMountArg: string | null = null;
  if (bridge.kind === "unix-socket") {
    if (!SAFE_SOCKET_NAME.test(bridge.socketName)) {
      throw new Error(`Invalid container socket name ${JSON.stringify(bridge.socketName)}`);
    }
    const safeSocketPath = assertMountPathSafe(resolve(bridge.socketPath), "MCP Unix socket");
    containerBridgeUrl = `unix://${CONTAINER_SOCK_MOUNT}/${bridge.socketName}`;
    // Mount ONLY the socket file itself (never a writable host parent directory).
    socketMountArg = `${safeSocketPath}:${CONTAINER_SOCK_MOUNT}/${bridge.socketName}:rw`;
  } else {
    if (!Number.isInteger(bridge.port) || bridge.port <= 0 || bridge.port > 65535) {
      throw new Error(`Invalid host-loopback MCP bridge port: ${String(bridge.port)}`);
    }
    const hostGateway = runtime === "podman" ? "host.containers.internal" : "host.docker.internal";
    containerBridgeUrl = `http://${hostGateway}:${bridge.port}/mcp`;
  }

  // First-class adapters are always invoked with restricted: true inside containers so MCP/tool fences stay active.
  const innerSpec: AgentExecutionSpec = {
    ...spec,
    restricted: adapter.supportsHostFencing ? true : spec.restricted,
    mcpServerCommand: CONTAINER_MCP_CMD,
    mcpServerArgs: [...CONTAINER_MCP_ARGS],
    mcpServerEnv: {
      FIELDSTATION_MCP_URL: containerBridgeUrl,
      FIELDSTATION_MCP_TOKEN: bridge.token,
    },
    container: true,
    ...(resolvedSourceDir !== undefined ? { sourceDir: CONTAINER_WORK_DIR } : {}),
  };

  const inner = adapter.buildInvocation(innerSpec);
  const hostCfgDir = inner.cleanupPaths[0] ?? dirname(inner.mcpConfigPath);
  try {
    assertMountPathSafe(hostCfgDir, "ephemeral MCP config directory");
  } catch (err) {
    for (const p of inner.cleanupPaths) rmSync(p, { recursive: true, force: true });
    throw err;
  }

  const containerCfgPath = rewriteHostConfigPath(inner.mcpConfigPath, hostCfgDir);
  const safeId = spec.runId.replace(SAFE_RUN_ID, "-").slice(0, 48) || "run";
  const containerName = `fst-verify-${safeId}`;

  const pidsLimit = containerOptions?.pidsLimit ?? 256;
  const tmpfsSizeMb = containerOptions?.tmpfsSizeMb ?? 128;
  const memoryMb = containerOptions?.memoryMb ?? 2048;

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
  ];

  if (runtime === "podman") {
    dockerArgs.push("--userns=keep-id");
  }

  if (socketMountArg !== null) {
    dockerArgs.push("-v", socketMountArg);
  } else if (runtime === "docker") {
    dockerArgs.push("--add-host=host.docker.internal:host-gateway");
  }

  if (resolvedSourceDir !== undefined) {
    dockerArgs.push("-v", `${resolvedSourceDir}:${CONTAINER_WORK_DIR}:ro`);
  } else {
    dockerArgs.push("--tmpfs=/work:ro,size=1m");
  }

  // Host env for the `docker`/`podman` CLI binary itself (NOT injected into the container unless `-e`-listed).
  const hostEnv = spec.env ?? process.env;
  const childEnv: Record<string, string> = {};
  for (const key of HOST_CLIENT_ENV_KEYS) {
    const val = hostEnv[key];
    if (val !== undefined) childEnv[key] = val;
  }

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

  // Rewrite only absolute host config paths in inner adapter args to the read-only container mount path.
  const rewrittenInnerArgs = inner.args.map((arg) => rewriteHostConfigPath(arg, hostCfgDir));

  dockerArgs.push(validatedImage, inner.command, ...rewrittenInnerArgs);

  // Honest provenance (Hard Invariant #4): emit confinement: "container" ONLY for first-class adapters with no customCommand.
  // `own-agent` stays `ownAgent: true` and `confinement: "none"` so `guarantees.confined` is never overclaimed.
  const isFirstClass = !inner.ownAgent && adapter.supportsHostFencing && !spec.customCommand;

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
  const probeEnv = options.containerOptions?.env ?? options.spec.env;
  const { runtime, image } =
    options.containerOptions?.resolvedEnvironment ??
    probeContainerEnvironment({
      ...(options.containerOptions?.runtime !== undefined ? { runtime: options.containerOptions.runtime } : {}),
      ...(options.containerOptions?.image !== undefined ? { image: options.containerOptions.image } : {}),
      executorId: options.adapter.id,
      ...(probeEnv !== undefined ? { env: probeEnv } : {}),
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
    cleanupContainer(runtime, containerName, probeEnv !== undefined ? { env: probeEnv } : undefined);
  };

  let interruptedSignal: NodeJS.Signals | null = null;
  const onSigint = () => {
    interruptedSignal = "SIGINT";
    forceStopContainer();
  };
  const onSigterm = () => {
    interruptedSignal = "SIGTERM";
    forceStopContainer();
  };
  process.once("SIGINT", onSigint);
  process.once("SIGTERM", onSigterm);

  const containerAdapter: AgentExecutorAdapter = {
    id: options.adapter.id,
    displayName: `${options.adapter.displayName} (container)`,
    supportsHostFencing: options.adapter.supportsHostFencing,
    buildInvocation: () => invocation,
    parseOutcome: (raw) => options.adapter.parseOutcome(raw),
  };

  try {
    const result = await runExecutorAdapter(containerAdapter, options.spec, options.launcher);
    if (interruptedSignal !== null) {
      throw new ContainerInterruptedError(interruptedSignal);
    }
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
    process.off("SIGINT", onSigint);
    process.off("SIGTERM", onSigterm);
    for (const p of invocation.cleanupPaths) {
      rmSync(p, { recursive: true, force: true });
    }
  }
}
