// Pluggable executor adapter registry and process runner.

import { spawn } from "node:child_process";
import { rmSync } from "node:fs";

import { ClaudeCodeAdapter } from "./claude-code.ts";
import { OwnAgentAdapter } from "./own-agent.ts";
import type {
  AgentExecutionSpec,
  AgentExecutorAdapter,
  AgentInvocation,
  AgentOutcome,
  RawProcessOutput,
} from "./types.ts";

export type ProcessLauncher = (
  invocation: AgentInvocation,
  options: { readonly cwd: string; readonly timeoutMs: number },
) => Promise<RawProcessOutput>;

/** Registry of agent executor adapters (ships with `claude-code` and `own-agent`). */
export class ExecutorRegistry {
  readonly #adapters = new Map<string, AgentExecutorAdapter>();

  constructor(initial: readonly AgentExecutorAdapter[] = []) {
    for (const adapter of initial) {
      this.register(adapter);
    }
  }

  register(adapter: AgentExecutorAdapter): void {
    this.#adapters.set(adapter.id, adapter);
  }

  get(id: string): AgentExecutorAdapter | undefined {
    return this.#adapters.get(id);
  }

  has(id: string): boolean {
    return this.#adapters.has(id);
  }

  list(): readonly AgentExecutorAdapter[] {
    return [...this.#adapters.values()];
  }
}

export function createDefaultExecutorRegistry(): ExecutorRegistry {
  return new ExecutorRegistry([new ClaudeCodeAdapter(), new OwnAgentAdapter()]);
}

function defaultProcessLauncher(
  invocation: AgentInvocation,
  options: { readonly cwd: string; readonly timeoutMs: number },
): Promise<RawProcessOutput> {
  return new Promise((resolve, reject) => {
    const child = spawn(invocation.command, [...invocation.args], {
      cwd: options.cwd,
      env: invocation.env,
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      try {
        child.kill("SIGTERM");
      } catch {
        // ignore
      }
    }, options.timeoutMs);

    child.stdout.setEncoding("utf8").on("data", (d: string) => (stdout += d));
    child.stderr.setEncoding("utf8").on("data", (d: string) => (stderr += d));
    child.on("error", (err) => {
      clearTimeout(timer);
      reject(err);
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ exitCode: code, stdout, stderr, timedOut });
    });
  });
}

/**
 * Builds an invocation from `adapter`, runs it with `launcher`, guarantees cleanup
 * of ephemeral MCP config files, and returns the parsed outcome alongside invocation metadata.
 */
export async function runExecutorAdapter(
  adapter: AgentExecutorAdapter,
  spec: AgentExecutionSpec,
  launcher: ProcessLauncher = defaultProcessLauncher,
): Promise<{ readonly invocation: AgentInvocation; readonly outcome: AgentOutcome }> {
  const invocation = adapter.buildInvocation(spec);
  try {
    const raw = await launcher(invocation, {
      cwd: spec.workDir,
      timeoutMs: spec.timeoutMs ?? 600_000,
    });
    const outcome = adapter.parseOutcome(raw);
    return { invocation, outcome };
  } finally {
    for (const p of invocation.cleanupPaths) {
      rmSync(p, { force: true });
    }
  }
}
