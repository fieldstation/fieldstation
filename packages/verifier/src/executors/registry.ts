// Pluggable executor adapter registry and process runner.

import { spawn } from "node:child_process";
import { rmSync } from "node:fs";

import { ClaudeCodeAdapter } from "./claude-code.ts";
import { CodexAdapter } from "./codex.ts";
import { GeminiCliAdapter } from "./gemini-cli.ts";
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

/** Registry of agent executor adapters (ships with `claude-code`, `codex`, `gemini-cli`, and `own-agent`). */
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
  return new ExecutorRegistry([
    new ClaudeCodeAdapter(),
    new CodexAdapter(),
    new GeminiCliAdapter(),
    new OwnAgentAdapter(),
  ]);
}

const MAX_CAPTURED_OUTPUT = 4 * 1024 * 1024;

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
    let settled = false;
    let killTimer: NodeJS.Timeout | undefined;

    const finish = (out: RawProcessOutput) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (killTimer !== undefined) clearTimeout(killTimer);
      resolve(out);
    };

    const timer = setTimeout(() => {
      timedOut = true;
      try {
        child.kill("SIGTERM");
      } catch {
        // ignore
      }
      killTimer = setTimeout(() => {
        try {
          child.kill("SIGKILL");
        } catch {
          // ignore
        }
        finish({ exitCode: null, stdout, stderr, timedOut: true });
      }, 3_000);
    }, options.timeoutMs);

    child.stdout.setEncoding("utf8").on("data", (d: string) => {
      if (stdout.length < MAX_CAPTURED_OUTPUT) {
        stdout += d.slice(0, MAX_CAPTURED_OUTPUT - stdout.length);
      }
    });
    child.stderr.setEncoding("utf8").on("data", (d: string) => {
      if (stderr.length < MAX_CAPTURED_OUTPUT) {
        stderr += d.slice(0, MAX_CAPTURED_OUTPUT - stderr.length);
      }
    });
    child.on("error", (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (killTimer !== undefined) clearTimeout(killTimer);
      reject(err);
    });
    child.on("close", (code) => {
      finish({ exitCode: code, stdout, stderr, timedOut });
    });
  });
}

/**
 * Builds an invocation from `adapter`, runs it with `launcher`, guarantees recursive
 * cleanup of ephemeral MCP config directories, and returns the parsed outcome.
 */
export async function runExecutorAdapter(
  adapter: AgentExecutorAdapter,
  spec: AgentExecutionSpec,
  launcher: ProcessLauncher = defaultProcessLauncher,
): Promise<{ readonly invocation: AgentInvocation; readonly outcome: AgentOutcome }> {
  const invocation = adapter.buildInvocation(spec);
  try {
    const raw = await launcher(invocation, {
      cwd: invocation.cwd ?? spec.workDir,
      timeoutMs: spec.timeoutMs ?? 600_000,
    });
    const outcome = adapter.parseOutcome(raw);
    return { invocation, outcome };
  } finally {
    for (const p of invocation.cleanupPaths) {
      rmSync(p, { recursive: true, force: true });
    }
  }
}
