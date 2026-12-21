// Agent-agnostic executor adapter contract.
//
// The credential-blind browser harness and Fieldstation MCP server know nothing
// about any specific LLM CLI. Adding first-class restricted adapters for Codex,
// Gemini CLI, OpenCode, etc. requires only implementing `AgentExecutorAdapter`
// and registering it in `ExecutorRegistry`.

import type { ConfinementKind, ExecutorKind } from "@fieldstationsh/core";

export interface AgentExecutionSpec {
  readonly runId: string;
  readonly prompt: string;
  readonly mcpServerCommand: string;
  readonly mcpServerArgs: readonly string[];
  /** Optional env vars injected ONLY into the MCP server entry (e.g. loopback bridge URL/token). */
  readonly mcpServerEnv?: Readonly<Record<string, string>>;
  readonly configDir: string;
  readonly workDir: string;
  readonly restricted: boolean;
  readonly container?: boolean;
  readonly model?: string;
  readonly sourceDir?: string;
  readonly customCommand?: string;
  readonly customArgs?: readonly string[];
  readonly timeoutMs?: number;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly extraEnv?: Readonly<Record<string, string>>;
}

export interface AgentInvocation {
  readonly executorKind: ExecutorKind;
  readonly command: string;
  readonly args: readonly string[];
  readonly env: Readonly<Record<string, string>>;
  /** Optional isolated working directory overriding `spec.workDir` (e.g. fenced runs). */
  readonly cwd?: string;
  readonly confinement: ConfinementKind;
  readonly fenced: boolean;
  readonly ownAgent: boolean;
  readonly mcpConfigPath: string;
  readonly cleanupPaths: readonly string[];
}

export interface RawProcessOutput {
  readonly exitCode: number | null;
  readonly stdout: string;
  readonly stderr: string;
  readonly timedOut: boolean;
}

export interface AgentOutcome {
  readonly end: "completed" | "failed" | "timed_out";
  readonly model: string | null;
  readonly summary: string | null;
  readonly exitCode: number | null;
}

export interface AgentExecutorAdapter {
  readonly id: ExecutorKind;
  readonly displayName: string;
  readonly supportsHostFencing: boolean;
  buildInvocation(spec: AgentExecutionSpec): AgentInvocation;
  parseOutcome(output: RawProcessOutput): AgentOutcome;
}
