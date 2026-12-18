// Agent-agnostic `own-agent` / `mcp-stdio` executor adapter.
//
// Works with ANY MCP-capable coding agent (Codex, Gemini CLI, OpenCode, or a
// user-supplied command via `--agent-cmd`), passing only the ephemeral Fieldstation
// MCP server config path and run ID — never target credentials.
//
// Honest provenance: because the user's own external agent is unconfined by
// Fieldstation, `fenced` is always `false`, `ownAgent` is `true`, and `confinement`
// is `"container"` only when externally containerized, otherwise `"none"`.

import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { MCP_SERVER_NAME } from "../mcp-server.ts";
import type {
  AgentExecutionSpec,
  AgentExecutorAdapter,
  AgentInvocation,
  AgentOutcome,
  RawProcessOutput,
} from "./types.ts";

export const OWN_AGENT_ADAPTER_ID = "own-agent" as const;

const STRIPPED_SENSITIVE_ENV = new Set([
  "GITHUB_TOKEN",
  "GH_TOKEN",
  "GITHUB_PAT",
  "AWS_SECRET_ACCESS_KEY",
  "AWS_SESSION_TOKEN",
]);

export class OwnAgentAdapter implements AgentExecutorAdapter {
  readonly id = OWN_AGENT_ADAPTER_ID;
  readonly displayName = "Own Agent (MCP stdio)";
  readonly supportsHostFencing = false;

  buildInvocation(spec: AgentExecutionSpec): AgentInvocation {
    if (!spec.customCommand || spec.customCommand.trim() === "") {
      throw new Error(
        "The own-agent executor requires a command (--agent-cmd <binary>) or an external MCP client",
      );
    }
    mkdirSync(spec.configDir, { recursive: true, mode: 0o700 });
    const runCfgDir = mkdtempSync(join(spec.configDir, `${spec.runId}-`));
    const mcpConfigPath = join(runCfgDir, "mcp.json");
    writeFileSync(
      mcpConfigPath,
      JSON.stringify(
        {
          mcpServers: {
            [MCP_SERVER_NAME]: {
              command: spec.mcpServerCommand,
              args: [...spec.mcpServerArgs],
              ...(spec.mcpServerEnv !== undefined ? { env: { ...spec.mcpServerEnv } } : {}),
            },
          },
        },
        null,
        2,
      ),
      { mode: 0o600 },
    );

    const env: Record<string, string> = {};
    for (const [k, v] of Object.entries(spec.env ?? process.env)) {
      if (v !== undefined && !STRIPPED_SENSITIVE_ENV.has(k)) env[k] = v;
    }
    for (const [k, v] of Object.entries(spec.extraEnv ?? {})) {
      if (!STRIPPED_SENSITIVE_ENV.has(k)) env[k] = v;
    }
    env.FIELDSTATION_MCP_CONFIG = mcpConfigPath;
    env.FIELDSTATION_RUN_ID = spec.runId;
    env.FIELDSTATION_PROMPT = spec.prompt;

    return {
      executorKind: this.id,
      command: spec.customCommand.trim(),
      args: [...(spec.customArgs ?? [])],
      env,
      confinement: spec.container === true ? "container" : "none",
      fenced: false,
      ownAgent: true,
      mcpConfigPath,
      cleanupPaths: [runCfgDir],
    };
  }

  parseOutcome(output: RawProcessOutput): AgentOutcome {
    if (output.timedOut) {
      return { end: "timed_out", model: null, summary: "Agent run timed out", exitCode: output.exitCode };
    }
    const summary = output.stdout.trim() !== "" ? output.stdout.trim().slice(0, 500) : null;
    return {
      end: output.exitCode === 0 ? "completed" : "failed",
      model: null,
      summary,
      exitCode: output.exitCode,
    };
  }
}
