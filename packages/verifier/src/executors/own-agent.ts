// Agent-agnostic `own-agent` / `mcp-stdio` executor adapter.
//
// Works with ANY MCP-capable coding agent (OpenCode or a user-supplied command
// via `--agent-cmd`), passing only the ephemeral Fieldstation MCP server config
// path and run ID — never target credentials.
//
// Honest provenance: because the user's own external agent is unconfined by
// Fieldstation, `fenced` is always `false`, `ownAgent` is `true`, and `confinement`
// is always `"none"` (so `guarantees.confined` is never overclaimed).

import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { MCP_SERVER_NAME } from "../mcp-server.ts";
import { isAlwaysStrippedEnvKey, summarizeStderr, validateExecutorRunId } from "./env-policy.ts";
import type {
  AgentExecutionSpec,
  AgentExecutorAdapter,
  AgentInvocation,
  AgentOutcome,
  RawProcessOutput,
} from "./types.ts";

export const OWN_AGENT_ADAPTER_ID = "own-agent" as const;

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
    const runId = validateExecutorRunId(spec.runId);
    mkdirSync(spec.configDir, { recursive: true, mode: 0o700 });
    const runCfgDir = mkdtempSync(join(spec.configDir, `${runId}-`));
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
      if (v !== undefined && !isAlwaysStrippedEnvKey(k)) env[k] = v;
    }
    for (const [k, v] of Object.entries(spec.extraEnv ?? {})) {
      if (!isAlwaysStrippedEnvKey(k)) env[k] = v;
    }
    env.FIELDSTATION_MCP_CONFIG = mcpConfigPath;
    env.FIELDSTATION_RUN_ID = spec.runId;
    env.FIELDSTATION_PROMPT = spec.prompt;

    return {
      executorKind: this.id,
      command: spec.customCommand.trim(),
      args: [...(spec.customArgs ?? [])],
      env,
      confinement: "none",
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
    const end = output.exitCode === 0 ? "completed" : "failed";
    const summary =
      output.stdout.trim() !== ""
        ? output.stdout.trim().slice(0, 500)
        : end === "failed"
          ? summarizeStderr(output.stderr)
          : null;
    return {
      end,
      model: null,
      summary,
      exitCode: output.exitCode,
    };
  }
}
