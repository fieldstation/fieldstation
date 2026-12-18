// Claude Code executor adapter with `--restricted` / `--strict-mcp-config` fencing.
//
// Security invariants:
// - Writes an ephemeral `0o600` MCP config exposing ONLY Fieldstation's MCP server.
// - When `restricted: true`, locks Claude Code to `--strict-mcp-config`, `--tools ""`
//   (or read-only `Read,Grep,Glob` if `sourceDir` is explicitly passed), `--no-chrome`,
//   `--disable-slash-commands`, `--permission-mode dontAsk`, `--allowedTools mcp__fieldstation`,
//   and `--restricted` (on host), while scrubbing unrelated env vars (e.g. `GITHUB_TOKEN`).
// - When `restricted: false`, honestly reports `confinement: "none"` and `fenced: false`
//   so `guarantees.passwords_hidden_count` stays 0.

import { mkdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";

import { MCP_SERVER_NAME } from "../mcp-server.ts";
import type {
  AgentExecutionSpec,
  AgentExecutorAdapter,
  AgentInvocation,
  AgentOutcome,
  RawProcessOutput,
} from "./types.ts";

export const CLAUDE_CODE_ADAPTER_ID = "claude-code" as const;

const SOURCE_TOOLS = ["Read", "Grep", "Glob"] as const;

/** Safe baseline host env vars forwarded to a fenced agent (never GITHUB_TOKEN / AWS_* / secrets). */
const SAFE_ENV_ALLOWLIST: readonly string[] = [
  "PATH",
  "HOME",
  "USER",
  "LOGNAME",
  "SHELL",
  "TMPDIR",
  "LANG",
  "LC_ALL",
  "XDG_CONFIG_HOME",
  "XDG_DATA_HOME",
  "XDG_CACHE_HOME",
  "XDG_RUNTIME_DIR",
  "ANTHROPIC_API_KEY",
  "ANTHROPIC_BASE_URL",
  "CLAUDE_CONFIG_DIR",
];

function filteredEnv(
  source: Readonly<Record<string, string | undefined>>,
  extra: Readonly<Record<string, string>> | undefined,
  restricted: boolean,
): Record<string, string> {
  const out: Record<string, string> = {};
  if (restricted) {
    for (const k of SAFE_ENV_ALLOWLIST) {
      const v = source[k];
      if (v !== undefined) out[k] = v;
    }
  } else {
    for (const [k, v] of Object.entries(source)) {
      if (v !== undefined) out[k] = v;
    }
  }
  for (const [k, v] of Object.entries(extra ?? {})) {
    out[k] = v;
  }
  return out;
}

export class ClaudeCodeAdapter implements AgentExecutorAdapter {
  readonly id = CLAUDE_CODE_ADAPTER_ID;
  readonly displayName = "Claude Code";
  readonly supportsHostFencing = true;

  buildInvocation(spec: AgentExecutionSpec): AgentInvocation {
    mkdirSync(spec.configDir, { recursive: true, mode: 0o700 });
    const mcpConfigPath = join(spec.configDir, `${spec.runId}.mcp.json`);
    writeFileSync(
      mcpConfigPath,
      JSON.stringify(
        {
          mcpServers: {
            [MCP_SERVER_NAME]: {
              command: spec.mcpServerCommand,
              args: [...spec.mcpServerArgs],
            },
          },
        },
        null,
        2,
      ),
      { mode: 0o600 },
    );

    const tools = spec.sourceDir !== undefined ? [...SOURCE_TOOLS] : [];
    const args: string[] = [
      "-p",
      spec.prompt,
      "--output-format",
      "json",
      "--mcp-config",
      mcpConfigPath,
      "--no-chrome",
      "--permission-mode",
      "dontAsk",
      "--allowedTools",
      `mcp__${MCP_SERVER_NAME}`,
    ];

    if (spec.restricted) {
      args.push(
        "--strict-mcp-config",
        "--tools",
        tools.join(","),
        "--disable-slash-commands",
      );
      if (spec.sourceDir !== undefined) {
        args.push("--add-dir", spec.sourceDir);
      }
      if (!spec.container) {
        args.push("--restricted");
      }
    }

    if (spec.model !== undefined && spec.model.trim() !== "") {
      args.push("--model", spec.model.trim());
    }

    const confined = spec.container === true;
    const fenced = !confined && spec.restricted;
    const confinement = confined ? "container" : fenced ? "agent-settings" : "none";

    return {
      executorKind: this.id,
      command: spec.customCommand ?? "claude",
      args,
      env: filteredEnv(spec.env ?? process.env, spec.extraEnv, spec.restricted),
      confinement,
      fenced,
      ownAgent: false,
      mcpConfigPath,
      cleanupPaths: [mcpConfigPath],
    };
  }

  parseOutcome(output: RawProcessOutput): AgentOutcome {
    if (output.timedOut) {
      return { end: "timed_out", model: null, summary: "Claude Code run timed out", exitCode: output.exitCode };
    }
    let model: string | null = null;
    let summary: string | null = null;
    const trimmed = output.stdout.trim();
    if (trimmed !== "") {
      try {
        const parsed = JSON.parse(trimmed) as {
          model?: unknown;
          result?: unknown;
          modelUsage?: Record<string, unknown>;
        };
        if (typeof parsed.model === "string" && parsed.model !== "") {
          model = parsed.model;
        } else if (parsed.modelUsage && typeof parsed.modelUsage === "object") {
          const first = Object.keys(parsed.modelUsage)[0];
          if (first) model = first;
        }
        if (typeof parsed.result === "string" && parsed.result.trim() !== "") {
          summary = parsed.result.trim().slice(0, 500);
        }
      } catch {
        summary = trimmed.slice(0, 500);
      }
    }
    return {
      end: output.exitCode === 0 ? "completed" : "failed",
      model,
      summary,
      exitCode: output.exitCode,
    };
  }
}
