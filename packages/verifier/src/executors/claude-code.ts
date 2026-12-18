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

import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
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
const SAFE_MODEL_SLUG = /^[A-Za-z0-9][A-Za-z0-9._:/-]{0,63}$/;

/** Sensitive host credentials always stripped even on unrestricted agent runs. */
const ALWAYS_STRIPPED_ENV = new Set([
  "GITHUB_TOKEN",
  "GH_TOKEN",
  "GITHUB_PAT",
  "AWS_SECRET_ACCESS_KEY",
  "AWS_SESSION_TOKEN",
]);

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
      if (v !== undefined && !ALWAYS_STRIPPED_ENV.has(k)) out[k] = v;
    }
  }
  for (const [k, v] of Object.entries(extra ?? {})) {
    if (!ALWAYS_STRIPPED_ENV.has(k)) out[k] = v;
  }
  return out;
}

export class ClaudeCodeAdapter implements AgentExecutorAdapter {
  readonly id = CLAUDE_CODE_ADAPTER_ID;
  readonly displayName = "Claude Code";
  readonly supportsHostFencing = true;

  buildInvocation(spec: AgentExecutionSpec): AgentInvocation {
    if (spec.restricted && spec.customCommand !== undefined && spec.customCommand.trim() !== "") {
      throw new Error(
        "Refusing --restricted with --agent-cmd on claude-code: a custom binary cannot guarantee Claude Code settings confinement (use --executor own-agent instead)",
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

    const tools = spec.sourceDir !== undefined ? [...SOURCE_TOOLS] : [];
    const allowedTools = [`mcp__${MCP_SERVER_NAME}`, ...tools];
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
      allowedTools.join(","),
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

    // Run restricted Claude Code in an empty private dir so untrusted repo `.claude/settings.json` hooks never execute.
    const isolatedWorkDir = fenced ? mkdtempSync(join(tmpdir(), "fieldstation-claude-cwd-")) : null;

    return {
      executorKind: this.id,
      command: spec.customCommand ?? "claude",
      args,
      env: filteredEnv(spec.env ?? process.env, spec.extraEnv, spec.restricted),
      ...(isolatedWorkDir !== null ? { cwd: isolatedWorkDir } : {}),
      confinement,
      fenced,
      ownAgent: false,
      mcpConfigPath,
      cleanupPaths: [runCfgDir, ...(isolatedWorkDir !== null ? [isolatedWorkDir] : [])],
    };
  }

  parseOutcome(output: RawProcessOutput): AgentOutcome {
    if (output.timedOut) {
      return { end: "timed_out", model: null, summary: "Claude Code run timed out", exitCode: output.exitCode };
    }
    let model: string | null = null;
    let summary: string | null = null;
    let isError = false;
    const trimmed = output.stdout.trim();
    if (trimmed !== "") {
      try {
        const parsed = JSON.parse(trimmed) as {
          model?: unknown;
          result?: unknown;
          is_error?: unknown;
          modelUsage?: Record<string, unknown>;
        };
        if (parsed.is_error === true) isError = true;
        const candidateModel =
          typeof parsed.model === "string" && parsed.model !== ""
            ? parsed.model
            : parsed.modelUsage && typeof parsed.modelUsage === "object"
              ? Object.keys(parsed.modelUsage)[0]
              : undefined;
        if (candidateModel !== undefined && SAFE_MODEL_SLUG.test(candidateModel)) {
          model = candidateModel;
        }
        if (typeof parsed.result === "string" && parsed.result.trim() !== "") {
          summary = parsed.result.trim().slice(0, 500);
        }
      } catch {
        summary = trimmed.slice(0, 500);
      }
    }
    return {
      end: output.exitCode === 0 && !isError ? "completed" : "failed",
      model,
      summary,
      exitCode: output.exitCode,
    };
  }
}
