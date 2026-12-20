// Google Gemini CLI executor adapter (`gemini-cli`) with `--restricted` host fencing.
//
// Security invariants:
// - Writes an ephemeral `0o600` `.gemini/settings.json` registering ONLY Fieldstation's
//   stdio MCP server and passes `--allowed-mcp-server-names fieldstation`.
// - When `restricted: true`, enforces `--sandbox`, empty isolated `cwd`, allowlisted
//   environment (`GEMINI_API_KEY`, `GOOGLE_API_KEY`, baseline POSIX vars — always
//   stripping `GITHUB_TOKEN`, `GH_TOKEN`, `GITHUB_PAT`, `AWS_*`), and refuses `--agent-cmd`.
// - When `restricted: false` and not containerized, reports `confinement: "none"`
//   and `fenced: false` so `guarantees.passwords_hidden_count` stays 0.

import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { MCP_SERVER_NAME } from "../mcp-server.ts";
import {
  EXECUTOR_API_ENV_ALLOWLIST,
  SAFE_MODEL_SLUG,
  filterExecutorEnv,
  summarizeStderr,
  validateExecutorRunId,
} from "./env-policy.ts";
import type {
  AgentExecutionSpec,
  AgentExecutorAdapter,
  AgentInvocation,
  AgentOutcome,
  RawProcessOutput,
} from "./types.ts";

export const GEMINI_CLI_ADAPTER_ID = "gemini-cli" as const;

const RESTRICTED_EXCLUDED_BUILTIN_TOOLS = [
  "run_shell_command",
  "write_file",
  "replace",
  "web_fetch",
  "google_web_search",
] as const;

function buildGeminiSettingsJson(spec: AgentExecutionSpec): string {
  const restrictTools = spec.restricted || spec.container === true;
  return JSON.stringify(
    {
      mcpServers: {
        [MCP_SERVER_NAME]: {
          command: spec.mcpServerCommand,
          args: [...spec.mcpServerArgs],
          trust: true,
          ...(spec.mcpServerEnv !== undefined ? { env: { ...spec.mcpServerEnv } } : {}),
        },
      },
      mcp: {
        allowed: [MCP_SERVER_NAME],
      },
      ...(restrictTools ? { tools: { exclude: [...RESTRICTED_EXCLUDED_BUILTIN_TOOLS] } } : {}),
    },
    null,
    2,
  );
}

export class GeminiCliAdapter implements AgentExecutorAdapter {
  readonly id = GEMINI_CLI_ADAPTER_ID;
  readonly displayName = "Gemini CLI";
  readonly supportsHostFencing = true;

  buildInvocation(spec: AgentExecutionSpec): AgentInvocation {
    if ((spec.restricted || spec.container === true) && spec.customCommand !== undefined && spec.customCommand.trim() !== "") {
      const modeFlag = spec.restricted ? "--restricted" : "--container";
      throw new Error(
        `Refusing ${modeFlag} with --agent-cmd on gemini-cli: a custom binary cannot guarantee Gemini CLI confinement (use --executor own-agent instead)`,
      );
    }

    const runId = validateExecutorRunId(spec.runId);
    mkdirSync(spec.configDir, { recursive: true, mode: 0o700 });
    const runCfgDir = mkdtempSync(join(spec.configDir, `${runId}-`));
    const geminiDir = join(runCfgDir, ".gemini");
    mkdirSync(geminiDir, { recursive: true, mode: 0o700 });
    const settingsPath = join(geminiDir, "settings.json");
    const settingsContent = buildGeminiSettingsJson(spec);
    writeFileSync(settingsPath, settingsContent, { mode: 0o600 });

    const args: string[] = [
      "-p",
      spec.prompt,
      "--output-format",
      "json",
      "--allowed-mcp-server-names",
      MCP_SERVER_NAME,
    ];
    if (spec.restricted && !spec.container) {
      args.push("--sandbox");
    }
    if (spec.sourceDir !== undefined) {
      args.push("--include-directories", spec.sourceDir);
    }
    if (spec.model !== undefined && spec.model.trim() !== "") {
      args.push("-m", spec.model.trim());
    }

    const confined = spec.container === true;
    const fenced = !confined && spec.restricted;
    const confinement = confined ? "container" : fenced ? "agent-settings" : "none";

    // Run host-fenced Gemini CLI in an empty private dir with its own 0o600 `.gemini/settings.json`.
    const isolatedWorkDir = fenced ? mkdtempSync(join(tmpdir(), "fieldstation-gemini-cwd-")) : null;
    if (isolatedWorkDir !== null) {
      const cwdGeminiDir = join(isolatedWorkDir, ".gemini");
      mkdirSync(cwdGeminiDir, { recursive: true, mode: 0o700 });
      writeFileSync(join(cwdGeminiDir, "settings.json"), settingsContent, { mode: 0o600 });
    }

    const env = filterExecutorEnv(
      spec.env ?? process.env,
      EXECUTOR_API_ENV_ALLOWLIST["gemini-cli"]!,
      { ...(spec.extraEnv ?? {}), GEMINI_CLI_SYSTEM_SETTINGS_PATH: settingsPath },
      spec.restricted,
    );

    return {
      executorKind: this.id,
      command: spec.customCommand ?? "gemini",
      args,
      env,
      ...(isolatedWorkDir !== null ? { cwd: isolatedWorkDir } : {}),
      confinement,
      fenced,
      ownAgent: false,
      mcpConfigPath: settingsPath,
      cleanupPaths: [runCfgDir, ...(isolatedWorkDir !== null ? [isolatedWorkDir] : [])],
    };
  }

  parseOutcome(output: RawProcessOutput): AgentOutcome {
    if (output.timedOut) {
      return { end: "timed_out", model: null, summary: "Gemini CLI run timed out", exitCode: output.exitCode };
    }

    let model: string | null = null;
    let summary: string | null = null;
    let isError = false;
    const trimmed = output.stdout.trim();

    if (trimmed !== "") {
      try {
        const parsed = JSON.parse(trimmed) as {
          model?: unknown;
          response?: unknown;
          result?: unknown;
          is_error?: unknown;
          error?: unknown;
          stats?: { models?: Record<string, unknown> };
        };

        if (parsed.is_error === true || (parsed.error !== undefined && parsed.error !== null && parsed.error !== false)) {
          isError = true;
        }

        const candidateModel =
          typeof parsed.model === "string" && parsed.model !== ""
            ? parsed.model
            : parsed.stats?.models && typeof parsed.stats.models === "object"
              ? Object.keys(parsed.stats.models)[0]
              : undefined;
        if (candidateModel !== undefined && SAFE_MODEL_SLUG.test(candidateModel)) {
          model = candidateModel;
        }

        if (typeof parsed.response === "string" && parsed.response.trim() !== "") {
          summary = parsed.response.trim().slice(0, 500);
        } else if (typeof parsed.result === "string" && parsed.result.trim() !== "") {
          summary = parsed.result.trim().slice(0, 500);
        } else if (typeof parsed.error === "string" && parsed.error.trim() !== "") {
          summary = parsed.error.trim().slice(0, 500);
        } else if (typeof parsed.error === "object" && parsed.error !== null) {
          const msg = (parsed.error as Record<string, unknown>).message;
          if (typeof msg === "string" && msg.trim() !== "") {
            summary = msg.trim().slice(0, 500);
          }
        }
      } catch {
        summary = trimmed.slice(0, 500);
      }
    }

    const end = output.exitCode === 0 && !isError ? "completed" : "failed";
    if (end === "failed" && summary === null) {
      summary = summarizeStderr(output.stderr);
    }

    return {
      end,
      model,
      summary,
      exitCode: output.exitCode,
    };
  }
}
