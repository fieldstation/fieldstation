// OpenAI Codex CLI executor adapter (`codex`) with `--restricted` host fencing.
//
// Security invariants:
// - Writes an ephemeral `0o600` `config.toml` inside an isolated `CODEX_HOME`
//   exposing ONLY Fieldstation's stdio MCP server (disabling unrelated user MCP servers).
// - When `restricted: true`, enforces `--sandbox read-only`, empty isolated `cwd`,
//   allowlisted environment (`OPENAI_API_KEY`, `OPENAI_BASE_URL`, `CODEX_HOME`,
//   baseline POSIX vars — always stripping `GITHUB_TOKEN`, `GH_TOKEN`, `GITHUB_PAT`,
//   `AWS_*`), and refuses `--agent-cmd`.
// - When `restricted: false` and not containerized, reports `confinement: "none"`
//   and `fenced: false` so `guarantees.passwords_hidden_count` stays 0.

import { lstatSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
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

export const CODEX_ADAPTER_ID = "codex" as const;

const TOML_KEY_SAFE = /^[A-Za-z0-9_-]+$/;

function tomlKey(key: string): string {
  return TOML_KEY_SAFE.test(key) ? key : JSON.stringify(key);
}

function buildCodexConfigToml(spec: AgentExecutionSpec): string {
  const lines: string[] = [
    // `codex exec` runs non-interactively and rejects approval prompts unless disabled;
    // pre-approve ONLY Fieldstation's narrow MCP server tools while keeping other actions blocked.
    `approval_policy = "never"`,
    "",
    `[mcp_servers.${MCP_SERVER_NAME}]`,
    `command = ${JSON.stringify(spec.mcpServerCommand)}`,
    `args = [${spec.mcpServerArgs.map((a) => JSON.stringify(a)).join(", ")}]`,
    `default_tools_approval_mode = "approve"`,
  ];
  const envEntries = Object.entries(spec.mcpServerEnv ?? {});
  if (envEntries.length > 0) {
    lines.push("", `[mcp_servers.${MCP_SERVER_NAME}.env]`);
    for (const [k, v] of envEntries) {
      lines.push(`${tomlKey(k)} = ${JSON.stringify(v)}`);
    }
  }
  return `${lines.join("\n")}\n`;
}

function extractModelFromRecord(obj: Record<string, unknown>): string | null {
  const candidates: unknown[] = [
    obj.model,
    typeof obj.session === "object" && obj.session !== null ? (obj.session as Record<string, unknown>).model : undefined,
    typeof obj.response === "object" && obj.response !== null ? (obj.response as Record<string, unknown>).model : undefined,
    typeof obj.usage === "object" && obj.usage !== null ? (obj.usage as Record<string, unknown>).model : undefined,
  ];
  for (const c of candidates) {
    if (typeof c === "string" && SAFE_MODEL_SLUG.test(c)) {
      return c;
    }
  }
  return null;
}

function extractTextFromRecord(obj: Record<string, unknown>): string | null {
  if (typeof obj.item === "object" && obj.item !== null) {
    const item = obj.item as Record<string, unknown>;
    if (typeof item.text === "string" && item.text.trim() !== "") return item.text.trim();
    if (typeof item.message === "string" && item.message.trim() !== "") return item.message.trim();
  }
  for (const field of ["output_text", "result", "message", "text", "summary"] as const) {
    const val = obj[field];
    if (typeof val === "string" && val.trim() !== "") return val.trim();
  }
  if (typeof obj.error === "string" && obj.error.trim() !== "") return obj.error.trim();
  if (typeof obj.error === "object" && obj.error !== null) {
    const msg = (obj.error as Record<string, unknown>).message;
    if (typeof msg === "string" && msg.trim() !== "") return msg.trim();
  }
  return null;
}

export class CodexAdapter implements AgentExecutorAdapter {
  readonly id = CODEX_ADAPTER_ID;
  readonly displayName = "Codex CLI";
  readonly supportsHostFencing = true;

  buildInvocation(spec: AgentExecutionSpec): AgentInvocation {
    if ((spec.restricted || spec.container === true) && spec.customCommand !== undefined && spec.customCommand.trim() !== "") {
      const modeFlag = spec.restricted ? "--restricted" : "--container";
      throw new Error(
        `Refusing ${modeFlag} with --agent-cmd on codex: a custom binary cannot guarantee Codex confinement (use --executor own-agent instead)`,
      );
    }

    const runId = validateExecutorRunId(spec.runId);
    mkdirSync(spec.configDir, { recursive: true, mode: 0o700 });
    const runCfgDir = mkdtempSync(join(spec.configDir, `${runId}-`));
    const configTomlPath = join(runCfgDir, "config.toml");
    writeFileSync(configTomlPath, buildCodexConfigToml(spec), { mode: 0o600 });

    const sourceEnv = spec.env ?? process.env;
    // On host runs (never containers), carry over only `auth.json` when no API key env var is set
    // so ChatGPT-authenticated (`codex login`) users work inside the isolated `CODEX_HOME` without
    // inheriting unrelated user `config.toml` MCP servers or hooks.
    if (
      spec.container !== true &&
      !sourceEnv.OPENAI_API_KEY?.trim() &&
      !sourceEnv.CODEX_API_KEY?.trim()
    ) {
      const sourceCodexHome =
        sourceEnv.CODEX_HOME?.trim() || (sourceEnv.HOME?.trim() ? join(sourceEnv.HOME.trim(), ".codex") : "");
      if (sourceCodexHome !== "") {
        const hostAuthPath = join(sourceCodexHome, "auth.json");
        try {
          if (lstatSync(hostAuthPath).isFile()) {
            writeFileSync(join(runCfgDir, "auth.json"), readFileSync(hostAuthPath), { mode: 0o600 });
          }
        } catch {
          // No readable host auth.json; Codex will report its own auth error if needed.
        }
      }
    }

    const args: string[] = ["exec", "--ephemeral", "--skip-git-repo-check", "--json"];
    if (spec.restricted && !spec.container) {
      args.push("--sandbox", "read-only");
    }
    if (spec.model !== undefined && spec.model.trim() !== "") {
      args.push("-m", spec.model.trim());
    }
    if (spec.sourceDir !== undefined) {
      args.push("--cd", spec.sourceDir);
    }
    args.push("--", spec.prompt);

    const confined = spec.container === true;
    const fenced = !confined && spec.restricted;
    const confinement = confined ? "container" : fenced ? "agent-settings" : "none";

    // Run host-fenced Codex in an empty private dir so untrusted repo config/instructions are not auto-loaded.
    const isolatedWorkDir = fenced ? mkdtempSync(join(tmpdir(), "fieldstation-codex-cwd-")) : null;

    const env = filterExecutorEnv(
      spec.env ?? process.env,
      EXECUTOR_API_ENV_ALLOWLIST.codex!,
      { ...(spec.extraEnv ?? {}), CODEX_HOME: runCfgDir },
      spec.restricted,
    );

    return {
      executorKind: this.id,
      command: spec.customCommand ?? "codex",
      args,
      env,
      ...(isolatedWorkDir !== null ? { cwd: isolatedWorkDir } : {}),
      confinement,
      fenced,
      ownAgent: false,
      mcpConfigPath: configTomlPath,
      cleanupPaths: [runCfgDir, ...(isolatedWorkDir !== null ? [isolatedWorkDir] : [])],
    };
  }

  parseOutcome(output: RawProcessOutput): AgentOutcome {
    if (output.timedOut) {
      return { end: "timed_out", model: null, summary: "Codex run timed out", exitCode: output.exitCode };
    }

    let model: string | null = null;
    let summary: string | null = null;
    let isError = false;
    const trimmed = output.stdout.trim();

    if (trimmed !== "") {
      const records: Record<string, unknown>[] = [];
      let parsedWhole = false;
      try {
        const single = JSON.parse(trimmed) as unknown;
        if (typeof single === "object" && single !== null && !Array.isArray(single)) {
          records.push(single as Record<string, unknown>);
          parsedWhole = true;
        }
      } catch {
        // Fall through to JSONL parsing.
      }

      if (!parsedWhole) {
        for (const rawLine of trimmed.split(/\r?\n/)) {
          const line = rawLine.trim();
          if (line === "") continue;
          try {
            const parsed = JSON.parse(line) as unknown;
            if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
              records.push(parsed as Record<string, unknown>);
            }
          } catch {
            // Ignore non-JSON log lines mixed into stdout.
          }
        }
      }

      if (records.length > 0) {
        for (const rec of records) {
          const m = extractModelFromRecord(rec);
          if (m !== null) model = m;
          if (
            rec.type === "error" ||
            rec.type === "turn.failed" ||
            rec.is_error === true ||
            (rec.error !== undefined && rec.error !== null && rec.error !== false)
          ) {
            isError = true;
          }
          const text = extractTextFromRecord(rec);
          if (text !== null) summary = text.slice(0, 500);
        }
      } else {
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
