#!/usr/bin/env node
import { readFileSync, realpathSync } from "node:fs";
import { pathToFileURL } from "node:url";

import {
  parseActionCommand,
  parseBriefCommand,
  parseCollectCommand,
  parsePublishCommand,
  runActionCommand,
  runBriefCommand,
  runCollectCommand,
  runPublishCommand,
  type CliResult,
  type CliRuntime,
} from "./commands.ts";
import { parseDoctorCommand, runDoctorCommand } from "./doctor-command.ts";
import { parseExportCommand, runExportCommand } from "./export-command.ts";
import { parseInitCommand, runInitCommand } from "./init-command.ts";
import { parseStatusCommand, runStatusCommand } from "./status-command.ts";

export { buildAgentBrief, formatLedgerOutput, AGENT_BRIEF_SCHEMA, DEFAULT_AGENT_BOUNDS } from "./brief-format.ts";
export type { AgentBrief, AgentBounds, FormatOptions, FormattedOutput } from "./brief-format.ts";
export type { CliResult, CliRuntime } from "./commands.ts";
export {
  AGENT_DOCTOR_SCHEMA,
  type DoctorCheck,
  type DoctorExec,
  type DoctorExecResult,
  type DoctorJsonOutput,
  type DoctorRuntime,
} from "./doctor-command.ts";
export {
  AGENT_EXPORT_SCHEMA,
  AGENT_EXPORT_VERIFY_SCHEMA,
  AGENT_EXPORT_WINDOW_SCHEMA,
  AGENT_EXPORT_WINDOW_VERIFY_SCHEMA,
} from "./export-command.ts";
export { AGENT_INIT_SCHEMA, type InitJsonOutput, type InitRuntime } from "./init-command.ts";
export {
  AGENT_STATUS_SCHEMA,
  type StatusFreshness,
  type StatusJsonOutput,
  type StatusPrEntry,
  type StatusSummaryCounts,
} from "./status-command.ts";
export { parseOutputTier, sanitizeGitHubMentions, type OutputTier } from "./output.ts";

function readCliVersion(): string {
  try {
    const pkg = JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")) as { version?: unknown };
    return typeof pkg.version === "string" ? pkg.version : "0.0.0";
  } catch {
    return "0.0.0";
  }
}

export const USAGE = [
  "Fieldstation (fst) — Proof-before-review for every pull request",
  "",
  "Usage:",
  "  fst init [--with-workflow | --workflow-only] [--with-pr-template] [--gitignore] [--yes] [--dry-run] [--force] [--workflow-ref <ref>] [--json]",
  "  fst doctor [--ci] [--config <file>] [--json]",
  "  fst collect <owner>/<repo>#<pr> [--tenant <dir>] [--tenant-id <id>] [--config <file>] [--governed <file>] [--bundle <file-or-dir>]... [--allowed-signers <file>] [--json | --full]",
  "  fst brief <owner>/<repo>#<pr> [--tenant <dir>] [--json | --full]",
  "  fst status [--tenant <dir>] [--repo <owner/repo>] [--state all|open|merged] [--json | --full]",
  "  fst export <owner>/<repo>#<pr> --out <dir> [--tenant <dir>] [--sign [--signing-key <key>]] [--force] [--json]",
  "  fst export --all [--repo <owner/repo>] [--state all|open|merged] [--since <date>] [--until <date>] --out <dir> [--tenant <dir>] [--sign [--signing-key <key>]] [--force] [--json]",
  "  fst export --verify <dir> [--allowed-signers <file>] [--json]",
  "  fst link <owner>/<repo>#<pr> --run-by person|agent --evidence <id> --obligation <id> [--tenant <dir>] [--config <file>] [--governed <file>] [--json | --full]",
  "  fst judge <owner>/<repo>#<pr> --run-by person|agent --obligation <id> --value human-confirmed-in-scope|needs-review|insufficient --scope <text> --reason <text> [--evidence <id>]... [--covers-whole-criterion] [--sign [--signing-key <key>]] [--allowed-signers <file>] [--bundle <file>] [--tenant <dir>] [--config <file>] [--governed <file>] [--json | --full]",
  "  fst accept-risk <owner>/<repo>#<pr> --run-by person|agent --obligation <id> --scope <text> --reason <text> [--sign [--signing-key <key>]] [--allowed-signers <file>] [--bundle <file>] [--tenant <dir>] [--config <file>] [--governed <file>] [--json | --full]",
  "  fst retract <owner>/<repo>#<pr> <item-id> --run-by person|agent --reason <text> [--tenant <dir>] [--config <file>] [--governed <file>] [--json | --full]",
  "  fst publish <owner>/<repo>#<pr> (--run-by person --confirm | --ci) [--tenant <dir>] [--run <run-id>] [--artifact-name <name>] [--attach <file[#alt]>]... [--no-artifact] [--no-comment] [--no-status] [--json]",
  "  fst creds <set|check|delete|login> <slot> [--origin <url>]... [--url <start-url>] [--post-login-url <url>] [--post-login-selector <css>] [--ttl <duration>] [--timeout <duration>] [--tenant <dir>] [--json]",
  "  fst verify <pr-or-url> [--url <url> | --auto-url [--environment <name>]] [--pr <ref>] [--profile <name>] [--depth <tier>] [--executor claude-code|codex|gemini-cli|own-agent] [--agent-cmd <bin>] [--agent-arg <arg>]... [--model <name>] [--restricted] [--container] [--container-runtime docker|podman] [--container-image <ref>] [--build-meta <name>] [--head-sha <sha>] [--credential-slot <name>] [--interactive-login | --refresh-on-expiry] [--ingest] [--tenant <dir>] [--tenant-id <id>] [--config <file>] [--governed <file>] [--json | --full]",
  "  fst retest <run-id> [--url <url>] [--profile <name>] [--head-sha <sha>] [--build-meta <name>] [--credential-slot <name>] [--refresh-on-expiry] [--expect-text <text>]... [--forbid-text <text>]... [--expect-selector <css>]... [--forbid-selector <css>]... [--expect-url <url-or-path>]... [--expect-status <code>]... [--ingest] [--tenant <dir>] [--tenant-id <id>] [--config <file>] [--governed <file>] [--json | --full]",
  "  fst mcp                                           Run stdio MCP proxy for an active `fst verify` bridge",
  "  fst triage <run-id> [--tenant <dir>] [--tenant-id <id>] [--sign [--signing-key <key>]] [--no-open] [--json]   Open ephemeral localhost review page",
  "",
  "Output tiers:",
  "  default   Human-friendly brief (<= 1 screen, collapsible <details>, backticked logins)",
  "  --json    Agent-friendly compact, bounded, deterministic structured JSON",
  "  --full    Complete compliance/auditor record (SOC 2 CC8.1)",
  "",
  "Invariants:",
  "  --run-by person|agent is required on all operator commands and never defaulted.",
  "  Free text recorded to ledgers must not contain @-mentions, emails, or secrets.",
].join("\n");

const OPERATOR_COMMANDS = new Set(["link", "judge", "accept-risk", "retract"]);

export async function runCli(argv: readonly string[], runtime: CliRuntime = {}): Promise<CliResult> {
  const [command, ...rest] = argv;
  if (command === undefined || command === "--help" || command === "-h" || command === "help") {
    return { code: 0, stdout: `${USAGE}\n`, stderr: "" };
  }

  if (command === "--version" || command === "-v") {
    return { code: 0, stdout: `${readCliVersion()}\n`, stderr: "" };
  }

  if (command === "init") {
    const parsed = parseInitCommand(rest);
    if ("error" in parsed) {
      return { code: 2, stdout: "", stderr: `${parsed.error}\n\n${USAGE}\n` };
    }
    return runInitCommand(parsed, runtime);
  }

  if (command === "doctor") {
    const parsed = parseDoctorCommand(rest);
    if ("error" in parsed) {
      return { code: 2, stdout: "", stderr: `${parsed.error}\n\n${USAGE}\n` };
    }
    return runDoctorCommand(parsed, runtime);
  }

  if (command === "collect") {
    const parsed = parseCollectCommand(rest);
    if ("error" in parsed) {
      return { code: 2, stdout: "", stderr: `${parsed.error}\n\n${USAGE}\n` };
    }
    return runCollectCommand(parsed, runtime);
  }

  if (command === "brief") {
    const parsed = parseBriefCommand(rest);
    if ("error" in parsed) {
      return { code: 2, stdout: "", stderr: `${parsed.error}\n\n${USAGE}\n` };
    }
    return runBriefCommand(parsed, runtime);
  }

  if (command === "status") {
    const parsed = parseStatusCommand(rest);
    if ("error" in parsed) {
      return { code: 2, stdout: "", stderr: `${parsed.error}\n\n${USAGE}\n` };
    }
    return runStatusCommand(parsed, runtime);
  }

  if (command === "export") {
    const parsed = parseExportCommand(rest);
    if ("error" in parsed) {
      return { code: 2, stdout: "", stderr: `${parsed.error}\n\n${USAGE}\n` };
    }
    return runExportCommand(parsed, runtime);
  }

  if (command === "publish") {
    const parsed = parsePublishCommand(rest);
    if ("error" in parsed) {
      return { code: 2, stdout: "", stderr: `${parsed.error}\n\n${USAGE}\n` };
    }
    return runPublishCommand(parsed, runtime);
  }

  if (OPERATOR_COMMANDS.has(command)) {
    const parsed = parseActionCommand(command, rest);
    if ("error" in parsed) {
      return { code: 2, stdout: "", stderr: `${parsed.error}\n\n${USAGE}\n` };
    }
    return runActionCommand(parsed, runtime);
  }

  if (command === "creds") {
    // Lazy-load OS keyring CLI only when `fst creds` is invoked (AGENTS.md DAG).
    const { parseCredsCommand, runCredsCommand } = await import("./creds-command.ts");
    const parsed = parseCredsCommand(rest);
    if ("error" in parsed) {
      return { code: 2, stdout: "", stderr: `${parsed.error}\n\n${USAGE}\n` };
    }
    return runCredsCommand(parsed, runtime);
  }

  if (command === "verify") {
    // Lazy-load local verifier path only when `fst verify` is invoked (AGENTS.md DAG).
    const { parseVerifyCommand, runVerifyCommand } = await import("./verify-command.ts");
    const parsed = parseVerifyCommand(rest);
    if ("error" in parsed) {
      return { code: 2, stdout: "", stderr: `${parsed.error}\n\n${USAGE}\n` };
    }
    return runVerifyCommand(parsed, runtime);
  }

  if (command === "retest") {
    // Lazy-load 0-token deterministic retest only when `fst retest` is invoked (AGENTS.md DAG).
    const { parseRetestCommand, runRetestCommand } = await import("./retest-command.ts");
    const parsed = parseRetestCommand(rest);
    if ("error" in parsed) {
      return { code: 2, stdout: "", stderr: `${parsed.error}\n\n${USAGE}\n` };
    }
    return runRetestCommand(parsed, runtime);
  }

  if (command === "mcp") {
    // Lazy-load local MCP stdio proxy only when `fst mcp` is invoked (AGENTS.md DAG).
    const { runMcpProxyCommand } = await import("./verify-command.ts");
    return runMcpProxyCommand(runtime);
  }

  if (command === "triage") {
    // Lazy-load ephemeral localhost triage UI only when `fst triage` is invoked (AGENTS.md DAG).
    const { parseTriageCommand, runTriageCommand } = await import("./triage-command.ts");
    const parsed = parseTriageCommand(rest);
    if ("error" in parsed) {
      return { code: 2, stdout: "", stderr: `${parsed.error}\n\n${USAGE}\n` };
    }
    return runTriageCommand(parsed, runtime);
  }
  return { code: 1, stdout: "", stderr: `Unknown command: ${command}\n\n${USAGE}\n` };
}

function isMainEntry(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return pathToFileURL(realpathSync(entry)).href === import.meta.url;
  } catch {
    return false;
  }
}

if (isMainEntry()) {
  const res = await runCli(process.argv.slice(2));
  if (res.stdout) process.stdout.write(res.stdout);
  if (res.stderr) process.stderr.write(res.stderr);
  process.exitCode = res.code;
}
