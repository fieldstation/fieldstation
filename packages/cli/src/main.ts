#!/usr/bin/env node
import { parseOutputTier } from "./output.ts";

export const USAGE = [
  "Fieldstation (fst) — Proof-before-review for every pull request",
  "",
  "Usage:",
  "  fst brief <owner>/<repo>#<pr> [--json | --full]   Render human brief, agent JSON, or full auditor report",
  "  fst collect <owner>/<repo>#<pr>                   Collect PR state, CI, reviews, and evidence bundles",
  "  fst judge <owner>/<repo>#<pr> --run-by person     Record an explicit human sufficiency judgment",
  "  fst verify <pr-or-url>                            Run local credential-blind behavioral verification",
  "  fst triage <run-id>                               Open ephemeral localhost review page for human-gated publish",
  "",
  "Output tiers:",
  "  default   Human-friendly brief (<= 1 screen, collapsible details, no @-mention spam)",
  "  --json    Agent-friendly bounded structured JSON",
  "  --full    Complete compliance/auditor record (SOC 2 CC8.1)",
].join("\n");

export function runCli(argv: readonly string[]): { readonly code: number; readonly stdout: string; readonly stderr: string } {
  const [command] = argv;
  if (command === undefined || command === "--help" || command === "-h" || command === "help") {
    return { code: 0, stdout: `${USAGE}\n`, stderr: "" };
  }
  const tier = parseOutputTier(argv.slice(1));
  if (["brief", "collect", "judge", "verify", "triage"].includes(command)) {
    return {
      code: 2,
      stdout: "",
      stderr: `fst ${command} (tier: ${tier}) is scaffolded and ready for implementation — see docs/architecture.md\n`,
    };
  }
  return { code: 1, stdout: "", stderr: `Unknown command: ${command}\n\n${USAGE}\n` };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const res = runCli(process.argv.slice(2));
  if (res.stdout) process.stdout.write(res.stdout);
  if (res.stderr) process.stderr.write(res.stderr);
  process.exit(res.code);
}
