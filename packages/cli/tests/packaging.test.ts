import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { describe, test } from "node:test";

const repoRoot = new URL("../../../", import.meta.url);
const cliEntry = new URL("../src/main.ts", import.meta.url);

describe("v0.1 packaging, CLI bin entrypoint, and single-repo GitHub Action", () => {
  test("node packages/cli/src/main.ts --help runs cleanly and lists all M1-M3 commands", () => {
    const res = spawnSync(process.execPath, [cliEntry.pathname, "--help"], {
      encoding: "utf8",
    });
    assert.equal(res.status, 0, res.stderr);
    for (const cmd of [
      "fst collect",
      "fst brief",
      "fst link",
      "fst judge",
      "fst accept-risk",
      "fst retract",
      "fst publish",
      "fst creds",
      "fst verify",
      "fst retest",
      "fst triage",
      "fst mcp",
    ]) {
      assert.ok(res.stdout.includes(cmd), `USAGE must document ${cmd}`);
    }
  });

  test("action.yml is headless CI-only, avoids direct inputs shell interpolation, and enforces --ci", () => {
    const actionPath = new URL("action.yml", repoRoot);
    assert.equal(existsSync(actionPath), true, "action.yml must exist at repo root");
    const content = readFileSync(actionPath, "utf8");

    // Must never install browsers or load verifier
    assert.equal(/playwright|chromium|@fieldstation\/verifier|fst verify|fst triage/i.test(content), false);
    // Must publish with --ci (never --run-by person)
    assert.match(content, /--ci/);
    assert.equal(content.includes("--run-by person"), false);

    // Every `run:` block must read inputs via env vars, never raw `${{ inputs.* }}`
    const runBlocks = content.split(/^\s*run:\s*\|/m).slice(1);
    assert.ok(runBlocks.length >= 2);
    for (const block of runBlocks) {
      const body = block.split(/^\s*-\s+name:/m)[0] ?? block;
      assert.equal(
        /\$\{\{\s*inputs\./.test(body),
        false,
        "action.yml run blocks must pass inputs via env: to prevent shell injection",
      );
    }
  });
});
