import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { describe, test } from "node:test";

import { parseFieldstationConfig, readFieldstationConfig } from "@fieldstation/github";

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

  test("README.md .fieldstation.json example parses cleanly against parseFieldstationConfig", () => {
    const readme = readFileSync(new URL("README.md", repoRoot), "utf8");
    const match = /## Configuration \(`\.fieldstation\.json`\)[\s\S]*?```json\n([\s\S]*?)\n```/.exec(readme);
    assert.ok(match !== null, "README.md must contain a .fieldstation.json JSON code fence");
    const parsed = parseFieldstationConfig(JSON.parse(match[1]!));
    assert.equal(parsed.version, "1");
    assert.equal(parsed.policies.length, 1);
    assert.equal(parsed.profiles?.staging?.origin, "https://staging.example.com");

    // Validate this repository's own dogfooded .fieldstation.json too
    const repoConfigPath = new URL(".fieldstation.json", repoRoot);
    assert.equal(existsSync(repoConfigPath), true, ".fieldstation.json must exist at repo root");
    const repoConfig = readFieldstationConfig(repoConfigPath.pathname);
    assert.equal(repoConfig.version, "1");
    assert.ok(repoConfig.policies.length >= 1);
  });

  test("action.yml is headless CI-only, pins pnpm version, guards fork PRs, and avoids inputs shell interpolation", () => {
    const actionPath = new URL("action.yml", repoRoot);
    assert.equal(existsSync(actionPath), true, "action.yml must exist at repo root");
    const content = readFileSync(actionPath, "utf8");

    // Must never install browsers or load verifier
    assert.equal(/playwright|chromium|@fieldstation\/verifier|fst verify|fst triage/i.test(content), false);
    // Must pin pnpm version explicitly, install --prod, guard fork PRs, and publish with --ci
    assert.match(content, /version:\s*"12\.14\.0"/);
    assert.match(content, /--prod\s+--frozen-lockfile\s+--ignore-scripts/);
    assert.match(content, /head\.repo\.full_name == github\.repository/);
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
