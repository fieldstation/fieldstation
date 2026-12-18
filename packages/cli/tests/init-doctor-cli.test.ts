import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, test } from "node:test";

import { containsPersonalData, containsSecret, readFieldstationConfig } from "@fieldstation/github";

import {
  AGENT_DOCTOR_SCHEMA,
  AGENT_INIT_SCHEMA,
  runCli,
  type DoctorExec,
  type DoctorJsonOutput,
  type DoctorRuntime,
  type InitJsonOutput,
  type InitRuntime,
} from "../src/main.ts";

const rootDir = mkdtempSync(join(tmpdir(), "fieldstation-init-doctor-"));
after(() => rmSync(rootDir, { recursive: true, force: true }));

function makeTempRepo(name: string): string {
  const p = join(rootDir, name);
  mkdirSync(p, { recursive: true });
  return p;
}

const FAKE_PATCH_ID = `${"a".repeat(40)} ${"0".repeat(40)}\n`;

function createMockDoctorExec(overrides: Partial<{
  gitMissing: boolean;
  patchIdBroken: boolean;
  ghMissing: boolean;
  ghAuthed: boolean;
  ghPrArtifact: boolean;
  keychainLocked: boolean;
  secretToolMissing: boolean;
  agents: readonly string[];
  containers: readonly string[];
}> = {}): DoctorExec {
  const agents = new Set(overrides.agents ?? ["claude", "codex"]);
  const containers = new Set(overrides.containers ?? ["docker"]);

  return (command, args) => {
    if (command === "git") {
      if (overrides.gitMissing) {
        return { status: 1, stdout: "", stderr: "ENOENT", errorCode: "ENOENT" };
      }
      if (args[0] === "--version") {
        return { status: 0, stdout: "git version 2.47.0\n", stderr: "" };
      }
      if (args[0] === "patch-id") {
        return overrides.patchIdBroken
          ? { status: 1, stdout: "", stderr: "patch-id failed" }
          : { status: 0, stdout: FAKE_PATCH_ID, stderr: "" };
      }
    }
    if (command === "gh") {
      if (overrides.ghMissing) {
        return { status: 1, stdout: "", stderr: "ENOENT", errorCode: "ENOENT" };
      }
      if (args[0] === "auth" && args[1] === "status") {
        return overrides.ghAuthed === false
          ? { status: 1, stdout: "", stderr: "not logged in" }
          : { status: 0, stdout: "", stderr: "Logged in to github.com account sensitive-user (alice@example.com)\nToken: ghp_secretvalueneverprinted1234567890" };
      }
      if (args[0] === "extension" && args[1] === "list") {
        return overrides.ghPrArtifact
          ? { status: 0, stdout: "gh pr-artifact\tgithub/gh-pr-artifact\tv0.4.0\n", stderr: "" }
          : { status: 0, stdout: "", stderr: "" };
      }
    }
    if (command === "/usr/bin/security") {
      if (args[0] === "default-keychain") {
        return overrides.keychainLocked
          ? { status: 36, stdout: "", stderr: "keychain locked" }
          : { status: 0, stdout: "\"/Users/dev/Library/Keychains/login.keychain-db\"\n", stderr: "" };
      }
    }
    if (command === "secret-tool") {
      return overrides.secretToolMissing
        ? { status: 1, stdout: "", stderr: "ENOENT", errorCode: "ENOENT" }
        : { status: 0, stdout: "secret-tool 0.21.4\n", stderr: "" };
    }
    if (command === "claude" || command === "codex" || command === "gemini") {
      return agents.has(command)
        ? { status: 0, stdout: `${command} 1.0.0\n`, stderr: "" }
        : { status: 1, stdout: "", stderr: "ENOENT", errorCode: "ENOENT" };
    }
    if (command === "docker" || command === "podman") {
      return containers.has(command)
        ? { status: 0, stdout: `${command} version 27.0.0\n`, stderr: "" }
        : { status: 1, stdout: "", stderr: "ENOENT", errorCode: "ENOENT" };
    }
    return { status: 1, stdout: "", stderr: "ENOENT", errorCode: "ENOENT" };
  };
}

describe("fst init", () => {
  test("scaffolds a valid, zero-secret, zero-PII .fieldstation.json matched to high-risk paths", async () => {
    const repo = makeTempRepo("init-high-risk");
    writeFileSync(
      join(repo, "package.json"),
      JSON.stringify({ name: "demo-shop", devDependencies: { vite: "^6.0.0" } }),
    );
    const initRuntime: InitRuntime = {
      listRepoFiles: () => [
        "src/auth/login.ts",
        "src/auth/session/cookie.ts",
        "src/billing/checkout.ts",
        "prisma/migrations/001_init.sql",
        ".github/workflows/ci.yml",
        "src/ui/button.tsx",
      ],
    };

    const res = await runCli(["init", "--yes"], { cwd: repo, initRuntime });
    assert.equal(res.code, 0, res.stderr);
    assert.match(res.stdout, /Fieldstation initialized/);
    assert.match(res.stdout, /auth-and-access/);
    assert.match(res.stdout, /billing-and-checkout/);
    assert.match(res.stdout, /database-migrations/);
    assert.match(res.stdout, /ci-and-workflows/);

    const configPath = join(repo, ".fieldstation.json");
    assert.equal(existsSync(configPath), true);
    const rawText = readFileSync(configPath, "utf8");
    assert.equal(containsSecret(rawText), false);
    assert.equal(containsPersonalData(rawText), false);

    const parsed = readFieldstationConfig(configPath);
    assert.equal(parsed.version, "1");
    assert.equal(parsed.profiles?.local?.origin, "http://127.0.0.1:5173");
    assert.deepEqual(
      parsed.policies.map((p) => p.id),
      ["auth-and-access", "billing-and-checkout", "database-migrations", "ci-and-workflows"],
    );
    assert.deepEqual(parsed.policies[0]!.paths, ["src/auth/**"]);
    assert.deepEqual(parsed.policies[1]!.paths, ["src/billing/**"]);
  });

  test("falls back to a valid starter policy on an empty or minimal repository", async () => {
    const repo = makeTempRepo("init-empty");
    const res = await runCli(["init", "--yes", "--json"], {
      cwd: repo,
      initRuntime: { listRepoFiles: () => [] } satisfies InitRuntime,
    });
    assert.equal(res.code, 0, res.stderr);

    const payload = JSON.parse(res.stdout) as InitJsonOutput;
    assert.equal(payload.schema, AGENT_INIT_SCHEMA);
    assert.equal(payload.dryRun, false);
    assert.equal(payload.workflowRef, null);
    assert.ok(payload.config.policies.length >= 1);

    const parsed = readFieldstationConfig(join(repo, ".fieldstation.json"));
    assert.equal(parsed.version, "1");
    assert.ok(parsed.policies.length >= 1);
  });

  test("--dry-run previews planned files without writing anything to disk", async () => {
    const repo = makeTempRepo("init-dry-run");
    const res = await runCli(["init", "--yes", "--with-workflow", "--gitignore", "--dry-run", "--json"], {
      cwd: repo,
      initRuntime: { listRepoFiles: () => ["src/auth/oauth.ts"] } satisfies InitRuntime,
    });
    assert.equal(res.code, 0, res.stderr);
    assert.equal(existsSync(join(repo, ".fieldstation.json")), false);
    assert.equal(existsSync(join(repo, ".github/workflows/fieldstation.yml")), false);
    assert.equal(existsSync(join(repo, ".gitignore")), false);

    const payload = JSON.parse(res.stdout) as InitJsonOutput;
    assert.equal(payload.dryRun, true);
    assert.deepEqual(
      payload.files.map((f) => f.path),
      [".fieldstation.json", ".github/workflows/fieldstation.yml", ".gitignore"],
    );
  });

  test("refuses to overwrite existing files without --force and succeeds with --force", async () => {
    const repo = makeTempRepo("init-force");
    const initRuntime: InitRuntime = { listRepoFiles: () => ["src/index.ts"] };

    const first = await runCli(["init", "--yes", "--with-workflow"], { cwd: repo, initRuntime });
    assert.equal(first.code, 0, first.stderr);

    const second = await runCli(["init", "--yes", "--with-workflow"], { cwd: repo, initRuntime });
    assert.equal(second.code, 1);
    assert.match(second.stderr, /Refusing to overwrite existing file/);
    assert.match(second.stderr, /\.fieldstation\.json/);
    assert.match(second.stderr, /\.github\/workflows\/fieldstation\.yml/);
    assert.match(second.stderr, /--force/);

    const forced = await runCli(["init", "--yes", "--with-workflow", "--force", "--json"], { cwd: repo, initRuntime });
    assert.equal(forced.code, 0, forced.stderr);
    const payload = JSON.parse(forced.stdout) as InitJsonOutput;
    assert.deepEqual(
      payload.files.map((f) => `${f.path}:${f.action}`),
      [".fieldstation.json:overwrite", ".github/workflows/fieldstation.yml:overwrite"],
    );
  });

  test("--with-workflow generates a fork-safe, shell-interpolation-free GitHub Actions workflow", async () => {
    const repo = makeTempRepo("init-workflow");
    const res = await runCli(["init", "--yes", "--with-workflow", "--gitignore"], {
      cwd: repo,
      initRuntime: { listRepoFiles: () => ["src/checkout/pay.ts"] } satisfies InitRuntime,
    });
    assert.equal(res.code, 0, res.stderr);

    const workflowPath = join(repo, ".github/workflows/fieldstation.yml");
    assert.equal(existsSync(workflowPath), true);
    const content = readFileSync(workflowPath, "utf8");

    // Same fork-safety & shell-interpolation invariants enforced on action.yml
    assert.equal(content.includes("pull_request_target"), false, "must never use pull_request_target");
    assert.match(content, /ref:\s*\$\{\{\s*github\.event\.pull_request\.base\.ref\s*\}\}/);
    assert.match(content, /persist-credentials:\s*false/);
    assert.match(content, /uses:\s*fieldstation\/fieldstation@v\d+\.\d+\.\d+/);
    assert.equal(/playwright|chromium|@fieldstation\/verifier|fst verify|fst triage/i.test(content), false);
    assert.equal(content.includes("--run-by person"), false);
    assert.equal(/^\s*run:\s*/m.test(content), false, "generated workflow should not use shell run blocks");

    // Verify .gitignore appended once and is idempotent
    const gitignorePath = join(repo, ".gitignore");
    assert.equal(readFileSync(gitignorePath, "utf8"), ".fieldstation/\n");
    const rerun = await runCli(["init", "--yes", "--gitignore", "--force", "--json"], {
      cwd: repo,
      initRuntime: { listRepoFiles: () => ["src/checkout/pay.ts"] } satisfies InitRuntime,
    });
    assert.equal(rerun.code, 0, rerun.stderr);
    const rerunJson = JSON.parse(rerun.stdout) as InitJsonOutput;
    assert.equal(rerunJson.files.find((f) => f.path === ".gitignore")?.action, "unchanged");
    assert.equal(readFileSync(gitignorePath, "utf8"), ".fieldstation/\n");
  });

  test("rejects unknown flags and invalid --workflow-ref values", async () => {
    const badFlag = await runCli(["init", "--bogus"]);
    assert.equal(badFlag.code, 2);
    assert.match(badFlag.stderr, /Unknown argument/);

    const badRef = await runCli(["init", "--workflow-ref", "v0.2.0; rm -rf /"]);
    assert.equal(badRef.code, 2);
    assert.match(badRef.stderr, /Invalid --workflow-ref/);
  });
});

describe("fst doctor", () => {
  test("CI mode (--ci) runs Core / CI checks only, omits Local Verifier, and never leaks tokens or PII", async () => {
    const repo = makeTempRepo("doctor-ci-ok");
    const initRes = await runCli(["init", "--yes"], {
      cwd: repo,
      initRuntime: { listRepoFiles: () => ["src/auth/login.ts"] } satisfies InitRuntime,
    });
    assert.equal(initRes.code, 0);

    const secretToken = "ghp_superSecretTokenValue1234567890abcdef";
    const runtime: DoctorRuntime = {
      nodeVersion: "24.3.0",
      platform: "linux",
      exec: createMockDoctorExec({ ghPrArtifact: false }),
    };

    const jsonRes = await runCli(["doctor", "--ci", "--json"], {
      cwd: repo,
      env: { GITHUB_TOKEN: secretToken },
      doctorRuntime: runtime,
    });
    assert.equal(jsonRes.code, 0, jsonRes.stderr);
    assert.equal(jsonRes.stdout.includes(secretToken), false, "must never print GITHUB_TOKEN value");
    assert.equal(containsSecret(jsonRes.stdout), false, "output must contain zero secrets");
    assert.equal(containsPersonalData(jsonRes.stdout), false, "output must contain zero emails/@-mentions");

    const parsed = JSON.parse(jsonRes.stdout) as DoctorJsonOutput;
    assert.equal(parsed.schema, AGENT_DOCTOR_SCHEMA);
    assert.equal(parsed.mode, "ci");
    assert.equal(parsed.ok, true);
    assert.equal(parsed.summary.fail, 0);
    assert.equal(parsed.summary.warn, 1); // gh-pr-artifact optional warning
    assert.equal(parsed.checks.every((c) => c.group === "core"), true);
    assert.equal(parsed.checks.find((c) => c.id === "gh-pr-artifact")?.status, "warn");

    // Human mode stays <= 1 screen and hides secret token
    const humanRes = await runCli(["doctor", "--ci"], {
      cwd: repo,
      env: { GITHUB_TOKEN: secretToken },
      doctorRuntime: runtime,
    });
    assert.equal(humanRes.code, 0);
    assert.equal(humanRes.stdout.includes(secretToken), false);
    assert.match(humanRes.stdout, /Fieldstation Doctor \(ci\)/);
    assert.match(humanRes.stdout, /Local Verifier: skipped \(--ci\)/);
    assert.ok(humanRes.stdout.trimEnd().split("\n").length <= 20, "doctor output must fit in <= 1 screen");
  });

  test("local mode checks Chromium, OS keyring backend (macOS and Linux), agents, and containers without failing on optional warnings", async () => {
    const repo = makeTempRepo("doctor-local-ok");
    await runCli(["init", "--yes"], {
      cwd: repo,
      initRuntime: { listRepoFiles: () => ["src/index.ts"] } satisfies InitRuntime,
    });

    // macOS with all tools present except Docker/Podman and gh-pr-artifact
    const macRes = await runCli(["doctor", "--json"], {
      cwd: repo,
      env: {},
      doctorRuntime: {
        nodeVersion: "24.4.0",
        platform: "darwin",
        exec: createMockDoctorExec({ ghAuthed: true, ghPrArtifact: false, agents: ["claude", "gemini"], containers: [] }),
        fileExists: (p) => p === "/usr/bin/security" || existsSync(p),
        findChromium: () => "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
      } satisfies DoctorRuntime,
    });
    assert.equal(macRes.code, 0, macRes.stderr);
    assert.equal(containsSecret(macRes.stdout), false, "must never echo gh auth status token");
    assert.equal(containsPersonalData(macRes.stdout), false, "must never echo gh auth status email");

    const macParsed = JSON.parse(macRes.stdout) as DoctorJsonOutput;
    assert.equal(macParsed.mode, "local");
    assert.equal(macParsed.ok, true);
    assert.equal(macParsed.checks.find((c) => c.id === "github-auth")?.status, "pass");
    assert.equal(macParsed.checks.find((c) => c.id === "chromium")?.status, "pass");
    assert.equal(macParsed.checks.find((c) => c.id === "keyring")?.status, "pass");
    assert.match(macParsed.checks.find((c) => c.id === "keyring")!.detail, /macOS Keychain/);
    assert.equal(macParsed.checks.find((c) => c.id === "agents")?.status, "pass");
    assert.match(macParsed.checks.find((c) => c.id === "agents")!.detail, /claude, gemini/);
    assert.equal(macParsed.checks.find((c) => c.id === "container")?.status, "warn");

    // Linux with missing secret-tool, chromium, agents, and containers -> still exit 0 (warnings only)
    const linuxRes = await runCli(["doctor", "--json"], {
      cwd: repo,
      env: {},
      doctorRuntime: {
        nodeVersion: "24.4.0",
        platform: "linux",
        exec: createMockDoctorExec({ ghMissing: true, secretToolMissing: true, agents: [], containers: [] }),
        findChromium: () => null,
      } satisfies DoctorRuntime,
    });
    assert.equal(linuxRes.code, 0);
    const linuxParsed = JSON.parse(linuxRes.stdout) as DoctorJsonOutput;
    assert.equal(linuxParsed.ok, true);
    assert.equal(linuxParsed.checks.find((c) => c.id === "keyring")?.status, "warn");
    assert.match(linuxParsed.checks.find((c) => c.id === "keyring")!.detail, /Linux libsecret/);
    assert.equal(linuxParsed.checks.find((c) => c.id === "chromium")?.status, "warn");
    assert.equal(linuxParsed.checks.find((c) => c.id === "agents")?.status, "warn");
  });

  test("returns non-zero exit code on hard blockers (Node < 24, missing git, or invalid .fieldstation.json)", async () => {
    const repo = makeTempRepo("doctor-blockers");
    writeFileSync(
      join(repo, ".fieldstation.json"),
      JSON.stringify({
        version: "1",
        policies: [
          {
            id: "bad",
            risk: "high",
            paths: ["src/**"],
            text: "Leaked ghp_1234567890abcdefghij1234567890 token and alice@example.com",
          },
        ],
      }),
    );

    const res = await runCli(["doctor", "--ci", "--json"], {
      cwd: repo,
      env: {},
      doctorRuntime: {
        nodeVersion: "20.18.0",
        platform: "linux",
        exec: createMockDoctorExec({ gitMissing: true }),
      } satisfies DoctorRuntime,
    });
    assert.equal(res.code, 1);
    assert.equal(containsSecret(res.stdout), false, "config error must never echo leaked secret");
    assert.equal(containsPersonalData(res.stdout), false, "config error must never echo leaked email");

    const parsed = JSON.parse(res.stdout) as DoctorJsonOutput;
    assert.equal(parsed.ok, false);
    assert.equal(parsed.summary.fail, 3);
    assert.equal(parsed.checks.find((c) => c.id === "node")?.status, "fail");
    assert.equal(parsed.checks.find((c) => c.id === "git")?.status, "fail");
    assert.equal(parsed.checks.find((c) => c.id === "config")?.status, "fail");
  });
});
